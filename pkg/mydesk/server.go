// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file server.go
 * @brief Cross-platform E2EE Remote Desktop Control Host Server (`HostServer`) for `pkg/mydesk`,
 *        combining `X25519 + AES-256-GCM/ChaCha20-Poly1305` mutual authentication, adaptive Zstd record
 *        compression, `64x64` dirty-tile Zstd/JPEG delta streaming with client-ACK congestion pacing,
 *        live mouse/keyboard/clipboard control, and automatic outbound registration with a zero-trust
 *        Public NAT Relay Hub.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"net"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/sysfallback"
	"myterm/pkg/vtterm/pty"
	"myterm/pkg/webshare"
)

// DefaultDirectPort is the default TCP port for direct LAN/VPN MyDesk Host connections.
const DefaultDirectPort = 21119

// DefaultRelayPort is the default TCP port for a MyDesk Public NAT Relay Hub.
const DefaultRelayPort = 21118

// HostConfig configures a MyDesk Remote Control Host Server instance.
// ApprovalDecision represents the local Host user's decision on an incoming connection request.
type ApprovalDecision uint8

const (
	ApprovalReject          ApprovalDecision = 0
	ApprovalViewOnly        ApprovalDecision = 1
	ApprovalFullControl     ApprovalDecision = 2
	ApprovalControlOnly     ApprovalDecision = 3 // Mouse, keyboard, and plain-text clipboard only (no file/VFS/shell)
	ApprovalControlAndFiles ApprovalDecision = 4 // Mouse, keyboard, and sandboxed file clipboard/VFS (no shell)
)

// PendingApproval describes an authenticated viewer awaiting interactive local Host approval.
type PendingApproval struct {
	ID             uint64
	ClientName     string
	RemoteEndpoint string
	ViaRelay       bool
	RequestedAt    time.Time
}

// ViewerSnapshot reports live identity, permission, and network telemetry for one connected Viewer.
type ViewerSnapshot struct {
	ID             uint64
	ClientName     string
	RemoteEndpoint string
	ViaRelay       bool
	TransportMode  string
	ViewOnly       bool
	QualityMode    string
	MaxFPS         int
	RTTMillis      float64
	SentFrames     uint64
	SentBytes      uint64
	ConnectedAt    time.Time
}

type HostConfig struct {
	BindAddr               string             // e.g. "0.0.0.0:21119", "127.0.0.1:0", or "relay-only" to disable direct TCP listening
	DeviceID               string             // 9-digit Device ID ("842-195-637"); auto-generated if empty
	AccessPassword         string             // Required E2EE access password
	AllowInput             bool               // Allow authenticated viewers to control mouse, keyboard, and clipboard
	AllowFiles             bool               // Allow authenticated viewers to browse & transfer files in SharedRootDir over E2EE VFS
	AllowShell             bool               // Allow authenticated viewers to open interactive PTY shells / exec commands over E2EE
	RequireApproval        bool               // Require local Host user confirmation (Approve / View-Only / Reject) before session start
	AllowMultipleViewers   bool               // Allow 2+ simultaneous remote viewers (default false = exclusive single-viewer mode)
	AutoConsoleHandoff     bool               // Auto-transfer disconnected Windows RDP (3389) sessions to local console via tscon
	AllowViewOnlyDowngrade bool               // Explicitly permit view-only startup when OS grants screen capture without HID input
	WaylandRestoreToken    string             // Optional single-use xdg-desktop-portal RemoteDesktop restore token
	OnWaylandRestoreToken  func(token string) // Optional callback invoked when portal issues a rotated single-use restore token
	SharedRootDir          string             // Optional sandboxed VFS root folder (empty = full authorized host user home & drives when AllowFiles is granted)
	SourceDisplay          string             // "screen:primary", "screen:all", "screen:0", ...
	QualityMode            string             // "auto", "lossless", "balanced", "low_bandwidth"
	TargetFPS              int                // 4..60 (default 60)
	RelayAddr              string             // Optional public NAT relay hub ("relay.example.com:21118")
	RelayToken             string             // Optional relay hub authentication token
	DisableUDP             bool               // Disable direct UDP listener and UDP P2P hole punching (force TCP/TCP Relay)
	DisableLANDiscovery    bool               // Disable UDP LAN broadcast discovery responder
	DiscoveryPort          int                // Custom UDP LAN discovery port (0 = DefaultDiscoveryPort 21120, <0 = disabled)
	X11Display             string             // Optional $DISPLAY override

	// Optional dependency overrides for headless unit/integration tests.
	CustomCapturer            func() (rgba *image.RGBA, jpegBytes []byte, width, height int, err error)
	CustomLogicalSize         func() (logicalWidth, logicalHeight int)
	CustomCursorCapturer      func() (cursor *HardwareCursor, desktopUnchanged bool)
	CustomMoveHints           func() []MotionHint
	CustomInput               InputInjector
	CustomDisplayModes        []ResolutionMode
	CustomDisplayModeSwitcher func(width, height int) error
	CustomFileClipboardSetter func(paths []string) error
	CustomFileClipboardGetter func() ([]string, error)
	CustomUIPIProbe           func() (blocked bool, fgTitle string)
	CustomUACLauncher         func(ipcAddr, tokenHex string) error
	CustomSessionProbe        func() DesktopSessionState
	AllowRemoteAdminActions   bool // Explicit policy opt-in for remote handoff_console / install_service when AllowShell is false
	CustomConsoleHandoff      func(sessionID uint32) error
	CustomServiceInstaller    func() error
	CustomMacPermissionStatus func() MacPermissionStatus
	CustomMacPermissionAction func(action string) error
}

// HostSnapshot reports atomic runtime status and bandwidth metrics for an active HostServer.
type HostSnapshot struct {
	Running              bool
	ListenAddr           string
	UDPEnabled           bool
	DeviceID             string
	SourceDisplay        string
	QualityMode          string
	TargetFPS            int
	AllowInput           bool
	AllowFiles           bool
	AllowShell           bool
	RequireApproval      bool
	AllowMultipleViewers bool
	SharedRootDir        string
	RelayAddr            string
	RelayConnected       bool
	RelayError           string
	ActiveViewers        int64
	PendingApprovals     int
	TotalViewers         uint64
	TotalFrames          uint64
	TotalTXBytes         uint64
	LANDiscoveryAddr     string
	ProcessElevated      bool
	UACHelperActive      bool
	UIPIBlocked          bool
	AutoConsoleHandoff   bool
	DesktopUnavailable   bool
	DesktopIssueCode     string
	DesktopDetail        string
	LocalSystemActive    bool
	ServiceRunning       bool
}

type pendingApprovalSlot struct {
	info PendingApproval
	ch   chan ApprovalDecision
}

type hostViewer struct {
	id               uint64
	clientName       string
	remoteEndpoint   string
	viaRelay         bool
	transportMode    string
	connectedAt      time.Time
	protoCaps        uint32
	encConn          *EncryptedConn
	encoder          *FrameDeltaEncoder
	ctrlMu           sync.RWMutex
	qualityMode      string
	maxFPS           int
	streamResSpec    string
	maxWidth         int
	maxHeight        int
	lastModeErr      string
	scaleScratch     *image.RGBA
	streamW          atomic.Int32
	streamH          atomic.Int32
	viewOnly         atomic.Bool
	hasExplicitGrant atomic.Bool
	explicitPermMask atomic.Uint32
	inFlight            atomic.Int32
	txEncodeSeq         atomic.Uint64
	lastAckedTxSeq      atomic.Uint64
	pendingHealAfterSeq atomic.Int64
	h264Enc             H264VideoEncoder
	h264EncW            int
	h264EncH            int
	h264PrevRGBA        *image.RGBA
	h264WasActive       bool
	h264IdleTicks       int
	forceKey            atomic.Bool
	lastSendNs          atomic.Int64
	latestRawFrame   atomic.Pointer[capturedDesktopFrame]
	encodeWakeCh     chan struct{}
	txFrameCh        chan []byte
	txCursorCh       chan outboundCursorPacket
	allowOOBCursor   bool
	cursorMu         sync.Mutex
	sentCursorShapes map[uint64]struct{}
	lastCurPos       [13]byte
	hasLastCurPos    bool
	rttMicros        atomic.Int64
	sentFrames       atomic.Uint64
	sentBytes        atomic.Uint64
	shellsMu         sync.Mutex
	shells           map[uint32]*pty.PTY
	nextClipReqID    atomic.Uint64
	clipPullMu       sync.Mutex
	clipPullPending  map[uint64]chan ClipFilePullResp
	workerSem        chan struct{}
	closed           atomic.Bool
}

func (v *hostViewer) dispatchBoundedTask(ctx context.Context, fn func()) {
	if v == nil || fn == nil || v.closed.Load() {
		return
	}
	if v.workerSem == nil {
		go fn()
		return
	}
	select {
	case v.workerSem <- struct{}{}:
		go func() {
			defer func() { <-v.workerSem }()
			fn()
		}()
	case <-ctx.Done():
	}
}

func (v *hostViewer) closeAllShells() {
	v.shellsMu.Lock()
	active := v.shells
	v.shells = nil
	v.shellsMu.Unlock()
	for _, p := range active {
		if p != nil {
			_ = p.Close()
		}
	}
}

// HostServer exposes the local workstation screen and HID input over end-to-end encrypted `MRDP v1`.
type HostServer struct {
	mu           sync.RWMutex
	cfg          HostConfig
	ln           net.Listener
	udpLn        *UDPListener
	lanResponder *LANDiscoveryResponder
	listen       string
	deviceID     string
	hostname     string
	serverCtx    context.Context
	cancel       context.CancelFunc
	relayCancel  context.CancelFunc
	relayEpoch   uint64

	capturer         *webshare.HostScreenCapturer
	captureBackend   atomic.Value // string ("dxgi", "gdi", "x11", "coregraphics")
	lastCapMu        sync.Mutex
	lastCapturedSnap *capturedDesktopFrame
	input            InputInjector
	ownInput         bool
	limiter          *authRateLimiter

	hostSignPriv          ed25519.PrivateKey
	uacProxyMu            sync.RWMutex
	uacProxy              *UACHelperProxy
	lastUACReqUnix        atomic.Int64
	lastHandoffReqUnix    atomic.Int64
	lastSvcInstallReqUnix atomic.Int64
	lastMacPermReqUnix    atomic.Int64
	elevActionBusy        atomic.Bool
	lastUIPIBlock         atomic.Bool
	lastMacScreenDenied   atomic.Bool
	lastMacAccessDenied   atomic.Bool

	hostClipMu            sync.RWMutex
	nextHostClipSeq       atomic.Uint64
	activeHostClipBatch   *stagedClipSourceBatch
	lastObservedClipSig   string
	lastWrittenClipSig    string
	lastObservedClipText  string
	lastWrittenClipText   string
	lastIncomingClipFiles []string

	viewersMu    sync.RWMutex
	viewers      map[uint64]*hostViewer
	nextViewerID atomic.Uint64

	allowInput         atomic.Bool
	allowFiles         atomic.Bool
	allowShell         atomic.Bool
	requireApproval    atomic.Bool
	allowMultiViewers  atomic.Bool
	autoConsoleHandoff atomic.Bool
	lastHandoffUnixMs  atomic.Int64
	consecCapErrs      atomic.Int32
	deskDiagMu         sync.RWMutex
	deskUnavailable    bool
	deskIssueCode      StatusCode
	deskState          string
	deskDetail         string
	pendingHandshakes  atomic.Int64
	wakeCaptureCh      chan struct{}
	sharedRootMu       sync.RWMutex
	sharedRootDir      string

	approvalsMu        sync.Mutex
	approvals          map[uint64]*pendingApprovalSlot
	nextApprovalID     atomic.Uint64
	onApprovalChange   func()
	onViewerChange     func()
	prepMu             sync.Mutex
	prepCancel         context.CancelFunc
	onRevoked          func(reasonCode, detail string)
	viewOnlyDowngraded atomic.Bool

	relayConnected atomic.Bool
	relayErrMu     sync.RWMutex
	relayErr       string

	activeViewers atomic.Int64
	totalViewers  atomic.Uint64
	totalFrames   atomic.Uint64
	totalTXBytes  atomic.Uint64
	lastW         atomic.Int32
	lastH         atomic.Int32
	lastLogicalW  atomic.Int32
	lastLogicalH  atomic.Int32
	targetFPS     atomic.Int32
}

// NewHostServer creates a reusable cross-platform MyDesk Remote Control Host Server.
func NewHostServer() *HostServer {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "myterm-host"
	}
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hs := &HostServer{
		hostname:      host,
		hostSignPriv:  hostPriv,
		wakeCaptureCh: make(chan struct{}, 1),
		capturer:      webshare.NewHostScreenCapturer(),
		limiter:       newAuthRateLimiter(),
		viewers:       make(map[uint64]*hostViewer),
		approvals:     make(map[uint64]*pendingApprovalSlot),
	}
	hs.lastW.Store(1280)
	hs.lastH.Store(720)
	return hs
}

// UpdateDisplays refreshes the physical monitor list cached by the host screen capturer.
func (s *HostServer) UpdateDisplays(displays []webshare.HostDisplay) {
	if s == nil || s.capturer == nil {
		return
	}
	s.capturer.UpdateDisplays(displays)
}

// Displays returns discovered physical monitors on the host machine.
func (s *HostServer) Displays() []webshare.HostDisplay {
	if s == nil || s.capturer == nil {
		return nil
	}
	return s.capturer.Displays()
}

// Start launches the MyDesk Host Server listener (and optional outbound Public Relay registration).
func (s *HostServer) Start(cfg HostConfig) (string, error) {
	s.Stop()

	pw := strings.TrimSpace(cfg.AccessPassword)
	if pw == "" {
		return "", errors.New("mydesk: access password cannot be empty")
	}
	devID := strings.TrimSpace(cfg.DeviceID)
	if NormalizeDeviceID(devID) == "" {
		devID = GenerateDeviceID()
	} else {
		devID = formatPrettyDeviceID(NormalizeDeviceID(devID))
	}
	cfg.DeviceID = devID
	cfg.AccessPassword = pw

	if cfg.TargetFPS <= 0 {
		cfg.TargetFPS = 60
	} else if cfg.TargetFPS < 4 {
		cfg.TargetFPS = 4
	} else if cfg.TargetFPS > 60 {
		cfg.TargetFPS = 60
	}
	s.targetFPS.Store(int32(cfg.TargetFPS))
	qMode := strings.ToLower(strings.TrimSpace(cfg.QualityMode))
	switch qMode {
	case "lossless", "balanced", "low_bandwidth", "auto":
		cfg.QualityMode = qMode
	default:
		cfg.QualityMode = "auto"
	}
	if strings.TrimSpace(cfg.SourceDisplay) == "" {
		cfg.SourceDisplay = "screen:primary"
	}

	bind := strings.TrimSpace(cfg.BindAddr)
	relayOnly := strings.EqualFold(bind, "relay-only") || bind == "-"
	if relayOnly && strings.TrimSpace(cfg.RelayAddr) == "" {
		return "", errors.New("mydesk: relay-only mode requires a non-empty relay server address")
	}

	var ln net.Listener
	var udpLn *UDPListener
	var actualAddr string
	var bindHost string
	var directPort int
	if !relayOnly {
		if bind == "" {
			bind = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
		}
		var err error
		ln, err = net.Listen("tcp", bind)
		if err != nil {
			return "", err
		}
		actualAddr = ln.Addr().String()
		if bh, pStr, sErr := net.SplitHostPort(actualAddr); sErr == nil {
			bindHost = bh
			directPort, _ = strconv.Atoi(pStr)
		}
		if !cfg.DisableUDP {
			udpLn, _ = ListenUDPStreams(actualAddr)
		}
	} else {
		actualAddr = "relay://" + strings.TrimSpace(cfg.RelayAddr)
	}

	if s.capturer != nil {
		s.capturer.SetX11Display(cfg.X11Display)
		if cfg.CustomCapturer == nil {
			prepCtx, prepCancel := context.WithTimeout(context.Background(), 95*time.Second)
			prepErr := s.capturer.PrepareRemoteDesktopSession(prepCtx, cfg.SourceDisplay, 80)
			prepCancel()
			if prepErr != nil && strings.TrimSpace(cfg.X11Display) == "" && webshare.IsWaylandSession() {
				errMsg := prepErr.Error()
				if errors.Is(prepErr, context.Canceled) || strings.Contains(errMsg, "取消") || strings.Contains(errMsg, "拒绝") {
					if udpLn != nil {
						_ = udpLn.Close()
					}
					if ln != nil {
						_ = ln.Close()
					}
					return "", prepErr
				}
			}
		}
	}

	var inp InputInjector
	ownInp := false
	if cfg.CustomInput != nil {
		inp = cfg.CustomInput
	} else {
		inp = NewOSInputInjector(cfg.X11Display)
		ownInp = true
		if wb, ok := inp.(interface {
			BindWaylandCapturer(*webshare.HostScreenCapturer)
		}); ok && s.capturer != nil {
			wb.BindWaylandCapturer(s.capturer)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	s.allowInput.Store(cfg.AllowInput)
	s.allowFiles.Store(cfg.AllowFiles)
	s.allowShell.Store(cfg.AllowShell)
	s.requireApproval.Store(cfg.RequireApproval)
	s.allowMultiViewers.Store(cfg.AllowMultipleViewers)
	s.autoConsoleHandoff.Store(cfg.AutoConsoleHandoff)
	s.consecCapErrs.Store(0)
	s.clearDesktopDiagnosticState()
	s.pendingHandshakes.Store(0)
	s.SetSharedRootDir(cfg.SharedRootDir)
	s.relayConnected.Store(false)
	s.setRelayError("")

	var lanResp *LANDiscoveryResponder
	if !relayOnly && directPort > 0 && !cfg.DisableLANDiscovery && cfg.DiscoveryPort >= 0 {
		// Only bind default port 21120 automatically when listening on a fixed port or when DiscoveryPort was explicitly requested,
		// avoiding UDP port 21120 contention across parallel ephemeral `:0` unit tests while gracefully ignoring bind collisions.
		wantsDefaultPort := cfg.DiscoveryPort > 0 || !strings.HasSuffix(strings.TrimSpace(bind), ":0")
		if wantsDefaultPort {
			lanResp, _ = startLANDiscoveryResponder(ctx, s, bindHost, directPort, cfg.DiscoveryPort)
		}
	}

	if runtime.GOOS == "darwin" && cfg.CustomCapturer == nil && cfg.CustomInput == nil && cfg.CustomMacPermissionStatus == nil {
		EnsureMacHostPermissionsRegisteredOnce(cfg.AllowInput)
	}

	s.mu.Lock()
	s.cfg = cfg
	s.ln = ln
	s.udpLn = udpLn
	s.lanResponder = lanResp
	s.listen = actualAddr
	s.deviceID = devID
	s.serverCtx = ctx
	s.cancel = cancel
	s.input = inp
	s.ownInput = ownInp
	s.restartRelayLoopLocked()
	s.mu.Unlock()

	if ln != nil {
		go s.acceptLoop(ctx, ln, TransportLANDirectTCP)
	}
	if udpLn != nil {
		go s.acceptLoop(ctx, udpLn, TransportLANDirectUDP)
	}
	go s.captureBroadcastLoop(ctx)
	go s.uipiPermissionWatcherLoop(ctx)
	go s.hostClipboardWatchLoop(ctx)

	return actualAddr, nil
}

// restartRelayLoopLocked cancels any active outbound Relay Hub registration loop and launches a new one
// if `s.cfg.RelayAddr` is non-empty and the server is running. Caller must hold `s.mu.Lock()`.
func (s *HostServer) restartRelayLoopLocked() {
	if s.relayCancel != nil {
		s.relayCancel()
		s.relayCancel = nil
	}
	s.relayEpoch++
	epoch := s.relayEpoch
	s.relayConnected.Store(false)
	s.setRelayError("")

	if s.serverCtx == nil || s.cancel == nil {
		return
	}
	relayAddr := strings.TrimSpace(s.cfg.RelayAddr)
	if relayAddr == "" {
		return
	}
	relayTok := strings.TrimSpace(s.cfg.RelayToken)
	devID := s.deviceID
	disableUDP := s.cfg.DisableUDP
	parentCtx := s.serverCtx
	rCtx, rCancel := context.WithCancel(parentCtx)
	s.relayCancel = rCancel

	hostPriv := s.hostSignPriv
	go runHostRelayControlLoop(
		rCtx,
		relayAddr,
		relayTok,
		devID,
		hostPriv,
		disableUDP,
		func(connected bool, errMsg string) {
			s.mu.RLock()
			same := s.cancel != nil && s.relayEpoch == epoch
			s.mu.RUnlock()
			if !same {
				return
			}
			s.relayConnected.Store(connected)
			s.setRelayError(errMsg)
		},
		func(tunnelConn net.Conn, viaRelay bool, transportMode string) {
			go s.serveConnWithTransport(parentCtx, tunnelConn, viaRelay, transportMode)
		},
	)
}

// CancelPendingPrepare immediately aborts any in-flight OS screen-share permission prompt (e.g. Wayland Portal dialog)
// so an overlapping stop/cancel action never waits for a dialog timeout.
func (s *HostServer) CancelPendingPrepare() {
	if s == nil {
		return
	}
	s.cancelPendingPrepContext()
	if s.capturer != nil {
		s.capturer.CancelPendingWaylandAuth()
	}
}

// Stop terminates the MyDesk Host Server, disconnects all viewers, and releases OS capture/input handles.
func (s *HostServer) Stop() {
	s.CancelPendingPrepare()
	s.viewOnlyDowngraded.Store(false)
	s.mu.Lock()
	relayCancel := s.relayCancel
	s.relayCancel = nil
	s.relayEpoch++
	cancel := s.cancel
	s.cancel = nil
	s.serverCtx = nil
	ln := s.ln
	udpLn := s.udpLn
	lanResp := s.lanResponder
	s.ln = nil
	s.udpLn = nil
	s.lanResponder = nil
	s.listen = ""
	inp := s.input
	ownInp := s.ownInput
	s.input = nil
	s.ownInput = false
	s.mu.Unlock()

	if relayCancel != nil {
		relayCancel()
	}

	s.uacProxyMu.Lock()
	uacP := s.uacProxy
	s.uacProxy = nil
	s.uacProxyMu.Unlock()
	if uacP != nil {
		_ = uacP.Close()
	}

	if lanResp != nil {
		_ = lanResp.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if udpLn != nil {
		_ = udpLn.Close()
	}

	s.viewersMu.Lock()
	active := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		active = append(active, v)
	}
	s.viewers = make(map[uint64]*hostViewer)
	s.viewersMu.Unlock()

	// Deliver encrypted MsgDisconnect (MRDP-410) to all active viewers BEFORE cancelling server context
	// so viewerReadLoop's defer does not race to close encConn with bare EOF first.
	for _, v := range active {
		if !v.closed.Swap(true) {
			v.closeAllShells()
			if v.encConn != nil {
				_ = v.encConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
				_ = v.encConn.WriteMessage(MsgDisconnect, []byte("remote host service stopped"))
				if cw, ok := v.encConn.raw.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				_ = v.encConn.raw.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
				var drainBuf [512]byte
				for {
					if _, rErr := v.encConn.raw.Read(drainBuf[:]); rErr != nil {
						break
					}
				}
				_ = v.encConn.Close()
			}
		}
	}

	s.approvalsMu.Lock()
	pend := s.approvals
	s.approvals = make(map[uint64]*pendingApprovalSlot)
	notifyApproval := s.onApprovalChange
	s.approvalsMu.Unlock()
	for _, slot := range pend {
		select {
		case slot.ch <- ApprovalReject:
		default:
		}
	}
	if len(pend) > 0 && notifyApproval != nil {
		go notifyApproval()
	}
	s.notifyViewerChange()

	if cancel != nil {
		cancel()
	}
	s.activeViewers.Store(0)
	s.relayConnected.Store(false)

	s.lastCapMu.Lock()
	oldSnap := s.lastCapturedSnap
	s.lastCapturedSnap = nil
	s.lastCapMu.Unlock()
	if oldSnap != nil {
		oldSnap.release()
	}

	if ownInp && inp != nil {
		_ = inp.Close()
	}
	if s.capturer != nil {
		s.capturer.Close()
	}
}

// IsRunning reports whether the HostServer is active (either listening directly or connected via Relay).
func (s *HostServer) IsRunning() bool {
	s.mu.RLock()
	running := s.cancel != nil
	s.mu.RUnlock()
	return running
}

// ListenAddr returns the active TCP/UDP listener address ("host:port") while running, or "".
func (s *HostServer) ListenAddr() string {
	s.mu.RLock()
	addr := ""
	if s.cancel != nil {
		addr = s.listen
	}
	s.mu.RUnlock()
	return addr
}

func (s *HostServer) globalPermMask() uint8 {
	var flags uint8
	if s.allowInput.Load() {
		flags |= ServerInfoFlagInput
	}
	if s.allowFiles.Load() {
		flags |= ServerInfoFlagFiles
	}
	if s.allowShell.Load() {
		flags |= ServerInfoFlagShell
	}
	return flags
}

func (s *HostServer) wakeCapture() {
	if s == nil || s.wakeCaptureCh == nil {
		return
	}
	select {
	case s.wakeCaptureCh <- struct{}{}:
	default:
	}
}

func (s *HostServer) buildPermFlagsForViewer(v *hostViewer) uint8 {
	if v == nil || v.viewOnly.Load() {
		return 0
	}
	mask := s.globalPermMask()
	if v.hasExplicitGrant.Load() {
		explicit := uint8(v.explicitPermMask.Load())
		if !s.allowShell.Load() {
			explicit &^= ServerInfoFlagShell
		}
		mask |= explicit
	}
	return mask
}

func (s *HostServer) viewerCanInput(v *hostViewer) bool {
	return s.buildPermFlagsForViewer(v)&ServerInfoFlagInput != 0
}

func (s *HostServer) viewerCanFiles(v *hostViewer) bool {
	return s.buildPermFlagsForViewer(v)&ServerInfoFlagFiles != 0
}

func (s *HostServer) viewerCanShell(v *hostViewer) bool {
	return s.buildPermFlagsForViewer(v)&ServerInfoFlagShell != 0
}

// SetViewerViewOnly dynamically downgrades or restores an individual connected viewer's interactive permission.
func (s *HostServer) SetViewerViewOnly(viewerID uint64, viewOnly bool) bool {
	s.viewersMu.RLock()
	v := s.viewers[viewerID]
	s.viewersMu.RUnlock()
	if v == nil || v.closed.Load() {
		return false
	}
	v.viewOnly.Store(viewOnly)
	if viewOnly {
		v.closeAllShells()
	}
	s.pushServerInfoToViewer(v)
	s.notifyViewerChange()
	return true
}

func (s *HostServer) pushServerInfoToViewer(v *hostViewer) {
	if v == nil || v.closed.Load() {
		return
	}
	sw := int(v.streamW.Load())
	sh := int(v.streamH.Load())
	if sw <= 0 || sh <= 0 {
		sw = int(s.lastW.Load())
		sh = int(s.lastH.Load())
	}
	w := uint16(max(1, min(65535, sw)))
	h := uint16(max(1, min(65535, sh)))
	var info [5]byte
	info[0] = s.buildPermFlagsForViewer(v)
	binary.BigEndian.PutUint16(info[1:3], w)
	binary.BigEndian.PutUint16(info[3:5], h)
	_ = v.encConn.WriteMessage(MsgServerInfo, info[:])
}

func (s *HostServer) pushDisplayListToViewer(v *hostViewer) {
	if v == nil || v.closed.Load() {
		return
	}
	s.mu.RLock()
	activeSrc := s.cfg.SourceDisplay
	tFPS := s.cfg.TargetFPS
	s.mu.RUnlock()

	v.ctrlMu.RLock()
	qMode := v.qualityMode
	if v.maxFPS > 0 {
		tFPS = v.maxFPS
	}
	streamSpec := v.streamResSpec
	if streamSpec == "" {
		streamSpec = "native"
	}
	modeErr := v.lastModeErr
	v.ctrlMu.RUnlock()

	opts := []DisplayOption{
		{ID: "screen:primary", Label: "Primary Monitor", Primary: true},
		{ID: "screen:all", Label: "All Monitors"},
	}
	for idx, d := range s.Displays() {
		id := fmt.Sprintf("screen:%d", idx)
		lw, lh := d.Bounds.Dx(), d.Bounds.Dy()
		pw, ph := d.PhysicalWidth, d.PhysicalHeight
		if pw <= 0 || ph <= 0 {
			pw, ph = lw, lh
		}
		sc := d.ScaleFactor
		if sc <= 0 {
			sc = webshare.ComputeDisplayBackingScale(pw, ph, lw, lh)
		}
		lbl := d.Label()
		if strings.TrimSpace(lbl) == "" {
			lbl = fmt.Sprintf("Display %d", idx+1)
		}
		opts = append(opts, DisplayOption{
			ID:            id,
			Label:         lbl,
			Width:         pw,
			Height:        ph,
			LogicalWidth:  lw,
			LogicalHeight: lh,
			ScaleFactor:   sc,
			Primary:       d.Primary,
		})
	}
	physW := int(s.lastW.Load())
	physH := int(s.lastH.Load())
	logW := int(s.lastLogicalW.Load())
	logH := int(s.lastLogicalH.Load())
	var scaleFac float64
	if physW > 0 && physH > 0 && logW > 0 && logH > 0 {
		scaleFac = webshare.ComputeDisplayBackingScale(physW, physH, logW, logH)
	}
	raw, err := json.Marshal(DisplayListPayload{
		Displays:         opts,
		ActiveDisplay:    activeSrc,
		QualityMode:      qMode,
		TargetFPS:        tFPS,
		StreamResolution: streamSpec,
		PhysicalWidth:    physW,
		PhysicalHeight:   physH,
		LogicalWidth:     logW,
		LogicalHeight:    logH,
		ScaleFactor:      scaleFac,
		CaptureBackend:   s.activeCaptureBackend(),
		HostModes:        s.availableHostModes(),
		LastModeError:    modeErr,
	})
	if err == nil {
		_ = v.encConn.WriteMessage(MsgDisplayList, raw)
	}
}

func (s *HostServer) availableHostModes() []ResolutionMode {
	s.mu.RLock()
	custom := s.cfg.CustomDisplayModes
	srcDisp := s.cfg.SourceDisplay
	x11Disp := s.cfg.X11Display
	s.mu.RUnlock()
	if len(custom) > 0 {
		cp := make([]ResolutionMode, len(custom))
		copy(cp, custom)
		return cp
	}
	return ListHostDisplayModes(srcDisp, x11Disp)
}

// SwitchHostOSResolution changes the physical or virtual OS display resolution on the Host machine
// and forces an immediate keyframe refresh across all connected viewers.
func (s *HostServer) SwitchHostOSResolution(width, height int) error {
	s.mu.RLock()
	switcher := s.cfg.CustomDisplayModeSwitcher
	srcDisp := s.cfg.SourceDisplay
	x11Disp := s.cfg.X11Display
	s.mu.RUnlock()

	var err error
	if switcher != nil {
		err = switcher(width, height)
	} else {
		err = SwitchHostDisplayResolution(srcDisp, x11Disp, width, height)
	}
	if err != nil {
		return err
	}
	newPhysW, newPhysH := width, height
	for _, hm := range s.availableHostModes() {
		if hm.Width == width && hm.Height == height && hm.PixelWidth > 0 && hm.PixelHeight > 0 {
			newPhysW, newPhysH = hm.PixelWidth, hm.PixelHeight
			s.lastLogicalW.Store(int32(width))
			s.lastLogicalH.Store(int32(height))
			break
		}
	}
	s.lastW.Store(int32(newPhysW))
	s.lastH.Store(int32(newPhysH))
	if s.capturer != nil {
		s.capturer.RefreshDisplays()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		_ = s.capturer.PrepareRemoteDesktopSession(ctx, srcDisp, 80)
		cancel()
	}
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		list = append(list, v)
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		v.streamW.Store(int32(newPhysW))
		v.streamH.Store(int32(newPhysH))
		v.forceKey.Store(true)
		s.pushServerInfoToViewer(v)
		s.pushDisplayListToViewer(v)
	}
	s.wakeCapture()
	return nil
}

func (s *HostServer) broadcastDisplayList() {
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		list = append(list, v)
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		s.pushDisplayListToViewer(v)
	}
}

func (s *HostServer) broadcastPermissions() {
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		list = append(list, v)
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		s.pushServerInfoToViewer(v)
	}
}

// SetAllowInput hot-toggles remote mouse/keyboard/clipboard permission and notifies all active viewers.
func (s *HostServer) SetAllowInput(allow bool) {
	s.allowInput.Store(allow)
	s.mu.Lock()
	s.cfg.AllowInput = allow
	s.mu.Unlock()
	if !allow {
		s.viewersMu.RLock()
		for _, v := range s.viewers {
			if v.hasExplicitGrant.Load() {
				cur := uint8(v.explicitPermMask.Load()) &^ ServerInfoFlagInput
				v.explicitPermMask.Store(uint32(cur))
			}
		}
		s.viewersMu.RUnlock()
	}
	s.broadcastPermissions()
}

// SetAllowFiles hot-toggles remote E2EE VFS file transfer permission and notifies all active viewers.
func (s *HostServer) SetAllowFiles(allow bool) {
	s.allowFiles.Store(allow)
	s.mu.Lock()
	s.cfg.AllowFiles = allow
	s.mu.Unlock()
	if !allow {
		s.viewersMu.RLock()
		for _, v := range s.viewers {
			if v.hasExplicitGrant.Load() {
				cur := uint8(v.explicitPermMask.Load()) &^ ServerInfoFlagFiles
				v.explicitPermMask.Store(uint32(cur))
			}
		}
		s.viewersMu.RUnlock()
	}
	s.broadcastPermissions()
}

// SetAllowShell hot-toggles remote E2EE interactive PTY shell permission, closing open shells if disabled.
func (s *HostServer) SetAllowShell(allow bool) {
	s.allowShell.Store(allow)
	s.mu.Lock()
	s.cfg.AllowShell = allow
	s.mu.Unlock()
	if !allow {
		s.viewersMu.RLock()
		list := make([]*hostViewer, 0, len(s.viewers))
		for _, v := range s.viewers {
			list = append(list, v)
		}
		s.viewersMu.RUnlock()
		for _, v := range list {
			v.closeAllShells()
		}
	}
	s.broadcastPermissions()
}

// SetRequireApproval hot-toggles interactive local connection confirmation mode.
func (s *HostServer) SetRequireApproval(require bool) {
	s.requireApproval.Store(require)
	s.mu.Lock()
	s.cfg.RequireApproval = require
	s.mu.Unlock()
}

// SetAllowMultipleViewers hot-toggles whether multiple simultaneous remote viewers may connect concurrently.
// When false (default), a second incoming viewer is rejected cleanly with `ErrHostBusySingleSession`.
func (s *HostServer) SetAllowMultipleViewers(allow bool) {
	s.allowMultiViewers.Store(allow)
	s.mu.Lock()
	s.cfg.AllowMultipleViewers = allow
	s.mu.Unlock()
}

// AllowMultipleViewers reports whether multiple concurrent remote viewers are permitted.
func (s *HostServer) AllowMultipleViewers() bool {
	return s.allowMultiViewers.Load()
}

// SetSharedRootDir updates the optional sandboxed root folder exposed over E2EE VFS and remote PTY shells.
// When `dir` is empty (`""`), authorized sessions (`AllowFiles=true`) access the host user's Home directory and drives;
// when `dir` is non-empty, VFS and remote PTY shells are strictly confined inside `dir`.
func (s *HostServer) SetSharedRootDir(dir string) {
	clean := strings.TrimSpace(dir)
	if clean != "" {
		_ = os.MkdirAll(clean, 0o700)
	}
	s.sharedRootMu.Lock()
	s.sharedRootDir = clean
	s.sharedRootMu.Unlock()
	s.mu.Lock()
	s.cfg.SharedRootDir = clean
	s.mu.Unlock()
}

// SharedRootDir returns the configured sandbox root directory, or `""` when full authorized host access is active.
func (s *HostServer) SharedRootDir() string {
	s.sharedRootMu.RLock()
	dir := s.sharedRootDir
	s.sharedRootMu.RUnlock()
	return dir
}

// ShellWorkingDir returns the initial working directory for remote PTY shells (`SharedRootDir` if sandboxed,
// else the active interactive desktop user's home directory).
func (s *HostServer) ShellWorkingDir() string {
	if dir := strings.TrimSpace(s.SharedRootDir()); dir != "" {
		return dir
	}
	if home := strings.TrimSpace(EffectiveInteractiveUserHomeDir()); home != "" {
		return home
	}
	return DefaultSandboxedShareDir()
}

// ClipboardStageBaseDir returns the isolated directory used to stage incoming E2EE clipboard files (`CF_HDROP` / `text/uri-list`).
func (s *HostServer) ClipboardStageBaseDir() string {
	if dir := strings.TrimSpace(s.SharedRootDir()); dir != "" {
		return dir
	}
	return defaultClipboardStageShareDir()
}

// SetTargetFPS dynamically updates the HostServer's capture frame rate ceiling (`4..60` FPS) without dropping active viewers.
func (s *HostServer) SetTargetFPS(fps int) {
	if fps < 4 {
		fps = 4
	} else if fps > 60 {
		fps = 60
	}
	s.mu.Lock()
	s.cfg.TargetFPS = fps
	s.mu.Unlock()
	s.targetFPS.Store(int32(fps))
	s.wakeCapture()
}

// SetAccessPassword hot-updates the E2EE Access Password for subsequent incoming viewer handshakes
// without restarting listeners, dropping connected sessions, or closing active OS screen capture streams.
func (s *HostServer) SetAccessPassword(password string) error {
	if s == nil {
		return errors.New("mydesk: nil host server")
	}
	pw := strings.TrimSpace(password)
	if pw == "" {
		return errors.New("mydesk: access password cannot be empty")
	}
	s.mu.Lock()
	changed := s.cfg.AccessPassword != pw
	s.cfg.AccessPassword = pw
	s.mu.Unlock()
	if changed && s.limiter != nil {
		s.limiter.mu.Lock()
		clear(s.limiter.failures)
		s.limiter.mu.Unlock()
	}
	return nil
}

// AccessPassword returns the active E2EE Access Password configured on the HostServer.
func (s *HostServer) AccessPassword() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	pw := s.cfg.AccessPassword
	s.mu.RUnlock()
	return pw
}

// SetDeviceID hot-updates the Host's canonical Device ID and re-registers on the Public Relay Hub if active.
func (s *HostServer) SetDeviceID(id string) (string, error) {
	if s == nil {
		return "", errors.New("mydesk: nil host server")
	}
	norm := NormalizeDeviceID(id)
	if norm == "" {
		return "", errors.New("mydesk: invalid device ID")
	}
	pretty := formatPrettyDeviceID(norm)
	s.mu.Lock()
	changed := s.deviceID != pretty
	s.deviceID = pretty
	s.cfg.DeviceID = pretty
	if changed && s.cancel != nil {
		s.restartRelayLoopLocked()
	}
	s.mu.Unlock()
	return pretty, nil
}

// SetQualityMode hot-updates the HostServer's codec quality preset (`"auto"`, `"lossless"`, `"balanced"`, `"low_bandwidth"`),
// immediately applying it to active viewers and forcing a fresh keyframe.
func (s *HostServer) SetQualityMode(mode string) {
	if s == nil {
		return
	}
	qMode := strings.ToLower(strings.TrimSpace(mode))
	switch qMode {
	case "lossless", "balanced", "low_bandwidth", "auto":
	default:
		qMode = "auto"
	}
	s.mu.Lock()
	s.cfg.QualityMode = qMode
	s.mu.Unlock()

	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		if !v.closed.Load() {
			list = append(list, v)
		}
	}
	s.viewersMu.RUnlock()

	for _, v := range list {
		v.ctrlMu.Lock()
		v.qualityMode = qMode
		v.ctrlMu.Unlock()
		v.forceKey.Store(true)
		s.pushDisplayListToViewer(v)
	}
	s.wakeCapture()
}

// SetRelayConfig hot-switches (or disables when `relayAddr == ""`) outbound Public NAT Relay Hub registration
// without restarting direct listeners, dropping LAN viewers, or tearing down OS screen capture sessions.
func (s *HostServer) SetRelayConfig(relayAddr, relayToken string) error {
	if s == nil {
		return errors.New("mydesk: nil host server")
	}
	cleanAddr := strings.TrimSpace(relayAddr)
	cleanTok := strings.TrimSpace(relayToken)

	s.mu.Lock()
	defer s.mu.Unlock()
	bind := strings.TrimSpace(s.cfg.BindAddr)
	relayOnly := strings.EqualFold(bind, "relay-only") || bind == "-"
	if s.cancel != nil && relayOnly && cleanAddr == "" {
		return errors.New("mydesk: relay-only mode requires a non-empty relay server address")
	}
	if s.cfg.RelayAddr == cleanAddr && s.cfg.RelayToken == cleanTok {
		return nil
	}
	s.cfg.RelayAddr = cleanAddr
	s.cfg.RelayToken = cleanTok
	if s.cancel != nil {
		if relayOnly {
			s.listen = "relay://" + cleanAddr
		}
		s.restartRelayLoopLocked()
	}
	return nil
}

// SetPreferUDPP2P hot-toggles direct UDP streaming and Relay UDP P2P hole-punch negotiation while running.
func (s *HostServer) SetPreferUDPP2P(prefer bool) {
	if s == nil {
		return
	}
	disableUDP := !prefer

	var oldUDP *UDPListener
	var newUDP *UDPListener
	var acceptCtx context.Context

	s.mu.Lock()
	if s.cfg.DisableUDP == disableUDP {
		s.mu.Unlock()
		return
	}
	s.cfg.DisableUDP = disableUDP
	if s.cancel != nil {
		if disableUDP {
			oldUDP = s.udpLn
			s.udpLn = nil
		} else if s.udpLn == nil && s.ln != nil && s.listen != "" && !strings.HasPrefix(s.listen, "relay://") {
			if uLn, err := ListenUDPStreams(s.listen); err == nil && uLn != nil {
				s.udpLn = uLn
				newUDP = uLn
				acceptCtx = s.serverCtx
			}
		}
		if strings.TrimSpace(s.cfg.RelayAddr) != "" {
			s.restartRelayLoopLocked()
		}
	}
	s.mu.Unlock()

	if oldUDP != nil {
		_ = oldUDP.Close()
	}
	if newUDP != nil && acceptCtx != nil {
		go s.acceptLoop(acceptCtx, newUDP, TransportLANDirectUDP)
	}
}

// RebindListenAddr hot-rebinds the HostServer's direct TCP/UDP listeners and LAN discovery responder
// to `bindAddr` while keeping OS screen capture (e.g. Wayland PipeWire/Portal), input injection, and Relay registration intact.
func (s *HostServer) RebindListenAddr(bindAddr string) (string, error) {
	if s == nil {
		return "", errors.New("mydesk: nil host server")
	}
	bind := strings.TrimSpace(bindAddr)
	relayOnly := strings.EqualFold(bind, "relay-only") || bind == "-"

	s.mu.Lock()
	if s.cancel == nil {
		s.cfg.BindAddr = bind
		s.mu.Unlock()
		return "", nil
	}
	if relayOnly && strings.TrimSpace(s.cfg.RelayAddr) == "" {
		s.mu.Unlock()
		return "", errors.New("mydesk: relay-only mode requires a non-empty relay server address")
	}
	prevBind := s.cfg.BindAddr
	prevActual := s.listen
	oldLn := s.ln
	oldUDP := s.udpLn
	oldLAN := s.lanResponder
	disableUDP := s.cfg.DisableUDP
	disableLAN := s.cfg.DisableLANDiscovery
	discPort := s.cfg.DiscoveryPort
	relayAddr := strings.TrimSpace(s.cfg.RelayAddr)
	srvCtx := s.serverCtx

	if !relayOnly {
		if bind == "" {
			bind = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
		}
		if bind == prevActual && oldLn != nil {
			s.cfg.BindAddr = bind
			s.mu.Unlock()
			return prevActual, nil
		}
	}

	s.ln = nil
	s.udpLn = nil
	s.lanResponder = nil
	s.mu.Unlock()

	if oldLAN != nil {
		_ = oldLAN.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
	if oldLn != nil {
		_ = oldLn.Close()
	}

	bindListeners := func(target string) (net.Listener, *UDPListener, *LANDiscoveryResponder, string, error) {
		isRO := strings.EqualFold(target, "relay-only") || target == "-"
		if isRO {
			return nil, nil, nil, "relay://" + relayAddr, nil
		}
		t := target
		if t == "" {
			t = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
		}
		ln, err := net.Listen("tcp", t)
		if err != nil {
			return nil, nil, nil, "", err
		}
		actual := ln.Addr().String()
		var bh string
		var dPort int
		if h, pStr, sErr := net.SplitHostPort(actual); sErr == nil {
			bh = h
			dPort, _ = strconv.Atoi(pStr)
		}
		var uLn *UDPListener
		if !disableUDP {
			uLn, _ = ListenUDPStreams(actual)
		}
		var lResp *LANDiscoveryResponder
		if srvCtx != nil && dPort > 0 && !disableLAN && discPort >= 0 {
			wantsDefault := discPort > 0 || !strings.HasSuffix(strings.TrimSpace(t), ":0")
			if wantsDefault {
				lResp, _ = startLANDiscoveryResponder(srvCtx, s, bh, dPort, discPort)
			}
		}
		return ln, uLn, lResp, actual, nil
	}

	newLn, newUDP, newLAN, actualAddr, err := bindListeners(bind)
	if err != nil {
		// Best-effort rollback to previous listen address so the running HostServer does not go deaf on a bad port conflict.
		restoreTarget := prevActual
		if restoreTarget == "" || strings.HasPrefix(restoreTarget, "relay://") {
			restoreTarget = prevBind
		}
		if rLn, rUDP, rLAN, rActual, rErr := bindListeners(restoreTarget); rErr == nil {
			s.mu.Lock()
			if s.cancel != nil {
				s.ln = rLn
				s.udpLn = rUDP
				s.lanResponder = rLAN
				s.listen = rActual
				rCtx := s.serverCtx
				s.mu.Unlock()
				if rLn != nil && rCtx != nil {
					go s.acceptLoop(rCtx, rLn, TransportLANDirectTCP)
				}
				if rUDP != nil && rCtx != nil {
					go s.acceptLoop(rCtx, rUDP, TransportLANDirectUDP)
				}
			} else {
				s.mu.Unlock()
				if rLAN != nil {
					_ = rLAN.Close()
				}
				if rUDP != nil {
					_ = rUDP.Close()
				}
				if rLn != nil {
					_ = rLn.Close()
				}
			}
		}
		return "", err
	}

	s.mu.Lock()
	if s.cancel == nil {
		s.mu.Unlock()
		if newLAN != nil {
			_ = newLAN.Close()
		}
		if newUDP != nil {
			_ = newUDP.Close()
		}
		if newLn != nil {
			_ = newLn.Close()
		}
		return "", errors.New("mydesk: host server stopped during rebind")
	}
	s.cfg.BindAddr = bind
	s.ln = newLn
	s.udpLn = newUDP
	s.lanResponder = newLAN
	s.listen = actualAddr
	acceptCtx := s.serverCtx
	s.mu.Unlock()

	if newLn != nil && acceptCtx != nil {
		go s.acceptLoop(acceptCtx, newLn, TransportLANDirectTCP)
	}
	if newUDP != nil && acceptCtx != nil {
		go s.acceptLoop(acceptCtx, newUDP, TransportLANDirectUDP)
	}
	return actualAddr, nil
}

// SetSourceDisplay hot-switches the captured physical monitor (`"screen:primary"`, `"screen:all"`, `"screen:0"`, ...)
// and forces an immediate keyframe across all connected viewers.
func (s *HostServer) SetSourceDisplay(source string) {
	src := strings.TrimSpace(source)
	if src == "" {
		src = "screen:primary"
	}
	s.mu.Lock()
	s.cfg.SourceDisplay = src
	s.mu.Unlock()
	if s.capturer != nil {
		s.capturer.RefreshDisplays()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.capturer.PrepareRemoteDesktopSession(ctx, src, 80)
		cancel()
	}
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		list = append(list, v)
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		v.forceKey.Store(true)
		s.pushDisplayListToViewer(v)
	}
	s.wakeCapture()
}

// SetApprovalChangeCallback registers an optional callback invoked immediately whenever the pending incoming
// connection approval queue changes (new request arrives, operator resolves, or request times out).
func (s *HostServer) SetApprovalChangeCallback(fn func()) {
	if s == nil {
		return
	}
	s.approvalsMu.Lock()
	s.onApprovalChange = fn
	s.approvalsMu.Unlock()
}

// SetViewerChangeCallback registers an optional callback invoked immediately whenever remote viewers
// connect, disconnect, or change input permissions.
func (s *HostServer) SetViewerChangeCallback(fn func()) {
	if s == nil {
		return
	}
	s.approvalsMu.Lock()
	s.onViewerChange = fn
	s.approvalsMu.Unlock()
}

func (s *HostServer) notifyViewerChange() {
	if s == nil {
		return
	}
	s.approvalsMu.Lock()
	fn := s.onViewerChange
	s.approvalsMu.Unlock()
	if fn != nil {
		go fn()
	}
}

// PendingApprovals returns all authenticated incoming connection requests currently awaiting local user approval.
func (s *HostServer) PendingApprovals() []PendingApproval {
	s.approvalsMu.Lock()
	out := make([]PendingApproval, 0, len(s.approvals))
	for _, slot := range s.approvals {
		out = append(out, slot.info)
	}
	s.approvalsMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ResolveApproval approves (`ApprovalFullControl` or `ApprovalViewOnly`) or rejects (`ApprovalReject`) a pending request.
func (s *HostServer) ResolveApproval(id uint64, decision ApprovalDecision) bool {
	s.approvalsMu.Lock()
	slot, ok := s.approvals[id]
	if ok {
		delete(s.approvals, id)
	}
	notifyApproval := s.onApprovalChange
	s.approvalsMu.Unlock()
	if !ok {
		return false
	}
	select {
	case slot.ch <- decision:
	default:
	}
	if notifyApproval != nil {
		go notifyApproval()
	}
	return true
}

// Viewers returns live snapshots of all currently connected remote viewers.
func (s *HostServer) Viewers() []ViewerSnapshot {
	s.viewersMu.RLock()
	out := make([]ViewerSnapshot, 0, len(s.viewers))
	for _, v := range s.viewers {
		if v.closed.Load() {
			continue
		}
		v.ctrlMu.RLock()
		qm := v.qualityMode
		fps := v.maxFPS
		v.ctrlMu.RUnlock()
		out = append(out, ViewerSnapshot{
			ID:             v.id,
			ClientName:     v.clientName,
			RemoteEndpoint: v.remoteEndpoint,
			ViaRelay:       v.viaRelay,
			TransportMode:  v.transportMode,
			ViewOnly:       !s.viewerCanInput(v),
			QualityMode:    qm,
			MaxFPS:         fps,
			RTTMillis:      float64(v.rttMicros.Load()) / 1000.0,
			SentFrames:     v.sentFrames.Load(),
			SentBytes:      v.sentBytes.Load(),
			ConnectedAt:    v.connectedAt,
		})
	}
	s.viewersMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// KickViewer immediately terminates a connected viewer session by ID.
func (s *HostServer) KickViewer(id uint64) bool {
	s.viewersMu.Lock()
	v, ok := s.viewers[id]
	if ok {
		delete(s.viewers, id)
	}
	s.viewersMu.Unlock()
	if !ok || v == nil {
		return false
	}
	v.closed.Store(true)
	v.closeAllShells()
	if v.encConn != nil {
		_ = v.encConn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		_ = v.encConn.WriteMessage(MsgDisconnect, []byte("disconnected by local host user"))
		_ = v.encConn.Close()
	}
	s.notifyViewerChange()
	return true
}

// DisconnectAllViewers immediately disconnects all currently connected remote viewers.
func (s *HostServer) DisconnectAllViewers() int {
	if s == nil {
		return 0
	}
	s.viewersMu.Lock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for id, v := range s.viewers {
		delete(s.viewers, id)
		if v != nil {
			list = append(list, v)
		}
	}
	s.viewersMu.Unlock()
	disconnected := 0
	for _, v := range list {
		if !v.closed.Swap(true) {
			disconnected++
		}
		v.closeAllShells()
		if v.encConn != nil {
			_ = v.encConn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = v.encConn.WriteMessage(MsgDisconnect, []byte("disconnected by local host user"))
			_ = v.encConn.Close()
		}
	}
	if len(list) > 0 {
		s.notifyViewerChange()
	}
	return disconnected
}

// BroadcastClipboard sends updated UTF-8 clipboard text over the E2EE channel to all connected viewers.
func (s *HostServer) BroadcastClipboard(text string) {
	text = sysfallback.StripTerminalControlAndANSI(text)
	if len(text) == 0 || len(text) > 2*1024*1024 {
		return
	}
	payload := []byte(text)
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		list = append(list, v)
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		_ = v.encConn.WriteMessage(MsgClipboard, payload)
	}
}

// Snapshot returns an atomic status and telemetry snapshot of the HostServer.
func (s *HostServer) Snapshot() HostSnapshot {
	s.mu.RLock()
	running := s.cancel != nil
	udpEnabled := s.udpLn != nil
	lanAddr := ""
	if s.lanResponder != nil {
		lanAddr = s.lanResponder.ListenAddr()
	}
	listen := s.listen
	cfg := s.cfg
	devID := s.deviceID
	s.mu.RUnlock()

	s.relayErrMu.RLock()
	rErr := s.relayErr
	s.relayErrMu.RUnlock()

	s.approvalsMu.Lock()
	pendCount := len(s.approvals)
	s.approvalsMu.Unlock()

	return HostSnapshot{
		Running:              running,
		ListenAddr:           listen,
		UDPEnabled:           udpEnabled,
		DeviceID:             devID,
		SourceDisplay:        cfg.SourceDisplay,
		QualityMode:          cfg.QualityMode,
		TargetFPS:            cfg.TargetFPS,
		AllowInput:           s.allowInput.Load(),
		AllowFiles:           s.allowFiles.Load(),
		AllowShell:           s.allowShell.Load(),
		RequireApproval:      s.requireApproval.Load(),
		AllowMultipleViewers: s.allowMultiViewers.Load(),
		SharedRootDir:        s.SharedRootDir(),
		RelayAddr:            cfg.RelayAddr,
		RelayConnected:       s.relayConnected.Load(),
		RelayError:           rErr,
		ActiveViewers:        s.activeViewers.Load(),
		PendingApprovals:     pendCount,
		TotalViewers:         s.totalViewers.Load(),
		TotalFrames:          s.totalFrames.Load(),
		TotalTXBytes:         s.totalTXBytes.Load(),
		LANDiscoveryAddr:     lanAddr,
		ProcessElevated:      IsCurrentProcessElevated(),
		UACHelperActive:      s.HasActiveUACHelper(),
		UIPIBlocked:          s.lastUIPIBlock.Load(),
		AutoConsoleHandoff:   s.autoConsoleHandoff.Load(),
		DesktopUnavailable:   s.isDesktopUnavailable(),
		DesktopIssueCode:     string(s.currentDesktopIssueCode()),
		DesktopDetail:        s.currentDesktopDetail(),
		LocalSystemActive:    IsRunningAsLocalSystem(),
		ServiceRunning:       QueryMyDeskWindowsServiceStatus().Running,
	}
}

// DirectURI formats a ready-to-share `mydesk://` direct LAN/VPN connection URI.
func (s *HostServer) DirectURI(preferredHost string) string {
	s.mu.RLock()
	listen := s.listen
	pw := s.cfg.AccessPassword
	s.mu.RUnlock()
	if listen == "" || strings.HasPrefix(listen, "relay://") {
		return ""
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	if preferredHost != "" {
		host = preferredHost
	} else if host == "" || host == "0.0.0.0" || host == "::" {
		host = detectPrimaryLANIP()
	}
	u := &url.URL{
		Scheme: "mydesk",
		User:   url.UserPassword("", pw),
		Host:   net.JoinHostPort(host, port),
	}
	return u.String()
}

// RelayURI formats a ready-to-share `mydesk://` Public NAT Relay connection URI by Device ID.
func (s *HostServer) RelayURI() string {
	s.mu.RLock()
	relay := strings.TrimSpace(s.cfg.RelayAddr)
	token := strings.TrimSpace(s.cfg.RelayToken)
	devID := s.deviceID
	pw := s.cfg.AccessPassword
	s.mu.RUnlock()
	if relay == "" || devID == "" {
		return ""
	}
	u := &url.URL{
		Scheme: "mydesk",
		User:   url.UserPassword("", pw),
		Host:   relay,
		Path:   "/" + devID,
	}
	if token != "" {
		q := u.Query()
		q.Set("relay_token", token)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (s *HostServer) setRelayError(msg string) {
	s.relayErrMu.Lock()
	s.relayErr = msg
	s.relayErrMu.Unlock()
}

func (s *HostServer) acceptLoop(ctx context.Context, ln net.Listener, defaultMode string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(5 * time.Second)
		}
		mode := defaultMode
		if uc, ok := conn.(*UDPStreamConn); ok && uc.TransportMode() != "" {
			mode = uc.TransportMode()
		}
		go s.serveConnWithTransport(ctx, conn, false, mode)
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr.String()); err == nil {
		return h
	}
	return addr.String()
}

func (s *HostServer) serveConn(ctx context.Context, rawConn net.Conn, viaRelay bool) {
	mode := TransportLANDirectTCP
	if viaRelay {
		mode = TransportTCPRelay
	}
	s.serveConnWithTransport(ctx, rawConn, viaRelay, mode)
}

func (s *HostServer) serveConnWithTransport(ctx context.Context, rawConn net.Conn, viaRelay bool, transportMode string) {
	defer func() {
		if recover() != nil && rawConn != nil {
			_ = rawConn.Close()
		}
	}()
	if transportMode == "" {
		if viaRelay {
			transportMode = TransportTCPRelay
		} else {
			transportMode = TransportLANDirectTCP
		}
	}
	remoteIP := "relay-global"
	if trc, ok := rawConn.(*taggedRelayConn); ok && trc.peerBucket != "" {
		remoteIP = trc.peerBucket
	} else if !viaRelay || transportMode == TransportUDPP2P {
		if ip := extractRemoteIP(rawConn.RemoteAddr()); ip != "" {
			remoteIP = ip
		}
	}
	s.mu.RLock()
	cfg := s.cfg
	devID := s.deviceID
	hostName := s.hostname
	s.mu.RUnlock()

	banner := ServerBanner{
		DeviceID:  devID,
		Hostname:  hostName,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		ProtoCaps: EffectiveServerProtoCaps(),
	}

	remoteEndpoint := "Relay"
	if !viaRelay && rawConn.RemoteAddr() != nil {
		remoteEndpoint = rawConn.RemoteAddr().String()
	}

	var approvedDecision ApprovalDecision
	hasApprovalDecision := false
	reservedSingleSlot := false
	releaseReservedSlot := func() {
		if reservedSingleSlot {
			reservedSingleSlot = false
			s.pendingHandshakes.Add(-1)
		}
	}
	defer releaseReservedSlot()

	rejectBusyFn := func() bool {
		if s.allowMultiViewers.Load() {
			return false
		}
		// Allow up to 150ms for a just-closed previous session (e.g. tab close / Reconnect) to finish tearing down.
		for attempt := 0; attempt < 15; attempt++ {
			if s.activeViewers.Load() == 0 && s.pendingHandshakes.CompareAndSwap(0, 1) {
				if s.activeViewers.Load() == 0 || s.allowMultiViewers.Load() {
					reservedSingleSlot = true
					return false
				}
				s.pendingHandshakes.Add(-1)
			}
			if s.allowMultiViewers.Load() {
				return false
			}
			time.Sleep(10 * time.Millisecond)
		}
		return !s.allowMultiViewers.Load() && (s.activeViewers.Load() >= 1 || s.pendingHandshakes.Load() >= 1)
	}

	computeApprovedPermMask := func(dec ApprovalDecision) uint8 {
		base := s.globalPermMask()
		switch dec {
		case ApprovalViewOnly:
			return 0
		case ApprovalControlOnly:
			return base | ServerInfoFlagInput
		case ApprovalControlAndFiles:
			return base | ServerInfoFlagInput | ServerInfoFlagFiles
		case ApprovalFullControl:
			if base == 0 {
				return ServerInfoFlagInput
			}
			return base
		default:
			return 0
		}
	}

	var approveGate func(ClientBanner) (bool, bool, bool, uint8)
	if s.requireApproval.Load() {
		approveGate = func(cb ClientBanner) (bool, bool, bool, uint8) {
			cName := sysfallback.SanitizePeerDisplayString(cb.ClientName, 64)
			if cName == "" {
				cName = "myterm"
			}
			reqID := s.nextApprovalID.Add(1)
			slot := &pendingApprovalSlot{
				info: PendingApproval{
					ID:             reqID,
					ClientName:     cName,
					RemoteEndpoint: remoteEndpoint,
					ViaRelay:       viaRelay,
					RequestedAt:    time.Now(),
				},
				ch: make(chan ApprovalDecision, 1),
			}
			s.approvalsMu.Lock()
			s.approvals[reqID] = slot
			notifyAdd := s.onApprovalChange
			s.approvalsMu.Unlock()
			if notifyAdd != nil {
				go notifyAdd()
			}
			defer func() {
				s.approvalsMu.Lock()
				_, existed := s.approvals[reqID]
				delete(s.approvals, reqID)
				notifyDel := s.onApprovalChange
				s.approvalsMu.Unlock()
				if existed && notifyDel != nil {
					go notifyDel()
				}
			}()

			select {
			case <-ctx.Done():
				return false, false, false, 0
			case dec := <-slot.ch:
				approvedDecision = dec
				hasApprovalDecision = true
				switch dec {
				case ApprovalFullControl, ApprovalControlOnly, ApprovalControlAndFiles:
					return true, false, false, computeApprovedPermMask(dec)
				case ApprovalViewOnly:
					return true, false, true, 0
				default:
					return false, false, false, 0
				}
			case <-time.After(30 * time.Second):
				return false, true, false, 0
			}
		}
	}

	encConn, outcome, err := PerformServerHandshakeWithPolicyV2(
		rawConn,
		banner,
		cfg.AccessPassword,
		s.globalPermMask(),
		int(s.lastW.Load()),
		int(s.lastH.Load()),
		ServerHandshakePolicy{
			IsRateLimited: func() bool { return s.limiter.isBlocked(remoteIP) },
			RejectBusy:    rejectBusyFn,
			Approve:       approveGate,
		},
	)
	if err != nil {
		if errors.Is(err, ErrAuthenticationFailed) {
			s.limiter.recordFailure(remoteIP)
		}
		if udpConn, isUDP := rawConn.(*UDPStreamConn); isUDP {
			udpConn.Flush(150 * time.Millisecond)
		}
		_ = rawConn.Close()
		return
	}
	s.limiter.reset(remoteIP)

	qMode := strings.ToLower(strings.TrimSpace(outcome.ClientBanner.QualityMode))
	if qMode == "" || (qMode == "auto" && strings.EqualFold(strings.TrimSpace(cfg.QualityMode), "lossless")) {
		qMode = strings.ToLower(strings.TrimSpace(cfg.QualityMode))
	}
	vFPS := outcome.ClientBanner.MaxFPS
	if vFPS <= 0 || vFPS > cfg.TargetFPS {
		vFPS = cfg.TargetFPS
	}

	cName := sysfallback.SanitizePeerDisplayString(outcome.ClientBanner.ClientName, 64)
	if cName == "" {
		cName = "myterm"
	}
	initMaxW, initMaxH, initResSpec := ParseResolutionSpec(outcome.ClientBanner.Resolution)
	vid := s.nextViewerID.Add(1)
	enc := NewFrameDeltaEncoder()
	enc.SetAllowCopyRect((outcome.NegotiatedCap & ProtoCapCopyRect) != 0)
	viewer := &hostViewer{
		id:               vid,
		clientName:       cName,
		remoteEndpoint:   remoteEndpoint,
		viaRelay:         viaRelay,
		transportMode:    transportMode,
		connectedAt:      time.Now(),
		protoCaps:        outcome.NegotiatedCap,
		encConn:          encConn,
		encoder:          enc,
		qualityMode:      qMode,
		maxFPS:           vFPS,
		streamResSpec:    initResSpec,
		maxWidth:         initMaxW,
		maxHeight:        initMaxH,
		encodeWakeCh:     make(chan struct{}, 1),
		txFrameCh:        make(chan []byte, 2),
		txCursorCh:       make(chan outboundCursorPacket, 16),
		allowOOBCursor:   (outcome.NegotiatedCap & ProtoCapOOBCursor) != 0,
		sentCursorShapes: make(map[uint64]struct{}, 16),
		workerSem:        make(chan struct{}, 16),
	}
	viewer.viewOnly.Store(outcome.ClientBanner.ViewOnly)
	if hasApprovalDecision && !outcome.ClientBanner.ViewOnly {
		switch approvedDecision {
		case ApprovalControlOnly:
			viewer.hasExplicitGrant.Store(true)
			viewer.explicitPermMask.Store(uint32(ServerInfoFlagInput))
		case ApprovalControlAndFiles:
			viewer.hasExplicitGrant.Store(true)
			viewer.explicitPermMask.Store(uint32(ServerInfoFlagInput | ServerInfoFlagFiles))
		case ApprovalFullControl:
			if s.globalPermMask() == 0 {
				viewer.hasExplicitGrant.Store(true)
				viewer.explicitPermMask.Store(uint32(ServerInfoFlagInput))
			}
		}
	}
	viewer.pendingHealAfterSeq.Store(-1)
	viewer.forceKey.Store(true)

	s.viewersMu.Lock()
	s.viewers[vid] = viewer
	s.viewersMu.Unlock()

	s.activeViewers.Add(1)
	releaseReservedSlot()
	s.totalViewers.Add(1)
	s.notifyViewerChange()

	// Immediately advertise full capability flags (Input, VFS Files, PTY Shell), monitors, and wake frame loop!
	s.pushServerInfoToViewer(viewer)
	s.pushDisplayListToViewer(viewer)
	s.pushHostStatusToViewer(viewer)
	s.wakeCapture()

	vCtx, vCancel := context.WithCancel(ctx)
	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		s.viewerEncodeLoop(vCtx, viewer)
	}()
	go func() {
		defer pipeWG.Done()
		s.viewerSendLoop(vCtx, viewer)
	}()

	defer func() {
		wasClosed := viewer.closed.Swap(true)
		vCancel()
		viewer.closeAllShells()
		s.viewersMu.Lock()
		delete(s.viewers, vid)
		s.viewersMu.Unlock()
		s.activeViewers.Add(-1)
		s.notifyViewerChange()
		if !wasClosed && ctx.Err() != nil {
			_ = encConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
			_ = encConn.WriteMessage(MsgDisconnect, []byte("remote host service stopped"))
			if cw, ok := encConn.raw.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = encConn.Close()
		pipeWG.Wait()
		if viewer.h264Enc != nil {
			_ = viewer.h264Enc.Close()
			viewer.h264Enc = nil
		}
		if rem := viewer.latestRawFrame.Swap(nil); rem != nil {
			rem.release()
		}
	}()

	s.viewerReadLoop(vCtx, viewer)
}

func (s *HostServer) viewerReadLoop(ctx context.Context, v *hostViewer) {
	for {
		if ctx.Err() != nil || v.closed.Load() {
			return
		}
		_ = v.encConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		msgType, payload, err := v.encConn.ReadMessage()
		if err != nil {
			return
		}

		switch msgType {
		case MsgFrameAck:
			if v.inFlight.Load() > 0 {
				v.inFlight.Add(-1)
			}
			if len(payload) >= 16 {
				ackSeq := binary.BigEndian.Uint64(payload[0:8])
				for {
					cur := v.lastAckedTxSeq.Load()
					if ackSeq <= cur || v.lastAckedTxSeq.CompareAndSwap(cur, ackSeq) {
						break
					}
				}
				sentNano := int64(binary.BigEndian.Uint64(payload[8:16]))
				if sentNano > 0 {
					rttUs := time.Since(time.Unix(0, sentNano)).Microseconds()
					if rttUs >= 0 {
						v.rttMicros.Store(rttUs)
					}
				}
				if len(payload) >= 17 && (payload[16]&ackFlagNeedTileHeal) != 0 {
					healFrom := int64(0)
					if len(payload) >= 25 {
						healFrom = int64(binary.BigEndian.Uint64(payload[17:25]))
					} else if ackSeq > 0 {
						healFrom = int64(ackSeq - 1)
					}
					for {
						old := v.pendingHealAfterSeq.Load()
						if (old >= 0 && old <= healFrom) || v.pendingHealAfterSeq.CompareAndSwap(old, healFrom) {
							break
						}
					}
					s.wakeCapture()
				}
			}
			v.wakeEncoder()

		case MsgForceKey:
			v.forceKey.Store(true)
			s.wakeCapture()

		case MsgPing:
			_ = v.encConn.WriteMessage(MsgPong, payload)

		case MsgPointer:
			if !s.viewerCanInput(v) || len(payload) < 5 {
				continue
			}
			x := int(int16(binary.BigEndian.Uint16(payload[0:2])))
			y := int(int16(binary.BigEndian.Uint16(payload[2:4])))
			sw := int(v.streamW.Load())
			sh := int(v.streamH.Load())
			pw := int(s.lastW.Load())
			ph := int(s.lastH.Load())
			if sw > 0 && sh > 0 && pw > 0 && ph > 0 && (sw != pw || sh != ph) {
				x, y = MapScaledPointerToPhysical(x, y, sw, sh, pw, ph)
			}
			mask := payload[4]
			s.injectPointer(x, y, mask)

		case MsgKey:
			if !s.viewerCanInput(v) || len(payload) < 7 {
				continue
			}
			keysym := binary.BigEndian.Uint32(payload[0:4])
			scancode := binary.BigEndian.Uint16(payload[4:6])
			down := payload[6] != 0
			s.injectKey(keysym, scancode, down)

		case MsgSpecialKey:
			if !s.viewerCanInput(v) || len(payload) == 0 {
				continue
			}
			s.injectSpecialCombo(strings.TrimSpace(string(payload)))

		case MsgClipboard:
			if !s.viewerCanInput(v) || len(payload) == 0 || len(payload) > 2*1024*1024 {
				continue
			}
			cleanClip := sysfallback.StripTerminalControlAndANSI(string(payload))
			if cleanClip == "" {
				continue
			}
			s.hostClipMu.Lock()
			s.lastWrittenClipText = cleanClip
			s.lastObservedClipText = cleanClip
			s.hostClipMu.Unlock()
			s.mu.RLock()
			inp := s.input
			s.mu.RUnlock()
			if inp != nil {
				_ = inp.SetClipboard(cleanClip)
			}

		case MsgControlUpdate:
			var upd ControlUpdatePayload
			if json.Unmarshal(payload, &upd) == nil {
				v.ctrlMu.Lock()
				switch strings.ToLower(strings.TrimSpace(upd.QualityMode)) {
				case "auto", "lossless", "balanced", "low_bandwidth":
					v.qualityMode = strings.ToLower(strings.TrimSpace(upd.QualityMode))
				}
				boostHostFPS := 0
				if upd.MaxFPS >= 4 && upd.MaxFPS <= 60 {
					v.maxFPS = upd.MaxFPS
					if upd.MaxFPS > int(s.targetFPS.Load()) && s.viewerCanInput(v) {
						boostHostFPS = upd.MaxFPS
					}
				}
				if strings.TrimSpace(upd.StreamResolution) != "" {
					mw, mh, mode := ParseResolutionSpec(upd.StreamResolution)
					v.streamResSpec = mode
					v.maxWidth = mw
					v.maxHeight = mh
					v.lastModeErr = ""
				}
				v.ctrlMu.Unlock()
				if boostHostFPS > 0 {
					s.SetTargetFPS(boostHostFPS)
				}

				hostResSwitched := false
				if strings.TrimSpace(upd.HostResolution) != "" {
					if !s.viewerCanInput(v) {
						v.ctrlMu.Lock()
						v.lastModeErr = "mydesk: input permission required to switch remote OS resolution"
						v.ctrlMu.Unlock()
					} else {
						hw, hh, _ := ParseResolutionSpec(upd.HostResolution)
						if hw >= 640 && hh >= 480 {
							if mErr := s.SwitchHostOSResolution(hw, hh); mErr != nil {
								v.ctrlMu.Lock()
								v.lastModeErr = mErr.Error()
								v.ctrlMu.Unlock()
							} else {
								v.ctrlMu.Lock()
								v.lastModeErr = ""
								v.streamResSpec = "native"
								v.maxWidth = 0
								v.maxHeight = 0
								v.ctrlMu.Unlock()
								hostResSwitched = true
							}
						}
					}
				}

				if strings.TrimSpace(upd.SourceDisplay) != "" && s.viewerCanInput(v) {
					s.SetSourceDisplay(upd.SourceDisplay)
				} else if !hostResSwitched {
					// Avoid forcing a monolithic full-screen keyframe spike on quality/FPS-only updates;
					// send the updated display list and let the next delta pass adapt smoothly.
					s.pushDisplayListToViewer(v)
					s.wakeCapture()
				}
			}

		case MsgVFSReq:
			cp := append([]byte(nil), payload...)
			v.dispatchBoundedTask(ctx, func() { s.handleVFSRequest(v, cp) })

		case MsgShellOpen:
			cp := append([]byte(nil), payload...)
			v.dispatchBoundedTask(ctx, func() { s.handleShellOpen(v, cp) })

		case MsgShellData:
			s.handleShellData(v, payload)

		case MsgShellResize:
			s.handleShellResize(v, payload)

		case MsgShellClose:
			s.handleShellClose(v, payload)

		case MsgShellExecReq:
			cp := append([]byte(nil), payload...)
			v.dispatchBoundedTask(ctx, func() { s.handleShellExec(v, cp) })

		case MsgClipFilesOffer:
			cp := append([]byte(nil), payload...)
			v.dispatchBoundedTask(ctx, func() { s.handleViewerClipFilesOffer(ctx, v, cp) })

		case MsgClipFilePullReq:
			cp := append([]byte(nil), payload...)
			v.dispatchBoundedTask(ctx, func() { s.handleViewerClipPullReq(v, cp) })

		case MsgClipFilePullResp:
			s.deliverViewerClipPullResp(v, payload)

		case MsgElevationReq:
			s.handleViewerElevationReq(v, payload)
		}
	}
}

var captureRGBAPool sync.Pool

func acquireCaptureRGBA(w, h int) *image.RGBA {
	if raw := captureRGBAPool.Get(); raw != nil {
		if img, ok := raw.(*image.RGBA); ok && img != nil && img.Rect.Min.X == 0 && img.Rect.Min.Y == 0 && img.Bounds().Dx() == w && img.Bounds().Dy() == h {
			return img
		}
	}
	return image.NewRGBA(image.Rect(0, 0, w, h))
}

type outboundCursorPacket struct {
	msgType uint8
	payload []byte
}

type capturedDesktopFrame struct {
	seq       uint64
	captureNs int64
	rgba      *image.RGBA
	jpgBytes  []byte
	moveHints []MotionHint
	w         int
	h         int
	refs      atomic.Int32
}

func (cf *capturedDesktopFrame) release() {
	if cf == nil {
		return
	}
	if cf.refs.Add(-1) == 0 && cf.rgba != nil {
		img := cf.rgba
		cf.rgba = nil
		captureRGBAPool.Put(img)
	}
}

func (v *hostViewer) wakeEncoder() {
	if v == nil || v.encodeWakeCh == nil {
		return
	}
	select {
	case v.encodeWakeCh <- struct{}{}:
	default:
	}
}

func (v *hostViewer) maxInFlightBudget() int32 {
	if v.viaRelay || v.transportMode == TransportTCPRelay {
		return 2
	}
	return 6
}

// Stage 1 of 3: Dedicated Screen Capture Producer.
// Captures physical desktop frames into a reference-counted pooled RGBA snapshot (zero data races with concurrent
// encoders and ZERO duplicate full-frame memcpy!) and publishes immutable `*capturedDesktopFrame` pointers into
// each viewer's `latestRawFrame` atomic latest-wins slot.
func (s *HostServer) captureBroadcastLoop(ctx context.Context) {
	beginHighResTimer()
	defer endHighResTimer()

	curFPS := int(s.targetFPS.Load())
	if curFPS <= 0 {
		s.mu.RLock()
		curFPS = s.cfg.TargetFPS
		s.mu.RUnlock()
	}
	if curFPS <= 0 {
		curFPS = 60
	}
	computeInterval := func(fps int) time.Duration {
		if fps <= 0 {
			fps = 60
		}
		d := time.Second / time.Duration(fps)
		if d < 12*time.Millisecond {
			d = 12 * time.Millisecond
		}
		return d
	}

	ticker := time.NewTicker(computeInterval(curFPS))
	defer ticker.Stop()

	var frameSeq uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wakeCaptureCh:
		case <-ticker.C:
		}

		if liveFPS := int(s.targetFPS.Load()); liveFPS > 0 && liveFPS != curFPS {
			curFPS = liveFPS
			ticker.Reset(computeInterval(curFPS))
		}

		if s.activeViewers.Load() <= 0 {
			continue
		}

		rawRGBA, jpgBytes, w, h, curFrame, moveHints, deskUnchanged, err := s.grabSingleFrameEx()
		if err != nil {
			streak := s.consecCapErrs.Add(1)
			st := s.probeSessionState()
			// 1. Auto-Self-Heal disconnected Windows RDP (3389) session by handing off to local Console (`tscon /dest:console`)
			if s.autoConsoleHandoff.Load() && (st.IsDisconnected || (st.Supported && st.IsRDPSession && streak == 1)) {
				nowMs := time.Now().UnixMilli()
				lastMs := s.lastHandoffUnixMs.Load()
				if nowMs-lastMs >= 8000 && s.lastHandoffUnixMs.CompareAndSwap(lastMs, nowMs) {
					if hErr := s.AttemptConsoleSessionHandoff(); hErr == nil {
						rawRGBA, jpgBytes, w, h, curFrame, moveHints, deskUnchanged, err = s.grabSingleFrameEx()
					}
				}
			}
			if err != nil {
				code, dState, headline, subline, hintline := classifyDesktopCaptureUnavailable(st, err)
				changed := s.setDesktopDiagnosticState(code, dState, err.Error())
				if changed {
					s.broadcastHostStatus("")
				}
				// Emit a crisp 1280x720 diagnostic RGBA frame immediately on transition and once per ~45 ticks (~0.75s)
				// so viewers never stall at 800x480 0 FPS "WAITING FOR FRAMEBUFFER" and newly joined viewers see the notice immediately.
				if !changed && streak > 2 && (streak%45) != 0 {
					continue
				}
				rawRGBA = RenderDiagnosticDesktopFrame(code, headline, subline, hintline)
				jpgBytes = nil
				w, h = rawRGBA.Bounds().Dx(), rawRGBA.Bounds().Dy()
				curFrame = nil
				moveHints = nil
				deskUnchanged = false
			}
		}
		if err == nil {
			s.consecCapErrs.Store(0)
			if s.clearDesktopDiagnosticState() {
				s.viewersMu.RLock()
				for _, v := range s.viewers {
					if !v.closed.Load() {
						v.forceKey.Store(true)
					}
				}
				s.viewersMu.RUnlock()
				s.broadcastHostStatus("")
			}
		}
		if w > 0 && h > 0 {
			prevW := s.lastW.Swap(int32(w))
			prevH := s.lastH.Swap(int32(h))
			if prevW != int32(w) || prevH != int32(h) {
				s.broadcastDisplayList()
			}
		}
		if curFrame != nil {
			s.broadcastCursorToViewers(curFrame, w, h)
		}

		var reusedSnap *capturedDesktopFrame
		if deskUnchanged {
			needKey := false
			nowUnchangedNs := time.Now().UnixNano()
			s.viewersMu.RLock()
			for _, v := range s.viewers {
				if !v.closed.Load() {
					if v.forceKey.Load() || v.pendingHealAfterSeq.Load() >= 0 ||
						(v.encConn.MediaPlaneActive() && v.txEncodeSeq.Load() > v.lastAckedTxSeq.Load() && nowUnchangedNs-v.lastSendNs.Load() >= int64(45*time.Millisecond)) {
						needKey = true
						break
					}
				}
			}
			s.viewersMu.RUnlock()
			if !needKey {
				// DXGI reported 0 desktop pixel changes: out-of-band cursor already dispatched -> 0% CPU & 0 video bytes!
				continue
			}
			if rawRGBA == nil && len(jpgBytes) == 0 {
				s.lastCapMu.Lock()
				if s.lastCapturedSnap != nil {
					s.lastCapturedSnap.refs.Add(1)
					reusedSnap = s.lastCapturedSnap
				}
				s.lastCapMu.Unlock()
			}
		}

		var snap *capturedDesktopFrame
		if reusedSnap != nil {
			snap = reusedSnap
		} else {
			if rawRGBA == nil && len(jpgBytes) == 0 {
				continue
			}
			// Clone rawRGBA once into a reference-counted pooled RGBA buffer so OS/custom capturers and Stage 2
			// multi-core encoders never read/write the same backing pixels concurrently.
			var safeRGBA *image.RGBA
			if rawRGBA != nil {
				rb := rawRGBA.Bounds()
				rw, rh := rb.Dx(), rb.Dy()
				dstSlot := acquireCaptureRGBA(rw, rh)
				if rawRGBA.Stride == dstSlot.Stride && rb.Min.X == 0 && rb.Min.Y == 0 {
					copy(dstSlot.Pix, rawRGBA.Pix)
				} else {
					rowBytes := rw * 4
					for ry := 0; ry < rh; ry++ {
						sOff := (rb.Min.Y+ry-rawRGBA.Rect.Min.Y)*rawRGBA.Stride + (rb.Min.X-rawRGBA.Rect.Min.X)*4
						dOff := ry * dstSlot.Stride
						copy(dstSlot.Pix[dOff:dOff+rowBytes], rawRGBA.Pix[sOff:sOff+rowBytes])
					}
				}
				safeRGBA = dstSlot
				w, h = rw, rh
			}

			var safeJPEG []byte
			if len(jpgBytes) > 0 {
				safeJPEG = make([]byte, len(jpgBytes))
				copy(safeJPEG, jpgBytes)
			}

			nowNs := time.Now().UnixNano()
			frameSeq++

			snap = &capturedDesktopFrame{
				seq:       frameSeq,
				captureNs: nowNs,
				rgba:      safeRGBA,
				jpgBytes:  safeJPEG,
				moveHints: moveHints,
				w:         w,
				h:         h,
			}
			// Ref 1: local loop scope; Ref 2: s.lastCapturedSnap zero-copy retention for DXGI unchanged keyframe replay.
			snap.refs.Store(2)
			s.lastCapMu.Lock()
			oldSnap := s.lastCapturedSnap
			s.lastCapturedSnap = snap
			s.lastCapMu.Unlock()
			if oldSnap != nil {
				oldSnap.release()
			}
		}

		s.viewersMu.RLock()
		for _, v := range s.viewers {
			if !v.closed.Load() {
				snap.refs.Add(1)
				if prev := v.latestRawFrame.Swap(snap); prev != nil {
					prev.release()
				}
				v.wakeEncoder()
			}
		}
		s.viewersMu.RUnlock()
		snap.release()
	}
}

// Stage 2 of 3: Per-Viewer Multi-Core Encoder Worker.
// Pulls the latest unencoded frame (automatically skipping superseded intermediate frames so latency never accumulates),
// enforces zero server-side upscaling, encodes dirty tiles in parallel, and hands ordered packets to Stage 3.
func (s *HostServer) viewerEncodeLoop(ctx context.Context, v *hostViewer) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-v.encodeWakeCh:
		}

		for {
			if ctx.Err() != nil || v.closed.Load() {
				return
			}
			forceKey := v.forceKey.Load()
			inFlight := int64(v.txEncodeSeq.Load()) - int64(v.lastAckedTxSeq.Load())
			if inFlight < 0 {
				inFlight = 0
			}
			if inFlight > 0 && v.encConn.MediaPlaneActive() {
				stallLimitNs := int64(45 * time.Millisecond)
				if rttUs := v.rttMicros.Load(); rttUs > 0 {
					if cand := rttUs * 2500; cand > stallLimitNs && cand < int64(250*time.Millisecond) {
						stallLimitNs = cand
					}
				}
				if (time.Now().UnixNano() - v.lastSendNs.Load()) >= stallLimitNs {
					healTarget := int64(v.lastAckedTxSeq.Load())
					for {
						old := v.pendingHealAfterSeq.Load()
						if (old >= 0 && old <= healTarget) || v.pendingHealAfterSeq.CompareAndSwap(old, healTarget) {
							break
						}
					}
				} else if !forceKey && inFlight >= int64(v.maxInFlightBudget()) {
					break
				}
			} else if !forceKey && inFlight >= int64(v.maxInFlightBudget()) {
				break
			}

			v.ctrlMu.RLock()
			vMaxFPS := v.maxFPS
			vQualMode := v.qualityMode
			vMaxW := v.maxWidth
			vMaxH := v.maxHeight
			v.ctrlMu.RUnlock()

			hostFPS := int(s.targetFPS.Load())
			if hostFPS <= 0 {
				hostFPS = 60
			}
			nowNs := time.Now().UnixNano()
			if !forceKey && vMaxFPS > 0 && vMaxFPS < hostFPS {
				minGapNs := int64(time.Second) / int64(vMaxFPS)
				if elapsed := nowNs - v.lastSendNs.Load(); elapsed < minGapNs*90/100 {
					waitDur := time.Duration(minGapNs*92/100 - elapsed)
					if waitDur > 1*time.Millisecond && waitDur < 250*time.Millisecond {
						timer := time.NewTimer(waitDur)
						select {
						case <-ctx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}
				}
			}

			cf := v.latestRawFrame.Swap(nil)
			if cf == nil {
				break
			}
			frameStartNs := time.Now().UnixNano()
			forceKey = v.forceKey.Swap(false)

			jQual := 72
			if vQualMode == "low_bandwidth" {
				jQual = 50
			} else if vQualMode == "lossless" {
				jQual = 92
			}

			encRGBA := cf.rgba
			encJPEG := cf.jpgBytes
			encW, encH := cf.w, cf.h

			// Strictly forbid server-side upscaling (`allowUpscale = false`): never burn host CPU or 2.25x bandwidth
			// upscaling a smaller physical desktop (e.g. 1280x720 -> 1920x1080); viewer GPU scales zero-cost locally!
			if vMaxW > 0 && vMaxH > 0 && cf.w > 0 && cf.h > 0 {
				dstW, dstH := ComputeStreamDimensionsForMode(cf.w, cf.h, vMaxW, vMaxH, false)
				if dstW > 0 && dstH > 0 && (dstW != cf.w || dstH != cf.h) {
					if encRGBA == nil && len(encJPEG) > 0 {
						if img, dErr := decodeJPEGFromBytes(encJPEG); dErr == nil {
							encRGBA = toRGBAImage(img)
						}
					}
					if encRGBA != nil {
						v.scaleScratch = ScaleRGBAInto(v.scaleScratch, encRGBA, dstW, dstH)
						encRGBA = v.scaleScratch
						encJPEG = nil
						encW, encH = dstW, dstH
					}
				}
			}

			prevSW := int(v.streamW.Swap(int32(encW)))
			prevSH := int(v.streamH.Swap(int32(encH)))
			if prevSW != encW || prevSH != encH {
				forceKey = true
				s.pushServerInfoToViewer(v)
			}

			hints := cf.moveHints
			if len(hints) > 0 && cf.w > 0 && cf.h > 0 && (encW != cf.w || encH != cf.h) {
				scaled := make([]MotionHint, 0, len(hints))
				for _, mh := range hints {
					srcX := (mh.Src.X*encW + cf.w/2) / cf.w
					srcY := (mh.Src.Y*encH + cf.h/2) / cf.h
					dx0 := (mh.Dst.Min.X*encW + cf.w/2) / cf.w
					dy0 := (mh.Dst.Min.Y*encH + cf.h/2) / cf.h
					dx1 := (mh.Dst.Max.X*encW + cf.w/2) / cf.w
					dy1 := (mh.Dst.Max.Y*encH + cf.h/2) / cf.h
					if dx1 > dx0 && dy1 > dy0 {
						scaled = append(scaled, MotionHint{Src: image.Pt(srcX, srcY), Dst: image.Rect(dx0, dy0, dx1, dy1)})
					}
				}
				hints = scaled
			}

			healSeq := v.pendingHealAfterSeq.Swap(-1)
			if healSeq == 0 {
				forceKey = true
			}
			canH264 := (v.protoCaps&ProtoCapH264YUV) != 0 && vQualMode != "lossless" && encW >= 480 && encH >= 360 && encW%2 == 0 && encH%2 == 0
			if canH264 && encRGBA == nil && len(encJPEG) > 0 {
				if img, dErr := decodeJPEGFromBytes(encJPEG); dErr == nil {
					encRGBA = toRGBAImage(img)
				}
			}
			wantH264 := false
			if canH264 && encRGBA != nil {
				if vQualMode == "balanced" || vQualMode == "low_bandwidth" {
					wantH264 = true
				} else {
					// Adaptive Hybrid ("auto"): engage H.264 + NV12 on bulk motion (>=12.5% dirty tiles),
					// and automatically snap back to razor-sharp 4:4:4 lossless once stationary for 2 ticks.
					if v.h264WasActive {
						if healSeq < 0 && !forceKey && v.h264PrevRGBA != nil && rgbaEqualsPrevFast(encRGBA, v.h264PrevRGBA) {
							v.h264IdleTicks++
							if v.h264IdleTicks >= 2 {
								wantH264 = false
								v.h264IdleTicks = 0
							} else {
								cf.release()
								continue
							}
						} else {
							v.h264IdleTicks = 0
							wantH264 = true
						}
					} else if v.encoder != nil && v.encoder.hasPrevPixels && v.encoder.prevRGBA != nil {
						chTiles, totTiles := countChangedTilesFast(encRGBA, v.encoder.prevRGBA)
						if totTiles > 0 && chTiles*8 >= totTiles {
							wantH264 = true
							v.h264IdleTicks = 0
						}
					}
				}
			}

			var patch []byte
			var dirty int
			var encErr error
			usedH264 := false

			if wantH264 && encRGBA != nil {
				effFPS := vMaxFPS
				if effFPS <= 0 {
					effFPS = hostFPS
				}
				targetBps := ComputeTargetH264Bitrate(encW, encH, effFPS, vQualMode)
				if v.h264Enc == nil || v.h264EncW != encW || v.h264EncH != encH {
					if v.h264Enc != nil {
						_ = v.h264Enc.Close()
						v.h264Enc = nil
					}
					if ne, nErr := NewH264VideoEncoder(encW, encH, effFPS, targetBps); nErr == nil && ne != nil {
						v.h264Enc = ne
						v.h264EncW = encW
						v.h264EncH = encH
						v.h264PrevRGBA = nil
						forceKey = true
					}
				}
				if v.h264Enc != nil {
					needIDR := forceKey || !v.h264WasActive || healSeq >= 0
					if !needIDR && v.h264PrevRGBA != nil && rgbaEqualsPrevFast(encRGBA, v.h264PrevRGBA) {
						cf.release()
						continue
					}
					au, isIDR, hErr := v.h264Enc.EncodeRGBA(encRGBA, needIDR, targetBps)
					if hErr == nil && len(au) > 0 {
						if v.h264PrevRGBA == nil || v.h264PrevRGBA.Bounds().Dx() != encW || v.h264PrevRGBA.Bounds().Dy() != encH {
							v.h264PrevRGBA = image.NewRGBA(image.Rect(0, 0, encW, encH))
						}
						rb := encRGBA.Bounds()
						if encRGBA.Stride == v.h264PrevRGBA.Stride && rb.Min.X == 0 && rb.Min.Y == 0 {
							copy(v.h264PrevRGBA.Pix, encRGBA.Pix)
						} else {
							rowBytes := encW * 4
							for ry := 0; ry < encH; ry++ {
								sOff := (rb.Min.Y+ry-encRGBA.Rect.Min.Y)*encRGBA.Stride + (rb.Min.X-encRGBA.Rect.Min.X)*4
								copy(v.h264PrevRGBA.Pix[ry*v.h264PrevRGBA.Stride:ry*v.h264PrevRGBA.Stride+rowBytes], encRGBA.Pix[sOff:sOff+rowBytes])
							}
						}
						v.h264WasActive = true
						usedH264 = true
						dirty = 1
						patch = make([]byte, 7+len(au))
						flags := frameFlagH264AU
						if isIDR {
							flags |= frameFlagKeyframe
						}
						if healSeq >= 0 {
							flags |= frameFlagHealed
						}
						patch[0] = flags
						binary.BigEndian.PutUint16(patch[1:3], uint16(encW))
						binary.BigEndian.PutUint16(patch[3:5], uint16(encH))
						binary.BigEndian.PutUint16(patch[5:7], uint16(YUVMatrixBT709)<<1)
						copy(patch[7:], au)
					} else if hErr != nil {
						_ = v.h264Enc.Close()
						v.h264Enc = nil
						v.h264WasActive = false
						forceKey = true
					}
				}
			}

			if !usedH264 {
				if v.h264WasActive {
					v.h264WasActive = false
					forceKey = true
					v.encoder.Reset()
				}
				if healSeq > 0 {
					v.encoder.MarkTilesUnackedAfter(uint64(healSeq))
				}
				nextTxSeq := v.txEncodeSeq.Load() + 1
				v.encoder.SetNextFrameSeq(nextTxSeq)
				patch, dirty, _, encErr = v.encoder.EncodeWithHints(encRGBA, encJPEG, encW, encH, forceKey, vQualMode, jQual, hints)
				if healSeq >= 0 && len(patch) > 0 {
					patch[0] |= frameFlagHealed
				}
			}
			cf.release()
			if encErr != nil || len(patch) == 0 || dirty == 0 {
				continue
			}

			txSeq := v.txEncodeSeq.Add(1)
			sendNs := time.Now().UnixNano()
			wire := make([]byte, 16+len(patch))
			binary.BigEndian.PutUint64(wire[0:8], txSeq)
			binary.BigEndian.PutUint64(wire[8:16], uint64(sendNs))
			copy(wire[16:], patch)

			v.inFlight.Add(1)
			v.lastSendNs.Store(frameStartNs)

			select {
			case v.txFrameCh <- wire:
			case <-ctx.Done():
				return
			}
		}
	}
}

// Stage 3 of 3: Dedicated Async Network Transmit Worker.
// Encrypts (`AES-256-GCM` / `ChaCha20-Poly1305`) and streams encoded frame records over MUDP/TCP concurrently while
// Stage 1 captures and Stage 2 encodes subsequent frames.
func (s *HostServer) viewerSendLoop(ctx context.Context, v *hostViewer) {
	sendCursor := func(pkt outboundCursorPacket) bool {
		if len(pkt.payload) == 0 || v.closed.Load() {
			return false
		}
		_ = v.encConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if wErr := v.encConn.WriteMessage(pkt.msgType, pkt.payload); wErr != nil {
			v.closed.Store(true)
			_ = v.encConn.Close()
			return false
		}
		_ = v.encConn.SetWriteDeadline(time.Time{})
		v.sentBytes.Add(uint64(len(pkt.payload)))
		s.totalTXBytes.Add(uint64(len(pkt.payload)))
		return true
	}

	for {
		// Priority-drain out-of-band hardware cursor packets ahead of queued video frames
		select {
		case <-ctx.Done():
			return
		case cp := <-v.txCursorCh:
			if !sendCursor(cp) {
				return
			}
			continue
		default:
		}

		select {
		case <-ctx.Done():
			return
		case cp := <-v.txCursorCh:
			if !sendCursor(cp) {
				return
			}
		case wire := <-v.txFrameCh:
			if len(wire) == 0 || v.closed.Load() {
				return
			}
			if v.encConn.MediaPlaneActive() {
				isKey := len(wire) > 16 && (wire[16]&frameFlagKeyframe) != 0
				if _, mErr := v.encConn.SendMediaFrameDatagrams(isKey, wire); mErr == nil {
					v.sentFrames.Add(1)
					v.sentBytes.Add(uint64(len(wire)))
					s.totalFrames.Add(1)
					s.totalTXBytes.Add(uint64(len(wire)))
					continue
				}
			}
			_ = v.encConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if wErr := v.encConn.WriteMessage(MsgFramePatch, wire); wErr != nil {
				v.closed.Store(true)
				_ = v.encConn.Close()
				return
			}
			_ = v.encConn.SetWriteDeadline(time.Time{})

			v.sentFrames.Add(1)
			v.sentBytes.Add(uint64(len(wire)))
			s.totalFrames.Add(1)
			s.totalTXBytes.Add(uint64(len(wire)))
		}
	}
}

func (s *HostServer) activeCaptureBackend() string {
	if v := s.captureBackend.Load(); v != nil {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

func (s *HostServer) broadcastCursorToViewers(cur *HardwareCursor, physW, physH int) {
	if cur == nil {
		return
	}
	if physW <= 0 {
		physW = int(s.lastW.Load())
	}
	if physH <= 0 {
		physH = int(s.lastH.Load())
	}

	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		if !v.closed.Load() {
			list = append(list, v)
		}
	}
	s.viewersMu.RUnlock()

	for _, v := range list {
		if !v.allowOOBCursor {
			continue
		}
		cx, cy := cur.X, cur.Y
		sw := int(v.streamW.Load())
		sh := int(v.streamH.Load())
		if sw > 0 && sh > 0 && physW > 0 && physH > 0 && (sw != physW || sh != physH) {
			cx = (cx*sw + physW/2) / physW
			cy = (cy*sh + physH/2) / physH
		}

		v.cursorMu.Lock()
		var shapePkt []byte
		if cur.Visible && cur.ShapeID != 0 && cur.RGBA != nil {
			if _, sent := v.sentCursorShapes[cur.ShapeID]; !sent {
				if encoded, err := EncodeCursorShapePayload(cur.ShapeID, cur.HotX, cur.HotY, cur.RGBA); err == nil {
					if len(v.sentCursorShapes) >= 64 {
						clear(v.sentCursorShapes)
					}
					v.sentCursorShapes[cur.ShapeID] = struct{}{}
					shapePkt = encoded
				}
			}
		}
		posArr := EncodeCursorPosPayload(cur.Visible, cx, cy, cur.ShapeID)
		posChanged := !v.hasLastCurPos || v.lastCurPos != posArr
		if posChanged {
			v.lastCurPos = posArr
			v.hasLastCurPos = true
		}
		v.cursorMu.Unlock()

		if len(shapePkt) > 0 {
			select {
			case v.txCursorCh <- outboundCursorPacket{msgType: MsgCursorShape, payload: shapePkt}:
			default:
			}
		}
		if posChanged {
			posCopy := make([]byte, len(posArr))
			copy(posCopy, posArr[:])
			select {
			case v.txCursorCh <- outboundCursorPacket{msgType: MsgCursorPos, payload: posCopy}:
			default:
			}
		}
	}
}

func (s *HostServer) grabSingleFrame() (rgba *image.RGBA, jpegBytes []byte, width, height int, err error) {
	rgba, jpegBytes, width, height, _, _, _, err = s.grabSingleFrameEx()
	return rgba, jpegBytes, width, height, err
}

func (s *HostServer) grabSingleFrameEx() (
	rgba *image.RGBA,
	jpegBytes []byte,
	width, height int,
	cursor *HardwareCursor,
	moveHints []MotionHint,
	unchanged bool,
	err error,
) {
	defer func() {
		if r := recover(); r != nil {
			rgba = nil
			jpegBytes = nil
			unchanged = false
			err = fmt.Errorf("mydesk capture panic recovered: %v", r)
		}
	}()
	s.mu.RLock()
	custom := s.cfg.CustomCapturer
	customCur := s.cfg.CustomCursorCapturer
	customMoves := s.cfg.CustomMoveHints
	srcMode := s.cfg.SourceDisplay
	qMode := s.cfg.QualityMode
	s.mu.RUnlock()

	if custom != nil || customCur != nil {
		if customCur != nil {
			cursor, unchanged = customCur()
		}
		if customMoves != nil {
			moveHints = customMoves()
		}
		if unchanged {
			w := int(s.lastW.Load())
			h := int(s.lastH.Load())
			return nil, nil, w, h, cursor, moveHints, true, nil
		}
		if custom != nil {
			rgba, jpegBytes, width, height, err = custom()
			s.mu.RLock()
			customLogFn := s.cfg.CustomLogicalSize
			inp := s.input
			s.mu.RUnlock()
			if customLogFn != nil {
				lw, lh := customLogFn()
				if lw > 0 && lh > 0 {
					prevLW := s.lastLogicalW.Swap(int32(lw))
					prevLH := s.lastLogicalH.Swap(int32(lh))
					if ga, ok := inp.(CaptureGeometryAwareInjector); ok && ga != nil && width > 0 && height > 0 {
						ga.SetCaptureGeometry(0, 0, lw, lh, width, height)
					}
					if prevLW != int32(lw) || prevLH != int32(lh) {
						s.broadcastDisplayList()
					}
				}
			}
			return rgba, jpegBytes, width, height, cursor, moveHints, false, err
		}
	}
	if s.capturer == nil {
		return nil, nil, 0, 0, nil, nil, false, errors.New("mydesk: screen capturer not initialized")
	}
	qual := 80
	if qMode == "low_bandwidth" {
		qual = 60
	} else if qMode == "lossless" {
		qual = 92
	}
	res, cErr := s.capturer.CaptureDesktopEx(srcMode, qual, true)
	if cErr == nil {
		needPushDL := false
		if res.LogicalBounds.Dx() > 0 && res.LogicalBounds.Dy() > 0 {
			prevLW := s.lastLogicalW.Swap(int32(res.LogicalBounds.Dx()))
			prevLH := s.lastLogicalH.Swap(int32(res.LogicalBounds.Dy()))
			if prevLW != int32(res.LogicalBounds.Dx()) || prevLH != int32(res.LogicalBounds.Dy()) {
				needPushDL = true
			}
		}
		if res.Backend != "" && res.Backend != s.activeCaptureBackend() {
			s.captureBackend.Store(res.Backend)
			needPushDL = true
		}
		if needPushDL {
			s.broadcastDisplayList()
		}
		s.mu.RLock()
		inp := s.input
		s.mu.RUnlock()
		if ga, ok := inp.(CaptureGeometryAwareInjector); ok && ga != nil {
			ga.SetCaptureGeometry(
				res.Origin.X, res.Origin.Y,
				res.LogicalBounds.Dx(), res.LogicalBounds.Dy(),
				res.Width, res.Height,
			)
		} else if oa, ok := inp.(OriginAwareInjector); ok && oa != nil {
			oa.SetCaptureOrigin(res.Origin.X, res.Origin.Y)
		}
		if uacP := s.activeUACProxy(); uacP != nil {
			uacP.SetCaptureOrigin(res.Origin.X, res.Origin.Y)
		}
		if res.Cursor != nil {
			cursor = &HardwareCursor{
				Visible: res.Cursor.Visible,
				X:       res.Cursor.X,
				Y:       res.Cursor.Y,
				HotX:    res.Cursor.HotX,
				HotY:    res.Cursor.HotY,
				ShapeID: res.Cursor.ShapeID,
				RGBA:    res.Cursor.RGBA,
			}
		}
		if len(res.MoveRects) > 0 {
			moveHints = make([]MotionHint, len(res.MoveRects))
			for i, mr := range res.MoveRects {
				moveHints[i] = MotionHint{Src: mr.Src, Dst: mr.Dst}
			}
		}
	}
	return res.RGBA, res.JPEG, res.Width, res.Height, cursor, moveHints, res.Unchanged, cErr
}

func detectPrimaryLANIP() string {
	conn, err := net.DialTimeout("udp", "1.1.1.1:80", 300*time.Millisecond)
	if err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && !ua.IP.IsLoopback() {
			return ua.IP.String()
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil && !ipnet.IP.IsLoopback() {
				if v4 := ipnet.IP.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func (s *HostServer) activeUACProxy() *UACHelperProxy {
	s.uacProxyMu.RLock()
	p := s.uacProxy
	s.uacProxyMu.RUnlock()
	if p != nil && p.IsActive() {
		return p
	}
	return nil
}

// HasActiveUACHelper reports whether an elevated `--mydesk-uac-agent` helper process is currently attached.
func (s *HostServer) HasActiveUACHelper() bool {
	return s.activeUACProxy() != nil
}

// HasHighIntegrityInput reports whether mouse and keyboard events can control High-Integrity Windows surfaces (`Taskmgr.exe`).
func (s *HostServer) HasHighIntegrityInput() bool {
	return IsCurrentProcessElevated() || s.HasActiveUACHelper()
}

func (s *HostServer) injectPointer(x, y int, mask uint8) {
	if uacP := s.activeUACProxy(); uacP != nil {
		if err := uacP.MoveAndButton(x, y, mask); err == nil {
			if s.lastUIPIBlock.Swap(false) {
				s.broadcastHostStatus("")
			}
			return
		}
	}
	s.mu.RLock()
	inp := s.input
	s.mu.RUnlock()
	if inp != nil {
		_ = inp.MoveAndButton(x, y, mask)
		s.checkInjectorUIPI(inp)
	}
}

func (s *HostServer) injectKey(keysym uint32, scancode uint16, down bool) {
	if uacP := s.activeUACProxy(); uacP != nil {
		if err := uacP.Key(keysym, scancode, down); err == nil {
			if s.lastUIPIBlock.Swap(false) {
				s.broadcastHostStatus("")
			}
			return
		}
	}
	s.mu.RLock()
	inp := s.input
	s.mu.RUnlock()
	if inp != nil {
		_ = inp.Key(keysym, scancode, down)
		s.checkInjectorUIPI(inp)
	}
}

func (s *HostServer) injectSpecialCombo(combo string) {
	if uacP := s.activeUACProxy(); uacP != nil {
		if err := uacP.SpecialCombo(combo); err == nil {
			return
		}
	}
	s.mu.RLock()
	inp := s.input
	s.mu.RUnlock()
	if inp != nil {
		_ = inp.SpecialCombo(combo)
		s.checkInjectorUIPI(inp)
	}
}

func (s *HostServer) checkInjectorUIPI(inp InputInjector) {
	if ua, ok := inp.(UIPIAwareInjector); ok && ua != nil && ua.WasBlockedByUIPI() {
		if !s.lastUIPIBlock.Swap(true) {
			_, fgTitle := s.probeUIPIState()
			s.broadcastHostStatus(fgTitle)
		}
	}
}

func (s *HostServer) probeUIPIState() (bool, string) {
	if s.HasHighIntegrityInput() {
		return false, ""
	}
	s.mu.RLock()
	probe := s.cfg.CustomUIPIProbe
	s.mu.RUnlock()
	if probe != nil {
		return probe()
	}
	return DetectForegroundUIPIBlock()
}

func (s *HostServer) probeMacPermDenied() (screenDenied, accessDenied bool) {
	s.mu.RLock()
	customFn := s.cfg.CustomMacPermissionStatus
	hasCustomCap := s.cfg.CustomCapturer != nil
	hasCustomInp := s.cfg.CustomInput != nil
	s.mu.RUnlock()
	var st MacPermissionStatus
	if customFn != nil {
		st = customFn()
	} else if runtime.GOOS == "darwin" {
		st = QueryMacPermissionStatus()
		if hasCustomCap {
			st.ScreenRecordingGranted = true
		}
		if hasCustomInp {
			st.AccessibilityGranted = true
		}
	} else {
		return false, false
	}
	if !st.Supported {
		return false, false
	}
	screenDenied = !st.ScreenRecordingGranted
	accessDenied = s.allowInput.Load() && !st.AccessibilityGranted
	return screenDenied, accessDenied
}

// uipiPermissionWatcherLoop polls UIPI / macOS permission state asynchronously every 1.5 s
// so synchronous OS probes never stall the real-time capture loop.
func (s *HostServer) uipiPermissionWatcherLoop(ctx context.Context) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.activeViewers.Load() > 0 && s.allowInput.Load() {
				s.refreshUIPIStatusIfChanged()
			}
		}
	}
}

func (s *HostServer) refreshUIPIStatusIfChanged() {
	blocked, title := s.probeUIPIState()
	prev := s.lastUIPIBlock.Swap(blocked)
	macScDenied, macAxDenied := s.probeMacPermDenied()
	prevSc := s.lastMacScreenDenied.Swap(macScDenied)
	prevAx := s.lastMacAccessDenied.Swap(macAxDenied)
	if prev != blocked || prevSc != macScDenied || prevAx != macAxDenied {
		s.broadcastHostStatus(title)
	}
}

func (s *HostServer) buildHostStatusPayload(fgTitle string) HostStatusPayload {
	uacOn := s.HasActiveUACHelper()
	elev := IsCurrentProcessElevated()
	isSys := IsRunningAsLocalSystem()
	blocked := s.lastUIPIBlock.Load() && !uacOn && !elev && !isSys
	svcSt := QueryMyDeskWindowsServiceStatus()
	s.deskDiagMu.RLock()
	unavail := s.deskUnavailable
	code := string(s.deskIssueCode)
	dState := s.deskState
	detail := s.deskDetail
	s.deskDiagMu.RUnlock()

	s.mu.RLock()
	hasCustomHandoff := s.cfg.CustomConsoleHandoff != nil
	s.mu.RUnlock()
	canHandoff := runtime.GOOS == "windows" || hasCustomHandoff
	macScDenied, macAxDenied := s.probeMacPermDenied()
	s.lastMacScreenDenied.Store(macScDenied)
	s.lastMacAccessDenied.Store(macAxDenied)

	return HostStatusPayload{
		UIPIBlocked:            blocked,
		ForegroundTitle:        sysfallback.SanitizePeerDisplayString(fgTitle, 80),
		ProcessElevated:        elev || isSys,
		UACHelperActive:        uacOn,
		DesktopUnavailable:     unavail,
		DesktopIssueCode:       code,
		DesktopState:           dState,
		DesktopDetail:          sysfallback.SanitizePeerDisplayString(detail, 140),
		LocalSystemActive:      isSys,
		ServiceInstalled:       svcSt.Installed,
		ServiceRunning:         svcSt.Running,
		CanHandoffConsole:      canHandoff,
		MacScreenRecDenied:     macScDenied,
		MacAccessibilityDenied: macAxDenied,
	}
}

func (s *HostServer) pushHostStatusToViewer(v *hostViewer) {
	if v == nil || v.closed.Load() {
		return
	}
	raw, err := json.Marshal(s.buildHostStatusPayload(""))
	if err == nil {
		_ = v.encConn.WriteMessage(MsgHostStatus, raw)
	}
}

func (s *HostServer) broadcastHostStatus(fgTitle string) {
	raw, err := json.Marshal(s.buildHostStatusPayload(fgTitle))
	if err != nil {
		return
	}
	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		if !v.closed.Load() {
			list = append(list, v)
		}
	}
	s.viewersMu.RUnlock()
	for _, v := range list {
		_ = v.encConn.WriteMessage(MsgHostStatus, raw)
	}
}

// StartElevatedUACHelper spawns the High-Integrity `--mydesk-uac-agent` child helper (triggering native Windows UAC)
// and attaches its AEAD loopback IPC proxy to `HostServer` so elevated windows (`Taskmgr.exe`) become controllable.
func (s *HostServer) StartElevatedUACHelper() error {
	if s.HasHighIntegrityInput() {
		s.lastUIPIBlock.Store(false)
		s.broadcastHostStatus("")
		return nil
	}
	s.mu.RLock()
	launcher := s.cfg.CustomUACLauncher
	s.mu.RUnlock()
	if launcher == nil {
		launcher = LaunchElevatedUACAgentProcess
	}
	proxy, err := StartLoopbackUACAgentServer(30*time.Second, launcher)
	if err != nil {
		return err
	}
	s.uacProxyMu.Lock()
	old := s.uacProxy
	s.uacProxy = proxy
	s.uacProxyMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	s.lastUIPIBlock.Store(false)
	s.broadcastHostStatus("")
	return nil
}

func (s *HostServer) handleViewerElevationReq(v *hostViewer, payload []byte) {
	var req ElevationReqPayload
	if json.Unmarshal(payload, &req) != nil {
		return
	}
	act := strings.ToLower(strings.TrimSpace(req.Action))
	switch act {
	case "mac_request_permissions":
		if !s.viewerCanInput(v) && !s.viewerCanShell(v) {
			return
		}
		now := time.Now().Unix()
		last := s.lastMacPermReqUnix.Load()
		if now-last < 3 || !s.lastMacPermReqUnix.CompareAndSwap(last, now) {
			return
		}
		s.mu.RLock()
		customAct := s.cfg.CustomMacPermissionAction
		s.mu.RUnlock()
		go func() {
			var err error
			if customAct != nil {
				err = customAct(act)
			} else if runtime.GOOS == "darwin" {
				st := QueryMacPermissionStatus()
				if !st.ScreenRecordingGranted {
					_ = RequestMacScreenRecordingPermission()
				}
				if !st.AccessibilityGranted {
					_ = RequestMacAccessibilityPermission()
				}
			}
			s.wakeCapture()
			if err != nil {
				s.broadcastHostStatus(err.Error())
			} else {
				s.broadcastHostStatus("")
			}
		}()
		return
	case "mac_reset_tcc":
		s.mu.RLock()
		allowAdmin := s.cfg.AllowRemoteAdminActions
		customAct := s.cfg.CustomMacPermissionAction
		s.mu.RUnlock()
		if !allowAdmin && !s.viewerCanShell(v) {
			return
		}
		now := time.Now().Unix()
		last := s.lastMacPermReqUnix.Load()
		if now-last < 3 || !s.lastMacPermReqUnix.CompareAndSwap(last, now) {
			return
		}
		go func() {
			var err error
			if customAct != nil {
				err = customAct(act)
			} else if runtime.GOOS == "darwin" {
				st := QueryMacPermissionStatus()
				err = ResetMacTCCPermissions(!st.ScreenRecordingGranted, !st.AccessibilityGranted)
			}
			s.wakeCapture()
			if err != nil {
				s.broadcastHostStatus(err.Error())
			} else {
				s.broadcastHostStatus("")
			}
		}()
		return
	}
	if !s.viewerCanInput(v) {
		return
	}
	switch act {
	case "release_modifiers":
		if uacP := s.activeUACProxy(); uacP != nil {
			_ = uacP.ReleaseModifiers()
		}
		s.mu.RLock()
		inp := s.input
		s.mu.RUnlock()
		ReleaseAllModifierKeys(inp)

	case "request_uac":
		now := time.Now().Unix()
		last := s.lastUACReqUnix.Load()
		if now-last < 8 {
			return
		}
		if !s.lastUACReqUnix.CompareAndSwap(last, now) {
			return
		}
		go func() {
			_ = s.StartElevatedUACHelper()
		}()

	case "handoff_console":
		s.mu.RLock()
		allowHandoff := s.cfg.AllowRemoteAdminActions || s.cfg.CustomConsoleHandoff != nil
		s.mu.RUnlock()
		if !s.viewerCanShell(v) && !s.autoConsoleHandoff.Load() && !allowHandoff {
			return
		}
		now := time.Now().Unix()
		last := s.lastHandoffReqUnix.Load()
		if now-last < 8 || !s.lastHandoffReqUnix.CompareAndSwap(last, now) {
			return
		}
		if !s.elevActionBusy.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.elevActionBusy.Store(false)
			_ = s.AttemptConsoleSessionHandoff()
			s.broadcastHostStatus("")
		}()

	case "install_service":
		s.mu.RLock()
		customInst := s.cfg.CustomServiceInstaller
		allowAdmin := s.cfg.AllowRemoteAdminActions
		s.mu.RUnlock()
		if !s.viewerCanShell(v) && !allowAdmin && customInst == nil {
			return
		}
		now := time.Now().Unix()
		last := s.lastSvcInstallReqUnix.Load()
		if now-last < 8 || !s.lastSvcInstallReqUnix.CompareAndSwap(last, now) {
			return
		}
		if !s.elevActionBusy.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.elevActionBusy.Store(false)
			if customInst != nil {
				_ = customInst()
			} else {
				_ = InstallAndStartMyDeskWindowsService(s.ExportServiceHostConfig())
			}
			s.wakeCapture()
			s.broadcastHostStatus("")
		}()
	}
}

// SetAutoConsoleHandoff enables or disables automatic `tscon /dest:console` self-healing on Windows RDP (`3389`) disconnect.
func (s *HostServer) SetAutoConsoleHandoff(on bool) {
	s.autoConsoleHandoff.Store(on)
	s.mu.Lock()
	s.cfg.AutoConsoleHandoff = on
	s.mu.Unlock()
}

// ExportServiceHostConfig snapshots the active `HostServer` parameters into a `ServiceHostFileConfig` for `myterm-mydesk-svc`.
func (s *HostServer) ExportServiceHostConfig() ServiceHostFileConfig {
	s.mu.RLock()
	cfg := s.cfg
	devID := s.deviceID
	s.mu.RUnlock()
	if devID == "" {
		devID = cfg.DeviceID
	}
	return ServiceHostFileConfig{
		BindAddr:             cfg.BindAddr,
		DeviceID:             devID,
		AccessPassword:       cfg.AccessPassword,
		AllowInput:           s.allowInput.Load(),
		AllowFiles:           s.allowFiles.Load(),
		AllowShell:           s.allowShell.Load(),
		RequireApproval:      s.requireApproval.Load(),
		AllowMultipleViewers: s.allowMultiViewers.Load(),
		AutoConsoleHandoff:   s.autoConsoleHandoff.Load(),
		PreferUDPP2P:         !cfg.DisableUDP,
		SharedRootDir:        s.SharedRootDir(),
		SourceDisplay:        cfg.SourceDisplay,
		QualityMode:          cfg.QualityMode,
		TargetFPS:            int(s.targetFPS.Load()),
		RelayAddr:            cfg.RelayAddr,
		RelayToken:           cfg.RelayToken,
		DiscoveryPort:        cfg.DiscoveryPort,
	}
}

func (s *HostServer) probeSessionState() DesktopSessionState {
	s.mu.RLock()
	fn := s.cfg.CustomSessionProbe
	s.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return ProbeDesktopSessionState()
}

// AttemptConsoleSessionHandoff transfers an active or disconnected Windows RDP (`3389`) session back to the local
// `console` display driver (`tscon.exe <sid> /dest:console`), using the elevated UAC helper when needed, and immediately
// refreshes host monitors and wakes the 60 FPS capture pipeline.
func (s *HostServer) AttemptConsoleSessionHandoff() error {
	st := s.probeSessionState()
	s.mu.RLock()
	customFn := s.cfg.CustomConsoleHandoff
	s.mu.RUnlock()

	var err error
	if customFn != nil {
		err = customFn(st.SessionID)
	} else if !IsCurrentProcessElevated() && !IsRunningAsLocalSystem() {
		if uacP := s.activeUACProxy(); uacP != nil {
			err = uacP.HandoffToConsole(st.SessionID)
		} else {
			err = HandoffSessionToConsole(st.SessionID)
		}
	} else {
		err = HandoffSessionToConsole(st.SessionID)
	}
	if err != nil {
		return err
	}
	if s.capturer != nil {
		s.capturer.RefreshDisplays()
	}
	s.viewersMu.RLock()
	for _, v := range s.viewers {
		if !v.closed.Load() {
			v.forceKey.Store(true)
		}
	}
	s.viewersMu.RUnlock()
	s.wakeCapture()
	return nil
}

func (s *HostServer) isDesktopUnavailable() bool {
	s.deskDiagMu.RLock()
	v := s.deskUnavailable
	s.deskDiagMu.RUnlock()
	return v
}

func (s *HostServer) currentDesktopIssueCode() StatusCode {
	s.deskDiagMu.RLock()
	c := s.deskIssueCode
	s.deskDiagMu.RUnlock()
	return c
}

func (s *HostServer) currentDesktopDetail() string {
	s.deskDiagMu.RLock()
	d := s.deskDetail
	s.deskDiagMu.RUnlock()
	return d
}

func (s *HostServer) setDesktopDiagnosticState(code StatusCode, dState, detail string) (changed bool) {
	s.deskDiagMu.Lock()
	changed = !s.deskUnavailable || s.deskIssueCode != code || s.deskState != dState
	s.deskUnavailable = true
	s.deskIssueCode = code
	s.deskState = dState
	s.deskDetail = detail
	s.deskDiagMu.Unlock()
	return changed
}

func (s *HostServer) clearDesktopDiagnosticState() (wasUnavailable bool) {
	s.deskDiagMu.Lock()
	wasUnavailable = s.deskUnavailable
	s.deskUnavailable = false
	s.deskIssueCode = ""
	s.deskState = ""
	s.deskDetail = ""
	s.deskDiagMu.Unlock()
	return wasUnavailable
}

func classifyDesktopCaptureUnavailable(st DesktopSessionState, capErr error) (code StatusCode, dState, headline, subline, hintline string) {
	errLower := ""
	if capErr != nil {
		errLower = strings.ToLower(capErr.Error())
	}
	isLock := (st.IsWinlogonLocked && !st.IsLocalSystem) ||
		strings.Contains(errLower, "winlogon=true") ||
		strings.Contains(errLower, "winlogon lock") ||
		strings.Contains(errLower, "access is denied")
	if isLock {
		return StatusDesktopLockedNoService,
			"winlogon_locked",
			"WINDOWS LOCK SCREEN OR UAC SECURE DESKTOP ACTIVE",
			"ENCRYPTED VFS FILE SERVICE & REMOTE TERMINAL REMAIN ONLINE",
			"USER-MODE PROCESS CANNOT CAPTURE WINLOGON - ENABLE LOCALSYSTEM SERVICE"
	}
	return StatusDesktopDisconnected,
		"rdp_disconnected",
		"WINDOWS RDP (3389) DISCONNECTED - DISPLAY UNLOADED",
		"ENCRYPTED VFS FILE SERVICE & REMOTE TERMINAL REMAIN ONLINE",
		"HAND OFF SESSION TO LOCAL CONSOLE (TSCON) OR ENABLE LOCALSYSTEM SERVICE"
}
