// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file client.go
 * @brief Zero-CGO `remotedesk.DesktopSession` viewer implementation (`ClientSession`) for `pkg/mydesk`,
 *        supporting direct LAN/VPN and zero-trust Public NAT Relay connections with `X25519 + AES-256-GCM / ChaCha20-Poly1305`
 *        end-to-end encryption and adaptive SIMD Zstandard record compression.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

// ClientConfig parameterizes an outbound `mydesk://` remote desktop viewer connection.
type ClientConfig struct {
	SessionID           string
	URI                 string
	Host                string // Direct Host IP/DNS, or Public Relay Host when DeviceID != ""
	Port                int    // Default 21119 (direct) or 21118 (relay)
	DeviceID            string // Optional 9-digit target Device ID when connecting via Public Relay
	RelayAddr           string // Optional explicit Public Relay address ("relay.example.com:21118")
	RelayToken          string // Optional Public Relay authentication token
	Password            string // Required E2EE Host access password
	ViewOnly            bool
	QualityMode         string   // "auto", "lossless", "balanced", "low_bandwidth"
	Resolution          string   // "native", "fit", "3840x2160", "2560x1440", "1920x1080", "1600x900", "1366x768", "1280x720", "1024x768"
	MaxFPS              int      // Target FPS ceiling
	Transport           string   // "auto" (UDP P2P / Direct UDP preferred, TCP fallback), "udp", or "tcp"
	DisableP2P          bool     // Force zero-trust TCP Relay instead of UDP P2P NAT hole punching
	DisableLANDiscovery bool     // Skip local LAN UDP broadcast probe when connecting by DeviceID
	DiscoveryPort       int      // Optional custom UDP LAN discovery port (0 = DefaultDiscoveryPort 21120)
	LANBroadcastAddrs   []string // Optional explicit broadcast target addresses for LAN DeviceID probe
	LocalBindIP         string   // Optional local NIC IPv4 for outbound LAN discovery broadcast
	IsTunneled          bool     // True when dialing through a non-direct proxy/tunnel transport (disables raw UDP/LAN bypass)
	DebugLevel          int      // OpenSSH-style verbose protocol trace level: 0=standard, 1=-v, 2=-vv, 3=-vvv
	Dial                func(ctx context.Context, network, addr string) (net.Conn, error)
	OnClipText          func(string)
	OnClipFiles         func([]string)
	OnLog               func(string)

	// forceLegacyProtoCaps negotiates ProtoCaps=0 during handshake in backward-compatibility and A/B benchmark tests.
	forceLegacyProtoCaps bool
}

// ClientTelemetry reports live streaming performance and capability state of an active MyDesk ClientSession.
type ClientTelemetry struct {
	TransportMode              string
	RTTMillis                  float64
	FPS                        float64
	BitrateBps                 uint64
	ActiveDisplay              string
	QualityMode                string
	MaxFPS                     int
	StreamResolution           string
	PhysicalWidth              int
	PhysicalHeight             int
	LogicalWidth               int
	LogicalHeight              int
	ScaleFactor                float64
	CaptureBackend             string
	AllowInput                 bool
	AllowFiles                 bool
	AllowShell                 bool
	Displays                   []DisplayOption
	HostModes                  []ResolutionMode
	LastModeError              string
	HostUIPIBlocked            bool
	HostUIPIWindow             string
	HostElevated               bool
	HostUACHelper              bool
	HostDesktopUnavailable     bool
	HostDesktopIssueCode       string
	HostDesktopState           string
	HostDesktopDetail          string
	HostLocalSystem            bool
	HostServiceRunning         bool
	HostCanHandoffConsole      bool
	HostMacScreenRecDenied     bool
	HostMacAccessibilityDenied bool
}

// ClientSession implements `remotedesk.DesktopSession` over end-to-end encrypted `MRDP v1`.
type ClientSession struct {
	id             string
	uri            string
	encConn        *EncryptedConn
	negotiatedCaps uint32
	viaRelay       bool
	transportMode  string
	relayAddr      string
	deviceID       string
	remoteHost     string
	remoteOS       string
	remoteOSName   string
	fp             string

	ptrMu       sync.Mutex
	ptrPending  bool
	ptrLatestX  int
	ptrLatestY  int
	ptrLatestM  uint8
	ptrLastMask uint8
	ptrWakeCh   chan struct{}

	allowInput atomic.Bool
	allowFiles atomic.Bool
	allowShell atomic.Bool
	viewOnly   bool
	plog       *remotedesk.ProtoLogBuffer
	tracer     *ProtoTracer

	decodeMu               sync.Mutex
	lastConsistentFrameSeq uint64
	unhealedGapSinceSeq    uint64
	hasUnhealedGap         bool
	h264Dec                H264YUVDecoder

	fbMu         sync.RWMutex
	fb           *image.RGBA
	fbYUVLazy    *image.RGBA
	fbFromYUV    bool
	yuvCur       *YUVFrame
	yuvRing      [3]*YUVFrame
	yuvRingIdx   int
	fbRing       [3]*image.RGBA
	fbDirtyHist  [3][]image.Rectangle
	fbRingIdx    int
	fbRingValid  [3]bool
	fbRingW      int
	fbRingH      int
	fbScratch    *image.RGBA
	width        int
	height       int
	title        string
	seq          atomic.Uint64
	onFrameReady atomic.Pointer[func()]

	ctrlMu           sync.RWMutex
	displays         []DisplayOption
	hostModes        []ResolutionMode
	activeDisplay    string
	qualityMode      string
	streamResolution string
	lastResReqAt     time.Time
	physicalW        int
	physicalH        int
	logicalW         int
	logicalH         int
	scaleFactor      float64
	captureBackend   string
	lastModeErr      string
	maxFPS           int

	curMu         sync.RWMutex
	cursorShapes  map[uint64]*cachedRemoteCursorShape
	cursorVisible bool
	cursorX       int
	cursorY       int
	cursorShapeID uint64
	cursorSeq     atomic.Uint64

	rateMu         sync.Mutex
	rateWindowAt   time.Time
	windowFrames   uint64
	windowBytes    uint64
	liveFPS        float64
	liveBitrateBps uint64

	rxBytes    atomic.Uint64
	txBytes    atomic.Uint64
	rxFrames   atomic.Uint64
	txFrames   atomic.Uint64
	rttMicros  atomic.Int64
	lastRxNano atomic.Int64
	started    time.Time

	nextRPCID   atomic.Uint64
	vfsMu       sync.Mutex
	vfsPending  map[uint64]chan vfsRPCResponse
	nextShellID atomic.Uint32
	shellMu     sync.Mutex
	shells      map[uint32]*RemoteShellStream
	execPending map[uint64]chan shellExecResponse

	stateMu   sync.RWMutex
	state     protocol.SessionState
	lastErr   error
	listeners []func(protocol.SessionState, error)

	clipMu         sync.RWMutex
	onClipText     func(string)
	lastRemoteClip string

	nextClipBatchSeq   atomic.Uint64
	lastLocalOfferSeq  atomic.Uint64
	lastHostReadySeq   atomic.Uint64
	remoteClipBatchSeq atomic.Uint64
	clipFilesMu        sync.RWMutex
	localSharedDir     string
	localClipSource    *stagedClipSourceBatch
	remoteClipTopFiles []string
	remoteClipFiles    []string
	onClipFiles        func([]string)
	clipPullMu         sync.Mutex
	clipPullPending    map[uint64]chan ClipFilePullResp
	clipReadyMu        sync.Mutex
	clipReadyWaiters   []chan struct{}
	clipProgMu         sync.RWMutex
	clipProg           FileClipboardProgress

	hostStatusMu sync.RWMutex
	hostStatus   HostStatusPayload

	closeCh   chan struct{}
	closeOnce sync.Once
}

var _ remotedesk.DesktopSession = (*ClientSession)(nil)

// DialClient establishes a direct or Public-Relay-tunneled `MRDP v1` E2EE remote desktop session.
func DialClient(ctx context.Context, cfg ClientConfig) (*ClientSession, error) {
	logTarget := strings.TrimSpace(cfg.URI)
	if logTarget == "" {
		h := strings.TrimSpace(cfg.Host)
		d := strings.TrimSpace(cfg.DeviceID)
		if (h == "" || strings.EqualFold(h, "lan")) && d != "" {
			logTarget = "mydesk://" + d
		} else if h != "" && cfg.Port > 0 {
			if _, _, sErr := net.SplitHostPort(h); sErr == nil {
				logTarget = "mydesk://" + h
			} else {
				logTarget = "mydesk://" + net.JoinHostPort(h, strconv.Itoa(cfg.Port))
			}
		} else if h != "" {
			logTarget = "mydesk://" + h
		} else if d != "" {
			logTarget = "mydesk://" + d
		}
	}
	plog := remotedesk.NewProtoLogBuffer(logTarget, cfg.OnLog)
	tracer := NewProtoTracer(plog, cfg.DebugLevel)
	ctx = WithDebugTracer(ctx, tracer)
	if tracer.EffectiveLevel() > 0 {
		tracer.Debugf(1, "client", "Starting MyDesk connection (debug_level=%d, target=%q, device_id=%q, relay=%q, transport=%q, pw=%s, relay_token=%s)",
			tracer.EffectiveLevel(), cfg.Host, cfg.DeviceID, cfg.RelayAddr, cfg.Transport,
			RedactSecretTag(cfg.Password), RedactSecretTag(cfg.RelayToken))
	}
	if strings.TrimSpace(cfg.Password) == "" {
		pErr := NewProtocolError(StatusAuthFailed, "auth", logTarget, "mydesk: empty access password (enter the 10-character Host Access Password)", ErrAuthenticationFailed)
		plog.Logf("%v", pErr)
		return nil, pErr
	}
	dialFn := cfg.Dial
	if dialFn == nil {
		var d net.Dialer
		d.Timeout = 10 * time.Second
		dialFn = d.DialContext
	}

	devID := strings.TrimSpace(cfg.DeviceID)
	normDevID := NormalizeDeviceID(devID)
	relayAddr := strings.TrimSpace(cfg.RelayAddr)
	hostTrim := strings.TrimSpace(cfg.Host)
	if cfg.Port <= 0 {
		if hPart, pPart, sErr := net.SplitHostPort(hostTrim); sErr == nil {
			if pNum, pErr := strconv.Atoi(pPart); pErr == nil && pNum > 0 {
				hostTrim = hPart
				cfg.Port = pNum
			}
		}
	}
	if normDevID == "" && IsNineDigitDeviceID(hostTrim) {
		devID = hostTrim
		normDevID = NormalizeDeviceID(hostTrim)
		hostTrim = ""
	}
	if strings.EqualFold(hostTrim, "lan") {
		hostTrim = ""
	}
	if strings.EqualFold(relayAddr, "lan") {
		relayAddr = ""
	}
	hasDeviceID := normDevID != ""
	viaRelay := false

	var rawConn net.Conn
	var err error
	transportReq := strings.ToLower(strings.TrimSpace(cfg.Transport))
	selectedTransport := TransportLANDirectTCP

	dialDirectEndpoint := func(target string) (net.Conn, string, error) {
		canRawUDP := !cfg.IsTunneled && cfg.Dial == nil
		if canRawUDP && (transportReq == "udp" || transportReq == "" || transportReq == "auto") {
			uTimeout := 260 * time.Millisecond
			if transportReq == "udp" {
				uTimeout = 3 * time.Second
			}
			uCtx, uCancel := context.WithTimeout(ctx, uTimeout)
			udpStream, uErr := DialUDPStream(uCtx, target, TransportLANDirectUDP)
			uCancel()
			if uErr == nil && udpStream != nil {
				plog.Logf("[%s] Direct low-latency UDP stream connected to %s", StatusDialing, target)
				return udpStream, TransportLANDirectUDP, nil
			} else if transportReq == "udp" {
				return nil, "", ClassifyProtocolError(uErr, "dial", target, false)
			}
		}
		plog.Logf("[%s] Dialing direct MyDesk TCP Host %s ...", StatusDialing, target)
		c, dErr := dialFn(ctx, "tcp", target)
		if dErr != nil {
			return nil, "", ClassifyProtocolError(dErr, "dial", target, false)
		}
		if tcConn, ok := c.(*net.TCPConn); ok {
			_ = tcConn.SetNoDelay(true)
			_ = tcConn.SetKeepAlive(true)
			_ = tcConn.SetKeepAlivePeriod(5 * time.Second)
		}
		return c, TransportLANDirectTCP, nil
	}

	if hasDeviceID {
		hasExplicitRelay := relayAddr != "" || (hostTrim != "" && cfg.Port == DefaultRelayPort)

		// Serverless LAN Device-ID mode (used ONLY when no explicit Relay Server was selected):
		if !hasExplicitRelay && !cfg.DisableLANDiscovery && !cfg.IsTunneled && cfg.Dial == nil && hostTrim == "" {
			plog.Logf("[%s] Probing local LAN via UDP broadcast for Device %s ...", StatusDialing, formatPrettyDeviceID(normDevID))
			lanPeer, lanErr := ResolveDeviceIDOnLAN(ctx, normDevID, LANDiscoveryOptions{
				DiscoveryPort:  cfg.DiscoveryPort,
				Timeout:        240 * time.Millisecond,
				LocalBindIP:    cfg.LocalBindIP,
				BroadcastAddrs: cfg.LANBroadcastAddrs,
			})
			if lanErr == nil && lanPeer != nil && lanPeer.Endpoint() != "" {
				plog.Logf("LAN broadcast found Device %s at %s (%s, %.1fms); connecting directly...", lanPeer.DeviceID, lanPeer.Endpoint(), lanPeer.Hostname, lanPeer.RTTMillis)
				if c, tr, dErr := dialDirectEndpoint(lanPeer.Endpoint()); dErr == nil && c != nil {
					rawConn = c
					selectedTransport = tr
					viaRelay = false
				} else {
					plog.Logf("LAN direct connect to %s failed (%v)", lanPeer.Endpoint(), dErr)
				}
			}
		}

		// Explicit Direct Host IP + Device-ID anti-spoofing mode (when hostTrim != "" and port != 21118 and no relay override):
		if rawConn == nil && !hasExplicitRelay && hostTrim != "" && cfg.Port != DefaultRelayPort {
			dPort := cfg.Port
			if dPort <= 0 {
				dPort = DefaultDirectPort
			}
			directTarget := net.JoinHostPort(hostTrim, strconv.Itoa(dPort))
			c, tr, dErr := tryProbeDirectMRDPEndpoint(ctx, dialFn, !cfg.IsTunneled && cfg.Dial == nil, transportReq, directTarget, plog)
			if dErr == nil && c != nil {
				rawConn = c
				selectedTransport = tr
				viaRelay = false
			} else if dErr != nil && relayAddr == "" && dPort == DefaultDirectPort {
				cErr := ClassifyProtocolError(dErr, "dial", directTarget, false)
				plog.Logf("Direct dial failed: %v", cErr)
				return nil, cErr
			}
		}

		// Zero-trust 4-Stage Relay Pipeline:
		//   1. Relay IP + HMAC-SHA256 Token Auth -> 2. Peer Device-ID Discovery on Relay ->
		//   3. Simultaneous UDP P2P Hole-Punch -> 4. Automatic E2EE TCP Relay Forwarding Fallback.
		if rawConn == nil {
			if relayAddr == "" && hostTrim != "" {
				port := cfg.Port
				if port <= 0 {
					port = DefaultRelayPort
				}
				relayAddr = net.JoinHostPort(hostTrim, strconv.Itoa(port))
			} else if relayAddr != "" {
				relayAddr = NormalizeRelayAddr(relayAddr)
			}
			if relayAddr == "" {
				detail := fmt.Sprintf("mydesk: device %s not found on local LAN via UDP broadcast (and no Public Relay server configured)", formatPrettyDeviceID(normDevID))
				missErr := NewProtocolError(StatusLANDeviceNotFound, "lan-discovery", formatPrettyDeviceID(normDevID), detail, errors.New(detail))
				plog.Logf("%v", missErr)
				return nil, missErr
			}
			viaRelay = true
			disableP2P := cfg.DisableP2P || transportReq == "tcp" || cfg.IsTunneled || cfg.Dial != nil
			rawConn, selectedTransport, err = DialSmartThroughRelayWithProgress(
				ctx,
				cfg.Dial,
				relayAddr,
				cfg.RelayToken,
				devID,
				disableP2P,
				func(stage int, total int, code, message string) {
					plog.Logf("[%s] Stage %d/%d (%s): %s", StatusDialing, stage, total, code, message)
				},
			)
			if err != nil {
				cErr := ClassifyProtocolError(err, "relay", relayAddr, true)
				plog.Logf("Relay / P2P setup failed: %v", cErr)
				return nil, cErr
			}
			plog.Logf("[%s] Transport established [%s]; starting end-to-end X25519 mutual AEAD handshake...", StatusHandshaking, selectedTransport)
		}
	} else {
		if hostTrim == "" {
			cErr := NewProtocolError(StatusBadTarget, "dial", logTarget, protocol.ErrNoTargetAddress.Error(), protocol.ErrNoTargetAddress)
			plog.Logf("%v", cErr)
			return nil, cErr
		}
		port := cfg.Port
		if port <= 0 {
			port = DefaultDirectPort
		}
		target := net.JoinHostPort(hostTrim, strconv.Itoa(port))
		rawConn, selectedTransport, err = dialDirectEndpoint(target)
		if err != nil {
			cErr := ClassifyProtocolError(err, "dial", target, false)
			plog.Logf("Direct dial failed: %v", cErr)
			return nil, cErr
		}
		plog.Logf("[%s] Transport established [%s -> %s]; starting end-to-end X25519 mutual AEAD handshake...", StatusHandshaking, selectedTransport, target)
	}

	qMode := strings.ToLower(strings.TrimSpace(cfg.QualityMode))
	if qMode == "" {
		qMode = "auto"
	}
	maxFPS := cfg.MaxFPS
	if maxFPS <= 0 {
		maxFPS = 60
	}

	_, _, initResMode := ParseResolutionSpec(cfg.Resolution)
	wireInitRes := initResMode
	if wireInitRes == "fit" {
		// Fit-Window resolves dynamically once the viewer canvas mounts and reports its pixel bounds.
		wireInitRes = "native"
	}
	advertisedCaps := EffectiveClientProtoCaps()
	if cfg.forceLegacyProtoCaps {
		advertisedCaps = 0
	}
	cliBanner := ClientBanner{
		ClientName:  "myterm",
		ViewOnly:    cfg.ViewOnly,
		QualityMode: qMode,
		MaxFPS:      maxFPS,
		Resolution:  wireInitRes,
		ProtoCaps:   advertisedCaps,
	}

	encConn, outcome, hErr := PerformClientHandshakeWithTracer(rawConn, cliBanner, cfg.Password, func(code StatusCode, detail string) {
		plog.Logf("[%s] %s", code, detail)
	}, tracer)
	if hErr != nil {
		_ = rawConn.Close()
		cErr := ClassifyProtocolError(hErr, "handshake", logTarget, viaRelay)
		plog.Logf("E2EE mutual authentication failed: %v", cErr)
		return nil, cErr
	}
	if hasDeviceID && NormalizeDeviceID(outcome.ServerBanner.DeviceID) != "" && NormalizeDeviceID(outcome.ServerBanner.DeviceID) != normDevID {
		_ = encConn.Close()
		detail := fmt.Sprintf("mydesk: authenticated host Device ID %s does not match requested %s (LAN spoofing blocked)", outcome.ServerBanner.DeviceID, formatPrettyDeviceID(normDevID))
		mismatchErr := NewProtocolError(StatusDeviceIDMismatch, "handshake", logTarget, detail, errors.New(detail))
		plog.Logf("%v", mismatchErr)
		return nil, mismatchErr
	}

	initW := max(320, outcome.InitWidth)
	initH := max(240, outcome.InitHeight)
	title := outcome.ServerBanner.Hostname
	if outcome.ServerBanner.DeviceID != "" {
		if title != "" {
			title = fmt.Sprintf("%s (%s)", title, outcome.ServerBanner.DeviceID)
		} else {
			title = outcome.ServerBanner.DeviceID
		}
	}
	if title == "" {
		title = cfg.Host
	}

	sessID := cfg.SessionID
	if sessID == "" {
		sessID = fmt.Sprintf("mydesk-%d", time.Now().UnixNano())
	}

	cs := &ClientSession{
		id:               sessID,
		uri:              cfg.URI,
		encConn:          encConn,
		negotiatedCaps:   outcome.NegotiatedCap,
		viaRelay:         viaRelay,
		transportMode:    selectedTransport,
		relayAddr:        relayAddr,
		deviceID:         outcome.ServerBanner.DeviceID,
		remoteHost:       outcome.ServerBanner.Hostname,
		remoteOS:         outcome.ServerBanner.OS + "/" + outcome.ServerBanner.Arch,
		remoteOSName:     strings.ToLower(strings.TrimSpace(outcome.ServerBanner.OS)),
		fp:               outcome.Fingerprint,
		ptrWakeCh:        make(chan struct{}, 1),
		viewOnly:         cfg.ViewOnly,
		plog:             plog,
		tracer:           tracer,
		fb:               image.NewRGBA(image.Rect(0, 0, initW, initH)),
		fbScratch:        image.NewRGBA(image.Rect(0, 0, initW, initH)),
		width:            initW,
		height:           initH,
		title:            title,
		activeDisplay:    "screen:primary",
		qualityMode:      qMode,
		streamResolution: initResMode,
		physicalW:        initW,
		physicalH:        initH,
		maxFPS:           maxFPS,
		rateWindowAt:     time.Now(),
		started:          time.Now(),
		state:            protocol.StateConnected,
		onClipText:       cfg.OnClipText,
		onClipFiles:      cfg.OnClipFiles,
		closeCh:          make(chan struct{}),
	}
	cs.allowInput.Store(outcome.AllowInput && !cfg.ViewOnly)
	cs.allowFiles.Store((outcome.InitPermFlags&ServerInfoFlagFiles != 0) && !cfg.ViewOnly)
	cs.allowShell.Store((outcome.InitPermFlags&ServerInfoFlagShell != 0) && !cfg.ViewOnly)

	plog.Logf("[%s] E2EE channel verified (fingerprint %s, cipher=%s, zstd=%v, remote %s %s, input=%v, caps=0x%x)",
		StatusOK, outcome.Fingerprint, encConn.CipherSuite(), encConn.CompressionEnabled(), title, cs.remoteOS, outcome.AllowInput, outcome.NegotiatedCap)

	// Attach MRDP v2 explicit-nonce UDP media datagram handler before starting loops.
	cs.encConn.SetMediaDatagramCallback(func(_ uint32, _ bool, payload []byte, droppedBefore bool) {
		cs.applyDecodedFramePatch(payload, len(payload), true, droppedBefore)
	})

	// Request an immediate full keyframe right after handshake
	_ = cs.RequestKeyframe()

	go cs.readLoop()
	go cs.keepaliveLoop()
	go cs.pointerPumpLoop()
	return cs, nil
}

// ID returns the unique session identifier.
func (c *ClientSession) ID() string { return c.id }

// Protocol returns `"mydesk"`.
func (c *ClientSession) Protocol() string { return "mydesk" }

// URI returns the connection URI.
func (c *ClientSession) URI() string { return c.uri }

// NegotiatedProtoCaps returns the bitwise intersection of Server and Client `ProtoCaps` flags.
func (c *ClientSession) NegotiatedProtoCaps() uint32 {
	if c == nil {
		return 0
	}
	return c.negotiatedCaps
}

// CipherSuite returns the negotiated AEAD cipher suite (`"AES-256-GCM"` or `"ChaCha20-Poly1305"`).
func (c *ClientSession) CipherSuite() string {
	if c == nil || c.encConn == nil {
		return ""
	}
	return c.encConn.CipherSuite()
}

// RecordCompressionEnabled reports whether adaptive Zstandard record compression (`ProtoCapZstdRecord`) is active.
func (c *ClientSession) RecordCompressionEnabled() bool {
	return c != nil && c.encConn != nil && c.encConn.CompressionEnabled()
}

// TransportMode returns the active underlying transport path (`"UDP P2P"`, `"LAN UDP"`, `"LAN TCP"`, or `"TCP RELAY"`).
func (c *ClientSession) TransportMode() string {
	if c.transportMode != "" {
		return c.transportMode
	}
	if c.viaRelay {
		return TransportTCPRelay
	}
	return TransportLANDirectTCP
}

// DesktopProtocol returns a human-readable security & transport badge for the desktop toolbar.
func (c *ClientSession) DesktopProtocol() string {
	return "MyDesk E2EE · " + c.TransportMode() + " (" + c.fp + ")"
}

// DesktopTitle returns the remote workstation hostname and Device ID.
func (c *ClientSession) DesktopTitle() string {
	c.fbMu.RLock()
	defer c.fbMu.RUnlock()
	return c.title
}

// Fingerprint returns the short SHA-256 E2EE channel binding fingerprint.
func (c *ClientSession) Fingerprint() string { return c.fp }

// RemoteDeviceID returns the authenticated 9-digit Device ID of the remote host.
func (c *ClientSession) RemoteDeviceID() string { return c.deviceID }

// RemoteOSName returns the normalized target GOOS reported by the HostServer (`"windows"`, `"darwin"`, `"linux"`).
func (c *ClientSession) RemoteOSName() string {
	switch c.remoteOSName {
	case "windows", "darwin", "linux":
		return c.remoteOSName
	}
	if strings.Contains(c.remoteOSName, "win") {
		return "windows"
	}
	if strings.Contains(c.remoteOSName, "darwin") || strings.Contains(c.remoteOSName, "mac") {
		return "darwin"
	}
	return "linux"
}

// AllowInput reports whether interactive mouse/keyboard/clipboard control is currently permitted.
func (c *ClientSession) AllowInput() bool { return c.allowInput.Load() && !c.viewOnly }

// AllowFiles reports whether E2EE VFS file browsing and transfers are currently permitted by the Host.
func (c *ClientSession) AllowFiles() bool { return c.allowFiles.Load() && !c.viewOnly }

// AllowShell reports whether E2EE interactive remote PTY shells and command execution are permitted by the Host.
func (c *ClientSession) AllowShell() bool { return c.allowShell.Load() && !c.viewOnly }

// RTTMillis returns the latest measured round-trip latency in milliseconds.
func (c *ClientSession) RTTMillis() float64 {
	return float64(c.rttMicros.Load()) / 1000.0
}

// SetClipboardCallback registers or replaces the live callback invoked when the remote Host pushes clipboard text.
func (c *ClientSession) SetClipboardCallback(fn func(string)) {
	c.clipMu.Lock()
	c.onClipText = fn
	c.clipMu.Unlock()
}

// LastRemoteClipboard returns the latest UTF-8 clipboard text pushed by the remote Host.
func (c *ClientSession) LastRemoteClipboard() string {
	c.clipMu.RLock()
	defer c.clipMu.RUnlock()
	return c.lastRemoteClip
}

// AvailableDisplays returns the list of monitors advertised by the remote Host.
func (c *ClientSession) AvailableDisplays() []DisplayOption {
	c.ctrlMu.RLock()
	out := make([]DisplayOption, len(c.displays))
	copy(out, c.displays)
	c.ctrlMu.RUnlock()
	return out
}

// UpdateSessionControls dynamically switches remote monitor, quality profile, or target FPS over E2EE without reconnecting.
func (c *ClientSession) UpdateSessionControls(sourceDisplay, qualityMode string, maxFPS int) error {
	c.ctrlMu.Lock()
	if strings.TrimSpace(sourceDisplay) != "" {
		c.activeDisplay = strings.TrimSpace(sourceDisplay)
	}
	if strings.TrimSpace(qualityMode) != "" {
		c.qualityMode = strings.ToLower(strings.TrimSpace(qualityMode))
	}
	if maxFPS >= 4 && maxFPS <= 60 {
		c.maxFPS = maxFPS
	}
	upd := ControlUpdatePayload{
		SourceDisplay: c.activeDisplay,
		QualityMode:   c.qualityMode,
		MaxFPS:        c.maxFPS,
	}
	c.ctrlMu.Unlock()

	raw, err := json.Marshal(upd)
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgControlUpdate, raw)
}

// SetStreamResolution dynamically adjusts the remote stream target resolution (`"native"`, `"1920x1080"`, `"1280x720"`, etc.)
// over E2EE without changing the Host OS desktop layout or reconnecting.
func (c *ClientSession) SetStreamResolution(spec string) error {
	_, _, mode := ParseResolutionSpec(spec)
	wireMode := mode
	if wireMode == "fit" {
		wireMode = "native"
	}
	c.ctrlMu.Lock()
	c.streamResolution = mode
	c.lastResReqAt = time.Now()
	c.lastModeErr = ""
	upd := ControlUpdatePayload{
		QualityMode:      c.qualityMode,
		MaxFPS:           c.maxFPS,
		StreamResolution: wireMode,
	}
	c.ctrlMu.Unlock()

	raw, err := json.Marshal(upd)
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgControlUpdate, raw)
}

// SetStreamFitDimensions pushes exact viewer viewport bounds `(width x height)` when `"fit"` stream resolution is active.
func (c *ClientSession) SetStreamFitDimensions(width, height int) error {
	if width < 320 || height < 200 {
		return nil
	}
	if width%2 != 0 {
		width--
	}
	if height%2 != 0 {
		height--
	}
	spec := fmt.Sprintf("%dx%d", width, height)
	c.ctrlMu.Lock()
	c.streamResolution = "fit"
	upd := ControlUpdatePayload{
		QualityMode:      c.qualityMode,
		MaxFPS:           c.maxFPS,
		StreamResolution: spec,
	}
	c.ctrlMu.Unlock()

	raw, err := json.Marshal(upd)
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgControlUpdate, raw)
}

// SetRemoteHostResolution requests the remote MyDesk Host to switch its physical/virtual OS display resolution
// to `(width x height)` (requires `AllowInput() == true`).
func (c *ClientSession) SetRemoteHostResolution(width, height int) error {
	if !c.AllowInput() {
		return errors.New("mydesk: interactive input permission is required to switch remote OS display resolution")
	}
	if width < 640 || height < 480 {
		return fmt.Errorf("mydesk: invalid resolution %dx%d", width, height)
	}
	spec := fmt.Sprintf("%dx%d", width, height)
	c.ctrlMu.Lock()
	c.streamResolution = "native"
	c.lastResReqAt = time.Now()
	c.lastModeErr = ""
	upd := ControlUpdatePayload{
		HostResolution:   spec,
		StreamResolution: "native",
	}
	c.ctrlMu.Unlock()

	raw, err := json.Marshal(upd)
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgControlUpdate, raw)
}

// LiveTelemetry returns a live snapshot of RTT, decoded FPS, RX bitrate, active monitor/quality, and permissions.
func (c *ClientSession) LiveTelemetry() ClientTelemetry {
	c.rateMu.Lock()
	now := time.Now()
	if elapsed := now.Sub(c.rateWindowAt).Seconds(); elapsed >= 1.0 {
		c.liveFPS = float64(c.windowFrames) / elapsed
		c.liveBitrateBps = uint64(float64(c.windowBytes) / elapsed)
		c.windowFrames = 0
		c.windowBytes = 0
		c.rateWindowAt = now
	}
	fps := c.liveFPS
	bps := c.liveBitrateBps
	c.rateMu.Unlock()

	c.ctrlMu.RLock()
	disp := make([]DisplayOption, len(c.displays))
	copy(disp, c.displays)
	hModes := make([]ResolutionMode, len(c.hostModes))
	copy(hModes, c.hostModes)
	actDisp := c.activeDisplay
	qm := c.qualityMode
	sRes := c.streamResolution
	physW, physH := c.physicalW, c.physicalH
	logW, logH := c.logicalW, c.logicalH
	scaleFac := c.scaleFactor
	capBack := c.captureBackend
	mErr := c.lastModeErr
	mfps := c.maxFPS
	c.ctrlMu.RUnlock()

	c.hostStatusMu.RLock()
	hs := c.hostStatus
	c.hostStatusMu.RUnlock()

	return ClientTelemetry{
		TransportMode:              c.TransportMode(),
		RTTMillis:                  c.RTTMillis(),
		FPS:                        fps,
		BitrateBps:                 bps,
		ActiveDisplay:              actDisp,
		QualityMode:                qm,
		StreamResolution:           sRes,
		PhysicalWidth:              physW,
		PhysicalHeight:             physH,
		LogicalWidth:               logW,
		LogicalHeight:              logH,
		ScaleFactor:                scaleFac,
		CaptureBackend:             capBack,
		MaxFPS:                     mfps,
		AllowInput:                 c.AllowInput(),
		AllowFiles:                 c.AllowFiles(),
		AllowShell:                 c.AllowShell(),
		Displays:                   disp,
		HostModes:                  hModes,
		LastModeError:              mErr,
		HostUIPIBlocked:            hs.UIPIBlocked,
		HostUIPIWindow:             hs.ForegroundTitle,
		HostElevated:               hs.ProcessElevated,
		HostUACHelper:              hs.UACHelperActive,
		HostDesktopUnavailable:     hs.DesktopUnavailable,
		HostDesktopIssueCode:       hs.DesktopIssueCode,
		HostDesktopState:           hs.DesktopState,
		HostDesktopDetail:          hs.DesktopDetail,
		HostLocalSystem:            hs.LocalSystemActive,
		HostServiceRunning:         hs.ServiceRunning,
		HostCanHandoffConsole:      hs.CanHandoffConsole,
		HostMacScreenRecDenied:     hs.MacScreenRecDenied,
		HostMacAccessibilityDenied: hs.MacAccessibilityDenied,
	}
}

// CursorSeq returns a monotonic counter incremented on every incoming out-of-band cursor position or shape update.
func (c *ClientSession) CursorSeq() uint64 {
	return c.cursorSeq.Load()
}

// RemoteCursor returns the latest out-of-band remote hardware cursor coordinates, hotspot, and cached RGBA sprite.
func (c *ClientSession) RemoteCursor() RemoteCursorSnapshot {
	c.curMu.RLock()
	vis := c.cursorVisible
	x, y := c.cursorX, c.cursorY
	sid := c.cursorShapeID
	var sh *cachedRemoteCursorShape
	if c.cursorShapes != nil && sid != 0 {
		sh = c.cursorShapes[sid]
	}
	c.curMu.RUnlock()

	snap := RemoteCursorSnapshot{
		Visible: vis,
		X:       x,
		Y:       y,
		ShapeID: sid,
		Seq:     c.cursorSeq.Load(),
	}
	if sh != nil && sh.rgba != nil {
		snap.RGBA = sh.rgba
		snap.HotX = sh.hotX
		snap.HotY = sh.hotY
		snap.Width = sh.width
		snap.Height = sh.height
	} else if vis {
		defImg := DefaultCursorPlaceholderRGBA()
		snap.RGBA = defImg
		snap.Width = defImg.Bounds().Dx()
		snap.Height = defImg.Bounds().Dy()
	}
	return snap
}

// Resolution returns the current remote framebuffer dimensions.
func (c *ClientSession) Resolution() (int, int) {
	c.fbMu.RLock()
	defer c.fbMu.RUnlock()
	return c.width, c.height
}

// FrameSeq returns the monotonically increasing decoded frame sequence counter.
func (c *ClientSession) FrameSeq() uint64 { return c.seq.Load() }

// SnapshotYUV returns the latest decoded NV12 YUV video frame when hardware/native H.264
// streaming is active, or nil when the current frame is an RGBA tile frame.
func (c *ClientSession) SnapshotYUV() *YUVFrame {
	c.fbMu.RLock()
	defer c.fbMu.RUnlock()
	if !c.fbFromYUV {
		return nil
	}
	return c.yuvCur
}

// SnapshotRGBA returns an immutable `*image.RGBA` snapshot safe for concurrent GPU texture upload
// or screenshot export. When direct YUV rendering is active, RGBA conversion runs lazily on demand.
func (c *ClientSession) SnapshotRGBA() *image.RGBA {
	c.fbMu.RLock()
	if !c.fbFromYUV || c.fb != nil {
		fb := c.fb
		c.fbMu.RUnlock()
		return fb
	}
	yuv := c.yuvCur
	c.fbMu.RUnlock()
	if yuv == nil {
		return nil
	}
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	if c.fbFromYUV && c.fb == nil && c.yuvCur != nil {
		c.fbYUVLazy = ConvertNV12ToRGBAInto(c.fbYUVLazy, c.yuvCur)
		c.fb = c.fbYUVLazy
	}
	return c.fb
}

// SetOnFrameReady registers an optional callback invoked whenever a new video frame or
// out-of-band cursor update finishes decoding, allowing event-driven UI repaints.
func (c *ClientSession) SetOnFrameReady(fn func()) {
	if c == nil {
		return
	}
	if fn == nil {
		c.onFrameReady.Store(nil)
		return
	}
	c.onFrameReady.Store(&fn)
}

func (c *ClientSession) notifyFrameReady() {
	if fp := c.onFrameReady.Load(); fp != nil && *fp != nil {
		(*fp)()
	}
}

func (c *ClientSession) recordDecodedFrameTelemetry(wireLen int) {
	c.seq.Add(1)
	c.rateMu.Lock()
	c.windowFrames++
	c.windowBytes += uint64(wireLen)
	now := time.Now()
	if elapsed := now.Sub(c.rateWindowAt).Seconds(); elapsed >= 1.0 {
		c.liveFPS = float64(c.windowFrames) / elapsed
		c.liveBitrateBps = uint64(float64(c.windowBytes) / elapsed)
		c.windowFrames = 0
		c.windowBytes = 0
		c.rateWindowAt = now
	}
	c.rateMu.Unlock()
	c.notifyFrameReady()
}

func (c *ClientSession) applyDecodedFramePatch(payload []byte, wireLen int, isMediaDatagram bool, droppedBefore bool) {
	if len(payload) < 16+7 {
		return
	}
	c.decodeMu.Lock()
	defer c.decodeMu.Unlock()

	frameSeq := binary.BigEndian.Uint64(payload[0:8])
	pkt := payload[16:]
	flags := pkt[0]
	w := int(binary.BigEndian.Uint16(pkt[1:3]))
	h := int(binary.BigEndian.Uint16(pkt[3:5]))
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return
	}

	isKey := (flags & frameFlagKeyframe) != 0
	isHealed := (flags & frameFlagHealed) != 0
	isH264 := (flags & frameFlagH264AU) != 0

	if isKey {
		c.hasUnhealedGap = false
		c.lastConsistentFrameSeq = frameSeq
	} else if !isH264 && isHealed && !droppedBefore {
		c.hasUnhealedGap = false
		c.lastConsistentFrameSeq = frameSeq
	} else if !isKey && c.lastConsistentFrameSeq == 0 && isMediaDatagram {
		c.hasUnhealedGap = true
		c.unhealedGapSinceSeq = 0
	} else if isMediaDatagram && (droppedBefore || (c.lastConsistentFrameSeq > 0 && frameSeq > c.lastConsistentFrameSeq+1)) {
		if !c.hasUnhealedGap {
			c.hasUnhealedGap = true
			c.unhealedGapSinceSeq = c.lastConsistentFrameSeq
		}
	} else if !c.hasUnhealedGap {
		c.lastConsistentFrameSeq = frameSeq
	}

	var ackBuf [25]byte
	copy(ackBuf[:16], payload[0:16])
	if c.hasUnhealedGap {
		ackBuf[16] = ackFlagNeedTileHeal
		binary.BigEndian.PutUint64(ackBuf[17:25], c.unhealedGapSinceSeq)
		_ = c.sendEncrypted(MsgFrameAck, ackBuf[:25])
	} else {
		_ = c.sendEncrypted(MsgFrameAck, ackBuf[:16])
	}

	if isH264 {
		// Zero-smear PLI recovery: after any dropped P-frame on unreliable UDP, wait for the
		// requested IDR keyframe rather than feeding broken inter-frame references to the decoder.
		if c.hasUnhealedGap && !isKey {
			return
		}
		if c.h264Dec == nil {
			dec, err := NewH264YUVDecoder()
			if err != nil || dec == nil {
				_ = c.RequestKeyframe()
				return
			}
			c.h264Dec = dec
		}
		ySlot := c.yuvRingIdx
		nextYUV, dErr := c.h264Dec.DecodeToNV12(pkt[7:], c.yuvRing[ySlot])
		if dErr != nil || nextYUV == nil {
			c.hasUnhealedGap = true
			_ = c.RequestKeyframe()
			return
		}
		colorMeta := binary.BigEndian.Uint16(pkt[5:7])
		nextYUV.FullRange = (colorMeta & 0x01) != 0
		nextYUV.Matrix = YUVMatrix((colorMeta >> 1) & 0x03)
		c.yuvRing[ySlot] = nextYUV
		c.yuvRingIdx = (ySlot + 1) % len(c.yuvRing)

		c.fbMu.Lock()
		c.yuvCur = nextYUV
		c.fbFromYUV = true
		c.fb = nil
		c.width = nextYUV.Width
		c.height = nextYUV.Height
		c.fbMu.Unlock()

		c.recordDecodedFrameTelemetry(wireLen)
		return
	}

	c.fbMu.RLock()
	prev := c.fb
	fromYUV := c.fbFromYUV
	c.fbMu.RUnlock()
	if fromYUV {
		prev = nil
	}
	if prev == nil && !isKey && (flags&frameFlagFullJPEG == 0) {
		_ = c.RequestKeyframe()
		return
	}

	slotIdx := c.fbRingIdx
	if c.fbRingW != w || c.fbRingH != h {
		c.fbRingW = w
		c.fbRingH = h
		for i := range c.fbRing {
			c.fbRing[i] = nil
			c.fbDirtyHist[i] = c.fbDirtyHist[i][:0]
			c.fbRingValid[i] = false
		}
	}
	dst := c.fbRing[slotIdx]
	if dst == nil || dst == prev || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h || dst.Stride != w*4 {
		dst = image.NewRGBA(image.Rect(0, 0, w, h))
		c.fbRing[slotIdx] = dst
		c.fbRingValid[slotIdx] = false
	}

	// Copy only the dirty rects written by the other two ring slots since dst was last used,
	// avoiding a 16.38 MB full-frame memcpy on steady-state 2560x1600 delta frames.
	useSync := c.fbRingValid[slotIdx] && prev != nil && !isKey && (flags&frameFlagFullJPEG == 0)
	var syncRects []image.Rectangle
	if useSync {
		prev1 := (slotIdx + 1) % len(c.fbRing)
		prev2 := (slotIdx + 2) % len(c.fbRing)
		if len(c.fbDirtyHist[prev1])+len(c.fbDirtyHist[prev2]) <= 256 {
			syncRects = make([]image.Rectangle, 0, len(c.fbDirtyHist[prev1])+len(c.fbDirtyHist[prev2]))
			syncRects = append(syncRects, c.fbDirtyHist[prev1]...)
			syncRects = append(syncRects, c.fbDirtyHist[prev2]...)
		} else {
			useSync = false
		}
	}

	nextFB, _, decErr := ApplyFramePatchWithDirtyRects(dst, prev, syncRects, useSync, pkt, &c.fbDirtyHist[slotIdx])
	if decErr != nil || nextFB == nil {
		_ = c.RequestKeyframe()
		return
	}
	c.fbRing[slotIdx] = nextFB
	c.fbRingValid[slotIdx] = true
	c.fbRingIdx = (slotIdx + 1) % len(c.fbRing)

	b := nextFB.Bounds()
	c.fbMu.Lock()
	c.fb = nextFB
	c.fbFromYUV = false
	c.yuvCur = nil
	c.width = b.Dx()
	c.height = b.Dy()
	c.fbMu.Unlock()

	c.recordDecodedFrameTelemetry(wireLen)
}

// ProtocolLogs returns recent handshake and session diagnostic entries.
func (c *ClientSession) ProtocolLogs() []string {
	if c.plog == nil {
		return nil
	}
	return c.plog.Lines()
}

// State returns the current lifecycle state of the session.
func (c *ClientSession) State() protocol.SessionState {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.state
}

// Stats returns live byte and frame counters for the statusbar.
func (c *ClientSession) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:     c.rxBytes.Load(),
		TXBytes:     c.txBytes.Load(),
		RXFrames:    c.rxFrames.Load(),
		TXFrames:    c.txFrames.Load(),
		ActivePeers: 1,
		StartedAt:   c.started,
	}
}

// OnStateChange subscribes a callback for session state transitions.
func (c *ClientSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	if fn == nil {
		return func() {}
	}
	c.stateMu.Lock()
	idx := len(c.listeners)
	c.listeners = append(c.listeners, fn)
	c.stateMu.Unlock()
	return func() {
		c.stateMu.Lock()
		if idx >= 0 && idx < len(c.listeners) {
			c.listeners[idx] = nil
		}
		c.stateMu.Unlock()
	}
}

// Tap is a no-op for graphical desktop sessions (satisfies `protocol.Session`).
func (c *ClientSession) Tap(_ func(protocol.Frame)) func() { return func() {} }

// RequestKeyframe asks the HostServer to transmit an immediate full keyframe refresh.
func (c *ClientSession) RequestKeyframe() error {
	return c.sendEncrypted(MsgForceKey, nil)
}

func (c *ClientSession) writePointerPacket(x, y int, buttonMask uint8) error {
	var buf [5]byte
	binary.BigEndian.PutUint16(buf[0:2], uint16(int16(max(-32768, min(32767, x)))))
	binary.BigEndian.PutUint16(buf[2:4], uint16(int16(max(-32768, min(32767, y)))))
	buf[4] = buttonMask
	return c.sendEncrypted(MsgPointer, buf[:])
}

func (c *ClientSession) flushPendingPointer() {
	c.ptrMu.Lock()
	if !c.ptrPending {
		c.ptrMu.Unlock()
		return
	}
	px, py, pm := c.ptrLatestX, c.ptrLatestY, c.ptrLatestM
	c.ptrPending = false
	c.ptrMu.Unlock()
	_ = c.writePointerPacket(px, py, pm)
}

func (c *ClientSession) pointerPumpLoop() {
	for {
		select {
		case <-c.closeCh:
			return
		case <-c.ptrWakeCh:
			c.flushPendingPointer()
		}
	}
}

// SendPointer transmits an absolute pointer coordinate and button bitmask, flushing button/wheel transitions
// immediately in order while coalescing pure high-frequency pointer motion asynchronously off the UI thread.
func (c *ClientSession) SendPointer(x, y int, buttonMask uint8) error {
	if !c.AllowInput() {
		return nil
	}
	wheelBits := buttonMask & (remotedesk.ButtonWheelUp | remotedesk.ButtonWheelDown)
	c.ptrMu.Lock()
	maskChanged := buttonMask != c.ptrLastMask || wheelBits != 0
	c.ptrLastMask = buttonMask &^ (remotedesk.ButtonWheelUp | remotedesk.ButtonWheelDown)
	if maskChanged {
		c.ptrPending = false
		c.ptrMu.Unlock()
		return c.writePointerPacket(x, y, buttonMask)
	}
	c.ptrLatestX = x
	c.ptrLatestY = y
	c.ptrLatestM = buttonMask
	c.ptrPending = true
	c.ptrMu.Unlock()
	select {
	case c.ptrWakeCh <- struct{}{}:
	default:
	}
	return nil
}

// SendKey encrypts and transmits an X11 keysym + scancode press or release event.
func (c *ClientSession) SendKey(keysym uint32, scancode uint16, down bool) error {
	if !c.AllowInput() {
		return nil
	}
	var buf [7]byte
	binary.BigEndian.PutUint32(buf[0:4], keysym)
	binary.BigEndian.PutUint16(buf[4:6], scancode)
	if down {
		buf[6] = 1
	}
	return c.sendEncrypted(MsgKey, buf[:])
}

// SendClipboard encrypts and synchronizes UTF-8 clipboard text to the remote Host.
func (c *ClientSession) SendClipboard(text string) error {
	text = sysfallback.StripTerminalControlAndANSI(text)
	if !c.AllowInput() || len(text) == 0 || len(text) > 2*1024*1024 {
		return nil
	}
	return c.sendEncrypted(MsgClipboard, []byte(text))
}

// RequestRemoteUACElevation asks the remote Windows MyDesk Host to prompt for UAC High-Integrity input helper elevation
// so elevated windows like Windows Task Manager (`Taskmgr.exe`) can be controlled remotely.
func (c *ClientSession) RequestRemoteUACElevation() error {
	if !c.AllowInput() {
		return errors.New("mydesk: input permission required to request remote UAC elevation")
	}
	raw, _ := json.Marshal(ElevationReqPayload{Action: "request_uac"})
	return c.sendEncrypted(MsgElevationReq, raw)
}

// ReleaseRemoteModifiers sends an explicit modifier-key reset sweep (`Shift`, `Ctrl`, `Alt`, `Win`) to the remote Host.
func (c *ClientSession) ReleaseRemoteModifiers() error {
	if !c.AllowInput() {
		return nil
	}
	raw, _ := json.Marshal(ElevationReqPayload{Action: "release_modifiers"})
	return c.sendEncrypted(MsgElevationReq, raw)
}

// SendSpecialCombo encrypts and triggers a special key chord (`"ctrl+alt+del"`, `"alt+tab"`, `"meta"`).
func (c *ClientSession) SendSpecialCombo(combo string) error {
	if !c.AllowInput() || strings.TrimSpace(combo) == "" {
		return nil
	}
	return c.sendEncrypted(MsgSpecialKey, []byte(strings.TrimSpace(combo)))
}

// cleanupMultiplexedChannels immediately unblocks all pending PTY shells, one-shot shell commands,
// pipelined VFS read/write RPCs, and file-clipboard pull/ready waiters when the stream terminates.
func (c *ClientSession) cleanupMultiplexedChannels(cause error) {
	errMsg := "mydesk: session closed"
	if cause != nil && strings.TrimSpace(cause.Error()) != "" {
		errMsg = cause.Error()
	}

	c.shellMu.Lock()
	activeShells := make([]*RemoteShellStream, 0, len(c.shells))
	for _, sh := range c.shells {
		activeShells = append(activeShells, sh)
	}
	c.shells = nil
	pendingExecs := c.execPending
	c.execPending = nil
	c.shellMu.Unlock()
	for _, sh := range activeShells {
		if sh != nil {
			sh.closeInternal(false, cause)
		}
	}
	for id, ch := range pendingExecs {
		if ch != nil {
			select {
			case ch <- shellExecResponse{ReqID: id, Err: errMsg}:
			default:
			}
		}
	}

	c.vfsMu.Lock()
	pendingVFS := c.vfsPending
	c.vfsPending = nil
	c.vfsMu.Unlock()
	for id, ch := range pendingVFS {
		if ch != nil {
			select {
			case ch <- vfsRPCResponse{ReqID: id, Err: errMsg}:
			default:
			}
		}
	}

	c.clipPullMu.Lock()
	pendingClipPull := c.clipPullPending
	c.clipPullPending = nil
	c.clipPullMu.Unlock()
	for id, ch := range pendingClipPull {
		if ch != nil {
			select {
			case ch <- ClipFilePullResp{ReqID: id, Err: errMsg}:
			default:
			}
		}
	}

	c.clipReadyMu.Lock()
	readyWaiters := c.clipReadyWaiters
	c.clipReadyWaiters = nil
	c.clipReadyMu.Unlock()
	for _, ch := range readyWaiters {
		if ch != nil {
			close(ch)
		}
	}
}

// Close cleanly tears down the E2EE viewer session.
func (c *ClientSession) Close() error {
	c.closeOnce.Do(func() {
		c.setState(protocol.StateClosed, nil)
		close(c.closeCh)
		if c.encConn != nil {
			_ = c.encConn.Close()
		}
		c.decodeMu.Lock()
		if c.h264Dec != nil {
			_ = c.h264Dec.Close()
			c.h264Dec = nil
		}
		c.decodeMu.Unlock()
		c.cleanupMultiplexedChannels(nil)
	})
	return nil
}

func (c *ClientSession) sendEncrypted(msgType uint8, payload []byte) error {
	if c.State() != protocol.StateConnected {
		return errors.New("mydesk: session is not connected")
	}
	_ = c.encConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := c.encConn.WriteMessage(msgType, payload)
	_ = c.encConn.SetWriteDeadline(time.Time{})
	if err == nil {
		c.txBytes.Add(uint64(len(payload) + 21))
		c.txFrames.Add(1)
	}
	return err
}

func (c *ClientSession) setState(st protocol.SessionState, err error) {
	c.stateMu.Lock()
	c.state = st
	c.lastErr = err
	subs := make([]func(protocol.SessionState, error), len(c.listeners))
	copy(subs, c.listeners)
	c.stateMu.Unlock()
	for _, fn := range subs {
		if fn != nil {
			fn(st, err)
		}
	}
}

func (c *ClientSession) failStream(err error) {
	select {
	case <-c.closeCh:
		return
	default:
	}
	if err == nil {
		err = errors.New("remote server closed connection")
	}
	target := c.uri
	if target == "" {
		target = c.remoteHost
	}
	classified := ClassifyProtocolError(err, "stream", target, c.viaRelay)
	if c.tracer != nil {
		c.tracer.Debugf(1, "session", "Stream terminated (transport=%s, via_relay=%v): %v", c.transportMode, c.viaRelay, classified)
	}
	c.plog.Logf("MyDesk stream disconnected: %v", classified)
	c.setState(protocol.StateError, classified)
	if c.encConn != nil {
		_ = c.encConn.Close()
	}
	c.cleanupMultiplexedChannels(classified)
}

func (c *ClientSession) keepaliveLoop() {
	if c.lastRxNano.Load() == 0 {
		c.lastRxNano.Store(time.Now().UnixNano())
	}
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case now := <-ticker.C:
			lastRx := c.lastRxNano.Load()
			idle := time.Duration(now.UnixNano() - lastRx)
			if lastRx > 0 && idle > 4500*time.Millisecond {
				detail := fmt.Sprintf("mydesk: remote host heartbeat timeout after %dms without incoming frames (transport=%s)",
					idle.Milliseconds(), c.transportMode)
				c.failStream(NewProtocolError(StatusHeartbeatTimeout, "keepalive", c.remoteHost, detail, ErrHeartbeatTimeout))
				return
			}
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(now.UnixNano()))
			if err := c.sendEncrypted(MsgPing, ts[:]); err != nil {
				c.failStream(ClassifyProtocolError(err, "stream", c.remoteHost, c.viaRelay))
				return
			}
		}
	}
}

func (c *ClientSession) readLoop() {
	c.lastRxNano.Store(time.Now().UnixNano())
	for {
		select {
		case <-c.closeCh:
			return
		default:
		}
		_ = c.encConn.SetReadDeadline(time.Now().Add(6 * time.Second))
		msgType, payload, err := c.encConn.ReadMessage()
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				detail := fmt.Sprintf("mydesk: remote host heartbeat timeout (6s read deadline exceeded on %s)", c.transportMode)
				c.failStream(NewProtocolError(StatusHeartbeatTimeout, "keepalive", c.remoteHost, detail, ErrHeartbeatTimeout))
				return
			}
			c.failStream(err)
			return
		}
		c.lastRxNano.Store(time.Now().UnixNano())
		wireLen := uint64(len(payload) + 21)
		c.rxBytes.Add(wireLen)
		c.rxFrames.Add(1)

		switch msgType {
		case MsgDisconnect:
			reason := sysfallback.SanitizePeerDisplayString(strings.TrimSpace(string(payload)), 160)
			if reason == "" {
				reason = "remote server closed session"
			}
			c.failStream(NewProtocolError(StatusSessionClosed, "session", c.remoteHost, "mydesk: "+reason, ErrSessionClosedByHost))
			return
		case MsgFramePatch:
			c.applyDecodedFramePatch(payload, int(wireLen), false, false)

		case MsgCursorShape:
			if sh, sErr := DecodeCursorShapePayload(payload); sErr == nil && sh != nil {
				c.curMu.Lock()
				if c.cursorShapes == nil {
					c.cursorShapes = make(map[uint64]*cachedRemoteCursorShape, 16)
				} else if len(c.cursorShapes) >= 64 {
					clear(c.cursorShapes)
				}
				c.cursorShapes[sh.shapeID] = sh
				c.curMu.Unlock()
				c.cursorSeq.Add(1)
			}

		case MsgCursorPos:
			if vis, cx, cy, sid, pErr := DecodeCursorPosPayload(payload); pErr == nil {
				c.curMu.Lock()
				c.cursorVisible = vis
				c.cursorX = cx
				c.cursorY = cy
				if sid != 0 {
					c.cursorShapeID = sid
				}
				c.curMu.Unlock()
				c.cursorSeq.Add(1)
			}

		case MsgServerInfo:
			if len(payload) >= 5 {
				flags := payload[0]
				c.allowInput.Store(flags&ServerInfoFlagInput != 0)
				c.allowFiles.Store(flags&ServerInfoFlagFiles != 0)
				c.allowShell.Store(flags&ServerInfoFlagShell != 0)
			}

		case MsgDisplayList:
			var dl DisplayListPayload
			if json.Unmarshal(payload, &dl) == nil {
				c.ctrlMu.Lock()
				if len(dl.Displays) > 0 {
					c.displays = dl.Displays
				}
				if dl.ActiveDisplay != "" {
					c.activeDisplay = dl.ActiveDisplay
				}
				if dl.QualityMode != "" {
					c.qualityMode = dl.QualityMode
				}
				if dl.TargetFPS > 0 {
					c.maxFPS = dl.TargetFPS
				}
				if dl.StreamResolution != "" && c.streamResolution != "fit" {
					if c.streamResolution == dl.StreamResolution || time.Since(c.lastResReqAt) > 1200*time.Millisecond {
						c.streamResolution = dl.StreamResolution
					}
				}
				if dl.PhysicalWidth > 0 && dl.PhysicalHeight > 0 {
					c.physicalW = dl.PhysicalWidth
					c.physicalH = dl.PhysicalHeight
				}
				if dl.LogicalWidth > 0 && dl.LogicalHeight > 0 {
					c.logicalW = dl.LogicalWidth
					c.logicalH = dl.LogicalHeight
				}
				if dl.ScaleFactor > 0 {
					c.scaleFactor = dl.ScaleFactor
				}
				if dl.CaptureBackend != "" {
					c.captureBackend = dl.CaptureBackend
				}
				if len(dl.HostModes) > 0 {
					c.hostModes = dl.HostModes
				}
				c.lastModeErr = dl.LastModeError
				c.ctrlMu.Unlock()
			}

		case MsgClipboard:
			if len(payload) > 0 && len(payload) <= 2*1024*1024 {
				txt := sysfallback.StripTerminalControlAndANSI(string(payload))
				if txt != "" {
					c.clipMu.Lock()
					c.lastRemoteClip = txt
					cb := c.onClipText
					c.clipMu.Unlock()
					if cb != nil {
						cb(txt)
					}
				}
			}

		case MsgClipFilesOffer:
			go c.handleIncomingClipFilesOffer(payload)

		case MsgClipFilePullReq:
			go c.handleIncomingClipPullReq(payload)

		case MsgClipFilePullResp:
			c.deliverClipPullResp(payload)

		case MsgClipFilesReady:
			c.handleIncomingClipFilesReady(payload)

		case MsgHostStatus:
			var hs HostStatusPayload
			if json.Unmarshal(payload, &hs) == nil {
				hs.ForegroundTitle = sysfallback.SanitizePeerDisplayString(hs.ForegroundTitle, 80)
				c.hostStatusMu.Lock()
				c.hostStatus = hs
				c.hostStatusMu.Unlock()
			}

		case MsgVFSResp:
			c.deliverVFSResponse(payload)

		case MsgShellOpen:
			c.deliverShellOpenAck(payload)

		case MsgShellData:
			c.deliverShellData(payload)

		case MsgShellClose:
			c.deliverShellClose(payload)

		case MsgShellExecResp:
			c.deliverShellExecResp(payload)

		case MsgPing:
			_ = c.sendEncrypted(MsgPong, payload)

		case MsgPong:
			if len(payload) >= 8 {
				sentNs := int64(binary.BigEndian.Uint64(payload[0:8]))
				if sentNs > 0 {
					rttUs := time.Since(time.Unix(0, sentNs)).Microseconds()
					if rttUs >= 0 {
						c.rttMicros.Store(rttUs)
					}
				}
			}
		}
	}
}

type prefixedBannerConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixedBannerConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func tryProbeDirectMRDPEndpoint(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	allowDirectUDP bool,
	transportReq string,
	target string,
	plog *remotedesk.ProtoLogBuffer,
) (net.Conn, string, error) {
	if allowDirectUDP && (transportReq == "udp" || transportReq == "" || transportReq == "auto") {
		uCtx, uCancel := context.WithTimeout(ctx, 240*time.Millisecond)
		udpStream, uErr := DialUDPStream(uCtx, target, TransportLANDirectUDP)
		uCancel()
		if uErr == nil && udpStream != nil {
			plog.Logf("[%s] Direct low-latency UDP stream connected to %s", StatusDialing, target)
			return udpStream, TransportLANDirectUDP, nil
		}
	}
	pCtx, pCancel := context.WithTimeout(ctx, 800*time.Millisecond)
	c, err := dialFn(pCtx, "tcp", target)
	pCancel()
	if err != nil || c == nil {
		return nil, "", err
	}
	// MRDP HostServer speaks first (`"MRDP\x01"`), whereas MRLY RelayServer waits for client bytes.
	var hdr [5]byte
	_ = c.SetReadDeadline(time.Now().Add(160 * time.Millisecond))
	n, rErr := c.Read(hdr[:])
	_ = c.SetReadDeadline(time.Time{})
	if n >= 4 && string(hdr[:4]) == "MRDP" {
		if tcConn, ok := c.(*net.TCPConn); ok {
			_ = tcConn.SetNoDelay(true)
			_ = tcConn.SetKeepAlive(true)
			_ = tcConn.SetKeepAlivePeriod(5 * time.Second)
		}
		plog.Logf("[%s] Verified direct MRDP TCP Host %s", StatusDialing, target)
		return &prefixedBannerConn{Conn: c, prefix: append([]byte(nil), hdr[:n]...)}, TransportLANDirectTCP, nil
	}
	_ = rErr
	_ = c.Close()
	return nil, "", nil
}

// RequestRemoteConsoleHandoff asks a remote Windows MyDesk Host to transfer its disconnected or active RDP (`3389`)
// session onto the local physical/virtual `console` display (`tscon /dest:console`) to restore GPU capture.
func (c *ClientSession) RequestRemoteConsoleHandoff() error {
	raw, err := json.Marshal(ElevationReqPayload{Action: "handoff_console"})
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgElevationReq, raw)
}

// RequestRemoteServiceInstall asks a remote Windows MyDesk Host to install and start the `LocalSystem` Windows Service
// (`myterm-mydesk-svc`) so `Winlogon` lock screens and disconnected `3389` sessions stay controllable.
func (c *ClientSession) RequestRemoteServiceInstall() error {
	raw, err := json.Marshal(ElevationReqPayload{Action: "install_service"})
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgElevationReq, raw)
}

// RequestRemoteMacPermissions asks a remote macOS MyDesk Host to prompt for missing Screen Recording / Accessibility
// authorization and open the corresponding macOS System Settings -> Privacy & Security pane.
func (c *ClientSession) RequestRemoteMacPermissions() error {
	raw, err := json.Marshal(ElevationReqPayload{Action: "mac_request_permissions"})
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgElevationReq, raw)
}

// RequestRemoteMacTCCReset asks a remote macOS MyDesk Host to clear stale ad-hoc CDHash TCC entries via
// `tccutil reset` and re-register the running binary in System Settings.
func (c *ClientSession) RequestRemoteMacTCCReset() error {
	raw, err := json.Marshal(ElevationReqPayload{Action: "mac_reset_tcc"})
	if err != nil {
		return err
	}
	return c.sendEncrypted(MsgElevationReq, raw)
}
