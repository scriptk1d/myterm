// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"myterm/pkg/webshare"
)

// HostStartError carries a deterministic CLI exit code and stable reason code for two-phase HostServer startup failures.
type HostStartError struct {
	ExitCode   int
	ReasonCode string
	Message    string
}

func (e *HostStartError) Error() string {
	if e == nil {
		return ""
	}
	if e.ReasonCode != "" && e.Message != "" {
		return e.ReasonCode + ": " + e.Message
	}
	if e.Message != "" {
		return e.Message
	}
	return e.ReasonCode
}

// SetRevocationCallback registers a listener notified whenever the OS revokes an active desktop capture/input grant
// (for example, Wayland `org.freedesktop.portal.Session::Closed`).
func (s *HostServer) SetRevocationCallback(fn func(reasonCode, detail string)) {
	if s == nil {
		return
	}
	s.prepMu.Lock()
	s.onRevoked = fn
	s.prepMu.Unlock()
}

// SetAllowViewOnlyDowngrade updates the persisted view-only fallback policy on `HostServer` during live config reloads.
func (s *HostServer) SetAllowViewOnlyDowngrade(allow bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg.AllowViewOnlyDowngrade = allow
	s.mu.Unlock()
}

// IsViewOnlyDowngraded reports whether the active HostServer session was explicitly downgraded to view-only
// because the OS granted screen capture without input permission while `AllowViewOnlyDowngrade` was true.
func (s *HostServer) IsViewOnlyDowngraded() bool {
	if s == nil {
		return false
	}
	return s.viewOnlyDowngraded.Load()
}

// ActiveCaptureBackendName returns the live capture backend identifier (`"dxgi"`, `"gdi"`, `"x11"`, `"wayland"`, `"screencapturekit"`, `"coregraphics"`, `"custom"`).
func (s *HostServer) ActiveCaptureBackendName() string {
	if s == nil {
		return ""
	}
	if b := s.activeCaptureBackend(); b != "" {
		return b
	}
	s.mu.RLock()
	hasCustom := s.cfg.CustomCapturer != nil
	x11Override := strings.TrimSpace(s.cfg.X11Display)
	s.mu.RUnlock()
	if hasCustom {
		return "custom"
	}
	switch runtime.GOOS {
	case "windows":
		return "dxgi/gdi"
	case "darwin":
		return "screencapturekit"
	case "linux":
		if x11Override == "" && webshare.IsWaylandSession() {
			if s.capturer != nil {
				if pb := s.capturer.WaylandPipelineBackend(); pb != "" {
					return "wayland-" + pb
				}
			}
			return "wayland-portal"
		}
		return "x11"
	default:
		return runtime.GOOS
	}
}

func (s *HostServer) setPendingPrepCancel(cancel context.CancelFunc) {
	s.prepMu.Lock()
	s.prepCancel = cancel
	s.prepMu.Unlock()
}

func (s *HostServer) cancelPendingPrepContext() {
	s.prepMu.Lock()
	fn := s.prepCancel
	s.prepCancel = nil
	s.prepMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *HostServer) handleOSPortalRevocation() {
	if s == nil {
		return
	}
	s.prepMu.Lock()
	cb := s.onRevoked
	s.prepMu.Unlock()
	s.Stop()
	if cb != nil {
		cb("ERR_SESSION_REVOKED", "desktop sharing session was closed or revoked by the local desktop environment")
	}
}

// StartTwoPhase executes strict two-phase HostServer startup:
//  1. Validates parameters, preflights OS graphical session/TCC/X11/Wayland Portal permissions, and enforces
//     the capture-only downgrade gate BEFORE opening any TCP/UDP network listener.
//  2. Opens TCP/UDP `:21119`, LAN discovery, and outbound Relay Hub registration only after OS readiness succeeds.
func (s *HostServer) StartTwoPhase(ctx context.Context, cfg HostConfig, onPhase func(phase string)) (string, error) {
	s.Stop()

	pw := strings.TrimSpace(cfg.AccessPassword)
	if pw == "" {
		return "", &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    "mydesk: access password cannot be empty",
		}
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
		return "", &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    "mydesk: relay-only mode requires a non-empty relay server address",
		}
	}
	if !relayOnly && bind == "" {
		bind = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	prepCtx, prepCancel := context.WithTimeout(ctx, 95*time.Second)
	s.setPendingPrepCancel(prepCancel)
	defer func() {
		s.setPendingPrepCancel(nil)
		prepCancel()
	}()

	var (
		inp                InputInjector
		ownInp             bool
		viewOnlyDowngraded bool
	)

	// Phase 1: OS Session & Permission Preflight / Authorization (before binding network listeners).
	if cfg.CustomCapturer == nil {
		if s.capturer != nil {
			s.capturer.SetX11Display(cfg.X11Display)
			s.capturer.SetWaylandRestoreToken(cfg.WaylandRestoreToken)
			s.capturer.SetWaylandRestoreTokenCallback(cfg.OnWaylandRestoreToken)
			s.capturer.SetWaylandSessionClosedCallback(s.handleOSPortalRevocation)
		}

		switch runtime.GOOS {
		case "darwin":
			var macPerm MacPermissionStatus
			if cfg.CustomMacPermissionStatus != nil {
				macPerm = cfg.CustomMacPermissionStatus()
			} else {
				macPerm = QueryMacPermissionStatus()
			}
			if !macPerm.ScreenRecordingGranted {
				if cfg.CustomMacPermissionStatus == nil {
					EnsureMacHostPermissionsRegisteredOnce(cfg.AllowInput)
				}
				return "", &HostStartError{
					ExitCode:   11,
					ReasonCode: "ERR_TCC_SCREEN_DENIED",
					Message:    "macOS Screen Recording permission is not granted for the running application bundle",
				}
			}
			if cfg.AllowInput && cfg.CustomInput == nil && !macPerm.AccessibilityGranted {
				if !cfg.AllowViewOnlyDowngrade {
					if cfg.CustomMacPermissionStatus == nil {
						EnsureMacHostPermissionsRegisteredOnce(true)
					}
					return "", &HostStartError{
						ExitCode:   11,
						ReasonCode: "ERR_TCC_ACCESSIBILITY_DENIED",
						Message:    "macOS Accessibility permission is not granted; enable allow_view_only_downgrade to permit view-only sharing",
					}
				}
				cfg.AllowInput = false
				viewOnlyDowngraded = true
			}

		case "linux":
			isWayland := strings.TrimSpace(cfg.X11Display) == "" && webshare.IsWaylandSession()
			if isWayland {
				if onPhase != nil {
					onPhase("authorizing")
				}
				var prepErr error
				if s.capturer == nil {
					prepErr = errors.New("screen capturer unavailable")
				} else if cfg.AllowInput {
					prepErr = s.capturer.PrepareRemoteDesktopSession(prepCtx, cfg.SourceDisplay, 80)
				} else {
					prepErr = s.capturer.PrepareSession(prepCtx, cfg.SourceDisplay, 80)
				}
				if prepErr != nil {
					if errors.Is(prepErr, context.Canceled) || prepCtx.Err() == context.Canceled {
						return "", context.Canceled
					}
					msg := prepErr.Error()
					lowMsg := strings.ToLower(msg)
					if strings.Contains(msg, "取消") || strings.Contains(msg, "拒绝") || strings.Contains(lowMsg, "denied") || strings.Contains(lowMsg, "cancel") {
						return "", &HostStartError{
							ExitCode:   11,
							ReasonCode: "ERR_PERMISSION_DENIED",
							Message:    msg,
						}
					}
					return "", &HostStartError{
						ExitCode:   14,
						ReasonCode: "ERR_BACKEND_UNAVAILABLE",
						Message:    msg,
					}
				}
				if cfg.AllowInput && cfg.CustomInput == nil && (s.capturer == nil || !s.capturer.HasWaylandRemoteInput()) {
					if !cfg.AllowViewOnlyDowngrade {
						if s.capturer != nil {
							s.capturer.Close()
						}
						return "", &HostStartError{
							ExitCode:   11,
							ReasonCode: "ERR_CAPTURE_ONLY_FORBIDDEN",
							Message:    "Wayland desktop portal granted screen capture without keyboard/pointer input; enable allow_view_only_downgrade to allow view-only sessions",
						}
					}
					cfg.AllowInput = false
					viewOnlyDowngraded = true
				}
			} else {
				// Native Linux X11 preflight: verify X11 socket, .Xauthority cookie, and root frame capture before listening.
				if s.capturer == nil {
					return "", &HostStartError{
						ExitCode:   14,
						ReasonCode: "ERR_BACKEND_UNAVAILABLE",
						Message:    "X11 screen capturer unavailable",
					}
				}
				if err := s.capturer.PreflightX11Capture(cfg.X11Display); err != nil {
					return "", &HostStartError{
						ExitCode:   14,
						ReasonCode: "ERR_BACKEND_UNAVAILABLE",
						Message:    fmt.Sprintf("X11 capture preflight failed: %v", err),
					}
				}
				if cfg.AllowInput && cfg.CustomInput == nil {
					candidateInp := NewOSInputInjector(cfg.X11Display)
					if xerr := preflightOptionalInputInjector(candidateInp); xerr != nil {
						_ = candidateInp.Close()
						if !cfg.AllowViewOnlyDowngrade {
							s.capturer.Close()
							return "", &HostStartError{
								ExitCode:   11,
								ReasonCode: "ERR_CAPTURE_ONLY_FORBIDDEN",
								Message:    fmt.Sprintf("X11 XTEST input extension unavailable (%v); enable allow_view_only_downgrade for view-only sharing", xerr),
							}
						}
						cfg.AllowInput = false
						viewOnlyDowngraded = true
					} else {
						inp = candidateInp
						ownInp = true
					}
				}
			}
		}
	}

	if err := prepCtx.Err(); err != nil {
		if ownInp && inp != nil {
			_ = inp.Close()
		}
		if s.capturer != nil {
			s.capturer.Close()
		}
		return "", err
	}

	if inp == nil {
		if cfg.CustomInput != nil {
			inp = cfg.CustomInput
		} else {
			inp = NewOSInputInjector(cfg.X11Display)
			ownInp = true
		}
	}
	if wb, ok := inp.(interface {
		BindWaylandCapturer(*webshare.HostScreenCapturer)
	}); ok && s.capturer != nil {
		wb.BindWaylandCapturer(s.capturer)
	}

	// Phase 2: Bind Direct TCP/UDP Listeners, LAN Responder, and Outbound Relay Registration.
	var (
		ln         net.Listener
		udpLn      *UDPListener
		actualAddr string
		bindHost   string
		directPort int
	)
	if !relayOnly {
		var err error
		ln, err = net.Listen("tcp", bind)
		if err != nil {
			if ownInp && inp != nil {
				_ = inp.Close()
			}
			if s.capturer != nil {
				s.capturer.Close()
			}
			code := 12
			reason := "ERR_BIND_CONFLICT"
			if !isAddrInUseError(err) {
				reason = "ERR_BIND_CONFLICT"
			}
			return "", &HostStartError{
				ExitCode:   code,
				ReasonCode: reason,
				Message:    fmt.Sprintf("failed to bind MyDesk listener on %s: %v", bind, err),
			}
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

	srvCtx, cancel := context.WithCancel(context.Background())

	s.viewOnlyDowngraded.Store(viewOnlyDowngraded)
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
		wantsDefaultPort := cfg.DiscoveryPort > 0 || !strings.HasSuffix(strings.TrimSpace(bind), ":0")
		if wantsDefaultPort {
			lanResp, _ = startLANDiscoveryResponder(srvCtx, s, bindHost, directPort, cfg.DiscoveryPort)
		}
	}

	s.mu.Lock()
	s.cfg = cfg
	s.ln = ln
	s.udpLn = udpLn
	s.lanResponder = lanResp
	s.listen = actualAddr
	s.deviceID = devID
	s.serverCtx = srvCtx
	s.cancel = cancel
	s.input = inp
	s.ownInput = ownInp
	s.restartRelayLoopLocked()
	s.mu.Unlock()

	if ln != nil {
		go s.acceptLoop(srvCtx, ln, TransportLANDirectTCP)
	}
	if udpLn != nil {
		go s.acceptLoop(srvCtx, udpLn, TransportLANDirectUDP)
	}
	go s.captureBroadcastLoop(srvCtx)
	go s.hostClipboardWatchLoop(srvCtx)

	return actualAddr, nil
}

func preflightOptionalInputInjector(inp InputInjector) error {
	if inp == nil {
		return errors.New("nil input injector")
	}
	if pf, ok := inp.(interface{ PreflightX11Input() error }); ok {
		return pf.PreflightX11Input()
	}
	return nil
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address")
}
