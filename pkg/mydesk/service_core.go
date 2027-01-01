// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"errors"
	"fmt"
	"image"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"myterm/pkg/vault"
)

// LocalIndicatorDriver abstracts the visible local status indicator and interactive viewer-approval surface
// so `ServiceCore` remains 100% free of `workbench.AppState`, `ui.Signal`, and full-GUI window dependencies.
type LocalIndicatorDriver interface {
	BackendName() string
	ApprovalSurfaceAvailable() bool
	NotifyStateChanged()
	RunForegroundLoop(ctx context.Context, core *ServiceCore, onReady func()) error
	Close()
}

// ServiceCoreConfig configures a UI-independent `ServiceCore` instance.
type ServiceCoreConfig struct {
	AppID                     string
	AppTitle                  string
	Version                   string
	Mode                      string // "background" or "gui"
	OwnerKind                 string // "background_session", "gui_embedded", "windows_scm"
	VaultPath                 string
	MasterPassword            string
	ControlSocketPath         string
	HostServer                *HostServer
	Indicator                 LocalIndicatorDriver
	CustomCapture             func() (rgba *image.RGBA, jpegBytes []byte, width, height int, err error)
	CustomInput               InputInjector
	CustomSessionResolver     func(targetDisplay string) (PlatformSessionInfo, error)
	CustomSessionHealthProbe  func(cur PlatformSessionInfo) (blocked bool, reasonCode, detail string)
	CustomLauncher            func(ctx context.Context, appID, targetDisplay string) error
	CustomMacPermissionStatus func() MacPermissionStatus
	CustomPrepareHook         func(ctx context.Context) error
}

type startOperation struct {
	epoch  uint64
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// ServiceCore implements the unified 6-phase lifecycle (`stopped`, `starting`, `authorizing`, `running`, `blocked`, `stopping`, `failed`),
// 4-dimension health telemetry (`capture`, `input`, `approval`, `relay`), single-owner local IPC control handler,
// and Single-Writer Vault synchronization for MyDesk Host.
type ServiceCore struct {
	cfg ServiceCoreConfig
	srv *HostServer

	mu                 sync.Mutex
	phase              string
	reasonCode         string
	detail             string
	sessInfo           PlatformSessionInfo
	epochSeq           uint64
	stopRequestedEpoch uint64
	inFlight           *startOperation
	ipcSrv             *ControlIPCServer
	watchCancel        context.CancelFunc
	shuttingDown       bool
}

// NewServiceCore constructs a decoupled `ServiceCore`.
func NewServiceCore(cfg ServiceCoreConfig) *ServiceCore {
	if strings.TrimSpace(cfg.AppID) == "" {
		cfg.AppID = "myterm"
	}
	if strings.TrimSpace(cfg.AppTitle) == "" {
		cfg.AppTitle = cfg.AppID
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "background"
	}
	if strings.TrimSpace(cfg.OwnerKind) == "" {
		cfg.OwnerKind = "background_session"
	}
	if strings.TrimSpace(cfg.ControlSocketPath) == "" {
		cfg.ControlSocketPath = DefaultUserControlSocketPath(cfg.AppID)
	}
	srv := cfg.HostServer
	if srv == nil {
		srv = NewHostServer()
	}
	core := &ServiceCore{
		cfg:   cfg,
		srv:   srv,
		phase: "stopped",
	}
	srv.SetRevocationCallback(func(reasonCode, detail string) {
		core.mu.Lock()
		if core.phase == "running" || core.phase == "blocked" || core.phase == "authorizing" {
			core.phase = "blocked"
			core.reasonCode = reasonCode
			core.detail = detail
		}
		core.mu.Unlock()
		core.notifyIndicator()
	})
	srv.SetApprovalChangeCallback(func() { core.notifyIndicator() })
	srv.SetViewerChangeCallback(func() { core.notifyIndicator() })
	return core
}

// Host returns the underlying `*HostServer` managed by `ServiceCore`.
func (c *ServiceCore) Host() *HostServer {
	if c == nil {
		return nil
	}
	return c.srv
}

func (c *ServiceCore) notifyIndicator() {
	if c != nil && c.cfg.Indicator != nil {
		c.cfg.Indicator.NotifyStateChanged()
	}
}

// BindControlIPC starts the authenticated local Unix/AF_UNIX control socket if not already bound.
func (c *ServiceCore) BindControlIPC() error {
	c.mu.Lock()
	if c.ipcSrv != nil {
		c.mu.Unlock()
		return nil
	}
	sockPath := c.cfg.ControlSocketPath
	c.mu.Unlock()

	ipcSrv, err := StartControlIPCServer(sockPath, c)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.shuttingDown {
		c.mu.Unlock()
		_ = ipcSrv.Close()
		return errors.New("service core shutting down")
	}
	c.ipcSrv = ipcSrv
	c.mu.Unlock()
	return nil
}

// Status computes an atomic, credential-free `ServiceStatusSnapshot` with 4-dimension health telemetry.
func (c *ServiceCore) Status() ServiceStatusSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *ServiceCore) statusLocked() ServiceStatusSnapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	st := ServiceStatusSnapshot{
		SchemaVersion: 1,
		ServiceID:     "mydesk",
		AppID:         c.cfg.AppID,
		Mode:          c.cfg.Mode,
		OwnerKind:     c.cfg.OwnerKind,
		OwnerPID:      os.Getpid(),
		SessionType:   c.sessInfo.SessionType,
		SessionTarget: c.sessInfo.SessionTarget,
		Phase:         c.phase,
		ReasonCode:    c.reasonCode,
		Detail:        c.detail,
		UpdatedAt:     now,
	}

	hostRunning := c.srv != nil && c.srv.IsRunning()
	var snap HostSnapshot
	if c.srv != nil {
		snap = c.srv.Snapshot()
	}

	if hostRunning {
		st.DeviceID = snap.DeviceID
		st.ListenAddr = snap.ListenAddr
		st.DirectURI = SanitizeStatusURI(c.srv.DirectURI(""))
		st.RelayURI = SanitizeStatusURI(c.srv.RelayURI())
		st.RelayConnected = snap.RelayConnected
		st.RelayError = snap.RelayError
		st.ProcessElevated = snap.ProcessElevated
		st.UACHelperActive = snap.UACHelperActive
		st.ActiveViewers = snap.ActiveViewers
		st.PendingApprovals = snap.PendingApprovals
		st.ViewOnly = !snap.AllowInput
	}

	// Build 4 independent health dimensions: capture, input, approval, relay.
	capDim := ServiceHealthItem{State: "disabled", UpdatedAt: now}
	inpDim := ServiceHealthItem{State: "disabled", UpdatedAt: now}
	appDim := ServiceHealthItem{State: "disabled", UpdatedAt: now}
	relDim := ServiceHealthItem{State: "disabled", UpdatedAt: now}

	switch c.phase {
	case "starting":
		capDim.State = "authorizing"
		inpDim.State = "authorizing"
	case "authorizing":
		capDim.State = "authorizing"
		capDim.ReasonCode = "ERR_AUTHORIZING_PENDING"
		inpDim.State = "authorizing"
		inpDim.ReasonCode = "ERR_AUTHORIZING_PENDING"
	case "failed":
		capDim.State = "error"
		capDim.ReasonCode = c.reasonCode
		capDim.Detail = c.detail
		inpDim.State = "error"
		inpDim.ReasonCode = c.reasonCode
	case "running", "blocked":
		if hostRunning {
			capDim.Backend = c.srv.ActiveCaptureBackendName()
			if c.phase == "blocked" || snap.DesktopUnavailable {
				capDim.State = "blocked"
				capDim.ReasonCode = firstNonEmptyStr(c.reasonCode, snap.DesktopIssueCode, "ERR_NO_TARGET_SESSION")
				capDim.Detail = firstNonEmptyStr(c.detail, snap.DesktopDetail)
			} else {
				capDim.State = "ready"
			}

			if snap.AllowInput {
				inpDim.Backend = c.inputBackendName()
				if c.phase == "blocked" || snap.DesktopUnavailable {
					inpDim.State = "blocked"
					inpDim.ReasonCode = capDim.ReasonCode
					inpDim.Detail = capDim.Detail
				} else if snap.UIPIBlocked && !snap.LocalSystemActive && !snap.UACHelperActive {
					inpDim.State = "blocked"
					inpDim.ReasonCode = "WIN_UIPI_BLOCKED"
					inpDim.Detail = "elevated foreground window blocks user-mode input"
				} else {
					inpDim.State = "ready"
				}
			} else if c.srv.IsViewOnlyDowngraded() {
				inpDim.State = "degraded"
				inpDim.ReasonCode = "VIEW_ONLY_DOWNGRADE"
				inpDim.Detail = "running in explicit view-only mode without OS input permission"
			} else {
				inpDim.State = "disabled"
			}

			if snap.RequireApproval {
				if c.cfg.Indicator == nil || c.cfg.Indicator.ApprovalSurfaceAvailable() {
					appDim.State = "ready"
					if c.cfg.Indicator != nil {
						appDim.Backend = c.cfg.Indicator.BackendName()
					} else {
						appDim.Backend = "in-session"
					}
				} else {
					appDim.State = "blocked"
					appDim.ReasonCode = "ERR_APPROVAL_UI_UNAVAILABLE"
				}
			}

			if strings.TrimSpace(snap.RelayAddr) != "" {
				relDim.Backend = snap.RelayAddr
				if snap.RelayConnected {
					relDim.State = "ready"
				} else {
					relDim.State = "degraded"
					relDim.Detail = snap.RelayError
				}
			}
		} else {
			// Revoked or stopped by OS compositor while ServiceCore entered blocked state.
			capDim.State = "blocked"
			capDim.ReasonCode = c.reasonCode
			capDim.Detail = c.detail
			inpDim.State = "blocked"
			inpDim.ReasonCode = c.reasonCode
		}
	}

	st.Health = map[string]ServiceHealthItem{
		"capture":  capDim,
		"input":    inpDim,
		"approval": appDim,
		"relay":    relDim,
	}

	// Strict `controllable` invariant:
	// true IF AND ONLY IF phase == "running", capture is "ready", and remote input is enabled + "ready".
	st.Controllable = st.Phase == "running" &&
		capDim.State == "ready" &&
		snap.AllowInput &&
		inpDim.State == "ready"
	return st
}

func (c *ServiceCore) inputBackendName() string {
	if c.cfg.CustomInput != nil {
		return "custom"
	}
	switch runtime.GOOS {
	case "windows":
		return "win32-sendinput"
	case "darwin":
		return "cgeventpost"
	case "linux":
		if c.sessInfo.SessionType == "linux-wayland" {
			return "wayland-remotedesktop-portal"
		}
		return "x11-xtest"
	default:
		return runtime.GOOS
	}
}

// Start initiates or joins an idempotent two-phase MyDesk Host startup.
// If `waitTimeout > 0` elapses while interactive OS authorization is still pending, `Start` leaves the
// authorization running in the background and returns `phase == "authorizing"` with exit code `10` (`ERR_AUTHORIZING_PENDING`).
func (c *ServiceCore) Start(ctx context.Context, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	if c.shuttingDown {
		st := c.statusLocked()
		c.mu.Unlock()
		return st, &HostStartError{ExitCode: 14, ReasonCode: "ERR_BACKEND_UNAVAILABLE", Message: "service is shutting down"}
	}
	if (c.phase == "running" || c.phase == "blocked") && c.srv != nil && c.srv.IsRunning() {
		st := c.statusLocked()
		c.mu.Unlock()
		return st, nil
	}
	op := c.inFlight
	if op == nil {
		c.epochSeq++
		opCtx, opCancel := context.WithCancel(context.Background())
		op = &startOperation{
			epoch:  c.epochSeq,
			cancel: opCancel,
			done:   make(chan struct{}),
		}
		c.inFlight = op
		c.phase = "starting"
		c.reasonCode = ""
		c.detail = ""
		go c.executeStartAsync(opCtx, op, strings.TrimSpace(targetDisplay))
	}
	c.mu.Unlock()
	c.notifyIndicator()

	if waitTimeout <= 0 {
		waitTimeout = 95 * time.Second
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case <-op.done:
		st := c.Status()
		return st, op.err
	case <-timer.C:
		st := c.Status()
		if st.Phase == "starting" || st.Phase == "authorizing" {
			st.Phase = "authorizing"
			st.ReasonCode = "ERR_AUTHORIZING_PENDING"
			if st.Detail == "" {
				st.Detail = "waiting for desktop user to complete OS screen/input permission dialog"
			}
			return st, &HostStartError{
				ExitCode:   10,
				ReasonCode: "ERR_AUTHORIZING_PENDING",
				Message:    st.Detail,
			}
		}
		return st, op.err
	case <-ctx.Done():
		st := c.Status()
		return st, ctx.Err()
	}
}

func (c *ServiceCore) executeStartAsync(opCtx context.Context, op *startOperation, targetDisplay string) {
	var finalErr error
	defer func() {
		op.err = finalErr
		c.mu.Lock()
		if c.inFlight == op {
			c.inFlight = nil
		}
		c.mu.Unlock()
		close(op.done)
		c.notifyIndicator()
	}()

	// 1. Validate target graphical session.
	sessInfo, sessErr := c.resolveGraphicalSession(targetDisplay)
	if sessErr != nil {
		finalErr = sessErr
		c.failOperationIfActive(op.epoch, sessErr)
		return
	}
	c.mu.Lock()
	if c.stopRequestedEpoch >= op.epoch {
		c.phase = "stopped"
		c.mu.Unlock()
		return
	}
	c.sessInfo = sessInfo
	c.mu.Unlock()

	// 2. Load persisted MyDesk configuration from Vault via Single-Writer lock (or auto-unlock via OS Keychain).
	var stored vault.StoredMyDeskConfig
	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		sec, _, lErr := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
		if lErr != nil {
			if errors.Is(lErr, vault.ErrPasswordRequired) {
				finalErr = &HostStartError{
					ExitCode:   13,
					ReasonCode: "ERR_VAULT_LOCKED",
					Message:    "encrypted vault is locked and no master key is stored in the OS Keychain",
				}
			} else {
				finalErr = &HostStartError{
					ExitCode:   14,
					ReasonCode: "ERR_BACKEND_UNAVAILABLE",
					Message:    fmt.Sprintf("failed to read vault configuration: %v", lErr),
				}
			}
			c.failOperationIfActive(op.epoch, finalErr)
			return
		}
		stored = sec
	}

	hostCfg, normStored, mutated := BuildHostConfigFromStored(stored)
	if mutated && strings.TrimSpace(c.cfg.VaultPath) != "" {
		_, _ = vault.UpdateMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword, func(cur *vault.StoredMyDeskConfig) error {
			if strings.TrimSpace(cur.DeviceID) == "" {
				cur.DeviceID = normStored.DeviceID
			}
			if strings.TrimSpace(cur.AccessPassword) == "" {
				cur.AccessPassword = normStored.AccessPassword
			}
			if strings.TrimSpace(cur.BindAddr) == "" {
				cur.BindAddr = normStored.BindAddr
			}
			return nil
		})
	}

	// Enforce local viewer-approval UI availability when RequireApproval is enabled.
	if hostCfg.RequireApproval && c.cfg.Indicator != nil && !c.cfg.Indicator.ApprovalSurfaceAvailable() {
		finalErr = &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    "RequireApproval is enabled, but no local interactive approval indicator is reachable in this session",
		}
		c.failOperationIfActive(op.epoch, finalErr)
		return
	}

	if sessInfo.X11Display != "" && hostCfg.X11Display == "" {
		hostCfg.X11Display = sessInfo.X11Display
	}
	if c.cfg.CustomCapture != nil {
		hostCfg.CustomCapturer = c.cfg.CustomCapture
		hostCfg.DisableUDP = true
		hostCfg.DisableLANDiscovery = true
	}
	if c.cfg.CustomInput != nil {
		hostCfg.CustomInput = c.cfg.CustomInput
	}
	if c.cfg.CustomMacPermissionStatus != nil {
		hostCfg.CustomMacPermissionStatus = c.cfg.CustomMacPermissionStatus
	}
	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		vaultPath := c.cfg.VaultPath
		masterPw := c.cfg.MasterPassword
		hostCfg.OnWaylandRestoreToken = func(newTok string) {
			_, _ = vault.UpdateMyDeskSection(vaultPath, masterPw, func(cur *vault.StoredMyDeskConfig) error {
				cur.WaylandRestoreToken = strings.TrimSpace(newTok)
				return nil
			})
		}
	}

	// Optional test hook for deterministic simulation of pending OS/Portal authorization dialogs.
	if c.cfg.CustomPrepareHook != nil {
		c.setPhaseIfEpoch(op.epoch, "authorizing", "ERR_AUTHORIZING_PENDING", "awaiting desktop authorization")
		if pErr := c.cfg.CustomPrepareHook(opCtx); pErr != nil {
			if errors.Is(pErr, context.Canceled) || c.isStopRequested(op.epoch) {
				c.setStoppedIfEpoch(op.epoch)
				return
			}
			finalErr = classifyStartError(pErr)
			c.failOperationIfActive(op.epoch, finalErr)
			return
		}
	}

	// 3. Two-Phase HostServer startup: OS preflight/authorization BEFORE opening network ports.
	_, sErr := c.srv.StartTwoPhase(opCtx, hostCfg, func(ph string) {
		if ph == "authorizing" {
			c.setPhaseIfEpoch(op.epoch, "authorizing", "ERR_AUTHORIZING_PENDING", "awaiting Wayland portal screen/input consent")
		}
	})
	if sErr != nil {
		if errors.Is(sErr, context.Canceled) || c.isStopRequested(op.epoch) {
			c.srv.Stop()
			c.setStoppedIfEpoch(op.epoch)
			return
		}
		finalErr = classifyStartError(sErr)
		c.failOperationIfActive(op.epoch, finalErr)
		return
	}

	c.mu.Lock()
	if c.stopRequestedEpoch >= op.epoch || c.shuttingDown {
		c.mu.Unlock()
		c.srv.Stop()
		c.setStoppedIfEpoch(op.epoch)
		return
	}
	blocked, bReason, bDetail := c.probeSessionHealth(sessInfo)
	if !blocked && sessInfo.Blocked {
		blocked, bReason, bDetail = true, sessInfo.BlockReason, sessInfo.BlockDetail
	}
	if !blocked && c.srv.Snapshot().DesktopUnavailable {
		snap := c.srv.Snapshot()
		blocked = true
		bReason = firstNonEmptyStr(snap.DesktopIssueCode, "WIN_DESKTOP_UNAVAILABLE")
		bDetail = snap.DesktopDetail
	}
	if blocked {
		c.phase = "blocked"
		c.reasonCode = bReason
		c.detail = bDetail
	} else {
		c.phase = "running"
		c.reasonCode = ""
		c.detail = ""
	}
	c.startWatchdogLocked(op.epoch, sessInfo)
	c.mu.Unlock()
}

func (c *ServiceCore) startWatchdogLocked(epoch uint64, sessInfo PlatformSessionInfo) {
	if c.watchCancel != nil {
		c.watchCancel()
		c.watchCancel = nil
	}
	wCtx, wCancel := context.WithCancel(context.Background())
	c.watchCancel = wCancel

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-wCtx.Done():
				return
			case <-ticker.C:
				if c.srv == nil || !c.srv.IsRunning() {
					return
				}
				blocked, reason, detail := c.probeSessionHealth(sessInfo)
				snap := c.srv.Snapshot()
				if !blocked && snap.DesktopUnavailable {
					blocked = true
					reason = firstNonEmptyStr(snap.DesktopIssueCode, "WIN_DESKTOP_UNAVAILABLE")
					detail = snap.DesktopDetail
				}
				if blocked && reason == "ERR_SESSION_REVOKED" {
					c.srv.Stop()
					c.mu.Lock()
					if c.epochSeq == epoch && c.phase != "stopped" {
						c.phase = "stopped"
						c.reasonCode = "ERR_SESSION_REVOKED"
						c.detail = detail
					}
					c.mu.Unlock()
					c.notifyIndicator()
					return
				}
				changed := false
				c.mu.Lock()
				if c.epochSeq == epoch && (c.phase == "running" || c.phase == "blocked") {
					if blocked && (c.phase != "blocked" || c.reasonCode != reason) {
						c.phase = "blocked"
						c.reasonCode = reason
						c.detail = detail
						changed = true
					} else if !blocked && c.phase == "blocked" && c.reasonCode != "ERR_SESSION_REVOKED" {
						c.phase = "running"
						c.reasonCode = ""
						c.detail = ""
						changed = true
					}
				}
				c.mu.Unlock()
				if changed {
					c.notifyIndicator()
				}
			}
		}
	}()
}

// Stop idempotently terminates active remote control listening and immediately cancels any pending OS authorization dialog.
func (c *ServiceCore) Stop(_ context.Context) (ServiceStatusSnapshot, error) {
	c.mu.Lock()
	c.stopRequestedEpoch = c.epochSeq
	if c.watchCancel != nil {
		c.watchCancel()
		c.watchCancel = nil
	}
	if c.phase == "stopped" && c.inFlight == nil && (c.srv == nil || !c.srv.IsRunning()) {
		st := c.statusLocked()
		c.mu.Unlock()
		return st, nil
	}
	c.phase = "stopping"
	op := c.inFlight
	if op != nil && op.cancel != nil {
		op.cancel()
	}
	c.mu.Unlock()
	c.notifyIndicator()

	if c.srv != nil {
		c.srv.CancelPendingPrepare()
		c.srv.Stop()
	}
	if op != nil {
		select {
		case <-op.done:
		case <-time.After(3 * time.Second):
		}
	}

	c.mu.Lock()
	c.inFlight = nil
	c.phase = "stopped"
	c.reasonCode = ""
	c.detail = ""
	st := c.statusLocked()
	c.mu.Unlock()
	c.notifyIndicator()
	return st, nil
}

// ReloadConfigFromVault hot-applies updated Vault settings to a running `ServiceCore` without dropping active sessions
// unless listener bind address or identity changed.
func (c *ServiceCore) ReloadConfigFromVault() error {
	if strings.TrimSpace(c.cfg.VaultPath) == "" {
		return nil
	}
	stored, _, err := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
	if err != nil {
		return err
	}
	cfg, _, _ := BuildHostConfigFromStored(stored)
	if c.srv == nil || !c.srv.IsRunning() {
		return nil
	}
	c.srv.SetAllowInput(cfg.AllowInput)
	c.srv.SetAllowFiles(cfg.AllowFiles)
	c.srv.SetAllowShell(cfg.AllowShell)
	c.srv.SetRequireApproval(cfg.RequireApproval)
	c.srv.SetAllowMultipleViewers(cfg.AllowMultipleViewers)
	c.srv.SetAutoConsoleHandoff(cfg.AutoConsoleHandoff)
	c.srv.SetSharedRootDir(cfg.SharedRootDir)
	c.srv.SetQualityMode(cfg.QualityMode)
	c.srv.SetTargetFPS(cfg.TargetFPS)
	c.srv.SetPreferUDPP2P(!cfg.DisableUDP)
	if strings.TrimSpace(cfg.AccessPassword) != "" {
		_ = c.srv.SetAccessPassword(cfg.AccessPassword)
	}
	if NormalizeDeviceID(cfg.DeviceID) != "" {
		_, _ = c.srv.SetDeviceID(cfg.DeviceID)
	}
	_ = c.srv.SetRelayConfig(cfg.RelayAddr, cfg.RelayToken)
	c.notifyIndicator()
	return nil
}

// Shutdown cleanly stops the HostServer, unlinks the local IPC socket, and closes any local status indicator.
func (c *ServiceCore) Shutdown(ctx context.Context) error {
	_, _ = c.Stop(ctx)
	c.mu.Lock()
	c.shuttingDown = true
	ipc := c.ipcSrv
	c.ipcSrv = nil
	ind := c.cfg.Indicator
	c.mu.Unlock()

	if ipc != nil {
		_ = ipc.Close()
	}
	if ind != nil {
		ind.Close()
	}
	return nil
}

// RunForeground binds the local authenticated IPC control socket, optionally starts the HostServer (`autoStart == true`
// for `service run mydesk --mode background`, `false` for `--background --module mydesk`), and runs the session indicator loop.
func (c *ServiceCore) RunForeground(ctx context.Context, autoStart bool, waitTimeout time.Duration, targetDisplay string) error {
	if err := c.BindControlIPC(); err != nil {
		return err
	}
	defer func() { _ = c.Shutdown(context.Background()) }()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	onReady := func() {
		if autoStart {
			go func() {
				_, _ = c.Start(runCtx, waitTimeout, targetDisplay)
			}()
		}
	}

	if c.cfg.Indicator != nil && strings.TrimSpace(os.Getenv("MYTERM_HEADLESS_SERVICE_LOOP")) != "1" {
		return c.cfg.Indicator.RunForegroundLoop(runCtx, c, onReady)
	}

	if runtime.GOOS == "windows" && c.cfg.CustomCapture == nil && strings.TrimSpace(os.Getenv("MYTERM_HEADLESS_SERVICE_LOOP")) != "1" {
		StartNativeSessionHostIndicatorEx(runCtx, c.srv, true, func() {
			_, _ = c.Stop(context.Background())
		})
	}

	if autoStart {
		if _, err := c.Start(runCtx, waitTimeout, targetDisplay); err != nil {
			var hse *HostStartError
			if !errors.As(err, &hse) || hse.ExitCode != 10 {
				return err
			}
		}
	}
	<-runCtx.Done()
	return nil
}

// HandleControlIPC services allowlisted local authenticated IPC commands.
func (c *ServiceCore) HandleControlIPC(ctx context.Context, req ControlIPCRequest) ControlIPCResponse {
	switch req.Method {
	case "status":
		st := c.Status()
		var viewers []ViewerSnapshot
		var pend []PendingApproval
		if c.srv != nil && c.srv.IsRunning() {
			viewers = c.srv.Viewers()
			pend = c.srv.PendingApprovals()
		}
		return ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			ReasonCode:       st.ReasonCode,
			Status:           st,
			Viewers:          viewers,
			PendingApprovals: pend,
		}

	case "start":
		if c.cfg.OwnerKind == "gui_embedded" {
			st := c.Status()
			reqDisp := strings.TrimSpace(req.TargetDisplay)
			if reqDisp != "" && st.SessionTarget != "" && reqDisp != st.SessionTarget {
				return ControlIPCResponse{
					OK:         false,
					ExitCode:   12,
					ReasonCode: "ERR_OWNER_CONFLICT_EMBEDDED",
					Error:      fmt.Sprintf("embedded GUI Host is already active on session %q (cannot switch to %q)", st.SessionTarget, reqDisp),
					Status:     st,
				}
			}
			if st.Phase == "running" || st.Phase == "authorizing" {
				code := 0
				if st.Phase == "authorizing" {
					code = 10
				}
				return ControlIPCResponse{
					OK:         code == 0,
					ExitCode:   code,
					ReasonCode: st.ReasonCode,
					Status:     st,
				}
			}
		}
		waitDur := time.Duration(req.WaitTimeoutMs) * time.Millisecond
		st, err := c.Start(ctx, waitDur, req.TargetDisplay)
		if err != nil {
			hse := classifyStartError(err)
			return ControlIPCResponse{
				OK:         false,
				ExitCode:   hse.ExitCode,
				ReasonCode: hse.ReasonCode,
				Error:      hse.Message,
				Status:     st,
			}
		}
		return ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			Status:           st,
			Viewers:          c.srv.Viewers(),
			PendingApprovals: c.srv.PendingApprovals(),
		}

	case "stop":
		st, err := c.Stop(ctx)
		if err != nil {
			return ControlIPCResponse{
				OK:         false,
				ExitCode:   14,
				ReasonCode: "ERR_BACKEND_UNAVAILABLE",
				Error:      err.Error(),
				Status:     st,
			}
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: st}

	case "kick_viewer":
		if c.srv != nil {
			c.srv.KickViewer(req.ViewerID)
		}
		st := c.Status()
		return ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			Status:           st,
			Viewers:          c.srv.Viewers(),
			PendingApprovals: c.srv.PendingApprovals(),
		}

	case "disconnect_all":
		if c.srv != nil {
			c.srv.DisconnectAllViewers()
		}
		st := c.Status()
		return ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			Status:           st,
			Viewers:          c.srv.Viewers(),
			PendingApprovals: c.srv.PendingApprovals(),
		}

	case "reload_config":
		if err := c.ReloadConfigFromVault(); err != nil {
			return ControlIPCResponse{
				OK:         false,
				ExitCode:   14,
				ReasonCode: "ERR_BACKEND_UNAVAILABLE",
				Error:      err.Error(),
				Status:     c.Status(),
			}
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: c.Status()}

	default:
		return ControlIPCResponse{
			OK:         false,
			ExitCode:   11,
			ReasonCode: "ERR_FORBIDDEN_METHOD",
			Error:      "forbidden method",
			Status:     c.Status(),
		}
	}
}

// ExecuteControlCLI implements the client-side `service <status|start|stop> mydesk` orchestration:
//  1. Reuses any live local owner (`background_session`, `windows_scm`, or `gui_embedded`) over authenticated IPC.
//  2. On Windows when SCM `myterm-mydesk-svc` is running without a reachable desktop worker socket, reports `phase="blocked"`
//     (`WIN_DESKTOP_UNAVAILABLE`) rather than falsely inferring desktop readiness from SCM PID liveness.
//  3. On `start` with no active owner, triggers only an explicitly configured target-session launcher (`systemd --user`,
//     macOS Aqua `LaunchAgent`, or Windows SCM without implicit UAC) and polls IPC until `running` or `waitTimeout`.
func (c *ServiceCore) ExecuteControlCLI(ctx context.Context, action string, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if waitTimeout <= 0 {
		waitTimeout = 15 * time.Second
	}
	act := strings.ToLower(strings.TrimSpace(action))

	switch act {
	case "status":
		if resp, _, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
			return resp.Status, 0, nil
		}
		if runtime.GOOS == "windows" {
			winSt := QueryMyDeskWindowsServiceStatus()
			if winSt.Running {
				// SCM supervisor is alive in Session 0, but no active interactive session worker responded over IPC!
				now := time.Now().UTC().Format(time.RFC3339)
				return ServiceStatusSnapshot{
					SchemaVersion: 1,
					ServiceID:     "mydesk",
					AppID:         c.cfg.AppID,
					Mode:          "background",
					OwnerKind:     "windows_scm",
					Phase:         "blocked",
					Controllable:  false,
					ReasonCode:    "WIN_DESKTOP_UNAVAILABLE",
					Detail:        "Windows SCM service is running in Session 0, but no interactive desktop session worker is currently reachable",
					Health: map[string]ServiceHealthItem{
						"capture":  {State: "blocked", ReasonCode: "WIN_DESKTOP_UNAVAILABLE", UpdatedAt: now},
						"input":    {State: "blocked", ReasonCode: "WIN_DESKTOP_UNAVAILABLE", UpdatedAt: now},
						"approval": {State: "blocked", ReasonCode: "WIN_DESKTOP_UNAVAILABLE", UpdatedAt: now},
						"relay":    {State: "disabled", UpdatedAt: now},
					},
					UpdatedAt: now,
				}, 0, nil
			}
		}
		return c.stoppedSnapshot(), 0, nil

	case "stop":
		if _, sock, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
			resp, err := CallControlIPC(ctx, sock, ControlIPCRequest{Method: "stop"})
			if err != nil {
				// Owner exited cleanly while closing its control socket during stop.
				return c.stoppedSnapshot(), 0, nil
			}
			if !resp.OK && resp.ExitCode != 0 {
				return resp.Status, resp.ExitCode, &HostStartError{
					ExitCode:   resp.ExitCode,
					ReasonCode: resp.ReasonCode,
					Message:    resp.Error,
				}
			}
			return resp.Status, 0, nil
		}
		if runtime.GOOS == "windows" && QueryMyDeskWindowsServiceStatus().Running {
			if err := StopInstalledMyDeskWindowsServiceNoElevate(); err != nil {
				st := c.stoppedSnapshot()
				st.Phase = "failed"
				st.ReasonCode = "ERR_PERMISSION_DENIED"
				st.Detail = err.Error()
				return st, 11, &HostStartError{ExitCode: 11, ReasonCode: "ERR_PERMISSION_DENIED", Message: err.Error()}
			}
		}
		return c.stoppedSnapshot(), 0, nil

	case "start":
		// 1. Reuse active owner if already reachable on local IPC!
		if _, sock, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
			return c.sendStartOverIPC(ctx, sock, waitTimeout, targetDisplay)
		}

		// 2. No active owner: trigger configured target-session launcher (never spawn raw unmanaged SSH daemon).
		var launchErr error
		if c.cfg.CustomLauncher != nil {
			launchErr = c.cfg.CustomLauncher(ctx, c.cfg.AppID, targetDisplay)
		} else {
			launchErr = TriggerConfiguredPlatformSessionLauncher(ctx, c.cfg.AppID, targetDisplay)
		}
		if launchErr != nil {
			hse := classifyStartError(launchErr)
			st := c.stoppedSnapshot()
			st.Phase = "failed"
			st.ReasonCode = hse.ReasonCode
			st.Detail = hse.Message
			return st, hse.ExitCode, hse
		}

		// 3. Wait for the launched session owner's local IPC endpoint to come online and finish two-phase start.
		deadline := time.Now().Add(waitTimeout)
		for time.Now().Before(deadline) {
			if _, sock, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
				rem := time.Until(deadline)
				if rem < 250*time.Millisecond {
					rem = 250 * time.Millisecond
				}
				return c.sendStartOverIPC(ctx, sock, rem, targetDisplay)
			}
			select {
			case <-ctx.Done():
				return c.stoppedSnapshot(), 1, ctx.Err()
			case <-time.After(120 * time.Millisecond):
			}
		}
		if runtime.GOOS == "windows" && QueryMyDeskWindowsServiceStatus().Running {
			st, _, _ := c.ExecuteControlCLI(ctx, "status", time.Second, targetDisplay)
			return st, 0, nil
		}
		st := c.stoppedSnapshot()
		st.Phase = "failed"
		st.ReasonCode = "ERR_NO_TARGET_SESSION"
		st.Detail = "session launcher returned, but no local MyDesk session owner became reachable within timeout"
		return st, 3, &HostStartError{ExitCode: 3, ReasonCode: st.ReasonCode, Message: st.Detail}

	default:
		st := c.stoppedSnapshot()
		st.Phase = "failed"
		st.ReasonCode = "ERR_INVALID_ARGS"
		return st, 2, &HostStartError{ExitCode: 2, ReasonCode: "ERR_INVALID_ARGS", Message: "unknown control action " + act}
	}
}

func (c *ServiceCore) sendStartOverIPC(ctx context.Context, sock string, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, int, error) {
	resp, err := CallControlIPC(ctx, sock, ControlIPCRequest{
		Method:        "start",
		WaitTimeoutMs: waitTimeout.Milliseconds(),
		TargetDisplay: targetDisplay,
	})
	if err != nil {
		st := c.stoppedSnapshot()
		st.Phase = "failed"
		st.ReasonCode = "ERR_BACKEND_UNAVAILABLE"
		st.Detail = err.Error()
		return st, 14, &HostStartError{ExitCode: 14, ReasonCode: "ERR_BACKEND_UNAVAILABLE", Message: err.Error()}
	}
	if !resp.OK {
		code := resp.ExitCode
		if code == 0 {
			code = 14
		}
		return resp.Status, code, &HostStartError{
			ExitCode:   code,
			ReasonCode: resp.ReasonCode,
			Message:    resp.Error,
		}
	}
	return resp.Status, 0, nil
}

func (c *ServiceCore) stoppedSnapshot() ServiceStatusSnapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	return ServiceStatusSnapshot{
		SchemaVersion: 1,
		ServiceID:     "mydesk",
		AppID:         c.cfg.AppID,
		Mode:          c.cfg.Mode,
		Phase:         "stopped",
		Controllable:  false,
		Health: map[string]ServiceHealthItem{
			"capture":  {State: "disabled", UpdatedAt: now},
			"input":    {State: "disabled", UpdatedAt: now},
			"approval": {State: "disabled", UpdatedAt: now},
			"relay":    {State: "disabled", UpdatedAt: now},
		},
		UpdatedAt: now,
	}
}

func (c *ServiceCore) resolveGraphicalSession(targetDisplay string) (PlatformSessionInfo, error) {
	if c.cfg.CustomSessionResolver != nil {
		return c.cfg.CustomSessionResolver(targetDisplay)
	}
	if c.cfg.CustomCapture != nil {
		disp := strings.TrimSpace(targetDisplay)
		if disp == "" {
			disp = "test:0"
		}
		return PlatformSessionInfo{
			SessionType:   "test-graphical",
			SessionTarget: disp,
			Compositor:    "Test",
		}, nil
	}
	return ResolveTargetGraphicalSession(targetDisplay)
}

func (c *ServiceCore) probeSessionHealth(cur PlatformSessionInfo) (bool, string, string) {
	if c.cfg.CustomSessionHealthProbe != nil {
		return c.cfg.CustomSessionHealthProbe(cur)
	}
	if c.cfg.CustomCapture != nil {
		return false, "", ""
	}
	return ProbeLivePlatformSessionHealth(cur)
}

func (c *ServiceCore) isStopRequested(epoch uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopRequestedEpoch >= epoch || c.shuttingDown
}

func (c *ServiceCore) setPhaseIfEpoch(epoch uint64, phase, reason, detail string) {
	c.mu.Lock()
	if c.epochSeq == epoch && c.stopRequestedEpoch < epoch {
		c.phase = phase
		c.reasonCode = reason
		c.detail = detail
	}
	c.mu.Unlock()
	c.notifyIndicator()
}

func (c *ServiceCore) setStoppedIfEpoch(epoch uint64) {
	c.mu.Lock()
	if c.epochSeq == epoch {
		c.phase = "stopped"
		c.reasonCode = ""
		c.detail = ""
	}
	c.mu.Unlock()
	c.notifyIndicator()
}

func (c *ServiceCore) failOperationIfActive(epoch uint64, err error) {
	hse := classifyStartError(err)
	c.mu.Lock()
	if c.epochSeq == epoch {
		if c.stopRequestedEpoch >= epoch {
			c.phase = "stopped"
			c.reasonCode = ""
			c.detail = ""
		} else {
			c.phase = "failed"
			c.reasonCode = hse.ReasonCode
			c.detail = hse.Message
		}
	}
	c.mu.Unlock()
}

func classifyStartError(err error) *HostStartError {
	if err == nil {
		return &HostStartError{ExitCode: 0}
	}
	var hse *HostStartError
	if errors.As(err, &hse) {
		return hse
	}
	return &HostStartError{
		ExitCode:   14,
		ReasonCode: "ERR_BACKEND_UNAVAILABLE",
		Message:    err.Error(),
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
