// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"image"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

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
	QuietStandbyBanner        bool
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

// HostConfigView is a credential-free projection of persisted MyDesk Host settings and runtime state.
// Plaintext `AccessPassword`, `RelayToken`, `WaylandRestoreToken`, and `MasterPassword` are never included.
type HostConfigView struct {
	SchemaVersion          int                    `json:"schema_version"`
	ServiceID              string                 `json:"service_id"`
	AppID                  string                 `json:"app_id"`
	VaultPath              string                 `json:"vault_path,omitempty"`
	VaultEncrypted         bool                   `json:"vault_encrypted"`
	DeviceID               string                 `json:"device_id"`
	PasswordConfigured     bool                   `json:"password_configured"`
	BindAddr               string                 `json:"bind_addr"`
	SourceDisplay          string                 `json:"source_display"`
	QualityMode            string                 `json:"quality_mode"`
	TargetFPS              int                    `json:"target_fps"`
	AllowInput             bool                   `json:"allow_input"`
	AllowFiles             bool                   `json:"allow_files"`
	AllowShell             bool                   `json:"allow_shell"`
	RequireApproval        bool                   `json:"require_approval"`
	AllowMultipleViewers   bool                   `json:"allow_multiple_viewers"`
	AllowViewOnlyDowngrade bool                   `json:"allow_view_only_downgrade"`
	PreferUDPP2P           bool                   `json:"prefer_udp_p2p"`
	AutoConsoleHandoff     bool                   `json:"auto_console_handoff"`
	SharedRootDir          string                 `json:"shared_root_dir"`
	RelayAddr              string                 `json:"relay_addr,omitempty"`
	RelayTokenConfigured   bool                   `json:"relay_token_configured"`
	Launcher               PlatformLauncherStatus `json:"launcher"`
	ActiveOwnerPhase       string                 `json:"active_owner_phase,omitempty"`
	ActiveOwnerKind        string                 `json:"active_owner_kind,omitempty"`
	LiveReloaded           bool                   `json:"live_reloaded,omitempty"`
	RestartRequired        bool                   `json:"restart_required,omitempty"`
	UpdatedAt              string                 `json:"updated_at"`
}

// HostConfigPatch specifies selective CLI configuration updates to persist under the Single-Writer Vault lock.
type HostConfigPatch struct {
	DeviceID               *string
	RegenerateDeviceID     bool
	BindAddr               *string
	SourceDisplay          *string
	QualityMode            *string
	TargetFPS              *int
	AllowInput             *bool
	AllowFiles             *bool
	AllowShell             *bool
	RequireApproval        *bool
	AllowMultipleViewers   *bool
	AllowViewOnlyDowngrade *bool
	PreferUDPP2P           *bool
	AutoConsoleHandoff     *bool
	SharedRootDir          *string
	RelayAddr              *string
	RelayToken             *string
	ClearRelayToken        bool
}

// HasMutations reports whether at least one field in `p` modifies persisted configuration.
func (p HostConfigPatch) HasMutations() bool {
	return p.DeviceID != nil ||
		p.RegenerateDeviceID ||
		p.BindAddr != nil ||
		p.SourceDisplay != nil ||
		p.QualityMode != nil ||
		p.TargetFPS != nil ||
		p.AllowInput != nil ||
		p.AllowFiles != nil ||
		p.AllowShell != nil ||
		p.RequireApproval != nil ||
		p.AllowMultipleViewers != nil ||
		p.AllowViewOnlyDowngrade != nil ||
		p.PreferUDPP2P != nil ||
		p.AutoConsoleHandoff != nil ||
		p.SharedRootDir != nil ||
		p.RelayAddr != nil ||
		p.RelayToken != nil ||
		p.ClearRelayToken
}

type startOperation struct {
	epoch  uint64
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// ServiceCore implements the unified lifecycle (`stopped`, `starting`, `authorizing`, `running`, `blocked`, `stopping`, `failed`),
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
	cachedDeviceID     string
	cachedBindAddr     string
	cachedViewOnly     bool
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
		cfg:            cfg,
		srv:            srv,
		phase:          "stopped",
		cachedViewOnly: true,
	}
	core.refreshCachedIdentityFromVault()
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

func (c *ServiceCore) refreshCachedIdentityFromVault() {
	if c == nil || strings.TrimSpace(c.cfg.VaultPath) == "" {
		return
	}
	stored, _, err := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
	if err != nil {
		return
	}
	cfg, _, _ := BuildHostConfigFromStored(stored)
	c.mu.Lock()
	c.cachedDeviceID = cfg.DeviceID
	c.cachedBindAddr = cfg.BindAddr
	c.cachedViewOnly = !cfg.AllowInput
	c.mu.Unlock()
}

// SetQuietStandbyBanner suppresses the interactive stderr standby hint banner in `RunForeground`.
func (c *ServiceCore) SetQuietStandbyBanner(quiet bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cfg.QuietStandbyBanner = quiet
	c.mu.Unlock()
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
		ViewOnly:      c.cachedViewOnly,
		DeviceID:      c.cachedDeviceID,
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
		st.DeviceID = firstNonEmptyStr(snap.DeviceID, c.cachedDeviceID)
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
			finalErr = mapVaultAccessError(lErr)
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
	c.mu.Lock()
	c.cachedDeviceID = hostCfg.DeviceID
	c.cachedBindAddr = hostCfg.BindAddr
	c.cachedViewOnly = !hostCfg.AllowInput
	c.mu.Unlock()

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

// Restart stops any active HostServer session (including pending authorizations) and re-runs two-phase `Start`
// with fresh Vault configuration (allowing bind-address changes to take effect cleanly).
func (c *ServiceCore) Restart(ctx context.Context, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, error) {
	_, _ = c.Stop(ctx)
	return c.Start(ctx, waitTimeout, targetDisplay)
}

// ReloadConfigFromVault hot-applies updated Vault settings to a running `ServiceCore` without dropping active sessions.
func (c *ServiceCore) ReloadConfigFromVault() error {
	if strings.TrimSpace(c.cfg.VaultPath) == "" {
		return nil
	}
	stored, _, err := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
	if err != nil {
		return err
	}
	cfg, _, _ := BuildHostConfigFromStored(stored)
	c.mu.Lock()
	c.cachedDeviceID = cfg.DeviceID
	c.cachedBindAddr = cfg.BindAddr
	c.cachedViewOnly = !cfg.AllowInput
	c.mu.Unlock()

	if c.srv == nil || !c.srv.IsRunning() {
		return nil
	}
	c.srv.SetAllowInput(cfg.AllowInput)
	c.srv.SetAllowFiles(cfg.AllowFiles)
	c.srv.SetAllowShell(cfg.AllowShell)
	c.srv.SetRequireApproval(cfg.RequireApproval)
	c.srv.SetAllowMultipleViewers(cfg.AllowMultipleViewers)
	c.srv.SetAutoConsoleHandoff(cfg.AutoConsoleHandoff)
	c.srv.SetAllowViewOnlyDowngrade(cfg.AllowViewOnlyDowngrade)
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

// InspectConfig reads and normalizes persisted MyDesk settings from Vault (initializing missing `DeviceID` / `AccessPassword`
// once if the vault is brand-new) and returns a credential-free `HostConfigView`.
func (c *ServiceCore) InspectConfig(ctx context.Context) (HostConfigView, error) {
	var stored vault.StoredMyDeskConfig
	var encrypted bool
	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		sec, enc, err := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
		if err != nil {
			return HostConfigView{}, mapVaultAccessError(err)
		}
		stored = sec
		encrypted = enc
	}
	cfg, normStored, mutated := BuildHostConfigFromStored(stored)
	if mutated && strings.TrimSpace(c.cfg.VaultPath) != "" {
		if _, uErr := vault.UpdateMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword, func(cur *vault.StoredMyDeskConfig) error {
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
		}); uErr == nil {
			stored = normStored
		}
	}
	return c.buildConfigView(ctx, cfg, encrypted, false, false), nil
}

// ApplyConfigPatch validates and persists selective MyDesk Host settings under the Single-Writer Vault lock,
// syncs Windows DPAPI `mydesk_service.json` when applicable, and sends a live `reload_config` IPC notice to any active owner.
func (c *ServiceCore) ApplyConfigPatch(ctx context.Context, patch HostConfigPatch) (HostConfigView, error) {
	if err := validateHostConfigPatch(patch); err != nil {
		return HostConfigView{}, err
	}
	var prevBind string
	var finalCfg HostConfig
	var encrypted bool

	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		_, enc, lErr := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
		if lErr != nil {
			return HostConfigView{}, mapVaultAccessError(lErr)
		}
		encrypted = enc
	}

	_, uErr := vault.UpdateMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword, func(cur *vault.StoredMyDeskConfig) error {
		beforeCfg, normCur, _ := BuildHostConfigFromStored(*cur)
		prevBind = beforeCfg.BindAddr
		*cur = normCur

		if patch.RegenerateDeviceID {
			cur.DeviceID = GenerateDeviceID()
		} else if patch.DeviceID != nil {
			rawID := strings.TrimSpace(*patch.DeviceID)
			normID := FormatCanonicalDeviceID(rawID)
			if normID == "" {
				return &HostStartError{
					ExitCode:   2,
					ReasonCode: "ERR_INVALID_ARGS",
					Message:    fmt.Sprintf("invalid --device-id %q (expected 9 digits such as 842-195-637)", rawID),
				}
			}
			cur.DeviceID = normID
		}

		if patch.BindAddr != nil {
			cur.BindAddr = strings.TrimSpace(*patch.BindAddr)
		}
		if patch.SourceDisplay != nil {
			cur.SourceDisplay = strings.TrimSpace(*patch.SourceDisplay)
		}
		if patch.QualityMode != nil {
			cur.QualityMode = strings.ToLower(strings.TrimSpace(*patch.QualityMode))
		}
		if patch.TargetFPS != nil {
			cur.TargetFPS = *patch.TargetFPS
		}
		if patch.AllowInput != nil {
			cur.AllowInput = newBoolPtr(*patch.AllowInput)
		}
		if patch.AllowFiles != nil {
			cur.AllowFiles = newBoolPtr(*patch.AllowFiles)
		}
		if patch.AllowShell != nil {
			cur.AllowShell = newBoolPtr(*patch.AllowShell)
		}
		if patch.RequireApproval != nil {
			cur.RequireApproval = newBoolPtr(*patch.RequireApproval)
		}
		if patch.AllowMultipleViewers != nil {
			cur.AllowMultiViewers = newBoolPtr(*patch.AllowMultipleViewers)
		}
		if patch.AllowViewOnlyDowngrade != nil {
			cur.AllowViewOnlyDowngrade = newBoolPtr(*patch.AllowViewOnlyDowngrade)
		}
		if patch.PreferUDPP2P != nil {
			cur.PreferUDPP2P = newBoolPtr(*patch.PreferUDPP2P)
		}
		if patch.AutoConsoleHandoff != nil {
			cur.AutoConsoleHandoff = newBoolPtr(*patch.AutoConsoleHandoff)
		}
		if patch.SharedRootDir != nil {
			dir := strings.TrimSpace(*patch.SharedRootDir)
			if dir == "" {
				dir = DefaultIsolatedSharedRootDir()
			}
			cur.SharedRootDir = dir
		}
		if patch.RelayAddr != nil {
			cur.RelayAddr = strings.TrimSpace(*patch.RelayAddr)
		}
		if patch.ClearRelayToken {
			cur.RelayToken = ""
		} else if patch.RelayToken != nil {
			cur.RelayToken = strings.TrimSpace(*patch.RelayToken)
		}

		afterCfg, normAfter, _ := BuildHostConfigFromStored(*cur)
		if (strings.EqualFold(afterCfg.BindAddr, "relay-only") || afterCfg.BindAddr == "-") && strings.TrimSpace(afterCfg.RelayAddr) == "" {
			return &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    "bind_addr=\"relay-only\" requires a non-empty --relay server address",
			}
		}
		*cur = normAfter
		finalCfg = afterCfg
		return nil
	})
	if uErr != nil {
		var hse *HostStartError
		if errors.As(uErr, &hse) {
			return HostConfigView{}, hse
		}
		return HostConfigView{}, mapVaultAccessError(uErr)
	}

	c.mu.Lock()
	c.cachedDeviceID = finalCfg.DeviceID
	c.cachedBindAddr = finalCfg.BindAddr
	c.cachedViewOnly = !finalCfg.AllowInput
	c.mu.Unlock()

	c.syncWindowsServiceConfigIfPresent(finalCfg)
	reloaded, activePhase := c.notifyActiveOwnerReload(ctx)
	restartReq := (activePhase == "running" || activePhase == "blocked") &&
		strings.TrimSpace(prevBind) != "" &&
		!strings.EqualFold(strings.TrimSpace(prevBind), strings.TrimSpace(finalCfg.BindAddr))

	return c.buildConfigView(ctx, finalCfg, encrypted, reloaded, restartReq), nil
}

// GenerateRandomAccessPassword generates an unbiased cryptographically random alphanumeric MyDesk access password.
func GenerateRandomAccessPassword(length int) (string, error) {
	if length == 0 {
		length = 12
	}
	if length < 8 || length > 32 {
		return "", &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    fmt.Sprintf("invalid password --length %d (expected 8..32)", length),
		}
	}
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const alphaLen = len(alphabet) // 57
	const maxByte = 256 - (256 % alphaLen)

	out := make([]byte, 0, length)
	var buf [64]byte
	for len(out) < length {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", &HostStartError{
				ExitCode:   14,
				ReasonCode: "ERR_BACKEND_UNAVAILABLE",
				Message:    fmt.Sprintf("crypto/rand failed: %v", err),
			}
		}
		for _, b := range buf {
			if int(b) >= maxByte {
				continue
			}
			out = append(out, alphabet[int(b)%alphaLen])
			if len(out) == length {
				break
			}
		}
	}
	return string(out), nil
}

// UpdateAccessPassword validates and atomically updates the MyDesk access password in Vault (and DPAPI service config on Windows),
// hot-reloading any live owner over local authenticated IPC.
func (c *ServiceCore) UpdateAccessPassword(ctx context.Context, newPassword string) (HostConfigView, error) {
	pw := strings.TrimSpace(newPassword)
	if pw != newPassword {
		return HostConfigView{}, &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    "access password must not contain leading or trailing whitespace",
		}
	}
	if len(pw) < 6 || len(pw) > 128 {
		return HostConfigView{}, &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    "access password must be between 6 and 128 characters",
		}
	}
	for _, r := range pw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return HostConfigView{}, &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    "access password must not contain whitespace or control characters",
			}
		}
	}

	var encrypted bool
	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		_, enc, lErr := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
		if lErr != nil {
			return HostConfigView{}, mapVaultAccessError(lErr)
		}
		encrypted = enc
	}

	var finalCfg HostConfig
	_, err := vault.UpdateMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword, func(cur *vault.StoredMyDeskConfig) error {
		_, normCur, _ := BuildHostConfigFromStored(*cur)
		normCur.AccessPassword = pw
		afterCfg, normAfter, _ := BuildHostConfigFromStored(normCur)
		*cur = normAfter
		finalCfg = afterCfg
		return nil
	})
	if err != nil {
		return HostConfigView{}, mapVaultAccessError(err)
	}

	c.syncWindowsServiceConfigIfPresent(finalCfg)
	reloaded, _ := c.notifyActiveOwnerReload(ctx)
	return c.buildConfigView(ctx, finalCfg, encrypted, reloaded, false), nil
}

// InstallLauncher ensures Vault MyDesk credentials exist and installs the OS-native user session launcher
// (`systemd --user` on Linux, Aqua `LaunchAgent` on macOS, or SCM `myterm-mydesk-svc` on elevated Windows).
func (c *ServiceCore) InstallLauncher(ctx context.Context, enableNow bool) (PlatformLauncherStatus, error) {
	var stored vault.StoredMyDeskConfig
	if strings.TrimSpace(c.cfg.VaultPath) != "" {
		sec, _, err := vault.LoadMyDeskSection(c.cfg.VaultPath, c.cfg.MasterPassword)
		if err != nil {
			return PlatformLauncherStatus{}, mapVaultAccessError(err)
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
	return InstallPlatformSessionLauncher(ctx, c.cfg.AppID, enableNow, hostCfg)
}

// UninstallLauncher stops any running owner and removes the OS-native user session launcher.
func (c *ServiceCore) UninstallLauncher(ctx context.Context) (PlatformLauncherStatus, error) {
	_, _, _ = c.ExecuteControlCLI(ctx, "stop", 5*time.Second, "")
	return UninstallPlatformSessionLauncher(ctx, c.cfg.AppID)
}

// DisconnectViewersCLI disconnects one viewer (`viewerID > 0`) or all viewers (`disconnectAll == true`) on the active local owner.
func (c *ServiceCore) DisconnectViewersCLI(ctx context.Context, viewerID uint64, disconnectAll bool) (ServiceStatusSnapshot, int, error) {
	if !disconnectAll && viewerID == 0 {
		return c.stoppedSnapshot(), 2, &HostStartError{
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Message:    "specify --all or --viewer <id>",
		}
	}
	_, sock, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID)
	if !ok {
		return c.stoppedSnapshot(), 0, nil
	}
	req := ControlIPCRequest{Method: "disconnect_all"}
	if !disconnectAll {
		req.Method = "kick_viewer"
		req.ViewerID = viewerID
	}
	resp, err := CallControlIPC(ctx, sock, req)
	if err != nil {
		return c.stoppedSnapshot(), 14, &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    err.Error(),
		}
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

func (c *ServiceCore) buildConfigView(ctx context.Context, cfg HostConfig, encrypted, liveReloaded, restartRequired bool) HostConfigView {
	view := HostConfigView{
		SchemaVersion:          1,
		ServiceID:              "mydesk",
		AppID:                  c.cfg.AppID,
		VaultPath:              c.cfg.VaultPath,
		VaultEncrypted:         encrypted,
		DeviceID:               cfg.DeviceID,
		PasswordConfigured:     strings.TrimSpace(cfg.AccessPassword) != "",
		BindAddr:               cfg.BindAddr,
		SourceDisplay:          cfg.SourceDisplay,
		QualityMode:            cfg.QualityMode,
		TargetFPS:              cfg.TargetFPS,
		AllowInput:             cfg.AllowInput,
		AllowFiles:             cfg.AllowFiles,
		AllowShell:             cfg.AllowShell,
		RequireApproval:        cfg.RequireApproval,
		AllowMultipleViewers:   cfg.AllowMultipleViewers,
		AllowViewOnlyDowngrade: cfg.AllowViewOnlyDowngrade,
		PreferUDPP2P:           !cfg.DisableUDP,
		AutoConsoleHandoff:     cfg.AutoConsoleHandoff,
		SharedRootDir:          cfg.SharedRootDir,
		RelayAddr:              cfg.RelayAddr,
		RelayTokenConfigured:   strings.TrimSpace(cfg.RelayToken) != "",
		Launcher:               InspectPlatformSessionLauncher(c.cfg.AppID),
		LiveReloaded:           liveReloaded,
		RestartRequired:        restartRequired,
		UpdatedAt:              time.Now().UTC().Format(time.RFC3339),
	}
	if resp, _, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
		view.ActiveOwnerPhase = resp.Status.Phase
		view.ActiveOwnerKind = resp.Status.OwnerKind
	}
	return view
}

func (c *ServiceCore) syncWindowsServiceConfigIfPresent(cfg HostConfig) {
	if runtime.GOOS != "windows" && strings.TrimSpace(os.Getenv("MYTERM_WIN_SVC_CONFIG")) == "" {
		return
	}
	cfgPath := DefaultMyDeskServiceConfigPath()
	_, statErr := os.Stat(cfgPath)
	if statErr == nil || QueryMyDeskWindowsServiceStatus().Installed {
		_ = SaveMyDeskServiceConfigFile(cfgPath, ServiceFileConfigFromHostConfig(cfg))
	}
}

func (c *ServiceCore) notifyActiveOwnerReload(ctx context.Context) (reloaded bool, phase string) {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ownerResp, sock, ok := ProbeActiveOwnerIPC(pCtx, c.cfg.ControlSocketPath, c.cfg.AppID)
	if !ok {
		return false, ""
	}
	rResp, err := CallControlIPC(pCtx, sock, ControlIPCRequest{Method: "reload_config"})
	if err != nil || !rResp.OK {
		return false, ownerResp.Status.Phase
	}
	return true, rResp.Status.Phase
}

func validateHostConfigPatch(p HostConfigPatch) error {
	if p.QualityMode != nil {
		q := strings.ToLower(strings.TrimSpace(*p.QualityMode))
		switch q {
		case "auto", "lossless", "balanced", "low_bandwidth":
		default:
			return &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    fmt.Sprintf("invalid --quality %q (expected auto, lossless, balanced, or low_bandwidth)", *p.QualityMode),
			}
		}
	}
	if p.TargetFPS != nil {
		fps := *p.TargetFPS
		if fps < 4 || fps > 60 {
			return &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    fmt.Sprintf("invalid --fps %d (expected 4..60)", fps),
			}
		}
	}
	if p.BindAddr != nil {
		b := strings.TrimSpace(*p.BindAddr)
		if b == "" {
			return &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    "--bind cannot be empty (use 0.0.0.0:21119, 127.0.0.1:21119, or relay-only)",
			}
		}
		if !strings.EqualFold(b, "relay-only") && b != "-" {
			_, portStr, err := net.SplitHostPort(b)
			if err != nil {
				return &HostStartError{
					ExitCode:   2,
					ReasonCode: "ERR_INVALID_ARGS",
					Message:    fmt.Sprintf("invalid --bind address %q (expected host:port or relay-only)", b),
				}
			}
			port, pErr := strconv.Atoi(portStr)
			if pErr != nil || port < 0 || port > 65535 {
				return &HostStartError{
					ExitCode:   2,
					ReasonCode: "ERR_INVALID_ARGS",
					Message:    fmt.Sprintf("invalid TCP port in --bind %q (expected 0..65535)", b),
				}
			}
		}
	}
	if p.SourceDisplay != nil {
		sd := strings.TrimSpace(*p.SourceDisplay)
		if sd == "" {
			return &HostStartError{
				ExitCode:   2,
				ReasonCode: "ERR_INVALID_ARGS",
				Message:    "--display cannot be empty (expected screen:primary, screen:all, or screen:<index>)",
			}
		}
	}
	if p.RelayAddr != nil {
		ra := strings.TrimSpace(*p.RelayAddr)
		if ra != "" {
			if _, _, err := net.SplitHostPort(ra); err != nil {
				return &HostStartError{
					ExitCode:   2,
					ReasonCode: "ERR_INVALID_ARGS",
					Message:    fmt.Sprintf("invalid --relay address %q (expected host:port, e.g. relay.example.com:21118)", ra),
				}
			}
		}
	}
	if p.SharedRootDir != nil {
		sd := strings.TrimSpace(*p.SharedRootDir)
		if sd != "" {
			clean := filepath.Clean(sd)
			if st, err := os.Stat(clean); err == nil && !st.IsDir() {
				return &HostStartError{
					ExitCode:   2,
					ReasonCode: "ERR_INVALID_ARGS",
					Message:    fmt.Sprintf("--shared-dir %q exists and is not a directory", sd),
				}
			}
		}
	}
	return nil
}

func mapVaultAccessError(err error) *HostStartError {
	if errors.Is(err, vault.ErrPasswordRequired) {
		return &HostStartError{
			ExitCode:   13,
			ReasonCode: "ERR_VAULT_LOCKED",
			Message:    "encrypted vault is locked and no master key is stored in the OS Keychain (pass --vault-password-stdin to unlock)",
		}
	}
	return &HostStartError{
		ExitCode:   14,
		ReasonCode: "ERR_BACKEND_UNAVAILABLE",
		Message:    fmt.Sprintf("failed to access vault configuration: %v", err),
	}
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

func (c *ServiceCore) printStandbyReadyBanner() {
	c.mu.Lock()
	quiet := c.cfg.QuietStandbyBanner
	hasCustomCap := c.cfg.CustomCapture != nil
	appID := c.cfg.AppID
	sock := ""
	if c.ipcSrv != nil {
		sock = c.ipcSrv.SocketPath()
	}
	if sock == "" {
		sock = c.cfg.ControlSocketPath
	}
	devID := c.cachedDeviceID
	c.mu.Unlock()

	if quiet || hasCustomCap || strings.TrimSpace(os.Getenv("MYTERM_HEADLESS_SERVICE_LOOP")) == "1" {
		return
	}
	bin := appID
	if bin == "" {
		bin = "myterm"
	}
	if devID == "" {
		devID = "(uninitialized)"
	}
	fmt.Fprintf(os.Stderr,
		"[%s] MyDesk background session owner ready in standby (phase=stopped, device_id=%s)\n"+
			"  control socket : %s\n"+
			"  start now      : %s service start mydesk   (or launch with: %s --background --module mydesk --start)\n"+
			"  configure CLI  : %s service config mydesk --help   |   set password: %s service passwd mydesk\n",
		bin, devID, sock, bin, bin, bin, bin,
	)
}

// RunForeground binds the local authenticated IPC control socket, optionally starts the HostServer (`autoStart == true`
// for `service run mydesk --mode background` or `--background --module mydesk --start`, `false` for bare `--background --module mydesk`),
// and runs the session indicator loop.
func (c *ServiceCore) RunForeground(ctx context.Context, autoStart bool, waitTimeout time.Duration, targetDisplay string) error {
	if err := c.BindControlIPC(); err != nil {
		return err
	}
	defer func() { _ = c.Shutdown(context.Background()) }()

	if !autoStart {
		c.printStandbyReadyBanner()
	}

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

	case "start", "restart":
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
		var (
			st  ServiceStatusSnapshot
			err error
		)
		if req.Method == "restart" {
			st, err = c.Restart(ctx, waitDur, req.TargetDisplay)
		} else {
			st, err = c.Start(ctx, waitDur, req.TargetDisplay)
		}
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

// ExecuteControlCLI implements the client-side `service <status|start|stop|restart> mydesk` orchestration.
func (c *ServiceCore) ExecuteControlCLI(ctx context.Context, action string, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, int, error) {
	return c.ExecuteControlCLIWithOptions(ctx, action, waitTimeout, targetDisplay, false)
}

// ExecuteControlCLIWithOptions executes `status`, `start`, `stop`, or `restart` against any live local owner over authenticated IPC,
// or launches a new session owner via the configured OS session launcher (or via detached graphical-session spawn when `spawnDetached == true`).
func (c *ServiceCore) ExecuteControlCLIWithOptions(ctx context.Context, action string, waitTimeout time.Duration, targetDisplay string, spawnDetached bool) (ServiceStatusSnapshot, int, error) {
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
				now := time.Now().UTC().Format(time.RFC3339)
				return ServiceStatusSnapshot{
					SchemaVersion: 1,
					ServiceID:     "mydesk",
					AppID:         c.cfg.AppID,
					Mode:          "background",
					OwnerKind:     "windows_scm",
					Phase:         "blocked",
					Controllable:  false,
					DeviceID:      c.cachedDeviceID,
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

	case "start", "restart":
		// 1. Reuse active owner if already reachable on local IPC!
		if _, sock, ok := ProbeActiveOwnerIPC(ctx, c.cfg.ControlSocketPath, c.cfg.AppID); ok {
			ipcMethod := "start"
			if act == "restart" {
				ipcMethod = "restart"
			}
			return c.sendStartOrRestartOverIPC(ctx, sock, ipcMethod, waitTimeout, targetDisplay)
		}

		// 2. No active owner: start via explicit detached session spawn (`--spawn`) or configured OS session launcher.
		var launchErr error
		if c.cfg.CustomLauncher != nil {
			launchErr = c.cfg.CustomLauncher(ctx, c.cfg.AppID, targetDisplay)
		} else if spawnDetached {
			launchErr = SpawnDetachedBackgroundSessionProcess(c.cfg.AppID, targetDisplay)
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
				return c.sendStartOrRestartOverIPC(ctx, sock, "start", rem, targetDisplay)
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

func (c *ServiceCore) sendStartOrRestartOverIPC(ctx context.Context, sock, method string, waitTimeout time.Duration, targetDisplay string) (ServiceStatusSnapshot, int, error) {
	resp, err := CallControlIPC(ctx, sock, ControlIPCRequest{
		Method:        method,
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
	c.refreshCachedIdentityFromVault()
	c.mu.Lock()
	devID := c.cachedDeviceID
	viewOnly := c.cachedViewOnly
	c.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	return ServiceStatusSnapshot{
		SchemaVersion: 1,
		ServiceID:     "mydesk",
		AppID:         c.cfg.AppID,
		Mode:          c.cfg.Mode,
		Phase:         "stopped",
		Controllable:  false,
		ViewOnly:      viewOnly,
		DeviceID:      devID,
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
