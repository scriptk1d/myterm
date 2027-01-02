// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func (a *AppState) appIDForServiceIPC() string {
	if a != nil && a.modularProfile != nil && strings.TrimSpace(a.modularProfile.AppID) != "" {
		return strings.TrimSpace(a.modularProfile.AppID)
	}
	return "myterm"
}

func (a *AppState) ownsEmbeddedControlSocket(sock string) bool {
	if a == nil || a.MyDeskUI == nil || strings.TrimSpace(sock) == "" {
		return false
	}
	a.MyDeskUI.lifecycleMu.Lock()
	ipc := a.MyDeskUI.embeddedIPC
	a.MyDeskUI.lifecycleMu.Unlock()
	if ipc == nil {
		return false
	}
	return filepath.Clean(ipc.SocketPath()) == filepath.Clean(sock)
}

func (a *AppState) shouldUseGlobalServiceIPC() bool {
	if a == nil {
		return false
	}
	if strings.TrimSpace(os.Getenv("MYTERM_SERVICE_SOCK")) != "" {
		return true
	}
	vp := strings.TrimSpace(a.VaultPath)
	if vp == "" {
		return false
	}
	cleanVP := filepath.Clean(vp)
	cleanTmp := filepath.Clean(os.TempDir())
	if cleanVP == cleanTmp || strings.HasPrefix(cleanVP, cleanTmp+string(os.PathSeparator)) {
		return false
	}
	return true
}

// ProbeExternalMyDeskOwnerIPC checks whether an independent Background or Windows SCM session-worker owner
// is active on the local authenticated IPC socket (excluding this AppState's own embedded HostServer).
func (a *AppState) ProbeExternalMyDeskOwnerIPC() (mydesk.ControlIPCResponse, string, bool) {
	if !a.shouldUseGlobalServiceIPC() {
		return mydesk.ControlIPCResponse{}, "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	resp, sock, ok := mydesk.ProbeActiveOwnerIPC(ctx, "", a.appIDForServiceIPC())
	if !ok || a.ownsEmbeddedControlSocket(sock) {
		return mydesk.ControlIPCResponse{}, "", false
	}
	if strings.TrimSpace(os.Getenv("MYTERM_SERVICE_SOCK")) == "" && resp.Status.OwnerPID == os.Getpid() {
		return mydesk.ControlIPCResponse{}, "", false
	}
	return resp, sock, true
}

// ApplyExternalMyDeskOwnerSnapshot synchronizes `MyDeskUIState` reactive signals from an independent Background owner
// (`Attached` controller mode) without opening a duplicate `:21119` listener inside the GUI process.
func (a *AppState) ApplyExternalMyDeskOwnerSnapshot(resp mydesk.ControlIPCResponse, sockPath string) {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	st := resp.Status
	active := st.Phase == "running" || st.Phase == "blocked"
	authBusy := st.Phase == "authorizing" || st.Phase == "starting"

	u.pollMu.Lock()
	u.attachedSock = sockPath
	u.pollMu.Unlock()

	a.RunOnUI(func() {
		if u.AttachedOwner != nil {
			u.AttachedOwner.Set(true)
		}
		if u.AttachedOwnerKind != nil {
			u.AttachedOwnerKind.Set(st.OwnerKind)
		}
		if u.AttachedPhase != nil {
			u.AttachedPhase.Set(st.Phase)
		}
		if u.Authorizing != nil {
			u.Authorizing.Set(authBusy)
		}
		u.Running.Set(active)
		if strings.TrimSpace(st.DeviceID) != "" {
			u.DeviceID.Set(st.DeviceID)
		}
		u.DirectURI.Set(st.DirectURI)
		u.RelayURI.Set(st.RelayURI)
		u.RelayConnected.Set(st.RelayConnected)
		u.RelayError.Set(st.RelayError)
		u.ProcessElevated.Set(st.ProcessElevated)
		u.UACHelperActive.Set(st.UACHelperActive)
		u.PendingApprovals.Set(resp.PendingApprovals)
		u.ConnectedViewers.Set(resp.Viewers)

		switch st.Phase {
		case "blocked", "failed":
			msg := strings.TrimSpace(st.Detail)
			if msg == "" {
				msg = st.ReasonCode
			}
			u.ErrorText.Set(msg)
			u.StatsBadge.Set(fmt.Sprintf("Independent Service (%s) · %s", st.Phase, st.ReasonCode))
		case "running":
			u.ErrorText.Set("")
			modeTag := "Full Control"
			if st.ViewOnly || !st.Controllable {
				modeTag = "View Only"
			}
			u.StatsBadge.Set(fmt.Sprintf("Independent Service · %s · %d viewers · %s", st.ListenAddr, st.ActiveViewers, modeTag))
		case "authorizing", "starting":
			u.ErrorText.Set("")
			u.StatsBadge.Set("Independent Service · Authorizing")
		default:
			u.StatsBadge.Set("Independent Service · Standby")
		}
	})
	a.ensureMyDeskPollLoop()
}

// RefreshMyDeskExternalAttachment probes for an active independent Background owner on startup / refresh.
func (a *AppState) RefreshMyDeskExternalAttachment() bool {
	if a == nil {
		return false
	}
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		return false
	}
	resp, sock, ok := a.ProbeExternalMyDeskOwnerIPC()
	if !ok {
		if a.MyDeskUI != nil && a.MyDeskUI.AttachedOwner != nil && a.MyDeskUI.AttachedOwner.Peek() {
			u := a.MyDeskUI
			u.pollMu.Lock()
			u.attachedSock = ""
			u.pollMu.Unlock()
			a.RunOnUI(func() {
				u.AttachedOwner.Set(false)
				u.AttachedOwnerKind.Set("")
				u.AttachedPhase.Set("stopped")
				u.Running.Set(false)
				u.Authorizing.Set(false)
				u.DirectURI.Set("")
				u.RelayURI.Set("")
				u.PendingApprovals.Set([]mydesk.PendingApproval{})
				u.ConnectedViewers.Set([]mydesk.ViewerSnapshot{})
			})
		}
		return false
	}
	a.ApplyExternalMyDeskOwnerSnapshot(resp, sock)
	return true
}

// BindEmbeddedMyDeskOwnerIPC exposes an active in-process GUI `MyDeskHost` on the local authenticated IPC socket
// (`OwnerKind: "gui_embedded"`) so `myterm service status/start/stop` discovers and reuses the active GUI owner without port conflicts.
func (a *AppState) BindEmbeddedMyDeskOwnerIPC() {
	if a == nil || a.MyDeskHost == nil || a.MyDeskUI == nil {
		return
	}
	// Do not bind global user control socket during ephemeral temp-dir unit tests
	// unless MYTERM_SERVICE_SOCK was explicitly configured for the test.
	if !a.shouldUseGlobalServiceIPC() {
		return
	}
	u := a.MyDeskUI
	u.lifecycleMu.Lock()
	defer u.lifecycleMu.Unlock()
	if u.embeddedIPC != nil {
		return
	}
	sockPath := mydesk.DefaultUserControlSocketPath(a.appIDForServiceIPC())
	handler := &guiEmbeddedIPCHandler{app: a}
	if srv, err := mydesk.StartControlIPCServer(sockPath, handler); err == nil {
		u.embeddedIPC = srv
	}
}

// UnbindEmbeddedMyDeskOwnerIPC closes the GUI's `gui_embedded` local IPC socket when embedded `MyDeskHost` stops.
func (a *AppState) UnbindEmbeddedMyDeskOwnerIPC() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	u := a.MyDeskUI
	u.lifecycleMu.Lock()
	ipc := u.embeddedIPC
	u.embeddedIPC = nil
	u.lifecycleMu.Unlock()
	if ipc != nil {
		_ = ipc.Close()
	}
}

// NotifyExternalMyDeskOwnerConfigReload forwards a non-secret `reload_config` signal to an attached independent Background owner
// after `vault.json` has been updated under the Single-Writer lock.
func (a *AppState) NotifyExternalMyDeskOwnerConfigReload() {
	if a == nil || a.MyDeskUI == nil || a.MyDeskUI.AttachedOwner == nil || !a.MyDeskUI.AttachedOwner.Peek() {
		return
	}
	a.MyDeskUI.pollMu.Lock()
	sock := a.MyDeskUI.attachedSock
	a.MyDeskUI.pollMu.Unlock()
	if sock == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "reload_config"})
	}()
}

type guiEmbeddedIPCHandler struct {
	app *AppState
}

func (h *guiEmbeddedIPCHandler) buildStatus() mydesk.ServiceStatusSnapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	appID := h.app.appIDForServiceIPC()
	st := mydesk.ServiceStatusSnapshot{
		SchemaVersion: 1,
		ServiceID:     "mydesk",
		AppID:         appID,
		Mode:          "gui",
		OwnerKind:     "gui_embedded",
		OwnerPID:      os.Getpid(),
		Phase:         "stopped",
		UpdatedAt:     now,
	}
	if h.app == nil || h.app.MyDeskHost == nil || !h.app.MyDeskHost.IsRunning() {
		if h.app != nil && h.app.MyDeskUI != nil && h.app.MyDeskUI.Authorizing != nil && h.app.MyDeskUI.Authorizing.Peek() {
			st.Phase = "authorizing"
			st.ReasonCode = "ERR_AUTHORIZING_PENDING"
		}
		return st
	}
	snap := h.app.MyDeskHost.Snapshot()
	st.Phase = "running"
	st.DeviceID = snap.DeviceID
	st.ListenAddr = snap.ListenAddr
	st.DirectURI = mydesk.SanitizeStatusURI(h.app.MyDeskHost.DirectURI(""))
	st.RelayURI = mydesk.SanitizeStatusURI(h.app.MyDeskHost.RelayURI())
	st.RelayConnected = snap.RelayConnected
	st.RelayError = snap.RelayError
	st.ProcessElevated = snap.ProcessElevated
	st.UACHelperActive = snap.UACHelperActive
	st.ActiveViewers = snap.ActiveViewers
	st.PendingApprovals = snap.PendingApprovals
	st.ViewOnly = !snap.AllowInput
	st.Controllable = snap.AllowInput && !snap.DesktopUnavailable
	if snap.DesktopUnavailable {
		st.Phase = "blocked"
		st.Controllable = false
		st.ReasonCode = snap.DesktopIssueCode
		st.Detail = snap.DesktopDetail
	}
	capState := "ready"
	if snap.DesktopUnavailable {
		capState = "blocked"
	}
	inpState := "disabled"
	if snap.AllowInput {
		inpState = capState
	}
	appStateStr := "disabled"
	if snap.RequireApproval {
		appStateStr = "ready"
	}
	relState := "disabled"
	if strings.TrimSpace(snap.RelayAddr) != "" {
		if snap.RelayConnected {
			relState = "ready"
		} else {
			relState = "degraded"
		}
	}
	st.Health = map[string]mydesk.ServiceHealthItem{
		"capture":  {State: capState, Backend: h.app.MyDeskHost.ActiveCaptureBackendName(), UpdatedAt: now},
		"input":    {State: inpState, UpdatedAt: now},
		"approval": {State: appStateStr, Backend: "workbench-gui", UpdatedAt: now},
		"relay":    {State: relState, Backend: snap.RelayAddr, Detail: snap.RelayError, UpdatedAt: now},
	}
	return st
}

func (h *guiEmbeddedIPCHandler) HandleControlIPC(_ context.Context, req mydesk.ControlIPCRequest) mydesk.ControlIPCResponse {
	switch req.Method {
	case "status":
		st := h.buildStatus()
		var viewers []mydesk.ViewerSnapshot
		var pend []mydesk.PendingApproval
		if h.app != nil && h.app.MyDeskHost != nil {
			viewers = h.app.MyDeskHost.Viewers()
			pend = h.app.MyDeskHost.PendingApprovals()
		}
		return mydesk.ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			ReasonCode:       st.ReasonCode,
			Status:           st,
			Viewers:          viewers,
			PendingApprovals: pend,
		}
	case "start", "restart":
		st := h.buildStatus()
		if strings.TrimSpace(req.TargetDisplay) != "" {
			return mydesk.ControlIPCResponse{
				OK:         false,
				ExitCode:   12,
				ReasonCode: "ERR_OWNER_CONFLICT_EMBEDDED",
				Error:      "embedded Workbench GUI Host is already active and cannot retarget display over CLI",
				Status:     st,
			}
		}
		return mydesk.ControlIPCResponse{OK: true, ExitCode: 0, Status: st}
	case "stop":
		if h.app != nil {
			h.app.PostUI(func() {
				h.app.RequestStopMyDeskHostAsync()
			})
		}
		st := h.buildStatus()
		st.Phase = "stopped"
		st.Controllable = false
		return mydesk.ControlIPCResponse{OK: true, ExitCode: 0, Status: st}
	case "kick_viewer":
		if h.app != nil && h.app.MyDeskHost != nil {
			h.app.MyDeskHost.KickViewer(req.ViewerID)
		}
		return mydesk.ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	case "disconnect_all":
		if h.app != nil && h.app.MyDeskHost != nil {
			h.app.MyDeskHost.DisconnectAllViewers()
		}
		return mydesk.ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	case "reload_config":
		if h.app != nil && h.app.MyDeskHost != nil && h.app.MyDeskHost.IsRunning() && strings.TrimSpace(h.app.VaultPath) != "" {
			if stored, _, err := vault.LoadMyDeskSection(h.app.VaultPath, h.app.MasterPassword); err == nil {
				cfg, _, _ := mydesk.BuildHostConfigFromStored(stored)
				h.app.MyDeskHost.SetAllowInput(cfg.AllowInput)
				h.app.MyDeskHost.SetAllowFiles(cfg.AllowFiles)
				h.app.MyDeskHost.SetAllowShell(cfg.AllowShell)
				h.app.MyDeskHost.SetRequireApproval(cfg.RequireApproval)
				h.app.MyDeskHost.SetAllowMultipleViewers(cfg.AllowMultipleViewers)
				h.app.MyDeskHost.SetAutoConsoleHandoff(cfg.AutoConsoleHandoff)
				h.app.MyDeskHost.SetAllowViewOnlyDowngrade(cfg.AllowViewOnlyDowngrade)
				h.app.MyDeskHost.SetSharedRootDir(cfg.SharedRootDir)
				h.app.MyDeskHost.SetQualityMode(cfg.QualityMode)
				h.app.MyDeskHost.SetTargetFPS(cfg.TargetFPS)
				h.app.MyDeskHost.SetPreferUDPP2P(!cfg.DisableUDP)
				if strings.TrimSpace(cfg.AccessPassword) != "" {
					_ = h.app.MyDeskHost.SetAccessPassword(cfg.AccessPassword)
				}
				if mydesk.NormalizeDeviceID(cfg.DeviceID) != "" {
					_, _ = h.app.MyDeskHost.SetDeviceID(cfg.DeviceID)
				}
				_ = h.app.MyDeskHost.SetRelayConfig(cfg.RelayAddr, cfg.RelayToken)
			}
		}
		return mydesk.ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	default:
		return mydesk.ControlIPCResponse{OK: false, ExitCode: 11, ReasonCode: "ERR_FORBIDDEN_METHOD", Error: "forbidden method"}
	}
}
