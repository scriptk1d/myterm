// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file win_service_config.go
 * @brief Persistent DPAPI-sealed configuration schema and hot-reloading `--mydesk-session-host` worker loop for the `LocalSystem`
 *        Windows Service (`myterm-mydesk-svc`), exposing live desktop capture/input health over the authenticated local IPC control plane.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// MyDeskWindowsServiceName is the SCM service identifier registered on Windows hosts.
	MyDeskWindowsServiceName = "myterm-mydesk-svc"
	// MyDeskWindowsServiceDisplay is the human-readable display name shown in `services.msc`.
	MyDeskWindowsServiceDisplay = "myterm MyDesk Zero-Trust Remote Desktop Service"
)

// WindowsServiceStatus reports installation and runtime status of the `LocalSystem` MyDesk Windows Service.
type WindowsServiceStatus struct {
	Supported  bool   `json:"supported"`
	Installed  bool   `json:"installed"`
	Running    bool   `json:"running"`
	StateText  string `json:"state_text"`
	ConfigPath string `json:"config_path,omitempty"`
}

// ServiceHostFileConfig serializes `HostServer` parameters needed by the unattended `LocalSystem` service worker.
// On disk, `AccessPassword` and `RelayToken` are cleared and stored strictly in `SealedAccessPassword` / `SealedRelayToken`
// via Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`).
type ServiceHostFileConfig struct {
	BindAddr               string `json:"bind_addr"`
	DeviceID               string `json:"device_id"`
	AccessPassword         string `json:"access_password,omitempty"`
	SealedAccessPassword   string `json:"sealed_access_password,omitempty"`
	AllowInput             bool   `json:"allow_input"`
	AllowFiles             bool   `json:"allow_files"`
	AllowShell             bool   `json:"allow_shell"`
	RequireApproval        bool   `json:"require_approval"`
	AllowMultipleViewers   bool   `json:"allow_multiple_viewers"`
	AutoConsoleHandoff     bool   `json:"auto_console_handoff"`
	AllowViewOnlyDowngrade bool   `json:"allow_view_only_downgrade,omitempty"`
	PreferUDPP2P           bool   `json:"prefer_udp_p2p"`
	SharedRootDir          string `json:"shared_root_dir,omitempty"`
	SourceDisplay          string `json:"source_display,omitempty"`
	QualityMode            string `json:"quality_mode,omitempty"`
	TargetFPS              int    `json:"target_fps,omitempty"`
	RelayAddr              string `json:"relay_addr,omitempty"`
	RelayToken             string `json:"relay_token,omitempty"`
	SealedRelayToken       string `json:"sealed_relay_token,omitempty"`
	DiscoveryPort          int    `json:"discovery_port,omitempty"`
}

// ServiceFileConfigFromHostConfig converts an in-memory `HostConfig` into a `ServiceHostFileConfig` ready for DPAPI sealing.
func ServiceFileConfigFromHostConfig(cfg HostConfig) ServiceHostFileConfig {
	return ServiceHostFileConfig{
		BindAddr:               strings.TrimSpace(cfg.BindAddr),
		DeviceID:               strings.TrimSpace(cfg.DeviceID),
		AccessPassword:         strings.TrimSpace(cfg.AccessPassword),
		AllowInput:             cfg.AllowInput,
		AllowFiles:             cfg.AllowFiles,
		AllowShell:             cfg.AllowShell,
		RequireApproval:        cfg.RequireApproval,
		AllowMultipleViewers:   cfg.AllowMultipleViewers,
		AutoConsoleHandoff:     cfg.AutoConsoleHandoff,
		AllowViewOnlyDowngrade: cfg.AllowViewOnlyDowngrade,
		PreferUDPP2P:           !cfg.DisableUDP,
		SharedRootDir:          strings.TrimSpace(cfg.SharedRootDir),
		SourceDisplay:          strings.TrimSpace(cfg.SourceDisplay),
		QualityMode:            strings.TrimSpace(cfg.QualityMode),
		TargetFPS:              cfg.TargetFPS,
		RelayAddr:              strings.TrimSpace(cfg.RelayAddr),
		RelayToken:             strings.TrimSpace(cfg.RelayToken),
		DiscoveryPort:          cfg.DiscoveryPort,
	}
}

// ToHostConfig converts an unsealed in-memory `ServiceHostFileConfig` into a runtime `HostConfig`.
func (sc ServiceHostFileConfig) ToHostConfig() HostConfig {
	bind := strings.TrimSpace(sc.BindAddr)
	if bind == "" {
		bind = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
	}
	fps := sc.TargetFPS
	if fps <= 0 {
		fps = 60
	}
	qual := strings.TrimSpace(sc.QualityMode)
	if qual == "" {
		qual = "auto"
	}
	disp := strings.TrimSpace(sc.SourceDisplay)
	if disp == "" {
		disp = "screen:primary"
	}
	return HostConfig{
		BindAddr:               bind,
		DeviceID:               strings.TrimSpace(sc.DeviceID),
		AccessPassword:         strings.TrimSpace(sc.AccessPassword),
		AllowInput:             sc.AllowInput,
		AllowFiles:             sc.AllowFiles,
		AllowShell:             sc.AllowShell,
		RequireApproval:        sc.RequireApproval,
		AllowMultipleViewers:   sc.AllowMultipleViewers,
		AutoConsoleHandoff:     sc.AutoConsoleHandoff,
		AllowViewOnlyDowngrade: sc.AllowViewOnlyDowngrade,
		SharedRootDir:          strings.TrimSpace(sc.SharedRootDir),
		SourceDisplay:          disp,
		QualityMode:            qual,
		TargetFPS:              fps,
		RelayAddr:              strings.TrimSpace(sc.RelayAddr),
		RelayToken:             strings.TrimSpace(sc.RelayToken),
		DisableUDP:             !sc.PreferUDPP2P,
		DiscoveryPort:          sc.DiscoveryPort,
	}
}

// DefaultMyDeskServiceConfigPath returns the machine-wide configuration file path for `myterm-mydesk-svc`.
func DefaultMyDeskServiceConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("MYTERM_WIN_SVC_CONFIG")); env != "" {
		return filepath.Clean(env)
	}
	if runtime.GOOS == "windows" {
		progData := strings.TrimSpace(os.Getenv("ProgramData"))
		if progData == "" {
			progData = `C:\ProgramData`
		}
		return filepath.Join(progData, "myterm", "mydesk_service.json")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "myterm", "mydesk_service.json")
	}
	return filepath.Join(os.TempDir(), "myterm_mydesk_service.json")
}

// SaveMyDeskServiceConfigFile seals `AccessPassword` and `RelayToken` via DPAPI, clears plaintext secret fields,
// and writes `cfg` atomically with `0600` file permissions.
func SaveMyDeskServiceConfigFile(path string, cfg ServiceHostFileConfig) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		cleanPath = DefaultMyDeskServiceConfigPath()
	}
	if strings.TrimSpace(cfg.DeviceID) == "" {
		cfg.DeviceID = HardwareBoundDeviceID()
	}
	plainPw := strings.TrimSpace(cfg.AccessPassword)
	if plainPw == "" && strings.TrimSpace(cfg.SealedAccessPassword) != "" {
		if u, err := unsealServiceSecretString(cfg.SealedAccessPassword); err == nil {
			plainPw = strings.TrimSpace(u)
		}
	}
	if plainPw == "" {
		plainPw = GenerateAccessPassword()
	}
	sealedPw, err := sealServiceSecretString(plainPw)
	if err != nil {
		return fmt.Errorf("mydesk service config seal password: %w", err)
	}
	cfg.SealedAccessPassword = sealedPw
	cfg.AccessPassword = ""

	plainTok := strings.TrimSpace(cfg.RelayToken)
	if plainTok == "" && strings.TrimSpace(cfg.SealedRelayToken) != "" {
		if u, err := unsealServiceSecretString(cfg.SealedRelayToken); err == nil {
			plainTok = strings.TrimSpace(u)
		}
	}
	if plainTok != "" {
		sealedTok, tErr := sealServiceSecretString(plainTok)
		if tErr != nil {
			return fmt.Errorf("mydesk service config seal relay token: %w", tErr)
		}
		cfg.SealedRelayToken = sealedTok
	} else {
		cfg.SealedRelayToken = ""
	}
	cfg.RelayToken = ""

	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(cleanPath)
	tmpFile, err := os.CreateTemp(dir, ".mydesk_svc_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = tmpFile.Chmod(0o600)
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

// LoadMyDeskServiceConfigFile parses and unseals a `ServiceHostFileConfig` JSON file from disk,
// migrating legacy plaintext secret fields to DPAPI-sealed storage on the fly when encountered.
func LoadMyDeskServiceConfigFile(path string) (ServiceHostFileConfig, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		cleanPath = DefaultMyDeskServiceConfigPath()
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return ServiceHostFileConfig{}, err
	}
	var cfg ServiceHostFileConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ServiceHostFileConfig{}, err
	}
	hadLegacyPlain := strings.TrimSpace(cfg.AccessPassword) != "" || strings.TrimSpace(cfg.RelayToken) != ""

	if strings.TrimSpace(cfg.SealedAccessPassword) != "" {
		pw, uErr := unsealServiceSecretString(cfg.SealedAccessPassword)
		if uErr != nil {
			return ServiceHostFileConfig{}, fmt.Errorf("mydesk service config unseal password: %w", uErr)
		}
		cfg.AccessPassword = strings.TrimSpace(pw)
	}
	if strings.TrimSpace(cfg.SealedRelayToken) != "" {
		tok, uErr := unsealServiceSecretString(cfg.SealedRelayToken)
		if uErr != nil {
			return ServiceHostFileConfig{}, fmt.Errorf("mydesk service config unseal relay token: %w", uErr)
		}
		cfg.RelayToken = strings.TrimSpace(tok)
	}
	if strings.TrimSpace(cfg.AccessPassword) == "" {
		return ServiceHostFileConfig{}, errors.New("mydesk service config: missing access_password")
	}
	if hadLegacyPlain && strings.TrimSpace(cfg.SealedAccessPassword) == "" {
		_ = SaveMyDeskServiceConfigFile(cleanPath, cfg)
	}
	return cfg, nil
}

type winWorkerIPCHandler struct {
	srv        *HostServer
	configPath string
}

func (h *winWorkerIPCHandler) buildStatus() ServiceStatusSnapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	st := ServiceStatusSnapshot{
		SchemaVersion: 1,
		ServiceID:     "mydesk",
		AppID:         "myterm",
		Mode:          "background",
		OwnerKind:     "windows_scm",
		OwnerPID:      os.Getpid(),
		SessionType:   "windows-interactive",
		UpdatedAt:     now,
	}
	if h.srv == nil || !h.srv.IsRunning() {
		st.Phase = "stopped"
		st.Health = map[string]ServiceHealthItem{
			"capture":  {State: "disabled", UpdatedAt: now},
			"input":    {State: "disabled", UpdatedAt: now},
			"approval": {State: "disabled", UpdatedAt: now},
			"relay":    {State: "disabled", UpdatedAt: now},
		}
		return st
	}
	snap := h.srv.Snapshot()
	st.DeviceID = snap.DeviceID
	st.ListenAddr = snap.ListenAddr
	st.DirectURI = SanitizeStatusURI(h.srv.DirectURI(""))
	st.RelayURI = SanitizeStatusURI(h.srv.RelayURI())
	st.RelayConnected = snap.RelayConnected
	st.RelayError = snap.RelayError
	st.ProcessElevated = snap.ProcessElevated
	st.UACHelperActive = snap.UACHelperActive
	st.ActiveViewers = snap.ActiveViewers
	st.PendingApprovals = snap.PendingApprovals
	st.ViewOnly = !snap.AllowInput

	capHealth := ServiceHealthItem{
		State:     "ready",
		Backend:   h.srv.ActiveCaptureBackendName(),
		UpdatedAt: now,
	}
	inpHealth := ServiceHealthItem{
		State:     "disabled",
		Backend:   "sendinput",
		UpdatedAt: now,
	}
	if snap.AllowInput {
		inpHealth.State = "ready"
	}
	if snap.DesktopUnavailable {
		capHealth.State = "blocked"
		capHealth.ReasonCode = "WIN_DESKTOP_UNAVAILABLE"
		capHealth.Detail = snap.DesktopDetail
		if snap.AllowInput {
			inpHealth.State = "blocked"
			inpHealth.ReasonCode = "WIN_DESKTOP_UNAVAILABLE"
			inpHealth.Detail = snap.DesktopDetail
		}
	} else if snap.UIPIBlocked && !snap.LocalSystemActive && !snap.UACHelperActive && snap.AllowInput {
		inpHealth.State = "blocked"
		inpHealth.ReasonCode = "WIN_UIPI_BLOCKED"
		inpHealth.Detail = "elevated foreground window requires UAC input helper"
	}

	appHealth := ServiceHealthItem{State: "disabled", UpdatedAt: now}
	if snap.RequireApproval {
		if snap.DesktopUnavailable {
			appHealth.State = "blocked"
			appHealth.ReasonCode = "WIN_DESKTOP_UNAVAILABLE"
		} else {
			appHealth.State = "ready"
			appHealth.Backend = "win32-topmost-indicator"
		}
	}

	relayHealth := ServiceHealthItem{State: "disabled", UpdatedAt: now}
	if strings.TrimSpace(snap.RelayAddr) != "" {
		if snap.RelayConnected {
			relayHealth.State = "ready"
			relayHealth.Backend = snap.RelayAddr
		} else {
			relayHealth.State = "degraded"
			relayHealth.Backend = snap.RelayAddr
			relayHealth.Detail = snap.RelayError
		}
	}

	st.Health = map[string]ServiceHealthItem{
		"capture":  capHealth,
		"input":    inpHealth,
		"approval": appHealth,
		"relay":    relayHealth,
	}

	if snap.DesktopUnavailable {
		st.Phase = "blocked"
		st.Controllable = false
		st.ReasonCode = "WIN_DESKTOP_UNAVAILABLE"
		st.Detail = snap.DesktopDetail
	} else {
		st.Phase = "running"
		st.Controllable = snap.AllowInput && inpHealth.State == "ready"
	}
	return st
}

func (h *winWorkerIPCHandler) HandleControlIPC(_ context.Context, req ControlIPCRequest) ControlIPCResponse {
	switch req.Method {
	case "status", "start":
		st := h.buildStatus()
		var viewers []ViewerSnapshot
		var pend []PendingApproval
		if h.srv != nil {
			viewers = h.srv.Viewers()
			pend = h.srv.PendingApprovals()
		}
		return ControlIPCResponse{
			OK:               true,
			ExitCode:         0,
			ReasonCode:       st.ReasonCode,
			Status:           st,
			Viewers:          viewers,
			PendingApprovals: pend,
		}
	case "restart":
		if h.srv != nil && strings.TrimSpace(h.configPath) != "" {
			if updated, err := LoadMyDeskServiceConfigFile(h.configPath); err == nil {
				_, _ = h.srv.Start(updated.ToHostConfig())
			}
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	case "kick_viewer":
		if h.srv != nil {
			h.srv.KickViewer(req.ViewerID)
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	case "disconnect_all":
		if h.srv != nil {
			h.srv.DisconnectAllViewers()
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	case "stop":
		// Stopping the SCM-supervised worker requires stopping SCM `myterm-mydesk-svc` so Session 0 does not respawn it.
		if err := StopInstalledMyDeskWindowsServiceNoElevate(); err != nil {
			st := h.buildStatus()
			return ControlIPCResponse{
				OK:         false,
				ExitCode:   11,
				ReasonCode: "ERR_PERMISSION_DENIED",
				Error:      err.Error(),
				Status:     st,
			}
		}
		if h.srv != nil {
			h.srv.Stop()
		}
		st := h.buildStatus()
		st.Phase = "stopped"
		st.Controllable = false
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: st}
	case "reload_config":
		if h.srv != nil && strings.TrimSpace(h.configPath) != "" {
			if updated, err := LoadMyDeskServiceConfigFile(h.configPath); err == nil {
				h.srv.SetAllowInput(updated.AllowInput)
				h.srv.SetAllowFiles(updated.AllowFiles)
				h.srv.SetAllowShell(updated.AllowShell)
				h.srv.SetRequireApproval(updated.RequireApproval)
				h.srv.SetAllowMultipleViewers(updated.AllowMultipleViewers)
				h.srv.SetAutoConsoleHandoff(updated.AutoConsoleHandoff)
				h.srv.SetAllowViewOnlyDowngrade(updated.AllowViewOnlyDowngrade)
				h.srv.SetSharedRootDir(updated.SharedRootDir)
				if updated.QualityMode != "" {
					h.srv.SetQualityMode(updated.QualityMode)
				}
				if updated.TargetFPS > 0 {
					h.srv.SetTargetFPS(updated.TargetFPS)
				}
				if strings.TrimSpace(updated.AccessPassword) != "" {
					_ = h.srv.SetAccessPassword(updated.AccessPassword)
				}
				if NormalizeDeviceID(updated.DeviceID) != "" {
					_, _ = h.srv.SetDeviceID(updated.DeviceID)
				}
				_ = h.srv.SetRelayConfig(updated.RelayAddr, updated.RelayToken)
			}
		}
		return ControlIPCResponse{OK: true, ExitCode: 0, Status: h.buildStatus()}
	default:
		return ControlIPCResponse{OK: false, ExitCode: 11, ReasonCode: "ERR_FORBIDDEN_METHOD", Error: "unsupported method"}
	}
}

// RunSessionHostFromConfigFile starts a `HostServer` inside the active Windows interactive session
// (spawned as `LocalSystem` by `myterm-mydesk-svc`), mounts the authenticated local IPC status/control endpoint,
// mounts the native Win32 status & approval indicator, and hot-reloads live configuration updates.
func RunSessionHostFromConfigFile(ctx context.Context, configPath string) error {
	cleanPath := strings.TrimSpace(configPath)
	if cleanPath == "" {
		cleanPath = DefaultMyDeskServiceConfigPath()
	}
	cfg, err := LoadMyDeskServiceConfigFile(cleanPath)
	if err != nil {
		return err
	}
	var lastMod time.Time
	if st, sErr := os.Stat(cleanPath); sErr == nil {
		lastMod = st.ModTime()
	}

	srv := NewHostServer()
	if _, err := srv.Start(cfg.ToHostConfig()); err != nil {
		return err
	}
	defer srv.Stop()

	if workerSock := DefaultSystemWorkerControlSocketPath(); workerSock != "" {
		if ipcSrv, iErr := StartControlIPCServer(workerSock, &winWorkerIPCHandler{srv: srv, configPath: cleanPath}); iErr == nil {
			defer func() { _ = ipcSrv.Close() }()
		}
	}

	StartNativeSessionHostIndicator(ctx, srv)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			st, sErr := os.Stat(cleanPath)
			if sErr != nil || !st.ModTime().After(lastMod) {
				continue
			}
			lastMod = st.ModTime()
			updated, lErr := LoadMyDeskServiceConfigFile(cleanPath)
			if lErr != nil {
				continue
			}
			needRestart := strings.TrimSpace(updated.BindAddr) != strings.TrimSpace(cfg.BindAddr) ||
				strings.TrimSpace(updated.AccessPassword) != strings.TrimSpace(cfg.AccessPassword) ||
				strings.TrimSpace(updated.DeviceID) != strings.TrimSpace(cfg.DeviceID) ||
				strings.TrimSpace(updated.RelayAddr) != strings.TrimSpace(cfg.RelayAddr) ||
				strings.TrimSpace(updated.RelayToken) != strings.TrimSpace(cfg.RelayToken)
			cfg = updated
			if needRestart {
				_, _ = srv.Start(cfg.ToHostConfig())
			} else {
				srv.SetAllowInput(cfg.AllowInput)
				srv.SetAllowFiles(cfg.AllowFiles)
				srv.SetAllowShell(cfg.AllowShell)
				srv.SetRequireApproval(cfg.RequireApproval)
				srv.SetAllowMultipleViewers(cfg.AllowMultipleViewers)
				srv.SetAutoConsoleHandoff(cfg.AutoConsoleHandoff)
				srv.SetAllowViewOnlyDowngrade(cfg.AllowViewOnlyDowngrade)
				srv.SetSharedRootDir(cfg.SharedRootDir)
				if cfg.QualityMode != "" {
					srv.SetQualityMode(cfg.QualityMode)
				}
				if cfg.TargetFPS > 0 {
					srv.SetTargetFPS(cfg.TargetFPS)
				}
			}
		}
	}
}
