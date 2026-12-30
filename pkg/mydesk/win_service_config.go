/**
 * @file win_service_config.go
 * @brief Persistent configuration schema and hot-reloading `--mydesk-session-host` worker loop for the `LocalSystem`
 *        Windows Service (`myterm-mydesk-svc`), enabling unattended E2EE remote desktop control across reboots,
 *        `Winlogon` lock screens, UAC Secure Desktop prompts, and disconnected `3389` RDP sessions.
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

// ServiceHostFileConfig serializes all `HostServer` parameters needed by the unattended `LocalSystem` service worker.
type ServiceHostFileConfig struct {
	BindAddr             string `json:"bind_addr"`
	DeviceID             string `json:"device_id"`
	AccessPassword       string `json:"access_password"`
	AllowInput           bool   `json:"allow_input"`
	AllowFiles           bool   `json:"allow_files"`
	AllowShell           bool   `json:"allow_shell"`
	RequireApproval      bool   `json:"require_approval"`
	AllowMultipleViewers bool   `json:"allow_multiple_viewers"`
	AutoConsoleHandoff   bool   `json:"auto_console_handoff"`
	PreferUDPP2P         bool   `json:"prefer_udp_p2p"`
	SharedRootDir        string `json:"shared_root_dir,omitempty"`
	SourceDisplay        string `json:"source_display,omitempty"`
	QualityMode          string `json:"quality_mode,omitempty"`
	TargetFPS            int    `json:"target_fps,omitempty"`
	RelayAddr            string `json:"relay_addr,omitempty"`
	RelayToken           string `json:"relay_token,omitempty"`
	DiscoveryPort        int    `json:"discovery_port,omitempty"`
}

// ToHostConfig converts a `ServiceHostFileConfig` into a runtime `HostConfig`.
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
		BindAddr:             bind,
		DeviceID:             strings.TrimSpace(sc.DeviceID),
		AccessPassword:       strings.TrimSpace(sc.AccessPassword),
		AllowInput:           sc.AllowInput,
		AllowFiles:           sc.AllowFiles,
		AllowShell:           sc.AllowShell,
		RequireApproval:      sc.RequireApproval,
		AllowMultipleViewers: sc.AllowMultipleViewers,
		AutoConsoleHandoff:   sc.AutoConsoleHandoff,
		SharedRootDir:        strings.TrimSpace(sc.SharedRootDir),
		SourceDisplay:        disp,
		QualityMode:          qual,
		TargetFPS:            fps,
		RelayAddr:            strings.TrimSpace(sc.RelayAddr),
		RelayToken:           strings.TrimSpace(sc.RelayToken),
		DisableUDP:           !sc.PreferUDPP2P,
		DiscoveryPort:        sc.DiscoveryPort,
	}
}

// DefaultMyDeskServiceConfigPath returns the machine-wide configuration file path for `myterm-mydesk-svc`.
func DefaultMyDeskServiceConfigPath() string {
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

// SaveMyDeskServiceConfigFile writes `cfg` atomically with `0600` file permissions so only privileged accounts can read it.
func SaveMyDeskServiceConfigFile(path string, cfg ServiceHostFileConfig) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		cleanPath = DefaultMyDeskServiceConfigPath()
	}
	if strings.TrimSpace(cfg.DeviceID) == "" {
		cfg.DeviceID = HardwareBoundDeviceID()
	}
	if strings.TrimSpace(cfg.AccessPassword) == "" {
		cfg.AccessPassword = GenerateAccessPassword()
	}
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

// LoadMyDeskServiceConfigFile parses a `ServiceHostFileConfig` JSON file from disk.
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
	if strings.TrimSpace(cfg.AccessPassword) == "" {
		return ServiceHostFileConfig{}, errors.New("mydesk service config: missing access_password")
	}
	return cfg, nil
}

// RunSessionHostFromConfigFile starts a headless `HostServer` inside the active Windows interactive session
// (spawned as `LocalSystem` by `myterm-mydesk-svc`), hot-reloading live permission/FPS updates when `configPath` changes.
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
			// Hot-apply non-disruptive security and FPS controls; restart listener only if BindAddr/Password/Relay changed.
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
				srv.SetSharedRootDir(cfg.SharedRootDir)
				if cfg.TargetFPS > 0 {
					srv.SetTargetFPS(cfg.TargetFPS)
				}
			}
		}
	}
}
