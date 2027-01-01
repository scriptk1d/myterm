// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"myterm/pkg/vault"
)

// DefaultIsolatedSharedRootDir returns the default confined directory exposed to remote VFS viewers
// when `AllowFiles` is enabled without an explicit custom folder.
func DefaultIsolatedSharedRootDir() string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		p := filepath.Join(home, "MyDeskShared")
		_ = os.MkdirAll(p, 0o700)
		return p
	}
	p := filepath.Join(os.TempDir(), "MyDeskShared")
	_ = os.MkdirAll(p, 0o700)
	return p
}

// BuildHostConfigFromStored translates a persisted `vault.StoredMyDeskConfig` into a Zero-Trust runtime `HostConfig`.
// Missing `DeviceID` or `AccessPassword` fields are populated deterministically/cryptographically and flagged via `mutated == true`
// so the single-writer Vault coordinator can persist the initial credentials once without creating a second plaintext config file.
func BuildHostConfigFromStored(stored vault.StoredMyDeskConfig) (cfg HostConfig, normalized vault.StoredMyDeskConfig, mutated bool) {
	normalized = stored

	devID := strings.TrimSpace(normalized.DeviceID)
	if NormalizeDeviceID(devID) == "" {
		devID = HardwareBoundDeviceID()
		normalized.DeviceID = devID
		mutated = true
	} else {
		pretty := FormatCanonicalDeviceID(devID)
		if pretty != "" && pretty != devID {
			devID = pretty
			normalized.DeviceID = pretty
		}
	}

	pw := strings.TrimSpace(normalized.AccessPassword)
	if pw == "" {
		pw = GenerateAccessPassword()
		normalized.AccessPassword = pw
		mutated = true
	}

	bind := strings.TrimSpace(normalized.BindAddr)
	if bind == "" {
		bind = fmt.Sprintf("0.0.0.0:%d", DefaultDirectPort)
		normalized.BindAddr = bind
	}

	disp := strings.TrimSpace(normalized.SourceDisplay)
	if disp == "" {
		disp = "screen:primary"
		normalized.SourceDisplay = disp
	}

	qual := strings.ToLower(strings.TrimSpace(normalized.QualityMode))
	switch qual {
	case "lossless", "balanced", "low_bandwidth", "auto":
	default:
		qual = "auto"
	}
	normalized.QualityMode = qual

	fps := normalized.TargetFPS
	if fps <= 0 {
		fps = 60
	} else if fps < 4 {
		fps = 4
	} else if fps > 60 {
		fps = 60
	}
	normalized.TargetFPS = fps

	// Zero-Trust least-privilege defaults when boolean pointers are unset:
	// incoming connections require explicit local physical approval and have input/files/shell disabled by default.
	allowInput := boolPtrOrDefault(normalized.AllowInput, false)
	allowFiles := boolPtrOrDefault(normalized.AllowFiles, false)
	allowShell := boolPtrOrDefault(normalized.AllowShell, false)
	requireApproval := boolPtrOrDefault(normalized.RequireApproval, true)
	allowMulti := boolPtrOrDefault(normalized.AllowMultiViewers, false)
	preferUDP := boolPtrOrDefault(normalized.PreferUDPP2P, true)
	autoHandoff := boolPtrOrDefault(normalized.AutoConsoleHandoff, true)
	allowViewOnlyDowngrade := boolPtrOrDefault(normalized.AllowViewOnlyDowngrade, false)

	sharedDir := strings.TrimSpace(normalized.SharedRootDir)
	if sharedDir == "" {
		sharedDir = DefaultIsolatedSharedRootDir()
	}

	relayAddr := strings.TrimSpace(normalized.RelayAddr)
	relayTok := strings.TrimSpace(normalized.RelayToken)
	if activeID := strings.TrimSpace(normalized.ActiveHostRelayID); activeID != "" && len(normalized.RelayServers) > 0 {
		for _, rs := range normalized.RelayServers {
			if strings.TrimSpace(rs.ID) == activeID && strings.TrimSpace(rs.Addr) != "" {
				relayAddr = strings.TrimSpace(rs.Addr)
				if strings.TrimSpace(rs.Token) != "" {
					relayTok = strings.TrimSpace(rs.Token)
				}
				break
			}
		}
	}

	cfg = HostConfig{
		BindAddr:               bind,
		DeviceID:               devID,
		AccessPassword:         pw,
		AllowInput:             allowInput,
		AllowFiles:             allowFiles,
		AllowShell:             allowShell,
		RequireApproval:        requireApproval,
		AllowMultipleViewers:   allowMulti,
		AutoConsoleHandoff:     autoHandoff,
		AllowViewOnlyDowngrade: allowViewOnlyDowngrade,
		WaylandRestoreToken:    strings.TrimSpace(normalized.WaylandRestoreToken),
		SharedRootDir:          sharedDir,
		SourceDisplay:          disp,
		QualityMode:            qual,
		TargetFPS:              fps,
		RelayAddr:              relayAddr,
		RelayToken:             relayTok,
		DisableUDP:             !preferUDP,
	}
	return cfg, normalized, mutated
}

// MergeHostConfigIntoStored updates a `vault.StoredMyDeskConfig` in place from a runtime `HostConfig`
// while preserving UI-only client/hub fields (`RelayServers`, `HubBindAddr`, `RemoteTarget`, etc.).
func MergeHostConfigIntoStored(dst *vault.StoredMyDeskConfig, cfg HostConfig) {
	if dst == nil {
		return
	}
	if strings.TrimSpace(cfg.DeviceID) != "" {
		dst.DeviceID = strings.TrimSpace(cfg.DeviceID)
	}
	if strings.TrimSpace(cfg.AccessPassword) != "" {
		dst.AccessPassword = strings.TrimSpace(cfg.AccessPassword)
	}
	if strings.TrimSpace(cfg.BindAddr) != "" {
		dst.BindAddr = strings.TrimSpace(cfg.BindAddr)
	}
	if strings.TrimSpace(cfg.SourceDisplay) != "" {
		dst.SourceDisplay = strings.TrimSpace(cfg.SourceDisplay)
	}
	if strings.TrimSpace(cfg.QualityMode) != "" {
		dst.QualityMode = strings.TrimSpace(cfg.QualityMode)
	}
	if cfg.TargetFPS > 0 {
		dst.TargetFPS = cfg.TargetFPS
	}
	dst.AllowInput = newBoolPtr(cfg.AllowInput)
	dst.AllowFiles = newBoolPtr(cfg.AllowFiles)
	dst.AllowShell = newBoolPtr(cfg.AllowShell)
	dst.RequireApproval = newBoolPtr(cfg.RequireApproval)
	dst.AllowMultiViewers = newBoolPtr(cfg.AllowMultipleViewers)
	dst.PreferUDPP2P = newBoolPtr(!cfg.DisableUDP)
	dst.AutoConsoleHandoff = newBoolPtr(cfg.AutoConsoleHandoff)
	dst.AllowViewOnlyDowngrade = newBoolPtr(cfg.AllowViewOnlyDowngrade)
	if strings.TrimSpace(cfg.SharedRootDir) != "" {
		dst.SharedRootDir = strings.TrimSpace(cfg.SharedRootDir)
	}
	dst.RelayAddr = strings.TrimSpace(cfg.RelayAddr)
	dst.RelayToken = strings.TrimSpace(cfg.RelayToken)
	if cfg.WaylandRestoreToken != "" {
		dst.WaylandRestoreToken = strings.TrimSpace(cfg.WaylandRestoreToken)
	}
}

func boolPtrOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func newBoolPtr(v bool) *bool {
	b := v
	return &b
}
