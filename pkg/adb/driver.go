// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file driver.go
 * @brief ProtocolDriver registration for ADB (adb://, adb+tcp://, adb+tls://, adb+ssh://).
 * @ingroup adb
 */
package adb

import (
	"context"
	"fmt"
	"net"
	"strings"

	"myterm/pkg/protocol"
)

// SSHResolverFunc optionally resolves an adb+ssh:// EndpointConfig into a connected TransportDialer
// (such as an active SSH session tab or Vault SSH bookmark dialed by the workbench).
type SSHResolverFunc func(ctx context.Context, cfg EndpointConfig) (protocol.TransportDialer, error)

// IdentityProviderFunc optionally supplies an Identity from the workbench Vault / KeePass keyring.
type IdentityProviderFunc func() (*Identity, error)

// Driver implements protocol.Driver for Android Debug Bridge connections.
type Driver struct {
	SSHResolver      SSHResolverFunc
	IdentityProvider IdentityProviderFunc
}

// NewDriver constructs a standalone pure-Go ADB protocol driver.
func NewDriver() *Driver {
	return &Driver{}
}

func (d *Driver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "adb",
		DisplayName:  "ADB (Android Device Debug & Control)",
		Category:     "Devices",
		Description:  "Pure-Go Android Debug Bridge supporting Smart-Socket (:5037), Direct TCP/TLS Wireless Debugging, interactive PTY shell, SYNC file system, Logcat, APK manager, port forwarding, and live remote screen control.",
		Schemes:      []string{"adb", "adb+tcp", "adb+tls", "adb+ssh"},
		Capabilities: protocol.CapStream | protocol.CapVFS | protocol.CapTunnel,
	}
}

func (d *Driver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Android Debug Bridge (ADB)",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "Target Device / Daemon Host",
				Group:       "Basic",
				Placeholder: "localhost or 192.168.1.50",
				Type:        protocol.FieldString,
			},
			{
				Key:   "port",
				Label: "Port (5037 Daemon / 5555 TCP / TLS Port)",
				Group: "Basic",
				Type:  protocol.FieldInt,
			},
			{
				Key:         "serial",
				Label:       "Device Serial (Optional — Blank = Auto)",
				Group:       "Basic",
				Placeholder: "Auto-select connected device",
				Type:        protocol.FieldString,
			},
			{
				Key:         "dir",
				Label:       "Initial Device Directory",
				Group:       "File System & Privilege",
				Placeholder: "/sdcard",
				Type:        protocol.FieldString,
				Default:     "/sdcard",
			},
			{
				Key:   "priv",
				Label: "Privilege Context",
				Group: "File System & Privilege",
				Type:  protocol.FieldSelect,
				Options: []protocol.SelectOption{
					{Value: "", Label: "Standard Shell (shell)"},
					{Value: "su", Label: "Root Escalation (su -c)"},
					{Value: "run-as", Label: "App Sandbox (run-as package)"},
				},
				Default: "",
			},
			{
				Key:         "pkg",
				Label:       "Debuggable Package (for run-as)",
				Group:       "File System & Privilege",
				Placeholder: "com.example.app",
				Type:        protocol.FieldString,
			},
			{
				Key:     "fps",
				Label:   "Remote Screen Max FPS",
				Group:   "Remote Screen",
				Type:    protocol.FieldInt,
				Default: DefaultScreenFPS,
			},
			{
				Key:     "quality",
				Label:   "Remote Screen Quality",
				Group:   "Remote Screen",
				Type:    protocol.FieldString,
				Default: ScreenQualityAuto,
			},
			{
				Key:   "ssh_bookmark",
				Label: "Saved SSH Jump Bookmark ID",
				Group: "SSH",
				Type:  protocol.FieldString,
			},
		},
	}
}

func (d *Driver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	rawURI := strings.TrimSpace(req.URI)
	if rawURI == "" {
		sc := req.Scheme
		if sc == "" {
			sc = "adb"
		}
		schema := d.Schema()
		rawURI = protocol.FormatURI(sc, req.Config, true, &schema)
	}
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}

	// Overlay explicit ConfigMap overrides if supplied.
	if req.Config != nil {
		if v := strings.TrimSpace(req.Config.String("serial")); v != "" && cfg.Serial == "" {
			cfg.Serial = v
		}
		if v := strings.TrimSpace(req.Config.String("dir")); v != "" && cfg.InitialDir == "/sdcard" {
			cfg.InitialDir = v
		}
		if v := strings.TrimSpace(req.Config.String("priv")); v != "" && cfg.PrivilegeMode == "" {
			cfg.PrivilegeMode = v
		}
		if v := strings.TrimSpace(req.Config.String("pkg")); v != "" && cfg.RunAsPackage == "" {
			cfg.RunAsPackage = v
		}
		if v := req.Config.Int("fps"); v >= 1 && v <= MaxScreenFPS {
			cfg.ScreenMaxFPS = v
		}
		if v := strings.TrimSpace(req.Config.String("quality")); v != "" && cfg.ScreenQuality == ScreenQualityAuto {
			cfg.ScreenQuality = NormalizeScreenQuality(v)
		}
		if v := strings.TrimSpace(req.Config.String("ssh_bookmark")); v != "" && cfg.SSHBookmarkID == "" {
			cfg.SSHBookmarkID = v
		}
	}

	dial := dialFuncFromTransport(req.Transport)
	if cfg.Mode == ModeSSHTunnel && protocol.IsDirectTransport(req.Transport) && d.SSHResolver != nil {
		sshTransport, sErr := d.SSHResolver(ctx, cfg)
		if sErr != nil {
			return nil, fmt.Errorf("adb+ssh: resolve SSH jump host failed: %w", sErr)
		}
		dial = dialFuncFromTransport(sshTransport)
	}

	var id *Identity
	if d.IdentityProvider != nil {
		id, _ = d.IdentityProvider()
	}

	var backend TransportBackend
	switch cfg.Mode {
	case ModeDirectTCP:
		backend, err = ConnectDirectWire(ctx, dial, cfg.DeviceAddr, false, id)
		if err != nil && protocol.IsDirectTransport(req.Transport) {
			if fb, fbErr := NewSmartSocketBackend(ctx, dial, DefaultDaemonAddr, cfg.DeviceAddr); fbErr == nil {
				backend, err = fb, nil
			}
		}
	case ModeDirectTLS:
		backend, err = ConnectDirectWire(ctx, dial, cfg.DeviceAddr, true, id)
		if err != nil && protocol.IsDirectTransport(req.Transport) {
			if fb, fbErr := NewSmartSocketBackend(ctx, dial, DefaultDaemonAddr, cfg.DeviceAddr); fbErr == nil {
				backend, err = fb, nil
			}
		}
	default:
		backend, err = NewSmartSocketBackend(ctx, dial, cfg.ServerAddr, cfg.Serial)
	}
	if err != nil {
		return nil, err
	}

	return NewSession(ctx, req.SessionID, cfg.FormatURI(), cfg, backend)
}

func dialFuncFromTransport(tr protocol.TransportDialer) DialFunc {
	if tr == nil {
		return defaultDialFunc
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		return tr.DialContext(ctx, network, address)
	}
}
