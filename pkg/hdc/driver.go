// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file driver.go
 * @brief ProtocolDriver registration for OpenHarmony HDC (hdc://, hdc+tcp://, hdc+ssh://).
 * @ingroup hdc
 */
package hdc

import (
	"context"
	"fmt"
	"net"
	"strings"

	"myterm/pkg/protocol"
)

// SSHResolverFunc optionally resolves an hdc+ssh:// EndpointConfig into a connected TransportDialer.
type SSHResolverFunc func(ctx context.Context, cfg EndpointConfig) (protocol.TransportDialer, error)

// Driver implements protocol.Driver for OpenHarmony / HarmonyOS Device Connector connections.
type Driver struct {
	SSHResolver SSHResolverFunc
}

// NewDriver constructs a standalone OpenHarmony HDC protocol driver.
func NewDriver() *Driver {
	return &Driver{}
}

func (d *Driver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "hdc",
		DisplayName:  "HDC (OpenHarmony / HarmonyOS Device Debug)",
		Category:     "Devices",
		Description:  "OpenHarmony Device Connector supporting :8710 Server, Direct TCP hdcd (:55555), SSH Jump Host, interactive shell, file VFS, HiLog stream, HAP bundle manager, fport/rport, and live remote screen control.",
		Schemes:      []string{"hdc", "hdc+tcp", "hdc+ssh"},
		Capabilities: protocol.CapStream | protocol.CapVFS | protocol.CapTunnel,
	}
}

func (d *Driver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "OpenHarmony Device Connector (HDC)",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "Target Device / HDC Server Host",
				Group:       "Basic",
				Placeholder: "localhost or 192.168.1.60",
				Type:        protocol.FieldString,
			},
			{
				Key:     "port",
				Label:   "Port (8710 Server / 55555 Direct TCP)",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 8710,
			},
			{
				Key:         "key",
				Label:       "ConnectKey / Serial (Blank = Auto)",
				Group:       "Basic",
				Placeholder: "Auto-select connected target",
				Type:        protocol.FieldString,
			},
			{
				Key:         "dir",
				Label:       "Initial Device Directory",
				Group:       "File System & Privilege",
				Placeholder: "/data/local/tmp",
				Type:        protocol.FieldString,
				Default:     "/data/local/tmp",
			},
			{
				Key:   "priv",
				Label: "Privilege Context",
				Group: "File System & Privilege",
				Type:  protocol.FieldSelect,
				Options: []protocol.SelectOption{
					{Value: "", Label: "Standard Shell"},
					{Value: "root", Label: "Root Escalation"},
				},
				Default: "",
			},
			{
				Key:     "fps",
				Label:   "Remote Screen Max FPS",
				Group:   "Remote Screen",
				Type:    protocol.FieldInt,
				Default: 12,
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
			sc = "hdc"
		}
		schema := d.Schema()
		rawURI = protocol.FormatURI(sc, req.Config, true, &schema)
	}
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}

	if req.Config != nil {
		if v := strings.TrimSpace(req.Config.String("key")); v != "" && cfg.ConnectKey == "" {
			cfg.ConnectKey = v
		}
		if v := strings.TrimSpace(req.Config.String("dir")); v != "" && cfg.InitialDir == "/data/local/tmp" {
			cfg.InitialDir = v
		}
		if v := strings.TrimSpace(req.Config.String("priv")); v != "" && cfg.PrivilegeMode == "" {
			cfg.PrivilegeMode = v
		}
		if v := req.Config.Int("fps"); v >= 1 && v <= 60 {
			cfg.ScreenMaxFPS = v
		}
		if v := strings.TrimSpace(req.Config.String("ssh_bookmark")); v != "" && cfg.SSHBookmarkID == "" {
			cfg.SSHBookmarkID = v
		}
	}

	dial := dialFuncFromTransport(req.Transport)
	if cfg.Mode == ModeSSHTunnel && protocol.IsDirectTransport(req.Transport) && d.SSHResolver != nil {
		sshTr, sErr := d.SSHResolver(ctx, cfg)
		if sErr != nil {
			return nil, fmt.Errorf("hdc+ssh: resolve SSH jump host failed: %w", sErr)
		}
		dial = dialFuncFromTransport(sshTr)
	}

	var backend TransportBackend
	switch cfg.Mode {
	case ModeDirectTCP:
		backend, err = NewDirectTCPBackend(ctx, dial, cfg.DeviceAddr)
	default:
		backend, err = NewServerBackend(ctx, dial, cfg.ServerAddr, cfg.ConnectKey)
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
