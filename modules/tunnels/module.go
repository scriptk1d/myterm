// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package tunnels provides a decoupled Multi-Hop Proxy Chain, Cross-Protocol
// Port Relay, Cloudflare Tunnel, Web Screen Share, and Temporary HTTP File
// Share module for the composable workbench kernel.
package tunnels

import (
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "tunnels"

// Config controls startup defaults for the Tunnels & File Share module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Tunnels Module instance.
type Option func(*Config)

// WithAutoOpenTab reveals the Tunnels & Sharing Toolkit panel automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for port relay bridges, proxy chains, and web/file sharing.
type Module struct {
	cfg Config
}

// New constructs a decoupled Tunnels & Sharing module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.EnableFeature(workbench.FeatTunnels)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.RightDockOpen.Set(true)
				kern.App.RevealPanel(workbench.PanelTunnels)
			}
		},
	})
	return nil
}
