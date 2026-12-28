// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package wireguard provides a decoupled Pure-Go Userspace WireGuard Mesh and
// System TUN Tunnel Studio module for the composable workbench kernel,
// including the --install-wintun elevated CLI helper on Windows.
package wireguard

import (
	"context"
	"flag"
	"log"
	"strings"

	"myterm/pkg/wb"
	wg "myterm/pkg/wireguard"
	"myterm/pkg/workbench"
)

const ModuleID = "wireguard"

// Config configures startup behavior for the WireGuard module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a WireGuard Module instance.
type Option func(*Config)

// WithAutoOpenTab reveals the WireGuard Mesh Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for WireGuard mesh and system TUN tunnels.
type Module struct {
	cfg                 Config
	installWintunPath   string
	installWintunSHA256 string
}

// New constructs a decoupled WireGuard Mesh & Tunnel module.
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
	k.EnableFeature(workbench.FeatWireGuard)

	k.RegisterCLIHook(wb.CLIHookSpec{
		ModuleID: ModuleID,
		RegisterFlags: func(fs *flag.FlagSet) {
			fs.StringVar(&m.installWintunPath, "install-wintun", "", "Internal elevated helper to atomically install a staged wintun.dll beside executable")
			fs.StringVar(&m.installWintunSHA256, "install-wintun-sha256", "", "Expected SHA-256 hex digest for --install-wintun")
		},
		TryHandle: func(_ context.Context) (bool, int, error) {
			if strings.TrimSpace(m.installWintunPath) == "" {
				return false, 0, nil
			}
			if err := wg.CopyWintunFileElevatedCLI(strings.TrimSpace(m.installWintunPath), strings.TrimSpace(m.installWintunSHA256)); err != nil {
				log.Printf("install-wintun: %v", err)
				return true, 1, nil
			}
			return true, 0, nil
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.RightDockOpen.Set(true)
				kern.App.RevealPanel(workbench.PanelTunnels)
				kern.App.SetToolkitSectionExpanded("wireguard", true)
			}
		},
	})
	return nil
}
