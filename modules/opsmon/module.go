// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package opsmon provides a decoupled Host Telemetry, Process & Listening Port
// Manager, Docker/Podman Container Operations, Crontab, and Tmux Manager module
// for the composable workbench kernel.
package opsmon

import (
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "opsmon"

// Config configures startup options for the Operations Monitor module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an OpsMonitor Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Process & Port Manager automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for system process, port, host telemetry, and container monitoring.
type Module struct {
	cfg Config
}

// New constructs a decoupled Host Process, Port & Container Monitor module.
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
	k.EnableFeature(workbench.FeatOpsMon)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.RightDockOpen.Set(true)
				kern.App.RevealPanel(workbench.PanelHost)
				kern.App.OpenProcessManagerDialog(nil)
			}
		},
	})
	return nil
}
