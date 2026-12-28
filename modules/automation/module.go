// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package automation provides a decoupled DevOps Playbooks, Cluster Batch
// Runner, Expect Auto-Responder Rules, Session Inventory Migration Wizard, and
// Asciicast (.cast) Recorder/Player module for the composable workbench kernel.
package automation

import (
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "automation"

// Config configures startup options for the Automation Studio module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an Automation Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Playbook Automation Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for playbooks, batch runner, expect rules, migration, and .cast playback.
type Module struct {
	cfg Config
}

// New constructs a decoupled Playbooks, Batch, Migration & Asciicast module.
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
	k.EnableFeature(workbench.FeatAutomation)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenPlaybookStudioModal()
			}
		},
	})
	return nil
}
