// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package editor provides a decoupled Built-In Code Editor, Encrypted
// Standalone & Session Notes, Side-by-Side Myers Text Diff, and Outline
// Inspector module for the composable workbench kernel.
package editor

import (
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "editor"

// Config configures startup options for the Editor, Notes & Diff Studio module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an Editor Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Standalone Notes & Editor Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for code editing, scratchpad notes, and side-by-side Myers diffing.
type Module struct {
	cfg Config
}

// New constructs a decoupled Editor, Notes & Myers Diff module.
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
	k.EnableFeature(workbench.FeatEditor)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenStandaloneNotesStudio()
			}
		},
	})
	return nil
}
