// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package quickcmd provides a decoupled Quick Command & Parameterized Snippet
// module for the composable workbench kernel. It mounts the production QuickBar
// panel into any dock slot (Left, Right, or Bottom) and dispatches parameterized
// commands directly into active local or remote terminal sessions.
package quickcmd

import (
	"myterm/pkg/vault"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "quickcmd"

// Snippet represents a single quick command or parameterized shell template.
type Snippet struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Group       string `json:"group"`
	Command     string `json:"command"`
	AutoNewline bool   `json:"auto_newline"`
}

// Config configures slot placement and initial snippets for the module.
type Config struct {
	Slot         wb.SlotKind
	slotExplicit bool
	DefaultOpen  bool
	Defaults     []Snippet
}

// Option customizes a QuickCmd Module instance.
type Option func(*Config)

// WithSlot mounts the QuickBar panel into SlotLeft, SlotRight, or SlotBottom.
func WithSlot(slot wb.SlotKind) Option {
	return func(c *Config) {
		c.Slot = slot
		c.slotExplicit = true
	}
}

// WithDefaultOpen controls whether the QuickCmd dock opens automatically on boot.
func WithDefaultOpen(open bool) Option {
	return func(c *Config) { c.DefaultOpen = open }
}

// WithSnippets overrides the starter quick command catalog.
func WithSnippets(items []Snippet) Option {
	return func(c *Config) { c.Defaults = append([]Snippet(nil), items...) }
}

// Module implements wb.Module for QuickBar macros and parameterized snippets.
type Module struct {
	cfg Config
}

// New constructs a decoupled Quick Commands module.
func New(opts ...Option) *Module {
	cfg := Config{
		DefaultOpen: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.EnableFeature(workbench.FeatQuickCmd)
	if m.cfg.slotExplicit {
		k.SetBuiltinPanelSlot(workbench.PanelQuickBar, m.cfg.Slot, m.cfg.DefaultOpen)
	}
	if len(m.cfg.Defaults) > 0 {
		custom := make([]vault.QuickCommand, 0, len(m.cfg.Defaults))
		for _, sn := range m.cfg.Defaults {
			autoSend := sn.AutoNewline
			custom = append(custom, vault.QuickCommand{
				ID:       sn.ID,
				Label:    sn.Title,
				Folder:   sn.Group,
				Payload:  sn.Command,
				AppendLF: sn.AutoNewline,
				AutoSend: &autoSend,
			})
		}
		k.RegisterPostInit(func(app *workbench.AppState) {
			app.QuickCommands.Set(custom)
		})
	}
	return nil
}
