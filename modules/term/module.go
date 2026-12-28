// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package term provides the standalone, pluggable GPU Virtual Terminal module
// for the composable workbench kernel. It activates the production pkg/workbench
// VT terminal subsystem (including smooth cursor glide and breathing animation,
// OSC 133 command blocks, find bar, and N-ary split panes) and provides
// wb.TerminalSinkCap so automation modules (such as quickcmd or filer) can
// stream commands without direct package coupling.
package term

import (
	"errors"
	"io"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "term"

// Config controls optional startup and rendering defaults for the terminal module.
type Config struct {
	AutoOpenOnStart bool
	InitialWorkDir  string
	SmoothCursor    bool
	smoothExplicit  bool
	FontSize        float32
	// ConnFactory overrides local OS shell spawning when non-nil (ideal for
	// deterministic hermetic pipes or custom embedded REPLs).
	ConnFactory func() io.ReadWriteCloser
}

// Option customizes a terminal Module instance.
type Option func(*Config)

// WithAutoOpen controls whether a terminal tab opens automatically at startup.
func WithAutoOpen(open bool) Option {
	return func(c *Config) { c.AutoOpenOnStart = open }
}

// WithWorkDir sets the initial working directory for spawned local shells.
func WithWorkDir(dir string) Option {
	return func(c *Config) { c.InitialWorkDir = dir }
}

// WithSmoothCursor sets the initial smooth cursor glide and breathing animation state.
func WithSmoothCursor(enabled bool) Option {
	return func(c *Config) {
		c.SmoothCursor = enabled
		c.smoothExplicit = true
	}
}

// WithConnFactory supplies a custom ReadWriteCloser stream instead of an OS PTY.
func WithConnFactory(fn func() io.ReadWriteCloser) Option {
	return func(c *Config) { c.ConnFactory = fn }
}

// Module implements wb.Module, wb.TerminalSinkCap, and wb.URIOpenerCap.
type Module struct {
	cfg    Config
	kernel *wb.Kernel
}

// New constructs a decoupled GPU Terminal module.
func New(opts ...Option) *Module {
	cfg := Config{
		SmoothCursor: true,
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
	m.kernel = k
	k.EnableFeature(workbench.FeatTerm)

	if m.cfg.smoothExplicit {
		want := m.cfg.SmoothCursor
		k.RegisterPostInit(func(app *workbench.AppState) {
			if app.Settings != nil && app.Settings.CursorSmoothAnim != nil {
				app.Settings.CursorSmoothAnim.Set(want)
			}
		})
	}

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if !m.cfg.AutoOpenOnStart || kern.App == nil {
				return
			}
			m.OpenShellTab(kern)
		},
	})

	wb.Provide[wb.TerminalSinkCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

// OpenShellTab spawns a new production GPU VT terminal tab on Kernel's AppState.
func (m *Module) OpenShellTab(k *wb.Kernel) string {
	if k == nil || k.App == nil {
		return ""
	}
	var tab *workbench.TabSession
	if m.cfg.ConnFactory != nil {
		tab = k.App.OpenCustomStreamShellTab("", "#10b981", m.cfg.ConnFactory())
	} else if dir := strings.TrimSpace(m.cfg.InitialWorkDir); dir != "" {
		tab = k.App.OpenLocalShellTabInDir("", "#10b981", dir)
	} else {
		tab = k.App.OpenLocalShellTab("", "#10b981")
	}
	if tab == nil {
		return ""
	}
	return tab.ID
}

func (m *Module) activeLocalTab() *workbench.TabSession {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	if cur := m.kernel.App.ActiveTab(); cur != nil && cur.IsLocalTerm && cur.Term != nil {
		return cur
	}
	for _, t := range m.kernel.App.Tabs.Peek() {
		if t != nil && t.IsLocalTerm && t.Term != nil {
			return t
		}
	}
	return nil
}

func (m *Module) SinkModuleID() string { return ModuleID }

func (m *Module) OwnsTab(tabID string) bool {
	if m.kernel == nil || m.kernel.App == nil {
		return false
	}
	for _, t := range m.kernel.App.Tabs.Peek() {
		if t != nil && t.ID == tabID && t.IsLocalTerm {
			return true
		}
	}
	return false
}

func (m *Module) HasActiveTerminal() bool {
	return m.activeLocalTab() != nil
}

func (m *Module) ActiveTerminalLabel() string {
	if t := m.activeLocalTab(); t != nil && t.Title != nil {
		return t.Title.Peek()
	}
	return ""
}

func (m *Module) SendTerminalBytes(data []byte) error {
	t := m.activeLocalTab()
	if t == nil || t.Term == nil {
		return errors.New("term: no active local terminal tab")
	}
	t.Term.Send(data)
	return nil
}

func (m *Module) SendTerminalCommand(line string, appendNewline bool) error {
	payload := line
	if appendNewline && !strings.HasSuffix(payload, "\n") && !strings.HasSuffix(payload, "\r") {
		payload += "\r"
	}
	return m.SendTerminalBytes([]byte(payload))
}

func (m *Module) Schemes() []string { return []string{"shell", "local"} }

func (m *Module) OpenURI(k *wb.Kernel, _ string) error {
	m.OpenShellTab(k)
	return nil
}
