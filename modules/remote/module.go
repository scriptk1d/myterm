// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package remote provides a decoupled SSHv2, SFTP, Telnet, Rsync, VNC (RFB 3.8),
// and RDP (MS-RDPBCGR) Remote Connection module for the composable workbench
// kernel. It activates the production pkg/workbench remote connection stack and
// provides wb.TerminalSinkCap, wb.VFSProviderCap, and wb.URIOpenerCap.
package remote

import (
	"errors"
	"strings"

	"myterm/pkg/protocol"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "remote"

// Config configures slot defaults for the Remote Connection module.
type Config struct {
	MountBookmarksSidebar bool
	SidebarDefaultOpen    bool
	sidebarExplicit       bool
}

// Option customizes a Remote Module instance.
type Option func(*Config)

// WithBookmarksSidebar controls whether the Explorer panel mounts in SlotLeft.
func WithBookmarksSidebar(enable, defaultOpen bool) Option {
	return func(c *Config) {
		c.MountBookmarksSidebar = enable
		c.SidebarDefaultOpen = defaultOpen
		c.sidebarExplicit = true
	}
}

// Module implements wb.Module, wb.TerminalSinkCap, wb.VFSProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg    Config
	kernel *wb.Kernel
}

// New constructs a decoupled SSH, SFTP, VNC & RDP Remote Connection module.
func New(opts ...Option) *Module {
	cfg := Config{
		MountBookmarksSidebar: true,
		SidebarDefaultOpen:    true,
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
	k.EnableFeature(workbench.FeatRemote)

	if m.cfg.sidebarExplicit {
		if m.cfg.MountBookmarksSidebar {
			k.SetBuiltinPanelSlot(workbench.PanelExplorer, wb.SlotLeft, m.cfg.SidebarDefaultOpen)
		} else {
			k.RegisterPostInit(func(app *workbench.AppState) {
				app.MovePanelToZone(workbench.PanelExplorer, workbench.ZoneHidden)
				if !app.ZoneHasPanelsPeek(workbench.ZoneLeftTop) && !app.ZoneHasPanelsPeek(workbench.ZoneLeftBottom) {
					app.LeftDockOpen.Set(false)
				}
			})
		}
	}

	wb.Provide[wb.TerminalSinkCap](k, m)
	wb.Provide[wb.VFSProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) activeRemoteTermTab() *workbench.TabSession {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	if cur := m.kernel.App.ActiveTab(); cur != nil && !cur.IsLocalTerm && cur.Term != nil {
		return cur
	}
	for _, t := range m.kernel.App.Tabs.Peek() {
		if t != nil && !t.IsLocalTerm && t.Term != nil {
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
		if t != nil && t.ID == tabID && !t.IsLocalTerm && t.Kind == workbench.TabKindSession {
			return true
		}
	}
	return false
}

func (m *Module) HasActiveTerminal() bool {
	return m.activeRemoteTermTab() != nil
}

func (m *Module) ActiveTerminalLabel() string {
	if t := m.activeRemoteTermTab(); t != nil && t.Title != nil {
		return t.Title.Peek()
	}
	return ""
}

func (m *Module) SendTerminalBytes(data []byte) error {
	t := m.activeRemoteTermTab()
	if t == nil || t.Term == nil {
		return errors.New("remote: no active remote terminal session")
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

func (m *Module) ProviderID() string { return ModuleID }

func (m *Module) ActiveVFSMounts() []wb.VFSMountInfo {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	var out []wb.VFSMountInfo
	for _, t := range m.kernel.App.Tabs.Peek() {
		if t == nil || t.Kind != workbench.TabKindSession {
			continue
		}
		if vfs, ok := t.Session().(protocol.VFSSession); ok && vfs != nil {
			lbl := t.RawURI
			if t.Title != nil && t.Title.Peek() != "" {
				lbl = t.Title.Peek()
			}
			out = append(out, wb.VFSMountInfo{
				ID:       t.ID,
				ModuleID: ModuleID,
				Label:    lbl,
				Scheme:   workbench.ExtractURIScheme(t.RawURI),
				RootPath: "/",
				VFS:      vfs,
			})
		}
	}
	return out
}

func (m *Module) Schemes() []string {
	return []string{"ssh", "sftp", "telnet", "telnets", "vnc", "vncs", "rdp", "rdps", "rsync", "rsync+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("remote: workbench app not initialized")
	}
	k.App.OpenProtocolSessionAsync(
		k.App.DisplayURIPeek(rawURI),
		rawURI,
		workbench.ProtocolAccentHexForURI(rawURI),
		"",
		nil,
		nil,
	)
	return nil
}
