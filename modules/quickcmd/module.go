// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package quickcmd provides a decoupled Quick Command & Parameterized Snippet
// module for the composable workbench kernel. It mounts into any dock slot
// (Right or Bottom) and consumes wb.TerminalSinkCap dynamically to inject
// commands into active local or remote SSH terminals, falling back cleanly to
// clipboard copy when assembled without a terminal module.
package quickcmd

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/wb"
)

const ModuleID = "quickcmd"

var placeholderRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)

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
	Slot        wb.SlotKind
	DefaultOpen bool
	Defaults    []Snippet
}

// Option customizes a QuickCmd Module instance.
type Option func(*Config)

// WithSlot mounts the QuickCmd panel into SlotLeft, SlotRight, or SlotBottom.
func WithSlot(slot wb.SlotKind) Option {
	return func(c *Config) { c.Slot = slot }
}

// WithDefaultOpen controls whether the QuickCmd dock opens automatically on boot.
func WithDefaultOpen(open bool) Option {
	return func(c *Config) { c.DefaultOpen = open }
}

// WithSnippets overrides the starter quick command catalog.
func WithSnippets(items []Snippet) Option {
	return func(c *Config) { c.Defaults = append([]Snippet(nil), items...) }
}

// Module implements wb.Module for quick commands.
type Module struct {
	cfg           Config
	items         *ui.Signal[[]Snippet]
	searchQuery   *ui.Signal[string]
	activeGroup   *ui.Signal[string]
	composerOpen  *ui.Signal[bool]
	newTitle      *ui.Signal[string]
	newGroup      *ui.Signal[string]
	newCommand    *ui.Signal[string]
	pendingItem   *ui.Signal[*Snippet]
	paramValueSig *ui.Signal[string]
	paramNameSig  *ui.Signal[string]
}

// New constructs a decoupled Quick Command module.
func New(opts ...Option) *Module {
	cfg := Config{
		Slot:        wb.SlotRight,
		DefaultOpen: true,
		Defaults:    defaultSnippets(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:           cfg,
		items:         ui.NewSignalFunc(cfg.Defaults, nil),
		searchQuery:   ui.NewSignal(""),
		activeGroup:   ui.NewSignal("ALL"),
		composerOpen:  ui.NewSignal(false),
		newTitle:      ui.NewSignal(""),
		newGroup:      ui.NewSignal("Ops"),
		newCommand:    ui.NewSignal(""),
		pendingItem:   ui.NewSignal[*Snippet](nil),
		paramValueSig: ui.NewSignal(""),
		paramNameSig:  ui.NewSignal(""),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(quickcmdCatalog())

	var saved []Snippet
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok && len(saved) > 0 {
		m.items.Set(saved)
	}

	k.RegisterPanel(wb.PanelSpec{
		ID:            "quickcmd.panel",
		ModuleID:      ModuleID,
		TitleKey:      "qcmd.panel_title",
		FallbackTitle: "Quick Commands",
		Slot:          m.cfg.Slot,
		DefaultOpen:   m.cfg.DefaultOpen,
		Order:         20,
		BadgeText: func(_ *wb.Kernel) string {
			return strconv.Itoa(len(m.items.Get()))
		},
		Render: m.renderPanel,
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "quickcmd.toggle",
		ModuleID:      ModuleID,
		TitleKey:      "qcmd.cmd_focus",
		FallbackTitle: "Toggle Quick Commands Panel",
		ShortcutMod:   ui.Cmd,
		ShortcutKey:   ui.KeyJ,
		ShortcutLabel: "Ctrl+J",
		Run: func(kern *wb.Kernel) {
			kern.FocusPanel("quickcmd.panel")
		},
	})

	return nil
}

// AddSnippet appends and persists a new quick command.
func (m *Module) AddSnippet(k *wb.Kernel, item Snippet) {
	if strings.TrimSpace(item.ID) == "" {
		item.ID = k.NextID("snip")
	}
	if strings.TrimSpace(item.Group) == "" {
		item.Group = "General"
	}
	next := append([]Snippet(nil), m.items.Peek()...)
	next = append(next, item)
	m.items.Set(next)
	_ = k.Store.SaveJSON(ModuleID, next)
}

// ExecuteSnippet dispatches item into the active TerminalSinkCap (or copies to
// OS clipboard when no terminal capability is active).
func (m *Module) ExecuteSnippet(k *wb.Kernel, item Snippet, paramOverride map[string]string) {
	cmdText := item.Command
	matches := placeholderRe.FindAllStringSubmatch(cmdText, -1)
	if len(matches) > 0 && len(paramOverride) == 0 {
		cp := item
		m.paramNameSig.Set(matches[0][1])
		m.paramValueSig.Set("")
		m.pendingItem.Set(&cp)
		return
	}
	for key, val := range paramOverride {
		re := regexp.MustCompile(`\{\{\s*` + regexp.QuoteMeta(key) + `\s*\}\}`)
		cmdText = re.ReplaceAllString(cmdText, val)
	}

	if sink, ok := wb.ResolveActiveTerminalSink(k); ok {
		if err := sink.SendTerminalCommand(cmdText, item.AutoNewline); err == nil {
			k.SetStatus(fmt.Sprintf("[QuickCmd -> %s] %s", sink.ActiveTerminalLabel(), item.Title))
			return
		}
	}
	if ctx := ui.Current(); ctx != nil {
		ctx.WriteClipboard(cmdText)
	}
	k.SetStatus(fmt.Sprintf("[QuickCmd Copied] %s", cmdText))
}

func (m *Module) renderPanel(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("qcmd.panel_title", "Quick Commands") }, func() {
			wb.CompactButton("+ New", false, func() {
				m.composerOpen.Update(func(v bool) bool { return !v })
			})
		})

		// Live target sink status bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(26),
			s.Padding(0, 10),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Dynamic(func() {
				_ = k.CapabilityRevision.Get()
				_ = k.ActiveTabID.Get()
				if sink, ok := wb.ResolveActiveTerminalSink(k); ok {
					ui.Text("Target: " + sink.ActiveTerminalLabel()).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.Success),
						s.SingleLine(true),
					)
				} else {
					ui.Text(k.T("qcmd.clipboard_mode", "Mode: Copy to Clipboard")).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
					)
				}
			})
		})

		// Filter & group bar
		ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(6), s.Shrink(0)).Children(func() {
			wb.FullWidthInput(m.searchQuery, k.TP("qcmd.search", "Filter commands..."))

			ui.Dynamic(func() {
				all := m.items.Get()
				groups := []string{"ALL"}
				for _, it := range all {
					if it.Group != "" && !slices.Contains(groups, it.Group) {
						groups = append(groups, it.Group)
					}
				}
				curGrp := m.activeGroup.Get()
				ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Wrap(true)).Children(func() {
					for _, g := range groups {
						grp := g
						wb.CompactButton(grp, curGrp == grp, func() {
							m.activeGroup.Set(grp)
						})
					}
				})
			})
		})

		// Inline parameter prompt when a template command has {{var}}
		ui.Dynamic(func() {
			pending := m.pendingItem.Get()
			if pending == nil {
				return
			}
			pName := m.paramNameSig.Get()
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(6),
				s.Background(s.Palette.Background),
				s.BorderWidth(1, 0, 1, 0),
				s.BorderColor(s.Palette.Accent),
				s.Shrink(0),
			).Children(func() {
				ui.Text(fmt.Sprintf("%s: {{%s}}", pending.Title, pName)).Style(
					s.FontSize(11),
					s.FontWeight(s.Semibold),
					s.SingleLine(true),
				)
				ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
					wb.StyledInput(m.paramValueSig, pName, 0)
					wb.PrimaryButton("Run", func() {
						val := m.paramValueSig.Peek()
						it := *pending
						m.pendingItem.Set(nil)
						m.ExecuteSnippet(k, it, map[string]string{pName: val})
					})
					wb.CompactButton("x", false, func() {
						m.pendingItem.Set(nil)
					})
				})
			})
		})

		// New command composer
		ui.Show(m.composerOpen, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(6),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				wb.FullWidthInput(m.newTitle, "Title (e.g. Check Listening Ports)")
				wb.FullWidthInput(m.newGroup, "Group (e.g. Net / Docker / Git)")
				wb.FullWidthInput(m.newCommand, "Command (supports {{param}})")
				ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(6)).Children(func() {
					wb.CompactButton(k.TP("wb.cancel", "Cancel"), false, func() {
						m.composerOpen.Set(false)
					})
					wb.PrimaryButton("Save", func() {
						title := strings.TrimSpace(m.newTitle.Peek())
						cmd := strings.TrimSpace(m.newCommand.Peek())
						if title == "" || cmd == "" {
							return
						}
						m.AddSnippet(k, Snippet{
							ID:          k.NextID("snip"),
							Title:       title,
							Group:       strings.TrimSpace(m.newGroup.Peek()),
							Command:     cmd,
							AutoNewline: true,
						})
						m.newTitle.Set("")
						m.newCommand.Set("")
						m.composerOpen.Set(false)
					})
				})
			})
		})

		// Command list
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(6)).Children(func() {
				ui.Dynamic(func() {
					q := strings.ToLower(strings.TrimSpace(m.searchQuery.Get()))
					grp := m.activeGroup.Get()
					list := m.items.Get()
					for _, item := range list {
						it := item
						if grp != "ALL" && it.Group != grp {
							continue
						}
						if q != "" && !strings.Contains(strings.ToLower(it.Title), q) && !strings.Contains(strings.ToLower(it.Command), q) {
							continue
						}
						m.renderSnippetCard(k, it)
					}
				})
			})
		})
	})
}

func (m *Module) renderSnippetCard(k *wb.Kernel, it Snippet) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(8, 10),
		s.Gap(4),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Hover(s.BorderColor(s.Palette.Accent), s.Background(s.Palette.SurfaceHover)),
		s.Cursor(s.CursorPointer),
	).OnClick(func() {
		m.ExecuteSnippet(k, it, nil)
	}).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(it.Title).Style(
				s.FontSize(11.5),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Text),
				s.SingleLine(true),
			)
			ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
				ui.Text(it.Group).Style(
					s.Font("monospace"),
					s.FontSize(9.5),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
				)
				ui.Button("x").Style(
					s.Width(18),
					s.Height(18),
					s.Padding(0),
					s.Radius(3),
					s.FontSize(9.5),
					s.Background(s.Palette.Surface),
					s.TextColor(s.Palette.TextMuted),
					s.Hover(s.Background(s.Hex("#DC2626")), s.TextColor(s.Hex("#FFFFFF"))),
				).OnClick(func() {
					m.deleteSnippet(k, it.ID)
				})
			})
		})
		ui.Text(it.Command).Style(
			s.Font("monospace"),
			s.FontSize(10.5),
			s.TextColor(s.Palette.TextMuted),
			s.SingleLine(true),
		)
	})
}

func (m *Module) deleteSnippet(k *wb.Kernel, id string) {
	cur := m.items.Peek()
	next := make([]Snippet, 0, len(cur))
	for _, it := range cur {
		if it.ID != id {
			next = append(next, it)
		}
	}
	m.items.Set(next)
	_ = k.Store.SaveJSON(ModuleID, next)
}

func defaultSnippets() []Snippet {
	return []Snippet{
		{ID: "sys-uname", Title: "System Kernel & Uptime", Group: "Ops", Command: "uname -a && uptime", AutoNewline: true},
		{ID: "net-ports", Title: "Listening TCP/UDP Sockets", Group: "Net", Command: "ss -tulpn || netstat -an", AutoNewline: true},
		{ID: "disk-df", Title: "Disk & Inode Usage", Group: "Ops", Command: "df -hT", AutoNewline: true},
		{ID: "docker-ps", Title: "Running Containers", Group: "Docker", Command: "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'", AutoNewline: true},
		{ID: "docker-logs", Title: "Tail Container Logs", Group: "Docker", Command: "docker logs -f --tail 100 {{container}}", AutoNewline: true},
		{ID: "git-stat", Title: "Git Branch & Short Status", Group: "Git", Command: "git status --short -b", AutoNewline: true},
	}
}

func quickcmdCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"qcmd.panel_title":    "Quick Commands",
			"qcmd.cmd_focus":      "Focus Quick Commands Panel",
			"qcmd.search":         "Filter commands...",
			"qcmd.clipboard_mode": "Mode: Copy to Clipboard",
		},
		"zh-CN": {
			"qcmd.panel_title":    "快捷命令",
			"qcmd.cmd_focus":      "打开快捷命令面板",
			"qcmd.search":         "检索快捷指令...",
			"qcmd.clipboard_mode": "无活跃终端：点击复制指令",
		},
		"zh-TW": {
			"qcmd.panel_title":    "快捷命令",
			"qcmd.cmd_focus":      "開啟快捷命令面板",
			"qcmd.search":         "檢索快捷指令...",
			"qcmd.clipboard_mode": "無活躍終端機：點擊複製指令",
		},
		"ja": {
			"qcmd.panel_title":    "クイックコマンド",
			"qcmd.cmd_focus":      "クイックコマンドを表示",
			"qcmd.search":         "コマンドを絞り込む...",
			"qcmd.clipboard_mode": "モード: クリップボードへコピー",
		},
	}
}
