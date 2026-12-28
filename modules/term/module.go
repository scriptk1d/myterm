// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package term provides the standalone, pluggable GPU Virtual Terminal module
// for the composable workbench kernel. It mounts interactive shell tabs powered
// by pkg/vtterm (including KDE Konsole-style smooth cursor animation) and
// provides wb.TerminalSinkCap so automation modules (such as quickcmd or filer)
// can inject commands without direct package coupling.
package term

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	terminal "myterm/pkg/vtterm"
	"myterm/pkg/wb"
)

const ModuleID = "term"

// Config controls optional startup and rendering defaults for the terminal module.
type Config struct {
	AutoOpenOnStart bool
	InitialWorkDir  string
	SmoothCursor    bool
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

// WithSmoothCursor sets the initial Konsole-style smooth cursor animation state.
func WithSmoothCursor(enabled bool) Option {
	return func(c *Config) { c.SmoothCursor = enabled }
}

// WithConnFactory supplies a custom ReadWriteCloser stream instead of an OS PTY.
func WithConnFactory(fn func() io.ReadWriteCloser) Option {
	return func(c *Config) { c.ConnFactory = fn }
}

type persistedSettings struct {
	SmoothCursor bool    `json:"smooth_cursor"`
	CursorShape  string  `json:"cursor_shape"`
	CursorBlink  bool    `json:"cursor_blink"`
	FontSize     float32 `json:"font_size"`
}

type termSession struct {
	tabID       string
	titleSig    *ui.Signal[string]
	dirSig      *ui.Signal[string]
	findOpenSig *ui.Signal[bool]
	findQuery   *ui.Signal[string]
	findStatus  *ui.Signal[string]
	vt          *terminal.Terminal
}

// Module implements wb.Module and wb.TerminalSinkCap.
type Module struct {
	cfg          Config
	kernel       *wb.Kernel
	smoothCursor *ui.Signal[bool]
	cursorShape  *ui.Signal[string]
	cursorBlink  *ui.Signal[bool]
	fontSize     *ui.Signal[float32]

	mu       sync.RWMutex
	sessions map[string]*termSession
	lastID   string
}

// New constructs a decoupled GPU terminal feature module.
func New(opts ...Option) *Module {
	cfg := Config{
		AutoOpenOnStart: true,
		SmoothCursor:    true,
		FontSize:        13.5,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:          cfg,
		smoothCursor: ui.NewSignal(cfg.SmoothCursor),
		cursorShape:  ui.NewSignal("block"),
		cursorBlink:  ui.NewSignal(true),
		fontSize:     ui.NewSignal(cfg.FontSize),
		sessions:     make(map[string]*termSession),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(termCatalog())

	var saved persistedSettings
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok {
		m.smoothCursor.Set(saved.SmoothCursor)
		if saved.CursorShape != "" {
			m.cursorShape.Set(saved.CursorShape)
		}
		m.cursorBlink.Set(saved.CursorBlink)
		if saved.FontSize >= 9 && saved.FontSize <= 28 {
			m.fontSize.Set(saved.FontSize)
		}
	}

	wb.Provide[wb.TerminalSinkCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "term.open_shell",
		ModuleID:      ModuleID,
		TitleKey:      "term.launcher_title",
		FallbackTitle: "Terminal",
		DescKey:       "term.launcher_desc",
		FallbackDesc:  "Open a GPU-accelerated local VT terminal tab with Konsole smooth cursor.",
		Badge:         "TERM",
		AccentHex:     "#10B981",
		ShortcutLabel: "Ctrl+T",
		Order:         10,
		OnLaunch: func(kern *wb.Kernel) {
			_, _ = m.OpenShellTab(kern, m.cfg.InitialWorkDir)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "term.new_tab",
		ModuleID:      ModuleID,
		TitleKey:      "term.cmd_new",
		FallbackTitle: "New Local Terminal Tab",
		ShortcutMod:   ui.Cmd,
		ShortcutKey:   ui.KeyT,
		ShortcutLabel: "Ctrl+T",
		Run: func(kern *wb.Kernel) {
			_, _ = m.OpenShellTab(kern, m.cfg.InitialWorkDir)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "term.toggle_find",
		ModuleID:      ModuleID,
		TitleKey:      "term.cmd_find",
		FallbackTitle: "Find in Active Terminal",
		ShortcutMod:   ui.Cmd,
		ShortcutKey:   ui.KeyF,
		ShortcutLabel: "Ctrl+F",
		Run: func(kern *wb.Kernel) {
			if sess := m.activeSession(kern); sess != nil {
				sess.findOpenSig.Update(func(v bool) bool { return !v })
			}
		},
	})

	k.RegisterSettingsSection(wb.SettingsSectionSpec{
		ID:            "term.settings",
		ModuleID:      ModuleID,
		TitleKey:      "term.settings_title",
		FallbackTitle: "Terminal",
		Order:         10,
		Render:        m.renderSettings,
	})

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "term.status",
		ModuleID:   ModuleID,
		AlignRight: false,
		Order:      10,
		Text: func(_ *wb.Kernel) string {
			m.mu.RLock()
			cnt := len(m.sessions)
			m.mu.RUnlock()
			if cnt == 0 {
				return ""
			}
			return fmt.Sprintf("TERM:%d", cnt)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenOnStart && len(kern.Tabs.Peek()) == 0 {
				_, _ = m.OpenShellTab(kern, m.cfg.InitialWorkDir)
			}
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {},
	})

	return nil
}

// OpenShellTab spawns a new interactive terminal tab and returns its tab ID.
func (m *Module) OpenShellTab(k *wb.Kernel, workDir string) (string, error) {
	if workDir == "" {
		if cwd, err := os.Getwd(); err == nil {
			workDir = cwd
		}
	}
	tabID := k.NextID("term")
	titleSig := ui.NewSignal(k.TP("term.tab_default", "Local Shell"))
	dirSig := ui.NewSignal(workDir)
	findOpen := ui.NewSignal(false)
	findQuery := ui.NewSignal("")
	findStatus := ui.NewSignal("")

	opts := terminal.Options{
		Dir:              workDir,
		ShellIntegration: true,
		Theme:            k.TerminalTheme(),
		DarkTheme:        k.TerminalTheme(),
		Cursor:           m.resolveCursorStyle(),
		NoBlink:          !m.cursorBlink.Peek(),
		Font:             terminal.Font{Size: m.fontSize.Peek()},
		CursorPainter: wb.NewSmoothCursorPainter(func() bool {
			return m.smoothCursor.Peek()
		}),
		OnTitle: func(title string) {
			if title != "" {
				k.PostUI(func() { titleSig.Set(title) })
			}
		},
		OnDirChange: func(dir string) {
			if dir != "" {
				k.PostUI(func() { dirSig.Set(dir) })
			}
		},
		OnSearch: func(st terminal.SearchStatus) {
			k.PostUI(func() {
				if st.Total == 0 {
					findStatus.Set("0/0")
				} else {
					findStatus.Set(fmt.Sprintf("%d/%d", st.Selected, st.Total))
				}
			})
		},
	}
	if m.cfg.ConnFactory != nil {
		opts.Conn = m.cfg.ConnFactory()
	}

	vt, err := terminal.New(opts)
	if err != nil {
		return "", err
	}

	sess := &termSession{
		tabID:       tabID,
		titleSig:    titleSig,
		dirSig:      dirSig,
		findOpenSig: findOpen,
		findQuery:   findQuery,
		findStatus:  findStatus,
		vt:          vt,
	}

	m.mu.Lock()
	m.sessions[tabID] = sess
	m.lastID = tabID
	m.mu.Unlock()

	k.OpenTab(&wb.TabSpec{
		ID:        tabID,
		Kind:      "term.shell",
		ModuleID:  ModuleID,
		Title:     titleSig,
		Badge:     "TERM",
		AccentHex: "#10B981",
		Closable:  true,
		OnActivate: func() {
			m.mu.Lock()
			m.lastID = tabID
			m.mu.Unlock()
		},
		OnClose: func() bool {
			m.mu.Lock()
			delete(m.sessions, tabID)
			if m.lastID == tabID {
				m.lastID = ""
				for id := range m.sessions {
					m.lastID = id
					break
				}
			}
			m.mu.Unlock()
			_ = vt.Close()
			k.NotifyCapabilitiesChanged()
			return true
		},
		Render: func(kern *wb.Kernel) {
			m.renderTerminalTab(kern, sess)
		},
	})
	k.NotifyCapabilitiesChanged()
	return tabID, nil
}

// FeedActive writes output bytes directly into the active terminal emulator
// screen buffer (useful for diagnostics and deterministic GUI verification).
func (m *Module) FeedActive(data []byte) bool {
	sess := m.activeSession(m.kernel)
	if sess == nil || sess.vt == nil {
		return false
	}
	sess.vt.Feed(data)
	return true
}

// ActiveText snapshots rendered screen lines of the active terminal tab.
func (m *Module) ActiveText() string {
	sess := m.activeSession(m.kernel)
	if sess == nil || sess.vt == nil {
		return ""
	}
	return sess.vt.Text()
}

func (m *Module) renderTerminalTab(k *wb.Kernel, sess *termSession) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(28),
			s.Padding(0, 10),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Text(func() string { return sess.dirSig.Get() }).Style(
				s.Font("monospace"),
				s.FontSize(10.5),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
			)
			ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
				wb.CompactButton(func() string { return k.T("term.find_btn", "Find") }, false, func() {
					sess.findOpenSig.Update(func(v bool) bool { return !v })
				})
				wb.CompactButton(func() string { return k.T("term.clear_btn", "Clear") }, false, func() {
					sess.vt.ClearScreen()
				})
			})
		})

		ui.Show(sess.findOpenSig, func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(32),
				s.Padding(0, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				wb.StyledInput(sess.findQuery, k.TP("term.find_placeholder", "Search scrollback..."), 240)
				wb.CompactButton("Prev", false, func() {
					sess.vt.Search(sess.findQuery.Peek())
					sess.vt.SearchPrevious()
				})
				wb.CompactButton("Next", false, func() {
					sess.vt.Search(sess.findQuery.Peek())
					sess.vt.SearchNext()
				})
				ui.Text(func() string { return sess.findStatus.Get() }).Style(
					s.Font("monospace"),
					s.FontSize(10.5),
					s.TextColor(s.Palette.TextMuted),
				)
				wb.CompactButton("x", false, func() {
					sess.vt.EndSearch()
					sess.findOpenSig.Set(false)
				})
			})
		})

		terminal.View(sess.vt).Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
		)
	})
}

func (m *Module) renderSettings(k *wb.Kernel) {
	saveAndApply := func() {
		style := m.resolveCursorStyle()
		blink := m.cursorBlink.Peek()
		fsize := m.fontSize.Peek()
		m.mu.RLock()
		list := make([]*termSession, 0, len(m.sessions))
		for _, sess := range m.sessions {
			list = append(list, sess)
		}
		m.mu.RUnlock()
		for _, sess := range list {
			sess.vt.SetCursor(style, blink)
			sess.vt.SetFont(terminal.Font{Size: fsize})
		}
		_ = k.Store.SaveJSON(ModuleID, persistedSettings{
			SmoothCursor: m.smoothCursor.Peek(),
			CursorShape:  m.cursorShape.Peek(),
			CursorBlink:  blink,
			FontSize:     fsize,
		})
	}

	ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("term.smooth_cursor", "Konsole Smooth Cursor Glide & Fade") }).Style(s.FontSize(12))
			ui.Dynamic(func() {
				on := m.smoothCursor.Get()
				lbl := "OFF"
				if on {
					lbl = "ON"
				}
				wb.CompactButton(lbl, on, func() {
					m.smoothCursor.Set(!on)
					saveAndApply()
				})
			})
		})

		shapes := []string{"block", "bar", "underline"}
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("term.cursor_shape", "Cursor Shape") }).Style(s.FontSize(12))
			ui.Row().Style(s.Gap(5)).Children(func() {
				cur := m.cursorShape.Get()
				for _, sh := range shapes {
					shape := sh
					wb.CompactButton(shape, cur == shape, func() {
						m.cursorShape.Set(shape)
						saveAndApply()
					})
				}
			})
		})

		sizes := []float32{12, 13.5, 15, 17}
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("term.font_size", "Font Size") }).Style(s.FontSize(12))
			ui.Row().Style(s.Gap(5)).Children(func() {
				cur := m.fontSize.Get()
				for _, sz := range sizes {
					val := sz
					wb.CompactButton(fmt.Sprintf("%.1fpt", val), cur == val, func() {
						m.fontSize.Set(val)
						saveAndApply()
					})
				}
			})
		})
	})
}

func (m *Module) resolveCursorStyle() terminal.CursorStyle {
	switch m.cursorShape.Peek() {
	case "bar":
		return terminal.CursorBar
	case "underline":
		return terminal.CursorUnderline
	default:
		return terminal.CursorBlock
	}
}

func (m *Module) activeSession(k *wb.Kernel) *termSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if k != nil && k.ActiveTabID != nil {
		if act := k.ActiveTabID.Peek(); act != "" {
			if sess, ok := m.sessions[act]; ok {
				return sess
			}
		}
	}
	if m.lastID != "" {
		if sess, ok := m.sessions[m.lastID]; ok {
			return sess
		}
	}
	for _, sess := range m.sessions {
		return sess
	}
	return nil
}

// --- wb.TerminalSinkCap implementation ---

func (m *Module) SinkModuleID() string { return ModuleID }

func (m *Module) OwnsTab(tabID string) bool {
	m.mu.RLock()
	_, ok := m.sessions[tabID]
	m.mu.RUnlock()
	return ok
}

func (m *Module) HasActiveTerminal() bool {
	return m.activeSession(m.kernel) != nil
}

func (m *Module) ActiveTerminalLabel() string {
	sess := m.activeSession(m.kernel)
	if sess == nil {
		return ""
	}
	return sess.titleSig.Peek()
}

func (m *Module) SendTerminalBytes(data []byte) error {
	sess := m.activeSession(m.kernel)
	if sess == nil || sess.vt == nil {
		return errors.New("term: no active terminal tab")
	}
	sess.vt.Send(data)
	return nil
}

func (m *Module) SendTerminalCommand(line string, appendNewline bool) error {
	sess := m.activeSession(m.kernel)
	if sess == nil || sess.vt == nil {
		return errors.New("term: no active terminal tab")
	}
	sess.vt.Send([]byte(line))
	if appendNewline {
		sess.vt.SendEnterKey()
	}
	return nil
}

func termCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"term.launcher_title":   "Terminal",
			"term.launcher_desc":    "Open a GPU-accelerated VT terminal tab with Konsole smooth cursor.",
			"term.tab_default":      "Local Shell",
			"term.cmd_new":          "New Local Terminal Tab",
			"term.cmd_find":         "Find in Active Terminal",
			"term.find_btn":         "Find",
			"term.clear_btn":        "Clear",
			"term.find_placeholder": "Search scrollback...",
			"term.settings_title":   "Terminal",
			"term.smooth_cursor":    "Konsole Smooth Cursor Glide & Fade",
			"term.cursor_shape":     "Cursor Shape",
			"term.font_size":        "Terminal Font Size",
		},
		"zh-CN": {
			"term.launcher_title":   "终端",
			"term.launcher_desc":    "打开原生 GPU 加速终端标签页（内置 Konsole 平滑动画光标）。",
			"term.tab_default":      "本地终端",
			"term.cmd_new":          "新建本地终端标签页",
			"term.cmd_find":         "在当前终端中查找",
			"term.find_btn":         "查找",
			"term.clear_btn":        "清屏",
			"term.find_placeholder": "搜索终端回滚内容...",
			"term.settings_title":   "终端设置",
			"term.smooth_cursor":    "启用 Konsole 风格光标平滑移动与呼吸动画",
			"term.cursor_shape":     "光标形状",
			"term.font_size":        "终端字号",
		},
		"zh-TW": {
			"term.launcher_title":   "終端機",
			"term.launcher_desc":    "開啟原生 GPU 加速終端機分頁（內建 Konsole 平滑游標動畫）。",
			"term.tab_default":      "本機終端機",
			"term.cmd_new":          "新增本機終端機分頁",
			"term.cmd_find":         "在目前終端機搜尋",
			"term.find_btn":         "搜尋",
			"term.clear_btn":        "清除畫面",
			"term.find_placeholder": "搜尋終端機歷史輸出...",
			"term.settings_title":   "終端機設定",
			"term.smooth_cursor":    "啟用 Konsole 風格游標平滑移動與呼吸動畫",
			"term.cursor_shape":     "游標形狀",
			"term.font_size":        "終端機字型大小",
		},
		"ja": {
			"term.launcher_title":   "ターミナル",
			"term.launcher_desc":    "Konsole 風滑らかカーソル付き GPU ターミナルを開きます。",
			"term.tab_default":      "ローカルシェル",
			"term.cmd_new":          "新規ローカルターミナル",
			"term.cmd_find":         "ターミナル内検索",
			"term.find_btn":         "検索",
			"term.clear_btn":        "クリア",
			"term.find_placeholder": "スクロールバックを検索...",
			"term.settings_title":   "ターミナル",
			"term.smooth_cursor":    "Konsole 風滑らかカーソルアニメーション",
			"term.cursor_shape":     "カーソル形状",
			"term.font_size":        "フォントサイズ",
		},
	}
}
