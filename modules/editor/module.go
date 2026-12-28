// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package editor provides a decoupled Scratchpad Notes, Side-by-Side Myers Text
// Diff, and Structured JSON/Key-Value Inspector module for the composable
// workbench kernel, powered by pkg/textdiff and pkg/kvtree.
package editor

import (
	"fmt"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/kvtree"
	"myterm/pkg/textdiff"
	"myterm/pkg/wb"
)

const ModuleID = "editor"

type savedNotes struct {
	Content string `json:"content"`
}

// Config configures startup options for the Editor & Diff Studio module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an Editor Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Editor & Diff Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for scratchpad notes, Myers diffing, and JSON/KV inspection.
type Module struct {
	cfg          Config
	modeSig      *ui.Signal[string] // "notes", "diff", "json"
	notesSig     *ui.Signal[string]
	diffLeftSig  *ui.Signal[string]
	diffRightSig *ui.Signal[string]
	diffOutSig   *ui.Signal[string]
	diffStatsSig *ui.Signal[string]
	jsonInSig    *ui.Signal[string]
	jsonOutSig   *ui.Signal[string]
}

// New constructs a decoupled Editor, Myers Diff & JSON Inspector module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	m := &Module{
		cfg:          cfg,
		modeSig:      ui.NewSignal("notes"),
		notesSig:     ui.NewSignal("# Workbench Scratchpad\n\nEncrypted per-module notes persisted via pkg/wb ScopedStore.\n"),
		diffLeftSig:  ui.NewSignal("server {\n  listen 80;\n  server_name example.internal;\n}\n"),
		diffRightSig: ui.NewSignal("server {\n  listen 443 ssl;\n  server_name example.internal;\n  http2 on;\n}\n"),
		diffOutSig:   ui.NewSignal(""),
		diffStatsSig: ui.NewSignal(""),
		jsonInSig:    ui.NewSignal(`{"service":"myterm-wb","zero_coupled":true,"modules":16}`),
		jsonOutSig:   ui.NewSignal(""),
	}
	m.recomputeDiff()
	m.recomputeJSON()
	return m
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(editorCatalog())

	var saved savedNotes
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok && saved.Content != "" {
		m.notesSig.Set(saved.Content)
	}

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "editor.open",
		ModuleID:      ModuleID,
		TitleKey:      "ed.launcher_title",
		FallbackTitle: "Notes & Diff",
		DescKey:       "ed.launcher_desc",
		FallbackDesc:  "Encrypted scratchpad notes, Myers text diff viewer, and JSON/KV inspector.",
		Badge:         "DIFF",
		AccentHex:     "#94A3B8",
		Order:         52,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "editor.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "ed.cmd_open",
		FallbackTitle: "Open Scratchpad Notes, Myers Diff & JSON Inspector",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenStudio(kern)
			}
		},
	})
	return nil
}

// OpenStudio focuses or creates the Notes, Diff & JSON Inspector tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("editor.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "editor-main",
		Kind:      "editor.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("ed.launcher_title", "Notes & Diff")),
		Badge:     "DIFF",
		AccentHex: "#94A3B8",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

func (m *Module) recomputeDiff() {
	_, sum := textdiff.SideBySide(m.diffLeftSig.Peek(), m.diffRightSig.Peek())
	uni := textdiff.UnifiedDiff("before.conf", "after.conf", m.diffLeftSig.Peek(), m.diffRightSig.Peek(), 3)
	if sum.Identical {
		m.diffStatsSig.Set("Identical buffers (0 differences)")
		m.diffOutSig.Set("(no differences)")
		return
	}
	m.diffStatsSig.Set(fmt.Sprintf("+%d added · -%d removed · ~%d modified · =%d equal",
		sum.AddedLines, sum.RemovedLines, sum.ModifiedPairs, sum.EqualLines))
	m.diffOutSig.Set(uni)
}

func (m *Module) recomputeJSON() {
	raw := m.jsonInSig.Peek()
	pretty := kvtree.PrettyJSON(raw)
	if doc, ok := kvtree.ParseStructured(raw); ok && doc != nil {
		m.jsonOutSig.Set(fmt.Sprintf("// Format: %s | Nodes: %d\n%s", doc.Format, doc.TotalNodes, pretty))
	} else {
		m.jsonOutSig.Set(pretty)
	}
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("ed.launcher_title", "Notes & Diff") }, func() {
			ui.Dynamic(func() {
				cur := m.modeSig.Get()
				wb.CompactButton("Scratchpad Notes", cur == "notes", func() { m.modeSig.Set("notes") })
				wb.CompactButton("Myers Text Diff", cur == "diff", func() { m.modeSig.Set("diff") })
				wb.CompactButton("JSON / KV Tree", cur == "json", func() { m.modeSig.Set("json") })
			})
		})

		ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Padding(14), s.Gap(10)).Children(func() {
			ui.Dynamic(func() {
				switch m.modeSig.Get() {
				case "diff":
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Text(func() string { return m.diffStatsSig.Get() }).Style(
							s.Font("monospace"),
							s.FontSize(11),
							s.TextColor(s.Palette.Accent),
						)
						wb.PrimaryButton("Compare Buffers", func() { m.recomputeDiff() })
					})
					ui.Row().Style(s.Width(s.Fill), s.Height(180), s.Gap(10)).Children(func() {
						ui.TextArea(m.diffLeftSig).Style(
							s.Width(0), s.Grow(1), s.Height(s.Fill), s.Padding(8), s.Radius(4),
							s.Font("monospace"), s.FontSize(11), s.Background(s.Palette.Surface),
							s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
						)
						ui.TextArea(m.diffRightSig).Style(
							s.Width(0), s.Grow(1), s.Height(s.Fill), s.Padding(8), s.Radius(4),
							s.Font("monospace"), s.FontSize(11), s.Background(s.Palette.Surface),
							s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
						)
					})
					ui.TextArea(m.diffOutSig).Style(
						s.Width(s.Fill), s.Height(0), s.Grow(1), s.Padding(8), s.Radius(4),
						s.Font("monospace"), s.FontSize(11), s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
					)
				case "json":
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
						wb.PrimaryButton("Format & Inspect JSON/KV", func() { m.recomputeJSON() })
					})
					ui.TextArea(m.jsonInSig).Style(
						s.Width(s.Fill), s.Height(140), s.Padding(8), s.Radius(4),
						s.Font("monospace"), s.FontSize(11), s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
					)
					ui.TextArea(m.jsonOutSig).Style(
						s.Width(s.Fill), s.Height(0), s.Grow(1), s.Padding(8), s.Radius(4),
						s.Font("monospace"), s.FontSize(11), s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
					)
				default:
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
						wb.PrimaryButton("Save Encrypted Notes", func() {
							_ = k.Store.SaveJSON(ModuleID, savedNotes{Content: m.notesSig.Peek()})
							k.SetStatus("[Notes] Saved to scoped store")
						})
					})
					ui.TextArea(m.notesSig).Style(
						s.Width(s.Fill), s.Height(0), s.Grow(1), s.Padding(10), s.Radius(4),
						s.Font("monospace"), s.FontSize(12), s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.TextColor(s.Palette.Text),
					)
				}
			})
		})
	})
}

func editorCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"ed.launcher_title": "Notes & Diff",
			"ed.launcher_desc":  "Encrypted scratchpad notes, Myers text diff viewer, and JSON/KV inspector.",
			"ed.cmd_open":       "Open Scratchpad Notes, Myers Diff & JSON Inspector",
		},
		"zh-CN": {
			"ed.launcher_title": "笔记与文本对比",
			"ed.launcher_desc":  "隔离加密随手笔记、Myers 文本差异对比与结构化 JSON/配置树解析。",
			"ed.cmd_open":       "打开随手笔记与文本差异对比工坊",
		},
		"zh-TW": {
			"ed.launcher_title": "筆記與文字比對",
			"ed.launcher_desc":  "加密隨手筆記、Myers 文字差異比對與 JSON 樹解析。",
			"ed.cmd_open":       "開啟隨手筆記與文字比對工坊",
		},
		"ja": {
			"ed.launcher_title": "ノート & Diff",
			"ed.launcher_desc":  "暗号化メモ、Myers テキスト差分比較、JSON/KV インスペクタ。",
			"ed.cmd_open":       "ノート & Diff を開く",
		},
	}
}
