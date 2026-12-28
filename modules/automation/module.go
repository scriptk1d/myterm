// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package automation provides a decoupled DevOps Playbooks, Session Inventory
// Migration Importer, and Asciicast (.cast) Transcript Player module for the
// composable workbench kernel, powered by pkg/playbook, pkg/migration, and
// pkg/asciicast.
package automation

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/asciicast"
	"myterm/pkg/migration"
	"myterm/pkg/playbook"
	"myterm/pkg/wb"
)

const ModuleID = "automation"

// Config configures startup options for the Automation Studio module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an Automation Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Automation Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for playbooks, session migration, and .cast playback.
type Module struct {
	cfg          Config
	modeSig      *ui.Signal[string] // "playbooks", "migration", "asciicast"
	playbooksSig *ui.Signal[[]playbook.Spec]

	importTextSig *ui.Signal[string]
	importedSig   *ui.Signal[[]migration.ImportedSession]
	importMsgSig  *ui.Signal[string]

	castRawSig        *ui.Signal[string]
	castTranscriptSig *ui.Signal[string]
}

// New constructs a decoupled Playbooks, Migration & Asciicast module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	sampleSSHConfig := "Host prod-edge\n  HostName 10.20.0.10\n  User ubuntu\n  Port 22\n\nHost db-replica\n  HostName 10.20.0.55\n  User postgres\n  Port 2222\n"
	sampleCast := "{\"version\": 2, \"width\": 80, \"height\": 24}\n[0.1, \"o\", \"$ echo modular-asciicast-ok\\r\\n\"]\n[0.4, \"o\", \"modular-asciicast-ok\\r\\n\"]\n"

	return &Module{
		cfg:               cfg,
		modeSig:           ui.NewSignal("playbooks"),
		playbooksSig:      ui.NewSignalFunc(playbook.BuiltInPlaybooks(), nil),
		importTextSig:     ui.NewSignal(sampleSSHConfig),
		importedSig:       ui.NewSignalFunc([]migration.ImportedSession{}, nil),
		importMsgSig:      ui.NewSignal("Paste ~/.ssh/config, Ansible hosts.ini, or CSV host rows to parse."),
		castRawSig:        ui.NewSignal(sampleCast),
		castTranscriptSig: ui.NewSignal(""),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(autoCatalog())

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "automation.open",
		ModuleID:      ModuleID,
		TitleKey:      "auto.launcher_title",
		FallbackTitle: "Playbooks & Migration",
		DescKey:       "auto.launcher_desc",
		FallbackDesc:  "Run multi-step DevOps playbooks, import SSH configs & play .cast recordings.",
		Badge:         "AUTO",
		AccentHex:     "#6366F1",
		Order:         48,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "automation.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "auto.cmd_open",
		FallbackTitle: "Open Playbooks, SSH Importer & Asciicast Studio",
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

// OpenStudio focuses or creates the Automation & Migration workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("automation.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "automation-main",
		Kind:      "automation.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("auto.launcher_title", "Playbooks & Migration")),
		Badge:     "AUTO",
		AccentHex: "#6366F1",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

func (m *Module) runPlaybookInTerminal(k *wb.Kernel, pb playbook.Spec) {
	sink, ok := wb.ResolveActiveTerminalSink(k)
	if !ok {
		k.SetStatus("[Playbook] Open a Terminal or SSH tab first to stream playbook steps.")
		return
	}
	dispatched := 0
	for _, st := range pb.Steps {
		cmd := strings.TrimSpace(playbook.ExpandVars(st.Command, pb.Vars))
		if cmd == "" {
			continue
		}
		_ = sink.SendTerminalCommand(cmd, true)
		dispatched++
	}
	k.SetStatus(fmt.Sprintf("[Playbook -> %s] Dispatched %d step(s) from %q", sink.ActiveTerminalLabel(), dispatched, pb.Name))
}

func (m *Module) parseInventory(k *wb.Kernel) {
	fmtKind, list, err := migration.DetectAndImport("config", m.importTextSig.Peek(), "")
	if err != nil {
		m.importMsgSig.Set("Import error: " + err.Error())
		return
	}
	m.importedSig.Set(list)
	m.importMsgSig.Set(fmt.Sprintf("Detected format %q -> %d normalized host endpoints", fmtKind, len(list)))
	k.SetStatus(m.importMsgSig.Peek())
}

func (m *Module) decodeCastTranscript(k *wb.Kernel) {
	rec, err := asciicast.Parse(strings.NewReader(m.castRawSig.Peek()))
	if err != nil {
		m.castTranscriptSig.Set("Parse error: " + err.Error())
		return
	}
	m.castTranscriptSig.Set(rec.PlainTextTranscript(rec.Duration + 1.0))
	k.SetStatus(fmt.Sprintf("[Asciicast] Decoded %d events (%.2fs)", len(rec.Events), rec.Duration))
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("auto.launcher_title", "Playbooks & Migration") }, func() {
			ui.Dynamic(func() {
				cur := m.modeSig.Get()
				wb.CompactButton("Playbooks", cur == "playbooks", func() { m.modeSig.Set("playbooks") })
				wb.CompactButton("SSH / Inventory Import", cur == "migration", func() { m.modeSig.Set("migration") })
				wb.CompactButton("Asciicast (.cast)", cur == "asciicast", func() { m.modeSig.Set("asciicast") })
			})
		})

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(12)).Children(func() {
				ui.Dynamic(func() {
					switch m.modeSig.Get() {
					case "migration":
						m.renderMigrationPane(k)
					case "asciicast":
						m.renderAsciicastPane(k)
					default:
						m.renderPlaybooksPane(k)
					}
				})
			})
		})
	})
}

func (m *Module) renderPlaybooksPane(k *wb.Kernel) {
	for _, spec := range m.playbooksSig.Get() {
		pb := spec
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(12, 14),
			s.Gap(6),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Text(pb.Name).Style(s.FontSize(13), s.FontWeight(s.Semibold))
				wb.PrimaryButton("Run in Active Terminal", func() {
					m.runPlaybookInTerminal(k, pb)
				})
			})
			if pb.Description != "" {
				ui.Text(pb.Description).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			}
			for i, st := range pb.Steps {
				if st.Command != "" {
					ui.Text(fmt.Sprintf("  %d. %s", i+1, st.Command)).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
					)
				}
			}
		})
	}
}

func (m *Module) renderMigrationPane(k *wb.Kernel) {
	ui.Text(func() string { return m.importMsgSig.Get() }).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
	ui.TextArea(m.importTextSig).Style(
		s.Width(s.Fill),
		s.Height(160),
		s.Padding(8),
		s.Radius(4),
		s.Font("monospace"),
		s.FontSize(11),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
	)
	ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
		wb.PrimaryButton("Parse & Import Sessions", func() {
			m.parseInventory(k)
		})
	})

	for _, item := range m.importedSig.Get() {
		sess := item
		ui.Row().Style(
			s.Width(s.Fill),
			s.Padding(8, 12),
			s.Radius(4),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(sess.Name + "  ->  " + sess.URI).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
			if wb.HasCapability[wb.URIOpenerCap](k) {
				wb.CompactButton("Open URI", false, func() {
					_ = wb.DispatchURI(k, sess.URI)
				})
			}
		})
	}
}

func (m *Module) renderAsciicastPane(k *wb.Kernel) {
	ui.Text("Asciicast v2 (.cast) Recording Input").Style(s.FontSize(12), s.FontWeight(s.Semibold))
	ui.TextArea(m.castRawSig).Style(
		s.Width(s.Fill),
		s.Height(140),
		s.Padding(8),
		s.Radius(4),
		s.Font("monospace"),
		s.FontSize(11),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
	)
	ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
		wb.PrimaryButton("Decode Transcript", func() {
			m.decodeCastTranscript(k)
		})
	})
	ui.TextArea(m.castTranscriptSig).Style(
		s.Width(s.Fill),
		s.Height(160),
		s.Padding(8),
		s.Radius(4),
		s.Font("monospace"),
		s.FontSize(11),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
	)
}

func autoCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"auto.launcher_title": "Playbooks & Migration",
			"auto.launcher_desc":  "Run multi-step DevOps playbooks, import SSH configs & play .cast recordings.",
			"auto.cmd_open":       "Open Playbooks, SSH Importer & Asciicast Studio",
		},
		"zh-CN": {
			"auto.launcher_title": "自动化剧本与迁移",
			"auto.launcher_desc":  "多步运维剧本执行、OpenSSH/CSV 主机批量导入与 Asciicast 终端回放。",
			"auto.cmd_open":       "打开自动化剧本与会话导入工坊",
		},
		"zh-TW": {
			"auto.launcher_title": "自動化劇本與遷移",
			"auto.launcher_desc":  "執行維運劇本、匯入 SSH 設定與播放 .cast 錄影。",
			"auto.cmd_open":       "開啟自動化劇本與匯入工坊",
		},
		"ja": {
			"auto.launcher_title": "Playbook & 移行",
			"auto.launcher_desc":  "自動化 Playbook 実行、SSH 設定インポート、.cast 再生。",
			"auto.cmd_open":       "Playbook & 移行スタジオを開く",
		},
	}
}
