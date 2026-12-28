// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package opsmon provides a decoupled Host Process, Listening Port, Container,
// and Tmux/Systemd Operations Monitor module for the composable workbench
// kernel, powered by pkg/procman, pkg/containerctl, and pkg/opsprobe.
package opsmon

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/containerctl"
	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/wb"
)

const ModuleID = "opsmon"

// Config configures startup options for the Operations Monitor module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes an OpsMonitor Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Ops Monitor Studio automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for system process, port, and container monitoring.
type Module struct {
	cfg           Config
	tabModeSig    *ui.Signal[string] // "procs", "ports", "containers"
	filterSig     *ui.Signal[string]
	snapSig       *ui.Signal[procman.Snapshot]
	containersSig *ui.Signal[[]containerctl.ContainerInfo]
	runtimeLblSig *ui.Signal[string]
}

// New constructs a decoupled Host Process, Port & Container Monitor module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:           cfg,
		tabModeSig:    ui.NewSignal("procs"),
		filterSig:     ui.NewSignal(""),
		snapSig:       ui.NewSignalFunc(procman.Snapshot{}, nil),
		containersSig: ui.NewSignalFunc([]containerctl.ContainerInfo{}, nil),
		runtimeLblSig: ui.NewSignal("Auto-Detect Runtime"),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(opsCatalog())

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "opsmon.open",
		ModuleID:      ModuleID,
		TitleKey:      "ops.launcher_title",
		FallbackTitle: "Ops & Containers",
		DescKey:       "ops.launcher_desc",
		FallbackDesc:  "Inspect live processes, listening sockets, Docker/Podman containers & systemd/tmux.",
		Badge:         "OPS",
		AccentHex:     "#22C55E",
		Order:         46,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "opsmon.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "ops.cmd_open",
		FallbackTitle: "Open Processes, Ports & Containers Monitor",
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

// OpenStudio focuses or creates the Ops & Containers workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	m.RefreshSnapshot(k)
	if existing := k.FindTabByKind("opsmon.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "opsmon-main",
		Kind:      "opsmon.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("ops.launcher_title", "Ops & Containers")),
		Badge:     "OPS",
		AccentHex: "#22C55E",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// RefreshSnapshot collects live local processes, listening ports, and containers.
func (m *Module) RefreshSnapshot(k *wb.Kernel) {
	var snap procman.Snapshot
	var err error
	if runtime.GOOS == "windows" {
		snap, err = procman.CollectLocalWindowsNativeSnapshot()
	} else {
		snap, err = procman.CollectLocalLinuxProcSnapshot()
	}
	if err == nil {
		procman.SortProcesses(snap.Processes, "rss", true)
		procman.SortListeningPorts(snap.Ports)
		m.snapSig.Set(snap)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cli := containerctl.NewClient(containerctl.ClientOptions{})
	if ep, list, cErr := cli.ListContainers(ctx); cErr == nil {
		m.runtimeLblSig.Set(string(ep.Kind) + " (" + ep.SocketPath + ")")
		m.containersSig.Set(list)
	}
	if k != nil {
		k.SetStatus(fmt.Sprintf("[Ops] %d processes, %d listening sockets", len(snap.Processes), len(snap.Ports)))
	}
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string {
			sp := m.snapSig.Get()
			return fmt.Sprintf("%s (%d Procs · %d Ports · %d Containers)",
				k.T("ops.launcher_title", "Ops & Containers"),
				len(sp.Processes), len(sp.Ports), len(m.containersSig.Get()))
		}, func() {
			// Cross-module TerminalSinkCap quick probe actions
			ui.Dynamic(func() {
				_ = k.CapabilityRevision.Get()
				_ = k.ActiveTabID.Get()
				if sink, ok := wb.ResolveActiveTerminalSink(k); ok {
					wb.CompactButton("Probe Tmux", false, func() {
						_ = sink.SendTerminalCommand(opsprobe.BuildTmuxDiscoveryCommand(), true)
					})
					wb.CompactButton("Probe Systemd", false, func() {
						_ = sink.SendTerminalCommand(opsprobe.BuildSystemdDiscoveryCommand(), true)
					})
				}
			})
			wb.CompactButton("Refresh", false, func() {
				m.RefreshSnapshot(k)
			})
		})

		// Mode switcher & search filter
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(36),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Dynamic(func() {
				cur := m.tabModeSig.Get()
				wb.CompactButton("Processes", cur == "procs", func() { m.tabModeSig.Set("procs") })
				wb.CompactButton("Listening Ports", cur == "ports", func() { m.tabModeSig.Set("ports") })
				wb.CompactButton("Containers", cur == "containers", func() { m.tabModeSig.Set("containers") })
			})
			wb.StyledInput(m.filterSig, "Filter by PID, process, port, or container name...", 0)
		})

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(10), s.Gap(4)).Children(func() {
				ui.Dynamic(func() {
					mode := m.tabModeSig.Get()
					q := strings.ToLower(strings.TrimSpace(m.filterSig.Get()))
					snap := m.snapSig.Get()

					switch mode {
					case "ports":
						for _, lp := range snap.Ports {
							summary := lp.BindingSummary()
							if q != "" && !strings.Contains(strings.ToLower(summary), q) && !strings.Contains(strings.ToLower(lp.Process), q) {
								continue
							}
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(6, 10),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									wb.BadgePill(strings.ToUpper(lp.Proto), "#22C55E")
									ui.Text(fmt.Sprintf("%s:%d", lp.BindAddr, lp.Port)).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold))
								})
								ui.Text(fmt.Sprintf("%s (PID %d)", lp.Process, lp.PID)).Style(
									s.Font("monospace"),
									s.FontSize(11),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
								)
							})
						}
					case "containers":
						list := m.containersSig.Get()
						if len(list) == 0 {
							ui.Text("No active local Docker/Podman containers detected (" + m.runtimeLblSig.Get() + ").").Style(
								s.FontSize(11.5),
								s.TextColor(s.Palette.TextMuted),
							)
							return
						}
						for _, ctr := range list {
							if q != "" && !strings.Contains(strings.ToLower(ctr.Name), q) && !strings.Contains(strings.ToLower(ctr.Image), q) {
								continue
							}
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(ctr.Name + "  [" + ctr.Image + "]").Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
								ui.Text(ctr.Status).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							})
						}
					default:
						limit := min(120, len(snap.Processes))
						count := 0
						for _, pr := range snap.Processes {
							if q != "" && !strings.Contains(strings.ToLower(pr.Command), q) && !strings.Contains(fmt.Sprintf("%d", pr.PID), q) {
								continue
							}
							count++
							if count > limit {
								break
							}
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(5, 10),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(fmt.Sprintf("PID %-7d %-12s %s", pr.PID, pr.User, pr.Command)).Style(
									s.Font("monospace"),
									s.FontSize(11),
									s.SingleLine(true),
								)
								ui.Text(fmt.Sprintf("%.1f MB", float64(pr.RSSKB)/1024.0)).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(s.Palette.TextMuted),
									s.Shrink(0),
								)
							})
						}
					}
				})
			})
		})
	})
}

func opsCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"ops.launcher_title": "Ops & Containers",
			"ops.launcher_desc":  "Inspect live processes, listening sockets, Docker/Podman containers & systemd/tmux.",
			"ops.cmd_open":       "Open Processes, Ports & Containers Monitor",
		},
		"zh-CN": {
			"ops.launcher_title": "运维进程与容器",
			"ops.launcher_desc":  "实时查看进程列表、监听端口、Docker/Podman 容器与 Systemd/Tmux 状态。",
			"ops.cmd_open":       "打开进程、监听端口与容器管理面板",
		},
		"zh-TW": {
			"ops.launcher_title": "維運程序與容器",
			"ops.launcher_desc":  "即時檢視系統程序、監聽埠與 Docker/Podman 容器。",
			"ops.cmd_open":       "開啟程序與容器管理面板",
		},
		"ja": {
			"ops.launcher_title": "プロセス & コンテナ",
			"ops.launcher_desc":  "プロセス、待受ポート、Docker/Podman コンテナを監視します。",
			"ops.cmd_open":       "プロセス & コンテナ監視を開く",
		},
	}
}
