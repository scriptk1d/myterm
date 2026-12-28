// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package tunnels provides a decoupled Port Relay Bridge and Embedded Temporary
// HTTP File Share module for the composable workbench kernel, powered by
// pkg/relay and pkg/httpfileshare.
package tunnels

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/httpfileshare"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/wb"
)

const ModuleID = "tunnels"

// Config controls startup defaults for the Tunnels & File Share module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Tunnels Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Tunnels & HTTP Share Studio automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for port relay bridges and HTTP file sharing.
type Module struct {
	cfg      Config
	relayMgr *relay.Manager
	httpSrv  *httpfileshare.Server

	revSig *ui.Signal[int]

	// HTTP Share signals
	shareDirSig    *ui.Signal[string]
	shareBindSig   *ui.Signal[string]
	sharePINSig    *ui.Signal[string]
	shareUploadSig *ui.Signal[bool]
	shareRunSig    *ui.Signal[bool]
	shareURLSig    *ui.Signal[string]

	// Cross-protocol Relay Bridge signals
	pipeNameSig  *ui.Signal[string]
	leftURISig   *ui.Signal[string]
	rightURISig  *ui.Signal[string]
	relayErrSig  *ui.Signal[string]
}

// New constructs a decoupled Port Relay & HTTP File Share module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wd, _ := os.Getwd()
	m := &Module{
		cfg:            cfg,
		httpSrv:        httpfileshare.NewServer(),
		revSig:         ui.NewSignal(0),
		shareDirSig:    ui.NewSignal(wd),
		shareBindSig:   ui.NewSignal("127.0.0.1:0"),
		sharePINSig:    ui.NewSignal(""),
		shareUploadSig: ui.NewSignal(false),
		shareRunSig:    ui.NewSignal(false),
		shareURLSig:    ui.NewSignal(""),
		pipeNameSig:    ui.NewSignal("Local TCP Relay"),
		leftURISig:     ui.NewSignal("tcp-listen://127.0.0.1:18080"),
		rightURISig:    ui.NewSignal("tcp://127.0.0.1:80"),
		relayErrSig:    ui.NewSignal(""),
	}
	reg := protocol.NewDefaultRegistry()
	m.relayMgr = relay.NewManager(reg, func() {}, nil)
	return m
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(tunnelsCatalog())

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "tunnels.open",
		ModuleID:      ModuleID,
		TitleKey:      "tun.launcher_title",
		FallbackTitle: "Tunnels & HTTP Share",
		DescKey:       "tun.launcher_desc",
		FallbackDesc:  "Cross-protocol TCP/UDP/Serial relay bridges and temporary HTTP file server.",
		Badge:         "RELAY",
		AccentHex:     "#EC4899",
		Order:         44,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "tunnels.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "tun.cmd_open",
		FallbackTitle: "Open Tunnels & HTTP File Share Studio",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "tunnels.status",
		ModuleID:   ModuleID,
		AlignRight: true,
		Order:      32,
		Text: func(_ *wb.Kernel) string {
			if m.shareRunSig.Get() {
				return "HTTP-SHARE:" + m.shareURLSig.Get()
			}
			return ""
		},
		OnClick: func(kern *wb.Kernel) {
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
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			if m.httpSrv.IsRunning() || len(m.relayMgr.Snapshots()) > 0 {
				return false, "Active HTTP File Share or Port Relay Bridge will be stopped."
			}
			return true, ""
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.StopHTTPShare()
			m.relayMgr.StopAll()
		},
	})
	return nil
}

// OpenStudio focuses or creates the Tunnels & HTTP File Share tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("tunnels.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "tunnels-main",
		Kind:      "tunnels.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("tun.launcher_title", "Tunnels & HTTP Share")),
		Badge:     "RELAY",
		AccentHex: "#EC4899",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// StartHTTPShare starts the path-confined HTTP directory server and returns its listen address.
func (m *Module) StartHTTPShare(k *wb.Kernel) (string, error) {
	addr, err := m.httpSrv.Start(httpfileshare.Config{
		BindAddr:          strings.TrimSpace(m.shareBindSig.Peek()),
		AllowPortFallback: true,
		RootDir:           strings.TrimSpace(m.shareDirSig.Peek()),
		AllowUpload:       m.shareUploadSig.Peek(),
		AccessPIN:         strings.TrimSpace(m.sharePINSig.Peek()),
	})
	if err != nil {
		m.relayErrSig.Set(err.Error())
		return "", err
	}
	urlStr := "http://" + addr
	m.shareURLSig.Set(urlStr)
	m.shareRunSig.Set(true)
	m.relayErrSig.Set("")
	if k != nil {
		k.SetStatus("[HTTP Share] Serving directory on " + urlStr)
	}
	return urlStr, nil
}

// StopHTTPShare shuts down the embedded HTTP directory server.
func (m *Module) StopHTTPShare() {
	if m.httpSrv.IsRunning() {
		m.httpSrv.Stop()
	}
	m.shareRunSig.Set(false)
	m.shareURLSig.Set("")
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Padding(20), s.Gap(16)).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Gap(16), s.Wrap(true)).Children(func() {
				// Card 1: Path-Confined Temporary HTTP File Share Server
				ui.Column().Style(
					s.Width(440),
					s.Padding(16, 18),
					s.Gap(10),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Text("Temporary HTTP Directory Share").Style(s.FontSize(14), s.FontWeight(s.Semibold))
						ui.Dynamic(func() {
							if m.shareRunSig.Get() {
								wb.BadgePill("SERVING", "#10B981")
							} else {
								wb.BadgePill("IDLE", "#64748B")
							}
						})
					})

					wb.FullWidthInput(m.shareDirSig, "Local Shared Root Directory")
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.shareBindSig, "Bind Address (e.g. 0.0.0.0:8080)", 0)
						wb.StyledInput(m.sharePINSig, "Optional Access PIN", 150)
					})

					ui.Dynamic(func() {
						if urlStr := m.shareURLSig.Get(); urlStr != "" {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
								ui.Text("Live URL: " + urlStr).Style(
									s.Font("monospace"),
									s.FontSize(11.5),
									s.TextColor(s.Palette.Success),
									s.SingleLine(true),
								)
								wb.CompactButton("Copy URL", false, func() {
									if ctx := ui.Current(); ctx != nil {
										ctx.WriteClipboard(urlStr)
									}
								})
							})
						}
					})

					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Dynamic(func() {
							up := m.shareUploadSig.Get()
							wb.CompactButton("Allow Uploads", up, func() {
								m.shareUploadSig.Set(!up)
								m.httpSrv.SetAllowUpload(!up)
							})
						})
						ui.Dynamic(func() {
							if m.shareRunSig.Get() {
								wb.DangerButton("Stop HTTP Share", func() { m.StopHTTPShare() })
							} else {
								wb.PrimaryButton("Start HTTP Share", func() { _, _ = m.StartHTTPShare(k) })
							}
						})
					})
				})

				// Card 2: Cross-Protocol URI <-> URI Relay Bridge
				ui.Column().Style(
					s.Width(460),
					s.Padding(16, 18),
					s.Gap(10),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
				).Children(func() {
					ui.Text("Cross-Protocol Relay & Port Bridge").Style(s.FontSize(14), s.FontWeight(s.Semibold))
					wb.FullWidthInput(m.pipeNameSig, "Bridge Rule Name")
					wb.FullWidthInput(m.leftURISig, "Ingress URI (e.g. tcp-listen://127.0.0.1:18080)")
					wb.FullWidthInput(m.rightURISig, "Target URI (e.g. tcp://10.0.0.5:80 or serial:///dev/ttyUSB0)")
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
						wb.PrimaryButton("+ Start Relay Pipe", func() {
							id := k.NextID("pipe")
							_, err := m.relayMgr.AddAndStart(context.Background(), relay.PipeConfig{
								ID:          id,
								Name:        m.pipeNameSig.Peek(),
								Left:        relay.EndpointSpec{URI: strings.TrimSpace(m.leftURISig.Peek())},
								Right:       relay.EndpointSpec{URI: strings.TrimSpace(m.rightURISig.Peek())},
								DialTimeout: 5 * time.Second,
							})
							if err != nil {
								m.relayErrSig.Set(err.Error())
							} else {
								m.relayErrSig.Set("")
							}
							m.revSig.Set(m.revSig.Peek() + 1)
						})
					})

					ui.Dynamic(func() {
						_ = m.revSig.Get()
						for _, sp := range m.relayMgr.Snapshots() {
							snap := sp
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(6, 10),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(fmt.Sprintf("%s (%s)", snap.Name, snap.State)).Style(
									s.Font("monospace"),
									s.FontSize(11),
									s.SingleLine(true),
								)
								wb.CompactButton("Stop", false, func() {
									m.relayMgr.Remove(snap.ID)
									m.revSig.Set(m.revSig.Peek() + 1)
								})
							})
						}
					})
				})
			})

			ui.Dynamic(func() {
				if errStr := m.relayErrSig.Get(); errStr != "" {
					ui.Text(errStr).Style(s.FontSize(11), s.TextColor(s.Hex("#EF4444")))
				}
			})
		})
	})
}

func tunnelsCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"tun.launcher_title": "Tunnels & HTTP Share",
			"tun.launcher_desc":  "Cross-protocol TCP/UDP/Serial relay bridges and temporary HTTP file server.",
			"tun.cmd_open":       "Open Tunnels & HTTP File Share Studio",
		},
		"zh-CN": {
			"tun.launcher_title": "端口转发与文件快传",
			"tun.launcher_desc":  "跨协议 TCP/UDP/串口流量桥接转发与带 PIN 码保护的本地 HTTP 临时文件共享。",
			"tun.cmd_open":       "打开端口桥接与 HTTP 文件共享工坊",
		},
		"zh-TW": {
			"tun.launcher_title": "埠轉發與檔案分享",
			"tun.launcher_desc":  "跨協定流量橋接轉發與本機 HTTP 臨時檔案伺服器。",
			"tun.cmd_open":       "開啟埠轉發與檔案分享工坊",
		},
		"ja": {
			"tun.launcher_title": "トンネル & HTTP 共有",
			"tun.launcher_desc":  "プロトコル間リレーブリッジおよび一時 HTTP ファイル共有サーバ。",
			"tun.cmd_open":       "トンネル & HTTP 共有を開く",
		},
	}
}
