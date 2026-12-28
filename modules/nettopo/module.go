// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package nettopo provides a decoupled Network Topology, GeoIP MMDB region
// badge, and TCP Endpoint Probe Studio module for the composable workbench
// kernel. All visual node dimensions, typography, padding, and GeoIP badges
// scale strictly 1:1 with the canvas zoom percentage so zoomed-out views never
// suffer text bleed or badge overlap.
package nettopo

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/geoip"
	nt "myterm/pkg/nettopo"
	"myterm/pkg/pathdiag"
	"myterm/pkg/wb"
)

const ModuleID = "nettopo"

// Config controls startup behavior for the Network Topology module.
type Config struct {
	AutoOpenTab   bool
	UseSampleInit bool
	GeoIPDBPath   string
}

// Option customizes a Network Topology Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Network Topology tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithSampleSnapshot boots directly with a rich multi-NIC/peer topology snapshot.
func WithSampleSnapshot(sample bool) Option {
	return func(c *Config) { c.UseSampleInit = sample }
}

// WithGeoIPPath overrides the on-disk Country.mmdb file location.
func WithGeoIPPath(dbPath string) Option {
	return func(c *Config) { c.GeoIPDBPath = dbPath }
}

// Module implements wb.Module for visual network topology and GeoIP inspection.
type Module struct {
	cfg      Config
	geoMgr   *geoip.Manager
	snapSig  *ui.Signal[nt.HostTopologySnapshot]
	zoomSig  *ui.Signal[int]
	showGeo  *ui.Signal[bool]
	scopeSig *ui.Signal[string]
	selNode  *ui.Signal[*nt.TreeNode]
	geoRev   *ui.Signal[int]

	probeHostSig  *ui.Signal[string]
	probePortsSig *ui.Signal[string]
	probeOutSig   *ui.Signal[string]
}

// New constructs a decoupled Network Topology & GeoIP module.
func New(opts ...Option) *Module {
	cfg := Config{
		GeoIPDBPath: geoip.DefaultDBPath(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	mgr := geoip.NewManager(cfg.GeoIPDBPath)
	_ = mgr.ReloadFromDisk()

	initSnap := nt.BuildSampleSnapshot()
	if !cfg.UseSampleInit {
		if live, err := nt.CollectLocalHostSnapshot(context.Background(), nil, time.Now()); err == nil && len(live.NICs) > 0 {
			initSnap = live
		}
	}

	return &Module{
		cfg:           cfg,
		geoMgr:        mgr,
		snapSig:       ui.NewSignalFunc(initSnap, nil),
		zoomSig:       ui.NewSignal(100),
		showGeo:       ui.NewSignal(true),
		scopeSig:      ui.NewSignal("all"),
		selNode:       ui.NewSignal[*nt.TreeNode](nil),
		geoRev:        ui.NewSignal(0),
		probeHostSig:  ui.NewSignal("127.0.0.1"),
		probePortsSig: ui.NewSignal("22,80,443"),
		probeOutSig:   ui.NewSignal(""),
	}
}

func (m *Module) ID() string { return ModuleID }

// GeoManager exposes the underlying GeoIP manager for custom MMDB loading.
func (m *Module) GeoManager() *geoip.Manager { return m.geoMgr }

// SetZoomPct adjusts the proportional topology canvas zoom (40%..175%).
func (m *Module) SetZoomPct(pct int) {
	if pct < 40 {
		pct = 40
	}
	if pct > 175 {
		pct = 175
	}
	m.zoomSig.Set(pct)
}

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(nettopoCatalog())

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "nettopo.open",
		ModuleID:      ModuleID,
		TitleKey:      "topo.launcher_title",
		FallbackTitle: "Network Topology",
		DescKey:       "topo.launcher_desc",
		FallbackDesc:  "Proportional-zoom NIC/Gateway/Peer topology graph with GeoIP region badges.",
		Badge:         "TOPO",
		AccentHex:     "#0EA5E9",
		Order:         32,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "nettopo.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "topo.cmd_open",
		FallbackTitle: "Open Network Topology & GeoIP Studio",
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

// OpenStudio focuses or creates the Network Topology workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("nettopo.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "nettopo-main",
		Kind:      "nettopo.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("topo.launcher_title", "Network Topology")),
		Badge:     "TOPO",
		AccentHex: "#0EA5E9",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

func (m *Module) RefreshLocal(k *wb.Kernel) {
	prev := m.snapSig.Peek()
	snap, err := nt.CollectLocalHostSnapshot(context.Background(), &prev, time.Now())
	if err != nil {
		k.SetStatus("[Topology] Local probe error: " + err.Error())
		return
	}
	m.snapSig.Set(snap)
	k.SetStatus(fmt.Sprintf("[Topology] Refreshed %s (%d NICs, %d conns)", snap.Hostname, len(snap.NICs), len(snap.Connections)))
}

func (m *Module) updateGeoIPOnline(k *wb.Kernel) {
	k.SpawnTask(ModuleID, "Updating GeoIP Country.mmdb", func(ctx context.Context, report func(int, string)) error {
		report(15, "Downloading Country.mmdb")
		res, err := m.geoMgr.UpdateOnline(ctx, geoip.UpdateOptions{})
		if err != nil {
			k.SetStatus("[GeoIP] Update failed: " + err.Error())
			return err
		}
		k.PostUI(func() {
			m.geoRev.Set(m.geoRev.Peek() + 1)
			k.SetStatus(fmt.Sprintf("[GeoIP] Updated -> %s (SHA256=%v)", res.DBPath, res.SHA256Verified))
		})
		return nil
	})
}

func (m *Module) resolvePeerBadge(node *nt.TreeNode) string {
	if node == nil || !m.showGeo.Peek() {
		return ""
	}
	// Suppress redundant LAN / LO badges on local Host, NIC, Gateway, or Listener nodes!
	if node.Level < 3 {
		return ""
	}
	ipStr := strings.TrimSpace(node.PeerIP)
	if ipStr == "" {
		ipStr = strings.TrimSpace(node.Title)
	}
	info, ok := m.geoMgr.LookupString(ipStr)
	if !ok || !info.Valid() || info.IsPrivate {
		return ""
	}
	return info.BadgeText()
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Top Topology Control Bar
		wb.SectionHeader(func() string {
			snap := m.snapSig.Get()
			return fmt.Sprintf("%s — %s (%d NICs · %d Conns · %d Listeners)",
				k.T("topo.launcher_title", "Network Topology"),
				snap.Hostname, len(snap.NICs), len(snap.Connections), len(snap.Listeners))
		}, func() {
			wb.CompactButton("Live Host", false, func() { m.RefreshLocal(k) })
			wb.CompactButton("Sample Graph", false, func() {
				m.snapSig.Set(nt.BuildSampleSnapshot())
			})
			ui.Dynamic(func() {
				on := m.showGeo.Get()
				wb.CompactButton("GeoIP Badges", on, func() { m.showGeo.Set(!on) })
			})
			wb.CompactButton("Update GeoIP DB", false, func() { m.updateGeoIPOnline(k) })

			for _, zp := range []int{60, 80, 100, 125} {
				pct := zp
				ui.Dynamic(func() {
					wb.CompactButton(fmt.Sprintf("%d%%", pct), m.zoomSig.Get() == pct, func() {
						m.SetZoomPct(pct)
					})
				})
			}
		})

		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Proportional-Zoom Topology Canvas
			ui.ScrollView().Style(
				s.Width(0),
				s.Grow(1),
				s.Height(s.Fill),
				s.Background(s.Hex("#13161F")),
			).Children(func() {
				ui.Dynamic(func() {
					_ = m.geoRev.Get()
					_ = m.showGeo.Get()
					snap := m.snapSig.Get()
					zoomPct := m.zoomSig.Get()
					scale := float32(zoomPct) / 100.0

					graph := nt.BuildHostTopologyTree(snap, nt.TreeFilterOptions{})
					cw := max(900, (graph.CanvasW+80)*scale)
					ch := max(560, (graph.CanvasH+80)*scale)

					nodeByID := make(map[string]*nt.TreeNode, len(graph.Nodes))
					for _, n := range graph.Nodes {
						nodeByID[n.ID] = n
					}

					ui.Box().Style(
						s.Width(cw),
						s.Height(ch),
					).Draw(func(p *ui.Painter, r ui.Rect) {
						// Paint Bezier/straight edges proportionally scaled by zoom factor
						strokeW := max(1.0, 1.8*scale)
						for _, edge := range graph.Edges {
							src := nodeByID[edge.FromID]
							dst := nodeByID[edge.ToID]
							if src == nil || dst == nil {
								continue
							}
							x1 := r.X + (src.X+src.W)*scale
							y1 := r.Y + (src.Y+src.H*0.5)*scale
							x2 := r.X + dst.X*scale
							y2 := r.Y + (dst.Y+dst.H*0.5)*scale
							midX := (x1 + x2) * 0.5
							col := s.RGBA(56, 189, 248, 0.55)
							if edge.Dashed {
								col = s.RGBA(245, 158, 11, 0.55)
							}
							p.Fill(ui.Rect{X: x1, Y: y1 - strokeW*0.5, W: max(2, midX-x1), H: strokeW}, col, 0)
							minY, maxY := min(y1, y2), max(y1, y2)
							p.Fill(ui.Rect{X: midX - strokeW*0.5, Y: minY, W: strokeW, H: max(strokeW, maxY-minY)}, col, 0)
							p.Fill(ui.Rect{X: midX, Y: y2 - strokeW*0.5, W: max(2, x2-midX), H: strokeW}, col, 0)
						}
					}).Children(func() {
						// Proportionally scaled zero-overlap node cards!
						for _, node := range graph.Nodes {
							nd := node
							nx := nd.X * scale
							ny := nd.Y * scale
							nw := nd.W * scale
							nh := nd.H * scale
							padV := 6.0 * scale
							padH := 9.0 * scale
							rad := 6.0 * scale
							titleFS := 11.5 * scale
							subFS := 9.5 * scale
							badgeFS := 8.5 * scale
							badgeH := 15.0 * scale
							badgePadH := 4.5 * scale
							geoBadge := m.resolvePeerBadge(nd)

							borderCol := s.Hex("#334155")
							switch nd.Level {
							case 0:
								borderCol = s.Hex("#3B82F6")
							case 1:
								borderCol = s.Hex("#06B6D4")
							case 2:
								borderCol = s.Hex("#6366F1")
							}

							ui.Column().Style(
								s.Position(s.Absolute),
								s.Left(nx),
								s.Top(ny),
								s.Width(nw),
								s.Height(nh),
								s.Padding(padV, padH),
								s.Justify(s.Center),
								s.Gap(2*scale),
								s.Radius(rad),
								s.Background(s.Hex("#1E2230")),
								s.BorderWidth(max(1, 1.2*scale)),
								s.BorderColor(borderCol),
								s.Overflow(s.Clip),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								cp := *nd
								m.selNode.Set(&cp)
								if cp.PeerIP != "" {
									m.probeHostSig.Set(cp.PeerIP)
								}
							}).Children(func() {
								ui.Row().Style(
									s.Width(s.Fill),
									s.Align(s.Center),
									s.Justify(s.SpaceBetween),
									s.Gap(4*scale),
								).Children(func() {
									ui.Text(nd.Title).Style(
										s.Font("monospace"),
										s.FontSize(titleFS),
										s.FontWeight(s.Semibold),
										s.TextColor(s.Hex("#F1F5F9")),
										s.SingleLine(true),
									)
									if geoBadge != "" {
										ui.Row().Style(
											s.Height(badgeH),
											s.Padding(0, badgePadH),
											s.Radius(2.5*scale),
											s.Align(s.Center),
											s.Background(s.RGBA(14, 165, 233, 0.20)),
											s.BorderWidth(max(0.8, 1.0*scale)),
											s.BorderColor(s.RGBA(56, 189, 248, 0.55)),
											s.Shrink(0),
										).Children(func() {
											ui.Text(geoBadge).Style(
												s.Font("monospace"),
												s.FontSize(badgeFS),
												s.FontWeight(s.Semibold),
												s.TextColor(s.Hex("#38BDF8")),
												s.SingleLine(true),
											)
										})
									}
								})

								if nd.Subtitle != "" {
									ui.Text(nd.Subtitle).Style(
										s.Font("monospace"),
										s.FontSize(subFS),
										s.TextColor(s.Hex("#94A3B8")),
										s.SingleLine(true),
									)
								}
							})
						}
					})
				})
			})

			// Right Inspector & TCP Endpoint Probe Drawer
			ui.Column().Style(
				s.Width(300),
				s.Height(s.Fill),
				s.Padding(12),
				s.Gap(10),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 0, 1),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Text(func() string { return k.T("topo.inspector", "Node Inspector & TCP Probe") }).Style(
					s.FontSize(12.5),
					s.FontWeight(s.Semibold),
				)

				ui.Dynamic(func() {
					sel := m.selNode.Get()
					if sel == nil {
						ui.Text("Click any Host, NIC, Gateway, or Peer node on the topology canvas to inspect.").Style(
							s.FontSize(11),
							s.TextColor(s.Palette.TextMuted),
						)
						return
					}
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(10),
						s.Gap(4),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Accent),
					).Children(func() {
						ui.Text(sel.Title).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
						if sel.Subtitle != "" {
							ui.Text(sel.Subtitle).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						}
						if sel.PeerIP != "" {
							if info, ok := m.geoMgr.LookupString(sel.PeerIP); ok && info.Valid() {
								ui.Text("GeoIP: " + info.FullLabel(k.Locale.Peek())).Style(
									s.FontSize(11),
									s.TextColor(s.Palette.Accent),
									s.SingleLine(true),
								)
							}
						}
					})
				})

				wb.FullWidthInput(m.probeHostSig, "Target Host / IP")
				wb.FullWidthInput(m.probePortsSig, "TCP Ports CSV (e.g. 22,80,443)")
				wb.PrimaryButton("Run TCP Port Probe", func() {
					m.runTCPProbe(k)
				})

				ui.TextArea(m.probeOutSig).Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.Padding(8),
					s.Radius(4),
					s.Font("monospace"),
					s.FontSize(10.5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.TextColor(s.Palette.Text),
				)
			})
		})
	})
}

func (m *Module) runTCPProbe(k *wb.Kernel) {
	host := strings.TrimSpace(m.probeHostSig.Peek())
	ports, err := pathdiag.ParsePortsCSV(m.probePortsSig.Peek())
	if err != nil || host == "" || len(ports) == 0 {
		m.probeOutSig.Set("Invalid host or port list")
		return
	}
	k.SpawnTask(ModuleID, "TCP Probe "+host, func(_ context.Context, _ func(int, string)) error {
		var lines []string
		for _, port := range ports {
			t0 := time.Now()
			addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
			conn, dErr := net.DialTimeout("tcp", addr, 1200*time.Millisecond)
			rtt := time.Since(t0).Round(100 * time.Microsecond)
			if dErr == nil {
				_ = conn.Close()
				lines = append(lines, fmt.Sprintf("OPEN   :%-5d  (%s)", port, rtt))
			} else {
				lines = append(lines, fmt.Sprintf("CLOSED :%-5d  (%v)", port, dErr))
			}
		}
		k.PostUI(func() {
			m.probeOutSig.Set(strings.Join(lines, "\n"))
		})
		return nil
	})
}

func nettopoCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"topo.launcher_title": "Network Topology",
			"topo.launcher_desc":  "Proportional-zoom NIC/Gateway/Peer topology graph with GeoIP region badges.",
			"topo.cmd_open":       "Open Network Topology & GeoIP Studio",
			"topo.inspector":      "Node Inspector & TCP Probe",
		},
		"zh-CN": {
			"topo.launcher_title": "网络拓扑与 GeoIP",
			"topo.launcher_desc":  "按比例无重叠缩放的网卡/网关/远端连接拓扑图，支持在线更新 GeoIP 地区标识。",
			"topo.cmd_open":       "打开网络拓扑与 GeoIP 分析工坊",
			"topo.inspector":      "节点详情与端口探测",
		},
		"zh-TW": {
			"topo.launcher_title": "網路拓撲與 GeoIP",
			"topo.launcher_desc":  "等比例無重疊縮放之網卡/閘道/連線拓撲圖與 GeoIP 地區標識。",
			"topo.cmd_open":       "開啟網路拓撲工坊",
			"topo.inspector":      "節點詳情與連接埠探測",
		},
		"ja": {
			"topo.launcher_title": "ネットワークトポロジ",
			"topo.launcher_desc":  "比例ズーム対応 NIC/ゲートウェイ/ピア接続図と GeoIP 国別バッジ。",
			"topo.cmd_open":       "ネットワークトポロジを開く",
			"topo.inspector":      "ノード詳細 & TCP プローブ",
		},
	}
}
