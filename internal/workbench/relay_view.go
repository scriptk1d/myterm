/**
 * @file relay_view.go
 * @brief Modular Multi-Protocol Tunnel, Proxy & Forwarding Chain Studio (Service + Listener + Handler + Multi-Node Forwarder
 *        + Multi-Hop Chain + Cross-Protocol Stream Bridge + Live Tab Bridge).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/vault"
)

// TabBridge patches two currently open workbench session tabs together in real time.
type TabBridge struct {
	ID         string
	LeftTabID  string
	RightTabID string
	LeftTitle  string
	RightTitle string
	Direction  relay.DirectionMode

	paused     atomic.Bool
	aToBBytes  atomic.Uint64
	bToABytes  atomic.Uint64
	aToBFrames atomic.Uint64
	bToAFrames atomic.Uint64

	unsubLeft  func()
	unsubRight func()
}

// TabBridgeSnapshot is an immutable UI view of an active live Tab <-> Tab bridge.
type TabBridgeSnapshot struct {
	ID         string
	LeftTabID  string
	RightTabID string
	LeftTitle  string
	RightTitle string
	Direction  relay.DirectionMode
	Paused     bool
	AToBBytes  uint64
	BToABytes  uint64
	AToBFrames uint64
	BToAFrames uint64
}

// ChainHopDraft holds reactive UI fields for one upstream Hop level inside the Multi-Hop Forwarding Chain editor.
type ChainHopDraft struct {
	Nodes    *ui.Signal[string]
	Strategy *ui.Signal[string] // "round", "fifo", "rand"
}

// RelayDraftState holds reactive form inputs for the 3-mode Multi-Protocol Tunnel & Chain Studio modal dialog.
type RelayDraftState struct {
	StudioTab *ui.Signal[string] // "chain" (Service + Forwarder + Multi-Hop Chain), "uri" (Cross-Protocol Stream Bridge), "tabs" (Live Tab Bridge)

	// Tab 1: Modular Service + Multi-Node Forwarder + Multi-Hop Forwarding Chain
	ChainName       *ui.Signal[string]
	ListenerType    *ui.Signal[string] // "tcp", "tls", "ws", "udp", "unix"
	ListenAddr      *ui.Signal[string]
	WSPath          *ui.Signal[string]
	HandlerType     *ui.Signal[string] // "auto", "socks5", "http", "tcp", "udp"
	ServiceAuthUser *ui.Signal[string]
	ServiceAuthPass *ui.Signal[string]
	ForwardTargets  *ui.Signal[string] // Comma-separated host:port node group
	ForwardStrategy *ui.Signal[string] // "round", "fifo", "rand"
	ChainHops       *ui.Signal[[]*ChainHopDraft]

	// Tab 2: Cross-Protocol Stream / Serial Bridge
	RuleName       *ui.Signal[string]
	LeftURI        *ui.Signal[string]
	RightURI       *ui.Signal[string]
	Direction      *ui.Signal[string] // "bi", "a_to_b", "b_to_a"
	LeftFramer     *ui.Signal[string] // "none", "crlf", "idle_15ms", "modbus_crc16", "len_2be"
	RightFramer    *ui.Signal[string]
	LeftJump       *ui.Signal[string] // "direct" or "ssh-tab:<id>"
	RightJump      *ui.Signal[string]
	BroadcastPeers *ui.Signal[bool]
	AutoReconnect  *ui.Signal[bool]
	SaveToVault    *ui.Signal[bool]

	// Tab 3: Live Open Tab <-> Open Tab Bridge
	LeftTabID  *ui.Signal[string]
	RightTabID *ui.Signal[string]

	ErrorText *ui.Signal[string]
}

// NewRelayDraftState creates clean reactive state for the Tunnel & Chain Studio dialog.
func NewRelayDraftState() *RelayDraftState {
	return &RelayDraftState{
		StudioTab:       ui.NewSignal("chain"),
		ChainName:       ui.NewSignal(""),
		ListenerType:    ui.NewSignal("tcp"),
		ListenAddr:      ui.NewSignal("127.0.0.1:1080"),
		WSPath:          ui.NewSignal("/ws"),
		HandlerType:     ui.NewSignal("auto"),
		ServiceAuthUser: ui.NewSignal(""),
		ServiceAuthPass: ui.NewSignal(""),
		ForwardTargets:  ui.NewSignal("127.0.0.1:8080"),
		ForwardStrategy: ui.NewSignal("round"),
		ChainHops:       ui.NewSignalFunc([]*ChainHopDraft{}, nil),

		RuleName:       ui.NewSignal(""),
		LeftURI:        ui.NewSignal("tcp-listen://127.0.0.1:9100"),
		RightURI:       ui.NewSignal("udp://127.0.0.1:9001"),
		Direction:      ui.NewSignal(string(relay.DirBidirectional)),
		LeftFramer:     ui.NewSignal("none"),
		RightFramer:    ui.NewSignal("none"),
		LeftJump:       ui.NewSignal("direct"),
		RightJump:      ui.NewSignal("direct"),
		BroadcastPeers: ui.NewSignal(true),
		AutoReconnect:  ui.NewSignal(true),
		SaveToVault:    ui.NewSignal(true),
		LeftTabID:      ui.NewSignal(""),
		RightTabID:     ui.NewSignal(""),
		ErrorText:      ui.NewSignal(""),
	}
}

// AddHop appends a new Hop level to the Multi-Hop Forwarding Chain draft.
func (rd *RelayDraftState) AddHop(defaultNode, strategy string) {
	if strings.TrimSpace(defaultNode) == "" {
		defaultNode = "socks5://127.0.0.1:1081"
	}
	if strings.TrimSpace(strategy) == "" {
		strategy = "fifo"
	}
	cur := rd.ChainHops.Peek()
	next := append(append([]*ChainHopDraft{}, cur...), &ChainHopDraft{
		Nodes:    ui.NewSignal(defaultNode),
		Strategy: ui.NewSignal(strategy),
	})
	rd.ChainHops.Set(next)
}

// RemoveHopAt removes hop index idx from the Forwarding Chain draft.
func (rd *RelayDraftState) RemoveHopAt(idx int) {
	cur := rd.ChainHops.Peek()
	if idx < 0 || idx >= len(cur) {
		return
	}
	next := make([]*ChainHopDraft, 0, len(cur)-1)
	for i, h := range cur {
		if i != idx {
			next = append(next, h)
		}
	}
	rd.ChainHops.Set(next)
}

func framerPresetConfig(preset string) protocol.ConfigMap {
	switch preset {
	case "crlf":
		return protocol.ConfigMap{
			"framer_mode":     "delimiter",
			"delimiter":       `\r\n`,
			"strip_delimiter": false,
		}
	case "idle_15ms":
		return protocol.ConfigMap{
			"framer_mode":  "idle_timeout",
			"idle_timeout": "15ms",
		}
	case "modbus_crc16":
		return protocol.ConfigMap{
			"framer_mode":    "idle_timeout",
			"idle_timeout":   "15ms",
			"crc_algo":       "crc16-modbus",
			"auto_append_tx": true,
			"verify_rx":      true,
		}
	case "len_2be":
		return protocol.ConfigMap{
			"framer_mode":        "length_field",
			"length_field_bytes": "2",
			"length_endian":      "big",
		}
	default:
		return nil
	}
}

// StartTabBridge patches two open stream/packet protocol session tabs together live using Session.Tap without interrupting their VT/Hex views.
func (a *AppState) StartTabBridge(leftTabID, rightTabID string, dir relay.DirectionMode) error {
	if leftTabID == "" || rightTabID == "" || leftTabID == rightTabID {
		return fmt.Errorf("select two distinct open session tabs to bridge")
	}
	var leftTab, rightTab *TabSession
	for _, t := range a.Tabs.Peek() {
		if t.ID == leftTabID {
			leftTab = t
		}
		if t.ID == rightTabID {
			rightTab = t
		}
	}
	if leftTab == nil || rightTab == nil {
		return fmt.Errorf("selected session tab is no longer open")
	}
	if leftTab.ProtoSess == nil || rightTab.ProtoSess == nil {
		return fmt.Errorf("both bridged tabs must be active protocol sessions")
	}
	if !leftTab.CapabilitiesPeek().AllowBridge || !rightTab.CapabilitiesPeek().AllowBridge {
		return fmt.Errorf("live tab bridge requires stream/packet sessions (TCP/UDP/Serial/Telnet/WS/Unix); SSH PTY and VFS tabs cannot be bridged")
	}

	if dir == "" {
		dir = relay.DirBidirectional
	}
	id := fmt.Sprintf("tbridge-%d", a.bridgeSeq.Add(1))
	br := &TabBridge{
		ID:         id,
		LeftTabID:  leftTab.ID,
		RightTabID: rightTab.ID,
		LeftTitle:  leftTab.Title.Peek(),
		RightTitle: rightTab.Title.Peek(),
		Direction:  dir,
	}

	forwardFrame := func(dst *TabSession, f protocol.Frame, byteCnt, frameCnt *atomic.Uint64) {
		if br.paused.Load() {
			return
		}
		if f.Direction != protocol.DirRX || len(f.Payload) == 0 {
			return
		}
		if len(f.Meta) > 0 && f.Meta["tab_bridge"] == "1" {
			return
		}
		cp := make([]byte, len(f.Payload))
		copy(cp, f.Payload)
		byteCnt.Add(uint64(len(cp)))
		frameCnt.Add(1)

		go func() {
			a.sendPayloadToTab(dst, cp, protocol.SendOptions{
				Broadcast: true,
				Meta:      map[string]string{"tab_bridge": "1"},
			})
			a.refreshTabBridgesSignal()
		}()
	}

	if dir == relay.DirBidirectional || dir == relay.DirAToB {
		br.unsubLeft = leftTab.ProtoSess.Tap(func(f protocol.Frame) {
			forwardFrame(rightTab, f, &br.aToBBytes, &br.aToBFrames)
		})
	}
	if dir == relay.DirBidirectional || dir == relay.DirBToA {
		br.unsubRight = rightTab.ProtoSess.Tap(func(f protocol.Frame) {
			forwardFrame(leftTab, f, &br.bToABytes, &br.bToAFrames)
		})
	}

	a.bridgeMu.Lock()
	a.tabBridges = append(a.tabBridges, br)
	a.bridgeMu.Unlock()
	a.refreshTabBridgesSignal()
	a.StatusBanner.Set(fmt.Sprintf("Tab Bridge active: %s %s %s", br.LeftTitle, directionArrow(dir), br.RightTitle))
	return nil
}

func (a *AppState) ToggleTabBridgePause(id string) {
	a.bridgeMu.Lock()
	for _, br := range a.tabBridges {
		if br.ID == id {
			br.paused.Store(!br.paused.Load())
			break
		}
	}
	a.bridgeMu.Unlock()
	a.refreshTabBridgesSignal()
}

func (a *AppState) StopTabBridge(id string) {
	a.bridgeMu.Lock()
	next := make([]*TabBridge, 0, len(a.tabBridges))
	var stopped *TabBridge
	for _, br := range a.tabBridges {
		if br.ID == id {
			stopped = br
		} else {
			next = append(next, br)
		}
	}
	a.tabBridges = next
	a.bridgeMu.Unlock()

	if stopped != nil {
		if stopped.unsubLeft != nil {
			stopped.unsubLeft()
		}
		if stopped.unsubRight != nil {
			stopped.unsubRight()
		}
	}
	a.refreshTabBridgesSignal()
}

func (a *AppState) StopBridgesForTab(tabID string) {
	a.bridgeMu.Lock()
	var ids []string
	for _, br := range a.tabBridges {
		if br.LeftTabID == tabID || br.RightTabID == tabID {
			ids = append(ids, br.ID)
		}
	}
	a.bridgeMu.Unlock()
	for _, id := range ids {
		a.StopTabBridge(id)
	}
}

func (a *AppState) StopAllTabBridges() {
	a.bridgeMu.Lock()
	var ids []string
	for _, br := range a.tabBridges {
		ids = append(ids, br.ID)
	}
	a.bridgeMu.Unlock()
	for _, id := range ids {
		a.StopTabBridge(id)
	}
}

func (a *AppState) refreshTabBridgesSignal() {
	a.bridgeMu.Lock()
	snaps := make([]TabBridgeSnapshot, 0, len(a.tabBridges))
	for _, br := range a.tabBridges {
		snaps = append(snaps, TabBridgeSnapshot{
			ID:         br.ID,
			LeftTabID:  br.LeftTabID,
			RightTabID: br.RightTabID,
			LeftTitle:  br.LeftTitle,
			RightTitle: br.RightTitle,
			Direction:  br.Direction,
			Paused:     br.paused.Load(),
			AToBBytes:  br.aToBBytes.Load(),
			BToABytes:  br.bToABytes.Load(),
			AToBFrames: br.aToBFrames.Load(),
			BToAFrames: br.bToAFrames.Load(),
		})
	}
	a.bridgeMu.Unlock()
	a.PostUI(func() {
		a.TabBridgeSnaps.Set(snaps)
	})
}

func resolveJumpMiddlewares(app *AppState, jumpSpec string) []protocol.TransportMiddleware {
	if !strings.HasPrefix(jumpSpec, "ssh-tab:") {
		return nil
	}
	tabID := strings.TrimPrefix(jumpSpec, "ssh-tab:")
	for _, tab := range app.Tabs.Peek() {
		if tab.ID == tabID && tab.ProtoSess != nil {
			if tun, ok := tab.ProtoSess.(protocol.TunnelSession); ok {
				return []protocol.TransportMiddleware{
					func(_ protocol.TransportDialer) protocol.TransportDialer {
						return tun.Dialer()
					},
				}
			}
		}
	}
	return nil
}

// buildCustomSSHTabDialers binds `ssh-tab:<id>` virtual hop nodes dynamically to live open SSH sessions.
func (a *AppState) buildCustomSSHTabDialers() map[string]relay.CustomDialFunc {
	out := make(map[string]relay.CustomDialFunc)
	if a == nil || a.Tabs == nil {
		return out
	}
	for _, tab := range a.Tabs.Peek() {
		t := tab
		if t.ProtoSess != nil && t.CapabilitiesPeek().AllowSSHTunnel {
			if tun, ok := t.ProtoSess.(protocol.TunnelSession); ok {
				key := "ssh-tab:" + t.ID
				out[key] = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return tun.Dialer().DialContext(ctx, network, addr)
				}
			}
		}
	}
	return out
}

func directionArrow(dir relay.DirectionMode) string {
	switch dir {
	case relay.DirAToB:
		return "──▶"
	case relay.DirBToA:
		return "◀──"
	default:
		return "◀──▶"
	}
}

type chainTopologyPreset struct {
	LabelKey string
	Listener string
	Addr     string
	Handler  string
	Targets  string
	Strategy string
	Hops     []string
}

var builtinChainPresets = []chainTopologyPreset{
	{
		LabelKey: "chain.preset_auto_proxy",
		Listener: "tcp",
		Addr:     "127.0.0.1:1080",
		Handler:  "auto",
	},
	{
		LabelKey: "chain.preset_rr_forward",
		Listener: "tcp",
		Addr:     "0.0.0.0:8080",
		Handler:  "tcp",
		Targets:  "127.0.0.1:8081, 127.0.0.1:8082",
		Strategy: "round",
	},
	{
		LabelKey: "chain.preset_fifo_failover",
		Listener: "tcp",
		Addr:     "127.0.0.1:15432",
		Handler:  "tcp",
		Targets:  "10.0.0.10:5432, 10.0.0.11:5432",
		Strategy: "fifo",
	},
	{
		LabelKey: "chain.preset_multihop",
		Listener: "tcp",
		Addr:     "127.0.0.1:1080",
		Handler:  "auto",
		Hops:     []string{"http://127.0.0.1:8000", "socks5://127.0.0.1:1081"},
	},
	{
		LabelKey: "chain.preset_ws_tunnel",
		Listener: "ws",
		Addr:     "0.0.0.0:18080",
		Handler:  "socks5",
	},
}

type streamBridgePreset struct {
	Label    string
	LeftURI  string
	RightURI string
	LeftFrm  string
	RightFrm string
	Dir      string
}

var builtinBridgePresets = []streamBridgePreset{
	{
		Label:    "TCP Listen <-> Remote TCP",
		LeftURI:  "tcp-listen://127.0.0.1:9100",
		RightURI: "tcp://127.0.0.1:9001",
		LeftFrm:  "none",
		RightFrm: "none",
		Dir:      "bi",
	},
	{
		Label:    "TCP Listen <-> UDP Bridge",
		LeftURI:  "tcp-listen://127.0.0.1:9101",
		RightURI: "udp://127.0.0.1:9002",
		LeftFrm:  "none",
		RightFrm: "none",
		Dir:      "bi",
	},
	{
		Label:    "Serial UART <-> TCP Bridge",
		LeftURI:  "tcp-listen://0.0.0.0:9200",
		RightURI: "serial:///dev/ttyUSB0?baud=115200&data_bits=8&parity=N&stop_bits=1",
		LeftFrm:  "idle_15ms",
		RightFrm: "idle_15ms",
		Dir:      "bi",
	},
	{
		Label:    "UDP Multicast <-> WebSocket",
		LeftURI:  "udp-mcast://239.255.0.1:5000",
		RightURI: "ws://127.0.0.1:8080/ws",
		LeftFrm:  "none",
		RightFrm: "none",
		Dir:      "bi",
	},
}

// RenderTunnelChainDialog mounts the unclamped 740px Multi-Protocol Tunnel & Forwarding Chain Studio dialog.
func RenderTunnelChainDialog(app *AppState) {
	rd := app.RelayDraft

	ui.DialogBase(app.RelayDialogOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(s.RGBA(0, 0, 0, 0.62)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "relay.dialog_title", 980, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconRelay, "relay.dialog_title", "relay.dialog_sub", func() {
				GhostPillButton(app.T("topo.entry_btn"), app.TP("topo.scope_bastion"), false, func() {
					app.RelayDialogOpen.Set(false)
					app.OpenNetworkTopology("bastion")
				})
			}, func() {
				rd.ErrorText.Set("")
				app.RelayDialogOpen.Set(false)
			})

			ui.Show(func() bool { return app.ExperimentalEnabled() }, func() {
				RenderSignalSegmentedTabBar(app, rd.StudioTab, []UnifiedStudioTabItem{
					{ID: "chain", Key: "chain.mode_service"},
					{ID: "uri", Key: "relay.mode_uri"},
					{ID: "tabs", Key: "relay.mode_tabs"},
				})
			})

			ui.ScrollView().Style(s.Height(430), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					mode := rd.StudioTab.Get()
					if !app.ExperimentalEnabled() {
						mode = "chain"
					}
					switch mode {
					case "tabs":
						renderLiveTabBridgeStudioTab(app, rd)
					case "uri":
						renderCrossProtocolBridgeStudioTab(app, rd)
					default:
						renderChainServiceStudioTab(app, rd)
					}
				})
			})

			ui.Show(func() bool { return rd.ErrorText.Get() != "" }, func() {
				ui.Text(rd.ErrorText).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
			})

			ui.Divider()

			// Footer
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(16), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					mode := rd.StudioTab.Get()
					if !app.ExperimentalEnabled() {
						mode = "chain"
					}
					if mode == "chain" || mode == "uri" {
						ui.Checkbox(rd.SaveToVault, app.T("relay.save_rule"))
					} else {
						ui.Box()
					}
				})

				ui.Row().Style(s.Gap(8), s.Shrink(0)).Children(func() {
					ui.Button(app.T("conn.cancel")).OnClick(func() {
						rd.ErrorText.Set("")
						app.RelayDialogOpen.Set(false)
					})
					ui.Dynamic(func() {
						mode := rd.StudioTab.Get()
						if !app.ExperimentalEnabled() {
							mode = "chain"
						}
						switch mode {
						case "tabs":
							ui.PrimaryButton(app.T("relay.start_tab_bridge")).OnClick(func() {
								if err := app.StartTabBridge(
									rd.LeftTabID.Peek(),
									rd.RightTabID.Peek(),
									relay.DirectionMode(rd.Direction.Peek()),
								); err != nil {
									rd.ErrorText.Set(err.Error())
									return
								}
								rd.ErrorText.Set("")
								app.RelayDialogOpen.Set(false)
								app.RevealPanel(PanelTunnels)
							})
						case "uri":
							ui.PrimaryButton(app.T("relay.start_btn")).OnClick(func() {
								submitNewCrossProtocolBridge(app, rd)
							})
						default:
							ui.PrimaryButton(app.T("chain.start_btn")).OnClick(func() {
								submitNewChainService(app, rd)
							})
						}
					})
				})
			})
		})
	})
}

func renderChainServiceStudioTab(app *AppState, rd *RelayDraftState) {
	ui.Column().Style(s.Gap(11), s.Padding(2, 6, 6, 2), s.Width(s.Fill)).Children(func() {
		// 1-Click Service & Chain Templates
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(func() string { return app.T("relay.presets") }).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				for _, item := range builtinChainPresets {
					pr := item
					GhostPillButton(app.T(pr.LabelKey), app.TP(pr.LabelKey), false, func() {
						rd.ListenerType.Set(pr.Listener)
						rd.ListenAddr.Set(pr.Addr)
						rd.HandlerType.Set(pr.Handler)
						if pr.Targets != "" {
							rd.ForwardTargets.Set(pr.Targets)
						}
						if pr.Strategy != "" {
							rd.ForwardStrategy.Set(pr.Strategy)
						}
						var nextHops []*ChainHopDraft
						for _, hURI := range pr.Hops {
							nextHops = append(nextHops, &ChainHopDraft{
								Nodes:    ui.NewSignal(hURI),
								Strategy: ui.NewSignal("fifo"),
							})
						}
						rd.ChainHops.Set(nextHops)
					})
				}
			})
		})

		// Section A: Service Entrance (Listener + Handler + Bind Addr)
		ui.Column().Style(
			s.Padding(10, 12),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(8),
			s.Width(s.Fill),
		).Children(func() {
			ui.Text(app.T("chain.sec_service")).
				Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))

			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				flexField(app.T("relay.rule_name"), func() {
					ui.TextInput(rd.ChainName).Placeholder(app.TP("chain.name_ph")).Style(s.Width(s.Fill))
				})
				flexField(app.T("chain.listener"), func() {
					ui.Select(rd.ListenerType, []string{"tcp", "tls", "ws", "udp", "unix"}).
						OnChange(func() {
							if rd.ListenerType.Peek() == "udp" {
								rd.HandlerType.Set("udp")
							} else if rd.HandlerType.Peek() == "udp" {
								rd.HandlerType.Set("auto")
							}
						}).
						Style(s.Width(s.Fill))
				})
				flexField(app.T("chain.handler"), func() {
					ui.Select(rd.HandlerType, []string{"auto", "socks5", "http", "tcp", "udp"}).Style(s.Width(s.Fill))
				})
			})

			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				flexField(app.T("chain.listen_addr"), func() {
					ui.TextInput(rd.ListenAddr).Placeholder("127.0.0.1:1080").Style(s.Font("monospace"), s.Width(s.Fill))
				})
				ui.Show(func() bool { return rd.ListenerType.Get() == "ws" }, func() {
					flexField(app.T("chain.ws_path"), func() {
						ui.TextInput(rd.WSPath).Placeholder("/ws").Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})
				ui.Show(func() bool {
					h := rd.HandlerType.Get()
					return h == "auto" || h == "socks5" || h == "http"
				}, func() {
					flexField(app.T("chain.auth_user"), func() {
						ui.TextInput(rd.ServiceAuthUser).Placeholder(app.TP("chain.optional")).Style(s.Font("monospace"), s.Width(s.Fill))
					})
					flexField(app.T("chain.auth_pass"), func() {
						PasswordInputWithEye(app, rd.ServiceAuthPass, PasswordInputOptions{
							Placeholder: app.TP("chain.optional"),
							Font:        "monospace",
							Height:      28,
							OuterStyle:  []s.Attr{s.Width(s.Fill)},
						})
					})
				})
			})
		})

		// Section B: Multi-Node Port Forwarder (shown when Handler is `tcp` or `udp`)
		ui.Show(func() bool {
			h := rd.HandlerType.Get()
			return h == "tcp" || h == "udp"
		}, func() {
			ui.Column().Style(
				s.Padding(10, 12),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Gap(8),
				s.Width(s.Fill),
			).Children(func() {
				ui.Text(app.T("chain.sec_forwarder")).
					Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
				ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(4), s.Grow(2), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("chain.targets")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(rd.ForwardTargets).
							Placeholder("10.0.0.10:8080, 10.0.0.11:8080").
							Style(s.Font("monospace"), s.Width(s.Fill))
						ui.Row().Style(s.Gap(4), s.Wrap(true)).Children(func() {
							for _, sp := range []struct{ lbl, target string }{
								{"SSH :22", "127.0.0.1:22"},
								{"HTTP :80", "127.0.0.1:80"},
								{"Web :8080", "127.0.0.1:8080"},
								{"RDP :3389", "127.0.0.1:3389"},
								{"MySQL :3306", "127.0.0.1:3306"},
								{"PG :5432", "127.0.0.1:5432"},
								{"Redis :6379", "127.0.0.1:6379"},
							} {
								p := sp
								GhostPillButton(p.lbl, p.target, false, func() {
									rd.ForwardTargets.Set(p.target)
								})
							}
						})
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(130)).Children(func() {
						ui.Text(app.T("chain.strategy")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.Select(rd.ForwardStrategy, []string{"round", "fifo", "rand"}).Style(s.Width(s.Fill))
					})
				})
			})
		})

		// Section C: Multi-Hop Forwarding Chain (0..N ordered Hops!)
		ui.Column().Style(
			s.Padding(10, 12),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(8),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(1)).Children(func() {
					ui.Text(app.T("chain.sec_hops")).
						Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
					ui.Text(app.T("chain.hops_hint")).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				})
				ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
					// Quick-add Open SSH Tab OR Saved SSH Bookmark as a 1-Click Jump Hop!
					ui.Dynamic(func() {
						var sshTabs []*TabSession
						for _, tab := range app.Tabs.Get() {
							if tab.ProtoSess != nil && tab.CapabilitiesPeek().AllowSSHTunnel {
								if _, ok := tab.ProtoSess.(protocol.TunnelSession); ok {
									sshTabs = append(sshTabs, tab)
								}
							}
						}
						var sshBMs []Bookmark
						for _, bm := range app.Bookmarks.Get() {
							if ExtractURIScheme(bm.URI) == "ssh" {
								sshBMs = append(sshBMs, bm)
							}
						}
						if len(sshTabs) > 0 || len(sshBMs) > 0 {
							ui.ButtonBase().
								Label(app.TP("chain.add_ssh_hop")).
								PopoverMenuButton(func(m *ui.Menu) {
									for _, item := range sshTabs {
										t := item
										m.Item(t.Title.Peek()).Subtitle("ssh-tab:" + t.ID).OnClick(func() {
											rd.AddHop("ssh-tab:"+t.ID, "fifo")
										})
									}
									if len(sshTabs) > 0 && len(sshBMs) > 0 {
										m.Separator()
									}
									for _, bmItem := range sshBMs {
										b := bmItem
										m.Item(b.Name).Subtitle(CompactEndpoint(b.URI)).OnClick(func() {
											app.OpenBookmark(b)
											if opened := app.ActiveTab(); opened != nil {
												rd.AddHop("ssh-tab:"+opened.ID, "fifo")
											}
										})
									}
								}).
								Style(
									s.Height(24),
									s.Padding(0, 8),
									s.Radius(4),
									s.Align(s.Center),
									s.Background(s.Palette.SurfaceHover),
									s.TextColor(s.Palette.Accent),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(app.T("chain.add_ssh_hop")).Style(s.FontSize(10.5), s.SingleLine(true))
								})
						}
					})
				})
			})

			// Visual Zero-URI Hop Node Builder Bar
			aux := getV220Aux(app)
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Select(aux.relayHopProto, []string{"socks5", "http", "socks5+tls", "socks5+ws", "socks5+wss", "https"}).Style(s.Width(135))
				ui.TextInput(aux.relayHopAddr).Placeholder("127.0.0.1:1081").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
				GhostPillButton(app.T("chain.add_hop"), app.TP("chain.add_hop"), true, func() {
					addr := strings.TrimSpace(aux.relayHopAddr.Peek())
					if addr == "" {
						addr = "127.0.0.1:1081"
					}
					proto := strings.TrimSpace(aux.relayHopProto.Peek())
					if proto == "" {
						proto = "socks5"
					}
					hopURI := addr
					if !strings.Contains(hopURI, "://") {
						hopURI = proto + "://" + hopURI
					}
					rd.AddHop(hopURI, "fifo")
				})
			})

			ui.Dynamic(func() {
				hops := rd.ChainHops.Get()
				if len(hops) == 0 {
					ui.Text(app.T("chain.direct_hint")).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					return
				}
				for i, h := range hops {
					hopIdx := i
					hop := h
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(fmt.Sprintf("Hop %d", hopIdx+1)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Width(44), s.Shrink(0))
						ui.TextInput(hop.Nodes).
							Placeholder("socks5://127.0.0.1:1081, http://127.0.0.1:8080, socks5+ws://...").
							Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0))
						ui.Select(hop.Strategy, []string{"fifo", "round", "rand"}).Style(s.Width(96), s.Shrink(0))
						GhostIconButton(IconClose, app.TP("chain.remove_hop"), false, func() {
							rd.RemoveHopAt(hopIdx)
						})
					})
				}
			})
		})

		// Live Multi-Hop Topology Route Preview Card
		ui.Dynamic(func() {
			cfg := draftToChainServiceConfig(app, rd)
			topo := relay.FormatChainTopology(cfg)
			ui.Column().Style(
				s.Padding(9, 12),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Gap(3),
				s.Width(s.Fill),
			).Children(func() {
				ui.Text(func() string { return app.T("relay.route_preview") }).
					Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.Text(topo).
					Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Width(s.Fill))
			})
		})
	})
}

func draftToChainServiceConfig(app *AppState, rd *RelayDraftState) relay.ChainServiceConfig {
	lType := strings.TrimSpace(rd.ListenerType.Get())
	hType := strings.TrimSpace(rd.HandlerType.Get())
	addr := strings.TrimSpace(rd.ListenAddr.Get())
	wsPath := strings.TrimSpace(rd.WSPath.Get())
	targetsRaw := strings.TrimSpace(rd.ForwardTargets.Get())
	fStrat := relay.SelectorStrategy(strings.TrimSpace(rd.ForwardStrategy.Get()))

	var targets []string
	for _, p := range strings.Split(targetsRaw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			targets = append(targets, t)
		}
	}

	var hops []relay.ChainHopConfig
	for idx, h := range rd.ChainHops.Get() {
		rawNodes := strings.TrimSpace(h.Nodes.Get())
		st := relay.SelectorStrategy(strings.TrimSpace(h.Strategy.Get()))
		var nodes []string
		for _, p := range strings.Split(rawNodes, ",") {
			if n := strings.TrimSpace(p); n != "" {
				nodes = append(nodes, n)
			}
		}
		if len(nodes) > 0 {
			hops = append(hops, relay.ChainHopConfig{
				Name:     fmt.Sprintf("hop-%d", idx+1),
				Nodes:    nodes,
				Strategy: st,
			})
		}
	}

	return relay.ChainServiceConfig{
		Name:          strings.TrimSpace(rd.ChainName.Get()),
		ListenerType:  lType,
		ListenAddr:    addr,
		WSPath:        wsPath,
		HandlerType:   hType,
		AuthUser:      strings.TrimSpace(rd.ServiceAuthUser.Get()),
		AuthPass:      strings.TrimSpace(rd.ServiceAuthPass.Get()),
		Forwarder:     relay.ForwarderConfig{Targets: targets, Strategy: fStrat},
		Hops:          hops,
		CustomDialers: app.buildCustomSSHTabDialers(),
	}
}

func submitNewChainService(app *AppState, rd *RelayDraftState) {
	cfg := relay.ChainServiceConfig{
		Name:          strings.TrimSpace(rd.ChainName.Peek()),
		ListenerType:  strings.TrimSpace(rd.ListenerType.Peek()),
		ListenAddr:    strings.TrimSpace(rd.ListenAddr.Peek()),
		WSPath:        strings.TrimSpace(rd.WSPath.Peek()),
		HandlerType:   strings.TrimSpace(rd.HandlerType.Peek()),
		AuthUser:      strings.TrimSpace(rd.ServiceAuthUser.Peek()),
		AuthPass:      strings.TrimSpace(rd.ServiceAuthPass.Peek()),
		CustomDialers: app.buildCustomSSHTabDialers(),
	}
	if cfg.ListenAddr == "" {
		rd.ErrorText.Set(app.TP("chain.err_addr"))
		return
	}
	for _, p := range strings.Split(rd.ForwardTargets.Peek(), ",") {
		if t := strings.TrimSpace(p); t != "" {
			cfg.Forwarder.Targets = append(cfg.Forwarder.Targets, t)
		}
	}
	cfg.Forwarder.Strategy = relay.SelectorStrategy(strings.TrimSpace(rd.ForwardStrategy.Peek()))

	if (cfg.HandlerType == "tcp" || cfg.HandlerType == "udp") && len(cfg.Forwarder.Targets) == 0 {
		rd.ErrorText.Set(app.TP("chain.err_targets"))
		return
	}

	var storedHops []vault.StoredChainHop
	for idx, h := range rd.ChainHops.Peek() {
		var nodes []string
		for _, p := range strings.Split(h.Nodes.Peek(), ",") {
			if n := strings.TrimSpace(p); n != "" {
				nodes = append(nodes, n)
			}
		}
		if len(nodes) > 0 {
			st := strings.TrimSpace(h.Strategy.Peek())
			cfg.Hops = append(cfg.Hops, relay.ChainHopConfig{
				Name:     fmt.Sprintf("hop-%d", idx+1),
				Nodes:    nodes,
				Strategy: relay.SelectorStrategy(st),
			})
			storedHops = append(storedHops, vault.StoredChainHop{
				Name:     fmt.Sprintf("hop-%d", idx+1),
				Nodes:    nodes,
				Strategy: st,
			})
		}
	}

	if cfg.Name == "" {
		cfg.Name = fmt.Sprintf("%s+%s @ %s", cfg.ListenerType, cfg.HandlerType, cfg.ListenAddr)
	}

	svc := app.RelayMgr.AddChainService(cfg)
	if rd.SaveToVault.Peek() && app.SavedChainServices != nil {
		cur := app.SavedChainServices.Peek()
		next := append(append([]vault.StoredChainServiceRule{}, cur...), vault.StoredChainServiceRule{
			ID:           svc.ID(),
			Name:         cfg.Name,
			ListenerType: cfg.ListenerType,
			ListenAddr:   cfg.ListenAddr,
			WSPath:       cfg.WSPath,
			HandlerType:  cfg.HandlerType,
			AuthUser:     cfg.AuthUser,
			AuthPass:     cfg.AuthPass,
			Targets:      cfg.Forwarder.Targets,
			Strategy:     string(cfg.Forwarder.Strategy),
			Hops:         storedHops,
		})
		app.SavedChainServices.Set(next)
		_ = app.SaveVault()
	}

	rd.ErrorText.Set("")
	app.RelayDialogOpen.Set(false)
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			app.PostUI(func() {
				app.StatusBanner.Set("Tunnel service error: " + err.Error())
			})
			return
		}
		app.PostUI(func() {
			snap := svc.Snapshot()
			app.ChainSnapshots.Set(app.RelayMgr.ChainServiceSnapshots())
			app.StatusBanner.Set(snap.Name + " → " + snap.ActualAddr)
		})
	}()
}

func renderCrossProtocolBridgeStudioTab(app *AppState, rd *RelayDraftState) {
	ui.Column().Style(s.Gap(11), s.Padding(2, 6, 6, 2), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(func() string { return app.T("relay.presets") }).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				for _, p := range builtinBridgePresets {
					preset := p
					GhostPillButton(preset.Label, preset.LeftURI+" <-> "+preset.RightURI, false, func() {
						rd.LeftURI.Set(preset.LeftURI)
						rd.RightURI.Set(preset.RightURI)
						rd.LeftFramer.Set(preset.LeftFrm)
						rd.RightFramer.Set(preset.RightFrm)
						rd.Direction.Set(preset.Dir)
					})
				}
			})
		})

		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("relay.rule_name"), func() {
				ui.TextInput(rd.RuleName).Placeholder(app.TP("chain.name_ph")).Style(s.Width(s.Fill))
			})
			flexField(app.T("relay.direction"), func() {
				ui.Select(rd.Direction, []string{
					string(relay.DirBidirectional),
					string(relay.DirAToB),
					string(relay.DirBToA),
				}).Style(s.Width(s.Fill))
			})
		})

		renderEndpointURIInputRow(app, app.T("relay.endpoint_a"), rd.LeftURI, "tcp-listen://127.0.0.1:9100")
		renderEndpointURIInputRow(app, app.T("relay.endpoint_b"), rd.RightURI, "udp://127.0.0.1:9001 or serial:///dev/ttyUSB0?baud=115200")

		framerChoices := []string{"none", "crlf", "idle_15ms", "modbus_crc16", "len_2be"}
		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("relay.framer_a"), func() {
				ui.Select(rd.LeftFramer, framerChoices).Style(s.Width(s.Fill))
			})
			flexField(app.T("relay.framer_b"), func() {
				ui.Select(rd.RightFramer, framerChoices).Style(s.Width(s.Fill))
			})
		})

		ui.Dynamic(func() {
			jumpOpts := []string{"direct"}
			for _, tab := range app.Tabs.Get() {
				if tab.ProtoSess != nil && tab.CapabilitiesPeek().AllowSSHTunnel {
					if _, isTun := tab.ProtoSess.(protocol.TunnelSession); isTun {
						jumpOpts = append(jumpOpts, "ssh-tab:"+tab.ID)
					}
				}
			}
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				flexField(app.T("relay.jump_a"), func() {
					ui.Select(rd.LeftJump, jumpOpts).Style(s.Width(s.Fill))
				})
				flexField(app.T("relay.jump_b"), func() {
					ui.Select(rd.RightJump, jumpOpts).Style(s.Width(s.Fill))
				})
			})
		})

		ui.Row().Style(s.Gap(18), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Checkbox(rd.BroadcastPeers, app.T("relay.broadcast"))
			ui.Checkbox(rd.AutoReconnect, app.T("relay.auto_reconnect"))
		})

		ui.Dynamic(func() {
			topoStr := relay.FormatBridgeTopology(
				rd.LeftURI.Get(),
				rd.RightURI.Get(),
				relay.DirectionMode(rd.Direction.Get()),
				rd.AutoReconnect.Get(),
			)
			ui.Column().Style(
				s.Padding(9, 12),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Gap(3),
				s.Width(s.Fill),
			).Children(func() {
				ui.Text(func() string { return app.T("relay.route_preview") }).
					Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.Text(topoStr).
					Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Width(s.Fill))
			})
		})
	})
}

func renderEndpointURIInputRow(app *AppState, title string, targetSig *ui.Signal[string], ph string) {
	ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(title).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			ui.ButtonBase().
				Label(app.TP("relay.pick_from")+" ("+title+")").
				PopoverMenuButton(func(m *ui.Menu) {
					addedTabs := false
					for _, tab := range app.Tabs.Peek() {
						t := tab
						if t.ProtoSess != nil && t.CapabilitiesPeek().AllowBridge {
							uri := t.ProtoSess.URI()
							m.Item("Tab: " + t.Title.Peek()).Subtitle(CompactEndpoint(uri)).OnClick(func() {
								targetSig.Set(uri)
							})
							addedTabs = true
						}
					}
					bms := app.Bookmarks.Peek()
					addedSep := false
					for _, bm := range bms {
						b := bm
						if !CapabilitiesForURI(b.URI).AllowBridge {
							continue
						}
						if addedTabs && !addedSep {
							m.Separator()
							addedSep = true
						}
						m.Item(b.Name).Subtitle(CompactEndpoint(b.URI)).OnClick(func() {
							targetSig.Set(b.URI)
						})
					}
				}).
				Style(
					s.Padding(1, 6),
					s.Radius(3),
					s.TextColor(s.Palette.Accent),
					s.Hover(s.Background(s.Palette.SurfaceHover)),
					s.Cursor(s.CursorPointer),
				).
				Children(func() {
					ui.Text(func() string { return app.T("relay.pick_from") + " ▾" }).Style(s.FontSize(10.5))
				})
		})
		RenderStructuredEndpointBuilder(app, title, targetSig)
		aux := getV220Aux(app)
		ui.Show(func() bool { return aux.bridgeShowURI.Get() }, func() {
			ui.TextInput(targetSig).
				Placeholder(ph).
				Style(s.Font("monospace"), s.Width(s.Fill))
		})
	})
}

func renderLiveTabBridgeStudioTab(app *AppState, rd *RelayDraftState) {
	ui.Column().Style(s.Gap(12), s.Padding(4, 2), s.Width(s.Fill)).Children(func() {
		ui.Dynamic(func() {
			tabs := app.Tabs.Get()
			var protoIDs []string
			titleByID := make(map[string]string, len(tabs))
			for _, t := range tabs {
				if t.ProtoSess != nil && t.CapabilitiesPeek().AllowBridge {
					protoIDs = append(protoIDs, t.ID)
					titleByID[t.ID] = t.Title.Peek()
				}
			}
			if len(protoIDs) < 2 {
				ui.Text(func() string { return app.T("tunnels.need_two_tabs") }).
					Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				return
			}
			if !containsString(protoIDs, rd.LeftTabID.Peek()) {
				rd.LeftTabID.Set(protoIDs[0])
			}
			if !containsString(protoIDs, rd.RightTabID.Peek()) || rd.RightTabID.Peek() == rd.LeftTabID.Peek() {
				for _, candidate := range protoIDs {
					if candidate != rd.LeftTabID.Peek() {
						rd.RightTabID.Set(candidate)
						break
					}
				}
			}
			nameFn := func(id string) string {
				if lbl := titleByID[id]; lbl != "" {
					return lbl
				}
				return id
			}

			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				flexField(app.T("relay.tab_a"), func() {
					ui.SelectNamed(rd.LeftTabID, protoIDs, nameFn).Style(s.Width(s.Fill))
				})
				flexField(app.T("relay.direction"), func() {
					ui.SelectNamed(rd.Direction, []string{"bi", "a_to_b", "b_to_a"}, func(v string) string {
						switch v {
						case "a_to_b":
							return "A -> B"
						case "b_to_a":
							return "B -> A"
						default:
							return "A <-> B"
						}
					}).Style(s.Width(s.Fill))
				})
				flexField(app.T("relay.tab_b"), func() {
					ui.SelectNamed(rd.RightTabID, protoIDs, nameFn).Style(s.Width(s.Fill))
				})
			})
		})
	})
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func submitNewCrossProtocolBridge(app *AppState, rd *RelayDraftState) {
	leftURI := strings.TrimSpace(rd.LeftURI.Peek())
	rightURI := strings.TrimSpace(rd.RightURI.Peek())
	if leftURI == "" || rightURI == "" {
		rd.ErrorText.Set("Both Endpoint A and Endpoint B URIs are required.")
		return
	}
	if !CapabilitiesForURI(leftURI).AllowBridge || !CapabilitiesForURI(rightURI).AllowBridge {
		rd.ErrorText.Set("Stream bridge endpoints must be raw stream/packet URIs (tcp, udp, serial, telnet, ws, unix); SSH PTY and VFS URIs are not raw packet endpoints.")
		return
	}
	dir := relay.DirectionMode(rd.Direction.Peek())
	leftFramer := framerPresetConfig(rd.LeftFramer.Peek())
	rightFramer := framerPresetConfig(rd.RightFramer.Peek())
	name := strings.TrimSpace(rd.RuleName.Peek())
	if name == "" {
		name = fmt.Sprintf("%s %s %s", leftURI, directionArrow(dir), rightURI)
	}

	cfg := relay.PipeConfig{
		Name: name,
		Left: relay.EndpointSpec{
			URI:         leftURI,
			FramerCfg:   leftFramer,
			Middlewares: resolveJumpMiddlewares(app, rd.LeftJump.Peek()),
		},
		Right: relay.EndpointSpec{
			URI:         rightURI,
			FramerCfg:   rightFramer,
			Middlewares: resolveJumpMiddlewares(app, rd.RightJump.Peek()),
		},
		Direction:      dir,
		BroadcastPeers: rd.BroadcastPeers.Peek(),
		AutoReconnect:  rd.AutoReconnect.Peek(),
	}

	pipe := app.RelayMgr.AddPipe(cfg)
	if rd.SaveToVault.Peek() {
		cur := app.SavedRelays.Peek()
		next := append([]vault.StoredRelayRule{}, cur...)
		next = append(next, vault.StoredRelayRule{
			ID:             pipe.ID(),
			Name:           name,
			LeftURI:        leftURI,
			RightURI:       rightURI,
			Direction:      string(dir),
			BroadcastPeers: cfg.BroadcastPeers,
			AutoReconnect:  cfg.AutoReconnect,
			LeftFramerCfg:  leftFramer,
			RightFramerCfg: rightFramer,
		})
		app.SavedRelays.Set(next)
		_ = app.SaveVault()
	}

	rd.ErrorText.Set("")
	app.RelayDialogOpen.Set(false)
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.StatusBanner.Set("Starting stream bridge: " + name)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
		defer cancel()
		if err := pipe.Start(ctx); err != nil {
			app.PostUI(func() {
				app.StatusBanner.Set("Bridge error: " + err.Error())
			})
			return
		}
		app.PostUI(func() {
			snap := pipe.Snapshot()
			lDisp := snap.LeftURI
			if snap.LeftActualAddr != "" && snap.LeftActualAddr != snap.LeftURI {
				lDisp = snap.LeftActualAddr
			}
			app.StatusBanner.Set("Stream Bridge Active: " + lDisp + " " + directionArrow(dir) + " " + snap.RightURI)
		})
	}()
}

// RenderTunnelChainPanelSection renders active ChainServices (SOCKS5/HTTP Proxy, Multi-Node Port Forwarder, Multi-Hop Chains),
// cross-protocol stream bridges, and live Tab<->Tab bridges inside the Services & Tunnels dock panel.
func RenderTunnelChainPanelSection(app *AppState) {
	isChainLive := func() bool {
		for _, cs := range app.ChainSnapshots.Get() {
			if cs.State == relay.StateRunning {
				return true
			}
		}
		if app.ExperimentalEnabled() {
			if len(app.RelaySnapshots.Get()) > 0 || len(app.TabBridgeSnaps.Get()) > 0 {
				return true
			}
		}
		return false
	}

	RenderToolkitCollapsibleSection(
		app,
		"relay_chain",
		IconRelay,
		func() string { return app.T("tunnels.chain_title") },
		isChainLive,
		func() {
			live := isChainLive()
			lbl := app.TP("tunnels.new_relay")
			if live {
				lbl = app.T("tunnels.stop") + " (" + app.T("tunnels.chain_title") + ")"
			}
			GhostPillButton(app.T("topo.entry_btn"), app.TP("topo.scope_bastion"), false, func() {
				app.OpenNetworkTopology("bastion")
			})
			RenderToolkitServiceSwitch(lbl, live, false, func(next bool) {
				if next {
					startedAny := false
					if app.RelayMgr != nil {
						for _, cs := range app.ChainSnapshots.Peek() {
							if cs.State != relay.StateRunning {
								if svc, ok := app.RelayMgr.GetChainService(cs.ID); ok && svc != nil {
									startedAny = true
									go func(s *relay.ChainService) {
										ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
										defer cancel()
										_ = s.Start(ctx)
									}(svc)
								}
							}
						}
					}
					if startedAny {
						return
					}
					app.SetToolkitSectionExpanded("relay_chain", true)
				} else {
					if app.RelayMgr != nil {
						for _, cs := range app.ChainSnapshots.Peek() {
							if cs.State == relay.StateRunning {
								if svc, ok := app.RelayMgr.GetChainService(cs.ID); ok && svc != nil {
									svc.Stop()
								}
							}
						}
						for _, sp := range app.RelaySnapshots.Peek() {
							if p, ok := app.RelayMgr.Get(sp.ID); ok && p != nil {
								go p.Stop()
							}
						}
					}
					for _, tb := range app.TabBridgeSnaps.Peek() {
						app.StopTabBridge(tb.ID)
					}
				}
			})
		},
		nil,
		func() {
			ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.TP("tunnels.new_relay"), app.TP("relay.dialog_title"), true, func() {
					app.RelayDraft.StudioTab.Set("chain")
					app.RelayDialogOpen.Set(true)
				})
			})

			ui.Dynamic(func() {
				exp := app.ExperimentalEnabled()
				chains := app.ChainSnapshots.Get()
				var snaps []relay.PipeSnapshot
				var bridges []TabBridgeSnapshot
				if exp {
					snaps = app.RelaySnapshots.Get()
					bridges = app.TabBridgeSnaps.Get()
				}
				if len(chains) == 0 && len(snaps) == 0 && len(bridges) == 0 {
					ui.Text(func() string {
						if !app.ExperimentalEnabled() {
							return app.T("tunnels.no_relays_std")
						}
						return app.T("tunnels.no_relays")
					}).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
					return
				}

				for _, item := range chains {
					cs := item
					renderChainServiceSnapshotCard(app, cs)
				}
				for _, item := range snaps {
					sp := item
					renderPipeSnapshotCard(app, sp)
				}
				for _, item := range bridges {
					tb := item
					renderTabBridgeCard(app, tb)
				}
			})

			ui.Dynamic(func() {
				if !app.ExperimentalEnabled() {
					return
				}
				var protoCount int
				for _, t := range app.Tabs.Get() {
					if t.ProtoSess != nil && t.CapabilitiesPeek().AllowBridge {
						protoCount++
					}
				}
				if protoCount >= 2 {
					GhostPillButton(app.TP("tunnels.bridge_tabs_btn"), "Cross-patch two open session tabs", false, func() {
						app.RelayDraft.StudioTab.Set("tabs")
						app.RelayDialogOpen.Set(true)
					})
				}
			})
		},
	)
}

func renderChainServiceSnapshotCard(app *AppState, cs relay.ChainServiceSnapshot) {
	stateColor := s.Palette.TextMuted
	switch cs.State {
	case relay.StateRunning:
		stateColor = s.Palette.Success
	case relay.StateConnecting, relay.StatePaused:
		stateColor = s.Palette.Warning
	case relay.StateError:
		stateColor = s.Palette.Danger
	}

	ui.Column().Style(
		s.Padding(6, 7),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(3),
		s.Width(s.Fill),
		s.MinWidth(0),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(cs.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
			ui.Text(strings.ToUpper(string(cs.State))).
				Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(stateColor))
		})

		ui.Text(cs.Topology).
			Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Width(s.Fill))

		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
			stats := fmt.Sprintf("Conns %d/%d  ·  ↑ %s  ↓ %s",
				cs.ActiveConns, cs.TotalConns,
				formatByteCount(cs.TxBytes), formatByteCount(cs.RxBytes),
			)
			ui.Text(stats).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

			ui.Row().Style(s.Gap(3), s.Align(s.Center), s.Shrink(0)).Children(func() {
				if cs.State == relay.StateRunning {
					GhostPillButton(app.TP("tunnels.stop"), "Stop service", false, func() {
						if svc, ok := app.RelayMgr.GetChainService(cs.ID); ok {
							svc.Stop()
						}
					})
				} else {
					GhostPillButton(app.TP("tunnels.start"), "Start service", true, func() {
						if svc, ok := app.RelayMgr.GetChainService(cs.ID); ok {
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
								defer cancel()
								_ = svc.Start(ctx)
							}()
						}
					})
				}
				GhostIconButton(IconClose, "Remove rule", false, func() {
					app.RemoveChainServiceRule(cs.ID)
				})
			})
		})

		if cs.LastError != "" {
			ui.Text(cs.LastError).
				Style(s.FontSize(9.5), s.TextColor(s.Palette.Danger), s.SingleLine(true))
		}
	})
}

func renderPipeSnapshotCard(app *AppState, sp relay.PipeSnapshot) {
	stateColor := s.Palette.TextMuted
	switch sp.State {
	case relay.StateRunning:
		stateColor = s.Palette.Success
	case relay.StatePaused, relay.StateReconnecting, relay.StateConnecting:
		stateColor = s.Palette.Warning
	case relay.StateError:
		stateColor = s.Palette.Danger
	}

	ui.Column().Style(
		s.Padding(6, 7),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(3),
		s.Width(s.Fill),
		s.MinWidth(0),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(sp.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
			ui.Text(strings.ToUpper(string(sp.State))).
				Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(stateColor))
		})

		routeText := fmt.Sprintf("%s %s %s", app.DisplayURI(sp.LeftURI), directionArrow(sp.Direction), app.DisplayURI(sp.RightURI))
		ui.Text(routeText).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			stats := fmt.Sprintf("A->B %s (%d) | B->A %s (%d)",
				formatByteCount(sp.AToBBytes), sp.AToBFrames,
				formatByteCount(sp.BToABytes), sp.BToAFrames)
			ui.Text(stats).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent))

			ui.Row().Style(s.Gap(3), s.Align(s.Center)).Children(func() {
				switch sp.State {
				case relay.StateRunning:
					GhostPillButton(app.TP("tunnels.pause"), "Pause forwarding", false, func() {
						if p, ok := app.RelayMgr.Get(sp.ID); ok {
							p.SetPaused(true)
						}
					})
					GhostPillButton(app.TP("tunnels.stop"), "Stop bridge", false, func() {
						if p, ok := app.RelayMgr.Get(sp.ID); ok {
							go p.Stop()
						}
					})
				case relay.StatePaused:
					GhostPillButton(app.TP("tunnels.resume"), "Resume forwarding", true, func() {
						if p, ok := app.RelayMgr.Get(sp.ID); ok {
							p.SetPaused(false)
						}
					})
					GhostPillButton(app.TP("tunnels.stop"), "Stop bridge", false, func() {
						if p, ok := app.RelayMgr.Get(sp.ID); ok {
							go p.Stop()
						}
					})
				default:
					GhostPillButton(app.TP("tunnels.start"), "Start bridge", true, func() {
						if p, ok := app.RelayMgr.Get(sp.ID); ok {
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
								defer cancel()
								_ = p.Start(ctx)
							}()
						}
					})
				}
				GhostIconButton(IconClose, "Delete rule", false, func() {
					app.RemoveRelayRule(sp.ID)
				})
			})
		})

		if sp.LastError != "" {
			ui.Text(sp.LastError).
				Style(s.FontSize(9.5), s.TextColor(s.Palette.Danger), s.SingleLine(true))
		}
	})
}

func renderTabBridgeCard(app *AppState, tb TabBridgeSnapshot) {
	stateLabel := "LIVE"
	stateColor := s.Palette.Success
	if tb.Paused {
		stateLabel = "PAUSED"
		stateColor = s.Palette.Warning
	}

	ui.Column().Style(
		s.Padding(6, 7),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(3),
		s.Width(s.Fill),
		s.MinWidth(0),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			title := fmt.Sprintf("[Tab] %s %s %s", tb.LeftTitle, directionArrow(tb.Direction), tb.RightTitle)
			ui.Text(title).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
			ui.Text(stateLabel).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(stateColor))
		})

		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			stats := fmt.Sprintf("A->B %s (%d) | B->A %s (%d)",
				formatByteCount(tb.AToBBytes), tb.AToBFrames,
				formatByteCount(tb.BToABytes), tb.BToAFrames)
			ui.Text(stats).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent))

			ui.Row().Style(s.Gap(3), s.Align(s.Center)).Children(func() {
				lbl := app.TP("tunnels.pause")
				if tb.Paused {
					lbl = app.TP("tunnels.resume")
				}
				GhostPillButton(lbl, lbl, tb.Paused, func() {
					app.ToggleTabBridgePause(tb.ID)
				})
				GhostIconButton(IconClose, "Disconnect tab bridge", false, func() {
					app.StopTabBridge(tb.ID)
				})
			})
		})
	})
}

func renderDialogTabChip(activeSig *ui.Signal[string], val string, labelFn func() string) {
	ui.Dynamic(func() {
		active := activeSig.Get() == val
		label := labelFn()
		bg := s.Transparent
		fg := s.Palette.TextMuted
		wt := s.Regular
		if active {
			bg = s.Palette.SurfaceHover
			fg = s.Palette.Accent
			wt = s.Semibold
		}
		ui.ButtonBase().
			Label(label).
			OnClick(func() { activeSig.Set(val) }).
			Style(
				s.Height(26),
				s.Padding(0, 12),
				s.Grow(1),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Radius(4),
				s.Background(bg),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(wt), s.TextColor(fg), s.SingleLine(true))
			})
	})
}

func flexField(label string, body func()) {
	ui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(120)).Children(func() {
		ui.Text(label).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		body()
	})
}
