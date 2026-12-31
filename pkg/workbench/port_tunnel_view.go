/**
 * @file port_tunnel_view.go
 * @brief Workbench controller & zero-overflow UI card for Self-Hosted Public Raw TCP & Raw UDP
 *        Port Penetration (`mydesk.PortTunnelManager` -> `mydesk.RelayServer`), allowing users
 *        to expose any local/LAN TCP or UDP service onto a real public `RelayIP:Port`.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
)

const portTunnelLocalHubOptionID = "__local_hub__"

// PortTunnelUIState holds reactive state for the Public Raw TCP & Raw UDP Port Penetration card.
type PortTunnelUIState struct {
	SelectedRelayID *ui.Signal[string]
	RelayAddr       *ui.Signal[string]
	RelayToken      *ui.Signal[string]
	Name            *ui.Signal[string]
	Protocol        *ui.Signal[string] // "tcp" or "udp"
	LocalTarget     *ui.Signal[string]
	RemotePort      *ui.Signal[string]
	ErrorText       *ui.Signal[string]
	Snapshots       *ui.Signal[[]mydesk.PortTunnelSnapshot]

	pollMu   sync.Mutex
	pollStop chan struct{}
}

// NewPortTunnelUIState initializes default controls for the Public TCP/UDP Port Penetration card.
func NewPortTunnelUIState() *PortTunnelUIState {
	return &PortTunnelUIState{
		SelectedRelayID: ui.NewSignal(""),
		RelayAddr:       ui.NewSignal(""),
		RelayToken:      ui.NewSignal(""),
		Name:            ui.NewSignal(""),
		Protocol:        ui.NewSignal("tcp"),
		LocalTarget:     ui.NewSignal("127.0.0.1:22"),
		RemotePort:      ui.NewSignal("0"),
		ErrorText:       ui.NewSignal(""),
		Snapshots:       ui.NewSignalFunc([]mydesk.PortTunnelSnapshot{}, nil),
	}
}

func (a *AppState) resolvePortTunnelRelaySelection() (selectedID, addr, token string) {
	if a == nil {
		return "", "", ""
	}
	a.ensurePortTunnelManager()
	u := a.PortTunnelUI
	mgr := a.ensureMyDeskRelayMgr()
	servers := mgr.Servers.Peek()
	hasLocalHub := a.MyDeskUI != nil && a.MyDeskUI.HubRunning.Peek() && strings.TrimSpace(a.MyDeskUI.HubListenAddr.Peek()) != ""
	localAddr := ""
	localTok := ""
	if hasLocalHub {
		localAddr = normalizeLoopbackTarget(a.MyDeskUI.HubListenAddr.Peek())
		localTok = strings.TrimSpace(a.MyDeskUI.HubToken.Peek())
	}

	curID := strings.TrimSpace(u.SelectedRelayID.Peek())
	if curID == portTunnelLocalHubOptionID && hasLocalHub {
		return curID, localAddr, localTok
	}
	if srv, ok := findRelayServerByID(servers, curID); ok {
		return srv.ID, srv.Addr, srv.Token
	}

	directAddr := strings.TrimSpace(u.RelayAddr.Peek())
	directTok := strings.TrimSpace(u.RelayToken.Peek())
	if directAddr != "" {
		normDirect := mydesk.NormalizeRelayAddr(directAddr)
		if hasLocalHub && strings.EqualFold(normDirect, localAddr) {
			return portTunnelLocalHubOptionID, localAddr, localTok
		}
		for _, srv := range servers {
			if strings.EqualFold(srv.Addr, normDirect) {
				return srv.ID, srv.Addr, srv.Token
			}
		}
		return "", directAddr, directTok
	}

	if def, ok := findDefaultRelayServer(servers); ok {
		return def.ID, def.Addr, def.Token
	}
	if hasLocalHub {
		return portTunnelLocalHubOptionID, localAddr, localTok
	}
	return "", "", ""
}

// SelectPortTunnelRelay binds the Port Penetration card to a saved Relay Server ID (or `__local_hub__`).
func (a *AppState) SelectPortTunnelRelay(id string) {
	if a == nil {
		return
	}
	a.ensurePortTunnelManager()
	u := a.PortTunnelUI
	if id == portTunnelLocalHubOptionID && a.MyDeskUI != nil && a.MyDeskUI.HubRunning.Peek() {
		u.SelectedRelayID.Set(id)
		u.RelayAddr.Set(normalizeLoopbackTarget(a.MyDeskUI.HubListenAddr.Peek()))
		u.RelayToken.Set(strings.TrimSpace(a.MyDeskUI.HubToken.Peek()))
		return
	}
	if srv, ok := findRelayServerByID(a.ensureMyDeskRelayMgr().Servers.Peek(), id); ok {
		u.SelectedRelayID.Set(srv.ID)
		u.RelayAddr.Set(srv.Addr)
		u.RelayToken.Set(srv.Token)
	}
}

func (u *PortTunnelUIState) stopPollLoop() {
	if u == nil {
		return
	}
	u.pollMu.Lock()
	ch := u.pollStop
	u.pollStop = nil
	u.pollMu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (a *AppState) ensurePortTunnelManager() *mydesk.PortTunnelManager {
	if a.PortTunnelMgr == nil {
		a.PortTunnelMgr = mydesk.NewPortTunnelManager()
	}
	if a.PortTunnelUI == nil {
		a.PortTunnelUI = NewPortTunnelUIState()
	}
	return a.PortTunnelMgr
}

func (a *AppState) ensurePortTunnelPollLoop() {
	u := a.PortTunnelUI
	if u == nil {
		return
	}
	u.pollMu.Lock()
	if u.pollStop != nil {
		u.pollMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	u.pollStop = stopCh
	u.pollMu.Unlock()

	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		prevStatus := make(map[string]string)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if a.PortTunnelMgr == nil {
					u.stopPollLoop()
					return
				}
				snaps := a.PortTunnelMgr.Snapshots()
				a.PostUI(func() {
					for _, sn := range snaps {
						p := prevStatus[sn.ID]
						if p == "running" && (sn.Status == "connecting" || sn.Status == "error") {
							a.StatusBanner.Set(a.TP("ptun.relay_lost_banner") + ": " + sn.Name)
						}
						prevStatus[sn.ID] = sn.Status
					}
					u.Snapshots.Set(snaps)
				})
				if len(snaps) == 0 {
					u.stopPollLoop()
					return
				}
			}
		}
	}()
}

// StartPublicPortTunnel registers and activates a public raw TCP or raw UDP port penetration rule on `RelayAddr`.
func (a *AppState) StartPublicPortTunnel() (mydesk.PortTunnelSnapshot, error) {
	if a == nil {
		return mydesk.PortTunnelSnapshot{}, fmt.Errorf("nil app state")
	}
	mgr := a.ensurePortTunnelManager()
	u := a.PortTunnelUI

	relayAddr := strings.TrimSpace(u.RelayAddr.Peek())
	relayTok := strings.TrimSpace(u.RelayToken.Peek())
	if relayAddr == "" {
		_, rAddr, rTok := a.resolvePortTunnelRelaySelection()
		relayAddr = rAddr
		relayTok = rTok
	}
	if relayAddr == "" && a.MyDeskUI != nil {
		if r := strings.TrimSpace(a.MyDeskUI.RelayAddr.Peek()); r != "" {
			relayAddr = r
			if relayTok == "" {
				relayTok = strings.TrimSpace(a.MyDeskUI.RelayToken.Peek())
			}
		} else if a.MyDeskUI.HubRunning.Peek() && a.MyDeskUI.HubListenAddr.Peek() != "" {
			relayAddr = normalizeLoopbackTarget(a.MyDeskUI.HubListenAddr.Peek())
			if relayTok == "" {
				relayTok = strings.TrimSpace(a.MyDeskUI.HubToken.Peek())
			}
		}
	}

	remotePort := 0
	if rawPort := strings.TrimSpace(u.RemotePort.Peek()); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 0 || p > 65535 {
			pErr := fmt.Errorf("invalid public port %q (expected 0..65535)", rawPort)
			u.ErrorText.Set(pErr.Error())
			return mydesk.PortTunnelSnapshot{}, pErr
		}
		remotePort = p
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snap, err := mgr.StartTunnel(ctx, mydesk.PortTunnelSpec{
		Name:        strings.TrimSpace(u.Name.Peek()),
		RelayAddr:   relayAddr,
		RelayToken:  relayTok,
		Protocol:    strings.TrimSpace(u.Protocol.Peek()),
		LocalTarget: strings.TrimSpace(u.LocalTarget.Peek()),
		RemotePort:  remotePort,
	})
	if err != nil {
		u.ErrorText.Set(err.Error())
		if a.StatusBanner != nil {
			a.StatusBanner.Set("Port Penetration: " + err.Error())
		}
		return mydesk.PortTunnelSnapshot{}, err
	}

	u.ErrorText.Set("")
	u.Snapshots.Set(mgr.Snapshots())
	a.ensurePortTunnelPollLoop()
	if a.StatusBanner != nil {
		a.StatusBanner.Set(fmt.Sprintf("%s: [%s] %s → %s",
			a.TP("ptun.started_msg"), strings.ToUpper(snap.Protocol), snap.PublicEndpoint, snap.LocalTarget))
	}
	return snap, nil
}

// StopPublicPortTunnel terminates one public raw TCP or UDP port penetration rule by ID.
func (a *AppState) StopPublicPortTunnel(id string) {
	if a == nil || a.PortTunnelMgr == nil {
		return
	}
	a.PortTunnelMgr.StopTunnel(id)
	if a.PortTunnelUI != nil {
		snaps := a.PortTunnelMgr.Snapshots()
		a.PortTunnelUI.Snapshots.Set(snaps)
		if len(snaps) == 0 {
			a.PortTunnelUI.stopPollLoop()
		}
	}
}

// StopAllPublicPortTunnels terminates all active client-side public TCP and UDP port penetration rules.
func (a *AppState) StopAllPublicPortTunnels() {
	if a == nil {
		return
	}
	if a.PortTunnelUI != nil {
		a.PortTunnelUI.stopPollLoop()
	}
	if a.PortTunnelMgr != nil {
		a.PortTunnelMgr.StopAll()
	}
	if a.PortTunnelUI != nil {
		a.PortTunnelUI.Snapshots.Set([]mydesk.PortTunnelSnapshot{})
	}
}

// OpenTabForPublicPortTunnel opens an interactive `myterm` TCP or UDP session tab targeting `snap.PublicEndpoint`.
func (a *AppState) OpenTabForPublicPortTunnel(snap mydesk.PortTunnelSnapshot) *TabSession {
	if a == nil || strings.TrimSpace(snap.PublicEndpoint) == "" {
		return nil
	}
	scheme := strings.ToLower(strings.TrimSpace(snap.Protocol))
	if scheme != "udp" {
		scheme = "tcp"
	}
	built := &url.URL{
		Scheme: scheme,
		Host:   snap.PublicEndpoint,
	}
	caps := CapabilitiesForScheme(scheme)
	fam := FamilyForScheme(scheme)
	title := strings.ToUpper(scheme) + " · " + snap.PublicEndpoint
	return a.OpenProtocolSessionAsync(title, built.String(), FamilyBadgeHex(fam), caps.DefaultView, nil, nil)
}

// RenderPublicPortPenetrationCard renders the Self-Hosted Public Raw TCP & Raw UDP Port Penetration card inside `PanelTunnels`.
func RenderPublicPortPenetrationCard(app *AppState) {
	app.ensurePortTunnelManager()
	u := app.PortTunnelUI

	RenderToolkitCollapsibleSection(
		app,
		"port_tunnel",
		IconBolt,
		func() string { return app.T("ptun.title") },
		func() bool { return len(u.Snapshots.Get()) > 0 },
		func() {
			isLive := len(u.Snapshots.Get()) > 0
			lbl := app.T("ptun.start_btn")
			if isLive {
				lbl = app.T("ptun.stop_all_btn")
			}
			RenderToolkitServiceSwitch(lbl, isLive, false, func(next bool) {
				if next {
					_, resolvedAddr, _ := app.resolvePortTunnelRelaySelection()
					if resolvedAddr == "" {
						app.SetToolkitSectionExpanded("port_tunnel", true)
						return
					}
					_, _ = app.StartPublicPortTunnel()
				} else {
					app.StopAllPublicPortTunnels()
				}
			})
		},
		nil,
		func() {
		// 1. Sub-header Row: Unified Relay Manager Launcher + Stop All
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
				ui.Text(func() string { return app.T("ptun.relay_select_lbl") }).
					Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				InfoHelpPopover(app, func() string { return app.T("ptun.desc") })
			})
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				cnt := len(app.ensureMyDeskRelayMgr().Servers.Get())
				mgrLbl := app.T("mydesk.relay.manage_btn")
				if cnt > 0 {
					mgrLbl = fmt.Sprintf("%s (%d)", mgrLbl, cnt)
				}
				hasActive := len(u.Snapshots.Get()) > 0
				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
					GhostPillButton(mgrLbl, app.TP("mydesk.relay.mgr_title"), cnt > 0, func() {
						app.OpenMyDeskRelayManagerModal()
					})
					if hasActive {
						GhostPillButton(app.T("ptun.stop_all_btn"), app.TP("ptun.stop_all_btn"), false, func() {
							app.StopAllPublicPortTunnels()
						})
					}
				})
			})
		})

		// 2. Unified Saved Relay Server Dropdown (Zero duplicate IP/Token inputs!)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			mgr := app.ensureMyDeskRelayMgr()
			servers := mgr.Servers.Get()
			hasLocalHub := app.MyDeskUI != nil && app.MyDeskUI.HubRunning.Get() && strings.TrimSpace(app.MyDeskUI.HubListenAddr.Get()) != ""
			opts := make([]string, 0, len(servers)+1)
			labels := make(map[string]string, len(servers)+1)
			for _, srv := range servers {
				opts = append(opts, srv.ID)
				labels[srv.ID] = formatRelayOptionLabel(srv)
			}
			if hasLocalHub {
				lAddr := normalizeLoopbackTarget(app.MyDeskUI.HubListenAddr.Peek())
				opts = append(opts, portTunnelLocalHubOptionID)
				labels[portTunnelLocalHubOptionID] = app.T("ptun.local_hub_opt") + " (" + lAddr + ")"
			}
			if len(opts) == 0 {
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(6, 8),
					s.Gap(4),
					s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("ptun.no_relay_hint")).
						Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
					ui.Row().Style(s.Align(s.Center)).Children(func() {
						GhostPillButton(app.T("mydesk.relay.empty_conn_cta"), app.TP("mydesk.relay.mgr_title"), true, func() {
							app.StartNewMyDeskRelayDraft()
							app.OpenMyDeskRelayManagerModal()
						})
					})
				})
				return
			}
			selID, rAddr, rTok := app.resolvePortTunnelRelaySelection()
			if selID != "" && u.SelectedRelayID.Peek() != selID {
				u.SelectedRelayID.Set(selID)
			}
			if selID != "" && strings.TrimSpace(u.RelayAddr.Peek()) == "" {
				u.RelayAddr.Set(rAddr)
				u.RelayToken.Set(rTok)
			}
			ui.SelectNamed(u.SelectedRelayID, opts, func(v string) string {
				if l, ok := labels[v]; ok {
					return l
				}
				return v
			}).OnChange(func() {
				app.SelectPortTunnelRelay(u.SelectedRelayID.Peek())
			}).Style(s.Width(s.Fill), s.MinWidth(0))
		})

		// 3. Protocol Selector (TCP | UDP) + 1-Click Local Preset Chips
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curProto := strings.ToLower(strings.TrimSpace(u.Protocol.Get()))
			if curProto != "udp" {
				curProto = "tcp"
			}
			ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton("TCP", "Raw Public TCP", curProto == "tcp", func() {
					u.Protocol.Set("tcp")
				})
				GhostPillButton("UDP", "Raw Public UDP", curProto == "udp", func() {
					u.Protocol.Set("udp")
				})
				GhostPillButton("SSH :22", "tcp -> 127.0.0.1:22", false, func() {
					u.Protocol.Set("tcp")
					u.Name.Set("SSH :22")
					u.LocalTarget.Set("127.0.0.1:22")
				})
				GhostPillButton("RDP :3389", "tcp -> 127.0.0.1:3389", false, func() {
					u.Protocol.Set("tcp")
					u.Name.Set("RDP :3389")
					u.LocalTarget.Set("127.0.0.1:3389")
				})
				GhostPillButton("UDP :5000", "udp -> 127.0.0.1:5000", false, func() {
					u.Protocol.Set("udp")
					u.Name.Set("UDP :5000")
					u.LocalTarget.Set("127.0.0.1:5000")
				})
			})
		})

		// 4. Local Target + Public Port + Optional Label + Expose Button
		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			ui.TextInput(u.LocalTarget).
				Placeholder(app.TP("ptun.local_ph")).
				OnSubmit(func() { _, _ = app.StartPublicPortTunnel() }).
				Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(3), s.Basis(0), s.MinWidth(0))
			ui.TextInput(u.RemotePort).
				Placeholder(app.TP("ptun.pub_port_ph")).
				OnSubmit(func() { _, _ = app.StartPublicPortTunnel() }).
				Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(2), s.Basis(0), s.MinWidth(0))
		})

		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			ui.TextInput(u.Name).
				Placeholder(app.TP("ptun.name_ph")).
				OnSubmit(func() { _, _ = app.StartPublicPortTunnel() }).
				Style(s.FontSize(10.5), s.Grow(1), s.Basis(0), s.MinWidth(0))
			GhostPillButton(app.T("ptun.start_btn"), app.TP("ptun.start_btn"), true, func() {
				_, _ = app.StartPublicPortTunnel()
			})
		})

		// Error Feedback
		ui.Show(func() bool { return u.ErrorText.Get() != "" }, func() {
			ui.Text(u.ErrorText).
				Style(s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
		})

		// 5. Active Public TCP / UDP Port Mappings List
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			snaps := u.Snapshots.Get()
			if len(snaps) == 0 {
				ui.Text(app.T("ptun.empty_hint")).
					Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
				return
			}

			ui.Column().Style(s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				for _, item := range snaps {
					sn := item
					badgeCol := s.Palette.Accent
					if sn.Protocol == "udp" {
						badgeCol = s.Palette.Success
					}
					cardBorder := s.Palette.Border
					statusTxt := app.T("ptun.state_online")
					statusFg := s.Palette.Success
					switch sn.Status {
					case "connecting":
						cardBorder = s.Palette.Warning
						statusTxt = app.T("ptun.state_reconnecting")
						statusFg = s.Palette.Warning
					case "error", "stopped":
						cardBorder = s.Palette.Danger
						statusTxt = app.T("ptun.state_disconnected")
						statusFg = s.Palette.Danger
					}
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(6, 7),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(cardBorder),
						s.Gap(3),
						s.MinWidth(0),
					).Children(func() {
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
							ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Text("[" + strings.ToUpper(sn.Protocol) + "]").
									Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(badgeCol), s.Shrink(0))
								ui.Text(sn.Name).
									Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.MinWidth(0))
							})
							ui.Text("[" + statusTxt + "]").
								Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(statusFg), s.Shrink(0))
						})

						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.Text(fmt.Sprintf("%s  →  %s", sn.PublicEndpoint, sn.LocalTarget)).
								Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							ui.Text(fmt.Sprintf("%d conns · %s", sn.ActiveStreams, formatCompactBytes(sn.TotalBytes))).
								Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						})
						if sn.Status != "running" && strings.TrimSpace(sn.LastError) != "" {
							ui.Text("! " + sn.LastError).
								Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Danger), s.SingleLine(true), s.Width(s.Fill))
						}

						ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							GhostPillButton(app.T("ptun.copy_btn"), sn.PublicEndpoint, true, func() {
								app.CopyTextToClipboard(sn.PublicEndpoint)
								app.StatusBanner.Set(app.TP("webshare.copied") + ": " + sn.PublicEndpoint)
							})
							GhostPillButton(app.T("ptun.open_btn"), sn.PublicEndpoint, false, func() {
								app.OpenTabForPublicPortTunnel(sn)
							})
							GhostPillButton(app.T("ptun.stop_btn"), sn.ID, false, func() {
								app.StopPublicPortTunnel(sn.ID)
							})
						})
					})
				}
			})
		})
		},
	)
}
