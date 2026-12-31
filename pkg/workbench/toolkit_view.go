/**
 * @file toolkit_view.go
 * @brief Collapsible accordion service rows with right-aligned service switches for the redesigned `Toolkit` (`Toolkit`)
 *        panel, plus subnet/CIDR/IP LAN host discovery and `New Connection -> MyDesk` 1-click host picker integration.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
)

type toolkitExpandMap struct {
	mu       sync.Mutex
	sections map[string]*ui.Signal[bool]
}

var appToolkitRegistry sync.Map // map[*AppState]*toolkitExpandMap

// ToolkitSectionSignal returns the per-section collapsed/expanded signal for `sectionID` inside `Toolkit` (`Toolkit`).
// All toolkit sections start collapsed (`false`) by default so the sidebar stays clean and scannable.
func (a *AppState) ToolkitSectionSignal(sectionID string) *ui.Signal[bool] {
	if a == nil {
		return ui.NewSignal(false)
	}
	raw, _ := appToolkitRegistry.LoadOrStore(a, &toolkitExpandMap{
		sections: make(map[string]*ui.Signal[bool]),
	})
	reg := raw.(*toolkitExpandMap)
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if sig, ok := reg.sections[sectionID]; ok {
		return sig
	}
	sig := ui.NewSignal(false)
	reg.sections[sectionID] = sig
	return sig
}

// SetToolkitSectionExpanded explicitly expands or collapses a `Toolkit` section by ID.
func (a *AppState) SetToolkitSectionExpanded(sectionID string, open bool) {
	if a == nil {
		return
	}
	a.ToolkitSectionSignal(sectionID).Set(open)
}

func filterMatchesToolkitSection(filterVal, sectionID string) bool {
	switch filterVal {
	case "share":
		return sectionID == "webshare"
	case "fileshare":
		return sectionID == "fileshare"
	case "mydesk":
		return sectionID == "mydesk"
	case "cftunnel":
		return sectionID == "cftunnel"
	case "relay":
		return sectionID == "mydesk_hub" || sectionID == "port_tunnel" || sectionID == "relay_chain" || sectionID == "ssh_fwd"
	case "daemons":
		return sectionID == "tftp" || sectionID == "vncsrv"
	default:
		return false
	}
}

// RenderToolkitServiceSwitch renders a compact pill toggle switch (`28x15`) on the right side of a collapsed Toolkit item
// so the user can turn services ON or OFF directly without expanding the detailed settings panel.
func RenderToolkitServiceSwitch(ariaLabel string, isOn bool, isBusy bool, onToggle func(next bool)) {
	trackBg := s.Palette.SurfaceHover
	trackBorder := s.Palette.BorderStrong
	justify := s.Start
	thumbColor := s.Palette.TextMuted
	if isBusy {
		trackBg = s.Palette.SurfaceHover
		trackBorder = s.Palette.Accent
		thumbColor = s.Palette.Accent
	} else if isOn {
		trackBg = s.Palette.Success
		trackBorder = s.Palette.Success
		justify = s.End
		thumbColor = s.RGB(255, 255, 255)
	}

	ui.ButtonBase().
		Role(ui.RoleSwitch).
		Label(ariaLabel).
		Tooltip(ariaLabel).
		OnClick(func() {
			if !isBusy && onToggle != nil {
				onToggle(!isOn)
			}
		}).
		Style(
			s.Width(28),
			s.Height(15),
			s.Padding(0, 1.5),
			s.Radius(7.5),
			s.Align(s.Center),
			s.Justify(justify),
			s.Background(trackBg),
			s.BorderWidth(1),
			s.BorderColor(trackBorder),
			s.Shrink(0),
			s.Cursor(s.CursorPointer),
		).
		Children(func() {
			ui.Box().Style(
				s.Width(10),
				s.Height(10),
				s.Radius(5),
				s.Background(thumbColor),
				s.Shrink(0),
			)
		})
}

// RenderToolkitCollapsibleSection renders a unified Toolkit accordion card:
//   - Left header click target: Chevron + uniform 13x13 Accent vector icon + localized title + live running dot (expands/collapses body).
//   - Right header control: direct On/Off Switch (or quick action pill) isolated from the expand click target.
//   - Optional urgent sub-banner (`urgentAlwaysVisible`) shown even when collapsed (e.g. incoming MyDesk approval prompt).
//   - Detailed configuration body rendered only when expanded.
func RenderToolkitCollapsibleSection(
	app *AppState,
	sectionID string,
	icon *ui.SVG,
	titleFn func() string,
	isLiveFn func() bool,
	rightControl func(),
	urgentAlwaysVisible func(),
	body func(),
) {
	openSig := app.ToolkitSectionSignal(sectionID)

	ui.Dynamic(func() {
		_ = app.Locale.Get()
		filterVal := ""
		if app.TunnelsPanelFilter != nil {
			filterVal = app.TunnelsPanelFilter.Get()
		}
		isOpen := openSig.Get() || filterMatchesToolkitSection(filterVal, sectionID)
		isLive := isLiveFn != nil && isLiveFn()

		bgCol := s.Transparent
		borderCol := s.Transparent
		titleWeight := s.Medium
		if isLive {
			borderCol = s.Palette.Success
			titleWeight = s.Semibold
			if isOpen {
				bgCol = s.Palette.Background
			} else {
				bgCol = s.Palette.Success.Alpha(0.06)
			}
		} else if isOpen {
			bgCol = s.Palette.Background
			borderCol = s.Palette.Border
			titleWeight = s.Semibold
		}

		ui.Column().Style(
			s.Width(s.Fill),
			s.MinWidth(0),
			s.Radius(4),
			s.Background(bgCol),
			s.BorderWidth(1),
			s.BorderColor(borderCol),
		).Children(func() {
			// Collapsed Header Bar (26px — unified with Explorer, Filer & QuickBar row height!):
			// [Chevron + Icon + Title + LiveDot] (click to expand) | [Right Service Switch]
			ui.Row().Style(
				s.Width(s.Fill),
				s.MinWidth(0),
				s.Height(26),
				s.Padding(0, 6, 0, 5),
				s.Gap(5),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Radius(3),
			).Children(func() {
				chev := IconChevronRight
				if isOpen {
					chev = IconChevronDown
				}
				title := titleFn()
				ui.ButtonBase().
					Label(title).
					OnClick(func() {
						curOpen := openSig.Peek()
						if app.TunnelsPanelFilter != nil {
							f := app.TunnelsPanelFilter.Peek()
							if filterMatchesToolkitSection(f, sectionID) {
								curOpen = true
							}
							if f != "all" {
								app.TunnelsPanelFilter.Set("all")
							}
						}
						openSig.Set(!curOpen)
					}).
					Style(
						s.Grow(1),
						s.Basis(0),
						s.MinWidth(0),
						s.Height(24),
						s.Gap(5),
						s.Align(s.Center),
						s.Justify(s.Start),
						s.Radius(3),
						s.Padding(0, 1),
						s.Background(s.Transparent),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Icon(chev).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						if icon != nil {
							ui.Icon(icon).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
						}
						ui.Text(title).Style(
							s.FontSize(11.5),
							s.FontWeight(titleWeight),
							s.TextColor(s.Palette.Text),
							s.SingleLine(true),
							s.Grow(1),
							s.MinWidth(0),
						)
						if isLive {
							ui.Box().Style(
								s.Width(5.5),
								s.Height(5.5),
								s.Radius(3),
								s.Background(s.Palette.Success),
								s.Shrink(0),
							)
						}
					})

				if rightControl != nil {
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(rightControl)
				}
			})

			if urgentAlwaysVisible != nil {
				urgentAlwaysVisible()
			}

			if isOpen && body != nil {
				ui.Column().Style(
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Padding(7, 8),
					s.Gap(6),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(s.Palette.Border),
				).Children(body)
			}
		})
	})
}

// LocalSubnetCIDRSuggestions returns up to 3 active local IPv4 `/24` subnet CIDR presets (e.g. `192.168.1.0/24`)
// so the operator can fill a local subnet in 1 click or edit its third octet to scan an adjacent VLAN.
func LocalSubnetCIDRSuggestions() []string {
	nics := mydesk.ListBindableNetworkInterfaces()
	seen := make(map[string]bool)
	var out []string
	for _, nic := range nics {
		if nic.IsWildcard || nic.IsLoopback || nic.IP == "" {
			continue
		}
		v4 := net.ParseIP(nic.IP).To4()
		if v4 == nil {
			continue
		}
		base24 := fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		if !seen[base24] {
			seen[base24] = true
			out = append(out, base24)
			if len(out) >= 3 {
				break
			}
		}
	}
	return out
}

// OpenNewConnectionForDiscoveredMyDeskPeer opens the unified `New Connection` dialog pre-selected to
// `Graphical Desktop -> MyDesk` and pre-populated with `peer`'s IP, Port, 9-digit Device ID, and Hostname.
func (a *AppState) OpenNewConnectionForDiscoveredMyDeskPeer(peer mydesk.LANPeer) {
	if a == nil || a.DraftState == nil {
		return
	}
	d := a.DraftState
	d.ResetForNewConnection("")
	d.SelectCategory(FamilyVirt)
	d.SelectedDriver.Set("mydesk")
	d.SelectedScheme.Set("mydesk")
	a.ensureMyDeskRelayMgr().NewConnMode.Set(myDeskModeLANDirect)
	d.strSig("mydesk", "relay").Set("")
	d.strSig("mydesk", "relay_token").Set("")
	d.strSig("mydesk", "host").Set(peer.IP)
	if peer.Port > 0 {
		d.strSig("mydesk", "port").Set(strconv.Itoa(peer.Port))
	} else {
		d.strSig("mydesk", "port").Set(strconv.Itoa(mydesk.DefaultDirectPort))
	}
	d.strSig("mydesk", "device_id").Set(peer.DeviceID)
	label := peer.Hostname
	if label == "" {
		label = peer.DeviceID
	}
	if label == "" {
		label = peer.IP
	}
	d.SessionTitle.Set("MyDesk · " + label)
	a.NewConnOpen.Set(true)
}

// RenderToolkitLANScannerBody renders the expanded Subnet / CIDR / IP LAN Discovery body inside `Toolkit` (`Toolkit`).
func RenderToolkitLANScannerBody(app *AppState) {
	if app.MyDeskUI == nil {
		app.MyDeskUI = NewMyDeskUIState()
	}
	u := app.MyDeskUI

	ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
		ui.TextInput(u.LANSubnetTarget).
			Placeholder(app.TP("toolkit.lan_subnet_ph")).
			OnSubmit(func() { app.ScanMyDeskLAN() }).
			Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(1), s.MinWidth(0))

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			if u.LANScanning.Get() {
				ui.Button(app.T("mydesk.lan_scan_stop")).
					Style(s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger), s.FontSize(10.5), s.FontWeight(s.Bold)).
					OnClick(func() {
						app.StopMyDeskLANScan()
					})
				return
			}
			GhostPillButton(app.T("mydesk.lan_scan_btn"), app.TP("mydesk.lan_scan_btn"), true, func() {
				app.ScanMyDeskLAN()
			})
		})
	})

	// Quick Local Broadcast & Active NIC /24 Subnet Preset Chips
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		curSpec := strings.TrimSpace(u.LANSubnetTarget.Get())
		cidrs := LocalSubnetCIDRSuggestions()
		ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			GhostPillButton(app.T("toolkit.lan_local_bcast"), app.TP("toolkit.lan_local_bcast"), curSpec == "", func() {
				u.LANSubnetTarget.Set("")
				app.ScanMyDeskLAN()
			})
			for _, cidr := range cidrs {
				c := cidr
				GhostPillButton(c, c, curSpec == c, func() {
					u.LANSubnetTarget.Set(c)
					app.ScanMyDeskLAN()
				})
			}
		})
	})

	ui.Show(func() bool { return u.LANScanError.Get() != "" }, func() {
		ui.Text(u.LANScanError).
			Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
	})

	ui.Dynamic(func() {
		_ = app.Locale.Get()
		peers := u.DiscoveredLANPeers.Get()
		if len(peers) == 0 {
			ui.Text(app.T("mydesk.lan_empty")).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
			return
		}
		for _, peerItem := range peers {
			p := peerItem
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(5, 7),
				s.Gap(5),
				s.Align(s.Center),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.MinWidth(0),
			).Children(func() {
				ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(1)).Children(func() {
					ui.Text(fmt.Sprintf("%s · %s", p.DeviceID, p.Hostname)).
						Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					ui.Text(fmt.Sprintf("%s (%s, %.1fms)", p.Endpoint(), p.OS, p.RTTMillis)).
						Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})
				GhostPillButton(app.T("toolkit.lan_new_conn_btn"), p.Endpoint(), true, func() {
					app.OpenNewConnectionForDiscoveredMyDeskPeer(p)
				})
			})
		}
	})
}

// RenderNewConnMyDeskDiscoveryHelper renders the 2-mode zero-trust connection helper inside `New Connection -> MyDesk`:
//   - Tab 1 (Default): Connect by Device ID via a selected saved Relay Server (Auth -> Discover on Relay -> Try P2P -> Relay Fallback)
//   - Tab 2: LAN Subnet Broadcast Discovery & Direct IP Connection.
func RenderNewConnMyDeskDiscoveryHelper(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil {
		return
	}
	u := app.MyDeskUI
	if u == nil {
		app.MyDeskUI = NewMyDeskUIState()
		u = app.MyDeskUI
	}
	mgr := app.ensureMyDeskRelayMgr()

	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(9, 11),
		s.Gap(7),
		s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		// 2-Mode Switcher Pills: [Relay + Device ID (P2P First)] | [LAN Scan / Direct IP]
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := mgr.NewConnMode.Get()
			if curMode == "" {
				curMode = myDeskModeRelayID
			}
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
					GhostPillButton(app.T("mydesk.relay.tab_relay_id"), app.TP("mydesk.relay.pipeline_hint"), curMode == myDeskModeRelayID, func() {
						mgr.NewConnMode.Set(myDeskModeRelayID)
						app.SyncSelectedRelayIntoNewConnDraft(d)
					})
					GhostPillButton(app.T("mydesk.relay.tab_lan_direct"), app.TP("conn.mydesk_scan_title"), curMode == myDeskModeLANDirect, func() {
						mgr.NewConnMode.Set(myDeskModeLANDirect)
						d.strSig("mydesk", "relay").Set("")
						d.strSig("mydesk", "relay_token").Set("")
					})
				})
				cnt := len(mgr.Servers.Get())
				mgrLbl := app.T("mydesk.relay.manage_btn")
				if cnt > 0 {
					mgrLbl = fmt.Sprintf("%s (%d)", mgrLbl, cnt)
				}
				GhostPillButton(mgrLbl, app.TP("mydesk.relay.mgr_title"), false, func() {
					app.OpenMyDeskRelayManagerModal()
				})
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := mgr.NewConnMode.Get()
			if curMode == myDeskModeLANDirect {
				renderNewConnMyDeskLANMode(app, u, d)
				return
			}
			renderNewConnMyDeskRelayIDMode(app, mgr, d)
		})
	})
}

func renderNewConnMyDeskRelayIDMode(app *AppState, mgr *MyDeskRelayMgrState, d *NewConnDialogState) {
	servers := mgr.Servers.Get()
	if len(servers) == 0 {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(8, 10),
			s.Gap(6),
			s.Radius(4),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(app.T("mydesk.relay.empty_conn_title")).
				Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			ui.Text(app.T("mydesk.relay.empty_conn_desc")).
				Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
			ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
				GhostPillButton(app.T("mydesk.relay.empty_conn_cta"), app.TP("mydesk.relay.mgr_title"), true, func() {
					app.StartNewMyDeskRelayDraft()
					app.OpenMyDeskRelayManagerModal()
				})
			})
		})
		return
	}

	opts := make([]string, 0, len(servers))
	labels := make(map[string]string, len(servers))
	for _, srv := range servers {
		opts = append(opts, srv.ID)
		labels[srv.ID] = formatRelayOptionLabel(srv)
	}
	selectedSrv, _ := app.ResolveMyDeskRelayByIDOrDefault(mgr.SelectedConnectRelayID.Get())
	if mgr.SelectedConnectRelayID.Peek() != selectedSrv.ID {
		mgr.SelectedConnectRelayID.Set(selectedSrv.ID)
	}
	// Keep draft relay/relay_token aligned with the active relay dropdown choice
	if strings.TrimSpace(d.strSig("mydesk", "relay").Peek()) == "" {
		d.strSig("mydesk", "relay").Set(selectedSrv.Addr)
		d.strSig("mydesk", "relay_token").Set(selectedSrv.Token)
	}

	busyID := mgr.ProbeBusyID.Get()
	resMap := mgr.ProbeResults.Get()
	errMap := mgr.ProbeErrors.Get()
	res, hasRes := resMap[selectedSrv.ID]
	pErr, hasErr := errMap[selectedSrv.ID]

	ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		ui.Text(app.T("mydesk.relay.select_lbl")).
			Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
		ui.SelectNamed(mgr.SelectedConnectRelayID, opts, func(v string) string {
			if l, ok := labels[v]; ok {
				return l
			}
			return v
		}).OnChange(func() {
			app.SelectMyDeskConnectRelay(mgr.SelectedConnectRelayID.Peek())
		}).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))

		GhostPillButton(app.T("mydesk.relay.discover_btn"), selectedSrv.Addr, busyID == selectedSrv.ID, func() {
			typedDev := strings.TrimSpace(d.strSig("mydesk", "device_id").Peek())
			app.ProbeMyDeskRelayServerAsync(selectedSrv.ID, typedDev)
		})
	})

	renderRelayProbeStatusAndDevices(app, selectedSrv, busyID == selectedSrv.ID, res, hasRes, pErr, hasErr, func(devID string) {
		pretty := mydesk.FormatCanonicalDeviceID(devID)
		d.strSig("mydesk", "device_id").Set(pretty)
		d.strSig("mydesk", "host").Set("")
		d.strSig("mydesk", "relay").Set(selectedSrv.Addr)
		d.strSig("mydesk", "relay_token").Set(selectedSrv.Token)
		if strings.TrimSpace(d.SessionTitle.Peek()) == "" {
			d.SessionTitle.Set("MyDesk · " + pretty)
		}
	})

	ui.Text(app.T("mydesk.relay.pipeline_hint")).
		Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
}

func renderNewConnMyDeskLANMode(app *AppState, u *MyDeskUIState, d *NewConnDialogState) {
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
			ui.Icon(IconSearch).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.Text(app.T("conn.mydesk_scan_title")).
				Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
		})
		busy := u.LANScanning.Get()
		lbl := app.T("mydesk.lan_scan_btn")
		if busy {
			lbl = app.T("mydesk.lan_scanning")
		}
		GhostPillButton(lbl, app.TP("mydesk.lan_scan_btn"), !busy, func() {
			app.ScanMyDeskLAN()
		})
	})

	ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		ui.TextInput(u.LANSubnetTarget).
			Placeholder(app.TP("toolkit.lan_subnet_ph")).
			OnSubmit(func() { app.ScanMyDeskLAN() }).
			Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0))
	})

	if errTxt := u.LANScanError.Get(); errTxt != "" {
		ui.Text(errTxt).
			Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
	}

	peers := u.DiscoveredLANPeers.Get()
	if len(peers) == 0 {
		return
	}
	ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		for _, peerItem := range peers {
			p := peerItem
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(5, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(1)).Children(func() {
					ui.Text(fmt.Sprintf("%s · %s", p.DeviceID, p.Hostname)).
						Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					ui.Text(fmt.Sprintf("%s (%s, %.1fms)", p.Endpoint(), p.OS, p.RTTMillis)).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})
				GhostPillButton(app.T("conn.mydesk_fill_btn"), p.Endpoint(), true, func() {
					d.strSig("mydesk", "relay").Set("")
					d.strSig("mydesk", "relay_token").Set("")
					d.strSig("mydesk", "host").Set(p.IP)
					if p.Port > 0 {
						d.strSig("mydesk", "port").Set(strconv.Itoa(p.Port))
					}
					d.strSig("mydesk", "device_id").Set(p.DeviceID)
					if strings.TrimSpace(d.SessionTitle.Peek()) == "" {
						lbl := p.Hostname
						if lbl == "" {
							lbl = p.DeviceID
						}
						d.SessionTitle.Set("MyDesk · " + lbl)
					}
				})
			})
		}
	})
}

// RenderToolkitRelayHubBody renders the standalone Self-Hosted Public NAT Relay Hub (`:21118`) settings inside `Toolkit`.
func RenderToolkitRelayHubBody(app *AppState) {
	if app.MyDeskUI == nil {
		app.MyDeskUI = NewMyDeskUIState()
	}
	u := app.MyDeskUI
	c := ui.Current()
	var cancelHubBindDebounce func()
	ui.OnCleanup(func() {
		if cancelHubBindDebounce != nil {
			cancelHubBindDebounce()
		}
	})

	ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
		ui.TextInput(u.HubBindAddr).
			Placeholder("0.0.0.0:21118").
			OnChange(func() {
				if cancelHubBindDebounce != nil {
					cancelHubBindDebounce()
					cancelHubBindDebounce = nil
				}
				_ = app.SaveVault()
				if u.HubRunning.Peek() && isValidDebouncedBindAddr(u.HubBindAddr.Peek()) {
					cancelHubBindDebounce = c.After(550*time.Millisecond, func() {
						cancelHubBindDebounce = nil
						app.ApplyMyDeskRelayHubBindLive()
					})
				}
			}).
			OnSubmit(func() {
				if cancelHubBindDebounce != nil {
					cancelHubBindDebounce()
					cancelHubBindDebounce = nil
				}
				app.ApplyMyDeskRelayHubBindLive()
			}).
			Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(3), s.Basis(0), s.MinWidth(0))
		PasswordInputWithEye(app, u.HubToken, PasswordInputOptions{
			Placeholder: app.TP("mydesk.relay_token_ph"),
			Font:        "monospace",
			FontSize:    10.5,
			Height:      28,
			OnChange:    func() { app.ApplyMyDeskRelayHubTokenLive() },
			OnSubmit:    func() { app.ApplyMyDeskRelayHubTokenLive() },
			OuterStyle:  []s.Attr{s.Grow(2), s.Basis(0), s.MinWidth(0)},
		})
	})

	ui.Show(u.HubRunning, func() {
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(u.HubStatsBadge).
				Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Success), s.SingleLine(true), s.Width(s.Fill))
			ui.Row().Style(s.Gap(4), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("mydesk.hub_use_local"), app.TP("mydesk.hub_use_local"), false, func() {
					localAddr := normalizeLoopbackTarget(u.HubListenAddr.Peek())
					localTok := u.HubToken.Peek()
					if srv, err := app.AddOrSaveMyDeskRelayServer("Local Hub", localAddr, localTok); err == nil {
						app.UseMyDeskRelayForLocalHost(srv.ID)
					} else {
						u.RelayAddr.Set(localAddr)
						u.RelayToken.Set(localTok)
						_ = app.SaveVault()
					}
				})
			})
		})
	})
}
