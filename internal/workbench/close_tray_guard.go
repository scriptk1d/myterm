/**
 * @file close_tray_guard.go
 * @brief Active remote connection close-interception guard, live remote activity detector,
 *        and cross-platform System Tray (`mygo.Tray`) background execution manager.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/appicon"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/xferqueue"
)

// TrayHandle abstracts a live OS system tray icon so unit tests can inspect tray lifecycle headlessly.
type TrayHandle interface {
	SetToolTip(tip string)
	SetVisible(visible bool)
	Destroy()
}

type nativeMyGoTrayAdapter struct {
	tray *mygo.Tray
}

func (n *nativeMyGoTrayAdapter) SetToolTip(tip string) {
	if n != nil && n.tray != nil {
		n.tray.SetToolTip(tip)
	}
}

func (n *nativeMyGoTrayAdapter) SetVisible(visible bool) {
	if n != nil && n.tray != nil {
		n.tray.SetVisible(visible)
	}
}

func (n *nativeMyGoTrayAdapter) Destroy() {
	if n != nil && n.tray != nil {
		n.tray.Destroy()
	}
}

// CloseGuardUIState holds reactive signals and system tray state for the active-connection close confirmation modal.
type CloseGuardUIState struct {
	Open            *ui.Signal[bool]
	ActiveCount     *ui.Signal[int]
	SummaryItems    *ui.Signal[[]string]
	HasMyDeskHost   *ui.Signal[bool]
	HasMyDeskWinSvc *ui.Signal[bool]
	InTray          *ui.Signal[bool]
}

// NewCloseGuardUIState initializes close-confirmation and background-tray UI state.
func NewCloseGuardUIState() *CloseGuardUIState {
	return &CloseGuardUIState{
		Open:            ui.NewSignal(false),
		ActiveCount:     ui.NewSignal(0),
		SummaryItems:    ui.NewSignalFunc([]string{}, nil),
		HasMyDeskHost:   ui.NewSignal(false),
		HasMyDeskWinSvc: ui.NewSignal(false),
		InTray:          ui.NewSignal(false),
	}
}

// RemoteActivitySummary aggregates all currently active remote protocol sessions, hosted desktop/web shares,
// active port tunnels, and running file transfers that would be disrupted by quitting the application.
type RemoteActivitySummary struct {
	ActiveCount     int
	Items           []string
	HasMyDeskHost   bool
	HasMyDeskWinSvc bool
}

// HasActive reports whether at least one remote connection, tunnel, hosted share, or transfer is currently active.
func (r RemoteActivitySummary) HasActive() bool {
	return r.ActiveCount > 0
}

// ActiveRemoteActivitySummary inspects all open tabs, tunnels, hosted services, and transfer queues
// to determine whether closing the application requires user confirmation.
func (a *AppState) ActiveRemoteActivitySummary() RemoteActivitySummary {
	var sum RemoteActivitySummary
	if a == nil {
		return sum
	}
	add := func(label string) {
		sum.ActiveCount++
		sum.Items = append(sum.Items, label)
	}

	// 1. Open remote protocol tabs (SSH, SFTP, RDP, VNC, MyDesk, Telnet, TCP/UDP, Serial, S3)
	for _, tab := range a.Tabs.Peek() {
		if tab == nil || tab.IsLocalTerm || tab.Kind != TabKindSession {
			continue
		}
		if tab.Disconnected != nil && tab.Disconnected.Peek() {
			continue
		}
		connecting := tab.Connecting != nil && tab.Connecting.Peek()
		sess := tab.Session()
		active := connecting
		if sess != nil {
			st := sess.State()
			if st == protocol.StateConnected || st == protocol.StateConnecting {
				active = true
			}
		}
		if !active {
			continue
		}
		scheme := strings.ToUpper(ExtractURIScheme(tab.RawURI))
		if scheme == "" && sess != nil {
			scheme = strings.ToUpper(sess.Protocol())
		}
		if scheme == "" {
			scheme = "REMOTE"
		}
		title := strings.TrimSpace(a.CompactTabLabel(tab))
		if title == "" {
			title = a.DisplayURIPeek(tab.RawURI)
		}
		fwds := 0
		if tab.ForwardsList != nil {
			fwds = len(tab.ForwardsList.Peek())
		}
		if fwds > 0 {
			add(fmt.Sprintf("[%s] %s (+%d port forwards)", scheme, title, fwds))
		} else {
			add(fmt.Sprintf("[%s] %s", scheme, title))
		}
	}

	// 2. Hosted MyDesk Remote Control Server (in-process OR Windows LocalSystem Service) & Public Relay Hub
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		hSnap := a.MyDeskHost.Snapshot()
		sum.HasMyDeskHost = true
		add(fmt.Sprintf("[MyDesk Host] %s (%d viewers)", hSnap.ListenAddr, hSnap.ActiveViewers))
	}
	if runtime.GOOS == "windows" || a.WinServiceOps != nil {
		st := a.RefreshMyDeskWindowsServiceStatus()
		if st.Running {
			sum.HasMyDeskWinSvc = true
			add("[MyDesk Service] LocalSystem (myterm-mydesk-svc)")
		}
	} else if a.MyDeskUI != nil && a.MyDeskUI.WinServiceRunning.Peek() {
		sum.HasMyDeskWinSvc = true
		add("[MyDesk Service] LocalSystem (myterm-mydesk-svc)")
	}
	if a.MyDeskRelay != nil && a.MyDeskRelay.IsRunning() {
		add("[MyDesk Relay] Public NAT Relay Hub")
	}

	// 3. Active MyDesk Public TCP/UDP Port Penetration Tunnels
	if a.PortTunnelMgr != nil {
		for _, pt := range a.PortTunnelMgr.Snapshots() {
			if pt.Status == "running" || pt.Status == "connecting" {
				name := strings.TrimSpace(pt.Name)
				if name == "" {
					name = pt.LocalTarget
				}
				add(fmt.Sprintf("[Port Tunnel] %s (%s -> %s)", name, strings.ToUpper(pt.Protocol), pt.LocalTarget))
			}
		}
	}

	// 4. Active Cloudflare Tunnels (`cloudflared`)
	if a.CFTunnelMgr != nil {
		for _, ct := range a.CFTunnelMgr.Snapshots() {
			if ct.Status != "stopped" && ct.Status != "error" && ct.Status != "" {
				name := strings.TrimSpace(ct.Name)
				if name == "" {
					name = ct.OriginURL
				}
				add(fmt.Sprintf("[Cloudflare Tunnel] %s (%s)", name, ct.Status))
			}
		}
	}

	// 5. Multi-hop Relay Pipes & Tab Bridges
	if a.RelayMgr != nil {
		for _, rp := range a.RelayMgr.Snapshots() {
			if rp.State != relay.StateStopped && rp.State != "" {
				name := strings.TrimSpace(rp.Name)
				if name == "" {
					name = rp.LeftURI + " <-> " + rp.RightURI
				}
				add(fmt.Sprintf("[Relay] %s", name))
			}
		}
	}
	if a.TabBridgeSnaps != nil {
		for _, tb := range a.TabBridgeSnaps.Peek() {
			add(fmt.Sprintf("[Bridge] %s <-> %s", tb.LeftTitle, tb.RightTitle))
		}
	}

	// 6. Hosted Screen/File Web Shares, Embedded VNC, and TFTP Server
	if a.VNCServer != nil && a.VNCServer.Running() {
		add(fmt.Sprintf("[VNC Server] %s (%d clients)", a.VNCServer.Addr(), a.VNCServer.ClientCount()))
	}
	if a.WebStreamer != nil && a.WebStreamer.IsRunning() {
		add("[Web Screen Share] Live HTTP/MJPEG stream")
	}
	if a.HTTPFileServer != nil && a.HTTPFileServer.IsRunning() {
		add("[HTTP File Share] Temporary file server")
	}
	if a.TFTPServer != nil && a.TFTPServer.IsRunning() {
		add("[TFTP Server] Active listener")
	}
	if a.IsRsyncDaemonRunning() {
		add("[Rsync Server] " + a.RsyncDaemonListenSummary())
	}
	if wgSum := a.WireGuardActiveSummary(); wgSum != "" {
		add("[WireGuard] " + wgSum)
	}

	// 7. Running or Queued File Transfers
	if a.XferQueue != nil {
		runningXfers := 0
		for _, ts := range a.XferQueue.Snapshots() {
			if ts.State == xferqueue.StateRunning || ts.State == xferqueue.StateQueued {
				runningXfers++
			}
		}
		if runningXfers > 0 {
			add(fmt.Sprintf("[File Transfer] %d active transfer(s)", runningXfers))
		}
	}

	return sum
}

// ForceQuitConfirmed reports whether the user has explicitly confirmed disconnecting all sessions and exiting.
func (a *AppState) ForceQuitConfirmed() bool {
	if a == nil {
		return true
	}
	return a.confirmForceQuit.Load()
}

// RequestApplicationClose evaluates active remote connections when the user clicks Close (`x`) or presses `Alt+F4`.
// Returns `true` when no remote sessions are active (or force-quit was already confirmed) so the window closes immediately;
// returns `false` and opens `CloseGuardUI` when active remote connections are running.
func (a *AppState) RequestApplicationClose() bool {
	if a == nil {
		return true
	}
	if a.IsLockedAgainstQuit() {
		a.NotifyQuitBlockedWhileLocked()
		return false
	}
	if a.confirmForceQuit.Load() {
		return true
	}
	sum := a.ActiveRemoteActivitySummary()
	if !sum.HasActive() {
		a.confirmForceQuit.Store(true)
		a.DestroySystemTray()
		if a.OnQuitConfirmedHook != nil {
			a.OnQuitConfirmedHook()
		}
		return true
	}

	// Restore window visibility if close was triggered while hidden/minimized, then present the Close Guard modal
	a.RestoreFromSystemTray()
	if a.CloseGuardUI == nil {
		a.CloseGuardUI = NewCloseGuardUIState()
	}
	a.CloseGuardUI.ActiveCount.Set(sum.ActiveCount)
	a.CloseGuardUI.SummaryItems.Set(sum.Items)
	a.CloseGuardUI.HasMyDeskHost.Set(sum.HasMyDeskHost)
	a.CloseGuardUI.HasMyDeskWinSvc.Set(sum.HasMyDeskWinSvc)
	a.CloseGuardUI.Open.Set(true)
	return false
}

// TriggerTitleBarClose handles clicks on the custom frameless titlebar Close (`x`) button.
func (a *AppState) TriggerTitleBarClose() {
	if a == nil {
		return
	}
	if !a.RequestApplicationClose() {
		return
	}
	if w := a.Window(); w != nil {
		w.Close()
	}
	if mygo.App.IsReady() {
		mygo.App.Quit()
	}
}

func (a *AppState) buildNativeTrayMenu(activeCount int) *mygo.Menu {
	statusLabel := fmt.Sprintf(a.TP("tray.active_status_fmt"), activeCount)
	return mygo.NewMenu([]*mygo.MenuItem{
		{
			ID:    "tray-show",
			Label: a.TP("tray.show_window"),
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				a.PostUI(func() {
					a.RestoreFromSystemTray()
				})
			},
		},
		{
			ID:       "tray-status",
			Label:    statusLabel,
			Disabled: true,
		},
		mygo.Separator(),
		func() *mygo.MenuItem {
			if a.IsLockedAgainstQuit() {
				return &mygo.MenuItem{
					ID:    "tray-quit-locked",
					Label: a.TP("lock.tray_quit_locked"),
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						a.PostUI(func() {
							a.NotifyQuitBlockedWhileLocked()
						})
					},
				}
			}
			return &mygo.MenuItem{
				ID:    "tray-quit",
				Label: a.TP("tray.disconnect_quit"),
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
					a.PostUI(func() {
						a.ConfirmDisconnectAndQuit()
					})
				},
			}
		}(),
	})
}

// RefreshSystemTrayMenu rebuilds the active OS system tray menu when workspace lock state changes.
func (a *AppState) RefreshSystemTrayMenu() {
	if a == nil {
		return
	}
	a.trayMu.Lock()
	nativeTray := a.nativeTray
	a.trayMu.Unlock()
	if nativeTray != nil {
		sum := a.ActiveRemoteActivitySummary()
		nativeTray.SetMenu(a.buildNativeTrayMenu(sum.ActiveCount))
	}
}

// EnsureSystemTray creates or updates the native OS notification-area / menu-bar tray icon.
func (a *AppState) EnsureSystemTray(activeCount int) error {
	if a == nil {
		return nil
	}
	tip := fmt.Sprintf("myterm - %s", fmt.Sprintf(a.TP("tray.active_status_fmt"), activeCount))

	a.trayMu.Lock()
	existing := a.trayHandle
	nativeTray := a.nativeTray
	hook := a.TrayFactoryHook
	a.trayMu.Unlock()

	if existing != nil {
		existing.SetToolTip(tip)
		existing.SetVisible(true)
		if nativeTray != nil {
			nativeTray.SetMenu(a.buildNativeTrayMenu(activeCount))
		}
		return nil
	}

	if hook != nil {
		th, err := hook(tip)
		if err != nil {
			return err
		}
		a.trayMu.Lock()
		a.trayHandle = th
		a.trayMu.Unlock()
		return nil
	}

	t, err := mygo.NewTray(mygo.TrayOptions{
		ID:      "myterm-main-tray",
		Icon:    appicon.PNG64(),
		ToolTip: tip,
		Menu:    a.buildNativeTrayMenu(activeCount),
	})
	if err != nil {
		return err
	}
	t.OnClick(func() {
		a.PostUI(func() {
			a.RestoreFromSystemTray()
		})
	})
	t.OnRightClick(func() {
		t.PopUpMenu()
	})
	a.trayMu.Lock()
	a.nativeTray = t
	a.trayHandle = &nativeMyGoTrayAdapter{tray: t}
	a.trayMu.Unlock()
	return nil
}

// DestroySystemTray removes the OS system tray icon on clean application exit.
func (a *AppState) DestroySystemTray() {
	if a == nil {
		return
	}
	a.trayMu.Lock()
	th := a.trayHandle
	a.trayHandle = nil
	a.nativeTray = nil
	a.trayMu.Unlock()
	if th != nil {
		th.Destroy()
	}
}

// MinimizeToSystemTray hides the main window into the OS system tray while keeping all remote sessions,
// tunnels, and transfers alive in the background. Falls back to taskbar minimize if OS tray creation fails.
func (a *AppState) MinimizeToSystemTray() {
	if a == nil {
		return
	}
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.Open.Set(false)
	}
	sum := a.ActiveRemoteActivitySummary()
	err := a.EnsureSystemTray(sum.ActiveCount)
	win := a.Window()
	if err != nil {
		if win != nil {
			win.Minimize()
		}
		a.StatusBanner.Set(a.TP("tray.fallback_min_banner"))
		return
	}
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.InTray.Set(true)
	}
	if win != nil {
		if runtime.GOOS != "darwin" {
			win.SetSkipTaskbar(true)
		}
		win.Hide()
	}
	a.StatusBanner.Set(a.TP("tray.minimized_banner"))
}

// RestoreFromSystemTray brings the main myterm window back from the system tray and focuses it.
func (a *AppState) RestoreFromSystemTray() {
	if a == nil {
		return
	}
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.InTray.Set(false)
	}
	if win := a.Window(); win != nil {
		if runtime.GOOS != "darwin" {
			win.SetSkipTaskbar(false)
		}
		win.Show()
		win.Restore()
		win.Focus()
	}
}

// ShutdownAllRemoteServicesAndSessions cleanly persists the vault, destroys any system tray icon,
// and tears down all remote sessions, hosted shares, tunnels, and relays without blocking the Main UI Thread.
func (a *AppState) ShutdownAllRemoteServicesAndSessions() {
	if a == nil {
		return
	}
	a.shutdownOnce.Do(func() {
		_ = a.SaveVault()
		a.CloseRelayLivenessMonitor()
		a.StopAllTabBridges()
		if a.MyDeskUI != nil {
			a.MyDeskUI.stopPollLoop()
			a.RunOnUI(func() {
				a.MyDeskUI.Running.Set(false)
				a.MyDeskUI.HubRunning.Set(false)
			})
		}
		for _, tab := range a.Tabs.Peek() {
			if tab != nil {
				tab.Shutdown()
			}
		}
		a.DestroySystemTray()

		if a.HTTPFileShareUI != nil {
			a.HTTPFileShareUI.stopPollLoop()
		}
		if a.PortTunnelUI != nil {
			a.PortTunnelUI.stopPollLoop()
		}
		var wsCap interface{ Close() }
		if a.WebShareUI != nil && a.WebShareUI.capturer != nil {
			wsCap = a.WebShareUI.capturer
		}
		a.RunOnUI(func() {
			if a.HTTPFileShareUI != nil {
				a.HTTPFileShareUI.Running.Set(false)
				a.HTTPFileShareUI.ShareURL.Set("")
				a.HTTPFileShareUI.StatsBadge.Set("")
			}
			if a.WebShareUI != nil {
				a.WebShareUI.Authorizing.Set(false)
				a.WebShareUI.Running.Set(false)
				a.WebShareUI.Paused.Set(false)
				a.WebShareUI.ShareURL.Set("")
				a.WebShareUI.ViewerBadge.Set("")
				a.WebShareUI.Status.Set("")
			}
			if a.PortTunnelUI != nil {
				a.PortTunnelUI.Snapshots.Set(nil)
			}
		})

		relayMgr := a.RelayMgr
		tftpSrv := a.TFTPServer
		httpSrv := a.HTTPFileServer
		webStreamer := a.WebStreamer
		tunnelMgr := a.PortTunnelMgr
		vncSrv := a.VNCServer
		mdHost := a.MyDeskHost
		mdRelay := a.MyDeskRelay
		cfMgr := a.CFTunnelMgr
		if a.OnQuitConfirmedHook == nil {
			a.cancelLifecycle()
		}
		stopServices := func() {
			a.StopLocalAgentSocketServer()
			a.StopRsyncDaemonServer()
			a.StopAllWireGuardServices()
			if wsCap != nil {
				wsCap.Close()
			}
			if relayMgr != nil {
				relayMgr.StopAll()
			}
			if tftpSrv != nil {
				tftpSrv.Stop()
			}
			if webStreamer != nil {
				webStreamer.Stop()
			}
			if httpSrv != nil {
				httpSrv.Stop()
			}
			if mdHost != nil {
				mdHost.Stop()
			}
			if mdRelay != nil {
				mdRelay.Stop()
			}
			if tunnelMgr != nil {
				tunnelMgr.StopAll()
			}
			if cfMgr != nil {
				cfMgr.StopAll()
			}
			if vncSrv != nil {
				vncSrv.Stop()
			}
		}
		cleanRegs := a.OnQuitConfirmedHook == nil
		if a.IsUIThread() {
			go func() {
				stopServices()
				if cleanRegs {
					CleanupAppScopedRegistries(a)
				}
			}()
			return
		}
		done := make(chan struct{})
		var doneOnce sync.Once
		go func() {
			defer doneOnce.Do(func() { close(done) })
			stopServices()
		}()
		select {
		case <-done:
		case <-time.After(150 * time.Millisecond):
		}
		if cleanRegs {
			CleanupAppScopedRegistries(a)
		}
	})
}

// ConfirmDisconnectAndQuit disconnects all active remote sessions, tunnels, shares (including stopping the MyDesk
// Windows LocalSystem Service if running when explicitly asked to stop & quit) and exits myterm cleanly.
func (a *AppState) ConfirmDisconnectAndQuit() {
	if a == nil {
		return
	}
	if a.IsLockedAgainstQuit() {
		a.NotifyQuitBlockedWhileLocked()
		return
	}
	if a.MyDeskUI != nil && a.MyDeskUI.WinServiceRunning.Peek() {
		_ = a.stopMyDeskWinService()
		a.MyDeskUI.WinServiceRunning.Set(false)
	}
	a.confirmForceQuit.Store(true)
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.Open.Set(false)
		a.CloseGuardUI.InTray.Set(false)
	}
	a.ShutdownAllRemoteServicesAndSessions()
	if a.OnQuitConfirmedHook != nil {
		a.OnQuitConfirmedHook()
	}
	if w := a.Window(); w != nil {
		w.Close()
	}
	if mygo.App.IsReady() {
		mygo.App.Quit()
	}
}

// ConfirmKeepServiceRunningAndQuit closes the myterm GUI window and exits the UI process while keeping the
// independent Windows `LocalSystem` MyDesk Service (`myterm-mydesk-svc`) running in the background.
func (a *AppState) ConfirmKeepServiceRunningAndQuit() {
	if a == nil {
		return
	}
	if a.IsLockedAgainstQuit() {
		a.NotifyQuitBlockedWhileLocked()
		return
	}
	a.confirmForceQuit.Store(true)
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.Open.Set(false)
		a.CloseGuardUI.InTray.Set(false)
	}
	a.ShutdownAllRemoteServicesAndSessions()
	if a.OnQuitConfirmedHook != nil {
		a.OnQuitConfirmedHook()
	}
	if w := a.Window(); w != nil {
		w.Close()
	}
	if mygo.App.IsReady() {
		mygo.App.Quit()
	}
}

// RenderCloseGuardDialog renders the active-connection close confirmation dialog (`Run in System Tray` / `Disconnect All & Quit` / `Cancel`).
func RenderCloseGuardDialog(app *AppState) {
	if app == nil || app.CloseGuardUI == nil {
		return
	}
	cg := app.CloseGuardUI
	ui.DialogBase(cg.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(s.RGBA(0, 0, 0, 0.60)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "close.guard_title", 640, 0)
		panel.OnKey(func(ke ui.KeyEvent) bool {
			if ke.Key == ui.KeyEscape {
				cg.Open.Set(false)
				return true
			}
			return false
		}).Style(s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.40)}))

		ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
			// 1. Header Row
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(IconServer).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Warning), s.Shrink(0))
					ui.Text(func() string { return app.T("close.guard_title") }).Style(
						s.FontSize(14),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Text),
						s.SingleLine(true),
					)
					ui.Dynamic(func() {
						cnt := cg.ActiveCount.Get()
						if cnt > 0 {
							ui.Box().Style(
								s.Padding(1, 7),
								s.Radius(99),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Warning),
								s.Shrink(0),
							).Children(func() {
								ui.Text(fmt.Sprintf("%d", cnt)).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.FontWeight(s.Bold),
									s.TextColor(s.Palette.Warning),
								)
							})
						}
					})
				})
				RenderStudioHeaderRightControls(app, "close.guard_title", 640, 0, app.TP("close.btn_cancel"), func() {
					cg.Open.Set(false)
				})
			})

			// 2. Concise Explanation (customized when MyDesk Remote Control service is running!)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				desc := app.T("close.guard_desc")
				if cg.HasMyDeskWinSvc.Get() {
					desc = app.T("close.mydesk_winsvc_desc")
				} else if cg.HasMyDeskHost.Get() {
					desc = app.T("close.mydesk_host_desc")
				}
				ui.Text(desc).Style(
					s.FontSize(11.5),
					s.TextColor(s.Palette.TextMuted),
					s.Width(s.Fill),
				)
			})

			// 3. Active Remote Connections & Tunnels Summary Box
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(5),
				s.Radius(6),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return app.T("close.guard_active_hdr") }).Style(
					s.FontSize(10.5),
					s.FontWeight(s.Semibold),
					s.TextColor(s.Palette.Accent),
				)
				ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(140), s.PaddingRight(10)).Children(func() {
					ui.Dynamic(func() {
						items := cg.SummaryItems.Get()
						ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
							limit := min(len(items), 6)
							for i := 0; i < limit; i++ {
								itemText := items[i]
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
									ui.Box().Style(s.Width(6), s.Height(6), s.Radius(99), s.Background(s.Palette.Success), s.Shrink(0))
									ui.Text(itemText).Style(
										s.Font("monospace"),
										s.FontSize(11),
										s.TextColor(s.Palette.Text),
										s.SingleLine(true),
									)
								})
							}
							if len(items) > limit {
								ui.Text(fmt.Sprintf(app.T("close.guard_more_fmt"), len(items)-limit)).Style(
									s.FontSize(10.5),
									s.TextColor(s.Palette.TextMuted),
								)
							}
						})
					})
				})
			})

			ui.Divider()

			// 4. Action Buttons: Single-Row Layout (Cancel on Left | Primary Exit/Tray Actions on Right)
			ui.Row().Style(
				s.Width(s.Fill),
				s.Justify(s.SpaceBetween),
				s.Align(s.Center),
				s.Wrap(false),
				s.Gap(10),
			).Children(func() {
				ui.ButtonBase().
					Label("Cancel Close").
					OnClick(func() {
						cg.Open.Set(false)
					}).
					Style(
						s.Height(28),
						s.Padding(0, 12),
						s.Radius(5),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.TextColor(s.Palette.Text),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Text(func() string { return app.T("close.btn_cancel") }).Style(s.FontSize(11.5), s.SingleLine(true))
					})

				ui.Row().Style(s.Align(s.Center), s.Justify(s.End), s.Wrap(false), s.Gap(8), s.Shrink(0)).Children(func() {
					ui.ButtonBase().
						Label("Disconnect All and Quit").
						OnClick(func() {
							app.ConfirmDisconnectAndQuit()
						}).
						Style(
							s.Height(28),
							s.Padding(0, 12),
							s.Radius(5),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Hex("#dc2626")),
							s.TextColor(s.RGB(255, 255, 255)),
							s.Hover(s.Background(s.Hex("#b91c1c"))),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
								ui.Icon(IconClose).Style(s.Width(11.5), s.Height(11.5))
								ui.Text(func() string {
									if cg.HasMyDeskWinSvc.Get() || cg.HasMyDeskHost.Get() {
										return app.T("close.btn_stop_svc_quit")
									}
									return app.T("close.btn_disconnect_quit")
								}).Style(
									s.FontSize(11.5),
									s.FontWeight(s.Semibold),
									s.SingleLine(true),
								)
							})
						})

					ui.Show(func() bool { return cg.HasMyDeskWinSvc.Get() }, func() {
						ui.ButtonBase().
							Label("Keep Service Running and Quit").
							OnClick(func() {
								app.ConfirmKeepServiceRunningAndQuit()
							}).
							Style(
								s.Height(28),
								s.Padding(0, 14),
								s.Radius(5),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Background(s.Palette.Success),
								s.TextColor(s.RGB(255, 255, 255)),
								s.Hover(s.Opacity(0.92)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
									ui.Icon(IconShield).Style(s.Width(11.5), s.Height(11.5))
									ui.Text(func() string { return app.T("close.btn_keep_svc_quit") }).Style(
										s.FontSize(11.5),
										s.FontWeight(s.Semibold),
										s.SingleLine(true),
									)
								})
							})
					})

					ui.ButtonBase().
						Label("Run in System Tray").
						OnClick(func() {
							app.MinimizeToSystemTray()
						}).
						Style(
							s.Height(28),
							s.Padding(0, 14),
							s.Radius(5),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Palette.Accent),
							s.TextColor(s.RGB(255, 255, 255)),
							s.Hover(s.Opacity(0.92)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
								ui.Icon(IconWinMinimize).Style(s.Width(11.5), s.Height(11.5))
								ui.Text(func() string {
									if cg.HasMyDeskHost.Get() && !cg.HasMyDeskWinSvc.Get() {
										return app.T("close.btn_keep_in_tray")
									}
									return app.T("close.btn_tray")
								}).Style(
									s.FontSize(11.5),
									s.FontWeight(s.Semibold),
									s.SingleLine(true),
								)
							})
						})
				})
			})
		})
	})
}
