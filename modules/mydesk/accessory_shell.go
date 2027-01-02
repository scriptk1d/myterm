// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/appicon"
	md "myterm/pkg/mydesk"
	"myterm/pkg/workbench"
)

// accessoryIndicatorDriver hosts a minimal menu-bar / system-tray status item (`NSStatusItem` on macOS under
// `ActivationPolicyAccessory`, `StatusNotifierItem` on Linux X11/Wayland) and a compact floating topmost
// approval/status pill window without ever creating the Workbench main window or `workbench.AppState`.
type accessoryIndicatorDriver struct {
	brandTitle string

	mu      sync.Mutex
	core    *md.ServiceCore
	tray    *mygo.Tray
	pillWin *mygo.Window
	uiCtx   *ui.Context
	ready   atomic.Bool
	closed  atomic.Bool

	titleSig   *ui.Signal[string]
	peerSig    *ui.Signal[string]
	hasReqSig  *ui.Signal[bool]
	hasViewSig *ui.Signal[bool]
	reqIDSig   *ui.Signal[uint64]
}

func newAccessoryIndicatorDriver(brandTitle string) *accessoryIndicatorDriver {
	if strings.TrimSpace(brandTitle) == "" {
		brandTitle = "myterm"
	}
	return &accessoryIndicatorDriver{
		brandTitle: strings.TrimSpace(brandTitle),
		titleSig:   ui.NewSignal("MyDesk Background Active"),
		peerSig:    ui.NewSignal(""),
		hasReqSig:  ui.NewSignal(false),
		hasViewSig: ui.NewSignal(false),
		reqIDSig:   ui.NewSignal[uint64](0),
	}
}

func (d *accessoryIndicatorDriver) BackendName() string {
	if runtime.GOOS == "darwin" {
		return "macos-nsstatusitem-accessory"
	}
	return "linux-topmost-indicator"
}

func (d *accessoryIndicatorDriver) ApprovalSurfaceAvailable() bool {
	return !d.closed.Load()
}

func (d *accessoryIndicatorDriver) NotifyStateChanged() {
	if !d.ready.Load() || d.closed.Load() {
		return
	}
	mygo.RunOnMain(func() {
		d.syncUIOnMain()
	})
}

func (d *accessoryIndicatorDriver) Close() {
	if !d.closed.CompareAndSwap(false, true) {
		return
	}
	if !d.ready.Load() {
		return
	}
	mygo.RunOnMain(func() {
		d.mu.Lock()
		pw := d.pillWin
		d.pillWin = nil
		tr := d.tray
		d.tray = nil
		d.mu.Unlock()
		if pw != nil {
			pw.Close()
		}
		if tr != nil {
			tr.SetVisible(false)
		}
	})
}

func (d *accessoryIndicatorDriver) RunForegroundLoop(ctx context.Context, core *md.ServiceCore, onReady func()) error {
	d.mu.Lock()
	d.core = core
	d.mu.Unlock()

	if runtime.GOOS == "darwin" {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	// Closing the transient floating approval/status pill must never quit the independent background host.
	mygo.App.OnWindowAllClosed(func() {})

	mygo.App.WhenReady(func() {
		appicon.BootstrapAppIcon()
		d.ready.Store(true)
		d.initTrayOnMain()
		d.syncUIOnMain()
		if onReady != nil {
			onReady()
		}
		go func() {
			ticker := time.NewTicker(750 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					mygo.RunOnMain(func() {
						d.Close()
						mygo.App.Quit()
					})
					return
				case <-ticker.C:
					if d.closed.Load() {
						return
					}
					mygo.RunOnMain(func() {
						d.syncUIOnMain()
					})
				}
			}
		}()
	})

	err := mygo.App.Run()
	if err != nil && runtime.GOOS == "linux" && (strings.Contains(err.Error(), "libgtk-4") || strings.Contains(err.Error(), "GTK 4")) {
		return md.RunPureX11SessionIndicatorLoop(ctx, core, onReady)
	}
	return err
}

func (d *accessoryIndicatorDriver) initTrayOnMain() {
	tr, err := mygo.NewTray(mygo.TrayOptions{
		ID:      "mydesk-background-tray",
		Icon:    appicon.PNG64(),
		ToolTip: d.brandTitle + " MyDesk Background Service",
		Menu:    d.buildTrayMenuOnMain(),
	})
	if err != nil {
		return
	}
	tr.OnClick(func() { tr.PopUpMenu() })
	tr.OnRightClick(func() { tr.PopUpMenu() })
	d.mu.Lock()
	d.tray = tr
	d.mu.Unlock()
}

func (d *accessoryIndicatorDriver) buildTrayMenuOnMain() *mygo.Menu {
	d.mu.Lock()
	core := d.core
	d.mu.Unlock()

	statusLabel := "MyDesk: Stopped"
	isRunning := false
	hasViewers := false
	if core != nil {
		st := core.Status()
		switch st.Phase {
		case "running":
			isRunning = true
			if st.ActiveViewers > 0 {
				hasViewers = true
				statusLabel = fmt.Sprintf("MyDesk: Active (%d connected)", st.ActiveViewers)
			} else {
				statusLabel = "MyDesk: Ready (" + st.DeviceID + ")"
			}
		case "authorizing", "starting":
			isRunning = true
			statusLabel = "MyDesk: Waiting for Authorization"
		case "blocked":
			isRunning = true
			statusLabel = "MyDesk: Paused (" + st.ReasonCode + ")"
		}
	}

	items := []*mygo.MenuItem{
		{ID: "md-status", Label: statusLabel, Disabled: true},
		mygo.Separator(),
	}
	if isRunning {
		if hasViewers {
			items = append(items, &mygo.MenuItem{
				ID:    "md-disconnect",
				Label: "Disconnect Remote Sessions",
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
					if core != nil && core.Host() != nil {
						core.Host().DisconnectAllViewers()
						d.NotifyStateChanged()
					}
				},
			})
		}
		items = append(items, &mygo.MenuItem{
			ID:    "md-stop",
			Label: "Stop Remote Control",
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				if core != nil {
					go func() { _, _ = core.Stop(context.Background()) }()
				}
			},
		})
	} else {
		items = append(items, &mygo.MenuItem{
			ID:    "md-start",
			Label: "Start Remote Control",
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				if core != nil {
					go func() { _, _ = core.Start(context.Background(), 30*time.Second, "") }()
				}
			},
		})
	}
	items = append(items,
		mygo.Separator(),
		&mygo.MenuItem{
			ID:    "md-quit",
			Label: "Quit Background Service",
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				go func() {
					if core != nil {
						_ = core.Shutdown(context.Background())
					}
					mygo.RunOnMain(func() { mygo.App.Quit() })
				}()
			},
		},
	)
	return mygo.NewMenu(items)
}

func (d *accessoryIndicatorDriver) syncUIOnMain() {
	if d.closed.Load() {
		return
	}
	d.mu.Lock()
	core := d.core
	tr := d.tray
	pw := d.pillWin
	d.mu.Unlock()

	if tr != nil {
		tr.SetMenu(d.buildTrayMenuOnMain())
	}
	if core == nil || core.Host() == nil {
		return
	}
	st := core.Status()
	srv := core.Host()
	pend := srv.PendingApprovals()
	viewers := srv.Viewers()

	// Show floating topmost pill whenever:
	// 1. An incoming viewer approval request is pending, OR
	// 2. One or more remote viewers are connected, OR
	// 3. On Linux desktops (e.g. vanilla GNOME Shell where D-Bus StatusNotifierItem succeeds even though no tray
	//    host is rendered) or when no system tray is available while the background host is actively listening/blocked.
	needPill := (st.Phase == "running" || st.Phase == "blocked") &&
		(len(pend) > 0 || len(viewers) > 0 || runtime.GOOS == "linux" || tr == nil)

	if !needPill {
		if pw != nil {
			d.mu.Lock()
			d.pillWin = nil
			d.mu.Unlock()
			pw.Close()
		}
		return
	}

	if len(pend) > 0 {
		req := pend[0]
		d.titleSig.Set("Incoming Remote Request")
		peer := strings.TrimSpace(req.ClientName)
		if req.RemoteEndpoint != "" {
			peer = peer + " (" + req.RemoteEndpoint + ")"
		}
		d.peerSig.Set(strings.TrimSpace(peer))
		d.reqIDSig.Set(req.ID)
		d.hasReqSig.Set(true)
		d.hasViewSig.Set(false)
	} else if len(viewers) > 0 {
		v0 := viewers[0]
		if v0.ViewOnly {
			d.titleSig.Set("Remote Viewing Active")
		} else {
			d.titleSig.Set("Remote Control Active")
		}
		peer := strings.TrimSpace(v0.ClientName)
		if v0.RemoteEndpoint != "" {
			peer = peer + " (" + v0.RemoteEndpoint + ")"
		}
		d.peerSig.Set(strings.TrimSpace(peer))
		d.reqIDSig.Set(0)
		d.hasReqSig.Set(false)
		d.hasViewSig.Set(true)
	} else if st.Phase == "blocked" {
		d.titleSig.Set("MyDesk Paused")
		reason := strings.TrimSpace(st.ReasonCode)
		if reason == "" {
			reason = "Desktop Unavailable"
		}
		d.peerSig.Set("ID " + st.DeviceID + " · " + reason)
		d.reqIDSig.Set(0)
		d.hasReqSig.Set(false)
		d.hasViewSig.Set(false)
	} else {
		d.titleSig.Set("MyDesk Background Active")
		d.peerSig.Set("ID " + st.DeviceID + " · " + st.ListenAddr)
		d.reqIDSig.Set(0)
		d.hasReqSig.Set(false)
		d.hasViewSig.Set(false)
	}

	if pw != nil {
		return
	}

	const pillW, pillH = 340, 134
	pos := mygo.Point{X: 1200, Y: 720}
	if disp := mygo.Screen.PrimaryDisplay(); disp.WorkArea.Width > pillW {
		pos.X = disp.WorkArea.X + disp.WorkArea.Width - pillW - 16
		pos.Y = disp.WorkArea.Y + disp.WorkArea.Height - pillH - 16
	}

	newWin := mygo.NewWindow(mygo.WindowOptions{
		Title:             "MyDesk Remote Status",
		Width:             pillW,
		Height:            pillH,
		MinWidth:          pillW,
		MinHeight:         pillH,
		MaxWidth:          pillW,
		MaxHeight:         pillH,
		Position:          &pos,
		Panel:             true,
		Frameless:         true,
		AlwaysOnTop:       true,
		SkipTaskbar:       true,
		DisableResize:     true,
		DisableMinimize:   true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		CornerRadius:      10,
		BackgroundColor:   "#181825",
		Page:              workbench.BuildWindowPageOptions(false),
		Content: ui.View(func() {
			d.renderFloatingPillView(core)
		}),
	})
	appicon.ApplyWindowIcon(newWin)
	d.mu.Lock()
	d.pillWin = newWin
	d.mu.Unlock()
}

func (d *accessoryIndicatorDriver) renderFloatingPillView(core *md.ServiceCore) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(12, 14),
		s.Gap(8),
		s.Justify(s.SpaceBetween),
		s.Background(s.Hex("#181825")),
		s.BorderWidth(1),
		s.BorderColor(s.Hex("#45475a")),
		s.Radius(10),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
			ui.Text(func() string { return d.titleSig.Get() }).Style(
				s.FontSize(12.5),
				s.FontWeight(s.Bold),
				s.TextColor(s.Hex("#cdd6f4")),
				s.SingleLine(true),
			)
			ui.Text(func() string { return d.peerSig.Get() }).Style(
				s.Font("monospace"),
				s.FontSize(11),
				s.TextColor(s.Hex("#a6adc8")),
				s.SingleLine(true),
			)
		})

		ui.Dynamic(func() {
			isReq := d.hasReqSig.Get()
			isView := d.hasViewSig.Get()
			reqID := d.reqIDSig.Get()

			ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center), s.Justify(s.End)).Children(func() {
				if isReq {
					ui.PrimaryButton("Allow Control").OnClick(func() {
						if core != nil && core.Host() != nil && reqID != 0 {
							core.Host().ResolveApproval(reqID, md.ApprovalFullControl)
							d.NotifyStateChanged()
						}
					})
					ui.Button("View Only").OnClick(func() {
						if core != nil && core.Host() != nil && reqID != 0 {
							core.Host().ResolveApproval(reqID, md.ApprovalViewOnly)
							d.NotifyStateChanged()
						}
					})
					ui.Button("Reject").OnClick(func() {
						if core != nil && core.Host() != nil && reqID != 0 {
							core.Host().ResolveApproval(reqID, md.ApprovalReject)
							d.NotifyStateChanged()
						}
					})
				} else {
					if isView {
						ui.Button("Disconnect").OnClick(func() {
							if core != nil && core.Host() != nil {
								core.Host().DisconnectAllViewers()
								d.NotifyStateChanged()
							}
						})
					}
					ui.PrimaryButton("Stop Service").OnClick(func() {
						if core != nil {
							go func() { _, _ = core.Stop(context.Background()) }()
						}
					})
				}
			})
		})
	})
}
