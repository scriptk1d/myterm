// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file detached_os_win.go
 * @brief Native independent OS window detachment for floating workbench panels and Main-View tabs
 *        via mygo.NewWindow, with Always-on-Top pinning, 1-click re-attach/dock-back, and headless test support.
 * @ingroup workbench
 */
package workbench

import (
	"sync"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/appicon"
)

type detachedPanelController struct {
	Panel          PanelID
	LastZone       DockZone
	Width          float32
	Height         float32
	AlwaysOnTop    *ui.Signal[bool]
	Win            *mygo.Window
	programClosing bool
}

type detachedTabController struct {
	TabID          string
	Width          float32
	Height         float32
	AlwaysOnTop    *ui.Signal[bool]
	Win            *mygo.Window
	programClosing bool
}

type detachedOSRegistry struct {
	mu           sync.Mutex
	panels       map[PanelID]*detachedPanelController
	tabs         map[string]*detachedTabController
	panelSig     *ui.Signal[map[PanelID]bool]
	tabSig       *ui.Signal[map[string]bool]
	shuttingDown bool
}

var (
	detachedRegMu  sync.Mutex
	detachedRegMap = map[*AppState]*detachedOSRegistry{}
)

func getDetachedRegistry(a *AppState) *detachedOSRegistry {
	if a == nil {
		return nil
	}
	detachedRegMu.Lock()
	defer detachedRegMu.Unlock()
	if reg, ok := detachedRegMap[a]; ok && reg != nil {
		return reg
	}
	reg := &detachedOSRegistry{
		panels:   make(map[PanelID]*detachedPanelController),
		tabs:     make(map[string]*detachedTabController),
		panelSig: ui.NewSignalFunc(map[PanelID]bool{}, nil),
		tabSig:   ui.NewSignalFunc(map[string]bool{}, nil),
	}
	detachedRegMap[a] = reg
	return reg
}

func (reg *detachedOSRegistry) syncSignalsLocked() {
	pm := make(map[PanelID]bool, len(reg.panels))
	for k := range reg.panels {
		pm[k] = true
	}
	tm := make(map[string]bool, len(reg.tabs))
	for k := range reg.tabs {
		tm[k] = true
	}
	reg.panelSig.Set(pm)
	reg.tabSig.Set(tm)
}

// IsPanelDetachedOS reports reactively whether pid is currently detached into an independent OS window.
func (a *AppState) IsPanelDetachedOS(pid PanelID) bool {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	return reg.panelSig.Get()[pid]
}

// IsPanelDetachedOSPeek is the non-reactive snapshot variant of IsPanelDetachedOS.
func (a *AppState) IsPanelDetachedOSPeek(pid PanelID) bool {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	return reg.panelSig.Peek()[pid]
}

// IsTabDetachedOS reports reactively whether tabID is currently detached into an independent OS window.
func (a *AppState) IsTabDetachedOS(tabID string) bool {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return false
	}
	return reg.tabSig.Get()[tabID]
}

// IsTabDetachedOSPeek is the non-reactive snapshot variant of IsTabDetachedOS.
func (a *AppState) IsTabDetachedOSPeek(tabID string) bool {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return false
	}
	return reg.tabSig.Peek()[tabID]
}

// FocusDetachedOSPanel brings an existing detached OS panel window to the foreground.
func (a *AppState) FocusDetachedOSPanel(pid PanelID) bool {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	reg.mu.Lock()
	ctrl := reg.panels[pid]
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	if ctrl.Win != nil {
		ctrl.Win.Focus()
	}
	return true
}

// FocusDetachedOSTab brings an existing detached OS tab window to the foreground.
func (a *AppState) FocusDetachedOSTab(tabID string) bool {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return false
	}
	reg.mu.Lock()
	ctrl := reg.tabs[tabID]
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	if ctrl.Win != nil {
		ctrl.Win.Focus()
	}
	return true
}

// ToggleDetachedPanelAlwaysOnTop toggles the native OS window Always-On-Top flag for a detached panel.
func (a *AppState) ToggleDetachedPanelAlwaysOnTop(pid PanelID) bool {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	reg.mu.Lock()
	ctrl := reg.panels[pid]
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	next := !ctrl.AlwaysOnTop.Peek()
	ctrl.AlwaysOnTop.Set(next)
	if ctrl.Win != nil {
		ctrl.Win.SetAlwaysOnTop(next)
	}
	return next
}

// ToggleDetachedTabAlwaysOnTop toggles the native OS window Always-On-Top flag for a detached tab.
func (a *AppState) ToggleDetachedTabAlwaysOnTop(tabID string) bool {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	reg.mu.Lock()
	ctrl := reg.tabs[tabID]
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	next := !ctrl.AlwaysOnTop.Peek()
	ctrl.AlwaysOnTop.Set(next)
	if ctrl.Win != nil {
		ctrl.Win.SetAlwaysOnTop(next)
	}
	return next
}

// DetachPanelToOSWindow pops a panel out of the main window (from dock or floating layer)
// into a native OS system window so it can be moved freely across multiple monitors.
func (a *AppState) DetachPanelToOSWindow(pid PanelID) {
	if a == nil {
		return
	}
	if a.FocusDetachedOSPanel(pid) {
		return
	}
	reg := getDetachedRegistry(a)

	lastZone := a.PanelZones.Peek()[pid]
	w, h := defaultFloatingSize(pid)
	if fw := a.FindFloatingWindow(pid); fw != nil {
		if fw.LastZone != "" && fw.LastZone != ZoneFloating && fw.LastZone != ZoneHidden {
			lastZone = fw.LastZone
		}
		if fw.Width != nil && fw.Width.Peek() >= 300 {
			w = fw.Width.Peek()
		}
		if fw.Height != nil && fw.Height.Peek() >= 220 {
			h = fw.Height.Peek()
		}
	}
	if pid == PanelPacket {
		a.closePacketTabSilentForTransfer()
		if w < 960 {
			w = 960
		}
		if h < 580 {
			h = 580
		}
	}

	// Remove from in-app floating/docked host so it is rendered exclusively in the detached OS window.
	a.forceCloseFloatingPanel(pid)

	ctrl := &detachedPanelController{
		Panel:       pid,
		LastZone:    lastZone,
		Width:       w,
		Height:      h,
		AlwaysOnTop: ui.NewSignal(false),
	}
	reg.mu.Lock()
	reg.panels[pid] = ctrl
	reg.syncSignalsLocked()
	reg.mu.Unlock()

	// Only spawn a real OS window when a live desktop main window is bound (keeps headless uitest deterministic).
	if a.Window() == nil {
		return
	}

	winTitle := "myterm — " + a.PanelTitlePeek(pid)
	osWin := mygo.NewWindow(mygo.WindowOptions{
		Title:           winTitle,
		Width:           int(w),
		Height:          int(h),
		MinWidth:        420,
		MinHeight:       300,
		BackgroundColor: a.CurrentBackgroundHex(),
		Page:            BuildWindowPageOptions(false),
		Content: ui.View(func() {
			RenderDetachedOSPanelRoot(a, pid, ctrl.AlwaysOnTop)
		}),
	})
	appicon.ApplyWindowIcon(osWin)
	ctrl.Win = osWin

	osWin.OnClose(func(e *mygo.CloseEvent) {
		reg.mu.Lock()
		closing := ctrl.programClosing || reg.shuttingDown
		reg.mu.Unlock()
		if closing {
			return
		}
		if pid == PanelPacket {
			e.PreventDefault()
			a.PostUI(func() {
				a.RequestClosePacketAnalyzer(func() {
					a.closeDetachedPanelSilentForTransfer(PanelPacket)
				})
			})
		}
	})

	osWin.OnClosed(func() {
		a.PostUI(func() {
			reg.mu.Lock()
			if cur := reg.panels[pid]; cur == ctrl {
				delete(reg.panels, pid)
				reg.syncSignalsLocked()
			}
			reg.mu.Unlock()
		})
	})
}

// ReattachPanelFromOSWindow closes the detached OS window without interrupting running state
// and docks (when dockToSlot is true) or floats (when false) the panel back inside the main window.
func (a *AppState) ReattachPanelFromOSWindow(pid PanelID, dockToSlot bool) {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return
	}
	reg.mu.Lock()
	ctrl := reg.panels[pid]
	if ctrl != nil {
		ctrl.programClosing = true
		delete(reg.panels, pid)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return
	}
	if ctrl.Win != nil {
		ctrl.Win.Close()
	}

	if !dockToSlot {
		fw := a.FloatPanel(pid)
		if fw != nil {
			fw.LastZone = ctrl.LastZone
			fw.Width.Set(ctrl.Width)
			fw.Height.Set(ctrl.Height)
		}
		return
	}

	if pid == PanelPacket && (ctrl.LastZone == "" || ctrl.LastZone == ZoneHidden || ctrl.LastZone == ZoneFloating) {
		a.OpenRemoteTcpdumpDialog(nil)
		return
	}
	target := ctrl.LastZone
	if target == "" || target == ZoneHidden || target == ZoneFloating {
		target = ZoneRightTop
	}
	a.MovePanelToZone(pid, target)
}

// CloseDetachedOSPanel requests closing a detached OS panel window (running the Save-PCAP guard for PanelPacket).
func (a *AppState) CloseDetachedOSPanel(pid PanelID) {
	if a == nil {
		return
	}
	if pid == PanelPacket {
		a.RequestClosePacketAnalyzer(func() {
			a.closeDetachedPanelSilentForTransfer(PanelPacket)
		})
		return
	}
	a.closeDetachedPanelSilentForTransfer(pid)
}

func (a *AppState) closeDetachedPanelSilentForTransfer(pid PanelID) {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return
	}
	reg.mu.Lock()
	ctrl := reg.panels[pid]
	if ctrl != nil {
		ctrl.programClosing = true
		delete(reg.panels, pid)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl != nil && ctrl.Win != nil {
		ctrl.Win.Close()
	}
}

// DetachTabToOSWindow pops a Main-View tab out into an independent native OS window.
func (a *AppState) DetachTabToOSWindow(tabID string) {
	if a == nil || tabID == "" {
		return
	}
	if a.FocusDetachedOSTab(tabID) {
		return
	}
	tab := a.findTabByIDPeek(tabID)
	if tab == nil {
		return
	}
	reg := getDetachedRegistry(a)

	w, h := float32(980), float32(620)
	if ft := a.FindFloatingTabWindow(tabID); ft != nil {
		if ft.Width != nil && ft.Width.Peek() >= 360 {
			w = ft.Width.Peek()
		}
		if ft.Height != nil && ft.Height.Peek() >= 260 {
			h = ft.Height.Peek()
		}
		a.DockFloatingTabBack(tabID)
	}
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil {
		a.CloseSplitPane(tabID)
	} else if a.IsWorkspaceSplit() && (a.PrimaryTabID.Peek() == tabID || a.SecondaryTabID.Peek() == tabID) {
		a.CloseWorkspaceSplit()
	}

	ctrl := &detachedTabController{
		TabID:       tabID,
		Width:       w,
		Height:      h,
		AlwaysOnTop: ui.NewSignal(false),
	}
	reg.mu.Lock()
	reg.tabs[tabID] = ctrl
	reg.syncSignalsLocked()
	reg.mu.Unlock()

	// Switch main window active tab to another docked tab if one is available so main center doesn't sit idle.
	if a.ActiveTabID.Peek() == tabID {
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.ID != tabID && !a.IsTabFloatingPeek(candidate.ID) && !a.IsTabDetachedOSPeek(candidate.ID) {
				a.SetActiveTab(candidate.ID)
				break
			}
		}
	}

	if a.Window() == nil {
		return
	}

	winTitle := "myterm — " + tab.Title.Peek()
	osWin := mygo.NewWindow(mygo.WindowOptions{
		Title:           winTitle,
		Width:           int(w),
		Height:          int(h),
		MinWidth:        460,
		MinHeight:       320,
		BackgroundColor: a.CurrentBackgroundHex(),
		Page:            BuildWindowPageOptions(false),
		Content: ui.View(func() {
			RenderDetachedOSTabRoot(a, tabID, ctrl.AlwaysOnTop)
		}),
	})
	appicon.ApplyWindowIcon(osWin)
	ctrl.Win = osWin

	osWin.OnClose(func(e *mygo.CloseEvent) {
		reg.mu.Lock()
		closing := ctrl.programClosing || reg.shuttingDown
		reg.mu.Unlock()
		if closing {
			return
		}
		e.PreventDefault()
		a.PostUI(func() {
			a.CloseTab(tabID)
		})
	})

	osWin.OnClosed(func() {
		a.PostUI(func() {
			reg.mu.Lock()
			if cur := reg.tabs[tabID]; cur == ctrl {
				delete(reg.tabs, tabID)
				reg.syncSignalsLocked()
			}
			reg.mu.Unlock()
		})
	})
}

// ReattachTabFromOSWindow closes the detached OS window without disconnecting the session
// and docks (when dockToMain is true) or floats (when false) the tab back inside the main window.
func (a *AppState) ReattachTabFromOSWindow(tabID string, dockToMain bool) {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return
	}
	reg.mu.Lock()
	ctrl := reg.tabs[tabID]
	if ctrl != nil {
		ctrl.programClosing = true
		delete(reg.tabs, tabID)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return
	}
	if ctrl.Win != nil {
		ctrl.Win.Close()
	}
	if dockToMain {
		a.SetActiveTab(tabID)
	} else {
		ft := a.FloatTab(tabID)
		if ft != nil {
			ft.Width.Set(ctrl.Width)
			ft.Height.Set(ctrl.Height)
		}
	}
}

func (a *AppState) closeDetachedTabWindowOnly(tabID string) {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return
	}
	reg.mu.Lock()
	ctrl := reg.tabs[tabID]
	if ctrl != nil {
		ctrl.programClosing = true
		delete(reg.tabs, tabID)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl != nil && ctrl.Win != nil {
		ctrl.Win.Close()
	}
}

// CloseAllDetachedOSWindows tears down all detached OS windows during application shutdown.
func (a *AppState) CloseAllDetachedOSWindows() {
	reg := getDetachedRegistry(a)
	if reg == nil {
		return
	}
	reg.mu.Lock()
	reg.shuttingDown = true
	var wins []*mygo.Window
	for _, c := range reg.panels {
		if c != nil && c.Win != nil {
			c.programClosing = true
			wins = append(wins, c.Win)
		}
	}
	for _, c := range reg.tabs {
		if c != nil && c.Win != nil {
			c.programClosing = true
			wins = append(wins, c.Win)
		}
	}
	reg.panels = make(map[PanelID]*detachedPanelController)
	reg.tabs = make(map[string]*detachedTabController)
	reg.mu.Unlock()

	a.RunOnUI(func() {
		for _, w := range wins {
			w.Close()
		}
	})
}

// RenderDetachedOSPanelRoot mounts a detached panel inside its own native OS window with synchronized theme, zoom, and modals.
func RenderDetachedOSPanelRoot(app *AppState, pid PanelID, alwaysOnTop *ui.Signal[bool]) {
	ctx := ui.Current()
	ctx.SetMenuPresentation(ui.PopoverMenus)
	ui.Effect(func() {
		ctx.SetTheme(app.UITheme.Get())
	})
	ui.Effect(func() {
		ctx.SetZoom(app.CurrentUIZoomFactor())
	})

	meta := PanelMetaFor(pid)
	RenderVisualFilePickerModal(app)
	RenderSudoPromptDialog(app)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		renderDetachedOSChromeBar(
			app,
			meta.Icon,
			func() string { return app.PanelTitle(pid) },
			alwaysOnTop,
			func() { app.ToggleDetachedPanelAlwaysOnTop(pid) },
			func() { app.ReattachPanelFromOSWindow(pid, false) },
			func() { app.ReattachPanelFromOSWindow(pid, true) },
		)
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
			renderPanelBodyByID(app, pid, false)
		})
	})
}

// RenderDetachedOSTabRoot mounts a detached Main-View tab inside its own native OS window with synchronized theme, zoom, and modals.
func RenderDetachedOSTabRoot(app *AppState, tabID string, alwaysOnTop *ui.Signal[bool]) {
	ctx := ui.Current()
	ctx.SetMenuPresentation(ui.PopoverMenus)
	ui.Effect(func() {
		ctx.SetTheme(app.UITheme.Get())
	})
	ui.Effect(func() {
		ctx.SetZoom(app.CurrentUIZoomFactor())
	})

	RenderVisualFilePickerModal(app)
	RenderSudoPromptDialog(app)

	ui.Dynamic(func() {
		tab := app.findTabByID(tabID)
		if tab == nil {
			return
		}
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Background(s.Palette.Background),
			s.Overflow(s.Clip),
		).Children(func() {
			renderDetachedOSChromeBar(
				app,
				TabProtocolIcon(tab),
				func() string { return tab.Title.Get() },
				alwaysOnTop,
				func() { app.ToggleDetachedTabAlwaysOnTop(tabID) },
				func() { app.ReattachTabFromOSWindow(tabID, false) },
				func() { app.ReattachTabFromOSWindow(tabID, true) },
			)
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
				renderSingleTabBody(app, tab)
			})
		})
	})
}

func renderDetachedOSChromeBar(
	app *AppState,
	icon *ui.SVG,
	titleFn func() string,
	alwaysOnTop *ui.Signal[bool],
	onTogglePin func(),
	onFloatBack func(),
	onDockBack func(),
) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(32),
		s.Padding(0, 10),
		s.Gap(6),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
	).Children(func() {
		ui.Icon(icon).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
		ui.Text(titleFn).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
		ui.Text(func() string { return app.T("float.os_win_badge") }).Style(
			s.FontSize(10),
			s.Padding(1, 6),
			s.Radius(4),
			s.Background(s.Palette.Accent.Alpha(0.14)),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Accent.Alpha(0.45)),
			s.TextColor(s.Palette.Accent),
			s.SingleLine(true),
		)

		ui.Spacer()

		ui.Dynamic(func() {
			pinned := alwaysOnTop != nil && alwaysOnTop.Get()
			GhostPillButton(app.T("float.os_pin_btn"), app.TP("float.os_pin_btn"), pinned, onTogglePin)
		})
		GhostPillButton(app.T("float.os_float_back"), app.TP("float.os_float_back"), false, onFloatBack)
		GhostPillButton(app.T("float.os_dock_back"), app.TP("float.os_dock_back"), true, onDockBack)
	})
}
