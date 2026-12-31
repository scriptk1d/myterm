// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file detached_os_win.go
 * @brief Native independent OS window detachment for floating workbench panels and Main-View tabs
 *        via mygo.NewWindow, with Always-on-Top pinning, 1-click re-attach/dock-back, host-scoped modals,
 *        race-free controller lifecycle on AppState, and headless test support.
 * @ingroup workbench
 */
package workbench

import (
	"strings"
	"sync"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/appicon"
)

const modalHostMain = "main"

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
	lastActiveHostKey string
	panelSig     *ui.Signal[map[PanelID]bool]
	tabSig       *ui.Signal[map[string]bool]
	shuttingDown bool
}

func getDetachedRegistry(a *AppState) *detachedOSRegistry {
	if a == nil {
		return nil
	}
	a.detachedOSOnce.Do(func() {
		a.detachedOS = &detachedOSRegistry{
			panels:     make(map[PanelID]*detachedPanelController),
			tabs:       make(map[string]*detachedTabController),
			lastActiveHostKey: modalHostMain,
			panelSig:   ui.NewSignalFunc(map[PanelID]bool{}, nil),
			tabSig:     ui.NewSignalFunc(map[string]bool{}, nil),
		}
	})
	return a.detachedOS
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

// NoteActiveModalHostWindow records which window ("main", "panel:<pid>", or "tab:<tabID>") most recently received pointer/window focus.
func (a *AppState) NoteActiveModalHostWindow(hostKey string) {
	if a == nil || hostKey == "" {
		return
	}
	reg := getDetachedRegistry(a)
	reg.mu.Lock()
	reg.lastActiveHostKey = hostKey
	reg.mu.Unlock()
}

// CurrentUIContextHostKey returns the active modal host window key safely from any goroutine or test context.
func (a *AppState) CurrentUIContextHostKey() string {
	if a == nil {
		return modalHostMain
	}
	reg := getDetachedRegistry(a)
	reg.mu.Lock()
	hk := reg.lastActiveHostKey
	reg.mu.Unlock()
	if hk != "" && hk != modalHostMain && a.IsModalHostAlivePeek(hk) {
		return hk
	}
	return modalHostMain
}

// IsModalHostAlivePeek reports whether hostKey ("main", "panel:<pid>", or "tab:<tabID>") is currently mounted.
func (a *AppState) IsModalHostAlivePeek(hostKey string) bool {
	if a == nil || hostKey == "" || hostKey == modalHostMain {
		return true
	}
	if strings.HasPrefix(hostKey, "panel:") {
		return a.IsPanelDetachedOSPeek(PanelID(strings.TrimPrefix(hostKey, "panel:")))
	}
	if strings.HasPrefix(hostKey, "tab:") {
		return a.IsTabDetachedOSPeek(strings.TrimPrefix(hostKey, "tab:"))
	}
	return false
}

// EffectiveModalHostKeyReactive returns the active host window key for a modal signal reactively,
// falling back to "main" automatically if the detached window was closed or reattached.
func (a *AppState) EffectiveModalHostKeyReactive(sig *ui.Signal[string]) string {
	if a == nil || sig == nil {
		return modalHostMain
	}
	hk := sig.Get()
	if hk == "" || hk == modalHostMain {
		return modalHostMain
	}
	if strings.HasPrefix(hk, "panel:") {
		if a.IsPanelDetachedOS(PanelID(strings.TrimPrefix(hk, "panel:"))) {
			return hk
		}
		return modalHostMain
	}
	if strings.HasPrefix(hk, "tab:") {
		if a.IsTabDetachedOS(strings.TrimPrefix(hk, "tab:")) {
			return hk
		}
		return modalHostMain
	}
	return modalHostMain
}

// ResolveActiveModalHostKey resolves the best host window key for a newly opened modal dialog.
func (a *AppState) ResolveActiveModalHostKey(preferred string) string {
	if preferred != "" && a.IsModalHostAlivePeek(preferred) {
		return preferred
	}
	return a.CurrentUIContextHostKey()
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
	var win *mygo.Window
	if ctrl != nil {
		win = ctrl.Win
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	a.NoteActiveModalHostWindow("panel:" + string(pid))
	if win != nil {
		win.Focus()
	}
	return true
}

// FocusDetachedOSTab brings an existing detached OS tab window to the foreground and syncs sidebar focus.
func (a *AppState) FocusDetachedOSTab(tabID string) bool {
	reg := getDetachedRegistry(a)
	if reg == nil || tabID == "" {
		return false
	}
	reg.mu.Lock()
	ctrl := reg.tabs[tabID]
	var win *mygo.Window
	if ctrl != nil {
		win = ctrl.Win
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	a.NoteActiveModalHostWindow("tab:" + tabID)
	a.RunOnUI(func() {
		a.SetFocusedTab(tabID)
	})
	if win != nil {
		win.Focus()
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
	var win *mygo.Window
	if ctrl != nil {
		win = ctrl.Win
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	next := !ctrl.AlwaysOnTop.Peek()
	ctrl.AlwaysOnTop.Set(next)
	if win != nil {
		win.SetAlwaysOnTop(next)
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
	var win *mygo.Window
	if ctrl != nil {
		win = ctrl.Win
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return false
	}
	next := !ctrl.AlwaysOnTop.Peek()
	ctrl.AlwaysOnTop.Set(next)
	if win != nil {
		win.SetAlwaysOnTop(next)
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
	if reg.shuttingDown {
		reg.mu.Unlock()
		return
	}
	reg.panels[pid] = ctrl
	reg.syncSignalsLocked()
	reg.mu.Unlock()

	a.NoteActiveModalHostWindow("panel:" + string(pid))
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

	reg.mu.Lock()
	abortNow := reg.shuttingDown || ctrl.programClosing || reg.panels[pid] != ctrl
	if !abortNow {
		ctrl.Win = osWin
	}
	reg.mu.Unlock()
	if abortNow {
		osWin.Close()
		return
	}

	osWin.OnFocus(func() {
		a.NoteActiveModalHostWindow("panel:" + string(pid))
	})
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
	var win *mygo.Window
	if ctrl != nil {
		ctrl.programClosing = true
		win = ctrl.Win
		delete(reg.panels, pid)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return
	}
	if win != nil {
		win.Close()
	}

	if !dockToSlot {
		fw := a.FloatPanel(pid)
		if fw != nil {
			fw.LastZone = ctrl.LastZone
			nx, ny, nw, nh := a.clampFloatingBoxToArena(fw.X.Peek(), fw.Y.Peek(), ctrl.Width, ctrl.Height, 220, 140, 16)
			fw.X.Set(nx)
			fw.Y.Set(ny)
			fw.Width.Set(nw)
			fw.Height.Set(nh)
			fw.EdgePinMask = 0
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
	var win *mygo.Window
	if ctrl != nil {
		ctrl.programClosing = true
		win = ctrl.Win
		delete(reg.panels, pid)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if win != nil {
		win.Close()
	}
}

// DetachTabToOSWindow pops a Main-View tab out into an independent native OS window.
// For TabKindPacket, it delegates directly to DetachPanelToOSWindow(PanelPacket) so Packet Analyzer
// always maintains a single canonical detached-OS controller.
func (a *AppState) DetachTabToOSWindow(tabID string) {
	if a == nil || tabID == "" {
		return
	}
	tab := a.findTabByIDPeek(tabID)
	if tab == nil {
		return
	}
	if tab.Kind == TabKindPacket {
		a.DetachPanelToOSWindow(PanelPacket)
		return
	}
	if a.FocusDetachedOSTab(tabID) {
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
		if ft.Maximized != nil {
			ft.Maximized.Set(false)
		}
		if ft.Shaded != nil {
			ft.Shaded.Set(false)
		}
		a.removeFloatingTabWindow(tabID)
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
	if reg.shuttingDown {
		reg.mu.Unlock()
		return
	}
	reg.tabs[tabID] = ctrl
	reg.syncSignalsLocked()
	reg.mu.Unlock()

	// Switch main window active tab to another docked tab if one is available so main center doesn't sit idle,
	// then sync FocusedTabID to the newly detached tab so sidebars (Filer, Server Monitor, Snippets) track it.
	if a.ActiveTabID.Peek() == tabID {
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.ID != tabID && !a.IsTabFloatingPeek(candidate.ID) && !a.IsTabDetachedOSPeek(candidate.ID) {
				a.SetActiveTab(candidate.ID)
				break
			}
		}
	}
	a.NoteActiveModalHostWindow("tab:" + tabID)
	a.SetFocusedTab(tabID)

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

	reg.mu.Lock()
	abortNow := reg.shuttingDown || ctrl.programClosing || reg.tabs[tabID] != ctrl
	if !abortNow {
		ctrl.Win = osWin
	}
	reg.mu.Unlock()
	if abortNow {
		osWin.Close()
		return
	}

	osWin.OnFocus(func() {
		a.NoteActiveModalHostWindow("tab:" + tabID)
		a.PostUI(func() { a.SetFocusedTab(tabID) })
	})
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
	var win *mygo.Window
	if ctrl != nil {
		ctrl.programClosing = true
		win = ctrl.Win
		delete(reg.tabs, tabID)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if ctrl == nil {
		return
	}
	if win != nil {
		win.Close()
	}
	if dockToMain {
		a.SetActiveTab(tabID)
	} else {
		ft := a.FloatTab(tabID)
		if ft != nil {
			nx, ny, nw, nh := a.clampFloatingBoxToArena(ft.X.Peek(), ft.Y.Peek(), ctrl.Width, ctrl.Height, 240, 150, 18)
			ft.X.Set(nx)
			ft.Y.Set(ny)
			ft.Width.Set(nw)
			ft.Height.Set(nh)
			ft.EdgePinMask = 0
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
	var win *mygo.Window
	if ctrl != nil {
		ctrl.programClosing = true
		win = ctrl.Win
		delete(reg.tabs, tabID)
		reg.syncSignalsLocked()
	}
	reg.mu.Unlock()
	if win != nil {
		win.Close()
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
		if c != nil {
			c.programClosing = true
			if c.Win != nil {
				wins = append(wins, c.Win)
			}
		}
	}
	for _, c := range reg.tabs {
		if c != nil {
			c.programClosing = true
			if c.Win != nil {
				wins = append(wins, c.Win)
			}
		}
	}
	reg.panels = make(map[PanelID]*detachedPanelController)
	reg.tabs = make(map[string]*detachedTabController)
	reg.lastActiveHostKey = modalHostMain
	reg.mu.Unlock()

	a.RunOnUI(func() {
		for _, w := range wins {
			w.Close()
		}
	})
}

// RenderDetachedOSPanelRoot mounts a detached panel inside its own native OS window with synchronized theme, zoom, and host-scoped modals.
func RenderDetachedOSPanelRoot(app *AppState, pid PanelID, alwaysOnTop *ui.Signal[bool]) {
	ctx := ui.Current()
	ctx.SetMenuPresentation(ui.PopoverMenus)
	ui.Effect(func() {
		ctx.SetTheme(app.UITheme.Get())
	})
	ui.Effect(func() {
		ctx.SetZoom(app.CurrentUIZoomFactor())
	})
	ui.Effect(func() {
		title := "myterm — " + app.PanelTitle(pid)
		reg := getDetachedRegistry(app)
		if reg == nil {
			return
		}
		reg.mu.Lock()
		var win *mygo.Window
		if c := reg.panels[pid]; c != nil {
			win = c.Win
		}
		reg.mu.Unlock()
		if win != nil {
			win.SetTitle(title)
		}
	})

	hostKey := "panel:" + string(pid)
	meta := PanelMetaFor(pid)
	RenderVisualFilePickerModalForHost(app, hostKey)
	RenderSudoPromptDialogForHost(app, hostKey)

	ui.Column().
		OnPressInside(func() {
			app.NoteActiveModalHostWindow(hostKey)
		}).
		Style(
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

// RenderDetachedOSTabRoot mounts a detached Main-View tab inside its own native OS window with synchronized theme, zoom, and host-scoped modals.
func RenderDetachedOSTabRoot(app *AppState, tabID string, alwaysOnTop *ui.Signal[bool]) {
	ctx := ui.Current()
	ctx.SetMenuPresentation(ui.PopoverMenus)
	ui.Effect(func() {
		ctx.SetTheme(app.UITheme.Get())
	})
	ui.Effect(func() {
		ctx.SetZoom(app.CurrentUIZoomFactor())
	})
	ui.Effect(func() {
		tab := app.findTabByID(tabID)
		if tab == nil || tab.Title == nil {
			return
		}
		title := "myterm — " + tab.Title.Get()
		reg := getDetachedRegistry(app)
		if reg == nil {
			return
		}
		reg.mu.Lock()
		var win *mygo.Window
		if c := reg.tabs[tabID]; c != nil {
			win = c.Win
		}
		reg.mu.Unlock()
		if win != nil {
			win.SetTitle(title)
		}
	})

	hostKey := "tab:" + tabID
	RenderVisualFilePickerModalForHost(app, hostKey)
	RenderSudoPromptDialogForHost(app, hostKey)

	ui.Dynamic(func() {
		tab := app.findTabByID(tabID)
		if tab == nil {
			return
		}
		ui.Column().
			OnPressInside(func() {
				app.NoteActiveModalHostWindow(hostKey)
				app.SetFocusedTab(tabID)
			}).
			Style(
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

// HasAnyFloatingOrDetachedWindowsPeek reports whether any panel or tab is currently floating or detached into an OS window.
func (a *AppState) HasAnyFloatingOrDetachedWindowsPeek() bool {
	if a == nil {
		return false
	}
	if a.FloatingWindows != nil && len(a.FloatingWindows.Peek()) > 0 {
		return true
	}
	if a.FloatingTabs != nil && len(a.FloatingTabs.Peek()) > 0 {
		return true
	}
	reg := getDetachedRegistry(a)
	if reg == nil {
		return false
	}
	reg.mu.Lock()
	hasDet := len(reg.panels) > 0 || len(reg.tabs) > 0
	reg.mu.Unlock()
	return hasDet
}

// DockAllFloatingAndDetachedBack reattaches all detached OS windows and docks all floating panels and tabs back into Main View.
func (a *AppState) DockAllFloatingAndDetachedBack() {
	if a == nil {
		return
	}
	if reg := getDetachedRegistry(a); reg != nil {
		reg.mu.Lock()
		pids := make([]PanelID, 0, len(reg.panels))
		for pid := range reg.panels {
			pids = append(pids, pid)
		}
		tids := make([]string, 0, len(reg.tabs))
		for tid := range reg.tabs {
			tids = append(tids, tid)
		}
		reg.mu.Unlock()
		for _, pid := range pids {
			a.ReattachPanelFromOSWindow(pid, true)
		}
		for _, tid := range tids {
			a.ReattachTabFromOSWindow(tid, true)
		}
	}
	if a.FloatingWindows != nil {
		fws := append([]*FloatingWindow(nil), a.FloatingWindows.Peek()...)
		for _, fw := range fws {
			if fw != nil {
				a.DockFloatingPanelBack(fw.Panel)
			}
		}
	}
	if a.FloatingTabs != nil {
		fts := append([]*FloatingTabWindow(nil), a.FloatingTabs.Peek()...)
		for _, ft := range fts {
			if ft != nil {
				a.DockFloatingTabBack(ft.TabID)
			}
		}
	}
}
