/**
 * @file dock.go
 * @brief Five-zone flexible IDE docking engine, drag-to-snap cell auto-collapse, and panel header actions.
 * @ingroup workbench
 */
package workbench

import (
	"runtime"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// PanelID uniquely identifies each dockable (and floatable) tool widget in the workbench.
type PanelID string

const (
	PanelExplorer   PanelID = "explorer"
	PanelFiler      PanelID = "filer"
	PanelHost       PanelID = "host"
	PanelContainers PanelID = "containers"
	PanelOutline    PanelID = "outline"
	PanelQuickBar   PanelID = "quickbar"
	PanelTunnels    PanelID = "tunnels"
	PanelPeers      PanelID = "peers"
	PanelPacket     PanelID = "packet"
)

// AllPanelIDs defines the canonical display order of tool panels.
var AllPanelIDs = []PanelID{
	PanelExplorer,
	PanelFiler,
	PanelHost,
	PanelContainers,
	PanelOutline,
	PanelQuickBar,
	PanelTunnels,
	PanelPeers,
	PanelPacket,
}

// DockZone identifies one of the 5 flexible IDE docking slots (plus ZoneFloating and ZoneHidden).
type DockZone string

const (
	ZoneLeftTop     DockZone = "left_top"
	ZoneLeftBottom  DockZone = "left_bottom"
	ZoneRightTop    DockZone = "right_top"
	ZoneRightBottom DockZone = "right_bottom"
	ZoneBottom      DockZone = "bottom"
	ZoneHidden      DockZone = "hidden"
)

// AllVisibleZones lists all 5 active dockable slots in display order.
var AllVisibleZones = []DockZone{
	ZoneLeftTop,
	ZoneLeftBottom,
	ZoneRightTop,
	ZoneRightBottom,
	ZoneBottom,
}

// SubZoneAutoCollapseThresholdPct is the percentage threshold below which shrinking a sub-zone cell
// (such as Filer on the bottom-left) automatically snaps and collapses that cell cleanly.
const SubZoneAutoCollapseThresholdPct float32 = 18.0

// DraggedPanel is the typed payload carried by MyGo intra-window Drag / OnDrop on panel tabs.
type DraggedPanel struct {
	ID PanelID
}

// PanelMeta holds display metadata for a dockable/floatable panel.
type PanelMeta struct {
	ID       PanelID
	TitleKey string
	Fallback string
	Icon     *ui.SVG
}

func PanelMetaFor(id PanelID) PanelMeta {
	switch id {
	case PanelExplorer:
		return PanelMeta{ID: PanelExplorer, TitleKey: "panel.explorer", Fallback: "Explorer", Icon: IconExplorer}
	case PanelFiler:
		return PanelMeta{ID: PanelFiler, TitleKey: "panel.filer", Fallback: "Filer", Icon: IconFolder}
	case PanelHost:
		return PanelMeta{ID: PanelHost, TitleKey: "panel.host", Fallback: "Host Info", Icon: IconServer}
	case PanelContainers:
		return PanelMeta{ID: PanelContainers, TitleKey: "panel.containers", Fallback: "Containers & VMs", Icon: IconContainer}
	case PanelOutline:
		return PanelMeta{ID: PanelOutline, TitleKey: "panel.outline", Fallback: "Outline", Icon: IconOutline}
	case PanelQuickBar:
		return PanelMeta{ID: PanelQuickBar, TitleKey: "panel.quickbar", Fallback: "QuickBar", Icon: IconBolt}
	case PanelTunnels:
		return PanelMeta{ID: PanelTunnels, TitleKey: "panel.tunnels", Fallback: "Service Manager", Icon: IconTunnel}
	case PanelPeers:
		return PanelMeta{ID: PanelPeers, TitleKey: "panel.peers", Fallback: "Peers", Icon: IconPeers}
	case PanelPacket:
		return PanelMeta{ID: PanelPacket, TitleKey: "panel.packet", Fallback: "Packet Analyzer", Icon: IconSearch}
	default:
		return PanelMeta{ID: id, TitleKey: string(id), Fallback: string(id), Icon: IconExplorer}
	}
}

func (a *AppState) PanelTitle(id PanelID) string {
	if cp, ok := a.LookupCustomPanel(id); ok && cp.Title != nil {
		return cp.Title()
	}
	return a.T(PanelMetaFor(id).TitleKey)
}

func (a *AppState) PanelTitlePeek(id PanelID) string {
	if cp, ok := a.LookupCustomPanel(id); ok && cp.Title != nil {
		return cp.Title()
	}
	return a.TP(PanelMetaFor(id).TitleKey)
}

func (a *AppState) ZoneTitle(z DockZone) string {
	return a.T(zoneKey(z))
}

func (a *AppState) ZoneTitlePeek(z DockZone) string {
	return a.TP(zoneKey(z))
}

func zoneKey(z DockZone) string {
	switch z {
	case ZoneLeftTop:
		return "zone.left_top"
	case ZoneLeftBottom:
		return "zone.left_bottom"
	case ZoneRightTop:
		return "zone.right_top"
	case ZoneRightBottom:
		return "zone.right_bottom"
	case ZoneBottom:
		return "zone.bottom"
	case ZoneFloating:
		return "zone.floating"
	default:
		return "zone.hidden"
	}
}

func ZoneLabel(z DockZone) string {
	return LookupTranslation("en", zoneKey(z))
}

// DefaultPanelZones returns the ergonomic out-of-the-box docking arrangement:
// Left-Top tabs Session Explorer & File Manager together;
// Left-Bottom docks Quick Commands in a split left-sidebar layout.
func DefaultPanelZones() map[PanelID]DockZone {
	return map[PanelID]DockZone{
		PanelExplorer:   ZoneLeftTop,
		PanelFiler:      ZoneLeftTop,
		PanelQuickBar:   ZoneLeftBottom,
		PanelHost:       ZoneRightTop,
		PanelContainers: ZoneRightTop,
		PanelOutline:    ZoneRightTop,
		PanelTunnels:    ZoneRightBottom,
		PanelPeers:      ZoneRightBottom,
		PanelPacket:     ZoneHidden,
	}
}

// DefaultActiveZoneTabs returns the initial selected tab in each zone.
func DefaultActiveZoneTabs() map[DockZone]PanelID {
	return map[DockZone]PanelID{
		ZoneLeftTop:     PanelExplorer,
		ZoneLeftBottom:  PanelQuickBar,
		ZoneRightTop:    PanelHost,
		ZoneRightBottom: PanelTunnels,
		ZoneBottom:      PanelOutline,
	}
}

// IsZoneCollapsed reports reactively whether a sub-zone cell was collapsed (by shrinking small or clicking minimize).
func (a *AppState) IsZoneCollapsed(z DockZone) bool {
	if a == nil || a.ZoneCollapsed == nil {
		return false
	}
	return a.ZoneCollapsed.Get()[z]
}

// IsZoneCollapsedPeek is the non-reactive snapshot variant of IsZoneCollapsed.
func (a *AppState) IsZoneCollapsedPeek(z DockZone) bool {
	if a == nil || a.ZoneCollapsed == nil {
		return false
	}
	return a.ZoneCollapsed.Peek()[z]
}

// SetZoneCollapsed collapses or expands a specific grid cell (e.g. ZoneLeftBottom Filer).
// If both top & bottom cells in a sidebar become collapsed, the entire sidebar collapses cleanly.
func (a *AppState) SetZoneCollapsed(z DockZone, collapsed bool) {
	if a == nil || a.ZoneCollapsed == nil {
		return
	}
	if z == ZoneBottom {
		a.BottomDockOpen.Set(!collapsed)
		_ = a.SaveVault()
		return
	}

	prev := a.ZoneCollapsed.Peek()
	if prev[z] == collapsed {
		return
	}
	next := make(map[DockZone]bool, len(prev)+1)
	for k, v := range prev {
		next[k] = v
	}
	if collapsed {
		next[z] = true
	} else {
		delete(next, z)
	}

	leftTopEmptyOrCol := !a.ZoneHasPanelsPeek(ZoneLeftTop) || next[ZoneLeftTop]
	leftBotEmptyOrCol := !a.ZoneHasPanelsPeek(ZoneLeftBottom) || next[ZoneLeftBottom]
	if collapsed && (z == ZoneLeftTop || z == ZoneLeftBottom) && leftTopEmptyOrCol && leftBotEmptyOrCol {
		delete(next, ZoneLeftTop)
		delete(next, ZoneLeftBottom)
		a.ZoneCollapsed.Set(next)
		a.LeftDockOpen.Set(false)
		_ = a.SaveVault()
		return
	}

	rightTopEmptyOrCol := !a.ZoneHasPanelsPeek(ZoneRightTop) || next[ZoneRightTop]
	rightBotEmptyOrCol := !a.ZoneHasPanelsPeek(ZoneRightBottom) || next[ZoneRightBottom]
	if collapsed && (z == ZoneRightTop || z == ZoneRightBottom) && rightTopEmptyOrCol && rightBotEmptyOrCol {
		delete(next, ZoneRightTop)
		delete(next, ZoneRightBottom)
		a.ZoneCollapsed.Set(next)
		a.RightDockOpen.Set(false)
		_ = a.SaveVault()
		return
	}

	a.ZoneCollapsed.Set(next)
	_ = a.SaveVault()
}

func (a *AppState) IsRightDockVisible() bool {
	if a.FocusMode.Get() {
		return false
	}
	if a.DraggingPanel.Get() != "" {
		return true
	}
	return a.RightDockOpen.Get() && (a.ZoneHasPanels(ZoneRightTop) || a.ZoneHasPanels(ZoneRightBottom))
}

func (a *AppState) IsTopRightCornerZone(zone DockZone) bool {
	if !a.CompactHeaderMode.Get() || !a.IsRightDockVisible() {
		return false
	}
	topVisible := a.ZoneHasPanels(ZoneRightTop) && !a.IsZoneCollapsed(ZoneRightTop)
	botVisible := a.ZoneHasPanels(ZoneRightBottom) && !a.IsZoneCollapsed(ZoneRightBottom)
	if zone == ZoneRightTop && topVisible {
		return true
	}
	if zone == ZoneRightBottom && !topVisible && botVisible {
		return true
	}
	return false
}

// IsPanelSupportedForActiveTab reports reactively whether pid is supported by the active connection.
// Unsupported panels (such as Network Tunnels / Host Info / Containers / Peers on a Serial or Redis connection) never display!
func (a *AppState) IsPanelSupportedForActiveTab(pid PanelID) bool {
	if !a.IsPanelModuleEnabled(pid) {
		return false
	}
	if _, isCustom := a.LookupCustomPanel(pid); isCustom {
		return true
	}
	if pid == PanelExplorer || pid == PanelTunnels {
		return true
	}
	if pid == PanelTunnels && a.IsModularSubset() && (a.HasFeature(FeatTunnels) || a.HasFeature(FeatMyDesk) || a.HasFeature(FeatWireGuard)) {
		return true
	}
	tab := a.ResolveOpsTargetTab()
	if pid == PanelOutline {
		tab = a.FocusedTab()
	}
	if tab == nil {
		return pid != PanelHost && pid != PanelContainers && pid != PanelPeers
	}
	caps := tab.Capabilities()
	switch pid {
	case PanelFiler:
		return tab.Kind == TabKindEditor || caps.AllowVFSFiler
	case PanelHost:
		return caps.AllowHostInfo
	case PanelContainers:
		return caps.AllowOpsManager
	case PanelTunnels:
		webOn := a.WebShareUI != nil && a.WebShareUI.Running.Get()
		fileOn := a.HTTPFileShareUI != nil && a.HTTPFileShareUI.Running.Get()
		chainOn := a.ChainSnapshots != nil && len(a.ChainSnapshots.Get()) > 0
		if !a.ExperimentalEnabled() {
			return caps.AllowNetForward || caps.AllowSSHTunnel || chainOn || webOn || fileOn
		}
		return caps.AllowNetForward || caps.AllowSSHTunnel || a.TFTPRunning.Get() || len(a.RelaySnapshots.Get()) > 0 || chainOn || webOn || fileOn
	case PanelPeers:
		return caps.AllowPeers
	case PanelOutline, PanelQuickBar:
		return !caps.IsPureVFS
	default:
		return true
	}
}

// IsPanelSupportedForActiveTabPeek is the non-reactive snapshot variant of IsPanelSupportedForActiveTab.
func (a *AppState) IsPanelSupportedForActiveTabPeek(pid PanelID) bool {
	if !a.IsPanelModuleEnabled(pid) {
		return false
	}
	if _, isCustom := a.LookupCustomPanel(pid); isCustom {
		return true
	}
	if pid == PanelExplorer || pid == PanelTunnels {
		return true
	}
	if pid == PanelTunnels && a.IsModularSubset() && (a.HasFeature(FeatTunnels) || a.HasFeature(FeatMyDesk) || a.HasFeature(FeatWireGuard)) {
		return true
	}
	tab := a.ResolveOpsTargetTabPeek()
	if pid == PanelOutline {
		tab = a.FocusedTabPeek()
	}
	if tab == nil {
		return pid != PanelHost && pid != PanelContainers && pid != PanelPeers
	}
	caps := tab.CapabilitiesPeek()
	switch pid {
	case PanelFiler:
		return tab.Kind == TabKindEditor || caps.AllowVFSFiler
	case PanelHost:
		return caps.AllowHostInfo
	case PanelContainers:
		return caps.AllowOpsManager
	case PanelTunnels:
		webOn := a.WebShareUI != nil && a.WebShareUI.Running.Peek()
		fileOn := a.HTTPFileShareUI != nil && a.HTTPFileShareUI.Running.Peek()
		chainOn := a.ChainSnapshots != nil && len(a.ChainSnapshots.Peek()) > 0
		if !a.ExperimentalEnabledPeek() {
			return caps.AllowNetForward || caps.AllowSSHTunnel || chainOn || webOn || fileOn
		}
		return caps.AllowNetForward || caps.AllowSSHTunnel || a.TFTPRunning.Peek() || len(a.RelaySnapshots.Peek()) > 0 || chainOn || webOn || fileOn
	case PanelPeers:
		return caps.AllowPeers
	case PanelOutline, PanelQuickBar:
		return !caps.IsPureVFS
	default:
		return true
	}
}

func (a *AppState) PanelsInZone(zone DockZone) []PanelID {
	zones := a.PanelZones.Get()
	var out []PanelID
	for _, pid := range a.EffectivePanelIDs() {
		if zones[pid] == zone && a.IsPanelSupportedForActiveTab(pid) {
			out = append(out, pid)
		}
	}
	return out
}

func (a *AppState) PanelsInZonePeek(zone DockZone) []PanelID {
	zones := a.PanelZones.Peek()
	var out []PanelID
	for _, pid := range a.EffectivePanelIDs() {
		if zones[pid] == zone && a.IsPanelSupportedForActiveTabPeek(pid) {
			out = append(out, pid)
		}
	}
	return out
}

func (a *AppState) ZoneHasPanels(zone DockZone) bool {
	zones := a.PanelZones.Get()
	for _, pid := range a.EffectivePanelIDs() {
		if zones[pid] == zone && a.IsPanelSupportedForActiveTab(pid) {
			return true
		}
	}
	return false
}

func (a *AppState) ZoneHasPanelsPeek(zone DockZone) bool {
	zones := a.PanelZones.Peek()
	for _, pid := range a.EffectivePanelIDs() {
		if zones[pid] == zone && a.IsPanelSupportedForActiveTabPeek(pid) {
			return true
		}
	}
	return false
}

func (a *AppState) ActivePanelInZone(zone DockZone, panels []PanelID) PanelID {
	if len(panels) == 0 {
		return ""
	}
	cur := a.ActiveZoneTab.Get()[zone]
	for _, p := range panels {
		if p == cur {
			return cur
		}
	}
	return panels[0]
}

func (a *AppState) SelectPanelInZone(zone DockZone, pid PanelID) {
	prev := a.ActiveZoneTab.Peek()
	next := make(map[DockZone]PanelID, len(prev)+1)
	for k, v := range prev {
		next[k] = v
	}
	next[zone] = pid
	a.ActiveZoneTab.Set(next)
}

func (a *AppState) MovePanelToZone(pid PanelID, target DockZone) {
	if target == ZoneFloating {
		a.FloatPanel(pid)
		return
	}
	if a.IsPanelDetachedOSPeek(pid) {
		a.closeDetachedPanelSilentForTransfer(pid)
	}

	curZones := a.PanelZones.Peek()
	oldZone := curZones[pid]
	if oldZone == ZoneFloating && a.FloatingWindows != nil {
		curFloat := a.FloatingWindows.Peek()
		nextFloat := make([]*FloatingWindow, 0, len(curFloat))
		for _, fw := range curFloat {
			if fw.Panel != pid {
				nextFloat = append(nextFloat, fw)
			}
		}
		a.FloatingWindows.Set(nextFloat)
		a.removeFloatingZKey("panel:" + string(pid))
	}

	nextZones := make(map[PanelID]DockZone, len(curZones)+1)
	for k, v := range curZones {
		nextZones[k] = v
	}
	nextZones[pid] = target
	a.PanelZones.Set(nextZones)

	curActive := a.ActiveZoneTab.Peek()
	nextActive := make(map[DockZone]PanelID, len(curActive)+2)
	for k, v := range curActive {
		nextActive[k] = v
	}
	if target != ZoneHidden {
		nextActive[target] = pid
		a.FocusMode.Set(false)
		a.SetZoneCollapsed(target, false)
		switch target {
		case ZoneLeftTop, ZoneLeftBottom:
			a.LeftDockOpen.Set(true)
		case ZoneRightTop, ZoneRightBottom:
			a.RightDockOpen.Set(true)
		case ZoneBottom:
			a.BottomDockOpen.Set(true)
		}
	}
	if oldZone != "" && oldZone != target && oldZone != ZoneFloating && nextActive[oldZone] == pid {
		for _, candidate := range AllPanelIDs {
			if nextZones[candidate] == oldZone {
				nextActive[oldZone] = candidate
				break
			}
		}
	}
	a.ActiveZoneTab.Set(nextActive)
	a.StatusBanner.Set(a.PanelTitlePeek(pid) + " → " + a.ZoneTitlePeek(target))
	_ = a.SaveVault()
}

func (a *AppState) RevealPanel(pid PanelID) {
	if a.IsPanelDetachedOSPeek(pid) {
		a.FocusDetachedOSPanel(pid)
		return
	}
	z := a.PanelZones.Peek()[pid]
	if z == ZoneFloating {
		if fw := a.FindFloatingWindow(pid); fw != nil {
			fw.Shaded.Set(false)
		}
		a.BringFloatingToFront(pid)
		return
	}
	if z == "" || z == ZoneHidden {
		def := a.EffectiveDefaultPanelZones()[pid]
		if def == "" {
			def = ZoneRightTop
		}
		a.MovePanelToZone(pid, def)
		return
	}
	a.FocusMode.Set(false)
	a.SetZoneCollapsed(z, false)
	switch z {
	case ZoneLeftTop, ZoneLeftBottom:
		a.LeftDockOpen.Set(true)
	case ZoneRightTop, ZoneRightBottom:
		a.RightDockOpen.Set(true)
	case ZoneBottom:
		a.BottomDockOpen.Set(true)
	}
	a.SelectPanelInZone(z, pid)
}

func (a *AppState) ResetPanelLayout() {
	if a.FloatingWindows != nil {
		a.FloatingWindows.Set([]*FloatingWindow{})
	}
	if a.FloatingZOrder != nil {
		curZ := a.FloatingZOrder.Peek()
		nextZ := make([]string, 0, len(curZ))
		for _, k := range curZ {
			if len(k) > 6 && k[:6] == "panel:" {
				continue
			}
			nextZ = append(nextZ, k)
		}
		a.FloatingZOrder.Set(nextZ)
	}
	effZones := a.EffectiveDefaultPanelZones()
	a.PanelZones.Set(effZones)
	a.ActiveZoneTab.Set(a.EffectiveDefaultActiveZoneTabs(effZones))
	if a.ZoneCollapsed != nil {
		a.ZoneCollapsed.Set(map[DockZone]bool{})
	}
	a.LeftSidebarWidth.Set(280)
	a.RightSidebarWidth.Set(296)
	a.BottomDockHeight.Set(205)
	a.LeftFilerSplitPct.Set(50)
	a.RightVertSplitPct.Set(56)
	a.LeftDockOpen.Set(true)
	a.RightDockOpen.Set(true)
	a.BottomDockOpen.Set(true)
	a.FocusMode.Set(false)
	a.StatusBanner.Set(a.TP("menu.reset_layout"))
	_ = a.SaveVault()
}

// RenderVerticalDualZone renders a pair of stacked sidebar cells (e.g. Explorer on top, Filer on bottom)
// with Drag-to-Snap Auto-Collapse: shrinking either cell below 18% automatically collapses and hides that cell!
func RenderVerticalDualZone(app *AppState, topZone, bottomZone DockZone, splitPct *ui.Signal[float32]) {
	ui.Effect(func() {
		pct := splitPct.Get()
		if !app.ZoneHasPanelsPeek(topZone) || !app.ZoneHasPanelsPeek(bottomZone) {
			return
		}
		if app.IsZoneCollapsedPeek(topZone) || app.IsZoneCollapsedPeek(bottomZone) {
			return
		}
		if pct >= (100.0 - SubZoneAutoCollapseThresholdPct) {
			splitPct.Set(52)
			app.SetZoneCollapsed(bottomZone, true)
		} else if pct <= SubZoneAutoCollapseThresholdPct {
			splitPct.Set(52)
			app.SetZoneCollapsed(topZone, true)
		}
	})

	ui.Dynamic(func() {
		hasTop := app.ZoneHasPanels(topZone)
		hasBot := app.ZoneHasPanels(bottomZone)
		topCol := app.IsZoneCollapsed(topZone)
		botCol := app.IsZoneCollapsed(bottomZone)

		topVis := hasTop && !topCol
		botVis := hasBot && !botCol

		switch {
		case topVis && botVis:
			ui.SplitVerticalPercent(splitPct,
				func() { RenderDockZone(app, topZone) },
				func() { RenderDockZone(app, bottomZone) },
			).Limits(ui.SplitLimits{FirstMin: 0, SecondMin: 0}).
				Reset(52).
				Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))

		case topVis && !botVis:
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				RenderDockZone(app, topZone)
				if hasBot && botCol {
					RenderCollapsedZoneRestoreBar(app, bottomZone, false)
				}
				ui.Show(func() bool { return app.DraggingPanel.Get() != "" && !hasBot }, func() {
					RenderCollapsedDropStrip(app, bottomZone, false)
				})
			})

		case !topVis && botVis:
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				if hasTop && topCol {
					RenderCollapsedZoneRestoreBar(app, topZone, true)
				}
				ui.Show(func() bool { return app.DraggingPanel.Get() != "" && !hasTop }, func() {
					RenderCollapsedDropStrip(app, topZone, false)
				})
				RenderDockZone(app, bottomZone)
			})

		default:
			ui.Column().Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Grow(1),
				s.Padding(6),
				s.Gap(6),
				s.Background(s.Palette.Surface),
			).Children(func() {
				if hasTop && topCol {
					RenderCollapsedZoneRestoreBar(app, topZone, true)
				} else {
					RenderCollapsedDropStrip(app, topZone, true)
				}
				if hasBot && botCol {
					RenderCollapsedZoneRestoreBar(app, bottomZone, false)
				} else {
					RenderCollapsedDropStrip(app, bottomZone, true)
				}
			})
		}
	})
}

func RenderCollapsedZoneRestoreBar(app *AppState, zone DockZone, atTop bool) {
	panels := app.PanelsInZone(zone)
	if len(panels) == 0 {
		return
	}
	activePID := app.ActivePanelInZone(zone, panels)
	meta := PanelMetaFor(activePID)

	borderTop := float32(1)
	borderBot := float32(0)
	if atTop {
		borderTop = 0
		borderBot = 1
	}

	ui.ButtonBase().
		Label("Expand "+string(activePID)).
		Tooltip(app.TP("dock.expand_cell")+": "+app.PanelTitlePeek(activePID)).
		OnClick(func() {
			app.SetZoneCollapsed(zone, false)
		}).
		Style(
			s.Width(s.Fill),
			s.Height(24),
			s.Padding(0, 8),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(borderTop, 0, borderBot, 0),
			s.BorderColor(s.Palette.Border),
			s.Hover(s.Background(s.Palette.SurfaceHover)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Icon(IconChevronRight).Style(s.Width(10.5), s.Height(10.5), s.TextColor(s.Palette.Accent))
				ui.Icon(meta.Icon).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.TextMuted))
				ui.Text(app.PanelTitle(activePID)).Style(
					s.FontSize(11),
					s.FontWeight(s.Medium),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
				)
				if len(panels) > 1 {
					ui.Textf("+%d", len(panels)-1).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
				}
			})
		})
}

func RenderCollapsedDropStrip(app *AppState, targetZone DockZone, expandFull bool) {
	isOver := ui.NewSignal(false)

	box := ui.Row().
		OnDragOver(func(_ DraggedPanel, over bool) {
			isOver.Set(over)
		}).
		OnDrop(func(dp DraggedPanel, _ ui.Point) {
			isOver.Set(false)
			app.DraggingPanel.Set("")
			app.MovePanelToZone(dp.ID, targetZone)
		}).
		Style(
			s.Width(s.Fill),
			s.MinHeight(46),
			s.Padding(8, 10),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.BorderWidth(1.5),
			s.BorderStyle(s.Dashed),
			s.BorderColor(func() s.Color {
				if isOver.Get() {
					return s.Palette.Accent
				}
				return s.Palette.BorderStrong
			}),
			s.Background(func() s.Color {
				if isOver.Get() {
					return s.Palette.SurfaceHover
				}
				return s.Palette.Surface
			}),
		)
	if expandFull {
		box.Style(s.Grow(1))
	}
	box.Children(func() {
		ui.Text(func() string {
			return app.T("dock.drop_here") + app.ZoneTitle(targetZone)
		}).Style(
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.Accent),
		)
	})
}

func RenderDockZone(app *AppState, zone DockZone) {
	isDragOver := ui.NewSignal(false)

	ui.Column().
		OnDragOver(func(_ DraggedPanel, over bool) {
			isDragOver.Set(over)
		}).
		OnDrop(func(dp DraggedPanel, _ ui.Point) {
			isDragOver.Set(false)
			app.DraggingPanel.Set("")
			app.MovePanelToZone(dp.ID, zone)
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Background(s.Palette.Surface),
			s.BorderWidth(func() float32 {
				if isDragOver.Get() {
					return 1.5
				}
				return 0
			}),
			s.BorderColor(s.Palette.Accent),
		).
		Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				panels := app.PanelsInZone(zone)
				if len(panels) == 0 {
					RenderCollapsedDropStrip(app, zone, true)
					return
				}
				activePID := app.ActivePanelInZone(zone, panels)

				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Padding(0, 4, 0, 4),
					s.Gap(1),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					for _, item := range panels {
						pid := item
						meta := PanelMetaFor(pid)
						pTitle := app.PanelTitle(pid)
						isActive := pid == activePID

						fg := s.Palette.TextMuted
						weight := s.Regular
						bottomLine := float32(0)
						tabBg := s.Transparent
						if isActive {
							fg = s.Palette.Text
							weight = s.Semibold
							bottomLine = 2
							tabBg = s.Palette.Background
						}

						ui.Row().
							Drag(DraggedPanel{ID: pid}).
							OnDragging(func(on bool) {
								if on {
									app.DraggingPanel.Set(string(pid))
								} else {
									app.DraggingPanel.Set("")
								}
							}).
							ContextMenu(func(m *ui.Menu) {
								buildPanelMoveMenu(m, app, pid, zone)
							}).
							Tooltip(pTitle+app.TP("dock.drag_tip")).
							OnClick(func() {
								app.SelectPanelInZone(zone, pid)
							}).
							Style(
								s.Height(27),
								s.Padding(0, 5),
								s.Gap(3.5),
								s.Shrink(0),
								s.Align(s.Center),
								s.Background(tabBg),
								s.TextColor(fg),
								s.BorderWidth(0, 0, bottomLine, 0),
								s.BorderColor(s.Palette.Accent),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								if len(panels) <= 2 || zone == ZoneBottom {
									ui.Icon(meta.Icon).Style(s.Width(11.5), s.Height(11.5))
								}
								ui.Text(pTitle).Style(
									s.FontSize(11),
									s.FontWeight(weight),
									s.SingleLine(true),
								)
							})
					}

					ui.Spacer()

					renderPanelHeaderActions(app, activePID)

					// 1-Click Pop-Out into Floating Sub-Window button
					ui.ButtonBase().
						Label("Float panel "+string(activePID)).
						Tooltip(app.TP("float.popout_tip")).
						OnClick(func() {
							app.FloatPanel(activePID)
						}).
						Style(
							s.Width(20),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconFloat).Style(s.Width(10.5), s.Height(10.5))
						})

					// 1-Click Collapse Cell button (matches drag-shrink auto-collapse behavior)
					ui.ButtonBase().
						Label("Collapse cell "+string(zone)).
						Tooltip(app.TP("dock.collapse_cell")).
						OnClick(func() {
							app.SetZoneCollapsed(zone, true)
						}).
						Style(
							s.Width(20),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconWinMinimize).Style(s.Width(10.5), s.Height(10.5))
						})

					ui.ButtonBase().
						Label("Dock options for "+string(activePID)).
						Tooltip(app.TP("status.panels")).
						PopoverMenuButton(func(m *ui.Menu) {
							buildPanelMoveMenu(m, app, activePID, zone)
						}).
						Style(
							s.Width(22),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconDockMove).Style(s.Width(12), s.Height(12))
						})

					if runtime.GOOS != "darwin" && app.IsTopRightCornerZone(zone) {
						ui.Box().Style(s.Width(2))
						RenderWindowControlButtons(app, 28)
					}
				})

				renderPanelBodyByID(app, activePID, zone == ZoneBottom)
			})
		})
}

func renderPanelBodyByID(app *AppState, activePID PanelID, horizontal bool) {
	switch activePID {
	case PanelExplorer:
		renderExplorerPanelBody(app)
	case PanelFiler:
		RenderFilerPane(app)
	case PanelHost:
		renderHostMonitorPanelBody(app)
	case PanelContainers:
		renderContainersAndVMsPanelBody(app)
	case PanelOutline:
		renderOutlinePanelBody(app)
	case PanelQuickBar:
		renderQuickBarPanelBody(app, horizontal)
	case PanelTunnels:
		renderTunnelsPanelBody(app)
	case PanelPeers:
		renderPeersPanelBody(app)
	case PanelPacket:
		RenderPacketAnalyzerTab(app, nil)
	default:
		if cp, ok := app.LookupCustomPanel(activePID); ok && cp.Render != nil {
			cp.Render()
		}
	}
}

func renderPanelHeaderActions(app *AppState, activePID PanelID) {
	switch activePID {
	case PanelExplorer:
		if app.HasFeature(FeatRemote) {
			GhostIconButton(IconDownload, app.TP("menu.import_ssh_config"), false, func() { app.TriggerImportLocalSSHConfig() })
		}
		GhostIconButton(IconNewFolder, app.TP("explorer.new_folder"), false, func() { app.OpenCreateFolderModal("", "") })
		if app.HasAnyConnectionDrivers() {
			GhostIconButton(IconPlus, app.TP("menu.new_conn"), false, func() { app.OpenNewConnectionDialog() })
		}
	case PanelFiler:
		ui.Dynamic(func() {
			tab := app.ResolveOpsTargetTab()
			if tab != nil && tab.Capabilities().AllowSerialVFS {
				mounted := app.FilerModeLabel.Get() == "SERIAL"
				lbl := app.T("serial.vfs_mount")
				if mounted {
					lbl = "SERIAL"
				}
				GhostPillButton(lbl, app.TP("serial.vfs_tip"), mounted, func() {
					if app.FilerModeLabel.Peek() == "SERIAL" {
						tab.SerialVFSMounted.Set(false)
						app.BindFilerToLocal("")
					} else {
						app.MountSerialVFS(tab, "")
					}
				})
				return
			}

		})

	case PanelHost:
		GhostIconButton(IconBolt, app.TP("menu.proc_manager"), false, func() { app.OpenProcessManagerDialog(app.ResolveOpsTargetTabPeek()) })
		GhostIconButton(IconSearch, app.TP("menu.remote_tcpdump"), false, func() { app.OpenRemoteTcpdumpDialog(app.ResolveOpsTargetTabPeek()) })
		GhostIconButton(IconRefresh, app.TP("host.refresh"), false, func() { app.RefreshActiveHostTelemetry(app.ResolveOpsTargetTabPeek()) })
	case PanelQuickBar:
		GhostIconButton(IconRefresh, app.TP("snippet.restore_builtins"), false, func() {
			app.SyncOrOpenOfficialQuickCommandsSubscription()
		})
		GhostIconButton(IconUpload, app.TP("snippet.io_btn"), false, func() {
			if app.SnippetIO != nil {
				app.SnippetIO.Open.Set(true)
			}
		})
		GhostIconButton(IconNewFolder, app.TP("snippet.new_folder"), false, func() { app.OpenCreateSnippetFolderModal("", "") })
		GhostIconButton(IconPlus, app.TP("snippet.new_item"), false, func() { app.OpenSnippetEditorModal(nil, "", "") })
	case PanelContainers:
		GhostIconButton(IconRefresh, app.TP("ui.refresh"), false, func() { app.RefreshAllOpsWorkloadsAndCounts(app.ResolveOpsTargetTab()) })
	case PanelPacket:
		GhostIconButton(IconMaximize, app.TP("rtopo.btn_open_full_pcap"), false, func() { app.OpenRemoteTcpdumpDialog(nil) })
	case PanelTunnels:
		GhostIconButton(IconRelay, app.TP("menu.tunnel_chain"), false, func() {
			app.RelayDraft.StudioTab.Set("chain")
			app.RelayDialogOpen.Set(true)
		})
		ui.Show(app.TFTPRunning, func() {
			ui.Text("TFTP ON").Style(
				s.FontSize(9.5),
				s.FontWeight(s.Bold),
				s.TextColor(s.Palette.Success),
				s.Padding(0, 4),
			)
		})
	}
}

func buildPanelMoveMenu(m *ui.Menu, app *AppState, pid PanelID, currentZone DockZone) {
	pTitle := app.PanelTitlePeek(pid)
	if currentZone == ZoneFloating {
		m.Item(app.TP("float.os_win_menu")).OnClick(func() {
			app.DetachPanelToOSWindow(pid)
		})
		m.Item(app.TP("float.dock_back")).OnClick(func() {
			app.DockFloatingPanelBack(pid)
		})
	} else {
		m.Item(app.TP("float.popout_menu")).OnClick(func() {
			app.FloatPanel(pid)
		})
		m.Item(app.TP("float.os_win_menu")).OnClick(func() {
			app.DetachPanelToOSWindow(pid)
		})
		m.Item(app.TP("dock.collapse_cell")).OnClick(func() {
			app.SetZoneCollapsed(currentZone, true)
		})
	}
	m.Separator()
	for _, z := range AllVisibleZones {
		target := z
		m.Item(app.TP("menu.dock_to") + app.ZoneTitlePeek(target)).
			Checked(currentZone == target).
			OnClick(func() {
				app.MovePanelToZone(pid, target)
			})
	}
	if currentZone != ZoneFloating {
		m.Separator()
		m.Submenu(app.TP("menu.summon_here"), func(sub *ui.Menu) {
			zones := app.PanelZones.Peek()
			for _, candidate := range AllPanelIDs {
				if !app.IsPanelSupportedForActiveTabPeek(candidate) {
					continue
				}
				cid := candidate
				sub.Item(app.PanelTitlePeek(cid) + " (" + app.ZoneTitlePeek(zones[cid]) + ")").
					Checked(zones[cid] == currentZone).
					OnClick(func() {
						app.MovePanelToZone(cid, currentZone)
					})
			}
		})
	}
	m.Item(app.TP("menu.reset_layout")).OnClick(func() {
		app.ResetPanelLayout()
	})
	m.Separator()
	m.Item(app.TP("menu.hide_panel") + pTitle).OnClick(func() {
		app.MovePanelToZone(pid, ZoneHidden)
	})
}
