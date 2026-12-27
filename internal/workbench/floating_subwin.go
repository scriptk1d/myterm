/**
 * @file floating_subwin.go
 * @brief Undocked z-ordered floating, draggable, resizable, and collapsible sub-window layer.
 * @ingroup workbench
 */
package workbench

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// ZoneFloating marks a tool panel that has been undocked into a free-floating, draggable, resizable sub-window.
const ZoneFloating DockZone = "floating"

const (
	floatingSnapThreshold      float32 = 14
	floatingViewportMarginLeft float32 = 6
	floatingViewportMarginTop  float32 = 30
	floatingViewportMarginRight float32 = 6
	floatingViewportMarginBottom float32 = 26
)

// floatingRect represents the screen-space bounds of an open floating sub-window or floating tab.
type floatingRect struct {
	Key string
	X   float32
	Y   float32
	W   float32
	H   float32
}

func absFloat32(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

func rangesOverlapWithMargin(a0, a1, b0, b1, margin float32) bool {
	return a1+margin >= b0 && b1+margin >= a0
}

// otherFloatingRects collects bounds of all currently visible, non-maximized floating panels and tabs except excludeKey.
func (a *AppState) otherFloatingRects(excludeKey string) []floatingRect {
	if a == nil {
		return nil
	}
	var out []floatingRect
	if a.FloatingWindows != nil {
		zones := a.PanelZones.Peek()
		for _, fw := range a.FloatingWindows.Peek() {
			if fw == nil || zones[fw.Panel] != ZoneFloating {
				continue
			}
			key := "panel:" + string(fw.Panel)
			if key == excludeKey || (fw.Maximized != nil && fw.Maximized.Peek()) {
				continue
			}
			h := fw.Height.Peek()
			if fw.Shaded != nil && fw.Shaded.Peek() {
				h = 30
			}
			out = append(out, floatingRect{
				Key: key,
				X:   fw.X.Peek(),
				Y:   fw.Y.Peek(),
				W:   fw.Width.Peek(),
				H:   h,
			})
		}
	}
	if a.FloatingTabs != nil {
		for _, ft := range a.FloatingTabs.Peek() {
			if ft == nil {
				continue
			}
			key := "tab:" + ft.TabID
			if key == excludeKey || (ft.Maximized != nil && ft.Maximized.Peek()) {
				continue
			}
			h := ft.Height.Peek()
			if ft.Shaded != nil && ft.Shaded.Peek() {
				h = 30
			}
			out = append(out, floatingRect{
				Key: key,
				X:   ft.X.Peek(),
				Y:   ft.Y.Peek(),
				W:   ft.Width.Peek(),
				H:   h,
			})
		}
	}
	return out
}

// snapFloatingPosition applies magnetic edge snapping during drag against viewport edges and peer floating windows.
func snapFloatingPosition(x, y, w, h, viewW, viewH float32, peers []floatingRect) (float32, float32) {
	bestDX := floatingSnapThreshold + 1
	snappedX := x
	tryX := func(targetX float32) {
		d := absFloat32(targetX - x)
		if d <= floatingSnapThreshold && d < bestDX {
			bestDX = d
			snappedX = targetX
		}
	}

	bestDY := floatingSnapThreshold + 1
	snappedY := y
	tryY := func(targetY float32) {
		d := absFloat32(targetY - y)
		if d <= floatingSnapThreshold && d < bestDY {
			bestDY = d
			snappedY = targetY
		}
	}

	// Viewport magnetic edges
	tryX(floatingViewportMarginLeft)
	tryY(floatingViewportMarginTop)
	if viewW > 0 {
		tryX(viewW - floatingViewportMarginRight - w)
	}
	if viewH > 0 {
		tryY(viewH - floatingViewportMarginBottom - h)
	}

	// Peer floating window magnetic edges (edge-to-edge docking and flush alignment)
	for _, p := range peers {
		if rangesOverlapWithMargin(y, y+h, p.Y, p.Y+p.H, floatingSnapThreshold) {
			tryX(p.X + p.W)       // left edge -> peer right edge
			tryX(p.X - w)         // right edge -> peer left edge
			tryX(p.X)             // flush left align
			tryX(p.X + p.W - w)   // flush right align
		}
		if rangesOverlapWithMargin(x, x+w, p.X, p.X+p.W, floatingSnapThreshold) {
			tryY(p.Y + p.H)       // top edge -> peer bottom edge
			tryY(p.Y - h)         // bottom edge -> peer top edge
			tryY(p.Y)             // flush top align
			tryY(p.Y + p.H - h)   // flush bottom align
		}
	}

	// Clamp to keep the titlebar reachable inside the viewport
	if snappedX < 4 {
		snappedX = 4
	}
	if snappedY < 28 {
		snappedY = 28
	}
	if viewW > 0 {
		maxX := max(float32(4), viewW-60)
		if snappedX > maxX {
			snappedX = maxX
		}
	}
	if viewH > 0 {
		maxY := max(float32(28), viewH-36)
		if snappedY > maxY {
			snappedY = maxY
		}
	}
	return snappedX, snappedY
}

// snapFloatingResize applies magnetic edge snapping to the right/bottom resize edges against viewport and peer windows.
func snapFloatingResize(x, y, w, h, minW, minH, maxW, maxH, viewW, viewH float32, peers []floatingRect) (float32, float32) {
	w = min(maxW, max(minW, w))
	h = min(maxH, max(minH, h))

	bestDW := floatingSnapThreshold + 1
	snappedW := w
	tryW := func(targetRight float32) {
		candW := targetRight - x
		if candW < minW || candW > maxW {
			return
		}
		d := absFloat32(candW - w)
		if d <= floatingSnapThreshold && d < bestDW {
			bestDW = d
			snappedW = candW
		}
	}

	bestDH := floatingSnapThreshold + 1
	snappedH := h
	tryH := func(targetBottom float32) {
		candH := targetBottom - y
		if candH < minH || candH > maxH {
			return
		}
		d := absFloat32(candH - h)
		if d <= floatingSnapThreshold && d < bestDH {
			bestDH = d
			snappedH = candH
		}
	}

	if viewW > 0 {
		tryW(viewW - floatingViewportMarginRight)
	}
	if viewH > 0 {
		tryH(viewH - floatingViewportMarginBottom)
	}

	for _, p := range peers {
		if rangesOverlapWithMargin(y, y+h, p.Y, p.Y+p.H, floatingSnapThreshold) {
			tryW(p.X)
			tryW(p.X + p.W)
		}
		if rangesOverlapWithMargin(x, x+w, p.X, p.X+p.W, floatingSnapThreshold) {
			tryH(p.Y)
			tryH(p.Y + p.H)
		}
	}

	return snappedW, snappedH
}

// FloatingWindow holds reactive geometry and collapse state for one undocked floating sub-window.
// Using fine-grained signals for X/Y/Width/Height ensures 120 FPS pointer dragging & resizing
// without remounting the window element or losing pointer capture mid-gesture.
type FloatingWindow struct {
	Panel     PanelID
	X         *ui.Signal[float32]
	Y         *ui.Signal[float32]
	Width     *ui.Signal[float32]
	Height    *ui.Signal[float32]
	Shaded    *ui.Signal[bool]
	Maximized *ui.Signal[bool]
	LastZone  DockZone
}

func defaultFloatingSize(pid PanelID) (w, h float32) {
	switch pid {
	case PanelContainers:
		return 460, 420
	case PanelHost:
		return 410, 420
	case PanelTunnels:
		return 430, 430
	case PanelFiler:
		return 400, 430
	case PanelExplorer:
		return 340, 430
	case PanelPacket:
		return 880, 460
	default:
		return 380, 360
	}
}

// IsPanelFloating reports reactively whether pid is currently undocked as a floating sub-window.
func (a *AppState) IsPanelFloating(pid PanelID) bool {
	return a.PanelZones.Get()[pid] == ZoneFloating
}

// IsPanelFloatingPeek is the non-reactive snapshot variant of IsPanelFloating.
func (a *AppState) IsPanelFloatingPeek(pid PanelID) bool {
	return a.PanelZones.Peek()[pid] == ZoneFloating
}

// FloatPanel pops pid out of its current dock slot into a floating, draggable sub-window at a cascade position.
func (a *AppState) FloatPanel(pid PanelID) *FloatingWindow {
	count := len(a.FloatingWindows.Peek())
	cascade := float32(count%5) * 26
	return a.FloatPanelAt(pid, 310+cascade, 84+cascade)
}

// FloatPanelAt pops pid out of its dock slot into a floating sub-window positioned at (x, y) DIPs.
func (a *AppState) FloatPanelAt(pid PanelID, x, y float32) *FloatingWindow {
	if x < 12 {
		x = 12
	}
	if y < 32 {
		y = 32
	}

	curZones := a.PanelZones.Peek()
	prevZone := curZones[pid]
	if prevZone == "" || prevZone == ZoneFloating || prevZone == ZoneHidden {
		prevZone = DefaultPanelZones()[pid]
		if prevZone == "" {
			prevZone = ZoneRightTop
		}
	}

	// Update PanelZones so the docked sidebar slot releases pid immediately
	nextZones := make(map[PanelID]DockZone, len(curZones)+1)
	for k, v := range curZones {
		nextZones[k] = v
	}
	nextZones[pid] = ZoneFloating
	a.PanelZones.Set(nextZones)

	// Advance active tab in the vacated dock zone if needed
	curActive := a.ActiveZoneTab.Peek()
	if curActive[prevZone] == pid {
		nextActive := make(map[DockZone]PanelID, len(curActive)+1)
		for k, v := range curActive {
			nextActive[k] = v
		}
		for _, candidate := range AllPanelIDs {
			if nextZones[candidate] == prevZone {
				nextActive[prevZone] = candidate
				break
			}
		}
		a.ActiveZoneTab.Set(nextActive)
	}

	// Reuse existing FloatingWindow geometry if already tracked, or create a fresh one
	curList := a.FloatingWindows.Peek()
	var existing *FloatingWindow
	rest := make([]*FloatingWindow, 0, len(curList)+1)
	for _, fw := range curList {
		if fw.Panel == pid {
			existing = fw
		} else {
			rest = append(rest, fw)
		}
	}
	if existing != nil {
		existing.X.Set(x)
		existing.Y.Set(y)
		existing.Shaded.Set(false)
		if prevZone != ZoneFloating && prevZone != ZoneHidden {
			existing.LastZone = prevZone
		}
		rest = append(rest, existing)
		a.FloatingWindows.Set(rest)
	} else {
		defW, defH := defaultFloatingSize(pid)
		existing = &FloatingWindow{
			Panel:     pid,
			X:         ui.NewSignal(x),
			Y:         ui.NewSignal(y),
			Width:     ui.NewSignal(defW),
			Height:    ui.NewSignal(defH),
			Shaded:    ui.NewSignal(false),
			Maximized: ui.NewSignal(false),
			LastZone:  prevZone,
		}
		rest = append(rest, existing)
		a.FloatingWindows.Set(rest)
	}
	a.pushFloatingZKey("panel:" + string(pid))

	a.DraggingPanel.Set("")
	a.StatusBanner.Set(a.PanelTitlePeek(pid) + " → " + a.TP("zone.floating"))
	_ = a.SaveVault()
	return existing
}

// DockFloatingPanelBack docks a floating sub-window back into its last docked sidebar/bottom slot,
// or restores the Packet Analyzer back into a docked Main-View tab when it had no sidebar dock zone.
func (a *AppState) DockFloatingPanelBack(pid PanelID) {
	target := DefaultPanelZones()[pid]
	curList := a.FloatingWindows.Peek()
	nextList := make([]*FloatingWindow, 0, len(curList))
	for _, fw := range curList {
		if fw.Panel == pid {
			if fw.Maximized != nil {
				fw.Maximized.Set(false)
			}
			if fw.Shaded != nil {
				fw.Shaded.Set(false)
			}
			if fw.LastZone != "" && fw.LastZone != ZoneFloating && fw.LastZone != ZoneHidden {
				target = fw.LastZone
			}
			continue
		}
		nextList = append(nextList, fw)
	}
	a.FloatingWindows.Set(nextList)
	a.removeFloatingZKey("panel:" + string(pid))
	if pid == PanelPacket && (target == "" || target == ZoneHidden || target == ZoneFloating) {
		a.MovePanelToZone(pid, ZoneHidden)
		a.OpenRemoteTcpdumpDialog(nil)
		return
	}
	if target == "" || target == ZoneHidden || target == ZoneFloating {
		target = ZoneRightTop
	}
	a.MovePanelToZone(pid, target)
}

// CloseFloatingPanel hides a floating sub-window (remembering its LastZone for future restoration).
// For the Packet Analyzer window, it stops active capture immediately and prompts to save unsaved packets.
func (a *AppState) CloseFloatingPanel(pid PanelID) {
	if pid == PanelPacket {
		a.RequestClosePacketAnalyzer(func() {
			a.forceCloseFloatingPanel(pid)
		})
		return
	}
	a.forceCloseFloatingPanel(pid)
}

func (a *AppState) forceCloseFloatingPanel(pid PanelID) {
	curList := a.FloatingWindows.Peek()
	nextList := make([]*FloatingWindow, 0, len(curList))
	for _, fw := range curList {
		if fw.Panel != pid {
			nextList = append(nextList, fw)
		}
	}
	a.FloatingWindows.Set(nextList)
	a.removeFloatingZKey("panel:" + string(pid))
	a.MovePanelToZone(pid, ZoneHidden)
}

// BringFloatingToFront raises pid to the top of the floating window z-order stack.
func (a *AppState) BringFloatingToFront(pid PanelID) {
	a.pushFloatingZKey("panel:" + string(pid))
	curList := a.FloatingWindows.Peek()
	if len(curList) <= 1 || curList[len(curList)-1].Panel == pid {
		return
	}
	var target *FloatingWindow
	nextList := make([]*FloatingWindow, 0, len(curList))
	for _, fw := range curList {
		if fw.Panel == pid {
			target = fw
		} else {
			nextList = append(nextList, fw)
		}
	}
	if target != nil {
		nextList = append(nextList, target)
		a.FloatingWindows.Set(nextList)
	}
}

// FindFloatingWindow returns the FloatingWindow controller for pid if currently floating.
func (a *AppState) FindFloatingWindow(pid PanelID) *FloatingWindow {
	for _, fw := range a.FloatingWindows.Peek() {
		if fw.Panel == pid {
			return fw
		}
	}
	return nil
}
func (a *AppState) pushFloatingZKey(key string) {
	if a == nil || a.FloatingZOrder == nil || key == "" {
		return
	}
	cur := a.FloatingZOrder.Peek()
	if len(cur) > 0 && cur[len(cur)-1] == key {
		return
	}
	next := make([]string, 0, len(cur)+1)
	for _, k := range cur {
		if k != key {
			next = append(next, k)
		}
	}
	next = append(next, key)
	a.FloatingZOrder.Set(next)
}

func (a *AppState) removeFloatingZKey(key string) {
	if a == nil || a.FloatingZOrder == nil || key == "" {
		return
	}
	cur := a.FloatingZOrder.Peek()
	if len(cur) == 0 {
		return
	}
	next := make([]string, 0, len(cur))
	removed := false
	for _, k := range cur {
		if k == key {
			removed = true
			continue
		}
		next = append(next, k)
	}
	if removed {
		a.FloatingZOrder.Set(next)
	}
}


// RenderFloatingSubWindowsLayer mounts the transparent pass-through overlay layer inside RenderRootView's ZStack,
// rendering all capability-supported floating sub-windows with smooth pointer drag, corner resize, shade, and 1-click dock back.
func RenderFloatingSubWindowsLayer(app *AppState) {
	layerEl := ui.Box().
		PassThrough(true).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
		)
	getViewport := func() (float32, float32) {
		b := layerEl.Bounds()
		return b.W, b.H
	}
	layerEl.Children(func() {
		if app.FloatingZOrder != nil {
			ui.For(app.FloatingZOrder, func(key string) string { return key }, func(key string) {
				if len(key) > 6 && key[:6] == "panel:" {
					pid := PanelID(key[6:])
					fw := app.FindFloatingWindow(pid)
					if fw != nil {
						ui.Show(func() bool {
							return app.PanelZones.Get()[fw.Panel] == ZoneFloating && app.IsPanelSupportedForActiveTab(fw.Panel)
						}, func() {
							renderSingleFloatingWindow(app, fw, getViewport)
						})
					}
				} else if len(key) > 4 && key[:4] == "tab:" {
					tabID := key[4:]
					ft := app.FindFloatingTabWindow(tabID)
					if ft != nil {
						if tab := app.findTabByIDPeek(tabID); tab != nil {
							renderSingleFloatingTabWindow(app, ft, tab, getViewport)
						}
					}
				}
			})
		}
	})
}

func renderSingleFloatingWindow(app *AppState, fw *FloatingWindow, getViewport func() (float32, float32)) {
	pid := fw.Panel
	meta := PanelMetaFor(pid)

	var dragActive bool
	var dragStartMouseX, dragStartMouseY float32
	var dragOrigX, dragOrigY float32

	var resizeActive bool
	var resStartMouseX, resStartMouseY float32
	var resOrigW, resOrigH float32

	ui.Column().
		PassThrough(false).
		OnPressInside(func() {
			app.BringFloatingToFront(pid)
		}).
		Style(
			s.Position(s.Absolute),
			s.Radius(5),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1.5),
			s.BorderColor(s.Palette.BorderStrong),
			s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.48)}),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				if fw.Maximized != nil && fw.Maximized.Get() {
					if fw.Shaded.Get() {
						return s.Of(s.Left(6), s.Top(30), s.Right(6), s.Width(s.Auto), s.Height(30))
					}
					return s.Of(
						s.Left(6),
						s.Top(30),
						s.Right(6),
						s.Bottom(6),
						s.Width(s.Auto),
						s.Height(s.Auto),
					)
				}
				x := fw.X.Get()
				y := fw.Y.Get()
				w := fw.Width.Get()
				h := fw.Height.Get()
				if fw.Shaded.Get() {
					h = 30
				}
				return s.Of(
					s.Left(x),
					s.Top(y),
					s.Width(w),
					s.Height(h),
				)
			}),
		).
		Children(func() {
			// Draggable Floating Sub-Window Title Bar
			ui.Row().
				OnPointer(func(ev ui.PointerEvent) {
					switch ev.Kind {
					case ui.PointerPress:
						if ev.Button == 0 {
							app.BringFloatingToFront(pid)
							if ev.Clicks >= 2 && fw.Maximized != nil {
								fw.Shaded.Set(false)
								fw.Maximized.Update(func(v bool) bool { return !v })
								dragActive = false
								return
							}
							if fw.Maximized != nil && fw.Maximized.Peek() {
								return
							}
							dragActive = true
							dragStartMouseX = ev.Window.X
							dragStartMouseY = ev.Window.Y
							dragOrigX = fw.X.Peek()
							dragOrigY = fw.Y.Peek()
						}
					case ui.PointerMove:
						if dragActive {
							rawX := dragOrigX + (ev.Window.X - dragStartMouseX)
							rawY := dragOrigY + (ev.Window.Y - dragStartMouseY)
							curH := fw.Height.Peek()
							if fw.Shaded.Peek() {
								curH = 30
							}
							var viewW, viewH float32
							if getViewport != nil {
								viewW, viewH = getViewport()
							}
							nx, ny := snapFloatingPosition(rawX, rawY, fw.Width.Peek(), curH, viewW, viewH, app.otherFloatingRects("panel:"+string(pid)))
							fw.X.Set(nx)
							fw.Y.Set(ny)
						}
					case ui.PointerRelease, ui.PointerCancel:
						dragActive = false
					}
				}).
				ContextMenu(func(m *ui.Menu) {
					buildPanelMoveMenu(m, app, pid, ZoneFloating)
				}).
				Style(
					s.Width(s.Fill),
					s.Height(30),
					s.Padding(0, 6, 0, 9),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
					s.Cursor(s.CursorGrab),
					s.Shrink(0),
				).
				Children(func() {
					ui.Icon(meta.Icon).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent))
					ui.Text(func() string { return app.PanelTitle(pid) }).Style(
						s.FontSize(11.5),
						s.FontWeight(s.Semibold),
						s.SingleLine(true),
					)
					ui.Text(func() string { return app.T("float.badge") }).Style(
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.Padding(0, 4),
						s.SingleLine(true),
					)

					ui.Spacer()

					renderPanelHeaderActions(app, pid)

					// 1-Click Shade / Roll-Up Floating Window button
					ui.ButtonBase().
						Label("Shade floating " + string(pid)).
						Tooltip(app.TP("float.shade_tip")).
						OnClick(func() {
							fw.Shaded.Update(func(v bool) bool { return !v })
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
							ui.Icon(IconWinMinimize).Style(s.Width(10.5), s.Height(10.5))
						})

					// 1-Click Maximize / Restore Floating Sub-Window
					ui.Dynamic(func() {
						isMax := fw.Maximized != nil && fw.Maximized.Get()
						ic := IconMaximize
						tip := app.TP("dialog.maximize_tip")
						if isMax {
							ic = IconWinRestore
							tip = app.TP("dialog.restore_tip")
						}
						ui.ButtonBase().
							Label("Maximize floating " + string(pid)).
							Tooltip(tip).
							OnClick(func() {
								if fw.Maximized == nil {
									fw.Maximized = ui.NewSignal(false)
								}
								fw.Shaded.Set(false)
								fw.Maximized.Update(func(v bool) bool { return !v })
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
								ui.Icon(ic).Style(s.Width(10.5), s.Height(10.5))
							})
					})

					// 1-Click Detach into Independent Native OS Window
					ui.ButtonBase().
						Label("Detach OS window " + string(pid)).
						Tooltip(app.TP("float.os_win_menu")).
						OnClick(func() {
							app.DetachPanelToOSWindow(pid)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 6),
							s.Gap(4),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.BorderStrong),
							s.Background(s.Palette.Surface),
							s.TextColor(s.Palette.Text),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconFloat).Style(s.Width(10.5), s.Height(10.5), s.Shrink(0))
							ui.Text(func() string { return app.T("float.os_win_btn") }).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Medium),
								s.SingleLine(true),
							)
						})

					// 1-Click Unfloat / Dock Back into Sidebar/Bottom slot or Main Tab Bar
					ui.ButtonBase().
						Label("Dock floating " + string(pid)).
						Tooltip(app.TP("float.dock_back")).
						OnClick(func() {
							app.DockFloatingPanelBack(pid)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 6),
							s.Gap(4),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.BorderStrong),
							s.Background(s.Palette.Surface),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconDockIn).Style(s.Width(11), s.Height(11), s.Shrink(0))
							ui.Text(func() string { return app.T("float.unfloat_btn") }).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Medium),
								s.SingleLine(true),
							)
						})

					// Close Floating Sub-Window
					ui.ButtonBase().
						Label("Close floating " + string(pid)).
						Tooltip(app.TP("conn.close")).
						OnClick(func() {
							app.CloseFloatingPanel(pid)
						}).
						Style(
							s.Width(22),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Danger)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconClose).Style(s.Width(10.5), s.Height(10.5))
						})
				})

			// Floating Sub-Window Content Body + Bottom-Right Corner Resize Grip
			ui.Show(func() bool { return !fw.Shaded.Get() }, func() {
				ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
						renderPanelBodyByID(app, pid, false)
					})

					// Bottom-Right Corner Resize Handle (16x16 subtle grip)
					ui.Column().
						PassThrough(true).
						Style(s.Width(s.Fill), s.Height(s.Fill), s.Justify(s.End), s.Align(s.End)).
						Children(func() {
							ui.Box().
								PassThrough(false).
								Label("Resize floating " + string(pid)).
								OnPointer(func(ev ui.PointerEvent) {
									switch ev.Kind {
									case ui.PointerPress:
										if ev.Button == 0 {
											app.BringFloatingToFront(pid)
											if fw.Maximized != nil {
												fw.Maximized.Set(false)
											}
											resizeActive = true
											resStartMouseX = ev.Window.X
											resStartMouseY = ev.Window.Y
											resOrigW = fw.Width.Peek()
											resOrigH = fw.Height.Peek()
										}
									case ui.PointerMove:
										if resizeActive {
											rawW := resOrigW + (ev.Window.X - resStartMouseX)
											rawH := resOrigH + (ev.Window.Y - resStartMouseY)
											var viewW, viewH float32
											if getViewport != nil {
												viewW, viewH = getViewport()
											}
											nw, nh := snapFloatingResize(fw.X.Peek(), fw.Y.Peek(), rawW, rawH, 250, 180, 1840, 1200, viewW, viewH, app.otherFloatingRects("panel:"+string(pid)))
											fw.Width.Set(nw)
											fw.Height.Set(nh)
										}
									case ui.PointerRelease, ui.PointerCancel:
										resizeActive = false
									}
								}).
								Style(
									s.Width(15),
									s.Height(15),
									s.Cursor(s.CursorResizeNWSE),
									s.BorderWidth(0, 2, 2, 0),
									s.BorderColor(s.Palette.BorderStrong),
								)
						})
				})
			})
		})
}


// FloatingTabWindow holds reactive geometry and window chrome state for a popped-out Main-View tab.
type FloatingTabWindow struct {
	TabID     string
	X         *ui.Signal[float32]
	Y         *ui.Signal[float32]
	Width     *ui.Signal[float32]
	Height    *ui.Signal[float32]
	Shaded    *ui.Signal[bool]
	Maximized *ui.Signal[bool]
}

// IsTabFloating reports reactively whether tabID is currently popped out into a floating window.
func (a *AppState) IsTabFloating(tabID string) bool {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return false
	}
	for _, ft := range a.FloatingTabs.Get() {
		if ft != nil && ft.TabID == tabID {
			return true
		}
	}
	return false
}

// IsTabFloatingPeek is the non-reactive snapshot variant of IsTabFloating.
func (a *AppState) IsTabFloatingPeek(tabID string) bool {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return false
	}
	for _, ft := range a.FloatingTabs.Peek() {
		if ft != nil && ft.TabID == tabID {
			return true
		}
	}
	return false
}

// FindFloatingTabWindow returns the FloatingTabWindow controller for tabID if currently floating.
func (a *AppState) FindFloatingTabWindow(tabID string) *FloatingTabWindow {
	if a == nil || a.FloatingTabs == nil {
		return nil
	}
	for _, ft := range a.FloatingTabs.Peek() {
		if ft != nil && ft.TabID == tabID {
			return ft
		}
	}
	return nil
}

// FloatTab pops a Main-View tab out into a draggable, resizable floating window at a cascade position.
func (a *AppState) FloatTab(tabID string) *FloatingTabWindow {
	if a == nil || a.FloatingTabs == nil {
		return nil
	}
	count := len(a.FloatingTabs.Peek())
	cascade := float32(count%5) * 28
	return a.FloatTabAt(tabID, 140+cascade, 68+cascade)
}

// FloatTabAt pops a Main-View tab out into a floating window positioned at (x, y) DIPs.
func (a *AppState) FloatTabAt(tabID string, x, y float32) *FloatingTabWindow {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return nil
	}
	tab := a.findTabByIDPeek(tabID)
	if tab == nil {
		return nil
	}
	if x < 16 {
		x = 16
	}
	if y < 34 {
		y = 34
	}
	cur := a.FloatingTabs.Peek()
	var existing *FloatingTabWindow
	rest := make([]*FloatingTabWindow, 0, len(cur)+1)
	for _, ft := range cur {
		if ft != nil && ft.TabID == tabID {
			existing = ft
		} else if ft != nil {
			rest = append(rest, ft)
		}
	}
	if existing != nil {
		existing.X.Set(x)
		existing.Y.Set(y)
		existing.Shaded.Set(false)
		rest = append(rest, existing)
		a.FloatingTabs.Set(rest)
	} else {
		defW, defH := float32(920), float32(580)
		if tab.Kind == TabKindRemoteTopo || tab.Kind == TabKindTopology {
			defW, defH = 1040, 640
		}
		existing = &FloatingTabWindow{
			TabID:     tabID,
			X:         ui.NewSignal(x),
			Y:         ui.NewSignal(y),
			Width:     ui.NewSignal(defW),
			Height:    ui.NewSignal(defH),
			Shaded:    ui.NewSignal(false),
			Maximized: ui.NewSignal(false),
		}
		rest = append(rest, existing)
		a.FloatingTabs.Set(rest)
	}
	a.pushFloatingZKey("tab:" + tabID)

	// If this tab was active in the main viewport, focus another docked tab so the main viewport stays useful.
	if a.ActiveTabID.Peek() == tabID {
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.ID != tabID && !a.IsTabFloatingPeek(candidate.ID) {
				a.SetActiveTab(candidate.ID)
				break
			}
		}
	}
	// Keep sidebar context bound to the newly floated tab since it is now frontmost and focused.
	a.SetFocusedTab(tabID)
	if a.StatusBanner != nil {
		a.StatusBanner.Set(tab.Title.Peek() + " -> " + a.TP("zone.floating"))
	}
	return existing
}

func (a *AppState) removeFloatingTabWindow(tabID string) {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return
	}
	cur := a.FloatingTabs.Peek()
	if len(cur) == 0 {
		return
	}
	next := make([]*FloatingTabWindow, 0, len(cur))
	removed := false
	for _, ft := range cur {
		if ft != nil && ft.TabID == tabID {
			removed = true
			continue
		}
		if ft != nil {
			next = append(next, ft)
		}
	}
	if removed {
		a.FloatingTabs.Set(next)
	}
	a.removeFloatingZKey("tab:" + tabID)
}

// DockFloatingTabBack docks a floating Main-View tab back into the main tab bar and activates it.
func (a *AppState) DockFloatingTabBack(tabID string) {
	if a == nil || tabID == "" {
		return
	}
	if ft := a.FindFloatingTabWindow(tabID); ft != nil {
		if ft.Maximized != nil {
			ft.Maximized.Set(false)
		}
		if ft.Shaded != nil {
			ft.Shaded.Set(false)
		}
	}
	a.removeFloatingTabWindow(tabID)
	if tab := a.findTabByIDPeek(tabID); tab != nil {
		a.SetActiveTab(tabID)
		a.SetFocusedTab(tabID)
		if a.StatusBanner != nil {
			a.StatusBanner.Set(tab.Title.Peek() + " -> " + a.TP("tab.dock_back"))
		}
	}
}

// BringFloatingTabToFront raises tabID to the top of the floating tab z-order stack.
func (a *AppState) BringFloatingTabToFront(tabID string) {
	if a == nil || a.FloatingTabs == nil {
		return
	}
	a.pushFloatingZKey("tab:" + tabID)
	if !a.isFloatingTabShadedPeek(tabID) {
		a.SetFocusedTab(tabID)
	}
	cur := a.FloatingTabs.Peek()
	if len(cur) <= 1 || cur[len(cur)-1].TabID == tabID {
		return
	}
	var target *FloatingTabWindow
	next := make([]*FloatingTabWindow, 0, len(cur))
	for _, ft := range cur {
		if ft != nil && ft.TabID == tabID {
			target = ft
		} else if ft != nil {
			next = append(next, ft)
		}
	}
	if target != nil {
		next = append(next, target)
		a.FloatingTabs.Set(next)
	}
}

func renderSingleFloatingTabWindow(app *AppState, ft *FloatingTabWindow, tab *TabSession, getViewport func() (float32, float32)) {
	tabID := ft.TabID

	var dragActive bool
	var dragStartMouseX, dragStartMouseY float32
	var dragOrigX, dragOrigY float32

	var resizeActive bool
	var resStartMouseX, resStartMouseY float32
	var resOrigW, resOrigH float32

	ui.Column().
		PassThrough(false).
		OnPressInside(func() {
			app.BringFloatingTabToFront(tabID)
		}).
		Style(
			s.Position(s.Absolute),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1.5),
			s.BorderColor(s.Palette.BorderStrong),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 40, Color: s.RGBA(0, 0, 0, 0.52)}),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				if ft.Maximized != nil && ft.Maximized.Get() {
					if ft.Shaded.Get() {
						return s.Of(s.Left(8), s.Top(32), s.Right(8), s.Width(s.Auto), s.Height(30))
					}
					return s.Of(
						s.Left(8),
						s.Top(32),
						s.Right(8),
						s.Bottom(8),
						s.Width(s.Auto),
						s.Height(s.Auto),
					)
				}
				x := ft.X.Get()
				y := ft.Y.Get()
				w := ft.Width.Get()
				h := ft.Height.Get()
				if ft.Shaded.Get() {
					h = 30
				}
				return s.Of(
					s.Left(x),
					s.Top(y),
					s.Width(w),
					s.Height(h),
				)
			}),
		).
		Children(func() {
			// Draggable Floating Tab Title Bar
			ui.Row().
				OnPointer(func(ev ui.PointerEvent) {
					switch ev.Kind {
					case ui.PointerPress:
						if ev.Button == 0 {
							if ev.Clicks >= 2 && ft.Maximized != nil {
								ft.Shaded.Set(false)
								app.BringFloatingTabToFront(tabID)
								ft.Maximized.Update(func(v bool) bool { return !v })
								dragActive = false
								return
							}
							app.BringFloatingTabToFront(tabID)
							if ft.Maximized != nil && ft.Maximized.Peek() {
								return
							}
							dragActive = true
							dragStartMouseX = ev.Window.X
							dragStartMouseY = ev.Window.Y
							dragOrigX = ft.X.Peek()
							dragOrigY = ft.Y.Peek()
						}
					case ui.PointerMove:
						if dragActive {
							rawX := dragOrigX + (ev.Window.X - dragStartMouseX)
							rawY := dragOrigY + (ev.Window.Y - dragStartMouseY)
							curH := ft.Height.Peek()
							if ft.Shaded.Peek() {
								curH = 30
							}
							var viewW, viewH float32
							if getViewport != nil {
								viewW, viewH = getViewport()
							}
							nx, ny := snapFloatingPosition(rawX, rawY, ft.Width.Peek(), curH, viewW, viewH, app.otherFloatingRects("tab:"+tabID))
							ft.X.Set(nx)
							ft.Y.Set(ny)
						}
					case ui.PointerRelease, ui.PointerCancel:
						dragActive = false
					}
				}).
				ContextMenu(func(m *ui.Menu) {
					m.Item(app.TP("float.os_win_menu")).OnClick(func() {
						app.DetachTabToOSWindow(tabID)
					})
					m.Item(app.TP("tab.dock_back")).OnClick(func() {
						app.DockFloatingTabBack(tabID)
					})
					m.Item(app.TP("menu.close_tab")).OnClick(func() {
						app.CloseTab(tabID)
					})
				}).
				Style(
					s.Width(s.Fill),
					s.Height(30),
					s.Padding(0, 6, 0, 9),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
					s.Cursor(s.CursorGrab),
					s.Shrink(0),
				).
				Children(func() {
					ui.Icon(TabProtocolIcon(tab)).Style(s.Width(12), s.Height(12), s.TextColor(s.Hex(tab.EffectiveBadgeHex())), s.Shrink(0))
					ui.Text(func() string { return tab.Title.Get() }).Style(
						s.FontSize(11.5),
						s.FontWeight(s.Semibold),
						s.SingleLine(true),
					)
					ui.Text(func() string { return app.T("float.badge") }).Style(
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.Padding(0, 4),
						s.SingleLine(true),
					)

					ui.Spacer()

					// Shade / Roll-up
					ui.ButtonBase().
						Label("Shade floating tab " + tabID).
						Tooltip(app.TP("float.shade_tip")).
						OnClick(func() {
							nowShaded := !ft.Shaded.Peek()
							ft.Shaded.Set(nowShaded)
							if nowShaded {
								if app.FocusedTabID != nil && app.FocusedTabID.Peek() == tabID {
									app.SetFocusedTab(app.ActiveTabID.Peek())
								}
							} else {
								app.BringFloatingTabToFront(tabID)
							}
						}).
						Style(
							s.Width(22), s.Height(22), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconWinMinimize).Style(s.Width(10.5), s.Height(10.5))
						})

					// Maximize / Restore
					ui.Dynamic(func() {
						isMax := ft.Maximized != nil && ft.Maximized.Get()
						ic := IconMaximize
						tip := app.TP("dialog.maximize_tip")
						if isMax {
							ic = IconWinRestore
							tip = app.TP("dialog.restore_tip")
						}
						ui.ButtonBase().
							Label("Maximize floating tab " + tabID).
							Tooltip(tip).
							OnClick(func() {
								if ft.Maximized == nil {
									ft.Maximized = ui.NewSignal(false)
								}
								ft.Shaded.Set(false)
								app.BringFloatingTabToFront(tabID)
								ft.Maximized.Update(func(v bool) bool { return !v })
							}).
							Style(
								s.Width(22), s.Height(22), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
								s.TextColor(s.Palette.TextMuted),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Icon(ic).Style(s.Width(10.5), s.Height(10.5))
							})
					})

					// 1-Click Detach Tab into Independent Native OS Window
					ui.ButtonBase().
						Label("Detach OS window tab " + tabID).
						Tooltip(app.TP("float.os_win_menu")).
						OnClick(func() {
							app.DetachTabToOSWindow(tabID)
						}).
						Style(
							s.Height(21), s.Padding(0, 6), s.Gap(4), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.Background(s.Palette.Surface),
							s.TextColor(s.Palette.Text),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconFloat).Style(s.Width(10.5), s.Height(10.5), s.Shrink(0))
							ui.Text(func() string { return app.T("float.os_win_btn") }).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Medium),
								s.SingleLine(true),
							)
						})

					// 1-Click Unfloat / Dock Back into Main Tab Bar
					ui.ButtonBase().
						Label("Dock floating tab " + tabID).
						Tooltip(app.TP("tab.dock_back")).
						OnClick(func() {
							app.DockFloatingTabBack(tabID)
						}).
						Style(
							s.Height(21), s.Padding(0, 6), s.Gap(4), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.Background(s.Palette.Surface),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconDockIn).Style(s.Width(11), s.Height(11), s.Shrink(0))
							ui.Text(func() string { return app.T("float.unfloat_btn") }).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Medium),
								s.SingleLine(true),
							)
						})

					// Close Tab
					ui.ButtonBase().
						Label("Close floating tab " + tabID).
						Tooltip(app.TP("menu.close_tab")).
						OnClick(func() {
							app.CloseTab(tabID)
						}).
						Style(
							s.Width(22), s.Height(22), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Danger)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconClose).Style(s.Width(10.5), s.Height(10.5))
						})
				})

			// Floating Tab Live Content Body + Corner Resize Grip
			ui.Show(func() bool { return !ft.Shaded.Get() }, func() {
				ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
						renderSingleTabBody(app, tab)
					})

					ui.Column().
						PassThrough(true).
						Style(s.Width(s.Fill), s.Height(s.Fill), s.Justify(s.End), s.Align(s.End)).
						Children(func() {
							ui.Box().
								PassThrough(false).
								Label("Resize floating tab " + tabID).
								OnPointer(func(ev ui.PointerEvent) {
									switch ev.Kind {
									case ui.PointerPress:
										if ev.Button == 0 {
											app.BringFloatingTabToFront(tabID)
											if ft.Maximized != nil {
												ft.Maximized.Set(false)
											}
											resizeActive = true
											resStartMouseX = ev.Window.X
											resStartMouseY = ev.Window.Y
											resOrigW = ft.Width.Peek()
											resOrigH = ft.Height.Peek()
										}
									case ui.PointerMove:
										if resizeActive {
											rawW := resOrigW + (ev.Window.X - resStartMouseX)
											rawH := resOrigH + (ev.Window.Y - resStartMouseY)
											var viewW, viewH float32
											if getViewport != nil {
												viewW, viewH = getViewport()
											}
											nw, nh := snapFloatingResize(ft.X.Peek(), ft.Y.Peek(), rawW, rawH, 360, 240, 1880, 1240, viewW, viewH, app.otherFloatingRects("tab:"+tabID))
											ft.Width.Set(nw)
											ft.Height.Set(nh)
										}
									case ui.PointerRelease, ui.PointerCancel:
										resizeActive = false
									}
								}).
								Style(
									s.Width(15), s.Height(15),
									s.Cursor(s.CursorResizeNWSE),
									s.BorderWidth(0, 2, 2, 0),
									s.BorderColor(s.Palette.BorderStrong),
								)
						})
				})
			})
		})
}
