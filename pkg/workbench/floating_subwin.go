// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file floating_subwin.go
 * @brief Undocked z-ordered floating, draggable, 8-way resizable, 8-zone Aero-Snap tiled,
 *        and viewport-responsive sub-window layer.
 * @ingroup workbench
 */
package workbench

import (
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// ZoneFloating marks a tool panel that has been undocked into a free-floating, draggable, resizable sub-window.
const ZoneFloating DockZone = "floating"

const (
	floatingSnapThreshold        float32 = 14
	floatingSnapSeamGap          float32 = 0
	floatingViewportMarginLeft   float32 = 0
	floatingViewportMarginTop    float32 = 0
	floatingViewportMarginRight  float32 = 0
	floatingViewportMarginBottom float32 = 0
)

const (
	edgePinLeft uint8 = 1 << iota
	edgePinRight
	edgePinTop
	edgePinBottom
)

func effectiveFloatingMarginBottom(_ *AppState) float32 {
	return floatingViewportMarginBottom
}

func (a *AppState) floatingSnapTickSignal() *ui.Signal[int] {
	if a == nil {
		return ui.NewSignal(0)
	}
	a.floatingSnapTickOnce.Do(func() {
		a.floatingSnapTick = ui.NewSignal(0)
	})
	return a.floatingSnapTick
}

func (a *AppState) bumpFloatingSnapTick() {
	if a == nil {
		return
	}
	sig := a.floatingSnapTickSignal()
	sig.Set(sig.Peek() + 1)
}

func clampArenaSplitPane(v, total, gap, firstMin, firstMax, secondMin float32) float32 {
	const splitMinPane float32 = 40
	fMin := max(firstMin, splitMinPane)
	sMin := max(secondMin, splitMinPane)
	if firstMax > 0 {
		v = min(v, max(firstMax, fMin))
	}
	if total > 0 {
		room := total - gap
		v = min(v, room-sMin)
	}
	return max(v, fMin)
}

func zoneMapHasAnyPanel(zones map[PanelID]DockZone, target DockZone) bool {
	for _, pid := range AllPanelIDs {
		if zones[pid] == target {
			return true
		}
	}
	return false
}

// computeMainArenaMetrics calculates the exact window-space origin (leftOffset, topOffset) and dimensions (arenaW, arenaH)
// of the Main View content container below the Main View Tab Strip and between Left/Right/Bottom sidebars.
func (a *AppState) computeMainArenaMetrics(reactive bool) (leftOffset, topOffset, arenaW, arenaH float32) {
	var ctx *ui.Context
	if reactive {
		ctx = ui.Current()
	} else if a != nil {
		a.postMu.Lock()
		ctx = a.uiCtx
		a.postMu.Unlock()
	}
	var winW, winH, barH float32
	if ctx != nil {
		if reactive {
			sz := ctx.Size().Get()
			winW, winH = sz.Width, sz.Height
			barH = ctx.TitleBar().Get().Height
		} else {
			sz := ctx.Size().Peek()
			winW, winH = sz.Width, sz.Height
			barH = ctx.TitleBar().Peek().Height
		}
	}
	if a == nil {
		return 0, 0, winW, winH
	}

	var compact, fs, focus, dragging, leftOpen, rightOpen, bottomOpen bool
	var leftW, rightW, bottomH float32
	var zones map[PanelID]DockZone
	if reactive {
		compact = a.CompactHeaderMode != nil && a.CompactHeaderMode.Get()
		fs = a.RemoteFullscreen != nil && a.RemoteFullscreen.Get()
		focus = a.FocusMode != nil && a.FocusMode.Get()
		dragging = a.DraggingPanel != nil && a.DraggingPanel.Get() != ""
		zones = a.PanelZones.Get()
		leftOpen = a.LeftDockOpen != nil && a.LeftDockOpen.Get()
		rightOpen = a.RightDockOpen != nil && a.RightDockOpen.Get()
		bottomOpen = a.BottomDockOpen != nil && a.BottomDockOpen.Get()
		if a.LeftSidebarWidth != nil {
			leftW = a.LeftSidebarWidth.Get()
		}
		if a.RightSidebarWidth != nil {
			rightW = a.RightSidebarWidth.Get()
		}
		if a.BottomDockHeight != nil {
			bottomH = a.BottomDockHeight.Get()
		}
	} else {
		compact = a.CompactHeaderMode != nil && a.CompactHeaderMode.Peek()
		fs = a.RemoteFullscreen != nil && a.RemoteFullscreen.Peek()
		focus = a.FocusMode != nil && a.FocusMode.Peek()
		dragging = a.DraggingPanel != nil && a.DraggingPanel.Peek() != ""
		zones = a.PanelZones.Peek()
		leftOpen = a.LeftDockOpen != nil && a.LeftDockOpen.Peek()
		rightOpen = a.RightDockOpen != nil && a.RightDockOpen.Peek()
		bottomOpen = a.BottomDockOpen != nil && a.BottomDockOpen.Peek()
		if a.LeftSidebarWidth != nil {
			leftW = a.LeftSidebarWidth.Peek()
		}
		if a.RightSidebarWidth != nil {
			rightW = a.RightSidebarWidth.Peek()
		}
		if a.BottomDockHeight != nil {
			bottomH = a.BottomDockHeight.Peek()
		}
	}

	if winW <= 0 || winH <= 0 {
		return a.floatingViewOriginX, a.floatingViewOriginY, a.floatingViewW, a.floatingViewH
	}

	topBarH := float32(0)
	if !compact && !fs {
		topBarH = max(barH, float32(28))
	}
	statusBarH := float32(0)
	if !fs {
		statusBarH = 24
	}
	midW := winW
	midH := max(0, winH-topBarH-statusBarH)

	hasLeft := zoneMapHasAnyPanel(zones, ZoneLeftTop) || zoneMapHasAnyPanel(zones, ZoneLeftBottom)
	leftCollapsed := focus || fs || (!dragging && (!leftOpen || !hasLeft))
	remainW := midW
	if !leftCollapsed {
		fMin, fMax, sMin := float32(0), float32(480), float32(400)
		if midW < 920 {
			fMin, fMax, sMin = 160, max(185, midW*0.28), 360
		}
		lw := clampArenaSplitPane(leftW, midW, 1, fMin, fMax, sMin)
		leftOffset = lw + 1
		remainW = max(0, midW-leftOffset)
	}

	hasRight := zoneMapHasAnyPanel(zones, ZoneRightTop) || zoneMapHasAnyPanel(zones, ZoneRightBottom)
	rightCollapsed := focus || fs || (!dragging && (!rightOpen || !hasRight))
	arenaW = remainW
	if !rightCollapsed {
		rMin, rMax, cMin := float32(0), float32(500), float32(320)
		if midW < 920 {
			rMin, rMax, cMin = 155, max(180, midW*0.32), 200
		}
		rw := clampArenaSplitPane(rightW, remainW, 1, rMin, rMax, cMin)
		arenaW = max(0, remainW-(rw+1))
	}

	hasBottom := zoneMapHasAnyPanel(zones, ZoneBottom)
	bottomCollapsed := focus || fs || (!dragging && (!bottomOpen || !hasBottom))
	centerH := midH
	if !bottomCollapsed {
		bh := clampArenaSplitPane(bottomH, midH, 1, 0, 440, 160)
		centerH = max(0, midH-(bh+1))
	}

	tabStripH := float32(0)
	if !fs {
		tabStripH = 30
	}
	topOffset = topBarH + tabStripH
	arenaH = max(0, centerH-tabStripH)
	return leftOffset, topOffset, arenaW, arenaH
}

// FloatingArenaMetricsPeek returns the non-reactive snapshot of the Main View floating arena origin and size.
func (a *AppState) FloatingArenaMetricsPeek() (leftOffset, topOffset, arenaW, arenaH float32) {
	return a.computeMainArenaMetrics(false)
}

// floatingRect represents the arena-local bounds of an open floating sub-window or floating tab.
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

// snapFloatingPosition applies magnetic edge snapping during drag against Main-View arena edges and peer floating windows.
func snapFloatingPosition(x, y, w, h, viewW, viewH float32, peers []floatingRect) (float32, float32) {
	return snapFloatingPositionWithBottom(x, y, w, h, viewW, viewH, floatingViewportMarginBottom, peers)
}

func snapFloatingPositionWithBottom(x, y, w, h, viewW, viewH, bottomMargin float32, peers []floatingRect) (float32, float32) {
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

	// Main-View arena magnetic edges
	tryX(floatingViewportMarginLeft)
	tryY(floatingViewportMarginTop)
	if viewW > 0 {
		tryX(viewW - floatingViewportMarginRight - w)
	}
	if viewH > 0 {
		tryY(viewH - bottomMargin - h)
	}

	// Peer floating window magnetic edges (edge-to-edge docking and flush alignment)
	for _, p := range peers {
		if rangesOverlapWithMargin(y, y+h, p.Y, p.Y+p.H, floatingSnapThreshold) {
			tryX(p.X + p.W)     // left edge -> peer right edge
			tryX(p.X - w)       // right edge -> peer left edge
			tryX(p.X)           // flush left align
			tryX(p.X + p.W - w) // flush right align
		}
		if rangesOverlapWithMargin(x, x+w, p.X, p.X+p.W, floatingSnapThreshold) {
			tryY(p.Y + p.H)     // top edge -> peer bottom edge
			tryY(p.Y - h)       // bottom edge -> peer top edge
			tryY(p.Y)           // flush top align
			tryY(p.Y + p.H - h) // flush bottom align
		}
	}

	// Clamp strictly inside the Main-View arena so titlebars remain reachable and never exceed arena top/left
	if snappedX < 0 {
		snappedX = 0
	}
	if snappedY < 0 {
		snappedY = 0
	}
	if viewW > 0 {
		maxX := max(float32(0), viewW-60)
		if snappedX > maxX {
			snappedX = maxX
		}
	}
	if viewH > 0 {
		maxY := max(float32(0), viewH-30)
		if snappedY > maxY {
			snappedY = maxY
		}
	}
	return snappedX, snappedY
}

// FloatingSnapZone identifies desktop-style edge/corner tiling targets inside the Main View arena.
type FloatingSnapZone string

const (
	SnapNone        FloatingSnapZone = ""
	SnapLeft        FloatingSnapZone = "left"
	SnapRight       FloatingSnapZone = "right"
	SnapTop         FloatingSnapZone = "top"
	SnapBottom      FloatingSnapZone = "bottom"
	SnapTopLeft     FloatingSnapZone = "top_left"
	SnapBottomLeft  FloatingSnapZone = "bottom_left"
	SnapTopRight    FloatingSnapZone = "top_right"
	SnapBottomRight FloatingSnapZone = "bottom_right"
)

func snapZoneIsLeft(z FloatingSnapZone) bool {
	return z == SnapLeft || z == SnapTopLeft || z == SnapBottomLeft
}

func snapZoneIsRight(z FloatingSnapZone) bool {
	return z == SnapRight || z == SnapTopRight || z == SnapBottomRight
}

func snapZoneIsTop(z FloatingSnapZone) bool {
	return z == SnapTop || z == SnapTopLeft || z == SnapTopRight
}

func snapZoneIsBottom(z FloatingSnapZone) bool {
	return z == SnapBottom || z == SnapBottomLeft || z == SnapBottomRight
}

func floatingSnapPreviewSignal(app *AppState) *ui.Signal[FloatingSnapZone] {
	if app == nil {
		return ui.NewSignal(SnapNone)
	}
	app.floatingSnapOnce.Do(func() {
		app.floatingSnapSig = ui.NewSignal(SnapNone)
	})
	return app.floatingSnapSig
}

// detectFloatingSnapZone inspects arena-local pointer coordinates during a titlebar drag and returns
// the matching desktop Aero-Snap edge or corner tile across all 8 zones
// (Left, Right, Top, Bottom, TopLeft, BottomLeft, TopRight, BottomRight).
func detectFloatingSnapZone(cursorX, cursorY, viewW, viewH float32) FloatingSnapZone {
	if viewW < 320 || viewH < 240 {
		return SnapNone
	}
	const (
		edgeBandX      float32 = 24
		cornerBandY    float32 = 104
		topBottomEdgeY float32 = 38
		cornerBandX    float32 = 168
	)
	nearLeft := cursorX <= edgeBandX
	nearRight := cursorX >= viewW-edgeBandX
	nearTopCornerY := cursorY <= cornerBandY
	nearBottomCornerY := cursorY >= viewH-cornerBandY

	if nearLeft {
		if nearTopCornerY {
			return SnapTopLeft
		}
		if nearBottomCornerY {
			return SnapBottomLeft
		}
		return SnapLeft
	}
	if nearRight {
		if nearTopCornerY {
			return SnapTopRight
		}
		if nearBottomCornerY {
			return SnapBottomRight
		}
		return SnapRight
	}
	if cursorY <= topBottomEdgeY {
		if cursorX <= cornerBandX {
			return SnapTopLeft
		}
		if cursorX >= viewW-cornerBandX {
			return SnapTopRight
		}
		return SnapTop
	}
	if cursorY >= viewH-topBottomEdgeY {
		if cursorX <= cornerBandX {
			return SnapBottomLeft
		}
		if cursorX >= viewW-cornerBandX {
			return SnapBottomRight
		}
		return SnapBottom
	}
	return SnapNone
}

// computeFloatingSnapRect returns the default 50%/100% tiled target rectangle inside the Main View arena for zone.
func computeFloatingSnapRect(zone FloatingSnapZone, viewW, viewH float32) (x, y, w, h float32, ok bool) {
	return computeFloatingSnapRectForApp(nil, zone, 0, 0, 100, 80, viewW, viewH)
}

func computeFloatingSnapRectForApp(
	app *AppState,
	zone FloatingSnapZone,
	ratioW, ratioH, minW, minH, viewW, viewH float32,
) (x, y, w, h float32, ok bool) {
	if zone == SnapNone || viewW < 240 || viewH < 180 {
		return 0, 0, 0, 0, false
	}
	left := floatingViewportMarginLeft
	top := floatingViewportMarginTop
	bottomMargin := effectiveFloatingMarginBottom(app)
	totalW := viewW - left - floatingViewportMarginRight
	totalH := viewH - top - bottomMargin
	if totalW < 200 || totalH < 150 {
		return 0, 0, 0, 0, false
	}
	usableW := max(float32(1), totalW-floatingSnapSeamGap)
	usableH := max(float32(1), totalH-floatingSnapSeamGap)

	rW := float32(0.5)
	if ratioW > 0 {
		rW = ratioW
	}
	effMinW := min(minW, usableW*0.5)
	effMaxW := max(effMinW, usableW-effMinW)
	leftRatioW := rW
	if snapZoneIsRight(zone) {
		leftRatioW = 1.0 - rW
	}
	leftTileW := float32(int(min(effMaxW, max(effMinW, usableW*leftRatioW)) + 0.5))
	rightTileX := left + leftTileW + floatingSnapSeamGap
	rightTileW := max(float32(1), usableW-leftTileW)

	rH := float32(0.5)
	if ratioH > 0 {
		rH = ratioH
	}
	effMinH := min(minH, usableH*0.5)
	effMaxH := max(effMinH, usableH-effMinH)
	topRatioH := rH
	if snapZoneIsBottom(zone) {
		topRatioH = 1.0 - rH
	}
	topTileH := float32(int(min(effMaxH, max(effMinH, usableH*topRatioH)) + 0.5))
	botTileY := top + topTileH + floatingSnapSeamGap
	botTileH := max(float32(1), usableH-topTileH)

	switch zone {
	case SnapLeft:
		return left, top, leftTileW, totalH, true
	case SnapRight:
		return rightTileX, top, rightTileW, totalH, true
	case SnapTop:
		return left, top, totalW, topTileH, true
	case SnapBottom:
		return left, botTileY, totalW, botTileH, true
	case SnapTopLeft:
		return left, top, leftTileW, topTileH, true
	case SnapBottomLeft:
		return left, botTileY, leftTileW, botTileH, true
	case SnapTopRight:
		return rightTileX, top, rightTileW, topTileH, true
	case SnapBottomRight:
		return rightTileX, botTileY, rightTileW, botTileH, true
	default:
		return 0, 0, 0, 0, false
	}
}

type activeSnappedTile struct {
	key        string
	minW, minH float32
	zone       FloatingSnapZone
	getRatioW  func() float32
	getRatioH  func() float32
	setRatioW  func(float32)
	setRatioH  func(float32)
	setRect    func(x, y, w, h float32)
}

func (a *AppState) collectActiveSnappedTiles() []activeSnappedTile {
	if a == nil {
		return nil
	}
	var out []activeSnappedTile
	if a.FloatingWindows != nil {
		zones := a.PanelZones.Peek()
		for _, item := range a.FloatingWindows.Peek() {
			fw := item
			if fw == nil || zones[fw.Panel] != ZoneFloating || fw.SnapZone == SnapNone {
				continue
			}
			if fw.Maximized != nil && fw.Maximized.Peek() {
				continue
			}
			out = append(out, activeSnappedTile{
				key:       "panel:" + string(fw.Panel),
				minW:      220,
				minH:      140,
				zone:      fw.SnapZone,
				getRatioW: func() float32 { return fw.SnapRatioW },
				getRatioH: func() float32 { return fw.SnapRatioH },
				setRatioW: func(v float32) { fw.SnapRatioW = v },
				setRatioH: func(v float32) { fw.SnapRatioH = v },
				setRect: func(x, y, w, h float32) {
					fw.X.Set(x)
					fw.Y.Set(y)
					fw.Width.Set(w)
					fw.Height.Set(h)
				},
			})
		}
	}
	if a.FloatingTabs != nil {
		for _, item := range a.FloatingTabs.Peek() {
			ft := item
			if ft == nil || ft.SnapZone == SnapNone {
				continue
			}
			if ft.Maximized != nil && ft.Maximized.Peek() {
				continue
			}
			out = append(out, activeSnappedTile{
				key:       "tab:" + ft.TabID,
				minW:      240,
				minH:      150,
				zone:      ft.SnapZone,
				getRatioW: func() float32 { return ft.SnapRatioW },
				getRatioH: func() float32 { return ft.SnapRatioH },
				setRatioW: func(v float32) { ft.SnapRatioW = v },
				setRatioH: func(v float32) { ft.SnapRatioH = v },
				setRect: func(x, y, w, h float32) {
					ft.X.Set(x)
					ft.Y.Set(y)
					ft.Width.Set(w)
					ft.Height.Set(h)
				},
			})
		}
	}
	return out
}

// complementarySnapRatios inspects already-snapped peers so snapping a window next to resized tiles
// inherits the exact matching/complementary split ratio and keeps the + cross seam straight.
func (a *AppState) complementarySnapRatios(excludeKey string, zone FloatingSnapZone) (ratioW, ratioH float32) {
	tiles := a.collectActiveSnappedTiles()
	if snapZoneIsLeft(zone) {
		for _, t := range tiles {
			if t.key != excludeKey && snapZoneIsLeft(t.zone) && t.getRatioW() > 0 {
				ratioW = t.getRatioW()
				break
			}
		}
		if ratioW == 0 {
			for _, t := range tiles {
				if t.key != excludeKey && snapZoneIsRight(t.zone) && t.getRatioW() > 0 {
					ratioW = 1.0 - t.getRatioW()
					break
				}
			}
		}
	} else if snapZoneIsRight(zone) {
		for _, t := range tiles {
			if t.key != excludeKey && snapZoneIsRight(t.zone) && t.getRatioW() > 0 {
				ratioW = t.getRatioW()
				break
			}
		}
		if ratioW == 0 {
			for _, t := range tiles {
				if t.key != excludeKey && snapZoneIsLeft(t.zone) && t.getRatioW() > 0 {
					ratioW = 1.0 - t.getRatioW()
					break
				}
			}
		}
	}
	if snapZoneIsTop(zone) {
		for _, t := range tiles {
			if t.key != excludeKey && snapZoneIsTop(t.zone) && t.getRatioH() > 0 {
				ratioH = t.getRatioH()
				break
			}
		}
		if ratioH == 0 {
			for _, t := range tiles {
				if t.key != excludeKey && snapZoneIsBottom(t.zone) && t.getRatioH() > 0 {
					ratioH = 1.0 - t.getRatioH()
					break
				}
			}
		}
	} else if snapZoneIsBottom(zone) {
		for _, t := range tiles {
			if t.key != excludeKey && snapZoneIsBottom(t.zone) && t.getRatioH() > 0 {
				ratioH = t.getRatioH()
				break
			}
		}
		if ratioH == 0 {
			for _, t := range tiles {
				if t.key != excludeKey && snapZoneIsTop(t.zone) && t.getRatioH() > 0 {
					ratioH = 1.0 - t.getRatioH()
					break
				}
			}
		}
	}
	return ratioW, ratioH
}

// applyCoupledSplitRatios updates all open snapped tiles sharing the vertical (leftRatioW > 0)
// and/or horizontal (topRatioH > 0) split dividers in lockstep.
func (a *AppState) applyCoupledSplitRatios(leftRatioW, topRatioH, viewW, viewH float32, adjustW, adjustH bool) {
	if a == nil || viewW < 240 || viewH < 180 {
		return
	}
	totalW := viewW - floatingViewportMarginLeft - floatingViewportMarginRight
	totalH := viewH - floatingViewportMarginTop - effectiveFloatingMarginBottom(a)
	usableW := max(float32(1), totalW-floatingSnapSeamGap)
	usableH := max(float32(1), totalH-floatingSnapSeamGap)

	tiles := a.collectActiveSnappedTiles()
	if adjustW {
		minLeftW := float32(180)
		minRightW := float32(180)
		for _, t := range tiles {
			if snapZoneIsLeft(t.zone) && t.minW > minLeftW {
				minLeftW = t.minW
			}
			if snapZoneIsRight(t.zone) && t.minW > minRightW {
				minRightW = t.minW
			}
		}
		minRatioW := min(float32(0.45), minLeftW/usableW)
		maxRatioW := max(float32(0.55), 1.0-(minRightW/usableW))
		leftRatioW = min(maxRatioW, max(minRatioW, leftRatioW))
	}
	if adjustH {
		minTopH := float32(130)
		minBotH := float32(130)
		for _, t := range tiles {
			if snapZoneIsTop(t.zone) && t.minH > minTopH {
				minTopH = t.minH
			}
			if snapZoneIsBottom(t.zone) && t.minH > minBotH {
				minBotH = t.minH
			}
		}
		minRatioH := min(float32(0.45), minTopH/usableH)
		maxRatioH := max(float32(0.55), 1.0-(minBotH/usableH))
		topRatioH = min(maxRatioH, max(minRatioH, topRatioH))
	}

	for _, t := range tiles {
		if adjustW {
			if snapZoneIsLeft(t.zone) {
				t.setRatioW(leftRatioW)
			} else if snapZoneIsRight(t.zone) {
				t.setRatioW(1.0 - leftRatioW)
			}
		}
		if adjustH {
			if snapZoneIsTop(t.zone) {
				t.setRatioH(topRatioH)
			} else if snapZoneIsBottom(t.zone) {
				t.setRatioH(1.0 - topRatioH)
			}
		}
		if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(a, t.zone, t.getRatioW(), t.getRatioH(), t.minW, t.minH, viewW, viewH); ok {
			t.setRect(sx, sy, sw, sh)
		}
	}
	a.bumpFloatingSnapTick()
}

func (a *AppState) applyCoupledSnapInnerResize(
	zone FloatingSnapZone,
	resOrigW, resOrigH, dx, dy, viewW, viewH float32,
	adjustW, adjustH bool,
) {
	totalW := viewW - floatingViewportMarginLeft - floatingViewportMarginRight
	totalH := viewH - floatingViewportMarginTop - effectiveFloatingMarginBottom(a)
	usableW := max(float32(1), totalW-floatingSnapSeamGap)
	usableH := max(float32(1), totalH-floatingSnapSeamGap)

	var leftRatioW, topRatioH float32
	if adjustW {
		if snapZoneIsLeft(zone) {
			leftRatioW = (resOrigW + dx) / usableW
		} else if snapZoneIsRight(zone) {
			rightRatioW := (resOrigW - dx) / usableW
			leftRatioW = 1.0 - rightRatioW
		}
	}
	if adjustH {
		if snapZoneIsTop(zone) {
			topRatioH = (resOrigH + dy) / usableH
		} else if snapZoneIsBottom(zone) {
			botRatioH := (resOrigH - dy) / usableH
			topRatioH = 1.0 - botRatioH
		}
	}
	a.applyCoupledSplitRatios(leftRatioW, topRatioH, viewW, viewH, adjustW, adjustH)
}

// activeSnapCrossIntersection returns the live (splitX, splitY) center cross point whenever active snapped tiles
// span both a horizontal split (Left/Right) and a vertical split (Top/Bottom).
func (a *AppState) activeSnapCrossIntersection(viewW, viewH float32) (splitX, splitY, leftRatioW, topRatioH float32, ok bool) {
	if a == nil || viewW < 240 || viewH < 180 {
		return 0, 0, 0, 0, false
	}
	tiles := a.collectActiveSnappedTiles()
	if len(tiles) < 2 {
		return 0, 0, 0, 0, false
	}
	hasH := false
	hasV := false
	leftRatioW = 0.5
	topRatioH = 0.5
	gotRW := false
	gotRH := false
	for _, t := range tiles {
		if snapZoneIsLeft(t.zone) {
			hasH = true
			if !gotRW && t.getRatioW() > 0 {
				leftRatioW = t.getRatioW()
				gotRW = true
			}
		} else if snapZoneIsRight(t.zone) {
			hasH = true
			if !gotRW && t.getRatioW() > 0 {
				leftRatioW = 1.0 - t.getRatioW()
				gotRW = true
			}
		}
		if snapZoneIsTop(t.zone) {
			hasV = true
			if !gotRH && t.getRatioH() > 0 {
				topRatioH = t.getRatioH()
				gotRH = true
			}
		} else if snapZoneIsBottom(t.zone) {
			hasV = true
			if !gotRH && t.getRatioH() > 0 {
				topRatioH = 1.0 - t.getRatioH()
				gotRH = true
			}
		}
	}
	if !hasH || !hasV {
		return 0, 0, 0, 0, false
	}
	usableW := max(float32(1), viewW-floatingViewportMarginLeft-floatingViewportMarginRight-floatingSnapSeamGap)
	usableH := max(float32(1), viewH-floatingViewportMarginTop-effectiveFloatingMarginBottom(a)-floatingSnapSeamGap)
	splitX = floatingViewportMarginLeft + usableW*leftRatioW
	splitY = floatingViewportMarginTop + usableH*topRatioH
	return splitX, splitY, leftRatioW, topRatioH, true
}

// isSnapInnerResizeDir reports whether resizing along dir adjusts only the free inner border(s) of zone
// without detaching its outer viewport-docked edges, allowing custom width/height split ratios to scale on window resize.
func isSnapInnerResizeDir(zone FloatingSnapZone, dir string) (keepSnap, adjustsW, adjustsH bool) {
	switch zone {
	case SnapLeft:
		if dir == "e" {
			return true, true, false
		}
	case SnapRight:
		if dir == "w" {
			return true, true, false
		}
	case SnapTop:
		if dir == "s" {
			return true, false, true
		}
	case SnapBottom:
		if dir == "n" {
			return true, false, true
		}
	case SnapTopLeft:
		switch dir {
		case "e":
			return true, true, false
		case "s":
			return true, false, true
		case "se":
			return true, true, true
		}
	case SnapBottomLeft:
		switch dir {
		case "e":
			return true, true, false
		case "n":
			return true, false, true
		case "ne":
			return true, true, true
		}
	case SnapTopRight:
		switch dir {
		case "w":
			return true, true, false
		case "s":
			return true, false, true
		case "sw":
			return true, true, true
		}
	case SnapBottomRight:
		switch dir {
		case "w":
			return true, true, false
		case "n":
			return true, false, true
		case "nw":
			return true, true, true
		}
	}
	return false, false, false
}

func computeFloatingEdgePins(app *AppState, x, y, w, h float32, shaded bool, viewW, viewH float32) uint8 {
	if viewW <= 0 || viewH <= 0 {
		return 0
	}
	const pinTol float32 = 3.5
	bottomMargin := effectiveFloatingMarginBottom(app)
	var mask uint8
	if absFloat32(x-floatingViewportMarginLeft) <= pinTol {
		mask |= edgePinLeft
	}
	if absFloat32((x+w)-(viewW-floatingViewportMarginRight)) <= pinTol {
		mask |= edgePinRight
	}
	if absFloat32(y-floatingViewportMarginTop) <= pinTol {
		mask |= edgePinTop
	}
	if !shaded && absFloat32((y+h)-(viewH-bottomMargin)) <= pinTol {
		mask |= edgePinBottom
	}
	return mask
}

func reflowFreeFloatingBoundsWithOffset(
	app *AppState,
	x, y, w, h, minW, minH float32,
	shaded bool,
	pins uint8,
	deltaLeft, deltaTop, oldW, oldH, newW, newH float32,
) (nx, ny, nw, nh float32, nextPins uint8) {
	nx, ny, nw, nh = x, y, w, h
	if newW <= 0 || newH <= 0 {
		return nx, ny, nw, nh, pins
	}
	bottomMargin := effectiveFloatingMarginBottom(app)
	availW := max(min(minW, newW), newW-floatingViewportMarginLeft-floatingViewportMarginRight)
	availH := max(min(minH, newH), newH-floatingViewportMarginTop-bottomMargin)

	if oldW > 0 && oldH > 0 {
		effPins := pins

		// Horizontal axis: honor dual-pinned stretch, right-edge/sidebar follow, left-edge/sidebar follow,
		// or keep unpinned free-floating windows stationary in window space (-deltaLeft) unless pushed by overflow.
		switch {
		case (effPins&edgePinLeft) != 0 && (effPins&edgePinRight) != 0:
			nx = floatingViewportMarginLeft
			nw = availW
		case (effPins & edgePinRight) != 0:
			nw = min(w, availW)
			nx = max(float32(0), newW-floatingViewportMarginRight-nw)
		case (effPins & edgePinLeft) != 0:
			nx = floatingViewportMarginLeft
			nw = min(w, availW)
		default:
			nx = x - deltaLeft
			if nw > availW {
				nw = availW
			}
			if nx < floatingViewportMarginLeft {
				nx = floatingViewportMarginLeft
			}
			if nx+nw > newW-floatingViewportMarginRight {
				nx = max(floatingViewportMarginLeft, newW-floatingViewportMarginRight-nw)
			}
			maxReachX := max(float32(0), newW-60)
			if nx > maxReachX {
				nx = maxReachX
			}
		}

		// Vertical axis: honor dual-pinned stretch, bottom-edge/dock follow, top-edge follow, or stationary (-deltaTop).
		switch {
		case !shaded && (effPins&edgePinTop) != 0 && (effPins&edgePinBottom) != 0:
			ny = floatingViewportMarginTop
			nh = availH
		case !shaded && (effPins&edgePinBottom) != 0:
			nh = min(h, availH)
			ny = max(float32(0), newH-bottomMargin-nh)
		case (effPins & edgePinTop) != 0:
			ny = floatingViewportMarginTop
			if !shaded {
				nh = min(h, availH)
			}
		default:
			ny = y - deltaTop
			if ny < floatingViewportMarginTop {
				ny = floatingViewportMarginTop
			}
			if shaded {
				maxReachY := max(float32(0), newH-30)
				if ny > maxReachY {
					ny = maxReachY
				}
			} else {
				if nh > availH {
					nh = availH
				}
				if ny+nh > newH-bottomMargin {
					ny = max(floatingViewportMarginTop, newH-bottomMargin-nh)
				}
				maxReachY := max(float32(0), newH-30)
				if ny > maxReachY {
					ny = maxReachY
				}
			}
		}
		return nx, ny, nw, nh, effPins
	}

	// Initial arena observation (oldW == 0): clamp inside arena and initialize magnetic edge-pin flags.
	if nw > availW {
		nw = availW
	}
	if nx < floatingViewportMarginLeft {
		nx = floatingViewportMarginLeft
	}
	if nx+nw > newW-floatingViewportMarginRight {
		nx = max(floatingViewportMarginLeft, newW-floatingViewportMarginRight-nw)
	}
	if !shaded {
		if nh > availH {
			nh = availH
		}
		if ny+nh > newH-bottomMargin {
			ny = max(floatingViewportMarginTop, newH-bottomMargin-nh)
		}
	}
	if ny < floatingViewportMarginTop {
		ny = floatingViewportMarginTop
	}
	maxReachX := max(float32(0), newW-60)
	if nx > maxReachX {
		nx = maxReachX
	}
	maxReachY := max(float32(0), newH-30)
	if ny > maxReachY {
		ny = maxReachY
	}
	nextPins = computeFloatingEdgePins(app, nx, ny, nw, nh, shaded, newW, newH)
	return nx, ny, nw, nh, nextPins
}

func (a *AppState) reflowFloatingWindowsForViewport(oldW, oldH, newW, newH float32) {
	a.reflowFloatingWindowsForArena(0, 0, oldW, oldH, newW, newH)
}

// reflowFloatingWindowsForArena updates all Aero-Snapped, sidebar-adsorbed, and free-floating panels and tabs
// synchronously whenever the Main View arena origin or size changes (OS window resize, Left/Right/Bottom sidebar toggle or splitter drag).
func (a *AppState) reflowFloatingWindowsForArena(deltaLeft, deltaTop, oldW, oldH, newW, newH float32) {
	if a == nil || newW <= 0 || newH <= 0 {
		return
	}
	a.floatingViewW = newW
	a.floatingViewH = newH
	arenaChanged := oldW != newW || oldH != newH || deltaLeft != 0 || deltaTop != 0

	if a.FloatingWindows != nil {
		zones := a.PanelZones.Peek()
		for _, fw := range a.FloatingWindows.Peek() {
			if fw == nil || zones[fw.Panel] != ZoneFloating {
				continue
			}
			if fw.SnapZone != SnapNone {
				if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(a, fw.SnapZone, fw.SnapRatioW, fw.SnapRatioH, 220, 140, newW, newH); ok {
					if fw.X.Peek() != sx {
						fw.X.Set(sx)
					}
					if fw.Y.Peek() != sy {
						fw.Y.Set(sy)
					}
					if fw.Width.Peek() != sw {
						fw.Width.Set(sw)
					}
					if fw.Height.Peek() != sh {
						fw.Height.Set(sh)
					}
				}
				continue
			}
			if !arenaChanged {
				continue
			}
			if fw.Maximized != nil && fw.Maximized.Peek() {
				continue
			}
			shaded := fw.Shaded != nil && fw.Shaded.Peek()
			nx, ny, nw, nh, nextPins := reflowFreeFloatingBoundsWithOffset(
				a,
				fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(),
				220, 140,
				shaded,
				fw.EdgePinMask,
				deltaLeft, deltaTop, oldW, oldH, newW, newH,
			)
			fw.EdgePinMask = nextPins
			if fw.X.Peek() != nx {
				fw.X.Set(nx)
			}
			if fw.Y.Peek() != ny {
				fw.Y.Set(ny)
			}
			if fw.Width.Peek() != nw {
				fw.Width.Set(nw)
			}
			if fw.Height.Peek() != nh {
				fw.Height.Set(nh)
			}
		}
	}

	if a.FloatingTabs != nil {
		for _, ft := range a.FloatingTabs.Peek() {
			if ft == nil {
				continue
			}
			if ft.SnapZone != SnapNone {
				if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(a, ft.SnapZone, ft.SnapRatioW, ft.SnapRatioH, 240, 150, newW, newH); ok {
					if ft.X.Peek() != sx {
						ft.X.Set(sx)
					}
					if ft.Y.Peek() != sy {
						ft.Y.Set(sy)
					}
					if ft.Width.Peek() != sw {
						ft.Width.Set(sw)
					}
					if ft.Height.Peek() != sh {
						ft.Height.Set(sh)
					}
				}
				continue
			}
			if !arenaChanged {
				continue
			}
			if ft.Maximized != nil && ft.Maximized.Peek() {
				continue
			}
			shaded := ft.Shaded != nil && ft.Shaded.Peek()
			nx, ny, nw, nh, nextPins := reflowFreeFloatingBoundsWithOffset(
				a,
				ft.X.Peek(), ft.Y.Peek(), ft.Width.Peek(), ft.Height.Peek(),
				240, 150,
				shaded,
				ft.EdgePinMask,
				deltaLeft, deltaTop, oldW, oldH, newW, newH,
			)
			ft.EdgePinMask = nextPins
			if ft.X.Peek() != nx {
				ft.X.Set(nx)
			}
			if ft.Y.Peek() != ny {
				ft.Y.Set(ny)
			}
			if ft.Width.Peek() != nw {
				ft.Width.Set(nw)
			}
			if ft.Height.Peek() != nh {
				ft.Height.Set(nh)
			}
		}
	}
	if arenaChanged {
		a.bumpFloatingSnapTick()
	}
}

// snapFloatingResize8Way computes new (X, Y, W, H) for 8-directional edge & corner resizing ("n","s","w","e","nw","ne","sw","se")
// with magnetic snapping against main-window viewport margins and peer floating windows.
func snapFloatingResize8Way(
	dir string,
	origX, origY, origW, origH, dx, dy float32,
	minW, minH, maxW, maxH, viewW, viewH float32,
	peers []floatingRect,
) (nx, ny, nw, nh float32) {
	return snapFloatingResize8WayWithBottom(dir, origX, origY, origW, origH, dx, dy, minW, minH, maxW, maxH, viewW, viewH, floatingViewportMarginBottom, peers)
}

func snapFloatingResize8WayWithBottom(
	dir string,
	origX, origY, origW, origH, dx, dy float32,
	minW, minH, maxW, maxH, viewW, viewH, bottomMargin float32,
	peers []floatingRect,
) (nx, ny, nw, nh float32) {
	if viewW > 0 {
		maxW = max(maxW, viewW-floatingViewportMarginLeft-floatingViewportMarginRight)
	}
	if viewH > 0 {
		maxH = max(maxH, viewH-floatingViewportMarginTop-bottomMargin)
	}
	nx, ny, nw, nh = origX, origY, origW, origH
	hasN := dir == "n" || dir == "nw" || dir == "ne"
	hasS := dir == "s" || dir == "sw" || dir == "se"
	hasW := dir == "w" || dir == "nw" || dir == "sw"
	hasE := dir == "e" || dir == "ne" || dir == "se"

	if hasE {
		candW := min(maxW, max(minW, origW+dx))
		bestDW := floatingSnapThreshold + 1
		snappedW := candW
		tryRight := func(targetRight float32) {
			cw := targetRight - origX
			if cw < minW || cw > maxW {
				return
			}
			d := absFloat32(cw - candW)
			if d <= floatingSnapThreshold && d < bestDW {
				bestDW = d
				snappedW = cw
			}
		}
		if viewW > 0 {
			tryRight(viewW - floatingViewportMarginRight)
		}
		for _, p := range peers {
			if rangesOverlapWithMargin(ny, ny+nh, p.Y, p.Y+p.H, floatingSnapThreshold) {
				tryRight(p.X)
				tryRight(p.X + p.W)
			}
		}
		nw = snappedW
	} else if hasW {
		rightAnchor := origX + origW
		candW := min(maxW, max(minW, origW-dx))
		candX := rightAnchor - candW
		bestDX := floatingSnapThreshold + 1
		snappedX := candX
		tryLeft := func(targetLeft float32) {
			cw := rightAnchor - targetLeft
			if cw < minW || cw > maxW {
				return
			}
			d := absFloat32(targetLeft - candX)
			if d <= floatingSnapThreshold && d < bestDX {
				bestDX = d
				snappedX = targetLeft
			}
		}
		tryLeft(floatingViewportMarginLeft)
		for _, p := range peers {
			if rangesOverlapWithMargin(ny, ny+nh, p.Y, p.Y+p.H, floatingSnapThreshold) {
				tryLeft(p.X)
				tryLeft(p.X + p.W)
			}
		}
		if snappedX < 0 {
			snappedX = 0
		}
		nw = min(maxW, max(minW, rightAnchor-snappedX))
		nx = rightAnchor - nw
	}

	if hasS {
		candH := min(maxH, max(minH, origH+dy))
		bestDH := floatingSnapThreshold + 1
		snappedH := candH
		tryBottom := func(targetBottom float32) {
			ch := targetBottom - origY
			if ch < minH || ch > maxH {
				return
			}
			d := absFloat32(ch - candH)
			if d <= floatingSnapThreshold && d < bestDH {
				bestDH = d
				snappedH = ch
			}
		}
		if viewH > 0 {
			tryBottom(viewH - bottomMargin)
		}
		for _, p := range peers {
			if rangesOverlapWithMargin(nx, nx+nw, p.X, p.X+p.W, floatingSnapThreshold) {
				tryBottom(p.Y)
				tryBottom(p.Y + p.H)
			}
		}
		nh = snappedH
	} else if hasN {
		bottomAnchor := origY + origH
		candH := min(maxH, max(minH, origH-dy))
		candY := bottomAnchor - candH
		bestDY := floatingSnapThreshold + 1
		snappedY := candY
		tryTop := func(targetTop float32) {
			if targetTop < 0 {
				return
			}
			ch := bottomAnchor - targetTop
			if ch < minH || ch > maxH {
				return
			}
			d := absFloat32(targetTop - candY)
			if d <= floatingSnapThreshold && d < bestDY {
				bestDY = d
				snappedY = targetTop
			}
		}
		tryTop(floatingViewportMarginTop)
		for _, p := range peers {
			if rangesOverlapWithMargin(nx, nx+nw, p.X, p.X+p.W, floatingSnapThreshold) {
				tryTop(p.Y)
				tryTop(p.Y + p.H)
			}
		}
		if snappedY < 0 {
			snappedY = 0
		}
		nh = min(maxH, max(minH, bottomAnchor-snappedY))
		ny = bottomAnchor - nh
	}

	return nx, ny, nw, nh
}

// renderFloatingEightWayResizeHandles mounts invisible hit strips on all 4 edges (N, S, W, E)
// and all 4 corners (NW, NE, SW, SE) of a floating window so every border and corner can resize smoothly.
func renderFloatingEightWayResizeHandles(
	labelPrefix string,
	seLabel string,
	shaded *ui.Signal[bool],
	maximized *ui.Signal[bool],
	onBegin func(dir string),
	onDrag func(dir string, dx, dy float32),
	onEnd func(dir string),
) {
	ui.Show(func() bool {
		return maximized == nil || !maximized.Get()
	}, func() {
		makeHandle := func(dir string, customLbl string, cursor s.CursorShape, posAttr s.Attr, allowWhenShaded bool) {
			var active bool
			var startX, startY float32
			lbl := customLbl
			if lbl == "" {
				lbl = labelPrefix + " resize " + dir
			}
			ui.Box().
				PassThrough(false).
				Label(lbl).
				OnPointer(func(ev ui.PointerEvent) {
					if maximized != nil && maximized.Peek() {
						return
					}
					if !allowWhenShaded && shaded != nil && shaded.Peek() {
						return
					}
					switch ev.Kind {
					case ui.PointerPress:
						if ev.Button == 0 {
							active = true
							startX = ev.Window.X
							startY = ev.Window.Y
							if onBegin != nil {
								onBegin(dir)
							}
						}
					case ui.PointerMove:
						if active && onDrag != nil {
							onDrag(dir, ev.Window.X-startX, ev.Window.Y-startY)
						}
					case ui.PointerRelease, ui.PointerCancel:
						if active && onEnd != nil {
							onEnd(dir)
						}
						active = false
					}
				}).
				Style(
					s.Position(s.Absolute),
					s.Cursor(cursor),
					posAttr,
				)
		}

		// 4 Edges (top rim kept at 4px and right-top corner at 5x4px so it never overlaps the 22x22 Close [x] button at Right 6..28, Top 4..26)
		makeHandle("n", "", s.CursorResizeNS, s.Of(s.Left(10), s.Right(28), s.Top(0), s.Height(4)), false)
		makeHandle("s", "", s.CursorResizeNS, s.Of(s.Left(11), s.Right(15), s.Bottom(0), s.Height(6)), false)
		makeHandle("w", "", s.CursorResizeEW, s.Of(s.Left(0), s.Top(8), s.Bottom(11), s.Width(5)), true)
		makeHandle("e", "", s.CursorResizeEW, s.Of(s.Right(0), s.Top(28), s.Bottom(15), s.Width(5)), true)

		// 4 Corners (ne stays strictly in the outer 5x4px corner clear of the Close button; se preserves legacy accessibility label)
		makeHandle("nw", "", s.CursorResizeNWSE, s.Of(s.Left(0), s.Top(0), s.Width(11), s.Height(11)), false)
		makeHandle("ne", "", s.CursorResizeNESW, s.Of(s.Right(0), s.Top(0), s.Width(5), s.Height(4)), false)
		makeHandle("sw", "", s.CursorResizeNESW, s.Of(s.Left(0), s.Bottom(0), s.Width(11), s.Height(11)), false)
		makeHandle("se", seLabel, s.CursorResizeNWSE, s.Of(
			s.Right(0), s.Bottom(0), s.Width(15), s.Height(15),
			s.BorderWidth(0, 2, 2, 0), s.BorderColor(s.Palette.BorderStrong),
		), false)
	})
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
	Panel       PanelID
	X           *ui.Signal[float32]
	Y           *ui.Signal[float32]
	Width       *ui.Signal[float32]
	Height      *ui.Signal[float32]
	Shaded      *ui.Signal[bool]
	Maximized   *ui.Signal[bool]
	LastZone    DockZone
	SnapZone    FloatingSnapZone
	SnapRatioW  float32
	SnapRatioH  float32
	EdgePinMask uint8
	RestoreW    float32
	RestoreH    float32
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

func (a *AppState) currentFloatingArenaSize() (viewW, viewH float32) {
	if a == nil {
		return 0, 0
	}
	_, _, viewW, viewH = a.FloatingArenaMetricsPeek()
	if viewW <= 0 {
		viewW = a.floatingViewW
	}
	if viewH <= 0 {
		viewH = a.floatingViewH
	}
	return viewW, viewH
}

func (a *AppState) clampFloatingBoxToArena(x, y, w, h, minW, minH, margin float32) (nx, ny, nw, nh float32) {
	nx, ny, nw, nh = max(0, x), max(0, y), w, h
	viewW, viewH := a.currentFloatingArenaSize()
	if viewW > 0 {
		maxW := max(min(minW, viewW), viewW-margin*2)
		if nw > maxW {
			nw = maxW
		}
		if nx+nw > viewW-margin {
			nx = max(margin, viewW-margin-nw)
		}
		if nx+nw > viewW {
			nx = max(0, viewW-nw)
		}
	}
	if viewH > 0 {
		maxH := max(min(minH, viewH), viewH-margin*2)
		if nh > maxH {
			nh = maxH
		}
		if ny+nh > viewH-margin {
			ny = max(margin, viewH-margin-nh)
		}
		if ny+nh > viewH {
			ny = max(0, viewH-nh)
		}
	}
	return nx, ny, nw, nh
}

// FloatPanel pops pid out of its current dock slot into a floating, draggable sub-window at a cascade position.
func (a *AppState) FloatPanel(pid PanelID) *FloatingWindow {
	count := len(a.FloatingWindows.Peek())
	cascade := float32(count%5) * 26
	fw := a.FloatPanelAt(pid, 32+cascade, 20+cascade)
	if fw != nil {
		nx, ny, nw, nh := a.clampFloatingBoxToArena(fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), 220, 140, 16)
		fw.X.Set(nx)
		fw.Y.Set(ny)
		fw.Width.Set(nw)
		fw.Height.Set(nh)
		fw.EdgePinMask = 0
	}
	return fw
}

// FloatPanelAt pops pid out of its dock slot into a floating sub-window positioned at (x, y) DIPs.
func (a *AppState) FloatPanelAt(pid PanelID, x, y float32) *FloatingWindow {
	if a != nil && a.IsPanelDetachedOSPeek(pid) {
		a.closeDetachedPanelSilentForTransfer(pid)
	}
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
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
		if existing.SnapZone != SnapNone && existing.RestoreW > 0 && existing.RestoreH > 0 {
			existing.Width.Set(existing.RestoreW)
			existing.Height.Set(existing.RestoreH)
		}
		existing.SnapZone = SnapNone
		existing.SnapRatioW = 0
		existing.SnapRatioH = 0
		if existing.Maximized != nil {
			existing.Maximized.Set(false)
		}
		viewW, viewH := a.currentFloatingArenaSize()
		ew, eh := existing.Width.Peek(), existing.Height.Peek()
		if viewW > 0 && ew > viewW {
			ew = max(220, viewW)
			existing.Width.Set(ew)
		}
		if viewH > 0 && eh > viewH {
			eh = max(140, viewH)
			existing.Height.Set(eh)
		}
		if viewW > 0 && x+ew > viewW-floatingViewportMarginRight {
			x = max(floatingViewportMarginLeft, viewW-floatingViewportMarginRight-ew)
		}
		if viewH > 0 {
			bm := effectiveFloatingMarginBottom(a)
			if y+eh > viewH-bm {
				y = max(floatingViewportMarginTop, viewH-bm-eh)
			}
		}
		existing.X.Set(x)
		existing.Y.Set(y)
		existing.Shaded.Set(false)
		existing.EdgePinMask = computeFloatingEdgePins(a, x, y, ew, eh, false, viewW, viewH)
		if prevZone != ZoneFloating && prevZone != ZoneHidden {
			existing.LastZone = prevZone
		}
		rest = append(rest, existing)
		a.FloatingWindows.Set(rest)
	} else {
		viewW, viewH := a.currentFloatingArenaSize()
		defW, defH := defaultFloatingSize(pid)
		if viewW > 0 && defW > viewW-32 {
			defW = max(min(float32(220), viewW), viewW-32)
		}
		if viewH > 0 && defH > viewH-32 {
			defH = max(min(float32(140), viewH), viewH-32)
		}
		if viewW > 0 {
			if x+defW > viewW-floatingViewportMarginRight {
				x = max(floatingViewportMarginLeft, viewW-floatingViewportMarginRight-defW)
			}
		}
		if viewH > 0 {
			bm := effectiveFloatingMarginBottom(a)
			if y+defH > viewH-bm {
				y = max(floatingViewportMarginTop, viewH-bm-defH)
			}
		}
		existing = &FloatingWindow{
			Panel:       pid,
			X:           ui.NewSignal(x),
			Y:           ui.NewSignal(y),
			Width:       ui.NewSignal(defW),
			Height:      ui.NewSignal(defH),
			Shaded:      ui.NewSignal(false),
			Maximized:   ui.NewSignal(false),
			LastZone:    prevZone,
			EdgePinMask: computeFloatingEdgePins(a, x, y, defW, defH, false, viewW, viewH),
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

// RenderFloatingSubWindowsLayer mounts the Main-View-confined pass-through overlay layer below the Main View Tab Strip,
// rendering all floating panels and tabs with arena-local drag, 8-way resize, 8-zone Aero-Snap, 1px crisp seams,
// coupled neighbor & + cross-intersection resizing, and live sidebar open/close/splitter reflow.
func RenderFloatingSubWindowsLayer(app *AppState) {
	layerEl := ui.Box().
		PassThrough(true).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Overflow(s.Clip),
		)

	getArenaBounds := func() ui.Rect {
		b := layerEl.Bounds()
		if b.W > 0 && b.H > 0 {
			return b
		}
		lx, ty, aw, ah := app.FloatingArenaMetricsPeek()
		return ui.Rect{X: lx, Y: ty, W: aw, H: ah}
	}

	var prevLeft, prevTop, prevW, prevH float32
	var hasPrev bool
	ui.Effect(func() {
		lx, ty, aw, ah := app.computeMainArenaMetrics(true)
		if app.FloatingWindows != nil {
			_ = app.FloatingWindows.Get()
		}
		if app.FloatingTabs != nil {
			_ = app.FloatingTabs.Get()
		}
		if aw <= 0 || ah <= 0 {
			return
		}
		app.floatingViewOriginX = lx
		app.floatingViewOriginY = ty
		var dLeft, dTop, oldW, oldH float32
		if hasPrev {
			dLeft = lx - prevLeft
			dTop = ty - prevTop
			oldW = prevW
			oldH = prevH
		}
		app.reflowFloatingWindowsForArena(dLeft, dTop, oldW, oldH, aw, ah)
		prevLeft, prevTop, prevW, prevH = lx, ty, aw, ah
		hasPrev = true
	})

	snapSig := floatingSnapPreviewSignal(app)
	tickSig := app.floatingSnapTickSignal()
	layerEl.Children(func() {
		ui.Dynamic(func() {
			z := snapSig.Get()
			if z == SnapNone {
				return
			}
			_, _, viewW, viewH := app.computeMainArenaMetrics(true)
			if viewW <= 0 || viewH <= 0 {
				b := getArenaBounds()
				viewW, viewH = b.W, b.H
			}
			rw, rh := app.complementarySnapRatios("", z)
			sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(app, z, rw, rh, 100, 80, viewW, viewH)
			if !ok {
				return
			}
			ui.Box().PassThrough(true).Style(
				s.Position(s.Absolute),
				s.Left(sx), s.Top(sy), s.Width(sw), s.Height(sh),
				s.Radius(2),
				s.Background(s.Palette.Accent.Alpha(0.15)),
				s.BorderWidth(1.5),
				s.BorderColor(s.Palette.Accent.Alpha(0.85)),
			)
		})

		if app.FloatingZOrder != nil {
			ui.For(app.FloatingZOrder, func(key string) string { return key }, func(key string) {
				if len(key) > 6 && key[:6] == "panel:" {
					pid := PanelID(key[6:])
					fw := app.FindFloatingWindow(pid)
					if fw != nil {
						ui.Show(func() bool {
							return app.PanelZones.Get()[fw.Panel] == ZoneFloating && app.IsPanelModuleEnabled(fw.Panel)
						}, func() {
							renderSingleFloatingWindow(app, fw, getArenaBounds)
						})
					}
				} else if len(key) > 4 && key[:4] == "tab:" {
					tabID := key[4:]
					ft := app.FindFloatingTabWindow(tabID)
					if ft != nil {
						if tab := app.findTabByIDPeek(tabID); tab != nil {
							renderSingleFloatingTabWindow(app, ft, tab, getArenaBounds)
						}
					}
				}
			})
		}

		// Dedicated 2D + Cross-Intersection Drag Handle when complementary horizontal & vertical snapped tiles meet.
		// Positioned at [splitX-5..splitX+11, splitY-10..splitY+4] so it never overlaps Bottom-Left's Close [x] button (Right 6..28, Top 4..26).
		ui.Dynamic(func() {
			_ = tickSig.Get()
			if app.FloatingWindows != nil {
				_ = app.FloatingWindows.Get()
			}
			if app.FloatingTabs != nil {
				_ = app.FloatingTabs.Get()
			}
			_, _, viewW, viewH := app.computeMainArenaMetrics(true)
			splitX, splitY, initRW, initRH, ok := app.activeSnapCrossIntersection(viewW, viewH)
			if !ok {
				return
			}
			var crossActive bool
			var startWX, startWY float32
			var origRW, origRH float32
			ui.Box().
				PassThrough(false).
				Label("Floating snap cross intersection").
				OnPointer(func(ev ui.PointerEvent) {
					switch ev.Kind {
					case ui.PointerPress:
						if ev.Button == 0 {
							b := getArenaBounds()
							_, _, curRW, curRH, hasCross := app.activeSnapCrossIntersection(b.W, b.H)
							if !hasCross {
								return
							}
							crossActive = true
							startWX = ev.Window.X
							startWY = ev.Window.Y
							origRW = curRW
							origRH = curRH
						}
					case ui.PointerMove:
						if crossActive {
							b := getArenaBounds()
							usableW := max(float32(1), b.W-floatingSnapSeamGap)
							usableH := max(float32(1), b.H-floatingSnapSeamGap)
							dx := ev.Window.X - startWX
							dy := ev.Window.Y - startWY
							app.applyCoupledSplitRatios(origRW+dx/usableW, origRH+dy/usableH, b.W, b.H, true, true)
						}
					case ui.PointerRelease, ui.PointerCancel:
						crossActive = false
					}
				}).
				Style(
					s.Position(s.Absolute),
					s.Left(splitX-5),
					s.Top(splitY-10),
					s.Width(16),
					s.Height(14),
					s.Cursor(s.CursorMove),
				)
			_, _ = initRW, initRH
		})
	})
}

func renderSingleFloatingWindow(app *AppState, fw *FloatingWindow, getArenaBounds func() ui.Rect) {
	pid := fw.Panel
	meta := PanelMetaFor(pid)

	var dragActive bool
	var dragMoved bool
	var dragWasMaximized bool
	var dragStartMouseX, dragStartMouseY float32
	var dragOrigX, dragOrigY float32

	var resOrigX, resOrigY, resOrigW, resOrigH float32
	var resKeepSnap bool
	var resAdjustsW, resAdjustsH bool
	snapSig := floatingSnapPreviewSignal(app)
	tickSig := app.floatingSnapTickSignal()

	ui.Column().
		PassThrough(false).
		OnPressInside(func() {
			app.BringFloatingToFront(pid)
		}).
		Style(
			s.Position(s.Absolute),
			s.Background(s.Palette.Surface),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				_ = tickSig.Get()
				isMax := fw.Maximized != nil && fw.Maximized.Get()
				isTiled := isMax || fw.SnapZone != SnapNone
				rad := float32(6)
				bw := float32(1.5)
				sh := s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.48)})
				if isTiled {
					rad = 0
					bw = 1
					sh = s.Of()
				}
				if isMax {
					if fw.Shaded.Get() {
						return s.Of(s.Radius(rad), s.BorderWidth(bw), sh, s.Left(0), s.Top(0), s.Right(0), s.Width(s.Auto), s.Height(30))
					}
					return s.Of(
						s.Radius(rad), s.BorderWidth(bw), sh,
						s.Left(0), s.Top(0), s.Right(0), s.Bottom(0),
						s.Width(s.Auto), s.Height(s.Auto),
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
					s.Radius(rad),
					s.BorderWidth(bw),
					sh,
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
								app.bumpFloatingSnapTick()
								dragActive = false
								return
							}
							dragActive = true
							dragMoved = false
							dragWasMaximized = fw.Maximized != nil && fw.Maximized.Peek()
							dragStartMouseX = ev.Window.X
							dragStartMouseY = ev.Window.Y
							dragOrigX = fw.X.Peek()
							dragOrigY = fw.Y.Peek()
						}
					case ui.PointerMove:
						if dragActive {
							dx := ev.Window.X - dragStartMouseX
							dy := ev.Window.Y - dragStartMouseY
							thresh := float32(3)
							if dragWasMaximized {
								thresh = 6
							}
							if absFloat32(dx) > thresh || absFloat32(dy) > thresh {
								dragMoved = true
							}
							if !dragMoved {
								return
							}
							var b ui.Rect
							if getArenaBounds != nil {
								b = getArenaBounds()
							}
							viewW, viewH := b.W, b.H
							localStartX := dragStartMouseX - b.X
							localStartY := dragStartMouseY - b.Y
							localCurX := ev.Window.X - b.X
							localCurY := ev.Window.Y - b.Y

							// Smoothly tear off maximized or Aero-Snapped windows back to floating dimensions under the arena-local cursor
							if dragWasMaximized && fw.Maximized != nil && fw.Maximized.Peek() {
								fw.Maximized.Set(false)
								restW, restH := fw.Width.Peek(), fw.Height.Peek()
								if fw.SnapZone != SnapNone && fw.RestoreW > 0 && fw.RestoreH > 0 {
									restW, restH = fw.RestoreW, fw.RestoreH
								}
								restW = min(restW, max(220, viewW))
								restH = min(restH, max(140, viewH))
								fw.SnapZone = SnapNone
								fw.SnapRatioW = 0
								fw.SnapRatioH = 0
								fw.Width.Set(restW)
								fw.Height.Set(restH)
								ratio := float32(0.5)
								if viewW > 0 {
									ratio = min(0.85, max(0.15, localStartX/viewW))
								}
								dragOrigX = localStartX - restW*ratio
								dragOrigY = max(float32(0), localStartY-15)
								dragWasMaximized = false
								app.bumpFloatingSnapTick()
							} else if fw.SnapZone != SnapNone && fw.RestoreW > 0 && fw.RestoreH > 0 {
								curW := fw.Width.Peek()
								ratio := float32(0.5)
								if curW > 0 {
									ratio = min(0.85, max(0.15, (localStartX-dragOrigX)/curW))
								}
								restW := min(fw.RestoreW, max(220, viewW))
								restH := min(fw.RestoreH, max(140, viewH))
								fw.Width.Set(restW)
								fw.Height.Set(restH)
								dragOrigX = localStartX - restW*ratio
								fw.SnapZone = SnapNone
								fw.SnapRatioW = 0
								fw.SnapRatioH = 0
								app.bumpFloatingSnapTick()
							}
							rawX := dragOrigX + dx
							rawY := dragOrigY + dy
							curH := fw.Height.Peek()
							if fw.Shaded.Peek() {
								curH = 30
							}
							zone := SnapNone
							if !fw.Shaded.Peek() {
								zone = detectFloatingSnapZone(localCurX, localCurY, viewW, viewH)
							}
							snapSig.Set(zone)
							bm := effectiveFloatingMarginBottom(app)
							nx, ny := snapFloatingPositionWithBottom(rawX, rawY, fw.Width.Peek(), curH, viewW, viewH, bm, app.otherFloatingRects("panel:"+string(pid)))
							fw.X.Set(nx)
							fw.Y.Set(ny)
						}
					case ui.PointerRelease, ui.PointerCancel:
						if dragActive && dragMoved && ev.Kind == ui.PointerRelease {
							var b ui.Rect
							if getArenaBounds != nil {
								b = getArenaBounds()
							}
							viewW, viewH := b.W, b.H
							if z := snapSig.Peek(); z != SnapNone {
								rw, rh := app.complementarySnapRatios("panel:"+string(pid), z)
								if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(app, z, rw, rh, 220, 140, viewW, viewH); ok {
									if fw.SnapZone == SnapNone {
										fw.RestoreW = fw.Width.Peek()
										fw.RestoreH = fw.Height.Peek()
									}
									fw.SnapZone = z
									fw.SnapRatioW = rw
									fw.SnapRatioH = rh
									fw.EdgePinMask = 0
									fw.X.Set(sx)
									fw.Y.Set(sy)
									fw.Width.Set(sw)
									fw.Height.Set(sh)
									app.bumpFloatingSnapTick()
								}
							} else {
								fw.EdgePinMask = computeFloatingEdgePins(app, fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), fw.Shaded.Peek(), viewW, viewH)
							}
						} else if dragActive && ev.Kind == ui.PointerCancel {
							fw.X.Set(dragOrigX)
							fw.Y.Set(dragOrigY)
						}
						snapSig.Set(SnapNone)
						dragActive = false
						dragMoved = false
						dragWasMaximized = false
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
					ui.Icon(meta.Icon).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return app.PanelTitle(pid) }).Style(
						s.FontSize(11.5),
						s.FontWeight(s.Semibold),
						s.SingleLine(true),
						s.Grow(1),
						s.Shrink(1),
						s.MinWidth(0),
					)
					ui.Show(func() bool {
						return (fw.Maximized != nil && fw.Maximized.Get()) || fw.Width.Get() >= 430
					}, func() {
						ui.Text(func() string { return app.T("float.badge") }).Style(
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.Padding(0, 4),
							s.SingleLine(true),
							s.Shrink(0),
						)
					})

					ui.Show(func() bool {
						return (fw.Maximized != nil && fw.Maximized.Get()) || fw.Width.Get() >= 330
					}, func() {
						renderPanelHeaderActions(app, pid)
					})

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
								nextMax := !fw.Maximized.Peek()
								fw.Maximized.Set(nextMax)
								if !nextMax && fw.SnapZone != SnapNone && getArenaBounds != nil {
									b := getArenaBounds()
									if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(app, fw.SnapZone, fw.SnapRatioW, fw.SnapRatioH, 220, 140, b.W, b.H); ok {
										fw.X.Set(sx)
										fw.Y.Set(sy)
										fw.Width.Set(sw)
										fw.Height.Set(sh)
									}
								}
								app.bumpFloatingSnapTick()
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

					// 1-Click Detach into Independent Native OS Window (compact icon-only below 410px)
					ui.ButtonBase().
						Label("Detach OS window " + string(pid)).
						Tooltip(app.TP("float.os_win_menu")).
						OnClick(func() {
							app.DetachPanelToOSWindow(pid)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 5),
							s.Gap(4),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Accent.Alpha(0.65)),
							s.Background(s.Palette.Accent.Alpha(0.14)),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconFloat).Style(s.Width(10.5), s.Height(10.5), s.Shrink(0))
							ui.Show(func() bool {
								return (fw.Maximized != nil && fw.Maximized.Get()) || fw.Width.Get() >= 410
							}, func() {
								ui.Text(func() string { return app.T("float.os_win_btn") }).Style(
									s.FontSize(10.5),
									s.FontWeight(s.Medium),
									s.SingleLine(true),
								)
							})
						})

					// 1-Click Unfloat / Dock Back into Sidebar/Bottom slot or Main Tab Bar (compact icon-only below 410px)
					ui.ButtonBase().
						Label("Dock floating " + string(pid)).
						Tooltip(app.TP("float.dock_back")).
						OnClick(func() {
							app.DockFloatingPanelBack(pid)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 5),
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
							ui.Show(func() bool {
								return (fw.Maximized != nil && fw.Maximized.Get()) || fw.Width.Get() >= 410
							}, func() {
								ui.Text(func() string { return app.T("float.unfloat_btn") }).Style(
									s.FontSize(10.5),
									s.FontWeight(s.Medium),
									s.SingleLine(true),
								)
							})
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

			// Floating Sub-Window Content Body
			ui.Show(func() bool { return !fw.Shaded.Get() }, func() {
				ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
					renderPanelBodyByID(app, pid, false)
				})
			})

			// All 4 Edges + All 4 Corners (8-Way) Resize Handles
			renderFloatingEightWayResizeHandles(
				"Floating panel "+string(pid),
				"Resize floating "+string(pid),
				fw.Shaded,
				fw.Maximized,
				func(dir string) {
					app.BringFloatingToFront(pid)
					if fw.Maximized != nil && fw.Maximized.Peek() {
						fw.Maximized.Set(false)
					}
					resKeepSnap, resAdjustsW, resAdjustsH = isSnapInnerResizeDir(fw.SnapZone, dir)
					if !resKeepSnap {
						fw.SnapZone = SnapNone
						fw.SnapRatioW = 0
						fw.SnapRatioH = 0
						app.bumpFloatingSnapTick()
					}
					resOrigX = fw.X.Peek()
					resOrigY = fw.Y.Peek()
					resOrigW = fw.Width.Peek()
					resOrigH = fw.Height.Peek()
				},
				func(dir string, dx, dy float32) {
					var b ui.Rect
					if getArenaBounds != nil {
						b = getArenaBounds()
					}
					viewW, viewH := b.W, b.H
					if resKeepSnap && fw.SnapZone != SnapNone {
						app.applyCoupledSnapInnerResize(fw.SnapZone, resOrigW, resOrigH, dx, dy, viewW, viewH, resAdjustsW, resAdjustsH)
						return
					}
					bm := effectiveFloatingMarginBottom(app)
					nx, ny, nw, nh := snapFloatingResize8WayWithBottom(dir, resOrigX, resOrigY, resOrigW, resOrigH, dx, dy, 220, 140, 1880, 1240, viewW, viewH, bm, app.otherFloatingRects("panel:"+string(pid)))
					fw.X.Set(nx)
					fw.Y.Set(ny)
					fw.Width.Set(nw)
					fw.Height.Set(nh)
				},
				func(_ string) {
					if fw.SnapZone == SnapNone && getArenaBounds != nil {
						b := getArenaBounds()
						fw.EdgePinMask = computeFloatingEdgePins(app, fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), fw.Shaded.Peek(), b.W, b.H)
					}
				},
			)
		})
}

// FloatingTabWindow holds reactive geometry and window chrome state for a popped-out Main-View tab.
type FloatingTabWindow struct {
	TabID       string
	X           *ui.Signal[float32]
	Y           *ui.Signal[float32]
	Width       *ui.Signal[float32]
	Height      *ui.Signal[float32]
	Shaded      *ui.Signal[bool]
	Maximized   *ui.Signal[bool]
	SnapZone    FloatingSnapZone
	SnapRatioW  float32
	SnapRatioH  float32
	EdgePinMask uint8
	RestoreW    float32
	RestoreH    float32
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
	ft := a.FloatTabAt(tabID, 36+cascade, 22+cascade)
	if ft != nil {
		nx, ny, nw, nh := a.clampFloatingBoxToArena(ft.X.Peek(), ft.Y.Peek(), ft.Width.Peek(), ft.Height.Peek(), 240, 150, 18)
		ft.X.Set(nx)
		ft.Y.Set(ny)
		ft.Width.Set(nw)
		ft.Height.Set(nh)
		ft.EdgePinMask = 0
	}
	return ft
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
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	// Remove from split layout first so the tab is never dual-mounted in a split pane and floating layer simultaneously.
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil {
		a.CloseSplitPane(tabID)
	} else if a.IsWorkspaceSplit() && (a.PrimaryTabID.Peek() == tabID || a.SecondaryTabID.Peek() == tabID) {
		a.CloseWorkspaceSplit()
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
		if existing.SnapZone != SnapNone && existing.RestoreW > 0 && existing.RestoreH > 0 {
			existing.Width.Set(existing.RestoreW)
			existing.Height.Set(existing.RestoreH)
		}
		existing.SnapZone = SnapNone
		existing.SnapRatioW = 0
		existing.SnapRatioH = 0
		if existing.Maximized != nil {
			existing.Maximized.Set(false)
		}
		viewW, viewH := a.currentFloatingArenaSize()
		ew, eh := existing.Width.Peek(), existing.Height.Peek()
		if viewW > 0 && ew > viewW {
			ew = max(240, viewW)
			existing.Width.Set(ew)
		}
		if viewH > 0 && eh > viewH {
			eh = max(150, viewH)
			existing.Height.Set(eh)
		}
		if viewW > 0 && x+ew > viewW-floatingViewportMarginRight {
			x = max(floatingViewportMarginLeft, viewW-floatingViewportMarginRight-ew)
		}
		if viewH > 0 {
			bm := effectiveFloatingMarginBottom(a)
			if y+eh > viewH-bm {
				y = max(floatingViewportMarginTop, viewH-bm-eh)
			}
		}
		existing.X.Set(x)
		existing.Y.Set(y)
		existing.Shaded.Set(false)
		existing.EdgePinMask = computeFloatingEdgePins(a, x, y, ew, eh, false, viewW, viewH)
		rest = append(rest, existing)
		a.FloatingTabs.Set(rest)
	} else {
		viewW, viewH := a.currentFloatingArenaSize()
		defW, defH := float32(920), float32(580)
		if tab.Kind == TabKindRemoteTopo || tab.Kind == TabKindTopology {
			defW, defH = 1040, 640
		}
		if viewW > 0 && defW > viewW-36 {
			defW = max(min(float32(240), viewW), viewW-36)
		}
		if viewH > 0 && defH > viewH-36 {
			defH = max(min(float32(150), viewH), viewH-36)
		}
		if viewW > 0 {
			if x+defW > viewW-floatingViewportMarginRight {
				x = max(floatingViewportMarginLeft, viewW-floatingViewportMarginRight-defW)
			}
		}
		if viewH > 0 {
			bm := effectiveFloatingMarginBottom(a)
			if y+defH > viewH-bm {
				y = max(floatingViewportMarginTop, viewH-bm-defH)
			}
		}
		existing = &FloatingTabWindow{
			TabID:       tabID,
			X:           ui.NewSignal(x),
			Y:           ui.NewSignal(y),
			Width:       ui.NewSignal(defW),
			Height:      ui.NewSignal(defH),
			Shaded:      ui.NewSignal(false),
			Maximized:   ui.NewSignal(false),
			EdgePinMask: computeFloatingEdgePins(a, x, y, defW, defH, false, viewW, viewH),
		}
		rest = append(rest, existing)
		a.FloatingTabs.Set(rest)
	}
	a.pushFloatingZKey("tab:" + tabID)

	// If this tab was active in the main viewport, focus another docked tab so the main viewport stays useful.
	if a.ActiveTabID.Peek() == tabID {
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.ID != tabID && !a.IsTabFloatingPeek(candidate.ID) && !a.IsTabDetachedOSPeek(candidate.ID) {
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

func renderSingleFloatingTabWindow(app *AppState, ft *FloatingTabWindow, tab *TabSession, getArenaBounds func() ui.Rect) {
	tabID := ft.TabID

	var dragActive bool
	var dragMoved bool
	var dragWasMaximized bool
	var dragStartMouseX, dragStartMouseY float32
	var dragOrigX, dragOrigY float32

	var resOrigX, resOrigY, resOrigW, resOrigH float32
	var resKeepSnap bool
	var resAdjustsW, resAdjustsH bool
	snapSig := floatingSnapPreviewSignal(app)
	tickSig := app.floatingSnapTickSignal()

	ui.Column().
		PassThrough(false).
		OnPressInside(func() {
			app.BringFloatingTabToFront(tabID)
		}).
		Style(
			s.Position(s.Absolute),
			s.Background(s.Palette.Surface),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				_ = tickSig.Get()
				isMax := ft.Maximized != nil && ft.Maximized.Get()
				isTiled := isMax || ft.SnapZone != SnapNone
				rad := float32(6)
				bw := float32(1.5)
				sh := s.Shadow(s.BoxShadow{Y: 16, Blur: 40, Color: s.RGBA(0, 0, 0, 0.52)})
				if isTiled {
					rad = 0
					bw = 1
					sh = s.Of()
				}
				if isMax {
					if ft.Shaded.Get() {
						return s.Of(s.Radius(rad), s.BorderWidth(bw), sh, s.Left(0), s.Top(0), s.Right(0), s.Width(s.Auto), s.Height(30))
					}
					return s.Of(
						s.Radius(rad), s.BorderWidth(bw), sh,
						s.Left(0), s.Top(0), s.Right(0), s.Bottom(0),
						s.Width(s.Auto), s.Height(s.Auto),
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
					s.Radius(rad),
					s.BorderWidth(bw),
					sh,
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
								app.bumpFloatingSnapTick()
								dragActive = false
								return
							}
							app.BringFloatingTabToFront(tabID)
							dragActive = true
							dragMoved = false
							dragWasMaximized = ft.Maximized != nil && ft.Maximized.Peek()
							dragStartMouseX = ev.Window.X
							dragStartMouseY = ev.Window.Y
							dragOrigX = ft.X.Peek()
							dragOrigY = ft.Y.Peek()
						}
					case ui.PointerMove:
						if dragActive {
							dx := ev.Window.X - dragStartMouseX
							dy := ev.Window.Y - dragStartMouseY
							thresh := float32(3)
							if dragWasMaximized {
								thresh = 6
							}
							if absFloat32(dx) > thresh || absFloat32(dy) > thresh {
								dragMoved = true
							}
							if !dragMoved {
								return
							}
							var b ui.Rect
							if getArenaBounds != nil {
								b = getArenaBounds()
							}
							viewW, viewH := b.W, b.H
							localStartX := dragStartMouseX - b.X
							localStartY := dragStartMouseY - b.Y
							localCurX := ev.Window.X - b.X
							localCurY := ev.Window.Y - b.Y

							if dragWasMaximized && ft.Maximized != nil && ft.Maximized.Peek() {
								ft.Maximized.Set(false)
								restW, restH := ft.Width.Peek(), ft.Height.Peek()
								if ft.SnapZone != SnapNone && ft.RestoreW > 0 && ft.RestoreH > 0 {
									restW, restH = ft.RestoreW, ft.RestoreH
								}
								restW = min(restW, max(240, viewW))
								restH = min(restH, max(150, viewH))
								ft.SnapZone = SnapNone
								ft.SnapRatioW = 0
								ft.SnapRatioH = 0
								ft.Width.Set(restW)
								ft.Height.Set(restH)
								ratio := float32(0.5)
								if viewW > 0 {
									ratio = min(0.85, max(0.15, localStartX/viewW))
								}
								dragOrigX = localStartX - restW*ratio
								dragOrigY = max(float32(0), localStartY-15)
								dragWasMaximized = false
								app.bumpFloatingSnapTick()
							} else if ft.SnapZone != SnapNone && ft.RestoreW > 0 && ft.RestoreH > 0 {
								curW := ft.Width.Peek()
								ratio := float32(0.5)
								if curW > 0 {
									ratio = min(0.85, max(0.15, (localStartX-dragOrigX)/curW))
								}
								restW := min(ft.RestoreW, max(240, viewW))
								restH := min(ft.RestoreH, max(150, viewH))
								ft.Width.Set(restW)
								ft.Height.Set(restH)
								dragOrigX = localStartX - restW*ratio
								ft.SnapZone = SnapNone
								ft.SnapRatioW = 0
								ft.SnapRatioH = 0
								app.bumpFloatingSnapTick()
							}
							rawX := dragOrigX + dx
							rawY := dragOrigY + dy
							curH := ft.Height.Peek()
							if ft.Shaded.Peek() {
								curH = 30
							}
							zone := SnapNone
							if !ft.Shaded.Peek() {
								zone = detectFloatingSnapZone(localCurX, localCurY, viewW, viewH)
							}
							snapSig.Set(zone)
							bm := effectiveFloatingMarginBottom(app)
							nx, ny := snapFloatingPositionWithBottom(rawX, rawY, ft.Width.Peek(), curH, viewW, viewH, bm, app.otherFloatingRects("tab:"+tabID))
							ft.X.Set(nx)
							ft.Y.Set(ny)
						}
					case ui.PointerRelease, ui.PointerCancel:
						if dragActive && dragMoved && ev.Kind == ui.PointerRelease {
							var b ui.Rect
							if getArenaBounds != nil {
								b = getArenaBounds()
							}
							viewW, viewH := b.W, b.H
							if z := snapSig.Peek(); z != SnapNone {
								rw, rh := app.complementarySnapRatios("tab:"+tabID, z)
								if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(app, z, rw, rh, 240, 150, viewW, viewH); ok {
									if ft.SnapZone == SnapNone {
										ft.RestoreW = ft.Width.Peek()
										ft.RestoreH = ft.Height.Peek()
									}
									ft.SnapZone = z
									ft.SnapRatioW = rw
									ft.SnapRatioH = rh
									ft.EdgePinMask = 0
									ft.X.Set(sx)
									ft.Y.Set(sy)
									ft.Width.Set(sw)
									ft.Height.Set(sh)
									app.bumpFloatingSnapTick()
								}
							} else {
								ft.EdgePinMask = computeFloatingEdgePins(app, ft.X.Peek(), ft.Y.Peek(), ft.Width.Peek(), ft.Height.Peek(), ft.Shaded.Peek(), viewW, viewH)
							}
						}
						snapSig.Set(SnapNone)
						dragActive = false
						dragMoved = false
						dragWasMaximized = false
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
						s.Grow(1),
						s.Shrink(1),
						s.MinWidth(0),
					)
					ui.Show(func() bool {
						return (ft.Maximized != nil && ft.Maximized.Get()) || ft.Width.Get() >= 360
					}, func() {
						ui.Text(func() string { return app.T("float.badge") }).Style(
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.Padding(0, 4),
							s.SingleLine(true),
							s.Shrink(0),
						)
					})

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
								nextMax := !ft.Maximized.Peek()
								ft.Maximized.Set(nextMax)
								if !nextMax && ft.SnapZone != SnapNone && getArenaBounds != nil {
									b := getArenaBounds()
									if sx, sy, sw, sh, ok := computeFloatingSnapRectForApp(app, ft.SnapZone, ft.SnapRatioW, ft.SnapRatioH, 240, 150, b.W, b.H); ok {
										ft.X.Set(sx)
										ft.Y.Set(sy)
										ft.Width.Set(sw)
										ft.Height.Set(sh)
									}
								}
								app.bumpFloatingSnapTick()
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

					// 1-Click Detach Tab into Independent Native OS Window (compact icon-only below 340px)
					ui.ButtonBase().
						Label("Detach OS window tab " + tabID).
						Tooltip(app.TP("float.os_win_menu")).
						OnClick(func() {
							app.DetachTabToOSWindow(tabID)
						}).
						Style(
							s.Height(21), s.Padding(0, 5), s.Gap(4), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.BorderWidth(1), s.BorderColor(s.Palette.Accent.Alpha(0.65)), s.Background(s.Palette.Accent.Alpha(0.14)),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconFloat).Style(s.Width(10.5), s.Height(10.5), s.Shrink(0))
							ui.Show(func() bool {
								return (ft.Maximized != nil && ft.Maximized.Get()) || ft.Width.Get() >= 340
							}, func() {
								ui.Text(func() string { return app.T("float.os_win_btn") }).Style(
									s.FontSize(10.5),
									s.FontWeight(s.Medium),
									s.SingleLine(true),
								)
							})
						})

					// 1-Click Unfloat / Dock Back into Main Tab Bar (compact icon-only below 340px)
					ui.ButtonBase().
						Label("Dock floating tab " + tabID).
						Tooltip(app.TP("tab.dock_back")).
						OnClick(func() {
							app.DockFloatingTabBack(tabID)
						}).
						Style(
							s.Height(21), s.Padding(0, 5), s.Gap(4), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
							s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong), s.Background(s.Palette.Surface),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconDockIn).Style(s.Width(11), s.Height(11), s.Shrink(0))
							ui.Show(func() bool {
								return (ft.Maximized != nil && ft.Maximized.Get()) || ft.Width.Get() >= 340
							}, func() {
								ui.Text(func() string { return app.T("float.unfloat_btn") }).Style(
									s.FontSize(10.5),
									s.FontWeight(s.Medium),
									s.SingleLine(true),
								)
							})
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

			// Floating Tab Live Content Body
			ui.Show(func() bool { return !ft.Shaded.Get() }, func() {
				ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
					renderSingleTabBody(app, tab)
				})
			})

			// All 4 Edges + All 4 Corners (8-Way) Resize Handles
			renderFloatingEightWayResizeHandles(
				"Floating tab "+tabID,
				"Resize floating tab "+tabID,
				ft.Shaded,
				ft.Maximized,
				func(dir string) {
					app.BringFloatingTabToFront(tabID)
					if ft.Maximized != nil && ft.Maximized.Peek() {
						ft.Maximized.Set(false)
					}
					resKeepSnap, resAdjustsW, resAdjustsH = isSnapInnerResizeDir(ft.SnapZone, dir)
					if !resKeepSnap {
						ft.SnapZone = SnapNone
						ft.SnapRatioW = 0
						ft.SnapRatioH = 0
						app.bumpFloatingSnapTick()
					}
					resOrigX = ft.X.Peek()
					resOrigY = ft.Y.Peek()
					resOrigW = ft.Width.Peek()
					resOrigH = ft.Height.Peek()
				},
				func(dir string, dx, dy float32) {
					var b ui.Rect
					if getArenaBounds != nil {
						b = getArenaBounds()
					}
					viewW, viewH := b.W, b.H
					if resKeepSnap && ft.SnapZone != SnapNone {
						app.applyCoupledSnapInnerResize(ft.SnapZone, resOrigW, resOrigH, dx, dy, viewW, viewH, resAdjustsW, resAdjustsH)
						return
					}
					bm := effectiveFloatingMarginBottom(app)
					nx, ny, nw, nh := snapFloatingResize8WayWithBottom(dir, resOrigX, resOrigY, resOrigW, resOrigH, dx, dy, 240, 150, 1880, 1240, viewW, viewH, bm, app.otherFloatingRects("tab:"+tabID))
					ft.X.Set(nx)
					ft.Y.Set(ny)
					ft.Width.Set(nw)
					ft.Height.Set(nh)
				},
				func(_ string) {
					if ft.SnapZone == SnapNone && getArenaBounds != nil {
						b := getArenaBounds()
						ft.EdgePinMask = computeFloatingEdgePins(app, ft.X.Peek(), ft.Y.Peek(), ft.Width.Peek(), ft.Height.Peek(), ft.Shaded.Peek(), b.W, b.H)
					}
				},
			)
		})
}
