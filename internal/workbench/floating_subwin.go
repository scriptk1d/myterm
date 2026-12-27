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

	a.DraggingPanel.Set("")
	a.StatusBanner.Set(a.PanelTitlePeek(pid) + " → " + a.TP("zone.floating"))
	_ = a.SaveVault()
	return existing
}

// DockFloatingPanelBack docks a floating sub-window back into its last docked sidebar/bottom slot.
func (a *AppState) DockFloatingPanelBack(pid PanelID) {
	target := DefaultPanelZones()[pid]
	if target == "" {
		target = ZoneRightTop
	}
	curList := a.FloatingWindows.Peek()
	nextList := make([]*FloatingWindow, 0, len(curList))
	for _, fw := range curList {
		if fw.Panel == pid {
			if fw.LastZone != "" && fw.LastZone != ZoneFloating && fw.LastZone != ZoneHidden {
				target = fw.LastZone
			}
			continue
		}
		nextList = append(nextList, fw)
	}
	a.FloatingWindows.Set(nextList)
	a.MovePanelToZone(pid, target)
}

// CloseFloatingPanel hides a floating sub-window (remembering its LastZone for future restoration).
func (a *AppState) CloseFloatingPanel(pid PanelID) {
	curList := a.FloatingWindows.Peek()
	nextList := make([]*FloatingWindow, 0, len(curList))
	for _, fw := range curList {
		if fw.Panel != pid {
			nextList = append(nextList, fw)
		}
	}
	a.FloatingWindows.Set(nextList)
	a.MovePanelToZone(pid, ZoneHidden)
}

// BringFloatingToFront raises pid to the top of the floating window z-order stack.
func (a *AppState) BringFloatingToFront(pid PanelID) {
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

// RenderFloatingSubWindowsLayer mounts the transparent pass-through overlay layer inside RenderRootView's ZStack,
// rendering all capability-supported floating sub-windows with smooth pointer drag, corner resize, shade, and 1-click dock back.
func RenderFloatingSubWindowsLayer(app *AppState) {
	ui.Box().
		PassThrough(true).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
		).
		Children(func() {
			ui.For(app.FloatingWindows, func(fw *FloatingWindow) string { return string(fw.Panel) }, func(fw *FloatingWindow) {
				ui.Show(func() bool {
					return app.PanelZones.Get()[fw.Panel] == ZoneFloating && app.IsPanelSupportedForActiveTab(fw.Panel)
				}, func() {
					renderSingleFloatingWindow(app, fw)
				})
			})
		})
}

func renderSingleFloatingWindow(app *AppState, fw *FloatingWindow) {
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
							nx := max(float32(4), dragOrigX+(ev.Window.X-dragStartMouseX))
							ny := max(float32(28), dragOrigY+(ev.Window.Y-dragStartMouseY))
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

					// 1-Click Dock Back into Sidebar/Bottom slot
					ui.ButtonBase().
						Label("Dock floating " + string(pid)).
						Tooltip(app.TP("float.dock_back")).
						OnClick(func() {
							app.DockFloatingPanelBack(pid)
						}).
						Style(
							s.Width(22),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(IconDockIn).Style(s.Width(12), s.Height(12))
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
											nw := min(float32(1840), max(float32(250), resOrigW+(ev.Window.X-resStartMouseX)))
											nh := min(float32(1200), max(float32(180), resOrigH+(ev.Window.Y-resStartMouseY)))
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
