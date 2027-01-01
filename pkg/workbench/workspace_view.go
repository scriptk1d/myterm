/**
 * @file workspace_view.go
 * @brief Clean multi-session tab strip, Quick-Start Welcome Hub, GPU VT pane, and virtualized Hex/Packet analyzer.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	terminal "myterm/pkg/vtterm"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

// RenderCenterWorkspace mounts the unified flat tab strip and seamless single-pane or multi-pane split viewport
// (supporting Split Right / Split Down connected to current target, Drag-to-Snap Auto-Unsplit, and Enter-to-Reconnect).
func RenderCenterWorkspace(app *AppState) {
	// Drag-to-Snap Auto-Collapse on Legacy 2-Pane Split fallback (SplitRoot nodes handle their own auto-collapse!)
	ui.Effect(func() {
		if app.SplitRoot != nil && app.SplitRoot.Get() != nil {
			return
		}
		axis := app.WorkspaceSplitAxis.Get()
		pct := app.WorkspaceSplitPct.Get()
		if axis == "" {
			return
		}
		if pct <= 14.0 {
			if sec := app.SecondaryTabID.Peek(); sec != "" {
				app.PrimaryTabID.Set(sec)
				app.ActiveTabID.Set(sec)
			}
			app.SecondaryTabID.Set("")
			app.WorkspaceSplitAxis.Set("")
			app.WorkspaceSplitPct.Set(50)
			app.FocusedPane.Set(0)
		} else if pct >= 86.0 {
			if pri := app.PrimaryTabID.Peek(); pri != "" {
				app.ActiveTabID.Set(pri)
			}
			app.SecondaryTabID.Set("")
			app.WorkspaceSplitAxis.Set("")
			app.WorkspaceSplitPct.Set(50)
			app.FocusedPane.Set(0)
		}
	})

	isWorkspaceDropOver := ui.NewSignal(false)

	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Background(s.Palette.Background),
		).Children(func() {
		ui.Show(func() bool { return !app.RemoteFullscreen.Get() }, func() {
			ui.Box().
				OnPressInside(func() {
					app.SetFocusedTab(app.ActiveTabID.Peek())
				}).
				Style(s.Width(s.Fill), s.Shrink(0)).
				Children(func() {
					renderTabStrip(app)
				})
		})

		var arenaStack ui.Element
		arenaStack = ui.ZStack().
			OnDragOver(func(_ DraggedPanel, over bool) {
				isWorkspaceDropOver.Set(over)
			}).
			OnDrop(func(dp DraggedPanel, pt ui.Point) {
				isWorkspaceDropOver.Set(false)
				app.DraggingPanel.Set("")
				lx, ly := pt.X, pt.Y
				if b := arenaStack.Bounds(); b.W > 0 && b.H > 0 {
					lx -= b.X
					ly -= b.Y
				}
				app.FloatPanelAt(dp.ID, lx, ly)
			}).
			OnDrop(func(dt DraggedTab, pt ui.Point) {
				lx, ly := pt.X, pt.Y
				if b := arenaStack.Bounds(); b.W > 0 && b.H > 0 {
					lx -= b.X
					ly -= b.Y
				}
				app.FloatTabAt(dt.ID, lx, ly)
			}).
			Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Grow(1),
				s.MinWidth(0),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			)
		arenaStack.Children(func() {
			// Layer 0: Docked Main-View Workspace Content
			ui.Column().
				OnPressInside(func() {
					app.SetFocusedTab(app.ActiveTabID.Peek())
				}).
				Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
				Children(func() {
					ui.Show(func() bool { return app.DraggingPanel.Get() != "" }, func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(26),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Gap(6),
				s.Background(func() s.Color {
					if isWorkspaceDropOver.Get() {
						return s.Palette.SurfaceHover
					}
					return s.Palette.Surface
				}),
				s.BorderWidth(0, 0, 1.5, 0),
				s.BorderStyle(s.Dashed),
				s.BorderColor(s.Palette.Accent),
			).Children(func() {
				ui.Icon(IconFloat).Style(s.Width(11.5), s.Height(11.5), s.TextColor(s.Palette.Accent))
				ui.Text(func() string { return app.T("float.drop_workspace") }).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
			})
		})

		ui.Dynamic(func() {
			// Non-destructive Temporary Split-Pane Maximize/Zoom (`Ctrl+Shift+Z`)
			if app.ZoomedSplitTabID != nil && app.IsWorkspaceSplit() {
				if zoomID := app.ZoomedSplitTabID.Get(); zoomID != "" {
					if zoomTab := app.findTabByID(zoomID); zoomTab != nil {
						ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
							renderSplitPaneMiniHeader(app, app.FocusedPane.Get(), zoomTab)
							renderSingleTabBody(app, zoomTab)
						})
						return
					}
				}
			}
			if app.SplitRoot != nil {
				if root := app.SplitRoot.Get(); root != nil && !root.isLeaf() {
					var leaves []string
					collectSplitLeaves(root, &leaves)
					if len(leaves) >= 2 {
						idxMap := make(map[string]int, len(leaves))
						for i, id := range leaves {
							idxMap[id] = i
						}
						RenderSplitNodeTree(app, root, idxMap)
						return
					}
				}
			}
			splitAxis := app.WorkspaceSplitAxis.Get()
			if splitAxis != "" {
				priTab := app.findTabByID(app.PrimaryTabID.Get())
				secTab := app.findTabByID(app.SecondaryTabID.Get())
				if priTab != nil && secTab != nil && priTab.ID != secTab.ID {
					renderPaneCell := func(paneIdx int, paneTab *TabSession) {
						ui.Column().
							OnPressInside(func() {
								if app.FocusedPane.Peek() != paneIdx || app.ActiveTabID.Peek() != paneTab.ID {
									app.FocusedPane.Set(paneIdx)
									app.SetActiveTab(paneTab.ID)
								}
							}).
							Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
							Children(func() {
								renderSplitPaneMiniHeader(app, paneIdx, paneTab)
								renderSingleTabBody(app, paneTab)
							})
					}

					if splitAxis == "vertical" {
						ui.SplitVerticalPercent(app.WorkspaceSplitPct,
							func() { renderPaneCell(0, priTab) },
							func() { renderPaneCell(1, secTab) },
						).Limits(ui.SplitLimits{FirstMin: 0, SecondMin: 0}).
							Reset(50).
							Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
					} else {
						ui.SplitPercent(app.WorkspaceSplitPct,
							func() { renderPaneCell(0, priTab) },
							func() { renderPaneCell(1, secTab) },
						).Limits(ui.SplitLimits{FirstMin: 0, SecondMin: 0}).
							Reset(50).
							Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
					}
					return
				}
			}

			tab := app.ActiveTab()
			if tab == nil {
				renderEmptyWelcome(app)
				return
			}
			if app.IsTabDetachedOS(tab.ID) {
				ui.Column().Style(
					s.Width(s.Fill), s.Height(s.Fill), s.Grow(1),
					s.Align(s.Center), s.Justify(s.Center), s.Gap(10),
				).Children(func() {
					ui.Icon(IconFloat).Style(s.Width(22), s.Height(22), s.TextColor(s.Palette.Accent))
					ui.Text(func() string { return app.T("tab.os_detached_notice") }).Style(
						s.FontSize(12.5), s.TextColor(s.Palette.TextMuted),
					)
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						SecondaryButton(app.T("float.os_focus_btn"), func() {
							app.FocusDetachedOSTab(tab.ID)
						})
						SecondaryButton(app.T("float.os_dock_back"), func() {
							app.ReattachTabFromOSWindow(tab.ID, true)
						})
					})
				})
				return
			}
			if app.IsTabFloating(tab.ID) {
				ui.Column().Style(
					s.Width(s.Fill), s.Height(s.Fill), s.Grow(1),
					s.Align(s.Center), s.Justify(s.Center), s.Gap(10),
				).Children(func() {
					ui.Icon(IconFloat).Style(s.Width(22), s.Height(22), s.TextColor(s.Palette.Accent))
					ui.Text(func() string { return app.T("tab.floating_notice") }).Style(
						s.FontSize(12.5), s.TextColor(s.Palette.TextMuted),
					)
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						SecondaryButton(app.T("float.os_win_menu"), func() {
							app.DetachTabToOSWindow(tab.ID)
						})
						SecondaryButton(app.T("tab.dock_back"), func() {
							app.DockFloatingTabBack(tab.ID)
						})
					})
				})
				return
			}
			renderSingleTabBody(app, tab)
		})
				})

			// Layer 1: Main-View-Confined Floating Sub-Windows & Floating Tabs Overlay
			RenderFloatingSubWindowsLayer(app)
		})
	})
}

func renderSplitPaneMiniHeader(app *AppState, paneIdx int, tab *TabSession) {
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		focused := app.FocusedPane.Get() == paneIdx || app.ActiveTabID.Get() == tab.ID
		isDisc := tab.Disconnected.Get()
		isZoomed := app.ZoomedSplitTabID != nil && app.ZoomedSplitTabID.Get() == tab.ID
		topBorder := float32(0)
		if focused {
			topBorder = 2
		}
		dotHex := tab.EffectiveBadgeHex()
		if isDisc {
			dotHex = "#ef4444"
		}
		ui.Row().
			ContextMenu(func(m *ui.Menu) {
				app.PopulateTerminalContextMenu(m, tab)
			}).
			Style(
				s.Width(s.Fill),
				s.Height(24),
				s.Padding(0, 6, 0, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(topBorder, 0, 1, 0),
				s.BorderColor(s.Hex(dotHex)),
			).Children(func() {
			ui.Icon(TabProtocolIcon(tab)).Style(s.Width(12), s.Height(12), s.TextColor(s.Hex(dotHex)), s.Shrink(0))
			ui.Text(tab.Title).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
			ui.Text(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).Style(
				s.Font("monospace"),
				s.FontSize(10),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
				s.Grow(1),
				s.MinWidth(0),
			)
			if isZoomed {
				GhostPillButton("⤢ "+app.T("split.zoomed_banner"), "Ctrl+Shift+Z", true, func() {
					app.ToggleSplitPaneZoom(tab)
				})
			} else {
				GhostIconButton(IconMaximize, app.TP("split.zoom_pane")+" (Ctrl+Shift+Z)", false, func() {
					app.ToggleSplitPaneZoom(tab)
				})
			}
			if isDisc {
				GhostIconButton(IconRefresh, app.TP("menu.reconnect")+" (Enter)", true, func() {
					app.ReconnectTab(tab)
				})
			}
			GhostIconButton(IconClose, app.TP("menu.close_split")+" (Alt+Shift+W)", false, func() {
				if isZoomed && app.ZoomedSplitTabID != nil {
					app.ZoomedSplitTabID.Set("")
				}
				app.CloseSplitPane(tab.ID)
			})
		})
	})
}

func renderSingleTabBody(app *AppState, tab *TabSession) {
	if tab.Kind == TabKindCustom && tab.CustomRender != nil {
		tab.CustomRender()
		return
	}
	if tab.Kind == TabKindEditor {
		renderBuiltInCodeEditorTab(app, tab)
		return
	}
	if tab.Kind == TabKindPacket {
		RenderPacketAnalyzerTab(app, tab)
		return
	}
	if tab.Kind == TabKindInspector {
		RenderOpsInspectorTab(app, tab)
		return
	}
	if tab.Kind == TabKindCrypto {
		RenderCryptoLabTab(app, tab)
		return
	}
	if tab.Kind == TabKindKVM {
		RenderKVMStudioTab(app, tab)
		return
	}
	if tab.Kind == TabKindPVE {
		RenderPVEStudioTab(app, tab)
		return
	}
	if tab.Kind == TabKindVSphere {
		RenderVSphereStudioTab(app, tab)
		return
	}
	if tab.Kind == TabKindK8s {
		RenderK8sStudioTab(app, tab)
		return
	}
	if tab.Kind == TabKindBMC {
		RenderBMCStudioTab(app, tab)
		return
	}
	if tab.Kind == TabKindTopology {
		RenderNetworkTopologyTab(app, tab)
		return
	}
	if tab.Kind == TabKindRemoteTopo {
		RenderRemoteHostTopologyTab(app, tab)
		return
	}
	renderActiveTabWorkspace(app, tab)
}

func renderTabStrip(app *AppState) {
	bar := ui.Current().TitleBar()

	ui.Row().
		DragWindow().
		Style(
			s.Width(s.Fill),
			s.Height(30),
			s.Radius(0),
			s.Gap(2),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Dynamic(func() s.Attr {
				if app.CompactHeaderMode.Get() {
					b := bar.Get()
					return s.Padding(0, b.Right, 0, max(b.Left+4, float32(4)))
				}
				return s.Padding(0, 6, 0, 4)
			}),
		).
		Children(func() {
			ui.Show(app.CompactHeaderMode, func() {
				RenderCompactAppMenuButton(app)
			})

			ui.Show(func() bool { return app.HasEnabledPanelsInZones(ZoneLeftTop, ZoneLeftBottom) }, func() {
			ui.Dynamic(func() {
				open := app.LeftDockOpen.Get() && !app.FocusMode.Get()
				GhostIconButton(IconSidebarLeft, app.T("menu.left_dock")+" (Ctrl+Shift+B)", open, func() {
					if app.FocusMode.Peek() {
						app.FocusMode.Set(false)
						app.LeftDockOpen.Set(true)
						return
					}
					app.LeftDockOpen.Update(func(v bool) bool { return !v })
					_ = app.SaveVault()
				})
			})
			})

			ui.Row().Style(s.Grow(1), s.MinWidth(0), s.Align(s.Center), s.Gap(2)).Children(func() {
				ui.Row().Style(s.Shrink(1), s.MinWidth(0), s.Overflow(s.Clip), s.Align(s.Center), s.Gap(2)).Children(func() {
			ui.For(app.Tabs, func(t *TabSession) string { return t.ID }, func(tab *TabSession) {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					isActive := app.ActiveTabID.Get() == tab.ID
					isDetachedOS := app.IsTabDetachedOS(tab.ID)
					isFloating := app.IsTabFloating(tab.ID) || isDetachedOS
					isDisc := tab.Disconnected.Get()
					isPinned := tab.Pinned != nil && tab.Pinned.Get()
					isDirtyEd := app.IsTabDirtyReactive(tab)
					badgeHex := tab.EffectiveBadgeHex()
					tabBg := s.Transparent
					fg := s.Palette.TextMuted
					topLine := float32(0)
					weight := s.Regular
					if isActive {
						tabBg = s.Palette.Background
						fg = s.Palette.Text
						topLine = 2
						weight = s.Medium
					}

					ui.Row().
						Drag(DraggedTab{ID: tab.ID}).
						OnDrop(func(dt DraggedTab, _ ui.Point) {
							app.ReorderTabBefore(dt.ID, tab.ID)
						}).
						OnClick(func() {
							if app.IsTabDetachedOSPeek(tab.ID) {
								app.FocusDetachedOSTab(tab.ID)
								return
							}
							if app.IsTabFloatingPeek(tab.ID) {
								if ft := app.FindFloatingTabWindow(tab.ID); ft != nil && ft.Shaded != nil {
									ft.Shaded.Set(false)
								}
								app.BringFloatingTabToFront(tab.ID)
								return
							}
							app.SetActiveTab(tab.ID)
						}).
						ContextMenu(func(m *ui.Menu) {
							if app.IsTabDetachedOSPeek(tab.ID) {
								m.Item(app.TP("float.os_dock_back")).OnClick(func() {
									app.ReattachTabFromOSWindow(tab.ID, true)
								})
							} else if app.IsTabFloatingPeek(tab.ID) {
								m.Item(app.TP("float.os_win_menu")).OnClick(func() {
									app.DetachTabToOSWindow(tab.ID)
								})
								m.Item(app.TP("tab.dock_back")).OnClick(func() {
									app.DockFloatingTabBack(tab.ID)
								})
							} else {
								m.Item(app.TP("tab.float_window")).OnClick(func() {
									app.FloatTab(tab.ID)
								})
								m.Item(app.TP("float.os_win_menu")).OnClick(func() {
									app.DetachTabToOSWindow(tab.ID)
								})
							}
							m.Separator()
							pinLbl := app.TP("tab.pin")
							if tab.IsPinnedPeek() {
								pinLbl = app.TP("tab.unpin")
							}
							m.Item(pinLbl).Checked(tab.IsPinnedPeek()).OnClick(func() {
								app.ToggleTabPinned(tab)
							})
							m.Item(app.TP("tab.rename")).OnClick(func() {
								app.OpenTabRenameDialog(tab)
							})
							m.Submenu(app.TP("tab.color_menu"), func(sub *ui.Menu) {
								app.PopulateTabColorSubmenu(sub, tab)
							})
							if tab.Kind == TabKindSession {
								m.Item(app.TP("menu.session_notes")).OnClick(func() {
									app.OpenSessionNotesForTab(tab)
								})
								if (tab.IsLocalTerm || ExtractURIScheme(tab.RawURI) == "ssh") && PeekTabTargetOS(tab) != "windows" {
									m.Item(app.TP("tmux.menu")).OnClick(func() {
										app.OpenTmuxManagerModal(tab)
									})
								}
								if !tab.IsLocalTerm && ExtractURIScheme(tab.RawURI) == "ssh" {
									m.Item(app.TP("rsync.menu")).OnClick(func() {
										app.OpenRsyncModal(tab)
									})
								}
							}
							m.Separator()
							if tab.Kind == TabKindSession {
								m.Item(app.TP("menu.reconnect")).Shortcut(ui.Alt, ui.KeyR).OnClick(func() {
									app.SetActiveTab(tab.ID)
									app.ReconnectTab(tab)
								})
								m.Item(app.TP("menu.remote_fullscreen")).
									Checked(app.RemoteFullscreen.Peek()).
									Shortcut(ui.Ctrl|ui.Alt, ui.KeyEnter).
									OnClick(func() {
										app.SetActiveTab(tab.ID)
										app.ToggleRemoteFullscreen()
									})
								m.Item(app.TP("menu.clone_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyD).OnClick(func() {
									app.CloneTabToCurrentTarget(tab)
								})
								if !app.IsTabFloatingPeek(tab.ID) && !app.IsTabDetachedOSPeek(tab.ID) {
									m.Item(app.TP("menu.split_up")).OnClick(func() {
										app.SplitWorkspaceDirection(tab, SplitUp)
									})
									m.Item(app.TP("menu.split_down")).Shortcut(ui.Cmd|ui.Shift, ui.KeyO).OnClick(func() {
										app.SplitWorkspaceDirection(tab, SplitDown)
									})
									m.Item(app.TP("menu.split_left")).OnClick(func() {
										app.SplitWorkspaceDirection(tab, SplitLeft)
									})
									m.Item(app.TP("menu.split_right")).Shortcut(ui.Cmd|ui.Shift, ui.KeyE).OnClick(func() {
										app.SplitWorkspaceDirection(tab, SplitRight)
									})
								}
								m.Item(app.TP("menu.new_win_target")).Shortcut(ui.Alt|ui.Shift, ui.KeyN).OnClick(func() {
									_ = app.OpenCurrentTargetInNewWindow(tab)
								})
								if app.WorkspaceSplitAxis.Peek() != "" {
									m.Item(app.TP("menu.close_split")).Shortcut(ui.Alt|ui.Shift, ui.KeyW).OnClick(func() {
										app.CloseWorkspaceSplit()
									})
								}
								m.Separator()
							}

							if app.HasFeature(FeatTerm) {
								m.Item(app.TP("menu.new_shell")).Shortcut(ui.Cmd|ui.Shift, ui.KeyT).OnClick(func() {
									app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
								})
							}
							if app.HasAnyConnectionDrivers() {
								m.Item(app.TP("menu.new_conn")).Shortcut(ui.Cmd|ui.Shift, ui.KeyN).OnClick(func() {
									app.OpenNewConnectionDialog()
								})
							}
							if tab.Kind == TabKindSession {
								caps := tab.CapabilitiesPeek()
								m.Separator()
								if caps.AllowHostInfo && app.HasFeature(FeatOpsMon) {
									m.Item(app.TP("menu.host_info")).OnClick(func() {
										app.SetActiveTab(tab.ID)
										app.RevealPanel(PanelHost)
										app.RefreshActiveHostTelemetry(tab)
									})
								}
								if caps.AllowBridge && app.HasFeature(FeatTunnels) && tab.Session() != nil {
									m.Item(app.TP("menu.tunnel_chain")).OnClick(func() {
										app.RelayDraft.StudioTab.Set("tabs")
										app.RelayDraft.LeftTabID.Set(tab.ID)
										app.RelayDialogOpen.Set(true)
									})
								}
								if caps.AllowLocalBar {
									m.Item(app.TP("menu.local_composer")).
										Checked(tab.LocalComposerOn.Peek()).
										OnClick(func() {
											tab.LocalComposerOn.Update(func(v bool) bool { return !v })
										})
								}
								if caps.AllowDiskLog {
									m.Item("Record Session Log").
										Checked(tab.LoggingActive.Peek()).
										OnClick(func() { app.ToggleSessionDiskLog(tab) })
								}
								if caps.AllowFind {
									m.Item(app.TP("menu.find")).Shortcut(ui.Cmd|ui.Shift, ui.KeyF).OnClick(func() {
										tab.FindBarOpen.Set(true)
									})
								}
							}
							m.Separator()
							m.Item(app.TP("menu.close_tab")).
								Disabled(tab.IsPinnedPeek()).
								Shortcut(ui.Cmd|ui.Shift, ui.KeyW).
								OnClick(func() {
									app.RequestCloseTab(tab.ID)
								})
							m.Item(app.TP("menu.close_others")).OnClick(func() {
								app.CloseOtherUnpinnedTabs(tab.ID)
							})
							m.Item(app.TP("tab.close_right")).OnClick(func() {
								app.CloseUnpinnedTabsToRight(tab.ID)
							})
						}).
						Tooltip(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).
						Style(
							s.Height(30),
							s.Padding(0, 6, 0, 9),
							s.Gap(5),
							s.Align(s.Center),
							s.Background(tabBg),
							s.BorderWidth(topLine, 0, 0, 0),
							s.BorderColor(s.Hex(badgeHex)),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							dotColor := badgeHex
							if dotColor == FamilyBadgeHex(FamilyForURI(tab.RawURI)) && !tab.IsLocalTerm && tab.Kind == TabKindSession {
								dotColor = ProtocolAccentHexForURI(tab.RawURI)
							}
							if isDisc {
								dotColor = "#ef4444"
							}
							ui.Icon(TabProtocolIcon(tab)).Style(s.Width(12), s.Height(12), s.TextColor(s.Hex(dotColor)), s.Shrink(0))
							if isPinned {
								ui.Icon(IconPin).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.Accent), s.Shrink(0))
							}
							ui.Text(func() string {
								if isDirtyEd {
									return "● " + tab.Title.Get()
								}
								return tab.Title.Get()
							}).Style(
								s.FontSize(12),
								s.FontWeight(weight),
								s.TextColor(fg),
								s.SingleLine(true),
								s.MaxWidth(160),
							)
							if isDisc {
								ui.ButtonBase().
									Label("Reconnect " + tab.Title.Peek()).
									Tooltip(app.TP("menu.reconnect") + " (Enter)").
									OnClick(func() {
										app.ReconnectTab(tab)
									}).
									Style(
										s.Width(24),
										s.Height(24),
										s.Align(s.Center),
										s.Justify(s.Center),
										s.Radius(3),
										s.TextColor(s.Palette.Warning),
										s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent)),
									).
									Children(func() {
										ui.Icon(IconRefresh).Style(s.Width(10.5), s.Height(10.5))
									})
							}
							if isFloating || isActive {
								floatIc := IconFloat
								floatTip := app.TP("tab.float_window")
								floatCol := s.Palette.TextMuted
								if isFloating {
									floatIc = IconDockIn
									floatTip = app.TP("tab.dock_back")
									floatCol = s.Palette.Accent
								}
								ui.ButtonBase().
									Label("Float " + tab.Title.Peek()).
									Tooltip(floatTip).
									OnClick(func() {
										if app.IsTabDetachedOSPeek(tab.ID) {
											app.ReattachTabFromOSWindow(tab.ID, true)
										} else if app.IsTabFloatingPeek(tab.ID) {
											app.DockFloatingTabBack(tab.ID)
										} else {
											app.FloatTab(tab.ID)
										}
									}).
									Style(
										s.Width(24), s.Height(24), s.Align(s.Center), s.Justify(s.Center), s.Radius(3),
										s.TextColor(floatCol),
										s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent)),
									).
									Children(func() {
										ui.Icon(floatIc).Style(s.Width(10.5), s.Height(10.5))
									})
							}
							if !isPinned {
								ui.ButtonBase().
									Label("Close " + tab.Title.Peek()).
									Tooltip(app.TP("menu.close_tab") + " (Ctrl+Shift+W)").
									OnClick(func() {
										app.RequestCloseTab(tab.ID)
									}).
								Style(
									s.Width(24),
									s.Height(24),
									s.Align(s.Center),
									s.Justify(s.Center),
									s.Radius(3),
									s.TextColor(s.Palette.TextMuted),
									s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								).
									Children(func() {
										ui.Icon(IconClose).Style(s.Width(10), s.Height(10))
									})
							}
						})
				})
			})
				})

			if app.HasFeature(FeatTerm) {
				ui.Box().Style(s.Shrink(0)).Children(func() {
					ui.Dynamic(func() {
						GhostIconButton(IconPlus, app.T("menu.new_shell")+" (Ctrl+Shift+T)", false, func() {
							app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
						})
					})
				})
			} else if app.HasAnyConnectionDrivers() {
				ui.Box().Style(s.Shrink(0)).Children(func() {
					ui.Dynamic(func() {
						GhostIconButton(IconPlus, app.T("menu.new_conn")+" (Ctrl+Shift+N)", false, func() {
							app.OpenNewConnectionDialog()
						})
					})
				})
			}

			hasNewMenu := app.HasFeature(FeatTerm) || app.HasAnyConnectionDrivers() || app.HasFeature(FeatS3Cloud) || app.HasFeature(FeatTunnels)
			if hasNewMenu {
				ui.ButtonBase().
					Label("New Session Menu").
					Tooltip(app.TP("menu.new_conn") + " / " + app.TP("menu.clone_target")).
					PopoverMenuButton(func(m *ui.Menu) {
						if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindSession {
							m.Item(app.TP("menu.clone_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyD).OnClick(func() {
								app.CloneTabToCurrentTarget(cur)
							})
							m.Item(app.TP("menu.split_right_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyE).OnClick(func() {
								app.SplitWorkspaceWithCurrentTarget("horizontal")
							})
							m.Item(app.TP("menu.split_down_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyO).OnClick(func() {
								app.SplitWorkspaceWithCurrentTarget("vertical")
							})
							m.Item(app.TP("menu.new_win_target")).Shortcut(ui.Alt|ui.Shift, ui.KeyN).OnClick(func() {
								_ = app.OpenCurrentTargetInNewWindow(cur)
							})
							m.Separator()
						}
						if app.HasAnyConnectionDrivers() {
							m.Item(app.TP("menu.new_conn")).Shortcut(ui.Cmd|ui.Shift, ui.KeyN).OnClick(func() {
								app.OpenNewConnectionDialog()
							})
						}
						if app.HasFeature(FeatS3Cloud) {
							m.Item(app.TP("s3mgr.menu")).OnClick(func() {
								app.OpenS3ManagerModal()
							})
						}
						if app.HasFeature(FeatTerm) {
							m.Item(app.TP("menu.new_shell")).Shortcut(ui.Cmd|ui.Shift, ui.KeyT).OnClick(func() {
								app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
							})
						}
						if app.HasFeature(FeatTunnels) {
							m.Item(app.TP("menu.tunnel_chain")).Shortcut(ui.Cmd|ui.Shift, ui.KeyR).OnClick(func() {
								app.RelayDraft.StudioTab.Set("chain")
								app.RelayDialogOpen.Set(true)
							})
						}
					var visibleBMs []Bookmark
					for _, item := range app.Bookmarks.Peek() {
						if app.IsBookmarkVisiblePeek(item) {
							visibleBMs = append(visibleBMs, item)
						}
					}
					if len(visibleBMs) > 0 {
						m.Separator()
						for _, item := range visibleBMs {
							bm := item
							m.Item(bm.Name).Subtitle(CompactEndpoint(bm.URI)).OnClick(func() {
								app.OpenBookmark(bm)
							})
						}
					}
				}).
					Style(
						s.Width(20),
						s.Height(24),
						s.Shrink(0),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Icon(IconChevronDown).Style(s.Width(12), s.Height(12))
					})
			}
			})

			// Strictly capability-gated View Mode Switcher
			ui.Dynamic(func() {
				tab := app.ActiveTab()
				if tab == nil {
					return
				}
				if tab.Kind == TabKindEditor {
					GhostPillButton(app.T("workspace.save_editor"), app.TP("menu.save_vault"), true, func() {
						app.SaveEditorTab(tab)
					})
					return
				}
				if tab.Kind == TabKindCustom || tab.Kind == TabKindPacket || tab.Kind == TabKindInspector || tab.Kind == TabKindCrypto || tab.Kind == TabKindKVM || tab.Kind == TabKindPVE || tab.Kind == TabKindVSphere || tab.Kind == TabKindK8s || tab.Kind == TabKindBMC || tab.Kind == TabKindTopology || tab.Kind == TabKindRemoteTopo {
					return
				}
				if sch := ExtractURIScheme(tab.RawURI); sch == "libvirt" || sch == "libvirt+ssh" {
					// VNC desktop and Serial Console tabs mount their dedicated KVM HUD bar right below the tab strip;
					// show context-preserving quick-jump pills in the tab strip only on Guest SSH tabs.
					_ = tab.SessionRev.Get()
					sess := tab.Session()
					_, isDesk := sess.(remotedesk.DesktopSession)
					isConsole := sess != nil && sess.Protocol() == "libvirt-console"
					if parsedLV, pErr := ParseLibvirtConnectionURI(tab.RawURI); pErr == nil && parsedLV.VMName != "" {
						if parsedLV.View == "console" {
							isConsole = true
						}
						if !isDesk && !isConsole && tab.Mode.Get() != string(ViewModeDesktop) {
							ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
								GhostPillButton(app.T("kvm.btn_vnc"), parsedLV.VMName, false, func() {
									ht, bs := app.ExtractKVMTabHostContext(tab)
									app.OpenKVMDirectVMViewWithSSH(tab.RawURI, ht, bs, parsedLV.VMName, "vnc", "")
								})
								GhostPillButton(app.T("kvm.btn_config_snap"), parsedLV.VMName, false, func() {
									ht, _ := app.ExtractKVMTabHostContext(tab)
									app.OpenKVMWorkbenchTab(tab.RawURI, ht, parsedLV.VMName)
								})
							})
						}
					}
					return
				}
				if app.HasFeature(FeatPVE) && tab.DetectedPVEVersion != nil {
					if pv := tab.DetectedPVEVersion.Get(); pv != "" {
						lbl := "PVE"
						if pv != "PVE" {
							lbl = "PVE " + pv
						}
						GhostPillButton(lbl, app.TP("pve.open_detected_tip"), false, func() {
							app.OpenPVEWorkbenchTab("", tab)
						})
					}
				}
				caps := tab.Capabilities()
				if len(caps.AllowedViews) > 1 {
					ui.Row().Style(
						s.Height(22),
						s.Padding(1),
						s.Gap(1),
						s.Align(s.Center),
						s.Radius(4),
						s.Background(s.Palette.Background),
					).Children(func() {
						for _, vm := range caps.AllowedViews {
							renderSegmentedModeChip(tab, vm, viewModeDisplayLabelForTab(app, tab, vm))
						}
					})
				}
			})

			// Symmetrical Right Sidebar Show/Hide Toggle Button (mirrors IconSidebarLeft on the left of Tab Strip!)
			ui.Show(func() bool { return app.HasEnabledPanelsInZones(ZoneRightTop, ZoneRightBottom) }, func() {
				ui.Dynamic(func() {
					open := app.RightDockOpen.Get() && !app.FocusMode.Get()
					GhostIconButton(IconSidebarRight, app.T("menu.right_dock")+" (Ctrl+Alt+B)", open, func() {
						app.ToggleRightSidebar()
					})
				})
			})

			if runtime.GOOS != "darwin" {
				ui.Show(func() bool { return app.CompactHeaderMode.Get() && !app.IsRightDockVisible() }, func() {
					ui.Box().Style(s.Width(4))
					RenderWindowControlButtons(app, 30)
				})
			}
		})
}

func viewModeDisplayLabel(vm ViewMode) string {
	switch vm {
	case ViewModeVT:
		return "VT"
	case ViewModeHex:
		return "Hex"
	case ViewModeSplit:
		return "Split"
	case ViewModeVFS:
		return "VFS"
	case ViewModeDesktop:
		return "Desktop"
	case ViewModeDevice:
		return "Studio"
	default:
		return strings.ToUpper(string(vm))
	}
}

func viewModeDisplayLabelForDriver(app *AppState, drvName string, vm ViewMode) string {
	if (strings.EqualFold(strings.TrimSpace(drvName), "adb") || strings.EqualFold(strings.TrimSpace(drvName), "hdc")) && app != nil {
		switch vm {
		case ViewModeVT:
			return app.T("view.adb_vt")
		case ViewModeDesktop:
			return app.T("view.adb_screen")
		case ViewModeVFS:
			return app.T("view.adb_files")
		case ViewModeDevice:
			return app.T("view.adb_studio")
		}
	}
	return viewModeDisplayLabel(vm)
}

func viewModeDisplayLabelForTab(app *AppState, tab *TabSession, vm ViewMode) string {
	if tab != nil && isDeviceURI(tab.RawURI) {
		return viewModeDisplayLabelForDriver(app, "adb", vm)
	}
	return viewModeDisplayLabel(vm)
}

func renderSegmentedModeChip(tab *TabSession, target ViewMode, label string) {
	ui.Dynamic(func() {
		active := tab.Mode.Get() == string(target)
		bg := s.Transparent
		fg := s.Palette.TextMuted
		weight := s.Regular
		hoverBg := s.Palette.SurfaceHover
		if active {
			hoverBg = s.Palette.AccentHover
			bg = s.Palette.Accent
			fg = s.Palette.AccentText
			weight = s.Semibold
		}
		ui.ButtonBase().
			Label(label).
			Tooltip("Switch session viewport to " + label).
			OnClick(func() {
				if tab.CapabilitiesPeek().SupportsView(target) {
					tab.Mode.Set(string(target))
				}
			}).
			Style(
				s.Height(20),
				s.Padding(0, 7),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Radius(3),
				s.Background(bg),
				s.Hover(s.Background(hoverBg)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Text(label).Style(s.FontSize(10.5), s.FontWeight(weight), s.TextColor(fg))
			})
	})
}

func renderWelcomeActionCard(icon *ui.SVG, accentHex, title, desc, shortcut string, primary bool, onClick func()) {
	borderCol := s.Palette.Border
	if primary {
		borderCol = s.Palette.Accent
	}
	ui.Column().
		Label("Welcome Tile: " + shortcut).
		OnClick(onClick).
		Style(
			s.Width(332),
			s.Height(106),
			s.Padding(12, 14),
			s.Gap(6),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(borderCol),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
		).
		Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Icon(icon).Style(s.Width(16), s.Height(16), s.TextColor(s.Hex(accentHex)))
				ui.Text(shortcut).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			})
			ui.Text(title).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
			ui.Text(desc).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
		})
}

func renderEmptyWelcome(app *AppState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			catFilter := ConnFamily(app.ExplorerCategory.Get())
			qFilter := strings.ToLower(strings.TrimSpace(app.ExplorerFilter.Get()))
			var bms []Bookmark
			exp := app.ExperimentalEnabled()
			for _, item := range app.Bookmarks.Get() {
				if !app.IsBookmarkVisible(item) {
					continue
				}
				fam := FamilyForURI(item.URI)
				if catFilter != FamilyAll && catFilter != "" && fam != catFilter {
					continue
				}
				if qFilter != "" && !strings.Contains(strings.ToLower(item.Name), qFilter) && !strings.Contains(strings.ToLower(item.URI), qFilter) {
					continue
				}
				bms = append(bms, item)
			}

			ui.Column().Style(
				s.Width(s.Fill),
				s.MinHeight(s.Fill),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Gap(18),
				s.Padding(28, 24),
			).Children(func() {
				// Hero Title & Subtitle
				brand := app.BrandTitle()
				ui.Column().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Icon(IconTerminal).Style(s.Width(22), s.Height(22), s.TextColor(s.Palette.Accent))
						ui.Text(brand).Style(s.FontSize(24), s.FontWeight(s.Bold))
					})
					welcomeSub := app.T("workspace.welcome_sub_std")
					if exp {
						welcomeSub = app.T("workspace.welcome_sub")
					}
					if app.IsModularSubset() {
						var activeNames []string
						for _, f := range AllFeatureIDs() {
							if app.HasFeature(f) {
								activeNames = append(activeNames, strings.ToUpper(string(f)))
							}
						}
						if len(activeNames) > 0 {
							welcomeSub = strings.Join(activeNames, " · ")
						}
					}
					ui.Text(welcomeSub).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})

				// Ergonomic Quick-Start Action Cards (strictly filtered to mounted modules)
				connCardDesc := app.T("welcome.card_conn_std_desc")
				if exp {
					connCardDesc = app.T("welcome.card_conn_desc")
				}
				ui.Row().Style(s.Width(678), s.MaxWidth(s.Percent(96)), s.Gap(12), s.Wrap(true), s.Justify(s.Center), s.Align(s.Stretch)).Children(func() {
					if app.HasAnyConnectionDrivers() {
						renderWelcomeActionCard(
							IconPlus,
							"#06b6d4",
							app.T("menu.new_conn"),
							connCardDesc,
							"Ctrl+N",
							true,
							func() { app.OpenNewConnectionDialog() },
						)
					}
					if app.HasFeature(FeatS3Cloud) {
						renderWelcomeActionCard(
							IconFolder,
							"#f59e0b",
							app.T("welcome.card_s3_title"),
							app.T("welcome.card_s3_desc"),
							"S3",
							false,
							func() { app.OpenS3ManagerModal() },
						)
					}
					if app.HasFeature(FeatTerm) {
						renderWelcomeActionCard(
							IconTerminal,
							"#10b981",
							app.T("menu.new_shell"),
							app.T("welcome.card_shell_desc"),
							"Ctrl+T",
							!app.HasAnyConnectionDrivers(),
							func() { app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981") },
						)
					}
					if app.HasFeature(FeatTunnels) || app.HasFeature(FeatMyDesk) || app.HasFeature(FeatWireGuard) {
						renderWelcomeActionCard(
							IconRelay,
							"#a855f7",
							app.T("welcome.card_share_title"),
							app.T("welcome.card_share_desc"),
							"Ctrl+Shift+R",
							false,
							func() {
								app.RightDockOpen.Set(true)
								app.RevealPanel(PanelTunnels)
							},
						)
					}
					if app.IsModularSubset() {
						if app.HasFeature(FeatFiler) {
							renderWelcomeActionCard(
								IconFolder,
								"#f59e0b",
								app.T("panel.filer"),
								"Local & Virtual Filesystem Browser",
								"FILER",
								false,
								func() { app.OpenFilerStudioTab("") },
							)
						}
						if app.HasFeature(FeatCryptoLab) {
							renderWelcomeActionCard(
								IconCrypto,
								"#ec4899",
								app.T("menu.cryptolab_studio"),
								app.T("clab.subtitle"),
								"CRYPTO",
								false,
								func() { app.OpenCryptoLabTab("") },
							)
						}
						if app.HasFeature(FeatMyDesk) {
							renderWelcomeActionCard(
								IconProtoMyDesk,
								"#a855f7",
								app.T("mydesk.title"),
								app.T("mydesk.desc"),
								"MYDESK",
								false,
								func() { app.OpenMyDeskStudioTab() },
							)
						}
					}
					if prof := app.ModularProfilePtr(); prof != nil {
						for _, clItem := range prof.CustomLaunchers {
							cl := clItem
							if cl.Title == nil || cl.OnLaunch == nil {
								continue
							}
							desc := cl.ModuleID
							if cl.Description != nil {
								desc = cl.Description()
							}
							accent := cl.AccentHex
							if accent == "" {
								accent = "#06b6d4"
							}
							badge := cl.Badge
							if badge == "" {
								badge = strings.ToUpper(cl.ModuleID)
							}
							renderWelcomeActionCard(IconCommand, accent, cl.Title(), desc, badge, false, cl.OnLaunch)
						}
					}
				})

				// Compact Studio Quick-Launch Bar (filtered to mounted studio modules)
				if app.HasFeature(FeatKVM) || app.HasFeature(FeatPVE) || app.HasFeature(FeatVSphere) || app.HasFeature(FeatNetTopo) || app.HasFeature(FeatKeePass) || (app.IsModularSubset() && app.HasFeature(FeatCryptoLab)) {
					ui.Row().Style(
						s.Width(678),
						s.MaxWidth(s.Percent(96)),
						s.Gap(8),
						s.Wrap(true),
						s.Justify(s.Center),
						s.Align(s.Center),
					).Children(func() {
						if app.HasFeature(FeatKVM) {
							ChipButton(app.T("kvm.welcome_pill"), app.TP("kvm.menu_studio"), false, func() {
								app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "")
							})
						}
						if app.HasFeature(FeatPVE) {
							ChipButton(app.T("pve.welcome_pill"), app.TP("pve.menu_studio"), false, func() {
								app.OpenPVEWorkbenchTab("", app.ResolveOpsTargetTabPeek())
							})
						}
						if app.HasFeature(FeatVSphere) {
							ChipButton(app.T("vsphere.welcome_pill"), app.TP("vsphere.menu_studio"), false, func() {
								app.OpenVSphereWorkbenchTab("")
							})
						}
						if app.HasFeature(FeatNetTopo) {
							ChipButton(app.T("topo.title"), app.TP("topo.title"), false, func() {
								app.OpenNetworkTopology(TopoScopeAll)
							})
						}
						if app.HasFeature(FeatKeePass) {
							ChipButton(app.T("menu.keyring_studio"), app.TP("menu.keyring_studio"), false, func() {
								if app.IsModularSubset() {
									app.OpenKeyringStudioTab("vaults")
								} else {
									app.OpenKeyringStudio("vaults")
								}
							})
						}
						if app.IsModularSubset() && app.HasFeature(FeatCryptoLab) {
							ChipButton(app.T("menu.cryptolab_studio"), app.TP("menu.cryptolab_studio"), false, func() {
								app.OpenCryptoLabTab("")
							})
						}
					})
				}

				// Quick-Launch Saved Sessions Grid (up to 6 saved bookmarks)
				if len(bms) > 0 {
					limit := min(6, len(bms))
					ui.Column().Style(s.Width(678), s.MaxWidth(s.Percent(96)), s.Gap(8)).Children(func() {
						ui.Text(app.T("welcome.quick_sessions")).
							Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							for i := 0; i < limit; i++ {
								bm := bms[i]
								protoHex := BookmarkEffectiveAccentHex(bm)
								proto := ProtocolShortBadgeForURI(bm.URI)
								protoIcon := ProtocolIconForURI(bm.URI)
								cleanTitle := CleanBookmarkDisplayName(bm)
								ui.Row().
									OnClick(func() { app.OpenBookmark(bm) }).
									Style(
										s.Width(334),
										s.MaxWidth(334),
										s.Padding(7, 10),
										s.Gap(8),
										s.Align(s.Center),
										s.Radius(5),
										s.Background(s.Palette.Surface),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Border),
										s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Hex(protoHex))),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Box().Style(
											s.Width(24),
											s.Height(24),
											s.Align(s.Center),
											s.Justify(s.Center),
											s.Radius(5),
											s.Background(s.Palette.Background),
											s.BorderWidth(1),
											s.BorderColor(s.Hex(protoHex)),
											s.Shrink(0),
										).Children(func() {
											ui.Icon(protoIcon).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex(protoHex)))
										})
										ui.Column().Style(s.Gap(1), s.Grow(1), s.MinWidth(0)).Children(func() {
											ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
												ui.Text(proto).Style(
													s.Font("monospace"),
													s.FontSize(9),
													s.FontWeight(s.Bold),
													s.TextColor(s.Hex(protoHex)),
													s.Shrink(0),
												)
												ui.Text(cleanTitle).Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.SingleLine(true), s.MinWidth(0))
											})
											ui.Text(CompactEndpoint(bm.URI)).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										})
									})
							}
						})
					})
				}

				ui.Column().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
					ui.Text(app.T("welcome.shortcuts_hint")).
						Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					ui.ButtonBase().
						Label("About myterm Copyright").
						Tooltip(app.TP("menu.about")).
						OnClick(func() { app.OpenAboutDialog() }).
						Style(
							s.Padding(2, 8),
							s.Radius(4),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(fmt.Sprintf("%s v%s  ·  %s  ·  GitHub @%s  ·  X @%s",
								AppName, AppVersion, AppCopyright, AppGitHubHandle, AppXHandle)).
								Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
						})
				})
			})
		})
	})
}

func renderBuiltInCodeEditorTab(app *AppState, tab *TabSession) {
	RenderBuiltInCodeEditorWorkbench(app, tab)
}

func renderActiveTabWorkspace(app *AppState, tab *TabSession) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.Background(s.Palette.Background),
	).Children(func() {
		// KVM VM Serial Console Multi-Port Switcher & Quick View HUD Bar
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = tab.SessionRev.Get()
			sch := ExtractURIScheme(tab.RawURI)
			if sch != "libvirt" && sch != "libvirt+ssh" {
				return
			}
			if _, isDesk := tab.Session().(remotedesk.DesktopSession); isDesk || tab.Mode.Get() == string(ViewModeDesktop) {
				return
			}
			parsedLV, pErr := ParseLibvirtConnectionURI(tab.RawURI)
			if pErr != nil || parsedLV.VMName == "" {
				return
			}
			isConsoleTab := parsedLV.View == "console"
			if sess := tab.Session(); sess != nil && sess.Protocol() == "libvirt-console" {
				isConsoleTab = true
			}
			if !isConsoleTab {
				return
			}
			vmName := parsedLV.VMName
			activeDev := app.LookupKVMTabActiveConsoleDev(tab)
			consoles := app.LookupKVMTabConsoles(tab, vmName)

			ui.Row().Style(
				s.Width(s.Fill),
				s.MinHeight(28),
				s.Padding(2, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Wrap(true),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Icon(IconTerminal).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
				ui.Text(app.T("kvm.serial_port_lbl") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))

				if len(consoles) > 0 {
					for _, cItem := range consoles {
						cDev := cItem
						isCur := strings.EqualFold(cDev.DevName, activeDev)
						GhostPillButton(cDev.DisplayLabel(), cDev.DevName, isCur, func() {
							if !strings.EqualFold(app.LookupKVMTabActiveConsoleDev(tab), cDev.DevName) || tab.Disconnected.Peek() {
								app.SwitchKVMSerialConsoleDevice(tab, cDev.DevName)
							}
						})
					}
				} else {
					for _, fallbackDev := range []string{"serial0", "serial1", "console0"} {
						fd := fallbackDev
						isCur := strings.EqualFold(fd, activeDev)
						GhostPillButton(fd, fd, isCur, func() {
							app.SwitchKVMSerialConsoleDevice(tab, fd)
						})
					}
				}

				ui.Spacer()
				GhostPillButton(app.T("kvm.btn_vnc"), vmName, false, func() {
					ht, bs := app.ExtractKVMTabHostContext(tab)
					app.OpenKVMDirectVMViewWithSSH(tab.RawURI, ht, bs, vmName, "vnc", "")
				})
				GhostPillButton(app.T("kvm.btn_guest_ssh"), vmName, false, func() {
					ht, bs := app.ExtractKVMTabHostContext(tab)
					app.OpenKVMDirectVMViewWithSSH(tab.RawURI, ht, bs, vmName, "ssh", "")
				})
				GhostPillButton(app.T("kvm.btn_config_snap"), vmName, false, func() {
					ht, _ := app.ExtractKVMTabHostContext(tab)
					stTab := app.OpenKVMWorkbenchTab(tab.RawURI, ht, vmName)
					if stTab != nil {
						getKVMStudioForTab(stTab).InspectorTab.Set("display")
					}
				})
			})
		})

		// Hardware UART Control Lines & File Transfer notification bar (strictly gated by AllowSerialPin)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = tab.SessionRev.Get()
			caps := tab.Capabilities()
			ps := tab.Session()
			isSerial := caps.AllowSerialPin && ps != nil
			isIPMISOL := ps != nil && ps.Protocol() == "ipmi"
			var guiSnap protocol.GUIForwardSnapshot
			hasActiveGUI := false
			if caps.AllowGUIForward && ps != nil {
				if sshSess, ok := ps.(*protocol.SSHSession); ok {
					guiSnap = sshSess.GUIForwardStatus()
					hasActiveGUI = guiSnap.X11Enabled || guiSnap.WaylandEnabled
				}
			}
			xferMsg := tab.TransferMsg.Get()
			zmActive := tab.ZModemActive != nil && tab.ZModemActive.Get()
			if !isSerial && !isIPMISOL && !hasActiveGUI && xferMsg == "" && !zmActive {
				return
			}
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Padding(0, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				if isIPMISOL {
					if stSess, ok := ps.(protocol.StreamSession); ok {
						ui.Text("IPMI v2.0 SOL").Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex(ipmiAccentHex)), s.Shrink(0))
						ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
						GhostPillButton(app.T("ipmi.btn_send_break"), app.TP("ipmi.btn_send_break"), false, func() {
							ss := stSess
							go func() {
								if err := ss.SendBreak(250 * time.Millisecond); err != nil {
									app.PostUI(func() { app.ToastError("SOL", err.Error()) })
									return
								}
								app.PostUI(func() { app.ToastSuccess("SOL", app.TP("ipmi.break_sent")) })
							}()
						})
						GhostPillButton(app.T("ipmi.btn_open_bmc"), app.TP("ipmi.btn_open_bmc"), false, func() {
							app.OpenBMCWorkbenchTab(tab.RawURI)
						})
					}
				}
				if isSerial {
					if stSess, ok := ps.(protocol.StreamSession); ok {
						// In-place Hardware UART Port & Baud Rate Switcher Menus
						if _, pCfg, pErr := protocol.ParseURI(tab.RawURI); pErr == nil {
							curPort := strings.TrimSpace(pCfg.String("path"))
							curBaud := pCfg.Int("baud")
							if curBaud <= 0 {
								curBaud = 115200
							}
							if curPort != "" {
								ui.ButtonBase().
									Label("Switch UART Port").
									PopoverMenuButton(func(m *ui.Menu) {
										ports := protocol.ListSerialPorts()
										seenP := make(map[string]bool, len(ports)+1)
										for _, pt := range ports {
											pName := strings.TrimSpace(pt)
											if pName == "" || seenP[pName] {
												continue
											}
											seenP[pName] = true
											m.Item(pName).Checked(pName == curPort).OnClick(func() {
												if pName != curPort || tab.Disconnected.Peek() {
													app.SwitchSerialHardwareTabInPlace(tab, pName, 0)
												}
											})
										}
										if !seenP[curPort] {
											m.Item(curPort).Checked(true)
										}
									}).
									Style(
										s.Height(20),
										s.Padding(0, 7),
										s.Radius(4),
										s.Align(s.Center),
										s.Background(s.Palette.Background),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Border),
										s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
										s.Cursor(s.CursorPointer),
										s.Shrink(0),
									).
									Children(func() {
										ui.Text(fmt.Sprintf(app.T("serial.switch_port_fmt")+" ▾", curPort)).
											Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
									})
							}
							ui.ButtonBase().
								Label("Switch UART Baud").
								PopoverMenuButton(func(m *ui.Menu) {
									for _, bRate := range []int{9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1500000} {
										br := bRate
										m.Item(fmt.Sprintf("%d bps", br)).Checked(br == curBaud).OnClick(func() {
											if br != curBaud {
												app.SwitchSerialHardwareTabInPlace(tab, "", br)
											}
										})
									}
								}).
								Style(
									s.Height(20),
									s.Padding(0, 7),
									s.Radius(4),
									s.Align(s.Center),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
									s.Cursor(s.CursorPointer),
									s.Shrink(0),
								).
								Children(func() {
									ui.Text(fmt.Sprintf(app.T("serial.switch_baud_fmt")+" ▾", curBaud)).
										Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								})
							ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
						}
						ui.Dynamic(func() {
							on := tab.PinDTR.Get()
							lbl := "DTR:0"
							if on {
								lbl = "DTR:1"
							}
							GhostPillButton(lbl, "Toggle UART DTR", on, func() {
								next := !tab.PinDTR.Peek()
								tb := tab
								ss := stSess
								go func() {
									if ss.SetControlLine(protocol.LineDTR, next) == nil {
										app.PostUI(func() { tb.PinDTR.Set(next) })
									}
								}()
							})
						})
						ui.Dynamic(func() {
							on := tab.PinRTS.Get()
							lbl := "RTS:0"
							if on {
								lbl = "RTS:1"
							}
							GhostPillButton(lbl, "Toggle UART RTS", on, func() {
								next := !tab.PinRTS.Peek()
								tb := tab
								ss := stSess
								go func() {
									if ss.SetControlLine(protocol.LineRTS, next) == nil {
										app.PostUI(func() { tb.PinRTS.Set(next) })
									}
								}()
							})
						})
						GhostPillButton("Break", "Send 250ms UART Break signal", false, func() {
							ss := stSess
							go func() { _ = ss.SendBreak(250 * time.Millisecond) }()
						})
						ui.Text(tab.ModemStatus).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Shrink(0))
						if caps.AllowSerialVFS {
							ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
							ui.Dynamic(func() {
								mounted := tab.SerialVFSMounted.Get() && app.FilerModeLabel.Get() == "SERIAL"
								lbl := app.T("serial.vfs_mount")
								if mounted {
									lbl = app.T("serial.vfs_mounted")
								}
								GhostPillButton(lbl, app.TP("serial.vfs_tip"), mounted, func() {
									app.MountSerialVFS(tab, "")
								})
							})
							GhostPillButton(app.T("serial.upload_btn"), app.TP("filer.upload"), false, func() {
								if !tab.SerialVFSMounted.Peek() {
									app.MountSerialVFS(tab, "")
								}
								triggerFilerUpload(app)
							})
							GhostPillButton(app.T("serial.download_btn"), app.TP("filer.download"), false, func() {
								if !tab.SerialVFSMounted.Peek() {
									app.MountSerialVFS(tab, "")
								}
								triggerFilerDownload(app)
							})
						}
					}
				}
				if hasActiveGUI {
					var gModes []string
					var gTips []string
					if guiSnap.X11Enabled {
						gModes = append(gModes, "X11")
						gTips = append(gTips, "X11 → "+guiSnap.X11LocalTarget)
					}
					if guiSnap.WaylandEnabled {
						gModes = append(gModes, "Wayland")
						gTips = append(gTips, "Wayland → "+guiSnap.WaylandRemoteSocket)
					}
					ui.Icon(IconDisplay).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Success))
					GhostPillButton(
						app.T("gui.title")+": "+strings.Join(gModes, " + "),
						strings.Join(gTips, " | "),
						true,
						func() { app.RevealPanel(PanelTunnels) },
					)
				}
				if xferMsg != "" || zmActive {
					ui.Spacer()
					if xferMsg != "" {
						ui.Text(xferMsg).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
					if zmActive {
						GhostPillButton(app.T("zmodem.cancel_btn"), app.TP("zmodem.cancel_btn"), true, func() {
							app.CancelTabZModem(tab)
						})
					} else {
						GhostIconButton(IconClose, "Dismiss", false, func() {
							tab.TransferMsg.Set("")
						})
					}
				}
			})
		})

		RenderInlineTransferProgressBar(TabTransferProgressState(tab))

		ui.Show(func() bool { return tab.Capabilities().AllowFind && tab.FindBarOpen.Get() }, func() {
			renderTerminalFindBar(app, tab)
		})

		ui.Dynamic(func() {
			caps := tab.Capabilities()
			if caps.IsGraphicalDesk {
				_, isDeskSess := tab.Session().(remotedesk.DesktopSession)
				if isDeskSess || ((tab.Connecting.Get() || tab.Disconnected.Get()) && ViewMode(tab.Mode.Get()) != ViewModeVT) {
					RenderRemoteDesktopPane(app, tab)
					return
				}
			}

			if caps.IsPureVFS {
				RenderDedicatedVFSWorkbench(app, tab)
				return
			}

			mode := caps.SanitizeView(ViewMode(tab.Mode.Get()))

			switch mode {
			case ViewModeDesktop:
				if isDeviceURI(tab.RawURI) {
					RenderADBScreenControlPane(app, tab)
				} else {
					tab.EnsureDesktopView()
					RenderRemoteDesktopPane(app, tab)
				}
			case ViewModeVFS:
				if isDeviceURI(tab.RawURI) {
					RenderADBVFSWorkbenchPane(app, tab)
				} else {
					RenderDedicatedVFSWorkbench(app, tab)
				}
			case ViewModeDevice:
				RenderADBDeviceStudioPane(app, tab)
			case ViewModeHex:
				renderHexAnalyzerPane(app, tab)
			case ViewModeSplit:
				ui.SplitPercent(tab.SplitPercent,
					func() { renderVTPane(app, tab) },
					func() { renderHexAnalyzerPane(app, tab) },
				).Limits(ui.SplitLimits{FirstMin: 180, SecondMin: 240}).
					Reset(50).
					Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
			default:
				renderVTPane(app, tab)
			}
		})
	})
}

func renderTerminalFindBar(app *AppState, tab *TabSession) {
	runSearch := func() {
		if tab.Term == nil {
			return
		}
		q := tab.FindQuery.Peek()
		if q == "" {
			tab.Term.EndSearch()
		} else {
			tab.Term.Search(q)
		}
	}
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(28),
		s.Padding(0, 10),
		s.Gap(6),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Icon(IconSearch).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.TextMuted))
		ui.TextInput(tab.FindQuery).
			Placeholder(app.TP("workspace.find_ph")).
			OnSubmit(func() {
				runSearch()
				if tab.Term != nil {
					tab.Term.SearchNext()
				}
			}).
			Style(s.Width(220))
		GhostPillButton(app.TP("workspace.prev"), app.TP("workspace.prev"), false, func() {
			if tab.Term != nil {
				tab.Term.SearchPrevious()
			}
		})
		GhostPillButton(app.TP("workspace.next"), app.TP("workspace.next"), false, func() {
			runSearch()
			if tab.Term != nil {
				tab.Term.SearchNext()
			}
		})
		ui.Text(tab.FindStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
		ui.Spacer()
		GhostIconButton(IconClose, "Close Find Bar", false, func() {
			if tab.Term != nil {
				tab.Term.EndSearch()
			}
			tab.FindBarOpen.Set(false)
		})
	})
}

func renderDedicatedVFSCenterCard(app *AppState, tab *TabSession) {
	_ = tab.SessionRev.Get()
	ps := tab.Session()
	vfs, _ := ps.(protocol.VFSSession)

	ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Gap(10),
			s.Padding(32),
		).Children(func() {
			ui.Icon(IconFolder).Style(s.Width(28), s.Height(28), s.TextColor(s.Palette.Accent))
			if vfs == nil {
				ui.Text(tab.StateText).Style(s.FontSize(14), s.TextColor(s.Palette.TextMuted))
				ui.Text(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).Style(s.Font("monospace"), s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				return
			}
			ui.Text(strings.ToUpper(vfs.Protocol()) + " Remote File System Connected").
				Style(s.FontSize(17), s.FontWeight(s.Bold))
			ui.Text(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).Style(s.Font("monospace"), s.FontSize(12.5), s.TextColor(s.Palette.Accent))
			ui.PrimaryButton(app.T("panel.filer")).OnClick(func() {
				app.RevealPanel(PanelFiler)
				app.BindFilerToVFS(vfs, "")
			})
		})

		RenderDisconnectedOverlay(app, tab)
	})
}

func renderVTPane(app *AppState, tab *TabSession) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.Background(s.Palette.Background),
	).Children(func() {
		// ZStack keeps the terminal grid at 100% stable rows/cols (zero SIGWINCH resize!) while floating:
		//  1. Live while-typing Command History Autocomplete Popup (toggleable!)
		//  2. In-place Disconnected Press-Enter-to-Reconnect Card
		ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				_ = tab.SessionRev.Get()
				if tab.Term == nil {
					ui.Column().
						Focusable().
						ContextMenu(func(m *ui.Menu) {
							app.PopulateTerminalContextMenu(m, tab)
						}).
						OnKey(func(ke ui.KeyEvent) bool {
							if tab.Disconnected.Peek() && ke.Key == ui.KeyEnter && ke.Mods == 0 {
								app.ReconnectTab(tab)
								return true
							}
							return false
						}).
						Style(
							s.Width(s.Fill),
							s.Height(s.Fill),
							s.Grow(1),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Gap(6),
						).
						Children(func() {
							ui.Text(tab.StateText).Style(s.FontSize(12.5), s.TextColor(s.Palette.TextMuted))
							ui.Text(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						})
					return
				}

				ui.Box().
					ObserveInput(func(ev ui.InputEvent) {
						app.OnTerminalViewObservedInput(tab, ev)
					}).
					Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
					Children(func() {
						rcMode := terminal.RightClickContextMenu
						if app.Settings != nil {
							_ = app.Settings.RightClickAction.Get()
							rcMode = app.Settings.ResolvedRightClickAction()
						}
						tv := terminal.View(tab.Term).
							Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
						if rcMode == terminal.RightClickContextMenu {
							tv.ContextMenu(func(m *ui.Menu) {
								app.PopulateTerminalContextMenu(m, tab)
							})
						}
						focusSig := tab.EnsureTermFocusSignal()
						ui.Effect(func() {
							if seq := focusSig.Get(); seq > 0 && app.ActiveTabID.Peek() == tab.ID {
								tv.Focus()
							}
						})
						if app.ActiveTabID.Peek() == tab.ID {
							tv.Focus()
						}
					})
			})

			RenderVTTerminalHistoryOverlay(app, tab)
			RenderDisconnectedOverlay(app, tab)
		})

		// Local Command Input Bar with full CommandHistory Autocomplete & Up/Down cycling
		ui.Show(func() bool {
			return tab.Capabilities().AllowLocalBar && tab.LocalComposerOn.Get()
		}, func() {
			sendLocalLine := func() {
				cmd := strings.TrimSpace(tab.LocalCmdDraft.Peek())
				if cmd == "" {
					return
				}
				if app.InterceptOrAllowPaste(tab, cmd, true) {
					return
				}
				app.RecordCommandHistory(cmd)
				scope := "current"
				if tab.ComposeScope != nil {
					scope = tab.ComposeScope.Peek()
				}
				app.DispatchBytesByScope(tab, scope, []byte(cmd+"\n"))
				tab.LocalCmdDraft.Set("")
			}
			ui.Row().
				ContextMenu(func(m *ui.Menu) {
					app.PopulateTerminalContextMenu(m, tab)
				}).
				Style(
					s.Width(s.Fill),
					s.Padding(4, 8),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					allCount := app.CountBroadcastTerminalTargets()
					syncCh := tab.SyncChannel.Get()
					opts := []string{"current", "sync", "all"}
					ui.SelectNamed(tab.ComposeScope, opts, func(val string) string {
						switch val {
						case "all":
							return fmt.Sprintf("%s (%d)", app.TP("compose.scope_all"), allCount)
						case "sync":
							if syncCh > 0 {
								return fmt.Sprintf("%s #%d", app.TP("compose.scope_sync"), syncCh)
							}
							return app.TP("compose.scope_sync")
						default:
							return app.TP("compose.scope_current")
						}
					}).Style(s.Width(118), s.Shrink(0))
				})
				RenderHistoryAutocompleteInput(
					app,
					tab.LocalCmdDraft,
					app.CommandHistory,
					app.TP("workspace.local_ph"),
					"Local Command Input",
					sendLocalLine,
				)
				RenderPopupEditPillButton(app, app.TP("workspace.local_ph"), tab.LocalCmdDraft, false, nil)
				GhostPillButton(app.TP("workspace.send"), app.TP("workspace.send"), true, sendLocalLine)
				GhostIconButton(IconClose, "Hide", false, func() {
					tab.LocalComposerOn.Set(false)
				})
			})
		})
	})
}

func renderHexAnalyzerPane(app *AppState, tab *TabSession) {
	tableSplitPct := ui.NewSignal[float32](58)

	ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(30),
					s.Padding(0, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.TextInput(tab.FrameFilter).
						Placeholder(app.T("workspace.hex_filter_ph")).
						Style(s.Width(220))

					ui.Checkbox(tab.AutoScrollHex, app.T("workspace.follow"))
					ui.Checkbox(tab.HexReverseOrder, app.T("hex.reverse_follow"))
					ui.Checkbox(tab.PauseCapture, app.T("workspace.pause"))

					ui.Spacer()
					ui.Text(tab.StatsText).Style(
						s.Font("monospace"),
						s.FontSize(11),
						s.FontFeatures("tnum"),
						s.TextColor(s.Palette.TextMuted),
					)
					ui.ButtonBase().
						Label(app.T("workspace.export")).
						Tooltip(app.TP("workspace.export")).
						PopoverMenuButton(func(m *ui.Menu) {
							m.Item(app.TP("export.csv")).OnClick(func() { _, _, _ = app.ExportTabDataToFile(tab, ExportCSV, "") })
							m.Item(app.TP("export.jsonl")).OnClick(func() { _, _, _ = app.ExportTabDataToFile(tab, ExportJSONL, "") })
							m.Item(app.TP("export.hexdump")).OnClick(func() { _, _, _ = app.ExportTabDataToFile(tab, ExportHexDump, "") })
							m.Item(app.TP("export.bin")).OnClick(func() { _, _, _ = app.ExportTabDataToFile(tab, ExportRawBin, "") })
						}).
						Style(
							s.Height(21),
							s.Padding(0, 7),
							s.Align(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.Accent),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(app.T("workspace.export") + " ▾").Style(s.FontSize(11), s.FontWeight(s.Semibold))
						})
					GhostPillButton(app.T("workspace.clear"), app.TP("workspace.clear"), false, func() {
						tab.Frames.Set([]FrameRow{})
						tab.SelectedSeq.Set(0)
					})
				})
			})

			filteredFrames := ui.NewMemoFunc(func() []FrameRow {
				all := tab.Frames.Get()
				q := strings.ToLower(strings.TrimSpace(tab.FrameFilter.Get()))
				rev := tab.HexReverseOrder.Get()

				var matched []FrameRow
				if q == "" {
					matched = all
				} else {
					matched = make([]FrameRow, 0, len(all))
					for _, r := range all {
						if ContainsFoldASCII(r.HexPreview, q) ||
							ContainsFoldASCII(r.ASCIIText, q) ||
							ContainsFoldASCII(r.PeerAddr, q) ||
							ContainsFoldASCII(r.CRCDetail, q) {
							matched = append(matched, r)
						}
					}
				}
				if !rev || len(matched) <= 1 {
					return matched
				}
				reversed := make([]FrameRow, len(matched))
				for i := range matched {
					reversed[i] = matched[len(matched)-1-i]
				}
				return reversed
			}, nil)

			hexSortSig := ui.NewSignal(ui.SortOrder{})
			sortedFrames := ui.NewMemoFunc(func() []FrameRow {
				base := filteredFrames.Get()
				ord := hexSortSig.Get()
				if ord.Column == "" {
					return base
				}
				return SortHexFrameRows(base, ord)
			}, nil)

			cols := []ui.TableColumn{
				{Title: "#", ID: "seq", Width: 58, Sortable: true},
				{Title: app.TP("hex.col_time"), ID: "time", Width: 116, Sortable: true},
				{Title: "Δt", ID: "delta", Width: 82, Align: s.End, Sortable: true},
				{Title: app.TP("hex.col_dir"), ID: "dir", Width: 52, Align: s.Center, Sortable: true},
				{Title: app.TP("hex.col_peer"), ID: "peer", Width: 128, Sortable: true},
				{Title: app.TP("hex.col_len"), ID: "len", Width: 58, Align: s.End, Sortable: true},
				{Title: app.TP("hex.col_payload"), ID: "hex", MinWidth: 170, Sortable: true},
				{Title: app.TP("hex.col_ascii"), ID: "ascii", Width: 120, Sortable: true},
				{Title: app.TP("hex.col_crc"), ID: "crc", Width: 156, Sortable: true},
			}

			ui.SplitVerticalPercent(tableSplitPct,
				func() {
					tbl := ui.Table(sortedFrames, func(r FrameRow) uint64 { return r.Seq }, cols, func(r FrameRow, col int) {
						mono := s.Of(s.Font("monospace"), s.FontSize(11.5), s.NoWrap(true), s.FontFeatures("tnum"))
						switch col {
						case 0:
							ui.Text(strconv.FormatUint(r.Seq, 10)).Style(mono, s.TextColor(s.Palette.TextMuted))
						case 1:
							ui.Text(r.TimeText).Style(mono)
						case 2:
							ui.Text(r.DeltaText).Style(mono, s.TextColor(s.Palette.TextMuted))
						case 3:
							dirColor := s.Palette.TextMuted
							switch r.Direction {
							case protocol.DirRX:
								dirColor = s.Palette.Success
							case protocol.DirTX:
								dirColor = s.Palette.Accent
							case protocol.DirSystem:
								dirColor = s.Palette.Warning
							}
							ui.Text(string(r.Direction)).Style(mono, s.FontWeight(s.Bold), s.TextColor(dirColor))
						case 4:
							ui.Text(r.PeerAddr).Style(mono, s.TextColor(s.Palette.TextMuted))
						case 5:
							ui.Text(strconv.Itoa(r.Length)).Style(mono)
						case 6:
							ui.Text(r.HexPreview).Style(mono)
						case 7:
							ui.Text(r.ASCIIText).Style(mono, s.TextColor(s.Palette.TextMuted))
						case 8:
							crcColor := s.Palette.TextMuted
							if r.CRCStatus == "mismatch" {
								crcColor = s.Palette.Danger
							} else if r.CRCStatus == "ok" {
								crcColor = s.Palette.Success
							}
							ui.Text(r.CRCDetail).Style(mono, s.TextColor(crcColor))
						}
					}).Select(tab.SelectedSeq).
						CellMenu(func(m *ui.Menu, item FrameRow, _ int) {
							app.PopulateHexFrameContextMenu(m, tab, item)
						})
					tbl.Sort(hexSortSig).KeepOffset(true).Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))

					// Live Forward & Reverse Auto-Follow Driver: scrolls virtualized tbl.Rows immediately!
					ui.Effect(func() {
						rows := filteredFrames.Get()
						follow := tab.AutoScrollHex.Get()
						rev := tab.HexReverseOrder.Get()
						if !follow || len(rows) == 0 {
							return
						}
						if rev {
							tab.SelectedSeq.Set(rows[0].Seq)
							tbl.Rows.ScrollTo(0, s.Start)
						} else {
							tab.SelectedSeq.Set(rows[len(rows)-1].Seq)
							tbl.Rows.ScrollToEnd()
						}
					})
				},
				func() {
					renderInspectorAndComposer(app, tab)
				},
			).Limits(ui.SplitLimits{FirstMin: 140, SecondMin: 185}).
				Reset(58).
				Style(s.Width(s.Fill), s.Grow(1))
		})

		RenderDisconnectedOverlay(app, tab)
	})
}

func renderInspectorAndComposer(app *AppState, tab *TabSession) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.ScrollView().Style(
			s.Width(s.Fill),
			s.Grow(1),
			s.Padding(8, 12),
			s.Background(s.Palette.Background),
		).Children(func() {
			ui.Dynamic(func() {
				fr, ok := tab.SelectedFrame()
				if !ok {
					ui.Text(func() string { return app.T("workspace.hex_empty_hint") }).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					return
				}
				header := fmt.Sprintf("Frame #%d · %s · %s · %d bytes", fr.Seq, fr.Direction, fr.TimeText, fr.Length)
				if fr.CRCDetail != "" {
					header += " · " + fr.CRCDetail
				}
				ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(header).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
							if tab.Capabilities().AllowPacketTx {
								GhostPillButton(app.T("hex.replay_now"), app.TP("hex.replay_now"), true, func() {
									_ = app.ReplaySingleFrame(tab, fr)
								})
								GhostPillButton(app.T("hex.edit_replay"), app.TP("hex.edit_replay"), false, func() {
									app.OpenHexEditAndReplayModal(tab, fr)
								})
							}
							ui.ButtonBase().
								Label(app.T("hex.export_single")).
								PopoverMenuButton(func(m *ui.Menu) {
									m.Item(app.TP("hex.export_single_bin")).OnClick(func() {
										app.PromptExportSingleFrame(tab, fr, "bin")
									})
									m.Item(app.TP("hex.export_single_hex")).OnClick(func() {
										app.PromptExportSingleFrame(tab, fr, "hex")
									})
									m.Item(app.TP("hex.export_single_json")).OnClick(func() {
										app.PromptExportSingleFrame(tab, fr, "json")
									})
								}).
								Style(
									s.Height(21),
									s.Padding(0, 7),
									s.Align(s.Center),
									s.Radius(4),
									s.TextColor(s.Palette.Accent),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(app.T("hex.export_single") + " ▾").Style(s.FontSize(10.5), s.FontWeight(s.Semibold))
								})
						})
					})
					ui.Text(FormatHexDumpBlock(fr.Raw)).Style(
						s.Font("monospace"),
						s.FontSize(11.5),
						s.NoWrap(true),
					)
				})
			})
		})

		ui.Show(func() bool { return tab.Capabilities().AllowPacketTx }, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Gap(5),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					caps := tab.Capabilities()
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Select(tab.SendFormat, []string{"Hex", "UTF-8"}).Style(s.Width(82), s.MinWidth(0))

						ui.Show(func() bool { return tab.SendFormat.Get() == "UTF-8" }, func() {
							ui.Select(tab.SendLineEnding, []string{"None", "LF (\\n)", "CRLF (\\r\\n)"}).Style(s.Width(108), s.MinWidth(0))
						})

						if caps.AllowBroadcast {
							ui.Checkbox(tab.SendBroadcast, app.T("workspace.broadcast"))
						}

						if caps.AllowPeers {
							ui.Dynamic(func() {
								peers := tab.PeersList.Get()
								if len(peers) == 0 {
									return
								}
								opts := make([]string, 0, len(peers)+1)
								opts = append(opts, "")
								for _, p := range peers {
									opts = append(opts, p.ID)
								}
								ui.Select(tab.SelectedPeer, opts).Style(s.Width(115), s.MinWidth(0))
							})
						}

						ui.Checkbox(tab.TriggerEnabled, app.T("workspace.auto_reply"))

						ui.Spacer()

						ui.Text("Cycle(ms)").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(tab.TimerInterval).
							Keyboard(ui.KeyboardNumber).
							Style(s.Width(60))

						ui.Dynamic(func() {
							running := tab.TimerRunning.Get()
							lbl := "Auto Send"
							if running {
								lbl = "Stop Timer"
							}
							GhostPillButton(lbl, "Toggle periodic packet transmitter", running, func() {
								app.TogglePeriodicSender(tab)
							})
						})
					})
				})

				ui.Show(tab.TriggerEnabled, func() {
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text("When RX:").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(tab.TriggerMatch).
							Placeholder("ASCII or hex:AA55").
							Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.MaxHeight(28), s.Overflow(s.Clip))
						ui.Text("Reply:").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(tab.TriggerReply).
							Placeholder("PONG\\r\\n or hex:55AA").
							Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.MaxHeight(28), s.Overflow(s.Clip))
					})
				})

				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						histSig := app.PacketHistory
						ph := "Hex bytes (01 03 00 00 00 0A)"
						if tab.SendFormat.Get() == "UTF-8" {
							histSig = app.CommandHistory
							ph = "UTF-8 command / payload"
						}
						RenderHistoryAutocompleteInput(
							app,
							tab.SendInput,
							histSig,
							ph,
							"Packet Payload Composer",
							func() { app.DispatchPacketFromComposer(tab) },
						)
					})

					RenderPopupEditPillButton(app, "Packet Payload Composer", tab.SendInput, false, nil)
					ui.Dynamic(func() {
						ui.PrimaryButton(app.T("workspace.send")).OnClick(func() {
							app.DispatchPacketFromComposer(tab)
						})
					})
				})
			})
		})
	})
}
