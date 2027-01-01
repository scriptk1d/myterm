// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file menubar.go
 * @brief Zero-OS-chrome custom GPU title/menu bar with localized menus, unobstructed OS drag handle,
 *        multi-window / detached-OS awareness, and distraction-free monochrome window chrome controls.
 * @ingroup workbench
 */
package workbench

import (
	"runtime"
	"strings"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// RenderCustomTitleMenuBar draws a unified, clean 28px client-side title & menu bar:
//   - Left: Brand emblem, version badge, and 5 top menus (Session / View / Panels / Tools / Help)
//   - Center: Unobstructed OS window drag region displaying active/focused tab title
//   - Right: Quick Workspace Profiles switcher + subtle monochrome Settings/Lock icons + OS window controls
func RenderCustomTitleMenuBar(app *AppState) {
	bar := ui.Current().TitleBar()

	ui.Effect(func() {
		_ = app.Locale.Get()
		w := app.Window()
		if w == nil {
			return
		}
		if tab := app.ActiveTab(); tab != nil && tab.Title != nil {
			w.SetTitle(app.BrandTitle() + " — " + tab.Title.Get())
			return
		}
		if strings.EqualFold(app.BrandTitle(), AppName) {
			w.SetTitle(app.T("app.window_title"))
			return
		}
		w.SetTitle(app.BrandTitle())
	})

	ui.Dynamic(func() {
		_ = app.Locale.Get()

		ui.Row().
			DragWindow().
			Style(
				s.Width(s.Fill),
				s.Radius(0),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Align(s.Center),
				s.Dynamic(func() s.Attr {
					b := bar.Get()
					h := max(b.Height, float32(28))
					leftPad := max(b.Left+6, float32(8))
					rightPad := b.Right
					return s.Of(
						s.Height(h),
						s.Padding(0, rightPad, 0, leftPad),
					)
				}),
			).
			Children(func() {
				// 1. Brand Emblem + Visible Runtime Version Badge + Top Application Menus
				brand := app.BrandTitle()
				ver := app.AppVersionLabel()
				ui.Row().Style(s.Padding(0, 6, 0, 2), s.Align(s.Center), s.Gap(5)).Children(func() {
					RenderAppBrandLogo(16)
					ui.Text(brand).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					ui.Text("v" + ver).
						Tooltip(brand + " v" + ver).
						Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.TextColor(s.Palette.Accent),
							s.Background(s.Palette.Accent.Alpha(0.14)),
							s.Padding(1, 5),
							s.Radius(3),
							s.SingleLine(true),
						)
				})

				renderTopMenuButton(app.T("menu.session"), func(m *ui.Menu) { PopulateSessionMenu(m, app) })
				renderTopMenuButton(app.T("menu.view"), func(m *ui.Menu) { PopulateViewMenu(m, app) })
				if app.HasAnyEnabledPanels() {
					renderTopMenuButton(app.T("menu.panels"), func(m *ui.Menu) { PopulatePanelsMenu(m, app) })
				}
				if app.HasAnyToolsMenuEntries() {
					renderTopMenuButton(app.T("menu.tools"), func(m *ui.Menu) { PopulateToolsMenu(m, app) })
				}
				renderTopMenuButton(app.T("menu.help"), func(m *ui.Menu) { PopulateHelpMenu(m, app) })

				// 2. Unobstructed Center OS Window Drag Handle (no off-center title clutter)
				ui.Spacer()

				// Quick Workspace Profiles Switcher Pill on Right Action Cluster
				ui.ButtonBase().
					Label("Quick Workspace Profiles").
					Tooltip(app.TP("menu.workspace_profiles")).
					PopoverMenuButton(func(m *ui.Menu) {
						m.Item(app.TP("menu.save_profile_quick")).OnClick(func() {
							app.OpenWorkspaceProfilesDialog()
						})
						m.Separator()
						var list []string
						if app.WorkspaceProfiles != nil {
							for _, wpItem := range app.WorkspaceProfiles.Peek() {
								wp := wpItem
								list = append(list, wp.ID)
								m.Item(wp.Name).Subtitle(wp.CreatedAt).OnClick(func() {
									_ = app.RestoreWorkspaceProfile(wp.ID, true)
								})
							}
						}
						if len(list) == 0 {
							m.Item(app.TP("header.no_profiles_saved")).Disabled(true)
						}
					}).
					Style(
						s.Height(21),
						s.Padding(0, 7),
						s.Gap(3),
						s.Align(s.Center),
						s.Radius(4),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(IconSplitH).Style(s.Width(11), s.Height(11))
						ui.Text(app.T("header.profiles_pill")).Style(s.FontSize(10.5), s.SingleLine(true))
						ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5))
					})

				// 3. Right Side: Subtle Chrome Icons (Settings & Lock) + Window Controls
				ui.ButtonBase().
					Label(app.T("header.settings")).
					Tooltip(app.TP("menu.settings") + " (Ctrl+,)").
					OnClick(func() {
						app.OpenSettingsDialog("general")
					}).
					Style(
						s.Width(24),
						s.Height(24),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(IconSettings).Style(s.Width(13), s.Height(13))
					})

				GhostIconButton(IconLock, app.TP("menu.lock_screen")+" (Alt+L)", false, func() {
					app.LockWorkspaceNow()
				})

				if runtime.GOOS != "darwin" {
					ui.Box().Style(s.Width(4))
					RenderWindowControlButtons(app, 28)
				}
			})
	})
}

func renderTopMenuButton(label string, build func(m *ui.Menu)) {
	ui.ButtonBase().
		Label(label).
		PopoverMenuButton(build).
		Style(
			s.Height(22),
			s.Padding(0, 7),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.TextColor(s.Palette.TextMuted),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
		).
		Children(func() {
			ui.Text(label).Style(s.FontSize(11.5), s.SingleLine(true))
		})
}

func RenderCompactAppMenuButton(app *AppState) {
	ui.ButtonBase().
		Label("Application Menu").
		Tooltip(app.TP("menu.app_button")).
		PopoverMenuButton(func(m *ui.Menu) {
			m.Submenu(app.TP("menu.session"), func(sub *ui.Menu) { PopulateSessionMenu(sub, app) })
			m.Submenu(app.TP("menu.view"), func(sub *ui.Menu) { PopulateViewMenu(sub, app) })
			if app.HasAnyEnabledPanels() {
				m.Submenu(app.TP("menu.panels"), func(sub *ui.Menu) { PopulatePanelsMenu(sub, app) })
			}
			if app.HasAnyToolsMenuEntries() {
				m.Submenu(app.TP("menu.tools"), func(sub *ui.Menu) { PopulateToolsMenu(sub, app) })
			}
			m.Submenu(app.TP("menu.help"), func(sub *ui.Menu) { PopulateHelpMenu(sub, app) })
			m.Separator()
			m.Item(app.TP("menu.show_top_bar")).OnClick(func() {
				app.CompactHeaderMode.Set(false)
				_ = app.SaveVault()
			})
		}).
		Style(
			s.Width(26),
			s.Height(24),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.TextColor(s.Palette.Accent),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Icon(IconMenu).Style(s.Width(13.5), s.Height(13.5))
		})
}

func RenderWindowControlButtons(app *AppState, barHeight float32) {
	ui.Row().Style(s.Gap(0), s.Align(s.Center), s.Height(barHeight), s.Shrink(0)).Children(func() {
		ui.ButtonBase().
			Label("Minimize Window").
			Tooltip(app.TP("win.minimize")).
			OnClick(func() {
				if w := app.Window(); w != nil {
					w.Minimize()
				}
			}).
			Style(
				s.Width(36),
				s.Height(barHeight),
				s.Radius(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.TextColor(s.Palette.TextMuted),
				s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Icon(IconWinMinimize).Style(s.Width(11.5), s.Height(11.5))
			})

		ui.Dynamic(func() {
			isMax := app.WindowMaximized.Get()
			ic := IconWinMaximize
			tip := app.T("win.maximize")
			if isMax {
				ic = IconWinRestore
				tip = app.T("win.restore")
			}
			ui.ButtonBase().
				Label("Maximize Window").
				Tooltip(tip).
				MaximizeButton().
				OnClick(func() {
					if w := app.Window(); w != nil {
						w.ToggleMaximize()
					} else {
						app.WindowMaximized.Update(func(v bool) bool { return !v })
					}
				}).
				Style(
					s.Width(36),
					s.Height(barHeight),
					s.Radius(0),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.TextColor(s.Palette.TextMuted),
					s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
					s.Cursor(s.CursorPointer),
				).
				Children(func() {
					ui.Icon(ic).Style(s.Width(11.5), s.Height(11.5))
				})
		})

		ui.ButtonBase().
			Label("Close Window").
			Tooltip(app.TP("win.close")).
			OnClick(func() {
				app.TriggerTitleBarClose()
			}).
			Style(
				s.Width(38),
				s.Height(barHeight),
				s.Radius(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.TextColor(s.Palette.TextMuted),
				s.Hover(s.Background(s.Hex("#e81123")), s.TextColor(s.RGB(255, 255, 255))),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Icon(IconClose).Style(s.Width(11.5), s.Height(11.5))
			})
	})
}

// --- Shared In-Window Localized Menu Builders ---

func PopulateSessionMenu(m *ui.Menu, app *AppState) {
	// 1. New Session, Local Shell & Dedicated Protocol Workbenches (S3 / KVM)
	hasTopAction := false
	if app.HasAnyConnectionDrivers() {
		m.Item(app.TP("menu.new_conn")).Shortcut(ui.Cmd, ui.KeyN).OnClick(func() {
			app.OpenNewConnectionDialog()
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatTerm) {
		m.Item(app.TP("menu.new_shell")).Shortcut(ui.Cmd, ui.KeyT).OnClick(func() {
			app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatS3Cloud) {
		m.Item(app.TP("s3mgr.menu")).OnClick(func() {
			app.OpenS3ManagerModal()
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatKVM) {
		m.Item(app.TP("kvm.menu_studio")).OnClick(func() {
			app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "")
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatPVE) {
		m.Item(app.TP("pve.menu_studio")).OnClick(func() {
			app.OpenPVEWorkbenchTab("", app.ResolveOpsTargetTabPeek())
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatVSphere) {
		m.Item(app.TP("vsphere.menu_studio")).OnClick(func() {
			app.OpenVSphereWorkbenchTab("")
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatK8s) {
		m.Item(app.TP("k8s.menu_studio")).OnClick(func() {
			app.OpenK8sWorkbenchTab("")
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatIPMI) {
		m.Item(app.TP("ipmi.menu_studio")).OnClick(func() {
			app.OpenBMCWorkbenchTab("")
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatADB) {
		m.Item(app.TP("adb.menu_usb_quick")).OnClick(func() {
			app.OpenADBDeviceSession("adb://usb", "", ViewModeVT)
		})
		m.Item(app.TP("adb.menu_discover")).OnClick(func() {
			app.OpenADBDeviceDiscoveryModal()
		})
		hasTopAction = true
	}
	if app.HasFeature(FeatHDC) {
		m.Item(app.TP("hdc.menu_discover")).OnClick(func() {
			app.OpenHDCDeviceDiscoveryModal()
		})
		hasTopAction = true
	}
	_ = hasTopAction

	// 2. Saved Bookmarks, SSH Config Import, Multi-Client Migration & Workspace Profiles
	m.Separator()
	var visibleBMs []Bookmark
	for _, bm := range app.Bookmarks.Peek() {
		if app.IsBookmarkVisiblePeek(bm) {
			visibleBMs = append(visibleBMs, bm)
		}
	}
	if len(visibleBMs) > 0 {
		m.Submenu(app.TP("menu.saved_bookmarks"), func(sub *ui.Menu) {
			for _, famItem := range app.VisibleConnFamiliesPeek() {
				fam := famItem
				var groupItems []Bookmark
				for _, bm := range visibleBMs {
					if FamilyForURI(bm.URI) == fam {
						groupItems = append(groupItems, bm)
					}
				}
				if len(groupItems) == 0 {
					continue
				}
				sub.Submenu(app.TP(FamilyTitleKey(fam)), func(fMenu *ui.Menu) {
					for _, item := range groupItems {
						bm := item
						fMenu.Item(bm.Name).Subtitle(CompactEndpoint(bm.URI)).OnClick(func() {
							app.OpenBookmark(bm)
						})
					}
				})
			}
		})
	}
	if app.HasFeature(FeatRemote) {
		m.Item(app.TP("menu.import_ssh_config")).OnClick(func() {
			app.TriggerImportLocalSSHConfig()
		})
	}
	if app.HasFeature(FeatAutomation) {
		m.Item(app.TP("mig.menu")).OnClick(func() {
			app.OpenSessionMigrationModal()
		})
	}
	m.Item(app.TP("menu.workspace_profiles")).OnClick(func() {
		app.OpenWorkspaceProfilesDialog()
	})
	if app.WorkspaceProfiles != nil && len(app.WorkspaceProfiles.Peek()) > 0 {
		m.Submenu("↳ "+app.TP("wprof.restore_btn"), func(sub *ui.Menu) {
			for _, wpItem := range app.WorkspaceProfiles.Peek() {
				wp := wpItem
				sub.Item(wp.Name).Subtitle(wp.CreatedAt).OnClick(func() {
					_ = app.RestoreWorkspaceProfile(wp.ID, true)
				})
			}
		})
	}

	// 3. Active / Focused Tab Lifecycle, Split View & Floating/OS Window Actions
	cur := app.FocusedTabPeek()
	if cur == nil {
		cur = app.ActiveTab()
	}
	if cur != nil {
		m.Separator()
		if cur.Kind == TabKindSession {
			m.Item(app.TP("menu.reconnect")).Shortcut(ui.Alt, ui.KeyR).OnClick(func() {
				app.ReconnectTab(cur)
			})
			if app.ExperimentalEnabledPeek() && ExtractURIScheme(cur.RawURI) == "ssh" {
				m.Item(app.TP("menu.open_remote_serial")).OnClick(func() {
					app.OpenRemoteSerialForSSHTab(cur)
				})
			}
			m.Item(app.TP("menu.clone_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyD).OnClick(func() {
				app.CloneTabToCurrentTarget(cur)
			})
			isDockedInMain := !app.IsTabFloatingPeek(cur.ID) && !app.IsTabDetachedOSPeek(cur.ID)
			if isDockedInMain {
				m.Item(app.TP("menu.split_up")).OnClick(func() {
					app.SplitWorkspaceDirection(cur, SplitUp)
				})
				m.Item(app.TP("menu.split_down")).Shortcut(ui.Cmd|ui.Shift, ui.KeyO).OnClick(func() {
					app.SplitWorkspaceDirection(cur, SplitDown)
				})
				m.Item(app.TP("menu.split_left")).OnClick(func() {
					app.SplitWorkspaceDirection(cur, SplitLeft)
				})
				m.Item(app.TP("menu.split_right")).Shortcut(ui.Cmd|ui.Shift, ui.KeyE).OnClick(func() {
					app.SplitWorkspaceDirection(cur, SplitRight)
				})
			}
			m.Item(app.TP("menu.new_win_target")).Shortcut(ui.Alt|ui.Shift, ui.KeyN).OnClick(func() {
				_ = app.OpenCurrentTargetInNewWindow(cur)
			})
			if isDockedInMain && app.IsWorkspaceSplit() {
				m.Item(app.TP("menu.close_split")).Shortcut(ui.Alt|ui.Shift, ui.KeyW).OnClick(func() {
					app.CloseWorkspaceSplit()
				})
			}
		}

		// Multi-Window Tab Pop-Out / OS Detachment
		tid := cur.ID
		if app.IsTabDetachedOSPeek(tid) {
			m.Item(app.TP("float.os_dock_back")).OnClick(func() {
				app.ReattachTabFromOSWindow(tid, true)
			})
		} else if app.IsTabFloatingPeek(tid) {
			m.Item(app.TP("float.os_win_menu")).OnClick(func() {
				app.DetachTabToOSWindow(tid)
			})
			m.Item(app.TP("tab.dock_back")).OnClick(func() {
				app.DockFloatingTabBack(tid)
			})
		} else {
			m.Item(app.TP("tab.float_window")).OnClick(func() {
				app.FloatTab(tid)
			})
			m.Item(app.TP("float.os_win_menu")).OnClick(func() {
				app.DetachTabToOSWindow(tid)
			})
		}
	}

	// 4. Preferences, Vault / Editor Save, Close & Exit
	m.Separator()
	m.Item(app.TP("menu.settings")).Shortcut(ui.Cmd, ui.KeyComma).OnClick(func() {
		app.OpenSettingsDialog("general")
	})
	m.Item(app.TP("menu.save_vault")).Shortcut(ui.Cmd, ui.KeyS).OnClick(func() {
		if tab := app.FocusedTabPeek(); tab != nil && tab.Kind == TabKindEditor {
			app.SaveEditorTab(tab)
		} else {
			_ = app.SaveVault()
		}
	})
	m.Item(app.TP("menu.close_tab")).Shortcut(ui.Cmd, ui.KeyW).Disabled(cur == nil).OnClick(func() {
		if cur != nil {
			app.CloseTab(cur.ID)
		} else if id := app.ActiveTabID.Peek(); id != "" {
			app.CloseTab(id)
		}
	})
	m.Separator()
	m.Item(app.TP("menu.hide_to_tray")).OnClick(func() {
		app.MinimizeToSystemTray()
	})
	if runtime.GOOS != "darwin" {
		m.Item(app.TP("menu.quit")).OnClick(func() {
			app.TriggerTitleBarClose()
		})
	}
}

func PopulateViewMenu(m *ui.Menu, app *AppState) {
	m.Item(app.TP("menu.cmd_palette")).Shortcut(ui.Cmd, ui.KeyK).OnClick(func() {
		app.CommandPalette.Open.Set(true)
	})

	tab := app.FocusedTabPeek()
	if tab == nil {
		tab = app.ActiveTab()
	}
	if tab != nil {
		caps := tab.CapabilitiesPeek()
		if tab.Kind == TabKindEditor || caps.AllowFind {
			m.Item(app.TP("menu.find")).Shortcut(ui.Cmd, ui.KeyF).OnClick(func() {
				tab.FindBarOpen.Update(func(v bool) bool { return !v })
			})
		}
		if tab.Kind == TabKindSession && caps.AllowLocalBar {
			m.Item(app.TP("menu.local_composer")).
				Checked(tab.LocalComposerOn.Peek()).
				Shortcut(ui.Cmd|ui.Shift, ui.KeyM).
				OnClick(func() {
					tab.LocalComposerOn.Update(func(v bool) bool { return !v })
				})
		}
		if tab.Kind == TabKindSession && len(caps.AllowedViews) > 1 {
			m.Submenu(app.TP("conn.init_view"), func(sub *ui.Menu) {
				curMode := ViewMode(tab.Mode.Peek())
				for _, allowed := range caps.AllowedViews {
					vm := allowed
					sub.Item(strings.ToUpper(string(vm))).
						Checked(curMode == vm).
						OnClick(func() {
							tab.Mode.Set(string(vm))
						})
				}
			})
		}
	}

	if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) {
		m.Item(app.TP("menu.live_typing_hints")).
			Checked(app.Settings == nil || app.Settings.LiveTypingSuggestions.Peek()).
			Shortcut(ui.Cmd|ui.Shift, ui.KeyH).
			OnClick(func() {
				app.ToggleLiveTypingSuggestions()
			})
		m.Item(app.TP("menu.keyword_highlight")).
			Checked(app.Settings == nil || app.Settings.KeywordHighlight.Peek()).
			Shortcut(ui.Ctrl|ui.Shift, ui.KeyK).
			OnClick(func() {
				app.ToggleKeywordHighlight()
			})
	}
	if app.HasFeature(FeatFiler) {
		m.Item(app.TP("filer.show_hidden")).
			Checked(app.FilerShowHidden.Peek()).
			OnClick(func() {
				app.ToggleFilerHiddenFiles()
			})
	}

	m.Separator()
	m.Item(app.TP("menu.compact_header")).
		Checked(app.CompactHeaderMode.Peek()).
		OnClick(func() {
			app.CompactHeaderMode.Update(func(v bool) bool { return !v })
			_ = app.SaveVault()
		})
	m.Item(app.TP("menu.focus_mode")).
		Checked(app.FocusMode.Peek()).
		OnClick(func() {
			app.FocusMode.Update(func(v bool) bool { return !v })
		})
	m.Item(app.TP("menu.remote_fullscreen")).
		Checked(app.RemoteFullscreen.Peek()).
		Shortcut(ui.Ctrl|ui.Alt, ui.KeyEnter).
		Disabled(len(app.Tabs.Peek()) == 0).
		OnClick(func() {
			app.ToggleRemoteFullscreen()
		})

	// Multi-Window & Floating / OS-Window Quick Actions
	hasMultiWin := app.HasAnyFloatingOrDetachedWindowsPeek()
	if tab != nil || hasMultiWin {
		m.Separator()
		if tab != nil && !app.IsTabFloatingPeek(tab.ID) && !app.IsTabDetachedOSPeek(tab.ID) {
			tid := tab.ID
			m.Item(app.TP("tab.float_window")).OnClick(func() {
				app.FloatTab(tid)
			})
			m.Item(app.TP("float.os_win_menu")).OnClick(func() {
				app.DetachTabToOSWindow(tid)
			})
		}
		if hasMultiWin {
			m.Item(app.TP("menu.dock_all_floating")).OnClick(func() {
				app.DockAllFloatingAndDetachedBack()
			})
		}
	}

	m.Separator()
	m.Submenu(app.TP("zoom.menu")+" ("+FormatUIZoomBadge(app.UIZoomPctPeek())+")", func(sub *ui.Menu) {
		app.PopulateUIZoomMenu(sub)
	})
	m.Submenu(app.TP("menu.language"), func(sub *ui.Menu) {
		PopulateLanguageMenu(sub, app)
	})
	m.Submenu(app.TP("menu.theme"), func(sub *ui.Menu) {
		cur := app.TerminalThemeName.Peek()
		for _, name := range FeaturedThemes() {
			th := name
			sub.Item(th).Checked(cur == th).OnClick(func() {
				app.ApplyBuiltinTheme(th)
			})
		}
		sub.Separator()
		for _, ctItem := range app.CustomThemes.Peek() {
			ct := ctItem
			sub.Item("* " + ct.Name).Checked(cur == ct.Name).OnClick(func() {
				app.setUnifiedThemeInternal(ct.Name)
				_ = app.SaveVault()
			})
		}
		sub.Separator()
		sub.Item(app.TP("themekey.menu")).OnClick(func() {
			app.OpenCustomThemeAndKeymapModal("themes")
		})
		sub.Item(app.TP("menu.browse_themes")).OnClick(func() {
			app.CommandPalette.Query.Set("Theme: ")
			app.CommandPalette.Open.Set(true)
		})
	})
}

func PopulateLanguageMenu(m *ui.Menu, app *AppState) {
	cur := app.Locale.Peek()
	for _, opt := range SupportedLanguages() {
		lang := opt
		m.Item(lang.NativeName).
			Checked(cur == lang.Tag).
			OnClick(func() {
				app.SetLanguage(lang.Tag)
			})
	}
}

func PopulatePanelsMenu(m *ui.Menu, app *AppState) {
	zones := app.PanelZones.Peek()
	for _, item := range app.EffectivePanelIDs() {
		if !app.IsPanelSupportedForActiveTabPeek(item) {
			continue
		}
		pid := item
		pTitle := app.PanelTitlePeek(pid)
		curZone := zones[pid]
		isDetachedOS := app.IsPanelDetachedOSPeek(pid)
		zoneLabel := app.ZoneTitlePeek(curZone)
		if isDetachedOS {
			zoneLabel = app.TP("float.os_win_badge")
		}
		m.Submenu(pTitle+" ("+zoneLabel+")", func(sub *ui.Menu) {
			if isDetachedOS {
				sub.Item(app.TP("float.os_focus_btn")).OnClick(func() { app.FocusDetachedOSPanel(pid) })
				sub.Item(app.TP("float.os_float_back")).OnClick(func() { app.ReattachPanelFromOSWindow(pid, false) })
				sub.Item(app.TP("float.os_dock_back")).OnClick(func() { app.ReattachPanelFromOSWindow(pid, true) })
			} else {
				sub.Item(app.TP("menu.show_focus")).OnClick(func() { app.RevealPanel(pid) })
				if curZone == ZoneFloating {
					sub.Item(app.TP("float.os_win_menu")).OnClick(func() { app.DetachPanelToOSWindow(pid) })
					sub.Item(app.TP("float.dock_back")).OnClick(func() { app.DockFloatingPanelBack(pid) })
				} else {
					sub.Item(app.TP("float.popout_menu")).Checked(false).OnClick(func() { app.FloatPanel(pid) })
					sub.Item(app.TP("float.os_win_menu")).OnClick(func() { app.DetachPanelToOSWindow(pid) })
				}
			}
			sub.Separator()
			for _, z := range AllVisibleZones {
				tz := z
				sub.Item(app.TP("menu.dock_to") + app.ZoneTitlePeek(tz)).
					Checked(!isDetachedOS && curZone == tz).
					OnClick(func() { app.MovePanelToZone(pid, tz) })
			}
			sub.Separator()
			sub.Item(app.TP("menu.hide_panel") + pTitle).
				Checked(!isDetachedOS && curZone == ZoneHidden).
				OnClick(func() {
					if app.IsPanelDetachedOSPeek(pid) {
						app.CloseDetachedOSPanel(pid)
						return
					}
					if curZone == ZoneFloating {
						app.CloseFloatingPanel(pid)
						return
					}
					app.MovePanelToZone(pid, ZoneHidden)
				})
		})
	}
	m.Separator()
	if app.Settings != nil && app.Settings.ShowStatusBarServices != nil {
		m.Item(app.TP("settings.statusbar_services")).
			Checked(app.Settings.ShowStatusBarServices.Peek()).
			OnClick(func() {
				app.Settings.ShowStatusBarServices.Update(func(v bool) bool { return !v })
				_ = app.SaveVault()
			})
		m.Separator()
	}
	m.Item(app.TP("menu.left_dock")).Checked(app.LeftDockOpen.Peek()).Shortcut(ui.Cmd, ui.KeyB).OnClick(func() {
		app.LeftDockOpen.Update(func(v bool) bool { return !v })
		_ = app.SaveVault()
	})
	m.Item(app.TP("menu.bottom_dock")).Checked(app.BottomDockOpen.Peek() && app.ZoneHasPanels(ZoneBottom)).Shortcut(ui.Cmd, ui.KeyJ).OnClick(func() {
		if !app.ZoneHasPanels(ZoneBottom) {
			app.MovePanelToZone(PanelQuickBar, ZoneBottom)
			return
		}
		app.BottomDockOpen.Update(func(v bool) bool { return !v })
		_ = app.SaveVault()
	})
	m.Item(app.TP("menu.right_dock")).Checked(app.RightDockOpen.Peek()).Shortcut(ui.Ctrl|ui.Alt, ui.KeyB).OnClick(func() {
		app.ToggleRightSidebar()
	})
	m.Separator()
	if app.HasAnyFloatingOrDetachedWindowsPeek() {
		m.Item(app.TP("menu.dock_all_floating")).OnClick(func() {
			app.DockAllFloatingAndDetachedBack()
		})
	}
	m.Item(app.TP("menu.reset_layout")).OnClick(func() {
		app.ResetPanelLayout()
	})
}

func PopulateToolsMenu(m *ui.Menu, app *AppState) {
	cur := app.FocusedTabPeek()
	if cur == nil {
		cur = app.ActiveTab()
	}
	opsTarget := app.ResolveOpsTargetTabPeek()
	if opsTarget == nil {
		opsTarget = cur
	}
	exp := app.ExperimentalEnabledPeek()

	// Top-level Quick Studio Launchers (filtered dynamically to mounted modules)
	hasStudioLaunchers := false
	if app.HasFeature(FeatNetTopo) {
		m.Item(app.TP("topo.title")).OnClick(func() {
			app.OpenNetworkTopology(TopoScopeAll)
		})
		m.Item(app.TP("rtopo.menu_item")).OnClick(func() {
			app.OpenRemoteHostTopology(opsTarget)
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatNetTopo) || app.HasFeature(FeatSerialPkt) {
		m.Item(app.TP("menu.remote_tcpdump")).OnClick(func() {
			app.OpenRemoteTcpdumpDialog(opsTarget)
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatKVM) {
		m.Item(app.TP("kvm.menu_studio")).OnClick(func() {
			app.OpenKVMWorkbenchTab("", opsTarget, "")
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatADB) {
		m.Item(app.TP("adb.menu_usb_quick")).OnClick(func() {
			app.OpenADBDeviceSession("adb://usb", "", ViewModeVT)
		})
		m.Item(app.TP("adb.menu_discover")).OnClick(func() {
			app.OpenADBDeviceDiscoveryModal()
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatHDC) {
		m.Item(app.TP("hdc.menu_discover")).OnClick(func() {
			app.OpenHDCDeviceDiscoveryModal()
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatCryptoLab) {
		m.Item(app.TP("menu.cryptolab_studio")).OnClick(func() {
			app.OpenCryptoLabStudio("")
		})
		hasStudioLaunchers = true
	}
	if app.HasFeature(FeatKeePass) {
		m.Item(app.TP("menu.keyring_studio")).OnClick(func() {
			app.OpenKeyringStudio("vaults")
		})
		hasStudioLaunchers = true
	}
	if prof := app.ModularProfilePtr(); prof != nil {
		for _, clItem := range prof.CustomLaunchers {
			cl := clItem
			if cl.Title == nil || cl.OnLaunch == nil {
				continue
			}
			m.Item(cl.Title()).OnClick(cl.OnLaunch)
			hasStudioLaunchers = true
		}
	}
	if hasStudioLaunchers {
		m.Separator()
	}

	// Category 1: SSH, Keys, Keyring/KeePass & Session Migration
	if app.HasFeature(FeatKeePass) || app.HasFeature(FeatRemote) || app.HasFeature(FeatAutomation) {
		m.Submenu(app.TP("tools.cat_ssh_sec"), func(sub *ui.Menu) {
			if app.HasFeature(FeatKeePass) {
				sub.Item(app.TP("menu.keyring_studio")).OnClick(func() {
					app.OpenKeyringStudio("vaults")
				})
			}
			if app.HasFeature(FeatRemote) || app.HasFeature(FeatKeePass) {
				sub.Item(app.TP("menu.ssh_key_mgr")).OnClick(func() {
					app.OpenSSHKeyManager()
				})
				sub.Item(app.TP("menu.known_hosts")).OnClick(func() {
					app.OpenKnownHostsManager()
				})
			}
			if app.HasFeature(FeatRemote) || app.HasFeature(FeatAutomation) {
				sub.Separator()
				if app.HasFeature(FeatRemote) {
					sub.Item(app.TP("menu.import_ssh_config")).OnClick(func() {
						app.TriggerImportLocalSSHConfig()
					})
				}
				if app.HasFeature(FeatAutomation) {
					sub.Item(app.TP("mig.menu")).OnClick(func() {
						app.OpenSessionMigrationModal()
					})
				}
			}
		})
	}

	// Category 2: File Transfer, Rsync & Multi-Vendor S3 Storage
	if app.HasFeature(FeatFiler) || app.HasFeature(FeatS3Cloud) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt) {
		m.Submenu(app.TP("tools.cat_transfer"), func(sub *ui.Menu) {
			if app.HasFeature(FeatRemote) {
				sub.Item(app.TP("rsync.menu")).OnClick(func() {
					app.OpenRsyncModal(opsTarget)
				})
			}
			if app.HasFeature(FeatS3Cloud) {
				sub.Item(app.TP("s3mgr.menu")).OnClick(func() {
					app.OpenS3ManagerModal()
				})
			}
			if app.HasFeature(FeatFiler) || app.HasFeature(FeatRemote) || app.HasFeature(FeatS3Cloud) {
				sub.Item(app.TP("menu.xfer_queue")).OnClick(func() {
					app.OpenTransferQueueDialog("tasks")
				})
			}
			if app.HasFeature(FeatFiler) {
				sub.Separator()
				sub.Item(app.TP("fileradv.dir_sync")).OnClick(func() {
					app.OpenDirectorySyncModal()
				})
				sub.Item(app.TP("fileradv.search_files")).OnClick(func() {
					app.OpenFilerSearchModal()
				})
			}
			if cur != nil && cur.StreamFilter != nil && (app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt)) {
				sub.Separator()
				sub.Item(app.TP("menu.zmodem_send")).OnClick(func() {
					app.StartTabZModemUploadDialog(cur)
				})
				sub.Item(app.TP("menu.zmodem_recv")).OnClick(func() {
					_ = app.StartTabZModemReceiveManual(cur, "")
				})
			}
			if cur != nil && cur.CapabilitiesPeek().AllowSerialVFS && app.HasFeature(FeatSerialPkt) {
				sub.Item(app.TP("serial.vfs_mount")).OnClick(func() {
					app.MountSerialVFS(cur, "")
				})
			}
		})
	}

	// Category 3: Remote Host, KVM Virtualization, Tmux & Process Ops
	if app.HasFeature(FeatOpsMon) || app.HasFeature(FeatEditor) || app.HasFeature(FeatKVM) {
		m.Submenu(app.TP("tools.cat_host_tmux"), func(sub *ui.Menu) {
			if app.HasFeature(FeatOpsMon) {
				sub.Item(app.TP("tmux.menu")).OnClick(func() {
					app.OpenTmuxManagerModal(opsTarget)
				})
				sub.Item(app.TP("menu.proc_manager")).OnClick(func() {
					app.OpenProcessManagerDialog(opsTarget)
				})
			}
			if app.HasFeature(FeatEditor) {
				sub.Item(app.TP("menu.session_notes")).OnClick(func() {
					app.OpenSessionNotesForTab(cur)
				})
				sub.Item(app.TP("notes.explorer_btn")).OnClick(func() {
					app.OpenStandaloneNotesStudio()
				})
			}
			if app.HasFeature(FeatOpsMon) || app.HasFeature(FeatKVM) {
				sub.Separator()
				if app.HasFeature(FeatOpsMon) && opsTarget != nil && opsTarget.CapabilitiesPeek().AllowHostInfo {
					sub.Item(app.TP("menu.host_info")).OnClick(func() {
						app.RevealPanel(PanelHost)
						app.RefreshActiveHostTelemetry(opsTarget)
					})
				}
				if app.HasFeature(FeatOpsMon) && opsTarget != nil && opsTarget.CapabilitiesPeek().AllowOpsManager {
					sub.Item(app.TP("menu.containers_vms")).OnClick(func() {
						app.RevealPanel(PanelContainers)
						app.RefreshServerWorkloads(opsTarget)
					})
				}
				if app.HasFeature(FeatKVM) {
					sub.Item(app.TP("kvm.menu_studio")).OnClick(func() {
						app.OpenKVMWorkbenchTab("", opsTarget, "")
					})
				}
			}
		})
	}

	// Category 4: Unified Automation, Cluster Batch & Command History
	if app.HasFeature(FeatAutomation) || app.HasFeature(FeatQuickCmd) || app.HasFeature(FeatTerm) {
		m.Submenu(app.TP("tools.cat_auto"), func(sub *ui.Menu) {
			if app.HasFeature(FeatAutomation) {
				sub.Item(app.TP("auto.menu_playbook")).OnClick(func() {
					app.OpenPlaybookStudioModal()
				})
				sub.Item(app.TP("auto.menu_batch")).OnClick(func() {
					app.OpenClusterBatchRunnerModal()
				})
				sub.Item(app.TP("auto.menu_expect")).OnClick(func() {
					app.OpenExpectRulesDialog()
				})
			}
			if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) {
				sub.Item(app.TP("auto.menu_cmdblocks")).OnClick(func() {
					app.OpenCommandBlocksModal(cur)
				})
				if cur != nil {
					sub.Item(app.TP("cmdblk.copy_last_out")).OnClick(func() {
						_, _ = app.CopyLatestCommandOutput(cur)
					})
				}
			}
			if app.HasFeature(FeatQuickCmd) {
				sub.Separator()
				sub.Item(app.TP("menu.quickbar")).OnClick(func() {
					app.RevealPanel(PanelQuickBar)
				})
			}
		})
	}

	// Category 5: Network Audit, Packet Capture, Tunnels & Web Share
	if app.HasFeature(FeatNetTopo) || app.HasFeature(FeatSerialPkt) || app.HasFeature(FeatTunnels) || app.HasFeature(FeatMyDesk) || app.HasFeature(FeatWireGuard) {
		m.Submenu(app.TP("tools.cat_net"), func(sub *ui.Menu) {
			if app.HasFeature(FeatNetTopo) {
				sub.Item(app.TP("topo.title")).OnClick(func() {
					app.OpenNetworkTopology(TopoScopeAll)
				})
				sub.Item(app.TP("rtopo.menu_item")).OnClick(func() {
					app.OpenRemoteHostTopology(opsTarget)
				})
			}
			if app.HasFeature(FeatNetTopo) || app.HasFeature(FeatSerialPkt) {
				sub.Item(app.TP("menu.remote_tcpdump")).OnClick(func() {
					app.OpenRemoteTcpdumpDialog(opsTarget)
				})
				sub.Item(app.TP("rtopo.ctx_open_float")).OnClick(func() {
					app.OpenPacketAnalyzerWindow(opsTarget)
				})
			}
			if app.HasFeature(FeatNetTopo) {
				sub.Item(app.TP("pdiag.menu")).OnClick(func() {
					app.OpenPathDiagModal("tcping")
				})
			}
			if app.HasFeature(FeatTunnels) && (cur == nil || cur.CapabilitiesPeek().AllowNetForward || cur.CapabilitiesPeek().AllowSSHTunnel) {
				sub.Separator()
				sub.Item(app.TP("menu.tunnel_chain")).Shortcut(ui.Cmd|ui.Shift, ui.KeyR).OnClick(func() {
					app.RelayDraft.StudioTab.Set("chain")
					app.RelayDialogOpen.Set(true)
				})
				panelKey := "menu.ssh_tunnels_panel"
				if exp {
					panelKey = "menu.tunnels_tftp"
				}
				sub.Item(app.TP(panelKey)).OnClick(func() {
					app.RevealPanel(PanelTunnels)
				})
			}
			if app.HasFeature(FeatTunnels) || app.HasFeature(FeatMyDesk) || app.HasFeature(FeatWireGuard) {
				sub.Separator()
			}
			if app.HasFeature(FeatWireGuard) {
				sub.Item("WireGuard Mesh Studio").OnClick(func() {
					app.RightDockOpen.Set(true)
					app.RevealPanel(PanelTunnels)
					app.SetToolkitSectionExpanded("wireguard", true)
				})
			}
			if app.HasFeature(FeatTunnels) {
				sub.Item(app.TP("menu.cloudflare_tunnel")).OnClick(func() {
					if app.TunnelsPanelFilter != nil {
						app.TunnelsPanelFilter.Set("cftunnel")
					}
					app.RightDockOpen.Set(true)
					app.RevealPanel(PanelTunnels)
				})
			}
			if app.HasFeature(FeatMyDesk) {
				sub.Item(app.TP("mydesk.relay.menu_item")).OnClick(func() {
					app.OpenMyDeskRelayManagerModal()
				})
				sub.Item(app.TP("menu.mydesk_remote")).OnClick(func() {
					app.RightDockOpen.Set(true)
					app.RevealPanel(PanelTunnels)
					app.SetToolkitSectionExpanded("mydesk", true)
				})
			}
			if app.HasFeature(FeatTunnels) {
				sub.Item(app.TP("menu.web_share")).OnClick(func() {
					app.RightDockOpen.Set(true)
					app.RevealPanel(PanelTunnels)
					if app.WebShareUI == nil || !app.WebShareUI.Running.Peek() {
						app.RequestStartWebScreenShareAsync()
					}
				})
				sub.Item(app.TP("menu.file_share")).OnClick(func() {
					app.RightDockOpen.Set(true)
					app.RevealPanel(PanelTunnels)
					if app.HTTPFileShareUI == nil || !app.HTTPFileShareUI.Running.Peek() {
						_ = app.StartHTTPFileShare()
					}
				})
			}
			if exp && app.HasFeature(FeatSerialPkt) {
				sub.Separator()
				sub.Item(app.TP("menu.loopback_lab")).OnClick(func() {
					for _, bm := range app.Bookmarks.Peek() {
						if bm.ID == "bm-tcp-srv" || bm.ID == "bm-tcp-cli" {
							app.OpenBookmark(bm)
						}
					}
				})
			}
		})
	}

	// Category 6: Screencast Player & Themes
	m.Submenu(app.TP("tools.cat_rec_theme"), func(sub *ui.Menu) {
		if app.HasFeature(FeatAutomation) {
			if cur != nil {
				sub.Item(app.TP("cast.record_toggle")).
					Checked(cur.CastRecording != nil && cur.CastRecording.Peek()).
					OnClick(func() { app.ToggleTabAsciicastRecording(cur) })
			}
			sub.Item(app.TP("cast.player_menu")).OnClick(func() {
				app.OpenAsciicastPlayerModal("")
			})
			sub.Separator()
		}
		sub.Item(app.TP("themekey.menu")).OnClick(func() {
			app.OpenCustomThemeAndKeymapModal("themes")
		})
	})

	m.Separator()
	m.Item(app.TP("menu.settings")).Shortcut(ui.Cmd, ui.KeyComma).OnClick(func() {
		app.OpenSettingsDialog("general")
	})
	m.Item(app.TP("menu.lock_screen")).Shortcut(ui.Alt, ui.KeyL).OnClick(func() {
		app.LockWorkspaceNow()
	})
}

func PopulateHelpMenu(m *ui.Menu, app *AppState) {
	m.Item(app.TP("upd.menu_check")).OnClick(func() {
		app.CheckForUpdatesAsync(true)
	})
	m.Item(app.TP("menu.about")).OnClick(func() {
		app.OpenAboutDialog()
	})
	m.Item(app.TP("settings.tab_shortcuts")).OnClick(func() {
		app.OpenSettingsDialog("shortcuts")
	})
	m.Separator()
	m.Item("GitHub (" + AppGitHubRepoSlug + ")").Subtitle(AppGitHubRepoURL).OnClick(func() {
		app.OpenExternalURL(AppGitHubRepoURL)
	})
	m.Item("GitHub (@" + AppGitHubHandle + ")").Subtitle(AppGitHubURL).OnClick(func() {
		app.OpenExternalURL(AppGitHubURL)
	})
	m.Item("X (@" + AppXHandle + ")").Subtitle(AppXURL).OnClick(func() {
		app.OpenExternalURL(AppXURL)
	})
}

func BuildMacOSApplicationMenu(app *AppState) *mygo.Menu {
	sessItems := []*mygo.MenuItem{
		{
			Label: app.TP("menu.about"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenAboutDialog() }) },
		},
	}
	if app.HasAnyConnectionDrivers() {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label:       app.TP("menu.new_conn"),
			Accelerator: "CmdOrCtrl+N",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenNewConnectionDialog() }) },
		})
	}
	if app.HasFeature(FeatTerm) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label:       app.TP("menu.new_shell"),
			Accelerator: "CmdOrCtrl+T",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981") }) },
		})
	}
	if app.HasFeature(FeatS3Cloud) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("s3mgr.menu"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenS3ManagerModal() }) },
		})
	}
	if app.HasFeature(FeatKVM) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("kvm.menu_studio"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "") }) },
		})
	}
	if app.HasFeature(FeatPVE) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("pve.menu_studio"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenPVEWorkbenchTab("", app.ResolveOpsTargetTabPeek()) }) },
		})
	}
	if app.HasFeature(FeatVSphere) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("vsphere.menu_studio"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenVSphereWorkbenchTab("") }) },
		})
	}
	if app.HasFeature(FeatK8s) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("k8s.menu_studio"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenK8sWorkbenchTab("") }) },
		})
	}
	if app.HasFeature(FeatIPMI) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("ipmi.menu_studio"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenBMCWorkbenchTab("") }) },
		})
	}
	if app.HasFeature(FeatADB) {
		sessItems = append(sessItems,
			&mygo.MenuItem{
				Label: app.TP("adb.menu_usb_quick"),
				Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenADBDeviceSession("adb://usb", "", ViewModeVT) }) },
			},
			&mygo.MenuItem{
				Label: app.TP("adb.menu_discover"),
				Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenADBDeviceDiscoveryModal() }) },
			},
		)
	}
	if app.HasFeature(FeatHDC) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("hdc.menu_discover"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenHDCDeviceDiscoveryModal() }) },
		})
	}
	if app.HasFeature(FeatNetTopo) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label: app.TP("topo.tab_title"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.OpenRemoteHostTopology(app.ResolveOpsTargetTabPeek()) }) },
		})
	}
	if app.HasFeature(FeatTunnels) {
		sessItems = append(sessItems, &mygo.MenuItem{
			Label:       app.TP("menu.tunnel_chain"),
			Accelerator: "CmdOrCtrl+Shift+R",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.RelayDialogOpen.Set(true) }) },
		})
	}

	viewItems := []*mygo.MenuItem{
		{
			Label:       app.TP("menu.cmd_palette"),
			Accelerator: "CmdOrCtrl+K",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.CommandPalette.Open.Set(true) }) },
		},
		{
			Label:       app.TP("zoom.in"),
			Accelerator: "CmdOrCtrl+=",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.StepUIZoom(1) }) },
		},
		{
			Label:       app.TP("zoom.out"),
			Accelerator: "CmdOrCtrl+-",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.StepUIZoom(-1) }) },
		},
		{
			Label:       app.TP("zoom.reset"),
			Accelerator: "CmdOrCtrl+0",
			Click:       func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.ResetUIZoom() }) },
		},
		{
			Label: app.TP("menu.dock_all_floating"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.DockAllFloatingAndDetachedBack() }) },
		},
	}
	if app.HasAnyEnabledPanels() {
		viewItems = append(viewItems, &mygo.MenuItem{
			Label: app.TP("menu.reset_layout"),
			Click: func(*mygo.MenuItem, *mygo.Window) { app.PostUI(func() { if app.ScreenLocked.Peek() { return }; app.ResetPanelLayout() }) },
		})
	}

	return mygo.NewMenu([]*mygo.MenuItem{
		{
			Label:   app.TP("menu.session"),
			Submenu: sessItems,
		},
		{
			Label:   app.TP("menu.view"),
			Submenu: viewItems,
		},
	})
}
