// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

const sharpWindowGTKCSS = `
window,
window.csd,
window.solid-csd,
window.background,
window.unified,
window > contents,
headerbar {
	border-radius: 0px;
}
`

// Run executes CLI hooks first and, if none claim the invocation, boots a
// native GPU desktop window hosting the assembled workbench modules.
func Run(spec AppSpec) error {
	k, err := NewKernel(spec)
	if err != nil {
		return err
	}
	handled, code, cliErr := k.DispatchCLI(context.Background(), os.Args[1:])
	if cliErr != nil {
		return cliErr
	}
	if handled {
		os.Exit(code)
	}

	_ = mygo.Theme.SetGTKCSS(sharpWindowGTKCSS)
	mygo.App.SetLanguages(SupportedLocales()...)

	mygo.App.WhenReady(func() {
		k.Start()
		win := mygo.NewWindow(mygo.WindowOptions{
			Title:             k.Spec.Title,
			Width:             k.Spec.Width,
			Height:            k.Spec.Height,
			MinWidth:          720,
			MinHeight:         460,
			StateKey:          sanitizeNamespace(k.Spec.ID) + "-main",
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			Content:           ui.View(func() { RenderShell(k) }),
		})
		if runtime.GOOS != "darwin" {
			win.SetMenu(mygo.NewMenu(nil))
		}
		win.OnClose(func(e *mygo.CloseEvent) {
			if !k.RequestClose() {
				e.PreventDefault()
			}
		})
		win.OnClosed(func() {
			k.Shutdown()
		})
	})

	mygo.App.OnWindowAllClosed(func() {
		mygo.App.Quit()
	})
	return mygo.App.Run()
}

// RenderShell mounts the adaptive 5-zone workbench shell into the current MyGo
// UI tree (usable both inside a real OS window and inside ui.NewTester).
func RenderShell(k *Kernel) {
	ctx := ui.Current()
	k.BindUIContext(ctx)
	ctx.SetMenuPresentation(ui.PopoverMenus)

	ui.Effect(func() {
		ctx.SetTheme(k.UITheme.Get())
	})
	ui.Effect(func() {
		pct := k.ZoomPct.Get()
		if pct < 50 {
			pct = 100
		}
		ctx.SetZoom(float32(pct) / 100.0)
	})

	// Global Kernel & module shortcuts
	ui.Shortcut(ui.Cmd, ui.KeyK, func() {
		k.PaletteQuery.Set("")
		k.PaletteOpen.Update(func(v bool) bool { return !v })
	})
	ui.Shortcut(ui.Cmd, ui.KeyComma, func() {
		k.SettingsOpen.Update(func(v bool) bool { return !v })
	})
	ui.Shortcut(ui.Cmd, ui.KeyW, func() {
		if id := k.ActiveTabID.Peek(); id != "" {
			k.CloseTab(id)
		}
	})

	k.mu.RLock()
	cmds := append([]CommandSpec(nil), k.commands...)
	k.mu.RUnlock()
	for _, cmd := range cmds {
		c := cmd
		if c.ShortcutKey != 0 && c.Run != nil {
			ui.Shortcut(c.ShortcutMod, c.ShortcutKey, func() {
				c.Run(k)
			})
		}
	}

	leftPanels := k.PanelsForSlot(SlotLeft)
	rightPanels := k.PanelsForSlot(SlotRight)
	bottomPanels := k.PanelsForSlot(SlotBottom)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.TextColor(s.Palette.Text),
		s.Overflow(s.Clip),
	).Children(func() {
		renderTopBar(k, len(leftPanels) > 0, len(rightPanels) > 0, len(bottomPanels) > 0)

		// Main body: Adaptive Left Dock + Center Workspace (+ Bottom Dock) + Adaptive Right Dock
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			if len(leftPanels) > 0 {
				ui.Show(k.LeftOpen, func() {
					renderSideSlot(k, leftPanels, k.ActiveLeftPanel, 260, true)
				})
			}

			// Center Column: Primary Workspace (+ optional Bottom Dock)
			ui.Column().Style(
				s.Width(0),
				s.Grow(1),
				s.Height(s.Fill),
				s.MinWidth(0),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				renderWorkspaceArea(k)

				if len(bottomPanels) > 0 {
					ui.Show(k.BottomOpen, func() {
						renderBottomSlot(k, bottomPanels)
					})
				}
			})

			if len(rightPanels) > 0 {
				ui.Show(k.RightOpen, func() {
					renderSideSlot(k, rightPanels, k.ActiveRightPanel, 290, false)
				})
			}
		})

		renderStatusBar(k)
	})

	renderCommandPaletteModal(k)
	renderSettingsModal(k)
	renderCloseGuardModal(k)
}

func renderTopBar(k *Kernel, hasLeft, hasRight, hasBottom bool) {
	k.mu.RLock()
	launchers := append([]LauncherSpec(nil), k.launchers...)
	k.mu.RUnlock()

	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(38),
		s.Padding(0, 12),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
	).Children(func() {
		// Left group: App Identity + Unified Main-View Launchers
		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0)).Children(func() {
			ui.Text(k.Spec.Title).Style(
				s.FontSize(13),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Text),
				s.SingleLine(true),
				s.Shrink(0),
			)
			BadgePill("v"+k.Spec.Version, "")

			if len(launchers) > 0 {
				ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))
				ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
					inlineCap := len(launchers)
					if inlineCap > 5 {
						inlineCap = 5
					}
					for _, l := range launchers[:inlineCap] {
						spec := l
						CompactButton(func() string {
							return "+ " + k.T(spec.TitleKey, spec.FallbackTitle)
						}, false, func() {
							if spec.OnLaunch != nil {
								spec.OnLaunch(k)
							}
						})
					}
					if len(launchers) > 5 {
						CompactButton(func() string {
							return fmt.Sprintf("+ %s (%d)", k.T("wb.all_tools", "All Tools"), len(launchers))
						}, false, func() {
							OpenLauncherHubTab(k)
						})
					}
				})
			}
		})

		// Right group: Adaptive Slot Toggles + Split + Command Palette + Settings
		ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
			if hasLeft {
				ui.Dynamic(func() {
					open := k.LeftOpen.Get()
					CompactButton(func() string { return k.T("wb.left_dock", "Left Panel") }, open, func() {
						k.LeftOpen.Set(!open)
					})
				})
			}
			if hasBottom {
				ui.Dynamic(func() {
					open := k.BottomOpen.Get()
					CompactButton(func() string { return k.T("wb.bottom_dock", "Bottom Dock") }, open, func() {
						k.BottomOpen.Set(!open)
					})
				})
			}
			if hasRight {
				ui.Dynamic(func() {
					open := k.RightOpen.Get()
					CompactButton(func() string { return k.T("wb.right_dock", "Right Panel") }, open, func() {
						k.RightOpen.Set(!open)
					})
				})
			}

			ui.Dynamic(func() {
				if len(k.Tabs.Get()) >= 2 {
					splitting := k.SplitTabID.Get() != ""
					CompactButton(func() string {
						if splitting {
							return k.T("wb.unsplit", "Single")
						}
						return k.T("wb.split", "Split")
					}, splitting, func() {
						k.ToggleSplitWorkspace()
					})
				}
			})

			CompactButton(func() string { return k.T("wb.palette", "Commands") + " (Ctrl+K)" }, false, func() {
				k.PaletteQuery.Set("")
				k.PaletteOpen.Set(true)
			})
			CompactButton(func() string { return k.T("wb.settings", "Settings") }, false, func() {
				k.SettingsOpen.Set(true)
			})
		})
	})
}

func renderSideSlot(k *Kernel, panels []PanelSpec, activeSig *ui.Signal[string], width float32, isLeft bool) {
	borderW := [4]float32{0, 1, 0, 0}
	if !isLeft {
		borderW = [4]float32{0, 0, 0, 1}
	}
	ui.Column().Style(
		s.Width(width),
		s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.BorderWidth(borderW[0], borderW[1], borderW[2], borderW[3]),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
		s.Overflow(s.Clip),
	).Children(func() {
		// Adaptive panel switcher: render tab switcher ONLY when 2+ panels share this slot!
		if len(panels) > 1 {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(32),
				s.Padding(0, 8),
				s.Gap(5),
				s.Align(s.Center),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Dynamic(func() {
					curID := activeSig.Get()
					for _, p := range panels {
						ps := p
						labelFn := func() string {
							base := k.T(ps.TitleKey, ps.FallbackTitle)
							if ps.BadgeText != nil {
								if b := strings.TrimSpace(ps.BadgeText(k)); b != "" {
									return base + " (" + b + ")"
								}
							}
							return base
						}
						CompactButton(labelFn, curID == ps.ID, func() {
							activeSig.Set(ps.ID)
						})
					}
				})
			})
		}

		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Dynamic(func() {
				curID := activeSig.Get()
				var chosen *PanelSpec
				for i := range panels {
					if panels[i].ID == curID {
						chosen = &panels[i]
						break
					}
				}
				if chosen == nil && len(panels) > 0 {
					chosen = &panels[0]
				}
				if chosen != nil && chosen.Render != nil {
					chosen.Render(k)
				}
			})
		})
	})
}

func renderBottomSlot(k *Kernel, panels []PanelSpec) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(196),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
		s.Overflow(s.Clip),
	).Children(func() {
		if len(panels) > 1 {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(30),
				s.Padding(0, 8),
				s.Gap(5),
				s.Align(s.Center),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Dynamic(func() {
					curID := k.ActiveBottomPanel.Get()
					for _, p := range panels {
						ps := p
						CompactButton(func() string { return k.T(ps.TitleKey, ps.FallbackTitle) }, curID == ps.ID, func() {
							k.ActiveBottomPanel.Set(ps.ID)
						})
					}
				})
			})
		}
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Dynamic(func() {
				curID := k.ActiveBottomPanel.Get()
				var chosen *PanelSpec
				for i := range panels {
					if panels[i].ID == curID {
						chosen = &panels[i]
						break
					}
				}
				if chosen == nil && len(panels) > 0 {
					chosen = &panels[0]
				}
				if chosen != nil && chosen.Render != nil {
					chosen.Render(k)
				}
			})
		})
	})
}

func renderWorkspaceArea(k *Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(0),
		s.Grow(1),
		s.MinHeight(0),
		s.Overflow(s.Clip),
	).Children(func() {
		ui.Dynamic(func() {
			tabs := k.Tabs.Get()
			if len(tabs) == 0 {
				renderWelcomeLauncherGrid(k)
				return
			}

			activeID := k.ActiveTabID.Get()
			splitID := k.SplitTabID.Get()

			// Workspace Tab Strip
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(34),
				s.Padding(0, 8),
				s.Gap(4),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				for _, tab := range tabs {
					t := tab
					isAct := t.ID == activeID
					isSpl := t.ID == splitID && splitID != ""
					bg := s.Palette.Background
					borderCol := s.Palette.Border
					if isAct {
						bg = s.Palette.SurfaceHover
						borderCol = s.Palette.Accent
					} else if isSpl {
						borderCol = s.Palette.Success
					}

					ui.Row().Style(
						s.Height(26),
						s.Padding(0, 8),
						s.Gap(6),
						s.Radius(4),
						s.Align(s.Center),
						s.Background(bg),
						s.BorderWidth(1),
						s.BorderColor(borderCol),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).OnClick(func() {
						k.FocusTab(t.ID)
					}).Children(func() {
						if t.Badge != "" {
							BadgePill(t.Badge, t.AccentHex)
						}
						ui.Text(func() string { return t.Title.Get() }).Style(
							s.FontSize(11.5),
							s.FontWeight(s.Medium),
							s.TextColor(s.Palette.Text),
							s.MaxWidth(180),
							s.SingleLine(true),
						)
						if t.Closable {
							ui.Button("x").Style(
								s.Width(18),
								s.Height(18),
								s.Padding(0),
								s.Radius(3),
								s.FontSize(10),
								s.Background(s.Palette.Surface),
								s.TextColor(s.Palette.TextMuted),
								s.Hover(s.Background(s.Hex("#DC2626")), s.TextColor(s.Hex("#FFFFFF"))),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								k.CloseTab(t.ID)
							})
						}
					})
				}
			})

			// Active Tab (+ optional Side-by-Side Split Tab) Viewport
			var primaryTab, secondaryTab *TabSpec
			for _, t := range tabs {
				if t.ID == activeID {
					primaryTab = t
				} else if splitID != "" && t.ID == splitID {
					secondaryTab = t
				}
			}
			if primaryTab == nil && len(tabs) > 0 {
				primaryTab = tabs[0]
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(0),
				s.Grow(1),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				if primaryTab != nil && primaryTab.Render != nil {
					ui.Column().Style(
						s.Width(0),
						s.Grow(1),
						s.Height(s.Fill),
						s.MinWidth(0),
						s.MinHeight(0),
						s.Overflow(s.Clip),
					).Children(func() {
						primaryTab.Render(k)
					})
				}
				if secondaryTab != nil && secondaryTab.Render != nil && secondaryTab.ID != primaryTab.ID {
					ui.Column().Style(
						s.Width(0),
						s.Grow(1),
						s.Height(s.Fill),
						s.MinWidth(0),
						s.MinHeight(0),
						s.BorderWidth(0, 0, 0, 1),
						s.BorderColor(s.Palette.Border),
						s.Overflow(s.Clip),
					).Children(func() {
						secondaryTab.Render(k)
					})
				}
			})
		})
	})
}

// OpenLauncherHubTab opens or focuses a dedicated center tab displaying all
// mounted feature module launchers in a responsive card grid.
func OpenLauncherHubTab(k *Kernel) {
	if existing := k.FindTabByKind("wb.hub"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&TabSpec{
		ID:        "wb-all-tools",
		Kind:      "wb.hub",
		ModuleID:  "wb",
		Title:     ui.NewSignal(k.TP("wb.all_tools", "All Tools")),
		Badge:     "HUB",
		AccentHex: "#38BDF8",
		Closable:  true,
		Render:    renderWelcomeLauncherGrid,
	})
}

func renderWelcomeLauncherGrid(k *Kernel) {
	k.mu.RLock()
	launchers := append([]LauncherSpec(nil), k.launchers...)
	k.mu.RUnlock()

	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(28, 32),
		s.Align(s.Center),
		s.Gap(20),
	).Children(func() {
		ui.Column().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
			ui.Text(func() string { return k.T("wb.welcome_title", "Composable Workbench Ready") }).Style(
				s.FontSize(20),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Text),
			)
			ui.Text(func() string { return k.T("wb.welcome_sub", "Launch any assembled capability below.") }).Style(
				s.FontSize(12.5),
				s.TextColor(s.Palette.TextMuted),
			)
		})

		ui.Row().Style(
			s.MaxWidth(1120),
			s.Gap(12),
			s.Wrap(true),
			s.Justify(s.Center),
		).Children(func() {
			for _, l := range launchers {
				spec := l
				ui.Column().Style(
					s.Width(256),
					s.Padding(14, 16),
					s.Gap(8),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
					s.Cursor(s.CursorPointer),
				).OnClick(func() {
					if spec.OnLaunch != nil {
						spec.OnLaunch(k)
					}
				}).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Text(func() string { return k.T(spec.TitleKey, spec.FallbackTitle) }).Style(
							s.FontSize(13),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Text),
							s.SingleLine(true),
						)
						if spec.Badge != "" {
							BadgePill(spec.Badge, spec.AccentHex)
						}
					})
					ui.Text(func() string { return k.T(spec.DescKey, spec.FallbackDesc) }).Style(
						s.FontSize(11),
						s.TextColor(s.Palette.TextMuted),
					)
				})
			}
		})
	})
	})
}

func renderStatusBar(k *Kernel) {
	k.mu.RLock()
	items := append([]StatusItemSpec(nil), k.statusItems...)
	modCount := len(k.moduleOrder)
	k.mu.RUnlock()

	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(24),
		s.Padding(0, 10),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
	).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(10), s.MinWidth(0)).Children(func() {
			ui.Text(func() string { return k.StatusBanner.Get() }).Style(
				s.FontSize(10.5),
				s.TextColor(s.Palette.TextMuted),
				s.MaxWidth(460),
				s.SingleLine(true),
			)
			for _, it := range items {
				if it.AlignRight || it.Text == nil {
					continue
				}
				spec := it
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					txt := strings.TrimSpace(spec.Text(k))
					if txt != "" {
						el := ui.Text(txt).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.TextColor(s.Palette.Text),
							s.SingleLine(true),
						)
						if spec.OnClick != nil {
							el.Style(s.Cursor(s.CursorPointer)).OnClick(func() { spec.OnClick(k) })
						}
					}
				})
			}
		})

		ui.Row().Style(s.Align(s.Center), s.Gap(12), s.Shrink(0)).Children(func() {
			for _, it := range items {
				if !it.AlignRight || it.Text == nil {
					continue
				}
				spec := it
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					txt := strings.TrimSpace(spec.Text(k))
					if txt != "" {
						el := ui.Text(txt).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.TextColor(s.Palette.Accent),
							s.SingleLine(true),
						)
						if spec.OnClick != nil {
							el.Style(s.Cursor(s.CursorPointer)).OnClick(func() { spec.OnClick(k) })
						}
					}
				})
			}

			ui.Dynamic(func() {
				tasks := k.Tasks.Get()
				running := 0
				for _, t := range tasks {
					if t.Status == TaskRunning {
						running++
					}
				}
				if running > 0 {
					ui.Text(fmt.Sprintf("%s: %d", k.T("wb.tasks_active", "Tasks"), running)).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.Warning),
						s.SingleLine(true),
					)
				}
			})

			ui.Text(func() string {
				return fmt.Sprintf("%s: %d | %s | %d%%",
					k.T("wb.modules_loaded", "Modules"),
					modCount,
					k.Locale.Get(),
					k.ZoomPct.Get(),
				)
			}).Style(
				s.Font("monospace"),
				s.FontSize(10),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
			)
		})
	})
}

func renderCommandPaletteModal(k *Kernel) {
	ui.DialogBase(k.PaletteOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.RGBA(0, 0, 0, 0.55))).OnClick(func() {
			k.PaletteOpen.Set(false)
		})
		panel.Role(ui.RoleDialog).Style(
			s.Width(540),
			s.MaxHeight(440),
			s.Padding(14),
			s.Gap(10),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
		).Children(func() {
			StyledInput(k.PaletteQuery, k.TP("wb.search_commands", "Type a command..."), 512)

			ui.ScrollView().Style(s.Width(s.Fill), s.Height(320)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Dynamic(func() {
						q := strings.ToLower(strings.TrimSpace(k.PaletteQuery.Get()))
						k.mu.RLock()
						cmds := append([]CommandSpec(nil), k.commands...)
						launchers := append([]LauncherSpec(nil), k.launchers...)
						k.mu.RUnlock()

						for _, l := range launchers {
							spec := l
							title := k.T(spec.TitleKey, spec.FallbackTitle)
							if q != "" && !strings.Contains(strings.ToLower(title), q) && !strings.Contains(strings.ToLower(spec.ModuleID), q) {
								continue
							}
							renderPaletteRow(title, spec.ModuleID, spec.ShortcutLabel, func() {
								k.PaletteOpen.Set(false)
								if spec.OnLaunch != nil {
									spec.OnLaunch(k)
								}
							})
						}
						for _, c := range cmds {
							spec := c
							title := k.T(spec.TitleKey, spec.FallbackTitle)
							if q != "" && !strings.Contains(strings.ToLower(title), q) && !strings.Contains(strings.ToLower(spec.ModuleID), q) {
								continue
							}
							renderPaletteRow(title, spec.ModuleID, spec.ShortcutLabel, func() {
								k.PaletteOpen.Set(false)
								if spec.Run != nil {
									spec.Run(k)
								}
							})
						}
					})
				})
			})
		})
	})
}

func renderPaletteRow(title, moduleID, shortcut string, onPick func()) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(32),
		s.Padding(0, 10),
		s.Radius(4),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Background),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Cursor(s.CursorPointer),
	).OnClick(onPick).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
			BadgePill(moduleID, "")
			ui.Text(title).Style(s.FontSize(12), s.TextColor(s.Palette.Text), s.SingleLine(true))
		})
		if shortcut != "" {
			ui.Text(shortcut).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
		}
	})
}

func renderSettingsModal(k *Kernel) {
	ui.DialogBase(k.SettingsOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.RGBA(0, 0, 0, 0.55))).OnClick(func() {
			k.SettingsOpen.Set(false)
		})
		panel.Role(ui.RoleDialog).Style(
			s.Width(680),
			s.Height(460),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				SectionHeader(func() string { return k.T("wb.settings", "Settings") }, func() {
					CompactButton(func() string { return k.T("wb.close", "Close") }, false, func() {
						k.SettingsOpen.Set(false)
					})
				})

				ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
					k.mu.RLock()
					sections := append([]SettingsSectionSpec(nil), k.settingsSections...)
					k.mu.RUnlock()

					// Left navigation list
					ui.Column().Style(
						s.Width(190),
						s.Height(s.Fill),
						s.Padding(10),
						s.Gap(5),
						s.BorderWidth(0, 1, 0, 0),
						s.BorderColor(s.Palette.Border),
						s.Shrink(0),
					).Children(func() {
						ui.Dynamic(func() {
							cur := k.ActiveSettingsTab.Get()
							CompactButton(func() string { return k.T("wb.general", "Workbench General") }, cur == "wb.general", func() {
								k.ActiveSettingsTab.Set("wb.general")
							})
							for _, sec := range sections {
								sp := sec
								CompactButton(func() string { return k.T(sp.TitleKey, sp.FallbackTitle) }, cur == sp.ID, func() {
									k.ActiveSettingsTab.Set(sp.ID)
								})
							}
						})
					})

					// Right settings body
					ui.ScrollView().Style(s.Width(0), s.Grow(1), s.Height(s.Fill)).Children(func() {
						ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(14)).Children(func() {
							ui.Dynamic(func() {
								cur := k.ActiveSettingsTab.Get()
								if cur == "wb.general" {
									renderGeneralSettings(k)
									return
								}
								for _, sec := range sections {
									if sec.ID == cur && sec.Render != nil {
										sec.Render(k)
										return
									}
								}
								renderGeneralSettings(k)
							})
						})
					})
				})
			})
		})
	})
}

func renderGeneralSettings(k *Kernel) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("wb.locale", "Interface Language") }).Style(s.FontSize(12))
			ui.SelectNamed(k.Locale, SupportedLocales(), func(v string) string {
				switch v {
				case "zh-CN":
					return "简体中文 (zh-CN)"
				case "zh-TW":
					return "繁體中文 (zh-TW)"
				case "ja":
					return "日本語 (ja)"
				default:
					return "English (en)"
				}
			})
		})

		themes := []string{"Catppuccin Mocha", "Tokyo Night", "Dracula", "Nord", "Catppuccin Latte"}
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("wb.theme", "Color Theme") }).Style(s.FontSize(12))
			ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
				cur := k.ThemeName.Get()
				for _, th := range themes {
					name := th
					CompactButton(name, cur == name, func() {
						k.SetTheme(name)
					})
				}
			})
		})

		zooms := []int{85, 100, 115, 125, 150}
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("wb.zoom", "Interface Zoom") }).Style(s.FontSize(12))
			ui.Row().Style(s.Gap(5)).Children(func() {
				cur := k.ZoomPct.Get()
				for _, z := range zooms {
					zp := z
					CompactButton(fmt.Sprintf("%d%%", zp), cur == zp, func() {
						k.ZoomPct.Set(zp)
					})
				}
			})
		})
	})
}

func renderCloseGuardModal(k *Kernel) {
	ui.DialogBase(k.CloseGuardOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.RGBA(0, 0, 0, 0.60)))
		panel.Role(ui.RoleDialog).Style(
			s.Width(440),
			s.Padding(18),
			s.Gap(14),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
		).Children(func() {
			ui.Text(func() string { return k.T("wb.close_guard", "Active Session Guard") }).Style(
				s.FontSize(14),
				s.FontWeight(s.Semibold),
			)
			ui.Text(func() string { return k.CloseGuardReason.Get() }).Style(
				s.FontSize(12),
				s.TextColor(s.Palette.TextMuted),
			)
			ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
				SecondaryButton(func() string { return k.T("wb.cancel", "Cancel") }, func() {
					k.CloseGuardOpen.Set(false)
				})
				DangerButton(func() string { return k.T("wb.force_close", "Force Close") }, func() {
					k.ConfirmForceClose()
				})
			})
		})
	})
}
