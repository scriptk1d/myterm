// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file layout.go
 * @brief Root workbench window mount, global keyboard shortcut bindings, and status bar.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"time"

	terminal "myterm/pkg/vtterm"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	command "github.com/scriptk1d/nothing/palette"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/transfer"
)

// RenderRootView mounts myterm's 5-zone dockable + floating sub-window multi-protocol workbench
// with sharp 0px square outer corners, multi-language reactive UI, multi-hop tunnel chain studio, host/container monitor, and unclamped modals.
func RenderRootView(app *AppState) {
	ui.Effect(func() { app.SyncWebShareTargetFromUI(true) })
	ctx := ui.Current()
	app.BindUIContext(ctx)
	app.EnsureHostOSClipboardWatcher()

	ctx.SetMenuPresentation(ui.PopoverMenus)

	ui.Effect(func() {
		ctx.SetTheme(app.UITheme.Get())
	})
	ui.Effect(func() {
		ctx.SetZoom(app.CurrentUIZoomFactor())
	})

	// Global keyboard shortcuts (guard Ctrl+K when a blocking modal or lockscreen is active)
	ui.Shortcut(ui.Cmd, ui.KeyK, func() {
		if app.ScreenLocked.Peek() || app.NewConnOpen.Peek() ||
			(app.Settings != nil && app.Settings.DialogOpen.Peek()) ||
			(app.SudoUI != nil && app.SudoUI.Open.Peek()) ||
			app.ConfirmDialogOpenPeek() ||
			(app.HasKeyringState() && app.KeyringState().Open.Peek()) {
			return
		}
		app.CommandPalette.Open.Set(true)
	})
	ui.Shortcut(ui.Cmd, ui.KeyComma, func() { app.OpenSettingsDialog("general") })
	ui.Shortcut(ui.Cmd, ui.KeyN, func() {
		if app.HasAnyConnectionDrivers() {
			app.OpenNewConnectionDialog()
		}
	})
	ui.Shortcut(ui.Ctrl|ui.Alt, ui.KeyEnter, func() { app.ToggleRemoteFullscreen() })
	ui.Shortcut(ui.Cmd|ui.Alt, ui.KeyEnter, func() { app.ToggleRemoteFullscreen() })
	ui.Shortcut(ui.Ctrl|ui.Alt, ui.KeyB, func() {
		if app.ZoneHasPanelsPeek(ZoneRightTop) || app.ZoneHasPanelsPeek(ZoneRightBottom) {
			app.ToggleRightSidebar()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Alt, ui.KeyB, func() {
		if app.ZoneHasPanelsPeek(ZoneRightTop) || app.ZoneHasPanelsPeek(ZoneRightBottom) {
			app.ToggleRightSidebar()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyR, func() {
		if app.HasFeature(FeatTunnels) {
			app.RelayDraft.StudioTab.Set("chain")
			app.RelayDialogOpen.Set(true)
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyT, func() {
		if app.HasFeature(FeatTerm) {
			app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyB, func() {
		if app.ZoneHasPanelsPeek(ZoneLeftTop) || app.ZoneHasPanelsPeek(ZoneLeftBottom) {
			app.FocusMode.Set(false)
			app.LeftDockOpen.Update(func(v bool) bool { return !v })
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyJ, func() {
		if !app.ZoneHasPanels(ZoneBottom) {
			if app.IsPanelModuleEnabled(PanelQuickBar) {
				app.MovePanelToZone(PanelQuickBar, ZoneBottom)
			}
			return
		}
		app.FocusMode.Set(false)
		app.BottomDockOpen.Update(func(v bool) bool { return !v })
	})
	ui.Shortcut(ui.Cmd, ui.KeyW, func() {
		if id := app.ActiveTabID.Peek(); id != "" {
			app.CloseTab(id)
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyF, func() {
		if tab := app.ActiveTab(); tab != nil {
			if tab.Kind == TabKindEditor || tab.CapabilitiesPeek().AllowFind {
				tab.FindBarOpen.Update(func(v bool) bool { return !v })
			}
		}
	})
	ui.Shortcut(ui.Ctrl|ui.Shift, ui.KeyK, func() {
		if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt) {
			app.ToggleKeywordHighlight()
		}
	})
	if prof := app.ModularProfilePtr(); prof != nil {
		for _, ccItem := range prof.CustomCommands {
			cc := ccItem
			if cc.ShortcutKey != 0 && cc.Run != nil {
				ui.Shortcut(cc.ShortcutMod, cc.ShortcutKey, cc.Run)
			}
		}
	}
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyM, func() {
		if tab := app.ActiveTab(); tab != nil && tab.Kind == TabKindSession && tab.CapabilitiesPeek().AllowLocalBar {
			tab.LocalComposerOn.Update(func(v bool) bool { return !v })
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyS, func() {
		if tab := app.ActiveTab(); tab != nil && tab.Kind == TabKindEditor {
			app.SaveEditorTab(tab)
		} else {
			_ = app.SaveVault()
		}
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyL, func() {
		app.LockWorkspaceNow()
	})
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyZ, func() {
		app.ToggleSplitPaneZoom(app.ActiveTab())
	})
	ui.Shortcut(ui.Cmd, ui.KeyEqual, func() { app.StepUIZoom(1) })
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyEqual, func() { app.StepUIZoom(1) })
	ui.Shortcut(ui.Cmd, ui.KeyMinus, func() { app.StepUIZoom(-1) })
	ui.Shortcut(ui.Cmd, ui.Key0, func() { app.ResetUIZoom() })

	// Drag-to-Snap Auto-Collapse for outer Left, Right, and Bottom docks when dragged down to a small width/height!
	ui.Effect(func() {
		w := app.LeftSidebarWidth.Get()
		if app.LeftDockOpen.Peek() && w > 0 && w <= 110 {
			app.LeftSidebarWidth.Set(284)
			app.LeftDockOpen.Set(false)
			_ = app.SaveVault()
		}
	})
	ui.Effect(func() {
		w := app.RightSidebarWidth.Get()
		if app.RightDockOpen.Peek() && w > 0 && w <= 115 {
			app.RightSidebarWidth.Set(296)
			app.RightDockOpen.Set(false)
			_ = app.SaveVault()
		}
	})
	ui.Effect(func() {
		dipW := ctx.Size().Get().Width
		if dipW > 0 && dipW < 920 {
			maxL := max(float32(185), dipW*0.28)
			if app.LeftSidebarWidth != nil && app.LeftSidebarWidth.Peek() > maxL {
				app.LeftSidebarWidth.Set(maxL)
			}
			maxR := max(float32(180), dipW*0.32)
			if app.RightSidebarWidth != nil && app.RightSidebarWidth.Peek() > maxR {
				app.RightSidebarWidth.Set(maxR)
			}
		}
	})
	ui.Effect(func() {
		h := app.BottomDockHeight.Get()
		if app.BottomDockOpen.Peek() && h > 0 && h <= 72 {
			app.BottomDockHeight.Set(205)
			app.BottomDockOpen.Set(false)
			_ = app.SaveVault()
		}
	})

	root := ui.Themed(app.UITheme).OnKey(func(ke ui.KeyEvent) bool {
		if app.NewConnOpen.Peek() || app.RelayDialogOpen.Peek() || app.ScreenLocked.Peek() || app.CommandPalette.Open.Peek() ||
			(app.CloseGuardUI != nil && app.CloseGuardUI.Open.Peek()) {
			return false
		}
		if app.BMDialog != nil && (app.BMDialog.FolderModalOpen.Peek() || app.BMDialog.EditBMOpen.Peek()) {
			return false
		}
		if app.SnippetDialog != nil && (app.SnippetDialog.FolderModalOpen.Peek() || app.SnippetDialog.EditOpen.Peek() || app.SnippetDialog.VarPromptOpen.Peek() || app.SnippetDialog.EditSendOpen.Peek()) {
			return false
		}
		if curTab := app.ActiveTab(); curTab != nil && curTab.OpsState != nil && curTab.OpsState.TarModalOpen.Peek() {
			return false
		}
		if app.Settings != nil && (app.Settings.DialogOpen.Peek() || app.Settings.PasteGuardOpen.Peek()) {
			return false
		}
		if app.SSHKeyMgr != nil && app.SSHKeyMgr.Open.Peek() {
			return false
		}
		if (app.XferUI != nil && app.XferUI.Open.Peek()) ||
			(app.HostKeyUI != nil && (app.HostKeyUI.AlertOpen.Peek() || app.HostKeyUI.ManagerOpen.Peek())) ||
			(app.ProfilesUI != nil && app.ProfilesUI.Open.Peek()) ||
			(app.ExpectUI != nil && app.ExpectUI.Open.Peek()) ||
			(app.TabRenameUI != nil && app.TabRenameUI.Open.Peek()) ||
			(app.FilerModal != nil && (app.FilerModal.RenameOpen.Peek() || app.FilerModal.ChmodOpen.Peek())) ||
			(app.ProcMan != nil && app.ProcMan.Open.Peek()) ||
			(app.NotesUI != nil && app.NotesUI.Open.Peek()) ||
			(app.SSHAuthUI != nil && app.SSHAuthUI.Open.Peek()) ||
			(app.FilerAdv != nil && (app.FilerAdv.SearchOpen.Peek() || app.FilerAdv.SyncOpen.Peek() || app.FilerAdv.SymlinkOpen.Peek())) ||
			(app.CastUI != nil && app.CastUI.PlayerOpen.Peek()) ||
			(app.ThemeKeyUI != nil && app.ThemeKeyUI.Open.Peek()) ||
			(app.CmdBlocksUI != nil && app.CmdBlocksUI.Open.Peek()) ||
			(app.BatchUI != nil && app.BatchUI.Open.Peek()) ||
			(app.MigrationUI != nil && app.MigrationUI.Open.Peek()) ||
			(app.DiffUI != nil && app.DiffUI.Open.Peek()) ||
			(app.PathDiagUI != nil && app.PathDiagUI.Open.Peek()) ||
			(app.PlaybookUI != nil && app.PlaybookUI.Open.Peek()) ||
			(app.CronEditUI != nil && app.CronEditUI.Open.Peek()) ||
			(app.S3UI != nil && app.S3UI.Open.Peek()) ||
			(app.SudoUI != nil && app.SudoUI.Open.Peek()) ||
			(app.WinUACUI != nil && app.WinUACUI.Open.Peek()) ||
			(app.RsyncUI != nil && app.RsyncUI.Open.Peek()) ||
			(app.TmuxUI != nil && app.TmuxUI.Open.Peek()) ||
			app.IsKeyringOpenPeek() ||
			app.IsQuickCryptoOpenPeek() ||
			isV220SSHCfgTabOpenPeek(app) {
			return false
		}
		if (app.FilePicker != nil && app.FilePicker.Open.Peek()) ||
			(app.SnippetIO != nil && app.SnippetIO.Open.Peek()) ||
			(app.HexReplayModal != nil && app.HexReplayModal.Open.Peek()) ||
			(app.PopupEditor != nil && app.PopupEditor.Open.Peek()) {
			return false
		}
		if ke.Mods == 0 && ke.Key == ui.KeyEnter && ctx.FocusTakesText() {
			return false
		}
		if (ke.Mods == (ui.Ctrl|ui.Shift) || ke.Mods == (ui.Cmd|ui.Shift)) && ke.Key == ui.KeyC {
			if app.CopyActiveSelectionShortcut() {
				return true
			}
		}
		return app.HandleWorkbenchHotkey(app.ActiveTab(), ke.Mods, ke.Key)
	}).OnScroll(func(se ui.ScrollEvent) bool {
		if (se.Mods&ui.Ctrl != 0 || se.Mods&ui.Cmd != 0) && se.DY != 0 {
			if se.DY < 0 {
				app.StepUIZoom(1)
			} else {
				app.StepUIZoom(-1)
			}
			return true
		}
		return false
	})
	ui.Effect(func() {
		root.Lang(app.Locale.Get())
	})
	root.Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Dynamic(func() {
			if app.ScreenLocked.Get() {
				RenderWorkspaceLockScreen(app)
				return
			}

			ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.Radius(0)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.Radius(0)).Children(func() {
					mountCommandPalette(app)
					if app.HasAnyConnectionDrivers() {
						RenderNewConnectionDialog(app)
						RenderExplorerFolderAndRenameDialogs(app)
					}
					if app.HasFeature(FeatQuickCmd) {
						RenderSnippetManagerDialogs(app)
						RenderSnippetImportExportAndSubModal(app)
					}
					if app.HasFeature(FeatOpsMon) {
						RenderContainerTarAndActionModal(app)
						RenderProcessManagerDialog(app)
						RenderCrontabEditorModal(app)
						RenderTmuxManagerDialog(app)
					}
					if app.HasFeature(FeatTunnels) {
						RenderTunnelChainDialog(app)
					}
					RenderSettingsDialog(app)
					RenderAboutDialog(app)
					RenderUpdaterModals(app)
					RenderCloseGuardDialog(app)
					RenderWindowsUACElevationDialog(app)
					if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) {
						RenderPasteGuardDialog(app)
						RenderCommandBlocksDialog(app)
					}
					if app.HasFeature(FeatSerialPkt) {
						RenderHexEditReplayModal(app)
					}
					if app.HasFeature(FeatRemote) || app.HasFeature(FeatKeePass) {
						RenderSSHKeyManagerDialog(app)
						RenderKnownHostsManagerDialog(app)
						ui.Show(func() bool {
							_ = app.lazyStudiosRev.Get()
							return hasV220Aux(app)
						}, func() {
							RenderSSHConfigCenterTabDialog(app)
						})
					}
					if app.HasFeature(FeatRemote) {
						RenderHostKeyAlertDialog(app)
						RenderSSHAuthPromptDialog(app)
						RenderRsyncDialog(app)
					}
					if app.HasFeature(FeatMyDesk) {
						RenderMyDeskRelayManagerModal(app)
						RenderMyDeskIncomingApprovalModal(app)
					}
					if app.HasFeature(FeatNetTopo) || app.HasFeature(FeatSerialPkt) {
						SyncNetDiagTabLifecycle(app)
					}
					if app.HasFeature(FeatNetTopo) {
						RenderPathDiagDialog(app)
					}
					if app.HasFeature(FeatFiler) || app.HasFeature(FeatRemote) || app.HasFeature(FeatS3Cloud) || app.HasFeature(FeatMyDesk) {
						RenderTransferQueueDialog(app)
						RenderFileConflictModal(app)
					}
					RenderWorkspaceProfilesDialog(app)
					RenderTabRenameDialog(app)
					if app.HasFeature(FeatFiler) {
						RenderFilerRenameAndChmodModals(app)
						RenderFilerPropertiesModal(app)
						RenderFilerAdvancedModals(app)
					}
					if app.HasFeature(FeatEditor) {
						RenderSessionNotesDialog(app)
					}
					if app.HasFeature(FeatEditor) || app.HasFeature(FeatFiler) {
						RenderSideBySideDiffDialog(app)
					}
					if app.HasFeature(FeatAutomation) {
						RenderExpectRulesDialog(app)
						RenderAsciicastPlayerDialog(app)
						RenderClusterBatchRunnerDialog(app)
						RenderSessionMigrationDialog(app)
						RenderPlaybookStudioDialog(app)
					}
					RenderCustomThemesAndShortcutsDialog(app)
					if app.HasFeature(FeatS3Cloud) {
						RenderS3ManagerDialog(app)
					}
					if app.HasFeature(FeatWireGuard) {
						RenderWireGuardStudioModal(app)
						RenderWintunProvisionDialog(app)
						RenderLinuxTunAuthDialog(app)
					}
					if app.HasFeature(FeatKeePass) {
						ui.Show(func() bool {
							_ = app.lazyStudiosRev.Get()
							return app.HasKeyringState()
						}, func() {
							RenderKeyringStudioDialog(app)
						})
					}
					if app.HasFeature(FeatCryptoLab) {
						RenderCryptoLabStudioDialog(app)
					}
					if app.HasFeature(FeatKVM) {
						ui.Show(func() bool {
							_ = app.lazyStudiosRev.Get()
							return app.HasKVMAux()
						}, func() {
							RenderKVMModals(app)
						})
					}
					if app.HasFeature(FeatADB) {
						RenderADBDeviceDiscoveryModal(app)
					}
					if app.HasFeature(FeatHDC) {
						RenderHDCDeviceDiscoveryModal(app)
					}
					RenderVisualFilePickerModal(app)
					RenderSudoPromptDialog(app)
					RenderWorkbenchConfirmDialog(app)
					RenderToastOverlay(app)
					RenderPopupTextEditorModal(app)

					ui.Show(func() bool { return !app.CompactHeaderMode.Get() && !app.RemoteFullscreen.Get() }, func() {
						RenderCustomTitleMenuBar(app)
					})

					leftCollapsed := func() bool {
						if app.FocusMode.Get() || app.RemoteFullscreen.Get() {
							return true
						}
						if app.DraggingPanel.Get() != "" {
							return false
						}
						hasPanels := app.ZoneHasPanels(ZoneLeftTop) || app.ZoneHasPanels(ZoneLeftBottom)
						return !app.LeftDockOpen.Get() || !hasPanels
					}

					rightCollapsed := func() bool {
						if app.FocusMode.Get() || app.RemoteFullscreen.Get() {
							return true
						}
						if app.DraggingPanel.Get() != "" {
							return false
						}
						hasPanels := app.ZoneHasPanels(ZoneRightTop) || app.ZoneHasPanels(ZoneRightBottom)
						return !app.RightDockOpen.Get() || !hasPanels
					}

					bottomCollapsed := func() bool {
						if app.FocusMode.Get() || app.RemoteFullscreen.Get() {
							return true
						}
						if app.DraggingPanel.Get() != "" {
							return false
						}
						return !app.BottomDockOpen.Get() || !app.ZoneHasPanels(ZoneBottom)
					}

					ui.Split(app.LeftSidebarWidth,
						func() {
							RenderVerticalDualZone(app, ZoneLeftTop, ZoneLeftBottom, app.LeftFilerSplitPct)
						},
						func() {
							ui.Split(app.RightSidebarWidth,
								func() {
									ui.SplitVertical(app.BottomDockHeight,
										func() {
											ui.Column().
												Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
												Children(func() {
													RenderCenterWorkspace(app)
												})
										},
										func() {
											RenderDockZone(app, ZoneBottom)
										},
									).Second().
										Collapsed(bottomCollapsed).
										Limits(ui.SplitLimits{FirstMin: 160, SecondMin: 0, SecondMax: 440}).
										Reset(205).
										Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
								},
								func() {
									RenderVerticalDualZone(app, ZoneRightTop, ZoneRightBottom, app.RightVertSplitPct)
								},
							).Second().
								Collapsed(rightCollapsed).
								Limits(ui.SplitLimits{FirstMin: 200, SecondMin: 0, SecondMax: 500}).
								Reset(296).
								Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
						},
					).Collapsed(leftCollapsed).
						Limits(ui.SplitLimits{FirstMin: 0, FirstMax: 480, SecondMin: 360}).
						Reset(284).
						Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))

					ui.Show(func() bool { return !app.RemoteFullscreen.Get() }, func() {
						renderStatusBar(app)
					})
				})

				RenderRemoteFullscreenHUD(app)
			})
		})
	})
}

func renderStatusBar(app *AppState) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(24),
		s.Radius(0),
		s.Padding(0, 8),
		s.Gap(8),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		if app.HasAnyEnabledPanels() {
			ui.Dynamic(func() {
				lbl := app.T("status.panels")
				ui.ButtonBase().
					Label("Panels").
					Tooltip(lbl).
					PopoverMenuButton(func(m *ui.Menu) {
						PopulatePanelsMenu(m, app)
					}).
					Style(
						s.Height(20),
						s.Padding(0, 5),
						s.Gap(4),
						s.Align(s.Center),
						s.Radius(3),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Icon(IconDockMove).Style(s.Width(11), s.Height(11))
						ui.Text(lbl).Style(s.FontSize(10.5))
					})
			})
		}

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			tab := app.ActiveTab()
			if tab != nil {
				ui.Text(func() string {
					return CompactEndpoint(tab.Subtitle.Get()) + " [" + app.LocalizedSessionState(tab.StateText.Get()) + "]"
				}).Style(
					s.Font("monospace"),
					s.FontSize(10.5),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.MaxWidth(320),
				)
			}
		})

		ui.Text(app.StatusBanner).Style(
			s.FontSize(10.5),
			s.TextColor(s.Palette.TextMuted),
			s.SingleLine(true),
			s.Shrink(1),
			s.MinWidth(0),
			s.Ellipsis("…"),
		)

		ui.Spacer()

		// Persistent Live File Transfer Visual Progress Bar + Transfer Queue & Auto-Sync badges
		RenderGlobalStatusBarTransferProgress(app)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			activeXfers := app.ActiveTransferCount()
			if activeXfers > 0 {
				GhostPillButton(
					fmt.Sprintf("⇅ %s: %d", app.T("xfer.status_pill"), activeXfers),
					app.TP("menu.xfer_queue"),
					true,
					func() { app.OpenTransferQueueDialog("tasks") },
				)
			}
			if app.XferUI != nil {
				wCount := len(app.XferUI.Watches.Get())
				if wCount > 0 {
					GhostPillButton(
						fmt.Sprintf("%s: %d", app.T("xfer.watch_pill"), wCount),
						app.TP("xfer.tab_watches"),
						true,
						func() { app.OpenTransferQueueDialog("watches") },
					)
				}
			}
		})

		// Hideable Live Active Toolkit Service Status Pills (moved from top title bar to bottom status bar!)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			showServices := true
			if app.Settings != nil && app.Settings.ShowStatusBarServices != nil {
				showServices = app.Settings.ShowStatusBarServices.Get()
			}
			if !showServices {
				return
			}

			type activeSvcPill struct {
				label     string
				tip       string
				sectionID string
			}
			var pills []activeSvcPill

			if app.WebShareUI != nil && app.WebShareUI.Running.Get() {
				pills = append(pills, activeSvcPill{app.T("header.sharing_live"), app.TP("webshare.title"), "webshare"})
			}
			if app.HTTPFileShareUI != nil && app.HTTPFileShareUI.Running.Get() {
				pills = append(pills, activeSvcPill{app.T("header.fileshare_live"), app.TP("fileshare.title"), "fileshare"})
			}
			if app.MyDeskUI != nil && (app.MyDeskUI.Running.Get() || app.MyDeskUI.WinServiceRunning.Get()) {
				pills = append(pills, activeSvcPill{app.T("status.mydesk_live"), app.TP("mydesk.title"), "mydesk"})
			}
			if app.MyDeskUI != nil && app.MyDeskUI.HubRunning.Get() {
				pills = append(pills, activeSvcPill{app.T("status.relayhub_live"), app.TP("toolkit.hub_title"), "mydesk_hub"})
			}
			if app.CFTunnelUI != nil && (len(app.CFTunnelUI.Tunnels.Get()) > 0 || len(app.CFTunnelUI.AccessItems.Get()) > 0) {
				pills = append(pills, activeSvcPill{app.T("status.cftunnel_live"), app.TP("cftunnel.title"), "cftunnel"})
			}
			if app.PortTunnelUI != nil && len(app.PortTunnelUI.Snapshots.Get()) > 0 {
				pills = append(pills, activeSvcPill{app.T("status.ptun_live"), app.TP("ptun.title"), "port_tunnel"})
			}

			activeRelays := 0
			for _, sp := range app.RelaySnapshots.Get() {
				if sp.State == relay.StateRunning || sp.State == relay.StateConnecting {
					activeRelays++
				}
			}
			if app.ChainSnapshots != nil {
				for _, cs := range app.ChainSnapshots.Get() {
					if cs.State == relay.StateRunning || cs.State == relay.StateConnecting {
						activeRelays++
					}
				}
			}
			activeRelays += len(app.TabBridgeSnaps.Get())
			if activeRelays > 0 {
				pills = append(pills, activeSvcPill{
					fmt.Sprintf("⇄ %s: %d", app.T("header.tunnels"), activeRelays),
					app.TP("menu.tunnel_chain"),
					"relay_chain",
				})
			}
			if app.ExperimentalEnabled() {
				if app.TFTPRunning != nil && app.TFTPRunning.Get() {
					pills = append(pills, activeSvcPill{app.T("status.tftp_live"), app.TP("tunnels.tftp_title"), "tftp"})
				}
				if app.VNCServiceUI != nil && app.VNCServiceUI.Running.Get() {
					pills = append(pills, activeSvcPill{app.T("status.vnc_live"), app.TP("vncsrv.title"), "vncsrv"})
				}
			}

			if len(pills) == 0 {
				return
			}

			hideBarServices := func() {
				if app.Settings != nil && app.Settings.ShowStatusBarServices != nil {
					app.Settings.ShowStatusBarServices.Set(false)
					_ = app.SaveVault()
				}
			}

			ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
				for _, item := range pills {
					pl := item
					openSec := func() {
						app.SetToolkitSectionExpanded(pl.sectionID, true)
						app.RevealPanel(PanelTunnels)
					}
					ui.Box().
						ContextMenu(func(m *ui.Menu) {
							m.Item(pl.tip).OnClick(openSec)
							m.Separator()
							m.Item(app.TP("status.hide_services")).OnClick(hideBarServices)
						}).
						Children(func() {
							GhostPillButton(pl.label, pl.tip, true, openSec)
						})
				}
				ui.ButtonBase().
					Label(app.TP("status.hide_services")).
					Tooltip(app.TP("status.hide_services")).
					OnClick(hideBarServices).
					Style(
						s.Width(17),
						s.Height(17),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(3),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(IconEyeOff).Style(s.Width(10.5), s.Height(10.5))
					})
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			tab := app.ActiveTab()
			if tab == nil || tab.Kind != TabKindSession {
				return
			}
			caps := tab.Capabilities()

			if tab.Disconnected.Get() {
				GhostPillButton(app.T("session.reconnect_btn"), app.TP("menu.reconnect"), true, func() {
					app.ReconnectTab(tab)
				})
			}
			if app.HasFeature(FeatEditor) {
				hasNotes := app.HasNotesForTab(tab)
				GhostIconTextPillButton(IconNote, app.T("notes.pill"), app.TP("menu.session_notes"), hasNotes, func() {
					app.OpenSessionNotesForTab(tab)
				})
			}
			if caps.AllowHostInfo && app.HasFeature(FeatOpsMon) {
				GhostIconTextPillButton(IconCpu, app.T("proc.tab_ps"), app.TP("menu.proc_manager"), false, func() {
					app.OpenProcessManagerDialog(tab)
				})
			}

			// Compact SSH X11 / Wayland active display forwarding status pill (hidden when disabled!)
			if caps.AllowGUIForward {
				if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
					gst := sshSess.GUIForwardStatus()
					if gst.X11Enabled || gst.WaylandEnabled {
						var modes []string
						if gst.X11Enabled {
							modes = append(modes, "X11")
						}
						if gst.WaylandEnabled {
							modes = append(modes, "Wayland")
						}
						lbl := "GUI: " + strings.Join(modes, "+")
						GhostPillButton(lbl, app.TP("gui.title"), true, func() {
							app.RevealPanel(PanelTunnels)
						})
					}
				}
			}

			if caps.AllowVT {
				ui.Dynamic(func() {
					on := app.IsLiveTypingSuggestionsEnabled()
					lbl := app.T("status.hints_off")
					if on {
						lbl = app.T("status.hints_on")
					}
					GhostPillButton(lbl, app.TP("menu.live_typing_hints")+" (Ctrl+Shift+H)", on, func() {
						app.ToggleLiveTypingSuggestions()
					})
				})
			}



			if app.HasFeature(FeatOpsMon) && tab.Kind == TabKindSession && (tab.IsLocalTerm || ExtractURIScheme(tab.RawURI) == "ssh") && ResolveTabTargetOS(tab) != "windows" {
				GhostPillButton(app.T("tmux.toolbar_btn"), app.TP("tmux.menu"), false, func() {
					app.OpenTmuxManagerModal(tab)
				})
			}
			if app.HasFeature(FeatRemote) && tab.Kind == TabKindSession && !tab.IsLocalTerm && ExtractURIScheme(tab.RawURI) == "ssh" {
				GhostPillButton(app.T("rsync.toolbar_btn"), app.TP("rsync.menu"), false, func() {
					app.OpenRsyncModal(tab)
				})
			}
			if app.HasFeature(FeatNetTopo) && tab.Kind == TabKindSession && !tab.IsLocalTerm && ExtractURIScheme(tab.RawURI) == "ssh" {
				GhostPillButton(app.T("topo.tab_title"), app.TP("topo.tab_title"), false, func() {
					app.OpenRemoteHostTopology(tab)
				})
			}
			if (app.HasFeature(FeatNetTopo) || app.HasFeature(FeatSerialPkt)) && tab.Kind == TabKindSession && (tab.IsLocalTerm || ExtractURIScheme(tab.RawURI) == "ssh") {
				GhostPillButton(app.T("netdiag.toolbar_btn"), app.TP("menu.remote_tcpdump"), false, func() {
					app.OpenRemoteTcpdumpDialog(tab)
				})
			}

			if caps.AllowLocalBar {
				ui.Dynamic(func() {
					localOn := tab.LocalComposerOn.Get()
					lbl := app.T("status.remote_mode")
					if localOn {
						lbl = app.T("status.local_mode")
					}
					GhostPillButton(lbl, app.TP("menu.local_composer"), localOn, func() {
						tab.LocalComposerOn.Update(func(v bool) bool { return !v })
					})
				})
			}

			if caps.AllowSyncInput {
				ui.Dynamic(func() {
					ch := tab.SyncChannel.Get()
					lbl := app.T("status.sync_off")
					if ch > 0 {
						lbl = fmt.Sprintf("%s%d", app.T("status.sync_ch"), ch)
					}
					GhostPillButton(lbl, "Sync Input", ch > 0, func() {
						tab.SyncChannel.Set((tab.SyncChannel.Peek() + 1) % 5)
					})
				})
			}

			if caps.AllowXYModem && tab.ProtoSess != nil {
				ui.ButtonBase().
					Label("X/YModem").
					Tooltip("XModem / YModem (UART / Serial)").
					PopoverMenuButton(func(m *ui.Menu) {
						for _, v := range []transfer.XYVariant{transfer.VariantYModem, transfer.VariantXModem1K, transfer.VariantXModem} {
							variant := v
							m.Item("Send via " + strings.ToUpper(string(variant)) + "…").OnClick(func() {
								tab.XYVariant.Set(string(variant))
								app.StartXYModemSendDialog(tab)
							})
						}
					}).
					Style(
						s.Height(20),
						s.Padding(0, 6),
						s.Align(s.Center),
						s.Radius(3),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Text("X/YModem").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					})
			}

			if caps.AllowDiskLog {
				ui.Dynamic(func() {
					rec := tab.LoggingActive.Get()
					lbl := "Log"
					if rec {
						lbl = "● REC"
					}
					GhostPillButton(lbl, "Record RX/TX stream to disk", rec, func() {
						app.ToggleSessionDiskLog(tab)
					})
				})
			}
		})

		RenderStatusBarToastHistoryPill(app)

		ui.ButtonBase().
			Label("UI Zoom Multiplier").
			Tooltip(app.TP("zoom.tooltip")).
			PopoverMenuButton(func(m *ui.Menu) {
				app.PopulateUIZoomMenu(m)
			}).
			Style(
				s.Height(20),
				s.Padding(0, 6),
				s.Gap(3),
				s.Align(s.Center),
				s.Radius(3),
				s.TextColor(s.Palette.TextMuted),
				s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Text(func() string {
					return FormatUIZoomBadge(app.UIZoomPct())
				}).Style(s.Font("monospace"), s.FontSize(10.5))
			})

		ui.ButtonBase().
			Label("Language Picker").
			Tooltip(func() string { return app.T("layout.lang_switch_tip") }).
			PopoverMenuButton(func(m *ui.Menu) {
				PopulateLanguageMenu(m, app)
			}).
			Style(
				s.Height(20),
				s.Padding(0, 6),
				s.Gap(4),
				s.Align(s.Center),
				s.Radius(3),
				s.TextColor(s.Palette.TextMuted),
				s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Icon(IconGlobe).Style(s.Width(10.5), s.Height(10.5))
				ui.Text(func() string {
					return LanguageShortBadge(app.Locale.Get())
				}).Style(s.FontSize(10.5))
			})

		ui.ButtonBase().
			Label("Theme Picker").
			Tooltip(func() string { return app.T("layout.theme_switch_tip") }).
			PopoverMenuButton(func(m *ui.Menu) {
				cur := app.TerminalThemeName.Peek()
				for _, th := range FeaturedThemes() {
					name := th
					m.Item(name).
						Checked(cur == name).
						OnClick(func() { app.ApplyBuiltinTheme(name) })
				}
				m.Separator()
				m.Item(app.TP("menu.browse_themes")).OnClick(func() {
					app.CommandPalette.Query.Set("Theme: ")
					app.CommandPalette.Open.Set(true)
				})
			}).
			Style(
				s.Height(20),
				s.Padding(0, 6),
				s.Align(s.Center),
				s.Radius(3),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Text(func() string {
					return app.TerminalThemeName.Get()
				}).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
			})

		if prof := app.ModularProfilePtr(); prof != nil && len(prof.CustomStatusItems) > 0 {
			ui.Dynamic(func() {
				for _, csItem := range prof.CustomStatusItems {
					cs := csItem
					if cs.Text == nil {
						continue
					}
					txt := strings.TrimSpace(cs.Text())
					if txt == "" {
						continue
					}
					if cs.OnClick != nil {
						GhostPillButton(txt, cs.ModuleID, false, cs.OnClick)
					} else {
						ui.Text(txt).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					}
				}
			})
		}

		ui.Text(time.Now().Format("15:04")).
			Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))


		ui.Dynamic(func() {
			enc := app.VaultEncrypted.Get()
			shieldCol := s.Palette.Warning
			shieldText := app.T("status.vault_unencrypted")
			if enc {
				shieldCol = s.Palette.Success
				shieldText = app.T("status.vault_encrypted")
			}
			ui.ButtonBase().
				Label("Vault Security Shield").
				Tooltip(app.TP("menu.settings")+" (Cmd+,)").
				OnClick(func() {
					app.OpenSettingsDialog("security")
				}).
				Style(
					s.Height(20),
					s.Padding(0, 6),
					s.Gap(4),
					s.Align(s.Center),
					s.Radius(3),
					s.TextColor(shieldCol),
					s.Hover(s.Background(s.Palette.SurfaceHover)),
					s.Cursor(s.CursorPointer),
				).
				Children(func() {
					ui.Icon(IconShield).Style(s.Width(10.5), s.Height(10.5))
					ui.Text(shieldText).Style(s.FontSize(10.5), s.FontWeight(s.Semibold))
				})
		})

		ui.ButtonBase().
			Label("Lock Screen").
			Tooltip(app.TP("menu.lock_screen")).
			OnClick(func() {
				app.LockWorkspaceNow()
			}).
			Style(
				s.Height(20),
				s.Padding(0, 6),
				s.Gap(4),
				s.Align(s.Center),
				s.Radius(3),
				s.TextColor(s.Palette.Accent),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Icon(IconLock).Style(s.Width(10.5), s.Height(10.5))
				ui.Text(func() string { return app.T("status.lock") }).
					Style(s.FontSize(10.5), s.FontWeight(s.Semibold))
			})
	})
}

func mountCommandPalette(app *AppState) {
	commandsFn := func() []command.Entry {
		if !app.CommandPalette.Open.Get() {
			return nil
		}
		allBuiltinThemes := terminal.BuiltinThemes()
		if len(allBuiltinThemes) == 0 {
			allBuiltinThemes = FeaturedThemes()
		}
		_ = app.Locale.Get()
		exp := app.ExperimentalEnabled()
		connDetail := "SSH (X11/Wayland), Local Serial/UART, Telnet, SFTP/FTP, RDP/VNC, Raw TCP/UDP"
		connKw := "connect ssh sftp ftp tftp serial telnet rdp vnc tcp udp 新建 连接"
		relayDetail := "SSH -L/-R/-D port forwarding & SOCKS5/HTTP multi-hop proxy chains"
		relayKw := "proxy socks5 http chain hop tunnel forward tcp 转发 隧道 代理 跳板"
		if exp {
			connDetail = "SSH (X11/Wayland), Local/Remote Serial, Telnet, SFTP/FTP, RDP/VNC, Raw TCP/UDP"
			connKw = "connect ssh sftp ftp tftp serial telnet rdp vnc tcp udp 新建 连接"
			relayDetail = "SOCKS5/HTTP proxy, multi-node load-balanced port forwarder, multi-hop chains & cross-protocol bridges"
			relayKw = "proxy socks5 http chain hop relay bridge tunnel forward tcp udp serial 转发 隧道 代理 跳板 桥接"
		}
		items := []command.Entry{
			{
				ID:       "settings.open",
				Title:    app.T("menu.settings"),
				Detail:   "Preferences, Terminal Typography, AES-256-GCM Data Protection, DLP Redaction & Backups",
				Keywords: "settings preferences security vault encryption dlp backup export 设置 数据 数据保护 加密 备份 脱敏",
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.KeyComma},
			},
			{
				ID:       "settings.experimental",
				Title:    app.T("settings.sec_experimental") + ": " + app.T("settings.exp_toggle"),
				Detail:   app.T("settings.exp_desc"),
				Keywords: "experimental features lab toggle 实验 扩展 功能 开关",
			},
			{
				ID:       "data.backup",
				Title:    app.T("settings.tab_data"),
				Detail:   "Export/Import .mytermvault backups, CSV/JSONL/HexDump captures, or shred vault",
				Keywords: "backup export import csv jsonl hexdump shred 数据 导出 备份 粉碎",
			},
			{
				ID:       "security.wipe_clipboard",
				Title:    app.T("settings.btn_wipe_clip"),
				Detail:   "Immediately clear copied credentials or tokens from system clipboard",
				Keywords: "clipboard wipe clear security 剪贴板 清空 安全",
			},
			{
				ID:       "session.reconnect",
				Title:    app.T("menu.reconnect"),
				Detail:   "Reconnect active session in-place preserving terminal scrollback (Enter when disconnected)",
				Keywords: "reconnect enter redial 重连 重新连接",
				Shortcut: command.Shortcut{Mods: ui.Alt, Key: ui.KeyR},
			},
			{
				ID:       "session.clone_target",
				Title:    app.T("menu.clone_target"),
				Detail:   "Open a new tab connected to the exact same target as the active session",
				Keywords: "clone duplicate target tab 复制 克隆 同目标 新建连接",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyD},
			},
			{
				ID:       "session.split_right",
				Title:    app.T("menu.split_right_target"),
				Detail:   "Split center workspace right and connect to current target",
				Keywords: "split right horizontal pane target 分屏 左右分屏 同目标",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyE},
			},
			{
				ID:       "session.split_down",
				Title:    app.T("menu.split_down_target"),
				Detail:   "Split center workspace down and connect to current target",
				Keywords: "split down vertical pane target 分屏 上下分屏 同目标",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyO},
			},
			{
				ID:       "session.new_window_target",
				Title:    app.T("menu.new_win_target"),
				Detail:   "Launch a new myterm window connected to the current target",
				Keywords: "new window target 独立窗口 新建窗口 同目标",
				Shortcut: command.Shortcut{Mods: ui.Alt | ui.Shift, Key: ui.KeyN},
			},
			{
				ID:       "history.toggle_live",
				Title:    app.T("menu.live_typing_hints"),
				Detail:   "Enable or disable real-time command history autocomplete while typing",
				Keywords: "history autocomplete live typing hints 历史提示 实时补全",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyH},
			},
			{
				ID:       "settings.shortcuts",
				Title:    app.T("settings.tab_shortcuts"),
				Detail:   "View all keyboard shortcuts",
				Keywords: "shortcuts hotkeys keybindings 快捷键",
			},
			{
				ID:       "conn.new",
				Title:    app.T("menu.new_conn"),
				Detail:   connDetail,
				Keywords: connKw,
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.KeyN},
			},
			{
				ID:       "host.monitor",
				Title:    app.T("menu.host_info"),
				Detail:   "Inspect connected SSH / Local Host CPU, Memory, Disk Space, and Network Interfaces",
				Keywords: "host info monitor cpu memory ram disk network ip ssh 主机 状态 磁盘 网络 内存",
			},
			{
				ID:       "filer.toggle_hidden",
				Title:    app.T("filer.show_hidden") + " / " + app.T("filer.hide_hidden"),
				Detail:   "Show or hide dotfiles (.*) in Local and Remote VFS File Browser",
				Keywords: "filer hidden dotfiles files 隐藏文件 文件浏览器",
			},
			{
				ID:       "history.clear",
				Title:    app.T("history.clear"),
				Detail:   "Clear saved command and packet autocomplete history",
				Keywords: "history autocomplete command clear 历史 命令 清空",
			},
			{
				ID:       "relay.tunnel",
				Title:    app.T("menu.tunnel_chain"),
				Detail:   relayDetail,
				Keywords: relayKw,
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyR},
			},
			{
				ID:       "shell.new",
				Title:    app.T("menu.new_shell"),
				Detail:   "Open GPU-accelerated local terminal tab",
				Keywords: "terminal zsh bash powershell pty 终端",
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.KeyT},
			},
			{
				ID:       "header.compact",
				Title:    app.T("menu.compact_header"),
				Detail:   "Merge top custom title/menu bar into a single menu icon inside the tab bar",
				Keywords: "menubar titlebar compact header merge 菜单栏",
			},
			{
				ID:       "layout.reset",
				Title:    app.T("menu.reset_layout"),
				Detail:   "Restore all floating and docked panels to default positions",
				Keywords: "dock panel float layout reset sidebar 面板 布局 悬浮",
			},
			{
				ID:       "view.focus",
				Title:    app.T("menu.focus_mode"),
				Detail:   "Collapse all side and bottom docks",
				Keywords: "zen fullscreen sidebar 专注",
			},
			{
				ID:       "view.localmode",
				Title:    app.T("menu.local_composer"),
				Detail:   "Show or hide bottom local line editor with command history & Sync Input broadcast",
				Keywords: "local mode remote composer broadcast 本地",
			},
			{
				ID:       "view.lock",
				Title:    app.T("menu.lock_screen"),
				Detail:   "Full-window privacy blackout lock screen",
				Keywords: "security password lock vault 锁定",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyL},
			},
			{
				ID:       "zoom.in",
				Title:    app.T("zoom.in"),
				Detail:   "Scale up entire myterm UI & terminal multiplier",
				Keywords: "zoom scale in larger dpi 缩放 放大 倍数",
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.KeyEqual},
			},
			{
				ID:       "zoom.out",
				Title:    app.T("zoom.out"),
				Detail:   "Scale down entire myterm UI & terminal multiplier",
				Keywords: "zoom scale out smaller dpi 缩放 缩小 倍数",
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.KeyMinus},
			},
			{
				ID:       "app.about",
				Title:    app.T("menu.about"),
				Detail:   "Author: scriptk1d · GitHub: github.com/scriptk1d · X: @scriptk1d · " + AppCopyright,
				Keywords: "about author copyright license version scriptk1d github x 关于 版权 作者 版本",
			},
			{
				ID:       "zoom.reset",
				Title:    app.T("zoom.reset"),
				Detail:   "Restore interface zoom scale to 1.0× (100%)",
				Keywords: "zoom reset 100 1.0x 缩放 重置 默认",
				Shortcut: command.Shortcut{Mods: ui.Cmd, Key: ui.Key0},
			},
		}

		for _, langOpt := range SupportedLanguages() {
			items = append(items, command.Entry{
				ID:       "lang:" + langOpt.Tag,
				Title:    app.TP("cmd.switch_lang_prefix") + langOpt.NativeName,
				Detail:   "Switch myterm UI language (" + langOpt.Tag + ")",
				Keywords: "language locale i18n 语言 中文 english japanese " + langOpt.NativeName + " " + langOpt.Tag,
			})
		}

		items = append(items,
			command.Entry{
				ID:       "ops.containers",
				Title:    app.T("menu.containers_vms"),
				Detail:   "Graphically manage Docker/Podman containers & KVM/PVE/VirtualBox VMs on connected server",
				Keywords: "docker podman container vm kvm virsh proxmox 容器 虚拟机",
			},
			command.Entry{
				ID:       "fileshare.toggle",
				Title:    app.T("menu.file_share"),
				Detail:   app.T("fileshare.desc"),
				Keywords: "http web file share upload download zip 文件 共享 上传 下载",
			},
			command.Entry{
				ID:       "terminal.selection_crypto",
				Title:    app.T("clab.quick_title"),
				Detail:   app.T("clab.quick_subtitle"),
				Keywords: "selection terminal crypto base64 hex jwt aes decode 选中 片段 加解密 编码",
				Shortcut: command.Shortcut{Mods: ui.Ctrl | ui.Alt, Key: ui.KeyC},
			},
			command.Entry{
				ID:       "tools.cryptolab",
				Title:    app.T("menu.cryptolab_studio"),
				Detail:   app.T("clab.subtitle"),
				Keywords: "cryptolab pipeline crypto aes chacha20 rsa ed25519 sha256 sha3 base64 hex jwt kdf argon2 密码学 加密 解密 编码 解码 哈希",
			},
			command.Entry{
				ID:       "tools.keyring",
				Title:    app.T("menu.keyring_studio"),
				Detail:   app.T("sshcenter.subtitle"),
				Keywords: "keyring keepass kdbx password generator passphrase ssh key totp credential 密钥环 密码库 凭证 生成器",
			},
			command.Entry{
				ID:       "ssh.key_manager",
				Title:    app.T("menu.ssh_key_mgr"),
				Detail:   app.T("sshkey.subtitle"),
				Keywords: "ssh key keygen ed25519 rsa authorized_keys deploy 密钥 公钥 免密 生成 部署",
			},
			command.Entry{
				ID:       "ssh.import_config",
				Title:    app.T("menu.import_ssh_config"),
				Detail:   "Parse ~/.ssh/config (Host, HostName, IdentityFile, ProxyJump, ForwardAgent) into Session Manager",
				Keywords: "ssh config openssh import proxyjump 导入 配置 跳板",
			},
			command.Entry{
				ID:       "term.keyword_highlight",
				Title:    app.T("menu.keyword_highlight"),
				Detail:   app.T("settings.keyword_hl"),
				Keywords: "highlight keyword color log error warn ipv4 高亮 关键字 日志",
				Shortcut: command.Shortcut{Mods: ui.Ctrl | ui.Shift, Key: ui.KeyK},
			},
			command.Entry{
				ID:       "zmodem.send",
				Title:    app.T("menu.zmodem_send"),
				Detail:   "Upload local file over active terminal stream via ZMODEM (rz)",
				Keywords: "zmodem rz upload send 上传 发送 文件",
			},
			command.Entry{
				ID:       "zmodem.recv",
				Title:    app.T("menu.zmodem_recv"),
				Detail:   "Receive remote file over active terminal stream via ZMODEM (sz)",
				Keywords: "zmodem sz download receive 下载 接收 文件",
			},
			command.Entry{
				ID:       "rsync.open",
				Title:    app.T("rsync.menu"),
				Detail:   app.T("rsync.subtitle"),
				Keywords: "rsync sync mirror delta push pull ssh 增量 同步 镜像 备份",
			},
			command.Entry{
				ID:       "tmux.open",
				Title:    app.T("tmux.menu"),
				Detail:   app.T("tmux.subtitle"),
				Keywords: "tmux session window pane attach multiplexer 远程 会话 窗口 分屏 接入",
			},
			command.Entry{
				ID:       "netdiag.tcpdump",
				Title:    app.T("menu.remote_tcpdump"),
				Detail:   app.T("netdiag.subtitle"),
				Keywords: "tcpdump network diagnostic header port syn rst icmp 远程 网络 诊断 连通性",
			},
			command.Entry{
				ID:       "xfer.queue",
				Title:    app.T("menu.xfer_queue"),
				Detail:   app.T("xfer.subtitle"),
				Keywords: "sftp vfs transfer queue resume pause external editor sync 传输 队列 断点续传 外部编辑器 自动回传",
			},
			command.Entry{
				ID:       "ssh.known_hosts",
				Title:    app.T("menu.known_hosts"),
				Detail:   app.T("hostkey.mgr_subtitle"),
				Keywords: "ssh known_hosts host key fingerprint tofu mitm 主机 指纹 公钥 校验",
			},
			command.Entry{
				ID:       "workspace.profiles",
				Title:    app.T("menu.workspace_profiles"),
				Detail:   app.T("wprof.subtitle"),
				Keywords: "workspace profile session group split layout restore 工作区 快照 会话组 分屏 布局",
			},
			command.Entry{
				ID:       "term.expect_rules",
				Title:    app.T("menu.expect_rules"),
				Detail:   app.T("expect.subtitle"),
				Keywords: "expect send trigger prompt uboot login more 交互 提示符 触发器 自动应答",
			},
			command.Entry{
				ID:       "proc.manager",
				Title:    app.T("menu.proc_manager"),
				Detail:   app.T("proc.subtitle"),
				Keywords: "process ps top kill port listen ss netstat forward 进程 监听 端口 转发 信号",
			},
			command.Entry{
				ID:       "session.notes",
				Title:    app.T("menu.session_notes"),
				Detail:   app.T("notes.subtitle"),
				Keywords: "notes memo runbook scratchpad host 笔记 备忘录 运维 手册",
			},
			command.Entry{
				ID:       "term.cmd_blocks",
				Title:    app.T("cmdblk.menu"),
				Detail:   app.T("cmdblk.title"),
				Keywords: "osc 133 command blocks exit code clean output 语义 命令块 纯净输出 退出码",
			},
			command.Entry{
				ID:       "cluster.batch_runner",
				Title:    app.T("batch.menu"),
				Detail:   app.T("batch.title"),
				Keywords: "batch cluster parallel multi-host ssh audit 集群 批量 并发 多主机 巡检",
			},
			command.Entry{
				ID:       "session.migration_wizard",
				Title:    app.T("mig.menu"),
				Detail:   app.T("mig.title"),
				Keywords: "import migrate openssh putty mobaxterm securecrt ansible csv 导入 迁移 会话 主机清单",
			},
			command.Entry{
				ID:       "tools.topology",
				Title:    app.T("topo.tab_title"),
				Detail:   app.T("topo.subtitle"),
				Keywords: "topology wireguard mesh relay bastion jump chain 拓扑 中继 组网 跳板 转发链",
			},
			command.Entry{
				ID:       "tools.remote_topo",
				Title:    app.T("rtopo.menu_item"),
				Detail:   app.T("rtopo.subtitle"),
				Keywords: "remote host nic route gateway topology tcpdump capture 远端 网卡 路由 网关 拓扑 抓包",
			},
			command.Entry{
				ID:       "netdiag.path_tls_ssh_audit",
				Title:    app.T("pdiag.menu"),
				Detail:   app.T("pdiag.title"),
				Keywords: "tcping port scan tls x509 certificate expiry ssh kex cipher audit 延迟 抖动 端口 证书 过期 加密 审计",
			},
			command.Entry{
				ID:       "s3.manager",
				Title:    app.T("s3mgr.menu"),
				Detail:   app.T("s3mgr.title"),
				Keywords: "s3 r2 oss cos gcs spaces hetzner b2 wasabi minio bucket object storage presign 对象存储 存储桶 阿里云 腾讯云",
			},
			command.Entry{
				ID:       "ops.playbook_studio",
				Title:    app.T("pb.menu"),
				Detail:   app.T("pb.title"),
				Keywords: "playbook runbook automation deploy steps upload exec 多步 运维 剧本 自动化 编排",
			},
			command.Entry{
				ID:       "split.undo",
				Title:    app.T("split.undo"),
				Keywords: "split undo layout pane ratio",
				OnSelect: func() { app.UndoSplitLayout() },
			},
			command.Entry{
				ID:       "split.redo",
				Title:    app.T("split.redo"),
				Keywords: "split redo layout pane ratio",
				OnSelect: func() { app.RedoSplitLayout() },
			},
			command.Entry{
				ID:       "split.equalize",
				Title:    app.T("split.equalize"),
				Keywords: "split equalize 50 balance pane ratio",
				OnSelect: func() { app.EqualizeSplitRatios() },
			},
			command.Entry{
				ID:       "split.zoom",
				Title:    app.T("split.zoom_pane") + " / " + app.T("split.unzoom_pane"),
				Detail:   "Temporarily expand active split pane to 100% workspace without losing split tree",
				Keywords: "split zoom maximize pane restore 分屏 最大化 放大 还原",
				Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyZ},
			},
		)

		filtered := make([]command.Entry, 0, len(items))
		for _, it := range items {
			if app.IsCommandPaletteItemEnabled(it.ID) {
				filtered = append(filtered, it)
			}
		}
		items = append(filtered, app.CustomCommandPaletteItems()...)

		for _, pid := range app.EffectivePanelIDs() {
			pTitle := app.PanelTitle(pid)
			items = append(items, command.Entry{
				ID:       "panel.show:" + string(pid),
				Title:    "Panel: " + pTitle,
				Detail:   "Focus " + pTitle,
				Keywords: "panel show " + pTitle + " " + string(pid),
			})
			items = append(items, command.Entry{
				ID:       "panel.float:" + string(pid),
				Title:    pTitle + " → " + app.T("zone.floating"),
				Detail:   app.T("float.popout_menu"),
				Keywords: "float popout window 悬浮 弹出 " + pTitle,
			})
			for _, z := range AllVisibleZones {
				zTitle := app.ZoneTitle(z)
				items = append(items, command.Entry{
					ID:       "panel.move:" + string(pid) + ":" + string(z),
					Title:    pTitle + " → " + zTitle,
					Detail:   "Move tool panel to " + zTitle,
					Keywords: "dock move panel " + pTitle + " " + zTitle,
				})
			}
		}

		for _, th := range allBuiltinThemes {
			items = append(items, command.Entry{
				ID:       "theme:" + th,
				Title:    "Theme: " + th,
				Detail:   "Apply unified terminal & window color palette",
				Keywords: "color theme appearance 主题 " + th,
			})
		}

		for _, bm := range app.Bookmarks.Get() {
			if !app.IsBookmarkVisible(bm) {
				continue
			}
			items = append(items, command.Entry{
				ID:       "bm:" + bm.ID,
				Title:    "Connect: " + bm.Name,
				Detail:   CompactEndpoint(bm.URI),
				Keywords: bm.Group + " " + CompactEndpoint(bm.URI),
			})
		}

		for _, qc := range app.QuickCommands.Get() {
			if !app.IsQuickCommandVisible(qc) {
				continue
			}
			ttl := app.FormatSnippetLabelDisplay(qc)
			if qc.Trigger != "" {
				ttl += "  (/" + qc.Trigger + ")"
			}
			kw := qc.Trigger + " " + qc.Label + " " + qc.Folder + " " + qc.Description + " " + qc.Payload
			if e, ok := LookupBuiltInSnippet(qc.ID); ok {
				kw += " " + e.LabelZH + " " + e.LabelEN + " " + e.FolderZH + " " + e.FolderEN + " " + e.DescZH + " " + e.DescEN
			}
			items = append(items, command.Entry{
				ID:       "snip:" + qc.ID,
				Title:    "[Run] " + ttl,
				Detail:   qc.Payload,
				Keywords: kw,
			})
		}
		return items
	}

	if app.CommandPaletteCtrl == nil {
		app.CommandPaletteCtrl = command.NewController()
		if app.CommandPalette != nil {
			*app.CommandPaletteCtrl.State() = *app.CommandPalette
		}
		app.CommandPalette = app.CommandPaletteCtrl.State()
	}
	command.MountWithOptions(app.CommandPaletteCtrl, command.Options{
		Label:       func() string { _ = app.Locale.Get(); return app.TP("palette.search_ph") },
		Placeholder: func() string { _ = app.Locale.Get(); return app.TP("palette.search_ph") },
		EmptyText:   func() string { _ = app.Locale.Get(); return app.TP("palette.empty_text") },
		Height:      336,
	}, commandsFn, func(id string) {
		switch id {
		case "ops.containers":
			app.RevealPanel(PanelContainers)
			app.RefreshServerWorkloads(app.ActiveTab())
		case "tools.topology":
			app.OpenUnifiedTopologyFabric(TopoScopeAll)
		case "tools.remote_topo":
			app.OpenRemoteHostTopology(app.ActiveTab())
		case "tools.cryptolab":
			app.OpenCryptoLabStudio("")
		case "terminal.selection_crypto":
			app.OpenQuickSelectionCryptoFromTab(app.ActiveTab())
		case "tools.keyring":
			app.OpenKeyringStudio("vaults")
		case "ssh.key_manager":
			app.OpenSSHKeyManager()
		case "ssh.import_config":
			app.TriggerImportLocalSSHConfig()
		case "term.keyword_highlight":
			app.ToggleKeywordHighlight()
		case "zmodem.send":
			app.StartTabZModemUploadDialog(app.ActiveTab())
		case "zmodem.recv":
			_ = app.StartTabZModemReceiveManual(app.ActiveTab(), "")
		case "rsync.open":
			app.OpenRsyncModal(app.ActiveTab())
		case "tmux.open":
			app.OpenTmuxManagerModal(app.ActiveTab())
		case "netdiag.tcpdump":
			app.OpenRemoteTcpdumpDialog(app.ActiveTab())
		case "xfer.queue":
			app.OpenTransferQueueDialog("tasks")
		case "ssh.known_hosts":
			app.OpenKnownHostsManager()
		case "workspace.profiles":
			app.OpenWorkspaceProfilesDialog()
		case "term.expect_rules":
			app.OpenExpectRulesDialog()
		case "proc.manager":
			app.OpenProcessManagerDialog(app.ActiveTab())
		case "session.notes":
			app.OpenSessionNotesForTab(app.ActiveTab())
		case "split.zoom":
			app.ToggleSplitPaneZoom(app.ActiveTab())
		case "session.reconnect":
			app.ReconnectTab(app.ActiveTab())
		case "session.clone_target":
			app.CloneTabToCurrentTarget(app.ActiveTab())
		case "session.split_right":
			app.SplitWorkspaceWithCurrentTarget("horizontal")
		case "session.split_down":
			app.SplitWorkspaceWithCurrentTarget("vertical")
		case "session.new_window_target":
			_ = app.OpenCurrentTargetInNewWindow(app.ActiveTab())
		case "history.toggle_live":
			app.ToggleLiveTypingSuggestions()
		case "settings.shortcuts":
			app.OpenSettingsDialog("shortcuts")
		case "settings.experimental":
			app.OpenSettingsDialog("general")
		case "settings.open":
			app.OpenSettingsDialog("general")
		case "data.backup":
			app.OpenSettingsDialog("data")
		case "security.wipe_clipboard":
			app.WipeSystemClipboard()
		case "conn.new":
			app.OpenNewConnectionDialog()
		case "host.monitor":
			app.RevealPanel(PanelHost)
			app.RefreshActiveHostTelemetry(app.ActiveTab())
		case "filer.toggle_hidden":
			app.ToggleFilerHiddenFiles()
			app.RevealPanel(PanelFiler)
		case "history.clear":
			app.CommandHistory.Set([]string{})
			app.PacketHistory.Set([]string{})
			_ = app.SaveVault()
		case "relay.tunnel":
			app.RelayDraft.StudioTab.Set("chain")
			app.RelayDialogOpen.Set(true)
		case "fileshare.toggle":
			app.RightDockOpen.Set(true)
			app.RevealPanel(PanelTunnels)
			if app.HTTPFileShareUI == nil || !app.HTTPFileShareUI.Running.Peek() {
				_ = app.StartHTTPFileShare()
			}
		case "shell.new":
			app.OpenLocalShellTab(app.TP("shell.local_default"), "#10b981")
		case "header.compact":
			app.CompactHeaderMode.Update(func(v bool) bool { return !v })
			_ = app.SaveVault()
		case "layout.reset":
			app.ResetPanelLayout()
		case "view.focus":
			app.FocusMode.Update(func(v bool) bool { return !v })
		case "view.localmode":
			if tab := app.ActiveTab(); tab != nil && tab.Kind == TabKindSession && tab.CapabilitiesPeek().AllowLocalBar {
				tab.LocalComposerOn.Update(func(v bool) bool { return !v })
			}
		case "view.lock":
			app.LockWorkspaceNow()
		case "zoom.in":
			app.StepUIZoom(1)
		case "zoom.out":
			app.StepUIZoom(-1)
		case "term.cmd_blocks":
			app.OpenCommandBlocksModal(app.ActiveTab())
		case "cluster.batch_runner":
			app.OpenClusterBatchRunnerModal()
		case "session.migration_wizard":
			app.OpenSessionMigrationModal()
		case "netdiag.path_tls_ssh_audit":
			app.OpenPathDiagModal("tcping")
		case "s3.manager":
			app.OpenS3ManagerModal()
		case "ops.playbook_studio":
			app.OpenPlaybookStudioModal()
		case "ops.kvm_studio":
			app.OpenKVMWorkbenchTab("", app.ActiveTab(), "")
		case "app.about":
			app.OpenAboutDialog()
		case "zoom.reset":
			app.ResetUIZoom()
		default:
			switch {
			case strings.HasPrefix(id, "lang:"):
				app.SetLanguage(strings.TrimPrefix(id, "lang:"))
			case strings.HasPrefix(id, "panel.show:"):
				app.RevealPanel(PanelID(strings.TrimPrefix(id, "panel.show:")))
			case strings.HasPrefix(id, "panel.float:"):
				app.FloatPanel(PanelID(strings.TrimPrefix(id, "panel.float:")))
			case strings.HasPrefix(id, "panel.move:"):
				rest := strings.TrimPrefix(id, "panel.move:")
				if parts := strings.SplitN(rest, ":", 2); len(parts) == 2 {
					app.MovePanelToZone(PanelID(parts[0]), DockZone(parts[1]))
				}
			case strings.HasPrefix(id, "theme:"):
				app.ApplyBuiltinTheme(strings.TrimPrefix(id, "theme:"))
			case strings.HasPrefix(id, "bm:"):
				bmID := strings.TrimPrefix(id, "bm:")
				for _, bm := range app.Bookmarks.Peek() {
					if bm.ID == bmID {
						app.OpenBookmark(bm)
						return
					}
				}
			case strings.HasPrefix(id, "wbcmd:"):
				app.TryRunCustomCommand(strings.TrimPrefix(id, "wbcmd:"))
			case strings.HasPrefix(id, "snip:"):
				snipID := strings.TrimPrefix(id, "snip:")
				for _, qc := range app.QuickCommands.Peek() {
					if qc.ID == snipID {
						app.DispatchQuickCommandWithOptions(qc, false)
						return
					}
				}
			}
		}
	})
}
