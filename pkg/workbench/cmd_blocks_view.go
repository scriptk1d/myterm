/**
 * @file cmd_blocks_view.go
 * @brief OSC 133 semantic command block workbench inspector, 1-click clean output copy,
 *        and background long-running command completion alerts.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	editor "github.com/scriptk1d/nothing/code"

	"myterm/pkg/cmdblock"
)

const defaultLongCommandAlertThreshold = 10 * time.Second

// CmdBlocksUIState holds reactive state for the OSC 133 Semantic Command Blocks Inspector dialog.
type CmdBlocksUIState struct {
	Open             *ui.Signal[bool]
	TabID            *ui.Signal[string]
	Filter           *ui.Signal[string]
	SelectedBlockID  *ui.Signal[uint64]
	NotifyBackground *ui.Signal[bool]
}

// NewCmdBlocksUIState creates reactive state for the Command Blocks Inspector dialog.
func NewCmdBlocksUIState() *CmdBlocksUIState {
	return &CmdBlocksUIState{
		Open:             ui.NewSignal(false),
		TabID:            ui.NewSignal(""),
		Filter:           ui.NewSignal(""),
		SelectedBlockID:  ui.NewSignal[uint64](0),
		NotifyBackground: ui.NewSignal(true),
	}
}

// EnsureTabCommandTracker lazily attaches an OSC 133 semantic command-block tracker to tab.
func (a *AppState) EnsureTabCommandTracker(tab *TabSession) *cmdblock.Tracker {
	if tab == nil {
		return nil
	}
	if tab.CmdBlocks == nil {
		tab.CmdBlocks = ui.NewSignalFunc([]cmdblock.CommandBlock{}, nil)
	}
	if tab.LastExitBadge == nil {
		tab.LastExitBadge = ui.NewSignal("")
	}
	if tab.BgCmdAlertBadge == nil {
		tab.BgCmdAlertBadge = ui.NewSignal(false)
	}
	if tab.CmdTracker != nil {
		return tab.CmdTracker
	}

	tr := cmdblock.NewTracker(120, func(blk cmdblock.CommandBlock) {
		if a == nil {
			return
		}
		newest := tab.CmdTracker.BlocksNewestFirst()
		a.PostUI(func() {
			tab.CmdBlocks.Set(newest)
			if blk.HasExitCode {
				if blk.ExitCode == 0 {
					tab.LastExitBadge.Set("OK 0")
				} else {
					tab.LastExitBadge.Set(fmt.Sprintf("ERR %d", blk.ExitCode))
				}
			}
			// Sync OSC 7 working directory into Filer when Follow-Terminal-CWD is active on the current tab
			if blk.WorkingDir != "" && a.IsFilerFollowTerminalEnabledPeek() && a.ActiveTabID.Peek() == tab.ID {
				a.RefreshFiler(blk.WorkingDir)
			}
			// Background long-running command completion alert
			notifyOn := a.CmdBlocksUI == nil || a.CmdBlocksUI.NotifyBackground.Peek()
			isBg := a.ActiveTabID.Peek() != tab.ID
			if notifyOn && (isBg || blk.Duration >= defaultLongCommandAlertThreshold) && blk.Duration >= defaultLongCommandAlertThreshold {
				if isBg {
					tab.BgCmdAlertBadge.Set(true)
				}
				icon := "OK"
				if blk.HasExitCode && blk.ExitCode != 0 {
					icon = "ERR"
				}
				a.StatusBanner.Set(fmt.Sprintf("%s [%s] %s (%s, exit %d)",
					icon, tab.Title.Peek(), blk.Command, blk.Duration.Round(100*time.Millisecond), blk.ExitCode))
			}
		})
	})
	tab.CmdTracker = tr
	return tr
}

// OpenCommandBlocksModal opens the OSC 133 Command Blocks Inspector bound to targetTab (or ActiveTab).
func (a *AppState) OpenCommandBlocksModal(targetTab *TabSession) {
	if a == nil || a.CmdBlocksUI == nil {
		return
	}
	if a.PlaybookUI != nil {
		a.PlaybookUI.Open.Set(false)
	}
	if a.BatchUI != nil {
		a.BatchUI.Open.Set(false)
	}
	if a.ExpectUI != nil {
		a.ExpectUI.Open.Set(false)
	}
	if targetTab == nil {
		targetTab = a.ActiveTab()
	}
	if targetTab != nil {
		tr := a.EnsureTabCommandTracker(targetTab)
		if tr != nil {
			_, _ = tr.FlushFallback()
		}
		targetTab.BgCmdAlertBadge.Set(false)
		a.CmdBlocksUI.TabID.Set(targetTab.ID)
		blocks := targetTab.CmdBlocks.Peek()
		if len(blocks) > 0 && a.CmdBlocksUI.SelectedBlockID.Peek() == 0 {
			a.CmdBlocksUI.SelectedBlockID.Set(blocks[0].ID)
		}
	}
	a.CmdBlocksUI.Open.Set(true)
}

// CopyLatestCommandOutput copies the ANSI-stripped output of the most recent OSC 133 command block on tab.
func (a *AppState) CopyLatestCommandOutput(tab *TabSession) (string, bool) {
	if a == nil {
		return "", false
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil || tab.CmdTracker == nil {
		a.StatusBanner.Set(a.TP("cmdblk.empty"))
		return "", false
	}
	_, _ = tab.CmdTracker.FlushFallback()
	blk, ok := tab.CmdTracker.Latest()
	if !ok {
		a.StatusBanner.Set(a.TP("cmdblk.empty"))
		return "", false
	}
	a.CopyTextToClipboard(blk.Output)
	a.StatusBanner.Set(fmt.Sprintf("Copied clean output of `%s` (%d lines)", blk.Command, blk.LineCount))
	return blk.Output, true
}

// OpenCommandBlockInEditor opens a captured command block's clean output in a scratch built-in Code Editor tab.
func (a *AppState) OpenCommandBlockInEditor(blk cmdblock.CommandBlock) *TabSession {
	if a == nil {
		return nil
	}
	scratchPath := filepath.Join(a.defaultExportDir(), fmt.Sprintf("cmdblock-%d.log", blk.ID))
	buf := editor.NewBuffer(blk.Output)
	edState := &editor.State{
		Buffer:     buf,
		LineHeight: 1.35,
		TabSize:    4,
	}
	edTab := a.newBlankTab(
		fmt.Sprintf("Block #%d: %s", blk.ID, truncateSingleLine(blk.Command, 24)),
		scratchPath,
		"",
		"#38bdf8",
		ViewModeVT,
	)
	edTab.Kind = TabKindEditor
	edTab.EditorPath = scratchPath
	edTab.EditorState = edState
	edTab.EditorDirty = ui.NewSignal(false)
	edTab.EditorCursorText = ui.NewSignal("Ln 1, Col 1")
	edTab.EditorMetaText = ui.NewSignal("")
	edTab.EditorWrap = ui.NewSignal(false)
	edTab.EditorGoToDraft = ui.NewSignal("")
	cur := append([]*TabSession{}, a.Tabs.Peek()...)
	cur = append(cur, edTab)
	a.Tabs.Set(cur)
	a.ActiveTabID.Set(edTab.ID)
	return edTab
}

func truncateSingleLine(in string, maxRunes int) string {
	r := []rune(strings.TrimSpace(in))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes]) + "…"
}

// RenderCommandBlocksDialog mounts the OSC 133 Semantic Command Blocks Inspector modal.
func RenderCommandBlocksDialog(app *AppState) {
	if app == nil || app.CmdBlocksUI == nil {
		return
	}
	st := app.CmdBlocksUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(18), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "pb.center_title", 1100, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			renderUnifiedAutomationStudioHeader(app, AutoStudioTabCmdBlocks)

			// Filter + Background Notification Toggle + Clear (st.Filter TextInput stays permanently mounted!)
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.Filter).Placeholder(app.TF("cmdblk.filter_ph")).Style(s.Grow(1), s.MinWidth(0))
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					tab := app.findTabByID(st.TabID.Get())
					if tab == nil {
						tab = app.ActiveTab()
					}
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						if tab != nil && tab.StreamFilter != nil && (tab.CmdTracker == nil || !tab.CmdTracker.HasOSC133()) {
							GhostPillButton(app.T("auto.enable_exit_track"), app.TP("auto.enable_exit_track"), false, func() {
								app.InjectShellOSC133Hook(tab)
							})
						}
						ui.Checkbox(st.NotifyBackground, app.T("cmdblk.bg_alert_toggle"))
						if tab != nil && tab.CmdTracker != nil && tab.CmdBlocks != nil && len(tab.CmdBlocks.Get()) > 0 {
							ui.Button(app.T("cmdblk.clear")).OnClick(func() {
								tab.CmdTracker.Clear()
								tab.CmdBlocks.Set([]cmdblock.CommandBlock{})
								st.SelectedBlockID.Set(0)
							})
						}
					})
				})
			})

			visibleMemo := ui.NewMemoFunc(func() []cmdblock.CommandBlock {
				tab := app.findTabByID(st.TabID.Get())
				if tab == nil {
					tab = app.ActiveTab()
				}
				var blocks []cmdblock.CommandBlock
				if tab != nil && tab.CmdBlocks != nil {
					blocks = tab.CmdBlocks.Get()
				}
				filterQ := strings.ToLower(strings.TrimSpace(st.Filter.Get()))
				out := make([]cmdblock.CommandBlock, 0, len(blocks))
				for _, b := range blocks {
					if filterQ != "" &&
						!strings.Contains(strings.ToLower(b.Command), filterQ) &&
						!strings.Contains(strings.ToLower(b.Output), filterQ) &&
						!strings.Contains(strings.ToLower(b.WorkingDir), filterQ) {
						continue
					}
					out = append(out, b)
				}
				return out
			}, nil)

			resolveSelected := func(visible []cmdblock.CommandBlock, selID uint64) *cmdblock.CommandBlock {
				for i := range visible {
					if visible[i].ID == selID {
						return &visible[i]
					}
				}
				if len(visible) > 0 {
					return &visible[0]
				}
				return nil
			}

			ui.Show(func() bool { return len(visibleMemo.Get()) == 0 }, func() {
				ui.Box().Style(
					s.Height(240),
					s.Width(s.Fill),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Padding(16),
				).Children(func() {
					ui.Text(func() string { return app.T("cmdblk.empty") }).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
			})

			// Split Master (Block List) / Detail (Clean Output + Actions) — ScrollViews stay permanently mounted!
			ui.Show(func() bool { return len(visibleMemo.Get()) > 0 }, func() {
				ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Height(360)).Children(func() {
					// Left: Recorded Blocks List (ScrollView outside ui.Dynamic preserves scroll offset on click!)
					ui.ScrollView().Style(
						s.Width(310),
						s.Height(s.Fill),
						s.Padding(5, 10, 5, 5),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Shrink(0),
					).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							visible := visibleMemo.Get()
							selected := resolveSelected(visible, st.SelectedBlockID.Get())
							ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
								for _, item := range visible {
								b := item
								isSel := selected != nil && selected.ID == b.ID
								exitCol := "#22c55e"
								exitTxt := "0"
								if b.HasExitCode {
									exitTxt = fmt.Sprintf("%d", b.ExitCode)
									if b.ExitCode != 0 {
										exitCol = "#ef4444"
									}
								} else {
									exitTxt = "·"
									exitCol = "#94a3b8"
								}
								bg := s.Palette.Surface
								if isSel {
									bg = s.Palette.SurfaceHover
								}
								ui.ButtonBase().
									OnClick(func() { st.SelectedBlockID.Set(b.ID) }).
									Style(
										s.Width(s.Fill),
										s.Padding(6, 8),
										s.Radius(4),
										s.Background(bg),
										s.BorderWidth(1),
										s.BorderColor(func() s.Color {
											if isSel {
												return s.Palette.Accent
											}
											return s.Palette.Border
										}()),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
											ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
												ui.Text(b.Command).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
												ui.Text("exit "+exitTxt).Style(s.Font("monospace"), s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Hex(exitCol)), s.Shrink(0))
											})
											meta := fmt.Sprintf("%s · %s · %d ln",
												b.StartedAt.Format("15:04:05"),
												b.Duration.Round(time.Millisecond),
												b.LineCount,
											)
											if b.WorkingDir != "" {
												meta += " · " + b.WorkingDir
											}
											ui.Text(meta).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										})
									})
							}
							})
						})
					})

					// Right: Selected Block Clean Output & 1-Click Actions
					ui.Column().Style(s.Grow(1), s.Height(s.Fill), s.Gap(6), s.MinWidth(0)).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							tab := app.findTabByID(st.TabID.Get())
							if tab == nil {
								tab = app.ActiveTab()
							}
							selected := resolveSelected(visibleMemo.Get(), st.SelectedBlockID.Get())
							if selected == nil {
								return
							}
							sel := *selected
							ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.PrimaryButton(app.T("cmdblk.copy_output")).OnClick(func() {
									app.CopyTextToClipboard(sel.Output)
									app.StatusBanner.Set(fmt.Sprintf("Copied %d line(s) from `%s`", sel.LineCount, sel.Command))
								})
								ui.Button(app.T("cmdblk.copy_cmd")).OnClick(func() {
									app.CopyTextToClipboard(sel.Command)
									app.StatusBanner.Set("Copied command: " + sel.Command)
								})
								ui.Button(app.T("cmdblk.open_editor")).OnClick(func() {
									st.Open.Set(false)
									app.OpenCommandBlockInEditor(sel)
								})
								if tab != nil && tab.StreamFilter != nil {
									ui.Button(app.T("cmdblk.rerun")).OnClick(func() {
										_, _ = tab.StreamFilter.Write([]byte(sel.Command + "\n"))
										st.Open.Set(false)
									})
								}
								if strings.TrimSpace(sel.Command) != "" {
									GhostPillButton(app.T("auto.save_snippet_btn"), app.TP("auto.save_snippet_btn"), false, func() {
										app.SaveCommandToQuickBar(sel.Command)
									})
									GhostPillButton(app.T("auto.to_playbook_btn"), app.TP("auto.to_playbook_btn"), true, func() {
										app.AppendCommandToCurrentPlaybook(sel.Command)
									})
									GhostPillButton(app.T("auto.to_batch_btn"), app.TP("auto.to_batch_btn"), true, func() {
										app.SendCommandToBatchTab(sel.Command)
									})
								}
							})
						})

						ui.ScrollView().Style(
							s.Grow(1),
							s.Width(s.Fill),
							s.Padding(8, 10, 8, 8),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								selected := resolveSelected(visibleMemo.Get(), st.SelectedBlockID.Get())
								if selected == nil {
									return
								}
								outTxt := selected.Output
								if outTxt == "" {
									outTxt = "(command produced empty stdout/stderr)"
								}
								ui.Text(outTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
							})
						})
					})
				})
			})
		})
	})
}
