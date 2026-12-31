/**
 * @file batch_runner_view.go
 * @brief Agentless parallel multi-host SSH Cluster Batch Runner UI with quick-command template support,
 *        outlier detection, baseline diff comparison, and CSV/JSON audit export.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/batchrun"
	"myterm/pkg/protocol"
)

// BatchRunnerUIState drives the parallel Cluster Batch Runner modal dialog.
type BatchRunnerUIState struct {
	Open         *ui.Signal[bool]
	Running      *ui.Signal[bool]
	HostFilter   *ui.Signal[string]
	ResultFilter *ui.Signal[string] // "all", "failed", "outliers"
	Command      *ui.Signal[string]
	Concurrency  *ui.Signal[string]
	TimeoutSec   *ui.Signal[string]
	SelectedIDs  *ui.Signal[map[string]bool]
	Results      *ui.Signal[[]batchrun.HostResult]
	SelectedIdx  *ui.Signal[int]
	BaselineIdx  *ui.Signal[int]
	StatusText   *ui.Signal[string]

	mu       sync.Mutex
	cancelFn context.CancelFunc
}

// NewBatchRunnerUIState initializes reactive signals for the Cluster Batch Runner modal.
func NewBatchRunnerUIState() *BatchRunnerUIState {
	return &BatchRunnerUIState{
		Open:         ui.NewSignal(false),
		Running:      ui.NewSignal(false),
		HostFilter:   ui.NewSignal(""),
		ResultFilter: ui.NewSignal("all"),
		Command:      ui.NewSignal("uname -a && uptime"),
		Concurrency:  ui.NewSignal("8"),
		TimeoutSec:   ui.NewSignal("30"),
		SelectedIDs:  ui.NewSignalFunc(map[string]bool{}, nil),
		Results:      ui.NewSignalFunc([]batchrun.HostResult{}, nil),
		SelectedIdx:  ui.NewSignal(0),
		BaselineIdx:  ui.NewSignal(0),
		StatusText:   ui.NewSignal(""),
	}
}

// EligibleBatchSSHBookmarks returns all saved `ssh://` bookmarks plus any unsaved currently-open SSH tabs.
func (a *AppState) EligibleBatchSSHBookmarks() []Bookmark {
	if a == nil {
		return nil
	}
	seenURI := make(map[string]bool)
	var out []Bookmark
	if a.Bookmarks != nil {
		for _, bm := range a.Bookmarks.Peek() {
			if ExtractURIScheme(bm.URI) == "ssh" {
				seenURI[bm.URI] = true
				out = append(out, bm)
			}
		}
	}
	if a.Tabs != nil {
		for _, t := range a.Tabs.Peek() {
			if ExtractURIScheme(t.RawURI) == "ssh" && !seenURI[t.RawURI] {
				seenURI[t.RawURI] = true
				out = append(out, Bookmark{
					ID:     "opentab:" + t.ID,
					Name:   t.Title.Peek(),
					Folder: a.TP("auto.open_tabs_group"),
					URI:    t.RawURI,
				})
			}
		}
	}
	return out
}

// OpenClusterBatchRunnerModal pre-selects SSH bookmarks if none are selected yet and opens the Batch Runner dialog.
func (a *AppState) OpenClusterBatchRunnerModal() {
	if a == nil || a.BatchUI == nil {
		return
	}
	if a.PlaybookUI != nil {
		a.PlaybookUI.Open.Set(false)
	}
	if a.ExpectUI != nil {
		a.ExpectUI.Open.Set(false)
	}
	if a.CmdBlocksUI != nil {
		a.CmdBlocksUI.Open.Set(false)
	}
	sel := a.BatchUI.SelectedIDs.Peek()
	if len(sel) == 0 {
		next := make(map[string]bool)
		for _, bm := range a.EligibleBatchSSHBookmarks() {
			next[bm.ID] = true
		}
		a.BatchUI.SelectedIDs.Set(next)
	}
	a.BatchUI.Open.Set(true)
}

// ToggleBatchHostSelection toggles whether bookmarkID is included in the parallel batch target set.
func (a *AppState) ToggleBatchHostSelection(bookmarkID string) {
	if a == nil || a.BatchUI == nil {
		return
	}
	cur := a.BatchUI.SelectedIDs.Peek()
	next := make(map[string]bool, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	if next[bookmarkID] {
		delete(next, bookmarkID)
	} else {
		next[bookmarkID] = true
	}
	a.BatchUI.SelectedIDs.Set(next)
}

// SelectBatchFolder selects all SSH bookmarks belonging to folderName (or all SSH bookmarks when folderName == "").
func (a *AppState) SelectBatchFolder(folderName string) {
	if a == nil || a.BatchUI == nil {
		return
	}
	next := make(map[string]bool)
	if folderName != "" {
		for k, v := range a.BatchUI.SelectedIDs.Peek() {
			next[k] = v
		}
	}
	for _, bm := range a.EligibleBatchSSHBookmarks() {
		if folderName == "" || bm.Folder == folderName || strings.HasPrefix(bm.Folder, folderName+"/") {
			next[bm.ID] = true
		}
	}
	a.BatchUI.SelectedIDs.Set(next)
}

// CancelClusterBatchRun aborts any in-flight multi-host batch execution.
func (a *AppState) CancelClusterBatchRun() {
	if a == nil || a.BatchUI == nil {
		return
	}
	a.BatchUI.mu.Lock()
	cancel := a.BatchUI.cancelFn
	a.BatchUI.cancelFn = nil
	a.BatchUI.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ExecuteClusterBatchRun runs `BatchUI.Command` concurrently across all selected SSH bookmarks.
func (a *AppState) ExecuteClusterBatchRun() {
	if a == nil || a.BatchUI == nil || a.BatchUI.Running.Peek() {
		return
	}
	st := a.BatchUI
	cmdText := strings.TrimSpace(st.Command.Peek())
	if cmdText == "" {
		st.StatusText.Set("Command cannot be empty.")
		return
	}

	sel := st.SelectedIDs.Peek()
	var targets []batchrun.TargetHost
	for _, bm := range a.EligibleBatchSSHBookmarks() {
		if sel[bm.ID] {
			targets = append(targets, batchrun.TargetHost{
				ID:     bm.ID,
				Name:   bm.Name,
				Folder: bm.Folder,
				URI:    bm.URI,
			})
		}
	}
	if len(targets) == 0 {
		st.StatusText.Set("Select at least one SSH host bookmark.")
		return
	}

	conc, _ := strconv.Atoi(strings.TrimSpace(st.Concurrency.Peek()))
	if conc <= 0 {
		conc = 8
	}
	tSec, _ := strconv.Atoi(strings.TrimSpace(st.TimeoutSec.Peek()))
	if tSec <= 0 {
		tSec = 30
	}

	initResults := make([]batchrun.HostResult, len(targets))
	for i, tgt := range targets {
		initResults[i] = batchrun.HostResult{
			Index:  i,
			Target: tgt,
			Status: batchrun.StatusPending,
		}
	}
	st.Results.Set(initResults)
	st.SelectedIdx.Set(0)
	st.BaselineIdx.Set(0)
	st.Running.Set(true)
	st.StatusText.Set(fmt.Sprintf("Executing across %d host(s) (concurrency=%d)…", len(targets), conc))

	ctx, cancel := context.WithCancel(context.Background())
	st.mu.Lock()
	st.cancelFn = cancel
	st.mu.Unlock()

	var openOpts []protocol.OpenOption
	if a.KnownHosts != nil {
		openOpts = append(openOpts, protocol.WithHostKeyCallback(a.KnownHosts.HostKeyCallback()))
	}
	openOpts = append(openOpts, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
	execFn := batchrun.NewSSHRegistryExecutor(a.Registry, openOpts...)

	go func() {
		defer cancel()
		final := batchrun.RunBatch(ctx, batchrun.BatchRequest{
			Targets:        targets,
			Command:        cmdText,
			Concurrency:    conc,
			PerHostTimeout: time.Duration(tSec) * time.Second,
		}, execFn, func(upd batchrun.HostResult) {
			a.PostUI(func() {
				cur := append([]batchrun.HostResult(nil), st.Results.Peek()...)
				if upd.Index >= 0 && upd.Index < len(cur) {
					cur[upd.Index] = upd
					st.Results.Set(cur)
				}
			})
		})

		sum := batchrun.Summarize(final)
		a.PostUI(func() {
			st.Results.Set(final)
			st.Running.Set(false)
			msg := fmt.Sprintf("Done: %d/%d succeeded, %d failed, %d distinct stdout group(s)",
				sum.Succeeded, sum.Total, sum.Failed, sum.DistinctOutputs)
			st.StatusText.Set(msg)
			a.StatusBanner.Set("[Batch] " + msg)
		})
	}()
}

// ExportClusterBatchReport writes the latest batch results to a `.csv` or `.json` file on disk.
func (a *AppState) ExportClusterBatchReport(format, explicitPath string) (string, error) {
	if a == nil || a.BatchUI == nil {
		return "", fmt.Errorf("batch runner unavailable")
	}
	results := a.BatchUI.Results.Peek()
	if len(results) == 0 {
		return "", fmt.Errorf("no batch execution results to export")
	}
	ext := ".csv"
	var raw []byte
	var err error
	if strings.EqualFold(format, "json") {
		ext = ".json"
		raw, err = batchrun.ExportJSON(results)
	} else {
		raw, err = batchrun.ExportCSV(results)
	}
	if err != nil {
		return "", err
	}
	dest := strings.TrimSpace(explicitPath)
	if dest == "" {
		dest = filepath.Join(a.defaultExportDir(), fmt.Sprintf("myterm-batch-%s%s", time.Now().Format("20060102-150405"), ext))
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, raw, 0600); err != nil {
		return "", err
	}
	a.BatchUI.StatusText.Set("Exported batch report -> " + dest)
	a.StatusBanner.Set("Exported batch report -> " + dest)
	return dest, nil
}

// CompareBatchHostWithBaseline opens the Side-by-Side Myers Diff Viewer comparing hostIdx stdout against BaselineIdx.
func (a *AppState) CompareBatchHostWithBaseline(hostIdx int) {
	if a == nil || a.BatchUI == nil {
		return
	}
	results := a.BatchUI.Results.Peek()
	baseIdx := a.BatchUI.BaselineIdx.Peek()
	if baseIdx < 0 || baseIdx >= len(results) || hostIdx < 0 || hostIdx >= len(results) {
		return
	}
	base := results[baseIdx]
	other := results[hostIdx]
	a.OpenSideBySideDiffModal(
		fmt.Sprintf("Baseline: %s (exit %d)", base.Target.Name, base.ExitCode),
		fmt.Sprintf("Target: %s (exit %d)", other.Target.Name, other.ExitCode),
		base.Stdout,
		other.Stdout,
	)
}

// RenderClusterBatchRunnerDialog mounts the parallel multi-host Cluster Batch Runner modal.
func RenderClusterBatchRunnerDialog(app *AppState) {
	if app == nil || app.BatchUI == nil {
		return
	}
	st := app.BatchUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "pb.center_title", 1100, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				renderUnifiedAutomationStudioHeader(app, AutoStudioTabBatch)

				// Command Bar + Quick Command Picker + Concurrency / Timeout + Run/Stop
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(st.Command).
						Placeholder(app.T("batch.cmd_ph")).
						OnSubmit(func() { app.ExecuteClusterBatchRun() }).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))

					ui.ButtonBase().
						Label(app.T("batch.pick_snippet")).
						PopoverMenuButton(func(m *ui.Menu) {
							count := 0
							for _, qcItem := range app.QuickCommands.Peek() {
								qc := qcItem
								if qc.IsHex {
									continue
								}
								if count >= 24 {
									break
								}
								count++
								m.Item(qc.Label).Subtitle(qc.Trigger).OnClick(func() {
									st.Command.Set(qc.Payload)
								})
							}
						}).
						Style(
							s.Height(28),
							s.Padding(0, 8),
							s.Align(s.Center),
							s.Radius(4),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Text(app.T("batch.pick_snippet")).Style(s.FontSize(11))
						})

					ChipButton(app.T("auto.to_playbook_btn"), app.TP("auto.to_playbook_btn"), false, func() {
						app.AppendCommandToCurrentPlaybook(st.Command.Peek())
					})
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
						ui.Text(app.T("batch.workers_lbl") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(st.Concurrency, []string{"1", "4", "8", "16", "32"}).Style(s.Width(64), s.MinWidth(0))
					})
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
						ui.Text(app.T("batch.timeout_lbl") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(st.TimeoutSec, []string{"15", "30", "60", "180", "300"}).Style(s.Width(68), s.MinWidth(0))
					})

					ui.Dynamic(func() {
						if st.Running.Get() {
							ui.Button(app.T("batch.cancel_btn")).OnClick(func() { app.CancelClusterBatchRun() })
						} else {
							ui.PrimaryButton(app.T("batch.run_btn")).OnClick(func() { app.ExecuteClusterBatchRun() })
						}
					})
				})

				// Main Body: Left Target Host Checklist | Right Live Execution Matrix & Output Inspector
				ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Height(390)).Children(func() {
					// Left: SSH Host Inventory Picker
					ui.Column().Style(
						s.Width(250),
						s.Height(s.Fill),
						s.Padding(8),
						s.Gap(6),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Shrink(0),
					).Children(func() {
						allSSH := app.EligibleBatchSSHBookmarks()
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Dynamic(func() {
								ui.Text(fmt.Sprintf("%s (%d/%d)", app.T("batch.targets"), len(st.SelectedIDs.Get()), len(allSSH))).
									Style(s.FontSize(11), s.FontWeight(s.Semibold))
							})
							ui.Row().Style(s.Gap(4)).Children(func() {
								GhostPillButton(app.T("batch.select_all"), app.TP("batch.select_all"), false, func() {
									app.SelectBatchFolder("")
								})
								GhostPillButton(app.T("batch.clear_sel"), app.TP("batch.clear_sel"), false, func() {
									st.SelectedIDs.Set(map[string]bool{})
								})
							})
						})

						// 1-Click Folder Group Selector Pills
						ui.Dynamic(func() {
							folderSet := make(map[string]bool)
							var folders []string
							for _, bm := range allSSH {
								f := strings.TrimSpace(bm.Folder)
								if f != "" && !folderSet[f] {
									folderSet[f] = true
									folders = append(folders, f)
								}
							}
							if len(folders) > 0 {
								ui.Row().Style(s.Gap(4), s.Wrap(true), s.Width(s.Fill)).Children(func() {
									for _, fName := range folders {
										fn := fName
										GhostPillButton("+ "+fn, fn, false, func() {
											app.SelectBatchFolder(fn)
										})
									}
								})
							}
						})
						ui.TextInput(st.HostFilter).Placeholder(app.TF("batch.host_filter_ph")).Style(s.Width(s.Fill))

						ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
							ui.Dynamic(func() {
								selMap := st.SelectedIDs.Get()
								hf := strings.ToLower(strings.TrimSpace(st.HostFilter.Get()))
							ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
								for _, bmItem := range allSSH {
									bm := bmItem
									if hf != "" &&
										!strings.Contains(strings.ToLower(bm.Name), hf) &&
										!strings.Contains(strings.ToLower(bm.Folder), hf) &&
										!strings.Contains(strings.ToLower(bm.URI), hf) {
										continue
									}
									checked := selMap[bm.ID]
									lbl := bm.Name
									if bm.Folder != "" {
										lbl += " (" + bm.Folder + ")"
									}
									bgRow := s.Transparent
									bdrRow := s.Transparent
									if checked {
										bgRow = s.Palette.Accent.Alpha(0.18)
										bdrRow = s.Palette.Accent
									}
									ui.ButtonBase().
										OnClick(func() { app.ToggleBatchHostSelection(bm.ID) }).
										Style(
											s.Width(s.Fill),
											s.Padding(4, 6),
											s.Radius(3),
											s.Background(bgRow),
											s.BorderWidth(1),
											s.BorderColor(bdrRow),
											s.Hover(s.Background(s.Palette.SurfaceHover)),
											s.Cursor(s.CursorPointer),
										).
										Children(func() {
											ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
												if checked {
													RenderMultiSelectAccentBar()
												}
												ui.Text(lbl).Style(
													s.Font("monospace"),
													s.FontSize(10.5),
													s.SingleLine(true),
													s.Grow(1),
													s.MinWidth(0),
													s.TextColor(func() s.Color {
														if checked {
															return s.Palette.Accent
														}
														return s.Palette.TextMuted
													}()),
												)
											})
										})
								}
							})
							})
						})
					})

					// Right: Results Matrix + Selected Host Output & Diff/Export Controls (ScrollViews stay permanently mounted!)
					ui.Column().Style(s.Grow(1), s.Height(s.Fill), s.Gap(6), s.MinWidth(0)).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							results := st.Results.Get()
							sum := batchrun.Summarize(results)
							rFilter := st.ResultFilter.Get()
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
									GhostPillButton(fmt.Sprintf(app.T("batch.filter_all"), sum.Total), "All hosts", rFilter == "all", func() { st.ResultFilter.Set("all") })
									GhostPillButton(fmt.Sprintf(app.T("batch.filter_failed"), sum.Failed), "Non-zero exit or error", rFilter == "failed", func() { st.ResultFilter.Set("failed") })
									GhostPillButton(fmt.Sprintf(app.T("batch.filter_outliers"), sum.DistinctOutputs), "Stdout differs from majority hash", rFilter == "outliers", func() { st.ResultFilter.Set("outliers") })
								})
								if len(results) > 0 {
									ui.Row().Style(s.Gap(4)).Children(func() {
										GhostPillButton(app.T("batch.export_csv"), "CSV", false, func() { _, _ = app.ExportClusterBatchReport("csv", "") })
										GhostPillButton(app.T("batch.export_json"), "JSON", false, func() { _, _ = app.ExportClusterBatchReport("json", "") })
									})
								}
							})
						})

						// Host Result Rows (ScrollView outside ui.Dynamic preserves scroll offset on click & streaming!)
						ui.ScrollView().Style(
							s.Height(175),
							s.Width(s.Fill),
							s.Padding(4, 10, 4, 4),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								results := st.Results.Get()
								sum := batchrun.Summarize(results)
								rFilter := st.ResultFilter.Get()
								ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
								selIdx := st.SelectedIdx.Get()
								baseIdx := st.BaselineIdx.Get()
								for _, rItem := range results {
									r := rItem
									if rFilter == "failed" && r.Status != batchrun.StatusFailed {
										continue
									}
									if rFilter == "outliers" && (r.OutputHash == "" || r.OutputHash == sum.MajorityHash) {
										continue
									}
									stCol := "#94a3b8"
									switch r.Status {
									case batchrun.StatusSucceeded:
										stCol = "#22c55e"
									case batchrun.StatusFailed:
										stCol = "#ef4444"
									case batchrun.StatusRunning:
										stCol = "#38bdf8"
									}
									muxTag := ""
									if r.Multiplexed {
										muxTag = " · MUX"
									}
									baseTag := ""
									if r.Index == baseIdx {
										baseTag = " [BASE]"
									}
									ui.Row().Style(
										s.Width(s.Fill),
										s.Padding(4, 8),
										s.Gap(8),
										s.Align(s.Center),
										s.Radius(4),
										s.Background(func() s.Color {
											if r.Index == selIdx {
												return s.Palette.SurfaceHover
											}
											return s.Palette.Surface
										}()),
									).Children(func() {
										ui.ButtonBase().
											OnClick(func() { st.SelectedIdx.Set(r.Index) }).
											Style(s.Grow(1), s.MinWidth(0), s.Cursor(s.CursorPointer)).
											Children(func() {
												ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
													ui.Text(r.Target.Name + baseTag).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
													ui.Text(fmt.Sprintf("%s (exit %d)%s · %s", strings.ToUpper(string(r.Status)), r.ExitCode, muxTag, r.DurationStr)).
														Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Hex(stCol)), s.SingleLine(true))
												})
											})
										GhostPillButton(app.T("batch.set_baseline"), "Baseline", r.Index == baseIdx, func() {
											st.BaselineIdx.Set(r.Index)
										})
										if r.Index != baseIdx {
											GhostPillButton(app.T("batch.diff_baseline"), "Myers Diff", false, func() {
												app.CompareBatchHostWithBaseline(r.Index)
											})
										}
									})
								}
								})
							})
						})

						// Selected Host Full Output Pane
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
								results := st.Results.Get()
								selIdx := st.SelectedIdx.Get()
								if selIdx >= 0 && selIdx < len(results) {
									cur := results[selIdx]
									var combined strings.Builder
									if cur.Stdout != "" {
										combined.WriteString(cur.Stdout)
									}
									if cur.Stderr != "" {
										if combined.Len() > 0 {
											combined.WriteString("\n--- STDERR ---\n")
										}
										combined.WriteString(cur.Stderr)
									}
									if cur.Error != "" && combined.Len() == 0 {
										combined.WriteString("Error: " + cur.Error)
									}
									ui.Text(combined.String()).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text))
								}
							})
						})
					})
				})

				ui.Show(func() bool { return st.StatusText.Get() != "" }, func() {
					ui.Text(st.StatusText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				})
			})
		})
	})
}
