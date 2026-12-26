/**
 * @file playbook_view.go
 * @brief Visual Zero-JSON Multi-Step Playbook Builder inside the Unified Automation & Cluster Center,
 *        supporting visual step cards, 1-click QuickBar command insertion, open-tab/cluster execution,
 *        and encrypted Vault persistence while preserving SpecJSON & VarsText signal compatibility.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// PlaybookUIState holds reactive state for the Visual Multi-Step Runbook Playbook Builder.
type PlaybookUIState struct {
	Open         *ui.Signal[bool]
	Running      *ui.Signal[bool]
	SelectedID   *ui.Signal[string]
	SpecJSON     *ui.Signal[string]
	DraftTitle   *ui.Signal[string]
	TargetChoice *ui.Signal[string] // "active", "tab:<id>", or "batch"
	VarsText     *ui.Signal[string]
	Results      *ui.Signal[[]playbook.StepResult]
	StatusText   *ui.Signal[string]

	mu       sync.Mutex
	cancelFn context.CancelFunc
}

// NewPlaybookUIState initializes reactive signals for Playbook Studio seeded with the first built-in template.
func NewPlaybookUIState() *PlaybookUIState {
	builtins := playbook.BuiltInPlaybooks()
	first := builtins[0]
	return &PlaybookUIState{
		Open:         ui.NewSignal(false),
		Running:      ui.NewSignal(false),
		SelectedID:   ui.NewSignal(first.ID),
		SpecJSON:     ui.NewSignal(playbook.FormatSpecJSON(first)),
		DraftTitle:   ui.NewSignal(first.Name),
		TargetChoice: ui.NewSignal("active"),
		VarsText:     ui.NewSignal(""),
		Results:      ui.NewSignalFunc([]playbook.StepResult{}, nil),
		StatusText:   ui.NewSignal(""),
	}
}

func (a *AppState) currentVisualPlaybookSpecPeek() playbook.Spec {
	if a == nil || a.PlaybookUI == nil {
		return playbook.Spec{ID: "pb-draft", Name: "New Playbook"}
	}
	if sp, err := playbook.ParseSpecJSON(a.PlaybookUI.SpecJSON.Peek()); err == nil {
		return sp
	}
	builtins := playbook.BuiltInPlaybooks()
	if len(builtins) > 0 {
		return builtins[0]
	}
	return playbook.Spec{
		ID:   "pb-draft",
		Name: "New Playbook",
		Steps: []playbook.Step{
			{Name: "Step 1", Kind: playbook.StepExec, Command: "uname -a", TimeoutMS: 30000},
		},
	}
}

func (a *AppState) syncVisualPlaybookSpec(sp playbook.Spec) {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	if strings.TrimSpace(sp.Name) == "" {
		sp.Name = "Untitled Playbook"
	}
	if len(sp.Steps) == 0 {
		sp.Steps = []playbook.Step{{Name: "Step 1", Kind: playbook.StepExec, Command: "echo ok", TimeoutMS: 15000}}
	}
	if sp.ID == "" {
		sp.ID = fmt.Sprintf("pb-user-%d", time.Now().UnixNano())
	}
	a.PlaybookUI.DraftTitle.Set(sp.Name)
	a.PlaybookUI.SpecJSON.Set(playbook.FormatSpecJSON(sp))
}

func (a *AppState) mutateVisualPlaybook(fn func(*playbook.Spec)) {
	sp := a.currentVisualPlaybookSpecPeek()
	fn(&sp)
	a.syncVisualPlaybookSpec(sp)
}

// CreateNewBlankPlaybook initializes a brand-new user playbook with one editable visual command step.
func (a *AppState) CreateNewBlankPlaybook() {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	sp := playbook.Spec{
		ID:      fmt.Sprintf("pb-user-%d", time.Now().UnixNano()),
		Name:    a.TP("pb.new_default_name"),
		BuiltIn: false,
		Steps: []playbook.Step{
			{
				Name:      a.TP("pb.step_default_name"),
				Kind:      playbook.StepExec,
				Command:   "uname -a && uptime",
				TimeoutMS: 30000,
				OnError:   playbook.PolicyAbort,
			},
		},
	}
	a.PlaybookUI.SelectedID.Set(sp.ID)
	a.PlaybookUI.VarsText.Set("")
	a.PlaybookUI.Results.Set([]playbook.StepResult{})
	a.PlaybookUI.StatusText.Set("")
	a.syncVisualPlaybookSpec(sp)
}

// AllPlaybooks returns built-in DevOps starter playbooks followed by user-saved playbooks from Vault.
func (a *AppState) AllPlaybooks() []playbook.Spec {
	out := append([]playbook.Spec(nil), playbook.BuiltInPlaybooks()...)
	if a != nil && a.UserPlaybooks != nil {
		out = append(out, a.UserPlaybooks.Peek()...)
	}
	return out
}

// OpenPlaybookStudioModal opens the Unified Automation & Cluster Center on the Visual Playbook Builder tab.
func (a *AppState) OpenPlaybookStudioModal() {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	if a.BatchUI != nil {
		a.BatchUI.Open.Set(false)
	}
	if a.ExpectUI != nil {
		a.ExpectUI.Open.Set(false)
	}
	if a.CmdBlocksUI != nil {
		a.CmdBlocksUI.Open.Set(false)
	}
	if sp, err := playbook.ParseSpecJSON(a.PlaybookUI.SpecJSON.Peek()); err == nil {
		a.PlaybookUI.DraftTitle.Set(sp.Name)
	}
	a.PlaybookUI.StatusText.Set("")
	a.PlaybookUI.Open.Set(true)
}

// SelectPlaybookByID loads the chosen Playbook into the Visual Step Builder and pre-fills discovered variable defaults.
func (a *AppState) SelectPlaybookByID(id string) {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	for _, pb := range a.AllPlaybooks() {
		if pb.ID == id {
			a.PlaybookUI.SelectedID.Set(pb.ID)
			a.PlaybookUI.DraftTitle.Set(pb.Name)
			a.PlaybookUI.SpecJSON.Set(playbook.FormatSpecJSON(pb))
			vars := playbook.ExtractTemplateVars(pb)
			keys := make([]string, 0, len(vars))
			for k := range vars {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var lines []string
			for _, k := range keys {
				lines = append(lines, k+"="+vars[k])
			}
			a.PlaybookUI.VarsText.Set(strings.Join(lines, "\n"))
			a.PlaybookUI.Results.Set([]playbook.StepResult{})
			return
		}
	}
}

// SavePlaybookFromStudio persists the current visual playbook into `UserPlaybooks` + `vault.json`.
func (a *AppState) SavePlaybookFromStudio() (playbook.Spec, error) {
	if a == nil || a.PlaybookUI == nil {
		return playbook.Spec{}, errors.New("playbook studio unavailable")
	}
	sp, err := playbook.ParseSpecJSON(a.PlaybookUI.SpecJSON.Peek())
	if err != nil {
		a.PlaybookUI.StatusText.Set("Invalid Playbook: " + err.Error())
		return playbook.Spec{}, err
	}
	if title := strings.TrimSpace(a.PlaybookUI.DraftTitle.Peek()); title != "" {
		sp.Name = title
	}
	if sp.BuiltIn || strings.HasPrefix(sp.ID, "builtin-") {
		sp.BuiltIn = false
		sp.ID = fmt.Sprintf("pb-user-%d", time.Now().UnixNano())
	}

	cur := append([]playbook.Spec(nil), a.UserPlaybooks.Peek()...)
	replaced := false
	for i := range cur {
		if cur[i].ID == sp.ID {
			cur[i] = sp
			replaced = true
			break
		}
	}
	if !replaced {
		cur = append(cur, sp)
	}
	a.UserPlaybooks.Set(cur)
	_ = a.SaveVault()
	a.PlaybookUI.SelectedID.Set(sp.ID)
	a.syncVisualPlaybookSpec(sp)
	a.PlaybookUI.StatusText.Set(a.TP("pb.saved_msg") + ": " + sp.Name)
	return sp, nil
}

// DeleteSelectedUserPlaybook deletes a user-saved playbook by ID.
func (a *AppState) DeleteSelectedUserPlaybook(id string) {
	if a == nil || a.UserPlaybooks == nil || strings.HasPrefix(id, "builtin-") {
		return
	}
	var kept []playbook.Spec
	for _, pb := range a.UserPlaybooks.Peek() {
		if pb.ID != id {
			kept = append(kept, pb)
		}
	}
	a.UserPlaybooks.Set(kept)
	_ = a.SaveVault()
	builtins := playbook.BuiltInPlaybooks()
	if len(builtins) > 0 {
		a.SelectPlaybookByID(builtins[0].ID)
	}
}

func parseKeyValueLines(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if eq := strings.IndexByte(line, '='); eq > 0 {
			out[strings.TrimSpace(line[:eq])] = strings.TrimSpace(line[eq+1:])
		}
	}
	return out
}

// CancelActivePlaybook aborts any running Playbook execution.
func (a *AppState) CancelActivePlaybook() {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	a.PlaybookUI.mu.Lock()
	cancel := a.PlaybookUI.cancelFn
	a.PlaybookUI.cancelFn = nil
	a.PlaybookUI.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (a *AppState) buildPlaybookTargetEnvForTab(targetTab *TabSession) playbook.TargetEnv {
	var env playbook.TargetEnv
	if targetTab == nil {
		return env
	}
	if !targetTab.IsLocalTerm && targetTab.Session() != nil {
		if sshSess, ok := targetTab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			env.VFS = sshSess
			env.Exec = func(ctx context.Context, cmd string) (string, string, int, error) {
				var outB, errB bytes.Buffer
				runErr := sshSess.ExecStream(ctx, cmd, nil, &outB, &errB)
				if runErr != nil {
					var exitErr *ssh.ExitError
					if errors.As(runErr, &exitErr) {
						return outB.String(), errB.String(), exitErr.ExitStatus(), nil
					}
					return outB.String(), errB.String(), -1, runErr
				}
				return outB.String(), errB.String(), 0, nil
			}
			env.DialTCP = func(ctx context.Context, addr string) error {
				c, dErr := sshSess.Dialer().DialContext(ctx, "tcp", addr)
				if dErr != nil {
					return dErr
				}
				return c.Close()
			}
		} else if vfs, ok := targetTab.Session().(protocol.VFSSession); ok {
			env.VFS = vfs
		}
	} else if targetTab.IsLocalTerm {
		env.Exec = func(ctx context.Context, cmd string) (string, string, int, error) {
			var c *exec.Cmd
			if runtime.GOOS == "windows" {
				if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
					enc := sysfallback.EncodePowerShellUTF16LEBase64(cmd)
					c = exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", enc)
				} else {
					c = exec.CommandContext(ctx, sysfallback.ResolveHostWindowsCmdExe(), "/d", "/s", "/c", sysfallback.PrependCmdUTF8(cmd))
				}
			} else {
				c = exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", sysfallback.PrependStandardPOSIXPath(cmd))
			}
			sysfallback.HideSubprocessWindow(c)
			var outB, errB bytes.Buffer
			c.Stdout = &outB
			c.Stderr = &errB
			runErr := c.Run()
			outStr := outB.String()
			errStr := errB.String()
			if runtime.GOOS == "windows" {
				outStr = sysfallback.NormalizeWindowsCommandOutput(outB.Bytes())
				errStr = sysfallback.NormalizeWindowsCommandOutput(errB.Bytes())
			}
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) {
					return outStr, errStr, exitErr.ExitCode(), nil
				}
				return outStr, errStr, -1, runErr
			}
			return outStr, errStr, 0, nil
		}
	}
	return env
}

// ExecutePlaybookSelectedTarget dispatches the visual playbook to the selected tab or forwards exec steps to Cluster Batch.
func (a *AppState) ExecutePlaybookSelectedTarget() {
	if a == nil || a.PlaybookUI == nil {
		return
	}
	choice := a.PlaybookUI.TargetChoice.Peek()
	if choice == "batch" {
		sp := a.currentVisualPlaybookSpecPeek()
		overrideVars := parseKeyValueLines(a.PlaybookUI.VarsText.Peek())
		merged := playbook.ExtractTemplateVars(sp)
		for k, v := range overrideVars {
			if v != "" {
				merged[k] = v
			}
		}
		var cmds []string
		for _, stp := range sp.Steps {
			if stp.Kind == playbook.StepExec && strings.TrimSpace(stp.Command) != "" {
				cmds = append(cmds, playbook.ExpandVars(strings.TrimSpace(stp.Command), merged))
			}
		}
		if len(cmds) > 0 {
			a.SendCommandToBatchTab(strings.Join(cmds, " && "))
			a.ExecuteClusterBatchRun()
			return
		}
	}
	if strings.HasPrefix(choice, "tab:") {
		if t := a.findTabByIDPeek(strings.TrimPrefix(choice, "tab:")); t != nil {
			a.ExecutePlaybookOnTab(t)
			return
		}
	}
	a.ExecutePlaybookOnTab(a.ActiveTab())
}

// ExecutePlaybookOnTab runs the current `PlaybookUI.SpecJSON` against targetTab (SSH or Local Shell).
func (a *AppState) ExecutePlaybookOnTab(targetTab *TabSession) {
	if a == nil || a.PlaybookUI == nil || a.PlaybookUI.Running.Peek() {
		return
	}
	st := a.PlaybookUI
	if targetTab == nil {
		targetTab = a.ActiveTab()
	}
	if targetTab == nil {
		st.StatusText.Set(a.TP("pb.need_open_tab"))
		return
	}

	spec, err := playbook.ParseSpecJSON(st.SpecJSON.Peek())
	if err != nil {
		st.StatusText.Set("Invalid Playbook: " + err.Error())
		return
	}
	overrideVars := parseKeyValueLines(st.VarsText.Peek())
	env := a.buildPlaybookTargetEnvForTab(targetTab)

	initSteps := make([]playbook.StepResult, len(spec.Steps))
	for i, sItem := range spec.Steps {
		initSteps[i] = playbook.StepResult{
			Index:  i,
			Name:   sItem.Name,
			Kind:   sItem.Kind,
			Status: playbook.StatusPending,
		}
	}
	st.Results.Set(initSteps)
	st.Running.Set(true)
	st.StatusText.Set("Running Playbook `" + spec.Name + "` on " + targetTab.Title.Peek() + "...")

	ctx, cancel := context.WithCancel(context.Background())
	st.mu.Lock()
	st.cancelFn = cancel
	st.mu.Unlock()

	go func() {
		defer cancel()
		rep := playbook.Run(ctx, spec, overrideVars, env, func(upd playbook.StepResult) {
			a.PostUI(func() {
				cur := append([]playbook.StepResult(nil), st.Results.Peek()...)
				if upd.Index >= 0 && upd.Index < len(cur) {
					cur[upd.Index] = upd
					st.Results.Set(cur)
				}
			})
		})

		a.PostUI(func() {
			st.Results.Set(rep.Steps)
			st.Running.Set(false)
			verdict := "SUCCEEDED"
			if !rep.Succeeded {
				verdict = "FAILED"
			}
			msg := fmt.Sprintf("Playbook %s (%s in %s)", verdict, rep.PlaybookName, rep.Duration.Round(time.Millisecond))
			st.StatusText.Set(msg)
			a.StatusBanner.Set(msg)
		})
	}()
}

// RenderPlaybookStudioDialog mounts the Visual Zero-JSON Playbook Builder inside the Unified Automation & Cluster Center.
func localizedPlaybookTitle(app *AppState, pb playbook.Spec) string {
	if pb.BuiltIn && app != nil {
		key := "pb.tpl." + pb.ID
		if tr := app.T(key); tr != key {
			return tr
		}
	}
	return pb.Name
}

func RenderPlaybookStudioDialog(app *AppState) {
	if app == nil || app.PlaybookUI == nil {
		return
	}
	st := app.PlaybookUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "pb.center_title", 1100, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			renderUnifiedAutomationStudioHeader(app, AutoStudioTabPlaybook)

			// Main 3-Pane Visual Layout: Left Playbook Library | Center Visual Step Cards | Right Execution Timeline
			ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Height(400)).Children(func() {
				// 1. Left: Templates & Saved Playbooks + [+ New Playbook]
				ui.Column().Style(
					s.Width(210),
					s.Height(s.Fill),
					s.Padding(6),
					s.Gap(6),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Shrink(0),
				).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("pb.lib_heading")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							GhostPillButton(app.T("pb.new_btn"), app.TP("pb.new_btn"), true, func() {
								app.CreateNewBlankPlaybook()
							})
						})
					})

					ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							_ = app.UserPlaybooks.Get()
							allPBs := app.AllPlaybooks()
							selID := st.SelectedID.Get()
							ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
								for _, item := range allPBs {
									pb := item
									isSel := pb.ID == selID
									badge := app.T("pb.badge_custom")
									if pb.BuiltIn {
										badge = app.T("pb.badge_tpl")
									}
									ui.ButtonBase().
										OnClick(func() { app.SelectPlaybookByID(pb.ID) }).
										Style(
											s.Width(s.Fill),
											s.Padding(6, 8),
											s.Radius(4),
											s.Background(func() s.Color {
												if isSel {
													return s.Palette.Accent.Alpha(0.16)
												}
												return s.Palette.Surface
											}()),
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
											ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
												ui.Text(localizedPlaybookTitle(app, pb)).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
												ui.Text(fmt.Sprintf("[%s] %d %s", badge, len(pb.Steps), app.T("pb.steps_unit"))).
													Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
											})
										})
								}
							})
						})
					})
				})

				// 2. Center: Visual Zero-JSON Step Builder + Variable Override Input + Target Picker
				ui.Column().Style(s.Grow(1), s.Height(s.Fill), s.Gap(6), s.MinWidth(0)).Children(func() {
					// Playbook Title Row + [+ Add Step] + [Pick from Snippets]
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.TextInput(st.DraftTitle).
							Placeholder(app.TF("pb.title_ph")).
							OnChange(func() {
								newName := strings.TrimSpace(st.DraftTitle.Peek())
								if newName != "" {
									sp := app.currentVisualPlaybookSpecPeek()
									if sp.Name != newName {
										sp.Name = newName
										st.SpecJSON.Set(playbook.FormatSpecJSON(sp))
									}
								}
							}).
							Style(s.Grow(1), s.MinWidth(0))

						ui.Dynamic(func() {
							_ = app.Locale.Get()
							GhostPillButton(app.T("pb.add_step_btn"), app.TP("pb.add_step_btn"), true, func() {
								app.mutateVisualPlaybook(func(sp *playbook.Spec) {
									sp.Steps = append(sp.Steps, playbook.Step{
										Name:      fmt.Sprintf("%s %d", app.TP("pb.step_prefix"), len(sp.Steps)+1),
										Kind:      playbook.StepExec,
										Command:   "echo ok",
										TimeoutMS: 30000,
										OnError:   playbook.PolicyAbort,
									})
								})
							})
							ui.ButtonBase().
								Label(app.T("pb.from_snippet_btn")).
								PopoverMenuButton(func(m *ui.Menu) {
									n := 0
									for _, qcItem := range app.QuickCommands.Peek() {
										qc := qcItem
										if qc.IsHex || strings.TrimSpace(qc.Payload) == "" {
											continue
										}
										if n >= 24 {
											break
										}
										n++
										m.Item(qc.Label).Subtitle(truncateSingleLine(qc.Payload, 40)).OnClick(func() {
											app.mutateVisualPlaybook(func(sp *playbook.Spec) {
												sp.Steps = append(sp.Steps, playbook.Step{
													Name:      qc.Label,
													Kind:      playbook.StepExec,
													Command:   strings.TrimSpace(qc.Payload),
													TimeoutMS: 30000,
													OnError:   playbook.PolicyAbort,
												})
											})
										})
									}
								}).
								Style(
									s.Height(24),
									s.Padding(0, 8),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(app.T("pb.from_snippet_btn")).Style(s.FontSize(10.5))
								})
						})
					})

					// Visual Step Cards ScrollView (permanently mounted outside ui.Dynamic!)
					ui.ScrollView().Style(
						s.Grow(1),
						s.Width(s.Fill),
						s.Padding(6, 10, 6, 6),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							sp, err := playbook.ParseSpecJSON(st.SpecJSON.Get())
							if err != nil {
								sp = app.currentVisualPlaybookSpecPeek()
							}
							ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
								for idx := range sp.Steps {
									stepIdx := idx
									stp := sp.Steps[stepIdx]
									renderVisualPlaybookStepCard(app, stepIdx, len(sp.Steps), stp)
								}
							})
						})
					})

					// Compact Variables Bar (st.VarsText stays permanently mounted with exact placeholder for TestPhase49!)
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return app.T("pb.vars_hint") }).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						RenderPopupEditPillButton(app, app.TP("pb.vars_hint"), st.VarsText, false, nil)
					})
					ui.TextArea(st.VarsText).
						Placeholder("service=nginx\nlocal_bin=./dist/app").
						Style(s.Font("monospace"), s.Width(s.Fill), s.Height(46))

					// Bottom Target Picker + Save / Delete / Run Controls
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						selID := st.SelectedID.Get()
						running := st.Running.Get()
						targetOpts := []string{"active"}
						targetLabels := map[string]string{
							"active": app.T("pb.target_active"),
						}
						for _, tItem := range app.Tabs.Get() {
							if tItem.Kind == TabKindEditor || tItem.Mode.Get() == string(ViewModeDesktop) {
								continue
							}
							k := "tab:" + tItem.ID
							targetOpts = append(targetOpts, k)
							targetLabels[k] = tItem.Title.Get()
						}
						if len(app.EligibleBatchSSHBookmarks()) > 0 {
							targetOpts = append(targetOpts, "batch")
							targetLabels["batch"] = app.T("pb.target_cluster_batch")
						}

						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
								ui.Button(app.T("pb.save_btn")).OnClick(func() { _, _ = app.SavePlaybookFromStudio() })
								if !strings.HasPrefix(selID, "builtin-") {
									ui.Button(app.T("pb.delete_btn")).OnClick(func() { app.DeleteSelectedUserPlaybook(selID) })
								}
							})
							ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
								ui.SelectNamed(st.TargetChoice, targetOpts, func(v string) string {
									if l, ok := targetLabels[v]; ok {
										return l
									}
									return v
								}).Style(s.Width(170), s.MinWidth(0))

								if running {
									ui.Button(app.T("pb.stop_btn")).OnClick(func() { app.CancelActivePlaybook() })
								} else {
									ui.PrimaryButton(app.T("pb.run_btn")).OnClick(func() { app.ExecutePlaybookSelectedTarget() })
								}
							})
						})
					})
				})

				// 3. Right: Live Step Execution Progress & Output Timeline
				ui.ScrollView().Style(
					s.Width(250),
					s.Height(s.Fill),
					s.Padding(8, 10, 8, 8),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Shrink(0),
				).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						steps := st.Results.Get()
						if len(steps) == 0 {
							ui.Text(app.T("pb.timeline_empty")).
								Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
							return
						}
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							for _, sr := range steps {
								col := "#94a3b8"
								switch sr.Status {
								case playbook.StatusSucceeded:
									col = "#22c55e"
								case playbook.StatusFailed:
									col = "#ef4444"
								case playbook.StatusRunning:
									col = "#38bdf8"
								}
								ui.Column().Style(
									s.Width(s.Fill),
									s.Padding(6, 8),
									s.Gap(3),
									s.Radius(4),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(fmt.Sprintf("#%d %s", sr.Index+1, sr.Name)).
										Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true))
									ui.Text(fmt.Sprintf("%s · %s", strings.ToUpper(string(sr.Status)), sr.Duration.Round(time.Millisecond))).
										Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Hex(col)))
									if sr.Output != "" {
										ui.Text(sr.Output).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
									}
									if sr.Error != "" {
										ui.Text(sr.Error).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Danger))
									}
								})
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
}

func renderVisualPlaybookStepCard(app *AppState, idx int, total int, stp playbook.Step) {
	nameSig := ui.NewSignal(stp.Name)
	kindVal := string(stp.Kind)
	if kindVal == "" {
		kindVal = string(playbook.StepExec)
	}
	kindSig := ui.NewSignal(kindVal)
	cmdSig := ui.NewSignal(stp.Command)
	assertSig := ui.NewSignal(stp.AssertContains)
	addrSig := ui.NewSignal(stp.TargetAddr)
	localSig := ui.NewSignal(stp.LocalPath)
	remoteSig := ui.NewSignal(stp.RemotePath)
	durSig := ui.NewSignal(strconv.Itoa(max(500, stp.DurationMS)))

	polVal := "abort"
	if stp.RetryCount > 0 {
		polVal = "retry2"
	} else if stp.OnError == playbook.PolicyContinue {
		polVal = "continue"
	}
	polSig := ui.NewSignal(polVal)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(7, 8),
		s.Gap(5),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Row 1: Step Badge + Step Name + Kind Selector + Move Up/Down + Delete
		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(fmt.Sprintf("#%d", idx+1)).
				Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))

			ui.TextInput(nameSig).
				Placeholder(app.T("pb.step_name_ph")).
				OnChange(func() {
					v := nameSig.Peek()
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx < len(sp.Steps) {
							sp.Steps[idx].Name = v
						}
					})
				}).
				Style(s.Grow(1), s.MinWidth(0))

			kinds := []string{
				string(playbook.StepExec),
				string(playbook.StepWaitTCP),
				string(playbook.StepSleep),
				string(playbook.StepUpload),
				string(playbook.StepDownload),
			}
			ui.SelectNamed(kindSig, kinds, func(k string) string {
				return app.T("pb.kind_" + k)
			}).OnChange(func() {
				nk := playbook.StepKind(kindSig.Peek())
				app.mutateVisualPlaybook(func(sp *playbook.Spec) {
					if idx < len(sp.Steps) {
						sp.Steps[idx].Kind = nk
					}
				})
			}).Style(s.Width(112), s.MinWidth(0))

			if idx > 0 {
				GhostPillButton("↑", app.TP("pb.move_up"), false, func() {
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx > 0 && idx < len(sp.Steps) {
							sp.Steps[idx-1], sp.Steps[idx] = sp.Steps[idx], sp.Steps[idx-1]
						}
					})
				})
			}
			if idx+1 < total {
				GhostPillButton("↓", app.TP("pb.move_down"), false, func() {
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx+1 < len(sp.Steps) {
							sp.Steps[idx+1], sp.Steps[idx] = sp.Steps[idx], sp.Steps[idx+1]
						}
					})
				})
			}
			if total > 1 {
				GhostIconButton(IconTrash, app.TP("common.delete"), false, func() {
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx < len(sp.Steps) && len(sp.Steps) > 1 {
							sp.Steps = append(sp.Steps[:idx], sp.Steps[idx+1:]...)
						}
					})
				})
			}
		})

		// Row 2: Kind-specific clean visual controls
		switch stp.Kind {
		case playbook.StepWaitTCP:
			ui.TextInput(addrSig).
				Placeholder("127.0.0.1:80").
				OnChange(func() {
					v := addrSig.Peek()
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx < len(sp.Steps) {
							sp.Steps[idx].TargetAddr = v
						}
					})
				}).
				Style(s.Font("monospace"), s.Width(s.Fill))

		case playbook.StepSleep:
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("pb.sleep_ms_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(durSig).
					Keyboard(ui.KeyboardNumber).
					OnChange(func() {
						ms, _ := strconv.Atoi(strings.TrimSpace(durSig.Peek()))
						if ms > 0 {
							app.mutateVisualPlaybook(func(sp *playbook.Spec) {
								if idx < len(sp.Steps) {
									sp.Steps[idx].DurationMS = ms
								}
							})
						}
					}).
					Style(s.Font("monospace"), s.Width(100))
			})

		case playbook.StepUpload, playbook.StepDownload:
			ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				ui.TextInput(localSig).
					Placeholder(app.T("pb.local_path_ph")).
					OnChange(func() {
						v := localSig.Peek()
						app.mutateVisualPlaybook(func(sp *playbook.Spec) {
							if idx < len(sp.Steps) {
								sp.Steps[idx].LocalPath = v
							}
						})
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
				ui.TextInput(remoteSig).
					Placeholder(app.T("pb.remote_path_ph")).
					OnChange(func() {
						v := remoteSig.Peek()
						app.mutateVisualPlaybook(func(sp *playbook.Spec) {
							if idx < len(sp.Steps) {
								sp.Steps[idx].RemotePath = v
							}
						})
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
			})

		default:
			ui.TextInput(cmdSig).
				Placeholder(app.T("pb.cmd_ph")).
				OnChange(func() {
					v := cmdSig.Peek()
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx < len(sp.Steps) {
							sp.Steps[idx].Command = v
						}
					})
				}).
				Style(s.Font("monospace"), s.Width(s.Fill))

			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(assertSig).
					Placeholder(app.T("pb.assert_ph")).
					OnChange(func() {
						v := assertSig.Peek()
						app.mutateVisualPlaybook(func(sp *playbook.Spec) {
							if idx < len(sp.Steps) {
								sp.Steps[idx].AssertContains = v
							}
						})
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))

				ui.SelectNamed(polSig, []string{"abort", "continue", "retry2"}, func(p string) string {
					return app.T("pb.pol_" + p)
				}).OnChange(func() {
					sel := polSig.Peek()
					app.mutateVisualPlaybook(func(sp *playbook.Spec) {
						if idx < len(sp.Steps) {
							switch sel {
							case "continue":
								sp.Steps[idx].OnError = playbook.PolicyContinue
								sp.Steps[idx].RetryCount = 0
							case "retry2":
								sp.Steps[idx].OnError = playbook.PolicyAbort
								sp.Steps[idx].RetryCount = 2
							default:
								sp.Steps[idx].OnError = playbook.PolicyAbort
								sp.Steps[idx].RetryCount = 0
							}
						}
					})
				}).Style(s.Width(135), s.MinWidth(0))
			})
		}
	})
}
