// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_tmux_cron.go
 * @brief Remote `tmux` Persistent Session Manager and Visual `crontab` Atomic Editor inside the Ops Workbench.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/opsprobe"
)

// RefreshTabTmuxSessions probes active and detached `tmux` sessions on tab (SSH or Local).
func (a *AppState) RefreshTabTmuxSessions(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildTmuxDiscoveryCommand())
		list, pErr := opsprobe.ParseTmuxSessions(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if pErr != nil {
				a.StatusBanner.Set("tmux: " + pErr.Error())
				ops.TmuxSessions.Set([]opsprobe.TmuxSession{})
				return
			}
			if err != nil && len(list) == 0 {
				a.StatusBanner.Set("tmux probe error: " + err.Error())
				return
			}
			ops.TmuxSessions.Set(list)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// AttachOrCreateTabTmuxSession opens a new terminal tab running `tmux new-session -As <name>` against srcTab's host.
func (a *AppState) AttachOrCreateTabTmuxSession(srcTab *TabSession, sessionName string) *TabSession {
	if a == nil || srcTab == nil {
		return nil
	}
	attachCmd, err := opsprobe.BuildTmuxAttachOrCreateCommand(sessionName)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return nil
	}
	title := "tmux:" + strings.TrimSpace(sessionName)
	if srcTab.IsLocalTerm {
		nt := a.OpenLocalShellTab(title, "#10b981")
		if nt != nil && nt.Term != nil {
			go func() {
				time.Sleep(180 * time.Millisecond)
				nt.Term.Paste(attachCmd + "\n")
			}()
		}
		return nt
	}
	u, pErr := url.Parse(srcTab.RawURI)
	if pErr != nil {
		return nil
	}
	q := u.Query()
	q.Set("remote_command", attachCmd)
	q.Set("inject_osc", "false")
	u.RawQuery = q.Encode()
	return a.OpenProtocolSessionAsync(title, u.String(), "#10b981", ViewModeVT, nil, nil)
}

// KillTabTmuxSession terminates a named `tmux` session on tab and refreshes the list.
func (a *AppState) KillTabTmuxSession(tab *TabSession, sessionName string) {
	if a == nil || tab == nil {
		return
	}
	killCmd, err := opsprobe.BuildTmuxKillSessionCommand(sessionName)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, kErr := a.execOpsCommandOnTab(ctx, tab, killCmd)
		a.PostUI(func() {
			if kErr != nil {
				a.StatusBanner.Set("tmux kill failed: " + strings.TrimSpace(out))
				return
			}
			a.StatusBanner.Set("Terminated tmux session `" + sessionName + "`")
			a.RefreshTabTmuxSessions(tab)
		})
	}()
}

// RefreshTabCrontabs discovers both user `crontab -l` and system `/etc/cron*` entries on tab.
func (a *AppState) RefreshTabCrontabs(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildCrontabDiscoveryCommand())
		userText, jobs := opsprobe.ParseCrontabDiscovery(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if err != nil && len(jobs) == 0 && userText == "" {
				a.StatusBanner.Set("crontab probe error: " + err.Error())
				return
			}
			ops.UserCrontabRaw.Set(userText)
			ops.CronJobs.Set(jobs)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// OpenUserCrontabEditorModal opens the 5-field validated User Crontab Atomic Editor modal for tab.
func (a *AppState) OpenUserCrontabEditorModal(tab *TabSession) {
	if a == nil || a.CronEditUI == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	a.CronEditUI.TabID.Set(tab.ID)
	a.CronEditUI.Draft.Set(tab.OpsState.UserCrontabRaw.Peek())
	a.CronEditUI.ErrorText.Set("")
	a.CronEditUI.Open.Set(true)
}

// SaveUserCrontabAtomic validates the edited user crontab and installs it atomically via `crontab -`.
func (a *AppState) SaveUserCrontabAtomic() error {
	if a == nil || a.CronEditUI == nil {
		return fmt.Errorf("crontab editor unavailable")
	}
	st := a.CronEditUI
	tab := a.findTabByIDPeek(st.TabID.Peek())
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil {
		return fmt.Errorf("no target session tab")
	}

	draft := st.Draft.Peek()
	installCmd, err := opsprobe.BuildInstallUserCrontabCommand(draft)
	if err != nil {
		st.ErrorText.Set(err.Error())
		return err
	}
	st.ErrorText.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		out, runErr := a.execOpsCommandOnTab(ctx, tab, installCmd)
		a.PostUI(func() {
			if runErr != nil {
				st.ErrorText.Set("crontab install failed: " + strings.TrimSpace(out) + " (" + runErr.Error() + ")")
				return
			}
			st.Open.Set(false)
			a.StatusBanner.Set("Installed validated user crontab on " + tab.Title.Peek())
			a.RefreshTabCrontabs(tab)
		})
	}()
	return nil
}

// CronEditorUIState holds reactive state for the Atomic User Crontab Editor modal.
type CronEditorUIState struct {
	Open      *ui.Signal[bool]
	TabID     *ui.Signal[string]
	Draft     *ui.Signal[string]
	ErrorText *ui.Signal[string]
}

// NewCronEditorUIState creates reactive state for the Atomic User Crontab Editor dialog.
func NewCronEditorUIState() *CronEditorUIState {
	return &CronEditorUIState{
		Open:      ui.NewSignal(false),
		TabID:     ui.NewSignal(""),
		Draft:     ui.NewSignal(""),
		ErrorText: ui.NewSignal(""),
	}
}

func renderOpsTmuxList(app *AppState, tab *TabSession, ops *OpsManagerState) {
	ui.Row().Style(s.Padding(0, 6, 4, 6), s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		ui.TextInput(ops.NewTmuxName).
			Placeholder("session name (e.g. ops)").
			OnSubmit(func() {
				name := strings.TrimSpace(ops.NewTmuxName.Peek())
				if name == "" {
					name = "ops"
				}
				app.AttachOrCreateTabTmuxSession(tab, name)
			}).
			Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
		GhostPillButton(app.T("tmux.create_btn"), "tmux new-session -As", true, func() {
			name := strings.TrimSpace(ops.NewTmuxName.Peek())
			if name == "" {
				name = "ops"
			}
			app.AttachOrCreateTabTmuxSession(tab, name)
		})
		GhostPillButton(app.T("ui.refresh"), "tmux list-sessions", false, func() {
			app.RefreshTabTmuxSessions(tab)
		})
		GhostPillButton(app.T("cron.open_tmux_topo"), app.TP("tmux.title"), false, func() {
			app.OpenTmuxManagerModal(tab)
		})
	})

	ui.Dynamic(func() {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		all := ops.TmuxSessions.Get()
	var filtered []opsprobe.TmuxSession
	for _, ts := range all {
		if q != "" && !strings.Contains(strings.ToLower(ts.Name), q) {
			continue
		}
		filtered = append(filtered, ts)
	}
	if len(filtered) == 0 {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(6)).Children(func() {
			ui.Text(app.T("ops.no_tmux")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		})
		return
	}

	ui.Column().Style(s.Padding(2, 6, 8, 6), s.Gap(5), s.Width(s.Fill)).Children(func() {
		for _, item := range filtered {
			ts := item
			stateTxt := "detached"
			col := "#94a3b8"
			if ts.Attached {
				stateTxt = "attached"
				col = "#22c55e"
			}
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(6, 8),
				s.Gap(4),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text("● "+ts.Name).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex(col)))
					ui.Text(fmt.Sprintf("%d win · %s", ts.Windows, stateTxt)).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
				})
				if ts.CreatedAt != "" {
					ui.Text(ts.CreatedAt+" · "+ts.Size).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				}
				ui.Row().Style(s.Gap(4)).Children(func() {
					GhostPillButton(app.T("tmux.attach_btn"), "Attach in new terminal tab", true, func() {
						app.AttachOrCreateTabTmuxSession(tab, ts.Name)
					})
					GhostPillButton(app.T("tmux.kill_btn"), "tmux kill-session", false, func() {
						app.KillTabTmuxSession(tab, ts.Name)
					})
				})
			})
		}
	})
	})
}

func renderOpsCrontabList(app *AppState, tab *TabSession, ops *OpsManagerState) {
	ui.Row().Style(s.Padding(0, 6, 4, 6), s.Gap(4), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		GhostPillButton(app.T("cron.edit_btn"), "Edit user crontab atomically", true, func() {
			app.OpenUserCrontabEditorModal(tab)
		})
		GhostPillButton(app.T("ui.refresh"), "Refresh crontabs", false, func() {
			app.RefreshTabCrontabs(tab)
		})
	})

	ui.Dynamic(func() {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		all := ops.CronJobs.Get()
	var filtered []opsprobe.CronJob
	for _, cj := range all {
		if q != "" &&
			!strings.Contains(strings.ToLower(cj.Command), q) &&
			!strings.Contains(strings.ToLower(cj.Schedule), q) &&
			!strings.Contains(strings.ToLower(cj.Source), q) {
			continue
		}
		filtered = append(filtered, cj)
	}
	if len(filtered) == 0 {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(6)).Children(func() {
			ui.Text(app.T("ops.no_cron")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		})
		return
	}

	ui.Column().Style(s.Padding(2, 6, 8, 6), s.Gap(5), s.Width(s.Fill)).Children(func() {
		for _, item := range filtered {
			cj := item
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(6, 8),
				s.Gap(3),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(cj.Schedule).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
					ui.Text(cj.Source).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
				})
				ui.Text(cj.Summary).Style(s.FontSize(10), s.TextColor(s.Palette.Success), s.SingleLine(true))
				ui.Text(cj.Command).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Text), s.SingleLine(true))
			})
		}
	})
	})
}

type parsedDraftCronLine struct {
	LineIndex int
	Schedule  string
	Command   string
}

func parseDraftCronLines(raw string) []parsedDraftCronLine {
	var out []parsedDraftCronLine
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for idx, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "@") {
			fields := strings.Fields(t)
			if len(fields) >= 2 {
				out = append(out, parsedDraftCronLine{
					LineIndex: idx,
					Schedule:  fields[0],
					Command:   strings.TrimSpace(strings.TrimPrefix(t, fields[0])),
				})
			}
			continue
		}
		fields := strings.Fields(t)
		if len(fields) >= 6 {
			sched := strings.Join(fields[:5], " ")
			cmdStart := 0
			pos := 0
			for f := 0; f < 5; f++ {
				for pos < len(t) && (t[pos] == ' ' || t[pos] == '\t') {
					pos++
				}
				for pos < len(t) && t[pos] != ' ' && t[pos] != '\t' {
					pos++
				}
				cmdStart = pos
			}
			out = append(out, parsedDraftCronLine{
				LineIndex: idx,
				Schedule:  sched,
				Command:   strings.TrimSpace(t[cmdStart:]),
			})
		}
	}
	return out
}

func removeDraftCronLineAt(raw string, targetIdx int) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if targetIdx < 0 || targetIdx >= len(lines) {
		return raw
	}
	next := append(lines[:targetIdx], lines[targetIdx+1:]...)
	return strings.TrimRight(strings.Join(next, "\n"), "\n")
}

// RenderCrontabEditorModal mounts the Visual Zero-Syntax Schedule Builder & Validated Atomic Crontab Studio.
func RenderCrontabEditorModal(app *AppState) {
	if app == nil || app.CronEditUI == nil {
		return
	}
	st := app.CronEditUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		aux := getV220Aux(app)
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "cron.modal_title", 960, 0)

		ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconServer, "cron.modal_title", "", nil, func() {
				st.Open.Set(false)
			})

			// 1. Visual Schedule Composer Card (1-Click Frequency Presets + Dropdowns + Command)
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(10, 12),
				s.Gap(7),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("cron.quick_freq") + ":").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						presets := []struct {
							key                  string
							min, hour, dom, dow string
						}{
							{"cron.freq_5m", "*/5", "*", "*", "*"},
							{"cron.freq_15m", "*/15", "*", "*", "*"},
							{"cron.freq_hourly", "0", "*", "*", "*"},
							{"cron.freq_daily2", "0", "2", "*", "*"},
							{"cron.freq_weekly", "0", "3", "*", "0"},
							{"cron.freq_monthly", "0", "4", "1", "*"},
						}
						for _, item := range presets {
							pr := item
							ChipButton(app.T(pr.key), pr.min+" "+pr.hour+" "+pr.dom+" * "+pr.dow, false, func() {
								aux.cronMin.Set(pr.min)
								aux.cronHour.Set(pr.hour)
								aux.cronDom.Set(pr.dom)
								aux.cronMon.Set("*")
								aux.cronDow.Set(pr.dow)
							})
						}
					})
				})

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(2), s.Width(78), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("cron.col_min") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(aux.cronMin, []string{"*", "*/5", "*/10", "*/15", "*/30", "0", "15", "30", "45"}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
					ui.Column().Style(s.Gap(2), s.Width(78), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("cron.col_hour") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(aux.cronHour, []string{"*", "*/2", "*/6", "*/12", "0", "1", "2", "3", "4", "6", "8", "12", "18"}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
					ui.Column().Style(s.Gap(2), s.Width(74), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("cron.col_dom") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(aux.cronDom, []string{"*", "1", "15"}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
					ui.Column().Style(s.Gap(2), s.Width(80), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("cron.month_lbl") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(aux.cronMon, []string{"*", "*/3", "*/6", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
					ui.Column().Style(s.Gap(2), s.Width(74), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("cron.col_dow") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(aux.cronDow, []string{"*", "0", "1", "1-5", "6"}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
					ui.Column().Style(s.Gap(2), s.Grow(1), s.Basis(0), s.MinWidth(160)).Children(func() {
						ui.Text(func() string { return app.T("cron.col_cmd") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.TextInput(aux.cronCmd).
							Placeholder("/usr/local/bin/backup.sh").
							Style(s.Font("monospace"), s.Width(s.Fill), s.MinWidth(0))
					})
					SecondaryButton(func() string { return app.T("cron.add_rule_btn") }, func() {
						cmd := strings.TrimSpace(aux.cronCmd.Peek())
						if cmd == "" {
							return
						}
						monVal := strings.TrimSpace(aux.cronMon.Peek())
						if monVal == "" {
							monVal = "*"
						}
						newLine := fmt.Sprintf("%s %s %s %s %s %s",
							aux.cronMin.Peek(), aux.cronHour.Peek(), aux.cronDom.Peek(), monVal, aux.cronDow.Peek(), cmd)
						cur := strings.TrimRight(st.Draft.Peek(), "\n")
						if cur == "" {
							st.Draft.Set(newLine)
						} else {
							st.Draft.Set(cur + "\n" + newLine)
						}
						aux.cronCmd.Set("")
						st.ErrorText.Set("")
					})
				})
			})

			// 2. Active Parsed Jobs Visual List (with 1-click delete)
			ui.ScrollView().Style(
				s.Height(115),
				s.Width(s.Fill),
				s.Padding(6, 10, 6, 6),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					jobs := parseDraftCronLines(st.Draft.Get())
					if len(jobs) == 0 {
						ui.Text(app.T("ops.no_cron")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Padding(6))
						return
					}
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						for _, item := range jobs {
							jb := item
							ui.Row().Style(
								s.Justify(s.SpaceBetween),
								s.Align(s.Center),
								s.Padding(4, 8),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.Gap(8),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(jb.Schedule).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Width(115), s.Shrink(0))
								ui.Text(jb.Command).Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
								DangerButtonSM(app.T("common.delete"), func() {
									st.Draft.Set(removeDraftCronLineAt(st.Draft.Peek(), jb.LineIndex))
								})
							})
						}
					})
				})
			})

			// 3. Permanently Mounted Synced Crontab Buffer (focus-safe across ErrorText updates)
			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("cron.raw_sync_label") }).
					Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.TextArea(st.Draft).
					Placeholder("# min hour dom mon dow command\n*/15 * * * * /usr/local/bin/healthcheck.sh").
					Style(s.Font("monospace"), s.Width(s.Fill), s.Height(74))
			})

			ui.Show(func() bool { return st.ErrorText.Get() != "" }, func() {
				ui.Text(st.ErrorText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				SecondaryButton(func() string { return app.T("conn.cancel") }, func() { st.Open.Set(false) })
				ui.PrimaryButton(func() string { return app.T("cron.save_btn") }).OnClick(func() { _ = app.SaveUserCrontabAtomic() })
			})
		})
	})
}
