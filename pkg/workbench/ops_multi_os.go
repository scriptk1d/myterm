/**
 * @file ops_multi_os.go
 * @brief Native Windows Operations Workbench controllers & O(1) GPU-virtualized `ui.List` views for
 *        Windows Services (`Get-Service`), Windows Task Scheduler (`Get-ScheduledTask`),
 *        WSL Distributions (`wsl.exe -l -v`), and macOS `launchd` (`launchctl list`).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/opsprobe"
	)

// RefreshTabWindowsServices queries `Get-Service` on a Windows target tab (Local or SSH) and updates `ops.WinServices`.
func (a *AppState) RefreshTabWindowsServices(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildWindowsServicesDiscoveryCommand())
		svcs, pErr := opsprobe.ParseWindowsServices(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if err != nil && len(svcs) == 0 {
				a.StatusBanner.Set("Windows Services probe error: " + err.Error())
				return
			}
			if pErr != nil {
				a.StatusBanner.Set("Windows Services: " + pErr.Error())
				ops.WinServices.Set([]opsprobe.WindowsService{})
				return
			}
			ops.WinServices.Set(svcs)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RunTabWindowsServiceAction executes `start`, `stop`, `restart`, `auto`, `disable`, `status`, or `logs` on a Windows service.
func (a *AppState) RunTabWindowsServiceAction(tab *TabSession, serviceName, action string) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildWindowsServiceActionCommand(serviceName, action)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	isView := action == "status" || action == "logs"
	var inspTab *TabSession
	title := fmt.Sprintf("WinService %s · %s", action, serviceName)
	if isView {
		inspTab = a.OpenOrUpdateOpsInspectorTab(tab, title, title, "WINDOWS · "+a.CompactTabLabel(tab), "logs", a.TP("ops.loading_logs"), true, func(_ int) {
			a.RunTabWindowsServiceAction(tab, serviceName, action)
		})
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, runErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(opsprobe.StripUTF16Nulls(out))
		a.PostUI(func() {
			if isView {
				if clean == "" && runErr != nil {
					clean = "Error: " + runErr.Error()
				} else if clean == "" {
					clean = "(no service events or output)"
				}
				tab.OpsState.LogTitle.Set(title)
				tab.OpsState.LogContent.Set(clean)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(clean, false)
				}
				return
			}
			if runErr != nil {
				msg := clean
				if msg == "" {
					msg = runErr.Error()
				}
				a.StatusBanner.Set(fmt.Sprintf("Service %s %s failed: %s", serviceName, action, msg))
				if IsWindowsPrivilegeDeniedError(clean, runErr) {
					a.RequestWindowsUACElevationModal(tab, fmt.Sprintf("WinService %s · %s", action, serviceName), cmd, msg, func(_ string) {
						a.RefreshTabWindowsServices(tab)
					})
				}
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Service %s -> %s completed", serviceName, action))
			a.RefreshTabWindowsServices(tab)
		})
	}()
}

// RefreshTabWindowsTasks queries `Get-ScheduledTask` on a Windows target tab and populates `ops.WinTasks`.
func (a *AppState) RefreshTabWindowsTasks(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildWindowsTasksDiscoveryCommand())
		tasks, pErr := opsprobe.ParseWindowsScheduledTasks(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if pErr != nil {
				a.StatusBanner.Set("Task Scheduler: " + pErr.Error())
				ops.WinTasks.Set([]opsprobe.WindowsScheduledTask{})
				return
			}
			if err != nil && len(tasks) == 0 {
				a.StatusBanner.Set("Task Scheduler error: " + err.Error())
				return
			}
			ops.WinTasks.Set(tasks)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RunTabWindowsTaskAction executes `run`, `stop`, `enable`, `disable`, or `info` on a Windows Scheduled Task.
func (a *AppState) RunTabWindowsTaskAction(tab *TabSession, task opsprobe.WindowsScheduledTask, action string) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildWindowsTaskActionCommand(task.TaskPath, task.TaskName, action)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	isView := action == "info" || action == "status"
	title := fmt.Sprintf("Task · %s", task.TaskName)
	var inspTab *TabSession
	if isView {
		inspTab = a.OpenOrUpdateOpsInspectorTab(tab, title, task.FullName(), "WINDOWS · "+a.CompactTabLabel(tab), "logs", "Loading scheduled task metadata…", true, func(_ int) {
			a.RunTabWindowsTaskAction(tab, task, action)
		})
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, runErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(opsprobe.StripUTF16Nulls(out))
		a.PostUI(func() {
			if isView {
				if clean == "" && runErr != nil {
					clean = "Error: " + runErr.Error()
				} else if clean == "" {
					clean = "(empty task info)"
				}
				tab.OpsState.LogTitle.Set(title)
				tab.OpsState.LogContent.Set(clean)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(clean, false)
				}
				return
			}
			if runErr != nil {
				msg := clean
				if msg == "" {
					msg = runErr.Error()
				}
				a.StatusBanner.Set(fmt.Sprintf("Task %s %s failed: %s", task.TaskName, action, msg))
				if IsWindowsPrivilegeDeniedError(clean, runErr) {
					a.RequestWindowsUACElevationModal(tab, fmt.Sprintf("ScheduledTask %s · %s", action, task.FullName()), cmd, msg, func(_ string) {
						a.RefreshTabWindowsTasks(tab)
					})
				}
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Task %s -> %s completed", task.TaskName, action))
			a.RefreshTabWindowsTasks(tab)
		})
	}()
}

// RefreshTabWSLDistros queries `wsl.exe -l -v` on a Windows target tab and populates `ops.WSLDistros`.
func (a *AppState) RefreshTabWSLDistros(tab *TabSession) {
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
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildWSLDistrosDiscoveryCommand())
		distros, pErr := opsprobe.ParseWSLDistros(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if pErr != nil {
				a.StatusBanner.Set("WSL: " + pErr.Error())
				ops.WSLDistros.Set([]opsprobe.WSLDistro{})
				return
			}
			if err != nil && len(distros) == 0 {
				a.StatusBanner.Set("WSL probe error: " + err.Error())
				return
			}
			ops.WSLDistros.Set(distros)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RunTabWSLAction executes `terminate`, `setdefault`, or `shutdown_all` on WSL distributions.
func (a *AppState) RunTabWSLAction(tab *TabSession, distroName, action string) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildWSLActionCommand(distroName, action)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		out, runErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(opsprobe.StripUTF16Nulls(out))
		a.PostUI(func() {
			if runErr != nil {
				msg := clean
				if msg == "" {
					msg = runErr.Error()
				}
				a.StatusBanner.Set("WSL action failed: " + msg)
				return
			}
			a.StatusBanner.Set("WSL " + action + " completed")
			a.RefreshTabWSLDistros(tab)
		})
	}()
}

func isValidWSLDistroIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// OpenTabWSLShell opens a dedicated interactive terminal tab attached directly to `wsl.exe -d <distro>`.
func (a *AppState) OpenTabWSLShell(srcTab *TabSession, distroName string) *TabSession {
	if a == nil || srcTab == nil {
		return nil
	}
	d := strings.TrimSpace(distroName)
	if !isValidWSLDistroIdentifier(d) {
		a.StatusBanner.Set("Invalid WSL distribution identifier")
		return nil
	}
	execCmd := fmt.Sprintf("wsl.exe -d %s", d)
	title := "wsl:" + d
	if srcTab.IsLocalTerm {
		nt := a.OpenLocalShellTab(title, "#a855f7")
		if nt != nil {
			a.SetTabTargetOS(nt, "linux")
			tabCtx := nt.LifecycleContext()
			a.SafeGo("wsl-local-paste", func(_ context.Context) {
				tmr := time.NewTimer(180 * time.Millisecond)
				defer tmr.Stop()
				select {
				case <-tabCtx.Done():
					return
				case <-tmr.C:
				}
				a.PostUI(func() {
					if !nt.userClosing.Load() && nt.Term != nil {
						nt.Term.Paste(execCmd + "\r\n")
					}
				})
			})
		}
		return nt
	}
	u, err := url.Parse(srcTab.RawURI)
	if err != nil {
		return nil
	}
	q := u.Query()
	q.Set("remote_command", execCmd)
	q.Set("inject_osc", "false")
	u.RawQuery = q.Encode()
	nt := a.OpenProtocolSessionAsync(title, u.String(), "#a855f7", ViewModeVT, srcTab.SavedFramerCfg, srcTab.SavedMiddlewares)
	if nt != nil {
		a.SetTabTargetOS(nt, "linux")
	}
	return nt
}

// RefreshTabLaunchdServices queries `launchctl list` on a macOS target tab and populates `ops.LaunchdServices`.
func (a *AppState) RefreshTabLaunchdServices(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildLaunchdDiscoveryCommand())
		svcs, pErr := opsprobe.ParseLaunchdServices(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if pErr != nil {
				a.StatusBanner.Set("launchd: " + pErr.Error())
				ops.LaunchdServices.Set([]opsprobe.LaunchdService{})
				return
			}
			if err != nil && len(svcs) == 0 {
				a.StatusBanner.Set("launchd error: " + err.Error())
				return
			}
			ops.LaunchdServices.Set(svcs)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RunTabLaunchdAction executes `start`, `stop`, or `status` on a macOS `launchd` service.
func (a *AppState) RunTabLaunchdAction(tab *TabSession, label, action string) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildLaunchdActionCommand(label, action)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	isView := action == "status"
	title := "launchctl " + action + " · " + label
	var inspTab *TabSession
	if isView {
		inspTab = a.OpenOrUpdateOpsInspectorTab(tab, title, title, "MACOS · "+a.CompactTabLabel(tab), "logs", a.TP("ops.loading_logs"), true, func(_ int) {
			a.RunTabLaunchdAction(tab, label, action)
		})
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		out, runErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(out)
		a.PostUI(func() {
			if isView {
				if clean == "" && runErr != nil {
					clean = "Error: " + runErr.Error()
				}
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(clean, false)
				}
				return
			}
			if runErr != nil {
				a.StatusBanner.Set("launchctl failed: " + runErr.Error())
				return
			}
			a.StatusBanner.Set("launchctl " + action + " " + label + " completed")
			a.RefreshTabLaunchdServices(tab)
		})
	}()
}

func renderOpsWindowsServicesVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	filtered := ui.NewMemoFunc(func() []opsprobe.WindowsService {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		sortAZ := ops.SortAlpha != nil && ops.SortAlpha.Get()
		all := ops.WinServices.Get()
		out := make([]opsprobe.WindowsService, 0, len(all))
		for _, sv := range all {
			running := strings.EqualFold(sv.Status, "Running")
			if stMode == "active" && !running {
				continue
			}
			if stMode == "attention" && running {
				continue
			}
			if q != "" &&
				!ContainsFoldFast(sv.Name, q) &&
				!ContainsFoldFast(sv.DisplayName, q) &&
				!ContainsFoldFast(sv.Status, q) &&
				!ContainsFoldFast(sv.StartType, q) {
				continue
			}
			out = append(out, sv)
		}
		if sortAZ && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
			})
		}
		return out
	}, nil)

	ui.Show(func() bool { return len(filtered.Get()) == 0 }, func() {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("ops.empty_win_services")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("ui.refresh"), "Get-Service", false, func() {
				app.RefreshTabWindowsServices(tab)
			})
		})
	})

	ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
		ui.List(filtered, func(sv opsprobe.WindowsService) string { return sv.Name }, func(sv opsprobe.WindowsService, _ ui.ListRow) {
			running := strings.EqualFold(sv.Status, "Running")
			dotColor := s.Palette.TextMuted
			if running {
				dotColor = s.Palette.Success
			} else if strings.EqualFold(sv.StartType, "Automatic") {
				dotColor = s.Palette.Warning
			}
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(5, 8),
				s.Gap(3),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.MinWidth(0), s.Grow(1)).Children(func() {
						ui.Box().Style(s.Width(7), s.Height(7), s.Radius(99), s.Background(dotColor), s.Shrink(0))
						ui.Text(sv.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true), s.Shrink(0))
						ui.Text("· " + sv.DisplayName).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.MinWidth(0))
					})
					ui.Text(strings.ToUpper(sv.Status) + " · " + strings.ToUpper(sv.StartType)).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Bold),
						s.TextColor(dotColor),
						s.SingleLine(true),
						s.Shrink(0),
					)
				})
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					if running {
						GhostPillButton(app.T("ops.act_stop"), "Stop-Service", false, func() {
							app.RunTabWindowsServiceAction(tab, sv.Name, "stop")
						})
						GhostPillButton(app.T("ops.act_restart"), "Restart-Service", false, func() {
							app.RunTabWindowsServiceAction(tab, sv.Name, "restart")
						})
					} else {
						GhostPillButton(app.T("ops.act_start"), "Start-Service", true, func() {
							app.RunTabWindowsServiceAction(tab, sv.Name, "start")
						})
					}
					GhostPillButton(app.T("ops.win_svc_auto"), "Set-Service -StartupType Automatic", false, func() {
						app.RunTabWindowsServiceAction(tab, sv.Name, "auto")
					})
					GhostPillButton(app.T("ops.win_svc_disable"), "Set-Service -StartupType Disabled", false, func() {
						app.RunTabWindowsServiceAction(tab, sv.Name, "disable")
					})
					GhostPillButton(app.T("ops.act_inspect"), "Win32_Service Details", false, func() {
						app.RunTabWindowsServiceAction(tab, sv.Name, "status")
					})
					GhostPillButton(app.T("ops.win_svc_events"), "Get-WinEvent", false, func() {
						app.RunTabWindowsServiceAction(tab, sv.Name, "logs")
					})
				})
			})
		}).
			EstimatedRowHeight(62).
			Overscan(6).
			RowLabel(func(sv opsprobe.WindowsService) string { return sv.Name + " " + sv.DisplayName }).
			KeepOffset(true).
			Style(s.Gap(4), s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6))
	})
}

func renderOpsWindowsTasksVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	filtered := ui.NewMemoFunc(func() []opsprobe.WindowsScheduledTask {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		sortAZ := ops.SortAlpha != nil && ops.SortAlpha.Get()
		showSys := ops.ShowSystemTasks != nil && ops.ShowSystemTasks.Get()
		all := ops.WinTasks.Get()
		nonSysCount := 0
		for _, tk := range all {
			if !tk.IsSystemBuiltin() || strings.EqualFold(tk.State, "Running") {
				nonSysCount++
			}
		}
		if nonSysCount == 0 || q != "" {
			showSys = true
		}
		out := make([]opsprobe.WindowsScheduledTask, 0, len(all))
		for _, tk := range all {
			if !showSys && tk.IsSystemBuiltin() && !strings.EqualFold(tk.State, "Running") {
				continue
			}
			disabled := strings.EqualFold(tk.State, "Disabled")
			if stMode == "active" && disabled {
				continue
			}
			if stMode == "attention" && !disabled {
				continue
			}
			if q != "" &&
				!ContainsFoldFast(tk.TaskName, q) &&
				!ContainsFoldFast(tk.TaskPath, q) &&
				!ContainsFoldFast(tk.State, q) &&
				!ContainsFoldFast(tk.Description, q) {
				continue
			}
			out = append(out, tk)
		}
		if sortAZ && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].FullName()) < strings.ToLower(out[j].FullName())
			})
		}
		return out
	}, nil)

	ui.Show(func() bool { return len(filtered.Get()) == 0 }, func() {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("ops.empty_win_tasks")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("ui.refresh"), "Get-ScheduledTask", false, func() {
				app.RefreshTabWindowsTasks(tab)
			})
		})
	})

	ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
		ui.List(filtered, func(tk opsprobe.WindowsScheduledTask) string { return tk.FullName() }, func(tk opsprobe.WindowsScheduledTask, _ ui.ListRow) {
			running := strings.EqualFold(tk.State, "Running")
			disabled := strings.EqualFold(tk.State, "Disabled")
			badgeColor := s.Palette.Accent
			if running {
				badgeColor = s.Palette.Success
			} else if disabled {
				badgeColor = s.Palette.TextMuted
			}
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(5, 8),
				s.Gap(3),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
					ui.Text(tk.FullName()).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					ui.Text(strings.ToUpper(tk.State)).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(badgeColor), s.Shrink(0))
				})
				metaText := tk.Description
				if tk.NextRunTime != "" && tk.NextRunTime != "-" {
					metaText = fmt.Sprintf("Next: %s  ·  Last: %s (rc=%s)", tk.NextRunTime, tk.LastRunTime, tk.LastTaskResult)
				}
				if metaText != "" {
					ui.Text(metaText).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				}
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					GhostPillButton(app.T("ops.win_task_run"), "Start-ScheduledTask", true, func() {
						app.RunTabWindowsTaskAction(tab, tk, "run")
					})
					if running {
						GhostPillButton(app.T("ops.act_stop"), "Stop-ScheduledTask", false, func() {
							app.RunTabWindowsTaskAction(tab, tk, "stop")
						})
					}
					if disabled {
						GhostPillButton(app.T("ops.win_task_enable"), "Enable-ScheduledTask", false, func() {
							app.RunTabWindowsTaskAction(tab, tk, "enable")
						})
					} else {
						GhostPillButton(app.T("ops.win_task_disable"), "Disable-ScheduledTask", false, func() {
							app.RunTabWindowsTaskAction(tab, tk, "disable")
						})
					}
					GhostPillButton(app.T("ops.win_task_info"), "Get-ScheduledTaskInfo", false, func() {
						app.RunTabWindowsTaskAction(tab, tk, "info")
					})
				})
			})
		}).
			EstimatedRowHeight(66).
			Overscan(6).
			RowLabel(func(tk opsprobe.WindowsScheduledTask) string { return tk.FullName() }).
			KeepOffset(true).
			Style(s.Gap(4), s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6))
	})
}

func renderOpsWSLDistrosVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	filtered := ui.NewMemoFunc(func() []opsprobe.WSLDistro {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		sortAZ := ops.SortAlpha != nil && ops.SortAlpha.Get()
		all := ops.WSLDistros.Get()
		out := make([]opsprobe.WSLDistro, 0, len(all))
		for _, d := range all {
			running := strings.EqualFold(d.State, "Running")
			if stMode == "active" && !running {
				continue
			}
			if stMode == "attention" && running {
				continue
			}
			if q != "" && !ContainsFoldFast(d.Name, q) && !ContainsFoldFast(d.State, q) {
				continue
			}
			out = append(out, d)
		}
		if sortAZ && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
			})
		}
		return out
	}, nil)

	ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Padding(0, 6, 4, 6), s.Gap(4), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			GhostPillButton(app.T("ops.wsl_shutdown_all"), "wsl.exe --shutdown", false, func() {
				app.RunTabWSLAction(tab, "", "shutdown_all")
			})
			GhostPillButton(app.T("ui.refresh"), "wsl.exe -l -v", false, func() {
				app.RefreshTabWSLDistros(tab)
			})
		})

		ui.Show(func() bool { return len(filtered.Get()) == 0 }, func() {
			ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("ops.empty_wsl")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			})
		})

		ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
			ui.List(filtered, func(d opsprobe.WSLDistro) string { return d.Name }, func(d opsprobe.WSLDistro, _ ui.ListRow) {
				running := strings.EqualFold(d.State, "Running")
				col := s.Palette.TextMuted
				if running {
					col = s.Palette.Success
				}
				title := d.Name
				if d.Default {
					title += " [*]"
				}
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(5, 8),
					s.Gap(4),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Text(title).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true))
						ui.Text(fmt.Sprintf("WSL%s · %s", d.Version, strings.ToUpper(d.State))).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(col))
					})
					ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						GhostPillButton(app.T("ops.wsl_shell"), "wsl.exe -d "+d.Name, true, func() {
							app.OpenTabWSLShell(tab, d.Name)
						})
						if running {
							GhostPillButton(app.T("ops.wsl_terminate"), "wsl.exe --terminate "+d.Name, false, func() {
								app.RunTabWSLAction(tab, d.Name, "terminate")
							})
						}
						if !d.Default {
							GhostPillButton(app.T("ops.wsl_default"), "wsl.exe --set-default "+d.Name, false, func() {
								app.RunTabWSLAction(tab, d.Name, "setdefault")
							})
						}
					})
				})
			}).
				EstimatedRowHeight(60).
				Overscan(6).
				RowLabel(func(d opsprobe.WSLDistro) string { return d.Name }).
				KeepOffset(true).
				Style(s.Gap(4), s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6))
		})
	})
}

func renderOpsLaunchdVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	filtered := ui.NewMemoFunc(func() []opsprobe.LaunchdService {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		sortAZ := ops.SortAlpha != nil && ops.SortAlpha.Get()
		all := ops.LaunchdServices.Get()
		out := make([]opsprobe.LaunchdService, 0, len(all))
		for _, sv := range all {
			if stMode == "active" && !sv.Running {
				continue
			}
			if stMode == "attention" && !sv.Failed {
				continue
			}
			if q != "" && !ContainsFoldFast(sv.Label, q) && !ContainsFoldFast(sv.PID, q) {
				continue
			}
			out = append(out, sv)
		}
		if sortAZ && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label)
			})
		}
		return out
	}, nil)

	ui.Show(func() bool { return len(filtered.Get()) == 0 }, func() {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("ops.empty_launchd")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("ui.refresh"), "launchctl list", false, func() {
				app.RefreshTabLaunchdServices(tab)
			})
		})
	})

	ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
		ui.List(filtered, func(sv opsprobe.LaunchdService) string { return sv.Label }, func(sv opsprobe.LaunchdService, _ ui.ListRow) {
			col := s.Palette.TextMuted
			badge := "IDLE"
			if sv.Running {
				col = s.Palette.Success
				badge = "PID " + sv.PID
			} else if sv.Failed {
				col = s.Palette.Danger
				badge = "EXIT " + sv.LastExitStatus
			}
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(5, 8),
				s.Gap(4),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
					ui.Text(sv.Label).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					ui.Text(badge).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(col), s.Shrink(0))
				})
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
					if sv.Running {
						GhostPillButton(app.T("ops.act_stop"), "launchctl stop", false, func() {
							app.RunTabLaunchdAction(tab, sv.Label, "stop")
						})
					} else {
						GhostPillButton(app.T("ops.act_start"), "launchctl start", true, func() {
							app.RunTabLaunchdAction(tab, sv.Label, "start")
						})
					}
					GhostPillButton(app.T("ops.act_inspect"), "launchctl print / list", false, func() {
						app.RunTabLaunchdAction(tab, sv.Label, "status")
					})
				})
			})
		}).
			EstimatedRowHeight(60).
			Overscan(6).
			RowLabel(func(sv opsprobe.LaunchdService) string { return sv.Label }).
			KeepOffset(true).
			Style(s.Gap(4), s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6))
	})
}
