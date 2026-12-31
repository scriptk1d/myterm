/**
 * @file ops_services_k8s.go
 * @brief Remote `systemd` Service/Timer Manager and Kubernetes (`kubectl`) Pod Explorer tabs inside the Ops Workbench panel.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
)

// RefreshTabSystemdUnits queries `systemctl list-units --type=service,timer` on tab (SSH or Local) and populates `ops.SystemdUnits`.
func (a *AppState) RefreshTabSystemdUnits(tab *TabSession) {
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
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildSystemdDiscoveryCommand())
		units, pErr := opsprobe.ParseSystemdUnits(raw)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if err != nil && len(units) == 0 {
				a.StatusBanner.Set("systemd probe error: " + err.Error())
				return
			}
			if pErr != nil {
				a.StatusBanner.Set("systemd: " + pErr.Error())
				ops.SystemdUnits.Set([]opsprobe.SystemdUnit{})
				return
			}
			ops.SystemdUnits.Set(units)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RunTabSystemdUnitAction executes `start`, `stop`, `restart`, `reload`, or `status` on a remote/local systemd unit.
func (a *AppState) RunTabSystemdUnitAction(tab *TabSession, unitName, action string) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	ops := tab.OpsState
	useSudo := ops.UseSudo.Peek()
	sudoPW := ops.SudoPassword.Peek()

	cmd, err := opsprobe.BuildSystemdActionCommand(unitName, action, useSudo)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var outStr string
		var runErr error
		if useSudo && sudoPW != "" && action != "status" {
			var outBuf, errBuf bytes.Buffer
			runErr = a.streamOpsCommandOnTab(ctx, tab, cmd, strings.NewReader(sudoPW+"\n"), &outBuf, &errBuf)
			outStr = strings.TrimSpace(outBuf.String() + "\n" + errBuf.String())
		} else {
			outStr, runErr = a.execOpsCommandOnTab(ctx, tab, cmd)
		}

		a.PostUI(func() {
			if action == "status" || (runErr != nil && outStr != "") {
				title := fmt.Sprintf("systemctl %s %s", action, unitName)
				ops.LogTitle.Set(title)
				ops.LogContent.Set(strings.TrimSpace(outStr))
				a.OpenOrUpdateOpsInspectorTab(tab, title, title, a.CompactTabLabel(tab), "logs", strings.TrimSpace(outStr), false, func(_ int) {
					a.RunTabSystemdUnitAction(tab, unitName, action)
				})
			}
			errPart := ""
			if runErr != nil {
				errPart = runErr.Error()
			}
			combined := strings.TrimSpace(outStr + " " + errPart)
			if runErr != nil || (action != "status" && (IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined))) {
				if action != "status" && (IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined)) {
					ops.UseSudo.Set(true)
					ops.SudoPassword.Set("")
					a.RequestSudoPasswordModal(tab, "sudo systemctl "+action+" "+unitName, combined, func(pw string) {
						ops.SudoPassword.Set(pw)
						a.RunTabSystemdUnitAction(tab, unitName, action)
					})
					return
				}
				a.StatusBanner.Set(fmt.Sprintf("systemctl %s %s failed: %v", action, unitName, runErr))
			} else {
				a.StatusBanner.Set(fmt.Sprintf("systemctl %s %s completed", action, unitName))
				if action != "status" {
					a.RefreshTabSystemdUnits(tab)
				}
			}
		})
	}()
}

// ViewTabSystemdJournal opens recent `journalctl -u <unit>` entries inside the spacious Main-View Log Workbench tab.
func (a *AppState) ViewTabSystemdJournal(tab *TabSession, unitName string) {
	a.viewTabSystemdJournalWithTail(tab, unitName, 1000)
}

func (a *AppState) viewTabSystemdJournalWithTail(tab *TabSession, unitName string, tailLines int) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildSystemdJournalCommand(unitName, tailLines)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	title := "journalctl -u " + unitName
	inspTab := a.OpenOrUpdateOpsInspectorTab(tab, title, title, a.CompactTabLabel(tab), "logs", a.TP("ops.loading_logs"), true, func(nextTail int) {
		a.viewTabSystemdJournalWithTail(tab, unitName, nextTail)
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		out, _ := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(out)
		if clean == "" {
			clean = "(empty journal output)"
		}
		a.PostUI(func() {
			tab.OpsState.LogTitle.Set(title)
			tab.OpsState.LogContent.Set(clean)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(clean, false)
			}
		})
	}()
}

// OpenTabSystemdUnitInEditor resolves `FragmentPath` via `systemctl show` and opens the unit file in the built-in Code Editor.
func (a *AppState) OpenTabSystemdUnitInEditor(tab *TabSession, unitName string) {
	if a == nil || tab == nil {
		return
	}
	cmd, err := opsprobe.BuildSystemdUnitPathProbeCommand(unitName)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, pErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		unitPath := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
		a.PostUI(func() {
			if pErr != nil || unitPath == "" || !strings.HasPrefix(unitPath, "/") {
				a.StatusBanner.Set("Could not resolve unit file path for " + unitName)
				return
			}
			var vfs protocol.VFSSession
			if !tab.IsLocalTerm && tab.Session() != nil {
				vfs, _ = tab.Session().(protocol.VFSSession)
			}
			a.OpenPathAtLineInBuiltInEditor(vfs, unitPath, 1, 1)
		})
	}()
}

// RefreshTabK8sPods queries `kubectl get pods` on tab (SSH or Local) and populates `ops.K8sPods`.
func (a *AppState) RefreshTabK8sPods(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ns := strings.TrimSpace(ops.K8sNamespace.Peek())
	var cmd string
	var err error
	if IsTabWindowsTarget(tab) {
		cmd, err = opsprobe.BuildWindowsKubectlPodsDiscoveryCommand(ns)
	} else {
		cmd, err = opsprobe.BuildKubectlPodsDiscoveryCommand(ns)
	}
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	ops.Probing.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		raw, execErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		pods, parseErr := opsprobe.ParseKubectlPodsWide(raw, ns)
		a.PostUI(func() {
			ops.Probing.Set(false)
			if parseErr != nil {
				a.StatusBanner.Set("kubectl: " + parseErr.Error())
				ops.K8sPods.Set([]opsprobe.K8sPod{})
				return
			}
			if execErr != nil && len(pods) == 0 {
				a.StatusBanner.Set("kubectl error: " + execErr.Error())
				return
			}
			ops.K8sPods.Set(pods)
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// ViewTabK8sPodLogs opens recent Pod logs via `kubectl logs` inside the spacious Main-View Log Workbench tab.
func (a *AppState) ViewTabK8sPodLogs(tab *TabSession, pod opsprobe.K8sPod) {
	a.viewTabK8sPodLogsWithTail(tab, pod, 1000)
}

func (a *AppState) viewTabK8sPodLogsWithTail(tab *TabSession, pod opsprobe.K8sPod, tailLines int) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	cmd, err := opsprobe.BuildKubectlLogsCommand(pod.Namespace, pod.Name, tailLines)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}
	title := fmt.Sprintf("kubectl logs %s/%s", pod.Namespace, pod.Name)
	inspTab := a.OpenOrUpdateOpsInspectorTab(tab, "Logs · "+pod.Name, title, a.CompactTabLabel(tab), "logs", a.TP("ops.loading_logs"), true, func(nextTail int) {
		a.viewTabK8sPodLogsWithTail(tab, pod, nextTail)
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		out, _ := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(out)
		if clean == "" {
			clean = "(empty pod log output)"
		}
		a.PostUI(func() {
			tab.OpsState.LogTitle.Set(title)
			tab.OpsState.LogContent.Set(clean)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(clean, false)
			}
		})
	}()
}

// InspectTabK8sPod fetches `kubectl get pod -o json` and visualizes it in the Main-View KV Property Tree.
func (a *AppState) InspectTabK8sPod(tab *TabSession, pod opsprobe.K8sPod) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	ns := strings.TrimSpace(pod.Namespace)
	if ns == "" {
		ns = "default"
	}
	podName := strings.TrimSpace(pod.Name)
	if err := opsprobe.ValidateK8sIdentifier(podName); err != nil {
		a.StatusBanner.Set("Invalid Kubernetes pod name: " + err.Error())
		return
	}
	if err := opsprobe.ValidateK8sIdentifier(ns); err != nil {
		a.StatusBanner.Set("Invalid Kubernetes namespace: " + err.Error())
		return
	}
	cmd := fmt.Sprintf("kubectl get pod %s -n %s -o json", shellQuoteArg(podName), shellQuoteArg(ns))
	title := fmt.Sprintf("Pod · %s/%s", ns, podName)
	inspTab := a.OpenOrUpdateOpsInspectorTab(tab, a.TP("insp.tab_prefix")+" · "+podName, title, "K8S · "+a.CompactTabLabel(tab), "inspect", "Inspecting "+podName+" …", true, func(_ int) {
		a.InspectTabK8sPod(tab, pod)
	})
	a.SafeGo("k8s-inspect-pod", func(appCtx context.Context) {
		ctx, cancel := context.WithTimeout(appCtx, 12*time.Second)
		defer cancel()
		out, err := a.execOpsCommandOnTab(ctx, tab, cmd)
		clean := strings.TrimSpace(out)
		if err != nil && clean == "" {
			clean = "Error: " + err.Error()
		}
		a.PostUI(func() {
			tab.OpsState.LogTitle.Set(title)
			tab.OpsState.LogContent.Set(clean)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(clean, true)
			}
		})
	})
}

// OpenTabK8sPodShell opens a dedicated interactive terminal tab attached to `kubectl exec -it` inside pod.
func (a *AppState) OpenTabK8sPodShell(srcTab *TabSession, pod opsprobe.K8sPod) *TabSession {
	if a == nil || srcTab == nil {
		return nil
	}
	targetOS := PeekTabTargetOS(srcTab)
	execCmd, err := opsprobe.BuildKubectlExecShellCommandForOS(pod.Namespace, pod.Name, targetOS)
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return nil
	}
	title := "k8s:" + pod.Name
	if srcTab.IsLocalTerm {
		nt := a.OpenLocalShellTab(title, "#38bdf8")
		if nt != nil && nt.Term != nil {
			eol := "\n"
			if targetOS == "windows" {
				eol = "\r\n"
			}
			go func() {
				time.Sleep(180 * time.Millisecond)
				nt.Term.Paste(execCmd + eol)
			}()
		}
		return nt
	}
	u, pErr := url.Parse(srcTab.RawURI)
	if pErr != nil {
		return nil
	}
	q := u.Query()
	q.Set("remote_command", execCmd)
	q.Set("inject_osc", "false")
	u.RawQuery = q.Encode()
	return a.OpenProtocolSessionAsync(title, u.String(), "#38bdf8", ViewModeVT, nil, nil)
}

func renderOpsSystemdUnitsVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	if ops.StateFilter == nil {
		ops.StateFilter = ui.NewSignal("all")
	}
	filteredMemo := ui.NewMemoFunc(func() []opsprobe.SystemdUnit {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		all := ops.SystemdUnits.Get()
		out := make([]opsprobe.SystemdUnit, 0, len(all))
		seen := make(map[string]struct{}, len(all))
		for _, u := range all {
			if stMode == "active" && u.ActiveState != "active" {
				continue
			}
			if stMode == "attention" && u.ActiveState != "failed" {
				continue
			}
			if q != "" &&
				!ContainsFoldFast(u.Name, q) &&
				!ContainsFoldFast(u.ActiveState, q) &&
				!ContainsFoldFast(u.SubState, q) &&
				!ContainsFoldFast(u.Description, q) {
				continue
			}
			if _, dup := seen[u.Name]; dup {
				continue
			}
			seen[u.Name] = struct{}{}
			out = append(out, u)
		}
		if ops.SortAlpha != nil && ops.SortAlpha.Get() && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
			})
		}
		return out
	}, nil)

	ui.Show(func() bool { return len(filteredMemo.Get()) == 0 }, func() {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("ops.no_systemd")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("ui.refresh"), app.TP("ui.refresh"), true, func() {
				app.RefreshTabSystemdUnits(tab)
			})
		})
	})

	ui.Show(func() bool { return len(filteredMemo.Get()) > 0 }, func() {
		editLabel := app.T("ops.edit_unit")
		ui.List(filteredMemo, func(u opsprobe.SystemdUnit) string { return u.Name }, func(u opsprobe.SystemdUnit, _ ui.ListRow) {
			dotCol := "#64748b"
			switch u.ActiveState {
			case "active":
				dotCol = "#22c55e"
			case "failed":
				dotCol = "#ef4444"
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
					ui.Text("● "+u.Name).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex(dotCol)), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					ui.Text(u.ActiveState+"/"+u.SubState).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
				})
				if u.Description != "" {
					ui.Text(u.Description).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				}
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
					GhostPillButton("Restart", "systemctl restart", false, func() { app.RunTabSystemdUnitAction(tab, u.Name, "restart") }).Label("Restart " + u.Name)
					if u.ActiveState == "active" {
						GhostPillButton("Stop", "systemctl stop", false, func() { app.RunTabSystemdUnitAction(tab, u.Name, "stop") }).Label("Stop " + u.Name)
					} else {
						GhostPillButton("Start", "systemctl start", false, func() { app.RunTabSystemdUnitAction(tab, u.Name, "start") }).Label("Start " + u.Name)
					}
					GhostPillButton("Status", "systemctl status", false, func() { app.RunTabSystemdUnitAction(tab, u.Name, "status") }).Label("Status " + u.Name)
					GhostPillButton("Logs", "journalctl -u", false, func() { app.ViewTabSystemdJournal(tab, u.Name) }).Label("Logs " + u.Name)
					GhostPillButton(editLabel, "Open unit file in Code Editor", false, func() { app.OpenTabSystemdUnitInEditor(tab, u.Name) }).Label("Edit " + u.Name)
				})
			})
		}).
			EstimatedRowHeight(72).
			Overscan(5).
			RowLabel(func(u opsprobe.SystemdUnit) string { return u.Name }).
			KeepOffset(true).
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6), s.Gap(5))
	})
}

func k8sPodRowKey(p opsprobe.K8sPod) string {
	return p.Namespace + "/" + p.Name
}

func renderOpsK8sPodsVirtualized(app *AppState, tab *TabSession, ops *OpsManagerState) {
	if ops.StateFilter == nil {
		ops.StateFilter = ui.NewSignal("all")
	}
	filteredMemo := ui.NewMemoFunc(func() []opsprobe.K8sPod {
		q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
		stMode := ops.StateFilter.Get()
		all := ops.K8sPods.Get()
		out := make([]opsprobe.K8sPod, 0, len(all))
		seen := make(map[string]int, len(all))
		for _, p := range all {
			healthy := strings.EqualFold(p.Status, "Running") || strings.EqualFold(p.Status, "Completed")
			if stMode == "active" && !healthy {
				continue
			}
			if stMode == "attention" && healthy {
				continue
			}
			if q != "" &&
				!ContainsFoldFast(p.Name, q) &&
				!ContainsFoldFast(p.Namespace, q) &&
				!ContainsFoldFast(p.Status, q) &&
				!ContainsFoldFast(p.IP, q) {
				continue
			}
			k := k8sPodRowKey(p)
			if cnt := seen[k]; cnt > 0 {
				p.Name = p.Name + "#" + strconv.Itoa(cnt)
			}
			seen[k]++
			out = append(out, p)
		}
		if ops.SortAlpha != nil && ops.SortAlpha.Get() && len(out) > 1 {
			sort.SliceStable(out, func(i, j int) bool {
				return strings.ToLower(out[i].Namespace+"/"+out[i].Name) < strings.ToLower(out[j].Namespace+"/"+out[j].Name)
			})
		}
		return out
	}, nil)

	ui.Show(func() bool { return len(filteredMemo.Get()) == 0 }, func() {
		ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("ops.no_k8s")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("ui.refresh"), app.TP("ui.refresh"), true, func() {
				app.RefreshTabK8sPods(tab)
			})
		})
	})

	ui.Show(func() bool { return len(filteredMemo.Get()) > 0 }, func() {
		inspLabel := app.T("ops.btn_inspect_short")
		ui.List(filteredMemo, k8sPodRowKey, func(pod opsprobe.K8sPod, _ ui.ListRow) {
			stCol := "#22c55e"
			if !strings.EqualFold(pod.Status, "Running") && !strings.EqualFold(pod.Status, "Completed") {
				stCol = "#ef4444"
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
					ui.Text(pod.Namespace+"/"+pod.Name).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					ui.Text(pod.Status+" ("+pod.Ready+")").Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Hex(stCol)), s.Shrink(0))
				})
				meta := fmt.Sprintf("restarts: %s · age: %s", pod.Restarts, pod.Age)
				if pod.IP != "" {
					meta += " · " + pod.IP
				}
				ui.Text(meta).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
					GhostPillButton("Shell", "kubectl exec -it", true, func() { app.OpenTabK8sPodShell(tab, pod) }).Label("Shell " + pod.Name)
					GhostPillButton("Logs", "kubectl logs", false, func() { app.ViewTabK8sPodLogs(tab, pod) }).Label("Logs " + pod.Name)
					GhostPillButton(inspLabel, "kubectl get pod -o json", false, func() { app.InspectTabK8sPod(tab, pod) }).Label("Inspect " + pod.Name)
				})
			})
		}).
			EstimatedRowHeight(72).
			Overscan(5).
			RowLabel(func(p opsprobe.K8sPod) string { return p.Namespace + "/" + p.Name }).
			KeepOffset(true).
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6), s.Gap(5))
	})
}
