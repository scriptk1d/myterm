/**
 * @file procman_view.go
 * @brief Graphical Remote & Local Process + Listening Socket Manager with untruncated process tables,
 *        deep Linux `/proc` zero-`ps`/zero-`ss`/zero-`netstat` fallback, PID + Process + Executable + FD/Socket
 *        binding inspection, 1-click `sudo` privilege elevation (`SudoUI` modal integration), allowlisted signals,
 *        and 1-click SSH `-L` local port forwarding.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"os"
	"myterm/pkg/sysfallback"
)

// ProcManUIState holds reactive state for the Process & Listening Port Manager dialog.
type ProcManUIState struct {
	Open           *ui.Signal[bool]
	TabID          string
	ActiveSubTab   *ui.Signal[string] // "ps" or "ports"
	Filter         *ui.Signal[string]
	SortBy         *ui.Signal[string] // "pid", "user", "cpu", "mem", "rss", "cmd"
	SortDesc       *ui.Signal[bool]
	TableSort      *ui.Signal[ui.SortOrder]
	PortSortBy     *ui.Signal[string] // "proto", "port", "pid", "process"
	PortSortDesc   *ui.Signal[bool]
	UseSudo        *ui.Signal[bool]
	Loading        *ui.Signal[bool]
	TargetLabel    *ui.Signal[string]
	IsRemoteSSH    *ui.Signal[bool]
	ErrorText      *ui.Signal[string]
	Processes      *ui.Signal[[]procman.ProcessEntry]
	Ports          *ui.Signal[[]procman.ListeningPort]
	SelectedPID    *ui.Signal[string]
	SelectedPortID *ui.Signal[string]
	ForwardedMap   *ui.Signal[map[int]string] // remotePort -> localBindAddr
	AutoRefresh    *ui.Signal[bool]
}

func NewProcManUIState() *ProcManUIState {
	return &ProcManUIState{
		Open:           ui.NewSignal(false),
		ActiveSubTab:   ui.NewSignal("ps"),
		Filter:         ui.NewSignal(""),
		SortBy:         ui.NewSignal("cpu"),
		SortDesc:       ui.NewSignal(true),
		TableSort:      ui.NewSignal(ui.SortOrder{Column: "cpu", Descending: true}),
		PortSortBy:     ui.NewSignal("port"),
		PortSortDesc:   ui.NewSignal(false),
		UseSudo:        ui.NewSignal(false),
		Loading:        ui.NewSignal(false),
		TargetLabel:    ui.NewSignal(""),
		IsRemoteSSH:    ui.NewSignal(false),
		ErrorText:      ui.NewSignal(""),
		Processes:      ui.NewSignalFunc([]procman.ProcessEntry{}, nil),
		Ports:          ui.NewSignalFunc([]procman.ListeningPort{}, nil),
		SelectedPID:    ui.NewSignal(""),
		SelectedPortID: ui.NewSignal(""),
		ForwardedMap:   ui.NewSignalFunc(map[int]string{}, nil),
		AutoRefresh:    ui.NewSignal(true),
	}
}

// OpenProcessManagerDialog opens the Process & Listening Port Manager for tab (or the active tab) and triggers a live refresh.
func (a *AppState) OpenProcessManagerDialog(tab *TabSession) {
	if a == nil || a.ProcMan == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab != nil {
		a.ProcMan.TabID = tab.ID
	} else {
		a.ProcMan.TabID = ""
	}
	a.ProcMan.Open.Set(true)
	a.RefreshProcessManager(tab)
}

func isProcManWindowsTarget(tab *TabSession) bool {
	if tab != nil {
		if IsTabWindowsTarget(tab) {
			return true
		}
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil && sshSess.DetectedServerOS() == "windows" {
			return true
		}
		return false
	}
	return runtime.GOOS == "windows"
}

func (a *AppState) execProcManCommand(ctx context.Context, tab *TabSession, cmdStr string) (string, error) {
	if a.OpsExecHook != nil {
		return a.OpsExecHook(ctx, tab, cmdStr)
	}
	if tab != nil {
		if ps := tab.Session(); ps != nil {
			if sshSess, ok := ps.(*protocol.SSHSession); ok && sshSess != nil {
				if isProcManWindowsTarget(tab) || cmdStr == procman.WindowsInspectScript {
					cmdFb := ""
					expectMarker := ""
					if cmdStr == procman.WindowsInspectScript {
						cmdFb = procman.WindowsCmdFallbackInspectCommand
						expectMarker = "@@PROCMAN_WIN_"
					}
					return sysfallback.ExecRemoteWindowsWithFallback(ctx, sshSess.ExecCommand, cmdStr, cmdFb, expectMarker)
				}
				return sshSess.ExecCommand(ctx, cmdStr)
			}
		}
	}
	if runtime.GOOS == "windows" {
		cmdFb := ""
		if cmdStr == procman.WindowsInspectScript {
			cmdFb = procman.WindowsCmdFallbackInspectCommand
		}
		return sysfallback.ExecHostWindowsPowerShellWithFallback(ctx, cmdStr, cmdFb, nil)
	}
	return sysfallback.ExecHostShCommand(ctx, cmdStr, nil)
}

func (a *AppState) execProcManCommandWithStdin(ctx context.Context, tab *TabSession, cmdStr string, stdinText string) (string, error) {
	if stdinText == "" && a.OpsExecHook != nil {
		return a.OpsExecHook(ctx, tab, cmdStr)
	}
	if a.OpsStreamExecHook != nil {
		var outBuf, errBuf bytes.Buffer
		err := a.OpsStreamExecHook(ctx, tab, cmdStr, strings.NewReader(stdinText), &outBuf, &errBuf)
		return strings.TrimSpace(outBuf.String() + "\n" + errBuf.String()), err
	}
	if tab != nil {
		if ps := tab.Session(); ps != nil {
			if sshSess, ok := ps.(*protocol.SSHSession); ok && sshSess != nil {
				var outBuf, errBuf bytes.Buffer
				runCmd := cmdStr
				if IsTabWindowsTarget(tab) {
					runCmd = wrapWindowsPowerShellCommand(cmdStr)
				}
				err := sshSess.ExecStream(ctx, runCmd, strings.NewReader(stdinText), &outBuf, &errBuf)
				return strings.TrimSpace(outBuf.String() + "\n" + errBuf.String()), err
			}
		}
	}
	if runtime.GOOS == "windows" {
		out, err := sysfallback.ExecHostWindowsPowerShellWithFallback(ctx, cmdStr, "", strings.NewReader(stdinText))
		return strings.TrimSpace(out), err
	}
	out, err := sysfallback.ExecHostShCommand(ctx, cmdStr, strings.NewReader(stdinText))
	return strings.TrimSpace(out), err
}

func syncProcManForwardedPortsMap(tab *TabSession) map[int]string {
	res := make(map[int]string)
	if tab == nil {
		return res
	}
	ps := tab.Session()
	sshSess, ok := ps.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		return res
	}
	for _, r := range sshSess.Forwards() {
		if r == nil || r.Type != protocol.ForwardLocal {
			continue
		}
		_, portStr, err := net.SplitHostPort(r.TargetAddr)
		if err != nil {
			continue
		}
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			res[p] = r.BindAddr
		}
	}
	return res
}

// RefreshProcessManager asynchronously inspects all running processes and listening sockets on tab (SSH or Local),
// automatically elevating via `sudo` (and prompting via `SudoUI` when required) if `UseSudo` is enabled.
func (a *AppState) RefreshProcessManager(tab *TabSession) {
	a.refreshProcessManagerWithPass(tab, "", false)
}

func (a *AppState) RefreshProcessManagerSilent(tab *TabSession) {
	a.refreshProcessManagerWithPass(tab, "", true)
}

func (a *AppState) refreshProcessManagerWithPass(tab *TabSession, sudoPwOverride string, silent bool) {
	if a == nil || a.ProcMan == nil {
		return
	}
	st := a.ProcMan
	if tab == nil && st.TabID != "" {
		tab = a.findTabByIDPeek(st.TabID)
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	isSSH := false
	label := "Local Workstation"
	if tab != nil {
		st.TabID = tab.ID
		if ps := tab.Session(); ps != nil {
			if _, ok := ps.(*protocol.SSHSession); ok {
				isSSH = true
				label = a.CompactTabLabel(tab)
			}
		} else if !tab.IsLocalTerm && ExtractURIScheme(tab.RawURI) == "ssh" {
			label = a.CompactTabLabel(tab)
		}
	}
	st.TargetLabel.Set(label)
	st.IsRemoteSSH.Set(isSSH)
	st.ForwardedMap.Set(syncProcManForwardedPortsMap(tab))
	if !silent {
		st.Loading.Set(true)
		st.ErrorText.Set("")
	}
	sortBy := st.SortBy.Peek()
	sortDesc := st.SortDesc.Peek()

	winMode := isProcManWindowsTarget(tab)
	useSudo := !winMode && (st.UseSudo.Peek() || sudoPwOverride != "")
	sudoPW := sudoPwOverride
	if sudoPW == "" && useSudo {
		sudoPW = a.CachedSessionSudoPassword(tab)
	}

	flightKey := fmt.Sprintf("procman:%s:sudo=%v:pw=%v", st.TabID, useSudo, sudoPW != "")
	releaseFlight, okFlight := a.ProbeFlight.TryAcquire(flightKey)
	if !okFlight {
		return
	}

	go func() {
		defer releaseFlight()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		var out string
		var err error
		var localProcFast *procman.Snapshot

		// Primary Zero-Subprocess Fast Path on Local Linux & Local Windows (0 shell/PowerShell popups or spawns!)
		if !winMode && !isSSH && runtime.GOOS == "linux" && a.OpsExecHook == nil && a.OpsStreamExecHook == nil && (!useSudo || os.Geteuid() == 0) {
			if pSnap, pErr := procman.CollectLocalLinuxProcSnapshot(); pErr == nil && len(pSnap.Processes) > 0 {
				localProcFast = &pSnap
			}
		} else if winMode && !isSSH && runtime.GOOS == "windows" && a.OpsExecHook == nil && a.OpsStreamExecHook == nil {
			if wSnap, wErr := procman.CollectLocalWindowsNativeSnapshot(); wErr == nil && len(wSnap.Processes) > 0 {
				localProcFast = &wSnap
			}
		}

		detectedWindowsFallback := false
		if localProcFast == nil {
			if winMode {
				out, err = a.execProcManCommand(ctx, tab, procman.WindowsInspectScript)
			} else if useSudo {
				cmdStr := procman.BuildInspectCommandWithPass(true, sudoPW != "")
				stdin := ""
				if sudoPW != "" {
					stdin = sudoPW + "\n"
				}
				out, err = a.execProcManCommandWithStdin(ctx, tab, cmdStr, stdin)
			} else {
				out, err = a.execProcManCommand(ctx, tab, procman.POSIXInspectScript)
				if isSSH && !strings.Contains(out, "@@PROCMAN_PS@@") && !IsTabTargetOSConfirmed(tab) {
					if winOut, wErr := a.execProcManCommand(ctx, tab, procman.WindowsInspectScript); wErr == nil || strings.Contains(winOut, "@@PROCMAN_WIN_") {
						out = winOut
						err = wErr
						winMode = true
						detectedWindowsFallback = true
					}
				}
			}
		}

		a.PostUI(func() {
			if (winMode || detectedWindowsFallback) && tab != nil && !IsTabWindowsTarget(tab) {
				a.SetTabTargetOS(tab, "windows")
			}
			if !silent {
				st.Loading.Set(false)
			}
			errPart := ""
			if err != nil {
				errPart = err.Error()
			}
			combined := strings.TrimSpace(out + " " + errPart)

			if !silent && useSudo && !winMode && !strings.Contains(out, "@@PROCMAN_PS@@") &&
				(IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined)) {
				a.SetCachedSessionSudoPassword(tab, "")
				st.ErrorText.Set(app_TP(a, "proc.sudo_prompt_note"))
				a.RequestSudoPasswordModal(tab, "sudo inspect /proc & listening sockets", combined, func(pw string) {
					a.SetCachedSessionSudoPassword(tab, pw)
					a.refreshProcessManagerWithPass(tab, pw, false)
				})
				return
			}

			var snap procman.Snapshot
			if localProcFast != nil {
				snap = *localProcFast
			} else if winMode || strings.Contains(out, "@@PROCMAN_WIN_PS@@") || strings.Contains(out, "@@PROCMAN_WIN_CMD_PS@@") {
				snap = procman.ParseWindowsSnapshot(out)
			} else {
				snap = procman.ParseSnapshot(out)
			}

			if err != nil && len(snap.Processes) == 0 && len(snap.Ports) == 0 {
				msg := strings.TrimSpace(combined)
				if msg == "" {
					msg = err.Error()
				}
				st.ErrorText.Set(sysfallback.SanitizePeerDisplayString(msg, 240))
				return
			}
			procman.SortProcesses(snap.Processes, sortBy, sortDesc)
			st.Processes.Set(snap.Processes)
			st.Ports.Set(snap.Ports)
			st.ForwardedMap.Set(syncProcManForwardedPortsMap(tab))
		})
	}()
}

func app_TP(a *AppState, key string) string {
	if a == nil {
		return key
	}
	return a.TP(key)
}

// CycleProcManSort changes or reverses the process table sort column.
func (a *AppState) CycleProcManSort(col string) {
	if a == nil || a.ProcMan == nil {
		return
	}
	st := a.ProcMan
	if st.SortBy.Peek() == col {
		st.SortDesc.Update(func(v bool) bool { return !v })
	} else {
		st.SortBy.Set(col)
		st.SortDesc.Set(col != "pid" && col != "user" && col != "cmd")
	}
	if st.TableSort != nil {
		st.TableSort.Set(ui.SortOrder{Column: st.SortBy.Peek(), Descending: st.SortDesc.Peek()})
	}
	cur := st.Processes.Peek()
	cp := make([]procman.ProcessEntry, len(cur))
	copy(cp, cur)
	procman.SortProcesses(cp, st.SortBy.Peek(), st.SortDesc.Peek())
	st.Processes.Set(cp)
}

// TerminateWindowsProcess terminates a Windows process by PID using PowerShell `Stop-Process`.
func (a *AppState) TerminateWindowsProcess(tab *TabSession, pid int, force bool) {
	if a == nil || a.ProcMan == nil {
		return
	}
	st := a.ProcMan
	if tab == nil && st.TabID != "" {
		tab = a.findTabByIDPeek(st.TabID)
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	cmdStr, err := procman.BuildWindowsTerminateCommand(pid, force)
	if err != nil {
		st.ErrorText.Set(err.Error())
		return
	}
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, execErr := a.execProcManCommand(ctx, tab, cmdStr)
		a.PostUI(func() {
			if execErr != nil {
				msg := strings.TrimSpace(opsprobe.StripUTF16Nulls(out))
				if msg == "" {
					msg = execErr.Error()
				}
				st.ErrorText.Set(msg)
				if IsWindowsPrivilegeDeniedError(msg, execErr) {
					a.RequestWindowsUACElevationModal(tab, fmt.Sprintf("Stop-Process PID %d (force=%v)", pid, force), cmdStr, msg, func(_ string) {
						st.ErrorText.Set("")
						a.RefreshProcessManager(tab)
					})
				}
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Stopped Windows PID %d", pid))
			a.RefreshProcessManager(tab)
		})
	}()
}

// SendSignalToProcess sends an allowlisted POSIX signal (`SIGTERM`, `SIGHUP`, `SIGKILL`) to pid on the target host,
// automatically intercepting sudo/permission-denied failures via the interactive Sudo Password Modal.
func (a *AppState) SendSignalToProcess(tab *TabSession, pid int, sig procman.AllowedSignal) {
	a.sendSignalToProcessWithPass(tab, pid, sig, "")
}

func (a *AppState) sendSignalToProcessWithPass(tab *TabSession, pid int, sig procman.AllowedSignal, sudoPwOverride string) {
	if a == nil || a.ProcMan == nil {
		return
	}
	st := a.ProcMan
	if tab == nil && st.TabID != "" {
		tab = a.findTabByIDPeek(st.TabID)
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	useSudo := st.UseSudo.Peek() || sudoPwOverride != ""
	sudoPW := sudoPwOverride
	if sudoPW == "" && useSudo {
		sudoPW = a.CachedSessionSudoPassword(tab)
	}
	cmdStr, err := procman.BuildSignalCommandWithPass(pid, sig, useSudo, sudoPW != "")
	if err != nil {
		st.ErrorText.Set(err.Error())
		return
	}
	st.ErrorText.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		stdin := ""
		if useSudo && sudoPW != "" {
			stdin = sudoPW + "\n"
		}
		out, execErr := a.execProcManCommandWithStdin(ctx, tab, cmdStr, stdin)
		a.PostUI(func() {
			errPart := ""
			if execErr != nil {
				errPart = execErr.Error()
			}
			combined := strings.TrimSpace(out + " " + errPart)
			if execErr != nil || IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined) {
				if IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined) {
					st.UseSudo.Set(true)
					a.SetCachedSessionSudoPassword(tab, "")
					st.ErrorText.Set(combined)
					a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo kill -s %s %d", string(sig), pid), combined, func(pw string) {
						a.SetCachedSessionSudoPassword(tab, pw)
						a.sendSignalToProcessWithPass(tab, pid, sig, pw)
					})
					return
				}
				st.ErrorText.Set(combined)
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Sent SIG%s -> PID %d", string(sig), pid))
			a.RefreshProcessManager(tab)
		})
	}()
}

// ForwardRemoteListeningPortToLocal creates an instant SSH `-L` local port forward for a discovered remote listening port.
func (a *AppState) ForwardRemoteListeningPortToLocal(tab *TabSession, lp procman.ListeningPort) (string, error) {
	if a == nil {
		return "", fmt.Errorf("app state unavailable")
	}
	if tab == nil && a.ProcMan != nil && a.ProcMan.TabID != "" {
		tab = a.findTabByIDPeek(a.ProcMan.TabID)
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil {
		return "", fmt.Errorf("no active SSH session")
	}
	ps := tab.Session()
	sshSess, ok := ps.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		return "", fmt.Errorf("1-click local port forwarding requires a live SSH session")
	}

	remoteTarget := procman.RemoteForwardTargetForPort(lp)
	preferredLocal := "127.0.0.1:0"
	if lp.Port >= 1024 && lp.Port <= 65535 {
		preferredLocal = fmt.Sprintf("127.0.0.1:%d", lp.Port)
	}

	rule, err := a.StartAndTrackTabPortForward(tab, protocol.ForwardLocal, preferredLocal, remoteTarget)
	if err != nil && preferredLocal != "127.0.0.1:0" {
		rule, err = a.StartAndTrackTabPortForward(tab, protocol.ForwardLocal, "127.0.0.1:0", remoteTarget)
	}
	if err != nil {
		if a.ProcMan != nil {
			a.ProcMan.ErrorText.Set(err.Error())
		}
		return "", err
	}
	if a.ProcMan != nil {
		a.ProcMan.ForwardedMap.Set(syncProcManForwardedPortsMap(tab))
	}
	a.StatusBanner.Set(fmt.Sprintf("SSH -L %s -> %s", rule.BindAddr, remoteTarget))
	return rule.BindAddr, nil
}

// RenderProcessManagerDialog mounts the graphical Process & Listening Port Manager dialog.
// All virtualized tables/lists (`ui.Table`, `ui.List`) and the filter input (`ErgonomicSearchInput`)
// are mounted outside fine-grained `ui.Dynamic` scopes so clicking rows, typing filter characters,
// sorting headers, or refreshing telemetry never unmounts widgets, loses keyboard focus, or resets scroll position.
func RenderProcessManagerDialog(app *AppState) {
	if app == nil || app.ProcMan == nil {
		return
	}
	st := app.ProcMan

	resolveTargetTab := func() *TabSession {
		var t *TabSession
		if st.TabID != "" {
			t = app.findTabByIDPeek(st.TabID)
		}
		if t == nil {
			t = app.ActiveTab()
		}
		return t
	}

	// Sync native Table header click sort order back into SortBy / SortDesc pills
	ui.Effect(func() {
		if st.TableSort == nil {
			return
		}
		ord := st.TableSort.Get()
		if ord.Column == "" {
			return
		}
		if st.SortBy.Peek() != ord.Column {
			st.SortBy.Set(ord.Column)
		}
		if st.SortDesc.Peek() != ord.Descending {
			st.SortDesc.Set(ord.Descending)
		}
	})

	filteredPS := ui.NewMemoFunc(func() []procman.ProcessEntry {
		all := st.Processes.Get()
		q := strings.ToLower(strings.TrimSpace(st.Filter.Get()))
		ord := ui.SortOrder{Column: st.SortBy.Get(), Descending: st.SortDesc.Get()}
		if st.TableSort != nil {
			if tOrd := st.TableSort.Get(); tOrd.Column != "" {
				ord = tOrd
			}
		}
		out := make([]procman.ProcessEntry, 0, len(all))
		for _, p := range all {
			if q == "" ||
				ContainsFoldFast(p.Command, q) ||
				ContainsFoldFast(p.ExePath, q) ||
				ContainsFoldFast(p.User, q) ||
				strings.Contains(strconv.Itoa(p.PID), q) {
				out = append(out, p)
			}
		}
		if len(out) > 1 && ord.Column != "" {
			procman.SortProcesses(out, ord.Column, ord.Descending)
		}
		return out
	}, nil)

	filteredPorts := ui.NewMemoFunc(func() []procman.ListeningPort {
		all := st.Ports.Get()
		q := strings.ToLower(strings.TrimSpace(st.Filter.Get()))
		pBy := st.PortSortBy.Get()
		pDesc := st.PortSortDesc.Get()
		out := make([]procman.ListeningPort, 0, len(all))
		for _, lp := range all {
			if q == "" ||
				ContainsFoldFast(lp.Process, q) ||
				ContainsFoldFast(lp.ExePath, q) ||
				ContainsFoldFast(lp.FDInfo, q) ||
				ContainsFoldFast(lp.BindAddr, q) ||
				strings.Contains(strconv.Itoa(lp.Port), q) ||
				strings.Contains(strconv.Itoa(lp.PID), q) {
				out = append(out, lp)
			}
		}
		if len(out) > 1 && pBy != "" {
			procman.SortListeningPortsBy(out, pBy, pDesc)
		}
		return out
	}, nil)

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		MountAdaptiveAutoRefresh(nil, 3*time.Second, 1500*time.Millisecond, func() bool {
			return st.Open != nil && st.Open.Peek() &&
				st.AutoRefresh != nil && st.AutoRefresh.Peek() &&
				!app.HasBlockingModalOpenPeek()
		}, func() {
			app.RefreshProcessManagerSilent(resolveTargetTab())
		})
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(18),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "proc.title", 1100, 660)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				// 1. Stable Header Row
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Icon(IconCpu).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
						ui.Text(func() string { return app.T("proc.title") }).
							Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true), s.Shrink(0))
						ui.Text(st.TargetLabel).Style(
							s.Font("monospace"),
							s.FontSize(11),
							s.TextColor(s.Palette.Accent),
							s.Padding(2, 7),
							s.Radius(4),
							s.Background(s.Palette.Background),
							s.SingleLine(true),
							s.MinWidth(0),
						)
						InfoHelpPopover(app, func() string { return app.T("proc.subtitle") })
					})
					RenderStudioHeaderRightControls(app, "proc.title", 1100, 660, app.TP("about.close"), func() { st.Open.Set(false) })
				})

				// 2. Stable Toolbar Row (ErgonomicSearchInput stays permanently mounted outside ui.Dynamic!)
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						subTab := st.ActiveSubTab.Get()
						psCnt := len(st.Processes.Get())
						portCnt := len(st.Ports.Get())
						ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
							GhostPillButton(
								fmt.Sprintf("%s (%d)", app.T("proc.tab_ps"), psCnt),
								app.TP("proc.tab_ps"),
								subTab == "ps",
								func() { st.ActiveSubTab.Set("ps") },
							)
							GhostPillButton(
								fmt.Sprintf("%s (%d)", app.T("proc.tab_ports"), portCnt),
								app.TP("proc.tab_ports"),
								subTab == "ports",
								func() { st.ActiveSubTab.Set("ports") },
							)
						})
					})

					ui.Box().Style(s.Grow(1), s.MinWidth(236)).Children(func() {
						ErgonomicSearchInput(app, st.Filter, func() string { return app.T("proc.filter_ph") }, nil, nil)
					})

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						subTab := st.ActiveSubTab.Get()
						loading := st.Loading.Get()
						sortBy := st.SortBy.Get()
						sortDesc := st.SortDesc.Get()
						targetTab := resolveTargetTab()
						winTarget := ResolveTabTargetOS(targetTab) == "windows"

						sortArrow := func(col string) string {
							if sortBy != col {
								return ""
							}
							if sortDesc {
								return " ↓"
							}
							return " ↑"
						}

						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
							if !winTarget {
								ui.Checkbox(st.UseSudo, app.T("proc.sudo_enum_btn")).
									OnChange(func() {
										app.RefreshProcessManager(resolveTargetTab())
									})
							}
							if subTab == "ps" {
								GhostPillButton("CPU%"+sortArrow("cpu"), "Sort by CPU%", sortBy == "cpu", func() { app.CycleProcManSort("cpu") })
								GhostPillButton("MEM%"+sortArrow("mem"), "Sort by MEM%", sortBy == "mem", func() { app.CycleProcManSort("mem") })
								GhostPillButton("PID"+sortArrow("pid"), "Sort by PID", sortBy == "pid", func() { app.CycleProcManSort("pid") })
							}
							RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Palette.Accent, func() {
								app.RefreshProcessManagerSilent(resolveTargetTab())
							})
							refLbl := app.T("proc.refresh")
							if loading {
								refLbl += "..."
							}
							GhostPillButton(refLbl, app.TP("proc.refresh"), !loading, func() {
								app.RefreshProcessManager(resolveTargetTab())
							})
						})
					})
				})

				// 3. Optional Error Banner
				ui.Show(func() bool { return st.ErrorText.Get() != "" }, func() {
					ui.Text(st.ErrorText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
				})

				// 4A. Processes Sub-Tab (ui.Table stays 100% mounted in-place across selection, sort, filter & refresh!)
				ui.Show(func() bool { return st.ActiveSubTab.Get() == "ps" }, func() {
					ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Gap(8)).Children(func() {
						ui.Show(func() bool { return len(filteredPS.Get()) == 0 }, func() {
							ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
								ui.Text(func() string { return app.T("proc.empty_ps") }).
									Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
							})
						})

						ui.Show(func() bool { return len(filteredPS.Get()) > 0 }, func() {
							cols := []ui.TableColumn{
								{Title: "PID", ID: "pid", Width: 74, Align: s.End, Sortable: true},
								{Title: "USER", ID: "user", Width: 108, Sortable: true},
								{Title: "CPU%", ID: "cpu", Width: 74, Align: s.End, Sortable: true},
								{Title: "MEM%", ID: "mem", Width: 74, Align: s.End, Sortable: true},
								{Title: "RSS", ID: "rss", Width: 88, Align: s.End, Sortable: true},
								{Title: "COMMAND / EXE", ID: "cmd", Width: 1680, MinWidth: 460, Sortable: true},
							}
							ui.Table(filteredPS, func(p procman.ProcessEntry) string { return strconv.Itoa(p.PID) }, cols, func(p procman.ProcessEntry, col int) {
								switch col {
								case 0:
									ui.Text(strconv.Itoa(p.PID)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								case 1:
									ui.Text(p.User).Tooltip(p.User).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
								case 2:
									colFg := s.Palette.Text
									if p.CPUPct >= 50 {
										colFg = s.Palette.Danger
									} else if p.CPUPct >= 15 {
										colFg = s.Palette.Warning
									}
									ui.Text(fmt.Sprintf("%.1f%%", p.CPUPct)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(colFg))
								case 3:
									ui.Text(fmt.Sprintf("%.1f%%", p.MemPct)).Style(s.Font("monospace"), s.FontSize(11))
								case 4:
									ui.Text(formatByteCount(uint64(max(int64(0), p.RSSKB))*1024)).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								case 5:
									cmdTxt := p.Command
									if p.ExePath != "" && !strings.Contains(cmdTxt, p.ExePath) {
										cmdTxt = cmdTxt + "  [" + p.ExePath + "]"
									}
									ui.Text(cmdTxt).Tooltip(cmdTxt).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
								}
							}).Sort(st.TableSort).Select(st.SelectedPID).KeepOffset(true).Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0))
						})

						// Steady-Height Bottom Full Command & Executable Inspector (isolated in its own ui.Dynamic so
						// clicking a row for the first time neither remounts ui.Table nor shifts the table viewport height)
						ui.Column().Style(
							s.Width(s.Fill),
							s.Height(76),
							s.Padding(6, 8),
							s.Gap(4),
							s.Radius(4),
							s.Shrink(0),
							s.Overflow(s.Clip),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							resolveSelProc := func() *procman.ProcessEntry {
								selPID, _ := strconv.Atoi(st.SelectedPID.Get())
								if selPID <= 0 {
									return nil
								}
								all := st.Processes.Get()
								for i := range all {
									if all[i].PID == selPID {
										return &all[i]
									}
								}
								return nil
							}
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								selProc := resolveSelProc()
								if selProc == nil {
									return
								}
								fullCmd := selProc.Command
								exePath := selProc.ExePath
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
									ui.Text(fmt.Sprintf("%s · PID %d (%s)", app.T("proc.full_cmd_label"), selProc.PID, selProc.User)).
										Style(s.Font("monospace"), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
									ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
										GhostPillButton(app.T("proc.copy_full_cmd"), fullCmd, false, func() {
											app.CopyTextToClipboard(fullCmd)
											app.StatusBanner.Set(app.TP("webshare.copied") + ": " + fullCmd)
										})
										if exePath != "" {
											GhostPillButton(app.T("proc.copy_exe_path"), exePath, false, func() {
												app.CopyTextToClipboard(exePath)
												app.StatusBanner.Set(app.TP("webshare.copied") + ": " + exePath)
											})
										}
									})
								})
							})
							// Keep ScrollView permanently mounted outside st.Processes.Get() so auto-refresh preserves scroll offset
							ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.PaddingRight(10)).Children(func() {
								ui.Dynamic(func() {
									_ = app.Locale.Get()
									selProc := resolveSelProc()
									if selProc == nil {
										ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Padding(12, 2)).Children(func() {
											ui.Text(app.T("proc.inspector_idle_hint")).
												Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										})
										return
									}
									disp := selProc.Command
									if selProc.ExePath != "" && !strings.Contains(disp, selProc.ExePath) {
										disp = disp + "\nExe: " + selProc.ExePath
									}
									ui.Text(disp).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.Width(s.Fill))
								})
							})
						})

						// Bottom Signal Action Bar (isolated in its own ui.Dynamic)
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							visCnt := len(filteredPS.Get())
							totCnt := len(st.Processes.Get())
							selPID, _ := strconv.Atoi(st.SelectedPID.Get())
							targetTab := resolveTargetTab()
							winTarget := ResolveTabTargetOS(targetTab) == "windows"

							ui.Row().Style(
								s.Width(s.Fill),
								s.Height(34),
								s.Padding(6, 0, 0, 0),
								s.Gap(8),
								s.Align(s.Center),
								s.Shrink(0),
								s.BorderWidth(1, 0, 0, 0),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(fmt.Sprintf("%d / %d", visCnt, totCnt)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								ui.Spacer()
								if selPID > 1 {
									ui.Text(fmt.Sprintf("PID %d", selPID)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
									if winTarget {
										GhostPillButton(app.T("proc.win_stop"), "Stop-Process", true, func() {
											app.TerminateWindowsProcess(resolveTargetTab(), selPID, false)
										})
										GhostPillButton(app.T("proc.win_kill"), "Stop-Process -Force", false, func() {
											app.TerminateWindowsProcess(resolveTargetTab(), selPID, true)
										})
									} else {
										GhostPillButton(app.T("proc.sig_hup"), "kill -s HUP", false, func() {
											app.SendSignalToProcess(resolveTargetTab(), selPID, procman.SigHUP)
										})
										GhostPillButton(app.T("proc.sig_term"), "kill -s TERM", true, func() {
											app.SendSignalToProcess(resolveTargetTab(), selPID, procman.SigTERM)
										})
										GhostPillButton(app.T("proc.sig_kill"), "kill -s KILL", false, func() {
											app.SendSignalToProcess(resolveTargetTab(), selPID, procman.SigKILL)
										})
									}
								}
							})
						})
					})
				})

				// 4B. Listening Ports Sub-Tab (ui.List stays permanently mounted across sorting & port forwarding!)
				ui.Show(func() bool { return st.ActiveSubTab.Get() != "ps" }, func() {
					ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Gap(4)).Children(func() {
						ui.Show(func() bool { return len(filteredPorts.Get()) == 0 }, func() {
							ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
								ui.Text(func() string { return app.T("proc.empty_ports") }).
									Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
							})
						})

						ui.Show(func() bool { return len(filteredPorts.Get()) > 0 }, func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								pSortBy := st.PortSortBy.Get()
								pSortDesc := st.PortSortDesc.Get()
								ui.Row().Style(
									s.Width(s.Fill),
									s.Height(26),
									s.Padding(0, 10),
									s.Gap(8),
									s.Shrink(0),
									s.Align(s.Center),
									s.Background(s.Palette.Background),
									s.BorderWidth(0, 0, 1, 0),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									RenderSortableHeaderCell(app.T("proc.col_proto"), "proto", pSortBy, pSortDesc, 52, false, false, func() {
										CycleCustomSortColumn(st.PortSortBy, st.PortSortDesc, "proto", false)
									})
									RenderSortableHeaderCell(app.T("proc.col_addr"), "port", pSortBy, pSortDesc, 170, false, false, func() {
										CycleCustomSortColumn(st.PortSortBy, st.PortSortDesc, "port", false)
									})
									RenderSortableHeaderCell(app.T("proc.col_pid"), "pid", pSortBy, pSortDesc, 72, false, false, func() {
										CycleCustomSortColumn(st.PortSortBy, st.PortSortDesc, "pid", false)
									})
									RenderSortableHeaderCell(app.T("proc.col_proc_bind"), "process", pSortBy, pSortDesc, 0, true, false, func() {
										CycleCustomSortColumn(st.PortSortBy, st.PortSortDesc, "process", false)
									})
								})
							})

							portRowKey := func(lp procman.ListeningPort) string {
								return fmt.Sprintf("%s:%s:%d:%d", lp.Proto, lp.BindAddr, lp.Port, lp.PID)
							}
							ui.List(filteredPorts, portRowKey, func(lp procman.ListeningPort, _ ui.ListRow) {
								ui.Row().Style(
									s.Width(s.Fill),
									s.MinWidth(0),
									s.Padding(6, 10),
									s.Gap(8),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(strings.ToUpper(lp.Proto)).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.FontWeight(s.Bold),
										s.TextColor(s.Palette.Accent),
										s.Width(46),
										s.Shrink(0),
									)
									ui.Text(fmt.Sprintf("%s:%d", lp.BindAddr, lp.Port)).Style(
										s.Font("monospace"),
										s.FontSize(11.5),
										s.FontWeight(s.Semibold),
										s.Width(170),
										s.SingleLine(true),
										s.Shrink(0),
									)
									procInfo := "—"
									if lp.Process != "" && lp.PID > 0 {
										procInfo = fmt.Sprintf("%s (PID %d)", lp.Process, lp.PID)
									} else if lp.Process != "" {
										procInfo = lp.Process
									} else if lp.PID > 0 {
										procInfo = fmt.Sprintf("PID %d", lp.PID)
									}
									ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(1)).Children(func() {
										ui.Text(procInfo).Style(
											s.Font("monospace"),
											s.FontSize(11),
											s.TextColor(s.Palette.Text),
											s.SingleLine(true),
										)
										if bindSummary := lp.BindingSummary(); bindSummary != "" {
											ui.Text(bindSummary).Style(
												s.Font("monospace"),
												s.FontSize(9.5),
												s.TextColor(s.Palette.TextMuted),
												s.SingleLine(true),
											)
										}
									})

									GhostIconButton(IconClone, app.TP("ptun.copy_btn"), false, func() {
										line := fmt.Sprintf("%s %s:%d | %s", strings.ToUpper(lp.Proto), lp.BindAddr, lp.Port, procInfo)
										if bs := lp.BindingSummary(); bs != "" {
											line += " | " + bs
										}
										app.CopyTextToClipboard(line)
										app.StatusBanner.Set(app.TP("webshare.copied") + ": " + line)
									})

									ui.Dynamic(func() {
										_ = app.Locale.Get()
										isSSH := st.IsRemoteSSH.Get()
										fwdMap := st.ForwardedMap.Get()
										localBound := fwdMap[lp.Port]
										if localBound != "" {
											GhostPillButton(app.T("proc.forwarded_badge")+localBound, "Open Tunnel Panel", true, func() {
												st.Open.Set(false)
												app.RightDockOpen.Set(true)
												app.RevealPanel(PanelTunnels)
											})
										} else if isSSH && strings.HasPrefix(lp.Proto, "tcp") {
											GhostPillButton(app.T("proc.forward_local"), procman.RemoteForwardTargetForPort(lp), true, func() {
												_, _ = app.ForwardRemoteListeningPortToLocal(resolveTargetTab(), lp)
											})
										}
									})
								})
							}).
								EstimatedRowHeight(46).
								Overscan(5).
								KeepOffset(true).
								Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.PaddingRight(10), s.Gap(4))
						})
					})
				})
				RenderStudioResizeCornerGrip(app, "proc.title", 1100, 660)
			})
		})
	})
}
