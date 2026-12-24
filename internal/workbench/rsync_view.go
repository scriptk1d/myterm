/**
 * @file rsync_view.go
 * @brief Visual Rsync Incremental File Sync & Directory Mirror Workbench over SSH (`pkg/rsyncctl`)
 *        with live progress bar, Dry-Run preview, PTY password feeding, and Sudo Password Modal interception.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/rsyncctl"
	"myterm/pkg/vfsops"
)

// RsyncUIState manages reactive state for the Rsync Incremental Sync & Mirror Workbench modal.
type RsyncUIState struct {
	Open             *ui.Signal[bool]
	TargetKey        *ui.Signal[string] // "tab:<id>" or "bm:<id>"
	Direction        *ui.Signal[string] // "push" or "pull"
	LocalPath        *ui.Signal[string]
	RemotePath       *ui.Signal[string]
	Archive          *ui.Signal[bool]
	Compress         *ui.Signal[bool]
	PartialProg      *ui.Signal[bool]
	DeleteExtraneous *ui.Signal[bool]
	Checksum         *ui.Signal[bool]
	RemoteSudo       *ui.Signal[bool]
	BWLimitStr       *ui.Signal[string]
	ExcludesCSV      *ui.Signal[string]

	Running      *ui.Signal[bool]
	ProgressPct  *ui.Signal[int]
	ProgressMeta *ui.Signal[string]
	StatusText   *ui.Signal[string]
	StatusOK     *ui.Signal[bool]
	LogLines     *ui.Signal[[]string]

	mu       sync.Mutex
	cancelFn context.CancelFunc
	runSeq   atomic.Uint64
}

// NewRsyncUIState creates default reactive state for the Rsync Workbench dialog.
func NewRsyncUIState() *RsyncUIState {
	cwd, _ := os.Getwd()
	if cwd == "" {
		cwd, _ = os.UserHomeDir()
	}
	return &RsyncUIState{
		Open:             ui.NewSignal(false),
		TargetKey:        ui.NewSignal(""),
		Direction:        ui.NewSignal(string(rsyncctl.DirectionPush)),
		LocalPath:        ui.NewSignal(cwd),
		RemotePath:       ui.NewSignal("~/"),
		Archive:          ui.NewSignal(true),
		Compress:         ui.NewSignal(true),
		PartialProg:      ui.NewSignal(true),
		DeleteExtraneous: ui.NewSignal(false),
		Checksum:         ui.NewSignal(false),
		RemoteSudo:       ui.NewSignal(false),
		BWLimitStr:       ui.NewSignal("0"),
		ExcludesCSV:      ui.NewSignal(".git, node_modules"),
		Running:          ui.NewSignal(false),
		ProgressPct:      ui.NewSignal(0),
		ProgressMeta:     ui.NewSignal(""),
		StatusText:       ui.NewSignal(""),
		StatusOK:         ui.NewSignal(true),
		LogLines:         ui.NewSignalFunc([]string{}, nil),
	}
}

type rsyncTargetEndpoint struct {
	key     string
	label   string
	rawURI  string
	tab     *TabSession
}

func (a *AppState) availableRsyncTargets() []rsyncTargetEndpoint {
	var out []rsyncTargetEndpoint
	for _, t := range a.Tabs.Get() {
		if t.Kind == TabKindSession && !t.IsLocalTerm && ExtractURIScheme(t.RawURI) == "ssh" {
			out = append(out, rsyncTargetEndpoint{
				key:    "tab:" + t.ID,
				label:  "[Active] " + a.CompactTabLabelReactive(t),
				rawURI: t.RawURI,
				tab:    t,
			})
		}
	}
	for _, bm := range a.Bookmarks.Get() {
		if ExtractURIScheme(bm.URI) == "ssh" {
			lbl := strings.TrimSpace(bm.Name)
			ep := CompactEndpoint(bm.URI)
			if lbl == "" || strings.Contains(lbl, "://") {
				lbl = ep
			} else if ep != "" && !strings.EqualFold(lbl, ep) {
				lbl = lbl + " · " + ep
			}
			out = append(out, rsyncTargetEndpoint{
				key:    "bm:" + bm.ID,
				label:  "[Saved] " + lbl,
				rawURI: bm.URI,
			})
		}
	}
	return out
}

func (a *AppState) availableRsyncTargetsPeek() []rsyncTargetEndpoint {
	var out []rsyncTargetEndpoint
	for _, t := range a.Tabs.Peek() {
		if t.Kind == TabKindSession && !t.IsLocalTerm && ExtractURIScheme(t.RawURI) == "ssh" {
			out = append(out, rsyncTargetEndpoint{
				key:    "tab:" + t.ID,
				label:  "[Active] " + a.CompactTabLabel(t),
				rawURI: t.RawURI,
				tab:    t,
			})
		}
	}
	for _, bm := range a.Bookmarks.Peek() {
		if ExtractURIScheme(bm.URI) == "ssh" {
			lbl := strings.TrimSpace(bm.Name)
			ep := CompactEndpoint(bm.URI)
			if lbl == "" || strings.Contains(lbl, "://") {
				lbl = ep
			} else if ep != "" && !strings.EqualFold(lbl, ep) {
				lbl = lbl + " · " + ep
			}
			out = append(out, rsyncTargetEndpoint{
				key:    "bm:" + bm.ID,
				label:  "[Saved] " + lbl,
				rawURI: bm.URI,
			})
		}
	}
	return out
}

// OpenRsyncModal opens the Rsync Incremental Sync Workbench pre-bound to `tab` (or active SSH tab / Filer directories).
func (a *AppState) OpenRsyncModal(tab *TabSession) {
	if a == nil || a.RsyncUI == nil {
		return
	}
	st := a.RsyncUI
	if tab == nil {
		tab = a.ActiveTab()
	}
	if lp := strings.TrimSpace(a.LocalFilerDir()); lp != "" {
		st.LocalPath.Set(lp)
	}
	if tab != nil && !tab.IsLocalTerm && ExtractURIScheme(tab.RawURI) == "ssh" {
		st.TargetKey.Set("tab:" + tab.ID)
		if rDir := strings.TrimSpace(tab.CurrentWorkDir()); rDir != "" && strings.HasPrefix(rDir, "/") {
			st.RemotePath.Set(rDir)
		}
	} else {
		targets := a.availableRsyncTargetsPeek()
		if len(targets) > 0 && st.TargetKey.Peek() == "" {
			st.TargetKey.Set(targets[0].key)
		}
	}
	if st.StatusText.Peek() == "" {
		st.StatusOK.Set(true)
		st.StatusText.Set(a.TP("rsync.status_idle"))
	}
	st.Open.Set(true)
}

// OpenRsyncModalForBookmark opens the Rsync Workbench pre-targeting a saved SSH bookmark.
func (a *AppState) OpenRsyncModalForBookmark(bm Bookmark) {
	if a == nil || a.RsyncUI == nil {
		return
	}
	a.RsyncUI.TargetKey.Set("bm:" + bm.ID)
	a.RsyncUI.Open.Set(true)
}

func (a *AppState) LocalFilerDir() string {
	if a == nil {
		return ""
	}
	if !a.IsRemoteFiler() && a.FilerDir != nil {
		if p := strings.TrimSpace(a.FilerDir.Peek()); p != "" {
			return p
		}
	}
	return strings.TrimSpace(a.localFilerDir)
}

func (a *AppState) buildRsyncOptionsFromUI(dryRun bool, sudoPwOverride string) (rsyncctl.Options, *TabSession, error) {
	st := a.RsyncUI
	targets := a.availableRsyncTargetsPeek()
	selKey := st.TargetKey.Peek()
	var chosen *rsyncTargetEndpoint
	for i := range targets {
		if targets[i].key == selKey {
			chosen = &targets[i]
			break
		}
	}
	if chosen == nil && len(targets) > 0 {
		chosen = &targets[0]
		st.TargetKey.Set(chosen.key)
	}
	if chosen == nil {
		return rsyncctl.Options{}, nil, errors.New(a.TP("rsync.no_ssh"))
	}

	u, err := url.Parse(strings.TrimSpace(chosen.rawURI))
	if err != nil {
		return rsyncctl.Options{}, nil, err
	}
	port := extractSSHPortFromURI(chosen.rawURI)
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	q := u.Query()
	bw, _ := strconv.Atoi(strings.TrimSpace(st.BWLimitStr.Peek()))
	var excludes []string
	for _, tok := range strings.Split(st.ExcludesCSV.Peek(), ",") {
		if tr := strings.TrimSpace(tok); tr != "" {
			excludes = append(excludes, tr)
		}
	}

	sudoPW := sudoPwOverride
	if sudoPW == "" && chosen.tab != nil {
		sudoPW = a.CachedSessionSudoPassword(chosen.tab)
	}

	opts := rsyncctl.Options{
		Direction:        rsyncctl.Direction(st.Direction.Peek()),
		LocalPath:        strings.TrimSpace(st.LocalPath.Peek()),
		RemotePath:       strings.TrimSpace(st.RemotePath.Peek()),
		SSHHost:          u.Hostname(),
		SSHPort:          port,
		SSHUser:          user,
		SSHPassword:      pass,
		SSHKeyPath:       strings.TrimSpace(q.Get("key_path")),
		SSHAuthSock:      a.EnsureLocalAgentSocketServer(),
		JumpHost:         strings.TrimSpace(q.Get("jump_host")),
		Archive:          st.Archive.Peek(),
		Compress:         st.Compress.Peek(),
		PartialProg:      st.PartialProg.Peek(),
		DeleteExtraneous: st.DeleteExtraneous.Peek(),
		Checksum:         st.Checksum.Peek(),
		DryRun:           dryRun,
		Verbose:          true,
		RemoteSudo:       st.RemoteSudo.Peek(),
		SudoPassword:     sudoPW,
		BWLimitKBps:      max(0, bw),
		Excludes:         excludes,
	}
	return opts, chosen.tab, nil
}

// HasLocalRsyncBinary reports whether an `rsync` executable is available in the local host PATH.
func HasLocalRsyncBinary() bool {
	if p, err := exec.LookPath("rsync"); err == nil && p != "" {
		return true
	}
	if p, err := exec.LookPath("rsync.exe"); err == nil && p != "" {
		return true
	}
	return false
}

// SwitchRsyncToBuiltInSFTPSync migrates the current Rsync dialog paths & direction straight into `myterm`'s
// pure-Go zero-dependency SFTP Directory Diff & Incremental Sync modal (`FilerAdv`), mounting the target SSH tab's VFS if needed.
func (a *AppState) SwitchRsyncToBuiltInSFTPSync() bool {
	if a == nil || a.RsyncUI == nil || a.FilerAdv == nil {
		return false
	}
	st := a.RsyncUI
	targets := a.availableRsyncTargetsPeek()
	selKey := st.TargetKey.Peek()
	var chosenTab *TabSession
	for i := range targets {
		if targets[i].key == selKey && targets[i].tab != nil {
			chosenTab = targets[i].tab
			break
		}
	}
	if chosenTab == nil {
		for i := range targets {
			if targets[i].tab != nil {
				chosenTab = targets[i].tab
				break
			}
		}
	}
	if chosenTab != nil {
		if vfs, ok := chosenTab.Session().(protocol.VFSSession); ok && vfs != nil {
			a.activeVFS = vfs
		}
	}
	localDir := strings.TrimSpace(st.LocalPath.Peek())
	remoteDir := strings.TrimSpace(st.RemotePath.Peek())
	if remoteDir == "~/" || remoteDir == "~" {
		remoteDir = "."
	}
	a.OpenDirectorySyncModal()
	if localDir != "" {
		a.FilerAdv.SyncLocalDir.Set(localDir)
	}
	if remoteDir != "" {
		a.FilerAdv.SyncRemoteDir.Set(remoteDir)
	}
	if st.Direction.Peek() == string(rsyncctl.DirectionPull) {
		a.FilerAdv.SyncDirection.Set(string(vfsops.SyncPullRemoteToLocal))
	} else {
		a.FilerAdv.SyncDirection.Set(string(vfsops.SyncPushLocalToRemote))
	}
	st.Open.Set(false)
	return true
}

// StopRsyncExecution cancels any running rsync subprocess cleanly.
func (a *AppState) StopRsyncExecution() {
	if a == nil || a.RsyncUI == nil {
		return
	}
	st := a.RsyncUI
	st.runSeq.Add(1)
	st.mu.Lock()
	cancel := st.cancelFn
	st.cancelFn = nil
	st.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.Running.Set(false)
	st.StatusOK.Set(false)
	st.StatusText.Set("Rsync canceled.")
}

// StartRsyncExecution launches rsync asynchronously, streaming live progress and auto-popping the Sudo Modal if remote sudo prompts.
func (a *AppState) StartRsyncExecution(dryRun bool, sudoPwOverride string) {
	if a == nil || a.RsyncUI == nil {
		return
	}
	st := a.RsyncUI
	opts, refTab, err := a.buildRsyncOptionsFromUI(dryRun, sudoPwOverride)
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return
	}
	dispCmd, err := rsyncctl.BuildDisplayCommand(opts)
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	runID := st.runSeq.Add(1)
	st.mu.Lock()
	if st.cancelFn != nil {
		st.cancelFn()
	}
	st.cancelFn = cancel
	st.mu.Unlock()

	st.Running.Set(true)
	st.ProgressPct.Set(0)
	st.ProgressMeta.Set("")
	st.LogLines.Set([]string{"$ " + dispCmd})
	st.StatusOK.Set(true)
	st.StatusText.Set("Running: " + dispCmd)

	go func() {
		var logMu sync.Mutex
		var pending []string
		var flushScheduled atomic.Bool

		flushLogs := func() {
			logMu.Lock()
			chunk := pending
			pending = nil
			logMu.Unlock()
			if len(chunk) == 0 {
				return
			}
			a.PostUI(func() {
				if st.runSeq.Load() != runID {
					return
				}
				cur := st.LogLines.Peek()
				next := append(append([]string(nil), cur...), chunk...)
				if len(next) > 400 {
					next = next[len(next)-400:]
				}
				st.LogLines.Set(next)
			})
		}

		fullOut, runErr := rsyncctl.Run(ctx, opts, func(line string) {
			logMu.Lock()
			pending = append(pending, line)
			logMu.Unlock()
			if flushScheduled.CompareAndSwap(false, true) {
				go func() {
					time.Sleep(45 * time.Millisecond)
					flushScheduled.Store(false)
					flushLogs()
				}()
			}
		}, func(snap rsyncctl.ProgressSnapshot) {
			a.PostUI(func() {
				if st.runSeq.Load() != runID {
					return
				}
				if snap.Percentage >= 0 {
					st.ProgressPct.Set(snap.Percentage)
					st.ProgressMeta.Set(fmt.Sprintf("%d%%  ·  %s  ·  ETA %s", snap.Percentage, snap.Speed, snap.ETA))
				} else if snap.CurrentFile != "" {
					st.ProgressMeta.Set(snap.CurrentFile)
				}
			})
		})
		flushLogs()
		cancel()

		a.PostUI(func() {
			if st.runSeq.Load() != runID {
				return
			}
			st.Running.Set(false)
			st.mu.Lock()
			st.cancelFn = nil
			st.mu.Unlock()

			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				if opts.RemoteSudo && (rsyncctl.IsSudoPasswordRequired(fullOut) || IsSudoPasswordRequiredError(fullOut)) {
					st.StatusOK.Set(false)
					st.StatusText.Set(a.TP("sudo.title"))
					a.RequestSudoPasswordModal(refTab, dispCmd, "sudo: a password is required", func(pw string) {
						a.StartRsyncExecution(dryRun, pw)
					})
					return
				}
				st.StatusOK.Set(false)
				st.StatusText.Set("Rsync error: " + runErr.Error())
				return
			}
			st.ProgressPct.Set(100)
			st.StatusOK.Set(true)
			if dryRun {
				st.StatusText.Set("Dry-Run preview completed cleanly (no files modified).")
			} else {
				st.StatusText.Set("Rsync incremental sync completed successfully.")
				a.StatusBanner.Set("Rsync completed: " + opts.LocalPath + " <-> " + opts.RemotePath)
			}
		})
	}()
}

// RenderRsyncDialog mounts the Rsync Incremental File Sync & Directory Mirror Workbench modal.
func RenderRsyncDialog(app *AppState) {
	if app == nil || app.RsyncUI == nil {
		return
	}
	st := app.RsyncUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(s.RGBA(0, 0, 0, 0.62)))
		ApplyResizableStudioPanelStyle(app, panel, "xfercenter.title", 1060, 670)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				targets := app.availableRsyncTargets()
				targetKeys := make([]string, 0, len(targets))
				labelByKey := make(map[string]string, len(targets))
				for _, tg := range targets {
					targetKeys = append(targetKeys, tg.key)
					labelByKey[tg.key] = tg.label
				}
				if len(targetKeys) > 0 && labelByKey[st.TargetKey.Get()] == "" {
					st.TargetKey.Set(targetKeys[0])
				}

				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					// 1. Unified Transfer & Sync Center Header (Tab 4: Rsync)
					RenderTransferSyncCenterHeader(app, XferCenterTabRsync)

					// 2. Configuration Card
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(10, 12),
						s.Gap(8),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						// Row A: Target SSH Host + Sync Direction
						ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
								ui.Text(app.T("rsync.target_ssh")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								if len(targetKeys) == 0 {
									ui.Text(app.T("rsync.no_ssh")).Style(s.FontSize(11.5), s.TextColor(s.Palette.Warning), s.SingleLine(true))
								} else {
									ui.SelectNamed(st.TargetKey, targetKeys, func(k string) string {
										if v := labelByKey[k]; v != "" {
											return v
										}
										return k
									}).Style(s.Width(s.Fill), s.MinWidth(0))
								}
							})
							ui.Column().Style(s.Gap(4), s.Width(250), s.Shrink(0)).Children(func() {
								ui.Text(app.T("rsync.direction")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								ui.SelectNamed(st.Direction, []string{"push", "pull"}, func(v string) string {
									if v == "pull" {
										return app.T("rsync.dir_pull")
									}
									return app.T("rsync.dir_push")
								}).Style(s.Width(s.Fill), s.MinWidth(0))
							})
						})

						// Row B: Local Path + Browse & Remote Path
						ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
							ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
								ui.Text(app.T("rsync.local_path")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
									ui.TextInput(st.LocalPath).Placeholder("/local/dir/").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
									ui.Button(app.T("conn.browse")).OnClick(func() {
										app.OpenVisualFilePicker(PickerOpenDir, app.TP("rsync.local_path"), st.LocalPath.Peek(), nil, func(chosen string) {
											st.LocalPath.Set(chosen)
										})
									})
								})
							})
							ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
								ui.Text(app.T("rsync.remote_path")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
									ui.TextInput(st.RemotePath).Placeholder("/remote/dir/").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
									if app.IsRemoteFiler() {
										GhostPillButton(app.T("fileshare.use_filer_dir"), app.FilerDir.Peek(), false, func() {
											st.RemotePath.Set(app.FilerDir.Peek())
										})
									}
								})
							})
						})

						// Determine whether target is Windows SSH or local rsync binary is absent
						isWinRsyncTarget := false
						curTargetKey := st.TargetKey.Get()
						for _, tg := range targets {
							if tg.key == curTargetKey && tg.tab != nil && ResolveTabTargetOS(tg.tab) == "windows" {
								isWinRsyncTarget = true
								break
							}
						}
						if isWinRsyncTarget && st.RemoteSudo.Peek() {
							st.RemoteSudo.Set(false)
						}

						// Row C: Flag Checkboxes (hiding POSIX `Remote sudo rsync` when target is Windows)
						ui.Row().Style(s.Gap(14), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.Checkbox(st.Archive, app.T("rsync.opt_archive"))
							ui.Checkbox(st.Compress, app.T("rsync.opt_compress"))
							ui.Checkbox(st.PartialProg, app.T("rsync.opt_partial"))
							ui.Checkbox(st.Checksum, app.T("rsync.opt_checksum"))
							if !isWinRsyncTarget {
								ui.Checkbox(st.RemoteSudo, app.T("rsync.opt_sudo"))
							}
							ui.Checkbox(st.DeleteExtraneous, app.T("rsync.opt_delete"))
						})

						if !HasLocalRsyncBinary() || isWinRsyncTarget {
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(6, 10),
								s.Gap(8),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Warning),
							).Children(func() {
								ui.Text(app.T("rsync.win_fallback_note")).Style(
									s.FontSize(11),
									s.TextColor(s.Palette.Warning),
									s.Grow(1),
									s.MinWidth(0),
								)
								GhostPillButton(app.T("rsync.switch_sftp_sync_btn"), app.TP("rsync.switch_sftp_sync_btn"), true, func() {
									app.SwitchRsyncToBuiltInSFTPSync()
								})
							})
						}

						// Row D: Excludes + Bandwidth Limit + Action Buttons
						ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
							ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									ui.Text(app.T("rsync.excludes")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									ui.Row().Style(s.Gap(4)).Children(func() {
										for _, ex := range []string{".git", "node_modules", "dist", "*.log"} {
											exItem := ex
											GhostPillButton("+ "+exItem, exItem, false, func() {
												cur := strings.TrimSpace(st.ExcludesCSV.Peek())
												if cur == "" {
													st.ExcludesCSV.Set(exItem)
												} else if !strings.Contains(cur, exItem) {
													st.ExcludesCSV.Set(cur + ", " + exItem)
												}
											})
										}
									})
								})
								ui.TextInput(st.ExcludesCSV).Placeholder(".git, node_modules").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							ui.Column().Style(s.Gap(4), s.Width(150), s.Shrink(0)).Children(func() {
								ui.Text(app.T("rsync.bwlimit")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								ui.TextInput(st.BWLimitStr).Keyboard(ui.KeyboardNumber).Placeholder("0").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							ui.Dynamic(func() {
								if st.Running.Get() {
									ui.Button(app.T("rsync.stop_btn")).OnClick(func() {
										app.StopRsyncExecution()
									})
								} else {
									ui.Row().Style(s.Gap(6)).Children(func() {
										ui.Button(app.T("rsync.dry_run_btn")).
											Disabled(len(targetKeys) == 0).
											OnClick(func() { app.StartRsyncExecution(true, "") })
										ui.PrimaryButton(app.T("rsync.start_btn")).
											Disabled(len(targetKeys) == 0).
											OnClick(func() { app.StartRsyncExecution(false, "") })
									})
								}
							})
						})

						// Live Command Preview (isolated in its own ui.Dynamic!)
						ui.Dynamic(func() {
							_ = st.Direction.Get()
							_ = st.LocalPath.Get()
							_ = st.RemotePath.Get()
							_ = st.Archive.Get()
							_ = st.Compress.Get()
							_ = st.PartialProg.Get()
							_ = st.DeleteExtraneous.Get()
							_ = st.Checksum.Get()
							_ = st.RemoteSudo.Get()
							_ = st.BWLimitStr.Get()
							_ = st.ExcludesCSV.Get()
							if previewOpts, _, pErr := app.buildRsyncOptionsFromUI(false, ""); pErr == nil {
								if cmdStr, cErr := rsyncctl.BuildDisplayCommand(previewOpts); cErr == nil {
									ui.Text("$ "+cmdStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								}
							}
						})
					})

					// 3. Progress Bar
					ui.Dynamic(func() {
						running := st.Running.Get()
						pct := st.ProgressPct.Get()
						pMeta := st.ProgressMeta.Get()
						if running || pct > 0 || pMeta != "" {
							ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
								ui.Box().Style(
									s.Width(s.Fill),
									s.Height(7),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Overflow(s.Clip),
								).Children(func() {
									ui.Box().Style(s.Width(s.Percent(float32(pct))), s.Height(s.Fill), s.Background(s.Palette.Accent))
								})
								if pMeta != "" {
									ui.Text(pMeta).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								}
							})
						}
					})

					// 4. Streaming Console Output
					ui.ScrollView().Style(
						s.Grow(1),
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Dynamic(func() {
							logs := st.LogLines.Get()
							if len(logs) == 0 {
								ui.Text(app.T("rsync.log_empty")).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							} else {
								ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
									for _, ln := range logs {
										ui.Text(ln).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
									}
								})
							}
						})
					})

					// 5. Status & Close Footer
					ui.Dynamic(func() {
						status := st.StatusText.Get()
						statusOK := st.StatusOK.Get()
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
							col := s.Palette.TextMuted
							if !statusOK {
								col = s.Palette.Danger
							}
							ui.Text(status).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							ui.Button(app.T("about.close")).OnClick(func() { st.Open.Set(false) })
						})
					})
				})
			})
		})
	})
}
