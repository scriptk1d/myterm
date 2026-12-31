/**
 * @file tmux_manager_view.go
 * @brief Remote & Local Tmux Session Topology Parser (Sessions, Windows, Panes, Live Screen Capture Preview)
 *        and 1-Click Native Tab / Right-Split / Exclusive (`-d`) Attach Workbench.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/opsprobe"
)

// TmuxManagerUIState manages reactive state for the Remote & Local Tmux Session Workbench modal.
type TmuxManagerUIState struct {
	Open            *ui.Signal[bool]
	TargetKey       *ui.Signal[string] // "tab:<id>" or "bm:<id>"
	Loading         *ui.Signal[bool]
	Topology        *ui.Signal[opsprobe.TmuxTopology]
	SelectedSession *ui.Signal[string]
	SelectedWindow  *ui.Signal[int] // -1 = session root, >= 0 = specific window index
	PanePreview     *ui.Signal[string]
	NewSessionName  *ui.Signal[string]
	NewWindowName   *ui.Signal[string]
	StatusText      *ui.Signal[string]
	StatusOK        *ui.Signal[bool]
}

// NewTmuxManagerUIState constructs reactive state for the Remote Tmux Session Workbench.
func NewTmuxManagerUIState() *TmuxManagerUIState {
	return &TmuxManagerUIState{
		Open:            ui.NewSignal(false),
		TargetKey:       ui.NewSignal(""),
		Loading:         ui.NewSignal(false),
		Topology:        ui.NewSignalFunc(opsprobe.TmuxTopology{Installed: true}, nil),
		SelectedSession: ui.NewSignal(""),
		SelectedWindow:  ui.NewSignal(-1),
		PanePreview:     ui.NewSignal(""),
		NewSessionName:  ui.NewSignal(""),
		NewWindowName:   ui.NewSignal(""),
		StatusText:      ui.NewSignal(""),
		StatusOK:        ui.NewSignal(true),
	}
}

type tmuxTargetHost struct {
	key    string
	label  string
	rawURI string
	tab    *TabSession
}

func isTabWindowsForTmux(t *TabSession, reactive bool) bool {
	if t == nil {
		return false
	}
	if t.IsLocalTerm {
		return runtime.GOOS == "windows"
	}
	if reactive {
		return ResolveTabTargetOS(t) == "windows"
	}
	return PeekTabTargetOS(t) == "windows"
}

func (a *AppState) findActiveOrFirstWindowsTabReactive() *TabSession {
	if a == nil {
		return nil
	}
	if cur := a.ActiveTab(); cur != nil && cur.Kind == TabKindSession && (cur.IsLocalTerm || ExtractURIScheme(cur.RawURI) == "ssh") && isTabWindowsForTmux(cur, true) {
		return cur
	}
	for _, t := range a.Tabs.Get() {
		if t != nil && t.Kind == TabKindSession && (t.IsLocalTerm || ExtractURIScheme(t.RawURI) == "ssh") && isTabWindowsForTmux(t, true) {
			return t
		}
	}
	return nil
}

func (a *AppState) availableTmuxTargets() []tmuxTargetHost {
	var out []tmuxTargetHost
	for _, t := range a.Tabs.Get() {
		if t.Kind == TabKindSession && (t.IsLocalTerm || ExtractURIScheme(t.RawURI) == "ssh") {
			if isTabWindowsForTmux(t, true) {
				continue
			}
			tag := "[SSH] "
			if t.IsLocalTerm {
				tag = "[Local] "
			}
			out = append(out, tmuxTargetHost{
				key:    "tab:" + t.ID,
				label:  tag + a.CompactTabLabelReactive(t),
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
			out = append(out, tmuxTargetHost{
				key:    "bm:" + bm.ID,
				label:  "[Saved SSH] " + lbl,
				rawURI: bm.URI,
			})
		}
	}
	return out
}

func (a *AppState) resolveSelectedTmuxHostPeek() *tmuxTargetHost {
	if a == nil || a.TmuxUI == nil {
		return nil
	}
	key := a.TmuxUI.TargetKey.Peek()
	var list []tmuxTargetHost
	for _, t := range a.Tabs.Peek() {
		if t.Kind == TabKindSession && (t.IsLocalTerm || ExtractURIScheme(t.RawURI) == "ssh") {
			if isTabWindowsForTmux(t, false) {
				continue
			}
			list = append(list, tmuxTargetHost{
				key:    "tab:" + t.ID,
				label:  a.CompactTabLabel(t),
				rawURI: t.RawURI,
				tab:    t,
			})
		}
	}
	for _, bm := range a.Bookmarks.Peek() {
		if ExtractURIScheme(bm.URI) == "ssh" {
			list = append(list, tmuxTargetHost{
				key:    "bm:" + bm.ID,
				label:  CompactEndpoint(bm.URI),
				rawURI: bm.URI,
			})
		}
	}
	for i := range list {
		if list[i].key == key {
			return &list[i]
		}
	}
	if len(list) > 0 {
		a.TmuxUI.TargetKey.Set(list[0].key)
		return &list[0]
	}
	return nil
}

// OpenTmuxManagerModal opens the Remote & Local Tmux Session Workbench bound to `tab` and immediately probes sessions/windows/panes.
func (a *AppState) OpenTmuxManagerModal(tab *TabSession) {
	if a == nil || a.TmuxUI == nil {
		return
	}
	st := a.TmuxUI
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab != nil && tab.Kind == TabKindSession && (tab.IsLocalTerm || ExtractURIScheme(tab.RawURI) == "ssh") && !isTabWindowsForTmux(tab, false) {
		st.TargetKey.Set("tab:" + tab.ID)
	}
	st.Open.Set(true)
	a.RefreshTmuxManagerTopology()
}

// OpenTmuxManagerForBookmark opens the Tmux Workbench targeting a saved SSH bookmark.
func (a *AppState) OpenTmuxManagerForBookmark(bm Bookmark) {
	if a == nil || a.TmuxUI == nil {
		return
	}
	a.TmuxUI.TargetKey.Set("bm:" + bm.ID)
	a.TmuxUI.Topology.Set(opsprobe.TmuxTopology{Installed: true})
	a.TmuxUI.PanePreview.Set("")
	a.TmuxUI.StatusOK.Set(true)
	a.TmuxUI.StatusText.Set("Enter a tmux session name above and click '+ Create & Attach' to connect and attach directly.")
	a.TmuxUI.Open.Set(true)
}

// RefreshTmuxManagerTopology queries sessions, windows, and panes from the currently selected host.
func (a *AppState) RefreshTmuxManagerTopology() {
	if a == nil || a.TmuxUI == nil {
		return
	}
	st := a.TmuxUI
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil || target.tab == nil {
		st.Topology.Set(opsprobe.TmuxTopology{Installed: true})
		st.PanePreview.Set("")
		if target != nil {
			st.StatusOK.Set(true)
			st.StatusText.Set("Saved host selected — enter a session name (e.g. main) to connect & attach directly.")
		}
		return
	}
	tab := target.tab
	st.Loading.Set(true)
	st.StatusOK.Set(true)
	st.StatusText.Set("Probing tmux topology on " + a.CompactTabLabel(tab) + " …")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		raw, err := a.execOpsCommandOnTab(ctx, tab, opsprobe.BuildTmuxFullTopologyCommand())
		topo, pErr := opsprobe.ParseTmuxTopology(raw)
		a.PostUI(func() {
			st.Loading.Set(false)
			if pErr != nil {
				st.Topology.Set(opsprobe.TmuxTopology{Installed: false})
				st.PanePreview.Set("")
				st.StatusOK.Set(false)
				st.StatusText.Set(pErr.Error())
				return
			}
			if err != nil && len(topo.Sessions) == 0 {
				st.StatusOK.Set(false)
				st.StatusText.Set("tmux probe error: " + err.Error())
				return
			}
			st.Topology.Set(topo)
			if tab.OpsState != nil {
				tab.OpsState.TmuxSessions.Set(topo.Sessions)
			}
			curSel := st.SelectedSession.Peek()
			hasSel := false
			for _, ts := range topo.Sessions {
				if ts.Name == curSel {
					hasSel = true
					break
				}
			}
			if !hasSel {
				if len(topo.Sessions) > 0 {
					st.SelectedSession.Set(topo.Sessions[0].Name)
					st.SelectedWindow.Set(-1)
				} else {
					st.SelectedSession.Set("")
					st.SelectedWindow.Set(-1)
					st.PanePreview.Set("")
				}
			}
			st.StatusOK.Set(true)
			st.StatusText.Set(fmt.Sprintf("%d sessions · %d windows · %d panes on %s", len(topo.Sessions), len(topo.Windows), len(topo.Panes), a.CompactTabLabel(tab)))
			if sName := st.SelectedSession.Peek(); sName != "" {
				a.RefreshTmuxManagerPanePreview(sName, st.SelectedWindow.Peek())
			}
		})
	}()
}

// RefreshTmuxManagerPanePreview captures the live terminal screen of `sessionName` (and optional `winIdx`) via `tmux capture-pane -p`.
func (a *AppState) RefreshTmuxManagerPanePreview(sessionName string, winIdx int) {
	if a == nil || a.TmuxUI == nil || strings.TrimSpace(sessionName) == "" {
		return
	}
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil || target.tab == nil {
		return
	}
	capCmd, err := opsprobe.BuildTmuxCapturePaneCommand(sessionName, winIdx, -1, 32)
	if err != nil {
		return
	}
	tab := target.tab
	st := a.TmuxUI
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		raw, rErr := a.execOpsCommandOnTab(ctx, tab, capCmd)
		if rErr != nil {
			return
		}
		a.PostUI(func() {
			if st.SelectedSession.Peek() == sessionName && st.SelectedWindow.Peek() == winIdx {
				st.PanePreview.Set(strings.TrimRight(raw, "\r\n "))
			}
		})
	}()
}

// AttachRemoteOrLocalTmuxTarget opens a native VT tab (or right-hand split pane) directly attached to `sessionName` (and optional `winIdx`).
func (a *AppState) AttachRemoteOrLocalTmuxTarget(sessionName string, winIdx int, detachOthers, splitRight bool) *TabSession {
	if a == nil || a.TmuxUI == nil {
		return nil
	}
	st := a.TmuxUI
	sName := strings.TrimSpace(sessionName)
	if sName == "" {
		sName = strings.TrimSpace(st.NewSessionName.Peek())
	}
	if sName == "" {
		sName = "main"
	}
	attachCmd, err := opsprobe.BuildTmuxAttachTargetCommand(sName, winIdx, detachOthers)
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return nil
	}
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil {
		return nil
	}

	title := "tmux:" + sName
	if winIdx >= 0 {
		title = fmt.Sprintf("tmux:%s:%d", sName, winIdx)
	}

	// Local shell tmux attach
	if target.tab != nil && target.tab.IsLocalTerm {
		nt := a.OpenLocalShellTab(title, "#10b981")
		if nt != nil && nt.Term != nil {
			go func() {
				time.Sleep(150 * time.Millisecond)
				nt.Term.Paste(attachCmd + "\n")
			}()
		}
		st.Open.Set(false)
		return nt
	}

	// Remote SSH multiplexed native PTY attach via `remote_command`!
	rawURI := target.rawURI
	if target.tab != nil && target.tab.RawURI != "" {
		rawURI = target.tab.RawURI
	}
	u, pErr := url.Parse(strings.TrimSpace(rawURI))
	if pErr != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(pErr.Error())
		return nil
	}
	q := u.Query()
	q.Set("remote_command", attachCmd)
	q.Set("inject_osc", "false")
	u.RawQuery = q.Encode()
	hostShort := CompactEndpoint(rawURI)
	if hostShort != "" {
		title += " · " + hostShort
	}

	prevActive := a.ActiveTab()
	newTab := a.OpenProtocolSessionAsync(title, u.String(), "#10b981", ViewModeVT, nil, nil)
	if splitRight && prevActive != nil && newTab != nil && prevActive.ID != newTab.ID {
		a.SetActiveTab(prevActive.ID)
		a.SplitRightWithTab(prevActive.ID, newTab.ID)
	}
	st.Open.Set(false)
	return newTab
}

// CreateDetachedTmuxSessionInManager creates a background tmux session and refreshes the topology tree.
func (a *AppState) CreateDetachedTmuxSessionInManager() {
	if a == nil || a.TmuxUI == nil {
		return
	}
	st := a.TmuxUI
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil || target.tab == nil {
		return
	}
	sName := strings.TrimSpace(st.NewSessionName.Peek())
	if sName == "" {
		sName = "ops"
	}
	wName := strings.TrimSpace(st.NewWindowName.Peek())
	cmd, err := opsprobe.BuildTmuxNewSessionDetachedCommand(sName, wName, "")
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return
	}
	tab := target.tab
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, rErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		a.PostUI(func() {
			if rErr != nil {
				st.StatusOK.Set(false)
				st.StatusText.Set("tmux new-session failed: " + strings.TrimSpace(out))
				return
			}
			st.SelectedSession.Set(sName)
			st.SelectedWindow.Set(-1)
			st.NewSessionName.Set("")
			st.NewWindowName.Set("")
			a.RefreshTmuxManagerTopology()
		})
	}()
}

// CreateTmuxWindowInManager adds a new window inside the currently selected tmux session.
func (a *AppState) CreateTmuxWindowInManager(sessionName string) {
	if a == nil || a.TmuxUI == nil || strings.TrimSpace(sessionName) == "" {
		return
	}
	st := a.TmuxUI
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil || target.tab == nil {
		return
	}
	wName := strings.TrimSpace(st.NewWindowName.Peek())
	cmd, err := opsprobe.BuildTmuxNewWindowCommand(sessionName, wName, "")
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return
	}
	tab := target.tab
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, rErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		a.PostUI(func() {
			if rErr != nil {
				st.StatusOK.Set(false)
				st.StatusText.Set("tmux new-window failed: " + strings.TrimSpace(out))
				return
			}
			st.NewWindowName.Set("")
			a.RefreshTmuxManagerTopology()
		})
	}()
}

// KillTmuxTargetInManager terminates either a specific window (`winIdx >= 0`) or the entire session (`winIdx < 0`).
func (a *AppState) KillTmuxTargetInManager(sessionName string, winIdx int) {
	if a == nil || a.TmuxUI == nil || strings.TrimSpace(sessionName) == "" {
		return
	}
	st := a.TmuxUI
	target := a.resolveSelectedTmuxHostPeek()
	if target == nil || target.tab == nil {
		return
	}
	var cmd string
	var err error
	if winIdx >= 0 {
		cmd, err = opsprobe.BuildTmuxKillWindowCommand(sessionName, winIdx)
	} else {
		cmd, err = opsprobe.BuildTmuxKillSessionCommand(sessionName)
	}
	if err != nil {
		st.StatusOK.Set(false)
		st.StatusText.Set(err.Error())
		return
	}
	tab := target.tab
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, rErr := a.execOpsCommandOnTab(ctx, tab, cmd)
		a.PostUI(func() {
			if rErr != nil {
				st.StatusOK.Set(false)
				st.StatusText.Set("tmux terminate failed: " + strings.TrimSpace(out))
				return
			}
			st.SelectedWindow.Set(-1)
			a.RefreshTmuxManagerTopology()
		})
	}()
}

// RenderTmuxManagerDialog mounts the 2-pane Remote & Local Tmux Session Topology & Direct Attach Workbench modal.
func RenderTmuxManagerDialog(app *AppState) {
	if app == nil || app.TmuxUI == nil {
		return
	}
	st := app.TmuxUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "tmux.title", 1060, 640)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				hosts := app.availableTmuxTargets()
				hostKeys := make([]string, 0, len(hosts))
				labelByKey := make(map[string]string, len(hosts))
				var activeTabHost bool
				curKey := st.TargetKey.Get()
				for _, h := range hosts {
					hostKeys = append(hostKeys, h.key)
					labelByKey[h.key] = h.label
					if h.key == curKey && h.tab != nil {
						activeTabHost = true
					}
				}
				if len(hostKeys) > 0 && labelByKey[curKey] == "" {
					st.TargetKey.Set(hostKeys[0])
					curKey = hostKeys[0]
					if hosts[0].tab != nil {
						activeTabHost = true
					}
				}



				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					// 1. Header
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Icon(IconTerminal).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(app.T("tmux.title")).Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true))
							InfoHelpPopover(app, func() string { return app.T("tmux.subtitle") })
						})
						RenderStudioHeaderRightControls(app, "tmux.title", 1060, 640, app.TP("conn.close"), func() { st.Open.Set(false) })
					})

					// 1b. Windows Target Guidance Banner with 1-Click WSL Shell Launch
					if winTab := app.findActiveOrFirstWindowsTabReactive(); winTab != nil {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(7, 10),
							s.Gap(8),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Warning),
						).Children(func() {
							ui.Text(app.T("tmux.win_unavailable_note")).Style(
								s.FontSize(11),
								s.TextColor(s.Palette.Warning),
								s.Grow(1),
								s.MinWidth(0),
							)
							GhostPillButton(app.T("tmux.open_wsl_btn"), "wsl.exe", true, func() {
								st.Open.Set(false)
								if winTab.IsLocalTerm {
									nt := app.OpenLocalShellTab("wsl", "#a855f7")
									if nt != nil {
										app.SetTabTargetOS(nt, "linux")
										if nt.Term != nil {
											go func() {
												time.Sleep(180 * time.Millisecond)
												nt.Term.Paste("wsl.exe\r\n")
											}()
										}
									}
									return
								}
								if u, err := url.Parse(winTab.RawURI); err == nil {
									q := u.Query()
									q.Set("remote_command", "wsl.exe")
									q.Set("inject_osc", "false")
									u.RawQuery = q.Encode()
									nt := app.OpenProtocolSessionAsync("wsl · "+app.CompactTabLabel(winTab), u.String(), "#a855f7", ViewModeVT, winTab.SavedFramerCfg, winTab.SavedMiddlewares)
									if nt != nil {
										app.SetTabTargetOS(nt, "linux")
									}
								}
							})
						})
					}

					// 2. Host Selector + Quick Create & Attach Bar
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						if len(hostKeys) > 0 {
							ui.SelectNamed(st.TargetKey, hostKeys, func(k string) string {
								if lbl := labelByKey[k]; lbl != "" {
									return lbl
								}
								return k
							}).OnChange(func() {
								app.RefreshTmuxManagerTopology()
							}).Style(s.Width(240), s.MinWidth(0), s.Shrink(0))
						}
						ui.TextInput(st.NewSessionName).
							Placeholder(app.T("tmux.new_sess_ph")).
							OnSubmit(func() {
								app.AttachRemoteOrLocalTmuxTarget(st.NewSessionName.Peek(), -1, false, false)
							}).
							Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
						ui.TextInput(st.NewWindowName).
							Placeholder(app.T("tmux.new_win_ph")).
							Style(s.Font("monospace"), s.Width(145), s.Shrink(0))
						ui.PrimaryButton(app.T("tmux.create_attach")).
							Disabled(len(hostKeys) == 0).
							OnClick(func() {
								app.AttachRemoteOrLocalTmuxTarget(st.NewSessionName.Peek(), -1, false, false)
							})
						if activeTabHost {
							ui.Button(app.T("tmux.create_bg")).OnClick(func() {
								app.CreateDetachedTmuxSessionInManager()
							})
						}
						ui.Dynamic(func() {
							loading := st.Loading.Get()
							refLbl := app.T("ui.refresh")
							if loading {
								refLbl += " ..."
							}
							GhostPillButton(refLbl, "tmux list-sessions / list-windows / list-panes", !loading, func() {
								app.RefreshTmuxManagerTopology()
							})
						})
					})

					tmuxFrame := GetStudioWindowFrame(app, "tmux.title", 1060, 640)
					ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					// 3. Two-Pane Body: Left Sessions/Windows Tree | Right Live Capture Preview & Attach Controls
					ui.Row().Style(
						s.Gap(10),
						s.Width(s.Fill),
						s.Dynamic(func() s.Attr {
							if tmuxFrame.Maximized.Get() {
								return s.Height(620)
							}
							h := tmuxFrame.Height.Get()
							if h <= 0 {
								h = 640
							}
							return s.Height(max(float32(360), h-190))
						}),
					).Children(func() {
						// Left Column: Sessions & Windows Tree (ScrollView stays permanently mounted!)
						ui.Column().Style(
							s.Width(310),
							s.Shrink(0),
							s.Height(s.Fill),
							s.Padding(8),
							s.Gap(6),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(func() string { return app.T("tmux.sessions_hdr") }).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
								ui.Dynamic(func() {
									_ = app.Locale.Get()
									topo := st.Topology.Get()
									selSess := st.SelectedSession.Get()
									selWin := st.SelectedWindow.Get()
									if len(topo.Sessions) == 0 {
									ui.Column().Style(s.Padding(16, 8), s.Gap(6)).Children(func() {
										ui.Text(app.T("tmux.empty_sessions")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
									})
									return
								}
								ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
									for _, sessItem := range topo.Sessions {
										ts := sessItem
										isSessSel := selSess == ts.Name && selWin < 0
										rowBg := s.Palette.Surface
										borderCol := s.Palette.Border
										if selSess == ts.Name {
											borderCol = s.Palette.Accent
										}
										if isSessSel {
											rowBg = s.Palette.SurfaceHover
										}

										ui.Column().Style(
											s.Width(s.Fill),
											s.Padding(7, 8),
											s.Gap(4),
											s.Radius(4),
											s.Background(rowBg),
											s.BorderWidth(1),
											s.BorderColor(borderCol),
										).Children(func() {
											// Session Header Row
											ui.Row().
												OnClick(func() {
													st.SelectedSession.Set(ts.Name)
													st.SelectedWindow.Set(-1)
													app.RefreshTmuxManagerPanePreview(ts.Name, -1)
												}).
												Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Cursor(s.CursorPointer), s.Gap(6)).
												Children(func() {
													ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
														ui.Text(ts.Name).Style(s.Font("monospace"), s.FontSize(12.5), s.FontWeight(s.Bold), s.SingleLine(true))
														if ts.Size != "" {
															ui.Text(ts.Size).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
														}
													})
													badgeTxt := app.T("tmux.detached_badge")
													badgeCol := s.Palette.TextMuted
													if ts.Attached {
														badgeTxt = app.T("tmux.attached_badge")
														badgeCol = s.Palette.Success
													}
													ui.Text(badgeTxt).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(badgeCol), s.Shrink(0))
												})

											// Nested Windows inside Session
											for _, winItem := range topo.Windows {
												if winItem.SessionName != ts.Name {
													continue
												}
												tw := winItem
												winSel := selSess == ts.Name && selWin == tw.Index
												winBg := s.Color{}
												if winSel {
													winBg = s.Palette.SurfaceHover
												}
												marker := " "
												if tw.Active {
													marker = "*"
												}
												ui.Row().
													OnClick(func() {
														st.SelectedSession.Set(ts.Name)
														st.SelectedWindow.Set(tw.Index)
														app.RefreshTmuxManagerPanePreview(ts.Name, tw.Index)
													}).
													Style(
														s.Width(s.Fill),
														s.Padding(3, 6),
														s.Gap(6),
														s.Radius(3),
														s.Align(s.Center),
														s.Background(winBg),
														s.Hover(s.Background(s.Palette.SurfaceHover)),
														s.Cursor(s.CursorPointer),
													).
													Children(func() {
														ui.Text(fmt.Sprintf("%d:%s%s", tw.Index, tw.Name, marker)).
															Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Shrink(0))
														meta := tw.ActiveCommand
														if tw.Panes > 1 {
															meta += fmt.Sprintf(" (%dp)", tw.Panes)
														}
														ui.Text(meta).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
													})
											}
										})
									}
									})
								})
							})
						})

						// Right Column: Live Capture Preview, Panes Breakdown & 1-Click Attach Actions
						ui.Column().Style(
							s.Grow(1),
							s.MinWidth(0),
							s.Height(s.Fill),
							s.Padding(8, 10),
							s.Gap(8),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							// Action Bar for Selected Session / Window
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								selSess := st.SelectedSession.Get()
								selWin := st.SelectedWindow.Get()
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(6), s.Wrap(true)).Children(func() {
								hdr := app.T("tmux.preview_hdr")
								if selSess != "" {
									if selWin >= 0 {
										hdr = fmt.Sprintf("tmux  %s:%d", selSess, selWin)
									} else {
										hdr = fmt.Sprintf("tmux  %s", selSess)
									}
								}
								ui.Text(hdr).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.SingleLine(true))

								if selSess != "" {
									ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true)).Children(func() {
										ui.PrimaryButton(app.T("tmux.attach_tab")).OnClick(func() {
											app.AttachRemoteOrLocalTmuxTarget(selSess, selWin, false, false)
										})
										ui.Button(app.T("tmux.attach_split")).OnClick(func() {
											app.AttachRemoteOrLocalTmuxTarget(selSess, selWin, false, true)
										})
										GhostPillButton(app.T("tmux.attach_detach"), "tmux attach -d", false, func() {
											app.AttachRemoteOrLocalTmuxTarget(selSess, selWin, true, false)
										})
										if activeTabHost {
											GhostPillButton(app.T("tmux.new_window"), "tmux new-window", false, func() {
												app.CreateTmuxWindowInManager(selSess)
											})
											if selWin >= 0 {
												GhostPillButton(app.T("tmux.kill_window"), "tmux kill-window", false, func() {
													app.KillTmuxTargetInManager(selSess, selWin)
												})
											} else {
												GhostPillButton(app.T("tmux.kill_session"), "tmux kill-session", false, func() {
													app.KillTmuxTargetInManager(selSess, -1)
												})
											}
										}
									})
									}
								})
							})

							// Captured Pane Screen Output
							ui.ScrollView().Style(
								s.Grow(1),
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Dynamic(func() {
									_ = app.Locale.Get()
									selSess := st.SelectedSession.Get()
									preview := st.PanePreview.Get()
									if selSess == "" || preview == "" {
										msg := app.T("tmux.preview_empty")
										if selSess != "" && preview == "" {
											msg = "(empty pane screen)"
										}
										ui.Text(msg).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
									} else {
										ui.Text(preview).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text))
									}
								})
							})

							// Active Panes Summary Strip
							ui.Dynamic(func() {
								topo := st.Topology.Get()
								selSess := st.SelectedSession.Get()
								selWin := st.SelectedWindow.Get()
								if selSess != "" {
									var matchingPanes []opsprobe.TmuxPane
									for _, pn := range topo.Panes {
										if pn.SessionName == selSess && (selWin < 0 || pn.WindowIndex == selWin) {
											matchingPanes = append(matchingPanes, pn)
										}
									}
									if len(matchingPanes) > 0 {
										ui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
											for _, pn := range matchingPanes {
												lbl := fmt.Sprintf("%%pane %d.%d · %s · PID %s · %s", pn.WindowIndex, pn.PaneIndex, pn.Command, strconv.Itoa(pn.PID), pn.Path)
												GhostPillButton(lbl, pn.Size, pn.Active, func() {
													st.SelectedWindow.Set(pn.WindowIndex)
													app.RefreshTmuxManagerPanePreview(selSess, pn.WindowIndex)
												})
											}
										})
									}
								}
							})
						})
					})

					// 4. Footer
					ui.Dynamic(func() {
						_ = app.Locale.Get()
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
	})
}
