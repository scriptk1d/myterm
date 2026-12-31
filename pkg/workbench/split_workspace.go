// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file split_workspace.go
 * @brief In-place Enter-to-Reconnect preserving VT scrollback, target cloning, and POSIX-safe hotkeys.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	terminal "myterm/pkg/vtterm"
	mygotransfer "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/framer"
	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/serialvfs"
)

func cloneConfigMap(src protocol.ConfigMap) protocol.ConfigMap {
	if len(src) == 0 {
		return nil
	}
	out := make(protocol.ConfigMap, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (a *AppState) markTabDisconnected(tab *TabSession, gen uint64, reason string) {
	if tab == nil || tab.userClosing.Load() || tab.connGen.Load() != gen {
		return
	}
	for {
		prev := tab.disconnectedGen.Load()
		if prev >= gen {
			return
		}
		if tab.disconnectedGen.CompareAndSwap(prev, gen) {
			break
		}
	}
	if tab.OpsState != nil {
		tab.OpsState.WipeSudoBytesOnly()
	}
	a.PostUI(func() {
		if tab.OpsState != nil && tab.OpsState.SudoPassword != nil {
			tab.OpsState.SudoPassword.Set("")
		}
		if tab.userClosing.Load() || tab.connGen.Load() != gen {
			return
		}
		tab.Connecting.Set(false)
		tab.Disconnected.Set(true)
		if tab.DisconnectedAt != nil {
			tab.DisconnectedAt.Set(time.Now().Format("15:04:05"))
		}
		if reason == "" && !tab.IsLocalTerm {
			reason = a.TP("session.disconnected_title")
		}
		if reason != "" {
			tab.DisconnectReason.Set(reason)
			a.appendOutline(tab, "Disconnected", reason, 0, 0)
		}
		if reason != "" && !strings.Contains(tab.StateText.Peek(), "disconnected") && !strings.Contains(tab.StateText.Peek(), "exited") && !strings.Contains(tab.StateText.Peek(), "closed") && !strings.Contains(tab.StateText.Peek(), "error") {
			tab.StateText.Set("disconnected")
		}
		a.clearTabLSPSuggestions(tab)
		tab.setOptimisticTyped("")
		tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
		if reason != "" {
			a.onTabConnectionFailureUI(tab, reason)
		} else {
			a.StatusBanner.Set(a.TP("session.disconnected_title") + " — " + a.TP("session.press_enter_hint"))
		}
		a.ScheduleTabAutoReconnectIfEligible(tab, gen, reason)
	})
}

func (a *AppState) buildTerminalOptionsForTab(tab *TabSession, gen uint64, conn protocol.StreamSession, workDir string) terminal.Options {
	th := a.defaultTerminalTheme()
	var extraEnv []string
	if conn == nil {
		extraEnv = a.LocalShellExtraEnv()
	}
	opts := terminal.Options{
		ShellIntegration: conn == nil,
		Conn:             conn,
		Dir:              workDir,
		Env:              extraEnv,
		Transparent:      true,
		Font:             a.Settings.ResolvedTerminalFont(),
		Cursor:           a.Settings.ResolvedCursorStyle(),
		CursorPainter:    MakeTerminalCursorPainterWithApp(a, tab),
		NoBlink:          !a.Settings.CursorBlink.Peek(),
		Theme:            th,
		DarkTheme:        th,
		Padding:          terminal.Padding{X: 12, Y: 8},
		CopyOnSelect:     a.Settings.ResolvedCopyOnSelect(),
		RightClick:       a.Settings.ResolvedRightClickAction(),
		MinimumContrast:  a.Settings.ResolvedMinContrast(),
		NoClipboardWrite: !a.Settings.AllowOSC52Write.Peek(),
		MiddleClickPaste: true,
		OpenLink: func(link string) bool {
			return a.HandleTerminalOpenLink(tab, link)
		},
		OnHoverLink: func(link string, isPath bool, _ ui.Rect) {
			if link != "" && isPath {
				a.StatusBanner.Set("Ctrl+Click: " + link)
			}
		},
		OnKey:            a.makeTerminalKeyHook(tab),
		OnZoom: func(z terminal.Zoom) bool {
			if z.Reset {
				a.ResetUIZoom()
				return true
			}
			if z.Steps > 0 {
				for i := 0; i < z.Steps; i++ {
					a.StepUIZoom(1)
				}
				return true
			}
			if z.Steps < 0 {
				for i := 0; i < -z.Steps; i++ {
					a.StepUIZoom(-1)
				}
				return true
			}
			return true
		},
		OnCopy: func(txt string, _ terminal.CopySource) {
			tab.copyEpoch.Add(1)
			if tab.LastSelectedText != nil {
				tab.LastSelectedText.Set(txt)
			}
			a.ScheduleClipboardAutoClear()
		},
		OnDrop: func(paths []string) bool {
			return a.HandleTerminalFileDrop(tab, paths)
		},
		OnPaste: func(d mygotransfer.Data) bool {
			return a.HandleTerminalRichPaste(tab, d)
		},
		OnSearch: func(st terminal.SearchStatus) {
			a.PostUI(func() {
				if st.Text == "" {
					tab.FindStatus.Set("")
				} else {
					tab.FindStatus.Set(fmt.Sprintf("%d / %d", st.Selected, st.Total))
				}
			})
		},
		OnTitle: func(t string) {
			if strings.TrimSpace(t) == "" {
				return
			}
			a.PostUI(func() {
				if tab.IsLocalTerm && (tab.CustomTitleLocked == nil || !tab.CustomTitleLocked.Peek()) {
					tab.Title.Set(t)
				}
				var row int
				if tab.Term != nil {
					row, _ = tab.Term.CursorRow()
				}
				a.appendOutline(tab, "Title: "+t, "OSC 0/2", 0, row)
			})
		},
		OnDirChange: func(dir string) {
			if dir == "" {
				return
			}
			a.PostUI(func() {
				tab.setWorkDir(dir)
				follow := a.IsFilerFollowTerminalEnabledPeek()
				if tab.IsLocalTerm {
					tab.Subtitle.Set("shell › " + dir)
					if follow && a.ActiveTabID.Peek() == tab.ID && !a.IsRemoteFiler() {
						a.RefreshFiler(dir)
					}
					var row int
					if tab.Term != nil {
						row, _ = tab.Term.CursorRow()
					}
					a.appendOutline(tab, "cd "+filepath.Base(dir), dir, 0, row)
				} else {
					if follow {
						if ps := tab.Session(); ps != nil {
							if vfs, isVFS := ps.(protocol.VFSSession); isVFS && a.ActiveTabID.Peek() == tab.ID {
								a.BindFilerToVFS(vfs, dir)
							}
						}
					}
					var row int
					if tab.Term != nil {
						row, _ = tab.Term.CursorRow()
					}
					a.appendOutline(tab, "remote cd "+path.Base(dir), dir, 0, row)
				}
			})
		},
		OnExit: func(code int) {
			reason := "remote stream closed"
			if tab.IsLocalTerm {
				reason = fmt.Sprintf("exited (%d)", code)
				a.PostUI(func() {
					if tab.connGen.Load() == gen {
						tab.StateText.Set(reason)
					}
				})
			}
			a.markTabDisconnected(tab, gen, reason)
		},
	}
	return opts
}

// ReconnectTab reconnects a disconnected (or active) session tab IN-PLACE inside the exact same tab,
// preserving terminal scrollback history (`Term.History()`) so crash/reboot logs remain visible above the new prompt!
func (a *AppState) ReconnectTab(tab *TabSession) {
	if tab == nil || tab.Kind != TabKindSession {
		return
	}
	// Manual user reconnect resets the 3-attempt auto-reconnect counter and clears pause state.
	tab.autoReconnAttempts.Store(0)
	if tab.AutoReconnectPaused != nil {
		tab.AutoReconnectPaused.Set(false)
	}
	a.reconnectTab(tab, false)
}

func (a *AppState) reconnectTab(tab *TabSession, isAuto bool) {
	_ = isAuto
	if tab == nil || tab.Kind != TabKindSession || tab.userClosing.Load() {
		return
	}
	if tab.Connecting.Peek() {
		return
	}
	a.RecordUserActivity()

	// Bump generation & cancel any pending countdown timer so old teardown callbacks cannot race
	tab.autoReconnTimerGen.Add(1)
	if tab.AutoReconnectStatus != nil {
		tab.AutoReconnectStatus.Set("")
	}
	newGen := tab.connGen.Add(1)

	// Snapshot prior VT screen & scrollback rows before detaching and asynchronously closing old handles
	tab.sessMu.Lock()
	oldTerm := tab.Term
	oldFilter := tab.StreamFilter
	oldBridge := tab.SerialBridge
	oldSess := tab.ProtoSess
	tab.StreamFilter = nil
	tab.SerialBridge = nil
	uTap := tab.unsubTap
	uState := tab.unsubState
	tab.unsubTap = nil
	tab.unsubState = nil
	tab.ProtoSess = nil
	tab.sessMu.Unlock()

	var prevHistory []byte
	if oldTerm != nil {
		prevHistory = oldTerm.History()
	}

	if uTap != nil {
		uTap()
	}
	if uState != nil {
		uState()
	}
	closeOldHandles := func() {
		if oldFilter != nil {
			_ = oldFilter.Close()
		}
		if oldTerm != nil {
			_ = oldTerm.Close()
		}
		if oldBridge != nil {
			_ = oldBridge.Close()
		}
		if oldSess != nil {
			_ = oldSess.Close()
		}
	}

	if tab.DesktopView != nil {
		tab.DesktopView.AutoOpenedOnErr = false
	}
	if ExtractURIScheme(tab.RawURI) == "mydesk" && a.MyDeskUI != nil {
		a.MyDeskUI.ErrorText.Set("")
	}
	tab.Disconnected.Set(false)
	tab.Connecting.Set(true)
	tab.DisconnectReason.Set("")
	tab.StateText.Set("reconnecting")
	a.clearTabLSPSuggestions(tab)
	tab.setOptimisticTyped("")
	a.StatusBanner.Set(a.TP("session.reconnecting") + " " + CompactEndpoint(tab.RawURI))

	// Case 1: Local Login Shell in-place respawn
	if tab.IsLocalTerm {
		go closeOldHandles()
		opts := a.buildTerminalOptionsForTab(tab, newGen, nil, tab.CurrentWorkDir())
		newTerm, err := terminal.New(opts)
		if err != nil {
			tab.Connecting.Set(false)
			tab.Disconnected.Set(true)
			tab.DisconnectReason.Set(err.Error())
			tab.StateText.Set("error")
			a.StatusBanner.Set("Shell reconnect failed: " + err.Error())
			return
		}
		if len(prevHistory) > 0 {
			newTerm.Feed(prevHistory)
			newTerm.Feed([]byte(fmt.Sprintf("\r\n\x1b[90m─── Reconnected local shell (%s) ───\x1b[0m\r\n", time.Now().Format("15:04:05"))))
		}
		tab.sessMu.Lock()
		tab.Term = newTerm
		tab.sessMu.Unlock()
		tab.Connecting.Set(false)
		tab.StateText.Set("running")
		tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
		a.StatusBanner.Set("Reconnected " + tab.Title.Peek())
		a.RefreshActiveHostTelemetry(tab)
		return
	}

	// Case 2: Multi-Protocol Session (Serial / SSH / TCP / UDP / Telnet / WebSocket / VFS / VNC / RDP) in-place redial
	rawURI := tab.RawURI
	framerCfg := cloneConfigMap(tab.SavedFramerCfg)
	mws := append([]protocol.TransportMiddleware(nil), tab.SavedMiddlewares...)
	caps := CapabilitiesForURI(rawURI)
	connTimeout := a.Settings.ResolvedConnectTimeout()
	if ExtractURIScheme(rawURI) == "mydesk" && connTimeout < 42*time.Second {
		connTimeout = 42 * time.Second
	}
	hkCB := a.HostKeyCallbackForConnect()
	boundRemoteSSH := tab.BoundRemoteSSH

	go func() {
		closeOldHandles()
		var pipe *framer.Pipeline
		if len(framerCfg) > 0 && caps.AllowFraming {
			p, err := framer.BuildFromConfig(framerCfg)
			if err != nil {
				a.PostUI(func() {
					if tab.connGen.Load() != newGen {
						return
					}
					tab.Connecting.Set(false)
					tab.Disconnected.Set(true)
					tab.DisconnectReason.Set(err.Error())
					tab.StateText.Set("framer error")
				})
				return
			}
			pipe = p
		}

		baseCtx := context.Background()
		if boundRemoteSSH != nil {
			baseCtx = protocol.ContextWithBoundSSHSession(baseCtx, boundRemoteSSH)
		}
		ctx, cancel := context.WithTimeout(baseCtx, connTimeout)
		defer cancel()

		var openOpts []protocol.OpenOption
		if hkCB != nil {
			openOpts = append(openOpts, protocol.WithHostKeyCallback(hkCB))
		}
		if pipe != nil {
			openOpts = append(openOpts, protocol.WithFrameSplitter(pipe))
		}
		if len(mws) > 0 {
			openOpts = append(openOpts, protocol.WithMiddlewares(mws...))
		}

		if krOverrides, _, krErr := a.ResolveKeyringForURI(rawURI); krErr != nil {
			a.PostUI(func() {
				if tab.connGen.Load() != newGen {
					return
				}
				tab.Connecting.Set(false)
				tab.Disconnected.Set(true)
				tab.DisconnectReason.Set(krErr.Error())
				tab.StateText.Set("keyring locked")
				a.OpenKeyringStudio("vaults")
			})
			return
		} else if len(krOverrides) > 0 {
			openOpts = append(openOpts, protocol.WithConfigOverrides(krOverrides))
		}

		sess, err := a.Registry.OpenURI(ctx, rawURI, openOpts...)
		if err != nil {
			isHK := a.MaybeInterceptHostKeyMismatch(tab, err)
			a.PostUI(func() {
				if tab.connGen.Load() != newGen {
					return
				}
				tab.Connecting.Set(false)
				tab.Disconnected.Set(true)
				tab.DisconnectReason.Set(err.Error())
				tab.StateText.Set("error")
				tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
				a.onTabConnectionFailureUI(tab, err.Error())
				a.appendOutline(tab, "Reconnect Failed", err.Error(), 0, 0)
				if !isHK && tab.autoReconnAttempts.Load() > 0 {
					a.ScheduleTabAutoReconnectIfEligible(tab, newGen, err.Error())
				}
			})
			return
		}

		if tab.userClosing.Load() || tab.connGen.Load() != newGen {
			go func(s protocol.Session) { _ = s.Close() }(sess)
			return
		}

		if pipe != nil && sess.Protocol() == "raw-udp" {
			if pktSess, ok := sess.(protocol.PacketSession); ok {
				sess = framer.WrapPacketSession(pktSess, pipe)
			}
		}

		var newTerm *terminal.Terminal
		var newSerialBridge *serialvfs.Bridge
		var newStreamFilter *TerminalStreamFilter
		if caps.AllowVT {
			if streamSess, ok := sess.(protocol.StreamSession); ok {
				connForTerm := streamSess
				if caps.AllowSerialVFS {
					newSerialBridge = a.newSerialBridgeForTab(tab, streamSess)
					connForTerm = newSerialBridge
				}
				newStreamFilter = NewTerminalStreamFilter(a, tab, connForTerm)
				tOpts := a.buildTerminalOptionsForTab(tab, newGen, newStreamFilter, "")
				t, tErr := terminal.New(tOpts)
				if tErr == nil {
					if len(prevHistory) > 0 {
						t.Feed(prevHistory)
						t.Feed([]byte(fmt.Sprintf("\r\n\x1b[90m─── Reconnected %s (%s) ───\x1b[0m\r\n",
							a.DisplayURIPeek(rawURI), time.Now().Format("15:04:05"))))
					}
					newTerm = t
				}
			}
		}

		unsubTap := sess.Tap(func(f protocol.Frame) {
			a.onSessionFrame(tab, f)
		})
		unsubState := sess.OnStateChange(func(st protocol.SessionState, stErr error) {
			a.PostUI(func() {
				if tab.connGen.Load() != newGen {
					return
				}
				label := string(st)
				if stErr != nil {
					label += ": " + stErr.Error()
				}
				tab.StateText.Set(label)
				if st == protocol.StateClosed || st == protocol.StateError {
					reason := string(st)
					if stErr != nil {
						reason = stErr.Error()
					}
					a.markTabDisconnected(tab, newGen, reason)
				}
			})
		})

		a.PostUI(func() {
			if tab.userClosing.Load() || tab.connGen.Load() != newGen {
				unsubTap()
				unsubState()
				go func(tm *terminal.Terminal, sf *TerminalStreamFilter, sb *serialvfs.Bridge, ps protocol.Session) {
					if sf != nil {
						_ = sf.Close()
					}
					if tm != nil {
						_ = tm.Close()
					}
					if sb != nil {
						_ = sb.Close()
					}
					if ps != nil {
						_ = ps.Close()
					}
				}(newTerm, newStreamFilter, newSerialBridge, sess)
				return
			}
			tab.sessMu.Lock()
			tab.unsubTap = unsubTap
			tab.unsubState = unsubState
			if tab.StreamFilter != nil {
				_ = tab.StreamFilter.Close()
			}
			tab.ProtoSess = sess
			tab.SerialBridge = newSerialBridge
			tab.StreamFilter = newStreamFilter
			tab.Pipeline = pipe
			tab.Term = newTerm
			tab.sessMu.Unlock()

			tab.Connecting.Set(false)
			tab.Disconnected.Set(false)
			tab.DisconnectReason.Set("")
			tab.StateText.Set(string(sess.State()))
			tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })

			a.RestoreTabSelfHealingState(tab, sess)
			if vfs, ok := sess.(protocol.VFSSession); ok && caps.AllowVFSFiler && a.ActiveTabID.Peek() == tab.ID {
				a.BindFilerToVFS(vfs, tab.CurrentWorkDir())
			} else if newSerialBridge != nil && tab.SerialVFSMounted.Peek() && a.ActiveTabID.Peek() == tab.ID {
				a.BindFilerToVFS(newSerialBridge, "")
			}

			if caps.AllowHostInfo {
				a.RefreshActiveHostTelemetry(tab)
			}
			a.StatusBanner.Set("Reconnected " + CompactEndpoint(tab.Subtitle.Peek()))
			a.appendOutline(tab, "Reconnected", CompactEndpoint(rawURI), 0, 0)
		})
	}()
}

// onTabConnectionFailureUI synchronizes desktop diagnostic logs, auto-expands the live protocol log console once per failure,
// and mirrors structured `[MRDP-xxx]` / `[MRLY-xxx]` status summaries to the status banner and MyDesk sidebar card.
func (a *AppState) onTabConnectionFailureUI(tab *TabSession, reason string) {
	if a == nil || tab == nil {
		return
	}
	scheme := ExtractURIScheme(tab.RawURI)
	if tab.DesktopView == nil && isGraphicalDesktopSchemeName(scheme) {
		tab.EnsureDesktopView()
	}
	if tab.DesktopView != nil {
		syncRemoteDesktopDiagnosticLogs(a, tab, tab.DesktopView)
		if reason != "" && !tab.DesktopView.AutoOpenedOnErr {
			tab.DesktopView.AutoOpenedOnErr = true
			tab.DesktopView.LogBarOpen.Set(true)
		}
	}
	if scheme == "mydesk" || mydesk.ExtractStatusCode(reason) != "" {
		summary := FormatMyDeskErrorSummaryPeek(a, reason)
		if a.MyDeskUI != nil && scheme == "mydesk" {
			a.MyDeskUI.ErrorText.Set(summary)
		}
		if a.StatusBanner != nil {
			a.StatusBanner.Set(summary)
		}
		return
	}
	if a.StatusBanner != nil && reason != "" {
		a.StatusBanner.Set(a.TP("session.disconnected_title") + ": " + reason)
	}
}

// CancelTabConnect aborts an in-progress connection or pending remote approval wait so the user can edit parameters immediately.
func (a *AppState) CancelTabConnect(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	tab.connGen.Add(1)
	tab.autoReconnTimerGen.Add(1)
	cancelMsg := a.TP("mydesk.cancelled_reason")
	if ExtractURIScheme(tab.RawURI) != "mydesk" {
		cancelMsg = "Connection attempt cancelled by user"
	}
	tab.Connecting.Set(false)
	tab.Disconnected.Set(true)
	tab.DisconnectReason.Set(cancelMsg)
	tab.StateText.Set("cancelled")
	tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
	a.onTabConnectionFailureUI(tab, cancelMsg)
}

// RenderDisconnectedOverlay renders a sleek diagnostic & reconnect card inside a connecting or disconnected session pane,
// surfacing structured MyDesk/Relay protocol status codes (`MRDP-*`, `MRLY-*`), live pending-approval prompts (`MRDP-102`),
// localized failure causes, and actionable troubleshooting guidance.
func RenderDisconnectedOverlay(app *AppState, tab *TabSession) {
	ui.Dynamic(func() {
		isDisc := tab.Disconnected.Get()
		isConn := tab.Connecting.Get()
		if !isDisc && !isConn {
			return
		}
		_ = app.Locale.Get()
		reason := tab.DisconnectReason.Get()
		isMyDesk := ExtractURIScheme(tab.RawURI) == "mydesk"
		isDesktopTab := tab.Mode.Get() == string(ViewModeDesktop)
		discAt := ""
		if tab.DisconnectedAt != nil {
			discAt = tab.DisconnectedAt.Get()
		}

		var connStageCode mydesk.StatusCode
		var connLatestLine string
		if isConn && tab.DesktopView != nil {
			connStageCode, connLatestLine = ExtractLatestMyDeskProgressStage(tab.DesktopView.LogText.Get())
		}
		diagCode, diagTitle, diagHint, cleanDetail := FormatMyDeskDiagnosticForScheme(app, reason, isMyDesk && !isConn)
		hasStructuredDiag := !isConn && (isMyDesk || diagCode != "")

		justifyMode := s.End
		if isDesktopTab || hasStructuredDiag || connStageCode == mydesk.StatusApprovalPending {
			justifyMode = s.Center
		}

		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Justify(justifyMode),
			s.Align(s.Center),
			s.Padding(14, 18),
		).PassThrough(true).Children(func() {
			borderCol := s.Palette.Warning
			if isConn {
				if connStageCode == mydesk.StatusApprovalPending {
					borderCol = s.Palette.Warning
				} else {
					borderCol = s.Palette.Accent
				}
			} else if isDisc {
				if diagCode == mydesk.StatusSessionClosed {
					borderCol = s.Palette.Warning
				} else {
					borderCol = s.Palette.Danger
				}
			}
			card := ui.Column().
				PassThrough(false).
				Focusable().
				OnKey(func(ke ui.KeyEvent) bool {
					if isDisc && ke.Key == ui.KeyEnter && ke.Mods == 0 {
						app.ReconnectTab(tab)
						return true
					}
					return false
				}).
				Style(
					s.MinWidth(320),
					s.MaxWidth(780),
					s.Padding(12, 16),
					s.Gap(8),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1.5),
					s.BorderColor(borderCol),
					s.Shadow(s.BoxShadow{Y: 8, Blur: 28, Color: s.RGBA(0, 0, 0, 0.48)}),
				)

			card.Children(func() {
				if isConn {
					if connStageCode == mydesk.StatusApprovalPending {
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
							ui.Text("[" + string(connStageCode) + "]").Style(
								s.Font("monospace"),
								s.FontSize(11.5),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Warning),
							)
							ui.Text(app.T("mydesk.status.MRDP-102.title")).Style(
								s.FontSize(13),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Warning),
							)
						})
						ui.Text(app.T("mydesk.status.MRDP-102.hint")).Style(
							s.FontSize(11.5),
							s.TextColor(s.Palette.Text),
							s.Width(s.Fill),
						)
					} else {
						headTxt := app.T("session.reconnecting") + " " + CompactEndpoint(tab.RawURI)
						if connStageCode != "" {
							stTitle := app.T("mydesk.status." + string(connStageCode) + ".title")
							headTxt = "[" + string(connStageCode) + "] " + stTitle + " · " + CompactEndpoint(tab.RawURI)
						}
						ui.Text(headTxt).
							Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
						if connLatestLine != "" {
							ui.Text(connLatestLine).
								Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
						}
					}
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
						if tab.Mode.Peek() == string(ViewModeDesktop) && tab.DesktopView != nil {
							BorderedSecondaryButton(app.T("desk.proto_log"), app.TP("desk.proto_log_title"), tab.DesktopView.LogBarOpen.Get(), func() {
								tab.DesktopView.LogBarOpen.Update(func(v bool) bool { return !v })
							})
						}
						ui.Button(app.T("mydesk.cancel_conn_btn")).OnClick(func() {
							app.CancelTabConnect(tab)
						})
					})
					return
				}

				if hasStructuredDiag {
					diagAccent := s.Palette.Danger
					if diagCode == mydesk.StatusSessionClosed {
						diagAccent = s.Palette.Warning
					}
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
						if diagCode != "" {
							ui.Text("[" + string(diagCode) + "]").Style(
								s.Font("monospace"),
								s.FontSize(12),
								s.FontWeight(s.Bold),
								s.TextColor(diagAccent),
							)
						}
						headTitle := diagTitle
						if headTitle == "" {
							headTitle = app.T("mydesk.err_card_title")
						}
						ui.Text(headTitle).Style(
							s.FontSize(13),
							s.FontWeight(s.Bold),
							s.TextColor(diagAccent),
						)
					})
					if diagHint != "" {
						ui.Text(app.T("mydesk.fix_prefix") + diagHint).Style(
							s.FontSize(11.5),
							s.TextColor(s.Palette.Text),
							s.Width(s.Fill),
						)
					}
					if cleanDetail != "" {
						ui.Text(cleanDetail).Style(
							s.Font("monospace"),
							s.FontSize(10.5),
							s.TextColor(s.Palette.TextMuted),
							s.Width(s.Fill),
						)
					}
					if discAt != "" {
						ui.Text(app.T("auto.disc_time_prefix") + " " + discAt).
							Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					}
				} else {
					headTxt := app.T("session.disconnected_title")
					if discAt != "" {
						headTxt += " · " + discAt
					}
					ui.Text(headTxt).
						Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Danger))
					if reason != "" {
						ui.Text(reason).
							Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
					}
				}

				ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					hint := app.T("session.press_enter_hint")
					if tab.AutoReconnectStatus != nil {
						if ar := tab.AutoReconnectStatus.Get(); ar != "" {
							hint = ar + " · " + hint
						}
					}
					ui.Text(hint).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))

					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
						if !tab.IsLocalTerm && (app.Settings == nil || app.Settings.AutoReconnect.Get()) && tab.AutoReconnectPaused != nil && !isPermanentAuthOrHostKeyFailure(reason) {
							paused := tab.AutoReconnectPaused.Get()
							if paused || tab.AutoReconnectAttempts() < MaxAutoReconnectAttempts {
								pLbl := app.T("session.auto_reconn_pause")
								if paused {
									pLbl = app.T("session.auto_reconn_resume")
								}
								BorderedSecondaryButton(pLbl, pLbl, !paused, func() {
									app.ToggleTabAutoReconnectPause(tab)
								})
							}
						}
						if tab.Mode.Peek() == string(ViewModeDesktop) && tab.DesktopView != nil {
							if isMyDesk {
								dbgLvl := app.MyDeskDebugLevel()
								BorderedSecondaryButton(app.T("mydesk.diag_retry_btn"), app.TP("mydesk.diag_retry_tip"), dbgLvl > 0, func() {
									if mydesk.GlobalDebugLevel() < 2 {
										app.SetMyDeskDebugLevel(2)
									}
									tab.DesktopView.LogFollowBottom = true
									tab.DesktopView.LogBarOpen.Set(true)
									app.ReconnectTab(tab)
								})
							}
							BorderedSecondaryButton(app.T("desk.proto_log"), app.TP("desk.proto_log_title"), tab.DesktopView.LogBarOpen.Get(), func() {
								tab.DesktopView.LogBarOpen.Update(func(v bool) bool { return !v })
							})
						}
						if !tab.IsLocalTerm && tab.RawURI != "" {
							ui.Button(app.T("session.edit_conn_btn")).OnClick(func() {
								app.OpenEditConnectionForTab(tab)
							})
						}
						ui.Button(app.T("auto.close_tab_btn")).OnClick(func() {
							app.CloseTab(tab.ID)
						})
						ui.PrimaryButton(app.T("session.reconnect_btn")).OnClick(func() {
							app.ReconnectTab(tab)
						})
					})
				})
			})
		})
	})
}

// --- Clone Tab, Multi-Pane Split Workspace & New Window Connecting to Current Target ---

// CloneTabToCurrentTarget opens a new tab connected to the exact same target as src
// (same protocol URI, framing, and view mode; or a new Local Shell in src's current working directory).
func (a *AppState) CloneTabToCurrentTarget(src *TabSession) *TabSession {
	if src == nil {
		if !a.HasFeature(FeatTerm) {
			return nil
		}
		return a.OpenLocalShellTabInDir(a.TP("shell.local_default"), "#10b981", "")
	}
	if src.Kind != TabKindSession || src.IsLocalTerm {
		if !a.HasFeature(FeatTerm) {
			return nil
		}
		return a.OpenLocalShellTabInDir(a.TP("shell.local_default"), src.BadgeHex, src.CurrentWorkDir())
	}
	scheme := ExtractURIScheme(src.RawURI)
	if strings.HasSuffix(scheme, "-listen") {
		if !a.HasFeature(FeatTerm) {
			a.StatusBanner.Set("Listener socket (" + scheme + ") binds an exclusive port.")
			return src
		}
		// Server listener ports cannot bind twice on the same port; open a fresh Local Shell or notify cleanly
		a.StatusBanner.Set("Listener socket (" + scheme + ") binds an exclusive port; opened companion shell tab.")
		return a.OpenLocalShellTabInDir(a.TP("shell.local_default"), "#10b981", "")
	}
	if scheme == "serial" || scheme == "serial-ssh" {
		// Hardware serial COM/tty device is exclusive to 1 FD; notify and focus existing tab in VT+Hex split
		src.Mode.Set(string(ViewModeSplit))
		a.SetActiveTab(src.ID)
		a.StatusBanner.Set("UART port is hardware-exclusive; switched active serial session to VT + Hex Split view.")
		return src
	}

	mode := ViewMode(src.Mode.Peek())
	title := src.Title.Peek()
	return a.OpenProtocolSessionAsync(
		title,
		src.RawURI,
		src.BadgeHex,
		mode,
		cloneConfigMap(src.SavedFramerCfg),
		append([]protocol.TransportMiddleware(nil), src.SavedMiddlewares...),
	)
}

// SplitWorkspaceWithCurrentTarget splits the center workspace Right ("horizontal") or Down ("vertical")
// and automatically connects the new split pane to the exact same target as the active session!
func (a *AppState) SplitWorkspaceWithCurrentTarget(axis string) *TabSession {
	dir := SplitRight
	if axis == "vertical" {
		dir = SplitDown
	}
	return a.SplitWorkspaceDirection(a.ActiveTab(), dir)
}

// OpenTabInSplitPane mounts an existing tabID into a split pane alongside the primary tab.
func (a *AppState) OpenTabInSplitPane(tabID string, axis string) {
	if axis != "vertical" {
		axis = "horizontal"
	}
	primary := a.PrimaryTabID.Peek()
	if primary == "" || primary == tabID {
		for _, t := range a.Tabs.Peek() {
			if t.ID != tabID {
				primary = t.ID
				break
			}
		}
	}
	if primary == "" || primary == tabID {
		return
	}
	a.WorkspaceSplitPct.Set(50)
	a.SplitRoot.Set(&SplitNode{
		ID:     fmt.Sprintf("sp-branch-%d", splitNodeSeq.Add(1)),
		Axis:   axis,
		Pct:    a.WorkspaceSplitPct,
		First:  newSplitLeaf(primary),
		Second: newSplitLeaf(tabID),
	})
	a.ActiveTabID.Set(tabID)
	a.syncLegacySplitSignals()
	a.SetActiveTab(tabID)
}

// CloseWorkspaceSplit collapses the multi-pane center split back to single-pane view (keeping tabs open in Tab Strip).
func (a *AppState) CloseWorkspaceSplit() {
	if !a.IsWorkspaceSplit() {
		return
	}
	keepID := a.ActiveTabID.Peek()
	if keepID == "" || a.findTabByIDPeek(keepID) == nil {
		keepID = a.PrimaryTabID.Peek()
	}
	a.SplitRoot.Set(nil)
	if keepID != "" {
		a.PrimaryTabID.Set(keepID)
		a.ActiveTabID.Set(keepID)
	}
	a.SecondaryTabID.Set("")
	a.WorkspaceSplitAxis.Set("")
	a.WorkspaceSplitPct.Set(50)
	a.FocusedPane.Set(0)
}

// OpenCurrentTargetInNewWindow launches an independent OS myterm window connected straight to src's target!
func (a *AppState) OpenCurrentTargetInNewWindow(src *TabSession) error {
	if src == nil {
		src = a.ActiveTab()
	}
	var args []string
	targetLabel := "shell://local"
	if src != nil && src.Kind == TabKindSession && !src.IsLocalTerm && src.RawURI != "" {
		args = []string{"--connect", src.RawURI, "--mode", src.Mode.Peek()}
		targetLabel = src.RawURI
	} else if src != nil && src.CurrentWorkDir() != "" {
		args = []string{"--workdir", src.CurrentWorkDir()}
		targetLabel = "shell://" + src.CurrentWorkDir()
	}
	if zp := a.UIZoomPctPeek(); zp != DefaultUIZoomPct {
		args = append(args, "--zoom", fmt.Sprintf("%d", zp))
	}

	a.LastSpawnedWindowTarget.Set(targetLabel)

	// In headless UI tests (no native OS window attached), record the target without spawning test binaries
	if a.Window() == nil {
		a.StatusBanner.Set("New Window → " + a.DisplayURIPeek(targetLabel))
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		a.StatusBanner.Set("Launch window error: " + err.Error())
		return err
	}
	go func() { _ = cmd.Wait() }()
	a.StatusBanner.Set("Opened new window → " + a.DisplayURIPeek(targetLabel))
	return nil
}

func (a *AppState) findTabByID(id string) *TabSession {
	if id == "" {
		return nil
	}
	for _, t := range a.Tabs.Get() {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func (a *AppState) findTabByIDPeek(id string) *TabSession {
	if id == "" {
		return nil
	}
	for _, t := range a.Tabs.Peek() {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// SwitchTabRelative cycles to the next (+1) or previous (-1) open tab.
func (a *AppState) SwitchTabRelative(delta int) {
	tabs := a.Tabs.Peek()
	if len(tabs) <= 1 {
		return
	}
	curID := a.ActiveTabID.Peek()
	curIdx := 0
	for i, t := range tabs {
		if t.ID == curID {
			curIdx = i
			break
		}
	}
	nextIdx := (curIdx + delta + len(tabs)) % len(tabs)
	a.SetActiveTab(tabs[nextIdx].ID)
}

// SwitchToTabIndex activates the 1-based tab index (1..9, where 9 jumps to last tab if >= 9).
func (a *AppState) SwitchToTabIndex(oneBased int) {
	tabs := a.Tabs.Peek()
	if len(tabs) == 0 || oneBased < 1 {
		return
	}
	idx := oneBased - 1
	if oneBased == 9 && len(tabs) >= 9 {
		idx = len(tabs) - 1
	}
	if idx < len(tabs) {
		a.SetActiveTab(tabs[idx].ID)
	}
}

// ToggleSplitPaneFocus cycles keyboard focus across all visible split panes in the center workspace.
func (a *AppState) ToggleSplitPaneFocus() {
	leaves := a.SplitLeafTabIDs()
	if len(leaves) >= 2 {
		curIdx := a.FocusedPane.Peek()
		nextIdx := (curIdx + 1) % len(leaves)
		a.FocusedPane.Set(nextIdx)
		a.SetActiveTab(leaves[nextIdx])
		return
	}
	if a.WorkspaceSplitAxis.Peek() == "" {
		return
	}
	p0 := a.findTabByIDPeek(a.PrimaryTabID.Peek())
	p1 := a.findTabByIDPeek(a.SecondaryTabID.Peek())
	if p0 == nil || p1 == nil {
		return
	}
	if a.FocusedPane.Peek() == 0 {
		a.FocusedPane.Set(1)
		a.SetActiveTab(p1.ID)
	} else {
		a.FocusedPane.Set(0)
		a.SetActiveTab(p0.ID)
	}
}

// HandleWorkbenchHotkey provides a unified, POSIX-shell-safe hotkey dispatcher invoked BOTH inside
// terminal.Options.OnKey (so shortcuts work while typing inside the terminal on Linux/Windows/macOS!)
// and at the window root level. Never intercepts bare Ctrl+C/D/W/R/L/A/E/K/U on Linux/Windows!
func (a *AppState) HandleWorkbenchHotkey(tab *TabSession, mods ui.Modifiers, key ui.Key) bool {
	if a == nil {
		return false
	}
	if a.TryDispatchCustomKeybinding(mods, key) {
		return true
	}
	if a.TryDispatchModularHotkey(mods, key) {
		return true
	}

	// Remote Connection Fullscreen toggle: Ctrl+Alt+Enter (or F11 when in fullscreen)
	if (mods == (ui.Ctrl|ui.Alt) || mods == (ui.Cmd|ui.Alt)) && key == ui.KeyEnter {
		a.PostUI(func() { a.ToggleRemoteFullscreen() })
		return true
	}
	if (mods == (ui.Ctrl|ui.Alt) || mods == (ui.Cmd|ui.Alt)) && key == ui.KeyB {
		if a.ZoneHasPanelsPeek(ZoneRightTop) || a.ZoneHasPanelsPeek(ZoneRightBottom) {
			a.PostUI(func() { a.ToggleRightSidebar() })
			return true
		}
		return false
	}
	if (mods == (ui.Ctrl|ui.Alt) || mods == (ui.Cmd|ui.Alt)) && key == ui.KeyC {
		if a.HasFeature(FeatCryptoLab) {
			a.PostUI(func() { a.OpenQuickSelectionCryptoFromTab(tab) })
			return true
		}
		return false
	}

	// 1. Disconnected Session: bare Enter immediately reconnects in-place!
	if tab != nil && tab.Kind == TabKindSession && tab.Disconnected.Peek() && !tab.Connecting.Peek() {
		if key == ui.KeyEnter && mods == 0 {
			a.PostUI(func() { a.ReconnectTab(tab) })
			return true
		}
	}

	// 2. IDE LSP Cursor-Following Completion navigation & acceptance when popup is visible:
	//    Up/Down (or Ctrl+P/Ctrl+N) moves active candidate; Tab / Alt+Enter / Ctrl+Space completes selected;
	//    Ctrl+1..6 completes #1..6; Esc dismisses popup cleanly!
	if tab != nil && !tab.Disconnected.Peek() {
		sugs := tab.TermSuggestions.Peek()
		if len(sugs) > 0 && (a.Settings == nil || a.Settings.LiveTypingSuggestions.Peek()) {
			if (mods == 0 && key == ui.KeyDown) || (mods == ui.Ctrl && key == ui.KeyN) {
				a.PostUI(func() { a.MoveLSPSuggestionSelection(tab, 1) })
				return true
			}
			if (mods == 0 && key == ui.KeyUp) || (mods == ui.Ctrl && key == ui.KeyP) {
				a.PostUI(func() { a.MoveLSPSuggestionSelection(tab, -1) })
				return true
			}
			if (mods == 0 && key == ui.KeyTab) || (mods == ui.Alt && key == ui.KeyEnter) || (mods == ui.Ctrl && key == ui.KeySpace) {
				selIdx := 0
				if tab.TermSuggestionIdx != nil {
					selIdx = tab.TermSuggestionIdx.Peek()
				}
				a.PostUI(func() { a.AcceptLSPSuggestionAt(tab, selIdx) })
				return true
			}
			if mods == 0 && key == ui.KeyEscape {
				a.PostUI(func() { a.clearTabLSPSuggestions(tab) })
				return true
			}
			if mods == ui.Ctrl && key >= ui.Key1 && key <= ui.Key6 {
				n := int(key - ui.Key1)
				if n >= 0 && n < len(sugs) {
					a.PostUI(func() { a.AcceptLSPSuggestionAt(tab, n) })
					return true
				}
			}
		}
	}

	// 3. Function keys & Tab cycling
	if key == ui.KeyF11 && mods == 0 {
		a.PostUI(func() { a.FocusMode.Update(func(v bool) bool { return !v }) })
		return true
	}
	if mods == ui.Ctrl && key == ui.KeyTab {
		a.PostUI(func() { a.SwitchTabRelative(1) })
		return true
	}
	if mods == (ui.Ctrl|ui.Shift) && key == ui.KeyTab {
		a.PostUI(func() { a.SwitchTabRelative(-1) })
		return true
	}

	// 4. Alt + Key navigation & Reconnect
	if mods == ui.Alt {
		switch key {
		case ui.KeyR:
			if t := a.ActiveTab(); t != nil {
				a.PostUI(func() { a.ReconnectTab(t) })
				return true
			}
		case ui.KeyL:
			a.PostUI(func() { a.LockWorkspaceNow() })
			return true
		case ui.KeyBackquote:
			if a.WorkspaceSplitAxis.Peek() != "" {
				a.PostUI(func() { a.ToggleSplitPaneFocus() })
				return true
			}
		case ui.Key1, ui.Key2, ui.Key3, ui.Key4, ui.Key5, ui.Key6, ui.Key7, ui.Key8, ui.Key9:
			n := int(key-ui.Key1) + 1
			a.PostUI(func() { a.SwitchToTabIndex(n) })
			return true
		}
	}

	// 5. Alt+Shift split/window shortcuts
	if mods == (ui.Alt | ui.Shift) {
		switch key {
		case ui.KeyD:
			a.PostUI(func() { a.SplitWorkspaceWithCurrentTarget("horizontal") })
			return true
		case ui.KeyS:
			a.PostUI(func() { a.SplitWorkspaceWithCurrentTarget("vertical") })
			return true
		case ui.KeyN:
			a.PostUI(func() { _ = a.OpenCurrentTargetInNewWindow(a.ActiveTab()) })
			return true
		case ui.KeyW:
			if a.WorkspaceSplitAxis.Peek() != "" {
				a.PostUI(func() { a.CloseWorkspaceSplit() })
				return true
			}
		}
	}

	// 6. Cmd+, -> Settings Center & Cmd+=/Cmd+-/Cmd+0 -> Whole-Interface Zoom Scale (none are POSIX control codes)
	if mods == ui.Cmd && key == ui.KeyComma {
		a.PostUI(func() { a.OpenSettingsDialog("general") })
		return true
	}
	if (mods == ui.Cmd || mods == (ui.Cmd|ui.Shift)) && key == ui.KeyEqual {
		a.PostUI(func() { a.StepUIZoom(1) })
		return true
	}
	if mods == ui.Cmd && key == ui.KeyMinus {
		a.PostUI(func() { a.StepUIZoom(-1) })
		return true
	}
	if mods == ui.Cmd && key == ui.Key0 {
		a.PostUI(func() { a.ResetUIZoom() })
		return true
	}

	// 7. Platform-safe Cmd+Shift+<Key> (Ctrl+Shift+<Key> on Linux/Windows, Cmd+Shift+<Key> on macOS)
	if mods == (ui.Cmd | ui.Shift) {
		switch key {
		case ui.KeyT:
			if !a.HasFeature(FeatTerm) {
				return false
			}
			a.PostUI(func() { a.OpenLocalShellTab(a.TP("shell.local_default"), "#10b981") })
			return true
		case ui.KeyN:
			if !a.HasAnyConnectionDrivers() {
				return false
			}
			a.PostUI(func() { a.OpenNewConnectionDialog() })
			return true
		case ui.KeyD:
			a.PostUI(func() { a.CloneTabToCurrentTarget(a.ActiveTab()) })
			return true
		case ui.KeyE:
			a.PostUI(func() { a.SplitWorkspaceWithCurrentTarget("horizontal") })
			return true
		case ui.KeyO:
			a.PostUI(func() { a.SplitWorkspaceWithCurrentTarget("vertical") })
			return true
		case ui.KeyZ:
			a.PostUI(func() { a.ToggleSplitPaneZoom(a.ActiveTab()) })
			return true
		case ui.KeyW:
			a.PostUI(func() {
				if a.WorkspaceSplitAxis.Peek() != "" {
					a.CloseWorkspaceSplit()
					return
				}
				if id := a.ActiveTabID.Peek(); id != "" {
					a.CloseTab(id)
				}
			})
			return true
		case ui.KeyF:
			a.PostUI(func() {
				if t := a.ActiveTab(); t != nil && (t.Kind == TabKindEditor || t.CapabilitiesPeek().AllowFind) {
					t.FindBarOpen.Update(func(v bool) bool { return !v })
				}
			})
			return true
		case ui.KeyP, ui.KeyK:
			a.PostUI(func() { a.CommandPalette.Open.Set(true) })
			return true
		case ui.KeyH:
			if !(a.HasFeature(FeatTerm) || a.HasFeature(FeatRemote) || a.HasFeature(FeatSerialPkt)) {
				return false
			}
			a.PostUI(func() { a.ToggleLiveTypingSuggestions() })
			return true
		case ui.KeyI:
			if !a.IsPanelModuleEnabled(PanelHost) {
				return false
			}
			a.PostUI(func() {
				a.RevealPanel(PanelHost)
				a.RefreshActiveHostTelemetry(a.ActiveTab())
			})
			return true
		case ui.KeyB:
			if !(a.ZoneHasPanelsPeek(ZoneLeftTop) || a.ZoneHasPanelsPeek(ZoneLeftBottom)) {
				return false
			}
			a.PostUI(func() {
				a.FocusMode.Set(false)
				a.LeftDockOpen.Update(func(v bool) bool { return !v })
			})
			return true
		case ui.KeyJ:
			if !a.ZoneHasPanelsPeek(ZoneBottom) && !a.IsPanelModuleEnabled(PanelQuickBar) {
				return false
			}
			a.PostUI(func() {
				if !a.ZoneHasPanels(ZoneBottom) {
					if a.IsPanelModuleEnabled(PanelQuickBar) {
						a.MovePanelToZone(PanelQuickBar, ZoneBottom)
					}
					return
				}
				a.FocusMode.Set(false)
				a.BottomDockOpen.Update(func(v bool) bool { return !v })
			})
			return true
		case ui.KeyM:
			a.PostUI(func() {
				if t := a.ActiveTab(); t != nil && t.Kind == TabKindSession && t.CapabilitiesPeek().AllowLocalBar {
					t.LocalComposerOn.Update(func(v bool) bool { return !v })
				}
			})
			return true
		case ui.KeyR:
			if !a.HasFeature(FeatTunnels) {
				return false
			}
			a.PostUI(func() {
				a.RelayDraft.StudioTab.Set("uri")
				a.RelayDialogOpen.Set(true)
			})
			return true
		case ui.KeyL:
			a.PostUI(func() { a.LockWorkspaceNow() })
			return true
		}
	}

	// On macOS, Super (Cmd) never conflicts with POSIX Ctrl keys, so bare Cmd+T/N/D/W/F/K/B/J work inside terminal too!
	if runtime.GOOS == "darwin" && mods == ui.Cmd {
		switch key {
		case ui.KeyT:
			if !a.HasFeature(FeatTerm) {
				return false
			}
			a.PostUI(func() { a.OpenLocalShellTab(a.TP("shell.local_default"), "#10b981") })
			return true
		case ui.KeyN:
			if !a.HasAnyConnectionDrivers() {
				return false
			}
			a.PostUI(func() { a.OpenNewConnectionDialog() })
			return true
		case ui.KeyD:
			a.PostUI(func() { a.SplitWorkspaceWithCurrentTarget("horizontal") })
			return true
		case ui.KeyW:
			a.PostUI(func() {
				if id := a.ActiveTabID.Peek(); id != "" {
					a.CloseTab(id)
				}
			})
			return true
		case ui.KeyF:
			a.PostUI(func() {
				if t := a.ActiveTab(); t != nil && (t.Kind == TabKindEditor || t.CapabilitiesPeek().AllowFind) {
					t.FindBarOpen.Update(func(v bool) bool { return !v })
				}
			})
			return true
		case ui.KeyK:
			a.PostUI(func() { a.CommandPalette.Open.Set(true) })
			return true
		}
	}

	return false
}
