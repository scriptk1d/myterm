/**
 * @file auto_reconnect.go
 * @brief Exponential-backoff session auto-reconnect (`1s -> 2s -> 4s -> 8s -> 15s`) preserving VT scrollback
 *        and self-healing SSH `-L / -R / -D` port-forward tunnels and remote working directories.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"strings"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

// RecordTabPortForward records an SSH `-L / -R / -D` port-forwarding rule on `tab` so it can be
// automatically re-established after an unexpected network drop & reconnect, and persisted in Workspace Profiles.
func (t *TabSession) RecordTabPortForward(ft protocol.ForwardType, bindAddr, targetAddr string) {
	if t == nil {
		return
	}
	spec := vault.StoredPortForwardSpec{
		Type:       string(ft),
		BindAddr:   strings.TrimSpace(bindAddr),
		TargetAddr: strings.TrimSpace(targetAddr),
	}
	if spec.BindAddr == "" {
		return
	}
	t.savedFwdMu.Lock()
	defer t.savedFwdMu.Unlock()
	for _, existing := range t.savedForwardSpecs {
		if existing.Type == spec.Type && existing.BindAddr == spec.BindAddr && existing.TargetAddr == spec.TargetAddr {
			return
		}
	}
	t.savedForwardSpecs = append(t.savedForwardSpecs, spec)
}

// RemoveTabSavedPortForward removes a stopped SSH port-forward rule from `tab`'s self-healing spec list.
func (t *TabSession) RemoveTabSavedPortForward(ft protocol.ForwardType, bindAddr, targetAddr string) {
	if t == nil {
		return
	}
	t.savedFwdMu.Lock()
	defer t.savedFwdMu.Unlock()
	kept := t.savedForwardSpecs[:0]
	for _, existing := range t.savedForwardSpecs {
		if existing.Type == string(ft) && existing.BindAddr == strings.TrimSpace(bindAddr) && existing.TargetAddr == strings.TrimSpace(targetAddr) {
			continue
		}
		kept = append(kept, existing)
	}
	t.savedForwardSpecs = append([]vault.StoredPortForwardSpec(nil), kept...)
}

// SnapshotSavedForwardSpecs returns a thread-safe copy of `tab`'s configured SSH port-forward specs.
func (t *TabSession) SnapshotSavedForwardSpecs() []vault.StoredPortForwardSpec {
	if t == nil {
		return nil
	}
	t.savedFwdMu.Lock()
	defer t.savedFwdMu.Unlock()
	return append([]vault.StoredPortForwardSpec(nil), t.savedForwardSpecs...)
}

// StartAndTrackTabPortForward starts an SSH `-L / -R / -D` tunnel on `tab` and registers it for auto-reconnect self-healing.
func (a *AppState) StartAndTrackTabPortForward(tab *TabSession, ft protocol.ForwardType, bindAddr, targetAddr string) (*protocol.PortForwardRule, error) {
	if tab == nil {
		return nil, fmt.Errorf("nil session tab")
	}
	sshSess, ok := tab.Session().(*protocol.SSHSession)
	if !ok || sshSess == nil {
		return nil, fmt.Errorf("tab %s has no active SSH session", tab.ID)
	}
	bindAddr = strings.TrimSpace(bindAddr)
	targetAddr = strings.TrimSpace(targetAddr)
	rule, err := sshSess.StartForward(ft, bindAddr, targetAddr)
	if err != nil {
		return nil, err
	}
	tab.RecordTabPortForward(ft, bindAddr, targetAddr)
	a.RunOnUI(func() {
		tab.ForwardsList.Set(sshSess.Forwards())
	})
	return rule, nil
}

// StartAndTrackTabPortForwardAsync starts an SSH `-L / -R / -D` tunnel on a background worker goroutine
// and delivers the result back onto the Main UI Thread via onDone.
func (a *AppState) StartAndTrackTabPortForwardAsync(
	tab *TabSession,
	ft protocol.ForwardType,
	bindAddr, targetAddr string,
	onDone func(*protocol.PortForwardRule, error),
) {
	go func() {
		rule, err := a.StartAndTrackTabPortForward(tab, ft, bindAddr, targetAddr)
		if onDone != nil {
			a.PostUI(func() {
				onDone(rule, err)
			})
		}
	}()
}

// RestoreTabSelfHealingState resets backoff counters, resets once-per-session Expect rules,
// and asynchronously re-establishes all saved SSH `-L / -R / -D` port-forward tunnels off the Main UI Thread.
func (a *AppState) RestoreTabSelfHealingState(tab *TabSession, sess protocol.Session) {
	if tab == nil {
		return
	}
	tab.autoReconnAttempts.Store(0)
	tab.autoReconnTimerGen.Add(1)
	a.RunOnUI(func() {
		if tab.AutoReconnectStatus != nil {
			tab.AutoReconnectStatus.Set("")
		}
	})
	if tab.ExpectMatcher != nil {
		tab.ExpectMatcher.ResetOnce()
	}

	if sshSess, ok := sess.(*protocol.SSHSession); ok && sshSess != nil {
		specs := tab.SnapshotSavedForwardSpecs()
		if len(specs) > 0 {
			go func() {
				restored := 0
				for _, sp := range specs {
					if _, err := sshSess.StartForward(protocol.ForwardType(sp.Type), sp.BindAddr, sp.TargetAddr); err == nil {
						restored++
					}
				}
				fwds := sshSess.Forwards()
				a.PostUI(func() {
					if tab.Session() != sshSess {
						return
					}
					tab.ForwardsList.Set(fwds)
					if restored > 0 {
						a.appendOutline(tab, "Tunnels Restored", fmt.Sprintf("Self-healed %d SSH port-forward rule(s)", restored), 0, 0)
					}
				})
			}()
		}
	}
}

func isPermanentAuthOrHostKeyFailure(reason string) bool {
	if code := mydesk.ExtractStatusCode(reason); mydesk.IsPermanentFailureCode(code) {
		return true
	}
	low := strings.ToLower(reason)
	return strings.Contains(low, "knownhosts:") ||
		strings.Contains(low, "host identification has changed") ||
		strings.Contains(low, "unable to authenticate") ||
		strings.Contains(low, "no supported methods remain") ||
		strings.Contains(low, "no usable authentication credentials")
}

// MaxAutoReconnectAttempts caps automatic background protocol reconnect attempts at 3 tries (`1x -> 2x -> 4x`),
// after which the session remains in the Disconnected state awaiting manual user reconnect.
const MaxAutoReconnectAttempts = 3

// AutoReconnectAttempts returns the number of consecutive automatic reconnect attempts consumed since the last disconnect.
func (t *TabSession) AutoReconnectAttempts() int {
	if t == nil {
		return 0
	}
	return int(t.autoReconnAttempts.Load())
}

// ScheduleTabAutoReconnectIfEligible schedules up to MaxAutoReconnectAttempts (3) exponential-backoff in-place reconnects
// (`1s -> 2s -> 4s`) whenever a remote session drops unexpectedly, then waits quietly for manual user retry.
func (a *AppState) ScheduleTabAutoReconnectIfEligible(tab *TabSession, expectedConnGen uint64, reason string) {
	if a == nil || tab == nil || tab.Kind != TabKindSession || tab.IsLocalTerm {
		return
	}
	if tab.userClosing.Load() || tab.connGen.Load() != expectedConnGen {
		return
	}
	if a.Settings != nil && a.Settings.AutoReconnect != nil && !a.Settings.AutoReconnect.Peek() {
		return
	}
	if tab.AutoReconnectPaused != nil && tab.AutoReconnectPaused.Peek() {
		return
	}
	scheme := ExtractURIScheme(tab.RawURI)
	if scheme == "" || strings.HasSuffix(scheme, "-listen") {
		return
	}
	if scheme == "libvirt" || scheme == "libvirt+ssh" {
		tab.RawURI = forceLibvirtURIAutoStartFalse(tab.RawURI)
		if parsed, pErr := ParseLibvirtConnectionURI(tab.RawURI); pErr == nil && parsed.VMName != "" {
			if a.IsKVMVMAutoStartSuppressed(parsed.SSHHost, parsed.VMName) {
				return
			}
		}
	}
	if isPermanentAuthOrHostKeyFailure(reason) {
		return
	}

	// Verify tab is still mounted in a.Tabs
	mounted := false
	for _, openTab := range a.Tabs.Peek() {
		if openTab.ID == tab.ID {
			mounted = true
			break
		}
	}
	if !mounted {
		return
	}

	if int(tab.autoReconnAttempts.Load()) >= MaxAutoReconnectAttempts {
		tab.autoReconnTimerGen.Add(1)
		if tab.AutoReconnectStatus != nil {
			a.RunOnUI(func() {
				tab.AutoReconnectStatus.Set(fmt.Sprintf(a.TP("session.auto_reconn_exhausted_fmt"), MaxAutoReconnectAttempts))
			})
		}
		return
	}

	attempt := int(tab.autoReconnAttempts.Add(1))
	baseUnit := a.AutoReconnectBaseDelay
	if baseUnit <= 0 {
		baseUnit = time.Second
	}
	mult := 1
	switch {
	case attempt <= 1:
		mult = 1
	case attempt == 2:
		mult = 2
	default:
		mult = 4
	}
	waitDur := time.Duration(mult) * baseUnit
	timerGen := tab.autoReconnTimerGen.Add(1)

	updateCountdown := func(rem time.Duration) {
		if tab.AutoReconnectStatus == nil {
			return
		}
		secStr := fmt.Sprintf("%.1fs", rem.Seconds())
		if rem >= time.Second && baseUnit >= time.Second {
			secStr = fmt.Sprintf("%ds", int((rem+500*time.Millisecond)/time.Second))
		}
		a.PostUI(func() {
			if tab.autoReconnTimerGen.Load() == timerGen && tab.Disconnected.Peek() {
				tab.AutoReconnectStatus.Set(fmt.Sprintf(a.TP("session.auto_reconn_countdown_fmt"), attempt, MaxAutoReconnectAttempts, secStr))
			}
		})
	}
	updateCountdown(waitDur)

	tabCtx := tab.LifecycleContext()
	a.SafeGo("auto-reconnect-countdown", func(appCtx context.Context) {
		step := 250 * time.Millisecond
		if waitDur < step {
			step = waitDur
		}
		deadline := time.Now().Add(waitDur)
		tmr := time.NewTimer(step)
		defer tmr.Stop()
		for {
			rem := time.Until(deadline)
			if rem <= 0 {
				break
			}
			sleepFor := min(step, rem)
			tmr.Reset(sleepFor)
			select {
			case <-appCtx.Done():
				return
			case <-tabCtx.Done():
				return
			case <-tmr.C:
			}
			if tab.userClosing.Load() || tab.connGen.Load() != expectedConnGen || tab.autoReconnTimerGen.Load() != timerGen {
				return
			}
			if tab.AutoReconnectPaused != nil && tab.AutoReconnectPaused.Peek() {
				a.PostUI(func() {
					if tab.AutoReconnectStatus != nil {
						tab.AutoReconnectStatus.Set("Auto-reconnect paused")
					}
				})
				return
			}
			if remAfter := time.Until(deadline); remAfter > 0 {
				updateCountdown(remAfter)
			}
		}

		a.PostUI(func() {
			if tab.userClosing.Load() || tab.connGen.Load() != expectedConnGen || tab.autoReconnTimerGen.Load() != timerGen {
				return
			}
			if !tab.Disconnected.Peek() || tab.Connecting.Peek() {
				return
			}
			if tab.AutoReconnectPaused != nil && tab.AutoReconnectPaused.Peek() {
				return
			}
			if a.Settings != nil && a.Settings.AutoReconnect != nil && !a.Settings.AutoReconnect.Peek() {
				return
			}
			a.reconnectTab(tab, true)
		})
	})
}

// ToggleTabAutoReconnectPause pauses or resumes exponential auto-reconnect on a disconnected tab.
func (a *AppState) ToggleTabAutoReconnectPause(tab *TabSession) {
	if a == nil || tab == nil || tab.AutoReconnectPaused == nil {
		return
	}
	nextPaused := !tab.AutoReconnectPaused.Peek()
	tab.AutoReconnectPaused.Set(nextPaused)
	tab.autoReconnTimerGen.Add(1)
	if nextPaused {
		if tab.AutoReconnectStatus != nil {
			tab.AutoReconnectStatus.Set("Auto-reconnect paused")
		}
	} else {
		tab.autoReconnAttempts.Store(0)
		if tab.Disconnected.Peek() && !tab.Connecting.Peek() {
			a.ScheduleTabAutoReconnectIfEligible(tab, tab.connGen.Load(), tab.DisconnectReason.Peek())
		}
	}
}
