/**
 * @file expect_rules_view.go
 * @brief Interactive Prompt & Boot Triggers (`Expect -> Send`) workbench integration and rule editor dialog.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/expectrule"
)

// ExpectRulesUIState holds reactive draft signals for the Interactive Prompt Triggers (`Expect -> Send`) modal.
type ExpectRulesUIState struct {
	Open          *ui.Signal[bool]
	SelectedID    *ui.Signal[string]
	DraftID       *ui.Signal[string]
	DraftName     *ui.Signal[string]
	DraftScope    *ui.Signal[string]
	DraftMatch    *ui.Signal[string]
	DraftRegex    *ui.Signal[bool]
	DraftSend     *ui.Signal[string]
	DraftSecret   *ui.Signal[bool]
	DraftOnce     *ui.Signal[bool]
	DraftDelayStr *ui.Signal[string]
	DraftEnabled  *ui.Signal[bool]
}

// NewExpectRulesUIState initializes reactive signals for the Expect -> Send rule manager.
func NewExpectRulesUIState() *ExpectRulesUIState {
	return &ExpectRulesUIState{
		Open:          ui.NewSignal(false),
		SelectedID:    ui.NewSignal(""),
		DraftID:       ui.NewSignal(""),
		DraftName:     ui.NewSignal(""),
		DraftScope:    ui.NewSignal("*"),
		DraftMatch:    ui.NewSignal(""),
		DraftRegex:    ui.NewSignal(false),
		DraftSend:     ui.NewSignal("\\r"),
		DraftSecret:   ui.NewSignal(false),
		DraftOnce:     ui.NewSignal(true),
		DraftDelayStr: ui.NewSignal("50"),
		DraftEnabled:  ui.NewSignal(true),
	}
}

// OpenExpectRulesDialog opens the Interactive Prompt & Boot Triggers (`Expect -> Send`) configuration dialog.
func (a *AppState) OpenExpectRulesDialog() {
	if a == nil || a.ExpectUI == nil {
		return
	}
	if a.PlaybookUI != nil {
		a.PlaybookUI.Open.Set(false)
	}
	if a.BatchUI != nil {
		a.BatchUI.Open.Set(false)
	}
	if a.CmdBlocksUI != nil {
		a.CmdBlocksUI.Open.Set(false)
	}
	if a.ExpectUI.DraftName.Peek() == "" && a.ExpectRules != nil {
		if rules := a.ExpectRules.Peek(); len(rules) > 0 {
			a.LoadExpectRuleIntoDraft(rules[0])
		}
	}
	a.ExpectUI.Open.Set(true)
}

// localizedExpectRuleName returns the locale-appropriate display name for built-in seed rules
// while preserving any custom user-edited rule name verbatim.
func localizedExpectRuleName(app *AppState, r expectrule.Rule) string {
	if app == nil {
		return r.Name
	}
	switch r.ID {
	case "exp-uboot-stop":
		if r.Name == "" || r.Name == "U-Boot Autoboot Countdown Interrupt" || strings.HasPrefix(r.Name, "U-Boot ") {
			return app.T("expect.seed.uboot")
		}
	case "exp-switch-more":
		if r.Name == "" || r.Name == "Switch / Router --More-- Auto-Page" || strings.Contains(r.Name, "--More--") {
			return app.T("expect.seed.switch_more")
		}
	case "exp-continue-yes":
		if r.Name == "" || r.Name == "Interactive Continue (yes/no) Auto-Confirm" || strings.Contains(r.Name, "Continue (yes/no)") {
			return app.T("expect.seed.continue_yes")
		}
	}
	return r.Name
}

// LoadExpectRuleIntoDraft populates the inline editor form from an existing Rule.
func (a *AppState) LoadExpectRuleIntoDraft(r expectrule.Rule) {
	if a == nil || a.ExpectUI == nil {
		return
	}
	st := a.ExpectUI
	st.SelectedID.Set(r.ID)
	st.DraftID.Set(r.ID)
	st.DraftName.Set(localizedExpectRuleName(a, r))
	st.DraftScope.Set(r.ScopePattern)
	st.DraftMatch.Set(r.MatchPattern)
	st.DraftRegex.Set(r.IsRegex)
	st.DraftSend.Set(r.SendResponse)
	st.DraftSecret.Set(r.Secret)
	st.DraftOnce.Set(r.OncePerSession)
	st.DraftDelayStr.Set(strconv.Itoa(max(0, r.DelayMs)))
	st.DraftEnabled.Set(r.Enabled)
}

// ClearExpectRuleDraft resets the inline editor form for creating a brand-new Rule.
func (a *AppState) ClearExpectRuleDraft() {
	if a == nil || a.ExpectUI == nil {
		return
	}
	st := a.ExpectUI
	st.SelectedID.Set("")
	st.DraftID.Set("")
	st.DraftName.Set("")
	st.DraftScope.Set("*")
	st.DraftMatch.Set("")
	st.DraftRegex.Set(false)
	st.DraftSend.Set("\\r")
	st.DraftSecret.Set(false)
	st.DraftOnce.Set(true)
	st.DraftDelayStr.Set("50")
	st.DraftEnabled.Set(true)
}

// SaveExpectRuleFromDraft validates and persists the current Expect -> Send rule draft into `a.ExpectRules` and `vault.json`.
func (a *AppState) SaveExpectRuleFromDraft() error {
	if a == nil || a.ExpectUI == nil || a.ExpectRules == nil {
		return fmt.Errorf("expect rules unavailable")
	}
	st := a.ExpectUI
	matchPat := st.DraftMatch.Peek()
	if strings.TrimSpace(matchPat) == "" {
		return fmt.Errorf("match pattern cannot be empty")
	}
	sendResp := st.DraftSend.Peek()
	if sendResp == "" {
		return fmt.Errorf("send response cannot be empty")
	}
	name := strings.TrimSpace(st.DraftName.Peek())
	if name == "" {
		name = matchPat
	}
	scope := strings.TrimSpace(st.DraftScope.Peek())
	if scope == "" {
		scope = "*"
	}
	delayMs, _ := strconv.Atoi(strings.TrimSpace(st.DraftDelayStr.Peek()))
	if delayMs < 0 {
		delayMs = 0
	} else if delayMs > 30000 {
		delayMs = 30000
	}

	id := strings.TrimSpace(st.DraftID.Peek())
	if id == "" {
		id = fmt.Sprintf("exp-%d", time.Now().UnixNano())
	}

	rule := expectrule.Rule{
		ID:             id,
		Name:           name,
		ScopePattern:   scope,
		MatchPattern:   matchPat,
		IsRegex:        st.DraftRegex.Peek(),
		SendResponse:   sendResp,
		Secret:         st.DraftSecret.Peek(),
		OncePerSession: st.DraftOnce.Peek(),
		DelayMs:        delayMs,
		Enabled:        st.DraftEnabled.Peek(),
	}

	cur := a.ExpectRules.Peek()
	updated := false
	next := make([]expectrule.Rule, 0, len(cur)+1)
	for _, r := range cur {
		if r.ID == id {
			next = append(next, rule)
			updated = true
		} else {
			next = append(next, r)
		}
	}
	if !updated {
		next = append(next, rule)
	}
	a.ExpectRules.Set(next)
	st.DraftID.Set(id)
	st.SelectedID.Set(id)
	_ = a.SaveVault()
	a.StatusBanner.Set("Saved Expect trigger: " + rule.Name)
	return nil
}

// ToggleExpectRuleEnabled flips the `Enabled` flag of rule `id` and saves to `vault.json`.
func (a *AppState) ToggleExpectRuleEnabled(id string) {
	if a == nil || a.ExpectRules == nil {
		return
	}
	cur := a.ExpectRules.Peek()
	next := make([]expectrule.Rule, len(cur))
	for i, r := range cur {
		if r.ID == id {
			r.Enabled = !r.Enabled
			if a.ExpectUI != nil && a.ExpectUI.DraftID.Peek() == id {
				a.ExpectUI.DraftEnabled.Set(r.Enabled)
			}
		}
		next[i] = r
	}
	a.ExpectRules.Set(next)
	_ = a.SaveVault()
}

// DeleteExpectRule deletes rule `id` from `a.ExpectRules` and persists to `vault.json`.
func (a *AppState) DeleteExpectRule(id string) {
	if a == nil || a.ExpectRules == nil || id == "" {
		return
	}
	cur := a.ExpectRules.Peek()
	next := make([]expectrule.Rule, 0, len(cur))
	for _, r := range cur {
		if r.ID != id {
			next = append(next, r)
		}
	}
	a.ExpectRules.Set(next)
	if a.ExpectUI != nil && a.ExpectUI.DraftID.Peek() == id {
		a.ClearExpectRuleDraft()
	}
	_ = a.SaveVault()
}

// evaluateExpectTriggersOnChunk runs inside `TerminalStreamFilter.Read` on incoming non-ZMODEM RX bytes
// and schedules any matched automatic TX responses.
func (f *TerminalStreamFilter) evaluateExpectTriggersOnChunk(chunk []byte) {
	if f == nil || f.app == nil || f.tab == nil || f.tab.ExpectMatcher == nil || f.app.ExpectRules == nil {
		return
	}
	rules := f.app.ExpectRules.Peek()
	if len(rules) == 0 {
		return
	}
	actions := f.tab.ExpectMatcher.Feed(chunk, rules)
	for _, actItem := range actions {
		act := actItem
		delayMs := min(max(0, act.DelayMs), 30000)
		if f.expectSem != nil {
			select {
			case f.expectSem <- struct{}{}:
			default:
				continue
			}
		}
		f.app.SafeGo("expect-trigger-send", func(appCtx context.Context) {
			if f.expectSem != nil {
				defer func() { <-f.expectSem }()
			}
			if delayMs > 0 {
				tmr := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
				select {
				case <-f.stopCh:
					tmr.Stop()
					return
				case <-appCtx.Done():
					tmr.Stop()
					return
				case <-tmr.C:
				}
			}
			if f.closed.Load() || f.zActive.Load() {
				return
			}
			f.lastTxUnix.Store(time.Now().Unix())
			_, _ = f.conn.Write(act.Payload)
			f.app.PostUI(func() {
				detail := fmt.Sprintf("%d B sent", len(act.Payload))
				if act.Secret {
					detail = "secret response sent"
				}
				f.app.appendOutline(f.tab, "Expect: "+act.RuleName, detail, 0, 0)
			})
		})
	}
}

// RenderExpectRulesDialog mounts the Interactive Prompt & Boot Triggers (`Expect -> Send`) configuration dialog.
func RenderExpectRulesDialog(app *AppState) {
	if app == nil || app.ExpectUI == nil || app.ExpectRules == nil {
		return
	}
	st := app.ExpectUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "pb.center_title", 1100, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			renderUnifiedAutomationStudioHeader(app, AutoStudioTabExpect)

			// 1-Click Common Auto-Response Preset Bar
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("expect.presets_lbl")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					GhostPillButton("+ "+app.T("expect.preset_ssh_yes"), app.TP("expect.preset_ssh_yes"), true, func() {
						app.AddPresetExpectRule("ssh_yes")
					})
					GhostPillButton("+ "+app.T("expect.preset_yn"), app.TP("expect.preset_yn"), true, func() {
						app.AddPresetExpectRule("yn_confirm")
					})
					GhostPillButton("+ "+app.T("expect.preset_more"), app.TP("expect.preset_more"), true, func() {
						app.AddPresetExpectRule("pager_more")
					})
					GhostPillButton("+ "+app.T("expect.preset_enter"), app.TP("expect.preset_enter"), true, func() {
						app.AddPresetExpectRule("press_enter")
					})
				})
			})

			// Rules Table with Clickable Sortable Column Headers
			expectSortSig := ui.NewSignal(ui.SortOrder{})
			sortedExpectMemo := ui.NewMemoFunc(func() []expectrule.Rule {
				return SortExpectRules(app.ExpectRules.Get(), expectSortSig.Get())
			}, nil)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				cols := []ui.TableColumn{
					{Title: "ON", ID: "on", Width: 60, Sortable: true},
					{Title: app.T("expect.col_name"), ID: "name", Width: 205, Sortable: true},
					{Title: app.T("expect.col_scope"), ID: "scope", Width: 115, Sortable: true},
					{Title: app.T("expect.col_match"), ID: "match", MinWidth: 180, Sortable: true},
					{Title: app.T("expect.col_send"), ID: "send", Width: 120, Sortable: true},
				}
				ui.Table(sortedExpectMemo, func(r expectrule.Rule) string { return r.ID }, cols, func(r expectrule.Rule, col int) {
					switch col {
					case 0:
						lbl := "OFF"
						if r.Enabled {
							lbl = "ON"
						}
						GhostPillButton(lbl, "Toggle rule", r.Enabled, func() {
							app.ToggleExpectRuleEnabled(r.ID)
						})
					case 1:
						ui.Text(localizedExpectRuleName(app, r)).Style(s.FontSize(11.5), s.SingleLine(true))
					case 2:
						ui.Text(r.ScopePattern).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					case 3:
						prefix := ""
						if r.IsRegex {
							prefix = "re: "
						}
						ui.Text(prefix + r.MatchPattern).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
					case 4:
						disp := r.SendResponse
						if r.Secret {
							disp = "••••••••"
						}
						ui.Text(disp).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				}).Sort(expectSortSig).Select(st.SelectedID).
					OnActivate(func(r expectrule.Rule) {
						app.LoadExpectRuleIntoDraft(r)
					}).
					KeepOffset(true).
					Style(s.Height(195), s.Width(s.Fill))
			})

			// Sync selection clicks into draft form
			ui.Effect(func() {
				sel := st.SelectedID.Get()
				if sel == "" || sel == st.DraftID.Peek() {
					return
				}
				for _, r := range app.ExpectRules.Peek() {
					if r.ID == sel {
						app.LoadExpectRuleIntoDraft(r)
						break
					}
				}
			})

			// Inline Rule Editor Card
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(10, 12),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Gap(8),
			).Children(func() {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					flexField(app.TP("expect.col_name"), func() {
						ui.TextInput(st.DraftName).Placeholder("U-Boot Stop / Bastion OTP / Switch More").Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(4), s.Width(235), s.Shrink(0)).Children(func() {
						ui.Text(app.TP("expect.col_scope")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.SelectNamed(st.DraftScope, []string{"*", "ssh://*", "serial*"}, func(v string) string {
							switch v {
							case "ssh://*":
								return app.T("expect.scope_ssh")
							case "serial*":
								return app.T("expect.scope_serial")
							default:
								return app.T("expect.scope_all")
							}
						}).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(4), s.Width(95), s.Shrink(0)).Children(func() {
						ui.Text("Delay (ms)").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.DraftDelayStr).Keyboard(ui.KeyboardNumber).Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					flexField(app.TP("expect.col_match"), func() {
						ui.TextInput(st.DraftMatch).Placeholder("Hit any key to stop autoboot").Style(s.Font("monospace"), s.Width(s.Fill))
					})
					flexField(app.TP("expect.col_send"), func() {
						ui.Dynamic(func() {
							isSec := st.DraftSecret.Get()
							ui.TextInput(st.DraftSend).
								Password(isSec).
								Placeholder("yes\\n or \\r or hex:03").
								Style(s.Font("monospace"), s.Width(s.Fill))
						})
					})
				})

				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(12), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ui.Checkbox(st.DraftEnabled, app.TP("expect.enabled_chk"))
						ui.Checkbox(st.DraftOnce, app.TP("expect.once_chk"))
						ui.Checkbox(st.DraftRegex, app.TP("expect.regex_chk"))
						ui.Checkbox(st.DraftSecret, app.TP("expect.secret_chk"))
					})

					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						SecondaryButton(app.TP("expect.new_btn"), func() {
							app.ClearExpectRuleDraft()
						})
						ui.Show(func() bool { return st.DraftID.Get() != "" }, func() {
							DangerButton(app.TP("expect.delete_btn"), func() {
								app.DeleteExpectRule(st.DraftID.Peek())
							})
						})
						ui.PrimaryButton(app.TP("expect.save_btn")).OnClick(func() {
							_ = app.SaveExpectRuleFromDraft()
						})
					})
				})
			})
		})
	})
}
