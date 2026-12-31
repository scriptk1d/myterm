/**
 * @file automation_center_view.go
 * @brief Unified Automation & Cluster Center header, 4-tab switcher, cross-feature bridges,
 *        and 1-click Expect presets eliminating raw JSON editing and modal fragmentation.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/expectrule"
	"myterm/pkg/playbook"
)

const (
	AutoStudioTabPlaybook  = "playbook"
	AutoStudioTabBatch     = "batch"
	AutoStudioTabExpect    = "expect"
	AutoStudioTabCmdBlocks = "cmdblocks"
)

// SwitchAutomationStudioTab switches seamlessly in-place among the 4 unified Automation & Cluster tabs.
func (a *AppState) SwitchAutomationStudioTab(target string) {
	if a == nil {
		return
	}
	if a.PlaybookUI != nil && target != AutoStudioTabPlaybook {
		a.PlaybookUI.Open.Set(false)
	}
	if a.BatchUI != nil && target != AutoStudioTabBatch {
		a.BatchUI.Open.Set(false)
	}
	if a.ExpectUI != nil && target != AutoStudioTabExpect {
		a.ExpectUI.Open.Set(false)
	}
	if a.CmdBlocksUI != nil && target != AutoStudioTabCmdBlocks {
		a.CmdBlocksUI.Open.Set(false)
	}
	switch target {
	case AutoStudioTabBatch:
		a.OpenClusterBatchRunnerModal()
	case AutoStudioTabExpect:
		a.OpenExpectRulesDialog()
	case AutoStudioTabCmdBlocks:
		a.OpenCommandBlocksModal(a.ActiveTab())
	default:
		a.OpenPlaybookStudioModal()
	}
}

// CloseAllAutomationStudioTabs closes the active Automation & Cluster Center modal cleanly.
func (a *AppState) CloseAllAutomationStudioTabs() {
	if a == nil {
		return
	}
	if a.PlaybookUI != nil {
		a.PlaybookUI.Open.Set(false)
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
}

// renderUnifiedAutomationStudioHeader renders the unified title bar and 4-tab navigation strip.
func renderUnifiedAutomationStudioHeader(app *AppState, activeTab string) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
				ui.Icon(IconBolt).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
				ui.Text(func() string { return app.T("auto.center_title") }).
					Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true))
				ui.Text(func() string { return app.T("auto.center_subtitle") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
			GhostIconButton(IconClose, app.TP("conn.close"), false, func() {
				app.CloseAllAutomationStudioTabs()
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			ui.Row().Style(
				s.Gap(4),
				s.Padding(3),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Width(s.Fill),
			).Children(func() {
				tabs := []struct {
					id  string
					key string
				}{
					{AutoStudioTabPlaybook, "auto.tab_playbook"},
					{AutoStudioTabBatch, "auto.tab_batch"},
					{AutoStudioTabExpect, "auto.tab_expect"},
					{AutoStudioTabCmdBlocks, "auto.tab_cmdblocks"},
				}
				for _, item := range tabs {
					tItem := item
					isAct := activeTab == tItem.id
					bg := s.Transparent
					fg := s.Palette.TextMuted
					if isAct {
						bg = s.Palette.Accent
						fg = s.Hex("#ffffff")
					}
					ui.ButtonBase().
						OnClick(func() {
							if !isAct {
								app.SwitchAutomationStudioTab(tItem.id)
							}
						}).
						Style(
							s.Grow(1),
							s.Basis(0),
							s.Height(28),
							s.Padding(0, 10),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.Background(bg),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(app.T(tItem.key)).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
						})
				}
			})
		})
	})
}

// SendCommandToBatchTab switches to the Multi-Host Cluster Batch tab with cmd pre-populated.
func (a *AppState) SendCommandToBatchTab(cmd string) {
	cmd = strings.TrimSpace(cmd)
	if a == nil || cmd == "" {
		return
	}
	if a.BatchUI != nil {
		a.BatchUI.Command.Set(cmd)
	}
	a.SwitchAutomationStudioTab(AutoStudioTabBatch)
}

// AppendCommandToCurrentPlaybook appends cmd as a visual execution step in Playbook Studio and switches to it.
func (a *AppState) AppendCommandToCurrentPlaybook(cmd string) {
	cmd = strings.TrimSpace(cmd)
	if a == nil || a.PlaybookUI == nil || cmd == "" {
		return
	}
	sp := a.currentVisualPlaybookSpecPeek()
	sp.BuiltIn = false
	if strings.HasPrefix(sp.ID, "builtin-") {
		sp.ID = fmt.Sprintf("pb-user-%d", time.Now().UnixNano())
	}
	sp.Steps = append(sp.Steps, playbook.Step{
		Name:      truncateSingleLine(cmd, 28),
		Kind:      playbook.StepExec,
		Command:   cmd,
		TimeoutMS: 30000,
		OnError:   playbook.PolicyAbort,
	})
	a.syncVisualPlaybookSpec(sp)
	a.SwitchAutomationStudioTab(AutoStudioTabPlaybook)
	a.StatusBanner.Set(a.TP("auto.added_to_playbook") + ": " + truncateSingleLine(cmd, 36))
}

// SaveCommandToQuickBar opens the QuickBar snippet creator pre-populated with cmd.
func (a *AppState) SaveCommandToQuickBar(cmd string) {
	cmd = strings.TrimSpace(cmd)
	if a == nil || cmd == "" {
		return
	}
	a.CloseAllAutomationStudioTabs()
	a.OpenSnippetEditorModal(nil, "", cmd)
}

// InjectShellOSC133Hook injects a 1-line bash/zsh prompt hook into targetTab for exact exit-code capture.
func (a *AppState) InjectShellOSC133Hook(tab *TabSession) {
	if a == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil || tab.StreamFilter == nil {
		a.StatusBanner.Set(a.TP("auto.osc_no_tab"))
		return
	}
	const hook = `if [ -n "$BASH_VERSION" ]; then __myterm_pc(){ local ec=$?; printf '\e]133;D;%d\a\e]133;A\a' "$ec"; }; PROMPT_COMMAND="__myterm_pc${PROMPT_COMMAND:+;$PROMPT_COMMAND}"; elif [ -n "$ZSH_VERSION" ]; then precmd(){ printf '\e]133;D;%d\a\e]133;A\a' "$?"; }; fi; echo "[myterm] exit-code tracking enabled"` + "\n"
	_, _ = tab.StreamFilter.Write([]byte(hook))
	a.StatusBanner.Set(a.TP("auto.osc_injected"))
}

// AddPresetExpectRule adds and persists a 1-click ready-to-use Expect auto-response rule.
func (a *AppState) AddPresetExpectRule(presetKey string) {
	if a == nil || a.ExpectRules == nil {
		return
	}
	rule := expectrule.Rule{
		ID:             fmt.Sprintf("exp-preset-%s-%d", presetKey, time.Now().UnixNano()),
		ScopePattern:   "*",
		IsRegex:        false,
		OncePerSession: true,
		DelayMs:        60,
		Enabled:        true,
	}
	switch presetKey {
	case "ssh_yes":
		rule.Name = a.TP("expect.preset_ssh_yes")
		rule.ScopePattern = "ssh://*"
		rule.MatchPattern = "Are you sure you want to continue connecting"
		rule.SendResponse = "yes\n"
	case "yn_confirm":
		rule.Name = a.TP("expect.preset_yn")
		rule.MatchPattern = "[Y/n]"
		rule.SendResponse = "y\n"
		rule.OncePerSession = false
	case "pager_more":
		rule.Name = a.TP("expect.preset_more")
		rule.MatchPattern = "--More--"
		rule.SendResponse = " "
		rule.OncePerSession = false
	default:
		rule.Name = a.TP("expect.preset_enter")
		rule.MatchPattern = "Press Enter to continue"
		rule.SendResponse = "\r"
		rule.OncePerSession = false
	}
	cur := append([]expectrule.Rule(nil), a.ExpectRules.Peek()...)
	cur = append(cur, rule)
	a.ExpectRules.Set(cur)
	a.LoadExpectRuleIntoDraft(rule)
	_ = a.SaveVault()
	a.StatusBanner.Set(a.TP("auto.preset_added") + ": " + rule.Name)
}
