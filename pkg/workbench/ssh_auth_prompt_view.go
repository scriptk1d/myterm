/**
 * @file ssh_auth_prompt_view.go
 * @brief Interactive SSH MFA / 2FA (`Keyboard-Interactive`), dynamic password, encrypted private-key passphrase,
 *        and 1-click RFC 6238 TOTP code generation modal dialog.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/totp"
)

type sshPromptResult struct {
	answers []string
	err     error
}

// SSHAuthPromptUIState drives the live interactive SSH 2FA / OTP / Bastion / Key-Passphrase challenge modal.
type SSHAuthPromptUIState struct {
	Open        *ui.Signal[bool]
	Kind        *ui.Signal[string]
	Target      *ui.Signal[string]
	User        *ui.Signal[string]
	Instruction *ui.Signal[string]
	TOTPSecret  *ui.Signal[string]
	Questions   *ui.Signal[[]protocol.AuthPromptQuestion]
	AnswerSigs  []*ui.Signal[string]

	mu       sync.Mutex
	activeCh chan sshPromptResult
}

// NewSSHAuthPromptUIState initializes reactive signals for interactive SSH authentication prompts.
func NewSSHAuthPromptUIState() *SSHAuthPromptUIState {
	ans := make([]*ui.Signal[string], 8)
	for i := range ans {
		ans[i] = ui.NewSignal("")
	}
	return &SSHAuthPromptUIState{
		Open:        ui.NewSignal(false),
		Kind:        ui.NewSignal(""),
		Target:      ui.NewSignal(""),
		User:        ui.NewSignal(""),
		Instruction: ui.NewSignal(""),
		TOTPSecret:  ui.NewSignal(""),
		Questions:   ui.NewSignalFunc([]protocol.AuthPromptQuestion{}, nil),
		AnswerSigs:  ans,
	}
}

// PromptSSHAuthChallenge opens the SSH authentication modal on the UI thread and blocks the background
// SSH handshake goroutine safely until the user submits answers, cancels, or `ctx` expires.
func (a *AppState) PromptSSHAuthChallenge(ctx context.Context, req protocol.AuthPromptRequest) ([]string, error) {
	if a == nil || a.SSHAuthUI == nil {
		return nil, errors.New("ssh interactive prompt unavailable")
	}
	if a.SSHAuthResponderHook != nil {
		return a.SSHAuthResponderHook(ctx, req)
	}

	st := a.SSHAuthUI
	respCh := make(chan sshPromptResult, 1)

	st.mu.Lock()
	if st.activeCh != nil {
		select {
		case st.activeCh <- sshPromptResult{err: errors.New("superseded by newer SSH authentication prompt")}:
		default:
		}
	}
	st.activeCh = respCh
	st.mu.Unlock()

	qCopy := append([]protocol.AuthPromptQuestion(nil), req.Questions...)
	if len(qCopy) > len(st.AnswerSigs) {
		qCopy = qCopy[:len(st.AnswerSigs)]
	}

	a.PostUI(func() {
		st.Kind.Set(req.Kind)
		st.Target.Set(req.Target)
		st.User.Set(req.User)
		st.Instruction.Set(req.Instruction)
		st.TOTPSecret.Set(req.TOTPSecret)
		for i := range st.AnswerSigs {
			if i < len(qCopy) {
				st.AnswerSigs[i].Set(qCopy[i].DefaultValue)
			} else {
				st.AnswerSigs[i].Set("")
			}
		}
		st.Questions.Set(qCopy)
		st.Open.Set(true)
	})

	select {
	case <-ctx.Done():
		a.cancelSSHAuthPromptIfActive(respCh)
		return nil, ctx.Err()
	case res := <-respCh:
		return res.answers, res.err
	}
}

// Clear scrubs all transient OTP secrets, challenge prompts, and entered answers from the SSH auth modal signals.
func (st *SSHAuthPromptUIState) Clear() {
	if st == nil {
		return
	}
	st.Open.Set(false)
	st.TOTPSecret.Set("")
	st.Instruction.Set("")
	st.Questions.Set(nil)
	for i := range st.AnswerSigs {
		st.AnswerSigs[i].Set("")
	}
}

func (a *AppState) cancelSSHAuthPromptIfActive(targetCh chan sshPromptResult) {
	if a == nil || a.SSHAuthUI == nil || targetCh == nil {
		return
	}
	st := a.SSHAuthUI
	st.mu.Lock()
	if st.activeCh != targetCh {
		st.mu.Unlock()
		return
	}
	st.activeCh = nil
	st.mu.Unlock()
	a.PostUI(func() {
		st.Clear()
	})
	select {
	case targetCh <- sshPromptResult{err: errors.New("authentication prompt expired")}:
	default:
	}
}

// SubmitSSHAuthPrompt collects entered challenge answers on the UI thread, scrubs modal inputs, and unblocks the waiting SSH handshake.
func (a *AppState) SubmitSSHAuthPrompt() {
	if a == nil || a.SSHAuthUI == nil {
		return
	}
	st := a.SSHAuthUI
	qs := st.Questions.Peek()
	out := make([]string, len(qs))
	for i := range qs {
		if i < len(st.AnswerSigs) {
			out[i] = st.AnswerSigs[i].Peek()
		}
	}
	st.Clear()

	st.mu.Lock()
	ch := st.activeCh
	st.activeCh = nil
	st.mu.Unlock()
	if ch != nil {
		select {
		case ch <- sshPromptResult{answers: out}:
		default:
		}
	}
}

// CancelSSHAuthPrompt dismisses the SSH authentication dialog, scrubs secrets, and aborts the waiting SSH handshake cleanly.
func (a *AppState) CancelSSHAuthPrompt() {
	if a == nil || a.SSHAuthUI == nil {
		return
	}
	st := a.SSHAuthUI
	a.PostUI(func() {
		st.Clear()
	})
	st.mu.Lock()
	ch := st.activeCh
	st.activeCh = nil
	st.mu.Unlock()
	if ch != nil {
		select {
		case ch <- sshPromptResult{err: errors.New("authentication cancelled by user")}:
		default:
		}
	}
}

// FillTOTPIntoSSHAuthPrompt computes a live RFC 6238 TOTP code from `st.TOTPSecret` and populates the matching OTP answer field.
func (a *AppState) FillTOTPIntoSSHAuthPrompt() {
	if a == nil || a.SSHAuthUI == nil {
		return
	}
	st := a.SSHAuthUI
	sec := strings.TrimSpace(st.TOTPSecret.Peek())
	if sec == "" {
		a.StatusBanner.Set(a.TP("sshauth.totp_empty"))
		return
	}
	code, rem, err := totp.GenerateNow(sec)
	if err != nil {
		a.StatusBanner.Set("TOTP error: " + err.Error())
		return
	}
	qs := st.Questions.Peek()
	filled := false
	for i, q := range qs {
		if i < len(st.AnswerSigs) && totp.LooksLikeOTPChallenge(q.Prompt) {
			st.AnswerSigs[i].Set(code)
			filled = true
		}
	}
	if !filled && len(qs) > 0 {
		idx := len(qs) - 1
		if idx < len(st.AnswerSigs) {
			st.AnswerSigs[idx].Set(code)
		}
	}
	a.StatusBanner.Set(fmt.Sprintf("Generated RFC 6238 TOTP (%ds remaining)", rem))
}

// RenderSSHAuthPromptDialog mounts the interactive SSH 2FA / OTP / Bastion / Key-Passphrase modal dialog.
func RenderSSHAuthPromptDialog(app *AppState) {
	if app == nil || app.SSHAuthUI == nil {
		return
	}
	st := app.SSHAuthUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "sshauth.title", 480, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.45)}))

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			qs := st.Questions.Get()
			target := st.Target.Get()
			instr := strings.TrimSpace(st.Instruction.Get())

			ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent))
						ui.Text(app.T("sshauth.title")).Style(s.FontSize(14.5), s.FontWeight(s.Semibold))
					})
					RenderStudioHeaderRightControls(app, "sshauth.title", 480, 0, app.TP("conn.close"), func() {
						app.CancelSSHAuthPrompt()
					})
				})

				ui.Column().Style(
					s.Padding(8, 10),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(3),
					s.Width(s.Fill),
				).Children(func() {
					ui.Text(target).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
					if instr != "" {
						ui.Text(instr).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					}
				})

				RenderSSHAuthPromptKeyringBar(app, target, st.User.Get(), st.Kind.Get())

				for idx, qItem := range qs {
					if idx >= len(st.AnswerSigs) {
						break
					}
					sig := st.AnswerSigs[idx]
					qPrompt := strings.TrimSpace(qItem.Prompt)
					if qPrompt == "" {
						qPrompt = fmt.Sprintf("Response #%d", idx+1)
					}
					echo := qItem.Echo
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(qPrompt).Style(s.FontSize(11.5), s.FontWeight(s.Medium))
						if !echo {
							PasswordInputWithEye(app, sig, PasswordInputOptions{
								Placeholder: qPrompt,
								Font:        "monospace",
								Height:      28,
								OnSubmit:    func() { app.SubmitSSHAuthPrompt() },
								OuterStyle:  []s.Attr{s.Width(s.Fill)},
							})
						} else {
							ui.TextInput(sig).
								Placeholder(qPrompt).
								OnSubmit(func() { app.SubmitSSHAuthPrompt() }).
								Style(s.Font("monospace"), s.Width(s.Fill))
						}
					})
				}

				// Optional inline TOTP secret helper (pre-filled from bookmark or pasted on the fly)
				ui.Column().Style(
					s.Padding(8, 10),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(5),
					s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("sshauth.totp_helper")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						PasswordInputWithEye(app, st.TOTPSecret, PasswordInputOptions{
							Placeholder: "Base32 TOTP Secret or otpauth://...",
							Font:        "monospace",
							Height:      28,
							OuterStyle:  []s.Attr{s.Grow(1), s.MinWidth(0)},
						})
						GhostPillButton(app.T("sshauth.fill_totp"), app.TP("sshauth.fill_totp"), true, func() {
							app.FillTOTPIntoSSHAuthPrompt()
						})
					})
				})

				ui.Divider()

				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Button(app.T("conn.cancel")).OnClick(func() {
						app.CancelSSHAuthPrompt()
					})
					ui.PrimaryButton(app.T("sshauth.submit")).OnClick(func() {
						app.SubmitSSHAuthPrompt()
					})
				})
			})
		})
	})
}
