/**
 * @file sudo_and_endpoint_ui.go
 * @brief Compact URL-free endpoint label formatters (`CompactEndpoint` / `CompactTabLabel`) and
 *        unified interactive Sudo Password Intercept Modal (`RenderSudoPromptDialog`).
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net/url"
	"strings"
	"sync"

	"myterm/pkg/protocol"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// CompactEndpoint formats a connection URI into a short, human-friendly endpoint string (such as `r00t@172.16.7.205`
// or `/dev/ttyACM0`) without `scheme://`, `:••••••••` password masks, or long `?key=value` query parameters.
func CompactEndpoint(rawURI string) string {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		if q := strings.IndexByte(trimmed, '?'); q > 0 {
			return trimmed[:q]
		}
		return trimmed
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "shell", "local":
		return "Local Shell"
	case "serial":
		dev := strings.TrimSpace(u.Path)
		if dev == "" {
			dev = strings.TrimSpace(u.Host)
		}
		if baud := strings.TrimSpace(u.Query().Get("baud")); baud != "" {
			return dev + " (" + baud + ")"
		}
		return dev
	case "mydesk":
		dev := strings.Trim(u.Path, "/")
		host := u.Hostname()
		if dev != "" && host != "" {
			return dev + " @ " + host
		}
		if dev != "" {
			return dev
		}
		if qRelay := strings.TrimSpace(u.Query().Get("relay")); qRelay != "" && host != "" {
			return host + " @ " + qRelay
		}
	case "s3", "s3s":
		bkt := strings.Trim(u.Path, "/")
		host := u.Hostname()
		if bkt != "" && host != "" {
			return bkt + " · " + host
		}
		if bkt != "" {
			return bkt
		}
		return host
	}

	host := u.Hostname()
	port := u.Port()
	user := ""
	if u.User != nil {
		user = strings.TrimSpace(u.User.Username())
	}
	defPort := map[string]string{
		"ssh": "22", "sftp": "22", "scp": "22", "rsync+ssh": "22", "rsync": "873",
		"rdp": "3389", "vnc": "5900", "mydesk": "21119",
		"ftp": "21", "ftps": "990",
		"http": "80", "ws": "80", "webdav": "80",
		"https": "443", "wss": "443", "webdavs": "443",
		"telnet": "23",
	}[scheme]

	hostPort := host
	if hostPort == "" {
		hostPort = strings.Trim(u.Path, "/")
	}
	if port != "" && port != defPort {
		if strings.Contains(hostPort, ":") && !strings.HasPrefix(hostPort, "[") {
			hostPort = "[" + hostPort + "]:" + port
		} else {
			hostPort = hostPort + ":" + port
		}
	}
	if user != "" && hostPort != "" {
		return user + "@" + hostPort
	}
	return hostPort
}

// CompactTabLabel returns a concise, single-line title + endpoint label for `tab` (never exposing query strings or raw URLs).
func (a *AppState) CompactTabLabel(tab *TabSession) string {
	if tab == nil {
		return "Local Shell"
	}
	title := strings.TrimSpace(tab.Title.Peek())
	if tab.IsLocalTerm || strings.TrimSpace(tab.RawURI) == "" {
		if title != "" {
			return title
		}
		return "Local Shell"
	}
	ep := CompactEndpoint(tab.RawURI)
	if title == "" || strings.Contains(title, "://") {
		if ep != "" {
			return ep
		}
		return title
	}
	if ep == "" || strings.EqualFold(title, ep) || strings.Contains(ep, title) {
		if ep != "" {
			return ep
		}
		return title
	}
	return title + " · " + ep
}

// CompactTabLabelReactive is the reactive signal-subscribing counterpart of CompactTabLabel.
func (a *AppState) CompactTabLabelReactive(tab *TabSession) string {
	if tab == nil {
		return "Local Shell"
	}
	title := strings.TrimSpace(tab.Title.Get())
	if tab.IsLocalTerm || strings.TrimSpace(tab.RawURI) == "" {
		if title != "" {
			return title
		}
		return "Local Shell"
	}
	ep := CompactEndpoint(tab.RawURI)
	if title == "" || strings.Contains(title, "://") {
		if ep != "" {
			return ep
		}
		return title
	}
	if ep == "" || strings.EqualFold(title, ep) || strings.Contains(ep, title) {
		if ep != "" {
			return ep
		}
		return title
	}
	return title + " · " + ep
}

// IsSudoPasswordRequiredError reports whether an error or stderr string indicates that `sudo` requires interactive password entry.
func IsSudoPasswordRequiredError(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return false
	}
	return strings.Contains(low, "a password is required") ||
		strings.Contains(low, "password is required") ||
		strings.Contains(low, "a terminal is required to read the password") ||
		strings.Contains(low, "no tty present") ||
		strings.Contains(low, "[sudo] password") ||
		strings.Contains(low, "[myterm_sudo_pw]") ||
		strings.Contains(low, "sorry, try again") ||
		strings.Contains(low, "incorrect password")
}

// IsSudoNotAllowedError reports whether stderr indicates the user has no sudoers privilege
// or sudo is unavailable, requiring fallback to root / su authentication.
func IsSudoNotAllowedError(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return false
	}
	return strings.Contains(low, "is not in the sudoers file") ||
		strings.Contains(low, "user is not in the sudoers") ||
		strings.Contains(low, "not allowed to execute") ||
		strings.Contains(low, "not allowed to run sudo") ||
		strings.Contains(low, "may not run sudo") ||
		strings.Contains(low, "sudo: command not found") ||
		strings.Contains(low, "sudo: not found") ||
		strings.Contains(low, "no valid sudoers sources")
}

// EscalationCredential captures a session-scoped privilege escalation method:
// either Mode="sudo" (current user sudo password) or Mode="su" (root / privileged account + password).
type EscalationCredential struct {
	Mode     string // "sudo" or "su"
	Account  string // default "root" when Mode == "su"
	Password string
}

type escalationMeta struct {
	Mode    string
	Account string
}

var (
	tabAuthSudoTried sync.Map // map[string]bool (tabID -> already attempted SSH auth password for sudo)
	tabEscalationMap sync.Map // map[string]escalationMeta (tabID -> mode/account only; secret bytes live in zeroizable OpsState)
)

// SessionSSHAuthPassword extracts the in-memory SSH authentication password from tab.RawURI if present.
// Used strictly for Tier-1 silent sudo fallback before popping the interactive modal.
func SessionSSHAuthPassword(tab *TabSession) string {
	if tab == nil || strings.TrimSpace(tab.RawURI) == "" {
		return ""
	}
	if _, cfg, err := protocol.ParseURI(tab.RawURI); err == nil && cfg != nil {
		if pw := cfg.String("password"); pw != "" {
			return pw
		}
	}
	if u, err := url.Parse(tab.RawURI); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			return pw
		}
	}
	return ""
}

// ConsumeSessionAuthPasswordForSudo returns the SSH login password at most once per tab
// for Tier-1 automatic sudo attempt. If it fails, subsequent calls return ("", false) so
// callers immediately fall back to the interactive privilege modal.
func ConsumeSessionAuthPasswordForSudo(tab *TabSession) (string, bool) {
	if tab == nil || tab.ID == "" {
		return "", false
	}
	pw := SessionSSHAuthPassword(tab)
	if pw == "" {
		return "", false
	}
	if _, already := tabAuthSudoTried.LoadOrStore(tab.ID, true); already {
		return "", false
	}
	return pw, true
}

// ResetSessionAuthPasswordSudoAttempt clears the Tier-1 attempt marker (e.g. on reconnect or tab close).
func ResetSessionAuthPasswordSudoAttempt(tabID string) {
	if tabID != "" {
		tabAuthSudoTried.Delete(tabID)
		tabEscalationMap.Delete(tabID)
	}
}

// CachedSessionEscalation returns any remembered privilege credential on tab.
func (a *AppState) CachedSessionEscalation(tab *TabSession) (EscalationCredential, bool) {
	if tab == nil {
		return EscalationCredential{}, false
	}
	pw := a.CachedSessionSudoPassword(tab)
	if pw == "" {
		tabEscalationMap.Delete(tab.ID)
		return EscalationCredential{}, false
	}
	if v, ok := tabEscalationMap.Load(tab.ID); ok {
		meta := v.(escalationMeta)
		return EscalationCredential{Mode: meta.Mode, Account: meta.Account, Password: pw}, true
	}
	return EscalationCredential{Mode: "sudo", Password: pw}, true
}

// SetCachedSessionEscalation remembers or clears the privilege credential for tab in zeroizable RAM.
func (a *AppState) SetCachedSessionEscalation(tab *TabSession, cred EscalationCredential) {
	if tab == nil {
		return
	}
	if cred.Password == "" {
		tabEscalationMap.Delete(tab.ID)
		a.SetCachedSessionSudoPassword(tab, "")
		return
	}
	if cred.Mode != "su" {
		cred.Mode = "sudo"
	} else if strings.TrimSpace(cred.Account) == "" {
		cred.Account = "root"
	}
	tabEscalationMap.Store(tab.ID, escalationMeta{Mode: cred.Mode, Account: cred.Account})
	a.SetCachedSessionSudoPassword(tab, cred.Password)
}

func isEscalationAuthFailureText(errDetail string) bool {
	low := strings.ToLower(errDetail)
	return strings.Contains(low, "incorrect password") ||
		strings.Contains(low, "authentication failure") ||
		strings.Contains(low, "sorry, try again") ||
		strings.Contains(low, "auth failed")
}

// WrapRemotePrivilegeCommand wraps rawShellCmd for execution via either sudo -S or su (root/account).
func WrapRemotePrivilegeCommand(rawShellCmd string, cred EscalationCredential) (execCmd string, stdinPayload string) {
	if cred.Mode == "su" {
		acct := strings.TrimSpace(cred.Account)
		if acct == "" {
			acct = "root"
		}
		// Use script/python3 PTY bridge when available so su accepts password over non-TTY SSH exec channels.
		inner := fmt.Sprintf("su - %s -s /bin/sh -c %s", shellQuoteArg(acct), shellQuoteArg(rawShellCmd))
		execCmd = fmt.Sprintf(`if command -v script >/dev/null 2>&1; then script -qec %s /dev/null; else %s; fi`, shellQuoteArg(inner), inner)
		return execCmd, cred.Password + "\n"
	}
	return "sudo -S -p '' sh -c " + shellQuoteArg(rawShellCmd), cred.Password + "\n"
}

// SudoPromptUIState holds reactive state for the unified Sudo Privilege Escalation Intercept Modal.
type SudoPromptUIState struct {
	Open            *ui.Signal[bool]
	Mode            *ui.Signal[string] // "sudo" or "su"
	AccountInput    *ui.Signal[string] // default "root" in "su" mode
	TargetLabel     *ui.Signal[string]
	CommandPreview  *ui.Signal[string]
	ErrorBanner     *ui.Signal[string]
	PasswordInput   *ui.Signal[string]
	RememberSession *ui.Signal[bool]
	HostWindowKey   *ui.Signal[string]

	mu           sync.Mutex
	tabID        string
	onSubmit     func(password string)
	onSubmitCred func(cred EscalationCredential)
}

// NewSudoPromptUIState constructs reactive state for the 3-Tier Privilege Escalation Modal.
func NewSudoPromptUIState() *SudoPromptUIState {
	return &SudoPromptUIState{
		Open:            ui.NewSignal(false),
		Mode:            ui.NewSignal("sudo"),
		AccountInput:    ui.NewSignal("root"),
		TargetLabel:     ui.NewSignal(""),
		CommandPreview:  ui.NewSignal(""),
		ErrorBanner:     ui.NewSignal(""),
		PasswordInput:   ui.NewSignal(""),
		RememberSession: ui.NewSignal(false),
		HostWindowKey:   ui.NewSignal(modalHostMain),
	}
}

// CachedSessionSudoPassword returns any in-memory sudo password previously remembered on `tab` during this session.
func (a *AppState) CachedSessionSudoPassword(tab *TabSession) string {
	if tab == nil || tab.OpsState == nil {
		return ""
	}
	return tab.OpsState.CachedSudoString()
}

// SetCachedSessionSudoPassword stores or clears `tab`'s in-memory sudo password in a zeroizable byte buffer (never persisted to disk).
func (a *AppState) SetCachedSessionSudoPassword(tab *TabSession, pw string) {
	if tab == nil {
		return
	}
	if pw == "" && tab.ID != "" {
		tabEscalationMap.Delete(tab.ID)
	}
	if tab.OpsState == nil {
		if pw == "" {
			return
		}
		tab.OpsState = NewOpsManagerState()
	}
	tab.OpsState.SetCachedSudoBytes(pw)
}

// RequestSudoPasswordModal opens the Privilege Escalation Modal (backwards-compatible wrapper).
func (a *AppState) RequestSudoPasswordModal(tab *TabSession, commandPreview, errDetail string, onConfirm func(password string)) {
	a.RequestPrivilegeModal(tab, commandPreview, errDetail, func(cred EscalationCredential) {
		if onConfirm != nil {
			onConfirm(cred.Password)
		}
	})
}

// RequestPrivilegeModal opens the 3-tier Privilege Escalation Modal. When errDetail indicates the
// current user is not in sudoers, it automatically switches to root / su mode.
func (a *AppState) RequestPrivilegeModal(tab *TabSession, commandPreview, errDetail string, onConfirm func(cred EscalationCredential)) {
	if a == nil || a.SudoUI == nil {
		return
	}
	if tab != nil && (isEscalationAuthFailureText(errDetail) || IsSudoNotAllowedError(errDetail)) {
		a.SetCachedSessionEscalation(tab, EscalationCredential{})
	}
	if tab != nil && onConfirm != nil && !IsSudoNotAllowedError(errDetail) && !isEscalationAuthFailureText(errDetail) && a.CachedSessionSudoPassword(tab) == "" {
		if authPW, ok := ConsumeSessionAuthPasswordForSudo(tab); ok {
			cred := EscalationCredential{Mode: "sudo", Password: authPW}
			if a.SudoUI.RememberSession != nil && a.SudoUI.RememberSession.Peek() {
				a.SetCachedSessionEscalation(tab, cred)
			}
			onConfirm(cred)
			return
		}
	}
	st := a.SudoUI
	target := a.CompactTabLabel(tab)
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}

	st.mu.Lock()
	st.tabID = tabID
	st.onSubmit = nil
	st.onSubmitCred = onConfirm
	st.mu.Unlock()

	mode := "sudo"
	cleanErr := strings.TrimSpace(errDetail)
	if IsSudoNotAllowedError(cleanErr) {
		mode = "su"
		cleanErr = a.TP("sudo.no_sudoers_hint")
	} else {
		cleanErr = truncateUTF8Runes(cleanErr, 180)
	}
	st.Mode.Set(mode)
	if strings.TrimSpace(st.AccountInput.Peek()) == "" {
		st.AccountInput.Set("root")
	}
	st.TargetLabel.Set(target)
	st.CommandPreview.Set(strings.TrimSpace(commandPreview))
	st.ErrorBanner.Set(cleanErr)
	st.PasswordInput.Set("")
	if st.HostWindowKey != nil {
		preferred := ""
		if tabID != "" && a.IsTabDetachedOSPeek(tabID) {
			preferred = "tab:" + tabID
		}
		st.HostWindowKey.Set(a.ResolveActiveModalHostKey(preferred))
	}
	st.Open.Set(true)
}

// SubmitSudoPasswordModal validates the entered credential, optionally caches it in session RAM, and executes the queued callback.
func (a *AppState) SubmitSudoPasswordModal() bool {
	if a == nil || a.SudoUI == nil {
		return false
	}
	st := a.SudoUI
	pw := st.PasswordInput.Peek()
	if pw == "" {
		st.ErrorBanner.Set(a.TP("sudo.err_empty"))
		return false
	}
	mode := st.Mode.Peek()
	if mode != "su" {
		mode = "sudo"
	}
	acct := strings.TrimSpace(st.AccountInput.Peek())
	if mode == "su" && acct == "" {
		acct = "root"
	}
	cred := EscalationCredential{
		Mode:     mode,
		Account:  acct,
		Password: pw,
	}

	st.mu.Lock()
	tabID := st.tabID
	cb := st.onSubmit
	cbCred := st.onSubmitCred
	st.tabID = ""
	st.onSubmit = nil
	st.onSubmitCred = nil
	st.mu.Unlock()

	st.PasswordInput.Set("")
	st.Open.Set(false)

	if tabID != "" {
		if tab := a.findTabByIDPeek(tabID); tab != nil {
			if st.RememberSession.Peek() {
				a.SetCachedSessionEscalation(tab, cred)
			} else {
				a.SetCachedSessionEscalation(tab, EscalationCredential{})
			}
		} else if !st.RememberSession.Peek() {
			tabEscalationMap.Delete(tabID)
		}
	}
	if cbCred != nil {
		cbCred(cred)
	} else if cb != nil {
		cb(pw)
	}
	return true
}


// CancelSudoPasswordModal dismisses the privilege modal and clears all attached callbacks and tab references.
func (a *AppState) CancelSudoPasswordModal() {
	if a == nil || a.SudoUI == nil {
		return
	}
	st := a.SudoUI
	st.mu.Lock()
	st.tabID = ""
	st.onSubmit = nil
	st.onSubmitCred = nil
	st.mu.Unlock()
	st.PasswordInput.Set("")
	st.Open.Set(false)
}

// RenderSudoPromptDialog mounts the top-layer Sudo Password Intercept Modal dialog on the main window.
func RenderSudoPromptDialog(app *AppState) {
	RenderSudoPromptDialogForHost(app, modalHostMain)
}

// RenderSudoPromptDialogForHost mounts the Sudo Password Intercept Modal scoped exclusively to hostKey.
func RenderSudoPromptDialogForHost(app *AppState, hostKey string) {
	if app == nil || app.SudoUI == nil {
		return
	}
	st := app.SudoUI

	cancelFn := func() {
		app.CancelSudoPasswordModal()
	}

	ui.Show(func() bool {
		return app.EffectiveModalHostKeyReactive(st.HostWindowKey) == hostKey
	}, func() {
		ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
			backdrop.Style(
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Padding(20),
				s.Background(StudioModalBackdropColor()),
			)
			ApplyCompactDialogPanelStyle(panel, 480)
			panel.Style(s.Overflow(s.Clip)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					target := st.TargetLabel.Get()
					cmdStr := st.CommandPreview.Get()

					ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
						// Header
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
							ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Icon(IconLock).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Warning), s.Shrink(0))
								ui.Text(app.T("sudo.title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
								InfoHelpPopover(app, func() string { return app.T("sudo.subtitle") })
							})
							GhostIconButton(IconClose, app.TP("about.close"), false, cancelFn)
						})

						// Compact Target & Command Card (hidden when both target and command are empty)
						if target != "" || cmdStr != "" {
							ui.Column().Style(
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Gap(4),
								s.Radius(5),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								if target != "" {
									ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
										ui.Text(app.T("sudo.target_lbl")+":").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
										ui.Text(target).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
									})
								}
								if cmdStr != "" {
									ui.Text("$ "+cmdStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
								}
							})
						}

						ui.Show(func() bool { return st.ErrorBanner.Get() != "" }, func() {
							ui.Text(st.ErrorBanner).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger), s.SingleLine(true))
						})

						// Segmented mode toggle: sudo password vs root/su account fallback
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(3), s.Radius(6),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Gap(4),
						).Children(func() {
							for _, m := range []struct {
								id    string
								label string
							}{
								{"sudo", app.T("sudo.mode_sudo")},
								{"su", app.T("sudo.mode_su")},
							} {
								m := m
								active := st.Mode.Get() == m.id
								bg := s.Transparent
								fg := s.Palette.TextMuted
								if active {
									bg = s.Palette.Accent
									fg = s.Palette.AccentText
								}
								ui.ButtonBase().Label(m.label).OnClick(func() {
									st.Mode.Set(m.id)
								}).Style(
									s.Grow(1), s.Padding(5, 8), s.Radius(4),
									s.Background(bg), s.Justify(s.Center), s.Align(s.Center),
									s.Cursor(s.CursorPointer),
								).Children(func() {
									ui.Text(m.label).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
								})
							}
						})

						if st.Mode.Get() == "su" {
							ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
								ui.Text(app.T("sudo.root_user_lbl")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								ui.TextInput(st.AccountInput).Placeholder(app.T("sudo.root_user_ph")).Style(
									s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
									s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									s.FontSize(12), s.TextColor(s.Palette.Text),
								)
							})
						}

						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							pwLbl, pwPh := app.T("sudo.pw_lbl"), app.T("sudo.pw_ph")
							if st.Mode.Get() == "su" {
								pwLbl, pwPh = app.T("sudo.su_pass_lbl"), app.T("sudo.su_pass_ph")
							}
							ui.Text(pwLbl).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							PasswordInputWithEye(app, st.PasswordInput, PasswordInputOptions{
								Placeholder: pwPh,
								AutoFocus:   true,
								OnSubmit:    func() { app.SubmitSudoPasswordModal() },
								OuterStyle:  []s.Attr{s.Width(s.Fill)},
							})
						})

						ui.Checkbox(st.RememberSession, app.T("sudo.remember_sess"))

						ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
							SecondaryButton(app.T("sudo.cancel"), cancelFn)
							ui.PrimaryButton(app.T("sudo.authorize")).OnClick(func() {
								app.SubmitSudoPasswordModal()
							})
						})
					})
				})
			})
		})
	})
}
