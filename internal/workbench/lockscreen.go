/**
 * @file lockscreen.go
 * @brief Full-window blackout privacy lock screen with PBKDF2-SHA256 & brute-force cooldown.
 * @ingroup workbench
 */
package workbench

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/vault"
)

// SessionLockState holds cryptographic session-lock credentials, setup stage,
// show/hide password toggle, and brute-force exponential backoff state for workspace privacy lock.
type SessionLockState struct {
	// Stage is "locked" when guarding an active locked workspace, or "setup" when prompting
	// the user to define a Lock Password for the first time before engaging the lock.
	Stage                *ui.Signal[string]
	WorkspaceLockEngaged *ui.Signal[bool]
	QuitBlockedPrompt    *ui.Signal[bool]
	ConfirmInput         *ui.Signal[string]
	AlsoEncryptVault     *ui.Signal[bool]
	RevealPassword       *ui.Signal[bool]
	FailedAttempts       *ui.Signal[int]
	CooldownUntilUnix    *ui.Signal[int64]
	ClockText            *ui.Signal[string]

	lockMu sync.Mutex
	salt   []byte
	hash   []byte // 32-byte PBKDF2-HMAC-SHA256 digest of dedicated session lock password
}

func NewSessionLockState() *SessionLockState {
	return &SessionLockState{
		Stage:                ui.NewSignal("locked"),
		WorkspaceLockEngaged: ui.NewSignal(false),
		QuitBlockedPrompt:    ui.NewSignal(false),
		ConfirmInput:         ui.NewSignal(""),
		AlsoEncryptVault:  ui.NewSignal(false),
		RevealPassword:    ui.NewSignal(false),
		FailedAttempts:    ui.NewSignal(0),
		CooldownUntilUnix: ui.NewSignal[int64](0),
		ClockText:         ui.NewSignal(time.Now().Format("15:04:05")),
	}
}

// IsLockedAgainstQuit reports whether an active locked workbench is guarding running sessions against unauthorized exit.
func (a *AppState) IsLockedAgainstQuit() bool {
	if a == nil || a.ScreenLocked == nil || !a.ScreenLocked.Peek() {
		return false
	}
	if a.LockState == nil {
		return false
	}
	return a.LockState.WorkspaceLockEngaged.Peek() && a.LockState.Stage.Peek() == "locked"
}

// NotifyQuitBlockedWhileLocked surfaces the lock-screen security prompt and restores window focus if hidden in tray.
func (a *AppState) NotifyQuitBlockedWhileLocked() {
	if a == nil {
		return
	}
	if a.CloseGuardUI != nil {
		a.CloseGuardUI.Open.Set(false)
	}
	a.RestoreFromSystemTray()
	if a.LockState != nil {
		a.LockState.QuitBlockedPrompt.Set(true)
	}
	a.LockError.Set(a.TP("lock.quit_blocked_err"))
}

// HasLockCredential reports whether either an AES-256-GCM Vault Master Password or a dedicated
// Session Lock Password has been configured.
func (a *AppState) HasLockCredential() bool {
	if a.VaultEncrypted.Peek() || a.MasterPassword != "" {
		return true
	}
	if a.MemEnclave != nil && a.MemEnclave.HasKey() {
		return true
	}
	return a.LockState != nil && len(a.LockState.hash) == 32
}

// SetSessionLockPassword configures a dedicated salted PBKDF2-HMAC-SHA256 session lock password
// (usable independently even when the on-disk vault is unencrypted).
func (a *AppState) SetSessionLockPassword(pw string) error {
	pw = strings.TrimSpace(pw)
	if len(pw) < 1 {
		return fmt.Errorf("lock password cannot be empty")
	}
	if a.LockState == nil {
		a.LockState = NewSessionLockState()
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	a.LockState.salt = salt
	a.LockState.hash = pbkdf2.Key([]byte(pw), salt, 60_000, 32, sha256.New)
	_ = a.EnrollLockEnclavePassword(pw)
	return nil
}

func (a *AppState) verifySessionLockPassword(pw string) bool {
	if a.LockState == nil || len(a.LockState.hash) != 32 || len(a.LockState.salt) == 0 {
		return false
	}
	candidate := pbkdf2.Key([]byte(pw), a.LockState.salt, 60_000, 32, sha256.New)
	return subtle.ConstantTimeCompare(candidate, a.LockState.hash) == 1
}

// LockWorkspaceNow engages Full-Window Workspace Privacy Lock.
//   - If a Vault Master Password or Session Lock Password already exists, locks immediately in 1 step ("locked").
//   - If neither exists yet, opens the full-screen blackout shield in "setup" mode so the user sets a lock password
//     right away (preventing any unauthorized passerby from inventing a password to unlock!).
func (a *AppState) LockWorkspaceNow() {
	if a == nil {
		return
	}
	if a.LockState == nil {
		a.LockState = NewSessionLockState()
	}
	// Dismiss transient popups before engaging lock shield
	a.NewConnOpen.Set(false)
	a.RelayDialogOpen.Set(false)
	a.KeyringState().Open.Set(false)
	a.QuickCryptoState().Open.Set(false)
	getV220Aux(a).sshCfgTabOpen.Set(false)
	a.LockAllKeyringVaults()
	a.CommandPalette.Open.Set(false)
	if a.Settings != nil {
		a.Settings.DialogOpen.Set(false)
		a.Settings.PasteGuardOpen.Set(false)
	}
	if a.FilePicker != nil {
		a.FilePicker.Open.Set(false)
	}
	if a.SnippetIO != nil {
		a.SnippetIO.Open.Set(false)
	}
	if a.HexReplayModal != nil {
		a.HexReplayModal.Open.Set(false)
	}
	if a.CmdBlocksUI != nil {
		a.CmdBlocksUI.Open.Set(false)
	}
	if a.BatchUI != nil {
		a.BatchUI.Open.Set(false)
	}
	if a.MigrationUI != nil {
		a.MigrationUI.Open.Set(false)
	}
	if a.DiffUI != nil {
		a.DiffUI.Open.Set(false)
	}
	if a.PathDiagUI != nil {
		a.PathDiagUI.Open.Set(false)
	}
	if a.PlaybookUI != nil {
		a.PlaybookUI.Open.Set(false)
	}
	if a.CronEditUI != nil {
		a.CronEditUI.Open.Set(false)
	}
	if a.SudoUI != nil {
		a.SudoUI.PasswordInput.Set("")
		a.SudoUI.Open.Set(false)
	}
	if a.SSHAuthUI != nil {
		a.CancelSSHAuthPrompt()
	}
	if a.HTTPFileShareUI != nil && !a.HTTPFileShareUI.Running.Peek() {
		a.HTTPFileShareUI.AccessPIN.Set("")
	}
	if a.MyDeskUI != nil && a.MyDeskUI.RelayMgr != nil {
		a.MyDeskUI.RelayMgr.DraftToken.Set("")
		a.MyDeskUI.RelayMgr.ModalOpen.Set(false)
	}
	if a.PortTunnelUI != nil {
		a.PortTunnelUI.RelayToken.Set("")
	}
	DismissAndScrubElevationModals(a)
	if a.RsyncUI != nil {
		a.RsyncUI.Open.Set(false)
	}
	if a.TmuxUI != nil {
		a.TmuxUI.Open.Set(false)
	}
	if a.NetDiag != nil {
		a.NetDiag.SudoPass.Set("")
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.OpsState != nil {
			t.OpsState.WipeSudoSecrets()
		}
	}
	ClearS3WorkbenchTabSecrets()
	a.PurgeBuiltinSSHAgent()
	a.DisconnectLocalAgentSocketClients()
	if a.S3UI != nil {
		a.S3UI.PurgeInMemorySecrets()
	}

	a.LockPinInput.Set("")
	a.LockState.ConfirmInput.Set("")
	a.LockState.RevealPassword.Set(false)
	a.LockError.Set("")
	a.LockState.ClockText.Set(time.Now().Format("15:04:05"))

	a.LockState.QuitBlockedPrompt.Set(false)
	if a.HasLockCredential() {
		if sealErr := a.SealWorkspaceMemoryOnLock(); sealErr != nil {
			a.StatusBanner.Set("Lock RAM seal notice: " + sealErr.Error())
		}
		a.LockState.Stage.Set("locked")
		a.LockState.WorkspaceLockEngaged.Set(true)
	} else {
		a.LockState.Stage.Set("setup")
		a.LockState.WorkspaceLockEngaged.Set(false)
	}
	a.ScreenLocked.Set(true)
	a.RefreshSystemTrayMenu()
}

// AttemptUnlockWorkspace verifies candidatePw against the active Vault Master Password or Session Lock Password
// in constant time, enforcing exponential brute-force cooldown after 3 consecutive failed tries.
func (a *AppState) AttemptUnlockWorkspace(candidatePw string) bool {
	if a == nil {
		return false
	}
	if a.LockState == nil {
		a.LockState = NewSessionLockState()
	}
	a.LockState.lockMu.Lock()
	nowUnix := time.Now().Unix()
	until := a.LockState.CooldownUntilUnix.Peek()
	a.LockState.lockMu.Unlock()
	if until > nowUnix {
		rem := until - nowUnix
		a.LockError.Set(fmt.Sprintf("%s (%ds)", a.TP("lock.cooldown_err"), rem))
		return false
	}
	if candidatePw == "" {
		a.LockError.Set(a.TP("lock.empty_err"))
		return false
	}

	// 0. First check X25519 + AES-256-GCM Anti-Memory-Dump RAM Enclave (if active session RAM is sealed!)
	if a.MemEnclave != nil && a.MemEnclave.IsSealed() {
		if ok, err := a.UnsealWorkspaceMemoryOnUnlock(candidatePw); err == nil && ok {
			a.resetLockSuccess()
			a.StatusBanner.Set(a.TP("lock.unlocked_banner"))
			return true
		}
		a.recordFailedUnlockAttempt()
		return false
	}

	// 1. Check startup encrypted on-disk vault when MasterPassword is not yet loaded into memory
	if a.VaultEncrypted.Peek() && a.MasterPassword == "" {
		if p, encrypted, err := vault.Load(a.VaultPath, candidatePw); err == nil && encrypted {
			a.MasterPassword = candidatePw
			_ = a.EnrollLockEnclavePassword(candidatePw)
			a.VaultEncrypted.Set(true)
			a.applyVaultPayload(p)
			a.RefreshVaultMetadata()
			a.resetLockSuccess()
			a.StatusBanner.Set(a.TP("lock.unlocked_banner"))
			return true
		}
		a.recordFailedUnlockAttempt()
		return false
	}

	// 2. Constant-time check against in-memory Vault MasterPassword (if set)
	if a.MasterPassword != "" {
		hA := sha256.Sum256([]byte(candidatePw))
		hB := sha256.Sum256([]byte(a.MasterPassword))
		if subtle.ConstantTimeCompare(hA[:], hB[:]) == 1 {
			a.resetLockSuccess()
			a.StatusBanner.Set(a.TP("lock.unlocked_banner"))
			return true
		}
	}

	// 3. Constant-time PBKDF2 check against dedicated Session Lock Password (if set)
	if a.verifySessionLockPassword(candidatePw) {
		a.resetLockSuccess()
		a.StatusBanner.Set(a.TP("lock.unlocked_banner"))
		return true
	}

	a.recordFailedUnlockAttempt()
	return false
}

func (a *AppState) resetLockSuccess() {
	a.LockPinInput.Set("")
	if a.LockState != nil {
		a.LockState.lockMu.Lock()
		a.LockState.FailedAttempts.Set(0)
		a.LockState.CooldownUntilUnix.Set(0)
		a.LockState.lockMu.Unlock()
		a.LockState.WorkspaceLockEngaged.Set(false)
		a.LockState.QuitBlockedPrompt.Set(false)
		a.LockState.ConfirmInput.Set("")
		a.LockState.RevealPassword.Set(false)
	}
	a.LockError.Set("")
	a.ScreenLocked.Set(false)
	a.RefreshSystemTrayMenu()
	a.RecordUserActivity()
}

func (a *AppState) recordFailedUnlockAttempt() {
	if a.LockState == nil {
		a.LockState = NewSessionLockState()
	}
	a.LockState.lockMu.Lock()
	fails := a.LockState.FailedAttempts.Peek() + 1
	a.LockState.FailedAttempts.Set(fails)
	var cooldownSec int64
	if fails >= 3 {
		cooldownSec = 5
		if fails >= 5 {
			cooldownSec = 15
		}
		if fails >= 7 {
			cooldownSec = 30
		}
		a.LockState.CooldownUntilUnix.Set(time.Now().Unix() + cooldownSec)
	}
	a.LockState.lockMu.Unlock()
	a.LockPinInput.Set("")

	if cooldownSec > 0 {
		a.LockError.Set(fmt.Sprintf("%s (%ds)", a.TP("lock.cooldown_err"), cooldownSec))
		return
	}
	a.LockError.Set(fmt.Sprintf("%s (#%d)", a.TP("lock.wrong_err"), fails))
}

// RenderWorkspaceLockScreen renders a full-window opaque privacy & cryptographic lock shield
// that completely replaces the workspace render tree while background sessions/relays/transfers keep running.
func RenderWorkspaceLockScreen(app *AppState) {
	if app.LockState == nil {
		app.LockState = NewSessionLockState()
	}
	ls := app.LockState

	// Live 1-second clock & cooldown countdown updater while locked
	c := ui.Current()
	var tick func()
	var cancelTick func()
	tick = func() {
		cancelTick = c.After(1*time.Second, func() {
			ls.ClockText.Set(time.Now().Format("15:04:05"))
			if until := ls.CooldownUntilUnix.Peek(); until > 0 && time.Now().Unix() >= until {
				ls.CooldownUntilUnix.Set(0)
				app.LockError.Set("")
			}
			tick()
		})
	}
	tick()
	ui.OnCleanup(func() {
		if cancelTick != nil {
			cancelTick()
		}
	})

	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Radius(0),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			// Minimal draggable client-side title bar with zero session/host leakage + Window Controls
			bar := ui.Current().TitleBar()
			ui.Row().
				DragWindow().
				Style(
					s.Width(s.Fill),
					s.Radius(0),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
					s.Align(s.Center),
					s.Dynamic(func() s.Attr {
						b := bar.Get()
						return s.Of(
							s.Height(max(b.Height, float32(28))),
							s.Padding(0, b.Right, 0, max(b.Left+10, float32(12))),
						)
					}),
				).
				Children(func() {
					ui.Icon(IconLock).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.Accent))
					ui.Box().Style(s.Width(6))
					ui.Text(func() string { return "myterm — " + app.T("lock.header_badge") }).
						Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
					ui.Spacer()
					RenderWindowControlButtons(app, 28)
				})

			// Centered Full-Opaque Workspace Security Shield Card
			ui.Column().
				Style(
					s.Width(s.Fill),
					s.Grow(1),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Padding(28),
					s.Gap(16),
				).
				Children(func() {
					// Live Digital Clock & Date Header
					ui.Column().Style(s.Align(s.Center), s.Gap(3)).Children(func() {
						ui.Text(ls.ClockText).Style(
							s.Font("monospace"),
							s.FontSize(34),
							s.FontWeight(s.Bold),
							s.FontFeatures("tnum"),
							s.TextColor(s.Palette.Text),
						)
						ui.Text(time.Now().Format("2006-01-02")).Style(
							s.Font("monospace"),
							s.FontSize(12),
							s.TextColor(s.Palette.TextMuted),
						)
					})

					// Security Card
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						stage := ls.Stage.Get()
						reveal := ls.RevealPassword.Get()

						ui.Column().
							Style(
								s.Width(480),
								s.MinWidth(260),
								s.MaxWidth(s.Percent(94)),
								s.Padding(22, 26),
								s.Gap(12),
								s.Radius(6),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1.5),
								s.BorderColor(s.Palette.BorderStrong),
								s.Shadow(s.BoxShadow{Y: 18, Blur: 48, Color: s.RGBA(0, 0, 0, 0.48)}),
							).
							Children(func() {
								// Shield Header + Redacted Background Activity Pill
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
										ui.Icon(IconShield).Style(s.Width(18), s.Height(18), s.TextColor(s.Palette.Accent))
										titleKey := "lock.title"
										if stage == "setup" {
											titleKey = "lock.setup_title"
										}
										ui.Text(app.T(titleKey)).Style(s.FontSize(15.5), s.FontWeight(s.Bold), s.SingleLine(true))
									})

									ui.Dynamic(func() {
										_ = app.Locale.Get()
										activeCnt := 0
										for _, t := range app.Tabs.Get() {
											if t.Kind == TabKindSession && !t.Disconnected.Get() {
												activeCnt++
											}
										}
										relayCnt := len(app.RelaySnapshots.Get()) + len(app.TabBridgeSnaps.Get())
										badge := fmt.Sprintf(app.T("lock.bg_sessions"), activeCnt)
										if relayCnt > 0 {
											badge += fmt.Sprintf(" · %d Relay", relayCnt)
										}
										ui.Text(badge).Style(
											s.FontSize(10.5),
											s.FontWeight(s.Semibold),
											s.TextColor(s.Palette.Success),
											s.SingleLine(true),
											s.Shrink(0),
										)
									})
								})

								subKey := "lock.subtitle"
								if stage == "setup" {
									subKey = "lock.setup_subtitle"
								}
								ui.Text(app.T(subKey)).
									Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

								if stage == "setup" {
									confirmAndLock := func() {
										pw1 := strings.TrimSpace(app.LockPinInput.Peek())
										pw2 := strings.TrimSpace(ls.ConfirmInput.Peek())
										if len(pw1) < 1 {
											app.LockError.Set(app.TP("lock.empty_err"))
											return
										}
										if pw1 != pw2 {
											app.LockError.Set(app.TP("lock.mismatch_err"))
											return
										}
										if err := app.SetSessionLockPassword(pw1); err != nil {
											app.LockError.Set(err.Error())
											return
										}
										if ls.AlsoEncryptVault.Peek() && !app.VaultEncrypted.Peek() {
											if err := app.SetOrRotateMasterPassword("", pw1); err != nil {
												app.LockError.Set(err.Error())
												return
											}
										}
										if sealErr := app.SealWorkspaceMemoryOnLock(); sealErr != nil {
											app.StatusBanner.Set("Lock RAM seal notice: " + sealErr.Error())
										}
										app.LockPinInput.Set("")
										ls.ConfirmInput.Set("")
										app.LockError.Set("")
										ls.Stage.Set("locked")
										ls.WorkspaceLockEngaged.Set(true)
										app.RefreshSystemTrayMenu()
									}

									ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
										inp := ui.TextInput(app.LockPinInput).
											Password(!reveal).
											Placeholder(app.TP("lock.setup_pw_ph")).
											OnSubmit(confirmAndLock).
											Style(s.Grow(1))
										inp.Focus()
										ic := IconEyeOff
										if reveal {
											ic = IconEye
										}
										GhostIconButton(ic, app.TP("lock.toggle_eye"), reveal, func() {
											ls.RevealPassword.Update(func(v bool) bool { return !v })
										})
									})

									ui.TextInput(ls.ConfirmInput).
										Password(!reveal).
										Placeholder(app.TP("lock.setup_confirm_ph")).
										OnSubmit(confirmAndLock).
										Style(s.Width(s.Fill))

									if !app.VaultEncrypted.Get() {
										ui.Checkbox(ls.AlsoEncryptVault, app.T("lock.also_encrypt_vault"))
									}

									ui.Show(func() bool { return app.LockError.Get() != "" }, func() {
										ui.Text(app.LockError).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
									})

									ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
										ui.Button(app.T("conn.cancel")).OnClick(func() {
											app.LockPinInput.Set("")
											ls.ConfirmInput.Set("")
											app.LockError.Set("")
											app.ScreenLocked.Set(false)
										})
										ui.PrimaryButton(app.T("lock.setup_lock_btn")).OnClick(confirmAndLock)
									})
									return
								}

								// Anti-Memory-Dump Cryptographic Enclave Shield Indicator
								if app.MemEnclave != nil && app.MemEnclave.IsSealed() {
									ui.Column().Style(
										s.Width(s.Fill),
										s.Padding(7, 10),
										s.Gap(2),
										s.Radius(4),
										s.Background(s.Palette.Background),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Success),
									).Children(func() {
										ui.Text(app.T("lock.memguard_active")).
											Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Success))
										ui.Text(app.T("lock.memguard_detail")).
											Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									})
								}

								// Stage == "locked": Strict Constant-Time Unlock Gate!
								doUnlock := func() {
									app.AttemptUnlockWorkspace(app.LockPinInput.Peek())
								}

								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									inp := ui.TextInput(app.LockPinInput).
										Password(!reveal).
										Placeholder(app.TP("lock.placeholder")).
										OnSubmit(doUnlock).
										Style(s.Grow(1))
									inp.Focus()
									ic := IconEyeOff
									if reveal {
										ic = IconEye
									}
									GhostIconButton(ic, app.TP("lock.toggle_eye"), reveal, func() {
										ls.RevealPassword.Update(func(v bool) bool { return !v })
									})
								})

								ui.Show(func() bool { return app.LockError.Get() != "" }, func() {
									ui.Text(app.LockError).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger))
								})

								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
									authHint := app.T("lock.auth_pin_mode")
									if app.VaultEncrypted.Get() {
										authHint = app.T("lock.auth_aead_mode")
									}
									ui.Text(authHint).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
										ui.Button(app.T("lock.btn_to_tray")).OnClick(func() {
											ls.QuitBlockedPrompt.Set(false)
											app.LockError.Set("")
											app.MinimizeToSystemTray()
										})
										ui.PrimaryButton(app.T("lock.unlock_btn")).OnClick(doUnlock)
									})
								})
							})
					})
				})
		})
}
