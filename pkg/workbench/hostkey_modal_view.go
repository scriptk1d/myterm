/**
 * @file hostkey_modal_view.go
 * @brief SSH `known_hosts` TOFU / Strict Host Key Verification, MITM Fingerprint Mismatch Alert Modal,
 *        and Trusted Host Fingerprint Manager dialog.
 * @ingroup workbench
 */
package workbench

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/knownhosts"
	"myterm/pkg/vault"
)

// HostKeyUIState manages reactive state for both the SSH MITM Fingerprint Mismatch Alert modal
// and the `known_hosts` Trusted Host Key Manager dialog.
type queuedHostKeyAlert struct {
	tabID         string
	hostToken     string
	isUnknown     bool
	expectedType  string
	expectedFP    string
	presentedType string
	presentedFP   string
	presentedAuth string
}

type HostKeyUIState struct {
	queueMu            sync.Mutex
	pendingQueue       []queuedHostKeyAlert
	AlertOpen          *ui.Signal[bool]
	AlertTabID         string
	AlertHostToken     *ui.Signal[string]
	AlertIsUnknown     *ui.Signal[bool]
	AlertExpectedType  *ui.Signal[string]
	AlertExpectedFP    *ui.Signal[string]
	AlertPresentedType *ui.Signal[string]
	AlertPresentedFP   *ui.Signal[string]
	AlertPresentedAuth string

	ManagerOpen *ui.Signal[bool]
	PolicySig   *ui.Signal[string]
	Entries     *ui.Signal[[]knownhosts.Entry]
	Filter      *ui.Signal[string]
	SelectedID  *ui.Signal[string]
}

// NewHostKeyUIState initializes reactive signals for SSH host key verification dialogs.
func NewHostKeyUIState() *HostKeyUIState {
	return &HostKeyUIState{
		AlertOpen:          ui.NewSignal(false),
		AlertHostToken:     ui.NewSignal(""),
		AlertIsUnknown:     ui.NewSignal(false),
		AlertExpectedType:  ui.NewSignal(""),
		AlertExpectedFP:    ui.NewSignal(""),
		AlertPresentedType: ui.NewSignal(""),
		AlertPresentedFP:   ui.NewSignal(""),
		ManagerOpen:        ui.NewSignal(false),
		PolicySig:          ui.NewSignal(string(knownhosts.PolicyTOFU)),
		Entries:            ui.NewSignalFunc([]knownhosts.Entry{}, nil),
		Filter:             ui.NewSignal(""),
		SelectedID:         ui.NewSignal(""),
	}
}

// SyncKnownHostsPathWithVault keeps `a.KnownHosts` bound to `~/.ssh/known_hosts` during normal desktop runs
// while automatically isolating `known_hosts` alongside custom/temporary `a.VaultPath` directories during tests
// or portable workspace runs!
func (a *AppState) SyncKnownHostsPathWithVault() {
	if a == nil || a.KnownHosts == nil {
		return
	}
	if env := strings.TrimSpace(os.Getenv("MYTERM_KNOWN_HOSTS")); env != "" {
		a.KnownHosts.SetPath(env)
	} else if vp := strings.TrimSpace(a.VaultPath); vp != "" && filepath.Clean(vp) != filepath.Clean(vault.DefaultPath()) {
		a.KnownHosts.SetPath(filepath.Join(filepath.Dir(vp), "known_hosts"))
	} else {
		a.KnownHosts.SetPath(knownhosts.DefaultPath())
	}

	if a.Settings != nil && a.Settings.HostKeyPolicy != nil {
		pol := knownhosts.Policy(strings.TrimSpace(a.Settings.HostKeyPolicy.Peek()))
		switch pol {
		case knownhosts.PolicyTOFU, knownhosts.PolicyStrict, knownhosts.PolicyAcceptAny:
			a.KnownHosts.SetPolicy(pol)
		default:
			a.KnownHosts.SetPolicy(knownhosts.PolicyTOFU)
		}
	}
}

// HostKeyCallbackForConnect returns the active OpenSSH `known_hosts` verifier callback for SSH and SFTP connections.
func (a *AppState) HostKeyCallbackForConnect() ssh.HostKeyCallback {
	if a == nil || a.KnownHosts == nil {
		return nil
	}
	a.SyncKnownHostsPathWithVault()
	return a.KnownHosts.HostKeyCallback()
}

// MaybeInterceptHostKeyMismatch inspects a connection error; if it is a `*knownhosts.KeyMismatchError`,
// pauses auto-reconnect on `tab` and pops the high-visibility Host Key Security Alert modal.
func (st *HostKeyUIState) presentAlertLocked(item queuedHostKeyAlert) {
	st.AlertTabID = item.tabID
	st.AlertHostToken.Set(item.hostToken)
	st.AlertIsUnknown.Set(item.isUnknown)
	st.AlertExpectedType.Set(item.expectedType)
	st.AlertExpectedFP.Set(item.expectedFP)
	st.AlertPresentedType.Set(item.presentedType)
	st.AlertPresentedFP.Set(item.presentedFP)
	st.AlertPresentedAuth = item.presentedAuth
	st.AlertOpen.Set(true)
}

func (st *HostKeyUIState) dismissOrAdvanceAlert() {
	if st == nil {
		return
	}
	st.queueMu.Lock()
	defer st.queueMu.Unlock()
	if len(st.pendingQueue) > 0 {
		next := st.pendingQueue[0]
		st.pendingQueue = st.pendingQueue[1:]
		st.presentAlertLocked(next)
		return
	}
	st.AlertTabID = ""
	st.AlertPresentedAuth = ""
	st.AlertOpen.Set(false)
}

func (a *AppState) MaybeInterceptHostKeyMismatch(tab *TabSession, connErr error) bool {
	if a == nil || a.HostKeyUI == nil || connErr == nil {
		return false
	}
	var hkErr *knownhosts.KeyMismatchError
	if !errors.As(connErr, &hkErr) || hkErr == nil {
		return false
	}
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}
	item := queuedHostKeyAlert{
		tabID:         tabID,
		hostToken:     hkErr.NormalizedHost,
		isUnknown:     hkErr.IsUnknownHost,
		expectedType:  hkErr.ExpectedKeyType,
		expectedFP:    hkErr.ExpectedFingerprint,
		presentedType: hkErr.PresentedKeyType,
		presentedFP:   hkErr.PresentedFingerprint,
		presentedAuth: hkErr.PresentedAuthorized,
	}
	a.PostUI(func() {
		if tab != nil && tab.AutoReconnectPaused != nil {
			tab.AutoReconnectPaused.Set(true)
		}
		st := a.HostKeyUI
		st.queueMu.Lock()
		defer st.queueMu.Unlock()
		if st.AlertOpen.Peek() {
			// Deduplicate identical host+key alerts already displayed or queued
			if st.AlertHostToken.Peek() == item.hostToken && st.AlertPresentedAuth == item.presentedAuth {
				return
			}
			for _, q := range st.pendingQueue {
				if q.hostToken == item.hostToken && q.presentedAuth == item.presentedAuth {
					return
				}
			}
			st.pendingQueue = append(st.pendingQueue, item)
			return
		}
		st.presentAlertLocked(item)
	})
	return true
}

// TrustPendingHostKeyAndReconnect replaces the superseded host key in `known_hosts` with the newly presented key
// after explicit user confirmation and immediately reconnects the blocked tab in-place.
func (a *AppState) TrustPendingHostKeyAndReconnect() error {
	if a == nil || a.KnownHosts == nil || a.HostKeyUI == nil {
		return fmt.Errorf("known_hosts store unavailable")
	}
	a.SyncKnownHostsPathWithVault()
	st := a.HostKeyUI
	st.queueMu.Lock()
	hostTok := strings.TrimSpace(st.AlertHostToken.Peek())
	authLine := strings.TrimSpace(st.AlertPresentedAuth)
	tabID := st.AlertTabID
	st.queueMu.Unlock()
	if hostTok == "" || authLine == "" {
		return fmt.Errorf("no pending host key fingerprint to trust")
	}
	if err := a.KnownHosts.TrustAndReplaceKey(hostTok, authLine); err != nil {
		a.StatusBanner.Set("Trust host key failed: " + err.Error())
		return err
	}
	st.dismissOrAdvanceAlert()
	a.RefreshKnownHostsEntries()
	a.StatusBanner.Set("Trusted SSH host key for " + hostTok)

	for _, t := range a.Tabs.Peek() {
		if t.ID == tabID {
			if t.AutoReconnectPaused != nil {
				t.AutoReconnectPaused.Set(false)
			}
			a.ReconnectTab(t)
			break
		}
	}
	return nil
}

// OpenKnownHostsManager refreshes stored fingerprints and opens the Known Hosts Manager modal.
func (a *AppState) OpenKnownHostsManager() {
	if a == nil || a.HostKeyUI == nil {
		return
	}
	if a.SSHKeyMgr != nil {
		a.SSHKeyMgr.Open.Set(false)
	}
	getV220Aux(a).sshCfgTabOpen.Set(false)
	a.KeyringState().Open.Set(false)
	a.RefreshKnownHostsEntries()
	a.HostKeyUI.ManagerOpen.Set(true)
}

// RefreshKnownHostsEntries reloads trusted public key entries from `a.KnownHosts`.
func (a *AppState) RefreshKnownHostsEntries() {
	if a == nil || a.KnownHosts == nil || a.HostKeyUI == nil {
		return
	}
	a.SyncKnownHostsPathWithVault()
	curPol := string(a.KnownHosts.Policy())
	if a.HostKeyUI.PolicySig.Peek() != curPol {
		a.HostKeyUI.PolicySig.Set(curPol)
	}
	list, err := a.KnownHosts.List()
	if err == nil {
		a.HostKeyUI.Entries.Set(list)
	}
}

// RenderHostKeyAlertDialog mounts the high-priority MITM Host Key Changed / Untrusted Host Security Modal.
func RenderHostKeyAlertDialog(app *AppState) {
	if app == nil || app.HostKeyUI == nil {
		return
	}
	st := app.HostKeyUI

	ui.DialogBase(st.AlertOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 600)
		panel.Style(s.BorderWidth(2), s.BorderColor(s.Palette.Danger), s.Shadow(s.BoxShadow{Y: 16, Blur: 44, Color: s.RGBA(0, 0, 0, 0.5)}))

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			isUnknown := st.AlertIsUnknown.Get()
			titleKey := "hostkey.alert_mitm_title"
			descKey := "hostkey.alert_mitm_desc"
			if isUnknown {
				titleKey = "hostkey.alert_unknown_title"
				descKey = "hostkey.alert_unknown_desc"
			}

			ui.Column().Style(s.Gap(11), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Icon(IconShield).Style(s.Width(18), s.Height(18), s.TextColor(s.Palette.Danger), s.Shrink(0))
						ui.Text(app.T(titleKey)).
							Style(s.FontSize(15.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Danger), s.SingleLine(true))
					})
					GhostIconButton(IconClose, app.TP("hostkey.abort_btn"), false, func() {
						st.dismissOrAdvanceAlert()
					})
				})

				ui.Text("Target Host: " + st.AlertHostToken.Get()).
					Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))

				ui.Text(app.T(descKey)).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

				if !isUnknown && st.AlertExpectedFP.Get() != "" {
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(9, 12),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Gap(3),
					).Children(func() {
						ui.Text(app.T("hostkey.expected_label")).
							Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Success))
						ui.Text(st.AlertExpectedType.Get()+"  "+st.AlertExpectedFP.Get()).
							Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
					})
				}

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(9, 12),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1.5),
					s.BorderColor(s.Palette.Danger),
					s.Gap(3),
				).Children(func() {
					ui.Text(app.T("hostkey.presented_label")).
						Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger))
					ui.Text(st.AlertPresentedType.Get()+"  "+st.AlertPresentedFP.Get()).
						Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
				})

				ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(10), s.Width(s.Fill)).Children(func() {
					DangerButton(app.T("hostkey.trust_reconnect_btn"), func() {
						_ = app.TrustPendingHostKeyAndReconnect()
					})
					ui.PrimaryButton(app.T("hostkey.abort_btn")).OnClick(func() {
						st.dismissOrAdvanceAlert()
					})
				})
			})
		})
	})
}

// RenderKnownHostsManagerDialog mounts the OpenSSH `known_hosts` Fingerprint Manager dialog.
func RenderKnownHostsManagerDialog(app *AppState) {
	if app == nil || app.HostKeyUI == nil {
		return
	}
	st := app.HostKeyUI

	filtered := ui.NewMemoFunc(func() []knownhosts.Entry {
		all := st.Entries.Get()
		q := strings.ToLower(strings.TrimSpace(st.Filter.Get()))
		if q == "" {
			return all
		}
		out := make([]knownhosts.Entry, 0, len(all))
		for _, e := range all {
			if strings.Contains(strings.ToLower(e.HostPattern), q) ||
				strings.Contains(strings.ToLower(e.KeyType), q) ||
				strings.Contains(strings.ToLower(e.Fingerprint), q) {
				out = append(out, e)
			}
		}
		return out
	}, nil)

	ui.DialogBase(st.ManagerOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "sshcenter.title", 1140, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			RenderSSHSecurityCenterHeader(app, SSHCenterTabKnownHosts)

			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("hostkey.policy_label") + ":" }).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.SelectNamed(st.PolicySig, []string{"tofu", "strict", "accept-any"}, func(v string) string {
						switch v {
						case "strict":
							return app.T("hostkey.pol_strict")
						case "accept-any":
							return app.T("hostkey.pol_any")
						default:
							return app.T("hostkey.pol_tofu")
						}
					}).OnChange(func() {
						chosen := st.PolicySig.Peek()
						if app.Settings != nil && app.Settings.HostKeyPolicy != nil {
							app.Settings.HostKeyPolicy.Set(chosen)
						}
						app.SyncKnownHostsPathWithVault()
						_ = app.SaveVault()
					}).Style(s.Width(195))
				})

				ui.TextInput(st.Filter).
					Placeholder(app.TF("hostkey.filter_ph")).
					Style(s.Grow(1), s.MinWidth(0))

				ui.Button(app.T("filer.refresh")).OnClick(func() {
					app.RefreshKnownHostsEntries()
				})

				ui.Show(func() bool { return st.SelectedID.Get() != "" }, func() {
					DangerButtonSM(app.T("hostkey.remove_btn"), func() {
						sel := st.SelectedID.Peek()
						if sel == "" || app.KnownHosts == nil {
							return
						}
						_ = app.KnownHosts.RemoveEntry(sel)
						st.SelectedID.Set("")
						app.RefreshKnownHostsEntries()
					})
				})
			})

			hkSortSig := ui.NewSignal(ui.SortOrder{Column: "host", Descending: false})
			sortedHK := ui.NewMemoFunc(func() []knownhosts.Entry {
				return SortKnownHostEntries(filtered.Get(), hkSortSig.Get())
			}, nil)

			ui.Show(func() bool { return len(sortedHK.Get()) == 0 }, func() {
				ui.Box().Style(s.Height(260), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
					ui.Text(func() string { return app.T("hostkey.empty") }).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
			})
			ui.Show(func() bool { return len(sortedHK.Get()) > 0 }, func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
				cols := []ui.TableColumn{
					{Title: app.T("hostkey.col_host"), ID: "host", Width: 210, Sortable: true},
					{Title: app.T("hostkey.col_type"), ID: "type", Width: 130, Sortable: true},
					{Title: app.T("hostkey.col_fp"), ID: "fp", MinWidth: 260, Sortable: true},
				}
				ui.Table(sortedHK, func(e knownhosts.Entry) string { return e.ID }, cols, func(e knownhosts.Entry, col int) {
					switch col {
					case 0:
						ui.Text(e.HostPattern).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
					case 1:
						ui.Text(e.KeyType).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					case 2:
						ui.Text(e.Fingerprint).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				}).Sort(hkSortSig).Select(st.SelectedID).KeepOffset(true).Style(s.Height(270), s.Width(s.Fill))
				})
			})

			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
				ui.Text(func() string {
					if app.KnownHosts == nil {
						return ""
					}
					return app.T("hostkey.file_prefix") + app.KnownHosts.Path()
				}).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				SecondaryButton(func() string { return app.T("conn.close") }, func() {
					st.ManagerOpen.Set(false)
				})
			})
			RenderStudioResizeCornerGrip(app, "sshcenter.title", 1140, 0)
		})
	})
}
