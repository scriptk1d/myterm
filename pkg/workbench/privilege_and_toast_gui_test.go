// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
)

func TestPrivilegeEscalationThreeTierAndToastOverlayRealGUI(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_PRIV_TOAST_SHOT_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 860)
	app.SetLanguage("zh-CN")

	// Create a mock SSH tab with an explicit SSH login password in RawURI for Tier-1 testing.
	tab := &TabSession{
		ID:       "ssh-tab-priv-test",
		Kind:     TabKindSession,
		Title:    ui.NewSignal("prod-kvm-01"),
		RawURI:   "ssh://opsuser:ssh-login-secret-123@10.10.20.11:22",
		OpsState: NewOpsManagerState(),
	}
	defer ResetSessionAuthPasswordSudoAttempt(tab.ID)

	// Verify WrapRemotePrivilegeCommand for both sudo and su modes.
	sudoExec, sudoStdin := WrapRemotePrivilegeCommand("virsh list --all", EscalationCredential{Mode: "sudo", Password: "pw1"})
	if !strings.Contains(sudoExec, "sudo -S -p ''") || sudoStdin != "pw1\n" {
		t.Fatalf("unexpected sudo wrap: exec=%q stdin=%q", sudoExec, sudoStdin)
	}
	suExec, suStdin := WrapRemotePrivilegeCommand("qm list", EscalationCredential{Mode: "su", Account: "root", Password: "rootpw"})
	if !strings.Contains(suExec, "su - 'root' -s /bin/sh -c") || suStdin != "rootpw\n" {
		t.Fatalf("unexpected su wrap: exec=%q stdin=%q", suExec, suStdin)
	}

	// Tier 1: First privilege request on a password-authenticated SSH tab silently tries the SSH login password once.
	var tier1Cred EscalationCredential
	tier1Called := false
	app.RequestPrivilegeModal(tab, "virsh -c qemu:///system list --all", "sudo: a password is required", func(cred EscalationCredential) {
		tier1Called = true
		tier1Cred = cred
	})
	if !tier1Called || tier1Cred.Mode != "sudo" || tier1Cred.Password != "ssh-login-secret-123" {
		t.Fatalf("expected Tier-1 silent SSH auth password reuse, got called=%v cred=%+v", tier1Called, tier1Cred)
	}
	if app.SudoUI.Open.Peek() {
		t.Fatalf("expected modal to remain closed during Tier-1 silent retry")
	}

	// Simulate Tier-1 password rejection (cached sudo cleared), then Tier-2 opens the modal in sudo mode.
	app.SetCachedSessionSudoPassword(tab, "")
	var modalCred EscalationCredential
	modalSubmitted := false
	app.RequestPrivilegeModal(tab, "virsh -c qemu:///system list --all", "sudo: 1 incorrect password attempt", func(cred EscalationCredential) {
		modalSubmitted = true
		modalCred = cred
	})
	if !app.SudoUI.Open.Peek() {
		t.Fatalf("expected Tier-2 privilege modal to open after Tier-1 failure")
	}
	if app.SudoUI.Mode.Peek() != "sudo" {
		t.Fatalf("expected Tier-2 modal mode=sudo, got %q", app.SudoUI.Mode.Peek())
	}
	tt.Advance(50 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "01_sudo_modal.png")

	// Tier 3: User is not in sudoers -> modal auto-switches to root / su mode with "root" pre-filled.
	app.SudoUI.Open.Set(false)
	app.RequestPrivilegeModal(tab, "pvesh get /version", "opsuser is not in the sudoers file. This incident will be reported.", func(cred EscalationCredential) {
		modalSubmitted = true
		modalCred = cred
	})
	if !app.SudoUI.Open.Peek() {
		t.Fatalf("expected Tier-3 su modal to open")
	}
	if app.SudoUI.Mode.Peek() != "su" || app.SudoUI.AccountInput.Peek() != "root" {
		t.Fatalf("expected Tier-3 auto-switch to su/root, got mode=%q account=%q", app.SudoUI.Mode.Peek(), app.SudoUI.AccountInput.Peek())
	}
	tt.Advance(50 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "02_su_root_modal.png")

	// Submit root credential and verify callback receives Mode="su" and Account="root".
	app.SudoUI.PasswordInput.Set("root-secret-999")
	if !app.SubmitSudoPasswordModal() {
		t.Fatalf("expected SubmitSudoPasswordModal to succeed in su mode")
	}
	if !modalSubmitted || modalCred.Mode != "su" || modalCred.Account != "root" || modalCred.Password != "root-secret-999" {
		t.Fatalf("unexpected submitted su credential: submitted=%v cred=%+v", modalSubmitted, modalCred)
	}
	if app.SudoUI.Open.Peek() {
		t.Fatalf("expected modal to close after submit")
	}

	// Toast Overlay: emit MyDesk error, KVM warning, and Success toast; verify stack renders cleanly in bottom-right.
	app.ToastError("MyDesk", "Relay connection refused (127.0.0.1:21118): check firewall or relay token")
	app.ToastWarn("KVM", "libvirt socket requires elevated permissions on prod-kvm-01")
	app.ToastSuccess("Proxmox VE", "Connected to pve-node-01 via root (su) privilege channel")
	toasts := app.ActiveToastsPeek()
	if len(toasts) != 3 {
		t.Fatalf("expected 3 active toasts, got %d", len(toasts))
	}
	tt.Advance(50 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "03_toast_overlay.png")

	// Dismiss one toast and verify count decreases cleanly.
	app.DismissToast(toasts[0].ID)
	if len(app.ActiveToastsPeek()) != 2 {
		t.Fatalf("expected 2 toasts after dismiss, got %d", len(app.ActiveToastsPeek()))
	}
}
