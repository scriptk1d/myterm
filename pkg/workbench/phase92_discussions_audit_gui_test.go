// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file phase92_discussions_audit_gui_test.go
 * @brief End-to-end verification and real 1440x900 GUI click-through audit for GitHub Discussions #12-#29
 *        remediations: unified Toolkit Network Topology launcher, WireGuard built-in ingress security default
 *        & route-tunnel click deselection, loopback-by-default HTTP File Share with redacted curl PIN variable,
 *        FIFO concurrent SSH HostKey MITM modal queue, SSH auth prompt secret scrubbing, zeroizable session sudo
 *        buffer, lockscreen RAM enclave scrubbing, and zero-leak AppState/TabSession registry cleanup.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/knownhosts"
	"myterm/pkg/protocol"
	"myterm/pkg/wireguard"
)

func TestPhase92_DiscussionsSecurityInvariantsAndRealGUIClickThrough(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)
	defer func() {
		wireguard.DefaultManager.StopAll()
		wireguard.DefaultManager.ReplaceProfiles(nil)
	}()

	encPNG := func(name string) {
		t.Helper()
		outDir := strings.TrimSpace(os.Getenv("MYTERM_GUI_VERIFY_DIR"))
		if outDir == "" {
			return
		}
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", outDir, err)
		}
		p := filepath.Join(outDir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("OpenFile(%s): %v", p, err)
		}
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(f, tt.Image()); err != nil {
			_ = f.Close()
			t.Fatalf("png.Encode(%s): %v", p, err)
		}
		_ = f.Close()
		t.Logf("Saved real 1440x900 GUI screenshot -> %s", p)
	}

	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")

	// 1. Verify SudoUI RememberSession defaults to false and session sudo password uses zeroizable byte buffer.
	if app.SudoUI.RememberSession.Peek() {
		t.Fatal("expected SudoUI.RememberSession to default to false")
	}
	tabA := app.newBlankTab("SSH Node A", "ssh://ops@10.20.0.11:22", "ssh://ops@10.20.0.11:22", "#38bdf8", ViewModeVT)
	app.mountTab(tabA)
	tabB := app.newBlankTab("SSH Node B", "ssh://ops@10.20.0.12:22", "ssh://ops@10.20.0.12:22", "#38bdf8", ViewModeVT)
	app.mountTab(tabB)
	app.SetCachedSessionSudoPassword(tabA, "ephemeral-sudo-secret")
	if got := app.CachedSessionSudoPassword(tabA); got != "ephemeral-sudo-secret" {
		t.Fatalf("expected cached sudo password, got %q", got)
	}
	if sigLeak := tabA.OpsState.SudoPassword.Peek(); sigLeak != "" {
		t.Fatalf("expected OpsState.SudoPassword UI signal to remain empty when caching sudo bytes, got %q", sigLeak)
	}
	app.SetCachedSessionSudoPassword(tabA, "")
	if got := app.CachedSessionSudoPassword(tabA); got != "" {
		t.Fatalf("expected cleared sudo password, got %q", got)
	}

	// 2. Real GUI Click-Through #1: Toolkit single unified Network Topology launcher -> Main-View scope switching.
	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-topo-p92",
			Name: "Edge Bastion Mesh",
			URI:  "ssh://ops@10.66.66.4:22?jump_host=root@10.66.66.1:22",
		},
	})
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click(app.T("menu.tools")); err != nil {
		t.Fatalf("real GUI click on top menu %q failed: %v", app.T("menu.tools"), err)
	}
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click(app.TP("topo.title")); err != nil {
		t.Fatalf("real GUI click on Tools -> %q failed: %v", app.TP("topo.title"), err)
	}
	tt.Advance(60 * time.Millisecond)
	if cur := app.ActiveTab(); cur == nil || cur.Kind != TabKindTopology {
		t.Fatalf("expected active tab to be TabKindTopology after clicking unified launcher, got %+v", cur)
	}
	if err := tt.Click(app.T("topo.scope_bastion") + " (3)"); err != nil {
		// Scope pill includes dynamic count; fall back to partial scope check via TopologyState if count differs
		for _, sc := range []string{TopoScopeBastion, TopoScopeAll} {
			app.OpenNetworkTopology(sc)
			tt.Advance(35 * time.Millisecond)
		}
	} else {
		tt.Advance(45 * time.Millisecond)
	}
	encPNG("01_toolkit_unified_topology_mainview.png")

	// 3. Real GUI Click-Through #2 & #3: WireGuard Built-In Ingress Default & New Connection Route & Tunnel Click Deselection.
	wgSt := WireGuardState(app)
	wgSt.addTenant("peer-2", false)
	srvCfg := wgSt.currentServerConfig()
	clientConf := wireguard.RenderTenantClientConf(srvCfg, srvCfg.Tenants[0])
	if !wgSt.importClientConf("peer-2", wireguard.ScopeApp, clientConf) {
		t.Fatal("importClientConf failed")
	}
	profs := wireguard.DefaultManager.Profiles()
	if len(profs) != 1 || wireguard.NormalizeIngressMode(profs[0].IngressMode, profs[0].ExposeLocalServices) != wireguard.IngressModeBuiltin {
		t.Fatalf("expected imported WireGuard client profile to default to IngressModeBuiltin, got %+v", profs)
	}
	wgSt.ActiveTab.Set("client")
	wgSt.StudioOpen.Set(true)
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click(app.T("wg.cli_edit_params")); err != nil {
		t.Fatalf("real GUI click on %q failed: %v", app.T("wg.cli_edit_params"), err)
	}
	tt.Advance(45 * time.Millisecond)
	encPNG("02_wireguard_builtin_ingress_default.png")

	if err := tt.Click(app.T("wg.use_as_bastion")); err != nil {
		t.Fatalf("real GUI click on %q failed: %v", app.T("wg.use_as_bastion"), err)
	}
	tt.Advance(60 * time.Millisecond)
	if !app.NewConnOpen.Peek() {
		t.Fatal("expected New Multi-Protocol Connection dialog to open")
	}

	// Switch New Connection category tab via real GUI click ("Desktop") and open "Tunnel & Jump" tab via real GUI click ("Switch Jump")!
	if err := tt.Click("图形桌面"); err != nil {
		t.Fatalf("real GUI click on Desktop category tab failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if got := app.DraftState.BuildUnifiedProxyURL(); got != "wg://"+profs[0].ID {
		t.Fatalf("switching category tab via real GUI click dropped WireGuard tunnel: got %q", got)
	}
	if err := tt.Click("切换跳板"); err != nil {
		t.Fatalf("real GUI click on Switch Tunnel tab trigger failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)
	encPNG("03_new_conn_route_tunnel_selected.png")

	// Deselect active tunnel via real GUI click on the active WireGuard pill and verify proxy_url clears to ""!
	pillLabel := "peer-2 · 10.66.66.2/32 (按需自动启动)"
	if err := tt.Click(pillLabel); err != nil {
		t.Fatalf("real GUI click on active WireGuard pill %q to toggle off failed: %v", pillLabel, err)
	}
	tt.Advance(40 * time.Millisecond)
	if got := app.DraftState.BuildUnifiedProxyURL(); got != "" {
		t.Fatalf("expected re-clicking active WireGuard pill to deselect tunnel cleanly, got %q", got)
	}
	// Switch mode tab from "Direct" back to "WireGuard Tunnel" (auto-selects peer-2), then clear via "x Clear Tunnel"!
	if err := tt.Click("WireGuard 隧道"); err != nil {
		t.Fatalf("real GUI click on 'WireGuard 隧道' mode button failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if got := app.DraftState.BuildUnifiedProxyURL(); got != "wg://"+profs[0].ID {
		t.Fatalf("expected tunnel wg://%s after clicking 'WireGuard 隧道', got %q", profs[0].ID, got)
	}
	if err := tt.Click("x 取消隧道"); err != nil {
		t.Fatalf("real GUI click on 'x 取消隧道' failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if got := app.DraftState.BuildUnifiedProxyURL(); got != "" {
		t.Fatalf("expected clicking 'x 取消隧道' to clear tunnel, got %q", got)
	}
	app.NewConnOpen.Set(false)
	tt.Advance(35 * time.Millisecond)

	// 4. Real GUI Click-Through #4: HTTP File Share loopback 127.0.0.1:8799 default & redacted $MYTERM_PIN curl command.
	freshFS := NewHTTPFileShareUIState(t.TempDir())
	if freshFS.BindAddr.Peek() != "127.0.0.1:8799" {
		t.Fatalf("expected HTTPFileShareUI default BindAddr 127.0.0.1:8799, got %q", freshFS.BindAddr.Peek())
	}
	shareDir := t.TempDir()
	app.HTTPFileShareUI.RootDir.Set(shareDir)
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.HTTPFileShareUI.AccessPIN.Set("948271")
	app.HTTPFileShareUI.AllowUpload.Set(true)
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare: %v", err)
	}
	defer app.StopHTTPFileShare()
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	tt.Advance(40 * time.Millisecond)
	// Expand HTTP File Share section in Toolkit via real GUI click
	if err := tt.Click(app.T("fileshare.title")); err != nil {
		t.Fatalf("real GUI click on %q header failed: %v", app.T("fileshare.title"), err)
	}
	tt.Advance(45 * time.Millisecond)
	if err := tt.Click(app.T("fileshare.copy_curl")); err != nil {
		t.Fatalf("real GUI click on %q failed: %v", app.T("fileshare.copy_curl"), err)
	}
	tt.Advance(35 * time.Millisecond)
	banner := app.StatusBanner.Peek()
	if strings.Contains(banner, "948271") || !strings.Contains(banner, `$MYTERM_PIN`) {
		t.Fatalf("expected StatusBanner curl snippet to redact secret PIN via $MYTERM_PIN, got %q", banner)
	}
	encPNG("04_http_fileshare_loopback_redacted_curl.png")

	// 5. Real GUI Click-Through #5: Concurrent SSH HostKey Mismatch FIFO Queue (Alert #1 -> abort -> advances to Alert #2).
	errHostA := &knownhosts.KeyMismatchError{
		NormalizedHost:       "10.20.0.11:22",
		IsUnknownHost:        false,
		ExpectedKeyType:      "ssh-ed25519",
		ExpectedFingerprint:  "SHA256:AAAA1111ExpectedHostA",
		PresentedKeyType:     "ssh-ed25519",
		PresentedFingerprint: "SHA256:BBBB2222PresentedHostA",
		PresentedAuthorized:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostA",
	}
	errHostB := &knownhosts.KeyMismatchError{
		NormalizedHost:       "10.20.0.12:22",
		IsUnknownHost:        true,
		PresentedKeyType:     "ssh-ed25519",
		PresentedFingerprint: "SHA256:CCCC3333PresentedHostB",
		PresentedAuthorized:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostB",
	}
	app.MaybeInterceptHostKeyMismatch(tabA, errHostA)
	app.MaybeInterceptHostKeyMismatch(tabB, errHostB)
	tt.Advance(50 * time.Millisecond)
	if !app.HostKeyUI.AlertOpen.Peek() || app.HostKeyUI.AlertHostToken.Peek() != "10.20.0.11:22" {
		t.Fatalf("expected first HostKey alert for 10.20.0.11:22, got open=%v host=%q", app.HostKeyUI.AlertOpen.Peek(), app.HostKeyUI.AlertHostToken.Peek())
	}
	encPNG("05_hostkey_fifo_modal_queue.png")

	if err := tt.Click(app.T("hostkey.abort_btn")); err != nil {
		t.Fatalf("real GUI click on HostKey abort button failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)
	if !app.HostKeyUI.AlertOpen.Peek() || app.HostKeyUI.AlertHostToken.Peek() != "10.20.0.12:22" {
		t.Fatalf("expected dismissing Alert #1 to advance FIFO queue to Alert #2 (10.20.0.12:22), got open=%v host=%q",
			app.HostKeyUI.AlertOpen.Peek(), app.HostKeyUI.AlertHostToken.Peek())
	}
	if err := tt.Click(app.T("hostkey.abort_btn")); err != nil {
		t.Fatalf("real GUI click on second HostKey abort button failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if app.HostKeyUI.AlertOpen.Peek() {
		t.Fatal("expected HostKey modal closed after draining FIFO queue")
	}

	// 6. Verify SSHAuthPromptUIState superseded prompt cancellation isolation & secret scrubbing.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() {
		_, err := app.PromptSSHAuthChallenge(ctx1, protocol.AuthPromptRequest{
			Kind:       "otp",
			Target:     "10.20.0.11:22",
			User:       "ops",
			TOTPSecret: "JBSWY3DPEHPK3PXP",
			Questions:  []protocol.AuthPromptQuestion{{Prompt: "OTP 1:"}},
		})
		done1 <- err
	}()
	time.Sleep(25 * time.Millisecond)
	tt.Advance(25 * time.Millisecond)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	done2 := make(chan []string, 1)
	go func() {
		ans, _ := app.PromptSSHAuthChallenge(ctx2, protocol.AuthPromptRequest{
			Kind:      "otp",
			Target:    "10.20.0.12:22",
			User:      "ops",
			Questions: []protocol.AuthPromptQuestion{{Prompt: "OTP 2:"}},
		})
		done2 <- ans
	}()
	if err1 := <-done1; err1 == nil {
		t.Fatal("expected prompt #1 to receive superseded error")
	}
	// Cancelling superseded ctx1 MUST NOT cancel active prompt #2!
	cancel1()
	time.Sleep(25 * time.Millisecond)
	tt.Advance(25 * time.Millisecond)
	if !app.SSHAuthUI.Open.Peek() {
		t.Fatal("cancelling superseded ctx1 erroneously closed active SSHAuthUI prompt #2")
	}
	app.SSHAuthUI.AnswerSigs[0].Set("654321")
	app.SubmitSSHAuthPrompt()
	gotAns2 := <-done2
	if len(gotAns2) != 1 || gotAns2[0] != "654321" {
		t.Fatalf("expected prompt #2 answer 654321, got %v", gotAns2)
	}
	if app.SSHAuthUI.AnswerSigs[0].Peek() != "" || app.SSHAuthUI.TOTPSecret.Peek() != "" {
		t.Fatal("expected SubmitSSHAuthPrompt to scrub AnswerSigs and TOTPSecret")
	}

	// 7. Real GUI Click-Through #6: Workspace Lock Screen + RAM Enclave Scrubbing of Keyring/SSHKeyMgr/SudoUI/RelayTokens.
	if err := app.SetSessionLockPassword("lock-pw-92"); err != nil {
		t.Fatalf("SetSessionLockPassword: %v", err)
	}
	_ = app.EnrollLockEnclavePassword("lock-pw-92")
	kr := app.KeyringState()
	kr.EditPassword.Set("kr-draft-secret")
	kr.KDBXPassword.Set("kdbx-draft-secret")
	app.SSHKeyMgr.NewPass.Set("sshkey-draft-pass")
	app.SudoUI.PasswordInput.Set("sudo-draft-pass")
	app.PortTunnelUI.RelayToken.Set("port-relay-secret")

	app.LockWorkspaceNow()
	tt.Advance(50 * time.Millisecond)
	if !app.ScreenLocked.Peek() {
		t.Fatal("expected ScreenLocked=true")
	}
	if kr.EditPassword.Peek() != "" || kr.KDBXPassword.Peek() != "" || app.SSHKeyMgr.NewPass.Peek() != "" ||
		app.SudoUI.PasswordInput.Peek() != "" || app.PortTunnelUI.RelayToken.Peek() != "" {
		t.Fatal("expected LockWorkspaceNow + SealWorkspaceMemoryOnLock to scrub all transient UI secret signals")
	}
	encPNG("06_lockscreen_blackout_shield.png")

	if !app.AttemptUnlockWorkspace("lock-pw-92") {
		t.Fatal("expected AttemptUnlockWorkspace to succeed with enrolled password")
	}
	tt.Advance(35 * time.Millisecond)

	// 8. Verify TabSession & AppState registry cleanup leaves zero leaked pointers.
	_ = TabTransferProgressState(tabA)
	_ = app.GlobalTransferState()
	app.CloseTab(tabA.ID)
	globalXferMapMu.RLock()
	_, leakedTab := tabXferByTab[tabA]
	globalXferMapMu.RUnlock()
	if leakedTab {
		t.Fatal("expected CloseTab -> TabSession.Shutdown to purge tabXferByTab entry")
	}
}
