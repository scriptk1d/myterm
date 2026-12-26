// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file phase90_w2_elevation_test.go
 * @brief Headless state, authorization flow, relaunch hook, and 4-locale parity tests
 *        for Wintun auto-provisioning and Linux CAP_NET_ADMIN authorization modals.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"testing"
	"time"

	"myterm/pkg/wireguard"
)

func TestElevationModalsAndFourLocaleParity(t *testing.T) {
	keys := []string{
		"wintun.title", "wintun.subtitle", "wintun.version_lbl", "wintun.arch_lbl",
		"wintun.source_lbl", "wintun.sha_lbl", "wintun.dl_progress_fmt",
		"wintun.btn_download", "wintun.btn_downloading", "wintun.btn_local",
		"wintun.local_path_ph", "wintun.btn_apply_local", "wintun.btn_cancel",
		"wintun.install_ok_fmt", "wintun.uac_needed_notice", "wintun.fallback_tag",
		"lintun.title", "lintun.subtitle", "lintun.target_lbl", "lintun.cmd_lbl",
		"lintun.pw_lbl", "lintun.pw_ph", "lintun.btn_sudo", "lintun.btn_pkexec",
		"lintun.btn_relaunch", "lintun.btn_cancel", "lintun.granted_notice",
		"lintun.err_empty_pw", "lintun.appimage_warn", "lintun.win_uac_op_fmt",
	}
	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		cat := uiCatalogs[loc]
		for _, k := range keys {
			val := cat[k]
			if val == "" || val == k {
				t.Fatalf("missing i18n translation for locale=%q key=%q", loc, k)
			}
		}
	}

	app := NewAppState()
	st := ElevationUIState(app)

	// 1. Wintun missing fallback opens Wintun provisioning modal.
	HandleWireGuardTUNFallback(app, wireguard.FallbackReasonWintunMissing, "wintun.dll not found", "peer-2", nil)
	if !st.WintunOpen.Peek() {
		t.Fatal("expected Wintun provisioning modal to open on wintun_missing fallback")
	}
	st.WintunOpen.Set(false)

	// 2. Linux CAP_NET_ADMIN authorization modal: empty sudo pw rejected, pkexec succeeds, relaunch hook invoked.
	OpenLinuxTunAuthModal(app, "operation not permitted", nil)
	if !st.LinuxTunOpen.Peek() {
		t.Fatal("expected Linux TUN auth modal to open")
	}
	if ok := SubmitLinuxTunAuthorization(app, false); ok {
		t.Fatal("expected empty sudo password to be rejected")
	}

	calledPkexec := false
	grantDone := make(chan struct{})
	st.mu.Lock()
	st.grantFn = func(_ context.Context, exePath, _ string, usePkexec bool) (string, error) {
		calledPkexec = usePkexec && exePath != ""
		close(grantDone)
		return "", nil
	}
	st.mu.Unlock()

	if !SubmitLinuxTunAuthorization(app, true) {
		t.Fatal("expected pkexec submission to start")
	}
	select {
	case <-grantDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pkexec grant callback")
	}
	// Drain queued PostUI callbacks on the test's main goroutine (simulating UI event loop).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.postMu.Lock()
		queued := app.pendingUIPosts
		app.pendingUIPosts = nil
		app.postMu.Unlock()
		for _, fn := range queued {
			fn()
		}
		if st.LinuxTunGranted.Peek() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !calledPkexec || !st.LinuxTunGranted.Peek() {
		t.Fatalf("expected pkexec grant to succeed (calledPkexec=%v, granted=%v)", calledPkexec, st.LinuxTunGranted.Peek())
	}

	relaunched := false
	st.mu.Lock()
	st.relaunch = func(exePath string) error {
		relaunched = exePath != ""
		return nil
	}
	st.mu.Unlock()
	RelaunchForLinuxCapNetAdmin(app)
	if !relaunched {
		t.Fatal("expected relaunch hook to execute after setcap success")
	}
}
