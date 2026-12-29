// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"fmt"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
)

func TestPhase69AllMyDeskDiagnosticStatusCodesFourLocaleCoverageAndFallback(t *testing.T) {
	defer mydesk.SetGlobalDebugLevel(0)

	app := NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	defer app.ShutdownAll()

	allCodes := mydesk.AllDiagnosticStatusCodes()
	if len(allCodes) < 25 {
		t.Fatalf("expected >= 25 canonical MRDP/MRLY diagnostic status codes, got %d", len(allCodes))
	}

	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		app.SetLanguage(lang)
		for _, code := range allCodes {
			tKey := "mydesk.status." + string(code) + ".title"
			hKey := "mydesk.status." + string(code) + ".hint"
			gotTitle := app.TP(tKey)
			gotHint := app.TP(hKey)
			if gotTitle == "" || gotTitle == tKey {
				t.Fatalf("[%s] missing localized title for %s (%s)", lang, code, tKey)
			}
			if gotHint == "" || gotHint == hKey {
				t.Fatalf("[%s] missing localized troubleshooting hint for %s (%s)", lang, code, hKey)
			}

			resolvedCode, title, hint, _ := FormatMyDeskDiagnostic(app, "["+string(code)+"] simulated diagnostic check")
			if resolvedCode != code || title == "" || hint == "" {
				t.Fatalf("[%s] FormatMyDeskDiagnostic failed for %s: code=%q title=%q hint=%q", lang, code, resolvedCode, title, hint)
			}
		}

		for _, uiKey := range []string{"desk.debug_off", "desk.debug_tip", "mydesk.diag_retry_btn", "mydesk.diag_retry_tip", "desk.mydesk_proto_log_title"} {
			v := app.TP(uiKey)
			if v == "" || v == uiKey {
				t.Fatalf("[%s] missing debug UI translation key %q", lang, uiKey)
			}
		}
	}

	app.SetLanguage("zh-CN")
	cases := []struct {
		raw      string
		wantCode mydesk.StatusCode
	}{
		{"protocol uri: parse \"mydesk://:bad\": invalid port", mydesk.StatusBadTarget},
		{"mydesk: remote host stopped", mydesk.StatusSessionClosed},
		{"mydesk: remote host service stopped", mydesk.StatusSessionClosed},
		{"mydesk: AEAD authentication failed on PING(0x07)", mydesk.StatusAEADIntegrity},
		{"mydesk: remote host heartbeat timeout after 4600ms", mydesk.StatusHeartbeatTimeout},
		{"dial tcp: lookup office-box.corp.local: no such host", mydesk.StatusDNSFailed},
		{"mydesk relay: lookup relay.corp.local: no such host", mydesk.StatusRelayDNSFailed},
		{"mydesk relay: relay server 1.2.3.4:21118 at maximum session capacity", mydesk.StatusRelaySessionLimit},
		{"mydesk relay: device ID conflict on relay", mydesk.StatusRelayDeviceConflict},
		{"mydesk relay: endpoint 1.2.3.4:21119 is not an MRLY v1 Relay Hub (connected to MyDesk Host Direct port instead of Public Relay port)", mydesk.StatusRelayProtocolMismatch},
		{"some totally unexpected Winsock driver error 10107", mydesk.StatusNetUnreachable},
	}
	for _, tc := range cases {
		code, title, hint, _ := FormatMyDeskDiagnosticForScheme(app, tc.raw, true)
		if code != tc.wantCode {
			t.Fatalf("raw=%q: expected code %s, got %s", tc.raw, tc.wantCode, code)
		}
		if title == "" || hint == "" || strings.Contains(title, "mydesk.status.") {
			t.Fatalf("raw=%q: expected non-empty zh-CN title & hint, got title=%q hint=%q", tc.raw, title, hint)
		}
	}

	app.SetMyDeskDebugLevel(0)
	for want := 1; want <= 3; want++ {
		got := app.CycleMyDeskDebugLevel()
		if got != want || mydesk.GlobalDebugLevel() != want || app.MyDeskDebugLevel() != want {
			t.Fatalf("CycleMyDeskDebugLevel step %d: got=%d global=%d ui=%d", want, got, mydesk.GlobalDebugLevel(), app.MyDeskDebugLevel())
		}
	}
	if got := app.CycleMyDeskDebugLevel(); got != 0 {
		t.Fatalf("expected wrap back to 0, got %d", got)
	}
}

func TestPhase69Real1440x900MyDeskDebugConsoleAndErrorBranchesGUI(t *testing.T) {
	defer mydesk.SetGlobalDebugLevel(0)
	mydesk.SetGlobalDebugLevel(0)

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	const hostPass = "GuiDiag2026"
	const devID = "908-417-263"

	host := mydesk.NewHostServer()
	hostAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       devID,
		AccessPassword: hostPass,
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 960, 540))
			for y := 0; y < 540; y++ {
				for x := 0; x < 960; x++ {
					img.SetRGBA(x, y, color.RGBA{
						R: uint8(18 + (x*24)/960),
						G: uint8(34 + (y*48)/540),
						B: 68,
						A: 255,
					})
				}
			}
			return img, nil, 960, 540, nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(false)
	tt.Advance(60 * time.Millisecond)

	recordShot := func(name string) {
		tt.Advance(80 * time.Millisecond)
		_ = savePhase70Shot(t, tt, shotDir, name)
	}

	// 1. Trigger MRLY-426 wrong-port error (pointing ?relay= at MRDP Host port 21119 instead of Relay port 21118)
	wrongRelayURI := fmt.Sprintf("mydesk://:%s@%s?relay=%s&transport=tcp", hostPass, devID, hostAddr)
	tabWrong := app.OpenProtocolSessionAsync("Office-Workstation ("+devID+")", wrongRelayURI, "#a855f7", ViewModeDesktop, nil, nil)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if tabWrong.Disconnected.Peek() && tabWrong.DisconnectReason.Peek() != "" {
			break
		}
	}
	for i := 0; i < 4; i++ {
		if tabWrong.DesktopView != nil {
			syncRemoteDesktopDiagnosticLogs(app, tabWrong, tabWrong.DesktopView)
		}
		tt.Advance(30 * time.Millisecond)
	}

	if gotCode := mydesk.ExtractStatusCode(tabWrong.DisconnectReason.Peek()); gotCode != mydesk.StatusRelayProtocolMismatch {
		t.Fatalf("expected MRLY-426 on wrong relay port, got %q (reason=%q)", gotCode, tabWrong.DisconnectReason.Peek())
	}
	if _, ok := tt.Find("[MRLY-426]"); !ok {
		t.Fatalf("expected [MRLY-426] badge on 1440x900 GUI card")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "MRLY-426 Wrong Relay Port Card")
	recordShot("01_mrly_426_wrong_relay_port_zh.png")

	// 2. Click "Diagnose (-v)" button directly in the 1440x900 GUI error card -> verifies Debug: -vv activates and emits debug1:/debug2: traces!
	if err := tt.Click(app.TP("mydesk.diag_retry_btn")); err != nil {
		t.Fatalf("click Diagnose (-v) button on error card: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if tabWrong.DesktopView != nil {
			syncRemoteDesktopDiagnosticLogs(app, tabWrong, tabWrong.DesktopView)
		}
		tt.Advance(30 * time.Millisecond)
		if !tabWrong.Connecting.Peek() && tabWrong.Disconnected.Peek() && strings.Contains(tabWrong.DesktopView.LogText.Peek(), "debug1:") {
			break
		}
	}
	for i := 0; i < 3; i++ {
		syncRemoteDesktopDiagnosticLogs(app, tabWrong, tabWrong.DesktopView)
		tt.Advance(30 * time.Millisecond)
	}
	if mydesk.GlobalDebugLevel() < 2 {
		t.Fatalf("expected clicking Diagnose (-v) to raise debug level to >=2, got %d", mydesk.GlobalDebugLevel())
	}
	logTxt := tabWrong.DesktopView.LogText.Peek()
	if !strings.Contains(logTxt, "debug1:") || strings.Contains(logTxt, hostPass) {
		t.Fatalf("expected redacted debug1: trace after Diagnose (-v) click, got:\n%s", logTxt)
	}
	if _, ok := tt.Find("Debug: -vv"); !ok {
		t.Fatalf("expected 'Debug: -vv' pill visible in Protocol Log Console header")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "MRLY-426 With ssh -v Debug Trace Console")
	recordShot("02_mrly_426_ssh_v_debug_trace_console.png")
	app.CloseTab(tabWrong.ID)
	tt.Advance(60 * time.Millisecond)

	// 3. Connect valid live MyDesk E2EE session with Debug: -vv open -> inspect live [MRDP-200] + debug1:/debug2: console!
	validURI := fmt.Sprintf("mydesk://:%s@%s?transport=tcp", hostPass, hostAddr)
	tabOK := app.OpenProtocolSessionAsync("Prod-Host ("+devID+")", validURI, "#10b981", ViewModeDesktop, nil, nil)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if !tabOK.Connecting.Peek() && !tabOK.Disconnected.Peek() && tabOK.Session() != nil {
			if mdSess, ok := tabOK.Session().(*mydesk.ClientSession); ok && mdSess.FrameSeq() >= 1 {
				break
			}
		}
	}
	tabOK.DesktopView.LogBarOpen.Set(true)
	for i := 0; i < 5; i++ {
		syncRemoteDesktopDiagnosticLogs(app, tabOK, tabOK.DesktopView)
		tt.Advance(40 * time.Millisecond)
	}
	// Click Debug: -vv -> cycles to Debug: -vvv in real GUI!
	if err := tt.Click("Debug: -vv"); err != nil {
		t.Fatalf("click Debug: -vv pill in Protocol Console: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if _, ok := tt.Find("Debug: -vvv"); !ok || app.MyDeskDebugLevel() != 3 {
		t.Fatalf("expected clicking Debug: -vv to advance to Debug: -vvv (level=%d)", app.MyDeskDebugLevel())
	}
	okLogs := tabOK.DesktopView.LogText.Peek()
	if !strings.Contains(okLogs, "debug1:") || !strings.Contains(okLogs, "[MRDP-200]") {
		t.Fatalf("expected debug1: and [MRDP-200] in connected session console, got:\n%s", okLogs)
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Connected E2EE Session With Live Debug -vvv Console")
	recordShot("03_connected_e2ee_live_debug_vvv_console.png")

	// 4. Stop remote HostServer gracefully -> Viewer transitions to amber [MRDP-410] Session Closed card!
	host.Stop()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		syncRemoteDesktopDiagnosticLogs(app, tabOK, tabOK.DesktopView)
		tt.Advance(30 * time.Millisecond)
		if tabOK.Disconnected.Peek() && strings.Contains(tabOK.DisconnectReason.Peek(), "MRDP-410") {
			break
		}
	}
	for i := 0; i < 4; i++ {
		syncRemoteDesktopDiagnosticLogs(app, tabOK, tabOK.DesktopView)
		tt.Advance(30 * time.Millisecond)
	}
	if _, ok := tt.Find("[MRDP-410]"); !ok {
		t.Fatalf("expected [MRDP-410] graceful close badge on 1440x900 GUI, reason=%q", tabOK.DisconnectReason.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "MRDP-410 Graceful Remote Host Disconnect Card")
	recordShot("04_mrdp_410_graceful_host_closed_card.png")
}
