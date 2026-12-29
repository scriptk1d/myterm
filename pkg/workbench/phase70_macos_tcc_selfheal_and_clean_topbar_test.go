// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"fmt"
	"image"
	"image/color"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/remotedesk"
)

type mockMacPermController struct {
	mu             sync.Mutex
	screenGranted  bool
	accessGranted  bool
	openedPanes    []string
	resetCalls     int
	relaunchCalled atomic.Bool
}

func (m *mockMacPermController) QueryStatus() mydesk.MacPermissionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return mydesk.MacPermissionStatus{
		Supported:              true,
		ScreenRecordingGranted: m.screenGranted,
		AccessibilityGranted:   m.accessGranted,
		HasRedactedPeerWindows: !m.screenGranted,
		InAppBundle:            true,
		BundleID:               mydesk.DefaultMacAppBundleID,
		AppBundlePath:          "/Applications/myterm.app",
	}
}

func (m *mockMacPermController) OpenPrivacyPane(pane string) error {
	m.mu.Lock()
	m.openedPanes = append(m.openedPanes, pane)
	m.mu.Unlock()
	return nil
}

func (m *mockMacPermController) ResetTCC(resetScreen, resetAccess bool) error {
	m.mu.Lock()
	m.resetCalls++
	if resetScreen {
		m.screenGranted = true
	}
	if resetAccess {
		m.accessGranted = true
	}
	m.mu.Unlock()
	return nil
}

func (m *mockMacPermController) RelaunchApp() error {
	m.relaunchCalled.Store(true)
	return nil
}

func TestPhase70MacKeycodesFourLocaleTCCAndReal1440x900CleanTopBarGUI(t *testing.T) {
	// 1. Verify extended macOS keycode mappings (right modifiers, CapsLock, F1..F12, and implied Shift)
	keyChecks := []struct {
		sym  uint32
		want int
	}{
		{remotedesk.KeysymSuperL, 55},
		{0xffec, 54}, // Right Command
		{remotedesk.KeysymShiftL, 56},
		{0xffe2, 60}, // Right Shift
		{0xffe5, 57}, // Caps Lock
		{remotedesk.KeysymAltL, 58},
		{0xffea, 61}, // Right Option
		{remotedesk.KeysymControlL, 59},
		{0xffe4, 62}, // Right Control
		{remotedesk.KeysymF1, 122},
		{remotedesk.KeysymF5, 96},
		{remotedesk.KeysymF12, 111},
	}
	for _, kc := range keyChecks {
		got, ok := mydesk.KeysymToMacKeyCode(kc.sym)
		if !ok || got != kc.want {
			t.Fatalf("KeysymToMacKeyCode(0x%x) = (%d, %v), want (%d, true)", kc.sym, got, ok, kc.want)
		}
	}
	if !mydesk.KeysymImpliesMacShift('A') || !mydesk.KeysymImpliesMacShift('@') || mydesk.KeysymImpliesMacShift('a') {
		t.Fatal("KeysymImpliesMacShift mismatch for uppercase / shifted symbols")
	}

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)

	// 2. Verify 4-locale completeness for all macOS TCC Host & Viewer HUD strings
	macKeys := []string{
		"mydesk.mac_perm_ready_badge",
		"mydesk.mac_perm_both_missing",
		"mydesk.mac_perm_screen_missing",
		"mydesk.mac_perm_access_missing",
		"mydesk.mac_perm_stale_hint",
		"mydesk.mac_btn_open_screen",
		"mydesk.mac_btn_open_access",
		"mydesk.mac_btn_reset_tcc",
		"mydesk.mac_btn_relaunch",
		"mydesk.mac_tcc_reset_ok",
		"desk.mac_hud_both_denied",
		"desk.mac_hud_screen_denied",
		"desk.mac_hud_access_denied",
		"desk.mac_btn_remote_prompt",
		"desk.mac_btn_remote_reset_tcc",
		"desk.mac_remote_req_sent",
	}
	for _, loc := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		app.SetLanguage(loc)
		for _, k := range macKeys {
			v := app.TP(k)
			if v == "" || v == k {
				t.Fatalf("[%s] missing translation for %q", loc, k)
			}
		}
	}

	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(false)
	tt.Advance(60 * time.Millisecond)

	recordShot := func(name string) {
		tt.Advance(80 * time.Millisecond)
		_ = savePhase70Shot(t, tt, shotDir, name)
	}

	// 3. Verify Top-Bar Off-Center Title ("myterm — r00t@windows12:~") is 100% REMOVED from the custom header!
	tab0 := app.OpenLocalShellTabInDir("r00t@windows12:~", "#10b981", "")
	if tab0 != nil {
		tab0.CustomTitleLocked.Set(true)
		tab0.Title.Set("r00t@windows12:~")
	}
	tt.Advance(60 * time.Millisecond)
	if _, found := tt.Find("myterm — r00t@windows12:~"); found {
		t.Fatal("regression: top menu bar still renders off-center 'myterm — r00t@windows12:~' title text!")
	}
	if _, found := tt.Find(app.TP("app.window_title")); found {
		t.Fatal("regression: top menu bar still renders window_title text!")
	}
	if _, found := tt.Find("r00t@windows12:~"); !found {
		t.Fatal("expected tab bar itself to still display active tab title 'r00t@windows12:~'")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Clean Top Menu Bar Without Off-Center Title")
	recordShot("01_clean_topbar_no_offcenter_title.png")

	// 4. Verify macOS Host TCC Diagnostic & 1-Click Self-Heal Card inside MyDesk Host Panel
	macMock := &mockMacPermController{
		screenGranted: false,
		accessGranted: false,
	}
	app.MacPermOps = macMock
	app.RefreshMyDeskMacPermissionStatus()
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("mydesk")
	tt.Advance(80 * time.Millisecond)

	if _, ok := tt.Find(app.TP("mydesk.mac_btn_reset_tcc")); !ok {
		t.Fatal("expected macOS TCC Reset Cache button visible in MyDesk Host panel when permissions are inactive")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "macOS Host TCC Self-Heal Card")
	recordShot("02_macos_host_tcc_selfheal_card.png")
	prevTheme := app.TerminalThemeName.Peek()
	app.ApplyBuiltinTheme("Catppuccin Latte")
	tt.Advance(60 * time.Millisecond)
	if app.TerminalThemeName.Peek() != "Catppuccin Latte" {
		t.Fatalf("expected light theme Catppuccin Latte active, got %q", app.TerminalThemeName.Peek())
	}
	recordShot("02b_macos_host_tcc_selfheal_card_light.png")
	if prevTheme != "" {
		app.ApplyBuiltinTheme(prevTheme)
		tt.Advance(40 * time.Millisecond)
	}

	if err := tt.Click(app.TP("mydesk.mac_btn_open_screen")); err != nil {
		t.Fatalf("click Open Screen Recording Settings: %v", err)
	}
	if err := tt.Click(app.TP("mydesk.mac_btn_open_access")); err != nil {
		t.Fatalf("click Open Accessibility Settings: %v", err)
	}
	if err := tt.Click(app.TP("mydesk.mac_btn_relaunch")); err != nil {
		t.Fatalf("click Relaunch myterm: %v", err)
	}
	if err := tt.Click(app.TP("mydesk.mac_btn_reset_tcc")); err != nil {
		t.Fatalf("click Reset TCC Cache: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if app.MyDeskUI.MacScreenGranted.Peek() && app.MyDeskUI.MacAccessGranted.Peek() {
			break
		}
	}
	if !app.MyDeskUI.MacScreenGranted.Peek() || !app.MyDeskUI.MacAccessGranted.Peek() || !macMock.relaunchCalled.Load() {
		t.Fatalf("expected macOS Host TCC self-heal buttons to update state (sc=%v ax=%v relaunch=%v)",
			app.MyDeskUI.MacScreenGranted.Peek(), app.MyDeskUI.MacAccessGranted.Peek(), macMock.relaunchCalled.Load())
	}
	if _, ok := tt.Find("● " + app.TP("mydesk.mac_perm_ready_badge")); !ok {
		t.Fatal("expected green macOS ready badge after TCC self-heal")
	}
	app.RightDockOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	// 5. Verify Remote Viewer HUD macOS TCC Warning Banner & Encrypted Remote Self-Heal RPC
	var remoteScOK atomic.Bool
	var remoteAxOK atomic.Bool
	var remotePromptReqs atomic.Int32

	const hostPass = "MacHeal2026"
	host := mydesk.NewHostServer()
	hostAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "714-308-952",
		AccessPassword: hostPass,
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 960, 540))
			for y := 0; y < 540; y++ {
				for x := 0; x < 960; x++ {
					img.SetRGBA(x, y, color.RGBA{R: 22, G: uint8(38 + (y*40)/540), B: 74, A: 255})
				}
			}
			return img, nil, 960, 540, nil
		},
		CustomMacPermissionStatus: func() mydesk.MacPermissionStatus {
			return mydesk.MacPermissionStatus{
				Supported:              true,
				ScreenRecordingGranted: remoteScOK.Load(),
				AccessibilityGranted:   remoteAxOK.Load(),
			}
		},
		CustomMacPermissionAction: func(action string) error {
			if action == "mac_request_permissions" {
				remotePromptReqs.Add(1)
			} else if action == "mac_reset_tcc" {
				remoteScOK.Store(true)
				remoteAxOK.Store(true)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	uri := fmt.Sprintf("mydesk://:%s@%s?transport=tcp", hostPass, hostAddr)
	tabMac := app.OpenProtocolSessionAsync("MacBook-Pro (714-308-952)", uri, "#06b6d4", ViewModeDesktop, nil, nil)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tabMac.DesktopView != nil {
			syncRemoteDesktopDiagnosticLogs(app, tabMac, tabMac.DesktopView)
		}
		tt.Advance(30 * time.Millisecond)
		if tabMac.DesktopView != nil && tabMac.DesktopView.MacScreenRecDenied.Peek() && tabMac.DesktopView.MacAccessibilityDenied.Peek() {
			break
		}
	}
	if !tabMac.DesktopView.MacScreenRecDenied.Peek() || !tabMac.DesktopView.MacAccessibilityDenied.Peek() {
		t.Fatal("expected Viewer HUD to receive live MacScreenRecDenied & MacAccessibilityDenied from HostStatusPayload")
	}
	if _, ok := tt.Find(app.TP("desk.mac_btn_remote_reset_tcc")); !ok {
		t.Fatal("expected Remote Viewer HUD to display macOS TCC warning banner and self-heal buttons")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Remote Viewer HUD macOS TCC Alert Banner")
	recordShot("03_remote_viewer_hud_macos_tcc_banner.png")

	if err := tt.Click(app.TP("desk.mac_btn_remote_prompt")); err != nil {
		t.Fatalf("click Open Settings on Mac from Viewer HUD: %v", err)
	}
	// Click Reset Stale TCC on Mac -> triggers encrypted MsgElevationReq -> clears banner live!
	time.Sleep(3100 * time.Millisecond) // Respect 3s host rate-limit window between remote TCC actions
	if err := tt.Click(app.TP("desk.mac_btn_remote_reset_tcc")); err != nil {
		t.Fatalf("click Reset Stale TCC on Mac from Viewer HUD: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		syncRemoteDesktopDiagnosticLogs(app, tabMac, tabMac.DesktopView)
		tt.Advance(30 * time.Millisecond)
		if !tabMac.DesktopView.MacScreenRecDenied.Peek() && !tabMac.DesktopView.MacAccessibilityDenied.Peek() {
			break
		}
	}
	if tabMac.DesktopView.MacScreenRecDenied.Peek() || tabMac.DesktopView.MacAccessibilityDenied.Peek() || remotePromptReqs.Load() < 1 {
		t.Fatalf("expected remote macOS TCC reset RPC to clear HUD warning banner (scDenied=%v axDenied=%v prompts=%d)",
			tabMac.DesktopView.MacScreenRecDenied.Peek(), tabMac.DesktopView.MacAccessibilityDenied.Peek(), remotePromptReqs.Load())
	}
	if _, ok := tt.Find(app.TP("desk.mac_btn_remote_reset_tcc")); ok {
		t.Fatal("expected macOS TCC HUD warning banner to disappear once remote permissions become active")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Remote Viewer HUD After macOS TCC Self-Heal")
	recordShot("04_remote_viewer_hud_macos_tcc_cleared.png")
}
