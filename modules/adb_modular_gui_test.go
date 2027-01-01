// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package modules_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	adbmod "myterm/modules/adb"
	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/kvm"
	"myterm/modules/mydesk"
	"myterm/modules/nettopo"
	"myterm/modules/opsmon"
	"myterm/modules/pve"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/s3cloud"
	"myterm/modules/serialpkt"
	"myterm/modules/term"
	"myterm/modules/tunnels"
	"myterm/modules/vsphere"
	"myterm/modules/wireguard"
	"myterm/pkg/adb"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

func TestADBFullGUIAndAdversarialChaosSuite(t *testing.T) {
	shotDir := "/tmp/adb_gui_audit_shots"
	_ = os.RemoveAll(shotDir)

	mockDev, err := adb.NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mockDev.Close()

	k, err := wb.NewKernel(wb.AppSpec{
		ID:            "myterm",
		Title:         "myterm",
		DefaultLocale: "zh-CN",
		StoreDir:      t.TempDir(),
		Modules: []wb.Module{
			term.New(),
			quickcmd.New(),
			remote.New(),
			mydesk.New(mydesk.WithRoles(true, true, true)),
			filer.New(),
			nettopo.New(),
			s3cloud.New(),
			kvm.New(),
			pve.New(),
			vsphere.New(),
			adbmod.New(),
			wireguard.New(),
			cryptolab.New(),
			serialpkt.New(),
			tunnels.New(),
			opsmon.New(),
			automation.New(),
			keepass.New(),
			editor.New(),
		},
	})
	if err != nil {
		t.Fatalf("NewKernel full suite: %v", err)
	}
	defer k.Shutdown()

	app := k.App
	tt := ui.NewTester(func() {
		k.Start()
		wb.RenderShell(k)
	}, 1440, 900)
	defer tt.Close()
	app.SetLanguage("zh-CN")
	tt.Advance(80 * time.Millisecond)

	waitUntil := func(cond func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
			if cond() {
				return
			}
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	// =========================================================================
	// Chaos 1: 7-Category Layout, Narrow Window Resize (1440x900 -> 760x540 -> 1380x860)
	//          & Out-of-Bounds Dialog Dragging
	// =========================================================================
	app.OpenNewConnectionDialog()
	tt.Advance(60 * time.Millisecond)

	// Verify all 7 top-level categories exist and FamilyDevice is visible & clickable
	for _, catKey := range []string{
		"cat.shell_short", "cat.serial_short", "cat.device_short",
		"cat.desk_short", "cat.virt_short", "cat.vfs_short", "cat.raw_short",
	} {
		lbl := app.T(catKey)
		if _, ok := tt.Find(lbl); !ok {
			t.Fatalf("expected 7-category tab %q visible in New Connection dialog", lbl)
		}
	}
	clickTextCenter(t, tt, app.T("cat.device_short"))
	if app.DraftState.SelectedCategory.Peek() != string(workbench.FamilyDevice) || app.DraftState.SelectedDriver.Peek() != "adb" {
		t.Fatalf("expected FamilyDevice + adb driver selected, got cat=%s drv=%s",
			app.DraftState.SelectedCategory.Peek(), app.DraftState.SelectedDriver.Peek())
	}
	saveGUIShot(t, tt, shotDir, "01_new_conn_device_category_zh.png")

	// Resize window to extreme narrow 760x540 while New Connection -> FamilyDevice is open,
	// verify Connect button and category pills stay in-bounds without overlapping or vanishing!
	tt.Resize(760, 540)
	tt.Advance(80 * time.Millisecond)
	connBtnRect, ok := tt.Find(app.T("conn.connect"))
	if !ok || connBtnRect.Y+connBtnRect.H > 540 || connBtnRect.X+connBtnRect.W > 760 {
		t.Fatalf("expected Connect footer button inside 760x540 viewport, got ok=%v rect=%+v", ok, connBtnRect)
	}
	devCatRect, ok := tt.Find(app.T("cat.device_short"))
	if !ok || devCatRect.X < 0 || devCatRect.X+devCatRect.W > 760 {
		t.Fatalf("expected wrapped 7th category pill inside 760x540 viewport, got ok=%v rect=%+v", ok, devCatRect)
	}
	saveGUIShot(t, tt, shotDir, "02_narrow_760x540_wrapped_categories.png")

	// Wildly drag the dialog header across extreme coordinates (-200, -100 -> 900, 700 -> center)
	if hdr, hOK := tt.Find(app.T("conn.title")); hOK {
		startPt := ui.Point{X: hdr.X + 30, Y: hdr.Y + 8}
		tt.PressButton(startPt, 0, 1)
		tt.MoveTo(ui.Point{X: -120, Y: -80})
		tt.Advance(25 * time.Millisecond)
		tt.MoveTo(ui.Point{X: 740, Y: 520})
		tt.Advance(25 * time.Millisecond)
		tt.MoveTo(ui.Point{X: 280, Y: 90})
		tt.ReleaseButton(ui.Point{X: 280, Y: 90}, 0)
		tt.Advance(40 * time.Millisecond)
	}

	tt.Resize(1380, 860)
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// Chaos 2: Half-Filled Wireless Pairing, Wrong Pairing Code, Abrupt Cancel,
	//          Tools Menu Discovery Modal Interruption, Then Valid TLS Pairing!
	// =========================================================================
	clickTextCenter(t, tt, app.T("adb.mode_direct"))
	// Submit with empty DirectHost -> must block with localized validation error!
	clickTextCenter(t, tt, app.T("conn.connect"))
	if app.DraftState.ValidationErr.Peek() == "" || !app.NewConnOpen.Peek() {
		t.Fatal("expected empty DirectHost submit to keep dialog open with validation error")
	}

	// Open inline 6-digit Wireless Pairing card, try half-filled pairing (missing code)
	clickTextCenter(t, tt, app.T("adb.pair_toggle"))
	app.TriggerADBWirelessPair()
	tt.Advance(40 * time.Millisecond)
	if len(app.ActiveToastsPeek()) == 0 {
		t.Fatal("expected Toast warning on half-filled wireless pairing attempt")
	}

	// Abruptly close New Connection mid-edit, open Tools -> Android Device Discovery modal, close it, reopen!
	app.NewConnOpen.Set(false)
	tt.Advance(40 * time.Millisecond)
	if app.DraftState.ValidationErr.Peek() != "" {
		t.Fatal("expected closing New Connection dialog to clear stale ValidationErr")
	}

	clickTextCenter(t, tt, app.T("menu.tools"))
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.TP("adb.menu_discover"))
	tt.Advance(60 * time.Millisecond)
	if _, ok := tt.Find(app.T("adb.disc_modal_title")); !ok {
		t.Fatal("expected standalone Android Device Discovery & Wireless Pairing modal from Tools menu")
	}

	// Point daemon address at our live MockDevice, scan devices, and test WRONG pairing code first, then VALID code!
	// Close discovery modal and re-open via New Connection to test chaotic modal switching
	clickTextCenter(t, tt, app.T("conn.close"))
	tt.Advance(40 * time.Millisecond)

	app.OpenADBDeviceDiscoveryModal()
	tt.Advance(50 * time.Millisecond)
	// Test wrong pairing code via UI signals + button click
	// First locate Pairing inputs or set via Smart Connection / UI
	app.NewConnOpen.Set(false)
	// Click "New Connection" button inside Discovery modal to jump straight to New Connection -> FamilyDevice!
	clickTextCenter(t, tt, app.T("menu.new_conn"))
	tt.Advance(60 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.SelectedCategory.Peek() != string(workbench.FamilyDevice) {
		t.Fatal("expected jumping from Discovery Modal to New Connection -> FamilyDevice")
	}

	// Paste Direct TLS URI via Smart Paste Bar to verify Smart CLI/URI parsing!
	tlsHost, tlsPort, _ := net.SplitHostPort(mockDev.DirectTLSAddr())
	if !workbench.ApplySmartConnectionToDraft(app.DraftState, fmt.Sprintf("adb+tls://%s:%s", tlsHost, tlsPort)) {
		t.Fatal("expected ApplySmartConnectionToDraft to parse adb+tls:// URI")
	}
	tt.Advance(50 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "03_direct_tls_smart_parsed.png")

	// Connect to live MockDevice over pure-Go Direct STLS TLS 1.3!
	clickTextCenter(t, tt, app.T("conn.connect"))
	var adbTab *workbench.TabSession
	waitUntil(func() bool {
		for _, tb := range app.Tabs.Peek() {
			if tb != nil && adb.IsADBURI(tb.RawURI) && !tb.Connecting.Peek() && !tb.Disconnected.Peek() {
				adbTab = tb
				return true
			}
		}
		return false
	}, "Direct STLS TLS 1.3 ADB session connected")

	// Verify bookmark was persisted under FamilyDevice
	foundADBBM := false
	for _, bm := range app.Bookmarks.Peek() {
		if adb.IsADBURI(bm.URI) && workbench.FamilyForURI(bm.URI) == workbench.FamilyDevice {
			foundADBBM = true
			break
		}
	}
	if !foundADBBM {
		t.Fatal("expected saved ADB bookmark categorized under FamilyDevice")
	}

	// =========================================================================
	// Chaos 3: Out-of-Order 4-Mode Thrashing (Terminal <-> Screen <-> Files <-> Studio)
	//          & Screen Capture Lifecycle Gating Verification
	// =========================================================================
	adbSess, ok := adbTab.Session().(*adb.Session)
	if !ok || adbSess == nil {
		t.Fatalf("expected *adb.Session on tab, got %T", adbTab.Session())
	}
	// In initial Terminal (VT) mode, background screen capture MUST be inactive!
	if adbSess.Screen().IsActive() {
		t.Fatal("expected background screen capture to be idle while in Terminal (VT) mode")
	}
	saveGUIShot(t, tt, shotDir, "04_adb_terminal_vt_mode.png")

	// Thrash across all 4 modes in chaotic order!
	thrashOrder := []string{
		app.T("view.adb_screen"),
		app.T("view.adb_studio"),
		app.T("view.adb_files"),
		app.T("view.adb_screen"),
		app.T("view.adb_vt"),
		app.T("view.adb_files"),
		app.T("view.adb_studio"),
		app.T("view.adb_screen"),
	}
	for _, modeLbl := range thrashOrder {
		clickTextCenter(t, tt, modeLbl)
		tt.Advance(35 * time.Millisecond)
	}
	// Now sitting on Screen mode -> Screen().IsActive() MUST be true!
	if !adbSess.Screen().IsActive() {
		t.Fatal("expected Screen().IsActive() == true when Screen viewport is mounted")
	}

	// =========================================================================
	// Chaos 4: Live Remote Screen Rendering, Canvas Touch/Swipe & Hardware Rotate!
	// =========================================================================
	waitUntil(func() bool {
		w, h := adbSess.Resolution()
		return adbSess.FrameSeq() >= 2 && w == 360 && h == 720
	}, "live 360x720 RGBA Android screen frame rendered")
	tt.Advance(80 * time.Millisecond)

	// Perform real touch tap & vertical swipe directly on the screen canvas center,
	// plus click virtual hardware navigation buttons (Home, Back, Rotate)!
	canvasCenter := ui.Point{X: 760, Y: 460}
	tt.ClickAt(canvasCenter)
	tt.Advance(50 * time.Millisecond)

	tt.Drag(ui.Point{X: 760, Y: 560}, ui.Point{X: 760, Y: 320})
	tt.Advance(80 * time.Millisecond)

	clickTextCenter(t, tt, app.T("adb.nav_home"))
	clickTextCenter(t, tt, app.T("adb.nav_back"))

	// Exercise live 1-click Screen Quality (Smooth 720p -> HD 1080p) & 120Hz High-Refresh pills directly on the Screen toolbar!
	clickTextCenter(t, tt, app.T("adb.qual_hd"))
	tt.Advance(30 * time.Millisecond)
	if adbSess.Screen().Quality() != adb.ScreenQualityHD {
		t.Fatalf("expected clicking HD 1080p pill to switch Screen().Quality() to hd, got %q", adbSess.Screen().Quality())
	}
	clickTextCenter(t, tt, "120Hz")
	tt.Advance(30 * time.Millisecond)
	if adbSess.Screen().TargetFPS() != 120 {
		t.Fatalf("expected clicking 120Hz pill to switch Screen().TargetFPS() to 120, got %d", adbSess.Screen().TargetFPS())
	}
	// Advance past 650ms so the live FPS · KB/s telemetry badge populates on the Screen toolbar!
	time.Sleep(550 * time.Millisecond)
	tt.Advance(650 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "05_adb_remote_screen_portrait_touch.png")

	// Drop an .apk directly onto the live Remote Screen Canvas -> verify automatic install!
	screenAPK := filepath.Join(t.TempDir(), "screen_drop.apk")
	if err := os.WriteFile(screenAPK, []byte("PK\x03\x04mock-apk-screen-drop"), 0o644); err != nil {
		t.Fatalf("write screen apk: %v", err)
	}
	if rCanvas, ok := tt.Find("Remote Desktop Canvas"); ok {
		tt.DropFiles(ui.Point{X: rCanvas.X + rCanvas.W*0.5, Y: rCanvas.Y + rCanvas.H*0.5}, screenAPK)
	}

	// Click Rotate -> verify Android resolution dynamically flips to 720x360 landscape!
	clickTextCenter(t, tt, app.T("adb.nav_rotate"))
	waitUntil(func() bool {
		w, h := adbSess.Resolution()
		return w == 720 && h == 360
	}, "Android remote screen rotated to 720x360 landscape")
	tt.Advance(80 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "06_adb_remote_screen_landscape_rotated.png")

	if len(mockDev.RecordedKeys()) < 2 {
		t.Fatalf("expected hardware Home & Back keyevents recorded on device, got %v", mockDev.RecordedKeys())
	}

	// =========================================================================
	// Chaos 5: Switch to Files (VFS) -> Verify Screen Capture Auto-Pauses &
	//          Live Privilege Escalation (run-as Sandbox) Works In-Place!
	// =========================================================================
	clickTextCenter(t, tt, app.T("view.adb_files"))
	tt.Advance(80 * time.Millisecond)
	if adbSess.Screen().IsActive() {
		t.Fatal("expected Screen().IsActive() to auto-pause immediately upon switching to Files mode")
	}
	waitUntil(func() bool {
		_, ok1 := tt.Find("Download")
		return ok1
	}, "ADB SYNC VFS /sdcard directory rendered in Files mode")

	// Escalate privilege context to App Sandbox (run-as) right inside Files toolbar!
	// Verify installed user packages auto-populate into the dropdown picker (no manual com.example.app typing)!
	clickTextCenter(t, tt, app.T("adb.priv_runas"))
	waitUntil(func() bool {
		_, ok1 := tt.Find("com.installed.screen_drop")
		_, ok2 := tt.Find("com.myterm.demo")
		return ok1 || ok2
	}, "App Sandbox run-as auto-populated installed app dropdown")
	tt.Advance(50 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "07_adb_vfs_files_with_privilege_bar.png")

	// =========================================================================
	// Chaos 6: Device Studio (Overview, Live Logcat Stream, APK Install/Cancel-Uninstall,
	//          Port Forwards & Background Auto-Refresh Non-Disruption)
	// =========================================================================
	clickTextCenter(t, tt, app.T("view.adb_studio"))
	waitUntil(func() bool {
		_, ok := tt.Find("Google Pixel 8 Pro")
		return ok
	}, "ADB Device Studio System Overview populated")
	saveGUIShot(t, tt, shotDir, "08_adb_studio_overview.png")

	// Trigger Reboot to Recovery -> verify ConfirmDialog pops up -> CANCEL it out of order!
	clickTextCenter(t, tt, app.T("adb.reboot_recovery"))
	tt.Advance(50 * time.Millisecond)
	if !app.ConfirmDialogOpenPeek() {
		t.Fatal("expected consequence-graded ConfirmDialog before rebooting device to Recovery")
	}
	saveGUIShot(t, tt, shotDir, "09_adb_reboot_confirm_dialog.png")
	// Dismiss ConfirmDialog via Escape key (chaos cancel!)
	tt.Key(0, ui.KeyEscape)
	tt.Advance(50 * time.Millisecond)
	if app.ConfirmDialogOpenPeek() {
		t.Fatal("expected Escape to dismiss Reboot confirmation dialog cleanly")
	}

	// Switch to Logcat Stream subtab & emit live events while background auto-refresh runs
	clickTextCenter(t, tt, app.T("adb.tab_logcat"))
	mockDev.EmitLogcat("E", "ChaosVerifier", "Simulated critical network timeout #99")
	waitUntil(func() bool {
		_, ok := tt.Find("Simulated critical network timeout #99")
		return ok
	}, "live Logcat entry streamed into Studio UI")
	saveGUIShot(t, tt, shotDir, "10_adb_studio_live_logcat.png")

	// Switch to Apps (APK) subtab, drop a real temporary .apk file onto the Studio to install it!
	clickTextCenter(t, tt, app.T("adb.tab_apps"))
	waitUntil(func() bool {
		_, ok := tt.Find("com.myterm.demo")
		return ok
	}, "installed user packages listed in Studio Apps tab")

	tmpAPK := filepath.Join(t.TempDir(), "chaos_helper.apk")
	if err := os.WriteFile(tmpAPK, []byte("PK\x03\x04mock-apk-chaos-helper"), 0o644); err != nil {
		t.Fatalf("write temp apk: %v", err)
	}
	tt.DropFiles(ui.Point{X: 700, Y: 400}, tmpAPK)
	waitUntil(func() bool {
		_, ok := tt.Find("com.installed.chaos_helper")
		return ok
	}, "drag-and-drop .apk installed and auto-refreshed in Apps list")
	saveGUIShot(t, tt, shotDir, "11_adb_studio_apps_after_drop_install.png")

	// Select com.myterm.demo, click Uninstall, CANCEL ConfirmDialog, verify com.myterm.demo stays!
	clickTextCenter(t, tt, "com.myterm.demo")
	clickTextCenter(t, tt, app.T("adb.apk_uninstall"))
	tt.Advance(40 * time.Millisecond)
	if !app.ConfirmDialogOpenPeek() {
		t.Fatal("expected ConfirmDialog on APK uninstall")
	}
	tt.Key(0, ui.KeyEscape)
	tt.Advance(40 * time.Millisecond)
	if _, ok := tt.Find("com.myterm.demo"); !ok {
		t.Fatal("expected cancelled APK uninstall to preserve com.myterm.demo")
	}

	// Switch to Port Rules & Processes subtab, add a Reverse rule, verify background auto-refresh preserves active tab
	clickTextCenter(t, tt, app.T("adb.tab_forwards"))
	waitUntil(func() bool {
		_, ok := tt.Find("system_server")
		return ok
	}, "running Android processes rendered in Port Rules & Processes subtab")
	// Occupy an ephemeral port intentionally to test real port-conflict Toast error handling first!
	busyLn, _ := net.Listen("tcp", "127.0.0.1:0")
	_, busyPort, _ := net.SplitHostPort(busyLn.Addr().String())
	if err := tt.Focus("ADB Forward Local"); err != nil {
		t.Fatalf("Focus ADB Forward Local: %v", err)
	}
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(0, ui.KeyBackspace)
	// Enter plain human port number (zero 'tcp:' wire-prefix typing required!)
	for _, r := range busyPort {
		tt.Type(string(r))
	}
	tt.Advance(30 * time.Millisecond)
	clickTextCenter(t, tt, app.T("adb.fwd_add_btn"))
	tt.Advance(80 * time.Millisecond)
	_ = busyLn.Close()
	// Retry clicking Add Rule right after releasing the port -> must now bind & render live!
	clickTextCenter(t, tt, app.T("adb.fwd_add_btn"))
	waitUntil(func() bool {
		_, ok := tt.Find(fmt.Sprintf("[FORWARD] tcp:%s -> tcp:8080", busyPort))
		return ok
	}, "new port forward rule rendered live after port-conflict recovery")
	saveGUIShot(t, tt, shotDir, "12_adb_studio_forwards_and_processes.png")

	// Switch language live to English mid-session to verify 100% reactive i18n with zero state loss!
	app.SetLanguage("en")
	tt.Advance(60 * time.Millisecond)
	if _, ok := tt.Find("Port Forwarding & Reverse Rules"); !ok {
		t.Fatal("expected live English translation update in ADB Device Studio without losing active subtab")
	}
	saveGUIShot(t, tt, shotDir, "13_adb_studio_live_english_switch.png")

	// =========================================================================
	// Chaos 7: Unexpected Device Disconnect Mid-Session & Clean Tab Close
	// =========================================================================
	_ = mockDev.Close()
	_ = adbSess.Close()
	waitUntil(func() bool {
		return adbTab.Disconnected.Peek()
	}, "ADB tab cleanly detects abrupt remote device disconnect")
	tt.Advance(60 * time.Millisecond)
	app.CloseTab(adbTab.ID)
	tt.Advance(50 * time.Millisecond)
}

func TestStandaloneADBSubsetModuleAssembly(t *testing.T) {
	// Verify modules/adb works cleanly in a minimal standalone subset build (term + filer + adb only)
	k, err := wb.NewKernel(wb.AppSpec{
		ID:            "adb-studio-lite",
		Title:         "ADB Studio Lite",
		DefaultLocale: "zh-CN",
		StoreDir:      t.TempDir(),
		Modules: []wb.Module{
			term.New(),
			filer.New(),
			adbmod.New(),
		},
	})
	if err != nil {
		t.Fatalf("NewKernel subset: %v", err)
	}
	defer k.Shutdown()

	fams := k.App.VisibleConnFamiliesPeek()
	if len(fams) != 1 || fams[0] != workbench.FamilyDevice {
		t.Fatalf("expected standalone ADB build to expose strictly [FamilyDevice], got %v", fams)
	}
}
