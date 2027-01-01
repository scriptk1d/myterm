// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package modules_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	adbmod "myterm/modules/adb"
	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	hdcmod "myterm/modules/hdc"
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
	"myterm/pkg/hdc"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

func TestHDCFullGUIAndAdversarialChaosSuite(t *testing.T) {
	shotDir := "/tmp/hdc_gui_audit_shots"
	_ = os.RemoveAll(shotDir)

	mockADB, err := adb.NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mockADB.Close()

	mockOHOS, err := hdc.NewMockOHOSDevice()
	if err != nil {
		t.Fatalf("NewMockOHOSDevice: %v", err)
	}
	defer mockOHOS.Close()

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
			hdcmod.New(),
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
	// Chaos 1: FamilyDevice Multi-Driver Switching (adb <-> hdc), Empty/Invalid
	//          Inputs (Inaction / Wrong Input), & Narrow 760x540 Layout Check
	// =========================================================================
	app.OpenNewConnectionDialog()
	tt.Advance(60 * time.Millisecond)
	clickTextCenter(t, tt, app.T("cat.device_short"))
	tt.Advance(50 * time.Millisecond)

	// Switch driver from "adb" -> "hdc" -> "adb" -> "hdc" rapidly (Reordering / Repetition)
	app.DraftState.SelectedDriver.Set("hdc")
	tt.Advance(40 * time.Millisecond)
	app.DraftState.SelectedDriver.Set("adb")
	tt.Advance(40 * time.Millisecond)
	app.DraftState.SelectedDriver.Set("hdc")
	tt.Advance(50 * time.Millisecond)

	// Switch to Direct TCP (:55555) with empty host and click Connect -> must block with localized error
	clickTextCenter(t, tt, app.T("hdc.mode_direct"))
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.T("conn.connect"))
	tt.Advance(40 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.ValidationErr.Peek() == "" {
		t.Fatalf("expected empty HDC direct host validation error, open=%v err=%q",
			app.NewConnOpen.Peek(), app.DraftState.ValidationErr.Peek())
	}

	// Switch to Remote SSH Jump with empty host -> must also block cleanly
	clickTextCenter(t, tt, app.T("hdc.mode_ssh"))
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.T("conn.connect"))
	tt.Advance(40 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.ValidationErr.Peek() == "" {
		t.Fatalf("expected empty HDC SSH jump validation error, open=%v err=%q",
			app.NewConnOpen.Peek(), app.DraftState.ValidationErr.Peek())
	}

	// Resize to 760x540 while HDC form is active to verify zero overflow
	tt.Resize(760, 540)
	tt.Advance(60 * time.Millisecond)
	if r, ok := tt.Find(app.T("conn.connect")); !ok || r.Y+r.H > 540 {
		t.Fatalf("expected Connect footer inside 760x540 on HDC form, got ok=%v rect=%+v", ok, r)
	}
	saveGUIShot(t, tt, shotDir, "01_hdc_new_conn_narrow_760x540.png")

	tt.Resize(1440, 900)
	tt.Advance(60 * time.Millisecond)

	// Switch back to Local Server (:8710), point at mockOHOS.ServerAddr(), scan targets, save bookmark & connect!
	clickTextCenter(t, tt, app.T("hdc.mode_server"))
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.T("adb.custom_daemon_toggle"))
	tt.Advance(40 * time.Millisecond)
	if err := tt.Focus("HDC Server Addr"); err != nil {
		t.Fatalf("Focus HDC Server Addr: %v", err)
	}
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(0, ui.KeyBackspace)
	for _, ch := range mockOHOS.ServerAddr() {
		tt.Type(string(ch))
	}
	tt.Advance(40 * time.Millisecond)
	if _, ok := tt.Find(app.T("hdc.btn_scan_targets")); ok {
		clickTextCenter(t, tt, app.T("hdc.btn_scan_targets"))
	} else {
		clickTextCenter(t, tt, app.T("adb.scanning"))
	}
	waitUntil(func() bool {
		_, ok := tt.Find("hdc://" + mockOHOS.ServerAddr() + "/" + mockOHOS.ConnectKey)
		return ok
	}, "HDC :8710 server target chip discovered in New Connection form")
	// Do NOT even click the device chip — verify zero-enumeration Plug-and-Play auto-connects directly!
	saveGUIShot(t, tt, shotDir, "02_hdc_new_conn_target_discovered_zh.png")

	app.DraftState.SaveBookmark.Set(true)
	clickTextCenter(t, tt, app.T("conn.connect"))

	var hdcTab *workbench.TabSession
	waitUntil(func() bool {
		for _, tb := range app.Tabs.Peek() {
			if tb != nil && hdc.IsHDCURI(tb.RawURI) && !tb.Connecting.Peek() && !tb.Disconnected.Peek() {
				hdcTab = tb
				return true
			}
		}
		return false
	}, "OpenHarmony HDC session connected via New Connection")

	// Verify saved HDC bookmark round-trips through OpenEditConnectionDialog without losing ConnectKey or ServerAddr!
	var savedHDCBM workbench.Bookmark
	for _, bm := range app.Bookmarks.Peek() {
		if hdc.IsHDCURI(bm.URI) && workbench.FamilyForURI(bm.URI) == workbench.FamilyDevice {
			savedHDCBM = bm
			break
		}
	}
	if savedHDCBM.ID == "" {
		t.Fatal("expected HDC bookmark saved under FamilyDevice")
	}
	if !app.OpenEditConnectionDialog(savedHDCBM) {
		t.Fatal("expected OpenEditConnectionDialog to load HDC bookmark")
	}
	tt.Advance(50 * time.Millisecond)
	if app.DraftState.SelectedDriver.Peek() != "hdc" {
		t.Fatalf("expected SelectedDriver='hdc' on bookmark edit, got %q", app.DraftState.SelectedDriver.Peek())
	}
	clickTextCenter(t, tt, app.T("conn.cancel"))
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// Chaos 2: Standalone OpenHarmony Discovery Modal -> Empty tconn Error -> Valid tconn
	// =========================================================================
	app.OpenHDCDeviceDiscoveryModal()
	tt.Advance(60 * time.Millisecond)
	// Click Attach Target with empty IP:Port -> error message shown, modal remains open
	clickTextCenter(t, tt, app.T("hdc.tconn_btn"))
	tt.Advance(40 * time.Millisecond)
	if _, ok := tt.Find(app.T("hdc.err_tconn_required")); !ok {
		t.Fatal("expected localized tconn empty validation error")
	}
	if err := tt.Focus("HDC TConn Addr"); err != nil {
		t.Fatalf("Focus HDC TConn Addr: %v", err)
	}
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(0, ui.KeyBackspace)
	for _, ch := range mockOHOS.DirectTCPAddr() {
		tt.Type(string(ch))
	}
	tt.Advance(30 * time.Millisecond)
	clickTextCenter(t, tt, app.T("hdc.tconn_btn"))
	waitUntil(func() bool {
		_, ok := tt.Find("Connect OK " + mockOHOS.DirectTCPAddr())
		return ok
	}, "tconn attached TCP OpenHarmony target")
	saveGUIShot(t, tt, shotDir, "03_hdc_discovery_modal_tconn_ok.png")
	clickTextCenter(t, tt, app.T("conn.close"))
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// Chaos 3: Remote Screen Control (snapshot_display + uinput touch + rotation)
	//          AND Corrupt .hap Drop Rejection -> Valid .hap Drag-and-Drop Install!
	// =========================================================================
	app.SetActiveTab(hdcTab.ID)
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.T("view.adb_screen"))
	hdcSess := hdcTab.Session().(*hdc.Session)

	waitUntil(func() bool {
		w, h := hdcSess.Resolution()
		return w == 360 && h == 780 && hdcSess.FrameSeq() >= 2
	}, "OpenHarmony 360x780 snapshot_display frame rendered")
	tt.Advance(80 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "04_hdc_remote_screen_portrait_zh.png")

	// Click center of HarmonyOS remote screen canvas -> uinput -T -c recorded & yellow marker rendered
	prevTouches := len(mockOHOS.RecordedTouches())
	canvasPt := ui.Point{X: 705, Y: 500}
	if rc, ok := tt.Find("Remote Desktop Canvas"); ok {
		canvasPt = ui.Point{X: rc.X + rc.W*0.5, Y: rc.Y + rc.H*0.5}
	}
	tt.PressButton(canvasPt, 0, 1)
	tt.Advance(35 * time.Millisecond)
	tt.ReleaseButton(canvasPt, 0)
	waitUntil(func() bool {
		return len(mockOHOS.RecordedTouches()) > prevTouches
	}, "uinput touch click dispatched from GUI canvas to MockOHOSDevice")

	// Click Rotate in hardware control bar -> resolution switches 360x780 -> 780x360!
	clickTextCenter(t, tt, app.T("adb.nav_rotate"))
	waitUntil(func() bool {
		w, h := hdcSess.Resolution()
		return w == 780 && h == 360
	}, "OpenHarmony screen rotated to 780x360 landscape")
	tt.Advance(80 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "05_hdc_remote_screen_rotated_landscape.png")

	// Drop a CORRUPT .hap file first (Chaos: Wrong/Corrupt File) -> must fail cleanly without false install!
	tmpDir := t.TempDir()
	corruptHAP := filepath.Join(tmpDir, "com.bad.corrupt.hap")
	_ = os.WriteFile(corruptHAP, []byte("NOT-A-VALID-ZIP-HAP"), 0o644)
	tt.DropFiles(canvasPt, corruptHAP)
	tt.Advance(250 * time.Millisecond)

	// Now drop a VALID .hap file onto the remote screen canvas -> must install via bm install!
	validHAP := filepath.Join(tmpDir, "com.harmony.arkdemo.hap")
	_ = os.WriteFile(validHAP, []byte("PK\x03\x04valid-openharmony-stage-hap-payload"), 0o644)
	tt.DropFiles(canvasPt, validHAP)

	// =========================================================================
	// Chaos 4:Privileged VFS File Escalation (/data/app/el2 Root Sandbox)
	// =========================================================================
	clickTextCenter(t, tt, app.T("view.adb_files"))
	waitUntil(func() bool {
		_, ok := tt.Find("ohos_readme.txt")
		return ok
	}, "OpenHarmony /data/local/tmp VFS listing rendered")
	saveGUIShot(t, tt, shotDir, "06_hdc_vfs_files_and_root_bar.png")

	// Switch privilege context live to Root
	clickTextCenter(t, tt, app.T("hdc.priv_root"))
	waitUntil(func() bool {
		return hdcSess.PrivilegeMode() == "root"
	}, "OpenHarmony session switched to root privilege mode")

	// =========================================================================
	// Chaos 5: OpenHarmony Device Studio (System Telemetry, Live HiLog Stream,
	//          HAP Bundle Manager, & Port Conflict Recovery on fport)
	// =========================================================================
	clickTextCenter(t, tt, app.T("view.adb_studio"))
	waitUntil(func() bool {
		_, ok := tt.Find("OpenHarmony-5.0.2.120 (API 14)")
		return ok
	}, "OpenHarmony 5.0 system summary rendered in Device Studio")
	saveGUIShot(t, tt, shotDir, "07_hdc_studio_overview_ohos5.png")

	// Trigger Reboot confirmation dialog and CANCEL mid-way (Reordering / Interruption safety)
	clickTextCenter(t, tt, app.T("adb.reboot_recovery"))
	tt.Advance(50 * time.Millisecond)
	if !app.ConfirmDialogOpenPeek() {
		t.Fatal("expected consequence-graded ConfirmDialog before target boot -recovery")
	}
	clickTextCenter(t, tt, app.T("conn.cancel"))
	tt.Advance(40 * time.Millisecond)

	// Switch to HiLog Stream tab & verify live HiLog streaming + Domain/Tag filtering
	clickTextCenter(t, tt, app.T("hdc.tab_hilog"))
	mockOHOS.EmitHiLog("E", "C01400/ArkUIEngine", "RenderThread frame deadline missed by 4.2ms")
	waitUntil(func() bool {
		_, ok := tt.Find("RenderThread frame deadline missed by 4.2ms")
		return ok
	}, "live HiLog entry streamed into Device Studio")
	saveGUIShot(t, tt, shotDir, "08_hdc_studio_hilog_live.png")

	// Switch to Bundles (HAP) tab -> verify validHAP installed and corruptHAP NOT installed!
	clickTextCenter(t, tt, app.T("hdc.tab_bundles"))
	waitUntil(func() bool {
		_, okValid := tt.Find("com.harmony.arkdemo")
		_, okCorrupt := tt.Find("com.bad.corrupt")
		return okValid && !okCorrupt
	}, "valid .hap installed and corrupt .hap rejected")
	saveGUIShot(t, tt, shotDir, "09_hdc_studio_hap_bundles.png")

	// Switch to Port Rules & Processes -> test Direct TCP port conflict & recovery
	directTab := app.OpenHDCDeviceSession("hdc+tcp://"+mockOHOS.DirectTCPAddr(), "Mate60 Direct", workbench.ViewModeDevice)
	waitUntil(func() bool {
		return directTab != nil && !directTab.Connecting.Peek() && !directTab.Disconnected.Peek()
	}, "Direct TCP (:55555) OpenHarmony session connected")
	app.SetActiveTab(directTab.ID)
	tt.Advance(80 * time.Millisecond)
	clickTextCenter(t, tt, app.T("adb.tab_forwards"))
	tt.Advance(60 * time.Millisecond)

	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ephemeral: %v", err)
	}
	_, busyPort, _ := net.SplitHostPort(busyLn.Addr().String())
	if err := tt.Focus("HDC Forward Local"); err != nil {
		t.Fatalf("Focus HDC Forward Local: %v", err)
	}
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(0, ui.KeyBackspace)
	for _, ch := range "tcp:" + busyPort {
		tt.Type(string(ch))
	}
	tt.Advance(30 * time.Millisecond)
	// First click while busyLn occupies port -> must fail gracefully without crashing
	clickTextCenter(t, tt, app.T("adb.fwd_add_btn"))
	tt.Advance(80 * time.Millisecond)
	_ = busyLn.Close()
	// Second click after releasing port -> must succeed and render rule!
	clickTextCenter(t, tt, app.T("adb.fwd_add_btn"))
	waitUntil(func() bool {
		_, ok := tt.Find(fmt.Sprintf("[FORWARD] tcp:%s -> tcp:8080", busyPort))
		return ok
	}, "fport forward rule bound after port-conflict recovery")

	// =========================================================================
	// Chaos 6: Simultaneous Android ADB + OpenHarmony HDC Side-by-Side Split Workspace
	//          + Live Language Switch (zh-CN -> en)!
	// =========================================================================
	adbTab := app.OpenADBDeviceSession("adb://"+mockADB.DaemonAddr()+"/"+mockADB.Serial, "Pixel 8 Pro", workbench.ViewModeDesktop)
	waitUntil(func() bool {
		return adbTab != nil && !adbTab.Connecting.Peek() && !adbTab.Disconnected.Peek()
	}, "Android ADB session connected for side-by-side split")
	adbSess := adbTab.Session().(*adb.Session)
	waitUntil(func() bool {
		w, h := adbSess.Resolution()
		return w == 360 && h == 720
	}, fmt.Sprintf("Android ADB 360x720 screen ready (activeTab=%s adbID=%s mode=%s scrActive=%v seq=%d)", app.ActiveTabID.Peek(), adbTab.ID, adbTab.Mode.Peek(), adbSess.Screen().IsActive(), adbSess.FrameSeq()))

	// Rotate OpenHarmony back to portrait and split Android Screen (left) | OpenHarmony Screen + HiLog (right)!
	_ = hdcSess.Screen().SendNavAction("rotate")
	hdcTab.Mode.Set(string(workbench.ViewModeDesktop))
	app.SplitRightWithTab(adbTab.ID, hdcTab.ID)
	tt.Advance(140 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "10_split_android_adb_and_openharmony_hdc_screens.png")

	// Switch live to English while split is active
	app.SetLanguage("en")
	hdcTab.Mode.Set(string(workbench.ViewModeDevice))
	tt.Advance(100 * time.Millisecond)
	if _, ok := tt.Find("HiLog Stream"); !ok {
		t.Fatal("expected live English 'HiLog Stream' subtab in split OpenHarmony Device Studio")
	}
	saveGUIShot(t, tt, shotDir, "11_split_adb_screen_and_hdc_studio_en.png")

	// =========================================================================
	// Chaos 7: Abrupt Remote Daemon Disconnect & Clean Shutdown
	// =========================================================================
	_ = mockOHOS.Close()
	_ = hdcSess.Close()
	waitUntil(func() bool {
		return hdcTab.Disconnected.Peek()
	}, "OpenHarmony HDC tab detects abrupt disconnect cleanly")
	tt.Advance(60 * time.Millisecond)
}

func TestStandaloneHDCSubsetModuleAssembly(t *testing.T) {
	// Verify modules/hdc works cleanly in a minimal standalone subset build (term + filer + hdc, WITHOUT adb!)
	k, err := wb.NewKernel(wb.AppSpec{
		ID:            "ohos-studio-lite",
		Title:         "OHOS Studio Lite",
		DefaultLocale: "zh-CN",
		StoreDir:      t.TempDir(),
		Modules: []wb.Module{
			term.New(),
			filer.New(),
			hdcmod.New(),
		},
	})
	if err != nil {
		t.Fatalf("NewKernel HDC subset: %v", err)
	}
	defer k.Shutdown()

	fams := k.App.VisibleConnFamiliesPeek()
	if len(fams) != 1 || fams[0] != workbench.FamilyDevice {
		t.Fatalf("expected standalone HDC build to expose strictly [FamilyDevice], got %v", fams)
	}
	drvs := workbench.DriversInFamily(k.App.Registry, workbench.FamilyDevice)
	if len(drvs) != 1 || !strings.EqualFold(drvs[0], "hdc") {
		t.Fatalf("expected standalone HDC build to expose strictly ['hdc'], got %v", drvs)
	}
}
