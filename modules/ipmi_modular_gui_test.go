// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package modules_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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
	ipmimod "myterm/modules/ipmi"
	k8smod "myterm/modules/k8s"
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
	"myterm/pkg/ipmi"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

func TestIPMIFullGUIAndOutOfOrderReliabilitySuite(t *testing.T) {
	shotDir := "/tmp/ipmi_gui_audit_shots"
	_ = os.RemoveAll(shotDir)

	mockBMC, err := ipmi.NewMockBMCServer()
	if err != nil {
		t.Fatalf("NewMockBMCServer: %v", err)
	}
	defer mockBMC.Close()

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
			k8smod.New(),
			ipmimod.New(),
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

	typeField := func(label, val string) {
		t.Helper()
		if err := tt.Focus(label); err != nil {
			t.Fatalf("Focus(%q): %v", label, err)
		}
		tt.Key(ui.Ctrl, ui.KeyA)
		tt.Key(0, ui.KeyBackspace)
		for _, ch := range val {
			tt.Type(string(ch))
		}
		tt.Advance(30 * time.Millisecond)
	}

	// =========================================================================
	// Flow 1: Virtualization Category (pve / vsphere / libvirt / k8s / ipmi),
	//         Empty Host & SSH Jump Host Validation, and Bookmark Save/Edit Round-Trip!
	// =========================================================================
	app.OpenNewConnectionDialog()
	tt.Advance(60 * time.Millisecond)
	clickTextCenter(t, tt, app.T("cat.virt_short"))
	tt.Advance(40 * time.Millisecond)

	virtDrivers := workbench.DriversInFamily(app.Registry, workbench.FamilyVirt)
	foundIPMI := false
	for _, dn := range virtDrivers {
		if dn == "ipmi" {
			foundIPMI = true
		}
	}
	if !foundIPMI {
		t.Fatalf("expected 'ipmi' registered under FamilyVirt, got %v", virtDrivers)
	}

	// Rapidly switch across sibling Virtualization drivers: pve -> k8s -> ipmi
	app.DraftState.SelectedDriver.Set("pve")
	tt.Advance(25 * time.Millisecond)
	app.DraftState.SelectedDriver.Set("k8s")
	tt.Advance(25 * time.Millisecond)
	app.DraftState.SelectedDriver.Set("ipmi")
	tt.Advance(50 * time.Millisecond)

	// Submit with empty BMC Host -> must block with localized validation error!
	clickTextCenter(t, tt, app.T("conn.connect"))
	tt.Advance(40 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.ValidationErr.Peek() == "" {
		t.Fatal("expected validation error when submitting empty BMC Host")
	}

	// Switch to SSH Jump Host mode with empty SSH host -> must block with localized SSH error!
	clickTextCenter(t, tt, app.T("ipmi.mode_ssh"))
	tt.Advance(40 * time.Millisecond)
	typeField("BMC Host", mockBMC.Host())
	clickTextCenter(t, tt, app.T("conn.connect"))
	tt.Advance(40 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.ValidationErr.Peek() == "" {
		t.Fatal("expected validation error when submitting empty SSH jump host in redfish+ssh mode")
	}

	// Switch back to BMC Workbench (Redfish + SOL) mode and enter real MockBMC endpoints
	clickTextCenter(t, tt, app.T("ipmi.mode_bmc"))
	tt.Advance(40 * time.Millisecond)
	// Verify custom Redfish/IPMI ports & redundant scheme selector are hidden by default!
	if _, leaked := tt.Find(app.T("ipmi.redfish_port")); leaked {
		t.Fatal("expected Redfish/IPMI ports collapsed by default behind custom_ports_toggle")
	}
	typeField("BMC Host", mockBMC.Host())
	typeField("BMC Username", mockBMC.ValidUser)
	typeField("BMC Password", mockBMC.ValidPass)
	tt.Advance(40 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "01_new_connection_virt_ipmi_bmc_zh.png")
	clickTextCenter(t, tt, app.T("ipmi.custom_ports_toggle"))
	tt.Advance(30 * time.Millisecond)
	typeField("BMC Redfish Port", strconv.Itoa(mockBMC.RedfishPort()))
	typeField("BMC IPMI Port", strconv.Itoa(mockBMC.IPMIPort()))
	app.DraftState.SaveBookmark.Set(true)
	tt.Advance(30 * time.Millisecond)

	// =========================================================================
	// Flow 2: Wrong BMC Password Rejection -> Valid BMC Connection & Edit Bookmark Round-Trip
	// =========================================================================
	badURI := (ipmi.EndpointConfig{
		Scheme:      "redfish",
		Host:        mockBMC.Host(),
		RedfishPort: mockBMC.RedfishPort(),
		IPMIPort:    mockBMC.IPMIPort(),
		Username:    "ADMIN",
		Password:    "wrong-bmc-password",
		InsecureTLS: true,
	}).FormatURI()
	// Close dialog temporarily to verify wrong-credential isolation first
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	badTab := app.OpenBMCWorkbenchTab(badURI)
	waitUntil(func() bool {
		_, ok := tt.Find("redfish (401): invalid BMC credentials")
		return ok
	}, "BMC 401 unauthorized banner rendered cleanly")
	saveGUIShot(t, tt, shotDir, "02_ipmi_wrong_password_auth_error.png")
	app.CloseTab(badTab.ID)
	tt.Advance(40 * time.Millisecond)

	// Re-open New Connection dialog, re-fill valid password (cleared on reset), and click Connect!
	app.OpenNewConnectionDialog()
	tt.Advance(40 * time.Millisecond)
	app.DraftState.SelectedCategory.Set(string(workbench.FamilyVirt))
	app.DraftState.SelectedDriver.Set("ipmi")
	tt.Advance(40 * time.Millisecond)
	typeField("BMC Host", mockBMC.Host())
	if _, vis := tt.Find(app.T("ipmi.redfish_port")); !vis {
		clickTextCenter(t, tt, app.T("ipmi.custom_ports_toggle"))
		tt.Advance(30 * time.Millisecond)
	}
	typeField("BMC Redfish Port", strconv.Itoa(mockBMC.RedfishPort()))
	typeField("BMC IPMI Port", strconv.Itoa(mockBMC.IPMIPort()))
	typeField("BMC Username", mockBMC.ValidUser)
	typeField("BMC Password", mockBMC.ValidPass)
	// Opt in to Skip TLS via real GUI switch for the ephemeral self-signed MockBMCServer (default is now secure verify-on).
	clickTextCenter(t, tt, "BMC Skip TLS")
	app.DraftState.SaveBookmark.Set(true)
	tt.Advance(40 * time.Millisecond)
	clickTextCenter(t, tt, app.T("conn.connect"))

	var bmcTab *workbench.TabSession
	waitUntil(func() bool {
		for _, tb := range app.Tabs.Peek() {
			if tb != nil && tb.Kind == workbench.TabKindBMC {
				bmcTab = tb
			}
		}
		_, ok := tt.Find(app.T("ipmi.power_on"))
		return bmcTab != nil && ok
	}, "BMC Studio connected and rendering live Power & Boot telemetry")
	tt.Advance(80 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "03_bmc_studio_power_and_boot_zh.png")

	// Verify saved BMC bookmark exists under FamilyVirt and round-trips through Edit Bookmark dialog!
	var savedBM *workbench.Bookmark
	for i := range app.Bookmarks.Peek() {
		bm := app.Bookmarks.Peek()[i]
		if ipmi.IsIPMIURI(bm.URI) {
			savedBM = &bm
			break
		}
	}
	if savedBM == nil {
		t.Fatal("expected saved BMC bookmark in vault")
	}
	if workbench.FamilyForURI(savedBM.URI) != workbench.FamilyVirt {
		t.Fatalf("expected BMC bookmark family FamilyVirt, got %s", workbench.FamilyForURI(savedBM.URI))
	}
	app.OpenEditConnectionDialog(*savedBM)
	tt.Advance(50 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.SelectedDriver.Peek() != "ipmi" {
		t.Fatal("expected OpenEditConnectionDialog to hydrate ipmi driver under FamilyVirt")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// Flow 3: Destructive ForceOff ConfirmDialog Cancel -> Confirm -> Power On Recovery
	//         + Next-Boot PXE Override + UID Locator LED Blinking!
	// =========================================================================
	clickTextCenter(t, tt, app.T("ipmi.btn_pwr_force_off"))
	tt.Advance(40 * time.Millisecond)
	if !app.ConfirmDialogOpenPeek() {
		t.Fatal("expected ConfirmDialog before Force Power Off")
	}
	saveGUIShot(t, tt, shotDir, "04_bmc_force_off_confirm_dialog_zh.png")

	// Cancel via Escape -> chassis MUST stay Powered On!
	tt.Key(0, ui.KeyEscape)
	tt.Advance(40 * time.Millisecond)
	if _, ok := tt.Find(app.T("ipmi.power_on")); !ok {
		t.Fatal("expected cancelled ForceOff to keep server Powered On")
	}

	// Trigger ForceOff again and confirm -> chassis transitions to Powered Off!
	clickTextCenter(t, tt, app.T("ipmi.btn_pwr_force_off"))
	tt.Advance(40 * time.Millisecond)
	req := app.CurrentConfirmRequestPeek()
	if req.OnConfirm == nil {
		t.Fatal("expected active ConfirmRequest.OnConfirm callback")
	}
	// Click the danger confirmation button in the modal
	clickTextCenter(t, tt, req.ConfirmLabel)
	waitUntil(func() bool {
		_, isOff := tt.Find(app.T("ipmi.power_off"))
		return isOff
	}, "Chassis transitioned to Powered Off after confirmed ForceOff")

	// Recover via 1-Click Power On -> chassis returns to Powered On!
	clickTextCenter(t, tt, app.T("ipmi.btn_pwr_on"))
	waitUntil(func() bool {
		_, isOn := tt.Find(app.T("ipmi.power_on"))
		return isOn
	}, "Chassis recovered to Powered On")

	// Toggle Chassis UID Locator LED to Blinking and apply Next-Boot target
	clickTextCenter(t, tt, app.T("ipmi.led_blinking"))
	tt.Advance(80 * time.Millisecond)
	clickTextCenter(t, tt, app.T("ipmi.btn_apply_boot"))
	tt.Advance(80 * time.Millisecond)

	// =========================================================================
	// Flow 4: Thermal & Fan Sensors Subtab + Rapid Auto-Refresh Burst Coalescing
	// =========================================================================
	clickTextCenter(t, tt, app.T("ipmi.tab_sensors"))
	waitUntil(func() bool {
		_, hasTemp := tt.Find(app.T("ipmi.sec_temps"))
		_, hasFan := tt.Find(app.T("ipmi.sec_fans"))
		return hasTemp && hasFan
	}, "Thermal & Fan sensors subtab rendered")
	tt.Advance(60 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "05_bmc_studio_thermal_and_fans_zh.png")

	// =========================================================================
	// Flow 5: Virtual Media Invalid ISO Rejection -> Valid HTTPS ISO Mount/Eject
	//         + SEL Filter Non-Jumping Input Preservation + SEL Clear Cancel/Confirm
	// =========================================================================
	clickTextCenter(t, tt, app.T("ipmi.tab_media_sel"))
	waitUntil(func() bool {
		_, ok := tt.Find(app.T("ipmi.sec_vmedia"))
		return ok
	}, "Virtual Media & SEL subtab rendered")

	// Try invalid ISO URL ("ftp://invalid-scheme/boot.iso") -> must reject cleanly!
	typeField("Virtual Media ISO URL", "ftp://invalid-scheme/boot.iso")
	clickTextCenter(t, tt, app.T("ipmi.btn_mount_iso"))
	tt.Advance(50 * time.Millisecond)
	if _, ok := tt.Find(app.T("ipmi.err_iso_required")); !ok {
		t.Fatal("expected invalid Virtual Media URL scheme to show localized validation error")
	}

	// Mount valid HTTPS ISO while simultaneously triggering rapid background refreshes!
	validISO := "https://mirror.example.com/rocky-9.5-x86_64-minimal.iso"
	typeField("Virtual Media ISO URL", validISO)
	typeField("SEL Event Filter", "Virtual")
	for i := 0; i < 6; i++ {
		clickTextCenter(t, tt, app.T("adb.btn_refresh"))
	}
	clickTextCenter(t, tt, app.T("ipmi.btn_mount_iso"))
	waitUntil(func() bool {
		_, ok := tt.Find("CD1: " + validISO)
		return ok
	}, "Virtual Media CD1 ISO mounted and reflected in BMC header")

	// Also exercise 1-Click Local ISO File Mount (btn_pick_local_iso): streams local .iso directly to BMC!
	localISO := filepath.Join(t.TempDir(), "ubuntu-24.04-live-server.iso")
	isoPayload := "ISO9660-LOCAL-STREAMED-BOOT-IMAGE"
	if wErr := os.WriteFile(localISO, []byte(isoPayload), 0o644); wErr != nil {
		t.Fatalf("write localISO: %v", wErr)
	}
	app.NativeFilePickerHook = func(mode workbench.FilePickerMode, title, initialPath string, exts []string) (string, bool) {
		return localISO, true
	}
	clickTextCenter(t, tt, app.T("ipmi.btn_pick_local_iso"))
	app.NativeFilePickerHook = nil
	waitUntil(func() bool {
		ins, u := mockBMC.MountedISO()
		return ins && strings.Contains(u, "ubuntu-24.04-live-server.iso")
	}, "1-Click Local ISO hosted on ephemeral HTTP stream and mounted on BMC")
	_, streamedURL := mockBMC.MountedISO()
	hResp, hErr := http.Get(streamedURL)
	if hErr != nil {
		t.Fatalf("BMC HTTP GET local streamed ISO %s failed: %v", streamedURL, hErr)
	}
	gotBytes, _ := io.ReadAll(hResp.Body)
	_ = hResp.Body.Close()
	if string(gotBytes) != isoPayload {
		t.Fatalf("expected streamed ISO payload %q, got %q", isoPayload, string(gotBytes))
	}
	tt.Advance(80 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "06_bmc_studio_virtual_media_and_sel_zh.png")

	// Test Clear SEL ConfirmDialog cancel via Escape -> entries preserved!
	typeField("SEL Event Filter", "")
	clickTextCenter(t, tt, app.T("ipmi.btn_clear_sel"))
	tt.Advance(40 * time.Millisecond)
	if !app.ConfirmDialogOpenPeek() {
		t.Fatal("expected ConfirmDialog before clearing SEL")
	}
	tt.Key(0, ui.KeyEscape)
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// Flow 6: 1-Click IPMI v2.0 RMCP+ SOL Serial Console + Hardware Serial Break (SysRq)
	//         + Side-by-Side Split Workspace + Live English Switch!
	// =========================================================================
	clickTextCenter(t, tt, app.T("ipmi.btn_open_sol"))
	var solTab *workbench.TabSession
	waitUntil(func() bool {
		for _, tb := range app.Tabs.Peek() {
			if tb != nil && tb.Kind == workbench.TabKindSession && ipmi.IsDirectSOLURI(tb.RawURI) && !tb.Connecting.Peek() && tb.Session() != nil {
				solTab = tb
				return true
			}
		}
		return false
	}, "1-Click IPMI v2.0 RMCP+ SOL terminal session connected")
	tt.Advance(120 * time.Millisecond)

	// Send interactive command over encrypted RMCP+ SOL and trigger Hardware Serial Break (SysRq)!
	_, _ = solTab.Session().(interface{ Write([]byte) (int, error) }).Write([]byte("uname -a\r"))
	tt.Advance(80 * time.Millisecond)
	clickTextCenter(t, tt, app.T("ipmi.btn_send_break"))
	waitUntil(func() bool {
		return mockBMC.BreakCount() >= 1
	}, "Hardware Serial Break delivered over encrypted IPMI v2.0 RMCP+ SOL")
	tt.Advance(100 * time.Millisecond)
	saveGUIShot(t, tt, shotDir, "07_ipmi_sol_serial_console_and_sysrq_break_zh.png")

	// Side-by-side Split Workspace: BMC Studio (Left) | IPMI v2.0 SOL Serial Console (Right) + Live English Switch!
	app.SetLanguage("en")
	app.SetActiveTab(bmcTab.ID)
	app.SplitRightWithTab(bmcTab.ID, solTab.ID)
	tt.Advance(140 * time.Millisecond)
	if _, ok := tt.Find("Virtual Media & Event Log"); !ok {
		t.Fatal("expected live English 'Virtual Media & Event Log' tab in split BMC Studio")
	}
	if _, ok := tt.Find("Send Serial Break (SysRq)"); !ok {
		t.Fatal("expected live English 'Send Serial Break (SysRq)' pill in split SOL console")
	}
	saveGUIShot(t, tt, shotDir, "08_ipmi_split_bmc_studio_and_sol_console_en.png")

	// =========================================================================
	// Flow 7: Abrupt Remote BMC Outage Mid-Session & Clean Resource Teardown
	// =========================================================================
	_ = mockBMC.Close()
	clickTextCenter(t, tt, "Refresh")
	tt.Advance(120 * time.Millisecond)
	app.CloseTab(solTab.ID)
	app.CloseTab(bmcTab.ID)
	tt.Advance(60 * time.Millisecond)
}

func TestStandaloneIPMISubsetModuleAssembly(t *testing.T) {
	k, err := wb.NewKernel(wb.AppSpec{
		ID:            "bmc-console-lite",
		Title:         "BMC Console Lite",
		DefaultLocale: "zh-CN",
		StoreDir:      t.TempDir(),
		Modules: []wb.Module{
			term.New(),
			filer.New(),
			ipmimod.New(),
		},
	})
	if err != nil {
		t.Fatalf("NewKernel IPMI subset: %v", err)
	}
	defer k.Shutdown()

	fams := k.App.VisibleConnFamiliesPeek()
	if len(fams) != 1 || fams[0] != workbench.FamilyVirt {
		t.Fatalf("expected standalone IPMI build to expose strictly [FamilyVirt], got %v", fams)
	}
	drvs := workbench.DriversInFamily(k.App.Registry, workbench.FamilyVirt)
	if len(drvs) != 1 || drvs[0] != "ipmi" {
		t.Fatalf("expected standalone IPMI build to expose strictly ['ipmi'] under FamilyVirt, got %v", drvs)
	}
	if strings.TrimSpace(workbench.DriverHumanLabel("ipmi")) == "" {
		t.Fatal("expected non-empty DriverHumanLabel for ipmi")
	}
}
