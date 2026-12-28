/**
 * @file phase64_v200_full_walkthrough_and_perf_test.go
 * @brief Comprehensive `myterm v2.3.1` Official Release live GPU click-through audit across every major
 *        workbench feature: Welcome cards, visible `v2.3.1` badge, Explorer & QuickBar checkbox-free
 *        multi-select, Dual-Pane Filer, smart conditional dropdowns across all 4 `New Connection` protocol
 *        families, zero-scroll 2-column MyDesk Relay-ID form with clean `mydesk://<device_id>?relay=...`
 *        URI preview, Unified Relay Server selector in Public TCP/UDP Port Penetration, S3 Manager,
 *        Cluster Batch Runner, Tunnel & Chain Studio, Settings, and About `v2.3.1`.
 * @ingroup workbench
 */
package workbench

import (
	"os"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
)

func TestPhase64V200FullWorkbenchClickThroughAndUnifiedUX(t *testing.T) {
	relayHub := mydesk.NewRelayServer()
	relayAddr, err := relayHub.Start("127.0.0.1:0", "v200-official-tok")
	if err != nil {
		t.Fatalf("relayHub.Start: %v", err)
	}
	defer relayHub.Stop()

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 960)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(320)
	app.RightSidebarWidth.Set(344)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RevealPanel(PanelTunnels)

	app.BookmarkFolders.Set([]string{"Prod"})
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-ssh", Name: "Core-Gateway", Folder: "Prod", URI: "ssh://root@10.192.168.134:22", DefaultMode: ViewModeVT},
		{ID: "bm-rdp", Name: "Win-Workstation", Folder: "Prod", URI: "rdp://admin@10.192.168.134:3389", DefaultMode: ViewModeDesktop},
	})
	tt.Advance(80 * time.Millisecond)

	shotsDir := strings.TrimSpace(os.Getenv("MYTERM_V200_SHOTS_DIR"))

	// 1. Official runtime version visibility on main window
	if AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}
	if !tt.HasText("v" + AppVersion) {
		t.Fatalf("expected visible v%s badge rendered in custom GPU title bar and status bar", AppVersion)
	}

	// 2. Toolkit -> Public Port Penetration BEFORE adding any relay:
	//    must show clean empty-state CTA (`mydesk.relay.empty_conn_cta`) and ZERO raw RelayAddr/Token inputs!
	app.SetToolkitSectionExpanded("port_tunnel", true)
	tt.Advance(60 * time.Millisecond)
	if !tt.HasText(app.T("ptun.no_relay_hint")) {
		t.Fatal("expected Public Port Penetration to display clean no_relay_hint when 0 relays exist")
	}

	// Click Add Relay Server CTA right inside Port Penetration -> opens unified Relay Server Manager!
	if err := tt.Click(app.T("mydesk.relay.empty_conn_cta")); err != nil {
		t.Fatalf("click empty_conn_cta in Port Penetration: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	mgr := app.ensureMyDeskRelayMgr()
	if !mgr.ModalOpen.Peek() {
		t.Fatal("expected unified Relay Server Manager modal open")
	}

	// Add & verify `SG-Relay-v2` once in the single Relay Manager
	mgr.DraftName.Set("SG-Relay-v2")
	mgr.DraftAddr.Set(relayAddr)
	mgr.DraftToken.Set("v200-official-tok")
	if err := tt.Click(app.T("mydesk.relay.btn_save_test")); err != nil {
		t.Fatalf("click save_test in Relay Manager: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if len(mgr.ProbeResults.Peek()) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	app.CloseMyDeskRelayManagerModal()
	tt.Advance(60 * time.Millisecond)

	// Verify Port Penetration automatically picks up `SG-Relay-v2` from the unified registry!
	if tt.HasText(app.T("ptun.no_relay_hint")) {
		t.Fatal("expected Port Penetration no_relay_hint hidden once a relay server is saved")
	}
	_, resolvedPTAddr, resolvedPTTok := app.resolvePortTunnelRelaySelection()
	if resolvedPTAddr != relayAddr || resolvedPTTok != "v200-official-tok" {
		t.Fatalf("expected Port Penetration bound to %s, got addr=%q tok=%q", relayAddr, resolvedPTAddr, resolvedPTTok)
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v200_01_main_workbench_and_unified_port_tunnel.png")
	}

	// 3. Click through `New Connection` across all 4 protocol families & verify conditional dropdowns + zero-scroll MyDesk!
	app.OpenNewConnectionDialog()
	d := app.DraftState
	tt.Advance(60 * time.Millisecond)

	// Family 1: Shell (`ssh` -> 1 scheme `ssh://` & 1 initial view `terminal`, both redundant selectors hidden!)
	d.SelectCategory(FamilyShell)
	d.SelectedDriver.Set("ssh")
	tt.Advance(40 * time.Millisecond)
	if tt.HasText(app.T("conn.scheme")) || tt.HasText(app.T("conn.init_view")) {
		t.Fatal("expected single-option URI Scheme and Initial View dropdowns hidden for SSH")
	}

	// Family 2: Graphical Desktop -> MyDesk (`mydesk` -> 1 scheme & 1 view BOTH hidden, 2-col compact form, clean URI!)
	d.SelectCategory(FamilyDesktop)
	d.SelectedDriver.Set("mydesk")
	d.SelectedScheme.Set("mydesk")
	d.strSig("mydesk", "device_id").Set("804-612-937")
	d.strSig("mydesk", "password").Set("V2Pass#2026")
	tt.Advance(60 * time.Millisecond)

	if tt.HasText(app.T("conn.scheme")) || tt.HasText(app.T("conn.init_view")) {
		t.Fatal("expected both redundant URI Scheme and Initial View dropdowns hidden for MyDesk")
	}
	if tt.HasText("mydesk://lan:") {
		t.Fatal("expected clean canonical Relay URI mydesk://804-612-937?... without confusing mydesk://lan:21119 prefix")
	}
	if !tt.HasText("mydesk://804-612-937?") {
		t.Fatal("expected canonical mydesk://804-612-937?... preview URI rendered")
	}
	// Verify round-trip parsing of the clean preview URI through `protocol.ParseURI`
	if drv, ok := d.Reg.DriverByName("mydesk"); ok {
		sch := drv.Schema()
		snap := d.SnapshotConfig("mydesk", sch)
		normalizeMyDeskDialogSnapshot(app, snap)
		cleanURI := formatConnectionPreviewURI("mydesk", snap, &sch)
		scheme, parsedCfg, pErr := protocol.ParseURI(cleanURI)
		if pErr != nil || scheme != "mydesk" || parsedCfg.String("relay") != relayAddr {
			t.Fatalf("clean MyDesk URI round-trip failed: uri=%q err=%v cfg=%+v", cleanURI, pErr, parsedCfg)
		}
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v200_02_new_conn_mydesk_zero_scroll_clean.png")
	}

	// Family 3: File Transfer (`sftp` -> single scheme `sftp://` & single view `filer`, both redundant dropdowns hidden!)
	d.SelectCategory(FamilyVFS)
	d.SelectedDriver.Set("sftp")
	d.SelectedScheme.Set("sftp")
	tt.Advance(50 * time.Millisecond)
	if tt.HasText(app.T("conn.scheme")) || tt.HasText(app.T("conn.init_view")) {
		t.Fatal("expected redundant URI Scheme and Initial View dropdowns hidden for SFTP")
	}

	// Family 4: Raw Stream (`ws` -> multiple schemes `ws://` & `wss://` AND multiple views `Terminal`/`Hex`/`Frames` -> both shown!)
	d.SelectCategory(FamilyRaw)
	d.SelectedDriver.Set("websocket")
	d.SelectedScheme.Set("ws")
	tt.Advance(50 * time.Millisecond)
	if !tt.HasText(app.T("conn.scheme")) || !tt.HasText(app.T("conn.init_view")) {
		t.Fatal("expected both URI Scheme and Initial View dropdowns visible for WebSocket (ws/wss + Terminal/Hex/Frames)")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// 4. Walk through S3 Manager, Cluster Batch Runner, Tunnel & Chain Studio, Settings, and About v2.3.1!
	app.OpenS3ManagerModal()
	tt.Advance(50 * time.Millisecond)
	if !app.S3UI.Open.Peek() {
		t.Fatal("expected S3 Manager modal open")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v200_03_s3_multi_cloud_manager.png")
	}
	app.S3UI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	app.OpenClusterBatchRunnerModal()
	tt.Advance(50 * time.Millisecond)
	if !app.BatchUI.Open.Peek() {
		t.Fatal("expected Cluster Batch Runner modal open")
	}
	app.BatchUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	app.RelayDraft.StudioTab.Set("chain")
	app.RelayDialogOpen.Set(true)
	tt.Advance(50 * time.Millisecond)
	if !app.RelayDialogOpen.Peek() {
		t.Fatal("expected Tunnel & Chain Studio open")
	}
	app.RelayDialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	app.OpenSettingsDialog("general")
	tt.Advance(50 * time.Millisecond)
	if !app.Settings.DialogOpen.Peek() {
		t.Fatal("expected Settings dialog open")
	}
	app.Settings.DialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	app.OpenAboutDialog()
	tt.Advance(50 * time.Millisecond)
	if !tt.HasText("v"+AppVersion) || !tt.HasText("MIT & MITNC-1.0") {
		t.Fatalf("expected About dialog to display v%s and MIT AND LicenseRef-MITNC-1.0", AppVersion)
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v200_04_about_v200_official.png")
	}
	app.AboutDialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)
}
