/**
 * @file phase65_v210_disconnect_and_visual_automation_test.go
 * @brief End-to-end verification of `myterm v2.3.0`:
 *        1. Instant server & relay disconnect status updates across MyDesk Viewer (UDP P2P & Relay),
 *           Host->Relay registration, Relay Manager liveness, and Port Penetration cards.
 *        2. Zero-JSON Unified Automation & Cluster Center (Visual Playbook Builder, Multi-Host Batch
 *           with open tabs & folder pills, 1-click Expect presets, and automatic Command History fallback).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func TestPhase65V210InstantDisconnectAndVisualAutomationStudio(t *testing.T) {
	shotsDir := strings.TrimSpace(os.Getenv("MYTERM_V210_SHOTS_DIR"))

	relayHub := mydesk.NewRelayServer()
	relayAddr, err := relayHub.Start("127.0.0.1:0", "v210-disc-tok")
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
	app.LeftSidebarWidth.Set(310)
	app.RightSidebarWidth.Set(340)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RevealPanel(PanelTunnels)

	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-1", Name: "Prod-API-01", Folder: "Prod", URI: "ssh://root@10.192.168.101:22"},
		{ID: "bm-2", Name: "Prod-API-02", Folder: "Prod", URI: "ssh://root@10.192.168.102:22"},
		{ID: "bm-3", Name: "Staging-DB", Folder: "Staging", URI: "ssh://admin@10.192.168.134:22"},
	})
	tt.Advance(80 * time.Millisecond)

	if !tt.HasText("v" + AppVersion) {
		t.Fatalf("expected visible v%s badge in workbench chrome", AppVersion)
	}

	// -------------------------------------------------------------------------
	// 1. Live MyDesk Relay + Host -> Viewer Session -> Stop Server -> Instant UI Disconnect (< 1.5s)!
	// -------------------------------------------------------------------------
	mgr := app.ensureMyDeskRelayMgr()
	mgr.Servers.Set([]vault.StoredMyDeskRelayServer{
		{ID: "r-main", Name: "Core-Relay", Addr: relayAddr, Token: "v210-disc-tok", IsDefault: true},
	})
	mgr.ActiveHostRelayID.Set("r-main")
	mgr.SelectedConnectRelayID.Set("r-main")
	app.MyDeskUI.RelayAddr.Set(relayAddr)
	app.MyDeskUI.RelayToken.Set("v210-disc-tok")

	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("XDG_SESSION_TYPE", "")
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DiscoveryPort = -1
	app.MyDeskUI.DeviceID.Set("804-612-937")
	app.MyDeskUI.AccessPassword.Set("PassV210#Ok")
	app.MyDeskUI.RequireApproval.Set(false)
	app.MyDeskUI.AllowInput.Set(true)
	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}
	defer app.StopMyDeskHost()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !app.MyDeskUI.RelayConnected.Peek() {
		tt.Advance(50 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}
	if !app.MyDeskUI.RelayConnected.Peek() {
		t.Fatal("expected MyDesk Host registered on RelayServer")
	}

	// Connect Viewer tab to the live MyDesk Host through Relay
	connectURI := "mydesk://804-612-937?password=PassV210%23Ok&relay=" + relayAddr + "&relay_token=v210-disc-tok"
	deskTab := app.OpenProtocolSessionAsync("Win-VM-134", connectURI, "#06b6d4", ViewModeDesktop, nil, nil)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (deskTab.Connecting.Peek() || deskTab.Session() == nil) {
		tt.Advance(50 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}
	if deskTab.Disconnected.Peek() || deskTab.Session() == nil {
		t.Fatalf("expected MyDesk viewer tab connected, err=%q", deskTab.DisconnectReason.Peek())
	}

	// Stop Controlled Host -> Viewer MUST receive MsgDisconnect & flip UI to Disconnected immediately!
	tStop0 := time.Now()
	app.StopMyDeskHost()
	for time.Since(tStop0) < 1500*time.Millisecond && !deskTab.Disconnected.Peek() {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
	if !deskTab.Disconnected.Peek() {
		t.Fatal("expected Viewer tab Disconnected=true immediately after Controlled Host stopped")
	}
	tt.Advance(100 * time.Millisecond)
	if !tt.HasText("[" + app.T("desk.hud_disconnected") + "]") {
		t.Fatal("expected HUD bar to display red Server Disconnected badge")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v210_01_mydesk_instant_disconnect_overlay.png")
	}

	// Restart Host on Relay, then kill RelayServer -> Host UI & RelayProbeResults MUST flip immediately!
	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("restart StartMyDeskHost: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !app.MyDeskUI.RelayConnected.Peek() {
		tt.Advance(50 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _ = mydesk.ProbeRelayServer(probeCtx, relayAddr, "v210-disc-tok", "")
	probeCancel()
	app.ProbeMyDeskRelayServerAsync("r-main", "")
	for i := 0; i < 10; i++ {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}

	relayHub.Stop()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && app.MyDeskUI.RelayConnected.Peek() {
		tt.Advance(60 * time.Millisecond)
		time.Sleep(30 * time.Millisecond)
	}
	if app.MyDeskUI.RelayConnected.Peek() {
		t.Fatal("expected Host RelayConnected=false immediately after RelayServer stopped")
	}
	if _, stillOK := mgr.ProbeResults.Peek()["r-main"]; stillOK {
		t.Fatal("expected cached [OK] RelayProbeResults invalidated when relay disconnected")
	}
	app.StopMyDeskHost()
	app.CloseTab(deskTab.ID)
	tt.Advance(50 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 2. Unified Zero-JSON Automation & Cluster Center — Click Through All 4 Tabs!
	// -------------------------------------------------------------------------
	// Simulate Enter-submitted terminal commands WITHOUT OSC 133 -> verify automatic fallback capture!
	localTab := app.OpenLocalShellTab("Local-Ops", "#10b981")
	tt.Advance(60 * time.Millisecond)
	tr := app.EnsureTabCommandTracker(localTab)
	tr.FeedTX([]byte("uname -sr && uptime\r"))
	tr.FeedRX([]byte("uname -sr && uptime\r\nLinux 6.6.0-amd64 up 18 days, 2 users\r\n"))
	tr.FeedTX([]byte("df -h /\r"))
	tr.FeedRX([]byte("df -h /\r\nFilesystem Size Used Avail Use% Mounted on\r\n/dev/sda1  100G  32G   68G  32% /\r\n"))

	// Tab 1: Visual Playbook Builder (ZERO raw JSON TextArea!)
	app.OpenPlaybookStudioModal()
	tt.Advance(60 * time.Millisecond)
	if tt.HasText(`"steps": [`) || tt.HasText(`"built_in":`) {
		t.Fatal("expected raw JSON editor completely replaced by Visual Playbook Step Cards")
	}
	if !tt.HasText(app.T("auto.center_title")) || !tt.HasText(app.T("pb.add_step_btn")) {
		t.Fatal("expected Unified Automation Center header and Visual [+ Add Step] button visible")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v210_02_visual_playbook_builder_zero_json.png")
	}

	// Switch in-place to Tab 2: Multi-Host Cluster Batch (verify 1-click folder pills "+ Prod", "+ Staging")
	app.SwitchAutomationStudioTab(AutoStudioTabBatch)
	tt.Advance(60 * time.Millisecond)
	if !app.BatchUI.Open.Peek() || app.PlaybookUI.Open.Peek() {
		t.Fatal("expected seamless in-place switch to Multi-Host Batch tab")
	}
	if !tt.HasText("+ Prod") || !tt.HasText("+ Staging") {
		t.Fatal("expected 1-click folder selection pills (+ Prod, + Staging) visible in Batch Runner")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v210_03_unified_cluster_batch_folder_pills.png")
	}

	// Switch in-place to Tab 3: Prompt Auto-Responder (verify 1-click preset pills)
	app.SwitchAutomationStudioTab(AutoStudioTabExpect)
	tt.Advance(60 * time.Millisecond)
	if !app.ExpectUI.Open.Peek() {
		t.Fatal("expected Auto-Responder tab open")
	}
	beforeRules := len(app.ExpectRules.Peek())
	app.AddPresetExpectRule("ssh_yes")
	tt.Advance(40 * time.Millisecond)
	if len(app.ExpectRules.Peek()) != beforeRules+1 {
		t.Fatal("expected 1-click SSH preset rule added and persisted")
	}

	// Switch in-place to Tab 4: Command History (verify non-OSC-133 commands captured + 1-click bridge to Playbook!)
	app.SwitchAutomationStudioTab(AutoStudioTabCmdBlocks)
	tt.Advance(60 * time.Millisecond)
	if !app.CmdBlocksUI.Open.Peek() {
		t.Fatal("expected Command History tab open")
	}
	if !tt.HasText("df -h /") || !tt.HasText("uname -sr && uptime") {
		t.Fatal("expected non-OSC-133 terminal commands automatically captured in Command History")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v210_04_command_history_auto_capture_and_bridges.png")
	}

	// Test 1-click bridge: promote captured command `df -h /` straight into Visual Playbook!
	app.AppendCommandToCurrentPlaybook("df -h /")
	tt.Advance(50 * time.Millisecond)
	if !app.PlaybookUI.Open.Peek() || !strings.Contains(app.PlaybookUI.SpecJSON.Peek(), "df -h /") {
		t.Fatal("expected 1-click AppendCommandToCurrentPlaybook to add visual step and switch to Playbook tab")
	}
	app.CloseAllAutomationStudioTabs()
	tt.Advance(30 * time.Millisecond)
}
