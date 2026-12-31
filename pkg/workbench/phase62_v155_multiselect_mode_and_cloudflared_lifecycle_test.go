/**
 * @file phase62_v155_multiselect_mode_and_cloudflared_lifecycle_test.go
 * @brief Live MyGo GPU harness end-to-end verification of `myterm v2.3.1`:
 *        1. Checkbox-free explicit Multi-Select mode in Explorer & QuickBar (zero checkbox boxes in both normal
 *           and multi-select modes; multi-selection active strictly after entering Multi-Select mode; crisp
 *           accent highlight & inline Batch Action Bar; Filer file-management checkboxes preserved).
 *        2. Streamlined non-account Cloudflare Penetration Tunnel card (`quick` default Tab 1, zero account/OAuth/Cloud API
 *           tabs) + 1-click downloaded `cloudflared` Auto-Install, in-place Update (`UpdateCloudflaredBinaryAsync`),
 *           and safe Delete (`RemoveDownloadedCloudflaredBinary`).
 * @ingroup workbench
 */
package workbench

import (
	"crypto/sha256"
	"fmt"
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"image"
	"image/color"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func buildTestCloudflaredArchiveTGZ(t *testing.T, ver string) []byte {
	t.Helper()
	exe := "cloudflared"
	if runtime.GOOS == "windows" {
		exe = "cloudflared.exe"
	}
	script := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"cloudflared version " + ver + "\"\n  exit 0\nfi\necho \"https://crystal-harbor-myterm.trycloudflare.com\" >&2\nsleep 25\n")
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name: exe,
		Mode: 0o755,
		Size: int64(len(script)),
	}); err != nil {
		t.Fatalf("tar WriteHeader: %v", err)
	}
	_, _ = tw.Write(script)
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestPhase62CheckboxFreeMultiSelectModeAndCloudflaredUpdateDeleteGUI(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 960)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(336)
	app.RightSidebarWidth.Set(368)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RevealPanel(PanelTunnels)

	app.Bookmarks.Set([]Bookmark{
		{ID: "m1", Name: "Edge-Node-01", URI: "ssh://root@10.0.1.11:22", DefaultMode: ViewModeVT},
		{ID: "m2", Name: "Edge-Node-02", URI: "ssh://root@10.0.1.12:22", DefaultMode: ViewModeVT},
		{ID: "m3", Name: "Edge-Node-03", URI: "ssh://root@10.0.1.13:22", DefaultMode: ViewModeVT},
	})
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "s1", Label: "Inspect Routes", Trigger: "r1", Payload: "ip route"},
		{ID: "s2", Label: "Inspect Sockets", Trigger: "r2", Payload: "ss -tulnp"},
	})
	tt.Advance(80 * time.Millisecond)

	// =========================================================================
	// 1. Verify Checkbox-Free Normal Mode -> Explicit Multi-Select Mode -> Exit
	// =========================================================================
	// Ensure zero checkbox button labels exist in Explorer & QuickBar, and batch bar is hidden by default
	if tt.HasText(app.T("msel.exit_mode")) {
		t.Fatal("expected multi-select batch bar hidden before entering Multi-Select Mode")
	}
	if err := tt.Click("Check Bookmark m1"); err == nil {
		t.Fatal("expected ZERO checkbox buttons rendered on Explorer bookmark rows")
	}
	if err := tt.Click("Check Snippet s1"); err == nil {
		t.Fatal("expected ZERO checkbox buttons rendered on QuickBar snippet rows")
	}

	// Normal mode single clicks MUST NOT accumulate multiple items
	eSeam := app.ExplorerSeamTracker()
	r1, ok1 := eSeam.SlotBounds("ebm:m1")
	r2, ok2 := eSeam.SlotBounds("ebm:m2")
	if !ok1 || !ok2 {
		t.Fatalf("expected m1 and m2 laid out, got %v/%v", ok1, ok2)
	}
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: r1.X + 80, Y: r1.Y + r1.H*0.5})
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: r2.X + 80, Y: r2.Y + r2.H*0.5})
	tt.Advance(40 * time.Millisecond)
	if app.ExplorerMultiSelectModeSignal().Peek() || app.ExplorerSelectedSet().PeekLen() > 1 {
		t.Fatalf("normal mode clicks must never enter multi-select or select >1 rows; mode=%v len=%d",
			app.ExplorerMultiSelectModeSignal().Peek(), app.ExplorerSelectedSet().PeekLen())
	}

	// Enter Multi-Select Mode via Explorer "..." overflow menu -> click m1 & m2 -> both selected WITHOUT checkboxes!
	if err := tt.Click("Explorer More Menu"); err != nil {
		t.Fatalf("open Explorer '...' overflow menu: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if err := tt.Click(app.TP("msel.toggle_btn")); err != nil {
		t.Fatalf("click Explorer multi-select item in '...' menu: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	if !app.ExplorerMultiSelectModeSignal().Peek() || !tt.HasText(app.T("msel.exit_mode")) {
		t.Fatal("expected Explorer Multi-Select Mode and Exit button active after clicking toggle")
	}
	// Still ZERO checkbox buttons even while inside Multi-Select Mode!
	if err := tt.Click("Check Bookmark m1"); err == nil {
		t.Fatal("expected ZERO checkbox buttons even inside Multi-Select Mode")
	}

	r1, _ = eSeam.SlotBounds("ebm:m1")
	r2, _ = eSeam.SlotBounds("ebm:m2")
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: r1.X + 80, Y: r1.Y + r1.H*0.5})
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: r2.X + 80, Y: r2.Y + r2.H*0.5})
	tt.Advance(50 * time.Millisecond)
	if app.ExplorerSelectedSet().PeekLen() != 2 {
		t.Fatalf("expected 2 bookmarks selected in Multi-Select Mode, got %d", app.ExplorerSelectedSet().PeekLen())
	}

	// Exit Multi-Select Mode via "CJK" button
	if err := tt.Click(app.T("msel.exit_mode")); err != nil {
		t.Fatalf("click Exit Multi-Select button: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	if app.ExplorerMultiSelectModeSignal().Peek() || app.ExplorerSelectedSet().PeekLen() != 0 {
		t.Fatal("expected Explorer Multi-Select Mode exited and selection cleared")
	}

	// =========================================================================
	// 2. Verify Streamlined Non-Account Cloudflare Panel + Update & Delete Binary
	// =========================================================================
	app.SetToolkitSectionExpanded("cftunnel", true)
	if app.TunnelsPanelFilter != nil {
		app.TunnelsPanelFilter.Set("cftunnel")
	}
	tt.Advance(60 * time.Millisecond)

	if app.CFTunnelUI.ActiveTab.Peek() != "quick" {
		t.Fatalf("expected Cloudflare ActiveTab default 'quick', got %q", app.CFTunnelUI.ActiveTab.Peek())
	}
	for _, banned := range []string{"云端 API", "账号隧道", "浏览器登录账号", "旧版域名证书授权"} {
		if tt.HasText(banned) {
			t.Fatalf("expected removed Cloudflare account integration text %q to be absent", banned)
		}
	}

	if runtime.GOOS != "windows" {
		var archivePayload atomic.Value
		archivePayload.Store(buildTestCloudflaredArchiveTGZ(t, "2026.11.0"))
		dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			payload := archivePayload.Load().([]byte)
			if strings.HasSuffix(r.URL.Path, ".sha256") {
				sum := sha256.Sum256(payload)
				_, _ = fmt.Fprintf(w, "%x  cloudflared.tgz\n", sum)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
		}))
		defer dlSrv.Close()

		managedDir := t.TempDir()
		app.CFTunnelUI.CustomDLDir = managedDir
		app.CFTunnelUI.CustomDLURL = dlSrv.URL + "/cloudflared.tgz"
		app.CFTunnelUI.CustomDLKind = "tgz"
		app.CFTunnelUI.BinaryPath.Set(filepath.Join(managedDir, "cloudflared"))
		app.CFTunnelUI.BinaryFound.Set(false)
		app.CFTunnelUI.BinaryManaged.Set(false)
		tt.Advance(40 * time.Millisecond)

		// Step A: Click Auto-Install (`CJK`) -> installs 2026.11.0
		if err := tt.Click(app.T("cftunnel.install_btn")); err != nil {
			t.Fatalf("click install_btn: %v", err)
		}
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			if app.CFTunnelUI.BinaryFound.Peek() && !app.CFTunnelUI.Installing.Peek() {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !app.CFTunnelUI.BinaryFound.Peek() || !app.CFTunnelUI.BinaryManaged.Peek() || !strings.Contains(app.CFTunnelUI.BinaryVersion.Peek(), "2026.11.0") {
			t.Fatalf("expected managed cloudflared 2026.11.0 installed, got found=%v managed=%v ver=%q",
				app.CFTunnelUI.BinaryFound.Peek(), app.CFTunnelUI.BinaryManaged.Peek(), app.CFTunnelUI.BinaryVersion.Peek())
		}

		// Step B: Click Update (`CJK`) -> updates in-place to 2026.12.5!
		archivePayload.Store(buildTestCloudflaredArchiveTGZ(t, "2026.12.5"))
		if err := tt.Click(app.T("cftunnel.update_btn")); err != nil {
			t.Fatalf("click update_btn: %v", err)
		}
		deadline = time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			if !app.CFTunnelUI.Installing.Peek() && strings.Contains(app.CFTunnelUI.BinaryVersion.Peek(), "2026.12.5") {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !strings.Contains(app.CFTunnelUI.BinaryVersion.Peek(), "2026.12.5") {
			t.Fatalf("expected updated cloudflared 2026.12.5, got %q", app.CFTunnelUI.BinaryVersion.Peek())
		}

		// Start a live Quick Tunnel so the manual screenshot showcases both `[CJK] [CJK]` and an active Quick Tunnel!
		app.CFTunnelUI.QuickOriginURL.Set("http://127.0.0.1:8799")
		_, qErr := app.StartCloudflareQuickTunnel()
		if qErr != nil {
			t.Fatalf("StartCloudflareQuickTunnel: %v", qErr)
		}
		deadline = time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			snaps := app.CFTunnelUI.Tunnels.Peek()
			if len(snaps) > 0 && snaps[0].PublicURL != "" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}

		if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
			app.SetLanguage("en-US")
			if app.IsSnippetBilingualEnabled() {
				app.ToggleSnippetBilingualMode()
			}
			tt.Advance(60 * time.Millisecond)
			exportManualShot(t, tt, shotsDir, "17_cloudflare_account_named_tunnel_studio.png")
			app.SetLanguage("zh-CN")
			tt.Advance(30 * time.Millisecond)
		}

		// Step C: Click Delete (`CJK`) -> stops active tunnel and deletes the managed binary cleanly from disk!
		managedBinFile := filepath.Join(managedDir, "cloudflared")
		if err := tt.Click(app.T("cftunnel.delete_bin_btn")); err != nil {
			t.Fatalf("click delete_bin_btn: %v", err)
		}
		tt.Advance(60 * time.Millisecond)
		if _, statErr := os.Stat(managedBinFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected downloaded cloudflared removed from disk, statErr=%v", statErr)
		}
		if app.CFTunnelUI.BinaryManaged.Peek() {
			t.Fatal("expected BinaryManaged=false after deleting downloaded cloudflared")
		}
	}
}

func TestPhase62MultiRelayRegistryDiscoveryAndFourStageMyDeskGUI(t *testing.T) {
	// 1. Verify 4-locale completeness for all v2.3.1 keys
	v155Keys := []string{
		"msel.enter_mode",
		"msel.exit_mode",
		"cftunnel.update_btn",
		"cftunnel.delete_bin_btn",
		"mydesk.relay.card_title",
		"mydesk.relay.mgr_title",
		"mydesk.relay.pipeline_hint",
		"mydesk.relay.btn_save_test",
		"mydesk.relay.tab_relay_id",
		"mydesk.relay.tab_lan_direct",
		"mydesk.relay.discover_btn",
	}
	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		for _, k := range v155Keys {
			if got := LookupTranslation(lang, k); got == "" || got == k {
				t.Fatalf("missing translation for lang=%s key=%s (got %q)", lang, k, got)
			}
		}
	}

	// 2. Launch two independent MyDesk Relay Hubs + one Controlled Host registered ONLY on Relay-SG
	relaySG := mydesk.NewRelayServer()
	addrSG, err := relaySG.Start("127.0.0.1:0", "sg-relay-tok-2026")
	if err != nil {
		t.Fatalf("relaySG.Start: %v", err)
	}
	defer relaySG.Stop()

	relayBak := mydesk.NewRelayServer()
	addrBak, err := relayBak.Start("127.0.0.1:0", "bak-relay-tok-2026")
	if err != nil {
		t.Fatalf("relayBak.Start: %v", err)
	}
	defer relayBak.Stop()

	testFrame := image.NewRGBA(image.Rect(0, 0, 640, 360))
	for y := 0; y < 360; y += 8 {
		for x := 0; x < 640; x += 8 {
			testFrame.SetRGBA(x, y, color.RGBA{R: 32, G: 158, B: 235, A: 255})
		}
	}
	peerHost := mydesk.NewHostServer()
	_, err = peerHost.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "804-612-937",
		AccessPassword: "PeerPass#2026",
		RelayAddr:      addrSG,
		RelayToken:     "sg-relay-tok-2026",
		AllowInput:     true,
		AllowFiles:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return testFrame, nil, 640, 360, nil
		},
	})
	if err != nil {
		t.Fatalf("peerHost.Start: %v", err)
	}
	defer peerHost.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if peerHost.Snapshot().RelayConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 3. Drive live MyGo GPU UI: add both relays in Multi-Relay Manager, discover 804-612-937, and connect via New Connection -> MyDesk
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 960)
	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	app.SetToolkitSectionExpanded("mydesk", true)
	tt.Advance(60 * time.Millisecond)

	// Open Multi-Relay Server Manager Modal
	app.OpenMyDeskRelayManagerModal()
	tt.Advance(50 * time.Millisecond)
	if !tt.HasText(app.T("mydesk.relay.mgr_title")) {
		t.Fatal("expected Multi-Relay Server Manager modal visible")
	}

	mgr := app.ensureMyDeskRelayMgr()
	mgr.DraftName.Set("Singapore-Primary")
	mgr.DraftAddr.Set(addrSG)
	mgr.DraftToken.Set("sg-relay-tok-2026")
	if err := tt.Click(app.T("mydesk.relay.btn_save_test")); err != nil {
		t.Fatalf("click save_test for Relay-SG: %v", err)
	}

	mgr.DraftName.Set("Frankfurt-Backup")
	mgr.DraftAddr.Set(addrBak)
	mgr.DraftToken.Set("bak-relay-tok-2026")
	if err := tt.Click(app.T("mydesk.relay.btn_save_test")); err != nil {
		t.Fatalf("click save_test for Relay-Backup: %v", err)
	}

	// Wait for live role 0x08 probes on both relays to complete
	var sgID string
	for _, s := range mgr.Servers.Peek() {
		if s.Addr == addrSG {
			sgID = s.ID
		}
	}
	if sgID == "" || len(mgr.Servers.Peek()) != 2 {
		t.Fatalf("expected 2 saved relay servers including Relay-SG, got %+v", mgr.Servers.Peek())
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		resMap := mgr.ProbeResults.Peek()
		if r, ok := resMap[sgID]; ok && r.AuthOK && r.OnlineCount == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	resSG, ok := mgr.ProbeResults.Peek()[sgID]
	if !ok || !resSG.AuthOK || resSG.OnlineCount != 1 || len(resSG.OnlineDevices) != 1 || resSG.OnlineDevices[0] != "804-612-937" {
		t.Fatalf("expected Relay-SG probe to discover online device 804-612-937, got %+v (errs=%+v)", resSG, mgr.ProbeErrors.Peek())
	}

	// Verify Vault persistence and secret sanitization of multiple RelayServers
	stored := app.MyDeskUI.ToStoredMyDeskConfig()
	if len(stored.RelayServers) != 2 {
		t.Fatalf("expected 2 RelayServers in StoredMyDeskConfig, got %d", len(stored.RelayServers))
	}
	sanitized := vault.SanitizePayloadForShare(vault.Payload{MyDesk: stored})
	for _, rs := range sanitized.MyDesk.RelayServers {
		if rs.Token != "" {
			t.Fatalf("SanitizePayloadForShare leaked relay server token: %+v", rs)
		}
	}

	// Close Relay Manager modal -> Open New Connection -> Graphical Desktop -> MyDesk (defaults to Relay + Device ID tab!)
	app.CloseMyDeskRelayManagerModal()
	app.OpenNewConnectionDialog()
	app.DraftState.SelectCategory(FamilyDesktop)
	app.DraftState.SelectedDriver.Set("mydesk")
	app.DraftState.SelectedScheme.Set("mydesk")
	app.SelectMyDeskConnectRelay(sgID)
	tt.Advance(80 * time.Millisecond)

	if mgr.NewConnMode.Peek() != myDeskModeRelayID {
		t.Fatalf("expected New Connection MyDesk default mode %q, got %q", myDeskModeRelayID, mgr.NewConnMode.Peek())
	}
	// Click discovered online device pill "804-612-937" directly in the New Connection dialog!
	if err := tt.Click("804-612-937"); err != nil {
		t.Fatalf("click discovered online device pill 804-612-937: %v", err)
	}
	app.DraftState.strSig("mydesk", "password").Set("PeerPass#2026")
	tt.Advance(60 * time.Millisecond)

	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		app.SetLanguage("en-US")
		if app.IsSnippetBilingualEnabled() {
			app.ToggleSnippetBilingualMode()
		}
		tt.Advance(60 * time.Millisecond)
		exportManualShot(t, tt, shotsDir, "18_mydesk_multi_relay_and_device_discovery.png")
		app.SetLanguage("zh-CN")
		tt.Advance(30 * time.Millisecond)
	}

	// Click Connect (`CJK`) -> establishes live E2EE remote desktop tab through Relay-SG -> UDP P2P!
	beforeTabs := len(app.Tabs.Peek())
	if err := tt.Click(app.T("conn.connect")); err != nil {
		t.Fatalf("click Connect in New Connection MyDesk dialog: %v", err)
	}

	var deskTab *TabSession
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(50 * time.Millisecond)
		tabs := app.Tabs.Peek()
		if len(tabs) > beforeTabs {
			cand := tabs[len(tabs)-1]
			if cand.ProtoSess != nil && !cand.Connecting.Peek() && !cand.Disconnected.Peek() {
				deskTab = cand
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if deskTab == nil || deskTab.ProtoSess == nil || deskTab.Disconnected.Peek() {
		t.Fatalf("expected connected MyDesk desktop tab via Relay-SG, tabs=%d banner=%q", len(app.Tabs.Peek()), app.StatusBanner.Peek())
	}
}
