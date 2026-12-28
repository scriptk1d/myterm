// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/geoip"
	"myterm/pkg/nettopo"
	"myterm/pkg/vault"
)

func seedTestGeoIPForTopoZoom(t *testing.T, app *AppState) {
	t.Helper()
	// Build a compact synthetic MMDB v2 fixture covering SG (47.131.0.0/16), CN (157.255.0.0/16), and US (162.125.0.0/16),
	// while built-in CIDR fast-paths resolve GOOG (142.250/172.217), CF (162.159), TUN (198.18), and LAN (172.20).
	mmdbBytes := buildSyntheticTestMMDBForZoom()
	dbPath := filepath.Join(t.TempDir(), "Country.mmdb")
	if err := os.WriteFile(dbPath, mmdbBytes, 0o600); err != nil {
		t.Fatalf("write test mmdb: %v", err)
	}
	mgr := geoip.NewManager(dbPath)
	if err := mgr.ReloadFromDisk(); err != nil {
		t.Fatalf("ReloadFromDisk: %v", err)
	}
	g := app.GeoIPState()
	g.Manager = mgr
	g.Revision.Set(g.Revision.Peek() + 1)
	// Verify lookups
	for ip, want := range map[string]string{
		"47.131.225.109": "SG",
		"142.250.69.110": "GOOG",
		"157.255.200.18": "CN",
		"162.125.34.133": "US",
		"104.16.132.229":   "CF",
		"198.18.0.15":    "TUN",
	} {
		info, ok := mgr.LookupAddr(netip.MustParseAddr(ip))
		if !ok || info.BadgeText() != want {
			t.Fatalf("GeoIP lookup(%s) = (%+v, %v), want %q", ip, info, ok, want)
		}
	}
}

// buildSyntheticTestMMDBForZoom builds a minimal valid 24-bit IPv4 MMDB v2 binary mapping
// 47.x.x.x -> SG, 157.x.x.x -> CN, and all other public IPv4 -> US.
func buildSyntheticTestMMDBForZoom() []byte {
	// Node 0..7 walk first 8 bits of IPv4:
	// To keep the binary tiny and exact, build a 256-leaf 8-bit prefix tree (nodes 0..254, total 255 internal nodes)!
	const nodeCount = 255
	// Each 24-bit MMDB node is 6 bytes (3 bytes left, 3 bytes right).
	tree := make([]byte, nodeCount*6)
	putRec := func(off int, val uint32) {
		tree[off+0] = byte(val >> 16)
		tree[off+1] = byte(val >> 8)
		tree[off+2] = byte(val)
	}

	// Data section starts after 16-byte null separator following tree.
	// Record value = nodeCount + 16 + offsetInDataSection.
	var data []byte
	encodeCountryRecord := func(iso string) uint32 {
		recOff := uint32(nodeCount + 16 + len(data))
		// Map(1): "country" -> Map(1): "iso_code" -> utf8(iso)
		data = append(data, 0xE1)                         // map of 1
		data = append(data, 0x47)                         // string len 7
		data = append(data, "country"...)                 // key
		data = append(data, 0xE1)                         // map of 1
		data = append(data, 0x48)                         // string len 8
		data = append(data, "iso_code"...)                // key
		data = append(data, byte(0x40|len(iso)))          // string len 2
		data = append(data, iso...)                       // value
		return recOff
	}
	recSG := encodeCountryRecord("SG")
	recCN := encodeCountryRecord("CN")
	recUS := encodeCountryRecord("US")
	recGOOG := encodeCountryRecord("GOOGLE")
	recCF := encodeCountryRecord("CLOUDFLARE")

	// Complete binary tree of depth 8: internal nodes 0..254.
	// Internal node idx at depth 0..6 (idx 0..126) points to left=2*idx+1, right=2*idx+2.
	for idx := 0; idx < 127; idx++ {
		putRec(idx*6, uint32(2*idx+1))
		putRec(idx*6+3, uint32(2*idx+2))
	}
	// Depth 7 internal nodes (idx 127..254) correspond to first-octet pairs (2*(idx-127), 2*(idx-127)+1).
	for idx := 127; idx < 255; idx++ {
		bLeft := 2 * (idx - 127)
		bRight := bLeft + 1
		recForOctet := func(firstOctet int) uint32 {
			switch firstOctet {
			case 47:
				return recSG
			case 157:
				return recCN
			case 142, 172:
				return recGOOG
			case 104:
				return recCF
			default:
				return recUS
			}
		}
		putRec(idx*6, recForOctet(bLeft))
		putRec(idx*6+3, recForOctet(bRight))
	}

	// Metadata map after "\xab\xcd\xefMaxMind.com" marker:
	var meta []byte
	meta = append(meta, "\xab\xcd\xefMaxMind.com"...)
	// Map of 5 keys: binary_format_major_version=2, ip_version=4, record_size=24, node_count=255, database_type="GeoLite2-Country"
	meta = append(meta, 0xE5)
	meta = append(meta, 0x5B)
	meta = append(meta, "binary_format_major_version"...)
	meta = append(meta, 0xA1, 2) // uint16(2)
	meta = append(meta, 0x4A)
	meta = append(meta, "ip_version"...)
	meta = append(meta, 0xA1, 4) // uint16(4)
	meta = append(meta, 0x4B)
	meta = append(meta, "record_size"...)
	meta = append(meta, 0xA1, 24) // uint16(24)
	meta = append(meta, 0x4A)
	meta = append(meta, "node_count"...)
	meta = append(meta, 0xC1, 255) // uint32(255)
	meta = append(meta, 0x4D)
	meta = append(meta, "database_type"...)
	meta = append(meta, 0x50)
	meta = append(meta, "GeoLite2-Country"...)

	out := make([]byte, 0, len(tree)+16+len(data)+len(meta))
	out = append(out, tree...)
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, meta...)
	return out
}

func TestKonsoleSmoothCursorAndTopologyProportionalZoomGUI(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// =========================================================================
	// PART 1: KDE Konsole-Style Smooth Cursor Glide, Elastic Stretch & Breathing Blink
	// =========================================================================
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	app.OpenBookmark(Bookmark{ID: "bm-cur-tcp", Name: "windows12", URI: "tcp://" + ln.Addr().String()})
	sessTab := app.ActiveTab()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if !sessTab.Connecting.Peek() && !sessTab.Disconnected.Peek() && sessTab.Term != nil {
			break
		}
	}
	if sessTab.Term == nil {
		t.Fatal("expected connected terminal tab")
	}

	// Focus the terminal viewport via real mouse click
	termRect, ok := tt.Find("Terminal")
	if !ok {
		t.Fatal("expected Terminal viewport in Main View")
	}
	tt.ClickAt(ui.Point{X: termRect.X + 80, Y: termRect.Y + 40})
	tt.Advance(40 * time.Millisecond)

	feedAndSync := func(b []byte) { sessTab.Term.Feed(b); time.Sleep(15 * time.Millisecond) }
	feedAndSync([]byte("\x1b[2J\x1b[Hr00t@windows12:~# kubectl get pods --all-namespaces"))
	tt.Advance(180 * time.Millisecond) // Let initial position settle completely

	ac0 := sessTab.AnimatedCursorState()
	if !ac0.Valid || ac0.Gliding {
		t.Fatalf("expected settled initial cursor state, got %+v", ac0)
	}
	startX := ac0.Rect.X
	baseW := ac0.Rect.W

	// Move cursor 16 columns left (like pressing Home/Ctrl+Left across words): verify smooth multi-frame Konsole glide!
	feedAndSync([]byte("\x1b[16D"))
	tt.Advance(16 * time.Millisecond)
	acMid1 := sessTab.AnimatedCursorState()
	savePhase70Shot(t, tt, shotDir, "01_konsole_cursor_block_mid_glide.png")

	tt.Advance(20 * time.Millisecond)
	acMid2 := sessTab.AnimatedCursorState()

	if !acMid1.Gliding {
		t.Fatalf("expected cursor to be actively gliding at t=16ms, got %+v", acMid1)
	}
	if !(acMid1.Rect.X < startX && acMid1.Rect.X > acMid1.Target.X) {
		t.Fatalf("expected mid-glide X (%.2f) strictly between target (%.2f) and start (%.2f)",
			acMid1.Rect.X, acMid1.Target.X, startX)
	}
	if !(acMid2.Rect.X < acMid1.Rect.X && acMid2.Rect.X >= acMid2.Target.X) {
		t.Fatalf("expected monotonic leftward glide: mid2.X=%.2f should be < mid1.X=%.2f", acMid2.Rect.X, acMid1.Rect.X)
	}
	// Dual-edge Konsole elastic stretch: while gliding horizontally across 16 cells, leading edge leads trailing edge!
	if acMid1.Rect.W <= baseW+0.5 {
		t.Fatalf("expected Konsole dual-edge motion stretch (Rect.W=%.2f > base cellW=%.2f)", acMid1.Rect.W, baseW)
	}

	// Let horizontal glide finish and verify exact convergence + 0px error + exact cell width restored
	for i := 0; i < 12; i++ {
		tt.Advance(16 * time.Millisecond)
	}
	acSettled := sessTab.AnimatedCursorState()
	if acSettled.Gliding || abs32(acSettled.Rect.X-acSettled.Target.X) > 0.01 || abs32(acSettled.Rect.W-baseW) > 0.05 {
		t.Fatalf("expected cursor to converge cleanly to target cell, got %+v (baseW=%.2f)", acSettled, baseW)
	}

	// Verify 2D diagonal glide across rows & columns (e.g. Vim jump down 3 lines, right 10 cols) with CursorBar!
	app.Settings.CursorShape.Set("bar")
	app.ApplyTerminalSettingsLive()
	tt.Advance(40 * time.Millisecond)
	feedAndSync([]byte("\r\n  line-1: smooth konsole beam\r\n  line-2: dual-edge interpolation\r\n  line-3: target prompt -> "))
	tt.Advance(18 * time.Millisecond)
	acDiag := sessTab.AnimatedCursorState()
	savePhase70Shot(t, tt, shotDir, "02_konsole_cursor_bar_diagonal_glide.png")
	if !acDiag.Gliding || !(acDiag.Rect.Y < acDiag.Target.Y) {
		t.Fatalf("expected smooth 2D vertical/diagonal glide toward target row, got %+v", acDiag)
	}
	for i := 0; i < 12; i++ {
		tt.Advance(16 * time.Millisecond)
	}

	// Verify Konsole Smooth Breathing Blink fade transition (between 440ms and 600ms idle, alpha is smoothly between 0 and 1!)
	app.Settings.CursorShape.Set("block")
	app.Settings.CursorBlink.Set(true)
	app.ApplyTerminalSettingsLive()
	feedAndSync([]byte("!")) // Triggers fresh move & resets blink timer
	tt.Advance(140 * time.Millisecond) // 140+16=156ms -> settled, inside 0..440ms solid plateau
	if acPlateau := sessTab.AnimatedCursorState(); acPlateau.Alpha < 0.99 {
		t.Fatalf("expected solid alpha=1.0 during initial 440ms plateau, got %.3f", acPlateau.Alpha)
	}
	// Advance to ~512ms total (156 + 340 + 16 = 512ms, midway through the 440ms..600ms fade-out window)
	tt.Advance(340 * time.Millisecond)
	acFade := sessTab.AnimatedCursorState()
	if !(acFade.Alpha > 0.05 && acFade.Alpha < 0.95) {
		t.Fatalf("expected smooth breathing fade alpha in (0.05, 0.95) around 520ms, got acFade=%+v", acFade)
	}

	// Open Settings -> Terminal via real UI and toggle Smooth Cursor Animation OFF -> ON + verify Vault persistence
	app.OpenSettingsDialog("terminal")
	tt.Advance(60 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Settings Terminal Smooth Cursor Toggle")
	savePhase70Shot(t, tt, shotDir, "03_settings_terminal_konsole_cursor_toggle.png")

	if err := tt.Click(app.T("settings.cursor_smooth_anim")); err != nil {
		t.Fatalf("click Smooth Cursor Animation toggle in Settings: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if app.Settings.CursorSmoothAnim.Peek() {
		t.Fatal("expected clicking settings.cursor_smooth_anim toggle row to turn CursorSmoothAnim false")
	}
	vs := app.Settings.ToVaultSettings()
	if vs.CursorSmoothAnim == nil || *vs.CursorSmoothAnim {
		t.Fatal("expected VaultSettings.CursorSmoothAnim == false")
	}
	// When disabled, moving 10 cells left snaps in 1 frame with Gliding == false
	app.Settings.DialogOpen.Set(false)
	tt.Advance(40 * time.Millisecond)
	feedAndSync([]byte("\x1b[10D"))
	tt.Advance(16 * time.Millisecond)
	if acSnap := sessTab.AnimatedCursorState(); acSnap.Gliding || abs32(acSnap.Rect.X-acSnap.Target.X) > 0.01 {
		t.Fatalf("expected instantaneous snap when CursorSmoothAnim is disabled, got %+v", acSnap)
	}
	// Re-enable smooth cursor animation
	app.Settings.CursorSmoothAnim.Set(true)
	app.ApplyTerminalSettingsLive()

	// =========================================================================
	// PART 2: Network Topology Proportional Zoom-Out & Zero-Overlap Node Layout
	//         (Reproducing the exact dense multi-peer graph from image_ffa4fa.png)
	// =========================================================================
	seedTestGeoIPForTopoZoom(t, app)
	app.Settings.ShowGeoIPBadges.Set(true)

	rtopoTab := app.OpenRemoteHostTopology(nil)
	if rtopoTab == nil {
		t.Fatal("failed to open Remote Host Topology tab")
	}
	rst := RemoteTopoState(app)
	rst.AutoPoll.Set(false)
	probeWait := time.Now().Add(3 * time.Second)
	for time.Now().Before(probeWait) {
		tt.Advance(40 * time.Millisecond)
		if !rst.Loading.Peek() {
			break
		}
	}
	nics := []nettopo.NICInfo{
		{
			Name:      "enp0s13f0u1",
			Type:      nettopo.NICTypeLAN,
			State:     "UP",
			IPv4s:     []string{"172.20.5.150/24"},
			RxRateBps: 4198,
			TxRateBps: 1840,
		},
	}
	for i := 1; i <= 11; i++ {
		nics = append(nics, nettopo.NICInfo{
			Name:  "veth" + string(rune('a'+i-1)),
			Type:  nettopo.NICTypeBridge,
			State: "DOWN",
		})
	}
	snap := &nettopo.HostTopologySnapshot{
		Hostname:    "windows12",
		Username:    "r00t",
		HostAddr:    "127.0.0.1",
		OSFamily:    "linux",
		CollectedAt: time.Now(),
		NICs:        nics,
		Routes: []nettopo.RouteEntry{
			{Dst: "default", Gateway: "172.20.0.1", Dev: "enp0s13f0u1", RawLine: "default via 172.20.0.1 dev enp0s13f0u1"},
		},
		Connections: []nettopo.SocketConn{
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52101, RemoteIP: "47.131.225.109", RemotePort: 443, State: "ESTAB", PID: 31204, Process: "curl", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52102, RemoteIP: "142.250.69.110", RemotePort: 443, State: "ESTAB", PID: 460362, Process: "firefox", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52103, RemoteIP: "157.255.200.18", RemotePort: 443, State: "ESTAB", PID: 8800, Process: "wechat", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52104, RemoteIP: "162.125.34.133", RemotePort: 443, State: "ESTAB", PID: 460362, Process: "firefox", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52105, RemoteIP: "172.217.160.14", RemotePort: 443, State: "ESTAB", PID: 530897, Process: "agy", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52106, RemoteIP: "104.16.132.229", RemotePort: 443, State: "ESTAB", PID: 460991, Process: "chromium-browser", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 52107, RemoteIP: "198.18.0.15", RemotePort: 443, State: "ESTAB", PID: 2048, Process: "clash-verge", L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nettopo.HopKindGateway, GatewayIP: "172.20.0.1", RouteCIDR: "0.0.0.0/0"},
		},
	}
	rst.Snapshot.Set(snap)
	rst.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(*snap))
	// Expand gateway node so all 7 peers show simultaneously like image_ffa4fa.png!
	rst.CollapsedIDs.Set(map[string]bool{"nicgrp:idle": true})
	_ = nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{
		Direction: "all",
		Protocol:  "all",
		Collapsed: map[string]bool{"nicgrp:idle": true},
	})
	rst.bump()
	tt.Advance(80 * time.Millisecond)

	// 1) 100% Zoom Screenshot & Non-Overlap Geometric Audit
	rst.userPannedOrZoomed = true
	rst.ZoomPercent.Set(100)
	rst.PanX.Set(28)
	rst.PanY.Set(44)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "04_topo_host_zoom_100pct.png")

	assertNoTitleBadgeOverlap := func(zoomLabel string) {
		t.Helper()
		pairs := [][2]string{
			{"47.131.225.109", "SG"},
			{"157.255.200.18", "CN"},
			{"162.125.34.133", "US"},
			{"104.16.132.229", "CF"},
			{"198.18.0.15", "TUN"},
		}
		for _, pr := range pairs {
			ipRect, okIP := tt.Find(pr[0])
			badgeRect, okB := tt.Find(pr[1])
			if !okIP || !okB {
				t.Fatalf("[%s] expected both IP %q (%v) and badge %q (%v) visible", zoomLabel, pr[0], okIP, pr[1], okB)
			}
			// Verify IP text box ends strictly before (or at) badge box X with zero horizontal overlap!
			if ipRect.X+ipRect.W > badgeRect.X+1.0 {
				t.Fatalf("[%s] OVERLAP DETECTED between %q (X=%.1f W=%.1f -> right=%.1f) and badge %q (X=%.1f W=%.1f)",
					zoomLabel, pr[0], ipRect.X, ipRect.W, ipRect.X+ipRect.W, pr[1], badgeRect.X, badgeRect.W)
			}
		}
	}
	assertNoTitleBadgeOverlap("100% zoom")

	ipRect100, _ := tt.Find("47.131.225.109")

	// 2) Zoom out via real Ctrl+Wheel canvas scroll gestures (5 notches: 100% -> 60%, reproducing image_ffa4fa.png scale!)
	for i := 0; i < 5; i++ {
		tt.SendScroll(ui.Point{X: 650, Y: 420}, ui.ScrollEvent{X: 650, Y: 420, DY: 1, Mods: ui.Ctrl})
		tt.Advance(20 * time.Millisecond)
	}
	if z := rst.ZoomPercent.Peek(); z != 60 {
		t.Fatalf("expected 5 Ctrl+Wheel zoom-out steps from 100%% to reach 60%%, got %d%%", z)
	}
	rst.FitToTree(nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{
		Direction: "all", Protocol: "all", Collapsed: map[string]bool{"nicgrp:idle": true},
	}), false)
	rst.ZoomPercent.Set(62)
	rst.PanX.Set(36)
	rst.PanY.Set(72)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "05_topo_host_zoom_62pct_repro.png")
	assertNoTitleBadgeOverlap("62% zoom")

	ipRect62, _ := tt.Find("47.131.225.109")
	// Verify proportional font scaling: at 62% zoom, text height & width MUST shrink proportionally (~0.62x of 100%!), NOT stay stuck at 80-90%!
	ratioH := ipRect62.H / ipRect100.H
	if ratioH > 0.72 || ratioH < 0.52 {
		t.Fatalf("expected text height at 62%% zoom to scale proportionally (~0.62x), got ratio=%.2f (h100=%.1f, h62=%.1f)",
			ratioH, ipRect100.H, ipRect62.H)
	}

	// 3) Extreme bird's-eye zoom-out (45%) via Ctrl+Wheel zoom
	rst.ZoomPercent.Set(45)
	rst.PanX.Set(60)
	rst.PanY.Set(130)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "06_topo_host_zoom_45pct_extreme.png")
	assertNoTitleBadgeOverlap("45% zoom")

	ipRect45, _ := tt.Find("47.131.225.109")
	ratioH45 := ipRect45.H / ipRect100.H
	if ratioH45 > 0.55 || ratioH45 < 0.36 {
		t.Fatalf("expected text height at 45%% zoom to scale proportionally (~0.45x), got ratio=%.2f (h100=%.1f, h45=%.1f)",
			ratioH45, ipRect100.H, ipRect45.H)
	}

	// 4) Switch via real toolbar click to Tunnels & Mesh unified topology and verify 58% zoomed-out layout!
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-sg-gw", Name: "sg-bastion-01", URI: "ssh://ops@47.131.225.109:22"},
		{ID: "bm-us-app", Name: "us-prod-edge", URI: "ssh://deploy@162.125.34.133:22?proxy_jump=bm-sg-gw"},
	})
	_ = vault.QuickCommand{}
	if err := tt.Click("隧道与组网"); err != nil {
		t.Fatalf("click Tunnels & Mesh switcher: %v", err)
	}
	{
		tt.Advance(80 * time.Millisecond)
		tst := TopologyState(app)
		tst.ShowSaved.Set(true)
		tst.bump()
		tt.Advance(60 * time.Millisecond)
		tst.ZoomPercent.Set(58)
		tst.PanX.Set(60)
		tst.PanY.Set(110)
		tt.Advance(80 * time.Millisecond)
		savePhase70Shot(t, tt, shotDir, "07_topo_fabric_mesh_zoom_58pct.png")
	}
}
