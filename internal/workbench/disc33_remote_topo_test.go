// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/netdiag"
	"myterm/pkg/nettopo"
	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
)

func buildSampleDissectedPackets() []netdiag.DiagPacketRow {
	now := time.Now()
	return []netdiag.DiagPacketRow{
		{
			Seq:       1,
			Timestamp: now,
			TimeText:  "0.000s",
			RelSec:    0.000,
			Proto:     "TLS",
			L4Proto:   "TCP",
			L7Proto:   "TLS",
			Source:    "203.0.113.18:52410",
			Dest:      "104.18.32.47:443",
			Length:    517,
			Summary:   "TLSv1.3 Client Hello (SNI=api.github.com, ALPN=h2)",
			Layers: []netdiag.ProtocolLayer{
				{Title: "Ethernet II", Fields: []netdiag.LayerField{{Key: "Src", Value: "52:54:00:ab:cd:01"}, {Key: "Dst", Value: "00:1b:21:bb:88:01"}}},
				{Title: "IPv4 (203.0.113.18 -> 104.18.32.47)", Fields: []netdiag.LayerField{{Key: "TTL", Value: "64"}, {Key: "Proto", Value: "TCP (6)"}}},
				{Title: "TLSv1.3 Handshake", Fields: []netdiag.LayerField{{Key: "SNI", Value: "api.github.com"}, {Key: "ALPN", Value: "h2"}}},
			},
			RawBytes: []byte{
				0x00, 0x1b, 0x21, 0xbb, 0x88, 0x01, 0x52, 0x54, 0x00, 0xab, 0xcd, 0x01, 0x08, 0x00, 0x45, 0x00,
				0x02, 0x05, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0xcb, 0x00, 0x71, 0x12, 0x68, 0x12,
				0x20, 0x2f, 0xcc, 0xba, 0x01, 0xbb, 0x91, 0xa2, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x80, 0x18,
				0x16, 0x03, 0x01, 0x01, 0xc0, 0x01, 0x00, 0x01, 0xbc, 0x03, 0x03, 0x61, 0x70, 0x69, 0x2e, 0x67,
			},
		},
		{
			Seq:       2,
			Timestamp: now.Add(14 * time.Millisecond),
			TimeText:  "0.014s",
			RelSec:    0.014,
			Proto:     "DNS",
			L4Proto:   "UDP",
			L7Proto:   "DNS",
			Source:    "203.0.113.18:49218",
			Dest:      "1.1.1.1:53",
			Length:    74,
			Summary:   "Standard query 0x4a1f A registry.npmjs.org",
		},
		{
			Seq:       3,
			Timestamp: now.Add(28 * time.Millisecond),
			TimeText:  "0.028s",
			RelSec:    0.028,
			Proto:     "TCP",
			L4Proto:   "TCP",
			Source:    "10.10.0.12:41820",
			Dest:      "10.10.20.15:5432",
			Length:    128,
			Summary:   "PostgreSQL Wire Protocol [PSH, ACK] Seq=142 Ack=88 Win=502",
		},
		{
			Seq:       4,
			Timestamp: now.Add(43 * time.Millisecond),
			TimeText:  "0.043s",
			RelSec:    0.043,
			Proto:     "TCP",
			L4Proto:   "TCP",
			Source:    "10.66.66.1:55302",
			Dest:      "10.66.66.4:8080",
			Length:    214,
			Summary:   "gRPC HTTP/2 DATA [PSH, ACK] Len=148",
		},
	}
}

func TestDisc33RemoteTopoTabLifecycleAndI18n(t *testing.T) {
	app := NewAppState()

	// Verify all rtopo.* i18n keys exist across all 4 locales and English has zero CJK.
	for k, zhVal := range uiCatalogs["zh-CN"] {
		if !strings.HasPrefix(k, "rtopo.") {
			continue
		}
		if strings.TrimSpace(zhVal) == "" {
			t.Errorf("zh-CN missing value for %s", k)
		}
		for _, loc := range []string{"zh-TW", "en", "ja"} {
			v := strings.TrimSpace(uiCatalogs[loc][k])
			if v == "" {
				t.Errorf("%s missing value for %s", loc, k)
			}
			if loc == "en" && hasCJKRunes(v) {
				t.Errorf("en locale key %s contains CJK runes: %q", k, v)
			}
		}
	}

	// Open remote topology tab twice -> must reuse a single Main-View tab.
	t1 := app.OpenRemoteHostTopology(nil)
	if t1 == nil || t1.Kind != TabKindRemoteTopo {
		t.Fatalf("expected TabKindRemoteTopo, got %+v", t1)
	}
	t2 := app.OpenRemoteHostTopology(nil)
	if t2 == nil || t2.ID != t1.ID {
		t.Fatalf("expected single reused TabKindRemoteTopo tab, got %v vs %v", t1.ID, t2)
	}

	// Verify privilege decision triggers Elevation Modal vs Unsupported Modal cleanly.
	st := RemoteTopoState(app)
	snap := nettopo.BuildSampleSnapshot()
	snap.Capture.Mode = nettopo.CaptureModeNeedsSudoPassword
	st.Snapshot.Set(&snap)
	tree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all"})
	if len(tree.Nodes) == 0 {
		t.Fatal("expected non-empty sample topology tree")
	}
	var gwNode *nettopo.TreeNode
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindGateway {
			gwNode = n
			break
		}
	}
	if gwNode == nil {
		t.Fatal("expected at least one gateway node in sample snapshot")
	}
	app.TriggerRemoteTopoCaptureForNode(gwNode)
	if !st.ElevModalOpen.Peek() {
		t.Fatal("expected Elevation Modal to open for CaptureModeNeedsSudoPassword")
	}
	if !strings.Contains(st.PendingCaptureSpec.Peek().BPF, "not (host 198.51.100.77 and port 22)") {
		t.Fatalf("expected SSH self-loopback guard in BPF, got %q", st.PendingCaptureSpec.Peek().BPF)
	}
	st.ElevModalOpen.Set(false)

	snap.Capture.Mode = nettopo.CaptureModeUnsupportedNoTool
	snap.Capture.InstallHint = "apk add tcpdump"
	st.Snapshot.Set(&snap)
	app.TriggerRemoteTopoCaptureForNode(gwNode)
	if !st.UnsupModalOpen.Peek() {
		t.Fatal("expected Unsupported Modal to open for CaptureModeUnsupportedNoTool")
	}
	st.UnsupModalOpen.Set(false)

	// Verify SetLanguage dynamically updates TabKindRemoteTopo Title & Subtitle (Discussion #34 #3).
	app.SetLanguage("en")
	if gotTitle := t1.Title.Peek(); gotTitle != "Local Network Topology" {
		t.Fatalf("expected English tab title after SetLanguage(en), got %q", gotTitle)
	}
	if hasCJKRunes(t1.Subtitle.Peek()) {
		t.Fatalf("expected English tab subtitle after SetLanguage(en), got %q", t1.Subtitle.Peek())
	}
	if gotKind := uiCatalogs["en"]["rtopo.kind_gateway"]; gotKind != "Route Gateway" {
		t.Fatalf("expected localized Route Gateway label, got %q", gotKind)
	}

	// Verify setcap unsupported FS error classification (Discussion #34 #6).
	for _, msg := range []string{
		"Failed to set capabilities on file '/usr/bin/tcpdump' (Operation not supported)",
		"Read-only file system",
		"sh: setcap: command not found",
	} {
		if !isSetcapUnsupportedFSError(msg) {
			t.Fatalf("expected isSetcapUnsupportedFSError(%q) = true", msg)
		}
	}

	// Verify filter transfer into native Packet Analyzer (TabKindPacket & PanelPacket window).
	var peerNode *nettopo.TreeNode
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindPeer && n.PeerIP == "10.20.8.15" {
			peerNode = n
			break
		}
	}
	if peerNode == nil {
		t.Fatal("expected peer node 10.20.8.15 in sample tree")
	}
	app.OpenRemoteTopoInStandaloneAnalyzer(peerNode)
	if app.NetDiag.Interface.Peek() != "eth1" {
		t.Fatalf("expected NetDiag.Interface=eth1, got %q", app.NetDiag.Interface.Peek())
	}
	if app.NetDiag.HostFilter.Peek() != "10.20.8.15" {
		t.Fatalf("expected NetDiag.HostFilter=10.20.8.15, got %q", app.NetDiag.HostFilter.Peek())
	}
	if app.NetDiag.PortFilter.Peek() != "8443" {
		t.Fatalf("expected NetDiag.PortFilter=8443, got %q", app.NetDiag.PortFilter.Peek())
	}
	if app.NetDiag.Proto.Peek() != "tcp" {
		t.Fatalf("expected NetDiag.Proto=tcp, got %q", app.NetDiag.Proto.Peek())
	}

	// Verify PanelPacket opens as a draggable, resizable floating sub-window and can be docked.
	app.OpenPacketAnalyzerWindow(nil)
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatalf("expected PanelPacket to open in ZoneFloating, got %q", app.PanelZones.Peek()[PanelPacket])
	}
	app.MovePanelToZone(PanelPacket, ZoneBottom)
	if app.PanelZones.Peek()[PanelPacket] != ZoneBottom {
		t.Fatalf("expected PanelPacket to dock to ZoneBottom, got %q", app.PanelZones.Peek()[PanelPacket])
	}
	app.MovePanelToZone(PanelPacket, ZoneHidden)

	// Verify canvas-only zoom does not mutate global UIZoom, and pan/drag offsets persist.
	origGlobalZoom := app.UIZoomPctPeek()
	st.PanX.Set(142)
	st.PanY.Set(-88)
	st.ZoomPercent.Set(90)
	st.NodeOffsets.Set(map[string]topoPoint{"nic:eth0": {DX: 45, DY: -30}})
	st.ZoomCanvasAt(10, 400, 300)
	if st.ZoomPercent.Peek() != 100 {
		t.Fatalf("expected canvas zoom 100%%, got %d%%", st.ZoomPercent.Peek())
	}
	if app.UIZoomPctPeek() != origGlobalZoom {
		t.Fatalf("expected global UIZoom unchanged (%d%%), got %d%%", origGlobalZoom, app.UIZoomPctPeek())
	}
	if st.NodeOffsets.Peek()["nic:eth0"].DX != 45 {
		t.Fatalf("expected node offset preserved, got %+v", st.NodeOffsets.Peek()["nic:eth0"])
	}

	// Closing the tab must cleanly reset capture state.
	app.CloseTab(t1.ID)
	if st.Capturing.Peek() {
		t.Fatal("expected Capturing to be false after closing TabKindRemoteTopo")
	}
}

func TestDisc33RemoteTopoScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC33_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_DISC33_SHOTS_DIR to render Discussion #33 screenshots")
	}

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	app.OpenRemoteHostTopology(nil)
	st := RemoteTopoState(app)
	snap := nettopo.BuildSampleSnapshot()
	snap.Capture.Mode = nettopo.CaptureModeNeedsSudoPassword
	st.Snapshot.Set(&snap)
	st.initialCollapseApplied = true
	st.initialFitApplied = true
	st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(snap))
	tree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all", Collapsed: st.CollapsedIDs.Peek()})
	st.FitToTree(tree, false)
	st.bump()
	tt.Advance(100 * time.Millisecond)

	// 1. Clean ReactFlow-style topology (zh-CN): no 0/1/2/3 swimlanes, generous spacing, native software controls
	saveDisc30Shot(t, tt, shotDir, "01_rtopo_reactflow_zh.png")

	// 2. Native Floating Resizable Packet Analyzer Window (en) with filter parameters transferred from node
	app.SetLanguage("en")
	var peerNode *nettopo.TreeNode
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindPeer && n.PeerIP == "10.20.8.15" {
			peerNode = n
			break
		}
	}
	spec := nettopo.BuildScopedCaptureSpec(snap, peerNode, true)
	app.ApplyRemoteTopoFilterToNetDiag(peerNode, spec, nil, true, "")
	app.NetDiag.Rows.Set(buildSampleDissectedPackets())
	app.NetDiag.SelectedSeq.Set(1)
	app.NetDiag.Running.Set(true)
	app.OpenPacketAnalyzerWindow(nil)
	st.bump()
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "02_rtopo_packet_float_en.png")
	app.MovePanelToZone(PanelPacket, ZoneHidden)
	app.NetDiag.Running.Set(false)

	// 3. Dragged node + panned/zoomed canvas (zh-CN): Bezier edges & protocol pills follow dragged node smoothly
	app.SetLanguage("zh-CN")
	st.NodeOffsets.Set(map[string]topoPoint{
		"nic:eth0": {DX: 28, DY: -36},
		"nic:eth1": {DX: -18, DY: 34},
	})
	st.PanX.Set(st.PanX.Peek() + 24)
	st.PanY.Set(st.PanY.Peek() + 14)
	st.bump()
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "03_rtopo_dragged_panned_zh.png")
	st.NodeOffsets.Set(map[string]topoPoint{})

	// 4. Dense production host (14 NICs, 24 listeners on ens192): listeners group cleanly instead of spaghetti
	dense := nettopo.BuildSampleSnapshot()
	dense.Hostname = "prod-k8s-node-07"
	for i := 0; i < 10; i++ {
		dense.NICs = append(dense.NICs, nettopo.NICInfo{
			Name:  "veth" + string(rune('a'+i)) + "01",
			Type:  nettopo.NICTypeOther,
			State: "UP",
		})
	}
	for p := 8000; p < 8024; p++ {
		dense.Listeners = append(dense.Listeners, nettopo.SocketListener{
			Proto: "tcp", BindIP: "0.0.0.0", Port: p, NIC: "eth0",
			Exposure: nettopo.ExposurePublic, PID: 1000 + p, Process: "svc-worker", L7Proto: "TCP",
		})
	}
	st.Snapshot.Set(&dense)
	defDense := nettopo.DefaultCollapsedNodes(dense)
	st.CollapsedIDs.Set(defDense)
	denseTree := nettopo.BuildHostTopologyTree(dense, nettopo.TreeFilterOptions{Direction: "all", Collapsed: defDense})
	st.FitToTree(denseTree, false)
	st.bump()
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "04_rtopo_dense_host_zh.png")

	// 5. Elevation Modal (zh-CN)
	st.Snapshot.Set(&snap)
	st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(snap))
	st.FitToTree(tree, false)
	var gwNode *nettopo.TreeNode
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindGateway {
			gwNode = n
			break
		}
	}
	if gwNode != nil {
		app.TriggerRemoteTopoCaptureForNode(gwNode)
	}
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "05_rtopo_elevate_zh.png")
	st.ElevModalOpen.Set(false)

	// 6. Pan + Drag node WITHOUT st.bump() + open redesigned Inspector (proves live edge repaint & clean Inspector buttons)
	st.SelectedNodeID.Set("nic:eth1")
	st.PanX.Set(st.PanX.Peek() + 85)
	st.PanY.Set(st.PanY.Peek() + 50)
	st.NodeOffsets.Set(map[string]topoPoint{"nic:eth1": {DX: 42, DY: 34}})
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "06_rtopo_panned_no_bump_inspector.png")

	// 7. Float Main-View Topology Tab over a docked shell tab ("everything is a window")
	st.SelectedNodeID.Set("")
	st.NodeOffsets.Set(map[string]topoPoint{})
	_ = app.OpenLocalShellTab("172.16.7.205", "#10b981")
	for _, tab := range app.Tabs.Peek() {
		if tab.Kind == TabKindRemoteTopo {
			app.FloatTabAt(tab.ID, 220, 74)
			break
		}
	}
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "07_rtopo_floating_main_tab.png")

	// 8. Unified Z-order: Open Floating Packet Analyzer ON TOP of Floating Main-View Topology Tab
	app.OpenPacketAnalyzerWindow(nil)
	tt.Advance(120 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "08_rtopo_zorder_packet_over_tab.png")
	app.MovePanelToZone(PanelPacket, ZoneHidden)
	for _, tab := range app.Tabs.Peek() {
		if tab.Kind == TabKindRemoteTopo {
			app.DockFloatingTabBack(tab.ID)
			break
		}
	}

	// 9. Catppuccin Latte Light Theme + Peer Inspector open (verifies contrast, localized direction, no stats/legend overlap)
	app.ApplyBuiltinTheme("Catppuccin Latte")
	st.SelectedNodeID.Set("peer:hop:eth1:gateway|10.10.0.254:10.20.8.15")
	st.userPannedOrZoomed = false
	st.lastFittedW = 0
	tt.Advance(140 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "09_rtopo_light_theme_peer_inspector.png")
}

func TestDisc34Beta8FixesAndFloatingMainTabs(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	app.RightDockOpen.Set(true)

	// 1. Opening Remote Host Topology automatically collapses RightDockOpen
	topoTab := app.OpenRemoteHostTopology(nil)
	if topoTab == nil {
		t.Fatal("expected RemoteHostTopology tab")
	}
	if app.RightDockOpen.Peek() {
		t.Fatal("expected RightDockOpen to auto-collapse when opening RemoteHostTopology")
	}

	// Switching away, re-opening right dock, and switching back to RemoteHostTopology must collapse it again
	shellTab := app.OpenLocalShellTab("172.16.7.205", "#10b981")
	app.RightDockOpen.Set(true)
	app.SetActiveTab(topoTab.ID)
	if app.RightDockOpen.Peek() {
		t.Fatal("expected RightDockOpen to auto-collapse when switching active tab to RemoteHostTopology")
	}

	// 2. Context-menu protection: noteContextMenuOpened defers structural bump until flushed
	st := RemoteTopoState(app)
	st.noteContextMenuOpened()
	if !st.isContextMenuActive() {
		t.Fatal("expected isContextMenuActive() == true immediately after noteContextMenuOpened()")
	}
	revBefore := st.Revision.Peek()
	st.mu.Lock()
	st.pendingStructBump = true
	st.mu.Unlock()
	st.flushDeferredStructBump()
	if st.Revision.Peek() != revBefore+1 {
		t.Fatalf("expected flushDeferredStructBump to increment Revision from %d to %d, got %d", revBefore, revBefore+1, st.Revision.Peek())
	}

	// 3. Main-View Tab floating window lifecycle: float, z-order, dock back, and close cleanup
	ft := app.FloatTab(topoTab.ID)
	if ft == nil || !app.IsTabFloatingPeek(topoTab.ID) {
		t.Fatal("expected topoTab to float as a FloatingTabWindow")
	}
	if app.ActiveTabID.Peek() != shellTab.ID {
		t.Fatalf("expected active docked tab to switch to %q when topoTab floated, got %q", shellTab.ID, app.ActiveTabID.Peek())
	}
	app.DockFloatingTabBack(topoTab.ID)
	if app.IsTabFloatingPeek(topoTab.ID) {
		t.Fatal("expected topoTab to dock back out of FloatingTabs")
	}
	if app.ActiveTabID.Peek() != topoTab.ID {
		t.Fatalf("expected docked topoTab to become active, got %q", app.ActiveTabID.Peek())
	}
	app.FloatTab(shellTab.ID)
	app.CloseTab(shellTab.ID)
	if app.IsTabFloatingPeek(shellTab.ID) {
		t.Fatal("expected CloseTab to remove shellTab from FloatingTabs")
	}
}



func TestDisc35AllAuditFixes(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	topoTab := app.OpenRemoteHostTopology(nil)
	st := RemoteTopoState(app)
	snap := nettopo.BuildSampleSnapshot()
	for p := 8000; p < 8025; p++ {
		snap.Listeners = append(snap.Listeners, nettopo.SocketListener{
			Proto: "tcp", BindIP: "0.0.0.0", Port: p, NIC: "eth0",
			Exposure: nettopo.ExposurePublic, PID: 1000 + p, Process: "svc", L7Proto: "TCP",
		})
	}
	st.Snapshot.Set(&snap)
	st.initialCollapseApplied = true
	st.initialFitApplied = true

	// 1. Unified Z-order: PanelPacket opened AFTER FloatTab(topoTab) must rise above the floating tab
	_ = app.OpenLocalShellTab("172.16.7.205", "#10b981")
	app.FloatTabAt(topoTab.ID, 180, 64)
	app.OpenPacketAnalyzerWindow(nil)
	zOrder := app.FloatingZOrder.Peek()
	if len(zOrder) < 2 || zOrder[len(zOrder)-1] != "panel:"+string(PanelPacket) {
		t.Fatalf("expected panel:packet at top of FloatingZOrder above floating tab, got %v", zOrder)
	}
	app.BringFloatingTabToFront(topoTab.ID)
	zOrder = app.FloatingZOrder.Peek()
	if zOrder[len(zOrder)-1] != "tab:"+topoTab.ID {
		t.Fatalf("expected tab:%s at top of FloatingZOrder after BringFloatingTabToFront, got %v", topoTab.ID, zOrder)
	}
	app.MovePanelToZone(PanelPacket, ZoneHidden)
	app.DockFloatingTabBack(topoTab.ID)

	// 2. FitToTree allows zooming below 62% down to 35% on dense expanded graphs
	fullTree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all", Collapsed: map[string]bool{}})
	st.viewportW = 1000
	st.viewportH = 720
	st.FitToTree(fullTree, false)
	if z := st.ZoomPercent.Peek(); z >= 62 || z < 35 {
		t.Fatalf("expected dense expanded FitToTree zoom in [35, 61], got %d%%", z)
	}

	// 3. ApplyRemoteTopoFilterToNetDiag validates GatewayMAC & scopes aggregated listener group
	badGw := &nettopo.TreeNode{
		ID: "hop:bad", Kind: nettopo.NodeKindGateway, NICName: "eth0",
		GatewayMAC: "not-a-mac; rm -rf /", RouteCIDR: "invalid-cidr",
	}
	app.ApplyRemoteTopoFilterToNetDiag(badGw, nettopo.CaptureSpec{Interface: "eth0"}, nil, false, "")
	if got := app.NetDiag.CustomBPF.Peek(); got != "" {
		t.Fatalf("expected invalid MAC/CIDR to produce empty CustomBPF, got %q", got)
	}

	grpListener := &nettopo.TreeNode{
		ID: "listengrp:eth0", Kind: nettopo.NodeKindListener, NICName: "eth0", Port: 0,
	}
	app.ApplyRemoteTopoFilterToNetDiag(grpListener, nettopo.CaptureSpec{Interface: "eth0"}, nil, false, "")
	if got := app.NetDiag.CustomBPF.Peek(); !strings.Contains(got, "port 443") || !strings.Contains(got, "port 8000") {
		t.Fatalf("expected multi-port scoped BPF for aggregated listener group, got %q", got)
	}

	// 4. currentNetDiagCaptureOptions preserves ExcludeSSHPort even when targetTab == nil
	app.NetDiag.ExcludeSSHPort.Set(true)
	opts := app.currentNetDiagCaptureOptions(nil, false)
	if opts.ExcludeSSHPort != 22 {
		t.Fatalf("expected ExcludeSSHPort=22 fallback when targetTab is nil, got %d", opts.ExcludeSSHPort)
	}

	// 5. Render inbound-attached-to-listener topology (FakeServer) with active LISTEN :22/:3000/:8080 + idle group
	if shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC33_SHOTS_DIR")); shotDir != "" {
		app.ApplyBuiltinTheme("Catppuccin Mocha")
		app.SetLanguage("zh-CN")
		fakeSnap := nettopo.HostTopologySnapshot{
			Hostname:    "FakeServer",
			Username:    "r00t",
			HostAddr:    "172.16.7.205",
			SSHClientIP: "192.168.89.3",
			SSHPort:     22,
			OSFamily:    "linux",
			NICs: []nettopo.NICInfo{
				{Name: "ens192", Type: nettopo.NICTypeLAN, State: "UP", MAC: "00:0c:29:14:16:19", MTU: 1500, IPv4s: []string{"172.16.7.205/22"}, RxRateBps: 1800, TxRateBps: 18200},
				{Name: "br-b2840ee8e1ec", Type: nettopo.NICTypeBridge, State: "UP", MTU: 1500, IPv4s: []string{"10.160.160.1/20"}, RxRateBps: 952, TxRateBps: 1024},
				{Name: "lo", Type: nettopo.NICTypeLoopback, State: "UP", MTU: 65536, IPv4s: []string{"127.0.0.1/8"}},
			},
			Connections: []nettopo.SocketConn{
				{Proto: "tcp", Direction: nettopo.DirInbound, LocalIP: "172.16.7.205", LocalPort: 22, RemoteIP: "192.168.89.3", RemotePort: 1786, State: "ESTAB", PID: 892, Process: "sshd", L7Proto: "SSH", OutNIC: "ens192", HopKind: nettopo.HopKindGateway, GatewayIP: "172.16.4.1", RouteCIDR: "0.0.0.0/0"},
				{Proto: "tcp", Direction: nettopo.DirInbound, LocalIP: "172.16.7.205", LocalPort: 3000, RemoteIP: "10.161.80.2", RemotePort: 54764, State: "ESTAB", PID: 3100, Process: "node", L7Proto: "TCP", OutNIC: "ens192", HopKind: nettopo.HopKindBridge, RouteCIDR: "10.161.80.0/20"},
				{Proto: "tcp", Direction: nettopo.DirInbound, LocalIP: "172.16.7.205", LocalPort: 8080, RemoteIP: "10.160.192.2", RemotePort: 40116, State: "ESTAB", PID: 4200, Process: "java", L7Proto: "HTTP", OutNIC: "ens192", HopKind: nettopo.HopKindBridge, RouteCIDR: "10.160.192.0/20"},
				{Proto: "tcp", Direction: nettopo.DirOutbound, LocalIP: "10.160.160.1", LocalPort: 47884, RemoteIP: "10.160.160.2", RemotePort: 3000, State: "ESTAB", PID: 5100, Process: "nginx", L7Proto: "TCP", OutNIC: "br-b2840ee8e1ec", HopKind: nettopo.HopKindBridge, RouteCIDR: "10.160.160.0/20"},
			},
			Listeners: []nettopo.SocketListener{
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 22, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 892, Process: "sshd", L7Proto: "SSH"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 3000, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 3100, Process: "node", L7Proto: "TCP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 8080, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 4200, Process: "java", L7Proto: "HTTP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 80, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 5100, Process: "nginx", L7Proto: "HTTP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 2222, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 6100, Process: "gitea", L7Proto: "TCP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 5672, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 6200, Process: "beam.smp", L7Proto: "TCP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 9001, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 6300, Process: "minio", L7Proto: "TCP"},
				{Proto: "tcp", BindIP: "0.0.0.0 / ::", Port: 15672, NIC: "ens192", Exposure: nettopo.ExposureLAN, PID: 6200, Process: "beam.smp", L7Proto: "TCP"},
			},
			Capture: nettopo.CaptureCapability{Mode: nettopo.CaptureModeNeedsSudoPassword, TcpdumpPath: "/usr/bin/tcpdump", TcpdumpVersion: "4.99.4", HasSudo: true},
		}
		st.Snapshot.Set(&fakeSnap)
		st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(fakeSnap))
		st.SelectedNodeID.Set("listen:ens192:tcp:3000")
		st.userPannedOrZoomed = false
		st.lastFittedW = 0
		tt.Advance(140 * time.Millisecond)
		saveDisc30Shot(t, tt, shotDir, "10_rtopo_inbound_on_listener.png")
	}
}


func TestFloatingSessionSidebarFocusAssociation(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	localTab := app.OpenLocalShellTab("Local Shell", "#10b981")
	sshTab := app.OpenLocalShellTab("172.16.7.205", "#3b82f6")
	topoTab := app.OpenRemoteHostTopology(nil)
	topoTab.BoundServerTabID = sshTab.ID

	// 1. Float sshTab while topoTab / localTab remain docked:
	//    sidebar context must stay bound to the newly floated sshTab.
	app.SetActiveTab(sshTab.ID)
	app.FloatTabAt(sshTab.ID, 120, 80)
	if got := app.FocusedTabPeek(); got == nil || got.ID != sshTab.ID {
		t.Fatalf("expected FocusedTabPeek to stay on floated sshTab %q, got %+v", sshTab.ID, got)
	}
	if got := app.ResolveOpsTargetTabPeek(); got == nil || got.ID != sshTab.ID {
		t.Fatalf("expected ResolveOpsTargetTabPeek to stay on floated sshTab %q, got %+v", sshTab.ID, got)
	}

	// 2. Focus docked localTab (floating sshTab loses focus):
	//    sidebar context must immediately switch back to localTab.
	app.SetActiveTab(localTab.ID)
	if got := app.ResolveOpsTargetTabPeek(); got == nil || got.ID != localTab.ID {
		t.Fatalf("expected ResolveOpsTargetTabPeek to switch to localTab %q on focus loss, got %+v", localTab.ID, got)
	}

	// 3. Click floating sshTab again:
	//    sidebar context must immediately switch back to sshTab.
	app.BringFloatingTabToFront(sshTab.ID)
	if got := app.ResolveOpsTargetTabPeek(); got == nil || got.ID != sshTab.ID {
		t.Fatalf("expected ResolveOpsTargetTabPeek to follow BringFloatingTabToFront(%q), got %+v", sshTab.ID, got)
	}

	// 4. Focus docked topoTab (bound to sshTab):
	//    ResolveOpsTargetTabPeek resolves through BoundServerTabID to sshTab.
	app.SetActiveTab(topoTab.ID)
	if got := app.ResolveOpsTargetTabPeek(); got == nil || got.ID != sshTab.ID {
		t.Fatalf("expected topoTab to resolve sidebar target to bound sshTab %q, got %+v", sshTab.ID, got)
	}

	// 5. Close sshTab: sidebar context must not dangle.
	app.CloseTab(sshTab.ID)
	if got := app.ResolveOpsTargetTabPeek(); got != nil && got.ID == sshTab.ID {
		t.Fatalf("expected closed sshTab %q to be cleared from sidebar context", sshTab.ID)
	}
}

func TestLocalHostTopologyAndPacketAnalyzerExtendedControls(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// 1. Open Network Topology from a local shell tab: must default to local host & probe local NICs
	localTab := app.OpenLocalShellTab("Local Shell", "#10b981")
	app.SetActiveTab(localTab.ID)
	topoTab := app.OpenRemoteHostTopology(localTab)
	if topoTab == nil {
		t.Fatal("expected OpenRemoteHostTopology to open topology tab for local host")
	}
	st := RemoteTopoState(app)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if snap := st.Snapshot.Peek(); snap != nil && len(snap.NICs) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	snap := st.Snapshot.Peek()
	if snap == nil || len(snap.NICs) == 0 {
		t.Fatalf("expected local host topology snapshot with NICs, got %+v (status=%q)", snap, st.StatusNote.Peek())
	}
	if shotDir := os.Getenv("MYTERM_VERIFY_SHOTS"); shotDir != "" {
		tt.Advance(100 * time.Millisecond)
		saveDisc30Shot(t, tt, shotDir, "local_topo.png")
	}

	// 2. Open Packet Analyzer with Unlimited packets ("0"), Duration ("60"), Direction ("in"), Buffer ("16384")
	app.OpenRemoteTcpdumpDialog(localTab)
	nd := app.NetDiag
	nd.MaxPacketsStr.Set("0")
	nd.DurationStr.Set("60")
	nd.Direction.Set("in")
	nd.BufferSizeStr.Set("16384")
	nd.NoPromisc.Set(true)
	nd.BPFAppendMode.Set(true)
	nd.CustomBPF.Set("(port 80 or port 443) and (not port 22)")
	tt.Advance(80 * time.Millisecond)
	if _, ok := tt.Find("复制命令"); !ok {
		t.Fatal("expected '复制命令' button in Packet Analyzer capture config bar")
	}
	if _, ok := tt.Find("+ AND 组合"); !ok {
		t.Fatal("expected '+ AND 组合' quick filter mode button in Packet Analyzer")
	}
	if _, ok := tt.Find("TLS 握手"); !ok {
		t.Fatal("expected 'TLS 握手' quick BPF filter chip in Packet Analyzer")
	}
	if shotDir := os.Getenv("MYTERM_VERIFY_SHOTS"); shotDir != "" {
		tt.Advance(100 * time.Millisecond)
		saveDisc30Shot(t, tt, shotDir, "packet_analyzer_opts.png")
	}
}

func TestDisc36AllFixesAndPacketRightSplitClosesFloat(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// 1. Item 1: Right-split from floating Packet Analyzer must close the floating window
	localTab := app.OpenLocalShellTab("Local Shell", "#10b981")
	app.SetActiveTab(localTab.ID)
	app.OpenPacketAnalyzerWindow(nil)
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket to be floating after OpenPacketAnalyzerWindow")
	}
	app.OpenPacketAnalyzerSplitRight(localTab)
	if app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected floating PanelPacket window to be hidden after clicking right-split")
	}

	// 2. Discussion #36 P2-6: Idle LISTEN group BPF uses protocol-qualified GroupedListeners only
	idleNode := &nettopo.TreeNode{
		ID:      "listen-grp:ens192",
		Kind:    nettopo.NodeKindListener,
		NICName: "ens192",
		Port:    0,
		GroupedListeners: []nettopo.SocketListener{
			{Proto: "tcp", Port: 8080, NIC: "ens192"},
			{Proto: "udp", Port: 5353, NIC: "ens192"},
		},
	}
	app.ApplyRemoteTopoFilterToNetDiag(idleNode, nettopo.CaptureSpec{Interface: "ens192"}, nil, false, "")
	gotBPF := app.NetDiag.CustomBPF.Peek()
	if gotBPF != "(tcp port 8080) or (udp port 5353)" {
		t.Fatalf("expected protocol-qualified Idle LISTEN BPF '(tcp port 8080) or (udp port 5353)', got %q", gotBPF)
	}
	_ = tt
}

func TestFloatingWindowMagneticSnapAndUnfloatRestore(t *testing.T) {
	// 1. Main-View arena edge magnetic snapping during drag (within 14px threshold of 0px arena margins)
	sx, sy := snapFloatingPosition(10, 11, 400, 300, 1400, 900, nil)
	if sx != floatingViewportMarginLeft || sy != floatingViewportMarginTop {
		t.Fatalf("expected top-left viewport snap (%v,%v), got (%v,%v)",
			floatingViewportMarginLeft, floatingViewportMarginTop, sx, sy)
	}
	// Right and bottom arena edge snap
	sx, sy = snapFloatingPosition(989, 589, 400, 300, 1400, 900, nil)
	wantRightX := float32(1400) - floatingViewportMarginRight - 400
	wantBotY := float32(900) - floatingViewportMarginBottom - 300
	if sx != wantRightX || sy != wantBotY {
		t.Fatalf("expected bottom-right viewport snap (%v,%v), got (%v,%v)", wantRightX, wantBotY, sx, sy)
	}
	// Beyond threshold should stay unsnapped
	sx, sy = snapFloatingPosition(220, 180, 400, 300, 1400, 900, nil)
	if sx != 220 || sy != 180 {
		t.Fatalf("expected unsnapped (220,180), got (%v,%v)", sx, sy)
	}

	// 2. Peer floating window edge-to-edge magnetic docking & flush alignment
	peers := []floatingRect{{Key: "panel:host", X: 100, Y: 100, W: 300, H: 260}}
	sx, sy = snapFloatingPosition(408, 107, 320, 240, 1400, 900, peers)
	if sx != 400 || sy != 100 {
		t.Fatalf("expected peer edge snap (400,100), got (%v,%v)", sx, sy)
	}

	// 3. Magnetic resize snapping to viewport right/bottom and peer edges
	sw, sh := snapFloatingResize(100, 100, 492, 790, 250, 180, 1840, 1200, 1400, 900, []floatingRect{
		{Key: "tab:t1", X: 600, Y: 120, W: 300, H: 300},
	})
	wantBottomH := float32(900) - floatingViewportMarginBottom - 100
	if sw != 500 || sh != wantBottomH {
		t.Fatalf("expected resize snap (500,%v), got (%v,%v)", wantBottomH, sw, sh)
	}

	// 4. 1-click unfloat / dock-back for floating panels (including PanelPacket) and floating tabs
	app := NewAppState()
	app.FloatPanel(PanelHost)
	if !app.IsPanelFloatingPeek(PanelHost) {
		t.Fatalf("expected PanelHost to be floating")
	}
	app.DockFloatingPanelBack(PanelHost)
	if app.IsPanelFloatingPeek(PanelHost) {
		t.Fatalf("expected PanelHost to be docked back")
	}
	if got := app.PanelZones.Peek()[PanelHost]; got != ZoneRightTop {
		t.Fatalf("expected PanelHost restored to ZoneRightTop, got %q", got)
	}

	// PanelPacket has DefaultPanelZones()[PanelPacket] == ZoneHidden; unfloating must restore into Main-View packet tab
	app.FloatPanel(PanelPacket)
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatalf("expected PanelPacket to be floating")
	}
	app.DockFloatingPanelBack(PanelPacket)
	if app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatalf("expected PanelPacket floating window to close on unfloat")
	}
	if active := app.ActiveTabPeek(); active == nil || active.Kind != TabKindPacket {
		t.Fatalf("expected unfloating PanelPacket to restore docked TabKindPacket in Main View, got %+v", active)
	}

	// Floating tab unfloat restores into Main Tab Bar, clears Maximized/Shaded, and focuses it
	tab := app.OpenRemoteHostTopology(nil)
	ft := app.FloatTab(tab.ID)
	if ft == nil || !app.IsTabFloatingPeek(tab.ID) {
		t.Fatalf("expected tab to be floating")
	}
	ft.Maximized.Set(true)
	ft.Shaded.Set(true)
	app.DockFloatingTabBack(tab.ID)
	if app.IsTabFloatingPeek(tab.ID) {
		t.Fatalf("expected tab to be docked back into Main Tab Bar")
	}
	if app.ActiveTabID.Peek() != tab.ID || app.FocusedTabID.Peek() != tab.ID {
		t.Fatalf("expected restored tab %q to be active and focused, got active=%q focused=%q",
			tab.ID, app.ActiveTabID.Peek(), app.FocusedTabID.Peek())
	}
}

func TestPacketAnalyzerCloseStopsCapturePromptsSaveAndReleasesRows(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	app.OpenPacketAnalyzerWindow(nil)
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket to be floating")
	}

	nd := app.NetDiag
	nd.Running.Set(true)
	nd.SavedToPCAP.Set(false)
	nd.Rows.Set([]netdiag.DiagPacketRow{
		{Seq: 1, Timestamp: time.Now(), Proto: "TCP", Source: "10.0.0.1:443", Dest: "10.0.0.2:55504", Length: 74, Summary: "SYN"},
		{Seq: 2, Timestamp: time.Now(), Proto: "TLS", Source: "10.0.0.2:55504", Dest: "10.0.0.1:443", Length: 517, Summary: "Client Hello"},
	})

	// Closing floating Packet Analyzer must stop capture immediately and open the Save-PCAP prompt.
	app.CloseFloatingPanel(PanelPacket)
	if nd.Running.Peek() {
		t.Fatal("expected active capture to stop immediately when closing PanelPacket")
	}
	if !nd.CloseSaveModalOpen.Peek() {
		t.Fatal("expected CloseSaveModalOpen=true when unsaved packets exist")
	}
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket to remain open until user chooses Save/Discard/Cancel")
	}

	// Cancel keeps the window open and rows intact.
	app.CancelClosePacketAnalyzer()
	if nd.CloseSaveModalOpen.Peek() {
		t.Fatal("expected CloseSaveModalOpen=false after cancel")
	}
	if len(nd.Rows.Peek()) != 2 {
		t.Fatalf("expected 2 rows preserved after cancel, got %d", len(nd.Rows.Peek()))
	}

	// Discard closes the floating panel and releases all in-memory packet rows.
	app.CloseFloatingPanel(PanelPacket)
	app.ConfirmDiscardAndClosePacketAnalyzer()
	if app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket to close after confirming discard")
	}
	if len(nd.Rows.Peek()) != 0 {
		t.Fatalf("expected rows cleared after discard to prevent memory leaks, got %d", len(nd.Rows.Peek()))
	}

	// When already saved, closing TabKindPacket closes immediately without prompting.
	app.OpenRemoteTcpdumpDialog(nil)
	tab := app.findOpenPacketAnalyzerTab()
	if tab == nil || tab.Kind != TabKindPacket {
		t.Fatal("expected TabKindPacket to open")
	}
	nd.Rows.Set([]netdiag.DiagPacketRow{{Seq: 1, Proto: "UDP", Length: 60}})
	nd.SavedToPCAP.Set(true)
	app.CloseTab(tab.ID)
	if nd.CloseSaveModalOpen.Peek() {
		t.Fatal("expected no save prompt when packets are already saved to PCAP")
	}
	if app.findTabByIDPeek(tab.ID) != nil {
		t.Fatal("expected TabKindPacket to close immediately when already saved")
	}
}

func TestUnifiedTopologyModeSwitchAndCloseCleanup(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	tab := app.OpenRemoteHostTopology(nil)
	if tab == nil || tab.Kind != TabKindRemoteTopo {
		t.Fatal("expected TabKindRemoteTopo to open")
	}
	st := RemoteTopoState(app)
	if st.ViewMode.Peek() != "host" {
		t.Fatalf("expected default ViewMode=host, got %q", st.ViewMode.Peek())
	}
	st.ViewMode.Set("fabric")
	if st.ViewMode.Peek() != "fabric" {
		t.Fatalf("expected ViewMode=fabric, got %q", st.ViewMode.Peek())
	}
	st.AutoPoll.Set(true)
	app.CloseTab(tab.ID)
	if st.AutoPoll.Peek() {
		t.Fatal("expected AutoPoll to stop when closing Topology tab")
	}
	if st.Capturing.Peek() {
		t.Fatal("expected Capturing=false when closing Topology tab")
	}
}

func TestUnifiedTopoAndPacketUXScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_UX_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_UX_SHOTS_DIR to render UX verification screenshots")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// 1. Unified Topology - Host & NICs mode
	app.OpenRemoteHostTopology(nil)
	st := RemoteTopoState(app)
	snap := nettopo.BuildSampleSnapshot()
	st.Snapshot.Set(&snap)
	st.initialCollapseApplied = true
	st.initialFitApplied = true
	st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(snap))
	tree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all", Collapsed: st.CollapsedIDs.Peek()})
	st.FitToTree(tree, false)
	st.bump()
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "ux_01_topo_host.png")

	// 2. Unified Topology - Tunnels & Mesh mode (unified card style)
	st.ViewMode.Set("fabric")
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "ux_02_topo_fabric.png")

	// 3. Redesigned Packet Analyzer (header Start/Stop, no tcpdump wording, clean MaxPackets)
	app.OpenRemoteTcpdumpDialog(nil)
	nd := app.NetDiag
	nd.Rows.Set([]netdiag.DiagPacketRow{
		{Seq: 1, Timestamp: time.Now(), Proto: "TCP", Source: "10.192.168.134:22", Dest: "10.192.168.1:55504", Length: 746, Summary: "[Tx] Flags [P.], seq 458911005:458911697, length 692"},
		{Seq: 2, Timestamp: time.Now(), Proto: "TLS", Source: "10.192.168.1:55504", Dest: "10.192.168.134:443", Length: 517, Summary: "[Rx] Client Hello (SNI=github.com)"},
	})
	nd.Running.Set(true)
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "ux_03_packet_header_running.png")

	// 4. Close Save-PCAP Modal
	nd.Running.Set(false)
	nd.SavedToPCAP.Set(false)
	nd.CloseSaveModalOpen.Set(true)
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "ux_04_packet_close_modal.png")
}

func TestDisc38SetLanguagePreservesLocalTopoAndPacketSubtitles(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	tab := app.OpenRemoteHostTopology(nil)
	if tab == nil {
		t.Fatal("expected local topology tab")
	}
	app.SetLanguage("en")
	if tab.Title.Peek() != app.TP("rtopo.title_local") {
		t.Fatalf("expected local topology title %q after SetLanguage, got %q", app.TP("rtopo.title_local"), tab.Title.Peek())
	}
	if tab.Subtitle.Peek() != app.TP("rtopo.subtitle_local") {
		t.Fatalf("expected local topology subtitle %q after SetLanguage, got %q", app.TP("rtopo.subtitle_local"), tab.Subtitle.Peek())
	}

	app.NetDiag.TargetTabID.Set(netDiagLocalTargetID)
	app.OpenRemoteTcpdumpDialog(nil)
	ptab := app.findOpenPacketAnalyzerTab()
	if ptab == nil {
		t.Fatal("expected packet analyzer tab")
	}
	app.SetLanguage("zh-CN")
	if ptab.Subtitle.Peek() != app.TP("netdiag.title_local") {
		t.Fatalf("expected local packet analyzer subtitle %q after SetLanguage, got %q", app.TP("netdiag.title_local"), ptab.Subtitle.Peek())
	}
}

func TestDisc39CloseInactiveTabAndShadedFloatingRevealsSaveModalAndFirstOpenSubtitle(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	// P2 #2: First-open Local Network Topology must set local subtitle immediately.
	topoTab := app.OpenRemoteHostTopology(nil)
	if topoTab == nil {
		t.Fatal("expected local topology tab")
	}
	if topoTab.Subtitle.Peek() != app.TP("rtopo.subtitle_local") {
		t.Fatalf("expected first-open local topology subtitle %q, got %q", app.TP("rtopo.subtitle_local"), topoTab.Subtitle.Peek())
	}

	// P1 #1a: Closing a background (inactive) TabKindPacket with unsaved rows activates it so the modal is visible.
	app.OpenRemoteTcpdumpDialog(nil)
	pktTab := app.findOpenPacketAnalyzerTab()
	if pktTab == nil {
		t.Fatal("expected packet analyzer tab")
	}
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{{Seq: 1, Proto: "TCP", Length: 64}})
	app.NetDiag.SavedToPCAP.Set(false)
	app.SetActiveTab(topoTab.ID)
	if app.ActiveTabID.Peek() == pktTab.ID {
		t.Fatal("expected topology tab to be active before closing background packet tab")
	}
	app.CloseTab(pktTab.ID)
	if !app.NetDiag.CloseSaveModalOpen.Peek() {
		t.Fatal("expected CloseSaveModalOpen=true")
	}
	if app.ActiveTabID.Peek() != pktTab.ID {
		t.Fatalf("expected closing background packet tab to activate %q so save modal is visible, got %q", pktTab.ID, app.ActiveTabID.Peek())
	}
	app.ConfirmDiscardAndClosePacketAnalyzer()

	// P1 #1b: Closing a shaded floating PanelPacket un-shades it so the save modal is visible.
	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw == nil {
		t.Fatal("expected floating PanelPacket")
	}
	fw.Shaded.Set(true)
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{{Seq: 1, Proto: "UDP", Length: 72}})
	app.NetDiag.SavedToPCAP.Set(false)
	app.CloseFloatingPanel(PanelPacket)
	if !app.NetDiag.CloseSaveModalOpen.Peek() {
		t.Fatal("expected CloseSaveModalOpen=true for shaded floating PanelPacket")
	}
	if fw.Shaded.Peek() {
		t.Fatal("expected shaded floating PanelPacket to un-shade so save modal is visible")
	}
	app.ConfirmDiscardAndClosePacketAnalyzer()
}

func TestDisc39NarrowSplitPacketHeaderScreenshot(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC39_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_DISC39_SHOTS_DIR to render Discussion #39 narrow split screenshot")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1280, 820)
	app.SetLanguage("zh-CN")
	app.OpenRemoteTcpdumpDialog(nil)
	app.TogglePacketAnalyzerSideSplit()
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "disc39_narrow_split_packet.png")
}

func TestDetachedOSWindowLifecycleSingleInstancePacketAndUnifiedFabric(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	// 1. Single-instance Packet Analyzer host transfer: Main Tab -> Floating -> Detached OS -> Main Tab
	//    must never mirror two hosts simultaneously and must preserve running capture + packet rows.
	app.OpenRemoteTcpdumpDialog(nil)
	pktTab := app.findOpenPacketAnalyzerTab()
	if pktTab == nil {
		t.Fatal("expected TabKindPacket mounted")
	}
	app.NetDiag.Running.Set(true)
	app.NetDiag.SavedToPCAP.Set(false)
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{
		{Seq: 1, Timestamp: time.Now(), Proto: "TCP", Source: "10.0.0.1:443", Dest: "10.0.0.2:51234", Length: 120, Summary: "TLS Application Data"},
	})

	// Transition Main Tab -> Floating Window: TabKindPacket unmounts silently while Running & Rows stay intact.
	app.OpenPacketAnalyzerWindow(nil)
	if app.findOpenPacketAnalyzerTab() != nil {
		t.Fatal("expected TabKindPacket to unmount when transferring Packet Analyzer to floating window")
	}
	if !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket to be floating")
	}
	if !app.NetDiag.Running.Peek() || len(app.NetDiag.Rows.Peek()) != 1 {
		t.Fatalf("expected live capture & rows preserved across container transfer, running=%v rows=%d", app.NetDiag.Running.Peek(), len(app.NetDiag.Rows.Peek()))
	}

	// Transition Floating Window -> Detached Native OS Window.
	app.DetachPanelToOSWindow(PanelPacket)
	if app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected PanelPacket removed from in-app floating layer once detached to OS window")
	}
	if !app.IsPanelDetachedOSPeek(PanelPacket) {
		t.Fatal("expected IsPanelDetachedOSPeek(PanelPacket)=true")
	}
	if !app.ToggleDetachedPanelAlwaysOnTop(PanelPacket) {
		t.Fatal("expected ToggleDetachedPanelAlwaysOnTop to enable AlwaysOnTop")
	}

	// Closing Detached OS PanelPacket with unsaved packets stops capture and triggers Save-PCAP prompt.
	app.CloseDetachedOSPanel(PanelPacket)
	if app.NetDiag.Running.Peek() {
		t.Fatal("expected capture stopped on CloseDetachedOSPanel")
	}
	if !app.NetDiag.CloseSaveModalOpen.Peek() {
		t.Fatal("expected CloseSaveModalOpen=true when closing detached OS PanelPacket with unsaved rows")
	}
	app.CancelClosePacketAnalyzer()
	if !app.IsPanelDetachedOSPeek(PanelPacket) {
		t.Fatal("expected detached OS PanelPacket kept alive after canceling close")
	}

	// Reattach back to in-app floating window, then dock back to Main Tab.
	app.ReattachPanelFromOSWindow(PanelPacket, false)
	if app.IsPanelDetachedOSPeek(PanelPacket) || !app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected ReattachPanelFromOSWindow(..., false) to restore floating window")
	}
	app.DetachPanelToOSWindow(PanelPacket)
	app.ReattachPanelFromOSWindow(PanelPacket, true)
	if app.IsPanelDetachedOSPeek(PanelPacket) || app.findOpenPacketAnalyzerTab() == nil {
		t.Fatal("expected ReattachPanelFromOSWindow(..., true) to restore TabKindPacket in Main View")
	}
	if len(app.NetDiag.Rows.Peek()) != 1 {
		t.Fatal("expected captured rows preserved after round-trip reattachment")
	}

	// 2. Detaching and reattaching a Main-View terminal tab.
	shellTab := app.OpenLocalShellTab("Polish Shell", "#10b981")
	app.DetachTabToOSWindow(shellTab.ID)
	if !app.IsTabDetachedOSPeek(shellTab.ID) {
		t.Fatal("expected shellTab detached to OS window")
	}
	app.ReattachTabFromOSWindow(shellTab.ID, true)
	if app.IsTabDetachedOSPeek(shellTab.ID) || app.ActiveTabID.Peek() != shellTab.ID {
		t.Fatal("expected shellTab docked back and active in Main View")
	}

	// 3. OpenUnifiedTopologyFabric routes into the single unified TabKindRemoteTopo in fabric mode.
	uTab := app.OpenUnifiedTopologyFabric(TopoScopeWireGuard)
	if uTab == nil || uTab.Kind != TabKindRemoteTopo {
		t.Fatalf("expected OpenUnifiedTopologyFabric to return TabKindRemoteTopo, got %+v", uTab)
	}
	if RemoteTopoState(app).ViewMode.Peek() != "fabric" {
		t.Fatalf("expected ViewMode=fabric, got %q", RemoteTopoState(app).ViewMode.Peek())
	}
	if TopologyState(app).FocusScope.Peek() != TopoScopeWireGuard {
		t.Fatalf("expected FocusScope=wireguard, got %q", TopologyState(app).FocusScope.Peek())
	}
}

func TestDetachedOSAndFloatingPolishScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_POLISH_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_POLISH_SHOTS_DIR to render polish screenshots")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw != nil {
		fw.X.Set(320)
		fw.Y.Set(110)
		fw.Width.Set(1040)
		fw.Height.Set(620)
	}
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "polish_01_floating_os_btn_and_preset.png")
}

func TestFloatingWindowEightWayResizeAndSixZoneAeroSnap(t *testing.T) {
	const vw, vh float32 = 1440, 900

	// 1. Verify all 6 desktop Aero-Snap edge & corner detection zones (Left, Right, TopLeft, BottomLeft, TopRight, BottomRight)
	cases := []struct {
		cx, cy float32
		want   FloatingSnapZone
	}{
		{8, 450, SnapLeft},
		{1432, 450, SnapRight},
		{8, 50, SnapTopLeft},
		{8, 860, SnapBottomLeft},
		{1432, 50, SnapTopRight},
		{1432, 860, SnapBottomRight},
		{720, 450, SnapNone},
	}
	for _, tc := range cases {
		got := detectFloatingSnapZone(tc.cx, tc.cy, vw, vh)
		if got != tc.want {
			t.Fatalf("detectFloatingSnapZone(%v, %v) = %q, want %q", tc.cx, tc.cy, got, tc.want)
		}
		if tc.want != SnapNone {
			sx, sy, sw, sh, ok := computeFloatingSnapRect(tc.want, vw, vh)
			if !ok || sw <= 300 || sh <= 200 || sx < 0 || sy < 0 {
				t.Fatalf("invalid tile rect for %q: (%v,%v,%v,%v) ok=%v", tc.want, sx, sy, sw, sh, ok)
			}
		}
	}

	// 2. Verify all 8 resize directions (n, s, w, e, nw, ne, sw, se) anchor opposite edges accurately
	ox, oy, ow, oh := float32(300), float32(200), float32(500), float32(360)

	// West (left edge dragged left by -80 -> X=220, W=580, right edge stays 800)
	nx, ny, nw, nh := snapFloatingResize8Way("w", ox, oy, ow, oh, -80, 0, 250, 180, 1800, 1200, vw, vh, nil)
	if nx != 220 || nw != 580 || ny != oy || nh != oh {
		t.Fatalf("west resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
	// North (top edge dragged up by -60 -> Y=140, H=420, bottom edge stays 560)
	nx, ny, nw, nh = snapFloatingResize8Way("n", ox, oy, ow, oh, 0, -60, 250, 180, 1800, 1200, vw, vh, nil)
	if ny != 140 || nh != 420 || nx != ox || nw != ow {
		t.Fatalf("north resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
	// Top-Left Corner (nw)
	nx, ny, nw, nh = snapFloatingResize8Way("nw", ox, oy, ow, oh, -50, -40, 250, 180, 1800, 1200, vw, vh, nil)
	if nx != 250 || nw != 550 || ny != 160 || nh != 400 {
		t.Fatalf("nw corner resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
	// Top-Right Corner (ne)
	nx, ny, nw, nh = snapFloatingResize8Way("ne", ox, oy, ow, oh, 70, -40, 250, 180, 1800, 1200, vw, vh, nil)
	if nx != 300 || nw != 570 || ny != 160 || nh != 400 {
		t.Fatalf("ne corner resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
	// Bottom-Left Corner (sw)
	nx, ny, nw, nh = snapFloatingResize8Way("sw", ox, oy, ow, oh, -50, 45, 250, 180, 1800, 1200, vw, vh, nil)
	if nx != 250 || nw != 550 || ny != 200 || nh != 405 {
		t.Fatalf("sw corner resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
	// Bottom-Right Corner (se)
	nx, ny, nw, nh = snapFloatingResize8Way("se", ox, oy, ow, oh, 60, 50, 250, 180, 1800, 1200, vw, vh, nil)
	if nx != 300 || nw != 560 || ny != 200 || nh != 410 {
		t.Fatalf("se corner resize mismatch: got (%v,%v,%v,%v)", nx, ny, nw, nh)
	}
}

func TestUnifiedFabricReactFlowAndAeroSnapScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V2_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_V2_SHOTS_DIR to render Fabric ReactFlow & Aero-Snap screenshots")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	mgr := wireguard.DefaultManager
	profID := "wg-tunnel-1"
	mgr.UpsertProfile(wireguard.ClientProfileConfig{
		ID:       profID,
		Name:     "wg-tunnel-1",
		Scope:    "app",
		Endpoint: "10.66.66.2:51820",
	})
	defer mgr.RemoveProfile(profID)

	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-wg-peer",
			Name: "10.66.66.4",
			URI:  "mydesk://:1234567890@10.66.66.4?jump_host=wg://wg-tunnel-1",
		},
		{
			ID:   "bm-ssh-kali",
			Name: "10.192.168.139",
			URI:  "ssh://kali@10.192.168.139:22?jump_host=wg://wg-tunnel-1",
		},
	})
	if app.MyDeskUI != nil && app.MyDeskUI.RelayMgr != nil && app.MyDeskUI.RelayMgr.Servers != nil {
		app.MyDeskUI.RelayMgr.Servers.Set([]vault.StoredMyDeskRelayServer{
			{ID: "local-hub", Name: "Local Hub", Addr: "127.0.0.1:21118"},
		})
	}

	// 1. Unified Fabric Topology (ReactFlow-style canvas matching Host & NICs view!)
	app.OpenUnifiedTopologyFabric(TopoScopeAll)
	tt.Advance(120 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "v2_01_fabric_reactflow.png")

	// 2. Fabric Topology with WireGuard Hub selected (showing collapsible right-side Inspector & incident edge highlight)
	TopologyState(app).SelectedNodeID.Set("wg:client:" + profID)
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "v2_02_fabric_inspector.png")

	// 3. Aero-Snap Top-Right Quarter Preview + Left-Half Tiled Floating Window with highlighted OS Window detach button
	TopologyState(app).SelectedNodeID.Set("")
	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw != nil {
		sx, sy, sw, sh, ok := computeFloatingSnapRect(SnapRight, 1440, 900)
		if ok {
			fw.SnapZone = SnapRight
			fw.X.Set(sx)
			fw.Y.Set(sy)
			fw.Width.Set(sw)
			fw.Height.Set(sh)
		}
	}
	floatingSnapPreviewSignal(app).Set(SnapTopLeft)
	tt.Advance(100 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "v2_03_aerosnap_right_and_topleft_preview.png")
	floatingSnapPreviewSignal(app).Set(SnapNone)
}

func TestDisc40AllFindingsRegression(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	// 1. Finding #4: OpenUnifiedTopologyFabric must NOT trigger an immediate host probe while in "fabric" mode.
	rst := RemoteTopoState(app)
	if rst.Snapshot.Peek() != nil {
		t.Fatal("expected nil initial snapshot")
	}
	app.OpenUnifiedTopologyFabric(TopoScopeWireGuard)
	if rst.Loading.Peek() || rst.Snapshot.Peek() != nil {
		t.Fatalf("expected zero host probe when opening directly in fabric mode (loading=%v snap=%v)", rst.Loading.Peek(), rst.Snapshot.Peek())
	}

	// 2. Finding #1: Detaching TabKindPacket via DetachTabToOSWindow canonicalizes to PanelPacket.
	app.OpenRemoteTcpdumpDialog(nil)
	pktTab := app.findOpenPacketAnalyzerTab()
	if pktTab == nil {
		t.Fatal("expected docked TabKindPacket")
	}
	oldPktTabID := pktTab.ID
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{{Seq: 1, Proto: "TCP", Length: 64}})
	app.DetachTabToOSWindow(oldPktTabID)
	if !app.IsPanelDetachedOSPeek(PanelPacket) {
		t.Fatal("expected DetachTabToOSWindow(TabKindPacket) to canonicalize into IsPanelDetachedOSPeek(PanelPacket)=true")
	}
	if app.IsTabDetachedOSPeek(oldPktTabID) || app.findOpenPacketAnalyzerTab() != nil {
		t.Fatal("expected TabKindPacket unmounted so dual detached states cannot coexist")
	}
	// OpenPacketAnalyzerWindow from Topology must keep & focus the detached OS PanelPacket rather than spawning a duplicate floating window.
	app.OpenPacketAnalyzerWindow(nil)
	if !app.IsPanelDetachedOSPeek(PanelPacket) || app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected OpenPacketAnalyzerWindow to preserve canonical detached OS PanelPacket")
	}

	// 3. Finding #2: Modal HostWindowKey scoping prevents FilePicker/Sudo modals from blocking the main window.
	app.OpenVisualFilePicker(PickerSaveFile, "Detached Save", os.TempDir(), []string{".pcap"}, nil)
	app.FilePicker.HostWindowKey.Set("panel:" + string(PanelPacket))
	tt.Advance(40 * time.Millisecond)
	if tt.HasText("Detached Save") {
		t.Fatal("expected FilePicker scoped to panel:packet NOT to render in main window overlay")
	}
	// When panel:packet reattaches, EffectiveModalHostKeyReactive automatically falls back to main window.
	app.ReattachPanelFromOSWindow(PanelPacket, false)
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText("Detached Save") {
		t.Fatal("expected FilePicker to fall back cleanly to main window once detached host closes/reattaches")
	}
	app.FilePicker.Open.Set(false)

	// 4. Finding #5: Detaching & focusing an interactive session tab syncs FocusedTab / ResolveOpsTargetTab.
	s1 := app.newBlankTab("Main Shell 1", "ssh://ops@10.0.0.1", "ssh://ops@10.0.0.1:22", "#10b981", ViewModeVT)
	s1.Kind = TabKindSession
	app.mountTab(s1)
	s2 := app.newBlankTab("Detached SSH 2", "ssh://ops@10.0.0.2", "ssh://ops@10.0.0.2:22", "#3b82f6", ViewModeVT)
	s2.Kind = TabKindSession
	app.mountTab(s2)
	app.DetachTabToOSWindow(s2.ID)
	if !app.IsTabDetachedOSPeek(s2.ID) {
		t.Fatal("expected s2 detached to OS window")
	}
	if got := app.FocusedTabPeek(); got == nil || got.ID != s2.ID {
		t.Fatalf("expected FocusedTabPeek to follow newly detached s2 (%q), got %+v", s2.ID, got)
	}
	if gotOps := app.ResolveOpsTargetTabPeek(); gotOps == nil || gotOps.ID != s2.ID {
		t.Fatalf("expected ResolveOpsTargetTabPeek to follow detached s2, got %+v", gotOps)
	}
	// Clicking s1 in main window shifts focus to s1; FocusDetachedOSTab(s2) shifts sidebar focus back to s2.
	app.SetActiveTab(s1.ID)
	if got := app.FocusedTabPeek(); got == nil || got.ID != s1.ID {
		t.Fatalf("expected FocusedTabPeek to switch to s1 (%q), got %+v", s1.ID, got)
	}
	app.FocusDetachedOSTab(s2.ID)
	if got := app.FocusedTabPeek(); got == nil || got.ID != s2.ID {
		t.Fatalf("expected FocusDetachedOSTab(s2) to restore sidebar focus to s2 (%q), got %+v", s2.ID, got)
	}

	// 5. Finding #3: Embedded registry on AppState & race-free concurrent access.
	if app.detachedOS == nil {
		t.Fatal("expected detachedOS embedded directly on AppState")
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = app.FocusDetachedOSTab(s2.ID)
			_ = app.IsTabDetachedOSPeek(s2.ID)
			_ = app.IsPanelDetachedOSPeek(PanelPacket)
		}()
	}
	wg.Wait()
	tt.Advance(20 * time.Millisecond)
	app.CloseAllDetachedOSWindows()
}

func TestDisc41AllFindingsRegression(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// Finding #3: Aero-Snap preview signal is embedded directly on AppState (no package-level map leak).
	if app.floatingSnapSig == nil || floatingSnapPreviewSignal(app) != app.floatingSnapSig {
		t.Fatal("expected floatingSnapSig embedded directly on AppState")
	}

	// Finding #1: 8-way resize hit strips never overlap the top-right 22x22 Close [x] button,
	// preserve the bottom-right "Resize floating <panel>" accessibility handle, and unmount when maximized.
	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw == nil {
		t.Fatal("expected floating PanelPacket")
	}
	fw.X.Set(60)
	fw.Y.Set(60)
	fw.Width.Set(720)
	fw.Height.Set(480)
	tt.Advance(40 * time.Millisecond)

	resizeRect, ok := tt.Find("Resize floating packet")
	if !ok {
		t.Fatal("expected bottom-right 'Resize floating packet' handle mounted when unmaximized")
	}
	rStart := ui.Point{X: resizeRect.X + resizeRect.W/2, Y: resizeRect.Y + resizeRect.H/2}
	tt.Drag(rStart, ui.Point{X: rStart.X + 36, Y: rStart.Y + 28})
	tt.Advance(30 * time.Millisecond)
	if fw.Width.Peek() <= 720 || fw.Height.Peek() <= 480 {
		t.Fatalf("expected dragging 'Resize floating packet' to enlarge window, got (%.0f, %.0f)", fw.Width.Peek(), fw.Height.Peek())
	}

	// Clicking the top-right quadrant of the Close [x] button (previously overlapped by 10x10 "ne" resize corner)
	// must trigger CloseFloatingPanel rather than being swallowed by the resize strip.
	closeRect, ok := tt.Find("Close floating packet")
	if !ok {
		t.Fatal("expected 'Close floating packet' button mounted")
	}
	tt.ClickAt(ui.Point{X: closeRect.X + closeRect.W - 2, Y: closeRect.Y + 2})
	tt.Advance(30 * time.Millisecond)
	if app.IsPanelFloatingPeek(PanelPacket) {
		t.Fatal("expected clicking top-right edge of Close [x] button to close floating PanelPacket without resize-strip interception")
	}

	// Reopen and maximize: all 8 resize handles must unmount and dragging corners must not mutate stored pre-max geometry.
	app.OpenPacketAnalyzerWindow(nil)
	fw = app.FindFloatingWindow(PanelPacket)
	if fw == nil {
		t.Fatal("expected reopened floating PanelPacket")
	}
	preW, preH := fw.Width.Peek(), fw.Height.Peek()
	fw.Maximized.Set(true)
	tt.Advance(40 * time.Millisecond)
	if _, ok := tt.Find("Resize floating packet"); ok {
		t.Fatal("expected resize handles to unmount while floating window is maximized")
	}
	tt.Drag(ui.Point{X: 1435, Y: 895}, ui.Point{X: 1200, Y: 700})
	tt.Advance(30 * time.Millisecond)
	if fw.Width.Peek() != preW || fw.Height.Peek() != preH {
		t.Fatalf("expected maximized drag not to mutate stored pre-max dimensions (%.0f, %.0f), got (%.0f, %.0f)", preW, preH, fw.Width.Peek(), fw.Height.Peek())
	}
	app.CloseFloatingPanel(PanelPacket)
	tt.Advance(20 * time.Millisecond)

	// Finding #4: Unified Topology opened directly in "fabric" mode displays fabric tab Title & status-bar Subtitle,
	// updates across language switches, and updates dynamically when switching between "fabric" and "host" modes.
	t1 := app.newBlankTab("Shell One", "local", "local://shell-1", "#10b981", ViewModeVT)
	t1.Kind = TabKindSession
	app.mountTab(t1)
	t2 := app.newBlankTab("Shell Two", "local", "local://shell-2", "#3b82f6", ViewModeVT)
	t2.Kind = TabKindSession
	app.mountTab(t2)

	uTab := app.OpenUnifiedTopologyFabric(TopoScopeAll)
	if uTab == nil {
		t.Fatal("expected OpenUnifiedTopologyFabric to return unified topology tab")
	}
	tt.Advance(40 * time.Millisecond)
	if uTab.Title.Peek() != app.TP("topo.tab_title") {
		t.Fatalf("expected fabric-mode tab title %q, got %q", app.TP("topo.tab_title"), uTab.Title.Peek())
	}
	if uTab.Subtitle.Peek() != app.TP("topo.subtitle") {
		t.Fatalf("expected fabric-mode subtitle %q, got %q", app.TP("topo.subtitle"), uTab.Subtitle.Peek())
	}
	if !tt.HasText(app.TP("topo.tab_title")) || !tt.HasText(app.TP("topo.subtitle")) {
		t.Fatalf("expected rendered GUI to display fabric title %q and status-bar subtitle %q", app.TP("topo.tab_title"), app.TP("topo.subtitle"))
	}

	app.SetLanguage("en")
	tt.Advance(30 * time.Millisecond)
	if uTab.Title.Peek() != app.TP("topo.tab_title") || uTab.Subtitle.Peek() != app.TP("topo.subtitle") {
		t.Fatalf("expected SetLanguage('en') in fabric mode to localize fabric title/subtitle, got title=%q sub=%q", uTab.Title.Peek(), uTab.Subtitle.Peek())
	}
	app.SetLanguage("zh-CN")
	tt.Advance(30 * time.Millisecond)

	if err := tt.Click(app.TP("topo.mode_host")); err != nil {
		t.Fatalf("click host mode switcher failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if uTab.Title.Peek() != app.TP("rtopo.title_local") || uTab.Subtitle.Peek() != app.TP("rtopo.subtitle_local") {
		t.Fatalf("expected switching to host mode to set local host title/subtitle, got title=%q sub=%q", uTab.Title.Peek(), uTab.Subtitle.Peek())
	}

	if err := tt.Click(app.TP("topo.mode_fabric")); err != nil {
		t.Fatalf("click fabric mode switcher failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if uTab.Title.Peek() != app.TP("topo.tab_title") || uTab.Subtitle.Peek() != app.TP("topo.subtitle") {
		t.Fatalf("expected switching back to fabric mode to restore fabric title/subtitle, got title=%q sub=%q", uTab.Title.Peek(), uTab.Subtitle.Peek())
	}

	// Finding #2: Clicking Topology toolbar's "OS Window" button in split-pane or floating view
	// while another terminal tab (t2) is ActiveTabID must detach the Topology tab (uTab), never t2!
	app.SplitRoot.Set(&SplitNode{
		ID:     "sp-disc41-verify",
		Axis:   "horizontal",
		Pct:    ui.NewSignal[float32](50),
		First:  newSplitLeaf(t2.ID),
		Second: newSplitLeaf(uTab.ID),
	})
	app.SetActiveTab(t2.ID)
	app.syncLegacySplitSignals()
	tt.Advance(40 * time.Millisecond)
	if app.ActiveTabID.Peek() != t2.ID {
		t.Fatalf("expected t2 active before clicking Topology toolbar OS Window button, got %q", app.ActiveTabID.Peek())
	}

	if err := tt.Click(app.TP("float.os_win_btn")); err != nil {
		t.Fatalf("click Topology toolbar OS Window button in split view failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.IsTabDetachedOSPeek(uTab.ID) {
		t.Fatal("expected Topology tab uTab to be detached to OS window from split view")
	}
	if app.IsTabDetachedOSPeek(t2.ID) || app.ActiveTabID.Peek() != t2.ID {
		t.Fatalf("expected active terminal tab t2 to remain docked and active in main window, detached=%v active=%q", app.IsTabDetachedOSPeek(t2.ID), app.ActiveTabID.Peek())
	}

	// Also verify floating Topology tab in "host" mode preserves t2 as ActiveTabID when detached to OS window.
	app.ReattachTabFromOSWindow(uTab.ID, false)
	RemoteTopoState(app).ViewMode.Set("host")
	app.syncRemoteTopoTabTitleAndSubtitle()
	app.SetActiveTab(t2.ID)
	tt.Advance(40 * time.Millisecond)
	if !app.IsTabFloatingPeek(uTab.ID) || app.ActiveTabID.Peek() != t2.ID {
		t.Fatalf("expected uTab floating while t2 is active, floating=%v active=%q", app.IsTabFloatingPeek(uTab.ID), app.ActiveTabID.Peek())
	}
	if own := app.findOpenTopologyTabPeek(TabKindRemoteTopo); own == nil || own.ID != uTab.ID {
		t.Fatalf("expected findOpenTopologyTabPeek to return uTab %q, got %+v", uTab.ID, own)
	}
	app.DetachTabToOSWindow(uTab.ID)
	tt.Advance(30 * time.Millisecond)
	if !app.IsTabDetachedOSPeek(uTab.ID) || app.IsTabFloatingPeek(uTab.ID) {
		t.Fatal("expected floating uTab transferred cleanly to OS window")
	}
	if app.ActiveTabID.Peek() != t2.ID {
		t.Fatalf("expected detaching floating uTab not to clobber ActiveTabID t2 (%q), got %q", t2.ID, app.ActiveTabID.Peek())
	}
	app.CloseAllDetachedOSWindows()
}

func TestDisc41Screenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC41_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_DISC41_SHOTS_DIR to render Discussion #41 verification screenshots")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	mgr := wireguard.DefaultManager
	profID := "wg-disc41"
	mgr.UpsertProfile(wireguard.ClientProfileConfig{
		ID:       profID,
		Name:     "wg-disc41",
		Scope:    "app",
		Endpoint: "10.66.66.2:51820",
	})
	defer mgr.RemoveProfile(profID)

	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-disc41-ssh",
			Name: "10.192.168.139",
			URI:  "ssh://kali@10.192.168.139:22?jump_host=wg://wg-disc41",
		},
	})

	app.OpenUnifiedTopologyFabric(TopoScopeAll)
	tt.Advance(120 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "disc41_01_fabric_title_and_subtitle.png")
}

func TestFloatingSnapAllEightZonesAndMainWindowResizeReflow(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// 1. Verify all 8 desktop Aero-Snap zones (Left, Right, Top, Bottom + 4 Corners)
	snapCases := []struct {
		cx, cy float32
		want   FloatingSnapZone
	}{
		{8, 450, SnapLeft},
		{1432, 450, SnapRight},
		{720, 36, SnapTop},
		{720, 880, SnapBottom},
		{8, 50, SnapTopLeft},
		{8, 860, SnapBottomLeft},
		{1432, 50, SnapTopRight},
		{1432, 860, SnapBottomRight},
		{720, 450, SnapNone},
	}
	for _, tc := range snapCases {
		if got := detectFloatingSnapZone(tc.cx, tc.cy, 1440, 900); got != tc.want {
			t.Fatalf("detectFloatingSnapZone(%v, %v) = %q, want %q", tc.cx, tc.cy, got, tc.want)
		}
	}

	// 2. Real GUI Drag to SnapRight inside Main View Arena -> Resize Main Window Larger (1800x1080) & Smaller (1120x720)
	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw == nil {
		t.Fatal("expected floating PanelPacket")
	}
	fw.X.Set(60)
	fw.Y.Set(80)
	fw.Width.Set(680)
	fw.Height.Set(420)
	tt.Advance(40 * time.Millisecond)

	ax, ay, aw, ah := app.FloatingArenaMetricsPeek()
	// Drag titlebar to right edge of Main View arena (SnapRight)
	tt.Drag(ui.Point{X: ax + fw.X.Peek() + 120, Y: ay + fw.Y.Peek() + 14}, ui.Point{X: ax + aw - 6, Y: ay + ah/2})
	tt.Advance(40 * time.Millisecond)
	if fw.SnapZone != SnapRight {
		t.Fatalf("expected SnapRight after dragging titlebar to right edge, got %q", fw.SnapZone)
	}
	wantX, wantY, wantW, wantH, _ := computeFloatingSnapRect(SnapRight, aw, ah)
	if fw.X.Peek() != wantX || fw.Y.Peek() != wantY || fw.Width.Peek() != wantW || fw.Height.Peek() != wantH {
		t.Fatalf("1440x900 SnapRight rect mismatch: got (%v,%v,%v,%v), want (%v,%v,%v,%v)",
			fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), wantX, wantY, wantW, wantH)
	}

	// Enlarge main window to 1800x1080: SnapRight floating window MUST dynamically resize & reposition!
	tt.Resize(1800, 1080)
	tt.Advance(30 * time.Millisecond)
	_, _, aw, ah = app.FloatingArenaMetricsPeek()
	wantX, wantY, wantW, wantH, _ = computeFloatingSnapRect(SnapRight, aw, ah)
	if fw.X.Peek() != wantX || fw.Y.Peek() != wantY || fw.Width.Peek() != wantW || fw.Height.Peek() != wantH {
		t.Fatalf("1800x1080 SnapRight reflow mismatch: got (%v,%v,%v,%v), want (%v,%v,%v,%v)",
			fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), wantX, wantY, wantW, wantH)
	}

	// Shrink main window to 1120x720: SnapRight floating window MUST shrink & shift in lockstep!
	tt.Resize(1120, 720)
	tt.Advance(30 * time.Millisecond)
	_, _, aw, ah = app.FloatingArenaMetricsPeek()
	wantX, wantY, wantW, wantH, _ = computeFloatingSnapRect(SnapRight, aw, ah)
	if fw.X.Peek() != wantX || fw.Y.Peek() != wantY || fw.Width.Peek() != wantW || fw.Height.Peek() != wantH {
		t.Fatalf("1120x720 SnapRight reflow mismatch: got (%v,%v,%v,%v), want (%v,%v,%v,%v)",
			fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), wantX, wantY, wantW, wantH)
	}

	// 3. Drag inner west ("w") border of SnapRight window to custom width: SnapZone stays SnapRight and scales proportionally!
	tt.Resize(1440, 900)
	tt.Advance(30 * time.Millisecond)
	wHandle, ok := tt.Find("Floating panel packet resize w")
	if !ok {
		t.Fatal("expected west resize handle on SnapRight floating window")
	}
	wStart := ui.Point{X: wHandle.X + wHandle.W/2, Y: wHandle.Y + wHandle.H/2}
	tt.Drag(wStart, ui.Point{X: wStart.X + 80, Y: wStart.Y})
	tt.Advance(30 * time.Millisecond)
	if fw.SnapZone != SnapRight || fw.SnapRatioW <= 0 || fw.SnapRatioW >= 0.48 {
		t.Fatalf("expected inner-edge resize to preserve SnapRight with custom SnapRatioW < 0.48, got zone=%q ratioW=%v", fw.SnapZone, fw.SnapRatioW)
	}
	savedRatioW := fw.SnapRatioW
	tt.Resize(1600, 960)
	tt.Advance(30 * time.Millisecond)
	ax, ay, aw, ah = app.FloatingArenaMetricsPeek()
	if absFloat32((fw.X.Peek()+fw.Width.Peek())-(aw-floatingViewportMarginRight)) > 0.5 || fw.Y.Peek() != floatingViewportMarginTop || fw.Height.Peek() != ah-floatingViewportMarginTop-floatingViewportMarginBottom {
		t.Fatalf("expected custom-ratio SnapRight to stay flush right/top/bottom at 1600x960, got (%v,%v,%v,%v) in arena (%v,%v)", fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), aw, ah)
	}
	usableW1600 := aw - floatingViewportMarginLeft - floatingViewportMarginRight - floatingSnapSeamGap
	if absFloat32(fw.Width.Peek()-usableW1600*savedRatioW) > 1.0 {
		t.Fatalf("expected custom-ratio SnapRight width ~%.1f, got %.1f", usableW1600*savedRatioW, fw.Width.Peek())
	}

	// 4. SnapTop + SnapBottom Dual Horizontal Tiling & Synchronous Main-Window Resize Reflow
	// Drag PanelPacket titlebar from right half to Top Center of Main View arena (SnapTop)
	tt.Drag(ui.Point{X: ax + fw.X.Peek() + 120, Y: ay + fw.Y.Peek() + 14}, ui.Point{X: ax + aw/2, Y: ay + 12})
	tt.Advance(40 * time.Millisecond)
	if fw.SnapZone != SnapTop {
		t.Fatalf("expected SnapTop after dragging to top center, got %q", fw.SnapZone)
	}

	uTab := app.OpenUnifiedTopologyFabric(TopoScopeAll)
	ft := app.FloatTab(uTab.ID)
	if ft == nil {
		t.Fatal("expected floating Topology tab")
	}
	ft.X.Set(80)
	ft.Y.Set(180)
	ft.Width.Set(680)
	ft.Height.Set(420)
	tt.Advance(40 * time.Millisecond)
	ax, ay, aw, ah = app.FloatingArenaMetricsPeek()
	// Drag floating Topology tab titlebar to Bottom Center of Main View arena (SnapBottom)
	tt.Drag(ui.Point{X: ax + ft.X.Peek() + 140, Y: ay + ft.Y.Peek() + 14}, ui.Point{X: ax + aw/2, Y: ay + ah - 10})
	tt.Advance(40 * time.Millisecond)
	if ft.SnapZone != SnapBottom {
		t.Fatalf("expected SnapBottom after dragging floating tab to bottom center, got %q", ft.SnapZone)
	}

	tt.Resize(1360, 840)
	tt.Advance(30 * time.Millisecond)
	_, _, aw, ah = app.FloatingArenaMetricsPeek()
	topX, topY, topW, topH, _ := computeFloatingSnapRect(SnapTop, aw, ah)
	botX, botY, botW, botH, _ := computeFloatingSnapRect(SnapBottom, aw, ah)
	if fw.X.Peek() != topX || fw.Y.Peek() != topY || fw.Width.Peek() != topW || fw.Height.Peek() != topH {
		t.Fatalf("1360x840 SnapTop reflow mismatch: got (%v,%v,%v,%v), want (%v,%v,%v,%v)", fw.X.Peek(), fw.Y.Peek(), fw.Width.Peek(), fw.Height.Peek(), topX, topY, topW, topH)
	}
	if ft.X.Peek() != botX || ft.Y.Peek() != botY || ft.Width.Peek() != botW || ft.Height.Peek() != botH {
		t.Fatalf("1360x840 SnapBottom reflow mismatch: got (%v,%v,%v,%v), want (%v,%v,%v,%v)", ft.X.Peek(), ft.Y.Peek(), ft.Width.Peek(), ft.Height.Peek(), botX, botY, botW, botH)
	}
	app.DockFloatingTabBack(uTab.ID)
	tt.Advance(20 * time.Millisecond)

	// 5. Magnetic Right-Edge Pinning (SnapZone == SnapNone): window magnetically flush at right border follows main window resize!
	ax, ay, aw, ah = app.FloatingArenaMetricsPeek()
	// Tear PanelPacket off SnapTop into free-floating middle, then place magnetically flush at right margin (cursor outside 24px Aero-Snap band).
	tt.Drag(ui.Point{X: ax + aw/2, Y: ay + fw.Y.Peek() + 14}, ui.Point{X: ax + 120, Y: ay + 180})
	tt.Advance(30 * time.Millisecond)
	if fw.SnapZone != SnapNone {
		t.Fatalf("expected SnapNone after tearing off SnapTop, got %q", fw.SnapZone)
	}
	fw.Width.Set(480)
	tt.Advance(20 * time.Millisecond)
	curW := fw.Width.Peek()
	targetFlushX := aw - floatingViewportMarginRight - curW
	// Drag cursor so window lands within 14px of right margin while cursor X stays well inside aw-24
	tt.Drag(ui.Point{X: ax + fw.X.Peek() + 120, Y: ay + fw.Y.Peek() + 14}, ui.Point{X: ax + targetFlushX + 120, Y: ay + 180})
	tt.Advance(30 * time.Millisecond)
	if fw.SnapZone != SnapNone || (fw.EdgePinMask&edgePinRight) == 0 {
		t.Fatalf("expected magnetic right-edge pin (SnapNone + edgePinRight), got zone=%q mask=%d x=%v w=%v", fw.SnapZone, fw.EdgePinMask, fw.X.Peek(), fw.Width.Peek())
	}
	tt.Resize(1640, 920)
	tt.Advance(30 * time.Millisecond)
	_, _, aw, _ = app.FloatingArenaMetricsPeek()
	if absFloat32((fw.X.Peek()+fw.Width.Peek())-(aw-floatingViewportMarginRight)) > 0.5 {
		t.Fatalf("expected magnetically right-pinned window to follow right edge at 1640x920, got x=%v w=%v (right=%v vs aw=%v)", fw.X.Peek(), fw.Width.Peek(), fw.X.Peek()+fw.Width.Peek(), aw)
	}

	// 6. Audit Bug #2 Regression: MovePanelToZone(ZoneHidden) removes Z-order key cleanly so reopening binds fresh controller.
	app.MovePanelToZone(PanelPacket, ZoneHidden)
	tt.Advance(20 * time.Millisecond)
	for _, zk := range app.FloatingZOrder.Peek() {
		if zk == "panel:packet" {
			t.Fatal("expected MovePanelToZone(PanelPacket, ZoneHidden) to remove 'panel:packet' from FloatingZOrder")
		}
	}
	app.OpenPacketAnalyzerWindow(nil)
	tt.Advance(30 * time.Millisecond)
	fw2 := app.FindFloatingWindow(PanelPacket)
	if fw2 == nil {
		t.Fatal("expected reopened floating PanelPacket")
	}
	fw2.X.Set(80)
	fw2.Y.Set(90)
	fw2.Width.Set(640)
	tt.Advance(30 * time.Millisecond)
	ax, _, _, _ = app.FloatingArenaMetricsPeek()
	closeBtnRect, ok := tt.Find("Close floating packet")
	if !ok || closeBtnRect.X > ax+740 {
		t.Fatalf("expected DOM Close button to track fresh fw2 at arena X=80..720 (win X=%v..%v), got ok=%v rect=%+v", ax+80, ax+720, ok, closeBtnRect)
	}
}

func TestFloatingResizeReflowScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_REFLOW_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_REFLOW_SHOTS_DIR to render main-window resize reflow verification screenshots")
	}
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1200, 760)
	app.SetLanguage("zh-CN")

	app.OpenUnifiedTopologyFabric(TopoScopeAll)
	app.OpenPacketAnalyzerWindow(nil)
	fw := app.FindFloatingWindow(PanelPacket)
	if fw != nil {
		fw.X.Set(200)
		fw.Y.Set(120)
	}
	tt.Advance(60 * time.Millisecond)

	// Snap Packet Analyzer to Right Half at 1200x760 via real pointer drag
	tt.Drag(ui.Point{X: 320, Y: 135}, ui.Point{X: 1192, Y: 380})
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "reflow_01_right_snap_1200x760.png")

	// Resize Main Window up to 1680x1020 -> Right-snapped Packet Analyzer must expand smoothly with Main Window!
	tt.Resize(1680, 1020)
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "reflow_02_right_snap_after_main_resize_1680x1020.png")

	// Snap Packet Analyzer to Top Half + Floating Shell Tab to Bottom Half at 1440x900
	tt.Resize(1440, 900)
	tt.Advance(40 * time.Millisecond)
	tt.Drag(ui.Point{X: fw.X.Peek() + 140, Y: fw.Y.Peek() + 14}, ui.Point{X: 720, Y: 36})
	tt.Advance(60 * time.Millisecond)

	shTab := app.newBlankTab("Ops Shell (10.192.168.139)", "ssh://kali@10.192.168.139:22", "ssh://kali@10.192.168.139:22", "#10b981", ViewModeVT)
	shTab.Kind = TabKindSession
	app.mountTab(shTab)
	ft := app.FloatTab(shTab.ID)
	if ft != nil {
		ft.X.Set(200)
		ft.Y.Set(220)
	}
	tt.Advance(60 * time.Millisecond)
	tt.Drag(ui.Point{X: 340, Y: 235}, ui.Point{X: 720, Y: 882})
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "reflow_03_top_bottom_dual_snap_1440x900.png")
}
