// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"os"
	"strings"
	"testing"
	"time"

	"myterm/pkg/netdiag"
	"myterm/pkg/nettopo"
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
	st.ZoomPercent.Set(70)

	tree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all"})
	var gwNode *nettopo.TreeNode
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindGateway && n.GatewayIP == "203.0.113.1" {
			gwNode = n
			break
		}
	}
	if gwNode != nil {
		st.SelectedNodeID.Set(gwNode.ID)
	}
	st.bump()
	tt.Advance(90 * time.Millisecond)

	// 1. Main view (zh-CN): 4-level topology + Gateway Inspector
	saveDisc30Shot(t, tt, shotDir, "01_rtopo_main_zh.png")

	// 2. Bottom Capture Analyzer Drawer open (en): dissected packets + Hex view
	app.SetLanguage("en")
	pkts := buildSampleDissectedPackets()
	st.Packets.Set(pkts)
	st.SelectedPacketSeq.Set(1)
	st.TotalCaptureBytes.Set(933)
	st.Capturing.Set(true)
	st.DrawerOpen.Set(true)
	st.bump()
	tt.Advance(90 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "02_rtopo_drawer_en.png")

	// 3. Elevation Modal (zh-CN): sudo vs setcap + SSH loopback guard command preview
	app.SetLanguage("zh-CN")
	st.DrawerOpen.Set(false)
	st.Capturing.Set(false)
	if gwNode != nil {
		app.TriggerRemoteTopoCaptureForNode(gwNode)
	}
	tt.Advance(90 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "03_rtopo_elevate_zh.png")
	st.ElevModalOpen.Set(false)

	// 4. Unsupported Diagnostic Modal (en): missing tcpdump on Alpine
	app.SetLanguage("en")
	unsupSnap := nettopo.BuildSampleSnapshot()
	unsupSnap.Capture.Mode = nettopo.CaptureModeUnsupportedNoTool
	unsupSnap.Capture.TcpdumpPath = ""
	unsupSnap.Capture.TcpdumpVersion = ""
	unsupSnap.Capture.DistroID = "alpine"
	unsupSnap.Capture.InstallHint = "apk add tcpdump"
	st.Snapshot.Set(&unsupSnap)
	if gwNode != nil {
		app.TriggerRemoteTopoCaptureForNode(gwNode)
	}
	tt.Advance(90 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "04_rtopo_unsupported_en.png")
	st.UnsupModalOpen.Set(false)

	// 5. Focus Listening Ports Only (zh-CN): dashed amber LISTEN nodes & edges
	app.SetLanguage("zh-CN")
	st.Snapshot.Set(&snap)
	st.FocusListenOnly.Set(true)
	st.bump()
	tt.Advance(90 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "05_rtopo_focus_listen_zh.png")
}
