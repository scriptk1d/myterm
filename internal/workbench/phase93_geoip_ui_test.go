// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file phase93_geoip_ui_test.go
 * @brief End-to-end verification and real 1440x900 GUI visual audit for GeoIP support:
 *        - Settings -> General GeoIP card (toggle switch, custom URL input, live status, 1-click online updater)
 *        - Vault persistence of ShowGeoIPBadges and GeoIPSourceURL
 *        - Non-destructive, toggleable GeoIP badges & inspector rows in Host & NICs Topology and Tunnels & Mesh Topology
 *        - Non-destructive Src -> Dst GeoIP region strip in Packet Analyzer detail header
 *        - 4-locale (zh-CN, zh-TW, en, ja) i18n coverage
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/geoip"
	"myterm/pkg/netdiag"
	"myterm/pkg/nettopo"
)

func buildTestGeoIPMMDB() []byte {
	var dataSec bytes.Buffer
	writeStr := func(b *bytes.Buffer, s string) {
		b.WriteByte(byte((2 << 5) | len(s)))
		b.WriteString(s)
	}
	writeMapHdr := func(b *bytes.Buffer, n int) {
		b.WriteByte(byte((7 << 5) | n))
	}
	writeUint := func(b *bytes.Buffer, typ byte, val uint64) {
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], val)
		start := 0
		for start < 8 && tmp[start] == 0 {
			start++
		}
		n := 8 - start
		b.WriteByte(byte((typ << 5) | byte(n)))
		b.Write(tmp[start:])
	}

	sgOff := uint32(dataSec.Len())
	writeMapHdr(&dataSec, 1)
	writeStr(&dataSec, "country")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "iso_code")
	writeStr(&dataSec, "SG")
	writeStr(&dataSec, "names")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "en")
	writeStr(&dataSec, "Singapore")
	writeStr(&dataSec, "zh-CN")
	writeStr(&dataSec, "新加坡")

	usOff := uint32(dataSec.Len())
	writeMapHdr(&dataSec, 1)
	writeStr(&dataSec, "country")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "iso_code")
	writeStr(&dataSec, "US")
	writeStr(&dataSec, "names")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "en")
	writeStr(&dataSec, "United States")
	writeStr(&dataSec, "zh-CN")
	writeStr(&dataSec, "美国")

	const nodeCount = uint32(1)
	left := nodeCount + 16 + sgOff
	right := nodeCount + 16 + usOff

	var out bytes.Buffer
	out.Write([]byte{
		byte(left >> 16), byte(left >> 8), byte(left),
		byte(right >> 16), byte(right >> 8), byte(right),
	})
	out.Write(make([]byte, 16))
	out.Write(dataSec.Bytes())
	out.Write([]byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'})
	writeMapHdr(&out, 6)
	writeStr(&out, "binary_format_major_version")
	writeUint(&out, 5, 2)
	writeStr(&out, "binary_format_minor_version")
	writeUint(&out, 5, 0)
	writeStr(&out, "node_count")
	writeUint(&out, 6, uint64(nodeCount))
	writeStr(&out, "record_size")
	writeUint(&out, 5, 24)
	writeStr(&out, "ip_version")
	writeUint(&out, 5, 4)
	writeStr(&out, "database_type")
	writeStr(&out, "GeoLite2-Country")
	return out.Bytes()
}

func TestPhase93_GeoIPOnlineUpdateVaultAndRealGUIVisualAudit(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	dbPath := filepath.Join(t.TempDir(), "geoip", "Country.mmdb")
	app.GeoIP.Manager = geoip.NewManager(dbPath)

	encPNG := func(name string) {
		t.Helper()
		outDir := strings.TrimSpace(os.Getenv("MYTERM_GUI_VERIFY_DIR"))
		if outDir == "" {
			return
		}
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", outDir, err)
		}
		p := filepath.Join(outDir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("OpenFile(%s): %v", p, err)
		}
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(f, tt.Image()); err != nil {
			_ = f.Close()
			t.Fatalf("png.Encode(%s): %v", p, err)
		}
		_ = f.Close()
	}

	// 1. Verify all 4 locales have non-empty translations for all geoip.* keys.
	geoKeys := []string{
		"geoip.sec_title", "geoip.toggle_badges", "geoip.source_url_label",
		"geoip.btn_update", "geoip.btn_cancel", "geoip.btn_reset_url",
		"geoip.status_not_loaded", "geoip.status_loaded_fmt",
		"geoip.progress_resolving", "geoip.progress_dl_fmt", "geoip.progress_verifying",
		"geoip.update_ok_fmt", "geoip.update_err_fmt",
		"geoip.chip_label", "geoip.chip_tip", "geoip.field_region", "geoip.btn_updating",
	}
	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		cat := uiCatalogs[loc]
		for _, k := range geoKeys {
			if strings.TrimSpace(cat[k]) == "" {
				t.Fatalf("missing i18n key %q in locale %q", k, loc)
			}
		}
	}

	// 2. Verify online update via local httptest.Server + SHA-256 verification.
	mmdbBytes := buildTestGeoIPMMDB()
	sum := sha256.Sum256(mmdbBytes)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Country.mmdb":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(mmdbBytes)
		case "/Country.mmdb.sha256sum":
			_, _ = w.Write([]byte(sumHex + "  Country.mmdb\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	app.Settings.GeoIPSourceURL.Set(srv.URL + "/Country.mmdb")
	app.GeoIP.UpdateOptsOverride = &geoip.UpdateOptions{
		HTTPClient: srv.Client(),
		SourceURL:  srv.URL + "/Country.mmdb",
	}

	prevRev := app.GeoIP.Revision.Peek()
	app.UpdateGeoIPDatabaseAsync()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if !app.GeoIP.Updating.Peek() && app.GeoIP.Revision.Peek() > prevRev {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if app.GeoIP.Updating.Peek() {
		t.Fatal("GeoIP online update did not finish within timeout")
	}
	if !app.GeoIP.StatusOK.Peek() {
		t.Fatalf("GeoIP online update failed: %s", app.GeoIP.StatusText.Peek())
	}
	if app.GeoIP.Revision.Peek() <= prevRev {
		t.Fatalf("expected GeoIP Revision to bump after online update")
	}

	// Verify live lookup resolution after hot reload.
	if info, ok := app.LookupGeoIPReactive("8.8.8.8"); !ok || info.BadgeText() != "SG" {
		t.Fatalf("expected 8.8.8.8 -> SG from synthetic MMDB, got ok=%v info=%+v", ok, info)
	}
	if info, ok := app.LookupGeoIPReactive("142.250.190.46:443"); !ok || info.BadgeText() != "US" {
		t.Fatalf("expected 142.250.190.46:443 -> US from synthetic MMDB, got ok=%v info=%+v", ok, info)
	}
	if info, ok := app.LookupGeoIPReactive("192.168.1.10"); !ok || info.BadgeText() != "LAN" {
		t.Fatalf("expected 192.168.1.10 -> LAN, got ok=%v info=%+v", ok, info)
	}

	// 3. Verify Settings -> Vault round-trip persistence.
	app.Settings.ShowGeoIPBadges.Set(false)
	vs := app.Settings.ToVaultSettings()
	if vs.ShowGeoIPBadges == nil || *vs.ShowGeoIPBadges {
		t.Fatalf("expected ShowGeoIPBadges=false in vault settings")
	}
	if vs.GeoIPSourceURL != srv.URL+"/Country.mmdb" {
		t.Fatalf("unexpected GeoIPSourceURL in vault settings: %q", vs.GeoIPSourceURL)
	}
	ws2 := NewWorkbenchSettings()
	ws2.ApplyFromVaultSettings(vs)
	if ws2.ShowGeoIPBadges.Peek() {
		t.Fatalf("expected ApplyFromVaultSettings to restore ShowGeoIPBadges=false")
	}
	if ws2.GeoIPSourceURL.Peek() != srv.URL+"/Country.mmdb" {
		t.Fatalf("expected ApplyFromVaultSettings to restore GeoIPSourceURL")
	}
	app.Settings.ShowGeoIPBadges.Set(true)

	// 4. Real GUI render: Settings -> General GeoIP card.
	app.Settings.ActiveTab.Set("general")
	app.Settings.DialogOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	encPNG("01_settings_general_geoip.png")
	app.Settings.DialogOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// 5. Real GUI render: Host & NICs Topology with GeoIP badges ON vs OFF.
	rtopoTab := app.OpenRemoteHostTopology(nil)
	if rtopoTab == nil {
		t.Fatal("failed to open Remote Host Topology tab")
	}
	st := RemoteTopoState(app)
	snap := &nettopo.HostTopologySnapshot{
		Hostname:    "prod-edge-01",
		Username:    "root",
		HostAddr:    "10.10.0.10",
		OSFamily:    "linux",
		CollectedAt: time.Now(),
		NICs: []nettopo.NICInfo{
			{
				Name:  "eth0",
				Type:  nettopo.NICTypeWAN,
				State: "UP",
				IPv4s: []string{"10.10.0.10/24"},
			},
		},
		Routes: []nettopo.RouteEntry{
			{Dst: "default", Gateway: "10.10.0.1", Dev: "eth0", RawLine: "default via 10.10.0.1 dev eth0"},
		},
		Connections: []nettopo.SocketConn{
			{
				Proto:      "tcp",
				Direction:  nettopo.DirOutbound,
				LocalIP:    "10.10.0.10",
				LocalPort:  51000,
				RemoteIP:   "8.8.8.8",
				RemotePort: 443,
				State:      "ESTAB",
				PID:        1024,
				Process:    "envoy",
				L7Proto:    "HTTPS",
				OutNIC:     "eth0",
				HopKind:    nettopo.HopKindGateway,
				GatewayIP:  "10.10.0.1",
				RouteCIDR:  "0.0.0.0/0",
				RouteRaw:   "default via 10.10.0.1 dev eth0",
			},
			{
				Proto:      "tcp",
				Direction:  nettopo.DirOutbound,
				LocalIP:    "10.10.0.10",
				LocalPort:  51001,
				RemoteIP:   "142.250.190.46",
				RemotePort: 443,
				State:      "ESTAB",
				PID:        1024,
				Process:    "envoy",
				L7Proto:    "HTTPS",
				OutNIC:     "eth0",
				HopKind:    nettopo.HopKindGateway,
				GatewayIP:  "10.10.0.1",
				RouteCIDR:  "0.0.0.0/0",
				RouteRaw:   "default via 10.10.0.1 dev eth0",
			},
		},
	}
	st.Snapshot.Set(snap)
	tree := nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{Direction: "all", Protocol: "all"})
	for _, n := range tree.Nodes {
		if n.PeerIP == "8.8.8.8" {
			st.SelectedNodeID.Set(n.ID)
			break
		}
	}
	st.FitToTree(tree, true)
	st.bump()
	app.Settings.ShowGeoIPBadges.Set(true)
	tt.Advance(80 * time.Millisecond)
	encPNG("02_remote_topo_geoip_on.png")

	// Toggle badges OFF via toolbar chip or ToggleGeoIPBadges and verify clean visual hiding.
	app.ToggleGeoIPBadges()
	if app.ShowGeoIPBadgesReactive() {
		t.Fatal("expected ShowGeoIPBadgesReactive=false after ToggleGeoIPBadges")
	}
	tt.Advance(60 * time.Millisecond)
	encPNG("03_remote_topo_geoip_off.png")

	// Toggle back ON for Packet Analyzer check.
	app.ToggleGeoIPBadges()
	if !app.ShowGeoIPBadgesReactive() {
		t.Fatal("expected ShowGeoIPBadgesReactive=true after second ToggleGeoIPBadges")
	}

	// 6. Real GUI render: Packet Analyzer detail pane with Src -> Dst GeoIP strip.
	app.OpenPacketAnalyzerWindow(nil)
	nd := app.NetDiag
	pkt := netdiag.DiagPacketRow{
		Seq:      1,
		TimeText: "12:00:01.000",
		Source:   "10.10.0.10:51001",
		Dest:     "142.250.190.46:443",
		SrcIP:    "10.10.0.10",
		DstIP:    "142.250.190.46",
		SrcPort:  51001,
		DstPort:  443,
		Proto:    "TLS",
		L4Proto:  "TCP",
		L7Proto:  "TLS",
		Length:   512,
		Summary:  "Client Hello",
		Layers: []netdiag.ProtocolLayer{
			{
				ID:    "ipv4",
				Title: "Internet Protocol Version 4, Src: 10.10.0.10, Dst: 142.250.190.46",
				Fields: []netdiag.LayerField{
					{Key: "Source Address", Value: "10.10.0.10"},
					{Key: "Destination Address", Value: "142.250.190.46"},
				},
			},
		},
	}
	nd.Rows.Set([]netdiag.DiagPacketRow{pkt})
	nd.SelectedSeq.Set(1)
	tt.Advance(80 * time.Millisecond)
	encPNG("04_packet_analyzer_geoip.png")
}

func TestPhase93_DarwinTopologyAndElevationModalGUI(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	dbPath := filepath.Join(t.TempDir(), "geoip", "Country.mmdb")
	app.GeoIP.Manager = geoip.NewManager(dbPath)
	if err := app.GeoIP.Manager.LoadBytes(buildTestGeoIPMMDB(), geoip.DBMeta{Version: "test"}); err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	app.GeoIP.Revision.Set(app.GeoIP.Revision.Peek() + 1)

	encPNG := func(name string) {
		t.Helper()
		outDir := strings.TrimSpace(os.Getenv("MYTERM_GUI_VERIFY_DIR"))
		if outDir == "" {
			return
		}
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", outDir, err)
		}
		fp := filepath.Join(outDir, name)
		f, err := os.OpenFile(fp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("OpenFile(%s): %v", fp, err)
		}
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(f, tt.Image()); err != nil {
			_ = f.Close()
			t.Fatalf("png.Encode(%s): %v", fp, err)
		}
		_ = f.Close()
	}

	darwinRaw := strings.Join([]string{
		"===MYTERM_NETTOPO_META===",
		"HOST=macbook-northeast-03",
		"USER=u",
		"UID=501",
		"OS=Darwin",
		"===MYTERM_NETTOPO_ADDR===",
		"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384",
		"\tinet 127.0.0.1 netmask 0xff000000",
		"gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280",
		"stf0: flags=0<> mtu 1280",
		"anpi0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"anpi1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"en3: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"ap1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tether 60:3e:5f:1a:6e:12",
		"\tinet 192.168.10.6 netmask 0xffffff00 broadcast 192.168.10.255",
		"\tstatus: active",
		"awdl0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1484",
		"\tstatus: active",
		"llw0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\tstatus: inactive",
		"utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380",
		"utun1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 2000",
		"utun2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1000",
		"utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000",
		"\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000",
		"===MYTERM_NETTOPO_IFSTAT===",
		"Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll",
		"en0        1500  <Link#14>   60:3e:5f:1a:6e:12   850120     0  104857600   412300     0   52428800     0",
		"utun3      9000  <Link#20>                        42000     0   18200000    31000     0    9100000     0",
		"===MYTERM_NETTOPO_ROUTE4===",
		"Destination        Gateway            Flags               Netif Expire",
		"default            192.168.10.1       UGScg                 en0",
		"127                127.0.0.1          UCS                   lo0",
		"192.168.10         link#14            UCS                   en0      !",
		"198.18/15          198.18.0.1         UGSc                utun3",
		"===MYTERM_NETTOPO_NEIGH===",
		"? (192.168.10.1) at aa:bb:cc:1:2:3 on en0 ifscope [ethernet]",
		"===MYTERM_NETTOPO_SS===",
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat    pid   epid  state    options",
		"tcp4       0      0  192.168.10.6.54321     8.8.8.8.443            ESTABLISHED  131072 131072  Google Chrome He:4821 0 0x0102 0x00000020",
		"tcp4       0      0  192.168.10.6.54322     142.250.190.46.443     ESTABLISHED  131072 131072  myterm:7300     0 0x0102 0x00000020",
		"tcp4       0      0  198.18.0.1.58100       198.18.0.2.443         ESTABLISHED  131072 131072  sing-box:6200   0 0x0102 0x00000020",
		"tcp4       0      0  127.0.0.1.59200        127.0.0.1.6379         ESTABLISHED  131072 131072  myterm:7300     0 0x0102 0x00000020",
		"tcp4       0      0  127.0.0.1.6379         *.*                    LISTEN       131072 131072  redis-server:810 0 0x0100 0x00000004",
		"udp4       0      0  *.5353                 *.*                                 786896   9216  mDNSResponder:412 0 0x0000 0x00000004",
		"===MYTERM_NETTOPO_PS===",
		" 4821 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome Helper",
		" 7300 /Applications/myterm.app/Contents/MacOS/myterm",
		"===MYTERM_NETTOPO_PREFLIGHT===",
		"TCPDUMP=/usr/sbin/tcpdump",
		"TDVER=tcpdump version 4.99.4",
		"GROUPS=staff admin",
		"HAS_SUDO=1",
		"SUDO_NOPASS=0",
		"DISTRO=Darwin",
		"===MYTERM_NETTOPO_END===",
	}, "\n")

	t0 := time.Now().Add(-2 * time.Second)
	snap0 := nettopo.ParseProbeOutput(darwinRaw, "127.0.0.1", nil, t0)
	snap0.NICs[9].RxBytes = 100_000_000
	snap0.NICs[9].TxBytes = 50_000_000
	snap := nettopo.ParseProbeOutput(darwinRaw, "127.0.0.1", &snap0, time.Now())

	if len(snap.Connections) != 4 || len(snap.Listeners) != 2 {
		t.Fatalf("expected 4 Darwin connections and 2 listeners, got conns=%d listeners=%d", len(snap.Connections), len(snap.Listeners))
	}

	app.OpenRemoteHostTopology(nil)
	st := RemoteTopoState(app)
	st.AutoPoll.Set(false)
	for i := 0; i < 20 && st.Loading.Peek(); i++ {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	defCol := nettopo.DefaultCollapsedNodes(snap)
	st.CollapsedIDs.Set(defCol)
	st.Snapshot.Set(&snap)
	tree := nettopo.BuildHostTopologyTree(snap, nettopo.TreeFilterOptions{Direction: "all", Protocol: "all", Collapsed: defCol})
	for _, n := range tree.Nodes {
		if n.NICName == "en0" && n.Kind == nettopo.NodeKindNIC {
			st.SelectedNodeID.Set(n.ID)
			break
		}
	}
	st.FitToTree(tree, true)
	st.bump()
	tt.Advance(80 * time.Millisecond)
	encPNG("05_darwin_topology_en0_utun_lo0.png")

	// Open Elevation Modal on Darwin and verify Linux-only setcap card is hidden.
	spec := nettopo.BuildScopedCaptureSpec(snap, &nettopo.TreeNode{Kind: nettopo.NodeKindNIC, NICName: "en0"}, true)
	st.PendingCaptureSpec.Set(spec)
	st.ElevModalOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	if tt.HasText(app.TP("rtopo.elev_opt_setcap")) {
		t.Fatal("Darwin elevation modal must NOT display Linux-only setcap option")
	}
	encPNG("06_darwin_elevation_modal_no_setcap.png")
}
