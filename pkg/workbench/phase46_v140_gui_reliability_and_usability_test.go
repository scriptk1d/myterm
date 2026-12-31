/**
 * @file phase46_v140_gui_reliability_and_usability_test.go
 * @brief Live graphical UI reliability, clickability, layout bounds, and ergonomics audit suite for `myterm v1.43.0`.
 *        Exercises every major workbench view, modal, toolbar, and split pane at 1440x880 (plus narrow 192px sidebar
 *        stress testing) in both English (`en-US`) and Simplified Chinese (`zh-CN`), and exports real framebuffer PNG
 *        screenshots when `MYTERM_MANUAL_SHOTS_DIR` is set.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"slices"
	"strings"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/netdiag"
	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
)

func exportManualShot(t *testing.T, tt *ui.Tester, shotsDir, fileName string) {
	t.Helper()
	img := tt.Image()
	if img == nil {
		t.Fatalf("Tester.Image() returned nil for %s", fileName)
	}
	b := img.Bounds()
	if b.Dx() < 1200 || b.Dy() < 700 {
		t.Fatalf("unexpected rendered framebuffer size %dx%d for %s", b.Dx(), b.Dy(), fileName)
	}
	if shotsDir == "" {
		return
	}
	if err := os.MkdirAll(shotsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", shotsDir, err)
	}
	outPath := filepath.Join(shotsDir, fileName)
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("Create(%s): %v", outPath, err)
	}
	defer f.Close()
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(f, img); err != nil {
		t.Fatalf("png.Encode(%s): %v", outPath, err)
	}
	t.Logf("Exported live GUI screenshot -> %s (%dx%d)", outPath, b.Dx(), b.Dy())
}

// makeRealisticDesktopPreviewFrame renders a clean synthetic 960x540 remote workstation desktop with a taskbar
// and an elevated Task Manager window outline so the MyDesk viewer canvas looks realistic in automated GUI tests.
func makeRealisticDesktopPreviewFrame(w, h int) func() (*image.RGBA, []byte, int, int, error) {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r := uint8(18 + (x*22)/max(1, w))
			g := uint8(46 + (y*48)/max(1, h))
			b := uint8(96 + (y*68)/max(1, h))
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	fillRect := func(x0, y0, x1, y1 int, c color.RGBA) {
		for yy := max(0, y0); yy < min(h, y1); yy++ {
			for xx := max(0, x0); xx < min(w, x1); xx++ {
				img.SetRGBA(xx, yy, c)
			}
		}
	}
	fillRect(0, h-34, w, h, color.RGBA{R: 15, G: 23, B: 42, A: 255})
	fillRect(14, h-26, 36, h-8, color.RGBA{R: 56, G: 189, B: 248, A: 255})
	fillRect(46, h-26, 68, h-8, color.RGBA{R: 168, G: 85, B: 247, A: 255})
	fillRect(78, h-26, 100, h-8, color.RGBA{R: 34, G: 197, B: 94, A: 255})

	for idx := 0; idx < 3; idx++ {
		iy := 28 + idx*66
		fillRect(26, iy, 62, iy+28, color.RGBA{R: 245, G: 158, B: 11, A: 255})
		fillRect(26, iy-5, 44, iy, color.RGBA{R: 251, G: 191, B: 36, A: 255})
	}

	wx0, wy0, wx1, wy1 := 180, 56, w-120, h-76
	fillRect(wx0, wy0, wx1, wy1, color.RGBA{R: 24, G: 29, B: 43, A: 255})
	fillRect(wx0, wy0, wx1, wy0+28, color.RGBA{R: 39, G: 48, B: 71, A: 255})
	fillRect(wx1-28, wy0+6, wx1-10, wy0+22, color.RGBA{R: 239, G: 68, B: 68, A: 255})
	for col := 0; col < 14; col++ {
		bx := wx0 + 30 + col*34
		barH := 38 + ((col * 29) % 110)
		fillRect(bx, wy1-36-barH, bx+22, wy1-36, color.RGBA{R: 56, G: 189, B: 248, A: 255})
	}

	return func() (*image.RGBA, []byte, int, int, error) {
		cp := image.NewRGBA(img.Bounds())
		copy(cp.Pix, img.Pix)
		return cp, nil, w, h, nil
	}
}

func buildSampleEthernetTCPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload string) []byte {
	pay := []byte(payload)
	ipLen := 20 + 20 + len(pay)
	buf := make([]byte, 14+ipLen)
	copy(buf[0:6], []byte{0x00, 0x16, 0x3e, 0x44, 0x55, 0x66})
	copy(buf[6:12], []byte{0x52, 0x54, 0x00, 0x12, 0x34, 0x56})
	binary.BigEndian.PutUint16(buf[12:14], 0x0800)
	ip := buf[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 0x10203040)
	binary.BigEndian.PutUint32(tcp[8:12], 0x50607080)
	tcp[12] = 5 << 4
	tcp[13] = 0x18
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(tcp[20:], pay)
	return buf
}

func TestPhase46LiveGUIReliabilityUsabilityAndManualWalkthrough(t *testing.T) {
	shotsDir := os.Getenv("MYTERM_MANUAL_SHOTS_DIR")
	lang := os.Getenv("MYTERM_MANUAL_LANG")
	if lang == "" {
		lang = "en-US"
	}

	remoteRoot := filepath.Join(t.TempDir(), "prod-edge-srv")
	if shotsDir != "" {
		cleanRoot := filepath.Join(os.TempDir(), "srv", "edge")
		_ = os.RemoveAll(cleanRoot)
		if err := os.MkdirAll(cleanRoot, 0o755); err == nil {
			remoteRoot = cleanRoot
			t.Cleanup(func() { _ = os.RemoveAll(cleanRoot) })
		}
	}
	_ = os.MkdirAll(remoteRoot, 0o755)
	for _, d := range []string{"configs", "logs", "systemd", "releases"} {
		_ = os.MkdirAll(filepath.Join(remoteRoot, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(remoteRoot, "afdx_end_system.bit"), make([]byte, 48*1024), 0o644)
	_ = os.WriteFile(filepath.Join(remoteRoot, "nginx_gateway.conf"), []byte("worker_processes auto;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(remoteRoot, "deploy_bundle_v140.tar.gz"), make([]byte, 128*1024), 0o644)

	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage(lang)
	if lang == "en-US" && app.IsSnippetBilingualEnabled() {
		app.ToggleSnippetBilingualMode()
	}
	if app.HTTPFileShareUI != nil {
		app.HTTPFileShareUI.RootDir.Set("/srv/edge/releases")
	}
	if app.Settings != nil {
		app.Settings.DefaultLogDir.Set("/var/log/myterm")
	}
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(286)
	app.RightSidebarWidth.Set(346)

	// -------------------------------------------------------------------------
	// SCENE 01: Main Workbench Overview (SSH Terminal + SFTP Filer + QuickBar + Tree NIC Host Monitor + Containers)
	// -------------------------------------------------------------------------
	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	sshTab := app.OpenProtocolSessionAsync("Prod-Edge-Node (10.24.8.15)", uri, "#38bdf8", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH session connected & Filer bound", func() bool {
		return !sshTab.Connecting.Peek() && !sshTab.Disconnected.Peek() && app.IsRemoteFiler()
	})
	app.SetTabTargetOS(sshTab, "linux")
	app.FilerDir.Set(remoteRoot)
	app.RefreshFiler(remoteRoot)
	waitUntilCondition(t, tt, 3*time.Second, "Filer entries populated", func() bool {
		return len(app.FilerItems.Peek()) >= 4
	})

	if sshTab.Term != nil {
		sshTab.Term.Feed([]byte(
			"\x1b[1;32mops@prod-edge-node\x1b[0m:\x1b[1;34m/srv/edge\x1b[0m$ uname -srm && uptime\r\n" +
				"Linux 6.8.0-49-generic x86_64\r\n" +
				" 12:42:10 up 48 days,  6:14,  2 users,  load average: 0.42, 0.38, 0.31\r\n" +
				"\x1b[1;32mops@prod-edge-node\x1b[0m:\x1b[1;34m/srv/edge\x1b[0m$ ip -br -c addr show\r\n" +
				"lo               UNKNOWN        127.0.0.1/8 ::1/128\r\n" +
				"\x1b[1;36meth0             UP             10.24.8.15/24 fe80::216:3eff:fe44:5566/64\x1b[0m\r\n" +
				"\x1b[1;33mbr-prod0         UP             172.18.0.1/16\x1b[0m\r\n" +
				"\x1b[1;32mops@prod-edge-node\x1b[0m:\x1b[1;34m/srv/edge\x1b[0m$ ls -lh\r\n" +
				"total 180K\r\n" +
				"-rw-r--r-- 1 ops ops  48K Dec 22 12:30 afdx_end_system.bit\r\n" +
				"-rw-r--r-- 1 ops ops 128K Dec 22 12:35 deploy_bundle_v140.tar.gz\r\n" +
				"-rw-r--r-- 1 ops ops   23 Dec 22 12:18 nginx_gateway.conf\r\n" +
				"\x1b[1;32mops@prod-edge-node\x1b[0m:\x1b[1;34m/srv/edge\x1b[0m$ ",
		))
	}

	sshTab.HostInfo.Set(HostTelemetrySnapshot{
		TargetLabel:    "Prod-Edge-Node (10.24.8.15)",
		IsRemoteSSH:    true,
		Hostname:       "prod-edge-node",
		OSRelease:      "Ubuntu 24.04.1 LTS",
		KernelArch:     "Linux 6.8.0-49-generic x86_64",
		UptimeText:     "48d 6h 14m",
		CPUCores:       16,
		LoadAvg:        "0.42 / 0.38 / 0.31",
		CPUUsagePct:    28.4,
		HasCPUPct:      true,
		MemTotalBytes:  16 * 1024 * 1024 * 1024,
		MemUsedBytes:   6442450944,
		MemAvailBytes:  9557549056,
		MemUsedPct:     37.5,
		SwapTotalBytes: 4 * 1024 * 1024 * 1024,
		SwapUsedBytes:  128 * 1024 * 1024,
		SwapUsedPct:    3.1,
		HasEthtool:     true,
		ProbeRTTMs:     4,
		UpdatedAt:      "12:42:10",
		Disks: []HostDiskInfo{
			{Filesystem: "/dev/nvme0n1p2", Mount: "/", TotalBytes: 500 * 1024 * 1024 * 1024, UsedBytes: 182 * 1024 * 1024 * 1024, AvailBytes: 318 * 1024 * 1024 * 1024, UsedPct: 36.4},
			{Filesystem: "/dev/nvme1n1p1", Mount: "/data", TotalBytes: 2000 * 1024 * 1024 * 1024, UsedBytes: 840 * 1024 * 1024 * 1024, AvailBytes: 1160 * 1024 * 1024 * 1024, UsedPct: 42.0},
		},
		Nets: []HostNetInterface{
			{Name: "eth0", Kind: "physical", MAC: "00:16:3e:44:55:66", SpeedText: "1000Mb/s", State: "UP", Addrs: []string{"10.24.8.15/24"}, RXBytes: 48_200_000_000, TXBytes: 19_400_000_000, RXRateBps: 4_250_000, TXRateBps: 1_840_000, CanBlinkLED: true},
			{Name: "eno2", Kind: "physical", MAC: "00:16:3e:44:55:67", SpeedText: "10000Mb/s", State: "UP", Addrs: []string{"192.168.100.15/24"}, RXBytes: 92_100_000_000, TXBytes: 81_300_000_000, RXRateBps: 18_600_000, TXRateBps: 14_200_000, CanBlinkLED: true},
			{Name: "br-prod0", Kind: "bridge", MAC: "02:42:ac:12:00:01", State: "UP", Addrs: []string{"172.18.0.1/16"}, RXBytes: 1_200_000_000, TXBytes: 980_000_000, RXRateBps: 120_000, TXRateBps: 95_000},
			{Name: "tun0", Kind: "virtual", State: "UP", Addrs: []string{"10.8.0.1/24"}, RXBytes: 420_000_000, TXBytes: 390_000_000, RXRateBps: 42_000, TXRateBps: 38_000},
		},
	})
	if sshTab.OpsState == nil {
		sshTab.OpsState = NewOpsManagerState()
	}
	sshTab.OpsState.Items.Set([]ServerWorkloadItem{
		{ID: "c81f92a1", Name: "afdx-telemetry-gw", Kind: WorkloadContainer, Runtime: "docker", ImageOrSpec: "registry.internal/afdx-gw:v2.4", State: "running", Status: "Up 12 days", Ports: "0.0.0.0:2405->2405/tcp", Running: true},
		{ID: "b40e11c9", Name: "prometheus-edge", Kind: WorkloadContainer, Runtime: "docker", ImageOrSpec: "prom/prometheus:v2.54.1", State: "running", Status: "Up 48 days", Ports: "127.0.0.1:9090->9090/tcp", Running: true},
		{ID: "91d4a7e2", Name: "redis-session-cache", Kind: WorkloadContainer, Runtime: "docker", ImageOrSpec: "redis:7.4-alpine", State: "running", Status: "Up 48 days", Ports: "6379/tcp", Running: true},
	})

	app.MovePanelToZone(PanelFiler, ZoneLeftTop)
	app.RevealPanel(PanelFiler)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelQuickBar)
	app.ToggleHostSectionCollapsed("system", false)
	app.ToggleHostSectionCollapsed("disks", false)
	app.RightVertSplitPct.Set(60)
	app.MovePanelToZone(PanelHost, ZoneRightTop)
	app.RevealPanel(PanelHost)
	app.MovePanelToZone(PanelContainers, ZoneRightBottom)
	app.RevealPanel(PanelContainers)
	tt.Advance(60 * time.Millisecond)

	if _, ok := tt.Find(app.T("filer.col_size")); ok {
		_ = tt.Click(app.T("filer.col_size"))
		tt.Advance(25 * time.Millisecond)
	}
	exportManualShot(t, tt, shotsDir, "01_workbench_overview.png")

	// -------------------------------------------------------------------------
	// SCENE 02: New Multi-Protocol Connection Wizard
	// -------------------------------------------------------------------------
	app.OpenNewConnectionDialog()
	tt.Advance(45 * time.Millisecond)
	if !app.NewConnOpen.Peek() {
		t.Fatal("expected New Connection dialog to open")
	}
	exportManualShot(t, tt, shotsDir, "02_new_connection_wizard.png")
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// SCENE 03: Narrow Sidebar (192px) Responsive Overflow Menu & Wrapped Chips
	// -------------------------------------------------------------------------
	app.LeftSidebarWidth.Set(192)
	tt.Advance(50 * time.Millisecond)
	for _, ctrl := range []string{
		app.TP("filer.upload"),
		app.TP("filer.download"),
		app.TP("filer.more_tools"),
		app.TP("filer.home"),
	} {
		r, ok := tt.Find(ctrl)
		if !ok {
			t.Fatalf("narrow 192px Filer missing control %q", ctrl)
		}
		if r.X+r.W > 198.0 {
			t.Fatalf("narrow 192px Filer control %q overflowed right boundary: %+v", ctrl, r)
		}
	}
	exportManualShot(t, tt, shotsDir, "03_narrow_sidebar_responsive.png")
	app.LeftSidebarWidth.Set(276)
	tt.Advance(35 * time.Millisecond)

	// -------------------------------------------------------------------------
	// SCENE 04: MyDesk Zero-Trust Host, Listen NIC Binding, LAN Discovery & 4-Way Approval
	// -------------------------------------------------------------------------
	app.RightSidebarWidth.Set(388)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	if app.TunnelsPanelFilter == nil {
		app.TunnelsPanelFilter = ui.NewSignal("mydesk")
	} else {
		app.TunnelsPanelFilter.Set("mydesk")
	}
	app.MyDeskUI.DeviceID.Set("604-819-275")
	app.MyDeskUI.Running.Set(true)
	app.MyDeskUI.DirectURI.Set("mydesk://192.168.10.15:21119")
	app.MyDeskUI.StatsBadge.Set("LAN UDP+TCP · 0.0.0.0:21119")
	app.MyDeskUI.DiscoveredLANPeers.Set([]mydesk.LANPeer{
		{DeviceID: "415-829-603", Hostname: "Lab-Win11-FPGA", OS: "windows", IP: "192.168.10.42", Port: 21119, UDPEnabled: true, RequireApproval: true, RTTMillis: 0.5},
		{DeviceID: "882-310-549", Hostname: "Build-Node-Ubuntu", OS: "linux", IP: "192.168.10.88", Port: 21119, UDPEnabled: true, RequireApproval: true, RTTMillis: 0.8},
	})
	app.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{
		{ID: 101, ClientName: "Engineer-ThinkPad (scriptk1d)", RemoteEndpoint: "192.168.10.18:54912", ViaRelay: false, RequestedAt: time.Now()},
	})
	tt.Advance(55 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "04_mydesk_zerotrust_lan_host.png")

	app.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{})
	app.MyDeskUI.Running.Set(false)

	// -------------------------------------------------------------------------
	// SCENE 05: MyDesk Viewer Two-Zone Collapsible HUD, File Clipboard & Windows UIPI Banner
	// -------------------------------------------------------------------------
	hs := mydesk.NewHostServer()
	defer hs.Stop()
	deskAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "415-829-603",
		AccessPassword: "Manual#V140!Password",
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		CustomCapturer: makeRealisticDesktopPreviewFrame(960, 540),
		CustomInput:    mydesk.NewMemoryInputRecorder(),
		CustomUIPIProbe: func() (bool, string) {
			return true, "Task Manager (Taskmgr.exe)"
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	app.MyDeskUI.RemoteTarget.Set(deskAddr)
	app.MyDeskUI.RemotePassword.Set("Manual#V140!Password")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}
	deskTab.Title.Set("MyDesk · Lab-Win11-FPGA (415-829-603)")
	waitUntilCondition(t, tt, 4*time.Second, "MyDesk desktop frame & UIPI telemetry received", func() bool {
		if md, ok := deskTab.Session().(*mydesk.ClientSession); ok && md != nil {
			return md.FrameSeq() >= 1 && md.LiveTelemetry().HostUIPIBlocked
		}
		return false
	})
	deskTab.DesktopView.UIPIBlocked.Set(true)
	deskTab.DesktopView.UIPIWindow.Set("Task Manager (Taskmgr.exe)")
	app.RightSidebarWidth.Set(328)
	tt.Advance(65 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "05_mydesk_viewer_twozone_hud.png")

	if err := tt.Click(app.T("desk.hud_collapse")); err != nil {
		t.Fatalf("Click MyDesk HUD collapse failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !deskTab.DesktopView.HudCollapsed.Peek() {
		t.Fatal("expected MyDesk HUD to collapse")
	}
	if err := tt.Click(app.T("desk.hud_expand")); err != nil {
		t.Fatalf("Click MyDesk HUD expand failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// SCENE 06: Process & Listening Port Manager (1100x660, Full Command Inspector, Zero Self-Probe)
	// -------------------------------------------------------------------------
	app.SetActiveTab(sshTab.ID)
	tt.Advance(30 * time.Millisecond)
	procSample := "@@PROCMAN_PS@@\n" +
		"  4428 root      46.2  0.4  65536 R /opt/afdx/bin/afdx_es_daemon --iface eno2 --vl-table /etc/afdx/vl_schedule_arinc664p7.json --prom-listen 127.0.0.1:9405\n" +
		"  7761 gitlab    18.4  4.8 786432 S /opt/gitlab/embedded/bin/puma 6.4.2 (tcp://127.0.0.1:8080) [gitlab-puma-cluster] --config /var/opt/gitlab/gitlab-rails/etc/puma.rb --environment production --workers 8\n" +
		"  1344 netdata    5.2  0.6  98304 S /usr/sbin/netdata -P /run/netdata/netdata.pid -D --web-bind-to=127.0.0.1:19999\n" +
		"  2190 postgres   3.8  2.9 475136 S /usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main -c config_file=/etc/postgresql/16/main/postgresql.conf\n" +
		"  1892 prometheus 2.9  1.8 294912 S /usr/local/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/data/prometheus --web.listen-address=127.0.0.1:9090\n" +
		"  1105 redis      1.4  0.5  81920 S /usr/bin/redis-server 127.0.0.1:6379 [cluster-disabled]\n" +
		"   842 root       0.6  0.2  32768 S /usr/sbin/sshd -D -o ListenAddress=0.0.0.0:22\n" +
		"   618 systemd+   0.3  0.1  18432 S /lib/systemd/systemd-resolved\n" +
		"@@PROCMAN_PORTS@@\n" +
		"##FMT:SS##\n" +
		"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=842,fd=3))\n" +
		"tcp LISTEN 0 128 0.0.0.0:2405 0.0.0.0:* users:((\"afdx_es_daemon\",pid=4428,fd=7))\n" +
		"tcp LISTEN 0 511 127.0.0.1:8080 0.0.0.0:* users:((\"puma\",pid=7761,fd=12))\n" +
		"tcp LISTEN 0 128 127.0.0.1:9090 0.0.0.0:* users:((\"prometheus\",pid=1892,fd=8))\n" +
		"tcp LISTEN 0 244 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=2190,fd=6))\n" +
		"tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=1105,fd=6))\n" +
		"@@PROCMAN_END@@\n"
	_ = procman.ParseSnapshot(procSample)
	app.OpsExecHook = func(_ context.Context, _ *TabSession, _ string) (string, error) {
		return procSample, nil
	}
	app.OpenProcessManagerDialog(sshTab)
	waitUntilCondition(t, tt, 2*time.Second, "Process Manager snapshot loaded", func() bool {
		return len(app.ProcMan.Processes.Peek()) >= 6
	})
	app.ProcMan.SelectedPID.Set("4428")
	tt.Advance(45 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "06_process_port_manager.png")
	app.ProcMan.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// SCENE 07: Windows Services + Interactive Windows UAC Elevation Modal
	// -------------------------------------------------------------------------
	winTab := app.OpenLocalShellTab("Win11-Workstation (PowerShell 7)", "#22c55e")
	app.SetTabTargetOS(winTab, "windows")
	if winTab.Term != nil {
		winTab.Term.Feed([]byte(
			"Windows PowerShell 7.4.6 (UTF-8 CodePage 65001)\r\n" +
				"PS C:\\Users\\Admin> Get-Service XblGameSave, sshd, Spooler | Format-Table -AutoSize\r\n\r\n" +
				"Status   Name        DisplayName\r\n" +
				"------   ----        -----------\r\n" +
				"Stopped  XblGameSave Xbox Live Game Save Service\r\n" +
				"Running  sshd        OpenSSH SSH Server\r\n" +
				"Running  Spooler     Print Spooler\r\n\r\n" +
				"PS C:\\Users\\Admin> Start-Service -Name 'XblGameSave'\r\n" +
				"\x1b[1;31mStart-Service: Access is denied. (0x80070005 ERROR_ACCESS_DENIED) -> Launching myterm UAC Elevation Prompt\x1b[0m\r\n",
		))
	}
	if winTab.OpsState == nil {
		winTab.OpsState = NewOpsManagerState()
	}
	winTab.OpsState.SubTab.Set("win_services")
	winTab.OpsState.WinServices.Set([]opsprobe.WindowsService{
		{Name: "XblGameSave", DisplayName: "Xbox Live Game Save Service", Status: "Stopped", StartType: "Manual"},
		{Name: "XboxNetApiSvc", DisplayName: "Xbox Live Networking Service", Status: "Stopped", StartType: "Manual"},
		{Name: "sshd", DisplayName: "OpenSSH SSH Server", Status: "Running", StartType: "Automatic"},
		{Name: "Spooler", DisplayName: "Print Spooler Service", Status: "Running", StartType: "Automatic"},
		{Name: "WinDefend", DisplayName: "Microsoft Defender Antivirus Service", Status: "Running", StartType: "Automatic"},
		{Name: "W32Time", DisplayName: "Windows Time Synchronization", Status: "Running", StartType: "Manual"},
	})
	app.RightSidebarWidth.Set(370)
	app.MovePanelToZone(PanelContainers, ZoneRightTop)
	app.RevealPanel(PanelContainers)
	app.OpsExecHook = func(_ context.Context, _ *TabSession, _ string) (string, error) {
		return "Start-Service : Access is denied. (0x80070005)", errors.New("exit status 1")
	}
	app.RunTabWindowsServiceAction(winTab, "XblGameSave", "start")
	waitUntilCondition(t, tt, 2*time.Second, "Windows UAC Elevation modal opened", func() bool {
		return app.WinUACUI.Open.Peek()
	})
	tt.Advance(45 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "07_windows_services_uac_modal.png")
	app.WinUACUI.Open.Set(false)
	app.OpsExecHook = nil
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// SCENE 08: Split Workspace — Directory-Tree Log Visualizer + Wireshark Packet Dissector
	// -------------------------------------------------------------------------
	sampleConfigAndLogTree := `{
  "service": "AdGuardHome.service",
  "host": "prod-edge-node",
  "status": "active (running)",
  "dns_engine": {
    "bind_hosts": ["10.24.8.15", "127.0.0.1"],
    "port": 53,
    "upstream_dns": ["https://dns.quad9.net/dns-query", "tls://1.1.1.1"],
    "cache_size_mb": 64,
    "dnssec_enabled": true
  },
  "recent_alerts": [
    {"ts": "2026-12-22T12:40:18+08:00", "level": "warn", "client": "10.24.8.104", "msg": "rate threshold near limit (920 qps)"},
    {"ts": "2026-12-22T12:41:02+08:00", "level": "info", "client": "10.24.8.15", "msg": "upstream DoH health check passed (4.2ms)"}
  ]
}`
	inspTab := app.OpenOrUpdateOpsInspectorTab(
		sshTab,
		"Log & Tree · AdGuardHome",
		"AdGuardHome.service Property & Log Tree",
		"prod-edge-node",
		"inspect",
		sampleConfigAndLogTree,
		false,
		nil,
	)
	app.SetActiveTab(inspTab.ID)
	app.OpenPacketAnalyzerSplitRight(inspTab)
	now := time.Now()
	p1 := netdiag.DissectPacket(1, netdiag.RawPCAPPacket{
		Timestamp: now,
		LinkType:  1,
		Data:      buildSampleEthernetTCPPacket([4]byte{10, 24, 8, 104}, [4]byte{10, 24, 8, 15}, 52418, 80, "GET /api/v1/health HTTP/1.1\r\nHost: 10.24.8.15\r\n\r\n"),
	})
	p2 := netdiag.DissectPacket(2, netdiag.RawPCAPPacket{
		Timestamp: now.Add(640 * time.Microsecond),
		LinkType:  1,
		Data:      buildSampleEthernetTCPPacket([4]byte{10, 24, 8, 15}, [4]byte{10, 24, 8, 104}, 80, 52418, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"),
	})
	p3 := netdiag.DissectPacket(3, netdiag.RawPCAPPacket{
		Timestamp: now.Add(1820 * time.Microsecond),
		LinkType:  1,
		Data:      buildSampleEthernetTCPPacket([4]byte{10, 24, 8, 18}, [4]byte{10, 24, 8, 15}, 49812, 22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"),
	})
	app.NetDiag.Interface.Set("eth0")
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{p1, p2, p3})
	app.NetDiag.SelectedSeq.Set(1)
	app.NetDiag.StatusOK.Set(true)
	app.NetDiag.StatusText.Set("eth0 · Captured & dissected 3 live frames (1-click PCAP export ready)")
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(false)
	tt.Advance(60 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "08_log_tree_and_packet_analyzer.png")

	// -------------------------------------------------------------------------
	// SCENE 09: Hardware Serial/Bus Hex Frame Analyzer & Replay + Tunnels / CF / WebShare
	// -------------------------------------------------------------------------
	if pktTab := app.findOpenPacketAnalyzerTab(); pktTab != nil {
		app.CloseSplitPane(pktTab.ID)
	}
	app.WorkspaceSplitAxis.Set("")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(264)
	app.RightSidebarWidth.Set(360)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.RevealPanel(PanelExplorer)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("all")

	hexTab := app.newBlankTab("AFDX / UART Telemetry Bus", "udp://10.24.8.15:2405", "udp://10.24.8.15:2405", "#f59e0b", ViewModeHex)
	hexTab.Disconnected.Set(false)
	hexTab.Connecting.Set(false)
	hexTab.StateText.Set("CONNECTED")
	app.mountTab(hexTab)
	t0 := time.Now().Add(-2 * time.Second)
	for i, raw := range [][]byte{
		{0x68, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x64, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14},
		{0x68, 0x0E, 0x02, 0x00, 0x02, 0x00, 0x64, 0x01, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14},
		[]byte("AFDX_VL_1024_HEARTBEAT_OK\r\n"),
		{0x01, 0x03, 0x00, 0x10, 0x00, 0x04, 0x45, 0xCC},
	} {
		dir := protocol.DirRX
		if i%2 == 1 {
			dir = protocol.DirTX
		}
		app.onSessionFrame(hexTab, protocol.Frame{
			Seq:        uint64(i + 1),
			Timestamp:  t0.Add(time.Duration(i*1450) * time.Microsecond),
			Delta:      1450 * time.Microsecond,
			Direction:  dir,
			Payload:    raw,
			RemoteAddr: "10.24.8.15:2405",
		})
	}
	app.ChainSnapshots.Set([]relay.ChainServiceSnapshot{
		{
			ID:          "chain-prod-1",
			Name:        "SG-Bastion -> FPGA-Lab SOCKS5",
			Topology:    "socks5://127.0.0.1:1080 -> ssh://10.24.8.15:22 -> Lab-Subnet",
			State:       relay.StateRunning,
			ActiveConns: 3,
			TotalConns:  18,
			TxBytes:     14_820_000,
			RxBytes:     62_410_000,
		},
	})
	time.Sleep(80 * time.Millisecond)
	tt.Advance(80 * time.Millisecond)
	hexTab.SelectedSeq.Set(1)
	tt.Advance(45 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "09_hex_bus_analyzer_and_tunnels.png")

	// -------------------------------------------------------------------------
	// SCENE 10 & 11: Global Settings Center & Active Remote Close Tray Guard
	// -------------------------------------------------------------------------
	app.OpenSettingsDialog("general")
	tt.Advance(45 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "10_global_settings_center.png")
	app.Settings.DialogOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	closedImmediately := app.RequestApplicationClose()
	if closedImmediately || !app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected RequestApplicationClose to intercept window close and present System Tray Close Guard when remote sessions are active")
	}
	tt.Advance(45 * time.Millisecond)
	exportManualShot(t, tt, shotsDir, "11_active_connection_tray_guard.png")
	app.CloseGuardUI.Open.Set(false)
	tt.Advance(20 * time.Millisecond)
}

// TestPhase46InteractiveClickScrollAndTypingFocusAudit launches the live GUI framebuffer and physically clicks,
// wheel-scrolls 600 rows, verifies first-click scroll & keyboard-focus retention, and types character-by-character
// across every major workbench panel, table, tree, toolbar, and modal dialog.
func TestPhase46InteractiveClickScrollAndTypingFocusAudit(t *testing.T) {
	remoteRoot := filepath.Join(t.TempDir(), "interactive-audit-root")
	_ = os.MkdirAll(remoteRoot, 0o755)
	for _, name := range []string{"alpha.conf", "bravo.log", "charlie.yaml", "delta.bin"} {
		_ = os.WriteFile(filepath.Join(remoteRoot, name), []byte("sample-payload-"+name+"\n"), 0o644)
	}
	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(286)
	app.RightSidebarWidth.Set(356)

	typeCharByChar := func(chars string) {
		t.Helper()
		for _, r := range chars {
			tt.Type(string(r))
			tt.Advance(20 * time.Millisecond)
		}
	}

	// -------------------------------------------------------------------------
	// 1. Live SSH Connection + Filer Column Sort Clicks + Narrow Sidebar Overflow Menu Click
	// -------------------------------------------------------------------------
	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	sshTab := app.OpenProtocolSessionAsync("Edge-Audit-Node", uri, "#38bdf8", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH connected & Filer bound", func() bool {
		return !sshTab.Connecting.Peek() && !sshTab.Disconnected.Peek() && app.IsRemoteFiler()
	})
	app.SetTabTargetOS(sshTab, "linux")
	app.FilerDir.Set(remoteRoot)
	app.RefreshFiler(remoteRoot)
	waitUntilCondition(t, tt, 3*time.Second, "Filer populated", func() bool {
		return len(app.FilerItems.Peek()) >= 4
	})

	app.MovePanelToZone(PanelFiler, ZoneLeftTop)
	app.RevealPanel(PanelFiler)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelQuickBar)
	tt.Advance(45 * time.Millisecond)

	for _, colTitle := range []string{app.T("filer.col_name"), app.T("filer.col_size"), app.T("filer.col_mtime")} {
		if err := tt.Click(colTitle); err != nil {
			t.Fatalf("Click Filer column header %q failed: %v", colTitle, err)
		}
		tt.Advance(25 * time.Millisecond)
	}
	if err := tt.Click("alpha.conf"); err != nil {
		t.Fatalf("Click Filer row alpha.conf failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if !strings.HasSuffix(app.SelectedFile.Peek(), "alpha.conf") {
		t.Fatalf("expected SelectedFile to end with alpha.conf, got %q", app.SelectedFile.Peek())
	}

	app.LeftSidebarWidth.Set(192)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click(app.TP("filer.more_tools")); err != nil {
		t.Fatalf("Click narrow 192px Filer overflow button failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	tt.Key(0, ui.KeyEscape)
	app.LeftSidebarWidth.Set(286)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 2. Process Manager 600-Row Scroll + First-Click Focus & Scroll Retention Regression (image_6d2ed6.png)
	// -------------------------------------------------------------------------
	var sb strings.Builder
	sb.WriteString("@@PROCMAN_PS@@\n")
	for pid := 100; pid < 700; pid++ {
		cmd := fmt.Sprintf("/usr/sbin/worker-daemon --shard=%d --listen=127.0.0.1:%d", pid-100, 10000+(pid-100))
		if pid == 650 {
			cmd = "/usr/bin/containerd-shim-runc-v2 -namespace moby -id d897dbc1fc77eafc3d1a01d1aa2231d6dafe211832387b9f6d4501eae56e950e -address /run/containerd/containerd.sock"
		}
		sb.WriteString(fmt.Sprintf("%6d root      %4.1f  0.3  24576 S %s\n", pid, float64(700-pid)*0.05, cmd))
	}
	sb.WriteString("@@PROCMAN_PORTS@@\n##FMT:SS##\n")
	sb.WriteString("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=105,fd=3))\n")
	sb.WriteString("tcp LISTEN 0 128 0.0.0.0:2405 0.0.0.0:* users:((\"afdx_es_daemon\",pid=650,fd=7))\n")
	sb.WriteString("tcp LISTEN 0 511 127.0.0.1:9090 0.0.0.0:* users:((\"prometheus\",pid=320,fd=8))\n")
	sb.WriteString("@@PROCMAN_END@@\n")
	bigSnapshot := sb.String()

	app.OpsExecHook = func(_ context.Context, _ *TabSession, _ string) (string, error) {
		return bigSnapshot, nil
	}

	if err := tt.Click(app.T("proc.tab_ps")); err != nil {
		t.Fatalf("Click status-bar Processes button failed: %v", err)
	}
	waitUntilCondition(t, tt, 2*time.Second, "600 processes loaded in Process Manager", func() bool {
		return app.ProcMan.Open.Peek() && len(app.ProcMan.Processes.Peek()) == 600
	})

	// Sort ascending by PID by clicking the "PID" toolbar pill (matching user screenshot image_6d2ed6.png: "PID ↑")
	if err := tt.Click("PID"); err != nil {
		t.Fatalf("Click Sort by PID failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if app.ProcMan.SortDesc.Peek() {
		if err := tt.Click("PID"); err != nil {
			t.Fatalf("Second click Sort by PID failed: %v", err)
		}
		tt.Advance(30 * time.Millisecond)
	}
	if app.ProcMan.SortBy.Peek() != "pid" || app.ProcMan.SortDesc.Peek() {
		t.Fatalf("expected PID ascending sort, got sortBy=%q desc=%v", app.ProcMan.SortBy.Peek(), app.ProcMan.SortDesc.Peek())
	}
	if app.ProcMan.SelectedPID.Peek() != "" {
		t.Fatalf("expected SelectedPID to start empty before first click, got %q", app.ProcMan.SelectedPID.Peek())
	}
	if !tt.HasText(app.T("proc.inspector_idle_hint")) {
		t.Fatal("expected steady-height inspector idle hint before first row click")
	}

	row100Rect, ok := tt.Find("100")
	if !ok {
		t.Fatal("expected PID 100 visible at top of 600-row Process Manager table")
	}
	tablePt := ui.Point{X: row100Rect.X + 140, Y: row100Rect.Y + 120}

	var row650Before ui.Rect
	found650 := false
	for step := 0; step < 100; step++ {
		tt.Scroll(tablePt, 0, 200)
		tt.Advance(16 * time.Millisecond)
		if r, vis := tt.Find("650"); vis && r.Y >= row100Rect.Y+16 && r.Y <= row100Rect.Y+280 {
			row650Before = r
			found650 = true
			break
		}
	}
	if !found650 {
		t.Fatal("failed to scroll down 600-row Process Manager table to PID 650")
	}
	if _, topStillVis := tt.Find("100"); topStillVis {
		t.Fatal("expected PID 100 to be scrolled completely out of view when viewing PID 650")
	}

	// FIRST CLICK on PID 650 (SelectedPID "" -> "650")
	tt.ClickAt(ui.Point{X: row650Before.X + 160, Y: row650Before.Y + row650Before.H/2})
	tt.Advance(40 * time.Millisecond)

	if got := app.ProcMan.SelectedPID.Peek(); got != "650" {
		t.Fatalf("first click on PID 650 did not select 650: SelectedPID=%q", got)
	}
	if _, jumpedToTop := tt.Find("100"); jumpedToTop {
		t.Fatal("REGRESSION (image_6d2ed6.png): first click on PID 650 reset Process Manager scroll back to PID 100!")
	}
	row650After, stillVis := tt.Find("650")
	if !stillVis {
		t.Fatal("REGRESSION (image_6d2ed6.png): PID 650 disappeared from viewport immediately after first click!")
	}
	if dy := math.Abs(float64(row650After.Y - row650Before.Y)); dy > 1.5 {
		t.Fatalf("expected 0px vertical viewport shift on first click of PID 650, got deltaY=%.2fpx (before=%.2f after=%.2f)", dy, row650Before.Y, row650After.Y)
	}

	// Immediate keyboard focus retention check: KeyDown moves 650 -> 651 without re-clicking!
	tt.Key(0, ui.KeyDown)
	tt.Advance(30 * time.Millisecond)
	if got := app.ProcMan.SelectedPID.Peek(); got != "651" {
		t.Fatalf("REGRESSION: Process Manager table lost keyboard focus on first click (KeyDown expected PID 651, got %q)", got)
	}
	tt.Key(0, ui.KeyUp)
	tt.Advance(30 * time.Millisecond)
	if got := app.ProcMan.SelectedPID.Peek(); got != "650" {
		t.Fatalf("KeyUp expected PID 650, got %q", got)
	}

	// Live background refresh scroll retention check (KeepOffset(true))
	curProcs := slices.Clone(app.ProcMan.Processes.Peek())
	curProcs[0].CPUPct = 88.8
	app.ProcMan.Processes.Set(curProcs)
	tt.Advance(35 * time.Millisecond)
	if rRefreshed, ok := tt.Find("650"); !ok || math.Abs(float64(rRefreshed.Y-row650After.Y)) > 1.5 {
		t.Fatalf("live process refresh shifted scroll offset of PID 650 (vis=%v, rect=%+v, wantY=%.2f)", ok, rRefreshed, row650After.Y)
	}

	// Click "Copy Command" button inside Full Command Inspector
	if err := tt.Click(app.T("proc.copy_full_cmd")); err != nil {
		t.Fatalf("Click Copy Command in Full Command Inspector failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if !strings.Contains(app.StatusBanner.Peek(), "containerd-shim-runc-v2") {
		t.Fatalf("expected StatusBanner to confirm full command copy, got %q", app.StatusBanner.Peek())
	}

	// Character-by-character typing in Process Manager filter input
	if err := tt.Focus(app.T("proc.filter_ph")); err != nil {
		t.Fatalf("Focus Process Manager filter input failed: %v", err)
	}
	typeCharByChar("contain")
	if got := app.ProcMan.Filter.Peek(); got != "contain" {
		t.Fatalf("Process Manager filter dropped characters during live typing: got %q, want %q", got, "contain")
	}
	app.ProcMan.Filter.Set("")
	tt.Advance(25 * time.Millisecond)

	// Switch to Listening Ports sub-tab and click sortable headers
	if err := tt.Click(fmt.Sprintf("%s (3)", app.T("proc.tab_ports"))); err != nil {
		t.Fatalf("Click Listening Ports sub-tab failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	for _, hKey := range []string{"proc.col_addr", "proc.col_pid", "proc.col_proc_bind"} {
		if err := tt.Click("Sort by " + app.T(hKey)); err != nil {
			t.Fatalf("Click Listening Ports sort header %s failed: %v", hKey, err)
		}
		tt.Advance(20 * time.Millisecond)
	}
	app.ProcMan.Open.Set(false)
	app.OpsExecHook = nil
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 3. Character-by-Character Typing Focus Audit Across Deep Search, Rsync, Batch Runner & Command Blocks
	// -------------------------------------------------------------------------
	app.FilerAdv.SearchRoot.Set(remoteRoot)
	app.FilerAdv.SearchName.Set("")
	app.FilerAdv.SearchOpen.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus("*.conf, *.log, *"); err != nil {
		t.Fatalf("Focus Deep Search filename input failed: %v", err)
	}
	for i, r := range "*.conf" {
		tt.Type(string(r))
		app.FilerAdv.SearchStatus.Set(fmt.Sprintf("Scanning %d...", i+1))
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.FilerAdv.SearchName.Peek(); got != "*.conf" {
		t.Fatalf("Deep File Search input lost focus during live SearchStatus update: got %q", got)
	}
	app.FilerAdv.SearchOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	app.RsyncUI.LocalPath.Set("")
	app.RsyncUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus("/local/dir/"); err != nil {
		t.Fatalf("Focus Rsync LocalPath input failed: %v", err)
	}
	typeCharByChar("/srv/edge")
	if got := app.RsyncUI.LocalPath.Peek(); got != "/srv/edge" {
		t.Fatalf("Rsync LocalPath lost focus while updating live command preview: got %q", got)
	}
	app.RsyncUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	app.BatchUI.HostFilter.Set("")
	app.BatchUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus(app.TP("batch.host_filter_ph")); err != nil {
		t.Fatalf("Focus Batch Runner HostFilter failed: %v", err)
	}
	typeCharByChar("edge")
	if got := app.BatchUI.HostFilter.Peek(); got != "edge" {
		t.Fatalf("Batch Runner HostFilter lost focus during live filtering: got %q", got)
	}
	app.BatchUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	app.CmdBlocksUI.Filter.Set("")
	app.CmdBlocksUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus(app.TP("cmdblk.filter_ph")); err != nil {
		t.Fatalf("Focus Command Blocks Filter failed: %v", err)
	}
	typeCharByChar("uname")
	if got := app.CmdBlocksUI.Filter.Peek(); got != "uname" {
		t.Fatalf("Command Blocks Filter lost focus during live filtering: got %q", got)
	}
	app.CmdBlocksUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 4. QuickBar OS Filter Clicks & Snippet Search Typing
	// -------------------------------------------------------------------------
	for _, pill := range []string{"Linux", "PowerShell", "ALL"} {
		if _, ok := tt.Find(pill); ok {
			_ = tt.Click(pill)
			tt.Advance(25 * time.Millisecond)
		}
	}
	if err := tt.Focus(app.T("snip.filter_ph")); err == nil {
		typeCharByChar("bbr")
		if got := app.SnippetFilter.Peek(); got != "bbr" {
			t.Fatalf("QuickBar SnippetFilter lost focus: got %q, want %q", got, "bbr")
		}
		app.SnippetFilter.Set("")
		tt.Advance(25 * time.Millisecond)
	}

	// -------------------------------------------------------------------------
	// 5. MyDesk Zero-Trust 4-Way Approval Click + Live MyDesk Viewer HUD Clicks
	// -------------------------------------------------------------------------
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	if app.TunnelsPanelFilter == nil {
		app.TunnelsPanelFilter = ui.NewSignal("mydesk")
	} else {
		app.TunnelsPanelFilter.Set("mydesk")
	}
	app.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{
		{
			ID:             707,
			ClientName:     "QA-Laptop",
			RemoteEndpoint: "192.168.10.55:51234",
			RequestedAt:    time.Now(),
		},
	})
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click("View-Only (Safe Default)"); err != nil {
		t.Fatalf("Click MyDesk Zero-Trust Approve View-Only button failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if len(app.MyDeskUI.PendingApprovals.Peek()) != 0 {
		t.Fatal("expected PendingApprovals banner to clear after clicking Approve View-Only")
	}

	hs := mydesk.NewHostServer()
	defer hs.Stop()
	deskAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "901-234-567",
		AccessPassword: "Audit#V140!Password",
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		CustomCapturer: makeRealisticDesktopPreviewFrame(800, 450),
		CustomInput:    mydesk.NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	app.MyDeskUI.RemoteTarget.Set(deskAddr)
	app.MyDeskUI.RemotePassword.Set("Audit#V140!Password")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "MyDesk frame arrived", func() bool {
		if md, ok := deskTab.Session().(*mydesk.ClientSession); ok && md != nil {
			return md.FrameSeq() >= 1
		}
		return false
	})
	tt.Advance(45 * time.Millisecond)

	if err := tt.Click(app.T("desk.view_only")); err != nil {
		t.Fatalf("Click MyDesk View-Only button failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if !deskTab.DesktopView.ViewOnly.Peek() {
		t.Fatal("expected ViewOnly signal true after clicking View-Only")
	}
	_ = tt.Click(app.T("desk.view_only"))
	tt.Advance(25 * time.Millisecond)

	if err := tt.Click(app.T("desk.hud_collapse")); err != nil {
		t.Fatalf("Click MyDesk HUD Collapse failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.T("desk.hud_expand")); err != nil {
		t.Fatalf("Click MyDesk HUD Expand failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 6. Wireshark Packet Analyzer Table Keyboard Navigation + Character-by-Character Display Filter Typing
	// -------------------------------------------------------------------------
	app.OpenPacketAnalyzerSplitRight(sshTab)
	now := time.Now()
	p1 := netdiag.DissectPacket(1, netdiag.RawPCAPPacket{
		Timestamp: now,
		LinkType:  1,
		Data:      buildSampleEthernetTCPPacket([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 51000, 80, "GET /status HTTP/1.1\r\nHost: edge\r\n\r\n"),
	})
	p2 := netdiag.DissectPacket(2, netdiag.RawPCAPPacket{
		Timestamp: now.Add(time.Millisecond),
		LinkType:  1,
		Data:      buildSampleEthernetTCPPacket([4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 2}, 52000, 22, "SSH-2.0-OpenSSH_9.6\r\n"),
	})
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{p1, p2})
	app.NetDiag.TableFilter.Set("")
	tt.Advance(45 * time.Millisecond)

	if err := tt.Click("10.0.0.1:51000"); err == nil {
		tt.Advance(25 * time.Millisecond)
		tt.Key(0, ui.KeyDown)
		tt.Advance(25 * time.Millisecond)
		if got := app.NetDiag.SelectedSeq.Peek(); got != 2 {
			t.Fatalf("Packet Analyzer table lost keyboard focus on click: expected SelectedSeq=2 after KeyDown, got %d", got)
		}
	}

	if err := tt.Focus(app.T("netdiag.dfilter_ph")); err != nil {
		t.Fatalf("Focus Wireshark display filter failed: %v", err)
	}
	typeCharByChar("http")
	if got := app.NetDiag.TableFilter.Peek(); got != "http" {
		t.Fatalf("Wireshark display filter lost focus during live typing: got %q, want %q", got, "http")
	}
	app.NetDiag.TableFilter.Set("")
	tt.Advance(25 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 7. Global Settings Tab Clicks & Active Remote Close Tray Guard Button Click
	// -------------------------------------------------------------------------
	app.OpenSettingsDialog("general")
	tt.Advance(35 * time.Millisecond)
	for _, tabKey := range []string{"settings.tab_terminal", "settings.tab_security", "settings.tab_shortcuts", "settings.tab_about", "settings.tab_general"} {
		if _, ok := tt.Find(app.T(tabKey)); ok {
			if err := tt.Click(app.T(tabKey)); err != nil {
				t.Fatalf("Click Settings tab %s failed: %v", tabKey, err)
			}
			tt.Advance(25 * time.Millisecond)
		}
	}
	app.Settings.DialogOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	if app.RequestApplicationClose() || !app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuardUI to intercept window close while SSH + MyDesk sessions are active")
	}
	tt.Advance(30 * time.Millisecond)
	if err := tt.Click(app.T("close.btn_cancel")); err != nil {
		t.Fatalf("Click CloseGuard Cancel button failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuardUI to close after clicking Cancel")
	}
}
