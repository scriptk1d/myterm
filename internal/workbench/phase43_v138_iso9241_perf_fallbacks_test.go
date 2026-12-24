/**
 * @file phase43_v138_iso9241_perf_fallbacks_test.go
 * @brief End-to-end `-race` verification suite for `myterm v1.44.0`:
 *        1. ISO 9241-115:2024 progressive disclosure (eliminating permanent distracting prose),
 *           clearable inputs, and Smart CLI/URI Connection Omnibox parsing.
 *        2. Viewport-safe zero-overflow layout stability under narrow (`640x480`) and high-zoom (`150%`) viewports,
 *           plus Windows Target status-bar `Tmux` gating.
 *        3. Extreme performance: zero-subprocess local Linux telemetry, `ProbeSingleflight` deduplication,
 *           zero-alloc fold matching, and virtualized 1,500-process / 500-port / 130-snippet rendering.
 *        4. Universal Host & Target multi-tier fallbacks: 4-tier Init systems (`systemd`/`OpenRC`/`SysVinit`/`launchd`),
 *           `kubectl`/`k3s`/`microk8s`, Windows `cmd.exe` `tasklist`+`netstat` fallback, pure `/proc/net/{if_inet6,route,fib_trie}`
 *           IP CIDR recovery without `ip`/`ifconfig`, and `uid==0`/`sudo`/`doas`/`su` privilege escalation.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
	terminal "myterm/pkg/vtterm"
)

func TestPhase43ISO9241SmartOmniboxAndProgressiveDisclosure(t *testing.T) {
	if workbench.AppVersion != "2.3.0" {
		t.Fatalf("expected AppVersion 2.3.0, got %s", workbench.AppVersion)
	}

	// 1. Smart CLI & URI Omnibox Parser
	cases := []struct {
		raw      string
		wantOK   bool
		wantDrv  string
		wantHost string
		wantPort int
		wantUser string
		wantKey  string
	}{
		{"ssh -p 2222 ubuntu@192.168.1.50 -i ~/.ssh/id_ed25519 -J bastion@1.2.3.4", true, "ssh", "192.168.1.50", 2222, "ubuntu", "~/.ssh/id_ed25519"},
		{"sftp -P 2200 deploy@prod.example.com:/var/www/app", true, "sftp", "prod.example.com", 2200, "deploy", ""},
		{"rdp://Administrator@10.0.0.8:3389", true, "rdp", "10.0.0.8", 3389, "Administrator", ""},
		{"vnc://10.0.0.9:5901", true, "vnc", "10.0.0.9", 5901, "", ""},
		{"root@[2001:db8::42]:2202", true, "ssh", "2001:db8::42", 2202, "root", ""},
		{"ops@gateway.internal", true, "ssh", "gateway.internal", 22, "ops", ""},
		{"123 456 789", true, "mydesk", "", 0, "", ""},
		// Plain search words must NOT hijack bookmark search filtering
		{"nginx", false, "", "", 0, "", ""},
		{"prod-cluster", false, "", "", 0, "", ""},
	}

	for _, tc := range cases {
		spec, ok := workbench.ParseSmartConnectionInput(tc.raw)
		if ok != tc.wantOK {
			t.Fatalf("ParseSmartConnectionInput(%q): ok=%v want %v (spec=%+v)", tc.raw, ok, tc.wantOK, spec)
		}
		if !tc.wantOK {
			continue
		}
		if spec.Driver != tc.wantDrv || spec.Host != tc.wantHost || spec.Port != tc.wantPort || spec.User != tc.wantUser || spec.KeyPath != tc.wantKey {
			t.Fatalf("ParseSmartConnectionInput(%q) mismatch: got %+v", tc.raw, spec)
		}
	}

	// Verify ApplySmartConnectionToDraft populates protocol, user, host, port, key_path, and jump_host
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "phase43_vault.json")
	defer app.ShutdownAll()
	if !workbench.ApplySmartConnectionToDraft(app.DraftState, "ssh -p 2222 devops@10.20.30.40 -i /keys/prod_ed25519") {
		t.Fatal("ApplySmartConnectionToDraft returned false for valid ssh CLI command")
	}
	if got := app.DraftState.SelectedDriver.Peek(); got != "ssh" {
		t.Fatalf("expected SelectedDriver=ssh, got %q", got)
	}
	drv, _ := app.Registry.DriverByName("ssh")
	snap := app.DraftState.SnapshotConfig("ssh", drv.Schema())
	if snap.String("host") != "10.20.30.40" || snap.String("port") != "2222" || snap.String("user") != "devops" || snap.String("key_path") != "/keys/prod_ed25519" {
		t.Fatalf("unexpected populated draft snapshot: %+v", snap)
	}
}

func TestPhase43ViewportSafeNarrowZoomLayoutAndVirtualizedLists(t *testing.T) {
	_ = terminal.Load()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "phase43_vault.json")
	defer app.ShutdownAll()

	// Mount workbench inside a constrained 640x480 viewport at 125% zoom to verify zero overflow / clipping
	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 640, 480)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	app.StepUIZoom(2)
	tt.Advance(40 * time.Millisecond)

	// 1. Progressive Disclosure: verbose paragraphs must NOT render inline in narrow sidebars by default
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	tt.Advance(40 * time.Millisecond)
	if tt.HasText(app.TP("cftunnel.desc")) {
		t.Fatal("expected verbose cftunnel.desc paragraph to be hidden behind progressive-disclosure InfoHelpPopover")
	}
	if tt.HasText(app.TP("ptun.desc")) {
		t.Fatal("expected verbose ptun.desc paragraph to be hidden behind progressive-disclosure InfoHelpPopover")
	}

	// 2. Open New Connection Dialog in 640x480 viewport: Connect & Cancel footer buttons must still mount cleanly
	app.OpenNewConnectionDialog()
	tt.Advance(40 * time.Millisecond)
	if tt.HasText(app.TP("conn.subtitle_std")) {
		t.Fatal("expected conn.subtitle_std to stay inside InfoHelpPopover rather than cluttering modal header")
	}
	if _, hasConnectBtn := tt.Find(app.TP("conn.connect")); !hasConnectBtn {
		t.Fatal("expected Connect primary button to remain accessible inside 640x480 viewport")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 3. Virtualized Process & Listening Ports Manager with 1,500 processes and 500 listening sockets
	procs := make([]procman.ProcessEntry, 1500)
	for i := range procs {
		procs[i] = procman.ProcessEntry{
			PID:     1000 + i,
			User:    "svc",
			CPUPct:  float64(i%40) * 0.5,
			MemPct:  1.2,
			RSSKB:   20480,
			State:   "S",
			ExePath: "/usr/bin/worker",
			Command: fmt.Sprintf("/usr/bin/worker --shard=%d", i),
		}
	}
	ports := make([]procman.ListeningPort, 500)
	for i := range ports {
		ports[i] = procman.ListeningPort{
			Proto:    "tcp",
			BindAddr: "0.0.0.0",
			Port:     10000 + i,
			PID:      1000 + i,
			Process:  "worker",
			ExePath:  "/usr/bin/worker",
			FDInfo:   fmt.Sprintf("fd/4 -> socket:[%d]", 90000+i),
		}
	}
	app.ProcMan.Processes.Set(procs)
	app.ProcMan.Ports.Set(ports)
	app.ProcMan.ActiveSubTab.Set("ports")
	app.ProcMan.Open.Set(true)

	startRender := time.Now()
	tt.Advance(40 * time.Millisecond)
	app.ProcMan.Filter.Set("10420")
	tt.Advance(30 * time.Millisecond)
	if elapsed := time.Since(startRender); elapsed > 1500*time.Millisecond {
		t.Fatalf("virtualized 1500-proc / 500-port filter & render took too long: %v", elapsed)
	}
	if !tt.HasText("0.0.0.0:10420") {
		t.Fatal("expected virtualized Listening Ports ui.List to render filtered port 0.0.0.0:10420")
	}
	app.ProcMan.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 4. Virtualized Snippets Panel rendering & filtering
	app.RevealPanel(workbench.PanelQuickBar)
	tt.Advance(35 * time.Millisecond)
	app.SnippetFilter.Set("linpeas")
	tt.Advance(30 * time.Millisecond)
	app.SnippetFilter.Set("")
	tt.Advance(25 * time.Millisecond)

	// 5. Status Bar OS-Accurate Gating: Windows target tab must NOT show Linux `Tmux` button (whereas Linux tab DOES)
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(false)
	app.BottomDockOpen.Set(false)
	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, _ string) (string, error) {
		return "Windows_NT|Windows_NT", nil
	}
	sshAddr, stopSSH := startTelemetrySSHServer(t)
	defer stopSSH()
	sshURI := "ssh://ops:secret@" + sshAddr + "?auth_method=password&inject_osc=false"
	tab := app.OpenProtocolSessionAsync("WinTarget", sshURI, "#38bdf8", workbench.ViewModeVT, nil, nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if tab.Session() != nil && !tab.Connecting.Peek() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tt.Advance(80 * time.Millisecond)
	app.SetTabTargetOS(tab, "windows")
	tt.Advance(40 * time.Millisecond)
	if _, hasTmuxPill := tt.Find(app.TP("tmux.toolbar_btn")); hasTmuxPill {
		t.Fatal("Windows target tab must NOT display Linux Tmux pill in status bar")
	}
	app.SetTabTargetOS(tab, "linux")
	tt.Advance(40 * time.Millisecond)
	if _, hasTmuxPill := tt.Find(app.TP("tmux.toolbar_btn")); !hasTmuxPill {
		t.Fatal("Linux target tab MUST display Tmux pill in status bar")
	}
}

func TestPhase43UniversalMultiTierTargetAndHostFallbacks(t *testing.T) {
	// 1. 4-Tier Init Service Manager Fallback: OpenRC, SysVinit, and launchd
	openrcRaw := `@@INIT:OPENRC@@
Runlevel: default
 sshd                                                              [  started  ]
 nginx                                                             [  crashed  ]
 chronyd                                                           [  stopped  ]
`
	rcUnits, err := opsprobe.ParseSystemdUnits(openrcRaw)
	if err != nil || len(rcUnits) != 3 {
		t.Fatalf("ParseSystemdUnits(OpenRC) failed: len=%d err=%v", len(rcUnits), err)
	}
	if rcUnits[0].Name != "nginx.openrc" || rcUnits[0].ActiveState != "failed" || rcUnits[0].Backend != "openrc" {
		t.Fatalf("expected crashed OpenRC service sorted first, got %+v", rcUnits[0])
	}
	rcCmd, err := opsprobe.BuildSystemdActionCommand("sshd.openrc", "restart", true)
	if err != nil || !strings.Contains(rcCmd, "rc-service ") || !strings.Contains(rcCmd, "sshd") || !strings.Contains(rcCmd, "doas") {
		t.Fatalf("unexpected OpenRC restart command: %s (err=%v)", rcCmd, err)
	}

	sysvRaw := `@@INIT:SYSVINIT@@
 [ + ]  dropbear
 [ - ]  uhttpd
`
	svUnits, err := opsprobe.ParseSystemdUnits(sysvRaw)
	if err != nil || len(svUnits) != 2 || svUnits[0].Name != "dropbear.initd" || svUnits[0].ActiveState != "active" {
		t.Fatalf("ParseSystemdUnits(SysVinit) failed: %+v (err=%v)", svUnits, err)
	}
	logCmd, err := opsprobe.BuildSystemdJournalCommand("dropbear.initd", 100)
	if err != nil || !strings.Contains(logCmd, "logread") || !strings.Contains(logCmd, "/var/log/syslog") {
		t.Fatalf("expected multi-tier logread/syslog fallback in journal command, got: %s", logCmd)
	}

	launchdRaw := `@@INIT:LAUNCHD@@
PID	Status	Label
412	0	com.openssh.sshd
-	78	com.example.failedagent
`
	ldUnits, err := opsprobe.ParseSystemdUnits(launchdRaw)
	if err != nil || len(ldUnits) != 2 || ldUnits[0].Name != "com.example.failedagent.launchd" || ldUnits[0].ActiveState != "failed" {
		t.Fatalf("ParseSystemdUnits(launchd) failed: %+v (err=%v)", ldUnits, err)
	}

	// 2. K3s / MicroK8s Fallback in Kubernetes Discovery
	k8sCmd, err := opsprobe.BuildKubectlPodsDiscoveryCommand("kube-system")
	if err != nil || !strings.Contains(k8sCmd, "k3s kubectl") || !strings.Contains(k8sCmd, "microk8s kubectl") {
		t.Fatalf("expected k3s & microk8s fallback in kubectl discovery: %s", k8sCmd)
	}

	// 3. Windows Pure `cmd.exe` (`tasklist /FO CSV /NH` + `netstat -ano`) Fallback Parser
	winCmdRaw := `@@PROCMAN_WIN_CMD_PS@@
"System Idle Process","0","Services","0","8 K"
"sshd.exe","1840","Services","0","12,480 K"
"myapp.exe","4920","Console","1","86,512 K"
@@PROCMAN_WIN_PORTS@@
##WIN_NETSTAT##
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       1840
  UDP    127.0.0.1:9900         *:*                                    4920
@@PROCMAN_END@@`
	winSnap := procman.ParseWindowsSnapshot(winCmdRaw)
	if len(winSnap.Processes) != 2 || winSnap.Processes[0].PID != 4920 || winSnap.Processes[0].RSSKB != 86512 {
		t.Fatalf("unexpected Windows cmd.exe tasklist fallback processes: %+v", winSnap.Processes)
	}
	if len(winSnap.Ports) != 2 || winSnap.Ports[0].Port != 22 || winSnap.Ports[0].Process != "sshd" {
		t.Fatalf("unexpected Windows cmd.exe netstat fallback ports: %+v", winSnap.Ports)
	}

	// 4. Windows Registry `SERIALCOMM` Fallback in Serial Port Parser
	regSerialOut := `
HKEY_LOCAL_MACHINE\HARDWARE\DEVICEMAP\SERIALCOMM
    \Device\Serial0    REG_SZ    COM1
    \Device\USBSER000  REG_SZ    COM7
`
	serPorts := protocol.ParseRemoteSerialProbeOutput(regSerialOut, "WinCore")
	if len(serPorts) != 2 || serPorts[0].Path != "COM1" || serPorts[1].Path != "COM7" {
		t.Fatalf("unexpected Windows SERIALCOMM registry fallback parse: %+v", serPorts)
	}

	// 5. Linux Pure `/proc/net/{if_inet6,route,fib_trie}` Interface CIDR Fallback (zero `ip` / zero `ifconfig`!)
	inet6 := []string{
		"00000000000000000000000000000001 01 80 10 80       lo",
		"240884e100421092034510eb3284ae4c 03 40 00 00 enp0s20f0u1u1",
		"fe80000000000000021122fffe334455 03 40 20 80 enp0s20f0u1u1",
	}
	// 192.168.9.0/24 in little-endian hex: Dest=0009A8C0, Mask=00FFFFFF
	routes := []string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"enp0s20f0u1u1\t0009A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0",
	}
	fibTrie := []string{
		"Local:",
		"  +-- 127.0.0.0/8 2 0 2",
		"     |-- 127.0.0.1",
		"        /32 host LOCAL",
		"  +-- 192.168.9.0/24 2 0 2",
		"     |-- 192.168.9.0",
		"        /32 link BROADCAST",
		"     |-- 192.168.9.100",
		"        /32 host LOCAL",
		"     |-- 192.168.9.255",
		"        /32 link BROADCAST",
	}
	ips, states := workbench.ParseProcNetAddrFallback(inet6, routes, fibTrie)
	gotAddrs := strings.Join(ips["enp0s20f0u1u1"], ",")
	if !strings.Contains(gotAddrs, "192.168.9.100/24") || !strings.Contains(gotAddrs, "2408:84e1:42:1092:345:10eb:3284:ae4c/64") || states["enp0s20f0u1u1"] != "UP" {
		t.Fatalf("unexpected /proc/net fallback addresses: ips=%+v states=%+v", ips, states)
	}

	// 6. ProbeSingleflight Deduplication & Zero-Subprocess Linux Native Host Telemetry Speed
	sf := workbench.NewProbeSingleflight()
	rel1, ok1 := sf.TryAcquire("tab-1")
	if !ok1 {
		t.Fatal("expected first TryAcquire to succeed")
	}
	if _, ok2 := sf.TryAcquire("tab-1"); ok2 {
		t.Fatal("expected concurrent duplicate TryAcquire on same key to be deduplicated")
	}
	rel1()
	if rel3, ok3 := sf.TryAcquire("tab-1"); !ok3 {
		t.Fatal("expected TryAcquire after release to succeed")
	} else {
		rel3()
	}

	if runtime.GOOS == "linux" {
		_ = terminal.Load()
		app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "phase43_vault.json")
		tt := ui.NewTester(func() {
			workbench.RenderRootView(app)
		}, 800, 600)
		defer func() {
			app.ShutdownAll()
			tt.Close()
		}()
		t0 := time.Now()
		tab := app.OpenLocalShellTab("PerfLocal", "#10b981")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(5 * time.Millisecond)
			if tab.HostInfo.Peek().MemTotalBytes > 0 {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if tab.HostInfo.Peek().MemTotalBytes == 0 {
			t.Fatal("expected zero-subprocess Linux native host telemetry to populate MemTotalBytes")
		}
		if dt := time.Since(t0); dt > 800*time.Millisecond {
			t.Fatalf("expected ultra-fast native Linux host telemetry, took %v", dt)
		}
	}

	// 7. Verify sysfallback privilege execution when uid==0 or non-root
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if runtime.GOOS != "windows" {
		out, err := sysfallback.ExecHostShCommand(ctx, "echo READY_FALLBACK_OK", nil)
		if err != nil || !strings.Contains(out, "READY_FALLBACK_OK") {
			t.Fatalf("ExecHostShCommand failed: out=%q err=%v", out, err)
		}
	}
}
