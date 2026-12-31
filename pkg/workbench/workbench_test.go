package workbench_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"image/png"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/vault"
)

func TestSVGIconsZeroUnsupportedFeatures(t *testing.T) {
	for i, svg := range workbench.AllIcons() {
		if svg == nil {
			t.Fatalf("icon #%d is nil", i)
		}
		if unsup := svg.Unsupported(); len(unsup) > 0 {
			t.Fatalf("icon #%d uses unsupported SVG features: %v", i, unsup)
		}
	}
}

func TestUnifiedBuiltinThemeZeroSeamAndHealthyDialogSpacing(t *testing.T) {
	_ = terminal.Load()

	cases := []struct {
		name     string
		wantDark bool
	}{
		{"Dracula", true},
		{"Catppuccin Mocha", true},
		{"Tokyo Night", true},
		{"Catppuccin Latte", false},
	}

	for _, tc := range cases {
		uiTh, termTh := workbench.DeriveWorkbenchTheme(tc.name)
		if uiTh.Dark != tc.wantDark {
			t.Fatalf("%s: expected Dark=%v, got %v", tc.name, tc.wantDark, uiTh.Dark)
		}
		if uiTh.Background != termTh.Background.SRGB() {
			t.Fatalf("%s: window Background %v != terminal Background %v",
				tc.name, uiTh.Background, termTh.Background.SRGB())
		}
		if uiTh.Spacing < 3.5 {
			t.Fatalf("%s: Spacing=%v would scale built-in overlay MaxWidth down excessively", tc.name, uiTh.Spacing)
		}
	}
}

func TestDefaultViewModeVTAndStrictProtocolCapabilityMatrix(t *testing.T) {
	app := workbench.NewAppState()
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
	}()

	// 1. Every default bookmark and NewConnDialogState must default to ViewModeVT ("vt"), never Hex!
	for _, bm := range app.Bookmarks.Peek() {
		if bm.DefaultMode != workbench.ViewModeVT {
			t.Fatalf("bookmark %q (%s) defaulted to %q; want ViewModeVT (%q)",
				bm.Name, bm.URI, bm.DefaultMode, workbench.ViewModeVT)
		}
	}
	if got := app.DraftState.InitialView.Peek(); got != string(workbench.ViewModeVT) {
		t.Fatalf("NewConnDialogState.InitialView = %q; want %q", got, workbench.ViewModeVT)
	}

	// 2. Verify authoritative protocol capability matrix across all protocol families
	sshCaps := workbench.CapabilitiesForURI("ssh://root@10.0.0.5:22")
	if sshCaps.DefaultView != workbench.ViewModeVT || len(sshCaps.AllowedViews) != 1 || sshCaps.AllowedViews[0] != workbench.ViewModeVT {
		t.Fatalf("SSH must allow ONLY [vt], got %+v", sshCaps.AllowedViews)
	}
	if sshCaps.SupportsView(workbench.ViewModeHex) || sshCaps.SupportsView(workbench.ViewModeSplit) || sshCaps.AllowXYModem || sshCaps.AllowBridge || sshCaps.AllowFraming || sshCaps.AllowPeers {
		t.Fatalf("SSH must strictly forbid Hex/Split/XYModem/Bridge/Framing/Peers: %+v", sshCaps)
	}
	if !sshCaps.AllowHostInfo || !sshCaps.AllowVFSFiler || !sshCaps.AllowSSHTunnel || !sshCaps.AllowLocalBar {
		t.Fatalf("SSH must enable HostInfo, VFSFiler, SSHTunnel, and LocalBar: %+v", sshCaps)
	}

	for _, vfsURI := range []string{"sftp://ops@10.0.0.5:22/", "ftp://10.0.0.5:21/", "tftp://10.0.0.5:69/"} {
		vc := workbench.CapabilitiesForURI(vfsURI)
		if !vc.IsPureVFS || vc.DefaultView != workbench.ViewModeVFS || vc.SanitizeView(workbench.ViewModeHex) != workbench.ViewModeVFS {
			t.Fatalf("%s must sanitize strictly to ViewModeVFS (never Hex): %+v", vfsURI, vc)
		}
		if vc.AllowPacketTx || vc.AllowBridge || vc.AllowFraming || vc.AllowHostInfo {
			t.Fatalf("%s must forbid raw packet/tunnel/host features: %+v", vfsURI, vc)
		}
	}

	serialCaps := workbench.CapabilitiesForURI("serial:///dev/ttyUSB0?baud=115200")
	if serialCaps.DefaultView != workbench.ViewModeVT || !serialCaps.AllowHex || !serialCaps.AllowSplit || !serialCaps.AllowSerialPin || !serialCaps.AllowXYModem || !serialCaps.AllowFraming || !serialCaps.AllowBridge {
		t.Fatalf("serial capabilities mismatch: %+v", serialCaps)
	}
	if serialCaps.AllowHostInfo || serialCaps.AllowPeers || serialCaps.AllowNetForward || serialCaps.AllowSSHTunnel {
		t.Fatalf("serial must forbid HostInfo/Peers/NetForward/SSHTunnel: %+v", serialCaps)
	}
	if !serialCaps.AllowVFSFiler || !serialCaps.AllowSerialVFS {
		t.Fatalf("serial must enable Graphical Serial VFS Filer & SerialVFS transfer: %+v", serialCaps)
	}

	telnetCaps := workbench.CapabilitiesForURI("telnet://10.0.0.8:23")
	if telnetCaps.DefaultView != workbench.ViewModeVT || !telnetCaps.SupportsView(workbench.ViewModeHex) {
		t.Fatalf("telnet must default to VT and support Hex: %+v", telnetCaps)
	}

	tcpCliCaps := workbench.CapabilitiesForURI("tcp://127.0.0.1:9000")
	tcpSrvCaps := workbench.CapabilitiesForURI("tcp-listen://127.0.0.1:9000")
	if tcpCliCaps.AllowPeers || tcpCliCaps.AllowBroadcast {
		t.Fatalf("tcp client must not expose server Peers/Broadcast: %+v", tcpCliCaps)
	}
	if !tcpSrvCaps.AllowPeers || !tcpSrvCaps.AllowBroadcast || tcpSrvCaps.DefaultView != workbench.ViewModeVT {
		t.Fatalf("tcp-listen server must default to VT and enable Peers/Broadcast: %+v", tcpSrvCaps)
	}
}

func TestSSHForbidsHexAndUDPSupportsVTSplitHexModes(t *testing.T) {
	_ = terminal.Load()

	sshAddr, stopSSH := startTelemetrySSHServer(t)
	defer stopSSH()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	app.SyncKnownHostsPathWithVault()
	app.SetExperimentalFeatures(true)
	defer app.SetExperimentalFeatures(false)
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// 1. Open an SSH session requesting unsupported ViewModeHex -> must auto-sanitize to ViewModeVT!
	app.OpenProtocolSessionAsync("ProdSSH", "ssh://ops:secret@"+sshAddr+"?auth_method=password&inject_osc=false", "#38bdf8", workbench.ViewModeHex, nil, nil)

	var sshTab *workbench.TabSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if tb.Title.Peek() == "ProdSSH" && tb.Session() != nil {
				sshTab = tb
				break
			}
		}
		if sshTab != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sshTab == nil {
		t.Fatal("expected ProdSSH tab to connect")
	}
	if got := sshTab.Mode.Peek(); got != string(workbench.ViewModeVT) {
		t.Fatalf("SSH tab opened with unsupported Hex mode was not sanitized to VT: got %q", got)
	}
	if _, hasPlotterChip := tt.Find("Plotter"); hasPlotterChip {
		t.Fatal("Plotter mode has been removed and must NEVER render")
	}
	if _, hasXY := tt.Find("X/YModem"); hasXY {
		t.Fatal("SSH tab must NEVER render UART X/YModem status button")
	}

	// 2. Open a Raw UDP tab, verify it defaults to VT, supports Hex mode, and NEVER renders Plotter!
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	app.SetLanguage("en")
	app.OpenProtocolSessionAsync("TelemetryUDP", "udp-listen://127.0.0.1:0", "#f59e0b", "", nil, nil)
	var udpTab *workbench.TabSession
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(20 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if tb.Title.Peek() == "TelemetryUDP" && tb.Session() != nil {
				udpTab = tb
				break
			}
		}
		if udpTab != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if udpTab == nil {
		t.Fatal("expected TelemetryUDP tab to connect")
	}
	if got := udpTab.Mode.Peek(); got != string(workbench.ViewModeVT) {
		t.Fatalf("TelemetryUDP with empty mode should default to VT, got %q", got)
	}
	if _, hasPlotter := tt.Find("Plotter"); hasPlotter {
		t.Fatal("UDP tab must NEVER render removed Plotter mode chip")
	}

	// Switch to Hex via mode chip click and send frames cleanly
	if err := tt.Click("Hex"); err != nil {
		t.Fatalf("Click Hex chip on UDP tab failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)

	udpAddr := udpTab.Session().(protocol.ServerSession).ListenAddr()
	sender, err := app.Registry.OpenURI(ctx, "udp://"+udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	_ = sender.(protocol.PacketSession).SendFrame(ctx, []byte("HELLO-UDP-HEX\n"), protocol.SendOptions{})
	tt.Advance(50 * time.Millisecond)
	if img := tt.Image(); img == nil {
		t.Fatal("expected non-nil rendered image on UDP Hex tab")
	}
}

func TestHostSystemMonitorDiskNetworkAndRemoteSSHProbe(t *testing.T) {
	_ = terminal.Load()

	// 1. Unit-test POSIX host telemetry parser (CPU delta %, Memory/Swap, Disk Space, Network IP & RX/TX rate)
	delta := workbench.NewHostDeltaState()
	t0 := time.Now()
	sample1 := `@@HOST@@
fpga-edge-01
Linux 6.6.32-xlnx aarch64
Ubuntu 24.04.1 LTS
@@UPTIME@@
86520.50 170000.00
@@LOAD@@
0.42 0.38 0.25 1/312 9912
@@CORES@@
4
@@CPUSTAT@@
cpu  1000 0 500 8500 0 0 0 0 0 0
@@MEM@@
MemTotal:       16384000 kB
MemFree:         4096000 kB
MemAvailable:   10240000 kB
SwapTotal:       2097152 kB
SwapFree:        1572864 kB
@@DISK@@
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/nvme0n1p2   104857600  41943040  62914560      40% /
/dev/sda1        524288000 131072000 393216000      25% /data/fpga
overlay            1048576    262144    786432      25% /etc/resolv.conf
tmpfs              8192000      1024   8190976       1% /run
@@NETDEV@@
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   10000      50    0    0    0     0          0         0    10000      50    0    0    0     0       0          0
  eth0: 1000000    1200    0    0    0     0          0         0  2000000    1500    0    0    0     0       0          0
@@NETADDR@@
2: eth0    inet 172.16.7.205/24 brd 172.16.7.255 scope global eth0
1: lo    inet 127.0.0.1/8 scope host lo
`
	_ = workbench.ParsePOSIXHostProbeOutput(sample1, delta, t0)

	// Sample 2 one second later: CPU busy rose by +250 out of +1000 total jiffies (25.0%), eth0 RX +512KB/s, TX +1MB/s
	sample2 := strings.ReplaceAll(sample1,
		"cpu  1000 0 500 8500 0 0 0 0 0 0",
		"cpu  1200 0 550 9250 0 0 0 0 0 0",
	)
	sample2 = strings.ReplaceAll(sample2,
		"  eth0: 1000000    1200    0    0    0     0          0         0  2000000",
		"  eth0: 1524288    1600    0    0    0     0          0         0  3048576",
	)
	snap := workbench.ParsePOSIXHostProbeOutput(sample2, delta, t0.Add(1*time.Second))

	if snap.Hostname != "fpga-edge-01" || snap.CPUCores != 4 {
		t.Fatalf("unexpected system identity: %+v", snap)
	}
	if !snap.HasCPUPct || snap.CPUUsagePct < 24.9 || snap.CPUUsagePct > 25.1 {
		t.Fatalf("expected 25.0%% delta CPU usage, got %.2f%% (has=%v)", snap.CPUUsagePct, snap.HasCPUPct)
	}
	if len(snap.Disks) != 2 || snap.Disks[0].Mount != "/" || snap.Disks[1].Mount != "/data/fpga" {
		t.Fatalf("expected 2 real disks (/ and /data/fpga, filtering tmpfs & /etc/resolv.conf), got %+v", snap.Disks)
	}
	if len(snap.Nets) < 2 || snap.Nets[0].Name != "eth0" || len(snap.Nets[0].Addrs) == 0 || snap.Nets[0].Addrs[0] != "172.16.7.205/24" {
		t.Fatalf("expected eth0 first with IP 172.16.7.205/24, got %+v", snap.Nets)
	}
	if snap.Nets[0].RXRateBps < 500000 || snap.Nets[0].TXRateBps < 1000000 {
		t.Fatalf("expected live RX/TX B/s throughput rates on eth0, got RX=%.1f TX=%.1f", snap.Nets[0].RXRateBps, snap.Nets[0].TXRateBps)
	}

	// 2. Live UI integration test with an active SSH session probing remote host telemetry over multiplexed exec!
	sshAddr, stopSSH := startTelemetrySSHServer(t)
	defer stopSSH()

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault_host.json")
	app.SyncKnownHostsPathWithVault()
	app.SetExperimentalFeatures(false)
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	app.OpenProtocolSessionAsync("SSH-EdgeNode", "ssh://ops:secret@"+sshAddr+"?auth_method=password&inject_osc=false", "#38bdf8", workbench.ViewModeVT, nil, nil)

	deadline := time.Now().Add(10 * time.Second)
	foundHost := false
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if _, ok := tt.Find("rk-xczu15eg-node"); ok {
			foundHost = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !foundHost {
		t.Fatal("expected Host Info panel to display remote SSH hostname 'rk-xczu15eg-node', disk '/data/bitstreams', and NIC 'eth0'")
	}
	if _, ok := tt.Find("/data/bitstreams"); !ok {
		t.Fatal("expected remote SSH disk mount '/data/bitstreams' to be rendered in Host Info panel")
	}
	if _, ok := tt.Find("172.16.7.205/24"); !ok {
		t.Fatal("expected remote SSH network IP '172.16.7.205/24' to be rendered in Host Info panel")
	}
}

func TestFilerShowHideHiddenFilesAndCommandHistoryAutocomplete(t *testing.T) {
	_ = terminal.Load()

	// Prepare temp workspace directory with normal files AND hidden dotfiles
	filerRoot := t.TempDir()
	_ = os.WriteFile(filepath.Join(filerRoot, "visible_report.txt"), []byte("hello"), 0644)
	_ = os.WriteFile(filepath.Join(filerRoot, ".hidden_env"), []byte("SECRET=1"), 0600)
	_ = os.Mkdir(filepath.Join(filerRoot, ".ssh_config_dir"), 0700)

	vaultPath := filepath.Join(t.TempDir(), "vault_filer_hist.json")
	app := workbench.NewAppState()
	app.VaultPath = vaultPath
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	app.BindFilerToLocal(filerRoot)
	tt.Advance(40 * time.Millisecond)

	// 1. By default FilerShowHidden is false: normal files & ".." show, dotfiles are hidden!
	if app.FilerShowHidden.Peek() {
		t.Fatal("expected FilerShowHidden to default to false")
	}
	if _, ok := tt.Find("visible_report.txt"); !ok {
		t.Fatal("expected visible_report.txt to appear in Filer")
	}
	if _, ok := tt.Find(".."); !ok {
		t.Fatal("expected parent directory '..' to remain visible when hidden files are off")
	}
	if _, ok := tt.Find(".hidden_env"); ok {
		t.Fatal("expected .hidden_env dotfile to be hidden when FilerShowHidden is false")
	}

	// Click the 1-click eye button ("Show Hidden Files (.*)") in Filer toolbar!
	if err := tt.Click("显示隐藏文件 (.*)"); err != nil {
		t.Fatalf("Click Filer Show Hidden Files button failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)

	if !app.FilerShowHidden.Peek() {
		t.Fatal("expected FilerShowHidden to become true after toggle")
	}
	if _, ok := tt.Find(".hidden_env"); !ok {
		t.Fatal("expected .hidden_env dotfile to appear immediately when FilerShowHidden is true")
	}
	if _, ok := tt.Find(".ssh_config_dir"); !ok {
		t.Fatal("expected .ssh_config_dir hidden folder to appear when FilerShowHidden is true")
	}

	// 2. Command Input History, Sensitive Filter & Shell Prompt Prefix Extraction
	app.RecordCommandHistory("kubectl get pods -A")
	app.RecordCommandHistory("kubectl logs -f deploy/gateway")
	app.RecordCommandHistory("[sudo] password for ops: supersecret")
	app.RecordCommandHistory("api_key=should_never_be_saved")

	matches := workbench.MatchCommandHistory(app.CommandHistory.Peek(), "kube", 5)
	if len(matches) != 2 || matches[0] != "kubectl logs -f deploy/gateway" || matches[1] != "kubectl get pods -A" {
		t.Fatalf("unexpected MRU prefix history matches: %+v", matches)
	}
	for _, h := range app.CommandHistory.Peek() {
		if strings.Contains(h, "supersecret") || strings.Contains(h, "api_key=") {
			t.Fatalf("sensitive line leaked into CommandHistory: %q", h)
		}
	}

	if got, ok := workbench.ExtractShellPromptCommand("r00t@windows12:~/proj$ kube"); !ok || got != "kube" {
		t.Fatalf("ExtractShellPromptCommand failed on bash prompt: got=%q ok=%v", got, ok)
	}
	if _, ok := workbench.ExtractShellPromptCommand("[sudo] password for r00t: abc"); ok {
		t.Fatal("ExtractShellPromptCommand must reject password prompts")
	}

	// Verify Vault persists CommandHistory + ShowHiddenFiles
	if err := app.SaveVault(); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	loaded, _, err := vault.Load(vaultPath, "")
	if err != nil {
		t.Fatalf("vault.Load failed: %v", err)
	}
	if loaded.ShowHiddenFiles == nil || !*loaded.ShowHiddenFiles {
		t.Fatal("expected ShowHiddenFiles=true to persist in vault.json")
	}
	if len(loaded.CommandHistory) == 0 || loaded.CommandHistory[0] != "kubectl logs -f deploy/gateway" {
		t.Fatalf("expected CommandHistory MRU to persist in vault.json, got %+v", loaded.CommandHistory)
	}

	// 3. Test Local Command Bar ComboboxBase UI + VT Terminal Prompt Suggestion Strip 1-click completion
	app.OpenLocalShellTab("r00t@windows12:~", "#50fa7b")
	tt.Advance(40 * time.Millisecond)
	shellTab := app.ActiveTab()
	if shellTab == nil {
		t.Fatal("expected active shell tab")
	}
	// First test VT Terminal Prompt History Suggestion Strip in default Remote VT mode (LocalComposerOn=false)
	shellTab.TermPromptPrefix.Set("kubectl logs")
	shellTab.TermSuggestions.Set([]string{"kubectl logs -f deploy/gateway"})
	tt.Advance(35 * time.Millisecond)

	if _, ok := tt.Find("kubectl logs -f deploy/gateway"); !ok {
		t.Fatal("expected VT Terminal Prompt History Suggestion pill 'kubectl logs -f deploy/gateway' to render")
	}
	if err := tt.Click("kubectl logs -f deploy/gateway"); err != nil {
		t.Fatalf("Click VT prompt history completion pill failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)

	// Now enable Local Command Bar and verify ComboboxBase + Command History popover button render
	shellTab.LocalComposerOn.Set(true)
	tt.Advance(35 * time.Millisecond)
	if _, ok := tt.Find("Command History"); !ok {
		t.Fatal("expected Local Command Bar 'Command History' button & ComboboxBase to render")
	}
}

func TestHeadlessWorkbenchSquareCornersUnclampedDialogsTunnelAndMultiLanguage(t *testing.T) {
	_ = terminal.Load()

	app := workbench.NewAppState()
	vaultFile := filepath.Join(t.TempDir(), "test_vault.json")
	app.VaultPath = vaultFile
	app.SetExperimentalFeatures(true)
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// 1. Apply Dracula theme & Chinese ("zh-CN") UI, and verify 0px square outer corners!
	app.ApplyBuiltinTheme("Dracula")
	app.SetLanguage("zh-CN")
	app.OpenLocalShellTab("r00t@windows12:~", "#50fa7b")
	tt.Advance(60 * time.Millisecond)

	img := tt.Image()
	if img == nil {
		t.Fatal("Tester.Image() returned nil")
	}
	b := img.Bounds()
	for _, corner := range [][2]int{
		{b.Min.X, b.Min.Y},
		{b.Max.X - 1, b.Min.Y},
		{b.Min.X, b.Max.Y - 1},
		{b.Max.X - 1, b.Max.Y - 1},
	} {
		_, _, _, a := img.At(corner[0], corner[1]).RGBA()
		if a != 0xffff {
			t.Fatalf("expected crisp 0px square opaque pixel at outer corner (%d,%d), got alpha=%#x", corner[0], corner[1], a)
		}
	}

	if !tt.DragRegionAt(ui.Point{X: 700, Y: 14}) {
		t.Fatal("expected center of custom 28px title/menu bar to be a window drag region")
	}
	if runtime.GOOS != "darwin" {
		maxRect := tt.MaximizeButton()
		if maxRect.W <= 0 || maxRect.H <= 0 {
			t.Fatalf("expected custom MaximizeButton rect to be registered, got %+v", maxRect)
		}
	}

	// Capture main Chinese workbench screenshot (showing Host Monitor + Filer with dotfiles hidden + VT terminal)
	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_host_monitor_workbench.png"))
	}

	// 2. Open "New Multi-Protocol Connection..." in Simplified Chinese and verify ZERO dialog squishing or footer overlap!
	if err := tt.Click("会话"); err != nil {
		t.Fatalf("Click Chinese Session menu ('会话') failed: %v", err)
	}
	if err := tt.Click("新建多协议连接…"); err != nil {
		t.Fatalf("Click '新建多协议连接…' failed: %v", err)
	}
	tt.Advance(32 * time.Millisecond)
	if !app.NewConnOpen.Peek() {
		t.Fatal("expected NewConnOpen signal to become true")
	}

	saveChkRect, okSave := tt.Find("保存至会话管理加密库")
	cancelRect, okCancel := tt.Find("取消")
	connectRect, okConnect := tt.Find("立即连接")
	if !okSave || !okCancel || !okConnect {
		t.Fatalf("expected footer controls to be visible: save=%v cancel=%v connect=%v", okSave, okCancel, okConnect)
	}
	dialogInnerSpan := (connectRect.X + connectRect.W) - saveChkRect.X
	if dialogInnerSpan < 580 {
		t.Fatalf("dialog is squished! inner footer span = %.1f DIPs (want >= 580 DIPs inside 680px DialogBase)", dialogInnerSpan)
	}
	if saveChkRect.X+saveChkRect.W > cancelRect.X-12 {
		t.Fatalf("footer checkbox %+v overlaps or crowds Cancel button %+v", saveChkRect, cancelRect)
	}
	if cancelRect.X+cancelRect.W > connectRect.X-4 {
		t.Fatalf("Cancel button %+v overlaps Connect button %+v", cancelRect, connectRect)
	}

	// On SSH (default driver), Framing tab must NOT appear; switching to raw-tcp exposes Framing tab!
	if _, hasFramingOnSSH := tt.Find("分帧拆包与 CRC"); hasFramingOnSSH {
		t.Fatal("Framing & CRC tab should be hidden when SSH driver is selected")
	}
	app.DraftState.SelectedDriver.Set("raw-tcp")
	tt.Advance(24 * time.Millisecond)
	if err := tt.Click("分帧拆包与 CRC"); err != nil {
		t.Fatalf("Click '分帧拆包与 CRC' tab on raw-tcp failed: %v", err)
	}
	tt.Advance(20 * time.Millisecond)
	if err := tt.Click("基础连接参数"); err != nil {
		t.Fatalf("Click '基础连接参数' tab failed: %v", err)
	}
	tt.Advance(20 * time.Millisecond)

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_new_conn_dialog.png"))
	}

	if err := tt.Click("关闭"); err != nil {
		t.Fatalf("Click '关闭' on New Connection dialog failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	// 3. Open Tunnel Bidirectional Relay Studio Dialog in Chinese and verify unclamped 720px layout!
	if err := tt.Click("工具"); err != nil {
		t.Fatalf("Click top '工具' menu failed: %v", err)
	}
	if err := tt.Click("网络审计、抓包与隧道共享"); err != nil {
		t.Fatalf("Click '网络审计、抓包与隧道共享' submenu failed: %v", err)
	}
	if err := tt.Click("隧道与链式转发…"); err != nil {
		t.Fatalf("Click '隧道与链式转发…' menu item failed: %v", err)
	}
	tt.Advance(32 * time.Millisecond)
	if !app.RelayDialogOpen.Peek() {
		t.Fatal("expected RelayDialogOpen to become true")
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_tunnel_relay_dialog.png"))
	}

	if err := tt.Click("取消"); err != nil {
		t.Fatalf("Cancel Tunnel Relay Studio failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)

	// 4. Test Live Open Tab <-> Open Tab Tunnel Cross-Bridge with real UDP sockets (opened in default VT mode!)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	extPeerB, err := app.Registry.OpenURI(ctx, "udp-listen://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer extPeerB.Close()
	extBAddr := extPeerB.(protocol.ServerSession).ListenAddr()

	app.OpenProtocolSessionAsync("BridgeSideA", "udp-listen://127.0.0.1:0", "#06b6d4", workbench.ViewModeVT, nil, nil)
	app.OpenProtocolSessionAsync("BridgeSideB", "udp://"+extBAddr, "#f59e0b", workbench.ViewModeVT, nil, nil)

	var tabA, tabB *workbench.TabSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(20 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if tb.Title.Peek() == "BridgeSideA" && tb.ProtoSess != nil {
				tabA = tb
			}
			if tb.Title.Peek() == "BridgeSideB" && tb.ProtoSess != nil {
				tabB = tb
			}
		}
		if tabA != nil && tabB != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tabA == nil || tabB == nil {
		t.Fatal("expected BridgeSideA and BridgeSideB tabs to connect")
	}

	if err := app.StartTabBridge(tabA.ID, tabB.ID, relay.DirBidirectional); err != nil {
		t.Fatalf("StartTabBridge failed: %v", err)
	}
	tt.Advance(24 * time.Millisecond)

	sideAAddr := tabA.ProtoSess.(protocol.ServerSession).ListenAddr()
	extSenderA, err := app.Registry.OpenURI(ctx, "udp://"+sideAAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer extSenderA.Close()

	wantBridgePayload := []byte("MYTERM-LIVE-TAB-BRIDGE-OK")
	if err := extSenderA.(protocol.PacketSession).SendFrame(ctx, wantBridgePayload, protocol.SendOptions{}); err != nil {
		t.Fatal(err)
	}

	for {
		f, rErr := extPeerB.(protocol.PacketSession).RecvFrame(ctx)
		if rErr != nil {
			t.Fatalf("expected bridged packet on extPeerB: %v", rErr)
		}
		if f.Direction == protocol.DirRX {
			if !bytes.Equal(f.Payload, wantBridgePayload) {
				t.Fatalf("bridged payload mismatch: got %q, want %q", f.Payload, wantBridgePayload)
			}
			break
		}
	}

	// 5. Switch live at runtime across Japanese -> Traditional Chinese -> English with ZERO restart!
	for _, lang := range []string{"ja", "zh-TW", "en"} {
		app.SetLanguage(lang)
		tt.Advance(24 * time.Millisecond)
	}
	if _, ok := tt.Find("Session"); !ok {
		t.Fatal("expected top menu to switch live to English ('Session')")
	}

	// Focus BridgeSideA (udp-listen:// server tab where AllowPeers=true) so Peers panel is shown
	app.SetActiveTab(tabA.ID)
	tt.Advance(24 * time.Millisecond)
	// Verify 5-zone Drag-and-Drop docking in English mode too
	peersRect, ok1 := tt.Find("Peers")
	filerRect, ok2 := tt.Find("QuickBar")
	if !ok1 || !ok2 {
		t.Fatalf("expected to locate Peers (%v) and Filer (%v) for Drag-and-Drop", ok1, ok2)
	}
	tt.Drag(
		ui.Point{X: peersRect.X + peersRect.W/2, Y: peersRect.Y + peersRect.H/2},
		ui.Point{X: filerRect.X + filerRect.W/2, Y: filerRect.Y + filerRect.H/2 + 40},
	)
	tt.Advance(24 * time.Millisecond)
	if z := app.PanelZones.Peek()[workbench.PanelPeers]; z != workbench.ZoneLeftBottom {
		t.Fatalf("expected drag-and-drop to dock Peers into ZoneLeftBottom, got %s", z)
	}
}

func startTelemetrySSHServer(t *testing.T) (string, func()) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "ops" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	mockProbeOut := `@@HOST@@
rk-xczu15eg-node
Linux 6.6.40-xilinx-zynqmp aarch64
Ubuntu 24.04 LTS
@@UPTIME@@
172980.00 600000.00
@@LOAD@@
0.31 0.28 0.19 1/240 4102
@@CORES@@
4
@@CPUSTAT@@
cpu  2400 0 800 16800 0 0 0 0 0 0
@@MEM@@
MemTotal:        8192000 kB
MemFree:         2048000 kB
MemAvailable:    5120000 kB
SwapTotal:       1048576 kB
SwapFree:        1048576 kB
@@DISK@@
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/mmcblk0p2    65536000  19660800  45875200      30% /
/dev/nvme0n1p1   262144000  52428800 209715200      20% /data/bitstreams
@@NETDEV@@
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 94371840   82000    0    0    0     0          0         0 41943040   45000    0    0    0     0       0          0
@@NETADDR@@
2: eth0    inet 172.16.7.205/24 brd 172.16.7.255 scope global eth0
`

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, inReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func(in <-chan *ssh.Request) {
						for r := range in {
							switch r.Type {
							case "pty-req", "window-change":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
							case "shell":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("Welcome to rk-xczu15eg-node\r\nops@rk-xczu15eg:~$ "))
							case "exec":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								_, _ = ch.Write([]byte(mockProbeOut))
								_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								_ = ch.Close()
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}(inReqs)
				}
			}(nc)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func saveTesterPNG(t *testing.T, tt *ui.Tester, outPath string) {
	t.Helper()
	img := tt.Image()
	if img == nil {
		t.Fatal("Tester.Image() returned nil")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}


func TestSettingsCenterDataManagementAndDataProtectionFirewall(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "secure_vault.json")
	exportDir := filepath.Join(tmpDir, "exports")

	app := workbench.NewAppState()
	app.VaultPath = vaultPath
	app.Settings.DefaultLogDir.Set(exportDir)
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	// Add a bookmark containing an embedded password & token to verify UI Credential Masking!
	curBMs := app.Bookmarks.Peek()
	curBMs = append(curBMs, workbench.Bookmark{
		ID:          "bm-secret-ssh",
		Name:        "Bastion With Secret",
		Group:       "Security Test",
		URI:         "ssh://admin:MyPlaintextSecret99@172.16.7.205:22?token=SecretTok888",
		BadgeHex:    "#a855f7",
		DefaultMode: workbench.ViewModeVT,
	})
	app.Bookmarks.Set(curBMs)

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.ApplyBuiltinTheme("Dracula")
	app.SetLanguage("zh-CN")
	app.OpenLocalShellTab("r00t@windows12:~", "#50fa7b")
	tt.Advance(45 * time.Millisecond)

	// 1. Verify UI Credential Masking hides embedded URI password & token on screen!
	if _, leaked := tt.Find("ssh://admin:MyPlaintextSecret99@172.16.7.205:22?token=SecretTok888"); leaked {
		t.Fatal("Explorer leaked plaintext URI password on screen while MaskCredentialsInUI=true!")
	}
	maskedURI := app.DisplayURIPeek("ssh://admin:MyPlaintextSecret99@172.16.7.205:22?token=SecretTok888")
	if strings.Contains(maskedURI, "MyPlaintextSecret99") || strings.Contains(maskedURI, "SecretTok888") {
		t.Fatalf("DisplayURIPeek failed to mask secrets: %q", maskedURI)
	}

	// 2. Open Settings Center via header "Settings" button and encrypt Vault with AES-256-GCM Master Key!
	if err := tt.Click("设置"); err != nil {
		t.Fatalf("Click header '设置' button failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if !app.Settings.DialogOpen.Peek() {
		t.Fatal("expected Settings dialog to open")
	}

	if err := app.SetOrRotateMasterPassword("", "Fortress#Key!2026"); err != nil {
		t.Fatalf("SetOrRotateMasterPassword failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if !app.VaultEncrypted.Peek() {
		t.Fatal("expected VaultEncrypted signal to become true")
	}

	// Rotate Master Password & verify wrong current password fails
	if err := app.SetOrRotateMasterPassword("WrongOldKey", "NewKey#2027"); err == nil {
		t.Fatal("expected SetOrRotateMasterPassword with wrong current password to fail")
	}
	if err := app.SetOrRotateMasterPassword("Fortress#Key!2026", "Rotated#Master!2027"); err != nil {
		t.Fatalf("key rotation failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_settings_security.png"))
	}

	// 3. Switch across General & Terminal tabs and apply live typography + UI zoom changes
	if err := tt.Click("终端与协议"); err != nil {
		t.Fatalf("Click '终端与协议' tab failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	app.Settings.FontSizeStr.Set("15")
	app.Settings.MinContrastStr.Set("4.5")
	app.Settings.UIZoomStr.Set("105")
	app.ApplyTerminalSettingsLive()
	tt.Advance(25 * time.Millisecond)

	// 4. Switch to Data & Backup tab, test DLP-redacted CSV/JSONL/HexDump exports & sanitized .mytermvault backup!
	if err := tt.Click("数据管理与备份"); err != nil {
		t.Fatalf("Click '数据管理与备份' tab failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_settings_data_backup.png"))
	}

	// Populate active tab with frames containing sensitive Bearer token & password, then export CSV + JSONL + HexDump
	activeTab := app.ActiveTab()
	activeTab.Frames.Set([]workbench.FrameRow{
		{
			Seq:        1,
			TimeText:   "17:55:01.000100",
			DeltaText:  "+120 µs",
			Direction:  protocol.DirTX,
			PeerAddr:   "172.16.7.205:9000",
			Length:     48,
			HexPreview: "41 75 74 68",
			ASCIIText:  "Authorization: Bearer SecretBearerToken999",
			CRCStatus:  "ok",
			CRCDetail:  "crc16-modbus OK",
			Raw:        []byte("Authorization: Bearer SecretBearerToken999\r\n"),
		},
	})

	for _, fmtType := range []workbench.ExportFormat{
		workbench.ExportCSV,
		workbench.ExportJSONL,
		workbench.ExportHexDump,
		workbench.ExportRawBin,
	} {
		outFile, cnt, err := app.ExportTabDataToFile(activeTab, fmtType, "")
		if err != nil || cnt != 1 {
			t.Fatalf("ExportTabDataToFile(%s) failed: cnt=%d err=%v", fmtType, cnt, err)
		}
		exportedBytes, rErr := os.ReadFile(outFile)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if strings.Contains(string(exportedBytes), "SecretBearerToken999") {
			t.Fatalf("DLP redaction failed on %s export! Leaked token in:\n%s", fmtType, string(exportedBytes))
		}
	}

	// Export Team-Share Sanitized + Encrypted Backup Bundle (.mytermvault), then shred & re-import!
	bundlePath := filepath.Join(exportDir, "team_bundle.mytermvault")
	if _, err := app.ExportVaultBackupToFile(bundlePath, "BundlePass#1", true); err != nil {
		t.Fatalf("ExportVaultBackupToFile failed: %v", err)
	}

	// Test Incognito History toggle (RecordHistory = false)
	app.Settings.RecordHistory.Set(false)
	app.RecordCommandHistory("incognito-command-must-not-record")
	for _, h := range app.CommandHistory.Peek() {
		if h == "incognito-command-must-not-record" {
			t.Fatal("incognito mode recorded command history when RecordHistory=false")
		}
	}
	app.Settings.RecordHistory.Set(true)

	// Close Settings dialog
	app.Settings.DialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// 5. Test Terminal Paste Safety Firewall intercepting destructive / multi-line paste!
	intercepted := app.InterceptOrAllowPaste(activeTab, "sudo rm -rf /var/log\necho done\n", false)
	if !intercepted || !app.Settings.PasteGuardOpen.Peek() {
		t.Fatal("expected Paste Safety Firewall to intercept multi-line rm -rf paste and open PasteGuardDialog")
	}
	tt.Advance(35 * time.Millisecond)

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_paste_firewall.png"))
	}

	if err := tt.Click("剥离尾部换行符"); err != nil {
		t.Fatalf("Click '剥离尾部换行符' in PasteGuardDialog failed: %v", err)
	}
	tt.Advance(20 * time.Millisecond)
	if strings.HasSuffix(app.Settings.PasteGuardText.Peek(), "\n") {
		t.Fatal("expected trailing newline to be stripped in PasteGuardText")
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatalf("Cancel PasteGuardDialog failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)

	// 6. Test Idle Workspace Auto-Lock & Cryptographic Emergency Shred + Backup Merge Import
	app.Settings.AutoLockMinStr.Set("5")
	if !app.CheckIdleAutoLock(time.Now().Add(6 * time.Minute)) || !app.ScreenLocked.Peek() {
		t.Fatal("expected CheckIdleAutoLock to lock screen after 6 minutes when AutoLockMinStr=5")
	}
	app.ScreenLocked.Set(false)

	if err := app.EmergencyShredAndResetVault(); err != nil {
		t.Fatalf("EmergencyShredAndResetVault failed: %v", err)
	}
	if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
		t.Fatal("expected vault.json to be securely wiped and unlinked from disk")
	}

	mergedCnt, sanitized, err := app.ImportVaultBackupFromFile(bundlePath, "BundlePass#1", true)
	if err != nil || !sanitized || mergedCnt < 1 {
		t.Fatalf("ImportVaultBackupFromFile failed: cnt=%d sanitized=%v err=%v", mergedCnt, sanitized, err)
	}
	foundImported := false
	for _, b := range app.Bookmarks.Peek() {
		if b.ID == "bm-secret-ssh" {
			foundImported = true
			if strings.Contains(b.URI, "MyPlaintextSecret99") || strings.Contains(b.URI, "SecretTok888") {
				t.Fatalf("sanitized backup leaked secret into imported bookmark URI: %s", b.URI)
			}
		}
	}
	if !foundImported {
		t.Fatal("expected bm-secret-ssh to be restored via merge import")
	}
}

func TestEnterReconnectAutoCollapseCellsSplitCurrentTargetHotkeysAndLiveTypingHistory(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault_phase10.json")

	// Start an interactive TCP BusyBox-style mock device server that can disconnect (simulating `# reboot`)
	// and accept clean reconnections + multi-pane same-target split connections!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu       sync.Mutex
		conns    []net.Conn
		rxByConn = make(map[int]*bytes.Buffer)
	)
	go func() {
		idx := 0
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			mu.Lock()
			myID := idx
			idx++
			conns = append(conns, c)
			buf := &bytes.Buffer{}
			rxByConn[myID] = buf
			mu.Unlock()

			_, _ = c.Write([]byte("PlutoSDR BusyBox v1.36.1 (ttyACM0)\r\n# ls\r\nai_workspace  coredump  Documents\r\n# "))
			go func(conn net.Conn, b *bytes.Buffer) {
				tmp := make([]byte, 256)
				for {
					n, rErr := conn.Read(tmp)
					if n > 0 {
						mu.Lock()
						b.Write(tmp[:n])
						mu.Unlock()
						// Echo back like a real PTY/UART shell
						_, _ = conn.Write(tmp[:n])
					}
					if rErr != nil {
						return
					}
				}
			}(c, buf)
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	targetURI := "tcp://" + ln.Addr().String()

	app := workbench.NewAppState()
	app.VaultPath = vaultPath
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.ApplyBuiltinTheme("Dracula")
	app.SetLanguage("zh-CN")

	tab := app.OpenProtocolSessionAsync("serial:///dev/ttyACM0", targetURI, "#38bdf8", workbench.ViewModeVT, nil, nil)
	origTabID := tab.ID

	// Wait for initial connection & prompt
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if tab.Session() != nil && !tab.Connecting.Peek() && tab.Term != nil && strings.Contains(tab.Term.Text(), "BusyBox") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tab.Session() == nil || tab.Term == nil {
		t.Fatalf("expected initial connection to %s, state=%s", targetURI, tab.StateText.Peek())
	}

	// =========================================================================
	// 1. Disconnect + Press Enter Directly on Page to Reconnect In-Place!
	// =========================================================================
	// Simulate `# reboot` closing the remote UART/TCP connection
	mu.Lock()
	firstConn := conns[0]
	mu.Unlock()
	_ = firstConn.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if tab.Disconnected.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !tab.Disconnected.Peek() {
		t.Fatalf("expected tab.Disconnected=true after remote disconnect, state=%s", tab.StateText.Peek())
	}
	tt.Advance(30 * time.Millisecond)

	if _, ok := tt.Find("立即重连 (Enter)"); !ok {
		t.Fatal("expected floating Reconnect card button '立即重连 (Enter)' to render on disconnected tab")
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_disconnected_enter_reconnect.png"))
	}

	// Press bare Enter directly on the page -> must reconnect IN-PLACE inside the exact same tab!
	tt.Key(0, ui.KeyEnter)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		mu.Lock()
		connCnt := len(conns)
		mu.Unlock()
		if connCnt >= 2 && !tab.Disconnected.Peek() && !tab.Connecting.Peek() && tab.Session() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tab.Disconnected.Peek() || tab.ID != origTabID {
		t.Fatalf("expected bare Enter to reconnect in-place (tab.ID=%s vs %s, Disconnected=%v)", tab.ID, origTabID, tab.Disconnected.Peek())
	}
	// Verify prior VT scrollback ("BusyBox") was preserved across in-place reconnect!
	if !strings.Contains(tab.Term.Text(), "BusyBox") {
		t.Fatalf("expected prior VT scrollback to be preserved after in-place reconnect, got:\n%s", tab.Term.Text())
	}

	// =========================================================================
	// 2. Drag-to-Snap Auto-Collapse on Sub-Zone Grid Cells (Filer) & Outer Docks
	// =========================================================================
	// Shrink bottom-left Filer cell (`ZoneLeftBottom`) down small (`<= 18%`, i.e. LeftFilerSplitPct = 88%)
	if app.IsZoneCollapsedPeek(workbench.ZoneLeftBottom) {
		t.Fatal("expected ZoneLeftBottom (Filer) to start expanded")
	}
	app.LeftFilerSplitPct.Set(88)
	tt.Advance(35 * time.Millisecond)
	if !app.IsZoneCollapsedPeek(workbench.ZoneLeftBottom) {
		t.Fatal("expected shrinking Filer cell <= 18% (splitPct=88) to auto-collapse ZoneLeftBottom!")
	}
	if _, ok := tt.Find("Expand quickbar"); !ok {
		t.Fatal("expected collapsed Filer cell to leave 24px 1-click restore bar ('Expand filer')")
	}

	// =========================================================================
	// 3. Real-Time While-Typing Command History Popup + On/Off Toggle
	// =========================================================================
	if !app.IsLiveTypingSuggestionsEnabled() {
		t.Fatal("expected LiveTypingSuggestions to default to true")
	}
	// Simulate typing printable text "doc" (Linux GTK/Wayland/IME InputEvent path)
	app.OnTerminalViewObservedInput(tab, ui.InputEvent{Text: "doc"})
	tt.Advance(35 * time.Millisecond)

	sugs := tab.TermSuggestions.Peek()
	if len(sugs) == 0 || sugs[0] != "docker ps -a" {
		t.Fatalf("expected real-time while-typing suggestion 'docker ps -a' for typed 'doc', got %v", sugs)
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_live_typing_history_and_collapsed_filer.png"))
	}

	// Accept top suggestion via Alt+Enter hotkey and verify remaining suffix "ker ps -a" was dispatched!
	if !app.HandleWorkbenchHotkey(tab, ui.Alt, ui.KeyEnter) {
		t.Fatal("expected Alt+Enter to be handled when live command suggestions are active")
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		mu.Lock()
		gotRX := rxByConn[1].String()
		mu.Unlock()
		if strings.Contains(gotRX, "ker ps -a") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	gotRX := rxByConn[1].String()
	mu.Unlock()
	if !strings.Contains(gotRX, "ker ps -a") {
		t.Fatalf("expected Alt+Enter completion to dispatch 'ker ps -a' to remote session, got %q", gotRX)
	}

	// Toggle Live While-Typing Suggestions OFF via Ctrl+Shift+H (`ui.Cmd|ui.Shift + KeyH`) and verify typing shows zero popup!
	if !app.HandleWorkbenchHotkey(tab, ui.Cmd|ui.Shift, ui.KeyH) {
		t.Fatal("expected Cmd+Shift+H to toggle live typing suggestions")
	}
	tt.Advance(30 * time.Millisecond)
	if app.Settings.LiveTypingSuggestions.Peek() {
		t.Fatal("expected LiveTypingSuggestions to become false after toggle")
	}
	app.OnTerminalViewObservedInput(tab, ui.InputEvent{Text: "sys"})
	tt.Advance(30 * time.Millisecond)
	if len(tab.TermSuggestions.Peek()) != 0 {
		t.Fatalf("expected zero while-typing suggestions when LiveTypingSuggestions=false, got %v", tab.TermSuggestions.Peek())
	}
	// Re-enable LiveTypingSuggestions and restore Filer cell via 1-click restore bar!
	app.ToggleLiveTypingSuggestions()
	if err := tt.Click("Expand quickbar"); err != nil {
		t.Fatalf("Click 'Expand filer' restore bar failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if app.IsZoneCollapsedPeek(workbench.ZoneLeftBottom) {
		t.Fatal("expected clicking 'Expand filer' to uncollapse ZoneLeftBottom")
	}

	// Also verify shrinking outer Left Sidebar width <= 110 DIPs auto-collapses LeftDockOpen and restores healthy 248 width!
	app.LeftSidebarWidth.Set(85)
	tt.Advance(30 * time.Millisecond)
	if app.LeftDockOpen.Peek() || app.LeftSidebarWidth.Peek() != 284 {
		t.Fatalf("expected shrinking LeftSidebarWidth=85 to auto-collapse LeftDockOpen (got open=%v, width=%v)",
			app.LeftDockOpen.Peek(), app.LeftSidebarWidth.Peek())
	}
	app.LeftDockOpen.Set(true)
	tt.Advance(25 * time.Millisecond)

	// =========================================================================
	// 4. Split Pane & Clone Tab & New Window Connecting to Current Target!
	// =========================================================================
	splitTab := app.SplitWorkspaceWithCurrentTarget("horizontal")
	if splitTab == nil || splitTab.ID == tab.ID || splitTab.RawURI != targetURI {
		t.Fatalf("expected SplitWorkspaceWithCurrentTarget to create second tab connected to %s, got %+v", targetURI, splitTab)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		mu.Lock()
		connCnt := len(conns)
		mu.Unlock()
		if connCnt >= 3 && splitTab.Session() != nil && !splitTab.Connecting.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if app.WorkspaceSplitAxis.Peek() != "horizontal" || splitTab.Session() == nil {
		t.Fatalf("expected horizontal multi-pane split with live second connection, axis=%q sess=%v",
			app.WorkspaceSplitAxis.Peek(), splitTab.Session())
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_split_same_target.png"))
	}

	// Test Alt+` focus toggle between Pane 0 and Pane 1
	if app.FocusedPane.Peek() != 1 {
		t.Fatalf("expected newly split pane to be focused (1), got %d", app.FocusedPane.Peek())
	}
	app.HandleWorkbenchHotkey(splitTab, ui.Alt, ui.KeyBackquote)
	tt.Advance(25 * time.Millisecond)
	if app.FocusedPane.Peek() != 0 || app.ActiveTabID.Peek() != tab.ID {
		t.Fatalf("expected Alt+` to focus Pane 0 (%s), got pane=%d active=%s", tab.ID, app.FocusedPane.Peek(), app.ActiveTabID.Peek())
	}

	// Test drag-to-unsplit when WorkspaceSplitPct is dragged >= 86%
	app.WorkspaceSplitPct.Set(91)
	tt.Advance(30 * time.Millisecond)
	if app.WorkspaceSplitAxis.Peek() != "" {
		t.Fatalf("expected dragging center split >= 86%% to auto-collapse back to single pane, got axis=%q", app.WorkspaceSplitAxis.Peek())
	}

	// Test Clone Tab to Current Target (`Cmd+Shift+D`) & New Window to Current Target (`Alt+Shift+N`)
	beforeTabs := len(app.Tabs.Peek())
	app.HandleWorkbenchHotkey(tab, ui.Cmd|ui.Shift, ui.KeyD)
	tt.Advance(35 * time.Millisecond)
	if len(app.Tabs.Peek()) != beforeTabs+1 {
		t.Fatalf("expected Cmd+Shift+D to clone tab to current target, tabs=%d want %d", len(app.Tabs.Peek()), beforeTabs+1)
	}

	app.HandleWorkbenchHotkey(tab, ui.Alt|ui.Shift, ui.KeyN)
	tt.Advance(25 * time.Millisecond)
	if app.LastSpawnedWindowTarget.Peek() != targetURI {
		t.Fatalf("expected Alt+Shift+N to launch new window targeting %q, got %q", targetURI, app.LastSpawnedWindowTarget.Peek())
	}

	// Test Ctrl+Tab & Alt+1 tab navigation hotkeys
	app.HandleWorkbenchHotkey(app.ActiveTab(), ui.Alt, ui.Key1)
	tt.Advance(20 * time.Millisecond)
	if app.ActiveTabID.Peek() != origTabID {
		t.Fatalf("expected Alt+1 to jump to first tab %s, got %s", origTabID, app.ActiveTabID.Peek())
	}
	app.HandleWorkbenchHotkey(app.ActiveTab(), ui.Ctrl, ui.KeyTab)
	tt.Advance(20 * time.Millisecond)
	if app.ActiveTabID.Peek() == origTabID {
		t.Fatal("expected Ctrl+Tab to cycle to next tab")
	}

	// =========================================================================
	// 5. Open Settings -> 5th "Shortcuts" (Shortcuts) Reference Tab
	// =========================================================================
	app.OpenSettingsDialog("shortcuts")
	tt.Advance(35 * time.Millisecond)
	if _, ok := tt.Find("会话原地重连、克隆同目标连接与分屏操作"); !ok {
		t.Fatal("expected Shortcuts tab in Settings Center to render localized shortcut section")
	}
	if _, ok := tt.Find("Enter (Disconnected) / Alt+R"); !ok {
		t.Fatal("expected Shortcuts tab to list Enter (Disconnected) / Alt+R")
	}
	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_settings_shortcuts.png"))
	}
}

// testSerialShellDriver registers an in-memory POSIX /bin/sh UART stream under "serial" scheme for headless E2E testing.
type testSerialShellDriver struct {
	workDir string
}

func (d *testSerialShellDriver) Meta() protocol.DriverMeta {
	return protocol.NewSerialDriver().Meta()
}

func (d *testSerialShellDriver) Schema() protocol.ConfigSchema {
	return protocol.NewSerialDriver().Schema()
}

func (d *testSerialShellDriver) Open(_ context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	return newTestSerialShellSession(req.URI, d.workDir)
}

type testSerialShellSession struct {
	uri     string
	cmd     *exec.Cmd
	stdinW  io.WriteCloser
	rxR     *io.PipeReader
	rxW     *io.PipeWriter
	once    sync.Once
	dtr, rts bool
}

func newTestSerialShellSession(uri, workDir string) (*testSerialShellSession, error) {
	cmd := exec.Command("/bin/sh")
	cmd.Dir = workDir
	stdinW, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutR, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderrR, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	rxR, rxW := io.Pipe()
	s := &testSerialShellSession{
		uri:    uri,
		cmd:    cmd,
		stdinW: stdinW,
		rxR:    rxR,
		rxW:    rxW,
		dtr:    true,
		rts:    true,
	}
	// Initial BusyBox banner
	go func() {
		_, _ = rxW.Write([]byte("PlutoSDR BusyBox v1.36.1 (/dev/ttyACM0 @ 115200 8N1)\r\n# "))
	}()
	pump := func(r io.Reader) {
		buf := make([]byte, 2048)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				_, _ = rxW.Write(bytes.ReplaceAll(buf[:n], []byte("\n"), []byte("\r\n")))
			}
			if rErr != nil {
				return
			}
		}
	}
	go pump(stdoutR)
	go pump(stderrR)
	return s, nil
}

func (s *testSerialShellSession) ID() string                                                 { return "uart-ttyACM0" }
func (s *testSerialShellSession) Protocol() string                                           { return "serial" }
func (s *testSerialShellSession) URI() string                                                { return s.uri }
func (s *testSerialShellSession) State() protocol.SessionState                               { return protocol.StateConnected }
func (s *testSerialShellSession) Stats() protocol.SessionStats                               { return protocol.SessionStats{RXBytes: 128, TXBytes: 64, RXFrames: 4, TXFrames: 2} }
func (s *testSerialShellSession) OnStateChange(fn func(protocol.SessionState, error)) func() { return func() {} }
func (s *testSerialShellSession) Tap(fn func(protocol.Frame)) func()                         { return func() {} }
func (s *testSerialShellSession) Read(p []byte) (int, error)                                 { return s.rxR.Read(p) }
func (s *testSerialShellSession) Write(p []byte) (int, error)                                { return s.stdinW.Write(p) }
func (s *testSerialShellSession) Resize(int, int) error                                      { return nil }
func (s *testSerialShellSession) SetControlLine(l protocol.ControlLine, on bool) error {
	if l == protocol.LineDTR {
		s.dtr = on
	} else if l == protocol.LineRTS {
		s.rts = on
	}
	return nil
}
func (s *testSerialShellSession) ControlLines() (map[protocol.ControlLine]bool, error) {
	return map[protocol.ControlLine]bool{
		protocol.LineDTR: s.dtr, protocol.LineRTS: s.rts, protocol.LineCTS: true, protocol.LineDSR: true, protocol.LineDCD: true,
	}, nil
}
func (s *testSerialShellSession) SendBreak(time.Duration) error { return nil }
func (s *testSerialShellSession) Close() error {
	s.once.Do(func() {
		_ = s.stdinW.Close()
		_ = s.rxW.Close()
		_ = s.rxR.Close()
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
			_ = s.cmd.Wait()
		}
	})
	return nil
}

func TestWorkspaceLockScreenStrictCapabilityHidingAndGraphicalSerialFileTransfer(t *testing.T) {
	_ = terminal.Load()

	boardRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(boardRoot, "bitstreams"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boardRoot, "boot.scr"), []byte("setenv bootargs console=ttyPS0,115200\nbootm 0x1000000\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boardRoot, ".calib_secret"), []byte("XO_DAC=4091\n"), 0600); err != nil {
		t.Fatal(err)
	}

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault_phase11.json")
	app.SetExperimentalFeatures(true)
	app.Registry.ReplaceDriver(&testSerialShellDriver{workDir: boardRoot})
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.ApplyBuiltinTheme("Dracula")
	app.SetLanguage("zh-CN")

	// 1. Connect to Serial Board `serial:///dev/ttyACM0?baud=115200`
	serialTab := app.OpenProtocolSessionAsync("serial:///dev/ttyACM0", "serial:///dev/ttyACM0?baud=115200", "#38bdf8", workbench.ViewModeVT, nil, nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if serialTab.Session() != nil && !serialTab.Connecting.Peek() && serialTab.SerialBridge != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if serialTab.SerialBridge == nil {
		t.Fatal("expected serialTab.SerialBridge (MYTP-1 SerialVFS) to attach on serial:// connection")
	}
	tt.Advance(40 * time.Millisecond)

	// 2. Verify Unsupported Features Are NEVER Displayed on Serial (hide unsupported capabilities on non-network transports such as Serial)!
	for _, forbiddenLabel := range []string{
		"隧道转发",
		"SSH 端口转发 (-L / -R / -D)",
		"主机状态",
		"当前协议不支持操作系统级主机监控",
		"在线节点",
	} {
		if _, leaked := tt.Find(forbiddenLabel); leaked {
			t.Fatalf("Serial connection MUST NOT display unsupported UI %q!", forbiddenLabel)
		}
	}

	// 3. Click "Serial VFS Browser" to graphically mount the Serial board's directory tree in Filer (`SERIAL` mode)!
	if err := tt.Click("串口文件浏览"); err != nil {
		t.Fatalf("Click '串口文件浏览' button failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if app.FilerModeLabel.Peek() == "SERIAL" && len(app.FilerItems.Peek()) >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if app.FilerModeLabel.Peek() != "SERIAL" {
		t.Fatalf("expected FilerModeLabel='SERIAL', got %q", app.FilerModeLabel.Peek())
	}

	// Upload a 6,400-byte binary firmware payload over Serial MYTP-1 and verify graphical listing + progress bar!
	localStageDir := t.TempDir()
	localFirmware := filepath.Join(localStageDir, "afdx_es_core.bin")
	fwBytes := make([]byte, 6400)
	if _, err := rand.Read(fwBytes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localFirmware, fwBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if err := app.UploadFileToFiler(localFirmware); err != nil {
		t.Fatalf("Serial UploadFileToFiler failed: %v", err)
	}

	// Wait for Filer refresh showing uploaded `afdx_es_core.bin`
	foundUploaded := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "afdx_es_core.bin" && it.Size == 6400 {
				foundUploaded = true
				break
			}
		}
		if foundUploaded {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !foundUploaded {
		t.Fatalf("expected uploaded 'afdx_es_core.bin' (6400B) to appear in SERIAL Filer, items=%+v", app.FilerItems.Peek())
	}
	if app.FilerTransferPct.Peek() != 100 || !strings.Contains(app.FilerTransferText.Peek(), "SERIAL ↑ afdx_es_core.bin") {
		t.Fatalf("expected 100%% SERIAL graphical transfer progress banner, got pct=%d text=%q",
			app.FilerTransferPct.Peek(), app.FilerTransferText.Peek())
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_serial_graphical_filer_no_netfwd.png"))
	}

	// Download `afdx_es_core.bin` back over Serial MYTP-1 and verify 100% byte-exact integrity!
	dlSavePath := filepath.Join(localStageDir, "downloaded_afdx.bin")
	if err := app.DownloadFileFromFiler(filepath.Join(boardRoot, "afdx_es_core.bin"), dlSavePath); err != nil {
		t.Fatalf("Serial DownloadFileFromFiler failed: %v", err)
	}
	gotDL, err := os.ReadFile(dlSavePath)
	if err != nil || !bytes.Equal(gotDL, fwBytes) {
		t.Fatalf("Serial downloaded file mismatch: len=%d want 6400, err=%v", len(gotDL), err)
	}

	// 4. Test Full-Window Blackout Privacy Lock Screen!
	// First-time Lock without password set -> opens full-screen blackout in "setup" stage!
	app.LockWorkspaceNow()
	tt.Advance(35 * time.Millisecond)
	if !app.ScreenLocked.Peek() || app.LockState.Stage.Peek() != "setup" {
		t.Fatalf("expected first-time LockWorkspaceNow to open full-window setup stage, locked=%v stage=%q",
			app.ScreenLocked.Peek(), app.LockState.Stage.Peek())
	}

	// Verify ZERO workspace leakage while locked!
	for _, secretUI := range []string{"会话管理", "文件管理", "afdx_es_core.bin", "大纲跳转"} {
		if _, visible := tt.Find(secretUI); visible {
			t.Fatalf("Workspace Lock Screen leaked workspace UI %q while ScreenLocked=true!", secretUI)
		}
	}

	// Configure Session Lock Password & engage lock
	app.LockPinInput.Set("WindLock#2026")
	app.LockState.ConfirmInput.Set("WindLock#2026")
	if err := tt.Click("立即全屏锁定"); err != nil {
		t.Fatalf("Click '立即全屏锁定' failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if app.LockState.Stage.Peek() != "locked" {
		t.Fatalf("expected LockState.Stage='locked', got %q", app.LockState.Stage.Peek())
	}

	if previewDir := os.Getenv("MYTERM_PREVIEW_DIR"); previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_workspace_lockscreen.png"))
	}

	// Verify wrong passwords fail and trigger brute-force cooldown after 3 tries!
	for i := 0; i < 3; i++ {
		if app.AttemptUnlockWorkspace("WrongPass") {
			t.Fatal("AttemptUnlockWorkspace succeeded with wrong password!")
		}
	}
	if app.LockState.CooldownUntilUnix.Peek() <= time.Now().Unix() {
		t.Fatal("expected brute-force cooldown timer after 3 consecutive failed unlock attempts")
	}
	// Even the right password must wait during active brute-force cooldown
	if app.AttemptUnlockWorkspace("WindLock#2026") {
		t.Fatal("expected cooldown to block unlock attempts until cooldown expires")
	}

	// Expire cooldown and unlock with correct password -> workspace restores seamlessly!
	app.LockState.CooldownUntilUnix.Set(0)
	if !app.AttemptUnlockWorkspace("WindLock#2026") || app.ScreenLocked.Peek() {
		t.Fatal("expected AttemptUnlockWorkspace with valid password to unlock workspace")
	}
	tt.Advance(35 * time.Millisecond)
	if _, ok := tt.Find("会话管理"); !ok {
		t.Fatal("expected workspace panels ('会话管理') to restore immediately upon unlock")
	}
}
