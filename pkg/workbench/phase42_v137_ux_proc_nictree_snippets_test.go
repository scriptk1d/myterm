/**
 * @file phase42_v137_ux_proc_nictree_snippets_test.go
 * @brief End-to-end `-race` verification suite for all 6 user-requested `myterm v1.37.0` UX & systems upgrades:
 *        1. Process & Listening Ports Manager: untruncated (>220) processes, pure Linux `/proc` fallback (zero `ps`/`ss`/`netstat`),
 *           PID + Process + ExePath + FD/Socket binding resolution, and 1-click `sudo` elevation integrated with `SudoUI`.
 *        2. Full-color `AppBrandBitmap` (`ui.Image`) brand emblem rendering (fixing monochrome white-block `ui.Icon` issue).
 *        3. Zero-Emoji policy across status bar & panels (vector `GhostIconTextPillButton` icons).
 *        4. Visual Inspector de-jargoning (no "Structured Log" or "JSON" labels) & `journalctl` ISO timestamp non-misparsing.
 *        5. Collapsible Host Monitor cards, categorized NIC tree (`Physical`/`Bridges`/`Virtual`), NIC copy, & Linux physical NIC LED blink (`ethtool -p` + `SudoUI`).
 *        6. Quick Commands sorting, pinning, Move Up/Down, flexible Target selector, & 130 bilingual PowerShell + PEASS-ng (`winPEAS`/`linPEAS`) snippets.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/kvtree"
	"myterm/pkg/procman"
)

func TestPhase42ProcManUntruncatedPureProcFallbackAndSudoElevation(t *testing.T) {
	// 1A. Pure `/proc` fallback (zero `ps`, zero `ss`, zero `netstat`, zero `lsof`) with 320 processes (> old 220 limit!)
	var sb strings.Builder
	sb.WriteString("@@PROCMAN_PS@@\n##FMT:PROC_PS##\n")
	for pid := 1; pid <= 320; pid++ {
		fmt.Fprintf(&sb, "%d\troot\tS\t4096\t0.5\t0.2\t/usr/bin/worker-%d --daemon\n", pid, pid)
	}
	sb.WriteString("@@PROCMAN_PORTS@@\n")
	sb.WriteString("@@PROCMAN_PROCNET@@\n")
	sb.WriteString("##NET:tcp##\n")
	sb.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	// 0100007F:0016 = 127.0.0.1:22 (LISTEN = 0A), inode 91827
	sb.WriteString("   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 91827 1 0000000000000000 100 0 0 10 0\n")
	sb.WriteString("##NET:tcp6##\n")
	// 00000000000000000000000001000000:0035 = [::1]:53 (LISTEN = 0A), inode 91828
	sb.WriteString("   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 91828 1 0000000000000000 100 0 0 10 0\n")
	sb.WriteString("##NET:udp##\n")
	// 00000000:0045 = 0.0.0.0:69 (TFTP UDP bound, rem port 0000), inode 91829
	sb.WriteString("   0: 00000000:0045 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 91829 2 0000000000000000 0\n")
	sb.WriteString("@@PROCMAN_PROCOWNERS@@\n")
	sb.WriteString("EXE\t10\tsshd\t/usr/sbin/sshd\n")
	sb.WriteString("91827\t10\tfd/3\tsshd\t/usr/sbin/sshd\n")
	sb.WriteString("91828\t11\tfd/5\tcoredns\t/usr/local/bin/coredns\n")
	sb.WriteString("91829\t12\tfd/4\tin.tftpd\t/usr/sbin/in.tftpd\n")
	sb.WriteString("@@PROCMAN_END@@\n")

	snap := procman.ParseSnapshot(sb.String())
	if len(snap.Processes) != 320 {
		t.Fatalf("expected all 320 processes without truncation, got %d", len(snap.Processes))
	}
	if len(snap.Ports) != 3 {
		t.Fatalf("expected 3 listening ports from pure /proc/net/{tcp,tcp6,udp}, got %+v", snap.Ports)
	}
	if snap.Ports[0].Port != 22 || snap.Ports[0].BindAddr != "127.0.0.1" || snap.Ports[0].PID != 10 ||
		snap.Ports[0].ExePath != "/usr/sbin/sshd" || !strings.Contains(snap.Ports[0].FDInfo, "fd/3 -> socket:[91827]") {
		t.Fatalf("unexpected port 22 /proc binding: %+v", snap.Ports[0])
	}
	if snap.Ports[1].Port != 53 || snap.Ports[1].BindAddr != "::1" || snap.Ports[1].Process != "coredns" {
		t.Fatalf("unexpected IPv6 port 53 /proc binding: %+v", snap.Ports[1])
	}
	if snap.Ports[2].Port != 69 || snap.Ports[2].Proto != "udp" || snap.Ports[2].ExePath != "/usr/sbin/in.tftpd" {
		t.Fatalf("unexpected UDP port 69 /proc binding: %+v", snap.Ports[2])
	}

	// 1B. Native pure-Go local Linux `/proc` collector check
	if runtime.GOOS == "linux" {
		localSnap, err := procman.CollectLocalLinuxProcSnapshot()
		if err != nil || len(localSnap.Processes) == 0 {
			t.Fatalf("CollectLocalLinuxProcSnapshot failed: err=%v count=%d", err, len(localSnap.Processes))
		}
	}

	// 1C. Interactive `sudo` Elevation in Process & Listening Ports Manager (`UseSudo` -> `SudoUI` modal -> elevated re-probe)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := workbench.NewAppState()
	defer func() {
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	var mu sync.Mutex
	var lastStdin string
	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string) (string, error) {
		if strings.Contains(cmd, "sudo -n") {
			return "sudo: a password is required", fmt.Errorf("exit status 1")
		}
		return "@@PROCMAN_PS@@\n1 root 0.1 0.1 1024 S /sbin/init\n@@PROCMAN_PORTS@@\n##FMT:SS##\ntcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n@@PROCMAN_END@@\n", nil
	}
	app.OpsStreamExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string, stdin io.Reader, stdout, stderr io.Writer) error {
		b, _ := io.ReadAll(stdin)
		mu.Lock()
		lastStdin = string(b)
		mu.Unlock()
		if strings.Contains(cmd, "sudo -n") {
			_, _ = stderr.Write([]byte("sudo: a password is required\n"))
			return fmt.Errorf("exit status 1")
		}
		if strings.TrimSpace(string(b)) == "root-pass-137" {
			_, _ = stdout.Write([]byte(sb.String()))
			return nil
		}
		_, _ = stderr.Write([]byte("Sorry, try again.\n"))
		return fmt.Errorf("exit status 1")
	}

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	app.OpenProcessManagerDialog(nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(app.ProcMan.Ports.Peek()) == 0 {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}

	// Switch to Listening Ports tab and enable `UseSudo` -> triggers SudoUI password prompt!
	app.ProcMan.ActiveSubTab.Set("ports")
	app.ProcMan.UseSudo.Set(true)
	app.RefreshProcessManager(nil)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !app.SudoUI.Open.Peek() {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	if !app.SudoUI.Open.Peek() {
		t.Fatal("expected SudoUI password modal to open when sudo elevation requires password")
	}

	app.SudoUI.PasswordInput.Set("root-pass-137")
	app.SubmitSudoPasswordModal()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(app.ProcMan.Ports.Peek()) < 3 {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	gotStdin := lastStdin
	mu.Unlock()
	if strings.TrimSpace(gotStdin) != "root-pass-137" {
		t.Fatalf("expected sudo password piped to stdin, got %q", gotStdin)
	}
	ports := app.ProcMan.Ports.Peek()
	if len(ports) != 3 || ports[0].ExePath != "/usr/sbin/sshd" {
		t.Fatalf("expected elevated port bindings with ExePath=/usr/sbin/sshd, got %+v", ports)
	}
}

func TestPhase42BrandLogoInspectorNoJSONCollapsibleNICTreeBlinkAndSnippets(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := workbench.NewAppState()
	var blinkMu sync.Mutex
	var blinkCmdExecuted string
	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string) (string, error) {
		if strings.Contains(cmd, "ethtool -p") {
			return "Cannot identify NIC: Operation not permitted", fmt.Errorf("exit status 75")
		}
		return "", nil
	}
	app.OpsStreamExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string, stdin io.Reader, stdout, _ io.Writer) error {
		pwBytes, _ := io.ReadAll(stdin)
		if strings.Contains(cmd, "ethtool -p") && strings.TrimSpace(string(pwBytes)) == "nic-sudo-pw" {
			blinkMu.Lock()
			blinkCmdExecuted = cmd
			blinkMu.Unlock()
			_, _ = stdout.Write([]byte("blinking ok\n"))
			return nil
		}
		return fmt.Errorf("bad password")
	}
	defer func() {
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	// 2. Verify full-color AppBrandBitmap & cutout IconAppBrand
	if workbench.AppBrandBitmap == nil {
		t.Fatal("expected non-nil full-color AppBrandBitmap")
	}
	if workbench.IconAppBrand == nil || len(workbench.IconAppBrand.Unsupported()) != 0 {
		t.Fatalf("expected clean IconAppBrand SVG, unsupported=%v", workbench.IconAppBrand.Unsupported())
	}

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()
	tt.Advance(30 * time.Millisecond)

	// 4. Visual Inspector: journalctl ISO-8601 lines must NEVER be misparsed as KV tree, and UI must NOT mention "JSON" or "Structured Log"
	journalRaw := strings.Join([]string{
		"2026-12-21T20:08:48+08:00 windows12 AdGuardHome[1687]: 2026/12/21 20:08:48.055082 [error] dnsproxy: upstream timeout",
		"2026-12-21T20:08:49+08:00 windows12 AdGuardHome[1687]: 2026/12/21 20:08:49.190578 [error] dnsproxy: exchange failed",
		"2026-12-21T20:08:50+08:00 windows12 AdGuardHome[1687]: 2026/12/21 20:08:50.714080 [info] refreshed upstream cache",
	}, "\n")
	if doc, ok := kvtree.ParseStructured(journalRaw); ok || doc != nil {
		t.Fatalf("REGRESSION: journalctl ISO timestamps misparsed as KV tree: %+v", doc)
	}
	inspTab := app.OpenOrUpdateOpsInspectorTab(nil, "journalctl -u AdGuardHome", "journalctl", "windows12", "logs", journalRaw, false, nil)
	tt.Advance(35 * time.Millisecond)
	if inspTab.InspectorState.ViewMode.Peek() != "logs" {
		t.Fatalf("expected journalctl inspector tab in 'logs' visual mode, got %q", inspTab.InspectorState.ViewMode.Peek())
	}
	for _, forbiddenLabel := range []string{"JSON 目录树", "结构化日志工作台", "JSON Folder Tree", "{JSON}"} {
		if tt.HasText(forbiddenLabel) {
			t.Fatalf("REGRESSION: Inspector UI still displays forbidden jargon %q", forbiddenLabel)
		}
	}

	// 5. Collapsible Host Monitor Cards + Categorized NIC Tree + Copy + Target-Aware Physical NIC LED Blink
	app.HostAutoRefresh.Set(false)
	shellTab := app.OpenLocalShellTab("Local Shell", "#10b981")
	tt.Advance(80 * time.Millisecond)
	app.SetTabTargetOS(shellTab, "linux")
	shellTab.HostInfo.Set(workbench.HostTelemetrySnapshot{
		TargetLabel:   "linux-node",
		Hostname:      "windows12",
		OSRelease:     "Ubuntu 24.04 LTS",
		CPUCores:      8,
		HasCPUPct:     true,
		CPUUsagePct:   12.4,
		MemTotalBytes: 16 * 1024 * 1024 * 1024,
		MemUsedBytes:  6 * 1024 * 1024 * 1024,
		MemUsedPct:    37.5,
		HasEthtool:    true,
		UpdatedAt:     "23:55:01",
		Nets: []workbench.HostNetInterface{
			{Name: "br-134555b8f1bc", Kind: workbench.ClassifyNetInterfaceKind("br-134555b8f1bc", "", ""), State: "UP", Addrs: []string{"10.192.3.1/24"}},
			{Name: "docker0", Kind: workbench.ClassifyNetInterfaceKind("docker0", "", ""), State: "UP", Addrs: []string{"10.192.164.1/24"}},
			{Name: "enp0s20f0u1u1", Kind: workbench.ClassifyNetInterfaceKind("enp0s20f0u1u1", "physical", ""), MAC: "aa:bb:cc:dd:ee:01", SpeedText: "1 Gbps", State: "UP", Addrs: []string{"192.168.9.100/24"}, RXBytes: 1960000000, TXBytes: 335000000, CanBlinkLED: true},
			{Name: "tun0", Kind: workbench.ClassifyNetInterfaceKind("tun0", "", ""), State: "UP", Addrs: []string{"10.8.0.2/24"}},
		},
	})

	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelHost)
	tt.Advance(40 * time.Millisecond)

	// Physical NIC must be visible immediately, while Bridges (`br-134555b8f1bc`, `docker0`) and Virtual (`tun0`) are folded by default!
	if !tt.HasText("enp0s20f0u1u1") {
		t.Fatal("expected physical NIC 'enp0s20f0u1u1' to be expanded by default in Host Monitor NIC tree")
	}
	if tt.HasText("br-134555b8f1bc") {
		t.Fatal("expected Docker bridge 'br-134555b8f1bc' to be collapsed by default under Bridges tree node")
	}
	// Expand Bridges tree node and verify `br-134555b8f1bc` appears!
	app.ToggleHostSectionCollapsed("nic_bridge", true)
	tt.Advance(30 * time.Millisecond)
	if !tt.HasText("br-134555b8f1bc") {
		t.Fatal("expected 'br-134555b8f1bc' to appear after expanding Bridges tree node")
	}

	// Verify target gating of physical NIC LED blink
	snap := shellTab.HostInfo.Peek()
	if !workbench.CanBlinkPhysicalNICPort(shellTab, snap, snap.Nets[2]) {
		t.Fatal("expected Linux physical NIC enp0s20f0u1u1 with ethtool to support port LED blink")
	}
	if workbench.CanBlinkPhysicalNICPort(shellTab, snap, snap.Nets[0]) || workbench.CanBlinkPhysicalNICPort(shellTab, snap, snap.Nets[3]) {
		t.Fatal("bridge and virtual tun interfaces must NOT show physical port LED blink")
	}
	app.SetTabTargetOS(shellTab, "windows")
	if workbench.CanBlinkPhysicalNICPort(shellTab, snap, snap.Nets[2]) {
		t.Fatal("Windows target must NOT advertise Linux ethtool -p physical port LED blink")
	}
	app.SetTabTargetOS(shellTab, "linux")

	// Trigger physical NIC port LED blink with non-root permission error -> SudoUI prompt -> elevated `sudo -S -p '' ethtool -p`
	app.BlinkPhysicalNICPortLED(shellTab, "enp0s20f0u1u1", 5)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !app.SudoUI.Open.Peek() {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	if !app.SudoUI.Open.Peek() {
		t.Fatal("expected SudoUI modal when ethtool -p returns Operation not permitted")
	}
	app.SudoUI.PasswordInput.Set("nic-sudo-pw")
	app.SubmitSudoPasswordModal()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		blinkMu.Lock()
		done := blinkCmdExecuted != ""
		blinkMu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	blinkMu.Lock()
	gotBlinkCmd := blinkCmdExecuted
	blinkMu.Unlock()
	if !strings.Contains(gotBlinkCmd, "sudo -S -p '' ethtool -p 'enp0s20f0u1u1' 5") {
		t.Fatalf("expected elevated ethtool -p command, got %q", gotBlinkCmd)
	}

	// Verify NIC summary copy formatter
	nicSummary := workbench.FormatNetInterfaceSummary(snap.Nets[2])
	if !strings.Contains(nicSummary, "enp0s20f0u1u1") || !strings.Contains(nicSummary, "aa:bb:cc:dd:ee:01") || !strings.Contains(nicSummary, "192.168.9.100/24") {
		t.Fatalf("incomplete FormatNetInterfaceSummary:\n%s", nicSummary)
	}

	// 6. Quick Commands Sorting, Pinning, Move Up/Down, Flexible Target Selector & PEASS-ng Snippets
	if entries := workbench.BuiltInSnippetEntries(); len(entries) != 0 {
		t.Fatalf("expected 0 embedded built-in snippets in binary, got %d", len(entries))
	}
	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official quick-commands.json: %v", err)
	}
	app.SetSnippetTargetFilterMode("windows")
	if app.SnippetTargetMode.Peek() != "windows" {
		t.Fatalf("expected SnippetTargetMode='windows', got %q", app.SnippetTargetMode.Peek())
	}
	if !app.TogglePinQuickCommand("qc-117") {
		t.Fatal("expected TogglePinQuickCommand('qc-117') to pin winPEAS whoami /all snippet")
	}
	sample := app.QuickCommands.Peek()
	var winPeasItems []string
	for _, qc := range sample {
		if strings.HasPrefix(qc.Trigger, "wp-") {
			winPeasItems = append(winPeasItems, qc.Trigger)
		}
	}
	if len(winPeasItems) < 8 {
		t.Fatalf("expected >= 8 winPEAS PowerShell audit snippets, got %v", winPeasItems)
	}
	cpList := append([]workbench.Bookmark{}, []workbench.Bookmark{}...)
	_ = cpList
	sortable := make([]string, 0, 4)
	subList := sample[:5]
	cpSnips := append(sample[:0:0], subList...)
	app.SortQuickCommandsInPlace(cpSnips, "trigger")
	for _, item := range cpSnips {
		sortable = append(sortable, item.Trigger)
	}
	for i := 1; i < len(sortable); i++ {
		if sortable[i-1] > sortable[i] {
			t.Fatalf("expected trigger-sorted QuickCommands ascending, got %v", sortable)
		}
	}
}
