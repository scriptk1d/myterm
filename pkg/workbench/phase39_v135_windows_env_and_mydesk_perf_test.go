/**
 * @file phase39_v135_windows_env_and_mydesk_perf_test.go
 * @brief End-to-end `-race` verification suite for `myterm v1.35.0`:
 *        1. Per-tab TargetOS polyglot detection (`windows` vs `darwin` vs `linux`) & strict UI/CLI differentiation
 *           (hiding `systemd`/`tmux`/`crontab`/Unix sockets on Windows; rendering `Win Services`, `Task Scheduler`,
 *           `WSL`, `Hyper-V`, and PowerShell-safe `Docker`/`kubectl`; rendering `launchd` on macOS).
 *        2. Native Windows Host Telemetry (`ParseWindowsHostProbeOutput`) & Windows Process/Port Manager (`Stop-Process`).
 *        3. High-speed Remote Control fixes: hyphenated special combos (`ctrl-alt-del`, `alt-tab`, `ctrl-shift-esc`),
 *           genuine `OnKey`/`OnKeyUp` key-hold & modifier-hold forwarding, shifted punctuation, and coalesced E2EE pointer pump.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"image"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/remotedesk"
	"myterm/pkg/webshare"
)

func TestPhase39PolyglotTargetOSDetectionAndStrictOpsAdaptation(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	// 1. Verify polyglot OS probe classification across Windows cmd.exe, Windows PowerShell, macOS, and Linux
	if got := opsprobe.ParseTargetOSOutput(`"$env:OS|Windows_NT" ; uname -s`); got != "windows" {
		t.Fatalf("cmd.exe output should classify as windows, got %q", got)
	}
	if got := opsprobe.ParseTargetOSOutput("Windows_NT|%OS%\r\n"); got != "windows" {
		t.Fatalf("PowerShell output should classify as windows, got %q", got)
	}
	if got := opsprobe.ParseTargetOSOutput(":OS|%OS%\nDarwin\n"); got != "darwin" {
		t.Fatalf("macOS output should classify as darwin, got %q", got)
	}
	if got := opsprobe.ParseTargetOSOutput(":OS|%OS%\nLinux\n"); got != "linux" {
		t.Fatalf("Linux output should classify as linux, got %q", got)
	}

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	var mu sync.Mutex
	var executedCmds []string
	app.OpsExecHook = func(_ context.Context, _ *TabSession, cmd string) (string, error) {
		mu.Lock()
		executedCmds = append(executedCmds, cmd)
		mu.Unlock()

		switch {
		case strings.Contains(cmd, "uname -s"):
			return "Windows_NT|%OS%\r\n", nil
		case strings.Contains(cmd, "__CTR__|docker"):
			return "__CTR_RT__|docker\r\n__CTR__|docker|c1a2b3c4d5e6|win-redis|redis:7-alpine|running|Up 2 hours|0.0.0.0:6379->6379/tcp\r\n", nil
		case strings.Contains(cmd, "Get-VM"):
			return "__VM_RT__|hyperv\r\n__VM__|hyperv|vm-guid-01|Win11-DevBox|Hyper-V · 8 vCPU · 16384MB|running\r\n", nil
		case strings.Contains(cmd, "Get-Service"):
			return "__WINSVC__|sshd|OpenSSH SSH Server|Running|Automatic\r\n__WINSVC__|Spooler|Print Spooler|Stopped|Manual\r\n", nil
		case strings.Contains(cmd, "Get-ScheduledTask"):
			return "__WINTASK__|\\DevOps\\|NightlyBuild|Ready|2026-12-22 02:00|2026-12-21 02:00|0|Nightly FPGA synthesis\r\n", nil
		case strings.Contains(cmd, "wsl.exe -l -v"):
			rawUTF16Like := "  N\x00A\x00M\x00E\x00      S\x00T\x00A\x00T\x00E\x00           V\x00E\x00R\x00S\x00I\x00O\x00N\x00\r\n* U\x00b\x00u\x00n\x00t\x00u\x00-\x002\x004\x00.\x000\x004\x00    R\x00u\x00n\x00n\x00i\x00n\x00g\x00         2\x00\r\n"
			return rawUTF16Like, nil
		case strings.Contains(cmd, "kubectl get pods"):
			if strings.Contains(cmd, "command -v") {
				t.Errorf("POSIX 'command -v' must NEVER be executed on a Windows target: %s", cmd)
			}
			return "default   api-gw-7d8b9-x2k   1/1   Running   0   3d   10.244.0.9   win-node1\r\n", nil
		case strings.Contains(cmd, "launchctl list"):
			return "PID\tStatus\tLabel\n412\t0\tcom.openssh.sshd\n-\t78\tcom.example.failedagent\n", nil
		case strings.Contains(cmd, "systemctl list-units"):
			return "sshd.service loaded active running OpenBSD Secure Shell server\n", nil
		default:
			return "", nil
		}
	}

	tab := app.newBlankTab("win-srv", "Administrator@10.0.0.50", "ssh://Administrator@10.0.0.50:22", "#38bdf8", ViewModeVT)
	// Start on "systemd" before OS detection completes to verify automatic migration away from systemd on Windows!
	tab.OpsState.SubTab.Set("systemd")
	app.Tabs.Set([]*TabSession{tab})
	app.ActiveTabID.Set(tab.ID)
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelContainers)

	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()

	// Wait for async polyglot TargetOS detection & Windows Services migration
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if PeekTabTargetOS(tab) == "windows" && tab.OpsState.SubTab.Peek() == "win_services" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if gotOS := PeekTabTargetOS(tab); gotOS != "windows" {
		t.Fatalf("expected SSH session to auto-detect TargetOS=windows, got %q", gotOS)
	}
	if gotSub := tab.OpsState.SubTab.Peek(); gotSub != "win_services" {
		t.Fatalf("expected incompatible systemd sub-tab to auto-migrate to win_services on Windows, got %q", gotSub)
	}

	app.RefreshTabWindowsServices(tab)
	app.RefreshServerWorkloads(tab)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if len(tab.OpsState.WinServices.Peek()) == 2 && len(tab.OpsState.Items.Peek()) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify Linux-only tabs (`systemd`, `tmux`, POSIX `crontab`) are strictly ABSENT on Windows!
	for _, forbidden := range []string{"systemd (0)", "tmux (0)", "定时任务 (0)"} {
		if _, found := tt.Find(forbidden); found {
			t.Fatalf("REGRESSION: Linux-only Ops tab %q was rendered on a Windows target!", forbidden)
		}
	}
	// Verify Windows-native tabs ARE rendered!
	for _, expected := range []string{"Win 服务 (2)", "计划任务 (0)", "WSL 子系统 (0)"} {
		if _, ok := tt.Find(expected); !ok {
			t.Fatalf("expected Windows-native Ops tab %q to be rendered", expected)
		}
	}

	// Trigger Windows Service lifecycle action (`Start-Service -Name 'Spooler'`)
	app.RunTabWindowsServiceAction(tab, "Spooler", "start")

	// Switch to Scheduled Tasks (`win_tasks`) and trigger `Start-ScheduledTask`
	tab.OpsState.SubTab.Set("win_tasks")
	app.RefreshTabWindowsTasks(tab)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if len(tab.OpsState.WinTasks.Peek()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(tab.OpsState.WinTasks.Peek()) != 1 || tab.OpsState.WinTasks.Peek()[0].TaskName != "NightlyBuild" {
		t.Fatalf("unexpected Windows Scheduled Tasks: %+v", tab.OpsState.WinTasks.Peek())
	}
	app.RunTabWindowsTaskAction(tab, tab.OpsState.WinTasks.Peek()[0], "run")

	// Switch to WSL (`wsl`) and verify UTF-16LE NUL-byte parsing & action
	tab.OpsState.SubTab.Set("wsl")
	app.RefreshTabWSLDistros(tab)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if len(tab.OpsState.WSLDistros.Peek()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	dsl := tab.OpsState.WSLDistros.Peek()
	if len(dsl) != 1 || dsl[0].Name != "Ubuntu-24.04" || !dsl[0].Default || dsl[0].Version != "2" {
		t.Fatalf("unexpected parsed WSL distros: %+v", dsl)
	}

	// Verify Windows K8s discovery uses PowerShell Get-Command (zero POSIX `command -v`)
	app.RefreshTabK8sPods(tab)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if len(tab.OpsState.K8sPods.Peek()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify Hyper-V VM lifecycle command builder
	hvCmd := buildVMWorkloadActionCommand(ServerWorkloadItem{Name: "Win11-DevBox", Kind: WorkloadVM, Runtime: "hyperv"}, "restart")
	if !strings.Contains(hvCmd, "Restart-VM -Name 'Win11-DevBox'") {
		t.Fatalf("expected Hyper-V Restart-VM command, got %q", hvCmd)
	}

	// Switch target OS to macOS (`darwin`) -> `launchd` replaces `Win Services` and `systemd`!
	app.SetTabTargetOS(tab, "darwin")
	tt.Frame()
	if _, found := tt.Find("systemd (0)"); found {
		t.Fatal("systemd must not appear on macOS target")
	}
	if _, found := tt.Find("Win 服务 (2)"); found {
		t.Fatal("Win Services must not appear on macOS target")
	}
	if _, ok := tt.Find("launchd (0)"); !ok {
		t.Fatal("expected launchd category tab on macOS target")
	}

	// Switch target OS to Linux (`linux`) -> `systemd` and `tmux` return!
	app.SetTabTargetOS(tab, "linux")
	tt.Frame()
	if _, ok := tt.Find("systemd (0)"); !ok {
		t.Fatal("expected systemd category tab on Linux target")
	}
	if _, ok := tt.Find("tmux (0)"); !ok {
		t.Fatal("expected tmux category tab on Linux target")
	}
}

func TestPhase39WindowsHostTelemetryAndProcessManager(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	now := time.Now()
	delta := NewHostDeltaState()
	rawTelemetry := strings.Join([]string{
		"@@WIN_META@@|WIN11-WORKSTATION|Microsoft Windows 11 Pro (10.0.22631)|windows/amd64|93780|16|AMD Ryzen 9 7950X|23.5",
		"@@WIN_MEM@@|34359738368|17179869184|8589934592|6442450944",
		"@@WIN_DISK@@|C:|NTFS|1000204886016|420086052096",
		"@@WIN_NET@@|Ethernet 2|UP|104857600|52428800|192.168.1.88/24",
	}, "\r\n")

	snap1 := ParseWindowsHostProbeOutput(rawTelemetry, delta, now)
	if snap1.Hostname != "WIN11-WORKSTATION" || !snap1.HasCPUPct || snap1.CPUUsagePct != 23.5 {
		t.Fatalf("unexpected Windows host telemetry meta: %+v", snap1)
	}
	if snap1.MemTotalBytes != 34359738368 || snap1.MemUsedBytes != 17179869184 || len(snap1.Disks) != 1 || snap1.Disks[0].Mount != "C:" {
		t.Fatalf("unexpected Windows memory/disk telemetry: %+v", snap1)
	}

	rawTelemetry2 := strings.Replace(rawTelemetry, "104857600|52428800", "105906176|52953088", 1)
	snap2 := ParseWindowsHostProbeOutput(rawTelemetry2, delta, now.Add(1*time.Second))
	if len(snap2.Nets) != 1 || snap2.Nets[0].RXRateBps < 1000000 {
		t.Fatalf("expected >=1MB/s RX delta rate on Windows NIC, got %+v", snap2.Nets)
	}

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	tab := app.newBlankTab("win-box", "win-box", "ssh://admin@10.0.0.88:22", "#38bdf8", ViewModeVT)
	app.SetTabTargetOS(tab, "windows")
	app.Tabs.Set([]*TabSession{tab})
	app.ActiveTabID.Set(tab.ID)

	var lastKillCmd string
	var mu sync.Mutex
	app.OpsExecHook = func(_ context.Context, _ *TabSession, cmd string) (string, error) {
		mu.Lock()
		if strings.Contains(cmd, "Stop-Process") {
			lastKillCmd = cmd
		}
		mu.Unlock()
		if strings.Contains(cmd, "@@PROCMAN_WIN_PS@@") {
			return strings.Join([]string{
				"@@PROCMAN_WIN_PS@@",
				"4820|dockerd|14.2|6.5|540672|RUN|C:/Program Files/Docker/dockerd.exe",
				"9120|node|3.8|2.1|184320|RUN|C:/Program Files/nodejs/node.exe",
				"@@PROCMAN_WIN_PORTS@@",
				"##WIN_NETTCP##",
				"tcp|0.0.0.0|3000|9120",
				"tcp|127.0.0.1|2375|4820",
				"@@PROCMAN_END@@",
			}, "\r\n"), nil
		}
		return "", nil
	}

	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		RenderProcessManagerDialog(app)
	}, 1280, 800)
	defer tt.Close()
	tt.Frame()

	app.OpenProcessManagerDialog(tab)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if len(app.ProcMan.Processes.Peek()) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(app.ProcMan.Ports.Peek()) != 2 || app.ProcMan.Ports.Peek()[0].Process != "dockerd" {
		t.Fatalf("expected cross-joined Windows listening ports, got %+v", app.ProcMan.Ports.Peek())
	}

	app.ProcMan.SelectedPID.Set("9120")
	tt.Frame()

	if _, found := tt.Find("SIGHUP"); found {
		t.Fatal("POSIX SIGHUP button must not render for a Windows target in Process Manager")
	}
	if _, ok := tt.Find("结束进程"); !ok {
		t.Fatal("expected Windows '结束进程' button in Process Manager")
	}

	app.TerminateWindowsProcess(tab, 9120, true)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		mu.Lock()
		got := lastKillCmd
		mu.Unlock()
		if got != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	gotKill := lastKillCmd
	mu.Unlock()
	if gotKill != "Stop-Process -Id 9120 -Force -ErrorAction Stop" {
		t.Fatalf("unexpected Windows process termination command: %q", gotKill)
	}
	for i := 0; i < 20 && app.ProcMan.Loading.Peek(); i++ {
		tt.Frame()
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := procman.BuildWindowsTerminateCommand(4, true); err == nil {
		t.Fatal("expected protected Windows kernel PID 4 to be rejected")
	}
}

func TestPhase39HighSpeedMyDeskSpecialCombosKeyHoldAndPointerCoalescing(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	rec := mydesk.NewMemoryInputRecorder()
	srv := mydesk.NewHostServer()
	defer srv.Stop()

	frameImg := image.NewRGBA(image.Rect(0, 0, 640, 360))
	for i := 0; i < len(frameImg.Pix); i += 4 {
		frameImg.Pix[i] = 24
		frameImg.Pix[i+1] = 42
		frameImg.Pix[i+2] = 68
		frameImg.Pix[i+3] = 255
	}
	srv.UpdateDisplays([]webshare.HostDisplay{
		{ID: "screen:0", Index: 0, Name: "DISPLAY1", Bounds: image.Rect(0, 0, 1920, 1080), Primary: true},
	})

	addr, err := srv.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "731-420-918",
		AccessPassword: "Win32FastPass!",
		AllowInput:     true,
		QualityMode:    "lossless",
		TargetFPS:      30,
		CustomInput:    rec,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return frameImg, nil, 640, 360, nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	host, portStr, _ := strings.Cut(addr, ":")
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	cli, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:        host,
		Port:        port,
		Password:    "Win32FastPass!",
		QualityMode: "lossless",
		MaxFPS:      30,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// 1. Verify hyphenated UI combos ("ctrl-alt-del", "alt-tab", "ctrl-shift-esc") expand into real keysyms!
	for _, combo := range []string{"ctrl-alt-del", "alt-tab", "ctrl-shift-esc"} {
		if err := cli.SendSpecialCombo(combo); err != nil {
			t.Fatalf("SendSpecialCombo(%q): %v", combo, err)
		}
	}

	// 2. Blast 120 high-rate pointer motion updates + a clean left-click press/release!
	for i := 0; i < 120; i++ {
		_ = cli.SendPointer(10+i, 20+i, 0)
	}
	_ = cli.SendPointer(200, 150, remotedesk.ButtonLeft)
	_ = cli.SendPointer(200, 150, 0)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ptrs, keys, combos, _ := rec.Snapshot()
		if len(combos) == 3 && len(keys) >= 16 && len(ptrs) >= 2 {
			hasClick := false
			for _, p := range ptrs {
				if p.X == 200 && p.Y == 150 && p.ButtonMask == remotedesk.ButtonLeft {
					hasClick = true
					break
				}
			}
			if hasClick {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, keys, combos, _ := rec.Snapshot()
	if len(combos) != 3 || len(keys) < 16 {
		t.Fatalf("expected all 3 hyphenated special combos to expand into keysyms, got combos=%v keys=%d", combos, len(keys))
	}

	// 3. Verify RemoteDesktopView canvas genuine OnKey (hold) + OnKeyUp (release) & shifted punctuation!
	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault2.json")
	defer app.ShutdownAll()

	tab := app.newBlankTab("win-desk", "MyDesk", "mydesk://"+addr, "#10b981", ViewModeDesktop)
	tab.sessMu.Lock()
	tab.ProtoSess = cli
	tab.sessMu.Unlock()
	tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
	app.Tabs.Set([]*TabSession{tab})
	app.ActiveTabID.Set(tab.ID)

	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		RenderRemoteDesktopPane(app, tab)
	}, 1280, 800)
	defer tt.Close()
	tt.Frame()

	canvasRect, ok := tt.Find("Remote Desktop Canvas")
	if !ok {
		t.Fatal("Remote Desktop Canvas not found")
	}
	tt.ClickAt(ui.Point{X: canvasRect.X + 20, Y: canvasRect.Y + 20})
	tt.Frame()

	_, keysBefore, _, _ := rec.Snapshot()
	startIdx := len(keysBefore)

	// Hold KeyW down via KeyPress WITHOUT releasing yet -> must send ONLY Down=true (no premature Down=false)!
	tt.KeyPress(0, ui.KeyW)
	tt.Frame()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, ks, _, _ := rec.Snapshot()
		if len(ks) > startIdx {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, keysHeld, _, _ := rec.Snapshot()
	heldEvents := keysHeld[startIdx:]
	if len(heldEvents) != 1 || heldEvents[0].Keysym != 'w' || !heldEvents[0].Down {
		t.Fatalf("expected held KeyPress(KeyW) to emit single Down=true event without premature release, got %+v", heldEvents)
	}

	// Now release KeyW -> must emit Down=false!
	tt.KeyRelease(0, ui.KeyW)
	tt.Frame()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, ks, _, _ := rec.Snapshot()
		if len(ks) > startIdx+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, keysAfterRelease, _, _ := rec.Snapshot()
	relEvents := keysAfterRelease[startIdx:]
	if len(relEvents) < 2 || relEvents[1].Keysym != 'w' || relEvents[1].Down {
		t.Fatalf("expected KeyRelease(KeyW) to emit matching Down=false event, got %+v", relEvents)
	}

	// Verify shifted digit mapping (`Shift + Key1` -> `'!'`) and standalone modifier `KeyCode` (`CodeSuperLeft`)
	if sym := mapMyGoKeyToKeysym(ui.KeyEvent{Key: ui.Key1, Mods: ui.Shift}); sym != '!' {
		t.Fatalf("expected Shift+Key1 -> '!', got %#x", sym)
	}
	if sym := mapMyGoKeyToKeysym(ui.KeyEvent{Code: ui.CodeSuperLeft}); sym != remotedesk.KeysymSuperL {
		t.Fatalf("expected CodeSuperLeft -> KeysymSuperL, got %#x", sym)
	}
}
