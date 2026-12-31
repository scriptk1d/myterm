package workbench

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
)

type phase80TermRecorder struct {
	mu  sync.Mutex
	uri string
	buf bytes.Buffer
}

func (r *phase80TermRecorder) ID() string                                              { return r.uri }
func (r *phase80TermRecorder) Protocol() string                                        { return "ssh" }
func (r *phase80TermRecorder) URI() string                                             { return r.uri }
func (r *phase80TermRecorder) State() protocol.SessionState                            { return protocol.StateConnected }
func (r *phase80TermRecorder) Stats() protocol.SessionStats                            { return protocol.SessionStats{} }
func (r *phase80TermRecorder) OnStateChange(func(protocol.SessionState, error)) func() { return func() {} }
func (r *phase80TermRecorder) Tap(func(protocol.Frame)) func()                         { return func() {} }
func (r *phase80TermRecorder) Close() error                                            { return nil }
func (r *phase80TermRecorder) Read([]byte) (int, error)                                { select {} }
func (r *phase80TermRecorder) Resize(_, _ int) error                                   { return nil }
func (r *phase80TermRecorder) SetControlLine(_ protocol.ControlLine, _ bool) error     { return nil }
func (r *phase80TermRecorder) ControlLines() (map[protocol.ControlLine]bool, error)    { return nil, nil }
func (r *phase80TermRecorder) SendBreak(_ time.Duration) error                         { return nil }
func (r *phase80TermRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}
func (r *phase80TermRecorder) written() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func TestPhase80MarkdownRunbookCodeBlockSendToChosenTerminalAndUserHomeContext(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")

	// Set up two distinct interactive terminal session tabs:
	//  - termLinux: Linux SSH terminal
	//  - termWin:   Windows PowerShell terminal
	recLinux := &phase80TermRecorder{uri: "ssh://ops@10.10.1.10:22"}
	termLinux := app.newBlankTab("p80-lnx", "Linux-Prod", recLinux.uri, "#22c55e", ViewModeVT)
	termLinux.IsLocalTerm = false
	termLinux.sessMu.Lock()
	termLinux.ProtoSess = recLinux
	termLinux.sessMu.Unlock()
	app.SetTabTargetOS(termLinux, "linux")

	recWin := &phase80TermRecorder{uri: "rdp-ps://Admin@10.10.1.20:3389"}
	termWin := app.newBlankTab("p80-win", "Win-Node", recWin.uri, "#38bdf8", ViewModeVT)
	termWin.IsLocalTerm = false
	termWin.sessMu.Lock()
	termWin.ProtoSess = recWin
	termWin.sessMu.Unlock()
	app.SetTabTargetOS(termWin, "windows")

	app.Tabs.Set([]*TabSession{termLinux, termWin})
	app.ActiveTabID.Set(termLinux.ID)
	tt.Advance(30 * time.Millisecond)

	mdDoc := strings.Join([]string{
		"# 核心节点排障手册",
		"",
		"- [x] 确认网络可达",
		"- [ ] 采集监听端口与服务日志",
		"",
		"> 点击代码块右上角「发送到终端」可选择任意已打开的终端会话直接执行。",
		"",
		"```bash",
		"$ echo \"RUNBOOK_LINUX_OK\"",
		"$ uname -sr",
		"```",
		"",
		"```powershell",
		"PS C:\\Users\\amazing> Get-Service -Name WinRM",
		"```",
	}, "\n")

	app.SaveNotesForTarget("", termLinux.RawURI, mdDoc)
	app.OpenSessionNotesForTab(termLinux)
	tt.Advance(40 * time.Millisecond)

	if !app.NotesUI.Open.Peek() {
		t.Fatal("expected NotesUI modal open")
	}
	if !tt.HasText("核心节点排障手册") || !tt.HasText("BASH") || !tt.HasText("POWERSHELL") {
		t.Fatal("expected Markdown heading and BASH / POWERSHELL code block cards rendered in Split view")
	}

	// 1. Click top-right "Send to Terminal" on Code Block 1 (`bash`) -> verify menu lists both terminals -> pick Linux-Prod!
	if err := tt.Click("Send Code Block 1 to Terminal"); err != nil {
		t.Fatalf("click Send Code Block 1 to Terminal failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)

	linuxMenuLbl := "▶ ★ " + app.CompactTabLabel(termLinux)
	winMenuLbl := "▶ " + app.CompactTabLabel(termWin)
	if _, ok := tt.Find(linuxMenuLbl); !ok {
		t.Fatalf("expected active terminal option %q in code block Send-to-Terminal menu, menu=%v", linuxMenuLbl, tt.Menu())
	}
	if _, ok := tt.Find(winMenuLbl); !ok {
		t.Fatalf("expected second terminal option %q in code block Send-to-Terminal menu, menu=%v", winMenuLbl, tt.Menu())
	}
	if err := tt.Click(linuxMenuLbl); err != nil {
		t.Fatalf("click %q in menu failed: %v", linuxMenuLbl, err)
	}
	tt.Advance(30 * time.Millisecond)

	wantLinuxCmd := "echo \"RUNBOOK_LINUX_OK\"\nuname -sr\n"
	lnxDeadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(lnxDeadline) && recLinux.written() != wantLinuxCmd {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if got := recLinux.written(); got != wantLinuxCmd {
		t.Fatalf("Code Block 1 dispatched to Linux terminal mismatch:\ngot:  %q\nwant: %q", got, wantLinuxCmd)
	}

	// 2. Switch to Preview-only mode, click top-right "Send to Terminal" on Code Block 2 (`powershell`), and pick Win-Node!
	if err := tt.Click(app.T("notes.mode_preview")); err != nil {
		t.Fatalf("click notes.mode_preview failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)

	if err := tt.Click("Send Code Block 2 to Terminal"); err != nil {
		t.Fatalf("click Send Code Block 2 to Terminal failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(winMenuLbl); err != nil {
		t.Fatalf("click %q for Code Block 2 failed: %v", winMenuLbl, err)
	}
	tt.Advance(30 * time.Millisecond)

	if app.ActiveTabID.Peek() != termWin.ID {
		t.Fatalf("expected picking Win-Node from Send-to-Terminal menu to focus Win-Node tab")
	}
	wantWinCmd := "Get-Service -Name WinRM\r"
	winDeadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(winDeadline) && recWin.written() != wantWinCmd {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if got := recWin.written(); got != wantWinCmd {
		t.Fatalf("Code Block 2 dispatched to Windows terminal mismatch:\ngot:  %q\nwant: %q", got, wantWinCmd)
	}

	// 3. Verify 4 locales render zero raw i18n keys while Markdown Notes dialog is open
	for _, lang := range []string{"zh-TW", "en", "ja", "zh-CN"} {
		app.SetLanguage(lang)
		tt.Advance(20 * time.Millisecond)
		if !tt.HasText(app.T("notes.send_to_term")) || !tt.HasText(app.T("notes.mode_preview")) {
			t.Fatalf("locale %s missing translated Markdown Notes labels", lang)
		}
	}
	app.NotesUI.Open.Set(false)

	// 4. Verify MyDesk EffectiveInteractiveUserHomeDir & ShellWorkingDir never leak `\systemprofile`
	effHome := mydesk.EffectiveInteractiveUserHomeDir()
	if effHome == "" || strings.Contains(strings.ToLower(effHome), `\systemprofile`) {
		t.Fatalf("EffectiveInteractiveUserHomeDir must resolve real user profile, got %q", effHome)
	}
	srv := mydesk.NewHostServer()
	if swd := srv.ShellWorkingDir(); swd == "" || strings.Contains(strings.ToLower(swd), `\systemprofile`) {
		t.Fatalf("HostServer.ShellWorkingDir must not point to systemprofile, got %q", swd)
	}
}

func TestPhase80HostMonitorAutoRefreshPreservesScrollOffsetZeroJump(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 860)
	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(380)
	app.MovePanelToZone(PanelHost, ZoneRightTop)
	app.RevealPanel(PanelHost)
	app.HostAutoRefresh.Set(true)

	tab := app.OpenLocalShellTab("Local Host", "#10b981")
	app.SetActiveTab(tab.ID)
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) && tab.HostProbing.Peek() {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	tt.Advance(60 * time.Millisecond)
	app.ToggleHostSectionCollapsed("nic_bridge", true)

	buildSnap := func(tick int) HostTelemetrySnapshot {
		nets := []HostNetInterface{
			{
				Name:      "enxb07b259c92bb",
				Kind:      NICCategoryPhysical,
				MAC:       "b0:7b:25:9c:92:bb",
				SpeedText: "1 Gbps",
				State:     "UP",
				Addrs:     []string{"192.168.9.5/24", "fd7b:fc70:fc75:0:7d1b:49c:d69f:f6b2/64"},
				RXBytes:   32_660_000_000 + uint64(tick*1_400_000),
				TXBytes:   13_810_000_000 + uint64(tick*23_000),
				RXRateBps: 1_400_000,
				TXRateBps: 23_100,
			},
			{
				Name:  "wlp3s0",
				Kind:  NICCategoryPhysical,
				MAC:   "9a:40:29:b1:f8:84",
				State: "UP",
			},
		}
		for i := 1; i <= 22; i++ {
			nets = append(nets, HostNetInterface{
				Name:      fmt.Sprintf("br-bridge-%02d", i),
				Kind:      NICCategoryBridge,
				MAC:       fmt.Sprintf("02:42:13:10:61:%02x", i),
				SpeedText: "10 Gbps",
				State:     "UP",
				Addrs:     []string{fmt.Sprintf("10.162.%d.1/20", i)},
				RXBytes:   uint64(i)*120_000_000 + uint64(tick*18_000),
				TXBytes:   uint64(i)*170_000_000 + uint64(tick*21_000),
				RXRateBps: float64(17 + tick),
				TXRateBps: float64(21 + tick),
			})
		}
		return HostTelemetrySnapshot{
			Hostname:      "workstation-24nic",
			OSRelease:     "Fedora Linux 42",
			KernelArch:    "6.14.0 x86_64",
			UptimeText:    "5d 12h 18m",
			LoadAvg:       "0.84 0.76 0.65",
			CPUCores:      16,
			HasCPUPct:     true,
			CPUUsagePct:   18.5 + float64(tick%7),
			MemTotalBytes: 64 << 30,
			MemUsedBytes:  28 << 30,
			MemUsedPct:    43.7,
			Disks: []HostDiskInfo{
				{Filesystem: "/dev/nvme0n1p1", Mount: "/boot", TotalBytes: 1 << 30, UsedBytes: 560 << 20, AvailBytes: 441 << 20, UsedPct: 56},
				{Filesystem: "/dev/nvme1n1p1", Mount: "/home", TotalBytes: 1876 << 30, UsedBytes: 1124 << 30, AvailBytes: 656 << 30, UsedPct: 60},
			},
			Nets:       nets,
			ProbeRTTMs: int64(3 + (tick % 3)),
			UpdatedAt:  fmt.Sprintf("16:11:%02d", 10+tick),
		}
	}

	tab.HostInfo.Set(buildSnap(1))
	tt.Advance(50 * time.Millisecond)

	if _, ok := tt.Find("enxb07b259c92bb"); !ok {
		t.Fatal("expected enxb07b259c92bb rendered in Host Info panel")
	}
	hostHeader, ok := tt.Find("LOCAL")
	if !ok {
		t.Fatal("expected LOCAL scope badge in Host Info panel header")
	}
	scrollPt := ui.Point{X: hostHeader.X + 80, Y: hostHeader.Y + 90}

	// Scroll deep down the Host Info panel until br-bridge-18 enters view and top items scroll far upward
	var br18Before ui.Rect
	foundBr18 := false
	for step := 0; step < 35; step++ {
		tt.Scroll(scrollPt, 0, 220)
		tt.Advance(16 * time.Millisecond)
		if r, vis := tt.Find("br-bridge-18"); vis && r.Y >= hostHeader.Y+24 && r.Y <= hostHeader.Y+280 {
			br18Before = r
			foundBr18 = true
			break
		}
	}
	if !foundBr18 {
		t.Fatal("failed to scroll Host Info panel down to br-bridge-18")
	}

	// Simulate 4 full periodic auto-refresh cycles (HostProbing true -> new HostInfo snapshot -> HostProbing false)
	for tick := 2; tick <= 5; tick++ {
		tab.HostProbing.Set(true)
		tt.Advance(20 * time.Millisecond)
		tab.HostInfo.Set(buildSnap(tick))
		tab.HostProbing.Set(false)
		tt.Advance(30 * time.Millisecond)

		br18After, stillVis := tt.Find("br-bridge-18")
		if !stillVis {
			t.Fatalf("REGRESSION on tick %d: Host Info auto-refresh reset ScrollView to top (br-bridge-18 scrolled out of view)!", tick)
		}
		if dy := math.Abs(float64(br18After.Y - br18Before.Y)); dy > 1.5 {
			t.Fatalf("REGRESSION on tick %d: Host Info auto-refresh jumped ScrollView vertically by %.2fpx (beforeY=%.1f afterY=%.1f)!",
				tick, dy, br18Before.Y, br18After.Y)
		}
	}

	// Also verify KVM virsh discovery & lifecycle commands target qemu:///system explicitly
	vmProbeScript := buildVMDiscoveryScript()
	if !strings.Contains(vmProbeScript, "qemu:///system") {
		t.Fatalf("expected buildVMDiscoveryScript to query virsh -c qemu:///system, got:\n%s", vmProbeScript)
	}
	vmItem := ServerWorkloadItem{ID: "2", Name: "win11-kvm", Kind: WorkloadVM, Runtime: "virsh"}
	for _, act := range []string{"start", "shutdown", "reboot", "logs"} {
		actCmd := buildVMWorkloadActionCommand(vmItem, act)
		if !strings.Contains(actCmd, "qemu:///system") {
			t.Fatalf("expected virsh %s command to target qemu:///system, got %q", act, actCmd)
		}
	}
	consoleCmd := BuildWorkloadInteractiveShellCommand(vmItem, "linux", false)
	if !strings.Contains(consoleCmd, "virsh -c qemu:///system console") {
		t.Fatalf("expected virsh console command to target qemu:///system, got %q", consoleCmd)
	}
}
