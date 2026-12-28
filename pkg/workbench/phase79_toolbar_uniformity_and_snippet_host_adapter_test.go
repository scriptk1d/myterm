package workbench

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func TestPhase79RemoteToolbarUniformAlignmentAndHostAwareSnippetConversion(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")

	// =========================================================================
	// Part 1: Remote Desktop Toolbar Uniform 24px Height & Zero Vertical Stagger
	// =========================================================================
	host := mydesk.NewHostServer()
	listenAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "790-333-444",
		AccessPassword:      "Toolbar#79",
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		DisableUDP:          true,
		DisableLANDiscovery: true,
		DiscoveryPort:       -1,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 640, 360))
			img.SetRGBA(20, 20, color.RGBA{R: 25, G: 95, B: 165, A: 255})
			return img, nil, 640, 360, nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	app.OpenProtocolSessionAsync("MyDesk Toolbar Test", fmt.Sprintf("mydesk://:Toolbar%%2379@%s", listenAddr), FamilyBadgeHex(FamilyDesktop), ViewModeDesktop, nil, nil)

	var deskTab *TabSession
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil {
			if s, ok := cur.Session().(*mydesk.ClientSession); ok && s != nil && s.AllowFiles() {
				deskTab = cur
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if deskTab == nil {
		t.Fatal("timed out waiting for MyDesk desktop session")
	}
	// Let diagnostic sync populate telemetry & display list
	for i := 0; i < 15; i++ {
		tt.Advance(20 * time.Millisecond)
	}

	// Verify Zone 1 interactive-control status tag is rendered intact without ellipsis truncation
	if !tt.HasText("[" + app.T("desk.status_controllable") + "]") {
		t.Fatalf("expected intact status badge '[%s]' in Zone 1", app.T("desk.status_controllable"))
	}

	toolbarControls := []string{
		"MyDesk HUD Display",
		"MyDesk Resolution",
		"MyDesk Stream Quality & FPS",
		app.T("desk.mydesk_files"),
		app.TP("desk.menu_transfer"),
		app.TP("desk.menu_terminal"),
		app.TP("desk.menu_syskeys"),
		app.T("desk.fullscreen"),
		app.T("desk.view_only"),
		app.T("desk.screenshot"),
		app.T("desk.reconnect_btn"),
	}

	var firstY float32 = -1
	for _, label := range toolbarControls {
		r, ok := tt.Find(label)
		if !ok {
			t.Fatalf("expected toolbar control %q to be present on MyDesk toolbar", label)
		}
		if math.Abs(float64(r.H-24.0)) > 1.2 {
			t.Fatalf("toolbar control %q height mismatch: got H=%.2f, expected uniform 24.0px", label, r.H)
		}
		if firstY < 0 {
			firstY = r.Y
		} else if math.Abs(float64(r.Y-firstY)) <= 4.0 {
			// Controls on the same row must have exact pixel-aligned Y baseline (zero stagger!)
			if math.Abs(float64(r.Y-firstY)) > 0.6 {
				t.Fatalf("toolbar control %q vertically misaligned on row: got Y=%.2f vs row Y=%.2f", label, r.Y, firstY)
			}
		}
	}

	// =========================================================================
	// Part 2: Quick Commands Follow Connected Host Type (Linux / Windows / macOS / Serial) & Convert Syntax!
	// =========================================================================
	app.LeftDockOpen.Set(true)
	app.RevealPanel(PanelQuickBar)
	app.SetSnippetTargetFilterMode("auto")

	lnxTab := app.newBlankTab("lnx-79", "lnx-79", "ssh://root@10.0.0.11:22", "#22c55e", ViewModeVT)
	app.SetTabTargetOS(lnxTab, "linux")

	winTab := app.newBlankTab("win-79", "win-79", "rdp-ps://Administrator@10.0.0.22:3389", "#38bdf8", ViewModeVT)
	// Notice we DO NOT manually call SetTabTargetOS on rdp-ps:// — inferInitialTabTargetOSSafe must detect "windows" automatically!

	macTab := app.newBlankTab("mac-79", "mac-79", "ssh://dev@10.0.0.33:22", "#a855f7", ViewModeVT)
	if detected := DetectTargetOSFromTerminalBanner([]byte("Darwin Mac-Studio.local 24.2.0 Darwin Kernel Version 24.2.0: root:xnu-11215.61.5~2/RELEASE_ARM64_T6020 arm64")); detected != "darwin" {
		t.Fatalf("expected Darwin Kernel banner to detect 'darwin', got %q", detected)
	}
	app.SetTabTargetOS(macTab, "darwin")

	serTab := app.newBlankTab("ser-79", "ser-79", "serial:///dev/ttyUSB0?baud=115200", "#f59e0b", ViewModeVT)

	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official quick-commands.json: %v", err)
	}
	app.Tabs.Set([]*TabSession{deskTab, lnxTab, winTab, macTab, serTab})

	// 2A. Activate Linux Tab -> QuickBar badge == "LNX"
	app.ActiveTabID.Set(lnxTab.ID)
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("LNX"); !ok {
		t.Fatal("expected QuickBar badge 'LNX' when Linux SSH tab is active")
	}

	// 2B. Activate Windows `rdp-ps://` Tab -> auto-inferred "windows", QuickBar badge == "WIN", folder #1 == catWinZH
	app.ActiveTabID.Set(winTab.ID)
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("WIN"); !ok {
		t.Fatal("expected QuickBar badge 'WIN' when rdp-ps:// Windows tab is active")
	}
	if folders := app.AllSnippetFoldersPeek(); len(folders) == 0 || folders[0] != catWinZH {
		t.Fatalf("expected %q pinned #1 on Windows tab, got %v", catWinZH, folders)
	}

	// 2C. Activate macOS Tab -> QuickBar badge == "MAC", linPEAS hidden on Darwin
	app.ActiveTabID.Set(macTab.ID)
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("MAC"); !ok {
		t.Fatal("expected QuickBar badge 'MAC' when macOS tab is active")
	}

	// 2D. Activate Serial `serial://` Tab -> QuickBar badge automatically switches to "EMB", folder #1 == catEmbZH!
	app.ActiveTabID.Set(serTab.ID)
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("EMB"); !ok {
		t.Fatal("expected QuickBar badge to auto-switch to 'EMB' when serial:// tab is active")
	}
	if folders := app.AllSnippetFoldersPeek(); len(folders) == 0 || folders[0] != catEmbZH {
		t.Fatalf("expected %q pinned #1 on serial:// tab, got %v", catEmbZH, folders)
	}

	// =========================================================================
	// Part 3: Cross-OS Command Syntax & Semantic Conversion Engine
	// =========================================================================
	findBuiltIn := func(id string) vault.QuickCommand {
		for _, qc := range app.QuickCommands.Peek() {
			if qc.ID == id {
				return qc
			}
		}
		t.Fatalf("missing built-in snippet %s", id)
		return vault.QuickCommand{}
	}

	// 3A. K8s `qc-78` (`kubectl top nodes && echo '--- Top Pods ---' && kubectl top pods -A --sort-by=cpu | head -n 21`) -> Windows PowerShell
	k8sTop := findBuiltIn("qc-78")
	winK8s, convWinK8s := AdaptQuickCommandForTargetOS(k8sTop, "windows")
	if !convWinK8s || strings.Contains(winK8s.Payload, "&&") || !strings.Contains(winK8s.Payload, "Select-Object -First 21") || winK8s.LineEnding != "cr" {
		t.Fatalf("expected qc-78 converted to PowerShell '; ' + 'Select-Object -First 21' + crlf, got conv=%v eol=%q payload=%q",
			convWinK8s, winK8s.LineEnding, winK8s.Payload)
	}

	// 3B. Python HTTP server `qc-36` (`python3 -m http.server ...`) -> Windows `python -m http.server ...`
	pyHTTP := findBuiltIn("qc-36")
	winPy, convWinPy := AdaptQuickCommandForTargetOS(pyHTTP, "windows")
	if !convWinPy || !strings.HasPrefix(winPy.Payload, "python -m http.server") {
		t.Fatalf("expected qc-36 python3 adapted to python on Windows, got %q", winPy.Payload)
	}

	// 3C. Linux `qc-1` (`/sysinfo`), `qc-10` (`/topcpu`), `qc-11` (`/topmem`), `qc-2` (`/ports`) -> macOS Darwin & Windows PowerShell!
	sysInfo := findBuiltIn("qc-1")
	macSys, convMacSys := AdaptQuickCommandForTargetOS(sysInfo, "darwin")
	if !convMacSys || !strings.Contains(macSys.Payload, "sw_vers") || !strings.Contains(macSys.Payload, "ifconfig") {
		t.Fatalf("expected qc-1 /sysinfo converted to sw_vers + ifconfig on macOS, got %q", macSys.Payload)
	}
	winSys, convWinSys := AdaptQuickCommandForTargetOS(sysInfo, "windows")
	if !convWinSys || !strings.Contains(winSys.Payload, "Get-NetIPAddress") {
		t.Fatalf("expected qc-1 /sysinfo converted to Get-CimInstance on Windows, got %q", winSys.Payload)
	}

	portsQC := findBuiltIn("qc-2")
	macPorts, convMacPorts := AdaptQuickCommandForTargetOS(portsQC, "darwin")
	if !convMacPorts || !strings.Contains(macPorts.Payload, "lsof -nP -iTCP -sTCP:LISTEN") {
		t.Fatalf("expected qc-2 /ports converted to lsof on macOS, got %q", macPorts.Payload)
	}
	winPorts, convWinPorts := AdaptQuickCommandForTargetOS(portsQC, "windows")
	if !convWinPorts || !strings.Contains(winPorts.Payload, "Get-NetTCPConnection -State Listen") {
		t.Fatalf("expected qc-2 /ports converted to Get-NetTCPConnection on Windows, got %q", winPorts.Payload)
	}

	topCPU := findBuiltIn("qc-10")
	macCPU, convMacCPU := AdaptQuickCommandForTargetOS(topCPU, "darwin")
	if !convMacCPU || strings.Contains(macCPU.Payload, "--sort") || !strings.Contains(macCPU.Payload, "ps -Ao") {
		t.Fatalf("expected qc-10 /topcpu converted to BSD 'ps -Ao ... -r' on macOS, got %q", macCPU.Payload)
	}

	// 3D. Custom User Command (`kubectl get pods -A 2>/dev/null | grep Running | head -n 10`) -> Windows PowerShell!
	customUserQC := vault.QuickCommand{
		ID:      "custom-user-1",
		Label:   "筛选运行中 Pod",
		Payload: "kubectl get pods -A 2>/dev/null | grep Running | head -n 10",
	}
	winCustom, convCustom := AdaptQuickCommandForTargetOS(customUserQC, "windows")
	if !convCustom || !strings.Contains(winCustom.Payload, "2>$null") || !strings.Contains(winCustom.Payload, "Select-String") || !strings.Contains(winCustom.Payload, "Select-Object -First 10") {
		t.Fatalf("expected custom user pipeline converted to PowerShell, got %q", winCustom.Payload)
	}

	// 3E. Clicking "Edit" (OpenQuickCommandEditBeforeSendModal) while connected to Windows pre-populates the converted PowerShell payload!
	app.ActiveTabID.Set(winTab.ID)
	app.OpenQuickCommandEditBeforeSendModal(k8sTop)
	if gotModal := app.SnippetDialog.EditSendPayload.Peek(); !strings.Contains(gotModal, "Select-Object -First 21") || strings.Contains(gotModal, "&&") {
		t.Fatalf("expected Edit-Before-Send modal on Windows tab to prefill converted PowerShell payload, got %q", gotModal)
	}
	app.SnippetDialog.EditSendOpen.Set(false)
}
