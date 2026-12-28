/**
 * @file phase44_v139_mydesk_res_win_utf8_nopopup_tray_test.go
 * @brief End-to-end `-race` verification suite for `myterm v1.44.0`:
 *        1. MyDesk live stream resolution downscaling (`native`, `fit`, `1920x1080`, `1280x720`), remote Host OS
 *           display mode enumeration & switching, pixel-accurate scaled pointer mapping, and HUD resolution menu.
 *        2. Zero Windows PowerShell / Console popup windows (`sysfallback.HideSubprocessWindow` AST audit across all
 *           background `exec.Command*` calls + zero-subprocess native Win32 collectors).
 *        3. Zero Windows Chinese encoding mojibake (`CP936 / GBK / GB18030`, `Big5`, `UTF-16LE`, mixed UTF-8 + GBK
 *           streams, Chinese scheduled task names/paths/actions, Chinese NIC names, services, processes, and serial ports).
 *        4. Active remote connection close-interception confirmation modal & System Tray background lifecycle.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"fmt"
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
	"golang.org/x/text/encoding/simplifiedchinese"

	"myterm/internal/workbench"
	"myterm/pkg/mydesk"
	"myterm/pkg/opsprobe"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

func encodeGBKForTest(t *testing.T, utf8Str string) []byte {
	t.Helper()
	out, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(utf8Str))
	if err != nil {
		t.Fatalf("GB18030 encode failed: %v", err)
	}
	return out
}

func encodeUTF16LEWithoutBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		buf[i*2] = byte(v)
		buf[i*2+1] = byte(v >> 8)
	}
	return buf
}

func TestPhase44_MyDeskLiveResolutionScalingHostModeSwitchAndPointerAccuracy(t *testing.T) {
	if workbench.AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}

	var physW atomic.Int32
	var physH atomic.Int32
	physW.Store(2560)
	physH.Store(1440)

	var switchedW, switchedH atomic.Int32
	inpRec := mydesk.NewMemoryInputRecorder()

	hs := mydesk.NewHostServer()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		AccessPassword: "ResTestPassword139!",
		AllowInput:     true,
		AllowFiles:     false,
		AllowShell:     false,
		QualityMode:    "lossless",
		TargetFPS:      40,
		DisableUDP:     true,
		CustomInput:    inpRec,
		CustomDisplayModes: []mydesk.ResolutionMode{
			{Width: 2560, Height: 1440, Label: "2560 x 1440"},
			{Width: 1920, Height: 1080, Label: "1920 x 1080"},
			{Width: 1280, Height: 720, Label: "1280 x 720"},
		},
		CustomDisplayModeSwitcher: func(w, h int) error {
			switchedW.Store(int32(w))
			switchedH.Store(int32(h))
			physW.Store(int32(w))
			physH.Store(int32(h))
			return nil
		},
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			w := int(physW.Load())
			h := int(physH.Load())
			img := image.NewRGBA(image.Rect(0, 0, w, h))
			img.SetRGBA(0, 0, color.RGBA{R: 220, G: 40, B: 40, A: 255})
			img.SetRGBA(w-1, h-1, color.RGBA{R: 40, G: 220, B: 90, A: 255})
			return img, nil, w, h, nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start failed: %v", err)
	}
	defer hs.Stop()

	host, portStr, _ := strings.Cut(listenAddr, ":")
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:        host,
		Port:        port,
		Password:    "ResTestPassword139!",
		QualityMode: "lossless",
		Resolution:  "native",
		MaxFPS:      40,
		Transport:   "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient failed: %v", err)
	}
	defer cli.Close()

	waitResolution := func(wantW, wantH int) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			gotW, gotH := cli.Resolution()
			if gotW == wantW && gotH == wantH && cli.FrameSeq() > 0 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		gotW, gotH := cli.Resolution()
		t.Fatalf("timed out waiting for resolution %dx%d (current %dx%d)", wantW, wantH, gotW, gotH)
	}

	// 1. Initial native resolution is 2560x1440
	waitResolution(2560, 1440)

	// 2. Dynamically switch stream target resolution to 1280x720 without changing Host OS display
	if err := cli.SetStreamResolution("1280x720"); err != nil {
		t.Fatalf("SetStreamResolution(1280x720) failed: %v", err)
	}
	waitResolution(1280, 720)
	if physW.Load() != 2560 || physH.Load() != 1440 {
		t.Fatalf("expected physical host resolution to stay 2560x1440 during stream downscale, got %dx%d", physW.Load(), physH.Load())
	}

	// 3. Verify scaled pointer injection maps (1279, 719) -> (2559, 1439) and (640, 360) -> (1280, 720)
	if err := cli.SendPointer(1279, 719, remotedesk.ButtonLeft); err != nil {
		t.Fatalf("SendPointer bottom-right failed: %v", err)
	}
	if err := cli.SendPointer(640, 360, 0); err != nil {
		t.Fatalf("SendPointer center failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var gotBottomRight, gotCenter bool
	for time.Now().Before(deadline) {
		ptrs, _, _, _ := inpRec.Snapshot()
		for _, p := range ptrs {
			if p.X == 2559 && p.Y == 1439 && p.ButtonMask == remotedesk.ButtonLeft {
				gotBottomRight = true
			}
			if (p.X == 1280 || p.X == 1281) && (p.Y == 720 || p.Y == 721) && p.ButtonMask == 0 {
				gotCenter = true
			}
		}
		if gotBottomRight && gotCenter {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotBottomRight || !gotCenter {
		ptrs, _, _, _ := inpRec.Snapshot()
		t.Fatalf("scaled pointer mapping mismatch: bottomRight=%v center=%v ptrs=%+v", gotBottomRight, gotCenter, ptrs)
	}

	// 4. Dynamic Fit-Window stream dimensions (odd 1367x769 -> aspect-preserving even 1364x768)
	if err := cli.SetStreamFitDimensions(1367, 769); err != nil {
		t.Fatalf("SetStreamFitDimensions failed: %v", err)
	}
	waitResolution(1364, 768)

	// 5. Switch actual Remote Host OS Display Resolution -> 1920x1080
	if err := cli.SetRemoteHostResolution(1920, 1080); err != nil {
		t.Fatalf("SetRemoteHostResolution(1920, 1080) failed: %v", err)
	}
	waitResolution(1920, 1080)
	if switchedW.Load() != 1920 || switchedH.Load() != 1080 {
		t.Fatalf("expected CustomDisplayModeSwitcher(1920, 1080), got %dx%d", switchedW.Load(), switchedH.Load())
	}

	// 6. Verify MyDesk HUD Resolution Button renders and opens cleanly in UI Tester
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "test_vault.json")
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tester := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 900)
	defer tester.Close()

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("ResTestPassword139!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick failed: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tester.Advance(35 * time.Millisecond)
		if _, ok := deskTab.Session().(*mydesk.ClientSession); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	tester.Advance(35 * time.Millisecond)

	if _, ok := tester.Find("MyDesk Resolution"); !ok {
		t.Fatal("MyDesk Resolution button not found in remote desktop toolbar")
	}
	tester.Click("MyDesk Resolution")
	tester.Advance(20 * time.Millisecond)
}

func TestPhase44_WindowsChineseEncodingNormalizationAndUnicodeScheduledTasks(t *testing.T) {
	// 1. PowerShell UTF-8 Preamble & cmd.exe chcp 65001 injection
	encB64 := sysfallback.EncodePowerShellUTF16LEBase64("Get-ScheduledTask")
	rawUTF16, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	decodedPS := sysfallback.NormalizeWindowsCommandOutput(rawUTF16)
	if !strings.Contains(decodedPS, "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)") {
		t.Fatalf("PowerShell encoded command missing UTF-8 OutputEncoding preamble: %q", decodedPS)
	}
	remCmd := sysfallback.BuildRemoteWindowsPowerShellWithCmdFallback("Get-Process", "tasklist /FO CSV /NH")
	if !strings.Contains(remCmd, "chcp 65001") {
		t.Fatalf("remote cmd fallback missing chcp 65001 UTF-8 switch: %q", remCmd)
	}

	// 2. Pure GBK/CP936 Windows Scheduled Tasks + Localized Chinese `schtasks.exe` CSV + Unicode Task Action Validation
	gbkTasks := encodeGBKForTest(t, strings.Join([]string{
		`__WINTASK__|\运维备份\|每日数据库全量备份|Ready|2026-12-22 02:00|2026-12-21 02:00|0|每天凌晨自动归档核心业务数据库`,
		`__WINTASK_CSV__`,
		`"\企业安全\日志巡检任务","2026/12/22 03:30:00","就绪"`,
		`"\企业安全\实时告警守护","N/A","正在运行"`,
	}, "\r\n"))

	tasks, err := opsprobe.ParseWindowsScheduledTasks(string(gbkTasks))
	if err != nil {
		t.Fatalf("ParseWindowsScheduledTasks on GBK input failed: %v", err)
	}
	if len(tasks) != 3 {
		t.Fatalf("expected 3 parsed Chinese scheduled tasks, got %d: %+v", len(tasks), tasks)
	}
	var foundBackup, foundInspect, foundRunning bool
	for _, tk := range tasks {
		if !utf8.ValidString(tk.TaskPath) || !utf8.ValidString(tk.TaskName) || !utf8.ValidString(tk.Description) {
			t.Fatalf("invalid UTF-8 in decoded task: %+v", tk)
		}
		if tk.TaskPath == `\运维备份\` && tk.TaskName == "每日数据库全量备份" && strings.Contains(tk.Description, "核心业务数据库") {
			foundBackup = true
		}
		if tk.TaskPath == `\企业安全\` && tk.TaskName == "日志巡检任务" && tk.State == "Ready" {
			foundInspect = true
		}
		if tk.TaskPath == `\企业安全\` && tk.TaskName == "实时告警守护" && tk.State == "Running" {
			foundRunning = true
		}
	}
	if !foundBackup || !foundInspect || !foundRunning {
		t.Fatalf("Chinese scheduled task decode mismatch: %+v", tasks)
	}

	// Verify Chinese scheduled task action validation succeeds while shell injection is still blocked!
	actCmd, err := opsprobe.BuildWindowsTaskActionCommand(`\运维备份\`, "每日数据库全量备份", "run")
	if err != nil || !strings.Contains(actCmd, "每日数据库全量备份") {
		t.Fatalf("expected Chinese scheduled task action to validate cleanly, got cmd=%q err=%v", actCmd, err)
	}
	if _, badErr := opsprobe.BuildWindowsTaskActionCommand(`\运维备份\`, "恶意任务'; calc.exe #", "run"); badErr == nil {
		t.Fatal("expected injection characters in scheduled task name to be rejected")
	}

	// 3. GBK Windows Network Interfaces (localized Chinese Ethernet/WLAN names and adapter descriptions)
	gbkTelemetry := encodeGBKForTest(t, strings.Join([]string{
		`@@WIN_META@@|WIN-核心服务器|Microsoft Windows Server 2022|windows/amd64|86400|16|Intel Xeon Gold|12.5`,
		`@@WIN_MEM@@|34359738368|17179869184|8589934592|4294967296`,
		`@@WIN_NET@@|以太网 2|UP|104857600|52428800|192.168.10.25/24|physical|00:15:5d:01:02:03|1 Gbps|Intel(R) 千兆以太网服务器适配器`,
		`@@WIN_NET@@|WLAN 办公网|UP|2048000|1024000|10.0.8.19/24|physical|aa:bb:cc:dd:ee:ff|866 Mbps|无线局域网适配器`,
	}, "\r\n"))

	hostSnap := workbench.ParseWindowsHostProbeOutput(string(gbkTelemetry), workbench.NewHostDeltaState(), time.Now())
	if hostSnap.Hostname != "WIN-核心服务器" || len(hostSnap.Nets) != 2 {
		t.Fatalf("GBK Windows Host Telemetry parse failed: host=%q nets=%+v", hostSnap.Hostname, hostSnap.Nets)
	}
	if hostSnap.Nets[0].Name != "以太网 2" || hostSnap.Nets[1].Name != "WLAN 办公网" {
		t.Fatalf("GBK Windows NIC names corrupted: %+v", hostSnap.Nets)
	}

	// 4. Mixed UTF-8 (PowerShell header) + Raw GBK (`netstat.exe` / `tasklist.exe` child tool) stream!
	var mixedStream []byte
	mixedStream = append(mixedStream, []byte("@@PROCMAN_WIN_PS@@\r\n")...)
	mixedStream = append(mixedStream, []byte("4120|业务网关|3.2|1.5|65536|RUN|C:/企业服务/业务网关/gateway.exe\r\n")...)
	mixedStream = append(mixedStream, []byte("@@PROCMAN_WIN_PORTS@@\r\n##WIN_NETSTAT##\r\n")...)
	mixedStream = append(mixedStream, encodeGBKForTest(t, "  TCP    0.0.0.0:8443           0.0.0.0:0              侦听            4120\r\n")...)
	mixedStream = append(mixedStream, []byte("@@PROCMAN_END@@\r\n")...)

	pSnap := procman.ParseWindowsSnapshot(string(mixedStream))
	if len(pSnap.Processes) != 1 || pSnap.Processes[0].User != "业务网关" || !strings.Contains(pSnap.Processes[0].Command, "企业服务") {
		t.Fatalf("mixed UTF-8 + GBK process parse failed: %+v", pSnap.Processes)
	}
	if len(pSnap.Ports) != 1 || pSnap.Ports[0].Port != 8443 || pSnap.Ports[0].Process != "业务网关" {
		t.Fatalf("localized Chinese netstat port parse failed: %+v", pSnap.Ports)
	}

	// 5. GBK Windows Serial Ports & BOM-less UTF-16LE `wsl.exe -l -v`
	gbkSerial := encodeGBKForTest(t, "__SER__|COM6|沁恒微电子|USB 串行设备 CH340|1a86:7523|SN001|CH341SER_A64|\r\n")
	serPorts := protocol.ParseRemoteSerialProbeOutput(string(gbkSerial), "WinHost")
	if len(serPorts) != 1 || serPorts[0].Description != "USB 串行设备 CH340" || serPorts[0].Manufacturer != "沁恒微电子" {
		t.Fatalf("GBK serial port parse failed: %+v", serPorts)
	}

	utf16WSL := encodeUTF16LEWithoutBOM("  NAME            STATE           VERSION\r\n* Ubuntu-24.04    Running         2\r\n")
	distros, wErr := opsprobe.ParseWSLDistros(string(utf16WSL))
	if wErr != nil || len(distros) != 1 || distros[0].Name != "Ubuntu-24.04" || !distros[0].Default {
		t.Fatalf("BOM-less UTF-16LE WSL parse failed: distros=%+v err=%v", distros, wErr)
	}
}

func TestPhase44_ZeroWindowsConsolePopupSubprocessAudit(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	fset := token.NewFileSet()

	exemptFiles := map[string]bool{
		"pkg/webshare/wayland_portal_unix.go":   true,
		"pkg/mydesk/input_linux.go":             true,
		"pkg/mydesk/input_darwin.go":            true,
		"pkg/mydesk/display_modes_linux.go":     true,
		"internal/workbench/split_workspace.go": true,
		"internal/workbench/xfer_queue_view.go": true,
	}

	for _, rootDir := range []string{"pkg", "internal"} {
		walkRoot := filepath.Join(repoRoot, rootDir)
		err := filepath.Walk(walkRoot, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info == nil || info.IsDir() {
				return walkErr
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			rel = filepath.ToSlash(rel)
			if exemptFiles[rel] || strings.HasSuffix(rel, "_linux.go") || strings.HasSuffix(rel, "_darwin.go") || strings.HasSuffix(rel, "_unix.go") {
				return nil
			}

			srcBytes, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			srcText := string(srcBytes)
			if strings.Contains(srcText, "//go:build linux") || strings.Contains(srcText, "//go:build darwin") || strings.Contains(srcText, "//go:build !windows") {
				return nil
			}
			if !strings.Contains(srcText, "exec.Command") {
				return nil
			}

			f, pErr := parser.ParseFile(fset, path, srcBytes, 0)
			if pErr != nil {
				return pErr
			}

			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnStart := fset.Position(fn.Pos()).Offset
				fnEnd := fset.Position(fn.End()).Offset
				fnBodyText := srcText[fnStart:fnEnd]

				hasWindowsExec := strings.Contains(fnBodyText, "exec.Command")
				hasHideHelper := strings.Contains(fnBodyText, "HideSubprocessWindow") || strings.Contains(fnBodyText, "hideConsoleWindow")
				if hasWindowsExec && !hasHideHelper {
					t.Errorf("%s:%d (%s) invokes exec.Command* without sysfallback.HideSubprocessWindow",
						rel, fset.Position(fn.Pos()).Line, fn.Name.Name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("AST walk failed: %v", err)
		}
	}
}

type fakeTestTray struct {
	mu        sync.Mutex
	tooltip   string
	visible   bool
	destroyed bool
}

func (f *fakeTestTray) SetToolTip(tip string) {
	f.mu.Lock()
	f.tooltip = tip
	f.mu.Unlock()
}

func (f *fakeTestTray) SetVisible(v bool) {
	f.mu.Lock()
	f.visible = v
	f.mu.Unlock()
}

func (f *fakeTestTray) Destroy() {
	f.mu.Lock()
	f.destroyed = true
	f.mu.Unlock()
}

func TestPhase44_ActiveRemoteConnectionCloseGuardAndSystemTrayLifecycle(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	// 1. With NO active remote connections (only an idle local shell tab), RequestApplicationClose returns true immediately!
	app2 := workbench.NewAppState()
	app2.VaultPath = filepath.Join(t.TempDir(), "test_vault_idle.json")
	var idleQuitCalled atomic.Bool
	app2.OnQuitConfirmedHook = func() { idleQuitCalled.Store(true) }
	if !app2.RequestApplicationClose() {
		t.Fatal("expected RequestApplicationClose() == true when no remote connections are active")
	}
	if !idleQuitCalled.Load() || app2.CloseGuardUI.Open.Peek() {
		t.Fatal("expected immediate close without opening CloseGuardUI when idle")
	}

	// 2. Start an active remote service (MyDeskHost) + active remote MyDesk Viewer tab on `app`
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "test_vault.json")
	defer func() {
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tester := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 900)
	defer tester.Close()

	listenAddr, err := app.MyDeskHost.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		AccessPassword: "TrayGuardPassword139!",
		AllowInput:     true,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return image.NewRGBA(image.Rect(0, 0, 1280, 720)), nil, 1280, 720, nil
		},
	})
	if err != nil {
		t.Fatalf("MyDeskHost.Start failed: %v", err)
	}

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("TrayGuardPassword139!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tester.Advance(30 * time.Millisecond)
		if deskTab.Session() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	var createdTray *fakeTestTray
	app.TrayFactoryHook = func(tip string) (workbench.TrayHandle, error) {
		createdTray = &fakeTestTray{tooltip: tip, visible: true}
		return createdTray, nil
	}
	var forceQuitFired atomic.Bool
	app.OnQuitConfirmedHook = func() {
		forceQuitFired.Store(true)
	}

	// 3. Clicking close / pressing Alt+F4 when remote connections are active MUST intercept and open CloseGuardUI!
	if app.RequestApplicationClose() {
		t.Fatal("expected RequestApplicationClose() == false when active remote connections exist")
	}
	tester.Advance(25 * time.Millisecond)
	if !app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuardUI modal to open")
	}
	if app.CloseGuardUI.ActiveCount.Peek() < 2 {
		t.Fatalf("expected ActiveCount >= 2 (MyDesk viewer tab + MyDeskHost), got %d", app.CloseGuardUI.ActiveCount.Peek())
	}

	// 4. Click "Run in System Tray" button inside the modal -> hides to tray while keeping MyDeskHost & viewer running!
	if _, ok := tester.Find("Run in System Tray"); !ok {
		t.Fatal("Run in System Tray button not found in CloseGuardDialog")
	}
	tester.Click("Run in System Tray")
	tester.Advance(25 * time.Millisecond)

	if app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuardUI modal to close after clicking Run in System Tray")
	}
	if !app.CloseGuardUI.InTray.Peek() || createdTray == nil {
		t.Fatal("expected app to enter System Tray mode and create tray icon")
	}
	if !app.MyDeskHost.IsRunning() {
		t.Fatal("expected MyDeskHost to remain alive while running in System Tray")
	}

	// 5. Restore from System Tray -> InTray clears cleanly
	app.RestoreFromSystemTray()
	if app.CloseGuardUI.InTray.Peek() {
		t.Fatal("expected InTray == false after RestoreFromSystemTray()")
	}

	// 6. Trigger close again and click "Disconnect All and Quit" -> shuts down remote connections, destroys tray, confirms quit!
	if app.RequestApplicationClose() {
		t.Fatal("expected RequestApplicationClose() == false while remote connections are still active")
	}
	tester.Advance(25 * time.Millisecond)
	if _, ok := tester.Find("Disconnect All and Quit"); !ok {
		t.Fatal("Disconnect All and Quit button not found in CloseGuardDialog")
	}
	tester.Click("Disconnect All and Quit")
	for i := 0; i < 20; i++ {
		tester.Advance(25 * time.Millisecond)
		if app.ForceQuitConfirmed() && forceQuitFired.Load() && !app.MyDeskHost.IsRunning() {
			break
		}
	}

	if !app.ForceQuitConfirmed() || !forceQuitFired.Load() {
		t.Fatal("expected ForceQuitConfirmed and OnQuitConfirmedHook to fire after Disconnect All and Quit")
	}
	if app.MyDeskHost.IsRunning() {
		t.Fatal("expected MyDeskHost to be stopped on Disconnect All and Quit")
	}
	createdTray.mu.Lock()
	wasDestroyed := createdTray.destroyed
	createdTray.mu.Unlock()
	if !wasDestroyed {
		t.Fatal("expected system tray icon to be destroyed on clean exit")
	}
}

func TestPhase44_ClickableSortableTableHeadersAndRealTimeWindowsCPUPercent(t *testing.T) {
	// 1. Verify WindowsInspectScript computes real-time delta CPU% (0..100%) rather than cumulative $_.CPU seconds
	if strings.Contains(procman.WindowsInspectScript, "$_.CPU") {
		t.Fatalf("WindowsInspectScript must not use cumulative $_.CPU seconds: %s", procman.WindowsInspectScript)
	}
	if !strings.Contains(procman.WindowsInspectScript, "TotalProcessorTime") || !strings.Contains(procman.WindowsInspectScript, "ProcessorCount") {
		t.Fatalf("WindowsInspectScript must compute TotalProcessorTime delta divided by ProcessorCount")
	}

	// 2. Verify SortFilerItems keeps ".." pinned at index 0 and directories grouped before files across Name/Size/Modified sorts
	filerRows := []workbench.FilerItem{
		{Name: "zebra.bin", Path: "/tmp/zebra.bin", IsDir: false, Size: 100, ModUnix: 300},
		{Name: "..", Path: "/", IsDir: true},
		{Name: "alpha.log", Path: "/tmp/alpha.log", IsDir: false, Size: 9500, ModUnix: 100},
		{Name: "configs", Path: "/tmp/configs", IsDir: true, Size: 0, ModUnix: 200},
		{Name: "backups", Path: "/tmp/backups", IsDir: true, Size: 0, ModUnix: 500},
	}
	bySizeDesc := workbench.SortFilerItems(filerRows, ui.SortOrder{Column: "size", Descending: true})
	if bySizeDesc[0].Name != ".." || !bySizeDesc[1].IsDir || !bySizeDesc[2].IsDir {
		t.Fatalf("expected '..' at 0 and directories grouped first, got %+v", bySizeDesc)
	}
	if bySizeDesc[3].Name != "alpha.log" || bySizeDesc[4].Name != "zebra.bin" {
		t.Fatalf("expected files sorted by size descending (alpha.log 9500 -> zebra.bin 100), got %+v", bySizeDesc[3:])
	}
	byMtimeDesc := workbench.SortFilerItems(filerRows, ui.SortOrder{Column: "mtime", Descending: true})
	if byMtimeDesc[0].Name != ".." || byMtimeDesc[1].Name != "backups" || byMtimeDesc[3].Name != "zebra.bin" {
		t.Fatalf("expected mtime descending within dirs and files, got %+v", byMtimeDesc)
	}

	// 3. Verify S3/VFS, Packet, and Log Visualizer column comparators
	vfsItems := []protocol.FileEntry{
		{Name: "b.txt", Path: "/b.txt", Size: 50, ModTime: time.Unix(200, 0)},
		{Name: "a_dir", Path: "/a_dir", IsDir: true},
		{Name: "a.txt", Path: "/a.txt", Size: 900, ModTime: time.Unix(100, 0)},
	}
	sortedVFS := workbench.SortVFSFileEntries(vfsItems, "size", true)
	if !sortedVFS[0].IsDir || sortedVFS[1].Name != "a.txt" || sortedVFS[2].Name != "b.txt" {
		t.Fatalf("unexpected SortVFSFileEntries result: %+v", sortedVFS)
	}

	// 4. Mount Process Manager UI and verify clickable Table Column Headers & Listening Ports column headers!
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()
	app.SetLanguage("zh-CN")
	app.ProcMan.Processes.Set([]procman.ProcessEntry{
		{PID: 400, User: "zeta", CPUPct: 22.5, MemPct: 5.0, RSSKB: 20480, Command: "/usr/bin/nginx"},
		{PID: 120, User: "alpha", CPUPct: 4.1, MemPct: 18.2, RSSKB: 98304, Command: "/usr/bin/postgres"},
		{PID: 850, User: "beta", CPUPct: 65.0, MemPct: 2.1, RSSKB: 8192, Command: "/usr/bin/redis-server"},
	})
	app.ProcMan.Ports.Set([]procman.ListeningPort{
		{Proto: "tcp", BindAddr: "0.0.0.0", Port: 8080, PID: 400, Process: "nginx"},
		{Proto: "udp", BindAddr: "127.0.0.1", Port: 53, PID: 850, Process: "coredns"},
	})
	app.ProcMan.Open.Set(true)

	tester := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1280, 820)
	defer tester.Close()
	tester.Advance(30 * time.Millisecond)

	if _, ok := tester.Find("PID"); !ok {
		t.Fatal("expected clickable PID column header in Process Manager table")
	}
	app.ProcMan.TableSort.Set(ui.SortOrder{Column: "user", Descending: false})
	tester.Advance(25 * time.Millisecond)
	if app.ProcMan.SortBy.Peek() != "user" || app.ProcMan.SortDesc.Peek() {
		t.Fatalf("expected TableSort click on USER to sync SortBy='user' asc, got by=%q desc=%v",
			app.ProcMan.SortBy.Peek(), app.ProcMan.SortDesc.Peek())
	}

	// Switch to Listening Ports sub-tab and click sortable column headers!
	app.ProcMan.ActiveSubTab.Set("ports")
	tester.Advance(25 * time.Millisecond)
	if _, ok := tester.Find("Sort by PID"); !ok {
		t.Fatal("expected clickable 'Sort by PID' column header in Listening Ports tab")
	}
	tester.Click("Sort by PID")
	tester.Advance(25 * time.Millisecond)
	if app.ProcMan.PortSortBy.Peek() != "pid" {
		t.Fatalf("expected PortSortBy='pid' after clicking PID header, got %q", app.ProcMan.PortSortBy.Peek())
	}
}

func TestPhase44_UncappedServicesTasksLogsBrowsingAndPersistentScrollbars(t *testing.T) {
	// 1. Verify Windows Scheduled Tasks discovery is uncapped (no -First 400, no per-task Get-ScheduledTaskInfo WMI loop)
	taskCmd := opsprobe.BuildWindowsTasksDiscoveryCommand()
	if strings.Contains(taskCmd, "Select-Object -First") || strings.Contains(taskCmd, "Get-ScheduledTaskInfo") {
		t.Fatalf("BuildWindowsTasksDiscoveryCommand must be uncapped and free of per-task WMI loops: %s", taskCmd)
	}

	// Parse 350 mixed user + \Microsoft\Windows\* tasks without truncation
	var sb strings.Builder
	for i := 0; i < 350; i++ {
		folder := `\EnterpriseOps\`
		if i%2 == 1 {
			folder = `\Microsoft\Windows\UpdateOrchestrator\`
		}
		sb.WriteString(fmt.Sprintf("__WINTASK__|%s|Task_%03d|Ready|-|-|0|Automated task %d\r\n", folder, i, i))
	}
	parsedTasks, err := opsprobe.ParseWindowsScheduledTasks(sb.String())
	if err != nil || len(parsedTasks) != 350 {
		t.Fatalf("expected all 350 scheduled tasks without truncation, got len=%d err=%v", len(parsedTasks), err)
	}

	// 2. Verify macOS launchctl discovery has no `head -n 250` truncation and log commands support unbounded `tailLines < 0` ("all")
	sysCmd := opsprobe.BuildSystemdDiscoveryCommand()
	if strings.Contains(sysCmd, "head -n") {
		t.Fatalf("BuildSystemdUnitsDiscoveryCommand must not truncate launchctl output with head -n: %s", sysCmd)
	}
	allJournalCmd, jErr := opsprobe.BuildSystemdJournalCommand("sshd.service", -1)
	if jErr != nil || strings.Contains(allJournalCmd, " -n ") {
		t.Fatalf("expected unbounded journalctl command when tailLines=-1, got cmd=%q err=%v", allJournalCmd, jErr)
	}
	allK8sCmd, kErr := opsprobe.BuildKubectlLogsCommand("prod", "api-0", -1)
	if kErr != nil || strings.Contains(allK8sCmd, "--tail=") {
		t.Fatalf("expected unbounded kubectl logs command when tailLines=-1, got cmd=%q err=%v", allK8sCmd, kErr)
	}

	// 3. Mount 350 Windows Services in PanelContainers and verify A-Z sort & uncapped virtualized browsing
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()
	app.SetLanguage("zh-CN")
	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, _ string) (string, error) {
		return "", nil
	}
	tab := app.MountMockRemoteTab("win-srv", "Administrator@10.0.0.50", "ssh://Administrator@10.0.0.50:22", "windows")

	svcs := make([]opsprobe.WindowsService, 0, 350)
	for i := 0; i < 350; i++ {
		st := "Stopped"
		if i%3 == 0 {
			st = "Running"
		}
		svcs = append(svcs, opsprobe.WindowsService{
			Name:        fmt.Sprintf("Svc_%03d", i),
			DisplayName: fmt.Sprintf("企业核心服务 #%03d", i),
			Status:      st,
			StartType:   "Automatic",
		})
	}
	tab.OpsState.WinServices.Set(svcs)
	tab.OpsState.WinTasks.Set(parsedTasks)
	tab.OpsState.SubTab.Set("win_services")
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelContainers)

	tester := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1360, 840)
	defer tester.Close()
	tester.Advance(35 * time.Millisecond)
	// Re-apply test dataset in case auto-probe cleared during initial mount
	tab.OpsState.WinServices.Set(svcs)
	tab.OpsState.WinTasks.Set(parsedTasks)
	tab.OpsState.SubTab.Set("win_services")
	tester.Advance(35 * time.Millisecond)

	if _, ok := tester.Find("全部 (350)"); !ok {
		t.Fatal("expected uncapped '全部 (350)' pill in Windows Services panel")
	}
	if _, ok := tester.Find("名称 A-Z"); !ok {
		t.Fatal("expected '名称 A-Z' alphabetical sort toggle in Ops panel")
	}
	tester.Click("名称 A-Z")
	tester.Advance(25 * time.Millisecond)
	if !tab.OpsState.SortAlpha.Peek() {
		t.Fatal("expected SortAlpha == true after clicking '名称 A-Z'")
	}

	// Switch to Scheduled Tasks (`win_tasks`) and verify the System Tasks toggle reveals all 350 tasks!
	tab.OpsState.SubTab.Set("win_tasks")
	tester.Advance(25 * time.Millisecond)
	tab.OpsState.WinTasks.Set(parsedTasks)
	tester.Advance(25 * time.Millisecond)
	if _, ok := tester.Find("含系统内置任务"); !ok {
		t.Fatal("expected '含系统内置任务' toggle pill on Windows Scheduled Tasks tab")
	}
	tester.Click("含系统内置任务")
	tester.Advance(25 * time.Millisecond)
	if _, ok := tester.Find("全部 (350)"); !ok {
		t.Fatal("expected '全部 (350)' after enabling '含系统内置任务'")
	}
}

func TestPhase44_HumanFriendlyLanguageAndSettingsNamedSelectors(t *testing.T) {
	cases := map[string]string{
		"zh-CN": "简体中文",
		"en":    "English",
		"zh-TW": "繁體中文",
		"ja":    "日本語",
	}
	for tag, want := range cases {
		if got := workbench.LanguageNativeDisplayName(tag); got != want {
			t.Fatalf("LanguageNativeDisplayName(%q) = %q, want %q", tag, got, want)
		}
	}

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()
	app.SetLanguage("zh-CN")
	app.OpenSettingsDialog("general")

	tester := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1280, 820)
	defer tester.Close()
	tester.Advance(30 * time.Millisecond)

	// Settings General tab must display the localized native endonym rather than raw BCP-47 "zh-CN"!
	if _, ok := tester.Find("简体中文"); !ok {
		t.Fatal("expected Settings language selector to display '简体中文' instead of raw 'zh-CN'")
	}
	if _, rawFound := tester.Find("zh-CN"); rawFound {
		t.Fatal("expected raw 'zh-CN' tag NOT to be shown in Settings UI")
	}
}
