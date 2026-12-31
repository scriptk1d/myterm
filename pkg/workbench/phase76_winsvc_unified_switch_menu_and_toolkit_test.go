package workbench

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
)

type mockWinServiceController struct {
	mu        sync.Mutex
	installed bool
	running   bool
	stopCalls int
	startCfgs int
}

func (m *mockWinServiceController) QueryStatus() mydesk.WindowsServiceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := "stopped"
	if !m.installed {
		st = "not_installed"
	} else if m.running {
		st = "running"
	}
	return mydesk.WindowsServiceStatus{
		Supported: true,
		Installed: m.installed,
		Running:   m.running,
		StateText: st,
	}
}

func (m *mockWinServiceController) InstallAndStart(_ mydesk.ServiceHostFileConfig) error {
	m.mu.Lock()
	m.installed = true
	m.running = true
	m.startCfgs++
	m.mu.Unlock()
	return nil
}

func (m *mockWinServiceController) Stop() error {
	m.mu.Lock()
	m.running = false
	m.stopCalls++
	m.mu.Unlock()
	return nil
}

func (m *mockWinServiceController) StopAndUninstall() error {
	m.mu.Lock()
	m.running = false
	m.installed = false
	m.stopCalls++
	m.mu.Unlock()
	return nil
}

func TestPhase76WindowsServiceUnifiedSwitchCompactSnippetMenuAndNoToolkitLANScan(t *testing.T) {
	// =========================================================================
	// 1. Reopen myterm while Windows LocalSystem MyDesk Service is already running
	// =========================================================================
	svcMock := &mockWinServiceController{
		installed: true,
		running:   true,
	}
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")
	app.WinServiceOps = svcMock
	app.RefreshMyDeskWindowsServiceStatus()

	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("all")
	tt.Advance(50 * time.Millisecond)

	// Req 3: Legacy LAN/subnet device scanner card MUST be completely absent from Toolkit!
	if _, hasLAN := tt.Find(app.T("toolkit.lan_title")); hasLAN {
		t.Fatalf("Req 3 regression: %q is still rendered inside Toolkit!", app.T("toolkit.lan_title"))
	}

	// Req 1A: Even though in-process `MyDeskUI.Running` is false after reopening myterm,
	// top MyDesk Remote Control switch MUST show ON (`mydesk.stop` aria label) & bottom bar shows live remote-control badge!
	if app.MyDeskUI.Running.Peek() {
		t.Fatal("expected in-process MyDeskUI.Running == false on fresh reopen")
	}
	if _, okStopSwitch := tt.Find(app.T("mydesk.stop")); !okStopSwitch {
		t.Fatalf("Req 1A failed: expected top MyDesk service switch to be ON (%q) when Windows service is running", app.T("mydesk.stop"))
	}
	if _, okBottomPill := tt.Find(app.T("status.mydesk_live")); !okBottomPill {
		t.Fatalf("Req 1A failed: expected bottom status bar pill %q when Windows service is running", app.T("status.mydesk_live"))
	}

	// Req 1B: Clicking the unified top toggle switch turns OFF the Windows service!
	if err := tt.Click(app.T("mydesk.stop")); err != nil {
		t.Fatalf("click unified MyDesk OFF switch failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if !app.MyDeskUI.WinServiceRunning.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if app.MyDeskUI.WinServiceRunning.Peek() || svcMock.QueryStatus().Running {
		t.Fatal("Req 1B failed: clicking unified top switch did not stop Windows MyDesk service")
	}
	if _, okStartSwitch := tt.Find(app.T("mydesk.start")); !okStartSwitch {
		t.Fatalf("expected top switch to flip to OFF (%q) after stopping service", app.T("mydesk.start"))
	}

	// Clicking the unified top toggle switch ON restarts the installed Windows service!
	if err := tt.Click(app.T("mydesk.start")); err != nil {
		t.Fatalf("click unified MyDesk ON switch failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if app.MyDeskUI.WinServiceRunning.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !app.MyDeskUI.WinServiceRunning.Peek() || !svcMock.QueryStatus().Running {
		t.Fatal("expected clicking unified top switch ON to start installed Windows service")
	}

	// Req 1C: Closing myterm while MyDesk service is running prompts whether to Keep Running or Stop Service & Quit!
	var quit1 atomic.Bool
	app.OnQuitConfirmedHook = func() { quit1.Store(true) }
	if app.RequestApplicationClose() {
		t.Fatal("Req 1C failed: closing myterm while Windows MyDesk service is running must prompt the user instead of exiting silently")
	}
	tt.Advance(40 * time.Millisecond)
	if !app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuardUI dialog open")
	}
	if !tt.HasText(app.T("close.mydesk_winsvc_desc")) || !tt.HasText(app.T("close.btn_keep_svc_quit")) || !tt.HasText(app.T("close.btn_stop_svc_quit")) {
		t.Fatal("expected close prompt to display Keep Service Running & Quit and Stop Service & Quit choices")
	}

	// Choice 1: Click "Keep Service Running and Quit" -> exits myterm while leaving Windows service RUNNING!
	if err := tt.Click("Keep Service Running and Quit"); err != nil {
		t.Fatalf("click Keep Service Running and Quit failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !quit1.Load() || !svcMock.QueryStatus().Running {
		t.Fatalf("expected myterm to quit while keeping Windows service running (quit=%v svcRunning=%v)", quit1.Load(), svcMock.QueryStatus().Running)
	}

	// Choice 2: Second instance -> close & click "Stop Service and Quit" -> stops Windows service AND exits myterm!
	app2, tt2 := newIsolatedTestApp(t)
	defer tt2.Close()
	app2.SetLanguage("zh-CN")
	app2.WinServiceOps = svcMock
	app2.RefreshMyDeskWindowsServiceStatus()
	var quit2 atomic.Bool
	app2.OnQuitConfirmedHook = func() { quit2.Store(true) }

	if app2.RequestApplicationClose() {
		t.Fatal("expected close prompt on app2 while Windows service is running")
	}
	tt2.Advance(40 * time.Millisecond)
	if err := tt2.Click("Disconnect All and Quit"); err != nil {
		t.Fatalf("click Stop Service and Quit failed: %v", err)
	}
	tt2.Advance(30 * time.Millisecond)
	if !quit2.Load() || svcMock.QueryStatus().Running {
		t.Fatalf("expected Stop Service & Quit to stop Windows service and quit (quit=%v svcRunning=%v)", quit2.Load(), svcMock.QueryStatus().Running)
	}

	// =========================================================================
	// 2. Req 2: Terminal Right-Click Menu "Insert Command Snippet" Compact Non-Overflowing Labels
	// =========================================================================
	app.Settings.SnippetBilingual.Set(true)
	app.SnippetTargetMode.Set("windows") // Exposes folder 11 with 200+ char PowerShell pipelines
	for _, qc := range app.QuickCommands.Peek() {
		fLbl := compactSnippetMenuFolderLabel(app, qc.Folder)
		iLbl := compactSnippetMenuItemLabel(app, qc)
		if utf8.RuneCountInString(fLbl) > 28 {
			t.Fatalf("Req 2 failed: right-click submenu folder label too wide (%d runes): %q", utf8.RuneCountInString(fLbl), fLbl)
		}
		if utf8.RuneCountInString(iLbl) > 43 {
			t.Fatalf("Req 2 failed: right-click submenu item label too wide (%d runes): %q", utf8.RuneCountInString(iLbl), iLbl)
		}
		if strings.Contains(fLbl, "Windows PowerShell 运维 · Windows PowerShell Admin") {
			t.Fatalf("Req 2 failed: right-click submenu folder still concatenates bilingual title: %q", fLbl)
		}
	}

	// Also build the real ui.Menu via PopulateTerminalSnippetsSubmenu and verify it renders cleanly without raw payload subtitles
	tab := app.OpenLocalShellTab("PS Test", "#10b981")
	if tab != nil {
		app.SetTabTargetOS(tab, "windows")
	}
	tt.Advance(45 * time.Millisecond)
	var builtMenu ui.Menu
	app.PopulateTerminalSnippetsSubmenu(&builtMenu)

	for _, lang := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(lang)
		tt.Advance(25 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "Phase 76 WinSvc Switch, Compact Menu & Clean Toolkit ("+lang+")")
	}
}
