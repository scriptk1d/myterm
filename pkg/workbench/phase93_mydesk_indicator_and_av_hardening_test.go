// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file phase93_mydesk_indicator_and_av_hardening_test.go
 * @brief Regression suite for:
 *        1. Collapsible bottom-right "Remote Control Active" floating indicator window
 *           (live MyDesk E2EE approval request -> full control -> collapse to edge pill ->
 *           expand -> view-only downgrade -> 1-click disconnect -> auto-close, plus 4-locale i18n).
 *        2. Windows antivirus false-positive elimination across PE resources (VS_VERSION_INFO +
 *           asInvoker RT_MANIFEST in rsrc_windows_*.syso and compiled myterm.exe), native Win32
 *           DPAPI/SCM/System32 DLL loading, and pure-NSIS installer hooks.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"image"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

func TestPhase93_1_CollapsibleBottomRightRemoteControlIndicatorLiveSessionAndI18n(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()

	// 1. Verify all 18 indicator translation keys across all 4 supported locales
	indKeys := []string{
		"mydesk.ind.controlling",
		"mydesk.ind.viewing",
		"mydesk.ind.request",
		"mydesk.ind.collapsed_ctrl",
		"mydesk.ind.collapsed_view",
		"mydesk.ind.collapsed_req",
		"mydesk.ind.collapse_btn",
		"mydesk.ind.collapse_tip",
		"mydesk.ind.expand_tip",
		"mydesk.ind.disconnect_btn",
		"mydesk.ind.main_win_btn",
		"mydesk.ind.perm_control",
		"mydesk.ind.perm_view",
		"mydesk.ind.approve_ctrl",
		"mydesk.ind.approve_view",
		"mydesk.ind.reject",
		"mydesk.ind.multi_peers",
		"mydesk.ind.disconnected_msg",
	}
	for _, loc := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		app.SetLanguage(loc)
		tt.Advance(10 * time.Millisecond)
		for _, k := range indKeys {
			val := app.TP(k)
			if val == "" || val == k {
				t.Fatalf("missing translation for %q in locale %q (got %q)", k, loc, val)
			}
		}
	}
	app.SetLanguage("zh-CN")
	tt.Advance(15 * time.Millisecond)

	// 2. Verify bottom-right screen work-area geometry calculations for expanded & collapsed edge pill states
	wa := mygo.Rectangle{X: 0, Y: 0, Width: 1920, Height: 1040}
	expRect, expMode := computeMyDeskIndicatorTargetBounds(wa, false, false)
	if expMode != 2 || expRect.Width != myDeskIndicatorExpandedW || expRect.Height != myDeskIndicatorExpandedH {
		t.Fatalf("unexpected expanded bounds: %+v mode=%d", expRect, expMode)
	}
	if expRect.X != 1920-myDeskIndicatorExpandedW-myDeskIndicatorScreenMargin ||
		expRect.Y != 1040-myDeskIndicatorExpandedH-myDeskIndicatorScreenMargin {
		t.Fatalf("expected bottom-right margin placement, got %+v", expRect)
	}
	colRect, colMode := computeMyDeskIndicatorTargetBounds(wa, true, false)
	if colMode != 1 || colRect.X != 1920-myDeskIndicatorCollapsedW {
		t.Fatalf("expected collapsed pill docked flush to right edge (X=%d), got %+v", 1920-myDeskIndicatorCollapsedW, colRect)
	}

	// 3. Mount a dedicated UI tester on RenderMyDeskRemoteIndicatorRoot + start a real E2EE MyDesk HostServer
	indTester := ui.NewTester(func() { RenderMyDeskRemoteIndicatorRoot(app) }, 340, 180)
	defer indTester.Close()

	app.MyDeskHost = mydesk.NewHostServer()
	defer app.StopMyDeskHostAndRelay()

	dummyFrame := image.NewRGBA(image.Rect(0, 0, 320, 200))
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.AccessPassword.Set("Phase93E2EEPass!")
	app.MyDeskUI.AllowInput.Set(true)
	app.MyDeskUI.RequireApproval.Set(true)
	app.MyDeskUI.PreferUDPP2P.Set(false)

	cfg := app.buildMyDeskHostConfigFromUI(app.MyDeskUI)
	cfg.DisableLANDiscovery = true
	cfg.DisableUDP = true
	cfg.CustomCapturer = func() (*image.RGBA, []byte, int, int, error) {
		return dummyFrame, nil, 320, 200, nil
	}
	listenAddr, err := app.MyDeskHost.Start(cfg)
	app.applyMyDeskHostStartedUI(app.MyDeskUI, err)
	if err != nil {
		t.Fatalf("Start MyDeskHost: %v", err)
	}
	if app.IsMyDeskIndicatorVisiblePeek() {
		t.Fatal("indicator must stay hidden when 0 viewers and 0 approval requests are active")
	}

	hostStr, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", listenAddr, err)
	}
	portNum, _ := strconv.Atoi(portStr)

	// 4. Dial a real MyDesk ClientSession -> triggers incoming approval popup automatically!
	type dialRes struct {
		sess *mydesk.ClientSession
		err  error
	}
	dialCh := make(chan dialRes, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, dErr := mydesk.DialClient(ctx, mydesk.ClientConfig{
			Host:      hostStr,
			Port:      portNum,
			Password:  "Phase93E2EEPass!",
			Transport: "tcp",
		})
		dialCh <- dialRes{sess: s, err: dErr}
	}()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		indTester.Advance(25 * time.Millisecond)
		if app.IsMyDeskIndicatorVisiblePeek() && len(app.MyDeskUI.PendingApprovals.Peek()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !app.IsMyDeskIndicatorVisiblePeek() {
		t.Fatal("expected bottom-right indicator to become visible upon incoming remote access request")
	}
	if !indTester.HasText("收到远程控制请求") || !indTester.HasText("允许控制") {
		t.Fatal("expected indicator popup to display incoming request title and Allow Control button")
	}

	// Click Allow Control right inside the floating indicator UI
	if err := indTester.Click("允许控制"); err != nil {
		t.Fatalf("click '允许控制' in indicator failed: %v", err)
	}

	var dr dialRes
	select {
	case dr = <-dialCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for DialClient after clicking Allow Control")
	}
	if dr.err != nil || dr.sess == nil {
		t.Fatalf("DialClient failed after approval: %v", dr.err)
	}
	defer dr.sess.Close()

	// Wait for indicator to switch to active Remote Control mode
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		indTester.Advance(25 * time.Millisecond)
		if len(app.MyDeskUI.ConnectedViewers.Peek()) == 1 && indTester.HasText("正在被远程控制") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !indTester.HasText("正在被远程控制") || !indTester.HasText("键鼠控制") || !indTester.HasText("断开连接") {
		t.Fatal("expected active remote control card with '正在被远程控制', '键鼠控制', and '断开连接'")
	}

	// 5. Click Collapse to fold into the right-edge pill, then click the pill to re-expand
	if err := indTester.Click("收起 ▸"); err != nil {
		t.Fatalf("click '收起 ▸' failed: %v", err)
	}
	indTester.Advance(30 * time.Millisecond)
	if !app.IsMyDeskIndicatorCollapsedPeek() || !indTester.HasText("◂ 远控中") {
		t.Fatal("expected indicator to collapse into '◂ 远控中' right-edge pill")
	}
	if err := indTester.Click("◂ 远控中"); err != nil {
		t.Fatalf("click '◂ 远控中' collapsed pill failed: %v", err)
	}
	indTester.Advance(30 * time.Millisecond)
	if app.IsMyDeskIndicatorCollapsedPeek() || !indTester.HasText("正在被远程控制") {
		t.Fatal("expected clicking collapsed pill to re-expand full '正在被远程控制' card")
	}

	// 6. Downgrade active viewer to View-Only -> title switches to Remote Viewing mode
	vid := app.MyDeskUI.ConnectedViewers.Peek()[0].ID
	app.MyDeskHost.SetViewerViewOnly(vid, true)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		indTester.Advance(25 * time.Millisecond)
		if indTester.HasText("正在被远程观看") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !indTester.HasText("正在被远程观看") || !indTester.HasText("仅观看") {
		t.Fatal("expected indicator to reflect view-only mode ('正在被远程观看' / '仅观看')")
	}

	// 7. Click Disconnect in floating indicator -> terminates client session & auto-closes indicator!
	if err := indTester.Click("断开连接"); err != nil {
		t.Fatalf("click '断开连接' failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		indTester.Advance(25 * time.Millisecond)
		if !app.IsMyDeskIndicatorVisiblePeek() && dr.sess.State() != protocol.StateConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if app.IsMyDeskIndicatorVisiblePeek() {
		t.Fatal("expected indicator to close automatically once all remote viewers disconnect")
	}
	if dr.sess.State() == protocol.StateConnected {
		t.Fatal("expected remote ClientSession to disconnect immediately upon clicking Disconnect")
	}
}

func TestPhase93_2_WindowsPEVersionManifestResourcesAndAntiAVCleanContract(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify all 3 Windows COFF resource objects contain VS_VERSION_INFO + asInvoker RT_MANIFEST
	for _, arch := range []string{"amd64", "arm64", "386"} {
		sysoPath := filepath.Join(repoRoot, "rsrc_windows_"+arch+".syso")
		raw, rErr := os.ReadFile(sysoPath)
		if rErr != nil {
			t.Fatalf("missing %s: %v", sysoPath, rErr)
		}
		if !bytes.Contains(raw, []byte(`level="asInvoker" uiAccess="false"`)) {
			t.Fatalf("%s missing explicit asInvoker UAC manifest", sysoPath)
		}
		if !bytes.Contains(raw, []byte("M\x00y\x00G\x00o\x00I\x00d\x00e\x00n\x00t\x00i\x00f\x00i\x00e\x00r\x00")) {
			t.Fatalf("%s missing UTF-16LE MyGoIdentifier in VS_VERSION_INFO", sysoPath)
		}
	}

	// 2. Verify NSIS installer hooks drop zero temporary .ps1 scripts and invoke zero PowerShell bypass or unsolicited netsh
	nshRaw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "windows_installer_hooks.nsh"))
	if err != nil {
		t.Fatalf("read windows_installer_hooks.nsh: %v", err)
	}
	nshLower := strings.ToLower(string(nshRaw))
	for _, forbiddenNSH := range []string{".ps1", "powershell", "executionpolicy", "netsh advfirewall"} {
		if strings.Contains(nshLower, forbiddenNSH) {
			t.Fatalf("windows_installer_hooks.nsh must not contain AV trigger %q", forbiddenNSH)
		}
	}

	// 3. Verify compiled windows/amd64 PE executable embeds full version/manifest resources and zero AV trigger strings
	exeOut := strings.TrimSpace(os.Getenv("MYTERM_PREBUILT_WIN_EXE"))
	if exeOut != "" {
		if _, sErr := os.Stat(exeOut); sErr != nil {
			exeOut = ""
		}
	}
	if exeOut == "" {
		exeOut = filepath.Join(t.TempDir(), "myterm-phase93-av-check.exe")
		buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-H=windowsgui", "-o", exeOut, ".")
		sysfallback.HideSubprocessWindow(buildCmd)
		buildCmd.Dir = repoRoot
		buildCmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
			t.Fatalf("cross-build windows/amd64 failed: %v\n%s", bErr, string(out))
		}
	}
	peBytes, err := os.ReadFile(exeOut)
	if err != nil {
		t.Fatalf("read compiled PE: %v", err)
	}
	for _, reqManifest := range []string{
		`level="asInvoker" uiAccess="false"`,
		`PerMonitorV2`,
		`{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}`,
	} {
		if !bytes.Contains(peBytes, []byte(reqManifest)) {
			t.Fatalf("compiled myterm.exe missing embedded RT_MANIFEST entry %q", reqManifest)
		}
	}
	for _, badPE := range []string{
		"-ExecutionPolicy",
		"ProtectedData]::Unprotect",
		"ProtectedData]::Protect",
		"triggerWindowsFirstRunFirewallWarmup",
		"profile=any",
	} {
		if bytes.Contains(peBytes, []byte(badPE)) {
			t.Fatalf("compiled myterm.exe still contains AV false-positive signature %q", badPE)
		}
	}
}
