/**
 * @file phase23_experimental_gate_test.go
 * @brief End-to-end verification of:
 *        1. Complete removal of Database/Redis/SQL, Industrial Fieldbus (Modbus-TCP), and Waveform Plotter
 *           across both Standard and Experimental modes.
 *        2. Standard Mode (Experimental Features default OFF): keeps SSH, Local Shell, Local Serial, SFTP/Filer,
 *           Computer Screen Web Share, HTTP Temporary File Share, Containers & VMs panel, Quick Commands, Host Status,
 *           and SSH Port Forwarding / Proxy Chains visible & ready out-of-the-box, while hiding experimental subsystems
 *           (remote `memfd` SSH serial/agent, Serial VFS, CRC Framing, cross-protocol stream/tab bridges,
 *           and embedded TFTP/VNC daemons).
 *        3. Live reactive Settings toggle (`Settings` -> `General` -> `Enable Experimental Features`) + vault persistence + daemon teardown.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

func TestPhase23DatabaseRemovedShareAndContainersKeptAndExperimentalToggleWorksLive(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "standard_mode_vault.json")

	// Pre-set global gate to true before NewAppState() to prove NewAppState() strictly enforces default OFF!
	protocol.SetExperimentalRemoteAgentEnabled(true)

	app := workbench.NewAppState()
	app.VaultPath = vaultFile
	defer func() {
		app.SetExperimentalFeatures(false)
		app.ShutdownAll()
	}()

	// 1. Verify Database & Industrial Fieldbus drivers (redis, postgres, mysql, sqlite, modbus-tcp) are COMPLETELY REMOVED!
	for _, removedDriver := range []string{"redis", "postgres", "mysql", "sqlite", "modbus-tcp", "modbus"} {
		if _, exists := app.Registry.DriverByName(removedDriver); exists {
			t.Fatalf("expected driver %q to be completely removed from ProtocolRegistry", removedDriver)
		}
	}
	for _, removedScheme := range []string{"redis", "rediss", "postgres", "postgresql", "mysql", "sqlite", "modbus", "modbus-tcp"} {
		if _, exists := app.Registry.DriverByScheme(removedScheme); exists {
			t.Fatalf("expected scheme %q to be completely removed from ProtocolRegistry", removedScheme)
		}
	}

	// 2. Default Mode MUST strictly be Standard Mode (Experimental OFF)
	if app.ExperimentalEnabledPeek() {
		t.Fatal("expected fresh NewAppState() to default strictly to ExperimentalFeatures=false")
	}
	if protocol.ExperimentalRemoteAgentEnabled() {
		t.Fatal("expected protocol.ExperimentalRemoteAgentEnabled() to default strictly to false on fresh AppState")
	}

	sshAddr, stopSSH := startTelemetrySSHServer(t)
	defer stopSSH()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	tt.Advance(40 * time.Millisecond)

	// 3. Connect an SSH session and verify Standard Mode:
	//    - KEEPS Containers & VMs (`Containers & VMs`), Screen Web Share (Screen Web Share), HTTP Temporary File Share (HTTP Temporary File Share), and Filer's HTTP Share icon!
	//    - BLOCKS & HIDES `memfd` remote agent, Remote SSH Serial (Remote SSH Serial), Industrial Modbus (Industrial Fieldbus), and Embedded TFTP/VNC daemons!
	sshURI := "ssh://ops:secret@" + sshAddr + "?auth_method=password&inject_osc=false"
	sshTab := app.OpenProtocolSessionAsync("CoreSSH", sshURI, "#38bdf8", workbench.ViewModeVT, nil, nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if sshTab.Session() != nil && !sshTab.Connecting.Peek() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sshTab.Session() == nil {
		t.Fatal("timed out waiting for SSH tab connection")
	}
	tt.Advance(50 * time.Millisecond)

	// Runtime check: EnsureRemoteAgent MUST return ErrUnsupportedFeature when Experimental is OFF
	sshSess, ok := sshTab.Session().(*protocol.SSHSession)
	if !ok || sshSess == nil {
		t.Fatal("expected active *protocol.SSHSession")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := sshSess.EnsureRemoteAgent(ctx, false); !errors.Is(err, protocol.ErrUnsupportedFeature) {
		t.Fatalf("expected EnsureRemoteAgent to fail with ErrUnsupportedFeature in Standard Mode, got %v", err)
	}

	// Verify Containers & VMs, Screen Web Share, and HTTP Temporary File Share ARE visible in Standard Mode!
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	tt.Advance(40 * time.Millisecond)

	for _, keptInStandard := range []string{
		"会话管理",
		"文件管理",
		"快捷指令",
		"主机状态",
		app.TP("panel.containers"),
		"大纲跳转",
		app.TP("panel.tunnels"),
		app.TP("webshare.title"),
		app.TP("fileshare.title"),
	} {
		if !tt.HasText(keptInStandard) {
			t.Fatalf("Standard Mode should retain %q out-of-the-box, but it was missing!", keptInStandard)
		}
	}

	// Verify Filer HTTP Share toolbar button is ALSO present in Standard Mode
	app.RevealPanel(workbench.PanelFiler)
	app.BindFilerToLocal(tmpDir)
	tt.Advance(40 * time.Millisecond)
	if _, hasHTTPShareIcon := tt.Find(app.TP("filer.http_share_dir")); !hasHTTPShareIcon {
		t.Fatal("Standard Mode Filer should retain the 'Share Directory via HTTP' toolbar button!")
	}

	// Verify Experimental & Database items DO NOT appear in Standard Mode
	for _, hiddenInStandard := range []string{
		"数据库/缓存",
		"Redis",
		"工业总线",
		"Modbus",
		"远程串口",
		"打开远程主机串口…",
		app.TP("tunnels.tftp_title"),
		"TFTP / VNC",
	} {
		if tt.HasText(hiddenInStandard) {
			t.Fatalf("Standard Mode leaked hidden/removed text %q!", hiddenInStandard)
		}
	}

	// 4. Verify New Connection Dialog in Standard Mode:
	//    - 4 categories (Remote Terminal, Remote Desktop, File Transfer, Raw Packet) — NO Database, NO Industrial Fieldbus
	//    - Serial driver shows local hardware port rescan WITHOUT Remote Serial Host or CRC Framing
	app.OpenNewConnectionDialog()
	tt.Advance(40 * time.Millisecond)
	for _, coreCat := range []string{"远程终端", "图形桌面", "文件传输", "原始报文"} {
		if _, okCat := tt.Find(coreCat); !okCat {
			t.Fatalf("Standard Mode New Connection dialog missing core category %q", coreCat)
		}
	}
	for _, absentCat := range []string{"数据库/缓存", "工业总线"} {
		if _, leaked := tt.Find(absentCat); leaked {
			t.Fatalf("Standard Mode New Connection dialog should not show %q", absentCat)
		}
	}
	app.DraftState.SelectedDriver.Set("serial")
	app.DraftState.SelectedScheme.Set("serial")
	tt.Advance(40 * time.Millisecond)
	if tt.HasText("串口所在目标主机") {
		t.Fatal("Standard Mode Serial configuration leaked remote SSH target host selector ('串口所在目标主机')!")
	}
	if _, hasFramingTab := tt.Find("分帧拆包与 CRC"); hasFramingTab {
		t.Fatal("Standard Mode Serial configuration leaked experimental '分帧拆包与 CRC' tab!")
	}
	if !tt.HasText(app.TP("serial.refresh_ports")) {
		t.Fatal("Standard Mode Serial configuration must retain local hardware port rescan button")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// 5. Open Settings -> General (`Settings` -> `General`) and toggle ON `"Enable Experimental Features"` via UI click!
	app.OpenSettingsDialog("general")
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText("实验性扩展功能") {
		t.Fatal("expected '实验性扩展功能' section card in Settings -> General")
	}
	if err := tt.Click("启用实验性扩展功能"); err != nil {
		t.Fatalf("Click '启用实验性扩展功能' toggle in Settings failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)

	if !app.ExperimentalEnabledPeek() || !protocol.ExperimentalRemoteAgentEnabled() {
		t.Fatal("expected Experimental mode and memfd agent gate to enable immediately after clicking Settings toggle")
	}
	app.Settings.DialogOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// Verify experimental features appear reactively, while Database STILL never appears!
	app.RevealPanel(workbench.PanelTunnels)
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText(app.TP("tunnels.tftp_title")) {
		t.Fatal("expected Embedded TFTP Server card to appear in PanelTunnels when Experimental Features are enabled")
	}

	app.OpenNewConnectionDialog()
	tt.Advance(40 * time.Millisecond)
	for _, permanentlyRemoved := range []string{"数据库/缓存", "工业总线", "Plotter", "示波器"} {
		if tt.HasText(permanentlyRemoved) {
			t.Fatalf("%q MUST NOT appear even when Experimental Features are enabled!", permanentlyRemoved)
		}
	}
	app.DraftState.SelectCategory(workbench.FamilyShell)
	app.DraftState.SelectedDriver.Set("serial")
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText("串口所在目标主机") {
		t.Fatal("expected '串口所在目标主机' remote SSH serial selector to appear when Experimental Features are enabled")
	}
	if _, hasFramingTab := tt.Find("分帧拆包与 CRC"); !hasFramingTab {
		t.Fatal("expected '分帧拆包与 CRC' tab to appear on Serial when Experimental Features are enabled")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// 6. Verify vault persistence on disk (`"experimental_features": true` round-trips cleanly)
	diskPayload, encrypted, vErr := vault.Load(vaultFile, "")
	if vErr != nil || encrypted {
		t.Fatalf("vault.Load(%s) failed: encrypted=%v err=%v", vaultFile, encrypted, vErr)
	}
	if diskPayload.Settings == nil || diskPayload.Settings.ExperimentalFeatures == nil || !*diskPayload.Settings.ExperimentalFeatures {
		t.Fatalf("expected saved vault.json to persist experimental_features=true, got %+v", diskPayload.Settings)
	}

	// 7. Start BOTH core HTTP File Share AND experimental Embedded TFTP Server, then turn Experimental OFF:
	//    - Core HTTP File Share MUST remain running!
	//    - Experimental TFTP Server MUST stop automatically and hide!
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.HTTPFileShareUI.RootDir.Set(tmpDir)
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare failed: %v", err)
	}
	if err := app.TFTPServer.Start("127.0.0.1:0", tmpDir, false); err != nil {
		t.Fatalf("TFTPServer.Start failed: %v", err)
	}
	app.TFTPRunning.Set(true)

	app.SetExperimentalFeatures(false)
	tt.Advance(45 * time.Millisecond)

	if !app.HTTPFileShareUI.Running.Peek() {
		t.Fatal("expected core HTTP Temporary File Share to REMAIN running when Experimental Features are turned OFF")
	}
	if app.TFTPServer.IsRunning() || app.TFTPRunning.Peek() {
		t.Fatal("expected experimental Embedded TFTP Server to stop automatically when Experimental Features are turned OFF")
	}
	if tt.HasText(app.TP("tunnels.tftp_title")) {
		t.Fatal("expected experimental TFTP card to hide immediately when Experimental Features are turned OFF")
	}
	if !tt.HasText(app.TP("webshare.title")) || !tt.HasText(app.TP("fileshare.title")) || !tt.HasText(app.TP("panel.containers")) {
		t.Fatal("expected Screen Web Share, HTTP File Share, and Containers & VMs panel to remain visible in Standard Mode")
	}

	// 8. Self-Branding & Zero-Database Audit across all 4 locales
	forbiddenTokens := []string{"wind" + "term", "x" + "shell", "so" + "cat", "ghost" + "ty", "redis", "sqlite", "postgresql", "mysql"}
	for _, lang := range workbench.SupportedLanguageTags() {
		app.SetLanguage(lang)
		for _, k := range []string{
			"settings.sec_experimental",
			"settings.exp_toggle",
			"settings.exp_desc",
			"about.tagline",
			"welcome.card_conn_desc",
			"welcome.card_conn_std_desc",
			"conn.subtitle",
			"conn.subtitle_std",
		} {
			val := strings.ToLower(app.TP(k))
			for _, bad := range forbiddenTokens {
				if strings.Contains(val, bad) {
					t.Fatalf("locale %s key %s contains forbidden/removed token %q: %q", lang, k, bad, val)
				}
			}
		}
	}
}
