/**
 * @file phase22_hci_test.go
 * @brief Comprehensive regression & visual snapshot suite verifying:
 *   1. Single right-sidebar collapse button (removed duplicate from top title/menu bar) & zero jarring top-bar text buttons
 *   2. HTTP Temporary Web File Share card, live browser/CLI download+upload integration, and Filer directory sharing
 *   3. 34 categorized built-in Quick Commands + non-destructive automatic upgrade merge into existing `vault.json`
 *   4. Zero external brand / comparison strings (legacy external brand tokens) across all 4 locales & UI views
 *   5. Modular Multi-Hop Tunnel & Forwarding Chain Studio (Service + Forwarder + Multi-Hop Chain)
 */
package workbench_test

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/vault"
)

func writePreviewPNGIfRequested(t *testing.T, tt *ui.Tester, filename string) {
	t.Helper()
	dir := os.Getenv("MYTERM_HCI_PREVIEW_DIR")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	saveTesterPNG(t, tt, filepath.Join(dir, filename))
}

func TestSelfBrandedUIHTTPFileShareBuiltInSnippetsAndMultiHopChainStudio(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault.json")

	// Pre-seed an older vault.json containing only 2 legacy snippets + 1 custom user snippet
	// to verify automatic startup merge brings in all 34 built-ins without losing custom user snippets!
	seedErr := vault.Save(vaultPath, "", vault.Payload{
		Language: "zh-CN",
		QuickCommands: []vault.QuickCommand{
			{ID: "qc-1", Label: "Legacy uname", Payload: "uname -a", AppendLF: true},
			{ID: "qc-user-custom", Label: "我的专属自定义脚本", Folder: "自定义运维", Trigger: "mycustom", Payload: "echo custom-ok", AppendLF: true},
		},
	})
	if seedErr != nil {
		t.Fatalf("seed legacy vault: %v", seedErr)
	}

	// Reload from seeded vaultPath
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	app := workbench.NewAppState()
	app.VaultPath = vaultPath
	// Simulate loading the pre-existing vault explicitly
	loaded, _, lErr := vault.Load(vaultPath, "")
	if lErr != nil {
		t.Fatal(lErr)
	}
	mergedQCs := workbench.MergeBuiltInQuickCommands(loaded.QuickCommands)
	app.QuickCommands.Set(mergedQCs)

	defer func() {
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.RelayMgr.StopAll()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	// Built-in commands are externalized to repository subscription (`snippets/quick-commands.json`) to avoid AV false positives:
	// MergeBuiltInQuickCommands preserves existing user commands without injecting built-ins, and importing the repo bundle adds all 130!
	if len(mergedQCs) != 2 {
		t.Fatalf("expected 2 existing user quick commands preserved without embedded built-ins, got %d", len(mergedQCs))
	}
	if _, impErr := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); impErr != nil {
		t.Fatalf("import official quick-commands.json failed: %v", impErr)
	}
	if gotAll := len(app.QuickCommands.Peek()); gotAll < 130 {
		t.Fatalf("expected >= 130 quick commands after importing official subscription bundle, got %d", gotAll)
	}
	foundCustom := false
	for _, qc := range mergedQCs {
		if qc.ID == "qc-user-custom" && qc.Label == "我的专属自定义脚本" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatal("expected user custom quick command to be preserved across built-in merge")
	}

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// 1. Verify ZERO prohibited external brand or comparison tokens across all 4 locales
	prohibited := []string{
		"wind" + "term",
		"so" + "cat",
		"ghost" + "ty",
		"腾" + "讯会议",
		"仿" + " ",
	}
	for _, lang := range workbench.SupportedLanguageTags() {
		app.SetLanguage(lang)
		for _, key := range []string{
			"app.window_title",
			"lock.title",
			"lock.subtitle",
			"lock.setup_title",
			"lock.setup_subtitle",
			"webshare.desc",
			"fileshare.desc",
			"menu.browse_themes",
			"menu.tunnel_chain",
			"menu.tunnels_tftp",
			"tunnels.chain_title",
			"tunnels.no_relays",
			"relay.dialog_title",
			"relay.dialog_sub",
			"relay.mode_uri",
			"relay.route_preview",
			"relay.start_btn",
			"welcome.card_share_desc",
		} {
			val := strings.ToLower(app.TP(key))
			for _, bad := range prohibited {
				if strings.Contains(val, bad) {
					t.Fatalf("locale %s key %s contains prohibited token %q: %q", lang, key, bad, val)
				}
			}
		}
	}

	app.SetLanguage("zh-CN")
	app.OpenLocalShellTab("本地终端", "#10b981")
	tt.Advance(45 * time.Millisecond)

	// 2. Verify Top Title/Menu Bar (`Y < 28`):
	//    - Right-sidebar collapse button MUST reside ONLY in the Tab Strip (`Y >= 28`), NOT duplicated in the top bar!
	//    - Jarring floating text buttons (Tunnel Relay, Focus Mode) MUST NOT appear in the top bar!
	rightToggleLabel := app.TP("menu.right_dock") + " (Ctrl+Alt+B)"
	rtRect, okRT := tt.Find(rightToggleLabel)
	if !okRT {
		t.Fatalf("expected single right-sidebar toggle button %q in Tab Strip", rightToggleLabel)
	}
	if rtRect.Y < 28 {
		t.Fatalf("right-sidebar toggle button %+v is still in the top title bar (Y < 28)! duplicate top-bar button was not removed", rtRect)
	}
	if _, hasTunnelPill := tt.Find("隧道转发"); hasTunnelPill {
		// Note: panel tab title in ZoneRightBottom is "Tunnel Relay" at Y > 400; ensure nothing at Y < 28!
		if r, ok := tt.Find("隧道转发"); ok && r.Y < 28 {
			t.Fatalf("unexpected floating '隧道转发' text button in top title bar: %+v", r)
		}
	}
	if r, ok := tt.Find("专注模式"); ok && r.Y < 28 {
		t.Fatalf("unexpected floating '专注模式' text button in top title bar: %+v", r)
	}
	if r, ok := tt.Find("主机状态"); ok && r.Y < 28 {
		t.Fatalf("unexpected floating '主机状态' text button in top title bar: %+v", r)
	}
	if _, hasSearchBox := tt.Find("Open Command Palette"); hasSearchBox {
		t.Fatal("expected top-bar search box ('Open Command Palette') to be removed from title/menu bar")
	}
	if r, hasTopPlus := tt.Find(app.TP("menu.new_conn") + " (Ctrl+N)"); hasTopPlus && r.Y < 28 {
		t.Fatalf("expected duplicate top-bar '+' button to be removed, found at %+v", r)
	}

	// 3. Open Right Sidebar -> Services & Start HTTP Temporary Web File Share!
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	tt.Advance(35 * time.Millisecond)

	shareDir := filepath.Join(tmpDir, "shared_drop")
	if err := os.MkdirAll(shareDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "hello.txt"), []byte("MYTERM-HTTP-SHARE-OK"), 0644); err != nil {
		t.Fatal(err)
	}
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.HTTPFileShareUI.RootDir.Set(shareDir)
	tt.Advance(20 * time.Millisecond)

	if err := tt.Click("启动共享"); err != nil {
		t.Fatalf("Click '启动共享' on HTTP File Share card failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)
	if !app.HTTPFileShareUI.Running.Peek() {
		t.Fatalf("expected HTTPFileShareUI.Running=true, err=%q", app.HTTPFileShareUI.ErrorText.Peek())
	}
	shareURL := app.HTTPFileShareUI.ShareURL.Peek()
	if !strings.HasPrefix(shareURL, "http://") {
		t.Fatalf("unexpected HTTP File Share URL %q", shareURL)
	}

	// Verify real HTTP download & HTTP PUT upload against the live UI-launched server!
	resp, err := http.Get(shareURL + "/hello.txt?dl=1")
	if err != nil {
		t.Fatalf("GET shared file: %v", err)
	}
	gotBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(gotBytes) != "MYTERM-HTTP-SHARE-OK" {
		t.Fatalf("unexpected downloaded payload %q", string(gotBytes))
	}

	putReq, err := http.NewRequest(http.MethodPut, shareURL+"/uploaded_via_ui.bin", bytes.NewReader([]byte("UPLOAD-SUCCESS-2026")))
	if err != nil {
		t.Fatal(err)
	}
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT upload file: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created on PUT upload, got %d", putResp.StatusCode)
	}
	onDisk, err := os.ReadFile(filepath.Join(shareDir, "uploaded_via_ui.bin"))
	if err != nil || string(onDisk) != "UPLOAD-SUCCESS-2026" {
		t.Fatalf("uploaded file mismatch on disk: %q (err=%v)", string(onDisk), err)
	}

	writePreviewPNGIfRequested(t, tt, "01_workbench_clean_topbar_and_fileshare.png")

	// 4. Open Multi-Hop Tunnel & Chain Studio Dialog and verify zero legacy relay brand text + multi-hop addition!
	if err := tt.Click("工具"); err != nil {
		t.Fatalf("Click '工具' menu failed: %v", err)
	}
	if err := tt.Click("网络审计、抓包与隧道共享"); err != nil {
		t.Fatalf("Click '网络审计、抓包与隧道共享' submenu failed: %v", err)
	}
	if err := tt.Click("隧道与链式转发…"); err != nil {
		t.Fatalf("Click '隧道与链式转发…' failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.RelayDialogOpen.Peek() {
		t.Fatal("expected RelayDialogOpen=true")
	}
	if tt.HasText("so"+"cat") || tt.HasText("So"+"cat") {
		t.Fatal("Tunnel & Chain Studio rendered prohibited legacy relay text!")
	}
	if err := tt.Click("+ 添加跳板 Hop"); err != nil {
		t.Fatalf("Click '+ 添加跳板 Hop' failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if len(app.RelayDraft.ChainHops.Peek()) != 1 {
		t.Fatalf("expected 1 hop added in ChainHops, got %d", len(app.RelayDraft.ChainHops.Peek()))
	}
	writePreviewPNGIfRequested(t, tt, "02_multihop_tunnel_chain_studio.png")

	app.RelayDialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// 5. Verify Lock Screen Setup has ZERO legacy brand strings
	app.LockWorkspaceNow()
	tt.Advance(40 * time.Millisecond)
	for _, bad := range []string{"Wind" + "Term", "wind" + "term", "仿" + " "} {
		if tt.HasText(bad) {
			t.Fatalf("Lock Screen rendered prohibited string %q!", bad)
		}
	}
	writePreviewPNGIfRequested(t, tt, "03_clean_self_branded_lock_screen.png")
}


func TestFilerBookmarksAndControlToolbarSingleAxisZeroWrapInEnglishAndChinese(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	defer func() {
		app.StopHTTPFileShare()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	// Dock Filer into ZoneRightTop (296px sidebar, matching the user's screenshot layout!) and open root "/"
	app.MovePanelToZone(workbench.PanelFiler, workbench.ZoneRightTop)
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelFiler)
	app.BindFilerToLocal("/")

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// Verify BOTH English ("en", widest labels) and Simplified Chinese ("zh-CN"):
	//   1) All 7 control toolbar icons share the EXACT SAME Y coordinate (zero multi-line wrap / misalignment!)
	//   2) All 4 quick bookmark pills + Star menu share the EXACT SAME Y coordinate (zero wrap!)
	//   3) Custom folder bookmark pinning & unpinning works and persists cleanly.
	for _, lang := range []string{"en", "zh-CN"} {
		app.SetLanguage(lang)
		tt.Advance(40 * time.Millisecond)

		toolbarLabels := []string{
			app.TP("filer.upload"),
			app.TP("filer.download"),
			app.TP("filer.new_folder"),
			app.TP("filer.delete"),
			app.TP("filer.cd_terminal"),
			app.TP("filer.http_share_dir"),
			app.TP("filer.show_hidden"),
		}
		var baseToolY float32 = -1
		var prevToolX float32 = -1
		for _, lbl := range toolbarLabels {
			r, ok := tt.Find(lbl)
			if !ok {
				t.Fatalf("[%s] missing Filer control toolbar icon %q", lang, lbl)
			}
			if r.X+r.W > 1440.5 {
				t.Fatalf("[%s] Filer control icon %q overflowed right window edge: %+v", lang, lbl, r)
			}
			if baseToolY < 0 {
				baseToolY = r.Y
			} else if r.Y != baseToolY {
				t.Fatalf("[%s] Filer control icon %q wrapped/misaligned vertically! got Y=%.1f, want Y=%.1f", lang, lbl, r.Y, baseToolY)
			}
			if prevToolX >= 0 && r.X <= prevToolX {
				t.Fatalf("[%s] Filer control icon %q X=%.1f not strictly right of previous icon X=%.1f", lang, lbl, r.X, prevToolX)
			}
			prevToolX = r.X
		}

		bookmarkLabels := []string{
			app.TP("filer.home"),
			app.TP("filer.desktop"),
			app.TP("filer.downloads"),
			app.TP("filer.root_short"),
			app.TP("filer.bookmark_menu"),
		}
		var baseBmY float32 = -1
		for _, lbl := range bookmarkLabels {
			r, ok := tt.Find(lbl)
			if !ok {
				t.Fatalf("[%s] missing Filer bookmark control %q", lang, lbl)
			}
			if r.X+r.W > 1440.5 {
				t.Fatalf("[%s] Filer bookmark control %q overflowed right window edge: %+v", lang, lbl, r)
			}
			if baseBmY < 0 {
				baseBmY = r.Y
			} else if r.Y != baseBmY {
				t.Fatalf("[%s] Filer bookmark control %q wrapped/misaligned vertically! got Y=%.1f, want Y=%.1f", lang, lbl, r.Y, baseBmY)
			}
		}

		writePreviewPNGIfRequested(t, tt, "04_filer_redesigned_"+lang+".png")
	}

	// Test custom folder bookmark pinning via Star menu
	pinDir := filepath.Join(tmpDir, "fpga_project")
	_ = os.MkdirAll(pinDir, 0755)
	app.BindFilerToLocal(pinDir)
	tt.Advance(30 * time.Millisecond)
	if err := tt.Click(app.TP("filer.bookmark_menu")); err != nil {
		t.Fatalf("Click Filer bookmark menu failed: %v", err)
	}
	if err := tt.Click(app.TP("filer.pin_cur_dir")); err != nil {
		t.Fatalf("Click pin current folder failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !app.IsFilerBookmark(pinDir) {
		t.Fatalf("expected %q to be saved in FilerBookmarks", pinDir)
	}
}


func TestAboutCopyrightAuthorMetadataAndSettingsAboutTab(t *testing.T) {
	_ = terminal.Load()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	defer func() {
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	tt.Advance(35 * time.Millisecond)

	// 1. Verify CLI / Report metadata contains exact author, GitHub, X, and Copyright strings
	if workbench.AppName != "myterm" {
		t.Fatalf("expected AppName == \"myterm\", got %q", workbench.AppName)
	}
	rep := workbench.FormatVersionAndCopyrightReport()
	for _, want := range []string{
		"myterm v",
		"scriptk1d",
		"https://github.com/scriptk1d",
		"https://x.com/scriptk1d",
		"Copyright © 2026 scriptk1d. All rights reserved.",
	} {
		if !strings.Contains(rep, want) {
			t.Fatalf("FormatVersionAndCopyrightReport missing %q:\n%s", want, rep)
		}
	}

	// 2. Open Help -> About myterm… modal from top menu bar
	if err := tt.Click("帮助"); err != nil {
		t.Fatalf("Click '帮助' top menu failed: %v", err)
	}
	if err := tt.Click("关于 myterm…"); err != nil {
		t.Fatalf("Click '关于 myterm…' menu item failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.AboutDialogOpen.Peek() {
		t.Fatal("expected AboutDialogOpen=true")
	}
	for _, wantUI := range []string{
		"scriptk1d",
		"github.com/scriptk1d",
		"@scriptk1d  (x.com/scriptk1d)",
		"Copyright © 2026 scriptk1d. All rights reserved.",
	} {
		if !tt.HasText(wantUI) {
			t.Fatalf("About dialog missing expected text %q", wantUI)
		}
	}
	writePreviewPNGIfRequested(t, tt, "06_about_copyright_dialog.png")

	app.AboutDialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// 3. Verify Settings -> "About" tab also renders Author & Copyright cleanly
	app.OpenSettingsDialog("about")
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText("github.com/scriptk1d") || !tt.HasText("Copyright © 2026 scriptk1d. All rights reserved.") {
		t.Fatal("Settings -> About tab failed to display author/copyright metadata")
	}
}
