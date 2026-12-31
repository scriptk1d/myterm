// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

package workbench

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/cryptolab"
	"myterm/pkg/datasync"
	"myterm/pkg/updater"
	terminal "myterm/pkg/vtterm"
)

func savePhase70Shot(t *testing.T, tt *ui.Tester, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatalf("encode png %s: %v", p, err)
	}
	return p
}

func TestPhase70ElevenUserItemsEndToEndAndScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.BookmarkFolders.Set([]string{"1"})
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-uart-1", Name: "ttyACM0", Folder: "1", URI: "serial:///dev/ttyACM0?baud=115200"},
		{ID: "bm-ssh-1", Name: "172.16.7.205", Folder: "1", URI: "ssh://r00t@172.16.7.205:22"},
		{ID: "bm-ssh-2", Name: "127.0.0.1", Folder: "1", URI: "ssh://r00t@127.0.0.1:22"},
		{ID: "bm-ssh-3", Name: "10.192.168.134", Folder: "1", URI: "ssh://amazing@10.192.168.134:22"},
		{ID: "bm-oss-prod", Name: "Aliyun OSS Backup", Folder: "1", URI: "s3s://AKIA_DEMO_KEY:SECRET_DEMO_99@oss-ap-southeast-1.aliyuncs.com/?vendor=oss&region=ap-southeast-1&bucket=prod-sync-bucket&tls=true&path_style=false"},
	})
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelContainers)

	app.OpenLocalShellTab("172.16.7.205", "#10b981")
	var sessTab *TabSession
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.Term != nil {
			sessTab = cur
			break
		}
	}
	if sessTab == nil || sessTab.Term == nil {
		t.Fatal("expected local shell tab with live terminal instance")
	}
	sessTab.Term.Feed([]byte("\r\n# r00t @ myterm in ~ [22:45:00]\r\n$ "))
	tt.Advance(60 * time.Millisecond)

	// -------------------------------------------------------------------------
	// Item 1: Top-right tab strip MUST NOT render tab-bar snippet transform button (`clab.term_quick_btn`)
	// -------------------------------------------------------------------------
	if _, found := tt.Find(app.T("clab.term_quick_btn")); found {
		t.Fatalf("Item 1 regression: top-right tab bar still displays %q!", app.T("clab.term_quick_btn"))
	}

	// -------------------------------------------------------------------------
	// Items 10 & 11: Compact Explorer single-row entries + QuickBar declutter
	// -------------------------------------------------------------------------
	eSeam := app.ExplorerSeamTracker()
	rBM1, okBM1 := eSeam.SlotBounds("ebm:bm-ssh-1")
	if !okBM1 {
		t.Fatal("expected bm-ssh-1 visible in compact Explorer folder '1'")
	}
	if rBM1.H > 34 {
		t.Fatalf("Item 11 regression: expected compact single-row Explorer bookmark height <= 34px, got %.1fpx", rBM1.H)
	}
	if _, hasForcedProtoBranch := eSeam.SlotBounds("ecat:1:shell"); hasForcedProtoBranch {
		t.Fatal("Item 11 regression: unconfigured folder '1' must be flat by default without redundant protocol sub-headers")
	}
	if _, hasIdleRootDrop := tt.Find(app.TP("snippet.root_drop_bar")); hasIdleRootDrop {
		t.Fatal("Item 10 regression: QuickBar root drop bar must remain collapsed (0px) when idle")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Main Workspace Compact Explorer & QuickBar")
	savePhase70Shot(t, tt, shotDir, "01_main_workspace_compact_explorer_quickbar_no_fragbtn.png")

	// -------------------------------------------------------------------------
	// Items 2, 3, 4: Crypto Workbench AutoBake=false, Input/Output Formats & Lossless Swap
	// -------------------------------------------------------------------------
	cst := app.CryptoLabState()
	if cst.AutoBake.Peek() {
		t.Fatal("Item 3 regression: expected Crypto Workbench AutoBake (实时自动执行) to default to false")
	}
	app.OpenCryptoLabTab("")
	tt.Advance(60 * time.Millisecond)
	if cst.AutoBake.Peek() {
		t.Fatal("Item 3 regression: opening Crypto Workbench tab must preserve AutoBake == false default")
	}

	keyBytes := []byte("0123456789abcdef")
	zeroIV := make([]byte, 16)
	plain := []byte("HelloBinary\x00\xff\xfeOK")
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{16}, 16)...)
	blk, _ := aes.NewCipher(keyBytes)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, zeroIV).CryptBlocks(ct, padded)
	ctHex := hex.EncodeToString(ct) // 64 hex chars = 32 bytes

	cst.InputFormat.Set("hex")
	cst.InputText.Set(ctHex)
	cst.updateInputStats()
	if cst.InputStats.Peek() != "32 B" {
		t.Fatalf("Item 2 regression: expected 64-char hex input with InputFormat=hex to report '32 B', got %q", cst.InputStats.Peek())
	}

	cst.OutputFormat.Set("hex")
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{{
		OpID: "aes_decrypt",
		Params: map[string]string{
			"mode":     "CBC",
			"key":      hex.EncodeToString(keyBytes),
			"key_format": "hex",
			"iv":       "",
			"iv_format":  "hex",
			"empty_iv": "zero",
			"padding":  "pkcs7",
		},
	}})
	tt.Advance(50 * time.Millisecond)
	if cst.BakeErr.Peek() != "" {
		t.Fatalf("AES-CBC decrypt with Hex InputFormat failed: %s", cst.BakeErr.Peek())
	}
	if cst.OutputText.Peek() != hex.EncodeToString(plain) {
		t.Fatalf("Item 2 OutputFormat=hex mismatch: got %q, want %q", cst.OutputText.Peek(), hex.EncodeToString(plain))
	}

	cst.setOutputFormat("hexdump")
	if !strings.Contains(cst.OutputText.Peek(), "48 65 6c 6c 6f 42 69 6e") {
		t.Fatalf("Item 2 OutputFormat=hexdump mismatch: got %q", cst.OutputText.Peek())
	}
	cst.setOutputFormat("hex")
	assertZeroRawCatalogKeysOnScreen(t, tt, "Crypto Workbench I/O Format Selectors & Swap")
	savePhase70Shot(t, tt, shotDir, "02_crypto_workbench_io_formats_swap_autobake_off.png")

	// Item 4: Click "<-> /" and verify lossless swap of raw binary bytes!
	if err := tt.Click(app.T("clab.btn_out_to_in")); err != nil {
		t.Fatalf("Item 4 click Swap Input/Output failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if cst.InputText.Peek() != hex.EncodeToString(plain) {
		t.Fatalf("Item 4 Swap expected new InputText == old Output hex %q, got %q", hex.EncodeToString(plain), cst.InputText.Peek())
	}
	if cst.OutputText.Peek() != ctHex {
		t.Fatalf("Item 4 Swap expected new OutputText == old Input hex %q, got %q", ctHex, cst.OutputText.Peek())
	}

	// -------------------------------------------------------------------------
	// Item 5: Live Terminal Cursor Shape (`block` -> `bar` -> `underline`) & Blink
	// -------------------------------------------------------------------------
	app.ActiveTabID.Set(sessTab.ID)
	app.OpenSettingsDialog("terminal")
	tt.Advance(50 * time.Millisecond)

	app.Settings.CursorShape.Set("bar")
	app.Settings.CursorBlink.Set(false)
	saveAndApplyLive(app)
	tt.Advance(40 * time.Millisecond)

	if sessTab.Term.ActiveCursorStyle() != terminal.CursorBar {
		t.Fatalf("Item 5 regression: expected live terminal cursor style CursorBar, got %v", sessTab.Term.ActiveCursorStyle())
	}
	if sessTab.Term.ActiveCursorBlink() {
		t.Fatal("Item 5 regression: expected live terminal cursor blink == false")
	}
	savePhase70Shot(t, tt, shotDir, "03_settings_live_cursor_bar_applied.png")

	app.Settings.CursorShape.Set("underline")
	app.Settings.CursorBlink.Set(true)
	saveAndApplyLive(app)
	if sessTab.Term.ActiveCursorStyle() != terminal.CursorUnderline || !sessTab.Term.ActiveCursorBlink() {
		t.Fatalf("Item 5 regression: expected CursorUnderline + blink=true, got style=%v blink=%v",
			sessTab.Term.ActiveCursorStyle(), sessTab.Term.ActiveCursorBlink())
	}

	// -------------------------------------------------------------------------
	// Item 6: Data Sync Saved OSS Connection Bookmark Selector & Save-As-Bookmark
	// -------------------------------------------------------------------------
	app.DataSync.Mode.Set(string(datasync.ModeOSS))
	app.OpenSettingsDialog("datasync")
	tt.Advance(50 * time.Millisecond)

	if err := app.ApplySavedOSSBookmarkToDataSync("bm-oss-prod"); err != nil {
		t.Fatalf("Item 6 ApplySavedOSSBookmarkToDataSync failed: %v", err)
	}
	if app.DataSync.OSSEndpoint.Peek() != "oss-ap-southeast-1.aliyuncs.com" ||
		app.DataSync.OSSBucket.Peek() != "prod-sync-bucket" ||
		app.DataSync.OSSAccessKey.Peek() != "AKIA_DEMO_KEY" ||
		app.DataSync.OSSSecretKey.Peek() != "SECRET_DEMO_99" ||
		app.DataSync.OSSAuthStyle.Peek() != "aliyun" {
		t.Fatalf("Item 6 OSS fields not populated from bookmark: ep=%q bucket=%q ak=%q auth=%q",
			app.DataSync.OSSEndpoint.Peek(), app.DataSync.OSSBucket.Peek(), app.DataSync.OSSAccessKey.Peek(), app.DataSync.OSSAuthStyle.Peek())
	}

	app.DataSync.SelectedOSSBookmark.Set("")
	app.DataSync.OSSEndpoint.Set("s3.ap-southeast-1.amazonaws.com")
	app.DataSync.OSSRegion.Set("ap-southeast-1")
	app.DataSync.OSSBucket.Set("new-dr-vault")
	app.DataSync.OSSAuthStyle.Set("s3v4")
	createdBM, err := app.SaveCurrentDataSyncOSSAsBookmark()
	if err != nil || createdBM.ID == "" {
		t.Fatalf("Item 6 SaveCurrentDataSyncOSSAsBookmark failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Settings Data Sync Saved OSS Connection Picker")
	savePhase70Shot(t, tt, shotDir, "04_datasync_saved_oss_bookmark_selector.png")
	app.Settings.DialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// Item 7: Universal Maximize / Restore on Process Manager & Floating Sub-Windows
	// -------------------------------------------------------------------------
	fw := app.FloatPanel(PanelQuickBar)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click("Maximize floating quickbar"); err != nil {
		t.Fatalf("Item 7 click Maximize on FloatingWindow failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if fw.Maximized == nil || !fw.Maximized.Peek() {
		t.Fatal("Item 7 expected FloatingWindow Maximized == true after clicking Maximize button")
	}
	app.DockFloatingPanelBack(PanelQuickBar)
	tt.Advance(30 * time.Millisecond)

	app.ProcMan.Open.Set(true)
	tt.Advance(50 * time.Millisecond)
	if err := tt.Click(app.TP("dialog.maximize_tip")); err != nil {
		t.Fatalf("Item 7 click Maximize on Process Manager modal failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	pmFrame := GetStudioWindowFrame(app, "proc.title", 1100, 660)
	if !pmFrame.Maximized.Peek() {
		t.Fatal("Item 7 expected Process Manager Maximized == true")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Maximized Process Manager Dialog")
	savePhase70Shot(t, tt, shotDir, "05_procman_maximized_clean.png")
	if err := tt.Click(app.TP("dialog.restore_tip")); err != nil {
		t.Fatalf("Item 7 click Restore on Process Manager modal failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if pmFrame.Maximized.Peek() {
		t.Fatal("Item 7 expected Process Manager Maximized == false after Restore")
	}
	app.ProcMan.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// Item 9: Online Update Checker (https://github.com/scriptk1d/myterm) in About Modal
	// -------------------------------------------------------------------------
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer mockGH.Close()

	res404 := updater.CheckLatestWithConfig(context.Background(), AppVersion, updater.Config{
		APILatestURL: mockGH.URL + "/repos/scriptk1d/myterm/releases/latest",
		Client:       mockGH.Client(),
	})
	if res404.Status != updater.StatusNoReleaseYet {
		t.Fatalf("Item 9 expected StatusNoReleaseYet on 404, got %q", res404.Status)
	}
	app.UpdaterState().Result.Set(res404)
	app.OpenAboutDialog()
	tt.Advance(50 * time.Millisecond)
	if !tt.HasText("github.com/scriptk1d/myterm") {
		t.Fatal("Item 9 expected github.com/scriptk1d/myterm visible in About dialog")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "About Dialog Online Update Checker")
	savePhase70Shot(t, tt, shotDir, "06_about_online_updater_scriptk1d_myterm.png")
}
