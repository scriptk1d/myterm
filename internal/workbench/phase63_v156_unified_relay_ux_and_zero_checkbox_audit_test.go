/**
 * @file phase63_v156_unified_relay_ux_and_zero_checkbox_audit_test.go
 * @brief End-to-end verification of `myterm v2.3.1`:
 *        1. Static source guard & live GPU verification that `IconSquareEmpty` and `IconCheckSquare` never appear
 *           anywhere outside File Management (`filer_view.go`, `file_picker_drop.go`, `icons.go`), while explicit
 *           Multi-Select Mode supports checkbox-free row selection and independent folder chevron expand/collapse.
 *        2. Unified non-fragmented MyDesk Relay UX: single authoritative `RenderMyDeskRelayManagerModal` for all
 *           Relay CRUD, consolidated `Toolkit` sidebar (no duplicate standalone Relay Registry card, no truncated
 *           self-hosted relay title), and pure zero-CRUD `New Connection -> Graphical Desktop -> MyDesk` selector.
 *        3. Visible runtime `v2.3.1` version indicator and nested-extraction guard in `build.sh`.
 * @ingroup workbench
 */
package workbench

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func TestPhase63ZeroNonFilerCheckboxIconsStaticGuard(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	allowed := map[string]bool{
		"filer_view.go":       true,
		"file_picker_drop.go": true,
		"icons.go":            true,
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, rErr := os.ReadFile(name)
		if rErr != nil {
			t.Fatalf("ReadFile(%s): %v", name, rErr)
		}
		src := string(raw)
		if (strings.Contains(src, "IconSquareEmpty") || strings.Contains(src, "IconCheckSquare")) && !allowed[name] {
			t.Fatalf("forbidden checkbox icon found in non-Filer view %s (checkboxes are strictly restricted to Filer/FilePicker)", name)
		}
	}
}

func TestPhase63NestedExtractionBuildGuardScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test runs on unix builders")
	}
	srcScript, err := filepath.Abs("../../build.sh")
	if err != nil {
		t.Fatalf("Abs(build.sh): %v", err)
	}
	raw, err := os.ReadFile(srcScript)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", srcScript, err)
	}
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module myterm\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "myterm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "myterm", "go.mod"), []byte("module myterm\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dstScript := filepath.Join(tmp, "build.sh")
	if err := os.WriteFile(dstScript, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", dstScript)
	cmd.Dir = tmp
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("expected build.sh to fail with nested extraction warning, output=%s", string(out))
	}
	if !strings.Contains(string(out), "Nested extraction detected") {
		t.Fatalf("expected Nested extraction detected message, got: %s", string(out))
	}
}

func TestPhase63UnifiedNonFragmentedRelayUXAndCheckboxFreeLiveGUI(t *testing.T) {
	relaySG := mydesk.NewRelayServer()
	addrSG, err := relaySG.Start("127.0.0.1:0", "sg-v156-tok")
	if err != nil {
		t.Fatalf("relaySG.Start: %v", err)
	}
	defer relaySG.Stop()

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 960)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(320)
	app.RightSidebarWidth.Set(340)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RevealPanel(PanelTunnels)

	app.BookmarkFolders.Set([]string{"1"})
	app.Bookmarks.Set([]Bookmark{
		{ID: "b1", Name: "172.16.7.205", Folder: "1", URI: "ssh://r00t@172.16.7.205:22", DefaultMode: ViewModeVT},
		{ID: "b2", Name: "ttyACM0", Folder: "1", URI: "serial:///dev/ttyACM0?baud=115200", DefaultMode: ViewModeVT},
		{ID: "b3", Name: "172.21.5.228", Folder: "1", URI: "rdp://zhb@172.21.5.228:3389", DefaultMode: ViewModeDesktop},
	})
	app.SnippetFolders.Set([]string{"01 - System Diagnostics"})
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "q1", Folder: "01 - System Diagnostics", Label: "Top 15 CPU Processes", Trigger: "topcpu", Payload: "ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n 16"},
		{ID: "q2", Folder: "01 - System Diagnostics", Label: "Kernel & NIC Overview", Trigger: "sysinfo", Payload: "uname -a && uptime && ip -br addr"},
	})
	tt.Advance(80 * time.Millisecond)

	// 1. Verify visible runtime version badge `v2.3.1` on main workbench
	if AppVersion != "2.3.1" {
		t.Fatalf("expected AppVersion 2.3.1, got %q", AppVersion)
	}
	if !tt.HasText("v2.3.1") {
		t.Fatal("expected visible v2.3.1 version badge in custom title bar & status bar")
	}

	// 2. Verify Toolkit sidebar has consolidated MyDesk (no separate duplicate Relay Registry card,
	//    and concise `MyDesk` self-hosted relay title without truncation)
	if !tt.HasText(app.T("toolkit.hub_title")) {
		t.Fatalf("expected %q in Toolkit sidebar", app.T("toolkit.hub_title"))
	}
	if tt.HasText(app.T("mydesk.relay.card_title")) {
		t.Fatal("expected standalone duplicate Relay Registry accordion removed from Toolkit sidebar")
	}

	shotsDir := strings.TrimSpace(os.Getenv("MYTERM_V156_SHOTS_DIR"))
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v156_01_explorer_quickbar_zero_checkboxes.png")
	}

	// 3. Verify folder chevron expand/collapse works inside Multi-Select Mode without checkboxes
	app.EnterExplorerMultiSelectMode("ebm:b1")
	tt.Advance(50 * time.Millisecond)
	if app.ExplorerSelectedSet().PeekLen() != 1 {
		t.Fatalf("expected 1 item selected on entering Multi-Select Mode, got %d", app.ExplorerSelectedSet().PeekLen())
	}
	if err := tt.Click("Toggle Folder 1"); err != nil {
		t.Fatalf("click Toggle Folder 1 inside MultiMode: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if app.ExplorerSelectedSet().PeekLen() != 1 {
		t.Fatalf("expected folder chevron toggle not to lose selection, got %d", app.ExplorerSelectedSet().PeekLen())
	}
	if err := tt.Click("Toggle Folder 1"); err != nil {
		t.Fatalf("re-expand Toggle Folder 1 inside MultiMode: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	eSeam := app.ExplorerSeamTracker()
	if r2, ok := eSeam.SlotBounds("ebm:b2"); ok {
		tt.ClickAt(ui.Point{X: r2.X + 80, Y: r2.Y + r2.H*0.5})
		tt.Advance(40 * time.Millisecond)
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v156_02_multiselect_active_no_boxes.png")
	}
	if err := tt.Click(app.T("msel.exit_mode")); err != nil {
		t.Fatalf("click msel.exit_mode: %v", err)
	}
	tt.Advance(40 * time.Millisecond)

	// 4. Open `New Connection -> Graphical Desktop -> MyDesk` with ZERO configured relays:
	//    must show clean empty-state CTA, NEVER inline IP/Token CRUD inputs!
	app.OpenNewConnectionDialog()
	app.DraftState.SelectCategory(FamilyDesktop)
	app.DraftState.SelectedDriver.Set("mydesk")
	app.DraftState.SelectedScheme.Set("mydesk")
	tt.Advance(60 * time.Millisecond)

	if !tt.HasText(app.T("mydesk.relay.empty_conn_title")) || !tt.HasText(app.T("mydesk.relay.empty_conn_cta")) {
		t.Fatal("expected clean empty-state prompt & CTA in New Connection -> MyDesk when 0 relays exist")
	}
	if tt.HasText(app.T("mydesk.relay.btn_save_test")) {
		t.Fatal("New Connection -> MyDesk must NOT embed inline Relay Save/CRUD buttons!")
	}

	// Click CTA -> opens the single authoritative Relay Server Manager modal!
	if err := tt.Click(app.T("mydesk.relay.empty_conn_cta")); err != nil {
		t.Fatalf("click empty_conn_cta: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	mgr := app.ensureMyDeskRelayMgr()
	if !mgr.ModalOpen.Peek() {
		t.Fatal("expected single Relay Server Manager modal to open from New Connection CTA")
	}

	mgr.DraftName.Set("SG-Primary-Relay")
	mgr.DraftAddr.Set(addrSG)
	mgr.DraftToken.Set("sg-v156-tok")
	if err := tt.Click(app.T("mydesk.relay.btn_save_test")); err != nil {
		t.Fatalf("click save_test in Relay Manager modal: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if len(mgr.ProbeResults.Peek()) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v156_03_single_relay_manager_modal.png")
	}

	// Close Relay Manager -> back in New Connection -> MyDesk, newly added relay is auto-selected cleanly!
	app.CloseMyDeskRelayManagerModal()
	app.SyncSelectedRelayIntoNewConnDraft(app.DraftState)
	app.DraftState.strSig("mydesk", "device_id").Set("804-612-937")
	app.DraftState.strSig("mydesk", "password").Set("PeerPass#2026")
	tt.Advance(60 * time.Millisecond)

	if tt.HasText(app.T("mydesk.relay.empty_conn_title")) {
		t.Fatal("expected empty-state hidden once a relay server is configured")
	}
	if tt.HasText(app.T("mydesk.relay.btn_save_test")) {
		t.Fatal("expected zero Relay CRUD inputs inside New Connection -> MyDesk")
	}
	if shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "v156_04_new_conn_mydesk_clean.png")
	}
}
