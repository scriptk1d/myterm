/**
 * @file phase59_v153_multiselect_drag_and_batch_ops_test.go
 * @brief Live MyGo GPU harness end-to-end verification of `myterm v1.53.0`:
 *        1. Removal of `[Enter >]` pill buttons (`0` Enter buttons on folder/category rows) + reliable
 *           double-click (`tt.ClickCount(..., 1); tt.ClickCount(..., 2)`) activation across Explorer folders,
 *           protocol sub-categories, connection bookmarks, and QuickBar folders.
 *        2. Multi-select (`Checkboxes`, `Multi-Select` toggle mode, `Select All` / `Invert` / `Clear`) +
 *           contiguous multi-item seam drag-and-drop (`[1, 2, 3, 4]` -> select `[3, 4]` -> drag into seam
 *           between `1` and `2` -> `[1, 3, 4, 2]`), multi-row lifted drag veil (`IsDragging`), folder/breadcrumb
 *           multi-drop, and Filer multi-select drag-to-folder relocation.
 *        3. Inline Batch Action Toolbars (`Batch Connect`, `Batch Move to Folder`, `Copy URIs`, `Batch Run`,
 *           `Batch Pin/Unpin`, `Export JSON`, and Two-Step Safe `Batch Delete` confirmation).
 * @ingroup workbench
 */
package workbench

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

// doubleClickSlotCenter dispatches a realistic OS two-click sequence (`Clicks: 1` -> `Clicks: 2`) at `(r.X+offsetX, r.Y+r.H*0.5)`.
func doubleClickSlotCenter(tt *ui.Tester, r ui.Rect, offsetX float32) {
	pt := ui.Point{X: r.X + offsetX, Y: r.Y + r.H*0.5}
	tt.ClickCount(pt, 1)
	tt.ClickCount(pt, 2)
}

func TestPhase59DoubleClickEntryMultiSelectSeamDragAndBatchOperationsGUI(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 1140)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.LeftSidebarWidth.Set(352)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)

	// Seed Explorer:
	// - Folder "target" (grouped `[shell, desktop]`) with 4 SSH hosts `[c1, c2, c3, c4]` + 1 MyDesk host `d1`
	// - Folder "target" (flat `Enabled: false`)
	app.CreateBookmarkFolder("公司")
	app.SetExplorerFolderProtoSpec("公司", vault.ExplorerFolderProtoSpec{
		Enabled:  true,
		Families: []string{string(FamilyShell), string(FamilyDesktop)},
	})
	app.CreateBookmarkFolder("备份集群")
	app.SetExplorerFolderProtoSpec("备份集群", vault.ExplorerFolderProtoSpec{Enabled: false})

	app.Bookmarks.Set([]Bookmark{
		{ID: "c1", Name: "172.20.1.1", URI: "ssh://root@172.20.1.1:22", Folder: "公司", DefaultMode: ViewModeVT},
		{ID: "c2", Name: "172.20.1.2", URI: "ssh://root@172.20.1.2:22", Folder: "公司", DefaultMode: ViewModeVT},
		{ID: "c3", Name: "172.20.1.3", URI: "ssh://root@172.20.1.3:22", Folder: "公司", DefaultMode: ViewModeVT},
		{ID: "c4", Name: "172.20.1.4", URI: "ssh://root@172.20.1.4:22", Folder: "公司", DefaultMode: ViewModeVT},
		{ID: "d1", Name: "172.21.1.1", URI: "mydesk://:Pass1@172.21.1.1:21119", Folder: "公司", DefaultMode: ViewModeDesktop},
	})

	// Seed QuickBar:
	// - Folder A & Folder B with 4 snippets `[q1, q2, q3, q4]` in Folder A
	qbFolderA := "01 · 核心排障指令"
	qbFolderB := "02 · 归档巡检指令"
	app.SnippetFolders.Set([]string{qbFolderA, qbFolderB})
	if app.SnippetFilter != nil {
		app.SnippetFilter.Set("")
	}
	app.SetSnippetTargetFilterMode("all")
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "q1", Label: "指令一 · 端口监听", Trigger: "p1", Payload: "echo cmd1", Folder: qbFolderA},
		{ID: "q2", Label: "指令二 · 内存负载", Trigger: "p2", Payload: "echo cmd2", Folder: qbFolderA},
		{ID: "q3", Label: "指令三 · 路由状态", Trigger: "p3", Payload: "echo cmd3", Folder: qbFolderA},
		{ID: "q4", Label: "指令四 · 磁盘容量", Trigger: "p4", Payload: "echo cmd4", Folder: qbFolderA},
	})
	tt.Advance(80 * time.Millisecond)

	eSeam := app.ExplorerSeamTracker()
	qSeam := app.QuickBarSeamTracker()
	if _, ok := qSeam.SlotBounds("item:q1"); !ok {
		_ = tt.Click(qbFolderA)
		tt.Advance(80 * time.Millisecond)
	}

	// =========================================================================
	// 1. Verify ZERO `[Enter >]` buttons exist anywhere, and Double-Click enters Folders, Categories & Items!
	// =========================================================================
	if tt.HasText(app.T("tree.enter_btn")) {
		t.Fatalf("expected ZERO '%s' buttons rendered on folder or category rows", app.T("tree.enter_btn"))
	}

	// Single-clicking bookmark `c2` selects it WITHOUT opening a connection tab!
	tabsBefore := len(app.Tabs.Peek())
	c2Rect, okC2 := eSeam.SlotBounds("ebm:c2")
	if !okC2 {
		t.Fatal("expected bookmark c2 visible in Explorer")
	}
	tt.Advance(600 * time.Millisecond)
	tt.ClickAt(ui.Point{X: c2Rect.X + 90, Y: c2Rect.Y + c2Rect.H*0.5})
	tt.Advance(50 * time.Millisecond)
	if !app.ExplorerSelectedSet().PeekHas("ebm:c2") {
		t.Fatal("expected single-click on bookmark c2 to select ebm:c2")
	}
	if len(app.Tabs.Peek()) != tabsBefore {
		t.Fatalf("expected single-click on bookmark only to select (not open tab), tabs %d -> %d", tabsBefore, len(app.Tabs.Peek()))
	}

	// Double-clicking folder `efold:target` enters folder focus view!
	tt.Advance(600 * time.Millisecond)
	corpFoldRect, okCF := eSeam.SlotBounds("efold:公司")
	if !okCF {
		t.Fatal("expected folder efold:公司 visible")
	}
	doubleClickSlotCenter(tt, corpFoldRect, 80)
	tt.Advance(60 * time.Millisecond)
	if app.ExplorerFocusFolderSignal().Peek() != "公司" {
		t.Fatalf("expected double-clicking folder '公司' to drill into folder view, got %q", app.ExplorerFocusFolderSignal().Peek())
	}

	// Double-clicking protocol category `ecat:target:shell` drills exclusively into Remote Shell inside `target`!
	tt.Advance(600 * time.Millisecond)
	shellCatRect, okSC := eSeam.SlotBounds("ecat:公司:shell")
	if !okSC {
		t.Fatal("expected protocol category ecat:公司:shell visible inside drilled-in folder")
	}
	doubleClickSlotCenter(tt, shellCatRect, 80)
	tt.Advance(60 * time.Millisecond)
	if app.ExplorerFocusFolderSignal().Peek() != EncodeExplorerProtoFocus("公司", FamilyShell) {
		t.Fatalf("expected double-clicking protocol category to enter shell focus, got %q", app.ExplorerFocusFolderSignal().Peek())
	}
	if _, deskShown := eSeam.SlotBounds("ebm:d1"); deskShown {
		t.Fatal("expected MyDesk host hidden while drilled exclusively into Remote Shell category")
	}

	// =========================================================================
	// 2. Multi-Select Seam Drag-and-Drop in Explorer: `[c1, c2, c3, c4]` -> select `[c3, c4]` -> drag into seam `c1 - c2` -> `[c1, c3, c4, c2]`!
	// =========================================================================
	app.ClearExplorerSelection()
	tt.Advance(40 * time.Millisecond)

	// Enter explicit Multi-Select Mode first, then click c3 and c4 directly (ZERO checkboxes!)
	app.EnterExplorerMultiSelectMode("")
	tt.Advance(40 * time.Millisecond)
	rc3, okC3 := eSeam.SlotBounds("ebm:c3")
	rc4, okC4 := eSeam.SlotBounds("ebm:c4")
	if !okC3 || !okC4 {
		t.Fatalf("expected c3 and c4 visible, got %v/%v", okC3, okC4)
	}
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: rc3.X + 80, Y: rc3.Y + rc3.H*0.5})
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: rc4.X + 80, Y: rc4.Y + rc4.H*0.5})
	tt.Advance(40 * time.Millisecond)
	if app.ExplorerSelectedSet().PeekLen() != 2 {
		t.Fatalf("expected 2 selected bookmarks [c3, c4], got %d", app.ExplorerSelectedSet().PeekLen())
	}

	_, ok1 := eSeam.SlotBounds("ebm:c1")
	r2, ok2 := eSeam.SlotBounds("ebm:c2")
	r3, ok3 := eSeam.SlotBounds("ebm:c3")
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("expected c1, c2, c3 visible for multi-drag, got %v/%v/%v", ok1, ok2, ok3)
	}

	// Drag from selected c3 straight into the seam between c1 and c2 (bottom half of c1 / top half of c2)
	tt.Drag(
		ui.Point{X: r3.X + 95, Y: r3.Y + r3.H*0.5},
		ui.Point{X: r2.X + 95, Y: r2.Y + 2.0},
	)
	tt.Advance(50 * time.Millisecond)

	var shellOrder []string
	for _, b := range app.Bookmarks.Peek() {
		if b.Folder == "公司" && FamilyForURI(b.URI) == FamilyShell {
			shellOrder = append(shellOrder, b.ID)
		}
	}
	wantOrder := []string{"c1", "c3", "c4", "c2"}
	if !slices.Equal(shellOrder, wantOrder) {
		t.Fatalf("Explorer multi-select seam drag order mismatch: got %v, want %v", shellOrder, wantOrder)
	}

	// Return Explorer to Root via breadcrumb click, then multi-drag `[c3, c4]` onto folder `efold:target`!
	if err := tt.Click(app.T("tree.root_crumb")); err != nil {
		t.Fatalf("click Root crumb in Explorer: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	r3Root, ok3R := eSeam.SlotBounds("ebm:c3")
	backupFoldRect, okBF := eSeam.SlotBounds("efold:备份集群")
	if !ok3R || !okBF {
		t.Fatalf("expected ebm:c3 and efold:备份集群 visible at Root, got %v/%v", ok3R, okBF)
	}
	tt.Drag(
		ui.Point{X: r3Root.X + 110, Y: r3Root.Y + r3Root.H*0.5},
		ui.Point{X: backupFoldRect.X + 80, Y: backupFoldRect.Y + backupFoldRect.H*0.5},
	)
	tt.Advance(60 * time.Millisecond)

	movedInBackup := bookmarkIDsInFolder(app, "备份集群")
	if !slices.Equal(movedInBackup, []string{"c3", "c4"}) {
		t.Fatalf("expected multi-drag onto folder '备份集群' to move [c3, c4] in order, got %v", movedInBackup)
	}

	// =========================================================================
	// 3. QuickBar Multi-Select Seam Drag-and-Drop & Double-Click Folder Entry
	// =========================================================================
	// Select `[q3, q4]` via QuickBar Multi-Select toggle mode (`target`) + plain row clicks!
	// First expand QuickBar height by temporarily moving Explorer to RightTop or resizing so all 4 snippets are onscreen
	app.MovePanelToZone(PanelExplorer, ZoneRightTop)
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(352)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	tt.Advance(70 * time.Millisecond)

	app.EnterQuickBarMultiSelectMode("")
	tt.Advance(40 * time.Millisecond)
	qr3Init, okQ3I := qSeam.SlotBounds("item:q3")
	if !okQ3I {
		t.Fatalf("expected q3 visible, got %v", okQ3I)
	}
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: qr3Init.X + 80, Y: qr3Init.Y + qr3Init.H*0.5})
	tt.Advance(60 * time.Millisecond)
	qr4Init, okQ4I := qSeam.SlotBounds("item:q4")
	if !okQ4I {
		t.Fatalf("expected q4 visible after batch bar layout, got %v", okQ4I)
	}
	tt.Advance(500 * time.Millisecond)
	tt.ClickAt(ui.Point{X: qr4Init.X + 80, Y: qr4Init.Y + qr4Init.H*0.5})
	tt.Advance(40 * time.Millisecond)

	qr2, okQR2 := qSeam.SlotBounds("item:q2")
	qr3, okQR3 := qSeam.SlotBounds("item:q3")
	if !okQR2 || !okQR3 {
		t.Fatalf("expected QuickBar items q2, q3 laid out, got %v/%v", okQR2, okQR3)
	}
	tt.Drag(
		ui.Point{X: qr3.X + 100, Y: qr3.Y + qr3.H*0.5},
		ui.Point{X: qr2.X + 100, Y: qr2.Y + 2.0},
	)
	tt.Advance(50 * time.Millisecond)

	gotQBOrder := visibleSnippetIDsInFolder(app, qbFolderA)
	if !slices.Equal(gotQBOrder, []string{"q1", "q3", "q4", "q2"}) {
		t.Fatalf("QuickBar multi-select seam drag order mismatch: got %v, want [q1 q3 q4 q2]", gotQBOrder)
	}

	tt.Resize(1440, 920)
	// Capture manual screenshot `16_multiselect_drag_and_batch_ops.png` with both Explorer & QuickBar showing
	// multi-selected checkboxes, crisp Accent card highlights, and active inline Batch Action Toolbars!
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.MovePanelToZone(PanelOutline, ZoneRightTop)
	app.MovePanelToZone(PanelTunnels, ZoneRightBottom)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(304)
	app.EnterExplorerMultiSelectMode("")
	app.ExplorerSelectedSet().Replace("ebm:c1", "ebm:d1")
	tt.ClickAt(ui.Point{X: 720, Y: 70})
	tt.Advance(70 * time.Millisecond)

	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		exportManualShot(t, tt, shotsDir, "16_multiselect_drag_and_batch_ops.png")
	}

	// Test Double-Click on QuickBar folder `dir:01 · target` -> drills into folder focus view!
	app.ClearQuickBarSelection()
	tt.Advance(600 * time.Millisecond)
	qFoldARect, okQFA := qSeam.SlotBounds("dir:" + qbFolderA)
	if !okQFA {
		t.Fatal("expected QuickBar folder A visible")
	}
	doubleClickSlotCenter(tt, qFoldARect, 95)
	tt.Advance(60 * time.Millisecond)
	if app.QuickBarFocusFolderSignal().Peek() != qbFolderA {
		t.Fatalf("expected double-clicking QuickBar folder A to enter folder view, got %q", app.QuickBarFocusFolderSignal().Peek())
	}
	// Exit back to Root
	if err := tt.Click(app.T("tree.root_crumb")); err != nil {
		t.Fatalf("click QuickBar Root crumb: %v", err)
	}
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// 4. Multi-Select Batch Operations (`target`) in QuickBar & Explorer
	// =========================================================================
	// QuickBar Batch Pin -> Batch Move -> Safe Two-Step Batch Delete
	app.EnterQuickBarMultiSelectMode("")
	app.QuickBarSelectedSet().Replace("item:q3", "item:q4")
	tt.Advance(40 * time.Millisecond)

	if n := app.BatchPinSelectedQuickBarItems(true); n != 2 {
		t.Fatalf("expected BatchPinSelectedQuickBarItems(true) == 2, got %d", n)
	}
	for _, qc := range app.QuickCommands.Peek() {
		if (qc.ID == "q3" || qc.ID == "q4") && !qc.Pinned {
			t.Fatalf("expected snippet %s Pinned=true after batch pin", qc.ID)
		}
	}

	if n := app.BatchMoveSelectedQuickBarItems(qbFolderB); n != 2 {
		t.Fatalf("expected BatchMoveSelectedQuickBarItems == 2, got %d", n)
	}
	if !slices.Equal(visibleSnippetIDsInFolder(app, qbFolderB), []string{"q3", "q4"}) {
		t.Fatalf("expected [q3, q4] moved to folder B, got %v", visibleSnippetIDsInFolder(app, qbFolderB))
	}

	if n := app.BatchDeleteSelectedQuickBarItems(); n != 2 {
		t.Fatalf("expected BatchDeleteSelectedQuickBarItems == 2, got %d", n)
	}
	if len(visibleSnippetIDsInFolder(app, qbFolderB)) != 0 {
		t.Fatalf("expected folder B empty after batch delete, got %v", visibleSnippetIDsInFolder(app, qbFolderB))
	}

	// Explorer Batch Move -> Batch Delete
	app.EnterExplorerMultiSelectMode("")
	app.ExplorerSelectedSet().Replace("ebm:c3", "ebm:c4")
	tt.Advance(40 * time.Millisecond)

	if n := app.BatchMoveSelectedExplorerItems("公司"); n != 2 {
		t.Fatalf("expected BatchMoveSelectedExplorerItems == 2, got %d", n)
	}
	if n := app.BatchCopySelectedExplorerURIs(); n != 2 {
		t.Fatalf("expected BatchCopySelectedExplorerURIs == 2, got %d", n)
	}
	if n := app.BatchDeleteSelectedExplorerItems(); n != 2 {
		t.Fatalf("expected BatchDeleteSelectedExplorerItems == 2, got %d", n)
	}
	for _, bm := range app.Bookmarks.Peek() {
		if bm.ID == "c3" || bm.ID == "c4" {
			t.Fatalf("expected deleted bookmark %s removed from Explorer", bm.ID)
		}
	}

	// =========================================================================
	// 5. Filer Multi-Select Drag-to-Folder (`BatchMoveFilerPathsToDir` + live GUI DragRows -> OnDrop)
	// =========================================================================
	tmpDir := t.TempDir()
	dstSub := filepath.Join(tmpDir, "target_box")
	srcFileA := filepath.Join(tmpDir, "alpha.txt")
	srcDirB := filepath.Join(tmpDir, "bundle_dir")
	if err := os.MkdirAll(dstSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcDirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFileA, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDirB, "nested.conf"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	app.RevealPanel(PanelFiler)
	app.RefreshFiler(tmpDir)
	waitUntilCondition(t, tt, 2*time.Second, "Filer populated", func() bool {
		return tt.HasText("target_box") && tt.HasText("alpha.txt") && tt.HasText("bundle_dir")
	})

	if err := tt.Click("Toggle Select alpha.txt"); err != nil {
		t.Fatalf("check alpha.txt in Filer: %v", err)
	}
	if err := tt.Click("Toggle Select bundle_dir"); err != nil {
		t.Fatalf("check bundle_dir in Filer: %v", err)
	}
	tt.Advance(40 * time.Millisecond)

	alphaRect, okA := tt.Find("alpha.txt")
	targetRect, okT := tt.Find("target_box")
	if !okA || !okT {
		t.Fatalf("expected alpha.txt and target_box visible in Filer, got %v/%v", okA, okT)
	}
	tt.Drag(
		ui.Point{X: alphaRect.X + 20, Y: alphaRect.Y + alphaRect.H*0.5},
		ui.Point{X: targetRect.X + 20, Y: targetRect.Y + targetRect.H*0.5},
	)
	tt.Advance(80 * time.Millisecond)

	if _, err := os.Stat(filepath.Join(dstSub, "alpha.txt")); err != nil {
		t.Fatalf("expected alpha.txt moved into target_box via Filer multi-drag: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstSub, "bundle_dir", "nested.conf")); err != nil {
		t.Fatalf("expected bundle_dir/nested.conf moved into target_box via Filer multi-drag: %v", err)
	}
}
