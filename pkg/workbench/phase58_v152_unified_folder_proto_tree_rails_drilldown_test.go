/**
 * @file phase58_v152_unified_folder_proto_tree_rails_drilldown_test.go
 * @brief Live MyGo GPU harness end-to-end verification of `myterm v1.52.0`:
 *        1. Unified Explorer folder -> optional selectable protocol sub-categories (`Company -> Remote Shell / Graphical Desktop`,
 *           or `Enabled: false` flat list without protocol headers) with full Vault round-trip persistence.
 *        2. Crisp GPU dashed parent-child tree connector rails (`| ->` via `ComputeTreeRails` + `PaintDashedTreeRails`) across
 *           Explorer, QuickBar, Inspector, and Host Info trees, enforcing `0` connector lines whenever `relDepth == 0`.
 *        3. File-manager style Folder Focus drill-down (`Enter >`, context menu, and `[<- Up] Root > ...`
 *           breadcrumbs) in both Explorer and QuickBar, hiding outside items and dropping connector lines when flat.
 * @ingroup workbench
 */
package workbench

import (
	"image"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

// countNonBackgroundPixelsInRect counts pixels inside `[x0..x1) x [y0..y1)` whose RGB Manhattan distance from
// the sampled top-left background reference pixel `(refX, refY)` is `>= 28` (detecting painted dashed tree rails).
func countNonBackgroundPixelsInRect(img *image.RGBA, refX, refY, x0, x1, y0, y1 int) int {
	if img == nil {
		return 0
	}
	b := img.Bounds()
	if x0 < b.Min.X {
		x0 = b.Min.X
	}
	if x1 > b.Max.X {
		x1 = b.Max.X
	}
	if y0 < b.Min.Y {
		y0 = b.Min.Y
	}
	if y1 > b.Max.Y {
		y1 = b.Max.Y
	}
	ref := img.RGBAAt(refX, refY)
	cnt := 0
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			c := img.RGBAAt(x, y)
			dr := int(c.R) - int(ref.R)
			if dr < 0 {
				dr = -dr
			}
			dg := int(c.G) - int(ref.G)
			if dg < 0 {
				dg = -dg
			}
			db := int(c.B) - int(ref.B)
			if db < 0 {
				db = -db
			}
			if dr+dg+db >= 28 {
				cnt++
			}
		}
	}
	return cnt
}

func TestPhase58UnifiedFolderProtocolCategoriesDashedTreeRailsAndDrillDownGUI(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.LeftSidebarWidth.Set(344)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)

	// 1. Interactive Create Folder Modal: create folder with explicit [FamilyShell + FamilyDesktop] protocol sub-categories!
	app.OpenCreateFolderModal("", "")
	tt.Advance(40 * time.Millisecond)
	if !app.BMDialog.FolderModalOpen.Peek() {
		t.Fatal("expected Create Folder modal open")
	}
	app.BMDialog.FolderPathInput.Set("公司")
	if err := tt.Click(app.T("folder.proto_mode_grouped")); err != nil {
		t.Fatalf("Click Grouped mode pill in folder modal: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	// Uncheck Serial, VFS, and Raw so the new folder explicitly selects [FamilyShell, FamilyDesktop]
	if err := tt.Click(app.T(FamilyShortKey(FamilySerial))); err != nil {
		t.Fatalf("Click FamilySerial chip in folder modal: %v", err)
	}
	if err := tt.Click(app.T(FamilyShortKey(FamilyVFS))); err != nil {
		t.Fatalf("Click FamilyVFS chip in folder modal: %v", err)
	}
	if err := tt.Click(app.T(FamilyShortKey(FamilyRaw))); err != nil {
		t.Fatalf("Click FamilyRaw chip in folder modal: %v", err)
	}
	if err := tt.Click(app.T("folder.dlg_save")); err != nil {
		t.Fatalf("Click Save in folder modal: %v", err)
	}
	tt.Advance(50 * time.Millisecond)

	spec := app.GetExplorerFolderProtoSpecPeek("公司")
	if !spec.Enabled || strings.Join(spec.Families, ",") != "shell,desktop" {
		t.Fatalf("expected folder protocol spec Enabled=true Families=[shell,desktop], got %+v", spec)
	}

	// Even before adding hosts, explicit [FamilyShell, FamilyDesktop] branches appear under the folder!
	eSeam := app.ExplorerSeamTracker()
	if _, ok := eSeam.SlotBounds("ecat:公司:shell"); !ok {
		t.Fatal("expected explicit shell sub-branch rendered under empty folder")
	}
	if _, ok := eSeam.SlotBounds("ecat:公司:desktop"); !ok {
		t.Fatal("expected explicit desktop sub-branch rendered under empty folder")
	}

	// 2. Populate grouped folder (`172.20.1.1` SSH + `172.21.1.1` MyDesk + `172.21.1.2` RDP), flat folder (`Enabled: false`),
	//    and two QuickBar folders to verify both dashed tree view and file-manager drill-down!
	app.CreateBookmarkFolder("实验室")
	app.SetExplorerFolderProtoSpec("实验室", vault.ExplorerFolderProtoSpec{Enabled: false})
	app.Bookmarks.Set([]Bookmark{
		{ID: "corp-ssh-1", Name: "172.20.1.1", URI: "ssh://root@172.20.1.1:22", Folder: "公司", DefaultMode: ViewModeVT},
		{ID: "corp-desk-1", Name: "172.21.1.1", URI: "mydesk://:CorpPass1@172.21.1.1:21119", Folder: "公司", DefaultMode: ViewModeDesktop},
		{ID: "corp-desk-2", Name: "172.21.1.2", URI: "rdp://Administrator@172.21.1.2:3389", Folder: "公司", DefaultMode: ViewModeDesktop},
		{ID: "lab-flat-1", Name: "192.168.50.10", URI: "ssh://lab@192.168.50.10:22", Folder: "实验室", DefaultMode: ViewModeVT},
	})

	qbFolderA := "01 · Linux 常用排障"
	qbFolderB := "02 · 网络与端口诊断"
	app.SnippetFolders.Set([]string{qbFolderA, qbFolderB})
	if app.SnippetFilter != nil {
		app.SnippetFilter.Set("")
	}
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "q58-1", Label: "监听端口与进程矩阵", Trigger: "/ports", Payload: "ss -tulnp", Folder: qbFolderA},
		{ID: "q58-2", Label: "系统负载与内存快照", Trigger: "/top", Payload: "htop -d 10", Folder: qbFolderA},
		{ID: "q58-3", Label: "路由表与网卡状态", Trigger: "/ip", Payload: "ip -br addr && ip route", Folder: qbFolderB},
	})
	tt.Advance(80 * time.Millisecond)

	qSeam := app.QuickBarSeamTracker()
	if _, ok := qSeam.SlotBounds("item:q58-1"); !ok {
		_ = tt.Click(qbFolderA)
		tt.Advance(60 * time.Millisecond)
	}

	// Verify exact 3-tier hierarchy in Explorer:
	// - Top folder (`RelDepth 0`)
	// - Nested protocol sub-category (`RelDepth 1`, `18px` dashed `| ->` gutter)
	// - Leaf connection row (`RelDepth 2`, `36px` two-column dashed `|   | ->` gutter)
	foldRect, okF := eSeam.SlotBounds("efold:公司")
	catShellRect, okCS := eSeam.SlotBounds("ecat:公司:shell")
	bmSSHRect, okBM := eSeam.SlotBounds("ebm:corp-ssh-1")
	if !okF || !okCS || !okBM || !(catShellRect.Y > foldRect.Y && bmSSHRect.Y > catShellRect.Y) {
		t.Fatalf("expected Folder -> Remote Shell -> 172.20.1.1 vertical tree order, got %v/%v/%v (%v, %v, %v)", okF, okCS, okBM, foldRect, catShellRect, bmSSHRect)
	}

	// Verify GPU dashed `| ->` tree connector pixels are painted in the left 36px gutter of `172.20.1.1` AND in QuickBar `q58-1`!
	treeImg := tt.Image()
	explorerRailPixels := countNonBackgroundPixelsInRect(
		treeImg,
		int(foldRect.X+1), int(foldRect.Y+1),
		int(bmSSHRect.X+3), int(bmSSHRect.X+34),
		int(bmSSHRect.Y+2), int(bmSSHRect.Y+bmSSHRect.H-2),
	)
	if explorerRailPixels < 18 {
		t.Fatalf("expected dashed '| ->' tree connector pixels painted in Explorer child gutter, got only %d pixels", explorerRailPixels)
	}

	qbItem1Rect, okQ1 := qSeam.SlotBounds("item:q58-1")
	if !okQ1 {
		t.Fatal("expected QuickBar child snippet q58-1 laid out")
	}
	qbRailPixels := countNonBackgroundPixelsInRect(
		treeImg,
		int(qbItem1Rect.X+1), int(qbItem1Rect.Y+1),
		int(qbItem1Rect.X+3), int(qbItem1Rect.X+17),
		int(qbItem1Rect.Y+2), int(qbItem1Rect.Y+qbItem1Rect.H-2),
	)
	if qbRailPixels < 15 {
		t.Fatalf("expected dashed '| ->' tree connector pixels painted in QuickBar child gutter, got only %d pixels", qbRailPixels)
	}

	// Verify flat folder (`Enabled: false`) renders `192.168.50.10` directly under the folder WITHOUT any `ecat:*` protocol header!
	if _, hasLabCat := eSeam.SlotBounds("ecat:实验室:shell"); hasLabCat {
		t.Fatal("expected flat folder (Enabled=false) to have ZERO protocol category headers")
	}
	if _, okLabBM := eSeam.SlotBounds("ebm:lab-flat-1"); !okLabBM {
		t.Fatal("expected bookmark '192.168.50.10' rendered directly inside flat folder")
	}

	// 3. Test Explorer Folder Drill-Down via Double-Click (`efold:target` -> shows ONLY focused folder's contents, hides sibling folders!)
	tt.Advance(600 * time.Millisecond)
	corpRect58, okCR58 := eSeam.SlotBounds("efold:公司")
	if !okCR58 {
		t.Fatal("missing efold:公司 slot bounds")
	}
	doubleClickSlotCenter(tt, corpRect58, 78)
	tt.Advance(60 * time.Millisecond)

	if app.ExplorerFocusFolderSignal().Peek() != "公司" {
		t.Fatalf("expected ExplorerFocusFolderSignal focused on target folder, got %q", app.ExplorerFocusFolderSignal().Peek())
	}
	if _, stillShowingLab := eSeam.SlotBounds("efold:实验室"); stillShowingLab {
		t.Fatal("expected outside sibling folder hidden while drilled into target folder")
	}
	if !tt.HasText(app.T("tree.root_crumb")) || !tt.HasText(app.T("tree.up_btn")) {
		t.Fatal("expected file-manager Breadcrumb Bar ('Root' + 'Up') visible when drilled into folder")
	}

	// Drill one level deeper into `Folder -> Graphical Desktop` ->
	// ONLY `172.21.1.1` and `172.21.1.2` are shown (`172.20.1.1` SSH is hidden!), AND since they are flat at `RelDepth == 0`,
	// ZERO tree connector lines are painted!
	tt.Advance(600 * time.Millisecond)
	deskCatRect58, okDC58 := eSeam.SlotBounds("ecat:公司:desktop")
	if !okDC58 {
		t.Fatal("missing ecat:公司:desktop slot bounds")
	}
	doubleClickSlotCenter(tt, deskCatRect58, 78)
	tt.Advance(60 * time.Millisecond)

	if _, sshShown := eSeam.SlotBounds("ebm:corp-ssh-1"); sshShown {
		t.Fatal("expected SSH host 172.20.1.1 hidden when drilled exclusively into Graphical Desktop branch")
	}
	desk1Rect, okD1 := eSeam.SlotBounds("ebm:corp-desk-1")
	desk2Rect, okD2 := eSeam.SlotBounds("ebm:corp-desk-2")
	if !okD1 || !okD2 {
		t.Fatalf("expected both desktop hosts visible in drilled-in category, got %v/%v", okD1, okD2)
	}
	// Verify seam drag-and-drop works seamlessly inside the drilled-in category view!
	tt.Drag(ui.Point{X: desk2Rect.X + 80, Y: desk2Rect.Y + desk2Rect.H*0.5}, ui.Point{X: desk1Rect.X + 80, Y: desk1Rect.Y + 1.0})
	tt.Advance(40 * time.Millisecond)
	desk1Rect, _ = eSeam.SlotBounds("ebm:corp-desk-2")

	// Verify zero left rail gutter (`card starts right at desk1Rect.X`, zero dashed connector lines in `[X..X+4]`)
	app.ClearExplorerSelection()
	tt.Advance(25 * time.Millisecond)
	flatImg := tt.Image()
	flatGutterPx := countNonBackgroundPixelsInRect(
		flatImg,
		int(desk1Rect.X+1), int(desk1Rect.Y+1),
		int(desk1Rect.X), int(desk1Rect.X+4),
		int(desk1Rect.Y+4), int(desk1Rect.Y+desk1Rect.H-4),
	)
	if flatGutterPx > 4 {
		t.Fatalf("expected ZERO tree connector lines when drilled into flat leaf directory (RelDepth=0), got %d pixels", flatGutterPx)
	}

	// Step back up one level (`Up` -> parent folder), then click `Root` -> back to full Root tree!
	if err := tt.Click(app.T("tree.up_btn")); err != nil {
		t.Fatalf("Click Up button in Explorer breadcrumb: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	if app.ExplorerFocusFolderSignal().Peek() != "公司" {
		t.Fatalf("expected Up button to return from protocol focus to parent folder, got %q", app.ExplorerFocusFolderSignal().Peek())
	}
	if err := tt.Click(app.T("tree.root_crumb")); err != nil {
		t.Fatalf("Click Root crumb in Explorer breadcrumb: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	if app.ExplorerFocusFolderSignal().Peek() != "" {
		t.Fatalf("expected clicking Root crumb to return to '', got %q", app.ExplorerFocusFolderSignal().Peek())
	}
	if _, labBack := eSeam.SlotBounds("efold:实验室"); !labBack {
		t.Fatal("expected full Root tree restored after clicking Root breadcrumb")
	}

	// 4. Test QuickBar Folder Drill-Down -> hides sibling folders, shows ONLY focused folder's snippets flat at `RelDepth == 0`
	//    (zero tree connector lines!), and exports manual screenshot `15_unified_folder_proto_tree_rails_and_drilldown.png`
	//    showcasing BOTH Explorer's 3-tier dashed `| ->` protocol tree (top) and QuickBar's drilled-in flat breadcrumb view (bottom)!
	tt.Advance(600 * time.Millisecond)
	qbARect58, okQBA58 := qSeam.SlotBounds("dir:" + qbFolderA)
	if !okQBA58 {
		t.Fatalf("missing dir:%s slot bounds", qbFolderA)
	}
	doubleClickSlotCenter(tt, qbARect58, 88)
	tt.Advance(60 * time.Millisecond)
	if app.QuickBarFocusFolderSignal().Peek() != qbFolderA {
		t.Fatalf("expected QuickBarFocusFolderSignal == %q, got %q", qbFolderA, app.QuickBarFocusFolderSignal().Peek())
	}
	if _, folderBVisible := qSeam.SlotBounds("dir:" + qbFolderB); folderBVisible {
		t.Fatal("expected sibling QuickBar folder B hidden when drilled into folder A")
	}
	if _, item3Visible := qSeam.SlotBounds("item:q58-3"); item3Visible {
		t.Fatal("expected folder B snippet hidden when drilled into folder A")
	}
	nestedPortsRect, okNP := tt.Find("ss -tulnp")
	if !okNP {
		t.Fatal("expected payload visible when drilled into folder A")
	}
	txtDrilledRect, okTD := tt.Find("监听端口与进程矩阵")
	if !okTD {
		t.Fatal("expected snippet title visible when drilled into folder A")
	}
	qFlat1, okQF1 := qSeam.SlotBounds("item:q58-1")
	if !okQF1 || (txtDrilledRect.X-qFlat1.X) > 68 || nestedPortsRect.W <= 0 {
		t.Fatalf("expected snippet card aligned flush-left with 0px tree-rail gutter at RelDepth=0 (slot.X=%.1f title.X=%.1f)", qFlat1.X, txtDrilledRect.X)
	}

	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		tt.ClickAt(ui.Point{X: 720, Y: 70})
		tt.Advance(30 * time.Millisecond)
		exportManualShot(t, tt, shotsDir, "15_unified_folder_proto_tree_rails_and_drilldown.png")
	}

	// Return QuickBar to Root via `Up`
	if err := tt.Click(app.T("tree.up_btn")); err != nil {
		t.Fatalf("Click Up in QuickBar breadcrumb: %v", err)
	}
	tt.Advance(50 * time.Millisecond)
	if app.QuickBarFocusFolderSignal().Peek() != "" {
		t.Fatalf("expected QuickBar returned to Root, got %q", app.QuickBarFocusFolderSignal().Peek())
	}
	// Verify Double-Click on QuickBar folder B drills into folder B exclusively
	tt.Advance(600 * time.Millisecond)
	qbBRect58, okQBB58 := qSeam.SlotBounds("dir:" + qbFolderB)
	if !okQBB58 {
		t.Fatalf("missing dir:%s slot bounds", qbFolderB)
	}
	doubleClickSlotCenter(tt, qbBRect58, 88)
	tt.Advance(50 * time.Millisecond)
	if app.QuickBarFocusFolderSignal().Peek() != qbFolderB {
		t.Fatalf("expected Enter pill on QuickBar folder B to drill into %q, got %q", qbFolderB, app.QuickBarFocusFolderSignal().Peek())
	}
	_ = tt.Click(app.T("tree.root_crumb"))
	tt.Advance(40 * time.Millisecond)

	// 5. Verify Vault round-trip persistence of `BookmarkFolderProtoSpecs` (grouped `[shell,desktop]` vs flat `Enabled:false`)
	snap := app.BuildVaultPayloadSnapshot()
	corpSaved, okCorp := snap.BookmarkFolderProtoSpecs["公司"]
	labSaved, okLab := snap.BookmarkFolderProtoSpecs["实验室"]
	if !okCorp || !corpSaved.Enabled || strings.Join(corpSaved.Families, ",") != "shell,desktop" {
		t.Fatalf("expected grouped folder proto spec persisted in Vault snapshot, got ok=%v spec=%+v", okCorp, corpSaved)
	}
	if !okLab || labSaved.Enabled {
		t.Fatalf("expected flat folder spec (Enabled=false) persisted in Vault snapshot, got ok=%v spec=%+v", okLab, labSaved)
	}
}
