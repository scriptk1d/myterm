/**
 * @file phase57_v151_seam_drag_drop_explorer_quickbar_test.go
 * @brief Live MyGo GPU harness end-to-end pointer-drag tests verifying zero-gap (`0.0 px` dead zone)
 *        inter-item seam drag-and-drop (`1 - 2`), live `DrawOver` + `Element.Repaint()` seam insertion bar
 *        pixel rendering, folder seam reordering, sort-freeze, and pinned-tier adjacency across both
 *        Explorer (`PanelExplorer`) and QuickBar (`PanelQuickBar`).
 * @ingroup workbench
 */
package workbench

import (
	"image"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

// countSeamDiffPixels counts pixels in horizontal band `[minY..maxY]` across `[minX..maxX]` that differ
// significantly (`L1 >= 65`) from the baseline pre-drag image at the exact same coordinates.
func countSeamDiffPixels(before, during *image.RGBA, minX, maxX, minY, maxY int) int {
	if before == nil || during == nil {
		return 0
	}
	b := during.Bounds()
	if minX < b.Min.X {
		minX = b.Min.X
	}
	if maxX > b.Max.X {
		maxX = b.Max.X
	}
	if minY < b.Min.Y {
		minY = b.Min.Y
	}
	if maxY > b.Max.Y {
		maxY = b.Max.Y
	}
	diff := 0
	for y := minY; y < maxY; y++ {
		for x := minX; x < maxX; x++ {
			c0 := before.RGBAAt(x, y)
			c1 := during.RGBAAt(x, y)
			dr := int(c1.R) - int(c0.R)
			if dr < 0 {
				dr = -dr
			}
			dg := int(c1.G) - int(c0.G)
			if dg < 0 {
				dg = -dg
			}
			db := int(c1.B) - int(c0.B)
			if db < 0 {
				db = -db
			}
			if dr+dg+db >= 65 {
				diff++
			}
		}
	}
	return diff
}

func bookmarkIDsInFolder(app *AppState, folder string) []string {
	norm := NormalizeFolderPath(folder)
	var ids []string
	for _, b := range app.Bookmarks.Peek() {
		if NormalizeFolderPath(b.Folder) == norm {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

func ungroupedDesktopBookmarkIDs(app *AppState) []string {
	var ids []string
	for _, b := range app.Bookmarks.Peek() {
		if NormalizeFolderPath(b.Folder) == "" && FamilyForURI(b.URI) == FamilyDesktop {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

func visibleSnippetIDsInFolder(app *AppState, folder string) []string {
	norm := NormalizeFolderPath(folder)
	mode := "custom"
	if app.SnippetSortMode != nil {
		mode = app.SnippetSortMode.Peek()
	}
	var list []vault.QuickCommand
	for _, qc := range app.QuickCommands.Peek() {
		if NormalizeFolderPath(qc.Folder) == norm {
			list = append(list, qc)
		}
	}
	app.SortQuickCommandsInPlace(list, mode)
	ids := make([]string, 0, len(list))
	for _, qc := range list {
		ids = append(ids, qc.ID)
	}
	return ids
}

func TestPhase57ExplorerZeroGapSeamDragAndDropItemsAndFolders(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.LeftSidebarWidth.Set(320)
	// Give Explorer the full left dock height so all folders AND ungrouped items are visible in viewport without scrolling
	app.MovePanelToZone(PanelQuickBar, ZoneRightBottom)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.RevealPanel(PanelExplorer)

	// Seed 3 connection folders [F1, F2, F3], 3 mixed-protocol items [1, 2, 3] inside F1,
	// and 3 ungrouped Desktop connections [U1, U2, U3] to verify both folder and ungrouped seams.
	app.BookmarkFolders.Set([]string{"01-核心机房", "02-边缘网关", "03-备份集群"})
	app.SetExplorerFolderProtoSpec("01-核心机房", vault.ExplorerFolderProtoSpec{Enabled: false})
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-1", Name: "1 · 核心主控 SSH", URI: "ssh://root@10.10.1.1:22", Folder: "01-核心机房", DefaultMode: ViewModeVT},
		{ID: "bm-2", Name: "2 · 生产桌面 MyDesk", URI: "mydesk://:Pass123@10.10.1.2:21119", Folder: "01-核心机房", DefaultMode: ViewModeDesktop},
		{ID: "bm-3", Name: "3 · Windows 运维跳板", URI: "rdp://admin@10.10.1.3:3389", Folder: "01-核心机房", DefaultMode: ViewModeDesktop},
		{ID: "ubm-1", Name: "U1 · MyDesk 节点一", URI: "mydesk://172.21.5.101:21119", Folder: "", DefaultMode: ViewModeDesktop},
		{ID: "ubm-2", Name: "U2 · RDP 节点二", URI: "rdp://zhb@172.21.5.102:3389", Folder: "", DefaultMode: ViewModeDesktop},
		{ID: "ubm-3", Name: "U3 · VNC 节点三", URI: "vnc://172.21.5.103:5900", Folder: "", DefaultMode: ViewModeDesktop},
	})
	tt.Advance(60 * time.Millisecond)

	seam := app.ExplorerSeamTracker()

	// 1. Verify zero-pixel dead gap (`slot2.Y == slot1.Y + slot1.H` and `slot3.Y == slot2.Y + slot2.H`)
	b1, ok1 := seam.SlotBounds("ebm:bm-1")
	b2, ok2 := seam.SlotBounds("ebm:bm-2")
	b3, ok3 := seam.SlotBounds("ebm:bm-3")
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("expected all 3 Explorer item seam slots laid out, got ok=%v/%v/%v (%v, %v, %v)", ok1, ok2, ok3, b1, b2, b3)
	}
	if gap12 := math.Abs(float64((b1.Y + b1.H) - b2.Y)); gap12 > 0.5 {
		t.Fatalf("expected 0.0px dead seam between Explorer items 1 and 2, got gap=%.2f (b1=%v b2=%v)", gap12, b1, b2)
	}
	if gap23 := math.Abs(float64((b2.Y + b2.H) - b3.Y)); gap23 > 0.5 {
		t.Fatalf("expected 0.0px dead seam between Explorer items 2 and 3, got gap=%.2f (b2=%v b3=%v)", gap23, b2, b3)
	}

	baselineImg := tt.Image()

	// 2. Drag item 3 (`bm-3`) directly onto the exact visual seam line between item 1 and item 2 (`b1.Y + b1.H - 0.8`)
	start3 := ui.Point{X: b3.X + b3.W*0.42, Y: b3.Y + b3.H*0.5}
	seam12 := ui.Point{X: b1.X + b1.W*0.42, Y: b1.Y + b1.H - 0.8}

	tt.Press(start3, 0)
	tt.MoveTo(ui.Point{X: start3.X, Y: start3.Y - 8}) // exceed 4px dragStart threshold
	tt.MoveTo(seam12)
	tt.Frame()

	activeKey, pl, _, dragKey := seam.Snapshot()
	if dragKey != "ebm:bm-3" {
		t.Fatalf("expected draggingKey='ebm:bm-3', got %q", dragKey)
	}
	if !(activeKey == "ebm:bm-1" && pl == SeamPlacementAfter) && !(activeKey == "ebm:bm-2" && pl == SeamPlacementBefore) {
		t.Fatalf("expected seam hover between item 1 and 2 (bm-1/after or bm-2/before), got key=%q pl=%q", activeKey, pl)
	}

	// Verify real GPU pixels of the `1 - 2` seam insertion bar are painted in `tt.Image()` right inside `[seamY-4..seamY+4]`!
	midDragImg := tt.Image()
	seamYInt := int(b1.Y + b1.H)
	paintedDiff := countSeamDiffPixels(baselineImg, midDragImg, int(b1.X+8), int(b1.X+b1.W-8), seamYInt-4, seamYInt+5)
	if paintedDiff < 60 {
		t.Fatalf("expected crisp glowing seam insertion bar painted between Explorer rows 1 and 2, got only %d changed pixels", paintedDiff)
	}

	// Release right in the seam -> order MUST become `[bm-1, bm-3, bm-2]`!
	tt.Release(seam12)
	tt.Advance(40 * time.Millisecond)

	if got := strings.Join(bookmarkIDsInFolder(app, "01-核心机房"), ","); got != "bm-1,bm-3,bm-2" {
		t.Fatalf("expected dragging 3 into seam between 1 and 2 to produce [bm-1,bm-3,bm-2], got [%s]", got)
	}
	if ak, apl, _, dk := seam.Snapshot(); ak != "" || apl != SeamPlacementNone || dk != "" {
		t.Fatalf("expected seam tracker cleared after drop, got key=%q pl=%q drag=%q", ak, apl, dk)
	}

	// 3. Drag `bm-2` onto upper half of `bm-1` -> `[bm-2, bm-1, bm-3]`!
	b1New, _ := seam.SlotBounds("ebm:bm-1")
	b2New, _ := seam.SlotBounds("ebm:bm-2")
	tt.Drag(
		ui.Point{X: b2New.X + b2New.W*0.4, Y: b2New.Y + b2New.H*0.5},
		ui.Point{X: b1New.X + b1New.W*0.4, Y: b1New.Y + 1.2},
	)
	tt.Advance(40 * time.Millisecond)
	if got := strings.Join(bookmarkIDsInFolder(app, "01-核心机房"), ","); got != "bm-2,bm-1,bm-3" {
		t.Fatalf("expected dragging onto top seam of first item to produce [bm-2,bm-1,bm-3], got [%s]", got)
	}

	// 4. Test Ungrouped category seam drag (`[ubm-1, ubm-2, ubm-3]` -> drag `ubm-3` onto top seam `ubm-2.Y + 0.8` -> `[ubm-1, ubm-3, ubm-2]`)
	ub2, okU2 := seam.SlotBounds("ebm:ubm-2")
	ub3, okU3 := seam.SlotBounds("ebm:ubm-3")
	if !okU2 || !okU3 {
		t.Fatalf("expected ungrouped desktop bookmark slots laid out, got %v / %v", okU2, okU3)
	}
	tt.Drag(
		ui.Point{X: ub3.X + ub3.W*0.4, Y: ub3.Y + ub3.H*0.5},
		ui.Point{X: ub2.X + ub2.W*0.4, Y: ub2.Y + 0.8},
	)
	tt.Advance(40 * time.Millisecond)
	if got := strings.Join(ungroupedDesktopBookmarkIDs(app), ","); got != "ubm-1,ubm-3,ubm-2" {
		t.Fatalf("expected ungrouped seam drag 3 -> between 1 & 2 to produce [ubm-1,ubm-3,ubm-2], got [%s]", got)
	}

	// 5. Test Connection Folder seam drag ([F1, F2, F3] -> drag F3 into top 15% seam of F2 -> [F1, F3, F2] without A-Z snapback!)
	f2, okF2 := seam.SlotBounds("efold:02-边缘网关")
	f3, okF3 := seam.SlotBounds("efold:03-备份集群")
	if !okF2 || !okF3 {
		t.Fatalf("expected connection folder slots laid out, got %v / %v", okF2, okF3)
	}
	tt.Drag(
		ui.Point{X: f3.X + f3.W*0.35, Y: f3.Y + f3.H*0.5},
		ui.Point{X: f2.X + f2.W*0.35, Y: f2.Y + 2.0},
	)
	tt.Advance(40 * time.Millisecond)
	if got := strings.Join(app.AllBookmarkFoldersPeek(), ","); got != "01-核心机房,03-备份集群,02-边缘网关" {
		t.Fatalf("expected Explorer folder seam drag F3 -> between F1 & F2 to persist custom order [01-核心机房,03-备份集群,02-边缘网关], got [%s]", got)
	}
}

func TestPhase57QuickBarZeroGapSeamDragAndDropAndLiveScreenshot(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.LeftSidebarWidth.Set(332)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)

	// Populate realistic Explorer items on top + QuickBar folders & 3 snippets `[1, 2, 3]` on bottom
	app.BookmarkFolders.Set([]string{"生产核心集群", "边缘测控节点"})
	app.SetExplorerFolderProtoSpec("生产核心集群", vault.ExplorerFolderProtoSpec{Enabled: false})
	app.Bookmarks.Set([]Bookmark{
		{ID: "eb1", Name: "1 · 生产网关 SSH", URI: "ssh://ops@10.20.1.10:22", Folder: "生产核心集群", DefaultMode: ViewModeVT},
		{ID: "eb2", Name: "2 · 图形工作站 MyDesk", URI: "mydesk://:SecPass9@10.20.1.18:21119", Folder: "生产核心集群", DefaultMode: ViewModeDesktop},
		{ID: "eb3", Name: "3 · Windows 控台 RDP", URI: "rdp://Administrator@10.20.1.25:3389", Folder: "生产核心集群", DefaultMode: ViewModeDesktop},
	})

	folderA := "01 · Linux 常用排障"
	folderB := "02 · 网络与端口诊断"
	folderC := "03 · 容器与服务巡检"
	app.SnippetFolders.Set([]string{folderA, folderB, folderC})
	if app.SnippetFilter != nil {
		app.SnippetFilter.Set("")
	}
	if app.SnippetSortMode != nil {
		// Start in non-custom sort mode (`name_asc`) to prove seam drop freezes visible order without scrambling!
		app.SnippetSortMode.Set("name_asc")
	}
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "qc-1", Label: "1 · 查看监听端口与进程", Trigger: "/ports", Payload: "ss -tulnp", Folder: folderA},
		{ID: "qc-2", Label: "2 · 实时系统负载与内存", Trigger: "/top", Payload: "htop -d 10", Folder: folderA},
		{ID: "qc-3", Label: "3 · 磁盘分区与 Inode 占用", Trigger: "/disk", Payload: "df -hT && df -i", Folder: folderA},
		{ID: "qc-b1", Label: "路由表与网卡地址快照", Trigger: "/ip", Payload: "ip -br addr && ip route", Folder: folderB},
		{ID: "qc-c1", Label: "容器运行态与健康检查", Trigger: "/ps", Payload: "docker ps --format 'table {{.Names}}\\t{{.Status}}'", Folder: folderC},
	})
	tt.Advance(80 * time.Millisecond)

	qSeam := app.QuickBarSeamTracker()

	// Ensure folderA is expanded (if auto-collapsed, click it once to expand)
	s1, ok1 := qSeam.SlotBounds("item:qc-1")
	if !ok1 {
		if err := tt.Click(folderA); err != nil {
			t.Fatalf("Click folderA to expand: %v", err)
		}
		tt.Advance(60 * time.Millisecond)
		s1, ok1 = qSeam.SlotBounds("item:qc-1")
	}
	s2, ok2 := qSeam.SlotBounds("item:qc-2")
	s3, ok3 := qSeam.SlotBounds("item:qc-3")
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("expected QuickBar snippet slots 1, 2, 3 laid out, got %v/%v/%v", ok1, ok2, ok3)
	}

	// 1. Prove `0.0 px` dead gap between QuickBar cards 1, 2, 3 (previously `s.Gap(3)` + outer `Column.OnDrop` ejected to Root!)
	if gap12 := math.Abs(float64((s1.Y + s1.H) - s2.Y)); gap12 > 0.5 {
		t.Fatalf("expected 0.0px dead seam between QuickBar items 1 and 2, got gap=%.2f (s1=%v s2=%v)", gap12, s1, s2)
	}
	if gap23 := math.Abs(float64((s2.Y + s2.H) - s3.Y)); gap23 > 0.5 {
		t.Fatalf("expected 0.0px dead seam between QuickBar items 2 and 3, got gap=%.2f (s2=%v s3=%v)", gap23, s2, s3)
	}

	baseImg := tt.Image()

	// 2. Press on QuickBar item 3 (`qc-3`) and drag directly onto the exact pixel boundary `s2.Y + 0.6` (the old dead seam!)
	fromPt := ui.Point{X: s3.X + s3.W*0.38, Y: s3.Y + s3.H*0.5}
	seamPt := ui.Point{X: s2.X + s2.W*0.38, Y: s2.Y + 0.6}

	tt.Press(fromPt, 0)
	tt.MoveTo(ui.Point{X: fromPt.X, Y: fromPt.Y - 9})
	tt.MoveTo(seamPt)
	tt.Frame()

	activeKey, pl, _, dragKey := qSeam.Snapshot()
	if dragKey != "item:qc-3" {
		t.Fatalf("expected QuickBar draggingKey='item:qc-3', got %q", dragKey)
	}
	if activeKey != "item:qc-2" || pl != SeamPlacementBefore {
		t.Fatalf("expected QuickBar seam hover ('item:qc-2', 'before'), got (%q, %q)", activeKey, pl)
	}

	// Verify the glowing `1 - 2` seam bar pixels are actually painted unobstructed on screen in `tt.Image()`!
	midImg := tt.Image()
	seamY := int(s2.Y)
	diffPx := countSeamDiffPixels(baseImg, midImg, int(s2.X+12), int(s2.X+s2.W-10), seamY-4, seamY+5)
	if diffPx < 80 {
		t.Fatalf("expected glowing seam insertion bar painted unobstructed between QuickBar items 1 and 2, got only %d diff pixels", diffPx)
	}

	// Export live mid-drag manual screenshot `14_seam_drag_drop_explorer_and_quickbar.png` when MYTERM_MANUAL_SHOTS_DIR is set
	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		eSeam := app.ExplorerSeamTracker()
		eSeam.SetDragging("ebm:eb3", true)
		eSeam.Set("ebm:eb2", SeamPlacementBefore, 10)
		tt.Frame()
		exportManualShot(t, tt, shotsDir, "14_seam_drag_drop_explorer_and_quickbar.png")
		eSeam.SetDragging("ebm:eb3", false)
		eSeam.ClearAll()
		tt.Frame()
	}

	// 3. Release mouse right on the seam -> item 3 MUST NOT be ejected to Root (`""`), MUST stay in `folderA`, and order MUST be `[qc-1, qc-3, qc-2]`!
	tt.Release(seamPt)
	tt.Advance(50 * time.Millisecond)

	if app.SnippetSortMode.Peek() != "custom" {
		t.Fatalf("expected SnippetSortMode to freeze into 'custom' on seam drop, got %q", app.SnippetSortMode.Peek())
	}
	if rootIDs := visibleSnippetIDsInFolder(app, ""); len(rootIDs) != 0 {
		t.Fatalf("regression: seam drop ejected snippet out of folder into Root: %v", rootIDs)
	}
	if got := strings.Join(visibleSnippetIDsInFolder(app, folderA), ","); got != "qc-1,qc-3,qc-2" {
		t.Fatalf("expected QuickBar seam drop 3 -> between 1 & 2 to produce [qc-1,qc-3,qc-2], got [%s]", got)
	}

	// 4. Test Pinned-tier seam drop: pin `qc-1`, then drag `qc-2` onto the bottom half of `qc-1` (`SeamPlacementAfter`) ->
	// `qc-2` adopts `qc-1`'s pinned tier so it stays right in the seam `[qc-1, qc-2, qc-3]` instead of snapping below `qc-3`!
	app.TogglePinQuickCommand("qc-1")
	tt.Advance(50 * time.Millisecond)
	s1Pin, _ := qSeam.SlotBounds("item:qc-1")
	s2Cur, _ := qSeam.SlotBounds("item:qc-2")
	tt.Drag(
		ui.Point{X: s2Cur.X + s2Cur.W*0.45, Y: s2Cur.Y + s2Cur.H*0.5},
		ui.Point{X: s1Pin.X + s1Pin.W*0.45, Y: s1Pin.Y + s1Pin.H - 1.0},
	)
	tt.Advance(50 * time.Millisecond)
	if got := strings.Join(visibleSnippetIDsInFolder(app, folderA), ","); got != "qc-1,qc-2,qc-3" {
		t.Fatalf("expected dropping onto bottom seam of pinned item 1 to keep item right after 1 [qc-1,qc-2,qc-3], got [%s]", got)
	}

	// 5. Collapse `folderA` so all 3 folders `[folderA, folderB, folderC]` are simultaneously visible in the bottom dock,
	// then drag `folderC` (`dir:` + folderC) onto top 15% seam of `folderB` (`dir:` + folderB) -> `[folderA, folderC, folderB]`!
	if err := tt.Click(folderA); err != nil {
		t.Fatalf("Click folderA to collapse: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	fb, okFB := qSeam.SlotBounds("dir:" + folderB)
	fc, okFC := qSeam.SlotBounds("dir:" + folderC)
	if !okFB || !okFC {
		t.Fatalf("expected QuickBar folder slots B and C laid out, got %v / %v", okFB, okFC)
	}
	tt.Drag(
		ui.Point{X: fc.X + fc.W*0.35, Y: fc.Y + fc.H*0.5},
		ui.Point{X: fb.X + fb.W*0.35, Y: fb.Y + 2.0},
	)
	tt.Advance(50 * time.Millisecond)
	allQF := app.AllSnippetFoldersPeek()
	if got := strings.Join(allQF, "|"); got != folderA+"|"+folderC+"|"+folderB {
		t.Fatalf("expected QuickBar folder seam drag C -> between A & B to produce [%s|%s|%s], got [%s]", folderA, folderC, folderB, got)
	}
}
