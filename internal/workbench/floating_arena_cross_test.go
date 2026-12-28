// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/egoist/mygo/ui"
)

type staticPromptStream struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (s *staticPromptStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *staticPromptStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *staticPromptStream) Close() error {
	_ = s.w.Close()
	return s.r.Close()
}

func TestFloatingMainArenaSidebarReflowAndCoupledCrossResize(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_ARENA_SHOTS_DIR"))

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// Start with Left Sidebar open and Right Sidebar closed (matching user reference image_2883fb.jpg).
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(false)
	app.BottomDockOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	ax, ay, aw, ah := app.FloatingArenaMetricsPeek()
	if ax != 285 || ay != 58 || aw != 1155 || ah != 818 {
		t.Fatalf("unexpected initial Main View arena metrics with Left Sidebar open: origin=(%v,%v) size=(%v,%v)", ax, ay, aw, ah)
	}

	leftToggleLabel := app.TP("menu.left_dock") + " (Ctrl+Shift+B)"
	rightToggleLabel := app.TP("menu.right_dock") + " (Ctrl+Alt+B)"

	prompts := []string{
		"\x1b[36m#\x1b[0m \x1b[32mr00t\x1b[0m @ \x1b[32mwindows12\x1b[0m in \x1b[33m~\x1b[0m [10:25:14]\r\n\x1b[31m$\x1b[0m ",
		"\x1b[36m#\x1b[0m \x1b[32mr00t\x1b[0m @ \x1b[32mwindows12\x1b[0m in \x1b[33m~\x1b[0m [10:25:01]\r\n\x1b[31m$\x1b[0m ",
		"\x1b[36m#\x1b[0m \x1b[32mr00t\x1b[0m @ \x1b[32mwindows12\x1b[0m in \x1b[33m~\x1b[0m [10:24:56]\r\n\x1b[31m$\x1b[0m ",
		"\x1b[36m#\x1b[0m \x1b[32mr00t\x1b[0m @ \x1b[32mwindows12\x1b[0m in \x1b[33m~\x1b[0m [10:25:04]\r\n\x1b[31m$\x1b[0m ",
	}
	var streams []*staticPromptStream
	defer func() {
		for _, st := range streams {
			_ = st.Close()
		}
	}()

	var fts [4]*FloatingTabWindow
	var tabs [4]*TabSession
	for i := 0; i < 4; i++ {
		tab := app.newBlankTab("r00t@windows12:~", "ssh://r00t@windows12:22", "ssh://r00t@windows12:22", "#10b981", ViewModeVT)
		tab.Kind = TabKindSession
		pr, pw := io.Pipe()
		st := &staticPromptStream{r: pr, w: pw}
		streams = append(streams, st)
		gen := tab.connGen.Add(1)
		opts := app.buildTerminalOptionsForTab(tab, gen, nil, ""); opts.Conn = st; if term, err := terminal.New(opts); err == nil {
			tab.Term = term
			tab.StateText.Set("running")
			tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
			go func(w *io.PipeWriter, msg string) {
				_, _ = w.Write([]byte(msg))
			}(pw, prompts[i])
		}
		app.mountTab(tab)
		ft := app.FloatTab(tab.ID)
		if ft == nil {
			t.Fatalf("expected FloatTab for quadrant %d", i)
		}
		ft.X.Set(float32(80 + i*24))
		ft.Y.Set(float32(70 + i*20))
		ft.Width.Set(460)
		ft.Height.Set(300)
		tabs[i] = tab
		fts[i] = ft
	}
	time.Sleep(35 * time.Millisecond)
	tt.Advance(80 * time.Millisecond)

	// Scenario A: Drag the 4 floating tabs via real pointer drags into the 4 corners of the Main View arena
	// (Top-Left, Top-Right, Bottom-Left, Bottom-Right).
	targets := []struct {
		zone FloatingSnapZone
		endX float32
		endY float32
	}{
		{SnapTopLeft, ax + 6, ay + 12},
		{SnapTopRight, ax + aw - 6, ay + 12},
		{SnapBottomLeft, ax + 6, ay + ah - 12},
		{SnapBottomRight, ax + aw - 6, ay + ah - 12},
	}
	for i, tgt := range targets {
		ft := fts[i]
		app.BringFloatingTabToFront(tabs[i].ID)
		tt.Advance(20 * time.Millisecond)
		startPt := ui.Point{X: ax + ft.X.Peek() + 90, Y: ay + ft.Y.Peek() + 14}
		tt.Drag(startPt, ui.Point{X: tgt.endX, Y: tgt.endY})
		tt.Advance(40 * time.Millisecond)
		if ft.SnapZone != tgt.zone {
			t.Fatalf("quadrant %d: expected SnapZone %q, got %q", i, tgt.zone, ft.SnapZone)
		}
	}

	tl, tr, bl, br := fts[0], fts[1], fts[2], fts[3]

	// Verify 0px outer margin and crisp 1px inner vertical & horizontal seams inside the Main View arena.
	assertFourQuadrantSeams := func(stage string, expectW, expectH float32) {
		t.Helper()
		if tl.X.Peek() != 0 || tl.Y.Peek() != 0 {
			t.Fatalf("%s: expected TL at (0,0), got (%v,%v)", stage, tl.X.Peek(), tl.Y.Peek())
		}
		if bl.X.Peek() != 0 || tr.Y.Peek() != 0 {
			t.Fatalf("%s: expected BL.X=0 and TR.Y=0, got BL.X=%v TR.Y=%v", stage, bl.X.Peek(), tr.Y.Peek())
		}
		if absFloat32((tr.X.Peek()+tr.Width.Peek())-expectW) > 0.5 || absFloat32((br.X.Peek()+br.Width.Peek())-expectW) > 0.5 {
			t.Fatalf("%s: expected right tiles flush with arenaW=%v, got TR.right=%v BR.right=%v",
				stage, expectW, tr.X.Peek()+tr.Width.Peek(), br.X.Peek()+br.Width.Peek())
		}
		if absFloat32((bl.Y.Peek()+bl.Height.Peek())-expectH) > 0.5 || absFloat32((br.Y.Peek()+br.Height.Peek())-expectH) > 0.5 {
			t.Fatalf("%s: expected bottom tiles flush with arenaH=%v, got BL.bot=%v BR.bot=%v",
				stage, expectH, bl.Y.Peek()+bl.Height.Peek(), br.Y.Peek()+br.Height.Peek())
		}
		seamTopX := tr.X.Peek() - (tl.X.Peek() + tl.Width.Peek())
		seamBotX := br.X.Peek() - (bl.X.Peek() + bl.Width.Peek())
		seamLeftY := bl.Y.Peek() - (tl.Y.Peek() + tl.Height.Peek())
		seamRightY := br.Y.Peek() - (tr.Y.Peek() + tr.Height.Peek())
		if absFloat32(seamTopX-floatingSnapSeamGap) > 0.5 || absFloat32(seamBotX-floatingSnapSeamGap) > 0.5 {
			t.Fatalf("%s: expected 1px vertical seam, got top=%v bottom=%v", stage, seamTopX, seamBotX)
		}
		if absFloat32(seamLeftY-floatingSnapSeamGap) > 0.5 || absFloat32(seamRightY-floatingSnapSeamGap) > 0.5 {
			t.Fatalf("%s: expected 1px horizontal seam, got left=%v right=%v", stage, seamLeftY, seamRightY)
		}
	}
	assertFourQuadrantSeams("initial 4-quadrant snap (Left Sidebar open)", aw, ah)

	// Verify Main View Tab Strip sidebar toggle buttons sit above the floating arena (Y <= 58) and are unobstructed.
	leftBtnRect, ok := tt.Find(leftToggleLabel)
	if !ok || leftBtnRect.Y+leftBtnRect.H > ay {
		t.Fatalf("expected Left Sidebar toggle button in Tab Strip above floating arena (ay=%v), ok=%v rect=%+v", ay, ok, leftBtnRect)
	}
	rightBtnRect, ok := tt.Find(rightToggleLabel)
	if !ok || rightBtnRect.Y+rightBtnRect.H > ay {
		t.Fatalf("expected Right Sidebar toggle button in Tab Strip above floating arena (ay=%v), ok=%v rect=%+v", ay, ok, rightBtnRect)
	}

	if shotDir != "" {
		saveDisc30Shot(t, tt, shotDir, "01_four_quadrants_left_sidebar_open.png")
	}

	// Scenario B: Drag the dedicated 2D "+" Cross-Intersection diagonally by (+130, -85)
	// and verify ALL FOUR quadrant windows resize simultaneously in lockstep!
	crossRect, ok := tt.Find("Floating snap cross intersection")
	if !ok {
		t.Fatal("expected 'Floating snap cross intersection' handle mounted at 4-quadrant center")
	}
	blCloseRect, ok := tt.Find("Close floating tab " + tabs[2].ID)
	if !ok {
		t.Fatal("expected Bottom-Left Close button mounted")
	}
	if crossRect.X < blCloseRect.X+blCloseRect.W && crossRect.X+crossRect.W > blCloseRect.X &&
		crossRect.Y < blCloseRect.Y+blCloseRect.H && crossRect.Y+crossRect.H > blCloseRect.Y {
		t.Fatalf("cross intersection handle %+v must never overlap Bottom-Left Close button %+v", crossRect, blCloseRect)
	}

	origTLW, origTLH := tl.Width.Peek(), tl.Height.Peek()
	origTRW, origTRH := tr.Width.Peek(), tr.Height.Peek()
	origBLW, origBLH := bl.Width.Peek(), bl.Height.Peek()
	origBRW, origBRH := br.Width.Peek(), br.Height.Peek()

	cStart := ui.Point{X: crossRect.X + crossRect.W/2, Y: crossRect.Y + crossRect.H/2}
	tt.Drag(cStart, ui.Point{X: cStart.X + 130, Y: cStart.Y - 85})
	tt.Advance(50 * time.Millisecond)

	assertFourQuadrantSeams("after + cross diagonal drag (+130, -85)", aw, ah)
	if absFloat32((tl.Width.Peek()-origTLW)-130) > 1.5 || absFloat32((tl.Height.Peek()-origTLH)+85) > 1.5 {
		t.Fatalf("expected TL delta (+130,-85), got (%.1f, %.1f)", tl.Width.Peek()-origTLW, tl.Height.Peek()-origTLH)
	}
	if absFloat32((tr.Width.Peek()-origTRW)+130) > 1.5 || absFloat32((tr.Height.Peek()-origTRH)+85) > 1.5 {
		t.Fatalf("expected TR delta (-130,-85), got (%.1f, %.1f)", tr.Width.Peek()-origTRW, tr.Height.Peek()-origTRH)
	}
	if absFloat32((bl.Width.Peek()-origBLW)-130) > 1.5 || absFloat32((bl.Height.Peek()-origBLH)-85) > 1.5 {
		t.Fatalf("expected BL delta (+130,+85), got (%.1f, %.1f)", bl.Width.Peek()-origBLW, bl.Height.Peek()-origBLH)
	}
	if absFloat32((br.Width.Peek()-origBRW)+130) > 1.5 || absFloat32((br.Height.Peek()-origBRH)-85) > 1.5 {
		t.Fatalf("expected BR delta (-130,+85), got (%.1f, %.1f)", br.Width.Peek()-origBRW, br.Height.Peek()-origBRH)
	}

	if shotDir != "" {
		saveDisc30Shot(t, tt, shotDir, "02_four_quadrants_after_cross_drag.png")
	}

	// Also verify 1D shared inner vertical seam drag ("e" handle on TL) couples both Left (TL, BL) and Right (TR, BR) tiles!
	eRect, ok := tt.Find("Floating tab " + tabs[0].ID + " resize e")
	if !ok {
		t.Fatal("expected east resize handle on TL")
	}
	preW := tl.Width.Peek()
	eMid := ui.Point{X: eRect.X + eRect.W/2, Y: eRect.Y + eRect.H/2}
	tt.Drag(eMid, ui.Point{X: eMid.X - 50, Y: eMid.Y})
	tt.Advance(40 * time.Millisecond)
	assertFourQuadrantSeams("after TL east seam drag (-50)", aw, ah)
	if absFloat32((tl.Width.Peek()-preW)+50) > 1.5 || absFloat32(bl.Width.Peek()-tl.Width.Peek()) > 0.5 {
		t.Fatalf("expected both TL and BL to narrow by 50px together, got TL=%v BL=%v (pre=%v)", tl.Width.Peek(), bl.Width.Peek(), preW)
	}

	savedLeftRatio := tl.SnapRatioW
	savedTopRatio := tl.SnapRatioH

	// Scenario C: Click the real Left Sidebar toggle button in the Main View Tab Strip to close the Left Sidebar!
	if err := tt.Click(leftToggleLabel); err != nil {
		t.Fatalf("Click Left Sidebar toggle failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if app.LeftDockOpen.Peek() {
		t.Fatal("expected LeftDockOpen=false after clicking Left Sidebar toggle button")
	}
	ax, ay, aw, ah = app.FloatingArenaMetricsPeek()
	if ax != 0 || ay != 58 || aw != 1440 || ah != 818 {
		t.Fatalf("expected full-width Main View arena (0,58,1440,818) when both sidebars closed, got (%v,%v,%v,%v)", ax, ay, aw, ah)
	}
	assertFourQuadrantSeams("after closing Left Sidebar (full 1440px arena)", aw, ah)
	if absFloat32(tl.Width.Peek()-(aw-floatingSnapSeamGap)*savedLeftRatio) > 1.5 ||
		absFloat32(tl.Height.Peek()-(ah-floatingSnapSeamGap)*savedTopRatio) > 1.5 {
		t.Fatalf("expected custom + cross ratio (%v, %v) preserved across sidebar close, got TL=(%v,%v)",
			savedLeftRatio, savedTopRatio, tl.Width.Peek(), tl.Height.Peek())
	}

	if shotDir != "" {
		saveDisc30Shot(t, tt, shotDir, "03_four_quadrants_sidebars_closed_full_arena.png")
	}

	// Clean up the 4 tiled tabs before Scenario D (leaving welcome view visible behind the 3 floating panels).
	for i := 0; i < 4; i++ {
		_ = streams[i].Close()
		app.CloseTab(tabs[i].ID)
	}
	tt.Advance(50 * time.Millisecond)

	// Need an active session tab so PanelHost/PanelContainers are supported & visible in Scenario D!
	opsTab := app.newBlankTab("ops-node-01", "ssh://root@172.16.7.205:22", "ssh://root@172.16.7.205:22", "#3b82f6", ViewModeVT)
	opsTab.Kind = TabKindSession
	app.mountTab(opsTab)
	tt.Advance(40 * time.Millisecond)

	// Scenario D: Open BOTH Left Sidebar and Right Sidebar via real Tab Strip button clicks,
	// magnetically adsorb free-floating windows to the Left Sidebar edge and Right Sidebar edge
	// (plus an unpinned free-floating window in the center), then close BOTH sidebars and verify:
	//   1) Left-adsorbed window follows the closing Left Sidebar to X_win = 0 (zero stranded 285px gap)
	//   2) Right-adsorbed window follows the closing Right Sidebar to X_win = 1440 - W (zero stranded 297px gap)
	//   3) Center unpinned window remains visually stationary at its exact screen X_win coordinate!
	if err := tt.Click(leftToggleLabel); err != nil {
		t.Fatalf("re-open Left Sidebar failed: %v", err)
	}
	if err := tt.Click(rightToggleLabel); err != nil {
		t.Fatalf("open Right Sidebar failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	ax, ay, aw, ah = app.FloatingArenaMetricsPeek()
	if ax != 285 || aw != 858 {
		t.Fatalf("expected Main View arena (ax=285, aw=858) with both sidebars open, got ax=%v aw=%v", ax, aw)
	}

	winLeft := app.FloatPanel(PanelHost)
	winMid := app.FloatPanel(PanelTunnels)
	winRight := app.FloatPanel(PanelContainers)
	if winLeft == nil || winMid == nil || winRight == nil {
		t.Fatal("expected 3 floating panels")
	}
	for _, w := range []*FloatingWindow{winLeft, winMid, winRight} {
		w.Width.Set(255)
		w.Height.Set(290)
	}
	winLeft.X.Set(40)
	winLeft.Y.Set(48)
	winMid.X.Set(302)
	winMid.Y.Set(230)
	winMid.EdgePinMask = 0
	winRight.X.Set(520)
	winRight.Y.Set(48)
	tt.Advance(50 * time.Millisecond)

	// Drag winLeft title text (X+28, clear of right-aligned header buttons) near Left Sidebar boundary
	// (within 14px magnetic snap, cursor at X_local=36 outside 24px Aero-Snap band).
	tt.Drag(
		ui.Point{X: ax + winLeft.X.Peek() + 28, Y: ay + winLeft.Y.Peek() + 14},
		ui.Point{X: ax + 8 + 28, Y: ay + 48 + 14},
	)
	tt.Advance(40 * time.Millisecond)
	if winLeft.SnapZone != SnapNone || winLeft.X.Peek() != 0 || (winLeft.EdgePinMask&edgePinLeft) == 0 {
		t.Fatalf("expected winLeft adsorbed to Left Sidebar edge (X=0, edgePinLeft), got X=%v zone=%q mask=%d",
			winLeft.X.Peek(), winLeft.SnapZone, winLeft.EdgePinMask)
	}

	// Drag winRight title text (X+28) near Right Sidebar boundary (within 14px magnetic snap of aw-255=603, cursor well inside aw-24=834).
	tt.Drag(
		ui.Point{X: ax + winRight.X.Peek() + 28, Y: ay + winRight.Y.Peek() + 14},
		ui.Point{X: ax + (aw - 255 - 8) + 28, Y: ay + 48 + 14},
	)
	tt.Advance(40 * time.Millisecond)
	if winRight.SnapZone != SnapNone || winRight.X.Peek() != aw-255 || (winRight.EdgePinMask&edgePinRight) == 0 {
		t.Fatalf("expected winRight adsorbed to Right Sidebar edge (X=%v, edgePinRight), got X=%v zone=%q mask=%d",
			aw-255, winRight.X.Peek(), winRight.SnapZone, winRight.EdgePinMask)
	}

	midScreenXBefore := ax + winMid.X.Peek()

	if shotDir != "" {
		saveDisc30Shot(t, tt, shotDir, "04_adsorbed_windows_both_sidebars_open.png")
	}

	// Close BOTH Left Sidebar and Right Sidebar via real Tab Strip clicks!
	if err := tt.Click(leftToggleLabel); err != nil {
		t.Fatalf("close Left Sidebar failed: %v", err)
	}
	if err := tt.Click(rightToggleLabel); err != nil {
		t.Fatalf("close Right Sidebar failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	axAfter, _, awAfter, _ := app.FloatingArenaMetricsPeek()
	if axAfter != 0 || awAfter != 1440 {
		t.Fatalf("expected ax=0, aw=1440 after closing both sidebars, got ax=%v aw=%v", axAfter, awAfter)
	}

	if winLeft.X.Peek() != 0 {
		t.Fatalf("expected Left-Sidebar-adsorbed window to follow retracting sidebar to X=0, got X=%v", winLeft.X.Peek())
	}
	if winRight.X.Peek() != 1440-255 {
		t.Fatalf("expected Right-Sidebar-adsorbed window to follow retracting sidebar to X=%v, got X=%v", 1440-255, winRight.X.Peek())
	}
	midScreenXAfter := axAfter + winMid.X.Peek()
	if absFloat32(midScreenXAfter-midScreenXBefore) > 0.5 {
		t.Fatalf("expected unpinned middle window to stay stationary at screen X=%v when sidebars close, got %v",
			midScreenXBefore, midScreenXAfter)
	}

	if shotDir != "" {
		_ = os.MkdirAll(filepath.Clean(shotDir), 0o755)
		saveDisc30Shot(t, tt, shotDir, "05_adsorbed_windows_after_both_sidebars_closed.png")
	}
}
