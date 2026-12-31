// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	"myterm/pkg/pve"
)

func TestNothingUpstreamZeroMyGoImportsAndUI1ToUI6RealGUI(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_HCI_SHOT_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}
	_ = os.MkdirAll(shotDir, 0o755)

	// -------------------------------------------------------------------------
	// 0. Upstream Invariant: Zero direct github.com/egoist/mygo* imports in .go files
	// -------------------------------------------------------------------------
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repoRoot: %v", err)
	}
	fset := token.NewFileSet()
	var violations []string
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "dist" || name == "qa-artifacts" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if pErr != nil {
			return nil
		}
		for _, imp := range f.Imports {
			val := strings.Trim(imp.Path.Value, `"`)
			if val == "github.com/egoist/"+"mygo" || strings.HasPrefix(val, "github.com/egoist/"+"mygo/") {
				rel, _ := filepath.Rel(repoRoot, path)
				violations = append(violations, rel+" -> "+val)
			}
		}
		return nil
	})
	if len(violations) > 0 {
		t.Fatalf("expected 0 direct egoist/mygo imports across repository, found:\n%s", strings.Join(violations, "\n"))
	}

	goModBytes, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goModStr := string(goModBytes)
	if !strings.Contains(goModStr, "github.com/scriptk1d/nothing v0.9.") {
		t.Fatalf("expected github.com/scriptk1d/nothing v0.9.x in go.mod")
	}

	// Boot real headless GUI workbench
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 860)
	app.SetLanguage("zh-CN")
	tt.Advance(50 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 1. UI1: Multi-selection hidden-by-filter indicator & destructive delete guard
	// -------------------------------------------------------------------------
	app.FilerItems.Set([]FilerItem{
		{Name: "deploy.yaml", Path: "/srv/deploy.yaml", Size: 1024},
		{Name: "secrets.env", Path: "/srv/secrets.env", Size: 512},
		{Name: "nginx.conf", Path: "/srv/nginx.conf", Size: 2048},
	})
	app.SelectedFiles.Replace("/srv/deploy.yaml", "/srv/secrets.env")
	app.FilerFilter.Set("deploy")
	if hid := app.HiddenSelectedFilerCountPeek(); hid != 1 {
		t.Fatalf("expected 1 hidden selected filer item under filter 'deploy', got %d", hid)
	}
	// Attempting batch delete while a selected item is hidden by filter must be blocked (UI1).
	app.FilerPro.PendingDelete.Set(nil)
	app.RequestFilerDelete(nil)
	if len(app.FilerPro.PendingDelete.Peek()) != 0 {
		t.Fatalf("expected UI1 filter guard to block PendingDelete when selected items are hidden by filter")
	}
	// Clearing the filter allows delete request to proceed normally.
	app.FilerFilter.Set("")
	app.RequestFilerDelete(nil)
	if len(app.FilerPro.PendingDelete.Peek()) != 2 {
		t.Fatalf("expected 2 items in PendingDelete once filter cleared, got %d", len(app.FilerPro.PendingDelete.Peek()))
	}
	app.CancelFilerDelete()
	app.ClearFilerSelection()

	// -------------------------------------------------------------------------
	// 2. UI2: Consequence-Aware Danger Confirmation Modal (nothing/dialog)
	// -------------------------------------------------------------------------
	mockPVE := pve.NewMockServer()
	defer mockPVE.Close()
	pveTab := app.OpenPVEWorkbenchTab("pve://root@pam:secret@"+strings.TrimPrefix(mockPVE.Server.URL, "https://")+"?insecure=1", nil)
	pveSt := getPVEStudioForTab(pveTab)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if pveSt.Connected.Peek() && len(pveSt.Resources.Peek()) > 0 {
			break
		}
	}

	confirmedDestroy := false
	app.RequestConfirmDialog(ConfirmRequest{
		Title:            app.TP("pve.delete_guest") + " · 101 (win11-dev-box)",
		Message:          "确认永久销毁 QEMU 101 (win11-dev-box) 及其关联磁盘卷？",
		Impact:           app.TP("confirm.destroy_vm_impact"),
		Severity:         dialog.SeverityDanger,
		ConfirmLabel:     app.TP("pve.delete_guest"),
		RequireTypedText: "101",
		OnConfirm:        func() { confirmedDestroy = true },
	})
	if !app.ConfirmDialogOpenPeek() || confirmedDestroy {
		t.Fatalf("expected UI2 danger confirm modal open without immediate execution")
	}
	tt.Advance(60 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "01_ui2_danger_confirm_typed.png")
	// Dismiss modal via Escape/Cancel signal
	app.ensureConfirmHub().open.Set(false)
	tt.Advance(40 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 3. UI3: Sticky Danger/Actionable Toasts, Priority Eviction & Recent History (nothing/feedback)
	// -------------------------------------------------------------------------
	app.ClearToasts()
	app.ClearToastHistory()
	retryClicked := false
	app.ShowToastWithAction(ToastWarning, "SFTP 传输中断", "upload /var/www/release.tar.zst 连接超时 (已保留 68% 断点)", "重试传输", func() {
		retryClicked = true
	})
	app.ToastError("MyDesk", "中继鉴权失败 (127.0.0.1:21118)：请检查 Relay Token 配置")
	// Push 4 transient info toasts -> sticky actionable & danger toasts must survive priority eviction!
	for i := 0; i < 4; i++ {
		app.ToastInfo("SSH", "探针刷新完成 #"+string(rune('A'+i)))
	}
	activeToasts := app.ActiveToastsPeek()
	hasDanger, hasAction := false, false
	for _, item := range activeToasts {
		if item.Title == "MyDesk" {
			hasDanger = true
		}
		if item.Title == "SFTP 传输中断" {
			hasAction = true
		}
	}
	if !hasDanger || !hasAction {
		t.Fatalf("expected UI3 priority eviction to preserve sticky danger & actionable toasts, got %+v", activeToasts)
	}
	if len(app.RecentToastsPeek()) < 2 {
		t.Fatalf("expected >=2 items in RecentToastsPeek history, got %d", len(app.RecentToastsPeek()))
	}
	_ = retryClicked
	tt.Advance(60 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "02_ui3_feedback_toast_and_history.png")
	app.ClearToasts()

	// -------------------------------------------------------------------------
	// 4. UI5: Touch-gated validation & Unsaved editor tab close interception
	// -------------------------------------------------------------------------
	ft := NewFormTouchTracker()
	if got := ft.ShouldShowError("host", "主机地址不能为空"); got != "" {
		t.Fatalf("expected untouched field error to stay hidden before blur/submit, got %q", got)
	}
	ft.MarkTouched("host")
	if got := ft.ShouldShowError("host", "主机地址不能为空"); got == "" {
		t.Fatalf("expected touched field error to be surfaced after blur")
	}

	edPath := filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(edPath, []byte("worker_processes auto;\n"), 0o644); err != nil {
		t.Fatalf("write temp editor file: %v", err)
	}
	app.OpenFileInBuiltInEditor(FilerItem{Name: "nginx.conf", Path: edPath})
	var edTab *TabSession
	edDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(edDeadline) {
		tt.Advance(40 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindEditor && cur.EditorDirty != nil {
			edTab = cur
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if edTab == nil {
		t.Fatalf("expected TabKindEditor tab to open")
	}
	edTab.EditorDirty.Set(true)
	if !app.IsTabDirtyPeek(edTab) {
		t.Fatalf("expected modified editor tab to report IsTabDirtyPeek=true")
	}
	tt.Advance(40 * time.Millisecond)
	// User-initiated RequestCloseTab must intercept and open the Unsaved Changes dialog!
	if closed := app.RequestCloseTab(edTab.ID); closed {
		t.Fatalf("expected RequestCloseTab on dirty editor tab to intercept close")
	}
	if !app.ConfirmDialogOpenPeek() {
		t.Fatalf("expected Unsaved Changes confirmation dialog to open")
	}
	tt.Advance(60 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "03_ui5_unsaved_close_guard.png")
	app.ensureConfirmHub().open.Set(false)
	app.CloseTab(edTab.ID)

	// -------------------------------------------------------------------------
	// 5. UI6: Split-Pane Ratio Adjust, Equalize & Bounded Undo/Redo Stack
	// -------------------------------------------------------------------------
	t1 := app.OpenLocalShellTab("shell-left", "#10b981")
	t2 := app.SplitWorkspaceDirection(t1, SplitRight)
	if t2 == nil || !app.IsWorkspaceSplit() {
		t.Fatalf("expected workspace split to succeed")
	}
	if !app.AdjustActiveSplitRatio(15) {
		t.Fatalf("expected AdjustActiveSplitRatio(+15) to succeed")
	}
	if got := app.WorkspaceSplitPct.Peek(); got != 65 {
		t.Fatalf("expected split ratio 65, got %v", got)
	}
	if !app.EqualizeSplitRatios() || app.WorkspaceSplitPct.Peek() != 50 {
		t.Fatalf("expected EqualizeSplitRatios to restore 50%%, got %v", app.WorkspaceSplitPct.Peek())
	}
	if !app.UndoSplitLayout() || app.WorkspaceSplitPct.Peek() != 65 {
		t.Fatalf("expected first UndoSplitLayout to restore 65%%, got %v", app.WorkspaceSplitPct.Peek())
	}
	if !app.UndoSplitLayout() || app.WorkspaceSplitPct.Peek() != 50 {
		t.Fatalf("expected second UndoSplitLayout to restore 50%%, got %v", app.WorkspaceSplitPct.Peek())
	}
	if !app.RedoSplitLayout() || app.WorkspaceSplitPct.Peek() != 65 {
		t.Fatalf("expected RedoSplitLayout to re-apply 65%%, got %v", app.WorkspaceSplitPct.Peek())
	}
}
