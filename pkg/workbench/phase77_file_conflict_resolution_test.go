package workbench

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"myterm/pkg/xferqueue"
)

func waitForConflictModalOpen(t *testing.T, app *AppState, tt interface{ Advance(time.Duration) }) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if app.FileConflictUI.Open.Peek() {
			tt.Advance(25 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for FileConflictUI modal to open")
}

func waitForQueueIdle(t *testing.T, app *AppState, tt interface{ Advance(time.Duration) }) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		snaps := app.XferQueue.Snapshots()
		busy := false
		for _, sp := range snaps {
			if sp.State == xferqueue.StateQueued || sp.State == xferqueue.StateRunning {
				busy = true
				break
			}
			if sp.State == xferqueue.StateFailed {
				t.Fatalf("transfer task %s (%s) failed: %s", sp.ID, sp.FileName, sp.ErrorText)
			}
		}
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for transfer queue tasks to finish")
}

func TestPhase77FileTransferConflictOverwriteAndDualRenameEndToEnd(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")

	srcDir := t.TempDir()
	remoteDir := t.TempDir()
	localDlDir := t.TempDir()

	// Mount real disk-backed VFS as remote Filer target so O_APPEND vs O_TRUNC & Rename are tested faithfully.
	app.activeVFS = phase48DiskVFS{}
	app.FilerDir.Set(filepath.ToSlash(remoteDir))

	// Pre-populate existing file on target: deploy.tar.gz = "OLD_REMOTE_V1" (13 bytes)
	remoteOrig := filepath.Join(remoteDir, "deploy.tar.gz")
	if err := os.WriteFile(remoteOrig, []byte("OLD_REMOTE_V1"), 0o644); err != nil {
		t.Fatalf("seed remote file: %v", err)
	}

	// =========================================================================
	// 1. Upload Collision -> Rename Incoming New File ("重命名新文件") + Validation + 4-Locale Check
	// =========================================================================
	localV2 := filepath.Join(srcDir, "deploy.tar.gz")
	if err := os.WriteFile(localV2, []byte("NEW_LOCAL_V2_PAYLOAD"), 0o644); err != nil {
		t.Fatalf("write local v2: %v", err)
	}

	uploadDone1 := make(chan error, 1)
	go func() {
		_, err := app.EnqueueFilerUpload(localV2)
		uploadDone1 <- err
	}()

	waitForConflictModalOpen(t, app, tt)

	if !tt.HasText(app.T("conflict.title")) {
		t.Fatalf("expected conflict modal title %q on screen", app.T("conflict.title"))
	}
	// Compound extension (.tar.gz) must be preserved in default suggestion: "deploy (1).tar.gz"
	if got := app.FileConflictUI.RenameInput.Peek(); got != "deploy (1).tar.gz" {
		t.Fatalf("expected compound-extension smart suggestion 'deploy (1).tar.gz', got %q", got)
	}

	// Verify 4 locales render zero raw i18n keys while conflict modal is visible
	for _, lang := range []string{"zh-TW", "en", "ja", "zh-CN"} {
		app.SetLanguage(lang)
		tt.Advance(20 * time.Millisecond)
		if !tt.HasText(app.T("conflict.title")) || !tt.HasText(app.T("conflict.mode_rename_new")) || !tt.HasText(app.T("conflict.mode_rename_old")) {
			t.Fatalf("locale %s missing translated conflict modal labels", lang)
		}
	}

	// Validation check: entering the exact same conflicting name must reject with conflict.err_same_name
	app.FileConflictUI.RenameInput.Set("deploy.tar.gz")
	tt.Advance(15 * time.Millisecond)
	if err := tt.Click(app.T("conflict.btn_confirm_rename_new")); err != nil {
		t.Fatalf("click confirm rename new (invalid same name): %v", err)
	}
	tt.Advance(20 * time.Millisecond)
	if !app.FileConflictUI.Open.Peek() || app.FileConflictUI.ValidationErr.Peek() != app.T("conflict.err_same_name") {
		t.Fatalf("expected modal to stay open with err_same_name, open=%v err=%q", app.FileConflictUI.Open.Peek(), app.FileConflictUI.ValidationErr.Peek())
	}

	// Now specify custom new filename "deploy_v2_release.tar.gz" and confirm
	app.FileConflictUI.RenameInput.Set("deploy_v2_release.tar.gz")
	tt.Advance(15 * time.Millisecond)
	if err := tt.Click(app.T("conflict.btn_confirm_rename_new")); err != nil {
		t.Fatalf("click confirm rename new: %v", err)
	}
	if err := <-uploadDone1; err != nil {
		t.Fatalf("EnqueueFilerUpload (rename new) returned error: %v", err)
	}
	waitForQueueIdle(t, app, tt)

	if gotOrig, err := os.ReadFile(remoteOrig); err != nil || string(gotOrig) != "OLD_REMOTE_V1" {
		t.Fatalf("existing target file should remain untouched ('OLD_REMOTE_V1'), got %q (err=%v)", string(gotOrig), err)
	}
	if gotNew, err := os.ReadFile(filepath.Join(remoteDir, "deploy_v2_release.tar.gz")); err != nil || string(gotNew) != "NEW_LOCAL_V2_PAYLOAD" {
		t.Fatalf("renamed new file should hold 'NEW_LOCAL_V2_PAYLOAD', got %q (err=%v)", string(gotNew), err)
	}

	// =========================================================================
	// 2. Upload Collision -> Rename Existing Target File ("重命名目标旧文件")
	// =========================================================================
	if err := os.WriteFile(localV2, []byte("NEW_LOCAL_V3_FRESH_BUILD"), 0o644); err != nil {
		t.Fatalf("write local v3: %v", err)
	}
	uploadDone2 := make(chan error, 1)
	go func() {
		_, err := app.EnqueueFilerUpload(localV2)
		uploadDone2 <- err
	}()

	waitForConflictModalOpen(t, app, tt)

	// Click "重命名目标旧文件" pill -> verify suggestion switches to "deploy_old.tar.gz"
	if err := tt.Click(app.T("conflict.mode_rename_old")); err != nil {
		t.Fatalf("click mode_rename_old pill: %v", err)
	}
	tt.Advance(20 * time.Millisecond)
	if app.FileConflictUI.RenameMode.Peek() != ConflictRenameModeExisting {
		t.Fatalf("expected RenameMode == %q, got %q", ConflictRenameModeExisting, app.FileConflictUI.RenameMode.Peek())
	}
	if gotSugOld := app.FileConflictUI.RenameInput.Peek(); gotSugOld != "deploy_old.tar.gz" {
		t.Fatalf("expected old-file rename suggestion 'deploy_old.tar.gz', got %q", gotSugOld)
	}

	// Confirm renaming the existing old file on target to "deploy_old.tar.gz"
	if err := tt.Click(app.T("conflict.btn_confirm_rename_old")); err != nil {
		t.Fatalf("click confirm rename old: %v", err)
	}
	if err := <-uploadDone2; err != nil {
		t.Fatalf("EnqueueFilerUpload (rename existing) returned error: %v", err)
	}
	waitForQueueIdle(t, app, tt)

	if gotBackup, err := os.ReadFile(filepath.Join(remoteDir, "deploy_old.tar.gz")); err != nil || string(gotBackup) != "OLD_REMOTE_V1" {
		t.Fatalf("renamed old target file deploy_old.tar.gz must preserve 'OLD_REMOTE_V1', got %q (err=%v)", string(gotBackup), err)
	}
	if gotCurrent, err := os.ReadFile(remoteOrig); err != nil || string(gotCurrent) != "NEW_LOCAL_V3_FRESH_BUILD" {
		t.Fatalf("target deploy.tar.gz must now contain incoming 'NEW_LOCAL_V3_FRESH_BUILD', got %q (err=%v)", string(gotCurrent), err)
	}

	// =========================================================================
	// 3. Upload Collision -> Direct Overwrite ("直接覆盖") over smaller existing file (no corrupt resume!)
	// =========================================================================
	// Seed smaller existing target file (9 bytes) and upload larger incoming file (34 bytes)
	if err := os.WriteFile(remoteOrig, []byte("SMALL_OLD"), 0o644); err != nil {
		t.Fatalf("seed small remote file: %v", err)
	}
	const fullLargerOverwrite = "LARGE_OVERWRITE_WITHOUT_BAD_RESUME"
	if err := os.WriteFile(localV2, []byte(fullLargerOverwrite), 0o644); err != nil {
		t.Fatalf("write larger local overwrite: %v", err)
	}
	uploadDone3 := make(chan error, 1)
	go func() {
		_, err := app.EnqueueFilerUpload(localV2)
		uploadDone3 <- err
	}()

	waitForConflictModalOpen(t, app, tt)
	if err := tt.Click(app.T("conflict.btn_overwrite")); err != nil {
		t.Fatalf("click overwrite button: %v", err)
	}
	if err := <-uploadDone3; err != nil {
		t.Fatalf("EnqueueFilerUpload (overwrite) returned error: %v", err)
	}
	waitForQueueIdle(t, app, tt)

	if gotOverwritten, err := os.ReadFile(remoteOrig); err != nil || string(gotOverwritten) != fullLargerOverwrite {
		t.Fatalf("overwrite corrupted target bytes! expected %q, got %q (err=%v)", fullLargerOverwrite, string(gotOverwritten), err)
	}

	// =========================================================================
	// 4. Download Collision (Remote VFS -> Local FS) -> Rename Existing Local Old File
	// =========================================================================
	remoteNote := filepath.Join(remoteDir, "runbook.md")
	if err := os.WriteFile(remoteNote, []byte("REMOTE_LATEST_RUNBOOK"), 0o644); err != nil {
		t.Fatalf("write remote runbook: %v", err)
	}
	localNote := filepath.Join(localDlDir, "runbook.md")
	if err := os.WriteFile(localNote, []byte("LOCAL_LEGACY_RUNBOOK"), 0o644); err != nil {
		t.Fatalf("write local runbook: %v", err)
	}

	dlDone := make(chan error, 1)
	go func() {
		_, err := app.EnqueueFilerDownload(filepath.ToSlash(remoteNote), localNote)
		dlDone <- err
	}()

	waitForConflictModalOpen(t, app, tt)
	if err := tt.Click(app.T("conflict.mode_rename_old")); err != nil {
		t.Fatalf("click mode_rename_old on download: %v", err)
	}
	tt.Advance(20 * time.Millisecond)
	app.FileConflictUI.RenameInput.Set("runbook_legacy_bak.md")
	tt.Advance(15 * time.Millisecond)
	if err := tt.Click(app.T("conflict.btn_confirm_rename_old")); err != nil {
		t.Fatalf("click confirm rename old on download: %v", err)
	}
	if err := <-dlDone; err != nil {
		t.Fatalf("EnqueueFilerDownload returned error: %v", err)
	}
	waitForQueueIdle(t, app, tt)

	if gotBak, err := os.ReadFile(filepath.Join(localDlDir, "runbook_legacy_bak.md")); err != nil || string(gotBak) != "LOCAL_LEGACY_RUNBOOK" {
		t.Fatalf("expected local old backup 'LOCAL_LEGACY_RUNBOOK', got %q (err=%v)", string(gotBak), err)
	}
	if gotFresh, err := os.ReadFile(localNote); err != nil || string(gotFresh) != "REMOTE_LATEST_RUNBOOK" {
		t.Fatalf("expected downloaded local runbook.md 'REMOTE_LATEST_RUNBOOK', got %q (err=%v)", string(gotFresh), err)
	}

	// =========================================================================
	// 5. Multi-File Batch Upload with "Apply to remaining conflicts" (ApplyAll + Rename New)
	// =========================================================================
	batchSrc1 := filepath.Join(srcDir, "alpha.conf")
	batchSrc2 := filepath.Join(srcDir, "beta.conf")
	_ = os.WriteFile(batchSrc1, []byte("NEW_ALPHA"), 0o644)
	_ = os.WriteFile(batchSrc2, []byte("NEW_BETA"), 0o644)
	_ = os.WriteFile(filepath.Join(remoteDir, "alpha.conf"), []byte("OLD_ALPHA"), 0o644)
	_ = os.WriteFile(filepath.Join(remoteDir, "beta.conf"), []byte("OLD_BETA"), 0o644)

	batchDone := make(chan error, 1)
	go func() {
		_, err := app.BatchUploadLocalPaths([]string{batchSrc1, batchSrc2})
		batchDone <- err
	}()

	waitForConflictModalOpen(t, app, tt)
	if !app.FileConflictUI.ShowApplyAll.Peek() {
		t.Fatal("expected ShowApplyAll == true during multi-file batch transfer")
	}
	app.FileConflictUI.ApplyAll.Set(true)
	tt.Advance(15 * time.Millisecond)
	if err := tt.Click(app.T("conflict.btn_confirm_rename_new")); err != nil {
		t.Fatalf("click confirm rename new with ApplyAll: %v", err)
	}

	if err := <-batchDone; err != nil {
		t.Fatalf("BatchUploadLocalPaths returned error: %v", err)
	}
	waitForQueueIdle(t, app, tt)

	for _, tc := range []struct {
		rel  string
		want string
	}{
		{"alpha.conf", "OLD_ALPHA"},
		{"alpha (1).conf", "NEW_ALPHA"},
		{"beta.conf", "OLD_BETA"},
		{"beta (1).conf", "NEW_BETA"},
	} {
		got, err := os.ReadFile(filepath.Join(remoteDir, tc.rel))
		if err != nil || string(got) != tc.want {
			t.Fatalf("batch ApplyAll mismatch for %s: got %q (err=%v), want %q", tc.rel, string(got), err, tc.want)
		}
	}
}
