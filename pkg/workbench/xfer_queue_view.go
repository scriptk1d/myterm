/**
 * @file xfer_queue_view.go
 * @brief Multi-task concurrent SFTP/VFS transfer queue dialog, status-bar progress pill,
 *        recursive folder upload/download, and external local editor auto-upload integration.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/sysfallback"
	"myterm/pkg/xferqueue"
)

// TransferQueueUIState holds reactive UI signals for the Multi-Task Transfer Queue & External Editor Watcher modal.
type TransferQueueUIState struct {
	Open           *ui.Signal[bool]
	ActiveTab      *ui.Signal[string] // "tasks" or "watches"
	Tasks          *ui.Signal[[]xferqueue.TaskSnapshot]
	Watches        *ui.Signal[[]xferqueue.ExternalWatchSnapshot]
	SelectedTaskID *ui.Signal[string]
	SelectedWatch  *ui.Signal[string]

	seenMu        sync.Mutex
	completedSeen map[string]bool
}

// NewTransferQueueUIState initializes reactive signals for the transfer queue manager.
func NewTransferQueueUIState() *TransferQueueUIState {
	return &TransferQueueUIState{
		Open:           ui.NewSignal(false),
		ActiveTab:      ui.NewSignal("tasks"),
		Tasks:          ui.NewSignalFunc([]xferqueue.TaskSnapshot{}, nil),
		Watches:        ui.NewSignalFunc([]xferqueue.ExternalWatchSnapshot{}, nil),
		SelectedTaskID: ui.NewSignal(""),
		SelectedWatch:  ui.NewSignal(""),
		completedSeen:  make(map[string]bool),
	}
}

// OpenTransferQueueDialog opens the multi-task file transfer & external editor watcher modal.
func (a *AppState) OpenTransferQueueDialog(tabName string) {
	if a == nil || a.XferUI == nil {
		return
	}
	if tabName == "watches" || tabName == "tasks" {
		a.XferUI.ActiveTab.Set(tabName)
	}
	a.RefreshExternalWatchesSignal()
	a.XferUI.Open.Set(true)
}

// RefreshExternalWatchesSignal syncs active external-editor watchers from XferQueue into XferUI.Watches.
func (a *AppState) RefreshExternalWatchesSignal() {
	if a == nil || a.XferQueue == nil || a.XferUI == nil {
		return
	}
	a.XferUI.Watches.Set(a.XferQueue.WatchSnapshots())
}

func (a *AppState) onTransferQueueUpdate(snaps []xferqueue.TaskSnapshot) {
	if a == nil || a.XferUI == nil {
		return
	}
	var active *xferqueue.TaskSnapshot
	refreshFilerNeeded := false

	a.XferUI.seenMu.Lock()
	for i := range snaps {
		sp := &snaps[i]
		if (sp.State == xferqueue.StateRunning || sp.State == xferqueue.StateQueued) && active == nil {
			active = sp
		}
		if sp.State == xferqueue.StateCompleted && !a.XferUI.completedSeen[sp.ID] {
			a.XferUI.completedSeen[sp.ID] = true
			if sp.Direction == xferqueue.DirUpload {
				refreshFilerNeeded = true
			}
		}
	}
	a.XferUI.seenMu.Unlock()

	var bannerText string
	var pct int
	if active != nil {
		if active.TotalBytes > 0 {
			pct = int((active.DoneBytes * 100) / active.TotalBytes)
			if pct > 100 {
				pct = 100
			}
		}
		arrow := "↑"
		if active.Direction == xferqueue.DirDownload {
			arrow = "↓"
		}
		speed := ""
		if active.BytesPerSec > 0 {
			speed = " · " + formatByteCount(uint64(active.BytesPerSec)) + "/s"
		}
		bannerText = fmt.Sprintf("%s %s · %d%%%s", arrow, active.FileName, pct, speed)
	}

	if active != nil {
		arrow := "↑"
		if active.Direction == xferqueue.DirDownload {
			arrow = "↓"
		}
		a.UpdateLiveTransferProgress(arrow+" "+active.FileName, active.DoneBytes, active.TotalBytes, active.BytesPerSec)
	} else if len(snaps) > 0 {
		last := snaps[len(snaps)-1]
		if last.State == xferqueue.StateCompleted {
			a.CompleteLiveTransferProgress(last.FileName, last.TotalBytes, nil)
		} else if last.State == xferqueue.StateFailed {
			a.CompleteLiveTransferProgress(last.FileName, last.TotalBytes, fmt.Errorf("%s", last.ErrorText))
		}
	}

	a.PostUI(func() {
		a.XferUI.Tasks.Set(snaps)
		if active != nil {
			a.FilerTransferPct.Set(pct)
			a.FilerTransferText.Set(bannerText)
		} else if len(snaps) > 0 {
			last := snaps[len(snaps)-1]
			if last.State == xferqueue.StateCompleted {
				a.FilerTransferPct.Set(100)
				a.FilerTransferText.Set("[OK] " + last.FileName + " · 100%")
			}
		}
		if refreshFilerNeeded {
			a.RefreshFiler(a.FilerDir.Peek())
		}
	})
}

func (a *AppState) currentFilerTargetLabel() string {
	if a.activeVFS != nil {
		return strings.ToUpper(a.activeVFS.Protocol()) + ":" + CompactEndpoint(a.activeVFS.URI())
	}
	return "LOCAL"
}

// EnqueueFilerUpload enqueues a local file or recursive directory for upload into the current Filer directory
// with destination conflict resolution (Overwrite | Rename New | Rename Existing | Skip).
func (a *AppState) EnqueueFilerUpload(localPath string) ([]string, error) {
	return a.enqueueFilerUploadWithBatch(localPath, false, NewBatchConflictSession())
}

func (a *AppState) enqueueFilerUploadWithBatch(localPath string, isBatch bool, batch *BatchConflictSession) ([]string, error) {
	if a == nil || a.XferQueue == nil {
		return nil, fmt.Errorf("transfer queue unavailable")
	}
	destDir := a.FilerDir.Peek()
	vfs := a.activeVFS
	if vfs != nil && destDir == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if pwd, err := vfs.Pwd(ctx); err == nil && pwd != "" {
			destDir = pwd
		} else {
			destDir = "/"
		}
		cancel()
	}
	targetLabel := a.currentFilerTargetLabel()

	st, err := os.Stat(localPath)
	if err != nil {
		a.PostUI(func() { a.StatusBanner.Set("Upload queue error: " + err.Error()) })
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	var ids []string
	if !st.IsDir() {
		baseName := filepath.Base(localPath)
		res, cErr := a.ResolveTransferFileConflict(
			ctx, vfs, targetLabel, destDir, baseName,
			SourceFileMeta{Name: baseName, Size: st.Size(), ModTime: st.ModTime()},
			isBatch, batch,
		)
		if cErr != nil {
			if errors.Is(cErr, ErrTransferCancelledByUser) {
				a.PostUI(func() { a.StatusBanner.Set("Transfer cancelled.") })
				return nil, nil
			}
			a.PostUI(func() { a.StatusBanner.Set("Upload queue error: " + cErr.Error()) })
			return nil, cErr
		}
		if !res.Proceed {
			return nil, nil
		}
		id, qErr := a.XferQueue.EnqueueSingleFileUpload(vfs, targetLabel, localPath, res.FinalPath, !res.Overwrote)
		if qErr != nil {
			a.PostUI(func() { a.StatusBanner.Set("Upload queue error: " + qErr.Error()) })
			return nil, qErr
		}
		ids = append(ids, id)
	} else {
		baseDirName := filepath.Base(filepath.Clean(localPath))
		targetRoot := joinTargetFSPath(vfs != nil, destDir, baseDirName)
		isObjectStore := vfs != nil && strings.EqualFold(vfs.Protocol(), "s3")
		err = filepath.WalkDir(localPath, func(curPath string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, rErr := filepath.Rel(localPath, curPath)
			if rErr != nil {
				return rErr
			}
			relSlash := filepath.ToSlash(rel)
			if d.IsDir() {
				dirDst := targetRoot
				if relSlash != "." && relSlash != "" {
					dirDst = joinTargetFSPath(vfs != nil, targetRoot, relSlash)
				}
				if vfs != nil {
					needMkdir := !isObjectStore
					if isObjectStore {
						children, rdErr := os.ReadDir(curPath)
						needMkdir = rdErr == nil && len(children) == 0
					}
					if needMkdir {
						mkCtx, mkCancel := context.WithTimeout(ctx, 15*time.Second)
						mkErr := vfs.MkdirAll(mkCtx, dirDst, 0755)
						mkCancel()
						if mkErr != nil && isObjectStore {
							return mkErr
						}
					}
				} else {
					_ = os.MkdirAll(dirDst, 0755)
				}
				return nil
			}
			var fi os.FileInfo
			if d.Type()&os.ModeSymlink != 0 {
				stTarget, sErr := os.Stat(curPath)
				if sErr != nil || stTarget.IsDir() {
					return nil
				}
				fi = stTarget
			} else {
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				fi = info
			}
			parentRel := path.Dir(relSlash)
			parentDst := targetRoot
			if parentRel != "." && parentRel != "" && parentRel != "/" {
				parentDst = joinTargetFSPath(vfs != nil, targetRoot, parentRel)
			}
			fname := filepath.Base(curPath)
			res, cErr := a.ResolveTransferFileConflict(
				ctx, vfs, targetLabel, parentDst, fname,
				SourceFileMeta{Name: fname, Size: fi.Size(), ModTime: fi.ModTime()},
				true, batch,
			)
			if cErr != nil {
				return cErr
			}
			if !res.Proceed {
				return nil
			}
			id, qErr := a.XferQueue.EnqueueSingleFileUpload(vfs, targetLabel, curPath, res.FinalPath, !res.Overwrote)
			if qErr != nil {
				return qErr
			}
			ids = append(ids, id)
			return nil
		})
		if err != nil {
			if errors.Is(err, ErrTransferCancelledByUser) {
				a.PostUI(func() { a.StatusBanner.Set("Transfer cancelled.") })
				return ids, nil
			}
			a.PostUI(func() { a.StatusBanner.Set("Upload queue error: " + err.Error()) })
			return ids, err
		}
	}

	if len(ids) > 0 {
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("Queued %d upload task(s) -> %s", len(ids), destDir))
		})
	}
	return ids, nil
}

// EnqueueFilerDownload enqueues a remote file or recursive directory from the active Filer VFS into localDestPath
// with destination conflict resolution (Overwrite | Rename New | Rename Existing | Skip).
func (a *AppState) EnqueueFilerDownload(remotePath, localDestPath string) ([]string, error) {
	return a.enqueueFilerDownloadWithBatch(remotePath, localDestPath, false, NewBatchConflictSession())
}

func (a *AppState) enqueueFilerDownloadWithBatch(remotePath, localDestPath string, isBatch bool, batch *BatchConflictSession) ([]string, error) {
	if a == nil || a.XferQueue == nil {
		return nil, fmt.Errorf("transfer queue unavailable")
	}
	vfs := a.activeVFS
	if vfs == nil {
		// Local-to-local copy via queue with conflict resolution
		return a.enqueueLocalCopyWithBatch(remotePath, localDestPath, isBatch, batch)
	}
	targetLabel := a.currentFilerTargetLabel()

	stCtx, stCancel := context.WithTimeout(context.Background(), 20*time.Second)
	st, err := vfs.Stat(stCtx, remotePath)
	stCancel()
	if err != nil {
		a.PostUI(func() { a.StatusBanner.Set("Download queue error: " + err.Error()) })
		return nil, err
	}
	if strings.ContainsRune(localDestPath, 0) {
		return nil, sysfallback.ErrUnsafeFileName
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	var ids []string
	if !st.IsDir {
		base := filepath.Base(localDestPath)
		if _, sErr := sysfallback.SanitizeSingleFileName(base); sErr != nil {
			return nil, sErr
		}
		res, cErr := a.ResolveTransferFileConflict(
			ctx, nil, "LOCAL", filepath.Dir(localDestPath), base,
			SourceFileMeta{Name: base, Size: st.Size, ModTime: st.ModTime},
			isBatch, batch,
		)
		if cErr != nil {
			if errors.Is(cErr, ErrTransferCancelledByUser) {
				a.PostUI(func() { a.StatusBanner.Set("Transfer cancelled.") })
				return nil, nil
			}
			a.PostUI(func() { a.StatusBanner.Set("Download queue error: " + cErr.Error()) })
			return nil, cErr
		}
		if !res.Proceed {
			return nil, nil
		}
		id, qErr := a.XferQueue.EnqueueSingleFileDownload(vfs, targetLabel, remotePath, res.FinalPath, st.Size, !res.Overwrote)
		if qErr != nil {
			a.PostUI(func() { a.StatusBanner.Set("Download queue error: " + qErr.Error()) })
			return nil, qErr
		}
		ids = append(ids, id)
	} else {
		absRoot, aErr := filepath.Abs(localDestPath)
		if aErr != nil {
			return nil, aErr
		}
		if err := os.MkdirAll(absRoot, 0755); err != nil {
			return nil, err
		}
		var walkRemote func(rDir, relSub string, depth int) error
		walkRemote = func(rDir, relSub string, depth int) error {
			if depth > 16 {
				return nil
			}
			curLocalDir, cErr := sysfallback.ConfineLocalPathWithSymlinkCheck(absRoot, relSub, false)
			if cErr != nil {
				return cErr
			}
			if err := os.MkdirAll(curLocalDir, 0755); err != nil {
				return err
			}
			rdCtx, rdCancel := context.WithTimeout(ctx, 20*time.Second)
			entries, rdErr := vfs.ReadDir(rdCtx, rDir)
			rdCancel()
			if rdErr != nil {
				return rdErr
			}
			for _, ent := range entries {
				if ent.Name == "" || ent.Name == "." || ent.Name == ".." {
					continue
				}
				safeName, sErr := sysfallback.SanitizeSingleFileName(ent.Name)
				if sErr != nil {
					return fmt.Errorf("xferqueue: rejected untrusted remote entry %q: %w", ent.Name, sErr)
				}
				nextRel := safeName
				if relSub != "" {
					nextRel = relSub + "/" + safeName
				}
				lChild, confErr := sysfallback.ConfineLocalPathWithSymlinkCheck(absRoot, nextRel, false)
				if confErr != nil {
					return fmt.Errorf("xferqueue: rejected escaping destination for %q: %w", ent.Name, confErr)
				}
				rChild := path.Join(rDir, safeName)
				if ent.IsDir {
					if err := walkRemote(rChild, nextRel, depth+1); err != nil {
						return err
					}
					continue
				}
				res, resErr := a.ResolveTransferFileConflict(
					ctx, nil, "LOCAL", filepath.Dir(lChild), safeName,
					SourceFileMeta{Name: safeName, Size: ent.Size, ModTime: ent.ModTime},
					true, batch,
				)
				if resErr != nil {
					return resErr
				}
				if !res.Proceed {
					continue
				}
				id, qErr := a.XferQueue.EnqueueSingleFileDownload(vfs, targetLabel, rChild, res.FinalPath, ent.Size, !res.Overwrote)
				if qErr != nil {
					return qErr
				}
				ids = append(ids, id)
			}
			return nil
		}
		if err := walkRemote(remotePath, "", 0); err != nil {
			if errors.Is(err, ErrTransferCancelledByUser) {
				a.PostUI(func() { a.StatusBanner.Set("Transfer cancelled.") })
				return ids, nil
			}
			a.PostUI(func() { a.StatusBanner.Set("Download queue error: " + err.Error()) })
			return ids, err
		}
	}

	if len(ids) > 0 {
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("Queued %d download task(s) -> %s", len(ids), localDestPath))
		})
	}
	return ids, nil
}

func (a *AppState) enqueueLocalCopyWithBatch(srcLocalPath, dstLocalPath string, isBatch bool, batch *BatchConflictSession) ([]string, error) {
	st, err := os.Stat(srcLocalPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if !st.IsDir() {
		base := filepath.Base(dstLocalPath)
		res, cErr := a.ResolveTransferFileConflict(
			ctx, nil, "LOCAL", filepath.Dir(dstLocalPath), base,
			SourceFileMeta{Name: base, Size: st.Size(), ModTime: st.ModTime()},
			isBatch, batch,
		)
		if cErr != nil {
			if errors.Is(cErr, ErrTransferCancelledByUser) {
				return nil, nil
			}
			return nil, cErr
		}
		if !res.Proceed {
			return nil, nil
		}
		id, qErr := a.XferQueue.EnqueueSingleFileUpload(nil, "LOCAL", srcLocalPath, res.FinalPath, false)
		if qErr != nil {
			return nil, qErr
		}
		return []string{id}, nil
	}
	return a.XferQueue.EnqueueUpload(nil, "LOCAL", srcLocalPath, filepath.Dir(dstLocalPath), false)
}

// OpenRemoteFileInExternalEditor stages a remote VFS file into an isolated `0700` temporary directory,
// begins SHA-256 save-watcher auto-uploading, and launches the configured external editor (when a GUI window or editor cmd is active).
func (a *AppState) OpenRemoteFileInExternalEditor(item FilerItem) (string, error) {
	if a == nil || a.XferQueue == nil {
		return "", fmt.Errorf("transfer queue unavailable")
	}
	vfs := a.activeVFS
	if vfs == nil {
		return "", fmt.Errorf("external auto-sync requires an active remote VFS session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.Settings.ResolvedConnectTimeout())
	defer cancel()

	label := a.currentFilerTargetLabel()
	localTemp, err := a.XferQueue.StartExternalEdit(ctx, vfs, label, item.Path, func(remoteP string, bytesWritten int, syncErr error) {
		a.PostUI(func() {
			a.RefreshExternalWatchesSignal()
			if syncErr != nil {
				a.StatusBanner.Set("External edit sync failed (" + path.Base(remoteP) + "): " + syncErr.Error())
			} else {
				a.StatusBanner.Set(fmt.Sprintf("Auto-uploaded %s (%s)", remoteP, formatByteCount(uint64(bytesWritten))))
				a.RefreshFiler(a.FilerDir.Peek())
			}
		})
	})
	if err != nil {
		a.PostUI(func() { a.StatusBanner.Set("External edit failed: " + err.Error()) })
		return "", err
	}
	a.PostUI(func() {
		a.RefreshExternalWatchesSignal()
		a.StatusBanner.Set("Watching external edits for " + item.Name + " -> " + localTemp)
	})

	editorCmd := ""
	if a.Settings != nil && a.Settings.ExternalEditorCmd != nil {
		editorCmd = strings.TrimSpace(a.Settings.ExternalEditorCmd.Peek())
	}
	if strings.EqualFold(editorCmd, "none") {
		return localTemp, nil
	}
	if editorCmd != "" {
		fields, splitErr := splitExternalCommandArgs(editorCmd)
		if splitErr != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Invalid external editor command: " + splitErr.Error())
			})
			return localTemp, splitErr
		}
		if len(fields) > 0 {
			binPath, lpErr := exec.LookPath(fields[0])
			if lpErr != nil {
				a.PostUI(func() {
					a.StatusBanner.Set("External editor not found: " + lpErr.Error())
				})
				return localTemp, lpErr
			}
			safeTarget := filepath.Clean(localTemp)
			args := append([]string{}, fields[1:]...)
			if strings.HasPrefix(filepath.Base(safeTarget), "-") {
				args = append(args, "--")
			}
			args = append(args, safeTarget)
			cmd := exec.Command(binPath, args...)
			sysfallback.HideSubprocessWindow(cmd)
			if startErr := cmd.Start(); startErr != nil {
				a.PostUI(func() {
					a.StatusBanner.Set("Failed to launch external editor: " + startErr.Error())
				})
				return localTemp, startErr
			}
			a.SafeGo("external-editor-wait", func(_ context.Context) { _ = cmd.Wait() })
			return localTemp, nil
		}
	}
	// Only launch OS default file opener automatically when bound to a real desktop window (never block headless unit tests)
	if a.Window() != nil {
		launchOSDefaultFileOpener(localTemp)
	}
	return localTemp, nil
}

func splitExternalCommandArgs(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune
	for i := 0; i < len(raw); i++ {
		ch := rune(raw[i])
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if ch == '\\' && quote == '"' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\\') {
				i++
				cur.WriteByte(raw[i])
				continue
			}
			cur.WriteByte(raw[i])
			continue
		}
		switch ch {
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '"', '\'':
			quote = ch
			inToken = true
		default:
			cur.WriteByte(raw[i])
			inToken = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", raw)
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func launchOSDefaultFileOpener(localPath string) {
	_ = sysfallback.OpenHostURLOrFile(localPath)
}

// ActiveTransferCount returns the number of currently running or queued VFS transfer jobs.
func (a *AppState) ActiveTransferCount() int {
	if a == nil || a.XferUI == nil {
		return 0
	}
	n := 0
	for _, sp := range a.XferUI.Tasks.Get() {
		if sp.State == xferqueue.StateRunning || sp.State == xferqueue.StateQueued || sp.State == xferqueue.StatePaused {
			n++
		}
	}
	return n
}

// RenderTransferQueueDialog mounts the Multi-Task SFTP/VFS Transfer Queue & External Editor Auto-Sync modal.
func RenderTransferQueueDialog(app *AppState) {
	if app == nil || app.XferUI == nil {
		return
	}
	st := app.XferUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "xfercenter.title", 1060, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				act := st.ActiveTab.Get()
				if act != XferCenterTabWatches {
					act = XferCenterTabTasks
				}
				RenderTransferSyncCenterHeader(app, act)
			})

			ui.Show(func() bool { return st.ActiveTab.Get() == "tasks" }, func() {
				ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
					ui.Button(func() string { return app.T("xfer.clear_done") }).OnClick(func() {
						if app.XferQueue != nil {
							app.XferQueue.ClearFinished()
						}
					})
				})
			})

			// Tab 1: Transfer Tasks List
			ui.Show(func() bool { return st.ActiveTab.Get() == "tasks" }, func() {
				ui.ScrollView().Style(s.Height(330), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						tasks := st.Tasks.Get()
						if len(tasks) == 0 {
							ui.Box().Style(s.Padding(28, 12), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
								ui.Text(app.T("xfer.empty_tasks")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							for i := len(tasks) - 1; i >= 0; i-- {
								task := tasks[i]
								renderSingleTransferTaskCard(app, task)
							}
						})
					})
				})
			})

			// Tab 2: Active External Editor Auto-Sync Watchers
			ui.Show(func() bool { return st.ActiveTab.Get() == "watches" }, func() {
				ui.ScrollView().Style(s.Height(330), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						watches := st.Watches.Get()
						if len(watches) == 0 {
							ui.Box().Style(s.Padding(28, 12), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
								ui.Text(app.T("xfer.empty_watches")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							for _, w := range watches {
								watch := w
								ui.Row().Style(
									s.Width(s.Fill),
									s.Padding(8, 10),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Justify(s.SpaceBetween),
									s.Align(s.Center),
									s.Gap(10),
								).Children(func() {
									ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
										ui.Text(watch.RemotePath+" ("+watch.TargetLabel+")").
											Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
										meta := fmt.Sprintf("Local Temp: %s · Synced: %d×", watch.LocalTemp, watch.SyncCount)
										if watch.LastSyncAt != "" {
											meta += " · Last: " + watch.LastSyncAt
										}
										ui.Text(meta).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										if watch.LastError != "" {
											ui.Text(watch.LastError).Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger))
										}
									})
									GhostPillButton(app.T("xfer.stop_watch"), app.TP("xfer.stop_watch"), false, func() {
										if app.XferQueue != nil {
											app.XferQueue.StopExternalEdit(watch.ID)
											app.RefreshExternalWatchesSignal()
										}
									})
								})
							}
						})
					})
				})
			})
		})
	})
}

func renderSingleTransferTaskCard(app *AppState, task xferqueue.TaskSnapshot) {
	pct := 0
	if task.TotalBytes > 0 {
		pct = int((task.DoneBytes * 100) / task.TotalBytes)
		if pct > 100 {
			pct = 100
		}
	} else if task.State == xferqueue.StateCompleted {
		pct = 100
	}
	arrow := "↑ Upload"
	if task.Direction == xferqueue.DirDownload {
		arrow = "↓ Download"
	}
	stCol := s.Palette.Accent
	switch task.State {
	case xferqueue.StateCompleted:
		stCol = s.Palette.Success
	case xferqueue.StateFailed:
		stCol = s.Palette.Danger
	case xferqueue.StatePaused, xferqueue.StateCancelled:
		stCol = s.Palette.Warning
	}

	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(8, 10),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(5),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
				headline := fmt.Sprintf("%s · %s  [%s]  %d%%", arrow, task.FileName, strings.ToUpper(string(task.State)), pct)
				ui.Text(headline).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(stCol), s.SingleLine(true))

				detail := fmt.Sprintf("%s / %s", formatByteCount(uint64(max(int64(0), task.DoneBytes))), formatByteCount(uint64(max(int64(0), task.TotalBytes))))
				if task.BytesPerSec > 0 {
					detail += " · " + formatByteCount(uint64(task.BytesPerSec)) + "/s"
				}
				if task.ResumedFrom > 0 {
					detail += fmt.Sprintf(" · Resumed @ %s", formatByteCount(uint64(task.ResumedFrom)))
				}
				detail += " · " + task.RemotePath
				ui.Text(detail).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				if task.ErrorText != "" {
					ui.Text(task.ErrorText).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.SingleLine(true))
				}
			})

			ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Shrink(0)).Children(func() {
				if task.State == xferqueue.StateRunning || task.State == xferqueue.StateQueued {
					GhostPillButton(app.T("xfer.pause"), app.TP("xfer.pause"), false, func() {
						app.XferQueue.PauseTask(task.ID)
					})
				}
				if task.State == xferqueue.StatePaused || task.State == xferqueue.StateFailed {
					GhostPillButton(app.T("xfer.resume"), app.TP("xfer.resume"), true, func() {
						app.XferQueue.ResumeTask(task.ID)
					})
				}
				if task.State == xferqueue.StateRunning || task.State == xferqueue.StateQueued || task.State == xferqueue.StatePaused {
					GhostPillButton(app.T("xfer.cancel"), app.TP("xfer.cancel"), false, func() {
						app.XferQueue.CancelTask(task.ID)
					})
				}
			})
		})

		ui.Box().Style(s.Width(s.Fill), s.Height(4), s.Radius(2), s.Background(s.Palette.Surface)).Children(func() {
			ui.Box().Style(
				s.Width(s.Percent(float32(max(0, min(100, pct))))),
				s.Height(4),
				s.Radius(2),
				s.Background(stCol),
			)
		})
	})
}
