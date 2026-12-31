/**
 * @file s3_workspace_view.go
 * @brief Full-screen center workspace S3 Object Storage & Pure-VFS Explorer Workbench, replacing the old
 *        placeholder card with a dedicated 2-pane Multi-Bucket + Object Browser supporting drag-and-drop uploads,
 *        bucket-scoped API token pinning, bucket lifecycle management, inline text editing, and 1-click Presigned URLs.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	editor "github.com/scriptk1d/nothing/code"

	"myterm/pkg/protocol"
	"myterm/pkg/s3vendor"
	"myterm/pkg/sysfallback"
)

// S3WorkbenchTabState holds isolated per-tab reactive state for a center S3 / Pure-VFS Explorer tab
// so multiple S3 accounts (e.g. Cloudflare R2 and Alibaba Cloud OSS in split view) operate independently.
type S3WorkbenchTabState struct {
	BoundSessionID string
	Loading        *ui.Signal[bool]
	CurrentDir     *ui.Signal[string]
	PathInput      *ui.Signal[string]
	FilterQuery    *ui.Signal[string]
	Buckets        *ui.Signal[[]s3vendor.BucketItem]
	Entries        *ui.Signal[[]protocol.FileEntry]
	SelectedPath   *ui.Signal[string]
	SortBy         *ui.Signal[string]
	SortDesc       *ui.Signal[bool]

	PinBucketInput *ui.Signal[string]
	NewBucketInput *ui.Signal[string]

	MkdirOpen   *ui.Signal[bool]
	MkdirDraft  *ui.Signal[string]
	RenameOpen  *ui.Signal[bool]
	RenameFrom  *ui.Signal[string]
	RenameDraft *ui.Signal[string]

	PresignTTL   *ui.Signal[string]
	PresignedURL *ui.Signal[string]
	StatusText   *ui.Signal[string]
	ErrorText    *ui.Signal[string]

	opMu     sync.Mutex
	opCancel context.CancelFunc
	opSeq    atomic.Uint64
}

var (
	s3TabStatesMu sync.Mutex
	s3TabStates   = make(map[string]*S3WorkbenchTabState)
)

func getOrCreateS3WorkbenchState(tab *TabSession, vfs protocol.VFSSession) *S3WorkbenchTabState {
	s3TabStatesMu.Lock()
	defer s3TabStatesMu.Unlock()

	st, ok := s3TabStates[tab.ID]
	if !ok {
		initDir := "/"
		st = &S3WorkbenchTabState{
			Loading:        ui.NewSignal(false),
			CurrentDir:     ui.NewSignal(initDir),
			PathInput:      ui.NewSignal(initDir),
			FilterQuery:    ui.NewSignal(""),
			Buckets:        ui.NewSignalFunc([]s3vendor.BucketItem{}, nil),
			Entries:        ui.NewSignalFunc([]protocol.FileEntry{}, nil),
			SelectedPath:   ui.NewSignal(""),
			SortBy:         ui.NewSignal("name"),
			SortDesc:       ui.NewSignal(false),
			PinBucketInput: ui.NewSignal(""),
			NewBucketInput: ui.NewSignal(""),
			MkdirOpen:      ui.NewSignal(false),
			MkdirDraft:     ui.NewSignal(""),
			RenameOpen:     ui.NewSignal(false),
			RenameFrom:     ui.NewSignal(""),
			RenameDraft:    ui.NewSignal(""),
			PresignTTL:     ui.NewSignal("1h"),
			PresignedURL:   ui.NewSignal(""),
			StatusText:     ui.NewSignal(""),
			ErrorText:      ui.NewSignal(""),
		}
		s3TabStates[tab.ID] = st
	}
	return st
}

// ClearS3WorkbenchTabSecrets purges any cached presigned URLs across open S3 workbench tabs when Workspace Lock engages.
func ClearS3WorkbenchTabSecrets() {
	s3TabStatesMu.Lock()
	var list []*S3WorkbenchTabState
	for _, st := range s3TabStates {
		list = append(list, st)
	}
	s3TabStatesMu.Unlock()

	for _, st := range list {
		st.PresignedURL.Set("")
	}
}

func normalizeWorkbenchVFSPath(p string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if clean == "" || clean == "." {
		return "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	clean = path.Clean(clean)
	if clean == "." {
		return "/"
	}
	return clean
}

func activeBucketFromS3Tab(s3Sess *protocol.S3VFSSession, curDir string) string {
	if s3Sess == nil {
		return ""
	}
	if scoped := s3Sess.ScopedBucket(); scoped != "" {
		return scoped
	}
	trimmed := strings.TrimPrefix(normalizeWorkbenchVFSPath(curDir), "/")
	if trimmed == "" {
		return ""
	}
	return strings.SplitN(trimmed, "/", 2)[0]
}

// CancelActiveS3Operation cancels any active S3/VFS listing or scan operation and resets Loading state.
func (st *S3WorkbenchTabState) CancelActiveS3Operation() {
	if st == nil {
		return
	}
	st.opSeq.Add(1)
	st.opMu.Lock()
	cancel := st.opCancel
	st.opCancel = nil
	st.opMu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.Loading.Set(false)
	st.StatusText.Set("Operation cancelled.")
}

func refreshS3WorkbenchTab(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, targetDir string, reloadBuckets bool) {
	if app == nil || st == nil || vfs == nil {
		return
	}
	resolveInitialPwd := strings.TrimSpace(targetDir) == ""
	normDir := normalizeWorkbenchVFSPath(targetDir)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	runID := st.opSeq.Add(1)
	st.opMu.Lock()
	if st.opCancel != nil {
		st.opCancel()
	}
	st.opCancel = cancel
	st.opMu.Unlock()

	app.RunOnUI(func() {
		if st.opSeq.Load() != runID {
			return
		}
		st.Loading.Set(true)
		st.ErrorText.Set("")
	})

	s3Sess, isS3 := vfs.(*protocol.S3VFSSession)

	go func() {
		defer cancel()

		if resolveInitialPwd {
			if pwd, pErr := vfs.Pwd(ctx); pErr == nil && strings.TrimSpace(pwd) != "" {
				normDir = normalizeWorkbenchVFSPath(pwd)
			}
		}

		var bkts []s3vendor.BucketItem
		if isS3 && reloadBuckets {
			bList, bErr := s3Sess.ListAccessibleBuckets(ctx)
			if bErr == nil {
				bkts = bList
			}
		}

		items, rErr := vfs.ReadDir(ctx, normDir)
		app.PostUI(func() {
			if st.opSeq.Load() != runID {
				return
			}
			st.opMu.Lock()
			st.opCancel = nil
			st.opMu.Unlock()
			st.Loading.Set(false)
			if isS3 && reloadBuckets && bkts != nil {
				st.Buckets.Set(bkts)
			}
			if rErr != nil {
				if errors.Is(rErr, context.Canceled) || ctx.Err() == context.Canceled {
					st.StatusText.Set(app.TP("s3.op_cancelled"))
					return
				}
				st.ErrorText.Set(rErr.Error())
				return
			}
			sameDir := st.CurrentDir.Peek() == normDir
			prevSel := st.SelectedPath.Peek()
			st.CurrentDir.Set(normDir)
			st.PathInput.Set(normDir)
			st.Entries.Set(items)
			keepSel := false
			if sameDir && prevSel != "" {
				for _, entry := range items {
					entryPath := path.Join(normDir, entry.Name)
					if entryPath == prevSel || entry.Name == prevSel {
						keepSel = true
						break
					}
				}
			}
			if !keepSel && prevSel != "" {
				st.SelectedPath.Set("")
			}
		})
	}()
}

// OpenVFSFileInBuiltInEditorExplicit opens any remote `protocol.VFSSession` file directly inside myterm's GPU code editor
// so pressing `Ctrl+S` writes changes straight back to S3, SFTP, WebDAV, or FTP without mutating `app.activeVFS`.
func (a *AppState) OpenVFSFileInBuiltInEditorExplicit(vfs protocol.VFSSession, remotePath, fileName string, fileSize int64) {
	if a == nil || vfs == nil {
		return
	}
	if fileSize > 4*1024*1024 {
		a.StatusBanner.Set("File exceeds 4 MB built-in editor safety limit; use Download instead.")
		return
	}
	if existing := a.FindExistingEditorTab(vfs, remotePath); existing != nil {
		a.SetActiveTab(existing.ID)
		SyncEditorTelemetrySignals(existing)
		return
	}
	connTimeout := a.Settings.ResolvedConnectTimeout()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), connTimeout)
		defer cancel()
		rc, err := vfs.OpenReader(ctx, remotePath, 0)
		var content []byte
		if err == nil {
			content, err = ReadBoundedEditorBytes(rc, MaxBuiltInEditorFileBytes)
			_ = rc.Close()
		}
		if err != nil {
			a.PostUI(func() { a.StatusBanner.Set("Open editor failed: " + err.Error()) })
			return
		}
		a.PostUI(func() {
			buf := editor.NewBuffer(string(content))
			if lang := editor.LanguageFor(fileName); lang != nil {
				buf.SetLanguage(lang)
			}
			edState := &editor.State{
				Buffer:     buf,
				LineHeight: 1.35,
				TabSize:    4,
			}
			edTab := a.newBlankTab(fileName, vfs.Protocol()+" › "+remotePath, "", "#f97316", ViewModeVT)
			edTab.Kind = TabKindEditor
			edTab.EditorState = edState
			edTab.EditorPath = remotePath
			edTab.EditorRemote = vfs
			edTab.EditorDirty = ui.NewSignal(false)
			edTab.StateText.Set("editor")
			SyncEditorTelemetrySignals(edTab)
			a.mountTab(edTab)
			a.StatusBanner.Set("Opened " + fileName)
		})
	}()
}

// UploadLocalPathToS3Workbench uploads a local file or an entire recursive folder tree into `tab`'s active S3/OSS/VFS directory.
func (a *AppState) UploadLocalPathToS3Workbench(tab *TabSession, localPath string) error {
	if a == nil || tab == nil {
		return fmt.Errorf("s3 workbench tab unavailable")
	}
	vfs, ok := tab.Session().(protocol.VFSSession)
	if !ok || vfs == nil {
		return fmt.Errorf("tab does not expose an active VFS session")
	}
	st := getOrCreateS3WorkbenchState(tab, vfs)
	done := make(chan error, 1)
	uploadLocalPathToVFSWorkbenchWithCallback(a, st, vfs, localPath, func(err error) {
		done <- err
	})
	return <-done
}

func uploadLocalFileToVFSWorkbench(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, localPath string) {
	uploadLocalPathToVFSWorkbenchWithCallback(app, st, vfs, localPath, nil)
}

func uploadLocalPathToVFSWorkbenchWithCallback(
	app *AppState,
	st *S3WorkbenchTabState,
	vfs protocol.VFSSession,
	localPath string,
	onDone func(error),
) {
	finish := func(err error) {
		if onDone != nil {
			onDone(err)
		}
	}
	cleanLocal := filepath.Clean(strings.TrimSpace(localPath))
	if app == nil || st == nil || vfs == nil || cleanLocal == "" || cleanLocal == "." {
		finish(fmt.Errorf("invalid upload path"))
		return
	}
	curDir := normalizeWorkbenchVFSPath(st.CurrentDir.Peek())

	// If user is at S3/OSS Account-Root "/" (multi-bucket overview), auto-enter the sole bucket if only 1 exists,
	// or prompt clearly to select a destination bucket first.
	if s3Sess, isS3 := vfs.(*protocol.S3VFSSession); isS3 && s3Sess.ScopedBucket() == "" && curDir == "/" {
		bkts := st.Buckets.Peek()
		if len(bkts) == 1 && bkts[0].Name != "" {
			curDir = "/" + bkts[0].Name
			st.CurrentDir.Set(curDir)
			st.PathInput.Set(curDir)
		} else {
			msg := app.TP("s3wb.err_select_bucket_first")
			st.ErrorText.Set(msg)
			finish(fmt.Errorf("%s", msg))
			return
		}
	}

	fi, statErr := os.Stat(cleanLocal)
	if statErr != nil {
		st.ErrorText.Set("Local path error: " + statErr.Error())
		finish(statErr)
		return
	}

	baseName := filepath.Base(cleanLocal)
	st.ErrorText.Set("")

	s3Prog := S3TransferProgressState(st)
	// Case 1: Single File Upload
	if !fi.IsDir() {
		st.StatusText.Set("Uploading " + baseName + " …")
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()

			res, cErr := app.ResolveTransferFileConflict(
				ctx, vfs, strings.ToUpper(vfs.Protocol()), curDir, baseName,
				SourceFileMeta{Name: baseName, Size: fi.Size(), ModTime: fi.ModTime()},
				false, nil,
			)
			if cErr != nil {
				if errors.Is(cErr, ErrTransferCancelledByUser) {
					app.PostUI(func() { st.StatusText.Set("Upload cancelled.") })
					finish(nil)
					return
				}
				app.PostUI(func() { st.ErrorText.Set(cErr.Error()) })
				finish(cErr)
				return
			}
			if !res.Proceed {
				finish(nil)
				return
			}
			remoteTarget := res.FinalPath
			dispName := res.FinalName

			f, err := os.Open(cleanLocal)
			if err != nil {
				app.PostUI(func() { st.ErrorText.Set("Local read error: " + err.Error()) })
				finish(err)
				return
			}
			defer f.Close()

			wc, err := vfs.OpenWriter(ctx, remoteTarget, protocol.WriteOptions{Overwrite: true, TotalSize: fi.Size()})
			if err != nil {
				app.CompleteLiveTransferProgress("S3 ↑ "+dispName, fi.Size(), err, s3Prog)
				app.PostUI(func() { st.ErrorText.Set(err.Error()) })
				finish(err)
				return
			}
			n, copyErr := CopyStreamWithProgress(ctx, wc, f, 0, fi.Size(), func(done, tot, bps int64) {
				app.UpdateLiveTransferProgress("S3 ↑ "+dispName, done, tot, bps, s3Prog)
			})
			closeErr := wc.Close()
			if copyErr == nil {
				copyErr = closeErr
			}
			app.CompleteLiveTransferProgress("S3 ↑ "+dispName, max(fi.Size(), n), copyErr, s3Prog)
			app.PostUI(func() {
				if copyErr != nil {
					st.ErrorText.Set("Upload failed: " + copyErr.Error())
					return
				}
				st.StatusText.Set(fmt.Sprintf("Uploaded %s (%s)", dispName, formatByteCount(uint64(max(int64(0), n)))))
				refreshS3WorkbenchTab(app, st, vfs, curDir, false)
			})
			finish(copyErr)
		}()
		return
	}

	// Case 2: Recursive Folder Upload to OSS / S3 / VFS
	remoteRoot := path.Join(curDir, baseName)
	st.Loading.Set(true)
	st.StatusText.Set(app.TP("s3wb.uploading_dir") + " " + baseName + " …")

	go func() {
		type fileUploadItem struct {
			localFile  string
			remotePath string
			size       int64
		}
		isObjectStore := strings.EqualFold(vfs.Protocol(), "s3")
		var filesToUpload []fileUploadItem
		var dirsToCreate []string

		walkErr := filepath.WalkDir(cleanLocal, func(curP string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, rErr := filepath.Rel(cleanLocal, curP)
			if rErr != nil {
				return rErr
			}
			relSlash := filepath.ToSlash(rel)
			if d.IsDir() {
				dirDst := remoteRoot
				if relSlash != "." && relSlash != "" {
					dirDst = path.Join(remoteRoot, relSlash)
				}
				if isObjectStore {
					// On OSS / S3, emit 0-byte `dir/` markers for empty folders so empty directories are preserved too
					if children, rdErr := os.ReadDir(curP); rdErr == nil && len(children) == 0 {
						dirsToCreate = append(dirsToCreate, dirDst)
					}
				} else {
					dirsToCreate = append(dirsToCreate, dirDst)
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				targetInfo, sErr := os.Stat(curP)
				if sErr != nil || targetInfo.IsDir() {
					return nil
				}
				filesToUpload = append(filesToUpload, fileUploadItem{
					localFile:  curP,
					remotePath: path.Join(remoteRoot, relSlash),
					size:       targetInfo.Size(),
				})
				return nil
			}
			var sz int64
			if info, iErr := d.Info(); iErr == nil && info != nil {
				sz = info.Size()
			}
			filesToUpload = append(filesToUpload, fileUploadItem{
				localFile:  curP,
				remotePath: path.Join(remoteRoot, relSlash),
				size:       sz,
			})
			return nil
		})

		if walkErr != nil {
			app.PostUI(func() {
				st.Loading.Set(false)
				st.ErrorText.Set("Folder scan error: " + walkErr.Error())
			})
			finish(walkErr)
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()

		for _, dirDst := range dirsToCreate {
			if mkErr := vfs.MkdirAll(ctx, dirDst, 0755); mkErr != nil && isObjectStore {
				app.PostUI(func() {
					st.Loading.Set(false)
					st.ErrorText.Set("Create folder marker failed: " + mkErr.Error())
				})
				finish(mkErr)
				return
			}
		}

		totalFiles := len(filesToUpload)
		var plannedBytes int64
		for _, it := range filesToUpload {
			plannedBytes += max(int64(0), it.size)
		}
		app.UpdateLiveTransferProgress(fmt.Sprintf("S3 ↑ %s (0/%d)", baseName, totalFiles), 0, plannedBytes, 0, s3Prog)
		var doneFiles atomic.Int64
		var totalBytes atomic.Int64
		var firstErr error
		var errMu sync.Mutex

		batch := NewBatchConflictSession()
		var resolvedItems []fileUploadItem
		for _, item := range filesToUpload {
			res, rErr := app.ResolveTransferFileConflict(
				ctx, vfs, strings.ToUpper(vfs.Protocol()), path.Dir(item.remotePath), path.Base(item.remotePath),
				SourceFileMeta{Name: path.Base(item.remotePath), Size: item.size},
				true, batch,
			)
			if rErr != nil {
				if errors.Is(rErr, ErrTransferCancelledByUser) {
					break
				}
				app.PostUI(func() {
					st.Loading.Set(false)
					st.ErrorText.Set("Folder upload failed: " + rErr.Error())
				})
				finish(rErr)
				return
			}
			if !res.Proceed {
				continue
			}
			item.remotePath = res.FinalPath
			resolvedItems = append(resolvedItems, item)
		}
		filesToUpload = resolvedItems
		totalFiles = len(filesToUpload)

		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, item := range filesToUpload {
			errMu.Lock()
			hasErr := firstErr != nil
			errMu.Unlock()
			if hasErr {
				break
			}
			it := item
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()

				f, oErr := os.Open(it.localFile)
				if oErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = oErr
					}
					errMu.Unlock()
					return
				}
				wc, wErr := vfs.OpenWriter(ctx, it.remotePath, protocol.WriteOptions{Overwrite: true, TotalSize: it.size})
				if wErr != nil {
					_ = f.Close()
					errMu.Lock()
					if firstErr == nil {
						firstErr = wErr
					}
					errMu.Unlock()
					return
				}
				n, cErr := io.Copy(wc, f)
				_ = f.Close()
				clErr := wc.Close()
				if cErr == nil {
					cErr = clErr
				}
				if cErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = cErr
					}
					errMu.Unlock()
					return
				}
				done := doneFiles.Add(1)
				bytesNow := totalBytes.Add(max(int64(0), n))
				app.UpdateLiveTransferProgress(fmt.Sprintf("S3 ↑ %s (%d/%d)", baseName, done, totalFiles), bytesNow, max(plannedBytes, bytesNow), 0, s3Prog)
				if done == int64(totalFiles) || done%3 == 0 {
					app.PostUI(func() {
						st.StatusText.Set(fmt.Sprintf("%s %s (%d/%d · %s) …",
							app.TP("s3wb.uploading_dir"), baseName, done, totalFiles, formatByteCount(uint64(bytesNow))))
					})
				}
			}()
		}
		wg.Wait()
		app.CompleteLiveTransferProgress(fmt.Sprintf("S3 ↑ %s (%d files)", baseName, totalFiles), totalBytes.Load(), firstErr, s3Prog)

		app.PostUI(func() {
			st.Loading.Set(false)
			if firstErr != nil {
				st.ErrorText.Set("Folder upload failed: " + firstErr.Error())
				return
			}
			summary := fmt.Sprintf("Uploaded folder %s (%d files, %s)",
				baseName, totalFiles, formatByteCount(uint64(totalBytes.Load())))
			st.StatusText.Set(summary)
			app.StatusBanner.Set(summary)
			refreshS3WorkbenchTab(app, st, vfs, curDir, false)
		})
		finish(firstErr)
	}()
}

// DownloadS3WorkbenchFolderToDir recursively downloads a remote S3/OSS/VFS folder prefix `remoteDir` into `localParentDir`.
func (a *AppState) DownloadS3WorkbenchFolderToDir(tab *TabSession, remoteDir, localParentDir string) (int, error) {
	if a == nil || tab == nil {
		return 0, fmt.Errorf("s3 workbench tab unavailable")
	}
	vfs, ok := tab.Session().(protocol.VFSSession)
	if !ok || vfs == nil {
		return 0, fmt.Errorf("tab does not expose an active VFS session")
	}
	st := getOrCreateS3WorkbenchState(tab, vfs)
	baseName := path.Base(strings.TrimRight(remoteDir, "/"))
	if baseName == "" || baseName == "." || baseName == "/" {
		baseName = "s3_folder"
	}
	targetLocal := filepath.Join(localParentDir, baseName)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	var count int
	err := downloadVFSDirRecursive(ctx, a, vfs, remoteDir, targetLocal, &count, NewBatchConflictSession())
	a.PostUI(func() {
		if err != nil {
			st.ErrorText.Set("Folder download error: " + err.Error())
		} else {
			st.StatusText.Set(fmt.Sprintf("Downloaded folder %s (%d files) → %s", baseName, count, targetLocal))
		}
	})
	return count, err
}

const (
	maxVFSDownloadEntries         = 50000
	maxVFSDownloadFileBytes int64 = 2 << 30 // 2 GiB per file in recursive directory download
)

func downloadVFSDirRecursive(ctx context.Context, app *AppState, vfs protocol.VFSSession, remoteDir, localDir string, count *int, batch *BatchConflictSession) error {
	if count != nil && *count >= maxVFSDownloadEntries {
		return fmt.Errorf("recursive VFS download exceeded %d file limit", maxVFSDownloadEntries)
	}
	if st, lErr := os.Lstat(localDir); lErr == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to extract into symlink directory %q", localDir)
	}
	if err := os.MkdirAll(localDir, 0755); err != nil {
		return err
	}
	entries, err := vfs.ReadDir(ctx, remoteDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if ent.Name == "" || ent.Name == "." || ent.Name == ".." {
			continue
		}
		if strings.ContainsAny(ent.Name, "/\\\x00") {
			return fmt.Errorf("unsafe remote entry name %q", ent.Name)
		}
		lChild, confErr := sysfallback.ConfineLocalPathWithSymlinkCheck(localDir, ent.Name, false)
		if confErr != nil {
			return confErr
		}
		if ent.IsDir {
			if err := downloadVFSDirRecursive(ctx, app, vfs, ent.Path, lChild, count, batch); err != nil {
				return err
			}
			continue
		}
		if app != nil {
			res, cErr := app.ResolveTransferFileConflict(
				ctx, nil, "LOCAL", localDir, ent.Name,
				SourceFileMeta{Name: ent.Name, Size: ent.Size, ModTime: ent.ModTime},
				true, batch,
			)
			if cErr != nil {
				if errors.Is(cErr, ErrTransferCancelledByUser) {
					return nil
				}
				return cErr
			}
			if !res.Proceed {
				continue
			}
			relFinal, rErr := filepath.Rel(localDir, res.FinalPath)
			if rErr != nil {
				return rErr
			}
			safeFinal, fErr := sysfallback.ConfineLocalPathWithSymlinkCheck(localDir, relFinal, false)
			if fErr != nil {
				return fErr
			}
			lChild = safeFinal
		}
		if st, lErr := os.Lstat(lChild); lErr == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite local symlink %q", lChild)
		}
		rc, oErr := vfs.OpenReader(ctx, ent.Path, 0)
		if oErr != nil {
			return oErr
		}
		outF, cErr := os.OpenFile(lChild, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if cErr != nil {
			_ = rc.Close()
			return cErr
		}
		nCopied, cpErr := io.Copy(outF, io.LimitReader(rc, maxVFSDownloadFileBytes+1))
		_ = rc.Close()
		clErr := outF.Close()
		if cpErr != nil {
			return cpErr
		}
		if nCopied > maxVFSDownloadFileBytes {
			_ = os.Remove(lChild)
			return fmt.Errorf("remote file %q exceeds %d byte recursive download limit", ent.Name, maxVFSDownloadFileBytes)
		}
		if clErr != nil {
			return clErr
		}
		if count != nil {
			*count++
		}
	}
	return nil
}

func downloadVFSWorkbenchFolder(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, entry protocol.FileEntry) {
	if app == nil || st == nil || vfs == nil || !entry.IsDir {
		return
	}
	home, _ := os.UserHomeDir()
	defDir := filepath.Join(home, "Downloads")
	if info, err := os.Stat(defDir); err != nil || !info.IsDir() {
		defDir = home
	}
	runSaveDir := func(localParent string) {
		if strings.TrimSpace(localParent) == "" {
			return
		}
		targetLocal := filepath.Join(localParent, entry.Name)
		st.Loading.Set(true)
		st.ErrorText.Set("")
		st.StatusText.Set("Downloading folder " + entry.Name + " …")
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer cancel()
			var count int
			err := downloadVFSDirRecursive(ctx, app, vfs, entry.Path, targetLocal, &count, NewBatchConflictSession())
			app.PostUI(func() {
				st.Loading.Set(false)
				if err != nil {
					st.ErrorText.Set("Folder download failed: " + err.Error())
					return
				}
				st.StatusText.Set(fmt.Sprintf("Saved folder %s (%d files) → %s", entry.Name, count, targetLocal))
			})
		}()
	}
	if win := app.Window(); win != nil && app.NativeFilePickerHook == nil {
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent:            win,
				Title:             app.TP("s3wb.download_btn") + ": " + entry.Name,
				DefaultPath:       defDir,
				Directory:         true,
				CreateDirectories: true,
			})
			if err == nil && len(paths) > 0 {
				app.PostUI(func() { runSaveDir(paths[0]) })
			}
		}()
		return
	}
	app.OpenVisualFilePicker(PickerOpenDir, app.TP("s3wb.download_btn")+": "+entry.Name, defDir, nil, runSaveDir)
}

func downloadVFSWorkbenchObject(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, entry protocol.FileEntry) {
	if app == nil || st == nil || vfs == nil || entry.IsDir {
		return
	}
	home, _ := os.UserHomeDir()
	defDir := filepath.Join(home, "Downloads")
	if info, err := os.Stat(defDir); err != nil || !info.IsDir() {
		defDir = home
	}
	defTarget := filepath.Join(defDir, entry.Name)
	app.OpenVisualFilePicker(PickerSaveFile, app.TP("s3wb.download_btn")+": "+entry.Name, defTarget, nil, func(savePath string) {
		if strings.TrimSpace(savePath) == "" {
			return
		}
		st.StatusText.Set("Downloading " + entry.Name + " …")
		st.ErrorText.Set("")
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()

			res, resErr := app.ResolveTransferFileConflict(
				ctx, nil, "LOCAL", filepath.Dir(savePath), filepath.Base(savePath),
				SourceFileMeta{Name: filepath.Base(savePath), Size: entry.Size, ModTime: entry.ModTime},
				false, nil,
			)
			if resErr != nil {
				if errors.Is(resErr, ErrTransferCancelledByUser) {
					app.PostUI(func() { st.StatusText.Set("Download cancelled.") })
					return
				}
				app.PostUI(func() { st.ErrorText.Set("Save failed: " + resErr.Error()) })
				return
			}
			if !res.Proceed {
				return
			}
			savePath = res.FinalPath
			dispName := res.FinalName

			rc, err := vfs.OpenReader(ctx, entry.Path, 0)
			if err != nil {
				app.PostUI(func() { st.ErrorText.Set("Download failed: " + err.Error()) })
				return
			}
			defer rc.Close()

			outF, err := os.Create(savePath)
			if err != nil {
				app.PostUI(func() { st.ErrorText.Set("Save failed: " + err.Error()) })
				return
			}
			s3Prog := S3TransferProgressState(st)
			n, cErr := CopyStreamWithProgress(ctx, outF, rc, 0, entry.Size, func(done, tot, bps int64) {
				app.UpdateLiveTransferProgress("S3 ↓ "+dispName, done, tot, bps, s3Prog)
			})
			closeErr := outF.Close()
			if cErr == nil {
				cErr = closeErr
			}
			app.CompleteLiveTransferProgress("S3 ↓ "+dispName, max(entry.Size, n), cErr, s3Prog)
			app.PostUI(func() {
				if cErr != nil {
					st.ErrorText.Set("Download error: " + cErr.Error())
					return
				}
				st.StatusText.Set(fmt.Sprintf("Saved %s (%s) → %s", dispName, formatByteCount(uint64(max(int64(0), n))), savePath))
			})
		}()
	})
}

func generateS3WorkbenchPresignedLink(app *AppState, st *S3WorkbenchTabState, s3Sess *protocol.S3VFSSession, vfsPath string, isUpload bool) {
	if app == nil || st == nil || s3Sess == nil || strings.TrimSpace(vfsPath) == "" {
		return
	}
	ttl, err := time.ParseDuration(st.PresignTTL.Peek())
	if err != nil || ttl <= 0 {
		ttl = time.Hour
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var link string
		var pErr error
		if isUpload {
			link, pErr = s3Sess.PresignUploadURL(ctx, vfsPath, ttl)
		} else {
			link, pErr = s3Sess.PresignDownloadURL(ctx, vfsPath, ttl)
		}
		app.PostUI(func() {
			if pErr != nil {
				st.ErrorText.Set(pErr.Error())
				return
			}
			st.ErrorText.Set("")
			st.PresignedURL.Set(link)
			app.CopyTextToClipboard(link)
			kind := "GET"
			if isUpload {
				kind = "PUT"
			}
			st.StatusText.Set(fmt.Sprintf("Copied Presigned %s URL (%s) for %s", kind, st.PresignTTL.Peek(), path.Base(vfsPath)))
		})
	}()
}

// RenderDedicatedVFSWorkbench renders a full-screen interactive S3 Object Storage Workbench (for `s3://` / `s3s://`)
// or full-screen remote VFS File Browser (for `sftp://`, `webdav://`, `ftp://`, `tftp://`) directly inside the center tab.
func RenderDedicatedVFSWorkbench(app *AppState, tab *TabSession) {
	ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = tab.SessionRev.Get()
			ps := tab.Session()
			vfs, _ := ps.(protocol.VFSSession)
			if vfs == nil {
				ui.Column().Style(
					s.Width(s.Fill),
					s.Height(s.Fill),
					s.Grow(1),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Gap(8),
				).Children(func() {
					ui.Icon(IconFolder).Style(s.Width(26), s.Height(26), s.TextColor(s.Palette.Accent))
					ui.Text(tab.StateText).Style(s.FontSize(13.5), s.TextColor(s.Palette.TextMuted))
					ui.Text(func() string { return CompactEndpoint(tab.Subtitle.Get()) }).
						Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
				return
			}

			st := getOrCreateS3WorkbenchState(tab, vfs)
			if st.BoundSessionID != vfs.ID() {
				st.BoundSessionID = vfs.ID()
				refreshS3WorkbenchTab(app, st, vfs, "", true)
			}

			s3Sess, isS3 := vfs.(*protocol.S3VFSSession)
			renderVFSWorkbenchBody(app, tab, st, vfs, s3Sess, isS3)
		})

		RenderDisconnectedOverlay(app, tab)
	})
}

func renderVFSWorkbenchBody(
	app *AppState,
	tab *TabSession,
	st *S3WorkbenchTabState,
	vfs protocol.VFSSession,
	s3Sess *protocol.S3VFSSession,
	isS3 bool,
) {
	ui.Column().
		OnFileDrop(func(files []string) {
			for _, fp := range files {
				uploadLocalFileToVFSWorkbench(app, st, vfs, fp)
			}
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Background(s.Palette.Background),
		).Children(func() {
		// 1. Top Provider / Endpoint / Path / Search Header Bar (PathInput & FilterQuery stay permanently mounted!)
		ui.Dynamic(func() {
			_ = app.Locale.Get()

			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(36),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				if isS3 && s3Sess != nil {
					vSpec := s3vendor.LookupVendor(s3Sess.VendorID())
					ui.Text(vSpec.ShortLabel).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.Padding(2, 7),
						s.Radius(4),
						s.Background(s.Hex("#f59e0b")),
						s.TextColor(s.RGB(18, 18, 18)),
						s.Shrink(0),
					)
					ui.Text(s3Sess.EndpointHost()+" ("+s3Sess.Region()+")").Style(
						s.Font("monospace"),
						s.FontSize(11),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
						s.Shrink(0),
					)
				} else {
					ui.Text(strings.ToUpper(vfs.Protocol())).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.Padding(2, 7),
						s.Radius(4),
						s.Background(s.Palette.Accent),
						s.TextColor(s.Palette.AccentText),
						s.Shrink(0),
					)
				}

				ui.Dynamic(func() {
					curDir := st.CurrentDir.Get()
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
						GhostIconButton(IconArrowUp, "Up", curDir != "/", func() {
							if curDir == "/" {
								return
							}
							parent := path.Dir(strings.TrimRight(curDir, "/"))
							if parent == "" || parent == "." {
								parent = "/"
							}
							refreshS3WorkbenchTab(app, st, vfs, parent, false)
						})
						segs := SplitBreadcrumbSegments(curDir, true)
						for _, segItem := range segs {
							seg := segItem
							GhostPillButton(seg.Label, seg.FullPath, seg.FullPath == curDir, func() {
								refreshS3WorkbenchTab(app, st, vfs, seg.FullPath, seg.FullPath == "/")
							})
						}
					})
				})

				ui.TextInput(st.PathInput).
					Placeholder("/bucket/prefix").
					OnSubmit(func() {
						refreshS3WorkbenchTab(app, st, vfs, st.PathInput.Peek(), false)
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(110))

				ui.TextInput(st.FilterQuery).
					Placeholder(app.T("s3wb.filter_ph")).
					Style(s.Width(165))

				ui.Dynamic(func() {
					loading := st.Loading.Get()
					if loading {
						ui.Button(app.T("s3.cancel_op")).
							Style(s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger), s.FontSize(10.5), s.FontWeight(s.Bold)).
							OnClick(func() {
								st.CancelActiveS3Operation()
							})
						return
					}
					GhostPillButton(app.T("s3wb.refresh_btn"), app.TP("s3wb.refresh_btn"), false, func() {
						refreshS3WorkbenchTab(app, st, vfs, st.CurrentDir.Peek(), true)
					})
				})
				GhostPillButton(app.T("s3wb.edit_conn_btn"), app.TP("s3wb.edit_conn_btn"), false, func() {
					app.OpenEditConnectionForTab(tab)
				})
			})
		})

		// 2. Main Split Body: Left S3 Buckets Sidebar (for S3 tabs) + Right Objects & Folders Table
		ui.Row().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			if isS3 && s3Sess != nil {
				renderS3WorkbenchBucketsSidebar(app, st, vfs, s3Sess)
			}
			renderVFSWorkbenchObjectsMain(app, st, vfs, s3Sess, isS3)
		})
	})
}

func renderS3WorkbenchBucketsSidebar(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, s3Sess *protocol.S3VFSSession) {
	ui.Column().Style(
		s.Width(228),
		s.Height(s.Fill),
		s.Shrink(0),
		s.Padding(8),
		s.Gap(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 1, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		scopedBkt := s3Sess.ScopedBucket()

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curDir := st.CurrentDir.Get()
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("s3wb.buckets_hdr")).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.TextMuted))
				if scopedBkt == "" {
					GhostPillButton("/", app.TP("s3mgr.mount_all_btn"), curDir == "/", func() {
						refreshS3WorkbenchTab(app, st, vfs, "/", true)
					})
				}
			})
		})

		// Direct Bucket Jump / Pin Input (enables Cloudflare R2 / OSS RAM / COS CAM bucket-scoped API keys!)
		if scopedBkt == "" {
			pinAction := func() {
				bName := strings.Trim(strings.TrimSpace(st.PinBucketInput.Peek()), "/")
				if bName == "" {
					return
				}
				st.Loading.Set(true)
				st.ErrorText.Set("")
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					err := s3Sess.PinBucket(ctx, bName)
					var list []s3vendor.BucketItem
					if err == nil {
						list, _ = s3Sess.ListAccessibleBuckets(ctx)
					}
					app.PostUI(func() {
						st.Loading.Set(false)
						if err != nil {
							st.ErrorText.Set(err.Error())
							return
						}
						st.PinBucketInput.Set("")
						if list != nil {
							st.Buckets.Set(list)
						}
						refreshS3WorkbenchTab(app, st, vfs, "/"+bName, false)
					})
				}()
			}
			ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.PinBucketInput).
					Placeholder(app.TF("s3wb.pin_bkt_ph")).
					OnSubmit(pinAction).
					Style(s.Grow(1), s.MinWidth(0))
				ui.Button(func() string { return app.T("s3wb.pin_bkt_btn") }).OnClick(pinAction)
			})
		}

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			if s3Sess.IsListBucketsRestricted() && len(st.Buckets.Get()) == 0 {
				ui.Text(app.T("s3wb.restricted_hint")).
					Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning))
			}
		})

		ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1), s.PaddingRight(10)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				curDir := st.CurrentDir.Get()
				activeBkt := activeBucketFromS3Tab(s3Sess, curDir)
				bkts := st.Buckets.Get()
				ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
					if len(bkts) == 0 && !s3Sess.IsListBucketsRestricted() {
						ui.Text(app.T("s3wb.no_buckets")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					}
					for _, bItem := range bkts {
						b := bItem
						isAct := activeBkt == b.Name
						bg := s.Transparent
						fg := s.Palette.Text
						weight := s.Regular
						if isAct {
							bg = s.Palette.SurfaceHover
							fg = s.Palette.Accent
							weight = s.Semibold
						}
						targetPath := "/" + b.Name
						if scopedBkt != "" {
							targetPath = "/"
						}
						ui.Row().
							OnClick(func() {
								refreshS3WorkbenchTab(app, st, vfs, targetPath, false)
							}).
							ContextMenu(func(m *ui.Menu) {
								m.Item(app.TP("s3mgr.open_filer")).OnClick(func() {
									refreshS3WorkbenchTab(app, st, vfs, targetPath, false)
								})
								m.Item(app.TP("s3wb.copy_uri_btn")).OnClick(func() {
									app.CopyTextToClipboard("s3://" + b.Name + "/")
									st.StatusText.Set("Copied s3://" + b.Name + "/")
								})
								if scopedBkt == "" {
									m.Separator()
									m.Item(app.TP("s3mgr.delete_bkt")).Danger().OnClick(func() {
										deleteBucketFromS3Workbench(app, st, vfs, s3Sess, b.Name, false)
									})
									m.Item(app.TP("s3mgr.force_delete_bkt")).Danger().OnClick(func() {
										deleteBucketFromS3Workbench(app, st, vfs, s3Sess, b.Name, true)
									})
								}
							}).
							Style(
								s.Width(s.Fill),
								s.Padding(5, 7),
								s.Gap(6),
								s.Align(s.Center),
								s.Radius(4),
								s.Background(bg),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).Children(func() {
							ui.Icon(IconFolder).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex("#f59e0b")), s.Shrink(0))
							ui.Text(b.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(weight), s.TextColor(fg), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
						})
					}
				})
			})
		})

		// Bottom Create Bucket Bar (in Account-Root mode)
		if scopedBkt == "" {
			createAction := func() {
				bName := strings.Trim(strings.TrimSpace(st.NewBucketInput.Peek()), "/")
				if bName == "" {
					return
				}
				st.Loading.Set(true)
				st.ErrorText.Set("")
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					err := s3Sess.CreateBucket(ctx, bName)
					var list []s3vendor.BucketItem
					if err == nil {
						list, _ = s3Sess.ListAccessibleBuckets(ctx)
					}
					app.PostUI(func() {
						st.Loading.Set(false)
						if err != nil {
							st.ErrorText.Set(err.Error())
							return
						}
						st.NewBucketInput.Set("")
						if list != nil {
							st.Buckets.Set(list)
						}
						st.StatusText.Set("Created bucket " + bName)
						refreshS3WorkbenchTab(app, st, vfs, "/"+bName, false)
					})
				}()
			}
			ui.Divider()
			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.NewBucketInput).
					Placeholder(app.TF("s3wb.new_bkt_ph")).
					OnSubmit(createAction).
					Style(s.Width(s.Fill))
				ui.Button(func() string { return app.T("s3mgr.create_btn") }).OnClick(createAction).Style(s.Width(s.Fill))
			})
		}
	})
}

func deleteBucketFromS3Workbench(app *AppState, st *S3WorkbenchTabState, vfs protocol.VFSSession, s3Sess *protocol.S3VFSSession, bktName string, forceEmpty bool) {
	st.Loading.Set(true)
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		err := s3Sess.DeleteBucket(ctx, bktName, forceEmpty)
		var list []s3vendor.BucketItem
		if err == nil {
			list, _ = s3Sess.ListAccessibleBuckets(ctx)
		}
		app.PostUI(func() {
			st.Loading.Set(false)
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			if list != nil {
				st.Buckets.Set(list)
			}
			st.StatusText.Set("Deleted bucket " + bktName)
			if activeBucketFromS3Tab(s3Sess, st.CurrentDir.Peek()) == bktName {
				refreshS3WorkbenchTab(app, st, vfs, "/", false)
			}
		})
	}()
}

func resolveSelectedVFSEntry(entries []protocol.FileEntry, selPath string) (protocol.FileEntry, bool) {
	if selPath == "" {
		return protocol.FileEntry{}, false
	}
	for _, e := range entries {
		if e.Path == selPath {
			return e, true
		}
	}
	return protocol.FileEntry{}, false
}

func renderVFSWorkbenchObjectsMain(
	app *AppState,
	st *S3WorkbenchTabState,
	vfs protocol.VFSSession,
	s3Sess *protocol.S3VFSSession,
	isS3 bool,
) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinWidth(0)).Children(func() {
		// 1. Object Operations Toolbar
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curDir := st.CurrentDir.Get()
			entries := st.Entries.Get()
			selPath := st.SelectedPath.Get()
			selEntry, hasSel := resolveSelectedVFSEntry(entries, selPath)
			atS3AccountRoot := isS3 && s3Sess != nil && s3Sess.ScopedBucket() == "" && curDir == "/"

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Gap(6),
				s.Wrap(true),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.PrimaryButton(app.T("s3wb.upload_btn")).
					Disabled(atS3AccountRoot).
					OnClick(func() {
						if win := app.Window(); win != nil && app.NativeFilePickerHook == nil {
							go func() {
								paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
									Parent:      win,
									Title:       app.TP("s3wb.upload_btn"),
									ButtonLabel: app.TP("s3wb.upload_btn"),
									Multiple:    true,
								})
								if err != nil || len(paths) == 0 {
									return
								}
								app.PostUI(func() {
									for _, p := range paths {
										uploadLocalFileToVFSWorkbench(app, st, vfs, p)
									}
								})
							}()
							return
						}
						app.OpenVisualFilePicker(PickerOpenFile, app.TP("s3wb.upload_btn"), "", nil, func(chosen string) {
							uploadLocalFileToVFSWorkbench(app, st, vfs, chosen)
						})
					})

				ui.Button(app.T("s3wb.upload_dir_btn")).
					Disabled(atS3AccountRoot).
					OnClick(func() {
						if win := app.Window(); win != nil && app.NativeFilePickerHook == nil {
							go func() {
								paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
									Parent:      win,
									Title:       app.TP("s3wb.upload_dir_btn"),
									ButtonLabel: app.TP("s3wb.upload_dir_btn"),
									Directory:   true,
									Multiple:    true,
								})
								if err != nil || len(paths) == 0 {
									return
								}
								app.PostUI(func() {
									for _, dirP := range paths {
										uploadLocalFileToVFSWorkbench(app, st, vfs, dirP)
									}
								})
							}()
							return
						}
						app.OpenVisualFilePicker(PickerOpenDir, app.TP("s3wb.upload_dir_btn"), "", nil, func(chosenDir string) {
							uploadLocalFileToVFSWorkbench(app, st, vfs, chosenDir)
						})
					})

				ui.Button(app.T("s3wb.mkdir_btn")).OnClick(func() {
					st.MkdirOpen.Update(func(v bool) bool { return !v })
					st.RenameOpen.Set(false)
				})

				ui.Button(app.T("s3wb.download_btn")).
					Disabled(!hasSel || selEntry.IsDir).
					OnClick(func() {
						if hasSel && !selEntry.IsDir {
							downloadVFSWorkbenchObject(app, st, vfs, selEntry)
						}
					})

				ui.Button(app.T("s3wb.edit_btn")).
					Disabled(!hasSel || selEntry.IsDir).
					OnClick(func() {
						if hasSel && !selEntry.IsDir {
							app.OpenVFSFileInBuiltInEditorExplicit(vfs, selEntry.Path, selEntry.Name, selEntry.Size)
						}
					})

				if isS3 && s3Sess != nil {
					ui.Button(app.T("s3wb.share_btn")).
						Disabled(!hasSel || selEntry.IsDir).
						OnClick(func() {
							if hasSel && !selEntry.IsDir {
								generateS3WorkbenchPresignedLink(app, st, s3Sess, selEntry.Path, false)
							}
						})

					ui.Button(app.T("s3wb.copy_uri_btn")).
						Disabled(!hasSel).
						OnClick(func() {
							if !hasSel {
								return
							}
							s3URI := formatCanonicalS3ObjectURI(s3Sess, selEntry.Path, selEntry.IsDir)
							app.CopyTextToClipboard(s3URI)
							st.StatusText.Set("Copied " + s3URI)
						})
				}

				ui.Button(app.T("s3wb.rename_btn")).
					Disabled(!hasSel || atS3AccountRoot).
					OnClick(func() {
						if !hasSel {
							return
						}
						st.RenameFrom.Set(selEntry.Path)
						st.RenameDraft.Set(selEntry.Name)
						st.RenameOpen.Set(true)
						st.MkdirOpen.Set(false)
					})

				ui.Button(app.T("s3wb.delete_btn")).
					Disabled(!hasSel).
					OnClick(func() {
						if !hasSel {
							return
						}
						deleteVFSWorkbenchEntry(app, st, vfs, s3Sess, selEntry)
					})

				ui.Spacer()
				GhostPillButton(app.T("panel.filer"), app.TP("panel.filer"), false, func() {
					app.RevealPanel(PanelFiler)
					app.BindFilerToVFS(vfs, st.CurrentDir.Peek())
				})
			})
		})

		// Inline New Folder / New Bucket Bar
		ui.Show(st.MkdirOpen, func() {
			submitMkdir := func() {
				name := strings.Trim(strings.TrimSpace(st.MkdirDraft.Peek()), "/")
				if name == "" {
					return
				}
				curDir := st.CurrentDir.Peek()
				target := path.Join(curDir, name)
				st.MkdirOpen.Set(false)
				st.MkdirDraft.Set("")
				st.Loading.Set(true)
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					err := vfs.MkdirAll(ctx, target, 0755)
					app.PostUI(func() {
						st.Loading.Set(false)
						if err != nil {
							st.ErrorText.Set(err.Error())
							return
						}
						st.StatusText.Set("Created " + target)
						refreshS3WorkbenchTab(app, st, vfs, curDir, curDir == "/")
					})
				}()
			}
			ui.Row().Style(s.Width(s.Fill), s.Padding(6, 10), s.Gap(6), s.Align(s.Center), s.Background(s.Palette.Surface), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border)).Children(func() {
				ui.Text(app.T("s3wb.mkdir_btn")+":").Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
				ui.TextInput(st.MkdirDraft).Placeholder(app.T("s3wb.mkdir_ph")).OnSubmit(submitMkdir).Style(s.Width(240))
				ui.PrimaryButton("OK").OnClick(submitMkdir)
				ui.Button(app.T("conn.cancel")).OnClick(func() { st.MkdirOpen.Set(false) })
			})
		})

		// Inline Rename Bar
		ui.Show(st.RenameOpen, func() {
			submitRename := func() {
				oldP := st.RenameFrom.Peek()
				newName := strings.Trim(strings.TrimSpace(st.RenameDraft.Peek()), "/")
				if oldP == "" || newName == "" {
					return
				}
				newP := path.Join(path.Dir(oldP), newName)
				st.RenameOpen.Set(false)
				st.Loading.Set(true)
				curDir := st.CurrentDir.Peek()
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					err := vfs.Rename(ctx, oldP, newP)
					app.PostUI(func() {
						st.Loading.Set(false)
						if err != nil {
							st.ErrorText.Set(err.Error())
							return
						}
						st.StatusText.Set("Renamed → " + newName)
						refreshS3WorkbenchTab(app, st, vfs, curDir, false)
					})
				}()
			}
			ui.Row().Style(s.Width(s.Fill), s.Padding(6, 10), s.Gap(6), s.Align(s.Center), s.Background(s.Palette.Surface), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border)).Children(func() {
				ui.Text(app.T("s3wb.rename_btn")+":").Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
				ui.TextInput(st.RenameDraft).OnSubmit(submitRename).Style(s.Width(260))
				ui.PrimaryButton("OK").OnClick(submitRename)
				ui.Button(app.T("conn.cancel")).OnClick(func() { st.RenameOpen.Set(false) })
			})
		})

		// Live Byte-Level Upload / Download Visual Progress Bar
		RenderInlineTransferProgressBar(S3TransferProgressState(st))

		// Status / Error Banner
		ui.Dynamic(func() {
			errTxt := st.ErrorText.Get()
			statTxt := st.StatusText.Get()
			if errTxt == "" && statTxt == "" {
				return
			}
			ui.Row().Style(s.Width(s.Fill), s.Padding(5, 12), s.Align(s.Center), s.Background(s.Palette.Surface), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border)).Children(func() {
				if errTxt != "" {
					ui.Text(errTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger), s.Grow(1))
					GhostIconButton(IconClose, "Dismiss", false, func() { st.ErrorText.Set("") })
				} else {
					ui.Text(statTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Grow(1))
					GhostIconButton(IconClose, "Dismiss", false, func() { st.StatusText.Set("") })
				}
			})
		})

		// 2. Clickable Sortable Column Headers + Virtualized Scrollable Object Rows
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curBy := st.SortBy.Get()
			curDesc := st.SortDesc.Get()
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(28),
				s.Padding(0, 12),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				RenderSortableHeaderCell(app.T("filer.col_name"), "name", curBy, curDesc, 0, true, false, func() {
					CycleCustomSortColumn(st.SortBy, st.SortDesc, "name", false)
				})
				RenderSortableHeaderCell(app.T("filer.col_size"), "size", curBy, curDesc, 92, false, false, func() {
					CycleCustomSortColumn(st.SortBy, st.SortDesc, "size", true)
				})
				RenderSortableHeaderCell(app.T("filer.col_mtime"), "mtime", curBy, curDesc, 132, false, false, func() {
					CycleCustomSortColumn(st.SortBy, st.SortDesc, "mtime", true)
				})
				ui.Text("Actions").Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Width(210), s.Shrink(0))
			})
		})

		filteredEntriesMemo := ui.NewMemoFunc(func() []protocol.FileEntry {
			q := strings.ToLower(strings.TrimSpace(st.FilterQuery.Get()))
			all := st.Entries.Get()
			sBy := st.SortBy.Get()
			sDesc := st.SortDesc.Get()
			out := make([]protocol.FileEntry, 0, len(all))
			for _, e := range all {
				if q == "" || ContainsFoldFast(e.Name, q) {
					out = append(out, e)
				}
			}
			return SortVFSFileEntries(out, sBy, sDesc)
		}, nil)

		ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				curDir := st.CurrentDir.Get()
				if curDir == "/" {
					return
				}
				parent := path.Dir(strings.TrimRight(curDir, "/"))
				if parent == "" || parent == "." {
					parent = "/"
				}
				ui.Box().Style(s.Width(s.Fill), s.Padding(4, 6, 0, 6)).Children(func() {
					ui.Row().
						OnClick(func() {
							refreshS3WorkbenchTab(app, st, vfs, parent, parent == "/")
						}).
						Style(
							s.Width(s.Fill),
							s.Padding(5, 8),
							s.Gap(8),
							s.Align(s.Center),
							s.Radius(4),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).Children(func() {
						ui.Icon(IconArrowUp).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.TextMuted))
						ui.Text("..").Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold), s.Grow(1))
						ui.Text("<UP>").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(92))
						ui.Box().Style(s.Width(350))
					})
				})
			})

			ui.Show(func() bool { return len(filteredEntriesMemo.Get()) == 0 }, func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					curDir := st.CurrentDir.Get()
					atS3AccountRoot := isS3 && s3Sess != nil && s3Sess.ScopedBucket() == "" && curDir == "/"
					hint := app.T("s3wb.empty_dir")
					if atS3AccountRoot {
						hint = app.T("s3wb.select_bkt_hint")
					}
					ui.Box().Style(s.Padding(24, 16), s.Width(s.Fill)).Children(func() {
						ui.Text(hint).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					})
				})
			})

			ui.Show(func() bool { return len(filteredEntriesMemo.Get()) > 0 }, func() {
				ui.List(
					filteredEntriesMemo,
					func(ent protocol.FileEntry) string { return ent.Path },
					func(ent protocol.FileEntry, _ ui.ListRow) {
						isSelMemo := ui.NewMemoFunc(func() bool {
							return st.SelectedPath.Get() == ent.Path
						}, nil)
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							curDir := st.CurrentDir.Peek()
							atS3AccountRoot := isS3 && s3Sess != nil && s3Sess.ScopedBucket() == "" && curDir == "/"
							isSel := isSelMemo.Get()
							rowBg := s.Transparent
							if isSel {
								rowBg = s.Palette.SurfaceHover
							}
							szStr := formatByteCount(uint64(max(int64(0), ent.Size)))
							if ent.IsDir {
								if atS3AccountRoot {
									szStr = "<BUCKET>"
								} else {
									szStr = "<DIR>"
								}
							}
							modStr := "-"
							if !ent.ModTime.IsZero() {
								modStr = ent.ModTime.Format("2006-01-02 15:04")
							}

							ui.Row().
								OnClick(func() {
									if ent.IsDir {
										refreshS3WorkbenchTab(app, st, vfs, ent.Path, false)
										return
									}
									st.SelectedPath.Set(ent.Path)
								}).
								ContextMenu(func(m *ui.Menu) {
									if ent.IsDir {
										m.Item(app.TP("s3mgr.open_filer")).OnClick(func() {
											refreshS3WorkbenchTab(app, st, vfs, ent.Path, false)
										})
										if !atS3AccountRoot {
											m.Item(app.TP("s3wb.download_btn")).OnClick(func() {
												downloadVFSWorkbenchFolder(app, st, vfs, ent)
											})
										}
									} else {
										m.Item(app.TP("s3wb.download_btn")).OnClick(func() {
											downloadVFSWorkbenchObject(app, st, vfs, ent)
										})
										m.Item(app.TP("s3wb.edit_btn")).OnClick(func() {
											app.OpenVFSFileInBuiltInEditorExplicit(vfs, ent.Path, ent.Name, ent.Size)
										})
										if isS3 && s3Sess != nil {
											m.Item(app.TP("s3wb.share_btn")).OnClick(func() {
												generateS3WorkbenchPresignedLink(app, st, s3Sess, ent.Path, false)
											})
											m.Item(app.TP("s3mgr.presign_put_btn")).OnClick(func() {
												generateS3WorkbenchPresignedLink(app, st, s3Sess, ent.Path, true)
											})
										}
									}
									if isS3 && s3Sess != nil {
										m.Item(app.TP("s3wb.copy_uri_btn")).OnClick(func() {
											u := formatCanonicalS3ObjectURI(s3Sess, ent.Path, ent.IsDir)
											app.CopyTextToClipboard(u)
											st.StatusText.Set("Copied " + u)
										})
									}
									if !atS3AccountRoot {
										m.Item(app.TP("s3wb.rename_btn")).OnClick(func() {
											st.SelectedPath.Set(ent.Path)
											st.RenameFrom.Set(ent.Path)
											st.RenameDraft.Set(ent.Name)
											st.RenameOpen.Set(true)
										})
									}
									m.Separator()
									m.Item(app.TP("s3wb.delete_btn")).Danger().OnClick(func() {
										deleteVFSWorkbenchEntry(app, st, vfs, s3Sess, ent)
									})
								}).
								Style(
									s.Width(s.Fill),
									s.Padding(5, 8),
									s.Gap(8),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(rowBg),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).Children(func() {
								ic := IconFile
								icCol := s.Palette.TextMuted
								if ent.IsDir {
									ic = IconFolder
									icCol = s.Hex("#f59e0b")
								}
								ui.Icon(ic).Style(s.Width(13.5), s.Height(13.5), s.TextColor(icCol), s.Shrink(0))
								ui.Text(ent.Name).Style(s.Font("monospace"), s.FontSize(12), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
								ui.Text(szStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(92), s.Shrink(0))
								ui.Text(modStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(132), s.Shrink(0))

								// Inline Row Quick Actions
								ui.Row().Style(s.Width(210), s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
									if ent.IsDir {
										GhostPillButton(app.T("s3mgr.open_filer"), ent.Path, false, func() {
											refreshS3WorkbenchTab(app, st, vfs, ent.Path, false)
										})
										if !atS3AccountRoot {
											GhostPillButton(app.T("s3wb.download_btn"), ent.Path, false, func() {
												downloadVFSWorkbenchFolder(app, st, vfs, ent)
											})
										}
										GhostPillButton(app.T("s3wb.delete_btn"), ent.Path, false, func() {
											deleteVFSWorkbenchEntry(app, st, vfs, s3Sess, ent)
										})
									} else {
										GhostPillButton(app.T("s3wb.download_btn"), ent.Name, false, func() {
											downloadVFSWorkbenchObject(app, st, vfs, ent)
										})
										if isS3 && s3Sess != nil {
											GhostPillButton(app.T("s3wb.share_btn"), ent.Name, false, func() {
												st.SelectedPath.Set(ent.Path)
												generateS3WorkbenchPresignedLink(app, st, s3Sess, ent.Path, false)
											})
										}
										GhostPillButton(app.T("s3wb.edit_btn"), ent.Name, false, func() {
											app.OpenVFSFileInBuiltInEditorExplicit(vfs, ent.Path, ent.Name, ent.Size)
										})
										GhostPillButton("×", app.TP("s3wb.delete_btn"), false, func() {
											deleteVFSWorkbenchEntry(app, st, vfs, s3Sess, ent)
										})
									}
								})
							})
						})
					},
				).
					EstimatedRowHeight(32).
					Overscan(8).
					RowLabel(func(ent protocol.FileEntry) string { return ent.Name }).
					KeepOffset(true).
					Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(4, 10, 4, 6), s.Gap(2))
			})
		})

		// 3. Bottom S3 Object Inspector & Presigned URL Footer (when S3 tab is active)
		if isS3 && s3Sess != nil {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				entries := st.Entries.Get()
				selEntry, hasSel := resolveSelectedVFSEntry(entries, st.SelectedPath.Get())
				presigned := st.PresignedURL.Get()

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(6, 12),
					s.Gap(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
						if hasSel && !selEntry.IsDir {
							s3URI := formatCanonicalS3ObjectURI(s3Sess, selEntry.Path, false)
							ui.Text(s3URI+"  ·  "+formatByteCount(uint64(max(int64(0), selEntry.Size)))).
								Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
						} else {
							ui.Text(app.T("s3mgr.presign_title")).
								Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Grow(1))
						}
						ui.Select(st.PresignTTL, []string{"15m", "1h", "24h", "168h"}).Style(s.Width(88), s.MinWidth(0))
						ui.Button(app.T("s3mgr.presign_btn")).
							Disabled(!hasSel || selEntry.IsDir).
							OnClick(func() {
								if hasSel && !selEntry.IsDir {
									generateS3WorkbenchPresignedLink(app, st, s3Sess, selEntry.Path, false)
								}
							})
					})
					if presigned != "" {
						ui.Text(presigned).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
			})
		}
	})
}

func formatCanonicalS3ObjectURI(s3Sess *protocol.S3VFSSession, vfsPath string, isDir bool) string {
	norm := normalizeWorkbenchVFSPath(vfsPath)
	var u string
	if scoped := s3Sess.ScopedBucket(); scoped != "" {
		trimmed := strings.TrimPrefix(norm, "/")
		if trimmed == "" {
			u = "s3://" + scoped + "/"
		} else {
			u = "s3://" + scoped + "/" + trimmed
		}
	} else {
		u = "s3:/" + norm
	}
	if isDir && !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

func deleteVFSWorkbenchEntry(
	app *AppState,
	st *S3WorkbenchTabState,
	vfs protocol.VFSSession,
	s3Sess *protocol.S3VFSSession,
	ent protocol.FileEntry,
) {
	curDir := st.CurrentDir.Peek()
	atS3AccountRoot := s3Sess != nil && s3Sess.ScopedBucket() == "" && curDir == "/"
	if atS3AccountRoot {
		deleteBucketFromS3Workbench(app, st, vfs, s3Sess, ent.Name, false)
		return
	}
	st.Loading.Set(true)
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		err := vfs.Remove(ctx, ent.Path, ent.IsDir)
		app.PostUI(func() {
			st.Loading.Set(false)
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.StatusText.Set("Deleted " + ent.Name)
			refreshS3WorkbenchTab(app, st, vfs, curDir, false)
		})
	}()
}
