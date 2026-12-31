/**
 * @file filer_advanced_view.go
 * @brief Advanced SFTP/VFS Filer dialogs: Remote File & Content Search, Local-to-Remote Directory Diff & Incremental Sync,
 *        POSIX Symbolic Link Creator, and 1-click `.tar.gz` Archive Pack-Download & Upload-Extract.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vfsops"
)

// FilerAdvancedUIState holds reactive state for Filer's Search, Directory Diff & Sync, and Symlink dialogs.
type FilerAdvancedUIState struct {
	// 1. Remote / Local File & Content Search Modal
	SearchOpen    *ui.Signal[bool]
	SearchRoot    *ui.Signal[string]
	SearchName    *ui.Signal[string]
	SearchContent *ui.Signal[string]
	SearchBusy    *ui.Signal[bool]
	SearchHits    *ui.Signal[[]vfsops.SearchHit]
	SearchStatus  *ui.Signal[string]

	// 2. Local <-> Remote Directory Diff & Incremental Sync Modal
	SyncOpen      *ui.Signal[bool]
	SyncLocalDir  *ui.Signal[string]
	SyncRemoteDir *ui.Signal[string]
	SyncDirection *ui.Signal[string] // "bidirectional_newer", "push_local_to_remote", "pull_remote_to_local"
	SyncBusy      *ui.Signal[bool]
	SyncDiffs     *ui.Signal[[]vfsops.DiffEntry]
	SyncStatus    *ui.Signal[string]

	// 3. Create Symbolic Link Modal
	SymlinkOpen   *ui.Signal[bool]
	SymlinkTarget *ui.Signal[string]
	SymlinkPath   *ui.Signal[string]

	searchMu     sync.Mutex
	searchCancel context.CancelFunc
	searchSeq    atomic.Uint64

	syncMu     sync.Mutex
	syncCancel context.CancelFunc
	syncSeq    atomic.Uint64
}

// NewFilerAdvancedUIState constructs reactive state for Filer's advanced operations.
func NewFilerAdvancedUIState() *FilerAdvancedUIState {
	return &FilerAdvancedUIState{
		SearchOpen:    ui.NewSignal(false),
		SearchRoot:    ui.NewSignal(""),
		SearchName:    ui.NewSignal("*"),
		SearchContent: ui.NewSignal(""),
		SearchBusy:    ui.NewSignal(false),
		SearchHits:    ui.NewSignalFunc([]vfsops.SearchHit{}, nil),
		SearchStatus:  ui.NewSignal(""),

		SyncOpen:      ui.NewSignal(false),
		SyncLocalDir:  ui.NewSignal(""),
		SyncRemoteDir: ui.NewSignal(""),
		SyncDirection: ui.NewSignal(string(vfsops.SyncBidirectional)),
		SyncBusy:      ui.NewSignal(false),
		SyncDiffs:     ui.NewSignalFunc([]vfsops.DiffEntry{}, nil),
		SyncStatus:    ui.NewSignal(""),

		SymlinkOpen:   ui.NewSignal(false),
		SymlinkTarget: ui.NewSignal(""),
		SymlinkPath:   ui.NewSignal(""),
	}
}

// OpenFilerSearchModal opens the recursive filename & content search dialog anchored at Filer's current directory.
func (a *AppState) OpenFilerSearchModal() {
	if a == nil || a.FilerAdv == nil {
		return
	}
	a.FilerAdv.SearchRoot.Set(a.FilerDir.Peek())
	a.FilerAdv.SearchStatus.Set("")
	a.FilerAdv.SearchOpen.Set(true)
}

// StopFilerSearch cancels any running recursive file/content search and resets busy state.
func (a *AppState) StopFilerSearch() {
	if a == nil || a.FilerAdv == nil {
		return
	}
	st := a.FilerAdv
	st.searchSeq.Add(1)
	st.searchMu.Lock()
	cancel := st.searchCancel
	st.searchCancel = nil
	st.searchMu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.SearchBusy.Set(false)
	st.SearchStatus.Set("Search cancelled.")
}

// RunFilerSearch executes recursive filename and optional content search on the active VFS or local folder.
func (a *AppState) RunFilerSearch() {
	if a == nil || a.FilerAdv == nil || a.FilerAdv.SearchBusy.Peek() {
		return
	}
	st := a.FilerAdv
	root := strings.TrimSpace(st.SearchRoot.Peek())
	if root == "" {
		root = a.FilerDir.Peek()
	}
	nameQ := strings.TrimSpace(st.SearchName.Peek())
	contentQ := strings.TrimSpace(st.SearchContent.Peek())
	isRemote := a.IsRemoteFiler()
	vfs := a.activeVFS

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	runID := st.searchSeq.Add(1)
	st.searchMu.Lock()
	if st.searchCancel != nil {
		st.searchCancel()
	}
	st.searchCancel = cancel
	st.searchMu.Unlock()

	st.SearchBusy.Set(true)
	st.SearchStatus.Set("Searching...")

	go func() {
		defer cancel()

		var hits []vfsops.SearchHit
		var err error
		if isRemote && vfs != nil {
			hits, err = vfsops.SearchVFS(ctx, vfs, root, nameQ, contentQ, 200)
		} else {
			hits, err = vfsops.SearchLocal(ctx, root, nameQ, contentQ, 200)
		}

		a.PostUI(func() {
			if st.searchSeq.Load() != runID {
				return
			}
			st.searchMu.Lock()
			st.searchCancel = nil
			st.searchMu.Unlock()
			st.SearchBusy.Set(false)
			if err != nil {
				if ctx.Err() == context.Canceled {
					st.SearchStatus.Set("Search cancelled.")
					return
				}
				st.SearchStatus.Set("Search error: " + err.Error())
				return
			}
			st.SearchHits.Set(hits)
			st.SearchStatus.Set(fmt.Sprintf("Matched %d result(s)", len(hits)))
		})
	}()
}

// OpenDirectorySyncModal opens the Local <-> Remote Directory Diff & Incremental Sync dialog.
func (a *AppState) OpenDirectorySyncModal() {
	if a == nil || a.FilerAdv == nil {
		return
	}
	localDir := a.localFilerDir
	if strings.TrimSpace(localDir) == "" {
		localDir, _ = os.Getwd()
	}
	remoteDir := "/"
	if a.IsRemoteFiler() {
		remoteDir = a.FilerDir.Peek()
	} else if rVFS := a.ActiveTabRemoteVFS(); rVFS != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if wd, err := rVFS.Pwd(ctx); err == nil && wd != "" {
			remoteDir = wd
		}
		cancel()
	}
	a.FilerAdv.SyncLocalDir.Set(localDir)
	a.FilerAdv.SyncRemoteDir.Set(remoteDir)
	a.FilerAdv.SyncDiffs.Set(nil)
	a.FilerAdv.SyncStatus.Set("")
	a.FilerAdv.SyncOpen.Set(true)
}

// StopDirectorySync cancels any running directory diff scan or incremental sync and resets busy state.
func (a *AppState) StopDirectorySync() {
	if a == nil || a.FilerAdv == nil {
		return
	}
	st := a.FilerAdv
	st.syncSeq.Add(1)
	st.syncMu.Lock()
	cancel := st.syncCancel
	st.syncCancel = nil
	st.syncMu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.SyncBusy.Set(false)
	st.SyncStatus.Set("Sync cancelled.")
}

// ComputeDirectorySyncDiff compares `SyncLocalDir` and `SyncRemoteDir` and populates `SyncDiffs`.
func (a *AppState) ComputeDirectorySyncDiff() {
	if a == nil || a.FilerAdv == nil || a.FilerAdv.SyncBusy.Peek() {
		return
	}
	st := a.FilerAdv
	vfs := a.activeVFS
	if vfs == nil {
		vfs = a.ActiveTabRemoteVFS()
	}
	if vfs == nil {
		st.SyncStatus.Set("Connect an SSH/SFTP/FTP session first to compare local and remote folders.")
		return
	}
	lDir := strings.TrimSpace(st.SyncLocalDir.Peek())
	rDir := strings.TrimSpace(st.SyncRemoteDir.Peek())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	runID := st.syncSeq.Add(1)
	st.syncMu.Lock()
	if st.syncCancel != nil {
		st.syncCancel()
	}
	st.syncCancel = cancel
	st.syncMu.Unlock()

	st.SyncBusy.Set(true)
	st.SyncStatus.Set("Comparing directory trees...")

	go func() {
		defer cancel()
		diffs, err := vfsops.CompareDirectories(ctx, lDir, vfs, rDir, false, 6)
		a.PostUI(func() {
			if st.syncSeq.Load() != runID {
				return
			}
			st.syncMu.Lock()
			st.syncCancel = nil
			st.syncMu.Unlock()
			st.SyncBusy.Set(false)
			if err != nil {
				if ctx.Err() == context.Canceled {
					st.SyncStatus.Set("Compare cancelled.")
					return
				}
				st.SyncStatus.Set("Compare error: " + err.Error())
				return
			}
			st.SyncDiffs.Set(diffs)
			if len(diffs) == 0 {
				st.SyncStatus.Set("Directories are in sync (0 differences found).")
			} else {
				st.SyncStatus.Set(fmt.Sprintf("Found %d difference(s).", len(diffs)))
			}
		})
	}()
}

// ExecuteDirectorySync applies incremental synchronization across computed differences.
func (a *AppState) ExecuteDirectorySync() {
	if a == nil || a.FilerAdv == nil || a.FilerAdv.SyncBusy.Peek() {
		return
	}
	st := a.FilerAdv
	vfs := a.activeVFS
	if vfs == nil {
		vfs = a.ActiveTabRemoteVFS()
	}
	if vfs == nil {
		st.SyncStatus.Set("No active remote VFS session.")
		return
	}
	lDir := strings.TrimSpace(st.SyncLocalDir.Peek())
	rDir := strings.TrimSpace(st.SyncRemoteDir.Peek())
	mode := vfsops.SyncDirection(st.SyncDirection.Peek())
	diffs := st.SyncDiffs.Peek()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	runID := st.syncSeq.Add(1)
	st.syncMu.Lock()
	if st.syncCancel != nil {
		st.syncCancel()
	}
	st.syncCancel = cancel
	st.syncMu.Unlock()

	st.SyncBusy.Set(true)
	st.SyncStatus.Set("Synchronizing...")

	go func() {
		defer cancel()
		var err error
		if len(diffs) == 0 {
			diffs, err = vfsops.CompareDirectories(ctx, lDir, vfs, rDir, false, 6)
			if err != nil {
				a.PostUI(func() {
					if st.syncSeq.Load() != runID {
						return
					}
					st.syncMu.Lock()
					st.syncCancel = nil
					st.syncMu.Unlock()
					st.SyncBusy.Set(false)
					if ctx.Err() == context.Canceled {
						st.SyncStatus.Set("Sync cancelled.")
						return
					}
					st.SyncStatus.Set("Compare error: " + err.Error())
				})
				return
			}
		}
		advProg := a.FilerAdvTransferProgressState()
		var plannedBytes int64
		for _, d := range diffs {
			plannedBytes += max(d.LocalSize, d.RemoteSize)
		}
		a.UpdateLiveTransferProgress("Sync ⇄ "+filepath.Base(lDir), 0, max(int64(1), plannedBytes), 0, advProg)
		sum, sErr := vfsops.SyncDirectories(ctx, lDir, vfs, rDir, diffs, mode)
		a.CompleteLiveTransferProgress("Sync ⇄ "+filepath.Base(lDir), sum.BytesMoved, sErr, advProg)
		var remDiffs []vfsops.DiffEntry
		if ctx.Err() == nil {
			remDiffs, _ = vfsops.CompareDirectories(ctx, lDir, vfs, rDir, false, 6)
		}
		a.PostUI(func() {
			if st.syncSeq.Load() != runID {
				return
			}
			st.syncMu.Lock()
			st.syncCancel = nil
			st.syncMu.Unlock()
			st.SyncBusy.Set(false)
			if sErr != nil {
				if ctx.Err() == context.Canceled {
					st.SyncStatus.Set("Sync cancelled.")
					return
				}
				st.SyncStatus.Set("Sync error: " + sErr.Error())
				return
			}
			st.SyncDiffs.Set(remDiffs)
			msg := fmt.Sprintf("Sync complete: uploaded %d, downloaded %d (%s)", sum.Uploaded, sum.Downloaded, formatByteCount(uint64(sum.BytesMoved)))
			st.SyncStatus.Set(msg)
			a.StatusBanner.Set(msg)
			a.RefreshFiler("")
		})
	}()
}

// OpenCreateSymlinkModal opens the symbolic-link creation dialog pre-filled with the selected Filer item.
func (a *AppState) OpenCreateSymlinkModal(targetPath string) {
	if a == nil || a.FilerAdv == nil {
		return
	}
	t := strings.TrimSpace(targetPath)
	if t == "" {
		t = strings.TrimSpace(a.SelectedFile.Peek())
	}
	dir := a.FilerDir.Peek()
	var linkSuggest string
	if t != "" {
		if a.IsRemoteFiler() {
			linkSuggest = path.Join(dir, path.Base(t)+"-link")
		} else {
			linkSuggest = filepath.Join(dir, filepath.Base(t)+"-link")
		}
	} else {
		if a.IsRemoteFiler() {
			linkSuggest = path.Join(dir, "new-link")
		} else {
			linkSuggest = filepath.Join(dir, "new-link")
		}
	}
	a.FilerAdv.SymlinkTarget.Set(t)
	a.FilerAdv.SymlinkPath.Set(linkSuggest)
	a.FilerAdv.SymlinkOpen.Set(true)
}

// ApplyCreateSymlink creates a symbolic link either over `SymlinkCapableVFS` (remote SFTP/SSH) or `os.Symlink` (local).
func (a *AppState) ApplyCreateSymlink() error {
	if a == nil || a.FilerAdv == nil {
		return fmt.Errorf("symlink state unavailable")
	}
	target := strings.TrimSpace(a.FilerAdv.SymlinkTarget.Peek())
	linkP := strings.TrimSpace(a.FilerAdv.SymlinkPath.Peek())
	if target == "" || linkP == "" {
		return fmt.Errorf("both target path and symlink path are required")
	}

	var err error
	if a.IsRemoteFiler() && a.activeVFS != nil {
		symCap, ok := a.activeVFS.(vfsops.SymlinkCapableVFS)
		if !ok {
			err = fmt.Errorf("protocol %s does not support POSIX symbolic links", a.activeVFS.Protocol())
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			err = symCap.CreateSymlink(ctx, target, linkP)
			cancel()
		}
	} else {
		err = os.Symlink(target, linkP)
	}
	if err != nil {
		a.StatusBanner.Set("Symlink failed: " + err.Error())
		return err
	}
	a.FilerAdv.SymlinkOpen.Set(false)
	a.StatusBanner.Set("Created symlink: " + linkP + " -> " + target)
	a.RefreshFiler("")
	return nil
}

// PackRemoteFilerTargetToTarGz streams `remoteTarget` (file or folder) from the active remote VFS into a local `.tar.gz` archive.
func (a *AppState) PackRemoteFilerTargetToTarGz(remoteTarget, localDestTarGz string) {
	if a == nil {
		return
	}
	vfs := a.activeVFS
	if vfs == nil {
		vfs = a.ActiveTabRemoteVFS()
	}
	if vfs == nil {
		a.StatusBanner.Set("Pack .tar.gz requires an active remote SFTP/SSH/FTP VFS session.")
		return
	}
	rPath := strings.TrimSpace(remoteTarget)
	if rPath == "" {
		rPath = strings.TrimSpace(a.SelectedFile.Peek())
	}
	if rPath == "" {
		rPath = strings.TrimSpace(a.FilerDir.Peek())
	}
	dest := strings.TrimSpace(localDestTarGz)
	if dest == "" {
		base := path.Base(strings.TrimRight(rPath, "/"))
		if base == "" || base == "/" || base == "." {
			base = "remote-archive"
		}
		dest = filepath.Join(a.defaultExportDir(), fmt.Sprintf("%s-%s.tar.gz", base, time.Now().Format("20060102-150405")))
	}

	a.StatusBanner.Set("Packing remote " + rPath + " -> " + filepath.Base(dest) + " ...")
	advProg := a.FilerAdvTransferProgressState()
	a.UpdateLiveTransferProgress("TAR.GZ ↓ "+filepath.Base(dest), 0, 0, 0, advProg)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		count, bytesPacked, err := vfsops.PackRemoteToTarGz(ctx, vfs, rPath, dest)
		a.CompleteLiveTransferProgress("TAR.GZ ↓ "+filepath.Base(dest), bytesPacked, err, advProg)
		a.PostUI(func() {
			if err != nil {
				a.StatusBanner.Set("Pack .tar.gz error: " + err.Error())
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Packed %d file(s) (%s) -> %s", count, formatByteCount(uint64(bytesPacked)), dest))
		})
	}()
}

// ExtractLocalTarGzToActiveRemote unpacks a local `.tar.gz` archive directly into Filer's remote directory.
func (a *AppState) ExtractLocalTarGzToActiveRemote(localTarGz, remoteDestDir string) {
	if a == nil {
		return
	}
	vfs := a.activeVFS
	if vfs == nil {
		vfs = a.ActiveTabRemoteVFS()
	}
	if vfs == nil {
		a.StatusBanner.Set("Extract .tar.gz requires an active remote VFS session.")
		return
	}
	rDest := strings.TrimSpace(remoteDestDir)
	if rDest == "" {
		rDest = a.FilerDir.Peek()
	}
	a.StatusBanner.Set("Extracting " + filepath.Base(localTarGz) + " -> " + rDest + " ...")
	advProg := a.FilerAdvTransferProgressState()
	var arcSize int64
	if fi, sErr := os.Stat(localTarGz); sErr == nil {
		arcSize = fi.Size()
	}
	a.UpdateLiveTransferProgress("TAR.GZ ↑ "+filepath.Base(localTarGz), 0, arcSize, 0, advProg)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		count, bytesExt, err := vfsops.ExtractLocalTarGzToRemote(ctx, localTarGz, vfs, rDest)
		a.CompleteLiveTransferProgress("TAR.GZ ↑ "+filepath.Base(localTarGz), max(arcSize, bytesExt), err, advProg)
		a.PostUI(func() {
			if err != nil {
				a.StatusBanner.Set("Extract .tar.gz error: " + err.Error())
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Extracted %d file(s) (%s) into %s", count, formatByteCount(uint64(bytesExt)), rDest))
			a.RefreshFiler("")
		})
	}()
}

// RenderFilerAdvancedModals mounts Filer's Search, Directory Diff & Sync, and Create Symlink modal dialogs.
func RenderFilerAdvancedModals(app *AppState) {
	if app == nil || app.FilerAdv == nil {
		return
	}
	st := app.FilerAdv

	// 1. Remote & Local File + Content Search Modal (Unified Transfer & Sync Center Tab 5)
	ui.DialogBase(st.SearchOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "xfercenter.title", 1060, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderTransferSyncCenterHeader(app, XferCenterTabSearch)

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("fileradv.root_dir")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.SearchRoot).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
							ui.Button(app.T("conn.browse")).OnClick(func() {
								app.OpenVisualFilePicker(PickerOpenDir, app.TP("fileradv.root_dir"), st.SearchRoot.Peek(), nil, func(chosen string) {
									st.SearchRoot.Set(chosen)
								})
							})
							GhostPillButton(app.T("fileshare.use_filer_dir"), app.FilerDir.Peek(), false, func() {
								st.SearchRoot.Set(app.FilerDir.Peek())
							})
						})
					})
					ui.Column().Style(s.Gap(3), s.Width(210), s.Shrink(0)).Children(func() {
						ui.Text(app.T("fileradv.name_glob")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.SearchName).Placeholder("*.conf, *.log, *").OnSubmit(func() { app.RunFilerSearch() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					for _, gl := range []string{"*", "*.conf", "*.log", "*.yaml", "*.json", "*.go"} {
						gItem := gl
						ChipButton(gItem, gItem, false, func() { st.SearchName.Set(gItem) })
					}
				})

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("fileradv.content_grep")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.SearchContent).Placeholder("Optional text inside files...").OnSubmit(func() { app.RunFilerSearch() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Dynamic(func() {
						if st.SearchBusy.Get() {
							ui.Button(app.T("filer.search_stop")).
								Style(s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger), s.FontWeight(s.Bold)).
								OnClick(func() { app.StopFilerSearch() })
						} else {
							ui.PrimaryButton(app.T("fileradv.run_search")).OnClick(func() { app.RunFilerSearch() })
						}
					})
				})

				ui.Show(func() bool { return st.SearchStatus.Get() != "" }, func() {
					ui.Text(st.SearchStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				})

				ui.Column().Style(
					s.Height(240),
					s.Width(s.Fill),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Overflow(s.Clip),
				).Children(func() {
					ui.Show(func() bool { return len(st.SearchHits.Get()) == 0 }, func() {
						RenderEmptyState(IconSearch, "", app.T("search.empty_hint"), nil)
					})
					hitKey := func(hit vfsops.SearchHit) string {
						return fmt.Sprintf("%s:%d:%s", hit.FullPath, hit.Line, hit.Snippet)
					}
					ui.List(st.SearchHits, hitKey, func(hit vfsops.SearchHit, _ ui.ListRow) {
						locLabel := hit.FullPath
						if hit.Line > 0 {
							locLabel = fmt.Sprintf("%s:%d", hit.FullPath, hit.Line)
						}
						ui.Row().Style(
							s.Justify(s.SpaceBetween),
							s.Align(s.Center),
							s.Padding(5, 8),
							s.Radius(4),
							s.Background(s.Palette.Surface),
							s.Gap(8),
							s.Width(s.Fill),
							s.MinWidth(0),
						).Children(func() {
							ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Text(locLabel).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
								if hit.Snippet != "" {
									ui.Text(hit.Snippet).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								}
							})
							GhostPillButton(app.T("filer.open_edit"), locLabel, true, func() {
								st.SearchOpen.Set(false)
								if hit.IsDir {
									app.RefreshFiler(hit.FullPath)
									return
								}
								var vfsForOpen = app.activeVFS
								if !app.IsRemoteFiler() {
									vfsForOpen = nil
								}
								app.OpenPathAtLineInBuiltInEditor(vfsForOpen, hit.FullPath, max(hit.Line, 1), 1)
							})
						})
					}).
						EstimatedRowHeight(40).
						Overscan(5).
						KeepOffset(true).
						Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(6, 10, 6, 6), s.Gap(4))
				})
			})
		})
	})

	// 2. Local <-> Remote Directory Diff & Incremental Sync Modal (Unified Transfer & Sync Center Tab 3)
	ui.DialogBase(st.SyncOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "xfercenter.title", 1060, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderTransferSyncCenterHeader(app, XferCenterTabDirSync)

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("fileradv.local_dir")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.SyncLocalDir).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
							ui.Button(app.T("conn.browse")).OnClick(func() {
								app.OpenVisualFilePicker(PickerOpenDir, app.TP("fileradv.local_dir"), st.SyncLocalDir.Peek(), nil, func(chosen string) {
									st.SyncLocalDir.Set(chosen)
								})
							})
						})
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("fileradv.remote_dir")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.SyncRemoteDir).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
							GhostPillButton(app.T("fileshare.use_filer_dir"), app.FilerDir.Peek(), false, func() {
								st.SyncRemoteDir.Set(app.FilerDir.Peek())
							})
						})
					})
				})

				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.SelectNamed(st.SyncDirection, []string{
						string(vfsops.SyncBidirectional),
						string(vfsops.SyncPushLocalToRemote),
						string(vfsops.SyncPullRemoteToLocal),
					}, func(v string) string {
						switch v {
						case string(vfsops.SyncPushLocalToRemote):
							return app.T("sync.mode_local_to_rem")
						case string(vfsops.SyncPullRemoteToLocal):
							return app.T("sync.mode_rem_to_local")
						default:
							return app.T("sync.mode_bidir_newer")
						}
					}).Style(s.Width(260))

					ui.Dynamic(func() {
						busy := st.SyncBusy.Get()
						ui.Row().Style(s.Gap(6)).Children(func() {
							if busy {
								ui.Button(app.T("filer.sync_stop")).
									Style(s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger), s.FontWeight(s.Bold)).
									OnClick(func() { app.StopDirectorySync() })
							} else {
								ui.Button(app.T("fileradv.compute_diff")).OnClick(func() {
									app.ComputeDirectorySyncDiff()
								})
								ui.PrimaryButton(app.T("fileradv.run_sync")).OnClick(func() {
									app.ExecuteDirectorySync()
								})
							}
						})
					})
				})

				RenderInlineTransferProgressBar(app.FilerAdvTransferProgressState())
				ui.Show(func() bool { return st.SyncStatus.Get() != "" }, func() {
					ui.Text(st.SyncStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				})

				ui.Dynamic(func() {
					diffs := st.SyncDiffs.Get()
					ui.ScrollView().Style(
					s.Height(230),
					s.Width(s.Fill),
					s.Padding(6, 10, 6, 6),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						if len(diffs) == 0 {
							RenderEmptyState(IconRefresh, "", app.T("sync.empty_hint"), nil)
						}
						for _, dItem := range diffs {
							d := dItem
							ui.Row().Style(
								s.Justify(s.SpaceBetween),
								s.Align(s.Center),
								s.Padding(4, 8),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(d.RelPath).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
									ui.Text(fmt.Sprintf("%s  (L:%d B / R:%d B)", strings.ToUpper(string(d.Status)), d.LocalSize, d.RemoteSize)).
										Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent))
									if !d.IsDir {
										GhostPillButton(app.T("diff.btn_short"), "Side-by-side text diff", false, func() {
											app.PreviewFilerSyncFileDiff(d.RelPath)
										})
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

	// 3. Create Symbolic Link Modal
	ui.DialogBase(st.SymlinkOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(20), s.Background(StudioModalBackdropColor()))
		ApplyCompactDialogPanelStyle(panel, 500)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Icon(IconLink).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
					ui.Text(func() string { return app.T("fileradv.symlink_title") }).Style(s.FontSize(14), s.FontWeight(s.Semibold))
				})
				GhostIconButton(IconClose, app.TP("conn.close"), false, func() { st.SymlinkOpen.Set(false) })
			})

			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("fileradv.symlink_target") }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(st.SymlinkTarget).Placeholder("/etc/nginx/sites-available/app.conf").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
					SecondaryButtonSM(func() string { return app.T("ui.browse_btn") }, func() {
						app.OpenVisualFilePicker(PickerOpenFile, app.TP("fileradv.symlink_target"), st.SymlinkTarget.Peek(), nil, func(chosen string) {
							st.SymlinkTarget.Set(chosen)
						})
					})
				})
			})
			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("fileradv.symlink_path") }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.SymlinkPath).Placeholder("/etc/nginx/sites-enabled/app.conf").OnSubmit(func() { _ = app.ApplyCreateSymlink() }).Style(s.Font("monospace"), s.Width(s.Fill))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				SecondaryButton(func() string { return app.T("conn.cancel") }, func() { st.SymlinkOpen.Set(false) })
				ui.PrimaryButton(func() string { return app.T("fileradv.create_symlink") }).OnClick(func() { _ = app.ApplyCreateSymlink() })
			})
		})
	})
}
