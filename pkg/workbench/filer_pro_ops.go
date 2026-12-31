/**
 * @file filer_pro_ops.go
 * @brief Multi-selection Filer state synchronization, directory Back/Forward history, Cross-FS Clipboard
 *        (Copy / Cut / Paste / Duplicate across Local FS and Remote VFS), batch file+folder upload/download,
 *        safe delete confirmation guard, New Empty File creation, cross-platform pure-Go `.zip` pack & extract
 *        (with Zip-Slip traversal guard), and Properties + Recursive Size + SHA-256 / MD5 Checksum modal.
 * @ingroup workbench
 */
package workbench

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
)

// FilerClipboardEntry stores one copied or cut file/folder item together with its origin path.
type FilerClipboardEntry struct {
	Name  string
	Path  string
	IsDir bool
	Size  int64
}

// FilerClipboardSnapshot represents the active Filer clipboard across Local FS or any Remote VFS session.
type FilerClipboardSnapshot struct {
	Entries   []FilerClipboardEntry
	SourceVFS protocol.VFSSession // nil indicates Local FS
	SourceDir string
	IsCut     bool
}

// FilerPropertiesSnapshot holds live metadata, recursive counts, and cryptographic checksums for the Properties modal.
type FilerPropertiesSnapshot struct {
	Title       string
	FullPath    string
	TypeLabel   string
	PermLabel   string
	ModLabel    string
	TotalBytes  int64
	FileCount   int
	DirCount    int
	IsSingleReg bool
	Computing   bool
	SHA256Hex   string
	MD5Hex      string
	ErrMsg      string
}

// FilerProState holds reactive signals and history stacks for Filer's multi-select and pro operations.
type FilerProState struct {
	CreateKind    *ui.Signal[string] // "folder" or "file"
	NewFileName   *ui.Signal[string]
	PendingDelete *ui.Signal[[]FilerItem]
	Clipboard     *ui.Signal[FilerClipboardSnapshot]

	CanBack    *ui.Signal[bool]
	CanForward *ui.Signal[bool]
	histMu     sync.Mutex
	backStack  []string
	fwdStack   []string
	curHistDir string
	inHistJump bool

	PropsOpen *ui.Signal[bool]
	PropsSnap *ui.Signal[FilerPropertiesSnapshot]
	propsMu   sync.Mutex
	propsCancel context.CancelFunc
}

// NewFilerProState initializes FilerProState with sensible defaults.
func NewFilerProState() *FilerProState {
	return &FilerProState{
		CreateKind:    ui.NewSignal("folder"),
		NewFileName:   ui.NewSignal(""),
		PendingDelete: ui.NewSignalFunc([]FilerItem{}, nil),
		Clipboard:     ui.NewSignalFunc(FilerClipboardSnapshot{}, nil),
		CanBack:       ui.NewSignal(false),
		CanForward:    ui.NewSignal(false),
		PropsOpen:     ui.NewSignal(false),
		PropsSnap:     ui.NewSignalFunc(FilerPropertiesSnapshot{}, nil),
	}
}

func joinTargetFSPath(isRemote bool, dir, elem string) string {
	if isRemote {
		base := strings.ReplaceAll(strings.TrimSpace(dir), `\`, "/")
		if base == "" {
			base = "/"
		}
		return path.Join(base, elem)
	}
	return filepath.Join(dir, elem)
}

func baseNameAnyFS(p string) string {
	norm := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/")
	if norm == "" || norm == "/" {
		return "root"
	}
	b := path.Base(norm)
	if b == "" || b == "." || b == "/" {
		return "item"
	}
	return b
}

// RecordFilerHistoryDir updates Filer's Back/Forward navigation stacks when a directory finishes loading.
func (a *AppState) RecordFilerHistoryDir(dir string) {
	if a == nil || a.FilerPro == nil {
		return
	}
	clean := cleanComparableDir(dir)
	if clean == "" {
		return
	}
	fp := a.FilerPro
	fp.histMu.Lock()
	if fp.curHistDir == "" {
		fp.curHistDir = dir
		fp.histMu.Unlock()
		return
	}
	if cleanComparableDir(fp.curHistDir) == clean {
		fp.inHistJump = false
		fp.histMu.Unlock()
		return
	}
	if !fp.inHistJump {
		fp.backStack = append(fp.backStack, fp.curHistDir)
		if len(fp.backStack) > 64 {
			fp.backStack = fp.backStack[len(fp.backStack)-64:]
		}
		fp.fwdStack = nil
	}
	fp.curHistDir = dir
	fp.inHistJump = false
	canB := len(fp.backStack) > 0
	canF := len(fp.fwdStack) > 0
	fp.histMu.Unlock()

	fp.CanBack.Set(canB)
	fp.CanForward.Set(canF)
}

// ResetFilerHistory clears Back/Forward history when switching between Local FS and a different Remote VFS session.
func (a *AppState) ResetFilerHistory(initialDir string) {
	if a == nil || a.FilerPro == nil {
		return
	}
	fp := a.FilerPro
	fp.histMu.Lock()
	fp.backStack = nil
	fp.fwdStack = nil
	fp.curHistDir = initialDir
	fp.inHistJump = false
	fp.histMu.Unlock()
	fp.CanBack.Set(false)
	fp.CanForward.Set(false)
}

// FilerGoBack navigates Filer to the previous directory in history.
func (a *AppState) FilerGoBack() {
	if a == nil || a.FilerPro == nil {
		return
	}
	fp := a.FilerPro
	fp.histMu.Lock()
	if len(fp.backStack) == 0 {
		fp.histMu.Unlock()
		return
	}
	target := fp.backStack[len(fp.backStack)-1]
	fp.backStack = fp.backStack[:len(fp.backStack)-1]
	if fp.curHistDir != "" {
		fp.fwdStack = append(fp.fwdStack, fp.curHistDir)
	}
	fp.curHistDir = target
	fp.inHistJump = true
	canB := len(fp.backStack) > 0
	canF := len(fp.fwdStack) > 0
	fp.histMu.Unlock()

	fp.CanBack.Set(canB)
	fp.CanForward.Set(canF)
	a.ClearFilerSelection()
	a.RefreshFiler(target)
}

// FilerGoForward navigates Filer to the next directory in forward history.
func (a *AppState) FilerGoForward() {
	if a == nil || a.FilerPro == nil {
		return
	}
	fp := a.FilerPro
	fp.histMu.Lock()
	if len(fp.fwdStack) == 0 {
		fp.histMu.Unlock()
		return
	}
	target := fp.fwdStack[len(fp.fwdStack)-1]
	fp.fwdStack = fp.fwdStack[:len(fp.fwdStack)-1]
	if fp.curHistDir != "" {
		fp.backStack = append(fp.backStack, fp.curHistDir)
	}
	fp.curHistDir = target
	fp.inHistJump = true
	canB := len(fp.backStack) > 0
	canF := len(fp.fwdStack) > 0
	fp.histMu.Unlock()

	fp.CanBack.Set(canB)
	fp.CanForward.Set(canF)
	a.ClearFilerSelection()
	a.RefreshFiler(target)
}

// ClearFilerSelection clears both multi-select `SelectedFiles` and single-select `SelectedFile`.
func (a *AppState) ClearFilerSelection() {
	if a == nil {
		return
	}
	if a.SelectedFiles != nil {
		a.SelectedFiles.Clear()
	}
	if a.SelectedFile != nil {
		a.SelectedFile.Set("")
	}
	if a.FilerPro != nil && a.FilerPro.PendingDelete != nil && len(a.FilerPro.PendingDelete.Peek()) > 0 {
		a.FilerPro.PendingDelete.Set(nil)
	}
}

// PruneFilerSelectionToCurrentItems drops any selected keys that are no longer present in `items` (or equal to `".."`).
func (a *AppState) PruneFilerSelectionToCurrentItems(items []FilerItem) {
	if a == nil {
		return
	}
	valid := make(map[string]bool, len(items))
	for _, it := range items {
		if it.Name != ".." && it.Path != "" {
			valid[it.Path] = true
		}
	}
	if a.SelectedFiles != nil {
		keys := a.SelectedFiles.PeekKeys()
		if len(keys) > 0 {
			var kept []string
			for _, k := range keys {
				if valid[k] {
					kept = append(kept, k)
				}
			}
			if len(kept) != len(keys) {
				a.SelectedFiles.Replace(kept...)
			}
		}
	}
	if a.SelectedFile != nil {
		if cur := a.SelectedFile.Peek(); cur != "" && !valid[cur] {
			a.SelectedFile.Set("")
		}
	}
}

// SelectAllVisibleFilerItems selects every visible file and folder (excluding `".."`).
func (a *AppState) SelectAllVisibleFilerItems(items []FilerItem) {
	if a == nil || a.SelectedFiles == nil {
		return
	}
	paths := make([]string, 0, len(items))
	for _, it := range items {
		if it.Name == ".." || it.Path == "" {
			continue
		}
		paths = append(paths, it.Path)
	}
	a.SelectedFiles.Replace(paths...)
	if len(paths) > 0 && a.SelectedFile != nil {
		a.SelectedFile.Set(paths[0])
	}
}

// InvertFilerSelection toggles selection across all visible files and folders (excluding `".."`).
func (a *AppState) InvertFilerSelection(items []FilerItem) {
	if a == nil || a.SelectedFiles == nil {
		return
	}
	var next []string
	for _, it := range items {
		if it.Name == ".." || it.Path == "" {
			continue
		}
		if !a.SelectedFiles.PeekHas(it.Path) {
			next = append(next, it.Path)
		}
	}
	a.SelectedFiles.Replace(next...)
	if a.SelectedFile != nil {
		if len(next) > 0 {
			a.SelectedFile.Set(next[0])
		} else {
			a.SelectedFile.Set("")
		}
	}
}

// SelectedTargetFilerItems returns all currently selected FilerItems in display order (excluding `".."`),
// falling back seamlessly to `SelectedFile` when callers only set `SelectedFile`.
func (a *AppState) SelectedTargetFilerItems() []FilerItem {
	if a == nil || a.FilerItems == nil {
		return nil
	}
	all := a.FilerItems.Peek()
	var out []FilerItem
	if a.SelectedFiles != nil && a.SelectedFiles.PeekLen() > 0 {
		for _, it := range all {
			if it.Name != ".." && a.SelectedFiles.PeekHas(it.Path) {
				out = append(out, it)
			}
		}
	}
	if len(out) == 0 && a.SelectedFile != nil {
		if sel := strings.TrimSpace(a.SelectedFile.Peek()); sel != "" {
			for _, it := range all {
				if it.Name != ".." && it.Path == sel {
					out = append(out, it)
					break
				}
			}
		}
	}
	return out
}

// CreateEmptyFilerFile creates a new 0-byte file in Filer's active directory (Local FS or Remote VFS)
// and optionally opens it immediately inside the built-in code editor.
func (a *AppState) CreateEmptyFilerFile(fileName string, openInEditor bool) error {
	if a == nil {
		return fmt.Errorf("app state unavailable")
	}
	cleanName := strings.TrimSpace(fileName)
	if cleanName == "" || cleanName == "." || cleanName == ".." || strings.ContainsAny(cleanName, `/\`) {
		return fmt.Errorf("invalid filename %q", fileName)
	}
	baseDir := a.FilerDir.Peek()
	vfs := a.activeVFS
	isRemote := vfs != nil
	targetPath := joinTargetFSPath(isRemote, baseDir, cleanName)

	if !isRemote {
		f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_ = f.Close()
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		wc, err := vfs.OpenWriter(ctx, targetPath, protocol.WriteOptions{
			Perm:      0o644,
			Overwrite: true,
			TotalSize: 0,
		})
		if err != nil {
			return err
		}
		if err := wc.Close(); err != nil {
			return err
		}
	}

	newItem := FilerItem{
		Path:    targetPath,
		Name:    cleanName,
		IsDir:   false,
		Size:    0,
		SizeStr: "0 B",
		ModStr:  time.Now().Format("01-02 15:04"),
		ModUnix: time.Now().Unix(),
		Mode:    0o644,
	}
	a.PostUI(func() {
		if a.SelectedFiles != nil {
			a.SelectedFiles.Replace(targetPath)
		}
		a.SelectedFile.Set(targetPath)
		a.StatusBanner.Set("Created " + cleanName)
		a.RefreshFiler(baseDir)
		if openInEditor {
			a.OpenFileInBuiltInEditor(newItem)
		}
	})
	return nil
}

// RequestFilerDelete arms the inline Delete Confirmation Guard for `items` (or current selection when nil).

func (a *AppState) isFilerItemVisibleUnderFilter(it FilerItem, showHidden bool, filterQuery string) bool {
	if it.Name == ".." {
		return true
	}
	if !showHidden && IsHiddenFilerEntry(it.Name) {
		return false
	}
	q := strings.ToLower(strings.TrimSpace(filterQuery))
	return q == "" || ContainsFoldFast(it.Name, q)
}

// HiddenSelectedFilerCountPeek returns how many selected files in Filer are currently hidden
// by the active filename filter or hidden-files toggle (UI1).
func (a *AppState) HiddenSelectedFilerCountPeek() int {
	if a == nil || a.FilerItems == nil || a.SelectedFiles == nil || a.SelectedFiles.PeekLen() == 0 {
		return 0
	}
	showHidden := a.FilerShowHidden != nil && a.FilerShowHidden.Peek()
	q := ""
	if a.FilerFilter != nil {
		q = a.FilerFilter.Peek()
	}
	cnt := 0
	for _, it := range a.FilerItems.Peek() {
		if it.Name != ".." && a.SelectedFiles.PeekHas(it.Path) {
			if !a.isFilerItemVisibleUnderFilter(it, showHidden, q) {
				cnt++
			}
		}
	}
	return cnt
}

// HiddenSelectedFilerCountReactive reactively computes how many selected files are hidden by filter (UI1).
func (a *AppState) HiddenSelectedFilerCountReactive() int {
	if a == nil || a.FilerItems == nil || a.SelectedFiles == nil || a.SelectedFiles.Len() == 0 {
		return 0
	}
	showHidden := a.FilerShowHidden != nil && a.FilerShowHidden.Get()
	q := ""
	if a.FilerFilter != nil {
		q = a.FilerFilter.Get()
	}
	cnt := 0
	for _, it := range a.FilerItems.Get() {
		if it.Name != ".." && a.SelectedFiles.Has(it.Path) {
			if !a.isFilerItemVisibleUnderFilter(it, showHidden, q) {
				cnt++
			}
		}
	}
	return cnt
}

func (a *AppState) RequestFilerDelete(items []FilerItem) {
	if a == nil || a.FilerPro == nil {
		return
	}
	targets := items
	if len(targets) == 0 {
		targets = a.SelectedTargetFilerItems()
	}
	showHidden := a.FilerShowHidden != nil && a.FilerShowHidden.Peek()
	q := ""
	if a.FilerFilter != nil {
		q = a.FilerFilter.Peek()
	}
	filtered := make([]FilerItem, 0, len(targets))
	hiddenCnt := 0
	for _, it := range targets {
		if it.Name != "" && it.Name != ".." {
			if !a.isFilerItemVisibleUnderFilter(it, showHidden, q) {
				hiddenCnt++
			}
			filtered = append(filtered, it)
		}
	}
	if len(filtered) == 0 {
		a.StatusBanner.Set("Select one or more files/folders in Filer first")
		return
	}
	if hiddenCnt > 0 {
		msg := fmt.Sprintf(a.TP("filer.guard_hidden_del"), hiddenCnt)
		a.StatusBanner.Set(msg)
		a.ToastWarn(a.TP("panel.filer"), msg)
		return
	}
	a.FilerPro.PendingDelete.Set(filtered)
}

// CancelFilerDelete dismisses the pending delete confirmation bar without deleting any files.
func (a *AppState) CancelFilerDelete() {
	if a != nil && a.FilerPro != nil {
		a.FilerPro.PendingDelete.Set(nil)
	}
}

// ExecuteConfirmedFilerDelete deletes all items currently armed in `PendingDelete` (files + recursive directories).
func (a *AppState) ExecuteConfirmedFilerDelete() {
	if a == nil || a.FilerPro == nil {
		return
	}
	targets := a.FilerPro.PendingDelete.Peek()
	a.FilerPro.PendingDelete.Set(nil)
	if len(targets) == 0 {
		return
	}
	baseDir := a.FilerDir.Peek()
	vfs := a.activeVFS
	go func() {
		var firstErr error
		deletedCount := 0
		for _, it := range targets {
			if it.Name == "" || it.Name == ".." {
				continue
			}
			var err error
			if vfs == nil {
				err = os.RemoveAll(it.Path)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err = vfs.Remove(ctx, it.Path, true)
				cancel()
			}
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				deletedCount++
			}
		}
		a.PostUI(func() {
			a.ClearFilerSelection()
			if firstErr != nil {
				a.StatusBanner.Set(fmt.Sprintf("Deleted %d/%d items (error: %v)", deletedCount, len(targets), firstErr))
			} else if len(targets) == 1 {
				a.StatusBanner.Set("Deleted " + targets[0].Name)
			} else {
				a.StatusBanner.Set(fmt.Sprintf("Deleted %d items", deletedCount))
			}
			a.RefreshFiler(baseDir)
		})
	}()
}

// CopySelectedFilerItems captures all currently selected Filer files and folders into the Cross-FS Clipboard.
func (a *AppState) CopySelectedFilerItems(isCut bool) int {
	if a == nil || a.FilerPro == nil {
		return 0
	}
	targets := a.SelectedTargetFilerItems()
	if len(targets) == 0 {
		return 0
	}
	entries := make([]FilerClipboardEntry, 0, len(targets))
	for _, it := range targets {
		entries = append(entries, FilerClipboardEntry{
			Name:  it.Name,
			Path:  it.Path,
			IsDir: it.IsDir,
			Size:  it.Size,
		})
	}
	a.FilerPro.Clipboard.Set(FilerClipboardSnapshot{
		Entries:   entries,
		SourceVFS: a.activeVFS,
		SourceDir: a.FilerDir.Peek(),
		IsCut:     isCut,
	})
	if isCut {
		a.StatusBanner.Set(fmt.Sprintf(a.TP("filer.clipboard_cut_fmt"), len(entries)))
	} else {
		a.StatusBanner.Set(fmt.Sprintf(a.TP("filer.clipboard_copy_fmt"), len(entries)))
	}
	return len(entries)
}

// ClearFilerClipboard empties Filer's pending Copy/Cut clipboard.
func (a *AppState) ClearFilerClipboard() {
	if a != nil && a.FilerPro != nil {
		a.FilerPro.Clipboard.Set(FilerClipboardSnapshot{})
	}
}

func fsItemExists(ctx context.Context, vfs protocol.VFSSession, targetPath string) bool {
	if vfs == nil {
		_, err := os.Stat(targetPath)
		return err == nil
	}
	_, err := vfs.Stat(ctx, targetPath)
	return err == nil
}

func uniqueTargetCollisionName(ctx context.Context, dstVFS protocol.VFSSession, destDir, origName string) string {
	isRemote := dstVFS != nil
	cand := joinTargetFSPath(isRemote, destDir, origName)
	if !fsItemExists(ctx, dstVFS, cand) {
		return origName
	}
	ext := path.Ext(origName)
	stem := strings.TrimSuffix(origName, ext)
	if stem == "" {
		stem = origName
		ext = ""
	}
	for i := 1; i <= 999; i++ {
		suffix := "_copy"
		if i > 1 {
			suffix = fmt.Sprintf("_copy%d", i)
		}
		tryName := stem + suffix + ext
		if !fsItemExists(ctx, dstVFS, joinTargetFSPath(isRemote, destDir, tryName)) {
			return tryName
		}
	}
	return fmt.Sprintf("%s_copy_%d%s", stem, time.Now().Unix()%10000, ext)
}

func copySingleStreamBetweenFS(ctx context.Context, srcVFS protocol.VFSSession, srcPath string, dstVFS protocol.VFSSession, dstPath string, perm fs.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	var rc io.ReadCloser
	var total int64
	var err error
	if srcVFS == nil {
		if st, sErr := os.Stat(srcPath); sErr == nil {
			total = st.Size()
			if st.Mode().Perm() != 0 {
				perm = st.Mode().Perm()
			}
		}
		rc, err = os.Open(srcPath)
	} else {
		if st, sErr := srcVFS.Stat(ctx, srcPath); sErr == nil {
			total = st.Size
			if st.Mode.Perm() != 0 {
				perm = st.Mode.Perm()
			}
		}
		rc, err = srcVFS.OpenReader(ctx, srcPath, 0)
	}
	if err != nil {
		return err
	}
	defer rc.Close()

	if dstVFS == nil {
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if err != nil {
			return err
		}
		_, cErr := io.Copy(f, rc)
		closeErr := f.Close()
		if cErr != nil {
			return cErr
		}
		return closeErr
	}

	wc, err := dstVFS.OpenWriter(ctx, dstPath, protocol.WriteOptions{
		Perm:      perm,
		Overwrite: true,
		TotalSize: total,
	})
	if err != nil {
		return err
	}
	_, cErr := io.Copy(wc, rc)
	closeErr := wc.Close()
	if cErr != nil {
		return cErr
	}
	return closeErr
}

func copyTreeBetweenFS(ctx context.Context, srcVFS protocol.VFSSession, srcPath string, isDir bool, dstVFS protocol.VFSSession, dstPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isDir {
		return copySingleStreamBetweenFS(ctx, srcVFS, srcPath, dstVFS, dstPath, 0o644)
	}

	// Guard against copying a directory into a subdirectory of itself on the same filesystem
	if srcVFS == dstVFS {
		normSrc := strings.TrimRight(strings.ReplaceAll(srcPath, `\`, "/"), "/")
		normDst := strings.TrimRight(strings.ReplaceAll(dstPath, `\`, "/"), "/")
		if normDst == normSrc || strings.HasPrefix(normDst, normSrc+"/") {
			return fmt.Errorf("cannot copy folder %q into itself (%q)", srcPath, dstPath)
		}
	}

	if dstVFS == nil {
		if err := os.MkdirAll(dstPath, 0o755); err != nil {
			return err
		}
	} else {
		if err := dstVFS.MkdirAll(ctx, dstPath, 0o755); err != nil {
			return err
		}
	}

	if srcVFS == nil {
		entries, err := os.ReadDir(srcPath)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name() == "." || e.Name() == ".." {
				continue
			}
			childSrc := filepath.Join(srcPath, e.Name())
			childDst := joinTargetFSPath(dstVFS != nil, dstPath, e.Name())
			if err := copyTreeBetweenFS(ctx, nil, childSrc, e.IsDir(), dstVFS, childDst); err != nil {
				return err
			}
		}
		return nil
	}

	entries, err := srcVFS.ReadDir(ctx, srcPath)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name == "" || e.Name == "." || e.Name == ".." {
			continue
		}
		childSrc := e.Path
		if childSrc == "" {
			childSrc = path.Join(srcPath, e.Name)
		}
		childDst := joinTargetFSPath(dstVFS != nil, dstPath, e.Name)
		if err := copyTreeBetweenFS(ctx, srcVFS, childSrc, e.IsDir, dstVFS, childDst); err != nil {
			return err
		}
	}
	return nil
}

// PasteFilerClipboardInto pastes all files and folders in Filer's clipboard into `destDir` on the active Filer FS
// (supporting Local<->Local, Local<->Remote VFS, and Remote VFS<->Remote VFS recursive transfers).
func (a *AppState) PasteFilerClipboardInto(destDir string) error {
	if a == nil || a.FilerPro == nil {
		return fmt.Errorf("app state unavailable")
	}
	snap := a.FilerPro.Clipboard.Peek()
	if len(snap.Entries) == 0 {
		return fmt.Errorf("filer clipboard is empty")
	}
	dstVFS := a.activeVFS
	if strings.TrimSpace(destDir) == "" {
		destDir = a.FilerDir.Peek()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	sameFS := snap.SourceVFS == dstVFS
	sameDir := sameFS && cleanComparableDir(snap.SourceDir) == cleanComparableDir(destDir)
	batch := NewBatchConflictSession()
	isBatch := len(snap.Entries) > 1
	targetLabel := a.currentFilerTargetLabel()

	var pastedPaths []string
	for _, entry := range snap.Entries {
		targetName := entry.Name
		dstPath := joinTargetFSPath(dstVFS != nil, destDir, targetName)
		if !snap.IsCut && sameDir {
			targetName = uniqueTargetCollisionName(ctx, dstVFS, destDir, entry.Name)
			dstPath = joinTargetFSPath(dstVFS != nil, destDir, targetName)
		} else if !(snap.IsCut && sameFS && cleanComparableDir(entry.Path) == cleanComparableDir(dstPath)) {
			srcSt := statTargetPath(ctx, snap.SourceVFS, entry.Path)
			res, cErr := a.ResolveTransferFileConflict(
				ctx, dstVFS, targetLabel, destDir, entry.Name,
				SourceFileMeta{Name: entry.Name, Size: srcSt.Size, ModTime: srcSt.ModTime},
				isBatch, batch,
			)
			if cErr != nil {
				if errors.Is(cErr, ErrTransferCancelledByUser) {
					break
				}
				return cErr
			}
			if !res.Proceed {
				continue
			}
			targetName = res.FinalName
			dstPath = res.FinalPath
		}
		if snap.IsCut && sameFS && cleanComparableDir(entry.Path) == cleanComparableDir(dstPath) {
			pastedPaths = append(pastedPaths, dstPath)
			continue
		}

		// Fast atomic move when cutting within the same filesystem
		if snap.IsCut && sameFS {
			var mvErr error
			if dstVFS == nil {
				mvErr = os.Rename(entry.Path, dstPath)
			} else {
				mvErr = dstVFS.Rename(ctx, entry.Path, dstPath)
			}
			if mvErr == nil {
				pastedPaths = append(pastedPaths, dstPath)
				continue
			}
		}

		if err := copyTreeBetweenFS(ctx, snap.SourceVFS, entry.Path, entry.IsDir, dstVFS, dstPath); err != nil {
			return err
		}
		if snap.IsCut {
			if snap.SourceVFS == nil {
				_ = os.RemoveAll(entry.Path)
			} else {
				_ = snap.SourceVFS.Remove(ctx, entry.Path, true)
			}
		}
		pastedPaths = append(pastedPaths, dstPath)
	}

	a.RunOnUI(func() {
		if snap.IsCut && a.FilerPro != nil && a.FilerPro.Clipboard != nil {
			a.FilerPro.Clipboard.Set(FilerClipboardSnapshot{})
		}
		if a.SelectedFiles != nil && len(pastedPaths) > 0 {
			a.SelectedFiles.Replace(pastedPaths...)
			a.SelectedFile.Set(pastedPaths[0])
		}
		a.StatusBanner.Set(fmt.Sprintf("Pasted %d item(s) -> %s", len(pastedPaths), destDir))
		a.RefreshFiler(destDir)
	})
	return nil
}

// DuplicateFilerItem creates an immediate sibling copy (`name_copy.ext`) of any file or folder in the current directory.
func (a *AppState) DuplicateFilerItem(item FilerItem) error {
	if a == nil || item.Name == "" || item.Name == ".." {
		return fmt.Errorf("invalid item to duplicate")
	}
	vfs := a.activeVFS
	destDir := a.FilerDir.Peek()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	dupName := uniqueTargetCollisionName(ctx, vfs, destDir, item.Name)
	dstPath := joinTargetFSPath(vfs != nil, destDir, dupName)
	if err := copyTreeBetweenFS(ctx, vfs, item.Path, item.IsDir, vfs, dstPath); err != nil {
		return err
	}
	a.PostUI(func() {
		if a.SelectedFiles != nil {
			a.SelectedFiles.Replace(dstPath)
		}
		a.SelectedFile.Set(dstPath)
		a.StatusBanner.Set("Duplicated -> " + dupName)
		a.RefreshFiler(destDir)
	})
	return nil
}

// BatchUploadLocalPaths uploads a mixed list of local files and recursive directories into the active Filer directory.
func (a *AppState) BatchUploadLocalPaths(localPaths []string) ([]string, error) {
	if a == nil {
		return nil, fmt.Errorf("app state unavailable")
	}
	var allIDs []string
	var firstErr error
	uploadedLocal := 0
	batch := NewBatchConflictSession()
	isBatch := len(localPaths) > 1
	for _, raw := range localPaths {
		if batch.IsCancelled() {
			break
		}
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		ids, err := a.enqueueFilerUploadWithBatch(clean, isBatch, batch)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(ids) == 0 {
			uploadedLocal++
		} else {
			allIDs = append(allIDs, ids...)
		}
	}
	if uploadedLocal > 0 {
		a.PostUI(func() {
			a.RefreshFiler(a.FilerDir.Peek())
		})
	}
	return allIDs, firstErr
}

// BatchDownloadItemsToLocalDir downloads a mixed multi-selection of files and recursive directories into `destLocalDir`.
func (a *AppState) BatchDownloadItemsToLocalDir(items []FilerItem, destLocalDir string) ([]string, error) {
	if a == nil {
		return nil, fmt.Errorf("app state unavailable")
	}
	if err := os.MkdirAll(destLocalDir, 0o755); err != nil {
		return nil, err
	}
	isRemote := a.IsRemoteFiler()
	var allIDs []string
	var firstErr error
	copiedLocal := 0
	batch := NewBatchConflictSession()
	isBatch := len(items) > 1

	for _, it := range items {
		if batch.IsCancelled() {
			break
		}
		if it.Name == "" || it.Name == ".." {
			continue
		}
		destPath := filepath.Join(destLocalDir, it.Name)
		if isRemote {
			ids, err := a.enqueueFilerDownloadWithBatch(it.Path, destPath, isBatch, batch)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			allIDs = append(allIDs, ids...)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			if cleanComparableDir(it.Path) == cleanComparableDir(destPath) {
				dup := uniqueTargetCollisionName(ctx, nil, destLocalDir, it.Name)
				destPath = filepath.Join(destLocalDir, dup)
			} else {
				var itMod time.Time
				if it.ModUnix > 0 {
					itMod = time.Unix(it.ModUnix, 0)
				}
				res, cErr := a.ResolveTransferFileConflict(
					ctx, nil, "LOCAL", destLocalDir, it.Name,
					SourceFileMeta{Name: it.Name, Size: it.Size, ModTime: itMod},
					isBatch, batch,
				)
				if cErr != nil {
					cancel()
					if errors.Is(cErr, ErrTransferCancelledByUser) {
						break
					}
					if firstErr == nil {
						firstErr = cErr
					}
					continue
				}
				if !res.Proceed {
					cancel()
					continue
				}
				destPath = res.FinalPath
			}
			err := copyTreeBetweenFS(ctx, nil, it.Path, it.IsDir, nil, destPath)
			cancel()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				copiedLocal++
			}
		}
	}
	if copiedLocal > 0 {
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("Exported %d item(s) -> %s", copiedLocal, destLocalDir))
			if cleanComparableDir(a.FilerDir.Peek()) == cleanComparableDir(destLocalDir) {
				a.RefreshFiler(destLocalDir)
			}
		})
	}
	return allIDs, firstErr
}

// ============================================================================
// Pure-Go Cross-Platform `.zip` Pack & Extract (Zero POSIX `tar` Dependency!)
// ============================================================================

func appendFSNodeToZip(ctx context.Context, zw *zip.Writer, vfs protocol.VFSSession, srcPath, zipRel string, isDir bool, modUnix int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanRel := strings.Trim(strings.ReplaceAll(zipRel, `\`, "/"), "/")
	if cleanRel == "" {
		return nil
	}
	modTime := time.Now()
	if modUnix > 0 {
		modTime = time.Unix(modUnix, 0)
	}

	if isDir {
		hdr := &zip.FileHeader{
			Name:     cleanRel + "/",
			Modified: modTime,
			Method:   zip.Store,
		}
		hdr.SetMode(fs.ModeDir | 0o755)
		if _, err := zw.CreateHeader(hdr); err != nil {
			return err
		}
		if vfs == nil {
			entries, err := os.ReadDir(srcPath)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if e.Name() == "." || e.Name() == ".." {
					continue
				}
				var mUnix int64
				if fi, iErr := e.Info(); iErr == nil && fi != nil {
					mUnix = fi.ModTime().Unix()
				}
				if err := appendFSNodeToZip(ctx, zw, nil, filepath.Join(srcPath, e.Name()), cleanRel+"/"+e.Name(), e.IsDir(), mUnix); err != nil {
					return err
				}
			}
			return nil
		}

		entries, err := vfs.ReadDir(ctx, srcPath)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name == "" || e.Name == "." || e.Name == ".." {
				continue
			}
			childSrc := e.Path
			if childSrc == "" {
				childSrc = path.Join(srcPath, e.Name)
			}
			if err := appendFSNodeToZip(ctx, zw, vfs, childSrc, cleanRel+"/"+e.Name, e.IsDir, e.ModTime.Unix()); err != nil {
				return err
			}
		}
		return nil
	}

	var rc io.ReadCloser
	var perm fs.FileMode = 0o644
	var err error
	if vfs == nil {
		if fi, sErr := os.Stat(srcPath); sErr == nil {
			modTime = fi.ModTime()
			if fi.Mode().Perm() != 0 {
				perm = fi.Mode().Perm()
			}
		}
		rc, err = os.Open(srcPath)
	} else {
		if fi, sErr := vfs.Stat(ctx, srcPath); sErr == nil {
			if !fi.ModTime.IsZero() {
				modTime = fi.ModTime
			}
			if fi.Mode.Perm() != 0 {
				perm = fi.Mode.Perm()
			}
		}
		rc, err = vfs.OpenReader(ctx, srcPath, 0)
	}
	if err != nil {
		return err
	}
	defer rc.Close()

	hdr := &zip.FileHeader{
		Name:     cleanRel,
		Modified: modTime,
		Method:   zip.Deflate,
	}
	hdr.SetMode(perm)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, rc)
	return err
}

// PackFilerItemsToLocalZip streams any multi-selection of files and recursive folders (from Local FS or ANY Remote VFS:
// MyDesk, Windows SFTP, S3, FTP, WebDAV) directly into a standard deflated `.zip` archive at `destLocalZip`.
func (a *AppState) PackFilerItemsToLocalZip(items []FilerItem, destLocalZip string) error {
	if a == nil {
		return fmt.Errorf("app state unavailable")
	}
	if len(items) == 0 {
		return fmt.Errorf("no items selected to pack")
	}
	if err := os.MkdirAll(filepath.Dir(destLocalZip), 0o755); err != nil {
		return err
	}
	outFile, err := os.Create(destLocalZip)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(outFile)
	vfs := a.activeVFS
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var packErr error
	for _, it := range items {
		if it.Name == "" || it.Name == ".." {
			continue
		}
		if err := appendFSNodeToZip(ctx, zw, vfs, it.Path, it.Name, it.IsDir, it.ModUnix); err != nil {
			packErr = err
			break
		}
	}
	closeZipErr := zw.Close()
	closeFileErr := outFile.Close()
	if packErr != nil {
		_ = os.Remove(destLocalZip)
		return packErr
	}
	if closeZipErr != nil {
		return closeZipErr
	}
	if closeFileErr != nil {
		return closeFileErr
	}

	curDir := a.FilerDir.Peek()
	a.PostUI(func() {
		a.StatusBanner.Set("Packed .zip -> " + destLocalZip)
		if !a.IsRemoteFiler() && cleanComparableDir(curDir) == cleanComparableDir(filepath.Dir(destLocalZip)) {
			a.RefreshFiler(curDir)
		}
	})
	return nil
}

// sanitizeZipMemberRel enforces strict Zip-Slip protection, rejecting absolute paths, drive letters, or `..` escapes.
func sanitizeZipMemberRel(rawName string) (string, error) {
	norm := strings.ReplaceAll(strings.TrimSpace(rawName), `\`, "/")
	if norm == "" {
		return "", nil
	}
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", fmt.Errorf("zip-slip blocked: illegal absolute archive entry %q", rawName)
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("zip-slip blocked: path traversal archive entry %q", rawName)
	}
	return cleaned, nil
}

// ExtractLocalZipToFilerDir safely extracts a local `.zip` archive into `destDir` on Local FS or ANY Remote VFS.
func (a *AppState) ExtractLocalZipToFilerDir(localZipPath, destDir string) error {
	if a == nil {
		return fmt.Errorf("app state unavailable")
	}
	zr, err := zip.OpenReader(localZipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	vfs := a.activeVFS
	if strings.TrimSpace(destDir) == "" {
		destDir = a.FilerDir.Peek()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	const (
		maxZipEntries          = 50000
		maxZipEntryBytes int64 = 512 << 20 // 512 MiB per member
		maxZipTotalBytes int64 = 2 << 30   // 2 GiB cumulative uncompressed budget
	)
	if len(zr.File) > maxZipEntries {
		return fmt.Errorf("zip archive contains %d entries (exceeds %d limit)", len(zr.File), maxZipEntries)
	}
	// Pre-validate every entry for Zip-Slip before writing a single byte
	for _, zf := range zr.File {
		if _, err := sanitizeZipMemberRel(zf.Name); err != nil {
			return err
		}
	}

	extracted := 0
	var totalExtractedBytes int64
	for _, zf := range zr.File {
		rel, err := sanitizeZipMemberRel(zf.Name)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		// Skip symlinks inside archives to prevent symlink directory-escape attacks
		if zf.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		isDirEntry := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/")
		targetPath := joinTargetFSPath(vfs != nil, destDir, filepath.FromSlash(rel))
		if vfs != nil {
			targetPath = path.Join(strings.ReplaceAll(destDir, `\`, "/"), rel)
		}

		if isDirEntry {
			if vfs == nil {
				if err := os.MkdirAll(targetPath, 0o755); err != nil {
					return err
				}
			} else {
				if err := vfs.MkdirAll(ctx, targetPath, 0o755); err != nil {
					return err
				}
			}
			continue
		}

		rc, err := zf.Open()
		if err != nil {
			return err
		}
		perm := zf.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}

		remainingTotal := maxZipTotalBytes - totalExtractedBytes
		if remainingTotal <= 0 {
			_ = rc.Close()
			return fmt.Errorf("zip extraction exceeded %d byte total uncompressed limit", maxZipTotalBytes)
		}
		entryCap := min(maxZipEntryBytes, remainingTotal)
		limitedRC := io.LimitReader(rc, entryCap+1)

		if vfs == nil {
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				_ = rc.Close()
				return err
			}
			if st, lErr := os.Lstat(targetPath); lErr == nil && st.Mode()&os.ModeSymlink != 0 {
				_ = rc.Close()
				return fmt.Errorf("refusing to overwrite symlink %q", targetPath)
			}
			outF, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
			if err != nil {
				_ = rc.Close()
				return err
			}
			nWritten, cErr := io.Copy(outF, limitedRC)
			closeErr := outF.Close()
			_ = rc.Close()
			if cErr != nil {
				return cErr
			}
			if nWritten > entryCap {
				_ = os.Remove(targetPath)
				return fmt.Errorf("zip member %q exceeds uncompressed size limit (%d bytes)", rel, entryCap)
			}
			if closeErr != nil {
				return closeErr
			}
			totalExtractedBytes += nWritten
		} else {
			parentRemote := path.Dir(targetPath)
			if parentRemote != "" && parentRemote != "." && parentRemote != "/" {
				_ = vfs.MkdirAll(ctx, parentRemote, 0o755)
			}
			declaredTotal := int64(0)
			if zf.UncompressedSize64 <= uint64(entryCap) {
				declaredTotal = int64(zf.UncompressedSize64)
			}
			wc, err := vfs.OpenWriter(ctx, targetPath, protocol.WriteOptions{
				Perm:      perm,
				Overwrite: true,
				TotalSize: declaredTotal,
			})
			if err != nil {
				_ = rc.Close()
				return err
			}
			nWritten, cErr := io.Copy(wc, limitedRC)
			closeErr := wc.Close()
			_ = rc.Close()
			if cErr != nil {
				return cErr
			}
			if nWritten > entryCap {
				_ = vfs.Remove(ctx, targetPath, false)
				return fmt.Errorf("zip member %q exceeds uncompressed size limit (%d bytes)", rel, entryCap)
			}
			if closeErr != nil {
				return closeErr
			}
			totalExtractedBytes += nWritten
		}
		extracted++
	}

	a.PostUI(func() {
		a.StatusBanner.Set(fmt.Sprintf("Extracted %d file(s) from %s", extracted, filepath.Base(localZipPath)))
		a.RefreshFiler(destDir)
	})
	return nil
}

// ExtractCurrentFilerZipItem extracts a `.zip` file already sitting in the active Filer directory (Local or Remote VFS).
func (a *AppState) ExtractCurrentFilerZipItem(item FilerItem) error {
	if a == nil || item.IsDir {
		return fmt.Errorf("select a .zip archive file")
	}
	destDir := a.FilerDir.Peek()
	if !a.IsRemoteFiler() {
		return a.ExtractLocalZipToFilerDir(item.Path, destDir)
	}
	// Stream remote .zip to a temporary local file, then extract safely back into Remote VFS
	tmpFile, err := os.CreateTemp("", "myterm-remote-zip-*.zip")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rc, err := a.activeVFS.OpenReader(ctx, item.Path, 0)
	if err != nil {
		_ = tmpFile.Close()
		return err
	}
	const maxRemoteZipBytes int64 = 1 << 30 // 1 GiB compressed remote .zip limit
	nZipBytes, copyErr := io.Copy(tmpFile, io.LimitReader(rc, maxRemoteZipBytes+1))
	_ = rc.Close()
	_ = tmpFile.Close()
	if copyErr != nil {
		return copyErr
	}
	if nZipBytes > maxRemoteZipBytes {
		return fmt.Errorf("remote zip archive exceeds %d byte staging limit", maxRemoteZipBytes)
	}
	return a.ExtractLocalZipToFilerDir(tmpPath, destDir)
}

// ============================================================================
// Properties, Recursive Directory Size & SHA-256 / MD5 Checksum Modal
// ============================================================================

func accumulateRecursiveStats(ctx context.Context, vfs protocol.VFSSession, target FilerItem, files, dirs *int, totalBytes *int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !target.IsDir {
		*files++
		*totalBytes += target.Size
		return nil
	}
	*dirs++
	if vfs == nil {
		entries, err := os.ReadDir(target.Path)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name() == "." || e.Name() == ".." {
				continue
			}
			var sz int64
			if fi, iErr := e.Info(); iErr == nil && fi != nil {
				sz = fi.Size()
			}
			child := FilerItem{
				Path:  filepath.Join(target.Path, e.Name()),
				Name:  e.Name(),
				IsDir: e.IsDir(),
				Size:  sz,
			}
			if err := accumulateRecursiveStats(ctx, nil, child, files, dirs, totalBytes); err != nil {
				return err
			}
		}
		return nil
	}

	entries, err := vfs.ReadDir(ctx, target.Path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name == "" || e.Name == "." || e.Name == ".." {
			continue
		}
		p := e.Path
		if p == "" {
			p = path.Join(target.Path, e.Name)
		}
		child := FilerItem{
			Path:  p,
			Name:  e.Name,
			IsDir: e.IsDir,
			Size:  e.Size,
		}
		if err := accumulateRecursiveStats(ctx, vfs, child, files, dirs, totalBytes); err != nil {
			return err
		}
	}
	return nil
}

// OpenFilerPropertiesModal opens the Properties dialog for `items` (or current selection) and computes
// recursive folder sizes / file counts or streaming SHA-256 + MD5 hashes asynchronously.
func (a *AppState) OpenFilerPropertiesModal(items []FilerItem) {
	if a == nil || a.FilerPro == nil {
		return
	}
	targets := items
	if len(targets) == 0 {
		targets = a.SelectedTargetFilerItems()
	}
	if len(targets) == 0 {
		return
	}

	fp := a.FilerPro
	fp.propsMu.Lock()
	if fp.propsCancel != nil {
		fp.propsCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	fp.propsCancel = cancel
	fp.propsMu.Unlock()

	vfs := a.activeVFS
	var initSnap FilerPropertiesSnapshot
	if len(targets) == 1 {
		it := targets[0]
		tLabel := "Regular File"
		if it.IsDir {
			tLabel = "Directory"
		}
		permStr := "-"
		if it.Mode != 0 {
			permStr = fmt.Sprintf("%s (%04o)", it.Mode.String(), it.Mode.Perm())
		}
		modStr := it.ModStr
		if it.ModUnix > 0 {
			modStr = time.Unix(it.ModUnix, 0).Format("2006-01-02 15:04:05")
		}
		initSnap = FilerPropertiesSnapshot{
			Title:       it.Name,
			FullPath:    it.Path,
			TypeLabel:   tLabel,
			PermLabel:   permStr,
			ModLabel:    modStr,
			TotalBytes:  it.Size,
			IsSingleReg: !it.IsDir,
			Computing:   true,
		}
	} else {
		names := make([]string, 0, min(4, len(targets)))
		for i := 0; i < len(targets) && i < 4; i++ {
			names = append(names, targets[i].Name)
		}
		extra := ""
		if len(targets) > 4 {
			extra = fmt.Sprintf(" +%d", len(targets)-4)
		}
		initSnap = FilerPropertiesSnapshot{
			Title:      fmt.Sprintf("%d Selected Items", len(targets)),
			FullPath:   strings.Join(names, ", ") + extra,
			TypeLabel:  "Multi-Selection",
			PermLabel:  "-",
			ModLabel:   "-",
			Computing:  true,
		}
	}

	fp.PropsSnap.Set(initSnap)
	fp.PropsOpen.Set(true)

	go func(work []FilerItem, base FilerPropertiesSnapshot) {
		defer cancel()
		var files, dirs int
		var totalBytes int64
		var shaHex, md5Hex, errText string

		if len(work) == 1 && !work[0].IsDir {
			files = 1
			totalBytes = work[0].Size
			// Compute streaming SHA-256 & MD5 simultaneously in a single pass
			var rc io.ReadCloser
			var oErr error
			if vfs == nil {
				rc, oErr = os.Open(work[0].Path)
			} else {
				rc, oErr = vfs.OpenReader(ctx, work[0].Path, 0)
			}
			if oErr != nil {
				errText = oErr.Error()
			} else {
				h256 := sha256.New()
				hMD5 := md5.New()
				n, cErr := io.Copy(io.MultiWriter(h256, hMD5), rc)
				_ = rc.Close()
				if cErr != nil {
					errText = cErr.Error()
				} else {
					totalBytes = n
					shaHex = hex.EncodeToString(h256.Sum(nil))
					md5Hex = hex.EncodeToString(hMD5.Sum(nil))
				}
			}
		} else {
			for _, it := range work {
				if sErr := accumulateRecursiveStats(ctx, vfs, it, &files, &dirs, &totalBytes); sErr != nil && errText == "" {
					errText = sErr.Error()
				}
			}
		}

		if ctx.Err() != nil {
			return
		}
		done := base
		done.FileCount = files
		done.DirCount = dirs
		done.TotalBytes = totalBytes
		done.SHA256Hex = shaHex
		done.MD5Hex = md5Hex
		done.ErrMsg = errText
		done.Computing = false
		a.PostUI(func() {
			fp.PropsSnap.Set(done)
		})
	}(append([]FilerItem(nil), targets...), initSnap)
}

// RenderFilerPropertiesModal mounts Filer's Properties, Recursive Folder Size & SHA-256 / MD5 Checksum dialog.
func RenderFilerPropertiesModal(app *AppState) {
	if app == nil || app.FilerPro == nil {
		return
	}
	fp := app.FilerPro

	ui.DialogBase(fp.PropsOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 520)

		closeFn := func() {
			fp.propsMu.Lock()
			if fp.propsCancel != nil {
				fp.propsCancel()
				fp.propsCancel = nil
			}
			fp.propsMu.Unlock()
			fp.PropsOpen.Set(false)
		}

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			snap := fp.PropsSnap.Get()

			kvRow := func(k, v string, mono bool) {
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(k).Style(s.Width(96), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					attrs := []s.Attr{s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true)}
					if mono {
						attrs = append(attrs, s.Font("monospace"))
					}
					ui.Text(v).Style(attrs...)
				})
			}

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
						ui.Icon(IconInfo).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
						ui.Text(app.T("filer.props_title")).Style(s.FontSize(14), s.FontWeight(s.Bold))
					})
					GhostIconButton(IconClose, "Esc", false, closeFn)
				})

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Gap(6),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					kvRow("Name", snap.Title, false)
					kvRow("Path", snap.FullPath, true)
					kvRow("Type", snap.TypeLabel, false)
					sizeDetail := fmt.Sprintf("%s (%d B)", formatByteCount(uint64(max(int64(0), snap.TotalBytes))), snap.TotalBytes)
					if snap.Computing {
						sizeDetail += " · " + app.T("filer.props_computing")
					}
					kvRow("Total Size", sizeDetail, true)
					if !snap.IsSingleReg {
						kvRow("Contents", fmt.Sprintf(app.T("filer.footer_counts_fmt"), snap.DirCount, snap.FileCount), true)
					}
					if snap.PermLabel != "-" {
						kvRow("Permissions", snap.PermLabel, true)
					}
					if snap.ModLabel != "-" && snap.ModLabel != "" {
						kvRow("Modified", snap.ModLabel, true)
					}
					if snap.IsSingleReg {
						shaVal := snap.SHA256Hex
						if shaVal == "" && snap.Computing {
							shaVal = app.T("filer.props_computing")
						}
						if shaVal != "" {
							kvRow("SHA-256", shaVal, true)
						}
						if snap.MD5Hex != "" {
							kvRow("MD5", snap.MD5Hex, true)
						}
					}
					if snap.ErrMsg != "" {
						ui.Text(snap.ErrMsg).Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning))
					}
				})

				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
					if snap.SHA256Hex != "" {
						SecondaryButton(app.T("filer.props_copy_sha256"), func() {
							if c := ui.Current(); c != nil {
								c.Clipboard().SetText(snap.SHA256Hex)
							}
							app.StatusBanner.Set("Copied SHA-256: " + snap.SHA256Hex)
						})
					}
					SecondaryButton(app.T("filer.copy_path"), func() {
						if c := ui.Current(); c != nil {
							c.Clipboard().SetText(snap.FullPath)
						}
						app.StatusBanner.Set("Copied path: " + snap.FullPath)
					})
					ui.PrimaryButton("OK").OnClick(closeFn)
				})
			})
		})
	})
}

// ComputeLocalFileSHA256Hex is a convenience helper returning the hex SHA-256 digest of data or a local file.
func ComputeBytesSHA256Hex(data []byte) string {
	sum := sha256.Sum256(bytes.Clone(data))
	return hex.EncodeToString(sum[:])
}

// SortedSelectedPaths returns deterministic sorted paths from a `*ui.Set[string]`.
func SortedSelectedPaths(set *ui.Set[string]) []string {
	if set == nil {
		return nil
	}
	keys := append([]string(nil), set.PeekKeys()...)
	sort.Strings(keys)
	return keys
}
