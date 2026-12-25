/**
 * @file file_conflict_modal.go
 * @brief Unified cross-protocol file transfer destination collision detector and interactive resolution modal
 *        supporting Overwrite, Rename Incoming New File, Rename Existing Target File, Skip, Cancel,
 *        and batch "Apply to remaining conflicts" across Local FS, SFTP, S3/OSS, MyDesk VFS, FTP, WebDAV, RDP, and Terminal uploads.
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
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// ErrTransferCancelledByUser indicates the user cancelled the remaining transfer batch from the conflict dialog.
var ErrTransferCancelledByUser = errors.New("transfer cancelled by user")

// FileConflictAction enumerates how a destination filename collision should be resolved.
type FileConflictAction string

const (
	ConflictActionOverwrite      FileConflictAction = "overwrite"
	ConflictActionRenameNew      FileConflictAction = "rename_new"
	ConflictActionRenameExisting FileConflictAction = "rename_existing"
	ConflictActionSkip           FileConflictAction = "skip"
	ConflictActionCancel         FileConflictAction = "cancel"
)

// RenameTargetMode selects whether the user is renaming the incoming new file or the existing old file on target.
const (
	ConflictRenameModeNew      = "new"
	ConflictRenameModeExisting = "existing"
)

// FileConflictDecision captures the user's choice from RenderFileConflictModal.
type FileConflictDecision struct {
	Action   FileConflictAction
	NewName  string
	ApplyAll bool
}

// BatchConflictSession remembers "Apply to remaining conflicts" across a multi-file or recursive folder transfer.
type BatchConflictSession struct {
	mu               sync.Mutex
	rememberedAction FileConflictAction
	cancelled        bool
}

// NewBatchConflictSession constructs a per-operation batch conflict memory.
func NewBatchConflictSession() *BatchConflictSession {
	return &BatchConflictSession{}
}

func (b *BatchConflictSession) getRemembered() (FileConflictAction, bool) {
	if b == nil {
		return "", false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rememberedAction, b.cancelled
}

func (b *BatchConflictSession) setRemembered(act FileConflictAction) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.rememberedAction = act
	b.mu.Unlock()
}

func (b *BatchConflictSession) markCancelled() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cancelled = true
	b.mu.Unlock()
}

// IsCancelled reports whether the user cancelled the batch transfer.
func (b *BatchConflictSession) IsCancelled() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cancelled
}

// FileConflictModalState holds reactive UI signals for the centered File Conflict Resolution modal.
type FileConflictModalState struct {
	Open            *ui.Signal[bool]
	FileName        *ui.Signal[string]
	DestDisplay     *ui.Signal[string]
	NewMetaText     *ui.Signal[string]
	OldMetaText     *ui.Signal[string]
	RenameMode      *ui.Signal[string] // "new" or "existing"
	RenameInput     *ui.Signal[string]
	SuggestedNew    *ui.Signal[string]
	SuggestedOld    *ui.Signal[string]
	ApplyAll        *ui.Signal[bool]
	ShowApplyAll    *ui.Signal[bool]
	ValidationErr   *ui.Signal[string]

	mu               sync.Mutex
	existingNamesLow map[string]bool
	caseSensitiveFS  bool
	replyCh          chan FileConflictDecision
}

// NewFileConflictModalState initializes reactive signals for the file transfer collision modal.
func NewFileConflictModalState() *FileConflictModalState {
	return &FileConflictModalState{
		Open:          ui.NewSignal(false),
		FileName:      ui.NewSignal(""),
		DestDisplay:   ui.NewSignal(""),
		NewMetaText:   ui.NewSignal(""),
		OldMetaText:   ui.NewSignal(""),
		RenameMode:    ui.NewSignal(ConflictRenameModeNew),
		RenameInput:   ui.NewSignal(""),
		SuggestedNew:  ui.NewSignal(""),
		SuggestedOld:  ui.NewSignal(""),
		ApplyAll:      ui.NewSignal(false),
		ShowApplyAll:  ui.NewSignal(false),
		ValidationErr: ui.NewSignal(""),
	}
}

func (st *FileConflictModalState) deliverDecision(dec FileConflictDecision) {
	st.mu.Lock()
	ch := st.replyCh
	st.replyCh = nil
	st.mu.Unlock()
	st.Open.Set(false)
	if ch != nil {
		select {
		case ch <- dec:
		default:
		}
	}
}

// SourceFileMeta carries display metadata about the incoming file being transferred.
type SourceFileMeta struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// ResolvedTargetFile describes the outcome of ResolveTransferFileConflict for a single file transfer.
type ResolvedTargetFile struct {
	FinalPath string // Destination file path to write to (may be renamed if ConflictActionRenameNew)
	FinalName string // Base filename of FinalPath
	Proceed   bool   // False when skipped or cancelled
	Overwrote bool   // True when overwriting an existing destination file (disables partial-append resume)
}

// CanPromptFileConflictInteractively reports whether a live UI context is attached and the caller is on a worker goroutine.
func (a *AppState) CanPromptFileConflictInteractively() bool {
	if a == nil || a.FileConflictUI == nil {
		return false
	}
	a.postMu.RLock()
	hasUI := a.uiCtx != nil
	a.postMu.RUnlock()
	return hasUI && !a.IsUIThread()
}

type targetStatInfo struct {
	Exists  bool
	IsDir   bool
	Size    int64
	ModTime time.Time
}

func statTargetPath(ctx context.Context, dstVFS protocol.VFSSession, dstPath string) targetStatInfo {
	if dstVFS == nil {
		fi, err := os.Stat(dstPath)
		if err != nil {
			return targetStatInfo{}
		}
		return targetStatInfo{
			Exists:  true,
			IsDir:   fi.IsDir(),
			Size:    fi.Size(),
			ModTime: fi.ModTime(),
		}
	}
	stCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	fi, err := dstVFS.Stat(stCtx, dstPath)
	if err != nil {
		return targetStatInfo{}
	}
	return targetStatInfo{
		Exists:  true,
		IsDir:   fi.IsDir,
		Size:    fi.Size,
		ModTime: fi.ModTime,
	}
}

func listTargetDirectorySiblingMap(ctx context.Context, dstVFS protocol.VFSSession, dstDir string) (byKey map[string]bool, caseSensitive bool) {
	byKey = make(map[string]bool)
	caseSensitive = dstVFS != nil
	if dstVFS == nil {
		entries, err := os.ReadDir(dstDir)
		if err != nil {
			return byKey, false
		}
		for _, e := range entries {
			byKey[strings.ToLower(e.Name())] = true
		}
		return byKey, false
	}
	rdCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	entries, err := dstVFS.ReadDir(rdCtx, dstDir)
	if err != nil {
		return byKey, true
	}
	for _, e := range entries {
		if e.Name != "" && e.Name != "." && e.Name != ".." {
			byKey[e.Name] = true
		}
	}
	return byKey, true
}

func splitStemAndExt(name string) (stem, ext string) {
	low := strings.ToLower(name)
	for _, compound := range []string{".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".app.zip"} {
		if strings.HasSuffix(low, compound) && len(name) > len(compound) {
			return name[:len(name)-len(compound)], name[len(name)-len(compound):]
		}
	}
	ext = path.Ext(name)
	if ext != "" && ext != name {
		return strings.TrimSuffix(name, ext), ext
	}
	return name, ""
}

func suggestNonCollidingName(
	ctx context.Context,
	dstVFS protocol.VFSSession,
	dstDir string,
	origName string,
	siblings map[string]bool,
	caseSensitive bool,
	forExistingOld bool,
) string {
	stem, ext := splitStemAndExt(origName)
	exists := func(cand string) bool {
		key := cand
		if !caseSensitive {
			key = strings.ToLower(cand)
		}
		if len(siblings) > 0 {
			if siblings[key] {
				return true
			}
			return false
		}
		return statTargetPath(ctx, dstVFS, joinTargetFSPath(dstVFS != nil, dstDir, cand)).Exists
	}

	for idx := 1; idx <= 999; idx++ {
		var cand string
		if forExistingOld {
			if idx == 1 {
				cand = fmt.Sprintf("%s_old%s", stem, ext)
			} else {
				cand = fmt.Sprintf("%s_old (%d)%s", stem, idx, ext)
			}
		} else {
			cand = fmt.Sprintf("%s (%d)%s", stem, idx, ext)
		}
		if !exists(cand) {
			return cand
		}
	}
	suffix := "_new"
	if forExistingOld {
		suffix = "_old"
	}
	return fmt.Sprintf("%s%s_%d%s", stem, suffix, time.Now().Unix()%10000, ext)
}

// renameExistingTargetFile renames an existing file on local FS or remote VFS, falling back to stream-copy + remove
// if a remote VFS driver does not implement atomic POSIX Rename.
func renameExistingTargetFile(ctx context.Context, dstVFS protocol.VFSSession, oldPath, newPath string) error {
	if dstVFS == nil {
		if _, err := os.Stat(newPath); err == nil {
			return fmt.Errorf("target backup filename already exists: %s", filepath.Base(newPath))
		}
		return os.Rename(oldPath, newPath)
	}
	if statTargetPath(ctx, dstVFS, newPath).Exists {
		return fmt.Errorf("target backup filename already exists: %s", path.Base(newPath))
	}
	if err := dstVFS.Rename(ctx, oldPath, newPath); err == nil {
		return nil
	} else {
		// Stream-copy + delete fallback for restricted VFS drivers
		st := statTargetPath(ctx, dstVFS, oldPath)
		if !st.Exists || st.IsDir {
			return err
		}
		rc, rErr := dstVFS.OpenReader(ctx, oldPath, 0)
		if rErr != nil {
			return err
		}
		wc, wErr := dstVFS.OpenWriter(ctx, newPath, protocol.WriteOptions{
			Perm:      0o644,
			Overwrite: false,
			TotalSize: st.Size,
		})
		if wErr != nil {
			_ = rc.Close()
			return err
		}
		_, cpErr := io.Copy(wc, rc)
		_ = rc.Close()
		clErr := wc.Close()
		if cpErr != nil || clErr != nil {
			_ = dstVFS.Remove(ctx, newPath, false)
			if cpErr != nil {
				return cpErr
			}
			return clErr
		}
		return dstVFS.Remove(ctx, oldPath, false)
	}
}

func formatConflictFileMeta(size int64, modTime time.Time, isDir bool) string {
	var parts []string
	if isDir {
		parts = append(parts, "<DIR>")
	} else {
		parts = append(parts, formatByteCount(uint64(max(int64(0), size))))
	}
	if !modTime.IsZero() && modTime.Year() > 1971 {
		parts = append(parts, modTime.Local().Format("2006-01-02 15:04:05"))
	}
	return strings.Join(parts, "  ·  ")
}

// ResolveTransferFileConflict checks whether `dstDir/origName` already exists on `dstVFS` (or local FS when `dstVFS == nil`).
// When a collision exists, it prompts the user via RenderFileConflictModal to Overwrite, Rename the incoming new file,
// Rename the existing old file on target, Skip, or Cancel (with optional batch memory across `batch`).
func (a *AppState) ResolveTransferFileConflict(
	ctx context.Context,
	dstVFS protocol.VFSSession,
	targetLabel string,
	dstDir string,
	origName string,
	srcMeta SourceFileMeta,
	isBatch bool,
	batch *BatchConflictSession,
) (ResolvedTargetFile, error) {
	if batch != nil && batch.IsCancelled() {
		return ResolvedTargetFile{}, ErrTransferCancelledByUser
	}
	origDstPath := joinTargetFSPath(dstVFS != nil, dstDir, origName)
	existing := statTargetPath(ctx, dstVFS, origDstPath)
	if !existing.Exists {
		return ResolvedTargetFile{
			FinalPath: origDstPath,
			FinalName: origName,
			Proceed:   true,
			Overwrote: false,
		}, nil
	}

	applyAutomatic := func(act FileConflictAction) (ResolvedTargetFile, error) {
		switch act {
		case ConflictActionOverwrite:
			return ResolvedTargetFile{
				FinalPath: origDstPath,
				FinalName: origName,
				Proceed:   true,
				Overwrote: true,
			}, nil
		case ConflictActionSkip:
			return ResolvedTargetFile{Proceed: false}, nil
		case ConflictActionRenameNew:
			siblings, cs := listTargetDirectorySiblingMap(ctx, dstVFS, dstDir)
			siblings[func() string {
				if cs {
					return origName
				}
				return strings.ToLower(origName)
			}()] = true
			newName := suggestNonCollidingName(ctx, dstVFS, dstDir, origName, siblings, cs, false)
			return ResolvedTargetFile{
				FinalPath: joinTargetFSPath(dstVFS != nil, dstDir, newName),
				FinalName: newName,
				Proceed:   true,
				Overwrote: false,
			}, nil
		case ConflictActionRenameExisting:
			siblings, cs := listTargetDirectorySiblingMap(ctx, dstVFS, dstDir)
			siblings[func() string {
				if cs {
					return origName
				}
				return strings.ToLower(origName)
			}()] = true
			backupName := suggestNonCollidingName(ctx, dstVFS, dstDir, origName, siblings, cs, true)
			backupPath := joinTargetFSPath(dstVFS != nil, dstDir, backupName)
			if err := renameExistingTargetFile(ctx, dstVFS, origDstPath, backupPath); err != nil {
				return ResolvedTargetFile{}, err
			}
			return ResolvedTargetFile{
				FinalPath: origDstPath,
				FinalName: origName,
				Proceed:   true,
				Overwrote: true,
			}, nil
		default:
			return ResolvedTargetFile{}, ErrTransferCancelledByUser
		}
	}

	if remembered, cancelled := batch.getRemembered(); cancelled {
		return ResolvedTargetFile{}, ErrTransferCancelledByUser
	} else if remembered != "" {
		return applyAutomatic(remembered)
	}

	// Non-UI / UI-thread direct programmatic fallback: overwrite without deadlocking.
	if !a.CanPromptFileConflictInteractively() {
		return ResolvedTargetFile{
			FinalPath: origDstPath,
			FinalName: origName,
			Proceed:   true,
			Overwrote: true,
		}, nil
	}

	// Serialize concurrent conflict prompts so only one modal is presented at a time.
	a.fileConflictPromptMu.Lock()
	defer a.fileConflictPromptMu.Unlock()

	if remembered, cancelled := batch.getRemembered(); cancelled {
		return ResolvedTargetFile{}, ErrTransferCancelledByUser
	} else if remembered != "" {
		return applyAutomatic(remembered)
	}

	siblings, cs := listTargetDirectorySiblingMap(ctx, dstVFS, dstDir)
	origKey := origName
	if !cs {
		origKey = strings.ToLower(origName)
	}
	siblings[origKey] = true

	sugNew := suggestNonCollidingName(ctx, dstVFS, dstDir, origName, siblings, cs, false)
	sugOld := suggestNonCollidingName(ctx, dstVFS, dstDir, origName, siblings, cs, true)

	dispLoc := dstDir
	if strings.TrimSpace(targetLabel) != "" && targetLabel != "LOCAL" {
		dispLoc = targetLabel + " · " + dstDir
	}
	newMeta := formatConflictFileMeta(srcMeta.Size, srcMeta.ModTime, false)
	oldMeta := formatConflictFileMeta(existing.Size, existing.ModTime, existing.IsDir)

	st := a.FileConflictUI
	replyCh := make(chan FileConflictDecision, 1)

	st.mu.Lock()
	st.existingNamesLow = siblings
	st.caseSensitiveFS = cs
	st.replyCh = replyCh
	st.mu.Unlock()

	a.PostUI(func() {
		st.FileName.Set(origName)
		st.DestDisplay.Set(dispLoc)
		st.NewMetaText.Set(newMeta)
		st.OldMetaText.Set(oldMeta)
		st.SuggestedNew.Set(sugNew)
		st.SuggestedOld.Set(sugOld)
		st.RenameMode.Set(ConflictRenameModeNew)
		st.RenameInput.Set(sugNew)
		st.ApplyAll.Set(false)
		st.ShowApplyAll.Set(isBatch)
		st.ValidationErr.Set("")
		st.Open.Set(true)
	})

	var dec FileConflictDecision
	select {
	case dec = <-replyCh:
	case <-ctx.Done():
		a.PostUI(func() {
			st.deliverDecision(FileConflictDecision{Action: ConflictActionCancel})
		})
		return ResolvedTargetFile{}, ctx.Err()
	}

	if dec.ApplyAll && batch != nil && (dec.Action == ConflictActionOverwrite || dec.Action == ConflictActionSkip || dec.Action == ConflictActionRenameNew || dec.Action == ConflictActionRenameExisting) {
		batch.setRemembered(dec.Action)
	}

	switch dec.Action {
	case ConflictActionOverwrite:
		return ResolvedTargetFile{
			FinalPath: origDstPath,
			FinalName: origName,
			Proceed:   true,
			Overwrote: true,
		}, nil

	case ConflictActionRenameNew:
		cleanNew := strings.TrimSpace(dec.NewName)
		return ResolvedTargetFile{
			FinalPath: joinTargetFSPath(dstVFS != nil, dstDir, cleanNew),
			FinalName: cleanNew,
			Proceed:   true,
			Overwrote: false,
		}, nil

	case ConflictActionRenameExisting:
		cleanBackup := strings.TrimSpace(dec.NewName)
		backupPath := joinTargetFSPath(dstVFS != nil, dstDir, cleanBackup)
		if err := renameExistingTargetFile(ctx, dstVFS, origDstPath, backupPath); err != nil {
			return ResolvedTargetFile{}, err
		}
		return ResolvedTargetFile{
			FinalPath: origDstPath,
			FinalName: origName,
			Proceed:   true,
			Overwrote: true,
		}, nil

	case ConflictActionSkip:
		return ResolvedTargetFile{Proceed: false}, nil

	default:
		if batch != nil {
			batch.markCancelled()
		}
		return ResolvedTargetFile{}, ErrTransferCancelledByUser
	}
}

func (st *FileConflictModalState) validateAndSubmitRename(app *AppState) {
	rawName := strings.TrimSpace(st.RenameInput.Peek())
	origName := st.FileName.Peek()
	if rawName == "" || rawName == "." || rawName == ".." || strings.ContainsAny(rawName, "/\\\x00") {
		st.ValidationErr.Set(app.T("conflict.err_invalid_name"))
		return
	}
	if _, err := sysfallback.SanitizeSingleFileName(rawName); err != nil {
		st.ValidationErr.Set(app.T("conflict.err_invalid_name"))
		return
	}

	st.mu.Lock()
	cs := st.caseSensitiveFS
	siblings := st.existingNamesLow
	st.mu.Unlock()

	sameAsOrig := rawName == origName
	if !cs && strings.EqualFold(rawName, origName) {
		sameAsOrig = true
	}
	if sameAsOrig {
		st.ValidationErr.Set(app.T("conflict.err_same_name"))
		return
	}

	lookupKey := rawName
	if !cs {
		lookupKey = strings.ToLower(rawName)
	}
	if siblings != nil && siblings[lookupKey] {
		st.ValidationErr.Set(app.T("conflict.err_target_exists"))
		return
	}

	act := ConflictActionRenameNew
	if st.RenameMode.Peek() == ConflictRenameModeExisting {
		act = ConflictActionRenameExisting
	}
	st.ValidationErr.Set("")
	st.deliverDecision(FileConflictDecision{
		Action:   act,
		NewName:  rawName,
		ApplyAll: st.ApplyAll.Peek(),
	})
}

// RenderFileConflictModal mounts the global File Transfer Collision Resolution dialog
// (Overwrite | Rename Incoming New File | Rename Existing Target File | Skip | Cancel).
func RenderFileConflictModal(app *AppState) {
	if app == nil || app.FileConflictUI == nil {
		return
	}
	st := app.FileConflictUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(s.RGBA(0, 0, 0, 0.60)),
		)
		panel.OnKey(func(ke ui.KeyEvent) bool {
			if ke.Key == ui.KeyEscape {
				st.deliverDecision(FileConflictDecision{Action: ConflictActionCancel})
				return true
			}
			return false
		}).Style(
			s.Width(520),
			s.MaxWidth(s.Percent(94)),
			s.Padding(16, 18),
			s.Radius(8),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1.5),
			s.BorderColor(s.Palette.Warning),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.45)}),
		)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			fname := st.FileName.Get()
			destDisp := st.DestDisplay.Get()
			newMeta := st.NewMetaText.Get()
			oldMeta := st.OldMetaText.Get()
			rMode := st.RenameMode.Get()
			valErr := st.ValidationErr.Get()
			showAll := st.ShowApplyAll.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				// 1. Header
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Icon(IconShield).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Warning), s.Shrink(0))
						ui.Text(app.T("conflict.title")).
							Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					GhostIconButton(IconClose, app.TP("conn.cancel"), false, func() {
						st.deliverDecision(FileConflictDecision{Action: ConflictActionCancel})
					})
				})

				ui.Text(fmt.Sprintf(app.T("conflict.subtitle_fmt"), fname)).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

				// 2. Side-by-side New vs Existing Target Metadata Comparison Card
				ui.Column().Style(
					s.Padding(9, 11),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(5),
					s.Width(s.Fill),
				).Children(func() {
					ui.Text(destDisp).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("conflict.incoming_new_lbl")).
							Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Success), s.Shrink(0))
						ui.Text(newMeta).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("conflict.existing_old_lbl")).
							Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Warning), s.Shrink(0))
						ui.Text(oldMeta).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					})
				})

				// 3. Dual-Mode Rename Box: [Rename Incoming New File] vs [Rename Existing Target File]
				ui.Column().Style(
					s.Padding(9, 11),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(7),
					s.Width(s.Fill),
				).Children(func() {
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						GhostPillButton(
							app.T("conflict.mode_rename_new"),
							app.TP("conflict.mode_rename_new_desc"),
							rMode == ConflictRenameModeNew,
							func() {
								st.RenameMode.Set(ConflictRenameModeNew)
								st.RenameInput.Set(st.SuggestedNew.Peek())
								st.ValidationErr.Set("")
							},
						)
						GhostPillButton(
							app.T("conflict.mode_rename_old"),
							app.TP("conflict.mode_rename_old_desc"),
							rMode == ConflictRenameModeExisting,
							func() {
								st.RenameMode.Set(ConflictRenameModeExisting)
								st.RenameInput.Set(st.SuggestedOld.Peek())
								st.ValidationErr.Set("")
							},
						)
					})

					modeDesc := app.T("conflict.mode_rename_new_desc")
					if rMode == ConflictRenameModeExisting {
						modeDesc = app.T("conflict.mode_rename_old_desc")
					}
					ui.Text(modeDesc).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

					ui.TextInput(st.RenameInput).
						Placeholder(app.TP("conflict.rename_input_ph")).
						OnChange(func() {
							if st.ValidationErr.Peek() != "" {
								st.ValidationErr.Set("")
							}
						}).
						OnSubmit(func() {
							st.validateAndSubmitRename(app)
						}).
						Style(s.Font("monospace"), s.Width(s.Fill))

					if valErr != "" {
						ui.Text(valErr).Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
					}
				})

				if showAll {
					ui.Checkbox(st.ApplyAll, app.T("conflict.apply_all_chk"))
				}

				// 4. Footer Actions: Cancel | Skip | Overwrite | Confirm Rename & Transfer
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Button(app.T("conn.cancel")).OnClick(func() {
							st.deliverDecision(FileConflictDecision{Action: ConflictActionCancel})
						})
						if showAll {
							ui.Button(app.T("conflict.btn_skip")).OnClick(func() {
								st.deliverDecision(FileConflictDecision{
									Action:   ConflictActionSkip,
									ApplyAll: st.ApplyAll.Peek(),
								})
							})
						}
					})

					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Button(app.T("conflict.btn_overwrite")).
							Style(s.TextColor(s.Palette.Warning)).
							OnClick(func() {
								st.deliverDecision(FileConflictDecision{
									Action:   ConflictActionOverwrite,
									ApplyAll: st.ApplyAll.Peek(),
								})
							})

						confirmLbl := app.T("conflict.btn_confirm_rename_new")
						if rMode == ConflictRenameModeExisting {
							confirmLbl = app.T("conflict.btn_confirm_rename_old")
						}
						ui.PrimaryButton(confirmLbl).OnClick(func() {
							st.validateAndSubmitRename(app)
						})
					})
				})
			})
		})
	})
}
