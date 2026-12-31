// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file filer_actions.go
 * @brief Interactive Filer breadcrumb navigation, OSC 7 follow-terminal-directory toggle,
 *        multi-column sorting (`Name` / `Size` / `Time`), and graphical Rename + POSIX `chmod` permissions modal.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"runtime"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
)

// BreadcrumbSegment represents one clickable ancestor path chip in Filer's breadcrumb path bar.
type BreadcrumbSegment struct {
	Label    string
	FullPath string
}

// FilerModalUIState drives Filer's inline Rename and POSIX `chmod` permissions modal dialogs.
type FilerModalUIState struct {
	RenameOpen  *ui.Signal[bool]
	TargetPath  string
	TargetName  string
	NameDraft   *ui.Signal[string]

	ChmodOpen   *ui.Signal[bool]
	ChmodPath   string
	ChmodName   string
	OctalDraft  *ui.Signal[string]
	OwnerR      *ui.Signal[bool]
	OwnerW      *ui.Signal[bool]
	OwnerX      *ui.Signal[bool]
	GroupR      *ui.Signal[bool]
	GroupW      *ui.Signal[bool]
	GroupX      *ui.Signal[bool]
	OtherR      *ui.Signal[bool]
	OtherW      *ui.Signal[bool]
	OtherX      *ui.Signal[bool]
}

func NewFilerModalUIState() *FilerModalUIState {
	return &FilerModalUIState{
		RenameOpen: ui.NewSignal(false),
		NameDraft:  ui.NewSignal(""),
		ChmodOpen:  ui.NewSignal(false),
		OctalDraft: ui.NewSignal("644"),
		OwnerR:     ui.NewSignal(true),
		OwnerW:     ui.NewSignal(true),
		OwnerX:     ui.NewSignal(false),
		GroupR:     ui.NewSignal(true),
		GroupW:     ui.NewSignal(false),
		GroupX:     ui.NewSignal(false),
		OtherR:     ui.NewSignal(true),
		OtherW:     ui.NewSignal(false),
		OtherX:     ui.NewSignal(false),
	}
}

// SplitBreadcrumbSegments decomposes a local or POSIX remote directory path into clickable ancestor chips.
// When more than 5 segments exist, keeps the root + last 4 segments so narrow sidebars never overflow.
func SplitBreadcrumbSegments(dir string, isRemote bool) []BreadcrumbSegment {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return []BreadcrumbSegment{{Label: "/", FullPath: "/"}}
	}
	norm := strings.ReplaceAll(clean, `\`, "/")
	// Handle Windows drive prefix like C:/Users/...
	if !isRemote && len(norm) >= 2 && norm[1] == ':' {
		drive := norm[:2]
		rest := strings.Trim(norm[2:], "/")
		out := []BreadcrumbSegment{{Label: drive, FullPath: drive + `\`}}
		if rest != "" {
			cur := drive
			for _, part := range strings.Split(rest, "/") {
				if part == "" {
					continue
				}
				cur += `\` + part
				out = append(out, BreadcrumbSegment{Label: part, FullPath: cur})
			}
		}
		return clampBreadcrumbTail(out, 5)
	}

	out := []BreadcrumbSegment{{Label: "/", FullPath: "/"}}
	trimmed := strings.Trim(norm, "/")
	if trimmed == "" {
		return out
	}
	cur := ""
	for _, part := range strings.Split(trimmed, "/") {
		if part == "" {
			continue
		}
		cur += "/" + part
		out = append(out, BreadcrumbSegment{Label: part, FullPath: cur})
	}
	return clampBreadcrumbTail(out, 5)
}

func clampBreadcrumbTail(segs []BreadcrumbSegment, maxShow int) []BreadcrumbSegment {
	if len(segs) <= maxShow || maxShow < 3 {
		return segs
	}
	res := make([]BreadcrumbSegment, 0, maxShow)
	res = append(res, segs[0])
	res = append(res, segs[len(segs)-(maxShow-1):]...)
	res[1].Label = "…/" + res[1].Label
	return res
}

// SortFilerItemsByMode sorts Filer directory items keeping ".." first and directories grouped above files,
// ordering within each group by "name", "size", or "time".
func SortFilerItemsByMode(items []FilerItem, sortBy string, desc bool) {
	mode := strings.ToLower(strings.TrimSpace(sortBy))
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Name == ".." {
			return true
		}
		if items[j].Name == ".." {
			return false
		}
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		var less bool
		switch mode {
		case "size":
			if items[i].Size != items[j].Size {
				less = items[i].Size < items[j].Size
			} else {
				less = CompareFoldFast(items[i].Name, items[j].Name) < 0
			}
		case "time":
			if items[i].ModUnix != items[j].ModUnix {
				less = items[i].ModUnix < items[j].ModUnix
			} else {
				less = CompareFoldFast(items[i].Name, items[j].Name) < 0
			}
		default:
			less = CompareFoldFast(items[i].Name, items[j].Name) < 0
		}
		if desc {
			return !less
		}
		return less
	})
}

// CycleFilerSort switches or flips the active Filer sort column ("name", "size", "time") and re-sorts immediately.
func (a *AppState) CycleFilerSort(col string) {
	if a == nil || a.FilerSortBy == nil || a.FilerSortDesc == nil {
		return
	}
	cur := a.FilerSortBy.Peek()
	if cur == col {
		a.FilerSortDesc.Update(func(v bool) bool { return !v })
	} else {
		a.FilerSortBy.Set(col)
		// Default descending for size/time so largest/newest appear first; ascending for name
		a.FilerSortDesc.Set(col == "size" || col == "time")
	}
	curItems := a.FilerItems.Peek()
	cp := make([]FilerItem, len(curItems))
	copy(cp, curItems)
	SortFilerItemsByMode(cp, a.FilerSortBy.Peek(), a.FilerSortDesc.Peek())
	a.FilerItems.Set(cp)
}

// IsFilerFollowTerminalEnabled reports whether OSC 7 terminal `cd` events automatically navigate Filer.
func (a *AppState) IsFilerFollowTerminalEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.FilerFollowTerminal == nil {
		return true
	}
	return a.Settings.FilerFollowTerminal.Get()
}

// IsFilerFollowTerminalEnabledPeek returns the non-tracking OSC 7 follow flag.
func (a *AppState) IsFilerFollowTerminalEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.FilerFollowTerminal == nil {
		return true
	}
	return a.Settings.FilerFollowTerminal.Peek()
}

// ToggleFilerFollowTerminal toggles automatic OSC 7 terminal-to-Filer directory following.
func (a *AppState) ToggleFilerFollowTerminal() {
	if a == nil || a.Settings == nil || a.Settings.FilerFollowTerminal == nil {
		return
	}
	next := !a.Settings.FilerFollowTerminal.Peek()
	a.Settings.FilerFollowTerminal.Set(next)
	if next {
		if tab := a.ResolveOpsTargetTabPeek(); tab != nil {
			if cwd := tab.CurrentWorkDir(); cwd != "" {
				if tab.IsLocalTerm && !a.IsRemoteFiler() {
					a.RefreshFiler(cwd)
				} else if !tab.IsLocalTerm && a.IsRemoteFiler() {
					a.RefreshFiler(cwd)
				}
			}
		}
	}
	a.SaveVaultOrWarn()
}

// OpenFilerRenameModal pops the Rename dialog for item.
func (a *AppState) OpenFilerRenameModal(item FilerItem) {
	if a == nil || a.FilerModal == nil || item.Name == "" || item.Name == ".." {
		return
	}
	a.FilerModal.TargetPath = item.Path
	a.FilerModal.TargetName = item.Name
	a.FilerModal.NameDraft.Set(item.Name)
	a.FilerModal.RenameOpen.Set(true)
}

// RenameFilerEntry renames oldPath to newBaseName inside the same parent directory (Local FS or Remote VFS).
func (a *AppState) RenameFilerEntry(oldPath, newBaseName string) error {
	if a == nil {
		return fmt.Errorf("app state unavailable")
	}
	newBaseName = strings.TrimSpace(newBaseName)
	if newBaseName == "" || strings.ContainsAny(newBaseName, `/\`) {
		return fmt.Errorf("invalid target filename %q", newBaseName)
	}
	vfs := a.activeVFS
	baseDir := a.FilerDir.Peek()
	if vfs == nil {
		newPath := filepath.Join(filepath.Dir(oldPath), newBaseName)
		if err := os.Rename(oldPath, newPath); err != nil {
			return err
		}
		a.PostUI(func() {
			a.SelectedFile.Set(newPath)
			a.StatusBanner.Set("Renamed -> " + newBaseName)
			a.RefreshFiler(baseDir)
		})
		return nil
	}

	parent := path.Dir(strings.ReplaceAll(oldPath, `\`, "/"))
	newRemotePath := path.Join(parent, newBaseName)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := vfs.Rename(ctx, oldPath, newRemotePath); err != nil {
		return err
	}
	a.PostUI(func() {
		a.SelectedFile.Set(newRemotePath)
		a.StatusBanner.Set("Renamed -> " + newBaseName)
		a.RefreshFiler(baseDir)
	})
	return nil
}

func syncChmodBitsFromMode(st *FilerModalUIState, mode fs.FileMode) {
	perm := mode.Perm()
	if perm == 0 {
		perm = 0644
	}
	st.OctalDraft.Set(fmt.Sprintf("%03o", perm))
	st.OwnerR.Set(perm&0400 != 0)
	st.OwnerW.Set(perm&0200 != 0)
	st.OwnerX.Set(perm&0100 != 0)
	st.GroupR.Set(perm&0040 != 0)
	st.GroupW.Set(perm&0020 != 0)
	st.GroupX.Set(perm&0010 != 0)
	st.OtherR.Set(perm&0004 != 0)
	st.OtherW.Set(perm&0002 != 0)
	st.OtherX.Set(perm&0001 != 0)
}

func recomputeOctalFromCheckboxes(st *FilerModalUIState) {
	var perm fs.FileMode
	if st.OwnerR.Peek() {
		perm |= 0400
	}
	if st.OwnerW.Peek() {
		perm |= 0200
	}
	if st.OwnerX.Peek() {
		perm |= 0100
	}
	if st.GroupR.Peek() {
		perm |= 0040
	}
	if st.GroupW.Peek() {
		perm |= 0020
	}
	if st.GroupX.Peek() {
		perm |= 0010
	}
	if st.OtherR.Peek() {
		perm |= 0004
	}
	if st.OtherW.Peek() {
		perm |= 0002
	}
	if st.OtherX.Peek() {
		perm |= 0001
	}
	st.OctalDraft.Set(fmt.Sprintf("%03o", perm))
}

// ParseOctalPerm parses a 3- or 4-digit octal permission string such as "755" or "0600".
func ParseOctalPerm(octalStr string) (fs.FileMode, error) {
	clean := strings.TrimSpace(octalStr)
	if clean == "" {
		return 0, fmt.Errorf("empty octal mode")
	}
	v, err := strconv.ParseUint(clean, 8, 32)
	if err != nil || v > 0777 {
		return 0, fmt.Errorf("invalid POSIX octal permission %q (expected 000..777)", octalStr)
	}
	return fs.FileMode(v), nil
}

// IsFilerPOSIXCapable reports whether the currently mounted Filer filesystem supports POSIX octal `chmod` permissions,
// symbolic links, and remote `.tar.gz` shell operations (true on Linux/macOS local disks and POSIX SSH/SFTP targets;
// false on Windows local/SFTP targets, S3 object storage, MyDesk VFS, RDP drive shares, FTP, WebDAV, and Serial VFS).
func (a *AppState) IsFilerPOSIXCapable() bool {
	if a == nil {
		return false
	}
	if !a.IsRemoteFiler() {
		return runtime.GOOS != "windows"
	}
	vfs := a.activeVFS
	if vfs == nil {
		return runtime.GOOS != "windows"
	}
	proto := strings.ToLower(strings.TrimSpace(vfs.Protocol()))
	switch proto {
	case "ssh", "sftp":
	default:
		return false
	}
	if a.FilerDir != nil && isWindowsDriveStylePath(a.FilerDir.Peek()) {
		return false
	}
	for _, t := range a.Tabs.Peek() {
		if t == nil {
			continue
		}
		if tvfs, ok := t.Session().(protocol.VFSSession); ok && tvfs == vfs {
			if PeekTabTargetOS(t) == "windows" {
				return false
			}
		}
	}
	return true
}

// OpenFilerChmodModal opens the graphical POSIX permissions editor initialized with item's current mode bits.
func (a *AppState) OpenFilerChmodModal(item FilerItem) {
	if a == nil || a.FilerModal == nil || item.Name == "" || item.Name == ".." {
		return
	}
	if !a.IsFilerPOSIXCapable() {
		a.StatusBanner.Set(a.TP("filer.chmod_unsupported_msg"))
		return
	}
	mode := item.Mode
	if mode == 0 {
		if item.IsDir {
			mode = 0755
		} else {
			mode = 0644
		}
	}
	a.FilerModal.ChmodPath = item.Path
	a.FilerModal.ChmodName = item.Name
	syncChmodBitsFromMode(a.FilerModal, mode)
	a.FilerModal.ChmodOpen.Set(true)
}

// ChmodFilerEntry applies mode (e.g., 0755) to targetPath on Local FS or Remote VFS.
func (a *AppState) ChmodFilerEntry(targetPath string, mode fs.FileMode) error {
	if a == nil {
		return fmt.Errorf("app state unavailable")
	}
	vfs := a.activeVFS
	baseDir := a.FilerDir.Peek()
	if vfs == nil {
		if err := os.Chmod(targetPath, mode.Perm()); err != nil {
			return err
		}
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("chmod %03o %s", mode.Perm(), filepath.Base(targetPath)))
			a.RefreshFiler(baseDir)
		})
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := vfs.Chmod(ctx, targetPath, mode.Perm()); err != nil {
		return err
	}
	a.PostUI(func() {
		a.StatusBanner.Set(fmt.Sprintf("chmod %03o %s", mode.Perm(), path.Base(targetPath)))
		a.RefreshFiler(baseDir)
	})
	return nil
}

// RenderFilerRenameAndChmodModals mounts Filer's graphical Rename and POSIX Permissions (`chmod`) dialogs.
func RenderFilerRenameAndChmodModals(app *AppState) {
	if app == nil || app.FilerModal == nil {
		return
	}
	st := app.FilerModal

	// 1. Rename Dialog
	applyRename := func() {
		target := st.TargetPath
		newName := st.NameDraft.Peek()
		st.RenameOpen.Set(false)
		go func() {
			if err := app.RenameFilerEntry(target, newName); err != nil {
				app.PostUI(func() { app.StatusBanner.Set("Rename failed: " + err.Error()) })
			}
		}()
	}

	ui.DialogBase(st.RenameOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 420)
		panel.Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("filer.rename_modal")).Style(s.FontSize(13.5), s.FontWeight(s.Bold))
						GhostIconButton(IconClose, app.TP("conn.close"), false, func() { st.RenameOpen.Set(false) })
					})
					ui.Text(st.TargetPath).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(st.NameDraft).OnSubmit(applyRename).Style(s.Width(s.Fill))
					ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
						SecondaryButton(app.T("conn.cancel"), func() { st.RenameOpen.Set(false) })
						ui.PrimaryButton(app.T("filer.apply_btn")).OnClick(applyRename)
					})
				})
			})
		})
	})

	// 2. POSIX Permissions (`chmod`) Dialog
	applyChmod := func() {
		mode, err := ParseOctalPerm(st.OctalDraft.Peek())
		if err != nil {
			app.StatusBanner.Set(err.Error())
			return
		}
		target := st.ChmodPath
		st.ChmodOpen.Set(false)
		go func() {
			if cErr := app.ChmodFilerEntry(target, mode); cErr != nil {
				app.PostUI(func() { app.StatusBanner.Set("chmod failed: " + cErr.Error()) })
			}
		}()
	}

	renderPermRow := func(roleLabel string, rSig, wSig, xSig *ui.Signal[bool]) {
		toggleBit := func(sig *ui.Signal[bool]) {
			sig.Update(func(v bool) bool { return !v })
			recomputeOctalFromCheckboxes(st)
		}
		ui.Row().Style(
			s.Width(s.Fill),
			s.Justify(s.SpaceBetween),
			s.Align(s.Center),
			s.Padding(5, 8),
			s.Radius(4),
			s.Background(s.Palette.Background),
		).Children(func() {
			ui.Text(roleLabel).Style(s.FontSize(11.5), s.FontWeight(s.Medium))
			ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
				ChipButton("r (4)", "Read", rSig.Get(), func() { toggleBit(rSig) })
				ChipButton("w (2)", "Write", wSig.Get(), func() { toggleBit(wSig) })
				ChipButton("x (1)", "Execute", xSig.Get(), func() { toggleBit(xSig) })
			})
		})
	}

	ui.DialogBase(st.ChmodOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 460)
		panel.Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("filer.chmod_modal")).Style(s.FontSize(13.5), s.FontWeight(s.Bold))
						GhostIconButton(IconClose, app.TP("conn.close"), false, func() { st.ChmodOpen.Set(false) })
					})
					ui.Text(st.ChmodPath).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

					renderPermRow(app.T("filer.chmod_owner"), st.OwnerR, st.OwnerW, st.OwnerX)
					renderPermRow(app.T("filer.chmod_group"), st.GroupR, st.GroupW, st.GroupX)
					renderPermRow(app.T("filer.chmod_other"), st.OtherR, st.OtherW, st.OtherX)

					ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("filer.chmod_octal")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.OctalDraft).
							OnSubmit(applyChmod).
							Style(s.Font("monospace"), s.Width(82))
						ChipButton("755", "rwxr-xr-x", false, func() { syncChmodBitsFromMode(st, 0755) })
						ChipButton("644", "rw-r--r--", false, func() { syncChmodBitsFromMode(st, 0644) })
						ChipButton("600", "rw-------", false, func() { syncChmodBitsFromMode(st, 0600) })
					})
					ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						SecondaryButton(app.T("conn.cancel"), func() { st.ChmodOpen.Set(false) })
						ui.PrimaryButton(app.T("filer.apply_btn")).OnClick(applyChmod)
					})
				})
			})
		})
	})
}
