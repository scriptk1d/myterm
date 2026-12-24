/**
 * @file explorer_folders.go
 * @brief Hierarchical connection folders, per-folder optional protocol sub-category configuration,
 *        and custom bookmark display name management for Explorer.
 * @ingroup workbench
 */
package workbench

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/vault"
)

// BookmarkManagerDialogState holds modal state for creating/renaming Explorer folders
// (including optional per-folder protocol sub-category selection) and customizing connection display names.
type BookmarkManagerDialogState struct {
	FolderModalOpen     *ui.Signal[bool]
	FolderModalMode     *ui.Signal[string] // "create", "rename", "create_and_move"
	FolderOldPath       *ui.Signal[string]
	FolderPathInput     *ui.Signal[string]
	FolderMoveBMID      *ui.Signal[string]
	FolderProtoEnabled  *ui.Signal[bool]
	FolderProtoFamilies *ui.Signal[map[string]bool]
	FolderErr           *ui.Signal[string]

	EditBMOpen   *ui.Signal[bool]
	EditBMID     *ui.Signal[string]
	EditBMURI    *ui.Signal[string]
	EditBMName   *ui.Signal[string]
	EditBMFolder *ui.Signal[string]
	EditBMErr    *ui.Signal[string]
}

func defaultFolderProtoFamiliesMap() map[string]bool {
	return map[string]bool{
		string(FamilyShell):   true,
		string(FamilyDesktop): true,
		string(FamilyVFS):     true,
		string(FamilyRaw):     true,
	}
}

// NewBookmarkManagerDialogState constructs reactive dialog state for Explorer folder & custom display name operations.
func NewBookmarkManagerDialogState() *BookmarkManagerDialogState {
	return &BookmarkManagerDialogState{
		FolderModalOpen:     ui.NewSignal(false),
		FolderModalMode:     ui.NewSignal("create"),
		FolderOldPath:       ui.NewSignal(""),
		FolderPathInput:     ui.NewSignal(""),
		FolderMoveBMID:      ui.NewSignal(""),
		FolderProtoEnabled:  ui.NewSignal(false),
		FolderProtoFamilies: ui.NewSignalFunc(defaultFolderProtoFamiliesMap(), nil),
		FolderErr:           ui.NewSignal(""),

		EditBMOpen:   ui.NewSignal(false),
		EditBMID:     ui.NewSignal(""),
		EditBMURI:    ui.NewSignal(""),
		EditBMName:   ui.NewSignal(""),
		EditBMFolder: ui.NewSignal(""),
		EditBMErr:    ui.NewSignal(""),
	}
}

// NormalizeFolderPath cleans slash-delimited folder paths (e.g. " /prod//core-nodes/ " -> "prod/core-nodes").
func NormalizeFolderPath(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	parts := strings.Split(cleaned, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		seg := strings.TrimSpace(p)
		if seg != "" && seg != "." && seg != ".." {
			out = append(out, seg)
		}
	}
	return strings.Join(out, "/")
}

// AllBookmarkFoldersSorted returns the hierarchical union of explicitly ordered folders, parent prefixes,
// and folders referenced by saved bookmarks, preserving user drag-and-drop sibling order.
func (a *AppState) AllBookmarkFoldersSorted() []string {
	var explicit []string
	if a.BookmarkFolders != nil {
		explicit = a.BookmarkFolders.Get()
	}
	var extras []string
	if a.Bookmarks != nil {
		for _, bm := range a.Bookmarks.Get() {
			if bm.Folder != "" {
				extras = append(extras, bm.Folder)
			}
		}
	}
	return OrderFolderTreePreservingOrder(explicit, extras)
}

// AllBookmarkFoldersPeek is the non-reactive snapshot variant of AllBookmarkFoldersSorted.
func (a *AppState) AllBookmarkFoldersPeek() []string {
	var explicit []string
	if a.BookmarkFolders != nil {
		explicit = a.BookmarkFolders.Peek()
	}
	var extras []string
	if a.Bookmarks != nil {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.Folder != "" {
				extras = append(extras, bm.Folder)
			}
		}
	}
	return OrderFolderTreePreservingOrder(explicit, extras)
}

// CreateBookmarkFolder creates a new connection folder (supporting nested paths like "prod-cluster/core-gateway") and saves to Vault.
func (a *AppState) CreateBookmarkFolder(folderPath string) string {
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return ""
	}
	cur := append([]string(nil), a.AllBookmarkFoldersPeek()...)
	cur = append(cur, norm)
	next := OrderFolderTreePreservingOrder(cur, nil)
	a.BookmarkFolders.Set(next)
	a.StatusBanner.Set(a.TP("explorer.new_folder") + ": " + norm)
	_ = a.SaveVault()
	return norm
}

// RenameBookmarkFolder renames oldPath -> newPath across explicit folders, nested subfolders, protocol specs, and all contained bookmarks.
func (a *AppState) RenameBookmarkFolder(oldPath, newPath string) {
	oldNorm := NormalizeFolderPath(oldPath)
	newNorm := NormalizeFolderPath(newPath)
	if oldNorm == "" || newNorm == "" || oldNorm == newNorm {
		return
	}
	rewrite := func(p string) string {
		n := NormalizeFolderPath(p)
		if n == oldNorm {
			return newNorm
		}
		if strings.HasPrefix(n, oldNorm+"/") {
			return newNorm + strings.TrimPrefix(n, oldNorm)
		}
		return n
	}

	var rewritten []string
	for _, f := range a.AllBookmarkFoldersPeek() {
		rewritten = append(rewritten, rewrite(f))
	}
	a.BookmarkFolders.Set(OrderFolderTreePreservingOrder(rewritten, nil))
	a.MigrateExplorerFolderProtoSpecsOnRename(oldNorm, newNorm)

	curBMs := a.Bookmarks.Peek()
	nextBMs := make([]Bookmark, len(curBMs))
	for i, bm := range curBMs {
		bm.Folder = rewrite(bm.Folder)
		nextBMs[i] = bm
	}
	a.Bookmarks.Set(nextBMs)
	a.StatusBanner.Set(oldNorm + " -> " + newNorm)
	_ = a.SaveVault()
}

// DeleteBookmarkFolder deletes a folder (and subfolders) while safely moving any bookmarks inside back to root.
func (a *AppState) DeleteBookmarkFolder(folderPath string) {
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return
	}
	matches := func(p string) bool {
		n := NormalizeFolderPath(p)
		return n == norm || strings.HasPrefix(n, norm+"/")
	}

	var nextFolders []string
	for _, f := range a.BookmarkFolders.Peek() {
		if !matches(f) {
			nextFolders = append(nextFolders, f)
		}
	}
	a.BookmarkFolders.Set(nextFolders)

	specSig := a.ExplorerFolderProtoSpecsSignal()
	prevSpecs := specSig.Peek()
	if len(prevSpecs) > 0 {
		nextSpecs := make(map[string]vault.ExplorerFolderProtoSpec, len(prevSpecs))
		for k, v := range prevSpecs {
			if k == ExplorerRootProtoKey || !matches(k) {
				nextSpecs[k] = v
			}
		}
		specSig.Set(nextSpecs)
	}
	fSig := a.ExplorerFocusFolderSignal()
	if curF := fSig.Peek(); curF != "" {
		fp, _, _ := DecodeExplorerFocus(curF)
		if matches(fp) {
			parent := ""
			if slash := strings.LastIndexByte(norm, '/'); slash > 0 {
				parent = norm[:slash]
			}
			fSig.Set(parent)
		}
	}

	curBMs := a.Bookmarks.Peek()
	nextBMs := make([]Bookmark, len(curBMs))
	for i, bm := range curBMs {
		if matches(bm.Folder) {
			bm.Folder = ""
		}
		nextBMs[i] = bm
	}
	a.Bookmarks.Set(nextBMs)
	a.StatusBanner.Set(a.TP("explorer.delete_folder") + ": " + norm)
	_ = a.SaveVault()
}

// RenameBookmark updates the custom display name of an existing saved connection bookmark.
func (a *AppState) RenameBookmark(bookmarkID, customDisplayName string) bool {
	name := strings.TrimSpace(customDisplayName)
	if bookmarkID == "" || name == "" {
		return false
	}
	cur := a.Bookmarks.Peek()
	var oldName, targetURI string
	updated := false
	next := make([]Bookmark, len(cur))
	for i, bm := range cur {
		if bm.ID == bookmarkID {
			oldName = bm.Name
			targetURI = bm.URI
			bm.Name = name
			updated = true
		}
		next[i] = bm
	}
	if !updated {
		return false
	}
	a.Bookmarks.Set(next)
	for _, tab := range a.Tabs.Peek() {
		if tab.RawURI == targetURI && tab.Title.Peek() == oldName {
			tab.Title.Set(name)
		}
	}
	a.StatusBanner.Set(name)
	_ = a.SaveVault()
	return true
}

// MoveBookmarkToFolder moves a saved connection into folderPath (or "" to move out to root).
func (a *AppState) MoveBookmarkToFolder(bookmarkID, folderPath string) bool {
	norm := NormalizeFolderPath(folderPath)
	if norm != "" {
		a.CreateBookmarkFolder(norm)
	}
	cur := a.Bookmarks.Peek()
	updated := false
	next := make([]Bookmark, len(cur))
	for i, bm := range cur {
		if bm.ID == bookmarkID {
			bm.Folder = norm
			updated = true
		}
		next[i] = bm
	}
	if !updated {
		return false
	}
	a.Bookmarks.Set(next)
	_ = a.SaveVault()
	return true
}

// UpdateBookmarkNameAndFolder atomically updates both custom display name and folder assignment of a saved connection.
func (a *AppState) UpdateBookmarkNameAndFolder(bookmarkID, customDisplayName, folderPath string) bool {
	name := strings.TrimSpace(customDisplayName)
	if bookmarkID == "" || name == "" {
		return false
	}
	normFolder := NormalizeFolderPath(folderPath)
	if normFolder != "" {
		a.CreateBookmarkFolder(normFolder)
	}
	cur := a.Bookmarks.Peek()
	var oldName, targetURI string
	updated := false
	next := make([]Bookmark, len(cur))
	for i, bm := range cur {
		if bm.ID == bookmarkID {
			oldName = bm.Name
			targetURI = bm.URI
			bm.Name = name
			bm.Folder = normFolder
			updated = true
		}
		next[i] = bm
	}
	if !updated {
		return false
	}
	a.Bookmarks.Set(next)
	for _, tab := range a.Tabs.Peek() {
		if tab.RawURI == targetURI && tab.Title.Peek() == oldName {
			tab.Title.Set(name)
		}
	}
	a.StatusBanner.Set(name)
	_ = a.SaveVault()
	return true
}

// OpenCreateFolderModal opens the modal to create a new top-level or nested subfolder (defaulting to active focus folder when parentPrefix is empty).
func (a *AppState) OpenCreateFolderModal(parentPrefix string, moveBookmarkID string) {
	if a.BMDialog == nil {
		return
	}
	d := a.BMDialog
	d.FolderErr.Set("")
	d.FolderMoveBMID.Set(moveBookmarkID)
	if moveBookmarkID != "" {
		d.FolderModalMode.Set("create_and_move")
	} else {
		d.FolderModalMode.Set("create")
	}
	if parentPrefix == "" {
		if curFocus := strings.TrimSpace(a.ExplorerFocusFolderSignal().Peek()); curFocus != "" {
			fp, _, _ := DecodeExplorerFocus(curFocus)
			parentPrefix = fp
		}
	}
	initPath := NormalizeFolderPath(parentPrefix)
	if initPath != "" {
		initPath += "/"
	}
	d.FolderPathInput.Set(initPath)
	d.FolderProtoEnabled.Set(false)
	d.FolderProtoFamilies.Set(defaultFolderProtoFamiliesMap())
	d.FolderModalOpen.Set(true)
}

// OpenRenameFolderModal opens the modal to rename an existing folder path and configure its protocol sub-categories.
func (a *AppState) OpenRenameFolderModal(folderPath string) {
	if a.BMDialog == nil {
		return
	}
	norm := NormalizeFolderPath(folderPath)
	d := a.BMDialog
	d.FolderErr.Set("")
	d.FolderModalMode.Set("rename")
	d.FolderOldPath.Set(norm)
	d.FolderPathInput.Set(norm)
	d.FolderMoveBMID.Set("")

	spec := a.GetExplorerFolderProtoSpecPeek(norm)
	d.FolderProtoEnabled.Set(spec.Enabled)
	famMap := defaultFolderProtoFamiliesMap()
	if len(spec.Families) > 0 {
		famMap = map[string]bool{}
		for _, fk := range spec.Families {
			famMap[fk] = true
		}
	}
	d.FolderProtoFamilies.Set(famMap)
	d.FolderModalOpen.Set(true)
}

// OpenEditBookmarkModal opens the modal to customize a connection's display name and folder.
func (a *AppState) OpenEditBookmarkModal(bm Bookmark) {
	if a.BMDialog == nil {
		return
	}
	d := a.BMDialog
	d.EditBMErr.Set("")
	d.EditBMID.Set(bm.ID)
	d.EditBMURI.Set(bm.URI)
	d.EditBMName.Set(bm.Name)
	d.EditBMFolder.Set(bm.Folder)
	d.EditBMOpen.Set(true)
}

// RenderExplorerFolderAndRenameDialogs mounts the Create/Rename Folder modal (with per-folder protocol sub-category selector)
// and Edit Connection Display Name modal.
func RenderExplorerFolderAndRenameDialogs(app *AppState) {
	if app.BMDialog == nil {
		return
	}
	d := app.BMDialog

	// 1. Create / Rename / Configure Folder Modal
	ui.DialogBase(d.FolderModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(s.RGBA(0, 0, 0, 0.56)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "folder.dlg_create_title", 488, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.38)}))

		submitFolder := func() {
			norm := NormalizeFolderPath(d.FolderPathInput.Peek())
			if norm == "" {
				d.FolderErr.Set("Folder name cannot be empty")
				return
			}
			mode := d.FolderModalMode.Peek()
			switch mode {
			case "rename":
				oldP := NormalizeFolderPath(d.FolderOldPath.Peek())
				if oldP != "" && oldP != norm {
					app.RenameBookmarkFolder(oldP, norm)
				}
			case "create_and_move":
				app.CreateBookmarkFolder(norm)
				if bmID := d.FolderMoveBMID.Peek(); bmID != "" {
					app.MoveBookmarkToFolder(bmID, norm)
				}
			default:
				app.CreateBookmarkFolder(norm)
			}

			enabled := d.FolderProtoEnabled.Peek()
			var picked []string
			if enabled {
				fMap := d.FolderProtoFamilies.Peek()
				for _, fam := range []ConnFamily{FamilyShell, FamilyDesktop, FamilyVFS, FamilyRaw} {
					if fMap[string(fam)] {
						picked = append(picked, string(fam))
					}
				}
				if len(picked) == 0 {
					enabled = false
				}
			}
			app.SetExplorerFolderProtoSpec(norm, vault.ExplorerFolderProtoSpec{
				Enabled:  enabled,
				Families: picked,
			})

			d.FolderErr.Set("")
			d.FolderModalOpen.Set(false)
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string {
					if d.FolderModalMode.Get() == "rename" {
						return app.T("folder.dlg_rename_title")
					}
					return app.T("folder.dlg_create_title")
				}).Style(s.FontSize(15), s.FontWeight(s.Semibold))
				RenderStudioHeaderRightControls(app, "folder.dlg_create_title", 488, 0, app.TP("conn.close"), func() {
					d.FolderModalOpen.Set(false)
				})
			})

			ui.Text(func() string { return app.T("folder.dlg_subtitle") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("folder.dlg_name_label") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(d.FolderPathInput).
					Placeholder(app.TP("folder.dlg_name_ph")).
					OnSubmit(submitFolder).
					Style(s.Width(s.Fill))
			})

			// Optional Per-Folder Protocol Sub-Category Selector (`Grouped` with selectable protocol branches vs `Flat`)
			ui.Column().
				Style(
					s.Gap(6),
					s.Width(s.Fill),
					s.Padding(8, 10),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).
				Children(func() {
					ui.Text(func() string { return app.T("folder.proto_section_label") }).
						Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						isGrouped := d.FolderProtoEnabled.Get()
						ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							GhostPillButton(app.T("folder.proto_mode_grouped"), app.TP("folder.proto_mode_grouped"), isGrouped, func() {
								d.FolderProtoEnabled.Set(true)
								cur := d.FolderProtoFamilies.Peek()
								anyOn := false
								for _, v := range cur {
									if v {
										anyOn = true
										break
									}
								}
								if !anyOn {
									d.FolderProtoFamilies.Set(defaultFolderProtoFamiliesMap())
								}
							})
							GhostPillButton(app.T("folder.proto_mode_flat"), app.TP("folder.proto_mode_flat"), !isGrouped, func() {
								d.FolderProtoEnabled.Set(false)
							})
						})
					})

					ui.Show(func() bool { return d.FolderProtoEnabled.Get() }, func() {
						ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string { return app.T("folder.proto_pick_hint") }).
								Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))

							ui.Dynamic(func() {
								_ = app.Locale.Get()
								fMap := d.FolderProtoFamilies.Get()
								allChecked := fMap[string(FamilyShell)] && fMap[string(FamilyDesktop)] && fMap[string(FamilyVFS)] && fMap[string(FamilyRaw)]
								ui.Row().Style(s.Gap(5), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									for _, famItem := range []ConnFamily{FamilyShell, FamilyDesktop, FamilyVFS, FamilyRaw} {
										fam := famItem
										fk := string(fam)
										checked := fMap[fk]
										hexCol := FamilyBadgeHex(fam)
										ui.ButtonBase().
											Label(app.T(FamilyShortKey(fam))).
											OnClick(func() {
												prev := d.FolderProtoFamilies.Peek()
												next := make(map[string]bool, len(prev)+1)
												for k, v := range prev {
													next[k] = v
												}
												next[fk] = !prev[fk]
												d.FolderProtoFamilies.Set(next)
											}).
											Style(
												s.Height(24),
												s.Padding(0, 8),
												s.Gap(5),
												s.Align(s.Center),
												s.Radius(4),
												s.Background(func() s.Color {
													if checked {
														return s.Hex(hexCol).Alpha(0.16)
													}
													return s.Palette.Surface
												}()),
												s.BorderWidth(1),
												s.BorderColor(func() s.Color {
													if checked {
														return s.Hex(hexCol)
													}
													return s.Palette.Border
												}()),
												s.Hover(s.Background(s.Palette.SurfaceHover)),
												s.Cursor(s.CursorPointer),
											).
											Children(func() {
												ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex(hexCol)), s.Shrink(0))
												ui.Text(app.T(FamilyShortKey(fam))).Style(
													s.FontSize(10.5),
													s.FontWeight(func() s.Weight {
														if checked {
															return s.Semibold
														}
														return s.Regular
													}()),
													s.TextColor(func() s.Color {
														if checked {
															return s.Palette.Text
														}
														return s.Palette.TextMuted
													}()),
													s.SingleLine(true),
												)
											})
									}
									if !allChecked {
										GhostPillButton(app.T("folder.proto_auto_all"), app.TP("folder.proto_auto_all"), false, func() {
											d.FolderProtoFamilies.Set(defaultFolderProtoFamiliesMap())
										})
									}
								})
							})
						})
					})
				})

			ui.Show(func() bool { return d.FolderErr.Get() != "" }, func() {
				ui.Text(d.FolderErr).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.FolderModalOpen.Set(false)
				})
				ui.PrimaryButton(app.T("folder.dlg_save")).OnClick(submitFolder)
			})
		})
	})

	// 2. Customize Connection Display Name & Folder Modal
	ui.DialogBase(d.EditBMOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(s.RGBA(0, 0, 0, 0.56)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "bm.edit_dlg_title", 480, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.38)}))

		submitEdit := func() {
			name := strings.TrimSpace(d.EditBMName.Peek())
			if name == "" {
				d.EditBMErr.Set("Display name cannot be empty")
				return
			}
			app.UpdateBookmarkNameAndFolder(d.EditBMID.Peek(), name, d.EditBMFolder.Peek())
			d.EditBMErr.Set("")
			d.EditBMOpen.Set(false)
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("bm.edit_dlg_title") }).
					Style(s.FontSize(15), s.FontWeight(s.Semibold))
				RenderStudioHeaderRightControls(app, "bm.edit_dlg_title", 480, 0, app.TP("conn.close"), func() {
					d.EditBMOpen.Set(false)
				})
			})
			ui.Text(func() string { return app.T("bm.edit_dlg_subtitle") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			ui.Text(func() string { return app.DisplayURI(d.EditBMURI.Get()) }).
				Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("bm.edit_name_label") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(d.EditBMName).
					Placeholder(app.TP("bm.edit_name_ph")).
					OnSubmit(submitEdit).
					Style(s.Width(s.Fill))
			})

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("bm.edit_folder_label") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				RenderConnectionFolderSelector(app, d.EditBMFolder)
			})

			ui.Show(func() bool { return d.EditBMErr.Get() != "" }, func() {
				ui.Text(d.EditBMErr).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.EditBMOpen.Set(false)
				})
				ui.PrimaryButton(app.T("bm.edit_save")).OnClick(submitEdit)
			})
		})
	})
}
