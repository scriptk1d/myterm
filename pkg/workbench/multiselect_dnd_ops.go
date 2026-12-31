/**
 * @file multiselect_dnd_ops.go
 * @brief Multi-select state management, contiguous multi-item & multi-folder seam drag-and-drop reordering,
 *        batch operations (Connect All, Run All, Paste All, Batch Pin/Unpin, Batch Move to Folder, Copy URIs,
 *        Export Selected JSON, and Safe Two-Step Batch Delete), inline Batch Action Toolbars, multi-select
 *        context menus, and Filer multi-item drag-to-folder relocation for `myterm v1.53.0`.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

// DraggedFilerBatch carries one or more selected Filer entry paths during row drag-and-drop into folders or breadcrumbs.
type DraggedFilerBatch struct {
	Paths []string
}

// AllIDs returns deduplicated bookmark IDs carried by a single or multi-select Explorer drag payload.
func (d DraggedBookmark) AllIDs() []string {
	if len(d.IDs) == 0 {
		if d.ID == "" {
			return nil
		}
		return []string{d.ID}
	}
	out := make([]string, 0, len(d.IDs))
	seen := make(map[string]bool, len(d.IDs))
	for _, id := range d.IDs {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 && d.ID != "" {
		return []string{d.ID}
	}
	return out
}

// ContainsID reports whether `targetID` is included in the dragged bookmark batch.
func (d DraggedBookmark) ContainsID(targetID string) bool {
	if targetID == "" {
		return false
	}
	for _, id := range d.AllIDs() {
		if id == targetID {
			return true
		}
	}
	return false
}

// AllPaths returns deduplicated normalized folder paths carried by a single or multi-select Explorer folder drag payload.
func (d DraggedBookmarkFolder) AllPaths() []string {
	if len(d.Paths) == 0 {
		norm := NormalizeFolderPath(d.Path)
		if norm == "" {
			return nil
		}
		return []string{norm}
	}
	out := make([]string, 0, len(d.Paths))
	seen := make(map[string]bool, len(d.Paths))
	for _, p := range d.Paths {
		norm := NormalizeFolderPath(p)
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return pruneRedundantDescendantFolders(out)
}

// ConflictsWithTarget reports whether ALL dragged folders are invalid/self/ancestor targets for `dstFolder`.
func (d DraggedBookmarkFolder) ConflictsWithTarget(dstFolder string) bool {
	dst := NormalizeFolderPath(dstFolder)
	paths := d.AllPaths()
	if len(paths) == 0 {
		return true
	}
	for _, src := range paths {
		if src != "" && src != dst && !strings.HasPrefix(dst, src+"/") {
			return false
		}
	}
	return true
}

// AllIDs returns deduplicated snippet IDs carried by a single or multi-select QuickBar drag payload.
func (d DraggedSnippet) AllIDs() []string {
	if len(d.IDs) == 0 {
		if d.ID == "" {
			return nil
		}
		return []string{d.ID}
	}
	out := make([]string, 0, len(d.IDs))
	seen := make(map[string]bool, len(d.IDs))
	for _, id := range d.IDs {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 && d.ID != "" {
		return []string{d.ID}
	}
	return out
}

// ContainsID reports whether `targetID` is included in the dragged snippet batch.
func (d DraggedSnippet) ContainsID(targetID string) bool {
	if targetID == "" {
		return false
	}
	for _, id := range d.AllIDs() {
		if id == targetID {
			return true
		}
	}
	return false
}

// AllPaths returns deduplicated normalized folder paths carried by a single or multi-select QuickBar folder drag payload.
func (d DraggedSnippetFolder) AllPaths() []string {
	if len(d.Paths) == 0 {
		norm := NormalizeFolderPath(d.Path)
		if norm == "" {
			return nil
		}
		return []string{norm}
	}
	out := make([]string, 0, len(d.Paths))
	seen := make(map[string]bool, len(d.Paths))
	for _, p := range d.Paths {
		norm := NormalizeFolderPath(p)
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return pruneRedundantDescendantFolders(out)
}

// ConflictsWithTarget reports whether ALL dragged snippet folders conflict with `dstFolder`.
func (d DraggedSnippetFolder) ConflictsWithTarget(dstFolder string) bool {
	dst := NormalizeFolderPath(dstFolder)
	paths := d.AllPaths()
	if len(paths) == 0 {
		return true
	}
	for _, src := range paths {
		if src != "" && src != dst && !strings.HasPrefix(dst, src+"/") {
			return false
		}
	}
	return true
}

func pruneRedundantDescendantFolders(paths []string) []string {
	if len(paths) <= 1 {
		return paths
	}
	out := make([]string, 0, len(paths))
	for i, cand := range paths {
		isDescendant := false
		for j, other := range paths {
			if i != j && other != "" && strings.HasPrefix(cand, other+"/") {
				isDescendant = true
				break
			}
		}
		if !isDescendant {
			out = append(out, cand)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Per-AppState Multi-Selection State for Explorer & QuickBar
// ---------------------------------------------------------------------------

type panelMultiSelectState struct {
	Selected     *ui.Set[string]
	MultiMode    *ui.Signal[bool]
	ExplicitBar  *ui.Signal[bool]
	ConfirmDel   *ui.Signal[bool]
	MoveMenuOpen *ui.Signal[bool]
	LastAnchor   string
}

func newPanelMultiSelectState() *panelMultiSelectState {
	return &panelMultiSelectState{
		Selected:     ui.NewSet[string](),
		MultiMode:    ui.NewSignal(false),
		ExplicitBar:  ui.NewSignal(false),
		ConfirmDel:   ui.NewSignal(false),
		MoveMenuOpen: ui.NewSignal(false),
	}
}

var (
	multiSelStateMu   sync.RWMutex
	explorerMultiMap  = make(map[*AppState]*panelMultiSelectState)
	quickBarMultiMap  = make(map[*AppState]*panelMultiSelectState)
)

func (a *AppState) explorerMultiState() *panelMultiSelectState {
	if a == nil {
		return newPanelMultiSelectState()
	}
	multiSelStateMu.RLock()
	st := explorerMultiMap[a]
	multiSelStateMu.RUnlock()
	if st != nil {
		return st
	}
	multiSelStateMu.Lock()
	defer multiSelStateMu.Unlock()
	if st = explorerMultiMap[a]; st == nil {
		st = newPanelMultiSelectState()
		explorerMultiMap[a] = st
	}
	return st
}

func (a *AppState) quickBarMultiState() *panelMultiSelectState {
	if a == nil {
		return newPanelMultiSelectState()
	}
	multiSelStateMu.RLock()
	st := quickBarMultiMap[a]
	multiSelStateMu.RUnlock()
	if st != nil {
		return st
	}
	multiSelStateMu.Lock()
	defer multiSelStateMu.Unlock()
	if st = quickBarMultiMap[a]; st == nil {
		st = newPanelMultiSelectState()
		quickBarMultiMap[a] = st
	}
	return st
}

// ExplorerSelectedSet returns the reactive multi-selection key set (`"ebm:<id>"`, `"efold:<path>"`) for Explorer.
func (a *AppState) ExplorerSelectedSet() *ui.Set[string] { return a.explorerMultiState().Selected }

// ExplorerMultiSelectModeSignal returns the reactive toggle signal for Explorer's explicit Multi-Select mode.
func (a *AppState) ExplorerMultiSelectModeSignal() *ui.Signal[bool] {
	return a.explorerMultiState().MultiMode
}

// QuickBarSelectedSet returns the reactive multi-selection key set (`"item:<id>"`, `"root:<id>"`, `"dir:<path>"`) for QuickBar.
func (a *AppState) QuickBarSelectedSet() *ui.Set[string] { return a.quickBarMultiState().Selected }

// QuickBarMultiSelectModeSignal returns the reactive toggle signal for QuickBar's explicit Multi-Select mode.
func (a *AppState) QuickBarMultiSelectModeSignal() *ui.Signal[bool] {
	return a.quickBarMultiState().MultiMode
}

// EnterExplorerMultiSelectMode activates Explorer multi-select mode and optionally pre-selects `rowKey`.
func (a *AppState) EnterExplorerMultiSelectMode(rowKey string) {
	st := a.explorerMultiState()
	st.MultiMode.Set(true)
	st.ExplicitBar.Set(true)
	st.ConfirmDel.Set(false)
	st.MoveMenuOpen.Set(false)
	if rowKey != "" {
		st.Selected.Replace(rowKey)
		st.LastAnchor = rowKey
	} else {
		st.Selected.Clear()
		st.LastAnchor = ""
	}
}

// EnterQuickBarMultiSelectMode activates QuickBar multi-select mode and optionally pre-selects `rowKey`.
func (a *AppState) EnterQuickBarMultiSelectMode(rowKey string) {
	st := a.quickBarMultiState()
	st.MultiMode.Set(true)
	st.ExplicitBar.Set(true)
	st.ConfirmDel.Set(false)
	st.MoveMenuOpen.Set(false)
	if rowKey != "" {
		st.Selected.Replace(rowKey)
		st.LastAnchor = rowKey
	} else {
		st.Selected.Clear()
		st.LastAnchor = ""
	}
}

// ToggleExplorerCheckboxKey toggles `rowKey` in Explorer's selection set (supporting Shift-range extension)
// and automatically activates explicit Multi-Select mode.
func (a *AppState) ToggleExplorerCheckboxKey(rowKey string, visibleKeys []string) {
	st := a.explorerMultiState()
	if rowKey != "" {
		st.MultiMode.Set(true)
	}
	toggleWithOptionalShiftRange(st, rowKey, visibleKeys)
}

// ToggleQuickBarCheckboxKey toggles `rowKey` in QuickBar's selection set (supporting Shift-range extension)
// and automatically activates explicit Multi-Select mode.
func (a *AppState) ToggleQuickBarCheckboxKey(rowKey string, visibleKeys []string) {
	st := a.quickBarMultiState()
	if rowKey != "" {
		st.MultiMode.Set(true)
	}
	toggleWithOptionalShiftRange(st, rowKey, visibleKeys)
}

func toggleWithOptionalShiftRange(st *panelMultiSelectState, rowKey string, visibleKeys []string) {
	if st == nil || rowKey == "" {
		return
	}
	st.MultiMode.Set(true)
	mods := ui.Current().Modifiers()
	if (mods&ui.Shift) != 0 && st.LastAnchor != "" && len(visibleKeys) > 0 {
		i0, i1 := -1, -1
		for i, k := range visibleKeys {
			if k == st.LastAnchor {
				i0 = i
			}
			if k == rowKey {
				i1 = i
			}
		}
		if i0 >= 0 && i1 >= 0 {
			if i0 > i1 {
				i0, i1 = i1, i0
			}
			for i := i0; i <= i1; i++ {
				if visibleKeys[i] != "" {
					st.Selected.Add(visibleKeys[i])
				}
			}
			st.ExplicitBar.Set(true)
			st.ConfirmDel.Set(false)
			return
		}
	}
	st.Selected.Toggle(rowKey)
	st.LastAnchor = rowKey
	st.ExplicitBar.Set(true)
	st.ConfirmDel.Set(false)
}

// ClearExplorerSelection clears Explorer's multi-selection set and exits explicit Multi-Select mode.
func (a *AppState) ClearExplorerSelection() {
	st := a.explorerMultiState()
	st.Selected.Clear()
	st.MultiMode.Set(false)
	st.ExplicitBar.Set(false)
	st.ConfirmDel.Set(false)
	st.MoveMenuOpen.Set(false)
	st.LastAnchor = ""
}

// ClearQuickBarSelection clears QuickBar's multi-selection set and exits explicit Multi-Select mode.
func (a *AppState) ClearQuickBarSelection() {
	st := a.quickBarMultiState()
	st.Selected.Clear()
	st.MultiMode.Set(false)
	st.ExplicitBar.Set(false)
	st.ConfirmDel.Set(false)
	st.MoveMenuOpen.Set(false)
	st.LastAnchor = ""
}

// SelectAllExplorerVisible selects all selectable visible keys (`ebm:*`, `efold:*`) and enables Multi-Select mode.
func (a *AppState) SelectAllExplorerVisible(visibleKeys []string) {
	st := a.explorerMultiState()
	filtered := filterSelectableExplorerKeys(visibleKeys)
	st.Selected.Replace(filtered...)
	if len(filtered) > 0 {
		st.MultiMode.Set(true)
	}
	st.ExplicitBar.Set(st.MultiMode.Peek())
	st.ConfirmDel.Set(false)
}

// InvertExplorerVisible inverts selection across all selectable visible keys currently shown in Explorer.
func (a *AppState) InvertExplorerVisible(visibleKeys []string) {
	st := a.explorerMultiState()
	filtered := filterSelectableExplorerKeys(visibleKeys)
	var next []string
	for _, k := range filtered {
		if !st.Selected.PeekHas(k) {
			next = append(next, k)
		}
	}
	st.Selected.Replace(next...)
	if len(next) > 0 {
		st.MultiMode.Set(true)
	}
	st.ExplicitBar.Set(st.MultiMode.Peek())
	st.ConfirmDel.Set(false)
}

// SelectAllQuickBarVisible selects all selectable visible keys (`item:*`, `root:*`, `dir:*`) and enables Multi-Select mode.
func (a *AppState) SelectAllQuickBarVisible(visibleKeys []string) {
	st := a.quickBarMultiState()
	st.Selected.Replace(visibleKeys...)
	if len(visibleKeys) > 0 {
		st.MultiMode.Set(true)
	}
	st.ExplicitBar.Set(st.MultiMode.Peek())
	st.ConfirmDel.Set(false)
}

// InvertQuickBarVisible inverts selection across all selectable visible keys currently shown in QuickBar.
func (a *AppState) InvertQuickBarVisible(visibleKeys []string) {
	st := a.quickBarMultiState()
	var next []string
	for _, k := range visibleKeys {
		if !st.Selected.PeekHas(k) {
			next = append(next, k)
		}
	}
	st.Selected.Replace(next...)
	if len(next) > 0 {
		st.MultiMode.Set(true)
	}
	st.ExplicitBar.Set(st.MultiMode.Peek())
	st.ConfirmDel.Set(false)
}

func filterSelectableExplorerKeys(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if strings.HasPrefix(k, "ebm:") || strings.HasPrefix(k, "efold:") {
			out = append(out, k)
		}
	}
	return out
}

// SelectedExplorerEntitiesPeek extracts ordered `(bookmarkIDs, folderPaths)` from `ExplorerSelectedSet()`
// matching the user's current bookmark and folder order.
func (a *AppState) SelectedExplorerEntitiesPeek() (bmIDs []string, folderPaths []string) {
	if a == nil {
		return nil, nil
	}
	sel := a.ExplorerSelectedSet()
	if sel.PeekLen() == 0 {
		return nil, nil
	}
	for _, bm := range a.Bookmarks.Peek() {
		if sel.PeekHas("ebm:" + bm.ID) {
			bmIDs = append(bmIDs, bm.ID)
		}
	}
	for _, fp := range a.AllBookmarkFoldersPeek() {
		if sel.PeekHas("efold:" + fp) {
			folderPaths = append(folderPaths, fp)
		}
	}
	return bmIDs, pruneRedundantDescendantFolders(folderPaths)
}

// SelectedQuickBarEntitiesPeek extracts ordered `(snippetIDs, folderPaths)` from `QuickBarSelectedSet()`
// matching the active visible QuickBar sort order.
func (a *AppState) SelectedQuickBarEntitiesPeek() (snippetIDs []string, folderPaths []string) {
	if a == nil {
		return nil, nil
	}
	sel := a.QuickBarSelectedSet()
	if sel.PeekLen() == 0 {
		return nil, nil
	}
	curMode := "custom"
	if a.SnippetSortMode != nil {
		curMode = a.SnippetSortMode.Peek()
	}
	cmds := append([]vault.QuickCommand(nil), a.QuickCommands.Peek()...)
	a.SortQuickCommandsInPlace(cmds, curMode)
	for _, qc := range cmds {
		if sel.PeekHas("item:"+qc.ID) || sel.PeekHas("root:"+qc.ID) {
			snippetIDs = append(snippetIDs, qc.ID)
		}
	}
	for _, fp := range a.AllSnippetFoldersPeek() {
		if sel.PeekHas("dir:" + fp) {
			folderPaths = append(folderPaths, fp)
		}
	}
	return snippetIDs, pruneRedundantDescendantFolders(folderPaths)
}

// ---------------------------------------------------------------------------
// Contiguous Multi-Item Seam Reordering & Multi-Folder Relocation
// ---------------------------------------------------------------------------

// ReorderOrMoveBookmarksBatchPos inserts all bookmarks in `dragIDs` contiguously in their given visual order
// immediately before (`insertAfter == false`) or after (`insertAfter == true`) `targetID`, adopting `targetFolder`.
func (a *AppState) ReorderOrMoveBookmarksBatchPos(dragIDs []string, targetID, targetFolder string, insertAfter bool) bool {
	if a == nil || len(dragIDs) == 0 {
		return false
	}
	dragSet := make(map[string]bool, len(dragIDs))
	orderedIDs := make([]string, 0, len(dragIDs))
	for _, id := range dragIDs {
		if id != "" && !dragSet[id] {
			dragSet[id] = true
			orderedIDs = append(orderedIDs, id)
		}
	}
	if len(orderedIDs) == 0 || (targetID != "" && dragSet[targetID]) {
		return false
	}

	normTargetFolder := NormalizeFolderPath(targetFolder)
	if normTargetFolder != "" {
		a.CreateBookmarkFolder(normTargetFolder)
	}

	cur := a.Bookmarks.Peek()
	byID := make(map[string]Bookmark, len(cur))
	for _, b := range cur {
		byID[b.ID] = b
	}

	movedBatch := make([]Bookmark, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		if b, ok := byID[id]; ok {
			b.Folder = normTargetFolder
			movedBatch = append(movedBatch, b)
		}
	}
	if len(movedBatch) == 0 {
		return false
	}

	without := make([]Bookmark, 0, len(cur))
	for _, b := range cur {
		if !dragSet[b.ID] {
			without = append(without, b)
		}
	}

	insertIdx := len(without)
	if targetID != "" {
		for i, b := range without {
			if b.ID == targetID {
				insertIdx = i
				if insertAfter {
					insertIdx++
				}
				break
			}
		}
	}

	next := make([]Bookmark, 0, len(without)+len(movedBatch))
	next = append(next, without[:insertIdx]...)
	next = append(next, movedBatch...)
	next = append(next, without[insertIdx:]...)

	a.Bookmarks.Set(next)
	_ = a.SaveVault()
	return true
}

// MoveBookmarksAndFoldersBatchToFolder moves `bmIDs` into `targetFolder` (`atTop == true` places them at the top
// of `targetFolder` in their exact relative order) and nests `folderPaths` under `targetFolder` (`""` for Root).
func (a *AppState) MoveBookmarksAndFoldersBatchToFolder(bmIDs []string, folderPaths []string, targetFolder string, atTop bool) int {
	if a == nil {
		return 0
	}
	normDst := NormalizeFolderPath(targetFolder)
	if normDst != "" {
		a.CreateBookmarkFolder(normDst)
	}
	movedCount := 0

	// 1. Nest / promote dragged folders (skipping self or descendant cycles)
	for _, rawFP := range pruneRedundantDescendantFolders(folderPaths) {
		src := NormalizeFolderPath(rawFP)
		if src == "" || src == normDst || strings.HasPrefix(normDst, src+"/") {
			continue
		}
		if a.NestBookmarkFolder(src, normDst) {
			movedCount++
		}
	}

	// 2. Move dragged bookmarks preserving relative visual order
	if len(bmIDs) > 0 {
		dragSet := make(map[string]bool, len(bmIDs))
		cleanIDs := make([]string, 0, len(bmIDs))
		for _, id := range bmIDs {
			if id != "" && !dragSet[id] {
				dragSet[id] = true
				cleanIDs = append(cleanIDs, id)
			}
		}
		if len(cleanIDs) > 0 {
			var firstTargetID string
			if atTop {
				for _, b := range a.Bookmarks.Peek() {
					if !dragSet[b.ID] && NormalizeFolderPath(b.Folder) == normDst {
						firstTargetID = b.ID
						break
					}
				}
			}
			if firstTargetID != "" {
				if a.ReorderOrMoveBookmarksBatchPos(cleanIDs, firstTargetID, normDst, false) {
					movedCount += len(cleanIDs)
				}
			} else {
				cur := a.Bookmarks.Peek()
				byID := make(map[string]Bookmark, len(cur))
				for _, b := range cur {
					byID[b.ID] = b
				}
				var moved []Bookmark
				for _, id := range cleanIDs {
					if b, ok := byID[id]; ok {
						b.Folder = normDst
						moved = append(moved, b)
					}
				}
				if len(moved) > 0 {
					next := make([]Bookmark, 0, len(cur))
					for _, b := range cur {
						if !dragSet[b.ID] {
							next = append(next, b)
						}
					}
					next = append(next, moved...)
					a.Bookmarks.Set(next)
					_ = a.SaveVault()
					movedCount += len(moved)
				}
			}
		}
	}

	if movedCount > 0 {
		dstName := normDst
		if dstName == "" {
			dstName = a.T("msel.move_root")
		}
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.moved_status"), movedCount, dstName))
	}
	return movedCount
}

// ReorderBookmarkFoldersBatchRelative reorders one or more connection folders contiguously before or after `targetFolder`.
func (a *AppState) ReorderBookmarkFoldersBatchRelative(dragFolders []string, targetFolder string, insertAfter bool) bool {
	paths := pruneRedundantDescendantFolders(dragFolders)
	dst := NormalizeFolderPath(targetFolder)
	if a == nil || len(paths) == 0 || dst == "" {
		return false
	}
	changed := false
	if !insertAfter {
		// Insert [F_a, F_b] before Target -> F_a before Target, then F_b before Target -> [..., F_a, F_b, Target]
		for _, fp := range paths {
			if fp != dst && !strings.HasPrefix(dst, fp+"/") {
				if a.ReorderBookmarkFolderRelative(fp, dst, false) {
					changed = true
				}
			}
		}
	} else {
		// Insert [F_a, F_b] after Target -> F_b after Target, then F_a after Target -> [..., Target, F_a, F_b]
		for i := len(paths) - 1; i >= 0; i-- {
			fp := paths[i]
			if fp != dst && !strings.HasPrefix(dst, fp+"/") {
				if a.ReorderBookmarkFolderRelative(fp, dst, true) {
					changed = true
				}
			}
		}
	}
	return changed
}

// ReorderOrMoveSnippetsBatchPos inserts all snippets in `dragIDs` contiguously in their given visual order
// immediately before (`insertAfter == false`) or after (`insertAfter == true`) `targetID`, adopting `targetFolder`
// and `targetID`'s `Pinned` tier while freezing QuickBar sort mode into `"custom"`.
func (a *AppState) ReorderOrMoveSnippetsBatchPos(dragIDs []string, targetID, targetFolder string, insertAfter bool) bool {
	if a == nil || len(dragIDs) == 0 {
		return false
	}
	dragSet := make(map[string]bool, len(dragIDs))
	orderedIDs := make([]string, 0, len(dragIDs))
	for _, id := range dragIDs {
		if id != "" && !dragSet[id] {
			dragSet[id] = true
			orderedIDs = append(orderedIDs, id)
		}
	}
	if len(orderedIDs) == 0 || (targetID != "" && dragSet[targetID]) {
		return false
	}

	normFolder := NormalizeFolderPath(targetFolder)
	if normFolder != "" {
		a.CreateSnippetFolder(normFolder)
	}
	curMode := "custom"
	if a.SnippetSortMode != nil {
		curMode = strings.ToLower(strings.TrimSpace(a.SnippetSortMode.Peek()))
	}

	raw := append([]vault.QuickCommand(nil), a.QuickCommands.Peek()...)
	a.SortQuickCommandsInPlace(raw, curMode)

	byID := make(map[string]vault.QuickCommand, len(raw))
	for _, qc := range raw {
		byID[qc.ID] = qc
	}

	without := make([]vault.QuickCommand, 0, len(raw))
	for _, qc := range raw {
		if !dragSet[qc.ID] {
			without = append(without, qc)
		}
	}

	insertIdx := len(without)
	adoptPinned := false
	hasTargetPin := false
	if targetID != "" {
		for i, qc := range without {
			if qc.ID == targetID {
				if NormalizeFolderPath(qc.Folder) == normFolder {
					adoptPinned = qc.Pinned
					hasTargetPin = true
				}
				insertIdx = i
				if insertAfter {
					insertIdx++
				}
				break
			}
		}
	}

	movedBatch := make([]vault.QuickCommand, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		if qc, ok := byID[id]; ok {
			qc.Folder = normFolder
			if hasTargetPin {
				qc.Pinned = adoptPinned
			}
			movedBatch = append(movedBatch, qc)
		}
	}
	if len(movedBatch) == 0 {
		return false
	}

	next := make([]vault.QuickCommand, 0, len(without)+len(movedBatch))
	next = append(next, without[:insertIdx]...)
	next = append(next, movedBatch...)
	next = append(next, without[insertIdx:]...)

	if a.SnippetSortMode != nil {
		a.SnippetSortMode.Set("custom")
	}
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
	return true
}

// MoveSnippetsAndFoldersBatchToFolder moves `snippetIDs` into `targetFolder` (`""` for Root) and nests `folderPaths` under `targetFolder`.
func (a *AppState) MoveSnippetsAndFoldersBatchToFolder(snippetIDs []string, folderPaths []string, targetFolder string, atTop bool) int {
	if a == nil {
		return 0
	}
	normDst := NormalizeFolderPath(targetFolder)
	if normDst != "" {
		a.CreateSnippetFolder(normDst)
	}
	movedCount := 0

	for _, rawFP := range pruneRedundantDescendantFolders(folderPaths) {
		src := NormalizeFolderPath(rawFP)
		if src == "" || src == normDst || strings.HasPrefix(normDst, src+"/") {
			continue
		}
		if a.NestSnippetFolder(src, normDst) {
			movedCount++
		}
	}

	if len(snippetIDs) > 0 {
		dragSet := make(map[string]bool, len(snippetIDs))
		cleanIDs := make([]string, 0, len(snippetIDs))
		for _, id := range snippetIDs {
			if id != "" && !dragSet[id] {
				dragSet[id] = true
				cleanIDs = append(cleanIDs, id)
			}
		}
		if len(cleanIDs) > 0 {
			curMode := "custom"
			if a.SnippetSortMode != nil {
				curMode = a.SnippetSortMode.Peek()
			}
			var firstTargetID string
			if atTop {
				var inFolder []vault.QuickCommand
				for _, qc := range a.QuickCommands.Peek() {
					if !dragSet[qc.ID] && NormalizeFolderPath(qc.Folder) == normDst && a.IsQuickCommandVisiblePeek(qc) {
						inFolder = append(inFolder, qc)
					}
				}
				if len(inFolder) > 0 {
					a.SortQuickCommandsInPlace(inFolder, curMode)
					firstTargetID = inFolder[0].ID
				}
			}
			if firstTargetID != "" {
				if a.ReorderOrMoveSnippetsBatchPos(cleanIDs, firstTargetID, normDst, false) {
					movedCount += len(cleanIDs)
				}
			} else {
				cur := append([]vault.QuickCommand(nil), a.QuickCommands.Peek()...)
				a.SortQuickCommandsInPlace(cur, curMode)
				byID := make(map[string]vault.QuickCommand, len(cur))
				for _, qc := range cur {
					byID[qc.ID] = qc
				}
				var moved []vault.QuickCommand
				for _, id := range cleanIDs {
					if qc, ok := byID[id]; ok {
						qc.Folder = normDst
						moved = append(moved, qc)
					}
				}
				if len(moved) > 0 {
					var remaining []vault.QuickCommand
					for _, qc := range cur {
						if !dragSet[qc.ID] {
							remaining = append(remaining, qc)
						}
					}
					next := make([]vault.QuickCommand, 0, len(cur))
					if normDst == "" {
						next = append(next, moved...)
						next = append(next, remaining...)
					} else {
						next = append(next, remaining...)
						next = append(next, moved...)
					}
					if a.SnippetSortMode != nil {
						a.SnippetSortMode.Set("custom")
					}
					a.QuickCommands.Set(next)
					_ = a.SaveVault()
					movedCount += len(moved)
				}
			}
		}
	}

	if movedCount > 0 {
		dstName := normDst
		if dstName == "" {
			dstName = a.T("msel.move_root")
		}
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.moved_status"), movedCount, dstName))
	}
	return movedCount
}

// ReorderSnippetFoldersBatchRelative reorders one or more QuickBar folders contiguously before or after `targetFolder`.
func (a *AppState) ReorderSnippetFoldersBatchRelative(dragFolders []string, targetFolder string, insertAfter bool) bool {
	paths := pruneRedundantDescendantFolders(dragFolders)
	dst := NormalizeFolderPath(targetFolder)
	if a == nil || len(paths) == 0 || dst == "" {
		return false
	}
	changed := false
	if !insertAfter {
		for _, fp := range paths {
			if fp != dst && !strings.HasPrefix(dst, fp+"/") {
				if a.ReorderSnippetFolderRelative(fp, dst, false) {
					changed = true
				}
			}
		}
	} else {
		for i := len(paths) - 1; i >= 0; i-- {
			fp := paths[i]
			if fp != dst && !strings.HasPrefix(dst, fp+"/") {
				if a.ReorderSnippetFolderRelative(fp, dst, true) {
					changed = true
				}
			}
		}
	}
	return changed
}

// ---------------------------------------------------------------------------
// Explorer & QuickBar Multi-Select Batch Operations (`target`)
// ---------------------------------------------------------------------------

// ResolveSelectedExplorerBookmarksPeek returns all deduplicated bookmarks directly selected or contained inside selected folders.
func (a *AppState) ResolveSelectedExplorerBookmarksPeek() []Bookmark {
	bmIDs, folderPaths := a.SelectedExplorerEntitiesPeek()
	if len(bmIDs) == 0 && len(folderPaths) == 0 {
		return nil
	}
	idSet := make(map[string]bool, len(bmIDs))
	for _, id := range bmIDs {
		idSet[id] = true
	}
	inSelectedFolder := func(fp string) bool {
		nf := NormalizeFolderPath(fp)
		for _, selFP := range folderPaths {
			if nf == selFP || strings.HasPrefix(nf, selFP+"/") {
				return true
			}
		}
		return false
	}
	var out []Bookmark
	for _, bm := range a.Bookmarks.Peek() {
		if idSet[bm.ID] || inSelectedFolder(bm.Folder) {
			out = append(out, bm)
		}
	}
	return out
}

// BatchOpenSelectedExplorerItems opens session tabs for all selected connection bookmarks (and bookmarks inside selected folders).
func (a *AppState) BatchOpenSelectedExplorerItems() int {
	bms := a.ResolveSelectedExplorerBookmarksPeek()
	for _, bm := range bms {
		a.OpenBookmark(bm)
	}
	if len(bms) > 0 {
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.opened_status"), len(bms)))
	}
	return len(bms)
}

// BatchMoveSelectedExplorerItems moves all selected bookmarks and folders into `targetFolder` (`""` for Root).
func (a *AppState) BatchMoveSelectedExplorerItems(targetFolder string) int {
	bmIDs, folderPaths := a.SelectedExplorerEntitiesPeek()
	n := a.MoveBookmarksAndFoldersBatchToFolder(bmIDs, folderPaths, targetFolder, false)
	st := a.explorerMultiState()
	st.MoveMenuOpen.Set(false)
	st.ConfirmDel.Set(false)
	if n > 0 {
		// Rewrite selected folder keys if nested under targetFolder so selection remains coherent
		normDst := NormalizeFolderPath(targetFolder)
		var nextKeys []string
		for _, id := range bmIDs {
			nextKeys = append(nextKeys, "ebm:"+id)
		}
		for _, fp := range folderPaths {
			base := path.Base(fp)
			newFP := base
			if normDst != "" {
				newFP = normDst + "/" + base
			}
			nextKeys = append(nextKeys, "efold:"+newFP)
		}
		st.Selected.Replace(nextKeys...)
	}
	return n
}

// BatchCopySelectedExplorerURIs copies all selected connection URIs (one per line) to the system clipboard.
func (a *AppState) BatchCopySelectedExplorerURIs() int {
	bms := a.ResolveSelectedExplorerBookmarksPeek()
	if len(bms) == 0 {
		return 0
	}
	lines := make([]string, 0, len(bms))
	for _, bm := range bms {
		lines = append(lines, bm.URI)
	}
	a.CopyTextToClipboard(strings.Join(lines, "\n"))
	a.StatusBanner.Set(fmt.Sprintf(a.T("msel.copied_status"), len(lines)))
	return len(lines)
}

// BatchDeleteSelectedExplorerItems deletes all selected bookmarks (`shell://local` kept safe) and selected folders.
func (a *AppState) BatchDeleteSelectedExplorerItems() int {
	bmIDs, folderPaths := a.SelectedExplorerEntitiesPeek()
	if len(bmIDs) == 0 && len(folderPaths) == 0 {
		return 0
	}
	delSet := make(map[string]bool, len(bmIDs))
	for _, id := range bmIDs {
		delSet[id] = true
	}
	removed := 0
	if len(delSet) > 0 {
		cur := a.Bookmarks.Peek()
		next := make([]Bookmark, 0, len(cur))
		for _, b := range cur {
			if delSet[b.ID] && b.URI != "shell://local" {
				removed++
				continue
			}
			next = append(next, b)
		}
		a.Bookmarks.Set(next)
	}
	for _, fp := range folderPaths {
		a.DeleteBookmarkFolder(fp)
		removed++
	}
	if removed > 0 {
		_ = a.SaveVault()
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.deleted_status"), removed))
	}
	a.ClearExplorerSelection()
	return removed
}

// ResolveSelectedQuickBarCommandsPeek returns all deduplicated quick commands directly selected or inside selected folders.
func (a *AppState) ResolveSelectedQuickBarCommandsPeek() []vault.QuickCommand {
	snipIDs, folderPaths := a.SelectedQuickBarEntitiesPeek()
	if len(snipIDs) == 0 && len(folderPaths) == 0 {
		return nil
	}
	idSet := make(map[string]bool, len(snipIDs))
	for _, id := range snipIDs {
		idSet[id] = true
	}
	inSelectedFolder := func(fp string) bool {
		nf := NormalizeFolderPath(fp)
		for _, selFP := range folderPaths {
			if nf == selFP || strings.HasPrefix(nf, selFP+"/") {
				return true
			}
		}
		return false
	}
	curMode := "custom"
	if a.SnippetSortMode != nil {
		curMode = a.SnippetSortMode.Peek()
	}
	cmds := append([]vault.QuickCommand(nil), a.QuickCommands.Peek()...)
	a.SortQuickCommandsInPlace(cmds, curMode)
	var out []vault.QuickCommand
	for _, qc := range cmds {
		if !a.IsQuickCommandVisiblePeek(qc) {
			continue
		}
		if idSet[qc.ID] || inSelectedFolder(qc.Folder) {
			out = append(out, qc)
		}
	}
	return out
}

// BatchDispatchSelectedQuickBarItems dispatches (or pastes when `pasteOnly == true`) all selected snippets in visual order.
func (a *AppState) BatchDispatchSelectedQuickBarItems(pasteOnly bool) int {
	cmds := a.ResolveSelectedQuickBarCommandsPeek()
	for _, qc := range cmds {
		a.DispatchQuickCommandWithOptions(qc, pasteOnly)
	}
	if len(cmds) > 0 {
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.ran_status"), len(cmds)))
	}
	return len(cmds)
}

// BatchPinSelectedQuickBarItems sets `Pinned = pinned` across all selected QuickBar snippets (and snippets inside selected folders).
func (a *AppState) BatchPinSelectedQuickBarItems(pinned bool) int {
	cmds := a.ResolveSelectedQuickBarCommandsPeek()
	if len(cmds) == 0 {
		return 0
	}
	targetIDs := make(map[string]bool, len(cmds))
	for _, qc := range cmds {
		targetIDs[qc.ID] = true
	}
	cur := a.QuickCommands.Peek()
	next := make([]vault.QuickCommand, len(cur))
	changed := 0
	for i, qc := range cur {
		if targetIDs[qc.ID] && qc.Pinned != pinned {
			qc.Pinned = pinned
			changed++
		}
		next[i] = qc
	}
	if changed > 0 {
		a.QuickCommands.Set(next)
		_ = a.SaveVault()
	}
	return len(cmds)
}

// BatchMoveSelectedQuickBarItems moves all selected QuickBar snippets and folders into `targetFolder` (`""` for Root).
func (a *AppState) BatchMoveSelectedQuickBarItems(targetFolder string) int {
	snipIDs, folderPaths := a.SelectedQuickBarEntitiesPeek()
	n := a.MoveSnippetsAndFoldersBatchToFolder(snipIDs, folderPaths, targetFolder, false)
	st := a.quickBarMultiState()
	st.MoveMenuOpen.Set(false)
	st.ConfirmDel.Set(false)
	if n > 0 {
		normDst := NormalizeFolderPath(targetFolder)
		var nextKeys []string
		keyPrefix := "item:"
		if normDst == "" {
			keyPrefix = "root:"
		}
		for _, id := range snipIDs {
			nextKeys = append(nextKeys, keyPrefix+id)
		}
		for _, fp := range folderPaths {
			base := path.Base(fp)
			newFP := base
			if normDst != "" {
				newFP = normDst + "/" + base
			}
			nextKeys = append(nextKeys, "dir:"+newFP)
		}
		st.Selected.Replace(nextKeys...)
	}
	return n
}

// BatchExportSelectedQuickBarItems serializes selected QuickBar snippets to clean JSON, copies to clipboard, and opens the Snippet IO modal.
func (a *AppState) BatchExportSelectedQuickBarItems() int {
	cmds := a.ResolveSelectedQuickBarCommandsPeek()
	if len(cmds) == 0 {
		return 0
	}
	bundle := struct {
		Version  string               `json:"version"`
		Commands []vault.QuickCommand `json:"commands"`
	}{
		Version:  "1.0",
		Commands: cmds,
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return 0
	}
	jsonText := string(raw)
	a.CopyTextToClipboard(jsonText)
	if a.SnippetIO != nil {
		a.SnippetIO.AuditOK.Set(true)
		a.SnippetIO.AuditBanner.Set(fmt.Sprintf("JSON copied to clipboard (%d commands)", len(cmds)))
		a.SnippetIO.Open.Set(true)
	}
	return len(cmds)
}

// BatchDeleteSelectedQuickBarItems deletes all selected QuickBar snippets (and hides deleted built-ins) plus selected folders.
func (a *AppState) BatchDeleteSelectedQuickBarItems() int {
	snipIDs, folderPaths := a.SelectedQuickBarEntitiesPeek()
	if len(snipIDs) == 0 && len(folderPaths) == 0 {
		return 0
	}
	removed := 0
	for _, id := range snipIDs {
		deleteQuickCommand(a, id)
		removed++
	}
	for _, fp := range folderPaths {
		a.DeleteSnippetFolder(fp)
		removed++
	}
	if removed > 0 {
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.deleted_status"), removed))
	}
	a.ClearQuickBarSelection()
	return removed
}

// BatchMoveFilerPathsToDir relocates one or more dragged local or remote VFS entries (`srcPaths`) into `dstDir`.
func (a *AppState) BatchMoveFilerPathsToDir(srcPaths []string, dstDir string) int {
	if a == nil || len(srcPaths) == 0 || strings.TrimSpace(dstDir) == "" {
		return 0
	}
	vfsClient := a.activeVFS
	isRemote := vfsClient != nil
	cleanDst := cleanComparableDir(dstDir)
	curDir := a.FilerDir.Peek()

	moved := 0
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, rawSrc := range srcPaths {
		src := strings.TrimSpace(rawSrc)
		if src == "" {
			continue
		}
		cleanSrc := cleanComparableDir(src)
		if cleanSrc == cleanDst || strings.HasPrefix(cleanDst+"/", cleanSrc+"/") {
			continue
		}
		var baseName string
		if isRemote {
			baseName = path.Base(strings.ReplaceAll(src, `\`, "/"))
		} else {
			baseName = filepath.Base(src)
		}
		if baseName == "" || baseName == "." || baseName == ".." {
			continue
		}
		dstPath := joinTargetFSPath(isRemote, dstDir, baseName)
		if cleanComparableDir(dstPath) == cleanSrc {
			continue
		}
		var err error
		if isRemote {
			err = vfsClient.Rename(ctx, src, dstPath)
		} else {
			err = os.Rename(src, dstPath)
		}
		if err == nil {
			moved++
		}
	}
	if moved > 0 {
		a.ClearFilerSelection()
		a.StatusBanner.Set(fmt.Sprintf(a.T("msel.moved_status"), moved, dstDir))
		a.RefreshFiler(curDir)
	}
	return moved
}

// ---------------------------------------------------------------------------
// Checkbox-Free Selection Indicator, Inline Batch Action Bars & Context Menus
// ---------------------------------------------------------------------------

// RenderMultiSelectAccentBar renders a compact 3px vertical accent indicator on selected Explorer/QuickBar rows
// in Multi-Select mode, with zero checkbox boxes.
func RenderMultiSelectAccentBar() {
	ui.Box().Style(
		s.Width(3),
		s.Height(16),
		s.Radius(1.5),
		s.Background(s.Palette.Accent),
		s.Shrink(0),
	)
}

// RenderExplorerMultiSelectBar renders the inline Batch Action Bar above Explorer's tree ONLY when MultiMode is active.
func RenderExplorerMultiSelectBar(app *AppState, visibleKeysFn func() []string) {
	st := app.explorerMultiState()
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		if !st.MultiMode.Get() {
			return
		}
		cnt := st.Selected.Len()
		confirmDel := st.ConfirmDel.Get()
		moveOpen := st.MoveMenuOpen.Get()

		ui.Column().
			Style(
				s.Width(s.Fill),
				s.Margin(1, 5, 3, 5),
				s.Padding(4, 6),
				s.Gap(4),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Accent.Alpha(0.65)),
			).
			Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
					ui.Text(fmt.Sprintf(app.T("msel.selected_cnt"), cnt)).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
					)
					ui.Spacer()
					GhostPillButton(app.T("msel.all"), app.TP("msel.all"), false, func() {
						if visibleKeysFn != nil {
							app.SelectAllExplorerVisible(visibleKeysFn())
						}
					})
					GhostPillButton(app.T("msel.invert"), app.TP("msel.invert"), false, func() {
						if visibleKeysFn != nil {
							app.InvertExplorerVisible(visibleKeysFn())
						}
					})
					GhostPillButton(app.T("msel.exit_mode"), app.TP("msel.exit_mode"), false, func() {
						app.ClearExplorerSelection()
					})
				})

				if cnt <= 0 {
					ui.Text(app.T("msel.mode_hint")).Style(
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
					)
					return
				}

				if confirmDel {
					ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ui.Text(fmt.Sprintf(app.T("msel.del_warn"), cnt)).Style(
							s.FontSize(10),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Danger),
							s.Grow(1),
							s.MinWidth(0),
						)
						GhostPillButton(app.T("msel.confirm_del"), app.TP("msel.confirm_del"), true, func() {
							app.BatchDeleteSelectedExplorerItems()
						})
						GhostPillButton(app.T("msel.clear"), app.TP("msel.clear"), false, func() {
							st.ConfirmDel.Set(false)
						})
					})
					return
				}

				ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
					GhostPillButton(app.T("msel.open_all"), app.TP("msel.open_all"), true, func() {
						app.BatchOpenSelectedExplorerItems()
					})
					GhostPillButton(app.T("msel.move_to"), app.TP("msel.move_to"), moveOpen, func() {
						st.MoveMenuOpen.Update(func(v bool) bool { return !v })
					})
					GhostPillButton(app.T("msel.copy_uri"), app.TP("msel.copy_uri"), false, func() {
						app.BatchCopySelectedExplorerURIs()
					})
					GhostPillButton(app.T("msel.delete"), app.TP("msel.delete"), false, func() {
						st.MoveMenuOpen.Set(false)
						st.ConfirmDel.Set(true)
					})
				})

				if moveOpen {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(3, 0, 1, 0),
						s.Gap(3),
						s.Wrap(true),
						s.Align(s.Center),
						s.BorderWidth(1, 0, 0, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						GhostPillButton(app.T("msel.move_root"), app.TP("msel.move_root"), false, func() {
							app.BatchMoveSelectedExplorerItems("")
						})
						for _, fItem := range app.AllBookmarkFoldersPeek() {
							fp := fItem
							GhostPillButton(fp, fp, false, func() {
								app.BatchMoveSelectedExplorerItems(fp)
							})
						}
					})
				}
			})
	})
}

// RenderQuickBarMultiSelectBar renders the inline Batch Action Bar above QuickBar's list ONLY when MultiMode is active.
func RenderQuickBarMultiSelectBar(app *AppState, visibleKeysFn func() []string) {
	st := app.quickBarMultiState()
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		if !st.MultiMode.Get() {
			return
		}
		cnt := st.Selected.Len()
		confirmDel := st.ConfirmDel.Get()
		moveOpen := st.MoveMenuOpen.Get()

		ui.Column().
			Style(
				s.Width(s.Fill),
				s.Margin(2, 6, 3, 6),
				s.Padding(4, 6),
				s.Gap(4),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Accent.Alpha(0.65)),
			).
			Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
					ui.Text(fmt.Sprintf(app.T("msel.selected_cnt"), cnt)).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
					)
					ui.Spacer()
					GhostPillButton(app.T("msel.all"), app.TP("msel.all"), false, func() {
						if visibleKeysFn != nil {
							app.SelectAllQuickBarVisible(visibleKeysFn())
						}
					})
					GhostPillButton(app.T("msel.invert"), app.TP("msel.invert"), false, func() {
						if visibleKeysFn != nil {
							app.InvertQuickBarVisible(visibleKeysFn())
						}
					})
					GhostPillButton(app.T("msel.exit_mode"), app.TP("msel.exit_mode"), false, func() {
						app.ClearQuickBarSelection()
					})
				})

				if cnt <= 0 {
					ui.Text(app.T("msel.mode_hint")).Style(
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
					)
					return
				}

				if confirmDel {
					ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ui.Text(fmt.Sprintf(app.T("msel.del_warn"), cnt)).Style(
							s.FontSize(10),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Danger),
							s.Grow(1),
							s.MinWidth(0),
						)
						GhostPillButton(app.T("msel.confirm_del"), app.TP("msel.confirm_del"), true, func() {
							app.BatchDeleteSelectedQuickBarItems()
						})
						GhostPillButton(app.T("msel.clear"), app.TP("msel.clear"), false, func() {
							st.ConfirmDel.Set(false)
						})
					})
					return
				}

				ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
					GhostPillButton(app.T("msel.run_all"), app.TP("msel.run_all"), true, func() {
						app.BatchDispatchSelectedQuickBarItems(false)
					})
					GhostPillButton(app.T("msel.paste_all"), app.TP("msel.paste_all"), false, func() {
						app.BatchDispatchSelectedQuickBarItems(true)
					})
					GhostPillButton(app.T("msel.pin_all"), app.TP("msel.pin_all"), false, func() {
						app.BatchPinSelectedQuickBarItems(true)
					})
					GhostPillButton(app.T("msel.unpin_all"), app.TP("msel.unpin_all"), false, func() {
						app.BatchPinSelectedQuickBarItems(false)
					})
					GhostPillButton(app.T("msel.move_to"), app.TP("msel.move_to"), moveOpen, func() {
						st.MoveMenuOpen.Update(func(v bool) bool { return !v })
					})
					GhostPillButton(app.T("msel.export_sel"), app.TP("msel.export_sel"), false, func() {
						app.BatchExportSelectedQuickBarItems()
					})
					GhostPillButton(app.T("msel.delete"), app.TP("msel.delete"), false, func() {
						st.MoveMenuOpen.Set(false)
						st.ConfirmDel.Set(true)
					})
				})

				if moveOpen {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(3, 0, 1, 0),
						s.Gap(3),
						s.Wrap(true),
						s.Align(s.Center),
						s.BorderWidth(1, 0, 0, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						GhostPillButton(app.T("msel.move_root"), app.TP("msel.move_root"), false, func() {
							app.BatchMoveSelectedQuickBarItems("")
						})
						for _, fItem := range app.AllSnippetFoldersPeek() {
							fp := fItem
							disp := app.FormatSnippetFolderDisplay(fp)
							GhostPillButton(disp, fp, false, func() {
								app.BatchMoveSelectedQuickBarItems(fp)
							})
						}
					})
				}
			})
	})
}

// PrependExplorerMultiSelectContextMenu adds "Enter Multi-Select" in normal mode, or batch actions + "Exit Multi-Select" in MultiMode.
func PrependExplorerMultiSelectContextMenu(m *ui.Menu, app *AppState, rowKey string) {
	st := app.explorerMultiState()
	if !st.MultiMode.Peek() {
		m.Item(app.TP("msel.enter_mode")).OnClick(func() {
			app.EnterExplorerMultiSelectMode(rowKey)
		})
		m.Separator()
		return
	}
	cnt := st.Selected.PeekLen()
	if st.Selected.PeekHas(rowKey) && cnt >= 1 {
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.open_all"), cnt)).OnClick(func() {
			app.BatchOpenSelectedExplorerItems()
		})
		m.Submenu(fmt.Sprintf("%s (%d)", app.TP("msel.move_to"), cnt), func(sub *ui.Menu) {
			sub.Item(app.TP("msel.move_root")).OnClick(func() {
				app.BatchMoveSelectedExplorerItems("")
			})
			folders := app.AllBookmarkFoldersPeek()
			if len(folders) > 0 {
				sub.Separator()
				for _, fItem := range folders {
					fp := fItem
					sub.Item(fp).OnClick(func() {
						app.BatchMoveSelectedExplorerItems(fp)
					})
				}
			}
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.copy_uri"), cnt)).OnClick(func() {
			app.BatchCopySelectedExplorerURIs()
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.delete"), cnt)).Danger().OnClick(func() {
			st.ExplicitBar.Set(true)
			st.ConfirmDel.Set(true)
		})
	}
	m.Item(app.TP("msel.exit_mode")).OnClick(func() {
		app.ClearExplorerSelection()
	})
	m.Separator()
}

// PrependQuickBarMultiSelectContextMenu adds "Enter Multi-Select" in normal mode, or batch actions + "Exit Multi-Select" in MultiMode.
func PrependQuickBarMultiSelectContextMenu(m *ui.Menu, app *AppState, rowKey string) {
	st := app.quickBarMultiState()
	if !st.MultiMode.Peek() {
		m.Item(app.TP("msel.enter_mode")).OnClick(func() {
			app.EnterQuickBarMultiSelectMode(rowKey)
		})
		m.Separator()
		return
	}
	cnt := st.Selected.PeekLen()
	if st.Selected.PeekHas(rowKey) && cnt >= 1 {
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.run_all"), cnt)).OnClick(func() {
			app.BatchDispatchSelectedQuickBarItems(false)
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.paste_all"), cnt)).OnClick(func() {
			app.BatchDispatchSelectedQuickBarItems(true)
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.pin_all"), cnt)).OnClick(func() {
			app.BatchPinSelectedQuickBarItems(true)
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.unpin_all"), cnt)).OnClick(func() {
			app.BatchPinSelectedQuickBarItems(false)
		})
		m.Submenu(fmt.Sprintf("%s (%d)", app.TP("msel.move_to"), cnt), func(sub *ui.Menu) {
			sub.Item(app.TP("msel.move_root")).OnClick(func() {
				app.BatchMoveSelectedQuickBarItems("")
			})
			folders := app.AllSnippetFoldersPeek()
			if len(folders) > 0 {
				sub.Separator()
				for _, fItem := range folders {
					fp := fItem
					sub.Item(app.FormatSnippetFolderDisplay(fp)).OnClick(func() {
						app.BatchMoveSelectedQuickBarItems(fp)
					})
				}
			}
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.export_sel"), cnt)).OnClick(func() {
			app.BatchExportSelectedQuickBarItems()
		})
		m.Item(fmt.Sprintf("%s (%d)", app.TP("msel.delete"), cnt)).Danger().OnClick(func() {
			st.ExplicitBar.Set(true)
			st.ConfirmDel.Set(true)
		})
	}
	m.Item(app.TP("msel.exit_mode")).OnClick(func() {
		app.ClearQuickBarSelection()
	})
	m.Separator()
}
