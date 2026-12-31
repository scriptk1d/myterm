/**
 * @file seam_dnd.go
 * @brief Zero-gap inter-item seam drag-and-drop hit-testing, multi-row lifted drag veil (`SetDraggingKeys`),
 *        IDE-grade between-row insertion bar (`1 - 2`) rendering via `DrawOver` + `Element.Repaint`,
 *        and positional before/after reordering for both Explorer (`Bookmarks` & `BookmarkFolders`) and
 *        QuickBar (`QuickCommands` & `SnippetFolders`).
 * @ingroup workbench
 */
package workbench

import (
	"path"
	"sort"
	"strings"
	"sync"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

)

// SeamDropPlacement identifies whether a dragged item/folder batch will land in the seam above (`before`),
// in the seam below (`after`), or nested inside (`inside`) the hovered slot.
type SeamDropPlacement string

const (
	SeamPlacementNone   SeamDropPlacement = ""
	SeamPlacementBefore SeamDropPlacement = "before"
	SeamPlacementAfter  SeamDropPlacement = "after"
	SeamPlacementInside SeamDropPlacement = "inside"
)

// SeamDropTracker tracks active single- or multi-row drag source keys and hovered target seam placement without
// triggering reactive DOM remakes mid-drag, calling generation-safe `Element.Repaint()` on affected slots.
type SeamDropTracker struct {
	mu             sync.RWMutex
	activeKey      string
	placement      SeamDropPlacement
	indentPx       float32
	draggingKey    string
	draggingKeys   map[string]bool
	draggingActive *ui.Signal[bool]
	slots          map[string]ui.Element
}

// NewSeamDropTracker constructs an empty SeamDropTracker.
func NewSeamDropTracker() *SeamDropTracker {
	return &SeamDropTracker{
		draggingKeys:   make(map[string]bool, 8),
		draggingActive: ui.NewSignal(false),
		slots:          make(map[string]ui.Element, 32),
	}
}

// BindSlot registers the live `ui.Element` backing `key` so state transitions trigger `el.Repaint()`
// to invalidate MyGo's retained display-list cache for both the previous and current seam slots.
func (t *SeamDropTracker) BindSlot(key string, el ui.Element) {
	if t == nil || key == "" {
		return
	}
	t.mu.Lock()
	if t.slots == nil {
		t.slots = make(map[string]ui.Element, 32)
	}
	t.slots[key] = el
	t.mu.Unlock()
}

// SlotBounds returns the current window DIP bounds of the registered slot `key` if alive in the UI tree.
func (t *SeamDropTracker) SlotBounds(key string) (ui.Rect, bool) {
	if t == nil || key == "" {
		return ui.Rect{}, false
	}
	t.mu.RLock()
	el, ok := t.slots[key]
	t.mu.RUnlock()
	if !ok || !el.Valid() {
		return ui.Rect{}, false
	}
	b := el.Bounds()
	return b, b.W > 0 && b.H > 0
}

func repaintElements(els []ui.Element) {
	for _, el := range els {
		if el.Valid() {
			el.Repaint()
		}
	}
}

// Set records the hovered slot key and seam placement (`before`, `after`, `inside`) and schedules
// immediate display-list repaint on both the previous and newly hovered slot elements.
func (t *SeamDropTracker) Set(key string, pl SeamDropPlacement, indentPx float32) {
	if t == nil {
		return
	}
	var toRepaint []ui.Element
	t.mu.Lock()
	oldKey := t.activeKey
	oldPl := t.placement
	oldIndent := t.indentPx

	newKey := key
	newPl := pl
	newIndent := indentPx
	if pl == SeamPlacementNone || key == "" {
		if t.activeKey == key {
			newKey = ""
			newPl = SeamPlacementNone
			newIndent = 0
		} else {
			t.mu.Unlock()
			return
		}
	}
	if newKey == oldKey && newPl == oldPl && newIndent == oldIndent {
		t.mu.Unlock()
		return
	}
	t.activeKey = newKey
	t.placement = newPl
	t.indentPx = newIndent
	if oldKey != "" {
		if el, ok := t.slots[oldKey]; ok {
			toRepaint = append(toRepaint, el)
		}
	}
	if newKey != "" && newKey != oldKey {
		if el, ok := t.slots[newKey]; ok {
			toRepaint = append(toRepaint, el)
		}
	}
	t.mu.Unlock()
	repaintElements(toRepaint)
}

// ClearKey clears the hovered seam indicator if and only if `key` is still the active target.
func (t *SeamDropTracker) ClearKey(key string) {
	if t == nil || key == "" {
		return
	}
	var el ui.Element
	var ok bool
	t.mu.Lock()
	if t.activeKey == key {
		el, ok = t.slots[key]
		t.activeKey = ""
		t.placement = SeamPlacementNone
		t.indentPx = 0
	}
	t.mu.Unlock()
	if ok && el.Valid() {
		el.Repaint()
	}
}

// ClearAll resets any active hover placement and repaints the previously active slot.
func (t *SeamDropTracker) ClearAll() {
	if t == nil {
		return
	}
	var el ui.Element
	var ok bool
	t.mu.Lock()
	if t.activeKey != "" {
		el, ok = t.slots[t.activeKey]
		t.activeKey = ""
		t.placement = SeamPlacementNone
		t.indentPx = 0
	}
	t.mu.Unlock()
	if ok && el.Valid() {
		el.Repaint()
	}
}

// SetDragging marks or clears a single slot key currently being dragged (preserving any multi-row set when `on == false` clears all).
func (t *SeamDropTracker) SetDragging(key string, on bool) {
	if t == nil {
		return
	}
	if on {
		t.mu.RLock()
		alreadyMulti := len(t.draggingKeys) > 1 && t.draggingKeys[key]
		t.mu.RUnlock()
		if alreadyMulti {
			return
		}
		t.SetDraggingKeys([]string{key}, true)
		return
	}
	t.SetDraggingKeys(nil, false)
}

// SetDraggingKeys marks or clears all simultaneously dragged multi-select slot keys and repaints affected slots.
func (t *SeamDropTracker) SetDraggingKeys(keys []string, on bool) {
	if t == nil {
		return
	}
	var toRepaint []ui.Element
	seen := make(map[string]bool, len(keys)+4)
	queueKey := func(k string) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		if el, ok := t.slots[k]; ok {
			toRepaint = append(toRepaint, el)
		}
	}

	t.mu.Lock()
	for oldK := range t.draggingKeys {
		queueKey(oldK)
	}
	if t.draggingKey != "" {
		queueKey(t.draggingKey)
	}
	if on && len(keys) > 0 {
		t.draggingKey = keys[0]
		t.draggingKeys = make(map[string]bool, len(keys))
		for _, k := range keys {
			if k != "" {
				t.draggingKeys[k] = true
				queueKey(k)
			}
		}
	} else {
		if t.activeKey != "" {
			queueKey(t.activeKey)
		}
		t.draggingKey = ""
		t.draggingKeys = make(map[string]bool, 4)
		t.activeKey = ""
		t.placement = SeamPlacementNone
		t.indentPx = 0
	}
	isAny := on && len(keys) > 0
	activeSig := t.draggingActive
	t.mu.Unlock()
	if activeSig != nil && activeSig.Peek() != isAny {
		activeSig.Set(isAny)
	}
	repaintElements(toRepaint)
}

// IsAnyDragging reports reactively whether any item or folder drag gesture is currently active.
func (t *SeamDropTracker) IsAnyDragging() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	sig := t.draggingActive
	if sig == nil {
		has := t.draggingKey != "" || len(t.draggingKeys) > 0
		t.mu.RUnlock()
		return has
	}
	t.mu.RUnlock()
	return sig.Get()
}

// IsDragging reports whether `slotKey` is currently part of an active single- or multi-row drag gesture.
func (t *SeamDropTracker) IsDragging(slotKey string) bool {
	if t == nil || slotKey == "" {
		return false
	}
	t.mu.RLock()
	in := t.draggingKey == slotKey || (t.draggingKeys != nil && t.draggingKeys[slotKey])
	t.mu.RUnlock()
	return in
}

// Snapshot returns the active hover key, placement, indent, and primary dragging source key.
func (t *SeamDropTracker) Snapshot() (activeKey string, pl SeamDropPlacement, indentPx float32, draggingKey string) {
	if t == nil {
		return "", SeamPlacementNone, 0, ""
	}
	t.mu.RLock()
	activeKey, pl, indentPx, draggingKey = t.activeKey, t.placement, t.indentPx, t.draggingKey
	t.mu.RUnlock()
	return
}

var (
	seamTrackersMu       sync.RWMutex
	explorerSeamTrackers = make(map[*AppState]*SeamDropTracker)
	quickBarSeamTrackers = make(map[*AppState]*SeamDropTracker)
)

// ExplorerSeamTracker returns the per-AppState seam drop visual tracker for Explorer (`PanelExplorer`).
func (a *AppState) ExplorerSeamTracker() *SeamDropTracker {
	if a == nil {
		return NewSeamDropTracker()
	}
	seamTrackersMu.RLock()
	tr := explorerSeamTrackers[a]
	seamTrackersMu.RUnlock()
	if tr != nil {
		return tr
	}
	seamTrackersMu.Lock()
	defer seamTrackersMu.Unlock()
	if tr = explorerSeamTrackers[a]; tr == nil {
		tr = NewSeamDropTracker()
		explorerSeamTrackers[a] = tr
	}
	return tr
}

// QuickBarSeamTracker returns the per-AppState seam drop visual tracker for QuickBar (`PanelQuickBar`).
func (a *AppState) QuickBarSeamTracker() *SeamDropTracker {
	if a == nil {
		return NewSeamDropTracker()
	}
	seamTrackersMu.RLock()
	tr := quickBarSeamTrackers[a]
	seamTrackersMu.RUnlock()
	if tr != nil {
		return tr
	}
	seamTrackersMu.Lock()
	defer seamTrackersMu.Unlock()
	if tr = quickBarSeamTrackers[a]; tr == nil {
		tr = NewSeamDropTracker()
		quickBarSeamTrackers[a] = tr
	}
	return tr
}

// ComputeItemSeamPlacement maps window pointer `at` over a zero-gap item slot `b` to `before` (top half) or `after` (bottom half).
func ComputeItemSeamPlacement(b ui.Rect, at ui.Point) SeamDropPlacement {
	if b.H > 0 && (at.Y-b.Y) >= b.H*0.5 {
		return SeamPlacementAfter
	}
	return SeamPlacementBefore
}

// ComputeFolderSeamPlacementForFolder maps window pointer `at` over a folder header slot `b` when dragging another folder:
//   - Top 28%: `before` (insert sibling folder above)
//   - Middle 44%: `inside` (nest dragged folder inside target folder)
//   - Bottom 28%: `after` (insert sibling folder below)
func ComputeFolderSeamPlacementForFolder(b ui.Rect, at ui.Point) SeamDropPlacement {
	if b.H <= 0 {
		return SeamPlacementInside
	}
	rel := at.Y - b.Y
	if rel < b.H*0.28 {
		return SeamPlacementBefore
	}
	if rel > b.H*0.72 {
		return SeamPlacementAfter
	}
	return SeamPlacementInside
}

// ComputeFolderSeamPlacementForItem maps window pointer `at` over a folder header slot `b` when dragging bookmarks/snippets
// directly onto a folder header: always places items inside that folder (at the top slot of the folder).
func ComputeFolderSeamPlacementForItem(_ ui.Rect, _ ui.Point, _ int) SeamDropPlacement {
	return SeamPlacementInside
}

// PaintSeamDropIndicator renders the crisp glowing `o----------------*` insertion bar dead-center inside the
// `5.0px` inter-item seam (`SeamPlacementBefore` / `SeamPlacementAfter`), or a rounded accent outline
// (`SeamPlacementInside`) over a hovered folder header, plus subtle dimming on all actively dragged source rows.
func PaintSeamDropIndicator(p *ui.Painter, r ui.Rect, tracker *SeamDropTracker, slotKey string, fallbackIndent float32) {
	if p == nil || tracker == nil || r.W <= 4 || r.H <= 4 {
		return
	}
	activeKey, pl, trackedIndent, _ := tracker.Snapshot()

	if tracker.IsDragging(slotKey) {
		dimRect := ui.Rect{
			X: r.X + fallbackIndent,
			Y: r.Y + 2.5,
			W: max(float32(12), r.W-fallbackIndent),
			H: max(float32(8), r.H-5),
		}
		p.Fill(dimRect, s.RGBA(0, 0, 0, 0.28), 4)
		p.StrokeDashed(dimRect, s.Palette.BorderStrong, 4, 1)
	}

	if activeKey == "" || activeKey != slotKey || pl == SeamPlacementNone {
		return
	}

	indent := trackedIndent
	if indent < fallbackIndent {
		indent = fallbackIndent
	}
	x0 := r.X + indent + 2
	availW := max(float32(18), r.W-indent-4)

	paintSeamLine := func(seamY float32) {
		p.Fill(ui.Rect{X: x0, Y: seamY - 2.6, W: availW, H: 5.2}, s.Palette.Accent.Alpha(0.22), 2.6)
		barX := x0 + 5.2
		barW := max(float32(10), availW-7.4)
		p.Fill(ui.Rect{X: barX, Y: seamY - 1.3, W: barW, H: 2.6}, s.Palette.Accent, 1.3)
		p.Fill(ui.Rect{X: x0, Y: seamY - 3.2, W: 6.4, H: 6.4}, s.Palette.Accent, 3.2)
		p.Fill(ui.Rect{X: x0 + 2.0, Y: seamY - 1.2, W: 2.4, H: 2.4}, s.Palette.Surface, 1.2)
		p.Fill(ui.Rect{X: x0 + availW - 4.4, Y: seamY - 2.2, W: 4.4, H: 4.4}, s.Palette.Accent, 2.2)
	}

	switch pl {
	case SeamPlacementBefore:
		paintSeamLine(r.Y + 0.5)

	case SeamPlacementAfter:
		paintSeamLine(r.Y + r.H - 0.5)

	case SeamPlacementInside:
		box := ui.Rect{
			X: r.X + indent + 1,
			Y: r.Y + 2,
			W: max(float32(16), r.W-indent-2),
			H: max(float32(12), r.H-4),
		}
		p.Fill(box, s.Palette.Accent.Alpha(0.08), 4)
		p.Border(box, s.Palette.Accent, 1.6, 4)
	}
}

// OrderFolderTreePreservingOrder builds a valid hierarchical pre-order folder list that preserves the user's
// explicit sibling order in `explicit` while appending any implicit folders from `implicitExtras`.
func OrderFolderTreePreservingOrder(explicit []string, implicitExtras []string) []string {
	var ordered []string
	seen := make(map[string]bool, len(explicit)+len(implicitExtras)+4)
	addWithAncestors := func(raw string) {
		norm := NormalizeFolderPath(raw)
		if norm == "" {
			return
		}
		parts := strings.Split(norm, "/")
		for i := 1; i <= len(parts); i++ {
			p := strings.Join(parts[:i], "/")
			if !seen[p] {
				seen[p] = true
				ordered = append(ordered, p)
			}
		}
	}

	for _, f := range explicit {
		addWithAncestors(f)
	}
	if len(implicitExtras) > 0 {
		sortedExtras := make([]string, 0, len(implicitExtras))
		for _, f := range implicitExtras {
			nf := NormalizeFolderPath(f)
			if nf != "" && !seen[nf] {
				sortedExtras = append(sortedExtras, nf)
			}
		}
		sort.Slice(sortedExtras, func(i, j int) bool {
			return strings.ToLower(sortedExtras[i]) < strings.ToLower(sortedExtras[j])
		})
		for _, f := range sortedExtras {
			addWithAncestors(f)
		}
	}

	if len(ordered) <= 1 {
		return ordered
	}

	parentOf := func(p string) string {
		if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
			return p[:idx]
		}
		return ""
	}
	childrenByParent := make(map[string][]string, len(ordered))
	for _, f := range ordered {
		par := parentOf(f)
		childrenByParent[par] = append(childrenByParent[par], f)
	}

	result := make([]string, 0, len(ordered))
	var emit func(parent string)
	emit = func(parent string) {
		for _, child := range childrenByParent[parent] {
			result = append(result, child)
			emit(child)
		}
	}
	emit("")
	return result
}

// ReorderOrMoveBookmarkPos reorders bookmark `dragID` right before (`insertAfter == false`) or right after
// (`insertAfter == true`) `targetID` and assigns it to `targetFolder` (`""` for ungrouped root).
func (a *AppState) ReorderOrMoveBookmarkPos(dragID, targetID, targetFolder string, insertAfter bool) bool {
	if dragID == "" {
		return false
	}
	return a.ReorderOrMoveBookmarksBatchPos([]string{dragID}, targetID, targetFolder, insertAfter)
}

// MoveBookmarkToFolderTop moves bookmark `dragID` into `folderPath` and places it at the very first slot of that folder.
func (a *AppState) MoveBookmarkToFolderTop(dragID, folderPath string) bool {
	if a == nil || dragID == "" {
		return false
	}
	return a.MoveBookmarksAndFoldersBatchToFolder([]string{dragID}, nil, folderPath, true) > 0
}

// MoveSnippetToFolderTop moves snippet `dragID` into `folderPath` and places it at the very first slot of that folder.
func (a *AppState) MoveSnippetToFolderTop(dragID, folderPath string) bool {
	if a == nil || dragID == "" {
		return false
	}
	return a.MoveSnippetsAndFoldersBatchToFolder([]string{dragID}, nil, folderPath, true) > 0
}

// ReorderBookmarkFolderRelative moves connection folder `dragFolder` to the sibling level of `targetFolder`
// and places it immediately before (`insertAfter == false`) or after (`insertAfter == true`) `targetFolder`'s subtree.
func (a *AppState) ReorderBookmarkFolderRelative(dragFolder, targetFolder string, insertAfter bool) bool {
	if a == nil {
		return false
	}
	src := NormalizeFolderPath(dragFolder)
	dst := NormalizeFolderPath(targetFolder)
	if src == "" || dst == "" || src == dst || strings.HasPrefix(dst, src+"/") {
		return false
	}
	ordered := a.AllBookmarkFoldersPeek()

	dstParent := ""
	if idx := strings.LastIndexByte(dst, '/'); idx >= 0 {
		dstParent = dst[:idx]
	}
	baseName := path.Base(src)
	newSrc := baseName
	if dstParent != "" {
		newSrc = dstParent + "/" + baseName
	}
	if newSrc == dst {
		return false
	}
	if newSrc != src {
		for i, f := range ordered {
			if f == src {
				ordered[i] = newSrc
			} else if strings.HasPrefix(f, src+"/") {
				ordered[i] = newSrc + strings.TrimPrefix(f, src)
			}
		}
		curBMs := a.Bookmarks.Peek()
		nextBMs := make([]Bookmark, len(curBMs))
		for i, bm := range curBMs {
			n := NormalizeFolderPath(bm.Folder)
			if n == src {
				bm.Folder = newSrc
			} else if strings.HasPrefix(n, src+"/") {
				bm.Folder = newSrc + strings.TrimPrefix(n, src)
			}
			nextBMs[i] = bm
		}
		a.Bookmarks.Set(nextBMs)
		a.MigrateExplorerFolderProtoSpecsOnRename(src, newSrc)
		src = newSrc
	}

	isSrcSub := func(f string) bool { return f == src || strings.HasPrefix(f, src+"/") }
	isDstSub := func(f string) bool { return f == dst || strings.HasPrefix(f, dst+"/") }

	var movedBlock []string
	var remaining []string
	seenRem := make(map[string]bool, len(ordered)+2)
	seenMov := make(map[string]bool, 4)
	for _, f := range ordered {
		if isSrcSub(f) {
			if !seenMov[f] {
				seenMov[f] = true
				movedBlock = append(movedBlock, f)
			}
		} else if !seenRem[f] {
			seenRem[f] = true
			remaining = append(remaining, f)
		}
	}
	if len(movedBlock) == 0 {
		movedBlock = []string{src}
	}

	insertPos := len(remaining)
	if !insertAfter {
		for i, f := range remaining {
			if f == dst {
				insertPos = i
				break
			}
		}
	} else {
		lastDst := -1
		for i, f := range remaining {
			if isDstSub(f) {
				lastDst = i
			}
		}
		if lastDst >= 0 {
			insertPos = lastDst + 1
		}
	}

	nextFolders := make([]string, 0, len(remaining)+len(movedBlock))
	nextFolders = append(nextFolders, remaining[:insertPos]...)
	nextFolders = append(nextFolders, movedBlock...)
	nextFolders = append(nextFolders, remaining[insertPos:]...)

	a.BookmarkFolders.Set(OrderFolderTreePreservingOrder(nextFolders, nil))
	_ = a.SaveVault()
	return true
}

// MoveBookmarkFolderStep shifts connection folder `folderPath` one sibling slot up (`delta < 0`) or down (`delta > 0`).
func (a *AppState) MoveBookmarkFolderStep(folderPath string, delta int) bool {
	if a == nil || delta == 0 {
		return false
	}
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return false
	}
	parentOf := func(p string) string {
		if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
			return p[:idx]
		}
		return ""
	}
	wantParent := parentOf(norm)
	ordered := a.AllBookmarkFoldersPeek()
	var siblings []string
	curSibIdx := -1
	for _, f := range ordered {
		if parentOf(f) == wantParent {
			if f == norm {
				curSibIdx = len(siblings)
			}
			siblings = append(siblings, f)
		}
	}
	if curSibIdx < 0 {
		return false
	}
	if delta < 0 && curSibIdx > 0 {
		return a.ReorderBookmarkFolderRelative(norm, siblings[curSibIdx-1], false)
	}
	if delta > 0 && curSibIdx+1 < len(siblings) {
		return a.ReorderBookmarkFolderRelative(norm, siblings[curSibIdx+1], true)
	}
	return false
}
