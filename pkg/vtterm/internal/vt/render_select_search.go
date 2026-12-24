/**
 * @file render_select_search.go
 * @brief Pure-Go RenderState snapshotter, multi-click pointer selection Gesture, and incremental scrollback/screen Search engine.
 * @ingroup vtterm
 */
package vt

import (
	"math"
	"unicode"
)

type renderRow struct {
	id       RowID
	dirty    bool
	wrapped  bool
	prompt   RowPrompt
	hasSel   bool
	selStart int
	selEnd   int
	cells    []Cell
	styles   []Style
	extras   map[int][]rune
}

// RenderState holds an immutable frame snapshot of a Terminal's visible viewport rows, styles, cursor, and colors.
type RenderState struct {
	cols, rows int
	dirty      Dirty
	colors     Colors
	cursor     Cursor
	snapRows   []renderRow
	prevRowIDs []RowID
	iterIdx    int
}

// NewRenderState creates an empty RenderState.
func NewRenderState() (*RenderState, error) {
	return &RenderState{iterIdx: -1}, nil
}

// Free releases RenderState buffers.
func (r *RenderState) Free() {
	*r = RenderState{iterIdx: -1}
}

// BeginUpdate snapshots t into r.
func (r *RenderState) BeginUpdate(t *Terminal) error {
	return r.Update(t)
}

// EndUpdate finishes a frame read pass.
func (r *RenderState) EndUpdate() {}

// Clean marks the current RenderState snapshot as clean so unchanged rows are skipped on the next frame.
func (r *RenderState) Clean() {
	r.dirty = Clean
	for i := range r.snapRows {
		r.snapRows[i].dirty = false
	}
}

// Update copies changed viewport rows, styles, cursor, and colors from t into r.
func (r *RenderState) Update(t *Terminal) error {
	if t == nil {
		return nil
	}
	cols, rows := t.cols, t.rows
	sizeChanged := cols != r.cols || rows != r.rows
	r.cols, r.rows = cols, rows

	ec := t.effectiveColors()
	r.colors = Colors{
		Background: ec.Background,
		Foreground: ec.Foreground,
		Cursor:     ec.Cursor,
		HasCursor:  ec.HasCursor,
		Palette:    ec.Palette,
	}

	atBottom := t.AtBottom()
	wideTail := false
	scr := t.activeScreen()
	if atBottom && t.cy >= 0 && t.cy < len(scr) && t.cx >= 0 && t.cx < len(scr[t.cy].cells) {
		wideTail = scr[t.cy].cells[t.cx].wide == SpacerTail
	}
	r.cursor = Cursor{
		InView:   atBottom && t.cx >= 0 && t.cx < cols && t.cy >= 0 && t.cy < rows,
		X:        max(0, min(cols-1, t.cx)),
		Y:        max(0, min(rows-1, t.cy)),
		WideTail: wideTail,
		Visible:  t.modes[ModeCursorVisible],
		Blinking: t.curCursorBlink && t.modes[ModeCursorBlink],
		Style:    t.curCursorStyle,
	}

	if cap(r.snapRows) < rows {
		r.snapRows = make([]renderRow, rows)
	} else {
		r.snapRows = r.snapRows[:rows]
	}
	if len(r.prevRowIDs) != rows {
		r.prevRowIDs = make([]RowID, rows)
		sizeChanged = true
	}

	y0, x0, y1, x1, rectSel, hasGlobalSel := t.normalizedSelection()
	topAbs := t.viewportTopAbs()
	anyRowDirty := false

	for vy := range rows {
		absY := topAbs + vy
		src := t.rowByAbs(absY)
		dst := &r.snapRows[vy]

		var rowID RowID
		var rowDirty bool
		var wrapped bool
		var prompt RowPrompt

		if src != nil {
			rowID = RowID{bits: [2]uint64{src.id, 0}}
			rowDirty = src.dirty
			wrapped = src.wrapped
			prompt = src.prompt
			src.dirty = false
		}
		if sizeChanged || t.fullDirty || r.prevRowIDs[vy] != rowID {
			rowDirty = true
		}
		r.prevRowIDs[vy] = rowID

		// Selection intersection on absY
		var rowHasSel bool
		var rs0, rs1 int
		if hasGlobalSel && absY >= y0 && absY <= y1 {
			rowHasSel = true
			if rectSel {
				rs0, rs1 = x0, min(cols-1, x1)
			} else {
				rs0, rs1 = 0, cols-1
				if absY == y0 {
					rs0 = x0
				}
				if absY == y1 {
					rs1 = min(cols-1, x1)
				}
			}
			if rs0 > rs1 {
				rowHasSel = false
			}
		}
		if dst.hasSel != rowHasSel || (rowHasSel && (dst.selStart != rs0 || dst.selEnd != rs1)) {
			rowDirty = true
		}

		dst.id = rowID
		dst.dirty = rowDirty
		dst.wrapped = wrapped
		dst.prompt = prompt
		dst.hasSel = rowHasSel
		dst.selStart = rs0
		dst.selEnd = rs1

		if cap(dst.cells) < cols {
			dst.cells = make([]Cell, cols)
		} else {
			dst.cells = dst.cells[:cols]
		}
		dst.styles = dst.styles[:0]
		if dst.extras != nil {
			clear(dst.extras)
		}

		if src == nil {
			clear(dst.cells)
		} else {
			for x := range cols {
				var sc vtCell
				if x < len(src.cells) {
					sc = src.cells[x]
				}
				var styleID uint16
				if sc.style != (Style{}) {
					found := 0
					for idx, existing := range dst.styles {
						if existing == sc.style {
							found = idx + 1
							break
						}
					}
					if found == 0 {
						dst.styles = append(dst.styles, sc.style)
						found = len(dst.styles)
					}
					styleID = uint16(found)
				}

				hasGraph := len(sc.extra) > 0
				if hasGraph {
					if dst.extras == nil {
						dst.extras = make(map[int][]rune, 4)
					}
					seq := make([]rune, 0, 1+len(sc.extra))
					seq = append(seq, sc.ch)
					seq = append(seq, sc.extra...)
					dst.extras[x] = seq
				}

				var bg RGB
				var hasBG, isPal bool
				if sc.ch == 0 && !hasGraph && sc.style.BG.Kind != 0 && !sc.style.Inverse {
					hasBG = true
					if sc.style.BG.Kind == 1 {
						isPal = true
						bg = RGB{R: sc.style.BG.Index}
					} else {
						bg = sc.style.BG.RGB
					}
				}

				dst.cells[x] = Cell{
					Codepoint:     sc.ch,
					Grapheme:      hasGraph,
					Style:         styleID,
					Wide:          sc.wide,
					Hyperlink:     sc.hyperlink != "",
					Background:    bg,
					HasBackground: hasBG,
					Palette:       isPal,
				}
			}
		}

		if rowDirty {
			anyRowDirty = true
		}
	}

	if sizeChanged || t.fullDirty {
		r.dirty = Full
	} else if anyRowDirty {
		if r.dirty == Clean {
			r.dirty = Partial
		}
	}
	t.fullDirty = false
	r.iterIdx = -1
	return nil
}

// Dirty reports how much of the RenderState changed since Clean.
func (r *RenderState) Dirty() Dirty { return r.dirty }

// Size returns the viewport grid size in columns and rows.
func (r *RenderState) Size() (cols, rows int) { return r.cols, r.rows }

// Colors returns the resolved frame colors.
func (r *RenderState) Colors() Colors { return r.colors }

// Cursor returns the resolved frame cursor state.
func (r *RenderState) Cursor() Cursor { return r.cursor }

// Rows resets the row iterator to the top of the viewport.
func (r *RenderState) Rows() { r.iterIdx = -1 }

// NextRow advances the row iterator to the next row, returning false at the bottom.
func (r *RenderState) NextRow() bool {
	if r.iterIdx+1 >= len(r.snapRows) {
		return false
	}
	r.iterIdx++
	return true
}

func (r *RenderState) curRow() *renderRow {
	if r.iterIdx < 0 || r.iterIdx >= len(r.snapRows) {
		return nil
	}
	return &r.snapRows[r.iterIdx]
}

// RowDirty reports whether the current iterator row changed since Clean.
func (r *RenderState) RowDirty() bool {
	if cr := r.curRow(); cr != nil {
		return cr.dirty
	}
	return false
}

// RowWrapped reports whether the current iterator row soft-wraps into the next row.
func (r *RenderState) RowWrapped() bool {
	if cr := r.curRow(); cr != nil {
		return cr.wrapped
	}
	return false
}

// RowPrompt returns the OSC 133 semantic prompt classification of the current iterator row.
func (r *RenderState) RowPrompt() RowPrompt {
	if cr := r.curRow(); cr != nil {
		return cr.prompt
	}
	return NoPrompt
}

// RowID returns the stable identity of the current iterator row.
func (r *RenderState) RowID() RowID {
	if cr := r.curRow(); cr != nil {
		return cr.id
	}
	return RowID{}
}

// RowSelection returns the inclusive selected columns on the current iterator row, if any.
func (r *RenderState) RowSelection() (start, end int, ok bool) {
	if cr := r.curRow(); cr != nil && cr.hasSel {
		return cr.selStart, cr.selEnd, true
	}
	return 0, 0, false
}

// RowCells returns the slice of cells for the current iterator row.
func (r *RenderState) RowCells() []Cell {
	if cr := r.curRow(); cr != nil {
		return cr.cells
	}
	return nil
}

// CellStyle returns the Style of column x on the current iterator row.
func (r *RenderState) CellStyle(x int) Style {
	cr := r.curRow()
	if cr == nil || x < 0 || x >= len(cr.cells) {
		return Style{}
	}
	sid := cr.cells[x].Style
	if sid == 0 || int(sid) > len(cr.styles) {
		return Style{}
	}
	return cr.styles[sid-1]
}

// CellGraphemes appends all runes of the grapheme cluster at column x on the current iterator row to buf.
func (r *RenderState) CellGraphemes(x int, buf []rune) []rune {
	cr := r.curRow()
	if cr == nil || x < 0 || x >= len(cr.cells) {
		return buf
	}
	if cr.extras != nil {
		if seq, ok := cr.extras[x]; ok {
			return append(buf, seq...)
		}
	}
	if cr.cells[x].Codepoint != 0 {
		return append(buf, cr.cells[x].Codepoint)
	}
	return buf
}

// Geometry describes pixel metrics of the terminal viewport for pointer selection drags.
type Geometry struct {
	Columns, CellWidth, PadLeft, Height int
}

// Gesture translates single, double, triple, and rectangular pointer drags into terminal Selections.
type Gesture struct {
	intervalNS  uint64
	maxDist     float64
	lastPressNS uint64
	lastX       float64
	lastY       float64
	hasLast     bool
	clicks      int
	anchor      GridRef
	anchorEnd   GridRef
	pressing    bool
	dragged     bool
	autoscroll  int
}

// NewGesture constructs a pointer selection gesture recognizer.
func NewGesture(interval uint64, distance float64) (*Gesture, error) {
	return &Gesture{
		intervalNS: interval,
		maxDist:    distance,
	}, nil
}

// Free releases gesture state.
func (g *Gesture) Free(_ *Terminal) {}

// Reset resets click and drag tracking on g.
func (g *Gesture) Reset(_ *Terminal) {
	g.pressing = false
	g.dragged = false
	g.autoscroll = 0
	g.hasLast = false
	g.clicks = 0
}

// Press handles a primary pointer button press at ref / (x, y) at timestamp ns.
func (g *Gesture) Press(t *Terminal, ref GridRef, x, y float64, ns uint64) (Selection, bool) {
	if g.hasLast && ns >= g.lastPressNS && ns-g.lastPressNS <= g.intervalNS && math.Hypot(x-g.lastX, y-g.lastY) <= g.maxDist {
		g.clicks = (g.clicks % 3) + 1
	} else {
		g.clicks = 1
	}
	g.hasLast = true
	g.lastPressNS = ns
	g.lastX, g.lastY = x, y
	g.pressing = true
	g.dragged = false
	g.autoscroll = 0

	switch g.clicks {
	case 2:
		s, e := expandWordBounds(t, ref)
		g.anchor, g.anchorEnd = s, e
		return Selection{start: s, end: e}, true
	case 3:
		s, e := expandLogicalLineBounds(t, ref)
		g.anchor, g.anchorEnd = s, e
		return Selection{start: s, end: e}, true
	default:
		g.anchor, g.anchorEnd = ref, ref
		return Selection{}, false
	}
}

// Drag updates selection state during a pointer drag to ref / (x, y).
func (g *Gesture) Drag(t *Terminal, ref GridRef, x, y float64, geo Geometry, rect bool) (Selection, bool) {
	if !g.pressing {
		return Selection{}, false
	}
	g.dragged = true
	g.updateAutoscroll(y, geo)
	return g.selectionTo(t, ref, rect), true
}

// Tick updates selection and autoscroll while dragging outside viewport bounds.
func (g *Gesture) Tick(t *Terminal, col, row int, x, y float64, geo Geometry, rect bool) (Selection, bool) {
	if !g.pressing || t == nil {
		return Selection{}, false
	}
	g.updateAutoscroll(y, geo)
	cy := max(0, min(t.rows-1, row))
	cx := max(0, min(t.cols-1, col))
	ref, ok := t.CellAt(cx, cy)
	if !ok {
		return Selection{}, false
	}
	return g.selectionTo(t, ref, rect), true
}

func (g *Gesture) updateAutoscroll(y float64, geo Geometry) {
	if y < 0 {
		g.autoscroll = -1
	} else if geo.Height > 0 && y >= float64(geo.Height) {
		g.autoscroll = 1
	} else {
		g.autoscroll = 0
	}
}

func (g *Gesture) selectionTo(t *Terminal, ref GridRef, rect bool) Selection {
	if rect || g.clicks <= 1 {
		return Selection{start: g.anchor, end: ref, rectangle: rect}
	}
	var curStart, curEnd GridRef
	if g.clicks == 2 {
		curStart, curEnd = expandWordBounds(t, ref)
	} else {
		curStart, curEnd = expandLogicalLineBounds(t, ref)
	}
	ay, _ := t.resolveRefAbsRow(g.anchor)
	ry, _ := t.resolveRefAbsRow(curStart)
	if ry < ay || (ry == ay && curStart.x < g.anchor.x) {
		return Selection{start: curStart, end: g.anchorEnd}
	}
	return Selection{start: g.anchor, end: curEnd}
}

// Release finishes a pointer drag/click gesture.
func (g *Gesture) Release(_ *Terminal, _ *GridRef) {
	g.pressing = false
	g.autoscroll = 0
}

// Dragged reports whether the pointer moved after Press.
func (g *Gesture) Dragged(_ *Terminal) bool { return g.dragged }

// Autoscroll returns negative/positive scroll step direction when dragging past top/bottom edges.
func (g *Gesture) Autoscroll(_ *Terminal) int { return g.autoscroll }

func isWordRune(r rune) bool {
	if r == 0 || unicode.IsSpace(r) {
		return false
	}
	if unicode.IsLetter(r) || unicode.IsNumber(r) {
		return true
	}
	switch r {
	case '_', '-', '.', '/', '~', '@', '+', '%', ':', '=':
		return true
	default:
		return false
	}
}

func expandWordBounds(t *Terminal, ref GridRef) (start, end GridRef) {
	if t == nil {
		return ref, ref
	}
	absY, ok := t.resolveRefAbsRow(ref)
	if !ok {
		return ref, ref
	}
	row := t.rowByAbs(absY)
	if row == nil || len(row.cells) == 0 {
		return ref, ref
	}
	x := max(0, min(len(row.cells)-1, ref.x))
	if row.cells[x].wide == SpacerTail && x > 0 {
		x--
	}
	targetIsWord := isWordRune(row.cells[x].ch)
	if !targetIsWord {
		ex := x
		if row.cells[x].wide == WideChar && x+1 < len(row.cells) {
			ex = x + 1
		}
		return GridRef{rowID: row.id, absRow: absY, x: x, alt: t.inAlt},
			GridRef{rowID: row.id, absRow: absY, x: ex, alt: t.inAlt}
	}
	lx := x
	for lx > 0 {
		px := lx - 1
		if row.cells[px].wide == SpacerTail && px > 0 {
			px--
		}
		if !isWordRune(row.cells[px].ch) {
			break
		}
		lx = px
	}
	rx := x
	for rx+1 < len(row.cells) {
		nx := rx + 1
		if row.cells[rx].wide == WideChar && nx < len(row.cells) && row.cells[nx].wide == SpacerTail {
			rx = nx
			continue
		}
		if !isWordRune(row.cells[nx].ch) {
			break
		}
		rx = nx
	}
	return GridRef{rowID: row.id, absRow: absY, x: lx, alt: t.inAlt},
		GridRef{rowID: row.id, absRow: absY, x: rx, alt: t.inAlt}
}

func expandLogicalLineBounds(t *Terminal, ref GridRef) (start, end GridRef) {
	if t == nil {
		return ref, ref
	}
	absY, ok := t.resolveRefAbsRow(ref)
	if !ok {
		return ref, ref
	}
	sy := absY
	for sy > 0 {
		prev := t.rowByAbs(sy - 1)
		if prev == nil || !prev.wrapped {
			break
		}
		sy--
	}
	ey := absY
	total := t.totalRows()
	for ey+1 < total {
		cur := t.rowByAbs(ey)
		if cur == nil || !cur.wrapped {
			break
		}
		ey++
	}
	sr := t.rowByAbs(sy)
	er := t.rowByAbs(ey)
	if sr == nil || er == nil {
		return ref, ref
	}
	return GridRef{rowID: sr.id, absRow: sy, x: 0, alt: t.inAlt},
		GridRef{rowID: er.id, absRow: ey, x: max(0, len(er.cells)-1), alt: t.inAlt}
}

// SearchStatus reports incremental search progress across scrollback and screen rows.
type SearchStatus int32

const (
	SearchRunning SearchStatus = iota
	SearchFeedRequired
	SearchComplete
)

// Search performs ASCII case-insensitive / Unicode exact substring search over a Terminal's scrollback and active screen.
type Search struct {
	t           *Terminal
	needle      []rune
	matches     []Selection // ordered newest (index 0) to oldest
	selectedIdx int         // -1 when none selected
	status      SearchStatus
	seenAct     uint64
	seenAlt     bool
}

// NewSearch creates an incremental Search attached to t.
func NewSearch(t *Terminal) (*Search, error) {
	return &Search{
		t:           t,
		selectedIdx: -1,
		status:      SearchComplete,
	}, nil
}

// Free detaches the search handle.
func (s *Search) Free() {
	s.t = nil
	s.matches = nil
}

func foldASCII(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// SetText updates the search query string.
func (s *Search) SetText(text string) {
	if text == "" {
		s.needle = nil
		s.matches = nil
		s.selectedIdx = -1
		s.status = SearchComplete
		return
	}
	runes := []rune(text)
	for i, r := range runes {
		runes[i] = foldASCII(r)
	}
	s.needle = runes
	s.selectedIdx = -1
	s.status = SearchFeedRequired
}

// Feed refreshes search matches against the terminal's current rows.
func (s *Search) Feed() {
	if s.t == nil || len(s.needle) == 0 {
		s.matches = nil
		s.selectedIdx = -1
		s.status = SearchComplete
		return
	}

	// Preserve currently selected match anchor if possible
	var prevSel Selection
	hadSel := s.selectedIdx >= 0 && s.selectedIdx < len(s.matches)
	if hadSel {
		prevSel = s.matches[s.selectedIdx]
	}

	t := s.t
	s.seenAct = t.activityCount
	s.seenAlt = t.inAlt
	total := t.totalRows()

	type cellPos struct {
		absY  int
		rowID uint64
		col   int
		endX  int
	}

	var foundOldestFirst []Selection
	y := 0
	for y < total {
		startY := y
		for y+1 < total {
			r := t.rowByAbs(y)
			if r == nil || !r.wrapped {
				break
			}
			y++
		}
		endY := y
		y++

		var chars []rune
		var pos []cellPos
		for ry := startY; ry <= endY; ry++ {
			row := t.rowByAbs(ry)
			if row == nil {
				continue
			}
			for x, c := range row.cells {
				if c.wide == SpacerTail || c.wide == SpacerHead {
					continue
				}
				ch := c.ch
				if ch == 0 {
					ch = ' '
				}
				endX := x
				if c.wide == WideChar && x+1 < len(row.cells) {
					endX = x + 1
				}
				cp := cellPos{absY: ry, rowID: row.id, col: x, endX: endX}
				chars = append(chars, foldASCII(ch))
				pos = append(pos, cp)
				for _, ex := range c.extra {
					chars = append(chars, foldASCII(ex))
					pos = append(pos, cp)
				}
			}
		}

		nLen := len(s.needle)
		if len(chars) < nLen {
			continue
		}
		for i := 0; i <= len(chars)-nLen; i++ {
			match := true
			for j := range nLen {
				if chars[i+j] != s.needle[j] {
					match = false
					break
				}
			}
			if match {
				p0 := pos[i]
				p1 := pos[i+nLen-1]
				foundOldestFirst = append(foundOldestFirst, Selection{
					start: GridRef{rowID: p0.rowID, absRow: p0.absY, x: p0.col, alt: t.inAlt},
					end:   GridRef{rowID: p1.rowID, absRow: p1.absY, x: p1.endX, alt: t.inAlt},
				})
			}
		}
	}

	// Store newest-first (index 0 = newest/bottom-most match)
	s.matches = s.matches[:0]
	for i := len(foundOldestFirst) - 1; i >= 0; i-- {
		s.matches = append(s.matches, foundOldestFirst[i])
	}

	if hadSel && len(s.matches) > 0 {
		newIdx := -1
		for idx, m := range s.matches {
			if m.start.rowID == prevSel.start.rowID && m.start.x == prevSel.start.x {
				newIdx = idx
				break
			}
		}
		if newIdx >= 0 {
			s.selectedIdx = newIdx
		} else if s.selectedIdx >= len(s.matches) {
			s.selectedIdx = len(s.matches) - 1
		}
	} else if len(s.matches) == 0 {
		s.selectedIdx = -1
	}
	s.status = SearchComplete
}

// Tick advances search execution and returns the current SearchStatus.
func (s *Search) Tick() SearchStatus {
	if s.t == nil || len(s.needle) == 0 {
		s.status = SearchComplete
		return SearchComplete
	}
	if s.status == SearchFeedRequired || s.t.activityCount != s.seenAct || s.t.inAlt != s.seenAlt {
		return SearchFeedRequired
	}
	s.status = SearchComplete
	return SearchComplete
}

// Status returns the current SearchStatus without advancing.
func (s *Search) Status() SearchStatus { return s.status }

// Total returns the total number of matches currently found.
func (s *Search) Total() int { return len(s.matches) }

// Selected returns the 0-based index (0 = newest) of the selected match, if any.
func (s *Search) Selected() (int, bool) {
	if s.selectedIdx < 0 || s.selectedIdx >= len(s.matches) {
		return 0, false
	}
	return s.selectedIdx, true
}

// SelectedMatch returns the Selection of the currently active match, if any.
func (s *Search) SelectedMatch() (Selection, bool) {
	if s.selectedIdx < 0 || s.selectedIdx >= len(s.matches) {
		return Selection{}, false
	}
	return s.matches[s.selectedIdx], true
}

// Select moves match selection toward older matches (back=false) or newer matches (back=true), wrapping around.
func (s *Search) Select(back bool) bool {
	n := len(s.matches)
	if n == 0 {
		s.selectedIdx = -1
		return false
	}
	if s.selectedIdx < 0 || s.selectedIdx >= n {
		if back {
			s.selectedIdx = n - 1
		} else {
			s.selectedIdx = 0
		}
		return true
	}
	if back {
		s.selectedIdx = (s.selectedIdx - 1 + n) % n
	} else {
		s.selectedIdx = (s.selectedIdx + 1) % n
	}
	return true
}

// ViewportMatches appends all matches intersecting the current viewport to buf.
func (s *Search) ViewportMatches(buf []Selection) []Selection {
	if s.t == nil || len(s.matches) == 0 {
		return buf
	}
	top := s.t.viewportTopAbs()
	bot := top + s.t.rows - 1
	for _, m := range s.matches {
		sy, ok1 := s.t.resolveRefAbsRow(m.start)
		ey, ok2 := s.t.resolveRefAbsRow(m.end)
		if !ok1 || !ok2 {
			continue
		}
		if ey >= top && sy <= bot {
			buf = append(buf, m)
		}
	}
	return buf
}
