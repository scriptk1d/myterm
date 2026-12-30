// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file terminal.go
 * @brief Pure-Go VT100/VT220/VT520/xterm-256color/TrueColor terminal state machine, dual-screen grid, scrollback, and escape sequence parser.
 * @ingroup vtterm
 */
package vt

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

type vtCell struct {
	ch        rune
	extra     []rune
	style     Style
	wide      Wide
	hyperlink string
}

type vtRow struct {
	id      uint64
	cells   []vtCell
	wrapped bool
	prompt  RowPrompt
	dirty   bool
}

type savedCursor struct {
	x, y       int
	pending    bool
	style      Style
	originMode bool
	g0, g1     byte
	gl         int
}

type parserState uint8

const (
	stGround parserState = iota
	stEsc
	stEscInt
	stCSI
	stOSC
	stOSCEsc
	stDCS
	stDCSEsc
	stAPC
	stAPCEsc
)

// Terminal implements a 100% pure-Go virtual terminal emulator with dual screen buffers, scrollback, and DEC/ANSI/xterm/Kitty protocol support.
type Terminal struct {
	cols, rows    int
	cellW, cellH  int
	effects       Effects
	terminfoName  string
	resizePull    bool
	activityCount uint64
	nextRowID     uint64

	// Screen buffers: main screen + scrollback, and alternate screen
	mainScreen []vtRow
	scrollback []vtRow
	maxSBBytes int
	sbBytes    int
	viewOffset int // 0 = AtBottom, >0 = rows scrolled up into scrollback

	altScreen []vtRow
	inAlt     bool

	// Cursor & scrolling region
	cx, cy        int
	pendingWrap   bool
	scrollTop     int
	scrollBottom  int
	lastGraphicCh rune
	savedMain     savedCursor
	savedAlt      savedCursor

	// Styles, charsets, hyperlinks, prompt tracking
	curStyle        Style
	activeLink      string
	g0Charset       byte
	g1Charset       byte
	glCharset       int // 0 -> g0, 1 -> g1
	promptRowActive bool

	// Cursor appearance
	defCursorStyle CursorStyle
	defCursorBlink bool
	curCursorStyle CursorStyle
	curCursorBlink bool
	hasCustomShape bool

	// Colors (theme defaults + OSC dynamic overrides)
	defFG, defBG, defCursor          RGB
	hasDefFG, hasDefBG, hasDefCursor bool
	defPalette                       [256]RGB

	oscFG, oscBG, oscCursor          RGB
	hasOscFG, hasOscBG, hasOscCursor bool
	oscPalette                       [256]RGB
	oscPaletteSet                    [256]bool

	// Modes & keyboard/mouse state
	modes           map[Mode]bool
	modeDefaults    map[Mode]bool
	tabStops        []bool
	kittyFlagsMain  int
	kittyStackMain  []int
	kittyFlagsAlt   int
	kittyStackAlt   []int
	modifyOtherKeys int
	mouseShape      int

	// Metadata
	title string
	pwd   string

	// Paste password for OSC 5522 ModePasteEvents
	pastePassword string

	// Kitty graphics storage (0 = main, 1 = alt)
	imageLimit uint64
	images     map[uint32]*storedImage
	placements [2][]storedPlacement
	nextPlID   uint32
	apcChunk   kittyChunkState

	// Selection
	sel *Selection

	// Streaming UTF-8 & escape parser buffers
	pState   parserState
	utf8Buf  [4]byte
	utf8Len  int
	utf8Need int
	escInt   byte
	csiBuf   []byte
	oscBuf   []byte
	apcBuf   []byte

	// Dirty tracking for RenderState
	fullDirty bool
}

// NewTerminal constructs a pure-Go virtual terminal with dimensions cols x rows.
func NewTerminal(cols, rows int, effects Effects) (*Terminal, error) {
	cols = max(cols, 1)
	rows = max(rows, 1)
	defPal := default256Palette()
	t := &Terminal{
		cols:           cols,
		rows:           rows,
		cellW:          8,
		cellH:          16,
		effects:        effects,
		terminfoName:   "xterm-256color",
		nextRowID:      1,
		maxSBBytes:     10_000_000,
		scrollTop:      0,
		scrollBottom:   rows - 1,
		g0Charset:      'B',
		g1Charset:      'B',
		defCursorStyle: CursorBlock,
		defCursorBlink: true,
		curCursorStyle: CursorBlock,
		curCursorBlink: true,
		defFG:          RGB{0xe5, 0xe5, 0xe5},
		defBG:          RGB{0x1e, 0x1e, 0x2e},
		hasDefFG:       true,
		hasDefBG:       true,
		defPalette:     defPal,
		modes:          make(map[Mode]bool, 16),
		modeDefaults:   make(map[Mode]bool, 16),
		images:         make(map[uint32]*storedImage),
		fullDirty:      true,
	}
	t.modeDefaults[ModeAutoWrap] = true
	t.modeDefaults[ModeCursorVisible] = true
	t.modeDefaults[ModeCursorBlink] = true
	t.modes[ModeAutoWrap] = true
	t.modes[ModeCursorVisible] = true
	t.modes[ModeCursorBlink] = true
	t.imageLimit = 64 * 1024 * 1024

	t.mainScreen = t.newBlankScreen(rows, cols)
	t.resetTabStops()
	return t, nil
}

// Free releases terminal memory.
func (t *Terminal) Free() {
	t.scrollback = nil
	t.mainScreen = nil
	t.altScreen = nil
	t.images = nil
}

func (t *Terminal) newBlankScreen(rows, cols int) []vtRow {
	scr := make([]vtRow, rows)
	slab := make([]vtCell, rows*cols)
	for i := range rows {
		id := t.nextRowID
		t.nextRowID++
		off := i * cols
		scr[i] = vtRow{
			id:    id,
			cells: slab[off : off+cols : off+cols],
			dirty: true,
		}
	}
	return scr
}

func (t *Terminal) newBlankRow(cols int, bceStyle Style) vtRow {
	id := t.nextRowID
	t.nextRowID++
	cells := make([]vtCell, cols)
	if bceStyle.BG.Kind != 0 {
		bgOnly := Style{BG: bceStyle.BG}
		for i := range cells {
			cells[i].style = bgOnly
		}
	}
	return vtRow{
		id:    id,
		cells: cells,
		dirty: true,
	}
}

func (t *Terminal) bceCell() vtCell {
	if t.curStyle.BG.Kind != 0 {
		return vtCell{style: Style{BG: t.curStyle.BG}}
	}
	return vtCell{}
}

func (t *Terminal) activeScreen() []vtRow {
	if t.inAlt {
		if len(t.altScreen) != t.rows {
			t.altScreen = t.newBlankScreen(t.rows, t.cols)
		}
		return t.altScreen
	}
	return t.mainScreen
}

func (t *Terminal) resetTabStops() {
	t.tabStops = make([]bool, max(t.cols, 256))
	for i := 8; i < len(t.tabStops); i += 8 {
		t.tabStops[i] = true
	}
}

// Reset performs a full terminal RIS reset to initial power-on state.
func (t *Terminal) Reset() {
	wasSync := t.modes[ModeSyncOutput]
	t.inAlt = false
	t.cx, t.cy = 0, 0
	t.pendingWrap = false
	t.scrollTop = 0
	t.scrollBottom = t.rows - 1
	t.curStyle = Style{}
	t.activeLink = ""
	t.g0Charset, t.g1Charset, t.glCharset = 'B', 'B', 0
	t.promptRowActive = false
	t.curCursorStyle = t.defCursorStyle
	t.curCursorBlink = t.defCursorBlink
	t.hasCustomShape = false
	t.hasOscFG, t.hasOscBG, t.hasOscCursor = false, false, false
	t.oscPaletteSet = [256]bool{}
	t.kittyFlagsMain, t.kittyFlagsAlt = 0, 0
	t.kittyStackMain, t.kittyStackAlt = nil, nil
	t.modifyOtherKeys = 0
	t.mouseShape = 0
	t.pastePassword = ""
	t.sel = nil
	t.viewOffset = 0
	t.scrollback = nil
	t.sbBytes = 0
	t.pState = stGround
	t.utf8Len, t.utf8Need = 0, 0
	t.csiBuf = t.csiBuf[:0]
	t.oscBuf = t.oscBuf[:0]
	t.apcBuf = t.apcBuf[:0]
	t.clearImages()

	clear(t.modes)
	for k, v := range t.modeDefaults {
		t.modes[k] = v
	}
	t.mainScreen = t.newBlankScreen(t.rows, t.cols)
	t.altScreen = nil
	t.resetTabStops()
	t.fullDirty = true
	if wasSync && t.effects.RenderHold != nil {
		t.effects.RenderHold(false)
	}
}

// Write feeds raw PTY or application output bytes into the VT parser.
func (t *Terminal) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	t.activityCount++
	for _, b := range p {
		t.stepByte(b)
	}
}

func (t *Terminal) stepByte(b byte) {
	// Handle OSC, DCS, and APC string payloads first (C0 other than ESC/BEL/CAN/SUB may be part of payload)
	switch t.pState {
	case stOSC:
		switch b {
		case 0x07: // BEL terminates OSC
			t.dispatchOSC(t.oscBuf, []byte{0x07})
			t.oscBuf = t.oscBuf[:0]
			t.pState = stGround
		case 0x1b:
			t.pState = stOSCEsc
		case 0x18, 0x1a: // CAN / SUB abort
			t.oscBuf = t.oscBuf[:0]
			t.pState = stGround
		default:
			if len(t.oscBuf) < 4*1024*1024 {
				t.oscBuf = append(t.oscBuf, b)
			}
		}
		return
	case stOSCEsc:
		if b == '\\' {
			t.dispatchOSC(t.oscBuf, []byte{0x1b, '\\'})
			t.oscBuf = t.oscBuf[:0]
			t.pState = stGround
			return
		}
		t.oscBuf = t.oscBuf[:0]
		t.pState = stEsc
		t.stepEsc(b)
		return
	case stAPC:
		switch b {
		case 0x1b:
			t.pState = stAPCEsc
		case 0x18, 0x1a:
			t.apcBuf = t.apcBuf[:0]
			t.pState = stGround
		default:
			if len(t.apcBuf) < 32*1024*1024 {
				t.apcBuf = append(t.apcBuf, b)
			}
		}
		return
	case stAPCEsc:
		if b == '\\' {
			t.dispatchAPC(t.apcBuf)
			t.apcBuf = t.apcBuf[:0]
			t.pState = stGround
			return
		}
		t.apcBuf = t.apcBuf[:0]
		t.pState = stEsc
		t.stepEsc(b)
		return
	case stDCS:
		switch b {
		case 0x1b:
			t.pState = stDCSEsc
		case 0x18, 0x1a:
			t.pState = stGround
		}
		return
	case stDCSEsc:
		if b == '\\' {
			t.pState = stGround
			return
		}
		t.pState = stEsc
		t.stepEsc(b)
		return
	}

	// C0 control characters execute immediately even mid-CSI/ESC
	if b < 0x20 || b == 0x7f {
		if b == 0x1b {
			t.utf8Len, t.utf8Need = 0, 0
			t.csiBuf = t.csiBuf[:0]
			t.pState = stEsc
			return
		}
		if b == 0x18 || b == 0x1a { // CAN / SUB cancel escape/CSI
			t.csiBuf = t.csiBuf[:0]
			t.pState = stGround
			return
		}
		if b == 0x7f {
			return // DEL ignored in ground/CSI
		}
		t.execC0(b)
		return
	}

	switch t.pState {
	case stEsc:
		t.stepEsc(b)
	case stEscInt:
		t.stepEscInt(b)
	case stCSI:
		t.stepCSI(b)
	default:
		t.stepGround(b)
	}
}

func (t *Terminal) execC0(b byte) {
	scr := t.activeScreen()
	if len(scr) == 0 {
		return
	}
	switch b {
	case 0x07: // BEL
		if t.effects.Bell != nil {
			t.effects.Bell()
		}
	case 0x08: // BS
		t.pendingWrap = false
		if t.cx > 0 {
			t.cx--
		}
	case 0x09: // HT
		t.pendingWrap = false
		next := t.cx + 1
		for next < t.cols-1 && (next >= len(t.tabStops) || !t.tabStops[next]) {
			next++
		}
		t.cx = min(next, t.cols-1)
	case 0x0a, 0x0b, 0x0c: // LF, VT, FF
		wasWrapped := t.pendingWrap
		t.pendingWrap = false
		if t.modes[ModeNewline] {
			t.cx = 0
		}
		_ = wasWrapped
		t.lineFeed(false)
	case 0x0d: // CR
		t.pendingWrap = false
		t.cx = 0
	case 0x0e: // SO -> G1
		t.glCharset = 1
	case 0x0f: // SI -> G0
		t.glCharset = 0
	}
}

func (t *Terminal) stepEsc(b byte) {
	switch b {
	case '[':
		t.csiBuf = t.csiBuf[:0]
		t.pState = stCSI
	case ']':
		t.oscBuf = t.oscBuf[:0]
		t.pState = stOSC
	case 'P', 'X', '^':
		t.pState = stDCS
	case '_':
		t.apcBuf = t.apcBuf[:0]
		t.pState = stAPC
	case '(', ')', '*', '+', '#':
		t.escInt = b
		t.pState = stEscInt
	case '7': // DECSC
		t.saveCursor()
		t.pState = stGround
	case '8': // DECRC
		t.restoreCursor()
		t.pState = stGround
	case 'D': // IND
		t.pendingWrap = false
		t.lineFeed(false)
		t.pState = stGround
	case 'E': // NEL
		t.pendingWrap = false
		t.cx = 0
		t.lineFeed(false)
		t.pState = stGround
	case 'H': // HTS
		if t.cx >= 0 && t.cx < len(t.tabStops) {
			t.tabStops[t.cx] = true
		}
		t.pState = stGround
	case 'M': // RI (Reverse Index)
		t.pendingWrap = false
		if t.cy == t.scrollTop {
			t.scrollDownRegion(t.scrollTop, t.scrollBottom, 1)
		} else if t.cy > 0 {
			t.cy--
		}
		t.pState = stGround
	case 'c': // RIS
		t.Reset()
	default:
		t.pState = stGround
	}
}

func (t *Terminal) stepEscInt(b byte) {
	t.pState = stGround
	switch t.escInt {
	case '(':
		t.g0Charset = b
	case ')':
		t.g1Charset = b
	case '#':
		if b == '8' { // DECALN screen alignment pattern ('E')
			scr := t.activeScreen()
			for y := range scr {
				for x := range scr[y].cells {
					scr[y].cells[x] = vtCell{ch: 'E'}
				}
				scr[y].dirty = true
			}
			t.fullDirty = true
		}
	}
}

func (t *Terminal) stepGround(b byte) {
	// Fast ASCII path
	if t.utf8Need == 0 && b < 0x80 {
		r := rune(b)
		charset := t.g0Charset
		if t.glCharset == 1 {
			charset = t.g1Charset
		}
		if charset == '0' && b >= 0x60 && b <= 0x7e {
			r = decSpecialGraphics(r)
		}
		t.putRune(r)
		return
	}

	// Streaming UTF-8 decoder
	if t.utf8Need == 0 {
		switch {
		case b&0xe0 == 0xc0:
			t.utf8Buf[0] = b
			t.utf8Len = 1
			t.utf8Need = 2
		case b&0xf0 == 0xe0:
			t.utf8Buf[0] = b
			t.utf8Len = 1
			t.utf8Need = 3
		case b&0xf8 == 0xf0:
			t.utf8Buf[0] = b
			t.utf8Len = 1
			t.utf8Need = 4
		default:
			t.putRune(utf8.RuneError)
		}
		return
	}
	if b&0xc0 != 0x80 {
		// Incomplete sequence followed by a non-continuation byte
		t.utf8Len, t.utf8Need = 0, 0
		t.putRune(utf8.RuneError)
		t.stepGround(b)
		return
	}
	t.utf8Buf[t.utf8Len] = b
	t.utf8Len++
	if t.utf8Len == t.utf8Need {
		r, _ := utf8.DecodeRune(t.utf8Buf[:t.utf8Need])
		t.utf8Len, t.utf8Need = 0, 0
		t.putRune(r)
	}
}

func (t *Terminal) putRune(r rune) {
	scr := t.activeScreen()
	if len(scr) == 0 || t.cols <= 0 {
		return
	}
	t.cy = max(0, min(t.cy, len(scr)-1))
	t.cx = max(0, min(t.cx, t.cols-1))

	// Check if r is a zero-width combining / grapheme continuation mark
	graphemeOn := t.modes[ModeGraphemes]
	prevX := t.cx
	if !t.pendingWrap && prevX > 0 {
		prevX--
	}
	if prevX >= 0 && prevX < len(scr[t.cy].cells) {
		targetIdx := prevX
		if scr[t.cy].cells[targetIdx].wide == SpacerTail && targetIdx > 0 {
			targetIdx--
		}
		baseCh := scr[t.cy].cells[targetIdx].ch
		if baseCh != 0 && isCombiningOrClusterRune(baseCh, r, graphemeOn) {
			scr[t.cy].cells[targetIdx].extra = append(scr[t.cy].cells[targetIdx].extra, r)
			scr[t.cy].dirty = true
			return
		}
	}

	w := runeCellWidth(r)
	if w <= 0 {
		return
	}

	// Execute delayed soft-wrap if needed
	if t.pendingWrap {
		if t.modes[ModeAutoWrap] {
			scr[t.cy].wrapped = true
			scr[t.cy].dirty = true
			t.cx = 0
			t.lineFeed(true)
			scr = t.activeScreen()
		}
		t.pendingWrap = false
	}

	// If a 2-column wide character arrives at the last column, pad with SpacerHead and wrap
	if w == 2 && t.cx == t.cols-1 {
		if t.cols == 1 {
			w = 1
		} else if t.modes[ModeAutoWrap] {
			scr[t.cy].cells[t.cx] = vtCell{wide: SpacerHead, style: t.curStyle}
			scr[t.cy].wrapped = true
			scr[t.cy].dirty = true
			t.cx = 0
			t.lineFeed(true)
			scr = t.activeScreen()
		} else {
			return
		}
	}

	row := &scr[t.cy]
	if t.modes[ModeInsert] && t.cx+w < t.cols {
		copy(row.cells[t.cx+w:], row.cells[t.cx:t.cols-w])
	}

	// Clean up broken wide character halves when overwriting part of an existing wide character
	t.repairOverwrittenWide(row, t.cx)
	if w == 2 && t.cx+1 < t.cols {
		t.repairOverwrittenWide(row, t.cx+1)
	}

	cell := vtCell{
		ch:        r,
		style:     t.curStyle,
		wide:      Narrow,
		hyperlink: t.activeLink,
	}
	if w == 2 {
		cell.wide = WideChar
	}
	row.cells[t.cx] = cell
	if w == 2 && t.cx+1 < t.cols {
		row.cells[t.cx+1] = vtCell{
			style:     t.curStyle,
			wide:      SpacerTail,
			hyperlink: t.activeLink,
		}
	}
	row.dirty = true
	t.lastGraphicCh = r

	if t.cx+w >= t.cols {
		t.cx = t.cols - 1
		if w == 2 && t.cols >= 2 {
			t.cx = t.cols - 1
		}
		if t.modes[ModeAutoWrap] {
			t.pendingWrap = true
		}
	} else {
		t.cx += w
	}
}

func (t *Terminal) repairOverwrittenWide(row *vtRow, x int) {
	if x < 0 || x >= len(row.cells) {
		return
	}
	switch row.cells[x].wide {
	case WideChar:
		if x+1 < len(row.cells) && row.cells[x+1].wide == SpacerTail {
			row.cells[x+1] = vtCell{style: row.cells[x+1].style}
		}
	case SpacerTail:
		if x > 0 && row.cells[x-1].wide == WideChar {
			row.cells[x-1] = vtCell{ch: ' ', style: row.cells[x-1].style}
		}
	}
}

func (t *Terminal) lineFeed(softWrap bool) {
	scr := t.activeScreen()
	prevPrompt := scr[t.cy].prompt
	if t.cy == t.scrollBottom {
		t.scrollUpRegion(t.scrollTop, t.scrollBottom, 1)
	} else if t.cy+1 < t.rows {
		t.cy++
	}
	scr = t.activeScreen()
	if (softWrap && prevPrompt != NoPrompt) || t.promptRowActive {
		if scr[t.cy].prompt == NoPrompt {
			scr[t.cy].prompt = PromptContinuation
			scr[t.cy].dirty = true
		}
	}
}

func (t *Terminal) scrollUpRegion(top, bottom, n int) {
	scr := t.activeScreen()
	top = max(0, min(top, len(scr)-1))
	bottom = max(top, min(bottom, len(scr)-1))
	n = max(1, min(n, bottom-top+1))

	// Push scrolled-off top rows into scrollback ONLY on the main screen when top == 0
	if !t.inAlt && top == 0 && t.maxSBBytes > 0 {
		for i := range n {
			pushed := cloneRow(scr[i])
			t.pushScrollback(pushed)
		}
		if t.viewOffset > 0 {
			t.viewOffset = min(t.viewOffset+n, len(t.scrollback))
		}
	}

	copy(scr[top:bottom-n+1], scr[top+n:bottom+1])
	for y := bottom - n + 1; y <= bottom; y++ {
		scr[y] = t.newBlankRow(t.cols, t.curStyle)
	}
	for y := top; y <= bottom; y++ {
		scr[y].dirty = true
	}
	t.shiftPlacementsOnScroll(top, bottom, -n)
}

func (t *Terminal) scrollDownRegion(top, bottom, n int) {
	scr := t.activeScreen()
	top = max(0, min(top, len(scr)-1))
	bottom = max(top, min(bottom, len(scr)-1))
	n = max(1, min(n, bottom-top+1))

	copy(scr[top+n:bottom+1], scr[top:bottom-n+1])
	for y := top; y < top+n; y++ {
		scr[y] = t.newBlankRow(t.cols, t.curStyle)
	}
	for y := top; y <= bottom; y++ {
		scr[y].dirty = true
	}
	t.shiftPlacementsOnScroll(top, bottom, n)
}

func cloneRow(r vtRow) vtRow {
	cp := make([]vtCell, len(r.cells))
	for i, c := range r.cells {
		cp[i] = c
		if len(c.extra) > 0 {
			cp[i].extra = append([]rune(nil), c.extra...)
		}
	}
	return vtRow{
		id:      r.id,
		cells:   cp,
		wrapped: r.wrapped,
		prompt:  r.prompt,
		dirty:   true,
	}
}

func estimateRowBytes(r vtRow) int {
	return 64 + len(r.cells)*32
}

func (t *Terminal) pushScrollback(r vtRow) {
	rb := estimateRowBytes(r)
	t.scrollback = append(t.scrollback, r)
	t.sbBytes += rb
	for len(t.scrollback) > 0 && t.sbBytes > t.maxSBBytes {
		t.sbBytes -= estimateRowBytes(t.scrollback[0])
		t.scrollback = t.scrollback[1:]
	}
	if t.viewOffset > len(t.scrollback) {
		t.viewOffset = len(t.scrollback)
	}
}

func (t *Terminal) saveCursor() {
	sc := savedCursor{
		x:          t.cx,
		y:          t.cy,
		pending:    t.pendingWrap,
		style:      t.curStyle,
		originMode: t.modes[ModeOrigin],
		g0:         t.g0Charset,
		g1:         t.g1Charset,
		gl:         t.glCharset,
	}
	if t.inAlt {
		t.savedAlt = sc
	} else {
		t.savedMain = sc
	}
}

func (t *Terminal) restoreCursor() {
	sc := t.savedMain
	if t.inAlt {
		sc = t.savedAlt
	}
	if sc.g0 == 0 {
		sc.g0, sc.g1 = 'B', 'B'
	}
	t.cx = max(0, min(sc.x, t.cols-1))
	t.cy = max(0, min(sc.y, t.rows-1))
	t.pendingWrap = sc.pending
	t.curStyle = sc.style
	t.modes[ModeOrigin] = sc.originMode
	t.g0Charset = sc.g0
	t.g1Charset = sc.g1
	t.glCharset = sc.gl
}

func (t *Terminal) stepCSI(b byte) {
	if b >= 0x40 && b <= 0x7e {
		t.pState = stGround
		t.dispatchCSI(t.csiBuf, b)
		t.csiBuf = t.csiBuf[:0]
		return
	}
	if len(t.csiBuf) < 512 {
		t.csiBuf = append(t.csiBuf, b)
	}
}

func parseCSIParams(raw string) []int {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ";")
	out := make([]int, len(parts))
	for i, part := range parts {
		if idx := strings.IndexByte(part, ':'); idx >= 0 {
			part = part[:idx]
		}
		if part == "" {
			out[i] = 0
		} else if n, err := strconv.Atoi(part); err == nil {
			out[i] = n
		}
	}
	return out
}

func paramOr(params []int, idx, def int) int {
	if idx >= len(params) || params[idx] <= 0 {
		return def
	}
	return params[idx]
}

func (t *Terminal) dispatchCSI(rawBytes []byte, final byte) {
	var prefix byte
	var inter byte
	s := string(rawBytes)
	if len(s) > 0 && (s[0] == '?' || s[0] == '>' || s[0] == '=' || s[0] == '<') {
		prefix = s[0]
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] >= 0x20 && s[len(s)-1] <= 0x2f {
		inter = s[len(s)-1]
		s = s[:len(s)-1]
	}
	params := parseCSIParams(s)
	scr := t.activeScreen()

	// Handle DECSCUSR: CSI Ps SP q
	if inter == ' ' && final == 'q' && prefix == 0 {
		ps := 0
		if len(params) > 0 {
			ps = params[0]
		}
		switch ps {
		case 0:
			t.curCursorStyle = t.defCursorStyle
			t.curCursorBlink = t.defCursorBlink
			t.hasCustomShape = false
		case 1:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorBlock, true, true
		case 2:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorBlock, false, true
		case 3:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorUnderline, true, true
		case 4:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorUnderline, false, true
		case 5:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorBar, true, true
		case 6:
			t.curCursorStyle, t.curCursorBlink, t.hasCustomShape = CursorBar, false, true
		}
		return
	}

	// DECSTR soft reset: CSI ! p
	if inter == '!' && final == 'p' {
		t.curStyle = Style{}
		t.scrollTop, t.scrollBottom = 0, t.rows-1
		t.modes[ModeOrigin] = false
		t.modes[ModeInsert] = false
		t.modes[ModeCursorVisible] = true
		t.pendingWrap = false
		return
	}

	// Kitty Keyboard Protocol: CSI > flags u, CSI < count u, CSI = flags;mode u, CSI ? u
	if final == 'u' && prefix != 0 {
		t.handleKittyKeyboardCSI(prefix, params)
		return
	}

	// xterm modifyOtherKeys: CSI > 4 ; mode m  or  CSI > m  or  CSI > 4 n
	if prefix == '>' {
		switch final {
		case 'm':
			if len(params) == 0 {
				t.modifyOtherKeys = 0
			} else if params[0] == 4 {
				if len(params) >= 2 {
					t.modifyOtherKeys = params[1]
				} else {
					t.modifyOtherKeys = 0
				}
			}
			return
		case 'n':
			if len(params) == 0 || params[0] == 4 {
				t.modifyOtherKeys = 0
			}
			return
		case 'c': // DA2
			t.replyPTY([]byte("\x1b[>1;10;0c"))
			return
		case 'q': // XTVERSION
			t.replyPTY([]byte("\x1bP>|myterm 2.1.0\x1b\\"))
			return
		}
		return
	}

	// Private DEC modes / queries (`?`)
	if prefix == '?' {
		switch final {
		case 'h', 'l':
			on := final == 'h'
			for _, pm := range params {
				t.applyDECMode(Mode(pm), on)
			}
		case 'n':
			if len(params) > 0 {
				switch params[0] {
				case 6: // DECXCPR
					row := t.cy + 1
					if t.modes[ModeOrigin] {
						row = max(1, t.cy-t.scrollTop+1)
					}
					t.replyPTY(fmt.Appendf(nil, "\x1b[?%d;%dR", row, t.cx+1))
				case 996: // Color scheme query
					mode := 1 // dark
					if t.effects.Dark != nil && !t.effects.Dark() {
						mode = 2
					}
					t.replyPTY(fmt.Appendf(nil, "\x1b[?997;%dn", mode))
				}
			}
		}
		return
	}

	if prefix != 0 {
		return
	}

	switch final {
	case 'A': // CUU
		t.pendingWrap = false
		n := paramOr(params, 0, 1)
		minY := 0
		if t.cy >= t.scrollTop {
			minY = t.scrollTop
		}
		t.cy = max(minY, t.cy-n)
	case 'B', 'e': // CUD / VPR
		t.pendingWrap = false
		n := paramOr(params, 0, 1)
		maxY := t.rows - 1
		if t.cy <= t.scrollBottom {
			maxY = t.scrollBottom
		}
		t.cy = min(maxY, t.cy+n)
	case 'C', 'a': // CUF / HPR
		t.pendingWrap = false
		t.cx = min(t.cols-1, t.cx+paramOr(params, 0, 1))
	case 'D': // CUB
		t.pendingWrap = false
		t.cx = max(0, t.cx-paramOr(params, 0, 1))
	case 'E': // CNL
		t.pendingWrap = false
		t.cx = 0
		t.cy = min(t.rows-1, t.cy+paramOr(params, 0, 1))
	case 'F': // CPL
		t.pendingWrap = false
		t.cx = 0
		t.cy = max(0, t.cy-paramOr(params, 0, 1))
	case 'G', '`': // CHA / HPA
		t.pendingWrap = false
		t.cx = max(0, min(t.cols-1, paramOr(params, 0, 1)-1))
	case 'd': // VPA
		t.pendingWrap = false
		row := paramOr(params, 0, 1) - 1
		if t.modes[ModeOrigin] {
			row += t.scrollTop
			t.cy = max(t.scrollTop, min(t.scrollBottom, row))
		} else {
			t.cy = max(0, min(t.rows-1, row))
		}
	case 'H', 'f': // CUP / HVP
		t.pendingWrap = false
		row := paramOr(params, 0, 1) - 1
		col := paramOr(params, 1, 1) - 1
		if t.modes[ModeOrigin] {
			row += t.scrollTop
			t.cy = max(t.scrollTop, min(t.scrollBottom, row))
		} else {
			t.cy = max(0, min(t.rows-1, row))
		}
		t.cx = max(0, min(t.cols-1, col))
	case 'I': // CHT
		t.pendingWrap = false
		n := paramOr(params, 0, 1)
		for range n {
			t.execC0(0x09)
		}
	case 'Z': // CBT
		t.pendingWrap = false
		n := paramOr(params, 0, 1)
		for range n {
			prev := t.cx - 1
			for prev > 0 && (prev >= len(t.tabStops) || !t.tabStops[prev]) {
				prev--
			}
			t.cx = max(0, prev)
		}
	case 'b': // REP
		if t.lastGraphicCh != 0 {
			n := min(paramOr(params, 0, 1), 4096)
			ch := t.lastGraphicCh
			for range n {
				t.putRune(ch)
			}
		}
	case 'J': // ED
		ps := 0
		if len(params) > 0 {
			ps = params[0]
		}
		bce := t.bceCell()
		switch ps {
		case 0: // cursor to end of screen
			t.repairOverwrittenWide(&scr[t.cy], t.cx)
			for x := t.cx; x < t.cols; x++ {
				scr[t.cy].cells[x] = bce
			}
			scr[t.cy].wrapped = false
			scr[t.cy].dirty = true
			for y := t.cy + 1; y < t.rows; y++ {
				scr[y] = t.newBlankRow(t.cols, t.curStyle)
			}
		case 1: // start of screen to cursor
			for y := 0; y < t.cy; y++ {
				scr[y] = t.newBlankRow(t.cols, t.curStyle)
			}
			t.repairOverwrittenWide(&scr[t.cy], t.cx)
			for x := 0; x <= t.cx && x < t.cols; x++ {
				scr[t.cy].cells[x] = bce
			}
			scr[t.cy].dirty = true
		case 2: // entire screen
			for y := range t.rows {
				scr[y] = t.newBlankRow(t.cols, t.curStyle)
			}
			t.fullDirty = true
		case 3: // clear scrollback
			if !t.inAlt {
				t.scrollback = nil
				t.sbBytes = 0
				t.viewOffset = 0
				t.fullDirty = true
			}
		}
	case 'K': // EL
		ps := 0
		if len(params) > 0 {
			ps = params[0]
		}
		bce := t.bceCell()
		row := &scr[t.cy]
		switch ps {
		case 0:
			t.repairOverwrittenWide(row, t.cx)
			for x := t.cx; x < t.cols; x++ {
				row.cells[x] = bce
			}
			row.wrapped = false
		case 1:
			t.repairOverwrittenWide(row, t.cx)
			for x := 0; x <= t.cx && x < t.cols; x++ {
				row.cells[x] = bce
			}
		case 2:
			for x := range t.cols {
				row.cells[x] = bce
			}
			row.wrapped = false
		}
		row.dirty = true
	case 'X': // ECH
		n := min(paramOr(params, 0, 1), t.cols-t.cx)
		bce := t.bceCell()
		row := &scr[t.cy]
		for x := t.cx; x < t.cx+n; x++ {
			t.repairOverwrittenWide(row, x)
			row.cells[x] = bce
		}
		row.dirty = true
	case '@': // ICH
		n := min(paramOr(params, 0, 1), t.cols-t.cx)
		bce := t.bceCell()
		row := &scr[t.cy]
		t.repairOverwrittenWide(row, t.cx)
		copy(row.cells[t.cx+n:], row.cells[t.cx:t.cols-n])
		for x := t.cx; x < t.cx+n; x++ {
			row.cells[x] = bce
		}
		row.dirty = true
	case 'P': // DCH
		n := min(paramOr(params, 0, 1), t.cols-t.cx)
		bce := t.bceCell()
		row := &scr[t.cy]
		t.repairOverwrittenWide(row, t.cx)
		if t.cx+n < t.cols {
			t.repairOverwrittenWide(row, t.cx+n)
		}
		copy(row.cells[t.cx:], row.cells[t.cx+n:])
		for x := t.cols - n; x < t.cols; x++ {
			row.cells[x] = bce
		}
		row.dirty = true
	case 'L': // IL
		if t.cy >= t.scrollTop && t.cy <= t.scrollBottom {
			t.scrollDownRegion(t.cy, t.scrollBottom, paramOr(params, 0, 1))
		}
	case 'M': // DL
		if t.cy >= t.scrollTop && t.cy <= t.scrollBottom {
			t.scrollUpRegion(t.cy, t.scrollBottom, paramOr(params, 0, 1))
		}
	case 'S': // SU
		t.scrollUpRegion(t.scrollTop, t.scrollBottom, paramOr(params, 0, 1))
	case 'T': // SD
		t.scrollDownRegion(t.scrollTop, t.scrollBottom, paramOr(params, 0, 1))
	case 'r': // DECSTBM
		top := paramOr(params, 0, 1) - 1
		bot := t.rows - 1
		if len(params) >= 2 && params[1] > 0 {
			bot = min(t.rows-1, params[1]-1)
		}
		if top >= 0 && top < bot {
			t.scrollTop = top
			t.scrollBottom = bot
			t.cx = 0
			if t.modes[ModeOrigin] {
				t.cy = t.scrollTop
			} else {
				t.cy = 0
			}
			t.pendingWrap = false
		}
	case 'g': // TBC
		ps := 0
		if len(params) > 0 {
			ps = params[0]
		}
		switch ps {
		case 0:
			if t.cx >= 0 && t.cx < len(t.tabStops) {
				t.tabStops[t.cx] = false
			}
		case 3:
			clear(t.tabStops)
		}
	case 'h', 'l': // ANSI modes
		on := final == 'h'
		for _, pm := range params {
			t.modes[ansiModeBit|Mode(pm)] = on
		}
	case 'm': // SGR
		t.applySGR(s)
	case 's': // SCOSC
		t.saveCursor()
	case 'u': // SCORC
		t.restoreCursor()
	case 'c': // DA1
		if len(params) == 0 || params[0] == 0 {
			t.replyPTY([]byte("\x1b[?62;22c"))
		}
	case 'n': // DSR / CPR
		if len(params) > 0 {
			switch params[0] {
			case 5:
				t.replyPTY([]byte("\x1b[0n"))
			case 6:
				row := t.cy + 1
				if t.modes[ModeOrigin] {
					row = max(1, t.cy-t.scrollTop+1)
				}
				t.replyPTY(fmt.Appendf(nil, "\x1b[%d;%dR", row, t.cx+1))
			}
		}
	case 't': // Window manipulation queries
		if len(params) > 0 {
			cols, rows, cw, ch := t.cols, t.rows, t.cellW, t.cellH
			if t.effects.Size != nil {
				if ec, er, ew, eh := t.effects.Size(); ec > 0 && er > 0 {
					cols, rows = ec, er
					if ew > 0 && eh > 0 {
						cw, ch = ew, eh
					}
				}
			}
			switch params[0] {
			case 14:
				t.replyPTY(fmt.Appendf(nil, "\x1b[4;%d;%dt", rows*ch, cols*cw))
			case 16:
				t.replyPTY(fmt.Appendf(nil, "\x1b[6;%d;%dt", ch, cw))
			case 18:
				t.replyPTY(fmt.Appendf(nil, "\x1b[8;%d;%dt", rows, cols))
			}
		}
	}
}

func (t *Terminal) handleKittyKeyboardCSI(prefix byte, params []int) {
	flagsPtr := &t.kittyFlagsMain
	stackPtr := &t.kittyStackMain
	if t.inAlt {
		flagsPtr = &t.kittyFlagsAlt
		stackPtr = &t.kittyStackAlt
	}
	switch prefix {
	case '?':
		t.replyPTY(fmt.Appendf(nil, "\x1b[?%du", *flagsPtr))
	case '>':
		f := 0
		if len(params) > 0 {
			f = params[0]
		}
		if len(*stackPtr) >= 16 {
			copy((*stackPtr)[0:], (*stackPtr)[1:])
			*stackPtr = (*stackPtr)[:15]
		}
		*stackPtr = append(*stackPtr, *flagsPtr)
		*flagsPtr = f
	case '<':
		n := paramOr(params, 0, 1)
		for range n {
			if len(*stackPtr) == 0 {
				*flagsPtr = 0
				break
			}
			*flagsPtr = (*stackPtr)[len(*stackPtr)-1]
			*stackPtr = (*stackPtr)[:len(*stackPtr)-1]
		}
	case '=':
		f := 0
		if len(params) > 0 {
			f = params[0]
		}
		mode := 1
		if len(params) >= 2 && params[1] > 0 {
			mode = params[1]
		}
		switch mode {
		case 1:
			*flagsPtr = f
		case 2:
			*flagsPtr |= f
		case 3:
			*flagsPtr &^= f
		}
	}
}

func (t *Terminal) applyDECMode(m Mode, on bool) {
	prev := t.modes[m]
	t.modes[m] = on

	switch m {
	case ModeOrigin:
		t.cx = 0
		if on {
			t.cy = t.scrollTop
		} else {
			t.cy = 0
		}
		t.pendingWrap = false
	case ModeSaveCursor1048:
		if on {
			t.saveCursor()
		} else {
			t.restoreCursor()
		}
	case ModeAltScreen47, ModeAltScreen1047, ModeAltScreen1049:
		if on && !t.inAlt {
			if m == ModeAltScreen1049 {
				t.saveCursor()
			}
			t.inAlt = true
			t.viewOffset = 0
			t.sel = nil
			t.scrollTop, t.scrollBottom = 0, t.rows-1
			t.altScreen = t.newBlankScreen(t.rows, t.cols)
			if m == ModeAltScreen1049 {
				t.cx, t.cy, t.pendingWrap = 0, 0, false
			}
			t.fullDirty = true
		} else if !on && t.inAlt {
			t.inAlt = false
			t.sel = nil
			t.scrollTop, t.scrollBottom = 0, t.rows-1
			if m == ModeAltScreen1049 {
				t.restoreCursor()
			}
			t.fullDirty = true
		}
	case ModeSyncOutput:
		if prev != on && t.effects.RenderHold != nil {
			t.effects.RenderHold(on)
		}
	}
}

func (t *Terminal) applySGR(raw string) {
	if raw == "" {
		t.curStyle = Style{}
		return
	}
	tokens := strings.Split(raw, ";")
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		sub := strings.Split(tok, ":")
		code := 0
		if sub[0] != "" {
			code, _ = strconv.Atoi(sub[0])
		}
		switch code {
		case 0:
			t.curStyle = Style{}
		case 1:
			t.curStyle.Bold = true
		case 2:
			t.curStyle.Faint = true
		case 3:
			t.curStyle.Italic = true
		case 4:
			if len(sub) >= 2 {
				ul, _ := strconv.Atoi(sub[1])
				if ul >= UnderlineNone && ul <= UnderlineDashed {
					t.curStyle.Underline = ul
				} else {
					t.curStyle.Underline = UnderlineSingle
				}
			} else {
				t.curStyle.Underline = UnderlineSingle
			}
		case 5, 6:
			t.curStyle.Blink = true
		case 7:
			t.curStyle.Inverse = true
		case 8:
			t.curStyle.Invisible = true
		case 9:
			t.curStyle.Strikethrough = true
		case 21:
			t.curStyle.Underline = UnderlineDouble
		case 22:
			t.curStyle.Bold, t.curStyle.Faint = false, false
		case 23:
			t.curStyle.Italic = false
		case 24:
			t.curStyle.Underline = UnderlineNone
		case 25:
			t.curStyle.Blink = false
		case 27:
			t.curStyle.Inverse = false
		case 28:
			t.curStyle.Invisible = false
		case 29:
			t.curStyle.Strikethrough = false
		case 30, 31, 32, 33, 34, 35, 36, 37:
			t.curStyle.FG = Color{Kind: 1, Index: uint8(code - 30)}
		case 39:
			t.curStyle.FG = Color{}
		case 40, 41, 42, 43, 44, 45, 46, 47:
			t.curStyle.BG = Color{Kind: 1, Index: uint8(code - 40)}
		case 49:
			t.curStyle.BG = Color{}
		case 53:
			t.curStyle.Overline = true
		case 55:
			t.curStyle.Overline = false
		case 59:
			t.curStyle.UnderlineColor = Color{}
		case 90, 91, 92, 93, 94, 95, 96, 97:
			t.curStyle.FG = Color{Kind: 1, Index: uint8(code - 90 + 8)}
		case 100, 101, 102, 103, 104, 105, 106, 107:
			t.curStyle.BG = Color{Kind: 1, Index: uint8(code - 100 + 8)}
		case 38, 48, 58:
			col, consumed, ok := parseExtendedSGRColor(sub, tokens[i+1:])
			i += consumed
			if ok {
				switch code {
				case 38:
					t.curStyle.FG = col
				case 48:
					t.curStyle.BG = col
				case 58:
					t.curStyle.UnderlineColor = col
				}
			}
		}
	}
}

func parseExtendedSGRColor(sub []string, rest []string) (col Color, consumed int, ok bool) {
	// Colon-separated form: 38:5:idx  or  38:2:cs:r:g:b  or  38:2:r:g:b
	if len(sub) >= 3 {
		mode, _ := strconv.Atoi(sub[1])
		switch mode {
		case 5:
			idx, _ := strconv.Atoi(sub[2])
			return Color{Kind: 1, Index: uint8(clampByte(idx))}, 0, true
		case 2:
			start := 2
			if len(sub) >= 6 {
				start = 3 // skip optional color-space ID (38:2::R:G:B)
			}
			if len(sub) >= start+3 {
				r, _ := strconv.Atoi(sub[start])
				g, _ := strconv.Atoi(sub[start+1])
				b, _ := strconv.Atoi(sub[start+2])
				return Color{Kind: 2, RGB: RGB{uint8(clampByte(r)), uint8(clampByte(g)), uint8(clampByte(b))}}, 0, true
			}
		}
		return Color{}, 0, false
	}
	// Semicolon-separated form: 38;5;idx  or  38;2;r;g;b
	if len(rest) >= 2 {
		mode, _ := strconv.Atoi(strings.SplitN(rest[0], ":", 2)[0])
		switch mode {
		case 5:
			idx, _ := strconv.Atoi(strings.SplitN(rest[1], ":", 2)[0])
			return Color{Kind: 1, Index: uint8(clampByte(idx))}, 2, true
		case 2:
			if len(rest) >= 4 {
				r, _ := strconv.Atoi(strings.SplitN(rest[1], ":", 2)[0])
				g, _ := strconv.Atoi(strings.SplitN(rest[2], ":", 2)[0])
				b, _ := strconv.Atoi(strings.SplitN(rest[3], ":", 2)[0])
				return Color{Kind: 2, RGB: RGB{uint8(clampByte(r)), uint8(clampByte(g)), uint8(clampByte(b))}}, 4, true
			}
		}
	}
	return Color{}, 0, false
}

func clampByte(v int) int {
	return max(0, min(255, v))
}

func (t *Terminal) replyPTY(p []byte) {
	if len(p) > 0 && t.effects.WritePTY != nil {
		t.effects.WritePTY(p)
	}
}

func (t *Terminal) dispatchOSC(payload, termSeq []byte) {
	semi := bytes.IndexByte(payload, ';')
	cmdStr := string(payload)
	argBytes := []byte(nil)
	if semi >= 0 {
		cmdStr = string(payload[:semi])
		argBytes = payload[semi+1:]
	}
	cmd, err := strconv.Atoi(strings.TrimSpace(cmdStr))
	if err != nil {
		return
	}

	switch cmd {
	case 0, 2: // Window title
		newTitle := string(argBytes)
		if t.title != newTitle {
			t.title = newTitle
			if t.effects.TitleChanged != nil {
				t.effects.TitleChanged()
			}
		}
	case 4: // Palette set/query: 4;idx;spec[;idx2;spec2...]
		parts := strings.Split(string(argBytes), ";")
		for i := 0; i+1 < len(parts); i += 2 {
			idx, iErr := strconv.Atoi(parts[i])
			if iErr != nil || idx < 0 || idx > 255 {
				continue
			}
			spec := strings.TrimSpace(parts[i+1])
			if spec == "?" {
				c := t.effectiveColors().Palette[idx]
				t.replyPTY(formatOSCColorReply(fmt.Sprintf("4;%d", idx), c, termSeq))
			} else if rgb, ok := parseXParseColor(spec); ok {
				t.oscPalette[idx] = rgb
				t.oscPaletteSet[idx] = true
				t.fullDirty = true
			}
		}
	case 7: // Working directory
		newPwd := string(argBytes)
		if t.pwd != newPwd {
			t.pwd = newPwd
			if t.effects.PwdChanged != nil {
				t.effects.PwdChanged()
			}
		}
	case 8: // Hyperlink: 8;params;uri
		if idx := bytes.IndexByte(argBytes, ';'); idx >= 0 {
			t.activeLink = string(argBytes[idx+1:])
		} else {
			t.activeLink = ""
		}
	case 9: // Desktop notification or ConEmu progress (9;4;state;pct)
		arg := string(argBytes)
		if strings.HasPrefix(arg, "4;") {
			sub := strings.Split(arg[2:], ";")
			st, _ := strconv.Atoi(sub[0])
			pct := 0
			if len(sub) >= 2 {
				pct, _ = strconv.Atoi(sub[1])
			}
			if t.effects.Progress != nil {
				t.effects.Progress(st, pct)
			}
		} else if t.effects.Notify != nil {
			t.effects.Notify("", arg)
		}
	case 10, 11, 12: // FG (10), BG (11), Cursor (12) color query/set
		specs := strings.Split(string(argBytes), ";")
		for offset, spec := range specs {
			cNum := cmd + offset
			if cNum > 12 {
				break
			}
			spec = strings.TrimSpace(spec)
			if spec == "?" {
				ec := t.effectiveColors()
				var c RGB
				switch cNum {
				case 10:
					c = ec.Foreground
				case 11:
					c = ec.Background
				case 12:
					if ec.HasCursor {
						c = ec.Cursor
					} else {
						c = ec.Foreground
					}
				}
				t.replyPTY(formatOSCColorReply(strconv.Itoa(cNum), c, termSeq))
			} else if rgb, ok := parseXParseColor(spec); ok {
				switch cNum {
				case 10:
					t.oscFG, t.hasOscFG = rgb, true
				case 11:
					t.oscBG, t.hasOscBG = rgb, true
				case 12:
					t.oscCursor, t.hasOscCursor = rgb, true
				}
				t.fullDirty = true
			}
		}
	case 22: // Pointer shape
		t.mouseShape = parseMouseShapeName(strings.TrimSpace(string(argBytes)))
	case 52: // Clipboard write/read: 52;sel;data
		t.handleOSC52(argBytes, termSeq)
	case 104: // Reset palette colors
		if len(argBytes) == 0 {
			t.oscPaletteSet = [256]bool{}
		} else {
			for _, part := range strings.Split(string(argBytes), ";") {
				if idx, iErr := strconv.Atoi(strings.TrimSpace(part)); iErr == nil && idx >= 0 && idx < 256 {
					t.oscPaletteSet[idx] = false
				}
			}
		}
		t.fullDirty = true
	case 110:
		t.hasOscFG = false
		t.fullDirty = true
	case 111:
		t.hasOscBG = false
		t.fullDirty = true
	case 112:
		t.hasOscCursor = false
		t.fullDirty = true
	case 133: // Semantic shell integration prompt markers
		t.handleOSC133(string(argBytes))
	case 777: // rxvt notification: 777;notify;title;body
		parts := strings.SplitN(string(argBytes), ";", 3)
		if len(parts) >= 2 && parts[0] == "notify" && t.effects.Notify != nil {
			body := ""
			if len(parts) == 3 {
				body = parts[2]
			}
			t.effects.Notify(parts[1], body)
		}
	case 5522: // Kitty clipboard protocol
		t.handleOSC5522(argBytes, termSeq)
	}
}

func formatOSCColorReply(code string, c RGB, termSeq []byte) []byte {
	return append(fmt.Appendf(nil, "\x1b]%s;rgb:%04x/%04x/%04x", code, uint16(c.R)*257, uint16(c.G)*257, uint16(c.B)*257), termSeq...)
}

func parseXParseColor(spec string) (RGB, bool) {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "#") {
		hexStr := spec[1:]
		switch len(hexStr) {
		case 3:
			r, err1 := strconv.ParseUint(hexStr[0:1], 16, 8)
			g, err2 := strconv.ParseUint(hexStr[1:2], 16, 8)
			b, err3 := strconv.ParseUint(hexStr[2:3], 16, 8)
			if err1 == nil && err2 == nil && err3 == nil {
				return RGB{uint8(r * 17), uint8(g * 17), uint8(b * 17)}, true
			}
		case 6:
			r, err1 := strconv.ParseUint(hexStr[0:2], 16, 8)
			g, err2 := strconv.ParseUint(hexStr[2:4], 16, 8)
			b, err3 := strconv.ParseUint(hexStr[4:6], 16, 8)
			if err1 == nil && err2 == nil && err3 == nil {
				return RGB{uint8(r), uint8(g), uint8(b)}, true
			}
		case 12:
			r, err1 := strconv.ParseUint(hexStr[0:2], 16, 8)
			g, err2 := strconv.ParseUint(hexStr[4:6], 16, 8)
			b, err3 := strconv.ParseUint(hexStr[8:10], 16, 8)
			if err1 == nil && err2 == nil && err3 == nil {
				return RGB{uint8(r), uint8(g), uint8(b)}, true
			}
		}
		return RGB{}, false
	}
	if strings.HasPrefix(strings.ToLower(spec), "rgb:") {
		parts := strings.Split(spec[4:], "/")
		if len(parts) == 3 {
			conv := func(h string) (uint8, bool) {
				if len(h) == 0 || len(h) > 4 {
					return 0, false
				}
				v, err := strconv.ParseUint(h, 16, 16)
				if err != nil {
					return 0, false
				}
				switch len(h) {
				case 1:
					return uint8(v * 17), true
				case 2:
					return uint8(v), true
				case 3:
					return uint8(v >> 4), true
				default:
					return uint8(v >> 8), true
				}
			}
			r, ok1 := conv(parts[0])
			g, ok2 := conv(parts[1])
			b, ok3 := conv(parts[2])
			if ok1 && ok2 && ok3 {
				return RGB{r, g, b}, true
			}
		}
	}
	return RGB{}, false
}

var osc22ShapeNames = []string{
	"default", "context-menu", "help", "pointer", "progress", "wait", "cell", "crosshair",
	"text", "vertical-text", "alias", "copy", "move", "no-drop", "not-allowed", "grab", "grabbing", "all-scroll",
	"col-resize", "row-resize", "n-resize", "e-resize", "s-resize", "w-resize", "ne-resize", "nw-resize",
	"se-resize", "sw-resize", "ew-resize", "ns-resize", "nesw-resize", "nwse-resize", "zoom-in", "zoom-out",
}

func parseMouseShapeName(name string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	for idx, sn := range osc22ShapeNames {
		if n == sn {
			return idx
		}
	}
	switch n {
	case "", "left_ptr", "arrow":
		return 0
	case "hand", "hand1", "hand2", "pointing_hand":
		return 3
	case "watch":
		return 5
	case "cross":
		return 7
	case "xterm", "ibeam":
		return 8
	default:
		return 0
	}
}

func (t *Terminal) handleOSC133(arg string) {
	scr := t.activeScreen()
	if len(scr) == 0 {
		return
	}
	kind := arg
	if semi := strings.IndexByte(arg, ';'); semi >= 0 {
		kind = arg[:semi]
	}
	switch kind {
	case "A":
		if t.resizePull && strings.Contains(arg, "redraw=1") {
			// Prompt start marker
		}
		scr[t.cy].prompt = PromptStart
		scr[t.cy].dirty = true
		t.promptRowActive = true
	case "B":
		if scr[t.cy].prompt == NoPrompt {
			scr[t.cy].prompt = PromptContinuation
			scr[t.cy].dirty = true
		}
		t.promptRowActive = true
	case "P":
		scr[t.cy].prompt = PromptContinuation
		scr[t.cy].dirty = true
		t.promptRowActive = true
	case "C", "D":
		t.promptRowActive = false
	}
}

func isValidOSC52Selection(sel string) bool {
	if len(sel) == 0 || len(sel) > 16 {
		return false
	}
	for i := 0; i < len(sel); i++ {
		switch sel[i] {
		case 'c', 'p', 'q', 's', '0', '1', '2', '3', '4', '5', '6', '7':
		default:
			return false
		}
	}
	return true
}

func isValidOSC5522Token(tok string) bool {
	if len(tok) == 0 || len(tok) > 64 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') {
			return false
		}
	}
	return true
}

func (t *Terminal) handleOSC52(argBytes, termSeq []byte) {
	sel := "c"
	data := argBytes
	if semi := bytes.IndexByte(argBytes, ';'); semi >= 0 {
		sel = string(argBytes[:semi])
		data = argBytes[semi+1:]
	}
	if sel == "" {
		sel = "c"
	}
	if !isValidOSC52Selection(sel) {
		return
	}
	primary := strings.Contains(sel, "p") && !strings.Contains(sel, "c")
	prefix := append([]byte("\x1b]52;"), sel...)
	prefix = append(prefix, ';')
	refusal := append(append([]byte(nil), prefix...), termSeq...)

	if string(data) == "?" {
		if t.effects.ClipboardRead == nil {
			t.replyPTY(refusal)
			return
		}
		req := ClipboardRead{
			Mimes:   []string{"text/plain"},
			Primary: primary,
		}
		rep, ans := t.effects.ClipboardRead(req)
		switch ans {
		case ClipboardAnswered:
			out := make([]byte, 0, len(prefix)+len(termSeq)+32)
			out = append(out, prefix...)
			out = base64.StdEncoding.AppendEncode(out, rep.Contents["text/plain"])
			out = append(out, termSeq...)
			t.replyPTY(out)
		case ClipboardDeferred:
			if rep.Deferred != nil {
				rep.Deferred.kitty = false
				rep.Deferred.prefix = prefix
				rep.Deferred.terminator = append([]byte(nil), termSeq...)
				rep.Deferred.refusal = refusal
				rep.Deferred.mimes = []string{"text/plain"}
				rep.Deferred.primary = primary
			}
		default:
			t.replyPTY(refusal)
		}
		return
	}

	if t.effects.Clipboard != nil {
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		if decoded, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
			t.effects.Clipboard(string(decoded), primary)
		}
	}
}

const readChunkSize = 4096

func (t *Terminal) handleOSC5522(argBytes, termSeq []byte) {
	metaBytes := argBytes
	bodyBytes := []byte(nil)
	if semi := bytes.IndexByte(argBytes, ';'); semi >= 0 {
		metaBytes = argBytes[:semi]
		bodyBytes = argBytes[semi+1:]
	}
	var typ, id, pw, loc, name string
	for _, kv := range strings.Split(string(metaBytes), ":") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "type":
			typ = v
		case "id":
			id = v
		case "pw":
			pw = v
		case "loc":
			loc = v
		case "name":
			name = v
		}
	}
	if typ != "read" || t.effects.ClipboardRead == nil {
		return
	}
	if id != "" && !isValidOSC5522Token(id) {
		return
	}
	decodedMimes, err := base64.StdEncoding.DecodeString(string(bodyBytes))
	if err != nil {
		return
	}
	var mimes []string
	var list bool
	for _, tok := range strings.Fields(string(decodedMimes)) {
		if tok == "." {
			list = true
		} else {
			mimes = append(mimes, tok)
		}
	}
	primary := loc == "primary"
	granted := pw != "" && t.pastePassword != "" && pw == t.pastePassword
	if granted {
		t.pastePassword = "" // one-time paste password consumed
	}
	canRemember := pw != "" && name != ""

	var refusal []byte
	refusal = append(refusal, "\x1b]5522;type=read:status=EPERM"...)
	if primary {
		refusal = append(refusal, ":loc=primary"...)
	}
	if id != "" {
		refusal = append(refusal, ":id="...)
		refusal = append(refusal, id...)
	}
	refusal = append(refusal, termSeq...)

	d := &DeferredClipboardRead{
		kitty:      true,
		terminator: append([]byte(nil), termSeq...),
		refusal:    refusal,
		mimes:      mimes,
		list:       list,
		primary:    primary,
		id:         id,
	}

	req := ClipboardRead{
		Mimes:       mimes,
		List:        list,
		Primary:     primary,
		Granted:     granted,
		CanRemember: canRemember,
	}
	rep, ans := t.effects.ClipboardRead(req)
	switch ans {
	case ClipboardAnswered:
		t.replyPTY(d.kittyAnswer(rep.Contents, rep.Available))
	case ClipboardDeferred:
		if rep.Deferred != nil {
			*rep.Deferred = *d
		}
	case ClipboardRefused:
		// Per Kitty clipboard binding semantics, refused OSC 5522 reads stay silent so non-target terminals do not race EPERM.
	}
}

// AnswerClipboard answers an asynchronous clipboard read previously deferred via ClipboardDeferred.
func (t *Terminal) AnswerClipboard(d *DeferredClipboardRead, allowed bool, contents map[string][]byte, available []string) {
	if d == nil || t.effects.WritePTY == nil {
		return
	}
	if !allowed {
		t.effects.WritePTY(d.refusal)
		return
	}
	if d.kitty {
		t.effects.WritePTY(d.kittyAnswer(contents, available))
		return
	}
	out := make([]byte, 0, len(d.prefix)+len(d.terminator)+16)
	out = append(out, d.prefix...)
	out = base64.StdEncoding.AppendEncode(out, contents["text/plain"])
	out = append(out, d.terminator...)
	t.effects.WritePTY(out)
}

func (d *DeferredClipboardRead) kittyAnswer(contents map[string][]byte, available []string) []byte {
	out := make([]byte, 0, 128)
	packet := func(out []byte, status string, loc bool) []byte {
		out = append(out, "\x1b]5522;type=read:status="...)
		out = append(out, status...)
		if loc && d.primary {
			out = append(out, ":loc=primary"...)
		}
		if d.id != "" && isValidOSC5522Token(d.id) {
			out = append(out, ":id="...)
			out = append(out, d.id...)
		}
		if d.pw != "" && isValidOSC5522Token(d.pw) {
			out = append(out, ":pw="...)
			out = append(out, d.pw...)
		}
		return out
	}
	out = packet(out, "OK", true)
	out = append(out, d.terminator...)
	if d.list {
		out = packet(out, "DATA", false)
		out = append(out, ":mime="...)
		out = base64.StdEncoding.AppendEncode(out, []byte("."))
		if len(available) > 0 {
			var raw []byte
			for i, mime := range available {
				sep := 0
				if i > 0 {
					sep = 1
				}
				if len(raw)+sep+len(mime)+1 > readChunkSize {
					break
				}
				if i > 0 {
					raw = append(raw, ' ')
				}
				raw = append(raw, mime...)
			}
			raw = append(raw, '\n')
			out = append(out, ';')
			out = base64.StdEncoding.AppendEncode(out, raw)
		}
		out = append(out, d.terminator...)
	}
	for _, mime := range d.mimes {
		data := contents[mime]
		for i := 0; i < len(data); i += readChunkSize {
			n := min(len(data)-i, readChunkSize)
			out = packet(out, "DATA", false)
			out = append(out, ":mime="...)
			out = base64.StdEncoding.AppendEncode(out, []byte(mime))
			out = append(out, ';')
			out = base64.StdEncoding.AppendEncode(out, data[i:i+n])
			out = append(out, d.terminator...)
		}
	}
	out = packet(out, "DONE", false)
	out = append(out, d.terminator...)
	return out
}

// PasteEvent emits an OSC 5522 paste offer with a one-time password when ModePasteEvents (5522) is active.
func (t *Terminal) PasteEvent(mimes []string) bool {
	if !t.Mode(ModePasteEvents) || t.effects.ClipboardRead == nil {
		return false
	}
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	pw := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(rnd[:])))
	t.pastePassword = pw

	d := DeferredClipboardRead{
		kitty:      true,
		terminator: []byte("\x1b\\"),
		list:       true,
		pw:         pw,
	}
	t.replyPTY(d.kittyAnswer(nil, mimes))
	return true
}

// Resize updates terminal dimensions and reflows or resizes rows cleanly.
func (t *Terminal) Resize(cols, rows, cellWidth, cellHeight int) error {
	cols = max(1, cols)
	rows = max(1, rows)
	if cellWidth > 0 {
		t.cellW = cellWidth
	}
	if cellHeight > 0 {
		t.cellH = cellHeight
	}
	if cols == t.cols && rows == t.rows {
		return nil
	}

	oldCols := t.cols
	oldRows := t.rows

	if !t.inAlt {
		// If shell integration resize pullback is enabled and a prompt is active at bottom, strip trailing prompt lines so zsh/bash redraws cleanly
		if t.resizePull && t.promptRowActive {
			pTop := t.cy
			for pTop > 0 && (t.mainScreen[pTop-1].prompt != NoPrompt) {
				pTop--
			}
			if t.mainScreen[pTop].prompt == PromptStart {
				for y := pTop; y < len(t.mainScreen); y++ {
					t.mainScreen[y] = t.newBlankRow(oldCols, Style{})
				}
				t.cy = pTop
				t.cx = 0
				t.pendingWrap = false
				t.promptRowActive = false
			}
		}

		// Reflow main scrollback + active rows up to the lowest non-empty/cursor row
		usedScreen := t.cy + 1
		for y := len(t.mainScreen) - 1; y >= usedScreen; y-- {
			if !isBlankRow(t.mainScreen[y]) {
				usedScreen = y + 1
				break
			}
		}
		combined := make([]vtRow, 0, len(t.scrollback)+usedScreen)
		combined = append(combined, t.scrollback...)
		combined = append(combined, t.mainScreen[:usedScreen]...)
		absCursorRow := len(t.scrollback) + t.cy
		reflowed, newAbsY, newCX := t.reflowLogicalLines(combined, cols, absCursorRow, t.cx)

		if len(reflowed) <= rows {
			t.scrollback = nil
			t.sbBytes = 0
			t.mainScreen = make([]vtRow, rows)
			copy(t.mainScreen, reflowed)
			for y := len(reflowed); y < rows; y++ {
				t.mainScreen[y] = t.newBlankRow(cols, Style{})
			}
			t.cy = max(0, min(rows-1, newAbsY))
		} else {
			splitIdx := len(reflowed) - rows
			if newAbsY >= splitIdx {
				t.scrollback = reflowed[:splitIdx]
				t.mainScreen = make([]vtRow, rows)
				copy(t.mainScreen, reflowed[splitIdx:])
				t.cy = max(0, min(rows-1, newAbsY-splitIdx))
			} else {
				endIdx := min(len(reflowed), max(rows, newAbsY+1))
				sbEnd := max(0, endIdx-rows)
				t.scrollback = reflowed[:sbEnd]
				t.mainScreen = make([]vtRow, rows)
				copy(t.mainScreen, reflowed[sbEnd:endIdx])
				for y := endIdx - sbEnd; y < rows; y++ {
					t.mainScreen[y] = t.newBlankRow(cols, Style{})
				}
				t.cy = max(0, min(rows-1, newAbsY-sbEnd))
			}
			t.sbBytes = 0
			for _, sr := range t.scrollback {
				t.sbBytes += estimateRowBytes(sr)
			}
		}
		t.cx = max(0, min(cols-1, newCX))
	} else {
		// Resize main screen in background without losing content
		newMain := make([]vtRow, rows)
		for y := range rows {
			if y < len(t.mainScreen) {
				newMain[y] = resizeSingleRow(t.mainScreen[y], cols)
			} else {
				newMain[y] = t.newBlankRow(cols, Style{})
			}
		}
		t.mainScreen = newMain
	}

	// Resize alternate screen without reflow only if already materialized
	if t.altScreen != nil || t.inAlt {
		newAlt := make([]vtRow, rows)
		for y := range rows {
			if y < len(t.altScreen) {
				newAlt[y] = resizeSingleRow(t.altScreen[y], cols)
			} else {
				newAlt[y] = t.newBlankRow(cols, Style{})
			}
		}
		t.altScreen = newAlt
	}
	if t.inAlt {
		t.cx = max(0, min(cols-1, t.cx))
		t.cy = max(0, min(rows-1, t.cy))
	}

	t.cols = cols
	t.rows = rows
	t.pendingWrap = false
	if t.scrollTop == 0 && t.scrollBottom == oldRows-1 {
		t.scrollBottom = rows - 1
	} else {
		t.scrollTop = min(t.scrollTop, max(0, rows-2))
		t.scrollBottom = max(t.scrollTop+1, min(t.scrollBottom, rows-1))
		if rows == 1 {
			t.scrollTop, t.scrollBottom = 0, 0
		}
	}
	if cols > len(t.tabStops) {
		oldLen := len(t.tabStops)
		t.tabStops = append(t.tabStops, make([]bool, cols-oldLen)...)
		for i := ((oldLen + 7) / 8) * 8; i < len(t.tabStops); i += 8 {
			t.tabStops[i] = true
		}
	}
	t.viewOffset = min(t.viewOffset, len(t.scrollback))
	t.sel = nil
	t.fullDirty = true
	return nil
}

func isBlankRow(r vtRow) bool {
	if r.wrapped || r.prompt != NoPrompt {
		return false
	}
	for _, c := range r.cells {
		if (c.ch != 0 && c.ch != ' ') || c.style != (Style{}) || c.hyperlink != "" {
			return false
		}
	}
	return true
}

func resizeSingleRow(r vtRow, newCols int) vtRow {
	cells := make([]vtCell, newCols)
	n := min(len(r.cells), newCols)
	copy(cells, r.cells[:n])
	if n > 0 && cells[n-1].wide == WideChar && n == newCols {
		cells[n-1] = vtCell{ch: ' ', style: cells[n-1].style}
	}
	return vtRow{
		id:      r.id,
		cells:   cells,
		wrapped: false,
		prompt:  r.prompt,
		dirty:   true,
	}
}

func (t *Terminal) reflowLogicalLines(src []vtRow, newCols, cursorRow, cursorX int) (dst []vtRow, outY, outX int) {
	if len(src) == 0 {
		return []vtRow{t.newBlankRow(newCols, Style{})}, 0, 0
	}
	outY, outX = 0, min(cursorX, newCols-1)
	i := 0
	for i < len(src) {
		start := i
		for i+1 < len(src) && src[i].wrapped {
			i++
		}
		end := i
		i++

		// Collect logical cells across start..end
		type item struct {
			cell    vtCell
			width   int
			origRow int
			origCol int
		}
		var items []item
		for rIdx := start; rIdx <= end; rIdx++ {
			row := src[rIdx]
			limit := len(row.cells)
			if rIdx == end {
				for limit > 0 {
					if rIdx == cursorRow && limit-1 <= cursorX {
						break
					}
					c := row.cells[limit-1]
					if c.ch == 0 && c.wide == Narrow && c.style == (Style{}) && c.hyperlink == "" {
						limit--
					} else {
						break
					}
				}
			}
			for x := 0; x < limit; x++ {
				c := row.cells[x]
				if c.wide == SpacerTail || c.wide == SpacerHead {
					continue
				}
				w := 1
				if c.wide == WideChar {
					w = 2
				}
				items = append(items, item{cell: c, width: w, origRow: rIdx, origCol: x})
			}
		}

		basePrompt := src[start].prompt
		if len(items) == 0 {
			newR := t.newBlankRow(newCols, Style{})
			newR.id = src[start].id
			newR.prompt = basePrompt
			if cursorRow >= start && cursorRow <= end {
				outY = len(dst)
				outX = 0
			}
			dst = append(dst, newR)
			continue
		}

		cur := t.newBlankRow(newCols, Style{})
		cur.id = src[start].id
		cur.prompt = basePrompt
		col := 0
		cursorMapped := false
		for _, it := range items {
			w := it.width
			if w == 2 && newCols == 1 {
				w = 1
			}
			if col+w > newCols {
				if col < newCols {
					cur.cells[col] = vtCell{wide: SpacerHead, style: it.cell.style}
				}
				cur.wrapped = true
				dst = append(dst, cur)
				cur = t.newBlankRow(newCols, Style{})
				if basePrompt != NoPrompt {
					cur.prompt = PromptContinuation
				}
				col = 0
			}
			if it.origRow == cursorRow && (it.origCol == cursorX || (w == 2 && it.origCol+1 == cursorX)) {
				outY = len(dst)
				outX = col
				cursorMapped = true
			}
			cellCopy := it.cell
			if w == 1 {
				cellCopy.wide = Narrow
			} else {
				cellCopy.wide = WideChar
			}
			cur.cells[col] = cellCopy
			if w == 2 && col+1 < newCols {
				cur.cells[col+1] = vtCell{style: it.cell.style, wide: SpacerTail, hyperlink: it.cell.hyperlink}
			}
			col += w
		}
		if !cursorMapped && cursorRow >= start && cursorRow <= end {
			outY = len(dst)
			outX = min(col, newCols-1)
		}
		dst = append(dst, cur)
	}
	return dst, outY, outX
}

// Size returns current terminal grid dimensions in columns and rows.
func (t *Terminal) Size() (cols, rows int) {
	return t.cols, t.rows
}

// Cursor returns the active cursor column and screen-relative row.
func (t *Terminal) Cursor() (x, y int) {
	return t.cx, t.cy
}

// SetColors updates theme default foreground, background, optional cursor, and 256-color palette values.
func (t *Terminal) SetColors(fg, bg RGB, cursor *RGB, palette *[256]RGB) {
	t.defFG, t.hasDefFG = fg, true
	t.defBG, t.hasDefBG = bg, true
	if cursor != nil {
		t.defCursor, t.hasDefCursor = *cursor, true
	} else {
		t.hasDefCursor = false
	}
	if palette != nil {
		t.defPalette = *palette
	}
	t.fullDirty = true
}

func (t *Terminal) effectiveColors() TermColors {
	c := TermColors{
		Foreground:    t.defFG,
		Background:    t.defBG,
		Cursor:        t.defCursor,
		HasForeground: t.hasDefFG,
		HasBackground: t.hasDefBG,
		HasCursor:     t.hasDefCursor,
		Palette:       t.defPalette,
	}
	if t.hasOscFG {
		c.Foreground, c.HasForeground = t.oscFG, true
	}
	if t.hasOscBG {
		c.Background, c.HasBackground = t.oscBG, true
	}
	if t.hasOscCursor {
		c.Cursor, c.HasCursor = t.oscCursor, true
	}
	for i := range 256 {
		if t.oscPaletteSet[i] {
			c.Palette[i] = t.oscPalette[i]
		}
	}
	return c
}

// Colors returns either theme-default colors (defaults=true) or effective OSC-overridden colors.
func (t *Terminal) Colors(defaults bool) TermColors {
	if defaults {
		return TermColors{
			Foreground:    t.defFG,
			Background:    t.defBG,
			Cursor:        t.defCursor,
			HasForeground: t.hasDefFG,
			HasBackground: t.hasDefBG,
			HasCursor:     t.hasDefCursor,
			Palette:       t.defPalette,
		}
	}
	return t.effectiveColors()
}

// SetScrollback configures the maximum scrollback byte budget.
func (t *Terminal) SetScrollback(maxBytes int) {
	t.maxSBBytes = max(0, maxBytes)
	if t.maxSBBytes == 0 {
		t.scrollback = nil
		t.sbBytes = 0
		t.viewOffset = 0
		return
	}
	for len(t.scrollback) > 0 && t.sbBytes > t.maxSBBytes {
		t.sbBytes -= estimateRowBytes(t.scrollback[0])
		t.scrollback = t.scrollback[1:]
	}
	t.viewOffset = min(t.viewOffset, len(t.scrollback))
}

// SetTerminfoName sets the reported terminfo identifier.
func (t *Terminal) SetTerminfoName(name string) {
	if name != "" {
		t.terminfoName = name
	}
}

// SetDefaultCursor configures the default cursor style and blink behavior restored by DECSCUSR 0.
func (t *Terminal) SetDefaultCursor(s CursorStyle, blink bool) {
	t.defCursorStyle = s
	t.defCursorBlink = blink
	if !t.hasCustomShape {
		t.curCursorStyle = s
		t.curCursorBlink = blink
	}
	t.fullDirty = true
}

// ForceDefaultCursor sets both the default and active cursor style and blink,
// overriding any prior DECSCUSR sequence so live user settings apply immediately.
func (t *Terminal) ForceDefaultCursor(s CursorStyle, blink bool) {
	t.defCursorStyle = s
	t.defCursorBlink = blink
	t.curCursorStyle = s
	t.curCursorBlink = blink
	t.hasCustomShape = false
	t.fullDirty = true
}

// Title returns the latest OSC 0/2 window title.
func (t *Terminal) Title() string { return t.title }

// Pwd returns the latest OSC 7 working directory string.
func (t *Terminal) Pwd() string { return t.pwd }

// Mode reports whether mode m is currently enabled.
func (t *Terminal) Mode(m Mode) bool { return t.modes[m] }

// SetMode enables or disables mode m.
func (t *Terminal) SetMode(m Mode, v bool) { t.applyDECMode(m, v) }

// SetModeDefault configures the power-on/reset default for mode m and sets its active value.
func (t *Terminal) SetModeDefault(m Mode, v bool) {
	t.modeDefaults[m] = v
	t.modes[m] = v
}

// MouseTracking reports whether any X10/Normal/Button/Any mouse tracking mode is active.
func (t *Terminal) MouseTracking() bool {
	return t.modes[ModeMouseX10] || t.modes[ModeMouseNormal] || t.modes[ModeMouseButtonEvent] || t.modes[ModeMouseAnyEvent]
}

// MouseShape returns the OSC 22 pointer shape code.
func (t *Terminal) MouseShape() int { return t.mouseShape }

// AltScreen reports whether the alternate screen buffer is active.
func (t *Terminal) AltScreen() bool { return t.inAlt }

// ScrollbackRows returns the number of lines currently stored in the main scrollback buffer.
func (t *Terminal) ScrollbackRows() int {
	if t.inAlt {
		return 0
	}
	return len(t.scrollback)
}

// Scrollbar returns total rows, top offset, and viewport length.
func (t *Terminal) Scrollbar() Scrollbar {
	if t.inAlt {
		return Scrollbar{Total: uint64(t.rows), Offset: 0, Len: uint64(t.rows)}
	}
	sbLen := len(t.scrollback)
	top := max(0, sbLen-t.viewOffset)
	return Scrollbar{
		Total:  uint64(sbLen + t.rows),
		Offset: uint64(top),
		Len:    uint64(t.rows),
	}
}

// AtBottom reports whether the viewport is pinned to the live screen bottom.
func (t *Terminal) AtBottom() bool {
	return t.inAlt || t.viewOffset == 0
}

// ScrollToTop scrolls the viewport to the oldest line in scrollback.
func (t *Terminal) ScrollToTop() {
	if !t.inAlt && t.viewOffset != len(t.scrollback) {
		t.viewOffset = len(t.scrollback)
		t.fullDirty = true
	}
}

// ScrollToBottom snaps the viewport back to the live screen bottom.
func (t *Terminal) ScrollToBottom() {
	if t.viewOffset != 0 {
		t.viewOffset = 0
		t.fullDirty = true
	}
}

// ScrollBy shifts the viewport by delta rows (negative scrolls up toward older lines, positive down toward live bottom).
func (t *Terminal) ScrollBy(delta int) {
	if t.inAlt || delta == 0 {
		return
	}
	next := max(0, min(len(t.scrollback), t.viewOffset-delta))
	if next != t.viewOffset {
		t.viewOffset = next
		t.fullDirty = true
	}
}

// ScrollToRow positions the viewport top at absolute row index (0 = oldest scrollback line).
func (t *Terminal) ScrollToRow(row int) {
	if t.inAlt {
		return
	}
	sbLen := len(t.scrollback)
	clampedTop := max(0, min(sbLen, row))
	nextOffset := sbLen - clampedTop
	if nextOffset != t.viewOffset {
		t.viewOffset = nextOffset
		t.fullDirty = true
	}
}

func (t *Terminal) totalRows() int {
	if t.inAlt {
		return t.rows
	}
	return len(t.scrollback) + t.rows
}

func (t *Terminal) rowByAbs(absY int) *vtRow {
	if t.inAlt {
		if absY < 0 || absY >= len(t.altScreen) {
			return nil
		}
		return &t.altScreen[absY]
	}
	if absY < 0 {
		return nil
	}
	if absY < len(t.scrollback) {
		return &t.scrollback[absY]
	}
	sy := absY - len(t.scrollback)
	if sy < len(t.mainScreen) {
		return &t.mainScreen[sy]
	}
	return nil
}

func (t *Terminal) viewportTopAbs() int {
	if t.inAlt {
		return 0
	}
	return max(0, len(t.scrollback)-t.viewOffset)
}

func (t *Terminal) resolveRefAbsRow(ref GridRef) (int, bool) {
	if ref.alt != t.inAlt {
		return 0, false
	}
	if ref.rowID != 0 {
		if r := t.rowByAbs(ref.absRow); r != nil && r.id == ref.rowID {
			return ref.absRow, true
		}
		total := t.totalRows()
		for y := range total {
			if r := t.rowByAbs(y); r != nil && r.id == ref.rowID {
				return y, true
			}
		}
		return 0, false
	}
	if ref.absRow >= 0 && ref.absRow < t.totalRows() {
		return ref.absRow, true
	}
	return 0, false
}

// CellAt returns a GridRef for viewport coordinates (x, y).
func (t *Terminal) CellAt(x, y int) (GridRef, bool) {
	if y < 0 || y >= t.rows || x < 0 || x >= t.cols {
		return GridRef{}, false
	}
	absY := t.viewportTopAbs() + y
	r := t.rowByAbs(absY)
	if r == nil {
		return GridRef{}, false
	}
	return GridRef{rowID: r.id, absRow: absY, x: x, alt: t.inAlt}, true
}

// ViewportPoint maps a GridRef into current viewport coordinates (x, y) and reports whether it is currently visible.
func (t *Terminal) ViewportPoint(ref *GridRef) (x, y int, shown bool) {
	if ref == nil {
		return 0, 0, false
	}
	absY, ok := t.resolveRefAbsRow(*ref)
	if !ok {
		return 0, 0, false
	}
	top := t.viewportTopAbs()
	vy := absY - top
	if vy < 0 || vy >= t.rows {
		return ref.x, vy, false
	}
	return max(0, min(t.cols-1, ref.x)), vy, true
}

// ScreenRow returns the absolute row index (0 = top of scrollback) for ref.
func (t *Terminal) ScreenRow(ref *GridRef) (int, bool) {
	if ref == nil {
		return 0, false
	}
	return t.resolveRefAbsRow(*ref)
}

// SetResizePullBack configures OSC 133 prompt pullback on terminal resize.
func (t *Terminal) SetResizePullBack(v bool) {
	t.resizePull = v
}

// RowText returns the runes and starting cell columns of viewport row y.
func (t *Terminal) RowText(y int) (text []rune, cols []int) {
	if y < 0 || y >= t.rows {
		return nil, nil
	}
	r := t.rowByAbs(t.viewportTopAbs() + y)
	if r == nil {
		return nil, nil
	}
	text = make([]rune, 0, len(r.cells))
	cols = make([]int, 0, len(r.cells))
	for x, c := range r.cells {
		if c.wide == SpacerTail || c.wide == SpacerHead {
			continue
		}
		ch := c.ch
		if ch == 0 {
			ch = ' '
		}
		text = append(text, ch)
		cols = append(cols, x)
		for _, ex := range c.extra {
			text = append(text, ex)
			cols = append(cols, x)
		}
	}
	return text, cols
}

// Row returns the OSC 133 prompt state and soft-wrap flag for viewport row y.
func (t *Terminal) Row(y int) (prompt RowPrompt, wrap bool) {
	if y < 0 || y >= t.rows {
		return NoPrompt, false
	}
	r := t.rowByAbs(t.viewportTopAbs() + y)
	if r == nil {
		return NoPrompt, false
	}
	return r.prompt, r.wrapped
}

// Hyperlink returns the OSC 8 hyperlink URI attached to the cell at ref, or "".
func (t *Terminal) Hyperlink(ref GridRef) string {
	absY, ok := t.resolveRefAbsRow(ref)
	if !ok {
		return ""
	}
	r := t.rowByAbs(absY)
	if r == nil || ref.x < 0 || ref.x >= len(r.cells) {
		return ""
	}
	return r.cells[ref.x].hyperlink
}

// SetSelection sets or clears the active text selection.
func (t *Terminal) SetSelection(s *Selection) {
	if s == nil {
		if t.sel != nil {
			t.sel = nil
			t.fullDirty = true
		}
		return
	}
	cp := *s
	t.sel = &cp
	t.fullDirty = true
}

// ExtendSelection updates the end anchor of an existing selection to ref.
func (t *Terminal) ExtendSelection(ref GridRef) bool {
	if t.sel == nil {
		return false
	}
	t.sel.end = ref
	t.fullDirty = true
	return true
}

// SelectAll returns a Selection covering all non-empty scrollback and screen rows.
func (t *Terminal) SelectAll() (Selection, bool) {
	total := t.totalRows()
	if total <= 0 {
		return Selection{}, false
	}
	lastY := total - 1
	for lastY > 0 {
		if r := t.rowByAbs(lastY); r != nil && !isBlankRow(*r) {
			break
		}
		lastY--
	}
	r0 := t.rowByAbs(0)
	r1 := t.rowByAbs(lastY)
	if r0 == nil || r1 == nil {
		return Selection{}, false
	}
	return Selection{
		start: GridRef{rowID: r0.id, absRow: 0, x: 0, alt: t.inAlt},
		end:   GridRef{rowID: r1.id, absRow: lastY, x: max(0, t.cols-1), alt: t.inAlt},
	}, true
}

func (t *Terminal) normalizedSelection() (y0, x0, y1, x1 int, rect, ok bool) {
	if t.sel == nil {
		return 0, 0, 0, 0, false, false
	}
	sy, ok1 := t.resolveRefAbsRow(t.sel.start)
	ey, ok2 := t.resolveRefAbsRow(t.sel.end)
	if !ok1 || !ok2 {
		return 0, 0, 0, 0, false, false
	}
	sx := max(0, min(t.cols-1, t.sel.start.x))
	ex := max(0, min(t.cols-1, t.sel.end.x))
	if t.sel.rectangle {
		return min(sy, ey), min(sx, ex), max(sy, ey), max(sx, ex), true, true
	}
	if sy > ey || (sy == ey && sx > ex) {
		sy, ey = ey, sy
		sx, ex = ex, sx
	}
	return sy, sx, ey, ex, false, true
}

// SelectionText formats the currently selected cells as plain UTF-8 text.
func (t *Terminal) SelectionText() (string, bool) {
	y0, x0, y1, x1, rect, ok := t.normalizedSelection()
	if !ok {
		return "", false
	}
	var b strings.Builder
	for y := y0; y <= y1; y++ {
		r := t.rowByAbs(y)
		if r == nil {
			continue
		}
		cs, ce := 0, len(r.cells)-1
		if rect {
			cs, ce = x0, min(x1, len(r.cells)-1)
		} else {
			if y == y0 {
				cs = x0
			}
			if y == y1 {
				ce = min(x1, len(r.cells)-1)
			}
		}
		var line strings.Builder
		for x := cs; x <= ce && x < len(r.cells); x++ {
			c := r.cells[x]
			if c.wide == SpacerTail || c.wide == SpacerHead {
				continue
			}
			if c.ch == 0 {
				line.WriteByte(' ')
			} else {
				line.WriteRune(c.ch)
				for _, ex := range c.extra {
					line.WriteRune(ex)
				}
			}
		}
		s := line.String()
		if rect || y < y1 || ce == len(r.cells)-1 {
			s = strings.TrimRight(s, " ")
		} else if y0 == y1 {
			// Single-row partial selection: trim only trailing unwritten cells (ch == 0)
			raw := line.String()
			lastWritten := -1
			for x := cs; x <= ce && x < len(r.cells); x++ {
				if r.cells[x].ch != 0 {
					lastWritten = x
				}
			}
			if lastWritten < ce {
				s = strings.TrimRight(raw, " ")
			}
		}
		b.WriteString(s)
		if y < y1 {
			if !rect && r.wrapped && ce == len(r.cells)-1 {
				continue
			}
			b.WriteByte('\n')
		}
	}
	return b.String(), true
}

// Text returns all non-empty scrollback and active screen content as plain text.
func (t *Terminal) Text() string {
	total := t.totalRows()
	lastNonEmpty := -1
	for y := total - 1; y >= 0; y-- {
		if r := t.rowByAbs(y); r != nil && !isBlankRow(*r) {
			lastNonEmpty = y
			break
		}
	}
	if lastNonEmpty < 0 {
		return ""
	}
	var b strings.Builder
	for y := 0; y <= lastNonEmpty; y++ {
		r := t.rowByAbs(y)
		if r == nil {
			continue
		}
		var line strings.Builder
		for _, c := range r.cells {
			if c.wide == SpacerTail || c.wide == SpacerHead {
				continue
			}
			if c.ch == 0 {
				line.WriteByte(' ')
			} else {
				line.WriteRune(c.ch)
				for _, ex := range c.extra {
					line.WriteRune(ex)
				}
			}
		}
		rowStr := line.String()
		if !r.wrapped || y == lastNonEmpty {
			rowStr = strings.TrimRight(rowStr, " ")
		}
		b.WriteString(rowStr)
		if y < lastNonEmpty && !r.wrapped {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// VT serializes scrollback and screen rows with SGR styles and cursor positioning for session snapshots and reconnect history.
func (t *Terminal) VT() []byte {
	var out bytes.Buffer
	total := t.totalRows()
	lastRow := total - 1
	for lastRow > 0 {
		if r := t.rowByAbs(lastRow); r != nil && !isBlankRow(*r) {
			break
		}
		lastRow--
	}
	var prevStyle Style
	for y := 0; y <= lastRow; y++ {
		r := t.rowByAbs(y)
		if r == nil {
			continue
		}
		limit := len(r.cells)
		if !r.wrapped {
			for limit > 0 {
				c := r.cells[limit-1]
				if c.ch == 0 && c.style == (Style{}) && c.hyperlink == "" {
					limit--
				} else {
					break
				}
			}
		}
		for x := 0; x < limit; x++ {
			c := r.cells[x]
			if c.wide == SpacerTail || c.wide == SpacerHead {
				continue
			}
			if c.style != prevStyle {
				out.WriteString(c.style.SGR())
				prevStyle = c.style
			}
			if c.ch == 0 {
				out.WriteByte(' ')
			} else {
				out.WriteRune(c.ch)
				for _, ex := range c.extra {
					out.WriteRune(ex)
				}
			}
		}
		if prevStyle != (Style{}) {
			out.WriteString("\x1b[0m")
			prevStyle = Style{}
		}
		if y < lastRow && !r.wrapped {
			out.WriteString("\r\n")
		}
	}
	return out.Bytes()
}

// Compress compacts unused capacity in scrollback slices.
func (t *Terminal) Compress() bool {
	if cap(t.scrollback) > len(t.scrollback)+64 {
		cp := make([]vtRow, len(t.scrollback))
		copy(cp, t.scrollback)
		t.scrollback = cp
		return true
	}
	return false
}

// Activity returns a monotonic counter incremented on each Write call.
func (t *Terminal) Activity() uint64 { return t.activityCount }

// KittyKeyboardFlags returns the active screen's Kitty keyboard protocol flags.
func (t *Terminal) KittyKeyboardFlags() int {
	if t.inAlt {
		return t.kittyFlagsAlt
	}
	return t.kittyFlagsMain
}

// ModifyOtherKeys reports whether xterm modifyOtherKeys mode 2 is enabled.
func (t *Terminal) ModifyOtherKeys() bool {
	return t.modifyOtherKeys == 2
}
