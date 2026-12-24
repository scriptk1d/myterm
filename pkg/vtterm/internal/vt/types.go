/**
 * @file types.go
 * @brief Pure-Go Virtual Terminal core types, color & SGR models, Unicode East Asian width tables, and DEC Special Graphics mapping.
 * @ingroup vtterm
 */
package vt

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Supported reports whether the pure-Go VT engine is supported on the current OS/CPU (always true).
const Supported = true

// Load is a no-op retained for API compatibility; the pure-Go VT engine requires no external shared library.
func Load(_ string) error { return nil }

// Loaded reports whether the pure-Go VT engine is ready (always true).
func Loaded() bool { return true }

// RGB represents a 24-bit sRGB color value.
type RGB struct {
	R, G, B uint8
}

// Color represents a cell foreground, background, or underline color (default, 256-palette index, or 24-bit RGB).
type Color struct {
	Kind  uint8 // 0 = default, 1 = palette index, 2 = 24-bit RGB
	Index uint8
	RGB   RGB
}

// Underline style constants matching ECMA-48 / Kitty / xterm SGR 4:n subparameters.
const (
	UnderlineNone = iota
	UnderlineSingle
	UnderlineDouble
	UnderlineCurly
	UnderlineDotted
	UnderlineDashed
)

// Style describes the visual SGR attributes of a terminal cell.
type Style struct {
	FG, BG, UnderlineColor                                                  Color
	Bold, Italic, Faint, Blink, Inverse, Invisible, Strikethrough, Overline bool
	Underline                                                               int
}

// SGR returns an ANSI SGR escape sequence that reproduces s from a reset state.
func (s Style) SGR() string {
	p := []string{"0"}
	add := func(on bool, code string) {
		if on {
			p = append(p, code)
		}
	}
	add(s.Bold, "1")
	add(s.Faint, "2")
	add(s.Italic, "3")
	switch s.Underline {
	case UnderlineNone:
	case UnderlineSingle:
		p = append(p, "4")
	default:
		p = append(p, "4:"+strconv.Itoa(s.Underline))
	}
	add(s.Blink, "5")
	add(s.Inverse, "7")
	add(s.Invisible, "8")
	add(s.Strikethrough, "9")
	add(s.Overline, "53")
	for _, c := range []struct {
		c    Color
		base string
	}{{s.FG, "38"}, {s.BG, "48"}, {s.UnderlineColor, "58"}} {
		switch c.c.Kind {
		case 1:
			p = append(p, c.base+":5:"+strconv.Itoa(int(c.c.Index)))
		case 2:
			p = append(p, fmt.Sprintf("%s:2::%d:%d:%d", c.base, c.c.RGB.R, c.c.RGB.G, c.c.RGB.B))
		}
	}
	return "\x1b[" + strings.Join(p, ";") + "m"
}

// Wide describes the column span of a cell within a row.
type Wide uint8

const (
	Narrow Wide = iota
	// WideChar occupies this cell and the following SpacerTail cell.
	WideChar
	SpacerTail
	// SpacerHead pads the end of a soft-wrapped row when a 2-column character wraps to the next line.
	SpacerHead
)

// Cell represents a rendered cell snapshot inside RenderState.
type Cell struct {
	Codepoint     rune
	Grapheme      bool
	Style         uint16
	Wide          Wide
	Hyperlink     bool
	Background    RGB
	HasBackground bool
	Palette       bool
}

// RowID uniquely identifies a logical row across scroll and render updates.
type RowID struct {
	bits [2]uint64
}

// RowPrompt classifies whether a row belongs to an OSC 133 shell prompt.
type RowPrompt int32

const (
	NoPrompt RowPrompt = iota
	PromptStart
	PromptContinuation
)

// CursorStyle identifies the visual shape of the terminal cursor.
type CursorStyle int32

const (
	CursorBar CursorStyle = iota
	CursorBlock
	CursorUnderline
	CursorBlockHollow
)

// Mode identifies a DEC private mode (or ANSI mode with bit 15 set).
type Mode uint16

const (
	ansiModeBit Mode = 0x8000

	ModeInsert  Mode = ansiModeBit | 4
	ModeNewline Mode = ansiModeBit | 20

	ModeCursorKeys       Mode = 1
	ModeOrigin           Mode = 6
	ModeAutoWrap         Mode = 7
	ModeCursorBlink      Mode = 12
	ModeCursorVisible    Mode = 25
	ModeAltScreen47      Mode = 47
	ModeMouseX10         Mode = 9
	ModeMouseNormal      Mode = 1000
	ModeMouseButtonEvent Mode = 1002
	ModeMouseAnyEvent    Mode = 1003
	ModeFocusEvent       Mode = 1004
	ModeMouseSGR         Mode = 1006
	ModeAltScroll        Mode = 1007
	ModeAltScreen1047    Mode = 1047
	ModeSaveCursor1048   Mode = 1048
	ModeAltScreen1049    Mode = 1049
	ModeBracketedPaste   Mode = 2004
	ModeSyncOutput       Mode = 2026
	ModeGraphemes        Mode = 2027
	ModeColorScheme      Mode = 2031
	ModePasteEvents      Mode = 5522
	ModeWin32Input       Mode = 9001
)

// Scrollbar describes total lines (scrollback + screen), current top offset, and visible row count.
type Scrollbar struct {
	Total, Offset, Len uint64
}

// GridRef references a specific cell by absolute row (scrollback + screen) or row ID and column.
type GridRef struct {
	rowID  uint64
	absRow int
	x      int
	alt    bool
}

// Selection describes an inclusive start-to-end cell range (linear or rectangular).
type Selection struct {
	start, end GridRef
	rectangle  bool
}

// Ends returns pointers to the start and end GridRefs of s.
func (s *Selection) Ends() (start, end *GridRef) {
	return &s.start, &s.end
}

// TermColors holds active or default terminal foreground, background, cursor, and 256-color palette entries.
type TermColors struct {
	Foreground, Background, Cursor          RGB
	HasForeground, HasBackground, HasCursor bool
	Palette                                 [256]RGB
}

// ClipboardAnswer indicates how an embedder handled a program's clipboard read request.
type ClipboardAnswer int

const (
	ClipboardRefused ClipboardAnswer = iota
	ClipboardAnswered
	ClipboardDeferred
)

// ClipboardRead represents an OSC 52 or OSC 5522 clipboard read request from a program.
type ClipboardRead struct {
	Mimes       []string
	List        bool
	Primary     bool
	Granted     bool
	CanRemember bool
}

// ClipboardReply carries MIME data or a deferred handle in response to ClipboardRead.
type ClipboardReply struct {
	Contents  map[string][]byte
	Available []string
	Deferred  *DeferredClipboardRead
}

// DeferredClipboardRead holds pending state for an asynchronous clipboard read confirmation dialog.
type DeferredClipboardRead struct {
	kitty                       bool
	prefix, terminator, refusal []byte
	mimes                       []string
	list, primary               bool
	id, pw                      string
}

// Effects holds embedder callbacks invoked synchronously while Terminal.Write processes output.
type Effects struct {
	WritePTY      func(p []byte)
	Bell          func()
	TitleChanged  func()
	PwdChanged    func()
	RenderHold    func(held bool)
	Clipboard     func(text string, primary bool) bool
	ClipboardRead func(req ClipboardRead) (reply ClipboardReply, answer ClipboardAnswer)
	Size          func() (cols, rows, cellWidth, cellHeight int)
	Dark          func() bool
	Notify        func(title, body string)
	Progress      func(state, progress int)
}

// Dirty indicates how much of a RenderState changed since the previous Clean call.
type Dirty int32

const (
	Clean Dirty = iota
	Partial
	Full
)

// Colors holds the resolved frame colors for RenderState.
type Colors struct {
	Background, Foreground RGB
	Cursor                 RGB
	HasCursor              bool
	Palette                [256]RGB
}

// Cursor holds the resolved frame cursor state for RenderState.
type Cursor struct {
	InView                      bool
	X, Y                        int
	WideTail                    bool
	Visible, Blinking, Password bool
	Style                       CursorStyle
}

// default256Palette builds the standard 16 ANSI colors + 6x6x6 xterm color cube + 24 grayscale ramp.
func default256Palette() [256]RGB {
	var p [256]RGB
	ansi16 := [16]RGB{
		{0x00, 0x00, 0x00}, {0xcd, 0x31, 0x31}, {0x0d, 0xbc, 0x79}, {0xe5, 0xe5, 0x10},
		{0x24, 0x72, 0xc8}, {0xbc, 0x3f, 0xbc}, {0x11, 0xa8, 0xcd}, {0xe5, 0xe5, 0xe5},
		{0x66, 0x66, 0x66}, {0xf1, 0x4c, 0x4c}, {0x23, 0xd1, 0x8b}, {0xf5, 0xf5, 0x43},
		{0x3b, 0x8e, 0xea}, {0xd6, 0x70, 0xd6}, {0x29, 0xb8, 0xdb}, {0xff, 0xff, 0xff},
	}
	copy(p[:16], ansi16[:])
	levels := [6]uint8{0, 95, 135, 175, 215, 255}
	idx := 16
	for r := range 6 {
		for g := range 6 {
			for b := range 6 {
				p[idx] = RGB{levels[r], levels[g], levels[b]}
				idx++
			}
		}
	}
	for i := range 24 {
		v := uint8(8 + i*10)
		p[232+i] = RGB{v, v, v}
	}
	return p
}

// decSpecialGraphics maps DEC Special Graphics (ESC ( 0) ASCII 0x60..0x7e bytes to Unicode box-drawing runes.
func decSpecialGraphics(r rune) rune {
	switch r {
	case '`':
		return '◆'
	case 'a':
		return '▒'
	case 'b':
		return '␉'
	case 'c':
		return '␌'
	case 'd':
		return '␍'
	case 'e':
		return '␊'
	case 'f':
		return '°'
	case 'g':
		return '±'
	case 'h':
		return '␤'
	case 'i':
		return '␋'
	case 'j':
		return '┘'
	case 'k':
		return '┐'
	case 'l':
		return '┌'
	case 'm':
		return '└'
	case 'n':
		return '┼'
	case 'o':
		return '⎺'
	case 'p':
		return '⎻'
	case 'q':
		return '─'
	case 'r':
		return '⎼'
	case 's':
		return '⎽'
	case 't':
		return '├'
	case 'u':
		return '┤'
	case 'v':
		return '┴'
	case 'w':
		return '┬'
	case 'x':
		return '│'
	case 'y':
		return '≤'
	case 'z':
		return '≥'
	case '{':
		return 'π'
	case '|':
		return '≠'
	case '}':
		return '£'
	case '~':
		return '·'
	default:
		return r
	}
}

// isCombiningOrClusterRune reports whether r joins the preceding cell's grapheme cluster instead of advancing a column.
func isCombiningOrClusterRune(prev, r rune, graphemeMode bool) bool {
	if r == 0x200d || (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) {
		return true
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
		return true
	}
	if graphemeMode {
		// Emoji Fitzpatrick skin-tone modifiers (U+1F3FB..U+1F3FF) and regional indicator pairs
		if r >= 0x1f3fb && r <= 0x1f3ff && prev >= 0x2600 {
			return true
		}
		if r >= 0x1f1e6 && r <= 0x1f1ff && prev >= 0x1f1e6 && prev <= 0x1f1ff {
			return true
		}
	}
	return false
}

// runeCellWidth returns the terminal column width (0, 1, or 2) of a printable Unicode codepoint.
func runeCellWidth(r rune) int {
	if r < 0x20 || (r >= 0x7f && r < 0xa0) {
		return 0
	}
	if r == 0x10eeee {
		// Kitty Unicode image placeholder always occupies 1 cell
		return 1
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isEastAsianWideOrEmoji(r) {
		return 2
	}
	return 1
}

func isEastAsianWideOrEmoji(r rune) bool {
	switch {
	case r < 0x1100:
		return false
	case r <= 0x115f, // Hangul Jamo
		r == 0x231a || r == 0x231b,
		r >= 0x2329 && r <= 0x232a,
		r >= 0x23e9 && r <= 0x23f3,
		r >= 0x23f8 && r <= 0x23fa,
		r == 0x25fd || r == 0x25fe,
		r >= 0x2614 && r <= 0x2615,
		r >= 0x2648 && r <= 0x2653,
		r == 0x267f || r == 0x2693 || r == 0x26a1 || r == 0x26aa || r == 0x26ab,
		r == 0x26bd || r == 0x26be || r == 0x26c4 || r == 0x26c5 || r == 0x26ce || r == 0x26d4 || r == 0x26ea,
		r == 0x26f2 || r == 0x26f3 || r == 0x26f5 || r == 0x26fa || r == 0x26fd,
		r == 0x2705 || r == 0x270a || r == 0x270b || r == 0x2728 || r == 0x274c || r == 0x274e,
		r >= 0x2753 && r <= 0x2755,
		r == 0x2757,
		r >= 0x2795 && r <= 0x2797,
		r == 0x27b0 || r == 0x27bf,
		r == 0x2b1b || r == 0x2b1c || r == 0x2b50 || r == 0x2b55,
		r >= 0x2e80 && r <= 0x303e, // CJK Radicals, Symbols & Punctuation
		r >= 0x3041 && r <= 0x33bf, // Hiragana, Katakana, Bopomofo, Hangul Compat, Kanbun, CJK Squared
		r >= 0x33c0 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf, // CJK Unified Ideographs Extension A
		r >= 0x4e00 && r <= 0xa4cf, // CJK Unified Ideographs & Yi
		r >= 0xa960 && r <= 0xa97c,
		r >= 0xac00 && r <= 0xd7a3, // Hangul Syllables
		r >= 0xf900 && r <= 0xfaff, // CJK Compatibility Ideographs
		r >= 0xfe10 && r <= 0xfe19,
		r >= 0xfe30 && r <= 0xfe6b,
		r >= 0xff01 && r <= 0xff60, // Fullwidth ASCII variants
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x1f004 && r <= 0x1f0cf,
		r >= 0x1f18e && r <= 0x1f251,
		r >= 0x1f300 && r <= 0x1f64f, // Misc Symbols, Pictographs & Emoticons
		r >= 0x1f680 && r <= 0x1f6ff, // Transport & Map Symbols
		r >= 0x1f900 && r <= 0x1faff, // Supplemental Symbols & Pictographs
		r >= 0x20000 && r <= 0x3fffd: // CJK Extensions B..I
		return true
	default:
		return false
	}
}
