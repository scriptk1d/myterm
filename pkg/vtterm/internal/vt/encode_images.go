/**
 * @file encode_images.go
 * @brief Pure-Go keyboard encoder (legacy VT/xterm, modifyOtherKeys, Kitty Keyboard Protocol), mouse encoder (SGR & X10), paste sanitizer, and Kitty Graphics Protocol decoder.
 * @ingroup vtterm
 */
package vt

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"strconv"
	"strings"
)

// Key identifies a physical keyboard key code.
type Key int32

const (
	KeyUnidentified Key = iota
	KeyBackquote
	KeyBackslash
	KeyBracketLeft
	KeyBracketRight
	KeyComma
	KeyDigit0
	KeyDigit1
	KeyDigit2
	KeyDigit3
	KeyDigit4
	KeyDigit5
	KeyDigit6
	KeyDigit7
	KeyDigit8
	KeyDigit9
	KeyEqual
	KeyIntlBackslash
	KeyIntlRo
	KeyIntlYen
	KeyA
	KeyB
	KeyC
	KeyD
	KeyE
	KeyF
	KeyG
	KeyH
	KeyI
	KeyJ
	KeyK
	KeyL
	KeyM
	KeyN
	KeyO
	KeyP
	KeyQ
	KeyR
	KeyS
	KeyT
	KeyU
	KeyV
	KeyW
	KeyX
	KeyY
	KeyZ
	KeyMinus
	KeyPeriod
	KeyQuote
	KeySemicolon
	KeySlash
	KeyAltLeft
	KeyAltRight
	KeyBackspace
	KeyCapsLock
	KeyContextMenu
	KeyControlLeft
	KeyControlRight
	KeyEnter
	KeyMetaLeft
	KeyMetaRight
	KeyShiftLeft
	KeyShiftRight
	KeySpace
	KeyTab
	KeyConvert
	KeyKanaMode
	KeyNonConvert
	KeyDelete
	KeyEnd
	KeyHelp
	KeyHome
	KeyInsert
	KeyPageDown
	KeyPageUp
	KeyArrowDown
	KeyArrowLeft
	KeyArrowRight
	KeyArrowUp
)

// KeyEscape and function keys F1..F12.
const (
	KeyEscape Key = KeyArrowUp + 1 + 41 + iota
	KeyF1
	KeyF2
	KeyF3
	KeyF4
	KeyF5
	KeyF6
	KeyF7
	KeyF8
	KeyF9
	KeyF10
	KeyF11
	KeyF12
)

// Mods represents keyboard/pointer modifier bitflags (Shift, Ctrl, Alt, Super).
type Mods uint16

const (
	ModShift Mods = 1 << iota
	ModCtrl
	ModAlt
	ModSuper
)

// KeyAction describes key press, repeat, or release transitions.
type KeyAction int32

const (
	KeyRelease KeyAction = iota
	KeyPress
	KeyRepeat
)

// KeyEvent describes a keyboard event to encode into VT bytes.
type KeyEvent struct {
	Action    KeyAction
	Key       Key
	Mods      Mods
	Consumed  Mods
	Text      string
	Unshifted rune
	Composing bool
}

// KeyEncoder encodes KeyEvents according to active terminal keyboard modes.
type KeyEncoder struct {
	cursorApp       bool
	kittyFlags      int
	modifyOtherKeys int
	optionAsAlt     bool
}

// NewKeyEncoder creates a pure-Go KeyEncoder.
func NewKeyEncoder() (*KeyEncoder, error) {
	return &KeyEncoder{}, nil
}

// Free releases encoder resources (no-op in pure Go).
func (e *KeyEncoder) Free() {}

// Sync synchronizes active terminal keyboard modes into e.
func (e *KeyEncoder) Sync(t *Terminal, optionAsAlt bool) {
	if t == nil {
		return
	}
	e.cursorApp = t.Mode(ModeCursorKeys)
	e.kittyFlags = t.KittyKeyboardFlags()
	e.modifyOtherKeys = t.modifyOtherKeys
	e.optionAsAlt = optionAsAlt
}

// Encode converts k into the VT byte sequence expected by the foreground terminal program.
func (e *KeyEncoder) Encode(k KeyEvent) []byte {
	if k.Composing {
		return nil
	}
	if e.kittyFlags != 0 {
		return e.encodeKitty(k)
	}
	if k.Action == KeyRelease {
		return nil
	}

	mods := k.Mods
	alt := mods&ModAlt != 0
	ctrl := mods&ModCtrl != 0
	shift := mods&ModShift != 0

	xtermMod := 1
	if shift {
		xtermMod += 1
	}
	if alt {
		xtermMod += 2
	}
	if ctrl {
		xtermMod += 4
	}
	if mods&ModSuper != 0 {
		xtermMod += 8
	}

	// Navigation and function keys
	switch k.Key {
	case KeyEnter:
		if e.modifyOtherKeys == 2 && xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[27;%d;13~", xtermMod)
		}
		if alt {
			return []byte("\x1b\r")
		}
		return []byte("\r")
	case KeyEscape:
		if e.modifyOtherKeys == 2 && xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[27;%d;27~", xtermMod)
		}
		if alt {
			return []byte("\x1b\x1b")
		}
		return []byte("\x1b")
	case KeyBackspace:
		if ctrl {
			if alt {
				return []byte("\x1b\x08")
			}
			return []byte{0x08}
		}
		if alt {
			return []byte("\x1b\x7f")
		}
		return []byte{0x7f}
	case KeyTab:
		if shift {
			return []byte("\x1b[Z")
		}
		if alt {
			return []byte("\x1b\t")
		}
		return []byte("\t")
	case KeyArrowUp, KeyArrowDown, KeyArrowRight, KeyArrowLeft:
		var ch byte
		switch k.Key {
		case KeyArrowUp:
			ch = 'A'
		case KeyArrowDown:
			ch = 'B'
		case KeyArrowRight:
			ch = 'C'
		case KeyArrowLeft:
			ch = 'D'
		}
		if xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[1;%d%c", xtermMod, ch)
		}
		if e.cursorApp {
			return []byte{0x1b, 'O', ch}
		}
		return []byte{0x1b, '[', ch}
	case KeyHome, KeyEnd:
		ch := byte('H')
		if k.Key == KeyEnd {
			ch = 'F'
		}
		if xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[1;%d%c", xtermMod, ch)
		}
		if e.cursorApp {
			return []byte{0x1b, 'O', ch}
		}
		return []byte{0x1b, '[', ch}
	case KeyInsert, KeyDelete, KeyPageUp, KeyPageDown:
		code := 2
		switch k.Key {
		case KeyDelete:
			code = 3
		case KeyPageUp:
			code = 5
		case KeyPageDown:
			code = 6
		}
		if xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[%d;%d~", code, xtermMod)
		}
		return fmt.Appendf(nil, "\x1b[%d~", code)
	}

	if k.Key >= KeyF1 && k.Key <= KeyF12 {
		fn := int(k.Key - KeyF1 + 1)
		if fn <= 4 {
			ch := byte('P' + fn - 1)
			if xtermMod > 1 {
				return fmt.Appendf(nil, "\x1b[1;%d%c", xtermMod, ch)
			}
			return []byte{0x1b, 'O', ch}
		}
		fCodes := [...]int{0, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 23, 24}
		code := fCodes[fn]
		if xtermMod > 1 {
			return fmt.Appendf(nil, "\x1b[%d;%d~", code, xtermMod)
		}
		return fmt.Appendf(nil, "\x1b[%d~", code)
	}

	// xterm modifyOtherKeys mode 2 for Ctrl / Alt combinations
	baseCh := k.Unshifted
	if baseCh == 0 && k.Text != "" {
		for _, r := range k.Text {
			baseCh = r
			break
		}
	}
	if e.modifyOtherKeys == 2 && (ctrl || alt) && baseCh >= 0x20 {
		ch := baseCh
		if shift && k.Text != "" {
			for _, r := range k.Text {
				ch = r
				break
			}
		}
		return fmt.Appendf(nil, "\x1b[27;%d;%d~", xtermMod, ch)
	}

	// Legacy Ctrl+key control codes
	if ctrl {
		c := baseCh
		switch {
		case c >= 'a' && c <= 'z':
			b := byte(c - 'a' + 1)
			if alt {
				return []byte{0x1b, b}
			}
			return []byte{b}
		case c >= 'A' && c <= 'Z':
			b := byte(c - 'A' + 1)
			if alt {
				return []byte{0x1b, b}
			}
			return []byte{b}
		case c == ' ' || c == '@' || c == '2':
			if alt {
				return []byte{0x1b, 0x00}
			}
			return []byte{0x00}
		case c == '[':
			return []byte{0x1b}
		case c == '\\':
			return []byte{0x1c}
		case c == ']':
			return []byte{0x1d}
		case c == '^' || c == '6':
			return []byte{0x1e}
		case c == '_' || c == '/' || c == '-':
			return []byte{0x1f}
		}
	}

	if k.Text != "" {
		if alt {
			return append([]byte{0x1b}, k.Text...)
		}
		return []byte(k.Text)
	}
	if k.Key == KeySpace {
		if alt {
			return []byte("\x1b ")
		}
		return []byte(" ")
	}
	return nil
}

func (e *KeyEncoder) encodeKitty(k KeyEvent) []byte {
	reportEvents := e.kittyFlags&2 != 0
	reportAllKeys := e.kittyFlags&8 != 0
	if k.Action == KeyRelease && !reportEvents {
		return nil
	}

	xtermMod := 1
	if k.Mods&ModShift != 0 {
		xtermMod += 1
	}
	if k.Mods&ModAlt != 0 {
		xtermMod += 2
	}
	if k.Mods&ModCtrl != 0 {
		xtermMod += 4
	}
	if k.Mods&ModSuper != 0 {
		xtermMod += 8
	}

	evNum := 1
	switch k.Action {
	case KeyRepeat:
		evNum = 2
	case KeyRelease:
		evNum = 3
	}

	formatCSIu := func(code int, suffix byte) []byte {
		if xtermMod == 1 && (!reportEvents || evNum == 1) {
			if suffix == 'u' {
				return fmt.Appendf(nil, "\x1b[%du", code)
			}
			if code == 1 {
				return []byte{0x1b, '[', suffix}
			}
			return fmt.Appendf(nil, "\x1b[%d%c", code, suffix)
		}
		if reportEvents && evNum != 1 {
			return fmt.Appendf(nil, "\x1b[%d;%d:%d%c", code, xtermMod, evNum, suffix)
		}
		return fmt.Appendf(nil, "\x1b[%d;%d%c", code, xtermMod, suffix)
	}

	switch k.Key {
	case KeyEscape:
		return formatCSIu(27, 'u')
	case KeyEnter:
		if !reportAllKeys && xtermMod == 1 && evNum == 1 {
			return []byte("\r")
		}
		return formatCSIu(13, 'u')
	case KeyTab:
		if !reportAllKeys && xtermMod == 1 && evNum == 1 {
			return []byte("\t")
		}
		return formatCSIu(9, 'u')
	case KeyBackspace:
		if !reportAllKeys && xtermMod == 1 && evNum == 1 {
			return []byte{0x7f}
		}
		return formatCSIu(127, 'u')
	case KeyArrowUp:
		return formatCSIu(1, 'A')
	case KeyArrowDown:
		return formatCSIu(1, 'B')
	case KeyArrowRight:
		return formatCSIu(1, 'C')
	case KeyArrowLeft:
		return formatCSIu(1, 'D')
	case KeyHome:
		return formatCSIu(1, 'H')
	case KeyEnd:
		return formatCSIu(1, 'F')
	case KeyInsert:
		return formatCSIu(2, '~')
	case KeyDelete:
		return formatCSIu(3, '~')
	case KeyPageUp:
		return formatCSIu(5, '~')
	case KeyPageDown:
		return formatCSIu(6, '~')
	}
	if k.Key >= KeyF1 && k.Key <= KeyF12 {
		fn := int(k.Key - KeyF1 + 1)
		switch fn {
		case 1:
			return formatCSIu(1, 'P')
		case 2:
			return formatCSIu(1, 'Q')
		case 3:
			return formatCSIu(1, 'R')
		case 4:
			return formatCSIu(1, 'S')
		default:
			fCodes := [...]int{0, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 23, 24}
			return formatCSIu(fCodes[fn], '~')
		}
	}

	cp := k.Unshifted
	if cp == 0 && k.Text != "" {
		for _, r := range k.Text {
			cp = r
			break
		}
	}
	if cp == 0 && k.Key == KeySpace {
		cp = ' '
	}
	unconsumed := k.Mods &^ k.Consumed
	if !reportAllKeys && unconsumed == 0 && evNum == 1 && k.Text != "" {
		return []byte(k.Text)
	}
	if cp != 0 {
		return formatCSIu(int(cp), 'u')
	}
	return nil
}

// MouseAction describes pointer press, release, or motion events.
type MouseAction int32

const (
	MousePress MouseAction = iota
	MouseRelease
	MouseMotion
)

// Standard X10/SGR mouse button codes.
const (
	ButtonNone   = 0
	ButtonLeft   = 1
	ButtonRight  = 2
	ButtonMiddle = 3
	WheelUp      = 4
	WheelDown    = 5
	WheelLeft    = 6
	WheelRight   = 7
)

// MouseEncoder encodes pointer events in SGR (?1006) or X10/Normal (?1000/?1002/?1003) format.
type MouseEncoder struct {
	modeX10    bool
	modeNormal bool
	modeBtn    bool
	modeAny    bool
	modeSGR    bool
	width      int
	height     int
	cellW      int
	cellH      int
	padLeft    int
	padTop     int
	pressed    bool
	lastCol    int
	lastRow    int
	hasLastPos bool
}

// NewMouseEncoder constructs a pure-Go MouseEncoder.
func NewMouseEncoder() (*MouseEncoder, error) {
	return &MouseEncoder{cellW: 8, cellH: 16}, nil
}

// Free releases encoder state (no-op in pure Go).
func (m *MouseEncoder) Free() {}

// Sync updates mouse tracking modes and pixel geometry from t.
func (m *MouseEncoder) Sync(t *Terminal, width, height, cellWidth, cellHeight, padLeft, padTop int, pressed bool) {
	if t == nil {
		return
	}
	m.modeX10 = t.Mode(ModeMouseX10)
	m.modeNormal = t.Mode(ModeMouseNormal)
	m.modeBtn = t.Mode(ModeMouseButtonEvent)
	m.modeAny = t.Mode(ModeMouseAnyEvent)
	m.modeSGR = t.Mode(ModeMouseSGR)
	m.width = max(1, width)
	m.height = max(1, height)
	m.cellW = max(1, cellWidth)
	m.cellH = max(1, cellHeight)
	m.padLeft = max(0, padLeft)
	m.padTop = max(0, padTop)
	m.pressed = pressed
}

// Encode encodes a mouse action at pixel (x, y) into SGR or X10 bytes, or nil if untracked.
func (m *MouseEncoder) Encode(action MouseAction, button int, mods Mods, x, y float32) []byte {
	if !m.modeX10 && !m.modeNormal && !m.modeBtn && !m.modeAny {
		return nil
	}
	switch action {
	case MouseRelease:
		if m.modeX10 && !m.modeNormal && !m.modeBtn && !m.modeAny {
			return nil
		}
	case MouseMotion:
		if !m.modeAny && !(m.modeBtn && m.pressed) {
			return nil
		}
	}

	cols := max(1, (m.width-m.padLeft)/m.cellW)
	rows := max(1, (m.height-m.padTop)/m.cellH)
	cx := int((x-float32(m.padLeft))/float32(m.cellW)) + 1
	cy := int((y-float32(m.padTop))/float32(m.cellH)) + 1
	cx = max(1, min(cols, cx))
	cy = max(1, min(rows, cy))

	if action == MouseMotion {
		if m.hasLastPos && m.lastCol == cx && m.lastRow == cy {
			return nil
		}
	}
	m.lastCol, m.lastRow, m.hasLastPos = cx, cy, true

	var cb int
	switch button {
	case ButtonLeft:
		cb = 0
	case ButtonMiddle:
		cb = 1
	case ButtonRight:
		cb = 2
	case WheelUp:
		if action == MouseRelease {
			return nil
		}
		cb = 64
	case WheelDown:
		if action == MouseRelease {
			return nil
		}
		cb = 65
	case WheelLeft:
		if action == MouseRelease {
			return nil
		}
		cb = 66
	case WheelRight:
		if action == MouseRelease {
			return nil
		}
		cb = 67
	default:
		cb = 3
	}

	if action == MouseMotion {
		cb += 32
	}
	if !m.modeX10 || m.modeNormal || m.modeBtn || m.modeAny {
		if mods&ModShift != 0 {
			cb += 4
		}
		if mods&ModAlt != 0 {
			cb += 8
		}
		if mods&ModCtrl != 0 {
			cb += 16
		}
	}

	if m.modeSGR {
		ch := byte('M')
		if action == MouseRelease {
			ch = 'm'
			if button == ButtonNone {
				cb &^= 3
			}
		}
		return fmt.Appendf(nil, "\x1b[<%d;%d;%d%c", cb, cx, cy, ch)
	}

	// Legacy X10 / Normal encoding (max coordinate 223)
	if cx > 223 || cy > 223 {
		return nil
	}
	if action == MouseRelease {
		cb = (cb &^ 3) | 3
	}
	return []byte{0x1b, '[', 'M', byte(32 + cb), byte(32 + cx), byte(32 + cy)}
}

// EncodeFocus returns DEC mode 1004 focus-in or focus-out escape sequences.
func EncodeFocus(gained bool) []byte {
	if gained {
		return []byte("\x1b[I")
	}
	return []byte("\x1b[O")
}

// EncodePaste formats clipboard text for terminal paste (bracketed when mode 2004 is enabled).
func EncodePaste(text string, bracketed bool) []byte {
	if text == "" {
		return nil
	}
	if bracketed {
		// Strip embedded bracketed-paste end markers so untrusted text cannot escape paste brackets
		safe := strings.ReplaceAll(text, "\x1b[201~", "")
		safe = strings.ReplaceAll(safe, "\x9b201~", "")
		out := make([]byte, 0, len(safe)+12)
		out = append(out, "\x1b[200~"...)
		out = append(out, safe...)
		out = append(out, "\x1b[201~"...)
		return out
	}
	// Unbracketed paste converts LF / CRLF to CR and strips dangerous C0 controls other than CR and TAB
	s := strings.ReplaceAll(text, "\r\n", "\r")
	s = strings.ReplaceAll(s, "\n", "\r")
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\r' || b == '\t' || b >= 0x20 && b != 0x7f {
			out = append(out, b)
		}
	}
	return out
}

// PasteIsSafe reports whether text contains no newlines or escape sequences that could execute immediately on paste.
func PasteIsSafe(text string) bool {
	return !strings.ContainsAny(text, "\n\r\x1b\x03\x04")
}

// maxImageSide bounds the maximum pixel width or height accepted for Kitty graphics images.
const maxImageSide = 10000

// ImageFormat describes the pixel layout of a decoded Kitty graphics image.
type ImageFormat int32

const (
	ImageRGB       ImageFormat = 0
	ImageRGBA      ImageFormat = 1
	ImageGrayAlpha ImageFormat = 3
	ImageGray      ImageFormat = 4
)

// Image holds a decoded Kitty graphics image and its mutation generation counter.
type Image struct {
	ID            uint32
	Width, Height int
	Format        ImageFormat
	Pixels        []byte
	Generation    uint64
}

// Placement describes a visible or virtual Kitty graphics placement on the active screen.
type Placement struct {
	ImageID, ID                                uint32
	Virtual                                    bool
	Col, Row                                   int
	Visible                                    bool
	XOffset, YOffset                           int
	Width, Height                              int
	Cols, Rows                                 int
	SrcX, SrcY, SrcW, SrcH                     int
	Z                                          int32
	ParamCols, ParamRows                       int
	ParamSrcX, ParamSrcY, ParamSrcW, ParamSrcH int
}

type storedImage struct {
	img Image
}

type storedPlacement struct {
	imageID, id                                uint32
	virtual                                    bool
	absRow                                     int // absolute row on main screen (scrollback + cy) or screen row on alt
	col                                        int
	xOff, yOff                                 int
	z                                          int32
	paramCols, paramRows                       int
	paramSrcX, paramSrcY, paramSrcW, paramSrcH int
}

type kittyChunkState struct {
	active bool
	params map[string]string
	b64Buf bytes.Buffer
}

// SetImageLimit configures the maximum byte budget for Kitty graphics images (0 disables and purges all images).
func (t *Terminal) SetImageLimit(limitBytes uint64) {
	t.imageLimit = limitBytes
	if limitBytes == 0 {
		t.clearImages()
		return
	}
	t.enforceImageBudget()
}

func (t *Terminal) clearImages() {
	clear(t.images)
	t.placements[0] = nil
	t.placements[1] = nil
	t.apcChunk = kittyChunkState{}
}

func (t *Terminal) totalImageBytes() uint64 {
	var sum uint64
	for _, si := range t.images {
		sum += uint64(len(si.img.Pixels))
	}
	return sum
}

func (t *Terminal) enforceImageBudget() {
	if t.imageLimit == 0 {
		t.clearImages()
		return
	}
	for len(t.images) > 0 && t.totalImageBytes() > t.imageLimit {
		var oldestID uint32
		var oldestGen uint64 = ^uint64(0)
		for id, si := range t.images {
			if si.img.Generation < oldestGen {
				oldestGen = si.img.Generation
				oldestID = id
			}
		}
		t.deleteImageByID(oldestID)
	}
}

func (t *Terminal) deleteImageByID(id uint32) {
	delete(t.images, id)
	for sIdx := range 2 {
		kept := t.placements[sIdx][:0]
		for _, pl := range t.placements[sIdx] {
			if pl.imageID != id {
				kept = append(kept, pl)
			}
		}
		t.placements[sIdx] = kept
	}
	t.fullDirty = true
}

func (t *Terminal) shiftPlacementsOnScroll(top, bottom, delta int) {
	if !t.inAlt {
		return // main screen placements use absolute row coordinates so scrollback push keeps them anchored automatically
	}
	kept := t.placements[1][:0]
	for _, pl := range t.placements[1] {
		if !pl.virtual && pl.absRow >= top && pl.absRow <= bottom {
			pl.absRow += delta
		}
		kept = append(kept, pl)
	}
	t.placements[1] = kept
}

// ImageGeneration returns the current generation number of image id, or 0 if absent.
func (t *Terminal) ImageGeneration(id uint32) uint64 {
	if si, ok := t.images[id]; ok {
		return si.img.Generation
	}
	return 0
}

// Image returns the decoded Kitty graphics image for id, if present.
func (t *Terminal) Image(id uint32) (Image, bool) {
	si, ok := t.images[id]
	if !ok {
		return Image{}, false
	}
	return si.img, true
}

// Placements invokes fn for every Kitty graphics placement on the active screen.
func (t *Terminal) Placements(fn func(Placement)) {
	sIdx := 0
	if t.inAlt {
		sIdx = 1
	}
	cw, ch := max(1, t.cellW), max(1, t.cellH)
	if t.effects.Size != nil {
		if _, _, ew, eh := t.effects.Size(); ew > 0 && eh > 0 {
			cw, ch = ew, eh
		}
	}
	topAbs := t.viewportTopAbs()

	for _, sp := range t.placements[sIdx] {
		si, ok := t.images[sp.imageID]
		if !ok {
			continue
		}
		img := si.img
		if sp.virtual {
			fn(Placement{
				ImageID:   sp.imageID,
				ID:        sp.id,
				Virtual:   true,
				Z:         sp.z,
				ParamCols: sp.paramCols,
				ParamRows: sp.paramRows,
			})
			continue
		}

		srcX := max(0, min(img.Width, sp.paramSrcX))
		srcY := max(0, min(img.Height, sp.paramSrcY))
		srcW := sp.paramSrcW
		if srcW <= 0 || srcX+srcW > img.Width {
			srcW = img.Width - srcX
		}
		srcH := sp.paramSrcH
		if srcH <= 0 || srcY+srcH > img.Height {
			srcH = img.Height - srcY
		}

		pixW := srcW
		pixH := srcH
		if sp.paramCols > 0 && sp.paramRows > 0 {
			pixW = sp.paramCols * cw
			pixH = sp.paramRows * ch
		} else if sp.paramCols > 0 && srcW > 0 {
			pixW = sp.paramCols * cw
			pixH = max(1, (srcH*pixW+srcW/2)/srcW)
		} else if sp.paramRows > 0 && srcH > 0 {
			pixH = sp.paramRows * ch
			pixW = max(1, (srcW*pixH+srcH/2)/srcH)
		}
		gridCols := max(1, (pixW+cw-1)/cw)
		gridRows := max(1, (pixH+ch-1)/ch)

		viewRow := sp.absRow
		if !t.inAlt {
			viewRow = sp.absRow - topAbs
		}
		visible := pixW > 0 && pixH > 0 && viewRow+gridRows > 0 && viewRow < t.rows && sp.col < t.cols

		fn(Placement{
			ImageID:   sp.imageID,
			ID:        sp.id,
			Virtual:   false,
			Col:       sp.col,
			Row:       viewRow,
			Visible:   visible,
			XOffset:   sp.xOff,
			YOffset:   sp.yOff,
			Width:     pixW,
			Height:    pixH,
			Cols:      gridCols,
			Rows:      gridRows,
			SrcX:      srcX,
			SrcY:      srcY,
			SrcW:      srcW,
			SrcH:      srcH,
			Z:         sp.z,
			ParamCols: sp.paramCols,
			ParamRows: sp.paramRows,
			ParamSrcX: sp.paramSrcX,
			ParamSrcY: sp.paramSrcY,
			ParamSrcW: sp.paramSrcW,
			ParamSrcH: sp.paramSrcH,
		})
	}
}

const maxKittyAPCParams = 32

func (t *Terminal) maxKittyAPCB64Bytes() int {
	if t.imageLimit <= 0 {
		return 0
	}
	// Base64 expands 3 raw bytes into 4 chars; cap at 64 MiB even if imageLimit is huge.
	limit64 := uint64(t.imageLimit)*4/3 + 4096
	const hardCap = 64 << 20
	if limit64 > hardCap {
		return hardCap
	}
	return int(limit64)
}

func (t *Terminal) dispatchAPC(payload []byte) {
	if len(payload) == 0 || payload[0] != 'G' {
		return
	}
	rest := payload[1:]
	hdr := rest
	var dataPart []byte
	if semi := bytes.IndexByte(rest, ';'); semi >= 0 {
		hdr = rest[:semi]
		dataPart = rest[semi+1:]
	}

	curParams := make(map[string]string, 8)
	for _, kv := range strings.Split(string(hdr), ",") {
		if len(curParams) >= maxKittyAPCParams {
			break
		}
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" && len(k) <= 16 && len(v) <= 256 {
			curParams[k] = v
		}
	}
	more := curParams["m"] == "1"
	maxB64 := t.maxKittyAPCB64Bytes()

	if t.apcChunk.active {
		if maxB64 <= 0 || len(dataPart) > maxB64-t.apcChunk.b64Buf.Len() {
			t.apcChunk = kittyChunkState{}
			return
		}
		for k, v := range curParams {
			if k != "m" && (len(t.apcChunk.params) < maxKittyAPCParams || t.apcChunk.params[k] != "") {
				t.apcChunk.params[k] = v
			}
		}
		t.apcChunk.b64Buf.Write(dataPart)
		if more {
			return
		}
		params := t.apcChunk.params
		fullB64 := t.apcChunk.b64Buf.String()
		t.apcChunk = kittyChunkState{}
		t.execKittyGraphics(params, fullB64)
		return
	}

	if more {
		if maxB64 <= 0 || len(dataPart) > maxB64 {
			t.apcChunk = kittyChunkState{}
			return
		}
		t.apcChunk.active = true
		t.apcChunk.params = curParams
		t.apcChunk.b64Buf.Reset()
		t.apcChunk.b64Buf.Write(dataPart)
		return
	}
	if maxB64 <= 0 && len(dataPart) > 0 && curParams["a"] != "d" && curParams["a"] != "q" {
		return
	}
	t.execKittyGraphics(curParams, string(dataPart))
}

func parseKittyInt(m map[string]string, key string, def int) int {
	v, ok := m[key]
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func (t *Terminal) execKittyGraphics(params map[string]string, b64Data string) {
	action := params["a"]
	if action == "" {
		action = "t"
	}
	quiet := parseKittyInt(params, "q", 0)
	imgID := uint32(max(0, parseKittyInt(params, "i", 0)))
	plID := uint32(max(0, parseKittyInt(params, "p", 0)))

	reply := func(ok bool, msg string) {
		if imgID == 0 {
			return
		}
		if quiet == 2 || (quiet == 1 && ok) {
			return
		}
		status := "OK"
		if !ok {
			status = msg
		}
		if plID != 0 {
			t.replyPTY(fmt.Appendf(nil, "\x1b_Gi=%d,p=%d;%s\x1b\\", imgID, plID, status))
		} else {
			t.replyPTY(fmt.Appendf(nil, "\x1b_Gi=%d;%s\x1b\\", imgID, status))
		}
	}

	switch action {
	case "d": // Delete images or placements
		what := params["d"]
		if what == "" {
			what = "a"
		}
		sIdx := 0
		if t.inAlt {
			sIdx = 1
		}
		switch what {
		case "i", "I":
			if imgID != 0 {
				if what == "I" {
					t.deleteImageByID(imgID)
				} else {
					kept := t.placements[sIdx][:0]
					for _, pl := range t.placements[sIdx] {
						if pl.imageID != imgID || (plID != 0 && pl.id != plID) {
							kept = append(kept, pl)
						}
					}
					t.placements[sIdx] = kept
				}
			}
		default:
			t.placements[sIdx] = nil
			if what == "A" {
				clear(t.images)
			}
		}
		t.fullDirty = true
		return

	case "t", "T": // Transmit (and optionally display when 'T')
		if t.imageLimit == 0 {
			reply(false, "ENOSPC")
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64Data)
		if err != nil {
			reply(false, "EINVAL")
			return
		}
		if params["o"] == "z" {
			zr, zErr := zlib.NewReader(bytes.NewReader(raw))
			if zErr != nil {
				reply(false, "EINVAL")
				return
			}
			decomp, rErr := io.ReadAll(io.LimitReader(zr, int64(min(t.imageLimit, 256<<20))+1))
			_ = zr.Close()
			if rErr != nil || uint64(len(decomp)) > t.imageLimit {
				reply(false, "ENOSPC")
				return
			}
			raw = decomp
		}

		format := parseKittyInt(params, "f", 32)
		var width, height int
		var imgFmt ImageFormat
		var pixels []byte

		switch format {
		case 100: // PNG
			cfg, cErr := png.DecodeConfig(bytes.NewReader(raw))
			if cErr != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageSide || cfg.Height > maxImageSide {
				reply(false, "EINVAL")
				return
			}
			needBytes := uint64(cfg.Width) * uint64(cfg.Height) * 4
			if needBytes > t.imageLimit {
				reply(false, "ENOSPC")
				return
			}
			decoded, dErr := png.Decode(bytes.NewReader(raw))
			if dErr != nil {
				reply(false, "EINVAL")
				return
			}
			b := decoded.Bounds()
			dst := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
			draw.Draw(dst, dst.Bounds(), decoded, b.Min, draw.Src)
			width, height = b.Dx(), b.Dy()
			imgFmt = ImageRGBA
			pixels = dst.Pix
		case 24: // RGB
			width = parseKittyInt(params, "s", 0)
			height = parseKittyInt(params, "v", 0)
			if width <= 0 || height <= 0 || width > maxImageSide || height > maxImageSide || len(raw) < width*height*3 {
				reply(false, "EINVAL")
				return
			}
			imgFmt = ImageRGB
			pixels = raw[:width*height*3]
		default: // 32-bit RGBA
			width = parseKittyInt(params, "s", 0)
			height = parseKittyInt(params, "v", 0)
			if width <= 0 || height <= 0 || width > maxImageSide || height > maxImageSide || len(raw) < width*height*4 {
				reply(false, "EINVAL")
				return
			}
			imgFmt = ImageRGBA
			pixels = raw[:width*height*4]
		}

		if uint64(len(pixels)) > t.imageLimit {
			reply(false, "ENOSPC")
			return
		}
		if imgID == 0 {
			t.nextPlID++
			imgID = 0x80000000 | t.nextPlID
		}
		t.activityCount++
		gen := t.activityCount
		if prev, ok := t.images[imgID]; ok && gen <= prev.img.Generation {
			gen = prev.img.Generation + 1
		}
		t.images[imgID] = &storedImage{
			img: Image{
				ID:         imgID,
				Width:      width,
				Height:     height,
				Format:     imgFmt,
				Pixels:     pixels,
				Generation: gen,
			},
		}
		t.enforceImageBudget()
		if action == "T" {
			t.placeKittyImage(imgID, plID, params)
		}
		reply(true, "OK")
		t.fullDirty = true

	case "p": // Place previously transmitted image
		if _, ok := t.images[imgID]; !ok {
			reply(false, "ENOENT")
			return
		}
		t.placeKittyImage(imgID, plID, params)
		reply(true, "OK")
		t.fullDirty = true
	}
}

func (t *Terminal) placeKittyImage(imgID, plID uint32, params map[string]string) {
	if plID == 0 {
		t.nextPlID++
		plID = t.nextPlID
	}
	virtual := parseKittyInt(params, "U", 0) == 1
	absRow := t.cy
	if !t.inAlt {
		absRow = len(t.scrollback) + t.cy
	}
	sp := storedPlacement{
		imageID:   imgID,
		id:        plID,
		virtual:   virtual,
		absRow:    absRow,
		col:       t.cx,
		xOff:      parseKittyInt(params, "X", 0),
		yOff:      parseKittyInt(params, "Y", 0),
		z:         int32(parseKittyInt(params, "z", 0)),
		paramCols: parseKittyInt(params, "c", 0),
		paramRows: parseKittyInt(params, "r", 0),
		paramSrcX: parseKittyInt(params, "x", 0),
		paramSrcY: parseKittyInt(params, "y", 0),
		paramSrcW: parseKittyInt(params, "w", 0),
		paramSrcH: parseKittyInt(params, "h", 0),
	}

	sIdx := 0
	if t.inAlt {
		sIdx = 1
	}
	replaced := false
	for i := range t.placements[sIdx] {
		if t.placements[sIdx][i].imageID == imgID && t.placements[sIdx][i].id == plID {
			t.placements[sIdx][i] = sp
			replaced = true
			break
		}
	}
	if !replaced {
		t.placements[sIdx] = append(t.placements[sIdx], sp)
	}

	// Move cursor below non-virtual placement unless C=1 (do not move cursor)
	if !virtual && parseKittyInt(params, "C", 0) != 1 {
		if si, ok := t.images[imgID]; ok {
			cw, ch := max(1, t.cellW), max(1, t.cellH)
			if t.effects.Size != nil {
				if _, _, ew, eh := t.effects.Size(); ew > 0 && eh > 0 {
					cw, ch = ew, eh
				}
			}
			gCols := sp.paramCols
			if gCols <= 0 {
				gCols = max(1, (si.img.Width+cw-1)/cw)
			}
			gRows := sp.paramRows
			if gRows <= 0 {
				gRows = max(1, (si.img.Height+ch-1)/ch)
			}
			for range max(0, gRows-1) {
				t.lineFeed(false)
			}
			t.cx = min(t.cols-1, sp.col+gCols)
		}
	}
}
