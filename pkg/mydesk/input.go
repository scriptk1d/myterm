// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file input.go
 * @brief Cross-platform Zero-CGO OS mouse, keyboard, special-combo, and clipboard injection abstractions
 *        and X11 keysym-to-virtual-key translation tables for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"strings"
	"sync"

	"myterm/pkg/remotedesk"
)

// PointerEvent represents an absolute desktop pointer position and button bitmask.
type PointerEvent struct {
	X          int
	Y          int
	ButtonMask uint8
}

// KeyEvent represents a keyboard press or release event identified by X11 keysym and optional scancode.
type KeyEvent struct {
	Keysym   uint32
	Scancode uint16
	Down     bool
}

// InputInjector injects mouse, keyboard, special key combinations, and clipboard text into the Host OS.
type InputInjector interface {
	MoveAndButton(x, y int, buttonMask uint8) error
	Key(keysym uint32, scancode uint16, down bool) error
	SpecialCombo(combo string) error
	SetClipboard(text string) error
	GetClipboard() (string, error)
	Close() error
}

// OriginAwareInjector is optionally implemented by OS input injectors that offset pointer coordinates
// by the virtual-desktop origin of the currently captured physical monitor.
type OriginAwareInjector interface {
	SetCaptureOrigin(originX, originY int)
}

// CaptureGeometryAwareInjector is optionally implemented by OS input injectors that must map
// physical-pixel framebuffer coordinates `[0..frameW-1, 0..frameH-1]` into global logical display
// coordinates `[originX..originX+logicalW, originY..originY+logicalH]` (e.g. macOS Retina HiDPI).
type CaptureGeometryAwareInjector interface {
	SetCaptureGeometry(originX, originY, logicalW, logicalH, frameW, frameH int)
}

// MapCapturePixelToLogicalPoint converts a physical framebuffer pixel `(x, y)` inside `[0..frameW-1, 0..frameH-1]`
// into a floating-point global logical coordinate inside `[originX..originX+logicalW, originY..originY+logicalH]`.
// When logical/frame sizes are unset or identical (1x display), it returns `(originX + x, originY + y)`.
func MapCapturePixelToLogicalPoint(x, y, originX, originY, logicalW, logicalH, frameW, frameH int) (float64, float64) {
	if logicalW > 0 && logicalH > 0 && frameW > 0 && frameH > 0 && (logicalW != frameW || logicalH != frameH) {
		cx := max(0, min(frameW-1, x))
		cy := max(0, min(frameH-1, y))
		lx := float64(originX) + (float64(cx)+0.5)*float64(logicalW)/float64(frameW)
		ly := float64(originY) + (float64(cy)+0.5)*float64(logicalH)/float64(frameH)
		return lx, ly
	}
	return float64(originX + x), float64(originY + y)
}

// UIPIAwareInjector is optionally implemented by Windows OS input injectors to report when Win32 `SendInput`
// was rejected by User Interface Privilege Isolation (e.g. foreground `Taskmgr.exe` or elevated admin window).
type UIPIAwareInjector interface {
	WasBlockedByUIPI() bool
}

// MemoryInputRecorder is an in-memory InputInjector used by headless automated tests and dry-run sandboxes.
type MemoryInputRecorder struct {
	mu        sync.Mutex
	OriginX   int
	OriginY   int
	Pointers  []PointerEvent
	Keys      []KeyEvent
	Combos    []string
	Clipboard string
}

// NewMemoryInputRecorder returns a thread-safe in-memory InputInjector.
func NewMemoryInputRecorder() *MemoryInputRecorder {
	return &MemoryInputRecorder{}
}

// MoveAndButton records a pointer movement/button update.
func (r *MemoryInputRecorder) MoveAndButton(x, y int, buttonMask uint8) error {
	r.mu.Lock()
	r.Pointers = append(r.Pointers, PointerEvent{X: x, Y: y, ButtonMask: buttonMask})
	r.mu.Unlock()
	return nil
}

// Key records a key press or release event.
func (r *MemoryInputRecorder) Key(keysym uint32, scancode uint16, down bool) error {
	r.mu.Lock()
	r.Keys = append(r.Keys, KeyEvent{Keysym: keysym, Scancode: scancode, Down: down})
	r.mu.Unlock()
	return nil
}

// SpecialCombo records a special key chord name and synthesizes the matching keysym sequence.
func (r *MemoryInputRecorder) SpecialCombo(combo string) error {
	r.mu.Lock()
	r.Combos = append(r.Combos, combo)
	r.mu.Unlock()
	return expandSpecialCombo(r, combo)
}

// SetClipboard stores clipboard text in memory.
func (r *MemoryInputRecorder) SetClipboard(text string) error {
	r.mu.Lock()
	r.Clipboard = text
	r.mu.Unlock()
	return nil
}

// GetClipboard returns the current in-memory clipboard text.
func (r *MemoryInputRecorder) GetClipboard() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Clipboard, nil
}

// SetCaptureOrigin records the active display virtual-desktop offset.
func (r *MemoryInputRecorder) SetCaptureOrigin(originX, originY int) {
	r.mu.Lock()
	r.OriginX = originX
	r.OriginY = originY
	r.mu.Unlock()
}

// CaptureOrigin returns the recorded display virtual-desktop offset.
func (r *MemoryInputRecorder) CaptureOrigin() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.OriginX, r.OriginY
}

// Close is a no-op for MemoryInputRecorder.
func (r *MemoryInputRecorder) Close() error { return nil }

// Snapshot returns copies of all recorded input events for race-safe assertions.
func (r *MemoryInputRecorder) Snapshot() (ptrs []PointerEvent, keys []KeyEvent, combos []string, clip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ptrs = append([]PointerEvent(nil), r.Pointers...)
	keys = append([]KeyEvent(nil), r.Keys...)
	combos = append([]string(nil), r.Combos...)
	clip = r.Clipboard
	return
}

func expandSpecialCombo(inj InputInjector, combo string) error {
	pressSeq := func(syms ...uint32) error {
		for _, s := range syms {
			if err := inj.Key(s, 0, true); err != nil {
				return err
			}
		}
		for i := len(syms) - 1; i >= 0; i-- {
			_ = inj.Key(syms[i], 0, false)
		}
		return nil
	}
	norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(combo)), "-", "+")
	switch norm {
	case "ctrl+alt+del", "ctrl+alt+delete":
		return pressSeq(remotedesk.KeysymControlL, remotedesk.KeysymAltL, remotedesk.KeysymDelete)
	case "alt+tab":
		return pressSeq(remotedesk.KeysymAltL, remotedesk.KeysymTab)
	case "alt+f4":
		return pressSeq(remotedesk.KeysymAltL, remotedesk.KeysymF4)
	case "meta", "win", "super":
		return pressSeq(remotedesk.KeysymSuperL)
	case "ctrl+shift+esc", "ctrl+shift+escape":
		return pressSeq(remotedesk.KeysymControlL, remotedesk.KeysymShiftL, remotedesk.KeysymEscape)
	case "win+d", "super+d":
		return pressSeq(remotedesk.KeysymSuperL, 'd')
	case "win+r", "super+r":
		return pressSeq(remotedesk.KeysymSuperL, 'r')
	case "win+e", "super+e":
		return pressSeq(remotedesk.KeysymSuperL, 'e')
	case "cmd+tab", "super+tab":
		return pressSeq(remotedesk.KeysymSuperL, remotedesk.KeysymTab)
	case "cmd+space", "super+space":
		return pressSeq(remotedesk.KeysymSuperL, ' ')
	case "cmd+opt+esc", "cmd+alt+esc":
		return pressSeq(remotedesk.KeysymSuperL, remotedesk.KeysymAltL, remotedesk.KeysymEscape)
	case "release+modifiers", "release_modifiers":
		ReleaseAllModifierKeys(inj)
		return nil
	default:
		return nil
	}
}

// KeysymToWinVK translates an X11 keysym into a Windows Virtual-Key code (`VK_*`) and whether Shift is implied.
func KeysymToWinVK(keysym uint32) (vk uint16, needShift bool) {
	switch keysym {
	case remotedesk.KeysymBackSpace:
		return 0x08, false
	case remotedesk.KeysymTab:
		return 0x09, false
	case remotedesk.KeysymReturn:
		return 0x0D, false
	case remotedesk.KeysymEscape:
		return 0x1B, false
	case remotedesk.KeysymShiftL:
		return 0xA0, false
	case 0xffe2:
		return 0xA1, false
	case remotedesk.KeysymControlL:
		return 0xA2, false
	case 0xffe4:
		return 0xA3, false
	case remotedesk.KeysymAltL:
		return 0xA4, false
	case 0xffea:
		return 0xA5, false
	case remotedesk.KeysymSuperL:
		return 0x5B, false
	case 0xffec:
		return 0x5C, false
	case remotedesk.KeysymInsert:
		return 0x2D, false
	case remotedesk.KeysymDelete:
		return 0x2E, false
	case remotedesk.KeysymHome:
		return 0x24, false
	case remotedesk.KeysymEnd:
		return 0x23, false
	case remotedesk.KeysymPageUp:
		return 0x21, false
	case remotedesk.KeysymPageDown:
		return 0x22, false
	case remotedesk.KeysymLeft:
		return 0x25, false
	case remotedesk.KeysymUp:
		return 0x26, false
	case remotedesk.KeysymRight:
		return 0x27, false
	case remotedesk.KeysymDown:
		return 0x28, false
	case ' ':
		return 0x20, false
	}
	if keysym >= remotedesk.KeysymF1 && keysym <= remotedesk.KeysymF12 {
		return uint16(0x70 + (keysym - remotedesk.KeysymF1)), false
	}
	if keysym >= 'a' && keysym <= 'z' {
		return uint16('A' + (keysym - 'a')), false
	}
	if keysym >= 'A' && keysym <= 'Z' {
		return uint16(keysym), true
	}
	if keysym >= '0' && keysym <= '9' {
		return uint16(keysym), false
	}
	switch keysym {
	case '-':
		return 0xBD, false
	case '_':
		return 0xBD, true
	case '=':
		return 0xBB, false
	case '+':
		return 0xBB, true
	case '[':
		return 0xDB, false
	case '{':
		return 0xDB, true
	case ']':
		return 0xDD, false
	case '}':
		return 0xDD, true
	case '\\':
		return 0xDC, false
	case '|':
		return 0xDC, true
	case ';':
		return 0xBA, false
	case ':':
		return 0xBA, true
	case '\'':
		return 0xDE, false
	case '"':
		return 0xDE, true
	case ',':
		return 0xBC, false
	case '<':
		return 0xBC, true
	case '.':
		return 0xBE, false
	case '>':
		return 0xBE, true
	case '/':
		return 0xBF, false
	case '?':
		return 0xBF, true
	case '`':
		return 0xC0, false
	case '~':
		return 0xC0, true
	case '!':
		return '1', true
	case '@':
		return '2', true
	case '#':
		return '3', true
	case '$':
		return '4', true
	case '%':
		return '5', true
	case '^':
		return '6', true
	case '&':
		return '7', true
	case '*':
		return '8', true
	case '(':
		return '9', true
	case ')':
		return '0', true
	}
	return 0, false
}

// KeysymToMacKeyCode translates an X11 keysym into an Apple macOS Quartz `CGKeyCode`.
func KeysymToMacKeyCode(keysym uint32) (code int, ok bool) {
	c := keysym
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	switch c {
	case 'a':
		return 0, true
	case 's':
		return 1, true
	case 'd':
		return 2, true
	case 'f':
		return 3, true
	case 'h':
		return 4, true
	case 'g':
		return 5, true
	case 'z':
		return 6, true
	case 'x':
		return 7, true
	case 'c':
		return 8, true
	case 'v':
		return 9, true
	case 'b':
		return 11, true
	case 'q':
		return 12, true
	case 'w':
		return 13, true
	case 'e':
		return 14, true
	case 'r':
		return 15, true
	case 'y':
		return 16, true
	case 't':
		return 17, true
	case '1', '!':
		return 18, true
	case '2', '@':
		return 19, true
	case '3', '#':
		return 20, true
	case '4', '$':
		return 21, true
	case '6', '^':
		return 22, true
	case '5', '%':
		return 23, true
	case '=', '+':
		return 24, true
	case '9', '(':
		return 25, true
	case '7', '&':
		return 26, true
	case '-', '_':
		return 27, true
	case '8', '*':
		return 28, true
	case '0', ')':
		return 29, true
	case ']', '}':
		return 30, true
	case 'o':
		return 31, true
	case 'u':
		return 32, true
	case '[', '{':
		return 33, true
	case 'i':
		return 34, true
	case 'p':
		return 35, true
	case remotedesk.KeysymReturn:
		return 36, true
	case 'l':
		return 37, true
	case 'j':
		return 38, true
	case '\'', '"':
		return 39, true
	case 'k':
		return 40, true
	case ';', ':':
		return 41, true
	case '\\', '|':
		return 42, true
	case ',', '<':
		return 43, true
	case '/', '?':
		return 44, true
	case 'n':
		return 45, true
	case 'm':
		return 46, true
	case '.', '>':
		return 47, true
	case remotedesk.KeysymTab:
		return 48, true
	case ' ':
		return 49, true
	case '`', '~':
		return 50, true
	case remotedesk.KeysymBackSpace:
		return 51, true
	case remotedesk.KeysymEscape:
		return 53, true
	case remotedesk.KeysymSuperL:
		return 55, true
	case 0xffec: // Super_R (Right Command)
		return 54, true
	case remotedesk.KeysymShiftL:
		return 56, true
	case 0xffe2: // Shift_R
		return 60, true
	case 0xffe5: // Caps_Lock
		return 57, true
	case remotedesk.KeysymAltL:
		return 58, true
	case 0xffea: // Alt_R (Right Option)
		return 61, true
	case remotedesk.KeysymControlL:
		return 59, true
	case 0xffe4: // Control_R
		return 62, true
	case remotedesk.KeysymF1:
		return 122, true
	case remotedesk.KeysymF2:
		return 120, true
	case remotedesk.KeysymF3:
		return 99, true
	case remotedesk.KeysymF4:
		return 118, true
	case remotedesk.KeysymF5:
		return 96, true
	case remotedesk.KeysymF6:
		return 97, true
	case remotedesk.KeysymF7:
		return 98, true
	case remotedesk.KeysymF8:
		return 100, true
	case remotedesk.KeysymF9:
		return 101, true
	case remotedesk.KeysymF10:
		return 109, true
	case remotedesk.KeysymF11:
		return 103, true
	case remotedesk.KeysymF12:
		return 111, true
	case remotedesk.KeysymDelete:
		return 117, true
	case remotedesk.KeysymHome:
		return 115, true
	case remotedesk.KeysymEnd:
		return 119, true
	case remotedesk.KeysymPageUp:
		return 116, true
	case remotedesk.KeysymPageDown:
		return 121, true
	case remotedesk.KeysymLeft:
		return 123, true
	case remotedesk.KeysymRight:
		return 124, true
	case remotedesk.KeysymDown:
		return 125, true
	case remotedesk.KeysymUp:
		return 126, true
	}
	return 0, false
}

// KeysymImpliesMacShift reports whether an X11 keysym represents an uppercase ASCII letter or shifted US ANSI symbol.
func KeysymImpliesMacShift(keysym uint32) bool {
	if keysym >= 'A' && keysym <= 'Z' {
		return true
	}
	switch keysym {
	case '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', '{', '}', '|', ':', '"', '<', '>', '?', '~':
		return true
	default:
		return false
	}
}
