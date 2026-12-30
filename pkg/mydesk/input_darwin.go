// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file input_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) in-process macOS Quartz `CoreGraphics.framework` + `CoreFoundation.framework`
 *        HID input injector via `ebitengine/purego` (replacing the legacy `/usr/bin/osascript` JXA child worker),
 *        with Retina HiDPI backing-pixel to logical-point mapping, isolated `CGEventSourceRef`, tracked
 *        modifier `CGEventFlags`, multi-click `kCGMouseEventClickState` (double/triple-click), non-variadic
 *        `CGEventCreateScrollWheelEvent2`, and UTF-16 `CGEventKeyboardSetUnicodeString` fallback.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/ebitengine/purego"

	"myterm/pkg/remotedesk"
)

const (
	// CGEventType constants (CoreGraphics/CGEventTypes.h)
	kCGEventLeftMouseDown      uint32 = 1
	kCGEventLeftMouseUp        uint32 = 2
	kCGEventRightMouseDown     uint32 = 3
	kCGEventRightMouseUp       uint32 = 4
	kCGEventMouseMoved         uint32 = 5
	kCGEventLeftMouseDragged   uint32 = 6
	kCGEventRightMouseDragged  uint32 = 7
	kCGEventKeyDown            uint32 = 10
	kCGEventKeyUp              uint32 = 11
	kCGEventFlagsChanged       uint32 = 12
	kCGEventOtherMouseDown     uint32 = 25
	kCGEventOtherMouseUp       uint32 = 26
	kCGEventOtherMouseDragged  uint32 = 27

	// CGMouseButton constants
	kCGMouseButtonLeft   uint32 = 0
	kCGMouseButtonRight  uint32 = 1
	kCGMouseButtonCenter uint32 = 2

	// CGEventField constants
	kCGMouseEventClickState   uint32 = 1
	kCGMouseEventButtonNumber uint32 = 3
	kCGMouseEventDeltaX       uint32 = 4
	kCGMouseEventDeltaY       uint32 = 5

	// CGScrollEventUnit constants
	kCGScrollEventUnitLine uint32 = 1

	// CGEventTapLocation constants
	kCGHIDEventTap uint32 = 0

	// CGEventSourceStateID constants
	kCGEventSourceStatePrivate int32 = -1

	// CGEventFlags modifier bitmasks
	kCGEventFlagMaskAlphaShift uint64 = 0x00010000
	kCGEventFlagMaskShift      uint64 = 0x00020000
	kCGEventFlagMaskControl    uint64 = 0x00040000
	kCGEventFlagMaskAlternate  uint64 = 0x00080000
	kCGEventFlagMaskCommand    uint64 = 0x00100000
)

var (
	macHIDInitOnce sync.Once
	macHIDInitErr  error

	cgEventSourceCreate         func(stateID int32) uintptr
	cgEventCreateMouseEvent     func(source uintptr, mouseType uint32, x, y float64, mouseButton uint32) uintptr
	cgEventCreateScrollWheelEv2 func(source uintptr, units uint32, wheelCount uint32, wheel1, wheel2, wheel3 int32) uintptr
	cgEventCreateKeyboardEvent  func(source uintptr, virtualKey uint16, keyDown bool) uintptr
	cgEventKeyboardSetUnicode   func(event uintptr, stringLength uintptr, unicodeString *uint16)
	cgEventSetIntegerValueField func(event uintptr, field uint32, value int64)
	cgEventSetFlags             func(event uintptr, flags uint64)
	cgEventPost                 func(tap uint32, event uintptr)
	cgAssociateMouseCursor      func(connected int32) int32
	cgPreflightPostEventAccess  func() bool
	cgRequestPostEventAccess    func() bool
	hidCFRelease                func(cf uintptr)
)

func ensureMacHIDLoaded() error {
	macHIDInitOnce.Do(func() {
		cgLib, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			cgLib, err = purego.Dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
			if err != nil {
				macHIDInitErr = fmt.Errorf("mydesk darwin input: coregraphics dlopen failed: %w", err)
				return
			}
		}
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			macHIDInitErr = fmt.Errorf("mydesk darwin input: corefoundation dlopen failed: %w", err)
			return
		}

		defer func() {
			if r := recover(); r != nil {
				macHIDInitErr = fmt.Errorf("mydesk darwin input: symbol bind failed: %v", r)
			}
		}()

		// Note on ABI: Flattening `CGPoint { double x; double y; }` into `(x, y float64)` maps bit-for-bit
		// identically into `d0, d1` on Apple Silicon `darwin/arm64` (AAPCS64 HFA) and `xmm0, xmm1` on
		// Intel `darwin/amd64` (System V AMD64 ABI).
		purego.RegisterLibFunc(&cgEventSourceCreate, cgLib, "CGEventSourceCreate")
		purego.RegisterLibFunc(&cgEventCreateMouseEvent, cgLib, "CGEventCreateMouseEvent")
		purego.RegisterLibFunc(&cgEventCreateScrollWheelEv2, cgLib, "CGEventCreateScrollWheelEvent2")
		purego.RegisterLibFunc(&cgEventCreateKeyboardEvent, cgLib, "CGEventCreateKeyboardEvent")
		purego.RegisterLibFunc(&cgEventKeyboardSetUnicode, cgLib, "CGEventKeyboardSetUnicodeString")
		purego.RegisterLibFunc(&cgEventSetIntegerValueField, cgLib, "CGEventSetIntegerValueField")
		purego.RegisterLibFunc(&cgEventSetFlags, cgLib, "CGEventSetFlags")
		purego.RegisterLibFunc(&cgEventPost, cgLib, "CGEventPost")
		purego.RegisterLibFunc(&hidCFRelease, cfLib, "CFRelease")

		if addr, sErr := purego.Dlsym(cgLib, "CGAssociateMouseAndMouseCursorPosition"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgAssociateMouseCursor, addr)
		}
		if addr, sErr := purego.Dlsym(cgLib, "CGPreflightPostEventAccess"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgPreflightPostEventAccess, addr)
		}
		if addr, sErr := purego.Dlsym(cgLib, "CGRequestPostEventAccess"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgRequestPostEventAccess, addr)
		}
	})
	return macHIDInitErr
}

type darwinInputInjector struct {
	mu           sync.Mutex
	eventSrc     uintptr
	srcInitTried bool
	prevButtons  uint8
	modFlags     uint64
	originX      int
	originY      int
	logicalW     int
	logicalH     int
	frameW       int
	frameH       int
	hasLast      bool
	lastGX       float64
	lastGY       float64

	lastClickAt  time.Time
	lastClickX   float64
	lastClickY   float64
	lastClickBtn uint32
	clickCount   int64

	clipCache string
}

// NewOSInputInjector creates an in-process zero-CGO macOS Quartz CoreGraphics input injector.
func NewOSInputInjector(_ string) InputInjector {
	return &darwinInputInjector{}
}

// SetCaptureOrigin sets the global Quartz logical origin of the active captured display.
func (inj *darwinInputInjector) SetCaptureOrigin(originX, originY int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY {
		inj.originX = originX
		inj.originY = originY
		inj.hasLast = false
	}
	inj.mu.Unlock()
}

// SetCaptureGeometry configures the mapping from captured backing-pixel frame dimensions
// (`frameW x frameH`) onto global Quartz logical display coordinates (`originX, originY, logicalW, logicalH`).
func (inj *darwinInputInjector) SetCaptureGeometry(originX, originY, logicalW, logicalH, frameW, frameH int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY ||
		inj.logicalW != logicalW || inj.logicalH != logicalH ||
		inj.frameW != frameW || inj.frameH != frameH {
		inj.originX = originX
		inj.originY = originY
		inj.logicalW = logicalW
		inj.logicalH = logicalH
		inj.frameW = frameW
		inj.frameH = frameH
		inj.hasLast = false
	}
	inj.mu.Unlock()
}

func (inj *darwinInputInjector) Close() error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if inj.eventSrc != 0 && hidCFRelease != nil {
		hidCFRelease(inj.eventSrc)
		inj.eventSrc = 0
	}
	inj.srcInitTried = false
	return nil
}

func (inj *darwinInputInjector) ensureSourceLocked() error {
	if err := ensureMacHIDLoaded(); err != nil {
		return err
	}
	if !inj.srcInitTried {
		inj.srcInitTried = true
		if cgEventSourceCreate != nil {
			inj.eventSrc = cgEventSourceCreate(kCGEventSourceStatePrivate)
		}
		if cgAssociateMouseCursor != nil {
			_ = cgAssociateMouseCursor(1)
		}
	}
	return nil
}

func (inj *darwinInputInjector) nextClickCountLocked(btn uint32, gx, gy float64) int64 {
	now := time.Now()
	if inj.clickCount >= 1 &&
		inj.lastClickBtn == btn &&
		now.Sub(inj.lastClickAt) <= 450*time.Millisecond &&
		math.Hypot(gx-inj.lastClickX, gy-inj.lastClickY) <= 6.0 {
		inj.clickCount++
		if inj.clickCount > 3 {
			inj.clickCount = 1
		}
	} else {
		inj.clickCount = 1
	}
	inj.lastClickAt = now
	inj.lastClickX = gx
	inj.lastClickY = gy
	inj.lastClickBtn = btn
	return inj.clickCount
}

func (inj *darwinInputInjector) postMouseEventLocked(evType uint32, gx, gy float64, btn uint32, clickState int64, dx, dy int64) {
	ev := cgEventCreateMouseEvent(inj.eventSrc, evType, gx, gy, btn)
	if ev == 0 {
		return
	}
	if inj.modFlags != 0 {
		cgEventSetFlags(ev, inj.modFlags)
	}
	if clickState > 0 {
		cgEventSetIntegerValueField(ev, kCGMouseEventClickState, clickState)
	}
	if btn == kCGMouseButtonCenter {
		cgEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, int64(kCGMouseButtonCenter))
	}
	if dx != 0 {
		cgEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx)
	}
	if dy != 0 {
		cgEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy)
	}
	cgEventPost(kCGHIDEventTap, ev)
	hidCFRelease(ev)
}

func (inj *darwinInputInjector) MoveAndButton(x, y int, buttonMask uint8) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mydesk darwin pointer panic recovered: %v", r)
		}
	}()
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if err := inj.ensureSourceLocked(); err != nil {
		return err
	}

	gx, gy := MapCapturePixelToLogicalPoint(x, y, inj.originX, inj.originY, inj.logicalW, inj.logicalH, inj.frameW, inj.frameH)
	var dx, dy int64
	if inj.hasLast {
		dx = int64(math.Round(gx - inj.lastGX))
		dy = int64(math.Round(gy - inj.lastGY))
	}

	if !inj.hasLast || math.Abs(gx-inj.lastGX) > 0.01 || math.Abs(gy-inj.lastGY) > 0.01 {
		evType, btn := kCGEventMouseMoved, kCGMouseButtonLeft
		clickSt := int64(0)
		switch {
		case (buttonMask & remotedesk.ButtonLeft) != 0:
			evType, btn = kCGEventLeftMouseDragged, kCGMouseButtonLeft
			clickSt = max(1, inj.clickCount)
		case (buttonMask & remotedesk.ButtonRight) != 0:
			evType, btn = kCGEventRightMouseDragged, kCGMouseButtonRight
			clickSt = max(1, inj.clickCount)
		case (buttonMask & remotedesk.ButtonMiddle) != 0:
			evType, btn = kCGEventOtherMouseDragged, kCGMouseButtonCenter
			clickSt = max(1, inj.clickCount)
		}
		inj.postMouseEventLocked(evType, gx, gy, btn, clickSt, dx, dy)
		inj.lastGX, inj.lastGY = gx, gy
		inj.hasLast = true
	}

	if (buttonMask&remotedesk.ButtonLeft) != 0 && (inj.prevButtons&remotedesk.ButtonLeft) == 0 {
		cs := inj.nextClickCountLocked(kCGMouseButtonLeft, gx, gy)
		inj.postMouseEventLocked(kCGEventLeftMouseDown, gx, gy, kCGMouseButtonLeft, cs, 0, 0)
	} else if (buttonMask&remotedesk.ButtonLeft) == 0 && (inj.prevButtons&remotedesk.ButtonLeft) != 0 {
		inj.postMouseEventLocked(kCGEventLeftMouseUp, gx, gy, kCGMouseButtonLeft, max(1, inj.clickCount), 0, 0)
	}

	if (buttonMask&remotedesk.ButtonRight) != 0 && (inj.prevButtons&remotedesk.ButtonRight) == 0 {
		cs := inj.nextClickCountLocked(kCGMouseButtonRight, gx, gy)
		inj.postMouseEventLocked(kCGEventRightMouseDown, gx, gy, kCGMouseButtonRight, cs, 0, 0)
	} else if (buttonMask&remotedesk.ButtonRight) == 0 && (inj.prevButtons&remotedesk.ButtonRight) != 0 {
		inj.postMouseEventLocked(kCGEventRightMouseUp, gx, gy, kCGMouseButtonRight, max(1, inj.clickCount), 0, 0)
	}

	if (buttonMask&remotedesk.ButtonMiddle) != 0 && (inj.prevButtons&remotedesk.ButtonMiddle) == 0 {
		cs := inj.nextClickCountLocked(kCGMouseButtonCenter, gx, gy)
		inj.postMouseEventLocked(kCGEventOtherMouseDown, gx, gy, kCGMouseButtonCenter, cs, 0, 0)
	} else if (buttonMask&remotedesk.ButtonMiddle) == 0 && (inj.prevButtons&remotedesk.ButtonMiddle) != 0 {
		inj.postMouseEventLocked(kCGEventOtherMouseUp, gx, gy, kCGMouseButtonCenter, max(1, inj.clickCount), 0, 0)
	}

	if (buttonMask & remotedesk.ButtonWheelUp) != 0 {
		sev := cgEventCreateScrollWheelEv2(inj.eventSrc, kCGScrollEventUnitLine, 1, 3, 0, 0)
		if sev != 0 {
			if inj.modFlags != 0 {
				cgEventSetFlags(sev, inj.modFlags)
			}
			cgEventPost(kCGHIDEventTap, sev)
			hidCFRelease(sev)
		}
	} else if (buttonMask & remotedesk.ButtonWheelDown) != 0 {
		sev := cgEventCreateScrollWheelEv2(inj.eventSrc, kCGScrollEventUnitLine, 1, -3, 0, 0)
		if sev != 0 {
			if inj.modFlags != 0 {
				cgEventSetFlags(sev, inj.modFlags)
			}
			cgEventPost(kCGHIDEventTap, sev)
			hidCFRelease(sev)
		}
	}

	inj.prevButtons = buttonMask & (remotedesk.ButtonLeft | remotedesk.ButtonMiddle | remotedesk.ButtonRight)
	return nil
}

func macModifierFlagForKeyCode(kc uint16) (uint64, bool) {
	switch kc {
	case 56, 60: // Left / Right Shift
		return kCGEventFlagMaskShift, true
	case 59, 62: // Left / Right Control
		return kCGEventFlagMaskControl, true
	case 58, 61: // Left / Right Option (Alt)
		return kCGEventFlagMaskAlternate, true
	case 55, 54: // Left / Right Command (Super)
		return kCGEventFlagMaskCommand, true
	case 57: // Caps Lock
		return kCGEventFlagMaskAlphaShift, true
	default:
		return 0, false
	}
}

func keysymToUnicodeRune(keysym uint32) (rune, bool) {
	if keysym >= 0x01000100 && keysym <= 0x0110FFFF {
		return rune(keysym - 0x01000000), true
	}
	if keysym >= 0x0020 && keysym <= 0x00FF {
		return rune(keysym), true
	}
	return 0, false
}

func (inj *darwinInputInjector) Key(keysym uint32, _ uint16, down bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mydesk darwin key panic recovered: %v", r)
		}
	}()
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if err := inj.ensureSourceLocked(); err != nil {
		return err
	}

	kcInt, ok := KeysymToMacKeyCode(keysym)
	if !ok {
		// Direct Unicode fallback via `CGEventKeyboardSetUnicodeString` for non-US / CJK / symbol keysyms
		r, rOK := keysymToUnicodeRune(keysym)
		if !rOK {
			return nil
		}
		u16 := utf16.Encode([]rune{r})
		if len(u16) == 0 {
			return nil
		}
		kev := cgEventCreateKeyboardEvent(inj.eventSrc, 0, down)
		if kev == 0 {
			return nil
		}
		cgEventKeyboardSetUnicode(kev, uintptr(len(u16)), &u16[0])
		if inj.modFlags != 0 {
			cgEventSetFlags(kev, inj.modFlags)
		}
		cgEventPost(kCGHIDEventTap, kev)
		hidCFRelease(kev)
		return nil
	}

	kc := uint16(kcInt)
	if modBit, isMod := macModifierFlagForKeyCode(kc); isMod {
		if down {
			inj.modFlags |= modBit
		} else {
			inj.modFlags &^= modBit
		}
	}

	kev := cgEventCreateKeyboardEvent(inj.eventSrc, kc, down)
	if kev == 0 {
		return nil
	}
	effFlags := inj.modFlags
	if down && KeysymImpliesMacShift(keysym) && (effFlags&(kCGEventFlagMaskControl|kCGEventFlagMaskCommand)) == 0 {
		effFlags |= kCGEventFlagMaskShift
	}
	cgEventSetFlags(kev, effFlags)
	cgEventPost(kCGHIDEventTap, kev)
	hidCFRelease(kev)
	return nil
}

func (inj *darwinInputInjector) SpecialCombo(combo string) error {
	return expandSpecialCombo(inj, combo)
}

func (inj *darwinInputInjector) SetClipboard(text string) error {
	inj.mu.Lock()
	inj.clipCache = text
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("pbcopy"); err == nil {
		cmd := exec.CommandContext(ctx, p)
		cmd.Stdin = strings.NewReader(text)
		_ = cmd.Run()
	}
	return nil
}

func (inj *darwinInputInjector) GetClipboard() (string, error) {
	inj.mu.Lock()
	cached := inj.clipCache
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("pbpaste"); err == nil {
		if out, err := exec.CommandContext(ctx, p).Output(); err == nil {
			return string(out), nil
		}
	}
	return cached, nil
}
