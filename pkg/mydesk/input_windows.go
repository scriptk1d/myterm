//go:build windows

/**
 * @file input_windows.go
 * @brief Zero-CGO, Per-Monitor-V2 HiDPI-aware Windows Win32 `SendInput` (`MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_ABSOLUTE`,
 *        `KEYEVENTF_EXTENDEDKEY`, `MapVirtualKeyW`) and native UTF-16 `OpenClipboard` / `SetClipboardData` injector.
 * @ingroup mydesk
 */
package mydesk

import (
	"golang.org/x/sys/windows"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"myterm/pkg/remotedesk"
)

const (
	winInputMouse    uint32 = 0
	winInputKeyboard uint32 = 1

	winMouseMove        uint32 = 0x0001
	winMouseLeftDown    uint32 = 0x0002
	winMouseLeftUp      uint32 = 0x0004
	winMouseRightDown   uint32 = 0x0008
	winMouseRightUp     uint32 = 0x0010
	winMouseMiddleDown  uint32 = 0x0020
	winMouseMiddleUp    uint32 = 0x0040
	winMouseWheel       uint32 = 0x0800
	winMouseVirtualDesk uint32 = 0x4000
	winMouseAbsolute    uint32 = 0x8000

	winKeyExtendedKey uint32 = 0x0001
	winKeyKeyUp       uint32 = 0x0002

	winCFUnicodeText uintptr = 13
	winGMEMMoveable  uintptr = 0x0002

	winSMXVirtualScreen  uintptr = 76
	winSMYVirtualScreen  uintptr = 77
	winSMCXVirtualScreen uintptr = 78
	winSMCYVirtualScreen uintptr = 79
)

var (
	winInputDPIOnce sync.Once
	inpUser32DLL    = windows.NewLazySystemDLL("user32.dll")
	inpShcoreDLL    = windows.NewLazySystemDLL("shcore.dll")

	procInpSetProcessDpiCtx = inpUser32DLL.NewProc("SetProcessDpiAwarenessContext")
	procInpSetThreadDpiCtx  = inpUser32DLL.NewProc("SetThreadDpiAwarenessContext")
	procInpSetProcessDpi    = inpShcoreDLL.NewProc("SetProcessDpiAwareness")
	procInpSetDPIAware      = inpUser32DLL.NewProc("SetProcessDPIAware")
	procInpEnumDevicesW     = inpUser32DLL.NewProc("EnumDisplayDevicesW")
	procInpEnumSettingsW    = inpUser32DLL.NewProc("EnumDisplaySettingsW")
)

func init() {
	ensureWindowsInputDPIAwareness()
}

func ensureWindowsInputDPIAwareness() {
	winInputDPIOnce.Do(func() {
		if procInpSetProcessDpiCtx.Find() == nil {
			neg4 := ^uintptr(3)
			if r, _, _ := procInpSetProcessDpiCtx.Call(neg4); r != 0 {
				return
			}
		}
		if procInpSetProcessDpi.Find() == nil {
			if r, _, _ := procInpSetProcessDpi.Call(2); r == 0 {
				return
			}
		}
		if procInpSetDPIAware.Find() == nil {
			_, _, _ = procInpSetDPIAware.Call()
		}
	})
}

func enterWindowsInputPerMonitorV2Thread() func() {
	if procInpSetThreadDpiCtx.Find() != nil {
		return func() {}
	}
	neg4 := ^uintptr(3)
	prev, _, _ := procInpSetThreadDpiCtx.Call(neg4)
	if prev == 0 {
		return func() {}
	}
	return func() {
		_, _, _ = procInpSetThreadDpiCtx.Call(prev)
	}
}

// queryPhysicalVirtualDesktopBounds computes the union of all attached physical monitors via `EnumDisplaySettingsW`
// so `SendInput(MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK)` always maps 1:1 with `win_gdi_windows.go` capture pixels.
func queryPhysicalVirtualDesktopBounds() (vx, vy, vw, vh int, ok bool) {
	var minX, minY, maxX, maxY int
	found := false
	for devNum := uint32(0); devNum < 16; devNum++ {
		var dd winDispDeviceW
		dd.cb = uint32(unsafe.Sizeof(dd))
		r, _, _ := procInpEnumDevicesW.Call(0, uintptr(devNum), uintptr(unsafe.Pointer(&dd)), 0)
		if r == 0 {
			break
		}
		if dd.StateFlags&winDispAttachedToDesktop == 0 {
			continue
		}
		var dm winDispDevModeW
		dm.dmSize = uint16(unsafe.Sizeof(dm))
		r2, _, _ := procInpEnumSettingsW.Call(
			uintptr(unsafe.Pointer(&dd.DeviceName[0])),
			uintptr(winEnumCurrentMode),
			uintptr(unsafe.Pointer(&dm)),
		)
		if r2 == 0 || dm.dmPelsWidth == 0 || dm.dmPelsHeight == 0 {
			continue
		}
		x0 := int(dm.dmPositionX)
		y0 := int(dm.dmPositionY)
		x1 := x0 + int(dm.dmPelsWidth)
		y1 := y0 + int(dm.dmPelsHeight)
		if !found {
			minX, minY, maxX, maxY = x0, y0, x1, y1
			found = true
		} else {
			if x0 < minX {
				minX = x0
			}
			if y0 < minY {
				minY = y0
			}
			if x1 > maxX {
				maxX = x1
			}
			if y1 > maxY {
				maxY = y1
			}
		}
	}
	if !found || maxX <= minX || maxY <= minY {
		return 0, 0, 0, 0, false
	}
	return minX, minY, maxX - minX, maxY - minY, true
}

// winInputMouseStruct matches Win32 `INPUT` (40 bytes on amd64/arm64, 28 bytes on 386) with `MOUSEINPUT` union member.
type winInputMouseStruct struct {
	Type uint32
	mi   struct {
		dx          int32
		dy          int32
		mouseData   uint32
		dwFlags     uint32
		time        uint32
		dwExtraInfo uintptr
	}
}

// winInputKeybdStruct matches Win32 `INPUT` with `KEYBDINPUT` union member padded to `sizeof(MOUSEINPUT)`.
type winInputKeybdStruct struct {
	Type uint32
	ki   struct {
		wVk         uint16
		wScan       uint16
		dwFlags     uint32
		time        uint32
		dwExtraInfo uintptr
		pad         [8]byte
	}
}

type windowsInputInjector struct {
	mu          sync.Mutex
	user32      *windows.LazyDLL
	kernel32    *windows.LazyDLL
	sendInput   *windows.LazyProc
	setCursor   *windows.LazyProc
	getMetrics  *windows.LazyProc
	mapVK       *windows.LazyProc
	openClip    *windows.LazyProc
	closeClip   *windows.LazyProc
	emptyClip   *windows.LazyProc
	setClipData *windows.LazyProc
	getClipData *windows.LazyProc
	globalAlloc *windows.LazyProc
	globalSize  *windows.LazyProc
	globalLock  *windows.LazyProc
	globalUnlk  *windows.LazyProc
	globalFree  *windows.LazyProc
	moveMemory  *windows.LazyProc

	originX     int
	originY     int
	prevButtons uint8
	shiftDown   bool
	clipCache   string
	uipiBlocked atomic.Bool
}

// NewOSInputInjector creates a zero-CGO Win32 `SendInput` + native UTF-16 clipboard injector.
func NewOSInputInjector(_ string) InputInjector {
	ensureWindowsInputDPIAwareness()
	u32 := windows.NewLazySystemDLL("user32.dll")
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	return &windowsInputInjector{
		user32:      u32,
		kernel32:    k32,
		sendInput:   u32.NewProc("SendInput"),
		setCursor:   u32.NewProc("SetCursorPos"),
		getMetrics:  u32.NewProc("GetSystemMetrics"),
		mapVK:       u32.NewProc("MapVirtualKeyW"),
		openClip:    u32.NewProc("OpenClipboard"),
		closeClip:   u32.NewProc("CloseClipboard"),
		emptyClip:   u32.NewProc("EmptyClipboard"),
		setClipData: u32.NewProc("SetClipboardData"),
		getClipData: u32.NewProc("GetClipboardData"),
		globalAlloc: k32.NewProc("GlobalAlloc"),
		globalSize:  k32.NewProc("GlobalSize"),
		globalLock:  k32.NewProc("GlobalLock"),
		globalUnlk:  k32.NewProc("GlobalUnlock"),
		globalFree:  k32.NewProc("GlobalFree"),
		moveMemory:  k32.NewProc("RtlMoveMemory"),
	}
}

func (inj *windowsInputInjector) Close() error { return nil }

// SetCaptureOrigin updates the virtual-desktop top-left offset of the currently captured display.
func (inj *windowsInputInjector) SetCaptureOrigin(originX, originY int) {
	inj.mu.Lock()
	inj.originX = originX
	inj.originY = originY
	inj.mu.Unlock()
}

func (inj *windowsInputInjector) WasBlockedByUIPI() bool {
	return inj.uipiBlocked.Load()
}

func (inj *windowsInputInjector) recordSendInputResult(inserted uintptr) {
	if inserted == 0 {
		if blocked, _ := DetectForegroundUIPIBlock(); blocked {
			inj.uipiBlocked.Store(true)
			return
		}
	} else {
		inj.uipiBlocked.Store(false)
	}
}

func (inj *windowsInputInjector) emitMouseInput(dx, dy int32, mouseData uint32, flags uint32) {
	var rec winInputMouseStruct
	rec.Type = winInputMouse
	rec.mi.dx = dx
	rec.mi.dy = dy
	rec.mi.mouseData = mouseData
	rec.mi.dwFlags = flags
	r, _, _ := inj.sendInput.Call(1, uintptr(unsafe.Pointer(&rec)), unsafe.Sizeof(rec))
	inj.recordSendInputResult(r)
}

func (inj *windowsInputInjector) MoveAndButton(x, y int, buttonMask uint8) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	ensureWindowsInputDPIAwareness()
	restoreDPI := enterWindowsInputPerMonitorV2Thread()
	defer restoreDPI()

	inj.mu.Lock()
	defer inj.mu.Unlock()

	absX := inj.originX + x
	absY := inj.originY + y

	// Query physical virtual-desktop bounds so capture and injection share the exact same physical pixel grid.
	vx, vy, vw, vh, okPhys := queryPhysicalVirtualDesktopBounds()
	smVX, _, _ := inj.getMetrics.Call(winSMXVirtualScreen)
	smVY, _, _ := inj.getMetrics.Call(winSMYVirtualScreen)
	smVW, _, _ := inj.getMetrics.Call(winSMCXVirtualScreen)
	smVH, _, _ := inj.getMetrics.Call(winSMCYVirtualScreen)
	sysVX := int(int32(smVX))
	sysVY := int(int32(smVY))
	sysVW := int(int32(smVW))
	sysVH := int(int32(smVH))

	if !okPhys {
		vx, vy, vw, vh = sysVX, sysVY, sysVW, sysVH
	}

	// SetCursorPos takes logical coordinates if an external override kept this thread virtualized,
	// whereas SendInput(MOUSEEVENTF_ABSOLUTE|MOUSEEVENTF_VIRTUALDESK) maps [0..65535] across the full virtual desktop.
	curX, curY := absX, absY
	if okPhys && sysVW > 0 && sysVH > 0 && (sysVW != vw || sysVH != vh) {
		curX = sysVX + ((absX-vx)*sysVW+vw/2)/vw
		curY = sysVY + ((absY-vy)*sysVH+vh/2)/vh
	}
	_, _, _ = inj.setCursor.Call(uintptr(int32(curX)), uintptr(int32(curY)))

	normX, normY, absFlags, hasAbs := NormalizeWin32VirtualDesktopMouse(absX, absY, vx, vy, vw, vh)
	if hasAbs {
		inj.emitMouseInput(normX, normY, 0, winMouseMove|absFlags)
	}

	// CRITICAL Win32 SendInput invariant:
	// Button down/up packets MUST either include `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` alongside `(normX, normY)`
	// OR pass `(0, 0)` relative deltas! Passing `(normX, normY)` without `MOUSEEVENTF_ABSOLUTE` would make Windows treat
	// `normX, normY` (up to +65535) as relative mickey deltas and jump the cursor to the bottom-right corner on every click!
	checkBtn := func(mask uint8, downFlag, upFlag uint32) {
		was := (inj.prevButtons & mask) != 0
		now := (buttonMask & mask) != 0
		if now && !was {
			if hasAbs {
				inj.emitMouseInput(normX, normY, 0, downFlag|absFlags)
			} else {
				inj.emitMouseInput(0, 0, 0, downFlag)
			}
		} else if !now && was {
			if hasAbs {
				inj.emitMouseInput(normX, normY, 0, upFlag|absFlags)
			} else {
				inj.emitMouseInput(0, 0, 0, upFlag)
			}
		}
	}
	checkBtn(remotedesk.ButtonLeft, winMouseLeftDown, winMouseLeftUp)
	checkBtn(remotedesk.ButtonMiddle, winMouseMiddleDown, winMouseMiddleUp)
	checkBtn(remotedesk.ButtonRight, winMouseRightDown, winMouseRightUp)

	if (buttonMask & remotedesk.ButtonWheelUp) != 0 {
		if hasAbs {
			inj.emitMouseInput(normX, normY, 120, winMouseWheel|absFlags)
		} else {
			inj.emitMouseInput(0, 0, 120, winMouseWheel)
		}
	}
	if (buttonMask & remotedesk.ButtonWheelDown) != 0 {
		neg := int32(-120)
		if hasAbs {
			inj.emitMouseInput(normX, normY, uint32(neg), winMouseWheel|absFlags)
		} else {
			inj.emitMouseInput(0, 0, uint32(neg), winMouseWheel)
		}
	}
	inj.prevButtons = buttonMask & (remotedesk.ButtonLeft | remotedesk.ButtonMiddle | remotedesk.ButtonRight)
	return nil
}

func isExtendedWinVK(vk uint16) bool {
	switch vk {
	case 0x21, 0x22, 0x23, 0x24, // PageUp, PageDown, End, Home
		0x25, 0x26, 0x27, 0x28, // Left, Up, Right, Down
		0x2D, 0x2E, // Insert, Delete
		0x5B, 0x5C, 0x5D, // LWin, RWin, Apps
		0xA3, 0xA5: // RControl, RMenu
		return true
	}
	return false
}

func (inj *windowsInputInjector) emitVK(vk uint16, down bool) {
	var rec winInputKeybdStruct
	rec.Type = winInputKeyboard
	rec.ki.wVk = vk
	scan, _, _ := inj.mapVK.Call(uintptr(vk), 0)
	rec.ki.wScan = uint16(scan)
	var flags uint32
	if isExtendedWinVK(vk) {
		flags |= winKeyExtendedKey
	}
	if !down {
		flags |= winKeyKeyUp
	}
	rec.ki.dwFlags = flags
	r, _, _ := inj.sendInput.Call(1, uintptr(unsafe.Pointer(&rec)), unsafe.Sizeof(rec))
	inj.recordSendInputResult(r)
}

func (inj *windowsInputInjector) Key(keysym uint32, _ uint16, down bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	inj.mu.Lock()
	defer inj.mu.Unlock()

	vk, needShift := KeysymToWinVK(keysym)
	if vk == 0 {
		return nil
	}
	if vk == 0x10 || vk == 0xA0 || vk == 0xA1 {
		inj.shiftDown = down
		inj.emitVK(vk, down)
		return nil
	}
	autoShift := needShift && !inj.shiftDown
	if down && autoShift {
		inj.emitVK(0xA0, true)
	}
	inj.emitVK(vk, down)
	if down && autoShift {
		inj.emitVK(0xA0, false)
	}
	return nil
}

func (inj *windowsInputInjector) SpecialCombo(combo string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	if strings.EqualFold(strings.TrimSpace(combo), "ctrl-alt-del") {
		if TryTriggerHardwareSAS() {
			return nil
		}
	}
	return expandSpecialCombo(inj, combo)
}

func (inj *windowsInputInjector) SetClipboard(text string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	inj.mu.Lock()
	inj.clipCache = text
	inj.mu.Unlock()

	u16 := utf16.Encode([]rune(text + "\x00"))
	byteLen := uintptr(len(u16) * 2)

	if !openWin32ClipboardWithRetry(inj.openClip) {
		return nil
	}
	defer inj.closeClip.Call()

	_, _, _ = inj.emptyClip.Call()
	hMem, _, _ := inj.globalAlloc.Call(winGMEMMoveable, byteLen)
	if hMem == 0 {
		return nil
	}
	ptr, _, _ := inj.globalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = inj.globalFree.Call(hMem)
		return nil
	}
	_, _, _ = inj.moveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), byteLen)
	_, _, _ = inj.globalUnlk.Call(hMem)

	if sr, _, _ := inj.setClipData.Call(winCFUnicodeText, hMem); sr == 0 {
		_, _, _ = inj.globalFree.Call(hMem)
	}
	return nil
}

func (inj *windowsInputInjector) GetClipboard() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	inj.mu.Lock()
	cached := inj.clipCache
	inj.mu.Unlock()

	if !openWin32ClipboardWithRetry(inj.openClip) {
		return cached, nil
	}
	defer inj.closeClip.Call()

	hData, _, _ := inj.getClipData.Call(winCFUnicodeText)
	if hData == 0 {
		return cached, nil
	}
	szBytes, _, _ := inj.globalSize.Call(hData)
	if szBytes < 2 {
		return cached, nil
	}
	const maxClipBytes = 2 * 1024 * 1024
	if szBytes > maxClipBytes {
		szBytes = maxClipBytes
	}
	ptr, _, _ := inj.globalLock.Call(hData)
	if ptr == 0 {
		return cached, nil
	}
	defer inj.globalUnlk.Call(hData)

	u16Count := int(szBytes / 2)
	buf := make([]uint16, u16Count)
	_, _, _ = inj.moveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(u16Count*2))
	return syscall.UTF16ToString(buf), nil
}
