//go:build windows

/**
 * @file win_gdi_windows.go
 * @brief High-speed, Zero-CGO, Per-Monitor-V2 HiDPI-aware Windows screen capture coordinator:
 *        - Tier 1 Primary: Direct3D 11 `IDXGIOutput1::DuplicateOutput` (`DXGI Desktop Duplication` in `win_dxgi_windows.go`)
 *          for zero-DWM-stall `< 2ms` VSync capture, kernel `MoveRects`/`DirtyRects`, and zero-copy idle detection.
 *        - Tier 2 Automatic Fallback: Win32 GDI `BitBlt`/`StretchBlt` + `CreateDIBSection` + 64-bit SWAR multi-core
 *          `ConvertBGRAStrideToRGBA` when capturing multi-adapter virtual unions (`screen:all`), RDP sessions, or UAC transitions.
 *        - Out-of-Band Hardware Cursor Extractor: Dual-surface (`black` vs `white`) `DrawIconEx` exact alpha & XOR-I-beam recovery
 *          cached by `HCURSOR` handle (`0` desktop tiles dirtied on mouse movement when `separateCursor == true`).
 * @ingroup webshare
 */
package webshare

import (
	"golang.org/x/sys/windows"
	"fmt"
	"image"
	"image/color"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	winEnumCurrentSettings uint32  = 0xFFFFFFFF
	winDispAttachedDesktop uint32  = 0x00000001
	winDispPrimaryDevice   uint32  = 0x00000004
	winSRCCOPY             uintptr = 0x00CC0020
	winDIBRGBColors        uintptr = 0
	winCursorShowing       uint32  = 0x00000001
	winDINormal            uintptr = 0x0003
	winStretchHalftone     uintptr = 4

	winDevCapHorzRes        uintptr = 8
	winDevCapVertRes        uintptr = 10
	winDevCapDesktopHorzRes uintptr = 118
	winDevCapDesktopVertRes uintptr = 117

	winSMXVirtualScreen  uintptr = 76
	winSMYVirtualScreen  uintptr = 77
	winSMCXVirtualScreen uintptr = 78
	winSMCYVirtualScreen uintptr = 79
	winSMCXScreen        uintptr = 0
	winSMCYScreen        uintptr = 1
)

var (
	winDPIOnce sync.Once
	u32DLL     = windows.NewLazySystemDLL("user32.dll")
	gdi32DLL   = windows.NewLazySystemDLL("gdi32.dll")
	shcoreDLL  = windows.NewLazySystemDLL("shcore.dll")

	procSetProcessDpiAwarenessContext = u32DLL.NewProc("SetProcessDpiAwarenessContext")
	procSetThreadDpiAwarenessContext  = u32DLL.NewProc("SetThreadDpiAwarenessContext")
	procSetProcessDpiAwareness        = shcoreDLL.NewProc("SetProcessDpiAwareness")
	procSetProcessDPIAware            = u32DLL.NewProc("SetProcessDPIAware")

	procEnumDisplayDevicesW  = u32DLL.NewProc("EnumDisplayDevicesW")
	procEnumDisplaySettingsW = u32DLL.NewProc("EnumDisplaySettingsW")
	procGetSystemMetrics     = u32DLL.NewProc("GetSystemMetrics")
	procGetDC                = u32DLL.NewProc("GetDC")
	procReleaseDC            = u32DLL.NewProc("ReleaseDC")
	procGetCursorInfo        = u32DLL.NewProc("GetCursorInfo")
	procGetIconInfo          = u32DLL.NewProc("GetIconInfo")
	procDrawIconEx           = u32DLL.NewProc("DrawIconEx")

	procCreateCompatibleDC = gdi32DLL.NewProc("CreateCompatibleDC")
	procDeleteDC           = gdi32DLL.NewProc("DeleteDC")
	procCreateDIBSection   = gdi32DLL.NewProc("CreateDIBSection")
	procSelectObject       = gdi32DLL.NewProc("SelectObject")
	procDeleteObject       = gdi32DLL.NewProc("DeleteObject")
	procBitBlt             = gdi32DLL.NewProc("BitBlt")
	procStretchBlt         = gdi32DLL.NewProc("StretchBlt")
	procSetStretchBltMode  = gdi32DLL.NewProc("SetStretchBltMode")
	procGetDeviceCaps      = gdi32DLL.NewProc("GetDeviceCaps")
)

func init() {
	ensureWindowsPhysicalDPIAwareness()
}

type winDisplayDeviceW struct {
	cb           uint32
	DeviceName   [32]uint16
	DeviceString [128]uint16
	StateFlags   uint32
	DeviceID     [128]uint16
	DeviceKey    [128]uint16
}

type winDevModeW struct {
	dmDeviceName       [32]uint16
	dmSpecVersion      uint16
	dmDriverVersion    uint16
	dmSize             uint16
	dmDriverExtra      uint16
	dmFields           uint32
	dmPositionX        int32
	dmPositionY        int32
	dmDisplayOrient    uint32
	dmDisplayFixedOut  uint32
	dmColor            int16
	dmDuplex           int16
	dmYResolution      int16
	dmTTOption         int16
	dmCollate          int16
	dmFormName         [32]uint16
	dmLogPixels        uint16
	dmBitsPerPel       uint32
	dmPelsWidth        uint32
	dmPelsHeight       uint32
	dmDisplayFlags     uint32
	dmDisplayFrequency uint32
	dmPadding          [64]byte
}

type winBitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type winBitmapInfo struct {
	bmiHeader winBitmapInfoHeader
	bmiColors [1]uint32
}

type winPoint struct {
	X int32
	Y int32
}

type winCursorInfo struct {
	cbSize      uint32
	flags       uint32
	hCursor     uintptr
	ptScreenPos winPoint
}

type winIconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type cachedWinCursorShape struct {
	shapeID uint64
	hotX    int
	hotY    int
	rgba    *image.RGBA
}

func ensureWindowsPhysicalDPIAwareness() {
	winDPIOnce.Do(func() {
		if procSetProcessDpiAwarenessContext.Find() == nil {
			neg4 := ^uintptr(3)
			r, _, _ := procSetProcessDpiAwarenessContext.Call(neg4)
			if r != 0 {
				return
			}
		}
		if procSetProcessDpiAwareness.Find() == nil {
			r, _, _ := procSetProcessDpiAwareness.Call(2)
			if r == 0 {
				return
			}
		}
		if procSetProcessDPIAware.Find() == nil {
			_, _, _ = procSetProcessDPIAware.Call()
		}
	})
}

func enterWindowsPerMonitorV2Thread() func() {
	if procSetThreadDpiAwarenessContext.Find() != nil {
		return func() {}
	}
	neg4 := ^uintptr(3)
	prev, _, _ := procSetThreadDpiAwarenessContext.Call(neg4)
	if prev == 0 {
		return func() {}
	}
	return func() {
		_, _, _ = procSetThreadDpiAwarenessContext.Call(prev)
	}
}

func discoverNativePlatformMonitors() []HostDisplay {
	ensureWindowsPhysicalDPIAwareness()
	restoreDPI := enterWindowsPerMonitorV2Thread()
	defer restoreDPI()

	var mons []HostDisplay
	idx := 0
	for devNum := uint32(0); devNum < 16; devNum++ {
		var dd winDisplayDeviceW
		dd.cb = uint32(unsafe.Sizeof(dd))
		r, _, _ := procEnumDisplayDevicesW.Call(0, uintptr(devNum), uintptr(unsafe.Pointer(&dd)), 0)
		if r == 0 {
			break
		}
		if (dd.StateFlags & winDispAttachedDesktop) == 0 {
			continue
		}
		var dm winDevModeW
		dm.dmSize = uint16(unsafe.Sizeof(dm))
		r2, _, _ := procEnumDisplaySettingsW.Call(
			uintptr(unsafe.Pointer(&dd.DeviceName[0])),
			uintptr(winEnumCurrentSettings),
			uintptr(unsafe.Pointer(&dm)),
		)
		if r2 == 0 || dm.dmPelsWidth == 0 || dm.dmPelsHeight == 0 {
			continue
		}
		rawName := syscall.UTF16ToString(dd.DeviceName[:])
		cleanName := strings.TrimPrefix(rawName, `\\.\`)
		x := int(dm.dmPositionX)
		y := int(dm.dmPositionY)
		w := int(dm.dmPelsWidth)
		h := int(dm.dmPelsHeight)
		prim := (dd.StateFlags & winDispPrimaryDevice) != 0
		mons = append(mons, HostDisplay{
			ID:      fmt.Sprintf("screen:%d", idx),
			Index:   idx,
			Name:    cleanName,
			Bounds:  image.Rect(x, y, x+w, y+h),
			Primary: prim,
		})
		idx++
	}
	if len(mons) == 0 {
		w, _, _ := procGetSystemMetrics.Call(winSMCXScreen)
		h, _, _ := procGetSystemMetrics.Call(winSMCYScreen)
		if int(w) > 0 && int(h) > 0 {
			mons = append(mons, HostDisplay{
				ID:      "screen:0",
				Index:   0,
				Name:    "DISPLAY1",
				Bounds:  image.Rect(0, 0, int(w), int(h)),
				Primary: true,
			})
		}
	}
	return mons
}

func unionPhysicalMonitorBounds(mons []HostDisplay) image.Rectangle {
	var u image.Rectangle
	for i, m := range mons {
		if m.Bounds.Dx() <= 0 || m.Bounds.Dy() <= 0 {
			continue
		}
		if i == 0 || u.Empty() {
			u = m.Bounds
		} else {
			u = u.Union(m.Bounds)
		}
	}
	return u
}

type nativePlatformGrabber struct {
	mu             sync.Mutex
	dxgi           dxgiOutputGrabber
	memDC          uintptr
	dibBmp         uintptr
	oldObj         uintptr
	dibBits        unsafe.Pointer
	lastW          int
	lastH          int
	outRing        [3]*image.RGBA
	outRingIdx     int
	cachedMonitors []HostDisplay
	lastMonProbeAt time.Time

	curDC         uintptr
	curBmp        uintptr
	curOldObj     uintptr
	curBits          unsafe.Pointer
	cachedCursors    map[uintptr]*cachedWinCursorShape
	boundDesktopName string
}

func (g *nativePlatformGrabber) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dxgi.Close()
	g.releaseLocked()
	g.releaseCursorProbeLocked()
}

func (g *nativePlatformGrabber) releaseCursorProbeLocked() {
	if g.curDC != 0 && g.curOldObj != 0 {
		_, _, _ = procSelectObject.Call(g.curDC, g.curOldObj)
		g.curOldObj = 0
	}
	if g.curBmp != 0 {
		_, _, _ = procDeleteObject.Call(g.curBmp)
		g.curBmp = 0
	}
	if g.curDC != 0 {
		_, _, _ = procDeleteDC.Call(g.curDC)
		g.curDC = 0
	}
	g.curBits = nil
	g.cachedCursors = nil
}

func (g *nativePlatformGrabber) releaseLocked() {
	if g.memDC != 0 && g.oldObj != 0 {
		_, _, _ = procSelectObject.Call(g.memDC, g.oldObj)
		g.oldObj = 0
	}
	if g.dibBmp != 0 {
		_, _, _ = procDeleteObject.Call(g.dibBmp)
		g.dibBmp = 0
	}
	if g.memDC != 0 {
		_, _, _ = procDeleteDC.Call(g.memDC)
		g.memDC = 0
	}
	g.dibBits = nil
	g.lastW = 0
	g.lastH = 0
	g.cachedMonitors = nil
	g.lastMonProbeAt = time.Time{}
}

func (g *nativePlatformGrabber) resolveBoundsAndIndex(targetKey string, hint image.Rectangle) (image.Rectangle, int) {
	now := time.Now()
	if len(g.cachedMonitors) == 0 || now.Sub(g.lastMonProbeAt) >= 500*time.Millisecond {
		g.cachedMonitors = discoverNativePlatformMonitors()
		g.lastMonProbeAt = now
	}
	mons := g.cachedMonitors
	if targetKey == "all" {
		if u := unionPhysicalMonitorBounds(mons); u.Dx() > 0 && u.Dy() > 0 {
			return u, -1
		}
		vx, _, _ := procGetSystemMetrics.Call(winSMXVirtualScreen)
		vy, _, _ := procGetSystemMetrics.Call(winSMYVirtualScreen)
		vw, _, _ := procGetSystemMetrics.Call(winSMCXVirtualScreen)
		vh, _, _ := procGetSystemMetrics.Call(winSMCYVirtualScreen)
		x, y, w, h := int(int32(vx)), int(int32(vy)), int(int32(vw)), int(int32(vh))
		if w > 0 && h > 0 {
			return image.Rect(x, y, x+w, y+h), -1
		}
	}
	if idx, err := strconv.Atoi(strings.TrimSpace(targetKey)); err == nil && idx >= 0 {
		for _, m := range mons {
			if m.Index == idx && m.Bounds.Dx() > 0 && m.Bounds.Dy() > 0 {
				return m.Bounds, m.Index
			}
		}
	}
	if targetKey == "" || targetKey == "primary" {
		for _, m := range mons {
			if m.Primary && m.Bounds.Dx() > 0 && m.Bounds.Dy() > 0 {
				return m.Bounds, m.Index
			}
		}
		if len(mons) > 0 && mons[0].Bounds.Dx() > 0 && mons[0].Bounds.Dy() > 0 {
			return mons[0].Bounds, mons[0].Index
		}
	}
	if hint.Dx() > 0 && hint.Dy() > 0 {
		return hint, 0
	}
	if len(mons) > 0 {
		return mons[0].Bounds, mons[0].Index
	}
	w, _, _ := procGetSystemMetrics.Call(winSMCXScreen)
	h, _, _ := procGetSystemMetrics.Call(winSMCYScreen)
	return image.Rect(0, 0, max(1, int(w)), max(1, int(h))), 0
}

// extractHardwareCursorLocked reads live physical cursor position and extracts/caches its exact RGBA sprite
// (recovering straight alpha + monochrome I-beam XOR stems via a 64x64 black-vs-white DrawIconEx probe once per HCURSOR).
func (g *nativePlatformGrabber) extractHardwareCursorLocked(bounds image.Rectangle) *HardwareCursorFrame {
	var ci winCursorInfo
	ci.cbSize = uint32(unsafe.Sizeof(ci))
	r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci)))
	if r == 0 || (ci.flags&winCursorShowing) == 0 || ci.hCursor == 0 {
		return &HardwareCursorFrame{Visible: false}
	}
	cx := int(ci.ptScreenPos.X) - bounds.Min.X
	cy := int(ci.ptScreenPos.Y) - bounds.Min.Y
	if cx < -64 || cy < -64 || cx >= bounds.Dx()+64 || cy >= bounds.Dy()+64 {
		return &HardwareCursorFrame{Visible: false}
	}

	if g.cachedCursors == nil {
		g.cachedCursors = make(map[uintptr]*cachedWinCursorShape, 16)
	}
	if cached, ok := g.cachedCursors[ci.hCursor]; ok && cached != nil {
		return &HardwareCursorFrame{
			Visible: true,
			X:       cx,
			Y:       cy,
			HotX:    cached.hotX,
			HotY:    cached.hotY,
			ShapeID: cached.shapeID,
			RGBA:    cached.rgba,
		}
	}

	hotX, hotY := 0, 0
	var ii winIconInfo
	if ir, _, _ := procGetIconInfo.Call(ci.hCursor, uintptr(unsafe.Pointer(&ii))); ir != 0 {
		hotX = int(ii.xHotspot)
		hotY = int(ii.yHotspot)
		if ii.hbmMask != 0 {
			_, _, _ = procDeleteObject.Call(ii.hbmMask)
		}
		if ii.hbmColor != 0 {
			_, _, _ = procDeleteObject.Call(ii.hbmColor)
		}
	}

	const probeDim = 64
	if g.curDC == 0 || g.curBmp == 0 || g.curBits == nil {
		screenDC, _, _ := procGetDC.Call(0)
		if screenDC != 0 {
			cdc, _, _ := procCreateCompatibleDC.Call(screenDC)
			_, _, _ = procReleaseDC.Call(0, screenDC)
			if cdc != 0 {
				var bmi winBitmapInfo
				bmi.bmiHeader.biSize = uint32(unsafe.Sizeof(bmi.bmiHeader))
				bmi.bmiHeader.biWidth = probeDim
				bmi.bmiHeader.biHeight = -probeDim
				bmi.bmiHeader.biPlanes = 1
				bmi.bmiHeader.biBitCount = 32
				var bits unsafe.Pointer
				bmp, _, _ := procCreateDIBSection.Call(cdc, uintptr(unsafe.Pointer(&bmi)), winDIBRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
				if bmp != 0 && bits != nil {
					old, _, _ := procSelectObject.Call(cdc, bmp)
					g.curDC = cdc
					g.curBmp = bmp
					g.curOldObj = old
					g.curBits = bits
				} else {
					_, _, _ = procDeleteDC.Call(cdc)
				}
			}
		}
	}

	var sprite *image.RGBA
	if g.curDC != 0 && g.curBits != nil {
		buf := unsafe.Slice((*byte)(g.curBits), probeDim*probeDim*4)
		clear(buf)
		_, _, _ = procDrawIconEx.Call(g.curDC, 0, 0, ci.hCursor, 0, 0, 0, 0, winDINormal)
		blackPass := make([]byte, len(buf))
		copy(blackPass, buf)

		for i := range buf {
			buf[i] = 0xFF
		}
		_, _, _ = procDrawIconEx.Call(g.curDC, 0, 0, ci.hCursor, 0, 0, 0, 0, winDINormal)

		out := image.NewRGBA(image.Rect(0, 0, probeDim, probeDim))
		maxX, maxY := 0, 0
		anyOpaque := false
		var xorPts [][2]int
		for y := 0; y < probeDim; y++ {
			for x := 0; x < probeDim; x++ {
				p := (y*probeDim + x) * 4
				bB, gB, rB := int(blackPass[p]), int(blackPass[p+1]), int(blackPass[p+2])
				bW, gW, rW := int(buf[p]), int(buf[p+1]), int(buf[p+2])
				if bB == 0 && gB == 0 && rB == 0 && bW == 255 && gW == 255 && rW == 255 {
					continue // Transparent pixel
				}
				anyOpaque = true
				if x > maxX {
					maxX = x
				}
				if y > maxY {
					maxY = y
				}
				// Detect pure XOR screen-invert pixel (black->255, white->0, e.g. I-beam cursor)
				if rB > 200 && gB > 200 && bB > 200 && rW < 55 && gW < 55 && bW < 55 {
					out.SetRGBA(x, y, color.RGBA{R: 250, G: 252, B: 255, A: 240})
					xorPts = append(xorPts, [2]int{x, y})
					continue
				}
				aR := 255 - (rW - rB)
				aG := 255 - (gW - gB)
				aB := 255 - (bW - bB)
				alpha := max(aR, max(aG, aB))
				if alpha <= 0 {
					continue
				}
				if alpha > 255 {
					alpha = 255
				}
				rVal := min(255, (rB*255+alpha/2)/alpha)
				gVal := min(255, (gB*255+alpha/2)/alpha)
				bVal := min(255, (bB*255+alpha/2)/alpha)
				out.SetRGBA(x, y, color.RGBA{R: uint8(rVal), G: uint8(gVal), B: uint8(bVal), A: uint8(alpha)})
			}
		}
		for _, pt := range xorPts {
			for _, nb := range [4][2]int{{-1, 0}, {1, 0}, {0, -1}, {0, 1}} {
				nx, ny := pt[0]+nb[0], pt[1]+nb[1]
				if nx >= 0 && ny >= 0 && nx < probeDim && ny < probeDim && out.RGBAAt(nx, ny).A == 0 {
					out.SetRGBA(nx, ny, color.RGBA{R: 15, G: 18, B: 24, A: 205})
					if nx > maxX {
						maxX = nx
					}
					if ny > maxY {
						maxY = ny
					}
				}
			}
		}
		if anyOpaque {
			cropW := min(probeDim, max(16, maxX+2))
			cropH := min(probeDim, max(16, maxY+2))
			cropped := image.NewRGBA(image.Rect(0, 0, cropW, cropH))
			for y := 0; y < cropH; y++ {
				copy(cropped.Pix[y*cropped.Stride:y*cropped.Stride+cropW*4], out.Pix[y*out.Stride:y*out.Stride+cropW*4])
			}
			sprite = cropped
		}
	}

	var shapeID uint64
	if sprite == nil {
		sprite, shapeID = DefaultArrowCursorRGBA()
		hotX, hotY = 0, 0
	} else {
		hotX = min(max(0, hotX), sprite.Rect.Dx()-1)
		hotY = min(max(0, hotY), sprite.Rect.Dy()-1)
		shapeID = HashCursorRGBA64(sprite, hotX, hotY)
	}
	if len(g.cachedCursors) >= 48 {
		clear(g.cachedCursors)
	}
	g.cachedCursors[ci.hCursor] = &cachedWinCursorShape{
		shapeID: shapeID,
		hotX:    hotX,
		hotY:    hotY,
		rgba:    sprite,
	}
	return &HardwareCursorFrame{
		Visible: true,
		X:       cx,
		Y:       cy,
		HotX:    hotX,
		HotY:    hotY,
		ShapeID: shapeID,
		RGBA:    sprite,
	}
}

func (g *nativePlatformGrabber) CaptureRGBA(targetKey string, hintBounds image.Rectangle) (*image.RGBA, image.Point, bool, error) {
	res, supported, err := g.CaptureEx(targetKey, hintBounds, false)
	return res.RGBA, res.Origin, supported, err
}

func (g *nativePlatformGrabber) CaptureEx(targetKey string, hintBounds image.Rectangle, separateCursor bool) (DesktopCaptureResult, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ensureWindowsPhysicalDPIAwareness()
	restoreDPI := enterWindowsPerMonitorV2Thread()
	defer restoreDPI()

	g.mu.Lock()
	defer g.mu.Unlock()

	deskProbe := SyncThreadToActiveInputDesktop(g.boundDesktopName, func() {
		g.dxgi.Close()
		g.releaseLocked()
		g.releaseCursorProbeLocked()
	})
	if !deskProbe.Accessible {
		g.dxgi.Close()
		g.releaseLocked()
		if deskProbe.IsWinlogon {
			return DesktopCaptureResult{}, true, fmt.Errorf("win32 capture: active desktop is Winlogon lock/UAC secure desktop (LocalSystem service required): %v", deskProbe.Err)
		}
		return DesktopCaptureResult{}, true, fmt.Errorf("win32 capture: no interactive input desktop available (RDP 3389 disconnected or display unloaded): %v", deskProbe.Err)
	}
	if deskProbe.Name != "" {
		g.boundDesktopName = deskProbe.Name
	}

	bounds, monIdx := g.resolveBoundsAndIndex(targetKey, hintBounds)
	w := bounds.Dx()
	h := bounds.Dy()
	if w <= 0 || h <= 0 {
		return DesktopCaptureResult{}, true, fmt.Errorf("win32 capture: invalid display bounds %v", bounds)
	}

	// Tier 1 Primary: Zero-CGO Direct3D 11 DXGI Desktop Duplication (0 DWM compositor stall, < 2ms GPU staging DMA)
	if dxgiRes, ok := g.dxgi.Capture(targetKey, bounds, monIdx, separateCursor, g.extractHardwareCursorLocked); ok {
		return dxgiRes, true, nil
	}

	// Tier 2 Automatic Fallback: Win32 GDI BitBlt + 64-bit SWAR Multi-Core BGRA->RGBA
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		g.releaseLocked()
		return DesktopCaptureResult{Origin: bounds.Min}, true, fmt.Errorf("win32 gdi: GetDC(0) returned NULL on desktop %q (winlogon=%v)", deskProbe.Name, deskProbe.IsWinlogon)
	}
	defer procReleaseDC.Call(0, screenDC)

	if g.memDC == 0 || g.dibBmp == 0 || g.dibBits == nil || w != g.lastW || h != g.lastH {
		g.releaseLocked()
		memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
		if memDC == 0 {
			return DesktopCaptureResult{Origin: bounds.Min}, true, fmt.Errorf("win32 gdi: CreateCompatibleDC failed")
		}
		var bmi winBitmapInfo
		bmi.bmiHeader.biSize = uint32(unsafe.Sizeof(bmi.bmiHeader))
		bmi.bmiHeader.biWidth = int32(w)
		bmi.bmiHeader.biHeight = -int32(h)
		bmi.bmiHeader.biPlanes = 1
		bmi.bmiHeader.biBitCount = 32
		bmi.bmiHeader.biCompression = 0

		var bits unsafe.Pointer
		dib, _, _ := procCreateDIBSection.Call(
			memDC,
			uintptr(unsafe.Pointer(&bmi)),
			winDIBRGBColors,
			uintptr(unsafe.Pointer(&bits)),
			0,
			0,
		)
		if dib == 0 || bits == nil {
			_, _, _ = procDeleteDC.Call(memDC)
			return DesktopCaptureResult{Origin: bounds.Min}, true, fmt.Errorf("win32 gdi: CreateDIBSection(%dx%d) failed", w, h)
		}
		oldObj, _, _ := procSelectObject.Call(memDC, dib)
		g.memDC = memDC
		g.dibBmp = dib
		g.oldObj = oldObj
		g.dibBits = bits
		g.lastW = w
		g.lastH = h
		for ri := range g.outRing {
			g.outRing[ri] = image.NewRGBA(image.Rect(0, 0, w, h))
		}
		g.outRingIdx = 0
	}

	srcX, srcY, srcW, srcH := bounds.Min.X, bounds.Min.Y, w, h
	scaleNumX, scaleDenX := 1, 1
	scaleNumY, scaleDenY := 1, 1
	if procGetDeviceCaps.Find() == nil {
		logW, _, _ := procGetDeviceCaps.Call(screenDC, winDevCapHorzRes)
		logH, _, _ := procGetDeviceCaps.Call(screenDC, winDevCapVertRes)
		physW, _, _ := procGetDeviceCaps.Call(screenDC, winDevCapDesktopHorzRes)
		physH, _, _ := procGetDeviceCaps.Call(screenDC, winDevCapDesktopVertRes)
		if int(logW) > 0 && int(physW) > 0 && int(logH) > 0 && int(physH) > 0 && (logW != physW || logH != physH) {
			scaleNumX, scaleDenX = int(physW), int(logW)
			scaleNumY, scaleDenY = int(physH), int(logH)
			srcX = (bounds.Min.X*scaleDenX + scaleNumX/2) / scaleNumX
			srcY = (bounds.Min.Y*scaleDenY + scaleNumY/2) / scaleNumY
			srcW = max(1, (w*scaleDenX+scaleNumX/2)/scaleNumX)
			srcH = max(1, (h*scaleDenY+scaleNumY/2)/scaleNumY)
		}
	}

	var okBlt uintptr
	if (srcW != w || srcH != h) && procStretchBlt.Find() == nil {
		if procSetStretchBltMode.Find() == nil {
			_, _, _ = procSetStretchBltMode.Call(g.memDC, winStretchHalftone)
		}
		okBlt, _, _ = procStretchBlt.Call(
			g.memDC, 0, 0, uintptr(w), uintptr(h),
			screenDC, uintptr(int32(srcX)), uintptr(int32(srcY)), uintptr(srcW), uintptr(srcH),
			winSRCCOPY,
		)
	} else {
		okBlt, _, _ = procBitBlt.Call(
			g.memDC, 0, 0, uintptr(w), uintptr(h),
			screenDC, uintptr(int32(bounds.Min.X)), uintptr(int32(bounds.Min.Y)),
			winSRCCOPY,
		)
	}
	if okBlt == 0 {
		g.releaseLocked()
		return DesktopCaptureResult{Origin: bounds.Min}, true, fmt.Errorf("win32 gdi: BitBlt failed on desktop %q (winlogon=%v)", deskProbe.Name, deskProbe.IsWinlogon)
	}

	var curFrame *HardwareCursorFrame
	if separateCursor {
		curFrame = g.extractHardwareCursorLocked(bounds)
	} else {
		var ci winCursorInfo
		ci.cbSize = uint32(unsafe.Sizeof(ci))
		if r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r != 0 && (ci.flags&winCursorShowing) != 0 && ci.hCursor != 0 {
			rawCX := int(ci.ptScreenPos.X)
			rawCY := int(ci.ptScreenPos.Y)
			if scaleNumX != scaleDenX {
				rawCX = (rawCX*scaleNumX + scaleDenX/2) / scaleDenX
			}
			if scaleNumY != scaleDenY {
				rawCY = (rawCY*scaleNumY + scaleDenY/2) / scaleDenY
			}
			cx := rawCX - bounds.Min.X
			cy := rawCY - bounds.Min.Y
			var ii winIconInfo
			if ir, _, _ := procGetIconInfo.Call(ci.hCursor, uintptr(unsafe.Pointer(&ii))); ir != 0 {
				cx -= int(ii.xHotspot)
				cy -= int(ii.yHotspot)
				if ii.hbmMask != 0 {
					_, _, _ = procDeleteObject.Call(ii.hbmMask)
				}
				if ii.hbmColor != 0 {
					_, _, _ = procDeleteObject.Call(ii.hbmColor)
				}
			}
			if cx > -64 && cy > -64 && cx < w+64 && cy < h+64 {
				_, _, _ = procDrawIconEx.Call(g.memDC, uintptr(int32(cx)), uintptr(int32(cy)), ci.hCursor, 0, 0, 0, 0, winDINormal)
			}
		}
	}

	byteLen := w * h * 4
	srcBGRA := unsafe.Slice((*byte)(g.dibBits), byteLen)
	slot := g.outRingIdx % len(g.outRing)
	g.outRingIdx++
	outImg := g.outRing[slot]
	if outImg == nil || len(outImg.Pix) != byteLen {
		outImg = image.NewRGBA(image.Rect(0, 0, w, h))
		g.outRing[slot] = outImg
	}
	ConvertBGRAStrideToRGBA(outImg, srcBGRA, w, h, w*4)

	return DesktopCaptureResult{
		RGBA:    outImg,
		Width:   w,
		Height:  h,
		Origin:  bounds.Min,
		Backend: "gdi",
		Cursor:  curFrame,
	}, true, nil
}
