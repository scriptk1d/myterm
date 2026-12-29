// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin && (amd64 || arm64)

/**
 * @file coregraphics_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) in-process macOS `CoreGraphics.framework` + `CoreFoundation.framework`
 *        TCC Screen Recording preflight (`CGPreflightScreenCaptureAccess`), multi-monitor discovery, and
 *        30-60 FPS screen capturer via `ebitengine/purego` (paired with `ScreenCaptureKit` on macOS 14+/15+).
 * @ingroup webshare
 */
package webshare

import (
	"errors"
	"fmt"
	"image"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type cgPoint struct {
	X float64
	Y float64
}

type cgSize struct {
	Width  float64
	Height float64
}

type cgRect struct {
	Origin cgPoint
	Size   cgSize
}

const (
	kCGWindowListOptionOnScreenOnly           uint32 = 1 << 0
	kCGWindowListExcludeDesktopElements       uint32 = 1 << 4
	kCFNumberSInt32Type                       int32  = 3
)

var (
	cgInitOnce sync.Once
	cgInitErr  error

	cgMainDisplayID                func() uint32
	cgGetActiveDisplayList         func(maxDisplays uint32, activeDisplays *uint32, displayCount *uint32) int32
	cgDisplayBounds                func(display uint32) cgRect
	cgDisplayPixelsWide            func(display uint32) uintptr
	cgDisplayPixelsHigh            func(display uint32) uintptr
	cgDisplayCreateImage           func(displayID uint32) uintptr
	cgImageRetain                  func(image uintptr) uintptr
	cgImageRelease                 func(image uintptr)
	cgImageGetWidth                func(image uintptr) uintptr
	cgImageGetHeight               func(image uintptr) uintptr
	cgImageGetBytesPerRow          func(image uintptr) uintptr
	cgImageGetBitsPerPixel         func(image uintptr) uintptr
	cgImageGetBitmapInfo           func(image uintptr) uint32
	cgImageGetDataProvider         func(image uintptr) uintptr
	cgDataProviderCopyData         func(provider uintptr) uintptr
	cgPreflightScreenCaptureAccess func() bool
	cgRequestScreenCaptureAccess   func() bool
	cgWindowListCopyWindowInfo     func(option uint32, relativeToWindow uint32) uintptr

	cfDataGetBytePtr       func(theData uintptr) *byte
	cfDataGetLength        func(theData uintptr) int
	cfArrayGetCount        func(theArray uintptr) int
	cfArrayGetValueAtIndex func(theArray uintptr, idx int) uintptr
	cfDictionaryGetValue   func(theDict uintptr, key uintptr) uintptr
	cfNumberGetValue       func(number uintptr, theType int32, valuePtr unsafe.Pointer) bool
	cfRelease              func(cf uintptr)

	cfKeyWindowOwnerPID uintptr
	cfKeyWindowLayer    uintptr
	cfKeyWindowName     uintptr
)

func derefCFStringSymbol(lib uintptr, symName string) uintptr {
	addr, err := purego.Dlsym(lib, symName)
	if err != nil || addr == 0 {
		return 0
	}
	return *(*uintptr)(unsafe.Pointer(addr))
}

func ensureCoreGraphicsLoaded() error {
	cgInitOnce.Do(func() {
		cgLib, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			cgLib, err = purego.Dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
			if err != nil {
				cgInitErr = fmt.Errorf("coregraphics dlopen failed: %w", err)
				return
			}
		}
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			cgInitErr = fmt.Errorf("corefoundation dlopen failed: %w", err)
			return
		}

		defer func() {
			if r := recover(); r != nil {
				cgInitErr = fmt.Errorf("coregraphics symbol bind failed: %v", r)
			}
		}()

		purego.RegisterLibFunc(&cgMainDisplayID, cgLib, "CGMainDisplayID")
		purego.RegisterLibFunc(&cgGetActiveDisplayList, cgLib, "CGGetActiveDisplayList")
		purego.RegisterLibFunc(&cgDisplayBounds, cgLib, "CGDisplayBounds")
		purego.RegisterLibFunc(&cgDisplayPixelsWide, cgLib, "CGDisplayPixelsWide")
		purego.RegisterLibFunc(&cgDisplayPixelsHigh, cgLib, "CGDisplayPixelsHigh")
		purego.RegisterLibFunc(&cgDisplayCreateImage, cgLib, "CGDisplayCreateImage")
		purego.RegisterLibFunc(&cgImageRetain, cgLib, "CGImageRetain")
		purego.RegisterLibFunc(&cgImageRelease, cgLib, "CGImageRelease")
		purego.RegisterLibFunc(&cgImageGetWidth, cgLib, "CGImageGetWidth")
		purego.RegisterLibFunc(&cgImageGetHeight, cgLib, "CGImageGetHeight")
		purego.RegisterLibFunc(&cgImageGetBytesPerRow, cgLib, "CGImageGetBytesPerRow")
		purego.RegisterLibFunc(&cgImageGetBitsPerPixel, cgLib, "CGImageGetBitsPerPixel")
		purego.RegisterLibFunc(&cgImageGetBitmapInfo, cgLib, "CGImageGetBitmapInfo")
		purego.RegisterLibFunc(&cgImageGetDataProvider, cgLib, "CGImageGetDataProvider")
		purego.RegisterLibFunc(&cgDataProviderCopyData, cgLib, "CGDataProviderCopyData")

		if addr, sErr := purego.Dlsym(cgLib, "CGPreflightScreenCaptureAccess"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgPreflightScreenCaptureAccess, addr)
		}
		if addr, sErr := purego.Dlsym(cgLib, "CGRequestScreenCaptureAccess"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgRequestScreenCaptureAccess, addr)
		}
		if addr, sErr := purego.Dlsym(cgLib, "CGWindowListCopyWindowInfo"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cgWindowListCopyWindowInfo, addr)
		}

		cfKeyWindowOwnerPID = derefCFStringSymbol(cgLib, "kCGWindowOwnerPID")
		cfKeyWindowLayer = derefCFStringSymbol(cgLib, "kCGWindowLayer")
		cfKeyWindowName = derefCFStringSymbol(cgLib, "kCGWindowName")

		purego.RegisterLibFunc(&cfDataGetBytePtr, cfLib, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&cfDataGetLength, cfLib, "CFDataGetLength")
		purego.RegisterLibFunc(&cfRelease, cfLib, "CFRelease")
		if addr, sErr := purego.Dlsym(cfLib, "CFArrayGetCount"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfArrayGetCount, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFArrayGetValueAtIndex"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfArrayGetValueAtIndex, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFDictionaryGetValue"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfDictionaryGetValue, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFNumberGetValue"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfNumberGetValue, addr)
		}
	})
	return cgInitErr
}

// MacScreenRecordingGranted queries `CGPreflightScreenCaptureAccess()` in-process to verify whether macOS TCC
// (`kTCCServiceScreenCapture`) actively authorizes the running binary's code-signing identity.
// Note: When `CGPreflightScreenCaptureAccess()` is false, `CGDisplayCreateImage` still returns a non-NULL image
// containing ONLY the desktop wallpaper and `myterm`'s own windows while redacting all other apps' windows!
func MacScreenRecordingGranted() bool {
	if err := ensureCoreGraphicsLoaded(); err != nil {
		return false
	}
	if cgPreflightScreenCaptureAccess == nil {
		return true
	}
	return cgPreflightScreenCaptureAccess()
}

// RequestMacScreenRecordingAccess invokes `CGRequestScreenCaptureAccess()` to register `myterm` in
// `System Settings -> Privacy & Security -> Screen Recording` and trigger the macOS authorization prompt once per session.
func RequestMacScreenRecordingAccess() bool {
	if err := ensureCoreGraphicsLoaded(); err != nil {
		return false
	}
	if cgRequestScreenCaptureAccess == nil {
		return true
	}
	return cgRequestScreenCaptureAccess()
}

// MacHasRedactedPeerWindows inspects on-screen normal-layer windows via `CGWindowListCopyWindowInfo` and reports true
// when non-self application windows exist on screen while TCC Screen Recording is not granted to this process.
func MacHasRedactedPeerWindows() bool {
	if MacScreenRecordingGranted() {
		return false
	}
	if cgWindowListCopyWindowInfo == nil || cfArrayGetCount == nil || cfArrayGetValueAtIndex == nil ||
		cfDictionaryGetValue == nil || cfNumberGetValue == nil || cfKeyWindowOwnerPID == 0 {
		return true
	}
	arr := cgWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly|kCGWindowListExcludeDesktopElements, 0)
	if arr == 0 {
		return true
	}
	defer cfRelease(arr)
	selfPID := int32(os.Getpid())
	n := cfArrayGetCount(arr)
	for i := 0; i < n; i++ {
		dict := cfArrayGetValueAtIndex(arr, i)
		if dict == 0 {
			continue
		}
		if cfKeyWindowLayer != 0 {
			var layer int32
			if lNum := cfDictionaryGetValue(dict, cfKeyWindowLayer); lNum != 0 {
				if cfNumberGetValue(lNum, kCFNumberSInt32Type, unsafe.Pointer(&layer)) && layer != 0 {
					continue
				}
			}
		}
		var pid int32
		if pNum := cfDictionaryGetValue(dict, cfKeyWindowOwnerPID); pNum != 0 {
			if cfNumberGetValue(pNum, kCFNumberSInt32Type, unsafe.Pointer(&pid)) && pid > 0 && pid != selfPID {
				return true
			}
		}
	}
	return false
}

func activeMacDisplayIDs() ([]uint32, uint32, error) {
	if err := ensureCoreGraphicsLoaded(); err != nil {
		return nil, 0, err
	}
	var ids [16]uint32
	var count uint32
	if rc := cgGetActiveDisplayList(uint32(len(ids)), &ids[0], &count); rc != 0 || count == 0 {
		mainID := cgMainDisplayID()
		if mainID == 0 {
			return nil, 0, errors.New("coregraphics: no active displays")
		}
		return []uint32{mainID}, mainID, nil
	}
	mainID := cgMainDisplayID()
	return ids[:min(int(count), len(ids))], mainID, nil
}

func macDisplayLogicalBounds(dID uint32) image.Rectangle {
	if cgDisplayBounds != nil {
		b := cgDisplayBounds(dID)
		x := int(math.Round(b.Origin.X))
		y := int(math.Round(b.Origin.Y))
		w := int(math.Round(b.Size.Width))
		h := int(math.Round(b.Size.Height))
		if w > 0 && h > 0 {
			return image.Rect(x, y, x+w, y+h)
		}
	}
	w := int(cgDisplayPixelsWide(dID))
	h := int(cgDisplayPixelsHigh(dID))
	if w > 0 && h > 0 {
		return image.Rect(0, 0, w, h)
	}
	return image.Rectangle{}
}

func discoverNativePlatformMonitors() []HostDisplay {
	ids, mainID, err := activeMacDisplayIDs()
	if err != nil || len(ids) == 0 {
		return nil
	}
	out := make([]HostDisplay, 0, len(ids))
	hasPrimary := false
	for idx, dID := range ids {
		bounds := macDisplayLogicalBounds(dID)
		if bounds.Dx() <= 0 || bounds.Dy() <= 0 {
			continue
		}
		isPrimary := dID == mainID
		if isPrimary {
			hasPrimary = true
		}
		out = append(out, HostDisplay{
			ID:      fmt.Sprintf("screen:%d", idx),
			Index:   idx,
			Name:    fmt.Sprintf("Display-%d", idx+1),
			Bounds:  bounds,
			Primary: isPrimary,
		})
	}
	if len(out) > 0 && !hasPrimary {
		out[0].Primary = true
	}
	return out
}

type nativePlatformGrabber struct {
	mu      sync.Mutex
	bufPool [2]*image.RGBA
	bufTurn int
}

func (g *nativePlatformGrabber) Close() {
	sckInvalidateDisplayCache()
}

func (g *nativePlatformGrabber) cgImageToPooledRGBA(cgImg uintptr) (*image.RGBA, bool) {
	w := int(cgImageGetWidth(cgImg))
	h := int(cgImageGetHeight(cgImg))
	bpr := int(cgImageGetBytesPerRow(cgImg))
	bpp := int(cgImageGetBitsPerPixel(cgImg))
	bInfo := cgImageGetBitmapInfo(cgImg)
	if w <= 0 || h <= 0 || bpp != 32 || bpr < w*4 {
		return nil, false
	}

	prov := cgImageGetDataProvider(cgImg)
	if prov == 0 {
		return nil, false
	}
	cfData := cgDataProviderCopyData(prov)
	if cfData == 0 {
		return nil, false
	}
	defer cfRelease(cfData)

	ptr := cfDataGetBytePtr(cfData)
	dataLen := cfDataGetLength(cfData)
	if ptr == nil || dataLen < (h-1)*bpr+w*4 {
		return nil, false
	}

	rawBytes := unsafe.Slice(ptr, dataLen)

	g.mu.Lock()
	slot := g.bufTurn & 1
	g.bufTurn++
	reuse := g.bufPool[slot]
	rgba, convErr := ConvertCoreGraphicsPixelBufferToRGBA(rawBytes, w, h, bpr, bInfo, reuse)
	if convErr == nil && rgba != nil {
		g.bufPool[slot] = rgba
	}
	g.mu.Unlock()

	if convErr != nil || rgba == nil {
		return nil, false
	}
	return rgba, true
}

func (g *nativePlatformGrabber) captureDisplay(targetKey string) (*image.RGBA, image.Rectangle, string, bool, error) {
	ids, mainID, err := activeMacDisplayIDs()
	if err != nil || len(ids) == 0 {
		return nil, image.Rectangle{}, "", false, nil
	}

	chosenID := mainID
	key := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(targetKey)), "screen:")
	if key != "" && key != "primary" && key != "all" {
		if idx, convErr := strconv.Atoi(key); convErr == nil && idx >= 0 && idx < len(ids) {
			chosenID = ids[idx]
		}
	}
	if chosenID == 0 {
		chosenID = ids[0]
	}
	logicalBounds := macDisplayLogicalBounds(chosenID)
	tccGranted := MacScreenRecordingGranted()

	// Tier 1 (macOS 14.0+ / 15.0+ Sequoia modern ScreenCaptureKit engine when TCC is granted):
	// Uses `SCScreenshotManager` with cached `SCContentFilter` + `SCStreamConfiguration` so macOS 15+
	// never drops third-party windows or triggers `CGDisplayCreateImage` deprecation prompts.
	if tccGranted && !strings.EqualFold(strings.TrimSpace(os.Getenv("MYDESK_MAC_SCK")), "0") {
		pixW := int(cgDisplayPixelsWide(chosenID))
		pixH := int(cgDisplayPixelsHigh(chosenID))
		if pixW <= 0 || pixH <= 0 {
			pixW, pixH = logicalBounds.Dx(), logicalBounds.Dy()
		}
		if sckImg, ok := sckCaptureDisplayCGImage(chosenID, pixW, pixH); ok && sckImg != 0 {
			rgba, convOK := g.cgImageToPooledRGBA(sckImg)
			cgImageRelease(sckImg)
			if convOK && rgba != nil {
				return rgba, logicalBounds, "screencapturekit", true, nil
			}
		}
	}

	// Tier 2 (macOS 13 Ventura primary & universal high-speed CoreGraphics fallback):
	cgImg := cgDisplayCreateImage(chosenID)
	if cgImg == 0 {
		return nil, logicalBounds, "", false, nil
	}
	defer cgImageRelease(cgImg)

	rgba, convOK := g.cgImageToPooledRGBA(cgImg)
	if !convOK || rgba == nil {
		return nil, logicalBounds, "", false, nil
	}
	backend := "coregraphics"
	if !tccGranted {
		backend = "coregraphics-tcc-redacted"
	}
	return rgba, logicalBounds, backend, true, nil
}

func (g *nativePlatformGrabber) CaptureRGBA(targetKey string, _ image.Rectangle) (*image.RGBA, image.Point, bool, error) {
	rgba, logicalBounds, _, ok, err := g.captureDisplay(targetKey)
	return rgba, logicalBounds.Min, ok, err
}

func (g *nativePlatformGrabber) CaptureEx(targetKey string, _ image.Rectangle, _ bool) (DesktopCaptureResult, bool, error) {
	rgba, logicalBounds, backend, ok, err := g.captureDisplay(targetKey)
	if !ok || err != nil || rgba == nil {
		return DesktopCaptureResult{Origin: logicalBounds.Min, LogicalBounds: logicalBounds}, ok, err
	}
	b := rgba.Bounds()
	return DesktopCaptureResult{
		RGBA:          rgba,
		Width:         b.Dx(),
		Height:        b.Dy(),
		Origin:        logicalBounds.Min,
		LogicalBounds: logicalBounds,
		Backend:       backend,
	}, true, nil
}
