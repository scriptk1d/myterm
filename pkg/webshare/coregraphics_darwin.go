//go:build darwin && (amd64 || arm64)

/**
 * @file coregraphics_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) in-process macOS `CoreGraphics.framework` + `CoreFoundation.framework`
 *        high-FPS physical display discovery and screen capturer via `ebitengine/purego`, aligning macOS
 *        MyDesk & WebShare screen capture to 30-60 FPS without spawning `/usr/sbin/screencapture` disk jobs.
 * @ingroup webshare
 */
package webshare

import (
	"errors"
	"fmt"
	"image"
	"math"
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

var (
	cgInitOnce sync.Once
	cgInitErr  error

	cgMainDisplayID        func() uint32
	cgGetActiveDisplayList func(maxDisplays uint32, activeDisplays *uint32, displayCount *uint32) int32
	cgDisplayBounds        func(display uint32) cgRect
	cgDisplayPixelsWide    func(display uint32) uintptr
	cgDisplayPixelsHigh    func(display uint32) uintptr
	cgDisplayCreateImage   func(displayID uint32) uintptr
	cgImageRelease           func(image uintptr)
	cgImageGetWidth          func(image uintptr) uintptr
	cgImageGetHeight         func(image uintptr) uintptr
	cgImageGetBytesPerRow    func(image uintptr) uintptr
	cgImageGetBitsPerPixel   func(image uintptr) uintptr
	cgImageGetBitmapInfo     func(image uintptr) uint32
	cgImageGetDataProvider   func(image uintptr) uintptr
	cgDataProviderCopyData   func(provider uintptr) uintptr
	cfDataGetBytePtr         func(theData uintptr) *byte
	cfDataGetLength          func(theData uintptr) int
	cfRelease                func(cf uintptr)
)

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
		purego.RegisterLibFunc(&cgImageRelease, cgLib, "CGImageRelease")
		purego.RegisterLibFunc(&cgImageGetWidth, cgLib, "CGImageGetWidth")
		purego.RegisterLibFunc(&cgImageGetHeight, cgLib, "CGImageGetHeight")
		purego.RegisterLibFunc(&cgImageGetBytesPerRow, cgLib, "CGImageGetBytesPerRow")
		purego.RegisterLibFunc(&cgImageGetBitsPerPixel, cgLib, "CGImageGetBitsPerPixel")
		purego.RegisterLibFunc(&cgImageGetBitmapInfo, cgLib, "CGImageGetBitmapInfo")
		purego.RegisterLibFunc(&cgImageGetDataProvider, cgLib, "CGImageGetDataProvider")
		purego.RegisterLibFunc(&cgDataProviderCopyData, cgLib, "CGDataProviderCopyData")

		purego.RegisterLibFunc(&cfDataGetBytePtr, cfLib, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&cfDataGetLength, cfLib, "CFDataGetLength")
		purego.RegisterLibFunc(&cfRelease, cfLib, "CFRelease")
	})
	return cgInitErr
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

func (g *nativePlatformGrabber) Close() {}

func (g *nativePlatformGrabber) captureDisplay(targetKey string) (*image.RGBA, image.Rectangle, bool, error) {
	ids, mainID, err := activeMacDisplayIDs()
	if err != nil || len(ids) == 0 {
		// Fall back cleanly to `/usr/sbin/screencapture` CLI path if CoreGraphics symbols are unavailable
		return nil, image.Rectangle{}, false, nil
	}

	chosenID := mainID
	key := strings.TrimSpace(strings.ToLower(targetKey))
	if key != "" && key != "primary" && key != "all" {
		if idx, convErr := strconv.Atoi(key); convErr == nil && idx >= 0 && idx < len(ids) {
			chosenID = ids[idx]
		}
	}
	if chosenID == 0 {
		chosenID = ids[0]
	}
	logicalBounds := macDisplayLogicalBounds(chosenID)

	cgImg := cgDisplayCreateImage(chosenID)
	if cgImg == 0 {
		// Screen Recording TCC permission not yet granted or headless session -> let CLI fallback attempt/report
		return nil, logicalBounds, false, nil
	}
	defer cgImageRelease(cgImg)

	w := int(cgImageGetWidth(cgImg))
	h := int(cgImageGetHeight(cgImg))
	bpr := int(cgImageGetBytesPerRow(cgImg))
	bpp := int(cgImageGetBitsPerPixel(cgImg))
	bInfo := cgImageGetBitmapInfo(cgImg)
	if w <= 0 || h <= 0 || bpp != 32 || bpr < w*4 {
		return nil, logicalBounds, false, nil
	}

	prov := cgImageGetDataProvider(cgImg)
	if prov == 0 {
		return nil, logicalBounds, false, nil
	}
	cfData := cgDataProviderCopyData(prov)
	if cfData == 0 {
		return nil, logicalBounds, false, nil
	}
	defer cfRelease(cfData)

	ptr := cfDataGetBytePtr(cfData)
	dataLen := cfDataGetLength(cfData)
	if ptr == nil || dataLen < (h-1)*bpr+w*4 {
		return nil, logicalBounds, false, nil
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
		return nil, logicalBounds, false, nil
	}
	return rgba, logicalBounds, true, nil
}

func (g *nativePlatformGrabber) CaptureRGBA(targetKey string, _ image.Rectangle) (*image.RGBA, image.Point, bool, error) {
	rgba, logicalBounds, ok, err := g.captureDisplay(targetKey)
	return rgba, logicalBounds.Min, ok, err
}

func (g *nativePlatformGrabber) CaptureEx(targetKey string, _ image.Rectangle, _ bool) (DesktopCaptureResult, bool, error) {
	rgba, logicalBounds, ok, err := g.captureDisplay(targetKey)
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
		Backend:       "coregraphics",
	}, true, nil
}
