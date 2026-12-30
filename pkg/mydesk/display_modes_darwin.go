// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin && (amd64 || arm64)

/**
 * @file display_modes_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) macOS Quartz `CoreGraphics` Retina HiDPI & native display mode discovery
 *        (`CGDisplayCopyAllDisplayModes` with `kCGDisplayShowDuplicateLowResolutionModes`) and live session
 *        mode switching (`CGBeginDisplayConfiguration` / `CGConfigureDisplayWithDisplayMode`).
 * @ingroup mydesk
 */
package mydesk

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

const kCGConfigureForSession uint32 = 1

var (
	macModesOnce   sync.Once
	macModesOK     bool
	macModesCallMu sync.Mutex

	macCachedModesDispID uint32
	macCachedModesAt     time.Time
	macCachedModesList   []ResolutionMode

	dmCGMainDisplayID                 func() uint32
	dmCGGetActiveDisplayList          func(maxDisplays uint32, activeDisplays *uint32, displayCount *uint32) int32
	dmCGDisplayCopyAllDisplayModes    func(display uint32, options uintptr) uintptr
	dmCGDisplayModeGetWidth           func(mode uintptr) uintptr
	dmCGDisplayModeGetHeight          func(mode uintptr) uintptr
	dmCGDisplayModeGetPixelWidth      func(mode uintptr) uintptr
	dmCGDisplayModeGetPixelHeight     func(mode uintptr) uintptr
	dmCGDisplayModeGetRefreshRate     func(mode uintptr) float64
	dmCGDisplayModeGetIOFlags         func(mode uintptr) uint32
	dmCGDisplayModeIsUsableForDesktop func(mode uintptr) bool
	dmCGBeginDisplayConfiguration     func(config *uintptr) int32
	dmCGConfigureDisplayWithMode      func(config uintptr, display uint32, mode uintptr, options uintptr) int32
	dmCGCompleteDisplayConfiguration  func(config uintptr, option uint32) int32
	dmCGCancelDisplayConfiguration    func(config uintptr) int32

	dmCFArrayGetCount        func(arr uintptr) int
	dmCFArrayGetValueAtIndex func(arr uintptr, idx int) uintptr
	dmCFDictionaryCreate     func(allocator uintptr, keys *uintptr, values *uintptr, numValues int, keyCallBacks uintptr, valueCallBacks uintptr) uintptr
	dmCFRelease              func(cf uintptr)

	dmKeyShowDuplicateLowRes uintptr
	dmCFBooleanTrue          uintptr
	dmKeyTypeDictCallBacks   uintptr
	dmValTypeDictCallBacks   uintptr
)

func ensureMacDisplayModesLoaded() bool {
	macModesOnce.Do(func() {
		cgLib, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			cgLib, err = purego.Dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
			if err != nil {
				return
			}
		}
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}

		defer func() {
			if recover() != nil {
				macModesOK = false
			}
		}()

		purego.RegisterLibFunc(&dmCGMainDisplayID, cgLib, "CGMainDisplayID")
		purego.RegisterLibFunc(&dmCGGetActiveDisplayList, cgLib, "CGGetActiveDisplayList")
		purego.RegisterLibFunc(&dmCGDisplayCopyAllDisplayModes, cgLib, "CGDisplayCopyAllDisplayModes")
		purego.RegisterLibFunc(&dmCGDisplayModeGetWidth, cgLib, "CGDisplayModeGetWidth")
		purego.RegisterLibFunc(&dmCGDisplayModeGetHeight, cgLib, "CGDisplayModeGetHeight")
		purego.RegisterLibFunc(&dmCGDisplayModeGetPixelWidth, cgLib, "CGDisplayModeGetPixelWidth")
		purego.RegisterLibFunc(&dmCGDisplayModeGetPixelHeight, cgLib, "CGDisplayModeGetPixelHeight")
		purego.RegisterLibFunc(&dmCGDisplayModeGetRefreshRate, cgLib, "CGDisplayModeGetRefreshRate")
		purego.RegisterLibFunc(&dmCGDisplayModeGetIOFlags, cgLib, "CGDisplayModeGetIOFlags")
		purego.RegisterLibFunc(&dmCGBeginDisplayConfiguration, cgLib, "CGBeginDisplayConfiguration")
		purego.RegisterLibFunc(&dmCGConfigureDisplayWithMode, cgLib, "CGConfigureDisplayWithDisplayMode")
		purego.RegisterLibFunc(&dmCGCompleteDisplayConfiguration, cgLib, "CGCompleteDisplayConfiguration")
		purego.RegisterLibFunc(&dmCGCancelDisplayConfiguration, cgLib, "CGCancelDisplayConfiguration")
		if addr, sErr := purego.Dlsym(cgLib, "CGDisplayModeIsUsableForDesktopGUI"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&dmCGDisplayModeIsUsableForDesktop, addr)
		}

		purego.RegisterLibFunc(&dmCFArrayGetCount, cfLib, "CFArrayGetCount")
		purego.RegisterLibFunc(&dmCFArrayGetValueAtIndex, cfLib, "CFArrayGetValueAtIndex")
		purego.RegisterLibFunc(&dmCFDictionaryCreate, cfLib, "CFDictionaryCreate")
		purego.RegisterLibFunc(&dmCFRelease, cfLib, "CFRelease")

		if addr, sErr := purego.Dlsym(cgLib, "kCGDisplayShowDuplicateLowResolutionModes"); sErr == nil && addr != 0 {
			dmKeyShowDuplicateLowRes = **(**uintptr)(unsafe.Pointer(&addr))
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFBooleanTrue"); sErr == nil && addr != 0 {
			dmCFBooleanTrue = **(**uintptr)(unsafe.Pointer(&addr))
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFTypeDictionaryKeyCallBacks"); sErr == nil && addr != 0 {
			dmKeyTypeDictCallBacks = addr
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFTypeDictionaryValueCallBacks"); sErr == nil && addr != 0 {
			dmValTypeDictCallBacks = addr
		}
		macModesOK = true
	})
	return macModesOK
}

func resolveMacTargetDisplayID(sourceDisplay string) uint32 {
	var ids [16]uint32
	var count uint32
	if dmCGGetActiveDisplayList(uint32(len(ids)), &ids[0], &count) == 0 && count > 0 {
		key := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(sourceDisplay)), "screen:")
		if key != "" && key != "primary" && key != "all" {
			if idx, err := strconv.Atoi(key); err == nil && idx >= 0 && idx < int(count) && idx < len(ids) {
				return ids[idx]
			}
		}
	}
	return dmCGMainDisplayID()
}

func copyMacDisplayModesArray(displayID uint32) uintptr {
	var opts uintptr
	if dmKeyShowDuplicateLowRes != 0 && dmCFBooleanTrue != 0 &&
		dmKeyTypeDictCallBacks != 0 && dmValTypeDictCallBacks != 0 && dmCFDictionaryCreate != nil {
		k := dmKeyShowDuplicateLowRes
		v := dmCFBooleanTrue
		opts = dmCFDictionaryCreate(0, &k, &v, 1, dmKeyTypeDictCallBacks, dmValTypeDictCallBacks)
	}
	if opts != 0 && dmCFRelease != nil {
		defer dmCFRelease(opts)
	}
	return dmCGDisplayCopyAllDisplayModes(displayID, opts)
}

func enumerateRawMacDisplayModes(arr uintptr) []RawMacDisplayMode {
	n := dmCFArrayGetCount(arr)
	if n <= 0 {
		return nil
	}
	out := make([]RawMacDisplayMode, 0, n)
	for i := 0; i < n; i++ {
		m := dmCFArrayGetValueAtIndex(arr, i)
		if m == 0 {
			continue
		}
		usable := true
		if dmCGDisplayModeIsUsableForDesktop != nil {
			usable = dmCGDisplayModeIsUsableForDesktop(m)
		}
		out = append(out, RawMacDisplayMode{
			Index:     i,
			LogicalW:  int(dmCGDisplayModeGetWidth(m)),
			LogicalH:  int(dmCGDisplayModeGetHeight(m)),
			PixelW:    int(dmCGDisplayModeGetPixelWidth(m)),
			PixelH:    int(dmCGDisplayModeGetPixelHeight(m)),
			RefreshHz: dmCGDisplayModeGetRefreshRate(m),
			IOFlags:   dmCGDisplayModeGetIOFlags(m),
			IsUsable:  usable,
		})
	}
	return out
}

// ListHostDisplayModes enumerates macOS Quartz display modes (including Retina 2x HiDPI scaled modes),
// serialized and cached briefly to avoid concurrent SkyLight queries during initial viewer handshake.
func ListHostDisplayModes(sourceDisplay, _ string) (modes []ResolutionMode) {
	if !ensureMacDisplayModesLoaded() {
		return nil
	}
	defer func() {
		if recover() != nil {
			modes = nil
		}
	}()

	macModesCallMu.Lock()
	defer macModesCallMu.Unlock()

	dID := resolveMacTargetDisplayID(sourceDisplay)
	if dID == 0 {
		return nil
	}
	if dID == macCachedModesDispID && len(macCachedModesList) > 0 && time.Since(macCachedModesAt) < 2*time.Second {
		cp := make([]ResolutionMode, len(macCachedModesList))
		copy(cp, macCachedModesList)
		return cp
	}
	arr := copyMacDisplayModesArray(dID)
	if arr == 0 {
		return nil
	}
	defer dmCFRelease(arr)

	ranked := NormalizeAndRankMacDisplayModes(enumerateRawMacDisplayModes(arr))
	macCachedModesDispID = dID
	macCachedModesAt = time.Now()
	macCachedModesList = make([]ResolutionMode, len(ranked))
	copy(macCachedModesList, ranked)
	return ranked
}

// SwitchHostDisplayResolution switches the active macOS display mode for the current user session,
// preferring Retina 2x HiDPI backing modes whenever available for the requested dimensions.
func SwitchHostDisplayResolution(sourceDisplay, _ string, width, height int) (err error) {
	if !ensureMacDisplayModesLoaded() {
		return fmt.Errorf("mydesk darwin display: CoreGraphics display configuration unavailable")
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mydesk darwin display: mode switch recovered panic: %v", r)
		}
	}()

	macModesCallMu.Lock()
	defer macModesCallMu.Unlock()

	dID := resolveMacTargetDisplayID(sourceDisplay)
	if dID == 0 {
		return fmt.Errorf("mydesk darwin display: no active display found")
	}
	arr := copyMacDisplayModesArray(dID)
	if arr == 0 {
		return fmt.Errorf("mydesk darwin display: CGDisplayCopyAllDisplayModes returned nil")
	}
	defer dmCFRelease(arr)

	raw := enumerateRawMacDisplayModes(arr)
	bestIdx, ok := SelectBestMacDisplayModeIndex(raw, width, height)
	if !ok {
		return fmt.Errorf("mydesk darwin display: unsupported macOS display mode %dx%d", width, height)
	}
	modeRef := dmCFArrayGetValueAtIndex(arr, bestIdx)
	if modeRef == 0 {
		return fmt.Errorf("mydesk darwin display: nil CGDisplayModeRef at index %d", bestIdx)
	}

	var cfg uintptr
	if rc := dmCGBeginDisplayConfiguration(&cfg); rc != 0 || cfg == 0 {
		return fmt.Errorf("mydesk darwin display: CGBeginDisplayConfiguration failed (CGError=%d)", rc)
	}
	if rc := dmCGConfigureDisplayWithMode(cfg, dID, modeRef, 0); rc != 0 {
		_ = dmCGCancelDisplayConfiguration(cfg)
		return fmt.Errorf("mydesk darwin display: CGConfigureDisplayWithDisplayMode failed (CGError=%d)", rc)
	}
	if rc := dmCGCompleteDisplayConfiguration(cfg, kCGConfigureForSession); rc != 0 {
		return fmt.Errorf("mydesk darwin display: CGCompleteDisplayConfiguration failed (CGError=%d)", rc)
	}
	macCachedModesAt = time.Time{}
	macCachedModesList = nil
	return nil
}
