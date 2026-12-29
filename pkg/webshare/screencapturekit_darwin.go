// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin && (amd64 || arm64)

/**
 * @file screencapturekit_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) macOS 14.0+ / 15.0+ `ScreenCaptureKit.framework` (`SCShareableContent` +
 *        `SCScreenshotManager`) in-process display capturer via `ebitengine/purego` using heap-safe
 *        `__NSGlobalBlock__` Objective-C completion blocks, in-flight callback barriers, `NSAutoreleasePool`,
 *        and full Retina HiDPI `pointPixelScale` backing-pixel capture.
 * @ingroup webshare
 */
package webshare

import (
	"structs"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

const (
	sckBlockIsGlobal     int32 = 1 << 28
	sckBlockHasSignature int32 = 1 << 30
)

type sckBlockDesc struct {
	_         structs.HostLayout
	reserved  uintptr
	size      uintptr
	signature *byte
}

type sckGlobalBlock struct {
	_          structs.HostLayout
	isa        uintptr
	flags      int32
	reserved   int32
	invoke     uintptr
	descriptor *sckBlockDesc
}

var (
	sckInitOnce  sync.Once
	sckSupported bool

	clsSCShareableContent    objc.Class
	clsSCContentFilter       objc.Class
	clsSCStreamConfiguration objc.Class
	clsSCScreenshotManager   objc.Class
	clsNSArray               objc.Class
	clsNSAutoreleasePool     objc.Class

	selRespondsToSelector                  objc.SEL
	selAlloc                               objc.SEL
	selInit                                objc.SEL
	selRetain                              objc.SEL
	selRelease                             objc.SEL
	selDrain                               objc.SEL
	selArray                               objc.SEL
	selCount                               objc.SEL
	selObjectAtIndex                       objc.SEL
	selDisplays                            objc.SEL
	selDisplayID                           objc.SEL
	selWidth                               objc.SEL
	selHeight                              objc.SEL
	selPointPixelScale                     objc.SEL
	selInitWithDisplayExcludingWindows     objc.SEL
	selSetWidth                            objc.SEL
	selSetHeight                           objc.SEL
	selSetShowsCursor                      objc.SEL
	selSetScalesToFit                      objc.SEL
	selGetShareableContentExcludingDesktop objc.SEL
	selCaptureImageWithFilter              objc.SEL

	sckBlockSig = [...]byte{'v', '@', '?', '@', '@', 0}

	sckShareableDesc  sckBlockDesc
	sckShareableBlock sckGlobalBlock
	sckCaptureDesc    sckBlockDesc
	sckCaptureBlock   sckGlobalBlock

	sckCallMu    sync.Mutex
	sckShareSlot = newSCKCallbackSlot(func(ptr uintptr) {
		if ptr != 0 && selRelease != 0 {
			objc.ID(ptr).Send(selRelease)
		}
	})
	sckCapSlot = newSCKCallbackSlot(func(ptr uintptr) {
		if ptr != 0 && cgImageRelease != nil {
			cgImageRelease(ptr)
		}
	})

	sckCacheDisplayID uint32
	sckCacheReqW      int
	sckCacheReqH      int
	sckCacheFilter    objc.ID
	sckCacheCfg       objc.ID
)

func onSCKShareableComplete(_ uintptr, content uintptr, errObj uintptr) {
	var retained uintptr
	if content != 0 && errObj == 0 {
		_ = objc.ID(content).Send(selRetain)
		retained = content
	}
	sckShareSlot.Complete(retained)
}

func onSCKCaptureImageComplete(_ uintptr, cgImg uintptr, errObj uintptr) {
	var retained uintptr
	if cgImg != 0 && errObj == 0 && cgImageRetain != nil {
		retained = cgImageRetain(cgImg)
	}
	sckCapSlot.Complete(retained)
}

func sckPushAutoreleasePool() objc.ID {
	if clsNSAutoreleasePool == 0 || selAlloc == 0 || selInit == 0 || selDrain == 0 {
		return 0
	}
	return objc.ID(clsNSAutoreleasePool).Send(selAlloc).Send(selInit)
}

func sckDrainAutoreleasePool(pool objc.ID) {
	if pool != 0 && selDrain != 0 {
		pool.Send(selDrain)
	}
}

func ensureScreenCaptureKitLoaded() bool {
	sckInitOnce.Do(func() {
		if ensureCoreGraphicsLoaded() != nil {
			return
		}
		_, err := purego.Dlopen("/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		_, _ = purego.Dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)

		defer func() {
			if recover() != nil {
				sckSupported = false
			}
		}()

		globalBlockClass := uintptr(objc.GetClass("__NSGlobalBlock__"))
		if globalBlockClass == 0 {
			return
		}

		clsSCShareableContent = objc.GetClass("SCShareableContent")
		clsSCContentFilter = objc.GetClass("SCContentFilter")
		clsSCStreamConfiguration = objc.GetClass("SCStreamConfiguration")
		clsSCScreenshotManager = objc.GetClass("SCScreenshotManager")
		clsNSArray = objc.GetClass("NSArray")
		clsNSAutoreleasePool = objc.GetClass("NSAutoreleasePool")
		if clsSCShareableContent == 0 || clsSCContentFilter == 0 ||
			clsSCStreamConfiguration == 0 || clsSCScreenshotManager == 0 || clsNSArray == 0 {
			return
		}

		selRespondsToSelector = objc.RegisterName("respondsToSelector:")
		selAlloc = objc.RegisterName("alloc")
		selInit = objc.RegisterName("init")
		selRetain = objc.RegisterName("retain")
		selRelease = objc.RegisterName("release")
		selDrain = objc.RegisterName("drain")
		selArray = objc.RegisterName("array")
		selCount = objc.RegisterName("count")
		selObjectAtIndex = objc.RegisterName("objectAtIndex:")
		selDisplays = objc.RegisterName("displays")
		selDisplayID = objc.RegisterName("displayID")
		selWidth = objc.RegisterName("width")
		selHeight = objc.RegisterName("height")
		selPointPixelScale = objc.RegisterName("pointPixelScale")
		selInitWithDisplayExcludingWindows = objc.RegisterName("initWithDisplay:excludingWindows:")
		selSetWidth = objc.RegisterName("setWidth:")
		selSetHeight = objc.RegisterName("setHeight:")
		selSetShowsCursor = objc.RegisterName("setShowsCursor:")
		selSetScalesToFit = objc.RegisterName("setScalesToFit:")
		selGetShareableContentExcludingDesktop = objc.RegisterName("getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:")
		selCaptureImageWithFilter = objc.RegisterName("captureImageWithFilter:configuration:completionHandler:")

		// SCScreenshotManager.captureImageWithFilter:configuration:completionHandler: requires macOS 14.0+
		if objc.Send[bool](objc.ID(clsSCScreenshotManager), selRespondsToSelector, selCaptureImageWithFilter) == false {
			return
		}

		sckShareableDesc = sckBlockDesc{
			size:      unsafe.Sizeof(sckGlobalBlock{}),
			signature: &sckBlockSig[0],
		}
		sckShareableBlock = sckGlobalBlock{
			isa:        globalBlockClass,
			flags:      sckBlockIsGlobal | sckBlockHasSignature,
			invoke:     purego.NewCallback(onSCKShareableComplete),
			descriptor: &sckShareableDesc,
		}

		sckCaptureDesc = sckBlockDesc{
			size:      unsafe.Sizeof(sckGlobalBlock{}),
			signature: &sckBlockSig[0],
		}
		sckCaptureBlock = sckGlobalBlock{
			isa:        globalBlockClass,
			flags:      sckBlockIsGlobal | sckBlockHasSignature,
			invoke:     purego.NewCallback(onSCKCaptureImageComplete),
			descriptor: &sckCaptureDesc,
		}

		sckSupported = true
	})
	return sckSupported
}

func sckReleaseCachedFilterLocked() {
	if sckCacheFilter != 0 {
		sckCacheFilter.Send(selRelease)
		sckCacheFilter = 0
	}
	if sckCacheCfg != 0 {
		sckCacheCfg.Send(selRelease)
		sckCacheCfg = 0
	}
	sckCacheDisplayID = 0
	sckCacheReqW = 0
	sckCacheReqH = 0
}

func sckInvalidateDisplayCache() {
	sckCallMu.Lock()
	sckReleaseCachedFilterLocked()
	sckCallMu.Unlock()
}

func sckEnsureFilterLocked(displayID uint32, reqPixW, reqPixH int) bool {
	if sckCacheFilter != 0 && sckCacheCfg != 0 && sckCacheDisplayID == displayID && sckCacheReqW == reqPixW && sckCacheReqH == reqPixH {
		return true
	}
	pool := sckPushAutoreleasePool()
	defer sckDrainAutoreleasePool(pool)

	sckReleaseCachedFilterLocked()

	call, ok := sckShareSlot.TryBegin()
	if !ok {
		return false
	}
	objc.ID(clsSCShareableContent).Send(
		selGetShareableContentExcludingDesktop,
		false,
		true,
		uintptr(unsafe.Pointer(&sckShareableBlock)),
	)

	res, ok := sckShareSlot.Wait(call, 350*time.Millisecond)
	if !ok || res == 0 {
		return false
	}
	content := objc.ID(res)
	defer content.Send(selRelease)

	displays := content.Send(selDisplays)
	if displays == 0 {
		return false
	}
	cnt := int(objc.Send[uintptr](displays, selCount))
	if cnt <= 0 {
		return false
	}
	var targetDisp objc.ID
	for i := 0; i < cnt; i++ {
		d := displays.Send(selObjectAtIndex, uintptr(i))
		if d == 0 {
			continue
		}
		dID := objc.Send[uint32](d, selDisplayID)
		if dID == displayID || targetDisp == 0 {
			targetDisp = d
			if dID == displayID {
				break
			}
		}
	}
	if targetDisp == 0 {
		return false
	}

	var sckDispW, sckDispH int
	if selWidth != 0 && selHeight != 0 && objc.Send[bool](targetDisp, selRespondsToSelector, selWidth) {
		sckDispW = int(objc.Send[uintptr](targetDisp, selWidth))
		sckDispH = int(objc.Send[uintptr](targetDisp, selHeight))
	}

	emptyArr := objc.ID(clsNSArray).Send(selArray)
	filter := objc.ID(clsSCContentFilter).Send(selAlloc).Send(selInitWithDisplayExcludingWindows, targetDisp, emptyArr)
	if filter == 0 {
		return false
	}

	// Note: In Apple's `ScreenCaptureKit/SCStream.h`, `@property (nonatomic, readonly) float pointPixelScale;`
	// returns a 32-bit IEEE-754 `float` (`float32` in Go `objc.Send[float32]`), e.g. `2.0f` on Retina displays.
	ptScale := 1.0
	if selPointPixelScale != 0 && objc.Send[bool](filter, selRespondsToSelector, selPointPixelScale) {
		if s := float64(objc.Send[float32](filter, selPointPixelScale)); s >= 1.0 && s <= 8.0 {
			ptScale = s
		}
	}

	effW, effH := ResolveSCKBackingDimensions(reqPixW, reqPixH, sckDispW, sckDispH, ptScale)

	cfg := objc.ID(clsSCStreamConfiguration).Send(selAlloc).Send(selInit)
	if cfg == 0 {
		filter.Send(selRelease)
		return false
	}
	if effW > 0 && effH > 0 {
		cfg.Send(selSetWidth, uintptr(effW))
		cfg.Send(selSetHeight, uintptr(effH))
	}
	cfg.Send(selSetShowsCursor, false) // Out-of-band cursor channel handles cursor shape & hotspot cleanly
	if objc.Send[bool](cfg, selRespondsToSelector, selSetScalesToFit) {
		cfg.Send(selSetScalesToFit, false)
	}

	sckCacheDisplayID = displayID
	sckCacheReqW = reqPixW
	sckCacheReqH = reqPixH
	sckCacheFilter = filter
	sckCacheCfg = cfg
	return true
}

// sckCaptureDisplayCGImage captures a full-display Retina backing-pixel `CGImageRef` (with +1 retain count owned by caller)
// using macOS 14.0+ `ScreenCaptureKit` (`SCScreenshotManager`).
func sckCaptureDisplayCGImage(displayID uint32, pixW, pixH int) (uintptr, bool) {
	if !ensureScreenCaptureKitLoaded() {
		return 0, false
	}

	sckCallMu.Lock()
	defer sckCallMu.Unlock()

	pool := sckPushAutoreleasePool()
	defer sckDrainAutoreleasePool(pool)

	if !sckEnsureFilterLocked(displayID, pixW, pixH) {
		return 0, false
	}

	call, ok := sckCapSlot.TryBegin()
	if !ok {
		return 0, false
	}
	objc.ID(clsSCScreenshotManager).Send(
		selCaptureImageWithFilter,
		sckCacheFilter,
		sckCacheCfg,
		uintptr(unsafe.Pointer(&sckCaptureBlock)),
	)

	res, ok := sckCapSlot.Wait(call, 280*time.Millisecond)
	if !ok || res == 0 {
		sckReleaseCachedFilterLocked()
		return 0, false
	}
	return res, true
}
