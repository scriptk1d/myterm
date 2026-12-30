// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin && (amd64 || arm64)

/**
 * @file screencapturekit_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) macOS 14.0+ / 15.0+ `ScreenCaptureKit.framework` (`SCShareableContent` +
 *        `SCScreenshotManager`) in-process display capturer via `ebitengine/purego` using heap-safe
 *        `__NSGlobalBlock__` Objective-C completion blocks, thread-pinned `objc_autoreleasePoolPush`/`Pop`
 *        synchronous scopes (never spanning Go channel waits), pre-registered typed `objc_msgSend` trampolines,
 *        32-bit BGRA pixel format enforcement, and full Retina HiDPI `pointPixelScale` backing-pixel capture.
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
	sckBlockIsGlobal     int32  = 1 << 28
	sckBlockHasSignature int32  = 1 << 30
	sckPixelFormat32BGRA uint32 = 0x42475241 // kCVPixelFormatType_32BGRA ('BGRA')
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

	sckAutoreleasePoolPush func() uintptr
	sckAutoreleasePoolPop  func(pool uintptr)

	// Pre-registered typed objc_msgSend trampolines (zero per-frame reflect.MakeFunc overhead and strict C ABI matching).
	sckMsgSendID         func(id objc.ID, sel objc.SEL) objc.ID
	sckMsgSendVoid       func(id objc.ID, sel objc.SEL)
	sckMsgSend1Uintptr   func(id objc.ID, sel objc.SEL, a0 uintptr) objc.ID
	sckMsgSend2ID        func(id objc.ID, sel objc.SEL, a0, a1 objc.ID) objc.ID
	sckMsgSendSetUintptr func(id objc.ID, sel objc.SEL, v uintptr)
	sckMsgSendSetUint32  func(id objc.ID, sel objc.SEL, v uint32)
	sckMsgSendSetBool    func(id objc.ID, sel objc.SEL, v bool)
	sckMsgSendResponds   func(id objc.ID, sel objc.SEL, target objc.SEL) bool
	sckMsgSendUintptr    func(id objc.ID, sel objc.SEL) uintptr
	sckMsgSendUint32     func(id objc.ID, sel objc.SEL) uint32
	sckMsgSendFloat32    func(id objc.ID, sel objc.SEL) float32
	sckMsgSendShareable  func(id objc.ID, sel objc.SEL, exclDesktop bool, onScreenOnly bool, handler uintptr)
	sckMsgSendCapImage   func(id objc.ID, sel objc.SEL, filter objc.ID, cfg objc.ID, handler uintptr)

	clsSCShareableContent    objc.Class
	clsSCContentFilter       objc.Class
	clsSCStreamConfiguration objc.Class
	clsSCScreenshotManager   objc.Class
	clsNSArray               objc.Class

	selRespondsToSelector                  objc.SEL
	selAlloc                               objc.SEL
	selInit                                objc.SEL
	selRetain                              objc.SEL
	selRelease                             objc.SEL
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
	selSetPixelFormat                      objc.SEL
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
		if ptr != 0 && selRelease != 0 && sckMsgSendVoid != nil {
			defer func() { _ = recover() }()
			sckMsgSendVoid(objc.ID(ptr), selRelease)
		}
	})
	sckCapSlot = newSCKCallbackSlot(func(ptr uintptr) {
		if ptr != 0 && cgImageRelease != nil {
			defer func() { _ = recover() }()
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
	defer func() { _ = recover() }()
	var retained uintptr
	if content != 0 && errObj == 0 && sckMsgSendID != nil && selRetain != 0 {
		_ = sckMsgSendID(objc.ID(content), selRetain)
		retained = content
	}
	sckShareSlot.Complete(retained)
}

func onSCKCaptureImageComplete(_ uintptr, cgImg uintptr, errObj uintptr) {
	defer func() { _ = recover() }()
	var retained uintptr
	if cgImg != 0 && errObj == 0 && cgImageRetain != nil {
		retained = cgImageRetain(cgImg)
	}
	sckCapSlot.Complete(retained)
}

func ensureScreenCaptureKitLoaded() bool {
	sckInitOnce.Do(func() {
		if ensureCoreGraphicsLoaded() != nil {
			return
		}
		objcLib, err := purego.Dlopen("/usr/lib/libobjc.A.dylib", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		_, err = purego.Dlopen("/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		_, _ = purego.Dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)

		defer func() {
			if recover() != nil {
				sckSupported = false
			}
		}()

		msgSendAddr, err := purego.Dlsym(objcLib, "objc_msgSend")
		if err != nil || msgSendAddr == 0 {
			return
		}
		purego.RegisterFunc(&sckMsgSendID, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendVoid, msgSendAddr)
		purego.RegisterFunc(&sckMsgSend1Uintptr, msgSendAddr)
		purego.RegisterFunc(&sckMsgSend2ID, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendSetUintptr, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendSetUint32, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendSetBool, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendResponds, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendUintptr, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendUint32, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendFloat32, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendShareable, msgSendAddr)
		purego.RegisterFunc(&sckMsgSendCapImage, msgSendAddr)

		if pushAddr, pErr := purego.Dlsym(objcLib, "objc_autoreleasePoolPush"); pErr == nil && pushAddr != 0 {
			purego.RegisterFunc(&sckAutoreleasePoolPush, pushAddr)
		}
		if popAddr, pErr := purego.Dlsym(objcLib, "objc_autoreleasePoolPop"); pErr == nil && popAddr != 0 {
			purego.RegisterFunc(&sckAutoreleasePoolPop, popAddr)
		}

		globalBlockClass := uintptr(objc.GetClass("__NSGlobalBlock__"))
		if globalBlockClass == 0 {
			return
		}

		clsSCShareableContent = objc.GetClass("SCShareableContent")
		clsSCContentFilter = objc.GetClass("SCContentFilter")
		clsSCStreamConfiguration = objc.GetClass("SCStreamConfiguration")
		clsSCScreenshotManager = objc.GetClass("SCScreenshotManager")
		clsNSArray = objc.GetClass("NSArray")
		if clsSCShareableContent == 0 || clsSCContentFilter == 0 ||
			clsSCStreamConfiguration == 0 || clsSCScreenshotManager == 0 || clsNSArray == 0 {
			return
		}

		selRespondsToSelector = objc.RegisterName("respondsToSelector:")
		selAlloc = objc.RegisterName("alloc")
		selInit = objc.RegisterName("init")
		selRetain = objc.RegisterName("retain")
		selRelease = objc.RegisterName("release")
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
		selSetPixelFormat = objc.RegisterName("setPixelFormat:")
		selSetShowsCursor = objc.RegisterName("setShowsCursor:")
		selSetScalesToFit = objc.RegisterName("setScalesToFit:")
		selGetShareableContentExcludingDesktop = objc.RegisterName("getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:")
		selCaptureImageWithFilter = objc.RegisterName("captureImageWithFilter:configuration:completionHandler:")

		var ok bool
		_ = runThreadPinnedObjCScope(defaultSCKObjCPoolHooks(sckAutoreleasePoolPush, sckAutoreleasePoolPop), func() {
			// SCScreenshotManager.captureImageWithFilter:configuration:completionHandler: requires macOS 14.0+
			ok = sckMsgSendResponds(objc.ID(clsSCScreenshotManager), selRespondsToSelector, selCaptureImageWithFilter)
		})
		if !ok {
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
	if sckCacheFilter != 0 && sckMsgSendVoid != nil && selRelease != 0 {
		sckMsgSendVoid(sckCacheFilter, selRelease)
		sckCacheFilter = 0
	}
	if sckCacheCfg != 0 && sckMsgSendVoid != nil && selRelease != 0 {
		sckMsgSendVoid(sckCacheCfg, selRelease)
		sckCacheCfg = 0
	}
	sckCacheDisplayID = 0
	sckCacheReqW = 0
	sckCacheReqH = 0
}

func sckInvalidateDisplayCache() {
	sckCallMu.Lock()
	if sckSupported {
		_ = runThreadPinnedObjCScope(defaultSCKObjCPoolHooks(sckAutoreleasePoolPush, sckAutoreleasePoolPop), sckReleaseCachedFilterLocked)
	}
	sckCallMu.Unlock()
}

func sckBuildFilterFromContentLocked(contentPtr uintptr, displayID uint32, reqPixW, reqPixH int) bool {
	content := objc.ID(contentPtr)
	if content == 0 {
		return false
	}
	defer sckMsgSendVoid(content, selRelease)

	displays := sckMsgSendID(content, selDisplays)
	if displays == 0 {
		return false
	}
	cnt := int(sckMsgSendUintptr(displays, selCount))
	if cnt <= 0 {
		return false
	}
	var targetDisp objc.ID
	for i := 0; i < cnt; i++ {
		d := sckMsgSend1Uintptr(displays, selObjectAtIndex, uintptr(i))
		if d == 0 {
			continue
		}
		dID := sckMsgSendUint32(d, selDisplayID)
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
	if selWidth != 0 && selHeight != 0 && sckMsgSendResponds(targetDisp, selRespondsToSelector, selWidth) {
		sckDispW = int(sckMsgSendUintptr(targetDisp, selWidth))
		sckDispH = int(sckMsgSendUintptr(targetDisp, selHeight))
	}

	emptyArr := sckMsgSendID(objc.ID(clsNSArray), selArray)
	filterAlloc := sckMsgSendID(objc.ID(clsSCContentFilter), selAlloc)
	if filterAlloc == 0 {
		return false
	}
	filter := sckMsgSend2ID(filterAlloc, selInitWithDisplayExcludingWindows, targetDisp, emptyArr)
	if filter == 0 {
		return false
	}

	// In Apple's `ScreenCaptureKit/SCStream.h`, `@property (nonatomic, readonly) float pointPixelScale;`
	// returns a 32-bit IEEE-754 `float` (`float32`), e.g. `2.0f` on Retina displays.
	ptScale := 1.0
	if selPointPixelScale != 0 && sckMsgSendResponds(filter, selRespondsToSelector, selPointPixelScale) {
		if s := float64(sckMsgSendFloat32(filter, selPointPixelScale)); s >= 1.0 && s <= 8.0 {
			ptScale = s
		}
	}

	effW, effH := ResolveSCKBackingDimensions(reqPixW, reqPixH, sckDispW, sckDispH, ptScale)

	cfgAlloc := sckMsgSendID(objc.ID(clsSCStreamConfiguration), selAlloc)
	if cfgAlloc == 0 {
		sckMsgSendVoid(filter, selRelease)
		return false
	}
	cfg := sckMsgSendID(cfgAlloc, selInit)
	if cfg == 0 {
		sckMsgSendVoid(filter, selRelease)
		return false
	}
	if effW > 0 && effH > 0 {
		sckMsgSendSetUintptr(cfg, selSetWidth, uintptr(effW))
		sckMsgSendSetUintptr(cfg, selSetHeight, uintptr(effH))
	}
	if selSetPixelFormat != 0 && sckMsgSendResponds(cfg, selRespondsToSelector, selSetPixelFormat) {
		sckMsgSendSetUint32(cfg, selSetPixelFormat, sckPixelFormat32BGRA)
	}
	sckMsgSendSetBool(cfg, selSetShowsCursor, false)
	if sckMsgSendResponds(cfg, selRespondsToSelector, selSetScalesToFit) {
		sckMsgSendSetBool(cfg, selSetScalesToFit, false)
	}

	sckCacheDisplayID = displayID
	sckCacheReqW = reqPixW
	sckCacheReqH = reqPixH
	sckCacheFilter = filter
	sckCacheCfg = cfg
	return true
}

// sckCaptureDisplayCGImage captures a full-display Retina backing-pixel `CGImageRef` (with +1 retain count owned by caller)
// using macOS 14.0+ `ScreenCaptureKit` (`SCScreenshotManager`), strictly isolating thread-pinned autorelease pools
// from Go channel waits so `libobjc` `AutoreleasePoolPage` thread invariants are never violated.
func sckCaptureDisplayCGImage(displayID uint32, pixW, pixH int) (cgImg uintptr, ok bool) {
	if !ensureScreenCaptureKitLoaded() {
		return 0, false
	}
	defer func() {
		if recover() != nil {
			cgImg = 0
			ok = false
		}
	}()

	sckCallMu.Lock()
	defer sckCallMu.Unlock()

	hooks := defaultSCKObjCPoolHooks(sckAutoreleasePoolPush, sckAutoreleasePoolPop)
	return sckExecutePhasedCapture(sckPhasedCaptureOps{
		Hooks:        hooks,
		ShareSlot:    sckShareSlot,
		CapSlot:      sckCapSlot,
		ShareTimeout: 350 * time.Millisecond,
		CapTimeout:   280 * time.Millisecond,
		FilterCached: func() bool {
			return sckCacheFilter != 0 && sckCacheCfg != 0 &&
				sckCacheDisplayID == displayID && sckCacheReqW == pixW && sckCacheReqH == pixH
		},
		ReleaseFilter: sckReleaseCachedFilterLocked,
		DispatchShareable: func() bool {
			sckMsgSendShareable(
				objc.ID(clsSCShareableContent),
				selGetShareableContentExcludingDesktop,
				false,
				true,
				uintptr(unsafe.Pointer(&sckShareableBlock)),
			)
			return true
		},
		BuildFilter: func(shareableContent uintptr) bool {
			return sckBuildFilterFromContentLocked(shareableContent, displayID, pixW, pixH)
		},
		DispatchCapture: func() bool {
			if sckCacheFilter == 0 || sckCacheCfg == 0 {
				return false
			}
			sckMsgSendCapImage(
				objc.ID(clsSCScreenshotManager),
				selCaptureImageWithFilter,
				sckCacheFilter,
				sckCacheCfg,
				uintptr(unsafe.Pointer(&sckCaptureBlock)),
			)
			return true
		},
	})
}
