//go:build windows

/**
 * @file win_dxgi_windows.go
 * @brief Pure-Go (`CGO_ENABLED=0`) Direct3D 11 + `IDXGIOutput1::DuplicateOutput` (`DXGI Desktop Duplication`)
 *        high-FPS zero-DWM-stall screen capturer via direct COM vtable `syscall.SyscallN` invocation:
 *        - Zero `dwm.exe` compositor stall (eliminating `BitBlt(GetDC(0))` 25-45ms PCIe readback locks & browser VSync stutter),
 *        - Non-blocking `AcquireNextFrame` returning `Unchanged: true` (`0.0ms`, `0` PCIe bytes) when desktop pixels are idle,
 *        - Kernel-level `GetFrameMoveRects` & `GetFrameDirtyRects` with partial `CopySubresourceRegion` GPU staging DMA,
 *        - Out-of-band hardware pointer extraction (`GetFramePointerShape` + `PointerPosition`),
 *        - Automatic `ACCESS_LOST` re-duplication and instant per-frame fallback to Win32 GDI `BitBlt` when DXGI is unavailable.
 * @ingroup webshare
 */
package webshare

import (
	"golang.org/x/sys/windows"
	"errors"
	"encoding/binary"
	"fmt"
	"image"
	"syscall"
	"time"
	"unsafe"
)

const (
	d3dDriverTypeHardware uint32 = 1
	d3dSDKVersion         uint32 = 7

	d3dFeatureLevel11_1 uint32 = 0xb100
	d3dFeatureLevel11_0 uint32 = 0xb000
	d3dFeatureLevel10_1 uint32 = 0xa100
	d3dFeatureLevel10_0 uint32 = 0xa000

	d3d11CreateDeviceBGRA uint32 = 0x20

	dxgiFormatB8G8R8A8Unorm uint32 = 87
	d3d11UsageStaging       uint32 = 3
	d3d11CPUAccessRead      uint32 = 0x20000
	d3d11MapRead            uint32 = 1

	dxgiErrorNotFound              uint32 = 0x887A0002
	dxgiErrorUnsupported           uint32 = 0x887A0004
	dxgiErrorAccessLost            uint32 = 0x887A0026
	dxgiErrorWaitTimeout           uint32 = 0x887A0027
	dxgiErrorNotCurrentlyAvailable uint32 = 0x887A0022
	dxgiErrorSessionDisconnected   uint32 = 0x887A0028
	eAccessDenied                  uint32 = 0x80070005
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	d3d11DLL              = windows.NewLazySystemDLL("d3d11.dll")
	procD3D11CreateDevice = d3d11DLL.NewProc("D3D11CreateDevice")

	iidIDXGIDevice = winGUID{
		Data1: 0x54ec77fa, Data2: 0x1377, Data3: 0x44e6,
		Data4: [8]byte{0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c},
	}
	iidIDXGIOutput1 = winGUID{
		Data1: 0x00cddea8, Data2: 0x939b, Data3: 0x4b83,
		Data4: [8]byte{0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc},
	}
	iidID3D11Texture2D = winGUID{
		Data1: 0x6f15aaf2, Data2: 0xd208, Data3: 0x4e89,
		Data4: [8]byte{0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c},
	}
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type dxgiOutputDesc struct {
	DeviceName         [32]uint16
	DesktopCoordinates winRect
	AttachedToDesktop  int32
	Rotation           uint32
	Monitor            uintptr
}

type d3d11Texture2DDesc struct {
	Width          uint32
	Height         uint32
	MipLevels      uint32
	ArraySize      uint32
	Format         uint32
	SampleCount    uint32
	SampleQuality  uint32
	Usage          uint32
	BindFlags      uint32
	CPUAccessFlags uint32
	MiscFlags      uint32
}

type d3d11MappedSubresource struct {
	PData      unsafe.Pointer
	RowPitch   uint32
	DepthPitch uint32
}

type d3d11Box struct {
	Left   uint32
	Top    uint32
	Front  uint32
	Right  uint32
	Bottom uint32
	Back   uint32
}

type dxgiOutduplPointerPosition struct {
	Position winPoint
	Visible  int32
}

type dxgiOutduplFrameInfo struct {
	LastPresentTime           int64
	LastMouseUpdateTime       int64
	AccumulatedFrames         uint32
	RectsCoalesced            int32
	ProtectedContentMaskedOut int32
	PointerPosition           dxgiOutduplPointerPosition
	TotalMetadataBufferSize   uint32
	PointerShapeBufferSize    uint32
}

type dxgiOutduplMoveRect struct {
	SourcePoint     winPoint
	DestinationRect winRect
}

type dxgiOutduplPointerShapeInfo struct {
	Type    uint32
	Width   uint32
	Height  uint32
	Pitch   uint32
	HotSpot winPoint
}

type comObject struct {
	vtbl *[64]uintptr
}

func comPtr(obj *comObject) uintptr {
	return uintptr(unsafe.Pointer(obj))
}

func comMethodAddr(obj *comObject, slot int) uintptr {
	if obj == nil || obj.vtbl == nil || slot < 0 || slot >= len(obj.vtbl) {
		return 0
	}
	return obj.vtbl[slot]
}

func comQueryInterface(obj *comObject, iid *winGUID) (*comObject, uint32) {
	if obj == nil {
		return nil, 0x80004003
	}
	var out *comObject
	r, _, _ := syscall.SyscallN(
		comMethodAddr(obj, 0),
		comPtr(obj),
		uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(&out)),
	)
	return out, uint32(r)
}

func comRelease(obj **comObject) {
	if obj != nil && *obj != nil {
		ptr := *obj
		*obj = nil
		_, _, _ = syscall.SyscallN(comMethodAddr(ptr, 2), comPtr(ptr))
	}
}

// dxgiOutputGrabber maintains a persistent Direct3D 11 device, staging texture, and `IDXGIOutputDuplication`
// session for a single physical monitor output.
type dxgiOutputGrabber struct {
	device       *comObject // *ID3D11Device
	context      *comObject // *ID3D11DeviceContext
	dupl         *comObject // *IDXGIOutputDuplication
	stagingTex   *comObject // *ID3D11Texture2D
	stagingW     int
	stagingH     int
	activeOrigin image.Point
	activeWidth  int
	activeHeight int
	targetSig    string

	persistentRGBA *image.RGBA
	hasValidFrame  bool
	outRing        [3]*image.RGBA
	outRingIdx     int

	metaScratch  []byte
	shapeScratch []byte

	cursorRGBA    *image.RGBA
	cursorShapeID uint64
	cursorHotX    int
	cursorHotY    int
	cursorVisible bool
	cursorX       int
	cursorY       int

	retryNotBefore time.Time
}

func (d *dxgiOutputGrabber) Close() {
	d.releaseSession()
	d.persistentRGBA = nil
	d.hasValidFrame = false
	for i := range d.outRing {
		d.outRing[i] = nil
	}
}

func (d *dxgiOutputGrabber) releaseSession() {
	comRelease(&d.stagingTex)
	comRelease(&d.dupl)
	comRelease(&d.context)
	comRelease(&d.device)
	d.stagingW = 0
	d.stagingH = 0
	d.hasValidFrame = false
}

func (d *dxgiOutputGrabber) initForMonitor(targetSig string, desiredBounds image.Rectangle, monitorIndex int) error {
	d.releaseSession()
	if err := procD3D11CreateDevice.Find(); err != nil {
		return err
	}

	featureLevels := [4]uint32{
		d3dFeatureLevel11_1,
		d3dFeatureLevel11_0,
		d3dFeatureLevel10_1,
		d3dFeatureLevel10_0,
	}
	var dev *comObject
	var ctx *comObject
	var chosenFL uint32
	hr, _, _ := procD3D11CreateDevice.Call(
		0,
		uintptr(d3dDriverTypeHardware),
		0,
		uintptr(d3d11CreateDeviceBGRA),
		uintptr(unsafe.Pointer(&featureLevels[0])),
		uintptr(len(featureLevels)),
		uintptr(d3dSDKVersion),
		uintptr(unsafe.Pointer(&dev)),
		uintptr(unsafe.Pointer(&chosenFL)),
		uintptr(unsafe.Pointer(&ctx)),
	)
	if uint32(hr) != 0 || dev == nil || ctx == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: D3D11CreateDevice failed (hr=0x%08x)", uint32(hr))
	}

	dxgiDev, qhr := comQueryInterface(dev, &iidIDXGIDevice)
	if qhr != 0 || dxgiDev == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: QueryInterface(IDXGIDevice) failed (hr=0x%08x)", qhr)
	}
	defer comRelease(&dxgiDev)

	// IDXGIDevice::GetAdapter (slot 7)
	var adapter *comObject
	ahr, _, _ := syscall.SyscallN(
		comMethodAddr(dxgiDev, 7),
		comPtr(dxgiDev),
		uintptr(unsafe.Pointer(&adapter)),
	)
	if uint32(ahr) != 0 || adapter == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: GetAdapter failed (hr=0x%08x)", uint32(ahr))
	}
	defer comRelease(&adapter)

	// Enumerate outputs on the adapter to match desiredBounds or monitorIndex
	var chosenOutput *comObject
	var chosenDesc dxgiOutputDesc
	var firstOutput *comObject
	var firstDesc dxgiOutputDesc

	for outIdx := uint32(0); outIdx < 16; outIdx++ {
		var outPtr *comObject
		// IDXGIAdapter::EnumOutputs (slot 7)
		ehr, _, _ := syscall.SyscallN(
			comMethodAddr(adapter, 7),
			comPtr(adapter),
			uintptr(outIdx),
			uintptr(unsafe.Pointer(&outPtr)),
		)
		if uint32(ehr) == dxgiErrorNotFound || uint32(ehr) != 0 || outPtr == nil {
			break
		}
		var desc dxgiOutputDesc
		// IDXGIOutput::GetDesc (slot 7)
		ghr, _, _ := syscall.SyscallN(
			comMethodAddr(outPtr, 7),
			comPtr(outPtr),
			uintptr(unsafe.Pointer(&desc)),
		)
		if uint32(ghr) != 0 || desc.AttachedToDesktop == 0 {
			comRelease(&outPtr)
			continue
		}
		if firstOutput == nil {
			firstOutput = outPtr
			firstDesc = desc
			// Keep reference in firstOutput until matched
			outRect := image.Rect(int(desc.DesktopCoordinates.Left), int(desc.DesktopCoordinates.Top), int(desc.DesktopCoordinates.Right), int(desc.DesktopCoordinates.Bottom))
			if (!desiredBounds.Empty() && outRect == desiredBounds) || (desiredBounds.Empty() && int(outIdx) == monitorIndex) {
				chosenOutput = outPtr
				chosenDesc = desc
				firstOutput = nil
				break
			}
			continue
		}
		outRect := image.Rect(int(desc.DesktopCoordinates.Left), int(desc.DesktopCoordinates.Top), int(desc.DesktopCoordinates.Right), int(desc.DesktopCoordinates.Bottom))
		if (!desiredBounds.Empty() && outRect == desiredBounds) || (desiredBounds.Empty() && int(outIdx) == monitorIndex) {
			chosenOutput = outPtr
			chosenDesc = desc
			break
		}
		comRelease(&outPtr)
	}
	if chosenOutput == nil {
		chosenOutput = firstOutput
		chosenDesc = firstDesc
		firstOutput = nil
	}
	comRelease(&firstOutput)
	if chosenOutput == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return errors.New("dxgi: no attached desktop output found")
	}
	defer comRelease(&chosenOutput)

	// Rotation != DXGI_MODE_ROTATION_IDENTITY (1) -> fall back to GDI which auto-rotates screenDC
	if chosenDesc.Rotation != 0 && chosenDesc.Rotation != 1 {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: rotated output (%d) delegated to GDI", chosenDesc.Rotation)
	}

	out1, o1hr := comQueryInterface(chosenOutput, &iidIDXGIOutput1)
	if o1hr != 0 || out1 == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: QueryInterface(IDXGIOutput1) failed (hr=0x%08x)", o1hr)
	}
	defer comRelease(&out1)

	// IDXGIOutput1::DuplicateOutput (slot 22)
	var dupl *comObject
	dhr, _, _ := syscall.SyscallN(
		comMethodAddr(out1, 22),
		comPtr(out1),
		comPtr(dev),
		uintptr(unsafe.Pointer(&dupl)),
	)
	if uint32(dhr) != 0 || dupl == nil {
		comRelease(&ctx)
		comRelease(&dev)
		return fmt.Errorf("dxgi: DuplicateOutput failed (hr=0x%08x)", uint32(dhr))
	}

	w := int(chosenDesc.DesktopCoordinates.Right - chosenDesc.DesktopCoordinates.Left)
	h := int(chosenDesc.DesktopCoordinates.Bottom - chosenDesc.DesktopCoordinates.Top)
	if w <= 0 || h <= 0 {
		comRelease(&dupl)
		comRelease(&ctx)
		comRelease(&dev)
		return errors.New("dxgi: zero output dimensions")
	}

	d.device = dev
	d.context = ctx
	d.dupl = dupl
	d.activeOrigin = image.Pt(int(chosenDesc.DesktopCoordinates.Left), int(chosenDesc.DesktopCoordinates.Top))
	d.activeWidth = w
	d.activeHeight = h
	d.targetSig = targetSig
	d.hasValidFrame = false
	return nil
}

func (d *dxgiOutputGrabber) ensureStagingTexture(w, h int, format uint32) error {
	if d.stagingTex != nil && d.stagingW == w && d.stagingH == h {
		return nil
	}
	comRelease(&d.stagingTex)
	if format == 0 {
		format = dxgiFormatB8G8R8A8Unorm
	}
	desc := d3d11Texture2DDesc{
		Width:          uint32(w),
		Height:         uint32(h),
		MipLevels:      1,
		ArraySize:      1,
		Format:         format,
		SampleCount:    1,
		SampleQuality:  0,
		Usage:          d3d11UsageStaging,
		BindFlags:      0,
		CPUAccessFlags: d3d11CPUAccessRead,
		MiscFlags:      0,
	}
	var tex *comObject
	// ID3D11Device::CreateTexture2D (slot 5)
	hr, _, _ := syscall.SyscallN(
		comMethodAddr(d.device, 5),
		comPtr(d.device),
		uintptr(unsafe.Pointer(&desc)),
		0,
		uintptr(unsafe.Pointer(&tex)),
	)
	if uint32(hr) != 0 || tex == nil {
		return fmt.Errorf("dxgi: CreateTexture2D(%dx%d) failed (hr=0x%08x)", w, h, uint32(hr))
	}
	d.stagingTex = tex
	d.stagingW = w
	d.stagingH = h
	return nil
}

func (d *dxgiOutputGrabber) snapshotRingOutput() *image.RGBA {
	if d.persistentRGBA == nil {
		return nil
	}
	b := d.persistentRGBA.Bounds()
	w, h := b.Dx(), b.Dy()
	slot := d.outRingIdx % len(d.outRing)
	d.outRingIdx++
	out := d.outRing[slot]
	if out == nil || out.Rect.Dx() != w || out.Rect.Dy() != h {
		out = image.NewRGBA(image.Rect(0, 0, w, h))
		d.outRing[slot] = out
	}
	copy(out.Pix, d.persistentRGBA.Pix)
	return out
}

// Capture attempts a zero-DWM-stall DXGI Desktop Duplication capture for a single physical display.
// Returns `ok == false` whenever multi-monitor virtual union ("all") or GDI fallback should handle the frame.
func (d *dxgiOutputGrabber) Capture(
	targetKey string,
	bounds image.Rectangle,
	monitorIdx int,
	separateCursor bool,
	gdiCursorFallback func(bounds image.Rectangle) *HardwareCursorFrame,
) (res DesktopCaptureResult, ok bool) {
	if targetKey == "all" {
		return DesktopCaptureResult{}, false
	}
	now := time.Now()
	if now.Before(d.retryNotBefore) {
		return DesktopCaptureResult{}, false
	}

	sig := fmt.Sprintf("%s:%d:%d,%d-%d,%d", targetKey, monitorIdx, bounds.Min.X, bounds.Min.Y, bounds.Max.X, bounds.Max.Y)
	if d.dupl == nil || d.targetSig != sig {
		if err := d.initForMonitor(sig, bounds, monitorIdx); err != nil {
			d.retryNotBefore = now.Add(2 * time.Second)
			return DesktopCaptureResult{}, false
		}
	}

	waitMs := uint32(0)
	if !d.hasValidFrame {
		waitMs = 35 // Wait up to ~2 VSyncs on initial connection so first frame arrives via DXGI
	}

	var fi dxgiOutduplFrameInfo
	var deskRes *comObject
	// IDXGIOutputDuplication::AcquireNextFrame (slot 8)
	hrRaw, _, _ := syscall.SyscallN(
		comMethodAddr(d.dupl, 8),
		comPtr(d.dupl),
		uintptr(waitMs),
		uintptr(unsafe.Pointer(&fi)),
		uintptr(unsafe.Pointer(&deskRes)),
	)
	hr := uint32(hrRaw)

	if hr == dxgiErrorWaitTimeout {
		if !d.hasValidFrame || d.persistentRGBA == nil {
			// Initial frame hadn't repainted yet -> let GDI grab the initial static desktop immediately,
			// keeping our DXGI session warm for subsequent VSync updates!
			return DesktopCaptureResult{}, false
		}
		var cur *HardwareCursorFrame
		if separateCursor && gdiCursorFallback != nil {
			cur = gdiCursorFallback(image.Rect(d.activeOrigin.X, d.activeOrigin.Y, d.activeOrigin.X+d.activeWidth, d.activeOrigin.Y+d.activeHeight))
		}
		img := d.persistentRGBA
		if !separateCursor && cur != nil && cur.Visible {
			img = d.snapshotRingOutput()
			overlayCursorOntoRGBA(img, cur)
		}
		return DesktopCaptureResult{
			RGBA:      img,
			Width:     d.activeWidth,
			Height:    d.activeHeight,
			Origin:    d.activeOrigin,
			Backend:   "dxgi",
			Unchanged: separateCursor, // 0 desktop pixels changed!
			Cursor:    cur,
		}, true
	}

	if hr == dxgiErrorAccessLost || hr == dxgiErrorSessionDisconnected || hr == dxgiErrorNotCurrentlyAvailable || hr == eAccessDenied || hr != 0 || deskRes == nil {
		d.releaseSession()
		if hr == dxgiErrorNotCurrentlyAvailable || hr == dxgiErrorUnsupported || hr == eAccessDenied {
			d.retryNotBefore = now.Add(3 * time.Second)
		} else {
			d.retryNotBefore = now.Add(120 * time.Millisecond)
		}
		return DesktopCaptureResult{}, false
	}

	var frameReleased bool
	releaseFrameNow := func() {
		comRelease(&deskRes)
		if !frameReleased && d.dupl != nil {
			frameReleased = true
			// IDXGIOutputDuplication::ReleaseFrame (slot 14)
			_, _, _ = syscall.SyscallN(comMethodAddr(d.dupl, 14), comPtr(d.dupl))
		}
	}
	defer releaseFrameNow()

	// 1. Update DXGI hardware pointer position & shape metadata if reported
	if fi.LastMouseUpdateTime > 0 {
		d.cursorVisible = fi.PointerPosition.Visible != 0
		d.cursorX = int(fi.PointerPosition.Position.X)
		d.cursorY = int(fi.PointerPosition.Position.Y)
		if fi.PointerShapeBufferSize > 0 && fi.PointerShapeBufferSize <= 4*1024*1024 {
			if cap(d.shapeScratch) < int(fi.PointerShapeBufferSize) {
				d.shapeScratch = make([]byte, fi.PointerShapeBufferSize)
			} else {
				d.shapeScratch = d.shapeScratch[:fi.PointerShapeBufferSize]
			}
			var reqShape uint32
			var sInfo dxgiOutduplPointerShapeInfo
			// IDXGIOutputDuplication::GetFramePointerShape (slot 11)
			shr, _, _ := syscall.SyscallN(
				comMethodAddr(d.dupl, 11),
				comPtr(d.dupl),
				uintptr(len(d.shapeScratch)),
				uintptr(unsafe.Pointer(&d.shapeScratch[0])),
				uintptr(unsafe.Pointer(&reqShape)),
				uintptr(unsafe.Pointer(&sInfo)),
			)
			if uint32(shr) == 0 {
				if decoded := DecodeDXGIPointerShapeToRGBA(sInfo.Type, int(sInfo.Width), int(sInfo.Height), int(sInfo.Pitch), d.shapeScratch); decoded != nil {
					d.cursorRGBA = decoded
					d.cursorHotX = int(sInfo.HotSpot.X)
					d.cursorHotY = int(sInfo.HotSpot.Y)
					d.cursorShapeID = HashCursorRGBA64(decoded, d.cursorHotX, d.cursorHotY)
				}
			}
		}
	}

	// 2. Pointer-only DXGI update (`LastPresentTime == 0`) -> skip 11 MB PCIe texture readback completely!
	if fi.LastPresentTime == 0 && d.hasValidFrame && d.persistentRGBA != nil {
		releaseFrameNow()
		cur := d.buildCursorSnapshot(separateCursor, gdiCursorFallback)
		img := d.persistentRGBA
		if !separateCursor && cur != nil && cur.Visible {
			img = d.snapshotRingOutput()
			overlayCursorOntoRGBA(img, cur)
		}
		return DesktopCaptureResult{
			RGBA:      img,
			Width:     d.activeWidth,
			Height:    d.activeHeight,
			Origin:    d.activeOrigin,
			Backend:   "dxgi",
			Unchanged: separateCursor,
			Cursor:    cur,
		}, true
	}

	// 3. Extract DXGI MoveRects and DirtyRects metadata
	var moveRects []CapturedMoveRect
	var dirtyRects []image.Rectangle
	if fi.TotalMetadataBufferSize > 0 && fi.TotalMetadataBufferSize <= 8*1024*1024 {
		need := int(fi.TotalMetadataBufferSize)
		if cap(d.metaScratch) < need {
			d.metaScratch = make([]byte, need)
		} else {
			d.metaScratch = d.metaScratch[:need]
		}
		var moveBytesReq uint32
		// IDXGIOutputDuplication::GetFrameMoveRects (slot 10)
		mhr, _, _ := syscall.SyscallN(
			comMethodAddr(d.dupl, 10),
			comPtr(d.dupl),
			uintptr(len(d.metaScratch)),
			uintptr(unsafe.Pointer(&d.metaScratch[0])),
			uintptr(unsafe.Pointer(&moveBytesReq)),
		)
		const moveSize = 24 // sizeof(DXGI_OUTDUPL_MOVE_RECT): POINT(8) + RECT(16)
		if uint32(mhr) == 0 && int(moveBytesReq) >= moveSize && int(moveBytesReq) <= len(d.metaScratch) {
			cnt := int(moveBytesReq) / moveSize
			moveRects = make([]CapturedMoveRect, 0, cnt)
			for i := 0; i < cnt; i++ {
				off := i * moveSize
				sx := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+0 : off+4])))
				sy := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+4 : off+8])))
				left := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+8 : off+12])))
				top := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+12 : off+16])))
				right := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+16 : off+20])))
				bottom := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+20 : off+24])))
				dstR := image.Rect(left, top, right, bottom)
				if !dstR.Empty() {
					moveRects = append(moveRects, CapturedMoveRect{
						Src: image.Pt(sx, sy),
						Dst: dstR,
					})
				}
			}
		}

		var dirtyBytesReq uint32
		// IDXGIOutputDuplication::GetFrameDirtyRects (slot 9)
		dhr, _, _ := syscall.SyscallN(
			comMethodAddr(d.dupl, 9),
			comPtr(d.dupl),
			uintptr(len(d.metaScratch)),
			uintptr(unsafe.Pointer(&d.metaScratch[0])),
			uintptr(unsafe.Pointer(&dirtyBytesReq)),
		)
		const rectSize = 16 // sizeof(RECT): 4 * int32
		if uint32(dhr) == 0 && int(dirtyBytesReq) >= rectSize && int(dirtyBytesReq) <= len(d.metaScratch) {
			cnt := int(dirtyBytesReq) / rectSize
			dirtyRects = make([]image.Rectangle, 0, cnt)
			for i := 0; i < cnt; i++ {
				off := i * rectSize
				left := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+0 : off+4])))
				top := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+4 : off+8])))
				right := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+8 : off+12])))
				bottom := int(int32(binary.LittleEndian.Uint32(d.metaScratch[off+12 : off+16])))
				r := image.Rect(left, top, right, bottom)
				if !r.Empty() {
					dirtyRects = append(dirtyRects, r)
				}
			}
		}
	}

	// 4. Query ID3D11Texture2D on deskRes and DMA-copy to CPU-readable staging texture
	tex2D, thr := comQueryInterface(deskRes, &iidID3D11Texture2D)
	if thr != 0 || tex2D == nil {
		d.releaseSession()
		return DesktopCaptureResult{}, false
	}
	defer comRelease(&tex2D)

	var texDesc d3d11Texture2DDesc
	// ID3D11Texture2D::GetDesc (slot 10)
	_, _, _ = syscall.SyscallN(comMethodAddr(tex2D, 10), comPtr(tex2D), uintptr(unsafe.Pointer(&texDesc)))
	w := int(texDesc.Width)
	h := int(texDesc.Height)
	if w <= 0 || h <= 0 || texDesc.Format != dxgiFormatB8G8R8A8Unorm {
		d.releaseSession()
		d.retryNotBefore = now.Add(3 * time.Second)
		return DesktopCaptureResult{}, false
	}
	d.activeWidth = w
	d.activeHeight = h

	if err := d.ensureStagingTexture(w, h, texDesc.Format); err != nil {
		d.releaseSession()
		return DesktopCaptureResult{}, false
	}

	if d.persistentRGBA == nil || d.persistentRGBA.Rect.Dx() != w || d.persistentRGBA.Rect.Dy() != h {
		d.persistentRGBA = image.NewRGBA(image.Rect(0, 0, w, h))
		d.hasValidFrame = false
	}

	// Decide partial `CopySubresourceRegion` vs full `CopyResource`
	var updateRects []image.Rectangle
	partialCopy := false
	if d.hasValidFrame && (len(dirtyRects) > 0 || len(moveRects) > 0) && len(dirtyRects)+len(moveRects) <= 48 {
		area := 0
		fullBounds := image.Rect(0, 0, w, h)
		for _, mr := range moveRects {
			c := mr.Dst.Intersect(fullBounds)
			if !c.Empty() {
				updateRects = append(updateRects, c)
				area += c.Dx() * c.Dy()
			}
		}
		for _, dr := range dirtyRects {
			c := dr.Intersect(fullBounds)
			if !c.Empty() {
				updateRects = append(updateRects, c)
				area += c.Dx() * c.Dy()
			}
		}
		if area > 0 && area*100 < w*h*55 {
			partialCopy = true
		}
	}

	if partialCopy {
		for _, ur := range updateRects {
			box := d3d11Box{
				Left:   uint32(ur.Min.X),
				Top:    uint32(ur.Min.Y),
				Front:  0,
				Right:  uint32(ur.Max.X),
				Bottom: uint32(ur.Max.Y),
				Back:   1,
			}
			// ID3D11DeviceContext::CopySubresourceRegion (slot 46)
			_, _, _ = syscall.SyscallN(
				comMethodAddr(d.context, 46),
				comPtr(d.context),
				comPtr(d.stagingTex),
				0,
				uintptr(ur.Min.X),
				uintptr(ur.Min.Y),
				0,
				comPtr(tex2D),
				0,
				uintptr(unsafe.Pointer(&box)),
			)
		}
	} else {
		// ID3D11DeviceContext::CopyResource (slot 47)
		_, _, _ = syscall.SyscallN(comMethodAddr(d.context, 47), comPtr(d.context), comPtr(d.stagingTex), comPtr(tex2D))
	}

	// Release the DWM desktop frame IMMEDIATELY before CPU mapping/unswizzling so DWM never waits on our CPU work!
	comRelease(&tex2D)
	releaseFrameNow()

	var mapped d3d11MappedSubresource
	// ID3D11DeviceContext::Map (slot 14)
	mhr, _, _ := syscall.SyscallN(
		comMethodAddr(d.context, 14),
		comPtr(d.context),
		comPtr(d.stagingTex),
		0,
		uintptr(d3d11MapRead),
		0,
		uintptr(unsafe.Pointer(&mapped)),
	)
	if uint32(mhr) != 0 || mapped.PData == nil || int(mapped.RowPitch) < w*4 {
		return DesktopCaptureResult{}, false
	}

	pitch := int(mapped.RowPitch)
	srcBytes := unsafe.Slice((*byte)(mapped.PData), (h-1)*pitch+w*4)
	if partialCopy {
		for _, ur := range updateRects {
			ConvertBGRAStrideRectToRGBA(d.persistentRGBA, srcBytes, w, h, pitch, ur)
		}
	} else {
		ConvertBGRAStrideToRGBA(d.persistentRGBA, srcBytes, w, h, pitch)
	}
	// ID3D11DeviceContext::Unmap (slot 15)
	_, _, _ = syscall.SyscallN(comMethodAddr(d.context, 15), comPtr(d.context), comPtr(d.stagingTex), 0)
	d.hasValidFrame = true

	cur := d.buildCursorSnapshot(separateCursor, gdiCursorFallback)
	outImg := d.snapshotRingOutput()
	if !separateCursor && cur != nil && cur.Visible {
		overlayCursorOntoRGBA(outImg, cur)
	}

	return DesktopCaptureResult{
		RGBA:      outImg,
		Width:     w,
		Height:    h,
		Origin:    d.activeOrigin,
		Backend:   "dxgi",
		Unchanged: false,
		MoveRects: moveRects,
		Cursor:    cur,
	}, true
}

func (d *dxgiOutputGrabber) buildCursorSnapshot(
	separateCursor bool,
	gdiCursorFallback func(bounds image.Rectangle) *HardwareCursorFrame,
) *HardwareCursorFrame {
	monBounds := image.Rect(d.activeOrigin.X, d.activeOrigin.Y, d.activeOrigin.X+d.activeWidth, d.activeOrigin.Y+d.activeHeight)
	if gdiCursorFallback != nil {
		if gCur := gdiCursorFallback(monBounds); gCur != nil {
			// Prefer live Win32 GetCursorInfo coordinates (sub-frame instant even when DXGI throttles pointer metadata)
			// while keeping DXGI's decoded cursor bitmap when available.
			if !gCur.Visible {
				return &HardwareCursorFrame{Visible: false}
			}
			if gCur.RGBA != nil {
				return gCur
			}
			if d.cursorRGBA != nil {
				return &HardwareCursorFrame{
					Visible: true,
					X:       gCur.X,
					Y:       gCur.Y,
					HotX:    d.cursorHotX,
					HotY:    d.cursorHotY,
					ShapeID: d.cursorShapeID,
					RGBA:    d.cursorRGBA,
				}
			}
		}
	}
	if !d.cursorVisible {
		if !separateCursor {
			return nil
		}
		return &HardwareCursorFrame{Visible: false}
	}
	rgba := d.cursorRGBA
	shapeID := d.cursorShapeID
	hotX, hotY := d.cursorHotX, d.cursorHotY
	if rgba == nil {
		rgba, shapeID = DefaultArrowCursorRGBA()
		hotX, hotY = 0, 0
	}
	return &HardwareCursorFrame{
		Visible: true,
		X:       d.cursorX,
		Y:       d.cursorY,
		HotX:    hotX,
		HotY:    hotY,
		ShapeID: shapeID,
		RGBA:    rgba,
	}
}

func overlayCursorOntoRGBA(dst *image.RGBA, cur *HardwareCursorFrame) {
	if dst == nil || cur == nil || !cur.Visible || cur.RGBA == nil {
		return
	}
	cb := cur.RGBA.Bounds()
	cw, ch := cb.Dx(), cb.Dy()
	ox := cur.X - cur.HotX
	oy := cur.Y - cur.HotY
	db := dst.Bounds()
	for y := 0; y < ch; y++ {
		dy := oy + y
		if dy < db.Min.Y || dy >= db.Max.Y {
			continue
		}
		for x := 0; x < cw; x++ {
			dx := ox + x
			if dx < db.Min.X || dx >= db.Max.X {
				continue
			}
			c := cur.RGBA.RGBAAt(cb.Min.X+x, cb.Min.Y+y)
			if c.A == 0 {
				continue
			}
			if c.A == 255 {
				dst.SetRGBA(dx, dy, c)
			} else {
				bg := dst.RGBAAt(dx, dy)
				a := uint32(c.A)
				inv := 255 - a
				p := (dy-dst.Rect.Min.Y)*dst.Stride + (dx-dst.Rect.Min.X)*4
				dst.Pix[p] = uint8((uint32(c.R)*a + uint32(bg.R)*inv) / 255)
				dst.Pix[p+1] = uint8((uint32(c.G)*a + uint32(bg.G)*inv) / 255)
				dst.Pix[p+2] = uint8((uint32(c.B)*a + uint32(bg.B)*inv) / 255)
				dst.Pix[p+3] = 0xFF
			}
		}
	}
}
