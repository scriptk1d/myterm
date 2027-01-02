// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build darwin && (amd64 || arm64)

/**
 * @file h264_vt_darwin.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) macOS built-in Apple `VideoToolbox.framework` hardware H.264
 *        encoder (`VTCompressionSession`) and direct-`NV12` (`'420v'`) hardware decoder
 *        (`VTDecompressionSession`) via `ebitengine/purego`.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	mdVTPixelFormat420v uint32  = 0x34323076 // kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ('420v' NV12)
	mdVTPixelFormat420f uint32  = 0x34323066 // kCVPixelFormatType_420YpCbCr8BiPlanarFullRange ('420f' NV12)
	mdCMCodecTypeH264   uint32  = 0x61766331 // kCMVideoCodecType_H264 ('avc1')
	mdCFNumberSInt32    uintptr = 3
)

type vtCMTime struct {
	Value     int64
	Timescale int32
	Flags     uint32
	Epoch     int64
}

type mdVTDecompCallbackRecord struct {
	decompressionOutputCallback uintptr
	decompressionOutputRefCon   uintptr
}

var (
	mdVTLoadOnce sync.Once
	mdVTLoadErr  error

	mdCFRelease          func(cf uintptr)
	mdCFNumberCreate     func(alloc uintptr, theType uintptr, valuePtr unsafe.Pointer) uintptr
	mdCFDictionaryCreate func(alloc uintptr, keys *uintptr, values *uintptr, numValues uintptr, keyCB uintptr, valCB uintptr) uintptr
	mdCFDictKeyCBs       uintptr
	mdCFDictValCBs       uintptr
	mdCFBooleanTrue      uintptr
	mdCFBooleanFalse     uintptr
	mdKeyCVPixelFormat   uintptr

	mdCMVideoFmtFromH264     func(alloc uintptr, paramSetCount uintptr, paramSetPointers *uintptr, paramSetSizes *uintptr, nalHeaderLen int32, formatDescOut *uintptr) int32
	mdCMVideoFmtGetH264Param func(videoDesc uintptr, paramIdx uintptr, ptrOut *uintptr, sizeOut *uintptr, countOut *uintptr, nalLenOut *int32) int32
	mdCMBlockBufCreateEmpty  func(alloc uintptr, memoryBlock uintptr, blockLen uintptr, blockAlloc uintptr, customSrc uintptr, offsetToData uintptr, dataLen uintptr, flags uint32, blockBufOut *uintptr) int32
	mdCMBlockBufReplaceBytes func(srcBytes *byte, dstBlock uintptr, offsetIntoDst uintptr, dataLen uintptr) int32
	mdCMBlockBufGetDataPtr   func(theBuffer uintptr, offset uintptr, lengthAtOffsetOut *uintptr, totalLengthOut *uintptr, dataPointerOut *uintptr) int32
	mdCMSampleBufCreateReady func(alloc uintptr, dataBuffer uintptr, formatDesc uintptr, numSamples uintptr, numSampleTiming uintptr, timingArray uintptr, numSampleSizes uintptr, sampleSizeArray *uintptr, sampleBufOut *uintptr) int32
	mdCMSampleBufGetDataBuf  func(sbuf uintptr) uintptr
	mdCMSampleBufGetFmtDesc  func(sbuf uintptr) uintptr

	mdVTDecompCreate func(alloc uintptr, videoFormatDesc uintptr, videoDecoderSpec uintptr, dstImageBufferAttrs uintptr, outputCallback uintptr, sessionOut *uintptr) int32
	mdVTDecompDecode func(session uintptr, sampleBuffer uintptr, decodeFlags uint32, sourceFrameRefCon uintptr, infoFlagsOut *uint32) int32
	mdVTDecompWait   func(session uintptr) int32
	mdVTDecompInval  func(session uintptr)

	mdVTCompCreate         func(alloc uintptr, width int32, height int32, codecType uint32, encSpec uintptr, srcAttrs uintptr, dataAlloc uintptr, outputCB uintptr, refCon uintptr, sessOut *uintptr) int32
	mdVTSessionSetProperty func(session uintptr, key uintptr, val uintptr) int32
	mdVTCompEncodeFrame    func(session uintptr, imageBuffer uintptr, pts vtCMTime, duration vtCMTime, frameProps uintptr, srcRefCon uintptr, infoFlagsOut *uint32) int32
	mdVTCompCompleteFrames func(session uintptr, completeUntilPTS vtCMTime) int32
	mdVTCompInval          func(session uintptr)

	mdKeyVTRealTime        uintptr
	mdKeyVTAllowReordering uintptr
	mdKeyVTAverageBitRate  uintptr
	mdKeyVTMaxKeyInterval  uintptr
	mdKeyVTForceKeyFrame   uintptr

	mdCVPixelBufCreate         func(alloc uintptr, width uintptr, height uintptr, pixFmt uint32, attrs uintptr, out *uintptr) int32
	mdCVPixelBufLock           func(pixelBuffer uintptr, lockFlags uint64) int32
	mdCVPixelBufUnlock         func(pixelBuffer uintptr, unlockFlags uint64) int32
	mdCVPixelBufGetWidth       func(pixelBuffer uintptr) uintptr
	mdCVPixelBufGetHeight      func(pixelBuffer uintptr) uintptr
	mdCVPixelBufGetBaseOfPlane func(pixelBuffer uintptr, planeIndex uintptr) uintptr
	mdCVPixelBufGetRowOfPlane  func(pixelBuffer uintptr, planeIndex uintptr) uintptr

	mdVTDecompCBPtr uintptr
	mdVTCompCBPtr   uintptr
	mdVTDecSlots    sync.Map // map[uintptr]*mdVTDecSlot
	mdVTEncSlots    sync.Map // map[uintptr]*mdVTEncSlot
	mdVTNextSlotID  atomic.Uintptr
)

type mdVTDecSlot struct {
	mu  sync.Mutex
	dst *YUVFrame
	out *YUVFrame
}

type mdVTEncSlot struct {
	mu     sync.Mutex
	annexB []byte
	gotIDR bool
}

func mdVTDecompCallback(_ uintptr, sourceFrameRefCon uintptr, status int32, _ uint32, imageBuffer uintptr, _, _ int64, _, _ int64) {
	if status != 0 || imageBuffer == 0 || sourceFrameRefCon == 0 {
		return
	}
	v, ok := mdVTDecSlots.Load(sourceFrameRefCon)
	if !ok {
		return
	}
	slot := v.(*mdVTDecSlot)
	if mdCVPixelBufLock(imageBuffer, 1) != 0 {
		return
	}
	defer mdCVPixelBufUnlock(imageBuffer, 1)

	w := int(mdCVPixelBufGetWidth(imageBuffer))
	h := int(mdCVPixelBufGetHeight(imageBuffer))
	yBase := mdCVPixelBufGetBaseOfPlane(imageBuffer, 0)
	uvBase := mdCVPixelBufGetBaseOfPlane(imageBuffer, 1)
	yStride := int(mdCVPixelBufGetRowOfPlane(imageBuffer, 0))
	uvStride := int(mdCVPixelBufGetRowOfPlane(imageBuffer, 1))
	if w > 0 && h > 0 && yBase != 0 && uvBase != 0 && yStride >= w && uvStride >= 2*((w+1)/2) {
		ySlice := unsafe.Slice((*byte)(mdCAddrToPtr(yBase)), yStride*h)
		uvSlice := unsafe.Slice((*byte)(mdCAddrToPtr(uvBase)), uvStride*((h+1)/2))
		slot.mu.Lock()
		slot.out = CopyNV12PlanesInto(slot.dst, w, h, ySlice, uvSlice, yStride, uvStride, YUVMatrixBT709, false)
		slot.mu.Unlock()
	}
}

func mdVTCompCallback(outputRefCon uintptr, _ uintptr, status int32, _ uint32, sampleBuffer uintptr) {
	if status != 0 || sampleBuffer == 0 || outputRefCon == 0 {
		return
	}
	v, ok := mdVTEncSlots.Load(outputRefCon)
	if !ok {
		return
	}
	slot := v.(*mdVTEncSlot)

	blockBuf := mdCMSampleBufGetDataBuf(sampleBuffer)
	if blockBuf == 0 {
		return
	}
	var lenAtOff, totalLen, dataPtr uintptr
	if mdCMBlockBufGetDataPtr(blockBuf, 0, &lenAtOff, &totalLen, &dataPtr) != 0 || dataPtr == 0 || totalLen == 0 {
		return
	}
	avcc := unsafe.Slice((*byte)(mdCAddrToPtr(dataPtr)), int(totalLen))

	slot.mu.Lock()
	defer slot.mu.Unlock()

	var sliceBuf []byte
	isIDR := false
	nalLenSize := 4
	fmtDesc := mdCMSampleBufGetFmtDesc(sampleBuffer)
	if fmtDesc != 0 {
		var hdrLen int32
		var paramCount uintptr
		if mdCMVideoFmtGetH264Param(fmtDesc, 0, nil, nil, &paramCount, &hdrLen) == 0 && hdrLen > 0 {
			nalLenSize = int(hdrLen)
		}
	}

	off := 0
	for off+nalLenSize <= len(avcc) {
		var nalLen int
		switch nalLenSize {
		case 4:
			nalLen = int(binary.BigEndian.Uint32(avcc[off : off+4]))
		case 2:
			nalLen = int(binary.BigEndian.Uint16(avcc[off : off+2]))
		case 1:
			nalLen = int(avcc[off])
		default:
			return
		}
		off += nalLenSize
		if nalLen <= 0 || off+nalLen > len(avcc) {
			break
		}
		nalBody := avcc[off : off+nalLen]
		off += nalLen
		if (nalBody[0] & 0x1f) == mdH264NALIDR {
			isIDR = true
		}
		sliceBuf = append(sliceBuf, 0, 0, 0, 1)
		sliceBuf = append(sliceBuf, nalBody...)
	}

	if isIDR && fmtDesc != 0 {
		var paramCount uintptr
		var hdrLen int32
		if mdCMVideoFmtGetH264Param(fmtDesc, 0, nil, nil, &paramCount, &hdrLen) == 0 {
			for idx := uintptr(0); idx < paramCount; idx++ {
				var pPtr, pSize uintptr
				if mdCMVideoFmtGetH264Param(fmtDesc, idx, &pPtr, &pSize, nil, nil) == 0 && pPtr != 0 && pSize > 0 {
					slot.annexB = append(slot.annexB, 0, 0, 0, 1)
					slot.annexB = append(slot.annexB, unsafe.Slice((*byte)(mdCAddrToPtr(pPtr)), int(pSize))...)
				}
			}
		}
		slot.gotIDR = true
	}
	slot.annexB = append(slot.annexB, sliceBuf...)
}

func ensureMDVideoToolboxLoaded() error {
	mdVTLoadOnce.Do(func() {
		cfH, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			mdVTLoadErr = err
			return
		}
		cmH, err := purego.Dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			mdVTLoadErr = err
			return
		}
		cvH, err := purego.Dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			mdVTLoadErr = err
			return
		}
		vtH, err := purego.Dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			mdVTLoadErr = err
			return
		}

		bind := func(h uintptr, dst any, sym string) bool {
			addr, sErr := purego.Dlsym(h, sym)
			if sErr != nil || addr == 0 {
				mdVTLoadErr = fmt.Errorf("missing macOS symbol %s", sym)
				return false
			}
			purego.RegisterFunc(dst, addr)
			return true
		}

		if !bind(cfH, &mdCFRelease, "CFRelease") ||
			!bind(cfH, &mdCFNumberCreate, "CFNumberCreate") ||
			!bind(cfH, &mdCFDictionaryCreate, "CFDictionaryCreate") ||
			!bind(cmH, &mdCMVideoFmtFromH264, "CMVideoFormatDescriptionCreateFromH264ParameterSets") ||
			!bind(cmH, &mdCMVideoFmtGetH264Param, "CMVideoFormatDescriptionGetH264ParameterSetsAtIndex") ||
			!bind(cmH, &mdCMBlockBufCreateEmpty, "CMBlockBufferCreateWithMemoryBlock") ||
			!bind(cmH, &mdCMBlockBufReplaceBytes, "CMBlockBufferReplaceDataBytes") ||
			!bind(cmH, &mdCMBlockBufGetDataPtr, "CMBlockBufferGetDataPointer") ||
			!bind(cmH, &mdCMSampleBufCreateReady, "CMSampleBufferCreateReady") ||
			!bind(cmH, &mdCMSampleBufGetDataBuf, "CMSampleBufferGetDataBuffer") ||
			!bind(cmH, &mdCMSampleBufGetFmtDesc, "CMSampleBufferGetFormatDescription") ||
			!bind(vtH, &mdVTDecompCreate, "VTDecompressionSessionCreate") ||
			!bind(vtH, &mdVTDecompDecode, "VTDecompressionSessionDecodeFrame") ||
			!bind(vtH, &mdVTDecompWait, "VTDecompressionSessionWaitForAsynchronousFrames") ||
			!bind(vtH, &mdVTDecompInval, "VTDecompressionSessionInvalidate") ||
			!bind(vtH, &mdVTCompCreate, "VTCompressionSessionCreate") ||
			!bind(vtH, &mdVTSessionSetProperty, "VTSessionSetProperty") ||
			!bind(vtH, &mdVTCompEncodeFrame, "VTCompressionSessionEncodeFrame") ||
			!bind(vtH, &mdVTCompCompleteFrames, "VTCompressionSessionCompleteFrames") ||
			!bind(vtH, &mdVTCompInval, "VTCompressionSessionInvalidate") ||
			!bind(cvH, &mdCVPixelBufCreate, "CVPixelBufferCreate") ||
			!bind(cvH, &mdCVPixelBufLock, "CVPixelBufferLockBaseAddress") ||
			!bind(cvH, &mdCVPixelBufUnlock, "CVPixelBufferUnlockBaseAddress") ||
			!bind(cvH, &mdCVPixelBufGetWidth, "CVPixelBufferGetWidth") ||
			!bind(cvH, &mdCVPixelBufGetHeight, "CVPixelBufferGetHeight") ||
			!bind(cvH, &mdCVPixelBufGetBaseOfPlane, "CVPixelBufferGetBaseAddressOfPlane") ||
			!bind(cvH, &mdCVPixelBufGetRowOfPlane, "CVPixelBufferGetBytesPerRowOfPlane") {
			return
		}

		derefSym := func(h uintptr, sym string) (uintptr, bool) {
			s, sErr := purego.Dlsym(h, sym)
			if sErr != nil || s == 0 {
				mdVTLoadErr = fmt.Errorf("missing constant %s", sym)
				return 0, false
			}
			return *(*uintptr)(mdCAddrToPtr(s)), true
		}

		kSym, e1 := purego.Dlsym(cfH, "kCFTypeDictionaryKeyCallBacks")
		vSym, e2 := purego.Dlsym(cfH, "kCFTypeDictionaryValueCallBacks")
		if e1 != nil || e2 != nil || kSym == 0 || vSym == 0 {
			mdVTLoadErr = errors.New("missing CFDictionary callbacks")
			return
		}
		mdCFDictKeyCBs = kSym
		mdCFDictValCBs = vSym

		var ok bool
		if mdCFBooleanTrue, ok = derefSym(cfH, "kCFBooleanTrue"); !ok {
			return
		}
		if mdCFBooleanFalse, ok = derefSym(cfH, "kCFBooleanFalse"); !ok {
			return
		}
		if mdKeyCVPixelFormat, ok = derefSym(cvH, "kCVPixelBufferPixelFormatTypeKey"); !ok {
			return
		}
		if mdKeyVTRealTime, ok = derefSym(vtH, "kVTCompressionPropertyKey_RealTime"); !ok {
			return
		}
		if mdKeyVTAllowReordering, ok = derefSym(vtH, "kVTCompressionPropertyKey_AllowFrameReordering"); !ok {
			return
		}
		if mdKeyVTAverageBitRate, ok = derefSym(vtH, "kVTCompressionPropertyKey_AverageBitRate"); !ok {
			return
		}
		if mdKeyVTMaxKeyInterval, ok = derefSym(vtH, "kVTCompressionPropertyKey_MaxKeyFrameInterval"); !ok {
			return
		}
		if mdKeyVTForceKeyFrame, ok = derefSym(vtH, "kVTEncodeFrameOptionKey_ForceKeyFrame"); !ok {
			return
		}

		mdVTDecompCBPtr = purego.NewCallback(mdVTDecompCallback)
		mdVTCompCBPtr = purego.NewCallback(mdVTCompCallback)
	})
	return mdVTLoadErr
}

// ============================================================================
// VideoToolbox Hardware H.264 Encoder (VTCompressionSession)
// ============================================================================

type videoToolboxH264Encoder struct {
	mu      sync.Mutex
	w       int
	h       int
	fps     int
	slotID  uintptr
	slot    *mdVTEncSlot
	session uintptr
	pixBuf  uintptr
	pts     int64
	curRate int
}

func tryNewVideoToolboxH264Encoder(w, h, fps, bitrateBps int) (H264VideoEncoder, error) {
	if err := ensureMDVideoToolboxLoaded(); err != nil {
		return nil, err
	}
	id := mdVTNextSlotID.Add(1)
	if id == 0 {
		id = mdVTNextSlotID.Add(1)
	}
	slot := &mdVTEncSlot{}
	mdVTEncSlots.Store(id, slot)

	var sess uintptr
	rc := mdVTCompCreate(0, int32(w), int32(h), mdCMCodecTypeH264, 0, 0, 0, mdVTCompCBPtr, id, &sess)
	if rc != 0 || sess == 0 {
		mdVTEncSlots.Delete(id)
		return nil, fmt.Errorf("VTCompressionSessionCreate failed: %d", rc)
	}

	_ = mdVTSessionSetProperty(sess, mdKeyVTRealTime, mdCFBooleanTrue)
	_ = mdVTSessionSetProperty(sess, mdKeyVTAllowReordering, mdCFBooleanFalse)

	setIntProp := func(key uintptr, val int32) {
		n := mdCFNumberCreate(0, mdCFNumberSInt32, unsafe.Pointer(&val))
		if n != 0 {
			_ = mdVTSessionSetProperty(sess, key, n)
			mdCFRelease(n)
		}
	}
	setIntProp(mdKeyVTAverageBitRate, int32(bitrateBps))
	setIntProp(mdKeyVTMaxKeyInterval, int32(max(30, fps*2)))

	var pb uintptr
	if pRC := mdCVPixelBufCreate(0, uintptr(w), uintptr(h), mdVTPixelFormat420v, 0, &pb); pRC != 0 || pb == 0 {
		mdVTCompInval(sess)
		mdCFRelease(sess)
		mdVTEncSlots.Delete(id)
		return nil, fmt.Errorf("CVPixelBufferCreate(420v) failed: %d", pRC)
	}

	return &videoToolboxH264Encoder{
		w:       w,
		h:       h,
		fps:     fps,
		slotID:  id,
		slot:    slot,
		session: sess,
		pixBuf:  pb,
		curRate: bitrateBps,
	}, nil
}

func (e *videoToolboxH264Encoder) Name() string     { return "h264-videotoolbox-hw" }
func (e *videoToolboxH264Encoder) IsHardware() bool { return true }

func (e *videoToolboxH264Encoder) EncodeRGBA(rgba *image.RGBA, forceIDR bool, bitrateBps int) ([]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session == 0 || e.pixBuf == 0 || rgba == nil {
		return nil, false, errors.New("videotoolbox encoder closed")
	}
	if bitrateBps > 0 && bitrateBps != e.curRate {
		v32 := int32(bitrateBps)
		if n := mdCFNumberCreate(0, mdCFNumberSInt32, unsafe.Pointer(&v32)); n != 0 {
			_ = mdVTSessionSetProperty(e.session, mdKeyVTAverageBitRate, n)
			mdCFRelease(n)
		}
		e.curRate = bitrateBps
	}

	if mdCVPixelBufLock(e.pixBuf, 0) != 0 {
		return nil, false, errors.New("CVPixelBufferLockBaseAddress failed")
	}
	yBase := mdCVPixelBufGetBaseOfPlane(e.pixBuf, 0)
	uvBase := mdCVPixelBufGetBaseOfPlane(e.pixBuf, 1)
	yStride := int(mdCVPixelBufGetRowOfPlane(e.pixBuf, 0))
	uvStride := int(mdCVPixelBufGetRowOfPlane(e.pixBuf, 1))
	if yBase == 0 || uvBase == 0 || yStride < e.w || uvStride < e.w {
		_ = mdCVPixelBufUnlock(e.pixBuf, 0)
		return nil, false, errors.New("invalid CVPixelBuffer NV12 plane pointers")
	}
	ySlice := unsafe.Slice((*byte)(mdCAddrToPtr(yBase)), yStride*e.h)
	uvSlice := unsafe.Slice((*byte)(mdCAddrToPtr(uvBase)), uvStride*(e.h/2))
	ConvertRGBAToNV12Parallel(rgba, ySlice, uvSlice, yStride, uvStride)
	_ = mdCVPixelBufUnlock(e.pixBuf, 0)

	var frameProps uintptr
	if forceIDR {
		keys := [1]uintptr{mdKeyVTForceKeyFrame}
		vals := [1]uintptr{mdCFBooleanTrue}
		frameProps = mdCFDictionaryCreate(0, &keys[0], &vals[0], 1, mdCFDictKeyCBs, mdCFDictValCBs)
		if frameProps != 0 {
			defer mdCFRelease(frameProps)
		}
	}

	e.slot.mu.Lock()
	e.slot.annexB = e.slot.annexB[:0]
	e.slot.gotIDR = false
	e.slot.mu.Unlock()

	pts := vtCMTime{Value: e.pts, Timescale: int32(max(1, e.fps)), Flags: 1}
	dur := vtCMTime{Value: 1, Timescale: int32(max(1, e.fps)), Flags: 1}
	e.pts++

	var infoFlags uint32
	if rc := mdVTCompEncodeFrame(e.session, e.pixBuf, pts, dur, frameProps, 0, &infoFlags); rc != 0 {
		return nil, false, fmt.Errorf("VTCompressionSessionEncodeFrame failed: %d", rc)
	}
	_ = mdVTCompCompleteFrames(e.session, pts)

	e.slot.mu.Lock()
	var out []byte
	gotIDR := e.slot.gotIDR
	if len(e.slot.annexB) > 0 {
		out = make([]byte, len(e.slot.annexB))
		copy(out, e.slot.annexB)
	}
	e.slot.mu.Unlock()
	return out, gotIDR, nil
}

func (e *videoToolboxH264Encoder) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session != 0 {
		mdVTCompInval(e.session)
		mdCFRelease(e.session)
		e.session = 0
	}
	if e.pixBuf != 0 {
		mdCFRelease(e.pixBuf)
		e.pixBuf = 0
	}
	if e.slotID != 0 {
		mdVTEncSlots.Delete(e.slotID)
		e.slotID = 0
	}
	return nil
}

// ============================================================================
// VideoToolbox Hardware Direct-NV12 Decoder (VTDecompressionSession)
// ============================================================================

type videoToolboxH264YUVDecoder struct {
	mu          sync.Mutex
	slotID      uintptr
	slot        *mdVTDecSlot
	session     uintptr
	formatDesc  uintptr
	lastSPS     []byte
	lastPPS     []byte
	avccScratch []byte
}

func tryNewVideoToolboxH264YUVDecoder() (H264YUVDecoder, error) {
	if err := ensureMDVideoToolboxLoaded(); err != nil {
		return nil, err
	}
	id := mdVTNextSlotID.Add(1)
	if id == 0 {
		id = mdVTNextSlotID.Add(1)
	}
	slot := &mdVTDecSlot{}
	mdVTDecSlots.Store(id, slot)
	return &videoToolboxH264YUVDecoder{
		slotID:      id,
		slot:        slot,
		avccScratch: make([]byte, 0, 128*1024),
	}, nil
}

func (d *videoToolboxH264YUVDecoder) Name() string     { return "h264-videotoolbox-nv12" }
func (d *videoToolboxH264YUVDecoder) IsHardware() bool { return true }

func (d *videoToolboxH264YUVDecoder) destroyLocked() {
	if d.session != 0 {
		mdVTDecompInval(d.session)
		mdCFRelease(d.session)
		d.session = 0
	}
	if d.formatDesc != 0 {
		mdCFRelease(d.formatDesc)
		d.formatDesc = 0
	}
}

func (d *videoToolboxH264YUVDecoder) rebuildLocked(sps, pps []byte) error {
	d.destroyLocked()
	ptrs := [2]uintptr{uintptr(unsafe.Pointer(&sps[0])), uintptr(unsafe.Pointer(&pps[0]))}
	sizes := [2]uintptr{uintptr(len(sps)), uintptr(len(pps))}
	var fmtDesc uintptr
	rc := mdCMVideoFmtFromH264(0, 2, &ptrs[0], &sizes[0], 4, &fmtDesc)
	runtime.KeepAlive(sps)
	runtime.KeepAlive(pps)
	runtime.KeepAlive(&ptrs)
	runtime.KeepAlive(&sizes)
	if rc != 0 || fmtDesc == 0 {
		return fmt.Errorf("CMVideoFormatDescriptionCreateFromH264ParameterSets failed: %d", rc)
	}

	pixFmt := int32(mdVTPixelFormat420v)
	cfNum := mdCFNumberCreate(0, mdCFNumberSInt32, unsafe.Pointer(&pixFmt))
	if cfNum == 0 {
		mdCFRelease(fmtDesc)
		return errors.New("CFNumberCreate failed")
	}
	keys := [1]uintptr{mdKeyCVPixelFormat}
	vals := [1]uintptr{cfNum}
	attrs := mdCFDictionaryCreate(0, &keys[0], &vals[0], 1, mdCFDictKeyCBs, mdCFDictValCBs)
	mdCFRelease(cfNum)
	if attrs == 0 {
		mdCFRelease(fmtDesc)
		return errors.New("CFDictionaryCreate failed")
	}

	cbRec := mdVTDecompCallbackRecord{
		decompressionOutputCallback: mdVTDecompCBPtr,
		decompressionOutputRefCon:   d.slotID,
	}
	var sess uintptr
	sRC := mdVTDecompCreate(0, fmtDesc, 0, attrs, uintptr(unsafe.Pointer(&cbRec)), &sess)
	runtime.KeepAlive(&cbRec)
	mdCFRelease(attrs)
	if sRC != 0 || sess == 0 {
		mdCFRelease(fmtDesc)
		return fmt.Errorf("VTDecompressionSessionCreate failed: %d", sRC)
	}

	d.formatDesc = fmtDesc
	d.session = sess
	d.lastSPS = append(d.lastSPS[:0], sps...)
	d.lastPPS = append(d.lastPPS[:0], pps...)
	return nil
}

func (d *videoToolboxH264YUVDecoder) DecodeToNV12(annexB []byte, dst *YUVFrame) (*YUVFrame, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var newSPS, newPPS []byte
	d.avccScratch = d.avccScratch[:0]

	h264ForEachAnnexBNAL(annexB, func(nal []byte, bodyOff int) bool {
		body := nal[bodyOff:]
		if len(body) == 0 {
			return true
		}
		switch body[0] & 0x1f {
		case mdH264NALSPS:
			newSPS = body
		case mdH264NALPPS:
			newPPS = body
		case mdH264NALNonIDR, mdH264NALIDR:
			var lenHdr [4]byte
			binary.BigEndian.PutUint32(lenHdr[:], uint32(len(body)))
			d.avccScratch = append(d.avccScratch, lenHdr[:]...)
			d.avccScratch = append(d.avccScratch, body...)
		}
		return true
	})

	sps := d.lastSPS
	if len(newSPS) > 0 {
		sps = newSPS
	}
	pps := d.lastPPS
	if len(newPPS) > 0 {
		pps = newPPS
	}
	if len(sps) > 0 && len(pps) > 0 {
		if d.session == 0 || !bytes.Equal(sps, d.lastSPS) || !bytes.Equal(pps, d.lastPPS) {
			if err := d.rebuildLocked(sps, pps); err != nil {
				return nil, err
			}
		}
	}
	if d.session == 0 || len(d.avccScratch) == 0 {
		return nil, nil
	}

	dataLen := uintptr(len(d.avccScratch))
	var blockBuf uintptr
	if rc := mdCMBlockBufCreateEmpty(0, 0, dataLen, 0, 0, 0, dataLen, 1, &blockBuf); rc != 0 || blockBuf == 0 {
		return nil, fmt.Errorf("CMBlockBufferCreateWithMemoryBlock failed: %d", rc)
	}
	defer mdCFRelease(blockBuf)

	if rc := mdCMBlockBufReplaceBytes(&d.avccScratch[0], blockBuf, 0, dataLen); rc != 0 {
		return nil, fmt.Errorf("CMBlockBufferReplaceDataBytes failed: %d", rc)
	}
	runtime.KeepAlive(d.avccScratch)

	sampleSizes := [1]uintptr{dataLen}
	var sampleBuf uintptr
	if rc := mdCMSampleBufCreateReady(0, blockBuf, d.formatDesc, 1, 0, 0, 1, &sampleSizes[0], &sampleBuf); rc != 0 || sampleBuf == 0 {
		return nil, fmt.Errorf("CMSampleBufferCreateReady failed: %d", rc)
	}
	defer mdCFRelease(sampleBuf)

	d.slot.mu.Lock()
	d.slot.dst = dst
	d.slot.out = nil
	d.slot.mu.Unlock()

	var infoFlags uint32
	if rc := mdVTDecompDecode(d.session, sampleBuf, 0, d.slotID, &infoFlags); rc != 0 {
		return nil, nil
	}
	_ = mdVTDecompWait(d.session)

	d.slot.mu.Lock()
	out := d.slot.out
	d.slot.dst = nil
	d.slot.out = nil
	d.slot.mu.Unlock()
	return out, nil
}

func (d *videoToolboxH264YUVDecoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.destroyLocked()
	if d.slotID != 0 {
		mdVTDecSlots.Delete(d.slotID)
		d.slotID = 0
	}
	return nil
}
