// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build darwin && (amd64 || arm64)

/**
 * @file h264_vt_darwin.go
 * @brief Zero-CGO (CGO_ENABLED=0) macOS built-in Apple VideoToolbox.framework hardware H.264
 *        decoder via ebitengine/purego, requiring zero external Homebrew or FFmpeg packages.
 * @ingroup adb
 */
package adb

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
	vtPixelFormat32BGRA uint32  = 0x42475241 // kCVPixelFormatType_32BGRA ('BGRA')
	cfNumberSInt32Type  uintptr = 3
)

type vtDecompressionOutputCallbackRecord struct {
	decompressionOutputCallback uintptr
	decompressionOutputRefCon   uintptr
}

var (
	vtLoadOnce sync.Once
	vtLoadErr  error

	fnCFRelease          func(cf uintptr)
	fnCFNumberCreate     func(alloc uintptr, theType uintptr, valuePtr unsafe.Pointer) uintptr
	fnCFDictionaryCreate func(alloc uintptr, keys *uintptr, values *uintptr, numValues uintptr, keyCB uintptr, valCB uintptr) uintptr
	valCFTypeDictKeyCBs  uintptr
	valCFTypeDictValCBs  uintptr
	keyCVPixelFormatType uintptr

	fnCMVideoFormatDescFromH264 func(alloc uintptr, paramSetCount uintptr, paramSetPointers *uintptr, paramSetSizes *uintptr, nalHeaderLen int32, formatDescOut *uintptr) int32
	fnCMBlockBufferCreateEmpty  func(alloc uintptr, memoryBlock uintptr, blockLen uintptr, blockAlloc uintptr, customSrc uintptr, offsetToData uintptr, dataLen uintptr, flags uint32, blockBufOut *uintptr) int32
	fnCMBlockBufferReplaceBytes func(srcBytes *byte, dstBlock uintptr, offsetIntoDst uintptr, dataLen uintptr) int32
	fnCMSampleBufferCreateReady func(alloc uintptr, dataBuffer uintptr, formatDesc uintptr, numSamples uintptr, numSampleTiming uintptr, timingArray uintptr, numSampleSizes uintptr, sampleSizeArray *uintptr, sampleBufOut *uintptr) int32

	fnVTDecompSessionCreate func(alloc uintptr, videoFormatDesc uintptr, videoDecoderSpec uintptr, dstImageBufferAttrs uintptr, outputCallback uintptr, sessionOut *uintptr) int32
	fnVTDecompSessionDecode func(session uintptr, sampleBuffer uintptr, decodeFlags uint32, sourceFrameRefCon uintptr, infoFlagsOut *uint32) int32
	fnVTDecompSessionWait   func(session uintptr) int32
	fnVTDecompSessionInval  func(session uintptr)

	fnCVPixelBufferLockBase   func(pixelBuffer uintptr, lockFlags uint64) int32
	fnCVPixelBufferUnlockBase func(pixelBuffer uintptr, unlockFlags uint64) int32
	fnCVPixelBufferGetBase    func(pixelBuffer uintptr) uintptr
	fnCVPixelBufferGetStride  func(pixelBuffer uintptr) uintptr
	fnCVPixelBufferGetWidth   func(pixelBuffer uintptr) uintptr
	fnCVPixelBufferGetHeight  func(pixelBuffer uintptr) uintptr

	vtCallbackPtr uintptr
	vtSlots       sync.Map // map[uintptr]*vtSlotResult
	vtNextSlotID  atomic.Uintptr
)

type vtSlotResult struct {
	mu  sync.Mutex
	dst *image.RGBA
	out *image.RGBA
}

func vtDecompressionCallback(_ uintptr, sourceFrameRefCon uintptr, status int32, _ uint32, imageBuffer uintptr, _, _ int64, _, _ int64) {
	if status != 0 || imageBuffer == 0 || sourceFrameRefCon == 0 {
		return
	}
	v, ok := vtSlots.Load(sourceFrameRefCon)
	if !ok {
		return
	}
	slot := v.(*vtSlotResult)
	if fnCVPixelBufferLockBase(imageBuffer, 1) != 0 {
		return
	}
	defer fnCVPixelBufferUnlockBase(imageBuffer, 1)

	base := fnCVPixelBufferGetBase(imageBuffer)
	stride := int(fnCVPixelBufferGetStride(imageBuffer))
	w := int(fnCVPixelBufferGetWidth(imageBuffer))
	h := int(fnCVPixelBufferGetHeight(imageBuffer))
	if base != 0 && w > 0 && h > 0 && stride >= w*4 {
		src := unsafe.Slice((*byte)(cAddrToPtr(base)), stride*h)
		slot.mu.Lock()
		slot.out = convertBGRAToRGBA(slot.dst, w, h, src, stride)
		slot.mu.Unlock()
	}
}

func ensureVideoToolboxLoaded() error {
	vtLoadOnce.Do(func() {
		cfH, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			vtLoadErr = err
			return
		}
		cmH, err := purego.Dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			vtLoadErr = err
			return
		}
		cvH, err := purego.Dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			vtLoadErr = err
			return
		}
		vtH, err := purego.Dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			vtLoadErr = err
			return
		}

		bind := func(h uintptr, dst any, sym string) bool {
			addr, sErr := purego.Dlsym(h, sym)
			if sErr != nil || addr == 0 {
				vtLoadErr = fmt.Errorf("missing macOS symbol %s", sym)
				return false
			}
			purego.RegisterFunc(dst, addr)
			return true
		}

		if !bind(cfH, &fnCFRelease, "CFRelease") ||
			!bind(cfH, &fnCFNumberCreate, "CFNumberCreate") ||
			!bind(cfH, &fnCFDictionaryCreate, "CFDictionaryCreate") ||
			!bind(cmH, &fnCMVideoFormatDescFromH264, "CMVideoFormatDescriptionCreateFromH264ParameterSets") ||
			!bind(cmH, &fnCMBlockBufferCreateEmpty, "CMBlockBufferCreateWithMemoryBlock") ||
			!bind(cmH, &fnCMBlockBufferReplaceBytes, "CMBlockBufferReplaceDataBytes") ||
			!bind(cmH, &fnCMSampleBufferCreateReady, "CMSampleBufferCreateReady") ||
			!bind(vtH, &fnVTDecompSessionCreate, "VTDecompressionSessionCreate") ||
			!bind(vtH, &fnVTDecompSessionDecode, "VTDecompressionSessionDecodeFrame") ||
			!bind(vtH, &fnVTDecompSessionWait, "VTDecompressionSessionWaitForAsynchronousFrames") ||
			!bind(vtH, &fnVTDecompSessionInval, "VTDecompressionSessionInvalidate") ||
			!bind(cvH, &fnCVPixelBufferLockBase, "CVPixelBufferLockBaseAddress") ||
			!bind(cvH, &fnCVPixelBufferUnlockBase, "CVPixelBufferUnlockBaseAddress") ||
			!bind(cvH, &fnCVPixelBufferGetBase, "CVPixelBufferGetBaseAddress") ||
			!bind(cvH, &fnCVPixelBufferGetStride, "CVPixelBufferGetBytesPerRow") ||
			!bind(cvH, &fnCVPixelBufferGetWidth, "CVPixelBufferGetWidth") ||
			!bind(cvH, &fnCVPixelBufferGetHeight, "CVPixelBufferGetHeight") {
			return
		}

		kSym, e1 := purego.Dlsym(cfH, "kCFTypeDictionaryKeyCallBacks")
		vSym, e2 := purego.Dlsym(cfH, "kCFTypeDictionaryValueCallBacks")
		pfKeySym, e3 := purego.Dlsym(cvH, "kCVPixelBufferPixelFormatTypeKey")
		if e1 != nil || e2 != nil || e3 != nil || kSym == 0 || vSym == 0 || pfKeySym == 0 {
			vtLoadErr = errors.New("missing CoreFoundation/CoreVideo dictionary constants")
			return
		}
		valCFTypeDictKeyCBs = kSym
		valCFTypeDictValCBs = vSym
		keyCVPixelFormatType = *(*uintptr)(cAddrToPtr(pfKeySym))
		vtCallbackPtr = purego.NewCallback(vtDecompressionCallback)
	})
	return vtLoadErr
}

type videoToolboxH264Decoder struct {
	mu          sync.Mutex
	slotID      uintptr
	slot        *vtSlotResult
	session     uintptr
	formatDesc  uintptr
	lastSPS     []byte
	lastPPS     []byte
	avccScratch []byte
}

func tryNewVideoToolboxH264Decoder() (H264Decoder, error) {
	if err := ensureVideoToolboxLoaded(); err != nil {
		return nil, err
	}
	id := vtNextSlotID.Add(1)
	if id == 0 {
		id = vtNextSlotID.Add(1)
	}
	slot := &vtSlotResult{}
	vtSlots.Store(id, slot)
	return &videoToolboxH264Decoder{
		slotID:      id,
		slot:        slot,
		avccScratch: make([]byte, 0, 128*1024),
	}, nil
}

func (d *videoToolboxH264Decoder) Name() string { return "h264-videotoolbox" }

func (d *videoToolboxH264Decoder) destroySessionLocked() {
	if d.session != 0 {
		fnVTDecompSessionInval(d.session)
		fnCFRelease(d.session)
		d.session = 0
	}
	if d.formatDesc != 0 {
		fnCFRelease(d.formatDesc)
		d.formatDesc = 0
	}
}

func (d *videoToolboxH264Decoder) rebuildSessionLocked(sps, pps []byte) error {
	d.destroySessionLocked()

	ptrs := [2]uintptr{
		uintptr(unsafe.Pointer(&sps[0])),
		uintptr(unsafe.Pointer(&pps[0])),
	}
	sizes := [2]uintptr{uintptr(len(sps)), uintptr(len(pps))}
	var fmtDesc uintptr
	rc := fnCMVideoFormatDescFromH264(0, 2, &ptrs[0], &sizes[0], 4, &fmtDesc)
	runtime.KeepAlive(sps)
	runtime.KeepAlive(pps)
	runtime.KeepAlive(&ptrs)
	runtime.KeepAlive(&sizes)
	if rc != 0 || fmtDesc == 0 {
		return fmt.Errorf("CMVideoFormatDescriptionCreateFromH264ParameterSets failed: %d", rc)
	}

	pixFmt := int32(vtPixelFormat32BGRA)
	cfNum := fnCFNumberCreate(0, cfNumberSInt32Type, unsafe.Pointer(&pixFmt))
	if cfNum == 0 {
		fnCFRelease(fmtDesc)
		return errors.New("CFNumberCreate failed")
	}
	dictKeys := [1]uintptr{keyCVPixelFormatType}
	dictVals := [1]uintptr{cfNum}
	attrs := fnCFDictionaryCreate(0, &dictKeys[0], &dictVals[0], 1, valCFTypeDictKeyCBs, valCFTypeDictValCBs)
	fnCFRelease(cfNum)
	if attrs == 0 {
		fnCFRelease(fmtDesc)
		return errors.New("CFDictionaryCreate failed")
	}

	cbRec := vtDecompressionOutputCallbackRecord{
		decompressionOutputCallback: vtCallbackPtr,
		decompressionOutputRefCon:   d.slotID,
	}
	var sess uintptr
	sRC := fnVTDecompSessionCreate(0, fmtDesc, 0, attrs, uintptr(unsafe.Pointer(&cbRec)), &sess)
	runtime.KeepAlive(&cbRec)
	fnCFRelease(attrs)
	if sRC != 0 || sess == 0 {
		fnCFRelease(fmtDesc)
		return fmt.Errorf("VTDecompressionSessionCreate failed: %d", sRC)
	}

	d.formatDesc = fmtDesc
	d.session = sess
	d.lastSPS = append(d.lastSPS[:0], sps...)
	d.lastPPS = append(d.lastPPS[:0], pps...)
	return nil
}

func (d *videoToolboxH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var newSPS, newPPS []byte
	d.avccScratch = d.avccScratch[:0]

	ForEachAnnexBNAL(annexB, func(nal []byte, bodyOffset int) bool {
		body := nal[bodyOffset:]
		if len(body) == 0 {
			return true
		}
		switch body[0] & 0x1f {
		case h264NALSPS:
			newSPS = PatchH264SPSZeroReorderVUI(body)
		case h264NALPPS:
			newPPS = body
		case h264NALNonIDRSlice, h264NALIDRSlice:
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
			if err := d.rebuildSessionLocked(sps, pps); err != nil {
				return nil, err
			}
		}
	}
	if d.session == 0 || len(d.avccScratch) == 0 {
		return nil, nil
	}

	// Allocate CoreMedia-owned C block buffer and copy AVCC slice bytes into it (zero Go pointers retained by C).
	dataLen := uintptr(len(d.avccScratch))
	var blockBuf uintptr
	if rc := fnCMBlockBufferCreateEmpty(0, 0, dataLen, 0, 0, 0, dataLen, 1, &blockBuf); rc != 0 || blockBuf == 0 {
		return nil, fmt.Errorf("CMBlockBufferCreateWithMemoryBlock failed: %d", rc)
	}
	defer fnCFRelease(blockBuf)

	if rc := fnCMBlockBufferReplaceBytes(&d.avccScratch[0], blockBuf, 0, dataLen); rc != 0 {
		return nil, fmt.Errorf("CMBlockBufferReplaceDataBytes failed: %d", rc)
	}
	runtime.KeepAlive(d.avccScratch)

	sampleSizes := [1]uintptr{dataLen}
	var sampleBuf uintptr
	if rc := fnCMSampleBufferCreateReady(0, blockBuf, d.formatDesc, 1, 0, 0, 1, &sampleSizes[0], &sampleBuf); rc != 0 || sampleBuf == 0 {
		return nil, fmt.Errorf("CMSampleBufferCreateReady failed: %d", rc)
	}
	defer fnCFRelease(sampleBuf)

	d.slot.mu.Lock()
	d.slot.dst = dst
	d.slot.out = nil
	d.slot.mu.Unlock()

	var infoFlags uint32
	if rc := fnVTDecompSessionDecode(d.session, sampleBuf, 0, d.slotID, &infoFlags); rc != 0 {
		return nil, nil
	}
	_ = fnVTDecompSessionWait(d.session)

	d.slot.mu.Lock()
	out := d.slot.out
	d.slot.dst = nil
	d.slot.out = nil
	d.slot.mu.Unlock()
	return out, nil
}

func (d *videoToolboxH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.destroySessionLocked()
	if d.slotID != 0 {
		vtSlots.Delete(d.slotID)
		d.slotID = 0
	}
	return nil
}
