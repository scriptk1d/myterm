// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build windows && (amd64 || arm64)

/**
 * @file h264_mf_windows.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) Windows 10/11 MediaFoundation hardware & built-in H.264
 *        encoder (`MFTEnumEx` GPU hardware MFT + `CLSID_CMSH264EncoderMFT`) and direct-`NV12`
 *        hardware decoder (`CLSID_CMSH264DecoderMFT`) invoked via direct COM vtable `syscall.SyscallN`.
 * @ingroup mydesk
 */
package mydesk

import (
	"errors"
	"fmt"
	"image"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mdMFVersion                   uintptr = 0x00020070
	mdCLSCTXInprocServer          uintptr = 0x1
	mdCOINITMultithreaded         uintptr = 0x0
	mdMFTMessageNotifyBeginStream uintptr = 0x10000000
	mdMFTMessageNotifyStartStream uintptr = 0x10000003
	mdMFENotAccepting             uintptr = 0xC00D36B5
	mdMFETransformNeedMoreInput   uintptr = 0xC00D6D72
	mdMFETransformStreamChange    uintptr = 0xC00D6D61

	// MFTEnumEx flags: MFT_ENUM_FLAG_SYNCMFT (0x1) | MFT_ENUM_FLAG_HARDWARE (0x4) | MFT_ENUM_FLAG_SORTANDFILTER (0x40)
	mdMFTEnumFlagSyncHardware uint32 = 0x00000045
)

type mdMFGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type mdMFTRegisterTypeInfo struct {
	guidMajorType mdMFGUID
	guidSubtype   mdMFGUID
}

type mdMFTOutputStreamInfo struct {
	dwFlags int32
	cbSize  uint32
	cbAlign uint32
}

type mdMFTOutputDataBuffer struct {
	dwStreamID uint32
	_pad0      uint32
	pSample    uintptr
	dwStatus   uint32
	_pad1      uint32
	pEvents    uintptr
}

// 24-byte COM VARIANT on 64-bit Windows (`VT_UI4 = 19`).
type mdCOMVariant struct {
	vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	ulVal      uint32
	_pad       [12]byte
}

var (
	mdOle32DLL                 = windows.NewLazySystemDLL("ole32.dll")
	mdMfplatDLL                = windows.NewLazySystemDLL("mfplat.dll")
	mdProcCoInitializeEx       = mdOle32DLL.NewProc("CoInitializeEx")
	mdProcCoCreateInstance     = mdOle32DLL.NewProc("CoCreateInstance")
	mdProcCoTaskMemFree        = mdOle32DLL.NewProc("CoTaskMemFree")
	mdProcMFStartup            = mdMfplatDLL.NewProc("MFStartup")
	mdProcMFTEnumEx            = mdMfplatDLL.NewProc("MFTEnumEx")
	mdProcMFCreateMediaType    = mdMfplatDLL.NewProc("MFCreateMediaType")
	mdProcMFCreateSample       = mdMfplatDLL.NewProc("MFCreateSample")
	mdProcMFCreateMemoryBuffer = mdMfplatDLL.NewProc("MFCreateMemoryBuffer")

	// {62CE7E72-4C71-4D20-B15D-452831A87D9D} CLSID_CMSH264DecoderMFT
	mdCLSIDH264DecoderMFT = mdMFGUID{0x62ce7e72, 0x4c71, 0x4d20, [8]byte{0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d}}
	// {6CA50344-051A-4DED-9779-A43305165E35} CLSID_CMSH264EncoderMFT
	mdCLSIDH264EncoderMFT = mdMFGUID{0x6ca50344, 0x051a, 0x4ded, [8]byte{0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35}}
	// {F79EAC7D-E545-4387-BDEE-D647D7BDE42A} MFT_CATEGORY_VIDEO_ENCODER
	mdGUIDCategoryVideoEncoder = mdMFGUID{0xf79eac7d, 0xe545, 0x4387, [8]byte{0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a}}
	// {BF94C121-5B05-4E6F-8000-BA598961414D} IID_IMFTransform
	mdIIDIMFTransform = mdMFGUID{0xbf94c121, 0x5b05, 0x4e6f, [8]byte{0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}}
	// {901DB4C7-31CE-41A2-85DC-8FA0BF41B8DA} IID_ICodecAPI
	mdIIDICodecAPI = mdMFGUID{0x901db4c7, 0x31ce, 0x41a2, [8]byte{0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda}}

	// {73646976-0000-0010-8000-00AA00389B71} MFMediaType_Video
	mdGUIDMediaTypeVideo = mdMFGUID{0x73646976, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	// {34363248-0000-0010-8000-00AA00389B71} MFVideoFormat_H264
	mdGUIDVideoFormatH264 = mdMFGUID{0x34363248, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	// {3231564E-0000-0010-8000-00AA00389B71} MFVideoFormat_NV12
	mdGUIDVideoFormatNV12 = mdMFGUID{0x3231564e, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}

	// MediaType attributes
	mdGUIDMTMajorType     = mdMFGUID{0x48eba18e, 0xf8c9, 0x4687, [8]byte{0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}}
	mdGUIDMTSubtype       = mdMFGUID{0xf7e34c9a, 0x42e8, 0x4714, [8]byte{0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}}
	mdGUIDMTFrameSize     = mdMFGUID{0x1652c33d, 0xd6b2, 0x4012, [8]byte{0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}}
	mdGUIDMTFrameRate     = mdMFGUID{0xc459a2e8, 0x3d2c, 0x4e44, [8]byte{0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0}}
	mdGUIDMTAvgBitrate    = mdMFGUID{0x20332624, 0xfb0d, 0x4d9e, [8]byte{0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e}}
	mdGUIDMTInterlaceMode = mdMFGUID{0xe2724bb8, 0xe676, 0x4806, [8]byte{0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd}}
	mdGUIDMTMPEG2Profile  = mdMFGUID{0xad76a80b, 0x2d5c, 0x4e0b, [8]byte{0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36}}
	mdGUIDMTDefaultStride = mdMFGUID{0x644b4e48, 0x1e02, 0x4516, [8]byte{0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6}}

	// ICodecAPI properties
	// {9C27891A-ED7A-40E1-88E8-B22727A024EE} CODECAPI_AVLowLatencyMode
	mdGUIDCodecAPILowLatency = mdMFGUID{0x9c27891a, 0xed7a, 0x40e1, [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}}
	// {30EE4C56-BD7E-47E5-8A0F-2D89B22A296F} CODECAPI_AVEncMPVDefaultBPictureCount
	mdGUIDCodecAPIBFrames = mdMFGUID{0x30ee4c56, 0xbd7e, 0x47e5, [8]byte{0x8a, 0x0f, 0x2d, 0x89, 0xb2, 0x2a, 0x29, 0x6f}}
	// {398C1B98-8353-475A-9EF2-8F265D263CEA} CODECAPI_AVEncVideoForceKeyFrame
	mdGUIDCodecAPIForceKey = mdMFGUID{0x398c1b98, 0x8353, 0x475a, [8]byte{0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x3c, 0xea}}
)

func mdCOMVtable(obj uintptr, idx uintptr) uintptr {
	vtbl := *(*uintptr)(mdCAddrToPtr(obj))
	return *(*uintptr)(mdCAddrToPtr(vtbl + idx*unsafe.Sizeof(uintptr(0))))
}

func mdCOMRelease(obj uintptr) {
	if obj != 0 {
		_, _, _ = syscall.SyscallN(mdCOMVtable(obj, 2), obj)
	}
}

func mdIMFSetGUID(attrs uintptr, key, val *mdMFGUID) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 24), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(val)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	return hr
}

func mdIMFGetGUID(attrs uintptr, key, outVal *mdMFGUID) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 10), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(outVal)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(outVal)
	return hr
}

func mdIMFSetUINT32(attrs uintptr, key *mdMFGUID, val uint32) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 21), attrs, uintptr(unsafe.Pointer(key)), uintptr(val))
	runtime.KeepAlive(key)
	return hr
}

func mdIMFSetUINT64(attrs uintptr, key *mdMFGUID, val uint64) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 22), attrs, uintptr(unsafe.Pointer(key)), uintptr(val))
	runtime.KeepAlive(key)
	return hr
}

func mdIMFGetUINT32(attrs uintptr, key *mdMFGUID, out *uint32) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 7), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(out)))
	runtime.KeepAlive(key)
	return hr
}

func mdIMFGetUINT64(attrs uintptr, key *mdMFGUID, out *uint64) uintptr {
	hr, _, _ := syscall.SyscallN(mdCOMVtable(attrs, 8), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(out)))
	runtime.KeepAlive(key)
	return hr
}

func mdCodecAPISetU32(mft uintptr, prop *mdMFGUID, val uint32) {
	var codecAPI uintptr
	hr, _, _ := syscall.SyscallN(mdCOMVtable(mft, 0), mft, uintptr(unsafe.Pointer(&mdIIDICodecAPI)), uintptr(unsafe.Pointer(&codecAPI)))
	if int32(hr) >= 0 && codecAPI != 0 {
		v := mdCOMVariant{vt: 19, ulVal: val} // VT_UI4
		_, _, _ = syscall.SyscallN(mdCOMVtable(codecAPI, 7), codecAPI, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&v)))
		runtime.KeepAlive(&v)
		mdCOMRelease(codecAPI)
	}
	var attrs uintptr
	if aHR, _, _ := syscall.SyscallN(mdCOMVtable(mft, 8), mft, uintptr(unsafe.Pointer(&attrs))); int32(aHR) >= 0 && attrs != 0 {
		_ = mdIMFSetUINT32(attrs, prop, val)
		mdCOMRelease(attrs)
	}
	runtime.KeepAlive(prop)
}

func mdEnsureMFStarted() error {
	if err := mdOle32DLL.Load(); err != nil {
		return err
	}
	if err := mdMfplatDLL.Load(); err != nil {
		return err
	}
	_, _, _ = mdProcCoInitializeEx.Call(0, mdCOINITMultithreaded)
	if hr, _, _ := mdProcMFStartup.Call(mdMFVersion, 0); int32(hr) < 0 {
		return fmt.Errorf("MFStartup failed: 0x%08x", uint32(hr))
	}
	return nil
}

func mdAllocSamplePair(capSize uint32) (sample uintptr, mediaBuf uintptr, actualCap uint32, err error) {
	if capSize < 64*1024 {
		capSize = 64 * 1024
	}
	var buf uintptr
	if hr, _, _ := mdProcMFCreateMemoryBuffer.Call(uintptr(capSize), uintptr(unsafe.Pointer(&buf))); int32(hr) < 0 || buf == 0 {
		return 0, 0, 0, fmt.Errorf("MFCreateMemoryBuffer failed: 0x%08x", uint32(hr))
	}
	var smp uintptr
	if hr, _, _ := mdProcMFCreateSample.Call(uintptr(unsafe.Pointer(&smp))); int32(hr) < 0 || smp == 0 {
		mdCOMRelease(buf)
		return 0, 0, 0, errors.New("MFCreateSample failed")
	}
	if aHR, _, _ := syscall.SyscallN(mdCOMVtable(smp, 42), smp, buf); int32(aHR) < 0 {
		mdCOMRelease(smp)
		mdCOMRelease(buf)
		return 0, 0, 0, errors.New("IMFSample::AddBuffer failed")
	}
	return smp, buf, capSize, nil
}

// ============================================================================
// 1. MediaFoundation Hardware & Built-in H.264 Encoder (IMFTransform)
// ============================================================================

type winMFH264Encoder struct {
	mu          sync.Mutex
	name        string
	isHW        bool
	w           int
	h           int
	fps         int
	mft         uintptr
	inSample    uintptr
	inBuf       uintptr
	inCap       uint32
	outSample   uintptr
	outBuf      uintptr
	outCap      uint32
	outSampleSz uint32
	pts100ns    int64
}

func newPlatformH264VideoEncoder(w, h, fps, bitrateBps int) (H264VideoEncoder, error) {
	w &^= 1
	h &^= 1
	if w < 64 || h < 64 {
		return nil, fmt.Errorf("mydesk: dimensions %dx%d too small for H.264", w, h)
	}
	if fps <= 0 {
		fps = 60
	}
	if bitrateBps <= 0 {
		bitrateBps = ComputeTargetH264Bitrate(w, h, fps, "auto")
	}
	if err := mdEnsureMFStarted(); err != nil {
		return nil, err
	}

	// 1. Probe synchronous GPU hardware H.264 encoder MFTs first via MFTEnumEx.
	if mdProcMFTEnumEx.Find() == nil {
		outInfo := mdMFTRegisterTypeInfo{guidMajorType: mdGUIDMediaTypeVideo, guidSubtype: mdGUIDVideoFormatH264}
		var ppActivate uintptr
		var count uint32
		hr, _, _ := mdProcMFTEnumEx.Call(
			uintptr(unsafe.Pointer(&mdGUIDCategoryVideoEncoder)),
			uintptr(mdMFTEnumFlagSyncHardware),
			0,
			uintptr(unsafe.Pointer(&outInfo)),
			uintptr(unsafe.Pointer(&ppActivate)),
			uintptr(unsafe.Pointer(&count)),
		)
		runtime.KeepAlive(&outInfo)
		if int32(hr) >= 0 && ppActivate != 0 && count > 0 {
			activates := unsafe.Slice((*uintptr)(mdCAddrToPtr(ppActivate)), int(count))
			var opened H264VideoEncoder
			for _, act := range activates {
				if act == 0 {
					continue
				}
				if opened == nil {
					var hwMFT uintptr
					// IMFActivate::ActivateObject is vtable index 33 (3 IUnknown + 30 IMFAttributes)
					aHR, _, _ := syscall.SyscallN(mdCOMVtable(act, 33), act, uintptr(unsafe.Pointer(&mdIIDIMFTransform)), uintptr(unsafe.Pointer(&hwMFT)))
					if int32(aHR) >= 0 && hwMFT != 0 {
						if enc, err := initWinMFEncoderTransform(hwMFT, "h264-mediafoundation-hw", true, w, h, fps, bitrateBps); err == nil {
							opened = enc
						} else {
							mdCOMRelease(hwMFT)
						}
					}
				}
				mdCOMRelease(act)
			}
			_, _, _ = mdProcCoTaskMemFree.Call(ppActivate)
			if opened != nil {
				return opened, nil
			}
		}
	}

	// 2. Fallback to built-in Windows 10/11 CLSID_CMSH264EncoderMFT.
	var swMFT uintptr
	hr, _, _ := mdProcCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&mdCLSIDH264EncoderMFT)),
		0,
		mdCLSCTXInprocServer,
		uintptr(unsafe.Pointer(&mdIIDIMFTransform)),
		uintptr(unsafe.Pointer(&swMFT)),
	)
	if int32(hr) < 0 || swMFT == 0 {
		return nil, fmt.Errorf("CoCreateInstance(CMSH264EncoderMFT) failed: 0x%08x", uint32(hr))
	}
	enc, err := initWinMFEncoderTransform(swMFT, "h264-mediafoundation", false, w, h, fps, bitrateBps)
	if err != nil {
		mdCOMRelease(swMFT)
		return nil, err
	}
	return enc, nil
}

func initWinMFEncoderTransform(mft uintptr, name string, isHW bool, w, h, fps, bitrateBps int) (*winMFH264Encoder, error) {
	mdCodecAPISetU32(mft, &mdGUIDCodecAPILowLatency, 1)
	mdCodecAPISetU32(mft, &mdGUIDCodecAPIBFrames, 0)

	// MediaFoundation H.264 encoders require SetOutputType(H264) BEFORE SetInputType(NV12).
	var outType uintptr
	if hr, _, _ := mdProcMFCreateMediaType.Call(uintptr(unsafe.Pointer(&outType))); int32(hr) < 0 || outType == 0 {
		return nil, errors.New("MFCreateMediaType(output) failed")
	}
	packedSize := (uint64(uint32(w)) << 32) | uint64(uint32(h))
	packedRate := (uint64(uint32(fps)) << 32) | 1
	_ = mdIMFSetGUID(outType, &mdGUIDMTMajorType, &mdGUIDMediaTypeVideo)
	_ = mdIMFSetGUID(outType, &mdGUIDMTSubtype, &mdGUIDVideoFormatH264)
	_ = mdIMFSetUINT32(outType, &mdGUIDMTAvgBitrate, uint32(bitrateBps))
	_ = mdIMFSetUINT64(outType, &mdGUIDMTFrameSize, packedSize)
	_ = mdIMFSetUINT64(outType, &mdGUIDMTFrameRate, packedRate)
	_ = mdIMFSetUINT32(outType, &mdGUIDMTInterlaceMode, 2)  // MFVideoInterlace_Progressive
	_ = mdIMFSetUINT32(outType, &mdGUIDMTMPEG2Profile, 66) // eAVEncH264VProfile_Base
	setOutHR, _, _ := syscall.SyscallN(mdCOMVtable(mft, 16), mft, 0, outType, 0)
	mdCOMRelease(outType)
	if int32(setOutHR) < 0 {
		return nil, fmt.Errorf("IMFTransform::SetOutputType(H264) failed: 0x%08x", uint32(setOutHR))
	}

	var inType uintptr
	if hr, _, _ := mdProcMFCreateMediaType.Call(uintptr(unsafe.Pointer(&inType))); int32(hr) < 0 || inType == 0 {
		return nil, errors.New("MFCreateMediaType(input) failed")
	}
	_ = mdIMFSetGUID(inType, &mdGUIDMTMajorType, &mdGUIDMediaTypeVideo)
	_ = mdIMFSetGUID(inType, &mdGUIDMTSubtype, &mdGUIDVideoFormatNV12)
	_ = mdIMFSetUINT64(inType, &mdGUIDMTFrameSize, packedSize)
	_ = mdIMFSetUINT64(inType, &mdGUIDMTFrameRate, packedRate)
	_ = mdIMFSetUINT32(inType, &mdGUIDMTInterlaceMode, 2)
	setInHR, _, _ := syscall.SyscallN(mdCOMVtable(mft, 15), mft, 0, inType, 0)
	mdCOMRelease(inType)
	if int32(setInHR) < 0 {
		return nil, fmt.Errorf("IMFTransform::SetInputType(NV12) failed: 0x%08x", uint32(setInHR))
	}

	var outInfo mdMFTOutputStreamInfo
	outSz := uint32(max(256*1024, w*h))
	if sHR, _, _ := syscall.SyscallN(mdCOMVtable(mft, 7), mft, 0, uintptr(unsafe.Pointer(&outInfo))); int32(sHR) >= 0 && outInfo.cbSize > outSz {
		outSz = outInfo.cbSize
	}

	_, _, _ = syscall.SyscallN(mdCOMVtable(mft, 23), mft, mdMFTMessageNotifyBeginStream, 0)
	_, _, _ = syscall.SyscallN(mdCOMVtable(mft, 23), mft, mdMFTMessageNotifyStartStream, 0)

	inNeed := uint32(w * h * 3 / 2)
	inSmp, inBuf, inCap, err := mdAllocSamplePair(inNeed)
	if err != nil {
		return nil, err
	}
	outSmp, outBuf, outCap, err := mdAllocSamplePair(outSz)
	if err != nil {
		mdCOMRelease(inSmp)
		mdCOMRelease(inBuf)
		return nil, err
	}

	return &winMFH264Encoder{
		name:        name,
		isHW:        isHW,
		w:           w,
		h:           h,
		fps:         fps,
		mft:         mft,
		inSample:    inSmp,
		inBuf:       inBuf,
		inCap:       inCap,
		outSample:   outSmp,
		outBuf:      outBuf,
		outCap:      outCap,
		outSampleSz: outSz,
	}, nil
}

func (e *winMFH264Encoder) Name() string     { return e.name }
func (e *winMFH264Encoder) IsHardware() bool { return e.isHW }

func (e *winMFH264Encoder) drainEncodedLocked() []byte {
	var out []byte
	for iter := 0; iter < 8; iter++ {
		_, _, _ = syscall.SyscallN(mdCOMVtable(e.outBuf, 6), e.outBuf, 0)
		outData := mdMFTOutputDataBuffer{dwStreamID: 0, pSample: e.outSample}
		var outStatus uint32
		pHR, _, _ := syscall.SyscallN(
			mdCOMVtable(e.mft, 25),
			e.mft,
			0,
			1,
			uintptr(unsafe.Pointer(&outData)),
			uintptr(unsafe.Pointer(&outStatus)),
		)
		if outData.pEvents != 0 {
			mdCOMRelease(outData.pEvents)
		}
		if pHR == mdMFETransformNeedMoreInput || int32(pHR) < 0 {
			break
		}
		var pByte uintptr
		var cbMax, cbCur uint32
		if lHR, _, _ := syscall.SyscallN(mdCOMVtable(e.outBuf, 3), e.outBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) >= 0 && pByte != 0 && cbCur > 0 {
			out = append(out, unsafe.Slice((*byte)(mdCAddrToPtr(pByte)), int(cbCur))...)
			_, _, _ = syscall.SyscallN(mdCOMVtable(e.outBuf, 4), e.outBuf)
		}
	}
	return out
}

func (e *winMFH264Encoder) EncodeRGBA(rgba *image.RGBA, forceIDR bool, _ int) ([]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mft == 0 || rgba == nil {
		return nil, false, errors.New("mediafoundation encoder closed")
	}
	if forceIDR {
		mdCodecAPISetU32(e.mft, &mdGUIDCodecAPIForceKey, 1)
	}

	var pByte uintptr
	var cbMax, cbCur uint32
	if lHR, _, _ := syscall.SyscallN(mdCOMVtable(e.inBuf, 3), e.inBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) < 0 || pByte == 0 {
		return nil, false, errors.New("IMFMediaBuffer::Lock(input) failed")
	}
	nv12Len := e.w * e.h * 3 / 2
	raw := unsafe.Slice((*byte)(mdCAddrToPtr(pByte)), nv12Len)
	ySize := e.w * e.h
	ConvertRGBAToNV12Parallel(rgba, raw[:ySize], raw[ySize:], e.w, e.w)
	_, _, _ = syscall.SyscallN(mdCOMVtable(e.inBuf, 4), e.inBuf)
	_, _, _ = syscall.SyscallN(mdCOMVtable(e.inBuf, 6), e.inBuf, uintptr(nv12Len))

	dur100ns := int64(10_000_000 / max(1, e.fps))
	// IMFSample::SetSampleTime (vtable 36) & SetSampleDuration (vtable 38)
	_, _, _ = syscall.SyscallN(mdCOMVtable(e.inSample, 36), e.inSample, uintptr(e.pts100ns))
	_, _, _ = syscall.SyscallN(mdCOMVtable(e.inSample, 38), e.inSample, uintptr(dur100ns))
	e.pts100ns += dur100ns

	inHR, _, _ := syscall.SyscallN(mdCOMVtable(e.mft, 24), e.mft, 0, e.inSample, 0)
	var preOut []byte
	if inHR == mdMFENotAccepting {
		preOut = e.drainEncodedLocked()
		inHR, _, _ = syscall.SyscallN(mdCOMVtable(e.mft, 24), e.mft, 0, e.inSample, 0)
	}
	if int32(inHR) < 0 && inHR != mdMFENotAccepting {
		return nil, false, fmt.Errorf("IMFTransform::ProcessInput(enc) failed: 0x%08x", uint32(inHR))
	}
	out := append(preOut, e.drainEncodedLocked()...)
	if len(out) == 0 {
		return nil, false, nil
	}
	return out, forceIDR || h264ContainsIDR(out), nil
}

func (e *winMFH264Encoder) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	mdCOMRelease(e.inBuf)
	mdCOMRelease(e.inSample)
	mdCOMRelease(e.outBuf)
	mdCOMRelease(e.outSample)
	e.inBuf, e.inSample = 0, 0
	e.outBuf, e.outSample = 0, 0
	if e.mft != 0 {
		mdCOMRelease(e.mft)
		e.mft = 0
	}
	return nil
}

// ============================================================================
// 2. MediaFoundation Direct-NV12 H.264 Decoder (CLSID_CMSH264DecoderMFT)
// ============================================================================

type winMFH264YUVDecoder struct {
	mu          sync.Mutex
	mft         uintptr
	surfW       int
	surfH       int
	stride      int
	outSampleSz uint32
	inSample    uintptr
	inBuf       uintptr
	inCap       uint32
	outSample   uintptr
	outBuf      uintptr
	outCap      uint32
}

func newPlatformH264YUVDecoder() (H264YUVDecoder, error) {
	if err := mdEnsureMFStarted(); err != nil {
		return nil, err
	}
	var mft uintptr
	hr, _, _ := mdProcCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&mdCLSIDH264DecoderMFT)),
		0,
		mdCLSCTXInprocServer,
		uintptr(unsafe.Pointer(&mdIIDIMFTransform)),
		uintptr(unsafe.Pointer(&mft)),
	)
	if int32(hr) < 0 || mft == 0 {
		return nil, fmt.Errorf("CoCreateInstance(CMSH264DecoderMFT) failed: 0x%08x", uint32(hr))
	}

	mdCodecAPISetU32(mft, &mdGUIDCodecAPILowLatency, 1)

	var inType uintptr
	if hr2, _, _ := mdProcMFCreateMediaType.Call(uintptr(unsafe.Pointer(&inType))); int32(hr2) < 0 || inType == 0 {
		mdCOMRelease(mft)
		return nil, errors.New("MFCreateMediaType(input) failed")
	}
	_ = mdIMFSetGUID(inType, &mdGUIDMTMajorType, &mdGUIDMediaTypeVideo)
	_ = mdIMFSetGUID(inType, &mdGUIDMTSubtype, &mdGUIDVideoFormatH264)
	setInHR, _, _ := syscall.SyscallN(mdCOMVtable(mft, 15), mft, 0, inType, 0)
	mdCOMRelease(inType)
	if int32(setInHR) < 0 {
		mdCOMRelease(mft)
		return nil, fmt.Errorf("IMFTransform::SetInputType(H264) failed: 0x%08x", uint32(setInHR))
	}

	d := &winMFH264YUVDecoder{mft: mft}
	if err := d.configureNV12OutputLocked(); err != nil {
		mdCOMRelease(mft)
		return nil, err
	}
	_, _, _ = syscall.SyscallN(mdCOMVtable(mft, 23), mft, mdMFTMessageNotifyBeginStream, 0)
	_, _, _ = syscall.SyscallN(mdCOMVtable(mft, 23), mft, mdMFTMessageNotifyStartStream, 0)
	return d, nil
}

func (d *winMFH264YUVDecoder) Name() string     { return "h264-mediafoundation-nv12" }
func (d *winMFH264YUVDecoder) IsHardware() bool { return true }

func (d *winMFH264YUVDecoder) configureNV12OutputLocked() error {
	var chosen uintptr
	for idx := uintptr(0); idx < 16; idx++ {
		var cand uintptr
		hr, _, _ := syscall.SyscallN(mdCOMVtable(d.mft, 14), d.mft, 0, idx, uintptr(unsafe.Pointer(&cand)))
		if int32(hr) < 0 || cand == 0 {
			break
		}
		var sub mdMFGUID
		if int32(mdIMFGetGUID(cand, &mdGUIDMTSubtype, &sub)) >= 0 && sub == mdGUIDVideoFormatNV12 {
			chosen = cand
			break
		}
		mdCOMRelease(cand)
	}
	if chosen == 0 {
		return errors.New("CMSH264DecoderMFT did not offer MFVideoFormat_NV12")
	}
	defer mdCOMRelease(chosen)

	if hr, _, _ := syscall.SyscallN(mdCOMVtable(d.mft, 16), d.mft, 0, chosen, 0); int32(hr) < 0 {
		return fmt.Errorf("IMFTransform::SetOutputType(NV12) failed: 0x%08x", uint32(hr))
	}
	var packedSize uint64
	if int32(mdIMFGetUINT64(chosen, &mdGUIDMTFrameSize, &packedSize)) >= 0 && packedSize != 0 {
		d.surfW = int(packedSize >> 32)
		d.surfH = int(packedSize & 0xffffffff)
	}
	var strideU32 uint32
	if int32(mdIMFGetUINT32(chosen, &mdGUIDMTDefaultStride, &strideU32)) >= 0 && int32(strideU32) > 0 {
		d.stride = int(int32(strideU32))
	} else if d.surfW > 0 {
		d.stride = d.surfW
	}
	var outInfo mdMFTOutputStreamInfo
	if sHR, _, _ := syscall.SyscallN(mdCOMVtable(d.mft, 7), d.mft, 0, uintptr(unsafe.Pointer(&outInfo))); int32(sHR) >= 0 && outInfo.cbSize > 0 {
		d.outSampleSz = outInfo.cbSize
	} else if d.surfW > 0 && d.surfH > 0 {
		d.outSampleSz = uint32(d.stride * d.surfH * 3 / 2)
	} else {
		d.outSampleSz = 1920 * 1088 * 3 / 2
	}
	return nil
}

func (d *winMFH264YUVDecoder) ensureInputLocked(need uint32) error {
	if d.inSample != 0 && d.inBuf != 0 && d.inCap >= need {
		return nil
	}
	mdCOMRelease(d.inBuf)
	mdCOMRelease(d.inSample)
	d.inBuf, d.inSample, d.inCap = 0, 0, 0
	if need < 256*1024 {
		need = 256 * 1024
	}
	smp, buf, capSz, err := mdAllocSamplePair(need)
	if err != nil {
		return err
	}
	d.inSample, d.inBuf, d.inCap = smp, buf, capSz
	return nil
}

func (d *winMFH264YUVDecoder) ensureOutputLocked(need uint32) error {
	if d.outSample != 0 && d.outBuf != 0 && d.outCap >= need {
		_, _, _ = syscall.SyscallN(mdCOMVtable(d.outBuf, 6), d.outBuf, 0)
		return nil
	}
	mdCOMRelease(d.outBuf)
	mdCOMRelease(d.outSample)
	d.outBuf, d.outSample, d.outCap = 0, 0, 0
	smp, buf, capSz, err := mdAllocSamplePair(need)
	if err != nil {
		return err
	}
	d.outSample, d.outBuf, d.outCap = smp, buf, capSz
	return nil
}

func (d *winMFH264YUVDecoder) drainToNV12Locked(dst *YUVFrame, cropW, cropH int) *YUVFrame {
	var out *YUVFrame
	for iter := 0; iter < 8; iter++ {
		if err := d.ensureOutputLocked(d.outSampleSz); err != nil {
			break
		}
		outData := mdMFTOutputDataBuffer{dwStreamID: 0, pSample: d.outSample}
		var outStatus uint32
		pHR, _, _ := syscall.SyscallN(
			mdCOMVtable(d.mft, 25),
			d.mft,
			0,
			1,
			uintptr(unsafe.Pointer(&outData)),
			uintptr(unsafe.Pointer(&outStatus)),
		)
		if outData.pEvents != 0 {
			mdCOMRelease(outData.pEvents)
		}
		if pHR == mdMFETransformStreamChange {
			_ = d.configureNV12OutputLocked()
			continue
		}
		if pHR == mdMFETransformNeedMoreInput || int32(pHR) < 0 {
			break
		}
		var pByte uintptr
		var cbMax, cbCur uint32
		if lHR, _, _ := syscall.SyscallN(mdCOMVtable(d.outBuf, 3), d.outBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) >= 0 && pByte != 0 && cbCur > 0 {
			surfW, surfH := d.surfW, d.surfH
			stride := d.stride
			if stride <= 0 {
				stride = surfW
			}
			dispW, dispH := surfW, surfH
			if cropW > 0 && (surfW == 0 || cropW <= surfW) {
				dispW = cropW
			}
			if cropH > 0 && (surfH == 0 || cropH <= surfH) {
				dispH = cropH
			}
			if surfH <= 0 {
				surfH = (dispH + 15) &^ 15
			}
			if stride <= 0 {
				stride = (dispW + 15) &^ 15
			}
			yLen := stride * surfH
			if dispW > 0 && dispH > 0 && int(cbCur) >= yLen+stride*((dispH+1)/2) {
				raw := unsafe.Slice((*byte)(mdCAddrToPtr(pByte)), cbCur)
				out = CopyNV12PlanesInto(dst, dispW, dispH, raw[:yLen], raw[yLen:], stride, stride, YUVMatrixBT709, false)
				if out != nil {
					dst = out
				}
			}
			_, _, _ = syscall.SyscallN(mdCOMVtable(d.outBuf, 4), d.outBuf)
		}
	}
	return out
}

func (d *winMFH264YUVDecoder) DecodeToNV12(annexB []byte, dst *YUVFrame) (*YUVFrame, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mft == 0 || len(annexB) == 0 {
		return nil, nil
	}
	if err := d.ensureInputLocked(uint32(len(annexB))); err != nil {
		return nil, err
	}
	var pByte uintptr
	var cbMax, cbCur uint32
	if lHR, _, _ := syscall.SyscallN(mdCOMVtable(d.inBuf, 3), d.inBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) < 0 || pByte == 0 {
		return nil, errors.New("IMFMediaBuffer::Lock(input) failed")
	}
	copy(unsafe.Slice((*byte)(mdCAddrToPtr(pByte)), len(annexB)), annexB)
	_, _, _ = syscall.SyscallN(mdCOMVtable(d.inBuf, 4), d.inBuf)
	_, _, _ = syscall.SyscallN(mdCOMVtable(d.inBuf, 6), d.inBuf, uintptr(len(annexB)))

	inHR, _, _ := syscall.SyscallN(mdCOMVtable(d.mft, 24), d.mft, 0, d.inSample, 0)
	var preOut *YUVFrame
	if inHR == mdMFENotAccepting {
		preOut = d.drainToNV12Locked(dst, 0, 0)
		if preOut != nil {
			dst = preOut
		}
		inHR, _, _ = syscall.SyscallN(mdCOMVtable(d.mft, 24), d.mft, 0, d.inSample, 0)
	}
	if int32(inHR) < 0 && inHR != mdMFENotAccepting {
		if preOut != nil {
			return preOut, nil
		}
		return nil, fmt.Errorf("IMFTransform::ProcessInput(dec) failed: 0x%08x", uint32(inHR))
	}
	out := d.drainToNV12Locked(dst, 0, 0)
	if out == nil {
		out = preOut
	}
	return out, nil
}

func (d *winMFH264YUVDecoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	mdCOMRelease(d.inBuf)
	mdCOMRelease(d.inSample)
	mdCOMRelease(d.outBuf)
	mdCOMRelease(d.outSample)
	d.inBuf, d.inSample, d.inCap = 0, 0, 0
	d.outBuf, d.outSample, d.outCap = 0, 0, 0
	if d.mft != 0 {
		mdCOMRelease(d.mft)
		d.mft = 0
	}
	return nil
}
