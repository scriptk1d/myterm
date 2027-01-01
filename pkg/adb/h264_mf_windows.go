// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build windows

/**
 * @file h264_mf_windows.go
 * @brief Zero-CGO (CGO_ENABLED=0) Windows 10/11 built-in MediaFoundation H.264 decoder
 *        (CLSID_CMSH264DecoderMFT in msmpeg2vdec.dll + mfplat.dll) invoked via direct COM
 *        vtable syscall.SyscallN with CODECAPI_AVLowLatencyMode=1, cached COM IMFSample/IMFMediaBuffer
 *        reuse, and MF_E_NOTACCEPTING drain recovery for zero-frame-delay 60-120 Hz output.
 * @ingroup adb
 */
package adb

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
	mfVersion                   uintptr = 0x00020070
	clsctxInprocServer          uintptr = 0x1
	coinitMultithreaded         uintptr = 0x0
	mftMessageNotifyBeginStream uintptr = 0x10000000
	mftMessageNotifyStartStream uintptr = 0x10000003
	mfENotAccepting             uintptr = 0xC00D36B5
	mfETransformNeedMoreInput   uintptr = 0xC00D6D72
	mfETransformStreamChange    uintptr = 0xC00D6D61
)

type mfGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type mftOutputStreamInfo struct {
	dwFlags int32
	cbSize  uint32
	cbAlign uint32
}

type mftOutputDataBuffer struct {
	dwStreamID uint32
	_pad0      uint32
	pSample    uintptr
	dwStatus   uint32
	_pad1      uint32
	pEvents    uintptr
}

var (
	ole32DLL                 = windows.NewLazySystemDLL("ole32.dll")
	mfplatDLL                = windows.NewLazySystemDLL("mfplat.dll")
	procCoInitializeEx       = ole32DLL.NewProc("CoInitializeEx")
	procCoCreateInstance     = ole32DLL.NewProc("CoCreateInstance")
	procMFStartup            = mfplatDLL.NewProc("MFStartup")
	procMFCreateMediaType    = mfplatDLL.NewProc("MFCreateMediaType")
	procMFCreateSample       = mfplatDLL.NewProc("MFCreateSample")
	procMFCreateMemoryBuffer = mfplatDLL.NewProc("MFCreateMemoryBuffer")

	// {62CE7E72-4C71-4D20-B15D-452831A87D9D} CLSID_CMSH264DecoderMFT (built into Windows 10/11 msmpeg2vdec.dll)
	clsidCMSH264DecoderMFT = mfGUID{0x62ce7e72, 0x4c71, 0x4d20, [8]byte{0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d}}
	// {BF94C121-5B05-4E6F-8000-BA598961414D} IID_IMFTransform
	iidIMFTransform = mfGUID{0xbf94c121, 0x5b05, 0x4e6f, [8]byte{0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}}
	// {73646976-0000-0010-8000-00AA00389B71} MFMediaType_Video
	guidMFMediaTypeVideo = mfGUID{0x73646976, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	// {34363248-0000-0010-8000-00AA00389B71} MFVideoFormat_H264 ('H264')
	guidMFVideoFormatH264 = mfGUID{0x34363248, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	// {3231564E-0000-0010-8000-00AA00389B71} MFVideoFormat_NV12 ('NV12')
	guidMFVideoFormatNV12 = mfGUID{0x3231564e, 0x0000, 0x0010, [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	// {48EBA18E-F8C9-4687-BF11-0A74C9F96A8F} MF_MT_MAJOR_TYPE
	guidMFMTMajorType = mfGUID{0x48eba18e, 0xf8c9, 0x4687, [8]byte{0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}}
	// {F7E34C9A-42E8-4714-B74B-CB29D72C35E5} MF_MT_SUBTYPE
	guidMFMTSubtype = mfGUID{0xf7e34c9a, 0x42e8, 0x4714, [8]byte{0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}}
	// {1652C33D-D6B2-4012-B834-72030849A37D} MF_MT_FRAME_SIZE
	guidMFMTFrameSize = mfGUID{0x1652c33d, 0xd6b2, 0x4012, [8]byte{0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}}
	// {644B4E48-1E02-4516-B0EB-C01CA9D49AC6} MF_MT_DEFAULT_STRIDE
	guidMFMTDefaultStride = mfGUID{0x644b4e48, 0x1e02, 0x4516, [8]byte{0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6}}
	// {9C27891A-ED7A-40E1-88E8-B22727A024EE} CODECAPI_AVLowLatencyMode
	guidCodecAPILowLatency = mfGUID{0x9c27891a, 0xed7a, 0x40e1, [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}}
)

func comVtableMethod(obj uintptr, idx uintptr) uintptr {
	vtbl := *(*uintptr)(cAddrToPtr(obj))
	return *(*uintptr)(cAddrToPtr(vtbl + idx*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj uintptr) {
	if obj != 0 {
		_, _, _ = syscall.SyscallN(comVtableMethod(obj, 2), obj)
	}
}

// IMFAttributes vtable layout (mfobjects.h):
// 0..2: QueryInterface, AddRef, Release
// 3..6: GetItem, GetItemType, CompareItem, Compare
// 7: GetUINT32, 8: GetUINT64, 9: GetDouble, 10: GetGUID
// 11..20: GetStringLength..DeleteAllItems
// 21: SetUINT32, 22: SetUINT64, 23: SetDouble, 24: SetGUID

func imfAttrsSetGUID(attrs uintptr, key, val *mfGUID) uintptr {
	hr, _, _ := syscall.SyscallN(comVtableMethod(attrs, 24), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(val)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	return hr
}

func imfAttrsGetGUID(attrs uintptr, key, outVal *mfGUID) uintptr {
	hr, _, _ := syscall.SyscallN(comVtableMethod(attrs, 10), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(outVal)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(outVal)
	return hr
}

func imfAttrsSetUINT32(attrs uintptr, key *mfGUID, val uint32) uintptr {
	hr, _, _ := syscall.SyscallN(comVtableMethod(attrs, 21), attrs, uintptr(unsafe.Pointer(key)), uintptr(val))
	runtime.KeepAlive(key)
	return hr
}

func imfAttrsGetUINT32(attrs uintptr, key *mfGUID, out *uint32) uintptr {
	hr, _, _ := syscall.SyscallN(comVtableMethod(attrs, 7), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(out)))
	runtime.KeepAlive(key)
	return hr
}

func imfAttrsGetUINT64(attrs uintptr, key *mfGUID, out *uint64) uintptr {
	hr, _, _ := syscall.SyscallN(comVtableMethod(attrs, 8), attrs, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(out)))
	runtime.KeepAlive(key)
	return hr
}

type winMFH264Decoder struct {
	mu          sync.Mutex
	mft         uintptr
	surfW       int
	surfH       int
	cropW       int
	cropH       int
	stride      int
	outSampleSz uint32

	inSample  uintptr
	inBuf     uintptr
	inCap     uint32
	outSample uintptr
	outBuf    uintptr
	outCap    uint32
}

func newPlatformH264Decoder() (H264Decoder, error) {
	if err := ole32DLL.Load(); err != nil {
		return nil, err
	}
	if err := mfplatDLL.Load(); err != nil {
		return nil, err
	}
	_, _, _ = procCoInitializeEx.Call(0, coinitMultithreaded)
	if hr, _, _ := procMFStartup.Call(mfVersion, 0); int32(hr) < 0 {
		return nil, fmt.Errorf("MFStartup failed: 0x%08x", uint32(hr))
	}

	var mft uintptr
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCMSH264DecoderMFT)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIMFTransform)),
		uintptr(unsafe.Pointer(&mft)),
	)
	if int32(hr) < 0 || mft == 0 {
		return nil, fmt.Errorf("CoCreateInstance(CMSH264DecoderMFT) failed: 0x%08x", uint32(hr))
	}

	// Enable CODECAPI_AVLowLatencyMode = 1 via IMFTransform::GetAttributes (vtable index 8) so frames emit with 0 reorder delay.
	var mftAttrs uintptr
	if aHR, _, _ := syscall.SyscallN(comVtableMethod(mft, 8), mft, uintptr(unsafe.Pointer(&mftAttrs))); int32(aHR) >= 0 && mftAttrs != 0 {
		_ = imfAttrsSetUINT32(mftAttrs, &guidCodecAPILowLatency, 1)
		comRelease(mftAttrs)
	}

	// Set input type to MFVideoFormat_H264 via IMFTransform::SetInputType (vtable index 15).
	var inType uintptr
	if hr2, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&inType))); int32(hr2) < 0 || inType == 0 {
		comRelease(mft)
		return nil, errors.New("MFCreateMediaType(input) failed")
	}
	_ = imfAttrsSetGUID(inType, &guidMFMTMajorType, &guidMFMediaTypeVideo)
	_ = imfAttrsSetGUID(inType, &guidMFMTSubtype, &guidMFVideoFormatH264)
	setInHR, _, _ := syscall.SyscallN(comVtableMethod(mft, 15), mft, 0, inType, 0)
	comRelease(inType)
	if int32(setInHR) < 0 {
		comRelease(mft)
		return nil, fmt.Errorf("IMFTransform::SetInputType(H264) failed: 0x%08x", uint32(setInHR))
	}

	d := &winMFH264Decoder{mft: mft}
	if err := d.configureNV12OutputLocked(); err != nil {
		comRelease(mft)
		return nil, err
	}

	// IMFTransform::ProcessMessage (vtable index 23)
	_, _, _ = syscall.SyscallN(comVtableMethod(mft, 23), mft, mftMessageNotifyBeginStream, 0)
	_, _, _ = syscall.SyscallN(comVtableMethod(mft, 23), mft, mftMessageNotifyStartStream, 0)
	return d, nil
}

func (d *winMFH264Decoder) Name() string { return "h264-mediafoundation" }

func (d *winMFH264Decoder) configureNV12OutputLocked() error {
	// Enumerate IMFTransform::GetOutputAvailableType (vtable index 14) until MFVideoFormat_NV12 matches.
	var chosen uintptr
	for idx := uintptr(0); idx < 16; idx++ {
		var cand uintptr
		hr, _, _ := syscall.SyscallN(comVtableMethod(d.mft, 14), d.mft, 0, idx, uintptr(unsafe.Pointer(&cand)))
		if int32(hr) < 0 || cand == 0 {
			break
		}
		var sub mfGUID
		if int32(imfAttrsGetGUID(cand, &guidMFMTSubtype, &sub)) >= 0 && sub == guidMFVideoFormatNV12 {
			chosen = cand
			break
		}
		comRelease(cand)
	}
	if chosen == 0 {
		return errors.New("CMSH264DecoderMFT did not offer MFVideoFormat_NV12")
	}
	defer comRelease(chosen)

	// IMFTransform::SetOutputType (vtable index 16)
	hr, _, _ := syscall.SyscallN(comVtableMethod(d.mft, 16), d.mft, 0, chosen, 0)
	if int32(hr) < 0 {
		return fmt.Errorf("IMFTransform::SetOutputType(NV12) failed: 0x%08x", uint32(hr))
	}

	var packedSize uint64
	if int32(imfAttrsGetUINT64(chosen, &guidMFMTFrameSize, &packedSize)) >= 0 && packedSize != 0 {
		d.surfW = int(packedSize >> 32)
		d.surfH = int(packedSize & 0xffffffff)
	}
	var strideU32 uint32
	if int32(imfAttrsGetUINT32(chosen, &guidMFMTDefaultStride, &strideU32)) >= 0 && int32(strideU32) > 0 {
		d.stride = int(int32(strideU32))
	} else if d.surfW > 0 {
		d.stride = d.surfW
	}

	// IMFTransform::GetOutputStreamInfo (vtable index 7)
	var outInfo mftOutputStreamInfo
	if sHR, _, _ := syscall.SyscallN(comVtableMethod(d.mft, 7), d.mft, 0, uintptr(unsafe.Pointer(&outInfo))); int32(sHR) >= 0 && outInfo.cbSize > 0 {
		d.outSampleSz = outInfo.cbSize
	} else if d.surfW > 0 && d.surfH > 0 {
		d.outSampleSz = uint32(d.stride * d.surfH * 3 / 2)
	} else {
		d.outSampleSz = 1920 * 1088 * 3 / 2
	}
	return nil
}

func allocReusableSamplePair(capSize uint32) (sample uintptr, mediaBuf uintptr, actualCap uint32, err error) {
	if capSize < 64*1024 {
		capSize = 64 * 1024
	}
	var buf uintptr
	if hr, _, _ := procMFCreateMemoryBuffer.Call(uintptr(capSize), uintptr(unsafe.Pointer(&buf))); int32(hr) < 0 || buf == 0 {
		return 0, 0, 0, fmt.Errorf("MFCreateMemoryBuffer failed: 0x%08x", uint32(hr))
	}
	var smp uintptr
	if hr, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&smp))); int32(hr) < 0 || smp == 0 {
		comRelease(buf)
		return 0, 0, 0, errors.New("MFCreateSample failed")
	}
	// IMFSample::AddBuffer is vtable index 42
	if aHR, _, _ := syscall.SyscallN(comVtableMethod(smp, 42), smp, buf); int32(aHR) < 0 {
		comRelease(smp)
		comRelease(buf)
		return 0, 0, 0, errors.New("IMFSample::AddBuffer failed")
	}
	return smp, buf, capSize, nil
}

func (d *winMFH264Decoder) ensureInputSampleLocked(need uint32) error {
	if d.inSample != 0 && d.inBuf != 0 && d.inCap >= need {
		return nil
	}
	comRelease(d.inBuf)
	comRelease(d.inSample)
	d.inBuf, d.inSample, d.inCap = 0, 0, 0
	allocSz := need
	if allocSz < 256*1024 {
		allocSz = 256 * 1024
	}
	smp, buf, capSz, err := allocReusableSamplePair(allocSz)
	if err != nil {
		return err
	}
	d.inSample, d.inBuf, d.inCap = smp, buf, capSz
	return nil
}

func (d *winMFH264Decoder) ensureOutputSampleLocked(need uint32) error {
	if d.outSample != 0 && d.outBuf != 0 && d.outCap >= need {
		_, _, _ = syscall.SyscallN(comVtableMethod(d.outBuf, 6), d.outBuf, 0)
		return nil
	}
	comRelease(d.outBuf)
	comRelease(d.outSample)
	d.outBuf, d.outSample, d.outCap = 0, 0, 0
	smp, buf, capSz, err := allocReusableSamplePair(need)
	if err != nil {
		return err
	}
	d.outSample, d.outBuf, d.outCap = smp, buf, capSz
	return nil
}

func (d *winMFH264Decoder) drainOutputsLocked(dst *image.RGBA) *image.RGBA {
	var outImg *image.RGBA
	for iter := 0; iter < 8; iter++ {
		if err := d.ensureOutputSampleLocked(d.outSampleSz); err != nil {
			break
		}
		outData := mftOutputDataBuffer{
			dwStreamID: 0,
			pSample:    d.outSample,
		}
		var outStatus uint32
		// IMFTransform::ProcessOutput is vtable index 25
		pHR, _, _ := syscall.SyscallN(
			comVtableMethod(d.mft, 25),
			d.mft,
			0,
			1,
			uintptr(unsafe.Pointer(&outData)),
			uintptr(unsafe.Pointer(&outStatus)),
		)
		if outData.pEvents != 0 {
			comRelease(outData.pEvents)
		}

		if pHR == mfETransformStreamChange {
			_ = d.configureNV12OutputLocked()
			continue
		}
		if pHR == mfETransformNeedMoreInput || int32(pHR) < 0 {
			break
		}

		var pByte uintptr
		var cbMax, cbCur uint32
		if lHR, _, _ := syscall.SyscallN(comVtableMethod(d.outBuf, 3), d.outBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) >= 0 && pByte != 0 && cbCur > 0 {
			surfW, surfH := d.surfW, d.surfH
			stride := d.stride
			if stride <= 0 {
				stride = surfW
			}
			dispW, dispH := surfW, surfH
			if d.cropW > 0 && (surfW == 0 || d.cropW <= surfW) {
				dispW = d.cropW
			}
			if d.cropH > 0 && (surfH == 0 || d.cropH <= surfH) {
				dispH = d.cropH
			}
			if surfH <= 0 {
				surfH = (dispH + 15) &^ 15
			}
			if stride <= 0 {
				stride = (dispW + 15) &^ 15
			}
			yLen := stride * surfH
			if dispW > 0 && dispH > 0 && int(cbCur) >= yLen+stride*((dispH+1)/2) {
				raw := unsafe.Slice((*byte)(cAddrToPtr(pByte)), cbCur)
				outImg = convertNV12ToRGBA(dst, dispW, dispH, raw[:yLen], raw[yLen:], stride, stride)
				dst = outImg
			}
			_, _, _ = syscall.SyscallN(comVtableMethod(d.outBuf, 4), d.outBuf)
		}
	}
	return outImg
}

func (d *winMFH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mft == 0 || len(annexB) == 0 {
		return nil, nil
	}

	normalized := patchAnnexBAUForPipe(annexB)
	ForEachAnnexBNAL(normalized, func(nal []byte, bodyOffset int) bool {
		body := nal[bodyOffset:]
		if len(body) > 0 && (body[0]&0x1f) == h264NALSPS {
			if w, h, ok := ParseH264SPSDimensions(body); ok {
				d.cropW = w
				d.cropH = h
			}
		}
		return true
	})

	if err := d.ensureInputSampleLocked(uint32(len(normalized))); err != nil {
		return nil, err
	}
	var pByte uintptr
	var cbMax, cbCur uint32
	if lHR, _, _ := syscall.SyscallN(comVtableMethod(d.inBuf, 3), d.inBuf, uintptr(unsafe.Pointer(&pByte)), uintptr(unsafe.Pointer(&cbMax)), uintptr(unsafe.Pointer(&cbCur))); int32(lHR) < 0 || pByte == 0 {
		return nil, errors.New("IMFMediaBuffer::Lock(input) failed")
	}
	copy(unsafe.Slice((*byte)(cAddrToPtr(pByte)), len(normalized)), normalized)
	_, _, _ = syscall.SyscallN(comVtableMethod(d.inBuf, 4), d.inBuf)
	_, _, _ = syscall.SyscallN(comVtableMethod(d.inBuf, 6), d.inBuf, uintptr(len(normalized)))

	// IMFTransform::ProcessInput is vtable index 24
	inHR, _, _ := syscall.SyscallN(comVtableMethod(d.mft, 24), d.mft, 0, d.inSample, 0)
	var preImg *image.RGBA
	if inHR == mfENotAccepting {
		preImg = d.drainOutputsLocked(dst)
		if preImg != nil {
			dst = preImg
		}
		inHR, _, _ = syscall.SyscallN(comVtableMethod(d.mft, 24), d.mft, 0, d.inSample, 0)
	}
	if int32(inHR) < 0 && inHR != mfENotAccepting {
		if preImg != nil {
			return preImg, nil
		}
		return nil, fmt.Errorf("IMFTransform::ProcessInput failed: 0x%08x", uint32(inHR))
	}

	outImg := d.drainOutputsLocked(dst)
	if outImg == nil {
		outImg = preImg
	}
	return outImg, nil
}

func (d *winMFH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	comRelease(d.inBuf)
	comRelease(d.inSample)
	comRelease(d.outBuf)
	comRelease(d.outSample)
	d.inBuf, d.inSample, d.inCap = 0, 0, 0
	d.outBuf, d.outSample, d.outCap = 0, 0, 0
	if d.mft != 0 {
		comRelease(d.mft)
		d.mft = 0
	}
	return nil
}
