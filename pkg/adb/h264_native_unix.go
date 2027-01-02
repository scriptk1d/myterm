// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build (linux || darwin) && (amd64 || arm64)

/**
 * @file h264_native_unix.go
 * @brief Zero-CGO (CGO_ENABLED=0) in-process H.264 decoders on Linux & macOS via ebitengine/purego:
 *          1. macOS Apple VideoToolbox hardware H.264 decoder (zero external deps),
 *          2. FFmpeg libavcodec + libavutil (FFmpeg 4..8+ version-matched multiarch discovery, H.264 codec presence check, low_delay option),
 *          3. OpenH264 (libopenh264.so.5..8 / .dylib) WebRTC DecodeFrameNoDelay with ABI major-version guard.
 * @ingroup adb
 */
package adb

import (
	"errors"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

func newPlatformH264Decoder() (H264Decoder, error) {
	var errs []string
	if runtime.GOOS == "darwin" {
		if dec, err := tryNewVideoToolboxH264Decoder(); err == nil && dec != nil {
			return dec, nil
		} else if err != nil {
			errs = append(errs, "videotoolbox: "+err.Error())
		}
	}
	if dec, err := tryNewAVCodecH264Decoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, "avcodec: "+err.Error())
	}
	if dec, err := tryNewOpenH264Decoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, "openh264: "+err.Error())
	}
	return nil, fmt.Errorf("adb: no in-process native H.264 library available (%s)", strings.Join(errs, "; "))
}

func dlopenFirstAvailable(candidates []string) (uintptr, error) {
	var errs []string
	seen := make(map[string]bool, len(candidates))
	for _, name := range candidates {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		h, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err == nil && h != 0 {
			return h, nil
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
}

func appendGlobMatches(dst []string, patterns ...string) []string {
	for _, pat := range patterns {
		if matches, err := filepath.Glob(pat); err == nil {
			dst = append(dst, matches...)
		}
	}
	return dst
}

func linuxSharedLibCandidates(soname string) []string {
	out := []string{
		soname,
		"/lib/x86_64-linux-gnu/" + soname,
		"/usr/lib/x86_64-linux-gnu/" + soname,
		"/lib/aarch64-linux-gnu/" + soname,
		"/usr/lib/aarch64-linux-gnu/" + soname,
		"/usr/lib64/" + soname,
		"/usr/lib/" + soname,
		"/usr/local/lib64/" + soname,
		"/usr/local/lib/" + soname,
	}
	out = appendGlobMatches(out,
		"/lib/*-linux-gnu/"+soname+".*",
		"/usr/lib/*-linux-gnu/"+soname+".*",
		"/usr/lib64/"+soname+".*",
		"/usr/lib/"+soname+".*",
	)
	return out
}

// ============================================================================
// 1. OpenH264 (libopenh264) Zero-Delay In-Process Decoder (DecodeFrameNoDelay)
// ============================================================================

type openH264CodecVersion struct {
	uMajor    uint32
	uMinor    uint32
	uRevision uint32
	uReserved uint32
}

type openH264VideoProperty struct {
	size         uint32
	eVideoBsType int32
}

type openH264DecodingParam struct {
	pFileNameRestructed uintptr
	uiCpuLoad           uint32
	uiTargetDqLayer     uint8
	_pad0               [3]byte
	eEcActiveIdc        int32
	bParseOnly          uint8
	_pad1               [3]byte
	sVideoProperty      openH264VideoProperty
}

type openH264SysMemBuffer struct {
	iWidth  int32
	iHeight int32
	iFormat int32
	iStride [2]int32
}

type openH264BufferInfo struct {
	iBufferStatus     int32
	_pad0             int32
	uiInBsTimeStamp   uint64
	uiOutYuvTimeStamp uint64
	usrData           openH264SysMemBuffer
	_padUnion         [8]byte
	pDst              [3]uintptr
	_padTail          [32]byte
}

var (
	openH264Once          sync.Once
	openH264Err           error
	welsCreateDecoderFn   func(ppDecoder *uintptr) int32
	welsDestroyDecoderFn  func(pDecoder uintptr)
	welsGetCodecVersionFn func(pVersion uintptr)
)

func ensureOpenH264Loaded() error {
	openH264Once.Do(func() {
		var cands []string
		if env := os.Getenv("MYTERM_LIBOPENH264_PATH"); env != "" {
			cands = append(cands, env)
		}
		if runtime.GOOS == "darwin" {
			cands = append(cands,
				"libopenh264.dylib",
				"libopenh264.8.dylib",
				"libopenh264.7.dylib",
				"libopenh264.6.dylib",
				"/opt/homebrew/lib/libopenh264.dylib",
				"/usr/local/lib/libopenh264.dylib",
			)
		} else {
			for _, ver := range []string{"libopenh264.so.8", "libopenh264.so.7", "libopenh264.so.6", "libopenh264.so.5", "libopenh264.so"} {
				cands = append(cands, linuxSharedLibCandidates(ver)...)
			}
			cands = appendGlobMatches(cands,
				"/usr/lib/libopenh264.so*",
				"/usr/lib64/libopenh264.so*",
				"/lib/*-linux-gnu/libopenh264.so*",
				"/usr/lib/*-linux-gnu/libopenh264.so*",
				"/usr/local/lib*/libopenh264.so*",
			)
		}
		h, err := dlopenFirstAvailable(cands)
		if err != nil {
			openH264Err = err
			return
		}
		createSym, err1 := purego.Dlsym(h, "WelsCreateDecoder")
		destroySym, err2 := purego.Dlsym(h, "WelsDestroyDecoder")
		if err1 != nil || err2 != nil || createSym == 0 || destroySym == 0 {
			openH264Err = errors.New("missing WelsCreateDecoder/WelsDestroyDecoder")
			return
		}
		if verSym, errV := purego.Dlsym(h, "WelsGetCodecVersionEx"); errV == nil && verSym != 0 {
			purego.RegisterFunc(&welsGetCodecVersionFn, verSym)
			var ver openH264CodecVersion
			welsGetCodecVersionFn(uintptr(unsafe.Pointer(&ver)))
			runtime.KeepAlive(&ver)
			// OpenH264 1.x and 2.x share the stable ISVCDecoder vtable ABI; reject unknown major > 2.
			if ver.uMajor == 0 || ver.uMajor > 2 {
				openH264Err = fmt.Errorf("unsupported libopenh264 ABI major version %d", ver.uMajor)
				return
			}
		}
		purego.RegisterFunc(&welsCreateDecoderFn, createSym)
		purego.RegisterFunc(&welsDestroyDecoderFn, destroySym)
	})
	return openH264Err
}

type openH264Decoder struct {
	mu             sync.Mutex
	decPtr         uintptr
	vInit          func(this uintptr, param uintptr) int64
	vUninit        func(this uintptr) int64
	vDecodeNoDelay func(this uintptr, src *byte, srcLen int32, ppDst uintptr, pInfo uintptr) int32
}

func tryNewOpenH264Decoder() (H264Decoder, error) {
	if err := ensureOpenH264Loaded(); err != nil {
		return nil, err
	}
	var decPtr uintptr
	if rc := welsCreateDecoderFn(&decPtr); rc != 0 || decPtr == 0 {
		return nil, fmt.Errorf("WelsCreateDecoder failed: %d", rc)
	}
	vtablePtr := *(*uintptr)(cAddrToPtr(decPtr))
	if vtablePtr == 0 {
		welsDestroyDecoderFn(decPtr)
		return nil, errors.New("null ISVCDecoder vtable")
	}
	vtable := unsafe.Slice((*uintptr)(cAddrToPtr(vtablePtr)), 8)

	d := &openH264Decoder{decPtr: decPtr}
	purego.RegisterFunc(&d.vInit, vtable[0])
	purego.RegisterFunc(&d.vUninit, vtable[1])
	purego.RegisterFunc(&d.vDecodeNoDelay, vtable[3])

	param := openH264DecodingParam{
		uiTargetDqLayer: 255,
		eEcActiveIdc:    1, // ERROR_CON_FRAME_COPY
		sVideoProperty: openH264VideoProperty{
			size:         uint32(unsafe.Sizeof(openH264VideoProperty{})),
			eVideoBsType: 0, // VIDEO_BITSTREAM_AVC
		},
	}
	rc := d.vInit(decPtr, uintptr(unsafe.Pointer(&param)))
	runtime.KeepAlive(&param)
	if rc != 0 {
		welsDestroyDecoderFn(decPtr)
		return nil, fmt.Errorf("ISVCDecoder::Initialize failed: %d", rc)
	}
	return d, nil
}

func (d *openH264Decoder) Name() string { return "h264-openh264" }

func (d *openH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decPtr == 0 || len(annexB) == 0 {
		return nil, nil
	}

	normalized := patchAnnexBAUForPipe(annexB)
	var outImg *image.RGBA
	var lastErrRC int32
	ForEachAnnexBNAL(normalized, func(nal []byte, bodyOff int) bool {
		if len(nal) <= bodyOff {
			return true
		}
		nt := nal[bodyOff] & 0x1f
		var planes [3]uintptr
		var info openH264BufferInfo
		rc := d.vDecodeNoDelay(d.decPtr, &nal[0], int32(len(nal)), uintptr(unsafe.Pointer(&planes[0])), uintptr(unsafe.Pointer(&info)))
		if rc != 0 && (nt == h264NALSPS || nt == h264NALPPS || nt == h264NALIDRSlice || nt == h264NALNonIDRSlice) {
			lastErrRC = rc
		}
		runtime.KeepAlive(nal)
		if info.iBufferStatus == 1 && planes[0] != 0 && planes[1] != 0 && planes[2] != 0 {
			w := int(info.usrData.iWidth)
			h := int(info.usrData.iHeight)
			yStride := int(info.usrData.iStride[0])
			uvStride := int(info.usrData.iStride[1])
			if w > 0 && h > 0 && yStride >= w && uvStride >= (w/2) {
				ySlice := unsafe.Slice((*byte)(cAddrToPtr(planes[0])), yStride*h)
				uSlice := unsafe.Slice((*byte)(cAddrToPtr(planes[1])), uvStride*((h+1)/2))
				vSlice := unsafe.Slice((*byte)(cAddrToPtr(planes[2])), uvStride*((h+1)/2))
				outImg = convertI420ToRGBA(dst, w, h, ySlice, uSlice, vSlice, yStride, uvStride, uvStride)
				dst = outImg
			}
		}
		runtime.KeepAlive(&planes)
		runtime.KeepAlive(&info)
		return true
	})
	if outImg == nil && lastErrRC != 0 {
		return nil, fmt.Errorf("openh264 decode error (unsupported High-Profile 8x8dct or corrupted NAL): 0x%x", uint32(lastErrRC))
	}
	return outImg, nil
}

func (d *openH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decPtr != 0 {
		_ = d.vUninit(d.decPtr)
		welsDestroyDecoderFn(d.decPtr)
		d.decPtr = 0
	}
	return nil
}

// ============================================================================
// 2. FFmpeg libavcodec + libavutil In-Process Zero-Delay Decoder
// ============================================================================

const (
	avCodecIDH264      int32 = 27
	avPixFmtYUV420P    int32 = 0
	avPixFmtYUVJ420P   int32 = 12
	avPixFmtNV12       int32 = 23
	avErrorEAGAINLinux int32 = -11
	avErrorEAGAINDarw  int32 = -35
	avErrorEOF         int32 = -541478725 // AVERROR_EOF = -('E' | ('O'<<8) | ('F'<<16) | (' '<<24))
)

// ABI-frozen prefix of AVFrame across FFmpeg 3.x / 4.x / 5.x / 6.x / 7.x / 8.x on 64-bit platforms.
type avFramePrefix struct {
	data         [8]uintptr
	linesize     [8]int32
	extendedData uintptr
	width        int32
	height       int32
	nbSamples    int32
	format       int32
}

// ABI-frozen prefix of AVPacket across FFmpeg 3.x / 4.x / 5.x / 6.x / 7.x / 8.x on 64-bit platforms.
type avPacketPrefix struct {
	buf  uintptr
	pts  int64
	dts  int64
	data uintptr
	size int32
}

var (
	avCodecOnce          sync.Once
	avCodecErr           error
	fnAVCodecFindDecoder func(id int32) uintptr
	fnAVCodecAllocCtx3   func(codec uintptr) uintptr
	fnAVCodecFreeCtx     func(pCtx *uintptr)
	fnAVCodecOpen2       func(ctx uintptr, codec uintptr, opts uintptr) int32
	fnAVPacketAlloc      func() uintptr
	fnAVPacketFree       func(pPkt *uintptr)
	fnAVNewPacket        func(pkt uintptr, size int32) int32
	fnAVPacketUnref      func(pkt uintptr)
	fnAVFrameAlloc       func() uintptr
	fnAVFrameFree        func(pFrame *uintptr)
	fnAVFrameUnref       func(frame uintptr)
	fnAVCodecSendPacket  func(ctx uintptr, pkt uintptr) int32
	fnAVCodecRecvFrame   func(ctx uintptr, frame uintptr) int32
	fnAVOptSet           func(obj uintptr, name string, val string, searchFlags int32) int32
)

func ensureAVCodecLoaded() error {
	avCodecOnce.Do(func() {
		type libPair struct {
			avutil  []string
			avcodec []string
		}
		var pairs []libPair
		if envUtil, envCodec := strings.TrimSpace(os.Getenv("MYTERM_LIBAVUTIL_PATH")), strings.TrimSpace(os.Getenv("MYTERM_LIBAVCODEC_PATH")); envUtil != "" && envCodec != "" {
			pairs = append(pairs, libPair{avutil: []string{envUtil}, avcodec: []string{envCodec}})
		}
		if runtime.GOOS == "darwin" {
			pairs = append(pairs, libPair{
				avutil:  []string{"/opt/homebrew/lib/libavutil.dylib", "/usr/local/lib/libavutil.dylib", "libavutil.dylib"},
				avcodec: []string{"/opt/homebrew/lib/libavcodec.dylib", "/usr/local/lib/libavcodec.dylib", "libavcodec.dylib"},
			})
		} else {
			// Strictly pair matching FFmpeg ABI major versions across Debian/Ubuntu/Arch/Fedora/RHEL/Nix multiarch dirs.
			versionPairs := [][2]string{
				{"libavutil.so.61", "libavcodec.so.63"},
				{"libavutil.so.60", "libavcodec.so.62"},
				{"libavutil.so.59", "libavcodec.so.61"},
				{"libavutil.so.58", "libavcodec.so.60"},
				{"libavutil.so.57", "libavcodec.so.59"},
				{"libavutil.so.56", "libavcodec.so.58"},
			}
			for _, vp := range versionPairs {
				pairs = append(pairs, libPair{
					avutil:  linuxSharedLibCandidates(vp[0]),
					avcodec: linuxSharedLibCandidates(vp[1]),
				})
			}
			pairs = append(pairs, libPair{
				avutil:  linuxSharedLibCandidates("libavutil.so"),
				avcodec: linuxSharedLibCandidates("libavcodec.so"),
			})
		}

		var uH, cH uintptr
		var lastErr error
		for _, p := range pairs {
			uh, e1 := dlopenFirstAvailable(p.avutil)
			if e1 != nil {
				lastErr = e1
				continue
			}
			ch, e2 := dlopenFirstAvailable(p.avcodec)
			if e2 != nil {
				lastErr = e2
				continue
			}
			// Verify that this libavcodec build actually includes the H.264 decoder
			// (e.g. skip stripped distro `libavcodec-free` if a full build exists elsewhere).
			findSym, fErr := purego.Dlsym(ch, "avcodec_find_decoder")
			if fErr != nil || findSym == 0 {
				lastErr = errors.New("missing avcodec_find_decoder")
				continue
			}
			var probeFind func(id int32) uintptr
			purego.RegisterFunc(&probeFind, findSym)
			if probeFind(avCodecIDH264) == 0 {
				lastErr = errors.New("loaded libavcodec lacks H.264 decoder support")
				continue
			}
			uH, cH = uh, ch
			break
		}
		if uH == 0 || cH == 0 {
			if lastErr == nil {
				lastErr = errors.New("libavcodec/libavutil not found")
			}
			avCodecErr = lastErr
			return
		}

		bind := func(h uintptr, fnPtr any, name string) bool {
			sym, sErr := purego.Dlsym(h, name)
			if sErr != nil || sym == 0 {
				avCodecErr = fmt.Errorf("missing %s", name)
				return false
			}
			purego.RegisterFunc(fnPtr, sym)
			return true
		}

		if !bind(cH, &fnAVCodecFindDecoder, "avcodec_find_decoder") ||
			!bind(cH, &fnAVCodecAllocCtx3, "avcodec_alloc_context3") ||
			!bind(cH, &fnAVCodecFreeCtx, "avcodec_free_context") ||
			!bind(cH, &fnAVCodecOpen2, "avcodec_open2") ||
			!bind(cH, &fnAVPacketAlloc, "av_packet_alloc") ||
			!bind(cH, &fnAVPacketFree, "av_packet_free") ||
			!bind(cH, &fnAVNewPacket, "av_new_packet") ||
			!bind(cH, &fnAVPacketUnref, "av_packet_unref") ||
			!bind(cH, &fnAVCodecSendPacket, "avcodec_send_packet") ||
			!bind(cH, &fnAVCodecRecvFrame, "avcodec_receive_frame") ||
			!bind(uH, &fnAVFrameAlloc, "av_frame_alloc") ||
			!bind(uH, &fnAVFrameFree, "av_frame_free") ||
			!bind(uH, &fnAVFrameUnref, "av_frame_unref") {
			return
		}
		if optSym, oErr := purego.Dlsym(uH, "av_opt_set"); oErr == nil && optSym != 0 {
			purego.RegisterFunc(&fnAVOptSet, optSym)
		}
	})
	return avCodecErr
}

type avCodecH264Decoder struct {
	mu    sync.Mutex
	ctx   uintptr
	pkt   uintptr
	frame uintptr
}

func tryNewAVCodecH264Decoder() (H264Decoder, error) {
	if err := ensureAVCodecLoaded(); err != nil {
		return nil, err
	}
	codec := fnAVCodecFindDecoder(avCodecIDH264)
	if codec == 0 {
		return nil, errors.New("avcodec_find_decoder(H264) returned nil")
	}
	ctx := fnAVCodecAllocCtx3(codec)
	if ctx == 0 {
		return nil, errors.New("avcodec_alloc_context3 failed")
	}
	if fnAVOptSet != nil {
		// Enable AV_CODEC_FLAG_LOW_DELAY and single-thread zero-frame-lag decoding via ABI-safe AVOption API.
		_ = fnAVOptSet(ctx, "flags", "+low_delay", 1)
		_ = fnAVOptSet(ctx, "threads", "1", 1)
	}
	if rc := fnAVCodecOpen2(ctx, codec, 0); rc < 0 {
		fnAVCodecFreeCtx(&ctx)
		return nil, fmt.Errorf("avcodec_open2 failed: %d", rc)
	}
	pkt := fnAVPacketAlloc()
	frame := fnAVFrameAlloc()
	if pkt == 0 || frame == 0 {
		if pkt != 0 {
			fnAVPacketFree(&pkt)
		}
		if frame != 0 {
			fnAVFrameFree(&frame)
		}
		fnAVCodecFreeCtx(&ctx)
		return nil, errors.New("av_packet_alloc/av_frame_alloc failed")
	}
	return &avCodecH264Decoder{ctx: ctx, pkt: pkt, frame: frame}, nil
}

func (d *avCodecH264Decoder) Name() string { return "h264-avcodec" }

func (d *avCodecH264Decoder) drainFramesLocked(dst *image.RGBA) *image.RGBA {
	var outImg *image.RGBA
	for fnAVCodecRecvFrame(d.ctx, d.frame) == 0 {
		fh := (*avFramePrefix)(cAddrToPtr(d.frame))
		w := int(fh.width)
		h := int(fh.height)
		if w > 0 && h > 0 {
			switch fh.format {
			case avPixFmtYUV420P, avPixFmtYUVJ420P:
				yS, uS, vS := int(fh.linesize[0]), int(fh.linesize[1]), int(fh.linesize[2])
				if fh.data[0] != 0 && fh.data[1] != 0 && fh.data[2] != 0 && yS >= w && uS >= w/2 && vS >= w/2 {
					yPlane := unsafe.Slice((*byte)(cAddrToPtr(fh.data[0])), yS*h)
					uPlane := unsafe.Slice((*byte)(cAddrToPtr(fh.data[1])), uS*((h+1)/2))
					vPlane := unsafe.Slice((*byte)(cAddrToPtr(fh.data[2])), vS*((h+1)/2))
					outImg = convertI420ToRGBA(dst, w, h, yPlane, uPlane, vPlane, yS, uS, vS)
					dst = outImg
				}
			case avPixFmtNV12:
				yS, uvS := int(fh.linesize[0]), int(fh.linesize[1])
				if fh.data[0] != 0 && fh.data[1] != 0 && yS >= w && uvS >= w {
					yPlane := unsafe.Slice((*byte)(cAddrToPtr(fh.data[0])), yS*h)
					uvPlane := unsafe.Slice((*byte)(cAddrToPtr(fh.data[1])), uvS*((h+1)/2))
					outImg = convertNV12ToRGBA(dst, w, h, yPlane, uvPlane, yS, uvS)
					dst = outImg
				}
			}
		}
		fnAVFrameUnref(d.frame)
	}
	return outImg
}

func (d *avCodecH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx == 0 || len(annexB) == 0 {
		return nil, nil
	}
	normalized := patchAnnexBAUForPipe(annexB)
	if rc := fnAVNewPacket(d.pkt, int32(len(normalized))); rc < 0 {
		return nil, fmt.Errorf("av_new_packet failed: %d", rc)
	}
	ph := (*avPacketPrefix)(cAddrToPtr(d.pkt))
	if ph.data == 0 {
		fnAVPacketUnref(d.pkt)
		return nil, errors.New("av_new_packet null data")
	}
	copy(unsafe.Slice((*byte)(cAddrToPtr(ph.data)), len(normalized)), normalized)
	sendRC := fnAVCodecSendPacket(d.ctx, d.pkt)
	var preImg *image.RGBA
	if sendRC == avErrorEAGAINLinux || sendRC == avErrorEAGAINDarw {
		preImg = d.drainFramesLocked(dst)
		if preImg != nil {
			dst = preImg
		}
		sendRC = fnAVCodecSendPacket(d.ctx, d.pkt)
	}
	fnAVPacketUnref(d.pkt)
	if sendRC < 0 && sendRC != avErrorEOF {
		if preImg != nil {
			return preImg, nil
		}
		return nil, fmt.Errorf("avcodec_send_packet error: %d", sendRC)
	}

	outImg := d.drainFramesLocked(dst)
	if outImg == nil {
		outImg = preImg
	}
	return outImg, nil
}

func (d *avCodecH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.frame != 0 {
		fnAVFrameFree(&d.frame)
		d.frame = 0
	}
	if d.pkt != 0 {
		fnAVPacketFree(&d.pkt)
		d.pkt = 0
	}
	if d.ctx != 0 {
		fnAVCodecFreeCtx(&d.ctx)
		d.ctx = 0
	}
	return nil
}
