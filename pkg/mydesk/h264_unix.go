// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build (linux || darwin) && (amd64 || arm64)

/**
 * @file h264_unix.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) in-process H.264 hardware & native video encoder/decoder on Linux and macOS:
 *        - macOS: Apple `VideoToolbox.framework` hardware `VTCompressionSession` + `VTDecompressionSession` (`NV12`)
 *        - Linux: GStreamer VA-API hardware (`vah264lpenc`/`vah264enc`/`vaapih264enc`) + `libavcodec`/`libavutil`
 *          (`h264_nvenc`, `h264_qsv`, `h264_amf`, `h264_v4l2m2m`, `libx264` zerolatency, `libopenh264`) +
 *          direct `libopenh264` (`WelsCreateSVCEncoder` / `WelsCreateDecoder`) outputting direct `NV12` `YUVFrame`s.
 * @ingroup mydesk
 */
package mydesk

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

	var errs []string
	if runtime.GOOS == "darwin" {
		if enc, err := tryNewVideoToolboxH264Encoder(w, h, fps, bitrateBps); err == nil && enc != nil {
			return enc, nil
		} else if err != nil {
			errs = append(errs, "videotoolbox: "+err.Error())
		}
	}
	if runtime.GOOS == "linux" {
		if enc, err := tryNewGstVAAPIH264Encoder(w, h, fps, bitrateBps); err == nil && enc != nil {
			return enc, nil
		} else if err != nil {
			errs = append(errs, "gst-vaapi: "+err.Error())
		}
	}
	if enc, err := tryNewAVCodecH264Encoder(w, h, fps, bitrateBps); err == nil && enc != nil {
		return enc, nil
	} else if err != nil {
		errs = append(errs, "avcodec: "+err.Error())
	}
	return nil, fmt.Errorf("mydesk: no zero-CGO H.264 encoder available (%s)", strings.Join(errs, "; "))
}

func newPlatformH264YUVDecoder() (H264YUVDecoder, error) {
	var errs []string
	if runtime.GOOS == "darwin" {
		if dec, err := tryNewVideoToolboxH264YUVDecoder(); err == nil && dec != nil {
			return dec, nil
		} else if err != nil {
			errs = append(errs, "videotoolbox: "+err.Error())
		}
	}
	if dec, err := tryNewAVCodecH264YUVDecoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, "avcodec: "+err.Error())
	}
	if dec, err := tryNewOpenH264YUVDecoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, "openh264: "+err.Error())
	}
	return nil, fmt.Errorf("mydesk: no zero-CGO H.264 YUV decoder available (%s)", strings.Join(errs, "; "))
}

func mdDlopenFirst(candidates []string) (uintptr, error) {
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

func mdAppendGlob(dst []string, patterns ...string) []string {
	for _, pat := range patterns {
		if matches, err := filepath.Glob(pat); err == nil {
			dst = append(dst, matches...)
		}
	}
	return dst
}

func mdLinuxSharedCandidates(soname string) []string {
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
	out = mdAppendGlob(out,
		"/lib/*-linux-gnu/"+soname+".*",
		"/usr/lib/*-linux-gnu/"+soname+".*",
		"/usr/lib64/"+soname+".*",
		"/usr/lib/"+soname+".*",
	)
	return out
}

// ============================================================================
// 1. In-Process GStreamer VA-API Hardware H.264 Encoder (Linux Intel/AMD GPU)
// ============================================================================

var (
	mdGstOnce               sync.Once
	mdGstErr                error
	mdGstInitCheck          func(argc uintptr, argv uintptr, errOut *uintptr) int32
	mdGstParseLaunch        func(desc string, errOut *uintptr) uintptr
	mdGstBinGetByName       func(bin uintptr, name string) uintptr
	mdGstElementSetState    func(elem uintptr, state int32) int32
	mdGstObjectUnref        func(obj uintptr)
	mdGstMiniObjectUnref    func(obj uintptr)
	mdGstBufferNewWrapped   func(mem uintptr, size uintptr) uintptr
	mdGstAppSrcPushBuffer   func(appsrc uintptr, buf uintptr) int32
	mdGstAppSinkPullTimeout func(appsink uintptr, timeoutNs uint64) uintptr
	mdGstSampleGetBuffer    func(sample uintptr) uintptr
	mdGstBufferExtractDup   func(buf uintptr, offset uintptr, size uintptr, dest *uintptr, destSize *uintptr)
	mdGFree                 func(mem uintptr)
	mdGMalloc               func(size uintptr) uintptr
	mdGstForceKeyUnitEvent  func(runningTime uint64, allHeaders int32, count uint32) uintptr
	mdGstElementSendEvent   func(elem uintptr, ev uintptr) int32
)

func ensureMDGstLoaded() error {
	mdGstOnce.Do(func() {
		if matches, _ := filepath.Glob("/dev/dri/renderD*"); len(matches) == 0 {
			mdGstErr = errors.New("no /dev/dri/renderD* GPU node")
			return
		}
		glibH, err := mdDlopenFirst(mdLinuxSharedCandidates("libglib-2.0.so.0"))
		if err != nil {
			mdGstErr = err
			return
		}
		gstH, err := mdDlopenFirst(mdLinuxSharedCandidates("libgstreamer-1.0.so.0"))
		if err != nil {
			mdGstErr = err
			return
		}
		appH, err := mdDlopenFirst(mdLinuxSharedCandidates("libgstapp-1.0.so.0"))
		if err != nil {
			mdGstErr = err
			return
		}
		vidH, _ := mdDlopenFirst(mdLinuxSharedCandidates("libgstvideo-1.0.so.0"))

		bind := func(h uintptr, fn any, sym string) bool {
			addr, sErr := purego.Dlsym(h, sym)
			if sErr != nil || addr == 0 {
				mdGstErr = fmt.Errorf("missing %s", sym)
				return false
			}
			purego.RegisterFunc(fn, addr)
			return true
		}
		if !bind(glibH, &mdGFree, "g_free") ||
			!bind(glibH, &mdGMalloc, "g_malloc") ||
			!bind(gstH, &mdGstInitCheck, "gst_init_check") ||
			!bind(gstH, &mdGstParseLaunch, "gst_parse_launch") ||
			!bind(gstH, &mdGstBinGetByName, "gst_bin_get_by_name") ||
			!bind(gstH, &mdGstElementSetState, "gst_element_set_state") ||
			!bind(gstH, &mdGstObjectUnref, "gst_object_unref") ||
			!bind(gstH, &mdGstMiniObjectUnref, "gst_mini_object_unref") ||
			!bind(gstH, &mdGstBufferNewWrapped, "gst_buffer_new_wrapped") ||
			!bind(gstH, &mdGstSampleGetBuffer, "gst_sample_get_buffer") ||
			!bind(gstH, &mdGstBufferExtractDup, "gst_buffer_extract_dup") ||
			!bind(gstH, &mdGstElementSendEvent, "gst_element_send_event") ||
			!bind(appH, &mdGstAppSrcPushBuffer, "gst_app_src_push_buffer") ||
			!bind(appH, &mdGstAppSinkPullTimeout, "gst_app_sink_try_pull_sample") {
			return
		}
		if vidH != 0 {
			if evSym, eErr := purego.Dlsym(vidH, "gst_video_event_new_downstream_force_key_unit"); eErr == nil && evSym != 0 {
				purego.RegisterFunc(&mdGstForceKeyUnitEvent, evSym)
			}
		}
		var gerr uintptr
		if mdGstInitCheck(0, 0, &gerr) == 0 {
			mdGstErr = errors.New("gst_init_check failed")
		}
	})
	return mdGstErr
}

type gstVAAPIH264Encoder struct {
	mu       sync.Mutex
	name     string
	w        int
	h        int
	pipeline uintptr
	appsrc   uintptr
	encElem  uintptr
	appsink  uintptr
	nv12Buf  []byte
	keyCount uint32
}

func tryNewGstVAAPIH264Encoder(w, h, fps, bitrateBps int) (H264VideoEncoder, error) {
	if err := ensureMDGstLoaded(); err != nil {
		return nil, err
	}
	kbps := max(800, bitrateBps/1000)
	candidates := []struct {
		elem string
		desc string
	}{
		{
			elem: "vah264lpenc",
			desc: fmt.Sprintf("appsrc name=src is-live=true format=3 do-timestamp=true ! video/x-raw,format=NV12,width=%d,height=%d,framerate=%d/1 ! vah264lpenc name=enc bitrate=%d b-frames=0 key-int-max=120 target-usage=7 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false max-buffers=2 drop=true", w, h, fps, kbps),
		},
		{
			elem: "vah264enc",
			desc: fmt.Sprintf("appsrc name=src is-live=true format=3 do-timestamp=true ! video/x-raw,format=NV12,width=%d,height=%d,framerate=%d/1 ! vah264enc name=enc bitrate=%d b-frames=0 key-int-max=120 target-usage=7 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false max-buffers=2 drop=true", w, h, fps, kbps),
		},
		{
			elem: "vaapih264enc",
			desc: fmt.Sprintf("appsrc name=src is-live=true format=3 do-timestamp=true ! video/x-raw,format=NV12,width=%d,height=%d,framerate=%d/1 ! vaapih264enc name=enc bitrate=%d max-bframes=0 keyframe-period=120 quality-level=7 ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false max-buffers=2 drop=true", w, h, fps, kbps),
		},
	}
	for _, cand := range candidates {
		var gerr uintptr
		pipe := mdGstParseLaunch(cand.desc, &gerr)
		if pipe == 0 || gerr != 0 {
			if pipe != 0 {
				mdGstObjectUnref(pipe)
			}
			continue
		}
		src := mdGstBinGetByName(pipe, "src")
		encEl := mdGstBinGetByName(pipe, "enc")
		sink := mdGstBinGetByName(pipe, "sink")
		if src == 0 || sink == 0 || mdGstElementSetState(pipe, 4) == 0 {
			if src != 0 {
				mdGstObjectUnref(src)
			}
			if encEl != 0 {
				mdGstObjectUnref(encEl)
			}
			if sink != 0 {
				mdGstObjectUnref(sink)
			}
			mdGstElementSetState(pipe, 1)
			mdGstObjectUnref(pipe)
			continue
		}
		ge := &gstVAAPIH264Encoder{
			name:     "h264-" + cand.elem + "-hw",
			w:        w,
			h:        h,
			pipeline: pipe,
			appsrc:   src,
			encElem:  encEl,
			appsink:  sink,
			nv12Buf:  make([]byte, w*h+w*(h/2)),
		}
		testImg := image.NewRGBA(image.Rect(0, 0, w, h))
		if au, _, tErr := ge.EncodeRGBA(testImg, true, bitrateBps); tErr == nil && len(au) > 0 {
			return ge, nil
		}
		_ = ge.Close()
	}
	return nil, errors.New("no working GStreamer VA-API H.264 element")
}

func (e *gstVAAPIH264Encoder) Name() string     { return e.name }
func (e *gstVAAPIH264Encoder) IsHardware() bool { return true }

func (e *gstVAAPIH264Encoder) EncodeRGBA(rgba *image.RGBA, forceIDR bool, _ int) ([]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pipeline == 0 || rgba == nil {
		return nil, false, errors.New("gst-vaapi encoder closed")
	}
	if forceIDR && e.encElem != 0 && mdGstForceKeyUnitEvent != nil {
		e.keyCount++
		if ev := mdGstForceKeyUnitEvent(^uint64(0), 1, e.keyCount); ev != 0 {
			_ = mdGstElementSendEvent(e.encElem, ev)
		}
	}
	ySize := e.w * e.h
	ConvertRGBAToNV12Parallel(rgba, e.nv12Buf[:ySize], e.nv12Buf[ySize:], e.w, e.w)
	cMem := mdGMalloc(uintptr(len(e.nv12Buf)))
	if cMem == 0 {
		return nil, false, errors.New("g_malloc failed")
	}
	copy(unsafe.Slice((*byte)(mdCAddrToPtr(cMem)), len(e.nv12Buf)), e.nv12Buf)
	gBuf := mdGstBufferNewWrapped(cMem, uintptr(len(e.nv12Buf)))
	if gBuf == 0 {
		mdGFree(cMem)
		return nil, false, errors.New("gst_buffer_new_wrapped failed")
	}
	if mdGstAppSrcPushBuffer(e.appsrc, gBuf) != 0 {
		return nil, false, errors.New("gst_app_src_push_buffer failed")
	}
	sample := mdGstAppSinkPullTimeout(e.appsink, 40_000_000) // 40ms
	if sample == 0 {
		return nil, false, nil
	}
	defer mdGstMiniObjectUnref(sample)
	sBuf := mdGstSampleGetBuffer(sample)
	if sBuf == 0 {
		return nil, false, nil
	}
	var cData uintptr
	var cLen uintptr
	mdGstBufferExtractDup(sBuf, 0, ^uintptr(0), &cData, &cLen)
	if cData == 0 || cLen == 0 {
		if cData != 0 {
			mdGFree(cData)
		}
		return nil, false, nil
	}
	out := make([]byte, int(cLen))
	copy(out, unsafe.Slice((*byte)(mdCAddrToPtr(cData)), int(cLen)))
	mdGFree(cData)
	return out, h264ContainsIDR(out), nil
}

func (e *gstVAAPIH264Encoder) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pipeline != 0 {
		mdGstElementSetState(e.pipeline, 1)
	}
	if e.appsrc != 0 {
		mdGstObjectUnref(e.appsrc)
		e.appsrc = 0
	}
	if e.encElem != 0 {
		mdGstObjectUnref(e.encElem)
		e.encElem = 0
	}
	if e.appsink != 0 {
		mdGstObjectUnref(e.appsink)
		e.appsink = 0
	}
	if e.pipeline != 0 {
		mdGstObjectUnref(e.pipeline)
		e.pipeline = 0
	}
	return nil
}

// ============================================================================
// 2. FFmpeg libavcodec + libavutil In-Process Zero-Delay Encoder & NV12 Decoder
// ============================================================================

const (
	mdAVCodecIDH264    int32 = 27
	mdAVPixFmtYUV420P  int32 = 0
	mdAVPixFmtYUVJ420P int32 = 12
	mdAVPixFmtNV12     int32 = 23
	mdAVEAGAINLinux    int32 = -11
	mdAVEAGAINDarwin   int32 = -35
	mdAVEOF            int32 = -541478725
)

type mdAVRational struct {
	Num int32
	Den int32
}

// ABI-frozen prefix of AVFrame across FFmpeg 3.x..8.x on 64-bit platforms.
type mdAVFramePrefix struct {
	data         [8]uintptr
	linesize     [8]int32
	extendedData uintptr
	width        int32
	height       int32
	nbSamples    int32
	format       int32
}

// ABI-frozen prefix of AVPacket across FFmpeg 3.x..8.x on 64-bit platforms.
type mdAVPacketPrefix struct {
	buf  uintptr
	pts  int64
	dts  int64
	data uintptr
	size int32
}

var (
	mdAVOnce                 sync.Once
	mdAVErr                  error
	mdAVUtilMajor            uint32
	mdAVUtilVersion          func() uint32
	mdAVCodecFindDecoder     func(id int32) uintptr
	mdAVCodecFindEncoderName func(name string) uintptr
	mdAVCodecAllocCtx3       func(codec uintptr) uintptr
	mdAVCodecFreeCtx         func(pCtx *uintptr)
	mdAVCodecOpen2           func(ctx uintptr, codec uintptr, opts uintptr) int32
	mdAVPacketAlloc          func() uintptr
	mdAVPacketFree           func(pPkt *uintptr)
	mdAVNewPacket            func(pkt uintptr, size int32) int32
	mdAVPacketUnref          func(pkt uintptr)
	mdAVFrameAlloc           func() uintptr
	mdAVFrameFree            func(pFrame *uintptr)
	mdAVFrameUnref           func(frame uintptr)
	mdAVFrameGetBuffer       func(frame uintptr, align int32) int32
	mdAVFrameMakeWritable    func(frame uintptr) int32
	mdAVCodecSendPacket      func(ctx uintptr, pkt uintptr) int32
	mdAVCodecRecvFrame       func(ctx uintptr, frame uintptr) int32
	mdAVCodecSendFrame       func(ctx uintptr, frame uintptr) int32
	mdAVCodecRecvPacket      func(ctx uintptr, pkt uintptr) int32
	mdAVOptSet               func(obj uintptr, name string, val string, searchFlags int32) int32
	mdAVOptSetInt            func(obj uintptr, name string, val int64, searchFlags int32) int32
	mdAVOptSetImageSize      func(obj uintptr, name string, w int32, h int32, searchFlags int32) int32
	mdAVOptSetPixelFmt       func(obj uintptr, name string, fmt int32, searchFlags int32) int32
	mdAVOptSetQ              func(obj uintptr, name string, val mdAVRational, searchFlags int32) int32
)

func ensureMDAVCodecLoaded() error {
	mdAVOnce.Do(func() {
		type libPair struct {
			avutil  []string
			avcodec []string
		}
		var pairs []libPair
		if eu, ec := strings.TrimSpace(os.Getenv("MYTERM_LIBAVUTIL_PATH")), strings.TrimSpace(os.Getenv("MYTERM_LIBAVCODEC_PATH")); eu != "" && ec != "" {
			pairs = append(pairs, libPair{avutil: []string{eu}, avcodec: []string{ec}})
		}
		if runtime.GOOS == "darwin" {
			pairs = append(pairs, libPair{
				avutil:  []string{"/opt/homebrew/lib/libavutil.dylib", "/usr/local/lib/libavutil.dylib", "libavutil.dylib"},
				avcodec: []string{"/opt/homebrew/lib/libavcodec.dylib", "/usr/local/lib/libavcodec.dylib", "libavcodec.dylib"},
			})
		} else {
			for _, vp := range [][2]string{
				{"libavutil.so.61", "libavcodec.so.63"},
				{"libavutil.so.60", "libavcodec.so.62"},
				{"libavutil.so.59", "libavcodec.so.61"},
				{"libavutil.so.58", "libavcodec.so.60"},
				{"libavutil.so.57", "libavcodec.so.59"},
				{"libavutil.so.56", "libavcodec.so.58"},
			} {
				pairs = append(pairs, libPair{
					avutil:  mdLinuxSharedCandidates(vp[0]),
					avcodec: mdLinuxSharedCandidates(vp[1]),
				})
			}
			pairs = append(pairs, libPair{
				avutil:  mdLinuxSharedCandidates("libavutil.so"),
				avcodec: mdLinuxSharedCandidates("libavcodec.so"),
			})
		}

		var uH, cH uintptr
		var lastErr error
		for _, p := range pairs {
			uh, e1 := mdDlopenFirst(p.avutil)
			if e1 != nil {
				lastErr = e1
				continue
			}
			ch, e2 := mdDlopenFirst(p.avcodec)
			if e2 != nil {
				lastErr = e2
				continue
			}
			findSym, fErr := purego.Dlsym(ch, "avcodec_find_decoder")
			if fErr != nil || findSym == 0 {
				lastErr = errors.New("missing avcodec_find_decoder")
				continue
			}
			var probeFind func(id int32) uintptr
			purego.RegisterFunc(&probeFind, findSym)
			if probeFind(mdAVCodecIDH264) == 0 {
				lastErr = errors.New("libavcodec lacks H.264 support")
				continue
			}
			uH, cH = uh, ch
			break
		}
		if uH == 0 || cH == 0 {
			if lastErr == nil {
				lastErr = errors.New("libavcodec/libavutil not found")
			}
			mdAVErr = lastErr
			return
		}

		bind := func(h uintptr, fnPtr any, name string) bool {
			sym, sErr := purego.Dlsym(h, name)
			if sErr != nil || sym == 0 {
				mdAVErr = fmt.Errorf("missing %s", name)
				return false
			}
			purego.RegisterFunc(fnPtr, sym)
			return true
		}

		if !bind(uH, &mdAVUtilVersion, "avutil_version") ||
			!bind(cH, &mdAVCodecFindDecoder, "avcodec_find_decoder") ||
			!bind(cH, &mdAVCodecFindEncoderName, "avcodec_find_encoder_by_name") ||
			!bind(cH, &mdAVCodecAllocCtx3, "avcodec_alloc_context3") ||
			!bind(cH, &mdAVCodecFreeCtx, "avcodec_free_context") ||
			!bind(cH, &mdAVCodecOpen2, "avcodec_open2") ||
			!bind(cH, &mdAVPacketAlloc, "av_packet_alloc") ||
			!bind(cH, &mdAVPacketFree, "av_packet_free") ||
			!bind(cH, &mdAVNewPacket, "av_new_packet") ||
			!bind(cH, &mdAVPacketUnref, "av_packet_unref") ||
			!bind(cH, &mdAVCodecSendPacket, "avcodec_send_packet") ||
			!bind(cH, &mdAVCodecRecvFrame, "avcodec_receive_frame") ||
			!bind(cH, &mdAVCodecSendFrame, "avcodec_send_frame") ||
			!bind(cH, &mdAVCodecRecvPacket, "avcodec_receive_packet") ||
			!bind(uH, &mdAVFrameAlloc, "av_frame_alloc") ||
			!bind(uH, &mdAVFrameFree, "av_frame_free") ||
			!bind(uH, &mdAVFrameUnref, "av_frame_unref") ||
			!bind(uH, &mdAVFrameGetBuffer, "av_frame_get_buffer") ||
			!bind(uH, &mdAVFrameMakeWritable, "av_frame_make_writable") ||
			!bind(uH, &mdAVOptSet, "av_opt_set") ||
			!bind(uH, &mdAVOptSetInt, "av_opt_set_int") ||
			!bind(uH, &mdAVOptSetImageSize, "av_opt_set_image_size") ||
			!bind(uH, &mdAVOptSetPixelFmt, "av_opt_set_pixel_fmt") ||
			!bind(uH, &mdAVOptSetQ, "av_opt_set_q") {
			return
		}
		mdAVUtilMajor = mdAVUtilVersion() >> 16
		if logSym, lErr := purego.Dlsym(uH, "av_log_set_level"); lErr == nil && logSym != 0 {
			var setLogLevel func(level int32)
			purego.RegisterFunc(&setLogLevel, logSym)
			setLogLevel(-8) // AV_LOG_QUIET
		}
	})
	return mdAVErr
}

// setAVFramePTSAndPictType writes pts and pict_type using the exact libavutil major-version ABI layout
// (FFmpeg 4/5/6 libavutil <= 58 retained `int key_frame` at offset 120; FFmpeg 7/8 libavutil >= 59 removed it).
func setAVFramePTSAndPictType(framePtr uintptr, pts int64, forceIDR bool) {
	var pictType int32
	if forceIDR {
		pictType = 1 // AV_PICTURE_TYPE_I
	}
	if mdAVUtilMajor >= 59 {
		*(*int32)(mdCAddrToPtr(framePtr + 120)) = pictType
		*(*int64)(mdCAddrToPtr(framePtr + 136)) = pts
	} else {
		*(*int32)(mdCAddrToPtr(framePtr + 124)) = pictType
		*(*int64)(mdCAddrToPtr(framePtr + 136)) = pts
	}
}

type mdAVCodecH264Encoder struct {
	mu      sync.Mutex
	name    string
	isHW    bool
	w       int
	h       int
	pixFmt  int32
	ctx     uintptr
	frame   uintptr
	pkt     uintptr
	pts     int64
	outBuf  []byte
	curRate int
}

func tryNewAVCodecH264Encoder(w, h, fps, bitrateBps int) (H264VideoEncoder, error) {
	if err := ensureMDAVCodecLoaded(); err != nil {
		return nil, err
	}
	type encSpec struct {
		codecName string
		label     string
		isHW      bool
		pixFmt    int32
		setup     func(ctx uintptr)
	}
	specs := []encSpec{
		{
			codecName: "h264_nvenc",
			label:     "h264-nvenc-hw",
			isHW:      true,
			pixFmt:    mdAVPixFmtNV12,
			setup: func(ctx uintptr) {
				_ = mdAVOptSet(ctx, "preset", "p1", 1)
				_ = mdAVOptSet(ctx, "tune", "ull", 1)
				_ = mdAVOptSet(ctx, "zerolatency", "1", 1)
				_ = mdAVOptSet(ctx, "delay", "0", 1)
			},
		},
		{
			codecName: "h264_qsv",
			label:     "h264-qsv-hw",
			isHW:      true,
			pixFmt:    mdAVPixFmtNV12,
			setup: func(ctx uintptr) {
				_ = mdAVOptSet(ctx, "preset", "veryfast", 1)
				_ = mdAVOptSet(ctx, "async_depth", "1", 1)
			},
		},
		{
			codecName: "h264_amf",
			label:     "h264-amf-hw",
			isHW:      true,
			pixFmt:    mdAVPixFmtNV12,
			setup: func(ctx uintptr) {
				_ = mdAVOptSet(ctx, "usage", "ultralowlatency", 1)
				_ = mdAVOptSet(ctx, "quality", "speed", 1)
			},
		},
		{
			codecName: "h264_v4l2m2m",
			label:     "h264-v4l2m2m-hw",
			isHW:      true,
			pixFmt:    mdAVPixFmtNV12,
			setup:     func(uintptr) {},
		},
		{
			codecName: "libx264",
			label:     "h264-x264-simd",
			isHW:      false,
			pixFmt:    mdAVPixFmtYUV420P,
			setup: func(ctx uintptr) {
				threads := min(6, max(2, runtime.NumCPU()/2))
				_ = mdAVOptSetInt(ctx, "threads", int64(threads), 0)
				_ = mdAVOptSet(ctx, "preset", "ultrafast", 1)
				_ = mdAVOptSet(ctx, "tune", "zerolatency", 1)
				_ = mdAVOptSet(ctx, "x264-params", "sliced-threads=1:rc-lookahead=0:sync-lookahead=0:bframes=0:repeat-headers=1", 1)
			},
		},
		{
			codecName: "libopenh264",
			label:     "h264-openh264",
			isHW:      false,
			pixFmt:    mdAVPixFmtYUV420P,
			setup: func(ctx uintptr) {
				_ = mdAVOptSet(ctx, "allow_skip_frames", "0", 1)
			},
		},
	}

	var errs []string
	for _, sp := range specs {
		codec := mdAVCodecFindEncoderName(sp.codecName)
		if codec == 0 {
			continue
		}
		ctx := mdAVCodecAllocCtx3(codec)
		if ctx == 0 {
			continue
		}
		_ = mdAVOptSetImageSize(ctx, "video_size", int32(w), int32(h), 0)
		_ = mdAVOptSetPixelFmt(ctx, "pixel_format", sp.pixFmt, 0)
		_ = mdAVOptSetQ(ctx, "time_base", mdAVRational{Num: 1, Den: int32(fps)}, 0)
		_ = mdAVOptSetInt(ctx, "b", int64(bitrateBps), 0)
		_ = mdAVOptSetInt(ctx, "g", int64(fps*2), 0)
		_ = mdAVOptSetInt(ctx, "bf", 0, 0)
		_ = mdAVOptSet(ctx, "flags", "+low_delay", 0)
		sp.setup(ctx)

		if rc := mdAVCodecOpen2(ctx, codec, 0); rc < 0 {
			mdAVCodecFreeCtx(&ctx)
			errs = append(errs, fmt.Sprintf("%s open=%d", sp.codecName, rc))
			continue
		}
		frame := mdAVFrameAlloc()
		pkt := mdAVPacketAlloc()
		if frame == 0 || pkt == 0 {
			if frame != 0 {
				mdAVFrameFree(&frame)
			}
			if pkt != 0 {
				mdAVPacketFree(&pkt)
			}
			mdAVCodecFreeCtx(&ctx)
			continue
		}
		fh := (*mdAVFramePrefix)(mdCAddrToPtr(frame))
		fh.width = int32(w)
		fh.height = int32(h)
		fh.format = sp.pixFmt
		if bRC := mdAVFrameGetBuffer(frame, 32); bRC < 0 {
			mdAVFrameFree(&frame)
			mdAVPacketFree(&pkt)
			mdAVCodecFreeCtx(&ctx)
			errs = append(errs, fmt.Sprintf("%s buf=%d", sp.codecName, bRC))
			continue
		}
		enc := &mdAVCodecH264Encoder{
			name:    sp.label,
			isHW:    sp.isHW,
			w:       w,
			h:       h,
			pixFmt:  sp.pixFmt,
			ctx:     ctx,
			frame:   frame,
			pkt:     pkt,
			outBuf:  make([]byte, 0, 128*1024),
			curRate: bitrateBps,
		}
		return enc, nil
	}
	return nil, fmt.Errorf("no working avcodec H.264 encoder (%s)", strings.Join(errs, ", "))
}

func (e *mdAVCodecH264Encoder) Name() string     { return e.name }
func (e *mdAVCodecH264Encoder) IsHardware() bool { return e.isHW }

func (e *mdAVCodecH264Encoder) EncodeRGBA(rgba *image.RGBA, forceIDR bool, bitrateBps int) ([]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctx == 0 || e.frame == 0 || rgba == nil {
		return nil, false, errors.New("avcodec encoder closed")
	}
	if bitrateBps > 0 && bitrateBps != e.curRate {
		_ = mdAVOptSetInt(e.ctx, "b", int64(bitrateBps), 0)
		e.curRate = bitrateBps
	}
	if rc := mdAVFrameMakeWritable(e.frame); rc < 0 {
		return nil, false, fmt.Errorf("av_frame_make_writable failed: %d", rc)
	}
	fh := (*mdAVFramePrefix)(mdCAddrToPtr(e.frame))
	if e.pixFmt == mdAVPixFmtNV12 {
		yS, uvS := int(fh.linesize[0]), int(fh.linesize[1])
		yPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[0])), yS*e.h)
		uvPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[1])), uvS*(e.h/2))
		ConvertRGBAToNV12Parallel(rgba, yPlane, uvPlane, yS, uvS)
	} else {
		yS, uS, vS := int(fh.linesize[0]), int(fh.linesize[1]), int(fh.linesize[2])
		yPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[0])), yS*e.h)
		uPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[1])), uS*(e.h/2))
		vPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[2])), vS*(e.h/2))
		ConvertRGBAToI420Parallel(rgba, yPlane, uPlane, vPlane, yS, uS)
	}

	setAVFramePTSAndPictType(e.frame, e.pts, forceIDR)
	e.pts++

	if sRC := mdAVCodecSendFrame(e.ctx, e.frame); sRC < 0 {
		return nil, false, fmt.Errorf("avcodec_send_frame failed: %d", sRC)
	}
	e.outBuf = e.outBuf[:0]
	for {
		rRC := mdAVCodecRecvPacket(e.ctx, e.pkt)
		if rRC == mdAVEAGAINLinux || rRC == mdAVEAGAINDarwin || rRC == mdAVEOF {
			break
		}
		if rRC < 0 {
			return nil, false, fmt.Errorf("avcodec_receive_packet failed: %d", rRC)
		}
		ph := (*mdAVPacketPrefix)(mdCAddrToPtr(e.pkt))
		if ph.data != 0 && ph.size > 0 {
			e.outBuf = append(e.outBuf, unsafe.Slice((*byte)(mdCAddrToPtr(ph.data)), int(ph.size))...)
		}
		mdAVPacketUnref(e.pkt)
	}
	if len(e.outBuf) == 0 {
		return nil, false, nil
	}
	out := make([]byte, len(e.outBuf))
	copy(out, e.outBuf)
	return out, forceIDR || h264ContainsIDR(out), nil
}

func (e *mdAVCodecH264Encoder) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.frame != 0 {
		mdAVFrameFree(&e.frame)
		e.frame = 0
	}
	if e.pkt != 0 {
		mdAVPacketFree(&e.pkt)
		e.pkt = 0
	}
	if e.ctx != 0 {
		mdAVCodecFreeCtx(&e.ctx)
		e.ctx = 0
	}
	return nil
}

type mdAVCodecH264YUVDecoder struct {
	mu    sync.Mutex
	ctx   uintptr
	pkt   uintptr
	frame uintptr
}

func tryNewAVCodecH264YUVDecoder() (H264YUVDecoder, error) {
	if err := ensureMDAVCodecLoaded(); err != nil {
		return nil, err
	}
	codec := mdAVCodecFindDecoder(mdAVCodecIDH264)
	if codec == 0 {
		return nil, errors.New("avcodec_find_decoder(H264) returned nil")
	}
	ctx := mdAVCodecAllocCtx3(codec)
	if ctx == 0 {
		return nil, errors.New("avcodec_alloc_context3 failed")
	}
	_ = mdAVOptSet(ctx, "flags", "+low_delay", 0)
	_ = mdAVOptSet(ctx, "threads", "1", 0)
	if rc := mdAVCodecOpen2(ctx, codec, 0); rc < 0 {
		mdAVCodecFreeCtx(&ctx)
		return nil, fmt.Errorf("avcodec_open2(decoder) failed: %d", rc)
	}
	pkt := mdAVPacketAlloc()
	frame := mdAVFrameAlloc()
	if pkt == 0 || frame == 0 {
		if pkt != 0 {
			mdAVPacketFree(&pkt)
		}
		if frame != 0 {
			mdAVFrameFree(&frame)
		}
		mdAVCodecFreeCtx(&ctx)
		return nil, errors.New("av_packet_alloc/av_frame_alloc failed")
	}
	return &mdAVCodecH264YUVDecoder{ctx: ctx, pkt: pkt, frame: frame}, nil
}

func (d *mdAVCodecH264YUVDecoder) Name() string     { return "h264-avcodec-nv12" }
func (d *mdAVCodecH264YUVDecoder) IsHardware() bool { return false }

func (d *mdAVCodecH264YUVDecoder) drainToNV12Locked(dst *YUVFrame) *YUVFrame {
	var out *YUVFrame
	for mdAVCodecRecvFrame(d.ctx, d.frame) == 0 {
		fh := (*mdAVFramePrefix)(mdCAddrToPtr(d.frame))
		w, h := int(fh.width), int(fh.height)
		if w > 0 && h > 0 {
			switch fh.format {
			case mdAVPixFmtYUV420P, mdAVPixFmtYUVJ420P:
				yS, uS, vS := int(fh.linesize[0]), int(fh.linesize[1]), int(fh.linesize[2])
				if fh.data[0] != 0 && fh.data[1] != 0 && fh.data[2] != 0 && yS >= w && uS >= (w+1)/2 && vS >= (w+1)/2 {
					yPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[0])), yS*h)
					uPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[1])), uS*((h+1)/2))
					vPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[2])), vS*((h+1)/2))
					full := fh.format == mdAVPixFmtYUVJ420P
					out = CopyI420PlanesIntoNV12(dst, w, h, yPlane, uPlane, vPlane, yS, uS, vS, YUVMatrixBT709, full)
					if out != nil {
						dst = out
					}
				}
			case mdAVPixFmtNV12:
				yS, uvS := int(fh.linesize[0]), int(fh.linesize[1])
				if fh.data[0] != 0 && fh.data[1] != 0 && yS >= w && uvS >= 2*((w+1)/2) {
					yPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[0])), yS*h)
					uvPlane := unsafe.Slice((*byte)(mdCAddrToPtr(fh.data[1])), uvS*((h+1)/2))
					out = CopyNV12PlanesInto(dst, w, h, yPlane, uvPlane, yS, uvS, YUVMatrixBT709, false)
					if out != nil {
						dst = out
					}
				}
			}
		}
		mdAVFrameUnref(d.frame)
	}
	return out
}

func (d *mdAVCodecH264YUVDecoder) DecodeToNV12(annexB []byte, dst *YUVFrame) (*YUVFrame, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx == 0 || len(annexB) == 0 {
		return nil, nil
	}
	if rc := mdAVNewPacket(d.pkt, int32(len(annexB))); rc < 0 {
		return nil, fmt.Errorf("av_new_packet failed: %d", rc)
	}
	ph := (*mdAVPacketPrefix)(mdCAddrToPtr(d.pkt))
	if ph.data == 0 {
		mdAVPacketUnref(d.pkt)
		return nil, errors.New("av_new_packet null data")
	}
	copy(unsafe.Slice((*byte)(mdCAddrToPtr(ph.data)), len(annexB)), annexB)
	sendRC := mdAVCodecSendPacket(d.ctx, d.pkt)
	var preOut *YUVFrame
	if sendRC == mdAVEAGAINLinux || sendRC == mdAVEAGAINDarwin {
		preOut = d.drainToNV12Locked(dst)
		if preOut != nil {
			dst = preOut
		}
		sendRC = mdAVCodecSendPacket(d.ctx, d.pkt)
	}
	mdAVPacketUnref(d.pkt)
	if sendRC < 0 && sendRC != mdAVEOF {
		if preOut != nil {
			return preOut, nil
		}
		return nil, fmt.Errorf("avcodec_send_packet failed: %d", sendRC)
	}
	out := d.drainToNV12Locked(dst)
	if out == nil {
		out = preOut
	}
	return out, nil
}

func (d *mdAVCodecH264YUVDecoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.frame != 0 {
		mdAVFrameFree(&d.frame)
		d.frame = 0
	}
	if d.pkt != 0 {
		mdAVPacketFree(&d.pkt)
		d.pkt = 0
	}
	if d.ctx != 0 {
		mdAVCodecFreeCtx(&d.ctx)
		d.ctx = 0
	}
	return nil
}

// ============================================================================
// 3. OpenH264 Direct Zero-Delay I420 -> NV12 Fallback Decoder
// ============================================================================

type mdOpenH264Version struct {
	uMajor    uint32
	uMinor    uint32
	uRevision uint32
	uReserved uint32
}

type mdOpenH264VideoProperty struct {
	size         uint32
	eVideoBsType int32
}

type mdOpenH264DecodingParam struct {
	pFileNameRestructed uintptr
	uiCpuLoad           uint32
	uiTargetDqLayer     uint8
	_pad0               [3]byte
	eEcActiveIdc        int32
	bParseOnly          uint8
	_pad1               [3]byte
	sVideoProperty      mdOpenH264VideoProperty
}

type mdOpenH264SysMemBuffer struct {
	iWidth  int32
	iHeight int32
	iFormat int32
	iStride [2]int32
}

type mdOpenH264BufferInfo struct {
	iBufferStatus     int32
	_pad0             int32
	uiInBsTimeStamp   uint64
	uiOutYuvTimeStamp uint64
	usrData           mdOpenH264SysMemBuffer
	_padUnion         [8]byte
	pDst              [3]uintptr
	_padTail          [32]byte
}

var (
	mdOpenH264Once       sync.Once
	mdOpenH264Err        error
	mdWelsCreateDecFn    func(ppDecoder *uintptr) int32
	mdWelsDestroyDecFn   func(pDecoder uintptr)
	mdWelsGetCodecVerFn  func(pVersion uintptr)
)

func ensureMDOpenH264Loaded() error {
	mdOpenH264Once.Do(func() {
		var cands []string
		if env := os.Getenv("MYTERM_LIBOPENH264_PATH"); env != "" {
			cands = append(cands, env)
		}
		if runtime.GOOS == "darwin" {
			cands = append(cands, "libopenh264.dylib", "libopenh264.8.dylib", "libopenh264.7.dylib", "/opt/homebrew/lib/libopenh264.dylib", "/usr/local/lib/libopenh264.dylib")
		} else {
			for _, ver := range []string{"libopenh264.so.8", "libopenh264.so.7", "libopenh264.so.6", "libopenh264.so.5", "libopenh264.so"} {
				cands = append(cands, mdLinuxSharedCandidates(ver)...)
			}
		}
		h, err := mdDlopenFirst(cands)
		if err != nil {
			mdOpenH264Err = err
			return
		}
		cSym, e1 := purego.Dlsym(h, "WelsCreateDecoder")
		dSym, e2 := purego.Dlsym(h, "WelsDestroyDecoder")
		if e1 != nil || e2 != nil || cSym == 0 || dSym == 0 {
			mdOpenH264Err = errors.New("missing WelsCreateDecoder/WelsDestroyDecoder")
			return
		}
		if vSym, eV := purego.Dlsym(h, "WelsGetCodecVersionEx"); eV == nil && vSym != 0 {
			purego.RegisterFunc(&mdWelsGetCodecVerFn, vSym)
			var ver mdOpenH264Version
			mdWelsGetCodecVerFn(uintptr(unsafe.Pointer(&ver)))
			runtime.KeepAlive(&ver)
			if ver.uMajor == 0 || ver.uMajor > 2 {
				mdOpenH264Err = fmt.Errorf("unsupported libopenh264 major %d", ver.uMajor)
				return
			}
		}
		purego.RegisterFunc(&mdWelsCreateDecFn, cSym)
		purego.RegisterFunc(&mdWelsDestroyDecFn, dSym)
	})
	return mdOpenH264Err
}

type mdOpenH264YUVDecoder struct {
	mu             sync.Mutex
	decPtr         uintptr
	vInit          func(this uintptr, param uintptr) int64
	vUninit        func(this uintptr) int64
	vDecodeNoDelay func(this uintptr, src *byte, srcLen int32, ppDst uintptr, pInfo uintptr) int32
}

func tryNewOpenH264YUVDecoder() (H264YUVDecoder, error) {
	if err := ensureMDOpenH264Loaded(); err != nil {
		return nil, err
	}
	var decPtr uintptr
	if rc := mdWelsCreateDecFn(&decPtr); rc != 0 || decPtr == 0 {
		return nil, fmt.Errorf("WelsCreateDecoder failed: %d", rc)
	}
	vtPtr := *(*uintptr)(mdCAddrToPtr(decPtr))
	if vtPtr == 0 {
		mdWelsDestroyDecFn(decPtr)
		return nil, errors.New("null ISVCDecoder vtable")
	}
	vtable := unsafe.Slice((*uintptr)(mdCAddrToPtr(vtPtr)), 8)
	d := &mdOpenH264YUVDecoder{decPtr: decPtr}
	purego.RegisterFunc(&d.vInit, vtable[0])
	purego.RegisterFunc(&d.vUninit, vtable[1])
	purego.RegisterFunc(&d.vDecodeNoDelay, vtable[3])

	param := mdOpenH264DecodingParam{
		uiTargetDqLayer: 255,
		eEcActiveIdc:    1,
		sVideoProperty: mdOpenH264VideoProperty{
			size:         uint32(unsafe.Sizeof(mdOpenH264VideoProperty{})),
			eVideoBsType: 0,
		},
	}
	rc := d.vInit(decPtr, uintptr(unsafe.Pointer(&param)))
	runtime.KeepAlive(&param)
	if rc != 0 {
		mdWelsDestroyDecFn(decPtr)
		return nil, fmt.Errorf("ISVCDecoder::Initialize failed: %d", rc)
	}
	return d, nil
}

func (d *mdOpenH264YUVDecoder) Name() string     { return "h264-openh264-nv12" }
func (d *mdOpenH264YUVDecoder) IsHardware() bool { return false }

func (d *mdOpenH264YUVDecoder) DecodeToNV12(annexB []byte, dst *YUVFrame) (*YUVFrame, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decPtr == 0 || len(annexB) == 0 {
		return nil, nil
	}
	var out *YUVFrame
	var lastRC int32
	h264ForEachAnnexBNAL(annexB, func(nal []byte, bodyOff int) bool {
		if len(nal) <= bodyOff {
			return true
		}
		nt := nal[bodyOff] & 0x1f
		var planes [3]uintptr
		var info mdOpenH264BufferInfo
		rc := d.vDecodeNoDelay(d.decPtr, &nal[0], int32(len(nal)), uintptr(unsafe.Pointer(&planes[0])), uintptr(unsafe.Pointer(&info)))
		if rc != 0 && (nt == mdH264NALSPS || nt == mdH264NALPPS || nt == mdH264NALIDR || nt == mdH264NALNonIDR) {
			lastRC = rc
		}
		runtime.KeepAlive(nal)
		if info.iBufferStatus == 1 && planes[0] != 0 && planes[1] != 0 && planes[2] != 0 {
			w := int(info.usrData.iWidth)
			h := int(info.usrData.iHeight)
			yS := int(info.usrData.iStride[0])
			uvS := int(info.usrData.iStride[1])
			if w > 0 && h > 0 && yS >= w && uvS >= (w+1)/2 {
				ySlice := unsafe.Slice((*byte)(mdCAddrToPtr(planes[0])), yS*h)
				uSlice := unsafe.Slice((*byte)(mdCAddrToPtr(planes[1])), uvS*((h+1)/2))
				vSlice := unsafe.Slice((*byte)(mdCAddrToPtr(planes[2])), uvS*((h+1)/2))
				out = CopyI420PlanesIntoNV12(dst, w, h, ySlice, uSlice, vSlice, yS, uvS, uvS, YUVMatrixBT709, false)
				if out != nil {
					dst = out
				}
			}
		}
		runtime.KeepAlive(&planes)
		runtime.KeepAlive(&info)
		return true
	})
	if out == nil && lastRC != 0 {
		return nil, fmt.Errorf("openh264 decode error: 0x%x", uint32(lastRC))
	}
	return out, nil
}

func (d *mdOpenH264YUVDecoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decPtr != 0 {
		_ = d.vUninit(d.decPtr)
		mdWelsDestroyDecFn(d.decPtr)
		d.decPtr = 0
	}
	return nil
}
