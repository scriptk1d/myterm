//go:build linux && (amd64 || arm64)

/**
 * @file gstreamer_purego_linux.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) in-process `libgstreamer-1.0.so.0` + `libgstapp-1.0.so.0` `purego.Dlopen`
 *        PipeWire fallback engine (`pipewiresrc ! videoconvert ! jpegenc ! appsink`) for GPUs exporting only
 *        non-linear vendor-tiled DMA-BUF surfaces without requiring `gst-launch-1.0` or `python3-gi`.
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	gstStateNull          int32 = 1
	gstStatePaused        int32 = 3
	gstStatePlaying       int32 = 4
	gstStateChangeFailure int32 = 0
)

type cGError struct {
	domain  uint32
	code    int32
	message uintptr
}

var (
	gstFFIOnce sync.Once
	gstFFIErr  error

	gstInitCheck            func(argc uintptr, argv uintptr, errOut **cGError) int32
	gstParseLaunch          func(desc *byte, errOut **cGError) uintptr
	gstBinGetByName         func(bin uintptr, name *byte) uintptr
	gstElementSetState      func(elem uintptr, state int32) int32
	gstElementGetState      func(elem uintptr, state *int32, pending *int32, timeout uint64) int32
	gstSampleGetBuffer      func(sample uintptr) uintptr
	gstBufferExtractDup     func(buf uintptr, offset uintptr, size uintptr, dest *uintptr, destSize *uintptr)
	gstMiniObjectUnref      func(miniObj uintptr)
	gstObjectUnref          func(obj uintptr)
	gstAppSinkTryPullSample func(appsink uintptr, timeout uint64) uintptr
	gFree                   func(mem uintptr)
	gClearError             func(errOut **cGError)
)

func openFirstSharedLib(candidates []string) (uintptr, error) {
	var errs []string
	for _, name := range candidates {
		if name == "" {
			continue
		}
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

func ensureLibGStreamerLoaded() error {
	gstFFIOnce.Do(func() {
		glibH, err := openFirstSharedLib([]string{
			os.Getenv("MYTERM_LIBGLIB_PATH"),
			"libglib-2.0.so.0",
			"/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0",
			"/usr/lib/aarch64-linux-gnu/libglib-2.0.so.0",
			"/usr/lib64/libglib-2.0.so.0",
			"/usr/lib/libglib-2.0.so.0",
		})
		if err != nil {
			gstFFIErr = fmt.Errorf("dlopen libglib-2.0.so.0: %w", err)
			return
		}
		gstH, err := openFirstSharedLib([]string{
			os.Getenv("MYTERM_LIBGSTREAMER_PATH"),
			"libgstreamer-1.0.so.0",
			"/usr/lib/x86_64-linux-gnu/libgstreamer-1.0.so.0",
			"/usr/lib/aarch64-linux-gnu/libgstreamer-1.0.so.0",
			"/usr/lib64/libgstreamer-1.0.so.0",
			"/usr/lib/libgstreamer-1.0.so.0",
		})
		if err != nil {
			gstFFIErr = fmt.Errorf("dlopen libgstreamer-1.0.so.0: %w", err)
			return
		}
		appH, err := openFirstSharedLib([]string{
			os.Getenv("MYTERM_LIBGSTAPP_PATH"),
			"libgstapp-1.0.so.0",
			"/usr/lib/x86_64-linux-gnu/libgstapp-1.0.so.0",
			"/usr/lib/aarch64-linux-gnu/libgstapp-1.0.so.0",
			"/usr/lib64/libgstapp-1.0.so.0",
			"/usr/lib/libgstapp-1.0.so.0",
		})
		if err != nil {
			gstFFIErr = fmt.Errorf("dlopen libgstapp-1.0.so.0: %w", err)
			return
		}

		bind := func(h uintptr, dst any, sym string) bool {
			addr, sErr := purego.Dlsym(h, sym)
			if sErr != nil || addr == 0 {
				gstFFIErr = fmt.Errorf("missing symbol %s", sym)
				return false
			}
			purego.RegisterFunc(dst, addr)
			return true
		}

		ok := bind(glibH, &gFree, "g_free") &&
			bind(glibH, &gClearError, "g_clear_error") &&
			bind(gstH, &gstInitCheck, "gst_init_check") &&
			bind(gstH, &gstParseLaunch, "gst_parse_launch") &&
			bind(gstH, &gstBinGetByName, "gst_bin_get_by_name") &&
			bind(gstH, &gstElementSetState, "gst_element_set_state") &&
			bind(gstH, &gstElementGetState, "gst_element_get_state") &&
			bind(gstH, &gstSampleGetBuffer, "gst_sample_get_buffer") &&
			bind(gstH, &gstBufferExtractDup, "gst_buffer_extract_dup") &&
			bind(gstH, &gstMiniObjectUnref, "gst_mini_object_unref") &&
			bind(gstH, &gstObjectUnref, "gst_object_unref") &&
			bind(appH, &gstAppSinkTryPullSample, "gst_app_sink_try_pull_sample")
		if !ok {
			return
		}

		var gerr *cGError
		if gstInitCheck(0, 0, &gerr) == 0 {
			msg := "gst_init_check failed"
			if gerr != nil && gerr.message != 0 {
				msg = pwGoStr(gerr.message)
				gClearError(&gerr)
			}
			gstFFIErr = fmt.Errorf("%s", msg)
		}
	})
	return gstFFIErr
}

func startNativeGStreamerPipeWireCapturer(owner *waylandPortalCapturer, pwFD int, nodeID uint32, quality int) (func(), error) {
	if err := ensureLibGStreamerLoaded(); err != nil {
		return nil, err
	}
	dupFD, err := syscall.Dup(pwFD)
	if err != nil {
		return nil, fmt.Errorf("dup pipewire fd for gstreamer: %w", err)
	}

	launchCandidates := []string{
		fmt.Sprintf("pipewiresrc fd=%d path=%d keepalive-time=100 do-timestamp=true ! videoconvert ! videorate drop-only=true max-rate=15 ! jpegenc quality=%d ! appsink name=sink max-buffers=2 drop=true", dupFD, nodeID, quality),
		fmt.Sprintf("pipewiresrc fd=%d path=%d do-timestamp=true ! videoconvert ! videorate drop-only=true max-rate=15 ! jpegenc quality=%d ! appsink name=sink max-buffers=2 drop=true", dupFD, nodeID, quality),
		fmt.Sprintf("pipewiresrc fd=%d path=%d do-timestamp=true ! videoconvert ! jpegenc quality=%d ! appsink name=sink max-buffers=2 drop=true", dupFD, nodeID, quality),
	}

	var pipeline uintptr
	var parseErrMsg string
	for _, desc := range launchCandidates {
		var gerr *cGError
		p := gstParseLaunch(pwCStr(desc), &gerr)
		if gerr != nil {
			if gerr.message != 0 {
				parseErrMsg = pwGoStr(gerr.message)
			}
			gClearError(&gerr)
		}
		if p != 0 && parseErrMsg == "" {
			pipeline = p
			break
		}
		if p != 0 {
			gstObjectUnref(p)
		}
		parseErrMsg = ""
	}
	if pipeline == 0 {
		_ = syscall.Close(dupFD)
		if parseErrMsg == "" {
			parseErrMsg = "gst_parse_launch(pipewiresrc) failed"
		}
		return nil, fmt.Errorf("libgstreamer-1.0: %s", parseErrMsg)
	}

	sink := gstBinGetByName(pipeline, pwCStr("sink"))
	if sink == 0 {
		gstObjectUnref(pipeline)
		_ = syscall.Close(dupFD)
		return nil, fmt.Errorf("libgstreamer-1.0: appsink not found")
	}

	if gstElementSetState(pipeline, gstStatePlaying) == gstStateChangeFailure {
		gstObjectUnref(sink)
		gstElementSetState(pipeline, gstStateNull)
		gstObjectUnref(pipeline)
		_ = syscall.Close(dupFD)
		return nil, fmt.Errorf("libgstreamer-1.0: pipeline failed to enter PLAYING state")
	}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	firstCh := make(chan bool, 1)
	var firstOnce sync.Once
	var stopOnce sync.Once

	go func() {
		defer close(doneCh)
		defer func() {
			gstObjectUnref(sink)
			gstElementSetState(pipeline, gstStateNull)
			gstObjectUnref(pipeline)
			_ = syscall.Close(dupFD)
		}()

		for {
			select {
			case <-stopCh:
				return
			default:
			}
			sample := gstAppSinkTryPullSample(sink, 80_000_000) // 80ms in ns
			if sample == 0 {
				continue
			}
			buf := gstSampleGetBuffer(sample)
			if buf != 0 {
				var dataPtr uintptr
				var dataLen uintptr
				gstBufferExtractDup(buf, 0, ^uintptr(0), &dataPtr, &dataLen)
				if dataPtr != 0 && dataLen > 4 && dataLen < 32*1024*1024 {
					rawPtr := *(*unsafe.Pointer)(unsafe.Pointer(&dataPtr))
					jpg := make([]byte, int(dataLen))
					copy(jpg, unsafe.Slice((*byte)(rawPtr), int(dataLen)))
					gFree(dataPtr)

					if cfg, decErr := jpeg.DecodeConfig(bytes.NewReader(jpg)); decErr == nil && cfg.Width > 0 && cfg.Height > 0 {
						if owner != nil {
							owner.frameMu.Lock()
							owner.latestJPG = jpg
							owner.latestW = cfg.Width
							owner.latestH = cfg.Height
							owner.frameSeq++
							owner.frameMu.Unlock()
						}
						firstOnce.Do(func() {
							select {
							case firstCh <- true:
							default:
							}
						})
					}
				} else if dataPtr != 0 {
					gFree(dataPtr)
				}
			}
			gstMiniObjectUnref(sample)
		}
	}()

	stopFn := func() {
		stopOnce.Do(func() {
			close(stopCh)
			select {
			case <-doneCh:
			case <-time.After(300 * time.Millisecond):
			}
		})
	}

	// VFR static-screen fast-ready fallback: on damage-driven Wayland compositors (KDE KWin 6, GNOME Mutter, Hyprland),
	// no PipeWire frame is pushed while desktop pixels are completely motionless right after clicking "Share".
	// If the pipeline stays healthy (non-failure state) after 600ms, seed an initial geometry frame so startup completes
	// sub-second and live frames overwrite it as soon as any pixel changes.
	vfrTimer := time.NewTimer(600 * time.Millisecond)
	defer vfrTimer.Stop()
	deadlineTimer := time.NewTimer(3500 * time.Millisecond)
	defer deadlineTimer.Stop()

	for {
		select {
		case ok := <-firstCh:
			if ok {
				return stopFn, nil
			}
			stopFn()
			return nil, fmt.Errorf("libgstreamer-1.0: stream ended before first frame")
		case <-vfrTimer.C:
			var curSt, pendSt int32
			ret := gstElementGetState(pipeline, &curSt, &pendSt, 0)
			if ret != gstStateChangeFailure && (curSt >= gstStatePaused || pendSt >= gstStatePaused) {
				if owner != nil {
					owner.frameMu.Lock()
					if len(owner.latestJPG) == 0 {
						sw, sh := owner.streamWidth, owner.streamHeight
						if sw <= 0 || sh <= 0 {
							sw, sh = 1920, 1080
						}
						if sw > 2560 {
							sh = max(1, (sh*2560)/sw)
							sw = 2560
						}
						seed := image.NewRGBA(image.Rect(0, 0, sw, sh))
						draw.Draw(seed, seed.Bounds(), &image.Uniform{C: color.RGBA{R: 18, G: 20, B: 28, A: 255}}, image.Point{}, draw.Src)
						var jb bytes.Buffer
						if jpeg.Encode(&jb, seed, &jpeg.Options{Quality: 70}) == nil {
							owner.latestJPG = jb.Bytes()
							owner.latestW = sw
							owner.latestH = sh
							owner.frameSeq++
						}
					}
					owner.frameMu.Unlock()
				}
				return stopFn, nil
			}
		case <-deadlineTimer.C:
			stopFn()
			return nil, fmt.Errorf("libgstreamer-1.0: timed out waiting for PipeWire node #%d", nodeID)
		}
	}
}
