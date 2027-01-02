// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build linux && (amd64 || arm64)

/**
 * @file pipewire_purego_linux.go
 * @brief Zero-CGO (`CGO_ENABLED=0`) native `libpipewire-0.3.so.0` 60 FPS video stream consumer via `purego.Dlopen`,
 *        resolving `PW_KEY_OBJECT_SERIAL` (`object.serial`) via `pw_core_get_registry` -> `PW_KEY_TARGET_OBJECT`
 *        (`target.object` + `PW_ID_ANY`, required by WirePlumber 0.5+ as well as WirePlumber 0.4 and
 *        `pipewire-media-session`), negotiating both SHM and linear DMA-BUF `EnumFormat` pods in a single pass,
 *        reusing raw DMA-BUF/SHM staging buffers, and converting SPA frames via hardware SIMD (`AVX2`/`NEON`).
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"myterm/pkg/simdimg"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	pwIDCore          uint32 = 0
	pwIDAny           uint32 = 0xffffffff
	pwVersionRegistry uint32 = 3

	pwDirectionInput uint32 = 0

	pwStreamFlagAutoconnect uint32 = 1 << 0
	pwStreamFlagMapBuffers  uint32 = 1 << 2

	pwStreamStateError       int32 = -1
	pwStreamStateUnconnected int32 = 0
	pwStreamStateConnecting  int32 = 1
	pwStreamStatePaused      int32 = 2
	pwStreamStateStreaming   int32 = 3

	spaParamFormat uint32 = 4

	spaDataMemPtr uint32 = 1
	spaDataMemFd  uint32 = 2
	spaDataDmaBuf uint32 = 3

	spaChunkFlagCorrupted int32 = 1 << 0
	spaChunkFlagEmpty     int32 = 1 << 1

	spaFormatVideoFormat   uint32 = 0x00020001 // 131073
	spaFormatVideoModifier uint32 = 0x00020002 // 131074
	spaFormatVideoSize     uint32 = 0x00020003 // 131075

	spaTypeID        uint32 = 3
	spaTypeInt       uint32 = 4
	spaTypeLong      uint32 = 5
	spaTypeRectangle uint32 = 10
	spaTypeObject    uint32 = 15
	spaTypeChoice    uint32 = 19

	spaVideoFormatRGBx uint32 = 7
	spaVideoFormatBGRx uint32 = 8
	spaVideoFormatXRGB uint32 = 9
	spaVideoFormatXBGR uint32 = 10
	spaVideoFormatRGBA uint32 = 11
	spaVideoFormatBGRA uint32 = 12
	spaVideoFormatARGB uint32 = 13
	spaVideoFormatABGR uint32 = 14
	spaVideoFormatRGB  uint32 = 15
	spaVideoFormatBGR  uint32 = 16

	// Linux 64-bit DMA_BUF_IOCTL_SYNC = _IOW('b', 0, struct dma_buf_sync { __u64 flags; }) = 0x40086200
	dmaBufIoctlSync uintptr = 0x40086200
	dmaBufSyncRead  uint64  = 1 << 0
	dmaBufSyncStart uint64  = 0 << 2
	dmaBufSyncEnd   uint64  = 1 << 2
)

// Universal 144-byte `SPA_PARAM_EnumFormat` pod (verified via PipeWire 0.3 `spa_pod_builder`):
// mediaType=video, mediaSubtype=raw, format=ENUM(BGRx, BGRA, RGBx, RGBA, xRGB, ARGB, xBGR, ABGR, RGB, BGR),
// with unconstrained size/framerate (accepts any HiDPI monitor dimension and 0/1 VFR damage framerate) and no modifier (SHM).
var spaEnumVideoFormatPodSHM = [144]byte{
	0x88, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
	0x0b, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
	0x0e, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// Companion 168-byte `SPA_PARAM_EnumFormat` pod advertising `SPA_FORMAT_VIDEO_modifier = DRM_FORMAT_MOD_LINEAR (0ULL)`
// so compositors marking `SPA_FORMAT_VIDEO_modifier` as `SPA_POD_PROP_FLAG_MANDATORY` pass `spa_pod_filter` in a single connect.
var spaEnumVideoFormatPodLinearDMABuf = [168]byte{
	0xa0, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
	0x0b, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
	0x0e, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// Legacy 248-byte Choice-wrapped `SPA_PARAM_EnumFormat` pod kept for unit-test coverage of Choice unwrapping.
var spaEnumVideoFormatPod = [248]byte{
	0xf0, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
	0x0b, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
	0x0e, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x28, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x08, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x80, 0x07, 0x00, 0x00, 0x38, 0x04, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
	0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00,
	0x0f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0xf0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
}

// Exact 64-byte `SPA_PARAM_Meta` (`SPA_META_Header`, 32 bytes) pod used in `on_param_changed(SPA_PARAM_Format)`.
var spaParamMetaHeaderPod = [64]byte{
	0x38, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// Exact 128-byte `SPA_PARAM_Buffers` pod advertising `MemFd | MemPtr | DmaBuf` (`0x0e`) when linear DMA-BUF is negotiated.
var spaBuffersPodAny = [128]byte{
	0x78, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// 64-bit Linux PipeWire / SPA ABI structs (verified via gcc sizeof/offsetof)
type cSPAHook struct {
	opaque [6]uintptr // 48 bytes
}

type cSPAInterface struct {
	typePtr uintptr        // offset 0
	version uint32         // offset 8
	_pad    uint32         // offset 12
	cbFuncs unsafe.Pointer // offset 16
	cbData  uintptr        // offset 24
}

type cPWCoreMethods struct {
	version      uint32  // offset 0
	_pad         uint32  // offset 4
	addListener  uintptr // offset 8
	hello        uintptr // offset 16
	sync         uintptr // offset 24
	pong         uintptr // offset 32
	errorFn      uintptr // offset 40
	getRegistry  uintptr // offset 48
	createObject uintptr // offset 56
	destroy      uintptr // offset 64
}

type cPWRegistryMethods struct {
	version     uint32  // offset 0
	_pad        uint32  // offset 4
	addListener uintptr // offset 8
	bind        uintptr // offset 16
	destroy     uintptr // offset 24
}

type cPWCoreEvents struct {
	version   uint32  // offset 0 (= 0)
	_pad      uint32  // offset 4
	info      uintptr // offset 8
	done      uintptr // offset 16
	ping      uintptr // offset 24
	errorFn   uintptr // offset 32
	removeID  uintptr // offset 40
	boundID   uintptr // offset 48
	addMem    uintptr // offset 56
	removeMem uintptr // offset 64
}

type cPWRegistryEvents struct {
	version      uint32  // offset 0 (= 0)
	_pad         uint32  // offset 4
	global       uintptr // offset 8
	globalRemove uintptr // offset 16
}

type cSPADictItem struct {
	key   unsafe.Pointer // offset 0
	value unsafe.Pointer // offset 8
}

type cSPADict struct {
	flags  uint32        // offset 0
	nItems uint32        // offset 4
	items  *cSPADictItem // offset 8
}

type cPWStreamEvents struct {
	version      uint32  // offset 0 (= 2)
	_pad         uint32  // offset 4
	destroy      uintptr // offset 8
	stateChanged uintptr // offset 16
	controlInfo  uintptr // offset 24
	ioChanged    uintptr // offset 32
	paramChanged uintptr // offset 40
	addBuffer    uintptr // offset 48
	removeBuffer uintptr // offset 56
	process      uintptr // offset 64
	drained      uintptr // offset 72
	command      uintptr // offset 80
	triggerDone  uintptr // offset 88
}

type cSPAChunk struct {
	offset uint32 // offset 0
	size   uint32 // offset 4
	stride int32  // offset 8
	flags  int32  // offset 12
}

type cSPAData struct {
	dataType  uint32         // offset 0
	flags     uint32         // offset 4
	fd        int64          // offset 8
	mapoffset uint32         // offset 16
	maxsize   uint32         // offset 20
	data      unsafe.Pointer // offset 24
	chunk     *cSPAChunk     // offset 32
}

type cSPABuffer struct {
	nMetas uint32    // offset 0
	nDatas uint32    // offset 4
	metas  uintptr   // offset 8
	datas  *cSPAData // offset 16
}

type cPWBuffer struct {
	buffer    *cSPABuffer // offset 0
	userData  uintptr     // offset 8
	size      uint64      // offset 16
	requested uint64      // offset 24
}

var (
	pwFFIOnce sync.Once
	pwFFIErr  error

	pwInit                func(argc uintptr, argv uintptr)
	pwMainLoopNew         func(props uintptr) uintptr
	pwMainLoopGetLoop     func(mloop uintptr) uintptr
	pwMainLoopRun         func(mloop uintptr) int32
	pwMainLoopQuit        func(mloop uintptr) int32
	pwMainLoopDestroy     func(mloop uintptr)
	pwContextNew          func(mainLoop uintptr, props uintptr, userDataSize uintptr) uintptr
	pwContextConnectFD    func(ctx uintptr, fd int32, props uintptr, userDataSize uintptr) unsafe.Pointer
	pwContextConnect      func(ctx uintptr, props uintptr, userDataSize uintptr) unsafe.Pointer
	pwContextDestroy      func(ctx uintptr)
	pwCoreDisconnect      func(core unsafe.Pointer) int32
	pwProxyDestroy        func(proxy unsafe.Pointer)
	pwPropertiesNewString func(str *byte) uintptr
	pwPropertiesSet       func(props uintptr, key *byte, val *byte) int32
	pwStreamNew           func(core unsafe.Pointer, name *byte, props uintptr) uintptr
	pwStreamAddListener   func(stream uintptr, listener uintptr, events uintptr, data uintptr)
	pwStreamConnect       func(stream uintptr, direction uint32, targetID uint32, flags uint32, params *uintptr, nParams uint32) int32
	pwStreamUpdateParams  func(stream uintptr, params *uintptr, nParams uint32) int32
	pwStreamDequeueBuffer func(stream uintptr) unsafe.Pointer
	pwStreamQueueBuffer   func(stream uintptr, buffer unsafe.Pointer) int32
	pwStreamDisconnect    func(stream uintptr) int32
	pwStreamDestroy       func(stream uintptr)

	pwCoreEventsTable     cPWCoreEvents
	pwRegistryEventsTable cPWRegistryEvents
	pwEventsTable         cPWStreamEvents

	pwSessMu   sync.RWMutex
	pwSessSeq  atomic.Uintptr
	pwSessions = make(map[uintptr]*nativePipeWireStream)
)

func pwCStr(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

func pwGoStr(ptr unsafe.Pointer) string {
	if ptr == nil {
		return ""
	}
	var out []byte
	for i := 0; i < 512; i++ {
		ch := *(*byte)(unsafe.Add(ptr, i))
		if ch == 0 {
			break
		}
		out = append(out, ch)
	}
	return string(out)
}

func ensureLibPipeWireLoaded() error {
	pwFFIOnce.Do(func() {
		candidates := []string{
			"libpipewire-0.3.so.0",
			"libpipewire-0.3.so",
			"/usr/lib/x86_64-linux-gnu/libpipewire-0.3.so.0",
			"/usr/lib/aarch64-linux-gnu/libpipewire-0.3.so.0",
			"/usr/lib64/libpipewire-0.3.so.0",
			"/usr/lib/libpipewire-0.3.so.0",
			"/run/current-system/sw/lib/libpipewire-0.3.so.0",
		}
		if custom := strings.TrimSpace(os.Getenv("MYTERM_LIBPIPEWIRE_PATH")); custom != "" {
			candidates = append([]string{custom}, candidates...)
		}
		var lib uintptr
		var loadErrs []string
		for _, name := range candidates {
			h, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
			if err == nil && h != 0 {
				lib = h
				break
			}
			if err != nil {
				loadErrs = append(loadErrs, err.Error())
			}
		}
		if lib == 0 {
			pwFFIErr = fmt.Errorf("cannot dlopen libpipewire-0.3.so.0: %s", strings.Join(loadErrs, "; "))
			return
		}

		bindReq := func(dst any, symName string) bool {
			sym, err := purego.Dlsym(lib, symName)
			if err != nil || sym == 0 {
				pwFFIErr = fmt.Errorf("missing symbol %s in libpipewire-0.3.so.0", symName)
				return false
			}
			purego.RegisterFunc(dst, sym)
			return true
		}

		ok := bindReq(&pwInit, "pw_init") &&
			bindReq(&pwMainLoopNew, "pw_main_loop_new") &&
			bindReq(&pwMainLoopGetLoop, "pw_main_loop_get_loop") &&
			bindReq(&pwMainLoopRun, "pw_main_loop_run") &&
			bindReq(&pwMainLoopQuit, "pw_main_loop_quit") &&
			bindReq(&pwMainLoopDestroy, "pw_main_loop_destroy") &&
			bindReq(&pwContextNew, "pw_context_new") &&
			bindReq(&pwContextConnectFD, "pw_context_connect_fd") &&
			bindReq(&pwContextConnect, "pw_context_connect") &&
			bindReq(&pwContextDestroy, "pw_context_destroy") &&
			bindReq(&pwCoreDisconnect, "pw_core_disconnect") &&
			bindReq(&pwProxyDestroy, "pw_proxy_destroy") &&
			bindReq(&pwPropertiesNewString, "pw_properties_new_string") &&
			bindReq(&pwPropertiesSet, "pw_properties_set") &&
			bindReq(&pwStreamNew, "pw_stream_new") &&
			bindReq(&pwStreamAddListener, "pw_stream_add_listener") &&
			bindReq(&pwStreamConnect, "pw_stream_connect") &&
			bindReq(&pwStreamUpdateParams, "pw_stream_update_params") &&
			bindReq(&pwStreamDequeueBuffer, "pw_stream_dequeue_buffer") &&
			bindReq(&pwStreamQueueBuffer, "pw_stream_queue_buffer") &&
			bindReq(&pwStreamDisconnect, "pw_stream_disconnect") &&
			bindReq(&pwStreamDestroy, "pw_stream_destroy")
		if !ok {
			return
		}

		pwInit(0, 0)

		pwCoreEventsTable = cPWCoreEvents{
			version: 0,
			done:    purego.NewCallback(onPWCoreDone),
			errorFn: purego.NewCallback(onPWCoreError),
		}
		pwRegistryEventsTable = cPWRegistryEvents{
			version: 0,
			global:  purego.NewCallback(onPWRegistryGlobal),
		}
		pwEventsTable = cPWStreamEvents{
			version:      2,
			stateChanged: purego.NewCallback(onPWStreamStateChanged),
			paramChanged: purego.NewCallback(onPWStreamParamChanged),
			process:      purego.NewCallback(onPWStreamProcess),
		}
	})
	return pwFFIErr
}

var pwCoreGetRegistryCall func(fn uintptr, cbData uintptr, version uint32, userDataSize uintptr) unsafe.Pointer

func callPWCoreAddListener(core unsafe.Pointer, hook *cSPAHook, events *cPWCoreEvents, data uintptr) {
	if core == nil {
		return
	}
	iface := (*cSPAInterface)(core)
	if iface.cbFuncs == nil {
		return
	}
	methods := (*cPWCoreMethods)(iface.cbFuncs)
	if methods.addListener == 0 {
		return
	}
	_, _, _ = purego.SyscallN(
		methods.addListener,
		iface.cbData,
		uintptr(unsafe.Pointer(hook)),
		uintptr(unsafe.Pointer(events)),
		data,
	)
}

func callPWCoreSync(core unsafe.Pointer, id uint32, seq int32) int32 {
	if core == nil {
		return -1
	}
	iface := (*cSPAInterface)(core)
	if iface.cbFuncs == nil {
		return -1
	}
	methods := (*cPWCoreMethods)(iface.cbFuncs)
	if methods.sync == 0 {
		return -1
	}
	r1, _, _ := purego.SyscallN(methods.sync, iface.cbData, uintptr(id), uintptr(uint32(seq)))
	return int32(r1)
}

func callPWCoreGetRegistry(core unsafe.Pointer) unsafe.Pointer {
	if core == nil {
		return nil
	}
	iface := (*cSPAInterface)(core)
	if iface.cbFuncs == nil {
		return nil
	}
	methods := (*cPWCoreMethods)(iface.cbFuncs)
	if methods.getRegistry == 0 {
		return nil
	}
	var getReg func(cbData uintptr, version uint32, userDataSize uintptr) unsafe.Pointer
	purego.RegisterFunc(&getReg, methods.getRegistry)
	return getReg(iface.cbData, pwVersionRegistry, 0)
}

func callPWRegistryAddListener(reg unsafe.Pointer, hook *cSPAHook, events *cPWRegistryEvents, data uintptr) {
	if reg == nil {
		return
	}
	iface := (*cSPAInterface)(reg)
	if iface.cbFuncs == nil {
		return
	}
	methods := (*cPWRegistryMethods)(iface.cbFuncs)
	if methods == nil || methods.addListener == 0 {
		return
	}
	_, _, _ = purego.SyscallN(
		methods.addListener,
		iface.cbData,
		uintptr(unsafe.Pointer(hook)),
		uintptr(unsafe.Pointer(events)),
		data,
	)
}

// ParseSPAVideoRawFormatPod parses `(videoFormat, width, height)` from a `SPA_TYPE_OBJECT_Format` pod in memory.
func ParseSPAVideoRawFormatPod(podBytes []byte) (videoFmt uint32, width int, height int, ok bool) {
	vfmt, w, h, _, _, valid := ParseSPAVideoRawFormatPodEx(podBytes)
	return vfmt, w, h, valid
}

// ParseSPAVideoRawFormatPodEx parses `(videoFormat, width, height, hasModifier, modifier)` from a `SPA_TYPE_OBJECT_Format` pod.
func ParseSPAVideoRawFormatPodEx(podBytes []byte) (videoFmt uint32, width int, height int, hasModifier bool, modifier uint64, ok bool) {
	if len(podBytes) < 16 {
		return 0, 0, 0, false, 0, false
	}
	podBodySize := int(binary.LittleEndian.Uint32(podBytes[0:4]))
	podType := binary.LittleEndian.Uint32(podBytes[4:8])
	if podType != spaTypeObject || podBodySize < 8 {
		return 0, 0, 0, false, 0, false
	}
	end := 8 + podBodySize
	if end > len(podBytes) {
		end = len(podBytes)
	}

	pos := 16 // skip 8-byte spa_pod header + 8-byte (object_type, object_id)
	for pos+16 <= end {
		key := binary.LittleEndian.Uint32(podBytes[pos : pos+4])
		vsize := int(binary.LittleEndian.Uint32(podBytes[pos+8 : pos+12]))
		vtype := binary.LittleEndian.Uint32(podBytes[pos+12 : pos+16])
		valStart := pos + 16
		if vsize < 0 || valStart+vsize > end {
			break
		}
		valBuf := podBytes[valStart : valStart+vsize]

		// Unwrap SPA_TYPE_Choice (`{choice_type u32, flags u32, child_size u32, child_type u32, default_val...}`) if present
		if vtype == spaTypeChoice && len(valBuf) >= 16 {
			vtype = binary.LittleEndian.Uint32(valBuf[12:16])
			valBuf = valBuf[16:]
		}

		switch key {
		case spaFormatVideoFormat:
			if (vtype == spaTypeID || vtype == spaTypeInt) && len(valBuf) >= 4 {
				videoFmt = binary.LittleEndian.Uint32(valBuf[0:4])
			}
		case spaFormatVideoModifier:
			hasModifier = true
			if vtype == spaTypeLong && len(valBuf) >= 8 {
				modifier = binary.LittleEndian.Uint64(valBuf[0:8])
			}
		case spaFormatVideoSize:
			if vtype == spaTypeRectangle && len(valBuf) >= 8 {
				width = int(binary.LittleEndian.Uint32(valBuf[0:4]))
				height = int(binary.LittleEndian.Uint32(valBuf[4:8]))
			}
		}

		next := valStart + vsize
		if rem := next % 8; rem != 0 {
			next += 8 - rem
		}
		pos = next
	}
	const maxSPAVideoDim = 16384
	valid := videoFmt != 0 && width > 0 && height > 0 && width <= maxSPAVideoDim && height <= maxSPAVideoDim
	return videoFmt, width, height, hasModifier, modifier, valid
}

type rawCapturedFrame struct {
	data   []byte
	format uint32
	width  int
	height int
	stride int
}

type nativePipeWireStream struct {
	id          uintptr
	owner       *waylandPortalCapturer
	pwFD        int
	nodeID      uint32
	jpegQuality int

	mloop    atomic.Uintptr
	core     unsafe.Pointer
	registry unsafe.Pointer
	stream   uintptr

	// SPA hooks must remain pinned at stable addresses while `pw_main_loop_run` is active
	coreHook cSPAHook
	regHook  cSPAHook
	hook     cSPAHook

	initSyncSeq    int32
	streamStarted  bool
	targetSerial   string
	targetNodeName string

	state         atomic.Int32
	streamingOnce sync.Once

	negMu     sync.RWMutex
	negFormat uint32
	negWidth  int
	negHeight int
	negHasMod bool
	negMod    uint64

	lastGrab time.Time

	rawMu      sync.Mutex
	pendingRaw *rawCapturedFrame
	spareRaw   []byte
	encodeSig  chan struct{}

	errMu     sync.Mutex
	streamErr string

	firstFrameOnce sync.Once
	firstFrameCh   chan bool
	stopOnce       sync.Once
	stopCh         chan struct{}
	doneCh         chan struct{}
}

func (s *nativePipeWireStream) acquireRawBuffer(need int) []byte {
	s.rawMu.Lock()
	var buf []byte
	if s.pendingRaw != nil && cap(s.pendingRaw.data) >= need {
		// Overwrite unconsumed pending frame buffer in place instead of allocating!
		buf = s.pendingRaw.data[:need]
		s.pendingRaw = nil
	} else if cap(s.spareRaw) >= need {
		buf = s.spareRaw[:need]
		s.spareRaw = nil
	}
	s.rawMu.Unlock()
	if buf == nil {
		buf = make([]byte, need)
	}
	return buf
}

func (s *nativePipeWireStream) releaseRawBuffer(buf []byte) {
	if len(buf) == 0 {
		return
	}
	s.rawMu.Lock()
	if cap(buf) > cap(s.spareRaw) {
		s.spareRaw = buf[:0]
	}
	s.rawMu.Unlock()
}

func lookupPWSession(id uintptr) *nativePipeWireStream {
	pwSessMu.RLock()
	s := pwSessions[id]
	pwSessMu.RUnlock()
	return s
}

func (s *nativePipeWireStream) setStreamError(msg string) {
	if msg == "" {
		return
	}
	s.errMu.Lock()
	if s.streamErr == "" {
		s.streamErr = msg
	}
	s.errMu.Unlock()
}

func (s *nativePipeWireStream) getStreamError() string {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.streamErr
}

func (s *nativePipeWireStream) getTargetSerial() string {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.targetSerial
}

func onPWRegistryGlobal(data uintptr, id uint32, _ uint32, _ uintptr, _ uint32, propsPtr unsafe.Pointer) uintptr {
	s := lookupPWSession(data)
	if s == nil || id != s.nodeID || propsPtr == nil {
		return 0
	}
	dict := (*cSPADict)(propsPtr)
	if dict == nil || dict.items == nil || dict.nItems == 0 {
		return 0
	}
	n := int(dict.nItems)
	if n > 256 {
		n = 256
	}
	items := unsafe.Slice(dict.items, n)
	for _, it := range items {
		k := pwGoStr(it.key)
		switch k {
		case "object.serial":
			if val := strings.TrimSpace(pwGoStr(it.value)); val != "" {
				s.errMu.Lock()
				s.targetSerial = val
				s.errMu.Unlock()
			}
		case "node.name":
			if val := strings.TrimSpace(pwGoStr(it.value)); val != "" {
				s.errMu.Lock()
				s.targetNodeName = val
				s.errMu.Unlock()
			}
		}
	}
	return 0
}

func onPWCoreDone(data uintptr, id uint32, seq int32) uintptr {
	s := lookupPWSession(data)
	if s == nil || s.streamStarted {
		return 0
	}
	if id == pwIDCore && seq == s.initSyncSeq {
		s.streamStarted = true
		s.connectStreamOnLoop()
	}
	return 0
}

func onPWCoreError(data uintptr, id uint32, _ int32, res int32, msgPtr unsafe.Pointer) uintptr {
	s := lookupPWSession(data)
	if s == nil {
		return 0
	}
	msg := pwGoStr(msgPtr)
	if msg == "" {
		msg = fmt.Sprintf("pipewire core error (id=%d res=%d)", id, res)
	} else {
		msg = fmt.Sprintf("pipewire core error (id=%d res=%d): %s", id, res, msg)
	}
	if res < 0 && s.state.Load() != pwStreamStateStreaming {
		s.setStreamError(msg)
		if ml := s.mloop.Load(); ml != 0 {
			pwMainLoopQuit(ml)
		}
	}
	return 0
}

func (s *nativePipeWireStream) connectStreamOnLoop() {
	if s.core == nil {
		return
	}
	props := pwPropertiesNewString(pwCStr("media.type=Video media.category=Capture media.role=Screen"))
	connectTargetID := s.nodeID
	serial := s.getTargetSerial()
	if serial != "" {
		// WirePlumber 0.5+, WirePlumber 0.4, and pipewire-media-session all link `target.object` -> `object.serial`!
		pwPropertiesSet(props, pwCStr("target.object"), pwCStr(serial))
		connectTargetID = pwIDAny
	}

	stream := pwStreamNew(s.core, pwCStr("myterm-Wayland-ScreenCast"), props)
	if stream == 0 {
		s.setStreamError("pw_stream_new failed")
		if ml := s.mloop.Load(); ml != 0 {
			pwMainLoopQuit(ml)
		}
		return
	}
	s.stream = stream

	pwStreamAddListener(
		stream,
		uintptr(unsafe.Pointer(&s.hook)),
		uintptr(unsafe.Pointer(&pwEventsTable)),
		s.id,
	)

	// Offer BOTH SHM (no modifier) and Linear DMA-BUF (modifier=0) in one atomic connect so compositors
	// with MANDATORY `SPA_FORMAT_VIDEO_modifier` negotiate cleanly without tearing down the portal node.
	enumPods := [2]uintptr{
		uintptr(unsafe.Pointer(&spaEnumVideoFormatPodSHM[0])),
		uintptr(unsafe.Pointer(&spaEnumVideoFormatPodLinearDMABuf[0])),
	}
	rc := pwStreamConnect(
		stream,
		pwDirectionInput,
		connectTargetID,
		pwStreamFlagAutoconnect|pwStreamFlagMapBuffers,
		&enumPods[0],
		uint32(len(enumPods)),
	)
	if rc < 0 {
		s.setStreamError(fmt.Sprintf("pw_stream_connect(node=%d serial=%q) failed: %d", s.nodeID, serial, rc))
		if ml := s.mloop.Load(); ml != 0 {
			pwMainLoopQuit(ml)
		}
	}
}

func (s *nativePipeWireStream) armStaticScreenReadyFallback() {
	timer := time.NewTimer(380 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-s.stopCh:
		return
	case <-timer.C:
	}

	if s.state.Load() != pwStreamStateStreaming || s.getStreamError() != "" {
		return
	}
	s.negMu.RLock()
	w, h := s.negWidth, s.negHeight
	s.negMu.RUnlock()
	if w <= 0 || h <= 0 {
		if s.owner != nil {
			s.owner.frameMu.RLock()
			sw, sh := s.owner.streamWidth, s.owner.streamHeight
			s.owner.frameMu.RUnlock()
			if sw > 0 && sh > 0 {
				w, h = sw, sh
			} else {
				return
			}
		} else {
			return
		}
	}

	if s.owner != nil {
		s.owner.frameMu.Lock()
		needSeed := len(s.owner.latestJPG) == 0
		if needSeed {
			dstW, dstH := w, h
			if dstW > 2560 {
				dstH = (dstH * 2560) / dstW
				dstW = 2560
				if dstH < 1 {
					dstH = 1
				}
			}
			seedImg := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
			draw.Draw(seedImg, seedImg.Bounds(), &image.Uniform{C: color.RGBA{R: 18, G: 20, B: 28, A: 255}}, image.Point{}, draw.Src)
			var jb bytes.Buffer
			if err := jpeg.Encode(&jb, seedImg, &jpeg.Options{Quality: 70}); err == nil {
				s.owner.latestJPG = jb.Bytes()
				s.owner.latestW = dstW
				s.owner.latestH = dstH
				s.owner.frameSeq++
			}
		}
		s.owner.frameMu.Unlock()
	}

	s.firstFrameOnce.Do(func() {
		select {
		case s.firstFrameCh <- true:
		default:
		}
	})
}

func onPWStreamStateChanged(data uintptr, _ int32, state int32, errPtr unsafe.Pointer) uintptr {
	s := lookupPWSession(data)
	if s == nil {
		return 0
	}
	s.state.Store(state)
	switch state {
	case pwStreamStateStreaming:
		s.streamingOnce.Do(func() {
			go s.armStaticScreenReadyFallback()
		})
	case pwStreamStateError:
		msg := pwGoStr(errPtr)
		if msg == "" {
			msg = "pipewire stream entered error state"
		}
		s.setStreamError(msg)
		if ml := s.mloop.Load(); ml != 0 {
			pwMainLoopQuit(ml)
		}
	}
	return 0
}

func onPWStreamParamChanged(data uintptr, id uint32, param unsafe.Pointer) uintptr {
	s := lookupPWSession(data)
	if s == nil || param == nil || id != spaParamFormat {
		return 0
	}
	base := param
	hdr := unsafe.Slice((*byte)(base), 8)
	bodySize := int(binary.LittleEndian.Uint32(hdr[0:4]))
	if bodySize <= 0 || bodySize > 65536 {
		return 0
	}
	podSlice := unsafe.Slice((*byte)(base), 8+bodySize)
	vfmt, w, h, hasMod, mod, ok := ParseSPAVideoRawFormatPodEx(podSlice)
	if ok {
		s.negMu.Lock()
		s.negFormat = vfmt
		s.negWidth = w
		s.negHeight = h
		s.negHasMod = hasMod
		s.negMod = mod
		s.negMu.Unlock()

		if hasMod && mod != 0 {
			s.setStreamError(fmt.Sprintf("compositor negotiated non-linear GPU-tiled DMA-BUF modifier 0x%x", mod))
			if ml := s.mloop.Load(); ml != 0 {
				pwMainLoopQuit(ml)
			}
			return 0
		}
	}

	if hasMod {
		params := [2]uintptr{
			uintptr(unsafe.Pointer(&spaBuffersPodAny[0])),
			uintptr(unsafe.Pointer(&spaParamMetaHeaderPod[0])),
		}
		pwStreamUpdateParams(s.stream, &params[0], 2)
	} else {
		// Let `PW_STREAM_FLAG_MAP_BUFFERS` negotiate its native SHM buffers without over-constraining align/blocks/stride.
		metaPtr := uintptr(unsafe.Pointer(&spaParamMetaHeaderPod[0]))
		pwStreamUpdateParams(s.stream, &metaPtr, 1)
	}
	return 0
}

func bytesPerPixelForSPAFormat(vfmt uint32) int {
	switch vfmt {
	case spaVideoFormatRGB, spaVideoFormatBGR:
		return 3
	default:
		return 4
	}
}

func onPWStreamProcess(data uintptr) uintptr {
	s := lookupPWSession(data)
	if s == nil || s.stream == 0 {
		return 0
	}

	// Drain all queued buffers and keep the freshest valid frame in this batch
	var latestPWBuf unsafe.Pointer
	for {
		b := pwStreamDequeueBuffer(s.stream)
		if b == nil {
			break
		}
		if latestPWBuf != nil {
			pwStreamQueueBuffer(s.stream, latestPWBuf)
		}
		latestPWBuf = b
	}
	if latestPWBuf == nil {
		return 0
	}
	defer pwStreamQueueBuffer(s.stream, latestPWBuf)

	s.negMu.RLock()
	w, h, vfmt := s.negWidth, s.negHeight, s.negFormat
	s.negMu.RUnlock()
	if w <= 0 || h <= 0 || vfmt == 0 {
		return 0
	}

	// Support full 60+ FPS desktop streaming (15ms floor) while avoiding excess copies on 144/240 Hz monitors.
	now := time.Now()
	if !s.lastGrab.IsZero() && now.Sub(s.lastGrab) < 15*time.Millisecond {
		return 0
	}

	pwb := (*cPWBuffer)(latestPWBuf)
	if pwb.buffer == nil || pwb.buffer.nDatas == 0 || pwb.buffer.datas == nil {
		return 0
	}
	d := pwb.buffer.datas
	if d.chunk == nil {
		return 0
	}
	ch := d.chunk
	if ch.size == 0 || (ch.flags&(spaChunkFlagCorrupted|spaChunkFlagEmpty)) != 0 {
		return 0
	}

	bpp := bytesPerPixelForSPAFormat(vfmt)
	minRowBytes := uint64(w) * uint64(bpp)
	stride64 := int64(ch.stride)
	if stride64 == 0 {
		stride64 = int64(minRowBytes)
	}
	absStride64 := uint64(stride64)
	if stride64 < 0 {
		absStride64 = uint64(-stride64)
	}
	if absStride64 < minRowBytes || absStride64 > 65536*4 {
		return 0
	}
	neededU64 := absStride64 * uint64(h)
	minFrameU64 := minRowBytes * uint64(h)
	if uint64(ch.size) < neededU64 && uint64(ch.size) >= minFrameU64 {
		absStride64 = minRowBytes
		if stride64 < 0 {
			stride64 = -int64(absStride64)
		} else {
			stride64 = int64(absStride64)
		}
		neededU64 = minFrameU64
	}
	const maxPWFrameBytes = 128 << 20
	if neededU64 == 0 || neededU64 > maxPWFrameBytes {
		return 0
	}
	stride := int(stride64)
	neededBytes := int(neededU64)

	var rawCopy []byte
	if d.data != nil {
		if d.maxsize == 0 || uint64(ch.offset) > uint64(d.maxsize) || neededU64 > uint64(d.maxsize)-uint64(ch.offset) {
			return 0
		}
		srcPtr := unsafe.Add(d.data, uintptr(ch.offset))
		srcSlice := unsafe.Slice((*byte)(srcPtr), neededBytes)
		rawCopy = s.acquireRawBuffer(neededBytes)
		copy(rawCopy, srcSlice)
	} else if d.fd >= 0 && d.maxsize > 0 {
		if uint64(ch.offset) > uint64(d.maxsize) || neededU64 > uint64(d.maxsize)-uint64(ch.offset) {
			return 0
		}
		// Fallback mmap for unmapped MemFd or linear DmaBuf (DRM_FORMAT_MOD_LINEAR = 0)
		pageSize := int64(os.Getpagesize())
		rawOff := int64(d.mapoffset)
		alignedOff := (rawOff / pageSize) * pageSize
		pageDelta := uint64(rawOff - alignedOff)
		mapLenU64 := pageDelta + uint64(d.maxsize)
		offsetU64 := pageDelta + uint64(ch.offset)
		if mapLenU64 > maxPWFrameBytes*2 || offsetU64+neededU64 > mapLenU64 {
			return 0
		}
		mapLen := int(mapLenU64)
		offset := int(offsetU64)
		mapped, err := syscall.Mmap(int(d.fd), alignedOff, mapLen, syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			return 0
		}
		if d.dataType == spaDataDmaBuf {
			syncStart := dmaBufSyncStart | dmaBufSyncRead
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), dmaBufIoctlSync, uintptr(unsafe.Pointer(&syncStart)))
		}
		rawCopy = s.acquireRawBuffer(neededBytes)
		copy(rawCopy, mapped[offset:offset+neededBytes])
		if d.dataType == spaDataDmaBuf {
			syncEnd := dmaBufSyncEnd | dmaBufSyncRead
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), dmaBufIoctlSync, uintptr(unsafe.Pointer(&syncEnd)))
		}
		_ = syscall.Munmap(mapped)
	} else {
		return 0
	}

	s.lastGrab = now
	s.rawMu.Lock()
	if s.pendingRaw != nil && cap(s.pendingRaw.data) > cap(s.spareRaw) {
		s.spareRaw = s.pendingRaw.data[:0]
	}
	s.pendingRaw = &rawCapturedFrame{
		data:   rawCopy,
		format: vfmt,
		width:  w,
		height: h,
		stride: stride,
	}
	s.rawMu.Unlock()

	select {
	case s.encodeSig <- struct{}{}:
	default:
	}
	return 0
}

// ConvertSPAVideoFrameToRGBA converts a raw PipeWire video buffer (BGRx, BGRA, RGBx, RGBA, xRGB, ARGB, xBGR, ABGR, RGB, BGR)
// into an `*image.RGBA` using hardware SIMD (`AVX2`/`SSSE3`/`NEON`) and multi-core row striping, capping output width to `maxWidth`.
func ConvertSPAVideoFrameToRGBA(raw []byte, vfmt uint32, srcW, srcH, stride, maxWidth int) *image.RGBA {
	return convertSPAVideoFrameIntoRGBA(nil, raw, vfmt, srcW, srcH, stride, maxWidth)
}

func convertSPAVideoFrameIntoRGBA(dst *image.RGBA, raw []byte, vfmt uint32, srcW, srcH, stride, maxWidth int) *image.RGBA {
	if srcW <= 0 || srcH <= 0 || len(raw) == 0 {
		return nil
	}
	bpp := bytesPerPixelForSPAFormat(vfmt)
	bottomUp := stride < 0
	absStride := stride
	if absStride < 0 {
		absStride = -absStride
	}
	if absStride < srcW*bpp || len(raw) < absStride*srcH {
		return nil
	}

	dstW, dstH := srcW, srcH
	if maxWidth > 0 && srcW > maxWidth {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
		if dstH < 1 {
			dstH = 1
		}
	}

	img := dst
	if img == nil || img.Rect.Min.X != 0 || img.Rect.Min.Y != 0 || img.Rect.Dx() != dstW || img.Rect.Dy() != dstH {
		img = image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	}
	pix := img.Pix
	dstStride := img.Stride

	// Precompute horizontal byte offsets when downscaling (> maxWidth).
	var sxByteLUT []int32
	var stackSXLUT [2560]int32
	if dstW != srcW {
		if dstW <= len(stackSXLUT) {
			sxByteLUT = stackSXLUT[:dstW]
		} else {
			sxByteLUT = make([]int32, dstW)
		}
		for dx := 0; dx < dstW; dx++ {
			sxByteLUT[dx] = int32(((dx * srcW) / dstW) * bpp)
		}
	}

	convertBand := func(y0, y1 int) {
		for dy := y0; dy < y1; dy++ {
			sy := dy
			if dstH != srcH {
				sy = (dy * srcH) / dstH
			}
			if bottomUp {
				sy = (srcH - 1) - sy
			}
			srcRow := raw[sy*absStride:]
			dstRow := pix[dy*dstStride : dy*dstStride+dstW*4]

			if dstW == srcW {
				switch vfmt {
				case spaVideoFormatBGRx, spaVideoFormatBGRA:
					simdimg.ConvertBGRAToRGBAOpaque(dstRow, srcRow[:dstW*4], dstW)
				case spaVideoFormatRGBx, spaVideoFormatRGBA:
					simdimg.CopyAndForceOpaqueRGBA(dstRow, srcRow[:dstW*4], dstW)
				case spaVideoFormatXRGB, spaVideoFormatARGB:
					simdimg.ConvertARGBToRGBAOpaque(dstRow, srcRow[:dstW*4], dstW)
				case spaVideoFormatXBGR, spaVideoFormatABGR:
					simdimg.ConvertABGRToRGBAOpaque(dstRow, srcRow[:dstW*4], dstW)
				case spaVideoFormatRGB:
					simdimg.ConvertRGB24ToRGBAOpaque(dstRow, srcRow[:dstW*3], dstW)
				case spaVideoFormatBGR:
					simdimg.ConvertBGR24ToRGBAOpaque(dstRow, srcRow[:dstW*3], dstW)
				}
			} else {
				for dx := 0; dx < dstW; dx++ {
					si := int(sxByteLUT[dx])
					di := dx * 4
					switch vfmt {
					case spaVideoFormatBGRx, spaVideoFormatBGRA:
						dstRow[di+0], dstRow[di+1], dstRow[di+2], dstRow[di+3] = srcRow[si+2], srcRow[si+1], srcRow[si+0], 255
					case spaVideoFormatRGBx, spaVideoFormatRGBA, spaVideoFormatRGB:
						dstRow[di+0], dstRow[di+1], dstRow[di+2], dstRow[di+3] = srcRow[si+0], srcRow[si+1], srcRow[si+2], 255
					case spaVideoFormatXRGB, spaVideoFormatARGB:
						dstRow[di+0], dstRow[di+1], dstRow[di+2], dstRow[di+3] = srcRow[si+1], srcRow[si+2], srcRow[si+3], 255
					case spaVideoFormatXBGR, spaVideoFormatABGR:
						dstRow[di+0], dstRow[di+1], dstRow[di+2], dstRow[di+3] = srcRow[si+3], srcRow[si+2], srcRow[si+1], 255
					case spaVideoFormatBGR:
						dstRow[di+0], dstRow[di+1], dstRow[di+2], dstRow[di+3] = srcRow[si+2], srcRow[si+1], srcRow[si+0], 255
					}
				}
			}
		}
	}

	workers := 1
	if dstW*dstH >= 512*384 && dstH >= 32 {
		workers = min(8, max(1, runtime.NumCPU()))
		if dstH < workers*16 {
			workers = max(1, dstH/16)
		}
	}
	if workers <= 1 {
		convertBand(0, dstH)
	} else {
		var wg sync.WaitGroup
		bandH := (dstH + workers - 1) / workers
		for wi := 0; wi < workers; wi++ {
			y0 := wi * bandH
			if y0 >= dstH {
				break
			}
			y1 := min(dstH, y0+bandH)
			wg.Add(1)
			go func(a, b int) {
				defer wg.Done()
				convertBand(a, b)
			}(y0, y1)
		}
		wg.Wait()
	}
	return img
}

func (s *nativePipeWireStream) runEncodeLoop() {
	var jpegBuf bytes.Buffer
	var rgbaScratch *image.RGBA
	var ycbcrScratch image.YCbCr
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.encodeSig:
			s.rawMu.Lock()
			rf := s.pendingRaw
			s.pendingRaw = nil
			s.rawMu.Unlock()
			if rf == nil {
				continue
			}
			rgbaScratch = convertSPAVideoFrameIntoRGBA(rgbaScratch, rf.data, rf.format, rf.width, rf.height, rf.stride, 2560)
			s.releaseRawBuffer(rf.data)
			if rgbaScratch == nil {
				continue
			}
			b := rgbaScratch.Bounds()
			simdimg.FillYCbCr420FromRGBA(&ycbcrScratch, rgbaScratch, 0, 0, b.Dx(), b.Dy())
			jpegBuf.Reset()
			if err := jpeg.Encode(&jpegBuf, &ycbcrScratch, &jpeg.Options{Quality: s.jpegQuality}); err != nil {
				continue
			}
			jpg := make([]byte, jpegBuf.Len())
			copy(jpg, jpegBuf.Bytes())

			if s.owner != nil {
				s.owner.frameMu.Lock()
				s.owner.latestJPG = jpg
				s.owner.latestW = b.Dx()
				s.owner.latestH = b.Dy()
				s.owner.frameSeq++
				s.owner.frameMu.Unlock()
			}

			s.firstFrameOnce.Do(func() {
				select {
				case s.firstFrameCh <- true:
				default:
				}
			})
		}
	}
}

func (s *nativePipeWireStream) runPipeWireLoop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(s.doneCh)

	mloop := pwMainLoopNew(0)
	if mloop == 0 {
		s.setStreamError("pw_main_loop_new returned NULL")
		s.firstFrameOnce.Do(func() { s.firstFrameCh <- false })
		return
	}
	defer pwMainLoopDestroy(mloop)
	s.mloop.Store(mloop)

	loop := pwMainLoopGetLoop(mloop)
	ctx := pwContextNew(loop, 0, 0)
	if ctx == 0 {
		s.setStreamError("pw_context_new returned NULL")
		s.firstFrameOnce.Do(func() { s.firstFrameCh <- false })
		return
	}
	defer pwContextDestroy(ctx)

	var core unsafe.Pointer
	if s.pwFD > 0 {
		dupFD, err := syscall.Dup(s.pwFD)
		if err != nil {
			s.setStreamError("dup pipewire fd: " + err.Error())
			s.firstFrameOnce.Do(func() { s.firstFrameCh <- false })
			return
		}
		core = pwContextConnectFD(ctx, int32(dupFD), 0, 0)
	} else {
		core = pwContextConnect(ctx, 0, 0)
	}
	if core == nil {
		s.setStreamError("pw_context_connect_fd failed")
		s.firstFrameOnce.Do(func() { s.firstFrameCh <- false })
		return
	}
	s.core = core
	defer func() {
		if s.stream != 0 {
			pwStreamDisconnect(s.stream)
			pwStreamDestroy(s.stream)
			s.stream = 0
		}
		if s.registry != nil {
			pwProxyDestroy(s.registry)
			s.registry = nil
		}
		pwCoreDisconnect(core)
		s.core = nil
	}()

	// Perform asynchronous 1-RTT PipeWire registry lookup to resolve `object.serial` for `s.nodeID`
	// (mandatory for WirePlumber 0.5+ where `node.id` != `object.serial`), then connect `pw_stream` in `onPWCoreDone`.
	callPWCoreAddListener(core, &s.coreHook, &pwCoreEventsTable, s.id)
	reg := callPWCoreGetRegistry(core)
	if reg != nil {
		s.registry = reg
		callPWRegistryAddListener(reg, &s.regHook, &pwRegistryEventsTable, s.id)
		s.initSyncSeq = callPWCoreSync(core, pwIDCore, 0)
		if s.initSyncSeq < 0 {
			s.streamStarted = true
			s.connectStreamOnLoop()
		}
	} else {
		s.streamStarted = true
		s.connectStreamOnLoop()
	}

	if s.getStreamError() == "" {
		pwMainLoopRun(mloop)
	}
	s.firstFrameOnce.Do(func() {
		select {
		case s.firstFrameCh <- false:
		default:
		}
	})
}

func (s *nativePipeWireStream) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		if ml := s.mloop.Load(); ml != 0 {
			pwMainLoopQuit(ml)
		}
		select {
		case <-s.doneCh:
		case <-time.After(300 * time.Millisecond):
		}
		pwSessMu.Lock()
		delete(pwSessions, s.id)
		pwSessMu.Unlock()
	})
}

func startNativePipeWireCapturer(owner *waylandPortalCapturer, pwFD int, nodeID uint32, quality int) (stopFn func(), err error) {
	if err := ensureLibPipeWireLoaded(); err != nil {
		return nil, err
	}

	id := pwSessSeq.Add(1)
	sess := &nativePipeWireStream{
		id:           id,
		owner:        owner,
		pwFD:         pwFD,
		nodeID:       nodeID,
		jpegQuality:  quality,
		encodeSig:    make(chan struct{}, 1),
		firstFrameCh: make(chan bool, 1),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	pwSessMu.Lock()
	pwSessions[id] = sess
	pwSessMu.Unlock()

	go sess.runEncodeLoop()
	go sess.runPipeWireLoop()

	select {
	case ok := <-sess.firstFrameCh:
		if ok {
			return sess.Stop, nil
		}
		eMsg := sess.getStreamError()
		sess.Stop()
		if eMsg == "" {
			eMsg = fmt.Sprintf("pipewire stream closed before streaming (node=%d serial=%q)", nodeID, sess.getTargetSerial())
		}
		return nil, fmt.Errorf("libpipewire-0.3: %s", eMsg)
	case <-time.After(4500 * time.Millisecond):
		eMsg := sess.getStreamError()
		st := sess.state.Load()
		serial := sess.getTargetSerial()
		sess.Stop()
		if eMsg != "" {
			return nil, fmt.Errorf("libpipewire-0.3: %s", eMsg)
		}
		return nil, fmt.Errorf("libpipewire-0.3: timed out waiting for PipeWire node #%d (serial=%q state=%d)", nodeID, serial, st)
	}
}
