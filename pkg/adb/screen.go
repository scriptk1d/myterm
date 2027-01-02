// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file screen.go
 * @brief Zero-Implant High-Frame-Rate (30/60/90/120 Hz) Android remote screen streaming and
 *        low-latency real-time touch controller:
 *          1. Primary Zero-Implant Video Stream: built-in `/system/bin/screenrecord --output-format=h264 -`
 *             hardware AVC stream decoded in-process via zero-CGO OS decoders (Windows MediaFoundation,
 *             macOS VideoToolbox, Linux purego libavcodec / OpenH264, or low-delay ffmpeg / GStreamer pipe)
 *             with hardware-SIMD (`AVX2`/`SSSE3`/`NEON`) multi-core YUV/BGRA -> RGBA conversion,
 *             32-aligned OEM-compatible dimension tiers, non-destructive static-screen liveness
 *             handling, device stderr diagnostic capture, and seamless 175s rollover.
 *          2. Race-Free Immutable Snapshot + Zero-Memmove SIMD Fallback: single-probe `framebuffer:`,
 *             SIMD-accelerated `klauspost/compress/gzip` `screencap | gzip -1` over bandwidth-constrained
 *             USB 2.0 / Wireless links, and zero-shift 16-byte/12-byte `exec:screencap` with SIMD BGRA/RGBX unswizzling.
 *          3. Native C++ Binder `cmd input` + Android 11+ Real-Time `motionevent DOWN/MOVE/UP` Streaming.
 * @ingroup adb
 */
package adb

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kgzip "github.com/klauspost/compress/gzip"

	"myterm/pkg/simdimg"
)

// Pointer button masks aligned with pkg/remotedesk.Button* constants (kept decoupled from UI).
const (
	ptrBtnLeft      uint8 = 1 << 0
	ptrBtnMiddle    uint8 = 1 << 1
	ptrBtnRight     uint8 = 1 << 2
	ptrBtnWheelUp   uint8 = 1 << 3
	ptrBtnWheelDown uint8 = 1 << 4
)

// Common X11 Keysym constants received via DesktopSession.SendKey.
const (
	ksBackSpace uint32 = 0xff08
	ksTab       uint32 = 0xff09
	ksReturn    uint32 = 0xff0d
	ksEscape    uint32 = 0xff1b
	ksDelete    uint32 = 0xffff
	ksHome      uint32 = 0xff50
	ksLeft      uint32 = 0xff51
	ksUp        uint32 = 0xff52
	ksRight     uint32 = 0xff53
	ksDown      uint32 = 0xff54
	ksPageUp    uint32 = 0xff55
	ksPageDown  uint32 = 0xff56
	ksEnd       uint32 = 0xff57
)

type inputActionKind uint8

const (
	inputActionNormal inputActionKind = iota
	inputActionWheel
	inputActionTouchMove
)

type inputAction struct {
	cmd  string
	kind inputActionKind
}

type countReader struct {
	r io.Reader
	n int
}

func (cr *countReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	cr.n += n
	return n, err
}

var gzipReaderPool sync.Pool

// ScreenController manages lifecycle-gated Android screen streaming (60/90/120 Hz) and low-latency input injection.
type ScreenController struct {
	backend        TransportBackend
	targetFPS      atomic.Int32
	quality        atomic.Value // string: "smooth", "hd", "ultra"
	active         atomic.Bool
	closed         atomic.Bool
	fbSupported    atomic.Bool
	gzipSupported  atomic.Bool
	preferGzipCap  atomic.Bool
	h264Live       atomic.Bool
	resetH264Retry atomic.Bool
	wakeCh         chan struct{}
	stopCh         chan struct{}
	loopOnce       sync.Once

	streamMu     sync.Mutex
	activeStream io.Closer
	streamGen    atomic.Uint64

	frameMu       sync.Mutex
	currentFrame  *image.RGBA
	publishedSnap *image.RGBA
	publishedSeq  uint64
	width         int
	height        int
	physW         int
	physH         int
	frameSeq      atomic.Uint64
	backendMode   atomic.Value // string: "h264-*", "framebuffer", "screencap-gzip", "screencap-raw", "screencap-png"

	// Producer-private reusable decode surfaces (never exposed directly to SnapshotRGBA callers).
	fbRing   [2]*image.RGBA
	fbIdx    int
	h264Ring [2]*image.RGBA
	h264Idx  int

	// Sliding-window live FPS & KB/s wire telemetry.
	statsMu         sync.Mutex
	windowStart     time.Time
	windowFrames    uint64
	windowWireBytes uint64
	liveFPSBits     atomic.Uint64
	liveKBpsBits    atomic.Uint64

	inputCh          chan inputAction
	inputDone        chan struct{}
	inputShellMu     sync.Mutex
	inputShell       io.ReadWriteCloser
	inputCmdBin      string // "cmd input" (fast C++ Binder) or "input" (legacy script)
	inputMotionEvent bool   // true on Android 11+ when `cmd input touchscreen motionevent DOWN/MOVE/UP` is available
	inputProbed      bool
	lastInputNano    atomic.Int64

	timerMu     sync.Mutex
	rotateTimer *time.Timer
	wakeTimer   *time.Timer

	ptrMu          sync.Mutex
	leftDown       bool
	liveMotionDown bool
	downX          int
	downY          int
	lastX          int
	lastY          int
	downAt         time.Time
	lastMoveAt     time.Time
	rotationStep   atomic.Int32

	logsMu sync.Mutex
	logs   []string
}

func clampScreenFPS(fps int) int {
	if fps <= 0 {
		return DefaultScreenFPS
	}
	if fps > MaxScreenFPS {
		return MaxScreenFPS
	}
	return fps
}

// NewScreenController constructs an on-demand Android remote screen & touch controller.
func NewScreenController(backend TransportBackend, maxFPS int) *ScreenController {
	return NewScreenControllerWithQuality(backend, maxFPS, ScreenQualityHD)
}

// NewScreenControllerWithQuality constructs an on-demand Android screen controller with a specific stream preset.
func NewScreenControllerWithQuality(backend TransportBackend, maxFPS int, quality string) *ScreenController {
	fps := clampScreenFPS(maxFPS)
	qual := NormalizeScreenQuality(quality)
	if qual == ScreenQualityAuto {
		qual = ScreenQualityHD
	}
	initImg := buildWaitingAndroidFrame(1080, 2400)
	sc := &ScreenController{
		backend:       backend,
		wakeCh:        make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
		currentFrame:  initImg,
		publishedSnap: initImg,
		publishedSeq:  1,
		width:         initImg.Bounds().Dx(),
		height:        initImg.Bounds().Dy(),
		windowStart:   time.Now(),
		inputCh:       make(chan inputAction, 256),
		inputDone:     make(chan struct{}),
		inputCmdBin:   "input",
	}
	sc.fbSupported.Store(true)
	sc.gzipSupported.Store(true)
	sc.targetFPS.Store(int32(fps))
	sc.quality.Store(qual)
	sc.backendMode.Store("h264")
	sc.frameSeq.Store(1)
	sc.appendLog(fmt.Sprintf("Android screen controller ready (zero-implant %s @ up to %d Hz)", qual, fps))
	go sc.inputLoop()
	return sc
}

func buildWaitingAndroidFrame(w, h int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), &image.Uniform{C: color.RGBA{R: 15, G: 23, B: 42, A: 255}}, image.Point{}, draw.Src)
	return img
}

func (sc *ScreenController) appendLog(msg string) {
	sc.logsMu.Lock()
	defer sc.logsMu.Unlock()
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05.000"), msg)
	sc.logs = append(sc.logs, line)
	if len(sc.logs) > 200 {
		sc.logs = sc.logs[len(sc.logs)-200:]
	}
}

// ProtocolLogs returns diagnostic log lines for the Remote Desktop diagnostic drawer.
func (sc *ScreenController) ProtocolLogs() []string {
	sc.logsMu.Lock()
	defer sc.logsMu.Unlock()
	cp := make([]string, len(sc.logs))
	copy(cp, sc.logs)
	return cp
}

// TargetFPS returns the active maximum refresh rate ceiling (30..120).
func (sc *ScreenController) TargetFPS() int {
	v := int(sc.targetFPS.Load())
	if v <= 0 {
		return DefaultScreenFPS
	}
	return v
}

// SetTargetFPS dynamically adjusts the refresh rate ceiling (up to 120 Hz) without reconnecting.
func (sc *ScreenController) SetTargetFPS(fps int) {
	clamped := clampScreenFPS(fps)
	sc.targetFPS.Store(int32(clamped))
	sc.RequestImmediateFrame()
}

// Quality returns the active stream quality preset ("smooth", "hd", or "ultra").
func (sc *ScreenController) Quality() string {
	if v, ok := sc.quality.Load().(string); ok && v != "" {
		return v
	}
	return ScreenQualityHD
}

// SetQuality switches the H.264 stream quality preset live ("smooth" 720p, "hd" 1080p, "ultra" native),
// clears any prior H.264 fallback lockout, and restarts the active stream with zero session interruption.
func (sc *ScreenController) SetQuality(q string) {
	norm := NormalizeScreenQuality(q)
	if norm == ScreenQualityAuto {
		norm = ScreenQualityHD
	}
	prev := sc.Quality()
	sc.quality.Store(norm)
	sc.resetH264Retry.Store(true)
	if prev != norm {
		sc.appendLog(fmt.Sprintf("Switched live stream quality preset: %s -> %s", prev, norm))
	}
	sc.interruptActiveStream()
}

// LiveFPS returns the measured decoded frames per second over the latest sliding window.
func (sc *ScreenController) LiveFPS() float64 {
	return math.Float64frombits(sc.liveFPSBits.Load())
}

// LiveKBps returns the measured compressed screen wire throughput in KiB/s.
func (sc *ScreenController) LiveKBps() float64 {
	return math.Float64frombits(sc.liveKBpsBits.Load())
}

func (sc *ScreenController) recordWireStats(framesDelta, bytesDelta uint64) {
	now := time.Now()
	sc.statsMu.Lock()
	sc.windowFrames += framesDelta
	sc.windowWireBytes += bytesDelta
	elapsed := now.Sub(sc.windowStart).Seconds()
	if elapsed >= 0.5 {
		fps := float64(sc.windowFrames) / elapsed
		kbps := (float64(sc.windowWireBytes) / 1024.0) / elapsed
		sc.liveFPSBits.Store(math.Float64bits(fps))
		sc.liveKBpsBits.Store(math.Float64bits(kbps))
		sc.windowStart = now
		sc.windowFrames = 0
		sc.windowWireBytes = 0
	}
	sc.statsMu.Unlock()
}

func (sc *ScreenController) setActiveStream(c io.Closer) {
	sc.streamMu.Lock()
	sc.activeStream = c
	sc.streamMu.Unlock()
}

func (sc *ScreenController) interruptActiveStream() {
	sc.streamGen.Add(1)
	sc.streamMu.Lock()
	c := sc.activeStream
	sc.activeStream = nil
	sc.streamMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	sc.RequestImmediateFrame()
}

// SetActive starts or pauses background screen streaming so device battery/CPU/network are only
// consumed while the Screen Control viewport is visible.
func (sc *ScreenController) SetActive(on bool) {
	if sc.closed.Load() {
		return
	}
	was := sc.active.Swap(on)
	if on {
		if !was {
			sc.resetH264Retry.Store(true)
		}
		sc.loopOnce.Do(func() {
			go sc.captureLoop()
		})
		select {
		case sc.wakeCh <- struct{}{}:
		default:
		}
	} else if was {
		sc.interruptActiveStream()
		sc.h264Live.Store(false)
		sc.liveFPSBits.Store(0)
		sc.liveKBpsBits.Store(0)
	}
}

// IsActive reports whether live screen capture is currently running.
func (sc *ScreenController) IsActive() bool {
	return sc.active.Load() && !sc.closed.Load()
}

// CaptureMode returns the active frame acquisition pipeline (e.g. "h264-avcodec", "h264-mediafoundation", "framebuffer", "screencap-gzip", "screencap-raw").
func (sc *ScreenController) CaptureMode() string {
	if v, ok := sc.backendMode.Load().(string); ok && v != "" {
		return v
	}
	return "screencap-raw"
}

// Resolution returns the latest decoded Android screen frame dimensions.
func (sc *ScreenController) Resolution() (int, int) {
	sc.frameMu.Lock()
	defer sc.frameMu.Unlock()
	return sc.width, sc.height
}

// PhysicalResolution returns the detected physical/override Android display dimensions used for touch injection.
func (sc *ScreenController) PhysicalResolution() (int, int) {
	sc.frameMu.Lock()
	defer sc.frameMu.Unlock()
	if sc.physW > 0 && sc.physH > 0 {
		return sc.physW, sc.physH
	}
	return sc.width, sc.height
}

// FrameSeq returns the monotonically increasing decoded frame counter.
func (sc *ScreenController) FrameSeq() uint64 {
	return sc.frameSeq.Load()
}

// SnapshotRGBA returns an immutable snapshot of the latest decoded Android screen frame.
// The snapshot is lazily cloned once per frameSeq so concurrent callers reading Pix never race
// with the producer's zero-allocation decode scratch buffers.
func (sc *ScreenController) SnapshotRGBA() *image.RGBA {
	if !sc.active.Load() && !sc.closed.Load() {
		sc.SetActive(true)
	}
	sc.frameMu.Lock()
	defer sc.frameMu.Unlock()
	if sc.currentFrame == nil {
		return nil
	}
	seq := sc.frameSeq.Load()
	if sc.publishedSnap != nil && sc.publishedSeq == seq {
		return sc.publishedSnap
	}
	b := sc.currentFrame.Bounds()
	snap := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	if sc.currentFrame.Stride == snap.Stride && len(sc.currentFrame.Pix) >= len(snap.Pix) {
		copy(snap.Pix, sc.currentFrame.Pix[:len(snap.Pix)])
	} else {
		draw.Draw(snap, snap.Bounds(), sc.currentFrame, b.Min, draw.Src)
	}
	sc.publishedSnap = snap
	sc.publishedSeq = seq
	return snap
}

// RequestImmediateFrame wakes the fallback capture loop immediately when non-streaming capture is active.
func (sc *ScreenController) RequestImmediateFrame() {
	select {
	case sc.wakeCh <- struct{}{}:
	default:
	}
}

// CaptureSinglePNG grabs a lossless PNG screenshot from a fresh full-resolution capture or latest decoded frame.
func (sc *ScreenController) CaptureSinglePNG(ctx context.Context) ([]byte, error) {
	allowFB := sc.fbSupported.Load()
	if img, mode, _, err := sc.captureOneFrame(ctx, allowFB, nil); err == nil && img != nil {
		if allowFB && mode != "framebuffer" {
			sc.fbSupported.Store(false)
		}
		var buf bytes.Buffer
		if pErr := png.Encode(&buf, img); pErr != nil {
			return nil, pErr
		}
		sc.storeFrame(img)
		return buf.Bytes(), nil
	}
	img := sc.SnapshotRGBA()
	if img == nil {
		return nil, fmt.Errorf("adb: no screen frame available")
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (sc *ScreenController) storeFrame(img *image.RGBA) {
	if img == nil {
		return
	}
	b := img.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 {
		return
	}
	sc.frameMu.Lock()
	sc.currentFrame = img
	sc.width = b.Dx()
	sc.height = b.Dy()
	if sc.physW <= 0 || sc.physH <= 0 {
		sc.physW = b.Dx()
		sc.physH = b.Dy()
	}
	sc.frameSeq.Add(1)
	sc.frameMu.Unlock()
}

func (sc *ScreenController) queryPhysicalDisplaySize(ctx context.Context) (int, int) {
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, _, err := ExecShell(qCtx, sc.backend, "", "", "wm size")
	if err == nil && len(out) > 0 {
		if w, h := parseWMSizeOutput(string(out)); w > 0 && h > 0 {
			sc.frameMu.Lock()
			sc.physW = w
			sc.physH = h
			sc.frameMu.Unlock()
			return w, h
		}
	}
	sc.frameMu.Lock()
	pw, ph := sc.physW, sc.physH
	sc.frameMu.Unlock()
	return pw, ph
}

func parseWMSizeOutput(text string) (int, int) {
	var physW, physH, overW, overH int
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if idx := strings.IndexByte(line, ':'); idx >= 0 {
			val := strings.TrimSpace(line[idx+1:])
			w, h := parseWxH(val)
			if w > 0 && h > 0 {
				if strings.Contains(lower, "override") {
					overW, overH = w, h
				} else if strings.Contains(lower, "physical") || physW == 0 {
					physW, physH = w, h
				}
			}
		}
	}
	if overW > 0 && overH > 0 {
		return overW, overH
	}
	return physW, physH
}

func parseWxH(s string) (int, int) {
	fields := strings.Fields(s)
	if len(fields) > 0 {
		s = fields[0]
	}
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(s)), "x", 2)
	if len(parts) != 2 {
		return 0, 0
	}
	w, err1 := strconv.Atoi(parts[0])
	h, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || w <= 0 || h <= 0 || w > 8192 || h > 8192 {
		return 0, 0
	}
	return w, h
}

func alignMacroblock16(v int) int {
	a := (v / 16) * 16
	if a < 64 {
		a = 64
	}
	return a
}

func alignStride32(v int) int {
	a := (v / 32) * 32
	if a < 64 {
		a = alignMacroblock16(v)
	}
	return a
}

// computeStreamConfig calculates OEM-safe 32/16-aligned H.264 stream dimensions and target bitrate
// for the requested quality preset ("smooth" 720p, "hd" 1080p, "ultra" high-res, "std720", "default").
func computeStreamConfig(physW, physH int, quality string) (streamW, streamH, bitrate int) {
	switch quality {
	case "default":
		return 0, 0, 4_000_000
	case "std720":
		if physW > physH && physW > 0 {
			return 1280, 720, 2_500_000
		}
		return 720, 1280, 2_500_000
	}
	switch NormalizeScreenQuality(quality) {
	case ScreenQualitySmooth:
		bitrate = 2_500_000
		if physW > 0 && physH > 0 {
			streamW, streamH = scaleMaxLongEdgeAligned(physW, physH, 1280)
		}
	case ScreenQualityUltra:
		bitrate = 12_000_000
		if physW > 0 && physH > 0 {
			// Cap initial hardware AVC tier to 2400 long edge so 1.5K/2K phones (>2400px tall)
			// do not exceed hardware MediaCodec profile level ceilings before falling back.
			streamW, streamH = scaleMaxLongEdgeAligned(physW, physH, 2400)
		}
	default: // ScreenQualityHD
		bitrate = 6_000_000
		if physW > 0 && physH > 0 {
			streamW, streamH = scaleMaxLongEdgeAligned(physW, physH, 1920)
		}
	}
	return streamW, streamH, bitrate
}

func scaleMaxLongEdge16(w, h, maxLong int) (int, int) {
	longEdge := w
	if h > longEdge {
		longEdge = h
	}
	if longEdge <= maxLong {
		return alignMacroblock16(w), alignMacroblock16(h)
	}
	scale := float64(maxLong) / float64(longEdge)
	sw := alignMacroblock16(int(math.Round(float64(w) * scale)))
	sh := alignMacroblock16(int(math.Round(float64(h) * scale)))
	return sw, sh
}

func scaleMaxLongEdgeAligned(w, h, maxLong int) (int, int) {
	longEdge := w
	if h > longEdge {
		longEdge = h
	}
	if longEdge <= maxLong {
		return alignStride32(w), alignMacroblock16(h)
	}
	scale := float64(maxLong) / float64(longEdge)
	sw := alignStride32(int(math.Round(float64(w) * scale)))
	sh := alignMacroblock16(int(math.Round(float64(h) * scale)))
	return sw, sh
}

func (sc *ScreenController) sleepWithStop(d time.Duration) bool {
	if d <= 0 {
		return !sc.closed.Load()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-sc.stopCh:
		return false
	case <-t.C:
		return !sc.closed.Load()
	}
}

func (sc *ScreenController) captureLoop() {
	screenrecordSupported := true
	hostDecoderMissingLogged := false
	useFallbackFFmpeg := false
	var h264Backoff time.Duration
	var h264DisabledAt time.Time

	for {
		if sc.closed.Load() {
			return
		}
		if !sc.active.Load() {
			select {
			case <-sc.stopCh:
				return
			case <-sc.wakeCh:
			}
			continue
		}

		if sc.resetH264Retry.Swap(false) {
			screenrecordSupported = true
			useFallbackFFmpeg = false
			h264Backoff = 0
		} else if !screenrecordSupported && !hostDecoderMissingLogged && !h264DisabledAt.IsZero() && time.Since(h264DisabledAt) >= 15*time.Second {
			// Periodically re-probe H.264 if device previously failed transiently (e.g. lockscreen / display wake).
			screenrecordSupported = true
		}

		// 1. Primary Zero-Implant High-FPS Pipeline: built-in Android `exec:screenrecord --output-format=h264 -`
		if screenrecordSupported {
			var dec H264Decoder
			var decErr error
			if useFallbackFFmpeg {
				dec, decErr = NewFallbackFFmpegH264Decoder()
			} else {
				dec, decErr = NewNativeH264Decoder()
			}
			if decErr == nil && dec != nil {
				hostDecoderMissingLogged = false
				genBefore := sc.streamGen.Load()
				runStart := time.Now()
				frames, supported, sErr := sc.runH264ScreenrecordSession(dec)
				runElapsed := time.Since(runStart)
				decName := dec.Name()
				_ = dec.Close()
				sc.h264Live.Store(false)

				if sc.closed.Load() {
					return
				}
				if !sc.active.Load() {
					continue
				}
				if !supported {
					if !useFallbackFFmpeg && decName != "h264-ffmpeg" && decName != "h264-gstreamer" {
						if ffDec, ffErr := NewFallbackFFmpegH264Decoder(); ffErr == nil && ffDec != nil {
							subName := ffDec.Name()
							_ = ffDec.Close()
							useFallbackFFmpeg = true
							sc.appendLog(fmt.Sprintf("Native decoder %s produced 0 frames; retrying H.264 stream via %s", decName, subName))
							continue
						}
					}
					screenrecordSupported = false
					h264DisabledAt = time.Now()
					if sErr != nil {
						sc.appendLog(fmt.Sprintf("H.264 screenrecord fallback triggered (%v); switching to direct frame capture", sErr))
					} else {
						sc.appendLog("Device H.264 screenrecord unavailable; switching to direct frame capture")
					}
				} else if sc.streamGen.Load() != genBefore || runElapsed >= 165*time.Second {
					// Intentional live quality/rotation hot-switch or planned 175s rollover: zero-gap restart.
					h264Backoff = 0
					continue
				} else if frames > 0 {
					// Unexpected mid-stream exit (flaky Wi-Fi or killed process): apply bounded exponential backoff.
					if runElapsed >= 5*time.Second {
						h264Backoff = 50 * time.Millisecond
					} else if h264Backoff < 50*time.Millisecond {
						h264Backoff = 50 * time.Millisecond
					} else {
						h264Backoff *= 5
						if h264Backoff > time.Second {
							h264Backoff = time.Second
						}
					}
					if !sc.sleepWithStop(h264Backoff) {
						return
					}
					continue
				} else if sErr != nil {
					screenrecordSupported = false
					h264DisabledAt = time.Now()
					sc.appendLog(fmt.Sprintf("H.264 stream closed with error (%v); switching to direct frame capture", sErr))
				}
			} else {
				screenrecordSupported = false
				h264DisabledAt = time.Now()
				if !hostDecoderMissingLogged {
					hostDecoderMissingLogged = true
					sc.appendLog(fmt.Sprintf("Host H.264 decoder unavailable (%v); install ffmpeg or GStreamer plugins to enable 60-120 Hz video streaming", decErr))
				}
			}
		}

		// 2. Validated Zero-Alloc Fallback Pipeline (`framebuffer:`, adaptive `screencap-gzip`, or `exec:screencap`)
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		dstBuf := sc.fbRing[sc.fbIdx]
		allowFB := sc.fbSupported.Load()
		img, mode, wireBytes, err := sc.captureOneFrame(ctx, allowFB, dstBuf)
		cancel()

		if allowFB && mode != "framebuffer" {
			sc.fbSupported.Store(false)
		}
		if err == nil && img != nil {
			sc.fbRing[sc.fbIdx] = img
			sc.fbIdx ^= 1
			sc.backendMode.Store(mode)
			sc.frameMu.Lock()
			sc.physW = img.Bounds().Dx()
			sc.physH = img.Bounds().Dy()
			sc.frameMu.Unlock()
			sc.storeFrame(img)
			sc.recordWireStats(1, uint64(wireBytes))
		}

		fps := sc.TargetFPS()
		minInterval := time.Second / time.Duration(fps)
		if minInterval < 8*time.Millisecond {
			minInterval = 8 * time.Millisecond
		}
		wait := minInterval - time.Since(start)
		if err != nil {
			wait = 250 * time.Millisecond
		} else if wait < 2*time.Millisecond {
			wait = 2 * time.Millisecond
		}

		timer := time.NewTimer(wait)
		select {
		case <-sc.stopCh:
			timer.Stop()
			return
		case <-sc.wakeCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

type screenrecordTierSpec struct {
	tier          string
	omitTimeLimit bool
}

func buildScreenrecordCandidates(qual string, physW, physH int) []screenrecordTierSpec {
	var specs []screenrecordTierSpec
	seen := make(map[string]bool)
	add := func(t string, omitTL bool) {
		key := fmt.Sprintf("%s/%t", t, omitTL)
		if !seen[key] {
			seen[key] = true
			specs = append(specs, screenrecordTierSpec{tier: t, omitTimeLimit: omitTL})
		}
	}
	add(qual, false)
	if qual == ScreenQualityUltra {
		add(ScreenQualityHD, false)
		add(ScreenQualitySmooth, false)
	} else if qual == ScreenQualityHD {
		add(ScreenQualitySmooth, false)
	}
	if physW > 0 && physH > 0 {
		add("std720", false)
		add("default", false)
	}
	return specs
}

func (sc *ScreenController) runH264ScreenrecordSession(dec H264Decoder) (decodedFrames uint64, supported bool, err error) {
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	physW, physH := sc.queryPhysicalDisplaySize(probeCtx)
	probeCancel()
	qual := sc.Quality()

	candidates := buildScreenrecordCandidates(qual, physW, physH)
	var lastDiag string

	for tierIdx := 0; tierIdx < len(candidates); tierIdx++ {
		spec := candidates[tierIdx]
		if sc.closed.Load() || !sc.active.Load() {
			return decodedFrames, true, nil
		}
		genAtOpen := sc.streamGen.Load()
		ctx, cancel := context.WithCancel(context.Background())
		sw, sh, bitrate := computeStreamConfig(physW, physH, spec.tier)
		var cmdBuilder strings.Builder
		cmdBuilder.WriteString("exec:screenrecord --output-format=h264")
		if sw > 0 && sh > 0 {
			fmt.Fprintf(&cmdBuilder, " --size %dx%d", sw, sh)
		}
		fmt.Fprintf(&cmdBuilder, " --bit-rate %d", bitrate)
		if !spec.omitTimeLimit {
			cmdBuilder.WriteString(" --time-limit 180")
		}
		cmdBuilder.WriteString(" -")
		svc := cmdBuilder.String()

		openCtx, openCancel := context.WithTimeout(ctx, 5*time.Second)
		st, oErr := sc.backend.OpenService(openCtx, svc)
		openCancel()
		if oErr != nil {
			cancel()
			return 0, false, oErr
		}
		sc.setActiveStream(st)

		// Roll over cleanly at 175s before Android's built-in 180s screenrecord limit expires.
		rolloverTimer := time.AfterFunc(175*time.Second, func() {
			_ = st.Close()
		})

		auReader := NewH264AccessUnitReader(st)
		var gotH264Frame atomic.Bool
		var watchdogTripped atomic.Bool

		staticSeedDone := make(chan struct{})
		go func() {
			defer close(staticSeedDone)
			seedTimer := time.NewTimer(350 * time.Millisecond)
			defer seedTimer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-sc.stopCh:
				return
			case <-seedTimer.C:
			}
			captureSeed := func() {
				if gotH264Frame.Load() || !sc.active.Load() || sc.closed.Load() {
					return
				}
				allowFB := sc.fbSupported.Load()
				sCtx, sCancel := context.WithTimeout(ctx, 6*time.Second)
				img, mode, wBytes, fErr := sc.captureOneFrame(sCtx, allowFB, nil)
				sCancel()
				if allowFB && mode != "framebuffer" && fErr == nil {
					sc.fbSupported.Store(false)
				}
				if fErr == nil && img != nil && !gotH264Frame.Load() {
					sc.frameMu.Lock()
					if sc.physW <= 0 || sc.physH <= 0 {
						sc.physW = img.Bounds().Dx()
						sc.physH = img.Bounds().Dy()
					}
					sc.frameMu.Unlock()
					sc.storeFrame(img)
					sc.recordWireStats(1, uint64(wBytes))
				}
			}
			if auReader.TotalRXBytes() == 0 && !auReader.IsEOF() {
				captureSeed()
			}

			started := time.Now()
			checked2500ms := false
			lastHandledInput := sc.lastInputNano.Load()
			deadInputs := 0
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-sc.stopCh:
					return
				case <-ticker.C:
				}
				if gotH264Frame.Load() || !sc.active.Load() || sc.closed.Load() {
					return
				}
				if !checked2500ms && time.Since(started) >= 2500*time.Millisecond {
					checked2500ms = true
					rx := auReader.TotalRXBytes()
					if rx >= 512 && !gotH264Frame.Load() {
						watchdogTripped.Store(true)
						_ = st.Close()
						return
					}
				}
				curInput := sc.lastInputNano.Load()
				if curInput > lastHandledInput && time.Since(time.Unix(0, curInput)) >= 450*time.Millisecond {
					lastHandledInput = curInput
					if !gotH264Frame.Load() {
						deadInputs++
						captureSeed()
						if deadInputs >= 2 && !gotH264Frame.Load() {
							watchdogTripped.Store(true)
							_ = st.Close()
							return
						}
					}
				}
			}
		}()

		var lastRX uint64
		var lastPublish time.Time
		var initDecodeErrs int
		var lastDecodeErr error
		var decoderRejectedProfile bool

		for !sc.closed.Load() && sc.active.Load() {
			au, rErr := auReader.NextAccessUnit()
			curRX := auReader.TotalRXBytes()
			var deltaBytes uint64
			if curRX >= lastRX {
				deltaBytes = curRX - lastRX
				lastRX = curRX
			}
			if len(au) > 0 {
				dstBuf := sc.h264Ring[sc.h264Idx]
				img, dErr := dec.DecodeAccessUnit(au, dstBuf)
				if dErr != nil && decodedFrames == 0 {
					lastDecodeErr = dErr
					initDecodeErrs++
					if initDecodeErrs >= 2 {
						decoderRejectedProfile = true
						break
					}
				}
				if dErr == nil && img != nil {
					if !gotH264Frame.Swap(true) {
						sc.h264Live.Store(true)
						sc.backendMode.Store(dec.Name())
						sc.appendLog(fmt.Sprintf("Streaming zero-implant H.264 video (%dx%d via %s)", img.Bounds().Dx(), img.Bounds().Dy(), dec.Name()))
					}
					decodedFrames++
					fpsCap := sc.TargetFPS()
					now := time.Now()
					publish := true
					if fpsCap < 120 && !lastPublish.IsZero() {
						minGap := (time.Second / time.Duration(fpsCap)) * 85 / 100
						if now.Sub(lastPublish) < minGap {
							publish = false
						}
					}
					if publish {
						sc.h264Ring[sc.h264Idx] = img
						sc.h264Idx ^= 1
						sc.storeFrame(img)
						lastPublish = now
						sc.recordWireStats(1, deltaBytes)
					} else {
						sc.recordWireStats(0, deltaBytes)
					}
				}
			}
			if rErr != nil {
				break
			}
		}

		rolloverTimer.Stop()
		sc.setActiveStream(nil)
		_ = st.Close()
		_ = auReader.Close()
		cancel()
		select {
		case <-staticSeedDone:
		case <-sc.stopCh:
		case <-time.After(120 * time.Millisecond):
		}

		if decodedFrames > 0 || sc.streamGen.Load() != genAtOpen {
			return decodedFrames, true, nil
		}
		if diag := auReader.DiagnosticText(); diag != "" && diag != lastDiag {
			lastDiag = diag
			sc.appendLog(fmt.Sprintf("Device screenrecord (%dx%d): %s", sw, sh, diag))
			lowerDiag := strings.ToLower(diag)
			if !spec.omitTimeLimit && (strings.Contains(lowerDiag, "time-limit") || strings.Contains(lowerDiag, "180") || strings.Contains(lowerDiag, "maximum")) {
				candidates = append(candidates, screenrecordTierSpec{tier: spec.tier, omitTimeLimit: true})
			}
		}
		if decoderRejectedProfile {
			if lastDecodeErr != nil {
				return 0, false, fmt.Errorf("decoder %s rejected device H.264 stream: %w", dec.Name(), lastDecodeErr)
			}
			return 0, false, fmt.Errorf("decoder %s rejected device H.264 profile", dec.Name())
		}
		if !watchdogTripped.Load() && auReader.TotalRXBytes() == 0 && lastDiag == "" && tierIdx == 0 && sw == 0 {
			return 0, false, fmt.Errorf("adb: screenrecord emitted 0 bytes")
		}
	}
	if lastDiag != "" {
		return 0, false, fmt.Errorf("screenrecord rejected all tiers (%s)", lastDiag)
	}
	return 0, false, fmt.Errorf("adb: screenrecord H.264 stream unavailable on device")
}

func (sc *ScreenController) captureOneFrame(ctx context.Context, allowFB bool, dst *image.RGBA) (*image.RGBA, string, int, error) {
	if allowFB {
		if img, nBytes, err := captureFramebufferService(ctx, sc.backend, dst); err == nil && img != nil {
			return img, "framebuffer", nBytes, nil
		}
	}
	if sc.preferGzipCap.Load() && sc.gzipSupported.Load() {
		if img, nBytes, err := captureGzipScreencap(ctx, sc.backend, dst); err == nil && img != nil {
			return img, "screencap-gzip", nBytes, nil
		}
		sc.gzipSupported.Store(false)
		sc.preferGzipCap.Store(false)
	}
	rawStart := time.Now()
	if img, nBytes, err := captureRawScreencap(ctx, sc.backend, false, dst); err == nil && img != nil {
		rawDur := time.Since(rawStart)
		// On high-resolution displays (>= 4 MiB raw RGBA, e.g. 1080p/1.5K/2K) over bandwidth-limited USB 2.0 or Wi-Fi
		// where uncompressed transfer takes >= 180ms (< 5.5 FPS), automatically switch to on-device `screencap | gzip -1`
		// which shrinks wire traffic by ~85-92% (~12.8 MB -> ~1.1 MB) with zero device implants.
		if nBytes >= 4*1024*1024 && rawDur >= 180*time.Millisecond && sc.gzipSupported.Load() && !sc.preferGzipCap.Load() {
			sc.preferGzipCap.Store(true)
		}
		return img, "screencap-raw", nBytes, nil
	}
	img, nBytes, err := captureRawScreencap(ctx, sc.backend, true, dst)
	if err != nil {
		return nil, "", 0, err
	}
	return img, "screencap-png", nBytes, nil
}

// captureGzipScreencap runs stock Android `screencap | gzip -1` in a single exec channel and streams
// the decompressed raw header + 8-bit RGBA pixels directly into pre-allocated dst.Pix using pooled
// SIMD-accelerated `klauspost/compress/gzip` inflate.
func captureGzipScreencap(ctx context.Context, backend TransportBackend, dst *image.RGBA) (*image.RGBA, int, error) {
	st, err := backend.OpenService(ctx, "exec:sh -c 'screencap | gzip -1'")
	if err != nil {
		return nil, 0, err
	}
	defer st.Close()

	cr := &countReader{r: st}
	var gz *kgzip.Reader
	if pooled := gzipReaderPool.Get(); pooled != nil {
		gz = pooled.(*kgzip.Reader)
		if err = gz.Reset(cr); err != nil {
			gzipReaderPool.Put(gz)
			return nil, cr.n, err
		}
	} else {
		gz, err = kgzip.NewReader(cr)
		if err != nil {
			return nil, cr.n, err
		}
	}
	defer func() {
		_ = gz.Close()
		gzipReaderPool.Put(gz)
	}()

	img, _, err := readRawScreencapStream(gz, dst)
	if err != nil {
		return nil, cr.n, err
	}
	return img, cr.n, nil
}

// captureFramebufferService reads a frame from adbd's native "framebuffer:" service into dst with minimal allocations.
func captureFramebufferService(ctx context.Context, backend TransportBackend, dst *image.RGBA) (*image.RGBA, int, error) {
	st, err := backend.OpenService(ctx, "framebuffer:")
	if err != nil {
		return nil, 0, err
	}
	defer st.Close()

	var verBuf [4]byte
	if _, err := io.ReadFull(st, verBuf[:]); err != nil {
		return nil, 0, err
	}
	ver := binary.LittleEndian.Uint32(verBuf[:])

	var bpp, size, width, height uint32
	var rOff, rLen, bOff, bLen, gOff, gLen, aOff, aLen uint32
	hdrBytes := 4

	switch ver {
	case 1:
		var hdr [48]byte
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return nil, 0, err
		}
		hdrBytes += 48
		bpp = binary.LittleEndian.Uint32(hdr[0:4])
		size = binary.LittleEndian.Uint32(hdr[4:8])
		width = binary.LittleEndian.Uint32(hdr[8:12])
		height = binary.LittleEndian.Uint32(hdr[12:16])
		rOff = binary.LittleEndian.Uint32(hdr[16:20])
		rLen = binary.LittleEndian.Uint32(hdr[20:24])
		bOff = binary.LittleEndian.Uint32(hdr[24:28])
		bLen = binary.LittleEndian.Uint32(hdr[28:32])
		gOff = binary.LittleEndian.Uint32(hdr[32:36])
		gLen = binary.LittleEndian.Uint32(hdr[36:40])
		aOff = binary.LittleEndian.Uint32(hdr[40:44])
		aLen = binary.LittleEndian.Uint32(hdr[44:48])
	case 2:
		var hdr [52]byte
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return nil, 0, err
		}
		hdrBytes += 52
		bpp = binary.LittleEndian.Uint32(hdr[0:4])
		size = binary.LittleEndian.Uint32(hdr[8:12])
		width = binary.LittleEndian.Uint32(hdr[12:16])
		height = binary.LittleEndian.Uint32(hdr[16:20])
		rOff = binary.LittleEndian.Uint32(hdr[20:24])
		rLen = binary.LittleEndian.Uint32(hdr[24:28])
		bOff = binary.LittleEndian.Uint32(hdr[28:32])
		bLen = binary.LittleEndian.Uint32(hdr[32:36])
		gOff = binary.LittleEndian.Uint32(hdr[36:40])
		gLen = binary.LittleEndian.Uint32(hdr[40:44])
		aOff = binary.LittleEndian.Uint32(hdr[44:48])
		aLen = binary.LittleEndian.Uint32(hdr[48:52])
	default:
		return nil, 0, fmt.Errorf("adb: unsupported framebuffer version %d", ver)
	}

	if width == 0 || height == 0 || width > 8192 || height > 8192 || size == 0 || size > 64*1024*1024 {
		return nil, 0, fmt.Errorf("adb: invalid framebuffer geometry %dx%d (%d bytes)", width, height, size)
	}
	_, _ = st.Write([]byte{0})

	nPixels := int(width) * int(height)
	img := ensureRGBABuffer(dst, int(width), int(height))

	if bpp == 32 && gOff == 8 && int(size) == len(img.Pix) {
		if rOff == 0 && bOff == 16 {
			if _, err := io.ReadFull(st, img.Pix); err != nil {
				return nil, 0, err
			}
			if aLen == 0 {
				simdimg.ForceOpaqueRGBA(img.Pix, nPixels)
			}
			return img, hdrBytes + int(size), nil
		}
		if rOff == 16 && bOff == 0 && (aLen == 0 || aOff == 24) {
			if _, err := io.ReadFull(st, img.Pix); err != nil {
				return nil, 0, err
			}
			if aLen == 0 {
				simdimg.ConvertBGRAToRGBAOpaque(img.Pix, img.Pix, nPixels)
			} else {
				simdimg.ConvertBGRAToRGBAStraight(img.Pix, img.Pix, nPixels)
			}
			return img, hdrBytes + int(size), nil
		}
	}

	raw := make([]byte, size)
	if _, err := io.ReadFull(st, raw); err != nil {
		return nil, 0, err
	}

	switch bpp {
	case 32:
		rByte, gByte, bByte, aByte := int(rOff/8), int(gOff/8), int(bOff/8), int(aOff/8)
		if rByte > 3 || gByte > 3 || bByte > 3 || aByte > 3 {
			return nil, 0, fmt.Errorf("adb: invalid framebuffer channel offsets")
		}
		for i, d := 0, 0; i+3 < len(raw) && d+3 < len(img.Pix); i, d = i+4, d+4 {
			img.Pix[d] = raw[i+rByte]
			img.Pix[d+1] = raw[i+gByte]
			img.Pix[d+2] = raw[i+bByte]
			if aLen > 0 {
				img.Pix[d+3] = raw[i+aByte]
			} else {
				img.Pix[d+3] = 0xff
			}
		}
		return img, hdrBytes + int(size), nil

	case 16:
		_ = rLen
		_ = gLen
		_ = bLen
		for i, d := 0, 0; i+1 < len(raw) && d+3 < len(img.Pix); i, d = i+2, d+4 {
			px := binary.LittleEndian.Uint16(raw[i : i+2])
			img.Pix[d] = uint8(((px >> 11) & 0x1f) * 255 / 31)
			img.Pix[d+1] = uint8(((px >> 5) & 0x3f) * 255 / 63)
			img.Pix[d+2] = uint8((px & 0x1f) * 255 / 31)
			img.Pix[d+3] = 0xff
		}
		return img, hdrBytes + int(size), nil
	}
	return nil, 0, fmt.Errorf("adb: unsupported framebuffer bpp %d", bpp)
}

func readRawScreencapStream(r io.Reader, dst *image.RGBA) (*image.RGBA, int, error) {
	var hdr12 [12]byte
	if _, err := io.ReadFull(r, hdr12[:]); err != nil {
		return nil, 0, err
	}
	if !bytes.HasPrefix(hdr12[:], []byte{0x89, 'P', 'N', 'G'}) {
		w := int(binary.LittleEndian.Uint32(hdr12[0:4]))
		h := int(binary.LittleEndian.Uint32(hdr12[4:8]))
		format := binary.LittleEndian.Uint32(hdr12[8:12])
		// Accept only 8-bit 4-channel formats: 1 (RGBA_8888), 2 (RGBX_8888), 5 (BGRA_8888).
		if w <= 0 || h <= 0 || w > 8192 || h > 8192 || (format != 1 && format != 2 && format != 5) {
			return nil, 0, fmt.Errorf("adb: unsupported raw screencap header %dx%d (fmt=%d)", w, h, format)
		}
		img := ensureRGBABuffer(dst, w, h)
		nPixels := w * h
		need := nPixels * 4

		// Pre-stage bytes 12..15 separately so Android 8+ 16-byte headers (which append a 4-byte dataspace field)
		// land pixel 0 directly at img.Pix[0] with ZERO full-frame 12.8 MB memmove!
		var extra4 [4]byte
		if _, err := io.ReadFull(r, extra4[:]); err != nil {
			return nil, 0, err
		}
		if need > 4 {
			if _, err := io.ReadFull(r, img.Pix[:need-4]); err != nil {
				return nil, 0, err
			}
		}
		var tail4 [4]byte
		nTail, _ := io.ReadFull(r, tail4[:])
		if nTail == 4 {
			// Common path (Android 8..16, 16-byte header): extra4 was dataspace; img.Pix[0:need-4] is already aligned!
			copy(img.Pix[need-4:need], tail4[:])
		} else {
			// Legacy path (Android 5..7, 12-byte header): extra4 was pixel 0.
			if need > 4 {
				copy(img.Pix[4:need], img.Pix[:need-4])
			}
			copy(img.Pix[:4], extra4[:])
		}

		if format == 5 {
			simdimg.ConvertBGRAToRGBAOpaque(img.Pix[:need], img.Pix[:need], nPixels)
		} else if format == 2 {
			simdimg.ForceOpaqueRGBA(img.Pix[:need], nPixels)
		}
		return img, 12 + need + nTail, nil
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, err
	}
	full := append(hdr12[:], rest...)
	img, dErr := decodePNGIntoRGBA(full, dst)
	return img, len(full), dErr
}

// captureRawScreencap streams raw 8-bit RGBA/RGBX/BGRA or PNG exec:screencap directly into pre-allocated dst.Pix.
// Non-8-bit wide-gamut pixel formats (such as RGBA_FP16=22 or RGBA_1010102=43 on modern OLED flagships) are
// explicitly rejected on the raw path so captureOneFrame automatically falls back to color-managed `screencap -p`.
func captureRawScreencap(ctx context.Context, backend TransportBackend, usePNG bool, dst *image.RGBA) (*image.RGBA, int, error) {
	svc := "exec:screencap"
	if usePNG {
		svc = "exec:screencap -p"
	}
	st, err := backend.OpenService(ctx, svc)
	if err != nil {
		return nil, 0, err
	}
	defer st.Close()

	if !usePNG {
		return readRawScreencapStream(st, dst)
	}

	data, err := io.ReadAll(st)
	if err != nil {
		return nil, 0, err
	}
	if len(data) < 16 {
		return nil, 0, fmt.Errorf("adb: empty screencap -p output")
	}
	img, dErr := decodePNGIntoRGBA(data, dst)
	return img, len(data), dErr
}

func decodePNGIntoRGBA(data []byte, dst *image.RGBA) (*image.RGBA, error) {
	idx := bytes.Index(data, []byte{0x89, 'P', 'N', 'G'})
	if idx < 0 {
		return nil, fmt.Errorf("adb: invalid PNG signature")
	}
	decoded, err := png.Decode(bytes.NewReader(data[idx:]))
	if err != nil {
		return nil, err
	}
	b := decoded.Bounds()
	out := ensureRGBABuffer(dst, b.Dx(), b.Dy())
	draw.Draw(out, out.Bounds(), decoded, b.Min, draw.Src)
	return out, nil
}

// --- Low-Latency Zero-Implant Touch, Wheel, Keyboard & Hardware Navigation Pipeline ---

func (sc *ScreenController) mapToPhysicalCoords(x, y int) (int, int) {
	sc.frameMu.Lock()
	fw, fh := sc.width, sc.height
	pw, ph := sc.physW, sc.physH
	sc.frameMu.Unlock()

	if fw > 0 && fh > 0 {
		if x < 0 {
			x = 0
		} else if x >= fw {
			x = fw - 1
		}
		if y < 0 {
			y = 0
		} else if y >= fh {
			y = fh - 1
		}
	}
	if pw <= 0 || ph <= 0 || fw <= 0 || fh <= 0 {
		return x, y
	}
	if (fw > fh) != (pw > ph) {
		pw, ph = ph, pw
	}
	if pw == fw && ph == fh {
		return x, y
	}
	px := int(math.Round(float64(x) * float64(pw-1) / float64(maxInt(fw-1, 1))))
	py := int(math.Round(float64(y) * float64(ph-1) / float64(maxInt(fh-1, 1))))
	if px < 0 {
		px = 0
	} else if px >= pw {
		px = pw - 1
	}
	if py < 0 {
		py = 0
	} else if py >= ph {
		py = ph - 1
	}
	return px, py
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (sc *ScreenController) scheduleWakeTimer(d time.Duration) {
	if sc.closed.Load() {
		return
	}
	sc.timerMu.Lock()
	defer sc.timerMu.Unlock()
	if sc.closed.Load() {
		return
	}
	if sc.wakeTimer != nil {
		sc.wakeTimer.Stop()
	}
	sc.wakeTimer = time.AfterFunc(d, func() {
		if !sc.closed.Load() {
			sc.RequestImmediateFrame()
		}
	})
}

func (sc *ScreenController) scheduleRotateRestart(d time.Duration) {
	if sc.closed.Load() {
		return
	}
	sc.timerMu.Lock()
	defer sc.timerMu.Unlock()
	if sc.closed.Load() {
		return
	}
	if sc.rotateTimer != nil {
		sc.rotateTimer.Stop()
	}
	sc.rotateTimer = time.AfterFunc(d, func() {
		if !sc.closed.Load() && sc.active.Load() {
			sc.interruptActiveStream()
		}
	})
}

func (sc *ScreenController) stopTimers() {
	sc.timerMu.Lock()
	if sc.wakeTimer != nil {
		sc.wakeTimer.Stop()
		sc.wakeTimer = nil
	}
	if sc.rotateTimer != nil {
		sc.rotateTimer.Stop()
		sc.rotateTimer = nil
	}
	sc.timerMu.Unlock()
}

func (sc *ScreenController) enqueueInputKind(cmd string, kind inputActionKind) {
	if sc.closed.Load() || strings.TrimSpace(cmd) == "" {
		return
	}
	sc.lastInputNano.Store(time.Now().UnixNano())
	act := inputAction{cmd: cmd, kind: kind}
	select {
	case sc.inputCh <- act:
	default:
		// Never evict discrete DOWN/UP/key events when wheel or move bursts fill the channel.
		if kind == inputActionTouchMove || kind == inputActionWheel {
			return
		}
		select {
		case sc.inputCh <- act:
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func (sc *ScreenController) enqueueInput(cmd string, isWheel bool) {
	if isWheel {
		sc.enqueueInputKind(cmd, inputActionWheel)
		return
	}
	sc.enqueueInputKind(cmd, inputActionNormal)
}

func (sc *ScreenController) inputLoop() {
	defer close(sc.inputDone)
	for {
		select {
		case <-sc.stopCh:
			for {
				select {
				case rem := <-sc.inputCh:
					sc.execInputCmdFast(rem.cmd)
				default:
					sc.closeInputShell()
					return
				}
			}
		case act := <-sc.inputCh:
			if act.kind == inputActionWheel || act.kind == inputActionTouchMove {
				coalesceKind := act.kind
				for {
					select {
					case next := <-sc.inputCh:
						if next.kind == coalesceKind {
							act = next
							continue
						}
						sc.execInputCmdFast(act.cmd)
						act = next
						if act.kind == inputActionWheel || act.kind == inputActionTouchMove {
							coalesceKind = act.kind
							continue
						}
						goto dispatchNow
					default:
						goto dispatchNow
					}
				}
			}
		dispatchNow:
			sc.execInputCmdFast(act.cmd)
			if !sc.h264Live.Load() {
				sc.scheduleWakeTimer(30 * time.Millisecond)
			}
		}
	}
}

func (sc *ScreenController) resolveInputBinaryLocked() (string, bool) {
	if !sc.inputProbed {
		sc.inputProbed = true
		pCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		out, code, err := ExecShell(pCtx, sc.backend, "", "", "cmd input help 2>&1")
		cancel()
		if err == nil && code == 0 {
			lower := strings.ToLower(string(out))
			if strings.Contains(lower, "tap") && strings.Contains(lower, "swipe") {
				sc.inputCmdBin = "cmd input"
				if strings.Contains(lower, "motionevent") {
					sc.inputMotionEvent = true
				}
			}
		}
	}
	return sc.inputCmdBin, sc.inputMotionEvent
}

func (sc *ScreenController) supportsMotionEvent() bool {
	sc.inputShellMu.Lock()
	_, ok := sc.resolveInputBinaryLocked()
	sc.inputShellMu.Unlock()
	return ok
}

func (sc *ScreenController) formatInputSubcmd(sub string) string {
	sc.inputShellMu.Lock()
	bin, _ := sc.resolveInputBinaryLocked()
	sc.inputShellMu.Unlock()
	return bin + " " + sub
}

func (sc *ScreenController) execInputCmdFast(cmd string) {
	if strings.HasPrefix(cmd, "@INPUT ") {
		cmd = sc.formatInputSubcmd(strings.TrimPrefix(cmd, "@INPUT "))
	}

	sc.inputShellMu.Lock()
	sh := sc.inputShell
	if sh == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if opened, err := sc.backend.OpenService(ctx, "shell:"); err == nil {
			sh = opened
			sc.inputShell = sh
			go func(r io.Reader) { _, _ = io.Copy(io.Discard, r) }(opened)
		}
		cancel()
	}
	sc.inputShellMu.Unlock()

	if sh != nil {
		if _, err := io.WriteString(sh, cmd+"\n"); err == nil {
			return
		}
		sc.closeInputShell()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	_, _, _ = ExecShell(ctx, sc.backend, "", "", cmd)
	cancel()
}

func (sc *ScreenController) closeInputShell() {
	sc.inputShellMu.Lock()
	sh := sc.inputShell
	sc.inputShell = nil
	sc.inputShellMu.Unlock()
	if sh != nil {
		_ = sh.Close()
	}
}

// SendPointer translates mouse pointer press/drag/release/wheel events into physical Android touchscreen gestures.
// On Android 11+ (`cmd input touchscreen motionevent`), touch DOWN, live coalesced MOVE, and UP events stream
// in real time so dragging and scrolling respond immediately while the mouse button is still held down.
func (sc *ScreenController) SendPointer(x, y int, buttonMask uint8) error {
	px, py := sc.mapToPhysicalCoords(x, y)
	pw, ph := sc.PhysicalResolution()
	if fw, fh := sc.Resolution(); fw > 0 && fh > 0 && pw > 0 && ph > 0 && (fw > fh) != (pw > ph) {
		pw, ph = ph, pw
	}

	if buttonMask&ptrBtnRight != 0 {
		sc.enqueueInput("@INPUT keyevent 4", false)
		return nil
	}
	if buttonMask&ptrBtnMiddle != 0 {
		sc.enqueueInput("@INPUT keyevent 3", false)
		return nil
	}

	if buttonMask&ptrBtnWheelUp != 0 {
		delta := ph / 5
		if delta < 160 {
			delta = 160
		}
		y2 := py + delta
		if ph > 0 && y2 >= ph {
			y2 = ph - 1
		}
		sc.enqueueInput(fmt.Sprintf("@INPUT touchscreen swipe %d %d %d %d 75", px, py, px, y2), true)
		return nil
	}
	if buttonMask&ptrBtnWheelDown != 0 {
		delta := ph / 5
		if delta < 160 {
			delta = 160
		}
		y2 := py - delta
		if y2 < 0 {
			y2 = 0
		}
		sc.enqueueInput(fmt.Sprintf("@INPUT touchscreen swipe %d %d %d %d 75", px, py, px, y2), true)
		return nil
	}

	leftNow := (buttonMask & ptrBtnLeft) != 0
	canMotion := sc.supportsMotionEvent()

	sc.ptrMu.Lock()
	wasDown := sc.leftDown
	if leftNow && !wasDown {
		sc.leftDown = true
		sc.liveMotionDown = canMotion
		sc.downX = px
		sc.downY = py
		sc.lastX = px
		sc.lastY = py
		now := time.Now()
		sc.downAt = now
		sc.lastMoveAt = now
		sc.ptrMu.Unlock()
		if canMotion {
			sc.enqueueInputKind(fmt.Sprintf("@INPUT touchscreen motionevent DOWN %d %d", px, py), inputActionNormal)
		}
		return nil
	}
	if leftNow && wasDown {
		prevX, prevY := sc.lastX, sc.lastY
		liveMotion := sc.liveMotionDown
		elapsedMove := time.Since(sc.lastMoveAt)
		distStep := math.Hypot(float64(px-prevX), float64(py-prevY))
		shouldEmitMove := liveMotion && distStep >= 2 && (elapsedMove >= 8*time.Millisecond || distStep >= 14)
		if shouldEmitMove {
			sc.lastX = px
			sc.lastY = py
			sc.lastMoveAt = time.Now()
		} else if !liveMotion {
			sc.lastX = px
			sc.lastY = py
		}
		sc.ptrMu.Unlock()
		if shouldEmitMove {
			sc.enqueueInputKind(fmt.Sprintf("@INPUT touchscreen motionevent MOVE %d %d", px, py), inputActionTouchMove)
		}
		return nil
	}
	if !leftNow && wasDown {
		x0, y0 := sc.downX, sc.downY
		prevX, prevY := sc.lastX, sc.lastY
		liveMotion := sc.liveMotionDown
		durMs := int(time.Since(sc.downAt).Milliseconds())
		sc.leftDown = false
		sc.liveMotionDown = false
		sc.ptrMu.Unlock()

		if liveMotion {
			if px != prevX || py != prevY {
				sc.enqueueInputKind(fmt.Sprintf("@INPUT touchscreen motionevent MOVE %d %d", px, py), inputActionTouchMove)
			}
			sc.enqueueInputKind(fmt.Sprintf("@INPUT touchscreen motionevent UP %d %d", px, py), inputActionNormal)
			return nil
		}

		dist := math.Hypot(float64(px-x0), float64(py-y0))
		if dist < 12 {
			if durMs >= 450 {
				if durMs > 2000 {
					durMs = 2000
				}
				sc.enqueueInput(fmt.Sprintf("@INPUT touchscreen swipe %d %d %d %d %d", x0, y0, x0, y0, durMs), false)
			} else {
				sc.enqueueInput(fmt.Sprintf("@INPUT tap %d %d", px, py), false)
			}
		} else {
			if durMs < 45 {
				durMs = 45
			} else if durMs > 900 {
				durMs = 900
			}
			sc.enqueueInput(fmt.Sprintf("@INPUT touchscreen swipe %d %d %d %d %d", x0, y0, px, py, durMs), false)
		}
		return nil
	}
	sc.ptrMu.Unlock()
	return nil
}

// SendKey forwards keyboard key-down events as Android KEYCODE_* or text input.
func (sc *ScreenController) SendKey(keysym uint32, _ uint16, down bool) error {
	if !down {
		return nil
	}
	if kc, ok := keysymToAndroidKeycode(keysym); ok {
		sc.enqueueInput(fmt.Sprintf("@INPUT keyevent %d", kc), false)
		return nil
	}
	if keysym >= 0x20 && keysym <= 0x7e {
		ch := string(rune(keysym))
		if ch == " " {
			sc.enqueueInput("@INPUT keyevent 62", false)
		} else {
			sc.enqueueInput("@INPUT text "+ShellQuote(ch), false)
		}
	}
	return nil
}

// SendClipboard sets the remote Android device clipboard and optionally types ASCII/escaped text.
func (sc *ScreenController) SendClipboard(text string) error {
	if text == "" {
		return nil
	}
	escapedForInput := strings.ReplaceAll(text, " ", "%s")
	cmd := fmt.Sprintf("cmd clipboard set-text %s 2>/dev/null || input text %s", ShellQuote(text), ShellQuote(escapedForInput))
	sc.enqueueInput(cmd, false)
	sc.appendLog(fmt.Sprintf("Pushed %d chars to device clipboard/input", len([]rune(text))))
	return nil
}

// SendNavAction triggers Android hardware navigation and display actions ("back", "home", "recents",
// "power", "wake", "vol_up", "vol_down", "rotate", "notifications", or validated integer "keycode:<N>").
func (sc *ScreenController) SendNavAction(action string) error {
	trimmed := strings.TrimSpace(action)
	lower := strings.ToLower(trimmed)
	switch lower {
	case "back", "esc":
		sc.enqueueInput("@INPUT keyevent 4", false)
	case "home":
		sc.enqueueInput("@INPUT keyevent 3", false)
	case "recents", "app_switch":
		sc.enqueueInput("@INPUT keyevent 187", false)
	case "power":
		sc.enqueueInput("@INPUT keyevent 26", false)
	case "wake":
		sc.enqueueInput("@INPUT keyevent 224", false)
	case "sleep":
		sc.enqueueInput("@INPUT keyevent 223", false)
	case "vol_up", "volume_up":
		sc.enqueueInput("@INPUT keyevent 24", false)
	case "vol_down", "volume_down":
		sc.enqueueInput("@INPUT keyevent 25", false)
	case "notifications":
		sc.enqueueInput("cmd statusbar expand-notifications", false)
	case "rotate":
		nextRot := (sc.rotationStep.Add(1)) % 4
		sc.enqueueInput(fmt.Sprintf("settings put system accelerometer_rotation 0; settings put system user_rotation %d", nextRot), false)
		sc.appendLog(fmt.Sprintf("Rotated screen orientation to step %d", nextRot))
		sc.scheduleRotateRestart(120 * time.Millisecond)
	default:
		if strings.HasPrefix(lower, "keycode:") {
			rawCode := strings.TrimSpace(trimmed[len("keycode:"):])
			kc, err := strconv.Atoi(rawCode)
			if err != nil || kc < 0 || kc > 10000 {
				return fmt.Errorf("adb: invalid Android keycode %q", rawCode)
			}
			sc.enqueueInput(fmt.Sprintf("@INPUT keyevent %d", kc), false)
			return nil
		}
		return fmt.Errorf("adb: unsupported navigation action %q", trimmed)
	}
	return nil
}

func (sc *ScreenController) Close() error {
	if sc.closed.Swap(true) {
		return nil
	}
	sc.stopTimers()
	close(sc.stopCh)
	sc.interruptActiveStream()
	if sc.inputDone != nil {
		select {
		case <-sc.inputDone:
		case <-time.After(120 * time.Millisecond):
		}
	}
	sc.closeInputShell()
	return nil
}

func keysymToAndroidKeycode(ks uint32) (int, bool) {
	switch ks {
	case ksReturn:
		return 66, true // KEYCODE_ENTER
	case ksBackSpace:
		return 67, true // KEYCODE_DEL
	case ksDelete:
		return 112, true // KEYCODE_FORWARD_DEL
	case ksTab:
		return 61, true // KEYCODE_TAB
	case ksEscape:
		return 111, true // KEYCODE_ESCAPE
	case ksUp:
		return 19, true // KEYCODE_DPAD_UP
	case ksDown:
		return 20, true // KEYCODE_DPAD_DOWN
	case ksLeft:
		return 21, true // KEYCODE_DPAD_LEFT
	case ksRight:
		return 22, true // KEYCODE_DPAD_RIGHT
	case ksHome:
		return 122, true // KEYCODE_MOVE_HOME
	case ksEnd:
		return 123, true // KEYCODE_MOVE_END
	case ksPageUp:
		return 92, true // KEYCODE_PAGE_UP
	case ksPageDown:
		return 93, true // KEYCODE_PAGE_DOWN
	case ' ':
		return 62, true // KEYCODE_SPACE
	}
	if ks >= '0' && ks <= '9' {
		return int(7 + (ks - '0')), true // KEYCODE_0..KEYCODE_9
	}
	if ks >= 'a' && ks <= 'z' {
		return int(29 + (ks - 'a')), true // KEYCODE_A..KEYCODE_Z
	}
	return 0, false
}
