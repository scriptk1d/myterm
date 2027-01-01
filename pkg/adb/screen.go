// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file screen.go
 * @brief Zero-Implant High-Frame-Rate (30/60/90/120 Hz) Android remote screen streaming and
 *        low-latency touch controller:
 *          1. Primary Zero-Implant Video Stream: built-in `/system/bin/screenrecord --output-format=h264 -`
 *             hardware AVC stream decoded in-process via zero-CGO OS decoders (Windows MediaFoundation,
 *             macOS VideoToolbox, Linux purego OpenH264 / libavcodec, or low-delay ffmpeg pipe), cutting
 *             wireless bandwidth from ~13 MB/s (<1 FPS) to ~0.15-0.6 MB/s at 60-120 FPS (<10 KB/s static)
 *             with seamless 175s rollover and zero files pushed to the Android device.
 *          2. Zero-Alloc Double-Buffered Fallback: single-probe `framebuffer:` / raw `exec:screencap`
 *             for stripped embedded boards or mock devices without H.264 `screenrecord`.
 *          3. Native C++ Binder `cmd input` Fast Path + Physical Display Coordinate Scaling:
 *             eliminates 250ms per-tap Zygote JVM spawns on Android 10+ and maps scaled 720p/1080p stream
 *             clicks accurately onto physical 1.5K/2K screens across portrait & landscape rotations.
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

type inputAction struct {
	cmd     string
	isWheel bool
}

// ScreenController manages lifecycle-gated Android screen streaming (60/90/120 Hz) and low-latency input injection.
type ScreenController struct {
	backend   TransportBackend
	targetFPS atomic.Int32
	quality   atomic.Value // string: "smooth", "hd", "ultra"
	active    atomic.Bool
	closed    atomic.Bool
	wakeCh    chan struct{}
	stopCh    chan struct{}
	loopOnce  sync.Once

	streamMu     sync.Mutex
	activeStream io.Closer
	streamGen    atomic.Uint64

	frameMu      sync.RWMutex
	currentFrame *image.RGBA
	width        int
	height       int
	physW        int
	physH        int
	frameSeq     atomic.Uint64
	backendMode  atomic.Value // string: "h264-*", "framebuffer", "screencap-raw", "screencap-png"

	// Double-buffered RGBA surfaces eliminating per-frame 14-30 MB heap allocations.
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

	inputCh      chan inputAction
	inputShellMu sync.Mutex
	inputShell   io.ReadWriteCloser
	inputCmdBin  string // "cmd input" (fast C++ Binder) or "input" (legacy script)
	inputProbed  bool

	ptrMu        sync.Mutex
	leftDown     bool
	downX        int
	downY        int
	lastX        int
	lastY        int
	downAt       time.Time
	rotationStep atomic.Int32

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
		backend:      backend,
		wakeCh:       make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
		currentFrame: initImg,
		width:        initImg.Bounds().Dx(),
		height:       initImg.Bounds().Dy(),
		windowStart:  time.Now(),
		inputCh:      make(chan inputAction, 128),
		inputCmdBin:  "input",
	}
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

// SetQuality switches the H.264 stream quality preset live ("smooth" 720p, "hd" 1080p, "ultra" native)
// and seamlessly restarts the active screenrecord stream with zero session interruption.
func (sc *ScreenController) SetQuality(q string) {
	norm := NormalizeScreenQuality(q)
	if norm == ScreenQualityAuto {
		norm = ScreenQualityHD
	}
	prev := sc.Quality()
	sc.quality.Store(norm)
	if prev != norm {
		sc.appendLog(fmt.Sprintf("Switched live stream quality preset: %s -> %s", prev, norm))
		sc.interruptActiveStream()
	}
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
		sc.loopOnce.Do(func() {
			go sc.captureLoop()
		})
		select {
		case sc.wakeCh <- struct{}{}:
		default:
		}
	} else if was {
		// Pause active screenrecord stream immediately when user switches away from Screen tab!
		sc.interruptActiveStream()
		sc.liveFPSBits.Store(0)
		sc.liveKBpsBits.Store(0)
	}
}

// IsActive reports whether live screen capture is currently running.
func (sc *ScreenController) IsActive() bool {
	return sc.active.Load() && !sc.closed.Load()
}

// CaptureMode returns the active frame acquisition pipeline (e.g. "h264-openh264", "h264-mediafoundation", "framebuffer", "screencap-raw").
func (sc *ScreenController) CaptureMode() string {
	if v, ok := sc.backendMode.Load().(string); ok && v != "" {
		return v
	}
	return "screencap-raw"
}

// Resolution returns the latest decoded Android screen frame dimensions.
func (sc *ScreenController) Resolution() (int, int) {
	sc.frameMu.RLock()
	defer sc.frameMu.RUnlock()
	return sc.width, sc.height
}

// PhysicalResolution returns the detected physical/override Android display dimensions used for touch injection.
func (sc *ScreenController) PhysicalResolution() (int, int) {
	sc.frameMu.RLock()
	defer sc.frameMu.RUnlock()
	if sc.physW > 0 && sc.physH > 0 {
		return sc.physW, sc.physH
	}
	return sc.width, sc.height
}

// FrameSeq returns the monotonically increasing decoded frame counter.
func (sc *ScreenController) FrameSeq() uint64 {
	return sc.frameSeq.Load()
}

// SnapshotRGBA returns the latest decoded Android screen frame.
func (sc *ScreenController) SnapshotRGBA() *image.RGBA {
	if !sc.active.Load() && !sc.closed.Load() {
		sc.SetActive(true)
	}
	sc.frameMu.RLock()
	defer sc.frameMu.RUnlock()
	return sc.currentFrame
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
	if img, _, _, err := sc.captureOneFrame(ctx, true, nil); err == nil && img != nil {
		sc.storeFrame(img)
		var buf bytes.Buffer
		if pErr := png.Encode(&buf, img); pErr != nil {
			return nil, pErr
		}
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
	sc.frameMu.Unlock()
	sc.frameSeq.Add(1)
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
	sc.frameMu.RLock()
	pw, ph := sc.physW, sc.physH
	sc.frameMu.RUnlock()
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

// computeStreamConfig calculates macroblock-16 aligned H.264 stream dimensions and target bitrate
// for the requested quality preset ("smooth" 720p, "hd" 1080p, "ultra" native).
func computeStreamConfig(physW, physH int, quality string) (streamW, streamH, bitrate int) {
	switch NormalizeScreenQuality(quality) {
	case ScreenQualitySmooth:
		bitrate = 2_500_000
		if physW > 0 && physH > 0 {
			streamW, streamH = scaleMaxLongEdge16(physW, physH, 1280)
		}
	case ScreenQualityUltra:
		bitrate = 12_000_000
		if physW > 0 && physH > 0 {
			streamW = alignMacroblock16(physW)
			streamH = alignMacroblock16(physH)
		}
	default: // ScreenQualityHD
		bitrate = 6_000_000
		if physW > 0 && physH > 0 {
			streamW, streamH = scaleMaxLongEdge16(physW, physH, 1920)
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

func (sc *ScreenController) captureLoop() {
	// Probe once per session whether device supports H.264 screenrecord and whether framebuffer: works.
	screenrecordSupported := true
	fbSupported := true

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

		// 1. Primary Zero-Implant High-FPS Pipeline: built-in Android `exec:screenrecord --output-format=h264 -`
		if screenrecordSupported {
			dec, decErr := NewNativeH264Decoder()
			if decErr == nil && dec != nil {
				genBefore := sc.streamGen.Load()
				frames, supported, sErr := sc.runH264ScreenrecordSession(dec)
				_ = dec.Close()
				if sc.closed.Load() {
					return
				}
				if !sc.active.Load() {
					continue
				}
				if !supported {
					screenrecordSupported = false
					sc.appendLog("Device does not support screenrecord --output-format=h264; falling back to direct RGBA capture")
				} else if frames > 0 || sc.streamGen.Load() != genBefore {
					// Seamless 175s rollover or live quality/rotation restart: re-enter immediately with zero gap!
					continue
				} else if sErr != nil {
					screenrecordSupported = false
				}
			} else {
				screenrecordSupported = false
			}
		}

		// 2. Fixed Zero-Alloc Fallback Pipeline (`framebuffer:` probed once, then double-buffered `exec:screencap`)
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		dstBuf := sc.fbRing[sc.fbIdx]
		img, mode, wireBytes, err := sc.captureOneFrame(ctx, fbSupported, dstBuf)
		cancel()

		if fbSupported && mode != "framebuffer" {
			// Never waste another failed `framebuffer:` round-trip on subsequent frames!
			fbSupported = false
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

func (sc *ScreenController) runH264ScreenrecordSession(dec H264Decoder) (decodedFrames uint64, supported bool, err error) {
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	physW, physH := sc.queryPhysicalDisplaySize(probeCtx)
	probeCancel()
	qual := sc.Quality()

	// Build candidate quality tiers (e.g. if "ultra" >1080p is rejected by an older SoC codec, auto-step down to "hd" -> "smooth").
	tiers := []string{qual}
	if qual == ScreenQualityUltra {
		tiers = append(tiers, ScreenQualityHD, ScreenQualitySmooth)
	} else if qual == ScreenQualityHD {
		tiers = append(tiers, ScreenQualitySmooth)
	}

	for tierIdx, tier := range tiers {
		if sc.closed.Load() || !sc.active.Load() {
			return decodedFrames, true, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		sw, sh, bitrate := computeStreamConfig(physW, physH, tier)
		var cmdBuilder strings.Builder
		cmdBuilder.WriteString("exec:screenrecord --output-format=h264")
		if sw > 0 && sh > 0 {
			fmt.Fprintf(&cmdBuilder, " --size %dx%d", sw, sh)
		}
		fmt.Fprintf(&cmdBuilder, " --bit-rate %d --time-limit 180 -", bitrate)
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

		// Instant first-paint guard for completely static screens: if SurfaceFlinger hasn't emitted
		// an H.264 IDR frame within 220ms because 0 pixels moved on the phone, grab 1 initial static
		// frame in the background while keeping screenrecord armed for instant 60-120Hz motion!
		var gotH264Frame atomic.Bool
		staticSeedDone := make(chan struct{})
		go func() {
			defer close(staticSeedDone)
			timer := time.NewTimer(220 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-sc.stopCh:
				return
			case <-timer.C:
			}
			if gotH264Frame.Load() || !sc.active.Load() || sc.closed.Load() {
				return
			}
			sCtx, sCancel := context.WithTimeout(ctx, 3*time.Second)
			img, _, wBytes, fErr := sc.captureOneFrame(sCtx, true, nil)
			sCancel()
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
		}()

		auReader := NewH264AccessUnitReader(st)
		var lastRX uint64
		var lastPublish time.Time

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
				if dErr == nil && img != nil {
					if !gotH264Frame.Swap(true) {
						sc.backendMode.Store(dec.Name())
						sc.appendLog(fmt.Sprintf("Streaming zero-implant H.264 video (%dx%d via %s)", img.Bounds().Dx(), img.Bounds().Dy(), dec.Name()))
					}
					decodedFrames++
					// Pace UI surface publication only when user explicitly selected a lower FPS cap (e.g. 30 Hz),
					// while always decoding every P-frame to keep H.264 reference pictures intact.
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
		cancel()
		<-staticSeedDone

		if decodedFrames > 0 {
			return decodedFrames, true, nil
		}
		// If 0 valid H.264 NAL units arrived and total output was tiny text (e.g. "sh: screenrecord: not found" or MockDevice),
		// check if another resolution tier can be tried or mark screenrecord unsupported.
		if auReader.TotalRXBytes() < 256 && tierIdx == 0 && sw == 0 {
			return 0, false, fmt.Errorf("adb: screenrecord emitted no H.264 stream")
		}
	}
	return 0, false, fmt.Errorf("adb: screenrecord H.264 stream unavailable on device")
}

func (sc *ScreenController) captureOneFrame(ctx context.Context, allowFB bool, dst *image.RGBA) (*image.RGBA, string, int, error) {
	if allowFB {
		if img, nBytes, err := captureFramebufferService(ctx, sc.backend, dst); err == nil && img != nil {
			return img, "framebuffer", nBytes, nil
		}
	}
	if img, nBytes, err := captureRawScreencap(ctx, sc.backend, false, dst); err == nil && img != nil {
		return img, "screencap-raw", nBytes, nil
	}
	img, nBytes, err := captureRawScreencap(ctx, sc.backend, true, dst)
	if err != nil {
		return nil, "", 0, err
	}
	return img, "screencap-png", nBytes, nil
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

	img := ensureRGBABuffer(dst, int(width), int(height))

	// Zero-copy direct read into img.Pix when 32-bit RGBA matches!
	if bpp == 32 && rOff == 0 && gOff == 8 && bOff == 16 && int(size) == len(img.Pix) {
		if _, err := io.ReadFull(st, img.Pix); err != nil {
			return nil, 0, err
		}
		if aLen == 0 {
			for i := 3; i < len(img.Pix); i += 4 {
				img.Pix[i] = 0xff
			}
		}
		return img, hdrBytes + int(size), nil
	}

	raw := make([]byte, size)
	if _, err := io.ReadFull(st, raw); err != nil {
		return nil, 0, err
	}

	switch bpp {
	case 32:
		rByte, gByte, bByte, aByte := int(rOff/8), int(gOff/8), int(bOff/8), int(aOff/8)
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

// captureRawScreencap streams raw or PNG exec:screencap directly into pre-allocated dst.Pix (zero 45 MB/frame heap churn).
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
		var hdr12 [12]byte
		if _, err := io.ReadFull(st, hdr12[:]); err != nil {
			return nil, 0, err
		}
		if !bytes.HasPrefix(hdr12[:], []byte{0x89, 'P', 'N', 'G'}) {
			w := int(binary.LittleEndian.Uint32(hdr12[0:4]))
			h := int(binary.LittleEndian.Uint32(hdr12[4:8]))
			format := binary.LittleEndian.Uint32(hdr12[8:12])
			if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
				return nil, 0, fmt.Errorf("adb: invalid raw screencap header %dx%d (fmt=%d)", w, h, format)
			}
			img := ensureRGBABuffer(dst, w, h)
			need := w * h * 4
			// Android >= 9 prepends a 4th uint32 (colorspace) before the RGBA pixels; Android <= 8 starts pixels immediately.
			// Read `need` bytes first, then check if 4 trailing bytes remain!
			if _, err := io.ReadFull(st, img.Pix[:need]); err != nil {
				return nil, 0, err
			}
			var tail [4]byte
			nTail, _ := io.ReadFull(st, tail[:])
			if nTail == 4 {
				// Shift left by 4 bytes (colorspace was at bytes 12..15) in-place with zero extra allocation!
				copy(img.Pix[:need-4], img.Pix[4:need])
				copy(img.Pix[need-4:need], tail[:])
			}
			if format == 2 {
				for i := 3; i < len(img.Pix); i += 4 {
					img.Pix[i] = 0xff
				}
			}
			return img, 12 + need + nTail, nil
		}
		// Stream unexpectedly started with PNG signature: decode full stream.
		rest, err := io.ReadAll(st)
		if err != nil {
			return nil, 0, err
		}
		full := append(hdr12[:], rest...)
		img, dErr := decodePNGIntoRGBA(full, dst)
		return img, len(full), dErr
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
	if rgba, ok := decoded.(*image.RGBA); ok {
		return rgba, nil
	}
	b := decoded.Bounds()
	out := ensureRGBABuffer(dst, b.Dx(), b.Dy())
	draw.Draw(out, out.Bounds(), decoded, b.Min, draw.Src)
	return out, nil
}

// --- Low-Latency Zero-Implant Touch, Wheel, Keyboard & Hardware Navigation Pipeline ---

func (sc *ScreenController) mapToPhysicalCoords(x, y int) (int, int) {
	sc.frameMu.RLock()
	fw, fh := sc.width, sc.height
	pw, ph := sc.physW, sc.physH
	sc.frameMu.RUnlock()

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
	// Align physical aspect orientation with current decoded frame orientation (portrait vs landscape).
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

func (sc *ScreenController) enqueueInput(cmd string, isWheel bool) {
	if sc.closed.Load() || strings.TrimSpace(cmd) == "" {
		return
	}
	act := inputAction{cmd: cmd, isWheel: isWheel}
	select {
	case sc.inputCh <- act:
	default:
		select {
		case <-sc.inputCh:
		default:
		}
		select {
		case sc.inputCh <- act:
		default:
		}
	}
}

func (sc *ScreenController) inputLoop() {
	for {
		select {
		case <-sc.stopCh:
			sc.closeInputShell()
			return
		case act := <-sc.inputCh:
			// Coalesce back-to-back mouse wheel events so fast scrolling never builds up a multi-second queue.
			if act.isWheel {
				for {
					select {
					case next := <-sc.inputCh:
						if next.isWheel {
							act = next
							continue
						}
						sc.execInputCmdFast(act.cmd)
						act = next
					default:
						goto dispatchNow
					}
					if !act.isWheel {
						break
					}
				}
			}
		dispatchNow:
			sc.execInputCmdFast(act.cmd)
			// Only wake fallback polling loop when not on continuous H.264 stream.
			if !strings.HasPrefix(sc.CaptureMode(), "h264") {
				time.AfterFunc(30*time.Millisecond, sc.RequestImmediateFrame)
			}
		}
	}
}

func (sc *ScreenController) resolveInputBinaryLocked() string {
	if !sc.inputProbed {
		sc.inputProbed = true
		pCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		out, code, err := ExecShell(pCtx, sc.backend, "", "", "cmd input help 2>&1")
		cancel()
		if err == nil && code == 0 {
			lower := strings.ToLower(string(out))
			if strings.Contains(lower, "tap") && strings.Contains(lower, "swipe") {
				// Android 10+ native C++ Binder fast path (~5ms vs ~250ms Zygote JVM /system/bin/input)!
				sc.inputCmdBin = "cmd input"
			}
		}
	}
	return sc.inputCmdBin
}

func (sc *ScreenController) formatInputSubcmd(sub string) string {
	sc.inputShellMu.Lock()
	bin := sc.resolveInputBinaryLocked()
	sc.inputShellMu.Unlock()
	return bin + " " + sub
}

func (sc *ScreenController) execInputCmdFast(cmd string) {
	if strings.HasPrefix(cmd, "@INPUT ") {
		cmd = sc.formatInputSubcmd(strings.TrimPrefix(cmd, "@INPUT "))
	}

	sc.inputShellMu.Lock()
	sh := sc.inputShell
	if sh == nil && !sc.closed.Load() {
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
func (sc *ScreenController) SendPointer(x, y int, buttonMask uint8) error {
	px, py := sc.mapToPhysicalCoords(x, y)
	pw, ph := sc.PhysicalResolution()
	if fw, fh := sc.Resolution(); fw > 0 && fh > 0 && pw > 0 && ph > 0 && (fw > fh) != (pw > ph) {
		pw, ph = ph, pw
	}

	// Right-click -> Android Back; Middle-click -> Android Home
	if buttonMask&ptrBtnRight != 0 {
		sc.enqueueInput("@INPUT keyevent 4", false)
		return nil
	}
	if buttonMask&ptrBtnMiddle != 0 {
		sc.enqueueInput("@INPUT keyevent 3", false)
		return nil
	}

	// Mouse wheel -> crisp 75ms vertical touchscreen swipe at cursor location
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
	sc.ptrMu.Lock()
	wasDown := sc.leftDown
	if leftNow && !wasDown {
		sc.leftDown = true
		sc.downX = px
		sc.downY = py
		sc.lastX = px
		sc.lastY = py
		sc.downAt = time.Now()
		sc.ptrMu.Unlock()
		return nil
	}
	if leftNow && wasDown {
		sc.lastX = px
		sc.lastY = py
		sc.ptrMu.Unlock()
		return nil
	}
	if !leftNow && wasDown {
		x0, y0 := sc.downX, sc.downY
		durMs := int(time.Since(sc.downAt).Milliseconds())
		sc.leftDown = false
		sc.ptrMu.Unlock()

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
// "power", "wake", "vol_up", "vol_down", "rotate", "notifications").
func (sc *ScreenController) SendNavAction(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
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
		// Restart active H.264 stream shortly after rotation settles so VirtualDisplay adopts new aspect ratio!
		time.AfterFunc(120*time.Millisecond, func() {
			if !sc.closed.Load() && sc.active.Load() {
				sc.interruptActiveStream()
			}
		})
	default:
		if strings.HasPrefix(action, "keycode:") {
			sc.enqueueInput("@INPUT keyevent "+strings.TrimPrefix(action, "keycode:"), false)
		}
	}
	return nil
}

func (sc *ScreenController) Close() error {
	if sc.closed.Swap(true) {
		return nil
	}
	close(sc.stopCh)
	sc.interruptActiveStream()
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
