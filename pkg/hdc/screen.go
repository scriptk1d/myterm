// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file screen.go
 * @brief Zero-CGO Pure-Go OpenHarmony remote screen capture pipeline (snapshot_display
 *        JPEG/PNG decoder with high-FPS 30/60/90/120 Hz pacing, race-free immutable snapshots,
 *        and producer scratch reuse) and low-latency persistent-shell uinput controller.
 * @ingroup hdc
 */
package hdc

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ptrBtnLeft      uint8 = 1 << 0
	ptrBtnMiddle    uint8 = 1 << 1
	ptrBtnRight     uint8 = 1 << 2
	ptrBtnWheelUp   uint8 = 1 << 3
	ptrBtnWheelDown uint8 = 1 << 4
)

// Common X11 Keysyms received via DesktopSession.SendKey.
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

// OpenHarmony MultimodalInput KeyCode constants (@ohos.multimodalInput.keyCode).
const (
	ohKeyHome       = 1
	ohKeyBack       = 2
	ohKeyVolUp      = 16
	ohKeyVolDown    = 17
	ohKeyPower      = 18
	ohKeyDpadUp     = 2012
	ohKeyDpadDown   = 2013
	ohKeyDpadLeft   = 2014
	ohKeyDpadRight  = 2015
	ohKeyZero       = 2000 // 2000..2009 -> '0'..'9'
	ohKeyA          = 2017 // 2017..2042 -> 'a'..'z'
	ohKeyTab        = 2049
	ohKeySpace      = 2050
	ohKeyEnter      = 2054
	ohKeyDel        = 2055
	ohKeyEscape     = 2070
	ohKeyForwardDel = 2071
	ohKeyRecent     = 2078
	ohKeyMoveHome   = 2081
	ohKeyMoveEnd    = 2082
	ohKeyPageUp     = 2083
	ohKeyPageDown   = 2084
)

// ScreenController manages lifecycle-gated OpenHarmony screen capture and non-blocking uinput injection.
type ScreenController struct {
	backend   TransportBackend
	targetFPS atomic.Int32
	active    atomic.Bool
	closed    atomic.Bool
	wakeCh    chan struct{}
	stopCh    chan struct{}
	loopOnce  sync.Once

	frameMu       sync.Mutex
	currentFrame  *image.RGBA
	publishedSnap *image.RGBA
	publishedSeq  uint64
	width         int
	height        int
	frameSeq      atomic.Uint64
	rgbaRing      [2]*image.RGBA
	rgbaIdx       int

	statsMu         sync.Mutex
	windowStart     time.Time
	windowFrames    uint64
	windowWireBytes uint64
	liveFPSBits     atomic.Uint64
	liveKBpsBits    atomic.Uint64

	inputCh      chan string
	inputShellMu sync.Mutex
	inputShell   io.ReadWriteCloser

	timerMu   sync.Mutex
	wakeTimer *time.Timer

	ptrMu        sync.Mutex
	leftDown     bool
	downX        int
	downY        int
	downAt       time.Time
	rotationStep atomic.Int32

	logsMu sync.Mutex
	logs   []string
}

func clampHDCFPS(fps int) int {
	if fps <= 0 {
		return 30
	}
	if fps > 120 {
		return 120
	}
	return fps
}

// NewScreenController constructs an on-demand OpenHarmony remote screen & uinput controller.
func NewScreenController(backend TransportBackend, maxFPS int) *ScreenController {
	fps := clampHDCFPS(maxFPS)
	initImg := image.NewRGBA(image.Rect(0, 0, 1080, 2340))
	draw.Draw(initImg, initImg.Bounds(), &image.Uniform{C: color.RGBA{R: 15, G: 23, B: 42, A: 255}}, image.Point{}, draw.Src)

	sc := &ScreenController{
		backend:       backend,
		wakeCh:        make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
		currentFrame:  initImg,
		publishedSnap: initImg,
		publishedSeq:  1,
		width:         1080,
		height:        2340,
		windowStart:   time.Now(),
		inputCh:       make(chan string, 128),
	}
	sc.targetFPS.Store(int32(fps))
	sc.frameSeq.Store(1)
	sc.appendLog(fmt.Sprintf("OpenHarmony screen controller ready (up to %d Hz)", fps))
	go sc.inputLoop()
	return sc
}

func (sc *ScreenController) TargetFPS() int {
	v := int(sc.targetFPS.Load())
	if v <= 0 {
		return 30
	}
	return v
}

func (sc *ScreenController) SetTargetFPS(fps int) {
	sc.targetFPS.Store(int32(clampHDCFPS(fps)))
	sc.RequestImmediateFrame()
}

func (sc *ScreenController) LiveFPS() float64 {
	return math.Float64frombits(sc.liveFPSBits.Load())
}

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
		sc.liveFPSBits.Store(math.Float64bits(float64(sc.windowFrames) / elapsed))
		sc.liveKBpsBits.Store(math.Float64bits((float64(sc.windowWireBytes) / 1024.0) / elapsed))
		sc.windowStart = now
		sc.windowFrames = 0
		sc.windowWireBytes = 0
	}
	sc.statsMu.Unlock()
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

func (sc *ScreenController) ProtocolLogs() []string {
	sc.logsMu.Lock()
	defer sc.logsMu.Unlock()
	cp := make([]string, len(sc.logs))
	copy(cp, sc.logs)
	return cp
}

func (sc *ScreenController) SetActive(on bool) {
	if sc.closed.Load() {
		return
	}
	sc.active.Store(on)
	if on {
		sc.loopOnce.Do(func() {
			go sc.captureLoop()
		})
		select {
		case sc.wakeCh <- struct{}{}:
		default:
		}
	} else {
		sc.liveFPSBits.Store(0)
		sc.liveKBpsBits.Store(0)
	}
}

func (sc *ScreenController) IsActive() bool {
	return sc.active.Load() && !sc.closed.Load()
}

func (sc *ScreenController) Resolution() (int, int) {
	sc.frameMu.Lock()
	defer sc.frameMu.Unlock()
	return sc.width, sc.height
}

func (sc *ScreenController) FrameSeq() uint64 {
	return sc.frameSeq.Load()
}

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

func (sc *ScreenController) RequestImmediateFrame() {
	select {
	case sc.wakeCh <- struct{}{}:
	default:
	}
}

func (sc *ScreenController) CaptureSinglePNG(ctx context.Context) ([]byte, error) {
	if img, _, err := sc.captureOneFrame(ctx, nil); err == nil && img != nil {
		var buf bytes.Buffer
		if pErr := png.Encode(&buf, img); pErr != nil {
			return nil, pErr
		}
		sc.storeFrame(img)
		return buf.Bytes(), nil
	}
	img := sc.SnapshotRGBA()
	if img == nil {
		return nil, fmt.Errorf("hdc: no screen frame available")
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
	sc.frameSeq.Add(1)
	sc.frameMu.Unlock()
}

func (sc *ScreenController) captureLoop() {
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

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		dst := sc.rgbaRing[sc.rgbaIdx]
		img, nBytes, err := sc.captureOneFrame(ctx, dst)
		cancel()
		if err == nil && img != nil {
			sc.rgbaRing[sc.rgbaIdx] = img
			sc.rgbaIdx ^= 1
			sc.storeFrame(img)
			sc.recordWireStats(1, uint64(nBytes))
		}

		minInterval := time.Second / time.Duration(sc.TargetFPS())
		if minInterval < 8*time.Millisecond {
			minInterval = 8 * time.Millisecond
		}
		wait := minInterval - time.Since(start)
		if err != nil {
			wait = 350 * time.Millisecond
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

func (sc *ScreenController) captureOneFrame(ctx context.Context, dst *image.RGBA) (*image.RGBA, int, error) {
	cmd := "snapshot_display -f /data/local/tmp/.myterm_oh_snap.jpeg >/dev/null 2>&1 && cat /data/local/tmp/.myterm_oh_snap.jpeg"
	data, err := sc.backend.ExecCommand(ctx, "", cmd)
	if err != nil || len(data) < 16 {
		return nil, 0, fmt.Errorf("hdc: snapshot_display failed: %v", err)
	}
	var decoded image.Image
	var decErr error
	if pngIdx := bytes.Index(data, []byte{0x89, 'P', 'N', 'G'}); pngIdx >= 0 {
		decoded, decErr = png.Decode(bytes.NewReader(data[pngIdx:]))
	} else if jpgIdx := bytes.Index(data, []byte{0xff, 0xd8, 0xff}); jpgIdx >= 0 {
		decoded, decErr = jpeg.Decode(bytes.NewReader(data[jpgIdx:]))
	} else {
		return nil, 0, fmt.Errorf("hdc: unrecognized snapshot_display output (%d bytes)", len(data))
	}
	if decErr != nil {
		return nil, 0, decErr
	}
	b := decoded.Bounds()
	var rgba *image.RGBA
	if dst != nil && dst.Bounds().Dx() == b.Dx() && dst.Bounds().Dy() == b.Dy() && dst.Stride == b.Dx()*4 {
		rgba = dst
	} else {
		rgba = image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	}
	draw.Draw(rgba, rgba.Bounds(), decoded, b.Min, draw.Src)
	return rgba, len(data), nil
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

func (sc *ScreenController) stopTimers() {
	sc.timerMu.Lock()
	if sc.wakeTimer != nil {
		sc.wakeTimer.Stop()
		sc.wakeTimer = nil
	}
	sc.timerMu.Unlock()
}

func (sc *ScreenController) enqueueInputCmd(cmd string) {
	if sc.closed.Load() || strings.TrimSpace(cmd) == "" {
		return
	}
	select {
	case sc.inputCh <- cmd:
	default:
		select {
		case <-sc.inputCh:
		default:
		}
		select {
		case sc.inputCh <- cmd:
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
		case cmd := <-sc.inputCh:
			sc.execInputFast(cmd)
			sc.scheduleWakeTimer(30 * time.Millisecond)
		}
	}
}

func (sc *ScreenController) execInputFast(cmd string) {
	sc.inputShellMu.Lock()
	sh := sc.inputShell
	if sh == nil && !sc.closed.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if opened, err := sc.backend.OpenChannelStream(ctx, "shell"); err == nil {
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
	_, _ = sc.backend.ExecCommand(ctx, "", cmd)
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

// SendPointer translates pointer clicks, long-presses, drags, and scroll wheels into OpenHarmony uinput commands.
func (sc *ScreenController) SendPointer(x, y int, buttonMask uint8) error {
	w, h := sc.Resolution()
	if w > 0 && h > 0 {
		if x < 0 {
			x = 0
		} else if x >= w {
			x = w - 1
		}
		if y < 0 {
			y = 0
		} else if y >= h {
			y = h - 1
		}
	}

	if buttonMask&ptrBtnRight != 0 {
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyBack, ohKeyBack))
		return nil
	}
	if buttonMask&ptrBtnMiddle != 0 {
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyHome, ohKeyHome))
		return nil
	}
	if buttonMask&ptrBtnWheelUp != 0 {
		delta := h / 5
		if delta < 160 {
			delta = 160
		}
		y2 := y + delta
		if h > 0 && y2 >= h {
			y2 = h - 1
		}
		sc.enqueueInputCmd(fmt.Sprintf("uinput -T -m %d %d %d %d 80", x, y, x, y2))
		return nil
	}
	if buttonMask&ptrBtnWheelDown != 0 {
		delta := h / 5
		if delta < 160 {
			delta = 160
		}
		y2 := y - delta
		if y2 < 0 {
			y2 = 0
		}
		sc.enqueueInputCmd(fmt.Sprintf("uinput -T -m %d %d %d %d 80", x, y, x, y2))
		return nil
	}

	leftNow := (buttonMask & ptrBtnLeft) != 0
	sc.ptrMu.Lock()
	wasDown := sc.leftDown
	if leftNow && !wasDown {
		sc.leftDown = true
		sc.downX = x
		sc.downY = y
		sc.downAt = time.Now()
		sc.ptrMu.Unlock()
		return nil
	}
	if leftNow && wasDown {
		sc.ptrMu.Unlock()
		return nil
	}
	if !leftNow && wasDown {
		x0, y0 := sc.downX, sc.downY
		durMs := int(time.Since(sc.downAt).Milliseconds())
		sc.leftDown = false
		sc.ptrMu.Unlock()

		dist := math.Hypot(float64(x-x0), float64(y-y0))
		if dist < 12 {
			if durMs >= 450 {
				if durMs > 2000 {
					durMs = 2000
				}
				sc.enqueueInputCmd(fmt.Sprintf("uinput -T -d %d %d -i %d -u %d %d", x0, y0, durMs, x0, y0))
			} else {
				sc.enqueueInputCmd(fmt.Sprintf("uinput -T -c %d %d", x, y))
			}
		} else {
			if durMs < 50 {
				durMs = 50
			} else if durMs > 900 {
				durMs = 900
			}
			sc.enqueueInputCmd(fmt.Sprintf("uinput -T -m %d %d %d %d %d", x0, y0, x, y, durMs))
		}
		return nil
	}
	sc.ptrMu.Unlock()
	return nil
}

// SendKey forwards keyboard presses as OpenHarmony multimodal uinput key events or text injection.
func (sc *ScreenController) SendKey(keysym uint32, _ uint16, down bool) error {
	if !down {
		return nil
	}
	if kc, ok := keysymToOHOSKeycode(keysym); ok {
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", kc, kc))
		return nil
	}
	if keysym >= 0x20 && keysym <= 0x7e {
		ch := string(rune(keysym))
		sc.enqueueInputCmd("uitest uiInput inputText 100 100 " + ShellQuote(ch))
	}
	return nil
}

func (sc *ScreenController) SendClipboard(text string) error {
	if text == "" {
		return nil
	}
	sc.enqueueInputCmd("uitest uiInput inputText 100 100 " + ShellQuote(text))
	sc.appendLog(fmt.Sprintf("Injected %d chars via OpenHarmony inputText", len([]rune(text))))
	return nil
}

// SendNavAction triggers OpenHarmony hardware navigation and screen actions.
func (sc *ScreenController) SendNavAction(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "back", "esc":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyBack, ohKeyBack))
	case "home":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyHome, ohKeyHome))
	case "recents", "app_switch":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyRecent, ohKeyRecent))
	case "power":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyPower, ohKeyPower))
	case "wake":
		sc.enqueueInputCmd("power-shell wakeup")
	case "sleep":
		sc.enqueueInputCmd("power-shell suspend")
	case "vol_up", "volume_up":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyVolUp, ohKeyVolUp))
	case "vol_down", "volume_down":
		sc.enqueueInputCmd(fmt.Sprintf("uinput -K -d %d -u %d", ohKeyVolDown, ohKeyVolDown))
	case "rotate":
		nextRot := (sc.rotationStep.Add(1)) % 4
		sc.enqueueInputCmd(fmt.Sprintf("param set persist.display.rotation %d", nextRot))
		sc.appendLog(fmt.Sprintf("Rotated OpenHarmony screen orientation to step %d", nextRot))
	}
	return nil
}

func (sc *ScreenController) Close() error {
	if sc.closed.Swap(true) {
		return nil
	}
	sc.stopTimers()
	close(sc.stopCh)
	sc.closeInputShell()
	return nil
}

func keysymToOHOSKeycode(ks uint32) (int, bool) {
	switch ks {
	case ksReturn:
		return ohKeyEnter, true
	case ksBackSpace:
		return ohKeyDel, true
	case ksDelete:
		return ohKeyForwardDel, true
	case ksTab:
		return ohKeyTab, true
	case ksEscape:
		return ohKeyEscape, true
	case ksUp:
		return ohKeyDpadUp, true
	case ksDown:
		return ohKeyDpadDown, true
	case ksLeft:
		return ohKeyDpadLeft, true
	case ksRight:
		return ohKeyDpadRight, true
	case ksHome:
		return ohKeyMoveHome, true
	case ksEnd:
		return ohKeyMoveEnd, true
	case ksPageUp:
		return ohKeyPageUp, true
	case ksPageDown:
		return ohKeyPageDown, true
	case ' ':
		return ohKeySpace, true
	}
	if ks >= '0' && ks <= '9' {
		return ohKeyZero + int(ks-'0'), true
	}
	if ks >= 'a' && ks <= 'z' {
		return ohKeyA + int(ks-'a'), true
	}
	return 0, false
}
