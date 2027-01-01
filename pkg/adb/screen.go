// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file screen.go
 * @brief Zero-CGO Pure-Go Android remote screen capture pipeline (raw framebuffer: &
 *        exec:screencap RGBA/PNG decoder) and low-latency persistent-shell gesture,
 *        pointer, keycode, clipboard, and hardware navigation controller satisfying
 *        pkg/remotedesk.DesktopSession.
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

// ScreenController manages on-demand screen frame streaming and non-blocking input injection.
type ScreenController struct {
	backend      TransportBackend
	targetFPS    int
	active       atomic.Bool
	closed       atomic.Bool
	wakeCh       chan struct{}
	stopCh       chan struct{}
	loopOnce     sync.Once

	frameMu      sync.RWMutex
	currentFrame *image.RGBA
	width        int
	height       int
	frameSeq     atomic.Uint64
	backendMode  atomic.Value // string: "framebuffer" or "screencap"

	inputCh      chan string
	inputShellMu sync.Mutex
	inputShell   io.ReadWriteCloser

	ptrMu        sync.Mutex
	leftDown     bool
	downX        int
	downY        int
	lastX        int
	lastY        int
	downAt       time.Time
	rotationStep atomic.Int32

	logsMu       sync.Mutex
	logs         []string
}

// NewScreenController constructs an on-demand Android remote screen & touch controller.
func NewScreenController(backend TransportBackend, maxFPS int) *ScreenController {
	if maxFPS <= 0 {
		maxFPS = 15
	}
	if maxFPS > 30 {
		maxFPS = 30
	}
	initImg := buildWaitingAndroidFrame(1080, 2400)
	sc := &ScreenController{
		backend:      backend,
		targetFPS:    maxFPS,
		wakeCh:       make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
		currentFrame: initImg,
		width:        initImg.Bounds().Dx(),
		height:       initImg.Bounds().Dy(),
		inputCh:      make(chan string, 128),
	}
	sc.backendMode.Store("screencap")
	sc.frameSeq.Store(1)
	sc.appendLog("Android screen controller ready (zero-install pure-Go RGBA pipeline)")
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

// SetActive starts or pauses background screen frame polling so device battery/CPU is only
// consumed while the Screen Control viewport is visible.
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
	}
}

// IsActive reports whether live screen capture is currently running.
func (sc *ScreenController) IsActive() bool {
	return sc.active.Load() && !sc.closed.Load()
}

// CaptureMode returns the active frame acquisition transport ("framebuffer" or "screencap").
func (sc *ScreenController) CaptureMode() string {
	if v, ok := sc.backendMode.Load().(string); ok && v != "" {
		return v
	}
	return "screencap"
}

// Resolution returns the latest decoded Android screen dimensions.
func (sc *ScreenController) Resolution() (int, int) {
	sc.frameMu.RLock()
	defer sc.frameMu.RUnlock()
	return sc.width, sc.height
}

// FrameSeq returns the monotonically increasing decoded frame counter.
func (sc *ScreenController) FrameSeq() uint64 {
	return sc.frameSeq.Load()
}

// SnapshotRGBA returns the latest decoded Android screen frame.
func (sc *ScreenController) SnapshotRGBA() *image.RGBA {
	// Auto-activate capture the first time a Desktop pane polls SnapshotRGBA!
	if !sc.active.Load() && !sc.closed.Load() {
		sc.SetActive(true)
	}
	sc.frameMu.RLock()
	defer sc.frameMu.RUnlock()
	return sc.currentFrame
}

// RequestImmediateFrame wakes the capture loop immediately (e.g. right after a tap/swipe/keyevent)
// so visual feedback feels instantaneous.
func (sc *ScreenController) RequestImmediateFrame() {
	select {
	case sc.wakeCh <- struct{}{}:
	default:
	}
}

// CaptureSinglePNG grabs an immediate lossless PNG screenshot bytes from the latest or freshly captured frame.
func (sc *ScreenController) CaptureSinglePNG(ctx context.Context) ([]byte, error) {
	if img, _, err := sc.captureOneFrame(ctx); err == nil && img != nil {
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
	sc.frameMu.Unlock()
	sc.frameSeq.Add(1)
}

func (sc *ScreenController) captureLoop() {
	minInterval := time.Second / time.Duration(sc.targetFPS)
	if minInterval < 33*time.Millisecond {
		minInterval = 33 * time.Millisecond
	}
	preferFB := true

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
		var img *image.RGBA
		var err error
		if preferFB {
			img, err = captureFramebufferService(ctx, sc.backend)
			if err == nil && img != nil {
				sc.backendMode.Store("framebuffer")
			} else {
				preferFB = false
			}
		}
		if img == nil {
			var mode string
			img, mode, err = sc.captureOneFrame(ctx)
			if err == nil && mode != "" {
				sc.backendMode.Store(mode)
			}
		}
		cancel()

		if err == nil && img != nil {
			sc.storeFrame(img)
		}

		elapsed := time.Since(start)
		wait := minInterval - elapsed
		if err != nil {
			wait = 350 * time.Millisecond
		} else if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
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

func (sc *ScreenController) captureOneFrame(ctx context.Context) (*image.RGBA, string, error) {
	// 1. Try native framebuffer: service first.
	if img, err := captureFramebufferService(ctx, sc.backend); err == nil && img != nil {
		return img, "framebuffer", nil
	}
	// 2. Try raw binary exec:screencap (zero PNG compression CPU overhead on device!).
	if img, err := captureRawScreencap(ctx, sc.backend, false); err == nil && img != nil {
		return img, "screencap-raw", nil
	}
	// 3. Fallback to PNG exec:screencap -p decoded via pure-Go stdlib image/png.
	img, err := captureRawScreencap(ctx, sc.backend, true)
	if err != nil {
		return nil, "", err
	}
	return img, "screencap-png", nil
}

// captureFramebufferService reads a frame from adbd's native "framebuffer:" service (v1 or v2 header).
func captureFramebufferService(ctx context.Context, backend TransportBackend) (*image.RGBA, error) {
	st, err := backend.OpenService(ctx, "framebuffer:")
	if err != nil {
		return nil, err
	}
	defer st.Close()

	var verBuf [4]byte
	if _, err := io.ReadFull(st, verBuf[:]); err != nil {
		return nil, err
	}
	ver := binary.LittleEndian.Uint32(verBuf[:])

	var bpp, size, width, height uint32
	var rOff, rLen, bOff, bLen, gOff, gLen, aOff, aLen uint32

	switch ver {
	case 1:
		var hdr [48]byte // 12 uint32 fields
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return nil, err
		}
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
		var hdr [52]byte // 13 uint32 fields (includes colorSpace at [4:8])
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return nil, err
		}
		bpp = binary.LittleEndian.Uint32(hdr[0:4])
		// colorSpace := binary.LittleEndian.Uint32(hdr[4:8])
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
		return nil, fmt.Errorf("adb: unsupported framebuffer version %d", ver)
	}

	if width == 0 || height == 0 || width > 8192 || height > 8192 || size == 0 || size > 64*1024*1024 {
		return nil, fmt.Errorf("adb: invalid framebuffer geometry %dx%d (%d bytes)", width, height, size)
	}
	// Send nudge byte expected by older adbd framebuffer services (harmless if peer ignores).
	_, _ = st.Write([]byte{0})

	raw := make([]byte, size)
	if _, err := io.ReadFull(st, raw); err != nil {
		return nil, err
	}

	img := image.NewRGBA(image.Rect(0, 0, int(width), int(height)))
	switch bpp {
	case 32:
		if rOff == 0 && gOff == 8 && bOff == 16 && int(size) >= len(img.Pix) {
			copy(img.Pix, raw[:len(img.Pix)])
			if aLen == 0 {
				for i := 3; i < len(img.Pix); i += 4 {
					img.Pix[i] = 0xff
				}
			}
			return img, nil
		}
		// Generic 32-bit channel shift (e.g. BGRA_8888 where bOff=0, gOff=8, rOff=16).
		rByte, gByte, bByte, aByte := int(rOff/8), int(gOff/8), int(bOff/8), int(aOff/8)
		for i, dst := 0, 0; i+3 < len(raw) && dst+3 < len(img.Pix); i, dst = i+4, dst+4 {
			img.Pix[dst] = raw[i+rByte]
			img.Pix[dst+1] = raw[i+gByte]
			img.Pix[dst+2] = raw[i+bByte]
			if aLen > 0 {
				img.Pix[dst+3] = raw[i+aByte]
			} else {
				img.Pix[dst+3] = 0xff
			}
		}
		return img, nil

	case 16:
		// RGB565 conversion
		_ = rLen
		_ = gLen
		_ = bLen
		for i, dst := 0, 0; i+1 < len(raw) && dst+3 < len(img.Pix); i, dst = i+2, dst+4 {
			px := binary.LittleEndian.Uint16(raw[i : i+2])
			r := uint8(((px >> 11) & 0x1f) * 255 / 31)
			g := uint8(((px >> 5) & 0x3f) * 255 / 63)
			b := uint8((px & 0x1f) * 255 / 31)
			img.Pix[dst] = r
			img.Pix[dst+1] = g
			img.Pix[dst+2] = b
			img.Pix[dst+3] = 0xff
		}
		return img, nil
	}
	return nil, fmt.Errorf("adb: unsupported framebuffer bpp %d", bpp)
}

func captureRawScreencap(ctx context.Context, backend TransportBackend, usePNG bool) (*image.RGBA, error) {
	svc := "exec:screencap"
	if usePNG {
		svc = "exec:screencap -p"
	}
	st, err := backend.OpenService(ctx, svc)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	data, err := io.ReadAll(st)
	if err != nil {
		return nil, err
	}
	if len(data) < 16 {
		return nil, fmt.Errorf("adb: empty screencap output")
	}

	// Check PNG signature (0x89 'P' 'N' 'G').
	if bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G'}) {
		decoded, pErr := png.Decode(bytes.NewReader(data))
		if pErr != nil {
			return nil, pErr
		}
		if rgba, ok := decoded.(*image.RGBA); ok {
			return rgba, nil
		}
		b := decoded.Bounds()
		rgba := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
		draw.Draw(rgba, rgba.Bounds(), decoded, b.Min, draw.Src)
		return rgba, nil
	}

	// Parse Android raw screencap binary format:
	// Android <= 8: [width u32][height u32][format u32][pixels...] (12-byte header)
	// Android >= 9: [width u32][height u32][format u32][colorspace u32][pixels...] (16-byte header)
	w := int(binary.LittleEndian.Uint32(data[0:4]))
	h := int(binary.LittleEndian.Uint32(data[4:8]))
	format := binary.LittleEndian.Uint32(data[8:12])
	if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
		return nil, fmt.Errorf("adb: invalid raw screencap header %dx%d (fmt=%d)", w, h, format)
	}
	needRGBA := w * h * 4
	var pix []byte
	switch {
	case len(data) == 16+needRGBA:
		pix = data[16:]
	case len(data) == 12+needRGBA:
		pix = data[12:]
	case len(data) > 16+needRGBA:
		pix = data[16 : 16+needRGBA]
	default:
		return nil, fmt.Errorf("adb: unexpected raw screencap byte count %d for %dx%d", len(data), w, h)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	copy(img.Pix, pix)
	// PIXEL_FORMAT_RGBX_8888 == 2 -> force opaque alpha
	if format == 2 {
		for i := 3; i < len(img.Pix); i += 4 {
			img.Pix[i] = 0xff
		}
	}
	return img, nil
}

func (sc *ScreenController) enqueueInputCmd(cmd string) {
	if sc.closed.Load() || strings.TrimSpace(cmd) == "" {
		return
	}
	select {
	case sc.inputCh <- cmd:
	default:
		// Drop oldest queued motion/key if flooded so UI never blocks.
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
			sc.execInputCmdFast(cmd)
			// Schedule an immediate frame refresh shortly after input settles.
			time.AfterFunc(45*time.Millisecond, sc.RequestImmediateFrame)
		}
	}
}

func (sc *ScreenController) execInputCmdFast(cmd string) {
	sc.inputShellMu.Lock()
	sh := sc.inputShell
	if sh == nil && !sc.closed.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if opened, err := sc.backend.OpenService(ctx, "shell:"); err == nil {
			sh = opened
			sc.inputShell = sh
			// Drain output asynchronously so shell stdout pipe never stalls.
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
	// Fallback one-shot ExecShell if persistent shell dropped.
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

// SendPointer translates mouse pointer press/drag/release/wheel events into Android touchscreen gestures.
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

	// Right-click -> Android Back; Middle-click -> Android Home
	if buttonMask&ptrBtnRight != 0 {
		sc.enqueueInputCmd("input keyevent 4")
		return nil
	}
	if buttonMask&ptrBtnMiddle != 0 {
		sc.enqueueInputCmd("input keyevent 3")
		return nil
	}

	// Mouse wheel -> vertical touchscreen swipe at cursor location
	if buttonMask&ptrBtnWheelUp != 0 {
		delta := h / 5
		if delta < 160 {
			delta = 160
		}
		y2 := y + delta
		if h > 0 && y2 >= h {
			y2 = h - 1
		}
		sc.enqueueInputCmd(fmt.Sprintf("input touchscreen swipe %d %d %d %d 140", x, y, x, y2))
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
		sc.enqueueInputCmd(fmt.Sprintf("input touchscreen swipe %d %d %d %d 140", x, y, x, y2))
		return nil
	}

	leftNow := (buttonMask & ptrBtnLeft) != 0
	sc.ptrMu.Lock()
	wasDown := sc.leftDown
	if leftNow && !wasDown {
		sc.leftDown = true
		sc.downX = x
		sc.downY = y
		sc.lastX = x
		sc.lastY = y
		sc.downAt = time.Now()
		sc.ptrMu.Unlock()
		return nil
	}
	if leftNow && wasDown {
		sc.lastX = x
		sc.lastY = y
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
			if durMs >= 480 {
				if durMs > 2000 {
					durMs = 2000
				}
				sc.enqueueInputCmd(fmt.Sprintf("input touchscreen swipe %d %d %d %d %d", x0, y0, x0, y0, durMs))
			} else {
				sc.enqueueInputCmd(fmt.Sprintf("input tap %d %d", x, y))
			}
		} else {
			if durMs < 90 {
				durMs = 90
			} else if durMs > 1500 {
				durMs = 1500
			}
			sc.enqueueInputCmd(fmt.Sprintf("input touchscreen swipe %d %d %d %d %d", x0, y0, x, y, durMs))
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
		sc.enqueueInputCmd(fmt.Sprintf("input keyevent %d", kc))
		return nil
	}
	if keysym >= 0x20 && keysym <= 0x7e {
		ch := string(rune(keysym))
		if ch == " " {
			sc.enqueueInputCmd("input keyevent 62")
		} else {
			sc.enqueueInputCmd("input text " + ShellQuote(ch))
		}
	}
	return nil
}

// SendClipboard sets the remote Android device clipboard and optionally types ASCII/escaped text.
func (sc *ScreenController) SendClipboard(text string) error {
	if text == "" {
		return nil
	}
	// Android 10+ supports `cmd clipboard set-text` or `input text` for direct focused field entry.
	escapedForInput := strings.ReplaceAll(text, " ", "%s")
	cmd := fmt.Sprintf("cmd clipboard set-text %s 2>/dev/null || input text %s", ShellQuote(text), ShellQuote(escapedForInput))
	sc.enqueueInputCmd(cmd)
	sc.appendLog(fmt.Sprintf("Pushed %d chars to device clipboard/input", len([]rune(text))))
	return nil
}

// SendNavAction triggers Android hardware navigation and display actions ("back", "home", "recents",
// "power", "wake", "vol_up", "vol_down", "rotate", "notifications").
func (sc *ScreenController) SendNavAction(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "back", "esc":
		sc.enqueueInputCmd("input keyevent 4")
	case "home":
		sc.enqueueInputCmd("input keyevent 3")
	case "recents", "app_switch":
		sc.enqueueInputCmd("input keyevent 187")
	case "power":
		sc.enqueueInputCmd("input keyevent 26")
	case "wake":
		sc.enqueueInputCmd("input keyevent 224")
	case "sleep":
		sc.enqueueInputCmd("input keyevent 223")
	case "vol_up", "volume_up":
		sc.enqueueInputCmd("input keyevent 24")
	case "vol_down", "volume_down":
		sc.enqueueInputCmd("input keyevent 25")
	case "notifications":
		sc.enqueueInputCmd("cmd statusbar expand-notifications")
	case "rotate":
		nextRot := (sc.rotationStep.Add(1)) % 4
		sc.enqueueInputCmd(fmt.Sprintf("settings put system accelerometer_rotation 0; settings put system user_rotation %d", nextRot))
		sc.appendLog(fmt.Sprintf("Rotated screen orientation to step %d", nextRot))
	default:
		// Allow passing raw keycode e.g. "keycode:82" (MENU)
		if strings.HasPrefix(action, "keycode:") {
			sc.enqueueInputCmd("input keyevent " + strings.TrimPrefix(action, "keycode:"))
		}
	}
	return nil
}

func (sc *ScreenController) Close() error {
	if sc.closed.Swap(true) {
		return nil
	}
	close(sc.stopCh)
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
