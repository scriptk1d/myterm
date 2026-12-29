// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

package mydesk

import (
	"context"
	"image"
	"image/color"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeAndRankMacDisplayModesAndSelection(t *testing.T) {
	raw := []RawMacDisplayMode{
		// Blurry 1x LoDPI 1512x982
		{Index: 0, LogicalW: 1512, LogicalH: 982, PixelW: 1512, PixelH: 982, RefreshHz: 60, IOFlags: macDisplayModeValidFlag, IsUsable: true},
		// Native 2x Retina HiDPI 1512x982 (backing 3024x1964 @ 120Hz ProMotion)
		{Index: 1, LogicalW: 1512, LogicalH: 982, PixelW: 3024, PixelH: 1964, RefreshHz: 120, IOFlags: macDisplayModeValidFlag | macDisplayModeSafeFlag, IsUsable: true},
		// Native 2x Retina HiDPI 1512x982 @ 60Hz (lower refresh duplicate)
		{Index: 2, LogicalW: 1512, LogicalH: 982, PixelW: 3024, PixelH: 1964, RefreshHz: 60, IOFlags: macDisplayModeValidFlag, IsUsable: true},
		// Scaled 2x Retina HiDPI "More Space" 1800x1169 (backing 3600x2338)
		{Index: 3, LogicalW: 1800, LogicalH: 1169, PixelW: 3600, PixelH: 2338, RefreshHz: 120, IOFlags: macDisplayModeValidFlag, IsUsable: true},
		// Interlaced invalid mode (must be filtered out)
		{Index: 4, LogicalW: 1920, LogicalH: 1080, PixelW: 3840, PixelH: 2160, RefreshHz: 60, IOFlags: macDisplayModeValidFlag | macDisplayModeInterlacedFlag, IsUsable: true},
	}

	modes := NormalizeAndRankMacDisplayModes(raw)
	if len(modes) != 3 {
		t.Fatalf("expected 3 deduplicated usable modes, got %d: %+v", len(modes), modes)
	}
	if !modes[0].HiDPI || modes[0].Width != 1800 || modes[0].PixelWidth != 3600 {
		t.Fatalf("expected top-ranked mode to be 1800x1169 HiDPI (3600x2338), got %+v", modes[0])
	}
	if !modes[1].HiDPI || modes[1].Width != 1512 || modes[1].PixelWidth != 3024 || !strings.Contains(modes[1].Label, "HiDPI 2x") {
		t.Fatalf("expected second mode to be 1512x982 HiDPI 2x (3024x1964), got %+v", modes[1])
	}
	if modes[2].HiDPI || modes[2].Width != 1512 || modes[2].PixelWidth != 1512 {
		t.Fatalf("expected 1x LoDPI mode ranked after HiDPI modes, got %+v", modes[2])
	}

	// Selecting logical 1512x982 MUST pick Index 1 (2x Retina 3024x1964 @ 120Hz), never Index 0 (1x) or Index 2 (60Hz)!
	idx, ok := SelectBestMacDisplayModeIndex(raw, 1512, 982)
	if !ok || idx != 1 {
		t.Fatalf("SelectBestMacDisplayModeIndex(1512, 982) = (%d, %v), want (1, true)", idx, ok)
	}

	// Selecting exact backing 3024x1964 also selects Index 1 cleanly
	idx, ok = SelectBestMacDisplayModeIndex(raw, 3024, 1964)
	if !ok || idx != 1 {
		t.Fatalf("SelectBestMacDisplayModeIndex(3024, 1964) = (%d, %v), want (1, true)", idx, ok)
	}
}

func TestRetinaHiDPITelemetryAndModeSwitchOverE2EE(t *testing.T) {
	var curLogW, curLogH atomic.Int32
	var curPhysW, curPhysH atomic.Int32
	curLogW.Store(756)
	curLogH.Store(490)
	curPhysW.Store(1512)
	curPhysH.Store(980)

	var lastInjX, lastInjY atomic.Int32
	mockInp := &recordingRetinaInjector{
		onMove: func(gx, gy int) {
			lastInjX.Store(int32(gx))
			lastInjY.Store(int32(gy))
		},
	}

	var frameMu sync.Mutex
	var cachedImg *image.RGBA

	host := NewHostServer()
	addr, err := host.Start(HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "882-410-200",
		AccessPassword: "Retina#2026",
		AllowInput:     true,
		TargetFPS:      20,
		DisableUDP:     true,
		CustomInput:    mockInp,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			pw, ph := int(curPhysW.Load()), int(curPhysH.Load())
			frameMu.Lock()
			if cachedImg == nil || cachedImg.Bounds().Dx() != pw || cachedImg.Bounds().Dy() != ph {
				cachedImg = image.NewRGBA(image.Rect(0, 0, pw, ph))
				cachedImg.SetRGBA(pw/2, ph/2, color.RGBA{R: 40, G: 120, B: 220, A: 255})
			}
			img := cachedImg
			frameMu.Unlock()
			return img, nil, pw, ph, nil
		},
		CustomLogicalSize: func() (int, int) {
			return int(curLogW.Load()), int(curLogH.Load())
		},
		CustomDisplayModes: []ResolutionMode{
			{Width: 900, Height: 580, PixelWidth: 1800, PixelHeight: 1160, HiDPI: true, Label: "900 × 580 (HiDPI 2x · 1800×1160)"},
			{Width: 756, Height: 490, PixelWidth: 1512, PixelHeight: 980, HiDPI: true, Label: "756 × 490 (HiDPI 2x · 1512×980)"},
		},
		CustomDisplayModeSwitcher: func(w, h int) error {
			if w == 900 && h == 580 {
				curLogW.Store(900)
				curLogH.Store(580)
				curPhysW.Store(1800)
				curPhysH.Store(1160)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	hostStr, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)
	cli, err := DialClient(ctx, ClientConfig{
		SessionID: "retina-e2ee",
		Host:      hostStr,
		Port:      portNum,
		Password:  "Retina#2026",
		MaxFPS:    20,
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tel := cli.LiveTelemetry()
		w, h := cli.Resolution()
		if w == 1512 && h == 980 && tel.LogicalWidth == 756 && tel.LogicalHeight == 490 && tel.ScaleFactor == 2.0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	tel := cli.LiveTelemetry()
	if tel.PhysicalWidth != 1512 || tel.PhysicalHeight != 980 || tel.LogicalWidth != 756 || tel.LogicalHeight != 490 || tel.ScaleFactor != 2.0 {
		t.Fatalf("unexpected Retina telemetry: %+v", tel)
	}

	// Send pointer at center of 1512x980 Retina backing stream -> injector maps to logical (378, 245)!
	if err := cli.SendPointer(756, 490, 0); err != nil {
		t.Fatalf("SendPointer: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if lastInjX.Load() == 378 && lastInjY.Load() == 245 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if lastInjX.Load() != 378 || lastInjY.Load() != 245 {
		t.Fatalf("expected Retina 2x pointer mapped to logical (378, 245), got (%d, %d)", lastInjX.Load(), lastInjY.Load())
	}

	// Switch remote macOS HiDPI mode to logical 900x580 -> stream upgrades to 1800x1160 backing pixels!
	if err := cli.SetRemoteHostResolution(900, 580); err != nil {
		t.Fatalf("SetRemoteHostResolution: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		t2 := cli.LiveTelemetry()
		w, h := cli.Resolution()
		if w == 1800 && h == 1160 && t2.LogicalWidth == 900 && t2.LogicalHeight == 580 && t2.ScaleFactor == 2.0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	w, h := cli.Resolution()
	t.Fatalf("timed out waiting for switched Retina 1800x1160 stream; res=[%d %d] tel=%+v", w, h, cli.LiveTelemetry())
}

type recordingRetinaInjector struct {
	mu                 sync.Mutex
	originX, originY   int
	logicalW, logicalH int
	frameW, frameH     int
	onMove             func(gx, gy int)
}

func (r *recordingRetinaInjector) SetCaptureGeometry(ox, oy, lw, lh, fw, fh int) {
	r.mu.Lock()
	r.originX, r.originY = ox, oy
	r.logicalW, r.logicalH = lw, lh
	r.frameW, r.frameH = fw, fh
	r.mu.Unlock()
}

func (r *recordingRetinaInjector) MoveAndButton(x, y int, _ uint8) error {
	r.mu.Lock()
	gx, gy := MapCapturePixelToLogicalPoint(x, y, r.originX, r.originY, r.logicalW, r.logicalH, r.frameW, r.frameH)
	cb := r.onMove
	r.mu.Unlock()
	if cb != nil {
		cb(int(gx), int(gy))
	}
	return nil
}

func (r *recordingRetinaInjector) Key(_ uint32, _ uint16, _ bool) error { return nil }
func (r *recordingRetinaInjector) SpecialCombo(_ string) error          { return nil }
func (r *recordingRetinaInjector) SetClipboard(_ string) error          { return nil }
func (r *recordingRetinaInjector) GetClipboard() (string, error)        { return "", nil }
func (r *recordingRetinaInjector) Close() error                         { return nil }
