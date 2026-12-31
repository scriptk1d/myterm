// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file phase71_macos_retina_hidpi_test.go
 * @brief End-to-end verification of macOS Retina / HiDPI 2x backing-pixel remote desktop streaming,
 *        viewer `p.Scale()` DPR-aware `[1:1]` physical-pixel mapping and `"fit"` stream sizing,
 *        Retina HUD badge (`HiDPI 2x · logical pt`), and remote macOS HiDPI mode menu at `1440x900 @ 2x`.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
)

func TestPhase71MacRetinaHiDPICanvasDPRAndResolutionMenuGUI(t *testing.T) {
	// 1. Verify DPR-aware [1:1] (`!scaleToFit`) draw & pointer geometry on a 2.0x Retina viewer (`deviceScale = 2.0`)
	outer := ui.Rect{X: 0, Y: 0, W: 1400, H: 800} // 1400x800 DIPs = 2800x1600 physical screen pixels at 2x DPR
	srcRect, dstRect, panX, panY := ComputeDesktopDrawAndSourceRectWithScale(outer, 2400, 1500, false, 0, 0, 2.0)
	if srcRect.W != 2400 || srcRect.H != 1500 || dstRect.W != 1200 || dstRect.H != 750 || panX != 0 || panY != 0 {
		t.Fatalf("2x DPR [1:1] rect mismatch: src=%+v dst=%+v pan=(%v,%v), want src=2400x1500 dst=1200x750", srcRect, dstRect, panX, panY)
	}
	// Clicking the visual center of `dstRect` (700, 400 DIPs) maps to remote backing pixel (1200, 750) -> logical point (600, 375)!
	rx, ry, _, _, ok := MapDesktopCanvasPointerWithScale(700, 400, 1400, 800, 2400, 1500, 2400, 1500, false, 0, 0, 2.0, false)
	if !ok || rx != 1200 || ry != 750 {
		t.Fatalf("2x DPR [1:1] center pointer mismatch: ok=%v (%d, %d), want (1200, 750)", ok, rx, ry)
	}

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	tt.SetScale(2.0)

	// 2. Verify 4-locale catalog presence for `desk.mydesk_res_logical_1x_fmt`
	for _, loc := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		app.SetLanguage(loc)
		got := fmt.Sprintf(app.TP("desk.mydesk_res_logical_1x_fmt"), 1512, 982)
		if !strings.Contains(got, "1512") || !strings.Contains(got, "982") || strings.Contains(got, "mydesk_res_logical_1x_fmt") {
			t.Fatalf("[%s] invalid desk.mydesk_res_logical_1x_fmt: %q", loc, got)
		}
	}

	// 3. Configure 1440x900 @ 2.0x Retina DPR (`2880x1800` physical framebuffer) Workbench GUI
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(false)
	app.RightDockOpen.Set(false)
	tt.Advance(60 * time.Millisecond)

	recordShot := func(name string) {
		tt.Advance(80 * time.Millisecond)
		_ = savePhase70Shot(t, tt, shotDir, name)
	}

	// Build a crisp synthetic 2400x1500 Retina 2x MacBook desktop frame (logical 1200x750 pt)
	// with fine grid hairlines, a mock macOS window header, and sharp contrast edges.
	var frameOnce sync.Once
	var retinaFrame *image.RGBA
	buildRetinaFrame := func() *image.RGBA {
		frameOnce.Do(func() {
			const pw, ph = 2400, 1500
			img := image.NewRGBA(image.Rect(0, 0, pw, ph))
			for y := 0; y < ph; y++ {
				rCol := uint8(18 + (y*22)/ph)
				gCol := uint8(28 + (y*46)/ph)
				bCol := uint8(54 + (y*64)/ph)
				for x := 0; x < pw; x++ {
					c := color.RGBA{R: rCol, G: gCol, B: bCol, A: 255}
					if x%80 == 0 || y%80 == 0 {
						c = color.RGBA{R: rCol + 14, G: gCol + 18, B: bCol + 24, A: 255}
					}
					img.SetRGBA(x, y, c)
				}
			}
			// Draw a crisp Retina 2x macOS-style window card (480..1920, 260..1240)
			for y := 260; y < 1240; y++ {
				for x := 480; x < 1920; x++ {
					c := color.RGBA{R: 30, G: 32, B: 48, A: 255}
					if y < 324 {
						c = color.RGBA{R: 44, G: 47, B: 68, A: 255}
					} else if x == 480 || x == 1919 || y == 1239 || y == 324 {
						c = color.RGBA{R: 137, G: 180, B: 250, A: 255}
					} else if ((x-540)/4+(y-380)/4)%2 == 0 && x >= 540 && x < 900 && y >= 380 && y < 620 {
						c = color.RGBA{R: 166, G: 227, B: 161, A: 255}
					}
					img.SetRGBA(x, y, c)
				}
			}
			retinaFrame = img
		})
		return retinaFrame
	}

	const hostPass = "RetinaMac2026"
	host := mydesk.NewHostServer()
	hostAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "918-204-512",
		AccessPassword: hostPass,
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		TargetFPS:      20,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := buildRetinaFrame()
			return img, nil, 2400, 1500, nil
		},
		CustomLogicalSize: func() (int, int) {
			return 1200, 750
		},
		CustomDisplayModes: []mydesk.ResolutionMode{
			{Width: 1440, Height: 900, PixelWidth: 2880, PixelHeight: 1800, HiDPI: true, Label: "1440 × 900 (HiDPI 2x · 2880×1800)"},
			{Width: 1200, Height: 750, PixelWidth: 2400, PixelHeight: 1500, HiDPI: true, Label: "1200 × 750 (HiDPI 2x · 2400×1500)"},
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	uri := fmt.Sprintf("mydesk://:%s@%s?transport=tcp", hostPass, hostAddr)
	tabMac := app.OpenProtocolSessionAsync("MacBook-Pro-Retina (918-204-512)", uri, "#06b6d4", ViewModeDesktop, nil, nil)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tabMac.DesktopView != nil {
			syncRemoteDesktopDiagnosticLogs(app, tabMac, tabMac.DesktopView)
		}
		tt.Advance(35 * time.Millisecond)
		if tabMac.DesktopView != nil && strings.Contains(tabMac.DesktopView.ResolutionStr.Peek(), "HiDPI 2x · 1200×750 pt") {
			break
		}
	}
	dv := tabMac.DesktopView
	if dv == nil || !strings.Contains(dv.ResolutionStr.Peek(), "2400×1500 (HiDPI 2x · 1200×750 pt)") {
		var got string
		if dv != nil {
			got = dv.ResolutionStr.Peek()
		}
		t.Fatalf("expected HUD ResolutionStr to report '2400×1500 (HiDPI 2x · 1200×750 pt)', got %q", got)
	}
	if math.Abs(float64(dv.CanvasDeviceScale-2.0)) > 0.01 {
		t.Fatalf("expected CanvasDeviceScale == 2.0 on SetScale(2.0) Retina viewer, got %v", dv.CanvasDeviceScale)
	}

	// Switch viewport to [1:1] -> renders 2400x1500 Retina pixels into 1200x750 DIPs (= 2400x1500 physical pixels!)
	if err := tt.Click(app.TP("desk.scale_1to1")); err != nil {
		t.Fatalf("click [1:1] capsule: %v", err)
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Retina 2x [1:1] Native Backing Resolution Canvas")
	recordShot("01_retina_2x_viewer_1to1_native_sharp.png")

	// Open MyDesk Resolution popover menu -> verify Retina HiDPI OS modes + 1x Logical Bandwidth Saver option
	if err := tt.Click("MyDesk Resolution"); err != nil {
		t.Fatalf("open MyDesk Resolution menu: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if _, ok := tt.Find("* 1200 × 750 (HiDPI 2x · 2400×1500) (OS)"); !ok {
		t.Fatal("expected active '* 1200 × 750 (HiDPI 2x · 2400×1500) (OS)' item in Resolution menu")
	}
	wantLogOpt := "  " + fmt.Sprintf(app.TP("desk.mydesk_res_logical_1x_fmt"), 1200, 750)
	if _, ok := tt.Find(wantLogOpt); !ok {
		t.Fatalf("expected 1x logical bandwidth-saver item %q in Resolution menu", wantLogOpt)
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Retina 2x Resolution Menu Open")
	recordShot("02_retina_2x_resolution_menu_open.png")

	// Click "Fit Viewer Window" inside the Resolution menu -> must push physical 2x dimensions (> 2400 px wide), NOT 1x DIPs!
	fitItem := "  " + app.TP("desk.mydesk_res_fit")
	if err := tt.Click(fitItem); err != nil {
		t.Fatalf("click Fit Viewer Window item %q: %v", fitItem, err)
	}
	tt.Advance(100 * time.Millisecond)
	if dv.LastFitPushW < 2400 || dv.LastFitPushH < 1400 {
		t.Fatalf("expected 2x Retina viewer 'fit' mode to request physical pixels (>= 2400x1400), got %dx%d", dv.LastFitPushW, dv.LastFitPushH)
	}
}
