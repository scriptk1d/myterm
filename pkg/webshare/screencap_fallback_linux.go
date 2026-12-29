// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build linux

/**
 * @file screencap_fallback_linux.go
 * @brief Linux X11 (`xrandr` / X11 Root Window) and Wayland CLI (`grim` / `gnome-screenshot`)
 *        monitor discovery and fallback screen capture routines for `pkg/webshare`.
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

func discoverPlatformFallbackMonitors(ctx context.Context) []HostDisplay {
	disp := strings.TrimSpace(os.Getenv("DISPLAY"))
	if disp == "" {
		return nil
	}
	if path, err := exec.LookPath("xrandr"); err == nil {
		cmd := exec.CommandContext(ctx, path, "--query")
		sysfallback.HideSubprocessWindow(cmd)
		if raw, err := cmd.Output(); err == nil {
			if mons := ParseXrandrMonitors(string(raw)); len(mons) > 0 {
				return mons
			}
		}
	}
	var g x11DesktopGrabber
	defer g.Close()
	if w, h, err := g.RootBounds(disp); err == nil && w > 0 && h > 0 {
		return []HostDisplay{{
			ID:      "screen:0",
			Index:   0,
			Name:    disp,
			Bounds:  image.Rect(0, 0, w, h),
			Primary: true,
		}}
	}
	return nil
}

func (c *HostScreenCapturer) tryPlatformDisplayServerCapture(targetKey string, crop image.Rectangle, origin image.Point, label string, separateCursor bool) (DesktopCaptureResult, bool, error) {
	if IsWaylandSession() {
		return DesktopCaptureResult{}, false, nil
	}
	x11Disp := strings.TrimSpace(os.Getenv("DISPLAY"))
	if x11Disp == "" {
		return DesktopCaptureResult{}, false, nil
	}
	useCrop := crop
	if targetKey == "all" {
		useCrop = image.Rectangle{}
		origin = image.Point{}
	}
	img, cur, xErr := c.x11.CaptureEx(x11Disp, useCrop, separateCursor)
	if xErr != nil || img == nil {
		return DesktopCaptureResult{}, false, nil
	}
	b := img.Bounds()
	logicalBounds := image.Rect(origin.X, origin.Y, origin.X+b.Dx(), origin.Y+b.Dy())
	if useCrop.Dx() > 0 && useCrop.Dy() > 0 {
		logicalBounds = useCrop
		origin = useCrop.Min
	}
	return DesktopCaptureResult{
		RGBA:          img,
		Width:         b.Dx(),
		Height:        b.Dy(),
		Origin:        origin,
		LogicalBounds: logicalBounds,
		Title:         label,
		Backend:       "x11",
		Cursor:        cur,
	}, true, nil
}

func (c *HostScreenCapturer) resolvePlatformFallbackBounds(_ string, _ image.Rectangle, orig image.Point) (image.Rectangle, image.Point) {
	return image.Rectangle{}, orig
}

func (c *HostScreenCapturer) capturePlatformCLIFallback(_ string, jpegQuality int, targetKey string, crop image.Rectangle, label string, _ int, origin image.Point) (*image.RGBA, []byte, int, int, image.Point, string, error) {
	outOrigin := origin
	var xErr error
	if x11Disp := strings.TrimSpace(os.Getenv("DISPLAY")); x11Disp != "" {
		useCrop := crop
		if targetKey == "all" {
			useCrop = image.Rectangle{}
			outOrigin = image.Point{}
		}
		img, err := c.x11.Capture(x11Disp, useCrop)
		if err == nil && img != nil {
			b := img.Bounds()
			return img, nil, b.Dx(), b.Dy(), outOrigin, label, nil
		}
		xErr = err
	}

	jpg, w, h, lErr := captureWaylandOrCLIScreenJPEG(crop, jpegQuality)
	if lErr == nil && len(jpg) > 0 {
		return nil, jpg, w, h, outOrigin, label, nil
	}
	if xErr != nil {
		return nil, nil, 0, 0, outOrigin, label, xErr
	}
	return nil, nil, 0, 0, outOrigin, label, lErr
}

func tryCaptureWaylandGrimJPEG(crop image.Rectangle, quality int) ([]byte, int, int, error) {
	grimPath, err := exec.LookPath("grim")
	if err != nil || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return nil, 0, 0, fmt.Errorf("grim unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	args := []string{"-c", "-t", "jpeg", "-q", strconv.Itoa(quality)}
	if crop.Dx() > 0 && crop.Dy() > 0 {
		args = append(args, "-g", fmt.Sprintf("%d,%d %dx%d", crop.Min.X, crop.Min.Y, crop.Dx(), crop.Dy()))
	}
	args = append(args, "-")
	gCmd := exec.CommandContext(ctx, grimPath, args...)
	sysfallback.HideSubprocessWindow(gCmd)
	raw, gErr := gCmd.Output()
	if gErr != nil || len(raw) == 0 {
		return nil, 0, 0, fmt.Errorf("grim failed: %v", gErr)
	}
	cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(raw))
	if cErr != nil {
		return nil, 0, 0, cErr
	}
	return raw, cfg.Width, cfg.Height, nil
}

func captureWaylandOrCLIScreenJPEG(crop image.Rectangle, quality int) ([]byte, int, int, error) {
	if raw, w, h, gErr := tryCaptureWaylandGrimJPEG(crop, quality); gErr == nil {
		return raw, w, h, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if gsPath, err := exec.LookPath("gnome-screenshot"); err == nil {
		tmpPNG := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-gscap-%d.png", time.Now().UnixNano()))
		defer os.Remove(tmpPNG)
		gsCmd := exec.CommandContext(ctx, gsPath, "-p", "-f", tmpPNG)
		sysfallback.HideSubprocessWindow(gsCmd)
		if err := gsCmd.Run(); err == nil {
			if rawPNG, rErr := os.ReadFile(tmpPNG); rErr == nil {
				if img, dErr := png.Decode(bytes.NewReader(rawPNG)); dErr == nil {
					var buf bytes.Buffer
					if eErr := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); eErr == nil {
						b := img.Bounds()
						return buf.Bytes(), b.Dx(), b.Dy(), nil
					}
				}
			}
		}
	}

	return nil, 0, 0, fmt.Errorf("no physical X11 or Wayland desktop display available")
}
