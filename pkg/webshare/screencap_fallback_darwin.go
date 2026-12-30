// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file screencap_fallback_darwin.go
 * @brief macOS fallback CLI screen capture (`/usr/sbin/screencapture -x -C`) and display union bounds
 *        used only when both in-process `ScreenCaptureKit` and `CoreGraphics` return empty frames.
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"os"
	"os/exec"
	"strconv"
	"time"

	"myterm/pkg/sysfallback"
)

func discoverPlatformFallbackMonitors(_ context.Context) []HostDisplay {
	return nil
}

func (c *HostScreenCapturer) tryPlatformDisplayServerCapture(_ string, _ image.Rectangle, _ image.Point, _ string, _ bool) (DesktopCaptureResult, bool, error) {
	return DesktopCaptureResult{}, false, nil
}

func (c *HostScreenCapturer) resolvePlatformFallbackBounds(targetKey string, crop image.Rectangle, orig image.Point) (image.Rectangle, image.Point) {
	if crop.Dx() > 0 && crop.Dy() > 0 {
		return crop, crop.Min
	}
	if targetKey == "all" {
		var union image.Rectangle
		for _, m := range c.Displays() {
			if m.Bounds.Dx() > 0 && m.Bounds.Dy() > 0 {
				if union.Empty() {
					union = m.Bounds
				} else {
					union = union.Union(m.Bounds)
				}
			}
		}
		if !union.Empty() {
			return union, union.Min
		}
	}
	return image.Rectangle{}, orig
}

func tryCaptureWaylandGrimJPEG(_ image.Rectangle, _ int) ([]byte, int, int, error) {
	return nil, 0, 0, fmt.Errorf("wayland grim unavailable on darwin")
}

func (c *HostScreenCapturer) capturePlatformCLIFallback(_ string, _ int, targetKey string, _ image.Rectangle, label string, monIdx int, origin image.Point) (*image.RGBA, []byte, int, int, image.Point, string, error) {
	jpg, w, h, mErr := captureMacOSScreenJPEG(monIdx, targetKey == "all")
	if mErr == nil && len(jpg) > 0 {
		return nil, jpg, w, h, origin, label, nil
	}
	return nil, nil, 0, 0, origin, label, mErr
}

func captureMacOSScreenJPEG(monitorIdx int, allScreens bool) ([]byte, int, int, error) {
	tmpFile, cleanupTmp, tmpErr := createPrivateCaptureTempFile("capture.jpg")
	if tmpErr != nil {
		return nil, 0, 0, tmpErr
	}
	defer cleanupTmp()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	args := []string{"-x", "-C", "-t", "jpg"}
	if !allScreens && monitorIdx >= 0 {
		args = append(args, "-D", strconv.Itoa(monitorIdx+1))
	}
	args = append(args, tmpFile)

	scBin, ok := sysfallback.LookupHostBinary("screencapture")
	if !ok {
		scBin = "/usr/sbin/screencapture"
	}
	cmd := exec.CommandContext(ctx, scBin, args...)
	sysfallback.HideSubprocessWindow(cmd)
	if err := cmd.Run(); err != nil {
		return nil, 0, 0, err
	}
	raw, err := os.ReadFile(tmpFile)
	if err != nil || len(raw) == 0 {
		return nil, 0, 0, fmt.Errorf("screencapture produced empty output")
	}
	cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(raw))
	if cErr != nil {
		return raw, 1920, 1080, nil
	}
	return raw, cfg.Width, cfg.Height, nil
}
