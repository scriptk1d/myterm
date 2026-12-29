// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !darwin && !linux

/**
 * @file screencap_fallback_other.go
 * @brief Non-macOS/Linux fallback screen capture stubs (Windows uses in-process DXGI/GDI `nativePlatformGrabber`).
 * @ingroup webshare
 */
package webshare

import (
	"context"
	"fmt"
	"image"
)

func discoverPlatformFallbackMonitors(_ context.Context) []HostDisplay {
	return nil
}

func (c *HostScreenCapturer) tryPlatformDisplayServerCapture(_ string, _ image.Rectangle, _ image.Point, _ string, _ bool) (DesktopCaptureResult, bool, error) {
	return DesktopCaptureResult{}, false, nil
}

func (c *HostScreenCapturer) resolvePlatformFallbackBounds(_ string, _ image.Rectangle, orig image.Point) (image.Rectangle, image.Point) {
	return image.Rectangle{}, orig
}

func tryCaptureWaylandGrimJPEG(_ image.Rectangle, _ int) ([]byte, int, int, error) {
	return nil, 0, 0, fmt.Errorf("wayland grim unavailable on this platform")
}

func (c *HostScreenCapturer) capturePlatformCLIFallback(_ string, _ int, _ string, _ image.Rectangle, label string, _ int, origin image.Point) (*image.RGBA, []byte, int, int, image.Point, string, error) {
	return nil, nil, 0, 0, origin, label, fmt.Errorf("no desktop display available")
}
