//go:build !windows && !(darwin && (amd64 || arm64))

/**
 * @file win_gdi_stub.go
 * @brief Non-Windows / non-macOS stub for `nativePlatformGrabber` (Linux/BSD uses native X11 / Wayland PipeWire).
 * @ingroup webshare
 */
package webshare

import "image"

func discoverNativePlatformMonitors() []HostDisplay { return nil }

type nativePlatformGrabber struct{}

func (g *nativePlatformGrabber) Close() {}

func (g *nativePlatformGrabber) CaptureRGBA(_ string, _ image.Rectangle) (*image.RGBA, image.Point, bool, error) {
	return nil, image.Point{}, false, nil
}

func (g *nativePlatformGrabber) CaptureEx(_ string, _ image.Rectangle, _ bool) (DesktopCaptureResult, bool, error) {
	return DesktopCaptureResult{}, false, nil
}
