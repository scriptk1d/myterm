//go:build !linux || (!amd64 && !arm64)

/**
 * @file gstreamer_purego_stub.go
 * @brief Non-Linux stub for native `libgstreamer-1.0.so.0` `purego` fallback reader.
 * @ingroup webshare
 */
package webshare

import "fmt"

func startNativeGStreamerPipeWireCapturer(_ *waylandPortalCapturer, _ int, _ uint32, _ int) (func(), error) {
	return nil, fmt.Errorf("native libgstreamer purego reader only supported on linux amd64/arm64")
}
