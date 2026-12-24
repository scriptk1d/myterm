//go:build !linux || (!amd64 && !arm64)

/**
 * @file pipewire_purego_stub.go
 * @brief Non-Linux stub for native `libpipewire-0.3.so.0` `purego` video stream reader.
 * @ingroup webshare
 */
package webshare

import "fmt"

func startNativePipeWireCapturer(_ *waylandPortalCapturer, _ int, _ uint32, _ int) (func(), error) {
	return nil, fmt.Errorf("native libpipewire purego reader only supported on linux amd64/arm64")
}
