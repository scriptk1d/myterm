//go:build !linux && !windows && !darwin

/**
 * @file input_other.go
 * @brief Fallback no-op OS input injector for unsupported targets so `CGO_ENABLED=0` builds remain portable.
 * @ingroup mydesk
 */
package mydesk

// NewOSInputInjector returns an in-memory recorder fallback on platforms without a native OS HID backend.
func NewOSInputInjector(_ string) InputInjector {
	return NewMemoryInputRecorder()
}
