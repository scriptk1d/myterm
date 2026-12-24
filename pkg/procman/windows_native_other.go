//go:build !windows

/**
 * @file windows_native_other.go
 * @brief Non-Windows stub for `CollectLocalWindowsNativeSnapshot`.
 * @ingroup procman
 */
package procman

import "errors"

// CollectLocalWindowsNativeSnapshot returns an unsupported error on non-Windows platforms.
func CollectLocalWindowsNativeSnapshot() (Snapshot, error) {
	return Snapshot{}, errors.New("procman: native Win32 collector is only available on Windows")
}
