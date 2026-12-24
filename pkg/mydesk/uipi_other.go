//go:build !windows

/**
 * @file uipi_other.go
 * @brief Non-Windows stubs for Windows UIPI foreground inspection and UAC elevated helper launching.
 * @ingroup mydesk
 */
package mydesk

import (
	"errors"
	"os"
	"runtime"
)

func hostOSName() string {
	return runtime.GOOS
}

// IsCurrentProcessElevated reports whether the current POSIX process runs as `euid == 0`.
func IsCurrentProcessElevated() bool {
	return os.Geteuid() == 0
}

// DetectForegroundUIPIBlock always returns `(false, "")` on non-Windows platforms (UIPI is Win32-specific).
func DetectForegroundUIPIBlock() (blocked bool, windowTitle string) {
	return false, ""
}

// LaunchElevatedUACAgentProcess is only applicable on Windows hosts.
func LaunchElevatedUACAgentProcess(_, _ string) error {
	return errors.New("windows UAC elevation helper is only supported on Windows hosts")
}
