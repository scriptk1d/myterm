//go:build !windows

/**
 * @file win_usertoken_other.go
 * @brief Non-Windows user-context pass-through stubs matching `win_usertoken_windows.go`.
 * @ingroup mydesk
 */
package mydesk

import (
	"os"
	"os/exec"
	"strings"
	"time"
)

// EffectiveInteractiveUserHomeDir returns `os.UserHomeDir()` on POSIX platforms.
func EffectiveInteractiveUserHomeDir() string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return home
	}
	return DefaultSandboxedShareDir()
}

// EffectiveInteractiveUserTempDir returns empty on POSIX platforms (standard `DefaultSandboxedShareDir` is used).
func EffectiveInteractiveUserTempDir() string {
	return ""
}

// RunAsInteractiveDesktopUser executes `fn` directly on POSIX platforms (where MyDesk Host already runs as the desktop user).
func RunAsInteractiveDesktopUser(fn func()) error {
	if fn != nil {
		fn()
	}
	return nil
}

// PrepareInteractiveUserShellOptions returns standard process environment and working directory on POSIX platforms.
func PrepareInteractiveUserShellOptions(preferredDir string) (userToken uintptr, env []string, workDir string, closeFn func()) {
	workDir = strings.TrimSpace(preferredDir)
	if workDir == "" {
		workDir = EffectiveInteractiveUserHomeDir()
	}
	return 0, append([]string{}, os.Environ()...), workDir, func() {}
}

func applyCmdUserToken(_ *exec.Cmd, _ uintptr) {}

// RunHelperAsInteractiveDesktopUser is not needed on POSIX platforms.
func RunHelperAsInteractiveDesktopUser(_ []string, _ []byte, _ time.Duration) ([]byte, bool, error) {
	return nil, false, nil
}
