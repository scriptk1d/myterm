//go:build !windows

/**
 * @file proc_other.go
 * @brief Non-Windows no-op stub for `HideSubprocessWindow`.
 * @ingroup sysfallback
 */
package sysfallback

import "os/exec"

// HideSubprocessWindow is a no-op on non-Windows platforms.
func HideSubprocessWindow(_ *exec.Cmd) {}
