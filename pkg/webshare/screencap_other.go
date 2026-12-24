//go:build !windows

/**
 * @file screencap_other.go
 * @brief Non-Windows no-op subprocess window attribute helper.
 * @ingroup webshare
 */
package webshare

import "os/exec"

func hideSubprocessWindow(_ *exec.Cmd) {}
