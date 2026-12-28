//go:build !windows

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file tun_privilege_other.go
 * @brief Non-Windows stubs for Windows UAC wintun installation helpers.
 * @ingroup wireguard
 */
package wireguard

import "errors"

func isCurrentProcessAdminWindows() bool {
	return false
}

// RunElevatedInstallWintun is only supported on Windows.
func RunElevatedInstallWintun(_ string) error {
	return errors.New("elevated wintun installation is only supported on Windows")
}
