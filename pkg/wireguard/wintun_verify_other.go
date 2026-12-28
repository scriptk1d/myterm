//go:build !windows

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file wintun_verify_other.go
 * @brief Non-Windows stubs for Wintun Authenticode and staging directory ACL helpers.
 * @ingroup wireguard
 */
package wireguard

import "os"

func verifyWintunAuthenticodeOS(_ string) error {
	return nil
}

func hardenStagingDirACLOS(dirPath string) error {
	return os.Chmod(dirPath, 0o700)
}
