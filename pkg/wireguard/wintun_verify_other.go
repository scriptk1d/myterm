//go:build !windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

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
