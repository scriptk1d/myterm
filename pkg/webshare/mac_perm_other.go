// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !darwin || (!amd64 && !arm64)

/**
 * @file mac_perm_other.go
 * @brief Non-macOS stubs for macOS TCC Screen Recording preflight helpers in `pkg/webshare`.
 * @ingroup webshare
 */
package webshare

// MacScreenRecordingGranted reports true on non-macOS platforms where Darwin TCC does not apply.
func MacScreenRecordingGranted() bool { return true }

// RequestMacScreenRecordingAccess is a no-op returning true on non-macOS platforms.
func RequestMacScreenRecordingAccess() bool { return true }

// MacHasRedactedPeerWindows reports false on non-macOS platforms.
func MacHasRedactedPeerWindows() bool { return false }
