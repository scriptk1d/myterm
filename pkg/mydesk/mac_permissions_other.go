// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !darwin

/**
 * @file mac_permissions_other.go
 * @brief Non-macOS stubs for Darwin TCC Screen Recording and Accessibility permission helpers in `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

// DefaultMacAppBundleID is the canonical macOS bundle identifier declared in `mygo.json`.
const DefaultMacAppBundleID = "io.github.scriptk1d.myterm"

// MacPermissionStatus summarizes the live in-process macOS TCC authorization state of the running binary.
type MacPermissionStatus struct {
	Supported              bool
	ScreenRecordingGranted bool
	AccessibilityGranted   bool
	HasRedactedPeerWindows bool
	InAppBundle            bool
	BundleID               string
	AppBundlePath          string
}

// MacAccessibilityGranted reports true on non-macOS platforms.
func MacAccessibilityGranted() bool { return true }

// PromptMacAccessibilityDialog reports true on non-macOS platforms.
func PromptMacAccessibilityDialog() bool { return true }

// QueryMacPermissionStatus returns a healthy unsupported stub on non-macOS platforms.
func QueryMacPermissionStatus() MacPermissionStatus {
	return MacPermissionStatus{
		Supported:              false,
		ScreenRecordingGranted: true,
		AccessibilityGranted:   true,
		BundleID:               DefaultMacAppBundleID,
	}
}

// EnsureMacHostPermissionsRegisteredOnce is a no-op on non-macOS platforms.
func EnsureMacHostPermissionsRegisteredOnce(_ bool) {}

// OpenMacPrivacySettings is a no-op on non-macOS platforms.
func OpenMacPrivacySettings(_ string) error { return nil }

// RequestMacScreenRecordingPermission reports true on non-macOS platforms.
func RequestMacScreenRecordingPermission() bool { return true }

// RequestMacAccessibilityPermission reports true on non-macOS platforms.
func RequestMacAccessibilityPermission() bool { return true }

// ResetMacTCCPermissions is a no-op on non-macOS platforms.
func ResetMacTCCPermissions(_, _ bool) error { return nil }

// RelaunchMacAppBundle is a no-op on non-macOS platforms.
func RelaunchMacAppBundle() error { return nil }
