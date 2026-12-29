// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !windows && !darwin && !linux

/**
 * @file file_clipboard_other.go
 * @brief Fallback OS file clipboard stub on non-Windows/macOS/Linux platforms.
 * @ingroup mydesk
 */
package mydesk

import "errors"

func hostOSClipboardSequenceNumber() (uint32, bool) {
	return 0, false
}

func defaultClipboardStageShareDir() string {
	return DefaultSandboxedShareDir()
}

// RunUserClipboardHelperCLI is a Windows-only user-session clipboard helper stub.
func RunUserClipboardHelperCLI(_ string) error {
	return nil
}

// SetHostOSClipboardFiles validates non-empty paths and acts as a safe no-op on unsupported OS targets.
func SetHostOSClipboardFiles(paths []string) error {
	if len(normalizeLocalClipboardPaths(paths)) == 0 {
		return errors.New("file clipboard: empty file list")
	}
	return nil
}

// ReadHostOSClipboardFiles returns an empty file list on unsupported OS targets.
func ReadHostOSClipboardFiles() ([]string, error) {
	return nil, nil
}
