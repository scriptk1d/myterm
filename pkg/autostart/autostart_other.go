//go:build !windows

// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

package autostart

func defaultNativeWindowsRegistry() WinRegistryBackend {
	return nil
}
