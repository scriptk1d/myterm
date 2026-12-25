//go:build !windows

// Copyright (c) 2026 scriptk1d. MIT NO Anthropic License.

package autostart

func defaultNativeWindowsRegistry() WinRegistryBackend {
	return nil
}
