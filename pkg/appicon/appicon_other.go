//go:build !linux || (!amd64 && !arm64)

/**
 * @file appicon_other.go
 * @brief Platform icon hooks for Windows and macOS (where `win.SetIcon`, `App.Dock.SetIcon`, `.syso`, and `.icns` apply directly).
 * @ingroup app_entry
 */
package appicon

import mygo "github.com/scriptk1d/nothing/desktop"

func bootstrapPlatformAppIcon() {}

func applyPlatformWindowIcon(_ *mygo.Window) {}

// SeedXDGIconAndDesktopEntry is a no-op stub on non-Linux platforms.
func SeedXDGIconAndDesktopEntry(_, _ string) (string, error) { return "", nil }
