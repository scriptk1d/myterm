//go:build !windows

/**
 * @file square_corners_other.go
 * @brief No-op square window corner hook for Linux/Wayland/X11 and macOS platforms.
 * @ingroup app_entry
 */
package main

import mygo "github.com/scriptk1d/nothing/desktop"

// enforceNativeSquareCorners is a no-op outside Windows (Linux uses Theme.SetGTKCSS at priorityUser=800).
func enforceNativeSquareCorners(_ *mygo.Window) {}
