//go:build !windows

/**
 * @file square_corners_other.go
 * @brief No-op square window corner hook for Linux/Wayland/X11 and macOS platforms.
 * @ingroup app_entry
 */
package main

import "github.com/egoist/mygo"

// enforceNativeSquareCorners is a no-op outside Windows (Linux uses Theme.SetGTKCSS at priorityUser=800).
func enforceNativeSquareCorners(_ *mygo.Window) {}
