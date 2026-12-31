//go:build windows

/**
 * @file square_corners_windows.go
 * @brief Win32 DWMWA_WINDOW_CORNER_PREFERENCE square corner attribute hook for Windows 11.
 * @ingroup app_entry
 */
package main

import (
	"syscall"
	"unsafe"

	mygo "github.com/scriptk1d/nothing/desktop"
)

var (
	dwmapiDLL               = syscall.NewLazyDLL("dwmapi.dll")
	procDwmSetWindowAttrWin = dwmapiDLL.NewProc("DwmSetWindowAttribute")
)

const (
	dwmwaWindowCornerPreference = 33
	dwmwcpDoNotRound            = 1 // DWM_WINDOW_CORNER_PREFERENCE: DWMWCP_DONOTROUND (crisp 90-degree corners)
)

// enforceNativeSquareCorners instructs Windows 11 DWM not to round the top-level window corners,
// while preserving native resize borders and Windows 11 Snap Layouts on the custom maximize button.
func enforceNativeSquareCorners(win *mygo.Window) {
	if win == nil {
		return
	}
	mygo.RunOnMain(func() {
		hwnd := win.NativeHandle()
		if hwnd == 0 {
			return
		}
		pref := int32(dwmwcpDoNotRound)
		_, _, _ = procDwmSetWindowAttrWin.Call(
			hwnd,
			dwmwaWindowCornerPreference,
			uintptr(unsafe.Pointer(&pref)),
			4,
		)
	})
}
