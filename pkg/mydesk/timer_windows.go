//go:build windows

/**
 * @file timer_windows.go
 * @brief Zero-CGO Win32 `winmm.dll` 1ms high-resolution multimedia timer activation (`timeBeginPeriod(1)` / `timeEndPeriod(1)`)
 *        so 60 FPS capture/encode tickers on Windows 10/11 never quantize to coarse 15.625ms (64 Hz) kernel intervals.
 * @ingroup mydesk
 */
package mydesk

import "syscall"

var (
	winmmDLL            = syscall.NewLazyDLL("winmm.dll")
	procTimeBeginPeriod = winmmDLL.NewProc("timeBeginPeriod")
	procTimeEndPeriod   = winmmDLL.NewProc("timeEndPeriod")
)

func beginHighResTimer() {
	if procTimeBeginPeriod.Find() == nil {
		_, _, _ = procTimeBeginPeriod.Call(1)
	}
}

func endHighResTimer() {
	if procTimeEndPeriod.Find() == nil {
		_, _, _ = procTimeEndPeriod.Call(1)
	}
}
