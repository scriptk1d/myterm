//go:build windows

/**
 * @file dpi_windows.go
 * @brief Early process-wide Per-Monitor-V2 HiDPI initialization (`init()`) on Windows 10/11
 *        so both the primary `myterm` GUI process and `--mydesk-uac-agent` operate in 1:1 physical
 *        monitor pixel coordinates before any Win32 `HWND` or `GetDC(0)` handle is created.
 * @ingroup app_entry
 */
package main

import "syscall"

func init() {
	u32 := syscall.NewLazyDLL("user32.dll")
	if proc := u32.NewProc("SetProcessDpiAwarenessContext"); proc.Find() == nil {
		// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
		neg4 := ^uintptr(3)
		if r, _, _ := proc.Call(neg4); r != 0 {
			return
		}
	}
	shcore := syscall.NewLazyDLL("shcore.dll")
	if proc := shcore.NewProc("SetProcessDpiAwareness"); proc.Find() == nil {
		// PROCESS_PER_MONITOR_DPI_AWARE = 2
		if r, _, _ := proc.Call(2); r == 0 {
			return
		}
	}
	if proc := u32.NewProc("SetProcessDPIAware"); proc.Find() == nil {
		_, _, _ = proc.Call()
	}
}
