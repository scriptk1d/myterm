//go:build windows

/**
 * @file win_desktop_switch_windows.go
 * @brief Zero-CGO Win32 input desktop tracker (`OpenInputDesktop`, `GetThreadDesktop`, `GetUserObjectInformationW`,
 *        `SetThreadDesktop`, `CloseDesktop`) enabling seamless screen capture across user (`Default`), lock-screen
 *        (`Winlogon`), and UAC Secure Desktop transitions without `ERROR_BUSY (170)` handle collisions.
 * @ingroup webshare
 */
package webshare

import (
	"golang.org/x/sys/windows"
	"errors"
	"syscall"
	"unsafe"
)

const (
	winUOIName uintptr = 2

	// Full desktop access mask for screen capture and thread desktop binding (`DESKTOP_READOBJECTS` through `DESKTOP_SWITCHDESKTOP`).
	winDesktopCaptureAllAccess uintptr = 0x01FF
	winDesktopCaptureMinAccess uintptr = 0x0001 | 0x0080 | 0x0100 // READOBJECTS | WRITEOBJECTS | SWITCHDESKTOP
)

var (
	deskKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procOpenInputDesktop         = u32DLL.NewProc("OpenInputDesktop")
	procGetThreadDesktop         = u32DLL.NewProc("GetThreadDesktop")
	procSetThreadDesktop         = u32DLL.NewProc("SetThreadDesktop")
	procCloseDesktop             = u32DLL.NewProc("CloseDesktop")
	procGetUserObjectInformation = u32DLL.NewProc("GetUserObjectInformationW")
	procGetCurrentThreadID       = deskKernel32.NewProc("GetCurrentThreadId")
)

// InputDesktopProbe describes the currently active Windows input desktop (`"Default"`, `"Winlogon"`, etc.)
// and whether the calling OS thread has permission to open and bind to it.
type InputDesktopProbe struct {
	Name       string
	Accessible bool
	IsWinlogon bool
	Switched   bool
	Err        error
}

func queryDesktopHandleName(hDesk uintptr) string {
	if hDesk == 0 {
		return ""
	}
	var buf [128]uint16
	var needed uint32
	r, _, _ := procGetUserObjectInformation.Call(
		hDesk,
		winUOIName,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:])
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// ProbeActiveInputDesktopReadOnly inspects the active Win32 input desktop without mutating the current thread's desktop binding.
func ProbeActiveInputDesktopReadOnly() InputDesktopProbe {
	hDesk, _, openErr := procOpenInputDesktop.Call(0, 0, winDesktopCaptureMinAccess)
	if hDesk == 0 {
		isDenied := errors.Is(openErr, syscall.ERROR_ACCESS_DENIED)
		return InputDesktopProbe{
			Accessible: false,
			IsWinlogon: isDenied,
			Err:        openErr,
		}
	}
	defer procCloseDesktop.Call(hDesk)

	name := queryDesktopHandleName(hDesk)
	return InputDesktopProbe{
		Name:       name,
		Accessible: true,
		IsWinlogon: equalFoldASCII(name, "Winlogon"),
	}
}

// SyncThreadToActiveInputDesktop binds the current OS thread (caller MUST hold `runtime.LockOSThread()`)
// to the active Win32 input desktop (`Default` or `Winlogon`). When a desktop switch is required,
// `beforeSwitchRelease` is invoked BEFORE `SetThreadDesktop` so cached GDI DCs and DXGI swapchains from
// the previous desktop are freed first, preventing Win32 `ERROR_BUSY (170)`.
func SyncThreadToActiveInputDesktop(prevBoundName string, beforeSwitchRelease func()) InputDesktopProbe {
	hDesk, _, openErr := procOpenInputDesktop.Call(0, 0, winDesktopCaptureAllAccess)
	if hDesk == 0 {
		hDesk, _, openErr = procOpenInputDesktop.Call(0, 0, winDesktopCaptureMinAccess)
	}
	if hDesk == 0 {
		isDenied := errors.Is(openErr, syscall.ERROR_ACCESS_DENIED)
		return InputDesktopProbe{
			Accessible: false,
			IsWinlogon: isDenied,
			Err:        openErr,
		}
	}
	defer procCloseDesktop.Call(hDesk)

	activeName := queryDesktopHandleName(hDesk)
	isWinlogon := equalFoldASCII(activeName, "Winlogon")

	tid, _, _ := procGetCurrentThreadID.Call()
	curThreadDesk, _, _ := procGetThreadDesktop.Call(tid)
	curThreadName := queryDesktopHandleName(curThreadDesk)

	needSwitch := false
	if activeName != "" {
		if !equalFoldASCII(activeName, curThreadName) {
			needSwitch = true
		} else if prevBoundName != "" && !equalFoldASCII(activeName, prevBoundName) {
			needSwitch = true
		}
	} else if curThreadDesk == 0 {
		needSwitch = true
	}

	if !needSwitch {
		return InputDesktopProbe{
			Name:       activeName,
			Accessible: true,
			IsWinlogon: isWinlogon,
			Switched:   false,
		}
	}

	if beforeSwitchRelease != nil {
		beforeSwitchRelease()
	}

	r, _, setErr := procSetThreadDesktop.Call(hDesk)
	if r == 0 {
		return InputDesktopProbe{
			Name:       activeName,
			Accessible: false,
			IsWinlogon: isWinlogon,
			Switched:   false,
			Err:        setErr,
		}
	}
	return InputDesktopProbe{
		Name:       activeName,
		Accessible: true,
		IsWinlogon: isWinlogon,
		Switched:   true,
	}
}
