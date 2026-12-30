//go:build windows

/**
 * @file device_id_windows.go
 * @brief Zero-CGO native Win32 Registry (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`) machine UUID reader.
 * @ingroup mydesk
 */
package mydesk

import (
	"golang.org/x/sys/windows"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkeyLocalMachine       = uintptr(0x80000002)
	keyQueryValue          = 0x0001
	keyWow6464Key          = 0x0100
)

var (
	advapi32RegDLL         = windows.NewLazySystemDLL("advapi32.dll")
	procRegOpenKeyExW      = advapi32RegDLL.NewProc("RegOpenKeyExW")
	procRegQueryValueExW   = advapi32RegDLL.NewProc("RegQueryValueExW")
	procRegCloseKey        = advapi32RegDLL.NewProc("RegCloseKey")
)

func readPlatformMachineUUID() string {
	subKey, err := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	if err != nil {
		return ""
	}
	valName, err := syscall.UTF16PtrFromString("MachineGuid")
	if err != nil {
		return ""
	}

	var hKey uintptr
	r0, _, _ := procRegOpenKeyExW.Call(
		hkeyLocalMachine,
		uintptr(unsafe.Pointer(subKey)),
		0,
		uintptr(keyQueryValue|keyWow6464Key),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r0 != 0 || hKey == 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)

	var buf [128]uint16
	bufBytes := uint32(len(buf) * 2)
	var valType uint32
	r1, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufBytes)),
	)
	if r1 != 0 {
		return ""
	}
	guid := strings.TrimSpace(syscall.UTF16ToString(buf[:]))
	if len(guid) >= 8 {
		return "win-machine-guid:" + strings.ToLower(guid)
	}
	return ""
}
