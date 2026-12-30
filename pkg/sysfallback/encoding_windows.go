//go:build windows

/**
 * @file encoding_windows.go
 * @brief Zero-CGO Win32 active codepage (`GetACP` / `GetOEMCP` + `MultiByteToWideChar`) decoder
 *        converting legacy local Windows console bytes into UTF-8.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"golang.org/x/sys/windows"
	"unicode/utf16"
	"unsafe"
)

const winMBErrorInvalidChars uintptr = 0x00000008

var (
	encKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGetACP               = encKernel32.NewProc("GetACP")
	procGetOEMCP             = encKernel32.NewProc("GetOEMCP")
	procMultiByteToWideChar  = encKernel32.NewProc("MultiByteToWideChar")
)

func decodeLocalWindowsActiveCodePage(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	acpR, _, _ := procGetACP.Call()
	oemR, _, _ := procGetOEMCP.Call()
	candidates := []uint32{uint32(oemR), uint32(acpR), 936, 950, 932, 1252}
	seen := make(map[uint32]bool, len(candidates))
	for _, cp := range candidates {
		if cp == 0 || cp == 65001 || seen[cp] {
			continue
		}
		seen[cp] = true
		if s, ok := multiByteToUTF8Strict(cp, raw); ok {
			return s, true
		}
	}
	return "", false
}

func multiByteToUTF8Strict(codePage uint32, raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	nCharsR, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		winMBErrorInvalidChars,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	nChars := int(nCharsR)
	if nChars <= 0 {
		return "", false
	}
	wide := make([]uint16, nChars)
	writtenR, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		winMBErrorInvalidChars,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wide[0])),
		uintptr(nChars),
	)
	if int(writtenR) <= 0 {
		return "", false
	}
	return string(utf16.Decode(wide[:int(writtenR)])), true
}
