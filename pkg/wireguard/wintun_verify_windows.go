//go:build windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wintun_verify_windows.go
 * @brief Windows Authenticode (WinVerifyTrust) verification and user-private staging directory DACL hardening for wintun.dll.
 * @ingroup wireguard
 */
package wireguard

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wgWintrust           = windows.NewLazySystemDLL("wintrust.dll")
	wgProcWinVerifyTrust = wgWintrust.NewProc("WinVerifyTrust")
)

type wgWinTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          windows.Handle
	pgKnownSubject *windows.GUID
}

type wgWinTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *wgWinTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

const (
	wtdUINone             = 2
	wtdRevokeNone         = 0
	wtdChoiceFile         = 1
	wtdStateActionVerify  = 1
	wtdStateActionClose   = 2
	wtdRevocationCheckEnd = 0x00000020
)

// WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
var winTrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

func verifyWintunAuthenticodeOS(filePath string) error {
	if wintunSkipAuthenticodeForTest.Load() {
		return nil
	}
	pathPtr, err := syscall.UTF16PtrFromString(filePath)
	if err != nil {
		return err
	}
	fileInfo := wgWinTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(wgWinTrustFileInfo{})),
		pcwszFilePath: pathPtr,
	}
	trustData := wgWinTrustData{
		cbStruct:            uint32(unsafe.Sizeof(wgWinTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdRevocationCheckEnd,
	}
	r, _, _ := wgProcWinVerifyTrust.Call(
		uintptr(windows.InvalidHandle),
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&trustData)),
	)
	trustData.dwStateAction = wtdStateActionClose
	_, _, _ = wgProcWinVerifyTrust.Call(
		uintptr(windows.InvalidHandle),
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&trustData)),
	)
	if r != 0 {
		return fmt.Errorf("wintun: Authenticode signature verification failed (WinVerifyTrust=0x%x)", uint32(r))
	}
	return nil
}

func hardenStagingDirACLOS(dirPath string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		dirPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
