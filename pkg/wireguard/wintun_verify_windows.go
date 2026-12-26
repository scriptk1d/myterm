//go:build windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wintun_verify_windows.go
 * @brief Windows Authenticode (WinVerifyTrust) verification, signer Subject/CN pinning
 *        ("WireGuard LLC"), and user-private staging directory DACL hardening for wintun.dll.
 * @ingroup wireguard
 */
package wireguard

import (
	"crypto/x509"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wgWintrust             = windows.NewLazySystemDLL("wintrust.dll")
	wgProcWinVerifyTrust   = wgWintrust.NewProc("WinVerifyTrust")
	wgCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	wgProcCryptQueryObject = wgCrypt32.NewProc("CryptQueryObject")
	wgProcCryptMsgGetParam = wgCrypt32.NewProc("CryptMsgGetParam")
	wgProcCryptMsgClose    = wgCrypt32.NewProc("CryptMsgClose")
	wgProcCertGetNameStrW  = wgCrypt32.NewProc("CertGetNameStringW")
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

type wgCmsgSignerInfoPrefix struct {
	dwVersion    uint32
	Issuer       windows.CertNameBlob
	SerialNumber windows.CryptIntegerBlob
}

const (
	wtdUINone             = 2
	wtdRevokeNone         = 0
	wtdChoiceFile         = 1
	wtdStateActionVerify  = 1
	wtdStateActionClose   = 2
	wtdRevocationCheckEnd = 0x00000020

	certQueryObjectFile            = 1
	certQueryContentFlagPKCS7Embed = 1 << 10 // CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
	certQueryFormatFlagBinary      = 1 << 1  // CERT_QUERY_FORMAT_FLAG_BINARY
	cmsgSignerInfoParam            = 6       // CMSG_SIGNER_INFO_PARAM
	certFindSubjectCert            = 11 << 16 // CERT_FIND_SUBJECT_CERT (0x000B0000)
	certNameSimpleDisplayType      = 4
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
	return verifyWintunAuthenticodeSignerCN(pathPtr)
}

// verifyWintunAuthenticodeSignerCN extracts the leaf Authenticode signer certificate
// from the PE signature store and enforces that its Subject/CN is pinned to "WireGuard LLC".
func verifyWintunAuthenticodeSignerCN(pathPtr *uint16) error {
	var encoding, contentType, formatType uint32
	var certStore windows.Handle
	var cryptMsg windows.Handle
	r1, _, callErr := wgProcCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryContentFlagPKCS7Embed,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&encoding)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&certStore)),
		uintptr(unsafe.Pointer(&cryptMsg)),
		0,
	)
	if r1 == 0 || certStore == 0 || cryptMsg == 0 {
		return fmt.Errorf("wintun: CryptQueryObject failed to extract Authenticode signer: %v", callErr)
	}
	defer windows.CertCloseStore(certStore, 0)
	defer wgProcCryptMsgClose.Call(uintptr(cryptMsg))

	var signerInfoSize uint32
	r2, _, err2 := wgProcCryptMsgGetParam.Call(
		uintptr(cryptMsg),
		cmsgSignerInfoParam,
		0,
		0,
		uintptr(unsafe.Pointer(&signerInfoSize)),
	)
	if r2 == 0 || signerInfoSize < uint32(unsafe.Sizeof(wgCmsgSignerInfoPrefix{})) {
		return fmt.Errorf("wintun: CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM) size query failed: %v", err2)
	}
	signerBuf := make([]byte, signerInfoSize)
	r3, _, err3 := wgProcCryptMsgGetParam.Call(
		uintptr(cryptMsg),
		cmsgSignerInfoParam,
		0,
		uintptr(unsafe.Pointer(&signerBuf[0])),
		uintptr(unsafe.Pointer(&signerInfoSize)),
	)
	if r3 == 0 {
		return fmt.Errorf("wintun: CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM) failed: %v", err3)
	}
	signerInfo := (*wgCmsgSignerInfoPrefix)(unsafe.Pointer(&signerBuf[0]))
	lookupInfo := windows.CertInfo{
		Issuer:       signerInfo.Issuer,
		SerialNumber: signerInfo.SerialNumber,
	}
	certCtx, findErr := windows.CertFindCertificateInStore(
		certStore,
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0,
		certFindSubjectCert,
		unsafe.Pointer(&lookupInfo),
		nil,
	)
	if findErr != nil || certCtx == nil {
		return fmt.Errorf("wintun: CertFindCertificateInStore failed to locate signer cert: %v", findErr)
	}
	defer windows.CertFreeCertificateContext(certCtx)

	// Verify via CertGetNameStringW simple display name first
	nameBuf := make([]uint16, 256)
	nChars, _, _ := wgProcCertGetNameStrW.Call(
		uintptr(unsafe.Pointer(certCtx)),
		certNameSimpleDisplayType,
		0,
		0,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(len(nameBuf)),
	)
	displayCN := ""
	if nChars > 1 {
		displayCN = syscall.UTF16ToString(nameBuf[:nChars-1])
	}

	// Also parse raw X.509 certificate to inspect Subject.CommonName & Organization
	var x509CN string
	var x509Org []string
	if certCtx.EncodedCert != nil && certCtx.Length > 0 {
		der := unsafe.Slice(certCtx.EncodedCert, certCtx.Length)
		if parsed, pErr := x509.ParseCertificate(der); pErr == nil && parsed != nil {
			x509CN = parsed.Subject.CommonName
			x509Org = parsed.Subject.Organization
		}
	}
	if x509CN == "" {
		x509CN = displayCN
	}
	return validateWintunSignerSubject(x509CN, displayCN, x509Org)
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
