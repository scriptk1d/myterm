//go:build windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file tun_privilege_windows.go
 * @brief Windows UAC elevation helper for --install-wintun and Administrator token check.
 * @ingroup wireguard
 */
package wireguard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wgShell32             = windows.NewLazySystemDLL("shell32.dll")
	wgProcShellExecuteExW = wgShell32.NewProc("ShellExecuteExW")
)

type wgShellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     uintptr
}

const (
	wgSEEMaskNoCloseProcess = 0x00000040
	wgSWHide                = 0
)

func isCurrentProcessAdminWindows() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RunElevatedInstallWintun invokes Windows UAC (ShellExecuteExW "runas") to run
// `myterm.exe --install-wintun "<stagedDLLPath>"` and waits for completion.
func RunElevatedInstallWintun(stagedDLLPath string) error {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return errors.New("wintun uac: unable to resolve current executable path")
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	canonStage, err := WintunStagingPath()
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(strings.TrimSpace(stagedDLLPath)), filepath.Clean(canonStage)) {
		return fmt.Errorf("wintun uac: staged path %q does not match canonical staging path", stagedDLLPath)
	}
	sf, err := os.Open(canonStage)
	if err != nil {
		return fmt.Errorf("wintun uac: open staged dll: %w", err)
	}
	sdata, err := io.ReadAll(io.LimitReader(sf, maxWintunDLLBytes+1))
	_ = sf.Close()
	if err != nil || len(sdata) > maxWintunDLLBytes {
		return errors.New("wintun uac: invalid staged dll size")
	}
	if err := VerifyPEHeaderForArch(sdata, runtime.GOARCH); err != nil {
		return err
	}
	if err := verifyWintunAuthenticodeOS(canonStage); err != nil {
		return err
	}
	sum := sha256.Sum256(sdata)
	shaHex := hex.EncodeToString(sum[:])
	paramPtr, err := syscall.UTF16PtrFromString(BuildInstallWintunCLIArgWithHash(canonStage, shaHex))
	if err != nil {
		return err
	}

	var sei wgShellExecuteInfoW
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	sei.fMask = wgSEEMaskNoCloseProcess
	sei.lpVerb = verbPtr
	sei.lpFile = filePtr
	sei.lpParameters = paramPtr
	sei.nShow = wgSWHide

	r, _, callErr := wgProcShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		if callErr != nil {
			return callErr
		}
		return errors.New("windows UAC elevation was declined")
	}
	if sei.hProcess != 0 {
		h := windows.Handle(sei.hProcess)
		defer windows.CloseHandle(h)
		_, _ = windows.WaitForSingleObject(h, 30_000)
		var exitCode uint32
		if err := windows.GetExitCodeProcess(h, &exitCode); err == nil && exitCode != 0 {
			return errors.New("elevated wintun installer exited with non-zero status")
		}
	}
	return nil
}
