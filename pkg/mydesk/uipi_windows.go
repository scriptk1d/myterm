// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

/**
 * @file uipi_windows.go
 * @brief Zero-CGO Windows Mandatory Integrity Level / UIPI foreground detector (`TokenElevation`, `TokenIntegrityLevel`,
 *        `GetForegroundWindow`) with HWND-cached token inspection (preventing repetitive cross-process `OpenProcess`
 *        polling on foreign windows) and `ShellExecuteExW("runas")` elevated `--mydesk-uac-agent` spawner.
 * @ingroup mydesk
 */
package mydesk

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winTokenQuery              = 0x0008
	winTokenElevationClass     = 20
	winTokenIntegrityLevelCls  = 25
	winProcessQueryLimitedInfo = 0x1000
	winMandatoryMediumRID      = 0x00002000
	winMandatoryHighRID        = 0x00003000
	winSEE_MASK_NOCLOSEPROCESS = 0x00000040
	winSWHide                  = 0
)

var (
	uipiUser32                = windows.NewLazySystemDLL("user32.dll")
	uipiKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	uipiAdvapi32              = windows.NewLazySystemDLL("advapi32.dll")
	uipiShell32               = windows.NewLazySystemDLL("shell32.dll")
	procGetForegroundWindow   = uipiUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcID = uipiUser32.NewProc("GetWindowThreadProcessId")
	procGetWindowTextW        = uipiUser32.NewProc("GetWindowTextW")
	procOpenProcess           = uipiKernel32.NewProc("OpenProcess")
	procGetCurrentProcess     = uipiKernel32.NewProc("GetCurrentProcess")
	procCloseHandle           = uipiKernel32.NewProc("CloseHandle")
	procOpenProcessToken      = uipiAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation   = uipiAdvapi32.NewProc("GetTokenInformation")
	procShellExecuteExW       = uipiShell32.NewProc("ShellExecuteExW")

	curIntegrityOnce sync.Once
	curIntegrityRID  uint32 = winMandatoryMediumRID
	curProcElevated  bool

	uipiCacheMu      sync.Mutex
	uipiLastHwnd     uintptr
	uipiLastPID      uint32
	uipiLastBlocked  bool
)

type winShellExecuteInfoW struct {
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

func hostOSName() string {
	return runtime.GOOS
}

func ensureCurrentProcessIntegrityCached() {
	curIntegrityOnce.Do(func() {
		curProc, _, _ := procGetCurrentProcess.Call()
		var tok uintptr
		r, _, _ := procOpenProcessToken.Call(curProc, winTokenQuery, uintptr(unsafe.Pointer(&tok)))
		if r == 0 || tok == 0 {
			return
		}
		defer procCloseHandle.Call(tok)

		if rid, ok := queryTokenIntegrityRID(tok); ok {
			curIntegrityRID = rid
			if rid >= winMandatoryHighRID {
				curProcElevated = true
				return
			}
		}
		var elev uint32
		var retLen uint32
		r2, _, _ := procGetTokenInformation.Call(
			tok,
			winTokenElevationClass,
			uintptr(unsafe.Pointer(&elev)),
			unsafe.Sizeof(elev),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if r2 != 0 && elev != 0 {
			curProcElevated = true
		}
	})
}

// IsCurrentProcessElevated reports whether the current Windows process holds an elevated Administrator token
// or runs at High/System Mandatory Integrity Level (`>= 0x3000`).
func IsCurrentProcessElevated() bool {
	ensureCurrentProcessIntegrityCached()
	return curProcElevated
}

func queryTokenIntegrityRID(token uintptr) (uint32, bool) {
	var needed uint32
	procGetTokenInformation.Call(token, winTokenIntegrityLevelCls, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed < 16 || needed > 1024 {
		return 0, false
	}
	buf := make([]byte, needed)
	r, _, _ := procGetTokenInformation.Call(
		token,
		winTokenIntegrityLevelCls,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return 0, false
	}
	type tokenMandatoryLabel struct {
		Sid        *byte
		Attributes uint32
	}
	tml := (*tokenMandatoryLabel)(unsafe.Pointer(&buf[0]))
	if tml.Sid == nil {
		return 0, false
	}
	sidHeader := unsafe.Slice(tml.Sid, 8)
	subCount := int(sidHeader[1])
	if subCount <= 0 || subCount > 15 {
		runtime.KeepAlive(buf)
		return 0, false
	}
	fullSID := unsafe.Slice(tml.Sid, 8+subCount*4)
	lastOffset := 8 + (subCount-1)*4
	rid := binary.LittleEndian.Uint32(fullSID[lastOffset : lastOffset+4])
	runtime.KeepAlive(buf)
	return rid, true
}

// DetectForegroundUIPIBlock inspects the active foreground Win32 window (`GetForegroundWindow`) and reports whether
// its owning process runs at a higher Mandatory Integrity Level than `myterm.exe`, caching the token result by `(HWND, PID)`
// so foreign processes are never repeatedly opened via `OpenProcess` while focus remains on the same window.
func DetectForegroundUIPIBlock() (blocked bool, windowTitle string) {
	ensureCurrentProcessIntegrityCached()
	if curProcElevated {
		return false, ""
	}
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return false, ""
	}

	titleBuf := make([]uint16, 128)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
	windowTitle = strings.TrimSpace(syscall.UTF16ToString(titleBuf))

	var pid uint32
	procGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 || int(pid) == os.Getpid() {
		return false, windowTitle
	}

	uipiCacheMu.Lock()
	if hwnd == uipiLastHwnd && pid == uipiLastPID {
		cached := uipiLastBlocked
		uipiCacheMu.Unlock()
		return cached, windowTitle
	}
	uipiCacheMu.Unlock()

	isBlocked := probePIDHigherIntegrity(pid, curIntegrityRID)

	uipiCacheMu.Lock()
	uipiLastHwnd = hwnd
	uipiLastPID = pid
	uipiLastBlocked = isBlocked
	uipiCacheMu.Unlock()

	return isBlocked, windowTitle
}

func probePIDHigherIntegrity(pid uint32, selfRID uint32) bool {
	hProc, _, openErr := procOpenProcess.Call(winProcessQueryLimitedInfo, 0, uintptr(pid))
	if hProc == 0 {
		return errors.Is(openErr, syscall.ERROR_ACCESS_DENIED)
	}
	defer procCloseHandle.Call(hProc)

	var fgTok uintptr
	r, _, tokErr := procOpenProcessToken.Call(hProc, winTokenQuery, uintptr(unsafe.Pointer(&fgTok)))
	if r == 0 || fgTok == 0 {
		return errors.Is(tokErr, syscall.ERROR_ACCESS_DENIED)
	}
	defer procCloseHandle.Call(fgTok)

	if fgRID, ok := queryTokenIntegrityRID(fgTok); ok && fgRID > selfRID {
		return true
	}
	return false
}

// LaunchElevatedUACAgentProcess triggers the native Windows UAC consent prompt (`ShellExecuteExW` `"runas"`)
// to spawn a hidden (`SW_HIDE`) High-Integrity `myterm.exe --mydesk-uac-agent <addr> --mydesk-uac-token-file <file>`.
func LaunchElevatedUACAgentProcess(ipcAddr, tokenHex string) error {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return errors.New("mydesk uac: unable to resolve current executable path")
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	tokFile, err := os.CreateTemp("", "myterm-uac-tok-*.tok")
	if err != nil {
		return err
	}
	tokFilePath := tokFile.Name()
	_, wErr := tokFile.WriteString(strings.TrimSpace(tokenHex))
	cErr := tokFile.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tokFilePath)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	_ = os.Chmod(tokFilePath, 0o600)
	params := `--mydesk-uac-agent ` + ipcAddr + ` --mydesk-uac-token-file "` + strings.ReplaceAll(tokFilePath, `"`, "") + `"`
	paramPtr, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		_ = os.Remove(tokFilePath)
		return err
	}

	var sei winShellExecuteInfoW
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	sei.fMask = winSEE_MASK_NOCLOSEPROCESS
	sei.lpVerb = verbPtr
	sei.lpFile = filePtr
	sei.lpParameters = paramPtr
	sei.nShow = winSWHide

	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		_ = os.Remove(tokFilePath)
		if callErr != nil {
			return callErr
		}
		return errors.New("windows UAC elevation declined or failed")
	}
	if sei.hProcess != 0 {
		procCloseHandle.Call(sei.hProcess)
	}
	return nil
}
