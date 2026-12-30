//go:build windows

/**
 * @file file_clipboard_windows.go
 * @brief Zero-CGO native Win32 `CF_HDROP` + `Preferred DropEffect` (`DROPEFFECT_COPY`) file clipboard reader & writer
 *        for `pkg/mydesk` on Windows, with automatic de-elevated user-context execution (`CreateProcessAsUserW`)
 *        when running inside the `LocalSystem` Windows Service (`myterm-mydesk-svc`).
 * @ingroup mydesk
 */
package mydesk

import (
	"golang.org/x/sys/windows"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	winCFHDrop         uintptr = 15
	winGMEMZeroInit    uintptr = 0x0040
	winDropEffectCopy  uint32  = 1
	winHWNDMessage     uintptr = ^uintptr(2) // HWND_MESSAGE = (HWND)-3
)

var (
	clipUser32              = windows.NewLazySystemDLL("user32.dll")
	clipKernel32            = windows.NewLazySystemDLL("kernel32.dll")
	clipShell32             = windows.NewLazySystemDLL("shell32.dll")
	procOpenClipboard       = clipUser32.NewProc("OpenClipboard")
	procCloseClipboard      = clipUser32.NewProc("CloseClipboard")
	procEmptyClipboard      = clipUser32.NewProc("EmptyClipboard")
	procSetClipboardData    = clipUser32.NewProc("SetClipboardData")
	procGetClipboardData    = clipUser32.NewProc("GetClipboardData")
	procIsClipFmtAvail      = clipUser32.NewProc("IsClipboardFormatAvailable")
	procGetClipSeqNumber    = clipUser32.NewProc("GetClipboardSequenceNumber")
	procRegClipboardFormatW = clipUser32.NewProc("RegisterClipboardFormatW")
	procCreateWindowExW     = clipUser32.NewProc("CreateWindowExW")
	procDestroyWindow       = clipUser32.NewProc("DestroyWindow")
	procGlobalAlloc         = clipKernel32.NewProc("GlobalAlloc")
	procGlobalLock          = clipKernel32.NewProc("GlobalLock")
	procGlobalUnlock        = clipKernel32.NewProc("GlobalUnlock")
	procGlobalFree          = clipKernel32.NewProc("GlobalFree")
	procRtlMoveMemory       = clipKernel32.NewProc("RtlMoveMemory")
	procDragQueryFileW      = clipShell32.NewProc("DragQueryFileW")
)

func defaultClipboardStageShareDir() string {
	// When `--mydesk-session-host` runs as `NT AUTHORITY\SYSTEM` (`myterm-mydesk-svc`), prefer staging directly
	// inside the logged-in interactive user's own Temp directory under impersonation (so the user owns the files),
	// falling back to `C:\Users\Public\.myterm-mydesk-share` when at pre-login Winlogon.
	if IsRunningAsLocalSystem() {
		if userTmp := EffectiveInteractiveUserTempDir(); userTmp != "" {
			dir := filepath.Join(userTmp, "myterm-mydesk-share")
			var mkErr error
			impErr := RunAsInteractiveDesktopUser(func() {
				mkErr = os.MkdirAll(dir, 0o700)
			})
			if impErr == nil && mkErr == nil {
				return dir
			}
		}
		pubDir := strings.TrimSpace(os.Getenv("PUBLIC"))
		if pubDir == "" {
			sysDrive := strings.TrimSpace(os.Getenv("SystemDrive"))
			if sysDrive == "" {
				sysDrive = "C:"
			}
			pubDir = filepath.Join(sysDrive+`\`, "Users", "Public")
		}
		if st, err := os.Stat(pubDir); err == nil && st.IsDir() {
			dir := filepath.Join(pubDir, ".myterm-mydesk-share")
			if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
				return dir
			}
		}
	}
	return DefaultSandboxedShareDir()
}

func createTransientMessageHWND() uintptr {
	if procCreateWindowExW.Find() != nil {
		return 0
	}
	cls, _ := syscall.UTF16PtrFromString("STATIC")
	title, _ := syscall.UTF16PtrFromString("myterm-clip")
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(title)),
		0,
		0, 0, 0, 0,
		winHWNDMessage,
		0, 0, 0,
	)
	return hwnd
}

func openWin32ClipboardWithOwnerRetry(openProc *windows.LazyProc, hwnd uintptr) bool {
	_ = SyncInputThreadToActiveDesktop()
	for attempt := 0; attempt < 10; attempt++ {
		if r, _, _ := openProc.Call(hwnd); r != 0 {
			return true
		}
		if hwnd != 0 {
			if r2, _, _ := openProc.Call(0); r2 != 0 {
				return true
			}
		}
		time.Sleep(12 * time.Millisecond)
	}
	return false
}

// openWin32ClipboardWithRetry attaches the locked OS thread to the active input desktop and retries
// `OpenClipboard(0)` briefly if `Explorer.exe`, `ClipSVC`, or `rdpclip.exe` momentarily holds the clipboard lock.
func openWin32ClipboardWithRetry(openProc *windows.LazyProc) bool {
	return openWin32ClipboardWithOwnerRetry(openProc, 0)
}

func hostOSClipboardSequenceNumber() (uint32, bool) {
	if err := procGetClipSeqNumber.Find(); err != nil {
		return 0, false
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()
	r, _, _ := procGetClipSeqNumber.Call()
	if r == 0 {
		// Session 0 without an interactive desktop returns 0; let caller throttle fallback polling.
		return 0, false
	}
	return uint32(r), true
}

func setHostOSClipboardFilesDirect(clean []string) error {
	// Build double-NUL-terminated UTF-16LE path list following the 20-byte DROPFILES header:
	// struct DROPFILES { DWORD pFiles (20); POINT pt (0,0); BOOL fNC (0); BOOL fWide (1); }
	var u16List []uint16
	for _, p := range clean {
		encoded := utf16.Encode([]rune(p))
		u16List = append(u16List, encoded...)
		u16List = append(u16List, 0)
	}
	u16List = append(u16List, 0)

	const dropFilesHeaderSize = 20
	payloadBytes := make([]byte, dropFilesHeaderSize+len(u16List)*2)
	binary.LittleEndian.PutUint32(payloadBytes[0:4], dropFilesHeaderSize) // pFiles = 20
	binary.LittleEndian.PutUint32(payloadBytes[16:20], 1)                // fWide = TRUE (UTF-16LE)
	for i, v := range u16List {
		binary.LittleEndian.PutUint16(payloadBytes[dropFilesHeaderSize+i*2:], v)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hwnd := createTransientMessageHWND()
	if hwnd != 0 && procDestroyWindow.Find() == nil {
		defer procDestroyWindow.Call(hwnd)
	}

	if !openWin32ClipboardWithOwnerRetry(procOpenClipboard, hwnd) {
		return errors.New("win32 cf_hdrop: OpenClipboard failed")
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()

	hMem, _, _ := procGlobalAlloc.Call(winGMEMMoveable|winGMEMZeroInit, uintptr(len(payloadBytes)))
	if hMem == 0 {
		return errors.New("win32 cf_hdrop: GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return errors.New("win32 cf_hdrop: GlobalLock failed")
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&payloadBytes[0])), uintptr(len(payloadBytes)))
	procGlobalUnlock.Call(hMem)

	sr, _, _ := procSetClipboardData.Call(winCFHDrop, hMem)
	if sr == 0 {
		procGlobalFree.Call(hMem)
		return errors.New("win32 cf_hdrop: SetClipboardData failed")
	}

	// Also advertise `Preferred DropEffect` = DROPEFFECT_COPY (1), matching native Windows Explorer Ctrl+C!
	if procRegClipboardFormatW.Find() == nil {
		if fmtName, err := syscall.UTF16PtrFromString("Preferred DropEffect"); err == nil {
			cfEffect, _, _ := procRegClipboardFormatW.Call(uintptr(unsafe.Pointer(fmtName)))
			if cfEffect != 0 {
				var effectBuf [4]byte
				binary.LittleEndian.PutUint32(effectBuf[:], winDropEffectCopy)
				if hEff, _, _ := procGlobalAlloc.Call(winGMEMMoveable|winGMEMZeroInit, 4); hEff != 0 {
					if ePtr, _, _ := procGlobalLock.Call(hEff); ePtr != 0 {
						procRtlMoveMemory.Call(ePtr, uintptr(unsafe.Pointer(&effectBuf[0])), 4)
						procGlobalUnlock.Call(hEff)
						if er, _, _ := procSetClipboardData.Call(cfEffect, hEff); er == 0 {
							procGlobalFree.Call(hEff)
						}
					} else {
						procGlobalFree.Call(hEff)
					}
				}
			}
		}
	}
	return nil
}

// SetHostOSClipboardFiles places absolute file/folder paths directly onto the Windows System Clipboard
// as a native `CF_HDROP` + `Preferred DropEffect` (`DROPEFFECT_COPY`), automatically de-elevating into the
// logged-in desktop user's security context when running inside `myterm-mydesk-svc` (`LocalSystem`).
func SetHostOSClipboardFiles(paths []string) error {
	var clean []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			clean = append(clean, abs)
		} else {
			clean = append(clean, filepath.Clean(p))
		}
	}
	if len(clean) == 0 {
		return errors.New("win32 cf_hdrop: empty file list")
	}

	if IsRunningAsLocalSystem() {
		payload := []byte(strings.Join(clean, "\n") + "\n")
		if _, dispatched, err := RunHelperAsInteractiveDesktopUser([]string{"--mydesk-user-clip", "set"}, payload, 3*time.Second); dispatched && err == nil {
			return nil
		}
	}
	return setHostOSClipboardFilesDirect(clean)
}

func readHostOSClipboardFilesDirect() ([]string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = SyncInputThreadToActiveDesktop()

	avail, _, _ := procIsClipFmtAvail.Call(winCFHDrop)
	if avail == 0 {
		return nil, nil
	}
	if !openWin32ClipboardWithRetry(procOpenClipboard) {
		return nil, nil
	}
	defer procCloseClipboard.Call()

	hDrop, _, _ := procGetClipboardData.Call(winCFHDrop)
	if hDrop == 0 {
		return nil, nil
	}
	cntR, _, _ := procDragQueryFileW.Call(hDrop, 0xFFFFFFFF, 0, 0)
	count := int(uint32(cntR))
	if count <= 0 || count > maxClipOfferFiles {
		return nil, nil
	}

	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		lenR, _, _ := procDragQueryFileW.Call(hDrop, uintptr(i), 0, 0)
		cch := int(uint32(lenR))
		if cch <= 0 || cch > 32768 {
			continue
		}
		buf := make([]uint16, cch+1)
		gotR, _, _ := procDragQueryFileW.Call(hDrop, uintptr(i), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if gotR == 0 {
			continue
		}
		p := syscall.UTF16ToString(buf)
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				out = append(out, filepath.Clean(p))
			}
		}
	}
	return out, nil
}

// ReadHostOSClipboardFiles reads any copied file/folder paths currently on the Windows System Clipboard (`CF_HDROP`).
func ReadHostOSClipboardFiles() ([]string, error) {
	if IsRunningAsLocalSystem() {
		rawOut, dispatched, err := RunHelperAsInteractiveDesktopUser([]string{"--mydesk-user-clip", "get"}, nil, 2*time.Second)
		if dispatched && err == nil {
			var list []string
			for _, ln := range strings.Split(strings.ReplaceAll(string(rawOut), "\r\n", "\n"), "\n") {
				p := strings.TrimSpace(ln)
				if p == "" {
					continue
				}
				list = append(list, filepath.Clean(p))
			}
			return list, nil
		}
	}
	return readHostOSClipboardFilesDirect()
}

// RunUserClipboardHelperCLI executes the internal `--mydesk-user-clip set|get` helper under the logged-in user token.
func RunUserClipboardHelperCLI(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "set":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
		if err != nil {
			return err
		}
		var paths []string
		for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			p := strings.TrimSpace(ln)
			if p != "" {
				paths = append(paths, p)
			}
		}
		return setHostOSClipboardFilesDirect(paths)
	case "get":
		files, err := readHostOSClipboardFilesDirect()
		if err != nil {
			return err
		}
		for _, f := range files {
			fmt.Println(f)
		}
		return nil
	default:
		return fmt.Errorf("unknown --mydesk-user-clip mode %q", mode)
	}
}
