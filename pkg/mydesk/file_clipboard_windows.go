//go:build windows

/**
 * @file file_clipboard_windows.go
 * @brief Zero-CGO native Win32 `CF_HDROP` (`DROPFILES` + `DragQueryFileW` + `GetClipboardSequenceNumber`)
 *        file clipboard reader and writer for `pkg/mydesk` on Windows (zero PowerShell popups).
 * @ingroup mydesk
 */
package mydesk

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	winCFHDrop      uintptr = 15
	winGMEMZeroInit uintptr = 0x0040
)

var (
	clipUser32              = syscall.NewLazyDLL("user32.dll")
	clipKernel32            = syscall.NewLazyDLL("kernel32.dll")
	clipShell32             = syscall.NewLazyDLL("shell32.dll")
	procOpenClipboard       = clipUser32.NewProc("OpenClipboard")
	procCloseClipboard      = clipUser32.NewProc("CloseClipboard")
	procEmptyClipboard      = clipUser32.NewProc("EmptyClipboard")
	procSetClipboardData    = clipUser32.NewProc("SetClipboardData")
	procGetClipboardData    = clipUser32.NewProc("GetClipboardData")
	procIsClipFmtAvail      = clipUser32.NewProc("IsClipboardFormatAvailable")
	procGetClipSeqNumber    = clipUser32.NewProc("GetClipboardSequenceNumber")
	procGlobalAlloc         = clipKernel32.NewProc("GlobalAlloc")
	procGlobalLock          = clipKernel32.NewProc("GlobalLock")
	procGlobalUnlock        = clipKernel32.NewProc("GlobalUnlock")
	procGlobalFree          = clipKernel32.NewProc("GlobalFree")
	procRtlMoveMemory       = clipKernel32.NewProc("RtlMoveMemory")
	procDragQueryFileW      = clipShell32.NewProc("DragQueryFileW")
)

func hostOSClipboardSequenceNumber() (uint32, bool) {
	if err := procGetClipSeqNumber.Find(); err != nil {
		return 0, false
	}
	r, _, _ := procGetClipSeqNumber.Call()
	return uint32(r), true
}

// SetHostOSClipboardFiles places absolute file/folder paths directly onto the Windows System Clipboard
// as a native `CF_HDROP` (`DROPFILES` UTF-16LE wide-char structure) with zero subprocesses.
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

	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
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
	return nil
}

// ReadHostOSClipboardFiles reads any copied file/folder paths currently on the Windows System Clipboard (`CF_HDROP`).
func ReadHostOSClipboardFiles() ([]string, error) {
	avail, _, _ := procIsClipFmtAvail.Call(winCFHDrop)
	if avail == 0 {
		return nil, nil
	}
	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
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
