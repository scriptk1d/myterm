//go:build windows

/**
 * @file win_session_windows.go
 * @brief Zero-CGO Windows Terminal Services (`wtsapi32.dll`) session inspector, automatic `tscon.exe <SessionID> /dest:console`
 *        RDP-disconnect console handoff helper, `LocalSystem` (`S-1-5-18`) token detector, `OpenInputDesktop` / `SetThreadDesktop`
 *        input-thread follower, and `sas.dll!SendSAS` hardware `Ctrl+Alt+Del` trigger for `Winlogon` lock screens.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"myterm/pkg/sysfallback"
	"myterm/pkg/webshare"
)

const (
	wtsCurrentServerHandle uintptr = 0

	// WTS_INFO_CLASS constants
	wtsConnectState       uintptr = 8
	wtsClientProtocolType uintptr = 16

	// WTS_CONNECTSTATE_CLASS values
	wtsStateActive       uint32 = 0
	wtsStateConnected    uint32 = 1
	wtsStateConnectQuery uint32 = 2
	wtsStateShadow       uint32 = 3
	wtsStateDisconnected uint32 = 4
	wtsStateIdle         uint32 = 5
	wtsStateListen       uint32 = 6
	wtsStateReset        uint32 = 7
	wtsStateDown         uint32 = 8
	wtsStateInit         uint32 = 9

	winTokenUserClass       uintptr = 1
	winDesktopInputAllMask  uintptr = 0x01FF
	winDesktopInputMinMask  uintptr = 0x0001 | 0x0080 | 0x0100
	winCreateNoWindowFlag   uint32  = 0x08000000
)

var (
	wtsapi32DLL = syscall.NewLazyDLL("wtsapi32.dll")
	sasDLL      = syscall.NewLazyDLL("sas.dll")

	procWTSQuerySessionInfoW     = wtsapi32DLL.NewProc("WTSQuerySessionInformationW")
	procWTSEnumerateSessionsW    = wtsapi32DLL.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory            = wtsapi32DLL.NewProc("WTSFreeMemory")
	procGetCurrentProcessID      = uipiKernel32.NewProc("GetCurrentProcessId")
	procProcessIDToSessionID     = uipiKernel32.NewProc("ProcessIdToSessionId")
	procWTSGetActiveConsoleSID   = uipiKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procGetCurrentThreadIDWin    = uipiKernel32.NewProc("GetCurrentThreadId")
	procOpenInputDesktopInp      = uipiUser32.NewProc("OpenInputDesktop")
	procGetThreadDesktopInp      = uipiUser32.NewProc("GetThreadDesktop")
	procSetThreadDesktopInp      = uipiUser32.NewProc("SetThreadDesktop")
	procCloseDesktopInp          = uipiUser32.NewProc("CloseDesktop")
	procGetUserObjectInfoInp     = uipiUser32.NewProc("GetUserObjectInformationW")
	procSendSAS                  = sasDLL.NewProc("SendSAS")
)

type wtsSessionInfoW struct {
	SessionId       uint32
	_               uint32
	pWinStationName *uint16
	State           uint32
	_               uint32
}

// DesktopSessionState summarizes the host process's Windows Terminal Services session and input desktop reachability.
type DesktopSessionState struct {
	Supported         bool
	SessionID         uint32
	ConsoleSessionID  uint32
	ConnectState      string
	ProtocolType      uint16
	IsRDPSession      bool
	IsDisconnected    bool
	IsSession0        bool
	IsLocalSystem     bool
	ActiveDesktop     string
	DesktopAccessible bool
	IsWinlogonLocked  bool
}

func formatWTSStateName(st uint32) string {
	switch st {
	case wtsStateActive:
		return "active"
	case wtsStateConnected:
		return "connected"
	case wtsStateConnectQuery:
		return "connect_query"
	case wtsStateShadow:
		return "shadow"
	case wtsStateDisconnected:
		return "disconnected"
	case wtsStateIdle:
		return "idle"
	case wtsStateListen:
		return "listen"
	case wtsStateReset:
		return "reset"
	case wtsStateDown:
		return "down"
	case wtsStateInit:
		return "init"
	default:
		return "unknown"
	}
}

// IsRunningAsLocalSystem reports whether the current Windows process holds the `NT AUTHORITY\SYSTEM` (`S-1-5-18`) user token.
func IsRunningAsLocalSystem() bool {
	curProc, _, _ := procGetCurrentProcess.Call()
	var tok uintptr
	r, _, _ := procOpenProcessToken.Call(curProc, winTokenQuery, uintptr(unsafe.Pointer(&tok)))
	if r == 0 || tok == 0 {
		return false
	}
	defer procCloseHandle.Call(tok)

	var needed uint32
	procGetTokenInformation.Call(tok, winTokenUserClass, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed < 16 || needed > 1024 {
		return false
	}
	buf := make([]byte, needed)
	r2, _, _ := procGetTokenInformation.Call(
		tok,
		winTokenUserClass,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r2 == 0 {
		return false
	}
	type tokenUser struct {
		Sid        *byte
		Attributes uint32
	}
	tu := (*tokenUser)(unsafe.Pointer(&buf[0]))
	if tu.Sid == nil {
		return false
	}
	hdr := unsafe.Slice(tu.Sid, 12)
	// S-1-5-18: Revision=1, SubAuthorityCount=1, IdentifierAuthority={0,0,0,0,0,5}, SubAuthority[0]=18
	if hdr[0] != 1 || hdr[1] != 1 {
		return false
	}
	if hdr[2] != 0 || hdr[3] != 0 || hdr[4] != 0 || hdr[5] != 0 || hdr[6] != 0 || hdr[7] != 5 {
		return false
	}
	sub0 := binary.LittleEndian.Uint32(hdr[8:12])
	return sub0 == 18
}

func currentProcessSessionID() uint32 {
	pid, _, _ := procGetCurrentProcessID.Call()
	var sid uint32
	r, _, _ := procProcessIDToSessionID.Call(pid, uintptr(unsafe.Pointer(&sid)))
	if r == 0 {
		return 0
	}
	return sid
}

func activeConsoleSessionID() uint32 {
	r, _, _ := procWTSGetActiveConsoleSID.Call()
	return uint32(r)
}

func queryWTSSessionConnectState(sessionID uint32) (uint32, bool) {
	if procWTSQuerySessionInfoW.Find() != nil {
		return 0, false
	}
	var ptr uintptr
	var bytesRet uint32
	r, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		wtsConnectState,
		uintptr(unsafe.Pointer(&ptr)),
		uintptr(unsafe.Pointer(&bytesRet)),
	)
	if r == 0 || ptr == 0 {
		return 0, false
	}
	defer procWTSFreeMemory.Call(ptr)
	if bytesRet < 4 {
		return 0, false
	}
	val := *(*uint32)(unsafe.Pointer(ptr))
	return val, true
}

func queryWTSSessionProtocolType(sessionID uint32) (uint16, bool) {
	if procWTSQuerySessionInfoW.Find() != nil {
		return 0, false
	}
	var ptr uintptr
	var bytesRet uint32
	r, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		wtsClientProtocolType,
		uintptr(unsafe.Pointer(&ptr)),
		uintptr(unsafe.Pointer(&bytesRet)),
	)
	if r == 0 || ptr == 0 {
		return 0, false
	}
	defer procWTSFreeMemory.Call(ptr)
	if bytesRet < 2 {
		return 0, false
	}
	val := *(*uint16)(unsafe.Pointer(ptr))
	return val, true
}

// ProbeDesktopSessionState inspects the current Windows session's WTS connection state (detecting disconnected `3389` RDP
// sessions), console session ID, `LocalSystem` service identity, and `Default` vs `Winlogon` input desktop accessibility.
func ProbeDesktopSessionState() DesktopSessionState {
	sid := currentProcessSessionID()
	conSID := activeConsoleSessionID()
	isSys := IsRunningAsLocalSystem()
	deskProbe := webshare.ProbeActiveInputDesktopReadOnly()

	st := DesktopSessionState{
		Supported:         true,
		SessionID:         sid,
		ConsoleSessionID:  conSID,
		ConnectState:      "active",
		IsSession0:        sid == 0,
		IsLocalSystem:     isSys,
		ActiveDesktop:     deskProbe.Name,
		DesktopAccessible: deskProbe.Accessible,
		IsWinlogonLocked:  deskProbe.IsWinlogon,
	}
	if wtsSt, ok := queryWTSSessionConnectState(sid); ok {
		st.ConnectState = formatWTSStateName(wtsSt)
		st.IsDisconnected = wtsSt == wtsStateDisconnected
	}
	if proto, ok := queryWTSSessionProtocolType(sid); ok {
		st.ProtocolType = proto
		st.IsRDPSession = proto == 2
	}
	return st
}

func findCandidateSessionForConsoleHandoff() uint32 {
	sid := currentProcessSessionID()
	if sid != 0 {
		return sid
	}
	if procWTSEnumerateSessionsW.Find() != nil {
		return 0
	}
	var pInfo uintptr
	var count uint32
	r, _, _ := procWTSEnumerateSessionsW.Call(
		wtsCurrentServerHandle,
		0,
		1,
		uintptr(unsafe.Pointer(&pInfo)),
		uintptr(unsafe.Pointer(&count)),
	)
	if r == 0 || pInfo == 0 || count == 0 {
		return 0
	}
	defer procWTSFreeMemory.Call(pInfo)

	entries := unsafe.Slice((*wtsSessionInfoW)(unsafe.Pointer(pInfo)), int(count))
	var activeNonConsole uint32
	conSID := activeConsoleSessionID()
	for _, e := range entries {
		if e.SessionId == 0 || e.SessionId == 65536 {
			continue
		}
		if e.State == wtsStateDisconnected {
			return e.SessionId
		}
		if e.State == wtsStateActive && e.SessionId != conSID {
			activeNonConsole = e.SessionId
		}
	}
	return activeNonConsole
}

func resolveTsconExecutablePath() string {
	winDir := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winDir == "" {
		winDir = `C:\Windows`
	}
	for _, sub := range []string{`System32\tscon.exe`, `Sysnative\tscon.exe`} {
		cand := filepath.Join(winDir, sub)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return "tscon.exe"
}

// HandoffSessionToConsole transfers an active or disconnected Windows RDP (`3389`) session (`sessionID`, or auto-detected
// when `sessionID == 0`) directly onto the physical/virtual `console` display driver via `tscon.exe <sid> /dest:console`,
// keeping the desktop framebuffer and GPU surface alive after `3389` disconnects.
func HandoffSessionToConsole(sessionID uint32) error {
	targetSID := sessionID
	if targetSID == 0 {
		targetSID = findCandidateSessionForConsoleHandoff()
	}
	if targetSID == 0 {
		return errors.New("windows console handoff: no interactive user session available to attach to console")
	}

	tsconPath := resolveTsconExecutablePath()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, tsconPath, strconv.FormatUint(uint64(targetSID), 10), "/dest:console")
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("tscon %d /dest:console failed: %s", targetSID, msg)
	}
	return nil
}

// SyncInputThreadToActiveDesktop binds the calling OS-locked input thread (`runtime.LockOSThread()`) to the currently
// active Win32 input desktop (`Default` or `Winlogon`) so mouse/keyboard `SendInput` works across lock screens and UAC prompts.
func SyncInputThreadToActiveDesktop() bool {
	hDesk, _, _ := procOpenInputDesktopInp.Call(0, 0, winDesktopInputAllMask)
	if hDesk == 0 {
		hDesk, _, _ = procOpenInputDesktopInp.Call(0, 0, winDesktopInputMinMask)
	}
	if hDesk == 0 {
		return false
	}
	defer procCloseDesktopInp.Call(hDesk)

	var activeBuf [128]uint16
	var needed uint32
	r1, _, _ := procGetUserObjectInfoInp.Call(
		hDesk,
		2, // UOI_NAME
		uintptr(unsafe.Pointer(&activeBuf[0])),
		uintptr(len(activeBuf)*2),
		uintptr(unsafe.Pointer(&needed)),
	)
	activeName := ""
	if r1 != 0 {
		activeName = syscall.UTF16ToString(activeBuf[:])
	}

	tid, _, _ := procGetCurrentThreadIDWin.Call()
	curDesk, _, _ := procGetThreadDesktopInp.Call(tid)
	if curDesk != 0 && activeName != "" {
		var curBuf [128]uint16
		r2, _, _ := procGetUserObjectInfoInp.Call(
			curDesk,
			2,
			uintptr(unsafe.Pointer(&curBuf[0])),
			uintptr(len(curBuf)*2),
			uintptr(unsafe.Pointer(&needed)),
		)
		if r2 != 0 && strings.EqualFold(activeName, syscall.UTF16ToString(curBuf[:])) {
			return true
		}
	}

	sr, _, _ := procSetThreadDesktopInp.Call(hDesk)
	return sr != 0
}

// TryTriggerHardwareSAS invokes `sas.dll!SendSAS(FALSE)` when running as a `LocalSystem` service agent so remote
// `Ctrl+Alt+Del` triggers the genuine Windows Secure Attention Sequence on the `Winlogon` lock screen.
func TryTriggerHardwareSAS() bool {
	if !IsRunningAsLocalSystem() {
		return false
	}
	if procSendSAS.Find() != nil {
		return false
	}
	_, _, _ = procSendSAS.Call(0) // AsUser = FALSE (service-initiated SAS)
	return true
}
