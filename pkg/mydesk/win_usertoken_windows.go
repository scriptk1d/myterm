//go:build windows

/**
 * @file win_usertoken_windows.go
 * @brief Zero-CGO Windows `LocalSystem` (`NT AUTHORITY\SYSTEM`) -> Active Interactive Desktop User de-elevation
 *        (`WTSQueryUserToken` + `GetUserProfileDirectoryW` + `CreateEnvironmentBlock` + `ImpersonateLoggedOnUser`),
 *        ensuring VFS file operations, Filer `Home`/`Desktop`/`Downloads`, `CF_HDROP` file clipboard paste,
 *        and Remote Terminal (`ConPTY`) execute under the logged-in user's real profile and permissions while
 *        keeping screen capture and `SendInput` online across UAC Secure Desktops and `Winlogon` lock screens.
 * @ingroup mydesk
 */
package mydesk

import (
	"golang.org/x/sys/windows"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"myterm/pkg/sysfallback"
)

const (
	tokenTypeImpersonation uint32 = 2
	tokenUserSpawnAccess   uint32 = tokenAssignPrimary | tokenDuplicate | tokenImpersonate | tokenQueryAccess | tokenAdjustPrivileges | tokenAdjustDefault
)

var (
	userenvDLL = windows.NewLazySystemDLL("userenv.dll")

	procWTSQueryUserToken       = wtsapi32DLL.NewProc("WTSQueryUserToken")
	procGetUserProfileDirW      = userenvDLL.NewProc("GetUserProfileDirectoryW")
	procCreateEnvironmentBlock  = userenvDLL.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = userenvDLL.NewProc("DestroyEnvironmentBlock")
	procImpersonateLoggedOnUser = uipiAdvapi32.NewProc("ImpersonateLoggedOnUser")
	procRevertToSelf            = uipiAdvapi32.NewProc("RevertToSelf")
)

func ensureSeTcbPrivilegeOnCurrentProcess() {
	curProc, _, _ := procGetCurrentProcess.Call()
	var tok uintptr
	if r, _, _ := procOpenProcessToken.Call(curProc, uintptr(tokenAdjustPrivileges|tokenQueryAccess), uintptr(unsafe.Pointer(&tok))); r != 0 && tok != 0 {
		enableTokenPrivilegeByName(tok, "SeTcbPrivilege")
		enableTokenPrivilegeByName(tok, "SeAssignPrimaryTokenPrivilege")
		enableTokenPrivilegeByName(tok, "SeIncreaseQuotaPrivilege")
		procCloseHandle.Call(tok)
	}
}

// queryInteractiveUserRawToken obtains the primary token of the logged-in user in the active interactive session.
// Only succeeds when the current process runs as `LocalSystem` (`SeTcbPrivilege`) and an interactive user is logged in.
func queryInteractiveUserRawToken() (uintptr, bool) {
	if !IsRunningAsLocalSystem() {
		return 0, false
	}
	if procWTSQueryUserToken.Find() != nil {
		return 0, false
	}
	ensureSeTcbPrivilegeOnCurrentProcess()

	sid := currentProcessSessionID()
	if sid == 0 {
		var zeroT time.Time
		if bestSID, ok := resolveBestInteractiveSessionID(false, &zeroT); ok && bestSID != 0 {
			sid = bestSID
		}
	}
	if sid == 0 || sid == 0xFFFFFFFF {
		return 0, false
	}

	var userTok uintptr
	r, _, _ := procWTSQueryUserToken.Call(uintptr(sid), uintptr(unsafe.Pointer(&userTok)))
	if r == 0 || userTok == 0 {
		return 0, false
	}
	return userTok, true
}

func duplicateUserToken(rawTok uintptr, tokenType uint32) (uintptr, bool) {
	var dup uintptr
	r, _, _ := procDuplicateTokenEx.Call(
		rawTok,
		uintptr(tokenUserSpawnAccess),
		0,
		uintptr(securityImpersonationLevel),
		uintptr(tokenType),
		uintptr(unsafe.Pointer(&dup)),
	)
	if r == 0 || dup == 0 {
		return 0, false
	}
	return dup, true
}

func queryProfileDirFromToken(tok uintptr) string {
	if tok == 0 || procGetUserProfileDirW.Find() != nil {
		return ""
	}
	var cch uint32 = 520
	buf := make([]uint16, cch)
	r, _, _ := procGetUserProfileDirW.Call(
		tok,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&cch)),
	)
	if r == 0 {
		if cch > 520 && cch <= 32768 {
			buf = make([]uint16, cch)
			r2, _, _ := procGetUserProfileDirW.Call(
				tok,
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&cch)),
			)
			if r2 == 0 {
				return ""
			}
		} else {
			return ""
		}
	}
	dir := strings.TrimSpace(syscall.UTF16ToString(buf))
	if dir == "" || strings.Contains(strings.ToLower(dir), `\systemprofile`) {
		return ""
	}
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return filepath.Clean(dir)
	}
	return ""
}

func parseUTF16EnvironmentBlock(envBlockPtr unsafe.Pointer) []string {
	if envBlockPtr == nil {
		return nil
	}
	const maxUTF16Units = 256 * 1024
	var out []string
	var cur []uint16
	for i := 0; i < maxUTF16Units; i++ {
		ch := *(*uint16)(unsafe.Add(envBlockPtr, uintptr(i)*2))
		if ch == 0 {
			if len(cur) == 0 {
				break // Double NUL terminates environment block
			}
			entry := syscall.UTF16ToString(cur)
			if entry != "" && strings.IndexByte(entry, '=') > 0 {
				out = append(out, entry)
			}
			cur = cur[:0]
			continue
		}
		cur = append(cur, ch)
	}
	return out
}

func buildUserEnvironmentSlice(userTok uintptr, homeDir string) []string {
	if userTok != 0 && procCreateEnvironmentBlock.Find() == nil && procDestroyEnvironmentBlock.Find() == nil {
		var envPtr unsafe.Pointer
		r, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envPtr)), userTok, 0)
		if r != 0 && envPtr != nil {
			parsed := parseUTF16EnvironmentBlock(envPtr)
			procDestroyEnvironmentBlock.Call(uintptr(envPtr))
			if len(parsed) > 0 {
				return parsed
			}
		}
	}
	base := append([]string{}, os.Environ()...)
	if homeDir != "" {
		base = append(base,
			"USERPROFILE="+homeDir,
			"HOME="+homeDir,
			"APPDATA="+filepath.Join(homeDir, "AppData", "Roaming"),
			"LOCALAPPDATA="+filepath.Join(homeDir, "AppData", "Local"),
			"TEMP="+filepath.Join(homeDir, "AppData", "Local", "Temp"),
			"TMP="+filepath.Join(homeDir, "AppData", "Local", "Temp"),
		)
	}
	return base
}

func fallbackDiscoverNonSystemWindowsProfileDir() string {
	sysDrive := strings.TrimSpace(os.Getenv("SystemDrive"))
	if sysDrive == "" {
		sysDrive = "C:"
	}
	usersRoot := filepath.Join(sysDrive+`\`, "Users")
	entries, err := os.ReadDir(usersRoot)
	if err == nil {
		var bestDir string
		var bestMod time.Time
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			switch low {
			case "public", "default", "default user", "all users", "defaultapppool":
				continue
			}
			cand := filepath.Join(usersRoot, e.Name())
			fi, sErr := os.Stat(cand)
			if sErr != nil || !fi.IsDir() {
				continue
			}
			if bestDir == "" || fi.ModTime().After(bestMod) {
				bestDir = cand
				bestMod = fi.ModTime()
			}
		}
		if bestDir != "" {
			return bestDir
		}
	}
	pubDir := strings.TrimSpace(os.Getenv("PUBLIC"))
	if pubDir == "" {
		pubDir = filepath.Join(sysDrive+`\`, "Users", "Public")
	}
	if st, sErr := os.Stat(pubDir); sErr == nil && st.IsDir() {
		return pubDir
	}
	return ""
}

// EffectiveInteractiveUserHomeDir resolves the real logged-in desktop user's home directory (`C:\Users\<user>`)
// even when the MyDesk Host worker runs as `NT AUTHORITY\SYSTEM` (`myterm-mydesk-svc`), avoiding
// `C:\Windows\system32\config\systemprofile`.
func EffectiveInteractiveUserHomeDir() string {
	if IsRunningAsLocalSystem() {
		if rawTok, ok := queryInteractiveUserRawToken(); ok {
			dir := queryProfileDirFromToken(rawTok)
			procCloseHandle.Call(rawTok)
			if dir != "" {
				return dir
			}
		}
		if fb := fallbackDiscoverNonSystemWindowsProfileDir(); fb != "" {
			return fb
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" && !strings.Contains(strings.ToLower(home), `\systemprofile`) {
		return home
	}
	if fb := fallbackDiscoverNonSystemWindowsProfileDir(); fb != "" {
		return fb
	}
	return DefaultSandboxedShareDir()
}

// EffectiveInteractiveUserTempDir resolves the logged-in desktop user's writable Temp directory when running as `LocalSystem`.
func EffectiveInteractiveUserTempDir() string {
	if IsRunningAsLocalSystem() {
		home := EffectiveInteractiveUserHomeDir()
		if home != "" && !strings.EqualFold(filepath.Base(home), "Public") {
			userTmp := filepath.Join(home, "AppData", "Local", "Temp")
			if st, err := os.Stat(userTmp); err == nil && st.IsDir() {
				return userTmp
			}
		}
	}
	return ""
}

// RunAsInteractiveDesktopUser executes `fn` while impersonating the active interactive Windows desktop user
// (`ImpersonateLoggedOnUser` -> `RevertToSelf` on a locked OS thread) whenever the current process is running as
// `NT AUTHORITY\SYSTEM`, dropping file operations from `SYSTEM` down to the logged-in user's permissions and ownership.
func RunAsInteractiveDesktopUser(fn func()) error {
	if fn == nil {
		return nil
	}
	if !IsRunningAsLocalSystem() {
		fn()
		return nil
	}
	rawTok, ok := queryInteractiveUserRawToken()
	if !ok {
		return fmt.Errorf("mydesk: interactive desktop user token unavailable while running as LocalSystem")
	}
	impTok, okDup := duplicateUserToken(rawTok, tokenTypeImpersonation)
	procCloseHandle.Call(rawTok)
	if !okDup {
		return fmt.Errorf("mydesk: failed to duplicate interactive user impersonation token")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer procCloseHandle.Call(impTok)

	r, _, impErr := procImpersonateLoggedOnUser.Call(impTok)
	if r == 0 {
		return fmt.Errorf("mydesk: ImpersonateLoggedOnUser failed: %w", impErr)
	}
	defer func() {
		if rev, _, _ := procRevertToSelf.Call(); rev == 0 {
			panic("mydesk: RevertToSelf failed on locked OS thread")
		}
	}()
	fn()
	return nil
}

// PrepareInteractiveUserShellOptions prepares de-elevated user credentials (`UserToken`, `Env`, `Dir`, `closeFn`)
// for interactive `ConPTY` shells and quick commands when running inside `myterm-mydesk-svc` (`LocalSystem`).
func PrepareInteractiveUserShellOptions(preferredDir string) (userToken uintptr, env []string, workDir string, closeFn func()) {
	noop := func() {}
	workDir = strings.TrimSpace(preferredDir)
	if workDir == "" || strings.Contains(strings.ToLower(workDir), `\systemprofile`) {
		workDir = EffectiveInteractiveUserHomeDir()
	}
	if !IsRunningAsLocalSystem() {
		env = append([]string{}, os.Environ()...)
		return 0, env, workDir, noop
	}

	rawTok, ok := queryInteractiveUserRawToken()
	if !ok {
		env = append([]string{}, os.Environ()...)
		return 0, env, workDir, noop
	}
	primTok, okDup := duplicateUserToken(rawTok, tokenTypePrimary)
	if prof := queryProfileDirFromToken(rawTok); prof != "" && (strings.TrimSpace(preferredDir) == "" || strings.Contains(strings.ToLower(preferredDir), `\systemprofile`)) {
		workDir = prof
	}
	procCloseHandle.Call(rawTok)
	if !okDup {
		env = append([]string{}, os.Environ()...)
		return 0, env, workDir, noop
	}

	env = buildUserEnvironmentSlice(primTok, workDir)
	return primTok, env, workDir, func() {
		procCloseHandle.Call(primTok)
	}
}

func applyCmdUserToken(cmd *exec.Cmd, userToken uintptr) {
	if cmd == nil || userToken == 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Token = syscall.Token(userToken)
}

const (
	winStartFUseShowWindow    uint32  = 0x00000001
	winStartFForceOffFeedback uint32  = 0x00000080
	winStartFUseStdHandles    uint32  = 0x00000100
	winHandleFlagInherit      uint32  = 0x00000001
	winWaitObject0            uint32  = 0x00000000
	winStdErrorHandleConst    uint32  = 0xFFFFFFF4
)

type winSecurityAttributes struct {
	nLength              uint32
	lpSecurityDescriptor uintptr
	bInheritHandle       int32
}

var (
	procCreatePipe           = uipiKernel32.NewProc("CreatePipe")
	procSetHandleInformation = uipiKernel32.NewProc("SetHandleInformation")
	procReadFile             = uipiKernel32.NewProc("ReadFile")
	procWriteFile            = uipiKernel32.NewProc("WriteFile")
	procGetStdHandle         = uipiKernel32.NewProc("GetStdHandle")
)

func buildUTF16EnvBlock(env []string) []uint16 {
	var block []uint16
	for _, entry := range env {
		if entry == "" || strings.IndexByte(entry, '=') <= 0 {
			continue
		}
		if u, err := syscall.UTF16FromString(entry); err == nil {
			block = append(block, u...)
		}
	}
	if len(block) == 0 {
		return nil
	}
	block = append(block, 0)
	return block
}

// RunHelperAsInteractiveDesktopUser launches a short-lived hidden helper invocation of `myterm.exe`
// under the logged-in interactive desktop user's primary token (`Explorer.exe` logon session & Medium integrity).
// Uses `CreateProcessAsUserW` directly with `STARTF_FORCEOFFFEEDBACK` so Windows never flashes `IDC_APPSTARTING`.
func RunHelperAsInteractiveDesktopUser(args []string, stdinData []byte, timeout time.Duration) ([]byte, bool, error) {
	if !IsRunningAsLocalSystem() {
		return nil, false, nil
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return nil, false, nil
	}
	userTok, env, homeDir, closeTok := PrepareInteractiveUserShellOptions("")
	if userTok == 0 {
		closeTok()
		return nil, false, nil
	}
	defer closeTok()

	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	if procCreatePipe.Find() != nil || procSetHandleInformation.Find() != nil || procCreateProcessAsUserW.Find() != nil {
		// Defensive fallback if Win32 procs are unexpectedly unavailable.
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, exePath, args...)
		sysfallback.HideSubprocessWindow(cmd)
		applyCmdUserToken(cmd, userTok)
		cmd.Dir = homeDir
		cmd.Env = env
		if len(stdinData) > 0 {
			cmd.Stdin = bytes.NewReader(stdinData)
		}
		out, runErr := cmd.Output()
		return out, true, runErr
	}

	sa := winSecurityAttributes{
		nLength:        uint32(unsafe.Sizeof(winSecurityAttributes{})),
		bInheritHandle: 1,
	}

	var stdinR, stdinW uintptr
	var stdoutR, stdoutW uintptr
	if r, _, pErr := procCreatePipe.Call(uintptr(unsafe.Pointer(&stdinR)), uintptr(unsafe.Pointer(&stdinW)), uintptr(unsafe.Pointer(&sa)), 0); r == 0 {
		return nil, true, pErr
	}
	if r, _, pErr := procCreatePipe.Call(uintptr(unsafe.Pointer(&stdoutR)), uintptr(unsafe.Pointer(&stdoutW)), uintptr(unsafe.Pointer(&sa)), 0); r == 0 {
		procCloseHandle.Call(stdinR)
		procCloseHandle.Call(stdinW)
		return nil, true, pErr
	}
	// Clear HANDLE_FLAG_INHERIT on parent-owned ends so the child does not keep the pipes open.
	_, _, _ = procSetHandleInformation.Call(stdinW, uintptr(winHandleFlagInherit), 0)
	_, _, _ = procSetHandleInformation.Call(stdoutR, uintptr(winHandleFlagInherit), 0)

	closePipeHandle := func(h *uintptr) {
		if h != nil && *h != 0 {
			procCloseHandle.Call(*h)
			*h = 0
		}
	}
	defer func() {
		closePipeHandle(&stdinR)
		closePipeHandle(&stdinW)
		closePipeHandle(&stdoutR)
		closePipeHandle(&stdoutW)
	}()

	var cmdParts []string
	cmdParts = append(cmdParts, syscall.EscapeArg(exePath))
	for _, a := range args {
		cmdParts = append(cmdParts, syscall.EscapeArg(a))
	}
	cmdLine := strings.Join(cmdParts, " ")
	cmdUTF16, err := syscall.UTF16FromString(cmdLine)
	if err != nil {
		return nil, true, err
	}
	deskPtr, _ := syscall.UTF16PtrFromString(`winsta0\default`)
	var workDirPtr *uint16
	if homeDir != "" {
		workDirPtr, _ = syscall.UTF16PtrFromString(homeDir)
	}
	envBlock := buildUTF16EnvBlock(env)
	var envPtr uintptr
	if len(envBlock) > 0 {
		envPtr = uintptr(unsafe.Pointer(&envBlock[0]))
	}

	var stderrHandle uintptr
	if procGetStdHandle.Find() == nil {
		stderrHandle, _, _ = procGetStdHandle.Call(uintptr(winStdErrorHandleConst))
	}

	var si winStartupInfoW
	si.cb = uint32(unsafe.Sizeof(si))
	si.lpDesktop = deskPtr
	si.dwFlags = winStartFUseShowWindow | winStartFForceOffFeedback | winStartFUseStdHandles
	si.wShowWindow = uint16(winSWHide)
	si.hStdInput = stdinR
	si.hStdOutput = stdoutW
	si.hStdError = stderrHandle

	var pi winProcessInformation
	cr, _, createErr := procCreateProcessAsUserW.Call(
		userTok,
		0,
		uintptr(unsafe.Pointer(&cmdUTF16[0])),
		0,
		0,
		1, // bInheritHandles = TRUE for stdin/stdout pipes
		uintptr(winCreateNoWindowFlag|createUnicodeEnvironment),
		envPtr,
		uintptr(unsafe.Pointer(workDirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if cr == 0 || pi.hProcess == 0 {
		return nil, true, createErr
	}
	if pi.hThread != 0 {
		procCloseHandle.Call(pi.hThread)
	}
	defer procCloseHandle.Call(pi.hProcess)

	// Close child-side ends in parent so EOF propagates cleanly.
	closePipeHandle(&stdinR)
	closePipeHandle(&stdoutW)

	if len(stdinData) > 0 {
		go func(h uintptr, data []byte) {
			remaining := data
			for len(remaining) > 0 {
				var written uint32
				wr, _, _ := procWriteFile.Call(
					h,
					uintptr(unsafe.Pointer(&remaining[0])),
					uintptr(uint32(len(remaining))),
					uintptr(unsafe.Pointer(&written)),
					0,
				)
				if wr == 0 || written == 0 {
					break
				}
				remaining = remaining[written:]
			}
			procCloseHandle.Call(h)
		}(stdinW, stdinData)
		stdinW = 0
	} else {
		closePipeHandle(&stdinW)
	}

	var outBuf bytes.Buffer
	readDone := make(chan struct{})
	go func(h uintptr) {
		defer close(readDone)
		tmp := make([]byte, 4096)
		for {
			var n uint32
			rr, _, _ := procReadFile.Call(
				h,
				uintptr(unsafe.Pointer(&tmp[0])),
				uintptr(len(tmp)),
				uintptr(unsafe.Pointer(&n)),
				0,
			)
			if rr == 0 || n == 0 {
				break
			}
			outBuf.Write(tmp[:n])
		}
	}(stdoutR)

	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 3000
	}
	wr, _, _ := procWaitForSingleObject.Call(pi.hProcess, uintptr(ms))
	if uint32(wr) == waitTimeoutCode {
		_, _, _ = procTerminateProcess.Call(pi.hProcess, 1)
		_, _, _ = procWaitForSingleObject.Call(pi.hProcess, 500)
		closePipeHandle(&stdoutR)
		<-readDone
		return outBuf.Bytes(), true, context.DeadlineExceeded
	}
	if uint32(wr) != winWaitObject0 {
		closePipeHandle(&stdoutR)
		<-readDone
		return outBuf.Bytes(), true, syscall.EINVAL
	}
	<-readDone
	var exitCode uint32
	if gr, _, _ := procGetExitCodeProcess.Call(pi.hProcess, uintptr(unsafe.Pointer(&exitCode))); gr != 0 && exitCode != 0 {
		return outBuf.Bytes(), true, syscall.Errno(exitCode)
	}
	return outBuf.Bytes(), true, nil
}
