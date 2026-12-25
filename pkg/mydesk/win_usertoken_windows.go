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
	"bytes"
	"context"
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
	userenvDLL = syscall.NewLazyDLL("userenv.dll")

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

func parseUTF16EnvironmentBlock(envBlockPtr uintptr) []string {
	if envBlockPtr == 0 {
		return nil
	}
	const maxUTF16Units = 256 * 1024
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(envBlockPtr)), maxUTF16Units)
	var out []string
	start := 0
	for i := 0; i < len(u16); i++ {
		if u16[i] == 0 {
			if i == start {
				break // Double NUL terminates environment block
			}
			entry := syscall.UTF16ToString(u16[start:i])
			if entry != "" && strings.IndexByte(entry, '=') > 0 {
				out = append(out, entry)
			}
			start = i + 1
		}
	}
	return out
}

func buildUserEnvironmentSlice(userTok uintptr, homeDir string) []string {
	if userTok != 0 && procCreateEnvironmentBlock.Find() == nil && procDestroyEnvironmentBlock.Find() == nil {
		var envPtr uintptr
		r, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envPtr)), userTok, 0)
		if r != 0 && envPtr != 0 {
			parsed := parseUTF16EnvironmentBlock(envPtr)
			procDestroyEnvironmentBlock.Call(envPtr)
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
func RunAsInteractiveDesktopUser(fn func()) {
	if fn == nil {
		return
	}
	if !IsRunningAsLocalSystem() {
		fn()
		return
	}
	rawTok, ok := queryInteractiveUserRawToken()
	if !ok {
		fn()
		return
	}
	impTok, okDup := duplicateUserToken(rawTok, tokenTypeImpersonation)
	procCloseHandle.Call(rawTok)
	if !okDup {
		fn()
		return
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer procCloseHandle.Call(impTok)

	r, _, _ := procImpersonateLoggedOnUser.Call(impTok)
	if r != 0 {
		defer procRevertToSelf.Call()
	}
	fn()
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

// RunHelperAsInteractiveDesktopUser launches a short-lived hidden helper invocation of `myterm.exe`
// under the logged-in interactive desktop user's primary token (`Explorer.exe` logon session & Medium integrity).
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
