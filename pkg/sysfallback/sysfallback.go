/**
 * @file sysfallback.go
 * @brief Cross-platform Host & Target capability detection, dynamic runtime/temp path resolution,
 *        portable sbin/Homebrew/NixOS PATH normalization, UTF-8 PowerShell/cmd wrapping, and multi-tier
 *        privilege escalation (`uid==0` direct bypass -> `sudo` -> `doas` -> `su`).
 * @ingroup sysfallback
 */
package sysfallback

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
)

// StandardPOSIXPathExport normalizes non-login SSH and local shell PATH across Linux (/sbin, /usr/sbin),
// BSD (/usr/local/sbin), macOS Apple Silicon & Intel Homebrew (/opt/homebrew/bin, /usr/local/bin),
// NixOS (/run/current-system/sw/bin), and Android/embedded (/system/bin) environments.
const StandardPOSIXPathExport = `export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/sbin:/opt/homebrew/bin:/run/current-system/sw/bin:/system/bin"`

// ShellSingleQuote wraps s in POSIX-safe single quotes, escaping embedded single quotes cleanly.
func ShellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// PrependStandardPOSIXPath prepends StandardPOSIXPathExport to a POSIX shell command string.
func PrependStandardPOSIXPath(script string) string {
	trimmed := strings.TrimSpace(script)
	if trimmed == "" {
		return StandardPOSIXPathExport
	}
	if strings.Contains(trimmed, "/opt/homebrew/bin") && strings.Contains(trimmed, "/usr/local/sbin") {
		return script
	}
	return StandardPOSIXPathExport + "\n" + script
}

// WrapPOSIXPrivilegeCommand wraps an inner POSIX shell command with multi-tier privilege detection:
//  1. When `!useSudo`: prepends StandardPOSIXPathExport so administrative tools in `/sbin`, `/usr/sbin`,
//     `/opt/homebrew/bin`, or `/run/current-system/sw/bin` are always located without hardcoded paths.
//  2. When `useSudo`:
//     - Tier 1 (`id -u == 0`): executes directly via `sh -c` without calling `sudo` (preventing failures on
//       root containers, OpenWrt, Alpine root, or embedded boards where `sudo` is not installed).
//     - Tier 2 (`sudo`): uses `sudo -n` (or `sudo -S -p ''` when `hasStdinPass` is true).
//     - Tier 3 (`doas`): automatically falls back to OpenDoas (`doas -n` or `doas`) on Alpine/BSD/Void targets.
//     - Tier 4 (`su`): when `hasStdinPass` is true and neither `sudo` nor `doas` exists, falls back to `su root -c`.
func WrapPOSIXPrivilegeCommand(innerCmd string, useSudo, hasStdinPass bool) string {
	withPath := PrependStandardPOSIXPath(innerCmd)
	if !useSudo {
		return withPath
	}
	q := ShellSingleQuote(withPath)
	if hasStdinPass {
		return fmt.Sprintf(
			`if [ "$(id -u 2>/dev/null)" = "0" ]; then sh -c %s; `+
				`elif command -v sudo >/dev/null 2>&1; then sudo -S -p '' sh -c %s; `+
				`elif command -v doas >/dev/null 2>&1; then doas sh -c %s; `+
				`elif command -v su >/dev/null 2>&1; then su root -c %s; `+
				`else echo "[sudo] privilege escalation tool (sudo/doas/su) not installed on target" >&2; exit 1; fi`,
			q, q, q, q,
		)
	}
	return fmt.Sprintf(
		`if [ "$(id -u 2>/dev/null)" = "0" ]; then sh -c %s; `+
			`elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c %s; `+
			`elif command -v doas >/dev/null 2>&1; then doas -n sh -c %s; `+
			`else echo "[sudo] password or root privilege required" >&2; exit 1; fi`,
		q, q, q,
	)
}

// IsPrivilegeEscalationError reports whether command output indicates an authorization or missing-password failure
// across `sudo`, `doas`, `su`, `polkit`, or POSIX `EACCES`/`EPERM`.
func IsPrivilegeEscalationError(output string) bool {
	low := strings.ToLower(output)
	for _, needle := range []string{
		"a password is required",
		"password is required",
		"[sudo] password",
		"sudo: a terminal is required",
		"sorry, try again",
		"incorrect password",
		"authentication failure",
		"authentication failed",
		"doas: operation not permitted",
		"doas: authentication failed",
		"su: authentication failure",
		"must be root",
		"must be superuser",
		"operation not permitted",
		"permission denied",
		"not in the sudoers",
		"privilege required",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

// HostRuntimeDir resolves a writable runtime or temporary directory on the local Host OS
// without hardcoding `/tmp`. It checks `$XDG_RUNTIME_DIR` (on Unix), `os.TempDir()`, and user cache/home fallbacks.
func HostRuntimeDir() string {
	var candidates []string
	if runtime.GOOS != "windows" {
		if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
			candidates = append(candidates, xdg)
		}
	}
	if td := strings.TrimSpace(os.TempDir()); td != "" {
		candidates = append(candidates, td)
	}
	if cd, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cd) != "" {
		candidates = append(candidates, cd)
	}
	if hd, err := os.UserHomeDir(); err == nil && strings.TrimSpace(hd) != "" {
		candidates = append(candidates, hd)
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return filepath.Clean(dir)
		}
	}
	return filepath.Clean(os.TempDir())
}

// DefaultLocalSocketPath returns a platform-appropriate default Unix domain socket / IPC file path
// inside the host's active runtime or temp directory (never hardcoding `/tmp/myterm.sock`).
func DefaultLocalSocketPath(socketFileName string) string {
	name := strings.TrimSpace(socketFileName)
	if name == "" {
		name = "myterm.sock"
	}
	return filepath.Join(HostRuntimeDir(), name)
}

// POSIXWritableTempDirProbeCommand returns a portable POSIX shell one-liner that discovers
// the first existing, writable temporary directory on a remote target across standard Linux/BSD/macOS,
// rootless XDG sessions, RAM tmpfs (`/dev/shm`), Android/embedded (`/data/local/tmp`), and `$HOME`.
func POSIXWritableTempDirProbeCommand() string {
	return `for _d in "$TMPDIR" "$XDG_RUNTIME_DIR" /tmp /var/tmp /dev/shm /data/local/tmp "$HOME"; do ` +
		`if [ -n "$_d" ] && [ -d "$_d" ] && [ -w "$_d" ]; then printf '%s\n' "$_d"; exit 0; fi; ` +
		`done; pwd`
}

// PortablePOSIXRealpathSnippet returns a POSIX shell function `_myterm_realpath <path>` that resolves symlinks
// across GNU Linux (`readlink -f`), macOS/FreeBSD (`readlink` loop + `cd -P`), and stripped BusyBox targets.
const PortablePOSIXRealpathSnippet = `_myterm_realpath() {
  _p="$1"
  [ -z "$_p" ] && return 1
  if readlink -f "$_p" >/dev/null 2>&1; then
    readlink -f "$_p" 2>/dev/null
    return 0
  fi
  if [ -d "$_p" ]; then
    (cd -P "$_p" 2>/dev/null && pwd -P) && return 0
  fi
  _dir=$(dirname "$_p" 2>/dev/null)
  _base=$(basename "$_p" 2>/dev/null)
  if [ -L "$_p" ] && command -v readlink >/dev/null 2>&1; then
    _tgt=$(readlink "$_p" 2>/dev/null)
    case "$_tgt" in
      /*) _p="$_tgt" ;;
      *) _p="$_dir/$_tgt" ;;
    esac
    if [ -d "$_p" ]; then
      (cd -P "$_p" 2>/dev/null && pwd -P) && return 0
    fi
    _dir=$(dirname "$_p" 2>/dev/null)
    _base=$(basename "$_p" 2>/dev/null)
  fi
  _abs=$(cd -P "$_dir" 2>/dev/null && pwd -P)
  if [ -n "$_abs" ]; then
    printf '%s/%s\n' "$_abs" "$_base"
  else
    printf '%s\n' "$_p"
  fi
}`

// EncodePowerShellUTF16LEBase64 encodes a PowerShell script (with automatic UTF-8 input/output console encoding
// initialization so Chinese/CJK characters never suffer CP936/GBK mojibake) as UTF-16LE Base64 for `-EncodedCommand`.
func EncodePowerShellUTF16LEBase64(script string) string {
	prepared := PrependPowerShellUTF8(script)
	u16 := utf16.Encode([]rune(prepared))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// BuildRemoteWindowsPowerShellDirect builds a shell-agnostic single PowerShell `-EncodedCommand` line
// containing zero `||`, `&`, `$`, or quotes so it executes cleanly whether Windows OpenSSH Server's
// `DefaultShell` is `cmd.exe`, Windows PowerShell 5.1 (`powershell.exe`), PowerShell 7 (`pwsh.exe`), or Git-Bash.
func BuildRemoteWindowsPowerShellDirect(psScript string) string {
	return "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + EncodePowerShellUTF16LEBase64(psScript)
}

// BuildRemoteWindowsPwshDirect builds a PowerShell 7 (`pwsh.exe`) `-EncodedCommand` invocation safe across all default shells.
func BuildRemoteWindowsPwshDirect(psScript string) string {
	return "pwsh.exe -NoProfile -NonInteractive -EncodedCommand " + EncodePowerShellUTF16LEBase64(psScript)
}

// BuildRemoteWindowsPowerShellWithCmdFallback builds a shell-agnostic remote Windows command that tries:
//  1. `powershell.exe` (Windows PowerShell 5.1, with UTF-8 output encoding),
//  2. `pwsh.exe` (PowerShell 7+, with UTF-8 output encoding),
//  3. `cmdFallback` (pure `cmd.exe` fallback prefixed with `chcp 65001 >nul 2>nul &`) when PowerShell is unavailable.
//
// Crucially, the fallback chain is wrapped inside `cmd.exe /d /c "..."` whenever quote-free so that
// Windows OpenSSH hosts configured with `DefaultShell = powershell.exe` (PowerShell 5.1, where top-level `||`
// is a parse error) pass the chain cleanly as a single argument to `cmd.exe`.
func BuildRemoteWindowsPowerShellWithCmdFallback(psScript string, cmdFallback string) string {
	enc := EncodePowerShellUTF16LEBase64(psScript)
	psInvoke := "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc
	pwshInvoke := "pwsh.exe -NoProfile -NonInteractive -EncodedCommand " + enc
	fb := strings.TrimSpace(cmdFallback)
	var chain string
	if fb == "" {
		chain = psInvoke + " || " + pwshInvoke
	} else {
		chain = psInvoke + " || " + pwshInvoke + " || (" + PrependCmdUTF8(fb) + ")"
	}
	if !strings.Contains(chain, `"`) {
		return `cmd.exe /d /c "` + chain + `"`
	}
	return chain
}

// ExecRemoteWindowsWithFallback executes `psScript` over an SSH `execFn` without any `||` shell operators:
//  1. Invokes `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <B64>` directly.
//  2. Falls back to `pwsh.exe -NoProfile -NonInteractive -EncodedCommand <B64>` if `powershell.exe` fails or lacks `expectedMarker`.
//  3. Falls back to `cmd.exe /d /c "<cmdFallback>"` when `cmdFallback` is non-empty and PowerShell is unavailable or blocked.
func ExecRemoteWindowsWithFallback(
	ctx context.Context,
	execFn func(ctx context.Context, command string) (string, error),
	psScript string,
	cmdFallback string,
	expectedMarker string,
) (string, error) {
	if execFn == nil {
		return "", fmt.Errorf("sysfallback: nil remote exec function")
	}
	hasMarker := func(out string) bool {
		norm := NormalizeWindowsText(out)
		if expectedMarker == "" {
			return strings.TrimSpace(norm) != ""
		}
		return strings.Contains(norm, expectedMarker)
	}

	out1, err1 := execFn(ctx, BuildRemoteWindowsPowerShellDirect(psScript))
	norm1 := NormalizeWindowsText(out1)
	if (err1 == nil && (expectedMarker == "" || strings.Contains(norm1, expectedMarker))) || (expectedMarker != "" && hasMarker(norm1)) {
		return norm1, nil
	}

	if ctx.Err() != nil {
		return norm1, err1
	}

	out2, err2 := execFn(ctx, BuildRemoteWindowsPwshDirect(psScript))
	norm2 := NormalizeWindowsText(out2)
	if (err2 == nil && (expectedMarker == "" || strings.Contains(norm2, expectedMarker))) || (expectedMarker != "" && hasMarker(norm2)) {
		return norm2, nil
	}

	fb := strings.TrimSpace(cmdFallback)
	if fb != "" && ctx.Err() == nil {
		cmdLine := PrependCmdUTF8(fb)
		if !strings.Contains(cmdLine, `"`) {
			cmdLine = `cmd.exe /d /c "` + cmdLine + `"`
		}
		out3, err3 := execFn(ctx, cmdLine)
		norm3 := NormalizeWindowsText(out3)
		if err3 == nil || strings.TrimSpace(norm3) != "" {
			return norm3, err3
		}
	}

	if strings.TrimSpace(norm1) != "" {
		return norm1, err1
	}
	return norm2, err1
}
