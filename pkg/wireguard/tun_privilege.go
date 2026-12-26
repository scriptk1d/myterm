// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file tun_privilege.go
 * @brief Cross-platform least-privilege TUN capability detection, error classification,
 *        and Linux setcap (CAP_NET_ADMIN) authorization helpers.
 * @ingroup wireguard
 */
package wireguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"myterm/pkg/sysfallback"
)

const (
	// CapNetAdminBit is the Linux kernel capability bit for CAP_NET_ADMIN (uapi/linux/capability.h).
	CapNetAdminBit = 12

	// Fallback reason codes emitted by ClientTunnel and Server when OS TUN creation falls back.
	FallbackReasonNone           = ""
	FallbackReasonWintunMissing  = "wintun_missing"
	FallbackReasonPrivilege      = "privilege_denied"
	FallbackReasonOSConfigFailed = "os_config_failed"
)

// ParseProcStatusHasCapNetAdmin parses a Linux /proc/self/status payload and checks whether
// CapEff has bit 12 (CAP_NET_ADMIN) set.
func ParseProcStatusHasCapNetAdmin(statusContent string) bool {
	for _, line := range strings.Split(statusContent, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		if hexVal == "" {
			return false
		}
		mask, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return false
		}
		return (mask & (uint64(1) << CapNetAdminBit)) != 0
	}
	return false
}

// ProcessHasCapNetAdmin reports whether the current process can create OS TUN interfaces natively.
func ProcessHasCapNetAdmin() bool {
	if runtime.GOOS == "windows" {
		return isCurrentProcessAdminWindows()
	}
	if os.Geteuid() == 0 {
		return true
	}
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile("/proc/self/status")
		if err == nil {
			return ParseProcStatusHasCapNetAdmin(string(raw))
		}
	}
	return false
}

// IsWintunMissingError reports whether err indicates Windows could not locate/load wintun.dll.
func IsWintunMissingError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "wintun.dll") ||
		strings.Contains(low, "error loading wintun") ||
		strings.Contains(low, "the specified module could not be found") ||
		strings.Contains(low, "unable to load library")
}

// IsTUNPrivilegeError reports whether err indicates missing CAP_NET_ADMIN / root / Administrator privileges.
func IsTUNPrivilegeError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "operation not permitted") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "eperm") ||
		strings.Contains(low, "eacces") ||
		strings.Contains(low, "access is denied") ||
		strings.Contains(low, "access denied") ||
		strings.Contains(low, "requires elevation") ||
		strings.Contains(low, "cap_net_admin")
}

// ClassifyTUNError maps an OS TUN creation error to a structured fallback reason code.
func ClassifyTUNError(err error) string {
	if err == nil {
		return FallbackReasonNone
	}
	if IsWintunMissingError(err) {
		return FallbackReasonWintunMissing
	}
	if IsTUNPrivilegeError(err) {
		return FallbackReasonPrivilege
	}
	return FallbackReasonOSConfigFailed
}

// ResolveCurrentExecutablePath returns the symlink-resolved path of the running myterm binary.
func ResolveCurrentExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if realPath, err := filepath.EvalSymlinks(exe); err == nil && realPath != "" {
		return realPath, nil
	}
	return exe, nil
}

// DetectSetcapFilesystemUnsupported reports whether exePath likely lives on a FUSE AppImage or
// temporary mount where Linux file capabilities (setcap) cannot persist or take effect.
func DetectSetcapFilesystemUnsupported(exePath string) (bool, string) {
	if strings.TrimSpace(os.Getenv("APPIMAGE")) != "" || strings.Contains(exePath, "/tmp/.mount_") {
		return true, "AppImage FUSE mount does not support persistent setcap file capabilities"
	}
	if strings.Contains(exePath, " (deleted)") {
		return true, "Executable binary has been replaced on disk; relaunch myterm first"
	}
	return false, ""
}

// testSystemBinDir is an unexported test hook allowing package unit tests to point at isolated shims
// while production builds strictly prefer root-owned /usr/sbin, /sbin, and /usr/bin paths over PATH.
var testSystemBinDir string

func resolveTrustedSystemBinary(name string, trustedPaths ...string) (string, error) {
	if testSystemBinDir != "" {
		cand := filepath.Join(testSystemBinDir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	for _, candidate := range trustedPaths {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p, nil
	}
	return "", fmt.Errorf("%s is not available on this system", name)
}

// ResolveSetcapBinary locates the setcap executable on Linux, preferring root-owned system paths before PATH.
func ResolveSetcapBinary() string {
	if p, err := resolveTrustedSystemBinary("setcap", "/usr/sbin/setcap", "/sbin/setcap", "/usr/bin/setcap"); err == nil {
		return p
	}
	return "/usr/sbin/setcap"
}

var allowedLinuxCapSpecs = map[string]bool{
	"cap_net_admin+ep":                      true,
	"cap_net_bind_service+ep":               true,
	"cap_net_admin,cap_net_bind_service+ep": true,
}

// IsAllowedLinuxCapSpec reports whether capSpec is in the least-privilege file capability allowlist.
func IsAllowedLinuxCapSpec(capSpec string) bool {
	spec := strings.ToLower(strings.TrimSpace(capSpec))
	if spec == "" {
		return true
	}
	return allowedLinuxCapSpecs[spec]
}

// EscapeWindowsCLIArg quotes a single argument using Windows CommandLineToArgvW backslash-and-quote rules.
func EscapeWindowsCLIArg(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '"' {
			needsQuote = true
			break
		}
	}
	if !needsQuote && !strings.HasSuffix(s, `\`) {
		return `"` + s + `"`
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			backslashes++
		case '"':
			for j := 0; j < backslashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			backslashes = 0
		default:
			for j := 0; j < backslashes; j++ {
				b.WriteByte('\\')
			}
			backslashes = 0
			b.WriteByte(s[i])
		}
	}
	for j := 0; j < backslashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// BuildLinuxSetcapCommand builds the least-privilege argv to grant only CAP_NET_ADMIN to exePath.
func BuildLinuxSetcapCommand(exePath string) []string {
	return BuildLinuxSetcapSpecCommand(exePath, "cap_net_admin+ep")
}

// BuildLinuxSetcapSpecCommand builds the least-privilege argv to grant capSpec (e.g. "cap_net_admin+ep" or "cap_net_bind_service+ep") to exePath.
func BuildLinuxSetcapSpecCommand(exePath, capSpec string) []string {
	spec := strings.TrimSpace(capSpec)
	if spec == "" {
		spec = "cap_net_admin+ep"
	}
	return []string{ResolveSetcapBinary(), spec, exePath}
}

// BuildLinuxSetcapPreview returns a human-readable command preview string for authorization modals.
func BuildLinuxSetcapPreview(exePath string) string {
	return BuildLinuxSetcapSpecPreview(exePath, "cap_net_admin+ep")
}

// BuildLinuxSetcapSpecPreview returns a human-readable setcap preview for capSpec.
func BuildLinuxSetcapSpecPreview(exePath, capSpec string) string {
	spec := strings.TrimSpace(capSpec)
	if spec == "" {
		spec = "cap_net_admin+ep"
	}
	return "setcap " + spec + " " + exePath
}

// BuildInstallWintunCLIArg formats the CommandLineToArgvW-safe parameter string for --install-wintun.
func BuildInstallWintunCLIArg(stagedDLLPath string) string {
	return "--install-wintun " + EscapeWindowsCLIArg(strings.TrimSpace(stagedDLLPath))
}

// BuildInstallWintunCLIArgWithHash formats the parameter string for --install-wintun and --install-wintun-sha256.
func BuildInstallWintunCLIArgWithHash(stagedDLLPath, sha256Hex string) string {
	base := BuildInstallWintunCLIArg(stagedDLLPath)
	if h := strings.ToLower(strings.TrimSpace(sha256Hex)); len(h) == 64 {
		return base + " --install-wintun-sha256 " + h
	}
	return base
}

// GrantLinuxCapNetAdmin executes `setcap cap_net_admin+ep <exePath>` using either pkexec (Polkit GUI)
// or `sudo -S -p ''` with the user-supplied password.
// Note: Linux file capabilities take effect on execve, so the caller should offer a 1-click relaunch
// after this returns nil.
func GrantLinuxCapNetAdmin(ctx context.Context, exePath, sudoPassword string, usePkexec bool) (string, error) {
	return GrantLinuxCapabilities(ctx, exePath, "cap_net_admin+ep", sudoPassword, usePkexec)
}

// GrantLinuxCapabilities grants minimal file capabilities (e.g. cap_net_admin+ep or cap_net_bind_service+ep) to exePath.
func GrantLinuxCapabilities(ctx context.Context, exePath, capSpec, sudoPassword string, usePkexec bool) (string, error) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return "", errors.New("setcap: empty executable path")
	}
	if !IsAllowedLinuxCapSpec(capSpec) {
		return "", fmt.Errorf("setcap: capability spec %q is not in the least-privilege allowlist", capSpec)
	}
	if unsupported, reason := DetectSetcapFilesystemUnsupported(exePath); unsupported {
		return "", errors.New(reason)
	}
	setcapArgs := BuildLinuxSetcapSpecCommand(exePath, strings.ToLower(strings.TrimSpace(capSpec)))

	var pwBuf []byte
	defer func() {
		for i := range pwBuf {
			pwBuf[i] = 0
		}
	}()

	var cmd *exec.Cmd
	if usePkexec {
		pkexecBin, err := resolveTrustedSystemBinary("pkexec", "/usr/bin/pkexec", "/bin/pkexec")
		if err != nil {
			return "", errors.New("pkexec is not available on this system")
		}
		cmd = exec.CommandContext(ctx, pkexecBin, setcapArgs...)
	} else {
		sudoBin, err := resolveTrustedSystemBinary("sudo", "/usr/bin/sudo", "/bin/sudo")
		if err != nil {
			return "", errors.New("sudo is not available on this system")
		}
		sudoArgs := append([]string{"-S", "-p", ""}, setcapArgs...)
		cmd = exec.CommandContext(ctx, sudoBin, sudoArgs...)
		pwBuf = make([]byte, len(sudoPassword)+1)
		copy(pwBuf, sudoPassword)
		pwBuf[len(sudoPassword)] = '\n'
		cmd.Stdin = bytes.NewReader(pwBuf)
	}
	sysfallback.HideSubprocessWindow(cmd)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	err := cmd.Run()
	out := strings.TrimSpace(outBuf.String())
	if err != nil {
		if out != "" {
			return out, fmt.Errorf("setcap failed: %s", out)
		}
		return "", fmt.Errorf("setcap failed: %w", err)
	}
	return out, nil
}
