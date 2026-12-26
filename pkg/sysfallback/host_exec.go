/**
 * @file host_exec.go
 * @brief Local Host OS shell, PowerShell/cmd, URL/file opener, and binary discovery with multi-tier fallbacks,
 *        automatic Windows `CREATE_NO_WINDOW` popup suppression, and UTF-8 / GB18030 / UTF-16 output normalization.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	hostShellOnce sync.Once
	cachedPosixSh string

	hostPSOnce   sync.Once
	cachedPSPath string
)

// ResolveHostShCommand locates a working POSIX-compatible shell on the local Host without hardcoding `/bin/bash`.
// It checks `$SHELL` (when compatible), `sh` in PATH, standard FHS/NixOS/Homebrew/Android paths, and `bash`/`zsh`/`ash`/`dash`.
func ResolveHostShCommand() string {
	hostShellOnce.Do(func() {
		cachedPosixSh = discoverHostShCommand()
	})
	return cachedPosixSh
}

func discoverHostShCommand() string {
	if p, err := exec.LookPath("sh"); err == nil && p != "" {
		return p
	}
	for _, cand := range []string{
		"/bin/sh",
		"/usr/bin/sh",
		"/run/current-system/sw/bin/sh",
		"/system/bin/sh",
		"bash",
		"dash",
		"ash",
		"zsh",
		"/bin/bash",
		"/usr/bin/bash",
		"/bin/zsh",
	} {
		if filepath.IsAbs(cand) {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand
			}
			continue
		}
		if p, err := exec.LookPath(cand); err == nil && p != "" {
			return p
		}
	}
	if envSh := strings.TrimSpace(os.Getenv("SHELL")); envSh != "" {
		if info, err := os.Stat(envSh); err == nil && !info.IsDir() {
			return envSh
		}
	}
	return "sh"
}

// ResolveHostInteractiveShell locates the preferred interactive login shell for local terminal tabs & MyDesk shell channels.
func ResolveHostInteractiveShell() (bin string, argv []string) {
	if runtime.GOOS == "windows" {
		if pwsh, err := exec.LookPath("pwsh.exe"); err == nil && pwsh != "" {
			return pwsh, []string{filepath.Base(pwsh), "-NoLogo"}
		}
		if ps, ok := ResolveHostPowerShell(); ok {
			return ps, []string{filepath.Base(ps), "-NoLogo"}
		}
		comspec := ResolveHostWindowsCmdExe()
		return comspec, []string{filepath.Base(comspec)}
	}
	if envSh := strings.TrimSpace(os.Getenv("SHELL")); envSh != "" {
		if info, err := os.Stat(envSh); err == nil && !info.IsDir() {
			return envSh, []string{envSh}
		}
	}
	preferred := []string{"zsh", "bash", "fish", "sh"}
	if runtime.GOOS != "darwin" {
		preferred = []string{"bash", "zsh", "ash", "sh"}
	}
	for _, name := range preferred {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p, []string{p}
		}
	}
	sh := ResolveHostShCommand()
	return sh, []string{sh}
}

// ResolveHostPowerShell discovers `powershell.exe` or `pwsh.exe` on a Windows Host,
// checking PATH as well as `%SystemRoot%` and `%ProgramFiles%` when PATH is stripped.
func ResolveHostPowerShell() (string, bool) {
	hostPSOnce.Do(func() {
		cachedPSPath = discoverHostPowerShell()
	})
	return cachedPSPath, cachedPSPath != ""
}

func discoverHostPowerShell() string {
	for _, name := range []string{"powershell.exe", "pwsh.exe", "pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p
		}
	}
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		p := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	for _, envKey := range []string{"ProgramFiles", "ProgramW6432"} {
		if pf := strings.TrimSpace(os.Getenv(envKey)); pf != "" {
			p := filepath.Join(pf, "PowerShell", "7", "pwsh.exe")
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p
			}
		}
	}
	return ""
}

// ResolveHostWindowsCmdExe locates `cmd.exe` on Windows via `%ComSpec%`, PATH, or `%SystemRoot%\System32\cmd.exe`.
func ResolveHostWindowsCmdExe() string {
	if cs := strings.TrimSpace(os.Getenv("ComSpec")); cs != "" {
		if info, err := os.Stat(cs); err == nil && !info.IsDir() {
			return cs
		}
	}
	if p, err := exec.LookPath("cmd.exe"); err == nil && p != "" {
		return p
	}
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		p := filepath.Join(sysRoot, "System32", "cmd.exe")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return "cmd.exe"
}

// ExecHostShCommand runs a POSIX shell command on the local Host with normalized PATH, hidden subprocess window, and optional stdin.
func ExecHostShCommand(ctx context.Context, script string, stdin io.Reader) (string, error) {
	sh := ResolveHostShCommand()
	cmd := exec.CommandContext(ctx, sh, "-c", PrependStandardPOSIXPath(script))
	HideSubprocessWindow(cmd)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// ExecHostWindowsPowerShellWithFallback executes `psScript` using the discovered host PowerShell/pwsh engine
// with hidden console window (`CREATE_NO_WINDOW`) and automatic UTF-8 / GB18030 / UTF-16 output normalization,
// falling back to `cmd.exe /d /s /c <cmdFallback>` when PowerShell is absent or blocked by policy.
func ExecHostWindowsPowerShellWithFallback(ctx context.Context, psScript string, cmdFallback string, stdin io.Reader) (string, error) {
	if psBin, ok := ResolveHostPowerShell(); ok {
		enc := EncodePowerShellUTF16LEBase64(psScript)
		args := []string{"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden"}
		if strings.HasSuffix(strings.ToLower(psBin), "powershell.exe") || strings.HasSuffix(strings.ToLower(psBin), "powershell") {
			args = append(args, "-ExecutionPolicy", "Bypass")
		}
		args = append(args, "-EncodedCommand", enc)
		cmd := exec.CommandContext(ctx, psBin, args...)
		HideSubprocessWindow(cmd)
		if stdin != nil {
			cmd.Stdin = stdin
		}
		out, err := cmd.CombinedOutput()
		if err == nil || len(bytes.TrimSpace(out)) > 0 {
			return NormalizeWindowsCommandOutput(out), err
		}
	}
	fb := strings.TrimSpace(cmdFallback)
	if fb == "" {
		return "", errors.New("sysfallback: PowerShell unavailable and no cmd.exe fallback provided")
	}
	cmdBin := ResolveHostWindowsCmdExe()
	cmd := exec.CommandContext(ctx, cmdBin, "/d", "/s", "/c", PrependCmdUTF8(fb))
	HideSubprocessWindow(cmd)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	return NormalizeWindowsCommandOutput(out), err
}

// LookupHostBinary locates an executable on the local Host across both `$PATH` and standard platform administrative
// directories (`/usr/local/sbin`, `/usr/sbin`, `/sbin`, `/opt/homebrew/bin`, `/run/current-system/sw/bin`, etc.).
func LookupHostBinary(names ...string) (string, bool) {
	extraDirs := []string{
		"/usr/local/sbin",
		"/usr/local/bin",
		"/usr/sbin",
		"/usr/bin",
		"/sbin",
		"/bin",
		"/opt/homebrew/sbin",
		"/opt/homebrew/bin",
		"/run/current-system/sw/bin",
	}
	for _, name := range names {
		clean := strings.TrimSpace(name)
		if clean == "" {
			continue
		}
		if p, err := exec.LookPath(clean); err == nil && p != "" {
			return p, true
		}
		if runtime.GOOS != "windows" && !filepath.IsAbs(clean) {
			for _, dir := range extraDirs {
				cand := filepath.Join(dir, clean)
				if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
					return cand, true
				}
			}
		}
	}
	return "", false
}

func isASCIIURLSchemePrefix(s string) (string, bool) {
	colon := strings.IndexByte(s, ':')
	// Single-letter `<drive>:\` or `<drive>:/` is a Windows local path, not a URI scheme.
	if colon < 2 {
		return "", false
	}
	for i := 0; i < colon; i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isOther := (i > 0) && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')
		if !isAlpha && !isOther {
			return "", false
		}
	}
	return strings.ToLower(s[:colon]), true
}

// OpenHostURLOrFile launches the OS desktop handler for a validated URL or local file path.
func OpenHostURLOrFile(target string) error {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return errors.New("sysfallback: empty target URL or file path")
	}
	if strings.ContainsAny(clean, "\x00\r\n") {
		return errors.New("sysfallback: invalid control characters in target")
	}
	if strings.HasPrefix(clean, "-") {
		return errors.New("sysfallback: target must not start with '-'")
	}
	if strings.HasPrefix(clean, `\\`) || strings.HasPrefix(clean, "//") {
		return errors.New("sysfallback: UNC network paths are blocked in OpenHostURLOrFile")
	}
	if scheme, isScheme := isASCIIURLSchemePrefix(clean); isScheme {
		switch scheme {
		case "http", "https", "mailto", "spice":
		default:
			return fmt.Errorf("sysfallback: disallowed URI scheme %q in OpenHostURLOrFile", scheme)
		}
	}

	switch runtime.GOOS {
	case "darwin":
		if bin, ok := LookupHostBinary("open"); ok {
			c := exec.Command(bin, clean)
			HideSubprocessWindow(c)
			return c.Start()
		}
		return errors.New("sysfallback: macOS open utility not found")

	case "windows":
		if bin, ok := LookupHostBinary("rundll32.exe", "rundll32"); ok {
			c := exec.Command(bin, "url.dll,FileProtocolHandler", clean)
			HideSubprocessWindow(c)
			if err := c.Start(); err == nil {
				return nil
			}
		}
		if strings.ContainsAny(clean, `&|^%<>"`) {
			return errors.New("sysfallback: unsafe cmd.exe metacharacters in Windows open target")
		}
		cmdBin := ResolveHostWindowsCmdExe()
		c := exec.Command(cmdBin, "/d", "/c", "start", "", clean)
		HideSubprocessWindow(c)
		return c.Start()

	default:
		if bin, ok := LookupHostBinary("xdg-open"); ok {
			c := exec.Command(bin, clean)
			HideSubprocessWindow(c)
			return c.Start()
		}
		if bin, ok := LookupHostBinary("gio"); ok {
			c := exec.Command(bin, "open", "--", clean)
			HideSubprocessWindow(c)
			return c.Start()
		}
		if bin, ok := LookupHostBinary("wslview"); ok {
			c := exec.Command(bin, clean)
			HideSubprocessWindow(c)
			return c.Start()
		}
		for _, alt := range []string{"sensible-browser", "x-www-browser"} {
			if bin, ok := LookupHostBinary(alt); ok {
				c := exec.Command(bin, clean)
				HideSubprocessWindow(c)
				return c.Start()
			}
		}
		if envBrowser := strings.TrimSpace(os.Getenv("BROWSER")); envBrowser != "" {
			fields := strings.Fields(envBrowser)
			if len(fields) > 0 {
				if bin, ok := LookupHostBinary(fields[0]); ok {
					args := append(fields[1:], "--", clean)
					c := exec.Command(bin, args...)
					HideSubprocessWindow(c)
					return c.Start()
				}
			}
		}
		return fmt.Errorf("sysfallback: no desktop opener (xdg-open/gio/wslview/$BROWSER) found on %s", runtime.GOOS)
	}
}
