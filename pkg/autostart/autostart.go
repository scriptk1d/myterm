// Copyright (c) 2026 scriptk1d. MIT NO Anthropic License.

/**
 * @file autostart.go
 * @brief Pure-Go, Zero-CGO cross-platform Launch-at-Login (Auto-Start on Boot) manager across:
 *        - Windows: Current-user Run registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\myterm`)
 *        - macOS:   User LaunchAgent plist (`~/Library/LaunchAgents/com.scriptk1d.myterm.plist`)
 *        - Linux:   XDG Desktop Autostart (`$XDG_CONFIG_HOME/autostart/myterm.desktop`)
 * @ingroup autostart
 */
package autostart

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	AppID           = "com.scriptk1d.myterm"
	AppDisplayName  = "myterm"
	WindowsRunValue = "myterm"
	LinuxDesktopFile = "myterm.desktop"
	MacOSPlistFile   = "com.scriptk1d.myterm.plist"
	AutostartArg     = "--autostart"
)

// WinRegistryBackend abstracts Windows HKCU Run registry operations for deterministic cross-OS testing.
type WinRegistryBackend interface {
	GetRunValue(name string) (string, bool, error)
	SetRunValue(name string, command string) error
	DeleteRunValue(name string) error
}

// Config customizes target OS, executable path, base config/home directory, or Windows registry backend.
type Config struct {
	GOOS           string
	ExecutablePath string
	ExtraArgs      []string
	// BaseDir overrides the parent autostart folder (`~/.config/autostart` on Linux, `~/Library/LaunchAgents` on macOS)
	// or simulates an isolated file-backed registry store when WinRegistry is nil on non-Windows test runs.
	BaseDir     string
	WinRegistry WinRegistryBackend
}

func resolveConfig(cfg Config) (goos string, exe string, args []string, err error) {
	goos = strings.ToLower(strings.TrimSpace(cfg.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	exe = strings.TrimSpace(cfg.ExecutablePath)
	if exe == "" {
		rawExe, eErr := os.Executable()
		if eErr != nil || strings.TrimSpace(rawExe) == "" {
			return "", "", nil, fmt.Errorf("autostart: resolve executable path: %w", eErr)
		}
		if realExe, rErr := filepath.EvalSymlinks(rawExe); rErr == nil && strings.TrimSpace(realExe) != "" {
			rawExe = realExe
		}
		exe = rawExe
	}
	if len(cfg.ExtraArgs) > 0 {
		args = append([]string(nil), cfg.ExtraArgs...)
	} else {
		args = []string{AutostartArg}
	}
	return goos, exe, args, nil
}

// EntryLocation returns the OS-native startup registration location (file path on Linux/macOS, registry key on Windows).
func EntryLocation(cfg Config) (string, error) {
	goos := strings.ToLower(strings.TrimSpace(cfg.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		if strings.TrimSpace(cfg.BaseDir) != "" && cfg.WinRegistry == nil && runtime.GOOS != "windows" {
			return filepath.Join(cfg.BaseDir, "win_hkcu_run.txt"), nil
		}
		return `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\` + WindowsRunValue, nil
	case "darwin":
		dir, err := resolveMacLaunchAgentsDir(cfg.BaseDir)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, MacOSPlistFile), nil
	default:
		dir, err := resolveLinuxAutostartDir(cfg.BaseDir)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, LinuxDesktopFile), nil
	}
}

// IsEnabled reports whether myterm is currently registered to start automatically at user login.
func IsEnabled() bool {
	on, _ := IsEnabledWithConfig(Config{})
	return on
}

// IsEnabledWithConfig reports whether autostart is enabled under cfg.
func IsEnabledWithConfig(cfg Config) (bool, error) {
	goos := strings.ToLower(strings.TrimSpace(cfg.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		reg := resolveWindowsBackend(cfg)
		if reg == nil {
			return false, errors.New("autostart: Windows registry backend unavailable")
		}
		val, ok, err := reg.GetRunValue(WindowsRunValue)
		if err != nil {
			return false, err
		}
		return ok && strings.TrimSpace(val) != "", nil

	case "darwin":
		p, err := EntryLocation(cfg)
		if err != nil {
			return false, err
		}
		b, rErr := os.ReadFile(p)
		if errors.Is(rErr, os.ErrNotExist) {
			return false, nil
		}
		if rErr != nil {
			return false, rErr
		}
		txt := string(b)
		return strings.Contains(txt, "<key>RunAtLoad</key>") && strings.Contains(txt, "<true/>"), nil

	default:
		p, err := EntryLocation(cfg)
		if err != nil {
			return false, err
		}
		b, rErr := os.ReadFile(p)
		if errors.Is(rErr, os.ErrNotExist) {
			return false, nil
		}
		if rErr != nil {
			return false, rErr
		}
		low := strings.ToLower(string(b))
		if strings.Contains(low, "hidden=true") || strings.Contains(low, "x-gnome-autostart-enabled=false") {
			return false, nil
		}
		return strings.Contains(low, "[desktop entry]") && strings.Contains(low, "exec="), nil
	}
}

// SetEnabled enables or disables OS login autostart for the running myterm executable.
func SetEnabled(enable bool) error {
	return SetEnabledWithConfig(enable, Config{})
}

// SetEnabledWithConfig registers or unregisters login autostart according to cfg.
func SetEnabledWithConfig(enable bool, cfg Config) error {
	goos, exe, args, err := resolveConfig(cfg)
	if err != nil {
		return err
	}

	switch goos {
	case "windows":
		reg := resolveWindowsBackend(cfg)
		if reg == nil {
			return errors.New("autostart: Windows registry backend unavailable")
		}
		if !enable {
			return reg.DeleteRunValue(WindowsRunValue)
		}
		return reg.SetRunValue(WindowsRunValue, FormatWindowsRunCommand(exe, args))

	case "darwin":
		plistPath, pErr := EntryLocation(cfg)
		if pErr != nil {
			return pErr
		}
		if !enable {
			if rErr := os.Remove(plistPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				return rErr
			}
			return nil
		}
		content := BuildMacOSLaunchAgentPlist(exe, args)
		return writeFileAtomic(plistPath, []byte(content), 0o644)

	default:
		desktopPath, dErr := EntryLocation(cfg)
		if dErr != nil {
			return dErr
		}
		if !enable {
			if rErr := os.Remove(desktopPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				return rErr
			}
			return nil
		}
		content := BuildLinuxDesktopEntry(exe, args)
		return writeFileAtomic(desktopPath, []byte(content), 0o644)
	}
}

func resolveLinuxAutostartDir(baseOverride string) (string, error) {
	if strings.TrimSpace(baseOverride) != "" {
		return filepath.Clean(baseOverride), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "autostart"), nil
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "autostart"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("autostart: cannot resolve Linux XDG config directory")
	}
	return filepath.Join(home, ".config", "autostart"), nil
}

func resolveMacLaunchAgentsDir(baseOverride string) (string, error) {
	if strings.TrimSpace(baseOverride) != "" {
		return filepath.Clean(baseOverride), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("autostart: cannot resolve macOS user home directory")
	}
	return filepath.Join(home, "Library", "LaunchAgents"), nil
}

// FormatWindowsRunCommand quotes exePath and arguments for `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
func FormatWindowsRunCommand(exePath string, args []string) string {
	quotedExe := `"` + strings.ReplaceAll(strings.TrimSpace(exePath), `"`, `\"`) + `"`
	if len(args) == 0 {
		return quotedExe
	}
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, quotedExe)
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.ContainsAny(a, " \t\"") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

// BuildLinuxDesktopEntry generates a freedesktop.org XDG Autostart `.desktop` file.
func BuildLinuxDesktopEntry(exePath string, args []string) string {
	escapeDesktopArg := func(s string) string {
		// Quote per Desktop Entry Specification for paths containing spaces or special characters
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(s)
		return `"` + escaped + `"`
	}
	execParts := []string{escapeDesktopArg(exePath)}
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.ContainsAny(a, " \t\"\\`$") {
			execParts = append(execParts, escapeDesktopArg(a))
		} else {
			execParts = append(execParts, a)
		}
	}
	return strings.Join([]string{
		"[Desktop Entry]",
		"Type=Application",
		"Version=1.0",
		"Name=" + AppDisplayName,
		"Comment=Zero-CGO Cross-Platform Multi-Protocol Terminal & Remote Desktop Workbench",
		"Exec=" + strings.Join(execParts, " "),
		"Icon=myterm",
		"Terminal=false",
		"Categories=System;TerminalEmulator;Network;",
		"StartupNotify=false",
		"X-GNOME-Autostart-enabled=true",
		"X-KDE-autostart-after=panel",
		"",
	}, "\n")
}

// BuildMacOSLaunchAgentPlist generates a valid macOS `~/Library/LaunchAgents/com.scriptk1d.myterm.plist`.
func BuildMacOSLaunchAgentPlist(exePath string, args []string) string {
	xmlEsc := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	var progArgs strings.Builder
	fmt.Fprintf(&progArgs, "        <string>%s</string>\n", xmlEsc.Replace(exePath))
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a != "" {
			fmt.Fprintf(&progArgs, "        <string>%s</string>\n", xmlEsc.Replace(a))
		}
	}
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n" +
		"<dict>\n" +
		"    <key>Label</key>\n" +
		"    <string>" + AppID + "</string>\n" +
		"    <key>ProgramArguments</key>\n" +
		"    <array>\n" +
		progArgs.String() +
		"    </array>\n" +
		"    <key>RunAtLoad</key>\n" +
		"    <true/>\n" +
		"    <key>KeepAlive</key>\n" +
		"    <false/>\n" +
		"    <key>ProcessType</key>\n" +
		"    <string>Interactive</string>\n" +
		"</dict>\n" +
		"</plist>\n"
}

func writeFileAtomic(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".myterm-autostart-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, destPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// fileBackedWinRegistry simulates HKCU Run inside an isolated BaseDir during tests so even on Windows
// `newIsolatedTestApp` never mutates the developer's real Windows Run registry key!
type fileBackedWinRegistry struct {
	filePath string
}

func (f fileBackedWinRegistry) GetRunValue(name string) (string, bool, error) {
	b, err := os.ReadFile(f.filePath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	prefix := name + "="
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), true, nil
		}
	}
	return "", false, nil
}

func (f fileBackedWinRegistry) SetRunValue(name string, command string) error {
	return writeFileAtomic(f.filePath, []byte(name+"="+command+"\n"), 0o600)
}

func (f fileBackedWinRegistry) DeleteRunValue(_ string) error {
	if err := os.Remove(f.filePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func resolveWindowsBackend(cfg Config) WinRegistryBackend {
	if cfg.WinRegistry != nil {
		return cfg.WinRegistry
	}
	if strings.TrimSpace(cfg.BaseDir) != "" {
		return fileBackedWinRegistry{filePath: filepath.Join(cfg.BaseDir, "win_hkcu_run.txt")}
	}
	return defaultNativeWindowsRegistry()
}
