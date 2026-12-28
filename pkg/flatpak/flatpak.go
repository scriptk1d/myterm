// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file flatpak.go
 * @brief Flatpak sandbox detection and host shell spawning helpers (`flatpak-spawn --host`).
 * @ingroup flatpak
 */
package flatpak

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

const (
	// DefaultAppID is the canonical reverse-DNS Flatpak/Flathub application ID for myterm.
	DefaultAppID = "io.github.scriptk1d.myterm"
	// FlatpakInfoPath is the standard file mounted by bwrap inside every Flatpak sandbox.
	FlatpakInfoPath = "/.flatpak-info"
)

// Probe abstracts OS environment and filesystem checks so Flatpak detection and
// host-shell argument synthesis are 100% deterministic in unit tests.
type Probe struct {
	GOOS         string
	Getenv       func(string) string
	ReadFile     func(string) ([]byte, error)
	StatExists   func(string) bool
	LookPath     func(string) (string, error)
}

func defaultProbe() Probe {
	return Probe{
		GOOS:     runtime.GOOS,
		Getenv:   os.Getenv,
		ReadFile: os.ReadFile,
		StatExists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		LookPath: exec.LookPath,
	}
}

// IsFlatpak reports whether the current process is executing inside a Linux Flatpak sandbox.
func IsFlatpak() bool {
	return IsFlatpakWithProbe(defaultProbe())
}

// IsFlatpakWithProbe reports whether the probed environment is a Linux Flatpak sandbox.
func IsFlatpakWithProbe(p Probe) bool {
	if p.GOOS != "linux" {
		return false
	}
	if p.Getenv != nil && strings.TrimSpace(p.Getenv("FLATPAK_ID")) != "" {
		return true
	}
	if p.StatExists != nil && p.StatExists(FlatpakInfoPath) {
		return true
	}
	return false
}

// AppID returns the active Flatpak application ID (from $FLATPAK_ID or /.flatpak-info),
// or an empty string when not running under Flatpak.
func AppID() string {
	return AppIDWithProbe(defaultProbe())
}

// AppIDWithProbe returns the Flatpak application ID from the provided probe.
func AppIDWithProbe(p Probe) string {
	if p.GOOS != "linux" {
		return ""
	}
	if p.Getenv != nil {
		if id := strings.TrimSpace(p.Getenv("FLATPAK_ID")); id != "" {
			return id
		}
	}
	if p.ReadFile != nil {
		if data, err := p.ReadFile(FlatpakInfoPath); err == nil {
			if id := parseFlatpakInfoAppID(string(data)); id != "" {
				return id
			}
		}
	}
	return ""
}

func parseFlatpakInfoAppID(content string) string {
	inAppSection := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inAppSection = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "Application")
			continue
		}
		if !inAppSection {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "name") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ShouldUseHostShell reports whether local terminal sessions should escape the Flatpak
// sandbox via `flatpak-spawn --host`. Set MYTERM_FLATPAK_SANDBOX_SHELL=1 to opt out.
func ShouldUseHostShell() bool {
	return ShouldUseHostShellWithProbe(defaultProbe())
}

// ShouldUseHostShellWithProbe reports whether the probed environment should use host shell spawning.
func ShouldUseHostShellWithProbe(p Probe) bool {
	if !IsFlatpakWithProbe(p) {
		return false
	}
	if p.Getenv != nil && strings.TrimSpace(p.Getenv("MYTERM_FLATPAK_SANDBOX_SHELL")) == "1" {
		return false
	}
	return true
}

// HostSpawnCommand builds a `flatpak-spawn --host` invocation for launching a host shell
// or command from inside a Flatpak sandbox. It returns ok=false when not running in Flatpak,
// when MYTERM_FLATPAK_SANDBOX_SHELL=1 is set, or when `flatpak-spawn` is unavailable.
func HostSpawnCommand(workDir string, extraEnv []string, cmd []string) (path string, args []string, ok bool) {
	return HostSpawnCommandWithProbe(defaultProbe(), workDir, extraEnv, cmd)
}

// HostSpawnCommandWithProbe is the deterministic test counterpart of HostSpawnCommand.
func HostSpawnCommandWithProbe(p Probe, workDir string, extraEnv []string, cmd []string) (path string, args []string, ok bool) {
	if !ShouldUseHostShellWithProbe(p) || p.LookPath == nil {
		return "", nil, false
	}
	spawnPath, err := p.LookPath("flatpak-spawn")
	if err != nil || strings.TrimSpace(spawnPath) == "" {
		return "", nil, false
	}

	args = []string{"flatpak-spawn", "--host"}
	if wd := strings.TrimSpace(workDir); wd != "" {
		args = append(args, "--directory="+wd)
	}

	// Forward terminal capability variables and explicit caller overrides without leaking
	// sandbox-only runtime paths (PATH, LD_LIBRARY_PATH, XDG_DATA_DIRS, GTK_*).
	forwarded := []string{
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
	}
	if p.Getenv != nil {
		for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE"} {
			if v := strings.TrimSpace(p.Getenv(k)); v != "" {
				forwarded = append(forwarded, k+"="+v)
			}
		}
	}
	forwarded = mergeEnvPairs(forwarded, extraEnv)
	for _, kv := range forwarded {
		if k, _, hasEq := strings.Cut(kv, "="); hasEq && strings.TrimSpace(k) != "" {
			args = append(args, "--env="+kv)
		}
	}

	args = append(args, "--")
	if len(cmd) > 0 {
		args = append(args, cmd...)
	} else {
		// Resolve the host user's configured login shell on the host side so Flatpak's
		// sandbox /bin/sh never overrides the user's real bash/zsh/fish shell.
		args = append(args, "/bin/sh", "-c", `exec "${SHELL:-/bin/sh}" -l`)
	}
	return spawnPath, args, true
}

func mergeEnvPairs(base, extra []string) []string {
	out := append([]string(nil), base...)
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		replaced := false
		for i, cur := range out {
			if ck, _, _ := strings.Cut(cur, "="); ck == k {
				out[i] = kv
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, kv)
		}
	}
	return out
}
