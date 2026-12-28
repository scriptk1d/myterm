// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package flatpak

import (
	"errors"
	"reflect"
	"testing"
)

func TestFlatpakDetectionAndAppID(t *testing.T) {
	pEnv := Probe{
		GOOS: "linux",
		Getenv: func(k string) string {
			if k == "FLATPAK_ID" {
				return DefaultAppID
			}
			return ""
		},
		StatExists: func(string) bool { return false },
	}
	if !IsFlatpakWithProbe(pEnv) {
		t.Fatal("expected IsFlatpakWithProbe=true when FLATPAK_ID is set")
	}
	if got := AppIDWithProbe(pEnv); got != DefaultAppID {
		t.Fatalf("expected AppID=%q, got %q", DefaultAppID, got)
	}

	pInfo := Probe{
		GOOS:       "linux",
		Getenv:     func(string) string { return "" },
		StatExists: func(p string) bool { return p == FlatpakInfoPath },
		ReadFile: func(p string) ([]byte, error) {
			if p == FlatpakInfoPath {
				return []byte("[Application]\nname=io.github.scriptk1d.myterm\nruntime=runtime/org.gnome.Platform/x86_64/51\n"), nil
			}
			return nil, errors.New("not found")
		},
	}
	if !IsFlatpakWithProbe(pInfo) {
		t.Fatal("expected IsFlatpakWithProbe=true when /.flatpak-info exists")
	}
	if got := AppIDWithProbe(pInfo); got != DefaultAppID {
		t.Fatalf("expected AppID from /.flatpak-info=%q, got %q", DefaultAppID, got)
	}

	pDarwin := Probe{
		GOOS:   "darwin",
		Getenv: func(string) string { return DefaultAppID },
	}
	if IsFlatpakWithProbe(pDarwin) || AppIDWithProbe(pDarwin) != "" {
		t.Fatal("expected non-linux platform to report IsFlatpak=false")
	}
}

func TestHostSpawnCommand(t *testing.T) {
	baseProbe := Probe{
		GOOS: "linux",
		Getenv: func(k string) string {
			switch k {
			case "FLATPAK_ID":
				return DefaultAppID
			case "LANG":
				return "en_US.UTF-8"
			default:
				return ""
			}
		},
		LookPath: func(name string) (string, error) {
			if name == "flatpak-spawn" {
				return "/usr/bin/flatpak-spawn", nil
			}
			return "", errors.New("missing")
		},
	}

	path, args, ok := HostSpawnCommandWithProbe(baseProbe, "/home/alice", []string{"TERM=xterm-kitty", "FOO=bar"}, nil)
	if !ok {
		t.Fatal("expected HostSpawnCommandWithProbe to succeed inside Flatpak")
	}
	if path != "/usr/bin/flatpak-spawn" {
		t.Fatalf("unexpected spawn path: %q", path)
	}
	want := []string{
		"flatpak-spawn",
		"--host",
		"--directory=/home/alice",
		"--env=TERM=xterm-kitty",
		"--env=COLORTERM=truecolor",
		"--env=LANG=en_US.UTF-8",
		"--env=FOO=bar",
		"--",
		"/bin/sh",
		"-c",
		`exec "${SHELL:-/bin/sh}" -l`,
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("unexpected args:\ngot:  %#v\nwant: %#v", args, want)
	}

	// Explicit custom command should be forwarded verbatim after `--`.
	_, customArgs, ok := HostSpawnCommandWithProbe(baseProbe, "", nil, []string{"htop", "-d", "10"})
	if !ok {
		t.Fatal("expected custom command HostSpawnCommandWithProbe to succeed")
	}
	if len(customArgs) < 4 || customArgs[len(customArgs)-4] != "--" || customArgs[len(customArgs)-3] != "htop" {
		t.Fatalf("expected custom command after --, got %#v", customArgs)
	}

	// Opt-out via MYTERM_FLATPAK_SANDBOX_SHELL=1 must disable host spawning.
	optOutProbe := baseProbe
	optOutProbe.Getenv = func(k string) string {
		if k == "FLATPAK_ID" {
			return DefaultAppID
		}
		if k == "MYTERM_FLATPAK_SANDBOX_SHELL" {
			return "1"
		}
		return ""
	}
	if _, _, ok := HostSpawnCommandWithProbe(optOutProbe, "/home/alice", nil, nil); ok {
		t.Fatal("expected MYTERM_FLATPAK_SANDBOX_SHELL=1 to disable flatpak-spawn")
	}

	// Missing flatpak-spawn binary must fall back cleanly.
	noSpawnProbe := baseProbe
	noSpawnProbe.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, _, ok := HostSpawnCommandWithProbe(noSpawnProbe, "/home/alice", nil, nil); ok {
		t.Fatal("expected missing flatpak-spawn to return ok=false")
	}
}
