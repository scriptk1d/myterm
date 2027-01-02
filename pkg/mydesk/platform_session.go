// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"myterm/pkg/sysfallback"
)

// PlatformSessionInfo describes the validated target graphical desktop session for an independent Background Host.
type PlatformSessionInfo struct {
	SessionType    string // "windows-interactive", "macos-aqua", "linux-x11", "linux-wayland"
	SessionTarget  string // e.g. ":1", "wayland-0 (GNOME)", "wayland-0 (KDE)", "console"
	Compositor     string // e.g. "GNOME", "KDE", "Aqua", "DWM", "X11"
	X11Display     string
	X11SocketPath  string
	XAuthority     string
	WaylandDisplay string
	Blocked        bool
	BlockReason    string
	BlockDetail    string
}

// PlatformLauncherStatus describes the OS-native user session launcher or SCM service registration state.
type PlatformLauncherStatus struct {
	Supported  bool   `json:"supported"`
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"`
	Path       string `json:"path,omitempty"`
	UnitOrName string `json:"unit_or_name,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

func runTestLauncherHookIfConfigured(ctx context.Context, appID, targetDisplay string) (bool, error) {
	hookCmd := strings.TrimSpace(os.Getenv("MYTERM_SESSION_LAUNCHER_CMD"))
	if hookCmd == "" {
		return false, nil
	}
	parts := strings.Fields(hookCmd)
	if len(parts) == 0 {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Env = append(os.Environ(),
		"MYTERM_LAUNCHER_APP_ID="+appID,
		"MYTERM_LAUNCHER_TARGET_DISPLAY="+targetDisplay,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return true, &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message:    strings.TrimSpace(string(out)) + " (" + err.Error() + ")",
		}
	}
	return true, nil
}

// SpawnDetachedBackgroundSessionProcess validates that the current user has an unambiguous active graphical session
// and spawns `<executable> service run mydesk --mode background` detached from the caller's controlling terminal.
func SpawnDetachedBackgroundSessionProcess(_ string, targetDisplay string) error {
	sess, err := ResolveTargetGraphicalSession(targetDisplay)
	if err != nil {
		return err
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    "unable to resolve running executable path for detached session spawn",
		}
	}

	args := []string{"service", "run", "mydesk", "--mode", "background"}
	if strings.TrimSpace(targetDisplay) != "" {
		args = append(args, "--target-display", strings.TrimSpace(targetDisplay))
	} else if sess.X11Display != "" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" {
		args = append(args, "--target-display", sess.X11Display)
	}

	cmd := exec.Command(exePath, args...)
	sysfallback.HideSubprocessWindow(cmd)
	configureDetachedSessionCmd(cmd)

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer func() { _ = devNull.Close() }()
	}

	env := os.Environ()
	if sess.X11Display != "" {
		env = upsertEnvVar(env, "DISPLAY", sess.X11Display)
	}
	if sess.XAuthority != "" {
		env = upsertEnvVar(env, "XAUTHORITY", sess.XAuthority)
	}
	if sess.WaylandDisplay != "" {
		env = upsertEnvVar(env, "WAYLAND_DISPLAY", sess.WaylandDisplay)
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		return &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    fmt.Sprintf("failed to spawn detached background session process: %v", err),
		}
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func upsertEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+val)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}
