// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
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
	XAuthority     string
	WaylandDisplay string
	Blocked        bool
	BlockReason    string
	BlockDetail    string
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
