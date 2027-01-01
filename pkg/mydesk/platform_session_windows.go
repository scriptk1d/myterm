// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package mydesk

import (
	"context"
	"fmt"
	"strings"
)

// ResolveTargetGraphicalSession validates the active Windows interactive desktop session.
func ResolveTargetGraphicalSession(_ string) (PlatformSessionInfo, error) {
	sess := ProbeDesktopSessionState()
	target := "console"
	if sess.IsRDPSession {
		target = fmt.Sprintf("rdp-session-%d", sess.SessionID)
	} else if sess.SessionID > 0 {
		target = fmt.Sprintf("session-%d", sess.SessionID)
	}
	info := PlatformSessionInfo{
		SessionType:   "windows-interactive",
		SessionTarget: target,
		Compositor:    "DWM",
	}
	if sess.IsDisconnected || !sess.DesktopAccessible || (sess.IsWinlogonLocked && !sess.IsLocalSystem) {
		info.Blocked = true
		info.BlockReason = "WIN_DESKTOP_UNAVAILABLE"
		info.BlockDetail = "Windows desktop is locked, disconnected, or inaccessible to user-mode session"
	}
	return info, nil
}

// ProbeLivePlatformSessionHealth inspects live Windows interactive desktop availability.
func ProbeLivePlatformSessionHealth(_ PlatformSessionInfo) (blocked bool, reasonCode, detail string) {
	sess := ProbeDesktopSessionState()
	if !sess.DesktopAccessible || (sess.IsDisconnected && !sess.IsLocalSystem) || (sess.IsWinlogonLocked && !sess.IsLocalSystem) {
		return true, "WIN_DESKTOP_UNAVAILABLE", "Windows interactive desktop is locked, disconnected, or inaccessible"
	}
	return false, "", ""
}

// TriggerConfiguredPlatformSessionLauncher starts the installed `myterm-mydesk-svc` Windows Service via SCM
// WITHOUT triggering implicit UAC elevation (`"runas"`).
func TriggerConfiguredPlatformSessionLauncher(ctx context.Context, appID, targetDisplay string) error {
	if handled, err := runTestLauncherHookIfConfigured(ctx, appID, targetDisplay); handled {
		return err
	}
	st := QueryMyDeskWindowsServiceStatus()
	if !st.Installed {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message:    "Windows service myterm-mydesk-svc is not installed; install it explicitly or run `myterm --background --module mydesk` inside your desktop session",
		}
	}
	if st.Running {
		return nil
	}
	if err := StartInstalledMyDeskWindowsServiceNoElevate(); err != nil {
		msg := err.Error()
		if strings.Contains(strings.ToLower(msg), "denied") || strings.Contains(msg, "5") {
			return &HostStartError{
				ExitCode:   11,
				ReasonCode: "ERR_PERMISSION_DENIED",
				Message:    "starting myterm-mydesk-svc via SCM requires Administrator permissions (implicit UAC elevation is disabled on CLI)",
			}
		}
		return &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    msg,
		}
	}
	return nil
}
