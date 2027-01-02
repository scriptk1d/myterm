// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package mydesk

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

const winCreateNewProcessGroup = 0x00000200

func configureDetachedSessionCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= winCreateNewProcessGroup
}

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

// InspectPlatformSessionLauncher queries Windows SCM registration status for `myterm-mydesk-svc` without elevation.
func InspectPlatformSessionLauncher(_ string) PlatformLauncherStatus {
	winSt := QueryMyDeskWindowsServiceStatus()
	return PlatformLauncherStatus{
		Supported:  winSt.Supported,
		Configured: winSt.Installed,
		Enabled:    winSt.Installed,
		Kind:       "windows-scm",
		Path:       winSt.ConfigPath,
		UnitOrName: MyDeskWindowsServiceName,
		Detail:     winSt.StateText,
	}
}

// InstallPlatformSessionLauncher registers `myterm-mydesk-svc` with DPAPI-sealed configuration when run from an elevated
// Administrator shell (never triggering an implicit UAC modal popup on CLI).
func InstallPlatformSessionLauncher(_ context.Context, _ string, enableNow bool, hostCfg HostConfig) (PlatformLauncherStatus, error) {
	if !IsCurrentProcessElevated() {
		return InspectPlatformSessionLauncher(""), &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    "installing Windows service myterm-mydesk-svc via CLI requires an elevated Administrator shell (or use `service start mydesk --spawn` for user-session mode)",
		}
	}
	fileCfg := ServiceFileConfigFromHostConfig(hostCfg)
	if err := InstallAndStartMyDeskWindowsService(fileCfg); err != nil {
		return InspectPlatformSessionLauncher(""), &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    err.Error(),
		}
	}
	if !enableNow {
		_ = StopInstalledMyDeskWindowsServiceNoElevate()
	}
	return InspectPlatformSessionLauncher(""), nil
}

// UninstallPlatformSessionLauncher stops and deletes `myterm-mydesk-svc` when run from an elevated Administrator shell
// without triggering implicit UAC elevation.
func UninstallPlatformSessionLauncher(_ context.Context, _ string) (PlatformLauncherStatus, error) {
	if !IsCurrentProcessElevated() {
		return InspectPlatformSessionLauncher(""), &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    "uninstalling Windows service myterm-mydesk-svc via CLI requires an elevated Administrator shell",
		}
	}
	if err := StopAndUninstallMyDeskWindowsService(); err != nil {
		return InspectPlatformSessionLauncher(""), &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    err.Error(),
		}
	}
	return InspectPlatformSessionLauncher(""), nil
}

// TriggerConfiguredPlatformSessionLauncher starts the installed `myterm-mydesk-svc` Windows Service via SCM
// WITHOUT triggering implicit UAC elevation (`"runas"`).
func TriggerConfiguredPlatformSessionLauncher(ctx context.Context, appID, targetDisplay string) error {
	if handled, err := runTestLauncherHookIfConfigured(ctx, appID, targetDisplay); handled {
		return err
	}
	binName := strings.TrimSpace(appID)
	if binName == "" {
		binName = "myterm"
	}
	st := QueryMyDeskWindowsServiceStatus()
	if !st.Installed {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message: fmt.Sprintf(
				"Windows service %s is not installed; run `%s service install mydesk` as Administrator, pass `--spawn` (`%s service start mydesk --spawn`), or run `%s --background --module mydesk --start` inside your desktop session",
				MyDeskWindowsServiceName, binName, binName, binName,
			),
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
				Message:    "starting myterm-mydesk-svc via SCM requires Administrator permissions (implicit UAC elevation is disabled on CLI; pass `--spawn` to run in user-session mode)",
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
