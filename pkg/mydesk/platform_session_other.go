// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package mydesk

import (
	"context"
	"os/exec"
)

func configureDetachedSessionCmd(_ *exec.Cmd) {}

// ResolveTargetGraphicalSession returns a fallback error on unsupported desktop platforms.
func ResolveTargetGraphicalSession(_ string) (PlatformSessionInfo, error) {
	return PlatformSessionInfo{}, &HostStartError{
		ExitCode:   14,
		ReasonCode: "ERR_BACKEND_UNAVAILABLE",
		Message:    "graphical session host unsupported on this OS",
	}
}

// ProbeLivePlatformSessionHealth is a no-op stub on other OS targets.
func ProbeLivePlatformSessionHealth(_ PlatformSessionInfo) (blocked bool, reasonCode, detail string) {
	return false, "", ""
}

// InspectPlatformSessionLauncher returns unsupported on non-desktop OS targets.
func InspectPlatformSessionLauncher(_ string) PlatformLauncherStatus {
	return PlatformLauncherStatus{
		Supported:  false,
		Configured: false,
		Kind:       "unsupported",
		Detail:     "session launcher unsupported on this platform",
	}
}

// InstallPlatformSessionLauncher returns unsupported on non-desktop OS targets.
func InstallPlatformSessionLauncher(_ context.Context, _ string, _ bool, _ HostConfig) (PlatformLauncherStatus, error) {
	return InspectPlatformSessionLauncher(""), &HostStartError{
		ExitCode:   14,
		ReasonCode: "ERR_BACKEND_UNAVAILABLE",
		Message:    "session launcher installation unsupported on this platform",
	}
}

// UninstallPlatformSessionLauncher returns unsupported on non-desktop OS targets.
func UninstallPlatformSessionLauncher(_ context.Context, _ string) (PlatformLauncherStatus, error) {
	return InspectPlatformSessionLauncher(""), nil
}

// TriggerConfiguredPlatformSessionLauncher returns not-configured on unsupported desktop platforms.
func TriggerConfiguredPlatformSessionLauncher(ctx context.Context, appID, targetDisplay string) error {
	if handled, err := runTestLauncherHookIfConfigured(ctx, appID, targetDisplay); handled {
		return err
	}
	return &HostStartError{
		ExitCode:   4,
		ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
		Message:    "session launcher not configured on this platform",
	}
}
