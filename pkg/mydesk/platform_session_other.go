// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package mydesk

import "context"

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
