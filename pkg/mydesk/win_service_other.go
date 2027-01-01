// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

/**
 * @file win_service_other.go
 * @brief Non-Windows stubs for the `LocalSystem` MyDesk Windows Service installer and SCM dispatcher.
 * @ingroup mydesk
 */
package mydesk

import "errors"

// QueryMyDeskWindowsServiceStatus reports `Supported: false` on non-Windows platforms.
func QueryMyDeskWindowsServiceStatus() WindowsServiceStatus {
	return WindowsServiceStatus{
		Supported: false,
		Installed: false,
		Running:   false,
		StateText: "unsupported",
	}
}

// InstallAndStartMyDeskWindowsService is only supported on Windows hosts.
func InstallAndStartMyDeskWindowsService(_ ServiceHostFileConfig) error {
	return errors.New("myterm-mydesk-svc LocalSystem service mode is only supported on Windows hosts")
}

// StopMyDeskWindowsService is only supported on Windows hosts.
func StopMyDeskWindowsService() error {
	return errors.New("myterm-mydesk-svc LocalSystem service mode is only supported on Windows hosts")
}

// StopAndUninstallMyDeskWindowsService is only supported on Windows hosts.
func StopAndUninstallMyDeskWindowsService() error {
	return errors.New("myterm-mydesk-svc LocalSystem service mode is only supported on Windows hosts")
}

// RunMyDeskWindowsServiceDispatcher is only supported on Windows hosts.
func RunMyDeskWindowsServiceDispatcher(_ string) error {
	return errors.New("myterm-mydesk-svc SCM dispatcher is only supported on Windows hosts")
}

// EnsureMyDeskFirewallRules is a no-op stub on non-Windows platforms.
func EnsureMyDeskFirewallRules(_ string) error {
	return nil
}

// RemoveMyDeskFirewallRules is a no-op stub on non-Windows platforms.
func RemoveMyDeskFirewallRules() error {
	return nil
}

// HasMyDeskFirewallRule always returns true on non-Windows platforms so Windows firewall warmup is skipped.
func HasMyDeskFirewallRule(_ string) bool {
	return true
}

// StartInstalledMyDeskWindowsServiceNoElevate is only supported on Windows hosts.
func StartInstalledMyDeskWindowsServiceNoElevate() error {
	return errors.New("myterm-mydesk-svc LocalSystem service mode is only supported on Windows hosts")
}

// StopInstalledMyDeskWindowsServiceNoElevate is only supported on Windows hosts.
func StopInstalledMyDeskWindowsServiceNoElevate() error {
	return errors.New("myterm-mydesk-svc LocalSystem service mode is only supported on Windows hosts")
}
