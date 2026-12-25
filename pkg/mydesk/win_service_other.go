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
