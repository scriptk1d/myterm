//go:build !windows

/**
 * @file win_session_other.go
 * @brief Non-Windows stubs for Windows Terminal Services (`WTS`) session inspection and `tscon` console handoff.
 * @ingroup mydesk
 */
package mydesk

import "errors"

// DesktopSessionState summarizes the host process's desktop session and input desktop reachability.
type DesktopSessionState struct {
	Supported         bool
	SessionID         uint32
	ConsoleSessionID  uint32
	ConnectState      string
	ProtocolType      uint16
	IsRDPSession      bool
	IsDisconnected    bool
	IsSession0        bool
	IsLocalSystem     bool
	ActiveDesktop     string
	DesktopAccessible bool
	IsWinlogonLocked  bool
}

// IsRunningAsLocalSystem always returns `false` on non-Windows platforms.
func IsRunningAsLocalSystem() bool {
	return false
}

// ProbeDesktopSessionState returns an active default desktop snapshot on non-Windows platforms.
func ProbeDesktopSessionState() DesktopSessionState {
	return DesktopSessionState{
		Supported:         false,
		ConnectState:      "active",
		ActiveDesktop:     "Default",
		DesktopAccessible: true,
	}
}

// HandoffSessionToConsole is only supported on Windows Terminal Services hosts.
func HandoffSessionToConsole(_ uint32) error {
	return errors.New("windows console session handoff (tscon) is only supported on Windows hosts")
}
