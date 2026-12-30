// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

const (
	winIndWMDestroy     = 0x0002
	winIndWMClose       = 0x0010
	winIndWMAppShutdown = 0x8001
)

type winIndLifecycleAction int

const (
	winIndActionNone winIndLifecycleAction = iota
	winIndActionCollapse
	winIndActionDestroyWindow
	winIndActionPostQuit
)

// resolveWinIndicatorLifecycleAction maps indicator window lifecycle messages to
// their Win32 action so context-driven shutdown (winIndWMAppShutdown) always routes
// through DestroyWindow even while remote viewers remain active.
func resolveWinIndicatorLifecycleAction(msg uint32, activeViewers int64) winIndLifecycleAction {
	switch msg {
	case winIndWMAppShutdown:
		return winIndActionDestroyWindow
	case winIndWMClose:
		if activeViewers > 0 {
			return winIndActionCollapse
		}
		return winIndActionDestroyWindow
	case winIndWMDestroy:
		return winIndActionPostQuit
	default:
		return winIndActionNone
	}
}
