//go:build !windows

/**
 * @file win_desktop_switch_other.go
 * @brief Non-Windows stub for Win32 input desktop probing.
 * @ingroup webshare
 */
package webshare

// InputDesktopProbe describes the currently active desktop binding status.
type InputDesktopProbe struct {
	Name       string
	Accessible bool
	IsWinlogon bool
	Switched   bool
	Err        error
}

// ProbeActiveInputDesktopReadOnly returns an accessible default desktop state on non-Windows platforms.
func ProbeActiveInputDesktopReadOnly() InputDesktopProbe {
	return InputDesktopProbe{
		Name:       "Default",
		Accessible: true,
	}
}
