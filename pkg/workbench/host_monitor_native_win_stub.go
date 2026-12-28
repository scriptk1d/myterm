//go:build !windows

/**
 * @file host_monitor_native_win_stub.go
 * @brief Non-Windows stub for `collectLocalWindowsHostTelemetryNative`.
 * @ingroup workbench
 */
package workbench

import "time"

func collectLocalWindowsHostTelemetryNative(_ *HostDeltaState, _ time.Time) (HostTelemetrySnapshot, bool) {
	return HostTelemetrySnapshot{}, false
}
