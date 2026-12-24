//go:build !linux

/**
 * @file host_monitor_native_other.go
 * @brief Non-Linux stub delegating local host telemetry to platform-native collectors.
 * @ingroup workbench
 */
package workbench

import "time"

func collectLocalLinuxHostTelemetryNative(_ *HostDeltaState, _ time.Time) (HostTelemetrySnapshot, bool) {
	return HostTelemetrySnapshot{}, false
}
