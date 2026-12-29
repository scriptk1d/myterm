// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !windows && !darwin && !linux

/**
 * @file device_id_other.go
 * @brief Generic POSIX `/etc/machine-id` fallback reader on non-Windows/macOS/Linux platforms.
 * @ingroup mydesk
 */
package mydesk

import (
	"runtime"
	"strings"
)

func readPlatformMachineUUID() string {
	if id := readCommonMachineIDFiles(); id != "" {
		return runtime.GOOS + "-machine-id:" + strings.ToLower(id)
	}
	return ""
}
