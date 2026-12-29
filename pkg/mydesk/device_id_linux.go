// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build linux

/**
 * @file device_id_linux.go
 * @brief Linux `/etc/machine-id` hardware machine identifier reader for deterministic MyDesk Device ID.
 * @ingroup mydesk
 */
package mydesk

import "strings"

func readPlatformMachineUUID() string {
	if id := readCommonMachineIDFiles(); id != "" {
		return "linux-machine-id:" + strings.ToLower(id)
	}
	return ""
}
