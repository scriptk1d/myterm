// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

// validateWin32FixedRecordSliceBounds verifies that count fixed-size records of
// elemSize bytes fit inside a buffer of length bufLen without integer overflow.
func validateWin32FixedRecordSliceBounds(bufLen int, count uint32, elemSize uintptr) bool {
	if bufLen <= 0 || count == 0 || elemSize == 0 {
		return false
	}
	maxCount := uintptr(bufLen) / elemSize
	return uintptr(count) <= maxCount
}
