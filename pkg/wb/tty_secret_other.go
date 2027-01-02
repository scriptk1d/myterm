// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package wb

import "errors"

func isTerminalFD(_ uintptr) bool {
	return false
}

func disableTerminalEcho(_ uintptr) (func(), error) {
	return nil, errors.New("terminal ioctl unsupported on this platform")
}
