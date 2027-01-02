// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package wb

import "golang.org/x/sys/windows"

const (
	winConsoleEnableProcessedInput uint32 = 0x0001
	winConsoleEnableLineInput      uint32 = 0x0002
	winConsoleEnableEchoInput      uint32 = 0x0004
)

func isTerminalFD(fd uintptr) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func disableTerminalEcho(fd uintptr) (func(), error) {
	h := windows.Handle(fd)
	var orig uint32
	if err := windows.GetConsoleMode(h, &orig); err != nil {
		return nil, err
	}
	noEcho := (orig &^ winConsoleEnableEchoInput) | winConsoleEnableLineInput | winConsoleEnableProcessedInput
	if err := windows.SetConsoleMode(h, noEcho); err != nil {
		return nil, err
	}
	return func() {
		_ = windows.SetConsoleMode(h, orig)
	}, nil
}
