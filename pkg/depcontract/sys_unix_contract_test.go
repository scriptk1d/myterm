// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

//go:build linux || darwin

package depcontract

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestXSysPlatformContract(t *testing.T) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatalf("unix.Uname: %v", err)
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatalf("unix.ClockGettime: %v", err)
	}
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	_ = unix.Close(fds[0])
	_ = unix.Close(fds[1])
}
