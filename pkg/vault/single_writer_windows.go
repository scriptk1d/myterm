// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package vault

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func lockOSFile(f *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	h := windows.Handle(f.Fd())
	for {
		var ol windows.Overlapped
		err := windows.LockFileEx(
			h,
			windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0,
			1,
			0,
			&ol,
		)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrVaultLockTimeout
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func unlockOSFile(f *os.File) {
	if f != nil {
		var ol windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	}
}
