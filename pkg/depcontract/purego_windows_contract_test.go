// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

//go:build windows

package depcontract

import (
	"syscall"
	"testing"

	"github.com/ebitengine/purego"
)

func TestPuregoZeroCGOFFIConfigContract(t *testing.T) {
	handle, err := syscall.LoadLibrary("kernel32.dll")
	if err != nil {
		t.Fatalf("syscall.LoadLibrary(kernel32.dll): %v", err)
	}
	defer syscall.FreeLibrary(handle)
	var getCurrentProcessID func() uint32
	purego.RegisterLibFunc(&getCurrentProcessID, uintptr(handle), "GetCurrentProcessId")
	if pid := getCurrentProcessID(); pid == 0 {
		t.Fatal("expected non-zero GetCurrentProcessId from kernel32.dll")
	}
}
