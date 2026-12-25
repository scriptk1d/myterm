// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

//go:build windows

package depcontract

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestXSysPlatformContract(t *testing.T) {
	pid := windows.GetCurrentProcessId()
	if pid == 0 {
		t.Fatal("windows.GetCurrentProcessId returned 0")
	}
	if windows.ERROR_FILE_NOT_FOUND == 0 {
		t.Fatal("expected non-zero windows.ERROR_FILE_NOT_FOUND")
	}
}
