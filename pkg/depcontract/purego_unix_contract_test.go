// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

//go:build linux || darwin

package depcontract

import (
	"runtime"
	"testing"

	"github.com/ebitengine/purego"
)

func TestPuregoZeroCGOFFIConfigContract(t *testing.T) {
	var libPath string
	switch runtime.GOOS {
	case "darwin":
		libPath = "/usr/lib/libSystem.B.dylib"
	default:
		libPath = "libc.so.6"
	}
	handle, err := purego.Dlopen(libPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		t.Fatalf("purego.Dlopen(%q): %v", libPath, err)
	}
	var cAbs func(int32) int32
	purego.RegisterLibFunc(&cAbs, handle, "abs")
	if got := cAbs(-42); got != 42 {
		t.Fatalf("purego abs(-42) = %d, want 42", got)
	}
}
