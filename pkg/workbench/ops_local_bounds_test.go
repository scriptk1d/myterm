// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import "testing"

func TestValidateWin32FixedRecordSliceBounds(t *testing.T) {
	const elemSize uintptr = 56 // sizeof(ENUM_SERVICE_STATUS_PROCESSW) on 64-bit Windows

	cases := []struct {
		name     string
		bufLen   int
		count    uint32
		elemSize uintptr
		want     bool
	}{
		{"exact_fit", 56 * 10, 10, elemSize, true},
		{"extra_string_tail", 56*10 + 4096, 10, elemSize, true},
		{"single_entry", 56, 1, elemSize, true},
		{"oversized_count", 56 * 10, 11, elemSize, false},
		{"buffer_too_small_for_one", 55, 1, elemSize, false},
		{"max_uint32_overflow_attempt", 4096, ^uint32(0), elemSize, false},
		{"zero_count", 4096, 0, elemSize, false},
		{"zero_buf", 0, 1, elemSize, false},
		{"negative_buf", -1, 1, elemSize, false},
		{"zero_elem_size", 4096, 1, 0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateWin32FixedRecordSliceBounds(tc.bufLen, tc.count, tc.elemSize); got != tc.want {
				t.Fatalf("validateWin32FixedRecordSliceBounds(%d, %d, %d) = %v, want %v",
					tc.bufLen, tc.count, tc.elemSize, got, tc.want)
			}
		})
	}
}
