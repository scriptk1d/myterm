// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package oskeychain

import "errors"

func dpapiAvailableNative() bool { return false }

func dpapiProtectBytes(_ []byte) ([]byte, error) {
	return nil, errors.New("oskeychain: Windows DPAPI unavailable")
}

func dpapiUnprotectBytes(_ []byte) ([]byte, error) {
	return nil, ErrNotFound
}
