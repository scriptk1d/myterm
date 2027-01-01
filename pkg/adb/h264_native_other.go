// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build !windows && !((linux || darwin) && (amd64 || arm64))

package adb

import "errors"

func newPlatformH264Decoder() (H264Decoder, error) {
	return nil, errors.New("adb: native in-process H.264 decoder unavailable on this OS/arch")
}
