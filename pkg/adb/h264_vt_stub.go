// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build !(darwin && (amd64 || arm64))

package adb

import "errors"

func tryNewVideoToolboxH264Decoder() (H264Decoder, error) {
	return nil, errors.New("videotoolbox only supported on darwin")
}
