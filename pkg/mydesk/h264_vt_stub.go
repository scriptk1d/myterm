// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build !(darwin && (amd64 || arm64))

package mydesk

import "errors"

func tryNewVideoToolboxH264Encoder(_, _, _, _ int) (H264VideoEncoder, error) {
	return nil, errors.New("videotoolbox unsupported on this platform")
}

func tryNewVideoToolboxH264YUVDecoder() (H264YUVDecoder, error) {
	return nil, errors.New("videotoolbox unsupported on this platform")
}
