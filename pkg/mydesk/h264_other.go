// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build !((windows || linux || darwin) && (amd64 || arm64))

package mydesk

import "errors"

func newPlatformH264VideoEncoder(_, _, _, _ int) (H264VideoEncoder, error) {
	return nil, errors.New("mydesk: native H.264 encoder unavailable on this architecture")
}

func newPlatformH264YUVDecoder() (H264YUVDecoder, error) {
	return nil, errors.New("mydesk: native H.264 YUV decoder unavailable on this architecture")
}
