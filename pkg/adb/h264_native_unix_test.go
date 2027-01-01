// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build (linux || darwin) && (amd64 || arm64)

package adb

import (
	"bytes"
	"testing"
)

func TestUnixInProcessAVCodecAndOpenH264Decoders(t *testing.T) {
	rawH264 := generateSampleH264Stream(t, 576, 1280, 8)

	for _, tc := range []struct {
		name string
		open func() (H264Decoder, error)
	}{
		{"avcodec", tryNewAVCodecH264Decoder},
		{"openh264", tryNewOpenH264Decoder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := tc.open()
			if err != nil || dec == nil {
				t.Skipf("%s not installed on test host: %v", tc.name, err)
			}
			defer dec.Close()

			ar := NewH264AccessUnitReader(bytes.NewReader(rawH264))
			decoded := 0
			for {
				au, rErr := ar.NextAccessUnit()
				if len(au) > 0 {
					img, dErr := dec.DecodeAccessUnit(au, nil)
					if dErr != nil {
						t.Fatalf("%s DecodeAccessUnit error: %v", tc.name, dErr)
					}
					if img != nil {
						if img.Bounds().Dx() != 576 || img.Bounds().Dy() != 1280 {
							t.Fatalf("%s unexpected frame size %dx%d", tc.name, img.Bounds().Dx(), img.Bounds().Dy())
						}
						decoded++
					}
				}
				if rErr != nil {
					break
				}
			}
			if decoded != 8 {
				t.Fatalf("%s expected 8 decoded frames, got %d", tc.name, decoded)
			}
		})
	}
}
