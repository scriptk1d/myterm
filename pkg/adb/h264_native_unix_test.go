// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build (linux || darwin) && (amd64 || arm64)

package adb

import (
	"bytes"
	"os/exec"
	"testing"
	"time"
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

			// Verify corrupted garbage Annex-B recovery before valid SPS/PPS/IDR.
			_, _ = dec.DecodeAccessUnit([]byte{0x00, 0x00, 0x00, 0x01, 0x65, 0xff, 0x00, 0xaa}, nil)

			ar := NewH264AccessUnitReader(bytes.NewReader(rawH264))
			defer ar.Close()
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

func TestUnixAVCodecHighProfile8x8DCTAndOpenH264ExplicitError(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed")
	}
	cmd := exec.Command(
		"ffmpeg", "-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", "testsrc2=size=864x1920:rate=60",
		"-frames:v", "4",
		"-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p",
		"-x264-params", "slices=4:8x8dct=1",
		"-b:v", "6000k", "-g", "600", "-bf", "0", "-f", "h264", "pipe:1",
	)
	highBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("encode High-Profile 8x8dct stream: %v", err)
	}

	if avDec, err := tryNewAVCodecH264Decoder(); err == nil && avDec != nil {
		defer avDec.Close()
		ar := NewH264AccessUnitReader(&slowChunkReader{
			data:  bytes.Clone(highBytes),
			chunk: 1024,
			delay: 80 * time.Microsecond,
		})
		defer ar.Close()
		decoded := 0
		for {
			au, rErr := ar.NextAccessUnit()
			if len(au) > 0 {
				img, dErr := avDec.DecodeAccessUnit(au, nil)
				if dErr != nil {
					t.Fatalf("avcodec High-Profile 8x8dct error: %v", dErr)
				}
				if img != nil {
					decoded++
				}
			}
			if rErr != nil {
				break
			}
		}
		if decoded != 4 {
			t.Fatalf("avcodec expected 4/4 High-Profile 8x8dct frames, got %d", decoded)
		}
	}

	// Verify OpenH264 also decodes High-Profile 8x8dct streams (or surfaces an explicit error on older builds).
	if ohDec, err := tryNewOpenH264Decoder(); err == nil && ohDec != nil {
		defer ohDec.Close()
		ar := NewH264AccessUnitReader(bytes.NewReader(highBytes))
		defer ar.Close()
		decodedOH := 0
		var firstErr error
		for {
			au, rErr := ar.NextAccessUnit()
			if len(au) > 0 {
				img, dErr := ohDec.DecodeAccessUnit(au, nil)
				if dErr != nil && firstErr == nil {
					firstErr = dErr
				}
				if img != nil {
					decodedOH++
				}
			}
			if rErr != nil {
				break
			}
		}
		if decodedOH == 0 && firstErr == nil {
			t.Fatal("expected OpenH264 to either decode High-Profile 8x8dct frames or return an explicit error")
		}
	}
}
