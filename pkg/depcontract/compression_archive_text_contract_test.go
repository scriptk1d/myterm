// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"io"
	"testing"
	"testing/iotest"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"go.yaml.in/yaml/v3"
	"golang.org/x/image/draw"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"
	"golang.org/x/time/rate"
)

func TestCompressionRoundTripAndCorruptRejection(t *testing.T) {
	payload := bytes.Repeat([]byte("myterm-compression-contract-payload-"), 64)

	t.Run("Zstd", func(t *testing.T) {
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatalf("zstd.NewWriter: %v", err)
		}
		compressed := enc.EncodeAll(payload, nil)
		_ = enc.Close()

		dec, err := zstd.NewReader(nil)
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer dec.Close()
		got, err := dec.DecodeAll(compressed, nil)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("zstd decode mismatch: err=%v len=%d", err, len(got))
		}
		if _, err := dec.DecodeAll([]byte("not-valid-zstd-stream"), nil); err == nil {
			t.Fatal("expected error on corrupt zstd stream")
		}
	})

	t.Run("Flate", func(t *testing.T) {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatalf("flate.NewWriter: %v", err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatalf("flate Write: %v", err)
		}
		_ = w.Close()

		r := flate.NewReader(&buf)
		got, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("flate decode mismatch: err=%v len=%d", err, len(got))
		}
		badR := flate.NewReader(bytes.NewReader([]byte{0xff, 0xff, 0x00, 0x01}))
		defer badR.Close()
		if _, err := io.ReadAll(badR); err == nil {
			t.Fatal("expected error on corrupt flate stream")
		}
	})

	t.Run("XZ", func(t *testing.T) {
		var buf bytes.Buffer
		w, err := xz.NewWriter(&buf)
		if err != nil {
			t.Fatalf("xz.NewWriter: %v", err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatalf("xz Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("xz Close: %v", err)
		}
		r, err := xz.NewReader(&buf)
		if err != nil {
			t.Fatalf("xz.NewReader: %v", err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("xz decode mismatch: err=%v len=%d", err, len(got))
		}
		if _, err := xz.NewReader(bytes.NewReader([]byte("bad-xz"))); err == nil {
			t.Fatal("expected error on corrupt xz header")
		}
	})
}

func TestTextEncodingOneByteChunkBoundary(t *testing.T) {
	cases := []struct {
		name string
		enc  encoding.Encoding
		text string
	}{
		{"GB18030", simplifiedchinese.GB18030, "\u4f60\u597d\u4e16\u754c-GB18030"},
		{"Big5", traditionalchinese.Big5, "\u7e41\u9ad4\u4e2d\u6587-Big5"},
		{"ShiftJIS", japanese.ShiftJIS, "\u3053\u3093\u306b\u3061\u306f-ShiftJIS"},
		{"EUCKR", korean.EUCKR, "\uc548\ub155\ud558\uc138\uc694-EUCKR"},
		{"Windows1252", charmap.Windows1252, "caf\u00e9-1252"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := tc.enc.NewEncoder().String(tc.text)
			if err != nil {
				t.Fatalf("encode %s: %v", tc.name, err)
			}
			// Force 1-byte reads to validate multi-byte state preservation across boundaries.
			tr := transform.NewReader(iotest.OneByteReader(bytes.NewReader([]byte(encoded))), tc.enc.NewDecoder())
			got, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("decode %s: %v", tc.name, err)
			}
			if string(got) != tc.text {
				t.Fatalf("%s round-trip mismatch: got %q want %q", tc.name, string(got), tc.text)
			}
		})
	}
}

func TestYAMLRateAndImageContract(t *testing.T) {
	t.Run("YAML_v3", func(t *testing.T) {
		type cfg struct {
			Host string `yaml:"host"`
			Port int    `yaml:"port"`
		}
		var out cfg
		if err := yaml.Unmarshal([]byte("host: example.local\nport: 2222\n"), &out); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		if out.Host != "example.local" || out.Port != 2222 {
			t.Fatalf("unexpected yaml struct: %+v", out)
		}
		raw, err := yaml.Marshal(out)
		if err != nil || !bytes.Contains(raw, []byte("example.local")) {
			t.Fatalf("yaml.Marshal mismatch: %v %q", err, raw)
		}
	})

	t.Run("RateLimiter", func(t *testing.T) {
		lim := rate.NewLimiter(rate.Limit(100), 2)
		if !lim.Allow() || !lim.Allow() {
			t.Fatal("expected burst of 2 tokens to succeed immediately")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := lim.Wait(ctx); err != nil {
			t.Fatalf("expected Wait to succeed within timeout: %v", err)
		}
	})

	t.Run("ImageDrawScaling", func(t *testing.T) {
		src := image.NewRGBA(image.Rect(0, 0, 16, 16))
		src.SetRGBA(8, 8, color.RGBA{R: 255, G: 0, B: 0, A: 255})
		dst := image.NewRGBA(image.Rect(0, 0, 8, 8))
		draw.BiLinear.Scale(dst, dst.Bounds(), src, src.Bounds(), draw.Over, nil)
		if dst.Bounds().Dx() != 8 || dst.Bounds().Dy() != 8 {
			t.Fatalf("unexpected scaled bounds: %v", dst.Bounds())
		}
	})
}

func FuzzDepContractCompression(f *testing.F) {
	f.Add([]byte("myterm-fuzz-compression-seed"))
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		dec, err := zstd.NewReader(nil)
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		_, _ = dec.DecodeAll(data, nil)
		dec.Close()

		fr := flate.NewReader(bytes.NewReader(data))
		_, _ = io.ReadAll(io.LimitReader(fr, 1<<16))
		_ = fr.Close()

		if xr, err := xz.NewReader(bytes.NewReader(data)); err == nil {
			_, _ = io.ReadAll(io.LimitReader(xr, 1<<16))
		}
	})
}

func FuzzDepContractTextEncoding(f *testing.F) {
	f.Add([]byte("plain-ascii"))
	f.Add([]byte{0xc4, 0xe3, 0xba, 0xc3})
	f.Add([]byte{0x82, 0xa0, 0x82, 0xa2})
	f.Fuzz(func(t *testing.T, data []byte) {
		encs := []encoding.Encoding{
			simplifiedchinese.GB18030,
			traditionalchinese.Big5,
			japanese.ShiftJIS,
			korean.EUCKR,
			charmap.Windows1252,
		}
		for _, enc := range encs {
			tr := transform.NewReader(bytes.NewReader(data), enc.NewDecoder())
			_, _ = io.ReadAll(io.LimitReader(tr, 1<<16))
		}
	})
}
