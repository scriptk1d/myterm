// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package webshare

import (
	"image"
	"image/color"
	"testing"
)

func TestWebShareBGRASWARAndCursorBoundaries(t *testing.T) {
	// Test ConvertBGRAStrideToRGBA with valid and edge inputs.
	const w, h = 8, 4
	src := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			src[off+0] = 10  // B
			src[off+1] = 20  // G
			src[off+2] = 200 // R
			src[off+3] = 255 // A
		}
	}
	dst := ConvertBGRAStrideToRGBA(nil, src, w, h, w*4)
	if dst == nil || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h {
		t.Fatalf("unexpected converted bounds: %v", dst)
	}
	px := dst.RGBAAt(0, 0)
	if px.R != 200 || px.G != 20 || px.B != 10 {
		t.Fatalf("unexpected pixel RGBA: %+v", px)
	}

	// Dirty rect conversion.
	dst2 := ConvertBGRAStrideRectToRGBA(dst, src, w, h, w*4, image.Rect(2, 1, 6, 3))
	if dst2 == nil {
		t.Fatalf("expected non-nil rect conversion")
	}

	// Cursor helpers and hash stability.
	arrow, hash1 := DefaultArrowCursorRGBA()
	if arrow == nil || hash1 == 0 {
		t.Fatalf("expected default arrow cursor and non-zero hash")
	}
	hash2 := HashCursorRGBA64(arrow, 0, 0)
	if hash2 == 0 {
		t.Fatalf("expected non-zero hash from HashCursorRGBA64")
	}

	// Decode DXGI pointer shape invalid/boundary inputs must not panic.
	_ = DecodeDXGIPointerShapeToRGBA(1, 0, 0, 0, nil)
	_ = DecodeDXGIPointerShapeToRGBA(2, 4, 4, 16, make([]byte, 64))
	_ = DecodeDXGIPointerShapeToRGBA(4, 4, 4, 16, make([]byte, 64))

	// CoreGraphics pixel buffer converter boundary check.
	small := image.NewRGBA(image.Rect(0, 0, 2, 2))
	small.SetRGBA(0, 0, color.RGBA{R: 1, G: 2, B: 3, A: 255})
	_, _ = ConvertCoreGraphicsPixelBufferToRGBA(nil, 0, 0, 0, 0, small)
}
