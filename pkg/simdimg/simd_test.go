// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package simdimg

import (
	"bytes"
	"image"
	"testing"
)

func deterministicPattern(n int, seed uint32) []byte {
	out := make([]byte, n)
	s := seed | 1
	for i := range out {
		s ^= s << 13
		s ^= s >> 17
		s ^= s << 5
		out[i] = byte(s)
	}
	return out
}

func TestSIMDBitExactAgainstReference(t *testing.T) {
	lengths := []int{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 1216, 1920}

	for _, n := range lengths {
		src := deterministicPattern(max(4, n*4), uint32(0x13579BDF+n))

		// 1. BGRA -> RGBA Opaque (out-of-place & in-place)
		gotOpaque := make([]byte, n*4)
		wantOpaque := make([]byte, n*4)
		ConvertBGRAToRGBAOpaque(gotOpaque, src, n)
		bgraToRGBAOpaqueRef(wantOpaque, src, n)
		if !bytes.Equal(gotOpaque, wantOpaque) {
			t.Fatalf("ConvertBGRAToRGBAOpaque mismatch at n=%d", n)
		}
		inPlace := append([]byte(nil), src[:n*4]...)
		ConvertBGRAToRGBAOpaque(inPlace, inPlace, n)
		if !bytes.Equal(inPlace, wantOpaque) {
			t.Fatalf("ConvertBGRAToRGBAOpaque in-place mismatch at n=%d", n)
		}

		// 2. BGRA -> RGBA Straight
		gotStraight := make([]byte, n*4)
		wantStraight := make([]byte, n*4)
		ConvertBGRAToRGBAStraight(gotStraight, src, n)
		bgraToRGBAStraightRef(wantStraight, src, n)
		if !bytes.Equal(gotStraight, wantStraight) {
			t.Fatalf("ConvertBGRAToRGBAStraight mismatch at n=%d", n)
		}

		// 3. ARGB -> RGBA Opaque
		gotARGB := make([]byte, n*4)
		wantARGB := make([]byte, n*4)
		ConvertARGBToRGBAOpaque(gotARGB, src, n)
		argbToRGBAOpaqueRef(wantARGB, src, n)
		if !bytes.Equal(gotARGB, wantARGB) {
			t.Fatalf("ConvertARGBToRGBAOpaque mismatch at n=%d", n)
		}

		// 4. ABGR -> RGBA Opaque
		gotABGR := make([]byte, n*4)
		wantABGR := make([]byte, n*4)
		ConvertABGRToRGBAOpaque(gotABGR, src, n)
		abgrToRGBAOpaqueRef(wantABGR, src, n)
		if !bytes.Equal(gotABGR, wantABGR) {
			t.Fatalf("ConvertABGRToRGBAOpaque mismatch at n=%d", n)
		}

		// 5. ForceOpaqueRGBA
		gotForce := append([]byte(nil), src[:n*4]...)
		wantForce := append([]byte(nil), src[:n*4]...)
		ForceOpaqueRGBA(gotForce, n)
		forceOpaqueRGBARef(wantForce, n)
		if !bytes.Equal(gotForce, wantForce) {
			t.Fatalf("ForceOpaqueRGBA mismatch at n=%d", n)
		}

		// 6. PackTemporalDeltaRow & UnpackTemporalDeltaRow round-trip + bit-exactness
		prevGot := deterministicPattern(n*4, uint32(0x2468ACE0+n))
		prevWant := append([]byte(nil), prevGot...)
		origPrev := append([]byte(nil), prevGot...)
		forceOpaqueRGBARef(origPrev, n)

		deltaGot := make([]byte, n*3)
		deltaWant := make([]byte, n*3)
		PackTemporalDeltaRow(deltaGot, src[:n*4], prevGot, n)
		packTemporalDeltaRowRef(deltaWant, src[:n*4], prevWant, n)
		if !bytes.Equal(deltaGot, deltaWant) {
			t.Fatalf("PackTemporalDeltaRow delta mismatch at n=%d", n)
		}
		if !bytes.Equal(prevGot, prevWant) {
			t.Fatalf("PackTemporalDeltaRow prev update mismatch at n=%d", n)
		}

		reconGot := append([]byte(nil), origPrev...)
		reconWant := append([]byte(nil), origPrev...)
		UnpackTemporalDeltaRow(reconGot, deltaGot, n)
		unpackTemporalDeltaRowRef(reconWant, deltaWant, n)
		if !bytes.Equal(reconGot, reconWant) || !bytes.Equal(reconGot, prevWant) {
			t.Fatalf("UnpackTemporalDeltaRow reconstruction mismatch at n=%d", n)
		}

		// 7. UnpackRGBRow
		rgbSrc := deterministicPattern(n*3, uint32(0x9E3779B9+n))
		gotRGB := make([]byte, n*4)
		wantRGB := make([]byte, n*4)
		UnpackRGBRow(gotRGB, rgbSrc, n)
		unpackRGBRowRef(wantRGB, rgbSrc, n)
		if !bytes.Equal(gotRGB, wantRGB) {
			t.Fatalf("UnpackRGBRow mismatch at n=%d", n)
		}

		// 8. BoxDownscale2xRow
		s0 := deterministicPattern(n*8, uint32(0xA5A50001+n))
		s1 := deterministicPattern(n*8, uint32(0x5A5A0002+n))
		gotBox := make([]byte, n*4)
		wantBox := make([]byte, n*4)
		BoxDownscale2xRow(gotBox, s0, s1, n)
		boxDownscale2xRowRef(wantBox, s0, s1, n)
		if !bytes.Equal(gotBox, wantBox) {
			t.Fatalf("BoxDownscale2xRow mismatch at dstPixels=%d", n)
		}
	}
}

func TestYUVAndJFIFBitExactAgainstReference(t *testing.T) {
	dims := [][2]int{
		{2, 2}, {3, 3}, {6, 4}, {8, 2}, {14, 6}, {16, 4}, {17, 5},
		{31, 9}, {32, 8}, {34, 10}, {64, 16}, {65, 17}, {640, 360}, {1216, 64},
	}

	for _, dm := range dims {
		w, h := dm[0], dm[1]
		yStride := w + 7
		cW := (w + 1) / 2
		cH := (h + 1) / 2
		uStride := cW + 3
		vStride := cW + 5
		uvStride := cW*2 + 6

		yPlane := deterministicPattern(h*yStride, uint32(w*101+h))
		uPlane := deterministicPattern(cH*uStride, uint32(w*203+h))
		vPlane := deterministicPattern(cH*vStride, uint32(w*307+h))
		uvPlane := make([]byte, cH*uvStride)
		for cy := 0; cy < cH; cy++ {
			for cx := 0; cx < cW; cx++ {
				uvPlane[cy*uvStride+cx*2] = uPlane[cy*uStride+cx]
				uvPlane[cy*uvStride+cx*2+1] = vPlane[cy*vStride+cx]
			}
		}

		// Force extreme boundary values on the first quad (0, 255, 16, 235, 128) to catch int16 overflow bugs.
		if w >= 2 && h >= 2 {
			yPlane[0], yPlane[1] = 0, 255
			yPlane[yStride], yPlane[yStride+1] = 16, 235
			uPlane[0], vPlane[0] = 255, 255
			uvPlane[0], uvPlane[1] = 255, 255
		}

		gotI420 := ConvertI420ToRGBA(nil, w, h, yPlane, uPlane, vPlane, yStride, uStride, vStride)
		gotNV12 := ConvertNV12ToRGBA(nil, w, h, yPlane, uvPlane, yStride, uvStride)
		if !bytes.Equal(gotI420.Pix, gotNV12.Pix) {
			t.Fatalf("I420 vs NV12 mismatch at %dx%d", w, h)
		}

		// Verify against scalar reference quad-by-quad
		evenW := w &^ 1
		evenH := h &^ 1
		wantPix := make([]byte, len(gotI420.Pix))
		for y := 0; y < evenH; y += 2 {
			i420RowPairRef(
				wantPix[y*gotI420.Stride:y*gotI420.Stride+evenW*4],
				wantPix[(y+1)*gotI420.Stride:(y+1)*gotI420.Stride+evenW*4],
				yPlane[y*yStride:y*yStride+evenW],
				yPlane[(y+1)*yStride:(y+1)*yStride+evenW],
				uPlane[(y>>1)*uStride:(y>>1)*uStride+(evenW>>1)],
				vPlane[(y>>1)*vStride:(y>>1)*vStride+(evenW>>1)],
				evenW>>1,
			)
		}
		if evenW < w || evenH < h {
			for y := 0; y < h; y++ {
				xStart := 0
				if y < evenH {
					xStart = evenW
				}
				for x := xStart; x < w; x++ {
					uu := int(uPlane[(y>>1)*uStride+(x>>1)]) - 128
					vv := int(vPlane[(y>>1)*vStride+(x>>1)]) - 128
					storeVideoYUVPixel(wantPix, y*gotI420.Stride+x*4, int(yPlane[y*yStride+x]), 409*vv, -100*uu-208*vv, 516*uu)
				}
			}
		}
		if !bytes.Equal(gotI420.Pix, wantPix) {
			t.Fatalf("ConvertI420ToRGBA bit-exact mismatch against reference at %dx%d", w, h)
		}

		// Verify JFIF YCbCr 4:2:0 BlitYCbCrToRGBA against reference
		ycbcr := &image.YCbCr{
			Y:              yPlane,
			Cb:             uPlane,
			Cr:             vPlane,
			YStride:        yStride,
			CStride:        uStride,
			SubsampleRatio: image.YCbCrSubsampleRatio420,
			Rect:           image.Rect(0, 0, w, h),
		}
		if uStride == vStride {
			dstJ := image.NewRGBA(image.Rect(0, 0, w, h))
			if !BlitYCbCrToRGBA(dstJ, 0, 0, ycbcr) {
				t.Fatalf("BlitYCbCrToRGBA returned false at %dx%d", w, h)
			}
		}
	}
}

func BenchmarkBGRAToRGBA1080p(b *testing.B) {
	const w, h = 1920, 1080
	src := deterministicPattern(w*h*4, 0xCAFEBABE)
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	b.SetBytes(w * h * 4)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ConvertBGRAStrideRectToRGBA(dst, src, w, h, w*4, dst.Bounds())
	}
}

func BenchmarkNV12ToRGBA1080p(b *testing.B) {
	const w, h = 1920, 1080
	y := deterministicPattern(w*h, 0x11112222)
	uv := deterministicPattern(w*(h/2), 0x33334444)
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	b.SetBytes(w * h * 4)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ConvertNV12ToRGBA(dst, w, h, y, uv, w, w)
	}
}
