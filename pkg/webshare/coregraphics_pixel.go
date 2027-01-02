// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file coregraphics_pixel.go
 * @brief Hardware-SIMD (`NEON` on Apple Silicon, `AVX2`/`SSSE3` on Intel Mac) multi-core pixel buffer
 *        unswizzling and stride conversion for macOS `CoreGraphics` (`CGImageRef`) 32-bit display surfaces
 *        (`BGRA` `ByteOrder32Little`, `ABGR`, `ARGB`, and `RGBA`/`RGBX` `ByteOrder32Big`) into `*image.RGBA`.
 * @ingroup webshare
 */
package webshare

import (
	"errors"
	"image"
	"myterm/pkg/simdimg"
)

// CoreGraphics `CGBitmapInfo` bitmask constants (`CGImage.h`).
const (
	cgAlphaMask               uint32 = 0x1F
	cgAlphaNone               uint32 = 0
	cgAlphaPremultipliedLast  uint32 = 1
	cgAlphaPremultipliedFirst uint32 = 2
	cgAlphaLast               uint32 = 3
	cgAlphaFirst              uint32 = 4
	cgAlphaNoneSkipLast       uint32 = 5
	cgAlphaNoneSkipFirst      uint32 = 6

	cgByteOrderMask     uint32 = 0x7000
	cgByteOrderDefault  uint32 = 0 << 12
	cgByteOrder32Little uint32 = 2 << 12
	cgByteOrder32Big    uint32 = 4 << 12
)

// ConvertCoreGraphicsPixelBufferToRGBA converts a raw 32-bpp `CGDataProviderCopyData` slice into `dst`
// (reusing `dst` in-place when its bounds match `width x height`, or allocating a new `*image.RGBA` otherwise).
func ConvertCoreGraphicsPixelBufferToRGBA(src []byte, width, height, bytesPerRow int, bitmapInfo uint32, dst *image.RGBA) (*image.RGBA, error) {
	if width <= 0 || height <= 0 || width > 16384 || height > 16384 {
		return nil, errors.New("coregraphics: invalid display dimensions")
	}
	minRowBytes := width * 4
	if bytesPerRow < minRowBytes {
		return nil, errors.New("coregraphics: bytesPerRow smaller than width*4")
	}
	required := (height-1)*bytesPerRow + minRowBytes
	if len(src) < required {
		return nil, errors.New("coregraphics: pixel buffer shorter than required stride")
	}

	out := dst
	if out == nil || out.Rect.Min.X != 0 || out.Rect.Min.Y != 0 || out.Rect.Dx() != width || out.Rect.Dy() != height {
		out = image.NewRGBA(image.Rect(0, 0, width, height))
	}

	byteOrder := bitmapInfo & cgByteOrderMask
	alphaInfo := bitmapInfo & cgAlphaMask

	// Determine in-memory 4-byte pixel layout:
	// - macOS native display default: kCGBitmapByteOrder32Little | PremultipliedFirst/NoneSkipFirst -> [B, G, R, A] ("bgra")
	// - kCGBitmapByteOrder32Little | PremultipliedLast/NoneSkipLast -> [A, B, G, R] ("abgr")
	// - kCGBitmapByteOrder32Big (or Default) | PremultipliedFirst/NoneSkipFirst -> [A, R, G, B] ("argb")
	// - kCGBitmapByteOrder32Big (or Default) | PremultipliedLast/NoneSkipLast/Last -> [R, G, B, A] ("rgbx")
	alphaFirst := alphaInfo == cgAlphaPremultipliedFirst || alphaInfo == cgAlphaFirst || alphaInfo == cgAlphaNoneSkipFirst
	mode := "bgra"
	if byteOrder == cgByteOrder32Little {
		if alphaFirst {
			mode = "bgra"
		} else {
			mode = "abgr"
		}
	} else {
		if alphaFirst {
			mode = "argb"
		} else {
			mode = "rgbx"
		}
	}

	return simdimg.ConvertStride32ToRGBA(out, src, width, height, bytesPerRow, mode), nil
}
