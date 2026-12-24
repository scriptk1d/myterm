/**
 * @file coregraphics_pixel.go
 * @brief Pure-Go pixel buffer unswizzling and stride conversion for macOS `CoreGraphics` (`CGImageRef`)
 *        32-bit display surfaces (`BGRA` `ByteOrder32Little`, `ARGB`, and `RGBA`/`RGBX` `ByteOrder32Big`)
 *        into standard `*image.RGBA` buffers with zero intermediate heap allocations.
 * @ingroup webshare
 */
package webshare

import (
	"errors"
	"image"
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

	// Determine byte offsets (rOff, gOff, bOff) within each 4-byte pixel in memory:
	// - macOS native display default: kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst (or NoneSkipFirst)
	//   stores 32-bit ARGB words little-endian in memory as [B, G, R, A].
	// - kCGBitmapByteOrder32Little | PremultipliedLast/NoneSkipLast stores RGBA words little-endian as [A, B, G, R].
	// - kCGBitmapByteOrder32Big (or Default) | PremultipliedFirst/NoneSkipFirst stores [A, R, G, B].
	// - kCGBitmapByteOrder32Big (or Default) | PremultipliedLast/NoneSkipLast/Last stores [R, G, B, A].
	rOff, gOff, bOff := 2, 1, 0
	alphaFirst := alphaInfo == cgAlphaPremultipliedFirst || alphaInfo == cgAlphaFirst || alphaInfo == cgAlphaNoneSkipFirst
	if byteOrder == cgByteOrder32Little {
		if alphaFirst {
			// [B, G, R, A]
			rOff, gOff, bOff = 2, 1, 0
		} else {
			// [A, B, G, R]
			rOff, gOff, bOff = 3, 2, 1
		}
	} else {
		if alphaFirst {
			// [A, R, G, B]
			rOff, gOff, bOff = 1, 2, 3
		} else {
			// [R, G, B, A]
			rOff, gOff, bOff = 0, 1, 2
		}
	}

	dstPix := out.Pix
	dstStride := out.Stride

	if rOff == 0 && gOff == 1 && bOff == 2 {
		for y := 0; y < height; y++ {
			sRow := src[y*bytesPerRow : y*bytesPerRow+minRowBytes]
			dRow := dstPix[y*dstStride : y*dstStride+minRowBytes]
			copy(dRow, sRow)
			for i := 3; i < minRowBytes; i += 4 {
				dRow[i] = 0xFF
			}
		}
		return out, nil
	}

	if rOff == 2 && gOff == 1 && bOff == 0 {
		// Fast unrolled BGRA -> RGBA path (standard macOS Retina & Apple Silicon display format)
		for y := 0; y < height; y++ {
			sRow := src[y*bytesPerRow : y*bytesPerRow+minRowBytes]
			dRow := dstPix[y*dstStride : y*dstStride+minRowBytes]
			for i := 0; i+3 < minRowBytes; i += 4 {
				b := sRow[i]
				g := sRow[i+1]
				r := sRow[i+2]
				dRow[i] = r
				dRow[i+1] = g
				dRow[i+2] = b
				dRow[i+3] = 0xFF
			}
		}
		return out, nil
	}

	for y := 0; y < height; y++ {
		sRow := src[y*bytesPerRow : y*bytesPerRow+minRowBytes]
		dRow := dstPix[y*dstStride : y*dstStride+minRowBytes]
		for i := 0; i+3 < minRowBytes; i += 4 {
			dRow[i] = sRow[i+rOff]
			dRow[i+1] = sRow[i+gOff]
			dRow[i+2] = sRow[i+bOff]
			dRow[i+3] = 0xFF
		}
	}
	return out, nil
}
