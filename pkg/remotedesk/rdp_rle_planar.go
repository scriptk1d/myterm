/**
 * @file rdp_rle_planar.go
 * @brief Zero-CGO MS-RDPBCGR §3.1.9 Interleaved RLE (8/15/16/24-bit) and MS-RDPEGDI §2.2.2.5.1
 *        RDP 6.0 Planar Codec (32-bit) bitmap decompressors, verified bit-for-bit against
 *        Microsoft Open Specifications and FreeRDP `interleaved.c` / `bitmap.h` / `planar.c`.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"encoding/binary"
	"fmt"
)

// stripCompressedDataHeader strips the optional 8-byte TS_CD_HEADER (cbCompFirstRowSize, cbCompMainBodySize,
// cbScanWidth, cbUncompressedSize) if NO_BITMAP_COMPRESSION_HDR (0x0400) is not set.
func stripCompressedDataHeader(src []byte, flags uint16) []byte {
	if (flags&0x0400) == 0 && len(src) >= 8 {
		mainBody := int(binary.LittleEndian.Uint16(src[2:4]))
		if mainBody > 0 && 8+mainBody <= len(src) {
			return src[8 : 8+mainBody]
		}
	}
	return src
}

// decompressRDPBitmap decodes a compressed MS-RDPBCGR TS_BITMAP_DATA rectangle (8, 15, 16, 24, or 32 bpp)
// into a top-down RGBA byte slice of length width*height*4.
const (
	maxRDPBitmapDim    = 4096
	maxRDPBitmapPixels = 4096 * 4096
)

func validateRDPBitmapDims(width, height int) error {
	if width <= 0 || height <= 0 || width > maxRDPBitmapDim || height > maxRDPBitmapDim || uint64(width)*uint64(height) > maxRDPBitmapPixels {
		return fmt.Errorf("rdp bitmap invalid or oversized dimensions %dx%d", width, height)
	}
	return nil
}

func decompressRDPBitmap(src []byte, width, height, bpp int, flags uint16, palette *[256][3]byte) ([]byte, error) {
	if err := validateRDPBitmapDims(width, height); err != nil {
		return nil, err
	}
	body := stripCompressedDataHeader(src, flags)
	switch bpp {
	case 32:
		return decompressRDP6Planar32(body, width, height)
	case 24:
		return decompressInterleavedRLE(body, width, height, 3, 24, palette)
	case 16:
		return decompressInterleavedRLE(body, width, height, 2, 16, palette)
	case 15:
		return decompressInterleavedRLE(body, width, height, 2, 15, palette)
	case 8:
		return decompressInterleavedRLE(body, width, height, 1, 8, palette)
	default:
		return nil, fmt.Errorf("rdp unsupported compressed bpp %d", bpp)
	}
}

// --- MS-RDPEGDI §2.2.2.5.1 RDP 6.0 Planar Bitmap Codec (32-bit) ---

func decompressRDP6Planar32(src []byte, width, height int) ([]byte, error) {
	if err := validateRDPBitmapDims(width, height); err != nil {
		return nil, err
	}
	if len(src) < 1 {
		return nil, fmt.Errorf("rdp6 planar empty payload")
	}
	hdr := src[0]
	cll := int(hdr & 0x07)         // Color Loss Level (0 = RGB, 1..7 = AYCoCg)
	chromaSub := (hdr & 0x08) != 0 // Chroma Subsampling
	useRLE := (hdr & 0x10) != 0    // RLE active
	noAlpha := (hdr & 0x20) != 0   // Skip Alpha plane

	if cll == 0 && chromaSub {
		return nil, fmt.Errorf("rdp6 planar chroma subsampling invalid when cll == 0")
	}

	chromaW, chromaH := width, height
	if chromaSub {
		chromaW = (width + 1) / 2
		chromaH = (height + 1) / 2
	}

	pos := 1
	readPlane := func(pw, ph int) ([]byte, error) {
		if err := validateRDPBitmapDims(pw, ph); err != nil {
			return nil, err
		}
		plane := make([]byte, pw*ph)
		if !useRLE {
			if pos+pw*ph > len(src) {
				return nil, fmt.Errorf("rdp6 raw plane truncated")
			}
			copy(plane, src[pos:pos+pw*ph])
			pos += pw * ph
			return plane, nil
		}
		consumed, err := decodeRDP6RLEPlane(src[pos:], plane, pw, ph)
		if err != nil {
			return nil, err
		}
		pos += consumed
		return plane, nil
	}

	if !noAlpha {
		if _, err := readPlane(width, height); err != nil {
			return nil, err
		}
	}
	p0, err := readPlane(width, height) // R (when cll==0) or Y (when cll>0)
	if err != nil {
		return nil, err
	}
	p1, err := readPlane(chromaW, chromaH) // G (when cll==0) or Co (when cll>0)
	if err != nil {
		return nil, err
	}
	p2, err := readPlane(chromaW, chromaH) // B (when cll==0) or Cg (when cll>0)
	if err != nil {
		return nil, err
	}

	clampByte := func(v int) byte {
		if v < 0 {
			return 0
		}
		if v > 255 {
			return 255
		}
		return byte(v)
	}

	// Planar scanlines are bottom-up! Convert to top-down RGBA.
	out := make([]byte, width*height*4)
	shift := max(0, cll-1)
	for rowFromBottom := 0; rowFromBottom < height; rowFromBottom++ {
		dstY := height - 1 - rowFromBottom
		cRow := rowFromBottom
		if chromaSub && cll > 0 {
			cRow = min(chromaH-1, rowFromBottom/2)
		}
		for x := 0; x < width; x++ {
			off := (dstY*width + x) * 4
			if cll == 0 {
				idx := rowFromBottom*width + x
				out[off+0] = p0[idx] // R
				out[off+1] = p1[idx] // G
				out[off+2] = p2[idx] // B
				out[off+3] = 0xFF
			} else {
				cx := x
				if chromaSub {
					cx = min(chromaW-1, x/2)
				}
				yVal := int(p0[rowFromBottom*width+x])
				co := int(int8(p1[cRow*chromaW+cx])) << shift
				cg := int(int8(p2[cRow*chromaW+cx])) << shift
				t := yVal - (cg >> 1)
				g := t + cg
				b := t - (co >> 1)
				r := b + co
				out[off+0] = clampByte(r)
				out[off+1] = clampByte(g)
				out[off+2] = clampByte(b)
				out[off+3] = 0xFF
			}
		}
	}
	return out, nil
}

// decodeRDP6RLEPlane decodes a single RDP6_RLE_SEGMENTS plane (MS-RDPEGDI §2.2.2.5.1.2 & FreeRDP planar.c).
// Note: on scanlines y > 0, `pixelDelta` holds the last decoded delta (initialized to 0 at x=0 of each scanline),
// and trailing `nRun` repeats `previousScanline[x] + pixelDelta` (mod 256)!
func decodeRDP6RLEPlane(src, dst []byte, width, height int) (int, error) {
	pos := 0
	for y := 0; y < height; y++ {
		x := 0
		var firstLinePel byte
		var pixelDelta int
		rowOff := y * width
		prevRowOff := (y - 1) * width
		for x < width {
			if pos >= len(src) {
				return pos, fmt.Errorf("rdp6 rle unexpected end of stream at (%d,%d)", x, y)
			}
			ctrl := src[pos]
			pos++
			nRun := int(ctrl & 0x0F)
			cRaw := int((ctrl >> 4) & 0x0F)
			if nRun == 1 {
				nRun = 16 + cRaw
				cRaw = 0
			} else if nRun == 2 {
				nRun = 32 + cRaw
				cRaw = 0
			}

			if y == 0 {
				for i := 0; i < cRaw && x < width; i++ {
					if pos >= len(src) {
						return pos, fmt.Errorf("rdp6 rle truncated raw byte")
					}
					firstLinePel = src[pos]
					pos++
					dst[rowOff+x] = firstLinePel
					x++
				}
				for i := 0; i < nRun && x < width; i++ {
					dst[rowOff+x] = firstLinePel
					x++
				}
			} else {
				for i := 0; i < cRaw && x < width; i++ {
					if pos >= len(src) {
						return pos, fmt.Errorf("rdp6 rle truncated raw byte")
					}
					dv := src[pos]
					pos++
					if (dv & 1) != 0 {
						pixelDelta = -int((dv >> 1) + 1)
					} else {
						pixelDelta = int(dv >> 1)
					}
					dst[rowOff+x] = byte(int(dst[prevRowOff+x]) + pixelDelta)
					x++
				}
				for i := 0; i < nRun && x < width; i++ {
					dst[rowOff+x] = byte(int(dst[prevRowOff+x]) + pixelDelta)
					x++
				}
			}
		}
	}
	return pos, nil
}

// --- MS-RDPBCGR §3.1.9 Interleaved RLE Bitmap Decompressor (8/15/16/24-bit) ---

const (
	rleRegularBgRun       = 0x00
	rleRegularFgRun       = 0x01
	rleRegularFgBgImage   = 0x02
	rleRegularColorRun    = 0x03
	rleRegularColorImage  = 0x04
	rleLiteSetFgFgRun     = 0x0C
	rleLiteSetFgFgBgImage = 0x0D
	rleLiteDitheredRun    = 0x0E

	rleMegaMegaBgRun      = 0xF0
	rleMegaMegaFgRun      = 0xF1
	rleMegaMegaFgBgImage  = 0xF2
	rleMegaMegaColorRun   = 0xF3
	rleMegaMegaColorImage = 0xF4
	rleMegaMegaSetFgRun   = 0xF6
	rleMegaMegaSetFgBgImg = 0xF7
	rleMegaMegaDithered   = 0xF8
	rleSpecialFgBg1       = 0xF9
	rleSpecialFgBg2       = 0xFA
	rleWhite              = 0xFD
	rleBlack              = 0xFE
)

func decompressInterleavedRLE(src []byte, width, height, bytesPerPx, bpp int, palette *[256][3]byte) ([]byte, error) {
	if err := validateRDPBitmapDims(width, height); err != nil {
		return nil, err
	}
	if bytesPerPx < 1 || bytesPerPx > 4 {
		return nil, fmt.Errorf("rdp rle invalid bytesPerPx %d", bytesPerPx)
	}
	totalPx := width * height
	// Bottom-up raw pixel buffer: totalPx * bytesPerPx
	buf := make([]byte, totalPx*bytesPerPx)

	// Default white / initial foreground pixel per MS-RDPBCGR §3.1.9 GetColorWhite():
	// 8bpp -> 0xFF, 15bpp -> 0x7FFF (LE: 0xFF, 0x7F), 16bpp -> 0xFFFF, 24bpp -> 0xFFFFFF.
	whitePel := [3]byte{0xFF, 0xFF, 0xFF}
	if bpp == 15 {
		whitePel = [3]byte{0xFF, 0x7F, 0x00}
	}
	fgPel := whitePel
	var blackPel [3]byte

	pos := 0
	pxIdx := 0
	fInsertFgPel := false
	fFirstLine := true

	readPel := func() ([3]byte, bool) {
		var p [3]byte
		if pos+bytesPerPx > len(src) {
			return p, false
		}
		copy(p[:bytesPerPx], src[pos:pos+bytesPerPx])
		pos += bytesPerPx
		return p, true
	}

	writePelAt := func(idx int, pel [3]byte) {
		if idx < 0 || idx >= totalPx {
			return
		}
		off := idx * bytesPerPx
		copy(buf[off:off+bytesPerPx], pel[:bytesPerPx])
	}

	copyPrevLineAt := func(idx int) {
		if idx < 0 || idx >= totalPx {
			return
		}
		off := idx * bytesPerPx
		if idx < width {
			clear(buf[off : off+bytesPerPx])
			return
		}
		prevOff := (idx - width) * bytesPerPx
		copy(buf[off:off+bytesPerPx], buf[prevOff:prevOff+bytesPerPx])
	}

	xorPrevLineAt := func(idx int, xorPel [3]byte) {
		if idx < 0 || idx >= totalPx {
			return
		}
		off := idx * bytesPerPx
		if idx < width {
			copy(buf[off:off+bytesPerPx], xorPel[:bytesPerPx])
			return
		}
		prevOff := (idx - width) * bytesPerPx
		for k := 0; k < bytesPerPx; k++ {
			buf[off+k] = buf[prevOff+k] ^ xorPel[k]
		}
	}

	extractRunLenRegular := func(hdr byte, mask byte) (int, bool) {
		run := int(hdr & mask)
		if run != 0 {
			return run, true
		}
		if pos >= len(src) {
			return 0, false
		}
		run = int(src[pos]) + int(mask) + 1
		pos++
		return run, true
	}

	extractRunLenFgBg := func(hdr byte, mask byte) (int, bool) {
		run := int(hdr & mask)
		if run != 0 {
			return run * 8, true
		}
		if pos >= len(src) {
			return 0, false
		}
		run = int(src[pos]) + 1
		pos++
		return run, true
	}

	readU16 := func() (int, bool) {
		if pos+2 > len(src) {
			return 0, false
		}
		v := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
		pos += 2
		return v, true
	}

	// Per MS-RDPBCGR §3.1.9 WriteFirstLineFgBgImage vs WriteFgBgImage:
	// fFirstLine is fixed for the ENTIRE order and is NEVER toggled mid-order!
	writeFirstLineFgBgMaskBits := func(bitmask byte, count int) {
		for b := 0; b < count && pxIdx < totalPx; b++ {
			if (bitmask & (1 << b)) != 0 {
				writePelAt(pxIdx, fgPel)
			} else {
				writePelAt(pxIdx, blackPel)
			}
			pxIdx++
		}
	}

	writeFgBgMaskBits := func(bitmask byte, count int) {
		for b := 0; b < count && pxIdx < totalPx; b++ {
			if (bitmask & (1 << b)) != 0 {
				xorPrevLineAt(pxIdx, fgPel)
			} else {
				copyPrevLineAt(pxIdx)
			}
			pxIdx++
		}
	}

	for pos < len(src) && pxIdx < totalPx {
		// Watch out for the end of the first scanline (MS-RDPBCGR §3.1.9 & FreeRDP bitmap.h):
		// Checked ONLY between orders, and MUST reset BOTH fFirstLine = false AND fInsertFgPel = false!
		if fFirstLine && pxIdx >= width {
			fFirstLine = false
			fInsertFgPel = false
		}

		hdr := src[pos]
		pos++

		var code byte
		switch {
		case (hdr & 0xC0) != 0xC0:
			code = hdr >> 5 // Regular orders: 0x0..0x4
		case (hdr & 0xF0) == 0xF0:
			code = hdr // Extended / MegaMega & Special orders: 0xF0..0xFF
		default:
			code = hdr >> 4 // Lite orders: 0xC..0xE
		}

		// Handle Background Run Orders (REGULAR_BG_RUN, MEGA_MEGA_BG_RUN)
		if code == rleRegularBgRun || code == rleMegaMegaBgRun {
			var run int
			var ok bool
			if code == rleRegularBgRun {
				run, ok = extractRunLenRegular(hdr, 0x1F)
			} else {
				run, ok = readU16()
			}
			if !ok {
				break
			}
			if fFirstLine {
				if fInsertFgPel && run > 0 && pxIdx < totalPx {
					writePelAt(pxIdx, fgPel)
					pxIdx++
					run--
				}
				for i := 0; i < run && pxIdx < totalPx; i++ {
					writePelAt(pxIdx, blackPel)
					pxIdx++
				}
			} else {
				if fInsertFgPel && run > 0 && pxIdx < totalPx {
					xorPrevLineAt(pxIdx, fgPel)
					pxIdx++
					run--
				}
				for i := 0; i < run && pxIdx < totalPx; i++ {
					copyPrevLineAt(pxIdx)
					pxIdx++
				}
			}
			fInsertFgPel = true
			continue
		}

		// For any non-background order, a follow-on background run does NOT insert a foreground pel.
		fInsertFgPel = false

		switch code {
		case rleRegularFgRun, rleMegaMegaFgRun, rleLiteSetFgFgRun, rleMegaMegaSetFgRun:
			var run int
			var ok bool
			switch code {
			case rleRegularFgRun:
				run, ok = extractRunLenRegular(hdr, 0x1F)
			case rleLiteSetFgFgRun:
				run, ok = extractRunLenRegular(hdr, 0x0F)
				if ok {
					fgPel, ok = readPel()
				}
			case rleMegaMegaFgRun:
				run, ok = readU16()
			case rleMegaMegaSetFgRun:
				run, ok = readU16()
				if ok {
					fgPel, ok = readPel()
				}
			}
			if !ok {
				break
			}
			if fFirstLine {
				for i := 0; i < run && pxIdx < totalPx; i++ {
					writePelAt(pxIdx, fgPel)
					pxIdx++
				}
			} else {
				for i := 0; i < run && pxIdx < totalPx; i++ {
					xorPrevLineAt(pxIdx, fgPel)
					pxIdx++
				}
			}

		case rleRegularFgBgImage, rleMegaMegaFgBgImage, rleLiteSetFgFgBgImage, rleMegaMegaSetFgBgImg:
			var run int
			var ok bool
			switch code {
			case rleRegularFgBgImage:
				run, ok = extractRunLenFgBg(hdr, 0x1F)
			case rleLiteSetFgFgBgImage:
				run, ok = extractRunLenFgBg(hdr, 0x0F)
				if ok {
					fgPel, ok = readPel()
				}
			case rleMegaMegaFgBgImage:
				run, ok = readU16()
			case rleMegaMegaSetFgBgImg:
				run, ok = readU16()
				if ok {
					fgPel, ok = readPel()
				}
			}
			if !ok {
				break
			}
			if fFirstLine {
				for run > 8 && pos < len(src) && pxIdx < totalPx {
					mask := src[pos]
					pos++
					writeFirstLineFgBgMaskBits(mask, 8)
					run -= 8
				}
				if run > 0 && pos < len(src) && pxIdx < totalPx {
					mask := src[pos]
					pos++
					writeFirstLineFgBgMaskBits(mask, run)
				}
			} else {
				for run > 8 && pos < len(src) && pxIdx < totalPx {
					mask := src[pos]
					pos++
					writeFgBgMaskBits(mask, 8)
					run -= 8
				}
				if run > 0 && pos < len(src) && pxIdx < totalPx {
					mask := src[pos]
					pos++
					writeFgBgMaskBits(mask, run)
				}
			}

		case rleRegularColorRun, rleMegaMegaColorRun:
			var run int
			var ok bool
			if code == rleRegularColorRun {
				run, ok = extractRunLenRegular(hdr, 0x1F)
			} else {
				run, ok = readU16()
			}
			if !ok {
				break
			}
			pel, ok := readPel()
			if !ok {
				break
			}
			for i := 0; i < run && pxIdx < totalPx; i++ {
				writePelAt(pxIdx, pel)
				pxIdx++
			}

		case rleRegularColorImage, rleMegaMegaColorImage:
			var run int
			var ok bool
			if code == rleRegularColorImage {
				run, ok = extractRunLenRegular(hdr, 0x1F)
			} else {
				run, ok = readU16()
			}
			if !ok {
				break
			}
			byteCount := run * bytesPerPx
			if pos+byteCount > len(src) {
				byteCount = ((len(src) - pos) / bytesPerPx) * bytesPerPx
			}
			remBytes := (totalPx - pxIdx) * bytesPerPx
			if byteCount > remBytes {
				byteCount = remBytes
			}
			if byteCount > 0 {
				dstOff := pxIdx * bytesPerPx
				copy(buf[dstOff:dstOff+byteCount], src[pos:pos+byteCount])
				pos += byteCount
				pxIdx += byteCount / bytesPerPx
			}

		case rleLiteDitheredRun, rleMegaMegaDithered:
			var run int
			var ok bool
			if code == rleLiteDitheredRun {
				run, ok = extractRunLenRegular(hdr, 0x0F)
			} else {
				run, ok = readU16()
			}
			if !ok {
				break
			}
			pelA, ok1 := readPel()
			pelB, ok2 := readPel()
			if !ok1 || !ok2 {
				break
			}
			for i := 0; i < run && pxIdx < totalPx; i++ {
				writePelAt(pxIdx, pelA)
				pxIdx++
				if pxIdx < totalPx {
					writePelAt(pxIdx, pelB)
					pxIdx++
				}
			}

		case rleSpecialFgBg1:
			if fFirstLine {
				writeFirstLineFgBgMaskBits(0x03, 8)
			} else {
				writeFgBgMaskBits(0x03, 8)
			}

		case rleSpecialFgBg2:
			if fFirstLine {
				writeFirstLineFgBgMaskBits(0x05, 8)
			} else {
				writeFgBgMaskBits(0x05, 8)
			}

		case rleWhite:
			writePelAt(pxIdx, whitePel)
			pxIdx++

		case rleBlack:
			writePelAt(pxIdx, blackPel)
			pxIdx++
		}
	}

	// Convert bottom-up raw pixels (buf) into top-down RGBA
	out := make([]byte, width*height*4)
	for rowFromBottom := 0; rowFromBottom < height; rowFromBottom++ {
		dstY := height - 1 - rowFromBottom
		for x := 0; x < width; x++ {
			srcOff := (rowFromBottom*width + x) * bytesPerPx
			var r, g, b byte
			if bpp == 8 {
				idx := buf[srcOff]
				if palette != nil {
					r, g, b = palette[idx][0], palette[idx][1], palette[idx][2]
				} else {
					r, g, b = idx, idx, idx
				}
			} else {
				r, g, b = decodeRDPPixel(buf[srcOff:srcOff+bytesPerPx], bpp)
			}
			dstOff := (dstY*width + x) * 4
			out[dstOff+0] = r
			out[dstOff+1] = g
			out[dstOff+2] = b
			out[dstOff+3] = 0xFF
		}
	}
	return out, nil
}
