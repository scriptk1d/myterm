// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package simdimg

import "encoding/binary"

// swarBGRA2Opaque64 converts 2 packed little-endian BGRA pixels into 2 opaque RGBA pixels.
func swarBGRA2Opaque64(w64 uint64) uint64 {
	gAndOpaqueA := (w64 & 0x0000FF00_0000FF00) | 0xFF000000_FF000000
	rLow := (w64 & 0x00FF0000_00FF0000) >> 16
	bHigh := (w64 & 0x000000FF_000000FF) << 16
	return gAndOpaqueA | rLow | bHigh
}

// swarBGRA2Straight64 converts 2 packed little-endian BGRA pixels into 2 straight-alpha RGBA pixels.
func swarBGRA2Straight64(w64 uint64) uint64 {
	gAndA := w64 & 0xFF00FF00_FF00FF00
	rLow := (w64 & 0x00FF0000_00FF0000) >> 16
	bHigh := (w64 & 0x000000FF_000000FF) << 16
	return gAndA | rLow | bHigh
}

// swarARGB2Opaque64 converts 2 packed in-memory [A,R,G,B] pixels (little-endian word 0xBBGGRRAA)
// into 2 opaque [R,G,B,0xFF] pixels (little-endian word 0xFFBBGGRR).
func swarARGB2Opaque64(w64 uint64) uint64 {
	rgbShifted := (w64 & 0xFFFFFF00_FFFFFF00) >> 8
	return rgbShifted | 0xFF000000_FF000000
}

// swarABGR2Opaque64 converts 2 packed in-memory [A,B,G,R] pixels (little-endian word 0xRRGGBBAA)
// into 2 opaque [R,G,B,0xFF] pixels (little-endian word 0xFFBBGGRR).
func swarABGR2Opaque64(w64 uint64) uint64 {
	r := (w64 & 0xFF000000_FF000000) >> 24
	g := (w64 & 0x00FF0000_00FF0000) >> 8
	b := (w64 & 0x0000FF00_0000FF00) << 8
	return r | g | b | 0xFF000000_FF000000
}

func bgraToRGBAOpaqueRef(dst, src []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(dst) < n || len(src) < n {
		return
	}
	i := 0
	for ; i+32 <= n; i += 32 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		w1 := binary.LittleEndian.Uint64(src[i+8 : i+16])
		w2 := binary.LittleEndian.Uint64(src[i+16 : i+24])
		w3 := binary.LittleEndian.Uint64(src[i+24 : i+32])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarBGRA2Opaque64(w0))
		binary.LittleEndian.PutUint64(dst[i+8:i+16], swarBGRA2Opaque64(w1))
		binary.LittleEndian.PutUint64(dst[i+16:i+24], swarBGRA2Opaque64(w2))
		binary.LittleEndian.PutUint64(dst[i+24:i+32], swarBGRA2Opaque64(w3))
	}
	for ; i+8 <= n; i += 8 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarBGRA2Opaque64(w0))
	}
	for ; i+4 <= n; i += 4 {
		b, g, r := src[i], src[i+1], src[i+2]
		dst[i] = r
		dst[i+1] = g
		dst[i+2] = b
		dst[i+3] = 0xFF
	}
}

func bgraToRGBAStraightRef(dst, src []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(dst) < n || len(src) < n {
		return
	}
	i := 0
	for ; i+32 <= n; i += 32 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		w1 := binary.LittleEndian.Uint64(src[i+8 : i+16])
		w2 := binary.LittleEndian.Uint64(src[i+16 : i+24])
		w3 := binary.LittleEndian.Uint64(src[i+24 : i+32])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarBGRA2Straight64(w0))
		binary.LittleEndian.PutUint64(dst[i+8:i+16], swarBGRA2Straight64(w1))
		binary.LittleEndian.PutUint64(dst[i+16:i+24], swarBGRA2Straight64(w2))
		binary.LittleEndian.PutUint64(dst[i+24:i+32], swarBGRA2Straight64(w3))
	}
	for ; i+8 <= n; i += 8 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarBGRA2Straight64(w0))
	}
	for ; i+4 <= n; i += 4 {
		b, g, r, a := src[i], src[i+1], src[i+2], src[i+3]
		dst[i] = r
		dst[i+1] = g
		dst[i+2] = b
		dst[i+3] = a
	}
}

func argbToRGBAOpaqueRef(dst, src []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(dst) < n || len(src) < n {
		return
	}
	i := 0
	for ; i+32 <= n; i += 32 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		w1 := binary.LittleEndian.Uint64(src[i+8 : i+16])
		w2 := binary.LittleEndian.Uint64(src[i+16 : i+24])
		w3 := binary.LittleEndian.Uint64(src[i+24 : i+32])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarARGB2Opaque64(w0))
		binary.LittleEndian.PutUint64(dst[i+8:i+16], swarARGB2Opaque64(w1))
		binary.LittleEndian.PutUint64(dst[i+16:i+24], swarARGB2Opaque64(w2))
		binary.LittleEndian.PutUint64(dst[i+24:i+32], swarARGB2Opaque64(w3))
	}
	for ; i+8 <= n; i += 8 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarARGB2Opaque64(w0))
	}
	for ; i+4 <= n; i += 4 {
		r, g, b := src[i+1], src[i+2], src[i+3]
		dst[i] = r
		dst[i+1] = g
		dst[i+2] = b
		dst[i+3] = 0xFF
	}
}

func abgrToRGBAOpaqueRef(dst, src []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(dst) < n || len(src) < n {
		return
	}
	i := 0
	for ; i+32 <= n; i += 32 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		w1 := binary.LittleEndian.Uint64(src[i+8 : i+16])
		w2 := binary.LittleEndian.Uint64(src[i+16 : i+24])
		w3 := binary.LittleEndian.Uint64(src[i+24 : i+32])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarABGR2Opaque64(w0))
		binary.LittleEndian.PutUint64(dst[i+8:i+16], swarABGR2Opaque64(w1))
		binary.LittleEndian.PutUint64(dst[i+16:i+24], swarABGR2Opaque64(w2))
		binary.LittleEndian.PutUint64(dst[i+24:i+32], swarABGR2Opaque64(w3))
	}
	for ; i+8 <= n; i += 8 {
		w0 := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], swarABGR2Opaque64(w0))
	}
	for ; i+4 <= n; i += 4 {
		b, g, r := src[i+1], src[i+2], src[i+3]
		dst[i] = r
		dst[i+1] = g
		dst[i+2] = b
		dst[i+3] = 0xFF
	}
}

func forceOpaqueRGBARef(pix []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(pix) < n {
		return
	}
	i := 0
	for ; i+32 <= n; i += 32 {
		binary.LittleEndian.PutUint64(pix[i:i+8], binary.LittleEndian.Uint64(pix[i:i+8])|0xFF000000_FF000000)
		binary.LittleEndian.PutUint64(pix[i+8:i+16], binary.LittleEndian.Uint64(pix[i+8:i+16])|0xFF000000_FF000000)
		binary.LittleEndian.PutUint64(pix[i+16:i+24], binary.LittleEndian.Uint64(pix[i+16:i+24])|0xFF000000_FF000000)
		binary.LittleEndian.PutUint64(pix[i+24:i+32], binary.LittleEndian.Uint64(pix[i+24:i+32])|0xFF000000_FF000000)
	}
	for ; i+8 <= n; i += 8 {
		binary.LittleEndian.PutUint64(pix[i:i+8], binary.LittleEndian.Uint64(pix[i:i+8])|0xFF000000_FF000000)
	}
	for ; i+4 <= n; i += 4 {
		pix[i+3] = 0xFF
	}
}

func packTemporalDeltaRowRef(dstRGB, srcRGBA, prevRGBA []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGB) < nPixels*3 || len(srcRGBA) < nPixels*4 || len(prevRGBA) < nPixels*4 {
		return
	}
	outIdx := 0
	for i := 0; i < nPixels*4; i += 4 {
		r, g, b := srcRGBA[i], srcRGBA[i+1], srcRGBA[i+2]
		dstRGB[outIdx] = r - prevRGBA[i]
		dstRGB[outIdx+1] = g - prevRGBA[i+1]
		dstRGB[outIdx+2] = b - prevRGBA[i+2]
		prevRGBA[i] = r
		prevRGBA[i+1] = g
		prevRGBA[i+2] = b
		prevRGBA[i+3] = 0xFF
		outIdx += 3
	}
}

func unpackTemporalDeltaRowRef(dstRGBA, deltaRGB []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGBA) < nPixels*4 || len(deltaRGB) < nPixels*3 {
		return
	}
	inIdx := 0
	for i := 0; i < nPixels*4; i += 4 {
		dstRGBA[i] += deltaRGB[inIdx]
		dstRGBA[i+1] += deltaRGB[inIdx+1]
		dstRGBA[i+2] += deltaRGB[inIdx+2]
		dstRGBA[i+3] = 0xFF
		inIdx += 3
	}
}

func unpackRGBRowRef(dstRGBA, srcRGB []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGBA) < nPixels*4 || len(srcRGB) < nPixels*3 {
		return
	}
	inIdx := 0
	for i := 0; i < nPixels*4; i += 4 {
		dstRGBA[i] = srcRGB[inIdx]
		dstRGBA[i+1] = srcRGB[inIdx+1]
		dstRGBA[i+2] = srcRGB[inIdx+2]
		dstRGBA[i+3] = 0xFF
		inIdx += 3
	}
}

func bgr24ToRGBAOpaqueRef(dstRGBA, srcBGR []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGBA) < nPixels*4 || len(srcBGR) < nPixels*3 {
		return
	}
	inIdx := 0
	for i := 0; i < nPixels*4; i += 4 {
		b, g, r := srcBGR[inIdx], srcBGR[inIdx+1], srcBGR[inIdx+2]
		dstRGBA[i] = r
		dstRGBA[i+1] = g
		dstRGBA[i+2] = b
		dstRGBA[i+3] = 0xFF
		inIdx += 3
	}
}

func boxDownscale2xRowRef(dst, src0, src1 []byte, dstPixels int) {
	if dstPixels <= 0 || len(dst) < dstPixels*4 || len(src0) < dstPixels*8 || len(src1) < dstPixels*8 {
		return
	}
	for dx := 0; dx < dstPixels; dx++ {
		s := dx * 8
		d := dx * 4
		dst[d] = uint8((uint32(src0[s]) + uint32(src0[s+4]) + uint32(src1[s]) + uint32(src1[s+4]) + 2) >> 2)
		dst[d+1] = uint8((uint32(src0[s+1]) + uint32(src0[s+5]) + uint32(src1[s+1]) + uint32(src1[s+5]) + 2) >> 2)
		dst[d+2] = uint8((uint32(src0[s+2]) + uint32(src0[s+6]) + uint32(src1[s+2]) + uint32(src1[s+6]) + 2) >> 2)
		dst[d+3] = 0xFF
	}
}

func clampU8(v int) byte {
	if uint(v) <= 255 {
		return byte(v)
	}
	if v < 0 {
		return 0
	}
	return 255
}

func storeVideoYUVPixel(dst []byte, di, yVal, rAdd, gAdd, bAdd int) {
	c := yVal - 16
	if c < 0 {
		c = 0
	}
	c298 := 298*c + 128
	dst[di] = clampU8((c298 + rAdd) >> 8)
	dst[di+1] = clampU8((c298 + gAdd) >> 8)
	dst[di+2] = clampU8((c298 + bAdd) >> 8)
	dst[di+3] = 0xFF
}

// i420RowPairRef converts an even-width 2-row pair of limited-range BT.601 I420 into RGBA.
// `pairs` is `evenWidth / 2` (number of 2x2 pixel quads).
func i420RowPairRef(dst0, dst1, y0, y1, uRow, vRow []byte, pairs int) {
	evenW := pairs * 2
	if pairs <= 0 || len(dst0) < evenW*4 || len(dst1) < evenW*4 || len(y0) < evenW || len(y1) < evenW || len(uRow) < pairs || len(vRow) < pairs {
		return
	}
	for uvIdx := 0; uvIdx < pairs; uvIdx++ {
		uu := int(uRow[uvIdx]) - 128
		vv := int(vRow[uvIdx]) - 128
		rAdd := 409 * vv
		gAdd := -100*uu - 208*vv
		bAdd := 516 * uu

		x := uvIdx << 1
		di := x << 2
		storeVideoYUVPixel(dst0, di, int(y0[x]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst0, di+4, int(y0[x+1]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst1, di, int(y1[x]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst1, di+4, int(y1[x+1]), rAdd, gAdd, bAdd)
	}
}

// nv12RowPairRef converts an even-width 2-row pair of limited-range BT.601 NV12 into RGBA.
// `pairs` is `evenWidth / 2` (number of 2x2 pixel quads).
func nv12RowPairRef(dst0, dst1, y0, y1, uvRow []byte, pairs int) {
	evenW := pairs * 2
	if pairs <= 0 || len(dst0) < evenW*4 || len(dst1) < evenW*4 || len(y0) < evenW || len(y1) < evenW || len(uvRow) < evenW {
		return
	}
	for x := 0; x < evenW; x += 2 {
		uu := int(uvRow[x]) - 128
		vv := int(uvRow[x+1]) - 128
		rAdd := 409 * vv
		gAdd := -100*uu - 208*vv
		bAdd := 516 * uu

		di := x << 2
		storeVideoYUVPixel(dst0, di, int(y0[x]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst0, di+4, int(y0[x+1]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst1, di, int(y1[x]), rAdd, gAdd, bAdd)
		storeVideoYUVPixel(dst1, di+4, int(y1[x+1]), rAdd, gAdd, bAdd)
	}
}

func storeJFIFPixel(dst []byte, di, yVal, rAdd, gAdd, bAdd int) {
	yScaled := 16384*yVal + 8192
	dst[di] = clampU8((yScaled + rAdd) >> 14)
	dst[di+1] = clampU8((yScaled + gAdd) >> 14)
	dst[di+2] = clampU8((yScaled + bAdd) >> 14)
	dst[di+3] = 0xFF
}

// j420RowPairRef converts an even-width 2-row pair of full-range JFIF YCbCr 4:2:0 into RGBA.
func j420RowPairRef(dst0, dst1, y0, y1, cbRow, crRow []byte, pairs int) {
	evenW := pairs * 2
	if pairs <= 0 || len(dst0) < evenW*4 || len(dst1) < evenW*4 || len(y0) < evenW || len(y1) < evenW || len(cbRow) < pairs || len(crRow) < pairs {
		return
	}
	for cIdx := 0; cIdx < pairs; cIdx++ {
		cb := int(cbRow[cIdx]) - 128
		cr := int(crRow[cIdx]) - 128
		rAdd := 22970 * cr
		gAdd := -5638*cb - 11700*cr
		bAdd := 29032 * cb

		x := cIdx << 1
		di := x << 2
		storeJFIFPixel(dst0, di, int(y0[x]), rAdd, gAdd, bAdd)
		storeJFIFPixel(dst0, di+4, int(y0[x+1]), rAdd, gAdd, bAdd)
		storeJFIFPixel(dst1, di, int(y1[x]), rAdd, gAdd, bAdd)
		storeJFIFPixel(dst1, di+4, int(y1[x+1]), rAdd, gAdd, bAdd)
	}
}

// j444RowRef converts a row of full-range JFIF YCbCr 4:4:4 into RGBA.
func j444RowRef(dst, yRow, cbRow, crRow []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(yRow) < nPixels || len(cbRow) < nPixels || len(crRow) < nPixels {
		return
	}
	for x := 0; x < nPixels; x++ {
		cb := int(cbRow[x]) - 128
		cr := int(crRow[x]) - 128
		storeJFIFPixel(dst, x*4, int(yRow[x]), 22970*cr, -5638*cb-11700*cr, 29032*cb)
	}
}

// j422RowRef converts an even-width row of full-range JFIF YCbCr 4:2:2 into RGBA.
func j422RowRef(dst, yRow, cbRow, crRow []byte, pairs int) {
	evenW := pairs * 2
	if pairs <= 0 || len(dst) < evenW*4 || len(yRow) < evenW || len(cbRow) < pairs || len(crRow) < pairs {
		return
	}
	for cIdx := 0; cIdx < pairs; cIdx++ {
		cb := int(cbRow[cIdx]) - 128
		cr := int(crRow[cIdx]) - 128
		rAdd := 22970 * cr
		gAdd := -5638*cb - 11700*cr
		bAdd := 29032 * cb
		x := cIdx << 1
		di := x << 2
		storeJFIFPixel(dst, di, int(yRow[x]), rAdd, gAdd, bAdd)
		storeJFIFPixel(dst, di+4, int(yRow[x+1]), rAdd, gAdd, bAdd)
	}
}
