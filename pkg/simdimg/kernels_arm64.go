// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build arm64 && !purego

package simdimg

func archFeatures() FeatureInfo {
	return FeatureInfo{
		Arch:      "arm64",
		HasNEON:   true,
		HasSWAR64: true,
	}
}

//go:noescape
func asmBGRAToRGBAOpaqueNEON(dst, src *byte, nPixels int)

//go:noescape
func asmBGRAToRGBAStraightNEON(dst, src *byte, nPixels int)

//go:noescape
func asmARGBToRGBAOpaqueNEON(dst, src *byte, nPixels int)

//go:noescape
func asmABGRToRGBAOpaqueNEON(dst, src *byte, nPixels int)

//go:noescape
func asmForceOpaqueRGBANEON(pix *byte, nPixels int)

//go:noescape
func asmPackTemporalDeltaNEON(dstRGB, srcRGBA, prevRGBA *byte, nPixels int)

//go:noescape
func asmUnpackTemporalDeltaNEON(dstRGBA, deltaRGB *byte, nPixels int)

//go:noescape
func asmUnpackRGBNEON(dstRGBA, srcRGB *byte, nPixels int)

func archBGRAToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmBGRAToRGBAOpaqueNEON(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			bgraToRGBAOpaqueRef(dst[off:], src[off:], rem)
		}
		return
	}
	bgraToRGBAOpaqueRef(dst, src, nPixels)
}

func archBGRAToRGBAStraight(dst, src []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmBGRAToRGBAStraightNEON(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			bgraToRGBAStraightRef(dst[off:], src[off:], rem)
		}
		return
	}
	bgraToRGBAStraightRef(dst, src, nPixels)
}

func archARGBToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmARGBToRGBAOpaqueNEON(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			argbToRGBAOpaqueRef(dst[off:], src[off:], rem)
		}
		return
	}
	argbToRGBAOpaqueRef(dst, src, nPixels)
}

func archABGRToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmABGRToRGBAOpaqueNEON(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			abgrToRGBAOpaqueRef(dst[off:], src[off:], rem)
		}
		return
	}
	abgrToRGBAOpaqueRef(dst, src, nPixels)
}

func archForceOpaqueRGBA(pix []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmForceOpaqueRGBANEON(&pix[0], vec)
		if rem := nPixels - vec; rem > 0 {
			forceOpaqueRGBARef(pix[vec*4:], rem)
		}
		return
	}
	forceOpaqueRGBARef(pix, nPixels)
}

func archPackTemporalDeltaRow(dstRGB, srcRGBA, prevRGBA []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmPackTemporalDeltaNEON(&dstRGB[0], &srcRGBA[0], &prevRGBA[0], vec)
		if rem := nPixels - vec; rem > 0 {
			packTemporalDeltaRowRef(dstRGB[vec*3:], srcRGBA[vec*4:], prevRGBA[vec*4:], rem)
		}
		return
	}
	packTemporalDeltaRowRef(dstRGB, srcRGBA, prevRGBA, nPixels)
}

func archUnpackTemporalDeltaRow(dstRGBA, deltaRGB []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmUnpackTemporalDeltaNEON(&dstRGBA[0], &deltaRGB[0], vec)
		if rem := nPixels - vec; rem > 0 {
			unpackTemporalDeltaRowRef(dstRGBA[vec*4:], deltaRGB[vec*3:], rem)
		}
		return
	}
	unpackTemporalDeltaRowRef(dstRGBA, deltaRGB, nPixels)
}

func archUnpackRGBRow(dstRGBA, srcRGB []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmUnpackRGBNEON(&dstRGBA[0], &srcRGB[0], vec)
		if rem := nPixels - vec; rem > 0 {
			unpackRGBRowRef(dstRGBA[vec*4:], srcRGB[vec*3:], rem)
		}
		return
	}
	unpackRGBRowRef(dstRGBA, srcRGB, nPixels)
}

func archBoxDownscale2xRow(dst, src0, src1 []byte, dstPixels int) {
	boxDownscale2xRowRef(dst, src0, src1, dstPixels)
}

func archI420RowPair(dst0, dst1, y0, y1, uRow, vRow []byte, pairs int) {
	i420RowPairRef(dst0, dst1, y0, y1, uRow, vRow, pairs)
}

func archNV12RowPair(dst0, dst1, y0, y1, uvRow []byte, pairs int) {
	nv12RowPairRef(dst0, dst1, y0, y1, uvRow, pairs)
}

func archJ420RowPair(dst0, dst1, y0, y1, cbRow, crRow []byte, pairs int) {
	j420RowPairRef(dst0, dst1, y0, y1, cbRow, crRow, pairs)
}
