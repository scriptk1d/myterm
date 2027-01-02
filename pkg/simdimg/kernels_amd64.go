// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build amd64 && !purego

package simdimg

import "golang.org/x/sys/cpu"

var (
	hasAVX2  = cpu.X86.HasAVX2
	hasSSSE3 = cpu.X86.HasSSSE3
)

func archFeatures() FeatureInfo {
	return FeatureInfo{
		Arch:      "amd64",
		HasAVX2:   hasAVX2,
		HasSSSE3:  hasSSSE3,
		HasSSE2:   true,
		HasSWAR64: true,
	}
}

//go:noescape
func asmBGRAToRGBAOpaqueAVX2(dst, src *byte, nPixels int)

//go:noescape
func asmBGRAToRGBAOpaqueSSSE3(dst, src *byte, nPixels int)

//go:noescape
func asmBGRAToRGBAStraightAVX2(dst, src *byte, nPixels int)

//go:noescape
func asmBGRAToRGBAStraightSSSE3(dst, src *byte, nPixels int)

//go:noescape
func asmARGBToRGBAOpaqueAVX2(dst, src *byte, nPixels int)

//go:noescape
func asmABGRToRGBAOpaqueAVX2(dst, src *byte, nPixels int)

//go:noescape
func asmForceOpaqueRGBAAVX2(pix *byte, nPixels int)

//go:noescape
func asmForceOpaqueRGBASSE2(pix *byte, nPixels int)

//go:noescape
func asmPackTemporalDeltaSSSE3(dstRGB, srcRGBA, prevRGBA *byte, nPixels int)

//go:noescape
func asmUnpackTemporalDeltaSSSE3(dstRGBA, deltaRGB *byte, nPixels int)

//go:noescape
func asmUnpackRGBSSSE3(dstRGBA, srcRGB *byte, nPixels int)

//go:noescape
func asmBoxDownscale2xAVX2(dst, src0, src1 *byte, dstPixels int)

//go:noescape
func asmI420RowPairAVX2(dst0, dst1, y0, y1, u, v *byte, pairs int)

//go:noescape
func asmNV12RowPairAVX2(dst0, dst1, y0, y1, uv *byte, pairs int)

//go:noescape
func asmJ420RowPairAVX2(dst0, dst1, y0, y1, cb, cr *byte, pairs int)

func archBGRAToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 {
		return
	}
	if hasAVX2 && nPixels >= 8 {
		vec := nPixels &^ 7
		asmBGRAToRGBAOpaqueAVX2(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			bgraToRGBAOpaqueRef(dst[off:], src[off:], rem)
		}
		return
	}
	if hasSSSE3 && nPixels >= 4 {
		vec := nPixels &^ 3
		asmBGRAToRGBAOpaqueSSSE3(&dst[0], &src[0], vec)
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
	if hasAVX2 && nPixels >= 8 {
		vec := nPixels &^ 7
		asmBGRAToRGBAStraightAVX2(&dst[0], &src[0], vec)
		if rem := nPixels - vec; rem > 0 {
			off := vec * 4
			bgraToRGBAStraightRef(dst[off:], src[off:], rem)
		}
		return
	}
	if hasSSSE3 && nPixels >= 4 {
		vec := nPixels &^ 3
		asmBGRAToRGBAStraightSSSE3(&dst[0], &src[0], vec)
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
	if hasAVX2 && nPixels >= 8 {
		vec := nPixels &^ 7
		asmARGBToRGBAOpaqueAVX2(&dst[0], &src[0], vec)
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
	if hasAVX2 && nPixels >= 8 {
		vec := nPixels &^ 7
		asmABGRToRGBAOpaqueAVX2(&dst[0], &src[0], vec)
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
	if hasAVX2 && nPixels >= 8 {
		vec := nPixels &^ 7
		asmForceOpaqueRGBAAVX2(&pix[0], vec)
		if rem := nPixels - vec; rem > 0 {
			forceOpaqueRGBARef(pix[vec*4:], rem)
		}
		return
	}
	if nPixels >= 4 {
		vec := nPixels &^ 3
		asmForceOpaqueRGBASSE2(&pix[0], vec)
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
	if hasSSSE3 && nPixels >= 4 {
		vec := nPixels &^ 3
		asmPackTemporalDeltaSSSE3(&dstRGB[0], &srcRGBA[0], &prevRGBA[0], vec)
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
	if hasSSSE3 && nPixels >= 4 {
		vec := nPixels &^ 3
		asmUnpackTemporalDeltaSSSE3(&dstRGBA[0], &deltaRGB[0], vec)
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
	if hasSSSE3 && nPixels >= 4 {
		vec := nPixels &^ 3
		asmUnpackRGBSSSE3(&dstRGBA[0], &srcRGB[0], vec)
		if rem := nPixels - vec; rem > 0 {
			unpackRGBRowRef(dstRGBA[vec*4:], srcRGB[vec*3:], rem)
		}
		return
	}
	unpackRGBRowRef(dstRGBA, srcRGB, nPixels)
}

func archBoxDownscale2xRow(dst, src0, src1 []byte, dstPixels int) {
	if dstPixels <= 0 {
		return
	}
	if hasAVX2 && dstPixels >= 4 {
		vec := dstPixels &^ 3
		asmBoxDownscale2xAVX2(&dst[0], &src0[0], &src1[0], vec)
		if rem := dstPixels - vec; rem > 0 {
			boxDownscale2xRowRef(dst[vec*4:], src0[vec*8:], src1[vec*8:], rem)
		}
		return
	}
	boxDownscale2xRowRef(dst, src0, src1, dstPixels)
}

func archI420RowPair(dst0, dst1, y0, y1, uRow, vRow []byte, pairs int) {
	if pairs <= 0 {
		return
	}
	if hasAVX2 && pairs >= 4 {
		vecPairs := pairs &^ 3
		asmI420RowPairAVX2(&dst0[0], &dst1[0], &y0[0], &y1[0], &uRow[0], &vRow[0], vecPairs)
		if rem := pairs - vecPairs; rem > 0 {
			xOff := vecPairs * 2
			i420RowPairRef(dst0[xOff*4:], dst1[xOff*4:], y0[xOff:], y1[xOff:], uRow[vecPairs:], vRow[vecPairs:], rem)
		}
		return
	}
	i420RowPairRef(dst0, dst1, y0, y1, uRow, vRow, pairs)
}

func archNV12RowPair(dst0, dst1, y0, y1, uvRow []byte, pairs int) {
	if pairs <= 0 {
		return
	}
	if hasAVX2 && pairs >= 4 {
		vecPairs := pairs &^ 3
		asmNV12RowPairAVX2(&dst0[0], &dst1[0], &y0[0], &y1[0], &uvRow[0], vecPairs)
		if rem := pairs - vecPairs; rem > 0 {
			xOff := vecPairs * 2
			nv12RowPairRef(dst0[xOff*4:], dst1[xOff*4:], y0[xOff:], y1[xOff:], uvRow[xOff:], rem)
		}
		return
	}
	nv12RowPairRef(dst0, dst1, y0, y1, uvRow, pairs)
}

func archJ420RowPair(dst0, dst1, y0, y1, cbRow, crRow []byte, pairs int) {
	if pairs <= 0 {
		return
	}
	if hasAVX2 && pairs >= 4 {
		vecPairs := pairs &^ 3
		asmJ420RowPairAVX2(&dst0[0], &dst1[0], &y0[0], &y1[0], &cbRow[0], &crRow[0], vecPairs)
		if rem := pairs - vecPairs; rem > 0 {
			xOff := vecPairs * 2
			j420RowPairRef(dst0[xOff*4:], dst1[xOff*4:], y0[xOff:], y1[xOff:], cbRow[vecPairs:], crRow[vecPairs:], rem)
		}
		return
	}
	j420RowPairRef(dst0, dst1, y0, y1, cbRow, crRow, pairs)
}
