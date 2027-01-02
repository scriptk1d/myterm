// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build (!amd64 && !arm64) || purego

package simdimg

import "runtime"

func archFeatures() FeatureInfo {
	return FeatureInfo{
		Arch:      runtime.GOARCH,
		HasSWAR64: true,
	}
}

func archBGRAToRGBAOpaque(dst, src []byte, nPixels int) {
	bgraToRGBAOpaqueRef(dst, src, nPixels)
}

func archBGRAToRGBAStraight(dst, src []byte, nPixels int) {
	bgraToRGBAStraightRef(dst, src, nPixels)
}

func archARGBToRGBAOpaque(dst, src []byte, nPixels int) {
	argbToRGBAOpaqueRef(dst, src, nPixels)
}

func archABGRToRGBAOpaque(dst, src []byte, nPixels int) {
	abgrToRGBAOpaqueRef(dst, src, nPixels)
}

func archForceOpaqueRGBA(pix []byte, nPixels int) {
	forceOpaqueRGBARef(pix, nPixels)
}

func archPackTemporalDeltaRow(dstRGB, srcRGBA, prevRGBA []byte, nPixels int) {
	packTemporalDeltaRowRef(dstRGB, srcRGBA, prevRGBA, nPixels)
}

func archUnpackTemporalDeltaRow(dstRGBA, deltaRGB []byte, nPixels int) {
	unpackTemporalDeltaRowRef(dstRGBA, deltaRGB, nPixels)
}

func archUnpackRGBRow(dstRGBA, srcRGB []byte, nPixels int) {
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
