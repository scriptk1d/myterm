// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build arm64 && !purego

#include "textflag.h"

// Note on ARM64 registers:
// - R18 (platform reserved on darwin/arm64), R27 (assembler scratch), R28 (g), R29 (FP), R30 (LR) are never touched.
// - V8..V15 have callee-saved low 64-bit halves in AAPCS64, so we exclusively use caller-saved V0..V3 and V16..V17.

DATA bgraMask<>+0(SB)/8, $0x0704050603000102
DATA bgraMask<>+8(SB)/8, $0x0f0c0d0e0b08090a
GLOBL bgraMask<>(SB), (RODATA|NOPTR), $16

DATA argbMask<>+0(SB)/8, $0x0407060500030201
DATA argbMask<>+8(SB)/8, $0x0c0f0e0d080b0a09
GLOBL argbMask<>(SB), (RODATA|NOPTR), $16

DATA abgrMask<>+0(SB)/8, $0x0405060700010203
DATA abgrMask<>+8(SB)/8, $0x0c0d0e0f08090a0b
GLOBL abgrMask<>(SB), (RODATA|NOPTR), $16

DATA alphaFF<>+0(SB)/8, $0xff000000ff000000
DATA alphaFF<>+8(SB)/8, $0xff000000ff000000
GLOBL alphaFF<>(SB), (RODATA|NOPTR), $16

DATA rgbaToRGBMask<>+0(SB)/8, $0x0908060504020100
DATA rgbaToRGBMask<>+8(SB)/8, $0x808080800e0d0c0a
GLOBL rgbaToRGBMask<>(SB), (RODATA|NOPTR), $16

DATA rgbToRGBAMask<>+0(SB)/8, $0x8005040380020100
DATA rgbToRGBAMask<>+8(SB)/8, $0x800b0a0980080706
GLOBL rgbToRGBAMask<>(SB), (RODATA|NOPTR), $16

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAOpaqueNEON(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAOpaqueNEON(SB), NOSPLIT, $0-24
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD nPixels+16(FP), R2

	MOVD $bgraMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

bgra_neon_loop8:
	CMP  $8, R2
	BLT  bgra_neon_loop4
	VLD1.P 32(R1), [V0.B16, V1.B16]
	WORD $0x4e100000 // TBL V0.16B, {V0.16B}, V16.16B
	WORD $0x4e100021 // TBL V1.16B, {V1.16B}, V16.16B
	VORR V17.B16, V0.B16, V0.B16
	VORR V17.B16, V1.B16, V1.B16
	VST1.P [V0.B16, V1.B16], 32(R0)
	SUB  $8, R2, R2
	B    bgra_neon_loop8

bgra_neon_loop4:
	CMP  $4, R2
	BLT  bgra_neon_done
	VLD1.P 16(R1), [V0.B16]
	WORD $0x4e100000 // TBL V0.16B, {V0.16B}, V16.16B
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R0)
	SUB  $4, R2, R2
	B    bgra_neon_loop4

bgra_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAStraightNEON(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAStraightNEON(SB), NOSPLIT, $0-24
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD nPixels+16(FP), R2

	MOVD $bgraMask<>(SB), R8
	VLD1 (R8), [V16.B16]

bgra_st_neon_loop:
	CMP  $4, R2
	BLT  bgra_st_neon_done
	VLD1.P 16(R1), [V0.B16]
	WORD $0x4e100000 // TBL V0.16B, {V0.16B}, V16.16B
	VST1.P [V0.B16], 16(R0)
	SUB  $4, R2, R2
	B    bgra_st_neon_loop

bgra_st_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmARGBToRGBAOpaqueNEON(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmARGBToRGBAOpaqueNEON(SB), NOSPLIT, $0-24
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD nPixels+16(FP), R2

	MOVD $argbMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

argb_neon_loop:
	CMP  $4, R2
	BLT  argb_neon_done
	VLD1.P 16(R1), [V0.B16]
	WORD $0x4e100000 // TBL V0.16B, {V0.16B}, V16.16B
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R0)
	SUB  $4, R2, R2
	B    argb_neon_loop

argb_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmABGRToRGBAOpaqueNEON(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmABGRToRGBAOpaqueNEON(SB), NOSPLIT, $0-24
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD nPixels+16(FP), R2

	MOVD $abgrMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

abgr_neon_loop:
	CMP  $4, R2
	BLT  abgr_neon_done
	VLD1.P 16(R1), [V0.B16]
	WORD $0x4e100000 // TBL V0.16B, {V0.16B}, V16.16B
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R0)
	SUB  $4, R2, R2
	B    abgr_neon_loop

abgr_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmForceOpaqueRGBANEON(pix *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmForceOpaqueRGBANEON(SB), NOSPLIT, $0-16
	MOVD pix+0(FP), R0
	MOVD R0, R1
	MOVD nPixels+8(FP), R2

	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

force_neon_loop8:
	CMP  $8, R2
	BLT  force_neon_loop4
	VLD1.P 32(R1), [V0.B16, V1.B16]
	VORR V17.B16, V0.B16, V0.B16
	VORR V17.B16, V1.B16, V1.B16
	VST1.P [V0.B16, V1.B16], 32(R0)
	SUB  $8, R2, R2
	B    force_neon_loop8

force_neon_loop4:
	CMP  $4, R2
	BLT  force_neon_done
	VLD1.P 16(R1), [V0.B16]
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R0)
	SUB  $4, R2, R2
	B    force_neon_loop4

force_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmPackTemporalDeltaNEON(dstRGB, srcRGBA, prevRGBA *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmPackTemporalDeltaNEON(SB), NOSPLIT, $0-32
	MOVD dstRGB+0(FP), R0
	MOVD srcRGBA+8(FP), R1
	MOVD prevRGBA+16(FP), R2
	MOVD R2, R4
	MOVD nPixels+24(FP), R3

	MOVD $rgbaToRGBMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

pack_td_neon_loop:
	CMP  $4, R3
	BLT  pack_td_neon_done
	VLD1.P 16(R1), [V0.B16]
	VLD1.P 16(R4), [V1.B16]
	VSUB V1.B16, V0.B16, V2.B16
	WORD $0x4e100042 // TBL V2.16B, {V2.16B}, V16.16B
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R2)
	FMOVD F2, (R0)
	WORD $0x6e024042 // EXT V2.16B, V2.16B, V2.16B, #8
	FMOVS F2, 8(R0)
	ADD  $12, R0, R0
	SUB  $4, R3, R3
	B    pack_td_neon_loop

pack_td_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmUnpackTemporalDeltaNEON(dstRGBA, deltaRGB *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmUnpackTemporalDeltaNEON(SB), NOSPLIT, $0-24
	MOVD dstRGBA+0(FP), R0
	MOVD R0, R4
	MOVD deltaRGB+8(FP), R1
	MOVD nPixels+16(FP), R3

	MOVD $rgbToRGBAMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

unpack_td_neon_loop:
	CMP  $4, R3
	BLT  unpack_td_neon_done
	FMOVD (R1), F1
	FMOVS 8(R1), F2
	WORD $0x6e024042 // EXT V2.16B, V2.16B, V2.16B, #8
	VORR V2.B16, V1.B16, V1.B16
	WORD $0x4e100021 // TBL V1.16B, {V1.16B}, V16.16B
	VLD1.P 16(R4), [V0.B16]
	VADD V1.B16, V0.B16, V0.B16
	VORR V17.B16, V0.B16, V0.B16
	VST1.P [V0.B16], 16(R0)
	ADD  $12, R1, R1
	SUB  $4, R3, R3
	B    unpack_td_neon_loop

unpack_td_neon_done:
	RET

// ----------------------------------------------------------------------------
// func asmUnpackRGBNEON(dstRGBA, srcRGB *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmUnpackRGBNEON(SB), NOSPLIT, $0-24
	MOVD dstRGBA+0(FP), R0
	MOVD srcRGB+8(FP), R1
	MOVD nPixels+16(FP), R3

	MOVD $rgbToRGBAMask<>(SB), R8
	VLD1 (R8), [V16.B16]
	MOVD $alphaFF<>(SB), R9
	VLD1 (R9), [V17.B16]

unpack_rgb_neon_loop:
	CMP  $4, R3
	BLT  unpack_rgb_neon_done
	FMOVD (R1), F1
	FMOVS 8(R1), F2
	WORD $0x6e024042 // EXT V2.16B, V2.16B, V2.16B, #8
	VORR V2.B16, V1.B16, V1.B16
	WORD $0x4e100021 // TBL V1.16B, {V1.16B}, V16.16B
	VORR V17.B16, V1.B16, V1.B16
	VST1.P [V1.B16], 16(R0)
	ADD  $12, R1, R1
	SUB  $4, R3, R3
	B    unpack_rgb_neon_loop

unpack_rgb_neon_done:
	RET
