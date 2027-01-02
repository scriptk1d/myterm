// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build amd64 && !purego

#include "textflag.h"

// ----------------------------------------------------------------------------
// Read-only SIMD shuffle masks and BT.601 fixed-point coefficient vectors
// ----------------------------------------------------------------------------

// BGRA -> RGBA byte shuffle mask per 128-bit lane: [2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15]
DATA bgraMask<>+0(SB)/8, $0x0704050603000102
DATA bgraMask<>+8(SB)/8, $0x0f0c0d0e0b08090a
DATA bgraMask<>+16(SB)/8, $0x0704050603000102
DATA bgraMask<>+24(SB)/8, $0x0f0c0d0e0b08090a
GLOBL bgraMask<>(SB), (RODATA|NOPTR), $32

// ARGB -> RGBA byte shuffle mask per 128-bit lane: [1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12]
DATA argbMask<>+0(SB)/8, $0x0407060500030201
DATA argbMask<>+8(SB)/8, $0x0c0f0e0d080b0a09
DATA argbMask<>+16(SB)/8, $0x0407060500030201
DATA argbMask<>+24(SB)/8, $0x0c0f0e0d080b0a09
GLOBL argbMask<>(SB), (RODATA|NOPTR), $32

// ABGR -> RGBA byte shuffle mask per 128-bit lane: [3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12]
DATA abgrMask<>+0(SB)/8, $0x0405060700010203
DATA abgrMask<>+8(SB)/8, $0x0c0d0e0f08090a0b
DATA abgrMask<>+16(SB)/8, $0x0405060700010203
DATA abgrMask<>+24(SB)/8, $0x0c0d0e0f08090a0b
GLOBL abgrMask<>(SB), (RODATA|NOPTR), $32

// Opaque alpha OR mask: 0xFF000000 repeated across 8 pixels
DATA alphaFF<>+0(SB)/8, $0xff000000ff000000
DATA alphaFF<>+8(SB)/8, $0xff000000ff000000
DATA alphaFF<>+16(SB)/8, $0xff000000ff000000
DATA alphaFF<>+24(SB)/8, $0xff000000ff000000
GLOBL alphaFF<>(SB), (RODATA|NOPTR), $32

// RGBA (16B) -> packed RGB (12B) shuffle mask: [0,1,2, 4,5,6, 8,9,10, 12,13,14, 0x80,0x80,0x80,0x80]
DATA rgbaToRGBMask<>+0(SB)/8, $0x0908060504020100
DATA rgbaToRGBMask<>+8(SB)/8, $0x808080800e0d0c0a
GLOBL rgbaToRGBMask<>(SB), (RODATA|NOPTR), $16

// Packed RGB (12B) -> RGBA (16B, A=0) shuffle mask: [0,1,2,0x80, 3,4,5,0x80, 6,7,8,0x80, 9,10,11,0x80]
DATA rgbToRGBAMask<>+0(SB)/8, $0x8005040380020100
DATA rgbToRGBAMask<>+8(SB)/8, $0x800b0a0980080706
GLOBL rgbToRGBAMask<>(SB), (RODATA|NOPTR), $16

// uint16(2) broadcast for exact rounded 2x2 box downscale ((a+b+c+d+2)>>2)
DATA boxRound2W<>+0(SB)/8, $0x0002000200020002
DATA boxRound2W<>+8(SB)/8, $0x0002000200020002
DATA boxRound2W<>+16(SB)/8, $0x0002000200020002
DATA boxRound2W<>+24(SB)/8, $0x0002000200020002
GLOBL boxRound2W<>(SB), (RODATA|NOPTR), $32

// Shared YUV/YCbCr -> RGBA AVX2 constants
DATA yuv16B<>+0(SB)/8, $0x1010101010101010
DATA yuv16B<>+8(SB)/8, $0x1010101010101010
GLOBL yuv16B<>(SB), (RODATA|NOPTR), $16

DATA yuv128W<>+0(SB)/8, $0x0080008000800080
DATA yuv128W<>+8(SB)/8, $0x0080008000800080
DATA yuv128W<>+16(SB)/8, $0x0080008000800080
DATA yuv128W<>+24(SB)/8, $0x0080008000800080
GLOBL yuv128W<>(SB), (RODATA|NOPTR), $32

DATA yuvHigh1D<>+0(SB)/8, $0x0001000000010000
DATA yuvHigh1D<>+8(SB)/8, $0x0001000000010000
DATA yuvHigh1D<>+16(SB)/8, $0x0001000000010000
DATA yuvHigh1D<>+24(SB)/8, $0x0001000000010000
GLOBL yuvHigh1D<>(SB), (RODATA|NOPTR), $32

DATA yuvAlpha255D<>+0(SB)/8, $0x000000ff000000ff
DATA yuvAlpha255D<>+8(SB)/8, $0x000000ff000000ff
DATA yuvAlpha255D<>+16(SB)/8, $0x000000ff000000ff
DATA yuvAlpha255D<>+24(SB)/8, $0x000000ff000000ff
GLOBL yuvAlpha255D<>(SB), (RODATA|NOPTR), $32

// In-lane 4x4 planar [R0..3, G0..3, B0..3, A0..3] -> interleaved RGBA shuffle mask
DATA planar4ToRGBA<>+0(SB)/8, $0x0d0905010c080400
DATA planar4ToRGBA<>+8(SB)/8, $0x0f0b07030e0a0602
DATA planar4ToRGBA<>+16(SB)/8, $0x0d0905010c080400
DATA planar4ToRGBA<>+24(SB)/8, $0x0f0b07030e0a0602
GLOBL planar4ToRGBA<>(SB), (RODATA|NOPTR), $32

// Video limited-range BT.601 coefficients (>> 8) after saturating c = max(0, y - 16):
// Y pair [int16(298), int16(128)] => 298*c + 128
DATA vidCoefY<>+0(SB)/8, $0x0080012a0080012a
DATA vidCoefY<>+8(SB)/8, $0x0080012a0080012a
DATA vidCoefY<>+16(SB)/8, $0x0080012a0080012a
DATA vidCoefY<>+24(SB)/8, $0x0080012a0080012a
GLOBL vidCoefY<>(SB), (RODATA|NOPTR), $32

// R chroma pair [int16(0), int16(409)] => 409*vv
DATA vidCoefR<>+0(SB)/8, $0x0199000001990000
DATA vidCoefR<>+8(SB)/8, $0x0199000001990000
DATA vidCoefR<>+16(SB)/8, $0x0199000001990000
DATA vidCoefR<>+24(SB)/8, $0x0199000001990000
GLOBL vidCoefR<>(SB), (RODATA|NOPTR), $32

// G chroma pair [int16(-100), int16(-208)] => -100*uu - 208*vv
DATA vidCoefG<>+0(SB)/8, $0xff30ff9cff30ff9c
DATA vidCoefG<>+8(SB)/8, $0xff30ff9cff30ff9c
DATA vidCoefG<>+16(SB)/8, $0xff30ff9cff30ff9c
DATA vidCoefG<>+24(SB)/8, $0xff30ff9cff30ff9c
GLOBL vidCoefG<>(SB), (RODATA|NOPTR), $32

// B chroma pair [int16(516), int16(0)] => 516*uu
DATA vidCoefB<>+0(SB)/8, $0x0000020400000204
DATA vidCoefB<>+8(SB)/8, $0x0000020400000204
DATA vidCoefB<>+16(SB)/8, $0x0000020400000204
DATA vidCoefB<>+24(SB)/8, $0x0000020400000204
GLOBL vidCoefB<>(SB), (RODATA|NOPTR), $32

// Full-range JFIF BT.601 coefficients (>> 14):
// Y pair [int16(16384), int16(8192)] => 16384*y + 8192
DATA jfifCoefY<>+0(SB)/8, $0x2000400020004000
DATA jfifCoefY<>+8(SB)/8, $0x2000400020004000
DATA jfifCoefY<>+16(SB)/8, $0x2000400020004000
DATA jfifCoefY<>+24(SB)/8, $0x2000400020004000
GLOBL jfifCoefY<>(SB), (RODATA|NOPTR), $32

// R chroma pair [int16(0), int16(22970)] => 22970*cr
DATA jfifCoefR<>+0(SB)/8, $0x59ba000059ba0000
DATA jfifCoefR<>+8(SB)/8, $0x59ba000059ba0000
DATA jfifCoefR<>+16(SB)/8, $0x59ba000059ba0000
DATA jfifCoefR<>+24(SB)/8, $0x59ba000059ba0000
GLOBL jfifCoefR<>(SB), (RODATA|NOPTR), $32

// G chroma pair [int16(-5638), int16(-11700)] => -5638*cb - 11700*cr
DATA jfifCoefG<>+0(SB)/8, $0xd24ce9fad24ce9fa
DATA jfifCoefG<>+8(SB)/8, $0xd24ce9fad24ce9fa
DATA jfifCoefG<>+16(SB)/8, $0xd24ce9fad24ce9fa
DATA jfifCoefG<>+24(SB)/8, $0xd24ce9fad24ce9fa
GLOBL jfifCoefG<>(SB), (RODATA|NOPTR), $32

// B chroma pair [int16(29032), int16(0)] => 29032*cb
DATA jfifCoefB<>+0(SB)/8, $0x0000716800007168
DATA jfifCoefB<>+8(SB)/8, $0x0000716800007168
DATA jfifCoefB<>+16(SB)/8, $0x0000716800007168
DATA jfifCoefB<>+24(SB)/8, $0x0000716800007168
GLOBL jfifCoefB<>(SB), (RODATA|NOPTR), $32

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAOpaqueAVX2(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAOpaqueAVX2(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	VMOVDQU bgraMask<>(SB), Y8
	VMOVDQU alphaFF<>(SB), Y9

bgra_avx2_loop16:
	CMPQ CX, $16
	JL   bgra_avx2_loop8
	VMOVDQU (SI), Y0
	VMOVDQU 32(SI), Y1
	VPSHUFB Y8, Y0, Y0
	VPSHUFB Y8, Y1, Y1
	VPOR    Y9, Y0, Y0
	VPOR    Y9, Y1, Y1
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)
	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $16, CX
	JMP  bgra_avx2_loop16

bgra_avx2_loop8:
	CMPQ CX, $8
	JL   bgra_avx2_done
	VMOVDQU (SI), Y0
	VPSHUFB Y8, Y0, Y0
	VPOR    Y9, Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $8, CX
	JMP  bgra_avx2_loop8

bgra_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAOpaqueSSSE3(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAOpaqueSSSE3(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	MOVOU bgraMask<>(SB), X8
	MOVOU alphaFF<>(SB), X9

bgra_ssse3_loop:
	CMPQ CX, $4
	JL   bgra_ssse3_done
	MOVOU  (SI), X0
	PSHUFB X8, X0
	POR    X9, X0
	MOVOU  X0, (DI)
	ADDQ $16, SI
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  bgra_ssse3_loop

bgra_ssse3_done:
	RET

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAStraightAVX2(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAStraightAVX2(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	VMOVDQU bgraMask<>(SB), Y8

bgra_st_avx2_loop:
	CMPQ CX, $8
	JL   bgra_st_avx2_done
	VMOVDQU (SI), Y0
	VPSHUFB Y8, Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $8, CX
	JMP  bgra_st_avx2_loop

bgra_st_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmBGRAToRGBAStraightSSSE3(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmBGRAToRGBAStraightSSSE3(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	MOVOU bgraMask<>(SB), X8

bgra_st_ssse3_loop:
	CMPQ CX, $4
	JL   bgra_st_ssse3_done
	MOVOU  (SI), X0
	PSHUFB X8, X0
	MOVOU  X0, (DI)
	ADDQ $16, SI
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  bgra_st_ssse3_loop

bgra_st_ssse3_done:
	RET

// ----------------------------------------------------------------------------
// func asmARGBToRGBAOpaqueAVX2(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmARGBToRGBAOpaqueAVX2(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	VMOVDQU argbMask<>(SB), Y8
	VMOVDQU alphaFF<>(SB), Y9

argb_avx2_loop:
	CMPQ CX, $8
	JL   argb_avx2_done
	VMOVDQU (SI), Y0
	VPSHUFB Y8, Y0, Y0
	VPOR    Y9, Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $8, CX
	JMP  argb_avx2_loop

argb_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmABGRToRGBAOpaqueAVX2(dst, src *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmABGRToRGBAOpaqueAVX2(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPixels+16(FP), CX

	VMOVDQU abgrMask<>(SB), Y8
	VMOVDQU alphaFF<>(SB), Y9

abgr_avx2_loop:
	CMPQ CX, $8
	JL   abgr_avx2_done
	VMOVDQU (SI), Y0
	VPSHUFB Y8, Y0, Y0
	VPOR    Y9, Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $8, CX
	JMP  abgr_avx2_loop

abgr_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmForceOpaqueRGBAAVX2(pix *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmForceOpaqueRGBAAVX2(SB), NOSPLIT, $0-16
	MOVQ pix+0(FP), DI
	MOVQ nPixels+8(FP), CX

	VMOVDQU alphaFF<>(SB), Y9

force_avx2_loop16:
	CMPQ CX, $16
	JL   force_avx2_loop8
	VMOVDQU (DI), Y0
	VMOVDQU 32(DI), Y1
	VPOR    Y9, Y0, Y0
	VPOR    Y9, Y1, Y1
	VMOVDQU Y0, (DI)
	VMOVDQU Y1, 32(DI)
	ADDQ $64, DI
	SUBQ $16, CX
	JMP  force_avx2_loop16

force_avx2_loop8:
	CMPQ CX, $8
	JL   force_avx2_done
	VMOVDQU (DI), Y0
	VPOR    Y9, Y0, Y0
	VMOVDQU Y0, (DI)
	ADDQ $32, DI
	SUBQ $8, CX
	JMP  force_avx2_loop8

force_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmForceOpaqueRGBASSE2(pix *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmForceOpaqueRGBASSE2(SB), NOSPLIT, $0-16
	MOVQ pix+0(FP), DI
	MOVQ nPixels+8(FP), CX

	MOVOU alphaFF<>(SB), X9

force_sse2_loop:
	CMPQ CX, $4
	JL   force_sse2_done
	MOVOU (DI), X0
	POR   X9, X0
	MOVOU X0, (DI)
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  force_sse2_loop

force_sse2_done:
	RET

// ----------------------------------------------------------------------------
// func asmPackTemporalDeltaSSSE3(dstRGB, srcRGBA, prevRGBA *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmPackTemporalDeltaSSSE3(SB), NOSPLIT, $0-32
	MOVQ dstRGB+0(FP), DI
	MOVQ srcRGBA+8(FP), SI
	MOVQ prevRGBA+16(FP), DX
	MOVQ nPixels+24(FP), CX

	MOVOU rgbaToRGBMask<>(SB), X8
	MOVOU alphaFF<>(SB), X9

pack_td_loop:
	CMPQ CX, $4
	JL   pack_td_done
	MOVOU  (SI), X0
	MOVOU  (DX), X1
	MOVOU  X0, X2
	PSUBB  X1, X2
	PSHUFB X8, X2
	POR    X9, X0
	MOVOU  X0, (DX)
	MOVQ   X2, (DI)
	PSRLDQ $8, X2
	MOVQ   X2, AX
	MOVL   AX, 8(DI)
	ADDQ $16, SI
	ADDQ $16, DX
	ADDQ $12, DI
	SUBQ $4, CX
	JMP  pack_td_loop

pack_td_done:
	RET

// ----------------------------------------------------------------------------
// func asmUnpackTemporalDeltaSSSE3(dstRGBA, deltaRGB *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmUnpackTemporalDeltaSSSE3(SB), NOSPLIT, $0-24
	MOVQ dstRGBA+0(FP), DI
	MOVQ deltaRGB+8(FP), SI
	MOVQ nPixels+16(FP), CX

	MOVOU rgbToRGBAMask<>(SB), X8
	MOVOU alphaFF<>(SB), X9

unpack_td_loop:
	CMPQ CX, $4
	JL   unpack_td_done
	MOVQ   (SI), X1
	MOVL   8(SI), AX
	MOVQ   AX, X2
	PSLLDQ $8, X2
	POR    X2, X1
	PSHUFB X8, X1
	MOVOU  (DI), X0
	PADDB  X1, X0
	POR    X9, X0
	MOVOU  X0, (DI)
	ADDQ $12, SI
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  unpack_td_loop

unpack_td_done:
	RET

// ----------------------------------------------------------------------------
// func asmUnpackRGBSSSE3(dstRGBA, srcRGB *byte, nPixels int)
// ----------------------------------------------------------------------------
TEXT ·asmUnpackRGBSSSE3(SB), NOSPLIT, $0-24
	MOVQ dstRGBA+0(FP), DI
	MOVQ srcRGB+8(FP), SI
	MOVQ nPixels+16(FP), CX

	MOVOU rgbToRGBAMask<>(SB), X8
	MOVOU alphaFF<>(SB), X9

unpack_rgb_loop:
	CMPQ CX, $4
	JL   unpack_rgb_done
	MOVQ   (SI), X1
	MOVL   8(SI), AX
	MOVQ   AX, X2
	PSLLDQ $8, X2
	POR    X2, X1
	PSHUFB X8, X1
	POR    X9, X1
	MOVOU  X1, (DI)
	ADDQ $12, SI
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  unpack_rgb_loop

unpack_rgb_done:
	RET

// ----------------------------------------------------------------------------
// func asmBoxDownscale2xAVX2(dst, src0, src1 *byte, dstPixels int)
// Exact rounded 2x2 box average: ((c00 + c10 + c01 + c11 + 2) >> 2) | 0xFF000000
// ----------------------------------------------------------------------------
TEXT ·asmBoxDownscale2xAVX2(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src0+8(FP), SI
	MOVQ src1+16(FP), DX
	MOVQ dstPixels+24(FP), CX

	VMOVDQU boxRound2W<>(SB), Y8
	VMOVDQU alphaFF<>(SB), X9

box2x_avx2_loop:
	CMPQ CX, $4
	JL   box2x_avx2_done

	VPMOVZXBW (SI), Y0
	VPMOVZXBW (DX), Y1
	VPADDW    Y1, Y0, Y0
	VPSRLDQ   $8, Y0, Y1
	VPADDW    Y1, Y0, Y0
	VPADDW    Y8, Y0, Y0
	VPSRLW    $2, Y0, Y0
	VPERMQ    $0x08, Y0, Y0

	VPMOVZXBW 16(SI), Y2
	VPMOVZXBW 16(DX), Y3
	VPADDW    Y3, Y2, Y2
	VPSRLDQ   $8, Y2, Y3
	VPADDW    Y3, Y2, Y2
	VPADDW    Y8, Y2, Y2
	VPSRLW    $2, Y2, Y2
	VPERMQ    $0x08, Y2, Y2

	VPACKUSWB X2, X0, X0
	VPOR      X9, X0, X0
	VMOVDQU   X0, (DI)

	ADDQ $32, SI
	ADDQ $32, DX
	ADDQ $16, DI
	SUBQ $4, CX
	JMP  box2x_avx2_loop

box2x_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmI420RowPairAVX2(dst0, dst1, y0, y1, u, v *byte, pairs int)
// Limited-range BT.601 YUV420P -> RGBA (16 pixels = 8x2 per iteration)
// ----------------------------------------------------------------------------
TEXT ·asmI420RowPairAVX2(SB), NOSPLIT, $0-56
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), BX
	MOVQ y0+16(FP), SI
	MOVQ y1+24(FP), R9
	MOVQ u+32(FP), DX
	MOVQ v+40(FP), R8
	MOVQ pairs+48(FP), CX

	VMOVDQU yuv128W<>(SB), Y8
	VMOVDQU yuvHigh1D<>(SB), Y9
	VMOVDQU vidCoefY<>(SB), Y10
	VMOVDQU vidCoefR<>(SB), Y11
	VMOVDQU vidCoefG<>(SB), Y12
	VMOVDQU vidCoefB<>(SB), Y13
	VMOVDQU yuvAlpha255D<>(SB), Y14
	VMOVDQU planar4ToRGBA<>(SB), Y15

i420_avx2_loop:
	CMPQ CX, $4
	JL   i420_avx2_done

	// Load 4 U bytes + 4 V bytes, interleave to [u0,v0..u3,v3], duplicate each UV pair, widen to int16, subtract 128
	VPBROADCASTD (DX), X1
	VPBROADCASTD (R8), X2
	VPUNPCKLBW   X2, X1, X1
	VPUNPCKLWD   X1, X1, X1
	VPMOVZXBW    X1, Y1
	VPSUBW       Y8, Y1, Y1

	// Chroma contributions shared across top and bottom rows
	VPMADDWD Y11, Y1, Y3
	VPMADDWD Y12, Y1, Y4
	VPMADDWD Y13, Y1, Y5

	// Top row (8 pixels): c = max(0, y - 16) via VPSUBUSB
	VPBROADCASTQ (SI), X0
	VPSUBUSB     yuv16B<>(SB), X0, X0
	VPMOVZXBD    X0, Y0
	VPOR         Y9, Y0, Y0
	VPMADDWD     Y10, Y0, Y0
	VPADDD       Y3, Y0, Y6
	VPADDD       Y4, Y0, Y7
	VPADDD       Y5, Y0, Y0
	VPSRAD       $8, Y6, Y6
	VPSRAD       $8, Y7, Y7
	VPSRAD       $8, Y0, Y0
	VPACKSSDW    Y7, Y6, Y6
	VPACKSSDW    Y14, Y0, Y0
	VPACKUSWB    Y0, Y6, Y6
	VPSHUFB      Y15, Y6, Y6
	VMOVDQU      Y6, (DI)

	// Bottom row (8 pixels)
	VPBROADCASTQ (R9), X0
	VPSUBUSB     yuv16B<>(SB), X0, X0
	VPMOVZXBD    X0, Y0
	VPOR         Y9, Y0, Y0
	VPMADDWD     Y10, Y0, Y0
	VPADDD       Y3, Y0, Y6
	VPADDD       Y4, Y0, Y7
	VPADDD       Y5, Y0, Y0
	VPSRAD       $8, Y6, Y6
	VPSRAD       $8, Y7, Y7
	VPSRAD       $8, Y0, Y0
	VPACKSSDW    Y7, Y6, Y6
	VPACKSSDW    Y14, Y0, Y0
	VPACKUSWB    Y0, Y6, Y6
	VPSHUFB      Y15, Y6, Y6
	VMOVDQU      Y6, (BX)

	ADDQ $4, DX
	ADDQ $4, R8
	ADDQ $8, SI
	ADDQ $8, R9
	ADDQ $32, DI
	ADDQ $32, BX
	SUBQ $4, CX
	JMP  i420_avx2_loop

i420_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmNV12RowPairAVX2(dst0, dst1, y0, y1, uv *byte, pairs int)
// Limited-range BT.601 NV12 -> RGBA (16 pixels = 8x2 per iteration)
// ----------------------------------------------------------------------------
TEXT ·asmNV12RowPairAVX2(SB), NOSPLIT, $0-48
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), BX
	MOVQ y0+16(FP), SI
	MOVQ y1+24(FP), R9
	MOVQ uv+32(FP), DX
	MOVQ pairs+40(FP), CX

	VMOVDQU yuv128W<>(SB), Y8
	VMOVDQU yuvHigh1D<>(SB), Y9
	VMOVDQU vidCoefY<>(SB), Y10
	VMOVDQU vidCoefR<>(SB), Y11
	VMOVDQU vidCoefG<>(SB), Y12
	VMOVDQU vidCoefB<>(SB), Y13
	VMOVDQU yuvAlpha255D<>(SB), Y14
	VMOVDQU planar4ToRGBA<>(SB), Y15

nv12_avx2_loop:
	CMPQ CX, $4
	JL   nv12_avx2_done

	// Load 8 interleaved UV bytes [u0,v0..u3,v3], duplicate each 16-bit UV pair, widen to int16, subtract 128
	VPBROADCASTQ (DX), X1
	VPUNPCKLWD   X1, X1, X1
	VPMOVZXBW    X1, Y1
	VPSUBW       Y8, Y1, Y1

	VPMADDWD Y11, Y1, Y3
	VPMADDWD Y12, Y1, Y4
	VPMADDWD Y13, Y1, Y5

	// Top row (8 pixels)
	VPBROADCASTQ (SI), X0
	VPSUBUSB     yuv16B<>(SB), X0, X0
	VPMOVZXBD    X0, Y0
	VPOR         Y9, Y0, Y0
	VPMADDWD     Y10, Y0, Y0
	VPADDD       Y3, Y0, Y6
	VPADDD       Y4, Y0, Y7
	VPADDD       Y5, Y0, Y0
	VPSRAD       $8, Y6, Y6
	VPSRAD       $8, Y7, Y7
	VPSRAD       $8, Y0, Y0
	VPACKSSDW    Y7, Y6, Y6
	VPACKSSDW    Y14, Y0, Y0
	VPACKUSWB    Y0, Y6, Y6
	VPSHUFB      Y15, Y6, Y6
	VMOVDQU      Y6, (DI)

	// Bottom row (8 pixels)
	VPBROADCASTQ (R9), X0
	VPSUBUSB     yuv16B<>(SB), X0, X0
	VPMOVZXBD    X0, Y0
	VPOR         Y9, Y0, Y0
	VPMADDWD     Y10, Y0, Y0
	VPADDD       Y3, Y0, Y6
	VPADDD       Y4, Y0, Y7
	VPADDD       Y5, Y0, Y0
	VPSRAD       $8, Y6, Y6
	VPSRAD       $8, Y7, Y7
	VPSRAD       $8, Y0, Y0
	VPACKSSDW    Y7, Y6, Y6
	VPACKSSDW    Y14, Y0, Y0
	VPACKUSWB    Y0, Y6, Y6
	VPSHUFB      Y15, Y6, Y6
	VMOVDQU      Y6, (BX)

	ADDQ $8, DX
	ADDQ $8, SI
	ADDQ $8, R9
	ADDQ $32, DI
	ADDQ $32, BX
	SUBQ $4, CX
	JMP  nv12_avx2_loop

nv12_avx2_done:
	VZEROUPPER
	RET

// ----------------------------------------------------------------------------
// func asmJ420RowPairAVX2(dst0, dst1, y0, y1, cb, cr *byte, pairs int)
// Full-range JFIF BT.601 YCbCr 4:2:0 -> RGBA (16 pixels = 8x2 per iteration)
// ----------------------------------------------------------------------------
TEXT ·asmJ420RowPairAVX2(SB), NOSPLIT, $0-56
	MOVQ dst0+0(FP), DI
	MOVQ dst1+8(FP), BX
	MOVQ y0+16(FP), SI
	MOVQ y1+24(FP), R9
	MOVQ cb+32(FP), DX
	MOVQ cr+40(FP), R8
	MOVQ pairs+48(FP), CX

	VMOVDQU yuv128W<>(SB), Y8
	VMOVDQU yuvHigh1D<>(SB), Y9
	VMOVDQU jfifCoefY<>(SB), Y10
	VMOVDQU jfifCoefR<>(SB), Y11
	VMOVDQU jfifCoefG<>(SB), Y12
	VMOVDQU jfifCoefB<>(SB), Y13
	VMOVDQU yuvAlpha255D<>(SB), Y14
	VMOVDQU planar4ToRGBA<>(SB), Y15

j420_avx2_loop:
	CMPQ CX, $4
	JL   j420_avx2_done

	VPBROADCASTD (DX), X1
	VPBROADCASTD (R8), X2
	VPUNPCKLBW   X2, X1, X1
	VPUNPCKLWD   X1, X1, X1
	VPMOVZXBW    X1, Y1
	VPSUBW       Y8, Y1, Y1

	VPMADDWD Y11, Y1, Y3
	VPMADDWD Y12, Y1, Y4
	VPMADDWD Y13, Y1, Y5

	// Top row (8 pixels)
	VPMOVZXBD (SI), Y0
	VPOR      Y9, Y0, Y0
	VPMADDWD  Y10, Y0, Y0
	VPADDD    Y3, Y0, Y6
	VPADDD    Y4, Y0, Y7
	VPADDD    Y5, Y0, Y0
	VPSRAD    $14, Y6, Y6
	VPSRAD    $14, Y7, Y7
	VPSRAD    $14, Y0, Y0
	VPACKSSDW Y7, Y6, Y6
	VPACKSSDW Y14, Y0, Y0
	VPACKUSWB Y0, Y6, Y6
	VPSHUFB   Y15, Y6, Y6
	VMOVDQU   Y6, (DI)

	// Bottom row (8 pixels)
	VPMOVZXBD (R9), Y0
	VPOR      Y9, Y0, Y0
	VPMADDWD  Y10, Y0, Y0
	VPADDD    Y3, Y0, Y6
	VPADDD    Y4, Y0, Y7
	VPADDD    Y5, Y0, Y0
	VPSRAD    $14, Y6, Y6
	VPSRAD    $14, Y7, Y7
	VPSRAD    $14, Y0, Y0
	VPACKSSDW Y7, Y6, Y6
	VPACKSSDW Y14, Y0, Y0
	VPACKUSWB Y0, Y6, Y6
	VPSHUFB   Y15, Y6, Y6
	VMOVDQU   Y6, (BX)

	ADDQ $4, DX
	ADDQ $4, R8
	ADDQ $8, SI
	ADDQ $8, R9
	ADDQ $32, DI
	ADDQ $32, BX
	SUBQ $4, CX
	JMP  j420_avx2_loop

j420_avx2_done:
	VZEROUPPER
	RET
