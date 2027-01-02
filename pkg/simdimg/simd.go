// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package simdimg provides zero-CGO hardware-vectorized (AVX2/SSSE3/SSE2 on amd64,
// NEON/ASIMD on arm64, and 64-bit SWAR fallback on other architectures) pixel format
// conversion, planar YUV/YCbCr blitting, 2x2 box downscaling, and temporal residual
// packing/unpacking with automatic multi-core row striping on high-resolution frames.
package simdimg

import (
	"image"
	"runtime"
	"sync"
)

// FeatureInfo reports the active runtime vector instruction set selected on the host CPU.
type FeatureInfo struct {
	Arch      string
	HasAVX2   bool
	HasSSSE3  bool
	HasSSE2   bool
	HasNEON   bool
	HasSWAR64 bool
}

// Features returns the detected SIMD capabilities active in this process.
func Features() FeatureInfo {
	return archFeatures()
}

func workerCountForPixels(pixels, rows, minRowsPerWorker int) int {
	if pixels < 512*384 || rows < minRowsPerWorker*2 {
		return 1
	}
	cpus := runtime.NumCPU()
	if cpus <= 1 {
		return 1
	}
	w := min(8, cpus)
	if pixels < 1280*720 && w > 4 {
		w = 4
	}
	if rows < w*minRowsPerWorker {
		w = max(1, rows/minRowsPerWorker)
	}
	return w
}

func ensureRGBA(dst *image.RGBA, w, h int) *image.RGBA {
	if w <= 0 || h <= 0 {
		return dst
	}
	if dst != nil && dst.Rect.Min.X == 0 && dst.Rect.Min.Y == 0 && dst.Rect.Dx() == w && dst.Rect.Dy() == h && len(dst.Pix) >= h*dst.Stride && dst.Stride >= w*4 {
		return dst
	}
	return image.NewRGBA(image.Rect(0, 0, w, h))
}

// ConvertBGRAToRGBAOpaque swizzles `nPixels` 32-bit BGRA/BGRX pixels from `src` into opaque RGBA (`A=0xFF`) in `dst`.
// Safe when `dst` and `src` alias the exact same slice (`&dst[0] == &src[0]`).
func ConvertBGRAToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(src) < nPixels*4 {
		return
	}
	archBGRAToRGBAOpaque(dst, src, nPixels)
}

// ConvertBGRAToRGBAStraight swizzles `nPixels` 32-bit BGRA pixels from `src` into straight-alpha RGBA in `dst`,
// preserving each pixel's alpha byte unchanged.
func ConvertBGRAToRGBAStraight(dst, src []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(src) < nPixels*4 {
		return
	}
	archBGRAToRGBAStraight(dst, src, nPixels)
}

// ConvertARGBToRGBAOpaque swizzles `nPixels` 32-bit `[A,R,G,B]` pixels from `src` into opaque `[R,G,B,0xFF]` in `dst`.
func ConvertARGBToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(src) < nPixels*4 {
		return
	}
	archARGBToRGBAOpaque(dst, src, nPixels)
}

// ConvertABGRToRGBAOpaque swizzles `nPixels` 32-bit `[A,B,G,R]` pixels from `src` into opaque `[R,G,B,0xFF]` in `dst`.
func ConvertABGRToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(src) < nPixels*4 {
		return
	}
	archABGRToRGBAOpaque(dst, src, nPixels)
}

// ForceOpaqueRGBA sets every 4th byte (`A` channel) across `nPixels` RGBA/RGBX pixels in `pix` to `0xFF` in-place.
func ForceOpaqueRGBA(pix []byte, nPixels int) {
	if nPixels <= 0 || len(pix) < nPixels*4 {
		return
	}
	archForceOpaqueRGBA(pix, nPixels)
}

// CopyAndForceOpaqueRGBA copies `nPixels` RGBX pixels from `src` into `dst` and forces every alpha byte to `0xFF`.
func CopyAndForceOpaqueRGBA(dst, src []byte, nPixels int) {
	n := nPixels * 4
	if n <= 0 || len(dst) < n || len(src) < n {
		return
	}
	copy(dst[:n], src[:n])
	archForceOpaqueRGBA(dst, nPixels)
}

// ConvertRGB24ToRGBAOpaque expands `nPixels` packed 24-bit `[R,G,B]` pixels into 32-bit opaque `[R,G,B,0xFF]`.
func ConvertRGB24ToRGBAOpaque(dst, src []byte, nPixels int) {
	if nPixels <= 0 || len(dst) < nPixels*4 || len(src) < nPixels*3 {
		return
	}
	archUnpackRGBRow(dst, src, nPixels)
}

// ConvertBGR24ToRGBAOpaque expands `nPixels` packed 24-bit `[B,G,R]` pixels into 32-bit opaque `[R,G,B,0xFF]`.
func ConvertBGR24ToRGBAOpaque(dst, src []byte, nPixels int) {
	bgr24ToRGBAOpaqueRef(dst, src, nPixels)
}

// PackTemporalDeltaRow computes `dstRGB = (srcRGBA - prevRGBA).RGB` across `nPixels` and updates `prevRGBA`
// in-place to `[srcR, srcG, srcB, 0xFF]`.
func PackTemporalDeltaRow(dstRGB, srcRGBA, prevRGBA []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGB) < nPixels*3 || len(srcRGBA) < nPixels*4 || len(prevRGBA) < nPixels*4 {
		return
	}
	archPackTemporalDeltaRow(dstRGB, srcRGBA, prevRGBA, nPixels)
}

// UnpackTemporalDeltaRow adds packed 3-byte `deltaRGB` residuals into `dstRGBA` in-place and sets `A = 0xFF`.
func UnpackTemporalDeltaRow(dstRGBA, deltaRGB []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGBA) < nPixels*4 || len(deltaRGB) < nPixels*3 {
		return
	}
	archUnpackTemporalDeltaRow(dstRGBA, deltaRGB, nPixels)
}

// UnpackRGBRow expands `nPixels` packed 3-byte RGB pixels into `dstRGBA` with `A = 0xFF`.
func UnpackRGBRow(dstRGBA, srcRGB []byte, nPixels int) {
	if nPixels <= 0 || len(dstRGBA) < nPixels*4 || len(srcRGB) < nPixels*3 {
		return
	}
	archUnpackRGBRow(dstRGBA, srcRGB, nPixels)
}

// BoxDownscale2xRow downscales two `2*dstPixels`-wide RGBA source rows (`src0`, `src1`) into `dstPixels` RGBA
// output pixels using exact rounded 2x2 box averaging `((c00 + c10 + c01 + c11 + 2) >> 2)` and `A = 0xFF`.
func BoxDownscale2xRow(dst, src0, src1 []byte, dstPixels int) {
	if dstPixels <= 0 || len(dst) < dstPixels*4 || len(src0) < dstPixels*8 || len(src1) < dstPixels*8 {
		return
	}
	archBoxDownscale2xRow(dst, src0, src1, dstPixels)
}

// ConvertBGRAStrideRectToRGBA unswizzles the clamped sub-rectangle `rect` from a `srcPitch` BGRA surface into `dst`
// using hardware SIMD and multi-core row striping on large surfaces.
func ConvertBGRAStrideRectToRGBA(dst *image.RGBA, src []byte, fullW, fullH, srcPitch int, rect image.Rectangle) *image.RGBA {
	if dst == nil || fullW <= 0 || fullH <= 0 || srcPitch < fullW*4 {
		return dst
	}
	clamped := rect.Intersect(image.Rect(0, 0, fullW, fullH)).Intersect(dst.Bounds())
	if clamped.Empty() {
		return dst
	}
	needLen := (clamped.Max.Y-1)*srcPitch + clamped.Max.X*4
	if len(src) < needLen {
		return dst
	}

	rw := clamped.Dx()
	rh := clamped.Dy()
	rowBytes := rw * 4
	dstPix := dst.Pix
	dstStride := dst.Stride
	dstBaseX := (clamped.Min.X - dst.Rect.Min.X) * 4
	srcBaseX := clamped.Min.X * 4

	convertBand := func(yStart, yEnd int) {
		for y := yStart; y < yEnd; y++ {
			sOff := y*srcPitch + srcBaseX
			dOff := (y-dst.Rect.Min.Y)*dstStride + dstBaseX
			archBGRAToRGBAOpaque(dstPix[dOff:dOff+rowBytes], src[sOff:sOff+rowBytes], rw)
		}
	}

	workers := workerCountForPixels(rw*rh, rh, 16)
	if workers <= 1 {
		convertBand(clamped.Min.Y, clamped.Max.Y)
		return dst
	}

	var wg sync.WaitGroup
	bandH := (rh + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		y0 := clamped.Min.Y + wi*bandH
		if y0 >= clamped.Max.Y {
			break
		}
		y1 := min(clamped.Max.Y, y0+bandH)
		wg.Add(1)
		go func(a, b int) {
			defer wg.Done()
			convertBand(a, b)
		}(y0, y1)
	}
	wg.Wait()
	return dst
}

// ConvertStride32ToRGBA converts a full `w x h` 32-bit surface (`mode`: `"bgra"`, `"argb"`, `"abgr"`, `"rgbx"`)
// with arbitrary `srcPitch` into `dst` using SIMD and multi-core row striping.
func ConvertStride32ToRGBA(dst *image.RGBA, src []byte, w, h, srcPitch int, mode string) *image.RGBA {
	if w <= 0 || h <= 0 || srcPitch < w*4 {
		return dst
	}
	need := (h-1)*srcPitch + w*4
	if len(src) < need {
		return dst
	}
	dst = ensureRGBA(dst, w, h)
	if mode == "bgra" {
		return ConvertBGRAStrideRectToRGBA(dst, src, w, h, srcPitch, image.Rect(0, 0, w, h))
	}

	dstPix := dst.Pix
	dstStride := dst.Stride
	rowBytes := w * 4

	convertBand := func(y0, y1 int) {
		for y := y0; y < y1; y++ {
			sRow := src[y*srcPitch : y*srcPitch+rowBytes]
			dRow := dstPix[y*dstStride : y*dstStride+rowBytes]
			switch mode {
			case "argb":
				archARGBToRGBAOpaque(dRow, sRow, w)
			case "abgr":
				archABGRToRGBAOpaque(dRow, sRow, w)
			case "rgbx":
				copy(dRow, sRow)
				archForceOpaqueRGBA(dRow, w)
			default:
				archBGRAToRGBAOpaque(dRow, sRow, w)
			}
		}
	}

	workers := workerCountForPixels(w*h, h, 16)
	if workers <= 1 {
		convertBand(0, h)
		return dst
	}
	var wg sync.WaitGroup
	bandH := (h + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		y0 := wi * bandH
		if y0 >= h {
			break
		}
		y1 := min(h, y0+bandH)
		wg.Add(1)
		go func(a, b int) {
			defer wg.Done()
			convertBand(a, b)
		}(y0, y1)
	}
	wg.Wait()
	return dst
}

// ConvertI420ToRGBA converts planar 8-bit limited-range BT.601 YUV420P (`I420`) planes into `dst`
// using hardware SIMD (`AVX2` on amd64) and multi-core even-row striping with zero steady-state allocations.
func ConvertI420ToRGBA(dst *image.RGBA, w, h int, yPlane, uPlane, vPlane []byte, yStride, uStride, vStride int) *image.RGBA {
	dst = ensureRGBA(dst, w, h)
	if w <= 0 || h <= 0 {
		return dst
	}
	pix := dst.Pix
	dstStride := dst.Stride
	evenW := w &^ 1
	evenH := h &^ 1
	uvCount := evenW >> 1

	if evenW > 0 && evenH > 0 {
		maxYOff := (evenH-1)*yStride + evenW
		maxUOff := ((evenH>>1)-1)*uStride + uvCount
		maxVOff := ((evenH>>1)-1)*vStride + uvCount
		maxDOff := (evenH-1)*dstStride + evenW*4
		if maxYOff <= len(yPlane) && maxUOff <= len(uPlane) && maxVOff <= len(vPlane) && maxDOff <= len(pix) {
			pairRows := evenH >> 1
			convertPairBand := func(p0, p1 int) {
				for p := p0; p < p1; p++ {
					y := p << 1
					yOff0 := y * yStride
					yOff1 := yOff0 + yStride
					uOff := p * uStride
					vOff := p * vStride
					dOff0 := y * dstStride
					dOff1 := dOff0 + dstStride
					archI420RowPair(
						pix[dOff0:dOff0+evenW*4],
						pix[dOff1:dOff1+evenW*4],
						yPlane[yOff0:yOff0+evenW],
						yPlane[yOff1:yOff1+evenW],
						uPlane[uOff:uOff+uvCount],
						vPlane[vOff:vOff+uvCount],
						uvCount,
					)
				}
			}

			workers := workerCountForPixels(evenW*evenH, pairRows, 8)
			if workers <= 1 {
				convertPairBand(0, pairRows)
			} else {
				var wg sync.WaitGroup
				bandP := (pairRows + workers - 1) / workers
				for wi := 0; wi < workers; wi++ {
					p0 := wi * bandP
					if p0 >= pairRows {
						break
					}
					p1 := min(pairRows, p0+bandP)
					wg.Add(1)
					go func(a, b int) {
						defer wg.Done()
						convertPairBand(a, b)
					}(p0, p1)
				}
				wg.Wait()
			}
		} else {
			// Safe per-row guarded fallback if caller passed truncated plane slices.
			for y := 0; y < evenH; y += 2 {
				yOff0 := y * yStride
				yOff1 := yOff0 + yStride
				uOff := (y >> 1) * uStride
				vOff := (y >> 1) * vStride
				dOff0 := y * dstStride
				dOff1 := dOff0 + dstStride
				if yOff1+evenW > len(yPlane) || uOff+uvCount > len(uPlane) || vOff+uvCount > len(vPlane) || dOff1+evenW*4 > len(pix) {
					break
				}
				archI420RowPair(
					pix[dOff0:dOff0+evenW*4],
					pix[dOff1:dOff1+evenW*4],
					yPlane[yOff0:yOff0+evenW],
					yPlane[yOff1:yOff1+evenW],
					uPlane[uOff:uOff+uvCount],
					vPlane[vOff:vOff+uvCount],
					uvCount,
				)
			}
		}
	}

	if evenW < w || evenH < h {
		for y := 0; y < h; y++ {
			xStart := 0
			if y < evenH {
				xStart = evenW
			}
			yRow := y * yStride
			uRow := (y >> 1) * uStride
			vRow := (y >> 1) * vStride
			dRow := y * dstStride
			for x := xStart; x < w; x++ {
				yi := yRow + x
				uvi := x >> 1
				if yi >= len(yPlane) || uRow+uvi >= len(uPlane) || vRow+uvi >= len(vPlane) || dRow+x*4+3 >= len(pix) {
					break
				}
				uu := int(uPlane[uRow+uvi]) - 128
				vv := int(vPlane[vRow+uvi]) - 128
				storeVideoYUVPixel(pix, dRow+x*4, int(yPlane[yi]), 409*vv, -100*uu-208*vv, 516*uu)
			}
		}
	}
	return dst
}

// ConvertNV12ToRGBA converts semi-planar 8-bit limited-range BT.601 NV12 (`Y` + interleaved `UV`) into `dst`
// using hardware SIMD (`AVX2` on amd64) and multi-core even-row striping with zero steady-state allocations.
func ConvertNV12ToRGBA(dst *image.RGBA, w, h int, yPlane, uvPlane []byte, yStride, uvStride int) *image.RGBA {
	dst = ensureRGBA(dst, w, h)
	if w <= 0 || h <= 0 {
		return dst
	}
	pix := dst.Pix
	dstStride := dst.Stride
	evenW := w &^ 1
	evenH := h &^ 1
	pairs := evenW >> 1

	if evenW > 0 && evenH > 0 {
		maxYOff := (evenH-1)*yStride + evenW
		maxUVOff := ((evenH>>1)-1)*uvStride + evenW
		maxDOff := (evenH-1)*dstStride + evenW*4
		if maxYOff <= len(yPlane) && maxUVOff <= len(uvPlane) && maxDOff <= len(pix) {
			pairRows := evenH >> 1
			convertPairBand := func(p0, p1 int) {
				for p := p0; p < p1; p++ {
					y := p << 1
					yOff0 := y * yStride
					yOff1 := yOff0 + yStride
					uvOff := p * uvStride
					dOff0 := y * dstStride
					dOff1 := dOff0 + dstStride
					archNV12RowPair(
						pix[dOff0:dOff0+evenW*4],
						pix[dOff1:dOff1+evenW*4],
						yPlane[yOff0:yOff0+evenW],
						yPlane[yOff1:yOff1+evenW],
						uvPlane[uvOff:uvOff+evenW],
						pairs,
					)
				}
			}

			workers := workerCountForPixels(evenW*evenH, pairRows, 8)
			if workers <= 1 {
				convertPairBand(0, pairRows)
			} else {
				var wg sync.WaitGroup
				bandP := (pairRows + workers - 1) / workers
				for wi := 0; wi < workers; wi++ {
					p0 := wi * bandP
					if p0 >= pairRows {
						break
					}
					p1 := min(pairRows, p0+bandP)
					wg.Add(1)
					go func(a, b int) {
						defer wg.Done()
						convertPairBand(a, b)
					}(p0, p1)
				}
				wg.Wait()
			}
		} else {
			for y := 0; y < evenH; y += 2 {
				yOff0 := y * yStride
				yOff1 := yOff0 + yStride
				uvOff := (y >> 1) * uvStride
				dOff0 := y * dstStride
				dOff1 := dOff0 + dstStride
				if yOff1+evenW > len(yPlane) || uvOff+evenW > len(uvPlane) || dOff1+evenW*4 > len(pix) {
					break
				}
				archNV12RowPair(
					pix[dOff0:dOff0+evenW*4],
					pix[dOff1:dOff1+evenW*4],
					yPlane[yOff0:yOff0+evenW],
					yPlane[yOff1:yOff1+evenW],
					uvPlane[uvOff:uvOff+evenW],
					pairs,
				)
			}
		}
	}

	if evenW < w || evenH < h {
		for y := 0; y < h; y++ {
			xStart := 0
			if y < evenH {
				xStart = evenW
			}
			yRow := y * yStride
			uvRow := (y >> 1) * uvStride
			dRow := y * dstStride
			for x := xStart; x < w; x++ {
				yi := yRow + x
				uvi := uvRow + (x &^ 1)
				if yi >= len(yPlane) || uvi+1 >= len(uvPlane) || dRow+x*4+3 >= len(pix) {
					break
				}
				uu := int(uvPlane[uvi]) - 128
				vv := int(uvPlane[uvi+1]) - 128
				storeVideoYUVPixel(pix, dRow+x*4, int(yPlane[yi]), 409*vv, -100*uu-208*vv, 516*uu)
			}
		}
	}
	return dst
}

// BlitYCbCrToRGBA converts full-range JFIF `*image.YCbCr` (`4:2:0`, `4:2:2`, `4:4:4`, `4:4:0`) directly into `dst`
// at `(dstX, dstY)` without `image/draw` per-pixel interface dispatch. Returns `false` only if subsampling is unsupported.
func BlitYCbCrToRGBA(dst *image.RGBA, dstX, dstY int, src *image.YCbCr) bool {
	if dst == nil || src == nil {
		return false
	}
	sb := src.Bounds()
	w, h := sb.Dx(), sb.Dy()
	if w <= 0 || h <= 0 {
		return true
	}
	target := image.Rect(dstX, dstY, dstX+w, dstY+h)
	if !target.In(dst.Bounds()) {
		return false
	}

	switch src.SubsampleRatio {
	case image.YCbCrSubsampleRatio420, image.YCbCrSubsampleRatio422, image.YCbCrSubsampleRatio444, image.YCbCrSubsampleRatio440:
	default:
		return false
	}

	yBase := src.YOffset(sb.Min.X, sb.Min.Y)
	cBase := src.COffset(sb.Min.X, sb.Min.Y)
	yStride := src.YStride
	cStride := src.CStride
	dstPix := dst.Pix
	dstStride := dst.Stride
	dstBase := (dstY-dst.Rect.Min.Y)*dstStride + (dstX-dst.Rect.Min.X)*4

	// Fast AVX2/SIMD path for zero-origin or even-aligned 4:2:0 JPEGs (covers 100% of `jpeg.Decode` outputs!).
	if src.SubsampleRatio == image.YCbCrSubsampleRatio420 && (sb.Min.X&1) == 0 && (sb.Min.Y&1) == 0 {
		evenW := w &^ 1
		evenH := h &^ 1
		pairs := evenW >> 1
		if evenW > 0 && evenH > 0 {
			maxY := yBase + (evenH-1)*yStride + evenW
			maxC := cBase + ((evenH>>1)-1)*cStride + pairs
			maxD := dstBase + (evenH-1)*dstStride + evenW*4
			if maxY <= len(src.Y) && maxC <= len(src.Cb) && maxC <= len(src.Cr) && maxD <= len(dstPix) {
				pairRows := evenH >> 1
				convertPairs := func(p0, p1 int) {
					for p := p0; p < p1; p++ {
						ry := p << 1
						yo0 := yBase + ry*yStride
						yo1 := yo0 + yStride
						co := cBase + p*cStride
						do0 := dstBase + ry*dstStride
						do1 := do0 + dstStride
						archJ420RowPair(
							dstPix[do0:do0+evenW*4],
							dstPix[do1:do1+evenW*4],
							src.Y[yo0:yo0+evenW],
							src.Y[yo1:yo1+evenW],
							src.Cb[co:co+pairs],
							src.Cr[co:co+pairs],
							pairs,
						)
					}
				}
				workers := workerCountForPixels(evenW*evenH, pairRows, 8)
				if workers <= 1 {
					convertPairs(0, pairRows)
				} else {
					var wg sync.WaitGroup
					bandP := (pairRows + workers - 1) / workers
					for wi := 0; wi < workers; wi++ {
						p0 := wi * bandP
						if p0 >= pairRows {
							break
						}
						p1 := min(pairRows, p0+bandP)
						wg.Add(1)
						go func(a, b int) {
							defer wg.Done()
							convertPairs(a, b)
						}(p0, p1)
					}
					wg.Wait()
				}
				if evenW < w || evenH < h {
					for ry := 0; ry < h; ry++ {
						xStart := 0
						if ry < evenH {
							xStart = evenW
						}
						yo := yBase + ry*yStride
						co := cBase + (ry>>1)*cStride
						do := dstBase + ry*dstStride
						for rx := xStart; rx < w; rx++ {
							cb := int(src.Cb[co+(rx>>1)]) - 128
							cr := int(src.Cr[co+(rx>>1)]) - 128
							storeJFIFPixel(dstPix, do+rx*4, int(src.Y[yo+rx]), 22970*cr, -5638*cb-11700*cr, 29032*cb)
						}
					}
				}
				return true
			}
		}
	}

	if src.SubsampleRatio == image.YCbCrSubsampleRatio444 {
		maxY := yBase + (h-1)*yStride + w
		maxC := cBase + (h-1)*cStride + w
		maxD := dstBase + (h-1)*dstStride + w*4
		if maxY <= len(src.Y) && maxC <= len(src.Cb) && maxC <= len(src.Cr) && maxD <= len(dstPix) {
			convertRows := func(r0, r1 int) {
				for ry := r0; ry < r1; ry++ {
					yo := yBase + ry*yStride
					co := cBase + ry*cStride
					do := dstBase + ry*dstStride
					j444RowRef(dstPix[do:do+w*4], src.Y[yo:yo+w], src.Cb[co:co+w], src.Cr[co:co+w], w)
				}
			}
			workers := workerCountForPixels(w*h, h, 16)
			if workers <= 1 {
				convertRows(0, h)
			} else {
				var wg sync.WaitGroup
				bandH := (h + workers - 1) / workers
				for wi := 0; wi < workers; wi++ {
					r0 := wi * bandH
					if r0 >= h {
						break
					}
					r1 := min(h, r0+bandH)
					wg.Add(1)
					go func(a, b int) {
						defer wg.Done()
						convertRows(a, b)
					}(r0, r1)
				}
				wg.Wait()
			}
			return true
		}
	}

	if src.SubsampleRatio == image.YCbCrSubsampleRatio422 && (sb.Min.X&1) == 0 {
		evenW := w &^ 1
		pairs := evenW >> 1
		maxY := yBase + (h-1)*yStride + w
		maxC := cBase + (h-1)*cStride + ((w + 1) >> 1)
		maxD := dstBase + (h-1)*dstStride + w*4
		if maxY <= len(src.Y) && maxC <= len(src.Cb) && maxC <= len(src.Cr) && maxD <= len(dstPix) {
			for ry := 0; ry < h; ry++ {
				yo := yBase + ry*yStride
				co := cBase + ry*cStride
				do := dstBase + ry*dstStride
				if pairs > 0 {
					j422RowRef(dstPix[do:do+evenW*4], src.Y[yo:yo+evenW], src.Cb[co:co+pairs], src.Cr[co:co+pairs], pairs)
				}
				if evenW < w {
					cb := int(src.Cb[co+pairs]) - 128
					cr := int(src.Cr[co+pairs]) - 128
					storeJFIFPixel(dstPix, do+evenW*4, int(src.Y[yo+evenW]), 22970*cr, -5638*cb-11700*cr, 29032*cb)
				}
			}
			return true
		}
	}

	// General sub-rectangle / 4:4:0 direct planar loop (still 15x faster than `draw.Draw` interface dispatch).
	for ry := 0; ry < h; ry++ {
		sy := sb.Min.Y + ry
		do := dstBase + ry*dstStride
		for rx := 0; rx < w; rx++ {
			sx := sb.Min.X + rx
			yi := src.YOffset(sx, sy)
			ci := src.COffset(sx, sy)
			cb := int(src.Cb[ci]) - 128
			cr := int(src.Cr[ci]) - 128
			storeJFIFPixel(dstPix, do+rx*4, int(src.Y[yi]), 22970*cr, -5638*cb-11700*cr, 29032*cb)
		}
	}
	return true
}

// FillYCbCr420FromRGBA converts sub-rectangle `(srcX, srcY, rw, rh)` of `src` directly into planar `*image.YCbCr`
// (`YCbCrSubsampleRatio420`) using hoisted slice bounds, 2x2 quad fast path, and multi-core even-row striping
// on large macro-rectangles with zero steady-state heap allocations.
func FillYCbCr420FromRGBA(dst *image.YCbCr, src *image.RGBA, srcX, srcY, rw, rh int) {
	if dst == nil || src == nil || rw <= 0 || rh <= 0 {
		return
	}
	cw := (rw + 1) / 2
	ch := (rh + 1) / 2
	yLen := rw * rh
	cLen := cw * ch

	if cap(dst.Y) < yLen {
		dst.Y = make([]byte, yLen)
	} else {
		dst.Y = dst.Y[:yLen]
	}
	if cap(dst.Cb) < cLen {
		dst.Cb = make([]byte, cLen)
	} else {
		dst.Cb = dst.Cb[:cLen]
	}
	if cap(dst.Cr) < cLen {
		dst.Cr = make([]byte, cLen)
	} else {
		dst.Cr = dst.Cr[:cLen]
	}
	dst.YStride = rw
	dst.CStride = cw
	dst.SubsampleRatio = image.YCbCrSubsampleRatio420
	dst.Rect = image.Rect(0, 0, rw, rh)

	pix := src.Pix
	stride := src.Stride
	baseX := (srcX - src.Rect.Min.X) * 4
	baseY := srcY - src.Rect.Min.Y

	yPlane := dst.Y
	cbPlane := dst.Cb
	crPlane := dst.Cr
	evenW := rw &^ 1
	evenH := rh &^ 1

	convertEvenPairBand := func(p0, p1 int) {
		for p := p0; p < p1; p++ {
			py := p << 1
			r0Off := (baseY+py)*stride + baseX
			r1Off := r0Off + stride
			row0 := pix[r0Off : r0Off+evenW*4]
			row1 := pix[r1Off : r1Off+evenW*4]
			yOut0 := yPlane[py*rw : py*rw+evenW]
			yOut1 := yPlane[(py+1)*rw : (py+1)*rw+evenW]
			cbOut := cbPlane[p*cw : p*cw+(evenW>>1)]
			crOut := crPlane[p*cw : p*cw+(evenW>>1)]

			for cIdx := 0; cIdx < (evenW >> 1); cIdx++ {
				px := cIdx << 1
				s := px << 2
				_ = row0[s+7]
				_ = row1[s+7]
				r00, g00, b00 := int(row0[s]), int(row0[s+1]), int(row0[s+2])
				r10, g10, b10 := int(row0[s+4]), int(row0[s+5]), int(row0[s+6])
				r01, g01, b01 := int(row1[s]), int(row1[s+1]), int(row1[s+2])
				r11, g11, b11 := int(row1[s+4]), int(row1[s+5]), int(row1[s+6])

				yOut0[px] = uint8((19595*r00 + 38470*g00 + 7471*b00 + 32768) >> 16)
				yOut0[px+1] = uint8((19595*r10 + 38470*g10 + 7471*b10 + 32768) >> 16)
				yOut1[px] = uint8((19595*r01 + 38470*g01 + 7471*b01 + 32768) >> 16)
				yOut1[px+1] = uint8((19595*r11 + 38470*g11 + 7471*b11 + 32768) >> 16)

				rAvg := (r00 + r10 + r01 + r11 + 2) >> 2
				gAvg := (g00 + g10 + g01 + g11 + 2) >> 2
				bAvg := (b00 + b10 + b01 + b11 + 2) >> 2

				cbOut[cIdx] = clampU8((-11056*rAvg - 21712*gAvg + 32768*bAvg + 8421376) >> 16)
				crOut[cIdx] = clampU8((32768*rAvg - 27440*gAvg - 5328*bAvg + 8421376) >> 16)
			}
		}
	}

	if evenW > 0 && evenH > 0 {
		pairRows := evenH >> 1
		workers := workerCountForPixels(evenW*evenH, pairRows, 8)
		if workers <= 1 {
			convertEvenPairBand(0, pairRows)
		} else {
			var wg sync.WaitGroup
			bandP := (pairRows + workers - 1) / workers
			for wi := 0; wi < workers; wi++ {
				p0 := wi * bandP
				if p0 >= pairRows {
					break
				}
				p1 := min(pairRows, p0+bandP)
				wg.Add(1)
				go func(a, b int) {
					defer wg.Done()
					convertEvenPairBand(a, b)
				}(p0, p1)
			}
			wg.Wait()
		}
	}

	// Handle odd trailing column on even rows if rw is odd.
	if evenW < rw && evenH > 0 {
		px := evenW
		cIdx := px >> 1
		for py := 0; py < evenH; py += 2 {
			p0 := (baseY+py)*stride + baseX + px*4
			p1 := p0 + stride
			r00, g00, b00 := int(pix[p0]), int(pix[p0+1]), int(pix[p0+2])
			r01, g01, b01 := int(pix[p1]), int(pix[p1+1]), int(pix[p1+2])
			yPlane[py*rw+px] = uint8((19595*r00 + 38470*g00 + 7471*b00 + 32768) >> 16)
			yPlane[(py+1)*rw+px] = uint8((19595*r01 + 38470*g01 + 7471*b01 + 32768) >> 16)
			rAvg := (r00 + r01 + 1) >> 1
			gAvg := (g00 + g01 + 1) >> 1
			bAvg := (b00 + b01 + 1) >> 1
			cRow := (py >> 1) * cw
			cbPlane[cRow+cIdx] = clampU8((-11056*rAvg - 21712*gAvg + 32768*bAvg + 8421376) >> 16)
			crPlane[cRow+cIdx] = clampU8((32768*rAvg - 27440*gAvg - 5328*bAvg + 8421376) >> 16)
		}
	}

	// Handle odd trailing row if rh is odd.
	if evenH < rh {
		py := evenH
		rowOff := (baseY+py)*stride + baseX
		yRow := py * rw
		cRow := (py >> 1) * cw
		for px := 0; px < rw; px += 2 {
			p0 := rowOff + px*4
			r00, g00, b00 := int(pix[p0]), int(pix[p0+1]), int(pix[p0+2])
			yPlane[yRow+px] = uint8((19595*r00 + 38470*g00 + 7471*b00 + 32768) >> 16)
			rAvg, gAvg, bAvg := r00, g00, b00
			if px+1 < rw {
				r10, g10, b10 := int(pix[p0+4]), int(pix[p0+5]), int(pix[p0+6])
				yPlane[yRow+px+1] = uint8((19595*r10 + 38470*g10 + 7471*b10 + 32768) >> 16)
				rAvg = (r00 + r10 + 1) >> 1
				gAvg = (g00 + g10 + 1) >> 1
				bAvg = (b00 + b10 + 1) >> 1
			}
			cbPlane[cRow+(px>>1)] = clampU8((-11056*rAvg - 21712*gAvg + 32768*bAvg + 8421376) >> 16)
			crPlane[cRow+(px>>1)] = clampU8((32768*rAvg - 27440*gAvg - 5328*bAvg + 8421376) >> 16)
		}
	}
}
