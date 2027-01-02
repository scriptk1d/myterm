// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file h264_yuv.go
 * @brief Headless YUV 4:2:0 (`NV12` / `I420`) triple-buffer primitives, multi-core SIMD/integer
 *        `RGBA <-> NV12/I420` converters, Annex-B H.264 NAL/SPS utilities, and cross-platform
 *        zero-CGO H.264 hardware/native encoder & decoder interfaces for MRDP v2 real-time media.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"encoding/binary"
	"image"
	"runtime"
	"sync"
)

// YUVFormat identifies the planar memory layout of a 4:2:0 video frame.
type YUVFormat uint8

const (
	// YUVFormatNV12 stores plane 0 as full-resolution Y and plane 1 as interleaved CbCr pairs.
	YUVFormatNV12 YUVFormat = 0
	// YUVFormatI420 stores plane 0 as Y, plane 1 as Cb (U), and plane 2 as Cr (V).
	YUVFormatI420 YUVFormat = 1
)

// YUVMatrix identifies the YCbCr-to-RGB colorimetry matrix.
type YUVMatrix uint8

const (
	YUVMatrixBT601  YUVMatrix = 0
	YUVMatrixBT709  YUVMatrix = 1
	YUVMatrixBT2020 YUVMatrix = 2
)

// YUVFrame holds a zero-CGO decoded YCbCr 4:2:0 video frame ready for direct GPU upload
// via `Bitmap.UpdateYUV` (`1.5` bytes/pixel vs `4.0` bytes/pixel RGBA, saving 62.5% PCIe/VRAM bandwidth).
type YUVFrame struct {
	Format    YUVFormat
	Width     int
	Height    int
	Planes    [3][]byte
	Strides   [3]int
	Matrix    YUVMatrix
	FullRange bool
	backing   []byte
}

// EnsureNV12Frame allocates or resizes `dst` in-place (`0 B/op` in steady state) to hold a `w x h` NV12 frame.
func EnsureNV12Frame(dst *YUVFrame, w, h int, matrix YUVMatrix, fullRange bool) *YUVFrame {
	if w <= 0 || h <= 0 {
		return nil
	}
	if dst == nil {
		dst = &YUVFrame{}
	}
	cw := (w + 1) / 2
	ch := (h + 1) / 2
	yStride := w
	uvStride := 2 * cw // always even, as required by GPU NV12 samplers
	yBytes := yStride * h
	uvBytes := uvStride * ch
	total := yBytes + uvBytes
	if cap(dst.backing) < total {
		dst.backing = make([]byte, total)
	} else {
		dst.backing = dst.backing[:total]
	}
	dst.Format = YUVFormatNV12
	dst.Width = w
	dst.Height = h
	dst.Planes[0] = dst.backing[:yBytes]
	dst.Planes[1] = dst.backing[yBytes:total]
	dst.Planes[2] = nil
	dst.Strides[0] = yStride
	dst.Strides[1] = uvStride
	dst.Strides[2] = 0
	dst.Matrix = matrix
	dst.FullRange = fullRange
	return dst
}

// CopyNV12PlanesInto copies external decoder NV12 planes (`ySrc`, `uvSrc`) into `dst`'s persistent ring buffer.
func CopyNV12PlanesInto(dst *YUVFrame, w, h int, ySrc, uvSrc []byte, yStride, uvStride int, matrix YUVMatrix, fullRange bool) *YUVFrame {
	cw := (w + 1) / 2
	ch := (h + 1) / 2
	if w <= 0 || h <= 0 || yStride < w || uvStride < 2*cw {
		return nil
	}
	if len(ySrc) < yStride*(h-1)+w || len(uvSrc) < uvStride*(ch-1)+2*cw {
		return nil
	}
	out := EnsureNV12Frame(dst, w, h, matrix, fullRange)
	if out == nil {
		return nil
	}
	if yStride == w {
		copy(out.Planes[0], ySrc[:w*h])
	} else {
		for y := 0; y < h; y++ {
			copy(out.Planes[0][y*w:(y+1)*w], ySrc[y*yStride:y*yStride+w])
		}
	}
	dstUVStride := 2 * cw
	if uvStride == dstUVStride {
		copy(out.Planes[1], uvSrc[:dstUVStride*ch])
	} else {
		for y := 0; y < ch; y++ {
			copy(out.Planes[1][y*dstUVStride:(y+1)*dstUVStride], uvSrc[y*uvStride:y*uvStride+dstUVStride])
		}
	}
	return out
}

// CopyI420PlanesIntoNV12 copies external decoder I420 planes (`ySrc`, `uSrc`, `vSrc`) into `dst` as packed NV12
// on the background decode worker so the main UI thread passes NV12 directly to GPU textures with zero copy.
func CopyI420PlanesIntoNV12(dst *YUVFrame, w, h int, ySrc, uSrc, vSrc []byte, yStride, uStride, vStride int, matrix YUVMatrix, fullRange bool) *YUVFrame {
	cw := (w + 1) / 2
	ch := (h + 1) / 2
	if w <= 0 || h <= 0 || yStride < w || uStride < cw || vStride < cw {
		return nil
	}
	if len(ySrc) < yStride*(h-1)+w || len(uSrc) < uStride*(ch-1)+cw || len(vSrc) < vStride*(ch-1)+cw {
		return nil
	}
	out := EnsureNV12Frame(dst, w, h, matrix, fullRange)
	if out == nil {
		return nil
	}
	if yStride == w {
		copy(out.Planes[0], ySrc[:w*h])
	} else {
		for y := 0; y < h; y++ {
			copy(out.Planes[0][y*w:(y+1)*w], ySrc[y*yStride:y*yStride+w])
		}
	}
	dstUV := out.Planes[1]
	dstUVStride := 2 * cw
	for y := 0; y < ch; y++ {
		uRow := uSrc[y*uStride : y*uStride+cw]
		vRow := vSrc[y*vStride : y*vStride+cw]
		uvRow := dstUV[y*dstUVStride : (y+1)*dstUVStride]
		x := 0
		for ; x+4 <= cw; x += 4 {
			word := uint64(uRow[x]) |
				uint64(vRow[x])<<8 |
				uint64(uRow[x+1])<<16 |
				uint64(vRow[x+1])<<24 |
				uint64(uRow[x+2])<<32 |
				uint64(vRow[x+2])<<40 |
				uint64(uRow[x+3])<<48 |
				uint64(vRow[x+3])<<56
			binary.LittleEndian.PutUint64(uvRow[2*x:], word)
		}
		for ; x < cw; x++ {
			uvRow[2*x] = uRow[x]
			uvRow[2*x+1] = vRow[x]
		}
	}
	return out
}

// ConvertRGBAToI420Parallel converts an even-dimension `*image.RGBA` into BT.709 limited-range I420 planes
// across multiple CPU cores with zero heap allocations on steady-state frames.
func ConvertRGBAToI420Parallel(rgba *image.RGBA, yDst, uDst, vDst []byte, yStride, uvStride int) {
	if rgba == nil {
		return
	}
	b := rgba.Bounds()
	w, h := b.Dx()&^1, b.Dy()&^1
	if w <= 0 || h <= 0 {
		return
	}
	pix := rgba.Pix
	sStride := rgba.Stride
	baseOff := (b.Min.Y-rgba.Rect.Min.Y)*sStride + (b.Min.X-rgba.Rect.Min.X)*4

	convertBand := func(yStart, yEnd int) {
		for y := yStart; y < yEnd; y += 2 {
			r0 := pix[baseOff+y*sStride:]
			r1 := pix[baseOff+(y+1)*sStride:]
			yRow0 := yDst[y*yStride:]
			yRow1 := yDst[(y+1)*yStride:]
			cy := y >> 1
			uRow := uDst[cy*uvStride:]
			vRow := vDst[cy*uvStride:]
			for x := 0; x < w; x += 2 {
				i0 := x * 4
				r00, g00, b00 := int(r0[i0]), int(r0[i0+1]), int(r0[i0+2])
				r01, g01, b01 := int(r0[i0+4]), int(r0[i0+5]), int(r0[i0+6])
				r10, g10, b10 := int(r1[i0]), int(r1[i0+1]), int(r1[i0+2])
				r11, g11, b11 := int(r1[i0+4]), int(r1[i0+5]), int(r1[i0+6])

				// BT.709 limited-range (Y in 16..235, Cb/Cr in 16..240)
				yRow0[x] = byte(((47*r00 + 157*g00 + 16*b00 + 128) >> 8) + 16)
				yRow0[x+1] = byte(((47*r01 + 157*g01 + 16*b01 + 128) >> 8) + 16)
				yRow1[x] = byte(((47*r10 + 157*g10 + 16*b10 + 128) >> 8) + 16)
				yRow1[x+1] = byte(((47*r11 + 157*g11 + 16*b11 + 128) >> 8) + 16)

				rAvg := (r00 + r01 + r10 + r11 + 2) >> 2
				gAvg := (g00 + g01 + g10 + g11 + 2) >> 2
				bAvg := (b00 + b01 + b10 + b11 + 2) >> 2
				cx := x >> 1
				uRow[cx] = byte(((-26*rAvg - 87*gAvg + 112*bAvg + 128) >> 8) + 128)
				vRow[cx] = byte(((112*rAvg - 102*gAvg - 10*bAvg + 128) >> 8) + 128)
			}
		}
	}

	halfRows := h >> 1
	workers := 1
	if w*h >= 640*360 && halfRows >= 8 {
		workers = min(8, max(1, runtime.NumCPU()))
		if halfRows < workers*2 {
			workers = max(1, halfRows/2)
		}
	}
	if workers <= 1 {
		convertBand(0, h)
		return
	}
	var wg sync.WaitGroup
	bandPairs := (halfRows + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		p0 := wi * bandPairs
		if p0 >= halfRows {
			break
		}
		p1 := min(halfRows, p0+bandPairs)
		wg.Add(1)
		go func(ys, ye int) {
			defer wg.Done()
			convertBand(ys, ye)
		}(p0*2, p1*2)
	}
	wg.Wait()
}

// ConvertRGBAToNV12Parallel converts an even-dimension `*image.RGBA` into BT.709 limited-range NV12 planes
// (`yDst` + interleaved `uvDst`) across multiple CPU cores.
func ConvertRGBAToNV12Parallel(rgba *image.RGBA, yDst, uvDst []byte, yStride, uvStride int) {
	if rgba == nil {
		return
	}
	b := rgba.Bounds()
	w, h := b.Dx()&^1, b.Dy()&^1
	if w <= 0 || h <= 0 {
		return
	}
	pix := rgba.Pix
	sStride := rgba.Stride
	baseOff := (b.Min.Y-rgba.Rect.Min.Y)*sStride + (b.Min.X-rgba.Rect.Min.X)*4

	convertBand := func(yStart, yEnd int) {
		for y := yStart; y < yEnd; y += 2 {
			r0 := pix[baseOff+y*sStride:]
			r1 := pix[baseOff+(y+1)*sStride:]
			yRow0 := yDst[y*yStride:]
			yRow1 := yDst[(y+1)*yStride:]
			uvRow := uvDst[(y>>1)*uvStride:]
			for x := 0; x < w; x += 2 {
				i0 := x * 4
				r00, g00, b00 := int(r0[i0]), int(r0[i0+1]), int(r0[i0+2])
				r01, g01, b01 := int(r0[i0+4]), int(r0[i0+5]), int(r0[i0+6])
				r10, g10, b10 := int(r1[i0]), int(r1[i0+1]), int(r1[i0+2])
				r11, g11, b11 := int(r1[i0+4]), int(r1[i0+5]), int(r1[i0+6])

				yRow0[x] = byte(((47*r00 + 157*g00 + 16*b00 + 128) >> 8) + 16)
				yRow0[x+1] = byte(((47*r01 + 157*g01 + 16*b01 + 128) >> 8) + 16)
				yRow1[x] = byte(((47*r10 + 157*g10 + 16*b10 + 128) >> 8) + 16)
				yRow1[x+1] = byte(((47*r11 + 157*g11 + 16*b11 + 128) >> 8) + 16)

				rAvg := (r00 + r01 + r10 + r11 + 2) >> 2
				gAvg := (g00 + g01 + g10 + g11 + 2) >> 2
				bAvg := (b00 + b01 + b10 + b11 + 2) >> 2
				uvRow[x] = byte(((-26*rAvg - 87*gAvg + 112*bAvg + 128) >> 8) + 128)
				uvRow[x+1] = byte(((112*rAvg - 102*gAvg - 10*bAvg + 128) >> 8) + 128)
			}
		}
	}

	halfRows := h >> 1
	workers := 1
	if w*h >= 640*360 && halfRows >= 8 {
		workers = min(8, max(1, runtime.NumCPU()))
		if halfRows < workers*2 {
			workers = max(1, halfRows/2)
		}
	}
	if workers <= 1 {
		convertBand(0, h)
		return
	}
	var wg sync.WaitGroup
	bandPairs := (halfRows + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		p0 := wi * bandPairs
		if p0 >= halfRows {
			break
		}
		p1 := min(halfRows, p0+bandPairs)
		wg.Add(1)
		go func(ys, ye int) {
			defer wg.Done()
			convertBand(ys, ye)
		}(p0*2, p1*2)
	}
	wg.Wait()
}

func clampU8Int(v int) byte {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return byte(v)
}

// ConvertNV12ToRGBAInto lazily materializes an `*image.RGBA` from a `YUVFrame` ONLY when an external caller
// invokes `SnapshotRGBA()` (e.g. PNG screenshot capture or legacy headless tests). Live GPU rendering bypasses
// this completely via `SnapshotYUV() -> Bitmap.UpdateYUV`.
func ConvertNV12ToRGBAInto(dst *image.RGBA, yuv *YUVFrame) *image.RGBA {
	if yuv == nil || yuv.Width <= 0 || yuv.Height <= 0 || len(yuv.Planes[0]) == 0 || len(yuv.Planes[1]) == 0 {
		return nil
	}
	w, h := yuv.Width, yuv.Height
	if dst == nil || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h {
		dst = image.NewRGBA(image.Rect(0, 0, w, h))
	}
	yPlane := yuv.Planes[0]
	uvPlane := yuv.Planes[1]
	yStride := yuv.Strides[0]
	uvStride := yuv.Strides[1]
	dPix := dst.Pix
	dStride := dst.Stride

	for y := 0; y < h; y++ {
		yRow := yPlane[y*yStride:]
		uvRow := uvPlane[(y>>1)*uvStride:]
		dRow := dPix[y*dStride:]
		for x := 0; x < w; x++ {
			yv := int(yRow[x])
			cx := (x >> 1) * 2
			u := int(uvRow[cx]) - 128
			v := int(uvRow[cx+1]) - 128
			var r, g, b int
			if yuv.FullRange {
				r = yv + ((403 * v) >> 8)
				g = yv - ((48*u + 120*v) >> 8)
				b = yv + ((475 * u) >> 8)
			} else {
				c := yv - 16
				if c < 0 {
					c = 0
				}
				if yuv.Matrix == YUVMatrixBT601 {
					r = (298*c + 409*v + 128) >> 8
					g = (298*c - 100*u - 208*v + 128) >> 8
					b = (298*c + 516*u + 128) >> 8
				} else {
					// BT.709 limited-range
					r = (298*c + 459*v + 128) >> 8
					g = (298*c - 55*u - 136*v + 128) >> 8
					b = (298*c + 541*u + 128) >> 8
				}
			}
			di := x * 4
			dRow[di] = clampU8Int(r)
			dRow[di+1] = clampU8Int(g)
			dRow[di+2] = clampU8Int(b)
			dRow[di+3] = 255
		}
	}
	return dst
}

// countChangedTilesFast counts how many 64x64 tiles differ between a and b using SIMD bytes.Equal,
// allowing `"auto"` hybrid quality mode to trigger H.264 + NV12 YUV streaming on bulk motion (>=12.5% screen)
// while keeping localized UI/text edits and resting desktops razor-sharp 4:4:4 lossless.
func countChangedTilesFast(a, b *image.RGBA) (changed, total int) {
	if a == nil || b == nil {
		return 0, 0
	}
	ab, bb := a.Bounds(), b.Bounds()
	w, h := ab.Dx(), ab.Dy()
	if w <= 0 || h <= 0 || w != bb.Dx() || h != bb.Dy() {
		return 1, 1
	}
	cols := (w + TileSize - 1) / TileSize
	rows := (h + TileSize - 1) / TileSize
	total = cols * rows
	for ty := 0; ty < rows; ty++ {
		y0 := ty * TileSize
		th := min(TileSize, h-y0)
		for tx := 0; tx < cols; tx++ {
			x0 := tx * TileSize
			tw := min(TileSize, w-x0)
			if !tileEqualsPrevRGBA(a, ab.Min.X+x0, ab.Min.Y+y0, b, bb.Min.X+x0, bb.Min.Y+y0, tw, th) {
				changed++
			}
		}
	}
	return changed, total
}

// rgbaEqualsPrevFast uses Go's hardware-SIMD `bytes.Equal` (AVX2 64B/iter & ARM64 NEON 64B/iter)
// across row bands to detect motionless desktop frames in sub-millisecond time so H.264 mode emits 0 bytes on idle screens.
func rgbaEqualsPrevFast(a, b *image.RGBA) bool {
	if a == nil || b == nil {
		return false
	}
	ab, bb := a.Bounds(), b.Bounds()
	w, h := ab.Dx(), ab.Dy()
	if w <= 0 || h <= 0 || w != bb.Dx() || h != bb.Dy() {
		return false
	}
	if a.Stride == w*4 && b.Stride == w*4 && ab.Min.X == 0 && ab.Min.Y == 0 && bb.Min.X == 0 && bb.Min.Y == 0 {
		n := w * h * 4
		if len(a.Pix) >= n && len(b.Pix) >= n {
			return bytes.Equal(a.Pix[:n], b.Pix[:n])
		}
	}
	rowBytes := w * 4
	for y := 0; y < h; y++ {
		ao := (ab.Min.Y+y-a.Rect.Min.Y)*a.Stride + (ab.Min.X-a.Rect.Min.X)*4
		bo := (bb.Min.Y+y-b.Rect.Min.Y)*b.Stride + (bb.Min.X-b.Rect.Min.X)*4
		if !bytes.Equal(a.Pix[ao:ao+rowBytes], b.Pix[bo:bo+rowBytes]) {
			return false
		}
	}
	return true
}

const (
	mdH264NALNonIDR uint8 = 1
	mdH264NALIDR    uint8 = 5
	mdH264NALSPS    uint8 = 7
	mdH264NALPPS    uint8 = 8
)

// h264ForEachAnnexBNAL iterates over start-code delimited (`00 00 01` or `00 00 00 01`) NAL units.
func h264ForEachAnnexBNAL(data []byte, fn func(nalWithStartCode []byte, bodyOffset int) bool) {
	n := len(data)
	i := 0
	findStart := func(from int) (pos int, hdrLen int) {
		for p := from; p+3 <= n; p++ {
			if data[p] != 0 || data[p+1] != 0 {
				continue
			}
			if data[p+2] == 1 {
				return p, 3
			}
			if p+4 <= n && data[p+2] == 0 && data[p+3] == 1 {
				return p, 4
			}
		}
		return -1, 0
	}

	pos, hdr := findStart(0)
	if pos < 0 {
		return
	}
	for pos >= 0 {
		nextPos, nextHdr := findStart(pos + hdr)
		end := n
		if nextPos >= 0 {
			end = nextPos
		}
		if end > pos+hdr {
			if !fn(data[pos:end], hdr) {
				return
			}
		}
		_ = i
		pos, hdr = nextPos, nextHdr
	}
}

// h264ContainsIDR reports whether `annexB` contains an IDR slice NAL unit (`nal_unit_type == 5`).
func h264ContainsIDR(annexB []byte) bool {
	found := false
	h264ForEachAnnexBNAL(annexB, func(nal []byte, bodyOff int) bool {
		if len(nal) > bodyOff && (nal[bodyOff]&0x1f) == mdH264NALIDR {
			found = true
			return false
		}
		return true
	})
	return found
}

// H264VideoEncoder encodes RGBA desktop frames into zero-B-frame low-latency Annex-B H.264 Access Units.
type H264VideoEncoder interface {
	Name() string
	IsHardware() bool
	EncodeRGBA(rgba *image.RGBA, forceIDR bool, bitrateBps int) (annexB []byte, isIDR bool, err error)
	Close() error
}

// H264YUVDecoder decodes Annex-B H.264 Access Units directly into persistent `NV12` `YUVFrame` slots.
type H264YUVDecoder interface {
	Name() string
	IsHardware() bool
	DecodeToNV12(annexB []byte, dst *YUVFrame) (*YUVFrame, error)
	Close() error
}

var (
	h264EncProbeOnce sync.Once
	h264EncAvailable bool
	h264EncName      string
	h264EncIsHW      bool

	h264DecProbeOnce sync.Once
	h264DecAvailable bool
	h264DecName      string
	h264DecIsHW      bool
)

// NewH264VideoEncoder creates a zero-CGO platform H.264 encoder for `w x h @ fps`.
func NewH264VideoEncoder(w, h, fps, bitrateBps int) (H264VideoEncoder, error) {
	return newPlatformH264VideoEncoder(w, h, fps, bitrateBps)
}

// NewH264YUVDecoder creates a zero-CGO platform H.264 decoder outputting direct `NV12` `YUVFrame`s.
func NewH264YUVDecoder() (H264YUVDecoder, error) {
	return newPlatformH264YUVDecoder()
}

// CanEncodeH264 probes once whether the host has a working zero-CGO H.264 encoder.
func CanEncodeH264() bool {
	h264EncProbeOnce.Do(func() {
		enc, err := newPlatformH264VideoEncoder(640, 360, 60, 2_000_000)
		if err == nil && enc != nil {
			h264EncAvailable = true
			h264EncName = enc.Name()
			h264EncIsHW = enc.IsHardware()
			_ = enc.Close()
		}
	})
	return h264EncAvailable
}

// CanDecodeH264YUV probes once whether the client has a working zero-CGO H.264 -> NV12 decoder.
func CanDecodeH264YUV() bool {
	h264DecProbeOnce.Do(func() {
		dec, err := newPlatformH264YUVDecoder()
		if err == nil && dec != nil {
			h264DecAvailable = true
			h264DecName = dec.Name()
			h264DecIsHW = dec.IsHardware()
			_ = dec.Close()
		}
	})
	return h264DecAvailable
}

// ActiveH264EncoderBackendName returns the probed H.264 encoder identifier (or `""` if unavailable).
func ActiveH264EncoderBackendName() string {
	_ = CanEncodeH264()
	return h264EncName
}

// ActiveH264DecoderBackendName returns the probed H.264 decoder identifier (or `""` if unavailable).
func ActiveH264DecoderBackendName() string {
	_ = CanDecodeH264YUV()
	return h264DecName
}

// ComputeTargetH264Bitrate selects an adaptive CBR/VBR bitrate target for `w x h @ fps` and quality profile.
func ComputeTargetH264Bitrate(w, h, fps int, qualityMode string) int {
	if fps <= 0 {
		fps = 60
	}
	pixelsPerSec := int64(w) * int64(h) * int64(fps)
	// Base ~0.075 bits/pixel for crisp low-latency desktop H.264 (~18 Mbps at 2560x1600@60, ~9 Mbps at 1080p60)
	bps := int(pixelsPerSec * 75 / 1000)
	switch qualityMode {
	case "low_bandwidth":
		bps = bps * 45 / 100
	case "balanced":
		bps = bps * 85 / 100
	default: // "auto"
		bps = bps * 110 / 100
	}
	if bps < 1_200_000 {
		bps = 1_200_000
	}
	if bps > 32_000_000 {
		bps = 32_000_000
	}
	return bps
}
