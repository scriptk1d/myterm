// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file codec.go
 * @brief High-throughput Zero-CGO `64x64` dirty-tile analyzer, hardware-SIMD `bytes.Equal` unchanged-tile short-circuit,
 *        translational motion-vector block copy (`tileEncCopyRect = 0x04` using Go runtime SIMD `bytes.Index`/`bytes.Equal`
 *        + DXGI `MoveRects` + neighbor MVP), hardware-SIMD (`SSSE3`/`NEON`) inter-frame temporal residual (`curr - prev`)
 *        + spatial `Sub` consolidated Zstandard batch codec (`tileEncBatchDeltaZstd = 0x03`) with stationary UI
 *        auto-sharpening, and 2D merged bounding-box planar `YCbCr 4:2:0` parallel multi-core JPEG codec (`tileEncJPEG = 0x02`)
 *        with `AVX2` SIMD `YCbCr -> RGBA` patch blitting for 60 FPS low-bandwidth MyDesk streaming.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"myterm/pkg/simdimg"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// TileSize defines the pixel dimension of each dirty-detection block (`64x64`).
const TileSize = 64

// Maximum height in pixels of a merged 2D motion macro-rectangle so full-screen 1080p/4K motion
// splits evenly into 4-8 horizontal bands across multi-core encoder/decoder workers.
const maxMergedMotionRectHeight = 256

// Frame and tile encoding tags.
const (
	frameFlagKeyframe uint8 = 1 << 0
	frameFlagFullJPEG uint8 = 1 << 1
	frameFlagHealed   uint8 = 1 << 2
	frameFlagH264AU   uint8 = 1 << 3

	tileEncZstdRGB        uint8 = 0x01 // Single-tile lossless 24-bit RGB compressed with Zstandard (legacy v1)
	tileEncJPEG           uint8 = 0x02 // Single-tile or 2D merged macro-rectangle YCbCr 4:2:0 JPEG
	tileEncBatchDeltaZstd uint8 = 0x03 // Frame-wide consolidated lossless batch (Spatial Sub or Inter-Frame Temporal Sub + Zstandard)
	tileEncCopyRect       uint8 = 0x04 // Translational motion-vector block copy from previous frame `[srcX(2B) || srcY(2B)]` (17B total!)
)

const (
	deltaModeSpatialSub  uint8 = 0 // Self-contained lossless row-wise horizontal Sub prediction (heals lossy history)
	deltaModeTemporalSub uint8 = 1 // Inter-frame byte-wise temporal residual `currRGB - prevRGB` (`0x00` on static pixels)
)

// MotionHint supplies an OS/DXGI-reported or caller-known rectangular screen translation (`Src` -> `Dst`).
type MotionHint struct {
	Src image.Point
	Dst image.Rectangle
}

var (
	zstdEncOnce sync.Once
	zstdEnc     *zstd.Encoder
	zstdDecOnce sync.Once
	zstdDec     *zstd.Decoder
)

func sharedZstdEncoder() *zstd.Encoder {
	zstdEncOnce.Do(func() {
		zstdEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	})
	return zstdEnc
}

const (
	maxMyDeskZstdDecodeMemory = 64 << 20
	maxMyDeskBatchDecodedSize = 64 << 20
	maxMyDeskJPEGPixels       = 64 << 20
)

func sharedZstdDecoder() *zstd.Decoder {
	zstdDecOnce.Do(func() {
		zstdDec, _ = zstd.NewReader(
			nil,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(maxMyDeskZstdDecodeMemory),
			zstd.WithDecoderMaxWindow(maxMyDeskZstdDecodeMemory),
		)
	})
	return zstdDec
}

var tileDecodeRGBPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, TileSize*TileSize*3)
		return &b
	},
}

var batchDecodePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 256*1024)
		return &b
	},
}

var jpegReaderPool = sync.Pool{
	New: func() any {
		return bytes.NewReader(nil)
	},
}

type ycbcr420WorkBuf struct {
	ycbcr   image.YCbCr
	jpegBuf bytes.Buffer
}

var ycbcr420Pool = sync.Pool{
	New: func() any {
		return &ycbcr420WorkBuf{}
	},
}

type tileEvalState struct {
	hash             uint64
	dirty            bool
	useLosslessBatch bool
	useCopyRect      bool
	copyApproxLossy  bool
	forceSharpen     bool
	mvDX             int16
	mvDY             int16
}

type pixelRect struct {
	x, y, w, h int
}

type copyMotionRect struct {
	x, y, w, h int
	dx, dy     int
}

type jpegDecodeJob struct {
	x0, y0, tw, th int
	payload        []byte
}

func codecWorkerCount(workUnits int) int {
	if workUnits <= 1 {
		return 1
	}
	n := min(8, max(1, runtime.NumCPU()))
	if workUnits < n {
		return workUnits
	}
	return n
}

// FrameDeltaEncoder tracks per-client `64x64` tile hashes, lossless/lossy reference history (`tileWasLossy`),
// stationary UI sharpening counters (`tileStaticTicks`), recent motion vectors (`lastMotionVecs`), and previous
// RGBA pixels (`prevRGBA`), combining:
//  1. Multi-core SIMD `bytes.Equal` unchanged-tile short-circuit + 64-bit word FNV-1a dirty-tile scanning (`0.0` heap allocs on idle desktop frames),
//  2. Translational motion-vector block prediction (`tileEncCopyRect = 0x04`, 17 bytes per 2D scrolled/shifted band),
//  3. Hardware-SIMD (`SSSE3`/`NEON`) inter-frame temporal residual (`curr - prev`) + spatial `Sub` Zstandard batching
//     with automatic lossless sharpening when scrolled UI/text tiles come to rest,
//  4. 2D merged bounding-box planar `YCbCr 4:2:0` multi-core parallel JPEG encoding.
type FrameDeltaEncoder struct {
	prevW           int
	prevH           int
	prevHashes      []uint64
	tileWasLossy    []bool
	tileStaticTicks []uint8
	tileLastModSeq  []uint64
	tileNeedsIntra  []bool
	healingPending  bool
	frameSeq        uint64
	nextFrameSeq    uint64
	hasPrevPixels   bool
	prevRGBA        *image.RGBA

	copySrcPix      []byte
	copySrcLossy    []bool
	lastMotionVecs  [4][2]int16
	lastMVCount     int
	disableCopyRect bool

	evalGrid      []tileEvalState
	deltaBatchBuf bytes.Buffer
	zstdScratch   []byte
	bodyBuf       bytes.Buffer
	rgbScratch    []byte
}

// ackFlagNeedTileHeal requests selective re-transmission of tiles modified after ackSeq
// instead of triggering a monolithic full-screen keyframe spike.
const ackFlagNeedTileHeal byte = 0x02

// NewFrameDeltaEncoder creates a stateful per-viewer hybrid delta encoder.
func NewFrameDeltaEncoder() *FrameDeltaEncoder {
	return &FrameDeltaEncoder{
		rgbScratch: make([]byte, TileSize*TileSize*3),
	}
}

// MarkTilesUnackedAfter invalidates the cached hash only for tiles whose last modification
// sequence is strictly greater than lastConsistentSeq, causing the next encoded frame to
// re-send just those affected tiles (selective self-healing without a full keyframe spike).
func (e *FrameDeltaEncoder) MarkTilesUnackedAfter(lastConsistentSeq uint64) int {
	if e == nil || len(e.prevHashes) == 0 || len(e.tileLastModSeq) != len(e.prevHashes) {
		return 0
	}
	healed := 0
	for i, modSeq := range e.tileLastModSeq {
		if modSeq > lastConsistentSeq {
			e.prevHashes[i] = 0
			if i < len(e.tileNeedsIntra) {
				e.tileNeedsIntra[i] = true
			}
			healed++
		}
	}
	if healed > 0 {
		e.healingPending = true
	}
	return healed
}

// SetNextFrameSeq aligns the encoder tile modification sequence (`tileLastModSeq`) with the host viewer
// wire transmit sequence (`txSeq`) so selective packet-loss healing (`MarkTilesUnackedAfter`) operates
// in an exact 1-to-1 sequence space.
func (e *FrameDeltaEncoder) SetNextFrameSeq(seq uint64) {
	if e != nil {
		e.nextFrameSeq = seq
	}
}

// SetAllowCopyRect enables or disables `tileEncCopyRect = 0x04` motion-vector records according to peer `ProtoCaps`.
func (e *FrameDeltaEncoder) SetAllowCopyRect(allow bool) {
	if e != nil {
		e.disableCopyRect = !allow
	}
}

// Reset invalidates cached tile hashes and reference pixels so the next call emits a full keyframe.
func (e *FrameDeltaEncoder) Reset() {
	e.prevW = 0
	e.prevH = 0
	e.prevHashes = e.prevHashes[:0]
	e.tileWasLossy = e.tileWasLossy[:0]
	e.tileStaticTicks = e.tileStaticTicks[:0]
	e.hasPrevPixels = false
	e.lastMVCount = 0
}

// Encode converts either a raw `*image.RGBA` or a pre-captured `preEncodedJPEG` into a compact `MsgFramePatch` payload.
// When `dirtyTiles == 0` on a delta frame, `packet` is `nil` so the caller skips transmitting an idle frame completely.
func (e *FrameDeltaEncoder) Encode(
	rgba *image.RGBA,
	preEncodedJPEG []byte,
	width, height int,
	forceKey bool,
	qualityMode string,
	jpegQuality int,
) (packet []byte, dirtyTiles int, totalTiles int, err error) {
	return e.EncodeWithHints(rgba, preEncodedJPEG, width, height, forceKey, qualityMode, jpegQuality, nil)
}

// EncodeWithHints behaves identically to `Encode` while also accepting optional hardware/DXGI `MoveRects` motion hints.
func (e *FrameDeltaEncoder) EncodeWithHints(
	rgba *image.RGBA,
	preEncodedJPEG []byte,
	width, height int,
	forceKey bool,
	qualityMode string,
	jpegQuality int,
	moveHints []MotionHint,
) (packet []byte, dirtyTiles int, totalTiles int, err error) {
	if jpegQuality < 35 || jpegQuality > 95 {
		jpegQuality = 72
	}

	if rgba == nil && len(preEncodedJPEG) > 0 {
		if width <= 0 || height <= 0 {
			cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(preEncodedJPEG))
			if cErr != nil {
				return nil, 0, 0, cErr
			}
			width, height = cfg.Width, cfg.Height
		}
		if forceKey || e.prevW != width || e.prevH != height {
			e.prevW = width
			e.prevH = height
			e.prevHashes = e.prevHashes[:0]
			e.tileWasLossy = e.tileWasLossy[:0]
			e.tileStaticTicks = e.tileStaticTicks[:0]
			e.hasPrevPixels = false
			out := make([]byte, 11+len(preEncodedJPEG))
			out[0] = frameFlagKeyframe | frameFlagFullJPEG
			binary.BigEndian.PutUint16(out[1:3], uint16(width))
			binary.BigEndian.PutUint16(out[3:5], uint16(height))
			binary.BigEndian.PutUint16(out[5:7], 1)
			binary.BigEndian.PutUint32(out[7:11], uint32(len(preEncodedJPEG)))
			copy(out[11:], preEncodedJPEG)
			return out, 1, 1, nil
		}
		img, dErr := decodeJPEGFromBytes(preEncodedJPEG)
		if dErr != nil {
			return nil, 0, 0, dErr
		}
		rgba = toRGBAImage(img)
	}

	if rgba == nil {
		return nil, 0, 0, errors.New("mydesk: empty frame")
	}

	b := rgba.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return nil, 0, 0, errors.New("mydesk: invalid frame dimensions")
	}

	cols := (w + TileSize - 1) / TileSize
	rows := (h + TileSize - 1) / TileSize
	totalTiles = cols * rows

	if e.nextFrameSeq > 0 {
		e.frameSeq = e.nextFrameSeq
		e.nextFrameSeq = 0
	} else {
		e.frameSeq++
	}
	isKeyframe := forceKey || e.prevW != w || e.prevH != h || len(e.prevHashes) != totalTiles
	if isKeyframe {
		e.prevW = w
		e.prevH = h
		e.hasPrevPixels = false
		e.lastMVCount = 0
		if cap(e.prevHashes) < totalTiles {
			e.prevHashes = make([]uint64, totalTiles)
		} else {
			e.prevHashes = e.prevHashes[:totalTiles]
		}
		clear(e.prevHashes)

		if cap(e.tileWasLossy) < totalTiles {
			e.tileWasLossy = make([]bool, totalTiles)
		} else {
			e.tileWasLossy = e.tileWasLossy[:totalTiles]
		}
		clear(e.tileWasLossy)

		if cap(e.tileStaticTicks) < totalTiles {
			e.tileStaticTicks = make([]uint8, totalTiles)
		} else {
			e.tileStaticTicks = e.tileStaticTicks[:totalTiles]
		}
		clear(e.tileStaticTicks)
		if cap(e.tileLastModSeq) < totalTiles {
			e.tileLastModSeq = make([]uint64, totalTiles)
		} else {
			e.tileLastModSeq = e.tileLastModSeq[:totalTiles]
		}
		clear(e.tileLastModSeq)
		if cap(e.tileNeedsIntra) < totalTiles {
			e.tileNeedsIntra = make([]bool, totalTiles)
		} else {
			e.tileNeedsIntra = e.tileNeedsIntra[:totalTiles]
		}
		clear(e.tileNeedsIntra)
		e.healingPending = false
	}
	if e.prevRGBA == nil || e.prevRGBA.Bounds().Dx() != w || e.prevRGBA.Bounds().Dy() != h {
		e.prevRGBA = image.NewRGBA(image.Rect(0, 0, w, h))
		e.hasPrevPixels = false
	}
	if cap(e.evalGrid) < totalTiles {
		e.evalGrid = make([]tileEvalState, totalTiles)
	} else {
		e.evalGrid = e.evalGrid[:totalTiles]
	}

	qMode := qualityMode
	hasPrev := !isKeyframe && e.hasPrevPixels

	// Pass 1a: Multi-core SIMD unchanged-tile short-circuit (`bytes.Equal` uses AVX2 64B/iter & ARM64 NEON 64B/iter
	// in Go's runtime, skipping sequential FNV-1a multiplies on static tiles!) + parallel tile hashing on 720p/1080p/4K frames.
	scanTileRows := func(tyStart, tyEnd int) {
		for ty := tyStart; ty < tyEnd; ty++ {
			y0 := ty * TileSize
			th := min(TileSize, h-y0)
			rowBase := ty * cols
			for tx := 0; tx < cols; tx++ {
				x0 := tx * TileSize
				tw := min(TileSize, w-x0)
				idx := rowBase + tx
				if hasPrev && e.prevHashes[idx] != 0 && tileEqualsPrevRGBA(rgba, b.Min.X+x0, b.Min.Y+y0, e.prevRGBA, x0, y0, tw, th) {
					e.evalGrid[idx] = tileEvalState{hash: e.prevHashes[idx]}
					continue
				}
				h64 := hashTileRGBAFast(rgba, b.Min.X+x0, b.Min.Y+y0, tw, th)
				e.evalGrid[idx] = tileEvalState{hash: h64}
			}
		}
	}

	p1Workers := 1
	if totalTiles >= 180 && rows >= 8 {
		p1Workers = min(8, max(1, runtime.NumCPU()))
		if rows < p1Workers*2 {
			p1Workers = max(1, rows/2)
		}
	}
	if p1Workers <= 1 {
		scanTileRows(0, rows)
	} else {
		var wg sync.WaitGroup
		bandR := (rows + p1Workers - 1) / p1Workers
		for wi := 0; wi < p1Workers; wi++ {
			r0 := wi * bandR
			if r0 >= rows {
				break
			}
			r1 := min(rows, r0+bandR)
			wg.Add(1)
			go func(a, bRow int) {
				defer wg.Done()
				scanTileRows(a, bRow)
			}(r0, r1)
		}
		wg.Wait()
	}

	// Pass 1b: Deterministic sub-microsecond dirty & stationary-sharpening state evaluation
	anyDirty := false
	sharpenBudget := 64
	for ty := 0; ty < rows; ty++ {
		y0 := ty * TileSize
		th := min(TileSize, h-y0)
		rowBase := ty * cols
		for tx := 0; tx < cols; tx++ {
			idx := rowBase + tx
			h64 := e.evalGrid[idx].hash
			if !isKeyframe && e.prevHashes[idx] != 0 && e.prevHashes[idx] == h64 {
				if e.tileWasLossy[idx] && e.tileStaticTicks[idx] < 3 {
					nextTick := e.tileStaticTicks[idx] + 1
					if nextTick == 2 {
						if sharpenBudget > 0 {
							x0 := tx * TileSize
							tw := min(TileSize, w-x0)
							uc, _, _ := classifyDirtyTileRGBA(rgba, b.Min.X+x0, b.Min.Y+y0, tw, th, nil, 0, 0)
							if uc <= 48 {
								e.tileStaticTicks[idx] = 3
								e.evalGrid[idx] = tileEvalState{
									hash:             h64,
									dirty:            true,
									useLosslessBatch: true,
									forceSharpen:     true,
								}
								anyDirty = true
								sharpenBudget--
								continue
							}
							e.tileStaticTicks[idx] = 3
						}
					} else {
						e.tileStaticTicks[idx] = nextTick
					}
				}
				e.evalGrid[idx].dirty = false
				continue
			}
			e.tileStaticTicks[idx] = 0
			if idx < len(e.tileLastModSeq) {
				e.tileLastModSeq[idx] = e.frameSeq
			}
			e.evalGrid[idx].dirty = true
			anyDirty = true
		}
	}
	if !anyDirty && !isKeyframe {
		return nil, 0, totalTiles, nil
	}

	// Pass 2: Classify dirty tiles + run SIMD `bytes.Index`/`bytes.Equal` CopyRect Motion-Vector Prediction!
	var prevRef *image.RGBA
	if hasPrev {
		prevRef = e.prevRGBA
	}

	var discoveredMVs [4][2]int16
	discoveredMVCnt := 0
	recordDiscoveredMV := func(dx, dy int16) {
		for i := 0; i < discoveredMVCnt; i++ {
			if discoveredMVs[i][0] == dx && discoveredMVs[i][1] == dy {
				return
			}
		}
		if discoveredMVCnt < len(discoveredMVs) {
			discoveredMVs[discoveredMVCnt] = [2]int16{dx, dy}
			discoveredMVCnt++
		}
	}

	for ty := 0; ty < rows; ty++ {
		y0 := ty * TileSize
		th := min(TileSize, h-y0)
		rowBase := ty * cols
		for tx := 0; tx < cols; tx++ {
			idx := rowBase + tx
			st := e.evalGrid[idx]
			if !st.dirty || st.forceSharpen {
				continue
			}
			x0 := tx * TileSize
			tw := min(TileSize, w-x0)

			uniqueColors, changedSamples, totalSamples := classifyDirtyTileRGBA(
				rgba,
				b.Min.X+x0,
				b.Min.Y+y0,
				tw,
				th,
				prevRef,
				x0,
				y0,
			)

			// Check CopyRect translational motion prediction ONLY on bulk-changed tiles (`> 25%` pixels changed)
			// so localized 1-pixel edits / blinking carets always take the tiny Temporal-Sub delta path directly.
			if !e.disableCopyRect && !e.healingPending && hasPrev && tw >= 16 && th >= 16 && totalSamples > 0 && changedSamples*4 > totalSamples {
				var cands [10][2]int
				candN := 0
				addCand := func(cdx, cdy int) {
					if (cdx == 0 && cdy == 0) || candN >= len(cands) {
						return
					}
					if x0+cdx < 0 || x0+cdx+tw > w || y0+cdy < 0 || y0+cdy+th > h {
						return
					}
					for k := 0; k < candN; k++ {
						if cands[k][0] == cdx && cands[k][1] == cdy {
							return
						}
					}
					cands[candN] = [2]int{cdx, cdy}
					candN++
				}

				// 1) Spatial Neighbor Motion Vector Predictors (Left & Top tiles -> O(1) instant propagation!)
				if tx > 0 && e.evalGrid[idx-1].useCopyRect {
					addCand(int(e.evalGrid[idx-1].mvDX), int(e.evalGrid[idx-1].mvDY))
				}
				if ty > 0 && e.evalGrid[idx-cols].useCopyRect {
					addCand(int(e.evalGrid[idx-cols].mvDX), int(e.evalGrid[idx-cols].mvDY))
				}
				// 2) Vectors already discovered earlier in THIS frame
				for k := 0; k < discoveredMVCnt; k++ {
					addCand(int(discoveredMVs[k][0]), int(discoveredMVs[k][1]))
				}
				// 3) OS/DXGI Hardware MoveRects hints
				if len(moveHints) > 0 {
					tileRect := image.Rect(x0, y0, x0+tw, y0+th)
					for _, mh := range moveHints {
						if !mh.Dst.Intersect(tileRect).Empty() {
							addCand(mh.Src.X-mh.Dst.Min.X, mh.Src.Y-mh.Dst.Min.Y)
						}
					}
				}
				// 4) Temporal predictors from previous frame
				for k := 0; k < e.lastMVCount; k++ {
					addCand(int(e.lastMotionVecs[k][0]), int(e.lastMotionVecs[k][1]))
				}

				requireExact := qMode == "lossless" || uniqueColors <= 48
				mvDX, mvDY, isApprox, found := findTileMotionVector(
					rgba, b.Min.X, b.Min.Y,
					e.prevRGBA,
					x0, y0, tw, th, w, h,
					cands[:candN],
					requireExact,
				)
				if found {
					e.evalGrid[idx].useCopyRect = true
					e.evalGrid[idx].copyApproxLossy = isApprox
					e.evalGrid[idx].mvDX = int16(mvDX)
					e.evalGrid[idx].mvDY = int16(mvDY)
					recordDiscoveredMV(int16(mvDX), int16(mvDY))
					continue
				}
			}

			if qMode == "lossless" {
				e.evalGrid[idx].useLosslessBatch = true
				continue
			}
			var useLossless bool
			if qMode == "low_bandwidth" {
				useLossless = uniqueColors <= 14 || (hasPrev && totalSamples > 0 && changedSamples*6 <= totalSamples)
			} else {
				useLossless = uniqueColors <= 24 || (hasPrev && totalSamples > 0 && changedSamples*4 <= totalSamples)
			}
			e.evalGrid[idx].useLosslessBatch = useLossless
		}
	}

	if discoveredMVCnt > 0 {
		e.lastMVCount = discoveredMVCnt
		for i := 0; i < discoveredMVCnt; i++ {
			e.lastMotionVecs[i] = discoveredMVs[i]
		}
	}

	var copyTileCount int
	var losslessCount int
	var motionCount int
	for idx := 0; idx < totalTiles; idx++ {
		st := e.evalGrid[idx]
		if !st.dirty {
			continue
		}
		dirtyTiles++
		switch {
		case st.useCopyRect:
			copyTileCount++
		case st.useLosslessBatch:
			e.prevHashes[idx] = st.hash
			losslessCount++
		default:
			e.prevHashes[idx] = st.hash
			motionCount++
		}
	}

	if dirtyTiles == 0 && !isKeyframe {
		return nil, 0, totalTiles, nil
	}

	e.bodyBuf.Reset()
	body := &e.bodyBuf
	emittedRecords := 0

	// Step 1: Emit 2D coalesced `tileEncCopyRect` (0x04) translational motion bands FIRST (17 bytes per band!)
	// and synchronize `e.prevRGBA` from an overlap-safe snapshot so Encoder and Decoder stay 100% bit-identical.
	if copyTileCount > 0 {
		needPix := len(e.prevRGBA.Pix)
		if cap(e.copySrcPix) < needPix {
			e.copySrcPix = make([]byte, needPix)
		} else {
			e.copySrcPix = e.copySrcPix[:needPix]
		}
		copy(e.copySrcPix, e.prevRGBA.Pix)

		if cap(e.copySrcLossy) < totalTiles {
			e.copySrcLossy = make([]bool, totalTiles)
		} else {
			e.copySrcLossy = e.copySrcLossy[:totalTiles]
		}
		copy(e.copySrcLossy, e.tileWasLossy)

		copySrcImg := &image.RGBA{
			Pix:    e.copySrcPix,
			Stride: e.prevRGBA.Stride,
			Rect:   e.prevRGBA.Rect,
		}

		copyBands := mergeCopyRects2D(e.evalGrid, cols, rows, w, h)
		for _, cb := range copyBands {
			srcX := cb.x + cb.dx
			srcY := cb.y + cb.dy
			blitCopyRectRGBA(e.prevRGBA, cb.x, cb.y, copySrcImg, srcX, srcY, cb.w, cb.h)

			var thdr [17]byte
			binary.BigEndian.PutUint16(thdr[0:2], uint16(cb.x))
			binary.BigEndian.PutUint16(thdr[2:4], uint16(cb.y))
			binary.BigEndian.PutUint16(thdr[4:6], uint16(cb.w))
			binary.BigEndian.PutUint16(thdr[6:8], uint16(cb.h))
			thdr[8] = tileEncCopyRect
			binary.BigEndian.PutUint32(thdr[9:13], 4)
			binary.BigEndian.PutUint16(thdr[13:15], uint16(srcX))
			binary.BigEndian.PutUint16(thdr[15:17], uint16(srcY))
			body.Write(thdr[:])
			emittedRecords++
		}

		// Update prevHashes and tileWasLossy on CopyRect-updated tiles from the actual copied reference pixels
		// so any slight approximate mismatch heals automatically as soon as motion stops!
		for ty := 0; ty < rows; ty++ {
			y0 := ty * TileSize
			th := min(TileSize, h-y0)
			rowBase := ty * cols
			for tx := 0; tx < cols; tx++ {
				idx := rowBase + tx
				st := e.evalGrid[idx]
				if !st.dirty || !st.useCopyRect {
					continue
				}
				x0 := tx * TileSize
				tw := min(TileSize, w-x0)
				e.prevHashes[idx] = hashTileRGBAFast(e.prevRGBA, x0, y0, tw, th)

				srcLossy := st.copyApproxLossy
				if !srcLossy {
					sTx0 := max(0, (x0+int(st.mvDX))/TileSize)
					sTx1 := min(cols-1, (x0+int(st.mvDX)+tw-1)/TileSize)
					sTy0 := max(0, (y0+int(st.mvDY))/TileSize)
					sTy1 := min(rows-1, (y0+int(st.mvDY)+th-1)/TileSize)
					for sy := sTy0; sy <= sTy1 && !srcLossy; sy++ {
						for sx := sTx0; sx <= sTx1; sx++ {
							if e.copySrcLossy[sy*cols+sx] {
								srcLossy = true
								break
							}
						}
					}
				}
				e.tileWasLossy[idx] = srcLossy
				e.tileStaticTicks[idx] = 0
			if idx < len(e.tileLastModSeq) {
				e.tileLastModSeq[idx] = e.frameSeq
			}
			}
		}
	}

	// Step 2: Pack all UI / text / partial-motion / sharpening tiles into ONE frame-wide temporal/spatial residual Zstd batch!
	if losslessCount > 0 {
		e.deltaBatchBuf.Reset()
		e.deltaBatchBuf.Grow(losslessCount * (9 + TileSize*TileSize*3))
		for ty := 0; ty < rows; ty++ {
			y0 := ty * TileSize
			th := min(TileSize, h-y0)
			rowBase := ty * cols
			for tx := 0; tx < cols; tx++ {
				idx := rowBase + tx
				st := e.evalGrid[idx]
				if !st.dirty || st.useCopyRect || !st.useLosslessBatch {
					continue
				}
				x0 := tx * TileSize
				tw := min(TileSize, w-x0)

				mode := deltaModeSpatialSub
				needIntra := idx < len(e.tileNeedsIntra) && e.tileNeedsIntra[idx]
				if hasPrev && !e.tileWasLossy[idx] && !needIntra {
					mode = deltaModeTemporalSub
				}
				if idx < len(e.tileNeedsIntra) {
					e.tileNeedsIntra[idx] = false
				}
				e.tileWasLossy[idx] = false
				e.tileStaticTicks[idx] = 0
			if idx < len(e.tileLastModSeq) {
				e.tileLastModSeq[idx] = e.frameSeq
			}

				var subHdr [9]byte
				binary.BigEndian.PutUint16(subHdr[0:2], uint16(x0))
				binary.BigEndian.PutUint16(subHdr[2:4], uint16(y0))
				binary.BigEndian.PutUint16(subHdr[4:6], uint16(tw))
				binary.BigEndian.PutUint16(subHdr[6:8], uint16(th))
				subHdr[8] = mode
				e.deltaBatchBuf.Write(subHdr[:])

				rgbLen := tw * th * 3
				if cap(e.rgbScratch) < rgbLen {
					e.rgbScratch = make([]byte, rgbLen)
				}
				tileOut := e.rgbScratch[:rgbLen]
				if mode == deltaModeTemporalSub {
					packTileTemporalDeltaAndUpdatePrev(rgba, b.Min.X+x0, b.Min.Y+y0, e.prevRGBA, x0, y0, tw, th, tileOut)
				} else {
					packTileSpatialSubAndUpdatePrev(rgba, b.Min.X+x0, b.Min.Y+y0, e.prevRGBA, x0, y0, tw, th, tileOut)
				}
				e.deltaBatchBuf.Write(tileOut)
			}
		}

		enc := sharedZstdEncoder()
		if enc == nil {
			return nil, 0, totalTiles, errors.New("mydesk: zstd encoder unavailable")
		}
		e.zstdScratch = enc.EncodeAll(e.deltaBatchBuf.Bytes(), e.zstdScratch[:0])

		var thdr [13]byte
		binary.BigEndian.PutUint16(thdr[0:2], 0)
		binary.BigEndian.PutUint16(thdr[2:4], 0)
		binary.BigEndian.PutUint16(thdr[4:6], uint16(min(65535, losslessCount)))
		binary.BigEndian.PutUint16(thdr[6:8], TileSize)
		thdr[8] = tileEncBatchDeltaZstd
		binary.BigEndian.PutUint32(thdr[9:13], uint32(len(e.zstdScratch)))
		body.Write(thdr[:])
		body.Write(e.zstdScratch)
		emittedRecords++
	}

	// Step 3: Merge remaining non-CopyRect motion tiles into 2D macro-rectangles and encode planar YCbCr 4:2:0 JPEGs in parallel!
	e.healingPending = false
	if motionCount > 0 {
		for ty := 0; ty < rows; ty++ {
			y0 := ty * TileSize
			th := min(TileSize, h-y0)
			rowBase := ty * cols
			for tx := 0; tx < cols; tx++ {
				idx := rowBase + tx
				st := e.evalGrid[idx]
				if !st.dirty || st.useCopyRect || st.useLosslessBatch {
					continue
				}
				x0 := tx * TileSize
				tw := min(TileSize, w-x0)
				e.tileWasLossy[idx] = true
				e.tileStaticTicks[idx] = 0
			if idx < len(e.tileLastModSeq) {
				e.tileLastModSeq[idx] = e.frameSeq
			}
				copyTileRGBAToPrev(rgba, b.Min.X+x0, b.Min.Y+y0, e.prevRGBA, x0, y0, tw, th)
			}
		}

		effQual := jpegQuality
		switch qMode {
		case "low_bandwidth":
			if effQual > 46 {
				effQual = 46
			}
		case "auto", "":
			if totalTiles > 0 {
				if motionCount*100 >= totalTiles*40 {
					effQual = max(52, jpegQuality-16)
				} else if motionCount*100 >= totalTiles*15 {
					effQual = max(58, jpegQuality-10)
				}
			}
		}

		rects := mergeMotionTiles2D(e.evalGrid, cols, rows, w, h, maxMergedMotionRectHeight)
		encodedPayloads, mErr := encodeMotionRectsParallel(rgba, b.Min.X, b.Min.Y, rects, effQual)
		if mErr != nil {
			return nil, 0, totalTiles, mErr
		}

		for ri, rc := range rects {
			pl := encodedPayloads[ri]
			var thdr [13]byte
			binary.BigEndian.PutUint16(thdr[0:2], uint16(rc.x))
			binary.BigEndian.PutUint16(thdr[2:4], uint16(rc.y))
			binary.BigEndian.PutUint16(thdr[4:6], uint16(rc.w))
			binary.BigEndian.PutUint16(thdr[6:8], uint16(rc.h))
			thdr[8] = tileEncJPEG
			binary.BigEndian.PutUint32(thdr[9:13], uint32(len(pl)))
			body.Write(thdr[:])
			body.Write(pl)
			emittedRecords++
		}
	}

	e.hasPrevPixels = true

	var fhdr [7]byte
	if isKeyframe {
		fhdr[0] = frameFlagKeyframe
	}
	binary.BigEndian.PutUint16(fhdr[1:3], uint16(w))
	binary.BigEndian.PutUint16(fhdr[3:5], uint16(h))
	binary.BigEndian.PutUint16(fhdr[5:7], uint16(emittedRecords))

	out := make([]byte, 7+body.Len())
	copy(out[0:7], fhdr[:])
	copy(out[7:], body.Bytes())
	return out, dirtyTiles, totalTiles, nil
}

func tileEqualsPrevRGBA(curr *image.RGBA, cx0, cy0 int, prev *image.RGBA, px0, py0, tw, th int) bool {
	cStride := curr.Stride
	cPix := curr.Pix
	cBase := (cy0-curr.Rect.Min.Y)*cStride + (cx0-curr.Rect.Min.X)*4

	pStride := prev.Stride
	pPix := prev.Pix
	pBase := (py0-prev.Rect.Min.Y)*pStride + (px0-prev.Rect.Min.X)*4

	rowBytes := tw * 4
	// Probe middle row first so vertical scroll or cursor changes abort on the first comparison.
	mid := th >> 1
	if !bytes.Equal(cPix[cBase+mid*cStride:cBase+mid*cStride+rowBytes], pPix[pBase+mid*pStride:pBase+mid*pStride+rowBytes]) {
		return false
	}
	for r := 0; r < th; r++ {
		if r == mid {
			continue
		}
		if !bytes.Equal(cPix[cBase+r*cStride:cBase+r*cStride+rowBytes], pPix[pBase+r*pStride:pBase+r*pStride+rowBytes]) {
			return false
		}
	}
	return true
}

// isNonUniformAnchor16 checks whether a 4-pixel (16-byte) RGBA strip contains spatial structure
// (at least 2 distinct RGB colors) so solid backgrounds do not trigger false motion anchor hits.
func isNonUniformAnchor16(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	r0, g0, b0 := b[0], b[1], b[2]
	return (b[4] != r0 || b[5] != g0 || b[6] != b0) ||
		(b[8] != r0 || b[9] != g0 || b[10] != b0) ||
		(b[12] != r0 || b[13] != g0 || b[14] != b0)
}

// verifyTileCopyVector checks whether `curr[x0..x0+tw, y0..y0+th]` matches `prev[x0+dx..x0+dx+tw, y0+dy..y0+dy+th]`,
// trying Go runtime SIMD `bytes.Equal` exact match first (`0` error), and optionally allowing `maxDiff <= 8 && avgDiff <= 2`
// on continuous photographic motion when `!requireExact`.
func verifyTileCopyVector(
	curr *image.RGBA, minX, minY int,
	prev *image.RGBA,
	x0, y0, tw, th, dx, dy int,
	requireExact bool,
) (matched bool, approxLossy bool) {
	sx0 := x0 + dx
	sy0 := y0 + dy
	cPix := curr.Pix
	cStride := curr.Stride
	cBase := (minY+y0)*cStride + (minX+x0)*4

	pPix := prev.Pix
	pStride := prev.Stride
	pBase := sy0*pStride + sx0*4
	rowBytes := tw * 4

	// Fast mid-row exact check using Go runtime AVX2/NEON `bytes.Equal`
	mid := th >> 1
	if bytes.Equal(cPix[cBase+mid*cStride:cBase+mid*cStride+rowBytes], pPix[pBase+mid*pStride:pBase+mid*pStride+rowBytes]) &&
		bytes.Equal(cPix[cBase:cBase+rowBytes], pPix[pBase:pBase+rowBytes]) &&
		bytes.Equal(cPix[cBase+(th-1)*cStride:cBase+(th-1)*cStride+rowBytes], pPix[pBase+(th-1)*pStride:pBase+(th-1)*pStride+rowBytes]) {
		exactAll := true
		for r := 1; r < th-1; r++ {
			if r == mid {
				continue
			}
			if !bytes.Equal(cPix[cBase+r*cStride:cBase+r*cStride+rowBytes], pPix[pBase+r*pStride:pBase+r*pStride+rowBytes]) {
				exactAll = false
				break
			}
		}
		if exactAll {
			return true, false
		}
	}

	if requireExact {
		return false, false
	}

	// Sub-pixel / DWM filtered photographic translation check (`maxChannelDiff <= 8` and `avgChannelDiff <= 2`)
	totalDiff := 0
	samples := 0
	for r := 0; r < th; r += 4 {
		cLine := cPix[cBase+r*cStride : cBase+r*cStride+rowBytes]
		pLine := pPix[pBase+r*pStride : pBase+r*pStride+rowBytes]
		for i := 0; i+3 < rowBytes; i += 16 {
			dr := int(cLine[i]) - int(pLine[i])
			if dr < 0 {
				dr = -dr
			}
			dg := int(cLine[i+1]) - int(pLine[i+1])
			if dg < 0 {
				dg = -dg
			}
			db := int(cLine[i+2]) - int(pLine[i+2])
			if db < 0 {
				db = -db
			}
			if dr > 8 || dg > 8 || db > 8 {
				return false, false
			}
			totalDiff += dr + dg + db
			samples += 3
		}
	}
	if samples > 0 && totalDiff <= samples*2 {
		return true, true
	}
	return false, false
}

// findTileMotionVector searches for a translational vector `(dx, dy)` such that `curr(x, y) == prev(x+dx, y+dy)`:
//  1. Tests spatial neighbor, DXGI `MoveRects`, and temporal predictors in O(1).
//  2. Uses Go runtime AVX2/NEON `bytes.Index` to locate horizontal shifts (`dy == 0`, `dx in [-160..+160]`, e.g. `TestUFO` 15px/frame).
//  3. Uses 16-byte anchor `bytes.Equal` probing to locate vertical scroll shifts (`dx == 0`, `dy in [-192..+192]`, e.g. browser/IDE wheel scroll).
func findTileMotionVector(
	curr *image.RGBA, minX, minY int,
	prev *image.RGBA,
	x0, y0, tw, th, fullW, fullH int,
	candidates [][2]int,
	requireExact bool,
) (dx, dy int, approxLossy bool, ok bool) {
	// 1. Test predicted candidates first (O(1) propagation across moving bands!)
	for _, c := range candidates {
		if matched, isApprox := verifyTileCopyVector(curr, minX, minY, prev, x0, y0, tw, th, c[0], c[1], requireExact); matched {
			return c[0], c[1], isApprox, true
		}
	}

	if tw < 32 || th < 16 {
		return 0, 0, false, false
	}

	cPix := curr.Pix
	cStride := curr.Stride
	pPix := prev.Pix
	pStride := prev.Stride

	// Pick a non-uniform interior/edge anchor (probing center, right-edge, and left-edge so partial margin tiles match too!)
	anchorCol := -1
	anchorRow := -1
	colOffsets := [3]int{tw / 2 &^ 3, max(0, (tw-12)&^3), min(max(0, tw-8), 4)}
	for _, co := range colOffsets {
		if co+8 > tw {
			continue
		}
		cCol := x0 + co
		for _, frac := range [3]int{th / 2, th / 4, (th * 3) / 4} {
			ry := y0 + frac
			off := (minY+ry)*cStride + (minX+cCol)*4
			if off+32 <= len(cPix) && (isNonUniformAnchor16(cPix[off:off+16]) || isNonUniformAnchor16(cPix[off+16:off+32])) {
				anchorCol = cCol
				anchorRow = ry
				break
			}
		}
		if anchorRow >= 0 {
			break
		}
	}
	if anchorRow < 0 {
		return 0, 0, false, false
	}

	// 2. Horizontal SIMD `bytes.Index` search (`dy == 0`, `dx in [-160..+160]`)
	const maxHorizShift = 160
	needleOff := (minY+anchorRow)*cStride + (minX+anchorCol)*4
	needle32 := cPix[needleOff : needleOff+32]

	minDX := max(-maxHorizShift, -x0)
	maxDX := min(maxHorizShift, fullW-(x0+tw))
	if minDX <= maxDX {
		winStartX := anchorCol + minDX
		winEndX := anchorCol + maxDX + 8
		if winStartX >= 0 && winEndX <= fullW {
			pRowOff := anchorRow * pStride
			searchBytes := pPix[pRowOff+winStartX*4 : pRowOff+winEndX*4]
			subOff := 0
			for tries := 0; tries < 4 && subOff+32 <= len(searchBytes); tries++ {
				rel := bytes.Index(searchBytes[subOff:], needle32)
				if rel < 0 {
					break
				}
				hitByte := subOff + rel
				subOff = hitByte + 4
				if (hitByte & 3) != 0 {
					continue
				}
				candDX := (winStartX + hitByte/4) - anchorCol
				if candDX == 0 || x0+candDX < 0 || x0+candDX+tw > fullW {
					continue
				}
				if matched, isApprox := verifyTileCopyVector(curr, minX, minY, prev, x0, y0, tw, th, candDX, 0, requireExact); matched {
					return candDX, 0, isApprox, true
				}
			}
		}
	}

	// 3. Vertical Scroll Anchor Search (`dx == 0`, `dy in [-192..+192]`)
	const maxVertShift = 192
	needle16 := needle32[:16]
	pAnchorXBytes := anchorCol * 4
	for step := 1; step <= maxVertShift; step++ {
		for _, sign := range [2]int{1, -1} {
			candDY := step * sign
			if y0+candDY < 0 || y0+candDY+th > fullH {
				continue
			}
			py := anchorRow + candDY
			pOff := py*pStride + pAnchorXBytes
			if bytes.Equal(pPix[pOff:pOff+16], needle16) {
				if matched, isApprox := verifyTileCopyVector(curr, minX, minY, prev, x0, y0, tw, th, 0, candDY, requireExact); matched {
					return 0, candDY, isApprox, true
				}
			}
		}
	}

	return 0, 0, false, false
}

// mergeCopyRects2D coalesces dirty `useCopyRect` tiles sharing identical `(mvDX, mvDY)` vectors into 2D bands.
func mergeCopyRects2D(grid []tileEvalState, cols, rows, w, h int) []copyMotionRect {
	type copySpan struct {
		tx0, tx1 int
		ty0, ty1 int
		dx, dy   int16
	}
	var active []copySpan
	var finished []copySpan

	for ty := 0; ty < rows; ty++ {
		rowBase := ty * cols
		var curSpans []copySpan
		tx := 0
		for tx < cols {
			st := grid[rowBase+tx]
			if !st.dirty || !st.useCopyRect {
				tx++
				continue
			}
			startTx := tx
			dx, dy := st.mvDX, st.mvDY
			tx++
			for tx < cols {
				st2 := grid[rowBase+tx]
				if !st2.dirty || !st2.useCopyRect || st2.mvDX != dx || st2.mvDY != dy {
					break
				}
				tx++
			}
			curSpans = append(curSpans, copySpan{tx0: startTx, tx1: tx, ty0: ty, ty1: ty + 1, dx: dx, dy: dy})
		}

		nextActive := make([]copySpan, 0, len(curSpans))
		usedCur := make([]bool, len(curSpans))
		for _, act := range active {
			merged := false
			for ci, cs := range curSpans {
				if !usedCur[ci] && cs.tx0 == act.tx0 && cs.tx1 == act.tx1 && cs.dx == act.dx && cs.dy == act.dy {
					act.ty1 = cs.ty1
					usedCur[ci] = true
					nextActive = append(nextActive, act)
					merged = true
					break
				}
			}
			if !merged {
				finished = append(finished, act)
			}
		}
		for ci, cs := range curSpans {
			if !usedCur[ci] {
				nextActive = append(nextActive, cs)
			}
		}
		active = nextActive
	}
	finished = append(finished, active...)

	out := make([]copyMotionRect, 0, len(finished))
	for _, sp := range finished {
		x0 := sp.tx0 * TileSize
		y0 := sp.ty0 * TileSize
		x1 := min(w, sp.tx1*TileSize)
		y1 := min(h, sp.ty1*TileSize)
		if x1 > x0 && y1 > y0 {
			out = append(out, copyMotionRect{
				x:  x0,
				y:  y0,
				w:  x1 - x0,
				h:  y1 - y0,
				dx: int(sp.dx),
				dy: int(sp.dy),
			})
		}
	}
	return out
}

func blitCopyRectRGBA(dst *image.RGBA, dstX, dstY int, src *image.RGBA, srcX, srcY, rw, rh int) {
	dStride := dst.Stride
	dPix := dst.Pix
	dBase := (dstY-dst.Rect.Min.Y)*dStride + (dstX-dst.Rect.Min.X)*4

	sStride := src.Stride
	sPix := src.Pix
	sBase := (srcY-src.Rect.Min.Y)*sStride + (srcX-src.Rect.Min.X)*4

	rowBytes := rw * 4
	for row := 0; row < rh; row++ {
		copy(dPix[dBase+row*dStride:dBase+row*dStride+rowBytes], sPix[sBase+row*sStride:sBase+row*sStride+rowBytes])
	}
}

func encodeMotionRectsParallel(rgba *image.RGBA, minX, minY int, rects []pixelRect, jpegQuality int) ([][]byte, error) {
	encodedPayloads := make([][]byte, len(rects))
	encodeErrs := make([]error, len(rects))

	encodeOneRect := func(ri int) {
		rc := rects[ri]
		wb := ycbcr420Pool.Get().(*ycbcr420WorkBuf)
		fillYCbCr420FromRGBA(&wb.ycbcr, rgba, minX+rc.x, minY+rc.y, rc.w, rc.h)
		wb.jpegBuf.Reset()
		jErr := jpeg.Encode(&wb.jpegBuf, &wb.ycbcr, &jpeg.Options{Quality: jpegQuality})
		if jErr != nil {
			encodeErrs[ri] = jErr
			ycbcr420Pool.Put(wb)
			return
		}
		out := make([]byte, wb.jpegBuf.Len())
		copy(out, wb.jpegBuf.Bytes())
		encodedPayloads[ri] = out
		ycbcr420Pool.Put(wb)
	}

	mWorkers := codecWorkerCount(len(rects))
	if mWorkers <= 1 {
		for ri := range rects {
			encodeOneRect(ri)
		}
	} else {
		var wg sync.WaitGroup
		var nextIdx int
		var idxMu sync.Mutex
		wg.Add(mWorkers)
		for wi := 0; wi < mWorkers; wi++ {
			go func() {
				defer wg.Done()
				for {
					idxMu.Lock()
					ri := nextIdx
					nextIdx++
					idxMu.Unlock()
					if ri >= len(rects) {
						return
					}
					encodeOneRect(ri)
				}
			}()
		}
		wg.Wait()
	}

	for _, err := range encodeErrs {
		if err != nil {
			return nil, err
		}
	}
	return encodedPayloads, nil
}

// mergeMotionTiles2D coalesces dirty non-batch (`!useLosslessBatch && !useCopyRect`) tiles into compact 2D bounding rectangles.
func mergeMotionTiles2D(grid []tileEvalState, cols, rows, w, h, maxRectH int) []pixelRect {
	if maxRectH < TileSize {
		maxRectH = 256
	}
	type rowSpan struct {
		tx0, tx1 int
		ty0, ty1 int
	}
	var active []rowSpan
	var finished []rowSpan

	for ty := 0; ty < rows; ty++ {
		rowBase := ty * cols
		var curSpans []rowSpan
		tx := 0
		for tx < cols {
			st := grid[rowBase+tx]
			if !st.dirty || st.useCopyRect || st.useLosslessBatch {
				tx++
				continue
			}
			startTx := tx
			for tx < cols {
				st2 := grid[rowBase+tx]
				if !st2.dirty || st2.useCopyRect || st2.useLosslessBatch {
					break
				}
				tx++
			}
			curSpans = append(curSpans, rowSpan{tx0: startTx, tx1: tx, ty0: ty, ty1: ty + 1})
		}

		nextActive := make([]rowSpan, 0, len(curSpans))
		usedCur := make([]bool, len(curSpans))
		for _, act := range active {
			merged := false
			actPxH := min(h, act.ty1*TileSize) - act.ty0*TileSize
			if actPxH+TileSize <= maxRectH {
				for ci, cs := range curSpans {
					if !usedCur[ci] && cs.tx0 == act.tx0 && cs.tx1 == act.tx1 {
						act.ty1 = cs.ty1
						usedCur[ci] = true
						nextActive = append(nextActive, act)
						merged = true
						break
					}
				}
			}
			if !merged {
				finished = append(finished, act)
			}
		}
		for ci, cs := range curSpans {
			if !usedCur[ci] {
				nextActive = append(nextActive, cs)
			}
		}
		active = nextActive
	}
	finished = append(finished, active...)

	out := make([]pixelRect, 0, len(finished))
	for _, sp := range finished {
		x0 := sp.tx0 * TileSize
		y0 := sp.ty0 * TileSize
		x1 := min(w, sp.tx1*TileSize)
		y1 := min(h, sp.ty1*TileSize)
		if x1 > x0 && y1 > y0 {
			out = append(out, pixelRect{x: x0, y: y0, w: x1 - x0, h: y1 - y0})
		}
	}
	return out
}

// fillYCbCr420FromRGBA converts sub-rectangle `(srcX, srcY, rw, rh)` of `src` directly into planar `image.YCbCr`
// (`YCbCrSubsampleRatio420`) using multi-core fixed-point BT.601 integer math and 2x2 chroma box averaging.
func fillYCbCr420FromRGBA(dst *image.YCbCr, src *image.RGBA, srcX, srcY, rw, rh int) {
	simdimg.FillYCbCr420FromRGBA(dst, src, srcX, srcY, rw, rh)
}

func blitDecodedImageToRGBA(dst *image.RGBA, dstX, dstY int, src image.Image) {
	if dst == nil || src == nil {
		return
	}
	if ycbcr, ok := src.(*image.YCbCr); ok {
		if simdimg.BlitYCbCrToRGBA(dst, dstX, dstY, ycbcr) {
			return
		}
	}
	if rgba, ok := src.(*image.RGBA); ok {
		sb := rgba.Bounds()
		rw, rh := sb.Dx(), sb.Dy()
		if image.Rect(dstX, dstY, dstX+rw, dstY+rh).In(dst.Bounds()) {
			blitCopyRectRGBA(dst, dstX, dstY, rgba, sb.Min.X, sb.Min.Y, rw, rh)
			return
		}
	}
	sb := src.Bounds()
	draw.Draw(dst, image.Rect(dstX, dstY, dstX+sb.Dx(), dstY+sb.Dy()), src, sb.Min, draw.Src)
}

// ApplyFramePatch decodes a `MsgFramePatch` packet onto a fresh copy of `prev` (safe for concurrent GPU UI readers).
func ApplyFramePatch(prev *image.RGBA, packet []byte) (*image.RGBA, int, error) {
	return ApplyFramePatchInto(nil, prev, packet)
}

// ApplyFramePatchInto decodes a `MsgFramePatch` packet into reusable `dst` (double-buffered zero-allocation path
// when `dst` already has dimensions `w x h` and `dst != prev`), supporting v1 per-tile chunks, v2 consolidated
// inter-frame temporal delta batches + parallel `YCbCr 4:2:0` macro-rectangles, and v3 `tileEncCopyRect` motion vectors.
func copyRectsRGBA(dst, src *image.RGBA, rects []image.Rectangle) {
	if dst == nil || src == nil || dst == src || len(rects) == 0 {
		return
	}
	b := dst.Bounds()
	w, h := b.Dx(), b.Dy()
	for _, r := range rects {
		x0 := max(0, r.Min.X)
		y0 := max(0, r.Min.Y)
		x1 := min(w, r.Max.X)
		y1 := min(h, r.Max.Y)
		if x1 <= x0 || y1 <= y0 {
			continue
		}
		rowBytes := (x1 - x0) * 4
		for y := y0; y < y1; y++ {
			off := y*dst.Stride + x0*4
			copy(dst.Pix[off:off+rowBytes], src.Pix[off:off+rowBytes])
		}
	}
}

func ApplyFramePatchInto(dst, prev *image.RGBA, packet []byte) (*image.RGBA, int, error) {
	return ApplyFramePatchWithDirtyRects(dst, prev, nil, false, packet, nil)
}

// ApplyFramePatchWithDirtyRects decodes a MsgFramePatch packet into dst.
// When useSyncRects is true and dst already holds a recent frame from the triple-buffer ring,
// only syncRects (the dirty regions modified by the intervening frames) are copied from prev
// instead of copying the entire 16.38 MB framebuffer. Newly modified rectangles are appended
// to outRects (reset before decoding).
func ApplyFramePatchWithDirtyRects(dst, prev *image.RGBA, syncRects []image.Rectangle, useSyncRects bool, packet []byte, outRects *[]image.Rectangle) (*image.RGBA, int, error) {
	if outRects != nil {
		*outRects = (*outRects)[:0]
	}
	if len(packet) < 7 {
		return prev, 0, errors.New("mydesk: truncated frame header")
	}
	flags := packet[0]
	w := int(binary.BigEndian.Uint16(packet[1:3]))
	h := int(binary.BigEndian.Uint16(packet[3:5]))
	recordCount := int(binary.BigEndian.Uint16(packet[5:7]))
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return prev, 0, fmt.Errorf("mydesk: invalid frame dimensions %dx%d", w, h)
	}

	if flags&frameFlagFullJPEG != 0 {
		if len(packet) < 11 {
			return prev, 0, errors.New("mydesk: truncated full-JPEG header")
		}
		jLen := int(binary.BigEndian.Uint32(packet[7:11]))
		if jLen < 0 || jLen > len(packet)-11 {
			return prev, 0, errors.New("mydesk: truncated full-JPEG payload")
		}
		img, err := decodeJPEGFromBytesBounded(packet[11:11+jLen], w, h)
		if err != nil {
			return prev, 0, err
		}
		if outRects != nil {
			*outRects = append(*outRects, image.Rect(0, 0, w, h))
		}
		if dst != nil && dst != prev && dst.Rect.Min.X == 0 && dst.Rect.Min.Y == 0 && dst.Bounds().Dx() == w && dst.Bounds().Dy() == h {
			blitDecodedImageToRGBA(dst, 0, 0, img)
			return dst, 1, nil
		}
		return toRGBAImage(img), 1, nil
	}

	var next *image.RGBA
	if dst != nil && dst != prev && dst.Rect.Min.X == 0 && dst.Rect.Min.Y == 0 && dst.Bounds().Dx() == w && dst.Bounds().Dy() == h {
		next = dst
	} else {
		next = image.NewRGBA(image.Rect(0, 0, w, h))
	}
	if prev != nil && prev.Bounds().Dx() == w && prev.Bounds().Dy() == h && (flags&frameFlagKeyframe == 0) {
		if useSyncRects && next == dst {
			copyRectsRGBA(next, prev, syncRects)
		} else {
			copy(next.Pix, prev.Pix)
		}
	} else if next == dst && (flags&frameFlagKeyframe != 0) {
		clear(next.Pix)
	}

	var firstJPEG jpegDecodeJob
	var extraJPEGs []jpegDecodeJob
	jpegCount := 0
	appliedTiles := 0

	dec := sharedZstdDecoder()
	pos := 7
	for i := 0; i < recordCount; i++ {
		if pos+13 > len(packet) {
			return prev, appliedTiles, errors.New("mydesk: truncated tile header")
		}
		x0 := int(binary.BigEndian.Uint16(packet[pos : pos+2]))
		y0 := int(binary.BigEndian.Uint16(packet[pos+2 : pos+4]))
		tw := int(binary.BigEndian.Uint16(packet[pos+4 : pos+6]))
		th := int(binary.BigEndian.Uint16(packet[pos+6 : pos+8]))
		encKind := packet[pos+8]
		dLen := int(binary.BigEndian.Uint32(packet[pos+9 : pos+13]))
		pos += 13

		if dLen < 0 || pos+dLen > len(packet) {
			return prev, appliedTiles, errors.New("mydesk: corrupt record payload length")
		}
		payload := packet[pos : pos+dLen]
		pos += dLen

		switch encKind {
		case tileEncCopyRect:
			if x0 < 0 || y0 < 0 || tw <= 0 || th <= 0 || x0+tw > w || y0+th > h || len(payload) < 4 {
				return prev, appliedTiles, errors.New("mydesk: corrupt copyrect geometry")
			}
			srcX := int(binary.BigEndian.Uint16(payload[0:2]))
			srcY := int(binary.BigEndian.Uint16(payload[2:4]))
			if prev == nil || prev.Bounds().Dx() != w || prev.Bounds().Dy() != h || srcX < 0 || srcY < 0 || srcX+tw > w || srcY+th > h {
				return prev, appliedTiles, errors.New("mydesk: invalid copyrect source bounds")
			}
			blitCopyRectRGBA(next, x0, y0, prev, srcX, srcY, tw, th)
			if outRects != nil {
				*outRects = append(*outRects, image.Rect(x0, y0, x0+tw, y0+th))
			}
			appliedTiles += max(1, ((tw+TileSize-1)/TileSize)*((th+TileSize-1)/TileSize))

		case tileEncBatchDeltaZstd:
			if dec == nil {
				return prev, appliedTiles, errors.New("mydesk: zstd decoder unavailable")
			}
			bufPtr := batchDecodePool.Get().(*[]byte)
			rawBatch, err := dec.DecodeAll(payload, (*bufPtr)[:0])
			if err != nil || len(rawBatch) > maxMyDeskBatchDecodedSize {
				if cap(rawBatch) <= 8*1024*1024 {
					*bufPtr = rawBatch[:0]
					batchDecodePool.Put(bufPtr)
				}
				if err == nil {
					err = errors.New("decompressed delta batch exceeds 64 MiB limit")
				}
				return prev, appliedTiles, fmt.Errorf("mydesk: zstd delta batch decode failed: %w", err)
			}
			bPos := 0
			for bPos < len(rawBatch) {
				if bPos+9 > len(rawBatch) {
					if cap(rawBatch) <= 8*1024*1024 {
						*bufPtr = rawBatch[:0]
						batchDecodePool.Put(bufPtr)
					}
					return prev, appliedTiles, errors.New("mydesk: truncated delta sub-tile header")
				}
				sx := int(binary.BigEndian.Uint16(rawBatch[bPos : bPos+2]))
				sy := int(binary.BigEndian.Uint16(rawBatch[bPos+2 : bPos+4]))
				sw := int(binary.BigEndian.Uint16(rawBatch[bPos+4 : bPos+6]))
				sh := int(binary.BigEndian.Uint16(rawBatch[bPos+6 : bPos+8]))
				mode := rawBatch[bPos+8]
				bPos += 9

				rgbBytes := sw * sh * 3
				if sw <= 0 || sh <= 0 || sx+sw > w || sy+sh > h || bPos+rgbBytes > len(rawBatch) {
					if cap(rawBatch) <= 8*1024*1024 {
						*bufPtr = rawBatch[:0]
						batchDecodePool.Put(bufPtr)
					}
					return prev, appliedTiles, errors.New("mydesk: corrupt delta sub-tile geometry")
				}
				subData := rawBatch[bPos : bPos+rgbBytes]
				bPos += rgbBytes

				if mode == deltaModeTemporalSub {
					unpackTileTemporalDeltaInPlace(next, sx, sy, sw, sh, subData)
				} else {
					unpackTileSpatialSub(next, sx, sy, sw, sh, subData)
				}
				if outRects != nil {
					*outRects = append(*outRects, image.Rect(sx, sy, sx+sw, sy+sh))
				}
				appliedTiles++
			}
			if cap(rawBatch) <= 8*1024*1024 {
				*bufPtr = rawBatch[:0]
				batchDecodePool.Put(bufPtr)
			}

		case tileEncZstdRGB:
			if x0 < 0 || y0 < 0 || tw <= 0 || th <= 0 || x0+tw > w || y0+th > h {
				return prev, appliedTiles, errors.New("mydesk: corrupt zstd tile geometry")
			}
			if dec == nil {
				return prev, appliedTiles, errors.New("mydesk: zstd decoder unavailable")
			}
			bufPtr := tileDecodeRGBPool.Get().(*[]byte)
			rgb, err := dec.DecodeAll(payload, (*bufPtr)[:0])
			if cap(rgb) <= TileSize*TileSize*3*2 {
				*bufPtr = rgb[:0]
				tileDecodeRGBPool.Put(bufPtr)
			}
			if err != nil || len(rgb) < tw*th*3 || len(rgb) > maxMyDeskBatchDecodedSize {
				if err == nil {
					err = errors.New("invalid zstd tile RGB length")
				}
				return prev, appliedTiles, fmt.Errorf("mydesk: zstd tile decode failed: %w", err)
			}
			unpackTileRGB(next, x0, y0, tw, th, rgb)
			if outRects != nil {
				*outRects = append(*outRects, image.Rect(x0, y0, x0+tw, y0+th))
			}
			appliedTiles++

		case tileEncJPEG:
			if x0 < 0 || y0 < 0 || tw <= 0 || th <= 0 || x0+tw > w || y0+th > h {
				return prev, appliedTiles, errors.New("mydesk: corrupt jpeg rect geometry")
			}
			job := jpegDecodeJob{x0: x0, y0: y0, tw: tw, th: th, payload: payload}
			if jpegCount == 0 {
				firstJPEG = job
			} else {
				if jpegCount == 1 {
					extraJPEGs = make([]jpegDecodeJob, 0, max(2, recordCount))
					extraJPEGs = append(extraJPEGs, firstJPEG)
				}
				extraJPEGs = append(extraJPEGs, job)
			}
			if outRects != nil {
				*outRects = append(*outRects, image.Rect(x0, y0, x0+tw, y0+th))
			}
			jpegCount++
			appliedTiles += max(1, ((tw+TileSize-1)/TileSize)*((th+TileSize-1)/TileSize))

		default:
			return prev, appliedTiles, fmt.Errorf("mydesk: unknown tile encoding 0x%02x", encKind)
		}
	}

	if jpegCount == 1 {
		tileImg, err := decodeJPEGFromBytesBounded(firstJPEG.payload, firstJPEG.tw, firstJPEG.th)
		if err != nil {
			return prev, appliedTiles, fmt.Errorf("mydesk: jpeg rect decode failed: %w", err)
		}
		blitDecodedImageToRGBA(next, firstJPEG.x0, firstJPEG.y0, tileImg)
	} else if jpegCount > 1 {
		if err := decodeJPEGRectsParallel(next, extraJPEGs); err != nil {
			return prev, appliedTiles, err
		}
	}

	return next, appliedTiles, nil
}

func decodeJPEGFromBytes(payload []byte) (image.Image, error) {
	return decodeJPEGFromBytesBounded(payload, 16384, 16384)
}

func decodeJPEGFromBytesBounded(payload []byte, maxW, maxH int) (image.Image, error) {
	if maxW <= 0 || maxW > 16384 {
		maxW = 16384
	}
	if maxH <= 0 || maxH > 16384 {
		maxH = 16384
	}
	rd := jpegReaderPool.Get().(*bytes.Reader)
	defer func() {
		rd.Reset(nil)
		jpegReaderPool.Put(rd)
	}()
	rd.Reset(payload)
	cfg, err := jpeg.DecodeConfig(rd)
	if err != nil {
		return nil, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxW || cfg.Height > maxH || uint64(cfg.Width)*uint64(cfg.Height) > maxMyDeskJPEGPixels {
		return nil, fmt.Errorf("mydesk: jpeg dimensions %dx%d exceed tile bounds %dx%d", cfg.Width, cfg.Height, maxW, maxH)
	}
	rd.Reset(payload)
	return jpeg.Decode(rd)
}

func decodeJPEGRectsParallel(next *image.RGBA, jobs []jpegDecodeJob) error {
	jErrs := make([]error, len(jobs))
	decodedImgs := make([]image.Image, len(jobs))
	dWorkers := codecWorkerCount(len(jobs))
	var wg sync.WaitGroup
	var nextJob int
	var jobMu sync.Mutex
	wg.Add(dWorkers)
	for wi := 0; wi < dWorkers; wi++ {
		go func() {
			defer wg.Done()
			for {
				jobMu.Lock()
				ji := nextJob
				nextJob++
				jobMu.Unlock()
				if ji >= len(jobs) {
					return
				}
				jb := jobs[ji]
				tileImg, err := decodeJPEGFromBytesBounded(jb.payload, jb.tw, jb.th)
				if err != nil {
					jErrs[ji] = err
					return
				}
				decodedImgs[ji] = tileImg
			}
		}()
	}
	wg.Wait()
	for _, err := range jErrs {
		if err != nil {
			return fmt.Errorf("mydesk: parallel jpeg rect decode failed: %w", err)
		}
	}
	for ji, jb := range jobs {
		tileImg := decodedImgs[ji]
		if tileImg != nil {
			blitDecodedImageToRGBA(next, jb.x0, jb.y0, tileImg)
		}
	}
	return nil
}

func hashTileRGBAFast(img *image.RGBA, x0, y0, tw, th int) uint64 {
	const offset64 = 14695981039346656037
	const prime64 = 1099511628211
	var h uint64 = offset64

	stride := img.Stride
	pix := img.Pix
	baseOff := (y0-img.Rect.Min.Y)*stride + (x0-img.Rect.Min.X)*4

	for row := 0; row < th; row++ {
		line := pix[baseOff+row*stride : baseOff+row*stride+tw*4]
		i := 0
		for ; i+8 <= len(line); i += 8 {
			v := binary.LittleEndian.Uint64(line[i : i+8])
			h ^= v
			h *= prime64
		}
		for ; i < len(line); i++ {
			h ^= uint64(line[i])
			h *= prime64
		}
	}
	if h == 0 {
		h = 1
	}
	return h
}

func classifyDirtyTileRGBA(
	img *image.RGBA,
	x0, y0, tw, th int,
	prev *image.RGBA,
	px0, py0 int,
) (uniqueColors int, changedSamples int, totalSamples int) {
	var seen [4]uint64
	stride := img.Stride
	pix := img.Pix
	baseOff := (y0-img.Rect.Min.Y)*stride + (x0-img.Rect.Min.X)*4

	var prevPix []byte
	var prevStride, prevBaseOff int
	if prev != nil {
		prevPix = prev.Pix
		prevStride = prev.Stride
		prevBaseOff = (py0-prev.Rect.Min.Y)*prevStride + (px0-prev.Rect.Min.X)*4
	}

	for row := 0; row < th; row += 4 {
		line := pix[baseOff+row*stride : baseOff+row*stride+tw*4]
		var pLine []byte
		if prevPix != nil {
			pLine = prevPix[prevBaseOff+row*prevStride : prevBaseOff+row*prevStride+tw*4]
		}
		for px := 0; px+3 < len(line); px += 16 {
			c := uint32(line[px])<<16 | uint32(line[px+1])<<8 | uint32(line[px+2])
			mix := ((c ^ (c >> 11)) * 0x9e3779b1) >> 24
			word := mix >> 6
			bit := uint64(1) << (mix & 63)
			if (seen[word] & bit) == 0 {
				seen[word] |= bit
				uniqueColors++
			}
			if pLine != nil {
				pc := uint32(pLine[px])<<16 | uint32(pLine[px+1])<<8 | uint32(pLine[px+2])
				totalSamples++
				if c != pc {
					changedSamples++
				}
			}
		}
	}
	return uniqueColors, changedSamples, totalSamples
}

func packTileTemporalDeltaAndUpdatePrev(
	src *image.RGBA,
	sx0, sy0 int,
	prev *image.RGBA,
	px0, py0 int,
	tw, th int,
	dst []byte,
) {
	sStride := src.Stride
	sPix := src.Pix
	sBase := (sy0-src.Rect.Min.Y)*sStride + (sx0-src.Rect.Min.X)*4

	pStride := prev.Stride
	pPix := prev.Pix
	pBase := (py0-prev.Rect.Min.Y)*pStride + (px0-prev.Rect.Min.X)*4

	rowRGBA := tw * 4
	rowRGB := tw * 3
	for row := 0; row < th; row++ {
		sLine := sPix[sBase+row*sStride : sBase+row*sStride+rowRGBA]
		pLine := pPix[pBase+row*pStride : pBase+row*pStride+rowRGBA]
		dLine := dst[row*rowRGB : (row+1)*rowRGB]
		simdimg.PackTemporalDeltaRow(dLine, sLine, pLine, tw)
	}
}

func unpackTileTemporalDeltaInPlace(dst *image.RGBA, x0, y0, tw, th int, delta []byte) {
	stride := dst.Stride
	pix := dst.Pix
	baseOff := (y0-dst.Rect.Min.Y)*stride + (x0-dst.Rect.Min.X)*4
	rowRGBA := tw * 4
	rowRGB := tw * 3
	for row := 0; row < th; row++ {
		line := pix[baseOff+row*stride : baseOff+row*stride+rowRGBA]
		dLine := delta[row*rowRGB : (row+1)*rowRGB]
		simdimg.UnpackTemporalDeltaRow(line, dLine, tw)
	}
}

func packTileSpatialSubAndUpdatePrev(
	src *image.RGBA,
	sx0, sy0 int,
	prev *image.RGBA,
	px0, py0 int,
	tw, th int,
	dst []byte,
) {
	sStride := src.Stride
	sPix := src.Pix
	sBase := (sy0-src.Rect.Min.Y)*sStride + (sx0-src.Rect.Min.X)*4

	pStride := prev.Stride
	pPix := prev.Pix
	pBase := (py0-prev.Rect.Min.Y)*pStride + (px0-prev.Rect.Min.X)*4

	outIdx := 0
	for row := 0; row < th; row++ {
		sLine := sPix[sBase+row*sStride : sBase+row*sStride+tw*4]
		pLine := pPix[pBase+row*pStride : pBase+row*pStride+tw*4]
		var prevR, prevG, prevB byte
		for i := 0; i+3 < len(sLine); i += 4 {
			r, g, b := sLine[i], sLine[i+1], sLine[i+2]
			dst[outIdx] = r - prevR
			dst[outIdx+1] = g - prevG
			dst[outIdx+2] = b - prevB
			prevR, prevG, prevB = r, g, b
			pLine[i] = r
			pLine[i+1] = g
			pLine[i+2] = b
			pLine[i+3] = 0xff
			outIdx += 3
		}
	}
}

func unpackTileSpatialSub(dst *image.RGBA, x0, y0, tw, th int, src []byte) {
	stride := dst.Stride
	pix := dst.Pix
	baseOff := (y0-dst.Rect.Min.Y)*stride + (x0-dst.Rect.Min.X)*4
	inIdx := 0
	for row := 0; row < th; row++ {
		line := pix[baseOff+row*stride : baseOff+row*stride+tw*4]
		var prevR, prevG, prevB byte
		for i := 0; i+3 < len(line); i += 4 {
			r := prevR + src[inIdx]
			g := prevG + src[inIdx+1]
			b := prevB + src[inIdx+2]
			line[i] = r
			line[i+1] = g
			line[i+2] = b
			line[i+3] = 0xff
			prevR, prevG, prevB = r, g, b
			inIdx += 3
		}
	}
}

func copyTileRGBAToPrev(src *image.RGBA, sx0, sy0 int, prev *image.RGBA, px0, py0, tw, th int) {
	sStride := src.Stride
	sPix := src.Pix
	sBase := (sy0-src.Rect.Min.Y)*sStride + (sx0-src.Rect.Min.X)*4

	pStride := prev.Stride
	pPix := prev.Pix
	pBase := (py0-prev.Rect.Min.Y)*pStride + (px0-prev.Rect.Min.X)*4

	rowBytes := tw * 4
	for row := 0; row < th; row++ {
		copy(pPix[pBase+row*pStride:pBase+row*pStride+rowBytes], sPix[sBase+row*sStride:sBase+row*sStride+rowBytes])
	}
}

func unpackTileRGB(dst *image.RGBA, x0, y0, tw, th int, src []byte) {
	stride := dst.Stride
	pix := dst.Pix
	baseOff := (y0-dst.Rect.Min.Y)*stride + (x0-dst.Rect.Min.X)*4
	rowRGBA := tw * 4
	rowRGB := tw * 3
	for row := 0; row < th; row++ {
		line := pix[baseOff+row*stride : baseOff+row*stride+rowRGBA]
		sLine := src[row*rowRGB : (row+1)*rowRGB]
		simdimg.UnpackRGBRow(line, sLine, tw)
	}
}

func toRGBAImage(src image.Image) *image.RGBA {
	if rgba, ok := src.(*image.RGBA); ok && rgba.Rect.Min.X == 0 && rgba.Rect.Min.Y == 0 {
		return rgba
	}
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	blitDecodedImageToRGBA(dst, 0, 0, src)
	return dst
}
