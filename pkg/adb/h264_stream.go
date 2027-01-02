// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file h264_stream.go
 * @brief Zero-CGO H.264 Annex-B NAL scanner, ITU-T H.264 SPS Exp-Golomb resolution parser
 *        and spec-compliant zero-reorder VUI bitstream-restriction injector, burst-safe Access Unit
 *        splitter (preventing TCP/USB mid-NAL truncation while capturing non-NAL device diagnostics),
 *        hardware-SIMD (`AVX2`/`SSSE3`/`NEON`) multi-core I420/NV12/BGRA -> RGBA converters, and
 *        cross-platform H264Decoder factory (in-process OS decoders + low-delay ffmpeg and GStreamer fallbacks).
 * @ingroup adb
 */
package adb

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"myterm/pkg/simdimg"
	"myterm/pkg/sysfallback"
)

// H264 NAL unit type constants (ITU-T Rec. H.264 Table 7-1).
const (
	h264NALNonIDRSlice = 1
	h264NALIDRSlice    = 5
	h264NALSEI         = 6
	h264NALSPS         = 7
	h264NALPPS         = 8
	h264NALAUD         = 9

	// h264BurstIdleFlush is the quiet gap with zero incoming TCP/USB bytes required
	// before flushing the trailing NAL of a burst when no next start code has arrived yet.
	// Mid-frame USB/TCP segments arrive within <1ms of each other, whereas a static Android
	// screen goes silent after fflush(rawFp), avoiding mid-slice truncation at 60-120 Hz.
	h264BurstIdleFlush = 10 * time.Millisecond

	// ITU-T Rec. H.264 Annex E.2.1 restricts log2_max_mv_length_{horizontal,vertical} to 0..15.
	// Table A-1 max vertical MV across all levels is [-512, +511.75] luma samples (2^11 qpel = 11),
	// and max horizontal MV is 2^13 qpel (13). Using 11..13 satisfies strict decoders such as OpenH264.
	h264DefaultLog2MaxMVHoriz = 13
	h264DefaultLog2MaxMVVert  = 11
	h264MaxAllowedLog2MVLen   = 15
)

var h264TrailingAUD = []byte{0x00, 0x00, 0x00, 0x01, 0x09, 0xf0}

// H264Decoder decodes complete H.264 Annex-B Access Units into an RGBA image buffer with zero lookahead delay.
type H264Decoder interface {
	Name() string
	DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error)
	Close() error
}

// NewNativeH264Decoder opens the fastest zero-CGO H.264 decoder available on the host OS:
//  1. Windows 10/11 built-in MediaFoundation CMSH264DecoderMFT (msmpeg2vdec.dll, zero external deps),
//  2. macOS built-in VideoToolbox hardware H.264 decoder (zero external deps),
//  3. Linux/Unix in-process purego libavcodec or libopenh264,
//  4. Cross-platform low-delay ffmpeg or GStreamer subprocess fallback if installed.
func NewNativeH264Decoder() (H264Decoder, error) {
	var errs []string
	if dec, err := newPlatformH264Decoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, err.Error())
	}
	if dec, err := NewFallbackFFmpegH264Decoder(); err == nil && dec != nil {
		return dec, nil
	} else if err != nil {
		errs = append(errs, err.Error())
	}
	return nil, fmt.Errorf("adb: no H.264 decoder available (%s)", strings.Join(errs, "; "))
}

// NewFallbackFFmpegH264Decoder explicitly opens a subprocess H.264 pipe decoder (preferring low-delay
// ffmpeg, and falling back to GStreamer gst-launch-1.0 hardware/software decodebin on Linux/Unix).
func NewFallbackFFmpegH264Decoder() (H264Decoder, error) {
	if dec, err := newFFmpegPipeH264Decoder(); err == nil && dec != nil {
		return dec, nil
	}
	if runtime.GOOS != "windows" {
		if dec, err := newGStreamerPipeH264Decoder(); err == nil && dec != nil {
			return dec, nil
		}
	}
	return nil, errors.New("adb: neither ffmpeg nor gst-launch-1.0 H.264 decoder binary found")
}

// HasNativeH264Decoder reports whether the current workstation can decode H.264 screenrecord streams.
func HasNativeH264Decoder() bool {
	dec, err := NewNativeH264Decoder()
	if err != nil || dec == nil {
		return false
	}
	_ = dec.Close()
	return true
}

func ensureRGBABuffer(dst *image.RGBA, w, h int) *image.RGBA {
	if w <= 0 || h <= 0 {
		return dst
	}
	if dst != nil && dst.Bounds().Dx() == w && dst.Bounds().Dy() == h && dst.Stride == w*4 && len(dst.Pix) >= w*h*4 {
		return dst
	}
	return image.NewRGBA(image.Rect(0, 0, w, h))
}

// convertI420ToRGBA converts planar 8-bit YUV420P (I420) planes into dst (*image.RGBA) using hardware SIMD
// (`AVX2` on amd64) and multi-core even-row striping with zero steady-state heap allocations.
func convertI420ToRGBA(dst *image.RGBA, w, h int, yPlane, uPlane, vPlane []byte, yStride, uStride, vStride int) *image.RGBA {
	return simdimg.ConvertI420ToRGBA(dst, w, h, yPlane, uPlane, vPlane, yStride, uStride, vStride)
}

// convertNV12ToRGBA converts semi-planar 8-bit NV12 (Y + interleaved UV) into dst (*image.RGBA) using hardware SIMD
// (`AVX2` on amd64) and multi-core even-row striping with zero steady-state heap allocations.
func convertNV12ToRGBA(dst *image.RGBA, w, h int, yPlane, uvPlane []byte, yStride, uvStride int) *image.RGBA {
	return simdimg.ConvertNV12ToRGBA(dst, w, h, yPlane, uvPlane, yStride, uvStride)
}

// convertBGRAToRGBA swizzles 32-bit BGRA rows into dst (*image.RGBA) using hardware SIMD (`AVX2`/`SSSE3`/`NEON`)
// and multi-core row striping.
func convertBGRAToRGBA(dst *image.RGBA, w, h int, src []byte, srcStride int) *image.RGBA {
	dst = ensureRGBABuffer(dst, w, h)
	if w <= 0 || h <= 0 || len(src) < w*4 {
		return dst
	}
	if srcStride >= w*4 && len(src) >= (h-1)*srcStride+w*4 {
		return simdimg.ConvertBGRAStrideRectToRGBA(dst, src, w, h, srcStride, image.Rect(0, 0, w, h))
	}
	pix := dst.Pix
	dstStride := dst.Stride
	for y := 0; y < h; y++ {
		sOff := y * srcStride
		dOff := y * dstStride
		if sOff+w*4 > len(src) || dOff+w*4 > len(pix) {
			break
		}
		simdimg.ConvertBGRAToRGBAOpaque(pix[dOff:dOff+w*4], src[sOff:sOff+w*4], w)
	}
	return dst
}

// ForEachAnnexBNAL iterates over every Annex-B NAL unit inside buf with zero slice allocations.
// Each callback receives nal (including its 3- or 4-byte start code) and bodyOffset (3 or 4).
func ForEachAnnexBNAL(buf []byte, fn func(nal []byte, bodyOffset int) bool) {
	s0, p0 := findNextStartCode(buf, 0)
	if s0 < 0 {
		return
	}
	for s0 >= 0 {
		s1, p1 := findNextStartCode(buf, s0+p0)
		end := len(buf)
		if s1 >= 0 {
			end = s1
		}
		if end > s0+p0 {
			if !fn(buf[s0:end], p0) {
				return
			}
		}
		s0, p0 = s1, p1
	}
}

// SplitAnnexBNALs splits an Annex-B buffer into individual NAL slices (each retaining its 3- or 4-byte start code)
// along with each NAL body offset (past the start code).
func SplitAnnexBNALs(buf []byte) (nals [][]byte, bodyOffsets []int) {
	ForEachAnnexBNAL(buf, func(nal []byte, bodyOffset int) bool {
		nals = append(nals, nal)
		bodyOffsets = append(bodyOffsets, bodyOffset)
		return true
	})
	return nals, bodyOffsets
}

// findNextStartCode locates the earliest 00 00 01 or 00 00 00 01 start code at or after from.
func findNextStartCode(buf []byte, from int) (pos int, prefixLen int) {
	if from < 0 {
		from = 0
	}
	n := len(buf)
	for i := from; i < n-2; {
		idx := bytes.IndexByte(buf[i:n-2], 0)
		if idx < 0 {
			return -1, 0
		}
		i += idx
		if buf[i+1] != 0 {
			i += 2
			continue
		}
		if buf[i+2] == 1 {
			if i > from && buf[i-1] == 0 {
				return i - 1, 4
			}
			return i, 3
		}
		if i+3 < n && buf[i+2] == 0 && buf[i+3] == 1 {
			return i, 4
		}
		i++
	}
	return -1, 0
}

type h264StreamChunk struct {
	data []byte
	err  error
}

// H264AccessUnitReader groups a live Annex-B byte stream (from Android screenrecord --output-format=h264 -)
// into complete frame Access Units without truncating multi-segment NALs across TCP/USB reads, while
// retaining any leading non-NAL error output emitted by the device binary.
type H264AccessUnitReader struct {
	r         io.Reader
	chunkCh   chan h264StreamChunk
	poolCh    chan []byte
	stopCh    chan struct{}
	closeOnce sync.Once

	pending   []byte
	auBuf     []byte
	emitRing  [2][]byte
	emitIdx   int
	hasSlice  bool
	hasAUD    bool
	gotAnyNAL bool
	readErr   error
	eof       bool

	spsMu         sync.RWMutex
	spsWidth      int
	spsHeight     int
	diagMu        sync.Mutex
	diagBuf       []byte
	eofAtomic     atomic.Bool
	rxBytes       atomic.Uint64
	readBlockedAt atomic.Int64
}

// NewH264AccessUnitReader wraps r in a burst-safe, low-latency H.264 Annex-B Access Unit splitter.
func NewH264AccessUnitReader(r io.Reader) *H264AccessUnitReader {
	ar := &H264AccessUnitReader{
		r:       r,
		chunkCh: make(chan h264StreamChunk, 32),
		poolCh:  make(chan []byte, 32),
		stopCh:  make(chan struct{}),
		pending: make([]byte, 0, 256*1024),
		auBuf:   make([]byte, 0, 256*1024),
		emitRing: [2][]byte{
			make([]byte, 0, 256*1024),
			make([]byte, 0, 256*1024),
		},
	}
	go ar.readLoop()
	return ar
}

func (ar *H264AccessUnitReader) readLoop() {
	defer func() {
		ar.eofAtomic.Store(true)
		close(ar.chunkCh)
	}()
	for {
		select {
		case <-ar.stopCh:
			return
		default:
		}
		var buf []byte
		select {
		case buf = <-ar.poolCh:
			buf = buf[:cap(buf)]
		default:
			buf = make([]byte, 64*1024)
		}
		ar.readBlockedAt.Store(time.Now().UnixNano())
		n, err := ar.r.Read(buf)
		ar.readBlockedAt.Store(0)
		if n > 0 {
			ar.rxBytes.Add(uint64(n))
			select {
			case ar.chunkCh <- h264StreamChunk{data: buf[:n]}:
			case <-ar.stopCh:
				return
			}
		} else {
			select {
			case ar.poolCh <- buf:
			default:
			}
		}
		if err != nil {
			ar.eofAtomic.Store(true)
			select {
			case ar.chunkCh <- h264StreamChunk{err: err}:
			case <-ar.stopCh:
			}
			return
		}
	}
}

// Close stops the background chunk reader if the caller abandons the stream early.
func (ar *H264AccessUnitReader) Close() error {
	ar.closeOnce.Do(func() {
		close(ar.stopCh)
	})
	return nil
}

func (ar *H264AccessUnitReader) recycleChunk(b []byte) {
	if cap(b) >= 16*1024 {
		select {
		case ar.poolCh <- b[:cap(b)]:
		default:
		}
	}
}

// TotalRXBytes returns the cumulative compressed H.264 byte count read from the device stream.
func (ar *H264AccessUnitReader) TotalRXBytes() uint64 {
	return ar.rxBytes.Load()
}

// IsEOF reports whether the underlying device stream has closed or errored.
func (ar *H264AccessUnitReader) IsEOF() bool {
	return ar.eofAtomic.Load()
}

// SPSDimensions returns the latest decoded SPS video width and height thread-safely.
func (ar *H264AccessUnitReader) SPSDimensions() (int, int) {
	ar.spsMu.RLock()
	w, h := ar.spsWidth, ar.spsHeight
	ar.spsMu.RUnlock()
	return w, h
}

func (ar *H264AccessUnitReader) recordLeadingDiagnostic(raw []byte) {
	if len(raw) == 0 || ar.gotAnyNAL {
		return
	}
	ar.diagMu.Lock()
	rem := 512 - len(ar.diagBuf)
	if rem > 0 {
		if len(raw) > rem {
			raw = raw[:rem]
		}
		ar.diagBuf = append(ar.diagBuf, raw...)
	}
	ar.diagMu.Unlock()
}

// DiagnosticText returns any printable error text printed by the remote `screenrecord` binary before Annex-B output.
func (ar *H264AccessUnitReader) DiagnosticText() string {
	ar.diagMu.Lock()
	raw := append([]byte(nil), ar.diagBuf...)
	ar.diagMu.Unlock()
	if len(raw) == 0 {
		return ""
	}
	var sb strings.Builder
	lastSpace := true
	for _, b := range raw {
		switch {
		case b >= 0x20 && b <= 0x7e:
			sb.WriteByte(b)
			lastSpace = b == ' '
		case b == '\n' || b == '\r' || b == '\t':
			if !lastSpace {
				sb.WriteByte(' ')
				lastSpace = true
			}
		}
		if sb.Len() >= 240 {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func (ar *H264AccessUnitReader) finalizeCurrentAU() []byte {
	if !ar.hasAUD {
		ar.auBuf = append(ar.auBuf, h264TrailingAUD...)
	}
	dst := ar.emitRing[ar.emitIdx][:0]
	dst = append(dst, ar.auBuf...)
	ar.emitRing[ar.emitIdx] = dst
	ar.emitIdx ^= 1
	ar.auBuf = ar.auBuf[:0]
	ar.hasSlice = false
	ar.hasAUD = false
	return dst
}

func (ar *H264AccessUnitReader) appendNALToAU(nal []byte, prefixLen int) ([]byte, bool) {
	if len(nal) <= prefixLen {
		return nil, false
	}
	ar.gotAnyNAL = true
	body := nal[prefixLen:]
	nalType := body[0] & 0x1f
	if nalType == h264NALSPS {
		if w, h, ok := ParseH264SPSDimensions(body); ok {
			ar.spsMu.Lock()
			ar.spsWidth = w
			ar.spsHeight = h
			ar.spsMu.Unlock()
		}
		// Inject spec-compliant VUI bitstream_restriction (max_num_reorder_frames=0) so High/Main profile
		// streams without B-frames emit Frame #1 immediately on every OS H.264 decoder.
		body = PatchH264SPSZeroReorderVUI(body)
	}

	firstMBZero := len(body) > 1 && (body[1]&0x80) != 0
	var completed []byte
	if ar.hasSlice {
		isNewAU := nalType == h264NALSPS || nalType == h264NALPPS || nalType == h264NALSEI || nalType == h264NALAUD ||
			((nalType == h264NALNonIDRSlice || nalType == h264NALIDRSlice) && firstMBZero)
		if isNewAU {
			completed = ar.finalizeCurrentAU()
		}
	}

	// Skip input AUD before slice if we inject canonical trailing AUDs, or preserve cleanly.
	if nalType == h264NALAUD && !ar.hasSlice && len(ar.auBuf) == 0 {
		return completed, completed != nil
	}

	ar.auBuf = append(ar.auBuf, 0x00, 0x00, 0x00, 0x01)
	ar.auBuf = append(ar.auBuf, body...)
	if nalType == h264NALNonIDRSlice || nalType == h264NALIDRSlice {
		ar.hasSlice = true
		ar.hasAUD = false
	} else if nalType == h264NALAUD {
		ar.hasAUD = true
	}
	return completed, completed != nil
}

func (ar *H264AccessUnitReader) absorbChunk(ch h264StreamChunk, ok bool) error {
	if !ok {
		ar.eof = true
		ar.eofAtomic.Store(true)
		return nil
	}
	if len(ch.data) > 0 {
		ar.pending = append(ar.pending, ch.data...)
		ar.recycleChunk(ch.data)
		if len(ar.pending) > 16*1024*1024 {
			return errors.New("adb: invalid H.264 stream (exceeded 16 MiB without start code)")
		}
	}
	if ch.err != nil {
		ar.eofAtomic.Store(true)
		if errors.Is(ch.err, io.EOF) {
			ar.eof = true
		} else {
			ar.readErr = ch.err
		}
	}
	return nil
}

func (ar *H264AccessUnitReader) drainAvailableChunksNonBlocking() error {
	for !ar.eof && ar.readErr == nil {
		select {
		case ch, ok := <-ar.chunkCh:
			if err := ar.absorbChunk(ch, ok); err != nil {
				return err
			}
		default:
			return nil
		}
	}
	return nil
}

// NextAccessUnit reads and returns the next complete H.264 frame Access Unit without truncating multi-chunk NALs.
func (ar *H264AccessUnitReader) NextAccessUnit() ([]byte, error) {
	var idleTimer *time.Timer
	defer func() {
		if idleTimer != nil {
			idleTimer.Stop()
		}
	}()

	for {
		if err := ar.drainAvailableChunksNonBlocking(); err != nil {
			return nil, err
		}

		// Drain all complete start-code-delimited NALs inside ar.pending.
		for {
			s0, p0 := findNextStartCode(ar.pending, 0)
			if s0 < 0 {
				if len(ar.pending) > 3 {
					ar.recordLeadingDiagnostic(ar.pending[:len(ar.pending)-3])
					keep := ar.pending[len(ar.pending)-3:]
					copy(ar.pending[:3], keep)
					ar.pending = ar.pending[:3]
				}
				break
			}
			if s0 > 0 {
				ar.recordLeadingDiagnostic(ar.pending[:s0])
				copy(ar.pending, ar.pending[s0:])
				ar.pending = ar.pending[:len(ar.pending)-s0]
				s0 = 0
			}
			s1, _ := findNextStartCode(ar.pending, p0)
			if s1 < 0 {
				break
			}
			nal := ar.pending[:s1]
			completed, ok := ar.appendNALToAU(nal, p0)
			copy(ar.pending, ar.pending[s1:])
			ar.pending = ar.pending[:len(ar.pending)-s1]
			if ok {
				return completed, nil
			}
		}

		if ar.readErr != nil {
			if len(ar.pending) > 0 {
				ar.recordLeadingDiagnostic(ar.pending)
			}
			err := ar.readErr
			ar.readErr = nil
			return nil, err
		}

		if ar.eof {
			if len(ar.pending) > 3 {
				if s0, p0 := findNextStartCode(ar.pending, 0); s0 == 0 && len(ar.pending) > p0 {
					completed, ok := ar.appendNALToAU(ar.pending, p0)
					ar.pending = ar.pending[:0]
					if ok {
						return completed, nil
					}
				} else {
					ar.recordLeadingDiagnostic(ar.pending)
					ar.pending = ar.pending[:0]
				}
			} else if len(ar.pending) > 0 {
				ar.recordLeadingDiagnostic(ar.pending)
				ar.pending = ar.pending[:0]
			}
			if ar.hasSlice && len(ar.auBuf) > 0 {
				return ar.finalizeCurrentAU(), nil
			}
			return nil, io.EOF
		}

		// Determine if a VCL slice is currently waiting in ar.pending/ar.auBuf so an idle burst boundary can flush it.
		canFlushOnIdle := ar.hasSlice
		if !canFlushOnIdle && len(ar.pending) > 4 {
			if s0, p0 := findNextStartCode(ar.pending, 0); s0 == 0 && len(ar.pending) > p0 {
				nt := ar.pending[p0] & 0x1f
				canFlushOnIdle = nt == h264NALNonIDRSlice || nt == h264NALIDRSlice
			}
		}

		if canFlushOnIdle {
			if idleTimer == nil {
				idleTimer = time.NewTimer(h264BurstIdleFlush)
			} else {
				if !idleTimer.Stop() {
					select {
					case <-idleTimer.C:
					default:
					}
				}
				idleTimer.Reset(h264BurstIdleFlush)
			}
			select {
			case ch, ok := <-ar.chunkCh:
				if err := ar.absorbChunk(ch, ok); err != nil {
					return nil, err
				}
				continue
			case <-idleTimer.C:
				// Verify r.Read() itself has been continuously blocked for >= h264BurstIdleFlush with no queued chunks,
				// preventing false mid-NAL flushes when the Go scheduler preempts readLoop between fast chunks.
				if len(ar.chunkCh) > 0 {
					continue
				}
				blockedAt := ar.readBlockedAt.Load()
				if blockedAt == 0 || time.Since(time.Unix(0, blockedAt)) < h264BurstIdleFlush {
					continue
				}
				// Full quiet window elapsed inside r.Read() with zero new bytes: device finished flushing the frame.
				if s0, p0 := findNextStartCode(ar.pending, 0); s0 == 0 && len(ar.pending) > p0 {
					completed, ok := ar.appendNALToAU(ar.pending, p0)
					ar.pending = ar.pending[:0]
					if ok {
						return completed, nil
					}
				}
				if ar.hasSlice && len(ar.auBuf) > 0 {
					return ar.finalizeCurrentAU(), nil
				}
			}
			continue
		}

		// Otherwise block normally until the next stream chunk arrives.
		ch, ok := <-ar.chunkCh
		if err := ar.absorbChunk(ch, ok); err != nil {
			return nil, err
		}
	}
}

// --- Pure-Go ITU-T H.264 SPS Exp-Golomb Parser & Zero-Reorder VUI Patcher ---

func unescapeRBSP(nalBody []byte) []byte {
	out := make([]byte, 0, len(nalBody))
	zeros := 0
	for _, b := range nalBody {
		if zeros >= 2 && b == 0x03 {
			zeros = 0
			continue
		}
		out = append(out, b)
		if b == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

func escapeRBSP(rbsp []byte) []byte {
	out := make([]byte, 0, len(rbsp)+8)
	zeros := 0
	for _, b := range rbsp {
		if zeros == 2 && b <= 0x03 {
			out = append(out, 0x03)
			zeros = 0
		}
		out = append(out, b)
		if b == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

type expGolombReader struct {
	data   []byte
	bitPos int
	err    bool
}

func (r *expGolombReader) readBit() uint32 {
	byteIdx := r.bitPos >> 3
	if byteIdx >= len(r.data) {
		r.err = true
		return 0
	}
	shift := uint(7 - (r.bitPos & 7))
	r.bitPos++
	return uint32((r.data[byteIdx] >> shift) & 1)
}

func (r *expGolombReader) readBits(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		v = (v << 1) | r.readBit()
	}
	return v
}

func (r *expGolombReader) readUE() uint32 {
	zeros := 0
	for !r.err && zeros < 31 && r.readBit() == 0 {
		zeros++
	}
	if zeros == 0 {
		return 0
	}
	return (uint32(1) << uint(zeros)) - 1 + r.readBits(zeros)
}

func (r *expGolombReader) readSE() int32 {
	v := r.readUE()
	if v == 0 {
		return 0
	}
	mag := int32((v + 1) >> 1)
	if (v & 1) == 0 {
		return -mag
	}
	return mag
}

func (r *expGolombReader) skipScalingList(size int) {
	lastScale := int32(8)
	nextScale := int32(8)
	for j := 0; j < size && !r.err; j++ {
		if nextScale != 0 {
			delta := r.readSE()
			nextScale = (lastScale + delta + 256) % 256
		}
		if nextScale != 0 {
			lastScale = nextScale
		}
	}
}

func (r *expGolombReader) skipHRDParameters() {
	cpbCntMinus1 := r.readUE()
	if cpbCntMinus1 > 32 {
		r.err = true
		return
	}
	_ = r.readBits(4) // bit_rate_scale
	_ = r.readBits(4) // cpb_size_scale
	for i := uint32(0); i <= cpbCntMinus1 && !r.err; i++ {
		_ = r.readUE()  // bit_rate_value_minus1
		_ = r.readUE()  // cpb_size_value_minus1
		_ = r.readBit() // cbr_flag
	}
	_ = r.readBits(5) // initial_cpb_removal_delay_length_minus1
	_ = r.readBits(5) // cpb_removal_delay_length_minus1
	_ = r.readBits(5) // dpb_output_delay_length_minus1
	_ = r.readBits(5) // time_offset_length
}

type expGolombWriter struct {
	buf    []byte
	bitPos int
}

func (w *expGolombWriter) writeBit(b uint32) {
	byteIdx := w.bitPos >> 3
	if byteIdx >= len(w.buf) {
		w.buf = append(w.buf, 0)
	}
	if (b & 1) != 0 {
		shift := uint(7 - (w.bitPos & 7))
		w.buf[byteIdx] |= 1 << shift
	}
	w.bitPos++
}

func (w *expGolombWriter) writeBitsFromSlice(src []byte, numBits int) {
	fullBytes := numBits >> 3
	if (w.bitPos&7) == 0 && fullBytes > 0 {
		w.buf = append(w.buf, src[:fullBytes]...)
		w.bitPos += fullBytes << 3
	} else {
		for i := 0; i < fullBytes*8; i++ {
			b := (src[i>>3] >> uint(7-(i&7))) & 1
			w.writeBit(uint32(b))
		}
	}
	for i := fullBytes * 8; i < numBits; i++ {
		b := (src[i>>3] >> uint(7-(i&7))) & 1
		w.writeBit(uint32(b))
	}
}

func (w *expGolombWriter) writeUE(v uint32) {
	vp1 := v + 1
	bits := 0
	for tmp := vp1; tmp > 1; tmp >>= 1 {
		bits++
	}
	for i := 0; i < bits; i++ {
		w.writeBit(0)
	}
	for i := bits; i >= 0; i-- {
		w.writeBit((vp1 >> uint(i)) & 1)
	}
}

func (w *expGolombWriter) finishRBSP() []byte {
	w.writeBit(1) // rbsp_stop_one_bit
	for (w.bitPos & 7) != 0 {
		w.writeBit(0)
	}
	return w.buf
}

type parsedSPSInfo struct {
	width           int
	height          int
	maxNumRefFrames uint32
	preVUIBitPos    int
}

func parseSPSCore(rbsp []byte) (info parsedSPSInfo, br *expGolombReader, ok bool) {
	br = &expGolombReader{data: rbsp}
	profileIDC := br.readBits(8)
	_ = br.readBits(8) // constraint flags
	_ = br.readBits(8) // level_idc
	_ = br.readUE()    // seq_parameter_set_id

	chromaFormatIDC := uint32(1)
	separateColourPlane := uint32(0)

	switch profileIDC {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chromaFormatIDC = br.readUE()
		if chromaFormatIDC == 3 {
			separateColourPlane = br.readBit()
		}
		_ = br.readUE()  // bit_depth_luma_minus8
		_ = br.readUE()  // bit_depth_chroma_minus8
		_ = br.readBit() // qpprime_y_zero_transform_bypass_flag
		if br.readBit() == 1 {
			limit := 8
			if chromaFormatIDC == 3 {
				limit = 12
			}
			for i := 0; i < limit; i++ {
				if br.readBit() == 1 {
					if i < 6 {
						br.skipScalingList(16)
					} else {
						br.skipScalingList(64)
					}
				}
			}
		}
	}

	_ = br.readUE() // log2_max_frame_num_minus4
	pocType := br.readUE()
	if pocType == 0 {
		_ = br.readUE() // log2_max_pic_order_cnt_lsb_minus4
	} else if pocType == 1 {
		_ = br.readBit()
		_ = br.readSE()
		_ = br.readSE()
		numRef := br.readUE()
		if numRef > 256 {
			return parsedSPSInfo{}, nil, false
		}
		for i := uint32(0); i < numRef; i++ {
			_ = br.readSE()
		}
	}

	maxNumRefFrames := br.readUE()
	_ = br.readBit() // gaps_in_frame_num_value_allowed_flag

	picWidthInMBsMinus1 := br.readUE()
	picHeightInMapUnitsMinus1 := br.readUE()
	frameMBSOnlyFlag := br.readBit()
	if frameMBSOnlyFlag == 0 {
		_ = br.readBit()
	}
	_ = br.readBit() // direct_8x8_inference_flag

	var cropLeft, cropRight, cropTop, cropBottom uint32
	if br.readBit() == 1 {
		cropLeft = br.readUE()
		cropRight = br.readUE()
		cropTop = br.readUE()
		cropBottom = br.readUE()
	}
	if br.err {
		return parsedSPSInfo{}, nil, false
	}

	rawW := int(picWidthInMBsMinus1+1) * 16
	rawH := int(picHeightInMapUnitsMinus1+1) * 16 * int(2-frameMBSOnlyFlag)

	chromaArrayType := chromaFormatIDC
	if separateColourPlane == 1 {
		chromaArrayType = 0
	}
	cropUnitX := 1
	cropUnitY := int(2 - frameMBSOnlyFlag)
	switch chromaArrayType {
	case 1:
		cropUnitX = 2
		cropUnitY = 2 * int(2-frameMBSOnlyFlag)
	case 2:
		cropUnitX = 2
		cropUnitY = int(2 - frameMBSOnlyFlag)
	}

	w := rawW - int(cropLeft+cropRight)*cropUnitX
	h := rawH - int(cropTop+cropBottom)*cropUnitY
	if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
		return parsedSPSInfo{}, nil, false
	}
	return parsedSPSInfo{
		width:           w,
		height:          h,
		maxNumRefFrames: maxNumRefFrames,
		preVUIBitPos:    br.bitPos,
	}, br, true
}

// ParseH264SPSDimensions extracts the exact cropped display (width, height) from an H.264 SPS NAL body (starting at the 0x67/0x27/0x47 header byte).
func ParseH264SPSDimensions(nalBody []byte) (width, height int, ok bool) {
	if len(nalBody) < 4 || (nalBody[0]&0x1f) != h264NALSPS {
		return 0, 0, false
	}
	rbsp := unescapeRBSP(nalBody[1:])
	info, _, ok := parseSPSCore(rbsp)
	if !ok {
		return 0, 0, false
	}
	return info.width, info.height, true
}

// PatchH264SPSZeroReorderVUI rewrites an H.264 SPS NAL body so VUI bitstream_restriction_flag=1
// specifies max_num_reorder_frames=0 and ITU-T Annex E.2.1 compliant log2_max_mv_length_{horizontal,vertical} <= 15,
// eliminating multi-frame DPB reorder stalls on High/Main profile hardware encoders (e.g. Qualcomm c2.qti.avc.encoder)
// without triggering strict SPS validation errors in OpenH264, MediaFoundation, or GStreamer h264parse.
func PatchH264SPSZeroReorderVUI(nalBody []byte) []byte {
	if len(nalBody) < 4 || (nalBody[0]&0x1f) != h264NALSPS {
		return nalBody
	}
	rbsp := unescapeRBSP(nalBody[1:])
	info, br, ok := parseSPSCore(rbsp)
	if !ok {
		return nalBody
	}

	mvOverPic := uint32(1)
	maxBytesDenom := uint32(0)
	maxBitsDenom := uint32(0)
	mvLenHoriz := uint32(h264DefaultLog2MaxMVHoriz)
	mvLenVert := uint32(h264DefaultLog2MaxMVVert)
	maxDecBuf := info.maxNumRefFrames
	if maxDecBuf < 1 {
		maxDecBuf = 1
	}
	if maxDecBuf > 16 {
		maxDecBuf = 16
	}

	vuiPresent := br.readBit()
	if br.err {
		return nalBody
	}

	bw := &expGolombWriter{buf: make([]byte, 0, len(rbsp)+12)}
	if vuiPresent == 0 {
		bw.writeBitsFromSlice(rbsp, info.preVUIBitPos)
		bw.writeBit(1) // vui_parameters_present_flag = 1
		for i := 0; i < 8; i++ {
			bw.writeBit(0) // aspect_ratio..pic_struct all 0
		}
	} else {
		// Advance through existing VUI fields up to bitstream_restriction_flag, preserving color/range/SAR/timing/HRD.
		if br.readBit() == 1 { // aspect_ratio_info_present_flag
			idc := br.readBits(8)
			if idc == 255 {
				_ = br.readBits(16)
				_ = br.readBits(16)
			}
		}
		if br.readBit() == 1 { // overscan_info_present_flag
			_ = br.readBit()
		}
		if br.readBit() == 1 { // video_signal_type_present_flag
			_ = br.readBits(4)     // video_format(3) + video_full_range_flag(1)
			if br.readBit() == 1 { // colour_description_present_flag
				_ = br.readBits(24)
			}
		}
		if br.readBit() == 1 { // chroma_loc_info_present_flag
			_ = br.readUE()
			_ = br.readUE()
		}
		if br.readBit() == 1 { // timing_info_present_flag
			_ = br.readBits(32)
			_ = br.readBits(32)
			_ = br.readBit()
		}
		nalHRD := br.readBit()
		if nalHRD == 1 {
			br.skipHRDParameters()
		}
		vclHRD := br.readBit()
		if vclHRD == 1 {
			br.skipHRDParameters()
		}
		if nalHRD == 1 || vclHRD == 1 {
			_ = br.readBit() // low_delay_hrd_flag
		}
		_ = br.readBit() // pic_struct_present_flag
		preRestrictBitPos := br.bitPos
		if br.readBit() == 1 {
			origMVOver := br.readBit()
			origBytesDenom := br.readUE()
			origBitsDenom := br.readUE()
			origHoriz := br.readUE()
			origVert := br.readUE()
			reorder := br.readUE()
			origDecBuf := br.readUE()
			if !br.err {
				mvOverPic = origMVOver
				if origBytesDenom <= 16 {
					maxBytesDenom = origBytesDenom
				}
				if origBitsDenom <= 16 {
					maxBitsDenom = origBitsDenom
				}
				if origHoriz <= h264MaxAllowedLog2MVLen {
					mvLenHoriz = origHoriz
				}
				if origVert <= h264MaxAllowedLog2MVLen {
					mvLenVert = origVert
				}
				if origDecBuf > maxDecBuf && origDecBuf <= 16 {
					maxDecBuf = origDecBuf
				}
				if reorder == 0 && origHoriz <= h264MaxAllowedLog2MVLen && origVert <= h264MaxAllowedLog2MVLen && origDecBuf >= info.maxNumRefFrames {
					return nalBody
				}
			}
		}
		if br.err {
			return nalBody
		}
		bw.writeBitsFromSlice(rbsp, preRestrictBitPos)
	}

	// Append ITU-T H.264 compliant bitstream_restriction_flag = 1 with max_num_reorder_frames = 0.
	bw.writeBit(1)            // bitstream_restriction_flag
	bw.writeBit(mvOverPic)    // motion_vectors_over_pic_boundaries_flag
	bw.writeUE(maxBytesDenom) // max_bytes_per_pic_denom (0..16)
	bw.writeUE(maxBitsDenom)  // max_bits_per_mb_denom (0..16)
	bw.writeUE(mvLenHoriz)    // log2_max_mv_length_horizontal (0..15)
	bw.writeUE(mvLenVert)     // log2_max_mv_length_vertical (0..15)
	bw.writeUE(0)             // max_num_reorder_frames = 0 (zero reorder delay)
	bw.writeUE(maxDecBuf)     // max_dec_frame_buffering >= max_num_ref_frames

	patchedRBSP := bw.finishRBSP()
	escaped := escapeRBSP(patchedRBSP)
	out := make([]byte, 1+len(escaped))
	out[0] = nalBody[0]
	copy(out[1:], escaped)
	return out
}

// --- Cross-Platform Tier-2 Subprocess FFmpeg & GStreamer Pipe Fallbacks ---

type ffmpegPipeH264Decoder struct {
	binPath string
	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	width   int
	height  int
	hasOut  atomic.Bool
	frameCh chan *image.RGBA
}

func findExecutableCandidate(envKey string, names ...string) string {
	if envPath := strings.TrimSpace(os.Getenv(envKey)); envPath != "" {
		if st, err := os.Stat(envPath); err == nil && !st.IsDir() {
			return envPath
		}
	}
	for _, n := range names {
		if strings.ContainsRune(n, '/') || strings.ContainsRune(n, '\\') {
			if st, err := os.Stat(n); err == nil && !st.IsDir() {
				return n
			}
			continue
		}
		if p, err := exec.LookPath(n); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func findFFmpegBinary() string {
	if runtime.GOOS == "windows" {
		return findExecutableCandidate("MYTERM_FFMPEG_PATH", "ffmpeg.exe")
	}
	return findExecutableCandidate(
		"MYTERM_FFMPEG_PATH",
		"ffmpeg",
		"/usr/bin/ffmpeg",
		"/usr/local/bin/ffmpeg",
		"/opt/homebrew/bin/ffmpeg",
		"/snap/bin/ffmpeg",
	)
}

func newFFmpegPipeH264Decoder() (H264Decoder, error) {
	bin := findFFmpegBinary()
	if bin == "" {
		return nil, errors.New("adb: ffmpeg binary not found")
	}
	return &ffmpegPipeH264Decoder{
		binPath: bin,
		frameCh: make(chan *image.RGBA, 6),
	}, nil
}

func (d *ffmpegPipeH264Decoder) Name() string { return "h264-ffmpeg" }

func (d *ffmpegPipeH264Decoder) startLocked(w, h, probeBytes int) error {
	if probeBytes < 8192 {
		probeBytes = 8192
	}
	d.stopLocked()
	d.hasOut.Store(false)
	for len(d.frameCh) > 0 {
		<-d.frameCh
	}
	sliceThreads := strconv.Itoa(min(4, max(1, runtime.NumCPU()/2)))
	cmd := exec.Command(
		d.binPath,
		"-nostdin",
		"-hide_banner", "-loglevel", "error",
		"-probesize", strconv.Itoa(probeBytes),
		"-analyzeduration", "0",
		"-fpsprobesize", "0",
		"-flags", "low_delay",
		"-thread_type", "slice",
		"-threads", sliceThreads,
		"-f", "h264", "-i", "pipe:0",
		"-flush_packets", "1",
		"-f", "rawvideo", "-pix_fmt", "rgba", "pipe:1",
	)
	sysfallback.HideSubprocessWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return err
	}
	d.cmd = cmd
	d.stdin = stdin
	d.width = w
	d.height = h

	spawnRawRGBAFrameReader(stdout, w, h, cmd, &d.hasOut, d.frameCh)
	return nil
}

func spawnRawRGBAFrameReader(r io.Reader, fw, fh int, proc *exec.Cmd, hasOut *atomic.Bool, frameCh chan *image.RGBA) {
	go func() {
		frameSize := fw * fh * 4
		var ring [8]*image.RGBA
		for i := range ring {
			ring[i] = image.NewRGBA(image.Rect(0, 0, fw, fh))
		}
		idx := 0
		for {
			target := ring[idx]
			if _, rErr := io.ReadFull(r, target.Pix[:frameSize]); rErr != nil {
				_ = proc.Wait()
				return
			}
			hasOut.Store(true)
			select {
			case frameCh <- target:
			default:
				select {
				case <-frameCh:
				default:
				}
				select {
				case frameCh <- target:
				default:
				}
			}
			idx = (idx + 1) & 7
		}
	}()
}

func (d *ffmpegPipeH264Decoder) stopLocked() {
	if d.stdin != nil {
		_ = d.stdin.Close()
		d.stdin = nil
	}
	if d.cmd != nil && d.cmd.Process != nil {
		_ = d.cmd.Process.Kill()
		d.cmd = nil
	}
}

func inspectAnnexBAU(annexB []byte, prevW, prevH int) (spsW, spsH int, hasVCL, hasIDR bool) {
	spsW, spsH = prevW, prevH
	ForEachAnnexBNAL(annexB, func(nal []byte, bodyOffset int) bool {
		body := nal[bodyOffset:]
		if len(body) > 0 {
			nt := body[0] & 0x1f
			if nt == h264NALSPS {
				if w, h, ok := ParseH264SPSDimensions(body); ok {
					spsW, spsH = w, h
				}
			} else if nt == h264NALIDRSlice {
				hasVCL = true
				hasIDR = true
			} else if nt == h264NALNonIDRSlice {
				hasVCL = true
			}
		}
		return true
	})
	return spsW, spsH, hasVCL, hasIDR
}

func collectLatestPipeFrame(frameCh chan *image.RGBA, hasOut *atomic.Bool, dst *image.RGBA) *image.RGBA {
	waitDur := 120 * time.Millisecond
	if !hasOut.Load() {
		waitDur = 450 * time.Millisecond
	}
	var out *image.RGBA
	select {
	case img := <-frameCh:
		out = img
	case <-time.After(waitDur):
	}
	for len(frameCh) > 2 {
		select {
		case newer := <-frameCh:
			out = newer
		default:
		}
	}
	if out != nil && dst != nil {
		dst = ensureRGBABuffer(dst, out.Bounds().Dx(), out.Bounds().Dy())
		copy(dst.Pix, out.Pix)
		return dst
	}
	return out
}

func (d *ffmpegPipeH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	spsW, spsH, hasVCL, hasIDR := inspectAnnexBAU(annexB, d.width, d.height)
	if spsW <= 0 || spsH <= 0 {
		return nil, nil
	}
	patched := patchAnnexBAUForPipe(annexB)
	if d.cmd == nil || spsW != d.width || spsH != d.height {
		if err := d.startLocked(spsW, spsH, len(patched)+4096); err != nil {
			return nil, fmt.Errorf("adb: start ffmpeg decoder: %w", err)
		}
	}
	firstWarmup := !d.hasOut.Load() && hasIDR
	if _, err := d.stdin.Write(patched); err != nil {
		d.stopLocked()
		return nil, err
	}
	if firstWarmup {
		// Feed 1 identical IDR priming copy + 36 KiB filler so ffmpeg's avformat_find_stream_info & 1-packet demuxer
		// lookahead flush Frame #1 immediately on a motionless 1-frame static screen with 1:1 output per AU.
		_, _ = d.stdin.Write(patched)
		filler := make([]byte, 36*1024+12)
		copy(filler[0:5], []byte{0x00, 0x00, 0x00, 0x01, 0x0c})
		for i := 5; i < 5+36*1024; i++ {
			filler[i] = 0xff
		}
		filler[5+36*1024] = 0x80
		copy(filler[6+36*1024:], h264TrailingAUD)
		_, _ = d.stdin.Write(filler)
	}
	if !hasVCL {
		return nil, nil
	}
	return collectLatestPipeFrame(d.frameCh, &d.hasOut, dst), nil
}

func (d *ffmpegPipeH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	return nil
}

// gstPipeH264Decoder decodes H.264 Annex-B streams via GStreamer (`gst-launch-1.0` + `h264parse ! decodebin`),
// unlocking VA-API / Vulkan / NVDEC / V4L2 hardware and software H.264 decoders on Linux workstations (such as
// Fedora or minimal GNOME/KDE installs) where standalone `ffmpeg` or full `libavcodec` is not installed.
type gstPipeH264Decoder struct {
	binPath string
	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	width   int
	height  int
	hasOut  atomic.Bool
	frameCh chan *image.RGBA
}

func findGStreamerBinary() string {
	return findExecutableCandidate(
		"MYTERM_GST_LAUNCH_PATH",
		"gst-launch-1.0",
		"/usr/bin/gst-launch-1.0",
		"/usr/local/bin/gst-launch-1.0",
		"/opt/homebrew/bin/gst-launch-1.0",
	)
}

func newGStreamerPipeH264Decoder() (H264Decoder, error) {
	bin := findGStreamerBinary()
	if bin == "" {
		return nil, errors.New("adb: gst-launch-1.0 binary not found")
	}
	return &gstPipeH264Decoder{
		binPath: bin,
		frameCh: make(chan *image.RGBA, 6),
	}, nil
}

func (d *gstPipeH264Decoder) Name() string { return "h264-gstreamer" }

func (d *gstPipeH264Decoder) startLocked(w, h int) error {
	d.stopLocked()
	d.hasOut.Store(false)
	for len(d.frameCh) > 0 {
		<-d.frameCh
	}
	capsSpec := fmt.Sprintf("video/x-raw,format=RGBA,width=%d,height=%d", w, h)
	cmd := exec.Command(
		d.binPath,
		"-q",
		"fdsrc", "fd=0",
		"!", "h264parse",
		"!", "decodebin",
		"!", "videoconvert",
		"!", "videoscale",
		"!", capsSpec,
		"!", "fdsink", "fd=1", "sync=false",
	)
	sysfallback.HideSubprocessWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return err
	}
	d.cmd = cmd
	d.stdin = stdin
	d.width = w
	d.height = h
	spawnRawRGBAFrameReader(stdout, w, h, cmd, &d.hasOut, d.frameCh)
	return nil
}

func (d *gstPipeH264Decoder) stopLocked() {
	if d.stdin != nil {
		_ = d.stdin.Close()
		d.stdin = nil
	}
	if d.cmd != nil && d.cmd.Process != nil {
		_ = d.cmd.Process.Kill()
		d.cmd = nil
	}
}

func (d *gstPipeH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	spsW, spsH, hasVCL, hasIDR := inspectAnnexBAU(annexB, d.width, d.height)
	if spsW <= 0 || spsH <= 0 {
		return nil, nil
	}
	patched := patchAnnexBAUForPipe(annexB)
	if d.cmd == nil || spsW != d.width || spsH != d.height {
		if err := d.startLocked(spsW, spsH); err != nil {
			return nil, fmt.Errorf("adb: start gstreamer decoder: %w", err)
		}
	}
	firstWarmup := !d.hasOut.Load() && hasIDR
	if _, err := d.stdin.Write(patched); err != nil {
		d.stopLocked()
		return nil, err
	}
	if firstWarmup {
		_, _ = d.stdin.Write(patched)
	}
	if !hasVCL {
		return nil, nil
	}
	return collectLatestPipeFrame(d.frameCh, &d.hasOut, dst), nil
}

func (d *gstPipeH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	return nil
}

func patchAnnexBAUForPipe(annexB []byte) []byte {
	hasAUD := false
	needsRewrite := false
	ForEachAnnexBNAL(annexB, func(nal []byte, bodyOffset int) bool {
		if bodyOffset != 4 {
			needsRewrite = true
		}
		body := nal[bodyOffset:]
		if len(body) > 0 {
			nt := body[0] & 0x1f
			if nt == h264NALAUD {
				hasAUD = true
			} else if nt == h264NALSPS {
				patchedSPS := PatchH264SPSZeroReorderVUI(body)
				if !bytes.Equal(patchedSPS, body) {
					needsRewrite = true
				}
			}
		}
		return true
	})
	if !needsRewrite && hasAUD {
		return annexB
	}
	out := make([]byte, 0, len(annexB)+32)
	ForEachAnnexBNAL(annexB, func(nal []byte, bodyOffset int) bool {
		body := nal[bodyOffset:]
		if len(body) == 0 {
			return true
		}
		if (body[0] & 0x1f) == h264NALSPS {
			body = PatchH264SPSZeroReorderVUI(body)
		}
		out = append(out, 0x00, 0x00, 0x00, 0x01)
		out = append(out, body...)
		return true
	})
	if !hasAUD {
		out = append(out, h264TrailingAUD...)
	}
	return out
}

// cAddrToPtr converts a C-heap address returned by dynamic FFI into unsafe.Pointer without go vet warnings.
func cAddrToPtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}
