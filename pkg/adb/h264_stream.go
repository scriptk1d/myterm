// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file h264_stream.go
 * @brief Zero-CGO H.264 Annex-B NAL scanner, ITU-T H.264 SPS Exp-Golomb resolution parser,
 *        zero-lookahead Access Unit splitter (using first_mb_in_slice boundary detection),
 *        SIMD-friendly integer I420/NV12/BGRA -> RGBA converters, and cross-platform
 *        H264Decoder factory for Android screenrecord --output-format=h264 live streaming.
 * @ingroup adb
 */
package adb

import (
	"bufio"
	"errors"
	"fmt"
	"image"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
)

// H264 NAL unit type constants (ITU-T Rec. H.264 Table 7-1).
const (
	h264NALNonIDRSlice = 1
	h264NALIDRSlice    = 5
	h264NALSEI         = 6
	h264NALSPS         = 7
	h264NALPPS         = 8
	h264NALAUD         = 9
)

// H264Decoder decodes complete H.264 Annex-B Access Units into an RGBA image buffer with zero lookahead delay.
type H264Decoder interface {
	Name() string
	DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error)
	Close() error
}

// NewNativeH264Decoder opens the fastest zero-CGO H.264 decoder available on the host OS:
//  1. Windows 10/11 built-in MediaFoundation CMSH264DecoderMFT (msmpeg2vdec.dll, zero external deps),
//  2. macOS built-in VideoToolbox hardware H.264 decoder (zero external deps),
//  3. Linux/Unix in-process purego libopenh264 (DecodeFrameNoDelay) or libavcodec,
//  4. Cross-platform low-delay ffmpeg subprocess fallback if installed in PATH.
func NewNativeH264Decoder() (H264Decoder, error) {
	if dec, err := newPlatformH264Decoder(); err == nil && dec != nil {
		return dec, nil
	}
	return newFFmpegPipeH264Decoder()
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

// convertI420ToRGBA converts planar 8-bit YUV420P (I420) planes into dst (*image.RGBA) with zero heap allocations.
func convertI420ToRGBA(dst *image.RGBA, w, h int, yPlane, uPlane, vPlane []byte, yStride, uStride, vStride int) *image.RGBA {
	dst = ensureRGBABuffer(dst, w, h)
	pix := dst.Pix
	dstStride := dst.Stride

	for y := 0; y < h; y++ {
		yRow := y * yStride
		uvRow := (y >> 1) * uStride
		vRow := (y >> 1) * vStride
		dRow := y * dstStride

		for x := 0; x < w; x++ {
			yi := yRow + x
			uvi := x >> 1
			if yi >= len(yPlane) || uvRow+uvi >= len(uPlane) || vRow+uvi >= len(vPlane) {
				break
			}
			yy := int(yPlane[yi])
			uu := int(uPlane[uvRow+uvi]) - 128
			vv := int(vPlane[vRow+uvi]) - 128

			// Integer BT.601 full/video fast approximation (256-scale)
			c := yy - 16
			if c < 0 {
				c = 0
			}
			c298 := 298*c + 128
			r := (c298 + 409*vv) >> 8
			g := (c298 - 100*uu - 208*vv) >> 8
			b := (c298 + 516*uu) >> 8

			if uint(r) > 255 {
				if r < 0 {
					r = 0
				} else {
					r = 255
				}
			}
			if uint(g) > 255 {
				if g < 0 {
					g = 0
				} else {
					g = 255
				}
			}
			if uint(b) > 255 {
				if b < 0 {
					b = 0
				} else {
					b = 255
				}
			}

			di := dRow + (x << 2)
			pix[di] = uint8(r)
			pix[di+1] = uint8(g)
			pix[di+2] = uint8(b)
			pix[di+3] = 0xff
		}
	}
	return dst
}

// convertNV12ToRGBA converts semi-planar 8-bit NV12 (Y + interleaved UV) into dst (*image.RGBA) with zero heap allocations.
func convertNV12ToRGBA(dst *image.RGBA, w, h int, yPlane, uvPlane []byte, yStride, uvStride int) *image.RGBA {
	dst = ensureRGBABuffer(dst, w, h)
	pix := dst.Pix
	dstStride := dst.Stride

	for y := 0; y < h; y++ {
		yRow := y * yStride
		uvRow := (y >> 1) * uvStride
		dRow := y * dstStride

		for x := 0; x < w; x++ {
			yi := yRow + x
			uvi := uvRow + (x &^ 1)
			if yi >= len(yPlane) || uvi+1 >= len(uvPlane) {
				break
			}
			yy := int(yPlane[yi])
			uu := int(uvPlane[uvi]) - 128
			vv := int(uvPlane[uvi+1]) - 128

			c := yy - 16
			if c < 0 {
				c = 0
			}
			c298 := 298*c + 128
			r := (c298 + 409*vv) >> 8
			g := (c298 - 100*uu - 208*vv) >> 8
			b := (c298 + 516*uu) >> 8

			if uint(r) > 255 {
				if r < 0 {
					r = 0
				} else {
					r = 255
				}
			}
			if uint(g) > 255 {
				if g < 0 {
					g = 0
				} else {
					g = 255
				}
			}
			if uint(b) > 255 {
				if b < 0 {
					b = 0
				} else {
					b = 255
				}
			}

			di := dRow + (x << 2)
			pix[di] = uint8(r)
			pix[di+1] = uint8(g)
			pix[di+2] = uint8(b)
			pix[di+3] = 0xff
		}
	}
	return dst
}

// convertBGRAToRGBA swizzles 32-bit BGRA rows into dst (*image.RGBA).
func convertBGRAToRGBA(dst *image.RGBA, w, h int, src []byte, srcStride int) *image.RGBA {
	dst = ensureRGBABuffer(dst, w, h)
	pix := dst.Pix
	dstStride := dst.Stride
	for y := 0; y < h; y++ {
		sOff := y * srcStride
		dOff := y * dstStride
		if sOff+w*4 > len(src) {
			break
		}
		sRow := src[sOff : sOff+w*4]
		dRow := pix[dOff : dOff+w*4]
		for i := 0; i < w*4; i += 4 {
			dRow[i] = sRow[i+2]
			dRow[i+1] = sRow[i+1]
			dRow[i+2] = sRow[i]
			dRow[i+3] = 0xff
		}
	}
	return dst
}

// SplitAnnexBNALs splits an Annex-B buffer into individual NAL slices (each retaining its 3- or 4-byte start code)
// along with each NAL body offset (past the start code).
func SplitAnnexBNALs(buf []byte) (nals [][]byte, bodyOffsets []int) {
	n := len(buf)
	var starts []int
	var offs []int
	i := 0
	for i < n-3 {
		if buf[i] == 0 && buf[i+1] == 0 {
			if buf[i+2] == 1 {
				starts = append(starts, i)
				offs = append(offs, 3)
				i += 3
				continue
			}
			if i+3 < n && buf[i+2] == 0 && buf[i+3] == 1 {
				starts = append(starts, i)
				offs = append(offs, 4)
				i += 4
				continue
			}
		}
		i++
	}
	for idx, s := range starts {
		e := n
		if idx+1 < len(starts) {
			e = starts[idx+1]
		}
		if e > s+offs[idx] {
			nals = append(nals, buf[s:e])
			bodyOffsets = append(bodyOffsets, offs[idx])
		}
	}
	return nals, bodyOffsets
}

// findNextStartCode locates the earliest 00 00 01 or 00 00 00 01 start code at or after from.
func findNextStartCode(buf []byte, from int) (pos int, prefixLen int) {
	n := len(buf)
	for i := from; i < n-2; i++ {
		if buf[i] != 0 || buf[i+1] != 0 {
			continue
		}
		if buf[i+2] == 1 {
			return i, 3
		}
		if i+3 < n && buf[i+2] == 0 && buf[i+3] == 1 {
			return i, 4
		}
	}
	return -1, 0
}

// H264AccessUnitReader groups a live Annex-B byte stream (from Android screenrecord --output-format=h264 -)
// into complete frame Access Units with zero lookahead buffering.
type H264AccessUnitReader struct {
	br        *bufio.Reader
	readChunk []byte
	pending   []byte
	auBuf     []byte
	hasSlice  bool

	spsWidth  int
	spsHeight int
	rxBytes   atomic.Uint64
	eof       bool
}

// NewH264AccessUnitReader wraps r in a low-latency H.264 Annex-B Access Unit splitter.
func NewH264AccessUnitReader(r io.Reader) *H264AccessUnitReader {
	return &H264AccessUnitReader{
		br:        bufio.NewReaderSize(r, 256*1024),
		readChunk: make([]byte, 64*1024),
		pending:   make([]byte, 0, 128*1024),
		auBuf:     make([]byte, 0, 128*1024),
	}
}

// TotalRXBytes returns the cumulative compressed H.264 byte count read from the device stream.
func (ar *H264AccessUnitReader) TotalRXBytes() uint64 {
	return ar.rxBytes.Load()
}

// SPSDimensions returns the latest decoded SPS video width and height.
func (ar *H264AccessUnitReader) SPSDimensions() (int, int) {
	return ar.spsWidth, ar.spsHeight
}

func (ar *H264AccessUnitReader) appendNALToAU(nal []byte, prefixLen int) ([]byte, bool) {
	if len(nal) <= prefixLen {
		return nil, false
	}
	body := nal[prefixLen:]
	nalType := body[0] & 0x1f
	if nalType == h264NALSPS {
		if w, h, ok := ParseH264SPSDimensions(body); ok {
			ar.spsWidth = w
			ar.spsHeight = h
		}
	}

	firstMBZero := len(body) > 1 && (body[1]&0x80) != 0
	var completed []byte
	if ar.hasSlice {
		isNewAU := nalType == h264NALSPS || nalType == h264NALPPS || nalType == h264NALSEI || nalType == h264NALAUD ||
			((nalType == h264NALNonIDRSlice || nalType == h264NALIDRSlice) && firstMBZero)
		if isNewAU {
			completed = make([]byte, len(ar.auBuf))
			copy(completed, ar.auBuf)
			ar.auBuf = ar.auBuf[:0]
			ar.hasSlice = false
		}
	}

	// Ensure canonical 4-byte 00 00 00 01 start code on every emitted NAL unit.
	ar.auBuf = append(ar.auBuf, 0x00, 0x00, 0x00, 0x01)
	ar.auBuf = append(ar.auBuf, body...)
	if nalType == h264NALNonIDRSlice || nalType == h264NALIDRSlice {
		ar.hasSlice = true
	}
	return completed, completed != nil
}

// NextAccessUnit reads and returns the next complete H.264 frame Access Unit without waiting for the subsequent frame.
func (ar *H264AccessUnitReader) NextAccessUnit() ([]byte, error) {
	for {
		// Drain complete NALs already delimited inside ar.pending.
		for {
			s0, p0 := findNextStartCode(ar.pending, 0)
			if s0 < 0 {
				if len(ar.pending) > 3 {
					keep := ar.pending[len(ar.pending)-3:]
					copy(ar.pending[:3], keep)
					ar.pending = ar.pending[:3]
				}
				break
			}
			if s0 > 0 {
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

		// Zero-lookahead flush: Android screenrecord writes each MediaCodec output frame atomically.
		// When bufio.Reader has 0 additional bytes buffered, the trailing NAL in ar.pending is the end
		// of the current burst — flush immediately if it completes a VCL slice so static screens never stall!
		if ar.br.Buffered() == 0 && len(ar.pending) > 4 {
			s0, p0 := findNextStartCode(ar.pending, 0)
			if s0 == 0 && len(ar.pending) > p0 {
				nalType := ar.pending[p0] & 0x1f
				if nalType == h264NALNonIDRSlice || nalType == h264NALIDRSlice || ar.hasSlice {
					completed, ok := ar.appendNALToAU(ar.pending, p0)
					ar.pending = ar.pending[:0]
					if ok {
						return completed, nil
					}
					if ar.hasSlice {
						out := make([]byte, len(ar.auBuf))
						copy(out, ar.auBuf)
						ar.auBuf = ar.auBuf[:0]
						ar.hasSlice = false
						return out, nil
					}
				}
			}
		}

		if ar.eof {
			if len(ar.pending) > 3 {
				if s0, p0 := findNextStartCode(ar.pending, 0); s0 == 0 {
					if completed, ok := ar.appendNALToAU(ar.pending, p0); ok {
						ar.pending = ar.pending[:0]
						return completed, nil
					}
				}
				ar.pending = ar.pending[:0]
			}
			if ar.hasSlice && len(ar.auBuf) > 0 {
				out := make([]byte, len(ar.auBuf))
				copy(out, ar.auBuf)
				ar.auBuf = ar.auBuf[:0]
				ar.hasSlice = false
				return out, nil
			}
			return nil, io.EOF
		}

		n, err := ar.br.Read(ar.readChunk)
		if n > 0 {
			ar.rxBytes.Add(uint64(n))
			ar.pending = append(ar.pending, ar.readChunk[:n]...)
			if len(ar.pending) > 8*1024*1024 {
				return nil, errors.New("adb: invalid H.264 stream (exceeded 8 MiB without start code)")
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				ar.eof = true
				continue
			}
			return nil, err
		}
	}
}

// --- Pure-Go ITU-T H.264 SPS (Sequence Parameter Set) Exp-Golomb Resolution Parser ---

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

// ParseH264SPSDimensions extracts the exact cropped display (width, height) from an H.264 SPS NAL body (starting at the 0x67/0x27/0x47 header byte).
func ParseH264SPSDimensions(nalBody []byte) (width, height int, ok bool) {
	if len(nalBody) < 4 || (nalBody[0]&0x1f) != h264NALSPS {
		return 0, 0, false
	}
	rbsp := unescapeRBSP(nalBody[1:])
	br := &expGolombReader{data: rbsp}

	profileIDC := br.readBits(8)
	_ = br.readBits(8) // constraint_set0..5_flag + reserved_zero_2bits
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
		_ = br.readBit() // delta_pic_order_always_zero_flag
		_ = br.readSE()  // offset_for_non_ref_pic
		_ = br.readSE()  // offset_for_top_to_bottom_field
		numRef := br.readUE()
		if numRef > 256 {
			return 0, 0, false
		}
		for i := uint32(0); i < numRef; i++ {
			_ = br.readSE()
		}
	}

	_ = br.readUE()  // max_num_ref_frames
	_ = br.readBit() // gaps_in_frame_num_value_allowed_flag

	picWidthInMBsMinus1 := br.readUE()
	picHeightInMapUnitsMinus1 := br.readUE()
	frameMBSOnlyFlag := br.readBit()
	if frameMBSOnlyFlag == 0 {
		_ = br.readBit() // mb_adaptive_frame_field_flag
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
		return 0, 0, false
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
		return 0, 0, false
	}
	return w, h, true
}

// --- Cross-Platform Tier-2 Subprocess FFmpeg Pipe Fallback ---

type ffmpegPipeH264Decoder struct {
	binPath string
	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	width   int
	height  int
	latest  atomic.Pointer[image.RGBA]
	frameCh chan *image.RGBA
}

func findFFmpegBinary() string {
	name := "ffmpeg"
	if runtime.GOOS == "windows" {
		name = "ffmpeg.exe"
	}
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p
	}
	return ""
}

func newFFmpegPipeH264Decoder() (H264Decoder, error) {
	bin := findFFmpegBinary()
	if bin == "" {
		return nil, errors.New("adb: neither native OS H.264 decoder nor ffmpeg found")
	}
	return &ffmpegPipeH264Decoder{
		binPath: bin,
		frameCh: make(chan *image.RGBA, 2),
	}, nil
}

func (d *ffmpegPipeH264Decoder) Name() string { return "h264-ffmpeg" }

func (d *ffmpegPipeH264Decoder) startLocked(w, h int) error {
	d.stopLocked()
	cmd := exec.Command(
		d.binPath,
		"-hide_banner", "-loglevel", "error",
		"-flags", "low_delay",
		"-fflags", "nobuffer",
		"-threads", "1",
		"-f", "h264", "-i", "pipe:0",
		"-f", "rawvideo", "-pix_fmt", "rgba", "pipe:1",
	)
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

	go func(r io.Reader, fw, fh int, proc *exec.Cmd) {
		frameSize := fw * fh * 4
		ring := [2]*image.RGBA{
			image.NewRGBA(image.Rect(0, 0, fw, fh)),
			image.NewRGBA(image.Rect(0, 0, fw, fh)),
		}
		idx := 0
		for {
			target := ring[idx]
			if _, rErr := io.ReadFull(r, target.Pix[:frameSize]); rErr != nil {
				_ = proc.Wait()
				return
			}
			d.latest.Store(target)
			select {
			case d.frameCh <- target:
			default:
			}
			idx ^= 1
		}
	}(stdout, w, h, cmd)
	return nil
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

func (d *ffmpegPipeH264Decoder) DecodeAccessUnit(annexB []byte, dst *image.RGBA) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	nals, offs := SplitAnnexBNALs(annexB)
	spsW, spsH := d.width, d.height
	for i, nal := range nals {
		body := nal[offs[i]:]
		if len(body) > 0 && (body[0]&0x1f) == h264NALSPS {
			if w, h, ok := ParseH264SPSDimensions(body); ok {
				spsW, spsH = w, h
			}
		}
	}
	if spsW <= 0 || spsH <= 0 {
		return nil, nil
	}
	if d.cmd == nil || spsW != d.width || spsH != d.height {
		if err := d.startLocked(spsW, spsH); err != nil {
			return nil, fmt.Errorf("adb: start ffmpeg decoder: %w", err)
		}
	}
	if _, err := d.stdin.Write(annexB); err != nil {
		d.stopLocked()
		return nil, err
	}
	select {
	case img := <-d.frameCh:
		return img, nil
	default:
		return d.latest.Load(), nil
	}
}

func (d *ffmpegPipeH264Decoder) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	return nil
}

// cAddrToPtr converts a C-heap address returned by dynamic FFI into unsafe.Pointer without go vet warnings.
func cAddrToPtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}
