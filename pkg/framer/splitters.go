/**
 * @file splitters.go
 * @brief Stream packet splitters: idle-timeout, delimiter, fixed-length, and length-field.
 * @ingroup framer
 */
package framer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sync"
	"time"

	"myterm/pkg/protocol"
)

const defaultMaxFrameSize = 1024 * 1024 // 1 MB default safety guard

// ============================================================================
// 1. Idle-Timeout Splitter (UART / Raw TCP Silence Gap Detector)
// ============================================================================

// IdleTimeoutConfig configures silence-based inter-frame gap detection.
type IdleTimeoutConfig struct {
	Timeout      time.Duration // Inter-byte silence gap that triggers end-of-frame (e.g. 5ms)
	MaxFrameSize int           // Force-emit frame if continuous burst reaches MaxFrameSize
}

// IdleTimeoutSplitter buffers incoming stream chunks and emits a complete frame
// either when Timeout elapses without new bytes (via SetAsyncEmit) or when MaxFrameSize is reached.
type IdleTimeoutSplitter struct {
	cfg     IdleTimeoutConfig
	mu      sync.Mutex
	buf     bytes.Buffer
	timer   *time.Timer
	emitFn  func([]byte)
	closed  bool
}

var (
	_ protocol.FrameSplitter      = (*IdleTimeoutSplitter)(nil)
	_ protocol.AsyncFrameSplitter = (*IdleTimeoutSplitter)(nil)
	_ protocol.CloneableSplitter  = (*IdleTimeoutSplitter)(nil)
)

func NewIdleTimeoutSplitter(cfg IdleTimeoutConfig) (*IdleTimeoutSplitter, error) {
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("framer idle-timeout: Timeout must be positive, got %v", cfg.Timeout)
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = defaultMaxFrameSize
	}
	return &IdleTimeoutSplitter{cfg: cfg}, nil
}

func (s *IdleTimeoutSplitter) CloneSplitter() protocol.FrameSplitter {
	cloned, _ := NewIdleTimeoutSplitter(s.cfg)
	return cloned
}

func (s *IdleTimeoutSplitter) SetAsyncEmit(fn func(frame []byte)) {
	s.mu.Lock()
	s.emitFn = fn
	s.mu.Unlock()
}

func (s *IdleTimeoutSplitter) Feed(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}

	var immediate [][]byte
	remaining := chunk
	for len(remaining) > 0 {
		space := s.cfg.MaxFrameSize - s.buf.Len()
		if len(remaining) >= space {
			_, _ = s.buf.Write(remaining[:space])
			remaining = remaining[space:]

			frame := make([]byte, s.buf.Len())
			copy(frame, s.buf.Bytes())
			s.buf.Reset()
			immediate = append(immediate, frame)
		} else {
			_, _ = s.buf.Write(remaining)
			remaining = nil
		}
	}

	if s.buf.Len() > 0 {
		s.resetTimerLocked()
	} else if s.timer != nil {
		s.timer.Stop()
	}
	return immediate
}

func (s *IdleTimeoutSplitter) resetTimerLocked() {
	if s.timer == nil {
		s.timer = time.AfterFunc(s.cfg.Timeout, s.onTimeout)
		return
	}
	s.timer.Reset(s.cfg.Timeout)
}

func (s *IdleTimeoutSplitter) onTimeout() {
	s.mu.Lock()
	if s.closed || s.buf.Len() == 0 {
		s.mu.Unlock()
		return
	}
	frame := make([]byte, s.buf.Len())
	copy(frame, s.buf.Bytes())
	s.buf.Reset()
	emit := s.emitFn
	s.mu.Unlock()

	if emit != nil {
		emit(frame)
	}
}

func (s *IdleTimeoutSplitter) Flush() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.buf.Len() == 0 {
		return nil
	}
	frame := make([]byte, s.buf.Len())
	copy(frame, s.buf.Bytes())
	s.buf.Reset()
	return [][]byte{frame}
}

func (s *IdleTimeoutSplitter) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	s.buf.Reset()
	s.mu.Unlock()
	return nil
}

// ============================================================================
// 2. Delimiter Splitter (\r\n, \n, 0x00, or Custom Multi-Byte Sequence)
// ============================================================================

type DelimiterConfig struct {
	Delimiter     []byte // Non-empty delimiter sequence (e.g. []byte("\r\n") or []byte{0x7E})
	KeepDelimiter bool   // Retain trailing delimiter bytes in emitted frame
	DropEmpty     bool   // Ignore zero-length payloads between consecutive delimiters
	MaxFrameSize  int    // Safety cap before force-splitting an unterminated stream
}

type DelimiterSplitter struct {
	cfg DelimiterConfig
	mu  sync.Mutex
	buf []byte
}

var (
	_ protocol.FrameSplitter     = (*DelimiterSplitter)(nil)
	_ protocol.CloneableSplitter = (*DelimiterSplitter)(nil)
)

func NewDelimiterSplitter(cfg DelimiterConfig) (*DelimiterSplitter, error) {
	if len(cfg.Delimiter) == 0 {
		return nil, fmt.Errorf("framer delimiter: Delimiter must not be empty")
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = defaultMaxFrameSize
	}
	cpDelim := make([]byte, len(cfg.Delimiter))
	copy(cpDelim, cfg.Delimiter)
	cfg.Delimiter = cpDelim
	return &DelimiterSplitter{cfg: cfg}, nil
}

func (s *DelimiterSplitter) CloneSplitter() protocol.FrameSplitter {
	cloned, _ := NewDelimiterSplitter(s.cfg)
	return cloned
}

func (s *DelimiterSplitter) Feed(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Zero-copy direct scan over chunk when carry buffer is empty; otherwise append into reusable carry buffer
	working := chunk
	usedCarry := false
	if len(s.buf) > 0 {
		s.buf = append(s.buf, chunk...)
		working = s.buf
		usedCarry = true
	}

	delim := s.cfg.Delimiter
	dLen := len(delim)
	singleByte := dLen == 1
	var d0 byte
	if singleByte {
		d0 = delim[0]
	}

	// Fast pass: find whether at least 1 frame completes; allocate a single contiguous slab for all frames in this burst!
	firstIdx := -1
	if singleByte {
		firstIdx = bytes.IndexByte(working, d0)
	} else {
		firstIdx = bytes.Index(working, delim)
	}
	if firstIdx < 0 && len(working) < s.cfg.MaxFrameSize {
		if !usedCarry {
			s.buf = append(s.buf[:0], chunk...)
		}
		return nil
	}

	// Allocate 1 contiguous arena slab for all frames emitted during this Feed call (eliminates N tiny heap allocs!)
	slab := make([]byte, len(working))
	copy(slab, working)

	estCount := 4
	if singleByte {
		estCount = max(4, bytes.Count(slab, delim)+1)
	}
	out := make([][]byte, 0, estCount)

	cursor := 0
	for cursor < len(slab) {
		rem := slab[cursor:]
		var idx int
		if singleByte {
			if cursor == 0 {
				idx = firstIdx
			} else {
				idx = bytes.IndexByte(rem, d0)
			}
		} else {
			if cursor == 0 {
				idx = firstIdx
			} else {
				idx = bytes.Index(rem, delim)
			}
		}

		if idx >= 0 {
			end := idx
			if s.cfg.KeepDelimiter {
				end = idx + dLen
			}
			if !(s.cfg.DropEmpty && idx == 0) {
				// 3-index cap-clamped slice into slab so callers mutating/appending never overwrite sibling frames
				out = append(out, slab[cursor:cursor+end:cursor+end])
			}
			cursor += idx + dLen
			continue
		}

		if len(rem) >= s.cfg.MaxFrameSize {
			safeCut := s.cfg.MaxFrameSize
			if dLen > 1 && len(rem) >= safeCut {
				safeCut = len(rem) - (dLen - 1)
				if safeCut <= 0 {
					break
				}
			}
			out = append(out, slab[cursor:cursor+safeCut:cursor+safeCut])
			cursor += safeCut
			continue
		}
		break
	}

	tail := working[cursor:]
	if len(tail) == 0 {
		if cap(s.buf) <= 65536 {
			s.buf = s.buf[:0]
		} else {
			s.buf = nil
		}
	} else {
		s.buf = append(s.buf[:0], tail...)
	}
	return out
}

func (s *DelimiterSplitter) Flush() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		return nil
	}
	frame := make([]byte, len(s.buf))
	copy(frame, s.buf)
	s.buf = nil
	return [][]byte{frame}
}

// ============================================================================
// 3. Length-Field Splitter (Big/Little Endian + Magic Header Resync + Offset)
// ============================================================================

// LengthFieldConfig models binary protocols with an embedded length header:
//
//   +--------------+------------------+--------------+------------------+---------+
//   | Magic/Sync   | Pre-Len Header   | Length Field | Post-Len Payload | Trailer |
//   +--------------+------------------+--------------+------------------+---------+
//   |<------- LengthFieldOffset ----->|<- 1/2/3/4B ->|
//
// Total frame size on wire = LengthFieldOffset + LengthFieldBytes + decodedLength + LengthAdjustment.
type LengthFieldConfig struct {
	MagicHeader         []byte           // Optional sync word (e.g. []byte{0xAA, 0x55}); auto-resyncs on noise
	LengthFieldOffset   int              // Byte offset from start of frame (including MagicHeader) to Length Field
	LengthFieldBytes    int              // Width of length field in bytes: 1, 2, 3, 4, or 8
	ByteOrder           binary.ByteOrder // binary.BigEndian (default) or binary.LittleEndian
	LengthAdjustment    int              // Signed delta added to (LengthFieldOffset + LengthFieldBytes + lengthVal)
	InitialBytesToStrip int              // Optional number of header bytes to strip before emitting frame
	MaxFrameSize        int              // Upper bound on total frame size (triggers resync or error drop if exceeded)
}

type LengthFieldSplitter struct {
	cfg           LengthFieldConfig
	mu            sync.Mutex
	buf           []byte
	resyncDropped uint64
}

var (
	_ protocol.FrameSplitter     = (*LengthFieldSplitter)(nil)
	_ protocol.CloneableSplitter = (*LengthFieldSplitter)(nil)
)

func NewLengthFieldSplitter(cfg LengthFieldConfig) (*LengthFieldSplitter, error) {
	switch cfg.LengthFieldBytes {
	case 1, 2, 3, 4, 8:
	default:
		return nil, fmt.Errorf("framer length-field: LengthFieldBytes must be 1, 2, 3, 4, or 8 (got %d)", cfg.LengthFieldBytes)
	}
	if cfg.LengthFieldOffset < len(cfg.MagicHeader) {
		return nil, fmt.Errorf("framer length-field: LengthFieldOffset (%d) cannot overlap MagicHeader (%d bytes)",
			cfg.LengthFieldOffset, len(cfg.MagicHeader))
	}
	if cfg.InitialBytesToStrip < 0 {
		return nil, fmt.Errorf("framer length-field: negative InitialBytesToStrip")
	}
	if cfg.ByteOrder == nil {
		cfg.ByteOrder = binary.BigEndian
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = defaultMaxFrameSize
	}
	if len(cfg.MagicHeader) > 0 {
		cp := make([]byte, len(cfg.MagicHeader))
		copy(cp, cfg.MagicHeader)
		cfg.MagicHeader = cp
	}
	return &LengthFieldSplitter{cfg: cfg}, nil
}

func (s *LengthFieldSplitter) CloneSplitter() protocol.FrameSplitter {
	cloned, _ := NewLengthFieldSplitter(s.cfg)
	return cloned
}

// ResyncDroppedBytes reports how many corrupt/noise bytes were discarded while hunting for MagicHeader.
func (s *LengthFieldSplitter) ResyncDroppedBytes() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resyncDropped
}

func (s *LengthFieldSplitter) Feed(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.buf = append(s.buf, chunk...)
	minHdr := s.cfg.LengthFieldOffset + s.cfg.LengthFieldBytes
	mLen := len(s.cfg.MagicHeader)
	var out [][]byte

	for {
		// Step 1: Align to MagicHeader if configured.
		if mLen > 0 {
			if len(s.buf) < mLen {
				break
			}
			idx := bytes.Index(s.buf, s.cfg.MagicHeader)
			if idx < 0 {
				// Retain last (mLen - 1) bytes in case MagicHeader straddles next chunk.
				keep := mLen - 1
				s.resyncDropped += uint64(len(s.buf) - keep)
				s.buf = s.buf[len(s.buf)-keep:]
				break
			}
			if idx > 0 {
				s.resyncDropped += uint64(idx)
				s.buf = s.buf[idx:]
			}
		}

		// Step 2: Wait until full length header is available.
		if len(s.buf) < minHdr {
			break
		}

		// Step 3: Decode unsigned length integer according to width and endianness.
		lenSlice := s.buf[s.cfg.LengthFieldOffset:minHdr]
		rawLen := decodeUint(lenSlice, s.cfg.ByteOrder)

		totalU, carry := bits.Add64(uint64(minHdr), rawLen, 0)
		invalidLen := carry != 0
		if !invalidLen {
			adj := int64(s.cfg.LengthAdjustment)
			if adj >= 0 {
				var carry2 uint64
				totalU, carry2 = bits.Add64(totalU, uint64(adj), 0)
				invalidLen = carry2 != 0
			} else {
				neg := uint64(-adj)
				if totalU <= neg {
					invalidLen = true
				} else {
					totalU -= neg
				}
			}
		}
		if invalidLen || totalU == 0 || totalU > uint64(s.cfg.MaxFrameSize) || totalU < uint64(s.cfg.InitialBytesToStrip) {
			// Corrupt frame length: advance past magic byte (or clear buffer if no magic header) to recover stream.
			if mLen > 0 {
				s.resyncDropped++
				s.buf = s.buf[1:]
				continue
			}
			s.resyncDropped += uint64(len(s.buf))
			s.buf = nil
			break
		}

		totalLen := int(totalU)
		if len(s.buf) < totalLen {
			break
		}

		emitSlice := s.buf[s.cfg.InitialBytesToStrip:totalLen]
		frame := make([]byte, len(emitSlice))
		copy(frame, emitSlice)
		out = append(out, frame)

		s.buf = s.buf[totalLen:]
	}

	if len(s.buf) == 0 {
		s.buf = nil
	}
	return out
}

func (s *LengthFieldSplitter) Flush() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = nil
	return nil
}

func decodeUint(b []byte, order binary.ByteOrder) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(order.Uint16(b))
	case 3:
		if order == binary.LittleEndian {
			return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16
		}
		return uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	case 4:
		return uint64(order.Uint32(b))
	case 8:
		return order.Uint64(b)
	default:
		return 0
	}
}

// ============================================================================
// 4. Fixed-Length & SLIP (RFC 1055) Hardware Framing Splitters
// ============================================================================

// FixedLengthSplitter slices a stream into exact N-byte blocks.
type FixedLengthSplitter struct {
	size int
	mu   sync.Mutex
	buf  []byte
}

func NewFixedLengthSplitter(size int) (*FixedLengthSplitter, error) {
	if size <= 0 {
		return nil, fmt.Errorf("framer fixed-length: size must be positive, got %d", size)
	}
	return &FixedLengthSplitter{size: size}, nil
}

func (s *FixedLengthSplitter) CloneSplitter() protocol.FrameSplitter {
	return &FixedLengthSplitter{size: s.size}
}

func (s *FixedLengthSplitter) Feed(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.buf = append(s.buf, chunk...)
	var out [][]byte
	for len(s.buf) >= s.size {
		frame := make([]byte, s.size)
		copy(frame, s.buf[:s.size])
		out = append(out, frame)
		s.buf = s.buf[s.size:]
	}
	if len(s.buf) == 0 {
		s.buf = nil
	}
	return out
}

func (s *FixedLengthSplitter) Flush() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		return nil
	}
	rem := make([]byte, len(s.buf))
	copy(rem, s.buf)
	s.buf = nil
	return [][]byte{rem}
}

// SLIPSplitter implements RFC 1055 Serial Line IP framing (END=0xC0, ESC=0xDB),
// widely used over UART/FPGA debug links.
type SLIPSplitter struct {
	maxSize int
	mu      sync.Mutex
	cur     []byte
	escaped bool
}

const (
	slipEND    = 0xC0
	slipESC    = 0xDB
	slipESCEND = 0xDC
	slipESCESC = 0xDD
)

func NewSLIPSplitter(maxFrameSize int) *SLIPSplitter {
	if maxFrameSize <= 0 {
		maxFrameSize = defaultMaxFrameSize
	}
	return &SLIPSplitter{maxSize: maxFrameSize}
}

func (s *SLIPSplitter) CloneSplitter() protocol.FrameSplitter {
	return NewSLIPSplitter(s.maxSize)
}

func (s *SLIPSplitter) Feed(chunk []byte) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	var out [][]byte
	for _, b := range chunk {
		if s.escaped {
			s.escaped = false
			switch b {
			case slipESCEND:
				s.cur = append(s.cur, slipEND)
			case slipESCESC:
				s.cur = append(s.cur, slipESC)
			default:
				s.cur = append(s.cur, b)
			}
		} else {
			switch b {
			case slipEND:
				if len(s.cur) > 0 {
					frame := make([]byte, len(s.cur))
					copy(frame, s.cur)
					out = append(out, frame)
					s.cur = s.cur[:0]
				}
			case slipESC:
				s.escaped = true
			default:
				s.cur = append(s.cur, b)
			}
		}
		if len(s.cur) >= s.maxSize {
			frame := make([]byte, len(s.cur))
			copy(frame, s.cur)
			out = append(out, frame)
			s.cur = s.cur[:0]
		}
	}
	return out
}

func (s *SLIPSplitter) Flush() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.escaped = false
	s.cur = nil
	return nil
}

// EncodeSLIP frames an outgoing payload with RFC 1055 escaping and leading+trailing END (0xC0).
func EncodeSLIP(payload []byte) []byte {
	out := make([]byte, 0, len(payload)+4)
	out = append(out, slipEND)
	for _, b := range payload {
		switch b {
		case slipEND:
			out = append(out, slipESC, slipESCEND)
		case slipESC:
			out = append(out, slipESC, slipESCESC)
		default:
			out = append(out, b)
		}
	}
	out = append(out, slipEND)
	return out
}
