/**
 * @file pipeline.go
 * @brief Configurable RX/TX packet framing and automatic CRC verification/append pipeline.
 * @ingroup framer
 */
package framer

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"myterm/pkg/protocol"
)

// PipelineConfig controls how a Framer + ChecksumCodec Pipeline processes RX and TX frames.
type PipelineConfig struct {
	Splitter          protocol.FrameSplitter
	Checksum          ChecksumCodec
	AutoAppendTX      bool   // Automatically append checksum/CRC trailer on outgoing frames
	VerifyRX          bool   // Automatically verify checksum/CRC trailer on incoming frames
	StripChecksumOnRX bool   // Strip verified trailer bytes from Frame.Payload on RX
	DropInvalidRX     bool   // Discard frames that fail CRC check (false keeps them tagged with crc_status="mismatch")
	TXTrailingBytes   []byte // Optional delimiter appended after TX payload/CRC (e.g. "\r\n" for ASCII/Delimiter protocols)
	SLIPWrapTX        bool   // Automatically RFC-1055 SLIP-encode TX frames when using SLIPSplitter
}

// Pipeline composes a FrameSplitter with an optional ChecksumCodec and implements:
//   - protocol.FrameSplitter
//   - protocol.AsyncFrameSplitter
//   - protocol.CloneableSplitter
//   - protocol.FramePostProcessor
//
// Passing a *Pipeline to protocol.WithFrameSplitter(pipe) gives any stream driver
// (Raw TCP, Serial, Telnet, Tunnel) full automatic RX framing, RX CRC annotation, and TX CRC appending.
type Pipeline struct {
	cfg PipelineConfig
}

var (
	_ protocol.FrameSplitter      = (*Pipeline)(nil)
	_ protocol.AsyncFrameSplitter = (*Pipeline)(nil)
	_ protocol.CloneableSplitter  = (*Pipeline)(nil)
	_ protocol.FramePostProcessor = (*Pipeline)(nil)
)

// NewPipeline creates a composable framing and integrity pipeline.
func NewPipeline(cfg PipelineConfig) *Pipeline {
	if cfg.Splitter == nil {
		cfg.Splitter = protocol.PassthroughSplitter{}
	}
	return &Pipeline{cfg: cfg}
}

func (p *Pipeline) Feed(chunk []byte) [][]byte {
	return p.cfg.Splitter.Feed(chunk)
}

func (p *Pipeline) Flush() [][]byte {
	return p.cfg.Splitter.Flush()
}

func (p *Pipeline) SetAsyncEmit(fn func(frame []byte)) {
	if asyncSp, ok := p.cfg.Splitter.(protocol.AsyncFrameSplitter); ok {
		asyncSp.SetAsyncEmit(fn)
	}
}

func (p *Pipeline) Close() error {
	if asyncSp, ok := p.cfg.Splitter.(protocol.AsyncFrameSplitter); ok {
		return asyncSp.Close()
	}
	return nil
}

func (p *Pipeline) CloneSplitter() protocol.FrameSplitter {
	clonedCfg := p.cfg
	if cloner, ok := p.cfg.Splitter.(protocol.CloneableSplitter); ok {
		clonedCfg.Splitter = cloner.CloneSplitter()
	}
	return NewPipeline(clonedCfg)
}

// ProcessRX implements protocol.FramePostProcessor, verifying CRC trailers and annotating Frame.Meta.
func (p *Pipeline) ProcessRX(rawFrame []byte) (payload []byte, meta map[string]string, keep bool) {
	if p.cfg.Checksum == nil || !p.cfg.VerifyRX {
		return rawFrame, nil, true
	}

	res := p.cfg.Checksum.Verify(rawFrame)
	meta = map[string]string{
		"crc_algo":     res.Algo,
		"crc_expected": encodeUpperHexFast(res.Expected),
		"crc_actual":   encodeUpperHexFast(res.Actual),
	}

	if res.Valid {
		meta["crc_status"] = "ok"
	} else {
		meta["crc_status"] = "mismatch"
		if p.cfg.DropInvalidRX {
			return nil, meta, false
		}
	}

	if p.cfg.StripChecksumOnRX && len(rawFrame) >= p.cfg.Checksum.Size() {
		return res.Payload, meta, true
	}
	return rawFrame, meta, true
}

// PrepareTX implements protocol.FramePostProcessor, appending CRC trailers and delimiters on outgoing frames.
func (p *Pipeline) PrepareTX(payload []byte) []byte {
	out := payload
	if p.cfg.Checksum != nil && p.cfg.AutoAppendTX {
		out = p.cfg.Checksum.Append(out)
	}
	if p.cfg.SLIPWrapTX {
		return EncodeSLIP(out)
	}
	if len(p.cfg.TXTrailingBytes) > 0 {
		buf := make([]byte, len(out)+len(p.cfg.TXTrailingBytes))
		copy(buf, out)
		copy(buf[len(out):], p.cfg.TXTrailingBytes)
		out = buf
	}
	return out
}

// ============================================================================
// PacketSession Decorator (Applies CRC Pipeline to Datagram Protocols like UDP)
// ============================================================================

type framedPacketSession struct {
	protocol.PacketSession
	pipe *Pipeline
}

// WrapPacketSession wraps any existing PacketSession (such as Raw UDP or WebSocket)
// so outgoing datagrams automatically receive CRC trailers and incoming datagrams are CRC-verified.
func WrapPacketSession(inner protocol.PacketSession, pipe *Pipeline) protocol.PacketSession {
	if pipe == nil {
		return inner
	}
	return &framedPacketSession{PacketSession: inner, pipe: pipe}
}

func (w *framedPacketSession) SendFrame(ctx context.Context, payload []byte, opts protocol.SendOptions) error {
	wire := payload
	if !opts.RawBypassCRC {
		wire = w.pipe.PrepareTX(payload)
	}
	// Set RawBypassCRC=true when forwarding so underlying driver doesn't double-append.
	fwdOpts := opts
	fwdOpts.RawBypassCRC = true
	return w.PacketSession.SendFrame(ctx, wire, fwdOpts)
}

func (w *framedPacketSession) RecvFrame(ctx context.Context) (protocol.Frame, error) {
	for {
		f, err := w.PacketSession.RecvFrame(ctx)
		if err != nil {
			return f, err
		}
		if f.Direction != protocol.DirRX {
			return f, nil
		}
		payload, crcMeta, keep := w.pipe.ProcessRX(f.Payload)
		if !keep {
			continue
		}
		f.Payload = payload
		if len(crcMeta) > 0 {
			if f.Meta == nil {
				f.Meta = make(map[string]string, len(crcMeta))
			}
			for k, v := range crcMeta {
				f.Meta[k] = v
			}
		}
		return f, nil
	}
}

// ============================================================================
// Declarative UI Schema Builder (Zero-Boilerplate MyGo Native UI Integration)
// ============================================================================

// Schema returns a declarative protocol.ConfigSchema for rendering the Framer & CRC toolbar/drawer in MyGo.
func Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Stream Framing & Checksum Pipeline",
		Fields: []protocol.FieldSpec{
			{
				Key:      "framer_mode",
				Label:    "Framing Mode",
				Group:    "Framing",
				Type:     protocol.FieldSelect,
				Default:  "passthrough",
				Required: true,
				Options: []protocol.SelectOption{
					{Value: "passthrough", Label: "None (Raw Read Chunks)"},
					{Value: "idle_timeout", Label: "Idle Timeout (UART / Silence Gap)"},
					{Value: "delimiter", Label: "Delimiter (CRLF / LF / Custom Hex)"},
					{Value: "length_field", Label: "Length Field (Header + Endianness)"},
					{Value: "fixed_length", Label: "Fixed Byte Length"},
					{Value: "slip", Label: "SLIP (RFC 1055 0xC0)"},
				},
			},
			{
				Key:         "idle_timeout",
				Label:       "Silence Gap Timeout",
				Group:       "Framing",
				Type:        protocol.FieldDuration,
				Default:     10 * time.Millisecond,
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "idle_timeout"},
			},
			{
				Key:         "delimiter_hex",
				Label:       "Delimiter (Hex Bytes, e.g. 0D0A)",
				Group:       "Framing",
				Placeholder: "0D0A",
				Type:        protocol.FieldString,
				Default:     "0D0A",
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "delimiter"},
			},
			{
				Key:         "keep_delimiter",
				Label:       "Keep Delimiter in RX Frame",
				Group:       "Framing",
				Type:        protocol.FieldBool,
				Default:     false,
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "delimiter"},
			},
			{
				Key:         "append_delimiter_tx",
				Label:       "Auto-Append Delimiter on TX",
				Group:       "Framing",
				Type:        protocol.FieldBool,
				Default:     true,
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "delimiter"},
			},
			{
				Key:         "magic_hex",
				Label:       "Sync / Magic Header (Optional Hex, e.g. AA55)",
				Group:       "Length Field",
				Type:        protocol.FieldString,
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "length_field"},
			},
			{
				Key:         "length_offset",
				Label:       "Length Field Offset (Bytes)",
				Group:       "Length Field",
				Type:        protocol.FieldInt,
				Default:     0,
				Min:         protocol.Float64Ptr(0),
				Max:         protocol.Float64Ptr(1024),
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "length_field"},
			},
			{
				Key:         "length_bytes",
				Label:       "Length Field Width (1/2/3/4/8 Bytes)",
				Group:       "Length Field",
				Type:        protocol.FieldInt,
				Default:     2,
				Min:         protocol.Float64Ptr(1),
				Max:         protocol.Float64Ptr(8),
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "length_field"},
			},
			{
				Key:     "length_endian",
				Label:   "Length Byte Order",
				Group:   "Length Field",
				Type:    protocol.FieldSelect,
				Default: "big",
				Options: []protocol.SelectOption{
					{Value: "big", Label: "Big-Endian (Network Order)"},
					{Value: "little", Label: "Little-Endian"},
				},
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "length_field"},
			},
			{
				Key:         "length_adjustment",
				Label:       "Length Adjustment (Signed Bytes, e.g. +2 for CRC)",
				Group:       "Length Field",
				Type:        protocol.FieldInt,
				Default:     0,
				Min:         protocol.Float64Ptr(-1024),
				Max:         protocol.Float64Ptr(1024),
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "length_field"},
			},
			{
				Key:         "fixed_size",
				Label:       "Fixed Frame Length (Bytes)",
				Group:       "Framing",
				Type:        protocol.FieldInt,
				Default:     64,
				Min:         protocol.Float64Ptr(1),
				Max:         protocol.Float64Ptr(1048576),
				VisibleWhen: &protocol.Condition{Field: "framer_mode", Equals: "fixed_length"},
			},
			{
				Key:     "max_frame_size",
				Label:   "Max Frame Size Limit (Bytes)",
				Group:   "Framing",
				Type:    protocol.FieldInt,
				Default: defaultMaxFrameSize,
				Min:     protocol.Float64Ptr(16),
				Max:     protocol.Float64Ptr(16777216),
			},
			{
				Key:     "crc_algo",
				Label:   "Checksum / CRC Algorithm",
				Group:   "Integrity",
				Type:    protocol.FieldSelect,
				Default: string(AlgoNone),
				Options: []protocol.SelectOption{
					{Value: string(AlgoNone), Label: "None"},
					{Value: string(AlgoCRC16Modbus), Label: "CRC-16 / MODBUS"},
					{Value: string(AlgoCRC16CCITT), Label: "CRC-16 / CCITT-FALSE"},
					{Value: string(AlgoCRC16XModem), Label: "CRC-16 / XMODEM"},
					{Value: string(AlgoCRC32IEEE), Label: "CRC-32 / IEEE 802.3"},
					{Value: string(AlgoCRC32C), Label: "CRC-32C / Castagnoli"},
					{Value: string(AlgoXOR8), Label: "XOR-8 (BCC)"},
					{Value: string(AlgoSum8), Label: "Checksum-8 (Modulo 256)"},
					{Value: string(AlgoSum16), Label: "Checksum-16 (Modulo 65536)"},
				},
			},
			{
				Key:     "crc_endian",
				Label:   "CRC Trailer Byte Order",
				Group:   "Integrity",
				Type:    protocol.FieldSelect,
				Default: "default",
				Options: []protocol.SelectOption{
					{Value: "default", Label: "Algorithm Standard"},
					{Value: "little", Label: "Little-Endian"},
					{Value: "big", Label: "Big-Endian"},
				},
				VisibleWhen: &protocol.Condition{
					Field: "crc_algo",
					In:    []any{string(AlgoCRC16Modbus), string(AlgoCRC16CCITT), string(AlgoCRC16XModem), string(AlgoCRC32IEEE), string(AlgoCRC32C), string(AlgoSum16)},
				},
			},
			{
				Key:     "auto_append_tx",
				Label:   "Auto-Append Checksum on TX",
				Group:   "Integrity",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:     "verify_rx",
				Label:   "Verify Checksum on RX",
				Group:   "Integrity",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:     "strip_crc_rx",
				Label:   "Strip Checksum Bytes from RX Payload",
				Group:   "Integrity",
				Type:    protocol.FieldBool,
				Default: false,
			},
			{
				Key:     "drop_invalid_rx",
				Label:   "Drop Frames with Bad Checksum",
				Group:   "Integrity",
				Type:    protocol.FieldBool,
				Default: false,
			},
		},
	}
}

// BuildFromConfig constructs a validated *Pipeline directly from a declarative ConfigMap.
func BuildFromConfig(raw protocol.ConfigMap) (*Pipeline, error) {
	norm, err := Schema().ValidateAndNormalize(raw)
	if err != nil {
		return nil, err
	}

	maxSize := norm.Int("max_frame_size")
	var sp protocol.FrameSplitter
	var txTrailer []byte
	var slipTX bool

	switch norm.String("framer_mode") {
	case "passthrough":
		sp = protocol.PassthroughSplitter{}

	case "idle_timeout":
		sp, err = NewIdleTimeoutSplitter(IdleTimeoutConfig{
			Timeout:      norm.Duration("idle_timeout"),
			MaxFrameSize: maxSize,
		})
		if err != nil {
			return nil, err
		}

	case "delimiter":
		delim, decErr := parseHexClean(norm.String("delimiter_hex"))
		if decErr != nil {
			return nil, fmt.Errorf("framer delimiter_hex: %w", decErr)
		}
		sp, err = NewDelimiterSplitter(DelimiterConfig{
			Delimiter:     delim,
			KeepDelimiter: norm.Bool("keep_delimiter"),
			MaxFrameSize:  maxSize,
		})
		if err != nil {
			return nil, err
		}
		if norm.Bool("append_delimiter_tx") {
			txTrailer = delim
		}

	case "length_field":
		var magic []byte
		if mHex := strings.TrimSpace(norm.String("magic_hex")); mHex != "" {
			magic, err = parseHexClean(mHex)
			if err != nil {
				return nil, fmt.Errorf("framer magic_hex: %w", err)
			}
		}
		var order binary.ByteOrder = binary.BigEndian
		if norm.String("length_endian") == "little" {
			order = binary.LittleEndian
		}
		sp, err = NewLengthFieldSplitter(LengthFieldConfig{
			MagicHeader:       magic,
			LengthFieldOffset: norm.Int("length_offset"),
			LengthFieldBytes:  norm.Int("length_bytes"),
			ByteOrder:         order,
			LengthAdjustment:  norm.Int("length_adjustment"),
			MaxFrameSize:      maxSize,
		})
		if err != nil {
			return nil, err
		}

	case "fixed_length":
		sp, err = NewFixedLengthSplitter(norm.Int("fixed_size"))
		if err != nil {
			return nil, err
		}

	case "slip":
		sp = NewSLIPSplitter(maxSize)
		slipTX = true
	}

	var crcOrder binary.ByteOrder
	switch norm.String("crc_endian") {
	case "little":
		crcOrder = binary.LittleEndian
	case "big":
		crcOrder = binary.BigEndian
	}

	codec, err := NewChecksumCodec(ChecksumOptions{
		Algo:      ChecksumAlgo(norm.String("crc_algo")),
		ByteOrder: crcOrder,
	})
	if err != nil {
		return nil, err
	}

	return NewPipeline(PipelineConfig{
		Splitter:          sp,
		Checksum:          codec,
		AutoAppendTX:      norm.Bool("auto_append_tx"),
		VerifyRX:          norm.Bool("verify_rx"),
		StripChecksumOnRX: norm.Bool("strip_crc_rx"),
		DropInvalidRX:     norm.Bool("drop_invalid_rx"),
		TXTrailingBytes:   txTrailer,
		SLIPWrapTX:        slipTX,
	}), nil
}

func parseHexClean(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "0x", "", "0X", "", "-", "", ":", "").Replace(s)
	return hex.DecodeString(cleaned)
}

func encodeUpperHexFast(b []byte) string {
	const hexUpper = "0123456789ABCDEF"
	var stk [16]byte
	var dst []byte
	if len(b)*2 <= len(stk) {
		dst = stk[:len(b)*2]
	} else {
		dst = make([]byte, len(b)*2)
	}
	for i, v := range b {
		dst[i*2] = hexUpper[v>>4]
		dst[i*2+1] = hexUpper[v&0x0F]
	}
	return string(dst)
}
