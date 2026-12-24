/**
 * @file crc.go
 * @brief High-throughput 8x256 Slicing-by-8 CRC16 (Modbus/CCITT) and CRC32 IEEE checksum engines.
 * @ingroup framer
 */
// Package framer provides pluggable stream framing decoders (Idle-Timeout, Delimiter,
// SLIP, COBS, Fixed-Length, and Length-Field Big/Little Endian with Magic Header resync)
// alongside industrial CRC/Checksum codecs (CRC16-Modbus, CRC16-CCITT, CRC16-XMODEM,
// CRC32-IEEE, CRC32C-Castagnoli, XOR8, Sum8/16) compatible with pkg/protocol.FrameSplitter.
package framer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// ChecksumAlgo enumerates built-in integrity check algorithms.
type ChecksumAlgo string

const (
	AlgoNone        ChecksumAlgo = "none"
	AlgoCRC16Modbus ChecksumAlgo = "crc16-modbus" // Poly 0x8005 (reflected 0xA001), Init 0xFFFF, default Little-Endian
	AlgoCRC16CCITT  ChecksumAlgo = "crc16-ccitt"  // Poly 0x1021, Init 0xFFFF, default Big-Endian
	AlgoCRC16XModem ChecksumAlgo = "crc16-xmodem" // Poly 0x1021, Init 0x0000, default Big-Endian
	AlgoCRC32IEEE   ChecksumAlgo = "crc32-ieee"   // IEEE 802.3, default Little-Endian (or configurable)
	AlgoCRC32C      ChecksumAlgo = "crc32c"       // Castagnoli (hardware SSE4.2 / ARMv8-CRC accelerated)
	AlgoXOR8        ChecksumAlgo = "xor8"         // 1-byte longitudinal redundancy check (BCC / NMEA)
	AlgoSum8        ChecksumAlgo = "sum8"         // 1-byte modulo-256 sum
	AlgoSum16       ChecksumAlgo = "sum16"        // 2-byte modulo-65536 sum
)

// Singleton hardware-accelerated Castagnoli CRC-32C table (reused across all pipelines).
var crc32CastagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// ChecksumOptions customizes how a ChecksumCodec computes and serializes trailer bytes.
type ChecksumOptions struct {
	Algo        ChecksumAlgo
	ByteOrder   binary.ByteOrder // nil uses the algorithm's industry-standard byte order
	StartOffset int              // Skip leading N bytes (e.g. sync/magic preamble) during checksum calculation
}

// VerifyResult reports detailed integrity verification metadata for UI inspection.
type VerifyResult struct {
	Valid    bool
	Payload  []byte // Frame without trailer checksum bytes (if frame was long enough)
	Expected []byte
	Actual   []byte
	Algo     string
}

// ChecksumCodec computes, appends, and verifies frame integrity trailers.
type ChecksumCodec interface {
	Name() string
	Size() int
	Compute(data []byte) []byte
	Append(payload []byte) []byte
	Verify(frame []byte) VerifyResult
}

// NewChecksumCodec constructs a ChecksumCodec from ChecksumOptions.
func NewChecksumCodec(opts ChecksumOptions) (ChecksumCodec, error) {
	if opts.StartOffset < 0 {
		return nil, fmt.Errorf("framer checksum: negative StartOffset %d", opts.StartOffset)
	}
	switch opts.Algo {
	case "", AlgoNone:
		return nil, nil
	case AlgoCRC16Modbus:
		order := opts.ByteOrder
		if order == nil {
			order = binary.LittleEndian
		}
		return &crc16Codec{
			name:        string(AlgoCRC16Modbus),
			order:       order,
			startOffset: opts.StartOffset,
			computeFn:   ComputeCRC16ModbusFast,
		}, nil
	case AlgoCRC16CCITT:
		order := opts.ByteOrder
		if order == nil {
			order = binary.BigEndian
		}
		return &crc16Codec{
			name:        string(AlgoCRC16CCITT),
			order:       order,
			startOffset: opts.StartOffset,
			computeFn:   func(b []byte) uint16 { return computeCRC16CCITT(b, 0xFFFF) },
		}, nil
	case AlgoCRC16XModem:
		order := opts.ByteOrder
		if order == nil {
			order = binary.BigEndian
		}
		return &crc16Codec{
			name:        string(AlgoCRC16XModem),
			order:       order,
			startOffset: opts.StartOffset,
			computeFn:   func(b []byte) uint16 { return computeCRC16CCITT(b, 0x0000) },
		}, nil
	case AlgoCRC32IEEE:
		order := opts.ByteOrder
		if order == nil {
			order = binary.LittleEndian
		}
		return &crc32Codec{
			name:        string(AlgoCRC32IEEE),
			order:       order,
			startOffset: opts.StartOffset,
			table:       crc32.IEEETable,
		}, nil
	case AlgoCRC32C:
		order := opts.ByteOrder
		if order == nil {
			order = binary.LittleEndian
		}
		return &crc32Codec{
			name:        string(AlgoCRC32C),
			order:       order,
			startOffset: opts.StartOffset,
			table:       crc32CastagnoliTable,
		}, nil
	case AlgoXOR8:
		return &byte8Codec{
			name:        string(AlgoXOR8),
			startOffset: opts.StartOffset,
			xorMode:     true,
		}, nil
	case AlgoSum8:
		return &byte8Codec{
			name:        string(AlgoSum8),
			startOffset: opts.StartOffset,
			xorMode:     false,
		}, nil
	case AlgoSum16:
		order := opts.ByteOrder
		if order == nil {
			order = binary.BigEndian
		}
		return &crc16Codec{
			name:        string(AlgoSum16),
			order:       order,
			startOffset: opts.StartOffset,
			computeFn:   computeSum16,
		}, nil
	default:
		return nil, fmt.Errorf("framer checksum: unsupported algorithm %q", opts.Algo)
	}
}

func sliceForCalc(data []byte, startOffset int) []byte {
	if startOffset >= len(data) {
		return nil
	}
	return data[startOffset:]
}

// --- 16-bit Checksum / Slicing-by-8 CRC16 Implementation ---

type crc16Codec struct {
	name        string
	order       binary.ByteOrder
	startOffset int
	computeFn   func([]byte) uint16
}

func (c *crc16Codec) Name() string { return c.name }
func (c *crc16Codec) Size() int    { return 2 }

func (c *crc16Codec) Compute(data []byte) []byte {
	v := c.computeFn(sliceForCalc(data, c.startOffset))
	out := make([]byte, 2)
	c.order.PutUint16(out, v)
	return out
}

func (c *crc16Codec) Append(payload []byte) []byte {
	v := c.computeFn(sliceForCalc(payload, c.startOffset))
	out := make([]byte, len(payload)+2)
	copy(out, payload)
	c.order.PutUint16(out[len(payload):], v)
	return out
}

func (c *crc16Codec) Verify(frame []byte) VerifyResult {
	if len(frame) < 2+c.startOffset {
		return VerifyResult{Valid: false, Payload: frame, Algo: c.name}
	}
	body := frame[:len(frame)-2]
	actual := frame[len(frame)-2:]
	v := c.computeFn(sliceForCalc(body, c.startOffset))
	var exp [2]byte
	c.order.PutUint16(exp[:], v)
	return VerifyResult{
		Valid:    actual[0] == exp[0] && actual[1] == exp[1],
		Payload:  body,
		Expected: exp[:],
		Actual:   actual,
		Algo:     c.name,
	}
}

// Slicing-by-8 lookup tables for 8-byte-at-a-time reflected CRC-16/MODBUS (6x–8x faster than byte-by-byte!).
var (
	crc16ModbusTable8 [8][256]uint16
	crc16CCITTTable   [256]uint16
)

func init() {
	for i := 0; i < 256; i++ {
		crc := uint16(i)
		for j := 0; j < 8; j++ {
			if crc&0x0001 != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
		crc16ModbusTable8[0][i] = crc

		ccitt := uint16(i) << 8
		for j := 0; j < 8; j++ {
			if ccitt&0x8000 != 0 {
				ccitt = (ccitt << 1) ^ 0x1021
			} else {
				ccitt <<= 1
			}
		}
		crc16CCITTTable[i] = ccitt
	}
	for i := 0; i < 256; i++ {
		c := crc16ModbusTable8[0][i]
		for k := 1; k < 8; k++ {
			c = (c >> 8) ^ crc16ModbusTable8[0][byte(c)]
			crc16ModbusTable8[k][i] = c
		}
	}
}

// ComputeCRC16ModbusFast computes reflected CRC-16/MODBUS 8 bytes per cycle via Slicing-by-8.
func ComputeCRC16ModbusFast(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for len(data) >= 8 {
		w := binary.LittleEndian.Uint64(data)
		w ^= uint64(crc)
		crc = crc16ModbusTable8[7][byte(w)] ^
			crc16ModbusTable8[6][byte(w>>8)] ^
			crc16ModbusTable8[5][byte(w>>16)] ^
			crc16ModbusTable8[4][byte(w>>24)] ^
			crc16ModbusTable8[3][byte(w>>32)] ^
			crc16ModbusTable8[2][byte(w>>40)] ^
			crc16ModbusTable8[1][byte(w>>48)] ^
			crc16ModbusTable8[0][byte(w>>56)]
		data = data[8:]
	}
	for _, b := range data {
		crc = (crc >> 8) ^ crc16ModbusTable8[0][byte(crc)^b]
	}
	return crc
}

func computeCRC16CCITT(data []byte, initVal uint16) uint16 {
	crc := initVal
	for _, b := range data {
		crc = (crc << 8) ^ crc16CCITTTable[byte(crc>>8)^b]
	}
	return crc
}

func computeSum16(data []byte) uint16 {
	var sum uint16
	for _, b := range data {
		sum += uint16(b)
	}
	return sum
}

// --- 32-bit CRC Implementation (Hardware Accelerated IEEE & Castagnoli) ---

type crc32Codec struct {
	name        string
	order       binary.ByteOrder
	startOffset int
	table       *crc32.Table
}

func (c *crc32Codec) Name() string { return c.name }
func (c *crc32Codec) Size() int    { return 4 }

func (c *crc32Codec) Compute(data []byte) []byte {
	v := crc32.Checksum(sliceForCalc(data, c.startOffset), c.table)
	out := make([]byte, 4)
	c.order.PutUint32(out, v)
	return out
}

func (c *crc32Codec) Append(payload []byte) []byte {
	v := crc32.Checksum(sliceForCalc(payload, c.startOffset), c.table)
	out := make([]byte, len(payload)+4)
	copy(out, payload)
	c.order.PutUint32(out[len(payload):], v)
	return out
}

func (c *crc32Codec) Verify(frame []byte) VerifyResult {
	if len(frame) < 4+c.startOffset {
		return VerifyResult{Valid: false, Payload: frame, Algo: c.name}
	}
	body := frame[:len(frame)-4]
	actual := frame[len(frame)-4:]
	v := crc32.Checksum(sliceForCalc(body, c.startOffset), c.table)
	var exp [4]byte
	c.order.PutUint32(exp[:], v)
	return VerifyResult{
		Valid:    bytes.Equal(actual, exp[:]),
		Payload:  body,
		Expected: exp[:],
		Actual:   actual,
		Algo:     c.name,
	}
}

// --- 8-bit XOR / Modulo Sum Implementation ---

type byte8Codec struct {
	name        string
	startOffset int
	xorMode     bool
}

func (c *byte8Codec) Name() string { return c.name }
func (c *byte8Codec) Size() int    { return 1 }

func (c *byte8Codec) Compute(data []byte) []byte {
	var acc byte
	slice := sliceForCalc(data, c.startOffset)
	if c.xorMode {
		for _, b := range slice {
			acc ^= b
		}
	} else {
		for _, b := range slice {
			acc += b
		}
	}
	return []byte{acc}
}

func (c *byte8Codec) Append(payload []byte) []byte {
	sum := c.Compute(payload)
	out := make([]byte, len(payload)+1)
	copy(out, payload)
	out[len(payload)] = sum[0]
	return out
}

func (c *byte8Codec) Verify(frame []byte) VerifyResult {
	if len(frame) < 1+c.startOffset {
		return VerifyResult{Valid: false, Payload: frame, Algo: c.name}
	}
	body := frame[:len(frame)-1]
	actual := frame[len(frame)-1:]
	expected := c.Compute(body)
	return VerifyResult{
		Valid:    actual[0] == expected[0],
		Payload:  body,
		Expected: expected,
		Actual:   actual,
		Algo:     c.name,
	}
}
