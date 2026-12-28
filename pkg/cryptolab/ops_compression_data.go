// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_compression_data.go
 * @brief Compression (Gzip, Zlib, Deflate, Zstd with 32 MiB bomb protection) and Data/Network utilities.
 */

package cryptolab

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

func init() {
	registerCompressionAndDataOps()
}

func registerCompressionAndDataOps() {
	Register(OpSpec{
		ID:               "gzip_compress",
		Category:         CategoryCompression,
		Name:             "Gzip Compress",
		Summary:          "Compress bytes using Gzip.",
		ReversiblePairID: "gzip_decompress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	Register(OpSpec{
		ID:               "gzip_decompress",
		Category:         CategoryCompression,
		Name:             "Gzip Decompress",
		Summary:          "Decompress Gzip bytes (capped at 32 MiB to prevent decompression bombs).",
		ReversiblePairID: "gzip_compress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		r, err := gzip.NewReader(bytes.NewReader(input))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return readLimited(r, MaxOutputBytes)
	})

	Register(OpSpec{
		ID:               "zlib_compress",
		Category:         CategoryCompression,
		Name:             "Zlib Compress",
		Summary:          "Compress bytes using Zlib.",
		ReversiblePairID: "zlib_decompress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	Register(OpSpec{
		ID:               "zlib_decompress",
		Category:         CategoryCompression,
		Name:             "Zlib Decompress",
		Summary:          "Decompress Zlib bytes (capped at 32 MiB).",
		ReversiblePairID: "zlib_compress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		r, err := zlib.NewReader(bytes.NewReader(input))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return readLimited(r, MaxOutputBytes)
	})

	Register(OpSpec{
		ID:               "deflate_compress",
		Category:         CategoryCompression,
		Name:             "Deflate Compress",
		Summary:          "Compress bytes using raw DEFLATE.",
		ReversiblePairID: "deflate_decompress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(input); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	Register(OpSpec{
		ID:               "deflate_decompress",
		Category:         CategoryCompression,
		Name:             "Deflate Decompress",
		Summary:          "Decompress raw DEFLATE bytes (capped at 32 MiB).",
		ReversiblePairID: "deflate_compress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		r := flate.NewReader(bytes.NewReader(input))
		defer r.Close()
		return readLimited(r, MaxOutputBytes)
	})

	Register(OpSpec{
		ID:               "zstd_compress",
		Category:         CategoryCompression,
		Name:             "Zstd Compress",
		Summary:          "Compress bytes using Zstandard (zstd).",
		ReversiblePairID: "zstd_decompress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			return nil, err
		}
		defer enc.Close()
		return enc.EncodeAll(input, nil), nil
	})

	Register(OpSpec{
		ID:               "zstd_decompress",
		Category:         CategoryCompression,
		Name:             "Zstd Decompress",
		Summary:          "Decompress Zstandard (zstd) bytes (capped at 32 MiB).",
		ReversiblePairID: "zstd_compress",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		dec, err := zstd.NewReader(bytes.NewReader(input), zstd.WithDecoderMaxMemory(MaxOutputBytes))
		if err != nil {
			return nil, err
		}
		defer dec.Close()
		return readLimited(dec, MaxOutputBytes)
	})

	// Data & Network utilities.
	Register(OpSpec{
		ID:               "json_beautify",
		Category:         CategoryData,
		Name:             "JSON Beautify",
		Summary:          "Pretty-print JSON input with configurable indentation.",
		ReversiblePairID: "json_minify",
		Params: []ParamSpec{
			{Key: "indent", Label: "Indent Spaces", Kind: ParamInt, Default: "2"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		spaces, err := paramInt(p, "indent", 2)
		if err != nil || spaces < 0 || spaces > 8 {
			spaces = 2
		}
		var buf bytes.Buffer
		if err := json.Indent(&buf, bytes.TrimSpace(input), "", strings.Repeat(" ", spaces)); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	Register(OpSpec{
		ID:               "json_minify",
		Category:         CategoryData,
		Name:             "JSON Minify",
		Summary:          "Compact JSON input by removing insignificant whitespace.",
		ReversiblePairID: "json_beautify",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		var buf bytes.Buffer
		if err := json.Compact(&buf, bytes.TrimSpace(input)); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	hexdumpStyles := []ParamOption{
		{Value: "canonical", Label: "Canonical hexdump -C (00000000  7f 45 ...  |.ELF|)"},
		{Value: "xxd", Label: "xxd 2-Byte Words (00000000: 7f45 4c46 ...  .ELF)"},
		{Value: "xxd_g1", Label: "xxd -g1 Single Bytes (00000000: 7f 45 ...  .ELF)"},
		{Value: "c_include", Label: "xxd -i C Byte Array (unsigned char payload[] = { ... })"},
	}

	Register(OpSpec{
		ID:               "to_hexdump",
		Category:         CategoryData,
		Name:             "To Hexdump",
		Summary:          "Format bytes as hexdump -C, xxd, xxd -g1, or xxd -i C array.",
		ReversiblePairID: "from_hexdump",
		Params: []ParamSpec{
			{Key: "hexdump_style", Label: "Hexdump Style", Kind: ParamSelect, Default: "canonical", Options: hexdumpStyles},
			{Key: "uppercase", Label: "Uppercase", Kind: ParamBool, Default: "false"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		style := p["hexdump_style"]
		if style == "" {
			style = "canonical"
		}
		return FormatHexdump(input, style, paramBool(p, "uppercase", false)), nil
	})

	Register(OpSpec{
		ID:               "from_hexdump",
		Category:         CategoryData,
		Name:             "From Hexdump",
		Summary:          "Recover raw bytes from xxd, hexdump -C, Wireshark, GDB, C array, or hex.",
		ReversiblePairID: "to_hexdump",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return DecodeHexMultiFormat(input, "auto")
	})

	Register(OpSpec{
		ID:       "timestamp_convert",
		Category: CategoryData,
		Name:     "Timestamp Convert",
		Summary:  "Auto-detect Unix epoch (s/ms/us/ns) or RFC3339 date and convert between formats.",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		s := strings.TrimSpace(string(input))
		if s == "" {
			return nil, errors.New("timestamp input is empty")
		}
		var t time.Time
		var unit string
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			abs := n
			if abs < 0 {
				abs = -abs
			}
			switch {
			case abs >= 1_000_000_000_000_000_000:
				t = time.Unix(0, n)
				unit = "nanoseconds"
			case abs >= 1_000_000_000_000_000:
				t = time.UnixMicro(n)
				unit = "microseconds"
			case abs >= 1_000_000_000_000:
				t = time.UnixMilli(n)
				unit = "milliseconds"
			default:
				t = time.Unix(n, 0)
				unit = "seconds"
			}
		} else {
			var parseErr error
			for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
				if parsed, err := time.Parse(layout, s); err == nil {
					t = parsed
					unit = layout
					parseErr = nil
					break
				} else {
					parseErr = err
				}
			}
			if parseErr != nil {
				return nil, fmt.Errorf("could not parse timestamp %q", s)
			}
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Detected:   %s\n", unit)
		fmt.Fprintf(&b, "UTC:        %s\n", t.UTC().Format(time.RFC3339))
		fmt.Fprintf(&b, "Local:      %s\n", t.Local().Format(time.RFC3339))
		fmt.Fprintf(&b, "Unix (s):   %d\n", t.Unix())
		fmt.Fprintf(&b, "Unix (ms):  %d\n", t.UnixMilli())
		fmt.Fprintf(&b, "Unix (us):  %d\n", t.UnixMicro())
		fmt.Fprintf(&b, "Unix (ns):  %d", t.UnixNano())
		return []byte(b.String()), nil
	})

	Register(OpSpec{
		ID:       "cidr_calc",
		Category: CategoryData,
		Name:     "CIDR Calculator",
		Summary:  "Calculate network, broadcast, usable host range, netmask, and host count for IPv4/IPv6 CIDR.",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(string(input)))
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR prefix: %w", err)
		}
		masked := prefix.Masked()
		addr := masked.Addr()
		bits := prefix.Bits()
		totalBits := addr.BitLen()
		hostBits := totalBits - bits

		var b strings.Builder
		fmt.Fprintf(&b, "CIDR:       %s\n", masked.String())
		fmt.Fprintf(&b, "Version:    IPv%d\n", map[bool]int{true: 4, false: 6}[addr.Is4()])
		fmt.Fprintf(&b, "Network:    %s\n", addr.String())

		if addr.Is4() {
			netInt := binary.BigEndian.Uint32(addr.AsSlice())
			mask := uint32(0)
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}
			bcast := netInt | ^mask
			var mBuf, bcBuf, fBuf, lBuf [4]byte
			binary.BigEndian.PutUint32(mBuf[:], mask)
			binary.BigEndian.PutUint32(bcBuf[:], bcast)
			total := uint64(1) << hostBits
			usable := total
			first, last := netInt, bcast
			if hostBits >= 2 {
				usable = total - 2
				first = netInt + 1
				last = bcast - 1
			}
			binary.BigEndian.PutUint32(fBuf[:], first)
			binary.BigEndian.PutUint32(lBuf[:], last)
			fmt.Fprintf(&b, "Netmask:    %s\n", netip.AddrFrom4(mBuf).String())
			fmt.Fprintf(&b, "Broadcast:  %s\n", netip.AddrFrom4(bcBuf).String())
			fmt.Fprintf(&b, "First Host: %s\n", netip.AddrFrom4(fBuf).String())
			fmt.Fprintf(&b, "Last Host:  %s\n", netip.AddrFrom4(lBuf).String())
			fmt.Fprintf(&b, "Total IPs:  %d\n", total)
			fmt.Fprintf(&b, "Usable IPs: %d", usable)
		} else {
			count := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
			netBig := new(big.Int).SetBytes(addr.AsSlice())
			lastBig := new(big.Int).Add(netBig, new(big.Int).Sub(count, big.NewInt(1)))
			var lastBuf [16]byte
			lastBytes := lastBig.Bytes()
			copy(lastBuf[16-len(lastBytes):], lastBytes)
			fmt.Fprintf(&b, "Last Addr:  %s\n", netip.AddrFrom16(lastBuf).String())
			fmt.Fprintf(&b, "Total IPs:  %s", count.String())
		}
		return []byte(b.String()), nil
	})

	Register(OpSpec{
		ID:       "entropy_analyze",
		Category: CategoryData,
		Name:     "Shannon Entropy Analysis",
		Summary:  "Calculate Shannon entropy (0..8 bits/byte) and classify data randomness.",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		h := ShannonEntropy(input)
		var counts [256]int
		for _, c := range input {
			counts[c]++
		}
		unique := 0
		for _, n := range counts {
			if n > 0 {
				unique++
			}
		}
		class := "Low (repetitive or structured)"
		switch {
		case h >= 7.5:
			class = "Very High (likely encrypted or compressed)"
		case h >= 6.0:
			class = "High (possibly compressed, encoded, or binary)"
		case h >= 3.5:
			class = "Moderate (typical source code or natural language text)"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Length:         %d bytes\n", len(input))
		fmt.Fprintf(&b, "Unique Bytes:   %d / 256\n", unique)
		fmt.Fprintf(&b, "Entropy:        %.4f bits/byte\n", h)
		fmt.Fprintf(&b, "Classification: %s", class)
		return []byte(b.String()), nil
	})

	Register(OpSpec{
		ID:       "regex_process",
		Category: CategoryData,
		Name:     "Regex Extract / Replace",
		Summary:  "Extract regular expression matches or replace them with a template.",
		Params: []ParamSpec{
			{Key: "mode", Label: "Mode", Kind: ParamSelect, Default: "extract", Options: []ParamOption{
				{Value: "extract", Label: "Extract Matches"},
				{Value: "replace", Label: "Replace Matches"},
			}},
			{Key: "pattern", Label: "Pattern", Kind: ParamText, Default: "", Placeholder: "Regular expression"},
			{Key: "replacement", Label: "Replacement (Replace Mode)", Kind: ParamText, Default: ""},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		pat := p["pattern"]
		if pat == "" {
			return nil, errors.New("regex pattern is required")
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid regex: %w", err)
		}
		if p["mode"] == "replace" {
			return re.ReplaceAll(input, []byte(p["replacement"])), nil
		}
		matches := re.FindAll(input, -1)
		if len(matches) == 0 {
			return []byte{}, nil
		}
		var b bytes.Buffer
		for i, m := range matches {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.Write(m)
		}
		return b.Bytes(), nil
	})

	Register(OpSpec{
		ID:       "byte_transform",
		Category: CategoryData,
		Name:     "Byte / Text Transform",
		Summary:  "Reverse bytes or lines, swap 16/32-bit endianness, change case, or strip whitespace.",
		Params: []ParamSpec{
			{Key: "action", Label: "Action", Kind: ParamSelect, Default: "reverse_bytes", Options: []ParamOption{
				{Value: "reverse_bytes", Label: "Reverse Bytes"},
				{Value: "reverse_lines", Label: "Reverse Lines"},
				{Value: "swap_u16", Label: "Swap Endianness (16-bit)"},
				{Value: "swap_u32", Label: "Swap Endianness (32-bit)"},
				{Value: "upper", Label: "Uppercase"},
				{Value: "lower", Label: "Lowercase"},
				{Value: "trim", Label: "Trim Leading/Trailing Whitespace"},
				{Value: "strip_ws", Label: "Strip All Whitespace"},
			}},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		switch p["action"] {
		case "reverse_bytes":
			out := make([]byte, len(input))
			for i := range input {
				out[i] = input[len(input)-1-i]
			}
			return out, nil
		case "reverse_lines":
			lines := strings.Split(string(input), "\n")
			for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
				lines[i], lines[j] = lines[j], lines[i]
			}
			return []byte(strings.Join(lines, "\n")), nil
		case "swap_u16":
			if len(input)%2 != 0 {
				return nil, fmt.Errorf("input length %d is not a multiple of 2 bytes", len(input))
			}
			out := make([]byte, len(input))
			for i := 0; i < len(input); i += 2 {
				out[i] = input[i+1]
				out[i+1] = input[i]
			}
			return out, nil
		case "swap_u32":
			if len(input)%4 != 0 {
				return nil, fmt.Errorf("input length %d is not a multiple of 4 bytes", len(input))
			}
			out := make([]byte, len(input))
			for i := 0; i < len(input); i += 4 {
				out[i] = input[i+3]
				out[i+1] = input[i+2]
				out[i+2] = input[i+1]
				out[i+3] = input[i]
			}
			return out, nil
		case "upper":
			return []byte(strings.ToUpper(string(input))), nil
		case "lower":
			return []byte(strings.ToLower(string(input))), nil
		case "trim":
			return bytes.TrimSpace(input), nil
		case "strip_ws":
			s := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
					return -1
				}
				return r
			}, string(input))
			return []byte(s), nil
		default:
			return nil, fmt.Errorf("unsupported byte transform action %q", p["action"])
		}
	})
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("decompressed output exceeds safety cap of %d bytes", limit)
	}
	return data, nil
}
