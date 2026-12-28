// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_encoding.go
 * @brief Encoding and decoding operations (Base64/32/58, ASCII85, Hex, Binary, URL, HTML, Unicode, Punycode).
 */

package cryptolab

import (
	"bytes"
	"context"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func init() {
	registerEncodingOps()
}

func registerEncodingOps() {
	base64Variants := []ParamOption{
		{Value: "std", Label: "Standard (RFC 4648)"},
		{Value: "url", Label: "URL-Safe"},
		{Value: "raw_std", Label: "Raw Standard (No Padding)"},
		{Value: "raw_url", Label: "Raw URL-Safe (No Padding)"},
	}

	Register(OpSpec{
		ID:               "to_base64",
		Category:         CategoryEncoding,
		Name:             "To Base64",
		Summary:          "Encode bytes using Base64 (Standard, URL-Safe, or unpadded).",
		ReversiblePairID: "from_base64",
		Params: []ParamSpec{
			{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "std", Options: base64Variants},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		switch p["variant"] {
		case "url":
			return []byte(base64.URLEncoding.EncodeToString(input)), nil
		case "raw_std":
			return []byte(base64.RawStdEncoding.EncodeToString(input)), nil
		case "raw_url":
			return []byte(base64.RawURLEncoding.EncodeToString(input)), nil
		default:
			return []byte(base64.StdEncoding.EncodeToString(input)), nil
		}
	})

	Register(OpSpec{
		ID:               "from_base64",
		Category:         CategoryEncoding,
		Name:             "From Base64",
		Summary:          "Decode Base64 text, ignoring whitespace.",
		ReversiblePairID: "to_base64",
		Params: []ParamSpec{
			{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "auto", Options: append([]ParamOption{{Value: "auto", Label: "Auto-detect"}}, base64Variants...)},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return decodeBase64Flexible(input, p["variant"])
	})

	base32Variants := []ParamOption{
		{Value: "std", Label: "Standard (RFC 4648)"},
		{Value: "hex", Label: "Extended Hex"},
		{Value: "std_raw", Label: "Standard (No Padding)"},
		{Value: "hex_raw", Label: "Hex (No Padding)"},
	}

	Register(OpSpec{
		ID:               "to_base32",
		Category:         CategoryEncoding,
		Name:             "To Base32",
		Summary:          "Encode bytes using Base32.",
		ReversiblePairID: "from_base32",
		Params: []ParamSpec{
			{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "std", Options: base32Variants},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		enc := base32EncodingFor(p["variant"])
		return []byte(enc.EncodeToString(input)), nil
	})

	Register(OpSpec{
		ID:               "from_base32",
		Category:         CategoryEncoding,
		Name:             "From Base32",
		Summary:          "Decode Base32 text, ignoring whitespace.",
		ReversiblePairID: "to_base32",
		Params: []ParamSpec{
			{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "std", Options: base32Variants},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		cleaned := strings.ToUpper(strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
				return -1
			}
			return r
		}, string(input)))
		enc := base32EncodingFor(p["variant"])
		return enc.DecodeString(cleaned)
	})

	Register(OpSpec{
		ID:               "to_base58",
		Category:         CategoryEncoding,
		Name:             "To Base58",
		Summary:          "Encode bytes with the Bitcoin Base58 alphabet, preserving leading zero bytes as '1'.",
		ReversiblePairID: "from_base58",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return []byte(encodeBase58(input)), nil
	})

	Register(OpSpec{
		ID:               "from_base58",
		Category:         CategoryEncoding,
		Name:             "From Base58",
		Summary:          "Decode Bitcoin Base58 text, preserving leading '1's as zero bytes.",
		ReversiblePairID: "to_base58",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return decodeBase58(strings.TrimSpace(string(input)))
	})

	Register(OpSpec{
		ID:               "to_ascii85",
		Category:         CategoryEncoding,
		Name:             "To ASCII85",
		Summary:          "Encode bytes using ASCII85 (Base85).",
		ReversiblePairID: "from_ascii85",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		dst := make([]byte, ascii85.MaxEncodedLen(len(input)))
		n := ascii85.Encode(dst, input)
		return dst[:n], nil
	})

	Register(OpSpec{
		ID:               "from_ascii85",
		Category:         CategoryEncoding,
		Name:             "From ASCII85",
		Summary:          "Decode ASCII85 (Base85) text.",
		ReversiblePairID: "to_ascii85",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		dst := make([]byte, len(input)+4)
		ndst, _, err := ascii85.Decode(dst, input, true)
		if err != nil {
			return nil, err
		}
		return dst[:ndst], nil
	})

	hexDelims := []ParamOption{
		{Value: "none", Label: "Continuous Hex (7f454c46)"},
		{Value: "space", Label: "Space Separated (7f 45 4c 46)"},
		{Value: "word2", Label: "2-Byte Words (7f45 4c46)"},
		{Value: "colon", Label: "Colon Separated (7f:45:4c:46)"},
		{Value: "hyphen", Label: "Hyphen Separated (7f-45-4c-46)"},
		{Value: "0x", Label: "0x Prefix (0x7f 0x45)"},
		{Value: "c_array", Label: "C / Go Byte Array ({ 0x7f, 0x45 })"},
		{Value: `\x`, Label: `\x Escape (\x7f\x45)`},
		{Value: "xxd", Label: "xxd Hexdump (00000000: 7f45 ...  .ELF)"},
		{Value: "hexdump_c", Label: "Canonical hexdump -C (00000000  7f 45 ...  |.ELF|)"},
	}

	hexInputFormats := []ParamOption{
		{Value: "auto", Label: `Auto-Detect (Hex String / xxd / hexdump -C / 0x / \x / C Array)`},
		{Value: "hexdump", Label: "Hexdump Listing (xxd / hexdump -C / Wireshark / GDB)"},
		{Value: "raw", Label: "Hex String (Continuous / Space / Colon / Hyphen / 0x)"},
		{Value: "escaped", Label: `Escaped & Byte Array (\xHH / %HH / b"..." / { 0x.. })`},
	}

	Register(OpSpec{
		ID:               "to_hex",
		Category:         CategoryEncoding,
		Name:             "To Hex",
		Summary:          `Encode bytes as raw/delimited hex, 0x/\x, C array, xxd, or hexdump -C.`,
		ReversiblePairID: "from_hex",
		Params: []ParamSpec{
			{Key: "delimiter", Label: "Hex Format", Kind: ParamSelect, Default: "none", Options: hexDelims},
			{Key: "uppercase", Label: "Uppercase", Kind: ParamBool, Default: "false"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		upper := paramBool(p, "uppercase", false)
		return EncodeHexMultiFormat(input, p["delimiter"], upper), nil
	})

	Register(OpSpec{
		ID:               "from_hex",
		Category:         CategoryEncoding,
		Name:             "From Hex",
		Summary:          `Decode raw/spaced/colon hex, 0x/\x, C arrays, xxd, or hexdump -C.`,
		ReversiblePairID: "to_hex",
		Params: []ParamSpec{
			{Key: "input_format", Label: "Input Format", Kind: ParamSelect, Default: "auto", Options: hexInputFormats},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return DecodeHexMultiFormat(input, p["input_format"])
	})

	Register(OpSpec{
		ID:               "to_binary",
		Category:         CategoryEncoding,
		Name:             "To Binary",
		Summary:          "Encode bytes as 8-bit binary strings.",
		ReversiblePairID: "from_binary",
		Params: []ParamSpec{
			{Key: "delimiter", Label: "Delimiter", Kind: ParamSelect, Default: "space", Options: []ParamOption{
				{Value: "space", Label: "Space"},
				{Value: "none", Label: "None"},
			}},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		sep := " "
		if p["delimiter"] == "none" {
			sep = ""
		}
		var b strings.Builder
		for i, c := range input {
			if i > 0 && sep != "" {
				b.WriteString(sep)
			}
			fmt.Fprintf(&b, "%08b", c)
		}
		return []byte(b.String()), nil
	})

	Register(OpSpec{
		ID:               "from_binary",
		Category:         CategoryEncoding,
		Name:             "From Binary",
		Summary:          "Decode 8-bit binary strings into bytes.",
		ReversiblePairID: "to_binary",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		cleaned := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '_' {
				return -1
			}
			return r
		}, string(input))
		if len(cleaned) == 0 {
			return []byte{}, nil
		}
		if len(cleaned)%8 != 0 {
			return nil, fmt.Errorf("binary input length %d is not a multiple of 8 bits", len(cleaned))
		}
		out := make([]byte, len(cleaned)/8)
		for i := 0; i < len(out); i++ {
			v, err := strconv.ParseUint(cleaned[i*8:(i+1)*8], 2, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid binary octet at index %d: %w", i, err)
			}
			out[i] = byte(v)
		}
		return out, nil
	})

	Register(OpSpec{
		ID:               "url_encode",
		Category:         CategoryEncoding,
		Name:             "URL Encode",
		Summary:          "Percent-encode text for query, path, or all characters.",
		ReversiblePairID: "url_decode",
		Params: []ParamSpec{
			{Key: "mode", Label: "Mode", Kind: ParamSelect, Default: "query", Options: []ParamOption{
				{Value: "query", Label: "Query Component"},
				{Value: "path", Label: "Path Segment"},
				{Value: "all", Label: "Encode All Bytes"},
			}},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		switch p["mode"] {
		case "path":
			return []byte(url.PathEscape(string(input))), nil
		case "all":
			var b strings.Builder
			for _, c := range input {
				fmt.Fprintf(&b, "%%%02X", c)
			}
			return []byte(b.String()), nil
		default:
			return []byte(url.QueryEscape(string(input))), nil
		}
	})

	Register(OpSpec{
		ID:               "url_decode",
		Category:         CategoryEncoding,
		Name:             "URL Decode",
		Summary:          "Decode percent-encoded URL query or path text.",
		ReversiblePairID: "url_encode",
		Params: []ParamSpec{
			{Key: "mode", Label: "Mode", Kind: ParamSelect, Default: "query", Options: []ParamOption{
				{Value: "query", Label: "Query Component"},
				{Value: "path", Label: "Path Segment"},
			}},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		if p["mode"] == "path" {
			s, err := url.PathUnescape(string(input))
			return []byte(s), err
		}
		s, err := url.QueryUnescape(string(input))
		return []byte(s), err
	})

	Register(OpSpec{
		ID:               "html_encode",
		Category:         CategoryEncoding,
		Name:             "HTML Encode",
		Summary:          "Escape HTML special characters as entities.",
		ReversiblePairID: "html_decode",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return []byte(html.EscapeString(string(input))), nil
	})

	Register(OpSpec{
		ID:               "html_decode",
		Category:         CategoryEncoding,
		Name:             "HTML Decode",
		Summary:          "Unescape HTML entities back to characters.",
		ReversiblePairID: "html_encode",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return []byte(html.UnescapeString(string(input))), nil
	})

	Register(OpSpec{
		ID:               "unicode_escape",
		Category:         CategoryEncoding,
		Name:             "Unicode Escape",
		Summary:          "Escape runes as \\uXXXX or \\UXXXXXXXX sequences.",
		ReversiblePairID: "unicode_unescape",
		Params: []ParamSpec{
			{Key: "all_chars", Label: "Escape ASCII Too", Kind: ParamBool, Default: "false"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		escapeAll := paramBool(p, "all_chars", false)
		var b strings.Builder
		for _, r := range string(input) {
			if !escapeAll && r >= 0x20 && r <= 0x7e && r != '\\' {
				b.WriteRune(r)
				continue
			}
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		}
		return []byte(b.String()), nil
	})

	Register(OpSpec{
		ID:               "unicode_unescape",
		Category:         CategoryEncoding,
		Name:             "Unicode Unescape",
		Summary:          "Unescape \\uXXXX and \\UXXXXXXXX sequences to UTF-8.",
		ReversiblePairID: "unicode_escape",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		s := string(input)
		var out bytes.Buffer
		for i := 0; i < len(s); {
			if s[i] == '\\' && i+1 < len(s) {
				if s[i+1] == 'u' && i+6 <= len(s) {
					v, err := strconv.ParseUint(s[i+2:i+6], 16, 32)
					if err == nil {
						r := rune(v)
						// Handle UTF-16 surrogate pairs.
						if r >= 0xD800 && r <= 0xDBFF && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
							v2, err2 := strconv.ParseUint(s[i+8:i+12], 16, 32)
							if err2 == nil && v2 >= 0xDC00 && v2 <= 0xDFFF {
								combined := 0x10000 + ((r - 0xD800) << 10) + (rune(v2) - 0xDC00)
								out.WriteRune(combined)
								i += 12
								continue
							}
						}
						out.WriteRune(r)
						i += 6
						continue
					}
				} else if s[i+1] == 'U' && i+10 <= len(s) {
					v, err := strconv.ParseUint(s[i+2:i+10], 16, 32)
					if err == nil && utf8.ValidRune(rune(v)) {
						out.WriteRune(rune(v))
						i += 10
						continue
					}
				}
			}
			out.WriteByte(s[i])
			i++
		}
		return out.Bytes(), nil
	})

	Register(OpSpec{
		ID:               "punycode_encode",
		Category:         CategoryEncoding,
		Name:             "Punycode Encode",
		Summary:          "Convert an internationalized domain name (IDN) to ASCII Punycode.",
		ReversiblePairID: "punycode_decode",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		res, err := idna.ToASCII(strings.TrimSpace(string(input)))
		if err != nil {
			return nil, err
		}
		return []byte(res), nil
	})

	Register(OpSpec{
		ID:               "punycode_decode",
		Category:         CategoryEncoding,
		Name:             "Punycode Decode",
		Summary:          "Convert an ASCII Punycode domain name back to Unicode.",
		ReversiblePairID: "punycode_encode",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		res, err := idna.ToUnicode(strings.TrimSpace(string(input)))
		if err != nil {
			return nil, err
		}
		return []byte(res), nil
	})
}

func base32EncodingFor(variant string) *base32.Encoding {
	switch variant {
	case "hex":
		return base32.HexEncoding
	case "std_raw":
		return base32.StdEncoding.WithPadding(base32.NoPadding)
	case "hex_raw":
		return base32.HexEncoding.WithPadding(base32.NoPadding)
	default:
		return base32.StdEncoding
	}
}

func encodeBase58(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	x := new(big.Int).SetBytes(input)
	base := big.NewInt(58)
	mod := new(big.Int)
	var rev []byte
	for x.Sign() > 0 {
		x.QuoRem(x, base, mod)
		rev = append(rev, base58Alphabet[mod.Int64()])
	}
	out := make([]byte, zeros+len(rev))
	for i := 0; i < zeros; i++ {
		out[i] = '1'
	}
	for i := 0; i < len(rev); i++ {
		out[zeros+i] = rev[len(rev)-1-i]
	}
	return string(out)
}

func decodeBase58(input string) ([]byte, error) {
	if input == "" {
		return []byte{}, nil
	}
	var alphaIdx [128]int
	for i := range alphaIdx {
		alphaIdx[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		alphaIdx[base58Alphabet[i]] = i
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == '1' {
		zeros++
	}
	x := big.NewInt(0)
	base := big.NewInt(58)
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c >= 128 || alphaIdx[c] < 0 {
			return nil, fmt.Errorf("invalid base58 character %q at index %d", c, i)
		}
		x.Mul(x, base)
		x.Add(x, big.NewInt(int64(alphaIdx[c])))
	}
	decoded := x.Bytes()
	out := make([]byte, zeros+len(decoded))
	copy(out[zeros:], decoded)
	return out, nil
}

// Keep reference to errors package so edits remain straightforward.
var _ = errors.New
