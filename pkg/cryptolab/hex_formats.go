// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file hex_formats.go
 * @brief Universal multi-format hexadecimal and hexdump encoder/decoder supporting raw hex strings,
 *        delimited hex (space, 2-byte word, colon, hyphen, comma), 0x prefixes, \x and %HH escapes,
 *        C/Go/Rust byte array literals (including xxd -i), xxd (-g1/-g2/-g4/-g8), canonical hexdump -C
 *        (including '*' duplicate-row compression and trailing EOF offset lines), Wireshark/tcpdump -X,
 *        od -tx1, and GDB memory dumps without corrupting hex-looking ASCII gutter text.
 */

package cryptolab

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var (
	hexFormatRegexOnce sync.Once
	reColonOffsetLine  *regexp.Regexp
	reSpaceOffset2Gap  *regexp.Regexp
	reSpaceOffsetPipe  *regexp.Regexp
	reOdSingleSpace    *regexp.Regexp
	reOffsetOnlyLine   *regexp.Regexp
	reCArray0xToken    *regexp.Regexp
	rePureBackslashX   *regexp.Regexp
	rePurePercentHex   *regexp.Regexp
)

func initHexFormatRegexes() {
	hexFormatRegexOnce.Do(func() {
		reColonOffsetLine = regexp.MustCompile(`^\s*(?:0[xX])?([0-9a-fA-F]{2,16}):[ \t]+(.+)$`)
		reSpaceOffset2Gap = regexp.MustCompile(`^\s*(?:0[xX])?([0-9a-fA-F]{4,16})[ \t]{2,}(.+)$`)
		reSpaceOffsetPipe = regexp.MustCompile(`^\s*(?:0[xX])?([0-9a-fA-F]{4,16})[ \t]+(.+\|.*)$`)
		reOdSingleSpace = regexp.MustCompile(`^\s*([0-9a-fA-F]{6,16})[ \t]+([0-9a-fA-F]{2}(?:[ \t]+[0-9a-fA-F]{2})+)\s*$`)
		reOffsetOnlyLine = regexp.MustCompile(`^\s*(?:0[xX])?([0-9a-fA-F]{4,16}):?\s*$`)
		reCArray0xToken = regexp.MustCompile(`0[xX]([0-9a-fA-F]{1,16})`)
		rePureBackslashX = regexp.MustCompile(`^(?:\\x[0-9a-fA-F]{2}|\s)+$`)
		rePurePercentHex = regexp.MustCompile(`^(?:%[0-9a-fA-F]{2}|\s)+$`)
	})
}

type parsedHexdumpLine struct {
	kind      string // "data" | "star" | "eof_offset"
	hasOffset bool
	offset    uint64
	rest      string
}

// LooksLikeHexdump reports whether input matches a structured multi-column hexdump listing
// (such as xxd, hexdump -C, Wireshark/tcpdump -X, od -tx1, or GDB x/bx output).
func LooksLikeHexdump(input []byte) bool {
	initHexFormatRegexes()
	trimmed := strings.TrimSpace(string(input))
	if trimmed == "" {
		return false
	}
	lines, ok := classifyHexdumpLines(trimmed)
	if !ok {
		return false
	}
	dataCount := 0
	for _, ln := range lines {
		if ln.kind == "data" {
			rowBytes, err := scanHexdumpRowBytes(ln.rest, 0)
			if err != nil || len(rowBytes) == 0 {
				return false
			}
			dataCount++
		}
	}
	return dataCount > 0
}

func classifyHexdumpLines(s string) ([]parsedHexdumpLine, bool) {
	initHexFormatRegexes()
	rawLines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	parsed := make([]parsedHexdumpLine, 0, len(rawLines))
	dataLines := 0

	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			parsed = append(parsed, parsedHexdumpLine{kind: "star"})
			continue
		}
		if m := reColonOffsetLine.FindStringSubmatch(raw); m != nil {
			off, err := strconv.ParseUint(m[1], 16, 64)
			parsed = append(parsed, parsedHexdumpLine{
				kind:      "data",
				hasOffset: err == nil,
				offset:    off,
				rest:      m[2],
			})
			dataLines++
			continue
		}
		if m := reSpaceOffset2Gap.FindStringSubmatch(raw); m != nil {
			off, err := strconv.ParseUint(m[1], 16, 64)
			parsed = append(parsed, parsedHexdumpLine{
				kind:      "data",
				hasOffset: err == nil,
				offset:    off,
				rest:      m[2],
			})
			dataLines++
			continue
		}
		if m := reSpaceOffsetPipe.FindStringSubmatch(raw); m != nil {
			off, err := strconv.ParseUint(m[1], 16, 64)
			parsed = append(parsed, parsedHexdumpLine{
				kind:      "data",
				hasOffset: err == nil,
				offset:    off,
				rest:      m[2],
			})
			dataLines++
			continue
		}
		if m := reOdSingleSpace.FindStringSubmatch(raw); m != nil {
			base := 16
			if len(m[1]) == 7 {
				base = 8
			}
			off, err := strconv.ParseUint(m[1], base, 64)
			parsed = append(parsed, parsedHexdumpLine{
				kind:      "data",
				hasOffset: err == nil,
				offset:    off,
				rest:      m[2],
			})
			dataLines++
			continue
		}
		if m := reOffsetOnlyLine.FindStringSubmatch(raw); m != nil {
			off, err := strconv.ParseUint(m[1], 16, 64)
			parsed = append(parsed, parsedHexdumpLine{
				kind:      "eof_offset",
				hasOffset: err == nil,
				offset:    off,
			})
			continue
		}
		return nil, false
	}

	if dataLines == 0 {
		return nil, false
	}
	return parsed, true
}

func isAllHexDigits(s string) bool {
	initHexFormatRegexes()
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// scanHexdumpRowBytes extracts strictly the hex-column bytes from the portion of a hexdump line
// after its leading offset, halting cleanly before any unquoted or pipe-delimited ASCII column.
func scanHexdumpRowBytes(rest string, lineByteLimit int) ([]byte, error) {
	initHexFormatRegexes()
	// If a canonical '|...|' pipe gutter appears after at least one character, strip from '|'.
	if pipeIdx := strings.IndexByte(rest, '|'); pipeIdx > 0 {
		rest = rest[:pipeIdx]
	}

	i := 0
	n := len(rest)
	for i < n && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}

	var hexBuf strings.Builder
	bytesOnLine := 0
	firstGroupHexLen := 0

	for i < n {
		if lineByteLimit > 0 && bytesOnLine >= lineByteLimit {
			break
		}

		start := i
		for i < n && rest[i] != ' ' && rest[i] != '\t' {
			i++
		}
		tok := rest[start:i]
		had0x := false
		if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") {
			had0x = true
			tok = strings.TrimSuffix(tok[2:], ",")
			if len(tok) == 1 && isAllHexDigits(tok) {
				tok = "0" + tok
			}
		}

		if len(tok) < 2 || len(tok)%2 != 0 || len(tok) > 16 || !isAllHexDigits(tok) {
			if bytesOnLine == 0 {
				return nil, fmt.Errorf("invalid hex group %q in hexdump row", rest[start:i])
			}
			// Reached unquoted ASCII column when spaces were collapsed.
			break
		}
		if firstGroupHexLen == 0 {
			firstGroupHexLen = len(tok)
		} else if len(tok) > firstGroupHexLen {
			// A wider hex-looking ASCII word (e.g. "deadbeefcafebabe" after 4-char groups) belongs to ASCII gutter.
			break
		}

		hexBuf.WriteString(tok)
		bytesOnLine += len(tok) / 2

		// Measure horizontal whitespace gap following this hex group.
		wsStart := i
		spaceEquiv := 0
		sawTab := false
		for i < n && (rest[i] == ' ' || rest[i] == '\t') {
			if rest[i] == '\t' {
				sawTab = true
				spaceEquiv += 2
			} else {
				spaceEquiv++
			}
			i++
		}
		_ = wsStart

		if i >= n {
			break
		}
		// GDB x/bx uses tabs between 0x-prefixed bytes without an ASCII column.
		if had0x && sawTab {
			continue
		}
		if spaceEquiv >= 2 {
			// Canonical hexdump -C / Wireshark has a single 2-space divider after byte 8 of 16.
			if firstGroupHexLen == 2 && bytesOnLine == 8 && spaceEquiv == 2 && (lineByteLimit == 0 || lineByteLimit > 8) {
				// Peek next token: must be a valid 2-hex-char byte to continue across the 8-byte divider.
				nextEnd := i
				for nextEnd < n && rest[nextEnd] != ' ' && rest[nextEnd] != '\t' {
					nextEnd++
				}
				nextTok := rest[i:nextEnd]
				if len(nextTok) == 2 && isAllHexDigits(nextTok) {
					continue
				}
			}
			// Otherwise, 2+ spaces mark the boundary into the right-hand ASCII preview column.
			break
		}
	}

	if hexBuf.Len() == 0 {
		return nil, errors.New("hexdump line contained zero hex bytes")
	}
	return hex.DecodeString(hexBuf.String())
}

func decodeHexdumpLines(lines []parsedHexdumpLine) ([]byte, error) {
	initHexFormatRegexes()
	// Infer constant row byte stride from adjacent data lines without '*' between them (e.g. 0x10 - 0x00 = 16).
	lineStride := 0
	for i := 0; i+1 < len(lines); i++ {
		a, b := lines[i], lines[i+1]
		if a.kind == "data" && b.kind == "data" && a.hasOffset && b.hasOffset && b.offset > a.offset {
			diff := b.offset - a.offset
			if diff >= 4 && diff <= 64 {
				lineStride = int(diff)
				break
			}
		}
	}

	var out bytes.Buffer
	var prevRow []byte
	var expectedNextOffset uint64
	havePrevOffset := false
	sawStar := false

	const maxStarExpandBytes = 16 * 1024 * 1024

	expandStarUpTo := func(targetOffset uint64) {
		if !sawStar || !havePrevOffset || len(prevRow) == 0 || targetOffset <= expectedNextOffset {
			return
		}
		gap := targetOffset - expectedNextOffset
		if gap > maxStarExpandBytes {
			return
		}
		for gap >= uint64(len(prevRow)) {
			out.Write(prevRow)
			gap -= uint64(len(prevRow))
		}
		if gap > 0 {
			out.Write(prevRow[:gap])
		}
	}

	for _, ln := range lines {
		switch ln.kind {
		case "star":
			sawStar = true
		case "eof_offset":
			if ln.hasOffset {
				expandStarUpTo(ln.offset)
			}
			sawStar = false
		case "data":
			if ln.hasOffset && sawStar {
				expandStarUpTo(ln.offset)
			}
			sawStar = false
			rowBytes, err := scanHexdumpRowBytes(ln.rest, lineStride)
			if err != nil {
				return nil, err
			}
			out.Write(rowBytes)
			prevRow = rowBytes
			if ln.hasOffset {
				expectedNextOffset = ln.offset + uint64(len(rowBytes))
				havePrevOffset = true
			}
		}
	}
	return out.Bytes(), nil
}

// DecodeHexMultiFormat decodes hexadecimal data across raw, delimited, escaped, C/Go array, and
// multi-column hexdump formats (xxd, hexdump -C, Wireshark, GDB, od -tx1).
//
// Supported format hints:
//   - "" or "auto": automatically detects hexdump, C/Go 0x array, \x or %HH escapes, or raw/delimited hex
//   - "hexdump": requires structured hexdump lines
//   - "escaped": decodes \xHH, %HH, b"...", or { 0xHH, ... } array literals
//   - "raw": decodes continuous or delimiter-separated hex strings
func DecodeHexMultiFormat(input []byte, format string) ([]byte, error) {
	initHexFormatRegexes()
	trimmed := strings.TrimSpace(string(input))
	if trimmed == "" {
		return []byte{}, nil
	}
	mode := strings.ToLower(strings.TrimSpace(format))

	if mode == "hexdump" {
		if lines, ok := classifyHexdumpLines(trimmed); ok {
			return decodeHexdumpLines(lines)
		}
		return nil, errors.New("input does not match a recognized hexdump format (expected offset + hex bytes, e.g. xxd or hexdump -C)")
	}

	if mode == "" || mode == "auto" {
		// 1. Structured multi-column hexdump (xxd, hexdump -C, Wireshark, GDB, od -tx1)
		if lines, ok := classifyHexdumpLines(trimmed); ok {
			if decoded, err := decodeHexdumpLines(lines); err == nil {
				return decoded, nil
			}
		}
		// 2. C / Go / Rust / xxd -i array initializer containing { 0x.., 0x.. }
		if out, ok, err := tryDecodeBraceHexArray(trimmed); ok {
			return out, err
		}
		// 3. Python / C quoted or unquoted \xHH escape sequences or %HH sequences
		if out, ok, err := tryDecodeEscapedHex(trimmed, false); ok {
			return out, err
		}
	}

	if mode == "escaped" {
		if out, ok, err := tryDecodeBraceHexArray(trimmed); ok {
			return out, err
		}
		if out, ok, err := tryDecodeEscapedHex(trimmed, true); ok {
			return out, err
		}
		return decodeDelimitedOrRawHex(trimmed)
	}

	return decodeDelimitedOrRawHex(trimmed)
}

func tryDecodeBraceHexArray(s string) ([]byte, bool, error) {
	initHexFormatRegexes()
	openIdx := strings.IndexAny(s, "{[")
	closeIdx := strings.LastIndexAny(s, "}]")
	if openIdx < 0 || closeIdx <= openIdx {
		return nil, false, nil
	}
	body := s[openIdx+1 : closeIdx]
	if !strings.Contains(body, "0x") && !strings.Contains(body, "0X") {
		return nil, false, nil
	}
	matches := reCArray0xToken.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return nil, false, nil
	}
	var hexBuf strings.Builder
	for _, m := range matches {
		tok := m[1]
		if len(tok)%2 != 0 {
			tok = "0" + tok
		}
		hexBuf.WriteString(tok)
	}
	out, err := hex.DecodeString(hexBuf.String())
	return out, true, err
}

func tryDecodeEscapedHex(s string, allowMixedLiterals bool) ([]byte, bool, error) {
	initHexFormatRegexes()
	unquoted := s
	isPythonBytes := false
	if (strings.HasPrefix(unquoted, `b"`) && strings.HasSuffix(unquoted, `"`)) ||
		(strings.HasPrefix(unquoted, `b'`) && strings.HasSuffix(unquoted, `'`)) ||
		(strings.HasPrefix(unquoted, `B"`) && strings.HasSuffix(unquoted, `"`)) ||
		(strings.HasPrefix(unquoted, `B'`) && strings.HasSuffix(unquoted, `'`)) {
		isPythonBytes = true
		unquoted = unquoted[2 : len(unquoted)-1]
	} else if len(unquoted) >= 2 && ((unquoted[0] == '"' && unquoted[len(unquoted)-1] == '"') || (unquoted[0] == '\'' && unquoted[len(unquoted)-1] == '\'')) {
		if strings.Contains(unquoted, `\x`) || strings.Contains(unquoted, `\X`) {
			unquoted = unquoted[1 : len(unquoted)-1]
		}
	}

	normX := strings.ReplaceAll(unquoted, `\X`, `\x`)
	if rePureBackslashX.MatchString(normX) {
		var hexBuf strings.Builder
		for i := 0; i < len(normX); i++ {
			if normX[i] == '\\' && i+3 < len(normX) && normX[i+1] == 'x' {
				hexBuf.WriteString(normX[i+2 : i+4])
				i += 3
			}
		}
		out, err := hex.DecodeString(hexBuf.String())
		return out, true, err
	}

	if rePurePercentHex.MatchString(unquoted) {
		var hexBuf strings.Builder
		for i := 0; i < len(unquoted); i++ {
			if unquoted[i] == '%' && i+2 < len(unquoted) {
				hexBuf.WriteString(unquoted[i+1 : i+3])
				i += 2
			}
		}
		out, err := hex.DecodeString(hexBuf.String())
		return out, true, err
	}

	if (isPythonBytes || allowMixedLiterals) && (strings.Contains(unquoted, `\x`) || strings.Contains(unquoted, `\X`)) {
		var out []byte
		for i := 0; i < len(unquoted); i++ {
			if unquoted[i] == '\\' && i+1 < len(unquoted) {
				switch unquoted[i+1] {
				case 'x', 'X':
					if i+3 >= len(unquoted) || !isAllHexDigits(unquoted[i+2:i+4]) {
						return nil, true, fmt.Errorf("invalid \\x escape at offset %d", i)
					}
					b, _ := strconv.ParseUint(unquoted[i+2:i+4], 16, 8)
					out = append(out, byte(b))
					i += 3
					continue
				case 'n':
					out = append(out, '\n')
					i++
					continue
				case 'r':
					out = append(out, '\r')
					i++
					continue
				case 't':
					out = append(out, '\t')
					i++
					continue
				case '0':
					out = append(out, 0)
					i++
					continue
				case '\\', '"', '\'':
					out = append(out, unquoted[i+1])
					i++
					continue
				}
			}
			out = append(out, unquoted[i])
		}
		return out, true, nil
	}

	return nil, false, nil
}

func decodeDelimitedOrRawHex(s string) ([]byte, error) {
	initHexFormatRegexes()
	// Strip surrounding quotes if user pasted a quoted hex literal like "7f454c46".
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}

	// Tokenize across common byte separators so per-token 0x1 -> 01 padding works cleanly.
	has0x := strings.Contains(s, "0x") || strings.Contains(s, "0X")
	if has0x {
		tokens := strings.FieldsFunc(s, func(r rune) bool {
			switch r {
			case ' ', '\t', '\n', '\r', ',', ';', ':', '-', '{', '}', '[', ']':
				return true
			default:
				return false
			}
		})
		if len(tokens) > 0 {
			var hexBuf strings.Builder
			allValid := true
			for _, tok := range tokens {
				tok = strings.ReplaceAll(tok, "_", "")
				if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") {
					tok = tok[2:]
				}
				if tok == "" || !isAllHexDigits(tok) {
					allValid = false
					break
				}
				if len(tok)%2 != 0 {
					tok = "0" + tok
				}
				hexBuf.WriteString(tok)
			}
			if allValid && hexBuf.Len() > 0 {
				return hex.DecodeString(hexBuf.String())
			}
		}
	}

	replacer := strings.NewReplacer(
		"0x", "", "0X", "",
		`\x`, "", `\X`, "",
		":", "", "-", "", ",", "", ";", "", "_", "",
		" ", "", "\t", "", "\n", "", "\r", "",
	)
	cleaned := replacer.Replace(s)
	if cleaned == "" {
		return []byte{}, nil
	}
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return nil, fmt.Errorf("invalid hex character %q (U+%04X) at offset %d; supported inputs include raw/spaced/colon hex, 0x/\\x bytes, C arrays, and xxd/hexdump -C listings", rune(c), rune(c), i)
		}
	}
	if len(cleaned)%2 != 0 {
		cleaned = "0" + cleaned
	}
	return hex.DecodeString(cleaned)
}

// EncodeHexMultiFormat encodes raw bytes into any requested hexadecimal string, C array, or hexdump format.
func EncodeHexMultiFormat(input []byte, format string, upper bool) []byte {
	initHexFormatRegexes()
	mode := strings.ToLower(strings.TrimSpace(format))
	switch mode {
	case "xxd":
		return FormatHexdump(input, "xxd", upper)
	case "xxd_g1":
		return FormatHexdump(input, "xxd_g1", upper)
	case "hexdump_c", "canonical", "hexdump":
		return FormatHexdump(input, "canonical", upper)
	case "c_include":
		return FormatHexdump(input, "c_include", upper)
	}

	if len(input) == 0 {
		if mode == "c_array" {
			return []byte("{}")
		}
		return []byte{}
	}

	raw := hex.EncodeToString(input)
	if upper {
		raw = strings.ToUpper(raw)
	}
	if mode == "" || mode == "none" {
		return []byte(raw)
	}

	var b strings.Builder
	switch mode {
	case "word2":
		for i := 0; i < len(raw); i += 4 {
			if i > 0 {
				b.WriteByte(' ')
			}
			end := i + 4
			if end > len(raw) {
				end = len(raw)
			}
			b.WriteString(raw[i:end])
		}
	case "c_array":
		b.WriteString("{\n  ")
		for idx := 0; idx < len(input); idx++ {
			if idx > 0 {
				if idx%12 == 0 {
					b.WriteString(",\n  ")
				} else {
					b.WriteString(", ")
				}
			}
			b.WriteString("0x")
			b.WriteString(raw[idx*2 : idx*2+2])
		}
		b.WriteString("\n}")
	default:
		for i := 0; i < len(raw); i += 2 {
			pair := raw[i : i+2]
			switch mode {
			case "space":
				if i > 0 {
					b.WriteByte(' ')
				}
				b.WriteString(pair)
			case "colon":
				if i > 0 {
					b.WriteByte(':')
				}
				b.WriteString(pair)
			case "hyphen", "dash":
				if i > 0 {
					b.WriteByte('-')
				}
				b.WriteString(pair)
			case "0x":
				if i > 0 {
					b.WriteByte(' ')
				}
				b.WriteString("0x")
				b.WriteString(pair)
			case `\x`:
				b.WriteString(`\x`)
				b.WriteString(pair)
			default:
				b.WriteString(pair)
			}
		}
	}
	return []byte(b.String())
}

// FormatHexdump formats raw bytes as a multi-column hexdump ("canonical" for hexdump -C,
// "xxd" for 2-byte grouped xxd, "xxd_g1" for 1-byte grouped xxd, or "c_include" for xxd -i).
func FormatHexdump(input []byte, style string, upper bool) []byte {
	initHexFormatRegexes()
	mode := strings.ToLower(strings.TrimSpace(style))
	if mode == "c_include" {
		var b strings.Builder
		b.WriteString("unsigned char payload[] = {")
		hexFmt := "0x%02x"
		if upper {
			hexFmt = "0x%02X"
		}
		for i, c := range input {
			if i%12 == 0 {
				b.WriteString("\n  ")
			} else {
				b.WriteString(" ")
			}
			fmt.Fprintf(&b, hexFmt, c)
			if i+1 < len(input) {
				b.WriteByte(',')
			}
		}
		if len(input) > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "};\nunsigned int payload_len = %d;", len(input))
		return []byte(b.String())
	}

	if len(input) == 0 {
		return []byte{}
	}

	byteFmt := "%02x"
	offFmt := "%08x"
	if upper {
		byteFmt = "%02X"
		offFmt = "%08X"
	}

	var b strings.Builder
	switch mode {
	case "xxd":
		for off := 0; off < len(input); off += 16 {
			end := off + 16
			if end > len(input) {
				end = len(input)
			}
			line := input[off:end]
			fmt.Fprintf(&b, offFmt+": ", off)
			for i := 0; i < 16; i += 2 {
				if i < len(line) {
					fmt.Fprintf(&b, byteFmt, line[i])
					if i+1 < len(line) {
						fmt.Fprintf(&b, byteFmt, line[i+1])
					} else {
						b.WriteString("  ")
					}
				} else {
					b.WriteString("    ")
				}
				b.WriteByte(' ')
			}
			b.WriteByte(' ')
			writePrintableASCII(&b, line)
			b.WriteByte('\n')
		}
	case "xxd_g1":
		for off := 0; off < len(input); off += 16 {
			end := off + 16
			if end > len(input) {
				end = len(input)
			}
			line := input[off:end]
			fmt.Fprintf(&b, offFmt+": ", off)
			for i := 0; i < 16; i++ {
				if i < len(line) {
					fmt.Fprintf(&b, byteFmt+" ", line[i])
				} else {
					b.WriteString("   ")
				}
			}
			b.WriteByte(' ')
			writePrintableASCII(&b, line)
			b.WriteByte('\n')
		}
	default: // "canonical" (hexdump -C)
		for off := 0; off < len(input); off += 16 {
			end := off + 16
			if end > len(input) {
				end = len(input)
			}
			line := input[off:end]
			fmt.Fprintf(&b, offFmt+"  ", off)
			for i := 0; i < 16; i++ {
				if i == 8 {
					b.WriteByte(' ')
				}
				if i < len(line) {
					fmt.Fprintf(&b, byteFmt+" ", line[i])
				} else {
					b.WriteString("   ")
				}
			}
			b.WriteString(" |")
			writePrintableASCII(&b, line)
			b.WriteString("|\n")
		}
	}
	return []byte(strings.TrimRight(b.String(), "\n"))
}

func writePrintableASCII(b *strings.Builder, line []byte) {
	initHexFormatRegexes()
	for _, c := range line {
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
}

// FormatBinaryTextPreview produces a human-readable ASCII/UTF-8 text preview for arbitrary binary data,
// preserving printable ASCII, tabs, and newlines while rendering control/non-UTF-8 bytes as '.'.
func FormatBinaryTextPreview(data []byte, maxBytes int) string {
	initHexFormatRegexes()
	if len(data) == 0 {
		return ""
	}
	slice := data
	truncated := false
	if maxBytes > 0 && len(slice) > maxBytes {
		slice = slice[:maxBytes]
		truncated = true
	}
	var b strings.Builder
	b.Grow(len(slice) + 16)
	for _, c := range slice {
		switch {
		case c == '\n' || c == '\t':
			b.WriteByte(c)
		case c == '\r':
			// skip bare CR so CRLF doesn't double-break
		case c >= 0x20 && c <= 0x7e:
			b.WriteByte(c)
		default:
			b.WriteByte('.')
		}
	}
	if truncated {
		b.WriteString("\n...")
	}
	return b.String()
}
