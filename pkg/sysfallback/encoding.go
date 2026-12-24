/**
 * @file encoding.go
 * @brief Cross-platform Windows command output & SSH stream encoding normalizer (`UTF-8 BOM`, `UTF-16LE/BE`
 *        with or without BOM, `CP936 / GBK / GB18030`, `CP950 / Big5`, `CP932 / Shift-JIS`, and `Windows-1252`),
 *        including line-aware mixed UTF-8 + GBK decoding and automatic PowerShell / `cmd.exe` UTF-8 preamble injection.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

// PowerShellUTF8Preamble configures Windows PowerShell 5.1 and PowerShell 7+ redirected pipelines and child console tools
// to read and emit pure UTF-8 without BOM instead of legacy OEM/ANSI codepages such as CP936 (GBK).
const PowerShellUTF8Preamble = `[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false); `

// PrependPowerShellUTF8 prepends `PowerShellUTF8Preamble` idempotently to a PowerShell command or script.
func PrependPowerShellUTF8(script string) string {
	trimmed := strings.TrimSpace(script)
	if trimmed == "" {
		return script
	}
	if strings.Contains(trimmed, "[Console]::OutputEncoding") {
		return script
	}
	return PowerShellUTF8Preamble + script
}

// PrependCmdUTF8 wraps a `cmd.exe` command string with `chcp 65001 >nul 2>nul & ` so native Windows CLI tools
// (`tasklist`, `netstat`, `schtasks`, `reg`, `ipconfig`) prefer UTF-8 codepage output when supported.
func PrependCmdUTF8(cmdLine string) string {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return cmdLine
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "chcp 65001") || strings.Contains(low, "chcp.com 65001") {
		return cmdLine
	}
	return "chcp 65001 >nul 2>nul & " + trimmed
}

// NormalizeWindowsText normalizes a string obtained from a local or remote Windows command (PowerShell, `cmd.exe`,
// `schtasks`, `Get-NetAdapter`, `wsl.exe`, `tasklist`, `reg query`) into clean valid UTF-8.
func NormalizeWindowsText(s string) string {
	if s == "" {
		return ""
	}
	if isCleanASCIIWithoutNulls(s) {
		return s
	}
	return NormalizeWindowsCommandOutput([]byte(s))
}

func isCleanASCIIWithoutNulls(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0 || b >= 0x80 {
			return false
		}
	}
	return true
}

// NormalizeWindowsCommandOutput converts raw stdout/stderr bytes from Windows commands into valid UTF-8:
//  1. Strips UTF-8 BOM (`EF BB BF`).
//  2. Decodes UTF-16LE (`FF FE`) and UTF-16BE (`FE FF`) BOM streams, as well as BOM-less UTF-16LE/BE outputs
//     emitted by utilities such as `wsl.exe -l -v`.
//  3. Preserves valid UTF-8 intact.
//  4. Decodes mixed or pure legacy ANSI/OEM codepage streams (`CP936 / GBK / GB18030`, `CP950 / Big5`,
//     `CP932 / Shift-JIS`, `Windows-1252`) line-by-line so lines already in UTF-8 are never corrupted while
//     GBK lines from native Windows tools (`schtasks`, `ipconfig`, `netstat`, `tasklist`, `reg`) decode cleanly.
func NormalizeWindowsCommandOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}

	// 1. UTF-8 BOM
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		raw = raw[3:]
	}

	// 2. Explicit UTF-16LE / UTF-16BE BOM
	if len(raw) >= 2 {
		if raw[0] == 0xFF && raw[1] == 0xFE {
			return decodeUTF16Bytes(raw[2:], true)
		}
		if raw[0] == 0xFE && raw[1] == 0xFF {
			return decodeUTF16Bytes(raw[2:], false)
		}
	}

	// 3. Heuristic BOM-less UTF-16LE / UTF-16BE detection (e.g. `wsl.exe -l -v` or Unicode reg exports)
	if isLikelyBOMLessUTF16(raw) {
		evenZero, oddZero := countParityNulls(raw)
		if oddZero > evenZero {
			return decodeUTF16Bytes(raw, true)
		}
		return decodeUTF16Bytes(raw, false)
	}

	// Strip stray NUL padding bytes if any remain in 8-bit stream
	clean := raw
	if bytes.IndexByte(clean, 0) >= 0 {
		clean = bytes.ReplaceAll(clean, []byte{0}, nil)
	}

	// 4. Fast path: entire buffer is already valid UTF-8 without replacement rune artifacts
	if utf8.Valid(clean) {
		return string(clean)
	}

	// 5. Line-by-line normalization handles BOTH pure GBK/CP936 outputs AND mixed PowerShell UTF-8 + child `.exe` GBK outputs!
	lines := bytes.Split(clean, []byte{'\n'})
	var out strings.Builder
	out.Grow(len(clean) + len(clean)/4)
	for i, line := range lines {
		if i > 0 {
			out.WriteByte('\n')
		}
		hasCR := len(line) > 0 && line[len(line)-1] == '\r'
		body := line
		if hasCR {
			body = line[:len(line)-1]
		}
		if len(body) == 0 {
			if hasCR {
				out.WriteByte('\r')
			}
			continue
		}
		if utf8.Valid(body) {
			out.Write(body)
		} else {
			out.WriteString(decodeLegacyWindowsBytes(body))
		}
		if hasCR {
			out.WriteByte('\r')
		}
	}
	return out.String()
}

func countParityNulls(b []byte) (evenZero, oddZero int) {
	limit := len(b)
	if limit > 4096 {
		limit = 4096
	}
	for i := 0; i < limit; i++ {
		if b[i] == 0 {
			if i%2 == 0 {
				evenZero++
			} else {
				oddZero++
			}
		}
	}
	return evenZero, oddZero
}

func isLikelyBOMLessUTF16(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	evenZero, oddZero := countParityNulls(b)
	samplePairs := min(len(b), 4096) / 2
	if samplePairs == 0 {
		return false
	}
	// Typical UTF-16LE ASCII/mixed output has NUL in >= 25% of odd positions and almost 0 in even positions
	if oddZero >= samplePairs/4 && oddZero > evenZero*3 {
		return true
	}
	if evenZero >= samplePairs/4 && evenZero > oddZero*3 {
		return true
	}
	return false
}

func decodeUTF16Bytes(b []byte, littleEndian bool) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		var v uint16
		if littleEndian {
			v = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		} else {
			v = binary.BigEndian.Uint16(b[i*2 : i*2+2])
		}
		if v == 0 || v == 0xFEFF {
			continue
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

func decodeLegacyWindowsBytes(raw []byte) string {
	// Priority 1: On a local Windows Host, try Win32 `GetOEMCP`/`GetACP` strict conversion first
	if s, ok := decodeLocalWindowsActiveCodePage(raw); ok && s != "" && !strings.ContainsRune(s, utf8.RuneError) {
		return s
	}

	// Priority 2: Pure-Go multi-codepage scoring across Simplified Chinese (`GB18030` / `GBK` / `CP936`),
	// Traditional Chinese (`Big5` / `CP950`), Japanese (`ShiftJIS` / `CP932`), and `Windows1252`.
	// `GB18030` is evaluated first because CP936 (Simplified Chinese Windows) is the primary CJK codepage
	// and `GB18030` strictly subsumes both `GB2312` and `GBK`.
	type candidate struct {
		enc  encoding.Encoding
		bias int
	}
	candidates := []candidate{
		{enc: simplifiedchinese.GB18030, bias: 18},
		{enc: traditionalchinese.Big5, bias: 4},
		{enc: japanese.ShiftJIS, bias: 2},
		{enc: charmap.Windows1252, bias: 0},
	}

	bestStr := ""
	bestScore := -1 << 30
	for _, c := range candidates {
		dec, err := c.enc.NewDecoder().Bytes(raw)
		if err != nil || !utf8.Valid(dec) {
			continue
		}
		s := string(dec)
		sc := scoreDecodedWindowsText(s) + c.bias
		if sc > bestScore {
			bestScore = sc
			bestStr = s
		}
	}
	if bestStr != "" {
		return bestStr
	}
	return strings.ToValidUTF8(string(raw), "?")
}

func scoreDecodedWindowsText(s string) int {
	score := 0
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			score -= 200
		case r < 0x20 && r != '\t' && r != '\r' && r != '\n':
			score -= 80
		case r >= 0xFF61 && r <= 0xFF9F:
			// Half-width Katakana (`0xA1..0xDF` single-byte under Shift-JIS) frequently false-matches GBK two-byte sequences
			score -= 18
		case r >= 0xE000 && r <= 0xF8FF:
			// Private-use area runes indicate wrong CJK codepage mapping
			score -= 40
		case unicode.Is(unicode.Han, r):
			score += 24
		case r >= 0x3000 && r <= 0x30FF:
			// CJK punctuation and full-width Hiragana/Katakana
			score += 10
		case r >= 0xFF01 && r <= 0xFF60:
			// Full-width ASCII forms
			score += 8
		case unicode.IsPrint(r):
			score += 3
		default:
			score -= 10
		}
	}
	return score
}
