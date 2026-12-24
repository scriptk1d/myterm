/**
 * @file highlighter.go
 * @brief ANSI-escape-safe, alternate-screen-aware real-time terminal keyword & IPv4 stream highlighter.
 * @ingroup termhighlight
 */
package termhighlight

import (
	"bytes"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	sgrError  = "\x1b[1;91m"
	sgrWarn   = "\x1b[1;93m"
	sgrOK     = "\x1b[1;92m"
	sgrIP     = "\x1b[96m"
	sgrCustom = "\x1b[1;95m"
	sgrEndBoldFg = "\x1b[22;39m"
	sgrEndFg     = "\x1b[39m"
)

var defaultKeywordStyles = map[string]string{
	// Critical / Error
	"ERROR":     sgrError,
	"FATAL":     sgrError,
	"PANIC":     sgrError,
	"CRITICAL":  sgrError,
	"FAILED":    sgrError,
	"FAILURE":   sgrError,
	"DENIED":    sgrError,
	"REFUSED":   sgrError,
	"EXCEPTION": sgrError,
	"SEGFAULT":  sgrError,
	"OOM":       sgrError,

	// Warning / Retry / Timeout
	"WARN":         sgrWarn,
	"WARNING":      sgrWarn,
	"TIMEOUT":      sgrWarn,
	"TIMEDOUT":     sgrWarn,
	"RETRY":        sgrWarn,
	"DEPRECATED":   sgrWarn,
	"UNREACHABLE":  sgrWarn,
	"DISCONNECTED": sgrWarn,

	// Healthy / Connected
	"SUCCESS":   sgrOK,
	"SUCCEEDED": sgrOK,
	"CONNECTED": sgrOK,
	"ACTIVE":    sgrOK,
	"ONLINE":    sgrOK,
	"READY":     sgrOK,
	"PASSED":    sgrOK,
	"LISTENING": sgrOK,
}

type escMode uint8

const (
	modeNormal escMode = iota
	modeEsc
	modeCSI
	modeOSC
	modeOSCEsc
	modeDCS
	modeDCSEsc
)

// StreamHighlighter colorizes critical log keywords, IPv4 addresses, and user-defined tokens
// inside plain terminal byte streams while strictly preserving all ANSI CSI/OSC/DCS sequences,
// already-colored prompt/command output, and full-screen Alternate Screen TUIs (vim, htop, tmux, less).
type StreamHighlighter struct {
	mu          sync.Mutex
	enabled     atomic.Bool
	customUpper map[string]bool

	mode       escMode
	csiBuf     []byte
	altScreen  bool
	fgColored  bool
	boldActive bool
}

// NewStreamHighlighter creates an ANSI-safe terminal stream highlighter.
func NewStreamHighlighter(enabled bool, customCSV string) *StreamHighlighter {
	sh := &StreamHighlighter{}
	sh.enabled.Store(enabled)
	sh.SetCustomWordsCSV(customCSV)
	return sh
}

// SetEnabled toggles live keyword highlighting without dropping stream state.
func (h *StreamHighlighter) SetEnabled(on bool) {
	if h != nil {
		h.enabled.Store(on)
	}
}

// Enabled reports whether keyword highlighting is currently active.
func (h *StreamHighlighter) Enabled() bool {
	return h != nil && h.enabled.Load()
}

// SetCustomWordsCSV updates custom comma/space-separated highlight words (matched case-insensitively).
func (h *StreamHighlighter) SetCustomWordsCSV(csv string) {
	if h == nil {
		return
	}
	m := make(map[string]bool)
	for _, tok := range strings.FieldsFunc(csv, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		w := strings.ToUpper(strings.TrimSpace(tok))
		if len(w) >= 2 {
			m[w] = true
		}
	}
	h.mu.Lock()
	h.customUpper = m
	h.mu.Unlock()
}

// Feed processes an arbitrary terminal RX byte chunk, returning the highlighted stream.
func (h *StreamHighlighter) Feed(chunk []byte) []byte {
	if h == nil || len(chunk) == 0 {
		return chunk
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	on := h.enabled.Load()
	var out bytes.Buffer
	if on {
		out.Grow(len(chunk) + 64)
	}

	plainStart := -1
	flushPlain := func(end int) {
		if plainStart < 0 || plainStart >= end {
			plainStart = -1
			return
		}
		seg := chunk[plainStart:end]
		plainStart = -1
		if !on || h.altScreen || h.fgColored {
			out.Write(seg)
			return
		}
		h.highlightPlainSegment(&out, seg)
	}

	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		switch h.mode {
		case modeNormal:
			if b == 0x1b {
				flushPlain(i)
				h.mode = modeEsc
				if on {
					out.WriteByte(b)
				}
			} else if on {
				if plainStart < 0 {
					plainStart = i
				}
			}

		case modeEsc:
			if on {
				out.WriteByte(b)
			}
			switch b {
			case '[':
				h.mode = modeCSI
				h.csiBuf = h.csiBuf[:0]
			case ']':
				h.mode = modeOSC
			case 'P', 'X', '^', '_':
				h.mode = modeDCS
			default:
				if b == 'c' {
					// RIS full terminal reset
					h.altScreen = false
					h.fgColored = false
					h.boldActive = false
				}
				h.mode = modeNormal
			}

		case modeCSI:
			if on {
				out.WriteByte(b)
			}
			if len(h.csiBuf) < 64 {
				h.csiBuf = append(h.csiBuf, b)
			}
			if b >= 0x40 && b <= 0x7e {
				h.inspectCSIFinal(h.csiBuf)
				h.mode = modeNormal
			}

		case modeOSC:
			if on {
				out.WriteByte(b)
			}
			if b == 0x07 {
				h.mode = modeNormal
			} else if b == 0x1b {
				h.mode = modeOSCEsc
			}

		case modeOSCEsc:
			if on {
				out.WriteByte(b)
			}
			if b == '\\' {
				h.mode = modeNormal
			} else if b != 0x1b {
				h.mode = modeOSC
			}

		case modeDCS:
			if on {
				out.WriteByte(b)
			}
			if b == 0x1b {
				h.mode = modeDCSEsc
			}

		case modeDCSEsc:
			if on {
				out.WriteByte(b)
			}
			if b == '\\' {
				h.mode = modeNormal
			} else if b != 0x1b {
				h.mode = modeDCS
			}
		}
	}

	if on {
		flushPlain(len(chunk))
		return out.Bytes()
	}
	return chunk
}

func (h *StreamHighlighter) inspectCSIFinal(seq []byte) {
	if len(seq) == 0 {
		return
	}
	final := seq[len(seq)-1]
	params := string(seq[:len(seq)-1])

	switch final {
	case 'h', 'l':
		// DEC Private Mode Set/Reset: track Alternate Screen (?1049, ?1047, ?47)
		if strings.HasPrefix(params, "?") {
			enter := final == 'h'
			for _, tok := range strings.Split(params[1:], ";") {
				if tok == "1049" || tok == "1047" || tok == "47" {
					h.altScreen = enter
				}
			}
		}
	case 'm':
		if params == "" {
			h.fgColored = false
			h.boldActive = false
			return
		}
		parts := strings.Split(params, ";")
		for i := 0; i < len(parts); i++ {
			code, err := strconv.Atoi(parts[i])
			if err != nil {
				continue
			}
			switch {
			case code == 0:
				h.fgColored = false
				h.boldActive = false
			case code == 1:
				h.boldActive = true
			case code == 22:
				h.boldActive = false
			case code == 39:
				h.fgColored = false
			case (code >= 30 && code <= 37) || (code >= 90 && code <= 97):
				h.fgColored = true
			case code == 38:
				h.fgColored = true
				if i+1 < len(parts) {
					if parts[i+1] == "5" && i+2 < len(parts) {
						i += 2
					} else if parts[i+1] == "2" && i+4 < len(parts) {
						i += 4
					}
				}
			}
		}
	}
}

func (h *StreamHighlighter) highlightPlainSegment(out *bytes.Buffer, seg []byte) {
	n := len(seg)
	i := 0
	for i < n {
		c := seg[i]
		// 1. Check IPv4 token at boundary (digit run starting a.b.c.d)
		if c >= '0' && c <= '9' && (i == 0 || !isWordChar(seg[i-1])) {
			if ipEnd, ok := matchIPv4At(seg, i); ok {
				out.WriteString(sgrIP)
				out.Write(seg[i:ipEnd])
				out.WriteString(sgrEndFg)
				i = ipEnd
				continue
			}
		}

		// 2. Check ASCII word token at word boundary
		if isWordStartChar(c) && (i == 0 || !isWordChar(seg[i-1])) {
			j := i + 1
			for j < n && isWordChar(seg[j]) {
				j++
			}
			wordLen := j - i
			if wordLen >= 2 && wordLen <= 24 {
				upper := asciiUpperString(seg[i:j])
				style := defaultKeywordStyles[upper]
				if style == "" && len(h.customUpper) > 0 && h.customUpper[upper] {
					style = sgrCustom
				}
				if style != "" {
					out.WriteString(style)
					out.Write(seg[i:j])
					if h.boldActive {
						out.WriteString(sgrEndFg)
					} else {
						out.WriteString(sgrEndBoldFg)
					}
					i = j
					continue
				}
			}
			out.Write(seg[i:j])
			i = j
			continue
		}

		out.WriteByte(c)
		i++
	}
}

func isWordStartChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isWordChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func asciiUpperString(b []byte) string {
	var buf [24]byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf[:len(b)])
}

func matchIPv4At(seg []byte, start int) (int, bool) {
	pos := start
	for oct := 0; oct < 4; oct++ {
		if oct > 0 {
			if pos >= len(seg) || seg[pos] != '.' {
				return 0, false
			}
			pos++
		}
		dStart := pos
		val := 0
		for pos < len(seg) && seg[pos] >= '0' && seg[pos] <= '9' && (pos-dStart) < 3 {
			val = val*10 + int(seg[pos]-'0')
			pos++
		}
		if pos == dStart || val > 255 {
			return 0, false
		}
	}
	// Reject 5-part OIDs/version strings like 1.2.3.4.5 or trailing word chars
	if pos < len(seg) && (isWordChar(seg[pos]) || seg[pos] == '.') {
		return 0, false
	}
	return pos, true
}
