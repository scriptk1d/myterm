// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file proto_log.go
 * @brief Thread-safe step-by-step VNC/RDP/MyDesk protocol diagnostic logger and pure-Go 5x7 pixel font canvas renderer.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"fmt"
	"image"
	"image/color"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProtoLogBuffer records timestamped step-by-step protocol handshake and runtime diagnostic events.
type ProtoLogBuffer struct {
	mu      sync.RWMutex
	target  string
	entries []string
	onLog   func(string)
}

var (
	recentLogsMu sync.RWMutex
	recentLogs   = make(map[string][]string)
)

// NewProtoLogBuffer creates a diagnostic logger for a target endpoint/URI and registers it in the recent log cache.
func NewProtoLogBuffer(target string, onLog func(string)) *ProtoLogBuffer {
	key := normalizeLogKey(target)
	recentLogsMu.Lock()
	delete(recentLogs, key)
	recentLogsMu.Unlock()
	return &ProtoLogBuffer{
		target:  key,
		entries: make([]string, 0, 32),
		onLog:   onLog,
	}
}

func defaultSchemePort(scheme string) string {
	switch scheme {
	case "mydesk":
		return "21119"
	case "vnc":
		return "5900"
	case "rdp":
		return "3389"
	default:
		return ""
	}
}

func extractNineDigitID(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	var b [9]byte
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			if n >= 9 {
				return "", false
			}
			b[n] = c
			n++
		} else if c == '-' || c == ' ' {
			continue
		} else {
			return "", false
		}
	}
	if n != 9 {
		return "", false
	}
	return string(b[:]), true
}

func normalizeLogKey(target string) string {
	t := strings.TrimSpace(target)
	schIdx := strings.Index(t, "://")
	if schIdx <= 0 {
		if qIdx := strings.IndexByte(t, '?'); qIdx > 0 {
			t = t[:qIdx]
		}
		return strings.ToLower(t)
	}

	scheme := strings.ToLower(t[:schIdx])
	rest := t[schIdx+3:]

	// Split userinfo@ BEFORE stripping '#' or '/' so unescaped '#' or '/' inside passwords never truncates host:port.
	preQuery := rest
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		preQuery = rest[:qIdx]
	}
	var userinfo string
	afterAt := rest
	if atIdx := strings.LastIndexByte(preQuery, '@'); atIdx >= 0 {
		userinfo = preQuery[:atIdx]
		afterAt = rest[atIdx+1:]
		if colIdx := strings.IndexByte(userinfo, ':'); colIdx >= 0 {
			userinfo = userinfo[:colIdx]
		}
	}

	if hashIdx := strings.IndexByte(afterAt, '#'); hashIdx >= 0 {
		afterAt = afterAt[:hashIdx]
	}
	var rawQuery string
	if qIdx := strings.IndexByte(afterAt, '?'); qIdx >= 0 {
		rawQuery = afterAt[qIdx+1:]
		afterAt = afterAt[:qIdx]
	}

	hostPort := afterAt
	var pathPart string
	if slashIdx := strings.IndexByte(afterAt, '/'); slashIdx >= 0 {
		hostPort = afterAt[:slashIdx]
		pathPart = afterAt[slashIdx:]
	}

	defPort := defaultSchemePort(scheme)
	hostOnly := hostPort
	portOnly := ""
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		hostOnly = h
		portOnly = p
		if defPort != "" && p == defPort {
			if strings.Contains(h, ":") {
				hostPort = "[" + h + "]"
			} else {
				hostPort = h
			}
			portOnly = ""
		} else {
			hostPort = net.JoinHostPort(h, p)
		}
	}

	if scheme == "mydesk" {
		var queryDevID string
		if rawQuery != "" {
			if qv, err := url.ParseQuery(rawQuery); err == nil {
				queryDevID = strings.TrimSpace(qv.Get("device_id"))
			}
		}
		if hostOnly == "" || strings.EqualFold(hostOnly, "lan") {
			cand := strings.Trim(strings.TrimSpace(pathPart), "/")
			if cand == "" {
				cand = queryDevID
			}
			if cand != "" {
				hostOnly = cand
				hostPort = cand
				portOnly = ""
				pathPart = ""
			}
		}
		if portOnly == "" {
			if digits, ok := extractNineDigitID(hostOnly); ok {
				hostPort = digits
				pathPart = ""
			}
		}
	}

	var out strings.Builder
	out.WriteString(scheme)
	out.WriteString("://")
	if userinfo != "" {
		out.WriteString(strings.ToLower(userinfo))
		out.WriteByte('@')
	}
	out.WriteString(strings.ToLower(hostPort))
	if pathPart != "" {
		out.WriteString(strings.ToLower(pathPart))
	}
	return out.String()
}

// Logf appends a formatted, millisecond-timestamped diagnostic line.
func (l *ProtoLogBuffer) Logf(format string, args ...any) {
	if l == nil {
		return
	}
	ts := time.Now().Format("15:04:05.000")
	line := fmt.Sprintf("[%s] %s", ts, fmt.Sprintf(format, args...))

	l.mu.Lock()
	if len(l.entries) >= 250 {
		l.entries = append([]string{}, l.entries[len(l.entries)-249:]...)
	}
	l.entries = append(l.entries, line)
	snap := make([]string, len(l.entries))
	copy(snap, l.entries)
	cb := l.onLog
	key := l.target
	l.mu.Unlock()

	if key != "" {
		recentLogsMu.Lock()
		recentLogs[key] = snap
		recentLogsMu.Unlock()
	}
	if cb != nil {
		cb(line)
	}
}

// Lines returns a snapshot copy of all recorded protocol diagnostic lines.
func (l *ProtoLogBuffer) Lines() []string {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]string, len(l.entries))
	copy(out, l.entries)
	return out
}

// RecentProtocolLogs retrieves the latest handshake/session logs for a connection URI or host:port,
// even when DialRDP, DialVNC, or DialClient failed before returning a session object.
func RecentProtocolLogs(uriOrTarget string) []string {
	key := normalizeLogKey(uriOrTarget)
	recentLogsMu.RLock()
	defer recentLogsMu.RUnlock()
	if lines, ok := recentLogs[key]; ok {
		cp := make([]string, len(lines))
		copy(cp, lines)
		return cp
	}
	return nil
}

// --- Pure-Go 5x7 Pixel Bitmap Font & Graphical Canvas Primitives ---

var font5x7 = map[byte][7]uint8{
	' ': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'!': {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04},
	'"': {0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00},
	'#': {0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00},
	'%': {0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03},
	'&': {0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D},
	'(': {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')': {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'*': {0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00},
	'+': {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	',': {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	'-': {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'.': {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C},
	'/': {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10},
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3': {0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	':': {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00},
	';': {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08},
	'<': {0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02},
	'=': {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
	'>': {0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08},
	'?': {0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04},
	'@': {0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I': {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J': {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O': {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'[': {0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E},
	']': {0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E},
	'_': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F},
}

func drawBitmapText5x7(img *image.RGBA, x, y, scale int, text string, col color.RGBA) {
	if scale < 1 {
		scale = 1
	}
	b := img.Bounds()
	cx := x
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		glyph, ok := font5x7[ch]
		if !ok {
			glyph = font5x7['?']
		}
		for row := 0; row < 7; row++ {
			rowBits := glyph[row]
			for bit := 0; bit < 5; bit++ {
				if (rowBits & (1 << (4 - bit))) != 0 {
					for dy := 0; dy < scale; dy++ {
						py := y + row*scale + dy
						if py < b.Min.Y || py >= b.Max.Y {
							continue
						}
						for dx := 0; dx < scale; dx++ {
							px := cx + bit*scale + dx
							if px >= b.Min.X && px < b.Max.X {
								img.SetRGBA(px, py, col)
							}
						}
					}
				}
			}
		}
		cx += 6 * scale
	}
}

func fillRectRGBA(img *image.RGBA, x0, y0, w, h int, col color.RGBA) {
	b := img.Bounds()
	x1 := min(b.Max.X, x0+w)
	y1 := min(b.Max.Y, y0+h)
	x0 = max(b.Min.X, x0)
	y0 = max(b.Min.Y, y0)
	for y := y0; y < y1; y++ {
		off := y*img.Stride + x0*4
		for x := x0; x < x1; x++ {
			img.Pix[off+0] = col.R
			img.Pix[off+1] = col.G
			img.Pix[off+2] = col.B
			img.Pix[off+3] = col.A
			off += 4
		}
	}
}

// WaitingDesktopPlaceholderFrame renders a distinct pre-connection slate blueprint grid so an unconnected
// VNC/RDP tab never looks identical to an active VNC server stream.
var sharedWaitingDesktopPlaceholderOnce = sync.OnceValue(func() *image.RGBA {
	const w, h = 800, 480
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	fillRectRGBA(img, 0, 0, w, h, color.RGBA{R: 15, G: 18, B: 28, A: 255})
	gridCol := color.RGBA{R: 26, G: 32, B: 48, A: 255}
	for x := 0; x < w; x += 32 {
		fillRectRGBA(img, x, 0, 1, h, gridCol)
	}
	for y := 0; y < h; y += 32 {
		fillRectRGBA(img, 0, y, w, 1, gridCol)
	}
	drawBitmapText5x7(img, 200, 220, 2, "MYTERM REMOTE DESKTOP VIEWPORT", color.RGBA{R: 100, G: 116, B: 139, A: 255})
	drawBitmapText5x7(img, 224, 248, 1, "WAITING FOR VNC / RDP FRAMEBUFFER STREAM...", color.RGBA{R: 71, G: 85, B: 105, A: 255})
	return img
})

// SharedWaitingDesktopPlaceholderFrame returns the process-wide immutable waiting viewport placeholder image with zero per-tab pixel allocation.
func SharedWaitingDesktopPlaceholderFrame() *image.RGBA {
	return sharedWaitingDesktopPlaceholderOnce()
}

func WaitingDesktopPlaceholderFrame() *image.RGBA {
	src := sharedWaitingDesktopPlaceholderOnce()
	dst := image.NewRGBA(src.Rect)
	copy(dst.Pix, src.Pix)
	return dst
}
