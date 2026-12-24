/**
 * @file diag_frame.go
 * @brief Zero-CGO, zero-external-font `1280x720` diagnostic RGBA framebuffer synthesizer for `[MRDP-505]`
 *        (Windows RDP `3389` disconnected without active console display) and `[MRDP-506]` (`Winlogon` lock screen
 *        or UAC Secure Desktop without `LocalSystem` service privilege), ensuring connected viewers receive an
 *        immediate, readable diagnostic screen instead of stalling at `0 FPS` while VFS & Shell stay online.
 * @ingroup mydesk
 */
package mydesk

import (
	"image"
	"image/color"
	"strings"
	"sync"
)

var (
	diagFrameMu    sync.Mutex
	diagFrameKey   string
	diagFrameCache *image.RGBA
)

// RenderDiagnosticDesktopFrame synthesizes (and caches) a crisp `1280x720` dark-slate diagnostic RGBA frame
// explaining why the remote OS GUI surface is temporarily unavailable and how to recover it in 1 click.
func RenderDiagnosticDesktopFrame(code StatusCode, titleLine, subLine, hintLine string) *image.RGBA {
	key := string(code) + "|" + titleLine + "|" + subLine + "|" + hintLine
	diagFrameMu.Lock()
	if diagFrameKey == key && diagFrameCache != nil {
		cached := diagFrameCache
		diagFrameMu.Unlock()
		return cached
	}
	diagFrameMu.Unlock()

	const (
		w = 1280
		h = 720
	)
	img := image.NewRGBA(image.Rect(0, 0, w, h))

	// Dark slate background (`#0f141e`) with subtle 64px engineering grid (`#161d2b`)
	bgR, bgG, bgB := uint8(15), uint8(20), uint8(30)
	gridR, gridG, gridB := uint8(22), uint8(29), uint8(43)
	for y := 0; y < h; y++ {
		rowOff := y * img.Stride
		isGridY := (y % 64) == 0
		for x := 0; x < w; x++ {
			off := rowOff + x*4
			if isGridY || (x%64) == 0 {
				img.Pix[off] = gridR
				img.Pix[off+1] = gridG
				img.Pix[off+2] = gridB
				img.Pix[off+3] = 255
			} else {
				img.Pix[off] = bgR
				img.Pix[off+1] = bgG
				img.Pix[off+2] = bgB
				img.Pix[off+3] = 255
			}
		}
	}

	// Center card (`1000 x 360`)
	cardX, cardY, cardW, cardH := 140, 180, 1000, 360
	fillRectRGBA(img, cardX, cardY, cardW, cardH, color.RGBA{R: 23, G: 30, B: 46, A: 255})
	strokeRectRGBA(img, cardX, cardY, cardW, cardH, 2, color.RGBA{R: 245, G: 158, B: 11, A: 255})

	// Status Code Badge Pill at top of card
	badgeStr := "[" + strings.ToUpper(strings.TrimSpace(string(code))) + "] REMOTE GUI SURFACE SUSPENDED"
	fillRectRGBA(img, cardX+40, cardY+36, min(cardW-80, len(badgeStr)*18+28), 42, color.RGBA{R: 58, G: 42, B: 18, A: 255})
	strokeRectRGBA(img, cardX+40, cardY+36, min(cardW-80, len(badgeStr)*18+28), 42, 1, color.RGBA{R: 245, G: 158, B: 11, A: 255})
	drawBitmapTextASCII(img, cardX+54, cardY+47, 3, badgeStr, color.RGBA{R: 251, G: 191, B: 36, A: 255})

	// Primary Headline, Subtitle, and Recovery Action Hint
	drawBitmapTextASCII(img, cardX+40, cardY+116, 3, strings.ToUpper(titleLine), color.RGBA{R: 241, G: 245, B: 249, A: 255})
	drawBitmapTextASCII(img, cardX+40, cardY+176, 2, strings.ToUpper(subLine), color.RGBA{R: 52, G: 211, B: 153, A: 255})
	drawBitmapTextASCII(img, cardX+40, cardY+228, 2, strings.ToUpper(hintLine), color.RGBA{R: 148, G: 163, B: 184, A: 255})
	drawBitmapTextASCII(img, cardX+40, cardY+282, 2, "USE THE TOP RECOVERY BANNER TO HAND OFF SESSION TO CONSOLE OR INSTALL SERVICE", color.RGBA{R: 129, G: 140, B: 248, A: 255})

	diagFrameMu.Lock()
	diagFrameKey = key
	diagFrameCache = img
	diagFrameMu.Unlock()
	return img
}

func fillRectRGBA(img *image.RGBA, rx, ry, rw, rh int, c color.RGBA) {
	b := img.Bounds()
	x0 := max(b.Min.X, rx)
	y0 := max(b.Min.Y, ry)
	x1 := min(b.Max.X, rx+rw)
	y1 := min(b.Max.Y, ry+rh)
	for y := y0; y < y1; y++ {
		off := y * img.Stride
		for x := x0; x < x1; x++ {
			p := off + x*4
			img.Pix[p] = c.R
			img.Pix[p+1] = c.G
			img.Pix[p+2] = c.B
			img.Pix[p+3] = c.A
		}
	}
}

func strokeRectRGBA(img *image.RGBA, rx, ry, rw, rh, thick int, c color.RGBA) {
	fillRectRGBA(img, rx, ry, rw, thick, c)
	fillRectRGBA(img, rx, ry+rh-thick, rw, thick, c)
	fillRectRGBA(img, rx, ry, thick, rh, c)
	fillRectRGBA(img, rx+rw-thick, ry, thick, rh, c)
}

func drawBitmapTextASCII(img *image.RGBA, startX, startY, scale int, text string, c color.RGBA) {
	if scale < 1 {
		scale = 1
	}
	cx := startX
	maxW := img.Bounds().Max.X - 40
	for i := 0; i < len(text); i++ {
		if cx+6*scale > maxW {
			break
		}
		glyph := glyph5x7(text[i])
		for row := 0; row < 7; row++ {
			bits := glyph[row]
			if bits == 0 {
				continue
			}
			for col := 0; col < 5; col++ {
				if (bits & (1 << (4 - col))) != 0 {
					fillRectRGBA(img, cx+col*scale, startY+row*scale, scale, scale, c)
				}
			}
		}
		cx += 6 * scale
	}
}

func glyph5x7(ch byte) [7]uint8 {
	if ch >= 'a' && ch <= 'z' {
		ch -= 'a' - 'A'
	}
	switch ch {
	case 'A':
		return [7]uint8{0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}
	case 'B':
		return [7]uint8{0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E}
	case 'C':
		return [7]uint8{0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E}
	case 'D':
		return [7]uint8{0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C}
	case 'E':
		return [7]uint8{0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F}
	case 'F':
		return [7]uint8{0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10}
	case 'G':
		return [7]uint8{0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F}
	case 'H':
		return [7]uint8{0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}
	case 'I':
		return [7]uint8{0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}
	case 'J':
		return [7]uint8{0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C}
	case 'K':
		return [7]uint8{0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11}
	case 'L':
		return [7]uint8{0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F}
	case 'M':
		return [7]uint8{0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11}
	case 'N':
		return [7]uint8{0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11}
	case 'O':
		return [7]uint8{0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}
	case 'P':
		return [7]uint8{0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10}
	case 'Q':
		return [7]uint8{0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D}
	case 'R':
		return [7]uint8{0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11}
	case 'S':
		return [7]uint8{0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E}
	case 'T':
		return [7]uint8{0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}
	case 'U':
		return [7]uint8{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}
	case 'V':
		return [7]uint8{0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04}
	case 'W':
		return [7]uint8{0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11}
	case 'X':
		return [7]uint8{0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11}
	case 'Y':
		return [7]uint8{0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04}
	case 'Z':
		return [7]uint8{0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F}
	case '0':
		return [7]uint8{0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E}
	case '1':
		return [7]uint8{0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E}
	case '2':
		return [7]uint8{0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F}
	case '3':
		return [7]uint8{0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E}
	case '4':
		return [7]uint8{0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02}
	case '5':
		return [7]uint8{0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E}
	case '6':
		return [7]uint8{0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E}
	case '7':
		return [7]uint8{0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08}
	case '8':
		return [7]uint8{0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E}
	case '9':
		return [7]uint8{0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C}
	case '-':
		return [7]uint8{0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00}
	case ':':
		return [7]uint8{0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00}
	case '.':
		return [7]uint8{0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C}
	case '/':
		return [7]uint8{0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10}
	case '[':
		return [7]uint8{0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E}
	case ']':
		return [7]uint8{0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E}
	case '(':
		return [7]uint8{0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02}
	case ')':
		return [7]uint8{0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08}
	case '&':
		return [7]uint8{0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D}
	default:
		return [7]uint8{}
	}
}
