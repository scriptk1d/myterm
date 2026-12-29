/**
 * @file bgra_swar.go
 * @brief Cross-platform 64-bit word SWAR (`SIMD Within A Register`, 2 pixels/word, 4x unrolled) multi-core
 *        `BGRA -> RGBA` display surface & dirty-rectangle converter, DXGI hardware pointer shape decoders
 *        (`MONOCHROME`, `COLOR`, `MASKED_COLOR`), and shared out-of-band cursor / move-rect capture types.
 * @ingroup webshare
 */
package webshare

import (
	"encoding/binary"
	"image"
	"image/color"
	"runtime"
	"sync"
)

// DXGI pointer shape type constants (`DXGI_OUTDUPL_POINTER_SHAPE_TYPE` in `dxgi1_2.h`).
const (
	DXGIPointerShapeMonochrome  uint32 = 0x1
	DXGIPointerShapeColor       uint32 = 0x2
	DXGIPointerShapeMaskedColor uint32 = 0x4
)

// CapturedMoveRect describes a hardware-reported rectangular screen translation (`Src` -> `Dst`)
// emitted by Windows `IDXGIOutputDuplication::GetFrameMoveRects`.
type CapturedMoveRect struct {
	Src image.Point
	Dst image.Rectangle
}

// HardwareCursorFrame carries out-of-band OS hardware pointer position and cached RGBA shape metadata
// so cursor motion never dirties desktop video tiles.
type HardwareCursorFrame struct {
	Visible bool
	X       int // Physical X relative to captured monitor origin (0..Width-1)
	Y       int // Physical Y relative to captured monitor origin (0..Height-1)
	HotX    int
	HotY    int
	ShapeID uint64
	RGBA    *image.RGBA
}

// DesktopCaptureResult bundles a captured desktop frame with optional DXGI zero-stall idle status,
// kernel move-rect motion hints, capture backend identifier, and out-of-band hardware cursor metadata.
type DesktopCaptureResult struct {
	RGBA          *image.RGBA
	JPEG          []byte
	Width         int
	Height        int
	Origin        image.Point
	LogicalBounds image.Rectangle // Optional global logical-point display bounds (e.g. macOS Retina 2x Quartz displays)
	ScaleFactor   float64         // Physical-to-logical backing scale factor (e.g. 2.0 on macOS Retina displays)
	Title         string
	Backend       string // "dxgi", "gdi", "x11", "coregraphics", "wayland"
	Unchanged     bool   // true when DXGI reports 0 desktop pixel updates since the previous frame
	MoveRects     []CapturedMoveRect
	Cursor        *HardwareCursorFrame
}

var (
	defaultArrowOnce sync.Once
	defaultArrowImg  *image.RGBA
	defaultArrowID   uint64
)

// DefaultArrowCursorRGBA returns a shared crisp 24x24 anti-aliased white/black pointer arrow for platforms
// (such as basic X11 `QueryPointer`) that report cursor coordinates without an ARGB cursor sprite extension.
func DefaultArrowCursorRGBA() (*image.RGBA, uint64) {
	defaultArrowOnce.Do(func() {
		img := image.NewRGBA(image.Rect(0, 0, 24, 24))
		DrawScreenCursorArrow(img, 0, 0)
		defaultArrowImg = img
		defaultArrowID = HashCursorRGBA64(img, 0, 0)
	})
	return defaultArrowImg, defaultArrowID
}

// HashCursorRGBA64 computes a non-zero 64-bit FNV-1a signature over cursor dimensions, hotspot, and RGBA pixels.
func HashCursorRGBA64(img *image.RGBA, hotX, hotY int) uint64 {
	if img == nil {
		return 0
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return 0
	}
	const offset64 = 14695981039346656037
	const prime64 = 1099511628211
	var hash uint64 = offset64
	meta := uint64(uint16(w)) | (uint64(uint16(h)) << 16) | (uint64(uint16(hotX)) << 32) | (uint64(uint16(hotY)) << 48)
	hash ^= meta
	hash *= prime64

	pix := img.Pix
	stride := img.Stride
	for y := 0; y < h; y++ {
		off := (b.Min.Y+y-img.Rect.Min.Y)*stride + (b.Min.X-img.Rect.Min.X)*4
		line := pix[off : off+w*4]
		i := 0
		for ; i+8 <= len(line); i += 8 {
			hash ^= binary.LittleEndian.Uint64(line[i : i+8])
			hash *= prime64
		}
		for ; i < len(line); i++ {
			hash ^= uint64(line[i])
			hash *= prime64
		}
	}
	if hash == 0 {
		hash = 1
	}
	return hash
}

// swarBGRA2PixelsToOpaqueRGBA converts 2 packed little-endian BGRA pixels (`[B0,G0,R0,A0, B1,G1,R1,A1]`)
// into 2 opaque RGBA pixels (`[R0,G0,B0,0xFF, R1,G1,B1,0xFF]`) in 4 register operations.
func swarBGRA2PixelsToOpaqueRGBA(w64 uint64) uint64 {
	gAndOpaqueA := (w64 & 0x0000FF00_0000FF00) | 0xFF000000_FF000000
	rLow := (w64 & 0x00FF0000_00FF0000) >> 16
	bHigh := (w64 & 0x000000FF_000000FF) << 16
	return gAndOpaqueA | rLow | bHigh
}

// swarBGRA2PixelsPreserveAlpha converts 2 packed little-endian BGRA pixels into 2 RGBA pixels preserving A0 and A1.
func swarBGRA2PixelsPreserveAlpha(w64 uint64) uint64 {
	gAndA := w64 & 0xFF00FF00_FF00FF00
	rLow := (w64 & 0x00FF0000_00FF0000) >> 16
	bHigh := (w64 & 0x000000FF_000000FF) << 16
	return gAndA | rLow | bHigh
}

func convertBGRARowOpaque(dRow, sRow []byte) {
	n := len(dRow)
	i := 0
	// 4x unrolled 64-bit SWAR loop: processes 8 pixels (32 bytes) per iteration
	for ; i+32 <= n; i += 32 {
		w0 := binary.LittleEndian.Uint64(sRow[i : i+8])
		w1 := binary.LittleEndian.Uint64(sRow[i+8 : i+16])
		w2 := binary.LittleEndian.Uint64(sRow[i+16 : i+24])
		w3 := binary.LittleEndian.Uint64(sRow[i+24 : i+32])
		binary.LittleEndian.PutUint64(dRow[i:i+8], swarBGRA2PixelsToOpaqueRGBA(w0))
		binary.LittleEndian.PutUint64(dRow[i+8:i+16], swarBGRA2PixelsToOpaqueRGBA(w1))
		binary.LittleEndian.PutUint64(dRow[i+16:i+24], swarBGRA2PixelsToOpaqueRGBA(w2))
		binary.LittleEndian.PutUint64(dRow[i+24:i+32], swarBGRA2PixelsToOpaqueRGBA(w3))
	}
	for ; i+8 <= n; i += 8 {
		w0 := binary.LittleEndian.Uint64(sRow[i : i+8])
		binary.LittleEndian.PutUint64(dRow[i:i+8], swarBGRA2PixelsToOpaqueRGBA(w0))
	}
	for ; i+4 <= n; i += 4 {
		b, g, r := sRow[i], sRow[i+1], sRow[i+2]
		dRow[i] = r
		dRow[i+1] = g
		dRow[i+2] = b
		dRow[i+3] = 0xFF
	}
}

// ConvertBGRAStrideToRGBA unswizzles a full `width x height` BGRA surface with arbitrary `srcPitch` into `dst`
// using 64-bit SWAR register operations across parallel CPU cores on large (`>= 512x512`) frames.
func ConvertBGRAStrideToRGBA(dst *image.RGBA, src []byte, width, height, srcPitch int) *image.RGBA {
	if width <= 0 || height <= 0 {
		return dst
	}
	if dst == nil || dst.Rect.Min.X != 0 || dst.Rect.Min.Y != 0 || dst.Rect.Dx() != width || dst.Rect.Dy() != height {
		dst = image.NewRGBA(image.Rect(0, 0, width, height))
	}
	return ConvertBGRAStrideRectToRGBA(dst, src, width, height, srcPitch, image.Rect(0, 0, width, height))
}

// ConvertBGRAStrideRectToRGBA unswizzles only the clamped sub-rectangle `rect` from a `srcPitch` BGRA surface into `dst`.
func ConvertBGRAStrideRectToRGBA(dst *image.RGBA, src []byte, fullW, fullH, srcPitch int, rect image.Rectangle) *image.RGBA {
	if dst == nil || fullW <= 0 || fullH <= 0 || srcPitch < fullW*4 {
		return dst
	}
	clamped := rect.Intersect(image.Rect(0, 0, fullW, fullH)).Intersect(dst.Bounds())
	if clamped.Empty() {
		return dst
	}
	needLen := (clamped.Max.Y-1)*srcPitch + clamped.Max.X*4
	if len(src) < needLen {
		return dst
	}

	rw := clamped.Dx()
	rh := clamped.Dy()
	rowBytes := rw * 4
	dstPix := dst.Pix
	dstStride := dst.Stride

	workers := 1
	if rw*rh >= 512*384 {
		workers = min(8, max(1, runtime.NumCPU()))
		if rh < workers*16 {
			workers = max(1, rh/16)
		}
	}

	convertBand := func(yStart, yEnd int) {
		xByteOff := clamped.Min.X * 4
		for y := yStart; y < yEnd; y++ {
			sOff := y*srcPitch + xByteOff
			dOff := y*dstStride + xByteOff
			convertBGRARowOpaque(dstPix[dOff:dOff+rowBytes], src[sOff:sOff+rowBytes])
		}
	}

	if workers <= 1 {
		convertBand(clamped.Min.Y, clamped.Max.Y)
		return dst
	}

	var wg sync.WaitGroup
	bandH := (rh + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		y0 := clamped.Min.Y + wi*bandH
		if y0 >= clamped.Max.Y {
			break
		}
		y1 := min(clamped.Max.Y, y0+bandH)
		wg.Add(1)
		go func(a, b int) {
			defer wg.Done()
			convertBand(a, b)
		}(y0, y1)
	}
	wg.Wait()
	return dst
}

// DecodeDXGIPointerShapeToRGBA decodes all three Windows `IDXGIOutputDuplication::GetFramePointerShape` formats
// (`MONOCHROME = 1`, `COLOR = 2`, `MASKED_COLOR = 4`) into a standard straight-alpha `*image.RGBA` sprite.
func DecodeDXGIPointerShapeToRGBA(shapeType uint32, width, height, pitch int, buf []byte) *image.RGBA {
	if width <= 0 || height <= 0 || width > 256 || pitch <= 0 || len(buf) == 0 {
		return nil
	}

	switch shapeType {
	case DXGIPointerShapeColor:
		if height > 256 || pitch < width*4 || len(buf) < (height-1)*pitch+width*4 {
			return nil
		}
		out := image.NewRGBA(image.Rect(0, 0, width, height))
		rowBytes := width * 4
		for y := 0; y < height; y++ {
			sRow := buf[y*pitch : y*pitch+rowBytes]
			dRow := out.Pix[y*out.Stride : y*out.Stride+rowBytes]
			i := 0
			for ; i+8 <= rowBytes; i += 8 {
				w64 := binary.LittleEndian.Uint64(sRow[i : i+8])
				binary.LittleEndian.PutUint64(dRow[i:i+8], swarBGRA2PixelsPreserveAlpha(w64))
			}
			for ; i+4 <= rowBytes; i += 4 {
				dRow[i] = sRow[i+2]
				dRow[i+1] = sRow[i+1]
				dRow[i+2] = sRow[i]
				dRow[i+3] = sRow[i+3]
			}
		}
		return out

	case DXGIPointerShapeMaskedColor:
		if height > 256 || pitch < width*4 || len(buf) < (height-1)*pitch+width*4 {
			return nil
		}
		out := image.NewRGBA(image.Rect(0, 0, width, height))
		for y := 0; y < height; y++ {
			sRow := buf[y*pitch : y*pitch+width*4]
			dRow := out.Pix[y*out.Stride : y*out.Stride+width*4]
			for x := 0; x < width; x++ {
				p := x * 4
				b, g, r, mask := sRow[p], sRow[p+1], sRow[p+2], sRow[p+3]
				if mask == 0 {
					// Replace pixel with opaque cursor RGB
					dRow[p], dRow[p+1], dRow[p+2], dRow[p+3] = r, g, b, 0xFF
				} else if r == 0 && g == 0 && b == 0 {
					// Screen XOR 0 == unchanged transparent background
					dRow[p], dRow[p+1], dRow[p+2], dRow[p+3] = 0, 0, 0, 0
				} else {
					// Inverted highlight pixel (e.g. text cursor stem)
					dRow[p], dRow[p+1], dRow[p+2], dRow[p+3] = r, g, b, 232
				}
			}
		}
		return out

	case DXGIPointerShapeMonochrome:
		// Monochrome DXGI shape buffer packs AND mask in top half and XOR mask in bottom half (`height == 2 * realH`)
		realH := height / 2
		if realH <= 0 || realH > 256 || len(buf) < (height-1)*pitch+(width+7)/8 {
			return nil
		}
		out := image.NewRGBA(image.Rect(0, 0, width, realH))
		var xorPts [][2]int
		for y := 0; y < realH; y++ {
			andRow := buf[y*pitch:]
			xorRow := buf[(y+realH)*pitch:]
			for x := 0; x < width; x++ {
				byteIdx := x >> 3
				bitMask := byte(0x80 >> uint(x&7))
				andBit := (andRow[byteIdx] & bitMask) != 0
				xorBit := (xorRow[byteIdx] & bitMask) != 0
				switch {
				case !andBit && !xorBit:
					out.SetRGBA(x, y, color.RGBA{R: 0, G: 0, B: 0, A: 255})
				case !andBit && xorBit:
					out.SetRGBA(x, y, color.RGBA{R: 255, G: 255, B: 255, A: 255})
				case andBit && !xorBit:
					out.SetRGBA(x, y, color.RGBA{R: 0, G: 0, B: 0, A: 0})
				case andBit && xorBit:
					// Screen-invert pixel (classic Windows I-beam text cursor): white core + subtle dark halo added below
					out.SetRGBA(x, y, color.RGBA{R: 250, G: 252, B: 255, A: 240})
					xorPts = append(xorPts, [2]int{x, y})
				}
			}
		}
		// Add a 1px dark contrast halo around pure XOR-invert stems (I-beam / crosshair) so they stay visible on white backgrounds
		for _, pt := range xorPts {
			for _, nb := range [4][2]int{{-1, 0}, {1, 0}, {0, -1}, {0, 1}} {
				nx, ny := pt[0]+nb[0], pt[1]+nb[1]
				if nx >= 0 && ny >= 0 && nx < width && ny < realH && out.RGBAAt(nx, ny).A == 0 {
					out.SetRGBA(nx, ny, color.RGBA{R: 15, G: 18, B: 24, A: 205})
				}
			}
		}
		return out
	}
	return nil
}
