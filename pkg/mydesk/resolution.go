/**
 * @file resolution.go
 * @brief Multi-core aspect-ratio-preserving crisp box-bilinear RGBA stream downscaler (strictly forbidding server-side upscaling),
 *        resolution preset parser, Win32 virtual-desktop `65535` pointer normalizer, and pixel-accurate pointer coordinate mapper.
 * @ingroup mydesk
 */
package mydesk

import (
	"fmt"
	"image"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Win32 SendInput absolute virtual-desktop flag constants shared with unit tests and `input_windows.go`.
const (
	Win32MouseMoveFlag        uint32 = 0x0001
	Win32MouseVirtualDeskFlag uint32 = 0x4000
	Win32MouseAbsoluteFlag    uint32 = 0x8000
)

// ResolutionMode describes one supported display or stream resolution (`Width x Height`).
type ResolutionMode struct {
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	PixelWidth  int    `json:"pixel_width,omitempty"`
	PixelHeight int    `json:"pixel_height,omitempty"`
	HiDPI       bool   `json:"hidpi,omitempty"`
	Label       string `json:"label,omitempty"`
}

// String formats a ResolutionMode as `"WIDTHxHEIGHT"`.
func (m ResolutionMode) String() string {
	return fmt.Sprintf("%dx%d", m.Width, m.Height)
}

// StandardStreamResolutionPresets lists supported viewer stream resolution keys in descending order.
var StandardStreamResolutionPresets = []string{
	"native",
	"fit",
	"3840x2160",
	"2560x1440",
	"1920x1080",
	"1600x900",
	"1366x768",
	"1280x720",
	"1024x768",
}

// ParseResolutionSpec parses a resolution setting (`"native"`, `"fit"`, `"1920x1080"`, `"1280×720"`)
// into `(maxWidth, maxHeight, canonicalMode)`.
func ParseResolutionSpec(spec string) (maxW, maxH int, mode string) {
	s := strings.ToLower(strings.TrimSpace(spec))
	s = strings.ReplaceAll(s, "\u00d7", "x")
	s = strings.ReplaceAll(s, "*", "x")
	switch s {
	case "", "native", "auto", "original", "100%":
		return 0, 0, "native"
	case "fit", "window", "fit_window":
		return 0, 0, "fit"
	}
	parts := strings.SplitN(s, "x", 2)
	if len(parts) != 2 {
		return 0, 0, "native"
	}
	w, errW := strconv.Atoi(strings.TrimSpace(parts[0]))
	h, errH := strconv.Atoi(strings.TrimSpace(parts[1]))
	if errW != nil || errH != nil || w < 320 || h < 200 {
		return 0, 0, "native"
	}
	if w > 7680 {
		w = 7680
	}
	if h > 4320 {
		h = 4320
	}
	return w, h, fmt.Sprintf("%dx%d", w, h)
}

// ComputeScaledDimensions computes aspect-ratio-preserving output dimensions `(dstW, dstH)` bounded by `(maxW, maxH)`,
// never upscaling above `(srcW, srcH)` so the host sender never wastes CPU or network bandwidth transmitting synthetic upscaled pixels.
func ComputeScaledDimensions(srcW, srcH, maxW, maxH int) (dstW, dstH int) {
	return ComputeStreamDimensionsForMode(srcW, srcH, maxW, maxH, false)
}

// ComputeStreamDimensionsForMode computes aspect-ratio-preserving stream dimensions `(dstW, dstH)` for `(maxW, maxH)`.
// When `allowUpscale` is false (mandatory for server-side stream encoding), `(dstW, dstH)` is strictly clamped to `(srcW, srcH)`.
func ComputeStreamDimensionsForMode(srcW, srcH, maxW, maxH int, allowUpscale bool) (dstW, dstH int) {
	if srcW <= 0 || srcH <= 0 {
		return srcW, srcH
	}
	if maxW <= 0 || maxH <= 0 {
		return srcW, srcH
	}
	if !allowUpscale && srcW <= maxW && srcH <= maxH {
		return srcW, srcH
	}
	if int64(srcW)*int64(maxH) >= int64(maxW)*int64(srcH) {
		dstW = maxW
		dstH = int((int64(srcH)*int64(maxW) + int64(srcW)/2) / int64(srcW))
	} else {
		dstH = maxH
		dstW = int((int64(srcW)*int64(maxH) + int64(srcH)/2) / int64(srcH))
	}
	if dstW > 2 && dstW%2 != 0 {
		dstW--
	}
	if dstH > 2 && dstH%2 != 0 {
		dstH--
	}
	if dstW < 320 {
		dstW = min(max(srcW, maxW), 320)
	}
	if dstH < 200 {
		dstH = min(max(srcH, maxH), 200)
	}
	return dstW, dstH
}

// ScaleRGBAInto resamples `src` into `(dstW, dstH)` using fixed-point 2x2 box-bilinear sampling across multi-core row stripes
// so 1-pixel UI borders and terminal font strokes remain crisp without nearest-neighbor aliasing.
// Reuses `dst` when capacity permits for zero steady-state heap allocations.
func ScaleRGBAInto(dst *image.RGBA, src *image.RGBA, dstW, dstH int) *image.RGBA {
	if src == nil {
		return nil
	}
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	if dstW <= 0 || dstH <= 0 || (dstW == srcW && dstH == srcH) {
		return src
	}
	targetRect := image.Rect(0, 0, dstW, dstH)
	if dst == nil || dst.Bounds() != targetRect {
		dst = image.NewRGBA(targetRect)
	}

	srcPix := src.Pix
	srcStride := src.Stride
	dstPix := dst.Pix
	dstStride := dst.Stride

	stepX := (uint64(srcW) << 16) / uint64(dstW)
	stepY := (uint64(srcH) << 16) / uint64(dstH)
	halfStepX := stepX >> 2
	halfStepY := stepY >> 2
	maxSrcX := srcW - 1
	maxSrcY := srcH - 1
	baseX := sb.Min.X
	baseY := sb.Min.Y

	scaleStripe := func(yStart, yEnd int) {
		for dy := yStart; dy < yEnd; dy++ {
			cyFP := uint64(dy)*stepY + (stepY >> 1)
			y0 := int((cyFP - min(cyFP, halfStepY)) >> 16)
			y1 := int((cyFP + halfStepY) >> 16)
			if y0 > maxSrcY {
				y0 = maxSrcY
			}
			if y1 > maxSrcY {
				y1 = maxSrcY
			}
			row0Off := (baseY + y0 - sb.Min.Y) * srcStride
			row1Off := (baseY + y1 - sb.Min.Y) * srcStride
			dRowOff := dy * dstStride

			for dx := 0; dx < dstW; dx++ {
				cxFP := uint64(dx)*stepX + (stepX >> 1)
				x0 := int((cxFP - min(cxFP, halfStepX)) >> 16)
				x1 := int((cxFP + halfStepX) >> 16)
				if x0 > maxSrcX {
					x0 = maxSrcX
				}
				if x1 > maxSrcX {
					x1 = maxSrcX
				}
				c00 := row0Off + (baseX+x0-sb.Min.X)*4
				c10 := row0Off + (baseX+x1-sb.Min.X)*4
				c01 := row1Off + (baseX+x0-sb.Min.X)*4
				c11 := row1Off + (baseX+x1-sb.Min.X)*4

				r := (uint32(srcPix[c00]) + uint32(srcPix[c10]) + uint32(srcPix[c01]) + uint32(srcPix[c11]) + 2) >> 2
				g := (uint32(srcPix[c00+1]) + uint32(srcPix[c10+1]) + uint32(srcPix[c01+1]) + uint32(srcPix[c11+1]) + 2) >> 2
				b := (uint32(srcPix[c00+2]) + uint32(srcPix[c10+2]) + uint32(srcPix[c01+2]) + uint32(srcPix[c11+2]) + 2) >> 2

				dOff := dRowOff + dx*4
				dstPix[dOff] = uint8(r)
				dstPix[dOff+1] = uint8(g)
				dstPix[dOff+2] = uint8(b)
				dstPix[dOff+3] = 255
			}
		}
	}

	workers := min(8, max(1, runtime.NumCPU()))
	if dstW*dstH < 640*360 || workers <= 1 || dstH < workers*4 {
		scaleStripe(0, dstH)
	} else {
		var wg sync.WaitGroup
		wg.Add(workers)
		for wi := 0; wi < workers; wi++ {
			y0 := (wi * dstH) / workers
			y1 := ((wi + 1) * dstH) / workers
			go func(r0, r1 int) {
				defer wg.Done()
				scaleStripe(r0, r1)
			}(y0, y1)
		}
		wg.Wait()
	}
	return dst
}

// MapScaledPointerToPhysical maps a viewer pointer position `(viewerX, viewerY)` within a scaled stream
// of size `(streamW, streamH)` onto the exact physical monitor pixel coordinate `[0..physW-1, 0..physH-1]`.
func MapScaledPointerToPhysical(viewerX, viewerY, streamW, streamH, physW, physH int) (physX, physY int) {
	if physW <= 0 || physH <= 0 || streamW <= 0 || streamH <= 0 {
		return viewerX, viewerY
	}
	vx := max(0, min(streamW-1, viewerX))
	vy := max(0, min(streamH-1, viewerY))
	if streamW == physW && streamH == physH {
		return vx, vy
	}
	if streamW <= 1 {
		physX = 0
	} else {
		physX = int((int64(vx)*int64(physW-1) + int64(streamW-1)/2) / int64(streamW-1))
	}
	if streamH <= 1 {
		physY = 0
	} else {
		physY = int((int64(vy)*int64(physH-1) + int64(streamH-1)/2) / int64(streamH-1))
	}
	physX = max(0, min(physW-1, physX))
	physY = max(0, min(physH-1, physY))
	return physX, physY
}

// NormalizeWin32VirtualDesktopMouse maps an absolute virtual-desktop physical pixel coordinate `(absX, absY)`
// inside `[vx..vx+vw-1, vy..vy+vh-1]` into Win32 `SendInput` normalized `[0..65535]` coordinates and returns
// the mandatory `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` flags that MUST accompany both move and button
// packets so button presses are never misinterpreted by Windows as huge relative mickey deltas.
func NormalizeWin32VirtualDesktopMouse(absX, absY, vx, vy, vw, vh int) (normX, normY int32, absFlags uint32, ok bool) {
	if vw <= 1 || vh <= 1 {
		return 0, 0, 0, false
	}
	clampedX := max(vx, min(vx+vw-1, absX))
	clampedY := max(vy, min(vy+vh-1, absY))
	nx := (int64(clampedX-vx)*65535 + int64(vw-1)/2) / int64(vw-1)
	ny := (int64(clampedY-vy)*65535 + int64(vh-1)/2) / int64(vh-1)
	if nx < 0 {
		nx = 0
	} else if nx > 65535 {
		nx = 65535
	}
	if ny < 0 {
		ny = 0
	} else if ny > 65535 {
		ny = 65535
	}
	return int32(nx), int32(ny), Win32MouseAbsoluteFlag | Win32MouseVirtualDeskFlag, true
}
