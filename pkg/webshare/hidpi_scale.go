// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file hidpi_scale.go
 * @brief Cross-platform HiDPI / macOS Retina backing-pixel scale factor resolution, `ScreenCaptureKit`
 *        `pointPixelScale` dimension computation, and logical-point to backing-pixel cursor mapping.
 * @ingroup webshare
 */
package webshare

import (
	"fmt"
	"image"
	"math"
)

const maxCaptureBackingDimension = 16384

// ComputeDisplayBackingScale computes the physical-pixel-to-logical-point backing scale factor
// (e.g. `2.0` on macOS Retina `3024x1964` backing / `1512x982` logical points, or `1.0` on standard 1x displays).
func ComputeDisplayBackingScale(pixW, pixH, logicalW, logicalH int) float64 {
	if pixW <= 0 || pixH <= 0 || logicalW <= 0 || logicalH <= 0 {
		return 1.0
	}
	sx := float64(pixW) / float64(logicalW)
	sy := float64(pixH) / float64(logicalH)
	scale := (sx + sy) * 0.5
	if scale < 0.5 || math.IsNaN(scale) || math.IsInf(scale, 0) {
		return 1.0
	}
	// Snap within 0.02 of common integer/quarter HiDPI ratios (1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0)
	q := math.Round(scale*4.0) / 4.0
	if math.Abs(scale-q) <= 0.02 && q >= 1.0 {
		return q
	}
	return math.Round(scale*100.0) / 100.0
}

// FormatHiDPIScaleTag formats a human-readable HiDPI multiplier tag (e.g. `"2x"`, `"1.5x"`),
// returning `""` when `scale <= 1.05`.
func FormatHiDPIScaleTag(scale float64) string {
	if scale <= 1.05 || math.IsNaN(scale) || math.IsInf(scale, 0) {
		return ""
	}
	rounded := math.Round(scale)
	if math.Abs(scale-rounded) <= 0.03 {
		return fmt.Sprintf("%.0fx", rounded)
	}
	return fmt.Sprintf("%.2gx", scale)
}

// ResolveSCKBackingDimensions computes the exact physical backing-pixel width and height to configure
// on macOS `SCStreamConfiguration` (`setWidth:` / `setHeight:`).
//
// Why both sources are combined:
//   - `CGDisplayPixelsWide` / `CGDisplayPixelsHigh` on macOS returns 1x logical points (`1512x982`),
//     NOT Retina backing pixels (`3024x1964`).
//   - `CGDisplayModeGetPixelWidth` / `CGDisplayModeGetPixelHeight` returns the active display mode's
//     backing framebuffer dimensions (`modePixW x modePixH`, e.g. `3024x1964` or `3360x2100` in scaled Retina modes).
//   - `SCDisplay.width`/`height` multiplied by `SCContentFilter.pointPixelScale` (`2.0` on Retina) directly
//     reflects WindowServer's compositor backing scale even on virtual/Sidecar displays where `CGDisplayModeRef`
//     may report 1x dimensions.
func ResolveSCKBackingDimensions(modePixW, modePixH, sckDispW, sckDispH int, pointPixelScale float64) (backingW, backingH int) {
	bestW, bestH := modePixW, modePixH
	scale := pointPixelScale
	if scale < 1.0 || scale > 8.0 || math.IsNaN(scale) || math.IsInf(scale, 0) {
		scale = 1.0
	}
	if sckDispW > 0 && sckDispH > 0 {
		scaledW := int(math.Round(float64(sckDispW) * scale))
		scaledH := int(math.Round(float64(sckDispH) * scale))
		if scaledW > bestW && scaledH > bestH {
			bestW, bestH = scaledW, scaledH
		} else if bestW <= 0 || bestH <= 0 {
			bestW, bestH = scaledW, scaledH
		}
	}
	if bestW > maxCaptureBackingDimension || bestH > maxCaptureBackingDimension {
		ratio := min(float64(maxCaptureBackingDimension)/float64(bestW), float64(maxCaptureBackingDimension)/float64(bestH))
		bestW = max(1, int(math.Round(float64(bestW)*ratio)))
		bestH = max(1, int(math.Round(float64(bestH)*ratio)))
	}
	if bestW > 2 && bestW%2 != 0 {
		bestW--
	}
	if bestH > 2 && bestH%2 != 0 {
		bestH--
	}
	return max(0, bestW), max(0, bestH)
}

// MapLogicalPointToBackingPixel converts a global Quartz logical cursor point `(ptX, ptY)` inside
// `logicalBounds` onto `[0..backingW-1, 0..backingH-1]` in the captured Retina backing framebuffer.
func MapLogicalPointToBackingPixel(ptX, ptY float64, logicalBounds image.Rectangle, backingW, backingH int) (px, py int, inside bool) {
	lw, lh := logicalBounds.Dx(), logicalBounds.Dy()
	if lw <= 0 || lh <= 0 || backingW <= 0 || backingH <= 0 {
		return 0, 0, false
	}
	relX := ptX - float64(logicalBounds.Min.X)
	relY := ptY - float64(logicalBounds.Min.Y)
	if relX < 0 || relY < 0 || relX >= float64(lw) || relY >= float64(lh) {
		return 0, 0, false
	}
	px = int(math.Floor(relX * float64(backingW) / float64(lw)))
	py = int(math.Floor(relY * float64(backingH) / float64(lh)))
	px = max(0, min(backingW-1, px))
	py = max(0, min(backingH-1, py))
	return px, py, true
}
