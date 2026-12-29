// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file display_modes_hidpi.go
 * @brief Platform-independent macOS Quartz `CGDisplayMode` Retina HiDPI deduplication, ranking, labeling,
 *        and target resolution matching (preferring crisp 2x HiDPI backing modes over 1x LoDPI modes).
 * @ingroup mydesk
 */
package mydesk

import (
	"fmt"
	"math"
	"sort"

	"myterm/pkg/webshare"
)

// RawMacDisplayMode represents one Quartz `CGDisplayModeRef` descriptor prior to deduplication and ranking.
type RawMacDisplayMode struct {
	Index       int
	LogicalW    int
	LogicalH    int
	PixelW      int
	PixelH      int
	RefreshHz   float64
	IOFlags     uint32
	IsUsable    bool
}

const (
	macDisplayModeValidFlag      uint32 = 0x00000001
	macDisplayModeSafeFlag       uint32 = 0x00000002
	macDisplayModeInterlacedFlag uint32 = 0x00000040
	macDisplayModeStretchedFlag  uint32 = 0x00000800
)

// NormalizeAndRankMacDisplayModes filters, deduplicates, labels, and ranks macOS display modes,
// prioritizing Retina HiDPI (`PixelW > LogicalW`) modes ahead of 1x modes and descending by logical area.
func NormalizeAndRankMacDisplayModes(raw []RawMacDisplayMode) []ResolutionMode {
	type modeKey struct {
		lw, lh int
		hiDPI  bool
	}
	bestByKey := make(map[modeKey]RawMacDisplayMode, len(raw))
	for _, m := range raw {
		if !m.IsUsable || m.LogicalW < 640 || m.LogicalH < 480 {
			continue
		}
		if m.IOFlags != 0 {
			if (m.IOFlags & macDisplayModeValidFlag) == 0 {
				continue
			}
			if (m.IOFlags & (macDisplayModeInterlacedFlag | macDisplayModeStretchedFlag)) != 0 {
				continue
			}
		}
		pw, ph := m.PixelW, m.PixelH
		if pw <= 0 || ph <= 0 {
			pw, ph = m.LogicalW, m.LogicalH
		}
		scale := webshare.ComputeDisplayBackingScale(pw, ph, m.LogicalW, m.LogicalH)
		hiDPI := scale > 1.05 && (pw > m.LogicalW || ph > m.LogicalH)
		m.PixelW, m.PixelH = pw, ph

		k := modeKey{lw: m.LogicalW, lh: m.LogicalH, hiDPI: hiDPI}
		prev, exists := bestByKey[k]
		if !exists || m.PixelW*m.PixelH > prev.PixelW*prev.PixelH ||
			(m.PixelW*m.PixelH == prev.PixelW*prev.PixelH && m.RefreshHz > prev.RefreshHz) {
			bestByKey[k] = m
		}
	}

	modes := make([]ResolutionMode, 0, len(bestByKey))
	for k, m := range bestByKey {
		scale := webshare.ComputeDisplayBackingScale(m.PixelW, m.PixelH, m.LogicalW, m.LogicalH)
		tag := webshare.FormatHiDPIScaleTag(scale)
		lbl := fmt.Sprintf("%d × %d", m.LogicalW, m.LogicalH)
		if k.hiDPI && tag != "" {
			lbl = fmt.Sprintf("%d × %d (HiDPI %s · %d×%d)", m.LogicalW, m.LogicalH, tag, m.PixelW, m.PixelH)
		}
		modes = append(modes, ResolutionMode{
			Width:       m.LogicalW,
			Height:      m.LogicalH,
			PixelWidth:  m.PixelW,
			PixelHeight: m.PixelH,
			HiDPI:       k.hiDPI,
			Label:       lbl,
		})
	}

	sort.Slice(modes, func(i, j int) bool {
		if modes[i].HiDPI != modes[j].HiDPI {
			return modes[i].HiDPI
		}
		ai := modes[i].Width * modes[i].Height
		aj := modes[j].Width * modes[j].Height
		if ai != aj {
			return ai > aj
		}
		return modes[i].Width > modes[j].Width
	})
	if len(modes) > 18 {
		modes = modes[:18]
	}
	return modes
}

// SelectBestMacDisplayModeIndex picks the optimal `RawMacDisplayMode.Index` matching a requested `(reqW, reqH)`.
// When `(reqW, reqH)` matches a logical HiDPI resolution (e.g. `1512x982` -> `3024x1964` 2x Retina),
// the highest-refresh Retina HiDPI backing mode is always preferred over any 1x LoDPI mode of the same size;
// if `(reqW, reqH)` matches an exact backing pixel resolution (e.g. `3024x1964`), it also matches cleanly.
func SelectBestMacDisplayModeIndex(raw []RawMacDisplayMode, reqW, reqH int) (bestIdx int, found bool) {
	var bestScore int64 = -1
	for _, m := range raw {
		if !m.IsUsable || m.LogicalW < 640 || m.LogicalH < 480 {
			continue
		}
		if m.IOFlags != 0 && (m.IOFlags&(macDisplayModeInterlacedFlag|macDisplayModeStretchedFlag)) != 0 {
			continue
		}
		pw, ph := m.PixelW, m.PixelH
		if pw <= 0 || ph <= 0 {
			pw, ph = m.LogicalW, m.LogicalH
		}
		matchLogical := m.LogicalW == reqW && m.LogicalH == reqH
		matchBacking := pw == reqW && ph == reqH
		if !matchLogical && !matchBacking {
			continue
		}
		var score int64
		if matchLogical && pw > m.LogicalW {
			score += 1_000_000_000 // Prefer true HiDPI 2x backing mode for requested logical size
		} else if matchLogical {
			score += 500_000_000
		} else if matchBacking && pw > m.LogicalW {
			score += 800_000_000
		} else {
			score += 300_000_000
		}
		score += int64(pw) * int64(ph)
		hz := m.RefreshHz
		if math.IsNaN(hz) || math.IsInf(hz, 0) || hz < 0 {
			hz = 0
		}
		score += int64(math.Round(min(240.0, hz) * 10))
		if score > bestScore {
			bestScore = score
			bestIdx = m.Index
			found = true
		}
	}
	return bestIdx, found
}
