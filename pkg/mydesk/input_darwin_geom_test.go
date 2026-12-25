// Copyright (c) 2026 scriptk1d. MIT NO Anthropic & MITNC-1.1.

package mydesk

import (
	"math"
	"testing"
)

func TestMapCapturePixelToLogicalPoint(t *testing.T) {
	// 1. Retina 2x MacBook Pro primary display: logical 1512x982, physical frame 3024x1964, origin (0, 0)
	gx, gy := MapCapturePixelToLogicalPoint(1512, 982, 0, 0, 1512, 982, 3024, 1964)
	if math.Abs(gx-756.25) > 0.01 || math.Abs(gy-491.25) > 0.01 {
		t.Fatalf("Retina 2x center mismatch: got (%.2f, %.2f), want (756.25, 491.25)", gx, gy)
	}
	// Bottom-right corner pixel stays inside logical bounds [0, 1512) x [0, 982)
	gx, gy = MapCapturePixelToLogicalPoint(3023, 1963, 0, 0, 1512, 982, 3024, 1964)
	if gx < 1511.0 || gx >= 1512.0 || gy < 981.0 || gy >= 982.0 {
		t.Fatalf("Retina 2x bottom-right out of bounds: got (%.2f, %.2f)", gx, gy)
	}

	// 2. Secondary Retina 2x display positioned to the left & slightly above main display (negative origin)
	gx, gy = MapCapturePixelToLogicalPoint(1920, 1080, -1920, -100, 1920, 1080, 3840, 2160)
	if math.Abs(gx-(-959.75)) > 0.01 || math.Abs(gy-440.25) > 0.01 {
		t.Fatalf("Negative-origin Retina 2x mismatch: got (%.2f, %.2f), want (-959.75, 440.25)", gx, gy)
	}

	// 3. Downscaled viewer stream (1280x832) -> physical (3024x1964) -> logical (1512x982)
	px, py := MapScaledPointerToPhysical(640, 416, 1280, 832, 3024, 1964)
	gx, gy = MapCapturePixelToLogicalPoint(px, py, 0, 0, 1512, 982, 3024, 1964)
	if math.Abs(gx-756) > 2.0 || math.Abs(gy-491) > 2.0 {
		t.Fatalf("Scaled-stream Retina 2x mismatch: phys=(%d,%d) logical=(%.2f, %.2f), want ~(756, 491)", px, py, gx, gy)
	}

	// 4. Non-Retina 1x secondary monitor right of main display
	gx, gy = MapCapturePixelToLogicalPoint(500, 300, 1512, 0, 1920, 1080, 1920, 1080)
	if gx != 2012 || gy != 300 {
		t.Fatalf("1x offset display mismatch: got (%.2f, %.2f), want (2012, 300)", gx, gy)
	}

	// 5. Unset geometry fallback (Windows/Linux or 1:1)
	gx, gy = MapCapturePixelToLogicalPoint(100, 200, 10, 20, 0, 0, 0, 0)
	if gx != 110 || gy != 220 {
		t.Fatalf("Unset geometry fallback mismatch: got (%.2f, %.2f), want (110, 220)", gx, gy)
	}
}
