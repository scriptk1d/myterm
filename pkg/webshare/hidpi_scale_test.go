// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

package webshare

import (
	"image"
	"testing"
)

func TestResolveSCKBackingDimensionsAndScale(t *testing.T) {
	// 1. 14" MacBook Pro Retina (logical 1512x982 pt, backing 3024x1964 px, pointPixelScale=2.0)
	w, h := ResolveSCKBackingDimensions(3024, 1964, 1512, 982, 2.0)
	if w != 3024 || h != 1964 {
		t.Fatalf("MacBook Pro 14 Retina: got %dx%d, want 3024x1964", w, h)
	}
	if sc := ComputeDisplayBackingScale(w, h, 1512, 982); sc != 2.0 {
		t.Fatalf("expected backing scale 2.0, got %v", sc)
	}
	if tag := FormatHiDPIScaleTag(2.0); tag != "2x" {
		t.Fatalf("expected tag '2x', got %q", tag)
	}

	// 2. Virtual/Sidecar display where CGDisplayMode reports 1x logical (1440x900),
	//    but ScreenCaptureKit SCContentFilter.pointPixelScale reports 2.0x Retina
	w, h = ResolveSCKBackingDimensions(1440, 900, 1440, 900, 2.0)
	if w != 2880 || h != 1800 {
		t.Fatalf("Virtual Retina 2x upgrade: got %dx%d, want 2880x1800", w, h)
	}

	// 3. Fractional macOS HiDPI mode ("Looks like 1680x1050" -> WindowServer renders 3360x2100 2x backing framebuffer)
	w, h = ResolveSCKBackingDimensions(3360, 2100, 1680, 1050, 2.0)
	if w != 3360 || h != 2100 {
		t.Fatalf("Scaled Retina 1680x1050@2x: got %dx%d, want 3360x2100", w, h)
	}

	// 4. Standard 1x external 1080p monitor
	w, h = ResolveSCKBackingDimensions(1920, 1080, 1920, 1080, 1.0)
	if w != 1920 || h != 1080 {
		t.Fatalf("Standard 1x 1080p: got %dx%d, want 1920x1080", w, h)
	}
	if tag := FormatHiDPIScaleTag(ComputeDisplayBackingScale(1920, 1080, 1920, 1080)); tag != "" {
		t.Fatalf("expected empty HiDPI tag for 1x display, got %q", tag)
	}

	// 5. Cursor logical-point to backing-pixel mapping on negative-origin secondary Retina display
	bounds := image.Rect(-1920, 0, 0, 1080)
	px, py, ok := MapLogicalPointToBackingPixel(-960, 540, bounds, 3840, 2160)
	if !ok || px != 1920 || py != 1080 {
		t.Fatalf("cursor mapping mismatch: ok=%v px=%d py=%d, want true 1920 1080", ok, px, py)
	}
	if _, _, okOut := MapLogicalPointToBackingPixel(10, 540, bounds, 3840, 2160); okOut {
		t.Fatal("expected point outside display bounds to return inside=false")
	}
}
