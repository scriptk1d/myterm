/**
 * @file appicon_test.go
 * @brief Unit & race tests verifying embedded PNG/SVG application icon integrity, zero unsupported MyGo SVG ops,
 *        transparent corner alpha (zero white fringe), and Linux XDG hicolor/desktop seeding.
 * @ingroup app_entry
 */
package appicon

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/scriptk1d/nothing/ui"
)

func TestEmbeddedAppIconsAndMyGoVectorSVGCompatibility(t *testing.T) {
	p256 := PNG256()
	img256, err := png.Decode(bytes.NewReader(p256))
	if err != nil {
		t.Fatalf("decode PNG256: %v", err)
	}
	if b := img256.Bounds(); b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("expected 256x256 PNG, got %v", b)
	}
	// Outer corner pixel (0,0) MUST be 100% transparent (zero white square background!)
	if _, _, _, a := img256.At(0, 0).RGBA(); a != 0 {
		t.Fatalf("expected corner (0,0) alpha=0 (transparent squircle), got %d", a)
	}
	// Center pixel (128,128) MUST be opaque
	if _, _, _, a := img256.At(128, 128).RGBA(); a != 0xffff {
		t.Fatalf("expected center (128,128) opaque alpha=65535, got %d", a)
	}

	p64 := PNG64()
	img64, err := png.Decode(bytes.NewReader(p64))
	if err != nil || img64.Bounds().Dx() != 64 {
		t.Fatalf("decode PNG64 failed: err=%v bounds=%v", err, img64.Bounds())
	}

	svgBytes := SVG()
	parsed, err := ui.ParseSVG(svgBytes)
	if err != nil {
		t.Fatalf("ui.ParseSVG(appicon.SVG()) failed: %v", err)
	}
	if unsup := parsed.Unsupported(); len(unsup) != 0 {
		t.Fatalf("expected 0 unsupported SVG features in MyGo vector renderer, got %v", unsup)
	}
}

func TestLinuxXDGIconSeeding(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only XDG icon theme test")
	}
	tmpXDG := t.TempDir()
	iconsRoot, err := SeedXDGIconAndDesktopEntry(tmpXDG, "/opt/myterm/myterm")
	if err != nil {
		t.Fatalf("SeedXDGIconAndDesktopEntry: %v", err)
	}
	for _, rel := range []string{
		"icons/hicolor/64x64/apps/myterm.png",
		"icons/hicolor/256x256/apps/myterm.png",
		"icons/hicolor/scalable/apps/myterm.svg",
		"applications/myterm.desktop",
	} {
		st, sErr := os.Stat(filepath.Join(tmpXDG, rel))
		if sErr != nil || st.Size() == 0 {
			t.Fatalf("expected seeded file %s (iconsRoot=%s): %v", rel, iconsRoot, sErr)
		}
	}
}
