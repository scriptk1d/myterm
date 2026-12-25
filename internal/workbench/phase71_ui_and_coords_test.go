package workbench

import (
	"math"
	"testing"
	"time"
)

func TestWelcomeTilesEqualHeightAndNoFreeResizeGrip(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	tt.Advance(60 * time.Millisecond)

	shortcuts := []string{
		"Welcome Tile: Ctrl+N",
		"Welcome Tile: S3",
		"Welcome Tile: Ctrl+T",
		"Welcome Tile: Ctrl+Shift+R",
	}
	var heights, widths []float32
	for _, label := range shortcuts {
		r, ok := tt.Find(label)
		if !ok {
			t.Fatalf("welcome tile %q not found", label)
		}
		heights = append(heights, r.H)
		widths = append(widths, r.W)
	}
	for i := 1; i < len(heights); i++ {
		if math.Abs(float64(heights[i]-heights[0])) > 0.5 {
			t.Fatalf("welcome tile heights differ: %v (labels=%v)", heights, shortcuts)
		}
		if math.Abs(float64(widths[i]-widths[0])) > 0.5 {
			t.Fatalf("welcome tile widths differ: %v (labels=%v)", widths, shortcuts)
		}
	}

	// Open SSH Keyring dialog and verify free-drag resize corner grip is absent
	app.OpenKeyringStudio("")
	tt.Advance(60 * time.Millisecond)
	if _, found := tt.Find("Resize dialog"); found {
		t.Fatal("expected Resize dialog corner grip to be removed")
	}
}
