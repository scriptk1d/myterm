//go:build linux

package mydesk

import (
	"math"
	"testing"
)

var (
	_ OriginAwareInjector          = (*linuxInputInjector)(nil)
	_ CaptureGeometryAwareInjector = (*linuxInputInjector)(nil)
)

func TestResolveLinuxPointerTargetAdaptive(t *testing.T) {
	// 1. Wayland 175% fractional scaling: 3840x2160 physical capped by PipeWire to 2560x1440,
	//    portal reports logical 2194x1234 at origin (0, 0).
	tx, ty := ResolveLinuxPointerTarget(1280, 720, 0, 0, 2194, 1234, 2560, 1440, 2194, 1234)
	if math.Abs(float64(tx-1097)) > 1 || math.Abs(float64(ty-617)) > 1 {
		t.Fatalf("wayland 175%% center mismatch: got (%d, %d), want ~(1097, 617)", tx, ty)
	}

	// 2. Multi-monitor Wayland/X11: secondary monitor at (1920, 120) with logical 2194x1234, frame 2560x1440.
	tx, ty = ResolveLinuxPointerTarget(0, 0, 1920, 120, 2194, 1234, 2560, 1440, 4114, 1354)
	if tx != 1920 || ty != 120 {
		t.Fatalf("multi-monitor top-left mismatch: got (%d, %d), want (1920, 120)", tx, ty)
	}
	tx, ty = ResolveLinuxPointerTarget(2559, 1439, 1920, 120, 2194, 1234, 2560, 1440, 4114, 1354)
	if tx != 4114 || ty != 1354 {
		t.Fatalf("multi-monitor bottom-right mismatch: got (%d, %d), want (4114, 1354)", tx, ty)
	}

	// 3. Primary monitor at (0, 0) in a dual-monitor setup (root 3840x1080, monitor logical 1920x1080):
	//    must use explicit logicalW/logicalH (1920x1080), NOT rootW (3840).
	tx, ty = ResolveLinuxPointerTarget(960, 540, 0, 0, 1920, 1080, 1920, 1080, 3840, 1080)
	if tx != 960 || ty != 540 {
		t.Fatalf("dual-monitor primary must not stretch to rootW: got (%d, %d), want (960, 540)", tx, ty)
	}

	// 4. Portal omitted `size` (logicalW=0, logicalH=0) on uncropped single-monitor (0, 0) stream:
	//    must self-adapt from frame 2560x1440 to live X11/XWayland root 2194x1234.
	tx, ty = ResolveLinuxPointerTarget(1280, 720, 0, 0, 0, 0, 2560, 1440, 2194, 1234)
	if math.Abs(float64(tx-1097)) > 1 || math.Abs(float64(ty-617)) > 1 {
		t.Fatalf("root fallback mismatch: got (%d, %d), want ~(1097, 617)", tx, ty)
	}

	// 5. End-to-end downscaled viewer stream (1280x720) -> PipeWire frame (2560x1440) -> Wayland 175% (2194x1234).
	px, py := MapScaledPointerToPhysical(640, 360, 1280, 720, 2560, 1440)
	tx, ty = ResolveLinuxPointerTarget(px, py, 0, 0, 2194, 1234, 2560, 1440, 2194, 1234)
	if math.Abs(float64(tx-1097)) > 2 || math.Abs(float64(ty-617)) > 2 {
		t.Fatalf("stream->frame->logical chain mismatch: got (%d, %d), want ~(1097, 617)", tx, ty)
	}

	// 6. Clamping safety against int16 overflow.
	tx, ty = ResolveLinuxPointerTarget(50000, -50000, 0, 0, 0, 0, 0, 0, 0, 0)
	if tx != 32767 || ty != -32768 {
		t.Fatalf("int16 clamp mismatch: got (%d, %d), want (32767, -32768)", tx, ty)
	}
}
