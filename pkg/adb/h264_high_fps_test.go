// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package adb

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func generateSampleH264Stream(t *testing.T, width, height, frames int) []byte {
	t.Helper()
	bin := findFFmpegBinary()
	if bin == "" {
		t.Skip("ffmpeg binary not installed in test environment to synthesize H.264 test fixture")
	}
	dur := fmt.Sprintf("%.2f", float64(frames)/60.0)
	sizeArg := fmt.Sprintf("testsrc=size=%dx%d:rate=60:duration=%s", width, height, dur)
	cmd := exec.Command(
		bin,
		"-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", sizeArg,
		"-pix_fmt", "yuv420p",
		"-c:v", "libx264", "-profile:v", "baseline",
		"-tune", "zerolatency", "-g", "30", "-bf", "0",
		"-f", "h264", "pipe:1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil || len(out) == 0 {
		t.Fatalf("ffmpeg H.264 fixture generation failed: %v (%s)", err, string(out))
	}
	return out
}

func TestH264SPSDimensionsAndMultiSliceSplitter(t *testing.T) {
	// Test exact cropped SPS parsing across macroblock-aligned (576x1280) and macroblock-cropped (1080x1920, 1264x2780) streams.
	for _, dims := range [][2]int{{576, 1280}, {1080, 1920}, {1264, 2780}} {
		wantW, wantH := dims[0], dims[1]
		rawH264 := generateSampleH264Stream(t, wantW, wantH, 6)

		ar := NewH264AccessUnitReader(bytes.NewReader(rawH264))
		auCount := 0
		for {
			au, err := ar.NextAccessUnit()
			if len(au) > 0 {
				auCount++
			}
			if err != nil {
				break
			}
		}
		gotW, gotH := ar.SPSDimensions()
		if gotW != wantW || gotH != wantH {
			t.Fatalf("ParseH264SPSDimensions(%dx%d): got %dx%d", wantW, wantH, gotW, gotH)
		}
		if auCount != 6 {
			t.Fatalf("H264AccessUnitReader(%dx%d): expected 6 complete Access Units, got %d", wantW, wantH, auCount)
		}
	}
}

func TestZeroImplantH264HighFPSBandwidthAndCoordScaling(t *testing.T) {
	if !HasNativeH264Decoder() {
		t.Skip("no H.264 decoder available on test machine")
	}

	mock, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mock.Close()

	// Simulate user's 1.5K 120Hz Android phone (1264x2780 physical screen).
	mock.SetScreenSize(1264, 2780)

	// Pre-encode a 30-frame 576x1280 Smooth 720p stream and a 20-frame 864x1920 HD 1080p stream.
	smoothStream := generateSampleH264Stream(t, 576, 1280, 30)
	hdStream := generateSampleH264Stream(t, 864, 1920, 20)

	var lastScreenrecordCmd atomic.Value
	mock.ScreenrecordHook = func(rwc io.ReadWriteCloser, service string) {
		lastScreenrecordCmd.Store(service)
		stream := smoothStream
		if strings.Contains(service, "864x1920") {
			stream = hdStream
		}
		// Stream frames at ~120 FPS pacing (~8ms per frame) and hold open briefly like live screenrecord.
		ar := NewH264AccessUnitReader(bytes.NewReader(stream))
		for {
			au, rErr := ar.NextAccessUnit()
			if len(au) > 0 {
				if _, wErr := rwc.Write(au); wErr != nil {
					return
				}
				time.Sleep(6 * time.Millisecond)
			}
			if rErr != nil {
				break
			}
		}
		// Simulate static idle screen (0 bytes sent while motionless) until client closes or switches quality!
		buf := make([]byte, 16)
		_, _ = rwc.Read(buf)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Open over Wireless STLS TLS 1.3 at 120 FPS (auto quality -> Smooth 720p 576x1280!)
	drv := NewDriver()
	wirelessURI := fmt.Sprintf("adb+tls://%s?fps=120", mock.DirectTLSAddr())
	rawSess, err := drv.Open(ctx, protocol.OpenRequest{URI: wirelessURI})
	if err != nil {
		t.Fatalf("Open(%q): %v", wirelessURI, err)
	}
	sess := rawSess.(*Session)
	defer sess.Close()

	if sess.Screen().TargetFPS() != 120 {
		t.Fatalf("expected TargetFPS=120, got %d", sess.Screen().TargetFPS())
	}
	if sess.Screen().Quality() != ScreenQualitySmooth {
		t.Fatalf("expected wireless auto quality=%q, got %q", ScreenQualitySmooth, sess.Screen().Quality())
	}

	// Activate live screen streaming and wait for >= 20 H.264 frames!
	sess.Screen().SetActive(true)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && sess.FrameSeq() < 20 {
		time.Sleep(15 * time.Millisecond)
	}
	if sess.FrameSeq() < 20 {
		t.Fatalf("expected >= 20 decoded H.264 frames, got seq=%d mode=%s", sess.FrameSeq(), sess.Screen().CaptureMode())
	}
	if !strings.HasPrefix(sess.Screen().CaptureMode(), "h264-") {
		t.Fatalf("expected H.264 capture mode, got %q", sess.Screen().CaptureMode())
	}
	fw, fh := sess.Resolution()
	if fw != 576 || fh != 1280 {
		t.Fatalf("expected 576x1280 Smooth 720p H.264 frame, got %dx%d", fw, fh)
	}

	// Verify ZERO files were implanted into /data/local/tmp on the Android device!
	tmpEntries, err := sess.ReadDir(ctx, "/data/local/tmp")
	if err != nil {
		t.Fatalf("ReadDir /data/local/tmp: %v", err)
	}
	if len(tmpEntries) != 0 {
		t.Fatalf("ZERO-IMPLANT VIOLATION: expected 0 files written to /data/local/tmp, found %+v", tmpEntries)
	}

	// Verify wireless wire bandwidth is well under 1.5 MB/s (typically ~100-400 KB/s vs old 13,000 KB/s!).
	kbps := sess.Screen().LiveKBps()
	if kbps > 1536 {
		t.Fatalf("expected low wireless H.264 bandwidth (<1536 KB/s), got %.1f KB/s", kbps)
	}

	// Verify physical touch coordinate scaling: tapping center (288, 640) of 576x1280 stream
	// MUST map onto physical center (~632, ~1390) of 1264x2780 display via fast `cmd input`!
	_ = sess.SendPointer(288, 640, ptrBtnLeft)
	_ = sess.SendPointer(288, 640, 0)

	touchDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(touchDeadline) && len(mock.RecordedTouches()) == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	touches := mock.RecordedTouches()
	if len(touches) == 0 {
		t.Fatal("expected physical scaled tap recorded on device")
	}
	gotTap := touches[len(touches)-1]
	if math.Abs(float64(gotTap.X0-632)) > 4 || math.Abs(float64(gotTap.Y0-1390)) > 4 {
		t.Fatalf("expected scaled physical tap near (632, 1390) for 1264x2780 screen, got (%d, %d)", gotTap.X0, gotTap.Y0)
	}

	// Live hot-switch stream quality from Smooth 720p (576x1280) -> HD 1080p (864x1920) without reconnecting!
	sess.Screen().SetQuality(ScreenQualityHD)
	hdDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(hdDeadline) {
		w, h := sess.Resolution()
		if w == 864 && h == 1920 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if w, h := sess.Resolution(); w != 864 || h != 1920 {
		t.Fatalf("expected live hot-switch to HD 864x1920 stream, got %dx%d (cmd=%v)", w, h, lastScreenrecordCmd.Load())
	}
}

type failFBBackend struct {
	TransportBackend
	fbCalls        atomic.Int32
	screencapCalls atomic.Int32
}

func (f *failFBBackend) OpenService(ctx context.Context, service string) (io.ReadWriteCloser, error) {
	if service == "framebuffer:" {
		f.fbCalls.Add(1)
		return nil, fmt.Errorf("framebuffer service disabled on ROM")
	}
	if strings.HasPrefix(service, "exec:screenrecord") {
		return nil, fmt.Errorf("screenrecord disabled in fallback test")
	}
	if service == "exec:screencap" {
		f.screencapCalls.Add(1)
	}
	return f.TransportBackend.OpenService(ctx, service)
}

func TestFallbackNeverRetriesFailedFramebufferPerFrame(t *testing.T) {
	mock, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mock.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	rawBackend, err := NewSmartSocketBackend(ctx, nil, mock.DaemonAddr(), mock.Serial)
	if err != nil {
		t.Fatalf("NewSmartSocketBackend: %v", err)
	}
	wrapped := &failFBBackend{TransportBackend: rawBackend}
	sc := NewScreenController(wrapped, 60)
	defer sc.Close()

	sc.SetActive(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && wrapped.screencapCalls.Load() < 6 {
		time.Sleep(15 * time.Millisecond)
	}
	if wrapped.screencapCalls.Load() < 6 {
		t.Fatalf("expected >= 6 raw screencap frames, got %d", wrapped.screencapCalls.Load())
	}
	// Regression check: previously captureOneFrame retried `framebuffer:` on EVERY frame even after preferFB became false!
	if gotFB := wrapped.fbCalls.Load(); gotFB != 1 {
		t.Fatalf("expected failed framebuffer: service to be probed ONCE, got %d calls across %d frames!", gotFB, wrapped.screencapCalls.Load())
	}
}
