// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file h264_yuv_and_mrdpv2_e2e_chaos_test.go
 * @brief End-to-end `HostServer <-> ClientSession` adversarial UDP packet-loss chaos tests
 *        (verifying the 3 MRDP v2 real-session bugfixes: zero `inFlight` window leak after >12 dropped
 *        frames, 100% 6-frame Wi-Fi blackout self-recovery, and exact `txSeq`/`lastConsistentSeq` +
 *        `frameFlagHealed` multi-drop selective healing) plus `2560x1600` zero-CGO H.264 + direct `NV12`
 *        `YUVFrame` quantitative motion benchmark and dynamic `H.264 NV12 <-> Lossless 4:4:4` hot-switch tests.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// udpMediaChaosProxy sits between ClientSession and HostServer on real UDP sockets and allows
// deterministic dropping of `udpPktMEDIA` (`0x07`) packets while passing reliable control packets.
type udpMediaChaosProxy struct {
	conn     net.PacketConn
	hostAddr *net.UDPAddr
	cliMu    sync.RWMutex
	cliAddr  *net.UDPAddr
	closed   atomic.Bool

	// If dropMediaPredicate returns true for a given MUDP 0x07 packet, that datagram is dropped.
	mu       sync.RWMutex
	dropPred func(frameID uint32, fragIdx, fragTotal uint16, flags byte) bool
	dropped  atomic.Uint64
	passed   atomic.Uint64
}

func startUDPMediaChaosProxy(t *testing.T, hostUDPAddr string) *udpMediaChaosProxy {
	t.Helper()
	hAddr, err := net.ResolveUDPAddr("udp4", hostUDPAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%s): %v", hostUDPAddr, err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket proxy: %v", err)
	}
	p := &udpMediaChaosProxy{
		conn:     pc,
		hostAddr: hAddr,
	}
	go p.loop()
	t.Cleanup(func() {
		p.closed.Store(true)
		_ = pc.Close()
	})
	return p
}

func (p *udpMediaChaosProxy) setDropPredicate(fn func(frameID uint32, fragIdx, fragTotal uint16, flags byte) bool) {
	p.mu.Lock()
	p.dropPred = fn
	p.mu.Unlock()
}

func (p *udpMediaChaosProxy) port() int {
	return p.conn.LocalAddr().(*net.UDPAddr).Port
}

func (p *udpMediaChaosProxy) loop() {
	var buf [4096]byte
	for !p.closed.Load() {
		n, raddr, err := p.conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		ua, ok := raddr.(*net.UDPAddr)
		if !ok || n <= 0 {
			continue
		}
		fromHost := ua.Port == p.hostAddr.Port && ua.IP.Equal(p.hostAddr.IP)
		if !fromHost {
			p.cliMu.Lock()
			p.cliAddr = ua
			p.cliMu.Unlock()
			_, _ = p.conn.WriteTo(buf[:n], p.hostAddr)
			continue
		}
		p.cliMu.RLock()
		ca := p.cliAddr
		p.cliMu.RUnlock()
		if ca == nil {
			continue
		}
		if n >= mediaHeaderSize && buf[0] == mudpMagic0 && buf[1] == mudpMagic1 && buf[2] == udpPktMEDIA {
			flags, _, fID, fIdx, fTot, _, okHdr := ParseMediaDatagramHeader(buf[:n])
			if okHdr {
				p.mu.RLock()
				pred := p.dropPred
				p.mu.RUnlock()
				if pred != nil && pred(fID, fIdx, fTot, flags) {
					p.dropped.Add(1)
					continue
				}
			}
			p.passed.Add(1)
		}
		_, _ = p.conn.WriteTo(buf[:n], ca)
	}
}

func TestMRDPV2RealSessionThreeBugfixesAndH264Chaos(t *testing.T) {
	// C1 & C2: Dropping >12 consecutive UDP media frames (2x maxInFlightBudget=6) AND a full 6-frame
	// static-afterward blackout MUST NOT freeze viewerEncodeLoop!
	t.Run("C1_C2_NoInFlightFreezeAfter12DroppedFramesAnd6FrameBlackout", func(t *testing.T) {
		const w, h = 320, 240
		var frameMu sync.Mutex
		curImg := makeSyntheticFrameRGBA(w, h, 1)

		host := NewHostServer()
		listenAddr, err := host.Start(HostConfig{
			BindAddr:            "127.0.0.1:0",
			DeviceID:            "811-222-333",
			AccessPassword:      "FixBug1Pass!",
			AllowInput:          true,
			QualityMode:         "lossless",
			TargetFPS:           60,
			DisableUDP:          false,
			DisableLANDiscovery: true,
			DiscoveryPort:       -1,
			CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
				frameMu.Lock()
				cp := image.NewRGBA(curImg.Bounds())
				copy(cp.Pix, curImg.Pix)
				frameMu.Unlock()
				return cp, nil, w, h, nil
			},
		})
		if err != nil {
			t.Fatalf("host.Start: %v", err)
		}
		defer host.Stop()

		proxy := startUDPMediaChaosProxy(t, listenAddr)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cli, err := DialClient(ctx, ClientConfig{
			Host:        "127.0.0.1",
			Port:        proxy.port(),
			Password:    "FixBug1Pass!",
			QualityMode: "lossless",
			MaxFPS:      60,
			Transport:   "udp",
		})
		if err != nil {
			t.Fatalf("DialClient over UDP proxy: %v", err)
		}
		defer cli.Close()

		// Wait for initial keyframe
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && cli.FrameSeq() < 1 {
			time.Sleep(10 * time.Millisecond)
		}
		if cli.FrameSeq() < 1 {
			t.Fatal("initial keyframe did not arrive")
		}

		// C1: Drop 12 consecutive media frames (> 2x maxInFlightBudget=6) while mutating screen!
		var dropBudget atomic.Int32
		dropBudget.Store(12)
		var droppedFrames sync.Map
		proxy.setDropPredicate(func(frameID uint32, fragIdx, _ uint16, _ byte) bool {
			if _, seen := droppedFrames.Load(frameID); seen {
				return true
			}
			if fragIdx == 0 && dropBudget.Load() > 0 {
				if dropBudget.Add(-1) >= 0 {
					droppedFrames.Store(frameID, true)
					return true
				}
			}
			return false
		})

		for step := 0; step < 16; step++ {
			frameMu.Lock()
			paintSolidRectRGBA(curImg, image.Rect(16, 16, 96, 96), color.RGBA{R: byte(20 + step*12), G: 100, B: 200, A: 255})
			frameMu.Unlock()
			time.Sleep(18 * time.Millisecond)
		}
		proxy.setDropPredicate(nil)

		// Mutate final marker color and verify stream did NOT freeze!
		wantC1 := color.RGBA{R: 244, G: 55, B: 88, A: 255}
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(16, 16, 96, 96), wantC1)
		frameMu.Unlock()

		converged := false
		waitC1 := time.Now().Add(2 * time.Second)
		for time.Now().Before(waitC1) {
			if fb := cli.SnapshotRGBA(); fb != nil && fb.RGBAAt(32, 32) == wantC1 {
				converged = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !converged {
			t.Fatalf("C1 FAILED: stream froze or failed to heal after 12 dropped UDP media frames (dropped pkts=%d)", proxy.dropped.Load())
		}

		// C2: Drop ALL frames during a 6-frame motion burst, then freeze the screen completely static!
		// Even with 0 subsequent pixel changes, the 45ms unreliable window timeout must self-recover!
		proxy.setDropPredicate(func(_ uint32, _ uint16, _ uint16, _ byte) bool { return true })
		wantC2 := color.RGBA{R: 33, G: 231, B: 119, A: 255}
		for step := 0; step < 7; step++ {
			frameMu.Lock()
			c := color.RGBA{R: byte(40 + step*10), G: 80, B: 90, A: 255}
			if step == 6 {
				c = wantC2
			}
			paintSolidRectRGBA(curImg, image.Rect(100, 100, 180, 180), c)
			frameMu.Unlock()
			time.Sleep(16 * time.Millisecond)
		}
		// Now restore network WITHOUT mutating curImg again!
		proxy.setDropPredicate(nil)

		recoveredBlackout := false
		waitC2 := time.Now().Add(2 * time.Second)
		for time.Now().Before(waitC2) {
			if fb := cli.SnapshotRGBA(); fb != nil && fb.RGBAAt(120, 120) == wantC2 {
				recoveredBlackout = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !recoveredBlackout {
			t.Fatal("C2 FAILED: host failed to self-recover after 100% 6-frame UDP blackout followed by static screen")
		}
	})

	// C3 & C4: Exact txSeq vs cf.seq Selective Tile Healing AND Back-to-Back Healing-Frame Multi-Drop!
	t.Run("C3_C4_ExactTxSeqSelectiveTileHealAndMultiDropHeal", func(t *testing.T) {
		const w, h = 384, 256
		var frameMu sync.Mutex
		curImg := makeSyntheticFrameRGBA(w, h, 5)

		host := NewHostServer()
		listenAddr, err := host.Start(HostConfig{
			BindAddr:            "127.0.0.1:0",
			DeviceID:            "811-222-334",
			AccessPassword:      "FixBug3Pass!",
			AllowInput:          true,
			QualityMode:         "lossless",
			TargetFPS:           60,
			DisableUDP:          false,
			DisableLANDiscovery: true,
			DiscoveryPort:       -1,
			CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
				frameMu.Lock()
				cp := image.NewRGBA(curImg.Bounds())
				copy(cp.Pix, curImg.Pix)
				frameMu.Unlock()
				return cp, nil, w, h, nil
			},
		})
		if err != nil {
			t.Fatalf("host.Start: %v", err)
		}
		defer host.Stop()

		proxy := startUDPMediaChaosProxy(t, listenAddr)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cli, err := DialClient(ctx, ClientConfig{
			Host:        "127.0.0.1",
			Port:        proxy.port(),
			Password:    "FixBug3Pass!",
			QualityMode: "lossless",
			MaxFPS:      60,
			Transport:   "udp",
		})
		if err != nil {
			t.Fatalf("DialClient: %v", err)
		}
		defer cli.Close()

		for time.Now().Before(time.Now().Add(3*time.Second)) && cli.FrameSeq() < 1 {
			time.Sleep(10 * time.Millisecond)
		}

		// Let capture loop run idle for 250ms (~15 capture ticks) so cf.seq >> txEncodeSeq!
		time.Sleep(250 * time.Millisecond)

		// Drop the NEXT media frame (which paints Tile A), let the frame after it (Tile B) pass,
		// AND ALSO drop the first healing frame after Tile B (C4 multi-drop!), then let subsequent frames pass!
		var seenAfterIdle atomic.Int32
		var dropIDs sync.Map
		proxy.setDropPredicate(func(frameID uint32, fragIdx, _ uint16, _ byte) bool {
			if val, ok := dropIDs.Load(frameID); ok {
				return val.(bool)
			}
			if fragIdx == 0 {
				ord := seenAfterIdle.Add(1)
				// ord==1: Tile A frame -> DROP!
				// ord==2: Tile B frame -> PASS! (triggers NeedTileHeal)
				// ord==3: First healing frame -> DROP! (tests C4 multi-drop persistence!)
				shouldDrop := (ord == 1 || ord == 3)
				dropIDs.Store(frameID, shouldDrop)
				return shouldDrop
			}
			return false
		})

		colorTileA := color.RGBA{R: 250, G: 20, B: 40, A: 255}
		colorTileB := color.RGBA{R: 20, G: 210, B: 245, A: 255}

		// Paint Tile A (top-left) -> ord==1 (DROPPED!)
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(0, 0, 64, 64), colorTileA)
		frameMu.Unlock()
		time.Sleep(45 * time.Millisecond)

		// Paint Tile B (bottom-right) while Tile A remains stationary -> ord==2 (PASSED!)
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(256, 128, 320, 192), colorTileB)
		frameMu.Unlock()

		// Wait for both Tile A (healed after ord==3 drop!) and Tile B to match bit-for-bit!
		healedBoth := false
		deadline := time.Now().Add(2500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if fb := cli.SnapshotRGBA(); fb != nil {
				if fb.RGBAAt(16, 16) == colorTileA && fb.RGBAAt(272, 144) == colorTileB {
					healedBoth = true
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !healedBoth {
			fb := cli.SnapshotRGBA()
			t.Fatalf("C3/C4 FAILED: selective tile healing failed after cf.seq skew + multi-drop: got A=%+v (want %+v), B=%+v (want %+v)",
				fb.RGBAAt(16, 16), colorTileA, fb.RGBAAt(272, 144), colorTileB)
		}
	})

	// C5 & C6: Live Zero-CGO H.264 + Direct NV12 SnapshotYUV Streaming, Lossy UDP PLI IDR Recovery,
	// and Dynamic Hot-Switch Between H.264 NV12 ("balanced") <-> Lossless 4:4:4 Tile Delta ("lossless")!
	t.Run("C5_C6_LiveH264NV12StreamingPLIRecoveryAndLosslessHotSwitch", func(t *testing.T) {
		if !CanEncodeH264() || !CanDecodeH264YUV() {
			t.Skip("platform H.264 encoder/decoder unavailable in this environment")
		}
		const w, h = 640, 360
		var frameMu sync.Mutex
		curImg := image.NewRGBA(image.Rect(0, 0, w, h))
		paintSolidRectRGBA(curImg, image.Rect(0, 0, w, h), color.RGBA{R: 30, G: 60, B: 200, A: 255})

		host := NewHostServer()
		listenAddr, err := host.Start(HostConfig{
			BindAddr:            "127.0.0.1:0",
			DeviceID:            "811-222-335",
			AccessPassword:      "H264YUVPass!",
			AllowInput:          true,
			QualityMode:         "balanced",
			TargetFPS:           60,
			DisableUDP:          false,
			DisableLANDiscovery: true,
			DiscoveryPort:       -1,
			CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
				frameMu.Lock()
				cp := image.NewRGBA(curImg.Bounds())
				copy(cp.Pix, curImg.Pix)
				frameMu.Unlock()
				return cp, nil, w, h, nil
			},
		})
		if err != nil {
			t.Fatalf("host.Start: %v", err)
		}
		defer host.Stop()

		proxy := startUDPMediaChaosProxy(t, listenAddr)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cli, err := DialClient(ctx, ClientConfig{
			Host:        "127.0.0.1",
			Port:        proxy.port(),
			Password:    "H264YUVPass!",
			QualityMode: "balanced",
			MaxFPS:      60,
			Transport:   "udp",
		})
		if err != nil {
			t.Fatalf("DialClient: %v", err)
		}
		defer cli.Close()

		if (cli.NegotiatedProtoCaps() & ProtoCapH264YUV) == 0 {
			t.Fatalf("expected ProtoCapH264YUV negotiated, got %s", FormatProtoCaps(cli.NegotiatedProtoCaps()))
		}

		// Wait for direct NV12 YUVFrame!
		var yuv0 *YUVFrame
		for time.Now().Before(time.Now().Add(3 * time.Second)) {
			if y := cli.SnapshotYUV(); y != nil {
				yuv0 = y
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if yuv0 == nil {
			t.Fatal("C5 FAILED: expected direct NV12 SnapshotYUV() in balanced H.264 mode, got nil")
		}
		if yuv0.Format != YUVFormatNV12 || yuv0.Width != w || yuv0.Height != h || yuv0.Strides[1]%2 != 0 {
			t.Fatalf("unexpected NV12 frame geometry: fmt=%d %dx%d strides=%v", yuv0.Format, yuv0.Width, yuv0.Height, yuv0.Strides)
		}
		t.Logf("Active zero-CGO H.264 pipeline: encoder=%s decoder=%s -> NV12 %dx%d (strides=%v)",
			ActiveH264EncoderBackendName(), ActiveH264DecoderBackendName(), yuv0.Width, yuv0.Height, yuv0.Strides)

		// Drop 8 consecutive H.264 P-frames during full-screen color transition -> verify PLI IDR recovery!
		var dropP atomic.Int32
		dropP.Store(8)
		var dropMap sync.Map
		proxy.setDropPredicate(func(frameID uint32, fragIdx, _ uint16, flags byte) bool {
			if v, ok := dropMap.Load(frameID); ok {
				return v.(bool)
			}
			if (flags&mediaFlagKeyframe) == 0 && fragIdx == 0 && dropP.Load() > 0 {
				if dropP.Add(-1) >= 0 {
					dropMap.Store(frameID, true)
					return true
				}
			}
			return false
		})

		for step := 0; step < 10; step++ {
			frameMu.Lock()
			paintSolidRectRGBA(curImg, image.Rect(0, 0, w, h), color.RGBA{R: byte(200), G: byte(20 + step*15), B: 30, A: 255})
			frameMu.Unlock()
			time.Sleep(18 * time.Millisecond)
		}
		proxy.setDropPredicate(nil)
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(0, 0, w, h), color.RGBA{R: 220, G: 40, B: 30, A: 255})
		frameMu.Unlock()

		recoveredRed := false
		for time.Now().Before(time.Now().Add(2500 * time.Millisecond)) {
			if snap := cli.SnapshotRGBA(); snap != nil {
				px := snap.RGBAAt(w/2, h/2)
				if px.R > 180 && px.B < 80 {
					recoveredRed = true
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !recoveredRed {
			t.Fatal("C5 FAILED: H.264 stream did not recover via on-demand PLI IDR after 8 dropped P-frames")
		}

		// C6: Hot-switch to "lossless" -> must deliver bit-exact 4:4:4 RGBA (`SnapshotYUV() == nil`)!
		exactColor := color.RGBA{R: 41, G: 193, B: 127, A: 255}
		if err := cli.UpdateSessionControls("", "lossless", 60); err != nil {
			t.Fatalf("UpdateSessionControls(lossless): %v", err)
		}
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(0, 0, w, h), exactColor)
		frameMu.Unlock()

		switchedLossless := false
		for time.Now().Before(time.Now().Add(2500 * time.Millisecond)) {
			if cli.SnapshotYUV() == nil {
				if snap := cli.SnapshotRGBA(); snap != nil && snap.RGBAAt(100, 100) == exactColor {
					switchedLossless = true
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !switchedLossless {
			t.Fatal("C6 FAILED: hot-switch from H.264 NV12 to Lossless 4:4:4 Tile Delta failed")
		}

		// Switch back to "balanced" -> must resume direct NV12 SnapshotYUV()!
		if err := cli.UpdateSessionControls("", "balanced", 60); err != nil {
			t.Fatalf("UpdateSessionControls(balanced): %v", err)
		}
		frameMu.Lock()
		paintSolidRectRGBA(curImg, image.Rect(0, 0, w, h), color.RGBA{R: 60, G: 140, B: 230, A: 255})
		frameMu.Unlock()

		resumedYUV := false
		for time.Now().Before(time.Now().Add(2500 * time.Millisecond)) {
			if cli.SnapshotYUV() != nil {
				resumedYUV = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !resumedYUV {
			t.Fatal("C6 FAILED: hot-switch back from Lossless to H.264 NV12 failed")
		}
	})
}

func TestH264NV12VsTileJPEG2560x1600MotionBenchmarkReport(t *testing.T) {
	if !CanEncodeH264() || !CanDecodeH264YUV() {
		t.Skip("platform H.264 encoder/decoder unavailable")
	}
	const (
		w      = 2560
		h      = 1600
		frames = 16
	)

	// Generate realistic complex gradient/textured desktop frames experiencing full-screen motion
	// (e.g. continuous smooth scroll / window pan / video playback where CopyRect alone cannot match).
	srcFrames := make([]*image.RGBA, frames)
	for f := 0; f < frames; f++ {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		shiftX := f * 13
		shiftY := f * 9
		for y := 0; y < h; y++ {
			row := img.Pix[y*img.Stride:]
			yy := y + shiftY
			for x := 0; x < w; x++ {
				xx := x + shiftX
				i := x * 4
				row[i+0] = byte((xx*5 + yy*3) & 0xFF)
				row[i+1] = byte((xx*2 ^ yy*7) & 0xFF)
				row[i+2] = byte((xx*11 + yy) & 0xFF)
				row[i+3] = 255
			}
		}
		srcFrames[f] = img
	}

	// 1. Tile-JPEG / Delta Codec (`balanced`, Q=72)
	tileEnc := NewFrameDeltaEncoder()
	tileDst := image.NewRGBA(image.Rect(0, 0, w, h))
	var tilePrev *image.RGBA
	var tileTotalBytes int
	var tileEncDur, tileDecDur time.Duration
	for f := 0; f < frames; f++ {
		t0 := time.Now()
		pkt, _, _, err := tileEnc.EncodeWithHints(srcFrames[f], nil, w, h, f == 0, "balanced", 72, nil)
		tileEncDur += time.Since(t0)
		if err != nil {
			t.Fatalf("tile encode %d: %v", f, err)
		}
		tileTotalBytes += len(pkt)
		t1 := time.Now()
		next, _, err := ApplyFramePatchWithDirtyRects(tileDst, tilePrev, nil, false, pkt, nil)
		tileDecDur += time.Since(t1)
		if err != nil {
			t.Fatalf("tile decode %d: %v", f, err)
		}
		tilePrev = next
	}

	// 2. Zero-CGO H.264 + Direct NV12 YUV (`balanced`, zero CPU YUV->RGBA conversion!)
	bps := ComputeTargetH264Bitrate(w, h, 60, "balanced")
	hEnc, err := NewH264VideoEncoder(w, h, 60, bps)
	if err != nil {
		t.Fatalf("NewH264VideoEncoder: %v", err)
	}
	defer hEnc.Close()
	hDec, err := NewH264YUVDecoder()
	if err != nil {
		t.Fatalf("NewH264YUVDecoder: %v", err)
	}
	defer hDec.Close()

	var yuvSlot YUVFrame
	var h264TotalBytes, h264PBytes int
	var h264EncDur, h264DecDur time.Duration
	for f := 0; f < frames; f++ {
		t0 := time.Now()
		au, _, eErr := hEnc.EncodeRGBA(srcFrames[f], f == 0, bps)
		h264EncDur += time.Since(t0)
		if eErr != nil {
			t.Fatalf("h264 encode %d: %v", f, eErr)
		}
		h264TotalBytes += len(au)
		if f > 0 {
			h264PBytes += len(au)
		}
		t1 := time.Now()
		outYUV, dErr := hDec.DecodeToNV12(au, &yuvSlot)
		h264DecDur += time.Since(t1)
		if dErr != nil || outYUV == nil {
			t.Fatalf("h264 decode %d: out=%v err=%v", f, outYUV != nil, dErr)
		}
	}

	rgbaUploadMB := float64(w*h*4) / (1024 * 1024)
	nv12UploadMB := float64(len(yuvSlot.Planes[0])+len(yuvSlot.Planes[1])) / (1024 * 1024)
	var _ = binary.BigEndian

	t.Logf("2560x1600 Full-Screen Motion Comparison (N=%d frames, encoder=%s, decoder=%s):",
		frames, hEnc.Name(), hDec.Name())
	t.Logf("  Tile-JPEG (CPU RGBA) : avg_wire=%d KiB/frame | avg_enc=%v | avg_dec=%v | GPU_upload=%.2f MiB/frame",
		(tileTotalBytes/frames)/1024, tileEncDur/frames, tileDecDur/frames, rgbaUploadMB)
	t.Logf("  H.264 -> Direct NV12 : avg_wire=%d KiB/frame (P-frame avg=%d KiB) | avg_enc=%v | avg_dec=%v | GPU_upload=%.2f MiB/frame",
		(h264TotalBytes/frames)/1024, (h264PBytes/(frames-1))/1024, h264EncDur/frames, h264DecDur/frames, nv12UploadMB)
}
