// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file realtime_media_v2_and_jitter_test.go
 * @brief Quantitative allocation/jitter benchmarks and 7-dimension destructive chaos tests
 *        for the MRDP v2 explicit-nonce UDP media datagram plane (`udpPktMEDIA = 0x07`),
 *        per-tile selective healing, and zero-GC triple-buffered delta decoding.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"image"
	"image/color"
	"math"
	"net"
	"sort"
	"sync"
	"testing"
	"time"
)

func percentileDur(vals []time.Duration, pct float64) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(math.Ceil(float64(len(cp))*pct)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func makeSyntheticFrameRGBA(w, h int, seed byte) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		off := y * img.Stride
		for x := 0; x < w; x++ {
			img.Pix[off+0] = byte((x*3 + y*5) ^ int(seed))
			img.Pix[off+1] = byte((x*7 + y*2) & 0xFF)
			img.Pix[off+2] = byte((x + y*11) & 0xFF)
			img.Pix[off+3] = 255
		}
	}
	return img
}

func paintSolidRectRGBA(img *image.RGBA, r image.Rectangle, c color.RGBA) {
	b := img.Bounds()
	inter := r.Intersect(b)
	for y := inter.Min.Y; y < inter.Max.Y; y++ {
		for x := inter.Min.X; x < inter.Max.X; x++ {
			img.SetRGBA(x, y, c)
		}
	}
}

func TestRealtimeMediaV2ZeroAllocAndJitterReport(t *testing.T) {
	const (
		w      = 2560
		h      = 1600
		frames = 30
	)
	enc := NewFrameDeltaEncoder()
	base := makeSyntheticFrameRGBA(w, h, 1)
	keyPkt, _, _, err := enc.EncodeWithHints(base, nil, w, h, true, "lossless", 90, nil)
	if err != nil {
		t.Fatalf("encode keyframe: %v", err)
	}

	// Build 1-tile delta packet simulating steady-state cursor blink or small UI update.
	next := image.NewRGBA(image.Rect(0, 0, w, h))
	copy(next.Pix, base.Pix)
	paintSolidRectRGBA(next, image.Rect(128, 128, 192, 192), color.RGBA{R: 255, G: 64, B: 32, A: 255})
	deltaPkt, _, _, err := enc.EncodeWithHints(next, nil, w, h, false, "lossless", 90, nil)
	if err != nil {
		t.Fatalf("encode delta: %v", err)
	}

	// Legacy path: ApplyFramePatchInto(nil, prev, pkt) (allocates 16.38 MB per frame!)
	prevLegacy, _, err := ApplyFramePatchInto(nil, nil, keyPkt)
	if err != nil {
		t.Fatalf("decode keyframe legacy: %v", err)
	}
	legacyTimes := make([]time.Duration, frames)
	for i := 0; i < frames; i++ {
		t0 := time.Now()
		_, _, dErr := ApplyFramePatchInto(nil, prevLegacy, deltaPkt)
		legacyTimes[i] = time.Since(t0)
		if dErr != nil {
			t.Fatalf("legacy decode failed: %v", dErr)
		}
	}
	legacyAllocs := testing.AllocsPerRun(5, func() {
		_, _, _ = ApplyFramePatchInto(nil, prevLegacy, deltaPkt)
	})

	// MRDP v2 triple-buffer dirty-rect ring path
	var ring [3]*image.RGBA
	var hist [3][]image.Rectangle
	for i := range ring {
		ring[i] = image.NewRGBA(image.Rect(0, 0, w, h))
		if _, _, dErr := ApplyFramePatchWithDirtyRects(ring[i], nil, nil, false, keyPkt, &hist[i]); dErr != nil {
			t.Fatalf("warmup keyframe slot %d: %v", i, dErr)
		}
	}
	v2Times := make([]time.Duration, frames)
	syncRects := make([]image.Rectangle, 0, 16)
	for i := 0; i < frames; i++ {
		slot := i % 3
		prevSlot := (i + 2) % 3
		p1 := (slot + 1) % 3
		p2 := (slot + 2) % 3
		syncRects = syncRects[:0]
		syncRects = append(syncRects, hist[p1]...)
		syncRects = append(syncRects, hist[p2]...)
		t0 := time.Now()
		_, _, dErr := ApplyFramePatchWithDirtyRects(ring[slot], ring[prevSlot], syncRects, true, deltaPkt, &hist[slot])
		v2Times[i] = time.Since(t0)
		if dErr != nil {
			t.Fatalf("v2 decode failed: %v", dErr)
		}
	}
	v2Idx := 0
	v2Allocs := testing.AllocsPerRun(20, func() {
		slot := v2Idx % 3
		prevSlot := (v2Idx + 2) % 3
		syncRects = syncRects[:0]
		syncRects = append(syncRects, hist[(slot+1)%3]...)
		syncRects = append(syncRects, hist[(slot+2)%3]...)
		_, _, _ = ApplyFramePatchWithDirtyRects(ring[slot], ring[prevSlot], syncRects, true, deltaPkt, &hist[slot])
		v2Idx++
	})

	t.Logf("2560x1600 1-tile delta decode comparison (N=%d):", frames)
	t.Logf("  Legacy dst=nil       : P50=%v P95=%v P99=%v Max=%v | allocs/op=%.1f",
		percentileDur(legacyTimes, 0.50), percentileDur(legacyTimes, 0.95),
		percentileDur(legacyTimes, 0.99), percentileDur(legacyTimes, 1.0), legacyAllocs)
	t.Logf("  MRDP v2 3-slot ring  : P50=%v P95=%v P99=%v Max=%v | allocs/op=%.1f",
		percentileDur(v2Times, 0.50), percentileDur(v2Times, 0.95),
		percentileDur(v2Times, 0.99), percentileDur(v2Times, 1.0), v2Allocs)

	if v2Allocs > 2 {
		t.Fatalf("expected near-zero allocs on MRDP v2 triple-buffer delta decode, got %.1f", v2Allocs)
	}
}

func TestMRDPV2MediaPlaneChaosSevenDimensions(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	ec := &EncryptedConn{}
	if err := ec.EnableMediaPlane(key, HasHardwareAESGCM()); err != nil {
		t.Fatalf("EnableMediaPlane: %v", err)
	}

	// Helper to encrypt one raw udpPktMEDIA fragment
	sealFrag := func(connID uint64, frameID uint32, isKey bool, idx, total uint16, plain []byte) []byte {
		var flags byte
		if isKey {
			flags |= mediaFlagKeyframe
		}
		wire := make([]byte, mediaHeaderSize+len(plain)+mediaAEADTagSize)
		wire[0] = mudpMagic0
		wire[1] = mudpMagic1
		wire[2] = udpPktMEDIA
		wire[3] = flags
		binary.BigEndian.PutUint64(wire[4:12], connID)
		binary.BigEndian.PutUint32(wire[12:16], frameID)
		binary.BigEndian.PutUint16(wire[16:18], idx)
		binary.BigEndian.PutUint16(wire[18:20], total)
		binary.BigEndian.PutUint32(wire[20:24], uint32(time.Now().UnixMicro()))
		ec.mediaSend.Seal(wire[mediaHeaderSize:mediaHeaderSize], wire[12:24], plain, wire[:mediaHeaderSize])
		return wire
	}

	t.Run("D1_LostFragmentDoesNotHOLBlockNewerFrame", func(t *testing.T) {
		var asm mediaFrameAssembler
		var got []uint32
		var droppedFlags []bool
		asm.setHandler(func(fid uint32, _ bool, _ []byte, dropped bool) {
			got = append(got, fid)
			droppedFlags = append(droppedFlags, dropped)
		})
		now := time.Now()
		// Frame 1 arrives missing fragment 1 (Wi-Fi drop)
		asm.pushFrag(1, false, 0, 2, []byte("part0"), now)
		// Frame 2 arrives completely in order -> must deliver immediately without waiting on Frame 1!
		asm.pushFrag(2, false, 0, 2, []byte("f2-0"), now.Add(time.Millisecond))
		asm.pushFrag(2, false, 1, 2, []byte("f2-1"), now.Add(2*time.Millisecond))
		if len(got) != 1 || got[0] != 2 || !droppedFlags[0] {
			t.Fatalf("expected frame 2 with droppedBefore=true, got ids=%v dropped=%v", got, droppedFlags)
		}
		// Late arrival of frame 1's missing fragment must NOT deliver stale frame 1 after frame 2 completed.
		asm.pushFrag(1, false, 1, 2, []byte("part1"), now.Add(3*time.Millisecond))
		if len(got) != 1 {
			t.Fatalf("stale frame 1 leaked after frame 2 completed: %v", got)
		}
	})

	t.Run("D2_HeavyOutOfOrderAndInterleavedFrames", func(t *testing.T) {
		var asm mediaFrameAssembler
		delivered := make(map[uint32][]byte)
		asm.setHandler(func(fid uint32, _ bool, payload []byte, _ bool) {
			delivered[fid] = payload
		})
		now := time.Now()
		// Interleave frames 10, 11, 12 in reverse fragment order
		asm.pushFrag(11, false, 2, 3, []byte("C"), now)
		asm.pushFrag(10, false, 1, 2, []byte("2"), now)
		asm.pushFrag(12, false, 0, 2, []byte("X"), now)
		asm.pushFrag(11, false, 0, 3, []byte("A"), now)
		asm.pushFrag(10, false, 0, 2, []byte("1"), now)
		asm.pushFrag(12, false, 1, 2, []byte("Y"), now)
		asm.pushFrag(11, false, 1, 3, []byte("B"), now)

		if string(delivered[10]) != "12" {
			t.Fatalf("frame 10 payload mismatch: %q", delivered[10])
		}
		if string(delivered[12]) != "XY" {
			t.Fatalf("frame 12 payload mismatch: %q", delivered[12])
		}
		// Frame 11 was older than completed frame 12, so zero-HOL eviction drops it cleanly.
		if _, ok := delivered[11]; ok {
			t.Fatalf("expected older incomplete frame 11 to be evicted once frame 12 completed")
		}
	})

	t.Run("D3_ReplayAttackRejection", func(t *testing.T) {
		var asm mediaFrameAssembler
		count := 0
		asm.setHandler(func(_ uint32, _ bool, _ []byte, _ bool) { count++ })
		now := time.Now()
		asm.pushFrag(100, false, 0, 1, []byte("ok"), now)
		asm.pushFrag(100, false, 0, 1, []byte("replay"), now) // exact replay
		asm.pushFrag(20, false, 0, 1, []byte("old"), now)     // older than 64-frame window
		if count != 1 {
			t.Fatalf("expected exactly 1 delivery, got %d", count)
		}
		if st := asm.snapshotStats(); st.ReplayDropped != 2 {
			t.Fatalf("expected 2 replay drops, got %d", st.ReplayDropped)
		}
	})

	t.Run("D4_ExplicitNonceAndAADTamperRejection", func(t *testing.T) {
		pkt := sealFrag(42, 7, true, 0, 1, []byte("secret-pixel-payload"))
		for _, flipIdx := range []int{3, 12, 16, 18, 20, mediaHeaderSize, len(pkt) - 1} {
			bad := append([]byte(nil), pkt...)
			bad[flipIdx] ^= 0x01
			var scratch [256]byte
			if _, _, _, _, _, err := ec.OpenMediaDatagram(bad, scratch[:0]); err == nil {
				t.Fatalf("tampered byte at index %d unexpectedly passed AEAD verification", flipIdx)
			}
		}
	})

	t.Run("D5_ConflictingFragTotalRejected", func(t *testing.T) {
		var asm mediaFrameAssembler
		called := false
		asm.setHandler(func(_ uint32, _ bool, _ []byte, _ bool) { called = true })
		now := time.Now()
		asm.pushFrag(5, false, 0, 3, []byte("a"), now)
		asm.pushFrag(5, false, 1, 2, []byte("b"), now) // conflicting fragTotal!
		if called {
			t.Fatalf("corrupt conflicting fragTotal must not complete a frame")
		}
		if asm.snapshotStats().FramesDropped == 0 {
			t.Fatalf("expected slot drop on conflicting fragTotal")
		}
	})

	t.Run("D6_SelectiveTileHealingAvoidsFullKeyframe", func(t *testing.T) {
		enc := NewFrameDeltaEncoder()
		const w, h = 512, 512
		f0 := makeSyntheticFrameRGBA(w, h, 3)
		if _, _, _, err := enc.EncodeWithHints(f0, nil, w, h, true, "lossless", 90, nil); err != nil {
			t.Fatal(err)
		}
		seqAfterKey := enc.frameSeq
		f1 := image.NewRGBA(image.Rect(0, 0, w, h))
		copy(f1.Pix, f0.Pix)
		paintSolidRectRGBA(f1, image.Rect(0, 0, 64, 64), color.RGBA{R: 255, A: 255})
		if _, dirty1, _, err := enc.EncodeWithHints(f1, nil, w, h, false, "lossless", 90, nil); err != nil || dirty1 == 0 {
			t.Fatalf("encode f1: dirty=%d err=%v", dirty1, err)
		}
		// Only the 1 modified tile (out of 64 tiles in 512x512) should be invalidated!
		healed := enc.MarkTilesUnackedAfter(seqAfterKey)
		if healed != 1 {
			t.Fatalf("expected exactly 1 tile selectively healed, got %d", healed)
		}
		// Next encode with identical pixels must re-send only that 1 tile (not all 64).
		_, dirty2, _, err := enc.EncodeWithHints(f1, nil, w, h, false, "lossless", 90, nil)
		if err != nil || dirty2 != 1 {
			t.Fatalf("expected dirty2=1 selective heal frame, got dirty=%d err=%v", dirty2, err)
		}
	})

	t.Run("D7_TripleBufferDirtyRectParity30Frames", func(t *testing.T) {
		const w, h = 384, 256
		enc := NewFrameDeltaEncoder()
		ref := makeSyntheticFrameRGBA(w, h, 9)
		keyPkt, _, _, err := enc.EncodeWithHints(ref, nil, w, h, true, "lossless", 90, nil)
		if err != nil {
			t.Fatal(err)
		}
		prevRef, _, err := ApplyFramePatchInto(nil, nil, keyPkt)
		if err != nil {
			t.Fatal(err)
		}

		var ring [3]*image.RGBA
		var hist [3][]image.Rectangle
		for i := range ring {
			ring[i] = image.NewRGBA(image.Rect(0, 0, w, h))
			if _, _, dErr := ApplyFramePatchWithDirtyRects(ring[i], nil, nil, false, keyPkt, &hist[i]); dErr != nil {
				t.Fatal(dErr)
			}
		}

		cur := image.NewRGBA(image.Rect(0, 0, w, h))
		copy(cur.Pix, ref.Pix)
		for f := 0; f < 30; f++ {
			x0 := (f * 37) % (w - 64)
			y0 := (f * 29) % (h - 64)
			paintSolidRectRGBA(cur, image.Rect(x0, y0, x0+64, y0+64), color.RGBA{
				R: byte((f * 17) & 0xFF), G: byte((f * 41) & 0xFF), B: byte((f * 73) & 0xFF), A: 255,
			})
			pkt, _, _, eErr := enc.EncodeWithHints(cur, nil, w, h, false, "lossless", 90, nil)
			if eErr != nil {
				t.Fatal(eErr)
			}
			prevRef, _, err = ApplyFramePatchInto(nil, prevRef, pkt)
			if err != nil {
				t.Fatal(err)
			}
			slot := f % 3
			prevSlot := (f + 2) % 3
			p1, p2 := (slot+1)%3, (slot+2)%3
			syncRects := make([]image.Rectangle, 0, len(hist[p1])+len(hist[p2]))
			syncRects = append(syncRects, hist[p1]...)
			syncRects = append(syncRects, hist[p2]...)
			if _, _, err = ApplyFramePatchWithDirtyRects(ring[slot], ring[prevSlot], syncRects, true, pkt, &hist[slot]); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ring[slot].Pix, prevRef.Pix) {
				t.Fatalf("frame %d triple-buffer ring pixel mismatch vs reference decode", f)
			}
		}
	})
}

func TestMRDPV2MediaPlaneLiveLoopbackUDP(t *testing.T) {
	ln, err := ListenUDPStreams("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDPStreams: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	var srvEnc *EncryptedConn
	var srvErr error
	go func() {
		defer wg.Done()
		raw, aErr := ln.Accept()
		if aErr != nil {
			srvErr = aErr
			return
		}
		srvEnc, _, srvErr = PerformServerHandshake(raw, ServerBanner{
			DeviceID: "host-v2", Hostname: "host", OS: "linux", Arch: "amd64",
			ProtoCaps: ProtoCapsCurrent,
		}, "pass123", true, 1280, 720)
	}()

	cliRaw, err := DialUDPStream(context.Background(), ln.Addr().String(), TransportLANDirectUDP)
	if err != nil {
		t.Fatalf("DialUDPStream: %v", err)
	}
	defer cliRaw.Close()

	cliEnc, outcome, err := PerformClientHandshake(cliRaw, ClientBanner{
		ClientName: "cli-v2", QualityMode: "balanced", MaxFPS: 60,
		ProtoCaps: ProtoCapsCurrent,
	}, "pass123")
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer cliEnc.Close()
	wg.Wait()
	if srvErr != nil {
		t.Fatalf("server handshake: %v", srvErr)
	}
	defer srvEnc.Close()

	if (outcome.NegotiatedCap & ProtoCapMediaDatagramV2) == 0 {
		t.Fatalf("expected ProtoCapMediaDatagramV2 negotiated, got %s", FormatProtoCaps(outcome.NegotiatedCap))
	}
	if !srvEnc.MediaPlaneActive() || !cliEnc.MediaPlaneActive() {
		t.Fatalf("expected both peers to have active MRDP v2 UDP media plane")
	}

	gotCh := make(chan []byte, 4)
	cliEnc.SetMediaDatagramCallback(func(_ uint32, _ bool, payload []byte, _ bool) {
		gotCh <- payload
	})

	// Multi-fragment payload (4 KB > 1180B max frag)
	sentPayload := bytes.Repeat([]byte("MRDPv2-MEDIA-"), 320)
	if _, err := srvEnc.SendMediaFrameDatagrams(true, sentPayload); err != nil {
		t.Fatalf("SendMediaFrameDatagrams: %v", err)
	}

	select {
	case got := <-gotCh:
		if !bytes.Equal(got, sentPayload) {
			t.Fatalf("media loopback payload mismatch: got %d bytes want %d", len(got), len(sentPayload))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for MRDP v2 UDP media frame")
	}
	var _ net.Conn = cliRaw
}
