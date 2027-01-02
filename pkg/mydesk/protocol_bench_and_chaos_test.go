// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file protocol_bench_and_chaos_test.go
 * @brief Quantitative protocol throughput benchmarks (Legacy v1 vs. Upgraded AES-256-GCM + Zstd + Zero-Base64
 *        4x256KiB Pipeline across Loopback and Simulated WAN RTT) and 7-dimension extreme destructive &
 *        out-of-order chaos verification across `MRDP v1`, `MRLY v2`, and `MUDP v1` (`UDPStreamConn`).
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	mathrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

// ============================================================================
// Part 1: Quantitative Throughput Benchmarks (`go test -bench=... -benchmem`)
// ============================================================================

func setupEncryptedPipePair(b *testing.B, caps uint32) (*EncryptedConn, *EncryptedConn) {
	b.Helper()
	sRaw, cRaw := net.Pipe()
	b.Cleanup(func() {
		_ = sRaw.Close()
		_ = cRaw.Close()
	})
	var srvEnc *EncryptedConn
	errCh := make(chan error, 1)
	go func() {
		ec, _, err := PerformServerHandshake(
			sRaw,
			ServerBanner{DeviceID: "800-100-200", Hostname: "bench-srv", OS: "linux", Arch: "amd64", ProtoCaps: caps},
			"BenchPass2027",
			true,
			1920,
			1080,
		)
		srvEnc = ec
		errCh <- err
	}()
	cliEnc, _, err := PerformClientHandshake(
		cRaw,
		ClientBanner{ClientName: "bench-cli", QualityMode: "lossless", MaxFPS: 60, ProtoCaps: caps},
		"BenchPass2027",
	)
	if err != nil {
		b.Fatalf("PerformClientHandshake: %v", err)
	}
	if sErr := <-errCh; sErr != nil {
		b.Fatalf("PerformServerHandshake: %v", sErr)
	}
	return cliEnc, srvEnc
}

func BenchmarkMRDPRecordCipher_LegacyChaCha20_64K(b *testing.B) {
	cli, srv := setupEncryptedPipePair(b, 0)
	payload := make([]byte, 64*1024)
	_, _ = io.ReadFull(rand.Reader, payload)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < b.N; i++ {
			if _, _, err := srv.ReadMessage(); err != nil {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.WriteMessage(MsgVFSResp, payload); err != nil {
			b.Fatalf("WriteMessage: %v", err)
		}
	}
	<-done
}

func BenchmarkMRDPRecordCipher_HardwareAES256GCM_64K(b *testing.B) {
	// Measure raw AEAD cipher + zero-alloc framing speed without Zstd compression.
	caps := uint32(0)
	if HasHardwareAESGCM() {
		caps |= ProtoCapAES256GCM
	}
	cli, srv := setupEncryptedPipePair(b, caps)
	payload := make([]byte, 64*1024)
	_, _ = io.ReadFull(rand.Reader, payload)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < b.N; i++ {
			if _, _, err := srv.ReadMessage(); err != nil {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.WriteMessage(MsgVFSResp, payload); err != nil {
			b.Fatalf("WriteMessage: %v", err)
		}
	}
	<-done
}

func BenchmarkMRDPRecordZstdAES256GCM_Structured64K(b *testing.B) {
	cli, srv := setupEncryptedPipePair(b, EffectiveProtoCaps())
	line := []byte(`{"ts":1767330000,"level":"INFO","module":"mydesk","msg":"remote terminal & VFS frame telemetry ok"}` + "\n")
	payload := bytes.Repeat(line, (64*1024)/len(line))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < b.N; i++ {
			if _, _, err := srv.ReadMessage(); err != nil {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cli.WriteMessage(MsgVFSResp, payload); err != nil {
			b.Fatalf("WriteMessage: %v", err)
		}
	}
	<-done
}

func BenchmarkMRLYV2RelaySecureConn_Structured64K(b *testing.B) {
	sRaw, cRaw := net.Pipe()
	b.Cleanup(func() {
		_ = sRaw.Close()
		_ = cRaw.Close()
	})
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, key1)
	_, _ = io.ReadFull(rand.Reader, key2)

	caps := localRelaySecCaps()
	cliSec, err := newRelaySecureConn(cRaw, key1, key2, caps)
	if err != nil {
		b.Fatalf("newRelaySecureConn cli: %v", err)
	}
	srvSec, err := newRelaySecureConn(sRaw, key2, key1, caps)
	if err != nil {
		b.Fatalf("newRelaySecureConn srv: %v", err)
	}

	line := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Tunnel: myterm-mrly-v2\r\n\r\n")
	payload := bytes.Repeat(line, (64*1024)/len(line))
	rxBuf := make([]byte, len(payload))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < b.N; i++ {
			if _, err := io.ReadFull(srvSec, rxBuf); err != nil {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cliSec.Write(payload); err != nil {
			b.Fatalf("RelaySecureConn.Write: %v", err)
		}
	}
	<-done
}

func BenchmarkDeltaCodec1080p_IdleZeroChange(b *testing.B) {
	enc := NewFrameDeltaEncoder()
	frame := drawTestPatternFrame(1920, 1080, 120, 120, color.RGBA{R: 70, G: 140, B: 220, A: 255})
	_, _, _, _ = enc.Encode(frame, nil, 1920, 1080, true, "lossless", 80)

	b.SetBytes(1920 * 1080 * 4)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt, dirty, _, err := enc.Encode(frame, nil, 1920, 1080, false, "lossless", 80)
		if err != nil || dirty != 0 || len(pkt) != 0 {
			b.Fatalf("expected 0 dirty tiles, got dirty=%d err=%v", dirty, err)
		}
	}
}

func BenchmarkDeltaCodec1080p_DirtyWindowDelta(b *testing.B) {
	enc := NewFrameDeltaEncoder()
	f1 := drawTestPatternFrame(1920, 1080, 120, 120, color.RGBA{R: 70, G: 140, B: 220, A: 255})
	f2 := drawTestPatternFrame(1920, 1080, 180, 160, color.RGBA{R: 90, G: 210, B: 130, A: 255})
	_, _, _, _ = enc.Encode(f1, nil, 1920, 1080, true, "lossless", 80)

	b.SetBytes(1920 * 1080 * 4)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src := f2
		if (i & 1) == 1 {
			src = f1
		}
		pkt, dirty, _, err := enc.Encode(src, nil, 1920, 1080, false, "lossless", 80)
		if err != nil || dirty == 0 || len(pkt) == 0 {
			b.Fatalf("delta encode failed: dirty=%d err=%v", dirty, err)
		}
	}
}

// wanLatencyProxy simulates a real bandwidth-unconstrained WAN link with `oneWayDelay` latency in each direction
// while preserving exact stream ordering and counting every raw wire byte transmitted.
type wanLatencyProxy struct {
	ln          net.Listener
	target      string
	oneWayDelay time.Duration
	wireBytes   atomic.Uint64
}

func startWANLatencyProxy(t *testing.T, targetAddr string, oneWayDelay time.Duration) *wanLatencyProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("wanLatencyProxy listen: %v", err)
	}
	p := &wanLatencyProxy{
		ln:          ln,
		target:      targetAddr,
		oneWayDelay: oneWayDelay,
	}
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *wanLatencyProxy) Addr() string { return p.ln.Addr().String() }

func (p *wanLatencyProxy) acceptLoop() {
	for {
		cli, err := p.ln.Accept()
		if err != nil {
			return
		}
		srv, dErr := net.DialTimeout("tcp", p.target, 5*time.Second)
		if dErr != nil {
			_ = cli.Close()
			continue
		}
		if tc, ok := cli.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		if tc, ok := srv.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go p.bridgeWithDelay(cli, srv)
	}
}

type delayedChunk struct {
	deliverAt time.Time
	data      []byte
	eof       bool
}

func (p *wanLatencyProxy) bridgeWithDelay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipeDelayed := func(dst, src net.Conn) {
		defer wg.Done()
		q := make(chan delayedChunk, 256)
		go func() {
			buf := make([]byte, 64*1024)
			for {
				n, err := src.Read(buf)
				if n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					p.wireBytes.Add(uint64(n))
					q <- delayedChunk{deliverAt: time.Now().Add(p.oneWayDelay), data: cp}
				}
				if err != nil {
					q <- delayedChunk{deliverAt: time.Now().Add(p.oneWayDelay), eof: true}
					return
				}
			}
		}()
		for item := range q {
			if wait := time.Until(item.deliverAt); wait > 0 {
				time.Sleep(wait)
			}
			if item.eof {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				} else {
					_ = dst.Close()
				}
				return
			}
			if err := writeFull(dst, item.data); err != nil {
				_ = src.Close()
				return
			}
		}
	}
	go pipeDelayed(b, a)
	go pipeDelayed(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// TestProtocolPerformanceBeforeVsAfterReport measures end-to-end WAN (`16ms` RTT) & Loopback VFS file transfer
// throughput and total wire byte consumption comparing Legacy `ProtoCaps=0` (ChaCha20 + Base64 JSON + Stop-and-Wait)
// vs Upgraded `EffectiveProtoCaps()` (Hardware AES-256-GCM + Adaptive SIMD Zstd + Zero-Base64 + 4x256KiB Pipeline).
func TestProtocolPerformanceBeforeVsAfterReport(t *testing.T) {
	const oneWayWAN = 8 * time.Millisecond // 16ms simulated WAN RTT
	structChunk := []byte(`{"event":"audit_trace","component":"mydesk-vfs","status":200,"detail":"structured engineering payload line"}` + "\n")
	structured2MB := bytes.Repeat(structChunk, (2*1024*1024)/len(structChunk))
	random2MB := make([]byte, 2*1024*1024)
	_, _ = io.ReadFull(rand.Reader, random2MB)

	runMode := func(legacyV1 bool, payload []byte) (writeMBps, readMBps float64, wireKiB float64) {
		shareDir := t.TempDir()
		testFrame := drawTestPatternFrame(160, 120, 8, 8, color.RGBA{R: 40, G: 90, B: 180, A: 255})
		host := NewHostServer()
		hostAddr, err := host.Start(HostConfig{
			BindAddr:            "127.0.0.1:0",
			DeviceID:            "777-888-999",
			AccessPassword:      "PerfTestPass77",
			AllowInput:          true,
			AllowFiles:          true,
			SharedRootDir:       shareDir,
			DisableUDP:          true,
			DisableLANDiscovery: true,
			TargetFPS:           10,
			CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
				cp := image.NewRGBA(testFrame.Bounds())
				copy(cp.Pix, testFrame.Pix)
				return cp, nil, 160, 120, nil
			},
			CustomInput: NewMemoryInputRecorder(),
		})
		if err != nil {
			t.Fatalf("HostServer.Start: %v", err)
		}
		defer host.Stop()

		wan := startWANLatencyProxy(t, hostAddr, oneWayWAN)
		hHost, hPortStr, _ := net.SplitHostPort(wan.Addr())
		hPort, _ := strconv.Atoi(hPortStr)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		cs, err := DialClient(ctx, ClientConfig{
			Host:                 hHost,
			Port:                 hPort,
			Password:             "PerfTestPass77",
			Transport:            "tcp",
			DisableLANDiscovery:  true,
			forceLegacyProtoCaps: legacyV1,
		})
		if err != nil {
			t.Fatalf("DialClient: %v", err)
		}
		defer cs.Close()

		// Wait briefly for initial ServerInfo/DisplayList frames to settle before resetting wire counter.
		time.Sleep(40 * time.Millisecond)
		wan.wireBytes.Store(0)

		// 1. Upload via io.Copy (32 KiB standard Go io.Copy buffer size)
		t0 := time.Now()
		if legacyV1 {
			// Reproduce exact legacy mydeskVFSWriter behavior (each 32 KiB io.Copy Write triggers 1 synchronous Base64 RPC).
			off := int64(0)
			first := true
			for pos := 0; pos < len(payload); pos += 32 * 1024 {
				chunk := payload[pos:min(len(payload), pos+32*1024)]
				_, cErr := cs.callVFS(ctx, vfsRPCRequest{
					Op:       "write",
					Path:     "/bench.dat",
					Offset:   off,
					Mode:     0o600,
					Truncate: first,
					RawData:  chunk,
				})
				if cErr != nil {
					t.Fatalf("legacy write: %v", cErr)
				}
				first = false
				off += int64(len(chunk))
			}
		} else {
			wr, err := cs.OpenWriter(ctx, "/bench.dat", protocol.WriteOptions{Perm: 0o600, Overwrite: true})
			if err != nil {
				t.Fatalf("OpenWriter: %v", err)
			}
			if _, err := io.Copy(wr, bytes.NewReader(payload)); err != nil {
				t.Fatalf("io.Copy write: %v", err)
			}
			if err := wr.Close(); err != nil {
				t.Fatalf("wr.Close: %v", err)
			}
		}
		writeElapsed := time.Since(t0)

		// 2. Download via OpenReader + io.ReadAll
		t1 := time.Now()
		rd, err := cs.OpenReader(ctx, "/bench.dat", 0)
		if err != nil {
			t.Fatalf("OpenReader: %v", err)
		}
		got, err := io.ReadAll(rd)
		_ = rd.Close()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("ReadAll mismatch: err=%v len=%d", err, len(got))
		}
		readElapsed := time.Since(t1)

		mb := float64(len(payload)) / (1024.0 * 1024.0)
		writeMBps = mb / writeElapsed.Seconds()
		readMBps = mb / readElapsed.Seconds()
		wireKiB = float64(wan.wireBytes.Load()) / 1024.0
		return writeMBps, readMBps, wireKiB
	}

	legStructW, legStructR, legStructWire := runMode(true, structured2MB)
	upgStructW, upgStructR, upgStructWire := runMode(false, structured2MB)

	legRandW, legRandR, legRandWire := runMode(true, random2MB)
	upgRandW, upgRandR, upgRandWire := runMode(false, random2MB)

	t.Logf("=== WAN (16ms RTT) 2 MiB Structured Payload (Upload + Download = 4 MiB Raw) ===")
	t.Logf("  Legacy V1 (Base64 + Stop&Wait, No Zstd) : Upload=%6.2f MB/s | Download=%6.2f MB/s | Total Wire=%7.1f KiB",
		legStructW, legStructR, legStructWire)
	t.Logf("  Upgraded  (AES-GCM + Zstd + Bin + 4xPipe): Upload=%6.2f MB/s | Download=%6.2f MB/s | Total Wire=%7.1f KiB (Speedup: %.1fx W / %.1fx R, Wire -%.1f%%)",
		upgStructW, upgStructR, upgStructWire,
		upgStructW/legStructW, upgStructR/legStructR, (1.0-upgStructWire/legStructWire)*100.0)

	t.Logf("=== WAN (16ms RTT) 2 MiB Incompressible Random Binary (Upload + Download = 4 MiB Raw) ===")
	t.Logf("  Legacy V1 (Base64 + Stop&Wait)           : Upload=%6.2f MB/s | Download=%6.2f MB/s | Total Wire=%7.1f KiB",
		legRandW, legRandR, legRandWire)
	t.Logf("  Upgraded  (AES-GCM + Zero-Base64 + 4xPipe): Upload=%6.2f MB/s | Download=%6.2f MB/s | Total Wire=%7.1f KiB (Speedup: %.1fx W / %.1fx R, Wire -%.1f%%)",
		upgRandW, upgRandR, upgRandWire,
		upgRandW/legRandW, upgRandR/legRandR, (1.0-upgRandWire/legRandWire)*100.0)

	if upgStructW <= legStructW*3.0 || upgStructR <= legStructR*2.0 {
		t.Fatalf("expected major WAN throughput speedup on structured transfer, got legacy=(%.2f, %.2f) upgraded=(%.2f, %.2f)",
			legStructW, legStructR, upgStructW, upgStructR)
	}
	if upgStructWire >= legStructWire*0.20 {
		t.Fatalf("expected >80%% WAN wire reduction on structured transfer, got legacy=%.1f KiB upgraded=%.1f KiB",
			legStructWire, upgStructWire)
	}
	if upgRandWire >= legRandWire*0.80 {
		t.Fatalf("expected ~25%% WAN wire reduction from eliminating Base64 on random binary, got legacy=%.1f KiB upgraded=%.1f KiB",
			legRandWire, upgRandWire)
	}
}

// ============================================================================
// Part 2: 7-Dimension Destructive & Out-of-Order Chaos Verification Suite
// ============================================================================

// chaosPacketConn wraps a `net.PacketConn` to inject aggressive UDP packet reordering (out-of-order delay queue),
// random packet drops, duplicate packet replays, and corrupted garbage UDP datagrams on an active MUDP stream.
type chaosPacketConn struct {
	net.PacketConn
	rngMu      sync.Mutex
	rng        *mathrand.Rand
	dropPct    int
	dupPct     int
	reorderPct int
	garbagePct int
	dropped    atomic.Uint64
	reordered  atomic.Uint64
	duplicated atomic.Uint64
	garbaged   atomic.Uint64
	closed     atomic.Bool
}

func newChaosPacketConn(inner net.PacketConn, seed int64, dropPct, dupPct, reorderPct, garbagePct int) *chaosPacketConn {
	return &chaosPacketConn{
		PacketConn: inner,
		rng:        mathrand.New(mathrand.NewSource(seed)),
		dropPct:    dropPct,
		dupPct:     dupPct,
		reorderPct: reorderPct,
		garbagePct: garbagePct,
	}
}

func (c *chaosPacketConn) roll(maxVal int) int {
	c.rngMu.Lock()
	v := c.rng.Intn(maxVal)
	c.rngMu.Unlock()
	return v
}

func (c *chaosPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	// Preserve initial 3-way MUDP SYN/SYNACK setup (`pktType <= 0x02`) so connection opens deterministically,
	// then unleash full chaos across all `DATA` (`0x03`), `ACK` (`0x04`), and `PING` (`0x05`) packets!
	isDataOrAck := len(p) >= udpHeaderSize && p[0] == mudpMagic0 && p[1] == mudpMagic1 && p[2] >= udpPktDATA

	if isDataOrAck && c.garbagePct > 0 && c.roll(100) < c.garbagePct {
		c.garbaged.Add(1)
		switch c.roll(4) {
		case 0:
			// Truncated MUDP header (< 28 bytes)
			_, _ = c.PacketConn.WriteTo([]byte{'M', 'U', udpPktDATA, 0, 1, 2, 3}, addr)
		case 1:
			// Foreign non-MUDP UDP noise datagram on shared port
			_, _ = c.PacketConn.WriteTo([]byte("STRAY-FOREIGN-UDP-NOISE-DATAGRAM-0123456789"), addr)
		case 2:
			// Valid MUDP magic with spoofed unknown connID
			spoof := make([]byte, udpHeaderSize+32)
			copy(spoof, p[:min(len(p), len(spoof))])
			spoof[4] ^= 0xFF
			_, _ = c.PacketConn.WriteTo(spoof, addr)
		default:
			// Valid MUDP magic & connID with unknown packet type (0xFE)
			badType := make([]byte, udpHeaderSize+16)
			copy(badType, p[:min(len(p), len(badType))])
			badType[2] = 0xFE
			_, _ = c.PacketConn.WriteTo(badType, addr)
		}
	}

	if isDataOrAck && c.dropPct > 0 && c.roll(100) < c.dropPct {
		c.dropped.Add(1)
		return len(p), nil
	}

	if isDataOrAck && c.reorderPct > 0 && c.roll(100) < c.reorderPct {
		c.reordered.Add(1)
		cp := append([]byte(nil), p...)
		delayMs := 2 + c.roll(14)
		go func() {
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			if !c.closed.Load() {
				_, _ = c.PacketConn.WriteTo(cp, addr)
			}
		}()
		return len(p), nil
	}

	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil && isDataOrAck && c.dupPct > 0 && c.roll(100) < c.dupPct {
		c.duplicated.Add(1)
		cp := append([]byte(nil), p...)
		go func() {
			time.Sleep(time.Duration(1+c.roll(5)) * time.Millisecond)
			if !c.closed.Load() {
				_, _ = c.PacketConn.WriteTo(cp, addr)
			}
		}()
	}
	return n, err
}

func (c *chaosPacketConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}

// TestDestructiveAndOutOfOrderProtocolChaos executes all 7 adversarial chaos dimensions across MRDP v1, MRLY v2, and MUDP v1.
func TestDestructiveAndOutOfOrderProtocolChaos(t *testing.T) {
	t.Run("Dim1_Inaction_HalfOpen_Empty_ZeroByteFiles", testChaosDim1InactionAndZeroByte)
	t.Run("Dim2_Corrupt_BitFlip_OOMHeader_BinaryEnvelope_Traversal", testChaosDim2CorruptionAndTraversal)
	t.Run("Dim3_Replay_DoubleClose_KeyPinConflict", testChaosDim3ReplayAndRepetition)
	t.Run("Dim4a_RecordLayerOutOfOrderSwapRejection", testChaosDim4aRecordOutOfOrderSwap)
	t.Run("Dim4b_MultiplexedVFSAndClipboardReversedOutOfOrderReassembly", testChaosDim4bMultiplexedOutOfOrderReassembly)
	t.Run("Dim4c_MUDPExtremePacketReorderingLossDuplicationAndGarbage", testChaosDim4cMUDPExtremePacketChaos)
	t.Run("Dim4d_MUDPInStreamBitFlipDeterministicAEADAbortAndRecovery", testChaosDim4dMUDPInStreamBitFlipAbort)
	t.Run("Dim5_ConcurrentMultiClientHostileAndValidStorm", testChaosDim5ConcurrentChaosStorm)
	t.Run("Dim6_MidFlightAbruptKillFastUnblockAndCleanRecovery", testChaosDim6MidFlightKillAndRecovery)
	t.Run("Dim7_DynamicPermissionRevokeAndCredentialRotationMidSession", testChaosDim7RuntimeEnvironmentMutation)
}

func startHeadlessTestHostAndRelay(t *testing.T, shareDir string, multiViewer bool) (*RelayServer, string, *HostServer, string) {
	t.Helper()
	relay := NewRelayServer()
	relayAddr, err := relay.Start("127.0.0.1:0", "chaos-relay-token")
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	t.Cleanup(func() { relay.Stop() })

	frame := drawTestPatternFrame(256, 192, 16, 16, color.RGBA{R: 50, G: 170, B: 240, A: 255})
	host := NewHostServer()
	hostAddr, err := host.Start(HostConfig{
		BindAddr:             "127.0.0.1:0",
		DeviceID:             "512-624-738",
		AccessPassword:       "ChaosHostSecret99",
		AllowInput:           true,
		AllowFiles:           true,
		AllowMultipleViewers: multiViewer,
		SharedRootDir:        shareDir,
		DisableLANDiscovery:  true,
		QualityMode:          "lossless",
		TargetFPS:            25,
		RelayAddr:            relayAddr,
		RelayToken:           "chaos-relay-token",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			cp := image.NewRGBA(frame.Bounds())
			copy(cp.Pix, frame.Pix)
			return cp, nil, 256, 192, nil
		},
		CustomInput: NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	t.Cleanup(func() { host.Stop() })

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().RelayConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !host.Snapshot().RelayConnected {
		t.Fatalf("host failed to register on relay: %s", host.Snapshot().RelayError)
	}
	return relay, relayAddr, host, hostAddr
}

// Dim 1: Half-open silent connections, truncated preambles, and 0-byte VFS file creation.
func testChaosDim1InactionAndZeroByte(t *testing.T) {
	shareDir := t.TempDir()
	_, relayAddr, _, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, true)

	// Open 6 half-open / partial-byte sockets against both RelayServer and HostServer and abandon/close them.
	for i := 0; i < 6; i++ {
		rc, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial relay: %v", err)
		}
		if i%2 == 1 {
			_, _ = rc.Write([]byte("MRL")) // truncated magic
		}
		_ = rc.Close()

		hc, err := net.DialTimeout("tcp", hostAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial host: %v", err)
		}
		if i%2 == 1 {
			// Read ServerHello then close without sending ClientAuth
			var buf [64]byte
			_, _ = hc.Read(buf[:])
		}
		_ = hc.Close()
	}

	// Verify HostServer immediately serves a normal client and handles 0-byte empty VFS files cleanly.
	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cs, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient after half-open probes failed: %v", err)
	}
	defer cs.Close()

	wr, err := cs.OpenWriter(ctx, "/empty_zero.txt", protocol.WriteOptions{Perm: 0o644, Overwrite: true})
	if err != nil {
		t.Fatalf("OpenWriter empty: %v", err)
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("Close 0-byte writer: %v", err)
	}
	rd, err := cs.OpenReader(ctx, "/empty_zero.txt", 0)
	if err != nil {
		t.Fatalf("OpenReader 0-byte: %v", err)
	}
	b, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil || len(b) != 0 {
		t.Fatalf("expected 0-byte file read, got len=%d err=%v", len(b), err)
	}
}

// Dim 2: Bit-flips, forged MITM relay proof, 4 GiB OOM header attack, malformed binary VFS envelopes, and path traversal.
func testChaosDim2CorruptionAndTraversal(t *testing.T) {
	// 2a. Binary envelope malformed headers
	var dummy vfsRPCRequest
	badEnvelopes := [][]byte{
		{0x00, 0, 0, 0, 0},                // metaLen == 0
		{0x00, 0x7F, 0xFF, 0xFF, 0xFF, 1}, // metaLen == 2 GiB (> 1 MiB cap)
		{0x00, 0, 0, 0, 50, '{', '}'},     // 5 + metaLen > len(payload)
		{0x00, 0, 0, 0, 3, '{', 'x', '!'}, // invalid JSON inside metadata slice
	}
	for idx, raw := range badEnvelopes {
		if _, _, err := decodeBinaryOrJSONEnvelope(raw, &dummy); err == nil {
			t.Fatalf("case %d: expected decodeBinaryOrJSONEnvelope to reject malformed binary envelope", idx)
		}
	}

	// 2b. Zstd record varint length mismatch (varint claims 512 bytes, actual Zstd decompresses to 128 bytes)
	comp, ok := compressPayloadZstdInto(bytes.Repeat([]byte("Z"), 128), new([]byte))
	if !ok {
		t.Fatal("expected 128B repeated payload to compress")
	}
	_, origHdrN := binary.Uvarint(comp)
	var liedHdr [binary.MaxVarintLen64]byte
	liedN := binary.PutUvarint(liedHdr[:], 512)
	tamperedZstd := append(append([]byte(nil), liedHdr[:liedN]...), comp[origHdrN:]...)
	if _, err := decompressPayloadZstd(tamperedZstd, maxEncryptedPayload); err == nil {
		t.Fatal("expected decompressPayloadZstd to reject varint length mismatch")
	}

	// 2c. 4 GiB (`0xFFFFFFFF`) AEAD record length OOM attack -> must reject with MRDP-507 without allocating 4 GiB!
	sRaw, cRaw := net.Pipe()
	defer sRaw.Close()
	defer cRaw.Close()
	srvCh := make(chan *EncryptedConn, 1)
	go func() {
		ec, _, _ := PerformServerHandshake(sRaw, ServerBanner{ProtoCaps: EffectiveProtoCaps()}, "pw", true, 800, 600)
		srvCh <- ec
	}()
	_, _, err := PerformClientHandshake(cRaw, ClientBanner{ProtoCaps: EffectiveProtoCaps()}, "pw")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	srvEnc := <-srvCh
	go func() {
		var oomHdr [5]byte
		oomHdr[0] = MsgClipboard
		binary.BigEndian.PutUint32(oomHdr[1:5], 0xFFFFFFFF)
		_, _ = cRaw.Write(oomHdr[:])
	}()
	_, _, rErr := srvEnc.ReadMessage()
	var pErr *ProtocolError
	if !errors.As(rErr, &pErr) || pErr.Code != StatusAEADIntegrity {
		t.Fatalf("expected MRDP-507 on 0xFFFFFFFF record length, got %v", rErr)
	}

	// 2d. Forged MRLY v2 Relay Server MITM proof (`srvProof` bit-flip) -> client MUST abort with StatusRelayUnauthorized!
	mitmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mitmLn: %v", err)
	}
	defer mitmLn.Close()
	go func() {
		c, aErr := mitmLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		var greet [7]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			return
		}
		var chal [16]byte
		stampRelayServerChallengeV2(greet[6], &chal)
		_ = writeFull(c, chal[:])
		var buf [256]byte
		_, _ = c.Read(buf[:])
		srvPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		var fakeResp [50]byte
		fakeResp[0] = relayStatusOK
		fakeResp[1] = localRelaySecCaps()
		copy(fakeResp[2:34], srvPriv.PublicKey().Bytes())
		// forged proof (all 0xAA)
		for i := 34; i < 50; i++ {
			fakeResp[i] = 0xAA
		}
		_ = writeFull(c, fakeResp[:])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, mitmErr := performRelayHandshake(ctx, nil, mitmLn.Addr().String(), "real-secret-token", relayRoleQueryDevices, "*")
	if !errors.As(mitmErr, &pErr) || pErr.Code != StatusRelayUnauthorized {
		t.Fatalf("expected StatusRelayUnauthorized (MRLY-401) on forged server X25519 proof, got %v", mitmErr)
	}

	// 2e. VFS & Symlink path traversal confinement inside SharedRootDir
	shareDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside_secret.txt")
	_ = os.WriteFile(outsideFile, []byte("DO-NOT-READ"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(shareDir, "escape_link.txt"))

	_, _, _, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, true)
	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	cs, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cs.Close()

	if _, err := cs.OpenReader(ctx, "/escape_link.txt", 0); err == nil {
		t.Fatal("expected symlink escape outside SharedRootDir to be blocked!")
	}
	if _, err := cs.Stat(ctx, "/bad\x00path"); err == nil {
		t.Fatal("expected NUL-byte VFS path to be rejected!")
	}
}

// Dim 3: Wire record replay attack, idempotent double/triple Close(), and Ed25519 host key-pinning hijack rejection.
func testChaosDim3ReplayAndRepetition(t *testing.T) {
	// 3a. Capture a valid encrypted MRDP wire packet and replay it twice -> second ReadMessage MUST fail with MRDP-507!
	var wireCapture bytes.Buffer
	sSide, cSide := net.Pipe()
	defer sSide.Close()
	defer cSide.Close()

	srvCh := make(chan *EncryptedConn, 1)
	go func() {
		ec, _, _ := PerformServerHandshake(sSide, ServerBanner{ProtoCaps: EffectiveProtoCaps()}, "ReplayPass", true, 800, 600)
		srvCh <- ec
	}()
	cliEnc, _, err := PerformClientHandshake(cSide, ClientBanner{ProtoCaps: EffectiveProtoCaps()}, "ReplayPass")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	srvEnc := <-srvCh

	// Intercept cliEnc.raw to capture exact bytes of 1 valid encrypted record and replay them back-to-back.
	origRaw := cliEnc.raw
	cliEnc.raw = &teeWriteConn{Conn: origRaw, buf: &wireCapture}

	read1Ch := make(chan error, 1)
	go func() {
		mt, pl, rErr := srvEnc.ReadMessage()
		if rErr != nil || mt != MsgClipboard || !bytes.Equal(pl, []byte("transfer-$100")) {
			read1Ch <- fmt.Errorf("first read failed: mt=%d err=%v", mt, rErr)
			return
		}
		read1Ch <- nil
	}()
	if err := cliEnc.WriteMessage(MsgClipboard, []byte("transfer-$100")); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	if err := <-read1Ch; err != nil {
		t.Fatal(err)
	}
	capturedFrame := append([]byte(nil), wireCapture.Bytes()...)
	if len(capturedFrame) == 0 {
		t.Fatal("expected non-empty captured AEAD record")
	}

	// Replay identical valid ciphertext frame onto origRaw (where srvEnc expects recvSeq == 1, not 0!)
	go func() { _ = writeFull(origRaw, capturedFrame) }()
	_, _, replayErr := srvEnc.ReadMessage()
	var pErr *ProtocolError
	if !errors.As(replayErr, &pErr) || pErr.Code != StatusAEADIntegrity {
		t.Fatalf("expected StatusAEADIntegrity (MRDP-507) on replayed AEAD record, got %v", replayErr)
	}

	// 3b. Ed25519 Host Key-Pinning anti-hijack over MRLY v2 + triple Close() idempotency
	shareDir := t.TempDir()
	relay, relayAddr, host, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, true)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	_, hijackErr := performRelayHandshakeWithHostKey(ctx, nil, relayAddr, "chaos-relay-token", relayRoleRegisterHost, "512624738", roguePriv)
	if !errors.As(hijackErr, &pErr) || pErr.Code != StatusRelayDeviceConflict {
		t.Fatalf("expected StatusRelayDeviceConflict (MRLY-409) on rogue Ed25519 key hijack, got %v", hijackErr)
	}

	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	cs, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	wr, err := cs.OpenWriter(ctx, "/dup_close.txt", protocol.WriteOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	_, _ = wr.Write([]byte("abc"))
	for i := 0; i < 3; i++ {
		if err := wr.Close(); err != nil {
			t.Fatalf("wr.Close #%d: %v", i, err)
		}
	}
	if _, err := wr.Write([]byte("after-close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on Write after Close, got %v", err)
	}
	rd, err := cs.OpenReader(ctx, "/dup_close.txt", 0)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	for i := 0; i < 3; i++ {
		_ = rd.Close()
		_ = cs.Close()
	}
	host.Stop()
	host.Stop()
	relay.Stop()
	relay.Stop()
}

type teeWriteConn struct {
	net.Conn
	buf *bytes.Buffer
}

func (t *teeWriteConn) Write(p []byte) (int, error) {
	t.buf.Write(p)
	return t.Conn.Write(p)
}

// Dim 4a: Swapping two consecutive encrypted records (`seq=0` <-> `seq=1`) on the wire -> rejected with MRDP-507.
func testChaosDim4aRecordOutOfOrderSwap(t *testing.T) {
	sSide, cSide := net.Pipe()
	defer sSide.Close()
	defer cSide.Close()

	srvCh := make(chan *EncryptedConn, 1)
	go func() {
		ec, _, _ := PerformServerHandshake(sSide, ServerBanner{ProtoCaps: EffectiveProtoCaps()}, "SwapPass", true, 800, 600)
		srvCh <- ec
	}()
	cliEnc, _, err := PerformClientHandshake(cSide, ClientBanner{ProtoCaps: EffectiveProtoCaps()}, "SwapPass")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	srvEnc := <-srvCh

	// Capture two consecutive encrypted records into memory buffers without sending yet.
	var pkt0, pkt1 bytes.Buffer
	origRaw := cliEnc.raw
	cliEnc.raw = &bufferOnlyConn{Conn: origRaw, dst: &pkt0}
	if err := cliEnc.WriteMessage(MsgClipboard, []byte("first-seq-0")); err != nil {
		t.Fatalf("write 0: %v", err)
	}
	cliEnc.raw = &bufferOnlyConn{Conn: origRaw, dst: &pkt1}
	if err := cliEnc.WriteMessage(MsgClipboard, []byte("second-seq-1")); err != nil {
		t.Fatalf("write 1: %v", err)
	}

	// Transmit pkt1 (`seq=1`) BEFORE pkt0 (`seq=0`)!
	go func() {
		_ = writeFull(origRaw, pkt1.Bytes())
		_ = writeFull(origRaw, pkt0.Bytes())
	}()
	_, _, swapErr := srvEnc.ReadMessage()
	var pErr *ProtocolError
	if !errors.As(swapErr, &pErr) || pErr.Code != StatusAEADIntegrity {
		t.Fatalf("expected MRDP-507 on out-of-order swapped AEAD record, got %v", swapErr)
	}
}

type bufferOnlyConn struct {
	net.Conn
	dst *bytes.Buffer
}

func (b *bufferOnlyConn) Write(p []byte) (int, error) {
	return b.dst.Write(p)
}

// Dim 4b: Out-of-order / reversed `MsgVFSResp` & `ClipFilePullResp` RPC delivery during 4x256KiB pipelined reads.
func testChaosDim4bMultiplexedOutOfOrderReassembly(t *testing.T) {
	// Build a 1.5 MiB deterministic non-periodic file (6 x 256 KiB chunks with distinct bytes at every offset)
	// and verify that even when the remote peer delivers the 4 concurrent pipelined chunk responses in REVERSED /
	// SHUFFLED order (e.g. chunk+3 arrives before chunk+0), both `mydeskVFSReader` and `pullOfferedClipboardBatchToDirEx`
	// reassemble the exact SHA-256!
	fileData := make([]byte, 1536*1024+777)
	for i := range fileData {
		fileData[i] = byte((i*131 + i>>9) & 0xFF)
	}
	wantHash := sha256.Sum256(fileData)

	// 1. Test `pullOfferedClipboardBatchToDirEx` with shuffled out-of-order chunk completion delays (30ms, 5ms, 20ms, 1ms).
	offer := ClipFilesOfferPayload{
		BatchSeq: 42,
		Items: []ClipFileOfferItem{
			{RelPath: "shuffled_out_of_order.bin", Size: int64(len(fileData)), Mode: 0o600},
		},
	}
	topPaths, _, err := pullOfferedClipboardBatchToDirEx(
		context.Background(),
		t.TempDir(),
		offer,
		clipPullBinaryChunkSize,
		true,
		func(ctx context.Context, batchSeq uint64, relPath string, offset int64, length int) ([]byte, bool, error) {
			chunkIdx := int(offset / int64(clipPullBinaryChunkSize))
			// Deliberately invert response arrival order so higher offsets finish BEFORE lower offsets!
			delays := []time.Duration{28 * time.Millisecond, 18 * time.Millisecond, 8 * time.Millisecond, 1 * time.Millisecond}
			time.Sleep(delays[chunkIdx%len(delays)])
			if offset >= int64(len(fileData)) {
				return nil, true, nil
			}
			end := min(len(fileData), int(offset)+length)
			cp := append([]byte(nil), fileData[offset:end]...)
			return cp, end >= len(fileData), nil
		},
	)
	if err != nil || len(topPaths) != 1 {
		t.Fatalf("pullOfferedClipboardBatchToDirEx out-of-order failed: err=%v paths=%v", err, topPaths)
	}
	gotClipBytes, err := os.ReadFile(topPaths[0])
	if err != nil || sha256.Sum256(gotClipBytes) != wantHash {
		t.Fatalf("shuffled clipboard pull SHA-256 mismatch (err=%v)", err)
	}

	// 2. Test custom out-of-order MRDP VFS server responding to `mydeskVFSReader` 4-chunk window in reverse ReqID order!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer raw.Close()
		srvEnc, _, hErr := PerformServerHandshake(
			raw,
			ServerBanner{DeviceID: "333-444-555", Hostname: "ooo-vfs-srv", OS: "linux", Arch: "amd64", ProtoCaps: EffectiveProtoCaps()},
			"OOOPass",
			true,
			800,
			600,
		)
		if hErr != nil {
			return
		}
		var info [5]byte
		info[0] = ServerInfoFlagInput | ServerInfoFlagFiles
		binary.BigEndian.PutUint16(info[1:3], 800)
		binary.BigEndian.PutUint16(info[3:5], 600)
		_ = srvEnc.WriteMessage(MsgServerInfo, info[:])

		for {
			mt, pl, rErr := srvEnc.ReadMessage()
			if rErr != nil {
				return
			}
			switch mt {
			case MsgPing:
				_ = srvEnc.WriteMessage(MsgPong, pl)
			case MsgVFSReq:
				var req vfsRPCRequest
				if _, _, uErr := decodeBinaryOrJSONEnvelope(pl, &req); uErr != nil {
					continue
				}
				go func(r vfsRPCRequest) {
					switch r.Op {
					case "stat":
						resp := vfsRPCResponse{
							ReqID: r.ReqID,
							Entry: &vfsWireEntry{Name: "ooo.bin", Path: "/ooo.bin", Size: int64(len(fileData)), Mode: 0o644},
						}
						b, _ := jsonMarshalRelay(resp)
						_ = srvEnc.WriteMessage(MsgVFSResp, b)
					case "read":
						chunkIdx := int(r.Offset / int64(mydeskVFSBinaryChunkSize))
						// Reverse delivery order across every 4-chunk window!
						delays := []time.Duration{32 * time.Millisecond, 21 * time.Millisecond, 10 * time.Millisecond, 1 * time.Millisecond}
						time.Sleep(delays[chunkIdx%4])
						end := min(len(fileData), int(r.Offset)+r.Length)
						var chunk []byte
						if int(r.Offset) < len(fileData) {
							chunk = fileData[r.Offset:end]
						}
						resp := vfsRPCResponse{
							ReqID: r.ReqID,
							EOF:   end >= len(fileData),
						}
						wire, _ := encodeBinaryEnvelope(resp, chunk)
						_ = srvEnc.WriteMessage(MsgVFSResp, wire)
					}
				}(req)
			}
		}
	}()

	hHost, hPortStr, _ := net.SplitHostPort(ln.Addr().String())
	hPort, _ := strconv.Atoi(hPortStr)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	cs, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "OOOPass", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient to OOO VFS server: %v", err)
	}
	defer cs.Close()

	rd, err := cs.OpenReader(ctx, "/ooo.bin", 0)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	reassembled, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil || sha256.Sum256(reassembled) != wantHash {
		t.Fatalf("pipelined VFS reader failed to reassemble out-of-order responses: err=%v len=%d", err, len(reassembled))
	}
}

// Dim 4c: MUDP (`UDPStreamConn`) under 30% packet reordering, 10% packet drop, 15% duplicate packets, and 8% corrupted garbage UDP packets!
func testChaosDim4cMUDPExtremePacketChaos(t *testing.T) {
	shareDir := t.TempDir()
	frame := drawTestPatternFrame(256, 192, 24, 24, color.RGBA{R: 230, G: 110, B: 60, A: 255})

	host := NewHostServer()
	hostAddr, err := host.Start(HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "909-808-707",
		AccessPassword:      "MUDPChaosPass",
		AllowInput:          true,
		AllowFiles:          true,
		SharedRootDir:       shareDir,
		DisableUDP:          false, // Enable MUDP listener!
		DisableLANDiscovery: true,
		TargetFPS:           20,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			cp := image.NewRGBA(frame.Bounds())
			copy(cp.Pix, frame.Pix)
			return cp, nil, 256, 192, nil
		},
		CustomInput: NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start(MUDP): %v", err)
	}
	defer host.Stop()

	// Dial MUDP using a custom `chaosPacketConn` injecting heavy packet reordering, drops, duplicates & corrupted datagrams!
	raddr, err := net.ResolveUDPAddr("udp", hostAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	rawUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	chaosUDP := newChaosPacketConn(rawUDP, 20270102, 10, 15, 30, 8)

	var cidBuf [8]byte
	_, _ = io.ReadFull(rand.Reader, cidBuf[:])
	connID := binary.BigEndian.Uint64(cidBuf[:]) | 1
	mudpStream := newUDPStreamConn(chaosUDP, true, raddr, connID, TransportLANDirectUDP, false, nil, nil)
	defer mudpStream.Close()

	// Complete initial MUDP SYN/SYNACK handshake
	var synPkt [udpHeaderSize]byte
	encodeMUDPPacketInto(synPkt[:], connID, udpPktSYN, 0, 1, 0, nil)
	for attempt := 0; attempt < 15 && !mudpStream.synAcked.Load(); attempt++ {
		_, _ = rawUDP.WriteTo(synPkt[:], raddr)
		select {
		case <-mudpStream.synAckCh:
		case <-time.After(40 * time.Millisecond):
		}
	}
	if !mudpStream.synAcked.Load() {
		t.Fatal("MUDP SYN/SYNACK failed to establish")
	}

	// Run full MRDP v1 handshake (`AES-256-GCM + Zstd`) + 384 KiB mixed data transfer over the chaotic MUDP stream!
	cliEnc, out, err := PerformClientHandshake(
		mudpStream,
		ClientBanner{ClientName: "mudp-chaos-viewer", QualityMode: "lossless", MaxFPS: 30, ProtoCaps: EffectiveProtoCaps()},
		"MUDPChaosPass",
	)
	if err != nil {
		t.Fatalf("MRDP handshake over chaotic MUDP failed: %v", err)
	}
	if (out.NegotiatedCap & ProtoCapZstdRecord) == 0 {
		t.Fatal("expected ProtoCapZstdRecord over MUDP")
	}

	// Build a 384 KiB mixed compressible + random binary file and write + read it via VFS RPCs directly over cliEnc!
	mixedPayload := make([]byte, 384*1024)
	copy(mixedPayload[:192*1024], bytes.Repeat([]byte("MUDP-CHAOS-SACK-REORDER-RECOVERY-LINE\n"), 5000))
	_, _ = io.ReadFull(rand.Reader, mixedPayload[192*1024:])
	wantHash := sha256.Sum256(mixedPayload)

	// Drain asynchronous server frames (`MsgServerInfo`, `MsgDisplayList`, `MsgFramePatch`) while routing `MsgVFSResp`!
	vfsResps := make(chan vfsRPCResponse, 16)
	readerErrCh := make(chan error, 1)
	go func() {
		for {
			mt, pl, rErr := cliEnc.ReadMessage()
			if rErr != nil {
				readerErrCh <- rErr
				return
			}
			switch mt {
			case MsgPing:
				_ = cliEnc.WriteMessage(MsgPong, pl)
			case MsgFramePatch:
				if len(pl) >= 16 {
					_ = cliEnc.WriteMessage(MsgFrameAck, pl[:16])
				}
			case MsgVFSResp:
				var resp vfsRPCResponse
				rawBin, isBin, dErr := decodeBinaryOrJSONEnvelope(pl, &resp)
				if dErr == nil {
					if isBin && len(rawBin) > 0 {
						resp.RawData = append([]byte(nil), rawBin...)
					}
					vfsResps <- resp
				}
			}
		}
	}()

	reqSeq := uint64(100)
	// Write in two 192 KiB binary envelopes
	for off := 0; off < len(mixedPayload); off += 192 * 1024 {
		reqSeq++
		chunk := mixedPayload[off : off+192*1024]
		wire, _ := encodeBinaryEnvelope(vfsRPCRequest{
			ReqID:    reqSeq,
			Op:       "write",
			Path:     "/mudp_chaos.bin",
			Offset:   int64(off),
			Mode:     0o600,
			Truncate: off == 0,
		}, chunk)
		if err := cliEnc.WriteMessage(MsgVFSReq, wire); err != nil {
			t.Fatalf("MUDP VFS write req: %v", err)
		}
		select {
		case resp := <-vfsResps:
			if resp.Err != "" || resp.Written != len(chunk) {
				t.Fatalf("MUDP VFS write resp error: %+v", resp)
			}
		case rErr := <-readerErrCh:
			t.Fatalf("MUDP stream broke during chaotic write: %v", rErr)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for MUDP VFS write response under packet chaos")
		}
	}

	// Read back in two 192 KiB binary envelopes
	var readBack bytes.Buffer
	for off := 0; off < len(mixedPayload); off += 192 * 1024 {
		reqSeq++
		rawReq, _ := jsonMarshalRelay(vfsRPCRequest{
			ReqID:  reqSeq,
			Op:     "read",
			Path:   "/mudp_chaos.bin",
			Offset: int64(off),
			Length: 192 * 1024,
		})
		if err := cliEnc.WriteMessage(MsgVFSReq, rawReq); err != nil {
			t.Fatalf("MUDP VFS read req: %v", err)
		}
		select {
		case resp := <-vfsResps:
			if resp.Err != "" {
				t.Fatalf("MUDP VFS read resp err: %s", resp.Err)
			}
			b, _ := extractVFSResponseBytes(resp)
			readBack.Write(b)
		case rErr := <-readerErrCh:
			t.Fatalf("MUDP stream broke during chaotic read: %v", rErr)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for MUDP VFS read response under packet chaos")
		}
	}

	if sha256.Sum256(readBack.Bytes()) != wantHash {
		t.Fatal("MUDP file SHA-256 mismatch after extreme packet reordering/loss/duplication/garbage!")
	}
	t.Logf("MUDP Chaos Stats -> Reordered=%d Dropped=%d Duplicated=%d GarbageInjected=%d (100%% recovered intact!)",
		chaosUDP.reordered.Load(), chaosUDP.dropped.Load(), chaosUDP.duplicated.Load(), chaosUDP.garbaged.Load())
	if chaosUDP.reordered.Load() == 0 || chaosUDP.dropped.Load() == 0 {
		t.Fatalf("expected non-zero reordered & dropped packets during MUDP chaos run")
	}
}

// packetCorruptOnceConn flips 1 bit inside the AEAD ciphertext of the Nth outbound `udpPktDATA` packet
// AND drops the first inbound `udpPktFIN` packet to verify fast stateless `FIN(seq=0)` recovery without 10s hangs.
type packetCorruptOnceConn struct {
	net.PacketConn
	targetDataIdx uint64
	dataSent      atomic.Uint64
	corrupted     atomic.Bool
	finDropped    atomic.Bool
}

func (p *packetCorruptOnceConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > udpHeaderSize+16 && b[0] == mudpMagic0 && b[1] == mudpMagic1 && b[2] == udpPktDATA {
		if p.dataSent.Add(1) == p.targetDataIdx {
			cp := append([]byte(nil), b...)
			cp[len(cp)-1] ^= 0x01 // Flip 1 bit inside MRDP AEAD ciphertext/tag!
			p.corrupted.Store(true)
			return p.PacketConn.WriteTo(cp, addr)
		}
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *packetCorruptOnceConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err == nil && n >= udpHeaderSize && b[0] == mudpMagic0 && b[1] == mudpMagic1 && b[2] == udpPktFIN {
			if p.finDropped.CompareAndSwap(false, true) {
				// Drop the server's initial FIN packet to verify stateless FIN(seq=0) recovery on retransmit!
				continue
			}
		}
		return n, addr, err
	}
}

// Dim 4d: In-stream MUDP ciphertext 1-bit corruption + dropped server FIN datagram must deterministically
// fail closed at the AEAD layer without hanging for 4-10s, and allow an immediate clean MUDP reconnection.
func testChaosDim4dMUDPInStreamBitFlipAbort(t *testing.T) {
	shareDir := t.TempDir()
	frame := drawTestPatternFrame(160, 120, 16, 16, color.RGBA{R: 90, G: 180, B: 110, A: 255})
	host := NewHostServer()
	hostAddr, err := host.Start(HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "606-505-404",
		AccessPassword:      "MUDPBitFlipPass",
		AllowInput:          true,
		AllowFiles:          true,
		SharedRootDir:       shareDir,
		DisableUDP:          false,
		DisableLANDiscovery: true,
		TargetFPS:           15,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			cp := image.NewRGBA(frame.Bounds())
			copy(cp.Pix, frame.Pix)
			return cp, nil, 160, 120, nil
		},
		CustomInput: NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start(MUDP Dim4d): %v", err)
	}
	defer host.Stop()

	raddr, _ := net.ResolveUDPAddr("udp", hostAddr)
	rawUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	// Flip 1 bit on the 8th DATA packet (well after MRDP handshake completes, inside the 128 KiB VFS write burst)
	corruptConn := &packetCorruptOnceConn{PacketConn: rawUDP, targetDataIdx: 8}
	var cidBuf [8]byte
	_, _ = io.ReadFull(rand.Reader, cidBuf[:])
	connID := binary.BigEndian.Uint64(cidBuf[:]) | 1
	mudpStream := newUDPStreamConn(corruptConn, true, raddr, connID, TransportLANDirectUDP, false, nil, nil)
	defer mudpStream.Close()

	var synPkt [udpHeaderSize]byte
	encodeMUDPPacketInto(synPkt[:], connID, udpPktSYN, 0, 1, 0, nil)
	for attempt := 0; attempt < 10 && !mudpStream.synAcked.Load(); attempt++ {
		_, _ = rawUDP.WriteTo(synPkt[:], raddr)
		select {
		case <-mudpStream.synAckCh:
		case <-time.After(30 * time.Millisecond):
		}
	}
	if !mudpStream.synAcked.Load() {
		t.Fatal("MUDP SYN/SYNACK failed in Dim4d")
	}

	cliEnc, _, err := PerformClientHandshake(
		mudpStream,
		ClientBanner{ClientName: "mudp-bitflip-viewer", QualityMode: "lossless", MaxFPS: 20, ProtoCaps: EffectiveProtoCaps()},
		"MUDPBitFlipPass",
	)
	if err != nil {
		t.Fatalf("PerformClientHandshake: %v", err)
	}

	readerDone := make(chan error, 1)
	go func() {
		for {
			_, _, rErr := cliEnc.ReadMessage()
			if rErr != nil {
				readerDone <- rErr
				return
			}
		}
	}()

	// Send a 128 KiB incompressible random write so packet #8 gets bit-flipped inside the MRDP AEAD payload!
	randBlob := make([]byte, 128*1024)
	_, _ = io.ReadFull(rand.Reader, randBlob)
	wire, _ := encodeBinaryEnvelope(vfsRPCRequest{
		ReqID: 1, Op: "write", Path: "/tampered.bin", Offset: 0, Mode: 0o600, Truncate: true,
	}, randBlob)

	tStart := time.Now()
	_ = cliEnc.WriteMessage(MsgVFSReq, wire)

	select {
	case rErr := <-readerDone:
		if rErr == nil {
			t.Fatal("expected stream termination on MUDP ciphertext bit-flip, got nil")
		}
		elapsed := time.Since(tStart)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("MUDP abortive FIN recovery took too long after dropped FIN (%v > 1.5s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MUDP client hung >2s after server AEAD teardown + dropped FIN!")
	}

	if !corruptConn.corrupted.Load() {
		t.Fatal("expected bit-flip injector to fire on packet #8")
	}
	if _, statErr := os.Stat(filepath.Join(shareDir, "tampered.bin")); statErr == nil {
		t.Fatal("corrupted AEAD record must NEVER be written to disk!")
	}

	// Verify HostServer recovers cleanly and immediately accepts a fresh MUDP viewer session!
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	cleanCS, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "MUDPBitFlipPass", Transport: "udp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("clean MUDP reconnect after bit-flip teardown failed: %v", err)
	}
	_ = cleanCS.Close()
}

// Dim 5: Concurrent multi-client storm mixing valid pipelined sessions, port tunnels, and hostile garbage/fuzz attackers.
func testChaosDim5ConcurrentChaosStorm(t *testing.T) {
	shareDir := t.TempDir()
	_, relayAddr, _, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, true)
	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)

	// Start a public TCP port tunnel concurrently
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echoLn: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ptm := NewPortTunnelManager()
	defer ptm.StopAll()
	tunSnap, err := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name: "Chaos-Storm-TCP", RelayAddr: relayAddr, RelayToken: "chaos-relay-token",
		Protocol: "tcp", LocalTarget: echoLn.Addr().String(),
	})
	if err != nil {
		t.Fatalf("StartTunnel: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)

	// 4 concurrent valid pipelined VFS + Relay clients
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cfg := ClientConfig{
				Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
			}
			if id%2 == 1 {
				cfg = ClientConfig{
					DeviceID: "512-624-738", RelayAddr: relayAddr, RelayToken: "chaos-relay-token",
					Password: "ChaosHostSecret99", Transport: "tcp", DisableP2P: true, DisableLANDiscovery: true,
				}
			}
			cs, dErr := DialClient(ctx, cfg)
			if dErr != nil {
				errCh <- fmt.Errorf("valid worker %d DialClient: %w", id, dErr)
				return
			}
			defer cs.Close()

			blob := bytes.Repeat([]byte(fmt.Sprintf("worker-%d-concurrent-payload-block\n", id)), 12000) // ~420 KiB
			vpath := fmt.Sprintf("/worker_%d.dat", id)
			wr, oErr := cs.OpenWriter(ctx, vpath, protocol.WriteOptions{Perm: 0o600, Overwrite: true})
			if oErr != nil {
				errCh <- fmt.Errorf("worker %d OpenWriter: %w", id, oErr)
				return
			}
			if _, wErr := io.Copy(wr, bytes.NewReader(blob)); wErr != nil {
				_ = wr.Close()
				errCh <- fmt.Errorf("worker %d Write: %w", id, wErr)
				return
			}
			if cErr := wr.Close(); cErr != nil {
				errCh <- fmt.Errorf("worker %d Close: %w", id, cErr)
				return
			}
			rd, rErr := cs.OpenReader(ctx, vpath, 0)
			if rErr != nil {
				errCh <- fmt.Errorf("worker %d OpenReader: %w", id, rErr)
				return
			}
			got, aErr := io.ReadAll(rd)
			_ = rd.Close()
			if aErr != nil || !bytes.Equal(got, blob) {
				errCh <- fmt.Errorf("worker %d ReadAll mismatch: err=%v", id, aErr)
			}
		}(worker)
	}

	// 4 concurrent encrypted port-tunnel bursts
	for tw := 0; tw < 4; tw++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, dErr := net.DialTimeout("tcp", tunSnap.PublicEndpoint, 5*time.Second)
			if dErr != nil {
				errCh <- fmt.Errorf("tunnel client %d dial: %w", id, dErr)
				return
			}
			defer c.Close()
			msg := bytes.Repeat([]byte(fmt.Sprintf("TUNNEL-BURST-%d|", id)), 4096)
			if wErr := writeFull(c, msg); wErr != nil {
				errCh <- fmt.Errorf("tunnel client %d write: %w", id, wErr)
				return
			}
			echo := make([]byte, len(msg))
			_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
			if _, rErr := io.ReadFull(c, echo); rErr != nil || !bytes.Equal(echo, msg) {
				errCh <- fmt.Errorf("tunnel client %d echo mismatch: %v", id, rErr)
			}
		}(tw)
	}

	// 4 concurrent hostile noise / corrupt-frame injectors against RelayServer & HostServer
	for atk := 0; atk < 4; atk++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for round := 0; round < 5; round++ {
				target := relayAddr
				if (seed+round)%2 == 0 {
					target = hostAddr
				}
				if c, dErr := net.DialTimeout("tcp", target, 2*time.Second); dErr == nil {
					noise := make([]byte, 128)
					_, _ = io.ReadFull(rand.Reader, noise)
					if round%2 == 0 {
						copy(noise[0:6], relayWireMagic)
						noise[6] = 0xFE // invalid role
					}
					_, _ = c.Write(noise)
					_ = c.Close()
				}
			}
		}(atk)
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent chaos storm failure: %v", e)
	}
}

// Dim 6: Abrupt mid-flight TCP kill during pipelined VFS & pending clipboard wait -> sub-500ms unblock + clean post-crash recovery!
func testChaosDim6MidFlightKillAndRecovery(t *testing.T) {
	shareDir := t.TempDir()
	bigFile := filepath.Join(shareDir, "big_kill_test.bin")
	bigData := make([]byte, 2*1024*1024)
	_, _ = io.ReadFull(rand.Reader, bigData)
	if err := os.WriteFile(bigFile, bigData, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, _, host, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, false) // Exclusive single-viewer mode!

	// Proxy that lets us forcibly sever all active sockets mid-transfer on demand.
	killProxy := startKillableTCPProxy(t, hostAddr)
	pHost, pPortStr, _ := net.SplitHostPort(killProxy.Addr())
	pPort, _ := strconv.Atoi(pPortStr)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cs, err := DialClient(ctx, ClientConfig{
		Host: pHost, Port: pPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}

	rd, err := cs.OpenReader(ctx, "/big_kill_test.bin", 0)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	// Read first 64 KiB so 4 x 256 KiB prefetch RPCs are actively in flight, AND launch a concurrent WaitLatestClipFilesReady waiter!
	firstChunk := make([]byte, 64*1024)
	if _, err := io.ReadFull(rd, firstChunk); err != nil {
		t.Fatalf("initial ReadFull: %v", err)
	}
	cs.lastLocalOfferSeq.Store(99) // simulate pending unacknowledged clipboard offer

	waitDone := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		ok := cs.WaitLatestClipFilesReady(ctx)
		if ok {
			waitDone <- -1
			return
		}
		waitDone <- time.Since(t0)
	}()

	// Sever the underlying TCP socket abruptly without calling cs.Close()!
	killTime := time.Now()
	killProxy.KillActiveConns()

	_, readErr := io.ReadAll(rd)
	readUnblockDur := time.Since(killTime)
	_ = rd.Close()
	if readErr == nil {
		t.Fatal("expected mid-flight VFS ReadAll to fail when underlying socket was killed")
	}
	if readUnblockDur > 1500*time.Millisecond {
		t.Fatalf("expected VFS reader to unblock immediately (<1.5s, vs 25s RPC timeout), took %v", readUnblockDur)
	}

	clipUnblockDur := <-waitDone
	if clipUnblockDur < 0 || clipUnblockDur > 1500*time.Millisecond {
		t.Fatalf("expected WaitLatestClipFilesReady to unblock immediately (<1.5s) with false, took %v", clipUnblockDur)
	}
	_ = cs.Close()

	// Verify HostServer releases the exclusive single-viewer slot (`ActiveViewers == 0`) and immediately accepts a fresh session!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().ActiveViewers == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := host.Snapshot().ActiveViewers; got != 0 {
		t.Fatalf("expected HostServer ActiveViewers == 0 after abrupt kill, got %d", got)
	}

	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	csRecovered, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("fresh DialClient recovery after killed exclusive session failed: %v", err)
	}
	defer csRecovered.Close()

	rd2, err := csRecovered.OpenReader(ctx, "/big_kill_test.bin", 0)
	if err != nil {
		t.Fatalf("recovered OpenReader: %v", err)
	}
	fullGot, err := io.ReadAll(rd2)
	_ = rd2.Close()
	if err != nil || !bytes.Equal(fullGot, bigData) {
		t.Fatalf("recovered VFS ReadAll mismatch: err=%v len=%d", err, len(fullGot))
	}
}

type killableTCPProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  []net.Conn
}

func startKillableTCPProxy(t *testing.T, target string) *killableTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("killableTCPProxy listen: %v", err)
	}
	p := &killableTCPProxy{ln: ln, target: target}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			s, dErr := net.DialTimeout("tcp", target, 5*time.Second)
			if dErr != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, s)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(s, c); _ = s.Close() }()
			go func() { _, _ = io.Copy(c, s); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.KillActiveConns()
	})
	return p
}

func (p *killableTCPProxy) Addr() string { return p.ln.Addr().String() }

func (p *killableTCPProxy) KillActiveConns() {
	p.mu.Lock()
	list := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range list {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // Send immediate TCP RST!
		}
		_ = c.Close()
	}
}

// Dim 7: Live permission revocation (`SetAllowFiles(false) -> true`) and hot credential rotation (`SetAccessPassword`, `SetRelayToken`).
func testChaosDim7RuntimeEnvironmentMutation(t *testing.T) {
	shareDir := t.TempDir()
	relay, relayAddr, host, hostAddr := startHeadlessTestHostAndRelay(t, shareDir, true)
	hHost, hPortStr, _ := net.SplitHostPort(hostAddr)
	hPort, _ := strconv.Atoi(hPortStr)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	cs, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cs.Close()

	// Revoke file transfer live -> VFS must fail cleanly with ErrVFSDisabled!
	host.SetAllowFiles(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !cs.AllowFiles() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := cs.ReadDir(ctx, "/"); !errors.Is(err, ErrVFSDisabled) {
		t.Fatalf("expected ErrVFSDisabled after live SetAllowFiles(false), got %v", err)
	}

	// Re-grant file transfer live -> VFS must immediately recover on the same session without reconnecting!
	host.SetAllowFiles(true)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cs.AllowFiles() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := cs.ReadDir(ctx, "/"); err != nil {
		t.Fatalf("expected VFS ReadDir to recover immediately after SetAllowFiles(true), got %v", err)
	}

	// Hot-rotate Host AccessPassword & Relay AuthToken!
	if err := host.SetAccessPassword("RotatedHostPass2027"); err != nil {
		t.Fatalf("SetAccessPassword: %v", err)
	}
	if _, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "ChaosHostSecret99", Transport: "tcp", DisableLANDiscovery: true,
	}); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected old password to be rejected with ErrAuthenticationFailed, got %v", err)
	}
	csNew, err := DialClient(ctx, ClientConfig{
		Host: hHost, Port: hPort, Password: "RotatedHostPass2027", Transport: "tcp", DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("expected rotated password to succeed, got %v", err)
	}
	_ = csNew.Close()

	relay.SetRelayToken("rotated-relay-tok-77")
	var pErr *ProtocolError
	if _, err := performRelayHandshake(ctx, nil, relayAddr, "chaos-relay-token", relayRoleQueryDevices, "*"); !errors.As(err, &pErr) || pErr.Code != StatusRelayUnauthorized {
		t.Fatalf("expected old relay token to fail with StatusRelayUnauthorized, got %v", err)
	}
	qConn, err := performRelayHandshake(ctx, nil, relayAddr, "rotated-relay-tok-77", relayRoleQueryDevices, "*")
	if err != nil {
		t.Fatalf("expected rotated relay token to succeed over MRLY v2, got %v", err)
	}
	_ = qConn.Close()
}
