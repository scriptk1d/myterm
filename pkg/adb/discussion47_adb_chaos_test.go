// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package adb

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type slowChunkReader struct {
	data  []byte
	pos   int
	chunk int
	delay time.Duration
}

func (r *slowChunkReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	n := r.chunk
	if len(p) < n {
		n = len(p)
	}
	if r.pos+n > len(r.data) {
		n = len(r.data) - r.pos
	}
	copy(p[:n], r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

// TestDiscussion47_Finding1_SPAKE2RFC9382Points verifies that both M and N lie on NIST P-256,
// match RFC 9382 compressed point parity, reject off-curve points, and complete direct TLS 1.3 SPAKE2+ pairing.
func TestDiscussion47_Finding1_SPAKE2RFC9382Points(t *testing.T) {
	curve := elliptic.P256()
	if !curve.IsOnCurve(spake2Mx, spake2My) {
		t.Fatalf("spake2M is NOT on NIST P-256")
	}
	if !curve.IsOnCurve(spake2Nx, spake2Ny) {
		t.Fatalf("spake2N is NOT on NIST P-256")
	}
	if spake2My.Bit(0) != 0 {
		t.Fatalf("expected RFC 9382 M y-coordinate to have even parity (0x02), got bit0=%d", spake2My.Bit(0))
	}
	if spake2Ny.Bit(0) != 1 {
		t.Fatalf("expected RFC 9382 N y-coordinate to have odd parity (0x03), got bit0=%d", spake2Ny.Bit(0))
	}
	if _, _, err := requireSPAKE2CurvePoint(curve, big.NewInt(1), big.NewInt(2), "bad"); err == nil {
		t.Fatalf("expected off-curve point to be rejected without silent fallback")
	}

	mock, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mock.Close()

	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	id, _ := buildIdentity(priv)
	msg, err := PairWirelessDevice(context.Background(), nil, "127.0.0.1:1", mock.PairingAddr(), mock.PairingCode, id)
	if err != nil {
		t.Fatalf("PairWirelessDevice direct TLS 1.3 SPAKE2+ failed: %v", err)
	}
	if !strings.Contains(msg, "Paired directly") {
		t.Fatalf("expected direct SPAKE2+ pairing confirmation, got %q", msg)
	}
}

// TestDiscussion47_Finding2_NavActionKeycodeInjection verifies shell metacharacters in keycode:<raw> are rejected.
func TestDiscussion47_Finding2_NavActionKeycodeInjection(t *testing.T) {
	md, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer md.Close()

	back, err := NewSmartSocketBackend(context.Background(), nil, md.DaemonAddr(), "")
	if err != nil {
		t.Fatalf("NewSmartSocketBackend: %v", err)
	}
	sc := NewScreenController(back, 60)
	defer sc.Close()

	for _, bad := range []string{
		"keycode:4; touch /data/local/tmp/pwn",
		"keycode:4 && id",
		"keycode:-1",
		"keycode:abc",
		"keycode:99999",
	} {
		if err := sc.SendNavAction(bad); err == nil {
			t.Fatalf("expected SendNavAction(%q) to return validation error", bad)
		}
	}
	if err := sc.SendNavAction("keycode:4"); err != nil {
		t.Fatalf("expected valid SendNavAction(keycode:4) to succeed: %v", err)
	}
}

// TestDiscussion47_Finding3_11_RealHighProfileChunkedH264Stream verifies 1-frame static High-Profile IDRs
// and multi-slice 864x1920 High-Profile streams fragmented into 1024-byte chunks decode cleanly across
// all available Linux decoders (avcodec, openh264, and ffmpeg pipe) with zero frame loss or reordering lag.
func TestDiscussion47_Finding3_11_RealHighProfileChunkedH264Stream(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed in test environment")
	}

	// 1. 1-frame static High-Profile IDR (no -bf 0, so libx264 writes VUI num_reorder_frames=2 unless patched!)
	cmdStatic := exec.Command(
		"ffmpeg", "-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", "testsrc2=size=864x1920:rate=60",
		"-frames:v", "1",
		"-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p",
		"-b:v", "6000k", "-f", "h264", "pipe:1",
	)
	staticIDR, err := cmdStatic.Output()
	if err != nil {
		t.Fatalf("encode static High-Profile IDR: %v", err)
	}

	// 2. 10-frame multi-slice 864x1920 High-Profile stream (>100 KB total)
	cmdMulti := exec.Command(
		"ffmpeg", "-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", "testsrc2=size=864x1920:rate=60",
		"-frames:v", "10",
		"-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p",
		"-x264-params", "slices=4",
		"-b:v", "6000k", "-g", "600", "-bf", "0", "-f", "h264", "pipe:1",
	)
	multiBytes, err := cmdMulti.Output()
	if err != nil {
		t.Fatalf("encode 10-frame multi-slice High-Profile stream: %v", err)
	}

	decoders := []struct {
		name string
		open func() (H264Decoder, error)
	}{
		{"platform-primary", NewNativeH264Decoder},
		{"ffmpeg-pipe", NewFallbackFFmpegH264Decoder},
	}

	tested := 0
	for _, tc := range decoders {
		dec1, oErr := tc.open()
		if oErr != nil || dec1 == nil {
			continue
		}
		tested++

		// Test A: 1-frame static screen IDR must emit Frame #1 immediately (0 reorder delay!)
		img1, dErr1 := dec1.DecodeAccessUnit(staticIDR, nil)
		_ = dec1.Close()
		if dErr1 != nil || img1 == nil {
			t.Fatalf("[%s] 1-frame static High-Profile IDR failed immediate decode: img=%v err=%v", tc.name, img1 != nil, dErr1)
		}
		if img1.Bounds().Dx() != 864 || img1.Bounds().Dy() != 1920 {
			t.Fatalf("[%s] unexpected static IDR geometry %v", tc.name, img1.Bounds())
		}

		// Test B: Live paused pipe (no EOF!) with 1 static IDR fragmented into 1024-byte chunks
		pr, pw := io.Pipe()
		arLive := NewH264AccessUnitReader(pr)
		go func(payload []byte) {
			for off := 0; off < len(payload); off += 1024 {
				end := off + 1024
				if end > len(payload) {
					end = len(payload)
				}
				_, _ = pw.Write(payload[off:end])
				time.Sleep(150 * time.Microsecond)
			}
		}(bytes.Clone(staticIDR))

		auStatic, rErr := arLive.NextAccessUnit()
		_ = arLive.Close()
		_ = pw.Close()
		_ = pr.Close()
		if rErr != nil || len(auStatic) < len(staticIDR) {
			t.Fatalf("[%s] live static IDR truncated: got %d bytes (want >= %d), err=%v", tc.name, len(auStatic), len(staticIDR), rErr)
		}

		// Test C: 10-frame 4-slice High-Profile stream split into 1024-byte TCP/USB chunks + recovery after garbage
		dec2, _ := tc.open()
		_, _ = dec2.DecodeAccessUnit([]byte{0x00, 0x00, 0x00, 0x01, 0x65, 0xff, 0x00, 0xaa}, nil)

		ar := NewH264AccessUnitReader(&slowChunkReader{
			data:  bytes.Clone(multiBytes),
			chunk: 1024,
			delay: 80 * time.Microsecond,
		})
		decoded := 0
		for {
			au, err := ar.NextAccessUnit()
			if len(au) > 0 {
				img, _ := dec2.DecodeAccessUnit(au, nil)
				if img != nil {
					decoded++
				}
			}
			if err != nil {
				break
			}
		}
		_ = ar.Close()
		_ = dec2.Close()
		if decoded != 10 {
			t.Fatalf("[%s] expected 10/10 decoded frames from 1KB-chunked multi-slice stream, got %d", tc.name, decoded)
		}
	}
	if tested == 0 {
		t.Fatal("expected at least one H.264 decoder available in test environment")
	}
}

// TestDiscussion47_Finding4_14_SnapshotRGBARaceFreeAndTimerStop verifies zero data races and intact
// pixel checksums while pushing 150 frames concurrently with readers holding SnapshotRGBA().Pix.
func TestDiscussion47_Finding4_14_SnapshotRGBARaceFreeAndTimerStop(t *testing.T) {
	// Use a no-op backend so captureLoop does not mix MockDevice's gradient wallpaper with our uniform checksum frames.
	sc := NewScreenController(&wideGamutMockBackend{}, 120)

	var stopReaders atomic.Bool
	var wg sync.WaitGroup
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopReaders.Load() {
				snap := sc.SnapshotRGBA()
				if snap != nil && len(snap.Pix) >= 4 {
					wantR := snap.Pix[0]
					if wantR != 15 {
						for i := 0; i < len(snap.Pix); i += 64 {
							if snap.Pix[i] != wantR {
								t.Errorf("torn frame detected: pixel[%d]=%d != pixel[0]=%d", i, snap.Pix[i], wantR)
								return
							}
						}
					}
				}
			}
		}()
	}

	ring := [2]*image.RGBA{
		image.NewRGBA(image.Rect(0, 0, 128, 128)),
		image.NewRGBA(image.Rect(0, 0, 128, 128)),
	}
	for f := 0; f < 150; f++ {
		dst := ring[f&1]
		val := uint8(20 + (f % 200))
		for i := 0; i < len(dst.Pix); i += 4 {
			dst.Pix[i] = val
			dst.Pix[i+1] = val
			dst.Pix[i+2] = val
			dst.Pix[i+3] = 0xff
		}
		sc.storeFrame(dst)
	}
	stopReaders.Store(true)
	wg.Wait()

	for i := 0; i < 10; i++ {
		_ = sc.SendNavAction("rotate")
	}
	_ = sc.Close()
}

// TestDiscussion47_Finding5_DirectWireFlowControlBackpressure verifies per-stream RX buffer
// caps deferred CmdOKAY backpressure and releases >1 MiB burst heap capacity once drained.
func TestDiscussion47_Finding5_DirectWireFlowControlBackpressure(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	b := &DirectWireBackend{
		conn:       c1,
		maxPayload: 256 * 1024,
		streams:    make(map[uint32]*wireStream),
		listeners:  make(map[string]directForwardListener),
	}
	st := newWireStream(b, 7)
	st.onRemoteOkay(9)

	var okaysSent atomic.Int32
	okayCh := make(chan struct{}, 1)
	go func() {
		for {
			pkt, err := ReadWirePacket(c2)
			if err != nil {
				return
			}
			if pkt.Command == CmdOKAY {
				okaysSent.Add(1)
				select {
				case okayCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	chunk := bytes.Repeat([]byte{0x5a}, 512*1024)
	var ackFalseCount int
	for i := 0; i < 10; i++ {
		ackNow, overflow := st.enqueueRXWithFlowControl(chunk, 9)
		if overflow {
			t.Fatalf("unexpected overflow at chunk %d", i)
		}
		if !ackNow {
			ackFalseCount++
		}
	}
	if ackFalseCount == 0 {
		t.Fatal("expected flow control to defer CmdOKAY once rxBuf exceeded 4 MiB high-water mark")
	}

	readBuf := make([]byte, 256*1024)
	totalRead := 0
	for totalRead < 10*len(chunk) {
		n, err := st.Read(readBuf)
		if err != nil {
			t.Fatalf("st.Read: %v", err)
		}
		totalRead += n
	}
	if st.BufferedRXLen() != 0 {
		t.Fatalf("expected 0 buffered bytes after drain, got %d", st.BufferedRXLen())
	}
	st.rxMu.Lock()
	capAfter := st.rxBuf.Cap()
	st.rxMu.Unlock()
	if capAfter > 1024*1024 {
		t.Fatalf("expected transient >1 MiB rxBuf capacity to be released, still %d", capAfter)
	}
	if okaysSent.Load() == 0 {
		select {
		case <-okayCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected deferred CmdOKAY to be transmitted once drained below low-water mark")
		}
	}
}

func generateSelfSignedCertForTest(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// TestDiscussion47_Finding6_STLSTOFUCertPinning verifies STLS connections pin the peer's SPKI SHA-256
// on first connect and reject a MITM / changed certificate on subsequent connections to that endpoint.
func TestDiscussion47_Finding6_STLSTOFUCertPinning(t *testing.T) {
	ResetSTLSPins()
	defer ResetSTLSPins()

	certA := generateSelfSignedCertForTest(t, "device-A")
	certB := generateSelfSignedCertForTest(t, "mitm-B")
	var activeCert atomic.Value
	activeCert.Store(certA)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				pkt, rErr := ReadWirePacket(conn)
				if rErr != nil || pkt.Command != CmdCNXN {
					return
				}
				_ = WriteWirePacket(conn, WirePacket{Command: CmdSTLS, Arg0: ADBSTLSVersion})
				stlsReply, rErr := ReadWirePacket(conn)
				if rErr != nil || stlsReply.Command != CmdSTLS {
					return
				}
				cur := activeCert.Load().(tls.Certificate)
				srvTLS := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{cur},
					ClientAuth:   tls.RequestClientCert,
				})
				if srvTLS.Handshake() != nil {
					return
				}
				_ = WriteWirePacket(srvTLS, WirePacket{
					Command: CmdCNXN,
					Arg0:    ADBVersion,
					Arg1:    256 * 1024,
					Payload: []byte("device::ro.product.model=TOFUPixel\x00"),
				})
				_, _ = io.Copy(io.Discard, srvTLS)
			}(c)
		}
	}()

	idPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	clientID, _ := buildIdentity(idPriv)

	b1, err := ConnectDirectWire(context.Background(), nil, ln.Addr().String(), true, clientID)
	if err != nil {
		t.Fatalf("first STLS TOFU connection failed: %v", err)
	}
	_ = b1.Close()

	b2, err := ConnectDirectWire(context.Background(), nil, ln.Addr().String(), true, clientID)
	if err != nil {
		t.Fatalf("second STLS connection with pinned certA failed: %v", err)
	}
	_ = b2.Close()

	activeCert.Store(certB)
	if b3, err := ConnectDirectWire(context.Background(), nil, ln.Addr().String(), true, clientID); err == nil {
		_ = b3.Close()
		t.Fatal("expected STLS connection with changed MITM certificate to be rejected")
	} else if !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("expected SPKI pin mismatch error, got: %v", err)
	}
}

type mockMaliciousSyncBackend struct{}

func (m *mockMaliciousSyncBackend) ResolvedSerial() string { return "malicious" }
func (m *mockMaliciousSyncBackend) Banner() string         { return "malicious" }
func (m *mockMaliciousSyncBackend) Close() error           { return nil }
func (m *mockMaliciousSyncBackend) OpenService(_ context.Context, svc string) (io.ReadWriteCloser, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 256)
		_, _ = c2.Read(buf)
		if svc == "sync:" {
			var failPkt [8]byte
			copy(failPkt[0:4], "FAIL")
			binary.LittleEndian.PutUint32(failPkt[4:8], 0xffffffff)
			_, _ = c2.Write(failPkt[:])
		}
	}()
	return c1, nil
}

// TestDiscussion47_Finding7_BoundedSyncFailAllocation verifies malicious FAIL\xff\xff\xff\xff does not panic or OOM.
func TestDiscussion47_Finding7_BoundedSyncFailAllocation(t *testing.T) {
	mb := &mockMaliciousSyncBackend{}
	if _, err := SyncReadDir(context.Background(), mb, "", "", "/sdcard"); err == nil {
		t.Fatal("expected error on oversized SYNC FAIL")
	}
	if _, err := SyncOpenReader(context.Background(), mb, "", "", "/sdcard/a.txt", 0); err == nil {
		t.Fatal("expected error on oversized SYNC RECV FAIL")
	}
}

// TestDiscussion47_Finding8_12_BackoffAndFastClose verifies exponential backoff on 1-frame EOF
// and <250ms Close() return during a stalled screenrecord session.
func TestDiscussion47_Finding8_12_BackoffAndFastClose(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed")
	}
	cmd1 := exec.Command(
		"ffmpeg", "-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", "color=c=green:s=320x640:r=30",
		"-frames:v", "1", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-f", "h264", "pipe:1",
	)
	oneIDR, err := cmd1.Output()
	if err != nil {
		t.Fatalf("ffmpeg: %v", err)
	}

	md, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer md.Close()

	var opens atomic.Int32
	md.ScreenrecordHook = func(rwc io.ReadWriteCloser, _ string) {
		n := opens.Add(1)
		if n <= 3 {
			_, _ = rwc.Write(oneIDR)
			return
		}
		buf := make([]byte, 16)
		_, _ = rwc.Read(buf)
	}

	back, err := NewSmartSocketBackend(context.Background(), nil, md.DaemonAddr(), "")
	if err != nil {
		t.Fatalf("NewSmartSocketBackend: %v", err)
	}
	sc := NewScreenController(back, 60)
	sc.SetActive(true)
	time.Sleep(500 * time.Millisecond)

	if got := opens.Load(); got > 6 {
		t.Fatalf("expected exponential backoff to cap screenrecord retry rate, got %d opens in 500ms", got)
	}

	closeStart := time.Now()
	_ = sc.Close()
	if dur := time.Since(closeStart); dur > 250*time.Millisecond {
		t.Fatalf("expected Close() to return in <250ms during stalled screenrecord, took %v", dur)
	}
}

// TestWideGamutRawScreencapFallbackToPNG verifies non-8-bit raw screencap formats (e.g. RGBA_FP16=22)
// are cleanly rejected on the raw path so captureOneFrame falls back to lossless PNG.
func TestWideGamutRawScreencapFallbackToPNG(t *testing.T) {
	var pngBuf bytes.Buffer
	srcImg := image.NewRGBA(image.Rect(0, 0, 64, 64))
	srcImg.SetRGBA(10, 10, color.RGBA{R: 220, G: 40, B: 90, A: 255})
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}

	fb := &wideGamutMockBackend{pngBytes: pngBuf.Bytes()}
	sc := NewScreenController(fb, 30)
	defer sc.Close()

	img, mode, _, err := sc.captureOneFrame(context.Background(), false, nil)
	if err != nil {
		t.Fatalf("captureOneFrame fallback failed: %v", err)
	}
	if mode != "screencap-png" {
		t.Fatalf("expected fallback to screencap-png on format=22 (RGBA_FP16), got %q", mode)
	}
	got := img.RGBAAt(10, 10)
	if got.R != 220 || got.G != 40 || got.B != 90 {
		t.Fatalf("unexpected pixel %+v", got)
	}
}

type wideGamutMockBackend struct {
	pngBytes []byte
}

func (w *wideGamutMockBackend) ResolvedSerial() string { return "fp16-oled" }
func (w *wideGamutMockBackend) Banner() string         { return "PLZ110" }
func (w *wideGamutMockBackend) Close() error           { return nil }
func (w *wideGamutMockBackend) OpenService(_ context.Context, svc string) (io.ReadWriteCloser, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		if svc == "exec:screencap" {
			var hdr [16]byte
			binary.LittleEndian.PutUint32(hdr[0:4], 64)
			binary.LittleEndian.PutUint32(hdr[4:8], 64)
			binary.LittleEndian.PutUint32(hdr[8:12], 22) // PIXEL_FORMAT_RGBA_FP16 = 22
			_, _ = c2.Write(hdr[:])
			_, _ = c2.Write(make([]byte, 64*64*8))
			return
		}
		if svc == "exec:screencap -p" {
			_, _ = c2.Write(w.pngBytes)
		}
	}()
	return c1, nil
}
