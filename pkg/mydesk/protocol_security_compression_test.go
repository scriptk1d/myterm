// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file protocol_security_compression_test.go
 * @brief Adversarial wire-sniffer, compression-ratio, tamper-rejection, and backward-compatibility tests
 *        for `MRDP v1` (`ProtoCapZstdRecord`, `ProtoCapAES256GCM`, `ProtoCapBinaryVFS`, `ProtoCapEncBanner`)
 *        and `MRLY v2` (`RelaySecureConn` forward-secret `X25519 + AES-256-GCM/ChaCha20-Poly1305 + Zstd`).
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

// wireTapProxy sits transparently on a TCP hop and records every raw wire byte in both directions
// so tests can prove zero plaintext/Base64 leakage and measure exact wire compression ratios.
type wireTapProxy struct {
	ln       net.Listener
	target   string
	mu       sync.Mutex
	c2sBytes bytes.Buffer
	s2cBytes bytes.Buffer
	c2sTotal atomic.Uint64
	s2cTotal atomic.Uint64
}

func startWireTapProxy(t *testing.T, targetAddr string) *wireTapProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("wireTapProxy listen: %v", err)
	}
	p := &wireTapProxy{
		ln:     ln,
		target: targetAddr,
	}
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *wireTapProxy) Addr() string {
	return p.ln.Addr().String()
}

func (p *wireTapProxy) SnapshotWire() (c2s, s2c []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c2s = append([]byte(nil), p.c2sBytes.Bytes()...)
	s2c = append([]byte(nil), p.s2cBytes.Bytes()...)
	return c2s, s2c
}

func (p *wireTapProxy) ResetCounters() {
	p.mu.Lock()
	p.c2sBytes.Reset()
	p.s2cBytes.Reset()
	p.mu.Unlock()
	p.c2sTotal.Store(0)
	p.s2cTotal.Store(0)
}

func (p *wireTapProxy) acceptLoop() {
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
		go p.bridge(cli, srv)
	}
}

func (p *wireTapProxy) bridge(cli, srv net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyTap := func(dst, src net.Conn, isC2S bool) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				p.mu.Lock()
				if isC2S {
					p.c2sBytes.Write(buf[:n])
					p.c2sTotal.Add(uint64(n))
				} else {
					p.s2cBytes.Write(buf[:n])
					p.s2cTotal.Add(uint64(n))
				}
				p.mu.Unlock()
				if wErr := writeFull(dst, buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyTap(srv, cli, true)
	go copyTap(cli, srv, false)
	wg.Wait()
	_ = cli.Close()
	_ = srv.Close()
}

func TestMRDPHandshakeEncryptedBannerZeroPlaintextAndBinaryVFSPipeline(t *testing.T) {
	shareDir := t.TempDir()
	clientStageDir := t.TempDir()
	recorder := NewMemoryInputRecorder()
	testFrame := drawTestPatternFrame(320, 240, 20, 20, color.RGBA{R: 60, G: 150, B: 230, A: 255})

	var stagedHostPaths []string
	var stagedMu sync.Mutex

	host := NewHostServer()
	hostAddr, err := host.Start(HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "913-482-706",
		AccessPassword:      "QuantumSafeKey42",
		AllowInput:          true,
		AllowFiles:          true,
		SharedRootDir:       shareDir,
		DisableUDP:          true,
		DisableLANDiscovery: true,
		QualityMode:         "lossless",
		TargetFPS:           20,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			cp := image.NewRGBA(testFrame.Bounds())
			copy(cp.Pix, testFrame.Pix)
			return cp, nil, 320, 240, nil
		},
		CustomInput: recorder,
		CustomFileClipboardSetter: func(paths []string) error {
			stagedMu.Lock()
			stagedHostPaths = append([]string(nil), paths...)
			stagedMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	defer host.Stop()

	tap := startWireTapProxy(t, hostAddr)
	hostHost, hostPortStr, _ := net.SplitHostPort(tap.Addr())
	var tapPort int
	for i := 0; i < len(hostPortStr); i++ {
		tapPort = tapPort*10 + int(hostPortStr[i]-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cs, err := DialClient(ctx, ClientConfig{
		Host:                hostHost,
		Port:                tapPort,
		Password:            "QuantumSafeKey42",
		Transport:           "tcp",
		QualityMode:         "lossless",
		Resolution:          "1920x1080",
		DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cs.Close()
	if err := cs.SetSharedDriveDir(clientStageDir); err != nil {
		t.Fatalf("SetSharedDriveDir: %v", err)
	}

	// Product UI badge must never leak internal cipher/compression/SIMD jargon.
	badge := cs.DesktopProtocol()
	for _, forbidden := range []string{"AES", "GCM", "Zstd", "zstd", "SIMD", "CGO"} {
		if strings.Contains(badge, forbidden) {
			t.Fatalf("DesktopProtocol() leaked internal tech-stack jargon %q in %q", forbidden, badge)
		}
	}
	if !cs.RecordCompressionEnabled() {
		t.Fatal("expected ProtoCapZstdRecord to be negotiated and active")
	}
	if HasHardwareAESGCM() && cs.CipherSuite() != "AES-256-GCM" {
		t.Fatalf("expected hardware AES-256-GCM cipher on capable CPU, got %q", cs.CipherSuite())
	}

	// 1. Verify handshake ClientBanner fields ("client_name", "1920x1080", "lossless") never appeared in plaintext on C2S wire!
	c2sHandshake, _ := tap.SnapshotWire()
	for _, marker := range []string{"client_name", "1920x1080", "lossless", "quality_mode"} {
		if bytes.Contains(c2sHandshake, []byte(marker)) {
			t.Fatalf("plaintext ClientBanner field %q leaked on C2S handshake wire!", marker)
		}
	}

	// 2. Send a 32 KiB structured clipboard payload and verify both confidentiality and Zstd wire compression.
	tap.ResetCounters()
	clipMarker := "CONFIDENTIAL-CLIPBOARD-MARKER-778899-"
	largeClip := strings.Repeat(clipMarker, 900)
	if err := cs.SendClipboard(largeClip); err != nil {
		t.Fatalf("SendClipboard: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, _, _, gotClip := recorder.Snapshot()
		if gotClip == largeClip {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, _, _, gotClip := recorder.Snapshot(); gotClip != largeClip {
		t.Fatalf("host clipboard mismatch (got len=%d, want len=%d)", len(gotClip), len(largeClip))
	}
	c2sClip, _ := tap.SnapshotWire()
	if bytes.Contains(c2sClip, []byte("CONFIDENTIAL-CLIPBOARD")) {
		t.Fatal("plaintext clipboard content leaked on wire!")
	}
	if len(c2sClip) >= len(largeClip)/4 {
		t.Fatalf("expected Zstd record compression to shrink 32KB clipboard below 25%%, got wire=%d plain=%d", len(c2sClip), len(largeClip))
	}

	// 3. Test 900 KiB multi-chunk compressible VFS write + pipelined 4x256KiB read (zero Base64 + Zstd).
	tap.ResetCounters()
	vfsMarker := []byte("VFS-TOP-SECRET-DOCUMENT-BODY-445566-STRUCTURED-LINE\n")
	compressibleFile := bytes.Repeat(vfsMarker, 18000) // ~936 KiB (> 3 x 256 KiB chunks)
	wantHash := sha256.Sum256(compressibleFile)

	wr, err := cs.OpenWriter(ctx, "/pipeline_compressible.txt", protocol.WriteOptions{Perm: 0o600, Overwrite: true})
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	// Feed in 32 KiB slices (matching io.Copy behavior) to exercise 256 KiB write coalescing + 4-way pipeline.
	for off := 0; off < len(compressibleFile); off += 32 * 1024 {
		end := min(len(compressibleFile), off+32*1024)
		if _, wErr := wr.Write(compressibleFile[off:end]); wErr != nil {
			t.Fatalf("VFS Write at %d: %v", off, wErr)
		}
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("VFS Writer Close: %v", err)
	}

	rd, err := cs.OpenReader(ctx, "/pipeline_compressible.txt", 0)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	roundTrip, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil {
		t.Fatalf("VFS ReadAll: %v", err)
	}
	if sha256.Sum256(roundTrip) != wantHash {
		t.Fatalf("pipelined VFS compressible file SHA-256 mismatch (got %d bytes, want %d)", len(roundTrip), len(compressibleFile))
	}

	c2sVFS, s2cVFS := tap.SnapshotWire()
	b64Sample := []byte(base64.StdEncoding.EncodeToString(vfsMarker[:36]))
	for _, leak := range [][]byte{[]byte("VFS-TOP-SECRET"), b64Sample} {
		if bytes.Contains(c2sVFS, leak) || bytes.Contains(s2cVFS, leak) {
			t.Fatalf("VFS payload or Base64 sample %q leaked on wire!", string(leak))
		}
	}
	totalVFSWire := len(c2sVFS) + len(s2cVFS)
	if totalVFSWire >= len(compressibleFile)/5 {
		t.Fatalf("expected compressed binary VFS round-trip wire bytes < 20%% of single file size, got wire=%d file=%d",
			totalVFSWire, len(compressibleFile))
	}

	// 4. Test 820 KiB incompressible CSPRNG binary file across VFS + bidirectional File Clipboard (verifying 0 Base64 bloat).
	randomBlob := make([]byte, 820*1024)
	if _, err := io.ReadFull(rand.Reader, randomBlob); err != nil {
		t.Fatalf("rand.Reader: %v", err)
	}
	randHash := sha256.Sum256(randomBlob)

	tap.ResetCounters()
	wrRand, err := cs.OpenWriter(ctx, "/random.bin", protocol.WriteOptions{Perm: 0o600, Overwrite: true})
	if err != nil {
		t.Fatalf("OpenWriter random: %v", err)
	}
	if _, err := io.Copy(wrRand, bytes.NewReader(randomBlob)); err != nil {
		t.Fatalf("io.Copy random: %v", err)
	}
	if err := wrRand.Close(); err != nil {
		t.Fatalf("Close random: %v", err)
	}
	c2sRandWrite := int(tap.c2sTotal.Load())
	// Legacy Base64 would inflate 820 KiB to > 1,093 KiB (+33.3%). Binary envelope keeps total wire overhead < 2%!
	if c2sRandWrite > len(randomBlob)+16*1024 {
		t.Fatalf("expected zero-Base64 binary VFS write overhead < 16KB on 820KB random blob, got wire=%d raw=%d",
			c2sRandWrite, len(randomBlob))
	}

	rdRand, err := cs.OpenReader(ctx, "/random.bin", 0)
	if err != nil {
		t.Fatalf("OpenReader random: %v", err)
	}
	gotRand, err := io.ReadAll(rdRand)
	_ = rdRand.Close()
	if err != nil || sha256.Sum256(gotRand) != randHash {
		t.Fatalf("random binary VFS pipelined read mismatch (err=%v, len=%d)", err, len(gotRand))
	}

	// 5. Bidirectional File Clipboard with multi-chunk file (> 256 KiB) exercising 4x256KiB clipPullPrefetchWindow.
	localClipSrc := filepath.Join(t.TempDir(), "clip_bundle.bin")
	if err := os.WriteFile(localClipSrc, randomBlob, 0o600); err != nil {
		t.Fatalf("WriteFile clip_bundle: %v", err)
	}
	if _, err := cs.SendClipboardFiles([]string{localClipSrc}); err != nil {
		t.Fatalf("SendClipboardFiles: %v", err)
	}
	if !cs.WaitLatestClipFilesReady(ctx) {
		t.Fatal("timed out waiting for Host clipboard staging ready ack")
	}
	stagedMu.Lock()
	gotHostClip := append([]string(nil), stagedHostPaths...)
	stagedMu.Unlock()
	if len(gotHostClip) != 1 {
		t.Fatalf("expected 1 staged file on Host clipboard, got %v", gotHostClip)
	}
	hostStagedBytes, err := os.ReadFile(gotHostClip[0])
	if err != nil || sha256.Sum256(hostStagedBytes) != randHash {
		t.Fatalf("Host staged clipboard file hash mismatch: err=%v", err)
	}

	// Host -> Client File Clipboard direction
	doneFilesCh := make(chan []string, 1)
	cs.SetRemoteClipboardCallbacks(nil, func(files []string) {
		select {
		case doneFilesCh <- files:
		default:
		}
	})
	if _, err := host.OfferHostFilesToViewers([]string{localClipSrc}); err != nil {
		t.Fatalf("OfferHostFilesToViewers: %v", err)
	}
	select {
	case pulled := <-doneFilesCh:
		if len(pulled) != 1 {
			t.Fatalf("expected 1 pulled clipboard file on Client, got %v", pulled)
		}
		b, rErr := os.ReadFile(pulled[0])
		if rErr != nil || sha256.Sum256(b) != randHash {
			t.Fatalf("Client pulled clipboard file hash mismatch: err=%v", rErr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Host->Client pipelined clipboard pull")
	}
}

func TestMRDPRecordLayerTamperZipBombAndBackwardCompatibility(t *testing.T) {
	// 1. Zip-bomb varint guard: varint claiming 64 MiB (> 32 MiB maxEncryptedPayload) must fail before allocating 64 MiB.
	var bomb [16]byte
	n := binary.PutUvarint(bomb[:], uint64(maxEncryptedPayload+1024))
	if _, err := decompressPayloadZstd(bomb[:n+4], maxEncryptedPayload); err == nil {
		t.Fatal("expected decompressPayloadZstd to reject oversized uncompressed varint length")
	}

	// 2. Tampered AAD compression bit (`0x80`) and unnegotiated `msgFlagZstdCompressed` rejection -> MRDP-507.
	sRaw, cRaw := net.Pipe()
	defer sRaw.Close()
	defer cRaw.Close()

	var srvEnc *EncryptedConn
	srvErrCh := make(chan error, 1)
	go func() {
		ec, _, err := PerformServerHandshake(
			sRaw,
			ServerBanner{DeviceID: "111-222-333", Hostname: "srv", OS: "linux", Arch: "amd64", ProtoCaps: 0}, // Legacy V1 Server (no Zstd/AES/EncBanner)
			"Pass123456",
			true,
			1280,
			720,
		)
		srvEnc = ec
		srvErrCh <- err
	}()

	cliEnc, cliOut, err := PerformClientHandshake(
		cRaw,
		ClientBanner{ClientName: "cli", QualityMode: "auto", MaxFPS: 60, ProtoCaps: EffectiveProtoCaps()},
		"Pass123456",
	)
	if err != nil {
		t.Fatalf("ClientHandshake against legacy ProtoCaps=0 server failed: %v", err)
	}
	if sErr := <-srvErrCh; sErr != nil {
		t.Fatalf("ServerHandshake with ProtoCaps=0 failed: %v", sErr)
	}
	if cliOut.NegotiatedCap != 0 || cliEnc.CompressionEnabled() || cliEnc.CipherSuite() != "ChaCha20-Poly1305" {
		t.Fatalf("expected clean downgrade to ChaCha20-Poly1305 without Zstd against legacy server, got caps=0x%x cipher=%s zstd=%v",
			cliOut.NegotiatedCap, cliEnc.CipherSuite(), cliEnc.CompressionEnabled())
	}

	// Verify normal uncompressed record works across downgraded connection.
	errCh := make(chan error, 1)
	go func() {
		mt, pl, rErr := srvEnc.ReadMessage()
		if rErr != nil {
			errCh <- rErr
			return
		}
		if mt != MsgClipboard || string(pl) != "legacy-ok" {
			errCh <- errors.New("unexpected legacy payload")
			return
		}
		errCh <- nil
	}()
	if wErr := cliEnc.WriteMessage(MsgClipboard, []byte("legacy-ok")); wErr != nil {
		t.Fatalf("WriteMessage on downgraded conn: %v", wErr)
	}
	if rErr := <-errCh; rErr != nil {
		t.Fatalf("ReadMessage on downgraded conn: %v", rErr)
	}

	// Force-inject an unauthorized compressed record (`wireType = MsgClipboard | 0x80`) onto a non-Zstd session -> must fail with MRDP-507!
	go func() {
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:12], cliEnc.sendSeq)
		cliEnc.sendSeq++
		comp, _ := compressPayloadZstdInto([]byte(strings.Repeat("A", 256)), &cliEnc.txZstdBuf)
		var hdr [5]byte
		hdr[0] = MsgClipboard | msgFlagZstdCompressed
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(comp)))
		pkt := append([]byte(nil), hdr[:]...)
		pkt = cliEnc.send.Seal(pkt, nonce[:], comp, hdr[:])
		_ = writeFull(cRaw, pkt)
	}()
	_, _, zErr := srvEnc.ReadMessage()
	var protoErr *ProtocolError
	if !errors.As(zErr, &protoErr) || protoErr.Code != StatusAEADIntegrity {
		t.Fatalf("expected StatusAEADIntegrity (MRDP-507) on unnegotiated zstd flag, got %v", zErr)
	}
}

func TestMRLYV2RelaySignalingAndPortTunnelZeroPlaintextWireLeak(t *testing.T) {
	relay := NewRelayServer()
	rawRelayAddr, err := relay.Start("127.0.0.1:0", "top-secret-relay-tok")
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relay.Stop()

	// Tap 100% of WAN traffic entering/leaving the Relay Hub control & stream port.
	wanTap := startWireTapProxy(t, rawRelayAddr)
	tappedRelayAddr := wanTap.Addr()

	// 1. Register HostServer through the tapped WAN Relay port.
	testFrame := drawTestPatternFrame(256, 192, 12, 12, color.RGBA{R: 90, G: 200, B: 120, A: 255})
	host := NewHostServer()
	_, err = host.Start(HostConfig{
		BindAddr:            "relay-only",
		DeviceID:            "842-195-637",
		AccessPassword:      "HostSecretPass88",
		AllowInput:          true,
		DisableUDP:          true,
		DisableLANDiscovery: true,
		RelayAddr:           tappedRelayAddr,
		RelayToken:          "top-secret-relay-tok",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			cp := image.NewRGBA(testFrame.Bounds())
			copy(cp.Pix, testFrame.Pix)
			return cp, nil, 256, 192, nil
		},
		CustomInput: NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start(relay-only): %v", err)
	}
	defer host.Stop()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().RelayConnected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !host.Snapshot().RelayConnected {
		t.Fatalf("host failed to register via MRLY v2: %s", host.Snapshot().RelayError)
	}

	// 2. Query online devices (role 0x08) over MRLY v2 and verify online Device ID list is encrypted on WAN wire!
	wanTap.ResetCounters()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	qConn, err := performRelayHandshake(ctx, nil, tappedRelayAddr, "top-secret-relay-tok", relayRoleQueryDevices, "*")
	if err != nil {
		t.Fatalf("performRelayHandshake(QueryDevices): %v", err)
	}
	if _, ok := qConn.(*RelaySecureConn); !ok {
		_ = qConn.Close()
		t.Fatalf("expected *RelaySecureConn for MRLY v2 QueryDevices, got %T", qConn)
	}
	var qResp RelayQueryResponse
	if err := readLenPrefixedJSON(qConn, &qResp); err != nil {
		_ = qConn.Close()
		t.Fatalf("readLenPrefixedJSON(QueryDevices): %v", err)
	}
	_ = qConn.Close()
	if !qResp.OK || qResp.OnlineCount != 1 || len(qResp.OnlineDevices) != 1 || qResp.OnlineDevices[0] != "842-195-637" {
		t.Fatalf("unexpected RelayQueryResponse: %+v", qResp)
	}
	_, s2cQuery := wanTap.SnapshotWire()
	for _, leak := range []string{"842-195-637", "online_devices", "target_online"} {
		if bytes.Contains(s2cQuery, []byte(leak)) {
			t.Fatalf("MRLY v2 QueryDevices leaked plaintext %q on WAN wire!", leak)
		}
	}

	// 3. Start local TCP + UDP origin servers, expose them via PortTunnelManager through tappedRelayAddr,
	//    and verify ZERO plaintext leaks + high Zstd compression on the WAN tunnel hop!
	tcpOriginLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcpOriginLn: %v", err)
	}
	defer tcpOriginLn.Close()
	go func() {
		for {
			c, aErr := tcpOriginLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpOriginConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udpOriginConn: %v", err)
	}
	defer udpOriginConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rErr := udpOriginConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = udpOriginConn.WriteTo(buf[:n], addr)
		}
	}()

	wanTap.ResetCounters()
	ptm := NewPortTunnelManager()
	defer ptm.StopAll()

	tcpSnap, err := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name:        "Secret-Internal-HTTP-Origin",
		RelayAddr:   tappedRelayAddr,
		RelayToken:  "top-secret-relay-tok",
		Protocol:    "tcp",
		LocalTarget: tcpOriginLn.Addr().String(),
	})
	if err != nil {
		t.Fatalf("StartTunnel(tcp): %v", err)
	}
	udpSnap, err := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name:        "Secret-Internal-UDP-Telemetry",
		RelayAddr:   tappedRelayAddr,
		RelayToken:  "top-secret-relay-tok",
		Protocol:    "udp",
		LocalTarget: udpOriginConn.LocalAddr().String(),
	})
	if err != nil {
		t.Fatalf("StartTunnel(udp): %v", err)
	}

	// Verify tunnel registration metadata ("Secret-Internal-HTTP-Origin", "assigned_port") was encrypted!
	c2sReg, s2cReg := wanTap.SnapshotWire()
	for _, leak := range []string{"Secret-Internal-HTTP-Origin", "Secret-Internal-UDP-Telemetry", "assigned_port"} {
		if bytes.Contains(c2sReg, []byte(leak)) || bytes.Contains(s2cReg, []byte(leak)) {
			t.Fatalf("PortTunnel registration metadata %q leaked in plaintext on WAN hop!", leak)
		}
	}

	// Send 24 KiB compressible HTTP/Bearer payload through the public TCP port on RelayServer.
	wanTap.ResetCounters()
	relayHost, _, _ := net.SplitHostPort(rawRelayAddr)
	pubTCPTarget := net.JoinHostPort(relayHost, strings.Split(tcpSnap.PublicEndpoint, ":")[1])
	extTCP, err := net.DialTimeout("tcp", pubTCPTarget, 5*time.Second)
	if err != nil {
		t.Fatalf("dial public tunnel TCP %s: %v", pubTCPTarget, err)
	}
	defer extTCP.Close()

	tcpSecret := []byte(strings.Repeat("Authorization: Bearer TUNNEL-TCP-SECRET-TOKEN-998877\r\n", 450)) // ~24.3 KiB
	if err := writeFull(extTCP, tcpSecret); err != nil {
		t.Fatalf("extTCP write: %v", err)
	}
	echoedTCP := make([]byte, len(tcpSecret))
	_ = extTCP.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(extTCP, echoedTCP); err != nil {
		t.Fatalf("extTCP read echo: %v", err)
	}
	if !bytes.Equal(echoedTCP, tcpSecret) {
		t.Fatal("public TCP port tunnel echo payload mismatch")
	}

	// Send 4 KiB compressible telemetry datagram through the public UDP port on RelayServer.
	pubUDPTarget := net.JoinHostPort(relayHost, strings.Split(udpSnap.PublicEndpoint, ":")[1])
	extUDPAddr, _ := net.ResolveUDPAddr("udp", pubUDPTarget)
	extUDP, err := net.DialUDP("udp", nil, extUDPAddr)
	if err != nil {
		t.Fatalf("dial public tunnel UDP %s: %v", pubUDPTarget, err)
	}
	defer extUDP.Close()

	udpSecret := []byte(strings.Repeat("TUNNEL-UDP-SECRET-TELEMETRY-PAYLOAD-5544|", 100)) // ~4.1 KiB
	if _, err := extUDP.Write(udpSecret); err != nil {
		t.Fatalf("extUDP write: %v", err)
	}
	echoedUDP := make([]byte, len(udpSecret))
	_ = extUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(extUDP, echoedUDP); err != nil || !bytes.Equal(echoedUDP, udpSecret) {
		t.Fatalf("public UDP port tunnel echo failed: err=%v", err)
	}

	c2sTun, s2cTun := wanTap.SnapshotWire()
	for _, leak := range []string{"TUNNEL-TCP-SECRET-TOKEN", "Authorization: Bearer", "TUNNEL-UDP-SECRET-TELEMETRY"} {
		if bytes.Contains(c2sTun, []byte(leak)) || bytes.Contains(s2cTun, []byte(leak)) {
			t.Fatalf("WAN hop between myterm and RelayServer leaked plaintext tunnel traffic %q!", leak)
		}
	}
	// Round-trip of 24.3 KiB TCP + 4.1 KiB UDP = ~56.8 KiB uncompressed across both WAN directions;
	// Zstd inside RelaySecureConn must compress total WAN bytes well below 25%!
	totalTunWAN := len(c2sTun) + len(s2cTun)
	rawBidirectional := 2 * (len(tcpSecret) + len(udpSecret))
	if totalTunWAN >= rawBidirectional/4 {
		t.Fatalf("expected MRLY v2 Zstd tunnel compression < 25%% of raw bidirectional bytes, got wan=%d raw=%d",
			totalTunWAN, rawBidirectional)
	}

	// 4. Test P2P candidate exchange + 0x02 TCP Relay fallback cutover (verifying candidate IPs are encrypted
	//    on WAN and unwrapRelayRawConn cleanly hands off to inner MRDP v1 E2EE without leftover byte corruption).
	wanTap.ResetCounters()
	// Force UDP P2P punch timeout -> 0x02 fallback by disabling UDP on HostServer while allowing ConnectP2P on Client.
	csRelay, err := DialClient(ctx, ClientConfig{
		DeviceID:            "842-195-637",
		RelayAddr:           tappedRelayAddr,
		RelayToken:          "top-secret-relay-tok",
		Password:            "HostSecretPass88",
		DisableP2P:          false, // Exercises role 0x04 ConnectP2P -> 0x02 fallback cutover!
		DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient via ConnectP2P -> 0x02 TCP Relay fallback cutover failed: %v", err)
	}
	defer csRelay.Close()

	for time.Now().Before(time.Now().Add(4 * time.Second)) {
		if csRelay.FrameSeq() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if csRelay.FrameSeq() < 1 {
		t.Fatal("did not receive MRDP desktop frame after MRLY v2 -> 0x02 raw splice cutover")
	}
	c2sP2P, s2cP2P := wanTap.SnapshotWire()
	if bytes.Contains(c2sP2P, []byte("udp_addrs")) || bytes.Contains(s2cP2P, []byte("udp_addrs")) {
		t.Fatal("P2P candidate JSON (`udp_addrs`) leaked in plaintext on MRLY v2 WAN wire!")
	}
}

func TestMRLYMixedVersionInteroperabilityWithLegacyV1C11Host(t *testing.T) {
	const relayTok = "mixed-c11-compat-token"
	const devID = "651309428"

	relay := NewRelayServer()
	relayAddr, err := relay.Start("127.0.0.1:0", relayTok)
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relay.Stop()

	// Helper speaking pure legacy MRLY v1 (matching C11 `mydeskd`: no 0x40 bit, legacy HMAC, 1-byte 0x01 reply).
	dialLegacyMRLYV1 := func(role uint8, id string) (net.Conn, error) {
		c, dErr := net.DialTimeout("tcp", relayAddr, 5*time.Second)
		if dErr != nil {
			return nil, dErr
		}
		var greet [7]byte
		copy(greet[0:6], relayWireMagic)
		greet[6] = role
		if err := writeFull(c, greet[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		var chal [16]byte
		if _, err := io.ReadFull(c, chal[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		mac := computeRelayTokenMAC(relayTok, chal, role, id)
		req := make([]byte, 1+len(id)+32)
		req[0] = byte(len(id)) // Neither 0x80 nor 0x40 set, identical to C11 mydeskd!
		copy(req[1:1+len(id)], id)
		copy(req[1+len(id):], mac[:])
		if err := writeFull(c, req); err != nil {
			_ = c.Close()
			return nil, err
		}
		var st [1]byte
		if _, err := io.ReadFull(c, st[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		if st[0] != relayStatusOK {
			_ = c.Close()
			return nil, errors.New("legacy MRLY v1 status != OK")
		}
		return c, nil
	}

	ctrlConn, err := dialLegacyMRLYV1(relayRoleRegisterHost, devID)
	if err != nil {
		t.Fatalf("legacy C11-style RegisterHost failed on upgraded RelayServer: %v", err)
	}
	defer ctrlConn.Close()

	srvDone := make(chan error, 1)
	go func() {
		var tag [1]byte
		if _, rErr := io.ReadFull(ctrlConn, tag[:]); rErr != nil {
			srvDone <- rErr
			return
		}
		if tag[0] != relayCtrlWakeP2P {
			srvDone <- errors.New("expected relayCtrlWakeP2P on legacy host control conn")
			return
		}
		var sid [16]byte
		if _, rErr := io.ReadFull(ctrlConn, sid[:]); rErr != nil {
			srvDone <- rErr
			return
		}
		var offer p2pCandidateBundle
		if rErr := readLenPrefixedJSON(ctrlConn, &offer); rErr != nil {
			srvDone <- rErr
			return
		}
		dataConn, dErr := dialLegacyMRLYV1(relayRoleAcceptP2P, hex.EncodeToString(sid[:]))
		if dErr != nil {
			srvDone <- dErr
			return
		}
		defer dataConn.Close()

		// Reply with empty UDP candidates to force immediate 0x02 TCP Relay fallback splice.
		if wErr := writeLenPrefixedJSON(dataConn, p2pCandidateBundle{UDPAddrs: nil}); wErr != nil {
			srvDone <- wErr
			return
		}
		var dec [1]byte
		if _, rErr := io.ReadFull(dataConn, dec[:]); rErr != nil || dec[0] != p2pCommitFallbackTCP {
			srvDone <- errors.New("expected p2pCommitFallbackTCP on legacy AcceptP2P conn")
			return
		}
		// Run legacy MRDP v1 ServerHandshake (`ProtoCaps: 0`) directly over the spliced TCP tunnel!
		encSrv, _, hErr := PerformServerHandshake(
			dataConn,
			ServerBanner{DeviceID: "651-309-428", Hostname: "mydeskd-c11", OS: "linux", Arch: "amd64", ProtoCaps: 0},
			"C11DaemonPass",
			true,
			800,
			600,
		)
		if hErr != nil {
			srvDone <- hErr
			return
		}
		mt, pl, mErr := encSrv.ReadMessage()
		if mErr != nil || mt != MsgClipboard || string(pl) != "hello-c11-daemon" {
			srvDone <- errors.New("failed to receive MRDP message on legacy C11 host after MRLY v2/v1 hybrid splice")
			return
		}
		srvDone <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// Upgraded MRLY v2 Client connects via DialSmartThroughRelay to the legacy MRLY v1 C11 Host!
	tunConn, mode, err := DialSmartThroughRelay(ctx, nil, relayAddr, relayTok, devID, false)
	if err != nil {
		t.Fatalf("DialSmartThroughRelay (v2 client -> v1 C11 host): %v", err)
	}
	defer tunConn.Close()
	if mode != TransportTCPRelay {
		t.Fatalf("expected TransportTCPRelay fallback, got %s", mode)
	}

	encCli, out, err := PerformClientHandshake(
		tunConn,
		ClientBanner{ClientName: "myterm-v2", ProtoCaps: EffectiveProtoCaps()},
		"C11DaemonPass",
	)
	if err != nil {
		t.Fatalf("PerformClientHandshake over hybrid v2/v1 relay splice failed: %v", err)
	}
	if out.NegotiatedCap != 0 {
		t.Fatalf("expected NegotiatedCap == 0 with C11 daemon, got 0x%x", out.NegotiatedCap)
	}
	if err := encCli.WriteMessage(MsgClipboard, []byte("hello-c11-daemon")); err != nil {
		t.Fatalf("encCli.WriteMessage: %v", err)
	}
	if sErr := <-srvDone; sErr != nil {
		t.Fatalf("legacy C11 host side failed: %v", sErr)
	}
}
