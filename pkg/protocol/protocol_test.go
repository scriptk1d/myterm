package protocol_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestSchemaAndURIParsing(t *testing.T) {
	reg := protocol.NewDefaultRegistry()
	udpDriver, ok := reg.DriverByScheme("udp-mcast")
	if !ok {
		t.Fatal("expected udp-mcast scheme to be registered")
	}

	scheme, cfg, err := protocol.ParseURI("udp-mcast://239.255.0.1:5500?multicast_ttl=4&multicast_loop=true")
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if scheme != "udp-mcast" {
		t.Fatalf("unexpected scheme %q", scheme)
	}
	cfg["mode"] = "multicast"

	schema := udpDriver.Schema()
	norm, err := schema.ValidateAndNormalize(cfg)
	if err != nil {
		t.Fatalf("ValidateAndNormalize failed: %v", err)
	}
	if norm.String("host") != "239.255.0.1" || norm.Int("port") != 5500 || norm.Int("multicast_ttl") != 4 {
		t.Fatalf("unexpected normalized config: %+v", norm)
	}

	// Out-of-bounds TTL should fail validation when mode == "multicast" (VisibleWhen active).
	bad := cfg.Clone()
	bad["multicast_ttl"] = 999
	if _, err := schema.ValidateAndNormalize(bad); err == nil {
		t.Fatal("expected out-of-range multicast_ttl validation error")
	}

	// Out-of-bounds multicast_ttl should be ignored when mode == "unicast" (VisibleWhen inactive).
	hidden := cfg.Clone()
	hidden["mode"] = "unicast"
	hidden["multicast_ttl"] = 999
	if _, err := schema.ValidateAndNormalize(hidden); err != nil {
		t.Fatalf("hidden field should not fail range check: %v", err)
	}
}

func TestRawTCPMultiClientServerAndStreamTap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	reg := protocol.NewDefaultRegistry()

	// 1. Start Raw TCP Server on ephemeral port (0).
	srvSess, err := reg.OpenURI(ctx, "tcp-listen://127.0.0.1:0?max_peers=8")
	if err != nil {
		t.Fatalf("open tcp-listen failed: %v", err)
	}
	defer srvSess.Close()

	srv := srvSess.(protocol.ServerSession)
	srvPkt := srvSess.(protocol.PacketSession)
	listenAddr := srv.ListenAddr()

	// Drain initial "listening" system event.
	firstEvt, err := srvPkt.RecvFrame(ctx)
	if err != nil || firstEvt.Direction != protocol.DirSystem {
		t.Fatalf("expected listening DirSystem frame, got %+v (err=%v)", firstEvt, err)
	}

	// 2. Connect two Raw TCP Clients.
	c1Sess, err := reg.OpenURI(ctx, "tcp://"+listenAddr+"?nodelay=true")
	if err != nil {
		t.Fatalf("open client 1 failed: %v", err)
	}
	defer c1Sess.Close()

	c2Sess, err := reg.OpenURI(ctx, "tcp://"+listenAddr+"?nodelay=true")
	if err != nil {
		t.Fatalf("open client 2 failed: %v", err)
	}
	defer c2Sess.Close()

	// Attach a Tap observer on Client 1 (simulating Hex Spy panel running beside VT terminal).
	var tapMu sync.Mutex
	var tapped []protocol.Frame
	unsub := c1Sess.Tap(func(f protocol.Frame) {
		tapMu.Lock()
		tapped = append(tapped, f)
		tapMu.Unlock()
	})
	defer unsub()

	// Wait until server sees 2 connected peers.
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.Peers()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	peers := srv.Peers()
	if len(peers) != 2 {
		t.Fatalf("expected 2 peers on server, got %d", len(peers))
	}

	// 3. Client 1 writes via StreamSession.Write (as MyGo terminal.View does).
	c1Stream := c1Sess.(protocol.StreamSession)
	msgFromC1 := []byte{0xAA, 0x55, 0x01, 0x1B, 0xFF} // Binary bytes including 0x1B ESC!
	if _, err := c1Stream.Write(msgFromC1); err != nil {
		t.Fatalf("c1 Write failed: %v", err)
	}

	// Server receives binary frame intact via RecvFrame.
	var rxFromC1 protocol.Frame
	for {
		f, err := srvPkt.RecvFrame(ctx)
		if err != nil {
			t.Fatalf("srv RecvFrame failed: %v", err)
		}
		if f.Direction == protocol.DirRX {
			rxFromC1 = f
			break
		}
	}
	if !bytes.Equal(rxFromC1.Payload, msgFromC1) {
		t.Fatalf("binary payload corrupted: got %x, want %x", rxFromC1.Payload, msgFromC1)
	}

	// 4. Server broadcasts a frame to BOTH clients simultaneously.
	bcastPayload := []byte("BROADCAST-PING")
	if err := srvPkt.SendFrame(ctx, bcastPayload, protocol.SendOptions{Broadcast: true}); err != nil {
		t.Fatalf("server broadcast failed: %v", err)
	}

	// Verify Client 1 receives via StreamSession.Read AND Client 2 receives via PacketSession.RecvFrame!
	readBuf := make([]byte, 64)
	n, err := c1Stream.Read(readBuf)
	if err != nil || !bytes.Equal(readBuf[:n], bcastPayload) {
		t.Fatalf("c1 Stream.Read got %q (err=%v), want %q", readBuf[:n], err, bcastPayload)
	}

	c2Pkt := c2Sess.(protocol.PacketSession)
	f2, err := c2Pkt.RecvFrame(ctx)
	if err != nil || !bytes.Equal(f2.Payload, bcastPayload) {
		t.Fatalf("c2 RecvFrame got %q (err=%v), want %q", f2.Payload, err, bcastPayload)
	}

	// Verify Tap captured both TX and RX on Client 1.
	var tapCount int
	tapDeadline := time.Now().Add(500 * time.Millisecond)
	for {
		tapMu.Lock()
		tapCount = len(tapped)
		tapMu.Unlock()
		if tapCount >= 2 || time.Now().After(tapDeadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tapCount < 2 {
		t.Fatalf("expected Tap to capture at least 2 frames (TX + RX), got %d", tapCount)
	}
}

func TestChainedTransportSOCKS5AndTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverTLS, clientTLS := mustSelfSignedTLS(t)
	reg := protocol.NewDefaultRegistry()

	// 1. Start Raw TCP Server wrapped in TLSTransportMiddleware!
	tlsSrvSess, err := reg.OpenURI(ctx, "tcp-listen://127.0.0.1:0",
		protocol.WithMiddlewares(protocol.TLSMiddleware(serverTLS)),
	)
	if err != nil {
		t.Fatalf("open TLS server failed: %v", err)
	}
	defer tlsSrvSess.Close()
	tlsTargetAddr := tlsSrvSess.(protocol.ServerSession).ListenAddr()

	// 2. Start a minimal local SOCKS5 proxy server in-process.
	socksAddr, closeSocks := startMockSOCKS5Proxy(t)
	defer closeSocks()

	// 3. Open Raw TCP Client chained through Direct -> SOCKS5 -> TLS!
	chainedClient, err := reg.OpenURI(ctx, "tcp://"+tlsTargetAddr,
		protocol.WithMiddlewares(
			protocol.SOCKS5Middleware(socksAddr, &protocol.SOCKS5Auth{Username: "ops", Password: "secret"}),
			protocol.TLSMiddleware(clientTLS),
		),
	)
	if err != nil {
		t.Fatalf("open chained SOCKS5+TLS client failed: %v", err)
	}
	defer chainedClient.Close()

	// Send and verify payload over the SOCKS5 -> TLS -> RawTCP pipeline.
	want := []byte("CHAINED-TUNNEL-OK")
	if err := chainedClient.(protocol.PacketSession).SendFrame(ctx, want, protocol.SendOptions{}); err != nil {
		t.Fatalf("chained SendFrame failed: %v", err)
	}

	srvPkt := tlsSrvSess.(protocol.PacketSession)
	for {
		f, err := srvPkt.RecvFrame(ctx)
		if err != nil {
			t.Fatalf("TLS server RecvFrame failed: %v", err)
		}
		if f.Direction == protocol.DirRX {
			if !bytes.Equal(f.Payload, want) {
				t.Fatalf("payload mismatch: got %q, want %q", f.Payload, want)
			}
			break
		}
	}
}

func TestRawUDPUnicastAndListenPeerTracking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	reg := protocol.NewDefaultRegistry()

	srvSess, err := reg.OpenURI(ctx, "udp-listen://127.0.0.1:0")
	if err != nil {
		t.Fatalf("open udp-listen failed: %v", err)
	}
	defer srvSess.Close()

	srvAddr := srvSess.(protocol.ServerSession).ListenAddr()
	srvPkt := srvSess.(protocol.PacketSession)

	cliSess, err := reg.OpenURI(ctx, "udp://"+srvAddr)
	if err != nil {
		t.Fatalf("open udp client failed: %v", err)
	}
	defer cliSess.Close()
	cliPkt := cliSess.(protocol.PacketSession)

	// Send two distinct datagrams and verify exact datagram boundary preservation (no coalescing!).
	d1 := []byte{0x01, 0x02, 0x03}
	d2 := []byte{0x04, 0x05, 0x06, 0x07}
	if err := cliPkt.SendFrame(ctx, d1, protocol.SendOptions{}); err != nil {
		t.Fatalf("udp send d1: %v", err)
	}
	if err := cliPkt.SendFrame(ctx, d2, protocol.SendOptions{}); err != nil {
		t.Fatalf("udp send d2: %v", err)
	}

	var got [][]byte
	for len(got) < 2 {
		f, err := srvPkt.RecvFrame(ctx)
		if err != nil {
			t.Fatalf("udp srv RecvFrame: %v", err)
		}
		if f.Direction == protocol.DirRX {
			got = append(got, f.Payload)
		}
	}
	if !bytes.Equal(got[0], d1) || !bytes.Equal(got[1], d2) {
		t.Fatalf("UDP datagram boundaries not preserved: got %x and %x", got[0], got[1])
	}

	// Reply back from UDP server to tracked peer ID.
	peers := srvSess.(protocol.ServerSession).Peers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 tracked UDP peer, got %d", len(peers))
	}
	reply := []byte("UDP-ACK")
	if err := srvPkt.SendFrame(ctx, reply, protocol.SendOptions{TargetPeerID: peers[0].ID}); err != nil {
		t.Fatalf("udp server reply failed: %v", err)
	}

	ackFrame, err := cliPkt.RecvFrame(ctx)
	if err != nil || !bytes.Equal(ackFrame.Payload, reply) {
		t.Fatalf("udp client RecvFrame got %q (err=%v), want %q", ackFrame.Payload, err, reply)
	}
}

// --- Test Helpers ---

func mustSelfSignedTLS(t *testing.T) (serverCfg, clientCfg *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
		&tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

func startMockSOCKS5Proxy(t *testing.T) (addr string, shutdown func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleSOCKS5Conn(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x02})

	var authVer [2]byte
	if _, err := io.ReadFull(c, authVer[:]); err != nil {
		return
	}
	user := make([]byte, authVer[1])
	_, _ = io.ReadFull(c, user)
	var pLen [1]byte
	_, _ = io.ReadFull(c, pLen[:])
	pass := make([]byte, pLen[0])
	_, _ = io.ReadFull(c, pass)
	if string(user) != "ops" || string(pass) != "secret" {
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		_, _ = io.ReadFull(c, ip[:])
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		_, _ = io.ReadFull(c, dlen[:])
		dom := make([]byte, dlen[0])
		_, _ = io.ReadFull(c, dom)
		host = string(dom)
	}
	var portBuf [2]byte
	_, _ = io.ReadFull(c, portBuf[:])
	port := binary.BigEndian.Uint16(portBuf[:])

	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	go func() { _, _ = io.Copy(target, c) }()
	_, _ = io.Copy(c, target)
}
