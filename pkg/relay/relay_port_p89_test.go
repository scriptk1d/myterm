// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestChainServiceSOCKS5AndHTTPAuthAndBoundaries(t *testing.T) {
	// Start local echo TCP backend.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	mgr := NewManager(nil, nil, nil)
	defer mgr.StopAll()

	// 1. Authenticated auto (SOCKS5 + HTTP) listener.
	cs, err := mgr.AddAndStartChainService(context.Background(), ChainServiceConfig{
		ID:           "p89-auto-auth",
		Name:         "P89 Auth Auto",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "auto",
		AuthUser:     "admin",
		AuthPass:     "s3cret",
		DialTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("start chain service: %v", err)
	}
	listenAddr := cs.Snapshot().ActualAddr

	// HTTP CONNECT without Proxy-Authorization must return 407.
	cHTTP, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("dial http: %v", err)
	}
	_ = cHTTP.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cHTTP.Write([]byte("CONNECT " + echoLn.Addr().String() + " HTTP/1.1\r\nHost: " + echoLn.Addr().String() + "\r\n\r\n"))
	respBuf := make([]byte, 512)
	n, _ := cHTTP.Read(respBuf)
	_ = cHTTP.Close()
	if !strings.Contains(string(respBuf[:n]), "407") {
		t.Fatalf("expected 407 Proxy Authentication Required, got %q", string(respBuf[:n]))
	}

	// SOCKS5 wrong user/pass must return auth failure (0x01).
	cS5, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	_ = cS5.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cS5.Write([]byte{0x05, 0x01, 0x02}) // version 5, 1 method, user/pass
	var methodResp [2]byte
	if _, err := io.ReadFull(cS5, methodResp[:]); err != nil || methodResp[1] != 0x02 {
		_ = cS5.Close()
		t.Fatalf("expected method 0x02, got %v err=%v", methodResp, err)
	}
	_, _ = cS5.Write([]byte{0x01, 0x03, 'b', 'a', 'd', 0x03, 'p', 'w', 'd'})
	var authResp [2]byte
	if _, err := io.ReadFull(cS5, authResp[:]); err != nil || authResp[1] == 0x00 {
		_ = cS5.Close()
		t.Fatalf("expected auth rejection, got %v err=%v", authResp, err)
	}
	_ = cS5.Close()

	// Truncated SOCKS5 header must close cleanly.
	cTrunc, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err == nil {
		_, _ = cTrunc.Write([]byte{0x05})
		_ = cTrunc.Close()
	}

	// 2. Unauthenticated TCP port forwarder with round-robin strategy.
	fwd, err := mgr.AddAndStartChainService(context.Background(), ChainServiceConfig{
		ID:           "p89-tcp-fwd",
		Name:         "P89 TCP Fwd",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "tcp",
		Forwarder: ForwarderConfig{
			Targets:  []string{echoLn.Addr().String()},
			Strategy: StrategyRound,
		},
		DialTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("start tcp fwd: %v", err)
	}
	cFwd, err := net.DialTimeout("tcp", fwd.Snapshot().ActualAddr, time.Second)
	if err != nil {
		t.Fatalf("dial fwd: %v", err)
	}
	_ = cFwd.SetDeadline(time.Now().Add(2 * time.Second))
	msg := []byte("hello-p89-chain-echo")
	_, _ = cFwd.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cFwd, got); err != nil || !bytes.Equal(got, msg) {
		_ = cFwd.Close()
		t.Fatalf("echo mismatch: got %q err=%v", got, err)
	}
	_ = cFwd.Close()
}

func FuzzChainServiceAutoListenerWire(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00})
	f.Add([]byte{0x05, 0x01, 0x02, 0x01, 0x00, 0x00})
	f.Add([]byte("CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	f.Add([]byte{0x04, 0x01, 0x00, 0x50})
	f.Add(bytes.Repeat([]byte{0xff}, 128))

	mgr := NewManager(nil, nil, nil)
	defer mgr.StopAll()
	cs, err := mgr.AddAndStartChainService(context.Background(), ChainServiceConfig{
		ID:           "p89-fuzz-auto",
		Name:         "Fuzz Auto",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "auto",
		DialTimeout:  100 * time.Millisecond,
	})
	if err != nil {
		f.Fatalf("start fuzz listener: %v", err)
	}
	addr := cs.Snapshot().ActualAddr

	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 512 {
			payload = payload[:512]
		}
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(60 * time.Millisecond))
		_, _ = c.Write(payload)
		var buf [64]byte
		_, _ = c.Read(buf[:])
		_ = c.Close()
	})
}
