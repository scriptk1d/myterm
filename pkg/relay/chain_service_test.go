package relay_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
)

func TestMultiHopForwardingChainAutoProxyAndWSListener(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// 1. Target TCP echo backend
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write([]byte("ECHO:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	mgr := relay.NewManager(protocol.NewDefaultRegistry(), nil, nil)
	defer mgr.StopAll()

	// 2. Hop 2: WebSocket + SOCKS5 upstream tunnel node (`ws` listener + `socks5` handler with auth)
	hop2, err := mgr.AddAndStartChainService(ctx, relay.ChainServiceConfig{
		Name:         "Hop-2 WS+SOCKS5",
		ListenerType: "ws",
		ListenAddr:   "127.0.0.1:0",
		WSPath:       "/tunnel",
		HandlerType:  "socks5",
		AuthUser:     "ops",
		AuthPass:     "secret2",
	})
	if err != nil {
		t.Fatalf("start hop2 ws+socks5: %v", err)
	}
	hop2Addr := hop2.Snapshot().ActualAddr

	// 3. Hop 1: Dual-stack Auto Proxy (`tcp` listener + `auto` handler with auth) chained into Hop 2 over `socks5+ws://`!
	hop1, err := mgr.AddAndStartChainService(ctx, relay.ChainServiceConfig{
		Name:         "Hop-1 Auto Proxy",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "auto",
		AuthUser:     "edge",
		AuthPass:     "secret1",
		Hops: []relay.ChainHopConfig{
			{
				Nodes:    []string{fmt.Sprintf("socks5+ws://ops:secret2@%s/tunnel", hop2Addr)},
				Strategy: relay.StrategyFIFO,
			},
		},
	})
	if err != nil {
		t.Fatalf("start hop1 auto proxy: %v", err)
	}
	hop1Addr := hop1.Snapshot().ActualAddr

	// 4. Entrance Service: Port Forwarder (`tcp` -> echoLn) chaining through Hop 1 via HTTP CONNECT!
	entrance, err := mgr.AddAndStartChainService(ctx, relay.ChainServiceConfig{
		Name:         "Entrance Multi-Hop Port Forward",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "tcp",
		Forwarder: relay.ForwarderConfig{
			Targets:  []string{echoLn.Addr().String()},
			Strategy: relay.StrategyRound,
		},
		Hops: []relay.ChainHopConfig{
			{
				// Deliberately place a dead node first to verify hop-level FIFO automatic failover too!
				Nodes:    []string{"http://127.0.0.1:1", fmt.Sprintf("http://edge:secret1@%s", hop1Addr)},
				Strategy: relay.StrategyFIFO,
			},
		},
	})
	if err != nil {
		t.Fatalf("start entrance forwarder: %v", err)
	}

	// Connect plain TCP client to Entrance -> traverses Hop 1 (HTTP CONNECT) -> Hop 2 (SOCKS5 over WS) -> echoLn!
	cli, err := net.DialTimeout("tcp", entrance.Snapshot().ActualAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial entrance: %v", err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("MULTI-HOP-OK")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, err := cli.Read(reply)
	if err != nil {
		t.Fatalf("read chained reply: %v", err)
	}
	if string(reply[:n]) != "ECHO:MULTI-HOP-OK" {
		t.Fatalf("unexpected multi-hop reply %q", string(reply[:n]))
	}

	// 5. Verify Hop 1's `auto` handler ALSO accepts SOCKS5 directly on the exact same port!
	s5Cli, err := net.DialTimeout("tcp", hop1Addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s5Cli.Close()
	// SOCKS5 greeting with user/pass (0x02)
	_, _ = s5Cli.Write([]byte{0x05, 0x01, 0x02})
	var mResp [2]byte
	if _, err := io.ReadFull(s5Cli, mResp[:]); err != nil || mResp[1] != 0x02 {
		t.Fatalf("expected socks5 auth method 0x02 on auto port, got %v (err=%v)", mResp, err)
	}
	// RFC 1929 user="edge", pass="secret1"
	authPkt := []byte{0x01, 4, 'e', 'd', 'g', 'e', 7, 's', 'e', 'c', 'r', 'e', 't', '1'}
	_, _ = s5Cli.Write(authPkt)
	var aResp [2]byte
	if _, err := io.ReadFull(s5Cli, aResp[:]); err != nil || aResp[1] != 0x00 {
		t.Fatalf("expected socks5 auth success, got %v (err=%v)", aResp, err)
	}
	// SOCKS5 CONNECT to echoLn
	host, portStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var portNum uint16
	fmt.Sscanf(portStr, "%d", &portNum)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(host).To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], portNum)
	req = append(req, pb[:]...)
	_, _ = s5Cli.Write(req)
	var cResp [10]byte
	if _, err := io.ReadFull(s5Cli, cResp[:]); err != nil || cResp[1] != 0x00 {
		t.Fatalf("expected socks5 connect success on auto port, got %v (err=%v)", cResp, err)
	}
	_, _ = s5Cli.Write([]byte("AUTO-SOCKS5"))
	rn, err := bufio.NewReader(s5Cli).Read(reply)
	if err != nil || string(reply[:rn]) != "ECHO:AUTO-SOCKS5" {
		t.Fatalf("unexpected auto-socks5 reply %q (err=%v)", string(reply[:rn]), err)
	}
}

func TestForwarderRoundRobinAndFIFOFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startTaggedBackend := func(tag string) (net.Listener, *atomic.Int32) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hits := &atomic.Int32{}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				_, _ = c.Write([]byte(tag))
				_ = c.Close()
			}
		}()
		return ln, hits
	}

	b1, hits1 := startTaggedBackend("NODE-1")
	defer b1.Close()
	b2, hits2 := startTaggedBackend("NODE-2")
	defer b2.Close()

	mgr := relay.NewManager(protocol.NewDefaultRegistry(), nil, nil)
	defer mgr.StopAll()

	rrSvc, err := mgr.AddAndStartChainService(ctx, relay.ChainServiceConfig{
		Name:         "RR Forwarder",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "tcp",
		Forwarder: relay.ForwarderConfig{
			Targets:  []string{b1.Addr().String(), b2.Addr().String()},
			Strategy: relay.StrategyRound,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var seen []string
	for i := 0; i < 4; i++ {
		c, err := net.DialTimeout("tcp", rrSvc.Snapshot().ActualAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(c)
		_ = c.Close()
		seen = append(seen, string(raw))
	}
	if hits1.Load() != 2 || hits2.Load() != 2 {
		t.Fatalf("expected round-robin 2+2 distribution, got node1=%d node2=%d (%v)", hits1.Load(), hits2.Load(), seen)
	}

	// Shut down Node-1 and verify FIFO fails over cleanly to Node-2!
	_ = b1.Close()
	fifoSvc, err := mgr.AddAndStartChainService(ctx, relay.ChainServiceConfig{
		Name:         "FIFO Failover Forwarder",
		ListenerType: "tcp",
		ListenAddr:   "127.0.0.1:0",
		HandlerType:  "tcp",
		Forwarder: relay.ForwarderConfig{
			Targets:     []string{b1.Addr().String(), b2.Addr().String()},
			Strategy:    relay.StrategyFIFO,
			MaxFails:    1,
			FailTimeout: 30 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", fifoSvc.Snapshot().ActualAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.EqualFold(string(raw), "NODE-2") {
		t.Fatalf("expected automatic failover to NODE-2, got %q", string(raw))
	}
}
