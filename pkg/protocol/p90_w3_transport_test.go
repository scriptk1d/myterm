// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file p90_w3_transport_test.go
 * @brief Race-checked integration tests for composable protocol-over-tunnel transports
 *        (ChainProxyMiddlewares, IsDirectTransport, WebSocket over req.Transport, multi-hop wg:// -> socks5://).
 * @ingroup protocol
 */
package protocol_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

type recordingTransport struct {
	name  string
	calls atomic.Int64
	last  atomic.Value // string
	base  net.Dialer
}

func (r *recordingTransport) Name() string { return r.name }

func (r *recordingTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	r.calls.Add(1)
	r.last.Store(network + ":" + addr)
	return r.base.DialContext(ctx, network, addr)
}

func (r *recordingTransport) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (r *recordingTransport) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func TestIsDirectTransport(t *testing.T) {
	if !protocol.IsDirectTransport(nil) {
		t.Fatal("expected nil transport to be treated as direct")
	}
	direct := protocol.NewDirectTransport(protocol.DirectOptions{})
	if !protocol.IsDirectTransport(direct) {
		t.Fatal("expected bare DirectTransport to be direct")
	}
	wrapped := protocol.ChainTransport(direct, protocol.SOCKS5Middleware("127.0.0.1:1080", nil))
	if protocol.IsDirectTransport(wrapped) {
		t.Fatal("expected SOCKS5-wrapped transport not to be direct")
	}
}

func TestChainProxyMiddlewares_MultiHopOrder(t *testing.T) {
	var wgCalls atomic.Int64
	var secondCalls atomic.Int64

	// Start a loopback TCP echo server as the target.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	protocol.RegisterCustomProxyDialer("wgtest3", func(rawURI string) (protocol.TransportDialer, error) {
		return &recordingFuncTransport{
			name: "wgtest3(" + rawURI + ")",
			dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				wgCalls.Add(1)
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}, nil
	})
	protocol.RegisterCustomProxyMiddleware("hop2test3", func(rawURI string) (protocol.TransportMiddleware, error) {
		return func(next protocol.TransportDialer) protocol.TransportDialer {
			return &recordingFuncTransport{
				name: next.Name() + "+hop2(" + rawURI + ")",
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					secondCalls.Add(1)
					return next.DialContext(ctx, network, addr)
				},
			}
		}, nil
	})

	mws, err := protocol.ChainProxyMiddlewares("wgtest3://wgc-89994,hop2test3://bastion")
	if err != nil {
		t.Fatalf("ChainProxyMiddlewares: %v", err)
	}
	if len(mws) != 2 {
		t.Fatalf("expected 2 middlewares, got %d", len(mws))
	}

	chained := protocol.ChainTransport(protocol.NewDirectTransport(protocol.DirectOptions{}), mws...)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := chained.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("chained dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping-w3")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping-w3" {
		t.Fatalf("unexpected echo: %q", string(buf))
	}
	if wgCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("expected both hops called once, got wg=%d hop2=%d", wgCalls.Load(), secondCalls.Load())
	}
}

type recordingFuncTransport struct {
	name string
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (r *recordingFuncTransport) Name() string { return r.name }
func (r *recordingFuncTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return r.dial(ctx, network, addr)
}
func (r *recordingFuncTransport) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}
func (r *recordingFuncTransport) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func TestDriversHonorTransport_WS_TCP_VNC_RDP_MyDesk(t *testing.T) {
	// 1. WebSocket over custom TransportDialer
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ws: %v", err)
	}
	defer wsLn.Close()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, aErr := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if aErr != nil {
				return
			}
			defer c.Close(websocket.StatusNormalClosure, "")
			msgType, data, rErr := c.Read(r.Context())
			if rErr == nil {
				_ = c.Write(r.Context(), msgType, data)
			}
		}),
	}
	go srv.Serve(wsLn)
	defer srv.Close()

	reg := protocol.NewDefaultRegistry()
	mydesk.RegisterMyDeskDriver(reg)
	_ = reg.Register(remotedesk.NewVNCDriver())
	_ = reg.Register(remotedesk.NewRDPDriver())

	wsRec := &recordingTransport{name: "ws-rec"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsSess, err := reg.OpenURI(ctx, "ws://"+wsLn.Addr().String()+"/ws", protocol.WithTransport(wsRec))
	if err != nil {
		t.Fatalf("ws open over transport: %v", err)
	}
	_ = wsSess.Close()
	if wsRec.calls.Load() == 0 {
		t.Fatal("WebSocketDriver bypassed req.Transport.DialContext")
	}

	// 2. MyDesk over URI query proxy_url=wgtest-md://wgc-89994 (even without explicit WithTransport!)
	var mdWGCalls atomic.Int64
	protocol.RegisterCustomProxyDialer("wgmd3", func(rawURI string) (protocol.TransportDialer, error) {
		return &recordingFuncTransport{
			name: "wgmd3(" + rawURI + ")",
			dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				mdWGCalls.Add(1)
				return nil, &net.OpError{Op: "dial", Net: network, Err: context.DeadlineExceeded}
			},
		}, nil
	})
	_, _ = reg.OpenURI(ctx, "mydesk://:1234567890@10.66.66.4:21119?max_fps=60&proxy_url=wgmd3%3A%2F%2Fwgc-89994&quality_mode=auto&resolution=native&transport=auto&view_only=false")
	if mdWGCalls.Load() == 0 {
		t.Fatal("MyDeskDriver did not dial through URI query proxy_url=wgmd3://wgc-89994")
	}

	// 3. VNC & RDP dial strictly through req.Transport.DialContext
	vncRec := &recordingTransport{name: "vnc-rec"}
	failCtx, failCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer failCancel()
	_, _ = reg.OpenURI(failCtx, "vnc://127.0.0.1:1", protocol.WithTransport(vncRec))
	if vncRec.calls.Load() == 0 {
		t.Fatal("VNCDriver bypassed req.Transport.DialContext")
	}

	rdpRec := &recordingTransport{name: "rdp-rec"}
	_, _ = reg.OpenURI(failCtx, "rdp://user:pass@127.0.0.1:1", protocol.WithTransport(rdpRec))
	if rdpRec.calls.Load() == 0 {
		t.Fatal("RDPDriver bypassed req.Transport.DialContext")
	}

	// 4. RawTCP dials strictly through req.Transport.DialContext
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		c, aErr := tcpLn.Accept()
		if aErr == nil {
			defer c.Close()
			_ = json.NewEncoder(c).Encode(map[string]string{"ok": "1"})
		}
	}()
	tcpRec := &recordingTransport{name: "tcp-rec"}
	tcpSess, err := reg.OpenURI(ctx, "tcp://"+tcpLn.Addr().String(), protocol.WithTransport(tcpRec))
	if err != nil {
		t.Fatalf("raw tcp open over transport: %v", err)
	}
	_ = tcpSess.Close()
	if tcpRec.calls.Load() == 0 || !strings.Contains(tcpRec.last.Load().(string), tcpLn.Addr().String()) {
		t.Fatalf("RawTCPDriver bypassed req.Transport.DialContext (calls=%d)", tcpRec.calls.Load())
	}
}
