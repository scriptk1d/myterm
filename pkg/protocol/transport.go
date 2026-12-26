/**
 * @file transport.go
 * @brief Composable transport middlewares: SOCKS5 proxy, TLS 1.2+ wrapper, and SSH Jump Host chaining.
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	defaultTCPKeepAlivePeriod = 10 * time.Second
	defaultTCPUserTimeout     = 15 * time.Second
)

// TransportDialer abstracts low-level stream and packet network creation.
// By chaining TransportMiddlewares (e.g. Direct -> SOCKS5/SSH-Jump -> TLS),
// any protocol driver (FTP, Raw TCP, Serial, WebSocket) can transparently
// run over multi-hop tunnels without opening local listening ports.
type TransportDialer interface {
	Name() string
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	ListenStream(ctx context.Context, network, addr string) (net.Listener, error)
	ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error)
}

// PacketTransportDialer is optionally implemented by transports that can dial packet streams (e.g. UDP over a tunnel).
type PacketTransportDialer interface {
	DialPacketContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// IsDirectTransport reports whether t is nil or a bare host-native DirectTransport
// with no proxy, tunnel, or middleware layered on top.
func IsDirectTransport(t TransportDialer) bool {
	if t == nil {
		return true
	}
	_, ok := t.(*DirectTransport)
	return ok
}

// TransportMiddleware wraps an upstream TransportDialer with an additional protocol layer.
type TransportMiddleware func(next TransportDialer) TransportDialer

// ChainTransport composes a base TransportDialer with zero or more middlewares in order.
// Example: ChainTransport(NewDirectTransport(opts), SOCKS5Middleware(...), TLSMiddleware(...))
// dials Direct -> SOCKS5 -> TLS.
func ChainTransport(base TransportDialer, middlewares ...TransportMiddleware) TransportDialer {
	if base == nil {
		base = NewDirectTransport(DirectOptions{})
	}
	curr := base
	for _, mw := range middlewares {
		if mw != nil {
			curr = mw(curr)
		}
	}
	return curr
}

// DirectOptions configures native OS socket options for DirectTransport.
type DirectOptions struct {
	Timeout     time.Duration
	KeepAlive   time.Duration
	LocalAddr   string // Optional local IP or IP:Port to bind before dialing
	NoDelay     *bool  // TCP_NODELAY (default true when nil)
	ReadBuffer  int    // SO_RCVBUF in bytes (0 = OS default)
	WriteBuffer int    // SO_SNDBUF in bytes (0 = OS default)
}

// DirectTransport uses the host OS network stack directly.
type DirectTransport struct {
	opts DirectOptions
}

// NewDirectTransport creates a host-native TransportDialer.
func NewDirectTransport(opts DirectOptions) *DirectTransport {
	return &DirectTransport{opts: opts}
}

func (d *DirectTransport) Name() string { return "direct" }

func (d *DirectTransport) effectiveKeepAlive() time.Duration {
	if d.opts.KeepAlive == 0 {
		return defaultTCPKeepAlivePeriod
	}
	return d.opts.KeepAlive
}

func (d *DirectTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ka := d.effectiveKeepAlive()
	dialer := net.Dialer{
		Timeout:   d.opts.Timeout,
		KeepAlive: ka,
	}
	if d.opts.LocalAddr != "" {
		laddr, err := resolveLocalAddr(network, d.opts.LocalAddr)
		if err != nil {
			return nil, fmt.Errorf("direct transport local_addr: %w", err)
		}
		dialer.LocalAddr = laddr
	}

	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	d.tuneConn(conn)
	return conn, nil
}

func (d *DirectTransport) ListenStream(ctx context.Context, network, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		KeepAlive: d.effectiveKeepAlive(),
	}
	return lc.Listen(ctx, network, addr)
}

func (d *DirectTransport) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		if d.opts.ReadBuffer > 0 {
			_ = uc.SetReadBuffer(d.opts.ReadBuffer)
		}
		if d.opts.WriteBuffer > 0 {
			_ = uc.SetWriteBuffer(d.opts.WriteBuffer)
		}
	}
	return pc, nil
}

func (d *DirectTransport) tuneConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		noDelay := true
		if d.opts.NoDelay != nil {
			noDelay = *d.opts.NoDelay
		}
		_ = tc.SetNoDelay(noDelay)
		ka := d.effectiveKeepAlive()
		if ka > 0 {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(ka)
			tunePlatformTCPDeadPeer(tc, defaultTCPUserTimeout)
		}
		if d.opts.ReadBuffer > 0 {
			_ = tc.SetReadBuffer(d.opts.ReadBuffer)
		}
		if d.opts.WriteBuffer > 0 {
			_ = tc.SetWriteBuffer(d.opts.WriteBuffer)
		}
	}
}

func resolveLocalAddr(network, raw string) (net.Addr, error) {
	switch network {
	case "udp", "udp4", "udp6":
		if _, _, err := net.SplitHostPort(raw); err != nil {
			raw = net.JoinHostPort(raw, "0")
		}
		return net.ResolveUDPAddr(network, raw)
	default:
		if _, _, err := net.SplitHostPort(raw); err != nil {
			raw = net.JoinHostPort(raw, "0")
		}
		return net.ResolveTCPAddr(network, raw)
	}
}

// --- TLS Transport Middleware (Client & Server TLS/mTLS Layer) ---

// TLSMiddleware wraps stream connections and listeners in crypto/tls.
func TLSMiddleware(cfg *tls.Config) TransportMiddleware {
	return func(next TransportDialer) TransportDialer {
		baseCfg := cfg
		if baseCfg == nil {
			baseCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		return &tlsTransport{next: next, cfg: baseCfg}
	}
}

type tlsTransport struct {
	next TransportDialer
	cfg  *tls.Config
}

func (t *tlsTransport) Name() string { return t.next.Name() + "+tls" }

func (t *tlsTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := t.next.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfgCopy := t.cfg.Clone()
	if cfgCopy.ServerName == "" && !cfgCopy.InsecureSkipVerify {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr == nil {
			cfgCopy.ServerName = host
		} else {
			cfgCopy.ServerName = addr
		}
	}
	tlsConn := tls.Client(rawConn, cfgCopy)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		abortNetConnImmediate(rawConn)
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return tlsConn, nil
}

func (t *tlsTransport) ListenStream(ctx context.Context, network, addr string) (net.Listener, error) {
	ln, err := t.next.ListenStream(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, t.cfg.Clone()), nil
}

func (t *tlsTransport) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	return nil, fmt.Errorf("tls transport does not wrap raw PacketConn directly (use QUIC/DTLS driver): %w", ErrUnsupportedFeature)
}

// --- Pure-Go SOCKS5 Transport Middleware (RFC 1928 & RFC 1929) ---

// SOCKS5Auth holds optional username/password credentials for a SOCKS5 proxy.
type SOCKS5Auth struct {
	Username string
	Password string
}

// SOCKS5Middleware routes TCP stream connections through a SOCKS5 proxy over next.DialContext.
func SOCKS5Middleware(proxyAddr string, auth *SOCKS5Auth) TransportMiddleware {
	return func(next TransportDialer) TransportDialer {
		return &socks5Transport{
			next:      next,
			proxyAddr: proxyAddr,
			auth:      auth,
		}
	}
}

type socks5Transport struct {
	next      TransportDialer
	proxyAddr string
	auth      *SOCKS5Auth
}

func (s *socks5Transport) Name() string { return s.next.Name() + "+socks5" }

func (s *socks5Transport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5 middleware supports tcp streams, got %q: %w", network, ErrUnsupportedFeature)
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5 target addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5 invalid port %q", portStr)
	}

	conn, err := s.next.DialContext(ctx, "tcp", s.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial proxy %s: %w", s.proxyAddr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	if err := s.handshake(conn, host, uint16(port)); err != nil {
		abortNetConnImmediate(conn)
		return nil, err
	}
	return conn, nil
}

func (s *socks5Transport) handshake(conn net.Conn, host string, port uint16) error {
	// 1. Greeting: version 5, offer NoAuth (0x00) and optionally UserPass (0x02).
	var greeting []byte
	if s.auth != nil && s.auth.Username != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 write greeting: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5 read method: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected version %d", methodResp[0])
	}

	switch methodResp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		// RFC 1929 Username/Password sub-negotiation.
		if s.auth == nil {
			return errors.New("socks5 proxy requested username/password auth, none provided")
		}
		uLen, pLen := len(s.auth.Username), len(s.auth.Password)
		if uLen > 255 || pLen > 255 {
			return errors.New("socks5 credentials exceed 255 bytes")
		}
		authReq := make([]byte, 0, 3+uLen+pLen)
		authReq = append(authReq, 0x01, byte(uLen))
		authReq = append(authReq, s.auth.Username...)
		authReq = append(authReq, byte(pLen))
		authReq = append(authReq, s.auth.Password...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 write auth: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 read auth: %w", err)
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 authentication rejected")
		}
	default:
		return fmt.Errorf("socks5 unsupported auth method 0x%02x", methodResp[1])
	}

	// 2. CONNECT request (cmd = 0x01).
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5 domain name exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 write connect: %w", err)
	}

	// 3. Read reply header + bound address.
	var respHdr [4]byte
	if _, err := io.ReadFull(conn, respHdr[:]); err != nil {
		return fmt.Errorf("socks5 read connect reply: %w", err)
	}
	if respHdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with code 0x%02x", respHdr[1])
	}

	var skipLen int
	switch respHdr[3] {
	case 0x01: // IPv4 + 2-byte port
		skipLen = 4 + 2
	case 0x04: // IPv6 + 2-byte port
		skipLen = 16 + 2
	case 0x03: // Domain length byte + domain + 2-byte port
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return fmt.Errorf("socks5 read bound domain len: %w", err)
		}
		skipLen = int(dLen[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown address type 0x%02x", respHdr[3])
	}

	discard := make([]byte, skipLen)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return fmt.Errorf("socks5 read bound addr: %w", err)
	}
	return nil
}

func (s *socks5Transport) ListenStream(ctx context.Context, network, addr string) (net.Listener, error) {
	return nil, fmt.Errorf("socks5 BIND listener not supported: %w", ErrUnsupportedFeature)
}

func (s *socks5Transport) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	return nil, fmt.Errorf("socks5 UDP ASSOCIATE not enabled: %w", ErrUnsupportedFeature)
}

// --- Custom Tunnel Adapter (Bridges x/crypto/ssh Client or Custom Jump Transports) ---

// TunnelHooks adapts any established session (such as golang.org/x/crypto/ssh.Client)
// into a chainable TransportMiddleware.
type TunnelHooks struct {
	LayerName    string
	DialStream   func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenStream func(ctx context.Context, network, addr string) (net.Listener, error)
}

// TunnelMiddleware creates a TransportMiddleware backed by custom dial/listen hooks (e.g. SSH ProxyJump).
func TunnelMiddleware(hooks TunnelHooks) TransportMiddleware {
	return func(next TransportDialer) TransportDialer {
		name := hooks.LayerName
		if name == "" {
			name = "tunnel"
		}
		return &customTunnelTransport{next: next, name: name, hooks: hooks}
	}
}

type customTunnelTransport struct {
	next  TransportDialer
	name  string
	hooks TunnelHooks
}

func (c *customTunnelTransport) Name() string { return c.next.Name() + "+" + c.name }

func (c *customTunnelTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if c.hooks.DialStream == nil {
		return nil, ErrUnsupportedFeature
	}
	return c.hooks.DialStream(ctx, network, addr)
}

func (c *customTunnelTransport) ListenStream(ctx context.Context, network, addr string) (net.Listener, error) {
	if c.hooks.ListenStream == nil {
		return nil, ErrUnsupportedFeature
	}
	return c.hooks.ListenStream(ctx, network, addr)
}

func (c *customTunnelTransport) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	return nil, ErrUnsupportedFeature
}
