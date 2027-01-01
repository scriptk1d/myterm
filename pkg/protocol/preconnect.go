/**
 * @file preconnect.go
 * @brief Upstream HTTP CONNECT / SOCKS5 proxy URI middleware, Wake-on-LAN Magic Packet sender,
 *        and TCP/UDP Port-Knocking pre-connect sequence runner.
 * @ingroup protocol
 */
package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sshconfig"
)

// CustomProxyMiddlewareResolver resolves a custom-scheme proxy URI (e.g. ssh-bm://<id>, chain://<id>)
// into a composable TransportMiddleware that layers cleanly on top of `next`.
type CustomProxyMiddlewareResolver func(rawURI string) (TransportMiddleware, error)

// CustomProxyDialerResolver resolves a custom-scheme proxy URI (e.g. wg://<profile-id>)
// into a TransportDialer.
type CustomProxyDialerResolver func(rawURI string) (TransportDialer, error)

var (
	customProxyDialersMu sync.RWMutex
	customProxyDialers   = map[string]CustomProxyDialerResolver{}
	customProxyMWs       = map[string]CustomProxyMiddlewareResolver{}
)

// RegisterCustomProxyMiddleware registers a composable TransportMiddleware resolver for a custom proxy scheme.
func RegisterCustomProxyMiddleware(scheme string, resolver CustomProxyMiddlewareResolver) {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s == "" || resolver == nil {
		return
	}
	customProxyDialersMu.Lock()
	customProxyMWs[s] = resolver
	customProxyDialersMu.Unlock()
}

// RegisterCustomProxyDialer registers a resolver for a custom proxy URI scheme such as "wg" or "wireguard".
func RegisterCustomProxyDialer(scheme string, resolver CustomProxyDialerResolver) {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s == "" || resolver == nil {
		return
	}
	customProxyDialersMu.Lock()
	customProxyDialers[s] = resolver
	customProxyDialersMu.Unlock()
}

func resolveCustomProxyMiddleware(scheme, rawURI string) (TransportMiddleware, bool, error) {
	customProxyDialersMu.RLock()
	fn, ok := customProxyMWs[strings.ToLower(strings.TrimSpace(scheme))]
	customProxyDialersMu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	mw, err := fn(rawURI)
	return mw, true, err
}

func resolveCustomProxyDialer(scheme, rawURI string) (TransportDialer, bool, error) {
	customProxyDialersMu.RLock()
	fn, ok := customProxyDialers[strings.ToLower(strings.TrimSpace(scheme))]
	customProxyDialersMu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	d, err := fn(rawURI)
	return d, true, err
}

// CommonNetworkPreConnectFields returns standardized Schema fields for upstream proxy (`proxy_url`),
// Wake-on-LAN (`wol_mac`, `wol_bcast`), and Port Knocking (`port_knock`) shared across network drivers.
func CommonNetworkPreConnectFields() []FieldSpec {
	return []FieldSpec{
		{
			Key:         "proxy_url",
			Label:       "Upstream Proxy (SOCKS5 / HTTP CONNECT, Optional)",
			Group:       "Network",
			Placeholder: "socks5://127.0.0.1:1080 or http://user:pass@proxy.corp:8080",
			Type:        FieldString,
		},
		{
			Key:         "wol_mac",
			Label:       "Wake-on-LAN Target MAC (Optional)",
			Group:       "Network",
			Placeholder: "AA:BB:CC:DD:EE:FF",
			Type:        FieldString,
		},
		{
			Key:         "wol_bcast",
			Label:       "Wake-on-LAN Broadcast / Relay Endpoint (Optional)",
			Group:       "Network",
			Placeholder: "255.255.255.255:9",
			Type:        FieldString,
		},
		{
			Key:         "port_knock",
			Label:       "Port Knocking Sequence Before Dial (Optional)",
			Group:       "Network",
			Placeholder: "7000,8000:udp,9000:tcp",
			Type:        FieldString,
		},
	}
}

// HTTPConnectMiddleware routes TCP stream connections through an HTTP/1.1 `CONNECT` proxy over `next.DialContext`.
func HTTPConnectMiddleware(proxyAddr string, auth *SOCKS5Auth) TransportMiddleware {
	return func(next TransportDialer) TransportDialer {
		return &httpConnectTransport{
			next:      next,
			proxyAddr: proxyAddr,
			auth:      auth,
		}
	}
}

type httpConnectTransport struct {
	next      TransportDialer
	proxyAddr string
	auth      *SOCKS5Auth
}

func (h *httpConnectTransport) Name() string { return h.next.Name() + "+http-connect" }

func (h *httpConnectTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("http-connect middleware supports tcp streams, got %q: %w", network, ErrUnsupportedFeature)
	}
	if strings.ContainsAny(addr, "\r\n\x00") {
		return nil, fmt.Errorf("http-connect destination %q contains control characters", addr)
	}
	conn, err := h.next.DialContext(ctx, "tcp", h.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("http-connect dial proxy %s: %w", h.proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: myterm/1.18.0\r\nProxy-Connection: Keep-Alive\r\n", addr, addr)
	if h.auth != nil && (h.auth.Username != "" || h.auth.Password != "") {
		cred := base64.StdEncoding.EncodeToString([]byte(h.auth.Username + ":" + h.auth.Password))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http-connect write request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http-connect read response: %w", err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("http-connect proxy rejected %s with HTTP %d (%s)", addr, resp.StatusCode, resp.Status)
	}

	if buffered := br.Buffered(); buffered > 0 {
		peeked, _ := br.Peek(buffered)
		cp := append([]byte(nil), peeked...)
		return &bufferedPrefixConn{Conn: conn, prefix: cp}, nil
	}
	return conn, nil
}

func (h *httpConnectTransport) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, fmt.Errorf("http-connect listener not supported: %w", ErrUnsupportedFeature)
}

func (h *httpConnectTransport) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, fmt.Errorf("http-connect packet socket not supported: %w", ErrUnsupportedFeature)
}

type bufferedPrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *bufferedPrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// ChainProxyMiddlewares parses one or more ordered proxy/tunnel URIs (comma- or pipe-separated,
// e.g. "wg://office,ssh://user@10.66.66.2:22" or "wg://office|socks5://10.66.66.2:1080")
// into composable TransportMiddleware layers applied sequentially from left to right.
func ChainProxyMiddlewares(rawSpec string) ([]TransportMiddleware, error) {
	trimmed := strings.TrimSpace(rawSpec)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "direct") {
		return nil, nil
	}
	parts := splitProxyChainSpec(trimmed)
	mws := make([]TransportMiddleware, 0, len(parts))
	for idx, part := range parts {
		if idx > 0 {
			probe := part
			if !strings.Contains(probe, "://") {
				probe = "socks5://" + probe
			}
			if u, uErr := url.Parse(probe); uErr == nil {
				sc := strings.ToLower(strings.TrimSpace(u.Scheme))
				if _, hasMW, _ := resolveCustomProxyMiddleware(sc, probe); !hasMW {
					if _, hasDialer, _ := resolveCustomProxyDialer(sc, probe); hasDialer {
						return nil, fmt.Errorf("non-composable proxy scheme %q cannot follow preceding hop %q (place %s:// as the first hop)", sc, parts[idx-1], sc)
					}
				}
			}
		}
		mw, err := ProxyURIMiddleware(part)
		if err != nil {
			return nil, err
		}
		if mw != nil {
			mws = append(mws, mw)
		}
	}
	return mws, nil
}

func splitProxyChainSpec(raw string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range raw {
		if r == ',' || r == '|' {
			if tok := strings.TrimSpace(cur.String()); tok != "" {
				out = append(out, tok)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		out = append(out, tok)
	}
	return out
}

// ProxyURIMiddleware parses an upstream proxy URL (`socks5://[user:pass@]host:port`, `socks5h://...`,
// `http://[user:pass@]host:port`, `ssh://[user[:pass]@]host:port`, `wg://<id-or-name>`, `ssh-bm://<id>`,
// or `chain://<id>`) into a composable `TransportMiddleware`.
func ProxyURIMiddleware(rawProxyURL string) (TransportMiddleware, error) {
	return proxyURIMiddlewareInternal(rawProxyURL, true)
}

// ProxyURIMiddlewareDirect parses an upstream proxy URL without performing OpenSSH config
// or saved-bookmark alias expansion on ssh:// hosts (used internally to prevent recursion).
func ProxyURIMiddlewareDirect(rawProxyURL string) (TransportMiddleware, error) {
	return proxyURIMiddlewareInternal(rawProxyURL, false)
}

func proxyURIMiddlewareInternal(rawProxyURL string, allowAliasLookup bool) (TransportMiddleware, error) {
	trimmed := strings.TrimSpace(rawProxyURL)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "direct") {
		return nil, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "socks5://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy_url %q: %w", rawProxyURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, fmt.Errorf("proxy_url %q missing host", rawProxyURL)
	}
	var auth *SOCKS5Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &SOCKS5Auth{
			Username: u.User.Username(),
			Password: pw,
		}
	}
	switch scheme {
	case "socks5", "socks5h", "socks":
		if port == "" {
			port = "1080"
		}
		return SOCKS5Middleware(net.JoinHostPort(host, port), auth), nil
	case "http", "http-connect":
		if port == "" {
			port = "8080"
		}
		return HTTPConnectMiddleware(net.JoinHostPort(host, port), auth), nil
	case "ssh":
		if allowAliasLookup {
			// 1. Resolve OpenSSH ~/.ssh/config Host aliases (including multi-hop ProxyJump chains).
			if resolved := sshconfig.ResolveProxyJumpFromFile(trimmed, ""); resolved != "" && resolved != trimmed {
				hops := splitProxyChainSpec(resolved)
				if len(hops) > 0 {
					mws := make([]TransportMiddleware, 0, len(hops))
					for _, h := range hops {
						if !strings.Contains(h, "://") {
							h = "ssh://" + h
						}
						subMW, subErr := proxyURIMiddlewareInternal(h, false)
						if subErr != nil {
							return nil, subErr
						}
						if subMW != nil {
							mws = append(mws, subMW)
						}
					}
					if len(mws) == 1 {
						return mws[0], nil
					}
					if len(mws) > 1 {
						return func(base TransportDialer) TransportDialer {
							return ChainTransport(base, mws...)
						}, nil
					}
				}
			}
			// 2. Fallback: if host is an alias matching a saved SSH bookmark (e.g. imported from a custom sshconfig file),
			// resolve it via the registered ssh-bm:// middleware without recursion.
			if net.ParseIP(host) == nil {
				if bmMW, found, bmErr := resolveCustomProxyMiddleware("ssh-bm", "ssh-bm://"+host); found && bmErr == nil && bmMW != nil {
					return bmMW, nil
				}
			}
		}
		if port == "" {
			port = "22"
		}
		return sshProxyURIMiddleware(u, net.JoinHostPort(host, port)), nil
	default:
		if customMW, found, mErr := resolveCustomProxyMiddleware(scheme, trimmed); found {
			if mErr != nil {
				return nil, mErr
			}
			return customMW, nil
		}
		if customDialer, found, rErr := resolveCustomProxyDialer(scheme, trimmed); found {
			if rErr != nil {
				return nil, rErr
			}
			return func(next TransportDialer) TransportDialer {
				if next != nil && !IsDirectTransport(next) {
					return &rejectedChainDialer{
						name: next.Name() + "+" + scheme,
						err:  fmt.Errorf("non-composable proxy scheme %q cannot tunnel over preceding transport %q", scheme, next.Name()),
					}
				}
				return customDialer
			}, nil
		}
		return nil, fmt.Errorf("unsupported proxy_url scheme %q (use socks5://, http://, ssh://, wg://, ssh-bm://, or chain://)", u.Scheme)
	}
}

func sshProxyURIMiddleware(u *url.URL, hopAddr string) TransportMiddleware {
	return func(next TransportDialer) TransportDialer {
		return &sshProxyTransport{
			next:    next,
			u:       u,
			hopAddr: hopAddr,
		}
	}
}

type sshProxyTransport struct {
	next    TransportDialer
	u       *url.URL
	hopAddr string
}

func (s *sshProxyTransport) Name() string { return s.next.Name() + "+ssh(" + s.hopAddr + ")" }

func (s *sshProxyTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	hopCfg := ConfigMap{
		"user":            "root",
		"auth_method":     "auto",
		"connect_timeout": 15 * time.Second,
	}
	if s.u.User != nil {
		if un := s.u.User.Username(); un != "" {
			hopCfg["user"] = un
		}
		if pw, hasPw := s.u.User.Password(); hasPw {
			hopCfg["password"] = pw
		}
	}
	for k, vals := range s.u.Query() {
		if len(vals) == 0 || vals[0] == "" {
			continue
		}
		v := vals[0]
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "auth_method", "key_path", "passphrase", "cert_path", "totp_secret", "identity_agent", "keyring_id", "host_key_policy":
			hopCfg[strings.ToLower(strings.TrimSpace(k))] = v
		case "private_key_path":
			hopCfg["key_path"] = v
		case "connect_timeout":
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				hopCfg["connect_timeout"] = d
			} else if sec, err := strconv.Atoi(v); err == nil && sec > 0 {
				hopCfg["connect_timeout"] = time.Duration(sec) * time.Second
			}
		}
	}
	sshCfg, closer, err := buildSSHClientConfigWithAgentCloser(ctx, hopCfg.String("user")+"@"+s.hopAddr, hopCfg, nil)
	if closer != nil {
		defer closer.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("ssh proxy %s config: %w", s.hopAddr, err)
	}
	cli, rawC, err := dialSSHClientOverTransport(ctx, s.next, s.hopAddr, sshCfg)
	if err != nil {
		return nil, fmt.Errorf("ssh proxy dial %s: %w", s.hopAddr, err)
	}
	conn, err := cli.DialContext(ctx, network, addr)
	if err != nil {
		_ = cli.Close()
		_ = rawC.Close()
		return nil, fmt.Errorf("ssh proxy tunnel %s -> %s: %w", s.hopAddr, addr, err)
	}
	return &ownedSSHTunnelConn{Conn: newSSHDeadlineConn(conn, nil), cli: cli, raw: rawC}, nil
}

func (s *sshProxyTransport) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, fmt.Errorf("ssh proxy listener not supported: %w", ErrUnsupportedFeature)
}

func (s *sshProxyTransport) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, fmt.Errorf("ssh proxy packet socket not supported: %w", ErrUnsupportedFeature)
}

type ownedSSHTunnelConn struct {
	net.Conn
	cli interface{ Close() error }
	raw net.Conn
}

func (c *ownedSSHTunnelConn) Close() error {
	err := c.Conn.Close()
	if c.cli != nil {
		_ = c.cli.Close()
	}
	if c.raw != nil {
		_ = c.raw.Close()
	}
	return err
}

// BuildWakeOnLANPacket constructs the 102-byte IEEE Wake-on-LAN Magic Packet (`6 x 0xFF` + `16 x 6-byte MAC`).
func BuildWakeOnLANPacket(macStr string) ([]byte, error) {
	clean := strings.TrimSpace(macStr)
	var hexOnly strings.Builder
	for _, r := range clean {
		if r == ':' || r == '-' || r == '.' || r == ' ' {
			continue
		}
		hexOnly.WriteRune(r)
	}
	if hexOnly.Len() != 12 {
		return nil, fmt.Errorf("wol: invalid MAC address %q (expected 6 hex octets)", macStr)
	}
	macBytes, err := hex.DecodeString(hexOnly.String())
	if err != nil || len(macBytes) != 6 {
		return nil, fmt.Errorf("wol: invalid MAC address %q: %w", macStr, err)
	}
	pkt := make([]byte, 6+16*6)
	for i := 0; i < 6; i++ {
		pkt[i] = 0xff
	}
	for rep := 0; rep < 16; rep++ {
		copy(pkt[6+rep*6:], macBytes)
	}
	return pkt, nil
}

// SendWakeOnLAN transmits a 102-byte UDP Wake-on-LAN Magic Packet to `broadcastAddr` (default `255.255.255.255:9`).
func SendWakeOnLAN(macStr, broadcastAddr string) error {
	pkt, err := BuildWakeOnLANPacket(macStr)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(broadcastAddr)
	if target == "" {
		target = "255.255.255.255:9"
	} else if _, _, sErr := net.SplitHostPort(target); sErr != nil {
		target = net.JoinHostPort(target, "9")
	}
	raddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return fmt.Errorf("wol resolve %s: %w", target, err)
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return fmt.Errorf("wol socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.WriteToUDP(pkt, raddr); err != nil {
		return fmt.Errorf("wol send %s: %w", target, err)
	}
	return nil
}

// RunPortKnockSequence executes an ordered comma-separated port-knocking sequence against `host`
// (for example `"7001,8002:udp,9003:tcp"`) before initiating the primary connection.
func RunPortKnockSequence(ctx context.Context, host, knockSpec string) error {
	h := strings.TrimSpace(host)
	spec := strings.TrimSpace(knockSpec)
	if h == "" || spec == "" {
		return nil
	}
	steps := strings.Split(spec, ",")
	for idx, rawStep := range steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		token := strings.TrimSpace(rawStep)
		if token == "" {
			continue
		}
		proto := "tcp"
		portPart := token
		if colon := strings.IndexByte(token, ':'); colon > 0 {
			portPart = strings.TrimSpace(token[:colon])
			pSpec := strings.ToLower(strings.TrimSpace(token[colon+1:]))
			if pSpec == "udp" || pSpec == "tcp" {
				proto = pSpec
			} else {
				return fmt.Errorf("port_knock: unsupported protocol %q in %q", pSpec, token)
			}
		}
		portNum, err := strconv.Atoi(portPart)
		if err != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("port_knock: invalid port %q", token)
		}
		addr := net.JoinHostPort(h, strconv.Itoa(portNum))
		if proto == "udp" {
			uConn, dErr := net.DialTimeout("udp", addr, 350*time.Millisecond)
			if dErr == nil {
				_, _ = uConn.Write([]byte{0x00})
				_ = uConn.Close()
			}
		} else {
			kCtx, cancel := context.WithTimeout(ctx, 180*time.Millisecond)
			var d net.Dialer
			c, dErr := d.DialContext(kCtx, "tcp", addr)
			cancel()
			if dErr == nil && c != nil {
				_ = c.Close()
			}
		}
		if idx+1 < len(steps) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(35 * time.Millisecond):
			}
		}
	}
	return nil
}

// RunPreConnectHooksIfConfigured triggers Wake-on-LAN and/or Port Knocking when `wol_mac` or `port_knock` are present in `cfg`.
func RunPreConnectHooksIfConfigured(ctx context.Context, cfg ConfigMap) error {
	if wolMAC := strings.TrimSpace(cfg.String("wol_mac")); wolMAC != "" {
		if err := SendWakeOnLAN(wolMAC, cfg.String("wol_bcast")); err != nil {
			return err
		}
	}
	if knock := strings.TrimSpace(cfg.String("port_knock")); knock != "" {
		host := strings.TrimSpace(cfg.String("host"))
		if err := RunPortKnockSequence(ctx, host, knock); err != nil {
			return err
		}
	}
	return nil
}

type rejectedChainDialer struct {
	name string
	err  error
}

func (r *rejectedChainDialer) Name() string { return r.name }
func (r *rejectedChainDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, r.err
}
func (r *rejectedChainDialer) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, r.err
}
func (r *rejectedChainDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, r.err
}
