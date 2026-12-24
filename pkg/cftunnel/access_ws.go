/**
 * @file access_ws.go
 * @brief Zero-CGO Pure-Go Client-Side Cloudflare Access WebSocket Transport (`DialAccessWebSocket`)
 *        and Local TCP Bridge (`StartAccessBridge`), compatible with `cloudflared access tcp / ssh / rdp`
 *        without requiring an external binary (plus optional delegation to `cloudflared access tcp` for browser SSO).
 * @ingroup cftunnel
 */
package cftunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// AccessDialConfig parameterizes a pure-Go client WebSocket connection to a Cloudflare Tunnel hostname
// (`ssh.example.com`, `rdp.example.com`, `mydesk.example.com`).
type AccessDialConfig struct {
	Hostname           string // e.g. "ssh.corp.example.com" or "wss://ssh.corp.example.com" (or "ws://127.0.0.1:port" in tests)
	ServiceTokenID     string // Optional `Cf-Access-Client-Id`
	ServiceTokenSecret string // Optional `Cf-Access-Client-Secret`
	AccessJWT          string // Optional `cf-access-token` JWT
	InsecureSkipVerify bool
	ExtraHeaders       map[string]string
}

func normalizeAccessWebSocketURL(raw string) (wsURL string, hostHeader string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("cftunnel: Cloudflare Tunnel hostname is required")
	}
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "wss://") || strings.HasPrefix(low, "ws://"):
		wsURL = s
	case strings.HasPrefix(low, "https://"):
		wsURL = "wss://" + s[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		wsURL = "ws://" + s[len("http://"):]
	default:
		wsURL = "wss://" + s
	}
	rest := wsURL
	if idx := strings.Index(rest, "://"); idx >= 0 {
		rest = rest[idx+3:]
	}
	if sl := strings.IndexByte(rest, '/'); sl >= 0 {
		hostHeader = rest[:sl]
	} else {
		hostHeader = rest
		wsURL += "/"
	}
	if hostHeader == "" {
		return "", "", errors.New("cftunnel: invalid Cloudflare Tunnel hostname")
	}
	return wsURL, hostHeader, nil
}

// DialAccessWebSocket upgrades an HTTPS/WSS connection to a Cloudflare Tunnel public hostname using
// `cloudflared access` binary WebSocket framing and returns a standard full-duplex `net.Conn`.
func DialAccessWebSocket(ctx context.Context, cfg AccessDialConfig) (net.Conn, error) {
	wsURL, _, err := normalizeAccessWebSocketURL(cfg.Hostname)
	if err != nil {
		return nil, err
	}

	hdr := make(http.Header)
	hdr.Set("User-Agent", "cloudflared/myterm-1.30")
	if id := strings.TrimSpace(cfg.ServiceTokenID); id != "" {
		hdr.Set("Cf-Access-Client-Id", id)
	}
	if sec := strings.TrimSpace(cfg.ServiceTokenSecret); sec != "" {
		hdr.Set("Cf-Access-Client-Secret", sec)
	}
	if jwt := strings.TrimSpace(cfg.AccessJWT); jwt != "" {
		hdr.Set("cf-access-token", jwt)
	}
	for k, v := range cfg.ExtraHeaders {
		if strings.TrimSpace(k) != "" {
			hdr.Set(k, v)
		}
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: cfg.InsecureSkipVerify,
			},
		},
	}

	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: hdr,
	})
	if err != nil {
		return nil, fmt.Errorf("cftunnel access dial %s: %w", cfg.Hostname, err)
	}
	wsConn.SetReadLimit(64 * 1024 * 1024)

	// Use context.Background() on NetConn so the upgraded TCP stream outlives the handshake timeout context.
	return websocket.NetConn(context.Background(), wsConn, websocket.MessageBinary), nil
}

// AccessBridgeConfig configures a local TCP listener (`127.0.0.1:<port>`) forwarding traffic into a remote
// Cloudflare Tunnel hostname (`ssh`, `sftp`, `rdp`, `vnc`, `mydesk`, or generic `tcp`).
type AccessBridgeConfig struct {
	ID                 string
	Name               string
	Hostname           string // e.g. "ssh.example.com"
	LocalBind          string // e.g. "127.0.0.1:0" or "127.0.0.1:2222"
	TargetScheme       string // "ssh", "sftp", "rdp", "vnc", "mydesk", "tcp"
	ServiceTokenID     string
	ServiceTokenSecret string
	AccessJWT          string
	UseCloudflaredCLI  bool // When true, invokes `cloudflared access tcp` (supports interactive browser OAuth SSO)
	BinaryPath         string
	InsecureSkipVerify bool
}

// AccessBridgeSnapshot reports runtime status and byte counters for an active Cloudflare Access local TCP bridge.
type AccessBridgeSnapshot struct {
	ID           string
	Name         string
	Hostname     string
	ListenAddr   string
	TargetScheme string
	Engine       string // "pure-go-ws" or "cloudflared-cli"
	Running      bool
	StartedAt    time.Time
	ActiveConns  int64
	TotalConns   uint64
	BytesRX      uint64
	BytesTX      uint64
	LastError    string
}

type accessBridge struct {
	cfg        AccessBridgeConfig
	listenAddr string
	engine     string
	startedAt  time.Time

	ln     net.Listener
	cmd    *exec.Cmd
	cancel context.CancelFunc

	activeConns atomic.Int64
	totalConns  atomic.Uint64
	bytesRX     atomic.Uint64
	bytesTX     atomic.Uint64

	errMu   sync.RWMutex
	lastErr string
	stopped atomic.Bool
}

func (b *accessBridge) setErr(msg string) {
	b.errMu.Lock()
	b.lastErr = msg
	b.errMu.Unlock()
}

func (b *accessBridge) stop() {
	if b.stopped.Swap(true) {
		return
	}
	if b.cancel != nil {
		b.cancel()
	}
	if b.ln != nil {
		_ = b.ln.Close()
	}
	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
	}
}

func (b *accessBridge) snapshot() AccessBridgeSnapshot {
	b.errMu.RLock()
	lErr := b.lastErr
	b.errMu.RUnlock()
	return AccessBridgeSnapshot{
		ID:           b.cfg.ID,
		Name:         b.cfg.Name,
		Hostname:     b.cfg.Hostname,
		ListenAddr:   b.listenAddr,
		TargetScheme: b.cfg.TargetScheme,
		Engine:       b.engine,
		Running:      !b.stopped.Load(),
		StartedAt:    b.startedAt,
		ActiveConns:  b.activeConns.Load(),
		TotalConns:   b.totalConns.Load(),
		BytesRX:      b.bytesRX.Load(),
		BytesTX:      b.bytesTX.Load(),
		LastError:    lErr,
	}
}

// StartAccessBridge launches either the built-in 100% Pure-Go Cloudflare WebSocket TCP listener (zero external binary)
// or a managed `cloudflared access tcp` subprocess, returning `(listenAddr, id, err)`.
func (m *Manager) StartAccessBridge(cfg AccessBridgeConfig) (string, string, error) {
	host := strings.TrimSpace(cfg.Hostname)
	if host == "" {
		return "", "", errors.New("cftunnel: target Cloudflare Tunnel hostname is required")
	}
	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = fmt.Sprintf("cfa-%d", m.seq.Add(1))
	}
	if strings.TrimSpace(cfg.TargetScheme) == "" {
		cfg.TargetScheme = "ssh"
	}
	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = strings.ToUpper(cfg.TargetScheme) + " · " + host
	}
	bind := strings.TrimSpace(cfg.LocalBind)
	if bind == "" {
		bind = "127.0.0.1:0"
	}

	m.StopAccessBridge(cfg.ID)
	ctx, cancel := context.WithCancel(context.Background())

	if cfg.UseCloudflaredCLI {
		binInfo := DetectBinary(cfg.BinaryPath)
		if !binInfo.Found {
			cancel()
			return "", "", errors.New("cftunnel: cloudflared binary required for browser-SSO CLI mode (or switch to Pure-Go WebSocket mode)")
		}
		if strings.HasSuffix(bind, ":0") {
			bind = allocateLocalMetricsAddr()
		}
		args := []string{"access", "tcp", "--hostname", host, "--url", bind}
		env := os.Environ()
		if id := strings.TrimSpace(cfg.ServiceTokenID); id != "" {
			env = append(env, "TUNNEL_SERVICE_TOKEN_ID="+id)
		}
		if sec := strings.TrimSpace(cfg.ServiceTokenSecret); sec != "" {
			env = append(env, "TUNNEL_SERVICE_TOKEN_SECRET="+sec)
		}
		cmd := exec.CommandContext(ctx, binInfo.Path, args...)
		hideConsoleWindow(cmd)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			cancel()
			return "", "", err
		}
		ab := &accessBridge{
			cfg:        cfg,
			listenAddr: bind,
			engine:     "cloudflared-cli",
			startedAt:  time.Now(),
			cmd:        cmd,
			cancel:     cancel,
		}
		m.mu.Lock()
		m.bridges[cfg.ID] = ab
		m.mu.Unlock()
		m.notify()

		go func() {
			if wErr := cmd.Wait(); wErr != nil && ctx.Err() == nil {
				ab.setErr(wErr.Error())
			}
			ab.stopped.Store(true)
			m.notify()
		}()
		return bind, cfg.ID, nil
	}

	// Default: 100% Pure-Go Cloudflare Access WebSocket local TCP bridge (zero external binary needed!)
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		cancel()
		return "", "", err
	}
	actualAddr := ln.Addr().String()
	ab := &accessBridge{
		cfg:        cfg,
		listenAddr: actualAddr,
		engine:     "pure-go-ws",
		startedAt:  time.Now(),
		ln:         ln,
		cancel:     cancel,
	}

	m.mu.Lock()
	m.bridges[cfg.ID] = ab
	m.mu.Unlock()
	m.notify()

	go func() {
		for {
			localConn, aErr := ln.Accept()
			if aErr != nil {
				ab.stopped.Store(true)
				m.notify()
				return
			}
			go m.servePureGoAccessConn(ctx, ab, localConn)
		}
	}()
	return actualAddr, cfg.ID, nil
}

func (m *Manager) servePureGoAccessConn(ctx context.Context, ab *accessBridge, localConn net.Conn) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	wsNetConn, err := DialAccessWebSocket(dialCtx, AccessDialConfig{
		Hostname:           ab.cfg.Hostname,
		ServiceTokenID:     ab.cfg.ServiceTokenID,
		ServiceTokenSecret: ab.cfg.ServiceTokenSecret,
		AccessJWT:          ab.cfg.AccessJWT,
		InsecureSkipVerify: ab.cfg.InsecureSkipVerify,
	})
	cancel()
	if err != nil {
		ab.setErr(err.Error())
		_ = localConn.Close()
		m.notify()
		return
	}

	ab.activeConns.Add(1)
	ab.totalConns.Add(1)
	m.notify()
	defer func() {
		ab.activeConns.Add(-1)
		_ = localConn.Close()
		_ = wsNetConn.Close()
		m.notify()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn, counter *atomic.Uint64) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				counter.Add(uint64(n))
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = dst.Close()
	}
	go pipe(wsNetConn, localConn, &ab.bytesTX)
	go pipe(localConn, wsNetConn, &ab.bytesRX)
	wg.Wait()
}

// StopAccessBridge terminates a running local Cloudflare Access TCP bridge by ID.
func (m *Manager) StopAccessBridge(id string) {
	m.mu.Lock()
	ab, ok := m.bridges[id]
	if ok {
		delete(m.bridges, id)
	}
	m.mu.Unlock()
	if ok && ab != nil {
		ab.stop()
		m.notify()
	}
}

// AccessSnapshots returns sorted status snapshots of all managed Cloudflare Access local TCP bridges.
func (m *Manager) AccessSnapshots() []AccessBridgeSnapshot {
	m.mu.RLock()
	out := make([]AccessBridgeSnapshot, 0, len(m.bridges))
	for _, ab := range m.bridges {
		out = append(out, ab.snapshot())
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.Before(out[j].StartedAt)
	})
	return out
}
