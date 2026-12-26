/**
 * @file chain_service.go
 * @brief Modular Service + Listener + Handler + Multi-Node Forwarder + Multi-Hop Forwarding Chain engine.
 * @ingroup relay
 */
package relay

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

// SelectorStrategy defines how a node is chosen within a Hop or Forwarder target group.
type SelectorStrategy string

const (
	StrategyRound SelectorStrategy = "round" // Round-robin load balancing across healthy nodes
	StrategyFIFO  SelectorStrategy = "fifo"  // Active/Standby failover in configured order
	StrategyRand  SelectorStrategy = "rand"  // Random distribution across healthy nodes
)

// CustomDialFunc opens a transport connection via a custom virtual hop (e.g. an active SSH session tunnel).
type CustomDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// CustomSchemeDialFunc resolves and dials through a custom-scheme hop URI (e.g. wg://<profile-id>).
type CustomSchemeDialFunc func(ctx context.Context, rawURI, network, addr string) (net.Conn, error)

var (
	customSchemeDialersMu sync.RWMutex
	customSchemeDialers   = map[string]CustomSchemeDialFunc{}
)

// RegisterCustomSchemeDialer registers a handler for a custom hop URI scheme such as "wg" or "wireguard".
func RegisterCustomSchemeDialer(scheme string, fn CustomSchemeDialFunc) {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s == "" || fn == nil {
		return
	}
	customSchemeDialersMu.Lock()
	customSchemeDialers[s] = fn
	customSchemeDialersMu.Unlock()
}

func resolveCustomSchemeDialer(scheme string) (CustomSchemeDialFunc, bool) {
	customSchemeDialersMu.RLock()
	fn, ok := customSchemeDialers[strings.ToLower(strings.TrimSpace(scheme))]
	customSchemeDialersMu.RUnlock()
	return fn, ok
}

// ChainHopConfig configures one level (Hop) of an outbound multi-hop Forwarding Chain.
// A Hop contains one or more upstream proxy/tunnel Nodes (`socks5://`, `http://`, `https://`,
// `socks5+tls://`, `socks5+ws://`, `ssh-tab:<id>`) selected via `Strategy`.
type ChainHopConfig struct {
	Name        string           `json:"name,omitempty"`
	Nodes       []string         `json:"nodes"`
	Strategy    SelectorStrategy `json:"strategy,omitempty"`
	MaxFails    int              `json:"max_fails,omitempty"`
	FailTimeout time.Duration    `json:"fail_timeout,omitempty"`
}

// ForwarderConfig configures the destination Node Group and load-balancing/failover selector
// for port-forwarding services (`tcp` / `udp` handlers).
type ForwarderConfig struct {
	Targets     []string         `json:"targets"`
	Strategy    SelectorStrategy `json:"strategy,omitempty"`
	MaxFails    int              `json:"max_fails,omitempty"`
	FailTimeout time.Duration    `json:"fail_timeout,omitempty"`
}

// ChainServiceConfig defines a modular entrance Service (`Listener + Handler + Forwarder + Multi-Hop Chain`).
type ChainServiceConfig struct {
	ID            string
	Name          string
	ListenerType  string // "tcp", "tls", "ws", "unix", "udp"
	ListenAddr    string // e.g. "127.0.0.1:1080", "0.0.0.0:9000", "/tmp/myterm.sock"
	WSPath        string // WebSocket upgrade path when ListenerType == "ws" (default "/ws")
	HandlerType   string // "auto" (SOCKS5 + HTTP), "socks5", "http", "tcp" (port forward), "udp" (UDP forward)
	AuthUser      string
	AuthPass      string
	Forwarder     ForwarderConfig
	Hops          []ChainHopConfig
	CustomDialers                  map[string]CustomDialFunc
	DialTimeout                    time.Duration
	AllowedOrigins                 []string
	AllowUnauthenticatedPublicBind bool
	AllowLoopbackTargets           bool
	AllowLinkLocalTargets          bool
}

// ChainServiceSnapshot provides a thread-safe live operational and traffic readout for the Workbench UI.
type ChainServiceSnapshot struct {
	ID           string
	Name         string
	ListenerType string
	ListenAddr   string
	ActualAddr   string
	HandlerType  string
	HasAuth      bool
	Targets      []string
	Strategy     SelectorStrategy
	HopSummaries []string
	Topology     string
	State        RelayState
	LastError    string
	ActiveConns  int64
	TotalConns   uint64
	TxBytes      uint64 // Client -> Upstream bytes
	RxBytes      uint64 // Upstream -> Client bytes
	StartedAt    time.Time
}

type nodeHealthState struct {
	fails     int
	lastFail  time.Time
	markedOut time.Time
}

// NodeGroupSelector selects healthy nodes from a group using round-robin, random, or FIFO failover.
type NodeGroupSelector struct {
	mu          sync.Mutex
	nodes       []string
	strategy    SelectorStrategy
	maxFails    int
	failTimeout time.Duration
	rrCounter   uint64
	health      []nodeHealthState
}

// NewNodeGroupSelector constructs a health-aware node selector.
func NewNodeGroupSelector(rawNodes []string, strategy SelectorStrategy, maxFails int, failTimeout time.Duration) *NodeGroupSelector {
	var cleaned []string
	for _, item := range rawNodes {
		for _, part := range strings.Split(item, ",") {
			t := strings.TrimSpace(part)
			if t != "" {
				cleaned = append(cleaned, t)
			}
		}
	}
	if strategy == "" {
		strategy = StrategyRound
	}
	if maxFails <= 0 {
		maxFails = 1
	}
	if failTimeout <= 0 {
		failTimeout = 20 * time.Second
	}
	return &NodeGroupSelector{
		nodes:       cleaned,
		strategy:    strategy,
		maxFails:    maxFails,
		failTimeout: failTimeout,
		health:      make([]nodeHealthState, len(cleaned)),
	}
}

// Nodes returns a copy of configured node endpoints.
func (s *NodeGroupSelector) Nodes() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.nodes...)
}

// CandidateOrder returns node indices ordered according to the active strategy, placing healthy nodes
// ahead of probe/fail-marked nodes so callers can transparently fail over on dial error.
func (s *NodeGroupSelector) CandidateOrder() []int {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(s.nodes)
	if n == 0 {
		return nil
	}
	now := time.Now()
	var healthy, degraded []int
	for i := 0; i < n; i++ {
		h := &s.health[i]
		if !h.markedOut.IsZero() && now.Sub(h.markedOut) < s.failTimeout {
			degraded = append(degraded, i)
		} else {
			if !h.markedOut.IsZero() {
				h.markedOut = time.Time{}
				h.fails = 0
			}
			healthy = append(healthy, i)
		}
	}

	orderSlice := func(in []int) []int {
		if len(in) <= 1 {
			return in
		}
		out := make([]int, len(in))
		switch s.strategy {
		case StrategyFIFO:
			copy(out, in)
		case StrategyRand:
			copy(out, in)
			mrand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		default: // StrategyRound
			start := int(s.rrCounter % uint64(len(in)))
			s.rrCounter++
			for k := 0; k < len(in); k++ {
				out[k] = in[(start+k)%len(in)]
			}
		}
		return out
	}

	orderedHealthy := orderSlice(healthy)
	return append(orderedHealthy, degraded...)
}

// RecordSuccess resets consecutive failure counters for node idx.
func (s *NodeGroupSelector) RecordSuccess(idx int) {
	s.mu.Lock()
	if idx >= 0 && idx < len(s.health) {
		s.health[idx].fails = 0
		s.health[idx].markedOut = time.Time{}
	}
	s.mu.Unlock()
}

// RecordFailure increments failure counters and temporarily ejects the node once maxFails is reached.
func (s *NodeGroupSelector) RecordFailure(idx int) {
	s.mu.Lock()
	if idx >= 0 && idx < len(s.health) {
		h := &s.health[idx]
		h.fails++
		h.lastFail = time.Now()
		if h.fails >= s.maxFails {
			h.markedOut = h.lastFail
		}
	}
	s.mu.Unlock()
}

// FormatChainTopology formats a clean, self-branded multi-hop route summary for engineering preview.
func FormatChainTopology(cfg ChainServiceConfig) string {
	lType := strings.ToLower(strings.TrimSpace(cfg.ListenerType))
	if lType == "" {
		lType = "tcp"
	}
	hType := strings.ToLower(strings.TrimSpace(cfg.HandlerType))
	if hType == "" {
		hType = "auto"
	}
	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:1080"
	}
	if lType == "ws" {
		wsP := strings.TrimSpace(cfg.WSPath)
		if wsP == "" {
			wsP = "/ws"
		}
		addr += wsP
	}

	var stages []string
	stages = append(stages, fmt.Sprintf("[%s+%s] %s", lType, hType, addr))

	for idx, hop := range cfg.Hops {
		var cleaned []string
		for _, n := range hop.Nodes {
			for _, p := range strings.Split(n, ",") {
				if t := strings.TrimSpace(p); t != "" {
					cleaned = append(cleaned, redactURIUserinfo(t))
				}
			}
		}
		if len(cleaned) == 0 {
			continue
		}
		strat := hop.Strategy
		if strat == "" {
			strat = StrategyRound
		}
		if len(cleaned) > 1 {
			stages = append(stages, fmt.Sprintf("[Hop %d · %s] %s", idx+1, strat, strings.Join(cleaned, ", ")))
		} else {
			stages = append(stages, fmt.Sprintf("[Hop %d] %s", idx+1, cleaned[0]))
		}
	}

	if hType == "tcp" || hType == "forward" || hType == "udp" {
		var targets []string
		for _, t := range cfg.Forwarder.Targets {
			for _, p := range strings.Split(t, ",") {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					targets = append(targets, trimmed)
				}
			}
		}
		strat := cfg.Forwarder.Strategy
		if strat == "" {
			strat = StrategyRound
		}
		if len(targets) > 1 {
			stages = append(stages, fmt.Sprintf("[Targets · %s] %s", strat, strings.Join(targets, ", ")))
		} else if len(targets) == 1 {
			stages = append(stages, fmt.Sprintf("[Target] %s", targets[0]))
		} else {
			stages = append(stages, "[Target] (unset)")
		}
	} else {
		stages = append(stages, "[Dynamic Proxy Route]")
	}

	return strings.Join(stages, "  ──▶  ")
}

func redactURIUserinfo(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	user := u.User.Username()
	if _, hasPass := u.User.Password(); hasPass {
		u.User = url.UserPassword(user, "••••")
		return strings.ReplaceAll(u.String(), "%E2%80%A2", "•")
	}
	return raw
}

// ChainService executes a live Listener + Handler + Forwarder + Multi-Hop Chain instance.
type ChainService struct {
	cfg          ChainServiceConfig
	fwdSelector  *NodeGroupSelector
	hopSelectors []*NodeGroupSelector

	mu         sync.RWMutex
	state      RelayState
	lastErr    string
	actualAddr string
	startedAt  time.Time
	listener   net.Listener
	httpSrv    *http.Server
	udpConn    net.PacketConn
	cancelFn   context.CancelFunc
	doneCh     chan struct{}
	onUpdate   func()

	activeConns atomic.Int64
	totalConns  atomic.Uint64
	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
}

// NewChainService constructs a managed ChainService from cfg.
func NewChainService(cfg ChainServiceConfig, onUpdate func()) *ChainService {
	if strings.TrimSpace(cfg.ListenerType) == "" {
		cfg.ListenerType = "tcp"
	}
	if strings.TrimSpace(cfg.HandlerType) == "" {
		cfg.HandlerType = "auto"
	}
	if cfg.HandlerType == "forward" {
		cfg.HandlerType = "tcp"
	}
	if cfg.ListenerType == "udp" {
		cfg.HandlerType = "udp"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 12 * time.Second
	}
	if strings.TrimSpace(cfg.WSPath) == "" {
		cfg.WSPath = "/ws"
	}
	if !strings.HasPrefix(cfg.WSPath, "/") {
		cfg.WSPath = "/" + cfg.WSPath
	}

	fwdSel := NewNodeGroupSelector(cfg.Forwarder.Targets, cfg.Forwarder.Strategy, cfg.Forwarder.MaxFails, cfg.Forwarder.FailTimeout)
	var hopSels []*NodeGroupSelector
	for _, h := range cfg.Hops {
		sel := NewNodeGroupSelector(h.Nodes, h.Strategy, h.MaxFails, h.FailTimeout)
		if len(sel.Nodes()) > 0 {
			hopSels = append(hopSels, sel)
		}
	}

	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = fmt.Sprintf("%s+%s @ %s", cfg.ListenerType, cfg.HandlerType, cfg.ListenAddr)
	}

	return &ChainService{
		cfg:          cfg,
		fwdSelector:  fwdSel,
		hopSelectors: hopSels,
		state:        StateStopped,
		onUpdate:     onUpdate,
	}
}

func (cs *ChainService) ID() string                 { return cs.cfg.ID }
func (cs *ChainService) Config() ChainServiceConfig { return cs.cfg }

// Snapshot returns an immutable point-in-time status and traffic readout.
func (cs *ChainService) Snapshot() ChainServiceSnapshot {
	cs.mu.RLock()
	st := cs.state
	lastErr := cs.lastErr
	actual := cs.actualAddr
	started := cs.startedAt
	cs.mu.RUnlock()

	var hops []string
	for _, hs := range cs.hopSelectors {
		hops = append(hops, strings.Join(hs.Nodes(), ","))
	}

	return ChainServiceSnapshot{
		ID:           cs.cfg.ID,
		Name:         cs.cfg.Name,
		ListenerType: cs.cfg.ListenerType,
		ListenAddr:   cs.cfg.ListenAddr,
		ActualAddr:   actual,
		HandlerType:  cs.cfg.HandlerType,
		HasAuth:      cs.cfg.AuthUser != "" || cs.cfg.AuthPass != "",
		Targets:      cs.fwdSelector.Nodes(),
		Strategy:     cs.cfg.Forwarder.Strategy,
		HopSummaries: hops,
		Topology:     FormatChainTopology(cs.cfg),
		State:        st,
		LastError:    lastErr,
		ActiveConns:  cs.activeConns.Load(),
		TotalConns:   cs.totalConns.Load(),
		TxBytes:      cs.txBytes.Load(),
		RxBytes:      cs.rxBytes.Load(),
		StartedAt:    started,
	}
}

// Start binds the configured Listener (`tcp`, `tls`, `ws`, `unix`, `udp`) and begins serving connections.
func (cs *ChainService) Start(ctx context.Context) error {
	cs.mu.Lock()
	if cs.cancelFn != nil {
		cs.mu.Unlock()
		return nil
	}
	addr := strings.TrimSpace(cs.cfg.ListenAddr)
	if addr == "" {
		cs.mu.Unlock()
		return errors.New("chain service: listen address is required")
	}
	hType := strings.ToLower(cs.cfg.HandlerType)
	if (hType == "tcp" || hType == "udp") && len(cs.fwdSelector.Nodes()) == 0 {
		cs.mu.Unlock()
		return errors.New("chain service: at least one target host:port is required for port forwarding")
	}
	lTypeCheck := strings.ToLower(cs.cfg.ListenerType)
	isDynamicProxy := hType == "auto" || hType == "socks5" || hType == "http"
	if isDynamicProxy && lTypeCheck != "unix" && !isLoopbackListenAddr(addr) &&
		cs.cfg.AuthUser == "" && cs.cfg.AuthPass == "" && !cs.cfg.AllowUnauthenticatedPublicBind {
		cs.mu.Unlock()
		return errors.New("chain service: non-loopback proxy listener requires AuthUser/AuthPass credentials")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	cs.cancelFn = cancel
	cs.doneCh = doneCh
	cs.state = StateConnecting
	cs.lastErr = ""
	cs.startedAt = time.Now()
	cs.mu.Unlock()
	cs.notify()

	lType := strings.ToLower(cs.cfg.ListenerType)
	switch lType {
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			cs.failStart(err)
			return err
		}
		cs.mu.Lock()
		cs.udpConn = pc
		cs.actualAddr = pc.LocalAddr().String()
		cs.state = StateRunning
		cs.mu.Unlock()
		cs.notify()
		go cs.serveUDPForwarder(runCtx, pc, doneCh)
		return nil

	case "unix":
		_ = os.Remove(addr)
		ln, err := net.Listen("unix", addr)
		if err != nil {
			cs.failStart(err)
			return err
		}
		cs.activateStreamListener(runCtx, ln, ln.Addr().String(), doneCh)
		return nil

	case "tls":
		tlsCfg, err := generateSelfSignedServiceTLS()
		if err != nil {
			cs.failStart(err)
			return err
		}
		baseLn, err := net.Listen("tcp", addr)
		if err != nil {
			cs.failStart(err)
			return err
		}
		ln := tls.NewListener(baseLn, tlsCfg)
		cs.activateStreamListener(runCtx, ln, baseLn.Addr().String(), doneCh)
		return nil

	case "ws":
		baseLn, err := net.Listen("tcp", addr)
		if err != nil {
			cs.failStart(err)
			return err
		}
		actual := baseLn.Addr().String()
		mux := http.NewServeMux()
		mux.HandleFunc(cs.cfg.WSPath, func(w http.ResponseWriter, r *http.Request) {
			wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
				OriginPatterns: cs.cfg.AllowedOrigins,
			})
			if err != nil {
				return
			}
			wsConn.SetReadLimit(32 << 20)
			streamConn := websocket.NetConn(runCtx, wsConn, websocket.MessageBinary)
			cs.dispatchStreamConn(runCtx, streamConn)
		})
		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 15 * time.Second,
		}
		cs.mu.Lock()
		cs.listener = baseLn
		cs.httpSrv = srv
		cs.actualAddr = actual
		cs.state = StateRunning
		cs.mu.Unlock()
		cs.notify()
		go func() {
			defer close(doneCh)
			_ = srv.Serve(baseLn)
		}()
		return nil

	default: // "tcp"
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			cs.failStart(err)
			return err
		}
		cs.activateStreamListener(runCtx, ln, ln.Addr().String(), doneCh)
		return nil
	}
}

func (cs *ChainService) failStart(err error) {
	cs.mu.Lock()
	if cs.cancelFn != nil {
		cs.cancelFn()
		cs.cancelFn = nil
	}
	if cs.doneCh != nil {
		close(cs.doneCh)
		cs.doneCh = nil
	}
	cs.state = StateError
	cs.lastErr = err.Error()
	cs.mu.Unlock()
	cs.notify()
}

func (cs *ChainService) activateStreamListener(runCtx context.Context, ln net.Listener, actual string, doneCh chan struct{}) {
	cs.mu.Lock()
	cs.listener = ln
	cs.actualAddr = actual
	cs.state = StateRunning
	cs.mu.Unlock()
	cs.notify()

	go func() {
		defer close(doneCh)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if runCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go cs.dispatchStreamConn(runCtx, conn)
		}
	}()
}

// Stop closes the listener and stops accepting new traffic cleanly.
func (cs *ChainService) Stop() {
	cs.mu.Lock()
	cancel := cs.cancelFn
	done := cs.doneCh
	ln := cs.listener
	srv := cs.httpSrv
	uc := cs.udpConn
	unixPath := ""
	if strings.EqualFold(cs.cfg.ListenerType, "unix") {
		unixPath = cs.cfg.ListenAddr
	}
	cs.cancelFn = nil
	cs.doneCh = nil
	cs.listener = nil
	cs.httpSrv = nil
	cs.udpConn = nil
	cs.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		shutCtx, sc := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_ = srv.Shutdown(shutCtx)
		sc()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	if done != nil {
		<-done
	}
	if unixPath != "" {
		_ = os.Remove(unixPath)
	}

	cs.mu.Lock()
	cs.state = StateStopped
	cs.actualAddr = ""
	cs.mu.Unlock()
	cs.notify()
}

func (cs *ChainService) notify() {
	if cs.onUpdate != nil {
		cs.onUpdate()
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

func (cs *ChainService) dispatchStreamConn(ctx context.Context, clientConn net.Conn) {
	cs.activeConns.Add(1)
	cs.totalConns.Add(1)
	cs.notify()
	defer func() {
		_ = clientConn.Close()
		cs.activeConns.Add(-1)
		cs.notify()
	}()

	switch strings.ToLower(cs.cfg.HandlerType) {
	case "tcp", "forward":
		cs.handleTCPForwardConn(ctx, clientConn)
	case "socks5":
		br := bufio.NewReader(clientConn)
		cs.handleSOCKS5Conn(ctx, &bufferedConn{Conn: clientConn, r: br}, br)
	case "http":
		br := bufio.NewReader(clientConn)
		cs.handleHTTPProxyConn(ctx, &bufferedConn{Conn: clientConn, r: br}, br)
	default: // "auto" — auto-detect SOCKS5 (0x05) vs HTTP/HTTPS CONNECT on the same port!
		br := bufio.NewReader(clientConn)
		_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		first, err := br.Peek(1)
		_ = clientConn.SetReadDeadline(time.Time{})
		if err != nil || len(first) == 0 {
			return
		}
		wrapped := &bufferedConn{Conn: clientConn, r: br}
		if first[0] == 0x05 {
			cs.handleSOCKS5Conn(ctx, wrapped, br)
		} else {
			cs.handleHTTPProxyConn(ctx, wrapped, br)
		}
	}
}

func (cs *ChainService) handleTCPForwardConn(ctx context.Context, clientConn net.Conn) {
	order := cs.fwdSelector.CandidateOrder()
	nodes := cs.fwdSelector.Nodes()
	if len(order) == 0 {
		return
	}

	var upConn net.Conn
	var dialErr error
	for _, idx := range order {
		targetAddr := nodes[idx]
		dialCtx, cancel := context.WithTimeout(ctx, cs.cfg.DialTimeout)
		c, err := cs.DialThroughChain(dialCtx, "tcp", targetAddr)
		cancel()
		if err == nil {
			cs.fwdSelector.RecordSuccess(idx)
			upConn = c
			break
		}
		cs.fwdSelector.RecordFailure(idx)
		dialErr = err
	}
	if upConn == nil {
		if dialErr != nil {
			cs.setLastError(dialErr.Error())
		}
		return
	}
	defer upConn.Close()

	cs.pumpBidirectionalStream(ctx, clientConn, upConn)
}

func (cs *ChainService) checkAuth(user, pass string) bool {
	if cs.cfg.AuthUser == "" && cs.cfg.AuthPass == "" {
		return true
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(cs.cfg.AuthUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(cs.cfg.AuthPass)) == 1
	return uOK && pOK
}

// handleSOCKS5Conn implements RFC 1928 + RFC 1929 SOCKS5 CONNECT proxy over the service's Forwarding Chain.
func (cs *ChainService) handleSOCKS5Conn(ctx context.Context, clientConn net.Conn, br *bufio.Reader) {
	_ = clientConn.SetDeadline(time.Now().Add(20 * time.Second))
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	requireAuth := cs.cfg.AuthUser != "" || cs.cfg.AuthPass != ""
	if requireAuth {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = clientConn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := clientConn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// RFC 1929 subnegotiation: [0x01, ulen, user, plen, pass]
		subVer, err := br.ReadByte()
		if err != nil || subVer != 0x01 {
			return
		}
		uLen, err := br.ReadByte()
		if err != nil {
			return
		}
		uBuf := make([]byte, int(uLen))
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		pLen, err := br.ReadByte()
		if err != nil {
			return
		}
		pBuf := make([]byte, int(pLen))
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		if !cs.checkAuth(string(uBuf), string(pBuf)) {
			_, _ = clientConn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := clientConn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// Request header: [VER=0x05, CMD, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if hdr[1] != 0x01 { // Only CONNECT (0x01)
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		dLen, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(dLen))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	_ = clientConn.SetDeadline(time.Time{})

	if err := cs.validateDynamicProxyTarget(targetAddr); err != nil {
		cs.setLastError(err.Error())
		_, _ = clientConn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, cs.cfg.DialTimeout)
	upConn, err := cs.dialDynamicProxyTarget(dialCtx, targetAddr)
	cancel()
	if err != nil {
		cs.setLastError(err.Error())
		_, _ = clientConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upConn.Close()

	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	cs.pumpBidirectionalStream(ctx, clientConn, upConn)
}

// handleHTTPProxyConn implements both HTTPS `CONNECT` tunneling and plain HTTP forward proxying over the Forwarding Chain.
func (cs *ChainService) handleHTTPProxyConn(ctx context.Context, clientConn net.Conn, br *bufio.Reader) {
	_ = clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	req, err := http.ReadRequest(br)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if cs.cfg.AuthUser != "" || cs.cfg.AuthPass != "" {
		user, pass, ok := parseBasicProxyAuth(req.Header.Get("Proxy-Authorization"))
		if !ok || !cs.checkAuth(user, pass) {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"myterm\"\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		targetAddr := req.Host
		if targetAddr == "" {
			targetAddr = req.URL.Host
		}
		if _, _, err := net.SplitHostPort(targetAddr); err != nil {
			targetAddr = net.JoinHostPort(targetAddr, "443")
		}
		if err := cs.validateDynamicProxyTarget(targetAddr); err != nil {
			cs.setLastError(err.Error())
			_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		}
		dialCtx, cancel := context.WithTimeout(ctx, cs.cfg.DialTimeout)
		upConn, err := cs.dialDynamicProxyTarget(dialCtx, targetAddr)
		cancel()
		if err != nil {
			cs.setLastError(err.Error())
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer upConn.Close()

		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		cs.pumpBidirectionalStream(ctx, clientConn, upConn)
		return
	}

	// Plain HTTP forward proxy request (e.g. GET http://example.com/path HTTP/1.1)
	targetAddr := req.URL.Host
	if targetAddr == "" {
		targetAddr = req.Host
	}
	if targetAddr == "" {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		port := "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			port = "443"
		}
		targetAddr = net.JoinHostPort(targetAddr, port)
	}
	if err := cs.validateDynamicProxyTarget(targetAddr); err != nil {
		cs.setLastError(err.Error())
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, cs.cfg.DialTimeout)
	upConn, err := cs.dialDynamicProxyTarget(dialCtx, targetAddr)
	cancel()
	if err != nil {
		cs.setLastError(err.Error())
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upConn.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.RequestURI = ""
	if err := req.Write(upConn); err != nil {
		return
	}
	cs.pumpBidirectionalStream(ctx, clientConn, upConn)
}

func parseBasicProxyAuth(hdr string) (string, string, bool) {
	const prefix = "Basic "
	if len(hdr) < len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	u, p, ok := strings.Cut(string(raw), ":")
	return u, p, ok
}

// DialThroughChain establishes a connection to targetAddr sequentially across all configured Hops
// (`Hop 1 -> Hop 2 -> ... -> targetAddr`) with automatic per-hop failover across backup nodes.
func (cs *ChainService) DialThroughChain(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	if len(cs.hopSelectors) == 0 {
		var d net.Dialer
		return d.DialContext(ctx, network, targetAddr)
	}
	return cs.dialHopLevel(ctx, 0, nil, targetAddr)
}

type parsedHopNode struct {
	raw        string
	connector  string // "socks5", "http", "direct", "ssh-tab"
	transport  string // "tcp", "tls", "ws", "custom"
	hostPort   string
	wsURL      string
	user       string
	pass       string
	customKey  string
	skipVerify bool
}

func parseHopNodeURI(raw string) (parsedHopNode, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "ssh-tab:") {
		return parsedHopNode{
			raw:       trimmed,
			connector: "ssh-tab",
			transport: "custom",
			customKey: trimmed,
		}, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "socks5://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return parsedHopNode{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	out := parsedHopNode{
		raw:        raw,
		connector:  "socks5",
		transport:  "tcp",
		hostPort:   u.Host,
		skipVerify: strings.EqualFold(u.Query().Get("insecure"), "true") || u.Query().Get("insecure") == "1",
	}
	if u.User != nil {
		out.user = u.User.Username()
		out.pass, _ = u.User.Password()
	}

	switch scheme {
	case "socks5", "socks5h", "socks":
		out.connector = "socks5"
		out.transport = "tcp"
	case "socks5+tls", "socks5s":
		out.connector = "socks5"
		out.transport = "tls"
	case "socks5+ws":
		out.connector = "socks5"
		out.transport = "ws"
		wsP := u.Path
		if wsP == "" {
			wsP = "/ws"
		}
		out.wsURL = "ws://" + u.Host + wsP
	case "socks5+wss":
		out.connector = "socks5"
		out.transport = "ws"
		wsP := u.Path
		if wsP == "" {
			wsP = "/ws"
		}
		out.wsURL = "wss://" + u.Host + wsP
	case "http":
		out.connector = "http"
		out.transport = "tcp"
	case "https", "http+tls":
		out.connector = "http"
		out.transport = "tls"
	case "http+ws":
		out.connector = "http"
		out.transport = "ws"
		wsP := u.Path
		if wsP == "" {
			wsP = "/ws"
		}
		out.wsURL = "ws://" + u.Host + wsP
	case "tcp", "direct":
		out.connector = "direct"
		out.transport = "tcp"
	case "wg", "wireguard":
		out.connector = "custom-scheme"
		out.transport = "custom"
		out.customKey = scheme
		return out, nil
	default:
		return parsedHopNode{}, fmt.Errorf("unsupported hop scheme %q", scheme)
	}
	if out.hostPort == "" {
		return parsedHopNode{}, fmt.Errorf("missing host:port in hop URI %q", raw)
	}
	if _, _, splitErr := net.SplitHostPort(out.hostPort); splitErr != nil {
		defPort := "1080"
		if out.connector == "http" {
			if out.transport == "tls" {
				defPort = "443"
			} else {
				defPort = "8080"
			}
		}
		out.hostPort = net.JoinHostPort(out.hostPort, defPort)
	}
	return out, nil
}

// dialHopLevel recursively builds the multi-hop tunnel chain from hopIdx to finalTarget.
// `prevTunnel` is nil for Hop 0, or an already-established stream reaching the selected node at hopIdx!
func (cs *ChainService) dialHopLevel(ctx context.Context, hopIdx int, prevConnectorFn func(ctx context.Context, nextHostPort string) (net.Conn, error), finalTarget string) (net.Conn, error) {
	sel := cs.hopSelectors[hopIdx]
	nodes := sel.Nodes()
	order := sel.CandidateOrder()
	if len(order) == 0 {
		return nil, fmt.Errorf("hop %d has no configured nodes", hopIdx+1)
	}

	isLastHop := hopIdx == len(cs.hopSelectors)-1
	var lastErr error

	for _, nodeIdx := range order {
		spec, err := parseHopNodeURI(nodes[nodeIdx])
		if err != nil {
			sel.RecordFailure(nodeIdx)
			lastErr = err
			continue
		}

		// Special virtual hop: in-memory SSH session tunnel (`ssh-tab:<id>`)
		if spec.connector == "ssh-tab" {
			dialFn := cs.cfg.CustomDialers[spec.customKey]
			if dialFn == nil {
				sel.RecordFailure(nodeIdx)
				lastErr = fmt.Errorf("SSH tunnel tab %q is no longer active", spec.customKey)
				continue
			}
			if isLastHop {
				conn, dErr := dialFn(ctx, "tcp", finalTarget)
				if dErr != nil {
					sel.RecordFailure(nodeIdx)
					lastErr = dErr
					continue
				}
				sel.RecordSuccess(nodeIdx)
				return conn, nil
			}
			// Intermediate SSH jump hop dialing the next hop's host:port!
			nextConn, nErr := cs.dialHopLevel(ctx, hopIdx+1, func(cCtx context.Context, nextAddr string) (net.Conn, error) {
				return dialFn(cCtx, "tcp", nextAddr)
			}, finalTarget)
			if nErr != nil {
				sel.RecordFailure(nodeIdx)
				lastErr = nErr
				continue
			}
			sel.RecordSuccess(nodeIdx)
			return nextConn, nil
		}

		// Custom registered scheme hop (e.g. wg://<profile-id-or-name> / wireguard://<id>)
		if spec.connector == "custom-scheme" {
			schemeDialFn, ok := resolveCustomSchemeDialer(spec.customKey)
			if !ok || schemeDialFn == nil {
				sel.RecordFailure(nodeIdx)
				lastErr = fmt.Errorf("custom hop scheme %q is not registered", spec.customKey)
				continue
			}
			if isLastHop {
				conn, dErr := schemeDialFn(ctx, spec.raw, "tcp", finalTarget)
				if dErr != nil {
					sel.RecordFailure(nodeIdx)
					lastErr = dErr
					continue
				}
				sel.RecordSuccess(nodeIdx)
				return conn, nil
			}
			nextConn, nErr := cs.dialHopLevel(ctx, hopIdx+1, func(cCtx context.Context, nextAddr string) (net.Conn, error) {
				return schemeDialFn(cCtx, spec.raw, "tcp", nextAddr)
			}, finalTarget)
			if nErr != nil {
				sel.RecordFailure(nodeIdx)
				lastErr = nErr
				continue
			}
			sel.RecordSuccess(nodeIdx)
			return nextConn, nil
		}

		// Open raw transport connection to `spec.hostPort` (either directly on Hop 0 or through `prevConnectorFn`)
		openTransportToNode := func(cCtx context.Context) (net.Conn, error) {
			var rawConn net.Conn
			var tErr error
			if prevConnectorFn != nil {
				rawConn, tErr = prevConnectorFn(cCtx, spec.hostPort)
			} else {
				var d net.Dialer
				rawConn, tErr = d.DialContext(cCtx, "tcp", spec.hostPort)
			}
			if tErr != nil {
				return nil, tErr
			}
			return upgradeHopTransport(cCtx, rawConn, spec)
		}

		connectViaNode := func(cCtx context.Context, dstAddr string) (net.Conn, error) {
			nodeConn, oErr := openTransportToNode(cCtx)
			if oErr != nil {
				return nil, oErr
			}
			if err := performHopConnectorHandshake(cCtx, nodeConn, spec, dstAddr); err != nil {
				_ = nodeConn.Close()
				return nil, err
			}
			return nodeConn, nil
		}

		if isLastHop {
			conn, cErr := connectViaNode(ctx, finalTarget)
			if cErr != nil {
				sel.RecordFailure(nodeIdx)
				lastErr = cErr
				continue
			}
			sel.RecordSuccess(nodeIdx)
			return conn, nil
		}

		chainedConn, cErr := cs.dialHopLevel(ctx, hopIdx+1, connectViaNode, finalTarget)
		if cErr != nil {
			sel.RecordFailure(nodeIdx)
			lastErr = cErr
			continue
		}
		sel.RecordSuccess(nodeIdx)
		return chainedConn, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("failed to dial hop %d", hopIdx+1)
	}
	return nil, lastErr
}

func upgradeHopTransport(ctx context.Context, rawConn net.Conn, spec parsedHopNode) (net.Conn, error) {
	switch spec.transport {
	case "tls":
		host, _, _ := net.SplitHostPort(spec.hostPort)
		tConn := tls.Client(rawConn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: spec.skipVerify,
			MinVersion:         tls.VersionTLS12,
		})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tConn, nil

	case "ws":
		host, _, _ := net.SplitHostPort(spec.hostPort)
		usedOnce := atomic.Bool{}
		tr := &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if usedOnce.Swap(true) {
					return nil, errors.New("chained ws transport single-use dialer exhausted")
				}
				return rawConn, nil
			},
			TLSClientConfig: &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: spec.skipVerify,
				MinVersion:         tls.VersionTLS12,
			},
		}
		wsConn, _, err := websocket.Dial(ctx, spec.wsURL, &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: tr},
		})
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		wsConn.SetReadLimit(32 << 20)
		// Bound lifetime to background so stream stays open after dialCtx completes!
		return websocket.NetConn(context.Background(), wsConn, websocket.MessageBinary), nil

	default:
		return rawConn, nil
	}
}

func performHopConnectorHandshake(ctx context.Context, conn net.Conn, spec parsedHopNode, dstAddr string) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	}
	switch spec.connector {
	case "direct":
		return nil
	case "http":
		return clientHTTPConnectHandshake(conn, dstAddr, spec.user, spec.pass)
	default: // "socks5"
		return clientSOCKS5ConnectHandshake(conn, dstAddr, spec.user, spec.pass)
	}
}

func clientSOCKS5ConnectHandshake(conn net.Conn, dstAddr, user, pass string) error {
	host, portStr, err := net.SplitHostPort(dstAddr)
	if err != nil {
		return fmt.Errorf("socks5 destination %q: %w", dstAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid destination port %q", portStr)
	}
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("socks5 credentials exceed 255-byte RFC 1929 limit")
	}
	if net.ParseIP(host) == nil && (len(host) == 0 || len(host) > 255) {
		return fmt.Errorf("socks5 domain length %d outside RFC 1928 [1..255] bounds", len(host))
	}

	if user != "" || pass != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return err
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected version %#x", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No auth needed
	case 0x02:
		authPkt := make([]byte, 0, 3+len(user)+len(pass))
		authPkt = append(authPkt, 0x01, byte(len(user)))
		authPkt = append(authPkt, []byte(user)...)
		authPkt = append(authPkt, byte(len(pass)))
		authPkt = append(authPkt, []byte(pass)...)
		if _, err := conn.Write(authPkt); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 upstream authentication rejected")
		}
	default:
		return fmt.Errorf("socks5 no acceptable auth method (%#x)", methodResp[1])
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var pBytes [2]byte
	binary.BigEndian.PutUint16(pBytes[:], uint16(portNum))
	req = append(req, pBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return err
	}
	if repHdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect to %s failed (code %#x)", dstAddr, repHdr[1])
	}
	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown reply atyp %#x", repHdr[3])
	}
	discard := make([]byte, skip)
	_, err = io.ReadFull(conn, discard)
	return err
}

func isLoopbackListenAddr(addr string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (cs *ChainService) allowLoopbackProxyDestinations() bool {
	if cs.cfg.AllowLoopbackTargets {
		return true
	}
	hasAuth := cs.cfg.AuthUser != "" || cs.cfg.AuthPass != ""
	isLocal := strings.EqualFold(cs.cfg.ListenerType, "unix") || isLoopbackListenAddr(cs.cfg.ListenAddr)
	return hasAuth && isLocal
}

func (cs *ChainService) checkTargetIPAllowed(ip net.IP) error {
	if ip == nil {
		return nil
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("proxy target IP %s is prohibited", ip.String())
	}
	if !cs.cfg.AllowLinkLocalTargets && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		return fmt.Errorf("proxy target link-local/metadata IP %s is prohibited", ip.String())
	}
	if !cs.allowLoopbackProxyDestinations() && ip.IsLoopback() {
		return fmt.Errorf("proxy target loopback IP %s is prohibited without listener authentication", ip.String())
	}
	return nil
}

func (cs *ChainService) validateDynamicProxyTarget(targetAddr string) error {
	if strings.ContainsAny(targetAddr, "\r\n\x00") {
		return errors.New("proxy target contains invalid control characters")
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil || host == "" {
		return fmt.Errorf("invalid proxy target %q", targetAddr)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid proxy target port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return cs.checkTargetIPAllowed(ip)
	}
	lowerHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !cs.allowLoopbackProxyDestinations() && (lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost")) {
		return fmt.Errorf("proxy target %q is prohibited without listener authentication", host)
	}
	return nil
}

func (cs *ChainService) dialDynamicProxyTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	if len(cs.hopSelectors) == 0 {
		d := net.Dialer{
			Control: func(_, address string, _ syscall.RawConn) error {
				h, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				return cs.checkTargetIPAllowed(net.ParseIP(h))
			},
		}
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	return cs.DialThroughChain(ctx, "tcp", targetAddr)
}

func clientHTTPConnectHandshake(conn net.Conn, dstAddr, user, pass string) error {
	if strings.ContainsAny(dstAddr, "\r\n\x00") || strings.ContainsAny(user, "\r\n\x00") || strings.ContainsAny(pass, "\r\n\x00") {
		return errors.New("http connect parameters contain invalid control characters")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", dstAddr, dstAddr)
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http connect upstream returned %s", resp.Status)
	}
	return nil
}

func (cs *ChainService) pumpBidirectionalStream(ctx context.Context, clientConn, upConn net.Conn) {
	done := make(chan struct{}, 2)
	copyWithStats := func(dst, src net.Conn, counter *atomic.Uint64) {
		buf := make([]byte, 32*1024)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				wn, wErr := dst.Write(buf[:n])
				if wn > 0 {
					counter.Add(uint64(wn))
				}
				if wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}

	go copyWithStats(upConn, clientConn, &cs.txBytes)
	go copyWithStats(clientConn, upConn, &cs.rxBytes)

	select {
	case <-done:
		// Wait briefly for the reverse direction to flush cleanly
		select {
		case <-done:
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
}

type udpNATSession struct {
	upConn     *net.UDPConn
	clientAddr net.Addr
	lastActive atomic.Int64
}

func (cs *ChainService) serveUDPForwarder(ctx context.Context, pc net.PacketConn, doneCh chan struct{}) {
	defer close(doneCh)

	var sessMu sync.Mutex
	sessions := make(map[string]*udpNATSession)
	defer func() {
		sessMu.Lock()
		for _, s := range sessions {
			_ = s.upConn.Close()
		}
		sessMu.Unlock()
	}()

	// Idle UDP session reaper
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-90 * time.Second).UnixNano()
				sessMu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						_ = s.upConn.Close()
						delete(sessions, k)
						cs.activeConns.Add(-1)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		key := clientAddr.String()

		sessMu.Lock()
		sess, exists := sessions[key]
		if !exists {
			order := cs.fwdSelector.CandidateOrder()
			nodes := cs.fwdSelector.Nodes()
			var dialed *net.UDPConn
			for _, idx := range order {
				rAddr, rErr := net.ResolveUDPAddr("udp", nodes[idx])
				if rErr != nil {
					cs.fwdSelector.RecordFailure(idx)
					continue
				}
				uConn, dErr := net.DialUDP("udp", nil, rAddr)
				if dErr != nil {
					cs.fwdSelector.RecordFailure(idx)
					continue
				}
				cs.fwdSelector.RecordSuccess(idx)
				dialed = uConn
				break
			}
			if dialed != nil {
				sess = &udpNATSession{
					upConn:     dialed,
					clientAddr: clientAddr,
				}
				sess.lastActive.Store(time.Now().UnixNano())
				sessions[key] = sess
				cs.activeConns.Add(1)
				cs.totalConns.Add(1)
				go func(k string, s *udpNATSession) {
					rBuf := make([]byte, 65535)
					for {
						rn, rErr := s.upConn.Read(rBuf)
						if rn > 0 {
							s.lastActive.Store(time.Now().UnixNano())
							if wn, wErr := pc.WriteTo(rBuf[:rn], s.clientAddr); wErr == nil && wn > 0 {
								cs.rxBytes.Add(uint64(wn))
							}
						}
						if rErr != nil {
							return
						}
					}
				}(key, sess)
			}
		}
		sessMu.Unlock()

		if sess != nil {
			sess.lastActive.Store(time.Now().UnixNano())
			if wn, wErr := sess.upConn.Write(buf[:n]); wErr == nil && wn > 0 {
				cs.txBytes.Add(uint64(wn))
			}
		}
	}
}

func (cs *ChainService) setLastError(msg string) {
	cs.mu.Lock()
	cs.lastErr = msg
	cs.mu.Unlock()
	cs.notify()
}

func generateSelfSignedServiceTLS() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		serial = big.NewInt(1)
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "myterm Tunnel Service",
			Organization: []string{"myterm"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}
