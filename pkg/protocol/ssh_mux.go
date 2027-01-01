/**
 * @file ssh_mux.go
 * @brief Reference-counted SSHv2 ControlMaster-style connection multiplexing pool with singleflight handshake deduplication.
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/sshconfig"

	"golang.org/x/crypto/ssh"
)

// SSHMuxStats reports live telemetry for the SSH connection multiplexing pool.
type SSHMuxStats struct {
	ActiveMasters    int
	TotalSubscribers int
	MultiplexHits    uint64
	MasterDials      uint64
}

type sshMuxEntry struct {
	key         string
	client      *ssh.Client
	rawConn     net.Conn
	jumpClients []*ssh.Client
	jumpConns   []net.Conn
	closers     []io.Closer
	doneCh      chan struct{}
	abortOnce   sync.Once
	closeOnce   sync.Once

	refs int // Protected by SSHMultiplexPool.mu
	dead bool
}

// abortTransportNow forcibly aborts the underlying TCP socket(s) first (expiring all active read/write deadlines)
// so every blocked x/crypto/ssh channel operation wakes immediately even on a dead-peer network blackhole,
// and drains ssh.Client.Close() asynchronously off the caller's thread.
func (e *sshMuxEntry) abortTransportNow() {
	if e == nil {
		return
	}
	e.abortOnce.Do(func() {
		close(e.doneCh)
		abortNetConnImmediate(e.rawConn)
		for i := len(e.jumpConns) - 1; i >= 0; i-- {
			abortNetConnImmediate(e.jumpConns[i])
		}
		cli := e.client
		jClis := append([]*ssh.Client(nil), e.jumpClients...)
		closers := append([]io.Closer(nil), e.closers...)
		go func() {
			if cli != nil {
				_ = cli.Close()
			}
			for i := len(jClis) - 1; i >= 0; i-- {
				if jClis[i] != nil {
					_ = jClis[i].Close()
				}
			}
			for _, c := range closers {
				if c != nil {
					_ = c.Close()
				}
			}
		}()
	})
}

func (e *sshMuxEntry) closeUnderlying() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		e.abortTransportNow()
	})
}

type sshMuxInflight struct {
	done  chan struct{}
	entry *sshMuxEntry
	err   error
}

// sshMuxLease represents one active session's subscription to a pooled (or dedicated) SSH master client.
type sshMuxLease struct {
	pool        *SSHMultiplexPool
	entry       *sshMuxEntry
	shared      bool
	releaseOnce sync.Once
}

func (l *sshMuxLease) Client() *ssh.Client {
	if l == nil || l.entry == nil {
		return nil
	}
	return l.entry.client
}

func (l *sshMuxLease) RawConn() net.Conn {
	if l == nil || l.entry == nil {
		return nil
	}
	return l.entry.rawConn
}

func (l *sshMuxLease) Done() <-chan struct{} {
	if l == nil || l.entry == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return l.entry.doneCh
}

func (l *sshMuxLease) IsShared() bool {
	return l != nil && l.shared
}

func (l *sshMuxLease) Release() {
	if l == nil || l.entry == nil {
		return
	}
	l.releaseOnce.Do(func() {
		if l.pool == nil {
			l.entry.closeUnderlying()
			return
		}
		l.pool.releaseEntry(l.entry)
	})
}

// ForceEvictAndAbort marks the underlying master connection dead, evicts it from the multiplex pool,
// immediately aborts the underlying TCP socket(s) to unblock all sibling channels, and releases this lease.
func (l *sshMuxLease) ForceEvictAndAbort() {
	if l == nil || l.entry == nil {
		return
	}
	if l.pool != nil {
		l.pool.evictDeadEntry(l.entry)
	}
	l.entry.abortTransportNow()
	l.Release()
}

// SSHMultiplexPool coordinates reference-counted sharing of authenticated *ssh.Client connections
// across terminal tabs, SFTP Filer mounts, and parallel batch commands targeting the same endpoint.
type SSHMultiplexPool struct {
	mu       sync.Mutex
	entries  map[string]*sshMuxEntry
	inflight map[string]*sshMuxInflight
	hits     atomic.Uint64
	dials    atomic.Uint64
}

var (
	defaultSSHPoolOnce sync.Once
	defaultSSHPoolInst *SSHMultiplexPool
)

// DefaultSSHPool returns the process-wide SSH connection multiplexing pool.
func DefaultSSHPool() *SSHMultiplexPool {
	defaultSSHPoolOnce.Do(func() {
		defaultSSHPoolInst = NewSSHMultiplexPool()
	})
	return defaultSSHPoolInst
}

// NewSSHMultiplexPool creates an isolated SSHMultiplexPool.
func NewSSHMultiplexPool() *SSHMultiplexPool {
	return &SSHMultiplexPool{
		entries:  make(map[string]*sshMuxEntry),
		inflight: make(map[string]*sshMuxInflight),
	}
}

// Stats returns a point-in-time snapshot of active multiplexed master connections and subscribers.
func (p *SSHMultiplexPool) Stats() SSHMuxStats {
	if p == nil {
		return SSHMuxStats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	subs := 0
	masters := 0
	for _, e := range p.entries {
		if !e.dead && e.refs > 0 {
			masters++
			subs += e.refs
		}
	}
	return SSHMuxStats{
		ActiveMasters:    masters,
		TotalSubscribers: subs,
		MultiplexHits:    p.hits.Load(),
		MasterDials:      p.dials.Load(),
	}
}

// CloseAll forcibly evicts and closes all pooled SSH master connections without blocking.
func (p *SSHMultiplexPool) CloseAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	var toClose []*sshMuxEntry
	for k, e := range p.entries {
		e.dead = true
		delete(p.entries, k)
		toClose = append(toClose, e)
	}
	p.mu.Unlock()

	for _, e := range toClose {
		e.closeUnderlying()
	}
}

func (p *SSHMultiplexPool) evictDeadEntry(ent *sshMuxEntry) {
	if p == nil || ent == nil {
		return
	}
	p.mu.Lock()
	ent.dead = true
	if p.entries[ent.key] == ent {
		delete(p.entries, ent.key)
	}
	p.mu.Unlock()
}

func computeSSHMuxKey(addr string, cfg ConfigMap, transport TransportDialer) string {
	tName := "direct"
	if transport != nil {
		tName = transport.Name()
		if _, isDirect := transport.(*DirectTransport); !isDirect {
			// Include concrete pointer identity for custom middleware chains so distinct tunnels never collide
			tName = fmt.Sprintf("%s@%p", tName, transport)
		}
	}
	pemDigest := sha256.Sum256([]byte(strings.TrimSpace(cfg.String("private_key_pem"))))
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "addr=%s|user=%s|auth=%s|key=%s|cert=%s|agent=%s|fwdagent=%v|jump=%s|proxy=%s|tx=%s|pw=%s|pp=%s|pem=%x|kr=%s",
		strings.ToLower(strings.TrimSpace(addr)),
		cfg.String("user"),
		cfg.String("auth_method"),
		expandHomePath(cfg.String("key_path")),
		expandHomePath(cfg.String("cert_path")),
		cfg.String("identity_agent"),
		cfg.Bool("forward_agent"),
		resolveMuxJumpCached(cfg.String("jump_host")),
		resolveMuxJumpCached(cfg.String("proxy_url")),
		tName,
		cfg.String("password"),
		cfg.String("passphrase"),
		pemDigest[:8],
		cfg.String("keyring_id"),
	)
	return hex.EncodeToString(h.Sum(nil))
}

func probeSSHClientAlive(cli *ssh.Client) bool {
	if cli == nil {
		return false
	}
	errCh := make(chan error, 1)
	go func() {
		_, _, err := cli.SendRequest("keepalive@openssh.com", true, nil)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		return err == nil
	case <-time.After(1500 * time.Millisecond):
		return false
	}
}

type sshMasterDialFunc func() (*ssh.Client, net.Conn, []*ssh.Client, []net.Conn, []io.Closer, error)

func (p *SSHMultiplexPool) acquire(
	ctx context.Context,
	muxEnabled bool,
	key string,
	dialFn sshMasterDialFunc,
) (*sshMuxLease, error) {
	if !muxEnabled || p == nil {
		cli, rawC, jClis, jConns, closers, err := dialFn()
		if err != nil {
			return nil, err
		}
		if p != nil {
			p.dials.Add(1)
		}
		ent := &sshMuxEntry{
			key:         key,
			client:      cli,
			rawConn:     rawC,
			jumpClients: jClis,
			jumpConns:   jConns,
			closers:     closers,
			doneCh:      make(chan struct{}),
			refs:        1,
		}
		return &sshMuxLease{pool: nil, entry: ent, shared: false}, nil
	}

	for {
		p.mu.Lock()
		if existing, ok := p.entries[key]; ok && !existing.dead && existing.refs > 0 {
			existing.refs++
			p.mu.Unlock()

			if probeSSHClientAlive(existing.client) {
				p.hits.Add(1)
				return &sshMuxLease{pool: p, entry: existing, shared: true}, nil
			}

			// Evict dead master, immediately abort its dead TCP socket so lingering subscribers wake up, and retry dial
			p.mu.Lock()
			existing.dead = true
			if p.entries[key] == existing {
				delete(p.entries, key)
			}
			existing.refs--
			p.mu.Unlock()
			existing.abortTransportNow()
			continue
		}

		if flight, waiting := p.inflight[key]; waiting {
			p.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight.done:
			}
			if flight.err != nil {
				return nil, flight.err
			}
			continue
		}

		flight := &sshMuxInflight{done: make(chan struct{})}
		p.inflight[key] = flight
		p.mu.Unlock()

		cli, rawC, jClis, jConns, closers, err := dialFn()

		p.mu.Lock()
		delete(p.inflight, key)
		if err != nil {
			flight.err = err
			close(flight.done)
			p.mu.Unlock()
			return nil, err
		}

		p.dials.Add(1)
		ent := &sshMuxEntry{
			key:         key,
			client:      cli,
			rawConn:     rawC,
			jumpClients: jClis,
			jumpConns:   jConns,
			closers:     closers,
			doneCh:      make(chan struct{}),
			refs:        1,
		}
		p.entries[key] = ent
		flight.entry = ent
		close(flight.done)
		p.mu.Unlock()

		return &sshMuxLease{pool: p, entry: ent, shared: false}, nil
	}
}

func (p *SSHMultiplexPool) releaseEntry(ent *sshMuxEntry) {
	if p == nil || ent == nil {
		return
	}
	p.mu.Lock()
	ent.refs--
	shouldClose := ent.refs <= 0
	if shouldClose && p.entries[ent.key] == ent {
		delete(p.entries, ent.key)
	}
	p.mu.Unlock()

	if shouldClose {
		ent.closeUnderlying()
	}
}

// acquireSSHMaster resolves or dials a reference-counted SSHv2 master connection (including any ProxyJump hops
// and agent signers) using DefaultSSHPool().
func acquireSSHMaster(ctx context.Context, req OpenRequest) (*sshMuxLease, error) {
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	muxEnabled := true
	if rawMux, exists := req.Config["multiplex"]; exists && rawMux != nil {
		muxEnabled = req.Config.Bool("multiplex")
	}
	key := computeSSHMuxKey(addr, req.Config, req.Transport)

	return DefaultSSHPool().acquire(ctx, muxEnabled, key, func() (*ssh.Client, net.Conn, []*ssh.Client, []net.Conn, []io.Closer, error) {
		var closers []io.Closer
		closeAllClosers := func() {
			for _, c := range closers {
				if c != nil {
					_ = c.Close()
				}
			}
		}

		targetLabel := req.Config.String("user") + "@" + addr
		sshCfg, agentCloser, err := buildSSHClientConfigWithAgentCloser(ctx, targetLabel, req.Config, req.AuthPrompt)
		if agentCloser != nil {
			closers = append(closers, agentCloser)
		}
		if err != nil {
			closeAllClosers()
			return nil, nil, nil, nil, nil, err
		}
		if req.HostKeyCallback != nil {
			sshCfg.HostKeyCallback = req.HostKeyCallback
		}

		transport := req.Transport
		var jumpClients []*ssh.Client
		var jumpConns []net.Conn
		closeJumps := func() {
			for i := len(jumpConns) - 1; i >= 0; i-- {
				abortNetConnImmediate(jumpConns[i])
			}
			go func(clis []*ssh.Client) {
				for i := len(clis) - 1; i >= 0; i-- {
					_ = clis[i].Close()
				}
			}(jumpClients)
		}
		if jumpSpec := strings.TrimSpace(req.Config.String("jump_host")); jumpSpec != "" && !strings.EqualFold(jumpSpec, "none") {
			var jClosers []io.Closer
			var jErr error
			transport, jumpClients, jumpConns, jClosers, jErr = dialSSHJumpChainWithClosers(ctx, transport, jumpSpec, req.Config, req.HostKeyCallback, req.AuthPrompt)
			closers = append(closers, jClosers...)
			if jErr != nil {
				closeAllClosers()
				return nil, nil, nil, nil, nil, fmt.Errorf("ssh jump host (%s): %w", jumpSpec, jErr)
			}
		}

		cli, rawConn, err := dialSSHClientOverTransport(ctx, transport, addr, sshCfg)
		if err != nil {
			closeJumps()
			closeAllClosers()
			return nil, nil, nil, nil, nil, fmt.Errorf("ssh connect %s: %w", addr, err)
		}
		return cli, rawConn, jumpClients, jumpConns, closers, nil
	})
}

func resolveMuxJumpCached(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "none") {
		return s
	}
	return sshconfig.ResolveProxyJumpFromFile(s, "")
}
