/**
 * @file raw_tcp.go
 * @brief Raw TCP client and multi-peer TCP listener protocol drivers.
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// RawTCPDriver implements Raw TCP in both Client (tcp://) and Multi-Client Server (tcp-listen://) roles.
type RawTCPDriver struct{}

func NewRawTCPDriver() *RawTCPDriver { return &RawTCPDriver{} }

func (d *RawTCPDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "raw-tcp",
		DisplayName:  "Raw TCP (Client & Listener)",
		Category:     "Raw & Transport",
		Description:  "Direct TCP byte-stream and framed packet client/server with multi-peer broadcast.",
		Schemes:      []string{"tcp", "tcp-listen"},
		Capabilities: CapStream | CapPacket | CapServer,
	}
}

func (d *RawTCPDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "Raw TCP Configuration",
		Fields: []FieldSpec{
			{
				Key:      "role",
				Label:    "Connection Role",
				Group:    "Basic",
				Type:     FieldSelect,
				Default:  "client",
				Required: true,
				Options: []SelectOption{
					{Value: "client", Label: "Client (Connect)"},
					{Value: "server", Label: "Server (Listen)"},
				},
			},
			{
				Key:         "host",
				Label:       "Host / Bind IP",
				Group:       "Basic",
				Placeholder: "192.168.1.10 or 0.0.0.0",
				Type:        FieldString,
				Default:     "127.0.0.1",
				Required:    true,
			},
			{
				Key:      "port",
				Label:    "Port",
				Group:    "Basic",
				Type:     FieldInt,
				Required: true,
				Min:      Float64Ptr(0),
				Max:      Float64Ptr(65535),
			},
			{
				Key:     "nodelay",
				Label:   "TCP_NODELAY (Disable Nagle)",
				Group:   "Network",
				Type:    FieldBool,
				Default: true,
			},
			{
				Key:     "keepalive",
				Label:   "TCP KeepAlive Interval",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 15 * time.Second,
			},
			{
				Key:     "connect_timeout",
				Label:   "Connect Timeout",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 10 * time.Second,
				VisibleWhen: &Condition{
					Field:  "role",
					Equals: "client",
				},
			},
			{
				Key:     "max_peers",
				Label:   "Max Concurrent Clients",
				Group:   "Server",
				Type:    FieldInt,
				Default: 64,
				Min:     Float64Ptr(1),
				Max:     Float64Ptr(4096),
				VisibleWhen: &Condition{
					Field:  "role",
					Equals: "server",
				},
			},
			{
				Key:     "read_chunk_size",
				Label:   "Read Buffer Chunk (Bytes)",
				Group:   "Advanced",
				Type:    FieldInt,
				Default: 16384,
				Min:     Float64Ptr(256),
				Max:     Float64Ptr(1048576),
			},
		},
	}
}

func (d *RawTCPDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	role := req.Config.String("role")
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))

	if role != "server" && req.Config.Int("port") == 0 {
		return nil, fmt.Errorf("raw-tcp client requires non-zero port")
	}

	sess := &RawTCPSession{
		core:         newSessionCore(req.SessionID, "raw-tcp", req.URI, 4096),
		role:         role,
		chunkSize:    req.Config.Int("read_chunk_size"),
		noDelay:      req.Config.Bool("nodelay"),
		maxPeers:     req.Config.Int("max_peers"),
		baseSplitter: req.Splitter,
		peers:        make(map[string]*tcpPeer),
		streamCond:   sync.NewCond(&sync.Mutex{}),
		closeCh:      make(chan struct{}),
	}

	if role == "server" {
		ln, err := req.Transport.ListenStream(ctx, "tcp", addr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-tcp listen %s: %w", addr, err)
		}
		sess.listener = ln
		sess.listenAddr = ln.Addr().String()
		sess.core.setState(StateListening, nil)
		sess.core.emitFrame(DirSystem, "", sess.listenAddr, "", []byte("TCP server listening on "+sess.listenAddr), map[string]string{"event": "listening"})
		go sess.acceptLoop()
		return sess, nil
	}

	conn, err := req.Transport.DialContext(ctx, "tcp", addr)
	if err != nil {
		sess.core.setState(StateError, err)
		return nil, fmt.Errorf("raw-tcp dial %s: %w", addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(sess.noDelay)
	}
	sess.listenAddr = conn.LocalAddr().String()
	peer := sess.registerPeer(conn)
	sess.defaultPeerID = peer.id
	sess.core.setState(StateConnected, nil)
	go sess.readPeerLoop(peer)
	return sess, nil
}

type tcpPeer struct {
	id          string
	conn        net.Conn
	localAddr   string
	remoteAddr  string
	connectedAt time.Time
	lastActive  atomic.Int64
	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	splitter    FrameSplitter
	writeMu     sync.Mutex
	closeOnce   sync.Once
}

func (p *tcpPeer) close() error {
	p.closeOnce.Do(func() {
		if asyncSp, ok := p.splitter.(AsyncFrameSplitter); ok {
			_ = asyncSp.Close()
		}
		abortNetConnImmediate(p.conn)
	})
	return nil
}

// RawTCPSession implements Session, StreamSession, PacketSession, and ServerSession.
type RawTCPSession struct {
	core *sessionCore
	role string

	chunkSize    int
	noDelay      bool
	maxPeers     int
	baseSplitter FrameSplitter

	listener      net.Listener
	listenAddr    string
	defaultPeerID string

	peersMu sync.RWMutex
	peers   map[string]*tcpPeer
	peerSeq atomic.Uint64

	streamActive atomic.Bool
	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ StreamSession = (*RawTCPSession)(nil)
	_ PacketSession = (*RawTCPSession)(nil)
	_ ServerSession = (*RawTCPSession)(nil)
)

func (s *RawTCPSession) ID() string          { return s.core.ID() }
func (s *RawTCPSession) Protocol() string    { return s.core.Protocol() }
func (s *RawTCPSession) URI() string         { return s.core.URI() }
func (s *RawTCPSession) State() SessionState { return s.core.State() }
func (s *RawTCPSession) ListenAddr() string  { return s.listenAddr }

func (s *RawTCPSession) Stats() SessionStats {
	s.peersMu.RLock()
	active := len(s.peers)
	s.peersMu.RUnlock()
	return s.core.statsSnapshot(active)
}

func (s *RawTCPSession) OnStateChange(fn func(SessionState, error)) func() {
	return s.core.OnStateChange(fn)
}

func (s *RawTCPSession) Tap(fn func(Frame)) func() {
	return s.core.Tap(fn)
}

func (s *RawTCPSession) registerPeer(conn net.Conn) *tcpPeer {
	id := fmt.Sprintf("peer-%d", s.peerSeq.Add(1))
	now := time.Now()
	sp := s.newPeerSplitter()
	p := &tcpPeer{
		id:          id,
		conn:        conn,
		localAddr:   conn.LocalAddr().String(),
		remoteAddr:  conn.RemoteAddr().String(),
		connectedAt: now,
		splitter:    sp,
	}
	p.lastActive.Store(now.UnixNano())

	// Wire asynchronous timer emissions (e.g. IdleTimeoutSplitter) directly into frame emission.
	if asyncSp, ok := sp.(AsyncFrameSplitter); ok {
		asyncSp.SetAsyncEmit(func(rawFrame []byte) {
			s.deliverPeerRXFrame(p, rawFrame)
		})
	}

	s.peersMu.Lock()
	s.peers[id] = p
	s.peersMu.Unlock()
	return p
}

func (s *RawTCPSession) newPeerSplitter() FrameSplitter {
	if s.baseSplitter == nil {
		return PassthroughSplitter{}
	}
	if cloner, ok := s.baseSplitter.(CloneableSplitter); ok {
		return cloner.CloneSplitter()
	}
	return s.baseSplitter
}

func (s *RawTCPSession) deliverPeerRXFrame(peer *tcpPeer, rawFrame []byte) {
	if post, ok := peer.splitter.(FramePostProcessor); ok {
		payload, meta, keep := post.ProcessRX(rawFrame)
		if !keep {
			s.core.dropped.Add(1)
			return
		}
		s.core.emitFrame(DirRX, peer.id, peer.localAddr, peer.remoteAddr, payload, meta)
		return
	}
	s.core.emitFrame(DirRX, peer.id, peer.localAddr, peer.remoteAddr, rawFrame, nil)
}

func (s *RawTCPSession) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.closeCh:
				return
			default:
				s.core.setState(StateError, err)
				return
			}
		}

		s.peersMu.RLock()
		count := len(s.peers)
		s.peersMu.RUnlock()
		if s.maxPeers > 0 && count >= s.maxPeers {
			_ = conn.Close()
			s.core.emitFrame(DirSystem, "", s.listenAddr, conn.RemoteAddr().String(),
				[]byte("Rejected client: max_peers limit reached"),
				map[string]string{"event": "peer_rejected"})
			continue
		}

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(s.noDelay)
		}
		peer := s.registerPeer(conn)
		s.core.emitFrame(DirSystem, peer.id, peer.localAddr, peer.remoteAddr,
			[]byte(fmt.Sprintf("Client connected: %s (%s)", peer.remoteAddr, peer.id)),
			map[string]string{"event": "peer_connected"})
		go s.readPeerLoop(peer)
	}
}

func (s *RawTCPSession) readPeerLoop(peer *tcpPeer) {
	buf := make([]byte, s.chunkSize)
	defer func() {
		for _, trailing := range peer.splitter.Flush() {
			if len(trailing) > 0 {
				s.deliverPeerRXFrame(peer, trailing)
			}
		}
		_ = peer.close()
		s.peersMu.Lock()
		delete(s.peers, peer.id)
		remaining := len(s.peers)
		s.peersMu.Unlock()

		if s.role == "server" {
			s.core.emitFrame(DirSystem, peer.id, peer.localAddr, peer.remoteAddr,
				[]byte(fmt.Sprintf("Client disconnected: %s (%s)", peer.remoteAddr, peer.id)),
				map[string]string{"event": "peer_disconnected"})
		} else if remaining == 0 {
			_ = s.Close()
		}
	}()

	for {
		n, err := peer.conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			peer.lastActive.Store(time.Now().UnixNano())
			peer.rxBytes.Add(uint64(n))

			s.pushStreamBytes(chunk)

			frames := peer.splitter.Feed(chunk)
			for _, fBytes := range frames {
				s.deliverPeerRXFrame(peer, fBytes)
			}
		}
		if err != nil {
			return
		}
	}
}

const maxStreamBacklog = 512 * 1024

func (s *RawTCPSession) pushStreamBytes(chunk []byte) {
	s.streamCond.L.Lock()
	if s.streamActive.Load() {
		for s.streamBuf.Len() >= maxStreamBacklog && !s.streamClosed {
			s.streamCond.Wait()
		}
		if !s.streamClosed {
			_, _ = s.streamBuf.Write(chunk)
			s.streamCond.Broadcast()
		}
	} else if !s.streamClosed {
		if overflow := s.streamBuf.Len() + len(chunk) - maxStreamBacklog; overflow > 0 {
			_ = s.streamBuf.Next(overflow)
		}
		_, _ = s.streamBuf.Write(chunk)
		s.streamCond.Broadcast()
	}
	s.streamCond.L.Unlock()
}

func (s *RawTCPSession) Read(p []byte) (int, error) {
	s.streamActive.Store(true)

	s.streamCond.L.Lock()
	defer s.streamCond.L.Unlock()

	for s.streamBuf.Len() == 0 && !s.streamClosed {
		s.streamCond.Wait()
	}
	if s.streamBuf.Len() > 0 {
		n, err := s.streamBuf.Read(p)
		s.streamCond.Broadcast()
		return n, err
	}
	return 0, io.EOF
}

func (s *RawTCPSession) Write(p []byte) (int, error) {
	opts := SendOptions{Broadcast: s.role == "server"}
	if err := s.SendFrame(context.Background(), p, opts); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *RawTCPSession) Resize(cols, rows int) error                        { return nil }
func (s *RawTCPSession) SetControlLine(line ControlLine, active bool) error { return ErrUnsupportedFeature }
func (s *RawTCPSession) ControlLines() (map[ControlLine]bool, error)        { return nil, ErrUnsupportedFeature }
func (s *RawTCPSession) SendBreak(duration time.Duration) error             { return ErrUnsupportedFeature }

func (s *RawTCPSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	wirePayload := payload
	if !opts.RawBypassCRC && s.baseSplitter != nil {
		if post, ok := s.baseSplitter.(FramePostProcessor); ok {
			wirePayload = post.PrepareTX(payload)
		}
	}

	targets, err := s.resolveTargets(opts)
	if err != nil {
		return err
	}

	deadline, hasDeadline := ctx.Deadline()
	var firstErr error
	for _, peer := range targets {
		peer.writeMu.Lock()
		if hasDeadline {
			_ = peer.conn.SetWriteDeadline(deadline)
		}
		n, wErr := peer.conn.Write(wirePayload)
		if hasDeadline {
			_ = peer.conn.SetWriteDeadline(time.Time{})
		}
		peer.writeMu.Unlock()

		if wErr != nil {
			if firstErr == nil {
				firstErr = wErr
			}
			continue
		}
		peer.lastActive.Store(time.Now().UnixNano())
		peer.txBytes.Add(uint64(n))
		s.core.emitFrame(DirTX, peer.id, peer.localAddr, peer.remoteAddr, wirePayload[:n], opts.Meta)
	}
	return firstErr
}

func (s *RawTCPSession) resolveTargets(opts SendOptions) ([]*tcpPeer, error) {
	s.peersMu.RLock()
	defer s.peersMu.RUnlock()

	if len(s.peers) == 0 {
		return nil, ErrPeerNotFound
	}
	if opts.Broadcast {
		list := make([]*tcpPeer, 0, len(s.peers))
		for _, p := range s.peers {
			list = append(list, p)
		}
		return list, nil
	}
	if opts.TargetPeerID != "" {
		p, ok := s.peers[opts.TargetPeerID]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, opts.TargetPeerID)
		}
		return []*tcpPeer{p}, nil
	}
	if opts.RemoteAddr != "" {
		for _, p := range s.peers {
			if p.remoteAddr == opts.RemoteAddr {
				return []*tcpPeer{p}, nil
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, opts.RemoteAddr)
	}
	if s.defaultPeerID != "" {
		if p, ok := s.peers[s.defaultPeerID]; ok {
			return []*tcpPeer{p}, nil
		}
	}
	if len(s.peers) == 1 {
		for _, p := range s.peers {
			return []*tcpPeer{p}, nil
		}
	}
	return nil, fmt.Errorf("raw-tcp server has %d peers; specify TargetPeerID or Broadcast=true: %w", len(s.peers), ErrNoTargetAddress)
}

func (s *RawTCPSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

func (s *RawTCPSession) Peers() []PeerInfo {
	s.peersMu.RLock()
	out := make([]PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, PeerInfo{
			ID:          p.id,
			RemoteAddr:  p.remoteAddr,
			LocalAddr:   p.localAddr,
			ConnectedAt: p.connectedAt,
			LastActive:  time.Unix(0, p.lastActive.Load()),
			RXBytes:     p.rxBytes.Load(),
			TXBytes:     p.txBytes.Load(),
		})
	}
	s.peersMu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *RawTCPSession) DisconnectPeer(peerID string) error {
	s.peersMu.RLock()
	p, ok := s.peers[peerID]
	s.peersMu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrPeerNotFound, peerID)
	}
	return p.close()
}

func (s *RawTCPSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)

		if s.listener != nil {
			_ = s.listener.Close()
		}

		s.peersMu.Lock()
		peers := make([]*tcpPeer, 0, len(s.peers))
		for _, p := range s.peers {
			peers = append(peers, p)
		}
		s.peersMu.Unlock()

		for _, p := range peers {
			_ = p.close()
		}

		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()

		s.core.closeRing()
		s.core.setState(StateClosed, nil)
	})
	return nil
}
