/**
 * @file raw_udp.go
 * @brief Raw UDP unicast, listener, and IPv4 multicast group protocol drivers.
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
	"syscall"
	"time"
)

// RawUDPDriver implements Raw UDP across four operating modes:
//   - unicast   (udp://)        : Unicast datagram client/peer
//   - listen    (udp-listen://) : Multi-peer UDP server tracking every sender endpoint
//   - broadcast (udp-bcast://)  : LAN/subnet broadcast sender & discovery receiver
//   - multicast (udp-mcast://)  : IPv4/IPv6 multicast group join (IGMP/MLD) + multicast sender
type RawUDPDriver struct{}

func NewRawUDPDriver() *RawUDPDriver { return &RawUDPDriver{} }

func (d *RawUDPDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "raw-udp",
		DisplayName:  "Raw UDP (Unicast / Listen / Broadcast / Multicast)",
		Category:     "Raw & Transport",
		Description:  "Boundary-preserving UDP datagram engine with IGMP multicast, LAN broadcast, and multi-peer tracking.",
		Schemes:      []string{"udp", "udp-listen", "udp-mcast", "udp-bcast"},
		Capabilities: CapPacket | CapStream | CapServer,
	}
}

func (d *RawUDPDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "Raw UDP Configuration",
		Fields: []FieldSpec{
			{
				Key:      "mode",
				Label:    "UDP Mode",
				Group:    "Basic",
				Type:     FieldSelect,
				Default:  "unicast",
				Required: true,
				Options: []SelectOption{
					{Value: "unicast", Label: "Unicast (Peer / Client)"},
					{Value: "listen", Label: "Server (Listen & Track Peers)"},
					{Value: "broadcast", Label: "Broadcast (LAN Discovery)"},
					{Value: "multicast", Label: "Multicast Group (IGMP / MLD)"},
				},
			},
			{
				Key:         "host",
				Label:       "Target / Bind / Group IP",
				Group:       "Basic",
				Placeholder: "192.168.1.50, 0.0.0.0, 255.255.255.255, or 239.255.0.1",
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
				Key:         "local_addr",
				Label:       "Local Bind Address (Optional)",
				Group:       "Network",
				Placeholder: "0.0.0.0:0",
				Type:        FieldString,
				VisibleWhen: &Condition{
					Field: "mode",
					In:    []any{"unicast", "broadcast"},
				},
			},
			{
				Key:         "iface",
				Label:       "Multicast Network Interface",
				Group:       "Multicast",
				Description: "Interface name (e.g. eth0, en0, lo); leave empty for system default multicast interface.",
				Type:        FieldString,
				VisibleWhen: &Condition{
					Field:  "mode",
					Equals: "multicast",
				},
			},
			{
				Key:     "multicast_ttl",
				Label:   "Multicast Hop Limit (TTL)",
				Group:   "Multicast",
				Type:    FieldInt,
				Default: 1,
				Min:     Float64Ptr(1),
				Max:     Float64Ptr(255),
				VisibleWhen: &Condition{
					Field:  "mode",
					Equals: "multicast",
				},
			},
			{
				Key:     "multicast_loop",
				Label:   "Enable Multicast Loopback",
				Group:   "Multicast",
				Type:    FieldBool,
				Default: true,
				VisibleWhen: &Condition{
					Field:  "mode",
					Equals: "multicast",
				},
			},
			{
				Key:     "max_datagram_size",
				Label:   "Max Datagram Buffer (Bytes)",
				Group:   "Advanced",
				Type:    FieldInt,
				Default: 65507,
				Min:     Float64Ptr(512),
				Max:     Float64Ptr(65535),
			},
		},
	}
}

func (d *RawUDPDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	mode := req.Config.String("mode")
	host := req.Config.String("host")
	port := req.Config.Int("port")
	targetStr := net.JoinHostPort(host, strconv.Itoa(port))

	sess := &RawUDPSession{
		core:            newSessionCore(req.SessionID, "raw-udp", req.URI, 4096),
		mode:            mode,
		maxDatagramSize: req.Config.Int("max_datagram_size"),
		peers:           make(map[string]*udpPeer),
		byAddr:          make(map[string]*udpPeer),
		streamCond:      sync.NewCond(&sync.Mutex{}),
		closeCh:         make(chan struct{}),
	}

	switch mode {
	case "listen":
		pc, err := req.Transport.ListenPacket(ctx, "udp", targetStr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-udp listen %s: %w", targetStr, err)
		}
		sess.pconn = pc
		sess.localAddr = pc.LocalAddr().String()
		sess.core.setState(StateListening, nil)
		sess.core.emitFrame(DirSystem, "", sess.localAddr, "",
			[]byte("UDP server listening on "+sess.localAddr),
			map[string]string{"event": "listening", "mode": "listen"})

	case "multicast":
		groupAddr, err := net.ResolveUDPAddr("udp", targetStr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-udp resolve multicast group %s: %w", targetStr, err)
		}
		if groupAddr.IP == nil || !groupAddr.IP.IsMulticast() {
			err := fmt.Errorf("raw-udp %s is not a valid multicast IP address", host)
			sess.core.setState(StateError, err)
			return nil, err
		}
		var ifi *net.Interface
		if ifName := req.Config.String("iface"); ifName != "" {
			ifi, err = net.InterfaceByName(ifName)
			if err != nil {
				sess.core.setState(StateError, err)
				return nil, fmt.Errorf("raw-udp multicast interface %q: %w", ifName, err)
			}
		}
		uconn, err := net.ListenMulticastUDP("udp", ifi, groupAddr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-udp join multicast %s: %w", targetStr, err)
		}
		configureMulticastSocket(uconn, ifi, req.Config.Int("multicast_ttl"), req.Config.Bool("multicast_loop"), groupAddr.IP.To4() != nil)

		sess.pconn = uconn
		sess.defaultTarget = groupAddr
		sess.localAddr = uconn.LocalAddr().String()
		sess.core.setState(StateConnected, nil)
		sess.core.emitFrame(DirSystem, "", sess.localAddr, groupAddr.String(),
			[]byte("Joined UDP multicast group "+groupAddr.String()),
			map[string]string{"event": "multicast_joined", "mode": "multicast"})

	case "unicast", "broadcast":
		if port == 0 {
			return nil, fmt.Errorf("raw-udp %s mode requires non-zero destination port", mode)
		}
		dstAddr, err := net.ResolveUDPAddr("udp", targetStr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-udp resolve target %s: %w", targetStr, err)
		}
		bindAddr := req.Config.String("local_addr")
		if bindAddr == "" {
			if dstAddr.IP != nil && dstAddr.IP.To4() == nil {
				bindAddr = "[::]:0"
			} else {
				bindAddr = "0.0.0.0:0"
			}
		}
		pc, err := req.Transport.ListenPacket(ctx, "udp", bindAddr)
		if err != nil {
			sess.core.setState(StateError, err)
			return nil, fmt.Errorf("raw-udp bind %s: %w", bindAddr, err)
		}
		if mode == "broadcast" {
			enableBroadcastSocket(pc)
		}
		sess.pconn = pc
		sess.defaultTarget = dstAddr
		sess.localAddr = pc.LocalAddr().String()
		sess.core.setState(StateConnected, nil)

	default:
		return nil, fmt.Errorf("raw-udp unsupported mode %q", mode)
	}

	go sess.readDatagramLoop()
	return sess, nil
}

type udpPeer struct {
	id          string
	addr        net.Addr
	addrStr     string
	firstSeenAt time.Time
	lastActive  atomic.Int64
	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
}

// RawUDPSession implements Session, PacketSession, StreamSession, and ServerSession.
type RawUDPSession struct {
	core            *sessionCore
	mode            string
	maxDatagramSize int

	pconn         net.PacketConn
	localAddr     string
	defaultTarget *net.UDPAddr

	peersMu sync.RWMutex
	peers   map[string]*udpPeer
	byAddr  map[string]*udpPeer
	peerSeq atomic.Uint64

	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ PacketSession = (*RawUDPSession)(nil)
	_ StreamSession = (*RawUDPSession)(nil)
	_ ServerSession = (*RawUDPSession)(nil)
)

func (s *RawUDPSession) ID() string          { return s.core.ID() }
func (s *RawUDPSession) Protocol() string    { return s.core.Protocol() }
func (s *RawUDPSession) URI() string         { return s.core.URI() }
func (s *RawUDPSession) State() SessionState { return s.core.State() }
func (s *RawUDPSession) ListenAddr() string  { return s.localAddr }

func (s *RawUDPSession) Stats() SessionStats {
	s.peersMu.RLock()
	active := len(s.peers)
	s.peersMu.RUnlock()
	return s.core.statsSnapshot(active)
}

func (s *RawUDPSession) OnStateChange(fn func(SessionState, error)) func() {
	return s.core.OnStateChange(fn)
}

func (s *RawUDPSession) Tap(fn func(Frame)) func() {
	return s.core.Tap(fn)
}

func (s *RawUDPSession) getOrTrackPeer(addr net.Addr) *udpPeer {
	key := addr.String()
	now := time.Now()

	s.peersMu.RLock()
	existing, ok := s.byAddr[key]
	s.peersMu.RUnlock()
	if ok {
		existing.lastActive.Store(now.UnixNano())
		return existing
	}

	s.peersMu.Lock()
	defer s.peersMu.Unlock()
	if existing, ok = s.byAddr[key]; ok {
		existing.lastActive.Store(now.UnixNano())
		return existing
	}

	id := fmt.Sprintf("udp-peer-%d", s.peerSeq.Add(1))
	p := &udpPeer{
		id:          id,
		addr:        addr,
		addrStr:     key,
		firstSeenAt: now,
	}
	p.lastActive.Store(now.UnixNano())
	s.peers[id] = p
	s.byAddr[key] = p
	return p
}

func (s *RawUDPSession) readDatagramLoop() {
	buf := make([]byte, s.maxDatagramSize)
	for {
		n, raddr, err := s.pconn.ReadFrom(buf)
		if n > 0 && raddr != nil {
			datagram := buf[:n]
			peer := s.getOrTrackPeer(raddr)
			peer.rxBytes.Add(uint64(n))

			s.streamCond.L.Lock()
			if !s.streamClosed {
				if overflow := s.streamBuf.Len() + len(datagram) - maxStreamBacklog; overflow > 0 {
					_ = s.streamBuf.Next(overflow)
				}
				_, _ = s.streamBuf.Write(datagram)
				s.streamCond.Broadcast()
			}
			s.streamCond.L.Unlock()

			meta := map[string]string{"mode": s.mode}
			s.core.emitFrame(DirRX, peer.id, s.localAddr, peer.addrStr, datagram, meta)
		}
		if err != nil {
			select {
			case <-s.closeCh:
				return
			default:
				s.core.setState(StateError, err)
				return
			}
		}
	}
}

// SendFrame transmits a single UDP datagram preserving exact packet boundaries.
func (s *RawUDPSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	targets, err := s.resolveTargets(opts)
	if err != nil {
		return err
	}

	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = s.pconn.SetWriteDeadline(deadline)
		defer func() { _ = s.pconn.SetWriteDeadline(time.Time{}) }()
	}

	var firstErr error
	for _, dst := range targets {
		n, wErr := s.pconn.WriteTo(payload, dst.addr)
		if wErr != nil {
			if firstErr == nil {
				firstErr = wErr
			}
			continue
		}
		peerID := ""
		if dst.peer != nil {
			dst.peer.lastActive.Store(time.Now().UnixNano())
			dst.peer.txBytes.Add(uint64(n))
			peerID = dst.peer.id
		}
		meta := map[string]string{"mode": s.mode}
		for k, v := range opts.Meta {
			meta[k] = v
		}
		s.core.emitFrame(DirTX, peerID, s.localAddr, dst.addr.String(), payload[:n], meta)
	}
	return firstErr
}

type udpTarget struct {
	addr net.Addr
	peer *udpPeer
}

func (s *RawUDPSession) resolveTargets(opts SendOptions) ([]udpTarget, error) {
	if opts.RemoteAddr != "" {
		uaddr, err := net.ResolveUDPAddr("udp", opts.RemoteAddr)
		if err != nil {
			return nil, fmt.Errorf("raw-udp resolve RemoteAddr %q: %w", opts.RemoteAddr, err)
		}
		peer := s.getOrTrackPeer(uaddr)
		return []udpTarget{{addr: uaddr, peer: peer}}, nil
	}

	s.peersMu.RLock()
	defer s.peersMu.RUnlock()

	if opts.Broadcast {
		if len(s.peers) > 0 {
			list := make([]udpTarget, 0, len(s.peers))
			for _, p := range s.peers {
				list = append(list, udpTarget{addr: p.addr, peer: p})
			}
			return list, nil
		}
		if s.defaultTarget != nil {
			return []udpTarget{{addr: s.defaultTarget}}, nil
		}
		return nil, ErrPeerNotFound
	}

	if opts.TargetPeerID != "" {
		p, ok := s.peers[opts.TargetPeerID]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, opts.TargetPeerID)
		}
		return []udpTarget{{addr: p.addr, peer: p}}, nil
	}

	if s.defaultTarget != nil {
		return []udpTarget{{addr: s.defaultTarget}}, nil
	}

	if len(s.peers) == 1 {
		for _, p := range s.peers {
			return []udpTarget{{addr: p.addr, peer: p}}, nil
		}
	}

	return nil, fmt.Errorf("raw-udp listen session has %d tracked peers; specify TargetPeerID, RemoteAddr, or Broadcast=true: %w", len(s.peers), ErrNoTargetAddress)
}

func (s *RawUDPSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

func (s *RawUDPSession) Read(p []byte) (int, error) {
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

func (s *RawUDPSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *RawUDPSession) Resize(cols, rows int) error                        { return nil }
func (s *RawUDPSession) SetControlLine(line ControlLine, active bool) error { return ErrUnsupportedFeature }
func (s *RawUDPSession) ControlLines() (map[ControlLine]bool, error)        { return nil, ErrUnsupportedFeature }
func (s *RawUDPSession) SendBreak(duration time.Duration) error             { return ErrUnsupportedFeature }

func (s *RawUDPSession) Peers() []PeerInfo {
	s.peersMu.RLock()
	out := make([]PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, PeerInfo{
			ID:          p.id,
			RemoteAddr:  p.addrStr,
			LocalAddr:   s.localAddr,
			ConnectedAt: p.firstSeenAt,
			LastActive:  time.Unix(0, p.lastActive.Load()),
			RXBytes:     p.rxBytes.Load(),
			TXBytes:     p.txBytes.Load(),
		})
	}
	s.peersMu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DisconnectPeer removes a tracked UDP peer entry from the active peer table.
func (s *RawUDPSession) DisconnectPeer(peerID string) error {
	s.peersMu.Lock()
	defer s.peersMu.Unlock()
	p, ok := s.peers[peerID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrPeerNotFound, peerID)
	}
	delete(s.byAddr, p.addrStr)
	delete(s.peers, peerID)
	return nil
}

func (s *RawUDPSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)

		if s.pconn != nil {
			_ = s.pconn.Close()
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

func enableBroadcastSocket(pc net.PacketConn) {
	sc, ok := pc.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		setSockOptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
}

func configureMulticastSocket(uconn *net.UDPConn, ifi *net.Interface, ttl int, loop bool, isIPv4 bool) {
	rc, err := uconn.SyscallConn()
	if err != nil {
		return
	}
	loopInt := 0
	if loop {
		loopInt = 1
	}
	_ = rc.Control(func(fd uintptr) {
		if isIPv4 {
			setSockOptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl)
			setSockOptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, loopInt)
		} else {
			setSockOptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, ttl)
			setSockOptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, loopInt)
			if ifi != nil {
				setSockOptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifi.Index)
			}
		}
	})
}
