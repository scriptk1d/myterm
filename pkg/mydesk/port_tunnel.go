// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file port_tunnel.go
 * @brief Self-Hosted Public Raw TCP & Raw UDP Port Penetration (`RelayServer` + `PortTunnelManager`),
 *        enabling any `myterm` client behind NAT/CGNAT to expose local or LAN TCP and UDP services
 *        onto real public `RelayIP:Port` endpoints with forward-secret `MRLY v2` WAN encryption
 *        (`X25519 + AES-256-GCM/ChaCha20-Poly1305`) and adaptive SIMD Zstandard compression.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	portTunCtrlPing    byte = 0x30
	portTunCtrlPong    byte = 0x31
	portTunCtrlOpenTCP byte = 0x32 // [0x32 || 16-byte streamNonce]
	portTunCtrlUDPData byte = 0x33 // [0x33 || addrLen(1B) || peerAddr || dataLen(2B) || payload]

	maxTunUDPDatagramSize = 32768
)

// RelayPortMappingInfo describes one active public TCP or UDP port penetration listener on `RelayServer`.
type RelayPortMappingInfo struct {
	ID           string
	Name         string
	Protocol     string // "tcp" or "udp"
	PublicPort   int
	ActiveConns  int64
	BytesRelayed uint64
}

type portTunnelRegReq struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"` // "tcp" or "udp"
	RemotePort int    `json:"remote_port"`
}

type portTunnelRegResp struct {
	OK           bool   `json:"ok"`
	AssignedPort int    `json:"assigned_port"`
	Error        string `json:"error,omitempty"`
}

const (
	maxRelayActiveUDPPeers = 2048
	relayUDPPeerTTL        = 60 * time.Second
	maxClientTunUDPPeers   = 256
)

type relayPortTunnelEntry struct {
	peersMu        sync.Mutex
	activeUDPPeers map[string]int64
	id             string
	name           string
	proto          string
	publicPort     int
	ctrlConn       net.Conn
	writeMu        sync.Mutex
	tcpLn          net.Listener
	udpConn        net.PacketConn
	activeConns    atomic.Int64
	bytesRelayed   atomic.Uint64
	closed         atomic.Bool
}

func (e *relayPortTunnelEntry) closeAll() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	if e.tcpLn != nil {
		_ = e.tcpLn.Close()
	}
	if e.udpConn != nil {
		_ = e.udpConn.Close()
	}
	if e.ctrlConn != nil {
		_ = e.ctrlConn.Close()
	}
}

func (e *relayPortTunnelEntry) writeFrame(frame []byte) error {
	e.writeMu.Lock()
	defer e.writeMu.Unlock()
	_ = e.ctrlConn.SetWriteDeadline(time.Now().Add(6 * time.Second))
	err := writeFull(e.ctrlConn, frame)
	_ = e.ctrlConn.SetWriteDeadline(time.Time{})
	return err
}

func writeLenPrefixedJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 65535 {
		return errors.New("mydesk: metadata payload exceeds 64KB")
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(b)))
	copy(frame[2:], b)
	return writeFull(w, frame)
}

func readLenPrefixedJSON(r io.Reader, dst any) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > 65535 {
		return errors.New("mydesk: invalid metadata length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

// --- RelayServer Public TCP & UDP Port Penetration Handlers ---

func (rs *RelayServer) servePortTunnelRegistration(conn net.Conn, clientID string, sec *relayPendingSecUpgrade) {
	var err error
	conn, err = acceptRelayStatusOK(conn, sec)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req portTunnelRegReq
	if err := readLenPrefixedJSON(conn, &req); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "tcp" && proto != "udp" {
		_ = writeLenPrefixedJSON(conn, portTunnelRegResp{OK: false, Error: "unsupported protocol (must be tcp or udp)"})
		_ = conn.Close()
		return
	}
	if req.RemotePort < 0 || req.RemotePort > 65535 {
		_ = writeLenPrefixedJSON(conn, portTunnelRegResp{OK: false, Error: "remote_port must be 0..65535"})
		_ = conn.Close()
		return
	}

	// Determine bind host from RelayServer's own listenAddr so loopback tests stay on 127.0.0.1 while 0.0.0.0 binds all interfaces
	rs.mu.Lock()
	relayBindHost, relayPortStr, _ := net.SplitHostPort(rs.listenAddr)
	rs.mu.Unlock()
	relayPort, _ := strconv.Atoi(relayPortStr)
	if req.RemotePort != 0 && req.RemotePort == relayPort {
		_ = writeLenPrefixedJSON(conn, portTunnelRegResp{OK: false, Error: "remote_port collides with relay control port"})
		_ = conn.Close()
		return
	}
	if relayBindHost == "" {
		relayBindHost = "0.0.0.0"
	}
	bindTarget := net.JoinHostPort(relayBindHost, strconv.Itoa(req.RemotePort))

	entry := &relayPortTunnelEntry{
		id:       clientID,
		name:     strings.TrimSpace(req.Name),
		proto:    proto,
		ctrlConn: conn,
	}

	var assignedPort int
	if proto == "tcp" {
		ln, err := net.Listen("tcp", bindTarget)
		if err != nil {
			_ = writeLenPrefixedJSON(conn, portTunnelRegResp{OK: false, Error: err.Error()})
			_ = conn.Close()
			return
		}
		entry.tcpLn = ln
		_, pStr, _ := net.SplitHostPort(ln.Addr().String())
		assignedPort, _ = strconv.Atoi(pStr)
	} else {
		uc, err := net.ListenPacket("udp", bindTarget)
		if err != nil {
			_ = writeLenPrefixedJSON(conn, portTunnelRegResp{OK: false, Error: err.Error()})
			_ = conn.Close()
			return
		}
		entry.udpConn = uc
		_, pStr, _ := net.SplitHostPort(uc.LocalAddr().String())
		assignedPort, _ = strconv.Atoi(pStr)
	}
	entry.publicPort = assignedPort
	mapKey := fmt.Sprintf("%s:%d", proto, assignedPort)

	rs.mu.Lock()
	if old := rs.portMappings[mapKey]; old != nil {
		old.closeAll()
	}
	rs.portMappings[mapKey] = entry
	rs.mu.Unlock()

	if err := writeLenPrefixedJSON(conn, portTunnelRegResp{OK: true, AssignedPort: assignedPort}); err != nil {
		entry.closeAll()
		rs.mu.Lock()
		if rs.portMappings[mapKey] == entry {
			delete(rs.portMappings, mapKey)
		}
		rs.mu.Unlock()
		return
	}

	defer func() {
		entry.closeAll()
		rs.mu.Lock()
		if rs.portMappings[mapKey] == entry {
			delete(rs.portMappings, mapKey)
		}
		rs.mu.Unlock()
	}()

	if proto == "tcp" {
		go rs.acceptPublicTCPForTunnel(entry)
	} else {
		go rs.forwardPublicUDPToTunnel(entry)
	}

	// Read control frames (`Ping` or `UDPData` replies from client)
	var tag [1]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(65 * time.Second))
		if _, err := io.ReadFull(conn, tag[:]); err != nil {
			return
		}
		switch tag[0] {
		case portTunCtrlPing:
			if err := entry.writeFrame([]byte{portTunCtrlPong}); err != nil {
				return
			}
		case portTunCtrlUDPData:
			var aLen [1]byte
			if _, err := io.ReadFull(conn, aLen[:]); err != nil || aLen[0] == 0 {
				return
			}
			addrBuf := make([]byte, int(aLen[0]))
			if _, err := io.ReadFull(conn, addrBuf); err != nil {
				return
			}
			var dLenBuf [2]byte
			if _, err := io.ReadFull(conn, dLenBuf[:]); err != nil {
				return
			}
			dLen := int(binary.BigEndian.Uint16(dLenBuf[:]))
			if dLen > maxTunUDPDatagramSize {
				return
			}
			payload := make([]byte, dLen)
			if dLen > 0 {
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
			}
			peerStr := string(addrBuf)
			if entry.udpConn != nil && entry.isAllowedUDPPeer(peerStr, time.Now().UnixNano()) {
				if dstAddr, rErr := net.ResolveUDPAddr("udp", peerStr); rErr == nil {
					n, _ := entry.udpConn.WriteTo(payload, dstAddr)
					if n > 0 {
						entry.bytesRelayed.Add(uint64(n))
						rs.bytesRelayed.Add(uint64(n))
					}
				}
			}
		default:
			return
		}
	}
}

func (rs *RelayServer) acceptPublicTCPForTunnel(entry *relayPortTunnelEntry) {
	for {
		extConn, err := entry.tcpLn.Accept()
		if err != nil {
			return
		}
		if tc, ok := extConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
		}
		go func(ext net.Conn) {
			var sid [16]byte
			if _, rErr := io.ReadFull(rand.Reader, sid[:]); rErr != nil {
				_ = ext.Close()
				return
			}
			waitCh := make(chan net.Conn, 1)
			rs.mu.Lock()
			rs.pendingSess[sid] = waitCh
			rs.mu.Unlock()

			var openFrame [17]byte
			openFrame[0] = portTunCtrlOpenTCP
			copy(openFrame[1:17], sid[:])
			if wErr := entry.writeFrame(openFrame[:]); wErr != nil {
				rs.mu.Lock()
				delete(rs.pendingSess, sid)
				rs.mu.Unlock()
				_ = ext.Close()
				return
			}

			select {
			case tunStream := <-waitCh:
				entry.activeConns.Add(1)
				rs.splicePortTunnelTCP(entry, tunStream, ext)
				entry.activeConns.Add(-1)
			case <-time.After(8 * time.Second):
				rs.mu.Lock()
				delete(rs.pendingSess, sid)
				rs.mu.Unlock()
				_ = ext.Close()
			}
		}(extConn)
	}
}

func (rs *RelayServer) splicePortTunnelTCP(entry *relayPortTunnelEntry, a, b net.Conn) {
	rs.activeSessions.Add(1)
	rs.totalSessions.Add(1)
	defer rs.activeSessions.Add(-1)

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, relaySecureMaxChunkPlain)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				entry.bytesRelayed.Add(uint64(n))
				rs.bytesRelayed.Add(uint64(n))
				if wErr := writeFull(dst, buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = dst.Close()
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func (rs *RelayServer) forwardPublicUDPToTunnel(entry *relayPortTunnelEntry) {
	buf := make([]byte, maxTunUDPDatagramSize)
	for {
		n, extAddr, err := entry.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n <= 0 || n > maxTunUDPDatagramSize {
			continue
		}
		addrStr := extAddr.String()
		if len(addrStr) == 0 || len(addrStr) > 128 {
			continue
		}
		entry.recordActiveUDPPeer(addrStr, time.Now().UnixNano())
		frame := make([]byte, 1+1+len(addrStr)+2+n)
		frame[0] = portTunCtrlUDPData
		frame[1] = byte(len(addrStr))
		copy(frame[2:2+len(addrStr)], addrStr)
		binary.BigEndian.PutUint16(frame[2+len(addrStr):4+len(addrStr)], uint16(n))
		copy(frame[4+len(addrStr):], buf[:n])

		entry.bytesRelayed.Add(uint64(n))
		rs.bytesRelayed.Add(uint64(n))
		if wErr := entry.writeFrame(frame); wErr != nil {
			return
		}
	}
}

// --- Client-Side Public TCP & UDP Port Penetration Manager (`PortTunnelManager`) ---

// PortTunnelSpec configures one outbound local-to-public TCP or UDP port penetration rule.
type PortTunnelSpec struct {
	Name        string // Human-friendly label (e.g. "Office SSH" or "FPGA Telemetry UDP")
	RelayAddr   string // Self-hosted Relay Hub ("relay.example.com:21118")
	RelayToken  string // Optional Relay Hub authentication token
	Protocol    string // "tcp" or "udp"
	LocalTarget string // Local or LAN origin ("127.0.0.1:22", "192.168.1.50:5000")
	RemotePort  int    // Desired public port on Relay Hub (0 = auto-assign open port)
}

// PortTunnelSnapshot reports runtime state and traffic counters of one client-side port penetration rule.
type PortTunnelSnapshot struct {
	ID             string
	Name           string
	Protocol       string
	RelayAddr      string
	LocalTarget    string
	PublicPort     int
	PublicEndpoint string
	Status         string // "running", "connecting", "error"
	LastError      string
	ActiveStreams  int64
	TotalBytes     uint64
}

type clientUDPNATSession struct {
	conn       *net.UDPConn
	lastActive atomic.Int64
}

type managedPortTunnel struct {
	id         string
	spec       PortTunnelSpec
	cancel     context.CancelFunc
	ctrlMu     sync.Mutex
	ctrlConn   net.Conn
	publicPort atomic.Int32
	statusMu   sync.RWMutex
	status     string
	lastErr    string
	activeStrm atomic.Int64
	totalBytes atomic.Uint64
}

func (t *managedPortTunnel) setStatus(st, errMsg string) {
	t.statusMu.Lock()
	t.status = st
	t.lastErr = errMsg
	t.statusMu.Unlock()
}

func (t *managedPortTunnel) writeCtrlFrame(frame []byte) error {
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	if t.ctrlConn == nil {
		return net.ErrClosed
	}
	_ = t.ctrlConn.SetWriteDeadline(time.Now().Add(6 * time.Second))
	err := writeFull(t.ctrlConn, frame)
	_ = t.ctrlConn.SetWriteDeadline(time.Time{})
	return err
}

// PortTunnelManager supervises active client-side public TCP and UDP port penetration tunnels.
type PortTunnelManager struct {
	mu      sync.RWMutex
	tunnels map[string]*managedPortTunnel
	nextSeq atomic.Uint64
}

// NewPortTunnelManager constructs a thread-safe manager for public TCP & UDP port penetration tunnels.
func NewPortTunnelManager() *PortTunnelManager {
	return &PortTunnelManager{
		tunnels: make(map[string]*managedPortTunnel),
	}
}

// StartTunnel registers and supervises a new public TCP or UDP port penetration mapping on `spec.RelayAddr`,
// waiting for the initial port allocation so callers immediately learn the assigned `PublicEndpoint`.
func (m *PortTunnelManager) StartTunnel(ctx context.Context, spec PortTunnelSpec) (PortTunnelSnapshot, error) {
	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
	if proto != "tcp" && proto != "udp" {
		return PortTunnelSnapshot{}, errors.New("port tunnel: protocol must be 'tcp' or 'udp'")
	}
	spec.Protocol = proto
	spec.RelayAddr = strings.TrimSpace(spec.RelayAddr)
	if spec.RelayAddr == "" {
		return PortTunnelSnapshot{}, errors.New("port tunnel: relay server address is required")
	}
	if _, _, err := net.SplitHostPort(spec.RelayAddr); err != nil {
		spec.RelayAddr = net.JoinHostPort(spec.RelayAddr, strconv.Itoa(DefaultRelayPort))
	}
	spec.LocalTarget = strings.TrimSpace(spec.LocalTarget)
	if spec.LocalTarget == "" {
		return PortTunnelSnapshot{}, errors.New("port tunnel: local target (e.g. 127.0.0.1:8080) is required")
	}
	if _, _, err := net.SplitHostPort(spec.LocalTarget); err != nil {
		if p, pErr := strconv.Atoi(spec.LocalTarget); pErr == nil && p > 0 && p <= 65535 {
			spec.LocalTarget = net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
		} else {
			return PortTunnelSnapshot{}, fmt.Errorf("port tunnel: invalid local target %q", spec.LocalTarget)
		}
	}
	if strings.TrimSpace(spec.Name) == "" {
		spec.Name = strings.ToUpper(proto) + " " + spec.LocalTarget
	}

	id := fmt.Sprintf("ptun-%d", m.nextSeq.Add(1))
	tCtx, cancel := context.WithCancel(context.Background())
	tun := &managedPortTunnel{
		id:     id,
		spec:   spec,
		cancel: cancel,
		status: "connecting",
	}

	readyCh := make(chan error, 1)
	var readyOnce sync.Once
	notifyReady := func(err error) {
		readyOnce.Do(func() {
			readyCh <- err
		})
	}

	m.mu.Lock()
	m.tunnels[id] = tun
	m.mu.Unlock()

	go m.runTunnelSupervisor(tCtx, tun, notifyReady)

	select {
	case err := <-readyCh:
		if err != nil {
			m.StopTunnel(id)
			return PortTunnelSnapshot{}, err
		}
		snap, _ := m.SnapshotByID(id)
		return snap, nil
	case <-ctx.Done():
		m.StopTunnel(id)
		return PortTunnelSnapshot{}, ctx.Err()
	}
}

func (m *PortTunnelManager) runTunnelSupervisor(ctx context.Context, tun *managedPortTunnel, notifyReady func(error)) {
	for {
		if ctx.Err() != nil {
			return
		}
		conn, assignedPort, err := dialAndRegisterPortTunnel(ctx, tun)
		if err != nil {
			tun.setStatus("error", err.Error())
			notifyReady(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		tun.ctrlMu.Lock()
		tun.ctrlConn = conn
		tun.ctrlMu.Unlock()
		tun.publicPort.Store(int32(assignedPort))
		tun.setStatus("running", "")
		// Keep requested port sticky across auto-reconnects
		if tun.spec.RemotePort == 0 {
			tun.spec.RemotePort = assignedPort
		}
		notifyReady(nil)

		servePortTunnelControlSession(ctx, tun, conn)

		tun.ctrlMu.Lock()
		tun.ctrlConn = nil
		tun.ctrlMu.Unlock()
		_ = conn.Close()
		if ctx.Err() != nil {
			return
		}
		tun.setStatus("connecting", "relay disconnected; reconnecting")
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func dialAndRegisterPortTunnel(ctx context.Context, tun *managedPortTunnel) (net.Conn, int, error) {
	dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := performRelayHandshake(dCtx, nil, tun.spec.RelayAddr, tun.spec.RelayToken, relayRoleRegisterPortTunnel, tun.id)
	if err != nil {
		return nil, 0, err
	}
	req := portTunnelRegReq{
		Name:       tun.spec.Name,
		Protocol:   tun.spec.Protocol,
		RemotePort: tun.spec.RemotePort,
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeLenPrefixedJSON(conn, req); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	var resp portTunnelRegResp
	if err := readLenPrefixedJSON(conn, &resp); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Time{})
	if !resp.OK {
		_ = conn.Close()
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = "relay rejected port mapping"
		}
		rawErr := errors.New("port tunnel: " + msg)
		if strings.Contains(strings.ToLower(msg), "disabled") {
			return nil, 0, NewProtocolError(StatusRelayFeatureDisabled, "relay", tun.spec.RelayAddr, rawErr.Error(), rawErr)
		}
		return nil, 0, NewProtocolError(StatusRelayBadRequest, "relay", tun.spec.RelayAddr, rawErr.Error(), rawErr)
	}
	return conn, resp.AssignedPort, nil
}

func servePortTunnelControlSession(ctx context.Context, tun *managedPortTunnel, conn net.Conn) {
	doneCh := make(chan struct{})
	defer close(doneCh)

	// Per-peer local UDP NAT session table (used when tun.spec.Protocol == "udp")
	var udpMu sync.Mutex
	udpPeers := make(map[string]*clientUDPNATSession)
	defer func() {
		udpMu.Lock()
		for k, s := range udpPeers {
			_ = s.conn.Close()
			delete(udpPeers, k)
		}
		udpMu.Unlock()
	}()

	// Heartbeat & idle UDP peer reaper
	go func() {
		ticker := time.NewTicker(2500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-doneCh:
				return
			case now := <-ticker.C:
				if err := tun.writeCtrlFrame([]byte{portTunCtrlPing}); err != nil {
					_ = conn.Close()
					return
				}
				udpMu.Lock()
				for k, s := range udpPeers {
					if time.Duration(now.UnixNano()-s.lastActive.Load()) > 60*time.Second {
						_ = s.conn.Close()
						delete(udpPeers, k)
					}
				}
				udpMu.Unlock()
			}
		}
	}()

	var tag [1]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(6500 * time.Millisecond))
		if _, err := io.ReadFull(conn, tag[:]); err != nil {
			return
		}
		switch tag[0] {
		case portTunCtrlPong:
			continue

		case portTunCtrlOpenTCP:
			var sid [16]byte
			if _, err := io.ReadFull(conn, sid[:]); err != nil {
				return
			}
			sidHex := hex.EncodeToString(sid[:])
			go handlePortTunnelIncomingTCPStream(ctx, tun, sidHex)

		case portTunCtrlUDPData:
			var aLen [1]byte
			if _, err := io.ReadFull(conn, aLen[:]); err != nil || aLen[0] == 0 {
				return
			}
			addrBuf := make([]byte, int(aLen[0]))
			if _, err := io.ReadFull(conn, addrBuf); err != nil {
				return
			}
			var dLenBuf [2]byte
			if _, err := io.ReadFull(conn, dLenBuf[:]); err != nil {
				return
			}
			dLen := int(binary.BigEndian.Uint16(dLenBuf[:]))
			payload := make([]byte, dLen)
			if dLen > 0 {
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
			}
			peerKey := string(addrBuf)
			tun.totalBytes.Add(uint64(dLen))
			dispatchTunnelUDPDatagramToLocal(ctx, doneCh, tun, &udpMu, udpPeers, peerKey, payload)

		default:
			return
		}
	}
}

func handlePortTunnelIncomingTCPStream(ctx context.Context, tun *managedPortTunnel, sidHex string) {
	sCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	var d net.Dialer
	d.Timeout = 6 * time.Second
	localConn, lErr := d.DialContext(sCtx, "tcp", tun.spec.LocalTarget)
	if lErr != nil {
		return
	}
	if tc, ok := localConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	relayStream, rErr := performRelayHandshake(sCtx, nil, tun.spec.RelayAddr, tun.spec.RelayToken, relayRoleAcceptPortStream, sidHex)
	if rErr != nil {
		_ = localConn.Close()
		return
	}

	tun.activeStrm.Add(1)
	defer tun.activeStrm.Add(-1)

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, relaySecureMaxChunkPlain)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				tun.totalBytes.Add(uint64(n))
				if wErr := writeFull(dst, buf[:n]); wErr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.Close()
	}
	go pipe(localConn, relayStream)
	go pipe(relayStream, localConn)
	wg.Wait()
	_ = localConn.Close()
	_ = relayStream.Close()
}

func dispatchTunnelUDPDatagramToLocal(
	ctx context.Context,
	doneCh <-chan struct{},
	tun *managedPortTunnel,
	udpMu *sync.Mutex,
	udpPeers map[string]*clientUDPNATSession,
	peerKey string,
	payload []byte,
) {
	udpMu.Lock()
	sess := udpPeers[peerKey]
	if sess == nil {
		if len(udpPeers) >= maxClientTunUDPPeers {
			var oldestKey string
			var oldestTS int64
			for k, existing := range udpPeers {
				ts := existing.lastActive.Load()
				if oldestKey == "" || ts < oldestTS {
					oldestKey = k
					oldestTS = ts
				}
			}
			if oldestKey != "" {
				if victim := udpPeers[oldestKey]; victim != nil {
					delete(udpPeers, oldestKey)
					_ = victim.conn.Close()
				}
			}
		}
		raddr, err := net.ResolveUDPAddr("udp", tun.spec.LocalTarget)
		if err != nil {
			udpMu.Unlock()
			return
		}
		uconn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			udpMu.Unlock()
			return
		}
		sess = &clientUDPNATSession{conn: uconn}
		sess.lastActive.Store(time.Now().UnixNano())
		udpPeers[peerKey] = sess
		tun.activeStrm.Add(1)

		go func(pk string, s *clientUDPNATSession) {
			defer func() {
				tun.activeStrm.Add(-1)
				_ = s.conn.Close()
				udpMu.Lock()
				if udpPeers[pk] == s {
					delete(udpPeers, pk)
				}
				udpMu.Unlock()
			}()
			buf := make([]byte, maxTunUDPDatagramSize)
			for {
				select {
				case <-ctx.Done():
					return
				case <-doneCh:
					return
				default:
				}
				_ = s.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, rErr := s.conn.Read(buf)
				if n > 0 {
					s.lastActive.Store(time.Now().UnixNano())
					tun.totalBytes.Add(uint64(n))
					frame := make([]byte, 1+1+len(pk)+2+n)
					frame[0] = portTunCtrlUDPData
					frame[1] = byte(len(pk))
					copy(frame[2:2+len(pk)], pk)
					binary.BigEndian.PutUint16(frame[2+len(pk):4+len(pk)], uint16(n))
					copy(frame[4+len(pk):], buf[:n])
					if wErr := tun.writeCtrlFrame(frame); wErr != nil {
						return
					}
				}
				if rErr != nil {
					if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
		}(peerKey, sess)
	}
	sess.lastActive.Store(time.Now().UnixNano())
	uconn := sess.conn
	udpMu.Unlock()

	_, _ = uconn.Write(payload)
}

func (m *PortTunnelManager) formatSnapshot(t *managedPortTunnel) PortTunnelSnapshot {
	t.statusMu.RLock()
	st := t.status
	le := t.lastErr
	t.statusMu.RUnlock()

	pubPort := int(t.publicPort.Load())
	relayHost, _, err := net.SplitHostPort(t.spec.RelayAddr)
	if err != nil || relayHost == "" {
		relayHost = t.spec.RelayAddr
	}
	pubEP := ""
	if pubPort > 0 {
		pubEP = net.JoinHostPort(relayHost, strconv.Itoa(pubPort))
	}
	return PortTunnelSnapshot{
		ID:             t.id,
		Name:           t.spec.Name,
		Protocol:       t.spec.Protocol,
		RelayAddr:      t.spec.RelayAddr,
		LocalTarget:    t.spec.LocalTarget,
		PublicPort:     pubPort,
		PublicEndpoint: pubEP,
		Status:         st,
		LastError:      le,
		ActiveStreams:  t.activeStrm.Load(),
		TotalBytes:     t.totalBytes.Load(),
	}
}

// SnapshotByID returns the current runtime snapshot for tunnel `id`.
func (m *PortTunnelManager) SnapshotByID(id string) (PortTunnelSnapshot, bool) {
	m.mu.RLock()
	t := m.tunnels[id]
	m.mu.RUnlock()
	if t == nil {
		return PortTunnelSnapshot{}, false
	}
	return m.formatSnapshot(t), true
}

// Snapshots returns sorted snapshots of all active client-side public port penetration rules.
func (m *PortTunnelManager) Snapshots() []PortTunnelSnapshot {
	m.mu.RLock()
	list := make([]*managedPortTunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		list = append(list, t)
	}
	m.mu.RUnlock()

	out := make([]PortTunnelSnapshot, 0, len(list))
	for _, t := range list {
		out = append(out, m.formatSnapshot(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// StopTunnel stops and removes a single public port penetration rule by ID.
func (m *PortTunnelManager) StopTunnel(id string) bool {
	m.mu.Lock()
	t := m.tunnels[id]
	delete(m.tunnels, id)
	m.mu.Unlock()
	if t == nil {
		return false
	}
	t.cancel()
	t.ctrlMu.Lock()
	cc := t.ctrlConn
	t.ctrlConn = nil
	t.ctrlMu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
	return true
}

// StopAll terminates all managed public TCP and UDP port penetration tunnels.
func (m *PortTunnelManager) StopAll() {
	m.mu.Lock()
	all := make([]*managedPortTunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		all = append(all, t)
	}
	m.tunnels = make(map[string]*managedPortTunnel)
	m.mu.Unlock()
	for _, t := range all {
		t.cancel()
		t.ctrlMu.Lock()
		cc := t.ctrlConn
		t.ctrlConn = nil
		t.ctrlMu.Unlock()
		if cc != nil {
			_ = cc.Close()
		}
	}
}

func (e *relayPortTunnelEntry) recordActiveUDPPeer(addrStr string, nowNano int64) {
	e.peersMu.Lock()
	defer e.peersMu.Unlock()
	if e.activeUDPPeers == nil {
		e.activeUDPPeers = make(map[string]int64)
	}
	if _, exists := e.activeUDPPeers[addrStr]; !exists && len(e.activeUDPPeers) >= maxRelayActiveUDPPeers {
		cutoff := nowNano - int64(relayUDPPeerTTL)
		var oldestKey string
		var oldestTS int64
		for k, ts := range e.activeUDPPeers {
			if ts < cutoff {
				delete(e.activeUDPPeers, k)
				continue
			}
			if oldestKey == "" || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
			}
		}
		if len(e.activeUDPPeers) >= maxRelayActiveUDPPeers && oldestKey != "" {
			delete(e.activeUDPPeers, oldestKey)
		}
	}
	e.activeUDPPeers[addrStr] = nowNano
}

func (e *relayPortTunnelEntry) isAllowedUDPPeer(addrStr string, nowNano int64) bool {
	e.peersMu.Lock()
	defer e.peersMu.Unlock()
	if len(e.activeUDPPeers) == 0 {
		return false
	}
	ts, ok := e.activeUDPPeers[addrStr]
	if !ok {
		return false
	}
	if nowNano-ts > int64(relayUDPPeerTTL) {
		delete(e.activeUDPPeers, addrStr)
		return false
	}
	e.activeUDPPeers[addrStr] = nowNano
	return true
}
