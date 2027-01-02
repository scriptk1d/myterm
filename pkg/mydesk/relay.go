// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file relay.go
 * @brief Zero-Trust Public NAT Traversal Relay Hub (`RelayServer`) supporting:
 *        1. Device-ID Control Registration (`hbbs`) + Zero-Trust E2EE TCP Stream Splicing (`hbbr`).
 *        2. Single-Port UDP STUN Reflexive Endpoint Discovery (`UDP :21118`) + Simultaneous UDP P2P NAT Hole-Punch
 *           Rendezvous with deterministic 1-byte commit fallback to Zero-Trust TCP Relay.
 *        3. Self-Hosted Public Raw TCP & Raw UDP Port Penetration (`port_tunnel.go`).
 *        4. Backward-Compatible `MRLY v2` Forward-Secret (`X25519 + HKDF-SHA256`) AEAD Encryption
 *           (`AES-256-GCM` / `ChaCha20-Poly1305`) and Adaptive SIMD Zstandard Compression (`relay_crypto.go`).
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	relayWireMagic = "MRLY\x00\x01"

	relayRoleRegisterHost       uint8 = 0x01 // Host -> Relay persistent control registration
	relayRoleAcceptSession      uint8 = 0x02 // Host -> Relay legacy TCP-only per-viewer tunnel
	relayRoleConnectClient      uint8 = 0x03 // Client -> Relay legacy TCP-only viewer request
	relayRoleConnectP2P         uint8 = 0x04 // Client -> Relay UDP P2P + TCP-fallback rendezvous
	relayRoleAcceptP2P          uint8 = 0x05 // Host -> Relay UDP P2P + TCP-fallback rendezvous
	relayRoleRegisterPortTunnel uint8 = 0x06 // Client -> Relay public raw TCP/UDP port penetration registration
	relayRoleAcceptPortStream   uint8 = 0x07 // Client -> Relay public raw TCP port per-connection stream
	relayRoleQueryDevices       uint8 = 0x08 // Client -> Relay authenticated online Device-ID discovery & presence check

	relayCtrlPing    uint8 = 0x10
	relayCtrlPong    uint8 = 0x11
	relayCtrlWake    uint8 = 0x12 // [16-byte sessionNonce] (legacy TCP-only wake)
	relayCtrlWakeP2P uint8 = 0x14 // [16-byte sessionNonce || uint16(offerLen) || offerJSON]
	relayCtrlWakeV2  uint8 = 0x16 // [16-byte sessionNonce || 8-byte opaque peer IP HMAC bucket]

	relayStatusOK              uint8 = 0x01
	relayStatusUnauthorized    uint8 = 0x02
	relayStatusHostOffline     uint8 = 0x03
	relayStatusTimeout         uint8 = 0x04
	relayStatusBadRequest      uint8 = 0x05
	relayStatusSessionLimit    uint8 = 0x06
	relayStatusDeviceConflict  uint8 = 0x07
	relayStatusSessionGone     uint8 = 0x08
	relayStatusFeatureDisabled uint8 = 0x09

	p2pCommitUseUDP      byte = 0x01
	p2pCommitFallbackTCP byte = 0x02
)

const maxRelayQueryDevices = 256

// RelayQueryResponse is returned as a uint16-length-prefixed JSON frame after relayStatusOK for MRLY role 0x08.
type RelayQueryResponse struct {
	OK            bool     `json:"ok"`
	TargetOnline  bool     `json:"target_online"`
	OnlineDevices []string `json:"online_devices"`
	OnlineCount   int      `json:"online_count"`
}

// RelayStageCallback reports progress across the 4-stage zero-trust Relay -> P2P -> Fallback pipeline.
type RelayStageCallback func(stage int, total int, code, message string)

func emitRelayStage(onStage RelayStageCallback, stage int, code, message string) {
	if onStage != nil {
		onStage(stage, 4, code, message)
	}
}

type p2pCandidateBundle struct {
	UDPAddrs []string `json:"udp_addrs"`
	PeerTag  string   `json:"peer_tag,omitempty"`
}

type taggedRelayConn struct {
	net.Conn
	peerBucket string
}

// RelaySnapshot reports live telemetry of an active Public Relay Hub (`RelayServer`).
type RelaySnapshot struct {
	Running           bool
	ListenAddr        string
	UDPEnabled        bool
	OnlineDeviceIDs   []string
	ActiveSessions    int64
	TotalSessions     uint64
	P2PSessions       uint64
	TotalBytesRelayed uint64
	PortMappings      []RelayPortMappingInfo
}

type registeredRelayHost struct {
	deviceID       string
	rawConn        net.Conn
	conn           net.Conn
	pubKey         ed25519.PublicKey
	supportsWakeV2 bool
	lastSeenNano   atomic.Int64
	writeMu        sync.Mutex
}

func (h *registeredRelayHost) closeConn() {
	if h == nil {
		return
	}
	if h.rawConn != nil {
		_ = h.rawConn.Close()
	}
	h.writeMu.Lock()
	c := h.conn
	h.writeMu.Unlock()
	if c != nil && c != h.rawConn {
		_ = c.Close()
	}
}

func (h *registeredRelayHost) sendWake(sessionID [16]byte, peerTag [8]byte) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if h.supportsWakeV2 {
		var pkt [25]byte
		pkt[0] = relayCtrlWakeV2
		copy(pkt[1:17], sessionID[:])
		copy(pkt[17:25], peerTag[:])
		_ = h.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
		err := writeFull(h.conn, pkt[:])
		_ = h.conn.SetWriteDeadline(time.Time{})
		return err
	}
	var pkt [17]byte
	pkt[0] = relayCtrlWake
	copy(pkt[1:17], sessionID[:])
	_ = h.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	err := writeFull(h.conn, pkt[:])
	_ = h.conn.SetWriteDeadline(time.Time{})
	return err
}

func (h *registeredRelayHost) sendWakeP2P(sessionID [16]byte, offerRaw []byte) error {
	if len(offerRaw) > 60000 {
		return errors.New("mydesk relay: P2P candidate offer too large")
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	pkt := make([]byte, 1+16+2+len(offerRaw))
	pkt[0] = relayCtrlWakeP2P
	copy(pkt[1:17], sessionID[:])
	binary.BigEndian.PutUint16(pkt[17:19], uint16(len(offerRaw)))
	copy(pkt[19:], offerRaw)
	_ = h.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	err := writeFull(h.conn, pkt)
	_ = h.conn.SetWriteDeadline(time.Time{})
	return err
}

func (h *registeredRelayHost) sendPong() error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	_ = h.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	err := writeFull(h.conn, []byte{relayCtrlPong})
	_ = h.conn.SetWriteDeadline(time.Time{})
	return err
}

// RelayServer multiplexes Host Device-ID registrations (`hbbs`), UDP STUN + P2P hole-punch coordination,
// zero-trust E2EE TCP stream splicing (`hbbr`), and public raw TCP/UDP port penetration on a single port (`default :21118`).
type stunRateBucket struct {
	windowSec int64
	count     int
}

type RelayServer struct {
	mu            sync.Mutex
	ln            net.Listener
	udpConn       net.PacketConn
	listenAddr    string
	relayToken    string
	allowOpenMode bool
	maxSessions   int64
	peerBucketKey [32]byte
	hosts         map[string]*registeredRelayHost
	hostOwners    map[string]ed25519.PublicKey
	pendingSess   map[[16]byte]chan net.Conn
	portMappings  map[string]*relayPortTunnelEntry

	stunMu     sync.Mutex
	stunRateIP map[string]stunRateBucket

	activeSessions atomic.Int64
	totalSessions  atomic.Uint64
	p2pSessions    atomic.Uint64
	bytesRelayed   atomic.Uint64
}

// GenerateRelayAuthToken generates a random 24-hex-character relay authentication token.
func GenerateRelayAuthToken() string {
	var b [12]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "mrly-fallback-tok-2026"
	}
	return hex.EncodeToString(b[:])
}

// NewRelayServer constructs a zero-trust MyDesk Public Relay & Port Penetration Hub.
func NewRelayServer() *RelayServer {
	rs := &RelayServer{
		hosts:        make(map[string]*registeredRelayHost),
		hostOwners:   make(map[string]ed25519.PublicKey),
		pendingSess:  make(map[[16]byte]chan net.Conn),
		portMappings: make(map[string]*relayPortTunnelEntry),
		stunRateIP:   make(map[string]stunRateBucket),
	}
	_, _ = io.ReadFull(rand.Reader, rs.peerBucketKey[:])
	return rs
}

// SetAllowUnauthenticatedMode explicitly opts into unauthenticated open relay mode (disabled by default).
func (rs *RelayServer) SetAllowUnauthenticatedMode(allow bool) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	rs.allowOpenMode = allow
	rs.mu.Unlock()
}

// SetMaxSessions configures the maximum number of concurrent relayed sessions (`0` = unlimited).
// Excess session requests are deterministically rejected upfront with `0x06` (`MRLY-503`).
func (rs *RelayServer) SetMaxSessions(maxSess int64) {
	if rs == nil {
		return
	}
	if maxSess < 0 {
		maxSess = 0
	}
	rs.mu.Lock()
	rs.maxSessions = maxSess
	rs.mu.Unlock()
}

func (rs *RelayServer) atSessionCapacity() bool {
	rs.mu.Lock()
	lim := rs.maxSessions
	rs.mu.Unlock()
	return lim > 0 && rs.activeSessions.Load() >= lim
}

func (rs *RelayServer) computePeerIPBucketTag(addr net.Addr) [8]byte {
	ipStr := extractRemoteIP(addr)
	mac := hmac.New(sha256.New, rs.peerBucketKey[:])
	mac.Write([]byte("MRLY-PEER-BUCKET:"))
	mac.Write([]byte(ipStr))
	sum := mac.Sum(nil)
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

// Start begins listening on `bindAddr` (both TCP and UDP on the assigned port, e.g. `0.0.0.0:21118`).
func (rs *RelayServer) Start(bindAddr, relayToken string) (string, error) {
	cleanTok := strings.TrimSpace(relayToken)
	rs.mu.Lock()
	openOK := rs.allowOpenMode
	rs.mu.Unlock()
	if cleanTok == "" && !openOK {
		return "", errors.New("mydesk relay: non-empty relay authentication token is required")
	}
	rs.Stop()
	addr := strings.TrimSpace(bindAddr)
	if addr == "" {
		addr = "0.0.0.0:21118"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	actual := ln.Addr().String()
	udpConn, _ := net.ListenPacket("udp", actual)

	rs.mu.Lock()
	rs.ln = ln
	rs.udpConn = udpConn
	rs.listenAddr = actual
	rs.relayToken = strings.TrimSpace(relayToken)
	rs.hosts = make(map[string]*registeredRelayHost)
	rs.pendingSess = make(map[[16]byte]chan net.Conn)
	rs.portMappings = make(map[string]*relayPortTunnelEntry)
	rs.mu.Unlock()

	go rs.acceptLoop(ln)
	if udpConn != nil {
		go rs.udpSTUNLoop(udpConn)
	}
	return actual, nil
}

func (rs *RelayServer) allowSTUNFrom(sender net.Addr) bool {
	ip := extractRemoteIP(sender)
	if ip == "" {
		return false
	}
	nowSec := time.Now().Unix()
	rs.stunMu.Lock()
	defer rs.stunMu.Unlock()
	if len(rs.stunRateIP) >= 1024 {
		for k, b := range rs.stunRateIP {
			if b.windowSec != nowSec {
				delete(rs.stunRateIP, k)
			}
		}
		if len(rs.stunRateIP) >= 1024 {
			if _, exists := rs.stunRateIP[ip]; !exists {
				return false
			}
		}
	}
	b := rs.stunRateIP[ip]
	if b.windowSec != nowSec {
		rs.stunRateIP[ip] = stunRateBucket{windowSec: nowSec, count: 1}
		return true
	}
	if b.count >= 32 {
		return false
	}
	b.count++
	rs.stunRateIP[ip] = b
	return true
}

func (rs *RelayServer) udpSTUNLoop(pconn net.PacketConn) {
	buf := make([]byte, 512)
	for {
		n, sender, err := pconn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n > 0 && rs.allowSTUNFrom(sender) {
			HandleRelayUDPSTUNPacket(pconn, buf[:n], sender)
		}
	}
}

// Stop shuts down TCP/UDP relay listeners, registered hosts, and active public TCP/UDP port penetration listeners.
func (rs *RelayServer) Stop() {
	rs.mu.Lock()
	ln := rs.ln
	udpConn := rs.udpConn
	rs.ln = nil
	rs.udpConn = nil
	rs.listenAddr = ""
	hosts := rs.hosts
	rs.hosts = make(map[string]*registeredRelayHost)
	rs.hostOwners = make(map[string]ed25519.PublicKey)
	rs.pendingSess = make(map[[16]byte]chan net.Conn)
	mappings := rs.portMappings
	rs.portMappings = make(map[string]*relayPortTunnelEntry)
	rs.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	for _, h := range hosts {
		h.closeConn()
	}
	for _, m := range mappings {
		m.closeAll()
	}
}

// IsRunning reports whether the Relay Hub is actively listening.
func (rs *RelayServer) IsRunning() bool {
	rs.mu.Lock()
	running := rs.ln != nil
	rs.mu.Unlock()
	return running
}

// SetRelayToken hot-updates the required authentication token on a running Relay Hub without dropping active sessions.
func (rs *RelayServer) SetRelayToken(token string) {
	if rs == nil {
		return
	}
	clean := strings.TrimSpace(token)
	rs.mu.Lock()
	if clean != "" || rs.allowOpenMode {
		rs.relayToken = clean
	}
	rs.mu.Unlock()
}

// RelayToken returns the currently enforced authentication token on the Relay Hub.
func (rs *RelayServer) RelayToken() string {
	if rs == nil {
		return ""
	}
	rs.mu.Lock()
	tok := rs.relayToken
	rs.mu.Unlock()
	return tok
}

// Snapshot returns an atomic point-in-time status snapshot of the Relay Hub.
func (rs *RelayServer) Snapshot() RelaySnapshot {
	rs.mu.Lock()
	running := rs.ln != nil
	udpOK := rs.udpConn != nil
	addr := rs.listenAddr
	ids := make([]string, 0, len(rs.hosts))
	for id := range rs.hosts {
		ids = append(ids, formatPrettyDeviceID(id))
	}
	pms := make([]RelayPortMappingInfo, 0, len(rs.portMappings))
	for _, m := range rs.portMappings {
		pms = append(pms, RelayPortMappingInfo{
			ID:           m.id,
			Name:         m.name,
			Protocol:     m.proto,
			PublicPort:   m.publicPort,
			ActiveConns:  m.activeConns.Load(),
			BytesRelayed: m.bytesRelayed.Load(),
		})
	}
	rs.mu.Unlock()
	sort.Strings(ids)
	sort.Slice(pms, func(i, j int) bool {
		if pms[i].Protocol != pms[j].Protocol {
			return pms[i].Protocol < pms[j].Protocol
		}
		return pms[i].PublicPort < pms[j].PublicPort
	})
	return RelaySnapshot{
		Running:           running,
		ListenAddr:        addr,
		UDPEnabled:        udpOK,
		OnlineDeviceIDs:   ids,
		ActiveSessions:    rs.activeSessions.Load(),
		TotalSessions:     rs.totalSessions.Load(),
		P2PSessions:       rs.p2pSessions.Load(),
		TotalBytesRelayed: rs.bytesRelayed.Load(),
		PortMappings:      pms,
	}
}

func formatPrettyDeviceID(norm string) string {
	if len(norm) == 9 {
		return norm[0:3] + "-" + norm[3:6] + "-" + norm[6:9]
	}
	return norm
}

func (rs *RelayServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(5 * time.Second)
		}
		go rs.handleConn(conn)
	}
}

func computeRelayTokenMAC(token string, challenge [16]byte, role uint8, id string) [32]byte {
	mac := hmac.New(sha256.New, []byte("MRLY-TOKEN:"+strings.TrimSpace(token)))
	mac.Write(challenge[:])
	mac.Write([]byte{role})
	mac.Write([]byte(id))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (rs *RelayServer) handleConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var hdr [7]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || string(hdr[0:6]) != relayWireMagic {
		_ = conn.Close()
		return
	}
	role := hdr[6]

	var chal [16]byte
	if _, err := io.ReadFull(rand.Reader, chal[:]); err != nil {
		_ = conn.Close()
		return
	}
	stampRelayServerChallengeV2(role, &chal)
	if err := writeFull(conn, chal[:]); err != nil {
		_ = conn.Close()
		return
	}

	var idLenBuf [1]byte
	if _, err := io.ReadFull(conn, idLenBuf[:]); err != nil {
		_ = conn.Close()
		return
	}
	rawLenFlags := idLenBuf[0]
	hasHostKeyBind := (role == relayRoleRegisterHost) && ((rawLenFlags & 0x80) != 0)
	hasSecureV2 := roleUsesRelaySecureV2(role) && ((rawLenFlags & relayIDFlagSecureV2) != 0)

	lenMask := byte(0xFF)
	if hasHostKeyBind {
		lenMask &^= 0x80
	}
	if hasSecureV2 {
		lenMask &^= relayIDFlagSecureV2
	}
	actualIDLen := int(rawLenFlags & lenMask)
	if actualIDLen == 0 || actualIDLen > 64 {
		_ = writeFull(conn, []byte{relayStatusBadRequest})
		_ = conn.Close()
		return
	}
	idRaw := make([]byte, actualIDLen)
	if _, err := io.ReadFull(conn, idRaw); err != nil {
		_ = conn.Close()
		return
	}
	var gotMAC [32]byte
	if _, err := io.ReadFull(conn, gotMAC[:]); err != nil {
		_ = conn.Close()
		return
	}
	var hostPub ed25519.PublicKey
	var hostSig []byte
	if hasHostKeyBind {
		var keyBindBuf [ed25519.PublicKeySize + ed25519.SignatureSize]byte
		if _, err := io.ReadFull(conn, keyBindBuf[:]); err != nil {
			_ = conn.Close()
			return
		}
		hostPub = append(ed25519.PublicKey(nil), keyBindBuf[:ed25519.PublicKeySize]...)
		hostSig = append([]byte(nil), keyBindBuf[ed25519.PublicKeySize:]...)
	}

	var cliSecCaps uint8
	var cliPub [32]byte
	if hasSecureV2 {
		var secExt [1 + 32]byte
		if _, err := io.ReadFull(conn, secExt[:]); err != nil {
			_ = conn.Close()
			return
		}
		cliSecCaps = secExt[0]
		copy(cliPub[:], secExt[1:33])
	}

	rs.mu.Lock()
	reqToken := rs.relayToken
	openOK := rs.allowOpenMode
	rs.mu.Unlock()

	if reqToken == "" && !openOK {
		_ = writeFull(conn, []byte{relayStatusUnauthorized})
		_ = conn.Close()
		return
	}
	if reqToken != "" {
		var wantMAC [32]byte
		if hasSecureV2 {
			wantMAC = computeRelayTokenMACV2(reqToken, chal, role, string(idRaw), cliPub[:], cliSecCaps)
		} else {
			wantMAC = computeRelayTokenMAC(reqToken, chal, role, string(idRaw))
		}
		if !hmac.Equal(gotMAC[:], wantMAC[:]) {
			_ = writeFull(conn, []byte{relayStatusUnauthorized})
			_ = conn.Close()
			return
		}
	}
	_ = conn.SetDeadline(time.Time{})

	var sec *relayPendingSecUpgrade
	if hasSecureV2 {
		sec = &relayPendingSecUpgrade{
			role:       role,
			challenge:  chal,
			token:      reqToken,
			cliSecCaps: cliSecCaps,
			cliPub:     cliPub,
		}
	}

	switch role {
	case relayRoleRegisterHost:
		normDevID := NormalizeDeviceID(string(idRaw))
		if hasHostKeyBind {
			msg := buildHostKeyBindMessage(chal, normDevID)
			if len(hostPub) != ed25519.PublicKeySize || !ed25519.Verify(hostPub, msg, hostSig) {
				_ = writeFull(conn, []byte{relayStatusUnauthorized})
				_ = conn.Close()
				return
			}
		}
		rs.serveRegisteredHost(conn, normDevID, hostPub, hasHostKeyBind, sec)
	case relayRoleAcceptSession, relayRoleAcceptP2P, relayRoleAcceptPortStream:
		rs.serveHostAcceptedSession(conn, string(idRaw), sec)
	case relayRoleConnectClient:
		rs.serveClientRendezvous(conn, NormalizeDeviceID(string(idRaw)))
	case relayRoleConnectP2P:
		rs.serveClientP2PRendezvous(conn, NormalizeDeviceID(string(idRaw)), sec)
	case relayRoleRegisterPortTunnel:
		rs.servePortTunnelRegistration(conn, string(idRaw), sec)
	case relayRoleQueryDevices:
		rs.serveQueryDevices(conn, string(idRaw), sec)
	default:
		_ = writeFull(conn, []byte{relayStatusBadRequest})
		_ = conn.Close()
	}
}

func (rs *RelayServer) serveQueryDevices(conn net.Conn, rawID string, sec *relayPendingSecUpgrade) {
	defer func() { _ = conn.Close() }()
	normTarget := ""
	trimmed := strings.TrimSpace(rawID)
	if trimmed != "" && trimmed != "*" {
		normTarget = NormalizeDeviceID(trimmed)
	}

	rs.mu.Lock()
	targetOnline := false
	if normTarget != "" && rs.hosts[normTarget] != nil {
		targetOnline = true
	}
	keys := make([]string, 0, len(rs.hosts))
	for id := range rs.hosts {
		keys = append(keys, id)
	}
	rs.mu.Unlock()

	onlineCount := len(keys)
	sort.Strings(keys)
	limit := onlineCount
	if limit > maxRelayQueryDevices {
		limit = maxRelayQueryDevices
	}
	pretty := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		pretty = append(pretty, formatPrettyDeviceID(keys[i]))
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var err error
	conn, err = acceptRelayStatusOK(conn, sec)
	if err != nil {
		return
	}
	_ = writeLenPrefixedJSON(conn, RelayQueryResponse{
		OK:            true,
		TargetOnline:  targetOnline,
		OnlineDevices: pretty,
		OnlineCount:   onlineCount,
	})
}

func buildHostKeyBindMessage(chal [16]byte, normDeviceID string) []byte {
	msg := make([]byte, 0, 16+16+len(normDeviceID))
	msg = append(msg, "MRLY-HOST-BIND:"...)
	msg = append(msg, chal[:]...)
	msg = append(msg, normDeviceID...)
	return msg
}

func (rs *RelayServer) serveRegisteredHost(conn net.Conn, deviceID string, hostPub ed25519.PublicKey, hasKeyBind bool, sec *relayPendingSecUpgrade) {
	if deviceID == "" {
		_ = writeFull(conn, []byte{relayStatusBadRequest})
		_ = conn.Close()
		return
	}
	entry := &registeredRelayHost{
		deviceID:       deviceID,
		rawConn:        conn,
		conn:           conn,
		pubKey:         hostPub,
		supportsWakeV2: hasKeyBind,
	}
	entry.lastSeenNano.Store(time.Now().UnixNano())

	// Hold entry.writeMu across registration + MRLY v2 key agreement so concurrent wake notifications
	// wait until acceptRelayStatusOK finishes and upgrades entry.conn to *RelaySecureConn.
	entry.writeMu.Lock()
	rs.mu.Lock()
	pinnedPub := rs.hostOwners[deviceID]
	old := rs.hosts[deviceID]
	if len(pinnedPub) == ed25519.PublicKeySize {
		if !hasKeyBind || !hmac.Equal(pinnedPub, hostPub) {
			rs.mu.Unlock()
			entry.writeMu.Unlock()
			_ = writeFull(conn, []byte{relayStatusDeviceConflict})
			_ = conn.Close()
			return
		}
	} else if old != nil {
		// Legacy unpinned host currently active -> prevent hijacking while its control heartbeat is alive.
		if time.Since(time.Unix(0, old.lastSeenNano.Load())) < 10*time.Second {
			rs.mu.Unlock()
			entry.writeMu.Unlock()
			_ = writeFull(conn, []byte{relayStatusDeviceConflict})
			_ = conn.Close()
			return
		}
	}
	if hasKeyBind && len(pinnedPub) == 0 {
		rs.hostOwners[deviceID] = append(ed25519.PublicKey(nil), hostPub...)
	}
	rs.hosts[deviceID] = entry
	rs.mu.Unlock()
	if old != nil {
		old.closeConn()
	}

	upgradedConn, err := acceptRelayStatusOK(conn, sec)
	if err != nil {
		entry.writeMu.Unlock()
		_ = conn.Close()
		rs.mu.Lock()
		if rs.hosts[deviceID] == entry {
			delete(rs.hosts, deviceID)
		}
		rs.mu.Unlock()
		return
	}
	conn = upgradedConn
	entry.conn = upgradedConn
	entry.writeMu.Unlock()

	defer func() {
		_ = conn.Close()
		rs.mu.Lock()
		if rs.hosts[deviceID] == entry {
			delete(rs.hosts, deviceID)
		}
		rs.mu.Unlock()
	}()

	var cmd [1]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		if _, err := io.ReadFull(conn, cmd[:]); err != nil {
			return
		}
		entry.lastSeenNano.Store(time.Now().UnixNano())
		if cmd[0] == relayCtrlPing {
			if err := entry.sendPong(); err != nil {
				return
			}
		}
	}
}

func (rs *RelayServer) serveHostAcceptedSession(hostConn net.Conn, sessionHex string, sec *relayPendingSecUpgrade) {
	rawID, err := hex.DecodeString(strings.TrimSpace(sessionHex))
	if err != nil || len(rawID) != 16 {
		_ = writeFull(hostConn, []byte{relayStatusBadRequest})
		_ = hostConn.Close()
		return
	}
	var sid [16]byte
	copy(sid[:], rawID)

	rs.mu.Lock()
	waitCh, ok := rs.pendingSess[sid]
	if ok {
		delete(rs.pendingSess, sid)
	}
	rs.mu.Unlock()

	if !ok {
		_ = writeFull(hostConn, []byte{relayStatusSessionGone})
		_ = hostConn.Close()
		return
	}
	upgradedConn, err := acceptRelayStatusOK(hostConn, sec)
	if err != nil {
		_ = hostConn.Close()
		return
	}
	select {
	case waitCh <- upgradedConn:
	default:
		_ = upgradedConn.Close()
	}
}

func (rs *RelayServer) serveClientRendezvous(clientConn net.Conn, targetDeviceID string) {
	if targetDeviceID == "" {
		_ = writeFull(clientConn, []byte{relayStatusBadRequest})
		_ = clientConn.Close()
		return
	}
	if rs.atSessionCapacity() {
		_ = writeFull(clientConn, []byte{relayStatusSessionLimit})
		_ = clientConn.Close()
		return
	}
	rs.mu.Lock()
	hostEntry := rs.hosts[targetDeviceID]
	rs.mu.Unlock()

	if hostEntry == nil {
		_ = writeFull(clientConn, []byte{relayStatusHostOffline})
		_ = clientConn.Close()
		return
	}

	var sid [16]byte
	if _, err := io.ReadFull(rand.Reader, sid[:]); err != nil {
		_ = clientConn.Close()
		return
	}
	waitCh := make(chan net.Conn, 1)
	rs.mu.Lock()
	rs.pendingSess[sid] = waitCh
	rs.mu.Unlock()

	peerTag := rs.computePeerIPBucketTag(clientConn.RemoteAddr())
	if err := hostEntry.sendWake(sid, peerTag); err != nil {
		rs.mu.Lock()
		delete(rs.pendingSess, sid)
		rs.mu.Unlock()
		_ = writeFull(clientConn, []byte{relayStatusHostOffline})
		_ = clientConn.Close()
		return
	}

	select {
	case hostDataConn := <-waitCh:
		if err := writeFull(clientConn, []byte{relayStatusOK}); err != nil {
			_ = hostDataConn.Close()
			_ = clientConn.Close()
			return
		}
		rs.spliceEncryptedStreams(hostDataConn, clientConn)

	case <-time.After(8 * time.Second):
		rs.mu.Lock()
		delete(rs.pendingSess, sid)
		rs.mu.Unlock()
		_ = writeFull(clientConn, []byte{relayStatusTimeout})
		_ = clientConn.Close()
	}
}

func (rs *RelayServer) serveClientP2PRendezvous(clientConn net.Conn, targetDeviceID string, sec *relayPendingSecUpgrade) {
	if targetDeviceID == "" {
		_ = writeFull(clientConn, []byte{relayStatusBadRequest})
		_ = clientConn.Close()
		return
	}
	if rs.atSessionCapacity() {
		_ = writeFull(clientConn, []byte{relayStatusSessionLimit})
		_ = clientConn.Close()
		return
	}
	rs.mu.Lock()
	hostEntry := rs.hosts[targetDeviceID]
	rs.mu.Unlock()

	if hostEntry == nil {
		_ = writeFull(clientConn, []byte{relayStatusHostOffline})
		_ = clientConn.Close()
		return
	}
	var err error
	clientConn, err = acceptRelayStatusOK(clientConn, sec)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	// Read client's UDP candidate bundle `[uint16(len) || offerJSON]`
	_ = clientConn.SetReadDeadline(time.Now().Add(6 * time.Second))
	var offerLenBuf [2]byte
	if _, err := io.ReadFull(clientConn, offerLenBuf[:]); err != nil {
		_ = clientConn.Close()
		return
	}
	offerLen := int(binary.BigEndian.Uint16(offerLenBuf[:]))
	if offerLen == 0 || offerLen > 32768 {
		_ = clientConn.Close()
		return
	}
	offerRaw := make([]byte, offerLen)
	if _, err := io.ReadFull(clientConn, offerRaw); err != nil {
		_ = clientConn.Close()
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	var sid [16]byte
	if _, err := io.ReadFull(rand.Reader, sid[:]); err != nil {
		_ = clientConn.Close()
		return
	}
	waitCh := make(chan net.Conn, 1)
	rs.mu.Lock()
	rs.pendingSess[sid] = waitCh
	rs.mu.Unlock()

	peerTag := rs.computePeerIPBucketTag(clientConn.RemoteAddr())
	offerWithTag := offerRaw
	var parsedOffer p2pCandidateBundle
	if jsonUnmarshalRelay(offerRaw, &parsedOffer) == nil {
		parsedOffer.PeerTag = hex.EncodeToString(peerTag[:])
		if aug, mErr := jsonMarshalRelay(parsedOffer); mErr == nil && len(aug) <= 32768 {
			offerWithTag = aug
		}
	}
	if err := hostEntry.sendWakeP2P(sid, offerWithTag); err != nil {
		rs.mu.Lock()
		delete(rs.pendingSess, sid)
		rs.mu.Unlock()
		_ = clientConn.Close()
		return
	}

	var hostDataConn net.Conn
	select {
	case hostDataConn = <-waitCh:
	case <-time.After(8 * time.Second):
		rs.mu.Lock()
		delete(rs.pendingSess, sid)
		rs.mu.Unlock()
		_ = writeFull(clientConn, []byte{relayStatusTimeout})
		_ = clientConn.Close()
		return
	}

	// Read Host's UDP candidate bundle `[uint16(len) || answerJSON]` and forward `[sid(16B) || uint16(len) || answerJSON]` to Client
	_ = hostDataConn.SetReadDeadline(time.Now().Add(6 * time.Second))
	var ansLenBuf [2]byte
	if _, err := io.ReadFull(hostDataConn, ansLenBuf[:]); err != nil {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}
	ansLen := int(binary.BigEndian.Uint16(ansLenBuf[:]))
	if ansLen == 0 || ansLen > 32768 {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}
	ansRaw := make([]byte, ansLen)
	if _, err := io.ReadFull(hostDataConn, ansRaw); err != nil {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}
	_ = hostDataConn.SetReadDeadline(time.Time{})

	fwd := make([]byte, 16+2+ansLen)
	copy(fwd[0:16], sid[:])
	copy(fwd[16:18], ansLenBuf[:])
	copy(fwd[18:], ansRaw)
	if err := writeFull(clientConn, fwd); err != nil {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}

	// Wait for Client's authoritative 1-byte transport commit (`0x01 = UDP P2P won`, `0x02 = Fallback to TCP Relay`)
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var decision [1]byte
	if _, err := io.ReadFull(clientConn, decision[:]); err != nil {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	if err := writeFull(hostDataConn, decision[:]); err != nil {
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}

	if decision[0] == p2pCommitUseUDP {
		rs.p2pSessions.Add(1)
		rs.totalSessions.Add(1)
		_ = hostDataConn.Close()
		_ = clientConn.Close()
		return
	}
	// Cut over cleanly at the synchronized 1-byte commit boundary so inner end-to-end MRDP runs directly over raw TCP without double AEAD.
	rs.spliceEncryptedStreams(unwrapRelayRawConn(hostDataConn), unwrapRelayRawConn(clientConn))
}

func (rs *RelayServer) spliceEncryptedStreams(a, b net.Conn) {
	rs.activeSessions.Add(1)
	rs.totalSessions.Add(1)
	defer rs.activeSessions.Add(-1)

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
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

func performRelayHandshake(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	relayAddr string,
	relayToken string,
	role uint8,
	idPayload string,
) (net.Conn, error) {
	return performRelayHandshakeWithHostKey(ctx, dialFn, relayAddr, relayToken, role, idPayload, nil)
}

func performRelayHandshakeWithHostKey(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	relayAddr string,
	relayToken string,
	role uint8,
	idPayload string,
	hostPriv ed25519.PrivateKey,
) (net.Conn, error) {
	tr := TracerFromContext(ctx)
	if dialFn == nil {
		var d net.Dialer
		d.Timeout = 8 * time.Second
		dialFn = d.DialContext
	}
	if tr != nil {
		tr.Debugf(1, "mrly", "Dialing relay server %s for role=%s id=%q token=%s",
			relayAddr, RelayRoleName(role), idPayload, RedactSecretTag(relayToken))
	}
	conn, err := dialFn(ctx, "tcp", relayAddr)
	if err != nil {
		cErr := ClassifyProtocolError(err, "relay", relayAddr, true)
		if tr != nil {
			tr.Debugf(1, "mrly", "TCP dial to relay %s failed: %v", relayAddr, cErr)
		}
		return nil, cErr
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(5 * time.Second)
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var greet [7]byte
	copy(greet[0:6], relayWireMagic)
	greet[6] = role
	if err := writeFull(conn, greet[:]); err != nil {
		_ = conn.Close()
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}

	// Read first 6 bytes of 16-byte challenge so wrong-port connections (e.g. MRDP 21119, SSH, VNC, HTTP, TLS)
	// are caught immediately as MRLY-426 instead of stalling or failing with a random status byte.
	var chal [16]byte
	if _, err := io.ReadFull(conn, chal[0:6]); err != nil {
		_ = conn.Close()
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}
	if foreignDesc, isForeign := DetectForeignWireBanner(chal[0:6], true); isForeign {
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: endpoint %s is not an MRLY v1 Relay Hub (%s)", relayAddr, foreignDesc)
		if tr != nil {
			tr.Debugf(1, "mrly", "[%s] %s (bytes=%s)", StatusRelayProtocolMismatch, detail, HexPrefix(chal[0:6], 6))
		}
		return nil, NewProtocolError(StatusRelayProtocolMismatch, "relay", relayAddr, detail, errors.New(detail))
	}
	if _, err := io.ReadFull(conn, chal[6:16]); err != nil {
		_ = conn.Close()
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}
	if tr != nil {
		tr.Debugf(2, "mrly", "Received 16B challenge from %s: chal=%s", relayAddr, HexPrefix(chal[:], 8))
	}

	idBytes := []byte(idPayload)
	if len(idBytes) == 0 || len(idBytes) > 64 {
		_ = conn.Close()
		detail := "mydesk relay: invalid device/session identifier length"
		return nil, NewProtocolError(StatusRelayBadRequest, "relay", relayAddr, detail, errors.New(detail))
	}
	sendKeyBind := role == relayRoleRegisterHost && len(hostPriv) == ed25519.PrivateKeySize && string(chal[0:4]) == "MHK1"
	useSecV2 := relayChallengeSupportsSecureV2(role, chal) && len(idBytes) <= 63

	var cliPriv *ecdh.PrivateKey
	var cliPubBytes []byte
	cliSecCaps := localRelaySecCaps()
	if useSecV2 {
		if kp, kErr := ecdh.X25519().GenerateKey(rand.Reader); kErr == nil {
			cliPriv = kp
			cliPubBytes = kp.PublicKey().Bytes()
		} else {
			useSecV2 = false
		}
	}

	var mac [32]byte
	if useSecV2 {
		mac = computeRelayTokenMACV2(relayToken, chal, role, idPayload, cliPubBytes, cliSecCaps)
	} else {
		mac = computeRelayTokenMAC(relayToken, chal, role, idPayload)
	}

	extraBytes := 0
	if sendKeyBind {
		extraBytes += ed25519.PublicKeySize + ed25519.SignatureSize
	}
	if useSecV2 {
		extraBytes += 1 + 32
	}
	req := make([]byte, 1+len(idBytes)+32+extraBytes)
	req[0] = uint8(len(idBytes))
	if sendKeyBind {
		req[0] |= 0x80
	}
	if useSecV2 {
		req[0] |= relayIDFlagSecureV2
	}
	copy(req[1:1+len(idBytes)], idBytes)
	copy(req[1+len(idBytes):1+len(idBytes)+32], mac[:])
	off := 1 + len(idBytes) + 32
	if sendKeyBind {
		pub := hostPriv.Public().(ed25519.PublicKey)
		sig := ed25519.Sign(hostPriv, buildHostKeyBindMessage(chal, NormalizeDeviceID(idPayload)))
		copy(req[off:off+ed25519.PublicKeySize], pub)
		copy(req[off+ed25519.PublicKeySize:off+ed25519.PublicKeySize+ed25519.SignatureSize], sig)
		off += ed25519.PublicKeySize + ed25519.SignatureSize
	}
	if useSecV2 {
		req[off] = cliSecCaps
		copy(req[off+1:off+33], cliPubBytes)
	}
	if err := writeFull(conn, req); err != nil {
		_ = conn.Close()
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}

	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		_ = conn.Close()
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}

	if tr != nil {
		tr.Debugf(1, "mrly", "Relay %s replied to %s: status=%s", relayAddr, RelayRoleName(role), RelayWireStatusName(status[0]))
	}

	switch status[0] {
	case relayStatusOK:
		if useSecV2 {
			secConn, uErr := completeClientRelaySecureUpgrade(conn, cliPriv, cliSecCaps, chal, relayToken, role, tr, relayAddr)
			_ = conn.SetDeadline(time.Time{})
			if uErr != nil {
				_ = conn.Close()
				return nil, uErr
			}
			return secConn, nil
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	case relayStatusUnauthorized:
		_ = conn.Close()
		detail := "mydesk relay: invalid relay server token"
		return nil, NewProtocolError(StatusRelayUnauthorized, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusHostOffline:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: target device %q is not online on relay %s", formatPrettyDeviceID(idPayload), relayAddr)
		return nil, NewProtocolError(StatusRelayHostOffline, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusTimeout:
		_ = conn.Close()
		detail := "mydesk relay: timed out waiting for remote host tunnel"
		return nil, NewProtocolError(StatusRelayTimeout, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusBadRequest:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: malformed relay request rejected by %s (role=%s, id=%q)", relayAddr, RelayRoleName(role), idPayload)
		return nil, NewProtocolError(StatusRelayBadRequest, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusSessionLimit:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: relay server %s at maximum session capacity", relayAddr)
		return nil, NewProtocolError(StatusRelaySessionLimit, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusDeviceConflict:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: device ID %q already registered or key-pinned on relay %s", formatPrettyDeviceID(idPayload), relayAddr)
		return nil, NewProtocolError(StatusRelayDeviceConflict, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusSessionGone:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: rendezvous session expired or cancelled on relay %s", relayAddr)
		return nil, NewProtocolError(StatusRelaySessionGone, "relay", relayAddr, detail, errors.New(detail))
	case relayStatusFeatureDisabled:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: requested feature disabled by server policy on relay %s", relayAddr)
		return nil, NewProtocolError(StatusRelayFeatureDisabled, "relay", relayAddr, detail, errors.New(detail))
	default:
		_ = conn.Close()
		detail := fmt.Sprintf("mydesk relay: unexpected wire status 0x%02x from %s (not an MRLY v1 Relay Hub)", status[0], relayAddr)
		return nil, NewProtocolError(StatusRelayProtocolMismatch, "relay", relayAddr, detail, errors.New(detail))
	}
}

// DialThroughRelay connects to a remote Host's `deviceID` through a Public Relay Hub (`relayAddr`) over pure TCP Relay.
func DialThroughRelay(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	relayAddr string,
	relayToken string,
	deviceID string,
) (net.Conn, error) {
	normID := NormalizeDeviceID(deviceID)
	if normID == "" {
		detail := "mydesk relay: target device_id is required"
		return nil, NewProtocolError(StatusBadTarget, "relay", relayAddr, detail, errors.New(detail))
	}
	return performRelayHandshake(ctx, dialFn, NormalizeRelayAddr(relayAddr), relayToken, relayRoleConnectClient, normID)
}

// DialSmartThroughRelay connects to `deviceID` via `relayAddr` preferring UDP P2P NAT hole punching and seamlessly
// falling back to zero-trust TCP Relay when UDP is disabled, blocked, or custom proxy `dialFn != nil`.
func DialSmartThroughRelay(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	relayAddr string,
	relayToken string,
	deviceID string,
	disableP2P bool,
) (net.Conn, string, error) {
	return DialSmartThroughRelayWithProgress(ctx, dialFn, relayAddr, relayToken, deviceID, disableP2P, nil)
}

// DialSmartThroughRelayWithProgress executes the 4-stage zero-trust relay traversal pipeline:
//  1. Authenticate to Relay Server (`IP:21118` + `HMAC-SHA256` token challenge)
//  2. Discover & wake target Device ID registered on that Relay Server (`MRLY-404` if peer is offline)
//  3. Exchange STUN + LAN UDP candidates and attempt simultaneous UDP P2P connection (`0x01` commit)
//  4. Seamlessly fall back to E2EE TCP Relay stream forwarding (`0x02` commit) when P2P is blocked or disabled.
func DialSmartThroughRelayWithProgress(
	ctx context.Context,
	dialFn func(context.Context, string, string) (net.Conn, error),
	relayAddr string,
	relayToken string,
	deviceID string,
	disableP2P bool,
	onStage RelayStageCallback,
) (net.Conn, string, error) {
	normAddr := NormalizeRelayAddr(relayAddr)
	if normAddr == "" {
		detail := "mydesk relay: relay server address is required"
		return nil, "", NewProtocolError(StatusBadTarget, "relay", relayAddr, detail, errors.New(detail))
	}
	normID := NormalizeDeviceID(deviceID)
	if normID == "" {
		detail := "mydesk relay: target device_id is required"
		return nil, "", NewProtocolError(StatusBadTarget, "relay", normAddr, detail, errors.New(detail))
	}
	prettyID := formatPrettyDeviceID(normID)

	emitRelayStage(onStage, 1, "relay_auth", fmt.Sprintf("Authenticating with relay server %s (HMAC-SHA256 token challenge)", normAddr))
	emitRelayStage(onStage, 2, "device_lookup", fmt.Sprintf("Discovering peer device %s on relay server %s", prettyID, normAddr))

	if disableP2P || dialFn != nil {
		emitRelayStage(onStage, 3, "p2p_skipped", "UDP P2P disabled or custom proxy active; using direct relay forwarding")
		emitRelayStage(onStage, 4, "relay_forwarding", fmt.Sprintf("Forwarding E2EE stream through TCP relay %s", normAddr))
		conn, err := DialThroughRelay(ctx, dialFn, normAddr, relayToken, normID)
		return conn, TransportTCPRelay, err
	}

	localUDP, uErr := net.ListenPacket("udp", "")
	if uErr != nil {
		emitRelayStage(onStage, 3, "p2p_skipped", "Local UDP socket unavailable; falling back to TCP relay")
		emitRelayStage(onStage, 4, "relay_forwarding", fmt.Sprintf("Forwarding E2EE stream through TCP relay %s", normAddr))
		conn, err := DialThroughRelay(ctx, nil, normAddr, relayToken, normID)
		return conn, TransportTCPRelay, err
	}
	localPort := 0
	if ua, ok := localUDP.LocalAddr().(*net.UDPAddr); ok {
		localPort = ua.Port
	}

	tr := TracerFromContext(ctx)
	stunCtx, stunCancel := context.WithTimeout(ctx, 280*time.Millisecond)
	reflexive, stunErr := DiscoverSTUNReflexiveEndpoint(stunCtx, localUDP, normAddr)
	stunCancel()
	cands := CollectLocalUDPCandidates(localPort, reflexive)
	if tr != nil {
		if stunErr == nil && reflexive != "" {
			tr.Debugf(2, "stun", "UDP STUN via %s discovered reflexive endpoint %s (local_port=%d, total_candidates=%d)",
				normAddr, reflexive, localPort, len(cands))
		} else {
			tr.Debugf(2, "stun", "UDP STUN via %s unavailable (%v); advertising %d local LAN candidates",
				normAddr, stunErr, len(cands))
		}
	}

	ctrlConn, err := performRelayHandshake(ctx, nil, normAddr, relayToken, relayRoleConnectP2P, normID)
	if err != nil {
		_ = localUDP.Close()
		return nil, "", err
	}

	emitRelayStage(onStage, 3, "p2p_punch", fmt.Sprintf("Peer %s online on relay %s; exchanging NAT candidates and attempting UDP P2P", prettyID, normAddr))
	if tr != nil {
		tr.Debugf(2, "p2p", "Sending client candidate bundle to %s: %v", normAddr, cands)
	}

	if err := writeLenPrefixedJSON(ctrlConn, p2pCandidateBundle{UDPAddrs: cands}); err != nil {
		_ = localUDP.Close()
		_ = ctrlConn.Close()
		return nil, "", ClassifyProtocolError(err, "relay", normAddr, true)
	}

	// At this stage, relay authentication and device presence succeeded (0x01 OK) and the relay sent CTRL_WAKE_P2P
	// to the registered host. Any 8s drop/EOF/timeout waiting for the host's answer bundle is a Host Wake Timeout (MRLY-504),
	// NOT Relay Server Unreachable (MRLY-502).
	_ = ctrlConn.SetReadDeadline(time.Now().Add(9 * time.Second))
	var sid [16]byte
	if n, err := io.ReadFull(ctrlConn, sid[:]); err != nil {
		_ = localUDP.Close()
		_ = ctrlConn.Close()
		reason := err.Error()
		if n == 1 && sid[0] == relayStatusTimeout {
			reason = "wire status " + RelayWireStatusName(relayStatusTimeout)
		}
		detail := fmt.Sprintf("mydesk relay: timed out waiting for remote host %s tunnel on relay %s (%s)", prettyID, normAddr, reason)
		if tr != nil {
			tr.Debugf(1, "mrly", "[%s] %s", StatusRelayTimeout, detail)
		}
		return nil, "", NewProtocolError(StatusRelayTimeout, "relay", normAddr, detail, err)
	}
	var hostAns p2pCandidateBundle
	if err := readLenPrefixedJSON(ctrlConn, &hostAns); err != nil {
		_ = localUDP.Close()
		_ = ctrlConn.Close()
		detail := fmt.Sprintf("mydesk relay: timed out waiting for remote host %s P2P candidate answer on relay %s (%v)", prettyID, normAddr, err)
		if tr != nil {
			tr.Debugf(1, "mrly", "[%s] %s", StatusRelayTimeout, detail)
		}
		return nil, "", NewProtocolError(StatusRelayTimeout, "relay", normAddr, detail, err)
	}
	_ = ctrlConn.SetReadDeadline(time.Time{})
	if tr != nil {
		tr.Debugf(2, "p2p", "Received host %s candidate bundle (sid=%s): %v", prettyID, HexPrefix(sid[:], 8), hostAns.UDPAddrs)
	}

	if len(hostAns.UDPAddrs) > 0 && len(cands) > 0 {
		punchCtx, punchCancel := context.WithTimeout(ctx, 850*time.Millisecond)
		udpStream, pErr := PunchUDPP2P(punchCtx, localUDP, sid, false, hostAns.UDPAddrs)
		punchCancel()
		if pErr == nil && udpStream != nil {
			if wErr := writeFull(ctrlConn, []byte{p2pCommitUseUDP}); wErr == nil {
				_ = ctrlConn.Close()
				udpStream.transportMode = TransportUDPP2P
				if tr != nil {
					tr.Debugf(1, "p2p", "UDP P2P hole punch succeeded with %s (peer=%v); committed 0x01", prettyID, udpStream.RemoteAddr())
				}
				emitRelayStage(onStage, 3, "p2p_connected", fmt.Sprintf("UDP P2P direct connection established with %s", prettyID))
				return udpStream, TransportUDPP2P, nil
			}
			_ = udpStream.Close()
			_ = ctrlConn.Close()
			detail := "mydesk p2p: failed to commit P2P mode on relay"
			return nil, "", NewProtocolError(StatusRelayUnreachable, "relay", normAddr, detail, errors.New(detail))
		}
		if tr != nil {
			tr.Debugf(1, "p2p", "UDP P2P hole punch did not complete within 850ms (%v); committing 0x02 TCP relay fallback", pErr)
		}
	}

	_ = localUDP.Close()
	emitRelayStage(onStage, 4, "relay_forwarding", fmt.Sprintf("UDP P2P unavailable; falling back to E2EE TCP relay forwarding via %s", normAddr))
	if err := writeFull(ctrlConn, []byte{p2pCommitFallbackTCP}); err != nil {
		_ = ctrlConn.Close()
		return nil, "", ClassifyProtocolError(err, "relay", normAddr, true)
	}
	if tr != nil {
		tr.Debugf(1, "mrly", "Committed 0x02 TCP relay stream splicing via %s for device %s", normAddr, prettyID)
	}
	return unwrapRelayRawConn(ctrlConn), TransportTCPRelay, nil
}

func runHostRelayControlLoop(
	ctx context.Context,
	relayAddr string,
	relayToken string,
	deviceID string,
	hostPriv ed25519.PrivateKey,
	disableUDPP2P bool,
	onConnectedChange func(bool, string),
	onAcceptedTunnel func(conn net.Conn, viaRelay bool, transportMode string),
) {
	normID := NormalizeDeviceID(deviceID)
	relayAddr = NormalizeRelayAddr(relayAddr)
	if normID == "" || relayAddr == "" {
		return
	}
	if len(hostPriv) != ed25519.PrivateKeySize {
		_, genPriv, _ := ed25519.GenerateKey(rand.Reader)
		hostPriv = genPriv
	}

	for {
		if ctx.Err() != nil {
			return
		}
		ctrlConn, err := performRelayHandshakeWithHostKey(ctx, nil, relayAddr, relayToken, relayRoleRegisterHost, normID, hostPriv)
		if err != nil {
			if onConnectedChange != nil {
				onConnectedChange(false, err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		if onConnectedChange != nil {
			onConnectedChange(true, "")
		}

		var ctrlWriteMu sync.Mutex
		connDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(2500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					_ = ctrlConn.Close()
					return
				case <-connDone:
					return
				case <-ticker.C:
					ctrlWriteMu.Lock()
					_ = ctrlConn.SetWriteDeadline(time.Now().Add(4 * time.Second))
					wErr := writeFull(ctrlConn, []byte{relayCtrlPing})
					_ = ctrlConn.SetWriteDeadline(time.Time{})
					ctrlWriteMu.Unlock()
					if wErr != nil {
						_ = ctrlConn.Close()
						return
					}
				}
			}
		}()

		var tag [1]byte
		for {
			_ = ctrlConn.SetReadDeadline(time.Now().Add(6500 * time.Millisecond))
			if _, rErr := io.ReadFull(ctrlConn, tag[:]); rErr != nil {
				break
			}
			switch tag[0] {
			case relayCtrlPong:
				continue
			case relayCtrlPing:
				ctrlWriteMu.Lock()
				_ = ctrlConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = writeFull(ctrlConn, []byte{relayCtrlPong})
				_ = ctrlConn.SetWriteDeadline(time.Time{})
				ctrlWriteMu.Unlock()
				continue

			case relayCtrlWake, relayCtrlWakeV2:
				var sid [16]byte
				if _, sErr := io.ReadFull(ctrlConn, sid[:]); sErr != nil {
					break
				}
				peerBucket := ""
				if tag[0] == relayCtrlWakeV2 {
					var pTag [8]byte
					if _, pErr := io.ReadFull(ctrlConn, pTag[:]); pErr != nil {
						break
					}
					peerBucket = "relay-ip:" + hex.EncodeToString(pTag[:])
				}
				sessHex := hex.EncodeToString(sid[:])
				go func(sh, pb string) {
					tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
					defer cancel()
					dataConn, dErr := performRelayHandshake(tCtx, nil, relayAddr, relayToken, relayRoleAcceptSession, sh)
					if dErr == nil && onAcceptedTunnel != nil {
						wrapped := dataConn
						if pb != "" {
							wrapped = &taggedRelayConn{Conn: dataConn, peerBucket: pb}
						}
						onAcceptedTunnel(wrapped, true, TransportTCPRelay)
					} else if dataConn != nil {
						_ = dataConn.Close()
					}
				}(sessHex, peerBucket)

			case relayCtrlWakeP2P:
				var sid [16]byte
				if _, sErr := io.ReadFull(ctrlConn, sid[:]); sErr != nil {
					break
				}
				var offerLenBuf [2]byte
				if _, lErr := io.ReadFull(ctrlConn, offerLenBuf[:]); lErr != nil {
					break
				}
				offerLen := int(binary.BigEndian.Uint16(offerLenBuf[:]))
				if offerLen == 0 || offerLen > 32768 {
					break
				}
				offerBytes := make([]byte, offerLen)
				if _, oErr := io.ReadFull(ctrlConn, offerBytes); oErr != nil {
					break
				}
				go handleHostWakeP2P(ctx, relayAddr, relayToken, sid, offerBytes, disableUDPP2P, onAcceptedTunnel)
			}
		}

		close(connDone)
		_ = ctrlConn.Close()
		if onConnectedChange != nil {
			onConnectedChange(false, "relay disconnected; reconnecting")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func handleHostWakeP2P(
	ctx context.Context,
	relayAddr string,
	relayToken string,
	sid [16]byte,
	offerRaw []byte,
	disableUDPP2P bool,
	onAcceptedTunnel func(conn net.Conn, viaRelay bool, transportMode string),
) {
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var clientOffer p2pCandidateBundle
	_ = readLenPrefixedJSON(
		io.MultiReader(
			strings.NewReader(string([]byte{byte(len(offerRaw) >> 8), byte(len(offerRaw))})),
			strings.NewReader(string(offerRaw)),
		),
		&clientOffer,
	)

	var hostUDP net.PacketConn
	var hostCands []string
	if !disableUDPP2P && len(clientOffer.UDPAddrs) > 0 {
		if uc, err := net.ListenPacket("udp", ""); err == nil {
			hostUDP = uc
			localPort := 0
			if ua, ok := uc.LocalAddr().(*net.UDPAddr); ok {
				localPort = ua.Port
			}
			stunCtx, stunCancel := context.WithTimeout(tCtx, 280*time.Millisecond)
			reflexive, _ := DiscoverSTUNReflexiveEndpoint(stunCtx, uc, relayAddr)
			stunCancel()
			hostCands = CollectLocalUDPCandidates(localPort, reflexive)
		}
	}

	sessHex := hex.EncodeToString(sid[:])
	dataConn, err := performRelayHandshake(tCtx, nil, relayAddr, relayToken, relayRoleAcceptP2P, sessHex)
	if err != nil {
		if hostUDP != nil {
			_ = hostUDP.Close()
		}
		return
	}

	type punchOutcome struct {
		conn *UDPStreamConn
		err  error
	}
	var punchCh chan punchOutcome
	var punchCancel context.CancelFunc
	if hostUDP != nil && len(hostCands) > 0 {
		punchCh = make(chan punchOutcome, 1)
		var pCtx context.Context
		pCtx, punchCancel = context.WithTimeout(tCtx, 1300*time.Millisecond)
		go func() {
			st, pErr := PunchUDPP2P(pCtx, hostUDP, sid, true, clientOffer.UDPAddrs)
			punchCh <- punchOutcome{conn: st, err: pErr}
		}()
	}

	if err := writeLenPrefixedJSON(dataConn, p2pCandidateBundle{UDPAddrs: hostCands}); err != nil {
		if punchCancel != nil {
			punchCancel()
		}
		if hostUDP != nil {
			_ = hostUDP.Close()
		}
		_ = dataConn.Close()
		return
	}

	_ = dataConn.SetReadDeadline(time.Now().Add(6 * time.Second))
	var decision [1]byte
	if _, err := io.ReadFull(dataConn, decision[:]); err != nil {
		if punchCancel != nil {
			punchCancel()
		}
		if hostUDP != nil {
			_ = hostUDP.Close()
		}
		_ = dataConn.Close()
		return
	}
	_ = dataConn.SetReadDeadline(time.Time{})

	if decision[0] == p2pCommitUseUDP && punchCh != nil {
		_ = dataConn.Close()
		out := <-punchCh
		if punchCancel != nil {
			punchCancel()
		}
		if out.err == nil && out.conn != nil {
			out.conn.transportMode = TransportUDPP2P
			if onAcceptedTunnel != nil {
				onAcceptedTunnel(out.conn, true, TransportUDPP2P)
			} else {
				_ = out.conn.Close()
			}
			return
		}
		if hostUDP != nil {
			_ = hostUDP.Close()
		}
		return
	}

	// Fallback to Zero-Trust TCP Relay
	if punchCancel != nil {
		punchCancel()
	}
	if hostUDP != nil {
		_ = hostUDP.Close()
		if punchCh != nil {
			if out := <-punchCh; out.conn != nil {
				_ = out.conn.Close()
			}
		}
	}
	rawFallback := unwrapRelayRawConn(dataConn)
	if onAcceptedTunnel != nil {
		wrappedFallback := rawFallback
		if clientOffer.PeerTag != "" {
			wrappedFallback = &taggedRelayConn{Conn: rawFallback, peerBucket: "relay-ip:" + clientOffer.PeerTag}
		}
		onAcceptedTunnel(wrappedFallback, true, TransportTCPRelay)
	} else {
		_ = rawFallback.Close()
	}
}

func jsonUnmarshalRelay(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

func jsonMarshalRelay(v any) ([]byte, error) {
	return json.Marshal(v)
}
