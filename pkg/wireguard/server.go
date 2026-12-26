// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file server.go
 * @brief Built-in WireGuard Server with pure userspace L3 mesh switching, live tenant hot-reload, and telemetry.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// PeerTelemetry captures live status reported by wireguard-go UAPI IPC for one tenant.
type PeerTelemetry struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Address       string    `json:"address"`
	PublicKey     string    `json:"public_key"`
	Endpoint      string    `json:"endpoint"`
	LastHandshake time.Time `json:"last_handshake"`
	TxBytes       uint64    `json:"tx_bytes"`
	RxBytes       uint64    `json:"rx_bytes"`
	Online        bool      `json:"online"`
	Enabled       bool      `json:"enabled"`
}

// ServerStatusSnapshot is a thread-safe live summary of the built-in WireGuard server.
type ServerStatusSnapshot struct {
	Running        bool            `json:"running"`
	ListenIP       string          `json:"listen_ip"`
	ActualPort     uint16          `json:"actual_port"`
	SubnetCIDR     string          `json:"subnet_cidr"`
	Endpoint       string          `json:"endpoint"`
	PublicKey      string          `json:"public_key"`
	Mode           string          `json:"mode"` // "userspace" or "tun"
	FallbackNotice string          `json:"fallback_notice"`
	FallbackReason string          `json:"fallback_reason"`
	OnlinePeers    int             `json:"online_peers"`
	TotalPeers     int             `json:"total_peers"`
	TotalTxBytes   uint64          `json:"total_tx_bytes"`
	TotalRxBytes   uint64          `json:"total_rx_bytes"`
	Peers          []PeerTelemetry `json:"peers"`
	LastError      string          `json:"last_error"`
}

// Server runs an embedded wireguard-go server with an L3 userspace mesh switch.
type Server struct {
	mu             sync.RWMutex
	cfg            ServerConfig
	dev            *device.Device
	bind           trackableBind
	tnet           *netstack.Net
	mesh           *meshSwitchTUN
	bridge         *localServiceBridge
	tunState       *appliedTUNState
	running        bool
	mode           string
	fallbackNotice string
	fallbackReason string
	lastErr        string
}

// NewServer creates a Server configured with cfg.
func NewServer(cfg ServerConfig) *Server {
	if strings.TrimSpace(cfg.SubnetCIDR) == "" {
		cfg.SubnetCIDR = DefaultSubnetCIDR
	}
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if strings.TrimSpace(cfg.ListenIP) == "" {
		cfg.ListenIP = "0.0.0.0"
	}
	if cfg.PublicKey == "" && cfg.PrivateKey != "" {
		if pub, err := PublicKeyFromPrivate(cfg.PrivateKey); err == nil {
			cfg.PublicKey = pub
		}
	}
	return &Server{cfg: cfg}
}

// Start brings up the WireGuard server UDP socket, device, and L3 mesh switch.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}
	if err := ValidateBase64Key(s.cfg.PrivateKey); err != nil {
		s.lastErr = err.Error()
		return fmt.Errorf("server private key: %w", err)
	}
	if s.cfg.PublicKey == "" {
		if pub, err := PublicKeyFromPrivate(s.cfg.PrivateKey); err == nil {
			s.cfg.PublicKey = pub
		}
	}

	prefix, err := netip.ParsePrefix(strings.TrimSpace(s.cfg.SubnetCIDR))
	if err != nil {
		s.lastErr = err.Error()
		return fmt.Errorf("server subnet cidr %q: %w", s.cfg.SubnetCIDR, err)
	}
	serverVIP := prefix.Addr()
	dnsAddrs := parseAddrList(s.cfg.DNS)

	var tunDev tun.Device
	var tnet *netstack.Net
	var mesh *meshSwitchTUN
	var bridge *localServiceBridge
	var tunState *appliedTUNState
	mode := "userspace"
	fallbackNotice := ""
	fallbackReason := FallbackReasonNone

	if s.cfg.EnableSystemTUN {
		name := strings.TrimSpace(s.cfg.TUNName)
		if name == "" {
			name = "wg-myterm0"
		}
		osTun, osErr := tun.CreateTUN(name, s.cfg.MTU)
		if osErr == nil {
			subnetRoute := prefix.Masked().String()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			st, cfgErr := configureOSTUN(ctx, name, s.cfg.SubnetCIDR, s.cfg.MTU, subnetRoute, "")
			cancel()
			if cfgErr != nil {
				_ = osTun.Close()
				fallbackNotice = fmt.Sprintf("System TUN config failed (%v); running in userspace mesh mode", cfgErr)
				fallbackReason = ClassifyTUNError(cfgErr)
			} else {
				tunDev = osTun
				tunState = st
				mode = "tun"
			}
		} else {
			fallbackNotice = fmt.Sprintf("System TUN unavailable (%v); running in userspace mesh mode", osErr)
			fallbackReason = ClassifyTUNError(osErr)
		}
	}

	if tunDev == nil {
		baseTun, netStack, err := netstack.CreateNetTUN([]netip.Addr{serverVIP}, dnsAddrs, s.cfg.MTU)
		if err != nil {
			s.lastErr = err.Error()
			return fmt.Errorf("create netstack tun: %w", err)
		}
		innerTun := baseTun
		effMode := s.cfg.EffectiveIngressMode()
		if br, brErr := newLocalServiceBridge(baseTun, []netip.Addr{serverVIP}, s.cfg.MTU, effMode != IngressModeOff); brErr == nil {
			_ = br.SetPolicy(effMode, s.cfg.IngressRules)
			bridge = br
			innerTun = br
		}
		mesh = newMeshSwitchTUN(innerTun, serverVIP)
		mesh.SetPeerIPs(collectTenantIPs(s.cfg.Tenants))
		tunDev = mesh
		tnet = netStack
	}

	b := newServerBind(s.cfg.ListenIP)
	logger := device.NewLogger(device.LogLevelError, "[wg-server] ")
	dev := device.NewDevice(tunDev, b, logger)

	uapiConf, err := buildServerUAPI(s.cfg)
	if err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		s.lastErr = err.Error()
		return err
	}
	if err := dev.IpcSet(uapiConf); err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		s.lastErr = err.Error()
		return fmt.Errorf("server ipc set: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		s.lastErr = err.Error()
		return fmt.Errorf("server up: %w", err)
	}

	s.dev = dev
	s.bind = b
	s.tnet = tnet
	s.mesh = mesh
	s.bridge = bridge
	s.tunState = tunState
	s.running = true
	s.mode = mode
	s.fallbackNotice = fallbackNotice
	s.fallbackReason = fallbackReason
	s.lastErr = ""
	return nil
}

// Stop shuts down the WireGuard server cleanly.
func (s *Server) Stop() error {
	s.mu.Lock()
	dev := s.dev
	tunState := s.tunState
	s.dev = nil
	s.bind = nil
	s.tnet = nil
	s.mesh = nil
	s.bridge = nil
	s.tunState = nil
	s.running = false
	s.mu.Unlock()
	if dev != nil {
		dev.Close()
	}
	if tunState != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		removeOSTUNRoutes(ctx, tunState)
		cancel()
	}
	return nil
}

// IsRunning returns true while the server is active.
func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// ActualPort returns the real bound UDP port (useful when ListenPort is 0).
func (s *Server) ActualPort() uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.bind == nil {
		return 0
	}
	return s.bind.ActualPort()
}

// Netstack returns the server's userspace TCP/IP stack (nil in OS TUN mode).
func (s *Server) Netstack() *netstack.Net {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tnet
}

// DialContext dials an address (such as a connected tenant virtual IP) through the server's netstack.
func (s *Server) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	tnet := s.Netstack()
	if tnet == nil {
		return nil, errors.New("wireguard server netstack is not available")
	}
	return tnet.DialContext(ctx, network, addr)
}

// Ping sends an ICMP Echo Request through the server's userspace netstack to targetIP and returns the RTT.
func (s *Server) Ping(ctx context.Context, targetIP string) (time.Duration, error) {
	tnet := s.Netstack()
	if tnet == nil {
		return 0, errors.New("wireguard server netstack is not available")
	}
	return pingViaNetstack(ctx, tnet, targetIP)
}

// Config returns a copy of the current ServerConfig.
func (s *Server) Config() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Tenants = append([]TenantConfig(nil), s.cfg.Tenants...)
	return cp
}

// SyncTenants hot-reloads the server's peer list via UAPI IPC without restarting the UDP socket.
func (s *Server) SyncTenants(tenants []TenantConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.Tenants = append([]TenantConfig(nil), tenants...)
	if !s.running || s.dev == nil {
		return nil
	}
	var uapi strings.Builder
	uapi.WriteString("replace_peers=true\n")
	if err := appendServerPeersUAPI(&uapi, s.cfg.Tenants); err != nil {
		return err
	}
	if err := s.dev.IpcSet(uapi.String()); err != nil {
		s.lastErr = err.Error()
		return fmt.Errorf("sync tenants ipc set: %w", err)
	}
	if s.mesh != nil {
		s.mesh.SetPeerIPs(collectTenantIPs(s.cfg.Tenants))
	}
	return nil
}

// StatusSnapshot parses live wireguard-go IPC telemetry and returns a ServerStatusSnapshot.
func (s *Server) StatusSnapshot() ServerStatusSnapshot {
	s.mu.RLock()
	snap := ServerStatusSnapshot{
		Running:        s.running,
		ListenIP:       s.cfg.ListenIP,
		SubnetCIDR:     s.cfg.SubnetCIDR,
		Endpoint:       s.cfg.Endpoint,
		PublicKey:      s.cfg.PublicKey,
		Mode:           s.mode,
		FallbackNotice: s.fallbackNotice,
		FallbackReason: s.fallbackReason,
		TotalPeers:     len(s.cfg.Tenants),
		LastError:      s.lastErr,
	}
	if s.bind != nil {
		snap.ActualPort = s.bind.ActualPort()
	}
	dev := s.dev
	tenants := append([]TenantConfig(nil), s.cfg.Tenants...)
	s.mu.RUnlock()

	byHex := make(map[string]PeerTelemetry, len(tenants))
	if dev != nil {
		if raw, err := dev.IpcGet(); err == nil {
			parsed := parseIpcPeers(raw)
			for _, p := range parsed {
				byHex[p.pubHex] = PeerTelemetry{
					Endpoint:      p.endpoint,
					LastHandshake: p.lastHandshake,
					TxBytes:       p.txBytes,
					RxBytes:       p.rxBytes,
				}
			}
		}
	}

	now := time.Now()
	peers := make([]PeerTelemetry, 0, len(tenants))
	for _, t := range tenants {
		pt := PeerTelemetry{
			ID:        t.ID,
			Name:      t.Name,
			Address:   t.Address,
			PublicKey: t.PublicKey,
			Enabled:   t.Enabled,
		}
		if hexPub, err := HexKey(t.PublicKey); err == nil {
			if live, ok := byHex[hexPub]; ok {
				pt.Endpoint = live.Endpoint
				pt.LastHandshake = live.LastHandshake
				pt.TxBytes = live.TxBytes
				pt.RxBytes = live.RxBytes
				if t.Enabled && !live.LastHandshake.IsZero() && now.Sub(live.LastHandshake) < 180*time.Second {
					pt.Online = true
					snap.OnlinePeers++
				}
				snap.TotalTxBytes += live.TxBytes
				snap.TotalRxBytes += live.RxBytes
			}
		}
		peers = append(peers, pt)
	}
	snap.Peers = peers
	return snap
}

func buildServerUAPI(cfg ServerConfig) (string, error) {
	privHex, err := HexKey(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	port := cfg.ListenPort
	if port < 0 {
		port = 0
	}
	fmt.Fprintf(&b, "listen_port=%d\n", port)
	if err := appendServerPeersUAPI(&b, cfg.Tenants); err != nil {
		return "", err
	}
	return b.String(), nil
}

func appendServerPeersUAPI(b *strings.Builder, tenants []TenantConfig) error {
	for _, t := range tenants {
		if !t.Enabled {
			continue
		}
		pubHex, err := HexKey(t.PublicKey)
		if err != nil {
			return fmt.Errorf("tenant %q public key: %w", t.Name, err)
		}
		fmt.Fprintf(b, "public_key=%s\n", pubHex)
		if strings.TrimSpace(t.PresharedKey) != "" {
			pskHex, err := HexKey(t.PresharedKey)
			if err != nil {
				return fmt.Errorf("tenant %q psk: %w", t.Name, err)
			}
			fmt.Fprintf(b, "preshared_key=%s\n", pskHex)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, allowed := range parsePrefixList(t.Address) {
			fmt.Fprintf(b, "allowed_ip=%s\n", allowed)
		}
	}
	return nil
}

type ipcPeerStats struct {
	pubHex        string
	endpoint      string
	lastHandshake time.Time
	txBytes       uint64
	rxBytes       uint64
}

func parseIpcPeers(raw string) []ipcPeerStats {
	var out []ipcPeerStats
	var cur *ipcPeerStats
	var hsSec, hsNsec int64

	flush := func() {
		if cur != nil {
			if hsSec > 0 {
				cur.lastHandshake = time.Unix(hsSec, hsNsec)
			}
			out = append(out, *cur)
		}
		hsSec = 0
		hsNsec = 0
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur = &ipcPeerStats{pubHex: strings.ToLower(strings.TrimSpace(v))}
		case "endpoint":
			if cur != nil {
				cur.endpoint = v
			}
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			if cur != nil {
				cur.txBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.rxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flush()
	return out
}

func collectTenantIPs(tenants []TenantConfig) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{}, len(tenants))
	for _, t := range tenants {
		if !t.Enabled {
			continue
		}
		for _, a := range parseAddrList(t.Address) {
			out[a] = struct{}{}
		}
	}
	return out
}

// meshSwitchTUN wraps a netstack tun.Device so peer-to-peer packets between enabled tenants
// are routed directly back into wireguard-go without requiring an OS kernel routing table.
type meshSwitchTUN struct {
	base      tun.Device
	serverVIP netip.Addr
	mtu       int

	peerMu  sync.RWMutex
	peerIPs map[netip.Addr]struct{}

	mergedCh chan []byte
	closeCh  chan struct{}
	once     sync.Once
}

func newMeshSwitchTUN(base tun.Device, serverVIP netip.Addr) *meshSwitchTUN {
	m := &meshSwitchTUN{
		base:      base,
		serverVIP: serverVIP,
		mtu:       DefaultMTU,
		peerIPs:   make(map[netip.Addr]struct{}),
		mergedCh:  make(chan []byte, 1024),
		closeCh:   make(chan struct{}),
	}
	go m.pumpBase()
	return m
}

func (m *meshSwitchTUN) SetPeerIPs(ips map[netip.Addr]struct{}) {
	m.peerMu.Lock()
	m.peerIPs = ips
	m.peerMu.Unlock()
}

func (m *meshSwitchTUN) isPeerIP(dst netip.Addr) bool {
	if !dst.IsValid() || dst == m.serverVIP {
		return false
	}
	m.peerMu.RLock()
	_, ok := m.peerIPs[dst]
	m.peerMu.RUnlock()
	return ok
}

func (m *meshSwitchTUN) pumpBase() {
	const bufOff = 16
	mtu, err := m.base.MTU()
	if err != nil || mtu <= 0 {
		mtu = DefaultMTU
	}
	bufSize := mtu + bufOff + 64
	if bufSize < 2048+bufOff {
		bufSize = 2048 + bufOff
	}
	buf := make([]byte, bufSize)
	bufs := [][]byte{buf}
	sizes := []int{0}
	for {
		n, err := m.base.Read(bufs, sizes, bufOff)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[i][bufOff:bufOff+sz])
			select {
			case m.mergedCh <- pkt:
			case <-m.closeCh:
				return
			}
		}
	}
}

func (m *meshSwitchTUN) File() *os.File             { return m.base.File() }
func (m *meshSwitchTUN) Events() <-chan tun.Event   { return m.base.Events() }
func (m *meshSwitchTUN) MTU() (int, error)          { return m.base.MTU() }
func (m *meshSwitchTUN) Name() (string, error)      { return m.base.Name() }
func (m *meshSwitchTUN) BatchSize() int             { return 1 }

func (m *meshSwitchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-m.mergedCh:
		if len(bufs) == 0 {
			return 0, nil
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-m.closeCh:
		return 0, os.ErrClosed
	}
}

func (m *meshSwitchTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, raw := range bufs {
		if len(raw) <= offset {
			continue
		}
		pkt := raw[offset:]
		if dst, ok := extractPacketDstIP(pkt); ok && m.isPeerIP(dst) {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			select {
			case m.mergedCh <- cp:
			default:
				// Drop silently under extreme queue pressure to avoid blocking device write loop.
			}
			continue
		}
		if _, err := m.base.Write(bufs[i:i+1], offset); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (m *meshSwitchTUN) Close() error {
	var err error
	m.once.Do(func() {
		close(m.closeCh)
		err = m.base.Close()
	})
	return err
}

func extractPacketDstIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		if len(pkt) < 20 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		var b [16]byte
		copy(b[:], pkt[24:40])
		return netip.AddrFrom16(b), true
	default:
		return netip.Addr{}, false
	}
}

// UpdateIngressPolicy hot-updates the userspace inbound exposure policy without restarting the WireGuard server.
func (s *Server) UpdateIngressPolicy(mode, rulesSpec string) error {
	norm := NormalizeIngressMode(mode, nil)
	if strings.TrimSpace(rulesSpec) != "" {
		if _, err := ParseIngressRules(rulesSpec); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.cfg.IngressMode = norm
	s.cfg.IngressRules = strings.TrimSpace(rulesSpec)
	s.cfg.ExposeLocalServices = BoolPtr(norm != IngressModeOff)
	br := s.bridge
	s.mu.Unlock()
	if br != nil {
		return br.SetPolicy(norm, rulesSpec)
	}
	return nil
}
