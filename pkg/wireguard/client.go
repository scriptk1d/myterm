// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file client.go
 * @brief Built-in WireGuard Client (App-Scoped Netstack & System OS TUN modes) and global Bastion manager.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
)

// ClientStatusSnapshot describes live state and telemetry for a ClientTunnel.
type ClientStatusSnapshot struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Scope          string    `json:"scope"`
	EffectiveMode  string    `json:"effective_mode"` // "app" or "tun"
	Running        bool      `json:"running"`
	Online         bool      `json:"online"`
	Endpoint       string    `json:"endpoint"`
	InterfaceIP    string    `json:"interface_ip"`
	LastHandshake  time.Time `json:"last_handshake"`
	TxBytes        uint64    `json:"tx_bytes"`
	RxBytes        uint64    `json:"rx_bytes"`
	FallbackNotice string    `json:"fallback_notice"`
	FallbackReason string    `json:"fallback_reason"`
	LastError      string    `json:"last_error"`
}

// ClientTunnel manages a single WireGuard client connection and implements protocol.TransportDialer.
type ClientTunnel struct {
	mu             sync.RWMutex
	cfg            ClientProfileConfig
	dev            *device.Device
	tnet           *netstack.Net
	bridge         *localServiceBridge
	tunState       *appliedTUNState
	running        bool
	effectiveMode  string
	fallbackNotice string
	fallbackReason string
	lastErr        string
}

// NewClientTunnel creates a new ClientTunnel from cfg.
func NewClientTunnel(cfg ClientProfileConfig) *ClientTunnel {
	if cfg.Scope != ScopeTUN {
		cfg.Scope = ScopeApp
	}
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if strings.TrimSpace(cfg.AllowedIPs) == "" {
		cfg.AllowedIPs = "0.0.0.0/0, ::/0"
	}
	if cfg.PersistentKeepalive < 0 {
		cfg.PersistentKeepalive = 0
	}
	return &ClientTunnel{cfg: cfg}
}

// Name implements protocol.TransportDialer.
func (c *ClientTunnel) Name() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cfg.Name != "" {
		return "wireguard(" + c.cfg.Name + ")"
	}
	return "wireguard(" + c.cfg.ID + ")"
}

// Start brings up the WireGuard client tunnel in App-Scoped netstack mode or System OS TUN mode.
func (c *ClientTunnel) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return nil
	}

	if err := ValidateBase64Key(c.cfg.PrivateKey); err != nil {
		c.lastErr = err.Error()
		return fmt.Errorf("client private key: %w", err)
	}
	if err := ValidateBase64Key(c.cfg.PeerPublicKey); err != nil {
		c.lastErr = err.Error()
		return fmt.Errorf("client peer public key: %w", err)
	}

	var tunDev tun.Device
	var tnet *netstack.Net
	var bridge *localServiceBridge
	var tunState *appliedTUNState
	effectiveMode := ScopeApp
	fallbackNotice := ""
	fallbackReason := FallbackReasonNone

	if c.cfg.Scope == ScopeTUN {
		tunName := "wg-mt-" + sanitizeID(c.cfg.Name)
		if len(tunName) > 15 {
			tunName = tunName[:15]
		}
		osTun, osErr := tun.CreateTUN(tunName, c.cfg.MTU)
		if osErr == nil {
			st, cfgErr := configureOSTUN(ctx, tunName, c.cfg.InterfaceAddress, c.cfg.MTU, c.cfg.AllowedIPs, c.cfg.Endpoint)
			if cfgErr != nil {
				_ = osTun.Close()
				fallbackNotice = fmt.Sprintf("OS TUN route/address config failed (%v); using app-scoped userspace mode", cfgErr)
				fallbackReason = ClassifyTUNError(cfgErr)
			} else {
				tunDev = osTun
				tunState = st
				effectiveMode = ScopeTUN
			}
		} else {
			fallbackNotice = fmt.Sprintf("System TUN unavailable (%v); fell back to app-scoped userspace mode (admin/root or wintun.dll required)", osErr)
			fallbackReason = ClassifyTUNError(osErr)
		}
	}

	if tunDev == nil {
		localAddrs := parseAddrList(c.cfg.InterfaceAddress)
		if len(localAddrs) == 0 {
			err := fmt.Errorf("invalid interface address %q", c.cfg.InterfaceAddress)
			c.lastErr = err.Error()
			return err
		}
		dnsAddrs := parseAddrList(c.cfg.DNS)
		nsTun, nsNet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, c.cfg.MTU)
		if err != nil {
			c.lastErr = err.Error()
			return fmt.Errorf("create client netstack tun: %w", err)
		}
		tunDev = nsTun
		effMode := c.cfg.EffectiveIngressMode()
		if br, brErr := newLocalServiceBridge(nsTun, localAddrs, c.cfg.MTU, effMode != IngressModeOff); brErr == nil {
			_ = br.SetPolicy(effMode, c.cfg.IngressRules)
			bridge = br
			tunDev = br
		}
		tnet = nsNet
		effectiveMode = ScopeApp
	}

	logger := device.NewLogger(device.LogLevelError, "[wg-client] ")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

	uapi, err := buildClientUAPI(c.cfg)
	if err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		c.lastErr = err.Error()
		return err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		c.lastErr = err.Error()
		return fmt.Errorf("client ipc set: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		if tunState != nil {
			removeOSTUNRoutes(context.Background(), tunState)
		}
		c.lastErr = err.Error()
		return fmt.Errorf("client up: %w", err)
	}

	c.dev = dev
	c.tnet = tnet
	c.bridge = bridge
	c.tunState = tunState
	c.running = true
	c.effectiveMode = effectiveMode
	c.fallbackNotice = fallbackNotice
	c.fallbackReason = fallbackReason
	c.lastErr = ""
	return nil
}

// Stop closes the WireGuard client tunnel cleanly.
func (c *ClientTunnel) Stop() error {
	c.mu.Lock()
	dev := c.dev
	tunState := c.tunState
	c.dev = nil
	c.tnet = nil
	c.bridge = nil
	c.tunState = nil
	c.running = false
	c.mu.Unlock()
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

// IsRunning returns true while the tunnel is active.
func (c *ClientTunnel) IsRunning() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.running
}

// Netstack returns the underlying userspace TCP/IP stack (nil in pure OS TUN mode).
func (c *ClientTunnel) Netstack() *netstack.Net {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tnet
}

// DialContext implements protocol.TransportDialer.
func (c *ClientTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c.mu.RLock()
	running := c.running
	tnet := c.tnet
	c.mu.RUnlock()
	if !running {
		return nil, errors.New("wireguard client tunnel is not running")
	}
	if tnet != nil {
		return tnet.DialContext(ctx, network, addr)
	}
	// Pure OS TUN mode dials through the OS routing table.
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// Ping sends an ICMP Echo Request through the userspace netstack to targetIP and returns the RTT.
func (c *ClientTunnel) Ping(ctx context.Context, targetIP string) (time.Duration, error) {
	c.mu.RLock()
	running := c.running
	tnet := c.tnet
	c.mu.RUnlock()
	if !running {
		return 0, errors.New("wireguard client tunnel is not running")
	}
	if tnet == nil {
		return 0, errors.New("client ping via netstack is only available in app-scoped mode")
	}
	return pingViaNetstack(ctx, tnet, targetIP)
}

// ListenStream implements protocol.TransportDialer.
func (c *ClientTunnel) ListenStream(ctx context.Context, network, addr string) (net.Listener, error) {
	c.mu.RLock()
	tnet := c.tnet
	bridge := c.bridge
	c.mu.RUnlock()
	if tnet != nil {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		ln, err := tnet.ListenTCPAddrPort(ap)
		if err != nil {
			return nil, err
		}
		if bridge != nil {
			if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
				bridge.ReservePort("tcp", uint16(tcpAddr.Port))
			}
		}
		return ln, nil
	}
	var lc net.ListenConfig
	return lc.Listen(ctx, network, addr)
}

// ListenPacket implements protocol.TransportDialer.
func (c *ClientTunnel) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	c.mu.RLock()
	tnet := c.tnet
	bridge := c.bridge
	c.mu.RUnlock()
	if tnet != nil {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		pc, err := tnet.ListenUDPAddrPort(ap)
		if err != nil {
			return nil, err
		}
		if bridge != nil {
			if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
				bridge.ReservePort("udp", uint16(udpAddr.Port))
			}
		}
		return pc, nil
	}
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, addr)
}

// Status returns a snapshot of the tunnel's current state and live peer handshake/traffic.
func (c *ClientTunnel) Status() ClientStatusSnapshot {
	c.mu.RLock()
	snap := ClientStatusSnapshot{
		ID:             c.cfg.ID,
		Name:           c.cfg.Name,
		Scope:          c.cfg.Scope,
		EffectiveMode:  c.effectiveMode,
		Running:        c.running,
		Endpoint:       c.cfg.Endpoint,
		InterfaceIP:    c.cfg.InterfaceAddress,
		FallbackNotice: c.fallbackNotice,
		FallbackReason: c.fallbackReason,
		LastError:      c.lastErr,
	}
	dev := c.dev
	c.mu.RUnlock()

	if dev != nil {
		if raw, err := dev.IpcGet(); err == nil {
			peers := parseIpcPeers(raw)
			if len(peers) > 0 {
				p := peers[0]
				snap.LastHandshake = p.lastHandshake
				snap.TxBytes = p.txBytes
				snap.RxBytes = p.rxBytes
				if p.endpoint != "" {
					snap.Endpoint = p.endpoint
				}
				if !p.lastHandshake.IsZero() && time.Since(p.lastHandshake) < 180*time.Second {
					snap.Online = true
				}
			}
		}
	}
	return snap
}

func buildClientUAPI(cfg ClientProfileConfig) (string, error) {
	privHex, err := HexKey(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	pubHex, err := HexKey(cfg.PeerPublicKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)
	if strings.TrimSpace(cfg.PresharedKey) != "" {
		pskHex, err := HexKey(cfg.PresharedKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}
	if ep := strings.TrimSpace(cfg.Endpoint); ep != "" {
		resolved := resolveEndpointIP(ep)
		fmt.Fprintf(&b, "endpoint=%s\n", resolved)
	}
	ka := cfg.PersistentKeepalive
	if ka < 0 {
		ka = 0
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
	b.WriteString("replace_allowed_ips=true\n")
	for _, allowed := range parsePrefixList(cfg.AllowedIPs) {
		fmt.Fprintf(&b, "allowed_ip=%s\n", allowed)
	}
	return b.String(), nil
}

func resolveEndpointIP(ep string) string {
	if _, err := netip.ParseAddrPort(ep); err == nil {
		return ep
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return ep
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return ep
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return net.JoinHostPort(ip4.String(), port)
		}
	}
	return net.JoinHostPort(ips[0].String(), port)
}

func pingViaNetstack(ctx context.Context, tnet *netstack.Net, targetIP string) (time.Duration, error) {
	ip := strings.TrimSpace(targetIP)
	if ip == "" {
		return 0, errors.New("empty ping target")
	}
	network := "ping4"
	echoReqType := byte(8)
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
		network = "ping6"
		echoReqType = 128
	} else if err != nil {
		network = "ping"
	}

	overallDL := time.Now().Add(8 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(overallDL) {
		overallDL = dl
	}

	var lastErr error
	buf := make([]byte, 128)
	for seq := uint16(1); time.Now().Before(overallDL); seq++ {
		// Dial a fresh in-memory PingConn per attempt: wireguard-go's netstack.PingConn.ReadFrom
		// registers its gVisor waiter.EventIn entry without pre-draining pc.ep, so an ultra-fast
		// sub-millisecond Echo Reply that arrives before EventRegister misses the empty->non-empty
		// edge transition and permanently wedges that PingConn across retries.
		conn, err := tnet.DialContext(ctx, network, ip)
		if err != nil {
			return 0, err
		}

		req := []byte{
			echoReqType, 0, 0, 0, 0x12, 0x34, byte(seq >> 8), byte(seq),
			'm', 'y', 't', 'e', 'r', 'm', 'p', 'g',
		}
		if echoReqType == 8 {
			sum := internetChecksum(req)
			req[2] = byte(sum >> 8)
			req[3] = byte(sum)
		}

		waitDur := 250 * time.Millisecond
		if seq > 2 {
			waitDur = 600 * time.Millisecond
		}
		attemptDL := time.Now().Add(waitDur)
		if overallDL.Before(attemptDL) {
			attemptDL = overallDL
		}
		_ = conn.SetDeadline(attemptDL)
		start := time.Now()
		if _, wErr := conn.Write(req); wErr != nil {
			_ = conn.Close()
			return 0, fmt.Errorf("icmp write: %w", wErr)
		}
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr == nil {
			if n < 8 {
				return 0, fmt.Errorf("short icmp reply (%d bytes)", n)
			}
			if (echoReqType == 8 && buf[0] == 0) || (echoReqType == 128 && buf[0] == 129) {
				return time.Since(start), nil
			}
			lastErr = fmt.Errorf("unexpected icmp type %d", buf[0])
		} else {
			lastErr = rErr
		}
		if ctx.Err() != nil {
			break
		}
	}
	return 0, fmt.Errorf("icmp read: %w", lastErr)
}

// Manager holds the built-in WireGuard server instance and all client tunnel profiles.
type Manager struct {
	mu       sync.RWMutex
	server   *Server
	profiles map[string]ClientProfileConfig
	tunnels  map[string]*ClientTunnel
}

// DefaultManager is the process-wide WireGuard server/client/bastion manager.
var DefaultManager = NewManager()

// NewManager creates an empty Manager.
func NewManager() *Manager {
	return &Manager{
		profiles: make(map[string]ClientProfileConfig),
		tunnels:  make(map[string]*ClientTunnel),
	}
}

func init() {
	resolver := func(rawURI string) (protocol.TransportDialer, error) {
		idOrName := extractWGProfileKey(rawURI)
		if idOrName == "" {
			return nil, fmt.Errorf("wireguard proxy URI %q missing profile id or name", rawURI)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return DefaultManager.EnsureStarted(ctx, idOrName)
	}
	protocol.RegisterCustomProxyDialer("wg", resolver)
	protocol.RegisterCustomProxyDialer("wireguard", resolver)

	relayResolver := func(ctx context.Context, rawURI, network, addr string) (net.Conn, error) {
		idOrName := extractWGProfileKey(rawURI)
		if idOrName == "" {
			return nil, fmt.Errorf("wireguard hop URI %q missing profile id or name", rawURI)
		}
		tun, err := DefaultManager.EnsureStarted(ctx, idOrName)
		if err != nil {
			return nil, err
		}
		return tun.DialContext(ctx, network, addr)
	}
	relay.RegisterCustomSchemeDialer("wg", relayResolver)
	relay.RegisterCustomSchemeDialer("wireguard", relayResolver)
}

func extractWGProfileKey(rawURI string) string {
	trimmed := strings.TrimSpace(rawURI)
	for _, prefix := range []string{"wireguard://", "wg://"} {
		if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			rest := trimmed[len(prefix):]
			if q := strings.IndexByte(rest, '?'); q >= 0 {
				rest = rest[:q]
			}
			return strings.Trim(rest, "/")
		}
	}
	return trimmed
}

// SetServer assigns or replaces the managed Server instance.
func (m *Manager) SetServer(srv *Server) {
	m.mu.Lock()
	m.server = srv
	m.mu.Unlock()
}

// Server returns the managed Server instance (or nil if not yet initialized).
func (m *Manager) Server() *Server {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.server
}

// UpsertProfile saves or updates a client profile configuration.
func (m *Manager) UpsertProfile(p ClientProfileConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.ID == "" {
		p.ID = fmt.Sprintf("wgc-%d", time.Now().UnixNano()%1_000_000)
	}
	if p.Scope != ScopeTUN {
		p.Scope = ScopeApp
	}
	m.profiles[p.ID] = p
}

// RemoveProfile stops (if running) and deletes a client profile by ID.
func (m *Manager) RemoveProfile(id string) {
	m.mu.Lock()
	tun := m.tunnels[id]
	delete(m.tunnels, id)
	delete(m.profiles, id)
	m.mu.Unlock()
	if tun != nil {
		_ = tun.Stop()
	}
}

// Profiles returns a deterministically sorted snapshot slice of all saved client profiles.
func (m *Manager) Profiles() []ClientProfileConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ClientProfileConfig, 0, len(m.profiles))
	for _, p := range m.profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ReplaceProfiles atomically replaces the saved client profile catalog (stopping removed tunnels).
func (m *Manager) ReplaceProfiles(list []ClientProfileConfig) {
	m.mu.Lock()
	next := make(map[string]ClientProfileConfig, len(list))
	for _, p := range list {
		if p.ID == "" {
			p.ID = fmt.Sprintf("wgc-%d", time.Now().UnixNano()%1_000_000)
		}
		if p.Scope != ScopeTUN {
			p.Scope = ScopeApp
		}
		next[p.ID] = p
	}
	var toStop []*ClientTunnel
	for id, tun := range m.tunnels {
		if _, keep := next[id]; !keep {
			toStop = append(toStop, tun)
			delete(m.tunnels, id)
		}
	}
	m.profiles = next
	m.mu.Unlock()
	for _, tun := range toStop {
		if tun != nil {
			_ = tun.Stop()
		}
	}
}

// StopAll cleanly shuts down the managed WireGuard server and all running client tunnels.
func (m *Manager) StopAll() {
	m.mu.Lock()
	srv := m.server
	m.server = nil
	tuns := make([]*ClientTunnel, 0, len(m.tunnels))
	for id, tun := range m.tunnels {
		tuns = append(tuns, tun)
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	if srv != nil {
		_ = srv.Stop()
	}
	for _, tun := range tuns {
		if tun != nil {
			_ = tun.Stop()
		}
	}
}

// HasActiveClient returns true if at least one client tunnel is currently running.
func (m *Manager) HasActiveClient() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tunnels {
		if t.IsRunning() {
			return true
		}
	}
	return false
}

// Status returns the ClientStatusSnapshot for profile id, if registered.
func (m *Manager) Status(id string) ClientStatusSnapshot {
	m.mu.RLock()
	p, hasP := m.profiles[id]
	tun := m.tunnels[id]
	m.mu.RUnlock()
	if tun != nil {
		return tun.Status()
	}
	if hasP {
		return ClientStatusSnapshot{
			ID:            p.ID,
			Name:          p.Name,
			Scope:         p.Scope,
			EffectiveMode: p.Scope,
			Endpoint:      p.Endpoint,
			InterfaceIP:   p.InterfaceAddress,
		}
	}
	return ClientStatusSnapshot{ID: id}
}

// StopProfile stops a running client tunnel by ID without removing its profile.
func (m *Manager) StopProfile(id string) error {
	m.mu.Lock()
	tun := m.tunnels[id]
	delete(m.tunnels, id)
	m.mu.Unlock()
	if tun != nil {
		return tun.Stop()
	}
	return nil
}

// EnsureStarted finds a profile by ID or Name (case-insensitive), starts it if not already running,
// and returns the active *ClientTunnel.
func (m *Manager) EnsureStarted(ctx context.Context, idOrName string) (*ClientTunnel, error) {
	key := strings.TrimSpace(idOrName)
	m.mu.Lock()
	var profile ClientProfileConfig
	found := false
	if p, ok := m.profiles[key]; ok {
		profile = p
		found = true
	} else {
		for _, p := range m.profiles {
			if strings.EqualFold(p.Name, key) || strings.EqualFold(p.ID, key) {
				profile = p
				found = true
				break
			}
		}
	}
	if !found {
		m.mu.Unlock()
		return nil, fmt.Errorf("wireguard profile %q not found", idOrName)
	}
	if existing, ok := m.tunnels[profile.ID]; ok && existing.IsRunning() {
		m.mu.Unlock()
		return existing, nil
	}
	tun := NewClientTunnel(profile)
	m.tunnels[profile.ID] = tun
	m.mu.Unlock()

	if err := tun.Start(ctx); err != nil {
		m.mu.Lock()
		if m.tunnels[profile.ID] == tun {
			delete(m.tunnels, profile.ID)
		}
		m.mu.Unlock()
		return nil, err
	}
	return tun, nil
}

// UpdateIngressPolicy hot-updates the userspace inbound exposure policy without restarting the client tunnel.
func (c *ClientTunnel) UpdateIngressPolicy(mode, rulesSpec string) error {
	norm := NormalizeIngressMode(mode, nil)
	if strings.TrimSpace(rulesSpec) != "" {
		if _, err := ParseIngressRules(rulesSpec); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.cfg.IngressMode = norm
	c.cfg.IngressRules = strings.TrimSpace(rulesSpec)
	c.cfg.ExposeLocalServices = BoolPtr(norm != IngressModeOff)
	br := c.bridge
	c.mu.Unlock()
	if br != nil {
		return br.SetPolicy(norm, rulesSpec)
	}
	return nil
}

// UpdateProfileIngressPolicy persists and hot-applies a new userspace inbound exposure policy for profile id.
func (m *Manager) UpdateProfileIngressPolicy(id, mode, rulesSpec string) error {
	norm := NormalizeIngressMode(mode, nil)
	if strings.TrimSpace(rulesSpec) != "" {
		if _, err := ParseIngressRules(rulesSpec); err != nil {
			return err
		}
	}
	m.mu.Lock()
	p, ok := m.profiles[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("wireguard profile %q not found", id)
	}
	p.IngressMode = norm
	p.IngressRules = strings.TrimSpace(rulesSpec)
	p.ExposeLocalServices = BoolPtr(norm != IngressModeOff)
	m.profiles[id] = p
	tun := m.tunnels[id]
	m.mu.Unlock()
	if tun != nil {
		return tun.UpdateIngressPolicy(norm, rulesSpec)
	}
	return nil
}
