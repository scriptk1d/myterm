// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file lan_discovery.go
 * @brief Selectable listen network interface enumeration and UDP broadcast LAN service discovery (`MYDESK-LAN-1`)
 *        for `pkg/mydesk`, enabling zero-relay local network Device-ID resolution prior to E2EE mutual authentication.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sysfallback"
)

// DefaultDiscoveryPort is the default UDP port used by MyDesk Hosts to answer LAN broadcast Device-ID queries.
const DefaultDiscoveryPort = 21120

const (
	lanDiscoveryMagic = "MYDESK-LAN-1"
	lanOpQuery        = "QUERY"
	lanOpAnnounce     = "ANNOUNCE"
)

// NetworkInterfaceOption describes a local network interface address selectable as the MyDesk Host bind target.
type NetworkInterfaceOption struct {
	Name        string // OS interface name ("eth0", "wlan0", "all", "lo")
	IP          string // IPv4 bind address ("0.0.0.0", "127.0.0.1", "192.168.1.50")
	CIDR        string // Interface CIDR ("192.168.1.50/24")
	BroadcastIP string // Directed subnet broadcast IPv4 ("192.168.1.255")
	IsLoopback  bool
	IsWildcard  bool
}

// DisplayLabel returns a compact UI-ready label for NIC dropdowns (e.g. "0.0.0.0 (All NICs)" or "eth0 · 192.168.1.50").
func (o NetworkInterfaceOption) DisplayLabel() string {
	if o.IsWildcard {
		return "0.0.0.0 (All Interfaces)"
	}
	if o.IsLoopback {
		if o.Name != "" && o.Name != "lo" {
			return fmt.Sprintf("127.0.0.1 (%s Loopback)", o.Name)
		}
		return "127.0.0.1 (Loopback Only)"
	}
	if o.Name != "" {
		return fmt.Sprintf("%s · %s", o.Name, o.IP)
	}
	return o.IP
}

// DefaultBootstrapNetworkInterfaces returns wildcard (`0.0.0.0`) and loopback (`127.0.0.1`) bind targets
// without invoking OS interface enumeration syscalls during cold startup.
func DefaultBootstrapNetworkInterfaces() []NetworkInterfaceOption {
	return []NetworkInterfaceOption{
		{
			Name:        "all",
			IP:          "0.0.0.0",
			CIDR:        "0.0.0.0/0",
			BroadcastIP: "255.255.255.255",
			IsWildcard:  true,
		},
		{
			Name:        "lo",
			IP:          "127.0.0.1",
			CIDR:        "127.0.0.1/8",
			BroadcastIP: "127.0.0.1",
			IsLoopback:  true,
		},
	}
}

// ListBindableNetworkInterfaces enumerates `0.0.0.0`, `127.0.0.1`, and all active local IPv4 network interfaces
// together with their directed subnet broadcast addresses.
func ListBindableNetworkInterfaces() []NetworkInterfaceOption {
	opts := DefaultBootstrapNetworkInterfaces()

	seenIP := map[string]bool{
		"0.0.0.0":   true,
		"127.0.0.1": true,
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return opts
	}

	var discovered []NetworkInterfaceOption
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			ipStr := v4.String()
			if seenIP[ipStr] {
				continue
			}
			seenIP[ipStr] = true
			bcast := computeIPv4Broadcast(v4, ipNet.Mask)
			discovered = append(discovered, NetworkInterfaceOption{
				Name:        sysfallback.SanitizePeerDisplayString(iface.Name, 32),
				IP:          ipStr,
				CIDR:        ipNet.String(),
				BroadcastIP: bcast,
				IsLoopback:  v4.IsLoopback(),
			})
		}
	}

	sort.Slice(discovered, func(i, j int) bool {
		if discovered[i].Name != discovered[j].Name {
			return discovered[i].Name < discovered[j].Name
		}
		return discovered[i].IP < discovered[j].IP
	})
	return append(opts, discovered...)
}

func computeIPv4Broadcast(ip4 net.IP, mask net.IPMask) string {
	v4 := ip4.To4()
	if v4 == nil {
		return "255.255.255.255"
	}
	if len(mask) == net.IPv6len {
		mask = mask[12:16]
	}
	if len(mask) != net.IPv4len {
		return "255.255.255.255"
	}
	// /31 or /32 point-to-point links have no subnet broadcast; fall back to limited broadcast.
	if mask[0] == 255 && mask[1] == 255 && mask[2] == 255 && mask[3] >= 254 {
		if v4.IsLoopback() {
			return "127.0.0.1"
		}
		return "255.255.255.255"
	}
	out := net.IPv4(
		v4[0]|^mask[0],
		v4[1]|^mask[1],
		v4[2]|^mask[2],
		v4[3]|^mask[3],
	)
	return out.String()
}

// ReplaceBindHostPreservingPort updates the host/IP component of a `host:port` bind specification
// while keeping its existing TCP/UDP port (defaulting to `defaultPort` when absent).
func ReplaceBindHostPreservingPort(curBind, newIP string, defaultPort int) string {
	newIP = strings.TrimSpace(newIP)
	if newIP == "" {
		newIP = "0.0.0.0"
	}
	if strings.EqualFold(newIP, "relay-only") {
		return "relay-only"
	}
	port := defaultPort
	if port <= 0 {
		port = DefaultDirectPort
	}
	curBind = strings.TrimSpace(curBind)
	if _, pStr, err := net.SplitHostPort(curBind); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p >= 0 && p <= 65535 {
			port = p
		}
	}
	return net.JoinHostPort(newIP, strconv.Itoa(port))
}

type lanDiscoveryPacket struct {
	Magic           string `json:"m"`
	Op              string `json:"op"`
	Nonce           string `json:"n"`
	TargetID        string `json:"tid,omitempty"`
	DeviceID        string `json:"id,omitempty"`
	Hostname        string `json:"host,omitempty"`
	OS              string `json:"os,omitempty"`
	DirectPort      int    `json:"port,omitempty"`
	AdvertiseIP     string `json:"ip,omitempty"`
	UDPEnabled      bool   `json:"udp,omitempty"`
	RequireApproval bool   `json:"appr,omitempty"`
}

// LANPeer describes a MyDesk Host discovered on the local network via UDP broadcast.
type LANPeer struct {
	DeviceID        string
	Hostname        string
	OS              string
	IP              string
	Port            int
	UDPEnabled      bool
	RequireApproval bool
	RTTMillis       float64
}

// Endpoint formats `IP:Port` for direct LAN dialing.
func (p LANPeer) Endpoint() string {
	if p.IP == "" || p.Port <= 0 {
		return ""
	}
	return net.JoinHostPort(p.IP, strconv.Itoa(p.Port))
}

// LANDiscoveryResponder answers `MYDESK-LAN-1` UDP broadcast queries for an active `HostServer`,
// scoped to the Host's selected network interface and rate-limited per source IP without leaking any credentials.
type LANDiscoveryResponder struct {
	mu         sync.Mutex
	conn       *net.UDPConn
	listenAddr string
	scopedIP   net.IP
	scopedNet  *net.IPNet
	rateByIP   map[string]lanRateBucket
}

type lanRateBucket struct {
	windowSec int64
	count     int
}

func startLANDiscoveryResponder(ctx context.Context, s *HostServer, bindHost string, directPort int, discoveryPort int) (*LANDiscoveryResponder, error) {
	if s == nil || directPort <= 0 || discoveryPort < 0 {
		return nil, nil
	}
	if discoveryPort == 0 {
		discoveryPort = DefaultDiscoveryPort
	}

	var scopedIP net.IP
	var scopedNet *net.IPNet
	listenIP := "0.0.0.0"

	trimmedHost := strings.TrimSpace(bindHost)
	if parsed := net.ParseIP(trimmedHost); parsed != nil {
		if v4 := parsed.To4(); v4 != nil && !v4.IsUnspecified() {
			scopedIP = v4
			if v4.IsLoopback() {
				listenIP = v4.String()
			} else {
				// Keep 0.0.0.0 bind on POSIX so 255.255.255.255 & subnet broadcasts are received by the kernel,
				// while filtering responses strictly to packets arriving from the selected NIC's subnet!
				scopedNet = lookupIPv4SubnetForIP(v4)
			}
		}
	}

	udpAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(listenIP, strconv.Itoa(discoveryPort)))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil && listenIP == "0.0.0.0" && scopedIP != nil {
		// Fallback to specific NIC unicast bind if wildcard discovery port is already occupied by another service.
		altAddr, aErr := net.ResolveUDPAddr("udp4", net.JoinHostPort(scopedIP.String(), strconv.Itoa(discoveryPort)))
		if aErr == nil {
			conn, err = net.ListenUDP("udp4", altAddr)
		}
	}
	if err != nil {
		return nil, err
	}

	resp := &LANDiscoveryResponder{
		conn:       conn,
		listenAddr: conn.LocalAddr().String(),
		scopedIP:   scopedIP,
		scopedNet:  scopedNet,
		rateByIP:   make(map[string]lanRateBucket),
	}
	go resp.serveLoop(ctx, s, directPort)
	return resp, nil
}

func lookupIPv4SubnetForIP(targetV4 net.IP) *net.IPNet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet != nil && ipNet.IP != nil {
				if v4 := ipNet.IP.To4(); v4 != nil && v4.Equal(targetV4) {
					return ipNet
				}
			}
		}
	}
	return nil
}

func (r *LANDiscoveryResponder) ListenAddr() string {
	if r == nil {
		return ""
	}
	return r.listenAddr
}

func (r *LANDiscoveryResponder) Close() error {
	if r == nil || r.conn == nil {
		return nil
	}
	return r.conn.Close()
}

func (r *LANDiscoveryResponder) allowRate(srcIP string) bool {
	nowSec := time.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	b, exists := r.rateByIP[srcIP]
	if !exists && len(r.rateByIP) >= 512 {
		for k, entry := range r.rateByIP {
			if entry.windowSec != nowSec {
				delete(r.rateByIP, k)
			}
		}
		if len(r.rateByIP) >= 512 {
			return false
		}
	}
	if b.windowSec != nowSec {
		b = lanRateBucket{windowSec: nowSec, count: 1}
		r.rateByIP[srcIP] = b
		return true
	}
	if b.count >= 16 {
		return false
	}
	b.count++
	r.rateByIP[srcIP] = b
	return true
}

func (r *LANDiscoveryResponder) serveLoop(ctx context.Context, s *HostServer, directPort int) {
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = r.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, srcAddr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n <= 0 || n > 1024 || srcAddr == nil || srcAddr.IP == nil {
			continue
		}

		srcV4 := srcAddr.IP.To4()
		if srcV4 == nil {
			continue
		}
		// Enforce NIC scope: if Host selected a specific non-loopback NIC, only answer peers on that NIC's subnet (or local self-test).
		if r.scopedIP != nil {
			if r.scopedIP.IsLoopback() && !srcV4.IsLoopback() {
				continue
			}
			if !r.scopedIP.IsLoopback() && r.scopedNet != nil && !srcV4.IsLoopback() && !r.scopedNet.Contains(srcV4) {
				continue
			}
		}
		if !r.allowRate(srcV4.String()) {
			continue
		}

		var q lanDiscoveryPacket
		if json.Unmarshal(buf[:n], &q) != nil {
			continue
		}
		if q.Magic != lanDiscoveryMagic || q.Op != lanOpQuery || len(q.Nonce) < 8 || len(q.Nonce) > 64 {
			continue
		}

		snap := s.Snapshot()
		if !snap.Running {
			continue
		}
		myNormID := NormalizeDeviceID(snap.DeviceID)
		if myNormID == "" {
			continue
		}
		if q.TargetID != "" && NormalizeDeviceID(q.TargetID) != myNormID {
			continue
		}

		advIP := ""
		if r.scopedIP != nil && !r.scopedIP.IsUnspecified() {
			advIP = r.scopedIP.String()
		}

		s.mu.RLock()
		hostName := s.hostname
		s.mu.RUnlock()

		reply := lanDiscoveryPacket{
			Magic:           lanDiscoveryMagic,
			Op:              lanOpAnnounce,
			Nonce:           q.Nonce,
			DeviceID:        formatPrettyDeviceID(myNormID),
			Hostname:        sysfallback.SanitizePeerDisplayString(hostName, 64),
			OS:              sysfallback.SanitizePeerDisplayString(hostOSName(), 16),
			DirectPort:      directPort,
			AdvertiseIP:     advIP,
			UDPEnabled:      snap.UDPEnabled,
			RequireApproval: snap.RequireApproval,
		}
		rawReply, mErr := json.Marshal(reply)
		if mErr != nil {
			continue
		}
		_ = r.conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = r.conn.WriteToUDP(rawReply, srcAddr)
	}
}

// LANDiscoveryOptions configures a local network broadcast discovery scan or targeted Device-ID probe.
type LANDiscoveryOptions struct {
	TargetDeviceID   string        // Optional 9-digit Device ID to locate; empty discovers all LAN MyDesk Hosts
	TargetSubnetOrIP string        // Optional CIDR subnet ("172.20.5.0/24"), IP range ("172.20.5.1-254"), or single IP ("172.20.5.150")
	DiscoveryPort    int           // Default 21120 when <= 0
	DirectPort       int           // Default 21119 TCP MRDP ServerHello fallback port when TargetSubnetOrIP is specified (<0 disables TCP fallback)
	Timeout          time.Duration // Default 260ms for targeted ID lookup, 450ms for broadcast scan, 650ms for subnet scan
	LocalBindIP      string        // Optional local NIC IPv4 to bind outbound broadcast probe from
	BroadcastAddrs   []string      // Optional explicit UDP target endpoints ("ip:port") for tests or custom subnets
}

// DiscoverLANHosts broadcasts a `MYDESK-LAN-1` UDP query across active local network subnets
// and collects responsive MyDesk Hosts within `opts.Timeout`.
func DiscoverLANHosts(ctx context.Context, opts LANDiscoveryOptions) ([]LANPeer, error) {
	port := opts.DiscoveryPort
	if port <= 0 {
		port = DefaultDiscoveryPort
	}
	targetNorm := NormalizeDeviceID(opts.TargetDeviceID)
	subnetSpec := strings.TrimSpace(opts.TargetSubnetOrIP)
	var customUDPTargets []*net.UDPAddr
	var customHostIPs []string
	var customTCPPorts map[string]int
	if subnetSpec != "" {
		var pErr error
		customUDPTargets, customHostIPs, customTCPPorts, pErr = ParseLANProbeTargetSpec(subnetSpec, port)
		if pErr != nil {
			return nil, pErr
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		if targetNorm != "" {
			timeout = 240 * time.Millisecond
		} else if len(customHostIPs) > 16 {
			timeout = 650 * time.Millisecond
		} else {
			timeout = 420 * time.Millisecond
		}
	}

	bindIP := strings.TrimSpace(opts.LocalBindIP)
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	laddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var nonceBytes [12]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes[:])

	queryPkt, err := json.Marshal(lanDiscoveryPacket{
		Magic:    lanDiscoveryMagic,
		Op:       lanOpQuery,
		Nonce:    nonce,
		TargetID: targetNorm,
	})
	if err != nil {
		return nil, err
	}

	targets := customUDPTargets
	if len(targets) == 0 {
		targets = collectBroadcastTargets(port, bindIP, opts.BroadcastAddrs)
	}
	sentAt := time.Now()
	sendBatch := func() {
		for idx, dst := range targets {
			_ = conn.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
			_, _ = conn.WriteToUDP(queryPkt, dst)
			if (idx+1)%64 == 0 && len(targets) > 64 {
				time.Sleep(1200 * time.Microsecond)
			}
		}
	}
	var tcpFallbackCh chan []LANPeer
	if len(customHostIPs) > 0 && len(customHostIPs) <= 512 && opts.DirectPort >= 0 {
		tcpFallbackCh = make(chan []LANPeer, 1)
		dPort := opts.DirectPort
		if dPort == 0 {
			dPort = DefaultDirectPort
		}
		go func() {
			tcpFallbackCh <- probeTCPMyDeskBannerHosts(ctx, customHostIPs, dPort, customTCPPorts, targetNorm, min(timeout, 420*time.Millisecond))
		}()
	}
	sendBatch()

	deadline := sentAt.Add(timeout)
	retransmitAt := sentAt.Add(timeout / 2)
	retransmitted := false

	seen := make(map[string]LANPeer)
	buf := make([]byte, 2048)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		now := time.Now()
		if !retransmitted && now.After(retransmitAt) {
			retransmitted = true
			sendBatch()
		}
		wait := time.Until(deadline)
		if !retransmitted {
			if toRetry := time.Until(retransmitAt); toRetry > 0 && toRetry < wait {
				wait = toRetry
			}
		}
		if wait <= 0 {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, srcAddr, rErr := conn.ReadFromUDP(buf)
		if rErr != nil {
			if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		if n <= 0 || srcAddr == nil || srcAddr.IP == nil {
			continue
		}
		var ann lanDiscoveryPacket
		if json.Unmarshal(buf[:n], &ann) != nil {
			continue
		}
		if ann.Magic != lanDiscoveryMagic || ann.Op != lanOpAnnounce || ann.Nonce != nonce {
			continue
		}
		normID := NormalizeDeviceID(ann.DeviceID)
		if normID == "" || ann.DirectPort <= 0 || ann.DirectPort > 65535 {
			continue
		}
		if targetNorm != "" && normID != targetNorm {
			continue
		}

		peerIP := srcAddr.IP.String()
		// Only accept AdvertiseIP override when reply arrived over loopback during local multi-NIC tests.
		if srcAddr.IP.IsLoopback() && ann.AdvertiseIP != "" {
			if parsed := net.ParseIP(ann.AdvertiseIP); parsed != nil {
				peerIP = parsed.String()
			}
		}
		rttMs := float64(time.Since(sentAt).Microseconds()) / 1000.0
		peer := LANPeer{
			DeviceID:        formatPrettyDeviceID(normID),
			Hostname:        sysfallback.SanitizePeerDisplayString(ann.Hostname, 64),
			OS:              sysfallback.SanitizePeerDisplayString(ann.OS, 16),
			IP:              peerIP,
			Port:            ann.DirectPort,
			UDPEnabled:      ann.UDPEnabled,
			RequireApproval: ann.RequireApproval,
			RTTMillis:       rttMs,
		}
		key := normID + "@" + peer.Endpoint()
		seen[key] = peer
		if targetNorm != "" {
			// Fast-return as soon as the requested Device ID responds on LAN!
			return []LANPeer{peer}, nil
		}
	}

	if tcpFallbackCh != nil {
		for _, tp := range <-tcpFallbackCh {
			normID := NormalizeDeviceID(tp.DeviceID)
			key := normID + "@" + tp.Endpoint()
			if _, exists := seen[key]; !exists {
				alreadyByIP := false
				for _, ex := range seen {
					if ex.IP == tp.IP && ex.Port == tp.Port {
						alreadyByIP = true
						break
					}
				}
				if !alreadyByIP {
					seen[key] = tp
				}
			}
		}
	}
	out := make([]LANPeer, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RTTMillis != out[j].RTTMillis {
			return out[i].RTTMillis < out[j].RTTMillis
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, nil
}

// ResolveDeviceIDOnLAN broadcasts a targeted `MYDESK-LAN-1` query for `deviceID` on the local LAN
// and returns the matching `LANPeer` if present.
func ResolveDeviceIDOnLAN(ctx context.Context, deviceID string, opts LANDiscoveryOptions) (*LANPeer, error) {
	norm := NormalizeDeviceID(deviceID)
	if norm == "" {
		return nil, errors.New("mydesk lan discovery: empty device ID")
	}
	opts.TargetDeviceID = norm
	peers, err := DiscoverLANHosts(ctx, opts)
	if err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, fmt.Errorf("mydesk: device %s not found on local LAN", formatPrettyDeviceID(norm))
	}
	p := peers[0]
	return &p, nil
}

func collectBroadcastTargets(port int, localBindIP string, explicit []string) []*net.UDPAddr {
	seen := make(map[string]bool)
	var out []*net.UDPAddr
	addEndpoint := func(hostPort string) {
		if seen[hostPort] {
			return
		}
		if ua, err := net.ResolveUDPAddr("udp4", hostPort); err == nil && ua != nil {
			seen[hostPort] = true
			out = append(out, ua)
		}
	}

	for _, raw := range explicit {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(ep); err != nil {
			ep = net.JoinHostPort(ep, strconv.Itoa(port))
		}
		addEndpoint(ep)
	}
	if len(explicit) > 0 {
		return out
	}

	portStr := strconv.Itoa(port)
	for _, nic := range ListBindableNetworkInterfaces() {
		if localBindIP != "" && localBindIP != "0.0.0.0" && nic.IP != localBindIP && !nic.IsWildcard {
			continue
		}
		if nic.BroadcastIP != "" {
			addEndpoint(net.JoinHostPort(nic.BroadcastIP, portStr))
		}
	}
	addEndpoint(net.JoinHostPort("255.255.255.255", portStr))
	addEndpoint(net.JoinHostPort("127.0.0.1", portStr))
	return out
}


const maxLANSubnetScanHosts = 4096

// ParseLANProbeTargetSpec parses a user-supplied subnet CIDR (`172.20.5.0/24`), IPv4 range (`172.20.5.1-254` or
// `172.20.5.10-172.20.5.50`), single IPv4 (`172.20.5.150` or `172.20.5.150:21119`), or comma/space-separated list
// into deduplicated UDP discovery destinations and individual host IPv4 addresses.
func ParseLANProbeTargetSpec(spec string, discoveryPort int) (udpAddrs []*net.UDPAddr, hostIPs []string, tcpPortOverrides map[string]int, err error) {
	if discoveryPort <= 0 {
		discoveryPort = DefaultDiscoveryPort
	}
	clean := strings.TrimSpace(spec)
	if clean == "" {
		return nil, nil, nil, nil
	}

	seenUDP := make(map[string]bool)
	seenHost := make(map[string]bool)
	tcpPortOverrides = make(map[string]int)

	addUDP := func(ipStr string, uPort int) {
		hp := net.JoinHostPort(ipStr, strconv.Itoa(uPort))
		if seenUDP[hp] {
			return
		}
		if ua, rErr := net.ResolveUDPAddr("udp4", hp); rErr == nil && ua != nil {
			seenUDP[hp] = true
			udpAddrs = append(udpAddrs, ua)
		}
	}
	addHost := func(ipStr string) error {
		if seenHost[ipStr] {
			return nil
		}
		if len(hostIPs) >= maxLANSubnetScanHosts {
			return fmt.Errorf("subnet scan exceeds maximum limit (%d hosts); narrow CIDR to /20 or smaller", maxLANSubnetScanHosts)
		}
		seenHost[ipStr] = true
		hostIPs = append(hostIPs, ipStr)
		addUDP(ipStr, discoveryPort)
		return nil
	}

	tokens := strings.FieldsFunc(clean, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}

		// Case 1: CIDR notation (`172.20.5.0/24`)
		if strings.Contains(tok, "/") {
			ip, ipNet, cErr := net.ParseCIDR(tok)
			if cErr != nil {
				return nil, nil, nil, fmt.Errorf("invalid subnet CIDR %q: %w", tok, cErr)
			}
			v4 := ip.To4()
			if v4 == nil {
				return nil, nil, nil, fmt.Errorf("IPv4 CIDR required for subnet scan: %q", tok)
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 20 {
				return nil, nil, nil, fmt.Errorf("subnet %q (/%d) is too wide; use /20 through /32", tok, ones)
			}
			netBase := ipv4ToUint32(ipNet.IP.To4())
			hostBits := uint32(32 - ones)
			count := uint32(1) << hostBits
			if ones <= 30 {
				bcastStr := uint32ToIPv4(netBase + count - 1).String()
				addUDP(bcastStr, discoveryPort)
				for off := uint32(1); off+1 < count; off++ {
					if aErr := addHost(uint32ToIPv4(netBase + off).String()); aErr != nil {
						return nil, nil, nil, aErr
					}
				}
			} else {
				for off := uint32(0); off < count; off++ {
					if aErr := addHost(uint32ToIPv4(netBase + off).String()); aErr != nil {
						return nil, nil, nil, aErr
					}
				}
			}
			continue
		}

		// Case 2: IPv4 dash range (`172.20.5.1-254` or `172.20.5.10-172.20.5.80`)
		if dashIdx := strings.IndexByte(tok, '-'); dashIdx > 0 {
			left := strings.TrimSpace(tok[:dashIdx])
			right := strings.TrimSpace(tok[dashIdx+1:])
			startIP := net.ParseIP(left).To4()
			if startIP == nil {
				return nil, nil, nil, fmt.Errorf("invalid start IPv4 in range %q", tok)
			}
			var endU32 uint32
			if endFull := net.ParseIP(right).To4(); endFull != nil {
				endU32 = ipv4ToUint32(endFull)
			} else {
				lastOctet, oErr := strconv.Atoi(right)
				if oErr != nil || lastOctet < 0 || lastOctet > 255 {
					return nil, nil, nil, fmt.Errorf("invalid end octet in range %q", tok)
				}
				endU32 = (ipv4ToUint32(startIP) & 0xFFFFFF00) | uint32(lastOctet)
			}
			startU32 := ipv4ToUint32(startIP)
			if endU32 < startU32 {
				return nil, nil, nil, fmt.Errorf("end IP precedes start IP in range %q", tok)
			}
			if endU32-startU32+1 > maxLANSubnetScanHosts {
				return nil, nil, nil, fmt.Errorf("IP range %q exceeds maximum %d addresses", tok, maxLANSubnetScanHosts)
			}
			for cur := startU32; cur <= endU32; cur++ {
				if aErr := addHost(uint32ToIPv4(cur).String()); aErr != nil {
					return nil, nil, nil, aErr
				}
			}
			continue
		}

		// Case 3: Single IPv4 or `IPv4:Port` (`172.20.5.150` or `172.20.5.150:21119`)
		hostPart := tok
		customPort := 0
		if h, pStr, sErr := net.SplitHostPort(tok); sErr == nil {
			pNum, pErr := strconv.Atoi(pStr)
			if pErr != nil || pNum <= 0 || pNum > 65535 {
				return nil, nil, nil, fmt.Errorf("invalid port in %q", tok)
			}
			hostPart = h
			customPort = pNum
		}
		singleIP := net.ParseIP(hostPart).To4()
		if singleIP == nil {
			resolved, rErr := net.LookupIP(hostPart)
			if rErr != nil {
				return nil, nil, nil, fmt.Errorf("invalid IPv4, range, or CIDR %q", tok)
			}
			for _, cand := range resolved {
				if v4 := cand.To4(); v4 != nil {
					singleIP = v4
					break
				}
			}
			if singleIP == nil {
				return nil, nil, nil, fmt.Errorf("no IPv4 address resolved for %q", tok)
			}
		}
		ipStr := singleIP.String()
		if customPort > 0 {
			tcpPortOverrides[ipStr] = customPort
			addUDP(ipStr, customPort)
		}
		if aErr := addHost(ipStr); aErr != nil {
			return nil, nil, nil, aErr
		}
	}
	return udpAddrs, hostIPs, tcpPortOverrides, nil
}

func ipv4ToUint32(ip4 net.IP) uint32 {
	return binary.BigEndian.Uint32(ip4.To4())
}

func uint32ToIPv4(v uint32) net.IP {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3])
}

// probeTCPMyDeskBannerHosts performs a bounded-concurrency TCP `MRDP v1` `ServerHello` banner read across
// explicitly specified target IPs so routed L3 subnets, VPNs, and UDP-firewalled networks still discover MyDesk Hosts.
func probeTCPMyDeskBannerHosts(
	ctx context.Context,
	ips []string,
	defaultPort int,
	portOverrides map[string]int,
	targetNorm string,
	perHostTimeout time.Duration,
) []LANPeer {
	if len(ips) == 0 {
		return nil
	}
	if perHostTimeout <= 0 {
		perHostTimeout = 280 * time.Millisecond
	}
	workers := min(32, len(ips))
	jobs := make(chan string, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var mu sync.Mutex
	var found []LANPeer
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				tPort := defaultPort
				if override, ok := portOverrides[ip]; ok && override > 0 {
					tPort = override
				}
				target := net.JoinHostPort(ip, strconv.Itoa(tPort))
				t0 := time.Now()
				d := net.Dialer{Timeout: perHostTimeout}
				c, err := d.DialContext(ctx, "tcp", target)
				if err != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(perHostTimeout))
				var fixed [6 + 32 + 32 + 2]byte
				_, rErr := io.ReadFull(c, fixed[:])
				if rErr != nil || string(fixed[0:6]) != mrdpWireMagic {
					_ = c.Close()
					continue
				}
				sbLen := int(binary.BigEndian.Uint16(fixed[70:72]))
				var sb ServerBanner
				if sbLen > 0 && sbLen <= 8192 {
					sbRaw := make([]byte, sbLen)
					if _, bErr := io.ReadFull(c, sbRaw); bErr == nil {
						_ = json.Unmarshal(sbRaw, &sb)
					}
				}
				_ = c.Close()
				normID := NormalizeDeviceID(sb.DeviceID)
				if normID == "" {
					continue
				}
				if targetNorm != "" && normID != targetNorm {
					continue
				}
				rttMs := float64(time.Since(t0).Microseconds()) / 1000.0
				peer := LANPeer{
					DeviceID:  formatPrettyDeviceID(normID),
					Hostname:  sysfallback.SanitizePeerDisplayString(sb.Hostname, 64),
					OS:        sysfallback.SanitizePeerDisplayString(sb.OS, 16),
					IP:        ip,
					Port:      tPort,
					RTTMillis: rttMs,
				}
				mu.Lock()
				found = append(found, peer)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return found
}
