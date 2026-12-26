// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file config.go
 * @brief WireGuard key generation, Curve25519 helpers, virtual IP allocation, and .conf parser/renderer.
 * @ingroup wireguard
 */
package wireguard

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	ScopeApp = "app"
	ScopeTUN = "tun"

	DefaultPort       = 51820
	DefaultSubnetCIDR = "10.66.66.1/24"
	DefaultDNS        = "1.1.1.1, 8.8.8.8"
	DefaultMTU        = 1420
	DefaultKeepalive  = 25
)

// BoolPtr returns a pointer to v for optional boolean config fields that default to true.
func BoolPtr(v bool) *bool {
	return &v
}

// ServerConfig holds the persistent configuration for the built-in WireGuard server.
type ServerConfig struct {
	Enabled             bool           `json:"enabled"`
	ListenIP            string         `json:"listen_ip"`
	ListenPort          int            `json:"listen_port"`
	Endpoint            string         `json:"endpoint"`
	SubnetCIDR          string         `json:"subnet_cidr"`
	DNS                 string         `json:"dns"`
	MTU                 int            `json:"mtu"`
	Keepalive           int            `json:"keepalive,omitempty"`
	ExposeLocalServices *bool          `json:"expose_local_services,omitempty"`
	IngressMode         string         `json:"ingress_mode,omitempty"`
	IngressRules        string         `json:"ingress_rules,omitempty"`
	PrivateKey          string         `json:"private_key"`
	PublicKey           string         `json:"public_key"`
	EnableSystemTUN     bool           `json:"enable_system_tun"`
	TUNName             string         `json:"tun_name"`
	Tenants             []TenantConfig `json:"tenants"`
}

// ExposeLocalServicesEnabled returns whether inbound mesh connections to the server VIP
// should be bridged to host loopback services (defaults to true when unset).
func (c ServerConfig) ExposeLocalServicesEnabled() bool {
	return c.EffectiveIngressMode() != IngressModeOff
}

// EffectiveIngressMode resolves the userspace inbound policy for the WireGuard server VIP.
func (c ServerConfig) EffectiveIngressMode() string {
	return NormalizeIngressMode(c.IngressMode, c.ExposeLocalServices)
}

// EffectiveKeepalive returns the server's default PersistentKeepalive interval in seconds.
// A zero (unset) value defaults to DefaultKeepalive (25s); a negative value disables keepalive (0).
func (c ServerConfig) EffectiveKeepalive() int {
	if c.Keepalive < 0 {
		return 0
	}
	if c.Keepalive == 0 {
		return DefaultKeepalive
	}
	return c.Keepalive
}

// TenantConfig describes a single client peer authorized on the built-in WireGuard server.
type TenantConfig struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Address             string `json:"address"`
	PrivateKey          string `json:"private_key"`
	PublicKey           string `json:"public_key"`
	PresharedKey        string `json:"preshared_key"`
	AllowedIPs          string `json:"allowed_ips"`
	FullTunnel          bool   `json:"full_tunnel"`
	PersistentKeepalive int    `json:"persistent_keepalive"`
	Enabled             bool   `json:"enabled"`
	CreatedAt           string `json:"created_at"`
}

// ClientProfileConfig describes a saved built-in WireGuard client tunnel profile.
type ClientProfileConfig struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Scope               string `json:"scope"` // ScopeApp or ScopeTUN
	InterfaceAddress    string `json:"interface_address"`
	PrivateKey          string `json:"private_key"`
	DNS                 string `json:"dns"`
	MTU                 int    `json:"mtu"`
	PeerPublicKey       string `json:"peer_public_key"`
	PresharedKey        string `json:"preshared_key"`
	Endpoint            string `json:"endpoint"`
	AllowedIPs          string `json:"allowed_ips"`
	PersistentKeepalive int    `json:"persistent_keepalive"`
	ExposeLocalServices *bool  `json:"expose_local_services,omitempty"`
	IngressMode         string `json:"ingress_mode,omitempty"`
	IngressRules        string `json:"ingress_rules,omitempty"`
	AutoStart           bool   `json:"auto_start"`
}

// ExposeLocalServicesEnabled returns whether inbound mesh connections to this client's virtual IP
// should be bridged to host loopback services (defaults to true when unset).
func (c ClientProfileConfig) ExposeLocalServicesEnabled() bool {
	return c.EffectiveIngressMode() != IngressModeOff
}

// EffectiveIngressMode resolves the userspace inbound policy for this client tunnel's virtual IP.
func (c ClientProfileConfig) EffectiveIngressMode() string {
	return NormalizeIngressMode(c.IngressMode, c.ExposeLocalServices)
}

// GenerateKeyPair creates a clamped Curve25519 private key and its corresponding public key
// formatted in standard WireGuard Base64 (44 chars, 32 decoded bytes).
func GenerateKeyPair() (privBase64, pubBase64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("wireguard keygen: %w", err)
	}
	// RFC 7748 clamping required by WireGuard.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub[:]),
		nil
}

// PublicKeyFromPrivate derives the standard WireGuard Base64 public key from a Base64 private key.
func PublicKeyFromPrivate(privBase64 string) (string, error) {
	raw, err := decodeWGKey(privBase64)
	if err != nil {
		return "", err
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.StdEncoding.EncodeToString(pub[:]), nil
}

// GeneratePresharedKey creates a 32-byte random preshared key in standard WireGuard Base64.
func GeneratePresharedKey() (string, error) {
	var psk [32]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return "", fmt.Errorf("wireguard pskgen: %w", err)
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

// HexKey converts a standard WireGuard Base64 32-byte key into the 64-character lowercase hex
// string expected by wireguard-go UAPI IPC.
func HexKey(b64 string) (string, error) {
	raw, err := decodeWGKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// ValidateBase64Key verifies that b64 is a valid 32-byte WireGuard key.
func ValidateBase64Key(b64 string) error {
	_, err := decodeWGKey(b64)
	return err
}

func decodeWGKey(b64 string) ([]byte, error) {
	clean := strings.TrimSpace(b64)
	if clean == "" {
		return nil, errors.New("wireguard key is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 wireguard key: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("invalid wireguard key length %d (expected 32)", len(raw))
	}
	return raw, nil
}

// DefaultServerConfig returns a ready-to-start ServerConfig with a freshly generated keypair.
// By default (IngressMode="", ExposeLocalServices=nil), EffectiveIngressMode() resolves to
// IngressModeBuiltin so third-party localhost services remain isolated unless explicitly opted in.
func DefaultServerConfig() ServerConfig {
	priv, pub, _ := GenerateKeyPair()
	return ServerConfig{
		ListenIP:   "0.0.0.0",
		ListenPort: DefaultPort,
		SubnetCIDR: DefaultSubnetCIDR,
		DNS:        DefaultDNS,
		MTU:        DefaultMTU,
		Keepalive:  DefaultKeepalive,
		PrivateKey: priv,
		PublicKey:  pub,
		TUNName:    "wg-myterm0",
	}
}

// SanitizeTUNName constrains an OS TUN interface name to [a-zA-Z0-9_-] with max length 15.
func SanitizeTUNName(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = fallback
	}
	var b strings.Builder
	for i := 0; i < len(trimmed) && b.Len() < 15; i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

// AllocateNextTenantIP returns the next unused IPv4 host address (as "<ip>/32") within subnetCIDR.
func AllocateNextTenantIP(subnetCIDR string, existing []string) (string, error) {
	cidr := strings.TrimSpace(subnetCIDR)
	if cidr == "" {
		cidr = DefaultSubnetCIDR
	}
	if !strings.Contains(cidr, "/") {
		cidr += "/24"
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid subnet cidr %q: %w", subnetCIDR, err)
	}
	srvAddr := prefix.Addr()
	if !srvAddr.Is4() {
		return "", fmt.Errorf("subnet allocator currently supports IPv4 only, got %q", subnetCIDR)
	}
	netPrefix := prefix.Masked()

	used := make(map[netip.Addr]struct{}, len(existing)+1)
	used[srvAddr] = struct{}{}
	used[netPrefix.Addr()] = struct{}{}
	for _, raw := range existing {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if pr, pErr := netip.ParsePrefix(p); pErr == nil {
				used[pr.Addr()] = struct{}{}
			} else if addr, aErr := netip.ParseAddr(p); aErr == nil {
				used[addr] = struct{}{}
			}
		}
	}

	b := netPrefix.Addr().As4()
	hostBits := 32 - netPrefix.Bits()
	if hostBits <= 1 {
		return "", fmt.Errorf("subnet %q has no assignable host addresses", subnetCIDR)
	}
	maxHosts := uint32(1)<<uint(hostBits) - 2 // exclude network and broadcast
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])

	for i := uint32(1); i <= maxHosts; i++ {
		v := base + i
		cand := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if !netPrefix.Contains(cand) {
			break
		}
		if _, exists := used[cand]; !exists {
			return cand.String() + "/32", nil
		}
	}
	return "", fmt.Errorf("no free IPv4 addresses available in subnet %q", subnetCIDR)
}

// NewTenantConfig creates a new enabled tenant peer with auto-allocated IP, Curve25519 keypair, and PSK.
func NewTenantConfig(srv ServerConfig, name string, fullTunnel bool) (TenantConfig, error) {
	var existing []string
	for _, t := range srv.Tenants {
		existing = append(existing, t.Address)
	}
	ip, err := AllocateNextTenantIP(srv.SubnetCIDR, existing)
	if err != nil {
		return TenantConfig{}, err
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return TenantConfig{}, err
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		return TenantConfig{}, err
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = fmt.Sprintf("peer-%d", len(srv.Tenants)+1)
	}
	allowed := "0.0.0.0/0, ::/0"
	if !fullTunnel {
		if p, pErr := netip.ParsePrefix(strings.TrimSpace(srv.SubnetCIDR)); pErr == nil {
			allowed = p.Masked().String()
		} else {
			allowed = "10.66.66.0/24"
		}
	}
	id := fmt.Sprintf("wg-%d-%s", time.Now().UnixNano()%1_000_000, sanitizeID(cleanName))
	return TenantConfig{
		ID:                  id,
		Name:                cleanName,
		Address:             ip,
		PrivateKey:          priv,
		PublicKey:           pub,
		PresharedKey:        psk,
		AllowedIPs:          allowed,
		FullTunnel:          fullTunnel,
		PersistentKeepalive: srv.EffectiveKeepalive(),
		Enabled:             true,
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == '-' || r == '_' || r == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 20 {
		out = out[:20]
	}
	if out == "" {
		return "tenant"
	}
	return out
}

// RenderTenantClientConf renders a standard WireGuard .conf file for a tenant peer.
func RenderTenantClientConf(srv ServerConfig, tenant TenantConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(tenant.PrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(tenant.Address))
	if dns := strings.TrimSpace(srv.DNS); dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	if srv.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", srv.MTU)
	}
	b.WriteString("\n[Peer]\n")
	pub := strings.TrimSpace(srv.PublicKey)
	if pub == "" && srv.PrivateKey != "" {
		if derived, err := PublicKeyFromPrivate(srv.PrivateKey); err == nil {
			pub = derived
		}
	}
	fmt.Fprintf(&b, "PublicKey = %s\n", pub)
	if psk := strings.TrimSpace(tenant.PresharedKey); psk != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
	}
	allowed := strings.TrimSpace(tenant.AllowedIPs)
	if allowed == "" {
		if tenant.FullTunnel {
			allowed = "0.0.0.0/0, ::/0"
		} else if p, err := netip.ParsePrefix(strings.TrimSpace(srv.SubnetCIDR)); err == nil {
			allowed = p.Masked().String()
		} else {
			allowed = "10.66.66.0/24"
		}
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	ep := strings.TrimSpace(srv.Endpoint)
	if ep == "" {
		ip := strings.TrimSpace(srv.ListenIP)
		if ip == "" || ip == "0.0.0.0" {
			ip = "127.0.0.1"
		}
		port := srv.ListenPort
		if port <= 0 {
			port = DefaultPort
		}
		ep = net.JoinHostPort(ip, strconv.Itoa(port))
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", ep)
	ka := tenant.PersistentKeepalive
	if ka == 0 {
		ka = srv.EffectiveKeepalive()
	}
	if ka > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", ka)
	}
	return b.String()
}

// RenderClientConf renders a standard WireGuard .conf file from a ClientProfileConfig.
func RenderClientConf(profile ClientProfileConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(profile.PrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(profile.InterfaceAddress))
	if dns := strings.TrimSpace(profile.DNS); dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	if profile.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", profile.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(profile.PeerPublicKey))
	if psk := strings.TrimSpace(profile.PresharedKey); psk != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
	}
	allowed := strings.TrimSpace(profile.AllowedIPs)
	if allowed == "" {
		allowed = "0.0.0.0/0, ::/0"
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	if ep := strings.TrimSpace(profile.Endpoint); ep != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", ep)
	}
	if profile.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", profile.PersistentKeepalive)
	}
	return b.String()
}

// RenderServerConf renders a standard WireGuard server .conf file for export/inspection.
func RenderServerConf(srv ServerConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(srv.SubnetCIDR))
	port := srv.ListenPort
	if port <= 0 {
		port = DefaultPort
	}
	fmt.Fprintf(&b, "ListenPort = %d\n", port)
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(srv.PrivateKey))
	if srv.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", srv.MTU)
	}
	for _, t := range srv.Tenants {
		if !t.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\n# %s\n", strings.TrimSpace(t.Name))
		b.WriteString("[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(t.PublicKey))
		if psk := strings.TrimSpace(t.PresharedKey); psk != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.TrimSpace(t.Address))
	}
	return b.String()
}

// ParseClientConf parses a standard WireGuard client .conf document into a ClientProfileConfig.
func ParseClientConf(text string) (ClientProfileConfig, error) {
	cfg := ClientProfileConfig{
		Scope:               ScopeApp,
		MTU:                 DefaultMTU,
		AllowedIPs:          "0.0.0.0/0, ::/0",
		PersistentKeepalive: DefaultKeepalive,
	}
	section := ""
	peerSeen := false

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				if peerSeen {
					// Keep only the first [Peer] block for client profiles.
					section = "ignore"
				} else {
					peerSeen = true
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				cfg.InterfaceAddress = val
			case "dns":
				cfg.DNS = val
			case "mtu":
				if m, err := strconv.Atoi(val); err == nil && m > 0 {
					cfg.MTU = m
				}
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.PeerPublicKey = val
			case "presharedkey":
				cfg.PresharedKey = val
			case "endpoint":
				cfg.Endpoint = val
			case "allowedips":
				cfg.AllowedIPs = val
			case "persistentkeepalive":
				if ka, err := strconv.Atoi(val); err == nil && ka >= 0 {
					cfg.PersistentKeepalive = ka
				}
			}
		}
	}

	if err := ValidateBase64Key(cfg.PrivateKey); err != nil {
		return ClientProfileConfig{}, fmt.Errorf("interface PrivateKey: %w", err)
	}
	if err := ValidateBase64Key(cfg.PeerPublicKey); err != nil {
		return ClientProfileConfig{}, fmt.Errorf("peer PublicKey: %w", err)
	}
	if strings.TrimSpace(cfg.PresharedKey) != "" {
		if err := ValidateBase64Key(cfg.PresharedKey); err != nil {
			return ClientProfileConfig{}, fmt.Errorf("peer PresharedKey: %w", err)
		}
	}
	if strings.TrimSpace(cfg.InterfaceAddress) == "" {
		return ClientProfileConfig{}, errors.New("interface Address is required")
	}
	return cfg, nil
}

// ListLocalIPv4Interfaces returns wildcard and local IPv4 addresses suitable for server binding.
func ListLocalIPv4Interfaces() []string {
	out := []string{"0.0.0.0", "127.0.0.1"}
	seen := map[string]struct{}{
		"0.0.0.0":   {},
		"127.0.0.1": {},
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		s := ip4.String()
		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// parseAddrList parses comma-separated IP addresses or CIDRs into netip.Addr slice.
func parseAddrList(raw string) []netip.Addr {
	var out []netip.Addr
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if pr, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pr.Addr())
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// parsePrefixList parses comma-separated CIDRs or bare IPs into normalized netip.Prefix strings.
func parsePrefixList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if pr, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pr.String())
		} else if a, err := netip.ParseAddr(p); err == nil {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(a, bits).String())
		}
	}
	return out
}
