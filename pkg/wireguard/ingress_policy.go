// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file ingress_policy.go
 * @brief Userspace WireGuard inbound exposure policies (All Local Ports, Built-in myterm Services Only,
 *        Custom Port Allowlist & L4 Target Remapping, and Outbound-Only) plus dynamic built-in service registry.
 * @ingroup wireguard
 */
package wireguard

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	// IngressModeAllLocal dynamically bridges any listening local TCP/UDP port on 127.0.0.1 / ::1
	// (matching Tailscale userspace-networking behavior, requiring zero manual port configuration).
	IngressModeAllLocal = "all_local"

	// IngressModeBuiltin exposes ONLY ports actively hosted by myterm's own built-in services
	// (MyDesk Host, MyDesk Relay, Built-in Rsync, HTTP File Share, Web Screen Share), isolating
	// third-party localhost services (such as Redis or local databases) from remote tunnel peers.
	IngressModeBuiltin = "builtin"

	// IngressModeCustom exposes myterm's active built-in services PLUS explicit port allowlist
	// and L4 port-forwarding rules (e.g. "22, 3389, 8080->3000, 3306->192.168.1.50:3306").
	IngressModeCustom = "custom"

	// IngressModeOff disables all inbound TCP/UDP service bridging (pure outbound bastion mode).
	IngressModeOff = "off"
)

// BuiltinServiceEntry describes an active port hosted by a myterm built-in service.
type BuiltinServiceEntry struct {
	Tag   string `json:"tag"`
	Label string `json:"label"`
	Proto string `json:"proto"` // "tcp", "udp", or "both"
	Port  uint16 `json:"port"`
}

// IngressRule describes one user-configured inbound port allowlist or L4 remap rule.
type IngressRule struct {
	Proto          string `json:"proto"` // "both", "tcp", or "udp"
	ListenPort     uint16 `json:"listen_port"`
	TargetHost     string `json:"target_host"` // empty means local loopback (127.0.0.1 / ::1)
	TargetPort     uint16 `json:"target_port"`
	IncludeBuiltin bool   `json:"include_builtin,omitempty"`
}

// NormalizeIngressMode resolves an effective IngressMode from explicit mode and legacy ExposeLocalServices.
// When mode is unset and exposeLocal is nil, it defaults safely to IngressModeBuiltin (exposing only
// active myterm built-in services and isolating third-party localhost services).
func NormalizeIngressMode(mode string, exposeLocal *bool) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case IngressModeAllLocal:
		return IngressModeAllLocal
	case IngressModeBuiltin:
		return IngressModeBuiltin
	case IngressModeCustom:
		return IngressModeCustom
	case IngressModeOff:
		return IngressModeOff
	}
	if exposeLocal != nil {
		if *exposeLocal {
			return IngressModeAllLocal
		}
		return IngressModeOff
	}
	return IngressModeBuiltin
}

// ParseIngressRules parses a comma-, space-, or semicolon-separated list of inbound port rules.
// Supported rule forms:
//   - "22"                       -> allow TCP+UDP 22 -> 127.0.0.1:22
//   - "3389/tcp", "53/udp"       -> allow single protocol -> 127.0.0.1:<port>
//   - "8080->3000"               -> remap virtual port 8080 -> 127.0.0.1:3000
//   - "3306->192.168.1.50:3306"  -> remap virtual port 3306 -> 192.168.1.50:3306
//   - "5353/udp->10.0.0.2:53"    -> protocol-specific L4 forward
func ParseIngressRules(spec string) ([]IngressRule, error) {
	cleaned := strings.NewReplacer("\n", ",", ";", ",").Replace(strings.TrimSpace(spec))
	if cleaned == "" {
		return nil, nil
	}
	var out []IngressRule
	for _, token := range strings.Split(cleaned, ",") {
		tok := strings.TrimSpace(token)
		if tok == "" {
			continue
		}
		rule, err := parseSingleIngressRule(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, nil
}

func validateIngressTargetHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("empty target host")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= 0x20 || h[i] == 0x7f {
			return fmt.Errorf("invalid control character in target host %q", h)
		}
	}
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		u := ip.Unmap()
		if u.IsUnspecified() {
			return fmt.Errorf("unspecified target address %q is not allowed", h)
		}
		if u.IsMulticast() {
			return fmt.Errorf("multicast target address %q is not allowed", h)
		}
		if u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() {
			return fmt.Errorf("link-local / cloud metadata target address %q is blocked", h)
		}
		if u.Is4() && u == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fmt.Errorf("broadcast target address %q is not allowed", h)
		}
		return nil
	}
	low := strings.ToLower(h)
	if low == "metadata.google.internal" || low == "instance-data" || strings.HasSuffix(low, ".internal.cloudapp.net") {
		return fmt.Errorf("cloud metadata hostname %q is blocked", h)
	}
	return nil
}

func parseSingleIngressRule(tok string) (IngressRule, error) {
	lowTok := strings.ToLower(strings.TrimSpace(tok))
	if lowTok == "builtin" || lowTok == "+builtin" {
		return IngressRule{IncludeBuiltin: true}, nil
	}
	lhs := tok
	rhs := ""
	if idx := strings.Index(tok, "->"); idx >= 0 {
		lhs = strings.TrimSpace(tok[:idx])
		rhs = strings.TrimSpace(tok[idx+2:])
		if rhs == "" {
			return IngressRule{}, fmt.Errorf("invalid ingress rule %q: missing target after '->'", tok)
		}
	}

	proto := "both"
	portStr := lhs
	if slash := strings.IndexByte(lhs, '/'); slash >= 0 {
		portStr = strings.TrimSpace(lhs[:slash])
		pRaw := strings.ToLower(strings.TrimSpace(lhs[slash+1:]))
		switch pRaw {
		case "tcp":
			proto = "tcp"
		case "udp":
			proto = "udp"
		case "both", "all", "*":
			proto = "both"
		default:
			return IngressRule{}, fmt.Errorf("invalid ingress protocol %q in %q (expected tcp or udp)", pRaw, tok)
		}
	}

	lPort, err := parsePortUint16(portStr)
	if err != nil {
		return IngressRule{}, fmt.Errorf("invalid listen port in %q: %w", tok, err)
	}

	if rhs == "" {
		return IngressRule{
			Proto:      proto,
			ListenPort: lPort,
			TargetPort: lPort,
		}, nil
	}

	// RHS can be either "<port>" or "<host>:<port>" (including "[ipv6]:port").
	if tPort, pErr := parsePortUint16(rhs); pErr == nil {
		return IngressRule{
			Proto:      proto,
			ListenPort: lPort,
			TargetPort: tPort,
		}, nil
	}
	host, tPortStr, sErr := net.SplitHostPort(rhs)
	if sErr != nil || strings.TrimSpace(host) == "" {
		return IngressRule{}, fmt.Errorf("invalid target %q in rule %q (expected port or host:port)", rhs, tok)
	}
	if err := validateIngressTargetHost(host); err != nil {
		return IngressRule{}, fmt.Errorf("invalid target host in %q: %w", tok, err)
	}
	tPort, pErr := parsePortUint16(tPortStr)
	if pErr != nil {
		return IngressRule{}, fmt.Errorf("invalid target port in %q: %w", tok, pErr)
	}
	return IngressRule{
		Proto:      proto,
		ListenPort: lPort,
		TargetHost: strings.TrimSpace(host),
		TargetPort: tPort,
	}, nil
}

func parsePortUint16(s string) (uint16, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535", s)
	}
	return uint16(v), nil
}

func protoMatches(ruleProto, packetProto string) bool {
	rp := strings.ToLower(strings.TrimSpace(ruleProto))
	pp := strings.ToLower(strings.TrimSpace(packetProto))
	return rp == "" || rp == "both" || rp == pp
}

// ResolveRuleTarget formats the destination host:port for a matched IngressRule.
func (r IngressRule) ResolveRuleTarget(dstIP netip.Addr) string {
	if r.TargetHost != "" {
		return net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetPort)))
	}
	return loopbackAddrForPort(dstIP, r.TargetPort)
}

var (
	builtinSvcMu       sync.RWMutex
	builtinStaticSvcs  = map[string]BuiltinServiceEntry{}
	builtinSvcProvider func() []BuiltinServiceEntry
)

// RegisterBuiltinService registers or updates a static built-in service port entry.
func RegisterBuiltinService(tag, label, proto string, port int) {
	tag = strings.TrimSpace(tag)
	if tag == "" || port <= 0 || port > 65535 {
		return
	}
	p := strings.ToLower(strings.TrimSpace(proto))
	if p != "tcp" && p != "udp" {
		p = "both"
	}
	if strings.TrimSpace(label) == "" {
		label = tag
	}
	builtinSvcMu.Lock()
	builtinStaticSvcs[tag] = BuiltinServiceEntry{
		Tag:   tag,
		Label: label,
		Proto: p,
		Port:  uint16(port),
	}
	builtinSvcMu.Unlock()
}

// UnregisterBuiltinService removes a static built-in service port entry by tag.
func UnregisterBuiltinService(tag string) {
	builtinSvcMu.Lock()
	delete(builtinStaticSvcs, strings.TrimSpace(tag))
	builtinSvcMu.Unlock()
}

// SetBuiltinServicesProvider registers a thread-safe live callback returning active myterm service ports.
// The callback MUST NOT call reactive Signal.Get() (use .Peek() or mutex-protected state only).
func SetBuiltinServicesProvider(fn func() []BuiltinServiceEntry) {
	builtinSvcMu.Lock()
	builtinSvcProvider = fn
	builtinSvcMu.Unlock()
}

// SnapshotBuiltinServices returns a deduplicated, sorted list of all currently active myterm built-in services.
func SnapshotBuiltinServices() []BuiltinServiceEntry {
	builtinSvcMu.RLock()
	out := make([]BuiltinServiceEntry, 0, len(builtinStaticSvcs)+6)
	seen := make(map[string]bool, len(builtinStaticSvcs)+6)
	for _, e := range builtinStaticSvcs {
		key := fmt.Sprintf("%s:%d:%s", e.Proto, e.Port, e.Label)
		seen[key] = true
		out = append(out, e)
	}
	prov := builtinSvcProvider
	builtinSvcMu.RUnlock()

	if prov != nil {
		for _, e := range prov() {
			if e.Port == 0 {
				continue
			}
			p := strings.ToLower(strings.TrimSpace(e.Proto))
			if p != "tcp" && p != "udp" {
				p = "both"
			}
			e.Proto = p
			key := fmt.Sprintf("%s:%d:%s", e.Proto, e.Port, e.Label)
			if !seen[key] {
				seen[key] = true
				out = append(out, e)
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Label < out[j].Label
	})
	return out
}

// IsBuiltinServicePortAllowed reports whether (packetProto, port) belongs to an active myterm built-in service.
func IsBuiltinServicePortAllowed(packetProto string, port uint16) bool {
	if port == 0 {
		return false
	}
	for _, e := range SnapshotBuiltinServices() {
		if e.Port == port && protoMatches(e.Proto, packetProto) {
			return true
		}
	}
	return false
}
