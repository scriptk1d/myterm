// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file routes.go
 * @brief Platform-independent WireGuard OS TUN route planner (split full-tunnel and endpoint bypass).
 * @ingroup wireguard
 */
package wireguard

import (
	"net"
	"net/netip"
	"strings"
)

// DefaultGatewayInfo describes the host OS pre-existing physical default gateway used
// for endpoint bypass routes when full-tunnel (0.0.0.0/0 or ::/0) is enabled.
type DefaultGatewayInfo struct {
	Gateway   netip.Addr
	Interface string
	IfIndex   int
}

// RouteEntry describes a single IP route to install or remove.
type RouteEntry struct {
	Prefix    netip.Prefix
	Via       netip.Addr // optional gateway (used for endpoint bypass routes)
	Interface string     // optional output interface name
	IfIndex   int        // optional output interface index (Linux rtnetlink)
	Bypass    bool       // true if this route bypasses the WireGuard TUN via physical gateway
}

// RoutePlan is the deterministic set of routes to install for an OS TUN interface.
type RoutePlan struct {
	Routes       []RouteEntry
	FullTunnelV4 bool
	FullTunnelV6 bool
}

// appliedTUNState records every route installed for an OS TUN interface so Stop() removes them cleanly.
type appliedTUNState struct {
	tunName string
	ifIndex int
	routes  []RouteEntry
	viaCLI  bool
}

// PlanTUNRoutes converts WireGuard AllowedIPs, Endpoint, and optional default gateway info into
// safe OS routes. Full-tunnel 0.0.0.0/0 is split into 0.0.0.0/1 + 128.0.0.0/1 (and ::/0 into
// ::/1 + 8000::/1) plus a /32 (or /128) host bypass route for the peer endpoint IP so encrypted
// WireGuard UDP traffic never loops back into the TUN interface.
func PlanTUNRoutes(allowedIPs, endpoint string, gw *DefaultGatewayInfo) RoutePlan {
	var plan RoutePlan
	seen := make(map[string]struct{})

	addRoute := func(e RouteEntry) {
		key := e.Prefix.Masked().String() + "|" + e.Via.String() + "|" + e.Interface
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		e.Prefix = e.Prefix.Masked()
		plan.Routes = append(plan.Routes, e)
	}

	rawList := parsePrefixList(allowedIPs)
	for _, raw := range rawList {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() == 0 {
			plan.FullTunnelV4 = true
			addRoute(RouteEntry{Prefix: netip.MustParsePrefix("0.0.0.0/1")})
			addRoute(RouteEntry{Prefix: netip.MustParsePrefix("128.0.0.0/1")})
			continue
		}
		if p.Addr().Is6() && p.Bits() == 0 {
			plan.FullTunnelV6 = true
			addRoute(RouteEntry{Prefix: netip.MustParsePrefix("::/1")})
			addRoute(RouteEntry{Prefix: netip.MustParsePrefix("8000::/1")})
			continue
		}
		addRoute(RouteEntry{Prefix: p})
	}

	if (plan.FullTunnelV4 || plan.FullTunnelV6) && gw != nil && (gw.Gateway.IsValid() || gw.Interface != "" || gw.IfIndex > 0) {
		epIP := extractEndpointIP(endpoint)
		if epIP.IsValid() && !epIP.IsLoopback() {
			if epIP.Is4() && plan.FullTunnelV4 && (!gw.Gateway.IsValid() || gw.Gateway.Is4()) {
				addRoute(RouteEntry{
					Prefix:    netip.PrefixFrom(epIP, 32),
					Via:       gw.Gateway,
					Interface: gw.Interface,
					IfIndex:   gw.IfIndex,
					Bypass:    true,
				})
			} else if epIP.Is6() && plan.FullTunnelV6 && (!gw.Gateway.IsValid() || gw.Gateway.Is6()) {
				addRoute(RouteEntry{
					Prefix:    netip.PrefixFrom(epIP, 128),
					Via:       gw.Gateway,
					Interface: gw.Interface,
					IfIndex:   gw.IfIndex,
					Bypass:    true,
				})
			}
		}
	}

	return plan
}

func extractEndpointIP(endpoint string) netip.Addr {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return netip.Addr{}
	}
	resolved := resolveEndpointIP(ep)
	if ap, err := netip.ParseAddrPort(resolved); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(resolved)
	if err != nil {
		host = resolved
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

func ipv4MaskString(bits int) string {
	if bits < 0 {
		bits = 0
	}
	if bits > 32 {
		bits = 32
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << uint(32-bits)
	}
	return net.IPv4(byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask)).String()
}
