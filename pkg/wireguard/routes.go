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
// ::/1 + 8000::/1) plus /32 (or /128) host bypass routes for all resolved peer endpoint IPs so
// encrypted WireGuard UDP traffic never loops back into the TUN interface.
func PlanTUNRoutes(allowedIPs, endpoint string, gw *DefaultGatewayInfo) RoutePlan {
	var gw4, gw6 *DefaultGatewayInfo
	if gw != nil {
		if !gw.Gateway.IsValid() {
			gw4, gw6 = gw, gw
		} else if gw.Gateway.Unmap().Is4() {
			gw4 = gw
		} else {
			gw6 = gw
		}
	}
	return PlanTUNRoutesDual(allowedIPs, endpoint, gw4, gw6)
}

// PlanTUNRoutesDual plans OS TUN routes using separate IPv4 and IPv6 physical default gateways.
func PlanTUNRoutesDual(allowedIPs, endpoint string, gw4, gw6 *DefaultGatewayInfo) RoutePlan {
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

	gwUsable := func(g *DefaultGatewayInfo) bool {
		return g != nil && (g.Gateway.IsValid() || g.Interface != "" || g.IfIndex > 0)
	}
	if plan.FullTunnelV4 || plan.FullTunnelV6 {
		for _, epIP := range extractEndpointIPs(endpoint) {
			if !epIP.IsValid() || epIP.IsLoopback() {
				continue
			}
			if epIP.Is4() && plan.FullTunnelV4 && gwUsable(gw4) && (!gw4.Gateway.IsValid() || gw4.Gateway.Unmap().Is4()) {
				addRoute(RouteEntry{
					Prefix:    netip.PrefixFrom(epIP, 32),
					Via:       gw4.Gateway,
					Interface: gw4.Interface,
					IfIndex:   gw4.IfIndex,
					Bypass:    true,
				})
			} else if epIP.Is6() && plan.FullTunnelV6 && gwUsable(gw6) && (!gw6.Gateway.IsValid() || gw6.Gateway.Is6()) {
				addRoute(RouteEntry{
					Prefix:    netip.PrefixFrom(epIP, 128),
					Via:       gw6.Gateway,
					Interface: gw6.Interface,
					IfIndex:   gw6.IfIndex,
					Bypass:    true,
				})
			}
		}
	}

	return plan
}

func extractEndpointIPs(endpoint string) []netip.Addr {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return nil
	}
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return []netip.Addr{ap.Addr().Unmap()}
	}
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		host = strings.Trim(ep, "[]")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil
	}
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			u := addr.Unmap()
			if _, dup := seen[u]; !dup {
				seen[u] = struct{}{}
				out = append(out, u)
			}
		}
	}
	return out
}

func extractEndpointIP(endpoint string) netip.Addr {
	ips := extractEndpointIPs(endpoint)
	if len(ips) == 0 {
		return netip.Addr{}
	}
	return ips[0]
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
