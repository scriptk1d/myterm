// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

//go:build darwin

/**
 * @file routes_darwin.go
 * @brief macOS utun address, MTU, and AllowedIPs route programming with clean teardown.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"myterm/pkg/sysfallback"
)

func configureOSTUN(ctx context.Context, tunName, addrList string, mtu int, allowedIPs, endpoint string) (*appliedTUNState, error) {
	prefixes := parsePrefixList(addrList)
	if len(prefixes) == 0 {
		return nil, errors.New("empty interface address")
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	gw4, _ := detectDefaultGatewayDarwinFamily(ctx, false)
	gw6, _ := detectDefaultGatewayDarwinFamily(ctx, true)
	plan := PlanTUNRoutesDual(allowedIPs, endpoint, gw4, gw6)
	state := &appliedTUNState{tunName: tunName, viaCLI: true}

	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		var cmd *exec.Cmd
		if p.Addr().Is4() {
			ip := p.Addr().String()
			cmd = exec.CommandContext(ctx, "/sbin/ifconfig", tunName, "inet", ip, ip, "mtu", strconv.Itoa(mtu), "up")
		} else {
			cmd = exec.CommandContext(ctx, "/sbin/ifconfig", tunName, "inet6", p.String(), "mtu", strconv.Itoa(mtu), "up")
		}
		sysfallback.HideSubprocessWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("ifconfig %s: %w: %s", tunName, err, strings.TrimSpace(string(out)))
		}
	}

	for _, r := range plan.Routes {
		fam := "-inet"
		if r.Prefix.Addr().Is6() {
			fam = "-inet6"
		}
		var args []string
		if r.Bypass && r.Via.IsValid() {
			args = []string{"-n", "add", fam, "-net", r.Prefix.String(), r.Via.String()}
		} else {
			args = []string{"-n", "add", fam, "-net", r.Prefix.String(), "-interface", tunName}
		}
		cmd := exec.CommandContext(ctx, "/sbin/route", args...)
		sysfallback.HideSubprocessWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			if !r.Bypass {
				removeOSTUNRoutes(context.Background(), state)
				return nil, fmt.Errorf("route %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			continue
		}
		state.routes = append(state.routes, r)
	}
	return state, nil
}

func removeOSTUNRoutes(ctx context.Context, state *appliedTUNState) {
	if state == nil || len(state.routes) == 0 {
		return
	}
	for i := len(state.routes) - 1; i >= 0; i-- {
		r := state.routes[i]
		fam := "-inet"
		if r.Prefix.Addr().Is6() {
			fam = "-inet6"
		}
		cmd := exec.CommandContext(ctx, "/sbin/route", "-n", "delete", fam, "-net", r.Prefix.String())
		sysfallback.HideSubprocessWindow(cmd)
		_ = cmd.Run()
	}
}

func detectDefaultGatewayDarwin(ctx context.Context) (*DefaultGatewayInfo, error) {
	return detectDefaultGatewayDarwinFamily(ctx, false)
}

func detectDefaultGatewayDarwinFamily(ctx context.Context, ipv6 bool) (*DefaultGatewayInfo, error) {
	args := []string{"-n", "get", "default"}
	if ipv6 {
		args = []string{"-n", "get", "-inet6", "default"}
	}
	cmd := exec.CommandContext(ctx, "/sbin/route", args...)
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	info := &DefaultGatewayInfo{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "gateway":
			if a, err := netip.ParseAddr(val); err == nil {
				info.Gateway = a
			}
		case "interface":
			info.Interface = val
		}
	}
	if !info.Gateway.IsValid() && info.Interface == "" {
		return nil, errors.New("no darwin default gateway found")
	}
	return info, nil
}
