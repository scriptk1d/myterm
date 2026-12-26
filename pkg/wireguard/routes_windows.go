// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

//go:build windows

/**
 * @file routes_windows.go
 * @brief Windows OS TUN address, MTU, and AllowedIPs route programming with clean teardown.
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

	gw, _ := detectDefaultGatewayWindows(ctx)
	plan := PlanTUNRoutes(allowedIPs, endpoint, gw)
	state := &appliedTUNState{tunName: tunName, viaCLI: true}

	firstV4 := true
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			mask := ipv4MaskString(p.Bits())
			subCmd := "set"
			if !firstV4 {
				subCmd = "add"
			}
			firstV4 = false
			cmd := exec.CommandContext(ctx, "netsh", "interface", "ipv4", subCmd, "address",
				"name="+tunName, "source=static", "address="+p.Addr().String(), "mask="+mask)
			sysfallback.HideSubprocessWindow(cmd)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("netsh ipv4 %s: %w: %s", subCmd, err, strings.TrimSpace(string(out)))
			}
		} else {
			cmd := exec.CommandContext(ctx, "netsh", "interface", "ipv6", "add", "address",
				"interface="+tunName, "address="+p.String())
			sysfallback.HideSubprocessWindow(cmd)
			_ = cmd.Run()
		}
	}

	mtuCmd := exec.CommandContext(ctx, "netsh", "interface", "ipv4", "set", "subinterface",
		tunName, "mtu="+strconv.Itoa(mtu), "store=active")
	sysfallback.HideSubprocessWindow(mtuCmd)
	_ = mtuCmd.Run()

	for _, r := range plan.Routes {
		if r.Prefix.Addr().Is4() {
			mask := ipv4MaskString(r.Prefix.Bits())
			args := []string{"add", r.Prefix.Addr().String(), "mask", mask}
			if r.Bypass && r.Via.IsValid() {
				args = append(args, r.Via.String())
			} else {
				args = append(args, "0.0.0.0", "if", tunName)
			}
			cmd := exec.CommandContext(ctx, "route", args...)
			sysfallback.HideSubprocessWindow(cmd)
			if err := cmd.Run(); err != nil {
				// Fallback to netsh interface ipv4 add route using interface name.
				if !r.Bypass {
					ncmd := exec.CommandContext(ctx, "netsh", "interface", "ipv4", "add", "route",
						r.Prefix.String(), tunName, "metric=5", "store=active")
					sysfallback.HideSubprocessWindow(ncmd)
					if out, nErr := ncmd.CombinedOutput(); nErr != nil {
						removeOSTUNRoutes(context.Background(), state)
						return nil, fmt.Errorf("netsh add route %s: %w: %s", r.Prefix, nErr, strings.TrimSpace(string(out)))
					}
				} else {
					continue
				}
			}
			state.routes = append(state.routes, r)
		} else if !r.Bypass {
			ncmd := exec.CommandContext(ctx, "netsh", "interface", "ipv6", "add", "route",
				r.Prefix.String(), tunName, "metric=5", "store=active")
			sysfallback.HideSubprocessWindow(ncmd)
			if ncmd.Run() == nil {
				state.routes = append(state.routes, r)
			}
		}
	}
	return state, nil
}

func removeOSTUNRoutes(ctx context.Context, state *appliedTUNState) {
	if state == nil || len(state.routes) == 0 {
		return
	}
	for i := len(state.routes) - 1; i >= 0; i-- {
		r := state.routes[i]
		if r.Prefix.Addr().Is4() {
			if r.Bypass {
				cmd := exec.CommandContext(ctx, "route", "delete", r.Prefix.Addr().String())
				sysfallback.HideSubprocessWindow(cmd)
				_ = cmd.Run()
			} else {
				cmd := exec.CommandContext(ctx, "netsh", "interface", "ipv4", "delete", "route",
					r.Prefix.String(), state.tunName, "store=active")
				sysfallback.HideSubprocessWindow(cmd)
				_ = cmd.Run()
			}
		} else {
			cmd := exec.CommandContext(ctx, "netsh", "interface", "ipv6", "delete", "route",
				r.Prefix.String(), state.tunName, "store=active")
			sysfallback.HideSubprocessWindow(cmd)
			_ = cmd.Run()
		}
	}
}

func detectDefaultGatewayWindows(ctx context.Context) (*DefaultGatewayInfo, error) {
	cmd := exec.CommandContext(ctx, "route", "print", "0.0.0.0")
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if gw, pErr := netip.ParseAddr(fields[2]); pErr == nil && gw.Is4() {
				return &DefaultGatewayInfo{Gateway: gw}, nil
			}
		}
	}
	return nil, errors.New("no windows default gateway found")
}
