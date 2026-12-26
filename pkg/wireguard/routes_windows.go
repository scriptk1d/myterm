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
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"myterm/pkg/sysfallback"
)

func winSys32Exe(name string) string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	cand := filepath.Join(root, "System32", name)
	if st, err := os.Stat(cand); err == nil && !st.IsDir() {
		return cand
	}
	return name
}

func configureOSTUN(ctx context.Context, tunName, addrList string, mtu int, allowedIPs, endpoint string) (*appliedTUNState, error) {
	prefixes := parsePrefixList(addrList)
	if len(prefixes) == 0 {
		return nil, errors.New("empty interface address")
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	netshExe := winSys32Exe("netsh.exe")
	routeExe := winSys32Exe("route.exe")

	gw4, _ := detectDefaultGatewayWindows(ctx)
	gw6, _ := detectDefaultGatewayWindowsV6(ctx)
	plan := PlanTUNRoutesDual(allowedIPs, endpoint, gw4, gw6)
	state := &appliedTUNState{tunName: tunName, viaCLI: true}

	ifIdxStr := ""
	if iface, iErr := net.InterfaceByName(tunName); iErr == nil && iface != nil && iface.Index > 0 {
		state.ifIndex = iface.Index
		ifIdxStr = strconv.Itoa(iface.Index)
	}

	firstV4 := true
	hasV4 := false
	hasV6 := false
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			hasV4 = true
			mask := ipv4MaskString(p.Bits())
			subCmd := "set"
			if !firstV4 {
				subCmd = "add"
			}
			firstV4 = false
			cmd := exec.CommandContext(ctx, netshExe, "interface", "ipv4", subCmd, "address",
				"name="+tunName, "source=static", "address="+p.Addr().String(), "mask="+mask)
			sysfallback.HideSubprocessWindow(cmd)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("netsh ipv4 %s: %w: %s", subCmd, err, strings.TrimSpace(string(out)))
			}
		} else {
			hasV6 = true
			cmd := exec.CommandContext(ctx, netshExe, "interface", "ipv6", "set", "address",
				"interface="+tunName, "address="+p.String())
			sysfallback.HideSubprocessWindow(cmd)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("netsh ipv6 set address: %w: %s", err, strings.TrimSpace(string(out)))
			}
		}
	}

	if hasV4 {
		mtuCmd := exec.CommandContext(ctx, netshExe, "interface", "ipv4", "set", "subinterface",
			tunName, "mtu="+strconv.Itoa(mtu), "store=active")
		sysfallback.HideSubprocessWindow(mtuCmd)
		if out, err := mtuCmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("netsh ipv4 mtu: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if hasV6 {
		mtu6Cmd := exec.CommandContext(ctx, netshExe, "interface", "ipv6", "set", "subinterface",
			tunName, "mtu="+strconv.Itoa(mtu), "store=active")
		sysfallback.HideSubprocessWindow(mtu6Cmd)
		_ = mtu6Cmd.Run()
	}

	for _, r := range plan.Routes {
		if r.Prefix.Addr().Is4() {
			mask := ipv4MaskString(r.Prefix.Bits())
			routeOK := false
			if r.Bypass && r.Via.IsValid() {
				args := []string{"add", r.Prefix.Addr().String(), "mask", mask, r.Via.String()}
				if r.IfIndex > 0 {
					args = append(args, "if", strconv.Itoa(r.IfIndex))
				}
				cmd := exec.CommandContext(ctx, routeExe, args...)
				sysfallback.HideSubprocessWindow(cmd)
				routeOK = (cmd.Run() == nil)
			} else if ifIdxStr != "" {
				args := []string{"add", r.Prefix.Addr().String(), "mask", mask, "0.0.0.0", "if", ifIdxStr}
				cmd := exec.CommandContext(ctx, routeExe, args...)
				sysfallback.HideSubprocessWindow(cmd)
				routeOK = (cmd.Run() == nil)
			}
			if !routeOK {
				if !r.Bypass {
					ncmd := exec.CommandContext(ctx, netshExe, "interface", "ipv4", "add", "route",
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
		} else {
			if r.Bypass && (r.Via.IsValid() || r.Interface != "") {
				ifName := r.Interface
				if ifName == "" && r.IfIndex > 0 {
					ifName = strconv.Itoa(r.IfIndex)
				}
				if ifName != "" {
					args := []string{"interface", "ipv6", "add", "route", r.Prefix.String(), ifName}
					if r.Via.IsValid() {
						args = append(args, "nexthop="+r.Via.String())
					}
					args = append(args, "store=active")
					ncmd := exec.CommandContext(ctx, netshExe, args...)
					sysfallback.HideSubprocessWindow(ncmd)
					if ncmd.Run() == nil {
						state.routes = append(state.routes, r)
					}
				}
				continue
			}
			ncmd := exec.CommandContext(ctx, netshExe, "interface", "ipv6", "add", "route",
				r.Prefix.String(), tunName, "metric=5", "store=active")
			sysfallback.HideSubprocessWindow(ncmd)
			if out, nErr := ncmd.CombinedOutput(); nErr != nil {
				removeOSTUNRoutes(context.Background(), state)
				return nil, fmt.Errorf("netsh ipv6 add route %s: %w: %s", r.Prefix, nErr, strings.TrimSpace(string(out)))
			}
			state.routes = append(state.routes, r)
		}
	}
	return state, nil
}

func removeOSTUNRoutes(ctx context.Context, state *appliedTUNState) {
	if state == nil || len(state.routes) == 0 {
		return
	}
	netshExe := winSys32Exe("netsh.exe")
	routeExe := winSys32Exe("route.exe")
	for i := len(state.routes) - 1; i >= 0; i-- {
		r := state.routes[i]
		if r.Prefix.Addr().Is4() {
			if r.Bypass {
				cmd := exec.CommandContext(ctx, routeExe, "delete", r.Prefix.Addr().String())
				sysfallback.HideSubprocessWindow(cmd)
				_ = cmd.Run()
			} else {
				_ = exec.CommandContext(ctx, routeExe, "delete", r.Prefix.Addr().String(), "mask", ipv4MaskString(r.Prefix.Bits())).Run()
				cmd := exec.CommandContext(ctx, netshExe, "interface", "ipv4", "delete", "route",
					r.Prefix.String(), state.tunName, "store=active")
				sysfallback.HideSubprocessWindow(cmd)
				_ = cmd.Run()
			}
		} else {
			ifName := state.tunName
			if r.Bypass && r.Interface != "" {
				ifName = r.Interface
			}
			cmd := exec.CommandContext(ctx, netshExe, "interface", "ipv6", "delete", "route",
				r.Prefix.String(), ifName, "store=active")
			sysfallback.HideSubprocessWindow(cmd)
			_ = cmd.Run()
		}
	}
}

func detectDefaultGatewayWindows(ctx context.Context) (*DefaultGatewayInfo, error) {
	cmd := exec.CommandContext(ctx, winSys32Exe("route.exe"), "print", "0.0.0.0")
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

func detectDefaultGatewayWindowsV6(ctx context.Context) (*DefaultGatewayInfo, error) {
	cmd := exec.CommandContext(ctx, winSys32Exe("netsh.exe"), "interface", "ipv6", "show", "route")
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		for i, tok := range fields {
			if tok == "::/0" && i+2 < len(fields) {
				ifIdx, idxErr := strconv.Atoi(fields[i+1])
				gw, gwErr := netip.ParseAddr(fields[i+2])
				if gwErr == nil && gw.Is6() {
					info := &DefaultGatewayInfo{Gateway: gw}
					if idxErr == nil && ifIdx > 0 {
						info.IfIndex = ifIdx
						if iface, e := net.InterfaceByIndex(ifIdx); e == nil && iface != nil {
							info.Interface = iface.Name
						}
					}
					return info, nil
				}
			}
		}
	}
	return nil, errors.New("no windows ipv6 default gateway found")
}
