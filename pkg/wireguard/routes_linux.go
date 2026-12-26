// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

//go:build linux

/**
 * @file routes_linux.go
 * @brief Linux OS TUN configuration via pure-Go rtnetlink (AF_NETLINK/NETLINK_ROUTE) with ip CLI fallback.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"myterm/pkg/sysfallback"
)

const (
	rtTableMain  = 254
	rtProtoBoot  = 3
	rtScopeUniv  = 0
	rtScopeLink  = 253
	rtnUnicast   = 1
	rtaDst       = 1
	rtaOIF       = 4
	rtaGateway   = 5
	ifaLocal     = 2
	ifaAddress   = 1
	iflaMTU      = 4
	iffUp        = 0x1
	nlMsgErr     = 2
	nlMsgDone    = 3
	rtmNewLink   = 16
	rtmNewAddr   = 20
	rtmNewRoute  = 24
	rtmDelRoute  = 25
	rtmGetRoute  = 26
	rtmFMatch    = 0x200
	rtmFRoot     = 0x100
	nlMsgFCreate = 0x400
	nlMsgFExcl   = 0x200
	nlMsgFRepl   = 0x100
)

func configureOSTUN(ctx context.Context, tunName, addrList string, mtu int, allowedIPs, endpoint string) (*appliedTUNState, error) {
	first := strings.TrimSpace(strings.Split(addrList, ",")[0])
	if first == "" {
		return nil, errors.New("empty interface address")
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	// Detect IPv4 and IPv6 default gateways before installing any tunnel routes.
	gw4, _ := detectDefaultGatewayLinuxFamily(syscall.AF_INET)
	gw6, _ := detectDefaultGatewayLinuxFamily(syscall.AF_INET6)

	state := &appliedTUNState{tunName: tunName}
	plan := PlanTUNRoutesDual(allowedIPs, endpoint, gw4, gw6)

	// Prefer pure-Go rtnetlink so setcap cap_net_admin+ep binaries work without invoking sudo/ip.
	if ifIdx, err := configureOSTUNNetlink(tunName, addrList, mtu, plan, state); err == nil {
		state.ifIndex = ifIdx
		state.viaCLI = false
		return state, nil
	}
	// Roll back any partially added netlink routes before falling back to ip CLI.
	if len(state.routes) > 0 {
		state.viaCLI = false
		removeOSTUNRoutes(context.Background(), state)
	}

	// Fallback to ip CLI (also works when called under sudo or restricted seccomp profiles).
	state.routes = nil
	state.viaCLI = true
	if err := configureOSTUNLinuxCLI(ctx, tunName, addrList, mtu, plan, state); err != nil {
		removeOSTUNRoutes(context.Background(), state)
		return nil, err
	}
	return state, nil
}

func configureOSTUNNetlink(tunName, addrList string, mtu int, plan RoutePlan, state *appliedTUNState) (int, error) {
	iface, err := net.InterfaceByName(tunName)
	if err != nil {
		return 0, fmt.Errorf("lookup interface %s: %w", tunName, err)
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return 0, err
	}

	var seq uint32 = 1
	// 1. Add IP addresses.
	for _, raw := range parsePrefixList(addrList) {
		p, pErr := netip.ParsePrefix(raw)
		if pErr != nil {
			continue
		}
		if err := nlAddAddr(fd, seq, iface.Index, p); err != nil && !errors.Is(err, syscall.EEXIST) {
			return 0, fmt.Errorf("rtnetlink add addr %s: %w", p, err)
		}
		seq++
	}

	// 2. Set link MTU and IFF_UP.
	if err := nlSetLinkUpMTU(fd, seq, iface.Index, mtu); err != nil {
		return 0, fmt.Errorf("rtnetlink link up %s: %w", tunName, err)
	}
	seq++

	// 3. Install Planned routes (AllowedIPs + split full-tunnel + endpoint bypass).
	for _, r := range plan.Routes {
		outIdx := iface.Index
		if r.Bypass && r.IfIndex > 0 {
			outIdx = r.IfIndex
		}
		entry := r
		entry.IfIndex = outIdx
		if err := nlRoute(fd, seq, rtmNewRoute, nlMsgFCreate|nlMsgFRepl, entry); err != nil {
			if !r.Bypass {
				return 0, fmt.Errorf("rtnetlink add route %s: %w", r.Prefix, err)
			}
			continue
		}
		seq++
		state.routes = append(state.routes, entry)
	}
	return iface.Index, nil
}

func removeOSTUNRoutes(ctx context.Context, state *appliedTUNState) {
	if state == nil || len(state.routes) == 0 {
		return
	}
	if !state.viaCLI {
		fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
		if err == nil {
			defer syscall.Close(fd)
			if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err == nil {
				var seq uint32 = 1
				for i := len(state.routes) - 1; i >= 0; i-- {
					_ = nlRoute(fd, seq, rtmDelRoute, 0, state.routes[i])
					seq++
				}
				return
			}
		}
	}
	for i := len(state.routes) - 1; i >= 0; i-- {
		r := state.routes[i]
		args := []string{"route", "del", r.Prefix.String()}
		if r.Via.IsValid() {
			args = append(args, "via", r.Via.String())
		}
		if r.Bypass && r.Interface != "" {
			args = append(args, "dev", r.Interface)
		} else if state.tunName != "" {
			args = append(args, "dev", state.tunName)
		}
		ipBin, _ := resolveTrustedSystemBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
		if ipBin == "" { ipBin = "ip" }
		cmd := exec.CommandContext(ctx, ipBin, args...)
		sysfallback.HideSubprocessWindow(cmd)
		_ = cmd.Run()
	}
}

func configureOSTUNLinuxCLI(ctx context.Context, tunName, addrList string, mtu int, plan RoutePlan, state *appliedTUNState) error {
	for _, raw := range parsePrefixList(addrList) {
		ipBin, _ := resolveTrustedSystemBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
		if ipBin == "" { ipBin = "ip" }
		cmd := exec.CommandContext(ctx, ipBin, "addr", "replace", raw, "dev", tunName)
		sysfallback.HideSubprocessWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	ipBinUp, _ := resolveTrustedSystemBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	if ipBinUp == "" { ipBinUp = "ip" }
	upCmd := exec.CommandContext(ctx, ipBinUp, "link", "set", "dev", tunName, "mtu", fmt.Sprintf("%d", mtu), "up")
	sysfallback.HideSubprocessWindow(upCmd)
	if out, err := upCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, r := range plan.Routes {
		args := []string{"route", "replace", r.Prefix.String()}
		if r.Via.IsValid() {
			args = append(args, "via", r.Via.String())
		}
		if r.Bypass && r.Interface != "" {
			args = append(args, "dev", r.Interface)
		} else {
			args = append(args, "dev", tunName)
		}
		ipBin, _ := resolveTrustedSystemBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
		if ipBin == "" { ipBin = "ip" }
		cmd := exec.CommandContext(ctx, ipBin, args...)
		sysfallback.HideSubprocessWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			if !r.Bypass {
				return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			continue
		}
		state.routes = append(state.routes, r)
	}
	return nil
}

func nlSetLinkUpMTU(fd int, seq uint32, ifIndex int, mtu int) error {
	// nlmsghdr (16) + ifinfomsg (16) + rtattr MTU (8)
	buf := make([]byte, 40)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.LittleEndian.PutUint16(buf[4:6], rtmNewLink)
	binary.LittleEndian.PutUint16(buf[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.LittleEndian.PutUint32(buf[8:12], seq)

	buf[16] = syscall.AF_UNSPEC
	binary.LittleEndian.PutUint32(buf[20:24], uint32(ifIndex))
	binary.LittleEndian.PutUint32(buf[24:28], iffUp)
	binary.LittleEndian.PutUint32(buf[28:32], iffUp)

	binary.LittleEndian.PutUint16(buf[32:34], 8)
	binary.LittleEndian.PutUint16(buf[34:36], iflaMTU)
	binary.LittleEndian.PutUint32(buf[36:40], uint32(mtu))

	return nlSendAndAck(fd, buf)
}

func nlAddAddr(fd int, seq uint32, ifIndex int, p netip.Prefix) error {
	addr := p.Addr().Unmap()
	var family uint8 = syscall.AF_INET
	ipBytes := addr.AsSlice()
	if addr.Is6() {
		family = syscall.AF_INET6
	}
	attrLen := nlAlign(4 + len(ipBytes))
	total := 16 + 8 + 2*attrLen
	buf := make([]byte, total)

	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint16(buf[4:6], rtmNewAddr)
	binary.LittleEndian.PutUint16(buf[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|nlMsgFCreate|nlMsgFRepl)
	binary.LittleEndian.PutUint32(buf[8:12], seq)

	buf[16] = family
	buf[17] = uint8(p.Bits())
	buf[19] = rtScopeUniv
	binary.LittleEndian.PutUint32(buf[20:24], uint32(ifIndex))

	off := 24
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(4+len(ipBytes)))
	binary.LittleEndian.PutUint16(buf[off+2:off+4], ifaLocal)
	copy(buf[off+4:], ipBytes)
	off += attrLen

	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(4+len(ipBytes)))
	binary.LittleEndian.PutUint16(buf[off+2:off+4], ifaAddress)
	copy(buf[off+4:], ipBytes)

	return nlSendAndAck(fd, buf)
}

func nlRoute(fd int, seq uint32, msgType uint16, extraFlags uint16, r RouteEntry) error {
	dst := r.Prefix.Addr().Unmap()
	var family uint8 = syscall.AF_INET
	dstBytes := dst.AsSlice()
	if dst.Is6() {
		family = syscall.AF_INET6
	}

	attrs := make([]byte, 0, 64)
	appendAttr := func(typ uint16, data []byte) {
		aLen := 4 + len(data)
		padded := nlAlign(aLen)
		b := make([]byte, padded)
		binary.LittleEndian.PutUint16(b[0:2], uint16(aLen))
		binary.LittleEndian.PutUint16(b[2:4], typ)
		copy(b[4:], data)
		attrs = append(attrs, b...)
	}

	if r.Prefix.Bits() > 0 {
		appendAttr(rtaDst, dstBytes)
	}
	if r.Via.IsValid() {
		appendAttr(rtaGateway, r.Via.Unmap().AsSlice())
	}
	if r.IfIndex > 0 {
		var idx [4]byte
		binary.LittleEndian.PutUint32(idx[:], uint32(r.IfIndex))
		appendAttr(rtaOIF, idx[:])
	}

	total := 16 + 12 + len(attrs)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint16(buf[4:6], msgType)
	binary.LittleEndian.PutUint16(buf[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|extraFlags)
	binary.LittleEndian.PutUint32(buf[8:12], seq)

	buf[16] = family
	buf[17] = uint8(r.Prefix.Bits())
	buf[20] = rtTableMain
	buf[21] = rtProtoBoot
	if r.Via.IsValid() {
		buf[22] = rtScopeUniv
	} else {
		buf[22] = rtScopeLink
	}
	buf[23] = rtnUnicast
	copy(buf[28:], attrs)

	return nlSendAndAck(fd, buf)
}

func nlSendAndAck(fd int, req []byte) error {
	if len(req) < 16 {
		return errors.New("short netlink request")
	}
	wantSeq := binary.LittleEndian.Uint32(req[8:12])
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3})
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	resp := make([]byte, 8192)
	for attempts := 0; attempts < 16; attempts++ {
		n, _, err := syscall.Recvfrom(fd, resp, 0)
		if err != nil {
			return err
		}
		off := 0
		for off+16 <= n {
			mLen := int(binary.LittleEndian.Uint32(resp[off : off+4]))
			if mLen < 16 || off+mLen > n {
				break
			}
			mType := binary.LittleEndian.Uint16(resp[off+4 : off+6])
			rSeq := binary.LittleEndian.Uint32(resp[off+8 : off+12])
			if rSeq == wantSeq {
				if mType == nlMsgErr {
					if off+20 > n {
						return fmt.Errorf("short netlink error frame (%d bytes)", n-off)
					}
					errnoVal := int32(binary.LittleEndian.Uint32(resp[off+16 : off+20]))
					if errnoVal == 0 {
						return nil
					}
					return syscall.Errno(-errnoVal)
				}
				return nil
			}
			off += nlAlign(mLen)
		}
	}
	return errors.New("netlink ack sequence mismatch / timeout")
}

func nlAlign(n int) int {
	return (n + 3) &^ 3
}

func detectDefaultGatewayLinux() (*DefaultGatewayInfo, error) {
	return detectDefaultGatewayLinuxFamily(syscall.AF_INET)
}

func detectDefaultGatewayLinuxFamily(family uint8) (*DefaultGatewayInfo, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	req := make([]byte, 28)
	binary.LittleEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:6], rtmGetRoute)
	binary.LittleEndian.PutUint16(req[6:8], syscall.NLM_F_REQUEST|rtmFRoot|rtmFMatch)
	binary.LittleEndian.PutUint32(req[8:12], 1)
	req[16] = family

	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	buf := make([]byte, 16384)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		off := 0
		for off+16 <= n {
			mLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
			mType := binary.LittleEndian.Uint16(buf[off+4 : off+6])
			if mLen < 16 || off+mLen > n {
				break
			}
			if mType == nlMsgDone {
				return nil, errors.New("no default route found")
			}
			if mType == rtmNewRoute && mLen >= 28 {
				dstLen := buf[off+17]
				table := buf[off+20]
				if dstLen == 0 && table == rtTableMain {
					var gw netip.Addr
					var oif int
					aOff := off + 28
					for aOff+4 <= off+mLen {
						aLen := int(binary.LittleEndian.Uint16(buf[aOff : aOff+2]))
						aType := binary.LittleEndian.Uint16(buf[aOff+2 : aOff+4])
						if aLen < 4 || aOff+aLen > off+mLen {
							break
						}
						payload := buf[aOff+4 : aOff+aLen]
						if aType == rtaGateway && len(payload) == 4 {
							gw = netip.AddrFrom4([4]byte{payload[0], payload[1], payload[2], payload[3]})
						} else if aType == rtaGateway && len(payload) == 16 {
							var b16 [16]byte
							copy(b16[:], payload)
							gw = netip.AddrFrom16(b16)
						} else if aType == rtaOIF && len(payload) == 4 {
							oif = int(binary.LittleEndian.Uint32(payload))
						}
						aOff += nlAlign(aLen)
					}
					if gw.IsValid() || oif > 0 {
						name := ""
						if oif > 0 {
							if iface, iErr := net.InterfaceByIndex(oif); iErr == nil {
								name = iface.Name
							}
						}
						_ = unsafe.Sizeof(0)
						return &DefaultGatewayInfo{
							Gateway:   gw,
							Interface: name,
							IfIndex:   oif,
						}, nil
					}
				}
			}
			off += nlAlign(mLen)
		}
	}
}
