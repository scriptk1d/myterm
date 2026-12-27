// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file local_probe.go
 * @brief Cross-platform local host NIC, route-gateway, ARP neighbor, socket connection,
 *        and listener topology collector for Linux, macOS, and Windows (CGO_ENABLED=0).
 * @ingroup nettopo
 */
package nettopo

import (
	"context"
	"encoding/csv"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

// CollectLocalHostSnapshot collects a complete HostTopologySnapshot from the local machine
// across Linux, macOS, and Windows without requiring an SSH session.
func CollectLocalHostSnapshot(ctx context.Context, prev *HostTopologySnapshot, now time.Time) (HostTopologySnapshot, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if runtime.GOOS == "windows" {
		return collectLocalWindowsSnapshot(ctx, prev, now), nil
	}
	return collectLocalPOSIXSnapshot(ctx, prev, now)
}

func collectLocalPOSIXSnapshot(ctx context.Context, prev *HostTopologySnapshot, now time.Time) (HostTopologySnapshot, error) {
	shBin := sysfallback.ResolveHostShCommand()
	cmd := exec.CommandContext(ctx, shBin, "-c", BuildProbeCommand())
	sysfallback.HideSubprocessWindow(cmd)
	outBytes, err := cmd.Output()
	raw := string(outBytes)

	snap := ParseProbeOutput(raw, "127.0.0.1", prev, now)
	if strings.TrimSpace(snap.Hostname) == "" {
		if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
			snap.Hostname = hn
		} else {
			snap.Hostname = "localhost"
		}
	}
	if strings.TrimSpace(snap.Username) == "" {
		if u, uErr := user.Current(); uErr == nil && u != nil && u.Username != "" {
			snap.Username = u.Username
		}
	}
	if snap.OSFamily == "" || snap.OSFamily == "unknown" {
		snap.OSFamily = runtime.GOOS
	}
	if len(snap.NICs) == 0 {
		snap.NICs = collectLocalNICsFromStdlib()
	}
	if err != nil && strings.TrimSpace(raw) == "" && len(snap.NICs) == 0 {
		return snap, err
	}
	return snap, nil
}

func collectLocalNICsFromStdlib() []NICInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]NICInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		state := "DOWN"
		if iface.Flags&net.FlagUp != 0 {
			state = "UP"
		}
		nic := NICInfo{
			Name:  iface.Name,
			State: state,
			MAC:   iface.HardwareAddr.String(),
			MTU:   iface.MTU,
		}
		if addrs, aErr := iface.Addrs(); aErr == nil {
			for _, a := range addrs {
				s := strings.TrimSpace(a.String())
				if s == "" {
					continue
				}
				ipPart := s
				if idx := strings.IndexByte(s, '/'); idx > 0 {
					ipPart = s[:idx]
				}
				addr, pErr := netip.ParseAddr(ipPart)
				if pErr != nil {
					continue
				}
				if addr.Is4() {
					nic.IPv4s = append(nic.IPv4s, s)
				} else if addr.Is6() {
					nic.IPv6s = append(nic.IPv6s, s)
				}
			}
		}
		if iface.Flags&net.FlagLoopback != 0 {
			nic.Type = NICTypeLoopback
		} else {
			nic.Type = classifyNIC(nic)
		}
		out = append(out, nic)
	}
	return out
}

func collectLocalWindowsSnapshot(ctx context.Context, prev *HostTopologySnapshot, now time.Time) HostTopologySnapshot {
	hn, _ := os.Hostname()
	if hn == "" {
		hn = "localhost"
	}
	uname := ""
	if u, err := user.Current(); err == nil && u != nil {
		uname = u.Username
		if idx := strings.LastIndexByte(uname, '\\'); idx >= 0 && idx+1 < len(uname) {
			uname = uname[idx+1:]
		}
	}

	nics := collectLocalNICsFromStdlib()

	runCmd := func(name string, args ...string) string {
		c := exec.CommandContext(ctx, name, args...)
		sysfallback.HideSubprocessWindow(c)
		b, _ := c.Output()
		return string(b)
	}

	pidMap := ParseWindowsTasklistCSV(runCmd("tasklist", "/FO", "CSV", "/NH"))
	routes := ParseWindowsRoutePrint(runCmd("route", "print", "-4"), nics)
	neighbors := ParseWindowsARPOutput(runCmd("arp", "-a"), nics)
	conns, listeners := ParseWindowsNetstatOutput(runCmd("netstat", "-ano"), pidMap, nics)

	for i := range conns {
		resolveConnectionRoute(&conns[i], nics, routes, neighbors)
	}

	capInfo := CaptureCapability{
		Mode:     CaptureModeDirectRoot,
		Username: uname,
		DistroID: "windows",
	}
	for _, bin := range []string{"dumpcap.exe", "tshark.exe", "tcpdump.exe"} {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			capInfo.TcpdumpPath = p
			break
		}
	}

	return HostTopologySnapshot{
		Hostname:    hn,
		Username:    uname,
		HostAddr:    "127.0.0.1",
		OSFamily:    "windows",
		CollectedAt: now,
		NICs:        nics,
		Routes:      routes,
		Neighbors:   neighbors,
		Connections: conns,
		Listeners:   listeners,
		Capture:     capInfo,
	}
}

// ParseWindowsTasklistCSV parses `tasklist /FO CSV /NH` output into a PID -> process name map.
func ParseWindowsTasklistCSV(raw string) map[int]string {
	out := make(map[int]string)
	r := csv.NewReader(strings.NewReader(raw))
	r.FieldsPerRecord = -1
	for {
		rec, err := r.Read()
		if err != nil {
			break
		}
		if len(rec) < 2 {
			continue
		}
		pid, pErr := strconv.Atoi(strings.TrimSpace(rec[1]))
		if pErr != nil || pid <= 0 {
			continue
		}
		name := strings.TrimSpace(rec[0])
		name = strings.TrimSuffix(name, ".exe")
		name = strings.TrimSuffix(name, ".EXE")
		if name != "" {
			out[pid] = name
		}
	}
	return out
}

// ParseWindowsRoutePrint parses IPv4 active routes from `route print -4` and maps interface IPs to NIC names.
func ParseWindowsRoutePrint(raw string, nics []NICInfo) []RouteEntry {
	ipToNIC := map[string]string{}
	for _, nic := range nics {
		for _, cidr := range nic.IPv4s {
			ip := cidr
			if idx := strings.IndexByte(cidr, '/'); idx > 0 {
				ip = cidr[:idx]
			}
			ipToNIC[ip] = nic.Name
		}
	}
	var routes []RouteEntry
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		dstIP, err1 := netip.ParseAddr(fields[0])
		maskIP, err2 := netip.ParseAddr(fields[1])
		if err1 != nil || err2 != nil || !dstIP.Is4() || !maskIP.Is4() {
			continue
		}
		gw := fields[2]
		ifaceIP := fields[3]
		metric, _ := strconv.Atoi(fields[4])
		if strings.EqualFold(gw, "On-link") {
			gw = ""
		}
		dev := ipToNIC[ifaceIP]
		if dev == "" {
			dev = firstNonLoopbackNIC(nics)
		}
		mask4 := maskIP.As4()
		ones, _ := net.IPv4Mask(mask4[0], mask4[1], mask4[2], mask4[3]).Size()
		dst := dstIP.String() + "/" + strconv.Itoa(ones)
		if fields[0] == "0.0.0.0" && ones == 0 {
			dst = "default"
		}
		routes = append(routes, RouteEntry{
			Dst:     dst,
			Gateway: gw,
			Dev:     dev,
			Metric:  metric,
			PrefSrc: ifaceIP,
			RawLine: strings.TrimSpace(line),
		})
	}
	return routes
}

// ParseWindowsARPOutput parses `arp -a` neighbor entries on Windows.
func ParseWindowsARPOutput(raw string, nics []NICInfo) []NeighborEntry {
	ipToNIC := map[string]string{}
	for _, nic := range nics {
		for _, cidr := range nic.IPv4s {
			ip := cidr
			if idx := strings.IndexByte(cidr, '/'); idx > 0 {
				ip = cidr[:idx]
			}
			ipToNIC[ip] = nic.Name
		}
	}
	var out []NeighborEntry
	curDev := ""
	for _, line := range strings.Split(raw, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" {
			continue
		}
		if strings.Contains(tr, "---") {
			for _, f := range strings.Fields(tr) {
				if addr, err := netip.ParseAddr(f); err == nil && addr.Is4() {
					curDev = ipToNIC[addr.String()]
					break
				}
			}
			continue
		}
		fields := strings.Fields(tr)
		if len(fields) < 3 {
			continue
		}
		if addr, err := netip.ParseAddr(fields[0]); err != nil || !addr.Is4() {
			continue
		}
		mac := strings.ReplaceAll(strings.ToLower(fields[1]), "-", ":")
		out = append(out, NeighborEntry{
			Dst:    fields[0],
			Dev:    curDev,
			LLAddr: mac,
			State:  strings.ToUpper(fields[2]),
		})
	}
	return out
}

// ParseWindowsNetstatOutput parses `netstat -ano` into SocketConn and SocketListener slices.
func ParseWindowsNetstatOutput(raw string, pidMap map[int]string, nics []NICInfo) ([]SocketConn, []SocketListener) {
	var rows []rawSocketRow
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		lip, lport := splitHostPortFlexible(fields[1])
		rip, rport := splitHostPortFlexible(fields[2])
		state := ""
		pidIdx := 3
		if proto == "tcp" && len(fields) >= 5 {
			state = normalizeSocketState(fields[3])
			pidIdx = 4
		} else if proto == "udp" {
			if rport == 0 || rip == "" || rip == "*" || rip == "0.0.0.0" || rip == "::" {
				state = "LISTEN"
			} else {
				state = "ESTAB"
			}
		}
		pid := 0
		if pidIdx < len(fields) {
			pid, _ = strconv.Atoi(fields[pidIdx])
		}
		rows = append(rows, rawSocketRow{
			Proto:      proto,
			State:      state,
			LocalIP:    normalizeWildcardIP(lip),
			LocalPort:  lport,
			RemoteIP:   normalizeWildcardIP(rip),
			RemotePort: rport,
			PID:        pid,
			Process:    pidMap[pid],
			IsListen:   state == "LISTEN",
		})
	}

	localListenPorts := map[string]bool{}
	var listeners []SocketListener
	seenListen := map[string]bool{}
	for _, r := range rows {
		if r.State != "LISTEN" || r.LocalPort <= 0 {
			continue
		}
		localListenPorts[r.Proto+":"+strconv.Itoa(r.LocalPort)] = true
		nic, exp := resolveListenerNICAndExposure(r.LocalIP, nics)
		key := r.Proto + "|" + nic + "|" + strconv.Itoa(r.LocalPort) + "|" + r.LocalIP
		if seenListen[key] {
			continue
		}
		seenListen[key] = true
		listeners = append(listeners, SocketListener{
			Proto:    r.Proto,
			BindIP:   r.LocalIP,
			Port:     r.LocalPort,
			NIC:      nic,
			Exposure: exp,
			PID:      r.PID,
			Process:  r.Process,
			L7Proto:  InferL7Protocol(r.Proto, r.LocalPort, r.Process),
		})
	}

	var conns []SocketConn
	for _, r := range rows {
		if r.State == "LISTEN" || r.RemoteIP == "" || r.RemoteIP == "0.0.0.0" || r.RemoteIP == "::" || r.RemotePort <= 0 {
			continue
		}
		dir := DirOutbound
		if localListenPorts[r.Proto+":"+strconv.Itoa(r.LocalPort)] {
			dir = DirInbound
		}
		svcPort := r.RemotePort
		if dir == DirInbound {
			svcPort = r.LocalPort
		}
		conns = append(conns, SocketConn{
			Proto:      r.Proto,
			Direction:  dir,
			LocalIP:    r.LocalIP,
			LocalPort:  r.LocalPort,
			RemoteIP:   r.RemoteIP,
			RemotePort: r.RemotePort,
			State:      r.State,
			PID:        r.PID,
			Process:    r.Process,
			L7Proto:    InferL7Protocol(r.Proto, svcPort, r.Process),
		})
	}
	return conns, listeners
}
