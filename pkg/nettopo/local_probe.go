// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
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
	"path/filepath"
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
	} else if runtime.GOOS != "linux" {
		// Backfill exact Go stdlib CIDR prefix lengths, MTU, and MACs on macOS/BSD while preserving RX/TX counters.
		stdNICs := collectLocalNICsFromStdlib()
		stdByName := make(map[string]NICInfo, len(stdNICs))
		for _, sn := range stdNICs {
			stdByName[sn.Name] = sn
		}
		for i := range snap.NICs {
			if sn, ok := stdByName[snap.NICs[i].Name]; ok {
				if len(sn.IPv4s) > 0 {
					snap.NICs[i].IPv4s = sn.IPv4s
				}
				if len(sn.IPv6s) > 0 {
					snap.NICs[i].IPv6s = sn.IPv6s
				}
				if snap.NICs[i].MAC == "" && sn.MAC != "" {
					snap.NICs[i].MAC = sn.MAC
				}
				if snap.NICs[i].MTU == 0 && sn.MTU > 0 {
					snap.NICs[i].MTU = sn.MTU
				}
				snap.NICs[i].Type = classifyNIC(snap.NICs[i])
			}
		}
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
		Mode:     CaptureModeUnsupportedNoTool,
		Username: uname,
		DistroID: "windows",
	}
	if binPath := resolveLocalWindowsTopoCaptureBinary(); binPath != "" {
		capInfo.TcpdumpPath = binPath
		capInfo.Mode = CaptureModeDirectRoot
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

func resolveLocalWindowsTopoCaptureBinary() string {
	for _, bin := range []string{"dumpcap.exe", "dumpcap"} {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			return p
		}
	}
	var roots []string
	for _, envKey := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			roots = append(roots, v)
		}
	}
	roots = append(roots, `C:\Program Files`, `C:\Program Files (x86)`)
	for _, r := range roots {
		cand := filepath.Join(r, "Wireshark", "dumpcap.exe")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	for _, bin := range []string{"tshark.exe", "tshark"} {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			return p
		}
	}
	for _, r := range roots {
		cand := filepath.Join(r, "Wireshark", "tshark.exe")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	for _, bin := range []string{"tcpdump.exe", "tcpdump", "WinDump.exe"} {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			return p
		}
	}
	for _, bin := range []string{"pktmon.exe", "pktmon"} {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			return p
		}
	}
	for _, cand := range []string{`C:\Windows\System32\pktmon.exe`, filepath.Join(os.Getenv("SystemRoot"), "System32", "pktmon.exe")} {
		if cand != "" {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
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
		if gwAddr, gwErr := netip.ParseAddr(gw); gwErr != nil || !gwAddr.Is4() {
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
	seenListenIdx := map[string]int{}
	for _, r := range rows {
		if r.State != "LISTEN" || r.LocalPort <= 0 {
			continue
		}
		localListenPorts[r.Proto+":"+strconv.Itoa(r.LocalPort)] = true
		nic, exp := resolveListenerNICAndExposure(r.LocalIP, nics)
		isWildcard := r.LocalIP == "0.0.0.0" || r.LocalIP == "::"
		var key string
		if isWildcard {
			key = r.Proto + "|" + nic + "|" + strconv.Itoa(r.LocalPort) + "|*"
		} else {
			key = r.Proto + "|" + nic + "|" + strconv.Itoa(r.LocalPort) + "|" + r.LocalIP
		}
		if idx, exists := seenListenIdx[key]; exists {
			if isWildcard && listeners[idx].BindIP != r.LocalIP && !strings.Contains(listeners[idx].BindIP, "/") {
				listeners[idx].BindIP = "0.0.0.0 / ::"
			}
			if listeners[idx].Process == "" && r.Process != "" {
				listeners[idx].Process = r.Process
				listeners[idx].PID = r.PID
			}
			continue
		}
		seenListenIdx[key] = len(listeners)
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
		if r.State == "LISTEN" || r.State == "TIME-WAIT" || r.State == "TIME_WAIT" || r.State == "CLOSE" || r.RemoteIP == "" || r.RemoteIP == "0.0.0.0" || r.RemoteIP == "::" || r.RemotePort <= 0 {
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

const (
	winMarkerMeta     = "===MYTERM_WIN_META==="
	winMarkerIPConfig = "===MYTERM_WIN_IPCONFIG==="
	winMarkerRoute    = "===MYTERM_WIN_ROUTE==="
	winMarkerARP      = "===MYTERM_WIN_ARP==="
	winMarkerNetstat  = "===MYTERM_WIN_NETSTAT==="
	winMarkerTasklist = "===MYTERM_WIN_TASKLIST==="
	winMarkerCap      = "===MYTERM_WIN_CAP==="
	winMarkerEnd      = "===MYTERM_WIN_END==="
)

// BuildWindowsProbeCommand returns a single read-only cmd.exe command for remote Windows SSH hosts
// that collects NICs, IPv4 routes, ARP neighbors, active sockets, PID-to-process map, and capture tools.
func BuildWindowsProbeCommand() string {
	inner := strings.Join([]string{
		"echo " + winMarkerMeta,
		"hostname",
		"whoami",
		"echo " + winMarkerIPConfig,
		"ipconfig /all",
		"echo " + winMarkerRoute,
		"route print -4",
		"echo " + winMarkerARP,
		"arp -a",
		"echo " + winMarkerNetstat,
		"netstat -ano",
		"echo " + winMarkerTasklist,
		"tasklist /FO CSV /NH",
		"echo " + winMarkerCap,
		`if exist "%ProgramFiles%\Wireshark\dumpcap.exe" echo %ProgramFiles%\Wireshark\dumpcap.exe`,
		`if exist "%ProgramFiles(x86)%\Wireshark\dumpcap.exe" echo %ProgramFiles(x86)%\Wireshark\dumpcap.exe`,
		"where dumpcap.exe 2>nul",
		`if exist "%ProgramFiles%\Wireshark\tshark.exe" echo %ProgramFiles%\Wireshark\tshark.exe`,
		"where tshark.exe 2>nul",
		"where pktmon.exe 2>nul",
		"echo " + winMarkerEnd,
	}, " & ")
	return `cmd.exe /d /s /c "` + inner + `"`
}

// ParseWindowsIPConfigAll parses `ipconfig /all` output (English & Chinese Windows) into NICInfo slices.
func ParseWindowsIPConfigAll(raw string) []NICInfo {
	var nics []NICInfo
	var cur *NICInfo
	var pendingIPv4 string

	flushCur := func() {
		if cur == nil {
			return
		}
		if pendingIPv4 != "" {
			cur.IPv4s = append(cur.IPv4s, pendingIPv4+"/24")
			pendingIPv4 = ""
		}
		if cur.State == "" {
			if len(cur.IPv4s) > 0 || len(cur.IPv6s) > 0 {
				cur.State = "UP"
			} else {
				cur.State = "DOWN"
			}
		}
		cur.Type = classifyNIC(*cur)
		nics = append(nics, *cur)
		cur = nil
	}

	trimAdapterPrefix := func(name string) string {
		for _, pfx := range []string{
			"Ethernet adapter ",
			"Wireless LAN adapter ",
			"Unknown adapter ",
			"Tunnel adapter ",
			"PPP adapter ",
			"以太网适配器 ",
			"无线局域网适配器 ",
			"未知适配器 ",
			"隧道适配器 ",
		} {
			if strings.HasPrefix(name, pfx) {
				return strings.TrimSpace(strings.TrimPrefix(name, pfx))
			}
		}
		return strings.TrimSpace(name)
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Unindented line ending with ':' starts a new adapter section
		if line[0] != ' ' && line[0] != '\t' && strings.HasSuffix(strings.TrimSpace(line), ":") {
			hdr := strings.TrimSuffix(strings.TrimSpace(line), ":")
			low := strings.ToLower(hdr)
			if strings.Contains(low, "windows ip") {
				continue
			}
			flushCur()
			cur = &NICInfo{Name: trimAdapterPrefix(hdr), State: "UP"}
			continue
		}
		if cur == nil {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(line[:colonIdx], ".", "")))
		val := strings.TrimSpace(line[colonIdx+1:])
		if val == "" {
			continue
		}
		// Strip trailing "(Preferred)" / localized / "(Duplicate)" annotations
		if paren := strings.IndexByte(val, '('); paren > 0 {
			val = strings.TrimSpace(val[:paren])
		}

		switch {
		case strings.Contains(key, "media state") || strings.Contains(key, "媒体状态"):
			if strings.Contains(strings.ToLower(val), "disconnected") || strings.Contains(val, "断开") {
				cur.State = "DOWN"
			}
		case strings.Contains(key, "physical address") || strings.Contains(key, "物理地址"):
			mac := strings.ReplaceAll(strings.ToLower(val), "-", ":")
			if strings.Count(mac, ":") == 5 {
				cur.MAC = mac
			}
		case strings.Contains(key, "ipv4") || (strings.Contains(key, "ip address") && !strings.Contains(key, "ipv6")):
			if addr, err := netip.ParseAddr(val); err == nil && addr.Is4() {
				if pendingIPv4 != "" {
					cur.IPv4s = append(cur.IPv4s, pendingIPv4+"/24")
				}
				pendingIPv4 = addr.String()
			}
		case strings.Contains(key, "subnet mask") || strings.Contains(key, "子网掩码"):
			if pendingIPv4 != "" {
				if maskAddr, err := netip.ParseAddr(val); err == nil && maskAddr.Is4() {
					m4 := maskAddr.As4()
					ones, _ := net.IPv4Mask(m4[0], m4[1], m4[2], m4[3]).Size()
					cur.IPv4s = append(cur.IPv4s, pendingIPv4+"/"+strconv.Itoa(ones))
				} else {
					cur.IPv4s = append(cur.IPv4s, pendingIPv4+"/24")
				}
				pendingIPv4 = ""
			}
		case strings.Contains(key, "ipv6"):
			if pct := strings.IndexByte(val, '%'); pct > 0 {
				val = val[:pct]
			}
			if addr, err := netip.ParseAddr(val); err == nil && addr.Is6() {
				cur.IPv6s = append(cur.IPv6s, addr.String()+"/64")
			}
		}
	}
	flushCur()
	return nics
}

// ParseWindowsProbeOutput parses the combined stdout of BuildWindowsProbeCommand into a HostTopologySnapshot.
func ParseWindowsProbeOutput(raw string, hostAddr string, prev *HostTopologySnapshot, now time.Time) HostTopologySnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	sections := map[string]string{}
	curKey := ""
	var buf strings.Builder
	flushSec := func() {
		if curKey != "" {
			sections[curKey] = buf.String()
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		tr := strings.TrimSpace(line)
		switch tr {
		case winMarkerMeta, winMarkerIPConfig, winMarkerRoute, winMarkerARP, winMarkerNetstat, winMarkerTasklist, winMarkerCap, winMarkerEnd:
			flushSec()
			curKey = tr
			continue
		}
		if curKey != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flushSec()

	hostname := hostAddr
	username := ""
	metaLines := []string{}
	for _, l := range strings.Split(sections[winMarkerMeta], "\n") {
		if tr := strings.TrimSpace(l); tr != "" {
			metaLines = append(metaLines, tr)
		}
	}
	if len(metaLines) >= 1 {
		hostname = metaLines[0]
	}
	if len(metaLines) >= 2 {
		username = metaLines[1]
		if idx := strings.LastIndexByte(username, '\\'); idx >= 0 && idx+1 < len(username) {
			username = username[idx+1:]
		}
	}

	nics := ParseWindowsIPConfigAll(sections[winMarkerIPConfig])
	pidMap := ParseWindowsTasklistCSV(sections[winMarkerTasklist])
	routes := ParseWindowsRoutePrint(sections[winMarkerRoute], nics)
	neighbors := ParseWindowsARPOutput(sections[winMarkerARP], nics)
	conns, listeners := ParseWindowsNetstatOutput(sections[winMarkerNetstat], pidMap, nics)
	for i := range conns {
		resolveConnectionRoute(&conns[i], nics, routes, neighbors)
	}

	capInfo := CaptureCapability{
		Mode:     CaptureModeUnsupportedNoTool,
		Username: username,
		DistroID: "windows",
	}
	for _, l := range strings.Split(sections[winMarkerCap], "\n") {
		tr := strings.TrimSpace(l)
		low := strings.ToLower(tr)
		if strings.HasSuffix(low, "dumpcap.exe") || strings.HasSuffix(low, "tshark.exe") || strings.HasSuffix(low, "pktmon.exe") {
			capInfo.Mode = CaptureModeDirectRoot
			capInfo.TcpdumpPath = tr
			switch {
			case strings.HasSuffix(low, "dumpcap.exe"):
				capInfo.TcpdumpVersion = "dumpcap"
			case strings.HasSuffix(low, "tshark.exe"):
				capInfo.TcpdumpVersion = "tshark"
			default:
				capInfo.TcpdumpVersion = "pktmon"
			}
			break
		}
	}

	return HostTopologySnapshot{
		Hostname:    hostname,
		Username:    username,
		HostAddr:    hostAddr,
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
