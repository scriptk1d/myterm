/**
 * @file linux_proc.go
 * @brief Zero-dependency Linux `/proc` process & listening socket collector and hex `/proc/net/{tcp,tcp6,udp,udp6}`
 *        + `/proc/<pid>/{fd,exe,stat,status,cmdline}` parser. Operates even on minimal/embedded/container Linux
 *        hosts where `ps`, `ss`, `netstat`, and `lsof` are completely absent, and enriches PID/Process/Exe/FD bindings.
 * @ingroup procman
 */
package procman

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcInodeOwner records the process, executable path, and file descriptor owning a kernel socket inode (`socket:[inode]`).
type ProcInodeOwner struct {
	PID     int
	Comm    string
	ExePath string
	FDName  string // e.g. "fd/4"
}

// ParseProcNetHexEndpoint decodes a Linux `/proc/net/{tcp,tcp6,udp,udp6}` hex `LOCAL_ADDRESS` token
// (e.g. `"0100007F:0016"` -> `"127.0.0.1"`, `22` or `"00000000000000000000000001000000:0035"` -> `"::1"`, `53`).
func ParseProcNetHexEndpoint(hexAddrPort string) (string, int, bool) {
	colon := strings.IndexByte(hexAddrPort, ':')
	if colon <= 0 {
		return "", 0, false
	}
	addrHex := strings.TrimSpace(hexAddrPort[:colon])
	portHex := strings.TrimSpace(hexAddrPort[colon+1:])
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || portVal == 0 {
		return "", 0, false
	}

	switch len(addrHex) {
	case 8:
		raw, err := hex.DecodeString(addrHex)
		if err != nil || len(raw) != 4 {
			return "", 0, false
		}
		// Linux /proc/net/tcp stores IPv4 as host-endian 32-bit word (little-endian on x86/ARM64).
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(portVal), true

	case 32:
		raw, err := hex.DecodeString(addrHex)
		if err != nil || len(raw) != 16 {
			return "", 0, false
		}
		// Linux /proc/net/tcp6 stores IPv6 as four 32-bit host-endian words.
		var ipBytes [16]byte
		for w := 0; w < 4; w++ {
			off := w * 4
			ipBytes[off+0] = raw[off+3]
			ipBytes[off+1] = raw[off+2]
			ipBytes[off+2] = raw[off+1]
			ipBytes[off+3] = raw[off+0]
		}
		// Distinguish IPv4-mapped IPv6 (`::ffff:a.b.c.d`) cleanly vs native IPv6
		ip := net.IP(ipBytes[:])
		if ip.Equal(net.IPv6zero) {
			return "::", int(portVal), true
		}
		if ip.Equal(net.IPv6loopback) {
			return "::1", int(portVal), true
		}
		// Check 10 zero bytes + 0xff 0xff prefix for IPv4-mapped IPv6
		isV4Mapped := binary.BigEndian.Uint64(ipBytes[0:8]) == 0 &&
			ipBytes[8] == 0 && ipBytes[9] == 0 && ipBytes[10] == 0xff && ipBytes[11] == 0xff
		if isV4Mapped {
			return fmt.Sprintf("::ffff:%d.%d.%d.%d", ipBytes[12], ipBytes[13], ipBytes[14], ipBytes[15]), int(portVal), true
		}
		return ip.String(), int(portVal), true
	default:
		return "", 0, false
	}
}

// ParseProcNetSocketLine parses one data row of `/proc/net/{tcp,tcp6,udp,udp6}`.
// For TCP (`tcp`, `tcp6`), only state `"0A"` (`TCP_LISTEN`) is kept.
// For UDP (`udp`, `udp6`), unconnected bound sockets (`rem_address` port `0000`, typically state `"07"` `TCP_CLOSE`) are kept.
func ParseProcNetSocketLine(proto, line string) (ListeningPort, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return ListeningPort{}, false
	}
	if !strings.HasSuffix(fields[0], ":") {
		return ListeningPort{}, false
	}
	localHost, localPort, ok := ParseProcNetHexEndpoint(fields[1])
	if !ok {
		return ListeningPort{}, false
	}
	stateHex := strings.ToUpper(fields[3])
	normProto := strings.ToLower(strings.TrimSpace(proto))
	if strings.HasPrefix(normProto, "tcp") {
		if stateHex != "0A" {
			return ListeningPort{}, false
		}
	} else if strings.HasPrefix(normProto, "udp") {
		// Listening/bound UDP sockets have remote port 0000
		if remColon := strings.IndexByte(fields[2], ':'); remColon > 0 {
			remPortHex := fields[2][remColon+1:]
			if remPortHex != "0000" {
				return ListeningPort{}, false
			}
		}
	} else {
		return ListeningPort{}, false
	}

	inode, _ := strconv.ParseUint(fields[9], 10, 64)
	return ListeningPort{
		Proto:    normProto,
		BindAddr: localHost,
		Port:     localPort,
		Inode:    inode,
	}, true
}

// parseProcOwnerLine parses a tab-separated `INODE\tPID\tFD\tCOMM\tEXE` row emitted by `POSIXInspectScript`'s `/proc` walker.
func parseProcOwnerLine(line string) (uint64, ProcInodeOwner, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 4 {
		return 0, ProcInodeOwner{}, false
	}
	inode, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
	pid, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || inode == 0 || pid <= 0 {
		return 0, ProcInodeOwner{}, false
	}
	exe := ""
	if len(parts) >= 5 {
		exe = strings.TrimSpace(parts[4])
	}
	return inode, ProcInodeOwner{
		PID:     pid,
		FDName:  strings.TrimSpace(parts[2]),
		Comm:    strings.TrimSpace(parts[3]),
		ExePath: exe,
	}, true
}

// parseProcPSFallbackLine parses a tab-separated `PID\tUSER\tSTATE\tRSS_KB\tCPU_PCT\tMEM_PCT\tARGS` row
// emitted when `ps` is unavailable on minimal/embedded Linux targets.
func parseProcPSFallbackLine(line string) (ProcessEntry, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 7 {
		return ProcessEntry{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || pid <= 0 {
		return ProcessEntry{}, false
	}
	rssKB, _ := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64)
	cpuPct, _ := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64)
	memPct, _ := strconv.ParseFloat(strings.TrimSpace(parts[5]), 64)
	cmd := strings.TrimSpace(parts[6])
	if cmd == "" {
		cmd = "[" + strconv.Itoa(pid) + "]"
	}
	user := strings.TrimSpace(parts[1])
	if user == "" {
		user = "0"
	}
	state := strings.TrimSpace(parts[2])
	if state == "" {
		state = "S"
	}
	return ProcessEntry{
		PID:     pid,
		User:    user,
		CPUPct:  cpuPct,
		MemPct:  memPct,
		RSSKB:   rssKB,
		State:   state,
		Command: cmd,
	}, true
}

// CollectLocalLinuxProcSnapshot inspects `/proc` directly using pure Go syscalls (`os.ReadDir`, `os.ReadFile`, `os.Readlink`)
// without spawning `ps`, `ss`, `netstat`, `lsof`, or `/bin/sh`.
func CollectLocalLinuxProcSnapshot() (Snapshot, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return Snapshot{}, err
	}

	uidMap := parsePasswdUIDMap("/etc/passwd")
	memTotalKB := readProcMemTotalKB()
	uptimeSec := readProcUptimeSeconds()
	const clkTck = 100.0
	pageSizeKB := int64(os.Getpagesize() / 1024)
	if pageSizeKB <= 0 {
		pageSizeKB = 4
	}

	inodeOwners := make(map[uint64]ProcInodeOwner, 128)
	pidExeMap := make(map[int]string, 128)
	var procs []ProcessEntry

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, pErr := strconv.Atoi(ent.Name())
		if pErr != nil || pid <= 0 {
			continue
		}
		pDir := filepath.Join("/proc", ent.Name())

		statBytes, sErr := os.ReadFile(filepath.Join(pDir, "stat"))
		if sErr != nil {
			continue
		}
		comm, state, utime, stime, starttime, rssPages, ok := parseLinuxProcStat(string(statBytes))
		if !ok {
			continue
		}

		uidStr := readProcStatusUID(filepath.Join(pDir, "status"))
		user := uidMap[uidStr]
		if user == "" {
			user = uidStr
		}
		rssKB := rssPages * pageSizeKB
		var memPct float64
		if memTotalKB > 0 && rssKB > 0 {
			memPct = float64(rssKB) * 100.0 / float64(memTotalKB)
		}
		var cpuPct float64
		if uptimeSec > 0 {
			procElapsed := uptimeSec - (float64(starttime) / clkTck)
			if procElapsed > 0.05 {
				cpuSec := float64(utime+stime) / clkTck
				cpuPct = (cpuSec / procElapsed) * 100.0
			}
		}

		exePath, _ := os.Readlink(filepath.Join(pDir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		if exePath != "" {
			pidExeMap[pid] = exePath
		}

		cmdLine := readProcCmdline(filepath.Join(pDir, "cmdline"))
		if cmdLine == "" {
			if exePath != "" {
				cmdLine = exePath
			} else {
				cmdLine = "[" + comm + "]"
			}
		}

		procs = append(procs, ProcessEntry{
			PID:     pid,
			User:    user,
			CPUPct:  cpuPct,
			MemPct:  memPct,
			RSSKB:   rssKB,
			State:   state,
			ExePath: exePath,
			Command: cmdLine,
		})

		// Scan /proc/<pid>/fd/* for socket:[inode] links
		if fds, fErr := os.ReadDir(filepath.Join(pDir, "fd")); fErr == nil {
			for _, fdEnt := range fds {
				target, lErr := os.Readlink(filepath.Join(pDir, "fd", fdEnt.Name()))
				if lErr != nil {
					continue
				}
				if inode, isSock := extractSocketInode(target); isSock && inode > 0 {
					if _, exists := inodeOwners[inode]; !exists {
						inodeOwners[inode] = ProcInodeOwner{
							PID:     pid,
							Comm:    comm,
							ExePath: exePath,
							FDName:  "fd/" + fdEnt.Name(),
						}
					}
				}
			}
		}
	}

	var ports []ListeningPort
	for _, spec := range []struct {
		proto string
		path  string
	}{
		{"tcp", "/proc/net/tcp"},
		{"tcp6", "/proc/net/tcp6"},
		{"udp", "/proc/net/udp"},
		{"udp6", "/proc/net/udp6"},
	} {
		data, rErr := os.ReadFile(spec.path)
		if rErr != nil {
			continue
		}
		for _, ln := range strings.Split(string(data), "\n") {
			lp, ok := ParseProcNetSocketLine(spec.proto, ln)
			if !ok {
				continue
			}
			if lp.Inode > 0 {
				if own, found := inodeOwners[lp.Inode]; found {
					lp.PID = own.PID
					lp.Process = own.Comm
					lp.ExePath = own.ExePath
					lp.FDInfo = fmt.Sprintf("%s -> socket:[%d]", own.FDName, lp.Inode)
				} else {
					lp.FDInfo = fmt.Sprintf("socket:[%d]", lp.Inode)
				}
			}
			if lp.ExePath == "" && lp.PID > 0 {
				lp.ExePath = pidExeMap[lp.PID]
			}
			ports = append(ports, lp)
		}
	}

	ports = deduplicatePorts(ports)
	SortProcesses(procs, "cpu", true)
	SortListeningPorts(ports)
	return Snapshot{
		Processes: procs,
		Ports:     ports,
	}, nil
}

func extractSocketInode(linkTarget string) (uint64, bool) {
	// Matches `socket:[12345]` or `[0000]:12345`
	if strings.HasPrefix(linkTarget, "socket:[") && strings.HasSuffix(linkTarget, "]") {
		numStr := linkTarget[len("socket:[") : len(linkTarget)-1]
		v, err := strconv.ParseUint(numStr, 10, 64)
		return v, err == nil
	}
	return 0, false
}

func parseLinuxProcStat(raw string) (comm, state string, utime, stime, starttime uint64, rssPages int64, ok bool) {
	openP := strings.IndexByte(raw, '(')
	closeP := strings.LastIndexByte(raw, ')')
	if openP < 0 || closeP <= openP || closeP+2 >= len(raw) {
		return "", "", 0, 0, 0, 0, false
	}
	comm = raw[openP+1 : closeP]
	fields := strings.Fields(raw[closeP+2:])
	if len(fields) < 22 {
		return "", "", 0, 0, 0, 0, false
	}
	state = fields[0]
	utime, _ = strconv.ParseUint(fields[11], 10, 64)
	stime, _ = strconv.ParseUint(fields[12], 10, 64)
	starttime, _ = strconv.ParseUint(fields[19], 10, 64)
	rssPages, _ = strconv.ParseInt(fields[21], 10, 64)
	return comm, state, utime, stime, starttime, rssPages, true
}

func readProcCmdline(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	s := strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " ")
	return strings.TrimSpace(s)
}

func readProcStatusUID(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "0"
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "Uid:") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				return f[1]
			}
		}
	}
	return "0"
}

func parsePasswdUIDMap(path string) map[string]string {
	out := map[string]string{"0": "root"}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		parts := strings.Split(ln, ":")
		if len(parts) >= 3 && parts[0] != "" && parts[2] != "" {
			out[parts[2]] = parts[0]
		}
	}
	return out
}

func readProcMemTotalKB() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "MemTotal:") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				v, _ := strconv.ParseUint(f[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func readProcUptimeSeconds() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) >= 1 {
		v, _ := strconv.ParseFloat(f[0], 64)
		return v
	}
	return 0
}
