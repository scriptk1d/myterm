/**
 * @file probe.go
 * @brief Pure-Go POSIX & Linux `/proc` process table and listening TCP/UDP socket inspector with
 *        zero-`ps`/zero-`ss`/zero-`netstat` `/proc` fallback, executable/FD binding resolution,
 *        `sudo` privilege escalation wrapper, and allowlisted signal command generation.
 * @ingroup procman
 */
package procman

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"myterm/pkg/sysfallback"
)

// ProcessEntry represents one parsed OS process row.
type ProcessEntry struct {
	PID     int
	User    string
	CPUPct  float64
	MemPct  float64
	RSSKB   int64
	State   string
	ExePath string
	Command string
}

// ListeningPort represents one parsed TCP or UDP listening socket on a host, including owning PID, process, binary path, and FD/socket inode binding.
type ListeningPort struct {
	Proto    string // "tcp", "tcp6", "udp", "udp6"
	BindAddr string // e.g. "0.0.0.0", "127.0.0.1", "::", "*"
	Port     int
	PID      int
	Process  string
	ExePath  string // e.g. "/usr/sbin/sshd" or "C:/Windows/System32/svchost.exe"
	FDInfo   string // e.g. "fd/3 -> socket:[18492]"
	Inode    uint64
}

// BindingSummary returns a human-readable summary of the executable file and socket FD bound to a listening port.
func (lp ListeningPort) BindingSummary() string {
	var parts []string
	if lp.ExePath != "" {
		parts = append(parts, lp.ExePath)
	}
	if lp.FDInfo != "" {
		parts = append(parts, lp.FDInfo)
	}
	return strings.Join(parts, " · ")
}

// Snapshot holds a complete point-in-time listing of all processes and listening network ports.
type Snapshot struct {
	Processes []ProcessEntry
	Ports     []ListeningPort
}

// AllowedSignal enumerates safe POSIX process signals permitted by BuildSignalCommand.
type AllowedSignal string

const (
	SigTERM AllowedSignal = "TERM"
	SigHUP  AllowedSignal = "HUP"
	SigINT  AllowedSignal = "INT"
	SigKILL AllowedSignal = "KILL"
	SigUSR1 AllowedSignal = "USR1"
)

// POSIXInspectScript is a read-only, untruncated POSIX shell script compatible with Linux (glibc/musl/BusyBox/distroless),
// macOS, and BSD. Even when `ps`, `ss`, `netstat`, and `lsof` are completely absent on Linux, it falls back purely to `/proc`
// (`/proc/[0-9]*/{status,cmdline,exe,fd}` and `/proc/net/{tcp,tcp6,udp,udp6}`) and resolves PID + Process + ExePath + FD bindings.
const POSIXInspectScript = `export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/sbin:/opt/homebrew/bin:/run/current-system/sw/bin"
echo "@@PROCMAN_PS@@"
_ps_ok=0
if command -v ps >/dev/null 2>&1; then
  if ps -eo pid=,user=,pcpu=,pmem=,rss=,stat=,args= 2>/dev/null; then
    _ps_ok=1
  elif ps -ef 2>/dev/null; then
    echo "##FMT:PS_EF##"
    _ps_ok=1
  fi
fi
if [ "$_ps_ok" = "0" ] && [ -d /proc ]; then
  echo "##FMT:PROC_PS##"
  _mem_tot=0
  if [ -r /proc/meminfo ]; then
    while read -r _mk _mv _mu; do
      if [ "$_mk" = "MemTotal:" ]; then _mem_tot="$_mv"; break; fi
    done < /proc/meminfo
  fi
  for _pd in /proc/[0-9]*; do
    [ -r "$_pd/status" ] || continue
    _pid="${_pd#/proc/}"
    _name=""; _st="S"; _uid="0"; _rss="0"
    while IFS=':' read -r _k _v; do
      case "$_k" in
        Name) _name="${_v#	}"; _name="${_name#"${_name%%[![:space:]]*}"}" ;;
        State) _st="${_v#	}"; _st="${_st#"${_st%%[![:space:]]*}"}"; _st="${_st%% *}" ;;
        Uid) set -- $_v; _uid="$1" ;;
        VmRSS) set -- $_v; _rss="${1:-0}" ;;
      esac
    done < "$_pd/status"
    _name=$(printf '%s' "$_name" | tr '\t\r\n' '   ')
    _cmd=""
    if [ -r "$_pd/cmdline" ]; then
      _cmd=$(tr '\000\t\r\n' '    ' < "$_pd/cmdline" 2>/dev/null)
    fi
    if [ -z "$_cmd" ]; then _cmd="[$_name]"; fi
    _mpct="0.0"
    if [ "${_mem_tot:-0}" -gt 0 ] && [ "${_rss:-0}" -gt 0 ]; then
      _mpct=$(( (_rss * 100) / _mem_tot ))
    fi
    printf '%s\t%s\t%s\t%s\t0.0\t%s\t%s\n' "$_pid" "$_uid" "$_st" "$_rss" "$_mpct" "$_cmd"
  done
fi
echo "@@PROCMAN_PORTS@@"
if command -v ss >/dev/null 2>&1; then
  echo "##FMT:SS##"
  ss -tulnpH 2>/dev/null || ss -tulnH 2>/dev/null
elif command -v lsof >/dev/null 2>&1; then
  echo "##FMT:LSOF##"
  lsof -nP -iTCP -sTCP:LISTEN -iUDP 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then
  echo "##FMT:NETSTAT##"
  netstat -tulnp 2>/dev/null || netstat -an 2>/dev/null
fi
if [ -r /proc/net/tcp ] || [ -r /proc/net/udp ]; then
  echo "@@PROCMAN_PROCNET@@"
  for _np in tcp tcp6 udp udp6; do
    if [ -r "/proc/net/$_np" ]; then
      echo "##NET:$_np##"
      cat "/proc/net/$_np" 2>/dev/null
    fi
  done
  echo "@@PROCMAN_PROCOWNERS@@"
  for _pd in /proc/[0-9]*; do
    [ -d "$_pd/fd" ] || continue
    _pid="${_pd#/proc/}"
    _comm=""
    [ -r "$_pd/comm" ] && IFS= read -r _comm < "$_pd/comm"
    _comm=$(printf '%s' "$_comm" | tr '\t\r\n' '   ')
    _exe=""
    if command -v readlink >/dev/null 2>&1; then
      _exe=$(readlink "$_pd/exe" 2>/dev/null | tr '\t\r\n' '   ')
    elif [ -L "$_pd/exe" ]; then
      _ls_exe=$(ls -l "$_pd/exe" 2>/dev/null | tr '\t\r\n' '   ')
      _exe="${_ls_exe#* -> }"
    fi
    printf 'EXE\t%s\t%s\t%s\n' "$_pid" "$_comm" "$_exe"
    for _fd in "$_pd"/fd/*; do
      [ -L "$_fd" ] || continue
      _lnk=""
      if command -v readlink >/dev/null 2>&1; then
        _lnk=$(readlink "$_fd" 2>/dev/null)
      else
        _ls_fd=$(ls -l "$_fd" 2>/dev/null)
        _lnk="${_ls_fd#* -> }"
      fi
      case "$_lnk" in
        socket:\[*\]*)
          _ino="${_lnk#socket:[}"
          _ino="${_ino%]*}"
          _fdn="fd/${_fd##*/}"
          printf '%s\t%s\t%s\t%s\t%s\n' "$_ino" "$_pid" "$_fdn" "$_comm" "$_exe"
          ;;
      esac
    done
  done
fi
echo "@@PROCMAN_END@@"
`

// BuildInspectCommandWithPass returns `POSIXInspectScript` directly when `!useSudo`, or wraps it inside
// `sudo -n sh -c '...'` / `sudo -S -p '' sh -c '...'` so root-protected `/proc/<pid>/{fd,exe}` and `ss -p` bindings are enumerated.
func BuildInspectCommandWithPass(useSudo, hasStdinPass bool) string {
	if !useSudo {
		return POSIXInspectScript
	}
	return sysfallback.WrapPOSIXPrivilegeCommand(POSIXInspectScript, true, hasStdinPass)
}

var ssUsersProcRe = regexp.MustCompile(`\("([^"]+)",pid=(\d+)(?:,fd=(\d+))?`)

// IsSelfProbeProcessCommand reports whether cmd belongs to myterm's own transient process-inspection subshell
// (`POSIXInspectScript` or `WindowsInspectScript`), preventing transient high-CPU self-probe rows in the UI.
func IsSelfProbeProcessCommand(cmd string) bool {
	if cmd == "" {
		return false
	}
	return strings.Contains(cmd, "@@PROCMAN_PS@@") ||
		strings.Contains(cmd, "@@PROCMAN_PORTS@@") ||
		strings.Contains(cmd, "@@PROCMAN_PROCNET@@") ||
		strings.Contains(cmd, "@@PROCMAN_WIN_PS@@") ||
		strings.Contains(cmd, "@@PROCMAN_WIN_CMD_PS@@")
}

// ParseSnapshot parses raw stdout emitted by `POSIXInspectScript` into untruncated `ProcessEntry` and `/proc`-enriched `ListeningPort` slices.
func ParseSnapshot(raw string) Snapshot {
	var snap Snapshot
	section := ""
	psFmt := "PS_EO"
	portFmt := ""
	procNetProto := ""

	var procNetPorts []ListeningPort
	inodeOwners := make(map[uint64]ProcInodeOwner, 128)
	pidExeMap := make(map[int]string, 128)
	pidCommMap := make(map[int]string, 128)

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		switch trimmed {
		case "@@PROCMAN_PS@@":
			section = "ps"
			psFmt = "PS_EO"
			continue
		case "@@PROCMAN_PORTS@@":
			section = "ports"
			continue
		case "@@PROCMAN_PROCNET@@":
			section = "procnet"
			procNetProto = ""
			continue
		case "@@PROCMAN_PROCOWNERS@@":
			section = "procowners"
			continue
		case "@@PROCMAN_END@@":
			section = ""
			continue
		}

		switch section {
		case "ps":
			if strings.HasPrefix(trimmed, "##FMT:") && strings.HasSuffix(trimmed, "##") {
				psFmt = strings.TrimSuffix(strings.TrimPrefix(trimmed, "##FMT:"), "##")
				continue
			}
			switch psFmt {
			case "PROC_PS":
				if p, ok := parseProcPSFallbackLine(line); ok && !IsSelfProbeProcessCommand(p.Command) {
					snap.Processes = append(snap.Processes, p)
				}
			default:
				if p, ok := parsePSLine(trimmed); ok {
					if !IsSelfProbeProcessCommand(p.Command) {
						snap.Processes = append(snap.Processes, p)
					}
				} else if p2, ok2 := parsePSEFLine(trimmed); ok2 {
					if !IsSelfProbeProcessCommand(p2.Command) {
						snap.Processes = append(snap.Processes, p2)
					}
				}
			}

		case "ports":
			if strings.HasPrefix(trimmed, "##FMT:") && strings.HasSuffix(trimmed, "##") {
				portFmt = strings.TrimSuffix(strings.TrimPrefix(trimmed, "##FMT:"), "##")
				continue
			}
			switch portFmt {
			case "SS":
				if lp, ok := parseSSLine(trimmed); ok {
					snap.Ports = append(snap.Ports, lp)
				}
			case "LSOF":
				if lp, ok := parseLSOFLine(trimmed); ok {
					snap.Ports = append(snap.Ports, lp)
				}
			case "NETSTAT":
				if lp, ok := parseNetstatLine(trimmed); ok {
					snap.Ports = append(snap.Ports, lp)
				}
			}

		case "procnet":
			if strings.HasPrefix(trimmed, "##NET:") && strings.HasSuffix(trimmed, "##") {
				procNetProto = strings.TrimSuffix(strings.TrimPrefix(trimmed, "##NET:"), "##")
				continue
			}
			if procNetProto != "" {
				if lp, ok := ParseProcNetSocketLine(procNetProto, trimmed); ok {
					procNetPorts = append(procNetPorts, lp)
				}
			}

		case "procowners":
			if strings.HasPrefix(line, "EXE\t") {
				parts := strings.Split(line, "\t")
				if len(parts) >= 4 {
					if pid, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && pid > 0 {
						if comm := strings.TrimSpace(parts[2]); comm != "" {
							pidCommMap[pid] = comm
						}
						if exe := strings.TrimSuffix(strings.TrimSpace(parts[3]), " (deleted)"); exe != "" {
							pidExeMap[pid] = exe
						}
					}
				}
				continue
			}
			if ino, own, ok := parseProcOwnerLine(line); ok {
				own.ExePath = strings.TrimSuffix(own.ExePath, " (deleted)")
				if _, exists := inodeOwners[ino]; !exists {
					inodeOwners[ino] = own
				}
				if own.ExePath != "" && pidExeMap[own.PID] == "" {
					pidExeMap[own.PID] = own.ExePath
				}
			}
		}
	}

	// Enrich process ExePath from `/proc/<pid>/exe` map
	for i := range snap.Processes {
		if snap.Processes[i].ExePath == "" {
			snap.Processes[i].ExePath = pidExeMap[snap.Processes[i].PID]
		}
	}

	// Enrich `/proc/net/*` sockets with `inode -> (PID, Comm, ExePath, FDName)`
	for i := range procNetPorts {
		ino := procNetPorts[i].Inode
		if ino > 0 {
			if own, ok := inodeOwners[ino]; ok {
				procNetPorts[i].PID = own.PID
				procNetPorts[i].Process = own.Comm
				procNetPorts[i].ExePath = own.ExePath
				procNetPorts[i].FDInfo = fmt.Sprintf("%s -> socket:[%d]", own.FDName, ino)
			} else {
				procNetPorts[i].FDInfo = fmt.Sprintf("socket:[%d]", ino)
			}
		}
	}

	// Merge `ss`/`lsof`/`netstat` ports with `/proc/net/*` ports (handling zero-`ss` pure `/proc` fallback + enriching ExePath/FDInfo!)
	allPorts := append(snap.Ports, procNetPorts...)
	for i := range allPorts {
		if allPorts[i].PID > 0 {
			if allPorts[i].Process == "" {
				allPorts[i].Process = pidCommMap[allPorts[i].PID]
			}
			if allPorts[i].ExePath == "" {
				allPorts[i].ExePath = pidExeMap[allPorts[i].PID]
			}
		}
	}

	snap.Ports = deduplicatePorts(allPorts)
	SortProcesses(snap.Processes, "cpu", true)
	SortListeningPorts(snap.Ports)
	return snap
}

func parsePSLine(line string) (ProcessEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 7 {
		return ProcessEntry{}, false
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return ProcessEntry{}, false
	}
	cpuPct, err1 := strconv.ParseFloat(fields[2], 64)
	memPct, err2 := strconv.ParseFloat(fields[3], 64)
	rssKB, err3 := strconv.ParseInt(fields[4], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return ProcessEntry{}, false
	}
	cmd := strings.Join(fields[6:], " ")
	return ProcessEntry{
		PID:     pid,
		User:    fields[1],
		CPUPct:  cpuPct,
		MemPct:  memPct,
		RSSKB:   rssKB,
		State:   fields[5],
		Command: cmd,
	}, true
}

func isValidBusyBoxStatField(s string) bool {
	if s == "" || len(s) > 6 {
		return false
	}
	switch s[0] {
	case 'R', 'S', 'D', 'Z', 'T', 't', 'W', 'X', 'I':
		return true
	default:
		return false
	}
}

func parsePSEFLine(line string) (ProcessEntry, bool) {
	if strings.HasPrefix(line, "UID ") || strings.HasPrefix(line, "PID ") {
		return ProcessEntry{}, false
	}
	fields := strings.Fields(line)
	// Check SysV `ps -ef` (`UID PID PPID C STIME TTY TIME CMD`) BEFORE BusyBox `ps` (`PID USER VSZ STAT COMMAND`)
	// so numeric UIDs (e.g. `1000 1234 1 0 12:00 ? 00:00:01 /usr/bin/app`) are never mistaken for PID!
	if len(fields) >= 8 {
		pid, err1 := strconv.Atoi(fields[1])
		ppid, err2 := strconv.Atoi(fields[2])
		_, errC := strconv.Atoi(fields[3])
		if err1 == nil && pid > 0 && err2 == nil && ppid >= 0 && (errC == nil || strings.Contains(fields[6], ":")) && !isValidBusyBoxStatField(fields[3]) {
			return ProcessEntry{
				PID:     pid,
				User:    fields[0],
				State:   "S",
				Command: strings.Join(fields[7:], " "),
			}, true
		}
	}
	if len(fields) >= 5 {
		if pid, err := strconv.Atoi(fields[0]); err == nil && pid > 0 {
			// Ensure fields[1] is not a numeric PID when fields[3] isn't a BusyBox process state flag
			if _, secondErr := strconv.Atoi(fields[1]); secondErr != nil || isValidBusyBoxStatField(fields[3]) {
				rssKB, _ := strconv.ParseInt(strings.TrimRight(fields[2], "kmKM"), 10, 64)
				return ProcessEntry{
					PID:     pid,
					User:    fields[1],
					RSSKB:   rssKB,
					State:   fields[3],
					Command: strings.Join(fields[4:], " "),
				}, true
			}
		}
	}
	if len(fields) >= 8 {
		if pid, err := strconv.Atoi(fields[1]); err == nil && pid > 0 {
			return ProcessEntry{
				PID:     pid,
				User:    fields[0],
				State:   "S",
				Command: strings.Join(fields[7:], " "),
			}, true
		}
	}
	return ProcessEntry{}, false
}

func parseSSLine(line string) (ListeningPort, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return ListeningPort{}, false
	}
	proto := strings.ToLower(fields[0])
	if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
		return ListeningPort{}, false
	}
	state := strings.ToUpper(fields[1])
	if strings.HasPrefix(proto, "tcp") && state != "LISTEN" {
		return ListeningPort{}, false
	}
	localEndpoint := fields[4]
	host, port, ok := splitEndpointHostPort(localEndpoint)
	if !ok {
		return ListeningPort{}, false
	}
	if strings.Contains(host, ":") && !strings.HasSuffix(proto, "6") {
		proto += "6"
	}
	lp := ListeningPort{
		Proto:    proto,
		BindAddr: host,
		Port:     port,
	}
	if len(fields) >= 6 {
		rest := strings.Join(fields[5:], " ")
		if m := ssUsersProcRe.FindStringSubmatch(rest); len(m) >= 3 {
			lp.Process = m[1]
			if p, err := strconv.Atoi(m[2]); err == nil {
				lp.PID = p
			}
			if len(m) >= 4 && m[3] != "" {
				lp.FDInfo = "fd/" + m[3]
			}
		}
	}
	return lp, true
}

func parseNetstatLine(line string) (ListeningPort, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return ListeningPort{}, false
	}
	proto := strings.ToLower(fields[0])
	if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
		return ListeningPort{}, false
	}
	localEndpoint := fields[3]
	host, port, ok := splitEndpointHostPort(localEndpoint)
	if !ok {
		return ListeningPort{}, false
	}
	if strings.HasPrefix(proto, "tcp") {
		hasListen := false
		for _, f := range fields[4:] {
			if strings.EqualFold(f, "LISTEN") {
				hasListen = true
				break
			}
		}
		if !hasListen {
			return ListeningPort{}, false
		}
	}
	lp := ListeningPort{
		Proto:    proto,
		BindAddr: host,
		Port:     port,
	}
	last := fields[len(fields)-1]
	if slash := strings.IndexByte(last, '/'); slash > 0 {
		if pid, err := strconv.Atoi(last[:slash]); err == nil && pid > 0 {
			lp.PID = pid
			lp.Process = last[slash+1:]
		}
	}
	return lp, true
}

func parseLSOFLine(line string) (ListeningPort, bool) {
	if strings.HasPrefix(line, "COMMAND ") {
		return ListeningPort{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return ListeningPort{}, false
	}
	pid, err := strconv.Atoi(fields[1])
	if err != nil || pid <= 0 {
		return ListeningPort{}, false
	}
	fdTok := fields[3]
	proto := ""
	nameField := ""
	for i := 7; i < len(fields); i++ {
		up := strings.ToUpper(fields[i])
		if up == "TCP" || up == "UDP" {
			proto = strings.ToLower(up)
			if i+1 < len(fields) {
				nameField = fields[i+1]
			}
			break
		}
	}
	if proto == "" || nameField == "" {
		return ListeningPort{}, false
	}
	host, port, ok := splitEndpointHostPort(nameField)
	if !ok {
		return ListeningPort{}, false
	}
	return ListeningPort{
		Proto:    proto,
		BindAddr: host,
		Port:     port,
		PID:      pid,
		Process:  fields[0],
		FDInfo:   "fd/" + strings.TrimRight(fdTok, "uwr"),
	}, true
}

func splitEndpointHostPort(ep string) (string, int, bool) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "", 0, false
	}
	lastColon := strings.LastIndexByte(ep, ':')
	if lastColon < 0 {
		lastDot := strings.LastIndexByte(ep, '.')
		if lastDot <= 0 {
			return "", 0, false
		}
		p, err := strconv.Atoi(ep[lastDot+1:])
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, false
		}
		return normalizeBindHost(ep[:lastDot]), p, true
	}
	portStr := ep[lastColon+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	hostPart := ep[:lastColon]
	return normalizeBindHost(hostPart), port, true
}

func normalizeBindHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if pct := strings.IndexByte(h, '%'); pct >= 0 {
		h = h[:pct]
	}
	if h == "" || h == "*" {
		return "0.0.0.0"
	}
	return h
}

func deduplicatePorts(in []ListeningPort) []ListeningPort {
	seen := make(map[string]int, len(in))
	out := make([]ListeningPort, 0, len(in))
	for _, item := range in {
		key := fmt.Sprintf("%s|%s|%d", item.Proto, item.BindAddr, item.Port)
		if idx, exists := seen[key]; exists {
			if out[idx].PID == 0 && item.PID > 0 {
				out[idx].PID = item.PID
			}
			if out[idx].Process == "" && item.Process != "" {
				out[idx].Process = item.Process
			}
			if out[idx].ExePath == "" && item.ExePath != "" {
				out[idx].ExePath = item.ExePath
			}
			if (out[idx].FDInfo == "" || !strings.Contains(out[idx].FDInfo, "->")) && item.FDInfo != "" {
				out[idx].FDInfo = item.FDInfo
			}
			if out[idx].Inode == 0 && item.Inode > 0 {
				out[idx].Inode = item.Inode
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, item)
	}
	return out
}

// SortProcesses sorts entries in-place by "pid", "user", "cpu", "mem", "rss", or "cmd".
func SortProcesses(list []ProcessEntry, by string, desc bool) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		var less bool
		switch strings.ToLower(by) {
		case "user":
			ua, ub := strings.ToLower(a.User), strings.ToLower(b.User)
			if ua != ub {
				less = ua < ub
			} else {
				less = a.PID < b.PID
			}
		case "mem":
			if a.MemPct != b.MemPct {
				less = a.MemPct < b.MemPct
			} else {
				less = a.RSSKB < b.RSSKB
			}
		case "rss":
			if a.RSSKB != b.RSSKB {
				less = a.RSSKB < b.RSSKB
			} else {
				less = a.PID < b.PID
			}
		case "pid":
			less = a.PID < b.PID
		case "cmd", "command":
			ca, cb := strings.ToLower(a.Command), strings.ToLower(b.Command)
			if ca != cb {
				less = ca < cb
			} else {
				less = a.PID < b.PID
			}
		default: // "cpu"
			if a.CPUPct != b.CPUPct {
				less = a.CPUPct < b.CPUPct
			} else {
				less = a.RSSKB < b.RSSKB
			}
		}
		if desc {
			return !less
		}
		return less
	})
}

// SortListeningPorts sorts listening ports by port number ascending, then protocol.
func SortListeningPorts(list []ListeningPort) {
	SortListeningPortsBy(list, "port", false)
}

// SortListeningPortsBy sorts listening ports in-place by "proto", "port" ("addr"), "pid", or "process".
func SortListeningPortsBy(list []ListeningPort, by string, desc bool) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		var less bool
		switch strings.ToLower(by) {
		case "proto":
			if a.Proto != b.Proto {
				less = a.Proto < b.Proto
			} else {
				less = a.Port < b.Port
			}
		case "pid":
			if a.PID != b.PID {
				less = a.PID < b.PID
			} else {
				less = a.Port < b.Port
			}
		case "process", "binding":
			pa, pb := strings.ToLower(a.Process+" "+a.ExePath), strings.ToLower(b.Process+" "+b.ExePath)
			if pa != pb {
				less = pa < pb
			} else {
				less = a.Port < b.Port
			}
		default: // "port", "addr"
			if a.Port != b.Port {
				less = a.Port < b.Port
			} else if a.BindAddr != b.BindAddr {
				less = a.BindAddr < b.BindAddr
			} else {
				less = a.Proto < b.Proto
			}
		}
		if desc {
			return !less
		}
		return less
	})
}

// RemoteForwardTargetForPort returns a safe remote dial target (`host:port`) for SSH `-L` port forwarding.
// Wildcard bindings (`0.0.0.0`, `::`, `*`) map cleanly to `127.0.0.1:<port>` or `[::1]:<port>`.
func RemoteForwardTargetForPort(lp ListeningPort) string {
	host := strings.TrimSpace(lp.BindAddr)
	switch host {
	case "", "*", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		if strings.HasSuffix(lp.Proto, "6") {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(lp.Port))
}

// BuildSignalCommand constructs a strictly validated POSIX `kill` command for a positive PID and allowlisted signal.
func BuildSignalCommand(pid int, sig AllowedSignal, useSudo bool) (string, error) {
	if pid <= 1 {
		return "", fmt.Errorf("refusing to signal protected PID %d", pid)
	}
	switch sig {
	case SigTERM, SigHUP, SigINT, SigKILL, SigUSR1:
	default:
		return "", fmt.Errorf("unsupported signal %q", sig)
	}
	base := fmt.Sprintf("kill -s %s %d", string(sig), pid)
	if !useSudo {
		return base, nil
	}
	return fmt.Sprintf(
		`if [ "$(id -u 2>/dev/null)" = "0" ]; then %s; elif command -v sudo >/dev/null 2>&1; then sudo -n %s; elif command -v doas >/dev/null 2>&1; then doas -n %s; else %s; fi`,
		base, base, base, base,
	), nil
}

// BuildSignalCommandWithPass constructs a validated `kill` command supporting `uid==0` direct bypass, stdin-piped `sudo -S -p ''`, `doas`, and `su` escalation.
func BuildSignalCommandWithPass(pid int, sig AllowedSignal, useSudo, hasStdinPass bool) (string, error) {
	if pid <= 1 {
		return "", fmt.Errorf("refusing to signal protected PID %d", pid)
	}
	switch sig {
	case SigTERM, SigHUP, SigINT, SigKILL, SigUSR1:
	default:
		return "", fmt.Errorf("unsupported signal %q", sig)
	}
	base := fmt.Sprintf("kill -s %s %d", string(sig), pid)
	if !useSudo {
		return base, nil
	}
	if hasStdinPass {
		return fmt.Sprintf(
			`if [ "$(id -u 2>/dev/null)" = "0" ]; then %s; elif command -v sudo >/dev/null 2>&1; then sudo -S -p '' %s; elif command -v doas >/dev/null 2>&1; then doas %s; else su root -c '%s'; fi`,
			base, base, base, base,
		), nil
	}
	return BuildSignalCommand(pid, sig, true)
}

// IsPrivilegeOrSudoError reports whether command output failed due to missing sudo/doas/su password or EPERM.
func IsPrivilegeOrSudoError(out string) bool {
	if sysfallback.IsPrivilegeEscalationError(out) {
		return true
	}
	low := strings.ToLower(out)
	return strings.Contains(low, "no tty present") || strings.Contains(low, "not permitted")
}
