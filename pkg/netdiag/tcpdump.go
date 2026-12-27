/**
 * @file tcpdump.go
 * @brief Validated command builder, dual-mode (binary libpcap `-w -` & text `-nn -l`) parser,
 *        and CSV/text/PCAP exporter for remote SSH and local `tcpdump` packet capture & Wireshark analysis.
 * @ingroup netdiag
 */
package netdiag

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// TCP Flag bitmasks per RFC 9293.
const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
	TCPFlagURG uint8 = 0x20
	TCPFlagECE uint8 = 0x40
	TCPFlagCWR uint8 = 0x80
)

// LayerField describes one decoded protocol header field with its exact wire byte span `[ByteStart:ByteEnd]`.
type LayerField struct {
	Key       string
	Value     string
	ByteStart int
	ByteEnd   int
}

// ProtocolLayer describes one expandable protocol layer in the Wireshark-style packet decode tree.
type ProtocolLayer struct {
	ID        string // e.g. "frame", "eth", "sll", "vlan", "arp", "ipv4", "ipv6", "tcp", "udp", "icmp", "dns", "http", "tls", "ssh"
	Title     string // e.g. "Transmission Control Protocol, Src Port: 46874, Dst Port: 3000, Seq: 1, Ack: 1, Len: 399"
	ByteStart int
	ByteEnd   int
	Fields    []LayerField
}

// CaptureOptions specifies safe, structured parameters for remote SSH or local `tcpdump` packet capture.
type CaptureOptions struct {
	Interface        string // e.g. "any", "eth0", "ens33", "lo"
	Proto            string // "all", "tcp", "udp", "icmp", "icmp6", "arp", "ip", "ip6", "vlan"
	Host             string // optional IP or RFC-1123 hostname
	Port             int    // optional 1..65535 (0 = any)
	CustomBPF        string // optional validated custom BPF expression (appended with `and`)
	ExcludeSSHPort   int    // optional active SSH port to exclude (0 = disabled)
	MaxPackets       int    // clamped to 1..1000000 (default 100 when <=0 and !UnlimitedPackets)
	UnlimitedPackets bool   // when true, omits -c so capture runs continuously until stopped or timed out
	DurationSec      int    // optional auto-stop timeout in seconds (0 = manual stop / unlimited)
	Direction        string // "", "all", "inout", "in", "out" (POSIX tcpdump -Q flag)
	NoPromisc        bool   // when true, passes -p to disable promiscuous mode
	ResolveNames     bool   // when false (default), passes -nn to skip DNS/service lookups
	BufferSizeKB     int    // optional kernel capture buffer in KiB (0 = default; clamped to 1024..262144)
	SnapLen          int    // packet capture snapshot bytes: 64..65535 (default 96 if unset; UI defaults to 65535 for full PCAP)
	BinaryPCAP       bool   // when true, runs `tcpdump -nn -U -s <snap> -w -` streaming raw libpcap frames
	UseSudo          bool   // run via `sudo -S -p ''` or `sudo -n` (POSIX targets only)
	HasSudoPass      bool   // true when caller pipes sudo password to stdin (POSIX targets only)
	TargetOS         string // "", "linux", "darwin", or "windows" (selects Wireshark dumpcap/tshark on Windows)
}

// WindowsPCAPToolMissingSentinel is emitted on stderr when neither dumpcap.exe nor tshark.exe is installed on a Windows capture target.
const WindowsPCAPToolMissingSentinel = "WINDOWS_PCAP_TOOL_MISSING" 

// DiagPacketRow represents one captured and fully dissected network packet (from live binary PCAP, `.pcap` file, or text fallback).
type DiagPacketRow struct {
	Seq       uint64
	Timestamp time.Time
	TimeText  string
	RelSec    float64
	DeltaSec  float64
	Interface string
	LinkType  uint32

	Proto   string // Highest-level displayed protocol ("TCP", "UDP", "DNS", "HTTP", "TLS", "SSH", "ICMP", "ICMPv6", "ARP", ...)
	L4Proto string // Transport protocol ("TCP", "UDP", "ICMP", "ICMPv6", "ARP", "OTHER")
	L7Proto string // Application protocol ("DNS", "HTTP", "TLS", "SSH", "DHCP", "NTP", "")

	Source  string // Formatted source endpoint (e.g. "10.160.96.2:46874")
	Dest    string // Formatted destination endpoint (e.g. "172.16.7.205:3000")
	SrcIP   string
	DstIP   string
	SrcPort int
	DstPort int
	SrcMAC  string
	DstMAC  string
	VLANID  int

	Summary string
	Length  int // Displayed packet length (wire length for binary PCAP, payload length for legacy text lines)
	WireLen int
	CapLen  int
	RawLine string

	StreamID  int // >= 0 for tracked bidirectional TCP/UDP conversations, -1 otherwise
	StreamDir int // 0 = EndpointA -> EndpointB, 1 = EndpointB -> EndpointA

	TCPFlags uint8
	TCPSeq   uint32
	TCPAck   uint32
	TCPWin   uint16

	HTTPHost   string
	HTTPMethod string
	HTTPURI    string
	HTTPStatus int

	TLSSNI     string
	TLSALPN    string
	TLSVersion string

	DNSQuery   string
	DNSQType   string
	DNSRCode   string
	DNSAnswers []string

	ExpertSeverity string // "", "note", "warn", "error"
	ExpertNote     string // e.g. "[TCP RST]", "[TCP Retransmission]", "[TCP ZeroWindow]", "[DNS NXDomain]"

	Payload  []byte          // L4 payload slice for Follow TCP/UDP Stream
	RawBytes []byte          // Complete captured L2..L7 frame bytes for Hex/ASCII inspector & PCAP export
	Layers   []ProtocolLayer // Multi-layer Wireshark decode tree
}

// ValidateAndNormalize checks all fields against strict allowlists (zero shell metacharacters)
// and enforces bounded packet count (`10..50000`) and snaplen (`64..65535`).
func (o CaptureOptions) ValidateAndNormalize() (CaptureOptions, error) {
	out := o
	if strings.EqualFold(strings.TrimSpace(out.TargetOS), "windows") {
		out.TargetOS = "windows"
		out.UseSudo = false
		out.HasSudoPass = false
	} else {
		out.TargetOS = strings.ToLower(strings.TrimSpace(out.TargetOS))
	}
	out.Interface = strings.TrimSpace(out.Interface)
	if out.Interface == "" {
		out.Interface = "any"
	}
	if out.TargetOS == "windows" {
		if !isSafeWindowsInterface(out.Interface, 96) {
			return out, fmt.Errorf("netdiag: invalid Windows network interface name %q", out.Interface)
		}
	} else if !isSafeIdentifier(out.Interface, 32) {
		return out, fmt.Errorf("netdiag: invalid network interface name %q", out.Interface)
	}

	out.Proto = strings.ToLower(strings.TrimSpace(out.Proto))
	switch out.Proto {
	case "", "all":
		out.Proto = "all"
	case "tcp", "udp", "icmp", "icmp6", "arp", "ip", "ip6", "vlan":
	default:
		return out, fmt.Errorf("netdiag: unsupported protocol filter %q", out.Proto)
	}

	out.Direction = strings.ToLower(strings.TrimSpace(out.Direction))
	switch out.Direction {
	case "", "all", "inout":
		out.Direction = "inout"
	case "in", "out":
	default:
		return out, fmt.Errorf("netdiag: unsupported capture direction %q", out.Direction)
	}

	out.Host = strings.TrimSpace(out.Host)
	if out.Host != "" {
		if net.ParseIP(out.Host) == nil && !isSafeHostname(out.Host) {
			return out, fmt.Errorf("netdiag: invalid host or IP filter %q", out.Host)
		}
	}

	if out.Port < 0 || out.Port > 65535 {
		return out, fmt.Errorf("netdiag: invalid port %d (must be 1..65535)", out.Port)
	}

	out.CustomBPF = strings.TrimSpace(out.CustomBPF)
	if out.CustomBPF != "" {
		if !isSafeBPFExpression(out.CustomBPF) {
			return out, fmt.Errorf("netdiag: custom BPF contains disallowed shell characters: %q", out.CustomBPF)
		}
	}

	if out.ExcludeSSHPort < 0 || out.ExcludeSSHPort > 65535 {
		out.ExcludeSSHPort = 0
	}
	if out.Port > 0 && out.Port == out.ExcludeSSHPort {
		out.ExcludeSSHPort = 0
	}

	if out.UnlimitedPackets {
		out.MaxPackets = 0
	} else if out.MaxPackets <= 0 {
		out.MaxPackets = 100
	} else if out.MaxPackets < 1 {
		out.MaxPackets = 1
	} else if out.MaxPackets > 1000000 {
		out.MaxPackets = 1000000
	}

	if out.DurationSec < 0 {
		out.DurationSec = 0
	} else if out.DurationSec > 86400 {
		out.DurationSec = 86400
	}

	if out.BufferSizeKB > 0 {
		if out.BufferSizeKB < 1024 {
			out.BufferSizeKB = 1024
		} else if out.BufferSizeKB > 262144 {
			out.BufferSizeKB = 262144
		}
	} else {
		out.BufferSizeKB = 0
	}

	if out.SnapLen <= 0 {
		out.SnapLen = 96
	} else if out.SnapLen < 64 {
		out.SnapLen = 64
	} else if out.SnapLen > 65535 {
		out.SnapLen = 65535
	}
	return out, nil
}

// BuildBPFExpression constructs the clean, unquoted BPF filter tokens from validated CaptureOptions.
func BuildBPFExpression(opts CaptureOptions) (string, error) {
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		return "", err
	}
	var clauses []string
	if norm.Proto != "all" {
		clauses = append(clauses, norm.Proto)
	}
	if norm.Host != "" {
		clauses = append(clauses, "host "+norm.Host)
	}
	if norm.Port > 0 {
		clauses = append(clauses, "port "+strconv.Itoa(norm.Port))
	}
	if norm.CustomBPF != "" {
		clauses = append(clauses, "("+norm.CustomBPF+")")
	}
	if norm.ExcludeSSHPort > 0 && norm.Proto != "icmp" && norm.Proto != "icmp6" && norm.Proto != "arp" {
		clauses = append(clauses, "not port "+strconv.Itoa(norm.ExcludeSSHPort))
	}
	return strings.Join(clauses, " and "), nil
}

func resolveWindowsCaptureIface(iface string) string {
	tr := strings.TrimSpace(iface)
	if tr == "" || strings.EqualFold(tr, "any") {
		return "1"
	}
	return tr
}

// BuildWindowsCaptureArgs constructs clean CLI argv slices for `dumpcap.exe`, `tshark.exe`, or `tcpdump.exe` on Windows.
func BuildWindowsCaptureArgs(binKind string, opts CaptureOptions) ([]string, error) {
	opts.TargetOS = "windows"
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		return nil, err
	}
	bpf, err := BuildBPFExpression(norm)
	if err != nil {
		return nil, err
	}
	iface := resolveWindowsCaptureIface(norm.Interface)
	switch strings.ToLower(strings.TrimSpace(binKind)) {
	case "tshark":
		args := []string{"-F", "pcap", "-q", "-l", "-i", iface, "-s", strconv.Itoa(norm.SnapLen)}
		if norm.NoPromisc {
			args = append(args, "-p")
		}
		if !norm.UnlimitedPackets && norm.MaxPackets > 0 {
			args = append(args, "-c", strconv.Itoa(norm.MaxPackets))
		}
		if norm.DurationSec > 0 {
			args = append(args, "-a", fmt.Sprintf("duration:%d", norm.DurationSec))
		}
		if norm.BufferSizeKB > 0 {
			bufMB := (norm.BufferSizeKB + 1023) / 1024
			args = append(args, "-B", strconv.Itoa(bufMB))
		}
		if bpf != "" {
			args = append(args, "-f", bpf)
		}
		args = append(args, "-w", "-")
		return args, nil
	case "pktmon":
		cmdStr, err := BuildWindowsPktmonShellCommand(norm)
		if err != nil {
			return nil, err
		}
		return []string{"/d", "/s", "/c", cmdStr}, nil
	case "tcpdump":
		args := []string{}
		if !norm.ResolveNames {
			args = append(args, "-nn")
		}
		args = append(args, "-U", "-w", "-", "-s", strconv.Itoa(norm.SnapLen))
		if norm.NoPromisc {
			args = append(args, "-p")
		}
		if !norm.UnlimitedPackets && norm.MaxPackets > 0 {
			args = append(args, "-c", strconv.Itoa(norm.MaxPackets))
		}
		if norm.BufferSizeKB > 0 {
			args = append(args, "-B", strconv.Itoa(norm.BufferSizeKB))
		}
		args = append(args, "-i", iface)
		if bpf != "" {
			args = append(args, bpf)
		}
		return args, nil
	default:
		args := []string{"-P", "-q", "-i", iface, "-s", strconv.Itoa(norm.SnapLen)}
		if norm.NoPromisc {
			args = append(args, "-p")
		}
		if !norm.UnlimitedPackets && norm.MaxPackets > 0 {
			args = append(args, "-c", strconv.Itoa(norm.MaxPackets))
		}
		if norm.DurationSec > 0 {
			args = append(args, "-a", fmt.Sprintf("duration:%d", norm.DurationSec))
		}
		if norm.BufferSizeKB > 0 {
			bufMB := (norm.BufferSizeKB + 1023) / 1024
			args = append(args, "-B", strconv.Itoa(bufMB))
		}
		if bpf != "" {
			args = append(args, "-f", bpf)
		}
		args = append(args, "-w", "-")
		return args, nil
	}
}

// ResolveLocalWindowsCaptureBinary locates `dumpcap.exe`, `tshark.exe`, or `tcpdump.exe` on a local Windows workstation.
func ResolveLocalWindowsCaptureBinary() (binPath string, binKind string) {
	if p, err := exec.LookPath("dumpcap.exe"); err == nil && p != "" {
		return p, "dumpcap"
	}
	if p, err := exec.LookPath("dumpcap"); err == nil && p != "" {
		return p, "dumpcap"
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
			return cand, "dumpcap"
		}
	}
	if p, err := exec.LookPath("tshark.exe"); err == nil && p != "" {
		return p, "tshark"
	}
	if p, err := exec.LookPath("tshark"); err == nil && p != "" {
		return p, "tshark"
	}
	for _, r := range roots {
		cand := filepath.Join(r, "Wireshark", "tshark.exe")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, "tshark"
		}
	}
	for _, td := range []string{"tcpdump.exe", "tcpdump", "WinDump.exe"} {
		if p, err := exec.LookPath(td); err == nil && p != "" {
			return p, "tcpdump"
		}
	}
	for _, pm := range []string{"pktmon.exe", "pktmon"} {
		if p, err := exec.LookPath(pm); err == nil && p != "" {
			return p, "pktmon"
		}
	}
	for _, cand := range []string{`C:\Windows\System32\pktmon.exe`, filepath.Join(os.Getenv("SystemRoot"), "System32", "pktmon.exe")} {
		if cand != "" {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, "pktmon"
			}
		}
	}
	return "", ""
}

// BuildWindowsPktmonShellCommand builds a safe cmd.exe pipeline for Windows built-in pktmon.exe real-time capture.
func BuildWindowsPktmonShellCommand(opts CaptureOptions) (string, error) {
	opts.TargetOS = "windows"
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		return "", err
	}
	var steps []string
	steps = append(steps, "pktmon stop >nul 2>nul", "pktmon filter remove >nul 2>nul")
	var filterArgs []string
	switch norm.Proto {
	case "tcp":
		filterArgs = append(filterArgs, "-t", "TCP")
	case "udp":
		filterArgs = append(filterArgs, "-t", "UDP")
	case "icmp":
		filterArgs = append(filterArgs, "-t", "ICMP")
	case "icmp6":
		filterArgs = append(filterArgs, "-t", "ICMPv6")
	}
	if norm.Host != "" {
		filterArgs = append(filterArgs, "-i", norm.Host)
	}
	if norm.Port > 0 {
		filterArgs = append(filterArgs, "-p", strconv.Itoa(norm.Port))
	}
	if len(filterArgs) > 0 {
		steps = append(steps, "pktmon filter add myterm_cap "+strings.Join(filterArgs, " ")+" >nul 2>nul")
	}
	pktSize := norm.SnapLen
	if pktSize >= 65535 {
		pktSize = 0
	}
	compArg := "nics"
	if iface := strings.TrimSpace(norm.Interface); iface != "" && !strings.EqualFold(iface, "any") {
		isDigits := true
		for i := 0; i < len(iface); i++ {
			if iface[i] < '0' || iface[i] > '9' {
				isDigits = false
				break
			}
		}
		if isDigits {
			compArg = iface
		}
	}
	steps = append(steps, fmt.Sprintf("pktmon start --capture --pkt-size %d --log-mode real-time --comp %s", pktSize, compArg))
	return strings.Join(steps, " & "), nil
}

// BuildDisplayCommand returns a human-readable preview of the `tcpdump` (POSIX) or `dumpcap` (Windows) capture command.
func BuildDisplayCommand(opts CaptureOptions) (string, error) {
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		return "", err
	}
	bpf, err := BuildBPFExpression(norm)
	if err != nil {
		return "", err
	}
	countFlag := ""
	if !norm.UnlimitedPackets && norm.MaxPackets > 0 {
		countFlag = fmt.Sprintf(" -c %d", norm.MaxPackets)
	}
	promiscFlag := ""
	if norm.NoPromisc {
		promiscFlag = " -p"
	}
	bufFlag := ""
	dcBufFlag := ""
	if norm.BufferSizeKB > 0 {
		bufFlag = fmt.Sprintf(" -B %d", norm.BufferSizeKB)
		dcBufFlag = fmt.Sprintf(" -B %d", (norm.BufferSizeKB+1023)/1024)
	}
	dirFlag := ""
	if norm.Direction == "in" || norm.Direction == "out" {
		dirFlag = " -Q " + norm.Direction
	}
	dcDurFlag := ""
	if norm.DurationSec > 0 {
		dcDurFlag = fmt.Sprintf(" -a duration:%d", norm.DurationSec)
	}

	if norm.TargetOS == "windows" {
		iface := resolveWindowsCaptureIface(norm.Interface)
		if strings.Contains(iface, " ") {
			iface = `"` + iface + `"`
		}
		cmd := fmt.Sprintf("dumpcap -P -q -i %s -s %d%s%s%s%s", iface, norm.SnapLen, promiscFlag, countFlag, dcDurFlag, dcBufFlag)
		if bpf != "" {
			cmd += fmt.Sprintf(` -f "%s"`, bpf)
		}
		cmd += " -w -"
		return cmd, nil
	}
	prefix := ""
	if norm.DurationSec > 0 {
		prefix = fmt.Sprintf("timeout %d ", norm.DurationSec)
	}
	if norm.UseSudo {
		prefix += "sudo "
	}
	modeFlags := "-l"
	if norm.BinaryPCAP {
		modeFlags = "-U -w -"
	}
	if !norm.ResolveNames {
		modeFlags = "-nn " + modeFlags
	}
	cmd := fmt.Sprintf("%stcpdump %s -s %d%s%s%s%s -i %s", prefix, modeFlags, norm.SnapLen, promiscFlag, countFlag, bufFlag, dirFlag, norm.Interface)
	if bpf != "" {
		cmd += " '" + bpf + "'"
	}
	return cmd, nil
}

// BuildRemoteExecCommand constructs the capture command executed over `SSHSession.ExecStream` or local `sh -c`:
//   - On POSIX targets (`linux`/`darwin`), runs `tcpdump` streaming raw libpcap (`-U -w -`).
//   - On Windows targets (`TargetOS == "windows"`), runs `cmd.exe /d /s /c ...` probing Wireshark `dumpcap.exe`
//     or `tshark.exe` (`-P`/`-F pcap` `-w -`) so 8-bit binary libpcap frames stream cleanly without PowerShell stdout encoding corruption.
func BuildRemoteExecCommand(opts CaptureOptions) (string, error) {
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		return "", err
	}
	bpf, err := BuildBPFExpression(norm)
	if err != nil {
		return "", err
	}

	countFlag := ""
	if !norm.UnlimitedPackets && norm.MaxPackets > 0 {
		countFlag = fmt.Sprintf(" -c %d", norm.MaxPackets)
	}
	promiscFlag := ""
	if norm.NoPromisc {
		promiscFlag = " -p"
	}
	bufFlag := ""
	dcBufFlag := ""
	if norm.BufferSizeKB > 0 {
		bufFlag = fmt.Sprintf(" -B %d", norm.BufferSizeKB)
		dcBufFlag = fmt.Sprintf(" -B %d", (norm.BufferSizeKB+1023)/1024)
	}
	dirFlag := ""
	if norm.Direction == "in" || norm.Direction == "out" {
		dirFlag = " -Q " + norm.Direction
	}

	if norm.TargetOS == "windows" {
		iface := resolveWindowsCaptureIface(norm.Interface)
		qIface := iface
		if strings.Contains(qIface, " ") {
			qIface = `"` + qIface + `"`
		}
		bpfArg := ""
		if bpf != "" {
			bpfArg = fmt.Sprintf(` -f "%s"`, bpf)
		}
		dcDurFlag := ""
		if norm.DurationSec > 0 {
			dcDurFlag = fmt.Sprintf(" -a duration:%d", norm.DurationSec)
		}
		dcTail := fmt.Sprintf(`-P -q -i %s -s %d%s%s%s%s%s -w -`, qIface, norm.SnapLen, promiscFlag, countFlag, dcDurFlag, dcBufFlag, bpfArg)
		tsTail := fmt.Sprintf(`-F pcap -q -l -i %s -s %d%s%s%s%s%s -w -`, qIface, norm.SnapLen, promiscFlag, countFlag, dcDurFlag, dcBufFlag, bpfArg)
		pktmonTail, _ := BuildWindowsPktmonShellCommand(norm)
		inner := fmt.Sprintf(
			`if exist "%%ProgramFiles%%\Wireshark\dumpcap.exe" ("%%ProgramFiles%%\Wireshark\dumpcap.exe" %s) else (if exist "%%ProgramFiles(x86)%%\Wireshark\dumpcap.exe" ("%%ProgramFiles(x86)%%\Wireshark\dumpcap.exe" %s) else (where dumpcap.exe >nul 2>nul && (dumpcap.exe %s) || (if exist "%%ProgramFiles%%\Wireshark\tshark.exe" ("%%ProgramFiles%%\Wireshark\tshark.exe" %s) else (where tshark.exe >nul 2>nul && (tshark.exe %s) || (where pktmon.exe >nul 2>nul && (%s) || (echo %s 1>&2 & exit /b 127))))))`,
			dcTail, dcTail, dcTail, tsTail, tsTail, pktmonTail, WindowsPCAPToolMissingSentinel,
		)
		return `cmd.exe /d /s /c "` + inner + `"`, nil
	}

	elevHelper := ""
	execPfx := "exec "
	if norm.UseSudo {
		if norm.HasSudoPass {
			elevHelper = `_myterm_elev() { if [ "$(id -u 2>/dev/null)" = "0" ]; then exec "$@"; elif command -v sudo >/dev/null 2>&1; then exec sudo -S -p '' "$@"; elif command -v doas >/dev/null 2>&1; then exec doas "$@"; else exec "$@"; fi }; `
		} else {
			elevHelper = `_myterm_elev() { if [ "$(id -u 2>/dev/null)" = "0" ]; then exec "$@"; elif command -v sudo >/dev/null 2>&1; then exec sudo -n "$@"; elif command -v doas >/dev/null 2>&1; then exec doas -n "$@"; else exec "$@"; fi }; `
		}
		execPfx = "_myterm_elev "
	}

	modeFlags := "-l"
	if norm.BinaryPCAP {
		modeFlags = "-U -w -"
	}
	if !norm.ResolveNames {
		modeFlags = "-nn " + modeFlags
	}
	bpfTail := ""
	dcBpf := ""
	if bpf != "" {
		bpfTail = " '" + bpf + "'"
		dcBpf = " -f '" + bpf + "'"
	}

	timeoutHelper := ""
	tcpExecPfx := execPfx
	dcDurFlag := ""
	if norm.DurationSec > 0 {
		dcDurFlag = fmt.Sprintf(" -a duration:%d", norm.DurationSec)
		timeoutHelper = fmt.Sprintf(`_myterm_timeout() { if command -v timeout >/dev/null 2>&1; then exec timeout %d "$@"; else exec "$@"; fi }; `, norm.DurationSec)
		if execPfx == "exec " {
			tcpExecPfx = "_myterm_timeout "
		} else {
			tcpExecPfx = "_myterm_timeout " + execPfx
		}
	}

	pathInit := `PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/sbin:/opt/homebrew/bin:/run/current-system/sw/bin"; `
	tcpdumpCall := fmt.Sprintf(`%s"$TCPDUMP_BIN" %s -s %d%s%s%s%s -i %s%s`, tcpExecPfx, modeFlags, norm.SnapLen, promiscFlag, countFlag, bufFlag, dirFlag, norm.Interface, bpfTail)
	if norm.BinaryPCAP {
		dumpcapCall := fmt.Sprintf(`%s"$DUMPCAP_BIN" -P -q -i %s -s %d%s%s%s%s%s -w -`, execPfx, norm.Interface, norm.SnapLen, promiscFlag, countFlag, dcDurFlag, dcBufFlag, dcBpf)
		tsharkCall := fmt.Sprintf(`%s"$TSHARK_BIN" -F pcap -q -l -i %s -s %d%s%s%s%s%s -w -`, execPfx, norm.Interface, norm.SnapLen, promiscFlag, countFlag, dcDurFlag, dcBufFlag, dcBpf)
		return pathInit + elevHelper + timeoutHelper +
			`if TCPDUMP_BIN=$(command -v tcpdump 2>/dev/null); then ` + tcpdumpCall +
			`; elif DUMPCAP_BIN=$(command -v dumpcap 2>/dev/null); then ` + dumpcapCall +
			`; elif TSHARK_BIN=$(command -v tshark 2>/dev/null); then ` + tsharkCall +
			`; else TCPDUMP_BIN=/usr/sbin/tcpdump; ` + tcpdumpCall + `; fi`, nil
	}
	return pathInit + elevHelper + timeoutHelper + `TCPDUMP_BIN=$(command -v tcpdump 2>/dev/null || echo /usr/sbin/tcpdump); ` + tcpdumpCall, nil
}

// PktmonLineMeta holds metadata extracted from Windows pktmon real-time header lines
// ("HH:MM:SS.nnnnnnnnn, PktGroupId ..., Direction Rx , ..., OriginalSize 60, LoggedSize 60")
// so the paired payload line inherits exact wire length and direction without emitting a bogus OTHER row.
type PktmonLineMeta struct {
	Direction    string
	OriginalSize int
}

// ParsePktmonMetaLine parses a pktmon real-time metadata header line if present.
func ParsePktmonMetaLine(raw string) (PktmonLineMeta, bool) {
	if !strings.Contains(raw, "PktGroupId ") {
		return PktmonLineMeta{}, false
	}
	var meta PktmonLineMeta
	for _, part := range strings.Split(raw, ",") {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "direction":
			meta.Direction = fields[1]
		case "originalsize":
			if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
				meta.OriginalSize = n
			}
		}
	}
	return meta, true
}

// ParseLine parses one line of `tcpdump -nn -l` stdout into a structured DiagPacketRow,
// synthesizing fallback protocol layers and synthetic PCAP frame bytes so text-only captures also work in the dissector and PCAP exporter.
func ParseLine(seq uint64, raw string) (DiagPacketRow, bool) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return DiagPacketRow{}, false
	}
	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "tcpdump:") ||
		strings.HasSuffix(lower, "packets captured") ||
		strings.Contains(lower, "packets received by filter") ||
		strings.Contains(lower, "packets dropped by kernel") ||
		strings.HasPrefix(lower, "listening on ") ||
		strings.Contains(lower, "pktgroupid ") ||
		strings.HasPrefix(lower, "processing ") ||
		strings.HasPrefix(lower, "logger ") ||
		strings.HasPrefix(lower, "packet monitor") ||
		strings.HasPrefix(lower, "all filters") ||
		strings.HasPrefix(lower, "active filters") {
		return DiagPacketRow{}, false
	}

	tokens := strings.Fields(line)
	if len(tokens) < 3 {
		return DiagPacketRow{}, false
	}

	// Support Windows pktmon real-time Ethernet/IP lines:
	//   "AA-BB-CC-DD-EE-FF > 11-22-33-44-55-66, ethertype IPv4 (0x0800), length 74: 192.168.1.50.53124 > 10.0.0.8.443: Flags [S], ..."
	if strings.Contains(lower, "ethertype ") {
		if row, ok := parsePktmonEthernetLine(seq, line); ok {
			return row, true
		}
	}

	idx := 0
	timeText := tokens[0]
	if !looksLikeTimestamp(timeText) {
		return DiagPacketRow{}, false
	}
	ts := parseTimestampToken(timeText)
	idx++

	iface := ""
	if idx+2 < len(tokens) && (tokens[idx+1] == "In" || tokens[idx+1] == "Out" || tokens[idx+1] == "B" || tokens[idx+1] == "P") {
		iface = tokens[idx]
		idx += 2
	}

	proto := "OTHER"
	if idx < len(tokens) {
		switch strings.ToUpper(tokens[idx]) {
		case "IP":
			proto = "IPv4"
			idx++
		case "IP6":
			proto = "IPv6"
			idx++
		case "ARP,", "ARP":
			proto = "ARP"
			idx++
		}
	}

	var src, dst, summary string
	gtIdx := -1
	for i := idx; i+1 < len(tokens); i++ {
		if tokens[i] == ">" && i > idx {
			gtIdx = i
			break
		}
	}
	if gtIdx > 0 && gtIdx+1 < len(tokens) {
		src = normalizeEndpointPort(tokens[gtIdx-1])
		rawDst := strings.TrimSuffix(tokens[gtIdx+1], ":")
		dst = normalizeEndpointPort(rawDst)
		if gtIdx+2 < len(tokens) {
			summary = strings.Join(tokens[gtIdx+2:], " ")
		}
	} else if idx < len(tokens) {
		summary = strings.Join(tokens[idx:], " ")
		if proto == "ARP" {
			src, dst = extractARPEndpoints(summary)
		}
	}

	sumUpper := strings.ToUpper(summary)
	l4Proto := proto
	switch {
	case strings.Contains(summary, "Flags [") || strings.HasPrefix(sumUpper, "TCP"):
		proto = "TCP"
		l4Proto = "TCP"
	case strings.Contains(sumUpper, "UDP") || strings.Contains(summary, "domain"):
		proto = "UDP"
		l4Proto = "UDP"
	case strings.Contains(sumUpper, "ICMP6"):
		proto = "ICMPv6"
		l4Proto = "ICMPv6"
	case strings.Contains(sumUpper, "ICMP"):
		proto = "ICMP"
		l4Proto = "ICMP"
	}

	srcIP, srcPort := splitHostAndOptionalPort(src)
	dstIP, dstPort := splitHostAndOptionalPort(dst)
	pktLen := extractTrailingLength(summary)
	tcpFlags := parseTextTCPFlags(summary)

	row := DiagPacketRow{
		Seq:       seq,
		Timestamp: ts,
		TimeText:  timeText,
		Interface: iface,
		LinkType:  LinkTypeEthernet,
		Proto:     proto,
		L4Proto:   l4Proto,
		Source:    src,
		Dest:      dst,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   srcPort,
		DstPort:   dstPort,
		Summary:   summary,
		Length:    pktLen,
		WireLen:   pktLen,
		CapLen:    pktLen,
		RawLine:   line,
		StreamID:  -1,
		TCPFlags:  tcpFlags,
	}
	if tcpFlags&TCPFlagRST != 0 {
		row.ExpertSeverity = "error"
		row.ExpertNote = "[TCP RST]"
	}
	synthBytes := synthesizeEthernetFrameFromRow(row)
	if len(synthBytes) > 0 {
		row.RawBytes = synthBytes
		row.CapLen = len(synthBytes)
		if row.WireLen < row.CapLen {
			row.WireLen = row.CapLen
		}
	}
	row.Layers = buildFallbackLayersForTextRow(row)
	return row, true
}

// ExportCSV serializes captured diagnostic packet rows to standard RFC 4180 CSV bytes.
func ExportCSV(rows []DiagPacketRow) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"seq", "timestamp", "rel_sec", "interface", "protocol", "source", "destination", "length", "stream_id", "expert", "summary"}); err != nil {
		return nil, err
	}
	for _, r := range rows {
		rec := []string{
			strconv.FormatUint(r.Seq, 10),
			r.TimeText,
			fmt.Sprintf("%.6f", r.RelSec),
			r.Interface,
			r.Proto,
			r.Source,
			r.Dest,
			strconv.Itoa(r.Length),
			strconv.Itoa(r.StreamID),
			r.ExpertNote,
			r.Summary,
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FormatPlainReport renders a concise human-readable text report suitable for clipboard sharing.
func FormatPlainReport(targetLabel, displayCmd string, rows []DiagPacketRow) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# myterm Packet Capture & Protocol Analysis Report (%s)\n", time.Now().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("# Target : %s\n", targetLabel))
	sb.WriteString(fmt.Sprintf("# Command: %s\n", displayCmd))
	sb.WriteString(fmt.Sprintf("# Packets: %d\n\n", len(rows)))
	for _, r := range rows {
		exp := ""
		if r.ExpertNote != "" {
			exp = r.ExpertNote + " "
		}
		if r.Source != "" || r.Dest != "" {
			sb.WriteString(fmt.Sprintf("#%-4d %-15s %-7s %-22s -> %-22s (%d B) %s%s\n",
				r.Seq, r.TimeText, r.Proto, r.Source, r.Dest, r.Length, exp, r.Summary))
		} else {
			sb.WriteString(fmt.Sprintf("#%-4d %-15s %-7s %s%s\n", r.Seq, r.TimeText, r.Proto, exp, r.Summary))
		}
	}
	return sb.String()
}

func isSafeWindowsInterface(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' ||
			c == ' ' || c == '\\' || c == '{' || c == '}'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeIdentifier(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeHostname(s string) bool {
	if len(s) == 0 || len(s) > 128 || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeBPFExpression(expr string) bool {
	if len(expr) == 0 || len(expr) > 256 {
		return false
	}
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == ' ' || c == '\t' ||
			c == '.' || c == ':' || c == '/' || c == '-' || c == '_' ||
			c == '(' || c == ')' || c == '[' || c == ']' ||
			c == '=' || c == '!' || c == '<' || c == '>' ||
			c == '&' || c == '|' || c == '+' || c == '*'
		if !ok {
			return false
		}
	}
	return true
}

func looksLikeTimestamp(tok string) bool {
	if len(tok) >= 8 && tok[2] == ':' && tok[5] == ':' {
		return tok[0] >= '0' && tok[0] <= '9'
	}
	dot := strings.IndexByte(tok, '.')
	if dot >= 8 {
		for i := 0; i < dot; i++ {
			if tok[i] < '0' || tok[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func parseTimestampToken(tok string) time.Time {
	now := time.Now()
	if len(tok) >= 8 && tok[2] == ':' && tok[5] == ':' {
		if t, err := time.Parse("15:04:05.999999999", tok); err == nil {
			return time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), now.Location())
		}
	}
	if dot := strings.IndexByte(tok, '.'); dot >= 8 {
		sec, err1 := strconv.ParseInt(tok[:dot], 10, 64)
		fracStr := tok[dot+1:]
		for len(fracStr) < 9 {
			fracStr += "0"
		}
		if len(fracStr) > 9 {
			fracStr = fracStr[:9]
		}
		nsec, err2 := strconv.ParseInt(fracStr, 10, 64)
		if err1 == nil && err2 == nil {
			return time.Unix(sec, nsec)
		}
	}
	return now
}

func normalizeEndpointPort(ep string) string {
	lastDot := strings.LastIndexByte(ep, '.')
	if lastDot <= 0 || lastDot == len(ep)-1 {
		return ep
	}
	portStr := ep[lastDot+1:]
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return ep
	}
	hostPart := ep[:lastDot]
	if strings.Count(hostPart, ".") == 3 || strings.Contains(hostPart, ":") {
		return net.JoinHostPort(hostPart, portStr)
	}
	return ep
}

func splitHostAndOptionalPort(ep string) (string, int) {
	if ep == "" {
		return "", 0
	}
	if h, pStr, err := net.SplitHostPort(ep); err == nil {
		p, _ := strconv.Atoi(pStr)
		return strings.Trim(h, "[]"), p
	}
	return ep, 0
}

func parseTextTCPFlags(summary string) uint8 {
	idx := strings.Index(summary, "Flags [")
	if idx < 0 {
		return 0
	}
	rest := summary[idx+len("Flags ["):]
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return 0
	}
	fl := rest[:end]
	var mask uint8
	if strings.Contains(fl, "S") {
		mask |= TCPFlagSYN
	}
	if strings.Contains(fl, "F") {
		mask |= TCPFlagFIN
	}
	if strings.Contains(fl, "R") {
		mask |= TCPFlagRST
	}
	if strings.Contains(fl, "P") {
		mask |= TCPFlagPSH
	}
	if strings.Contains(fl, ".") || strings.Contains(fl, "A") {
		mask |= TCPFlagACK
	}
	if strings.Contains(fl, "U") {
		mask |= TCPFlagURG
	}
	return mask
}

func extractARPEndpoints(summary string) (string, string) {
	if idx := strings.Index(summary, "who-has "); idx >= 0 {
		rest := summary[idx+len("who-has "):]
		fields := strings.Fields(rest)
		if len(fields) >= 3 && fields[1] == "tell" {
			return strings.TrimRight(fields[2], ","), strings.TrimRight(fields[0], ",")
		}
	}
	return "", ""
}

func extractTrailingLength(summary string) int {
	idx := strings.LastIndex(summary, "length ")
	if idx < 0 {
		return 0
	}
	rest := summary[idx+len("length "):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	v, _ := strconv.Atoi(rest[:end])
	return v
}

func parsePktmonEthernetLine(seq uint64, line string) (DiagPacketRow, bool) {
	lower := strings.ToLower(line)
	etIdx := strings.Index(lower, "ethertype ")
	if etIdx < 0 {
		return DiagPacketRow{}, false
	}
	var srcMAC, dstMAC string
	macPrefix := strings.TrimSpace(line[:etIdx])
	macPrefix = strings.TrimRight(macPrefix, ", ")
	if parts := strings.Split(macPrefix, ">"); len(parts) == 2 {
		sMac := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(parts[0])), "-", ":")
		dMac := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(parts[1])), "-", ":")
		if strings.Count(sMac, ":") == 5 {
			srcMAC = sMac
		}
		if strings.Count(dMac, ":") == 5 {
			dstMAC = dMac
		}
	}
	rest := line[etIdx:]
	colonIdx := strings.Index(rest, ": ")
	if colonIdx < 0 {
		return DiagPacketRow{}, false
	}
	hdrMeta := rest[:colonIdx]
	payloadPart := strings.TrimSpace(rest[colonIdx+2:])
	wireLen := extractTrailingLength(hdrMeta)

	protoTok := "IP"
	lowHdr := strings.ToLower(hdrMeta)
	if strings.Contains(lowHdr, "ipv6") || strings.Contains(lowHdr, "0x86dd") {
		protoTok = "IP6"
	} else if strings.Contains(lowHdr, "arp") || strings.Contains(lowHdr, "0x0806") {
		protoTok = "ARP,"
	}
	now := time.Now()
	synthetic := fmt.Sprintf("%s %s %s", now.Format("15:04:05.000000"), protoTok, payloadPart)
	row, ok := ParseLine(seq, synthetic)
	if !ok {
		return DiagPacketRow{}, false
	}
	row.RawLine = line
	row.SrcMAC = srcMAC
	row.DstMAC = dstMAC
	if wireLen > row.Length {
		row.Length = wireLen
		row.WireLen = wireLen
	}
	return row, true
}
