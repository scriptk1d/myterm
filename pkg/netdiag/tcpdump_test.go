package netdiag_test

import (
	"strings"
	"testing"

	"myterm/pkg/netdiag"
)

func TestTcpdumpValidationCommandBuilderAndLineParser(t *testing.T) {
	// 1. Reject shell-injection characters strictly
	_, err := netdiag.BuildRemoteExecCommand(netdiag.CaptureOptions{
		Interface: "eth0; whoami",
	})
	if err == nil {
		t.Fatal("expected invalid interface with semicolon to be rejected")
	}
	_, err = netdiag.BuildRemoteExecCommand(netdiag.CaptureOptions{
		Interface: "eth0",
		Host:      "10.0.0.1$(id)",
	})
	if err == nil {
		t.Fatal("expected invalid host with command substitution to be rejected")
	}

	// 2. Valid bounded command with automatic SSH port exclusion & header-only -s 96
	cmd, err := netdiag.BuildRemoteExecCommand(netdiag.CaptureOptions{
		Interface:      "any",
		Proto:          "tcp",
		Host:           "10.10.0.5",
		Port:           443,
		ExcludeSSHPort: 22,
		MaxPackets:     100,
	})
	if err != nil {
		t.Fatalf("BuildRemoteExecCommand: %v", err)
	}
	if !strings.Contains(cmd, "-nn -l -s 96 -c 100 -i any") ||
		!strings.Contains(cmd, "'tcp and host 10.10.0.5 and port 443 and not port 22'") {
		t.Fatalf("unexpected generated command: %s", cmd)
	}

	// 3. Parse standard Linux tcpdump lines (both classic & libpcap -i any format)
	r1, ok := netdiag.ParseLine(1, "14:22:09.418201 eth0  In  IP 192.168.1.50.53124 > 10.0.0.8.443: Flags [S], seq 2918273, win 64240, length 0")
	if !ok || r1.Proto != "TCP" || r1.Interface != "eth0" || r1.Source != "192.168.1.50:53124" || r1.Dest != "10.0.0.8:443" {
		t.Fatalf("unexpected parsed TCP row: ok=%v row=%+v", ok, r1)
	}

	r2, ok := netdiag.ParseLine(2, "14:22:10.002100 IP 10.0.0.8 > 192.168.1.50: ICMP echo reply, id 99, seq 1, length 64")
	if !ok || r2.Proto != "ICMP" || r2.Length != 64 {
		t.Fatalf("unexpected parsed ICMP row: ok=%v row=%+v", ok, r2)
	}

	if _, banner := netdiag.ParseLine(3, "100 packets captured"); banner {
		t.Fatal("expected summary footer line to be ignored")
	}

	csvBytes, err := netdiag.ExportCSV([]netdiag.DiagPacketRow{r1, r2})
	if err != nil || !strings.Contains(string(csvBytes), "192.168.1.50:53124") {
		t.Fatalf("ExportCSV failed: err=%v csv=%s", err, string(csvBytes))
	}
}

func TestTcpdumpUnlimitedAndExtendedCaptureOptions(t *testing.T) {
	// Unlimited packets omits -c; supports -p, -B, -Q in, ResolveNames, and TLS handshake BPF
	disp, err := netdiag.BuildDisplayCommand(netdiag.CaptureOptions{
		Interface:        "eth0",
		Proto:            "ip6",
		UnlimitedPackets: true,
		NoPromisc:        true,
		ResolveNames:     true,
		BufferSizeKB:     16384,
		Direction:        "in",
		SnapLen:          65535,
		BinaryPCAP:       true,
		CustomBPF:        "tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16",
	})
	if err != nil {
		t.Fatalf("BuildDisplayCommand extended failed: %v", err)
	}
	if strings.Contains(disp, " -c ") {
		t.Fatalf("expected UnlimitedPackets to omit -c flag, got: %s", disp)
	}
	for _, want := range []string{"-U -w -", "-s 65535", "-p", "-B 16384", "-Q in", "-i eth0", "ip6 and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)"} {
		if !strings.Contains(disp, want) {
			t.Fatalf("expected %q in display command, got: %s", want, disp)
		}
	}
	if strings.Contains(disp, "-nn") {
		t.Fatalf("expected ResolveNames=true to omit -nn, got: %s", disp)
	}

	// Windows dumpcap unlimited packets + buffer MiB conversion
	winArgs, err := netdiag.BuildWindowsCaptureArgs("dumpcap", netdiag.CaptureOptions{
		Interface:        "Ethernet",
		UnlimitedPackets: true,
		NoPromisc:        true,
		BufferSizeKB:     4096,
		SnapLen:          65535,
	})
	if err != nil {
		t.Fatalf("BuildWindowsCaptureArgs failed: %v", err)
	}
	joined := strings.Join(winArgs, " ")
	if strings.Contains(joined, " -c ") || !strings.Contains(joined, "-p") || !strings.Contains(joined, "-B 4") {
		t.Fatalf("unexpected Windows dumpcap args: %s", joined)
	}
}

func TestWindowsPktmonCommandAndRealtimeLineParser(t *testing.T) {
	cmdStr, err := netdiag.BuildWindowsPktmonShellCommand(netdiag.CaptureOptions{
		Interface: "15",
		Proto:     "tcp",
		Host:      "10.0.0.8",
		Port:      443,
		SnapLen:   65535,
	})
	if err != nil {
		t.Fatalf("BuildWindowsPktmonShellCommand failed: %v", err)
	}
	for _, want := range []string{"pktmon stop", "pktmon filter remove", "pktmon filter add myterm_cap -t TCP -i 10.0.0.8 -p 443", "pktmon start --capture --pkt-size 0 --log-mode real-time --comp 15"} {
		if !strings.Contains(cmdStr, want) {
			t.Fatalf("expected %q in pktmon command, got: %s", want, cmdStr)
		}
	}

	remoteWin, err := netdiag.BuildRemoteExecCommand(netdiag.CaptureOptions{
		TargetOS:   "windows",
		Interface:  "any",
		Proto:      "tcp",
		Port:       443,
		SnapLen:    65535,
		MaxPackets: 100,
	})
	if err != nil || !strings.Contains(remoteWin, "pktmon.exe") {
		t.Fatalf("expected Windows remote command to include pktmon.exe fallback, err=%v cmd=%s", err, remoteWin)
	}

	row, ok := netdiag.ParseLine(1, "AA-BB-CC-DD-EE-FF > 11-22-33-44-55-66, ethertype IPv4 (0x0800), length 74: 192.168.1.50.53124 > 10.0.0.8.443: Flags [S], seq 2918273, win 64240, length 0")
	if !ok {
		t.Fatal("expected ParseLine to parse Windows pktmon real-time Ethernet line")
	}
	if row.Proto != "TCP" || row.SrcMAC != "aa:bb:cc:dd:ee:ff" || row.DstMAC != "11:22:33:44:55:66" || row.Source != "192.168.1.50:53124" || row.Dest != "10.0.0.8:443" || row.Length != 74 {
		t.Fatalf("unexpected parsed pktmon row: %+v", row)
	}
}

func TestDisc37ICMP6NoExcludeSSHAndDurationTimeoutFlags(t *testing.T) {
	// P1-2: icmp6 must NOT append "not port <sshPort>"
	bpf, err := netdiag.BuildBPFExpression(netdiag.CaptureOptions{Proto: "icmp6", ExcludeSSHPort: 22})
	if err != nil {
		t.Fatalf("netdiag.BuildBPFExpression icmp6: %v", err)
	}
	if bpf != "icmp6" {
		t.Fatalf("expected icmp6 without port exclusion, got %q", bpf)
	}

	// P1-4: DurationSec must be reflected in DisplayCommand, RemoteExecCommand, and Windows dumpcap/tshark args
	posixOpts := netdiag.CaptureOptions{
		Interface:        "any",
		UnlimitedPackets: true,
		DurationSec:      60,
		UseSudo:          true,
		BinaryPCAP:       true,
	}
	disp, err := netdiag.BuildDisplayCommand(posixOpts)
	if err != nil {
		t.Fatalf("netdiag.BuildDisplayCommand: %v", err)
	}
	if !strings.Contains(disp, "sudo timeout 60 tcpdump") {
		t.Fatalf("expected timeout 60 in display command, got %q", disp)
	}
	rem, err := netdiag.BuildRemoteExecCommand(posixOpts)
	if err != nil {
		t.Fatalf("netdiag.BuildRemoteExecCommand: %v", err)
	}
	if !strings.Contains(rem, "_MT_TO=\"timeout 60\"") || !strings.Contains(rem, "timeout 60") || !strings.Contains(rem, "-a duration:60") {
		t.Fatalf("expected POSIX timeout wrapper and dumpcap/tshark duration flag in remote command, got %q", rem)
	}

	winOpts := netdiag.CaptureOptions{
		TargetOS:         "windows",
		Interface:        "1",
		UnlimitedPackets: true,
		DurationSec:      45,
	}
	winDisp, err := netdiag.BuildDisplayCommand(winOpts)
	if err != nil {
		t.Fatalf("netdiag.BuildDisplayCommand windows: %v", err)
	}
	if !strings.Contains(winDisp, "-a duration:45") {
		t.Fatalf("expected -a duration:45 in Windows display command, got %q", winDisp)
	}
	for _, kind := range []string{"dumpcap", "tshark"} {
		args, err := netdiag.BuildWindowsCaptureArgs(kind, winOpts)
		if err != nil {
			t.Fatalf("netdiag.BuildWindowsCaptureArgs(%s): %v", kind, err)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-a duration:45") {
			t.Fatalf("expected -a duration:45 in %s args, got %q", kind, joined)
		}
	}
}

func TestPktmonTwoLineRecordPairingNoBogusOtherRows(t *testing.T) {
	stream := strings.Join([]string{
		"Processing...",
		"03:52:45.089421900, PktGroupId 15287, PktNumber 1, Appearance 1, Direction Rx , Type Ethernet , Component 9, Edge 1, Filter 0, OriginalSize 60, LoggedSize 60",
		"    19:52:44.965758 10.192.168.1.55504 > 10.192.168.134.22: Flags [.], ack 458911697, win 12944, length 0",
		"03:52:45.089970000, PktGroupId 844424930135633, PktNumber 1, Appearance 1, Direction Tx , Type Ethernet , Component 9, Edge 1, Filter 0, OriginalSize 1514, LoggedSize 128",
		"    19:52:44.965771 10.192.168.134.22 > 10.192.168.1.55504: Flags [.], seq 458911697:458911697+1460, ack 3219589243, win 8210, length 1460",
	}, "\n")

	var rows []netdiag.DiagPacketRow
	_, err := netdiag.ReadCaptureStream(strings.NewReader(stream), func(r netdiag.DiagPacketRow) {
		rows = append(rows, r)
	})
	if err != nil {
		t.Fatalf("ReadCaptureStream: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected exactly 2 paired TCP rows (zero bogus PktGroupId OTHER rows), got %d: %+v", len(rows), rows)
	}
	if rows[0].Proto != "TCP" || rows[0].Length != 60 || !strings.HasPrefix(rows[0].Summary, "[Rx] ") {
		t.Fatalf("expected row[0] to inherit [Rx] and OriginalSize 60, got %+v", rows[0])
	}
	if rows[1].Proto != "TCP" || !strings.HasPrefix(rows[1].Summary, "[Tx] ") {
		t.Fatalf("expected row[1] to inherit [Tx], got %+v", rows[1])
	}
}

func TestDisc38SudoWithDurationPlacesTimeoutInsideElevation(t *testing.T) {
	opts := netdiag.CaptureOptions{
		Interface:   "eth0",
		UseSudo:     true,
		DurationSec: 45,
		BinaryPCAP:  true,
	}
	disp, err := netdiag.BuildDisplayCommand(opts)
	if err != nil {
		t.Fatalf("BuildDisplayCommand failed: %v", err)
	}
	if !strings.Contains(disp, "sudo timeout 45 tcpdump") {
		t.Fatalf("expected timeout inside sudo in display command, got: %s", disp)
	}
	execCmd, err := netdiag.BuildRemoteExecCommand(opts)
	if err != nil {
		t.Fatalf("BuildRemoteExecCommand failed: %v", err)
	}
	if strings.Contains(execCmd, "_myterm_timeout _myterm_elev") {
		t.Fatalf("must never pass shell function _myterm_elev to external timeout binary: %s", execCmd)
	}
	if !strings.Contains(execCmd, `_myterm_elev $_MT_TO "$TCPDUMP_BIN"`) {
		t.Fatalf("expected _myterm_elev wrapping $_MT_TO, got: %s", execCmd)
	}
}
