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
