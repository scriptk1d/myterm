// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file darwin_bsd_test.go
 * @brief Comprehensive macOS (Darwin) and FreeBSD/BSD telemetry parsing tests covering
 *        BSD `ifconfig -a` hex netmasks, `netstat -ibn` live throughput counters,
 *        4/5-column `netstat -rn` routes & abbreviated prefixes, zero-padded `arp -an` MACs,
 *        dot-separated `netstat -anv` TCP/UDP/dual-stack sockets (multi-word proc:pid + ps),
 *        `lo0` loopback attribution, FreeBSD `sockstat -46`, and Darwin BPF capture preflight.
 * @ingroup nettopo
 */
package nettopo

import (
	"strings"
	"testing"
	"time"
)

func TestDarwinFullProbeParsingRoutesSocketsThroughputAndTree(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Second)

	makeDarwinProbe := func(en0Rx, en0Tx uint64) string {
		return strings.Join([]string{
			markerMeta,
			"HOST=macbook-northeast-03",
			"USER=u",
			"UID=501",
			"OS=Darwin",
			"SSH_CONN=",
			markerAddr,
			strings.Join([]string{
				"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384",
				"\tinet 127.0.0.1 netmask 0xff000000",
				"\tinet6 ::1 prefixlen 128",
				"\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1",
				"gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280",
				"stf0: flags=0<> mtu 1280",
				"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
				"\tether 60:3e:5f:1a:6e:12",
				"\tinet6 fe80::1c2b:3a4d:5e6f:7081%en0 prefixlen 64 secured scopeid 0xe",
				"\tinet 192.168.10.6 netmask 0xffffff00 broadcast 192.168.10.255",
				"\tstatus: active",
				"en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
				"\tether 60:3e:5f:1a:6e:13",
				"\tstatus: inactive",
				"utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000",
				"\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000",
			}, "\n"),
			markerIfStat,
			strings.Join([]string{
				"Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll",
				"lo0        16384 <Link#1>                         12400     0    4194304    12400     0    4194304     0",
				"en0        1500  <Link#14>   60:3e:5f:1a:6e:12   850120     0  " + itoaU64(en0Rx) + "   412300     0   " + itoaU64(en0Tx) + "     0",
				"utun3      9000  <Link#20>                        42000     0   18200000    31000     0    9100000     0",
			}, "\n"),
			markerRoute4,
			strings.Join([]string{
				"Routing tables",
				"",
				"Internet:",
				"Destination        Gateway            Flags               Netif Expire",
				"default            192.168.10.1       UGScg                 en0",
				"127                127.0.0.1          UCS                   lo0",
				"127.0.0.1          127.0.0.1          UH                    lo0",
				"169.254            link#14            UCS                   en0      !",
				"192.168.10         link#14            UCS                   en0      !",
				"192.168.10.1/32    link#14            UCS                   en0      !",
				"192.168.10.1       aa:bb:cc:1:2:3     UHLWIir               en0   1184",
				"198.18/15          198.18.0.1         UGSc                utun3",
			}, "\n"),
			markerRoute6,
			strings.Join([]string{
				"Internet6:",
				"Destination                             Gateway                         Flags         Netif Expire",
				"default                                 fe80::1%en0                     UGcg            en0",
				"::1                                     ::1                             UHL             lo0",
				"fe80::%en0/64                           link#14                         UCI             en0",
			}, "\n"),
			markerNeigh,
			strings.Join([]string{
				"? (192.168.10.1) at aa:bb:cc:1:2:3 on en0 ifscope [ethernet]",
				"? (192.168.10.88) at (incomplete) on en0 ifscope [ethernet]",
			}, "\n"),
			markerSS,
			strings.Join([]string{
				"Active Internet connections (including servers)",
				"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat    pid   epid  state    options",
				"tcp4       0      0  192.168.10.6.54321     1.1.1.1.443            ESTABLISHED  131072 131072  Google Chrome He:4821      0 0x0102 0x00000020",
				"tcp4       0      0  192.168.10.6.54322     192.168.10.25.22       ESTABLISHED  131072 131072  5120           0 0x0102 0x00000020",
				"tcp4       0      0  198.18.0.1.58100       198.18.0.2.443         ESTABLISHED  131072 131072  sing-box:6200   0 0x0102 0x00000020",
				"tcp4       0      0  127.0.0.1.59200        127.0.0.1.6379         ESTABLISHED  131072 131072  myterm:7300     0 0x0102 0x00000020",
				"tcp4       0      0  *.22                   *.*                    LISTEN       131072 131072  launchd:1       0 0x0100 0x00000006",
				"tcp4       0      0  127.0.0.1.6379         *.*                    LISTEN       131072 131072  redis-server:810 0 0x0100 0x00000004",
				"tcp46      0      0  *.8080                 *.*                    LISTEN       131072 131072  bun:9100        0 0x0100 0x00000004",
				"tcp6       0      0  2408:8000::10.55100    2606:4700:4700::1111.443 ESTABLISHED 131072 131072 curl:9200       0 0x0102 0x00000020",
				"Active Internet connections (including servers)",
				"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat    pid   epid  state    options",
				"udp4       0      0  *.5353                 *.*                                 786896   9216  mDNSResponder:412 0 0x0000 0x00000004",
				"udp6       0      0  fe80::1%en0.5353       *.*                                 786896   9216  mDNSResponder:412 0 0x0000 0x00000004",
			}, "\n"),
			markerPS,
			strings.Join([]string{
				"    1 /sbin/launchd",
				"  412 /usr/sbin/mDNSResponder",
				"  810 /opt/homebrew/bin/redis-server",
				" 4821 /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
				" 5120 /usr/bin/ssh",
				" 6200 /opt/homebrew/bin/sing-box",
				" 7300 /Applications/myterm.app/Contents/MacOS/myterm",
			}, "\n"),
			markerPreflight,
			"TCPDUMP=/usr/sbin/tcpdump",
			"TDVER=tcpdump version 4.99.4 -- Apple version 141",
			"GROUPS=staff everyone admin",
			"HAS_SUDO=1",
			"SUDO_NOPASS=0",
			"NNP=0",
			"DISTRO=Darwin",
			markerEnd,
		}, "\n")
	}

	snap0 := ParseProbeOutput(makeDarwinProbe(100_000_000, 50_000_000), "127.0.0.1", nil, t0)
	snap := ParseProbeOutput(makeDarwinProbe(102_000_000, 51_000_000), "127.0.0.1", &snap0, t1)

	if snap.OSFamily != "darwin" {
		t.Fatalf("expected OSFamily=darwin, got %q", snap.OSFamily)
	}
	if snap.PartialTelemetry {
		t.Fatal("expected PartialTelemetry=false on Darwin native ifconfig/netstat snapshot")
	}

	// Verify NICs: hex netmask 0xffffff00 -> /24, inactive en1 -> DOWN, live netstat -ibn rate = 1 MB/s RX, 500 KB/s TX
	nicByName := map[string]NICInfo{}
	for _, n := range snap.NICs {
		nicByName[n.Name] = n
	}
	en0 := nicByName["en0"]
	if en0.PrimaryCIDR() != "192.168.10.6/24" || en0.State != "UP" || en0.MTU != 1500 {
		t.Fatalf("unexpected en0 NIC: %+v", en0)
	}
	if en0.RxRateBps < 990_000 || en0.RxRateBps > 1_010_000 || en0.TxRateBps < 490_000 || en0.TxRateBps > 510_000 {
		t.Fatalf("expected en0 live rate ~1MB/s RX and ~500KB/s TX, got rx=%v tx=%v", en0.RxRateBps, en0.TxRateBps)
	}
	if nicByName["en1"].State != "DOWN" {
		t.Fatalf("expected status: inactive en1 to be DOWN, got %+v", nicByName["en1"])
	}
	if nicByName["lo0"].PrimaryCIDR() != "127.0.0.1/8" || nicByName["lo0"].Type != NICTypeLoopback {
		t.Fatalf("unexpected lo0 NIC: %+v", nicByName["lo0"])
	}
	if nicByName["utun3"].PrimaryCIDR() != "198.18.0.1/16" || nicByName["utun3"].Type != NICTypeWireGuard {
		t.Fatalf("unexpected utun3 NIC: %+v", nicByName["utun3"])
	}

	// Verify active connections & gateway / process resolution
	if len(snap.Connections) != 5 {
		t.Fatalf("expected 5 active connections on Darwin, got %d: %+v", len(snap.Connections), snap.Connections)
	}
	connByPeer := map[string]SocketConn{}
	for _, c := range snap.Connections {
		connByPeer[c.RemoteIP] = c
	}

	// 1.1.1.1:443 -> default gateway 192.168.10.1 on en0 with zero-padded MAC aa:bb:cc:01:02:03 & full ps process name
	c1 := connByPeer["1.1.1.1"]
	if c1.OutNIC != "en0" || c1.GatewayIP != "192.168.10.1" || c1.GatewayMAC != "aa:bb:cc:01:02:03" || c1.HopKind != HopKindGateway {
		t.Fatalf("unexpected default GW resolution for 1.1.1.1: %+v", c1)
	}
	if c1.PID != 4821 || c1.Process != "Google Chrome Helper" || c1.RemotePort != 443 || c1.L7Proto != "HTTPS" {
		t.Fatalf("unexpected process/port for 1.1.1.1: %+v", c1)
	}

	// 192.168.10.25:22 -> on-link 192.168.10.0/24 on en0 (no gateway) + bare PID 5120 enriched via ps -> "ssh"
	c2 := connByPeer["192.168.10.25"]
	if c2.OutNIC != "en0" || c2.GatewayIP != "" || c2.HopKind != HopKindOnLink || c2.RouteCIDR != "192.168.10.0/24" {
		t.Fatalf("expected on-link 192.168.10.0/24 on en0 for 192.168.10.25, got %+v", c2)
	}
	if c2.PID != 5120 || c2.Process != "ssh" || c2.L7Proto != "SSH" {
		t.Fatalf("expected PID 5120 -> ssh from ps enrichment, got %+v", c2)
	}

	// 198.18.0.2:443 -> 198.18.0.0/15 via utun3
	c3 := connByPeer["198.18.0.2"]
	if c3.OutNIC != "utun3" || c3.RouteCIDR != "198.18.0.0/15" || c3.Process != "sing-box" {
		t.Fatalf("expected 198.18/15 route on utun3, got %+v", c3)
	}

	// 127.0.0.1:6379 -> attributed to lo0 (NOT "lo" and NOT en0!)
	c4 := connByPeer["127.0.0.1"]
	if c4.OutNIC != "lo0" || c4.GatewayIP != "" || c4.L7Proto != "Redis" {
		t.Fatalf("expected loopback connection attributed to lo0, got %+v", c4)
	}

	// IPv6 2606:4700:4700::1111.443 -> default IPv6 GW fe80::1 on en0
	c5 := connByPeer["2606:4700:4700::1111"]
	if c5.OutNIC != "en0" || c5.GatewayIP != "fe80::1" || c5.RemotePort != 443 {
		t.Fatalf("expected IPv6 default GW fe80::1 on en0, got %+v", c5)
	}

	// Verify listeners: redis-server on lo0 (not orphaned on "lo"!), merged dual-stack tcp46 :8080, UDP mDNS :5353
	foundLo0Redis := false
	foundDual8080 := false
	foundMDNS := false
	for _, ls := range snap.Listeners {
		if ls.Port == 6379 && ls.NIC == "lo0" && ls.Process == "redis-server" {
			foundLo0Redis = true
		}
		if ls.Port == 8080 && ls.BindIP == "0.0.0.0 / ::" && ls.Process == "bun" {
			foundDual8080 = true
		}
		if ls.Port == 5353 && ls.Proto == "udp" && ls.Process == "mDNSResponder" {
			foundMDNS = true
		}
	}
	if !foundLo0Redis || !foundDual8080 || !foundMDNS {
		t.Fatalf("missing expected Darwin listeners (lo0Redis=%v dual8080=%v mdns=%v): %+v",
			foundLo0Redis, foundDual8080, foundMDNS, snap.Listeners)
	}

	// Verify tree graph renders nodes under en0, utun3, and lo0 cleanly
	tree := BuildHostTopologyTree(snap, TreeFilterOptions{Direction: "all", Protocol: "all"})
	if tree.ActiveConnCnt != 5 || len(tree.Nodes) < 10 {
		t.Fatalf("unexpected Darwin topology tree: conns=%d nodes=%d", tree.ActiveConnCnt, len(tree.Nodes))
	}

	// Verify Darwin scoped capture omits Linux-only setcap command
	spec := BuildScopedCaptureSpec(snap, &TreeNode{Kind: NodeKindNIC, NICName: "en0"}, true)
	if spec.SetcapCmd != "" {
		t.Fatalf("expected empty SetcapCmd on Darwin, got %q", spec.SetcapCmd)
	}

	// Verify ChmodBPF (BPF_READ=1) grants rootless CaptureModeDirectCap on Darwin
	capBPF := parseCapturePreflight(map[string]string{
		"TCPDUMP":  "/usr/sbin/tcpdump",
		"GROUPS":   "staff access_bpf",
		"BPF_READ": "1",
		"HAS_SUDO": "1",
	}, 501, "u")
	if capBPF.Mode != CaptureModeDirectCap {
		t.Fatalf("expected CaptureModeDirectCap when /dev/bpf0 is readable on Darwin, got %+v", capBPF)
	}
}

func TestFreeBSDSockstat46Parsing(t *testing.T) {
	nics := []NICInfo{
		{Name: "vtnet0", Type: NICTypeWAN, State: "UP", IPv4s: []string{"203.0.113.50/24"}},
		{Name: "lo0", Type: NICTypeLoopback, State: "UP", IPv4s: []string{"127.0.0.1/8"}},
	}
	sockstatRaw := strings.Join([]string{
		"USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS",
		"root     sshd       1024  3  tcp4   *:22                  *:*",
		"postgres postgres   2048  6  tcp4   127.0.0.1:5432        *:*",
		"www      nginx      3012  11 tcp4   203.0.113.50:443      198.51.100.88:52410",
	}, "\n")
	conns, listeners := parseSockets(sockstatRaw, nics)
	if len(listeners) != 2 || len(conns) != 1 {
		t.Fatalf("unexpected FreeBSD sockstat results: listeners=%+v conns=%+v", listeners, conns)
	}
	if conns[0].Direction != DirOutbound && conns[0].LocalPort == 443 {
		if conns[0].Direction != DirInbound || conns[0].Process != "nginx" || conns[0].PID != 3012 {
			t.Fatalf("unexpected FreeBSD inbound nginx conn: %+v", conns[0])
		}
	}
	foundPG := false
	for _, ls := range listeners {
		if ls.Port == 5432 && ls.NIC == "lo0" && ls.Process == "postgres" {
			foundPG = true
		}
	}
	if !foundPG {
		t.Fatalf("expected FreeBSD postgres listener on lo0, got %+v", listeners)
	}
}

func itoaU64(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
