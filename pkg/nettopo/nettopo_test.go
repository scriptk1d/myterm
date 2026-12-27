// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file nettopo_test.go
 * @brief Unit tests for SSH remote host NIC/route/socket parsing, longest-prefix-match
 *        gateway resolution, all 8 capture privilege matrix cases, scoped BPF + SSH loopback
 *        guard, and multi-level tree collapse & focus isolation.
 * @ingroup nettopo
 */
package nettopo

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseProbeOutputAndLongestPrefixRouteResolution(t *testing.T) {
	raw := strings.Join([]string{
		markerMeta,
		"HOST=prod-gateway-01",
		"USER=ops",
		"UID=1000",
		"OS=Linux",
		"SSH_CONN=198.51.100.77 58314 203.0.113.18 22",
		markerAddr,
		`[
			{"ifname":"eth0","operstate":"UP","mtu":1500,"address":"52:54:00:1a:2b:3c","addr_info":[{"family":"inet","local":"203.0.113.18","prefixlen":24}],"stats64":{"rx":{"bytes":2000000},"tx":{"bytes":1000000}}},
			{"ifname":"eth1","operstate":"UP","mtu":1500,"address":"52:54:00:1a:2b:3d","addr_info":[{"family":"inet","local":"10.10.0.12","prefixlen":24}],"stats64":{"rx":{"bytes":5000000},"tx":{"bytes":3000000}}},
			{"ifname":"lo","operstate":"UNKNOWN","mtu":65536,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]}
		]`,
		markerRoute4,
		`[
			{"dst":"default","gateway":"203.0.113.1","dev":"eth0","metric":100},
			{"dst":"203.0.113.0/24","dev":"eth0","scope":"link"},
			{"dst":"10.10.0.0/24","dev":"eth1","scope":"link"},
			{"dst":"10.20.0.0/16","gateway":"10.10.0.254","dev":"eth1","metric":50}
		]`,
		markerRoute6,
		`[]`,
		markerNeigh,
		`[
			{"dst":"203.0.113.1","dev":"eth0","lladdr":"aa:bb:cc:11:22:33","state":["REACHABLE"]},
			{"dst":"10.10.0.254","dev":"eth1","lladdr":"ac:1f:6b:99:00:fe","state":["REACHABLE"]}
		]`,
		markerSS,
		strings.Join([]string{
			`tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1042,fd=6))`,
			`tcp ESTAB 0 0 203.0.113.18:51422 140.82.121.4:443 users:(("webhook-sync",pid=3104,fd=9))`,
			`tcp ESTAB 0 0 10.10.0.12:52804 10.20.8.15:8443 users:(("gateway-svc",pid=2184,fd=12))`,
			`tcp ESTAB 0 0 10.10.0.12:44120 10.10.0.45:5432 users:(("gateway-svc",pid=2184,fd=15))`,
		}, "\n"),
		markerPreflight,
		"TCPDUMP=/usr/bin/tcpdump",
		"TDVER=tcpdump version 4.99.4",
		"GROUPS=ops adm",
		"GETCAP=",
		"HAS_SUDO=1",
		"SUDO_NOPASS=0",
		"NNP=0",
		"DISTRO=ubuntu",
		markerEnd,
	}, "\n")

	snap := ParseProbeOutput(raw, "10.10.0.12", nil, time.Now())
	if snap.Hostname != "prod-gateway-01" || snap.SSHClientIP != "198.51.100.77" || snap.SSHPort != 22 {
		t.Fatalf("unexpected meta: %+v", snap)
	}
	if len(snap.NICs) != 3 || snap.NICs[0].Type != NICTypeWAN || snap.NICs[1].Type != NICTypeLAN || snap.NICs[2].Type != NICTypeLoopback {
		t.Fatalf("unexpected NIC classification: %+v", snap.NICs)
	}
	if len(snap.Listeners) != 1 || snap.Listeners[0].Port != 443 || snap.Listeners[0].Process != "nginx" {
		t.Fatalf("unexpected listeners: %+v", snap.Listeners)
	}
	if len(snap.Connections) != 3 {
		t.Fatalf("expected 3 connections, got %d", len(snap.Connections))
	}

	byIP := map[string]SocketConn{}
	for _, c := range snap.Connections {
		byIP[c.RemoteIP] = c
	}
	if c := byIP["140.82.121.4"]; c.OutNIC != "eth0" || c.GatewayIP != "203.0.113.1" || c.GatewayMAC != "aa:bb:cc:11:22:33" || c.HopKind != HopKindGateway {
		t.Fatalf("expected default GW on eth0 for 140.82.121.4, got %+v", c)
	}
	if c := byIP["10.20.8.15"]; c.OutNIC != "eth1" || c.GatewayIP != "10.10.0.254" || c.GatewayMAC != "ac:1f:6b:99:00:fe" || c.RouteCIDR != "10.20.0.0/16" {
		t.Fatalf("expected /16 static GW on eth1 for 10.20.8.15, got %+v", c)
	}
	if c := byIP["10.10.0.45"]; c.OutNIC != "eth1" || c.HopKind != HopKindOnLink || c.L7Proto != "PostgreSQL" {
		t.Fatalf("expected on-link PostgreSQL on eth1 for 10.10.0.45, got %+v", c)
	}
	if snap.Capture.Mode != CaptureModeNeedsSudoPassword || snap.Capture.TcpdumpVersion != "4.99.4" {
		t.Fatalf("expected needs_sudo_password with 4.99.4, got %+v", snap.Capture)
	}
}

func TestCapturePrivilegeDecisionMatrixAllCases(t *testing.T) {
	cases := []struct {
		name     string
		uid      int
		kv       map[string]string
		wantMode CaptureMode
		wantSupp bool
	}{
		{
			name:     "1_no_tcpdump_alpine",
			uid:      0,
			kv:       map[string]string{"TCPDUMP": "", "DISTRO": "alpine"},
			wantMode: CaptureModeUnsupportedNoTool,
			wantSupp: false,
		},
		{
			name:     "2_direct_root",
			uid:      0,
			kv:       map[string]string{"TCPDUMP": "/usr/sbin/tcpdump", "TDVER": "tcpdump version 4.99.4"},
			wantMode: CaptureModeDirectRoot,
			wantSupp: true,
		},
		{
			name:     "3a_cap_net_raw",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "GETCAP": "/usr/bin/tcpdump cap_net_admin,cap_net_raw=eip"},
			wantMode: CaptureModeDirectCap,
			wantSupp: true,
		},
		{
			name:     "3b_pcap_group",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "GROUPS": "ops pcap"},
			wantMode: CaptureModeDirectCap,
			wantSupp: true,
		},
		{
			name:     "4_sudo_nopasswd",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "HAS_SUDO": "1", "SUDO_NOPASS": "1"},
			wantMode: CaptureModeDirectSudoNOPASSWD,
			wantSupp: true,
		},
		{
			name:     "5_sudo_password_required",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "HAS_SUDO": "1", "SUDO_NOPASS": "0", "NNP": "0"},
			wantMode: CaptureModeNeedsSudoPassword,
			wantSupp: true,
		},
		{
			name:     "6_no_sudo_installed",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "HAS_SUDO": "0"},
			wantMode: CaptureModeUnsupportedNoSudo,
			wantSupp: false,
		},
		{
			name:     "7_no_new_privs_blocked",
			uid:      1000,
			kv:       map[string]string{"TCPDUMP": "/usr/bin/tcpdump", "HAS_SUDO": "1", "NNP": "1"},
			wantMode: CaptureModeUnsupportedNoPrivs,
			wantSupp: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCapturePreflight(tc.kv, tc.uid, "ops")
			if got.Mode != tc.wantMode || got.Mode.IsSupported() != tc.wantSupp {
				t.Fatalf("got mode=%s supported=%v, want mode=%s supported=%v", got.Mode, got.Mode.IsSupported(), tc.wantMode, tc.wantSupp)
			}
		})
	}
}

func TestScopedBPFAndSSHLoopbackGuard(t *testing.T) {
	snap := BuildSampleSnapshot()
	gwNode := &TreeNode{
		Kind:       NodeKindGateway,
		Title:      "GW 10.10.0.254",
		NICName:    "eth1",
		GatewayIP:  "10.10.0.254",
		GatewayMAC: "ac:1f:6b:99:00:fe",
		RouteCIDR:  "10.20.0.0/16",
	}
	spec := BuildScopedCaptureSpec(snap, gwNode, true)
	if spec.Interface != "eth1" {
		t.Fatalf("expected eth1, got %q", spec.Interface)
	}
	wantSub := "(ether host ac:1f:6b:99:00:fe) and not (host 198.51.100.77 and port 22)"
	if spec.BPF != wantSub {
		t.Fatalf("got BPF %q, want %q", spec.BPF, wantSub)
	}
	if !strings.Contains(spec.SetcapCmd, "setcap cap_net_raw,cap_net_admin=eip /usr/bin/tcpdump") {
		t.Fatalf("unexpected setcap cmd: %q", spec.SetcapCmd)
	}

	// Shell injection attempt in NIC name must fall back safely to "any"
	evil := &TreeNode{Kind: NodeKindNIC, NICName: "eth0; rm -rf /"}
	evilSpec := BuildScopedCaptureSpec(snap, evil, true)
	if evilSpec.Interface != "any" {
		t.Fatalf("expected unsafe NIC name to be rejected, got %q", evilSpec.Interface)
	}
}

func TestCollapsibleTreeAndFocusModes(t *testing.T) {
	snap := BuildSampleSnapshot()

	// Default collapse keeps eth0 + eth1 expanded and collapses wg0/docker0/lo
	defCol := DefaultCollapsedNodes(snap)
	g := BuildHostTopologyTree(snap, TreeFilterOptions{Collapsed: defCol})
	if g.CountAll != 14 || g.CountOutbound != 7 || g.CountInbound != 2 || g.CountListening != 5 {
		t.Fatalf("unexpected counts: all=%d out=%d in=%d listen=%d", g.CountAll, g.CountOutbound, g.CountInbound, g.CountListening)
	}

	// Focus Listening Only must exclude all peer nodes
	gListen := BuildHostTopologyTree(snap, TreeFilterOptions{FocusListenOnly: true})
	for _, n := range gListen.Nodes {
		if n.Kind == NodeKindPeer || n.Kind == NodeKindGateway {
			t.Fatalf("FocusListenOnly leaked non-listener node: %+v", n)
		}
	}

	// Focus Single Remote IP must isolate exact path Host -> eth1 -> GW 10.10.0.254 -> 10.20.8.15
	gIP := BuildHostTopologyTree(snap, TreeFilterOptions{FocusRemoteIP: "10.20.8.15"})
	if len(gIP.Nodes) != 4 {
		t.Fatalf("expected 4 nodes in single IP path, got %d", len(gIP.Nodes))
	}
}


func TestDenseHostZeroOverlapAndUniqueDualStackIDs(t *testing.T) {
	snap := HostTopologySnapshot{
		Hostname: "FakeServer",
		Username: "r00t",
		HostAddr: "172.16.7.205",
		NICs: []NICInfo{
			{Name: "lo", Type: NICTypeLoopback, State: "UP", IPv4s: []string{"127.0.0.1/8"}},
			{Name: "ens192", Type: NICTypeLAN, State: "UP", IPv4s: []string{"172.16.7.205/22"}, RxRateBps: 1800, TxRateBps: 18200},
			{Name: "br-b2840ee8e1ec", Type: NICTypeBridge, State: "UP", IPv4s: []string{"10.160.160.1/20"}},
			{Name: "docker0", Type: NICTypeBridge, State: "UP", IPv4s: []string{"10.160.0.1/20"}},
		},
		Connections: []SocketConn{
			{Proto: "tcp", Direction: DirInbound, LocalIP: "172.16.7.205", LocalPort: 22, RemoteIP: "192.168.89.3", RemotePort: 52236, State: "ESTAB", L7Proto: "SSH", OutNIC: "ens192", HopKind: HopKindGateway, GatewayIP: "172.16.4.1", RouteCIDR: "0.0.0.0/0"},
			{Proto: "tcp", Direction: DirOutbound, LocalIP: "10.160.160.1", LocalPort: 41000, RemoteIP: "10.160.160.2", RemotePort: 3000, State: "ESTAB", L7Proto: "TCP", OutNIC: "br-b2840ee8e1ec", HopKind: HopKindBridge, RouteCIDR: "10.160.160.0/20"},
		},
	}
	ports := []int{2222, 15503, 8080, 80, 8083, 3443, 8084, 22, 3000, 8888, 15672, 1883}
	for _, port := range ports {
		snap.Listeners = append(snap.Listeners,
			SocketListener{Proto: "tcp", BindIP: "0.0.0.0", Port: port, NIC: "ens192", Exposure: ExposurePublic, L7Proto: "TCP"},
			SocketListener{Proto: "tcp", BindIP: "::", Port: port, NIC: "ens192", Exposure: ExposurePublic, L7Proto: "TCP"},
		)
	}

	graph := BuildHostTopologyTree(snap, TreeFilterOptions{
		Direction: "all",
		Collapsed: map[string]bool{},
	})

	nodeByID := make(map[string]*TreeNode, len(graph.Nodes))
	for _, n := range graph.Nodes {
		if _, dup := nodeByID[n.ID]; dup {
			t.Fatalf("duplicate node ID detected: %q", n.ID)
		}
		nodeByID[n.ID] = n
	}

	hasIncoming := map[string]bool{}
	for _, e := range graph.Edges {
		if nodeByID[e.FromID] == nil {
			t.Fatalf("edge %q missing FromID %q", e.ID, e.FromID)
		}
		if nodeByID[e.ToID] == nil {
			t.Fatalf("edge %q missing ToID %q", e.ID, e.ToID)
		}
		hasIncoming[e.ToID] = true
		if e.FromID == "listengrp:ens192" && e.Label != "" {
			t.Fatalf("expected empty edge label under dense listengrp:ens192, got %q", e.Label)
		}
	}
	for _, n := range graph.Nodes {
		if n.ID != "host:root" && !hasIncoming[n.ID] {
			t.Fatalf("node %q (%s) has no incoming edge (missing line bug)", n.ID, n.Title)
		}
	}

	for i := 0; i < len(graph.Nodes); i++ {
		a := graph.Nodes[i]
		for j := i + 1; j < len(graph.Nodes); j++ {
			b := graph.Nodes[j]
			overlapX := a.X < b.X+b.W && b.X < a.X+a.W
			overlapY := a.Y < b.Y+b.H && b.Y < a.Y+a.H
			if overlapX && overlapY {
				t.Fatalf("node overlap detected between %q (%.1f,%.1f %.1fx%.1f) and %q (%.1f,%.1f %.1fx%.1f)",
					a.ID, a.X, a.Y, a.W, a.H, b.ID, b.X, b.Y, b.W, b.H)
			}
		}
	}
}


func TestProcFallbackNetstatAndInboundAttachedToListener(t *testing.T) {
	// Simulate the exact scenario from user feedback:
	// - ss is missing, falling back to netstat -tunap without process names (non-root)
	// - /proc/net/{tcp,tcp6,route,arp} + /proc/<pid>/fd provide complete sockets, routes & PID/comm
	// - ESTAB lines appear before LISTEN lines, dual-stack 0.0.0.0 + :: listeners exist,
	//   and inbound connections to ens192:3000 / ens192:8080 arrive from container bridge subnets.
	raw := strings.Join([]string{
		markerMeta,
		"HOST=FakeServer",
		"USER=r00t",
		"UID=1000",
		"OS=Linux",
		"SSH_CONN=192.168.89.3 1786 172.16.7.205 22",
		markerAddr,
		`[
			{"ifname":"lo","operstate":"UNKNOWN","mtu":65536,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
			{"ifname":"ens192","operstate":"UP","mtu":1500,"address":"00:0c:29:14:16:19","addr_info":[{"family":"inet","local":"172.16.7.205","prefixlen":22}]},
			{"ifname":"br-b2840ee8e1ec","operstate":"UP","mtu":1500,"addr_info":[{"family":"inet","local":"10.160.160.1","prefixlen":20}]},
			{"ifname":"br-6107b75e9cc8","operstate":"UP","mtu":1500,"addr_info":[{"family":"inet","local":"10.161.80.1","prefixlen":20}]},
			{"ifname":"br-1a779dae90ba","operstate":"UP","mtu":1500,"addr_info":[{"family":"inet","local":"10.160.192.1","prefixlen":20}]}
		]`,
		markerRoute4,
		strings.Join([]string{
			"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
			"ens192\t00000000\t010410AC\t0003\t0\t0\t100\t00000000\t0\t0\t0",
			"br-6107b75e9cc8\t0050A10A\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0",
			"br-1a779dae90ba\t00C0A00A\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0",
			"br-b2840ee8e1ec\t00A0A00A\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0",
		}, "\n"),
		markerRoute6,
		`[]`,
		markerNeigh,
		strings.Join([]string{
			"IP address       HW type     Flags       HW address            Mask     Device",
			"172.16.4.1       0x1         0x2         aa:bb:cc:dd:ee:01     *        ens192",
		}, "\n"),
		markerSS,
		strings.Join([]string{
			"tcp        0   3116 172.16.7.205:22         192.168.89.3:1786       ESTABLISHED -",
			"tcp        0      0 172.16.7.205:3000       10.161.80.2:54764       ESTABLISHED -",
			"tcp        0      0 10.160.160.1:40960      10.160.160.2:3000       TIME_WAIT   -",
			"tcp        0      0 10.160.160.1:47884      10.160.160.2:3000       ESTABLISHED -",
			"tcp        0      0 172.16.7.205:8080       10.160.192.2:40116      ESTABLISHED -",
			"tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      -",
			"tcp6       0      0 :::22                   :::*                    LISTEN      -",
			"tcp        0      0 0.0.0.0:3000            0.0.0.0:*               LISTEN      -",
			"tcp6       0      0 :::3000                 :::*                    LISTEN      -",
			"tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      -",
			"tcp6       0      0 :::8080                 :::*                    LISTEN      -",
			"tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      -",
			"tcp        0      0 0.0.0.0:2222            0.0.0.0:*               LISTEN      -",
			"tcp        0      0 0.0.0.0:5672            0.0.0.0:*               LISTEN      -",
			"tcp        0      0 0.0.0.0:9001            0.0.0.0:*               LISTEN      -",
			"tcp        0      0 0.0.0.0:15672           0.0.0.0:*               LISTEN      -",
		}, "\n"),
		markerProcNet,
		strings.Join([]string{
			"__TCP4__",
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10022 1 0 100 0 0 10 0",
			"   1: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 13000 1 0 100 0 0 10 0",
			"   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 18080 1 0 100 0 0 10 0",
			"   3: CD0710AC:0016 0359A8C0:06FA 01 00000000:00000000 00:00000000 00000000     0        0 20022 1 0 100 0 0 10 0",
			"   4: CD0710AC:0BB8 0250A10A:D5EC 01 00000000:00000000 00:00000000 00000000  1000        0 23000 1 0 100 0 0 10 0",
			"__TCP6__",
			"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			"   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10023 1 0 100 0 0 10 0",
		}, "\n"),
		markerProcFD,
		strings.Join([]string{
			"10022 892 sshd",
			"13000 3100 node",
			"18080 4200 java",
			"20022 892 sshd",
			"23000 3100 node",
		}, "\n"),
		markerPreflight,
		"TCPDUMP=/usr/bin/tcpdump",
		"HAS_SUDO=1",
		"SUDO_NOPASS=0",
		"NNP=0",
		markerEnd,
	}, "\n")

	snap := ParseProbeOutput(raw, "172.16.7.205", nil, time.Now())

	// 1. /proc/net/route + /proc/net/arp fallback resolved default gateway and MAC
	if len(snap.Routes) != 4 {
		t.Fatalf("expected 4 /proc routes, got %d: %+v", len(snap.Routes), snap.Routes)
	}
	if len(snap.Neighbors) != 1 || snap.Neighbors[0].LLAddr != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected /proc/net/arp gateway MAC, got %+v", snap.Neighbors)
	}

	// 2. Dual-stack 0.0.0.0 + :: listeners deduplicated (8 unique ports instead of 11 raw lines)
	if len(snap.Listeners) != 8 {
		t.Fatalf("expected 8 deduplicated listeners, got %d: %+v", len(snap.Listeners), snap.Listeners)
	}
	listenByPort := map[int]SocketListener{}
	for _, ls := range snap.Listeners {
		listenByPort[ls.Port] = ls
	}
	if ls := listenByPort[22]; ls.BindIP != "0.0.0.0 / ::" || ls.Process != "sshd" || ls.PID != 892 {
		t.Fatalf("expected dual-stack sshd on :22 from /proc FD, got %+v", ls)
	}
	if ls := listenByPort[3000]; ls.BindIP != "0.0.0.0 / ::" || ls.Process != "node" || ls.PID != 3100 {
		t.Fatalf("expected dual-stack node on :3000 from /proc FD, got %+v", ls)
	}
	if ls := listenByPort[8080]; ls.BindIP != "0.0.0.0 / ::" || ls.Process != "java" || ls.PID != 4200 {
		t.Fatalf("expected dual-stack java on :8080 from /proc FD, got %+v", ls)
	}

	// 3. TIME_WAIT skipped, all 4 ESTABLISHED connections parsed with right direction, NIC & process
	if len(snap.Connections) != 4 {
		t.Fatalf("expected 4 active connections (TIME_WAIT excluded), got %d: %+v", len(snap.Connections), snap.Connections)
	}
	connByPeer := map[string]SocketConn{}
	for _, c := range snap.Connections {
		connByPeer[c.RemoteIP] = c
	}
	for _, tc := range []struct {
		peer    string
		dir     ConnDirection
		nic     string
		process string
	}{
		{"192.168.89.3", DirInbound, "ens192", "sshd"},
		{"10.161.80.2", DirInbound, "ens192", "node"},
		{"10.160.192.2", DirInbound, "ens192", "java"},
		{"10.160.160.2", DirOutbound, "br-b2840ee8e1ec", ""},
	} {
		c, ok := connByPeer[tc.peer]
		if !ok {
			t.Fatalf("missing connection for peer %s", tc.peer)
		}
		if c.Direction != tc.dir || c.OutNIC != tc.nic || c.Process != tc.process {
			t.Fatalf("peer %s: got dir=%s nic=%s proc=%q, want dir=%s nic=%s proc=%q",
				tc.peer, c.Direction, c.OutNIC, c.Process, tc.dir, tc.nic, tc.process)
		}
	}

	// 4. Topology tree attaches inbound peers directly under their promoted LISTEN :port nodes
	g := BuildHostTopologyTree(snap, TreeFilterOptions{Collapsed: DefaultCollapsedNodes(snap)})
	nodeByID := map[string]*TreeNode{}
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}
	for _, tc := range []struct {
		port int
		peer string
	}{
		{22, "192.168.89.3"},
		{3000, "10.161.80.2"},
		{8080, "10.160.192.2"},
	} {
		foundPeer := false
		for _, n := range g.Nodes {
			if n.Kind == NodeKindPeer && n.PeerIP == tc.peer {
				parent := nodeByID[n.ParentID]
				if parent == nil || parent.Kind != NodeKindListener || parent.Port != tc.port {
					t.Fatalf("expected peer %s to attach under LISTEN :%d, got parent=%+v", tc.peer, tc.port, parent)
				}
				foundPeer = true
			}
		}
		if !foundPeer {
			t.Fatalf("inbound peer %s not rendered in topology tree", tc.peer)
		}
	}
	if grp := nodeByID["listengrp:ens192"]; grp == nil || grp.Title != "Idle LISTEN · 5 Ports" || !grp.Collapsed {
		t.Fatalf("expected collapsed 'Idle LISTEN · 5 Ports' group for remaining idle ports, got %+v", grp)
	}
}

func TestCollectLocalHostSnapshotAndWindowsParsers(t *testing.T) {
	snap, err := CollectLocalHostSnapshot(context.Background(), nil, time.Now())
	if err != nil {
		t.Fatalf("CollectLocalHostSnapshot failed: %v", err)
	}
	if snap.Hostname == "" {
		t.Fatal("expected non-empty local Hostname")
	}
	if len(snap.NICs) == 0 {
		t.Fatal("expected at least one local NIC (e.g. lo)")
	}

	// Verify Windows local parsers deterministically on Linux/macOS/Windows
	nics := []NICInfo{
		{Name: "Ethernet", Type: NICTypeLAN, State: "UP", IPv4s: []string{"192.168.1.50/24"}},
	}
	pidMap := ParseWindowsTasklistCSV("\"sshd.exe\",\"1234\",\"Services\",\"0\",\"8,192 K\"\n\"chrome.exe\",\"5678\",\"Console\",\"1\",\"120,000 K\"\n")
	if pidMap[1234] != "sshd" || pidMap[5678] != "chrome" {
		t.Fatalf("unexpected Windows tasklist map: %+v", pidMap)
	}
	routes := ParseWindowsRoutePrint("          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     25\n", nics)
	if len(routes) != 1 || routes[0].Dst != "default" || routes[0].Gateway != "192.168.1.1" || routes[0].Dev != "Ethernet" {
		t.Fatalf("unexpected Windows routes: %+v", routes)
	}
	arps := ParseWindowsARPOutput("Interface: 192.168.1.50 --- 0x4\n  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n", nics)
	if len(arps) != 1 || arps[0].LLAddr != "aa:bb:cc:dd:ee:ff" || arps[0].Dev != "Ethernet" {
		t.Fatalf("unexpected Windows ARP entries: %+v", arps)
	}
	conns, listeners := ParseWindowsNetstatOutput(
		"  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       1234\n"+
			"  TCP    192.168.1.50:22        192.168.1.99:51234     ESTABLISHED     1234\n"+
			"  TCP    192.168.1.50:54321     1.1.1.1:443            ESTABLISHED     5678\n",
		pidMap, nics,
	)
	if len(listeners) != 1 || listeners[0].Port != 22 || listeners[0].Process != "sshd" {
		t.Fatalf("unexpected Windows listeners: %+v", listeners)
	}
	if len(conns) != 2 {
		t.Fatalf("expected 2 Windows connections, got %+v", conns)
	}
	if conns[0].Direction != DirInbound || conns[1].Direction != DirOutbound {
		t.Fatalf("unexpected Windows connection directions: %+v", conns)
	}
}

func TestWindowsRemoteProbeAndSecondaryNICWildcardListener(t *testing.T) {
	// 1. Verify gated /proc probe and single-PID hidepid=2 safe loop (Discussion #36 P1-4)
	probeCmd := BuildProbeCommand()
	if !strings.Contains(probeCmd, "_MT_NEED_PROC") || !strings.Contains(probeCmd, "ls -ln /proc/[0-9]*/fd 2>/dev/null | awk") {
		t.Fatalf("expected gated /proc fallback and per-PID loop in BuildProbeCommand, got: %s", probeCmd)
	}

	// 2. Verify Windows remote SSH probe builder & parser
	winCmd := BuildWindowsProbeCommand()
	if !strings.Contains(winCmd, "ipconfig /all") || !strings.Contains(winCmd, "pktmon.exe") {
		t.Fatalf("unexpected Windows probe command: %s", winCmd)
	}
	rawWin := strings.Join([]string{
		winMarkerMeta,
		"WIN-EDGE-01",
		"WIN-EDGE-01\\Administrator",
		winMarkerIPConfig,
		"Windows IP Configuration",
		"Ethernet adapter Ethernet0:",
		"   Physical Address. . . . . . . . . : 00-15-5D-01-02-03",
		"   IPv4 Address. . . . . . . . . . . : 192.168.50.10(Preferred)",
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
		winMarkerRoute,
		"          0.0.0.0          0.0.0.0     192.168.50.1    192.168.50.10     25",
		winMarkerARP,
		"Interface: 192.168.50.10 --- 0x4",
		"  192.168.50.1          aa-bb-cc-dd-ee-ff     dynamic",
		winMarkerNetstat,
		"  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       900",
		"  TCP    192.168.50.10:3389     192.168.50.99:55123    ESTABLISHED     900",
		winMarkerTasklist,
		"\"svchost.exe\",\"900\",\"Services\",\"0\",\"16,000 K\"",
		winMarkerCap,
		"C:\\Windows\\System32\\pktmon.exe",
		winMarkerEnd,
	}, "\n")
	wsnap := ParseWindowsProbeOutput(rawWin, "192.168.50.10", nil, time.Now())
	if wsnap.Hostname != "WIN-EDGE-01" || wsnap.Username != "Administrator" || len(wsnap.NICs) != 1 || wsnap.NICs[0].Name != "Ethernet0" {
		t.Fatalf("unexpected Windows parsed snapshot header/NICs: %+v", wsnap)
	}
	if wsnap.Capture.Mode != CaptureModeDirectRoot || wsnap.Capture.TcpdumpVersion != "pktmon" {
		t.Fatalf("expected pktmon capture capability detected, got: %+v", wsnap.Capture)
	}
	if len(wsnap.Listeners) != 1 || len(wsnap.Connections) != 1 || wsnap.Connections[0].Direction != DirInbound {
		t.Fatalf("unexpected Windows sockets: listeners=%+v conns=%+v", wsnap.Listeners, wsnap.Connections)
	}

	// 3. Verify wildcard listener on primary NIC attaches inbound connections on secondary NIC (Discussion #36 P1-3)
	multiSnap := HostTopologySnapshot{
		Hostname: "docker-host",
		NICs: []NICInfo{
			{Name: "ens192", Type: NICTypeLAN, State: "UP", IPv4s: []string{"172.16.7.205/22"}},
			{Name: "br-docker0", Type: NICTypeBridge, State: "UP", IPv4s: []string{"172.17.0.1/16"}},
		},
		Listeners: []SocketListener{
			{Proto: "tcp", BindIP: "0.0.0.0", Port: 3000, NIC: "ens192", Exposure: ExposurePublic, Process: "node"},
			{Proto: "tcp", BindIP: "0.0.0.0", Port: 8080, NIC: "ens192", Exposure: ExposurePublic, Process: "nginx"},
			{Proto: "udp", BindIP: "0.0.0.0", Port: 5353, NIC: "ens192", Exposure: ExposurePublic, Process: "avahi"},
		},
		Connections: []SocketConn{
			{Proto: "tcp", Direction: DirInbound, LocalIP: "172.17.0.1", LocalPort: 3000, RemoteIP: "172.17.0.42", RemotePort: 51234, OutNIC: "br-docker0", HopKind: HopKindBridge, RouteCIDR: "172.17.0.0/16"},
		},
	}
	tree := BuildHostTopologyTree(multiSnap, TreeFilterOptions{Direction: "all"})
	foundProjectedListener := false
	foundPeerUnderProjected := false
	for _, n := range tree.Nodes {
		if n.ID == "listen:br-docker0:tcp:3000" {
			foundProjectedListener = true
		}
		if n.Kind == NodeKindPeer && n.PeerIP == "172.17.0.42" && n.ParentID == "listen:br-docker0:tcp:3000" {
			foundPeerUnderProjected = true
		}
	}
	if !foundProjectedListener || !foundPeerUnderProjected {
		t.Fatalf("expected wildcard :3000 listener projected onto br-docker0 with inbound peer attached, projected=%v peer=%v", foundProjectedListener, foundPeerUnderProjected)
	}
}

func TestDisc37WindowsLocalizedRouteAndNetstatParity(t *testing.T) {
	nics := []NICInfo{{Name: "Ethernet0", IPv4s: []string{"192.168.1.50/24"}, State: "UP"}}

	// Localized Chinese Windows route print -4 (non-IP on-link token must normalize to empty Gateway)
	zhRoute := `
IPv4 路由表
===========================================================================
活动路由:
网络目标        网络掩码          网关       接口   跃点数
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     25
      192.168.1.0    255.255.255.0            在链路上     192.168.1.50    281
`
	routes := ParseWindowsRoutePrint(zhRoute, nics)
	if len(routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(routes))
	}
	if routes[0].Gateway != "192.168.1.1" {
		t.Fatalf("expected default gateway 192.168.1.1, got %q", routes[0].Gateway)
	}
	if routes[1].Gateway != "" {
		t.Fatalf("expected localized on-link route to have empty gateway, got %q", routes[1].Gateway)
	}

	// Netstat parity: merge 0.0.0.0 + :: wildcard listeners and filter TIME_WAIT / CLOSE
	netstatRaw := `
  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       440
  TCP    [::]:443               [::]:0                 LISTENING       440
  TCP    192.168.1.50:55123     93.184.216.34:443      ESTABLISHED     1200
  TCP    192.168.1.50:55124     93.184.216.34:443      TIME_WAIT       0
  TCP    192.168.1.50:55125     93.184.216.34:443      CLOSE           0
`
	conns, listeners := ParseWindowsNetstatOutput(netstatRaw, map[int]string{440: "nginx", 1200: "curl"}, nics)
	if len(listeners) != 1 {
		t.Fatalf("expected dual-stack wildcard listener merged into 1 entry, got %d: %+v", len(listeners), listeners)
	}
	if listeners[0].BindIP != "0.0.0.0 / ::" {
		t.Fatalf("expected merged BindIP 0.0.0.0 / ::, got %q", listeners[0].BindIP)
	}
	if len(conns) != 1 || conns[0].State != "ESTAB" {
		t.Fatalf("expected TIME_WAIT and CLOSE filtered out leaving 1 ESTAB conn, got %+v", conns)
	}
}

func TestDisc38WindowsProbePrefersDumpcapBeforePktmonAndLinuxProcSinglePipeline(t *testing.T) {
	winCmd := BuildWindowsProbeCommand()
	idxDumpcap := strings.Index(strings.ToLower(winCmd), "dumpcap.exe")
	idxTshark := strings.Index(strings.ToLower(winCmd), "tshark.exe")
	idxPktmon := strings.Index(strings.ToLower(winCmd), "pktmon.exe")
	if idxDumpcap < 0 || idxTshark < 0 || idxPktmon < 0 {
		t.Fatalf("expected dumpcap, tshark, and pktmon in BuildWindowsProbeCommand, got: %s", winCmd)
	}
	if !(idxDumpcap < idxTshark && idxTshark < idxPktmon) {
		t.Fatalf("expected dumpcap before tshark before pktmon, got indices %d, %d, %d", idxDumpcap, idxTshark, idxPktmon)
	}
	if !strings.Contains(winCmd, `%ProgramFiles%\Wireshark\dumpcap.exe`) {
		t.Fatalf("expected default Wireshark ProgramFiles dumpcap path in BuildWindowsProbeCommand")
	}

	linCmd := BuildProbeCommand()
	if strings.Contains(linCmd, "for _d in /proc/[0-9]*/fd") {
		t.Fatalf("expected single ls | awk pipeline instead of per-PID fork loop in BuildProbeCommand")
	}
	if !strings.Contains(linCmd, "ls -ln /proc/[0-9]*/fd 2>/dev/null | awk") {
		t.Fatalf("expected single ls -ln /proc/[0-9]*/fd | awk fallback in BuildProbeCommand")
	}
}
