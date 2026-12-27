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
