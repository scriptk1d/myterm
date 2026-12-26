// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wireguard_p90_test.go
 * @brief End-to-end 3-node WireGuard mesh tests covering ICMP ping, TCP/UDP loopback bridging,
 *        full-tunnel split routing with endpoint bypass, and keepalive/MTU/DNS round-trips.
 * @ingroup wireguard
 */
package wireguard

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func startLocalTCPEcho(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4 loopback: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func startLocalUDPEcho(t *testing.T) (int, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp4 loopback: %v", err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() { _ = pc.Close() }
}

func TestThreeNodeMeshPingTCPUDPAndLoopbackBridge(t *testing.T) {
	tcpPort, stopTCP := startLocalTCPEcho(t)
	defer stopTCP()
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	srvCfg := DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.SubnetCIDR = "10.66.66.1/24"
	srvCfg.DNS = ""
	srvCfg.ExposeLocalServices = BoolPtr(true)

	tA, err := NewTenantConfig(srvCfg, "peer-a", false)
	if err != nil {
		t.Fatalf("NewTenantConfig A: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tA)

	tB, err := NewTenantConfig(srvCfg, "peer-b", false)
	if err != nil {
		t.Fatalf("NewTenantConfig B: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tB)

	srv := NewServer(srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	defer srv.Stop()

	srvCfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", srv.ActualPort())

	confA, err := ParseClientConf(RenderTenantClientConf(srvCfg, tA))
	if err != nil {
		t.Fatalf("parse confA: %v", err)
	}
	confA.ID = "client-a"
	confA.Name = "peer-a"
	confA.ExposeLocalServices = BoolPtr(true)

	confB, err := ParseClientConf(RenderTenantClientConf(srvCfg, tB))
	if err != nil {
		t.Fatalf("parse confB: %v", err)
	}
	confB.ID = "client-b"
	confB.Name = "peer-b"
	confB.ExposeLocalServices = BoolPtr(true)

	clientA := NewClientTunnel(confA)
	clientB := NewClientTunnel(confB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := clientA.Start(ctx); err != nil {
		t.Fatalf("clientA Start: %v", err)
	}
	defer clientA.Stop()

	if err := clientB.Start(ctx); err != nil {
		t.Fatalf("clientB Start: %v", err)
	}
	defer clientB.Stop()

	// 1. Peer A -> Server (10.66.66.1): ICMP Ping + TCP bridged to host 127.0.0.1:<tcpPort>.
	rttSrv, err := clientA.Ping(ctx, "10.66.66.1")
	if err != nil {
		t.Fatalf("clientA Ping server 10.66.66.1 failed: %v", err)
	}
	if rttSrv < 0 {
		t.Fatalf("unexpected negative ping RTT: %v", rttSrv)
	}
	verifyTCPEcho(t, ctx, clientA, fmt.Sprintf("10.66.66.1:%d", tcpPort), "peer-a->server-loopback-tcp")

	// 2. Peer A (10.66.66.2) -> Peer B (10.66.66.3): Ping + TCP + UDP routed through Server hair-pin into Peer B's loopback bridge.
	if _, err := clientA.Ping(ctx, "10.66.66.3"); err != nil {
		t.Fatalf("clientA Ping clientB 10.66.66.3 failed: %v", err)
	}
	verifyTCPEcho(t, ctx, clientA, fmt.Sprintf("10.66.66.3:%d", tcpPort), "peer-a->peer-b-loopback-tcp")
	verifyUDPEcho(t, ctx, clientA, fmt.Sprintf("10.66.66.3:%d", udpPort), "peer-a->peer-b-loopback-udp")

	// 3. Peer B (10.66.66.3) -> Peer A (10.66.66.2): reverse Ping + TCP + UDP.
	if _, err := clientB.Ping(ctx, "10.66.66.2"); err != nil {
		t.Fatalf("clientB Ping clientA 10.66.66.2 failed: %v", err)
	}
	verifyTCPEcho(t, ctx, clientB, fmt.Sprintf("10.66.66.2:%d", tcpPort), "peer-b->peer-a-loopback-tcp")
	verifyUDPEcho(t, ctx, clientB, fmt.Sprintf("10.66.66.2:%d", udpPort), "peer-b->peer-a-loopback-udp")
}

func verifyTCPEcho(t *testing.T, ctx context.Context, client *ClientTunnel, addr, payload string) {
	t.Helper()
	conn, err := client.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("TCP dial %s failed: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("TCP write %s failed: %v", addr, err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("TCP read %s failed: %v", addr, err)
	}
	if string(buf) != payload {
		t.Fatalf("TCP echo mismatch on %s: got %q want %q", addr, string(buf), payload)
	}
}

func verifyUDPEcho(t *testing.T, ctx context.Context, client *ClientTunnel, addr, payload string) {
	t.Helper()
	conn, err := client.DialContext(ctx, "udp", addr)
	if err != nil {
		t.Fatalf("UDP dial %s failed: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("UDP write %s failed: %v", addr, err)
	}
	buf := make([]byte, len(payload)+16)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("UDP read %s failed: %v", addr, err)
	}
	if string(buf[:n]) != payload {
		t.Fatalf("UDP echo mismatch on %s: got %q want %q", addr, string(buf[:n]), payload)
	}
}

func TestPlanTUNRoutesSplitFullTunnelAndBypass(t *testing.T) {
	gw := &DefaultGatewayInfo{
		Gateway:   netip.MustParseAddr("192.168.1.1"),
		Interface: "eth0",
		IfIndex:   2,
	}

	// Split mesh subnet
	split := PlanTUNRoutes("10.66.66.0/24", "203.0.113.10:51820", gw)
	if split.FullTunnelV4 || split.FullTunnelV6 {
		t.Fatalf("expected split tunnel flags false, got %+v", split)
	}
	if len(split.Routes) != 1 || split.Routes[0].Prefix.String() != "10.66.66.0/24" {
		t.Fatalf("unexpected split routes: %+v", split.Routes)
	}

	// Full-tunnel IPv4 + IPv6 with endpoint bypass
	full := PlanTUNRoutes("0.0.0.0/0, ::/0, 0.0.0.0/0", "203.0.113.10:51820", gw)
	if !full.FullTunnelV4 || !full.FullTunnelV6 {
		t.Fatalf("expected full tunnel flags true, got %+v", full)
	}
	got := make(map[string]RouteEntry, len(full.Routes))
	for _, r := range full.Routes {
		got[r.Prefix.String()] = r
	}
	for _, want := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("missing split full-tunnel route %s in %+v", want, full.Routes)
		}
	}
	bypass, ok := got["203.0.113.10/32"]
	if !ok || !bypass.Bypass || bypass.Via != gw.Gateway || bypass.Interface != "eth0" {
		t.Fatalf("missing/invalid endpoint bypass route: %+v", bypass)
	}

	// Mask helper checks
	if ipv4MaskString(32) != "255.255.255.255" || ipv4MaskString(24) != "255.255.255.0" || ipv4MaskString(1) != "128.0.0.0" || ipv4MaskString(0) != "0.0.0.0" {
		t.Fatalf("unexpected ipv4MaskString results")
	}
}

func TestKeepaliveMTUAndDNSConfigRoundTrip(t *testing.T) {
	srv := DefaultServerConfig()
	if srv.EffectiveKeepalive() != DefaultKeepalive {
		t.Fatalf("expected default keepalive %d, got %d", DefaultKeepalive, srv.EffectiveKeepalive())
	}
	if !srv.ExposeLocalServicesEnabled() {
		t.Fatal("expected ExposeLocalServicesEnabled default true")
	}

	srv.Keepalive = 15
	srv.MTU = 1380
	srv.DNS = "9.9.9.9, 1.1.1.1"
	tenant, err := NewTenantConfig(srv, "nat-peer", false)
	if err != nil {
		t.Fatal(err)
	}
	if tenant.PersistentKeepalive != 15 {
		t.Fatalf("expected tenant keepalive 15, got %d", tenant.PersistentKeepalive)
	}
	conf := RenderTenantClientConf(srv, tenant)
	for _, want := range []string{"PersistentKeepalive = 15", "MTU = 1380", "DNS = 9.9.9.9, 1.1.1.1", "AllowedIPs = 10.66.66.0/24"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("rendered conf missing %q:\n%s", want, conf)
		}
	}

	parsed, err := ParseClientConf(conf)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PersistentKeepalive != 15 || parsed.MTU != 1380 || parsed.DNS != "9.9.9.9, 1.1.1.1" {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Explicit PersistentKeepalive = 0 must be preserved in ParseClientConf and buildClientUAPI.
	offConf := strings.Replace(conf, "PersistentKeepalive = 15", "PersistentKeepalive = 0", 1)
	parsedOff, err := ParseClientConf(offConf)
	if err != nil {
		t.Fatal(err)
	}
	if parsedOff.PersistentKeepalive != 0 {
		t.Fatalf("expected explicit keepalive 0, got %d", parsedOff.PersistentKeepalive)
	}
	uapi, err := buildClientUAPI(parsedOff)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uapi, "persistent_keepalive_interval=0") {
		t.Fatalf("expected persistent_keepalive_interval=0 in UAPI:\n%s", uapi)
	}
}

func TestBuildICMPv4EchoReply(t *testing.T) {
	pkt := make([]byte, 36)
	pkt[0] = 0x45 // IPv4, IHL=5 (20B)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], []byte{10, 66, 66, 2})
	copy(pkt[16:20], []byte{10, 66, 66, 1})
	ipSum := internetChecksum(pkt[:20])
	binary.BigEndian.PutUint16(pkt[10:12], ipSum)

	pkt[20] = 8 // Echo Request
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], 0xbeef)
	binary.BigEndian.PutUint16(pkt[26:28], 1)
	copy(pkt[28:], []byte("pingtest"))
	icmpSum := internetChecksum(pkt[20:])
	binary.BigEndian.PutUint16(pkt[22:24], icmpSum)

	reply, ok := buildICMPv4EchoReply(pkt)
	if !ok {
		t.Fatal("expected valid ICMPv4 echo reply")
	}
	if !bytes.Equal(reply[12:16], []byte{10, 66, 66, 1}) || !bytes.Equal(reply[16:20], []byte{10, 66, 66, 2}) {
		t.Fatalf("reply IP addresses not swapped: src=%v dst=%v", reply[12:16], reply[16:20])
	}
	if reply[20] != 0 || reply[21] != 0 {
		t.Fatalf("expected ICMP Echo Reply type 0 code 0, got %d/%d", reply[20], reply[21])
	}
	if internetChecksum(reply[:20]) != 0 {
		t.Fatalf("invalid IPv4 header checksum on reply")
	}
	if internetChecksum(reply[20:]) != 0 {
		t.Fatalf("invalid ICMP checksum on reply")
	}
}
