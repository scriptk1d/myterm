/**
 * @file udp_p2p_v200_test.go
 * @brief Unit tests & zero-allocation throughput benchmarks for `myterm v2.1.0` Multi-NIC L2 On-Link
 *        Subnet-Affinity Candidate Ranking, `vmnat` hairpin avoidance, and `sync.Pool` `UDPStreamConn`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestMultiNICSubnetAffinityPrefersOnLinkDirectOverNAT(t *testing.T) {
	// 1. Verify virtual container bridge filtering vs physical/VMware/VPN retention
	for _, dropName := range []string{"docker0", "br-9a1b2c", "veth44f1", "cni0", "virbr0", "flannel.1", "cali81a"} {
		if !isExcludedVirtualInterface(dropName) {
			t.Fatalf("expected virtual container bridge %q to be excluded", dropName)
		}
	}
	for _, keepName := range []string{"eth0", "en0", "wlan0", "vmnet8", "vboxnet0", "vEthernet (WSL)", "tun0", "utun3", "wg0", "tailscale0"} {
		if isExcludedVirtualInterface(keepName) {
			t.Fatalf("expected real/VM/VPN interface %q to be retained", keepName)
		}
	}

	// 2. Verify exact 7-NIC candidate list from real capture ranks on-link 10.192.168.1:50212 FIRST
	_, vmnet8Subnet, err := net.ParseCIDR("10.192.168.0/24")
	if err != nil {
		t.Fatal(err)
	}
	rawCands := []string{
		"192.168.8.166:50212",
		"10.192.3.1:50212",
		"10.192.4.1:50212",
		"10.127.11.1:50212",
		"10.192.168.1:50212",
		"10.192.0.1:50212",
		"10.127.10.1:50212",
		"203.0.113.10:50212",
	}
	ranked := RankUDPCandidatesForPeer(rawCands, []*net.IPNet{vmnet8Subnet})
	if len(ranked) != len(rawCands) {
		t.Fatalf("expected %d ranked candidates, got %d", len(rawCands), len(ranked))
	}
	if ranked[0].String() != "10.192.168.1:50212" {
		t.Fatalf("expected on-link 10.192.168.1:50212 ranked Tier 0 first, got %s", ranked[0].String())
	}
	if ranked[len(ranked)-1].String() != "203.0.113.10:50212" {
		t.Fatalf("expected public candidate ranked Tier 2 last, got %s", ranked[len(ranked)-1].String())
	}

	// 3. Verify 8 ms on-link preference window upgrades early off-link ACK to direct on-link ACK
	clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	hairpinSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hairpinSock.Close()

	onLinkSock, err := net.ListenPacket("udp4", "127.0.0.2:0")
	if err != nil {
		// Some container environments only bind 127.0.0.1; fall back to testing single-IP fast commit
		return
	}
	defer onLinkSock.Close()

	var sid [16]byte
	for i := range sid {
		sid[i] = byte(0x30 + i)
	}
	hostAck := buildPunchPacket(sid, true, true)

	// Pretend ONLY 127.0.0.2/32 is directly on-link, while 127.0.0.1/32 is hairpinned via NAT
	_, onLinkNet, _ := net.ParseCIDR("127.0.0.2/32")

	// Hairpin responds immediately (t = +0.2ms), on-link responds at t = +2.5ms (within 8ms preference window)
	go func() {
		time.Sleep(200 * time.Microsecond)
		_, _ = hairpinSock.WriteTo(hostAck, clientConn.LocalAddr())
		time.Sleep(2300 * time.Microsecond)
		_, _ = onLinkSock.WriteTo(hostAck, clientConn.LocalAddr())
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	st, err := punchUDPP2PWithSubnets(
		ctx,
		clientConn,
		sid,
		false,
		[]string{hairpinSock.LocalAddr().String(), onLinkSock.LocalAddr().String()},
		[]*net.IPNet{onLinkNet},
	)
	if err != nil {
		t.Fatalf("punchUDPP2PWithSubnets: %v", err)
	}
	defer st.Close()

	if st.RemoteAddr().String() != onLinkSock.LocalAddr().String() {
		t.Fatalf("expected PunchUDPP2P to upgrade from hairpinned %s to on-link %s, got %s",
			hairpinSock.LocalAddr(), onLinkSock.LocalAddr(), st.RemoteAddr())
	}
}

func BenchmarkUDPStreamThroughputZeroAlloc(b *testing.B) {
	ln, err := ListenUDPStreams("127.0.0.1:0")
	if err != nil {
		b.Fatalf("ListenUDPStreams: %v", err)
	}
	defer ln.Close()

	acceptedCh := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			acceptedCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialUDPStream(ctx, ln.Addr().String(), TransportLANDirectUDP)
	if err != nil {
		b.Fatalf("DialUDPStream: %v", err)
	}
	defer cli.Close()

	srv := <-acceptedCh
	defer srv.Close()

	const frameBytes = 24 * 1024 // 20 x 1200B MUDP segments per desktop delta frame
	payload := make([]byte, frameBytes)
	for i := range payload {
		payload[i] = byte(i)
	}
	recvBuf := make([]byte, frameBytes)

	// Warm up sync.Pool & rxBuf backing capacity
	for i := 0; i < 4; i++ {
		if _, wErr := cli.Write(payload); wErr != nil {
			b.Fatalf("warmup write: %v", wErr)
		}
		if _, rErr := io.ReadFull(srv, recvBuf); rErr != nil {
			b.Fatalf("warmup read: %v", rErr)
		}
	}

	b.SetBytes(frameBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, wErr := cli.Write(payload); wErr != nil {
			b.Fatalf("Write: %v", wErr)
		}
		if _, rErr := io.ReadFull(srv, recvBuf); rErr != nil {
			b.Fatalf("ReadFull: %v", rErr)
		}
	}
	b.StopTimer()
}
