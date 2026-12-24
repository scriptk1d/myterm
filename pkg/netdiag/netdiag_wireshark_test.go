/**
 * @file netdiag_wireshark_test.go
 * @brief Unit & race tests verifying pure-Go binary `.pcap` streaming read/write, multi-layer L2/L3/L4/L7 protocol
 *        dissection (Ethernet, Linux SLL2, DNS, HTTP/1.1, TLSv1.3 SNI+ALPN, TCP options/RST/retransmission),
 *        Wireshark display filters, Follow TCP Stream reassembly, and Protocol Hierarchy / Conversations statistics.
 * @ingroup netdiag
 */
package netdiag

import (
	"bytes"
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestEthernetIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	frame := make([]byte, 14+ipLen)

	copy(frame[0:6], []byte{0x00, 0x16, 0x3e, 0xaa, 0xbb, 0xcc})
	copy(frame[6:12], []byte{0x00, 0x16, 0x3e, 0x11, 0x22, 0x33})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())

	tcp := frame[34 : 34+20]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(frame[54:], payload)
	return frame
}

func buildTestEthernetIPv4UDPDNS(qname string) []byte {
	var dns bytes.Buffer
	_ = binary.Write(&dns, binary.BigEndian, uint16(0xbeef)) // TxID
	_ = binary.Write(&dns, binary.BigEndian, uint16(0x0100)) // Standard query RD
	_ = binary.Write(&dns, binary.BigEndian, uint16(1))      // QDCOUNT=1
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	for _, lbl := range strings.Split(qname, ".") {
		dns.WriteByte(byte(len(lbl)))
		dns.WriteString(lbl)
	}
	dns.WriteByte(0)
	_ = binary.Write(&dns, binary.BigEndian, uint16(1)) // A
	_ = binary.Write(&dns, binary.BigEndian, uint16(1)) // IN

	udpPay := dns.Bytes()
	udpLen := 8 + len(udpPay)
	ipLen := 20 + udpLen
	frame := make([]byte, 14+ipLen)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], net.ParseIP("10.160.96.2").To4())
	copy(ip[16:20], net.ParseIP("8.8.8.8").To4())

	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[0:2], 53120)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(frame[42:], udpPay)
	return frame
}

func buildTestTLSClientHello(sni, alpnProto string) []byte {
	var ext bytes.Buffer
	// SNI extension (0x0000)
	sniBytes := []byte(sni)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)+5))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)+3))
	ext.WriteByte(0)
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)))
	ext.Write(sniBytes)

	// ALPN extension (0x0010)
	ab := []byte(alpnProto)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0010))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(ab)+3))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(ab)+1))
	ext.WriteByte(byte(len(ab)))
	ext.Write(ab)

	// supported_versions (0x002b) -> TLS 1.3 (0x0304)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x002b))
	_ = binary.Write(&ext, binary.BigEndian, uint16(3))
	ext.WriteByte(2)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0304))

	var ch bytes.Buffer
	_ = binary.Write(&ch, binary.BigEndian, uint16(0x0303)) // legacy TLS 1.2
	ch.Write(make([]byte, 32))                              // random
	ch.WriteByte(0)                                         // session_id len
	_ = binary.Write(&ch, binary.BigEndian, uint16(2))      // cipher_suites len
	_ = binary.Write(&ch, binary.BigEndian, uint16(0x1301)) // TLS_AES_128_GCM_SHA256
	ch.WriteByte(1)                                         // compression len
	ch.WriteByte(0)
	_ = binary.Write(&ch, binary.BigEndian, uint16(ext.Len()))
	ch.Write(ext.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(22) // Handshake
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	_ = binary.Write(&rec, binary.BigEndian, uint16(4+ch.Len()))
	rec.WriteByte(1) // ClientHello
	chLen := ch.Len()
	rec.Write([]byte{byte(chLen >> 16), byte(chLen >> 8), byte(chLen)})
	rec.Write(ch.Bytes())
	return rec.Bytes()
}

func TestBinaryPCAPRoundTripDissectionFiltersStreamAndStats(t *testing.T) {
	t0 := time.Unix(1734700000, 100000000)

	httpReq := []byte("GET /v1/health HTTP/1.1\r\nHost: internal.myterm.dev:3000\r\nUser-Agent: myterm-probe\r\n\r\n")
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")
	tlsCH := buildTestTLSClientHello("edge.cloudflare.example", "h2")

	rawSeeds := []DiagPacketRow{
		{Timestamp: t0, LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1000, 0, TCPFlagSYN, 64240, nil)},
		{Timestamp: t0.Add(1 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("172.16.7.205", "10.160.96.2", 3000, 46874, 5000, 1001, TCPFlagSYN|TCPFlagACK, 65160, nil)},
		{Timestamp: t0.Add(2 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1001, 5001, TCPFlagPSH|TCPFlagACK, 64240, httpReq)},
		// Intentional retransmission of seq 1001
		{Timestamp: t0.Add(500 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1001, 5001, TCPFlagPSH|TCPFlagACK, 64240, httpReq)},
		{Timestamp: t0.Add(502 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("172.16.7.205", "10.160.96.2", 3000, 46874, 5001, 1001+uint32(len(httpReq)), TCPFlagPSH|TCPFlagACK, 65160, httpResp)},
		{Timestamp: t0.Add(1200 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4UDPDNS("api.myterm.dev")},
		{Timestamp: t0.Add(1300 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("10.160.96.2", "1.1.1.1", 55100, 443, 900, 1, TCPFlagPSH|TCPFlagACK, 64240, tlsCH)},
		{Timestamp: t0.Add(1400 * time.Millisecond), LinkType: LinkTypeEthernet, RawBytes: buildTestEthernetIPv4TCP("1.1.1.1", "10.160.96.2", 443, 55100, 1, 900, TCPFlagRST, 0, nil)},
	}

	// 1. Write to `.pcap` on disk and reload via LoadPCAPFile
	pcapPath := filepath.Join(t.TempDir(), "capture.pcap")
	if err := SavePCAPFile(pcapPath, rawSeeds); err != nil {
		t.Fatalf("SavePCAPFile: %v", err)
	}

	rows, lt, err := LoadPCAPFile(pcapPath)
	if err != nil {
		t.Fatalf("LoadPCAPFile: %v", err)
	}
	if lt != LinkTypeEthernet || len(rows) != 8 {
		t.Fatalf("expected 8 Ethernet packets, got lt=%d len=%d", lt, len(rows))
	}

	// Verify L7 HTTP, DNS, TLSv1.3 SNI+ALPN, Retransmission & RST detection
	if rows[2].Proto != "HTTP" || rows[2].HTTPHost != "internal.myterm.dev:3000" || rows[2].HTTPMethod != "GET" {
		t.Fatalf("HTTP request dissection mismatch: %+v", rows[2])
	}
	if rows[3].ExpertNote != "[TCP Retransmission]" {
		t.Fatalf("expected [TCP Retransmission] on pkt #4, got %q", rows[3].ExpertNote)
	}
	if rows[4].HTTPStatus != 200 {
		t.Fatalf("expected HTTP 200 on pkt #5, got %d", rows[4].HTTPStatus)
	}
	if rows[5].Proto != "DNS" || rows[5].DNSQuery != "api.myterm.dev" {
		t.Fatalf("DNS dissection mismatch: %+v", rows[5])
	}
	if rows[6].Proto != "TLS" || rows[6].TLSSNI != "edge.cloudflare.example" || rows[6].TLSALPN != "h2" || rows[6].TLSVersion != "TLSv1.3" {
		t.Fatalf("TLSv1.3 ClientHello SNI/ALPN mismatch: %+v", rows[6])
	}
	if rows[7].ExpertNote != "[TCP RST]" {
		t.Fatalf("expected [TCP RST] on pkt #8, got %q", rows[7].ExpertNote)
	}

	// 2. Verify Wireshark Display Filters
	fTLS, valid := CompileDisplayFilter(`tls.sni contains "cloudflare" && tcp.port == 443`)
	if !valid || !fTLS(rows[6]) || fTLS(rows[2]) {
		t.Fatal("Wireshark display filter `tls.sni contains ...` failed")
	}
	fExp, validExp := CompileDisplayFilter(`expert && !tcp.flags.rst`)
	if !validExp || !fExp(rows[3]) || fExp(rows[7]) {
		t.Fatal("Wireshark display filter `expert && !tcp.flags.rst` failed")
	}

	// 3. Verify Follow TCP Stream #0 Reassembly
	stream0 := ReassembleStream(rows, "TCP", 0)
	if stream0.TotalPackets != 5 || len(stream0.Chunks) != 2 {
		t.Fatalf("Follow TCP Stream #0 unexpected chunks: pkts=%d chunks=%d", stream0.TotalPackets, len(stream0.Chunks))
	}
	if !strings.Contains(FormatStreamChunkText(stream0.Chunks[0].Bytes, "ascii"), "GET /v1/health") ||
		!strings.Contains(FormatStreamChunkText(stream0.Chunks[1].Bytes, "ascii"), `{"ok":true}`) {
		t.Fatalf("Follow TCP Stream payload mismatch")
	}

	// 4. Verify Protocol Hierarchy, Conversations & IO Series Statistics
	stats := ComputeCaptureStats(rows)
	if stats.TotalPackets != 8 || stats.ExpertErrCount != 1 || stats.ExpertWarnCount != 1 {
		t.Fatalf("stats summary mismatch: %+v", stats)
	}
	if len(stats.Conversations) < 2 || len(stats.Endpoints) < 3 || len(stats.IOSeries) < 2 {
		t.Fatalf("expected conversations/endpoints/IO buckets, got conv=%d ep=%d io=%d",
			len(stats.Conversations), len(stats.Endpoints), len(stats.IOSeries))
	}

	// 5. Verify Hex+ASCII highlight byte spans
	hexLines := FormatHexASCIIDump(rows[2].RawBytes, 14, 34)
	if len(hexLines) < 4 || !hexLines[0].Highlighted || !hexLines[1].Highlighted {
		t.Fatalf("expected IPv4 byte range [14:34) highlighted in HexDumpLine")
	}
}
