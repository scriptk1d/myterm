// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package netdiag

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestDissectApplePKTAPFrame(t *testing.T) {
	// Construct a minimal 108-byte Apple PKTAP header wrapping an IPv4/UDP packet overBSD Loopback (inner DLT 0) on "utun3".
	const hdrLen = 108
	pkt := make([]byte, hdrLen+4+20+8)
	binary.LittleEndian.PutUint32(pkt[0:4], hdrLen)
	binary.LittleEndian.PutUint32(pkt[4:8], 1) // PTH_TYPE_PACKET
	binary.LittleEndian.PutUint32(pkt[8:12], LinkTypeNull)
	copy(pkt[12:36], "utun3\x00")

	// Inner DLT_NULL header: AF_INET = 2 (LE)
	binary.LittleEndian.PutUint32(pkt[hdrLen:hdrLen+4], 2)

	// Minimal IPv4 header (20 bytes) + UDP header (8 bytes): 198.18.0.1:53000 -> 1.1.1.1:53
	ipOff := hdrLen + 4
	pkt[ipOff+0] = 0x45
	binary.BigEndian.PutUint16(pkt[ipOff+2:ipOff+4], 28)
	pkt[ipOff+8] = 64
	pkt[ipOff+9] = 17 // UDP
	copy(pkt[ipOff+12:ipOff+16], []byte{198, 18, 0, 1})
	copy(pkt[ipOff+16:ipOff+20], []byte{1, 1, 1, 1})

	udpOff := ipOff + 20
	binary.BigEndian.PutUint16(pkt[udpOff+0:udpOff+2], 53000)
	binary.BigEndian.PutUint16(pkt[udpOff+2:udpOff+4], 53)
	binary.BigEndian.PutUint16(pkt[udpOff+4:udpOff+6], 8)

	row := DissectPacket(1, RawPCAPPacket{
		Timestamp: time.Now(),
		WireLen:   len(pkt),
		LinkType:  LinkTypeApplePKTAP,
		Data:      pkt,
	})
	if row.Interface != "utun3" {
		t.Fatalf("expected PKTAP interface utun3, got %q", row.Interface)
	}
	if row.SrcIP != "198.18.0.1" || row.DstIP != "1.1.1.1" || row.DstPort != 53 {
		t.Fatalf("unexpected dissected PKTAP endpoints: %+v", row)
	}
}
