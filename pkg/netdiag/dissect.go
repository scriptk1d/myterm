/**
 * @file dissect.go
 * @brief Pure-Go multi-layer Wireshark protocol dissector (L2 Ethernet/VLAN/Linux SLL/SLL2/Loopback,
 *        L3 ARP/IPv4/IPv6, L4 TCP/UDP/ICMP/ICMPv6, L7 DNS/HTTP/TLS SNI+ALPN/SSH) and 16-byte Hex+ASCII dump formatter.
 * @ingroup netdiag
 */
package netdiag

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// HexDumpLine represents one 16-byte row in the Wireshark-style Hex + ASCII byte pane.
type HexDumpLine struct {
	OffsetText  string // e.g. "0000"
	HexLeft     string // bytes 0..7 in hex
	HexRight    string // bytes 8..15 in hex
	ASCIIText   string // 16 printable ASCII / '.' chars
	Highlighted bool   // true when `[StartOffset..EndOffset)` overlaps the selected protocol layer/field
}

// FormatHexASCIIDump formats raw packet bytes into classic 16-byte Wireshark rows and marks lines overlapping `[hlStart:hlEnd)`.
func FormatHexASCIIDump(raw []byte, hlStart, hlEnd int) []HexDumpLine {
	if len(raw) == 0 {
		return nil
	}
	lines := make([]HexDumpLine, 0, (len(raw)+15)/16)
	for off := 0; off < len(raw); off += 16 {
		end := min(len(raw), off+16)
		chunk := raw[off:end]

		var hexL, hexR, asc strings.Builder
		for i := 0; i < 16; i++ {
			if i < len(chunk) {
				b := chunk[i]
				if i < 8 {
					if i > 0 {
						hexL.WriteByte(' ')
					}
					fmt.Fprintf(&hexL, "%02x", b)
				} else {
					if i > 8 {
						hexR.WriteByte(' ')
					}
					fmt.Fprintf(&hexR, "%02x", b)
				}
				if b >= 32 && b <= 126 {
					asc.WriteByte(b)
				} else {
					asc.WriteByte('.')
				}
			} else {
				if i < 8 {
					if i > 0 {
						hexL.WriteByte(' ')
					}
					hexL.WriteString("  ")
				} else {
					if i > 8 {
						hexR.WriteByte(' ')
					}
					hexR.WriteString("  ")
				}
				asc.WriteByte(' ')
			}
		}

		hl := hlEnd > hlStart && off < hlEnd && end > hlStart
		lines = append(lines, HexDumpLine{
			OffsetText:  fmt.Sprintf("%04x", off),
			HexLeft:     hexL.String(),
			HexRight:    hexR.String(),
			ASCIIText:   asc.String(),
			Highlighted: hl,
		})
	}
	return lines
}

// DissectPacket decodes a raw PCAP frame across L2, L3, L4, and L7 into a structured DiagPacketRow with byte-mapped ProtocolLayers.
func DissectPacket(seq uint64, pkt RawPCAPPacket) DiagPacketRow {
	data := pkt.Data
	tsText := pkt.Timestamp.Format("15:04:05.000000")
	row := DiagPacketRow{
		Seq:       seq,
		Timestamp: pkt.Timestamp,
		TimeText:  tsText,
		LinkType:  pkt.LinkType,
		Proto:     "RAW",
		L4Proto:   "OTHER",
		Length:    pkt.WireLen,
		WireLen:   pkt.WireLen,
		CapLen:    len(data),
		StreamID:  -1,
		RawBytes:  data,
	}

	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "frame",
		Title:     fmt.Sprintf("Frame %d: %d bytes on wire (%d bits), %d bytes captured (%s)", seq, pkt.WireLen, pkt.WireLen*8, len(data), linkTypeHumanName(pkt.LinkType)),
		ByteStart: 0,
		ByteEnd:   len(data),
		Fields: []LayerField{
			{Key: "Frame Number", Value: strconv.FormatUint(seq, 10), ByteStart: 0, ByteEnd: len(data)},
			{Key: "Arrival Time", Value: pkt.Timestamp.Format("2006-01-02 15:04:05.000000"), ByteStart: 0, ByteEnd: 0},
			{Key: "Frame Length", Value: fmt.Sprintf("%d bytes", pkt.WireLen), ByteStart: 0, ByteEnd: len(data)},
			{Key: "Capture Length", Value: fmt.Sprintf("%d bytes", len(data)), ByteStart: 0, ByteEnd: len(data)},
			{Key: "Encapsulation", Value: linkTypeHumanName(pkt.LinkType), ByteStart: 0, ByteEnd: 0},
		},
	})

	if len(data) == 0 {
		row.Summary = "Empty captured frame"
		return row
	}

	// 1. Decode L2 Link Layer -> (etherType, l3Offset)
	etherType, l3Off := dissectLinkLayer(&row, data, pkt.LinkType)
	if l3Off < 0 || l3Off >= len(data) {
		if row.Summary == "" {
			row.Summary = fmt.Sprintf("L2 frame (0x%04x), %d bytes", etherType, len(data))
		}
		return row
	}

	// 2. Decode L3 Network Layer
	switch etherType {
	case 0x0806: // ARP
		dissectARP(&row, data, l3Off)
		return row
	case 0x0800: // IPv4
		dissectIPv4(&row, data, l3Off)
	case 0x86dd: // IPv6
		dissectIPv6(&row, data, l3Off)
	default:
		row.Proto = fmt.Sprintf("0x%04x", etherType)
		row.Summary = fmt.Sprintf("EtherType 0x%04x (%d bytes)", etherType, len(data)-l3Off)
	}
	return row
}

func linkTypeHumanName(lt uint32) string {
	switch lt {
	case LinkTypeEthernet:
		return "Ethernet II (1)"
	case LinkTypeLinuxSLL:
		return "Linux Cooked Capture SLL v1 (113)"
	case LinkTypeLinuxSLL2:
		return "Linux Cooked Capture SLL v2 (276)"
	case LinkTypeRawIP, LinkTypeRawLegacy:
		return "Raw IP (101)"
	case LinkTypeNull, LinkTypeLoop:
		return "BSD Loopback (0)"
	case LinkTypeApplePKTAP, LinkTypeApplePKTAP149:
		return fmt.Sprintf("Apple PKTAP (%d)", lt)
	default:
		return fmt.Sprintf("DLT %d", lt)
	}
}

func dissectLinkLayer(row *DiagPacketRow, data []byte, linkType uint32) (uint16, int) {
	switch linkType {
	case LinkTypeEthernet:
		if len(data) < 14 {
			return 0, -1
		}
		dstMAC := net.HardwareAddr(data[0:6]).String()
		srcMAC := net.HardwareAddr(data[6:12]).String()
		etype := binary.BigEndian.Uint16(data[12:14])
		row.SrcMAC = srcMAC
		row.DstMAC = dstMAC
		row.Source = srcMAC
		row.Dest = dstMAC
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "eth",
			Title:     fmt.Sprintf("Ethernet II, Src: %s, Dst: %s", srcMAC, dstMAC),
			ByteStart: 0,
			ByteEnd:   14,
			Fields: []LayerField{
				{Key: "Destination MAC", Value: dstMAC, ByteStart: 0, ByteEnd: 6},
				{Key: "Source MAC", Value: srcMAC, ByteStart: 6, ByteEnd: 12},
				{Key: "Type", Value: fmt.Sprintf("0x%04x (%s)", etype, etherTypeName(etype)), ByteStart: 12, ByteEnd: 14},
			},
		})
		off := 14
		// Unwrap up to 2 IEEE 802.1Q / 802.1ad VLAN tags
		for i := 0; i < 2 && (etype == 0x8100 || etype == 0x88a8) && off+4 <= len(data); i++ {
			tci := binary.BigEndian.Uint16(data[off : off+2])
			vlanID := int(tci & 0x0fff)
			pcp := int((tci >> 13) & 0x07)
			innerType := binary.BigEndian.Uint16(data[off+2 : off+4])
			row.VLANID = vlanID
			row.Layers = append(row.Layers, ProtocolLayer{
				ID:        "vlan",
				Title:     fmt.Sprintf("802.1Q Virtual LAN, PRI: %d, ID: %d", pcp, vlanID),
				ByteStart: off,
				ByteEnd:   off + 4,
				Fields: []LayerField{
					{Key: "Priority (PCP)", Value: strconv.Itoa(pcp), ByteStart: off, ByteEnd: off + 2},
					{Key: "VLAN ID", Value: strconv.Itoa(vlanID), ByteStart: off, ByteEnd: off + 2},
					{Key: "Encapsulated Type", Value: fmt.Sprintf("0x%04x (%s)", innerType, etherTypeName(innerType)), ByteStart: off + 2, ByteEnd: off + 4},
				},
			})
			etype = innerType
			off += 4
		}
		return etype, off

	case LinkTypeLinuxSLL:
		if len(data) < 16 {
			return 0, -1
		}
		pktType := binary.BigEndian.Uint16(data[0:2])
		addrLen := int(binary.BigEndian.Uint16(data[4:6]))
		var llAddr string
		if addrLen > 0 && addrLen <= 8 {
			llAddr = net.HardwareAddr(data[6 : 6+addrLen]).String()
			row.SrcMAC = llAddr
		}
		etype := binary.BigEndian.Uint16(data[14:16])
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "sll",
			Title:     fmt.Sprintf("Linux Cooked Capture v1, PktType: %d, Proto: 0x%04x", pktType, etype),
			ByteStart: 0,
			ByteEnd:   16,
			Fields: []LayerField{
				{Key: "Packet Type", Value: strconv.Itoa(int(pktType)), ByteStart: 0, ByteEnd: 2},
				{Key: "Link-Layer Address", Value: llAddr, ByteStart: 6, ByteEnd: 14},
				{Key: "Protocol", Value: fmt.Sprintf("0x%04x (%s)", etype, etherTypeName(etype)), ByteStart: 14, ByteEnd: 16},
			},
		})
		return etype, 16

	case LinkTypeLinuxSLL2:
		if len(data) < 20 {
			return 0, -1
		}
		etype := binary.BigEndian.Uint16(data[0:2])
		ifIdx := binary.BigEndian.Uint32(data[4:8])
		pktType := data[10]
		addrLen := int(data[11])
		var llAddr string
		if addrLen > 0 && addrLen <= 8 {
			llAddr = net.HardwareAddr(data[12 : 12+addrLen]).String()
			row.SrcMAC = llAddr
		}
		row.Interface = fmt.Sprintf("if#%d", ifIdx)
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "sll2",
			Title:     fmt.Sprintf("Linux Cooked Capture v2 (ifindex %d), Proto: 0x%04x", ifIdx, etype),
			ByteStart: 0,
			ByteEnd:   20,
			Fields: []LayerField{
				{Key: "Protocol", Value: fmt.Sprintf("0x%04x (%s)", etype, etherTypeName(etype)), ByteStart: 0, ByteEnd: 2},
				{Key: "Interface Index", Value: strconv.FormatUint(uint64(ifIdx), 10), ByteStart: 4, ByteEnd: 8},
				{Key: "Packet Type", Value: strconv.Itoa(int(pktType)), ByteStart: 10, ByteEnd: 11},
				{Key: "Link-Layer Address", Value: llAddr, ByteStart: 12, ByteEnd: 20},
			},
		})
		return etype, 20

	case LinkTypeRawIP, LinkTypeRawLegacy:
		ver := data[0] >> 4
		if ver == 4 {
			return 0x0800, 0
		}
		if ver == 6 {
			return 0x86dd, 0
		}
		return 0, -1

	case LinkTypeNull, LinkTypeLoop:
		if len(data) < 4 {
			return 0, -1
		}
		af := binary.LittleEndian.Uint32(data[0:4])
		if linkType == LinkTypeLoop || af > 0xffff {
			af = binary.BigEndian.Uint32(data[0:4])
		}
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "null",
			Title:     fmt.Sprintf("Loopback Null Header (AF=%d)", af),
			ByteStart: 0,
			ByteEnd:   4,
		})
		if af == 2 {
			return 0x0800, 4
		}
		if af == 10 || af == 24 || af == 28 || af == 30 {
			return 0x86dd, 4
		}
		if len(data) > 4 && (data[4]>>4) == 4 {
			return 0x0800, 4
		}
		if len(data) > 4 && (data[4]>>4) == 6 {
			return 0x86dd, 4
		}
		return 0, -1

	case LinkTypeApplePKTAP, LinkTypeApplePKTAP149:
		// Apple XNU struct pktap_header:
		//   offset 0:  uint32 pth_length (LE)
		//   offset 8:  uint32 pth_dlt (LE)
		//   offset 12: char   pth_ifname[24]
		if len(data) < 36 {
			return 0, -1
		}
		hdrLen := int(binary.LittleEndian.Uint32(data[0:4]))
		if hdrLen < 36 || hdrLen >= len(data) {
			return 0, -1
		}
		innerDLT := binary.LittleEndian.Uint32(data[8:12])
		ifBytes := data[12:36]
		if nul := strings.IndexByte(string(ifBytes), 0); nul >= 0 {
			ifBytes = ifBytes[:nul]
		}
		ifName := strings.TrimSpace(string(ifBytes))
		if ifName != "" {
			row.Interface = ifName
		}
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "pktap",
			Title:     fmt.Sprintf("Apple PKTAP Header (%s, inner DLT %d)", ifName, innerDLT),
			ByteStart: 0,
			ByteEnd:   hdrLen,
			Fields: []LayerField{
				{Key: "Header Length", Value: strconv.Itoa(hdrLen), ByteStart: 0, ByteEnd: 4},
				{Key: "Inner DLT", Value: strconv.FormatUint(uint64(innerDLT), 10), ByteStart: 8, ByteEnd: 12},
				{Key: "Interface", Value: ifName, ByteStart: 12, ByteEnd: 36},
			},
		})
		if innerDLT == LinkTypeApplePKTAP || innerDLT == LinkTypeApplePKTAP149 {
			return 0, -1
		}
		prevLayerCnt := len(row.Layers)
		etype, innerOff := dissectLinkLayer(row, data[hdrLen:], innerDLT)
		for i := prevLayerCnt; i < len(row.Layers); i++ {
			row.Layers[i].ByteStart += hdrLen
			row.Layers[i].ByteEnd += hdrLen
			for j := range row.Layers[i].Fields {
				row.Layers[i].Fields[j].ByteStart += hdrLen
				row.Layers[i].Fields[j].ByteEnd += hdrLen
			}
		}
		if innerOff < 0 {
			return 0, -1
		}
		return etype, hdrLen + innerOff

	default:
		return 0, -1
	}
}

func etherTypeName(et uint16) string {
	switch et {
	case 0x0800:
		return "IPv4"
	case 0x86dd:
		return "IPv6"
	case 0x0806:
		return "ARP"
	case 0x8100:
		return "802.1Q VLAN"
	default:
		return "Unknown"
	}
}

func dissectARP(row *DiagPacketRow, data []byte, off int) {
	row.Proto = "ARP"
	row.L4Proto = "ARP"
	if off+28 > len(data) {
		row.Summary = "ARP (truncated)"
		return
	}
	oper := binary.BigEndian.Uint16(data[off+6 : off+8])
	sha := net.HardwareAddr(data[off+8 : off+14]).String()
	spa := net.IP(data[off+14 : off+18]).String()
	tha := net.HardwareAddr(data[off+18 : off+24]).String()
	tpa := net.IP(data[off+24 : off+28]).String()

	row.SrcIP = spa
	row.DstIP = tpa
	row.Source = spa
	row.Dest = tpa
	opStr := fmt.Sprintf("Opcode %d", oper)
	switch oper {
	case 1:
		opStr = "request (1)"
		row.Summary = fmt.Sprintf("Who has %s? Tell %s (%s)", tpa, spa, sha)
	case 2:
		opStr = "reply (2)"
		row.Summary = fmt.Sprintf("%s is at %s", spa, sha)
	default:
		row.Summary = fmt.Sprintf("ARP op=%d %s -> %s", oper, spa, tpa)
	}

	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "arp",
		Title:     "Address Resolution Protocol (" + opStr + ")",
		ByteStart: off,
		ByteEnd:   off + 28,
		Fields: []LayerField{
			{Key: "Opcode", Value: opStr, ByteStart: off + 6, ByteEnd: off + 8},
			{Key: "Sender MAC Address", Value: sha, ByteStart: off + 8, ByteEnd: off + 14},
			{Key: "Sender IP Address", Value: spa, ByteStart: off + 14, ByteEnd: off + 18},
			{Key: "Target MAC Address", Value: tha, ByteStart: off + 18, ByteEnd: off + 24},
			{Key: "Target IP Address", Value: tpa, ByteStart: off + 24, ByteEnd: off + 28},
		},
	})
}

func dissectIPv4(row *DiagPacketRow, data []byte, off int) {
	if off+20 > len(data) {
		row.Proto = "IPv4"
		row.Summary = "IPv4 (truncated header)"
		return
	}
	ihl := int(data[off]&0x0f) * 4
	if ihl < 20 || off+ihl > len(data) {
		row.Proto = "IPv4"
		row.Summary = "IPv4 (invalid IHL)"
		return
	}
	dscp := data[off+1] >> 2
	ecn := data[off+1] & 0x03
	totLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	ipID := binary.BigEndian.Uint16(data[off+4 : off+6])
	flagsFrag := binary.BigEndian.Uint16(data[off+6 : off+8])
	df := (flagsFrag & 0x4000) != 0
	mf := (flagsFrag & 0x2000) != 0
	fragOff := int(flagsFrag&0x1fff) * 8
	ttl := data[off+8]
	proto := data[off+9]
	cksum := binary.BigEndian.Uint16(data[off+10 : off+12])
	srcIP := net.IP(data[off+12 : off+16]).String()
	dstIP := net.IP(data[off+16 : off+20]).String()

	row.SrcIP = srcIP
	row.DstIP = dstIP
	row.Source = srcIP
	row.Dest = dstIP
	row.Proto = "IPv4"

	flagStr := "0x00"
	if df && mf {
		flagStr = "DF, MF"
	} else if df {
		flagStr = "Don't Fragment (DF)"
	} else if mf {
		flagStr = "More Fragments (MF)"
	}

	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "ipv4",
		Title:     fmt.Sprintf("Internet Protocol Version 4, Src: %s, Dst: %s", srcIP, dstIP),
		ByteStart: off,
		ByteEnd:   off + ihl,
		Fields: []LayerField{
			{Key: "Header Length", Value: fmt.Sprintf("%d bytes (%d)", ihl, ihl/4), ByteStart: off, ByteEnd: off + 1},
			{Key: "DSCP / ECN", Value: fmt.Sprintf("DSCP %d, ECN %d", dscp, ecn), ByteStart: off + 1, ByteEnd: off + 2},
			{Key: "Total Length", Value: strconv.Itoa(totLen), ByteStart: off + 2, ByteEnd: off + 4},
			{Key: "Identification", Value: fmt.Sprintf("0x%04x (%d)", ipID, ipID), ByteStart: off + 4, ByteEnd: off + 6},
			{Key: "Flags / Fragment Offset", Value: fmt.Sprintf("%s, Offset %d", flagStr, fragOff), ByteStart: off + 6, ByteEnd: off + 8},
			{Key: "Time to Live (TTL)", Value: strconv.Itoa(int(ttl)), ByteStart: off + 8, ByteEnd: off + 9},
			{Key: "Protocol", Value: fmt.Sprintf("%s (%d)", ipProtoName(proto), proto), ByteStart: off + 9, ByteEnd: off + 10},
			{Key: "Header Checksum", Value: fmt.Sprintf("0x%04x", cksum), ByteStart: off + 10, ByteEnd: off + 12},
			{Key: "Source Address", Value: srcIP, ByteStart: off + 12, ByteEnd: off + 16},
			{Key: "Destination Address", Value: dstIP, ByteStart: off + 16, ByteEnd: off + 20},
		},
	})

	l4End := len(data)
	if totLen >= ihl && off+totLen < l4End {
		l4End = off + totLen
	}
	if fragOff > 0 {
		row.Summary = fmt.Sprintf("IPv4 Fragment (id=0x%04x, offset=%d)", ipID, fragOff)
		return
	}
	dissectTransport(row, data[:l4End], off+ihl, proto, false)
}

func dissectIPv6(row *DiagPacketRow, data []byte, off int) {
	if off+40 > len(data) {
		row.Proto = "IPv6"
		row.Summary = "IPv6 (truncated header)"
		return
	}
	vtf := binary.BigEndian.Uint32(data[off : off+4])
	tclass := uint8((vtf >> 20) & 0xff)
	flowLbl := vtf & 0x000fffff
	payLen := int(binary.BigEndian.Uint16(data[off+4 : off+6]))
	nextHdr := data[off+6]
	hopLim := data[off+7]
	srcIP := net.IP(data[off+8 : off+24]).String()
	dstIP := net.IP(data[off+24 : off+40]).String()

	row.SrcIP = srcIP
	row.DstIP = dstIP
	row.Source = srcIP
	row.Dest = dstIP
	row.Proto = "IPv6"

	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "ipv6",
		Title:     fmt.Sprintf("Internet Protocol Version 6, Src: %s, Dst: %s", srcIP, dstIP),
		ByteStart: off,
		ByteEnd:   off + 40,
		Fields: []LayerField{
			{Key: "Traffic Class / Flow Label", Value: fmt.Sprintf("TC 0x%02x, Flow 0x%05x", tclass, flowLbl), ByteStart: off, ByteEnd: off + 4},
			{Key: "Payload Length", Value: strconv.Itoa(payLen), ByteStart: off + 4, ByteEnd: off + 6},
			{Key: "Next Header", Value: fmt.Sprintf("%s (%d)", ipProtoName(nextHdr), nextHdr), ByteStart: off + 6, ByteEnd: off + 7},
			{Key: "Hop Limit", Value: strconv.Itoa(int(hopLim)), ByteStart: off + 7, ByteEnd: off + 8},
			{Key: "Source Address", Value: srcIP, ByteStart: off + 8, ByteEnd: off + 24},
			{Key: "Destination Address", Value: dstIP, ByteStart: off + 24, ByteEnd: off + 40},
		},
	})

	cur := off + 40
	l4End := len(data)
	if payLen > 0 && cur+payLen < l4End {
		l4End = cur + payLen
	}
	// Walk standard IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
	for i := 0; i < 6 && cur+2 <= l4End; i++ {
		switch nextHdr {
		case 0, 43, 60:
			extLen := (int(data[cur+1]) + 1) * 8
			if cur+extLen > l4End {
				return
			}
			nextHdr = data[cur]
			cur += extLen
			continue
		case 44:
			if cur+8 > l4End {
				return
			}
			nextHdr = data[cur]
			cur += 8
			continue
		}
		break
	}
	dissectTransport(row, data[:l4End], cur, nextHdr, true)
}

func ipProtoName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	default:
		return "Proto"
	}
}

func dissectTransport(row *DiagPacketRow, data []byte, off int, proto uint8, isV6 bool) {
	if off >= len(data) {
		return
	}
	switch proto {
	case 6:
		dissectTCP(row, data, off)
	case 17:
		dissectUDP(row, data, off)
	case 1:
		dissectICMPv4(row, data, off)
	case 58:
		dissectICMPv6(row, data, off)
	default:
		_ = isV6
		row.Proto = fmt.Sprintf("IP(%d)", proto)
		row.Summary = fmt.Sprintf("IP Protocol %d (%d bytes)", proto, len(data)-off)
	}
}

func dissectTCP(row *DiagPacketRow, data []byte, off int) {
	row.Proto = "TCP"
	row.L4Proto = "TCP"
	if off+20 > len(data) {
		row.Summary = "TCP (truncated header)"
		return
	}
	srcPort := int(binary.BigEndian.Uint16(data[off : off+2]))
	dstPort := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	seqNum := binary.BigEndian.Uint32(data[off+4 : off+8])
	ackNum := binary.BigEndian.Uint32(data[off+8 : off+12])
	hdrLen := int(data[off+12]>>4) * 4
	if hdrLen < 20 {
		hdrLen = 20
	}
	flags := data[off+13]
	win := binary.BigEndian.Uint16(data[off+14 : off+16])
	cksum := binary.BigEndian.Uint16(data[off+16 : off+18])
	urg := binary.BigEndian.Uint16(data[off+18 : off+20])

	row.SrcPort = srcPort
	row.DstPort = dstPort
	row.Source = net.JoinHostPort(row.SrcIP, strconv.Itoa(srcPort))
	row.Dest = net.JoinHostPort(row.DstIP, strconv.Itoa(dstPort))
	row.TCPFlags = flags
	row.TCPSeq = seqNum
	row.TCPAck = ackNum
	row.TCPWin = win

	hdrEnd := min(len(data), off+hdrLen)
	var optSummary string
	if hdrEnd > off+20 {
		optSummary = decodeTCPOptions(data[off+20 : hdrEnd])
	}
	payLen := max(0, len(data)-hdrEnd)
	if payLen > 0 {
		row.Payload = data[hdrEnd:]
	}

	flLabel := formatTCPFlagsBracket(flags)
	row.Summary = fmt.Sprintf("%d → %d %s Seq=%d Ack=%d Win=%d Len=%d", srcPort, dstPort, flLabel, seqNum, ackNum, win, payLen)
	if optSummary != "" {
		row.Summary += " " + optSummary
	}

	fields := []LayerField{
		{Key: "Source Port", Value: strconv.Itoa(srcPort), ByteStart: off, ByteEnd: off + 2},
		{Key: "Destination Port", Value: strconv.Itoa(dstPort), ByteStart: off + 2, ByteEnd: off + 4},
		{Key: "Sequence Number (raw)", Value: strconv.FormatUint(uint64(seqNum), 10), ByteStart: off + 4, ByteEnd: off + 8},
		{Key: "Acknowledgment Number (raw)", Value: strconv.FormatUint(uint64(ackNum), 10), ByteStart: off + 8, ByteEnd: off + 12},
		{Key: "Header Length", Value: fmt.Sprintf("%d bytes", hdrLen), ByteStart: off + 12, ByteEnd: off + 13},
		{Key: "Flags", Value: fmt.Sprintf("0x%02x %s", flags, flLabel), ByteStart: off + 13, ByteEnd: off + 14},
		{Key: "Window", Value: strconv.Itoa(int(win)), ByteStart: off + 14, ByteEnd: off + 16},
		{Key: "Checksum", Value: fmt.Sprintf("0x%04x", cksum), ByteStart: off + 16, ByteEnd: off + 18},
		{Key: "Urgent Pointer", Value: strconv.Itoa(int(urg)), ByteStart: off + 18, ByteEnd: off + 20},
		{Key: "TCP Payload Length", Value: fmt.Sprintf("%d bytes", payLen), ByteStart: hdrEnd, ByteEnd: len(data)},
	}
	if optSummary != "" {
		fields = append(fields, LayerField{Key: "Options", Value: optSummary, ByteStart: off + 20, ByteEnd: hdrEnd})
	}
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "tcp",
		Title:     fmt.Sprintf("Transmission Control Protocol, Src Port: %d, Dst Port: %d, Seq: %d, Ack: %d, Len: %d", srcPort, dstPort, seqNum, ackNum, payLen),
		ByteStart: off,
		ByteEnd:   hdrEnd,
		Fields:    fields,
	})

	if flags&TCPFlagRST != 0 {
		row.ExpertSeverity = "error"
		row.ExpertNote = "[TCP RST]"
	} else if win == 0 && (flags&TCPFlagSYN == 0) {
		row.ExpertSeverity = "warn"
		row.ExpertNote = "[TCP ZeroWindow]"
	}

	if payLen > 0 {
		dissectL7Payload(row, data, hdrEnd, srcPort, dstPort, true)
	}
}

func formatTCPFlagsBracket(fl uint8) string {
	var parts []string
	if fl&TCPFlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if fl&TCPFlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if fl&TCPFlagRST != 0 {
		parts = append(parts, "RST")
	}
	if fl&TCPFlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if fl&TCPFlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if fl&TCPFlagURG != 0 {
		parts = append(parts, "URG")
	}
	if fl&TCPFlagECE != 0 {
		parts = append(parts, "ECE")
	}
	if fl&TCPFlagCWR != 0 {
		parts = append(parts, "CWR")
	}
	if len(parts) == 0 {
		return "[NONE]"
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func decodeTCPOptions(opts []byte) string {
	var out []string
	i := 0
	for i < len(opts) {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			break
		}
		val := opts[i+2 : i+l]
		switch kind {
		case 2: // MSS
			if len(val) == 2 {
				out = append(out, fmt.Sprintf("MSS=%d", binary.BigEndian.Uint16(val)))
			}
		case 3: // Window Scale
			if len(val) == 1 {
				out = append(out, fmt.Sprintf("WS=%d", int(1)<<val[0]))
			}
		case 4: // SACK Permitted
			out = append(out, "SACK_PERM")
		case 8: // Timestamps
			if len(val) == 8 {
				tsVal := binary.BigEndian.Uint32(val[0:4])
				tsEcr := binary.BigEndian.Uint32(val[4:8])
				out = append(out, fmt.Sprintf("TSval=%d TSecr=%d", tsVal, tsEcr))
			}
		}
		i += l
	}
	return strings.Join(out, " ")
}

func dissectUDP(row *DiagPacketRow, data []byte, off int) {
	row.Proto = "UDP"
	row.L4Proto = "UDP"
	if off+8 > len(data) {
		row.Summary = "UDP (truncated header)"
		return
	}
	srcPort := int(binary.BigEndian.Uint16(data[off : off+2]))
	dstPort := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	udpLen := int(binary.BigEndian.Uint16(data[off+4 : off+6]))
	cksum := binary.BigEndian.Uint16(data[off+6 : off+8])

	row.SrcPort = srcPort
	row.DstPort = dstPort
	row.Source = net.JoinHostPort(row.SrcIP, strconv.Itoa(srcPort))
	row.Dest = net.JoinHostPort(row.DstIP, strconv.Itoa(dstPort))

	payStart := off + 8
	payLen := max(0, len(data)-payStart)
	if payLen > 0 {
		row.Payload = data[payStart:]
	}
	row.Summary = fmt.Sprintf("%d → %d Len=%d", srcPort, dstPort, payLen)
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "udp",
		Title:     fmt.Sprintf("User Datagram Protocol, Src Port: %d, Dst Port: %d, Len: %d", srcPort, dstPort, payLen),
		ByteStart: off,
		ByteEnd:   payStart,
		Fields: []LayerField{
			{Key: "Source Port", Value: strconv.Itoa(srcPort), ByteStart: off, ByteEnd: off + 2},
			{Key: "Destination Port", Value: strconv.Itoa(dstPort), ByteStart: off + 2, ByteEnd: off + 4},
			{Key: "Length", Value: strconv.Itoa(udpLen), ByteStart: off + 4, ByteEnd: off + 6},
			{Key: "Checksum", Value: fmt.Sprintf("0x%04x", cksum), ByteStart: off + 6, ByteEnd: off + 8},
		},
	})

	if payLen > 0 {
		dissectL7Payload(row, data, payStart, srcPort, dstPort, false)
	}
}

func dissectICMPv4(row *DiagPacketRow, data []byte, off int) {
	row.Proto = "ICMP"
	row.L4Proto = "ICMP"
	if off+4 > len(data) {
		row.Summary = "ICMP (truncated)"
		return
	}
	icmpType := data[off]
	code := data[off+1]
	cksum := binary.BigEndian.Uint16(data[off+2 : off+4])
	desc := fmt.Sprintf("Type %d, Code %d", icmpType, code)
	switch icmpType {
	case 0:
		desc = "Echo (ping) reply"
	case 3:
		desc = fmt.Sprintf("Destination unreachable (code=%d)", code)
		row.ExpertSeverity = "warn"
		row.ExpertNote = "[ICMP Unreachable]"
	case 8:
		desc = "Echo (ping) request"
	case 11:
		desc = "Time-to-live exceeded"
		row.ExpertSeverity = "warn"
		row.ExpertNote = "[ICMP TTL Exceeded]"
	}
	if (icmpType == 0 || icmpType == 8) && off+8 <= len(data) {
		id := binary.BigEndian.Uint16(data[off+4 : off+6])
		sq := binary.BigEndian.Uint16(data[off+6 : off+8])
		desc += fmt.Sprintf(" id=0x%04x, seq=%d", id, sq)
	}
	row.Summary = desc
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "icmp",
		Title:     "Internet Control Message Protocol — " + desc,
		ByteStart: off,
		ByteEnd:   len(data),
		Fields: []LayerField{
			{Key: "Type", Value: strconv.Itoa(int(icmpType)), ByteStart: off, ByteEnd: off + 1},
			{Key: "Code", Value: strconv.Itoa(int(code)), ByteStart: off + 1, ByteEnd: off + 2},
			{Key: "Checksum", Value: fmt.Sprintf("0x%04x", cksum), ByteStart: off + 2, ByteEnd: off + 4},
		},
	})
}

func dissectICMPv6(row *DiagPacketRow, data []byte, off int) {
	row.Proto = "ICMPv6"
	row.L4Proto = "ICMPv6"
	if off+4 > len(data) {
		row.Summary = "ICMPv6 (truncated)"
		return
	}
	t := data[off]
	code := data[off+1]
	desc := fmt.Sprintf("Type %d, Code %d", t, code)
	switch t {
	case 1:
		desc = "Destination Unreachable"
	case 128:
		desc = "Echo (ping) request"
	case 129:
		desc = "Echo (ping) reply"
	case 133:
		desc = "Router Solicitation"
	case 134:
		desc = "Router Advertisement"
	case 135:
		desc = "Neighbor Solicitation"
	case 136:
		desc = "Neighbor Advertisement"
	}
	row.Summary = desc
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "icmpv6",
		Title:     "Internet Control Message Protocol v6 — " + desc,
		ByteStart: off,
		ByteEnd:   len(data),
		Fields: []LayerField{
			{Key: "Type", Value: strconv.Itoa(int(t)), ByteStart: off, ByteEnd: off + 1},
			{Key: "Code", Value: strconv.Itoa(int(code)), ByteStart: off + 1, ByteEnd: off + 2},
		},
	})
}

func dissectL7Payload(row *DiagPacketRow, data []byte, off, srcPort, dstPort int, isTCP bool) {
	payload := data[off:]
	if len(payload) == 0 {
		return
	}

	// 1. DNS / mDNS (Port 53 or 5353; TCP DNS has 2-byte length prefix)
	if srcPort == 53 || dstPort == 53 || srcPort == 5353 || dstPort == 5353 {
		dnsStart := off
		if isTCP {
			if len(payload) < 14 {
				return
			}
			dnsStart = off + 2
		}
		if dissectDNS(row, data, dnsStart) {
			return
		}
	}

	// 2. SSH Protocol Banner (`SSH-2.0-...`)
	if isTCP && bytes.HasPrefix(payload, []byte("SSH-")) {
		lineEnd := bytes.IndexAny(payload, "\r\n")
		banner := string(payload)
		if lineEnd > 0 {
			banner = string(payload[:lineEnd])
		}
		if len(banner) > 96 {
			banner = banner[:96]
		}
		row.Proto = "SSH"
		row.L7Proto = "SSH"
		row.Summary = "Protocol: " + banner
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "ssh",
			Title:     "SSH Protocol — " + banner,
			ByteStart: off,
			ByteEnd:   len(data),
			Fields: []LayerField{
				{Key: "Protocol Banner", Value: banner, ByteStart: off, ByteEnd: len(data)},
			},
		})
		return
	}

	// 3. TLS Record Layer (`ContentType` 20..23 + `0x03 0x00..0x04`)
	if isTCP && len(payload) >= 5 && payload[0] >= 20 && payload[0] <= 23 && payload[1] == 0x03 && payload[2] <= 0x04 {
		if dissectTLS(row, data, off) {
			return
		}
	}

	// 4. HTTP/1.x Request or Response
	if isTCP && looksLikeHTTP1(payload) {
		if dissectHTTP1(row, data, off) {
			return
		}
	}

	// 5. DHCP (UDP 67/68) or NTP (UDP 123)
	if !isTCP && (srcPort == 67 || dstPort == 67 || srcPort == 68 || dstPort == 68) && len(payload) >= 240 {
		row.Proto = "DHCP"
		row.L7Proto = "DHCP"
		op := "Boot Request"
		if payload[0] == 2 {
			op = "Boot Reply"
		}
		row.Summary = fmt.Sprintf("DHCP %s (xid=0x%08x)", op, binary.BigEndian.Uint32(payload[4:8]))
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "dhcp",
			Title:     "Dynamic Host Configuration Protocol — " + op,
			ByteStart: off,
			ByteEnd:   len(data),
		})
		return
	}
	if !isTCP && (srcPort == 123 || dstPort == 123) && len(payload) >= 48 {
		row.Proto = "NTP"
		row.L7Proto = "NTP"
		ver := (payload[0] >> 3) & 0x07
		mode := payload[0] & 0x07
		row.Summary = fmt.Sprintf("NTPv%d Mode=%d", ver, mode)
		row.Layers = append(row.Layers, ProtocolLayer{
			ID:        "ntp",
			Title:     fmt.Sprintf("Network Time Protocol (v%d, mode %d)", ver, mode),
			ByteStart: off,
			ByteEnd:   len(data),
		})
	}
}

func dissectDNS(row *DiagPacketRow, data []byte, off int) bool {
	msg := data[off:]
	if len(msg) < 12 {
		return false
	}
	txID := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	isResp := (flags & 0x8000) != 0
	rcode := int(flags & 0x000f)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount > 32 || (qdCount == 0 && anCount == 0) {
		return false
	}

	pos := 12
	var qName, qTypeStr string
	for q := 0; q < qdCount && pos < len(msg); q++ {
		name, nextPos, ok := readDNSName(msg, pos, 0)
		if !ok || nextPos+4 > len(msg) {
			return false
		}
		qt := binary.BigEndian.Uint16(msg[nextPos : nextPos+2])
		if q == 0 {
			qName = name
			qTypeStr = dnsTypeName(qt)
		}
		pos = nextPos + 4
	}

	var answers []string
	for a := 0; a < min(anCount, 8) && pos < len(msg); a++ {
		_, nextPos, ok := readDNSName(msg, pos, 0)
		if !ok || nextPos+10 > len(msg) {
			break
		}
		at := binary.BigEndian.Uint16(msg[nextPos : nextPos+2])
		rdLen := int(binary.BigEndian.Uint16(msg[nextPos+8 : nextPos+10]))
		rdStart := nextPos + 10
		if rdStart+rdLen > len(msg) {
			break
		}
		rdata := msg[rdStart : rdStart+rdLen]
		switch at {
		case 1: // A
			if len(rdata) == 4 {
				answers = append(answers, "A "+net.IP(rdata).String())
			}
		case 28: // AAAA
			if len(rdata) == 16 {
				answers = append(answers, "AAAA "+net.IP(rdata).String())
			}
		case 5, 12: // CNAME / PTR
			if cname, _, cOK := readDNSName(msg, rdStart, 0); cOK && cname != "" {
				answers = append(answers, dnsTypeName(at)+" "+cname)
			}
		}
		pos = rdStart + rdLen
	}

	rcodeStr := dnsRCodeName(rcode)
	row.Proto = "DNS"
	row.L7Proto = "DNS"
	row.DNSQuery = qName
	row.DNSQType = qTypeStr
	row.DNSRCode = rcodeStr
	row.DNSAnswers = answers

	if isResp {
		ansPart := ""
		if len(answers) > 0 {
			ansPart = " " + strings.Join(answers, ", ")
		}
		row.Summary = fmt.Sprintf("Standard query response 0x%04x %s %s (%s)%s", txID, qTypeStr, qName, rcodeStr, ansPart)
		if rcode != 0 {
			row.ExpertSeverity = "warn"
			row.ExpertNote = "[DNS " + rcodeStr + "]"
		}
	} else {
		row.Summary = fmt.Sprintf("Standard query 0x%04x %s %s", txID, qTypeStr, qName)
	}

	fields := []LayerField{
		{Key: "Transaction ID", Value: fmt.Sprintf("0x%04x", txID), ByteStart: off, ByteEnd: off + 2},
		{Key: "Flags", Value: fmt.Sprintf("0x%04x (%s)", flags, rcodeStr), ByteStart: off + 2, ByteEnd: off + 4},
		{Key: "Questions", Value: strconv.Itoa(qdCount), ByteStart: off + 4, ByteEnd: off + 6},
		{Key: "Answer RRs", Value: strconv.Itoa(anCount), ByteStart: off + 6, ByteEnd: off + 8},
	}
	if qName != "" {
		fields = append(fields, LayerField{Key: "Query", Value: qTypeStr + " " + qName, ByteStart: off + 12, ByteEnd: len(data)})
	}
	if len(answers) > 0 {
		fields = append(fields, LayerField{Key: "Answers", Value: strings.Join(answers, "; "), ByteStart: off + 12, ByteEnd: len(data)})
	}
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "dns",
		Title:     "Domain Name System — " + row.Summary,
		ByteStart: off,
		ByteEnd:   len(data),
		Fields:    fields,
	})
	return true
}

func readDNSName(msg []byte, start, depth int) (string, int, bool) {
	if depth > 12 || start >= len(msg) {
		return "", start, false
	}
	var labels []string
	pos := start
	endPos := -1
	jumped := false

	for steps := 0; steps < 64; steps++ {
		if pos >= len(msg) {
			return "", pos, false
		}
		b := msg[pos]
		if b == 0 {
			if !jumped {
				endPos = pos + 1
			}
			break
		}
		// RFC 1035 compression pointer `11xxxxxx xxxxxxxx`
		if (b & 0xc0) == 0xc0 {
			if pos+1 >= len(msg) {
				return "", pos, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if ptr >= len(msg) {
				return "", pos, false
			}
			if !jumped {
				endPos = pos + 2
				jumped = true
			}
			pos = ptr
			depth++
			if depth > 12 {
				return "", start, false
			}
			continue
		}
		if (b & 0xc0) != 0 {
			return "", pos, false
		}
		l := int(b)
		pos++
		if pos+l > len(msg) {
			return "", pos, false
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if endPos < 0 {
		endPos = pos
	}
	if len(labels) == 0 {
		return "<Root>", endPos, true
	}
	return strings.Join(labels, "."), endPos, true
}

func dnsTypeName(qt uint16) string {
	switch qt {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", qt)
	}
}

func dnsRCodeName(rc int) string {
	switch rc {
	case 0:
		return "NoError"
	case 1:
		return "FormErr"
	case 2:
		return "ServFail"
	case 3:
		return "NXDomain"
	case 5:
		return "Refused"
	default:
		return fmt.Sprintf("RCode%d", rc)
	}
}

func looksLikeHTTP1(p []byte) bool {
	for _, pfx := range [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("DELETE "),
		[]byte("HEAD "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
		[]byte("HTTP/1.0 "), []byte("HTTP/1.1 "),
	} {
		if bytes.HasPrefix(p, pfx) {
			return true
		}
	}
	return false
}

func dissectHTTP1(row *DiagPacketRow, data []byte, off int) bool {
	raw := string(data[off:])
	hdrBlock := raw
	bodyPreview := ""
	if sep := strings.Index(raw, "\r\n\r\n"); sep >= 0 {
		hdrBlock = raw[:sep]
		body := strings.TrimSpace(raw[sep+4:])
		if len(body) > 96 {
			body = body[:96] + "…"
		}
		bodyPreview = toPrintableSingleLine(body)
	}
	lines := strings.Split(strings.ReplaceAll(hdrBlock, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return false
	}
	firstLine := strings.TrimSpace(lines[0])
	if len(firstLine) > 140 {
		firstLine = firstLine[:140]
	}

	row.Proto = "HTTP"
	row.L7Proto = "HTTP"
	row.Summary = firstLine

	fields := []LayerField{
		{Key: "Start Line", Value: firstLine, ByteStart: off, ByteEnd: min(len(data), off+len(firstLine))},
	}

	if strings.HasPrefix(firstLine, "HTTP/1.") {
		parts := strings.Fields(firstLine)
		if len(parts) >= 2 {
			code, _ := strconv.Atoi(parts[1])
			row.HTTPStatus = code
			if code >= 500 {
				row.ExpertSeverity = "error"
				row.ExpertNote = fmt.Sprintf("[HTTP %d]", code)
			} else if code >= 400 {
				row.ExpertSeverity = "warn"
				row.ExpertNote = fmt.Sprintf("[HTTP %d]", code)
			}
		}
	} else {
		parts := strings.Fields(firstLine)
		if len(parts) >= 2 {
			row.HTTPMethod = parts[0]
			row.HTTPURI = parts[1]
		}
	}

	for i := 1; i < min(len(lines), 16); i++ {
		k, v, ok := strings.Cut(lines[i], ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if strings.EqualFold(k, "Host") {
			row.HTTPHost = v
		}
		fields = append(fields, LayerField{Key: k, Value: v, ByteStart: off, ByteEnd: len(data)})
	}
	if row.HTTPHost != "" && row.HTTPMethod != "" {
		row.Summary = fmt.Sprintf("%s %s (Host: %s)", row.HTTPMethod, row.HTTPURI, row.HTTPHost)
	}
	if bodyPreview != "" {
		fields = append(fields, LayerField{Key: "Body Preview", Value: bodyPreview, ByteStart: off, ByteEnd: len(data)})
	}

	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "http",
		Title:     "Hypertext Transfer Protocol — " + firstLine,
		ByteStart: off,
		ByteEnd:   len(data),
		Fields:    fields,
	})
	return true
}

func toPrintableSingleLine(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 32 && b <= 126 {
			sb.WriteByte(b)
		} else if b == '\n' || b == '\r' || b == '\t' {
			sb.WriteByte(' ')
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func dissectTLS(row *DiagPacketRow, data []byte, off int) bool {
	p := data[off:]
	if len(p) < 5 {
		return false
	}
	ct := p[0]
	ver := binary.BigEndian.Uint16(p[1:3])
	recLen := int(binary.BigEndian.Uint16(p[3:5]))
	if recLen <= 0 || recLen > 18432 {
		return false
	}
	verStr := tlsVersionName(ver)
	ctStr := "Record"
	switch ct {
	case 20:
		ctStr = "Change Cipher Spec"
	case 21:
		ctStr = "Alert"
		if row.ExpertNote == "" {
			row.ExpertSeverity = "warn"
			row.ExpertNote = "[TLS Alert]"
		}
	case 22:
		ctStr = "Handshake"
	case 23:
		ctStr = "Application Data"
	}

	row.Proto = "TLS"
	row.L7Proto = "TLS"
	row.TLSVersion = verStr
	summary := fmt.Sprintf("%s %s (%d bytes)", verStr, ctStr, recLen)

	fields := []LayerField{
		{Key: "Content Type", Value: fmt.Sprintf("%s (%d)", ctStr, ct), ByteStart: off, ByteEnd: off + 1},
		{Key: "Record Version", Value: fmt.Sprintf("%s (0x%04x)", verStr, ver), ByteStart: off + 1, ByteEnd: off + 3},
		{Key: "Length", Value: strconv.Itoa(recLen), ByteStart: off + 3, ByteEnd: off + 5},
	}

	if ct == 22 && len(p) >= 9 {
		hsType := p[5]
		switch hsType {
		case 1: // ClientHello
			sni, alpn, maxVer := parseTLSClientHello(p[5:])
			if maxVer != "" {
				verStr = maxVer
				row.TLSVersion = verStr
			}
			row.TLSSNI = sni
			row.TLSALPN = alpn
			summary = verStr + " Client Hello"
			if sni != "" {
				summary += " (SNI: " + sni + ")"
				fields = append(fields, LayerField{Key: "Server Name (SNI)", Value: sni, ByteStart: off + 5, ByteEnd: len(data)})
			}
			if alpn != "" {
				fields = append(fields, LayerField{Key: "ALPN Protocols", Value: alpn, ByteStart: off + 5, ByteEnd: len(data)})
			}
		case 2: // ServerHello
			negVer := parseTLSServerHelloVersion(p[5:])
			if negVer != "" {
				verStr = negVer
				row.TLSVersion = verStr
			}
			summary = verStr + " Server Hello"
		case 11:
			summary = verStr + " Certificate"
		case 16:
			summary = verStr + " Client Key Exchange"
		}
		fields = append(fields, LayerField{Key: "Handshake Message", Value: summary, ByteStart: off + 5, ByteEnd: len(data)})
	}

	row.Summary = summary
	row.Layers = append(row.Layers, ProtocolLayer{
		ID:        "tls",
		Title:     "Transport Layer Security — " + summary,
		ByteStart: off,
		ByteEnd:   len(data),
		Fields:    fields,
	})
	return true
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSLv3"
	case 0x0301:
		return "TLSv1.0"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	default:
		return "TLS"
	}
}

func parseTLSClientHello(hs []byte) (sni string, alpn string, ver string) {
	// hs[0] = 1 (ClientHello), hs[1..3] = 24-bit len, hs[4..5] = client_version, hs[6..37] = random (32B)
	if len(hs) < 42 {
		return "", "", ""
	}
	cVer := binary.BigEndian.Uint16(hs[4:6])
	ver = tlsVersionName(cVer)
	pos := 38
	// Session ID
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return "", "", ver
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return "", "", ver
	}
	// Compression Methods
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", "", ver
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := min(len(hs), pos+extTotal)
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		eb := hs[pos : pos+extLen]
		switch extType {
		case 0x0000: // server_name (SNI)
			if len(eb) >= 5 {
				nameType := eb[2]
				nameLen := int(binary.BigEndian.Uint16(eb[3:5]))
				if nameType == 0 && 5+nameLen <= len(eb) {
					sni = string(eb[5 : 5+nameLen])
				}
			}
		case 0x0010: // ALPN
			if len(eb) >= 3 {
				var protos []string
				p := 2
				for p < len(eb) {
					l := int(eb[p])
					p++
					if l > 0 && p+l <= len(eb) {
						protos = append(protos, string(eb[p:p+l]))
					}
					p += l
				}
				alpn = strings.Join(protos, ", ")
			}
		case 0x002b: // supported_versions
			if len(eb) >= 3 {
				listLen := int(eb[0])
				for k := 1; k+1 < min(len(eb), 1+listLen); k += 2 {
					if binary.BigEndian.Uint16(eb[k:k+2]) == 0x0304 {
						ver = "TLSv1.3"
					}
				}
			}
		}
		pos += extLen
	}
	return sni, alpn, ver
}

func parseTLSServerHelloVersion(hs []byte) string {
	if len(hs) < 40 {
		return ""
	}
	ver := tlsVersionName(binary.BigEndian.Uint16(hs[4:6]))
	pos := 38
	sidLen := int(hs[pos])
	pos += 1 + sidLen + 2 + 1 // + cipher_suite(2) + compression(1)
	if pos+2 > len(hs) {
		return ver
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := min(len(hs), pos+extTotal)
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x002b && extLen == 2 && binary.BigEndian.Uint16(hs[pos:pos+2]) == 0x0304 {
			return "TLSv1.3"
		}
		pos += extLen
	}
	return ver
}
