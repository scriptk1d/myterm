/**
 * @file pcap.go
 * @brief Pure-Go zero-CGO libpcap (`.pcap`) binary reader, writer, dual-mode auto-detecting stream parser,
 *        and synthetic Ethernet/IP frame serializer for text-mode captures.
 * @ingroup netdiag
 */
package netdiag

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Standard libpcap Link-Layer Header Types (DLT_* / LINKTYPE_*).
const (
	LinkTypeNull      uint32 = 0   // BSD loopback encapsulation
	LinkTypeEthernet  uint32 = 1   // IEEE 802.3 Ethernet II
	LinkTypeRawLegacy uint32 = 12  // OpenBSD / DLT_RAW
	LinkTypeRawIP     uint32 = 101 // Raw IPv4 / IPv6
	LinkTypeLoop      uint32 = 108 // OpenBSD loopback
	LinkTypeLinuxSLL      uint32 = 113 // Linux "cooked" capture v1 (`tcpdump -i any`)
	LinkTypeApplePKTAP149 uint32 = 149 // Legacy macOS DLT_PKTAP (`tcpdump -i any`)
	LinkTypeApplePKTAP    uint32 = 258 // macOS LINKTYPE_PKTAP (`tcpdump -i any`)
	LinkTypeLinuxSLL2     uint32 = 276 // Linux "cooked" capture v2 (`tcpdump -i any` on libpcap >= 1.10)
)

const (
	pcapMagicMicrosLE uint32 = 0xa1b2c3d4
	pcapMagicMicrosBE uint32 = 0xd4c3b2a1
	pcapMagicNanosLE  uint32 = 0xa1b23c4d
	pcapMagicNanosBE  uint32 = 0x4d3cb2a1

	maxPCAPPacketBytes = 256 * 1024
)

// RawPCAPPacket holds a single raw frame decoded from a `.pcap` stream or file.
type RawPCAPPacket struct {
	Timestamp time.Time
	WireLen   int
	LinkType  uint32
	Data      []byte
}

// IsPCAPMagicHeader inspects the first 4 bytes of a stream and reports whether it is a binary libpcap header.
func IsPCAPMagicHeader(hdr4 []byte) bool {
	if len(hdr4) < 4 {
		return false
	}
	le := binary.LittleEndian.Uint32(hdr4[:4])
	switch le {
	case pcapMagicMicrosLE, pcapMagicMicrosBE, pcapMagicNanosLE, pcapMagicNanosBE:
		return true
	default:
		return false
	}
}

// ReadCaptureStream auto-detects whether `r` is a binary libpcap stream (`tcpdump -U -w -`) or line-oriented
// `tcpdump -nn -l` text output, dissects every packet + tracks flows/anomalies, and invokes `onPacket` in real time.
func ReadCaptureStream(r io.Reader, onPacket func(DiagPacketRow)) (uint32, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	peek4, err := br.Peek(4)
	if err != nil {
		if errors.Is(err, io.EOF) || len(peek4) == 0 {
			return LinkTypeEthernet, nil
		}
	}

	tracker := NewFlowTracker()
	if len(peek4) >= 4 && IsPCAPMagicHeader(peek4) {
		return readBinaryPCAPStream(br, tracker, onPacket)
	}
	return LinkTypeEthernet, readTextFallbackStream(br, tracker, onPacket)
}

func readBinaryPCAPStream(r io.Reader, tracker *FlowTracker, onPacket func(DiagPacketRow)) (uint32, error) {
	var ghdr [24]byte
	if _, err := io.ReadFull(r, ghdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return LinkTypeEthernet, nil
		}
		return LinkTypeEthernet, fmt.Errorf("pcap global header: %w", err)
	}

	rawMagic := binary.LittleEndian.Uint32(ghdr[0:4])
	var bo binary.ByteOrder = binary.LittleEndian
	isNanos := false
	switch rawMagic {
	case pcapMagicMicrosLE:
		bo = binary.LittleEndian
	case pcapMagicNanosLE:
		bo = binary.LittleEndian
		isNanos = true
	case pcapMagicMicrosBE:
		bo = binary.BigEndian
	case pcapMagicNanosBE:
		bo = binary.BigEndian
		isNanos = true
	default:
		return LinkTypeEthernet, fmt.Errorf("pcap: unrecognized magic 0x%08x", rawMagic)
	}

	linkType := bo.Uint32(ghdr[20:24])
	var seq uint64
	var rhdr [16]byte

	for {
		if _, err := io.ReadFull(r, rhdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return linkType, nil
			}
			return linkType, err
		}

		tsSec := int64(bo.Uint32(rhdr[0:4]))
		tsSub := int64(bo.Uint32(rhdr[4:8]))
		inclLen := int(bo.Uint32(rhdr[8:12]))
		origLen := int(bo.Uint32(rhdr[12:16]))

		if inclLen < 0 || inclLen > maxPCAPPacketBytes {
			return linkType, fmt.Errorf("pcap: corrupt packet incl_len %d", inclLen)
		}
		data := make([]byte, inclLen)
		if inclLen > 0 {
			if _, err := io.ReadFull(r, data); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return linkType, nil
				}
				return linkType, err
			}
		}

		nsec := tsSub * 1000
		if isNanos {
			nsec = tsSub
		}
		if nsec < 0 || nsec >= 1_000_000_000 {
			nsec = 0
		}
		ts := time.Unix(tsSec, nsec)
		if origLen < inclLen {
			origLen = inclLen
		}

		seq++
		row := DissectPacket(seq, RawPCAPPacket{
			Timestamp: ts,
			WireLen:   origLen,
			LinkType:  linkType,
			Data:      data,
		})
		tracker.Observe(&row)
		if onPacket != nil {
			onPacket(row)
		}
	}
}

func readTextFallbackStream(br *bufio.Reader, tracker *FlowTracker, onPacket func(DiagPacketRow)) error {
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var seq uint64
	var pendingMeta *PktmonLineMeta
	for sc.Scan() {
		line := sc.Text()
		if meta, isMeta := ParsePktmonMetaLine(line); isMeta {
			m := meta
			pendingMeta = &m
			continue
		}
		if row, ok := ParseLine(seq+1, line); ok {
			if pendingMeta != nil {
				if row.Length <= 0 && pendingMeta.OriginalSize > 0 {
					row.Length = pendingMeta.OriginalSize
				}
				if pendingMeta.Direction != "" && !strings.HasPrefix(row.Summary, "[") {
					row.Summary = "[" + pendingMeta.Direction + "] " + row.Summary
				}
				pendingMeta = nil
			}
			seq++
			tracker.Observe(&row)
			if onPacket != nil {
				onPacket(row)
			}
		}
	}
	return sc.Err()
}

// LoadPCAPFile reads and dissects all packets from a local `.pcap` file on disk.
func LoadPCAPFile(path string) ([]DiagPacketRow, uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	var rows []DiagPacketRow
	lt, err := ReadCaptureStream(f, func(pkt DiagPacketRow) {
		rows = append(rows, pkt)
	})
	if err != nil {
		return rows, lt, err
	}
	return rows, lt, nil
}

// ExportPCAP serializes captured packets into a standard Wireshark-compatible binary `.pcap` byte buffer.
// If rows come from different link types (or text fallback), frames are normalized cleanly when needed.
func ExportPCAP(rows []DiagPacketRow) ([]byte, error) {
	var buf bytes.Buffer
	if err := WritePCAP(&buf, rows); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SavePCAPFile writes captured packets to `savePath` as a binary `.pcap` file openable in Wireshark or `tcpdump -r`.
func SavePCAPFile(savePath string, rows []DiagPacketRow) error {
	data, err := ExportPCAP(rows)
	if err != nil {
		return err
	}
	return os.WriteFile(savePath, data, 0644)
}

// WritePCAP writes a standard Little-Endian microsecond libpcap v2.4 file (`0xa1b2c3d4`) to `w`.
func WritePCAP(w io.Writer, rows []DiagPacketRow) error {
	linkType := LinkTypeEthernet
	for _, r := range rows {
		if r.LinkType != 0 && len(r.RawBytes) > 0 {
			linkType = r.LinkType
			break
		}
	}

	// Global Header (24 bytes)
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], pcapMagicMicrosLE)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2) // version_major = 2
	binary.LittleEndian.PutUint16(ghdr[6:8], 4) // version_minor = 4
	binary.LittleEndian.PutUint32(ghdr[8:12], 0)
	binary.LittleEndian.PutUint32(ghdr[12:16], 0)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535) // snaplen
	binary.LittleEndian.PutUint32(ghdr[20:24], linkType)
	if _, err := w.Write(ghdr[:]); err != nil {
		return err
	}

	var rhdr [16]byte
	baseNow := time.Now()
	for i, r := range rows {
		raw := r.RawBytes
		if len(raw) == 0 && linkType == LinkTypeEthernet {
			raw = synthesizeEthernetFrameFromRow(r)
		}
		if len(raw) == 0 {
			continue
		}
		ts := r.Timestamp
		if ts.IsZero() {
			ts = baseNow.Add(time.Duration(i) * time.Millisecond)
		}
		origLen := r.WireLen
		if origLen < len(raw) {
			origLen = len(raw)
		}
		binary.LittleEndian.PutUint32(rhdr[0:4], uint32(max(int64(0), ts.Unix())))
		binary.LittleEndian.PutUint32(rhdr[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rhdr[8:12], uint32(len(raw)))
		binary.LittleEndian.PutUint32(rhdr[12:16], uint32(origLen))
		if _, err := w.Write(rhdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
	}
	return nil
}

// synthesizeEthernetFrameFromRow builds a valid minimal Ethernet II + IPv4 + TCP/UDP/ICMP header frame
// when a capture came from text-only fallback mode so Hex Dump and `.pcap` export always have valid wire bytes.
func synthesizeEthernetFrameFromRow(r DiagPacketRow) []byte {
	srcIP := net.ParseIP(r.SrcIP).To4()
	dstIP := net.ParseIP(r.DstIP).To4()
	if srcIP == nil {
		srcIP = net.IPv4(10, 0, 0, 1).To4()
	}
	if dstIP == nil {
		dstIP = net.IPv4(10, 0, 0, 2).To4()
	}

	var l4 []byte
	var ipProto uint8 = 6 // TCP
	switch r.L4Proto {
	case "UDP":
		ipProto = 17
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:2], uint16(max(0, min(65535, r.SrcPort))))
		binary.BigEndian.PutUint16(l4[2:4], uint16(max(0, min(65535, r.DstPort))))
		binary.BigEndian.PutUint16(l4[4:6], 8)
	case "ICMP":
		ipProto = 1
		l4 = []byte{8, 0, 0, 0, 0, 1, 0, uint8(r.Seq & 0xff)}
	default:
		ipProto = 6
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4[0:2], uint16(max(0, min(65535, r.SrcPort))))
		binary.BigEndian.PutUint16(l4[2:4], uint16(max(0, min(65535, r.DstPort))))
		binary.BigEndian.PutUint32(l4[4:8], uint32(r.Seq))
		l4[12] = 5 << 4
		fl := r.TCPFlags
		if fl == 0 {
			fl = TCPFlagACK
		}
		l4[13] = fl
		binary.BigEndian.PutUint16(l4[14:16], 64240)
	}

	ipHdr := make([]byte, 20)
	ipHdr[0] = 0x45
	totalIP := 20 + len(l4)
	binary.BigEndian.PutUint16(ipHdr[2:4], uint16(totalIP))
	binary.BigEndian.PutUint16(ipHdr[4:6], uint16(r.Seq&0xffff))
	ipHdr[6] = 0x40 // DF
	ipHdr[8] = 64   // TTL
	ipHdr[9] = ipProto
	copy(ipHdr[12:16], srcIP)
	copy(ipHdr[16:20], dstIP)

	eth := make([]byte, 14+len(ipHdr)+len(l4))
	copy(eth[0:6], []byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02})
	copy(eth[6:12], []byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01})
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	copy(eth[14:34], ipHdr)
	copy(eth[34:], l4)
	return eth
}

func buildFallbackLayersForTextRow(r DiagPacketRow) []ProtocolLayer {
	capLen := len(r.RawBytes)
	layers := []ProtocolLayer{
		{
			ID:        "frame",
			Title:     fmt.Sprintf("Frame %d: %d bytes captured (%s)", r.Seq, max(r.Length, capLen), r.TimeText),
			ByteStart: 0,
			ByteEnd:   capLen,
			Fields: []LayerField{
				{Key: "Frame Number", Value: fmt.Sprintf("%d", r.Seq)},
				{Key: "Arrival Time", Value: r.TimeText},
				{Key: "Protocol", Value: r.Proto},
			},
		},
	}
	if r.SrcIP != "" || r.DstIP != "" {
		layers = append(layers, ProtocolLayer{
			ID:        "ip",
			Title:     fmt.Sprintf("Internet Protocol, Src: %s, Dst: %s", r.SrcIP, r.DstIP),
			ByteStart: min(14, capLen),
			ByteEnd:   min(34, capLen),
			Fields: []LayerField{
				{Key: "Source Address", Value: r.SrcIP, ByteStart: min(26, capLen), ByteEnd: min(30, capLen)},
				{Key: "Destination Address", Value: r.DstIP, ByteStart: min(30, capLen), ByteEnd: min(34, capLen)},
			},
		})
	}
	layers = append(layers, ProtocolLayer{
		ID:        strings.ToLower(r.L4Proto),
		Title:     fmt.Sprintf("%s — %s", r.Proto, r.Summary),
		ByteStart: min(34, capLen),
		ByteEnd:   capLen,
		Fields: []LayerField{
			{Key: "Source Endpoint", Value: r.Source},
			{Key: "Destination Endpoint", Value: r.Dest},
			{Key: "Info Summary", Value: r.Summary},
		},
	})
	return layers
}
