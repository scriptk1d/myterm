/**
 * @file stats.go
 * @brief Stateful TCP/UDP flow tracker, Wireshark Expert Anomaly detector, bidirectional Follow-Stream reassembler,
 *        Protocol Hierarchy analyzer, Top Endpoints/Conversations aggregator, Packet Length histogram, and IO rate series.
 * @ingroup netdiag
 */
package netdiag

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type streamKey struct {
	proto string
	epLow string
	epHi  string
}

type tcpDirSeqState struct {
	initialized bool
	maxNextSeq  uint32
}

// FlowTracker assigns deterministic Wireshark-style `StreamID` indices, computes relative/delta packet times,
// and detects TCP Retransmission / Out-of-Order sequence anomalies in real time.
const DefaultMaxTrackedFlows = 65536

type FlowTracker struct {
	firstTS    time.Time
	prevTS     time.Time
	nextStream int
	maxFlows   int
	fifo       []streamKey
	fifoHead   int
	streams    map[streamKey]int
	streamInit map[int]string // streamID -> initiator endpoint (Dir 0 = A->B)
	tcpSeqMax  map[string]*tcpDirSeqState
}

// NewFlowTracker initializes a fresh stateful capture flow tracker.
func NewFlowTracker() *FlowTracker {
	return NewFlowTrackerWithLimit(DefaultMaxTrackedFlows)
}

// NewFlowTrackerWithLimit initializes a FlowTracker capped at maxFlows active stream tuples.
func NewFlowTrackerWithLimit(maxFlows int) *FlowTracker {
	if maxFlows <= 0 {
		maxFlows = DefaultMaxTrackedFlows
	}
	return &FlowTracker{
		maxFlows:   maxFlows,
		streams:    make(map[streamKey]int),
		streamInit: make(map[int]string),
		tcpSeqMax:  make(map[string]*tcpDirSeqState),
	}
}

func (ft *FlowTracker) evictOldestIfNeeded() {
	limit := ft.maxFlows
	if limit <= 0 {
		limit = DefaultMaxTrackedFlows
	}
	for len(ft.streams) >= limit && ft.fifoHead < len(ft.fifo) {
		oldestKey := ft.fifo[ft.fifoHead]
		ft.fifo[ft.fifoHead] = streamKey{}
		ft.fifoHead++
		if sid, ok := ft.streams[oldestKey]; ok {
			delete(ft.streams, oldestKey)
			delete(ft.streamInit, sid)
			delete(ft.tcpSeqMax, fmt.Sprintf("%d:0", sid))
			delete(ft.tcpSeqMax, fmt.Sprintf("%d:1", sid))
		}
	}
	if ft.fifoHead > 4096 && ft.fifoHead*2 >= len(ft.fifo) {
		ft.fifo = append([]streamKey(nil), ft.fifo[ft.fifoHead:]...)
		ft.fifoHead = 0
	}
}

// Observe enriches `row` with `RelSec`, `DeltaSec`, bidirectional `StreamID` + `StreamDir`, and TCP sequence anomaly flags.
func (ft *FlowTracker) Observe(row *DiagPacketRow) {
	if ft == nil || row == nil {
		return
	}
	if !row.Timestamp.IsZero() {
		if ft.firstTS.IsZero() {
			ft.firstTS = row.Timestamp
			ft.prevTS = row.Timestamp
		}
		row.RelSec = max(0, row.Timestamp.Sub(ft.firstTS).Seconds())
		row.DeltaSec = max(0, row.Timestamp.Sub(ft.prevTS).Seconds())
		ft.prevTS = row.Timestamp
	}

	if (row.L4Proto == "TCP" || row.L4Proto == "UDP") && row.Source != "" && row.Dest != "" {
		a, b := row.Source, row.Dest
		if a > b {
			a, b = b, a
		}
		sk := streamKey{proto: row.L4Proto, epLow: a, epHi: b}
		sid, exists := ft.streams[sk]
		if !exists {
			ft.evictOldestIfNeeded()
			sid = ft.nextStream
			ft.nextStream++
			ft.streams[sk] = sid
			ft.streamInit[sid] = row.Source
			ft.fifo = append(ft.fifo, sk)
		}
		row.StreamID = sid
		if ft.streamInit[sid] == row.Source {
			row.StreamDir = 0
		} else {
			row.StreamDir = 1
		}

		if row.L4Proto == "TCP" && len(row.RawBytes) > 0 {
			dirKey := fmt.Sprintf("%d:%d", sid, row.StreamDir)
			st := ft.tcpSeqMax[dirKey]
			if st == nil {
				st = &tcpDirSeqState{}
				ft.tcpSeqMax[dirKey] = st
			}
			adv := uint32(len(row.Payload))
			if row.TCPFlags&TCPFlagSYN != 0 {
				adv++
			}
			if row.TCPFlags&TCPFlagFIN != 0 {
				adv++
			}
			nextSeq := row.TCPSeq + adv
			if !st.initialized || (row.TCPFlags&TCPFlagSYN != 0 && (row.TCPFlags&TCPFlagACK == 0)) {
				st.initialized = true
				st.maxNextSeq = nextSeq
			} else {
				// Unsigned 32-bit sequence wraparound comparison
				diff := int32(row.TCPSeq - st.maxNextSeq)
				if adv > 0 && diff < 0 && row.ExpertNote == "" {
					row.ExpertSeverity = "warn"
					row.ExpertNote = "[TCP Retransmission]"
				}
				if int32(nextSeq-st.maxNextSeq) > 0 {
					st.maxNextSeq = nextSeq
				}
			}
		}
	}
}

// StreamChunk represents one directional application payload turn inside `Follow TCP / UDP Stream`.
type StreamChunk struct {
	PacketSeq uint64
	TimeText  string
	Dir       int // 0 = Client -> Server (A -> B), 1 = Server -> Client (B -> A)
	Sender    string
	Bytes     []byte
}

// ReassembledStream holds the complete reassembled conversation for `tcp.stream == N` or `udp.stream == N`.
type ReassembledStream struct {
	Proto        string
	StreamID     int
	EndpointA    string
	EndpointB    string
	TotalPackets int
	BytesAtoB    int
	BytesBtoA    int
	Chunks       []StreamChunk
}

// FormatStreamChunkText formats a StreamChunk's payload in `"ascii"`, `"utf8"`, or `"hex"` mode.
func FormatStreamChunkText(data []byte, mode string) string {
	switch strings.ToLower(mode) {
	case "hex":
		lines := FormatHexASCIIDump(data, 0, 0)
		var sb strings.Builder
		for i, ln := range lines {
			if i > 0 {
				sb.WriteByte('\n')
			}
			fmt.Fprintf(&sb, "%s  %-23s  %-23s  %s", ln.OffsetText, ln.HexLeft, ln.HexRight, ln.ASCIIText)
		}
		return sb.String()
	case "utf8":
		return strings.ToValidUTF8(string(data), "")
	default: // "ascii"
		var sb strings.Builder
		sb.Grow(len(data))
		for _, b := range data {
			if (b >= 32 && b <= 126) || b == '\n' || b == '\t' {
				sb.WriteByte(b)
			} else if b == '\r' {
				continue
			} else {
				sb.WriteByte('.')
			}
		}
		return sb.String()
	}
}

// ReassembleStream extracts all packets & application payload turns belonging to `(proto, streamID)`.
func ReassembleStream(rows []DiagPacketRow, proto string, streamID int) ReassembledStream {
	pUp := strings.ToUpper(strings.TrimSpace(proto))
	res := ReassembledStream{
		Proto:    pUp,
		StreamID: streamID,
	}
	if streamID < 0 {
		return res
	}
	for _, r := range rows {
		if r.StreamID != streamID || (pUp != "" && r.L4Proto != pUp) {
			continue
		}
		if res.Proto == "" {
			res.Proto = r.L4Proto
		}
		if res.EndpointA == "" {
			if r.StreamDir == 0 {
				res.EndpointA = r.Source
				res.EndpointB = r.Dest
			} else {
				res.EndpointA = r.Dest
				res.EndpointB = r.Source
			}
		}
		res.TotalPackets++
		if len(r.Payload) == 0 {
			continue
		}
		if r.StreamDir == 0 {
			res.BytesAtoB += len(r.Payload)
		} else {
			res.BytesBtoA += len(r.Payload)
		}
		// Coalesce consecutive chunks in the same direction for cleaner reading (capped at 16KB per chunk)
		if n := len(res.Chunks); n > 0 && res.Chunks[n-1].Dir == r.StreamDir && len(res.Chunks[n-1].Bytes)+len(r.Payload) <= 16384 {
			res.Chunks[n-1].Bytes = append(res.Chunks[n-1].Bytes, r.Payload...)
		} else {
			cp := append([]byte(nil), r.Payload...)
			res.Chunks = append(res.Chunks, StreamChunk{
				PacketSeq: r.Seq,
				TimeText:  r.TimeText,
				Dir:       r.StreamDir,
				Sender:    r.Source,
				Bytes:     cp,
			})
		}
	}
	return res
}

// ProtoStat summarizes packet & byte share for one protocol in the Wireshark Protocol Hierarchy table.
type ProtoStat struct {
	Proto      string
	Packets    int
	PctPackets float64
	Bytes      int64
	PctBytes   float64
}

// EndpointStat summarizes TX/RX traffic for one IP or MAC endpoint.
type EndpointStat struct {
	Address    string
	TotalPkts  int
	TotalBytes int64
	TxPkts     int
	TxBytes    int64
	RxPkts     int
	RxBytes    int64
}

// ConversationStat summarizes one bidirectional L4 conversation (`StreamID`).
type ConversationStat struct {
	StreamID    int
	Proto       string
	EndpointA   string
	EndpointB   string
	TotalPkts   int
	TotalBytes  int64
	PktsAtoB    int
	BytesAtoB   int64
	PktsBtoA    int
	BytesBtoA   int64
	StartSec    float64
	EndSec      float64
	DurationSec float64
	L7Proto     string
	ExpertCount int
}

// SizeBucket summarizes one packet-size histogram bin.
type SizeBucket struct {
	Label   string
	Packets int
	Pct     float64
}

// IOBucket summarizes 1-second throughput for the IO graph.
type IOBucket struct {
	SecondOffset int
	Packets      int
	Bytes        int64
}

// CaptureStats aggregates Wireshark-style statistics across a packet capture buffer.
type CaptureStats struct {
	TotalPackets    int
	TotalBytes      int64
	DurationSec     float64
	AvgPPS          float64
	AvgBytesPerSec  float64
	ExpertWarnCount int
	ExpertErrCount  int
	ExpertByKind    map[string]int

	Protocols     []ProtoStat
	Endpoints     []EndpointStat
	Conversations []ConversationStat
	SizeBuckets   []SizeBucket
	IOSeries      []IOBucket
}

// ComputeCaptureStats calculates Protocol Hierarchy, Endpoints, Conversations, Packet Lengths, IO Rate, and Expert counts.
func ComputeCaptureStats(rows []DiagPacketRow) CaptureStats {
	st := CaptureStats{
		TotalPackets: len(rows),
		ExpertByKind: make(map[string]int),
	}
	if len(rows) == 0 {
		return st
	}

	protoMap := make(map[string]*ProtoStat)
	epMap := make(map[string]*EndpointStat)
	convMap := make(map[string]*ConversationStat)
	ioMap := make(map[int]*IOBucket)
	maxSec := 0.0

	sizeBins := []struct {
		label string
		lo    int
		hi    int
		cnt   int
	}{
		{"0 – 63 B", 0, 63, 0},
		{"64 – 127 B", 64, 127, 0},
		{"128 – 255 B", 128, 255, 0},
		{"256 – 511 B", 256, 511, 0},
		{"512 – 1023 B", 512, 1023, 0},
		{"1024 – 1518 B", 1024, 1518, 0},
		{"1519+ B (Jumbo)", 1519, math.MaxInt32, 0},
	}

	for _, r := range rows {
		bLen := int64(max(0, r.Length))
		st.TotalBytes += bLen
		if r.RelSec > maxSec {
			maxSec = r.RelSec
		}

		if r.ExpertNote != "" {
			st.ExpertByKind[r.ExpertNote]++
			if r.ExpertSeverity == "error" {
				st.ExpertErrCount++
			} else {
				st.ExpertWarnCount++
			}
		}

		// Protocol Hierarchy
		ps := protoMap[r.Proto]
		if ps == nil {
			ps = &ProtoStat{Proto: r.Proto}
			protoMap[r.Proto] = ps
		}
		ps.Packets++
		ps.Bytes += bLen

		// Endpoints (IP preferred, fallback to Source/Dest)
		srcAddr := r.SrcIP
		if srcAddr == "" {
			srcAddr = r.Source
		}
		dstAddr := r.DstIP
		if dstAddr == "" {
			dstAddr = r.Dest
		}
		if srcAddr != "" {
			es := epMap[srcAddr]
			if es == nil {
				es = &EndpointStat{Address: srcAddr}
				epMap[srcAddr] = es
			}
			es.TotalPkts++
			es.TotalBytes += bLen
			es.TxPkts++
			es.TxBytes += bLen
		}
		if dstAddr != "" {
			ed := epMap[dstAddr]
			if ed == nil {
				ed = &EndpointStat{Address: dstAddr}
				epMap[dstAddr] = ed
			}
			if dstAddr != srcAddr {
				ed.TotalPkts++
				ed.TotalBytes += bLen
			}
			ed.RxPkts++
			ed.RxBytes += bLen
		}

		// Conversations
		if r.StreamID >= 0 {
			ck := fmt.Sprintf("%s:%d", r.L4Proto, r.StreamID)
			cs := convMap[ck]
			if cs == nil {
				epA, epB := r.Source, r.Dest
				if r.StreamDir == 1 {
					epA, epB = r.Dest, r.Source
				}
				cs = &ConversationStat{
					StreamID:  r.StreamID,
					Proto:     r.L4Proto,
					EndpointA: epA,
					EndpointB: epB,
					StartSec:  r.RelSec,
					EndSec:    r.RelSec,
				}
				convMap[ck] = cs
			}
			cs.TotalPkts++
			cs.TotalBytes += bLen
			if r.StreamDir == 0 {
				cs.PktsAtoB++
				cs.BytesAtoB += bLen
			} else {
				cs.PktsBtoA++
				cs.BytesBtoA += bLen
			}
			if r.RelSec < cs.StartSec {
				cs.StartSec = r.RelSec
			}
			if r.RelSec > cs.EndSec {
				cs.EndSec = r.RelSec
			}
			cs.DurationSec = max(0, cs.EndSec-cs.StartSec)
			if r.L7Proto != "" && cs.L7Proto == "" {
				cs.L7Proto = r.L7Proto
			}
			if r.ExpertNote != "" {
				cs.ExpertCount++
			}
		}

		// Size buckets
		for i := range sizeBins {
			if r.Length >= sizeBins[i].lo && r.Length <= sizeBins[i].hi {
				sizeBins[i].cnt++
				break
			}
		}

		// 1-second IO buckets (capped to 120 buckets for clean visualization)
		secIdx := min(119, max(0, int(r.RelSec)))
		ib := ioMap[secIdx]
		if ib == nil {
			ib = &IOBucket{SecondOffset: secIdx}
			ioMap[secIdx] = ib
		}
		ib.Packets++
		ib.Bytes += bLen
	}

	st.DurationSec = maxSec
	if maxSec > 0.001 {
		st.AvgPPS = float64(st.TotalPackets) / maxSec
		st.AvgBytesPerSec = float64(st.TotalBytes) / maxSec
	} else {
		st.AvgPPS = float64(st.TotalPackets)
		st.AvgBytesPerSec = float64(st.TotalBytes)
	}

	for _, ps := range protoMap {
		ps.PctPackets = (float64(ps.Packets) * 100) / float64(st.TotalPackets)
		if st.TotalBytes > 0 {
			ps.PctBytes = (float64(ps.Bytes) * 100) / float64(st.TotalBytes)
		}
		st.Protocols = append(st.Protocols, *ps)
	}
	sort.Slice(st.Protocols, func(i, j int) bool {
		if st.Protocols[i].Packets != st.Protocols[j].Packets {
			return st.Protocols[i].Packets > st.Protocols[j].Packets
		}
		return st.Protocols[i].Proto < st.Protocols[j].Proto
	})

	for _, es := range epMap {
		st.Endpoints = append(st.Endpoints, *es)
	}
	sort.Slice(st.Endpoints, func(i, j int) bool {
		if st.Endpoints[i].TotalBytes != st.Endpoints[j].TotalBytes {
			return st.Endpoints[i].TotalBytes > st.Endpoints[j].TotalBytes
		}
		return st.Endpoints[i].TotalPkts > st.Endpoints[j].TotalPkts
	})

	for _, cs := range convMap {
		st.Conversations = append(st.Conversations, *cs)
	}
	sort.Slice(st.Conversations, func(i, j int) bool {
		if st.Conversations[i].TotalBytes != st.Conversations[j].TotalBytes {
			return st.Conversations[i].TotalBytes > st.Conversations[j].TotalBytes
		}
		return st.Conversations[i].StreamID < st.Conversations[j].StreamID
	})

	for _, sb := range sizeBins {
		st.SizeBuckets = append(st.SizeBuckets, SizeBucket{
			Label:   sb.label,
			Packets: sb.cnt,
			Pct:     (float64(sb.cnt) * 100) / float64(st.TotalPackets),
		})
	}

	maxBucket := min(119, int(maxSec))
	for sIdx := 0; sIdx <= maxBucket; sIdx++ {
		if ib := ioMap[sIdx]; ib != nil {
			st.IOSeries = append(st.IOSeries, *ib)
		} else {
			st.IOSeries = append(st.IOSeries, IOBucket{SecondOffset: sIdx})
		}
	}
	return st
}
