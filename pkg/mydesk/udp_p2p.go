// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file udp_p2p.go
 * @brief Pure-Go Zero-CGO Reliable Framed UDP Stream (`UDPStreamConn` / `UDPListener`),
 *        UDP STUN Reflexive Endpoint Discovery, Local LAN Candidate Enumeration, and
 *        HMAC-Authenticated Simultaneous UDP NAT Hole Punching (`PunchUDPP2P`) for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Transport mode labels surfaced in ClientTelemetry, ViewerSnapshot, and the Remote Desktop HUD.
const (
	TransportLANDirectTCP = "LAN TCP"
	TransportLANDirectUDP = "LAN UDP"
	TransportUDPP2P       = "UDP P2P"
	TransportTCPRelay     = "TCP RELAY"
)

const (
	mudpMagic0 byte = 'M'
	mudpMagic1 byte = 'U'

	udpPktSYN      byte = 0x01
	udpPktSYNACK   byte = 0x02
	udpPktDATA     byte = 0x03
	udpPktACK      byte = 0x04
	udpPktPING     byte = 0x05
	udpPktFIN      byte = 0x06
	udpPktPunch    byte = 0x10
	udpPktPunchAck byte = 0x11
	udpPktSTUNReq  byte = 0x20
	udpPktSTUNResp byte = 0x21

	udpHeaderSize       = 28
	udpMaxPayloadSize   = 1200 // 1228B total wire datagram <= 1280B IPv6 minimum MTU (zero IP fragmentation)
	udpMaxInFlight      = 1280 // 1280 * 1200B = 1.536 MB sliding window (eliminates mid-keyframe window stalls at 60 FPS)
	udpMaxOOO           = 1280
	udpMaxWireSize      = udpHeaderSize + udpMaxPayloadSize
	udpMaxRxBufferSize  = 4 << 20 // 4 MiB per-stream rxBuf cap prevents OOM under slow reader
	udpMaxListenerConns = 128
	udpKernelSockBuf    = 4 * 1024 * 1024 // 4 MB SO_RCVBUF / SO_SNDBUF prevents OS kernel burst drops on LAN UDP

	// onLinkPreferenceWindow gives a directly attached L2 on-link subnet candidate up to 8 ms to beat
	// an off-link / NAT-hairpinned candidate when both exist in peerCandidates (0 ms delay when already on-link).
	onLinkPreferenceWindow = 8 * time.Millisecond
)

var (
	udpWireBufPool = sync.Pool{
		New: func() any {
			return new([udpMaxWireSize]byte)
		},
	}
	udpTxSegPool = sync.Pool{
		New: func() any {
			return &udpTxSegment{}
		},
	}
)

var (
	errUDPStreamClosed  = errors.New("mydesk udp: stream closed")
	errUDPStreamTimeout = errors.New("mydesk udp: I/O deadline exceeded")
)

type timeoutError struct{}

func (timeoutError) Error() string   { return errUDPStreamTimeout.Error() }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type udpTxSegment struct {
	buf       *[udpMaxWireSize]byte
	wireLen   int
	seq       uint32
	sentAt    time.Time
	retries   int
	gapCounts int
	refs      atomic.Int32
}

func acquireUDPTxSegment(connID uint64, pktType byte, seq, ack uint32, sack uint64, payload []byte, now time.Time) *udpTxSegment {
	seg := udpTxSegPool.Get().(*udpTxSegment)
	buf := udpWireBufPool.Get().(*[udpMaxWireSize]byte)
	n := encodeMUDPPacketInto(buf[:], connID, pktType, seq, ack, sack, payload)
	seg.buf = buf
	seg.wireLen = n
	seg.seq = seq
	seg.sentAt = now
	seg.retries = 0
	seg.gapCounts = 0
	seg.refs.Store(1)
	return seg
}

func (s *udpTxSegment) release() {
	if s == nil {
		return
	}
	if s.refs.Add(-1) == 0 {
		buf := s.buf
		s.buf = nil
		s.wireLen = 0
		if buf != nil {
			udpWireBufPool.Put(buf)
		}
		udpTxSegPool.Put(s)
	}
}

func encodeMUDPPacketInto(dst []byte, connID uint64, pktType byte, seq, ack uint32, sack uint64, payload []byte) int {
	total := udpHeaderSize + len(payload)
	dst[0] = mudpMagic0
	dst[1] = mudpMagic1
	dst[2] = pktType
	dst[3] = 0
	binary.BigEndian.PutUint64(dst[4:12], connID)
	binary.BigEndian.PutUint32(dst[12:16], seq)
	binary.BigEndian.PutUint32(dst[16:20], ack)
	binary.BigEndian.PutUint64(dst[20:28], sack)
	if len(payload) > 0 {
		copy(dst[udpHeaderSize:], payload)
	}
	return total
}

// UDPStreamConn implements a reliable, ordered, congestion-paced `net.Conn` over UDP with 64-packet Selective ACK (SACK)
// and fast retransmission so transient packet loss does not stall interactive mouse/keyboard or tile updates with 200ms TCP RTOs.
type UDPStreamConn struct {
	pconn          net.PacketConn
	ownsPacketConn bool
	peerAddr       atomic.Pointer[net.UDPAddr]
	localSubnets   []*net.IPNet
	connID         uint64
	transportMode  string
	onCloseHook    func()

	// Optional hole-punch responder context so late peer punch probes still receive valid PunchAck replies
	// after ownership of pconn transfers to UDPStreamConn.
	punchEnabled bool
	punchNonce   [16]byte
	punchIsHost  bool

	txMu        sync.Mutex
	txCond      *sync.Cond
	txNextSeq   uint32
	txUnacked   map[uint32]*udpTxSegment
	writeDead   time.Time
	writeClosed bool

	rxMu          sync.Mutex
	rxCond        *sync.Cond
	rxNextSeq     uint32
	rxOOO         map[uint32][]byte
	rxBuf         bytes.Buffer
	rxUnackedCnt  int
	readDead      time.Time
	peerFIN       bool
	peerFINSeq    uint32
	synAcked      atomic.Bool
	synAckCh      chan struct{}
	synAckOnce    sync.Once
	lastActivityN atomic.Int64

	mediaHandler atomic.Pointer[func([]byte, time.Time)]
	mediaRx      mediaFrameAssembler

	closeOnce sync.Once
	closedCh  chan struct{}
}

func (c *UDPStreamConn) setMediaPacketHandler(fn func([]byte, time.Time)) {
	if fn == nil {
		c.mediaHandler.Store(nil)
		return
	}
	c.mediaHandler.Store(&fn)
}

var _ net.Conn = (*UDPStreamConn)(nil)

type udpPunchResponderConfig struct {
	nonce        [16]byte
	isHost       bool
	localSubnets []*net.IPNet
}

func newUDPStreamConn(
	pconn net.PacketConn,
	ownsPacketConn bool,
	peerAddr *net.UDPAddr,
	connID uint64,
	transportMode string,
	alreadyConnected bool,
	onCloseHook func(),
	punchCfg *udpPunchResponderConfig,
) *UDPStreamConn {
	var subnets []*net.IPNet
	if punchCfg != nil && punchCfg.localSubnets != nil {
		subnets = punchCfg.localSubnets
	} else {
		subnets, _ = collectLocalIPv4Subnets()
	}
	c := &UDPStreamConn{
		pconn:          pconn,
		ownsPacketConn: ownsPacketConn,
		localSubnets:   subnets,
		connID:         connID,
		transportMode:  transportMode,
		onCloseHook:    onCloseHook,
		txNextSeq:      1,
		txUnacked:      make(map[uint32]*udpTxSegment, 64),
		rxNextSeq:      1,
		rxOOO:          make(map[uint32][]byte, 32),
		synAckCh:       make(chan struct{}),
		closedCh:       make(chan struct{}),
	}
	c.setPeerAddr(peerAddr)
	if punchCfg != nil {
		c.punchNonce = punchCfg.nonce
		c.punchIsHost = punchCfg.isHost
		c.punchEnabled = true
	}
	tuneUDPSocketBuffers(pconn)
	c.txCond = sync.NewCond(&c.txMu)
	c.rxCond = sync.NewCond(&c.rxMu)
	c.lastActivityN.Store(time.Now().UnixNano())
	if alreadyConnected {
		c.synAcked.Store(true)
		close(c.synAckCh)
	}
	if ownsPacketConn {
		go c.ownedReadLoop()
	}
	go c.retransmitAndKeepaliveLoop()
	return c
}

// MUDPMaxWindowBytes returns the maximum unacknowledged in-flight MUDP sliding window capacity in bytes.
func MUDPMaxWindowBytes() int {
	return udpMaxInFlight * udpMaxPayloadSize
}

func tuneUDPSocketBuffers(pconn net.PacketConn) {
	if uc, ok := pconn.(*net.UDPConn); ok && uc != nil {
		_ = uc.SetReadBuffer(udpKernelSockBuf)
		_ = uc.SetWriteBuffer(udpKernelSockBuf)
	}
}

// TransportMode returns the human-readable transport path label (`"LAN UDP"`, `"UDP P2P"`, etc.).
func (c *UDPStreamConn) TransportMode() string {
	return c.transportMode
}

func cloneUDPAddr(ua *net.UDPAddr) *net.UDPAddr {
	if ua == nil {
		return nil
	}
	cp := *ua
	if ua.IP != nil {
		cp.IP = append(net.IP(nil), ua.IP...)
	}
	return &cp
}

func (c *UDPStreamConn) setPeerAddr(ua *net.UDPAddr) {
	c.peerAddr.Store(cloneUDPAddr(ua))
}

func (c *UDPStreamConn) maybeUpgradePeerToOnLink(raddr *net.UDPAddr) {
	if raddr == nil || !isDirectOnLinkIP(raddr.IP, c.localSubnets) {
		return
	}
	cur := c.peerAddr.Load()
	if cur != nil && isDirectOnLinkIP(cur.IP, c.localSubnets) {
		return
	}
	c.setPeerAddr(raddr)
}

func (c *UDPStreamConn) encodePacket(pktType byte, seq, ack uint32, sack uint64, payload []byte) []byte {
	out := make([]byte, udpHeaderSize+len(payload))
	encodeMUDPPacketInto(out, c.connID, pktType, seq, ack, sack, payload)
	return out
}

// sendControlPacket transmits a 28-byte header-only control frame (`ACK`, `SYNACK`, `PING`, `FIN`)
// from a stack-allocated buffer with zero heap allocations.
func (c *UDPStreamConn) sendControlPacket(pktType byte, seq, ack uint32, sack uint64) error {
	var hdr [udpHeaderSize]byte
	encodeMUDPPacketInto(hdr[:], c.connID, pktType, seq, ack, sack, nil)
	return c.sendRaw(hdr[:])
}

func (c *UDPStreamConn) currentAckStateLocked() (uint32, uint64) {
	ack := c.rxNextSeq
	var sack uint64
	for bit := uint32(0); bit < 64; bit++ {
		if _, ok := c.rxOOO[ack+1+bit]; ok {
			sack |= 1 << bit
		}
	}
	return ack, sack
}

func (c *UDPStreamConn) currentAckState() (uint32, uint64) {
	c.rxMu.Lock()
	ack, sack := c.currentAckStateLocked()
	c.rxUnackedCnt = 0
	c.rxMu.Unlock()
	return ack, sack
}

func (c *UDPStreamConn) sendRaw(wire []byte) error {
	select {
	case <-c.closedCh:
		return errUDPStreamClosed
	default:
	}
	peer := c.peerAddr.Load()
	if peer == nil {
		return errUDPStreamClosed
	}
	_, err := c.pconn.WriteTo(wire, peer)
	return err
}

func (c *UDPStreamConn) sendPureAck() {
	ack, sack := c.currentAckState()
	_ = c.sendControlPacket(udpPktACK, 0, ack, sack)
}

func (c *UDPStreamConn) ownedReadLoop() {
	buf := make([]byte, 2048)
	for {
		select {
		case <-c.closedCh:
			return
		default:
		}
		_ = c.pconn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := c.pconn.ReadFrom(buf)
		if n > 0 {
			if c.punchEnabled && n == 20 && buf[0] == mudpMagic0 && buf[1] == mudpMagic1 && buf[2] == udpPktPunch {
				peerIsHost := buf[3] == 1
				if peerIsHost != c.punchIsHost && verifyPunchMAC(c.punchNonce, peerIsHost, false, buf[4:20]) {
					if uaddr, ok := addr.(*net.UDPAddr); ok {
						c.maybeUpgradePeerToOnLink(uaddr)
					}
					ackPkt := buildPunchPacket(c.punchNonce, c.punchIsHost, true)
					_, _ = c.pconn.WriteTo(ackPkt, addr)
				}
				continue
			}
			if n >= udpHeaderSize && buf[0] == mudpMagic0 && buf[1] == mudpMagic1 {
				pktConnID := binary.BigEndian.Uint64(buf[4:12])
				if pktConnID == c.connID {
					if uaddr, ok := addr.(*net.UDPAddr); ok {
						c.maybeUpgradePeerToOnLink(uaddr)
					}
					// Zero-copy slice borrow: deliverWirePacket copies only out-of-order segments that outlive this call.
					c.deliverWirePacket(buf[:n])
				}
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			select {
			case <-c.closedCh:
				return
			default:
			}
			_ = c.Close()
			return
		}
	}
}

func (c *UDPStreamConn) deliverWirePacket(pkt []byte) {
	if len(pkt) < udpHeaderSize {
		return
	}
	c.lastActivityN.Store(time.Now().UnixNano())
	pktType := pkt[2]
	if pktType == udpPktMEDIA {
		if hp := c.mediaHandler.Load(); hp != nil && *hp != nil {
			(*hp)(pkt, time.Now())
		}
		return
	}
	seq := binary.BigEndian.Uint32(pkt[12:16])
	ack := binary.BigEndian.Uint32(pkt[16:20])
	sack := binary.BigEndian.Uint64(pkt[20:28])
	payload := pkt[udpHeaderSize:]

	// 1. Process cumulative ACK + 64-bit SACK bitmap + Fast Retransmit detection
	if ack > 1 || sack != 0 || pktType == udpPktACK || pktType == udpPktDATA || pktType == udpPktSYNACK {
		var fastRetransmit []*udpTxSegment
		highestSacked := ack
		if sack != 0 {
			highestSacked = ack + uint32(bits.Len64(sack))
		}
		c.txMu.Lock()
		woke := false
		for s, seg := range c.txUnacked {
			if s < ack {
				delete(c.txUnacked, s)
				seg.release()
				woke = true
				continue
			}
			if s > ack && s <= ack+64 {
				bit := s - ack - 1
				if (sack & (uint64(1) << bit)) != 0 {
					delete(c.txUnacked, s)
					seg.release()
					woke = true
					continue
				}
			}
			// Only segments strictly below the highest SACKed sequence (`s < highestSacked`) were overtaken
			// by a later arrived packet; segments beyond `ack+64` are simply outside the 64-bit bitmap.
			if sack != 0 && s >= ack && s < highestSacked {
				seg.gapCounts++
				if seg.gapCounts >= 3 && time.Since(seg.sentAt) >= 6*time.Millisecond && len(fastRetransmit) < 16 {
					seg.gapCounts = 0
					seg.sentAt = time.Now()
					seg.refs.Add(1)
					fastRetransmit = append(fastRetransmit, seg)
				}
			}
		}
		if woke {
			c.txCond.Broadcast()
		}
		c.txMu.Unlock()

		for _, seg := range fastRetransmit {
			if seg.buf != nil {
				_ = c.sendRaw(seg.buf[:seg.wireLen])
			}
			seg.release()
		}
	}

	switch pktType {
	case udpPktSYN:
		ackNow, sackNow := c.currentAckState()
		_ = c.sendControlPacket(udpPktSYNACK, 0, ackNow, sackNow)

	case udpPktSYNACK:
		c.synAcked.Store(true)
		c.synAckOnce.Do(func() { close(c.synAckCh) })

	case udpPktPING:
		c.sendPureAck()

	case udpPktFIN:
		c.rxMu.Lock()
		if seq == 0 || c.rxNextSeq >= seq {
			c.peerFIN = true
		} else {
			c.peerFINSeq = seq
		}
		c.rxCond.Broadcast()
		c.rxMu.Unlock()
		if seq == 0 {
			c.txMu.Lock()
			c.writeClosed = true
			c.txCond.Broadcast()
			c.txMu.Unlock()
		} else {
			c.sendPureAck()
		}

	case udpPktDATA:
		if len(payload) == 0 {
			c.sendPureAck()
			return
		}
		sendImmAck := false
		c.rxMu.Lock()
		if seq < c.rxNextSeq {
			// Duplicate old segment -> immediately re-ACK
			sendImmAck = true
		} else if seq == c.rxNextSeq {
			if c.rxBuf.Len()+len(payload) <= udpMaxRxBufferSize {
				c.rxBuf.Write(payload)
				c.rxNextSeq++
				for {
					nextChunk, ok := c.rxOOO[c.rxNextSeq]
					if !ok || c.rxBuf.Len()+len(nextChunk) > udpMaxRxBufferSize {
						break
					}
					delete(c.rxOOO, c.rxNextSeq)
					c.rxBuf.Write(nextChunk)
					c.rxNextSeq++
				}
				c.rxUnackedCnt++
				if len(payload) <= 64 || c.rxUnackedCnt >= 4 || len(c.rxOOO) > 0 {
					sendImmAck = true
					c.rxUnackedCnt = 0
				}
				if c.peerFINSeq > 0 && c.rxNextSeq >= c.peerFINSeq {
					c.peerFIN = true
				}
				c.rxCond.Broadcast()
			}
		} else if seq <= c.rxNextSeq+udpMaxOOO && len(c.rxOOO) < 512 && c.rxBuf.Len() < udpMaxRxBufferSize {
			if _, exists := c.rxOOO[seq]; !exists {
				cp := make([]byte, len(payload))
				copy(cp, payload)
				c.rxOOO[seq] = cp
			}
			// Out-of-order arrival -> immediately emit SACK
			sendImmAck = true
			c.rxUnackedCnt = 0
		}
		ackVal, sackVal := c.currentAckStateLocked()
		c.rxMu.Unlock()

		if sendImmAck {
			_ = c.sendControlPacket(udpPktACK, 0, ackVal, sackVal)
		}
	}
}

func (c *UDPStreamConn) retransmitAndKeepaliveLoop() {
	ticker := time.NewTicker(6 * time.Millisecond)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-c.closedCh:
			return
		case now := <-ticker.C:
			ticks++
			// Flush any delayed ACK every tick
			c.rxMu.Lock()
			needDelayedAck := c.rxUnackedCnt > 0
			var ackVal uint32
			var sackVal uint64
			if needDelayedAck {
				c.rxUnackedCnt = 0
				ackVal, sackVal = c.currentAckStateLocked()
			}
			c.rxMu.Unlock()
			if needDelayedAck {
				_ = c.sendControlPacket(udpPktACK, 0, ackVal, sackVal)
			}

			// Check unacknowledged TX segments for RTO retransmission (copy into pooled scratch buffer
			// so seg.buf remains 100% immutable across concurrent sendRaw callers).
			type resendCopy struct {
				buf     *[udpMaxWireSize]byte
				wireLen int
			}
			var resend []resendCopy
			var timedOut bool
			c.txMu.Lock()
			if len(c.txUnacked) > 0 {
				latestAck, latestSack := c.currentAckState()
				var seqs []uint32
				for s := range c.txUnacked {
					seqs = append(seqs, s)
				}
				sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
				for _, s := range seqs {
					seg := c.txUnacked[s]
					rto := time.Duration(22+min(seg.retries, 5)*28) * time.Millisecond
					if now.Sub(seg.sentAt) >= rto {
						if seg.retries >= 16 {
							timedOut = true
							break
						}
						seg.retries++
						seg.sentAt = now
						if seg.buf != nil && seg.wireLen >= udpHeaderSize {
							cpBuf := udpWireBufPool.Get().(*[udpMaxWireSize]byte)
							copy(cpBuf[:seg.wireLen], seg.buf[:seg.wireLen])
							binary.BigEndian.PutUint32(cpBuf[16:20], latestAck)
							binary.BigEndian.PutUint64(cpBuf[20:28], latestSack)
							resend = append(resend, resendCopy{buf: cpBuf, wireLen: seg.wireLen})
						}
						if len(resend) >= 48 {
							break
						}
					}
				}
			}
			c.txMu.Unlock()

			if timedOut {
				for _, rc := range resend {
					udpWireBufPool.Put(rc.buf)
				}
				_ = c.Close()
				return
			}
			for _, rc := range resend {
				_ = c.sendRaw(rc.buf[:rc.wireLen])
				udpWireBufPool.Put(rc.buf)
			}

			// Fast liveness probe: send MUDP PING after 1.2s idle; tear down dead UDP peer after 4.0s silence
			if ticks%11 == 0 {
				idle := time.Duration(now.UnixNano() - c.lastActivityN.Load())
				if idle > 4*time.Second {
					_ = c.Close()
					return
				}
				if idle > 1200*time.Millisecond {
					ackNow, sackNow := c.currentAckState()
					_ = c.sendControlPacket(udpPktPING, 0, ackNow, sackNow)
				}
			}
		}
	}
}

// Read implements `net.Conn.Read`.
func (c *UDPStreamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	for c.rxBuf.Len() == 0 {
		if c.peerFIN {
			return 0, io.EOF
		}
		select {
		case <-c.closedCh:
			return 0, io.EOF
		default:
		}
		if !c.readDead.IsZero() {
			rem := time.Until(c.readDead)
			if rem <= 0 {
				return 0, timeoutError{}
			}
			timer := time.AfterFunc(rem, func() {
				c.rxCond.Broadcast()
			})
			c.rxCond.Wait()
			timer.Stop()
		} else {
			c.rxCond.Wait()
		}
	}
	return c.rxBuf.Read(p)
}

// Write implements `net.Conn.Write`, segmenting large frames into MTU-safe 1200-byte packets across the 1.536 MB sliding window
// with sub-millisecond micro-burst pacing so stock Linux kernel `rmem_max` (`212992` bytes) socket queues never overflow on keyframes.
func (c *UDPStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	burstSent := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > udpMaxPayloadSize {
			chunk = p[:udpMaxPayloadSize]
		}

		c.txMu.Lock()
		for len(c.txUnacked) >= udpMaxInFlight && !c.writeClosed {
			if !c.writeDead.IsZero() {
				rem := time.Until(c.writeDead)
				if rem <= 0 {
					c.txMu.Unlock()
					return total, timeoutError{}
				}
				timer := time.AfterFunc(rem, func() {
					c.txCond.Broadcast()
				})
				c.txCond.Wait()
				timer.Stop()
			} else {
				c.txCond.Wait()
			}
		}
		if c.writeClosed {
			c.txMu.Unlock()
			return total, errUDPStreamClosed
		}
		seq := c.txNextSeq
		c.txNextSeq++
		ackVal, sackVal := c.currentAckState()
		seg := acquireUDPTxSegment(c.connID, udpPktDATA, seq, ackVal, sackVal, chunk, time.Now())
		seg.refs.Add(1) // extra reference held across sendRaw outside txMu
		c.txUnacked[seq] = seg
		inFlightNow := len(c.txUnacked)
		c.txMu.Unlock()

		err := c.sendRaw(seg.buf[:seg.wireLen])
		seg.release()
		if err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
		burstSent++
		if burstSent%64 == 0 && len(p) > 0 && inFlightNow >= 64 {
			runtime.Gosched()
		}
	}
	return total, nil
}

// Flush waits up to `timeout` for all queued reliable DATA segments (such as 1-byte handshake status codes)
// to be acknowledged by the remote peer before `Close` transmits `udpPktFIN`.
func (c *UDPStreamConn) Flush(timeout time.Duration) {
	if c == nil || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		c.txMu.Lock()
		pending := len(c.txUnacked)
		var resend [][]byte
		if pending > 0 {
			latestAck, latestSack := c.currentAckState()
			for _, seg := range c.txUnacked {
				if seg.buf == nil || seg.wireLen < udpHeaderSize {
					continue
				}
				cp := make([]byte, seg.wireLen)
				copy(cp, seg.buf[:seg.wireLen])
				binary.BigEndian.PutUint32(cp[16:20], latestAck)
				binary.BigEndian.PutUint64(cp[20:28], latestSack)
				resend = append(resend, cp)
			}
		}
		c.txMu.Unlock()
		if pending == 0 || time.Now().After(deadline) {
			return
		}
		for _, raw := range resend {
			_ = c.sendRaw(raw)
		}
		select {
		case <-c.closedCh:
			return
		case <-time.After(15 * time.Millisecond):
		}
	}
}

// Close implements `net.Conn.Close`.
func (c *UDPStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.txMu.Lock()
		finSeq := c.txNextSeq
		if len(c.txUnacked) > 0 {
			// Unacknowledged segments are about to be discarded without retransmission;
			// emit abortive FIN (`seq = 0`) so the peer unblocks immediately instead of waiting on gaps.
			finSeq = 0
		}
		c.txMu.Unlock()
		ackVal, sackVal := c.currentAckState()
		_ = c.sendControlPacket(udpPktFIN, finSeq, ackVal, sackVal)

		close(c.closedCh)

		c.txMu.Lock()
		c.writeClosed = true
		for s, seg := range c.txUnacked {
			delete(c.txUnacked, s)
			seg.release()
		}
		c.txCond.Broadcast()
		c.txMu.Unlock()

		c.rxMu.Lock()
		c.rxCond.Broadcast()
		c.rxMu.Unlock()

		if c.ownsPacketConn && c.pconn != nil {
			_ = c.pconn.Close()
		}
		if c.onCloseHook != nil {
			c.onCloseHook()
		}
	})
	return nil
}

func (c *UDPStreamConn) LocalAddr() net.Addr { return c.pconn.LocalAddr() }
func (c *UDPStreamConn) RemoteAddr() net.Addr {
	if p := c.peerAddr.Load(); p != nil {
		return p
	}
	return &net.UDPAddr{}
}

func (c *UDPStreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *UDPStreamConn) SetReadDeadline(t time.Time) error {
	c.rxMu.Lock()
	c.readDead = t
	c.rxCond.Broadcast()
	c.rxMu.Unlock()
	return nil
}

func (c *UDPStreamConn) SetWriteDeadline(t time.Time) error {
	c.txMu.Lock()
	c.writeDead = t
	c.txCond.Broadcast()
	c.txMu.Unlock()
	return nil
}

// DialUDPStream initiates a direct reliable `UDPStreamConn` handshake (`SYN` -> `SYNACK`) to `targetAddr`.
func DialUDPStream(ctx context.Context, targetAddr string, transportLabel string) (*UDPStreamConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil, err
	}
	network := "udp"
	if raddr.IP != nil && raddr.IP.To4() != nil {
		network = "udp4"
	}
	pconn, err := net.ListenPacket(network, "")
	if err != nil {
		return nil, err
	}
	var idBytes [8]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		_ = pconn.Close()
		return nil, err
	}
	connID := binary.BigEndian.Uint64(idBytes[:])
	if connID == 0 {
		connID = 1
	}
	if transportLabel == "" {
		transportLabel = TransportLANDirectUDP
	}
	stream := newUDPStreamConn(pconn, true, raddr, connID, transportLabel, false, nil, nil)
	syn := stream.encodePacket(udpPktSYN, 0, 1, 0, nil)

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	_ = stream.sendRaw(syn)

	for {
		select {
		case <-stream.synAckCh:
			return stream, nil
		case <-ctx.Done():
			_ = stream.Close()
			return nil, ctx.Err()
		case <-ticker.C:
			_ = stream.sendRaw(syn)
		}
	}
}

type udpDemuxKey struct {
	ip     [16]byte
	port   uint16
	connID uint64
}

// UDPListener multiplexes incoming direct `UDPStreamConn` sessions on a single local UDP port (e.g. `UDP :21119`).
type udpSYNRateBucket struct {
	windowSec int64
	count     int
}

type UDPListener struct {
	pconn    net.PacketConn
	mu       sync.Mutex
	conns    map[udpDemuxKey]*UDPStreamConn
	synByIP  map[[16]byte]udpSYNRateBucket
	acceptCh chan *UDPStreamConn
	closedCh chan struct{}
	once     sync.Once
}

var _ net.Listener = (*UDPListener)(nil)

// ListenUDPStreams binds a UDP packet socket on `bindAddr` and accepts incoming `UDPStreamConn` connections.
func ListenUDPStreams(bindAddr string) (*UDPListener, error) {
	pconn, err := net.ListenPacket("udp", bindAddr)
	if err != nil {
		return nil, err
	}
	tuneUDPSocketBuffers(pconn)
	ul := &UDPListener{
		pconn:    pconn,
		conns:    make(map[udpDemuxKey]*UDPStreamConn),
		synByIP:  make(map[[16]byte]udpSYNRateBucket),
		acceptCh: make(chan *UDPStreamConn, 32),
		closedCh: make(chan struct{}),
	}
	go ul.demuxLoop()
	return ul, nil
}

func (l *UDPListener) demuxKey(addr *net.UDPAddr, connID uint64) udpDemuxKey {
	var k udpDemuxKey
	if ip16 := addr.IP.To16(); ip16 != nil {
		copy(k.ip[:], ip16)
	}
	k.port = uint16(addr.Port)
	k.connID = connID
	return k
}

func (l *UDPListener) demuxLoop() {
	buf := make([]byte, 2048)
	for {
		n, rawAddr, err := l.pconn.ReadFrom(buf)
		if err != nil {
			select {
			case <-l.closedCh:
				return
			default:
			}
			continue
		}
		uaddr, ok := rawAddr.(*net.UDPAddr)
		if !ok || n < udpHeaderSize || buf[0] != mudpMagic0 || buf[1] != mudpMagic1 {
			continue
		}
		pktType := buf[2]
		connID := binary.BigEndian.Uint64(buf[4:12])
		if connID == 0 {
			continue
		}
		key := l.demuxKey(uaddr, connID)

		l.mu.Lock()
		existing := l.conns[key]
		if existing == nil && pktType == udpPktSYN {
			if len(l.conns) >= udpMaxListenerConns || !l.allowSYNLocked(key.ip, time.Now().Unix()) {
				l.mu.Unlock()
				continue
			}
			mode := classifyUDPPeerTransportMode(uaddr.IP, false)
			var stream *UDPStreamConn
			stream = newUDPStreamConn(l.pconn, false, uaddr, connID, mode, true, func() {
				l.mu.Lock()
				delete(l.conns, key)
				l.mu.Unlock()
			}, nil)
			l.conns[key] = stream
			l.mu.Unlock()

			ackNow, sackNow := stream.currentAckState()
			_ = stream.sendControlPacket(udpPktSYNACK, 0, ackNow, sackNow)
			select {
			case l.acceptCh <- stream:
			default:
				_ = stream.Close()
			}
			continue
		}
		sendStatelessFIN := existing == nil && (pktType == udpPktDATA || pktType == udpPktPING) && l.allowSYNLocked(key.ip, time.Now().Unix())
		l.mu.Unlock()

		if existing != nil {
			existing.deliverWirePacket(buf[:n])
		} else if sendStatelessFIN {
			var finHdr [udpHeaderSize]byte
			encodeMUDPPacketInto(finHdr[:], connID, udpPktFIN, 0, 0, 0, nil)
			_, _ = l.pconn.WriteTo(finHdr[:], uaddr)
		}
	}
}

func (l *UDPListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *UDPListener) Close() error {
	l.once.Do(func() {
		close(l.closedCh)
		_ = l.pconn.Close()
		l.mu.Lock()
		active := make([]*UDPStreamConn, 0, len(l.conns))
		for _, c := range l.conns {
			active = append(active, c)
		}
		l.conns = make(map[udpDemuxKey]*UDPStreamConn)
		l.mu.Unlock()
		for _, c := range active {
			_ = c.Close()
		}
	})
	return nil
}

func (l *UDPListener) Addr() net.Addr { return l.pconn.LocalAddr() }

// --- UDP STUN Reflexive Endpoint Discovery & Simultaneous UDP NAT Hole Punching ---

func classifyUDPPeerTransportMode(ip net.IP, punchedViaRelay bool) string {
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		if !punchedViaRelay {
			return TransportLANDirectUDP
		}
		if ip.IsPrivate() {
			return TransportLANDirectUDP
		}
	}
	if punchedViaRelay {
		return TransportUDPP2P
	}
	return TransportLANDirectUDP
}

// HandleRelayUDPSTUNPacket inspects a raw UDP packet received by `RelayServer`'s UDP socket and replies
// with the sender's reflexive `IP:Port` (`udpPktSTUNResp`) when it matches `udpPktSTUNReq`.
func HandleRelayUDPSTUNPacket(pconn net.PacketConn, pkt []byte, sender net.Addr) bool {
	if len(pkt) != 19 || pkt[0] != mudpMagic0 || pkt[1] != mudpMagic1 || pkt[2] != udpPktSTUNReq {
		return false
	}
	addrBytes := []byte(sender.String())
	resp := make([]byte, 19+len(addrBytes))
	resp[0] = mudpMagic0
	resp[1] = mudpMagic1
	resp[2] = udpPktSTUNResp
	copy(resp[3:19], pkt[3:19])
	copy(resp[19:], addrBytes)
	_, _ = pconn.WriteTo(resp, sender)
	return true
}

// DiscoverSTUNReflexiveEndpoint queries `relayUDPAddr` over `localUDP` (`udpPktSTUNReq`) to learn this socket's
// NAT-mapped external `IP:Port` in 1 round-trip.
func DiscoverSTUNReflexiveEndpoint(ctx context.Context, localUDP net.PacketConn, relayUDPAddr string) (string, error) {
	raddr, err := net.ResolveUDPAddr("udp", relayUDPAddr)
	if err != nil {
		return "", err
	}
	var txID [16]byte
	if _, err := io.ReadFull(rand.Reader, txID[:]); err != nil {
		return "", err
	}
	req := make([]byte, 19)
	req[0] = mudpMagic0
	req[1] = mudpMagic1
	req[2] = udpPktSTUNReq
	copy(req[3:19], txID[:])

	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		_, _ = localUDP.WriteTo(req, raddr)
		_ = localUDP.SetReadDeadline(time.Now().Add(140 * time.Millisecond))
		buf := make([]byte, 256)
		n, _, rErr := localUDP.ReadFrom(buf)
		if rErr == nil && n > 19 && buf[0] == mudpMagic0 && buf[1] == mudpMagic1 && buf[2] == udpPktSTUNResp {
			if bytes.Equal(buf[3:19], txID[:]) {
				_ = localUDP.SetReadDeadline(time.Time{})
				return strings.TrimSpace(string(buf[19:n])), nil
			}
		}
	}
	_ = localUDP.SetReadDeadline(time.Time{})
	return "", errors.New("mydesk stun: no UDP response from relay")
}

var excludedVirtualIfacePrefixes = []string{
	"docker", "br-", "veth", "cni", "virbr", "flannel", "cali", "kube-ipvs",
}

func isExcludedVirtualInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(low, "vethernet") {
		return false
	}
	for _, p := range excludedVirtualIfacePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func isPrivateOrCGNATIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168) ||
		(ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127)
}

func collectLocalIPv4Subnets() ([]*net.IPNet, []net.IP) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var subnets []*net.IPNet
	var ips []net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isExcludedVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsMulticast() || ip4.IsUnspecified() || ip4.IsLinkLocalUnicast() {
				continue
			}
			mask := ipNet.Mask
			if len(mask) == net.IPv6len {
				mask = mask[12:]
			}
			if len(mask) == net.IPv4len {
				subnets = append(subnets, &net.IPNet{
					IP:   ip4.Mask(mask),
					Mask: append(net.IPMask(nil), mask...),
				})
			}
			ips = append(ips, append(net.IP(nil), ip4...))
		}
	}
	return subnets, ips
}

func isDirectOnLinkIP(ip net.IP, localSubnets []*net.IPNet) bool {
	ip4 := ip.To4()
	if ip4 == nil || len(localSubnets) == 0 {
		return false
	}
	for _, sn := range localSubnets {
		if sn != nil && sn.Contains(ip4) {
			return true
		}
	}
	return false
}

// RankUDPCandidatesForPeer orders peer UDP endpoints into three deterministic tiers:
//   - Tier 0: Directly attached L2 on-link local IPv4 subnets (zero router/vmnat hairpin hops).
//   - Tier 1: Other RFC1918 / RFC6598 (Tailscale/WireGuard/CGNAT) private addresses.
//   - Tier 2: Public / STUN reflexive endpoints.
func RankUDPCandidatesForPeer(peerCandidates []string, localSubnets []*net.IPNet) []*net.UDPAddr {
	type ranked struct {
		addr *net.UDPAddr
		tier int
	}
	seen := make(map[string]bool, len(peerCandidates))
	items := make([]ranked, 0, len(peerCandidates))
	for _, raw := range peerCandidates {
		ua, err := net.ResolveUDPAddr("udp", strings.TrimSpace(raw))
		if err != nil || ua == nil || ua.Port <= 0 {
			continue
		}
		k := ua.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		tier := 2
		if isDirectOnLinkIP(ua.IP, localSubnets) {
			tier = 0
		} else if isPrivateOrCGNATIPv4(ua.IP) {
			tier = 1
		}
		items = append(items, ranked{addr: ua, tier: tier})
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].tier < items[j].tier
	})
	out := make([]*net.UDPAddr, len(items))
	for i := range items {
		out[i] = items[i].addr
	}
	return out
}

// CollectLocalUDPCandidates gathers active non-loopback, non-container-bridge LAN/VPN IPv4 addresses
// combined with `localPort`, appending `reflexiveEndpoint` (if non-empty) and deduplicating cleanly.
func CollectLocalUDPCandidates(localPort int, reflexiveEndpoint string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			return
		}
		if _, _, err := net.SplitHostPort(ep); err != nil {
			return
		}
		seen[ep] = true
		out = append(out, ep)
	}

	if localPort > 0 {
		_, ips := collectLocalIPv4Subnets()
		portStr := strconv.Itoa(localPort)
		for _, ip4 := range ips {
			add(net.JoinHostPort(ip4.String(), portStr))
		}
	}
	add(reflexiveEndpoint)
	return out
}

func computePunchMAC16(nonce [16]byte, isHost bool, isAck bool) [16]byte {
	mac := hmac.New(sha256.New, nonce[:])
	if isAck {
		mac.Write([]byte("MRLY-P2P-PUNCHACK:"))
	} else {
		mac.Write([]byte("MRLY-P2P-PUNCH:"))
	}
	if isHost {
		mac.Write([]byte{1})
	} else {
		mac.Write([]byte{0})
	}
	var out [16]byte
	copy(out[:], mac.Sum(nil)[:16])
	return out
}

func buildPunchPacket(nonce [16]byte, isHost bool, isAck bool) []byte {
	pkt := make([]byte, 20)
	pkt[0] = mudpMagic0
	pkt[1] = mudpMagic1
	if isAck {
		pkt[2] = udpPktPunchAck
	} else {
		pkt[2] = udpPktPunch
	}
	if isHost {
		pkt[3] = 1
	}
	tag := computePunchMAC16(nonce, isHost, isAck)
	copy(pkt[4:20], tag[:])
	return pkt
}

func verifyPunchMAC(nonce [16]byte, senderIsHost bool, isAck bool, got []byte) bool {
	if len(got) != 16 {
		return false
	}
	want := computePunchMAC16(nonce, senderIsHost, isAck)
	return hmac.Equal(got, want[:])
}

// PunchUDPP2P performs simultaneous bidirectional HMAC-authenticated UDP NAT hole punching over `localConn`
// toward `peerCandidates` and upgrades `localConn` in-place into a connected `*UDPStreamConn` on success.
func PunchUDPP2P(
	ctx context.Context,
	localConn net.PacketConn,
	sessionNonce [16]byte,
	isHost bool,
	peerCandidates []string,
) (*UDPStreamConn, error) {
	localSubnets, _ := collectLocalIPv4Subnets()
	return punchUDPP2PWithSubnets(ctx, localConn, sessionNonce, isHost, peerCandidates, localSubnets)
}

func punchUDPP2PWithSubnets(
	ctx context.Context,
	localConn net.PacketConn,
	sessionNonce [16]byte,
	isHost bool,
	peerCandidates []string,
	localSubnets []*net.IPNet,
) (*UDPStreamConn, error) {
	tr := TracerFromContext(ctx)
	targets := RankUDPCandidatesForPeer(peerCandidates, localSubnets)
	if len(targets) == 0 {
		return nil, errors.New("mydesk p2p: empty peer UDP candidate list")
	}
	if tr != nil {
		tr.Debugf(2, "p2p", "Ranked %d peer UDP candidates (is_host=%v): top=%v", len(targets), isHost, targets[0])
	}
	hasOnLinkCandidate := isDirectOnLinkIP(targets[0].IP, localSubnets)

	punchPkt := buildPunchPacket(sessionNonce, isHost, false)
	ackPkt := buildPunchPacket(sessionNonce, isHost, true)

	// Deterministic 64-bit stream connID derived from sessionNonce
	connID := binary.BigEndian.Uint64(sessionNonce[0:8])
	if connID == 0 {
		connID = 0x4d594445534b5032
	}

	sendAllProbes := func() {
		for _, t := range targets {
			_, _ = localConn.WriteTo(punchPkt, t)
		}
	}
	sendAllProbes()

	nextProbe := time.Now().Add(25 * time.Millisecond)
	buf := make([]byte, 2048)
	var verifiedPeer *net.UDPAddr
	var offLinkGraceDeadline time.Time
	gotPeerPunch := false
	gotPeerAck := false

	commitVerified := func(chosen *net.UDPAddr) (*UDPStreamConn, error) {
		_, _ = localConn.WriteTo(ackPkt, chosen)
		_ = localConn.SetReadDeadline(time.Time{})
		mode := TransportUDPP2P
		if chosen.IP != nil && chosen.IP.IsPrivate() {
			mode = TransportLANDirectUDP
		}
		if tr != nil {
			tr.Debugf(2, "p2p", "Committed verified UDP path -> %v (mode=%s, conn_id=0x%016x)", chosen, mode, connID)
		}
		st := newUDPStreamConn(localConn, true, chosen, connID, mode, true, nil, &udpPunchResponderConfig{nonce: sessionNonce, isHost: isHost, localSubnets: localSubnets})
		return st, nil
	}

	updateVerifiedPeer := func(uaddr *net.UDPAddr) {
		if verifiedPeer == nil || isDirectOnLinkIP(uaddr.IP, localSubnets) || !isDirectOnLinkIP(verifiedPeer.IP, localSubnets) {
			verifiedPeer = cloneUDPAddr(uaddr)
		}
	}

	for {
		if verifiedPeer != nil && (gotPeerAck || (gotPeerPunch && isHost)) && !offLinkGraceDeadline.IsZero() && !time.Now().Before(offLinkGraceDeadline) {
			return commitVerified(verifiedPeer)
		}
		if ctx.Err() != nil {
			if verifiedPeer != nil && (gotPeerAck || (gotPeerPunch && isHost)) {
				return commitVerified(verifiedPeer)
			}
			_ = localConn.SetReadDeadline(time.Time{})
			return nil, ctx.Err()
		}
		if time.Now().After(nextProbe) {
			sendAllProbes()
			if verifiedPeer != nil {
				_, _ = localConn.WriteTo(ackPkt, verifiedPeer)
			}
			nextProbe = time.Now().Add(25 * time.Millisecond)
		}

		wait := time.Until(nextProbe)
		if wait <= 0 || wait > 25*time.Millisecond {
			wait = 25 * time.Millisecond
		}
		if !offLinkGraceDeadline.IsZero() {
			if remGrace := time.Until(offLinkGraceDeadline); remGrace < wait {
				if remGrace <= 0 {
					return commitVerified(verifiedPeer)
				}
				wait = remGrace
			}
		}
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < wait {
				if rem <= 0 {
					if verifiedPeer != nil && (gotPeerAck || (gotPeerPunch && isHost)) {
						return commitVerified(verifiedPeer)
					}
					_ = localConn.SetReadDeadline(time.Time{})
					return nil, context.DeadlineExceeded
				}
				wait = rem
			}
		}

		_ = localConn.SetReadDeadline(time.Now().Add(wait))
		n, addr, err := localConn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return nil, err
		}
		uaddr, ok := addr.(*net.UDPAddr)
		if !ok || n < 20 || buf[0] != mudpMagic0 || buf[1] != mudpMagic1 {
			continue
		}

		switch buf[2] {
		case udpPktPunch:
			senderIsHost := buf[3] == 1
			if senderIsHost == isHost || !verifyPunchMAC(sessionNonce, senderIsHost, false, buf[4:20]) {
				continue
			}
			updateVerifiedPeer(uaddr)
			gotPeerPunch = true
			// Burst 2 immediate PunchAck packets to confirm bidirectional NAT pinhole open
			_, _ = localConn.WriteTo(ackPkt, uaddr)
			_, _ = localConn.WriteTo(ackPkt, uaddr)

		case udpPktPunchAck:
			senderIsHost := buf[3] == 1
			if senderIsHost == isHost || !verifyPunchMAC(sessionNonce, senderIsHost, true, buf[4:20]) {
				continue
			}
			updateVerifiedPeer(uaddr)
			gotPeerAck = true

		case udpPktDATA, udpPktPING, udpPktACK:
			// Peer has already transitioned to UDPStreamConn and started sending stream packets!
			if n >= udpHeaderSize && binary.BigEndian.Uint64(buf[4:12]) == connID {
				_ = localConn.SetReadDeadline(time.Time{})
				mode := TransportUDPP2P
				if uaddr.IP != nil && uaddr.IP.IsPrivate() {
					mode = TransportLANDirectUDP
				}
				st := newUDPStreamConn(localConn, true, uaddr, connID, mode, true, nil, &udpPunchResponderConfig{nonce: sessionNonce, isHost: isHost})
				st.localSubnets = localSubnets
				st.deliverWirePacket(buf[:n])
				return st, nil
			}
		}

		if verifiedPeer != nil && (gotPeerAck || (gotPeerPunch && isHost)) {
			if isDirectOnLinkIP(verifiedPeer.IP, localSubnets) || !hasOnLinkCandidate {
				return commitVerified(verifiedPeer)
			}
			if offLinkGraceDeadline.IsZero() {
				offLinkGraceDeadline = time.Now().Add(onLinkPreferenceWindow)
			}
		}
	}
}

func (l *UDPListener) allowSYNLocked(ipKey [16]byte, nowSec int64) bool {
	if len(l.synByIP) >= 1024 {
		for k, b := range l.synByIP {
			if b.windowSec != nowSec {
				delete(l.synByIP, k)
			}
		}
		if len(l.synByIP) >= 1024 {
			if _, ok := l.synByIP[ipKey]; !ok {
				return false
			}
		}
	}
	b := l.synByIP[ipKey]
	if b.windowSec != nowSec {
		l.synByIP[ipKey] = udpSYNRateBucket{windowSec: nowSec, count: 1}
		return true
	}
	if b.count >= 24 {
		return false
	}
	b.count++
	l.synByIP[ipKey] = b
	return true
}
