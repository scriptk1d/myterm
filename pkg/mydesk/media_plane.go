// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file media_plane.go
 * @brief MRDP v2 explicit-nonce real-time media datagram plane (`udpPktMEDIA = 0x07`).
 *        Carries video frame patches independently of the reliable stream so a single lost
 *        Wi-Fi packet never head-of-line blocks newer frames, pointer events, or keepalives.
 * @ingroup mydesk
 */
package mydesk

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// udpPktMEDIA identifies an unreliable, explicitly nonced AEAD video frame fragment
	// on an established MUDP direct UDP session.
	udpPktMEDIA byte = 0x07

	mediaHeaderSize       = 24
	mediaAEADTagSize      = 16
	mediaMaxFragPlain     = 1180 // 24 + 1180 + 16 = 1220 bytes (safe under 1280B IPv6/Wi-Fi MTU)
	mediaMaxFragsPerFrame = 4096
	mediaAssemblerSlots   = 4
	mediaFrameExpiry      = 14 * time.Millisecond

	mediaFlagKeyframe byte = 1 << 0
)

var (
	// ErrMediaPlaneUnavailable indicates either the peer did not negotiate ProtoCapMediaDatagramV2
	// or the active transport is not a direct MUDP UDPStreamConn.
	ErrMediaPlaneUnavailable = errors.New("mydesk: media datagram plane unavailable")
	// ErrMediaFragInvalid indicates a malformed, truncated, or out-of-range media fragment.
	ErrMediaFragInvalid = errors.New("mydesk: invalid media datagram fragment")
)

// MediaDatagramHandler receives completed, authenticated video frame payloads from the UDP media plane.
type MediaDatagramHandler func(frameID uint32, isKey bool, payload []byte, droppedBefore bool)

// MediaPlaneStats exposes lock-free counters for jitter and loss diagnostics.
type MediaPlaneStats struct {
	FramesSent      uint64
	FragsSent       uint64
	FramesCompleted uint64
	FramesDropped   uint64
	AuthFailures    uint64
	ReplayDropped   uint64
}

// mediaFrameSlot buffers fragments for one in-flight frame without holding back other frames.
type mediaFrameSlot struct {
	active    bool
	frameID   uint32
	isKey     bool
	fragTotal uint16
	gotCount  uint16
	firstAt   time.Time
	lastAt    time.Time
	gotBitmap []uint64
	frags     [][]byte
	totalLen  int
}

func (s *mediaFrameSlot) reset(frameID uint32, isKey bool, fragTotal uint16, now time.Time) {
	s.active = true
	s.frameID = frameID
	s.isKey = isKey
	s.fragTotal = fragTotal
	s.gotCount = 0
	s.firstAt = now
	s.lastAt = now
	s.totalLen = 0
	words := (int(fragTotal) + 63) / 64
	if cap(s.gotBitmap) < words {
		s.gotBitmap = make([]uint64, words)
	} else {
		s.gotBitmap = s.gotBitmap[:words]
		clear(s.gotBitmap)
	}
	if cap(s.frags) < int(fragTotal) {
		s.frags = make([][]byte, fragTotal)
	} else {
		s.frags = s.frags[:fragTotal]
		clear(s.frags)
	}
}

func (s *mediaFrameSlot) hasFrag(idx uint16) bool {
	return (s.gotBitmap[idx/64] & (uint64(1) << (idx % 64))) != 0
}

func (s *mediaFrameSlot) setFrag(idx uint16, data []byte, now time.Time) bool {
	if s.hasFrag(idx) {
		return false
	}
	s.gotBitmap[idx/64] |= uint64(1) << (idx % 64)
	cp := make([]byte, len(data))
	copy(cp, data)
	s.frags[idx] = cp
	s.gotCount++
	s.totalLen += len(cp)
	s.lastAt = now
	return true
}

func (s *mediaFrameSlot) clear() {
	s.active = false
	for i := range s.frags {
		s.frags[i] = nil
	}
	s.gotCount = 0
	s.totalLen = 0
}

// mediaFrameAssembler is a bounded 4-slot zero-HOL reassembler with a 64-frame sliding replay window.
type mediaFrameAssembler struct {
	mu              sync.Mutex
	slots           [mediaAssemblerSlots]mediaFrameSlot
	maxCompleted    uint32
	hasCompleted    bool
	completedBitmap uint64 // bit k == (maxCompleted - k) already delivered
	stats           MediaPlaneStats
	handler         MediaDatagramHandler
}

func (a *mediaFrameAssembler) setHandler(h MediaDatagramHandler) {
	a.mu.Lock()
	a.handler = h
	a.mu.Unlock()
}

func (a *mediaFrameAssembler) snapshotStats() MediaPlaneStats {
	a.mu.Lock()
	st := a.stats
	a.mu.Unlock()
	return st
}

// isReplayLocked reports whether frameID was already completed or is older than the 64-frame replay window.
func (a *mediaFrameAssembler) isReplayLocked(frameID uint32) bool {
	if !a.hasCompleted {
		return false
	}
	diff := int32(frameID - a.maxCompleted)
	if diff > 0 {
		return false
	}
	age := uint32(-diff)
	if age >= 64 {
		return true
	}
	return (a.completedBitmap & (uint64(1) << age)) != 0
}

func (a *mediaFrameAssembler) markCompletedLocked(frameID uint32) (droppedBefore bool) {
	if !a.hasCompleted {
		a.hasCompleted = true
		a.maxCompleted = frameID
		a.completedBitmap = 1
		return false
	}
	diff := int32(frameID - a.maxCompleted)
	if diff > 0 {
		if diff > 1 {
			droppedBefore = true
		}
		if diff >= 64 {
			a.completedBitmap = 1
		} else {
			a.completedBitmap = (a.completedBitmap << uint(diff)) | 1
		}
		a.maxCompleted = frameID
		return droppedBefore
	}
	age := uint32(-diff)
	if age < 64 {
		a.completedBitmap |= uint64(1) << age
	}
	return false
}

// pushFrag inserts an authenticated plaintext fragment and invokes the handler immediately
// when a frame completes. Stale incomplete frames older than the completed frame or mediaFrameExpiry
// are evicted without blocking newer video frames.
func (a *mediaFrameAssembler) pushFrag(frameID uint32, isKey bool, fragIdx, fragTotal uint16, plain []byte, now time.Time) {
	if fragTotal == 0 || fragTotal > mediaMaxFragsPerFrame || fragIdx >= fragTotal {
		return
	}
	var assembled []byte
	var droppedBefore bool
	var cb MediaDatagramHandler

	a.mu.Lock()
	if a.isReplayLocked(frameID) {
		a.stats.ReplayDropped++
		a.mu.Unlock()
		return
	}

	// Expire any stale incomplete slots.
	for i := range a.slots {
		if a.slots[i].active && now.Sub(a.slots[i].firstAt) > mediaFrameExpiry && a.slots[i].frameID != frameID {
			a.slots[i].clear()
			a.stats.FramesDropped++
		}
	}

	slotIdx := -1
	for i := range a.slots {
		if a.slots[i].active && a.slots[i].frameID == frameID {
			slotIdx = i
			break
		}
	}
	if slotIdx < 0 {
		// Pick an empty slot, or evict the oldest incomplete frame.
		oldestIdx := 0
		var oldestID uint32
		foundFree := false
		for i := range a.slots {
			if !a.slots[i].active {
				slotIdx = i
				foundFree = true
				break
			}
			if i == 0 || int32(a.slots[i].frameID-oldestID) < 0 {
				oldestID = a.slots[i].frameID
				oldestIdx = i
			}
		}
		if !foundFree {
			// Only drop the incoming frame if it is strictly older than every active slot.
			if int32(frameID-oldestID) < 0 {
				a.stats.FramesDropped++
				a.mu.Unlock()
				return
			}
			a.slots[oldestIdx].clear()
			a.stats.FramesDropped++
			slotIdx = oldestIdx
		}
		a.slots[slotIdx].reset(frameID, isKey, fragTotal, now)
	}

	slot := &a.slots[slotIdx]
	if slot.fragTotal != fragTotal {
		// Conflicting fragTotal for same frameID: discard slot as corrupt/spoofed.
		slot.clear()
		a.stats.FramesDropped++
		a.mu.Unlock()
		return
	}
	slot.setFrag(fragIdx, plain, now)
	if slot.gotCount == slot.fragTotal {
		assembled = make([]byte, 0, slot.totalLen)
		for _, f := range slot.frags {
			assembled = append(assembled, f...)
		}
		isKeyOut := slot.isKey
		slot.clear()
		droppedBefore = a.markCompletedLocked(frameID)
		a.stats.FramesCompleted++
		// Evict any incomplete older frames so they never stall later frames.
		for i := range a.slots {
			if a.slots[i].active && int32(a.slots[i].frameID-frameID) < 0 {
				a.slots[i].clear()
				a.stats.FramesDropped++
				droppedBefore = true
			}
		}
		cb = a.handler
		a.mu.Unlock()
		if cb != nil {
			cb(frameID, isKeyOut, assembled, droppedBefore)
		}
		return
	}
	a.mu.Unlock()
}

// ParseMediaDatagramHeader extracts header fields from a raw MUDP 0x07 packet.
func ParseMediaDatagramHeader(wire []byte) (flags byte, connID uint64, frameID uint32, fragIdx, fragTotal uint16, sentMicros uint32, ok bool) {
	if len(wire) < mediaHeaderSize+mediaAEADTagSize || wire[0] != mudpMagic0 || wire[1] != mudpMagic1 || wire[2] != udpPktMEDIA {
		return 0, 0, 0, 0, 0, 0, false
	}
	flags = wire[3]
	connID = binary.BigEndian.Uint64(wire[4:12])
	frameID = binary.BigEndian.Uint32(wire[12:16])
	fragIdx = binary.BigEndian.Uint16(wire[16:18])
	fragTotal = binary.BigEndian.Uint16(wire[18:20])
	sentMicros = binary.BigEndian.Uint32(wire[20:24])
	if fragTotal == 0 || fragTotal > mediaMaxFragsPerFrame || fragIdx >= fragTotal {
		return 0, 0, 0, 0, 0, 0, false
	}
	return flags, connID, frameID, fragIdx, fragTotal, sentMicros, true
}

// EnableMediaPlane initializes the explicit-nonce AEAD media datagram cipher pair on this connection
// using the HKDF-derived mediaS2CKey (independent of stream sendSeq/recvSeq).
func (c *EncryptedConn) EnableMediaPlane(mediaKey []byte, useAESGCM bool) error {
	if c == nil || len(mediaKey) != 32 {
		return fmt.Errorf("mydesk: invalid media plane key")
	}
	aead, _, err := newDirectionalAEAD(mediaKey, useAESGCM)
	if err != nil {
		return err
	}
	c.mediaSend = aead
	c.mediaRecv = aead
	return nil
}

// MediaPlaneActive reports whether the direct UDP MRDP v2 media datagram plane is ready.
func (c *EncryptedConn) MediaPlaneActive() bool {
	if c == nil || c.mediaSend == nil {
		return false
	}
	_, ok := c.raw.(*UDPStreamConn)
	return ok
}

// OpenMediaDatagram authenticates and decrypts a single MUDP 0x07 media datagram using
// hdr[12:24] as the explicit 12-byte AEAD nonce and hdr[0:24] as AAD.
func (c *EncryptedConn) OpenMediaDatagram(wire []byte, dst []byte) (frameID uint32, isKey bool, fragIdx, fragTotal uint16, plain []byte, err error) {
	if c == nil || c.mediaRecv == nil {
		return 0, false, 0, 0, nil, ErrMediaPlaneUnavailable
	}
	flags, _, fID, idx, total, _, ok := ParseMediaDatagramHeader(wire)
	if !ok {
		return 0, false, 0, 0, nil, ErrMediaFragInvalid
	}
	nonce := wire[12:24]
	aad := wire[:mediaHeaderSize]
	ciphertext := wire[mediaHeaderSize:]
	opened, oErr := c.mediaRecv.Open(dst[:0], nonce, ciphertext, aad)
	if oErr != nil {
		c.mediaAuthFail.Add(1)
		return 0, false, 0, 0, nil, oErr
	}
	return fID, (flags & mediaFlagKeyframe) != 0, idx, total, opened, nil
}

// SendMediaFrameDatagrams fragments, authenticates, and transmits a video frame patch over
// the unreliable MRDP v2 media datagram plane without blocking the reliable control/input stream.
func (c *EncryptedConn) SendMediaFrameDatagrams(isKey bool, payload []byte) (uint32, error) {
	if c == nil || c.mediaSend == nil {
		return 0, ErrMediaPlaneUnavailable
	}
	udpConn, ok := c.raw.(*UDPStreamConn)
	if !ok || udpConn == nil {
		return 0, ErrMediaPlaneUnavailable
	}
	if len(payload) == 0 {
		return 0, nil
	}
	totalFrags := (len(payload) + mediaMaxFragPlain - 1) / mediaMaxFragPlain
	if totalFrags <= 0 || totalFrags > mediaMaxFragsPerFrame {
		return 0, fmt.Errorf("mydesk: media frame too large (%d frags)", totalFrags)
	}

	frameID := c.mediaFrameSeq.Add(1)
	var flags byte
	if isKey {
		flags |= mediaFlagKeyframe
	}
	sentMicros := uint32(time.Now().UnixMicro())
	connID := udpConn.connID

	var wire [mediaHeaderSize + mediaMaxFragPlain + mediaAEADTagSize]byte
	wire[0] = mudpMagic0
	wire[1] = mudpMagic1
	wire[2] = udpPktMEDIA
	wire[3] = flags
	binary.BigEndian.PutUint64(wire[4:12], connID)
	binary.BigEndian.PutUint32(wire[12:16], frameID)
	binary.BigEndian.PutUint16(wire[18:20], uint16(totalFrags))
	binary.BigEndian.PutUint32(wire[20:24], sentMicros)

	const mediaBurstBatch = 16
	burstStart := time.Now()
	// Baseline ~240 Mbps (30 B/us), scaled up smoothly so large IDR keyframes complete within <= 8 ms.
	minBytesPerUs := max(30, len(payload)/8000)
	sentPlain := 0
	for idx := 0; idx < totalFrags; idx++ {
		off := idx * mediaMaxFragPlain
		end := off + mediaMaxFragPlain
		if end > len(payload) {
			end = len(payload)
		}
		binary.BigEndian.PutUint16(wire[16:18], uint16(idx))
		nonce := wire[12:24]
		aad := wire[:mediaHeaderSize]
		sealed := c.mediaSend.Seal(wire[mediaHeaderSize:mediaHeaderSize], nonce, payload[off:end], aad)
		wireLen := mediaHeaderSize + len(sealed)
		if err := udpConn.sendRaw(wire[:wireLen]); err != nil {
			return frameID, err
		}
		c.mediaFragsSent.Add(1)
		sentPlain += end - off
		if totalFrags > mediaBurstBatch && (idx+1)%mediaBurstBatch == 0 && idx+1 < totalFrags {
			targetElapsed := time.Duration(sentPlain/minBytesPerUs) * time.Microsecond
			if wait := targetElapsed - time.Since(burstStart); wait >= 250*time.Microsecond {
				if wait > 1500*time.Microsecond {
					wait = 1500 * time.Microsecond
				}
				time.Sleep(wait)
			}
		}
	}
	c.mediaFramesSent.Add(1)
	return frameID, nil
}

// SetMediaDatagramCallback binds the host/client decryptor + frame callback on the underlying UDPStreamConn.
func (c *EncryptedConn) SetMediaDatagramCallback(handler MediaDatagramHandler) bool {
	if c == nil || c.mediaRecv == nil {
		return false
	}
	udpConn, ok := c.raw.(*UDPStreamConn)
	if !ok || udpConn == nil {
		return false
	}
	if handler == nil {
		udpConn.setMediaPacketHandler(nil)
		udpConn.mediaRx.setHandler(nil)
		return true
	}
	udpConn.mediaRx.setHandler(handler)
	udpConn.setMediaPacketHandler(func(wire []byte, now time.Time) {
		var scratch [mediaMaxFragPlain + 64]byte
		fID, isKey, idx, total, plain, err := c.OpenMediaDatagram(wire, scratch[:0])
		if err != nil {
			return
		}
		udpConn.mediaRx.pushFrag(fID, isKey, idx, total, plain, now)
	})
	return true
}

// MediaStats returns aggregated send/receive counters for the media datagram plane.
func (c *EncryptedConn) MediaStats() MediaPlaneStats {
	if c == nil {
		return MediaPlaneStats{}
	}
	var st MediaPlaneStats
	st.FramesSent = c.mediaFramesSent.Load()
	st.FragsSent = c.mediaFragsSent.Load()
	st.AuthFailures = c.mediaAuthFail.Load()
	if udpConn, ok := c.raw.(*UDPStreamConn); ok && udpConn != nil {
		rx := udpConn.mediaRx.snapshotStats()
		st.FramesCompleted = rx.FramesCompleted
		st.FramesDropped = rx.FramesDropped
		st.ReplayDropped = rx.ReplayDropped
	}
	return st
}

// Ensure net.Conn unused import guard stays clean if future helpers reference it.
var _ net.Conn
var _ cipher.AEAD
var _ atomic.Uint64
