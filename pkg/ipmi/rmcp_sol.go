// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file rmcp_sol.go
 * @brief Pure-Go IPMI v2.0 RMCP+ (UDP :623) Cipher Suite 3 (RAKP-HMAC-SHA1 +
 *        HMAC-SHA1-96 Integrity + AES-CBC-128 Confidentiality) client implementing
 *        4-step RAKP session establishment, IPMB Chassis Power/Boot commands, and
 *        Serial-Over-LAN (PayloadType 0x01 SOL) interactive console with hardware Break.
 * @ingroup ipmi
 */
package ipmi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rmcpVersion1         byte = 0x06
	rmcpClassIPMI        byte = 0x07
	ipmiAuthTypeRMCPPlus byte = 0x06

	payloadIPMI         byte = 0x00
	payloadSOL          byte = 0x01
	payloadOpenSessReq  byte = 0x10
	payloadOpenSessResp byte = 0x11
	payloadRAKP1        byte = 0x12
	payloadRAKP2        byte = 0x13
	payloadRAKP3        byte = 0x14
	payloadRAKP4        byte = 0x15

	payloadFlagEncrypted     byte = 0x80
	payloadFlagAuthenticated byte = 0x40

	privLevelAdmin byte = 0x04

	// Chassis Control (NetFn 0x00, Cmd 0x02) action codes
	ChassisPowerDown  byte = 0x00
	ChassisPowerUp    byte = 0x01
	ChassisPowerCycle byte = 0x02
	ChassisHardReset  byte = 0x03
	ChassisSoftOff    byte = 0x05
)

// ChassisStatus reports IPMI v2.0 Get Chassis Status telemetry.
type ChassisStatus struct {
	PowerOn        bool
	PowerOverload  bool
	PowerFault     bool
	LastPowerEvent byte
}

// RMCPPlusClient manages an authenticated, AES-128-CBC encrypted IPMI v2.0 RMCP+ UDP session
// and optional active Serial-Over-LAN (SOL) stream.
type RMCPPlusClient struct {
	conn       *net.UDPConn
	remoteAddr *net.UDPAddr
	username   string
	password   string

	consoleSID uint32
	bmcSID     uint32
	sik        []byte
	k1         []byte // 20-byte HMAC-SHA1-96 integrity key
	k2         []byte // 16-byte AES-128-CBC confidentiality key

	outSeq  atomic.Uint32
	ipmbSeq atomic.Uint32
	solSeq  atomic.Uint32

	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[uint16]chan []byte
	solRxCh   chan []byte
	closed    atomic.Bool
	stopCh    chan struct{}

	solReadMu  sync.Mutex
	solReadBuf bytes.Buffer
	solActive  atomic.Bool
}

// DialRMCPPlus establishes a live IPMI v2.0 RMCP+ Cipher Suite 3 session over UDP :623.
func DialRMCPPlus(ctx context.Context, host string, port int, username, password string) (*RMCPPlusClient, error) {
	if port <= 0 {
		port = DefaultIPMIPort
	}
	rAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("ipmi: resolve %s:%d: %w", host, port, err)
	}
	uConn, err := net.DialUDP("udp", nil, rAddr)
	if err != nil {
		return nil, fmt.Errorf("ipmi: dial UDP %s: %w", rAddr.String(), err)
	}

	var sidBytes [4]byte
	_, _ = rand.Read(sidBytes[:])
	cSID := binary.LittleEndian.Uint32(sidBytes[:])
	if cSID == 0 {
		cSID = 0x51a2b3c4
	}

	cli := &RMCPPlusClient{
		conn:       uConn,
		remoteAddr: rAddr,
		username:   username,
		password:   password,
		consoleSID: cSID,
		pending:    make(map[uint16]chan []byte),
		solRxCh:    make(chan []byte, 256),
		stopCh:     make(chan struct{}),
	}

	if err := cli.handshakeRAKP(ctx); err != nil {
		_ = uConn.Close()
		return nil, err
	}

	go cli.rxLoop()
	return cli, nil
}

func (c *RMCPPlusClient) handshakeRAKP(ctx context.Context) error {
	deadline := time.Now().Add(6 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.conn.SetDeadline(deadline)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	// 1. RMCP+ Open Session Request (32 bytes, Cipher Suite 3: RAKP-HMAC-SHA1 / HMAC-SHA1-96 / AES-CBC-128)
	var openReq [32]byte
	openReq[0] = 0x01 // Message tag
	openReq[1] = privLevelAdmin
	binary.LittleEndian.PutUint32(openReq[4:8], c.consoleSID)
	// Authentication Payload (type 0x00, len 8, alg 0x01 RAKP-HMAC-SHA1)
	openReq[8] = 0x00
	openReq[11] = 0x08
	openReq[12] = 0x01
	// Integrity Payload (type 0x01, len 8, alg 0x01 HMAC-SHA1-96)
	openReq[16] = 0x01
	openReq[19] = 0x08
	openReq[20] = 0x01
	// Confidentiality Payload (type 0x02, len 8, alg 0x01 AES-CBC-128)
	openReq[24] = 0x02
	openReq[27] = 0x08
	openReq[28] = 0x01

	if err := c.sendUnencryptedPacket(payloadOpenSessReq, 0, openReq[:]); err != nil {
		return err
	}
	pt, openResp, err := c.readHandshakePacket()
	if err != nil {
		return fmt.Errorf("ipmi: OpenSession failed: %w", err)
	}
	if pt != payloadOpenSessResp || len(openResp) < 12 || openResp[1] != 0x00 {
		code := byte(0xff)
		if len(openResp) >= 2 {
			code = openResp[1]
		}
		return fmt.Errorf("ipmi: OpenSession rejected by BMC (status=0x%02x)", code)
	}
	c.bmcSID = binary.LittleEndian.Uint32(openResp[8:12])

	// 2. RAKP Message 1 -> RAKP Message 2
	var rm [16]byte
	_, _ = rand.Read(rm[:])
	uBytes := []byte(c.username)
	rakp1 := make([]byte, 28+len(uBytes))
	rakp1[0] = 0x02 // Message tag
	binary.LittleEndian.PutUint32(rakp1[4:8], c.bmcSID)
	copy(rakp1[8:24], rm[:])
	rakp1[24] = privLevelAdmin
	rakp1[27] = byte(len(uBytes))
	copy(rakp1[28:], uBytes)

	if err := c.sendUnencryptedPacket(payloadRAKP1, 0, rakp1); err != nil {
		return err
	}
	pt2, rakp2, err := c.readHandshakePacket()
	if err != nil {
		return fmt.Errorf("ipmi: RAKP2 read failed: %w", err)
	}
	if pt2 != payloadRAKP2 || len(rakp2) < 40 || rakp2[1] != 0x00 {
		code := byte(0xff)
		if len(rakp2) >= 2 {
			code = rakp2[1]
		}
		return fmt.Errorf("ipmi: RAKP authentication rejected (status=0x%02x)", code)
	}
	rc := rakp2[8:24]
	guidC := rakp2[24:40]
	bmcMAC := rakp2[40:]
	if len(bmcMAC) < 20 {
		return errors.New("ipmi: truncated RAKP2 HMAC-SHA1 digest")
	}

	// Verify RAKP2 HMAC-SHA1(password, SIDm || SIDc || Rm || Rc || GUIDc || Role || ULen || User)
	pwKey := []byte(c.password)
	var rakp2Input bytes.Buffer
	_ = binary.Write(&rakp2Input, binary.LittleEndian, c.consoleSID)
	_ = binary.Write(&rakp2Input, binary.LittleEndian, c.bmcSID)
	rakp2Input.Write(rm[:])
	rakp2Input.Write(rc)
	rakp2Input.Write(guidC)
	rakp2Input.WriteByte(privLevelAdmin)
	rakp2Input.WriteByte(byte(len(uBytes)))
	rakp2Input.Write(uBytes)

	mac2 := hmac.New(sha1.New, pwKey)
	mac2.Write(rakp2Input.Bytes())
	if !hmac.Equal(bmcMAC[:20], mac2.Sum(nil)) {
		return errors.New("ipmi: authentication failed (invalid username or password in RAKP2)")
	}

	// Derive Sik = HMAC_SHA1(Kg/password, Rm || Rc || Role || ULen || User), K1, K2
	var sikInput bytes.Buffer
	sikInput.Write(rm[:])
	sikInput.Write(rc)
	sikInput.WriteByte(privLevelAdmin)
	sikInput.WriteByte(byte(len(uBytes)))
	sikInput.Write(uBytes)
	sikH := hmac.New(sha1.New, pwKey)
	sikH.Write(sikInput.Bytes())
	c.sik = sikH.Sum(nil)

	k1H := hmac.New(sha1.New, c.sik)
	k1H.Write(bytes.Repeat([]byte{0x01}, 20))
	c.k1 = k1H.Sum(nil)

	k2H := hmac.New(sha1.New, c.sik)
	k2H.Write(bytes.Repeat([]byte{0x02}, 20))
	c.k2 = k2H.Sum(nil)[:16]

	// 3. RAKP Message 3 (8 bytes header + 20-byte HMAC_SHA1(password, Rc || SIDm || Role || ULen || User))
	var rakp3Input bytes.Buffer
	rakp3Input.Write(rc)
	_ = binary.Write(&rakp3Input, binary.LittleEndian, c.consoleSID)
	rakp3Input.WriteByte(privLevelAdmin)
	rakp3Input.WriteByte(byte(len(uBytes)))
	rakp3Input.Write(uBytes)
	mac3 := hmac.New(sha1.New, pwKey)
	mac3.Write(rakp3Input.Bytes())

	rakp3 := make([]byte, 28)
	rakp3[0] = 0x03
	rakp3[1] = 0x00
	binary.LittleEndian.PutUint32(rakp3[4:8], c.bmcSID)
	copy(rakp3[8:28], mac3.Sum(nil))

	if err := c.sendUnencryptedPacket(payloadRAKP3, 0, rakp3); err != nil {
		return err
	}
	pt4, rakp4, err := c.readHandshakePacket()
	if err != nil {
		return fmt.Errorf("ipmi: RAKP4 read failed: %w", err)
	}
	if pt4 != payloadRAKP4 || len(rakp4) < 8 || rakp4[1] != 0x00 {
		code := byte(0xff)
		if len(rakp4) >= 2 {
			code = rakp4[1]
		}
		return fmt.Errorf("ipmi: RAKP4 session integrity rejected (status=0x%02x)", code)
	}
	return nil
}

func (c *RMCPPlusClient) sendUnencryptedPacket(payloadType byte, sessionID uint32, payload []byte) error {
	pkt := make([]byte, 4+12+len(payload))
	// RMCP Header
	pkt[0] = rmcpVersion1
	pkt[1] = 0x00
	pkt[2] = 0xff
	pkt[3] = rmcpClassIPMI
	// RMCP+ Session Header (unencrypted, unauthenticated)
	pkt[4] = ipmiAuthTypeRMCPPlus
	pkt[5] = payloadType & 0x3f
	binary.LittleEndian.PutUint32(pkt[6:10], sessionID)
	binary.LittleEndian.PutUint32(pkt[10:14], 0)
	binary.LittleEndian.PutUint16(pkt[14:16], uint16(len(payload)))
	copy(pkt[16:], payload)

	c.writeMu.Lock()
	_, err := c.conn.Write(pkt)
	c.writeMu.Unlock()
	return err
}

func (c *RMCPPlusClient) sendEncryptedPacket(payloadType byte, plainPayload []byte) error {
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	encrypted, err := encryptAESCBC128IPMI(c.k2, plainPayload)
	if err != nil {
		return err
	}
	seq := c.outSeq.Add(1)

	// Session header (12 bytes): AuthType(1) + PayloadType(1) + SessionID(4) + Seq(4) + PayloadLen(2)
	var sessHdr [12]byte
	sessHdr[0] = ipmiAuthTypeRMCPPlus
	sessHdr[1] = (payloadType & 0x3f) | payloadFlagEncrypted | payloadFlagAuthenticated
	binary.LittleEndian.PutUint32(sessHdr[2:6], c.bmcSID)
	binary.LittleEndian.PutUint32(sessHdr[6:10], seq)
	binary.LittleEndian.PutUint16(sessHdr[10:12], uint16(len(encrypted)))

	// Integrity trailer: Pad (0..3 bytes of 0xff so AuthType..NextHeader aligns to 4 bytes) + PadLen(1) + NextHeader(0x07) + HMAC-SHA1-96(12)
	coveredBase := 12 + len(encrypted) + 2
	padLen := (4 - (coveredBase % 4)) % 4

	var authBuf bytes.Buffer
	authBuf.Write(sessHdr[:])
	authBuf.Write(encrypted)
	for i := 0; i < padLen; i++ {
		authBuf.WriteByte(0xff)
	}
	authBuf.WriteByte(byte(padLen))
	authBuf.WriteByte(0x07) // Next header = IPMI

	mac := hmac.New(sha1.New, c.k1)
	mac.Write(authBuf.Bytes())
	authCode := mac.Sum(nil)[:12]

	pkt := make([]byte, 4+authBuf.Len()+12)
	pkt[0] = rmcpVersion1
	pkt[1] = 0x00
	pkt[2] = 0xff
	pkt[3] = rmcpClassIPMI
	copy(pkt[4:], authBuf.Bytes())
	copy(pkt[4+authBuf.Len():], authCode)

	c.writeMu.Lock()
	_, err = c.conn.Write(pkt)
	c.writeMu.Unlock()
	return err
}

func (c *RMCPPlusClient) readHandshakePacket() (byte, []byte, error) {
	buf := make([]byte, 2048)
	n, err := c.conn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	return unwrapRMCPPacket(buf[:n], nil, nil)
}

func (c *RMCPPlusClient) rxLoop() {
	buf := make([]byte, 4096)
	consecErrs := 0
	backoff := 5 * time.Millisecond
	const maxConsecReadErrs = 10
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			if c.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			consecErrs++
			if consecErrs >= maxConsecReadErrs {
				_ = c.Close()
				return
			}
			select {
			case <-c.stopCh:
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > 200*time.Millisecond {
				backoff = 200 * time.Millisecond
			}
			continue
		}
		consecErrs = 0
		backoff = 5 * time.Millisecond
		pt, payload, uErr := unwrapRMCPPacket(buf[:n], c.k1, c.k2)
		if uErr != nil {
			continue
		}
		switch pt {
		case payloadIPMI:
			if len(payload) >= 7 {
				respSeq := payload[4] & 0xfc
				respCmd := payload[5]
				key := (uint16(respSeq) << 8) | uint16(respCmd)
				c.pendingMu.Lock()
				ch := c.pending[key]
				c.pendingMu.Unlock()
				if ch != nil {
					cp := append([]byte(nil), payload...)
					select {
					case ch <- cp:
					default:
					}
				}
			}
		case payloadSOL:
			c.handleIncomingSOLFrame(payload)
		}
	}
}

func (c *RMCPPlusClient) handleIncomingSOLFrame(frame []byte) {
	if len(frame) < 4 {
		return
	}
	seqNum := frame[0] & 0x0f
	charData := frame[4:]
	// Acknowledge BMC's SOL packet if seqNum != 0
	if seqNum != 0 {
		ackHdr := [4]byte{0x00, seqNum, byte(len(charData)), 0x00}
		_ = c.sendEncryptedPacket(payloadSOL, ackHdr[:])
	}
	if len(charData) > 0 {
		cp := make([]byte, len(charData))
		copy(cp, charData)
		select {
		case c.solRxCh <- cp:
		default:
		}
	}
}

// ExecIPMB sends an encrypted IPMI v2.0 command (NetFn, Cmd, Data) and returns (completionCode, respData).
func (c *RMCPPlusClient) ExecIPMB(ctx context.Context, netFn, cmd byte, reqData []byte) (byte, []byte, error) {
	seq := byte(c.ipmbSeq.Add(1)&0x3f) << 2
	key := (uint16(seq) << 8) | uint16(cmd)
	respCh := make(chan []byte, 1)
	c.pendingMu.Lock()
	c.pending[key] = respCh
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		if c.pending[key] == respCh {
			delete(c.pending, key)
		}
		c.pendingMu.Unlock()
	}()

	// IPMB LAN Message: rsAddr(0x20), netFn<<2, csum1, rqAddr(0x81), rqSeq, cmd, data..., csum2
	msg := make([]byte, 6+len(reqData)+1)
	msg[0] = 0x20
	msg[1] = (netFn & 0x3f) << 2
	msg[2] = ipmbChecksum(msg[0:2])
	msg[3] = 0x81
	msg[4] = seq
	msg[5] = cmd
	copy(msg[6:], reqData)
	msg[len(msg)-1] = ipmbChecksum(msg[3 : len(msg)-1])

	if err := c.sendEncryptedPacket(payloadIPMI, msg); err != nil {
		return 0xff, nil, err
	}

	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0xff, nil, ctx.Err()
	case <-c.stopCh:
		return 0xff, nil, io.ErrClosedPipe
	case <-timer.C:
		return 0xff, nil, errors.New("ipmi: command response timeout")
	case resp := <-respCh:
		if len(resp) < 8 {
			return 0xff, nil, errors.New("ipmi: truncated IPMB response")
		}
		cc := resp[6]
		return cc, resp[7 : len(resp)-1], nil
	}
}

// ActivateSOL sends `Activate Payload (SOL)` (NetFn 0x06, Cmd 0x48) to start Serial-Over-LAN streaming.
func (c *RMCPPlusClient) ActivateSOL(ctx context.Context) error {
	// PayloadType=0x01 (SOL), Instance=0x01, AuxData=[0xc0 (encrypt+auth), 0, 0, 0]
	cc, _, err := c.ExecIPMB(ctx, 0x06, 0x48, []byte{0x01, 0x01, 0xc0, 0x00, 0x00, 0x00})
	if err != nil {
		return err
	}
	if cc != 0x00 && cc != 0x80 { // 0x80 = payload already active
		return fmt.Errorf("ipmi: Activate SOL failed (cc=0x%02x)", cc)
	}
	c.solActive.Store(true)
	return nil
}

// GetChassisStatus queries NetFn 0x00 Cmd 0x01.
func (c *RMCPPlusClient) GetChassisStatus(ctx context.Context) (ChassisStatus, error) {
	cc, data, err := c.ExecIPMB(ctx, 0x00, 0x01, nil)
	if err != nil {
		return ChassisStatus{}, err
	}
	if cc != 0x00 || len(data) < 2 {
		return ChassisStatus{}, fmt.Errorf("ipmi: GetChassisStatus cc=0x%02x", cc)
	}
	return ChassisStatus{
		PowerOn:        (data[0] & 0x01) != 0,
		PowerOverload:  (data[0] & 0x02) != 0,
		PowerFault:     (data[0] & 0x10) != 0,
		LastPowerEvent: data[1],
	}, nil
}

// ChassisControl executes NetFn 0x00 Cmd 0x02 (Power Up/Down/Cycle/Reset/SoftOff).
func (c *RMCPPlusClient) ChassisControl(ctx context.Context, action byte) error {
	cc, _, err := c.ExecIPMB(ctx, 0x00, 0x02, []byte{action})
	if err != nil {
		return err
	}
	if cc != 0x00 {
		return fmt.Errorf("ipmi: ChassisControl(0x%02x) failed (cc=0x%02x)", action, cc)
	}
	return nil
}

// ReadSOL reads interactive serial console bytes from the active SOL payload channel.
func (c *RMCPPlusClient) ReadSOL(p []byte) (int, error) {
	c.solReadMu.Lock()
	defer c.solReadMu.Unlock()

	if c.solReadBuf.Len() > 0 {
		return c.solReadBuf.Read(p)
	}
	select {
	case <-c.stopCh:
		return 0, io.EOF
	case chunk, ok := <-c.solRxCh:
		if !ok {
			return 0, io.EOF
		}
		c.solReadBuf.Write(chunk)
		return c.solReadBuf.Read(p)
	}
}

// WriteSOL sends interactive keystrokes over the encrypted SOL payload channel.
func (c *RMCPPlusClient) WriteSOL(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for off := 0; off < len(p); off += 200 {
		end := off + 200
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		seq := byte(c.solSeq.Add(1)&0x0e) + 1
		if seq > 15 {
			seq = 1
		}
		frame := make([]byte, 4+len(chunk))
		frame[0] = seq
		copy(frame[4:], chunk)
		if err := c.sendEncryptedPacket(payloadSOL, frame); err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

// SendSOLBreak sends an IPMI v2.0 SOL hardware Serial Break operation (bit 4 = 0x10 of byte 3)
// used to trigger Linux Magic SysRq or enter BIOS/boot menus.
func (c *RMCPPlusClient) SendSOLBreak() error {
	seq := byte(c.solSeq.Add(1)&0x0e) + 1
	if seq > 15 {
		seq = 1
	}
	frame := [4]byte{seq, 0x00, 0x00, 0x10}
	return c.sendEncryptedPacket(payloadSOL, frame[:])
}

func (c *RMCPPlusClient) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	close(c.stopCh)
	return c.conn.Close()
}

// --- Cryptographic & Framing Helpers (shared with MockBMCServer) ---

func ipmbChecksum(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return -sum
}

func encryptAESCBC128IPMI(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// IPMI v2.0 confidentiality pad: 1..16 bytes [1, 2, ..., padLen] followed by padLen byte so (len(plain)+padLen+1) % 16 == 0
	padLen := (16 - ((len(plain) + 1) % 16)) % 16
	padded := make([]byte, len(plain)+padLen+1)
	copy(padded, plain)
	for i := 0; i < padLen; i++ {
		padded[len(plain)+i] = byte(i + 1)
	}
	padded[len(padded)-1] = byte(padLen)

	out := make([]byte, 16+len(padded))
	if _, err := rand.Read(out[:16]); err != nil {
		return nil, err
	}
	cipher.NewCBCEncrypter(block, out[:16]).CryptBlocks(out[16:], padded)
	return out, nil
}

func decryptAESCBC128IPMI(key, cipherData []byte) ([]byte, error) {
	if len(cipherData) < 32 || (len(cipherData)%16) != 0 {
		return nil, errors.New("ipmi: invalid AES-128-CBC ciphertext length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(cipherData)-16)
	cipher.NewCBCDecrypter(block, cipherData[:16]).CryptBlocks(plain, cipherData[16:])
	padLen := int(plain[len(plain)-1])
	if padLen+1 > len(plain) || padLen > 16 {
		return nil, errors.New("ipmi: invalid confidentiality pad length")
	}
	return plain[:len(plain)-1-padLen], nil
}

func unwrapRMCPPacket(pkt, k1, k2 []byte) (byte, []byte, error) {
	if len(pkt) < 16 {
		return 0, nil, errors.New("ipmi: packet shorter than RMCP+ header")
	}
	if pkt[0] != rmcpVersion1 || pkt[3] != rmcpClassIPMI || pkt[4] != ipmiAuthTypeRMCPPlus {
		return 0, nil, errors.New("ipmi: non-RMCP+ packet")
	}
	ptFlags := pkt[5]
	pt := ptFlags & 0x3f
	isEnc := (ptFlags & payloadFlagEncrypted) != 0
	isAuth := (ptFlags & payloadFlagAuthenticated) != 0
	plen := int(binary.LittleEndian.Uint16(pkt[14:16]))
	if 16+plen > len(pkt) {
		return 0, nil, errors.New("ipmi: truncated payload")
	}

	if isAuth {
		if len(k1) == 0 || len(pkt) < 16+plen+14 {
			return 0, nil, errors.New("ipmi: missing HMAC-SHA1-96 trailer")
		}
		authData := pkt[4 : len(pkt)-12]
		gotMAC := pkt[len(pkt)-12:]
		mac := hmac.New(sha1.New, k1)
		mac.Write(authData)
		if !hmac.Equal(gotMAC, mac.Sum(nil)[:12]) {
			return 0, nil, errors.New("ipmi: HMAC-SHA1-96 integrity check failed")
		}
	}

	payload := pkt[16 : 16+plen]
	if isEnc {
		if len(k2) == 0 {
			return 0, nil, errors.New("ipmi: missing AES-128-CBC session key")
		}
		dec, err := decryptAESCBC128IPMI(k2, payload)
		if err != nil {
			return 0, nil, err
		}
		payload = dec
	}
	return pt, payload, nil
}
