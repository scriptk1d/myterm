// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file relay_crypto.go
 * @brief Hardware-accelerated AEAD cipher selection (`AES-256-GCM` via AES-NI / ARMv8-Crypto with
 *        `ChaCha20-Poly1305` fallback), adaptive SIMD Zstandard record compression, compact binary
 *        RPC framing, and backward-compatible `MRLY v2` forward-secret (`X25519 + HKDF-SHA256`)
 *        encrypted + compressed stream transport (`RelaySecureConn`) for Relay signaling,
 *        online Device-ID queries, and public TCP/UDP port penetration tunnels.
 * @ingroup mydesk
 */
package mydesk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/cpu"
)

const (
	// msgFlagZstdCompressed marks an MRDP v1 AEAD record whose plaintext payload is formatted as
	// `[uvarint(uncompressedLen) || zstdCompressedBytes]`.
	msgFlagZstdCompressed uint8 = 0x80

	// Minimum payload size (bytes) before attempting adaptive Zstandard record compression.
	minZstdRecordCompressBytes = 96

	// Minimum net byte savings required before committing a Zstandard-compressed record to the wire.
	minZstdNetSavingsBytes = 8

	// Maximum idle reusable buffer capacity retained per connection to avoid pinning peak 32 MiB allocations.
	maxRetainedConnScratchCap = 4 * 1024 * 1024

	// Handshake ClientBanner AEAD magic header (`"ENC1" || ChaCha20-Poly1305(clientBannerJSON)`).
	encClientBannerMagic = "ENC1"

	// Compact binary VFS / File Clipboard hybrid envelope prefix (`0x00 || uint32_be(metaLen) || metaJSON || rawData`).
	// Unambiguous against legacy JSON payloads which always start with '{' (0x7B) or ASCII whitespace.
	binaryEnvelopeMagic byte = 0x00

	// MRLY v2 backward-compatible secure upgrade markers and flags.
	relayIDFlagSecureV2 byte  = 0x40
	relaySecCapZstd     uint8 = 1 << 0
	relaySecCapAESGCM   uint8 = 1 << 1

	relaySecureMaxChunkPlain      = 64 * 1024
	relaySecureMaxFrameLimit      = 256 * 1024
	relaySecureFlagZstd      byte = 1 << 0
)

// HasHardwareAESGCM reports whether the local CPU executes AES-GCM via dedicated hardware vector instructions
// (`AES-NI` + `PCLMULQDQ` on amd64, or `ARMv8 AES` + `PMULL` on arm64).
func HasHardwareAESGCM() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return runtime.GOOS == "darwin" || (cpu.ARM64.HasAES && cpu.ARM64.HasPMULL)
	default:
		return false
	}
}

// EffectiveProtoCaps returns the default MRDP capability bitmask advertised by this host/client,
// automatically including `ProtoCapAES256GCM` when hardware AES/CLMUL instructions are available.
func EffectiveProtoCaps() uint32 {
	caps := ProtoCapsCurrent
	if HasHardwareAESGCM() {
		caps |= ProtoCapAES256GCM
	}
	if CanEncodeH264() && CanDecodeH264YUV() {
		caps |= ProtoCapH264YUV
	}
	return caps
}

// EffectiveServerProtoCaps returns the MRDP capability bitmask advertised by a MyDesk Host.
func EffectiveServerProtoCaps() uint32 {
	caps := ProtoCapsCurrent
	if HasHardwareAESGCM() {
		caps |= ProtoCapAES256GCM
	}
	if CanEncodeH264() {
		caps |= ProtoCapH264YUV
	}
	return caps
}

// EffectiveClientProtoCaps returns the MRDP capability bitmask advertised by a MyDesk Viewer.
func EffectiveClientProtoCaps() uint32 {
	caps := ProtoCapsCurrent
	if HasHardwareAESGCM() {
		caps |= ProtoCapAES256GCM
	}
	if CanDecodeH264YUV() {
		caps |= ProtoCapH264YUV
	}
	return caps
}

func localRelaySecCaps() uint8 {
	caps := relaySecCapZstd
	if HasHardwareAESGCM() {
		caps |= relaySecCapAESGCM
	}
	return caps
}

func newDirectionalAEAD(key []byte, useAES256GCM bool) (cipher.AEAD, string, error) {
	if useAES256GCM {
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, "", err
		}
		aead, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, "", err
		}
		return aead, "AES-256-GCM", nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, "", err
	}
	return aead, "ChaCha20-Poly1305", nil
}

// shouldTryMRDPRecordZstd filters out already-compressed media opcodes (`MsgFramePatch`, `MsgCursorShape`)
// and tiny low-latency control packets (`< 96B`) so Zstandard only runs where it yields real wire reduction.
func shouldTryMRDPRecordZstd(msgType uint8, payloadLen int) bool {
	if payloadLen < minZstdRecordCompressBytes {
		return false
	}
	switch msgType {
	case MsgFramePatch, MsgCursorShape, MsgFrameAck, MsgPointer, MsgKey, MsgPing, MsgPong, MsgForceKey, MsgCursorPos:
		return false
	default:
		return true
	}
}

// compressPayloadZstdInto attempts to compress `raw` into `*dstScratch` formatted as `[uvarint(len(raw)) || zstdBytes]`.
// If `raw` is incompressible (compressed size + header does not save at least `minZstdNetSavingsBytes`), it returns `(raw, false)`.
func compressPayloadZstdInto(raw []byte, dstScratch *[]byte) ([]byte, bool) {
	if len(raw) < minZstdRecordCompressBytes {
		return raw, false
	}
	enc := sharedZstdEncoder()
	if enc == nil {
		return raw, false
	}
	var lenHdr [binary.MaxVarintLen64]byte
	hdrN := binary.PutUvarint(lenHdr[:], uint64(len(raw)))

	needCap := hdrN + len(raw) + 32
	buf := *dstScratch
	if cap(buf) < needCap {
		buf = make([]byte, hdrN, needCap)
	} else {
		buf = buf[:hdrN]
	}
	copy(buf[:hdrN], lenHdr[:hdrN])
	comp := enc.EncodeAll(raw, buf)
	if cap(comp) <= maxRetainedConnScratchCap {
		*dstScratch = comp[:0]
	}
	if len(comp)+minZstdNetSavingsBytes > len(raw) {
		return raw, false
	}
	return comp, true
}

// decompressPayloadZstd decodes `[uvarint(origLen) || zstdBytes]` strictly bounded by `maxOrigLen`.
func decompressPayloadZstd(compressed []byte, maxOrigLen int) ([]byte, error) {
	if len(compressed) < 2 {
		return nil, errors.New("mydesk: truncated zstd record header")
	}
	origLen, hdrN := binary.Uvarint(compressed)
	if hdrN <= 0 || hdrN >= len(compressed) {
		return nil, errors.New("mydesk: malformed zstd record length varint")
	}
	if origLen == 0 || origLen > uint64(maxOrigLen) {
		return nil, fmt.Errorf("mydesk: zstd record uncompressed length %d exceeds limit %d", origLen, maxOrigLen)
	}
	dec := sharedZstdDecoder()
	if dec == nil {
		return nil, errors.New("mydesk: zstd record decoder unavailable")
	}
	out := make([]byte, 0, int(origLen))
	plain, err := dec.DecodeAll(compressed[hdrN:], out)
	if err != nil {
		return nil, fmt.Errorf("mydesk: zstd record decode failed: %w", err)
	}
	if len(plain) != int(origLen) {
		return nil, fmt.Errorf("mydesk: zstd record length mismatch (got %d, want %d)", len(plain), origLen)
	}
	return plain, nil
}

// --- Handshake ClientBanner Confidentiality (`ProtoCapEncBanner`) ---

func deriveClientBannerAEAD(authKey, srvSalt, cliSalt []byte) (cipher.AEAD, [12]byte, error) {
	var nonce [12]byte
	salt := make([]byte, 0, len(srvSalt)+len(cliSalt))
	salt = append(salt, srvSalt...)
	salt = append(salt, cliSalt...)
	kdf := hkdf.New(sha256.New, authKey, salt, []byte("MRDP-V1-CLIENT-BANNER-AEAD"))
	var material [32 + 12]byte
	if _, err := io.ReadFull(kdf, material[:]); err != nil {
		return nil, nonce, err
	}
	copy(nonce[:], material[32:44])
	aead, err := chacha20poly1305.New(material[0:32])
	return aead, nonce, err
}

func sealHandshakeClientBanner(authKey, srvSalt, cliSalt, plainJSON []byte) ([]byte, error) {
	aead, nonce, err := deriveClientBannerAEAD(authKey, srvSalt, cliSalt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(encClientBannerMagic), len(encClientBannerMagic)+len(plainJSON)+aead.Overhead())
	copy(out, encClientBannerMagic)
	out = aead.Seal(out, nonce[:], plainJSON, []byte(encClientBannerMagic))
	return out, nil
}

func isEncryptedClientBannerWire(raw []byte) bool {
	return len(raw) >= len(encClientBannerMagic)+chacha20poly1305.Overhead &&
		string(raw[:len(encClientBannerMagic)]) == encClientBannerMagic
}

func openHandshakeClientBanner(authKey, srvSalt, cliSalt, wire []byte) ([]byte, error) {
	if !isEncryptedClientBannerWire(wire) {
		return nil, errors.New("mydesk: malformed encrypted client banner header")
	}
	aead, nonce, err := deriveClientBannerAEAD(authKey, srvSalt, cliSalt)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce[:], wire[len(encClientBannerMagic):], []byte(encClientBannerMagic))
}

// --- Zero-Base64 Compact Binary Envelope (`ProtoCapBinaryVFS`) ---

func encodeBinaryEnvelope(meta any, rawData []byte) ([]byte, error) {
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+4+len(metaJSON)+len(rawData))
	out[0] = binaryEnvelopeMagic
	binary.BigEndian.PutUint32(out[1:5], uint32(len(metaJSON)))
	copy(out[5:5+len(metaJSON)], metaJSON)
	if len(rawData) > 0 {
		copy(out[5+len(metaJSON):], rawData)
	}
	return out, nil
}

func decodeBinaryOrJSONEnvelope(payload []byte, metaDst any) (rawData []byte, isBinary bool, err error) {
	if len(payload) >= 5 && payload[0] == binaryEnvelopeMagic {
		metaLen := int(binary.BigEndian.Uint32(payload[1:5]))
		if metaLen <= 0 || metaLen > 1024*1024 || 5+metaLen > len(payload) {
			return nil, true, errors.New("mydesk: invalid binary envelope metadata length")
		}
		if err := json.Unmarshal(payload[5:5+metaLen], metaDst); err != nil {
			return nil, true, err
		}
		return payload[5+metaLen:], true, nil
	}
	if err := json.Unmarshal(payload, metaDst); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}

// --- MRLY v2 Forward-Secret Encrypted & Zstd-Compressed Relay Stream (`RelaySecureConn`) ---

func roleUsesRelaySecureV2(role uint8) bool {
	switch role {
	case relayRoleRegisterHost,
		relayRoleConnectP2P,
		relayRoleAcceptP2P,
		relayRoleRegisterPortTunnel,
		relayRoleAcceptPortStream,
		relayRoleQueryDevices:
		return true
	default:
		// Roles 0x02 (AcceptSession) and 0x03 (ConnectClient) transition immediately into blind-spliced
		// end-to-end MRDP without any intermediate MRLY payload bytes.
		return false
	}
}

func relayChallengeSupportsSecureV2(role uint8, chal [16]byte) bool {
	if !roleUsesRelaySecureV2(role) {
		return false
	}
	if role == relayRoleRegisterHost {
		return string(chal[0:4]) == "MHK1" && string(chal[4:6]) == "S2"
	}
	return string(chal[0:4]) == "MRS2"
}

func stampRelayServerChallengeV2(role uint8, chal *[16]byte) {
	if role == relayRoleRegisterHost {
		copy(chal[0:4], "MHK1")
		copy(chal[4:6], "S2")
		return
	}
	if roleUsesRelaySecureV2(role) {
		copy(chal[0:4], "MRS2")
	}
}

func computeRelayTokenMACV2(token string, challenge [16]byte, role uint8, id string, cliPub []byte, cliSecCaps uint8) [32]byte {
	mac := hmac.New(sha256.New, []byte("MRLY-TOKEN:"+strings.TrimSpace(token)))
	mac.Write(challenge[:])
	mac.Write([]byte{role})
	mac.Write([]byte(id))
	mac.Write([]byte("MRLY-SEC2:"))
	mac.Write([]byte{cliSecCaps})
	mac.Write(cliPub)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func computeRelayServerProofV2(token string, challenge [16]byte, role uint8, cliPub, srvPub []byte, srvSecCaps uint8) [16]byte {
	mac := hmac.New(sha256.New, []byte("MRLY-SRV-V2:"+strings.TrimSpace(token)))
	mac.Write(challenge[:])
	mac.Write([]byte{role, srvSecCaps})
	mac.Write(cliPub)
	mac.Write(srvPub)
	sum := mac.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func deriveRelaySecureKeys(shared []byte, challenge [16]byte, token string, role uint8) (c2sKey, s2cKey []byte, err error) {
	saltHash := sha256.New()
	saltHash.Write(challenge[:])
	saltHash.Write([]byte{role})
	saltHash.Write([]byte("MRLY-V2-E2E:"))
	saltHash.Write([]byte(strings.TrimSpace(token)))
	salt := saltHash.Sum(nil)

	kdf := hkdf.New(sha256.New, shared, salt, []byte("myterm-mrly-transport-v2"))
	material := make([]byte, 64)
	if _, err := io.ReadFull(kdf, material); err != nil {
		return nil, nil, err
	}
	return material[0:32], material[32:64], nil
}

type relayPendingSecUpgrade struct {
	role       uint8
	challenge  [16]byte
	token      string
	cliSecCaps uint8
	cliPub     [32]byte
}

// RelaySecureConn implements a transparent `net.Conn` with forward-secret `X25519` key agreement,
// directional `AES-256-GCM` / `ChaCha20-Poly1305` AEAD framing, and adaptive SIMD Zstandard compression.
type RelaySecureConn struct {
	raw         net.Conn
	send        cipher.AEAD
	recv        cipher.AEAD
	cipherName  string
	zstdEnabled bool

	writeMu   sync.Mutex
	sendSeq   uint64
	txBuf     []byte
	txZstdBuf []byte

	readMu      sync.Mutex
	recvSeq     uint64
	rxCipherBuf []byte
	rxPending   []byte
}

var _ net.Conn = (*RelaySecureConn)(nil)

func newRelaySecureConn(raw net.Conn, sendKey, recvKey []byte, negCaps uint8) (*RelaySecureConn, error) {
	useAES := (negCaps & relaySecCapAESGCM) != 0
	sendAEAD, cName, err := newDirectionalAEAD(sendKey, useAES)
	if err != nil {
		return nil, err
	}
	recvAEAD, _, err := newDirectionalAEAD(recvKey, useAES)
	if err != nil {
		return nil, err
	}
	return &RelaySecureConn{
		raw:         raw,
		send:        sendAEAD,
		recv:        recvAEAD,
		cipherName:  cName,
		zstdEnabled: (negCaps & relaySecCapZstd) != 0,
	}, nil
}

// CipherSuite returns `"AES-256-GCM"` or `"ChaCha20-Poly1305"`.
func (c *RelaySecureConn) CipherSuite() string { return c.cipherName }

// CompressionEnabled reports whether adaptive Zstandard frame compression is negotiated on this relay connection.
func (c *RelaySecureConn) CompressionEnabled() bool { return c.zstdEnabled }

// UnwrapRawConn returns the underlying transport socket at a synchronized protocol cutover boundary
// (such as `p2pCommitFallbackTCP` where inner end-to-end MRDP takes over directly).
func (c *RelaySecureConn) UnwrapRawConn() net.Conn {
	if c == nil {
		return nil
	}
	c.readMu.Lock()
	pending := append([]byte(nil), c.rxPending...)
	c.rxPending = nil
	c.readMu.Unlock()
	if len(pending) > 0 {
		return &prefixedBannerConn{Conn: c.raw, prefix: pending}
	}
	return c.raw
}

func unwrapRelayRawConn(conn net.Conn) net.Conn {
	if rsc, ok := conn.(*RelaySecureConn); ok && rsc != nil {
		return rsc.UnwrapRawConn()
	}
	return conn
}

func (c *RelaySecureConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	totalWritten := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > relaySecureMaxChunkPlain {
			chunk = p[:relaySecureMaxChunkPlain]
		}
		flags := byte(0)
		body := chunk
		if c.zstdEnabled && len(chunk) >= minZstdRecordCompressBytes {
			if comp, ok := compressPayloadZstdInto(chunk, &c.txZstdBuf); ok {
				body = comp
				flags |= relaySecureFlagZstd
			}
		}
		cipherLen := len(body) + c.send.Overhead()
		if cipherLen > 0xFFFFFF {
			return totalWritten, errors.New("mydesk relay: encrypted chunk exceeds 24-bit frame limit")
		}

		seq := c.sendSeq
		c.sendSeq++
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:12], seq)

		var hdr [4]byte
		hdr[0] = flags
		hdr[1] = byte(cipherLen >> 16)
		hdr[2] = byte(cipherLen >> 8)
		hdr[3] = byte(cipherLen)

		need := 4 + cipherLen
		if cap(c.txBuf) < need {
			c.txBuf = make([]byte, need)
		} else {
			c.txBuf = c.txBuf[:need]
		}
		copy(c.txBuf[0:4], hdr[:])
		c.send.Seal(c.txBuf[4:4], nonce[:], body, hdr[:])

		if err := writeFull(c.raw, c.txBuf); err != nil {
			return totalWritten, err
		}
		if cap(c.txBuf) > maxRetainedConnScratchCap {
			c.txBuf = nil
		}
		totalWritten += len(chunk)
		p = p[len(chunk):]
	}
	return totalWritten, nil
}

func (c *RelaySecureConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.rxPending) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(c.raw, hdr[:]); err != nil {
			return 0, err
		}
		flags := hdr[0]
		if (flags &^ relaySecureFlagZstd) != 0 {
			return 0, errors.New("mydesk relay: invalid encrypted frame flags")
		}
		cipherLen := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if cipherLen < c.recv.Overhead() || cipherLen > relaySecureMaxFrameLimit {
			return 0, fmt.Errorf("mydesk relay: invalid encrypted frame length %d", cipherLen)
		}
		if cap(c.rxCipherBuf) < cipherLen {
			c.rxCipherBuf = make([]byte, cipherLen)
		} else {
			c.rxCipherBuf = c.rxCipherBuf[:cipherLen]
		}
		if _, err := io.ReadFull(c.raw, c.rxCipherBuf); err != nil {
			return 0, err
		}

		seq := c.recvSeq
		c.recvSeq++
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:12], seq)

		plain, err := c.recv.Open(c.rxCipherBuf[:0], nonce[:], c.rxCipherBuf, hdr[:])
		if err != nil {
			return 0, errors.New("mydesk relay: AEAD record authentication failed")
		}
		if (flags & relaySecureFlagZstd) != 0 {
			if !c.zstdEnabled {
				return 0, errors.New("mydesk relay: unexpected zstd frame without negotiation")
			}
			decomp, dErr := decompressPayloadZstd(plain, relaySecureMaxFrameLimit)
			if dErr != nil {
				return 0, dErr
			}
			c.rxPending = decomp
		} else {
			cp := make([]byte, len(plain))
			copy(cp, plain)
			c.rxPending = cp
		}
	}

	n := copy(b, c.rxPending)
	c.rxPending = c.rxPending[n:]
	if len(c.rxPending) == 0 {
		c.rxPending = nil
	}
	return n, nil
}

func (c *RelaySecureConn) Close() error                       { return c.raw.Close() }
func (c *RelaySecureConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *RelaySecureConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *RelaySecureConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *RelaySecureConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *RelaySecureConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func (c *RelaySecureConn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// acceptRelayStatusOK writes `relayStatusOK` (`0x01`) — or, when `sec != nil`, completes the `MRLY v2`
// forward-secret `X25519` handshake (`[0x01 || srvSecCaps(1B) || srvPub(32B) || srvProof(16B)]`) and returns
// an upgraded `*RelaySecureConn`.
func acceptRelayStatusOK(conn net.Conn, sec *relayPendingSecUpgrade) (net.Conn, error) {
	if sec == nil {
		if err := writeFull(conn, []byte{relayStatusOK}); err != nil {
			return nil, err
		}
		return conn, nil
	}

	curve := ecdh.X25519()
	cliPub, err := curve.NewPublicKey(sec.cliPub[:])
	if err != nil {
		_ = writeFull(conn, []byte{relayStatusBadRequest})
		return nil, err
	}
	srvPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	srvPubBytes := srvPriv.PublicKey().Bytes()
	shared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		_ = writeFull(conn, []byte{relayStatusBadRequest})
		return nil, err
	}

	srvCaps := localRelaySecCaps()
	negCaps := sec.cliSecCaps & srvCaps
	proof := computeRelayServerProofV2(sec.token, sec.challenge, sec.role, sec.cliPub[:], srvPubBytes, srvCaps)

	var resp [1 + 1 + 32 + 16]byte
	resp[0] = relayStatusOK
	resp[1] = srvCaps
	copy(resp[2:34], srvPubBytes)
	copy(resp[34:50], proof[:])
	if err := writeFull(conn, resp[:]); err != nil {
		return nil, err
	}

	c2sKey, s2cKey, err := deriveRelaySecureKeys(shared, sec.challenge, sec.token, sec.role)
	if err != nil {
		return nil, err
	}
	return newRelaySecureConn(conn, s2cKey, c2sKey, negCaps)
}

func completeClientRelaySecureUpgrade(
	conn net.Conn,
	cliPriv *ecdh.PrivateKey,
	cliSecCaps uint8,
	challenge [16]byte,
	token string,
	role uint8,
	tr *ProtoTracer,
	relayAddr string,
) (net.Conn, error) {
	var ext [1 + 32 + 16]byte
	if _, err := io.ReadFull(conn, ext[:]); err != nil {
		return nil, ClassifyProtocolError(err, "relay", relayAddr, true)
	}
	srvCaps := ext[0]
	srvPubBytes := ext[1:33]
	gotProof := ext[33:49]

	cliPubBytes := cliPriv.PublicKey().Bytes()
	if strings.TrimSpace(token) != "" {
		wantProof := computeRelayServerProofV2(token, challenge, role, cliPubBytes, srvPubBytes, srvCaps)
		if !hmac.Equal(gotProof, wantProof[:]) {
			detail := "mydesk relay: mutual relay server authentication failed (possible MITM)"
			return nil, NewProtocolError(StatusRelayUnauthorized, "relay", relayAddr, detail, errors.New(detail))
		}
	}

	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes)
	if err != nil {
		detail := "mydesk relay: invalid server X25519 ephemeral public key"
		return nil, NewProtocolError(StatusRelayProtocolMismatch, "relay", relayAddr, detail, err)
	}
	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		detail := "mydesk relay: X25519 key agreement with relay failed"
		return nil, NewProtocolError(StatusRelayProtocolMismatch, "relay", relayAddr, detail, err)
	}
	c2sKey, s2cKey, err := deriveRelaySecureKeys(shared, challenge, token, role)
	if err != nil {
		return nil, err
	}
	negCaps := cliSecCaps & srvCaps
	secConn, err := newRelaySecureConn(conn, c2sKey, s2cKey, negCaps)
	if err != nil {
		return nil, err
	}
	if tr != nil {
		tr.Debugf(1, "mrly-sec", "Upgraded MRLY role=%s with %s to %s (zstd=%v)",
			RelayRoleName(role), relayAddr, secConn.CipherSuite(), secConn.CompressionEnabled())
	}
	return secConn, nil
}
