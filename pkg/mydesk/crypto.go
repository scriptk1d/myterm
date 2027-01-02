// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file crypto.go
 * @brief End-to-end authenticated key exchange (`X25519 ECDH` + `HKDF-SHA256` + Mutual `HMAC-SHA256` proof),
 *        AEAD-encrypted handshake `ClientBanner` (`ProtoCapEncBanner`), wire status code reporting
 *        (`MRDP-102/200/401/403/408/409/426/429`), capability negotiation (`ProtoCaps`), hardware-accelerated
 *        `AES-256-GCM` / `ChaCha20-Poly1305` AEAD record framing, and adaptive SIMD Zstandard record compression
 *        (`ProtoCapZstdRecord`) for the `myterm` Remote Desktop Protocol (`MRDP v1`).
 * @ingroup mydesk
 */
package mydesk

import (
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
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"myterm/pkg/sysfallback"
)

const (
	mrdpWireMagic       = "MRDP\x00\x01"
	maxEncryptedPayload = 32 * 1024 * 1024
)

// Encrypted channel message type tags (bits 0..6; bit 7 `0x80` is reserved for `msgFlagZstdCompressed`).
const (
	MsgFramePatch    uint8 = 0x01 // Server -> Client: full keyframe or dirty 64x64 tile delta batch
	MsgFrameAck      uint8 = 0x02 // Client -> Server: [frameSeq(8B) || clientEchoNano(8B)]
	MsgPointer       uint8 = 0x03 // Client -> Server: [x(2B) || y(2B) || buttonMask(1B)]
	MsgKey           uint8 = 0x04 // Client -> Server: [keysym(4B) || scancode(2B) || down(1B)]
	MsgClipboard     uint8 = 0x05 // Bidirectional: UTF-8 clipboard text (<= 2 MB)
	MsgSpecialKey    uint8 = 0x06 // Client -> Server: combo name ("ctrl+alt+del", "alt+tab", "meta")
	MsgPing          uint8 = 0x07 // Bidirectional keepalive & RTT probe [unixNano(8B)]
	MsgPong          uint8 = 0x08 // Bidirectional keepalive echo [unixNano(8B)]
	MsgForceKey      uint8 = 0x09 // Client -> Server: request immediate full keyframe refresh
	MsgServerInfo    uint8 = 0x0A // Server -> Client: [permFlags(1B) || width(2B) || height(2B)]
	MsgDisplayList   uint8 = 0x0B // Server -> Client: JSON DisplayListPayload (monitors, active quality/FPS)
	MsgControlUpdate uint8 = 0x0C // Client -> Server: JSON ControlUpdatePayload (live monitor/quality/FPS switch)
	MsgCursorPos     uint8 = 0x0D // Server -> Client: 13-byte out-of-band hardware pointer position [flags(1B)|x(2B)|y(2B)|shapeID(8B)]
	MsgCursorShape   uint8 = 0x0E // Server -> Client: Zstd-compressed RGBA hardware pointer sprite [shapeID(8B)|w(2B)|h(2B)|hotX(2B)|hotY(2B)|zstd]

	MsgVFSReq  uint8 = 0x10 // Client -> Server: multiplexed E2EE VFS request (JSON or `0x00` binary envelope)
	MsgVFSResp uint8 = 0x11 // Server -> Client: multiplexed E2EE VFS response (JSON or `0x00` binary envelope)

	MsgShellOpen     uint8 = 0x20 // Bidirectional: open interactive PTY channel / open-ack
	MsgShellData     uint8 = 0x21 // Bidirectional: `[chanID(4B) || rawVTBytes]`
	MsgShellResize   uint8 = 0x22 // Client -> Server: `[chanID(4B) || cols(2B) || rows(2B)]`
	MsgShellClose    uint8 = 0x23 // Bidirectional: `[chanID(4B) || optionalErrUTF8]`
	MsgShellExecReq  uint8 = 0x24 // Client -> Server: one-shot command execution request
	MsgShellExecResp uint8 = 0x25 // Server -> Client: one-shot command execution response

	MsgClipFilesOffer   uint8 = 0x30 // Bidirectional: JSON ClipFilesOfferPayload advertising copied files/folders
	MsgClipFilePullReq  uint8 = 0x31 // Bidirectional: JSON ClipFilePullReq requesting file chunk
	MsgClipFilePullResp uint8 = 0x32 // Bidirectional: ClipFilePullResp returning file chunk (JSON or `0x00` binary envelope)
	MsgClipFilesReady   uint8 = 0x33 // Server -> Client: JSON ClipFilesReadyPayload confirming batch staged onto Host OS clipboard
	MsgHostStatus       uint8 = 0x34 // Server -> Client: JSON HostStatusPayload (Windows UIPI / UAC elevation status)
	MsgElevationReq     uint8 = 0x35 // Client -> Server: JSON ElevationReqPayload (request Host UAC helper / modifier reset)
	MsgDisconnect       uint8 = 0x36 // Bidirectional graceful disconnect reason
)

// Server capability permission bits carried in byte 0 of `MsgServerInfo`.
const (
	ServerInfoFlagInput uint8 = 1 << 0 // Mouse, keyboard, and clipboard injection permitted
	ServerInfoFlagFiles uint8 = 1 << 1 // E2EE VFS file browsing & transfer permitted
	ServerInfoFlagShell uint8 = 1 << 2 // E2EE remote PTY terminal & command execution permitted
)

// DisplayOption describes a physical or virtual monitor available on the MyDesk Host.
type DisplayOption struct {
	ID            string  `json:"id"` // e.g. "screen:primary", "screen:all", "screen:0"
	Label         string  `json:"label"`
	Width         int     `json:"width"`
	Height        int     `json:"height"`
	LogicalWidth  int     `json:"logical_width,omitempty"`
	LogicalHeight int     `json:"logical_height,omitempty"`
	ScaleFactor   float64 `json:"scale_factor,omitempty"`
	Primary       bool    `json:"primary"`
}

// DisplayListPayload advertises available Host monitors, supported OS resolution modes, and active encoder parameters over E2EE.
type DisplayListPayload struct {
	Displays         []DisplayOption  `json:"displays"`
	ActiveDisplay    string           `json:"active_display"`
	QualityMode      string           `json:"quality_mode"`
	TargetFPS        int              `json:"target_fps"`
	StreamResolution string           `json:"stream_resolution,omitempty"`
	PhysicalWidth    int              `json:"physical_width,omitempty"`
	PhysicalHeight   int              `json:"physical_height,omitempty"`
	LogicalWidth     int              `json:"logical_width,omitempty"`
	LogicalHeight    int              `json:"logical_height,omitempty"`
	ScaleFactor      float64          `json:"scale_factor,omitempty"`
	CaptureBackend   string           `json:"capture_backend,omitempty"`
	HostModes        []ResolutionMode `json:"host_modes,omitempty"`
	LastModeError    string           `json:"last_mode_error,omitempty"`
}

// ControlUpdatePayload allows a connected Viewer to dynamically switch target monitor, stream resolution, host OS resolution, quality, or FPS.
type ControlUpdatePayload struct {
	SourceDisplay    string `json:"source_display,omitempty"`
	QualityMode      string `json:"quality_mode,omitempty"`
	MaxFPS           int    `json:"max_fps,omitempty"`
	StreamResolution string `json:"stream_resolution,omitempty"`
	HostResolution   string `json:"host_resolution,omitempty"`
}

// ErrAuthenticationFailed indicates an invalid access password or tampered handshake proof.
var ErrAuthenticationFailed = errors.New("mydesk: authentication failed (invalid access password)")

// ErrRateLimited indicates repeated failed authentication attempts triggered temporary anti-brute-force protection.
var ErrRateLimited = errors.New("mydesk: too many failed authentication attempts; cooldown active")

// ErrConnectionRejected indicates that the local Host user declined an incoming connection approval prompt.
var ErrConnectionRejected = errors.New("mydesk: connection rejected by remote host user")

// ErrHostBusySingleSession indicates that the remote Host already has an active viewer session and multi-viewer mode is disabled.
var ErrHostBusySingleSession = errors.New("mydesk: remote host already has an active session (multiple simultaneous connections are disabled on host)")

// ServerBanner carries non-sensitive public metadata sent during the MRDP v1 key-exchange preamble.
type ServerBanner struct {
	DeviceID  string `json:"device_id"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	ProtoCaps uint32 `json:"proto_caps,omitempty"`
}

// ClientBanner carries viewer preferences and wire capability flags sent after X25519 key agreement.
type ClientBanner struct {
	ClientName  string `json:"client_name"`
	ViewOnly    bool   `json:"view_only"`
	QualityMode string `json:"quality_mode"` // "auto", "lossless", "balanced", "low_bandwidth"
	MaxFPS      int    `json:"max_fps"`
	Resolution  string `json:"resolution,omitempty"`
	ProtoCaps   uint32 `json:"proto_caps,omitempty"`
}

// HandshakeOutcome summarizes negotiated session parameters after mutual E2EE verification.
type HandshakeOutcome struct {
	ServerBanner  ServerBanner
	ClientBanner  ClientBanner
	NegotiatedCap uint32
	AllowInput    bool
	InitPermFlags uint8
	InitWidth     int
	InitHeight    int
	Fingerprint   string // Short SHA-256 E2EE channel binding fingerprint
}

// ServerHandshakePolicy configures rate-limit, single-viewer busy gating, and interactive operator approval callbacks.
type ServerHandshakePolicy struct {
	IsRateLimited func() bool
	RejectBusy    func() bool
	Approve       func(ClientBanner) (approved bool, timedOut bool, forceViewOnly bool, grantedFlags uint8)
}

// EncryptedConn wraps a stream connection (direct TCP/UDP or public-relay spliced tunnel)
// with directional hardware-accelerated `AES-256-GCM` or `ChaCha20-Poly1305` AEAD ciphers,
// adaptive SIMD Zstandard record compression, zero-allocation TX scratch buffers, and strict
// monotonic 64-bit sequence nonces.
type EncryptedConn struct {
	raw         net.Conn
	send        cipher.AEAD
	recv        cipher.AEAD
	cipherName  string
	zstdEnabled bool
	tracer      *ProtoTracer
	writeMu     sync.Mutex
	readMu      sync.Mutex
	sendSeq     uint64
	recvSeq     uint64
	txBuf           []byte
	txZstdBuf       []byte
	rxCipherBuf     []byte
	mediaSend       cipher.AEAD
	mediaRecv       cipher.AEAD
	mediaFrameSeq   atomic.Uint32
	mediaFramesSent atomic.Uint64
	mediaFragsSent  atomic.Uint64
	mediaAuthFail   atomic.Uint64
}

// CipherSuite returns the negotiated AEAD cipher suite name (`"AES-256-GCM"` or `"ChaCha20-Poly1305"`).
func (c *EncryptedConn) CipherSuite() string {
	if c == nil || c.cipherName == "" {
		return "ChaCha20-Poly1305"
	}
	return c.cipherName
}

// CompressionEnabled reports whether adaptive Zstandard record-layer compression (`ProtoCapZstdRecord`) is active.
func (c *EncryptedConn) CompressionEnabled() bool {
	return c != nil && c.zstdEnabled
}

// SetTracer attaches a verbose `ProtoTracer` to emit `debug2:`/`debug3:` AEAD record traces.
func (c *EncryptedConn) SetTracer(tr *ProtoTracer) {
	if c == nil {
		return
	}
	c.tracer = tr
}

// Close closes the underlying transport stream.
func (c *EncryptedConn) Close() error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.Close()
}

// RemoteAddr returns the remote network address of the underlying connection.
func (c *EncryptedConn) RemoteAddr() net.Addr {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.RemoteAddr()
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *EncryptedConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *EncryptedConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.SetWriteDeadline(t)
}

// WriteMessage optionally compresses (`ProtoCapZstdRecord`) and encrypts + authenticates `(msgType, payload)`
// as a single AEAD record using reusable zero-allocation TX buffers.
func (c *EncryptedConn) WriteMessage(msgType uint8, payload []byte) error {
	if (msgType & msgFlagZstdCompressed) != 0 {
		return fmt.Errorf("mydesk: reserved opcode compression flag in msgType 0x%02x", msgType)
	}
	if len(payload) > maxEncryptedPayload {
		return fmt.Errorf("mydesk: payload length %d exceeds limit", len(payload))
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	wireType := msgType
	body := payload
	compressed := false
	if c.zstdEnabled && shouldTryMRDPRecordZstd(msgType, len(payload)) {
		if comp, ok := compressPayloadZstdInto(payload, &c.txZstdBuf); ok {
			body = comp
			wireType |= msgFlagZstdCompressed
			compressed = true
		}
	}

	seq := c.sendSeq
	c.sendSeq++

	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	var hdr [5]byte
	hdr[0] = wireType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(body)))

	cipherLen := len(body) + c.send.Overhead()
	need := 5 + cipherLen
	if cap(c.txBuf) < need {
		c.txBuf = make([]byte, need)
	} else {
		c.txBuf = c.txBuf[:need]
	}
	copy(c.txBuf[0:5], hdr[:])
	c.send.Seal(c.txBuf[5:5], nonce[:], body, hdr[:])

	wireBytes := len(body)
	err := writeFull(c.raw, c.txBuf)
	if cap(c.txBuf) > maxRetainedConnScratchCap {
		c.txBuf = nil
	}
	if err == nil && c.tracer != nil &&
		msgType != MsgFramePatch && msgType != MsgFrameAck && msgType != MsgPointer && msgType != MsgCursorPos {
		lvl := 2
		if msgType == MsgPing || msgType == MsgPong {
			lvl = 3
		}
		c.tracer.Debugf(lvl, "mrdp-aead", "TX %s len=%d wire=%d zstd=%v seq=%d",
			MRDPMsgTypeName(msgType), len(payload), wireBytes, compressed, seq)
	}
	return err
}

// ReadMessage reads, verifies, decrypts, and (when `msgFlagZstdCompressed` is set) decompresses the next AEAD record.
func (c *EncryptedConn) ReadMessage() (uint8, []byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var hdr [5]byte
	if _, err := io.ReadFull(c.raw, hdr[:]); err != nil {
		return 0, nil, err
	}
	wireType := hdr[0]
	isCompressed := (wireType & msgFlagZstdCompressed) != 0
	msgType := wireType &^ msgFlagZstdCompressed

	plainLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	if plainLen < 0 || plainLen > maxEncryptedPayload {
		detail := fmt.Sprintf("mydesk: invalid record length %d (opcode=0x%02x)", plainLen, wireType)
		if c.tracer != nil {
			c.tracer.Debugf(1, "mrdp-aead", "[%s] %s", StatusAEADIntegrity, detail)
		}
		return 0, nil, NewProtocolError(StatusAEADIntegrity, "stream", "", detail, ErrAEADIntegrity)
	}

	cipherNeed := plainLen + c.recv.Overhead()
	if cap(c.rxCipherBuf) < cipherNeed {
		c.rxCipherBuf = make([]byte, cipherNeed)
	} else {
		c.rxCipherBuf = c.rxCipherBuf[:cipherNeed]
	}
	if _, err := io.ReadFull(c.raw, c.rxCipherBuf); err != nil {
		return 0, nil, err
	}

	seq := c.recvSeq
	c.recvSeq++

	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	opened, err := c.recv.Open(c.rxCipherBuf[:0], nonce[:], c.rxCipherBuf, hdr[:])
	if err != nil {
		detail := fmt.Sprintf("mydesk: AEAD authentication failed on %s seq=%d len=%d: %v", MRDPMsgTypeName(msgType), seq, plainLen, err)
		if c.tracer != nil {
			c.tracer.Debugf(1, "mrdp-aead", "[%s] %s", StatusAEADIntegrity, detail)
		}
		return 0, nil, NewProtocolError(StatusAEADIntegrity, "stream", "", detail, ErrAEADIntegrity)
	}

	var plain []byte
	if isCompressed {
		if !c.zstdEnabled {
			detail := fmt.Sprintf("mydesk: unexpected zstd record on %s seq=%d without ProtoCapZstdRecord", MRDPMsgTypeName(msgType), seq)
			if c.tracer != nil {
				c.tracer.Debugf(1, "mrdp-aead", "[%s] %s", StatusAEADIntegrity, detail)
			}
			return 0, nil, NewProtocolError(StatusAEADIntegrity, "stream", "", detail, ErrAEADIntegrity)
		}
		decomp, dErr := decompressPayloadZstd(opened, maxEncryptedPayload)
		if dErr != nil {
			detail := fmt.Sprintf("mydesk: %v (opcode=%s seq=%d)", dErr, MRDPMsgTypeName(msgType), seq)
			if c.tracer != nil {
				c.tracer.Debugf(1, "mrdp-aead", "[%s] %s", StatusAEADIntegrity, detail)
			}
			return 0, nil, NewProtocolError(StatusAEADIntegrity, "stream", "", detail, ErrAEADIntegrity)
		}
		plain = decomp
	} else {
		plain = make([]byte, len(opened))
		copy(plain, opened)
	}
	if cap(c.rxCipherBuf) > maxRetainedConnScratchCap {
		c.rxCipherBuf = nil
	}

	if c.tracer != nil &&
		msgType != MsgFramePatch && msgType != MsgFrameAck && msgType != MsgPointer && msgType != MsgCursorPos {
		lvl := 2
		if msgType == MsgPing || msgType == MsgPong {
			lvl = 3
		}
		c.tracer.Debugf(lvl, "mrdp-aead", "RX %s len=%d wire=%d zstd=%v seq=%d",
			MRDPMsgTypeName(msgType), len(plain), plainLen, isCompressed, seq)
	}
	return msgType, plain, nil
}

func deriveSessionKeys(ecdhSecret, serverSalt, clientSalt []byte, accessPassword string) (authKey, s2cKey, c2sKey []byte, fingerprint string, err error) {
	saltHash := sha256.New()
	saltHash.Write(serverSalt)
	saltHash.Write(clientSalt)
	saltHash.Write([]byte("MRDP-V1-ACCESS:"))
	saltHash.Write([]byte(strings.TrimSpace(accessPassword)))
	combinedSalt := saltHash.Sum(nil)

	kdf := hkdf.New(sha256.New, ecdhSecret, combinedSalt, []byte("myterm-mydesk-e2ee-v1"))
	material := make([]byte, 96+16)
	if _, err := io.ReadFull(kdf, material); err != nil {
		return nil, nil, nil, "", err
	}
	fp := fmt.Sprintf("%02X%02X-%02X%02X-%02X%02X", material[96], material[97], material[98], material[99], material[100], material[101])
	return material[0:32], material[32:64], material[64:96], fp, nil
}

// deriveMediaPlaneKey derives the dedicated 32-byte MRDP v2 media datagram key from HKDF bytes
// [112:144], keeping bytes [0:112] identical to MRDP v1 for backward compatibility.
func deriveMediaPlaneKey(ecdhSecret, serverSalt, clientSalt []byte, accessPassword string) ([]byte, error) {
	saltHash := sha256.New()
	saltHash.Write(serverSalt)
	saltHash.Write(clientSalt)
	saltHash.Write([]byte("MRDP-V1-ACCESS:"))
	saltHash.Write([]byte(strings.TrimSpace(accessPassword)))
	combinedSalt := saltHash.Sum(nil)

	kdf := hkdf.New(sha256.New, ecdhSecret, combinedSalt, []byte("myterm-mydesk-e2ee-v1"))
	material := make([]byte, 112+32)
	if _, err := io.ReadFull(kdf, material); err != nil {
		return nil, err
	}
	return material[112:144], nil
}

func computeAuthMAC(authKey []byte, role string, pubA, pubB, saltA, saltB []byte) []byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte(role))
	mac.Write(pubA)
	mac.Write(pubB)
	mac.Write(saltA)
	mac.Write(saltB)
	return mac.Sum(nil)
}

// PerformServerHandshake runs the Host side of the MRDP v1 X25519 + Mutual HMAC + AEAD handshake.
func PerformServerHandshake(
	conn net.Conn,
	banner ServerBanner,
	accessPassword string,
	hostAllowsInput bool,
	initW, initH int,
) (*EncryptedConn, HandshakeOutcome, error) {
	return PerformServerHandshakeWithGate(conn, banner, accessPassword, hostAllowsInput, initW, initH, nil)
}

// PerformServerHandshakeWithGate verifies E2EE password possession first and then optionally invokes
// `approvalGate` (when local user consent is required) before granting session establishment.
func PerformServerHandshakeWithGate(
	conn net.Conn,
	banner ServerBanner,
	accessPassword string,
	hostAllowsInput bool,
	initW, initH int,
	approvalGate func(ClientBanner) (approved bool, forceViewOnly bool),
) (*EncryptedConn, HandshakeOutcome, error) {
	var initMask uint8
	if hostAllowsInput {
		initMask |= ServerInfoFlagInput
	}
	var policyGate func(ClientBanner) (bool, bool, uint8)
	if approvalGate != nil {
		policyGate = func(cb ClientBanner) (bool, bool, uint8) {
			ok, vo := approvalGate(cb)
			return ok, vo, initMask
		}
	}
	return PerformServerHandshakeWithPolicy(conn, banner, accessPassword, initMask, initW, initH, nil, policyGate)
}

// PerformServerHandshakeWithPolicy runs the Host side of the MRDP v1 mutual handshake with optional
// post-password single-session concurrency gating (`rejectBusyFn`) and interactive capability approval (`policyGate`).
func PerformServerHandshakeWithPolicy(
	conn net.Conn,
	banner ServerBanner,
	accessPassword string,
	defaultPermFlags uint8,
	initW, initH int,
	rejectBusyFn func() bool,
	policyGate func(ClientBanner) (approved bool, forceViewOnly bool, grantedFlags uint8),
) (*EncryptedConn, HandshakeOutcome, error) {
	var pol ServerHandshakePolicy
	pol.RejectBusy = rejectBusyFn
	if policyGate != nil {
		pol.Approve = func(cb ClientBanner) (bool, bool, bool, uint8) {
			ok, vo, gr := policyGate(cb)
			return ok, false, vo, gr
		}
	}
	return PerformServerHandshakeWithPolicyV2(conn, banner, accessPassword, defaultPermFlags, initW, initH, pol)
}

// PerformServerHandshakeWithPolicyV2 executes the MRDP v1 mutual handshake with structured status codes:
//   - `0x02` (`MRDP-429`) when per-IP anti-brute-force rate limiting is active
//   - `0x00` (`MRDP-401`) when access password HMAC verification fails
//   - `0x04` (`MRDP-409`) when single-session exclusive mode rejects concurrent viewers
//   - `0x10` (`MRDP-102`) intermediate pending-approval notification (when client advertises `ProtoCapStatusV2`)
//   - `0x03` (`MRDP-403`) when the host operator clicks Reject
//   - `0x05` (`MRDP-408`) when the 30s approval window expires without operator response
//   - `0x01` (`MRDP-200`) when mutually authenticated and approved
func PerformServerHandshakeWithPolicyV2(
	conn net.Conn,
	banner ServerBanner,
	accessPassword string,
	defaultPermFlags uint8,
	initW, initH int,
	policy ServerHandshakePolicy,
) (*EncryptedConn, HandshakeOutcome, error) {
	if banner.ProtoCaps == ProtoCapsCurrent {
		banner.ProtoCaps = EffectiveServerProtoCaps()
	}
	var out HandshakeOutcome
	out.ServerBanner = banner

	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	// Early per-IP anti-brute-force rate limit gate BEFORE X25519 keygen, ServerBanner disclosure, or 8 KiB ClientBanner allocation!
	if policy.IsRateLimited != nil && policy.IsRateLimited() {
		var dummyHello [6 + 32 + 32 + 2]byte
		copy(dummyHello[0:6], mrdpWireMagic)
		dummyHello[6] = 9 // canonical X25519 basepoint u=9
		if err := writeFull(conn, dummyHello[:]); err != nil {
			return nil, out, ClassifyProtocolError(err, "handshake", "", false)
		}
		var cliHdr [32 + 32 + 32 + 2]byte
		if _, err := io.ReadFull(conn, cliHdr[:]); err == nil {
			cbLen := int(binary.BigEndian.Uint16(cliHdr[96:98]))
			if cbLen > 0 && cbLen <= 8192 {
				_, _ = io.CopyN(io.Discard, conn, int64(cbLen))
			}
		}
		_ = writeFull(conn, []byte{wireStatusRateLimited})
		return nil, out, NewProtocolError(StatusRateLimited, "auth", "", ErrRateLimited.Error(), ErrRateLimited)
	}

	curve := ecdh.X25519()
	srvPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, out, err
	}
	srvPub := srvPriv.PublicKey().Bytes()
	var srvSalt [32]byte
	if _, err := io.ReadFull(rand.Reader, srvSalt[:]); err != nil {
		return nil, out, err
	}
	bannerJSON, _ := json.Marshal(banner)

	// 1. Send ServerHello: Magic(6) + srvPub(32) + srvSalt(32) + bannerLen(2) + bannerJSON
	hello := make([]byte, 6+32+32+2+len(bannerJSON))
	copy(hello[0:6], mrdpWireMagic)
	copy(hello[6:38], srvPub)
	copy(hello[38:70], srvSalt[:])
	binary.BigEndian.PutUint16(hello[70:72], uint16(len(bannerJSON)))
	copy(hello[72:], bannerJSON)
	if err := writeFull(conn, hello); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", "", false)
	}

	// 2. Read ClientAuth: cliPub(32) + cliSalt(32) + cliMAC(32) + bannerLen(2) + cliBanner(ENC1 AEAD or legacy JSON)
	var cliFixed [32 + 32 + 32 + 2]byte
	if _, err := io.ReadFull(conn, cliFixed[:]); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", "", false)
	}
	cliPubBytes := cliFixed[0:32]
	cliSalt := cliFixed[32:64]
	cliMAC := cliFixed[64:96]
	cbLen := int(binary.BigEndian.Uint16(cliFixed[96:98]))
	if cbLen < 0 || cbLen > 8192 {
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", "mydesk: invalid client banner size", nil)
	}
	cbRaw := make([]byte, cbLen)
	if cbLen > 0 {
		if _, err := io.ReadFull(conn, cbRaw); err != nil {
			return nil, out, ClassifyProtocolError(err, "handshake", "", false)
		}
	}

	// Per-IP anti-brute-force rate limit check: respond explicitly with `0x02` (`MRDP-429`) instead of dropping silently!
	if policy.IsRateLimited != nil && policy.IsRateLimited() {
		_ = writeFull(conn, []byte{wireStatusRateLimited})
		return nil, out, NewProtocolError(StatusRateLimited, "auth", "", ErrRateLimited.Error(), ErrRateLimited)
	}

	cliPub, err := curve.NewPublicKey(cliPubBytes)
	if err != nil {
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", fmt.Sprintf("mydesk: invalid client X25519 key: %v", err), err)
	}
	shared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", fmt.Sprintf("mydesk: X25519 ECDH failed: %v", err), err)
	}

	authKey, s2cKey, c2sKey, fp, err := deriveSessionKeys(shared, srvSalt[:], cliSalt, accessPassword)
	if err != nil {
		return nil, out, err
	}
	expectedCliMAC := computeAuthMAC(authKey, "client-auth-v1", srvPub, cliPubBytes, srvSalt[:], cliSalt)
	if !hmac.Equal(cliMAC, expectedCliMAC) {
		_ = writeFull(conn, []byte{wireStatusAuthFailed})
		return nil, out, NewProtocolError(StatusAuthFailed, "auth", "", ErrAuthenticationFailed.Error(), ErrAuthenticationFailed)
	}

	// Decrypt/parse ClientBanner strictly AFTER authenticating cliMAC so unauthenticated network peers
	// never reach JSON unmarshaling or AEAD decryption.
	if cbLen > 0 {
		cbJSON := cbRaw
		if isEncryptedClientBannerWire(cbRaw) {
			plainCB, decErr := openHandshakeClientBanner(authKey, srvSalt[:], cliSalt, cbRaw)
			if decErr != nil {
				return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", "mydesk: encrypted client banner integrity check failed", decErr)
			}
			cbJSON = plainCB
		}
		if jErr := json.Unmarshal(cbJSON, &out.ClientBanner); jErr != nil && isEncryptedClientBannerWire(cbRaw) {
			return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", "mydesk: malformed encrypted client banner JSON", jErr)
		}
	}
	out.NegotiatedCap = banner.ProtoCaps & out.ClientBanner.ProtoCaps

	// Single-session exclusive mode gate (evaluated strictly AFTER password verification so unauthenticated probes learn nothing,
	// and BEFORE queuing interactive approval banners so the local operator is not interrupted during an active session).
	if policy.RejectBusy != nil && policy.RejectBusy() {
		_ = writeFull(conn, []byte{wireStatusHostBusy})
		return nil, out, NewProtocolError(StatusHostBusy, "policy", "", ErrHostBusySingleSession.Error(), ErrHostBusySingleSession)
	}

	out.ClientBanner.ClientName = sysfallback.SanitizePeerDisplayString(out.ClientBanner.ClientName, 64)
	out.ClientBanner.QualityMode = sysfallback.SanitizePeerDisplayString(out.ClientBanner.QualityMode, 32)
	out.ClientBanner.Resolution = sysfallback.SanitizePeerDisplayString(out.ClientBanner.Resolution, 32)

	permFlags := defaultPermFlags
	if policy.Approve != nil {
		_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
		if (out.ClientBanner.ProtoCaps & ProtoCapStatusV2) != 0 {
			_ = writeFull(conn, []byte{wireStatusApprovalPending})
		}
		approved, timedOut, forceViewOnly, granted := policy.Approve(out.ClientBanner)
		if !approved {
			if timedOut {
				stByte := wireStatusApprovalTimeout
				if (out.ClientBanner.ProtoCaps & ProtoCapStatusV2) == 0 {
					stByte = wireStatusRejected
				}
				_ = writeFull(conn, []byte{stByte})
				return nil, out, NewProtocolError(StatusApprovalTimeout, "approval", "", ErrApprovalTimeout.Error(), ErrApprovalTimeout)
			}
			_ = writeFull(conn, []byte{wireStatusRejected})
			return nil, out, NewProtocolError(StatusRejected, "approval", "", ErrConnectionRejected.Error(), ErrConnectionRejected)
		}
		if forceViewOnly {
			out.ClientBanner.ViewOnly = true
		}
		permFlags = granted
	}
	if out.ClientBanner.ViewOnly {
		permFlags = 0
	}

	// 3. Mutual authentication proof back to Client + initial capability bitmask
	out.InitPermFlags = permFlags
	out.AllowInput = (permFlags & ServerInfoFlagInput) != 0
	out.InitWidth = max(1, initW)
	out.InitHeight = max(1, initH)
	out.Fingerprint = fp

	srvMAC := computeAuthMAC(authKey, "server-auth-v1", cliPubBytes, srvPub, cliSalt, srvSalt[:])
	var resp [1 + 32 + 5]byte
	resp[0] = wireStatusOK
	copy(resp[1:33], srvMAC)
	resp[33] = permFlags
	binary.BigEndian.PutUint16(resp[34:36], uint16(min(65535, out.InitWidth)))
	binary.BigEndian.PutUint16(resp[36:38], uint16(min(65535, out.InitHeight)))
	if err := writeFull(conn, resp[:]); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", "", false)
	}

	useAES := (out.NegotiatedCap & ProtoCapAES256GCM) != 0
	sendAEAD, cName, err := newDirectionalAEAD(s2cKey, useAES)
	if err != nil {
		return nil, out, err
	}
	recvAEAD, _, err := newDirectionalAEAD(c2sKey, useAES)
	if err != nil {
		return nil, out, err
	}
	ec := &EncryptedConn{
		raw:         conn,
		send:        sendAEAD,
		recv:        recvAEAD,
		cipherName:  cName,
		zstdEnabled: (out.NegotiatedCap & ProtoCapZstdRecord) != 0,
	}
	if (out.NegotiatedCap & ProtoCapMediaDatagramV2) != 0 {
		if mediaKey, mErr := deriveMediaPlaneKey(shared, srvSalt[:], cliSalt, accessPassword); mErr == nil {
			_ = ec.EnableMediaPlane(mediaKey, useAES)
		}
	}
	return ec, out, nil
}

// PerformClientHandshake runs the Viewer side of the MRDP v1 X25519 + Mutual HMAC + AEAD handshake.
func PerformClientHandshake(
	conn net.Conn,
	cliBanner ClientBanner,
	accessPassword string,
) (*EncryptedConn, HandshakeOutcome, error) {
	return PerformClientHandshakeWithProgress(conn, cliBanner, accessPassword, nil)
}

// PerformClientHandshakeWithProgress runs the Viewer side of the MRDP v1 handshake and notifies `onProgress`
// whenever intermediate wire progress statuses (such as `MRDP-102` pending remote operator approval) arrive.
func PerformClientHandshakeWithProgress(
	conn net.Conn,
	cliBanner ClientBanner,
	accessPassword string,
	onProgress func(code StatusCode, detail string),
) (*EncryptedConn, HandshakeOutcome, error) {
	return PerformClientHandshakeWithTracer(conn, cliBanner, accessPassword, onProgress, TracerFromContext(nil))
}

// PerformClientHandshakeWithTracer executes the Viewer side of the MRDP v1 handshake while emitting
// OpenSSH-style `debug1..3:` protocol diagnostics into `tracer` (when non-nil).
func PerformClientHandshakeWithTracer(
	conn net.Conn,
	cliBanner ClientBanner,
	accessPassword string,
	onProgress func(code StatusCode, detail string),
	tracer *ProtoTracer,
) (*EncryptedConn, HandshakeOutcome, error) {
	if cliBanner.ProtoCaps == ProtoCapsCurrent {
		cliBanner.ProtoCaps = EffectiveClientProtoCaps()
	}
	var out HandshakeOutcome
	out.ClientBanner = cliBanner

	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	peerAddr := ""
	if conn != nil && conn.RemoteAddr() != nil {
		peerAddr = conn.RemoteAddr().String()
	}
	if tracer != nil {
		tracer.Debugf(1, "mrdp", "Waiting for MRDP v1 ServerHello from %s (client_caps=%s, pw=%s)",
			peerAddr, FormatProtoCaps(cliBanner.ProtoCaps), RedactSecretTag(accessPassword))
	}
	// 1. Read 6-byte ServerHello wire magic first so short non-MyDesk banners (SSH 21B, VNC 12B, HTTP) fail immediately with MRDP-426!
	var srvFixed [6 + 32 + 32 + 2]byte
	if _, err := io.ReadFull(conn, srvFixed[0:6]); err != nil {
		cErr := ClassifyProtocolError(err, "handshake", peerAddr, false)
		if tracer != nil {
			tracer.Debugf(1, "mrdp", "Reading ServerHello magic from %s failed: %v", peerAddr, cErr)
		}
		return nil, out, cErr
	}
	if string(srvFixed[0:6]) != mrdpWireMagic {
		detail := describeUnexpectedWireMagic(srvFixed[0:6])
		if tracer != nil {
			tracer.Debugf(1, "mrdp", "[%s] %s (bytes=%s)", StatusProtocolMismatch, detail, HexPrefix(srvFixed[0:6], 6))
		}
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", peerAddr, detail, errors.New(detail))
	}
	if _, err := io.ReadFull(conn, srvFixed[6:]); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", peerAddr, false)
	}
	srvPubBytes := srvFixed[6:38]
	srvSalt := srvFixed[38:70]
	sbLen := int(binary.BigEndian.Uint16(srvFixed[70:72]))
	if sbLen < 0 || sbLen > 8192 {
		detail := "mydesk: invalid server banner size"
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", detail, errors.New(detail))
	}
	if sbLen > 0 {
		sbRaw := make([]byte, sbLen)
		if _, err := io.ReadFull(conn, sbRaw); err != nil {
			return nil, out, ClassifyProtocolError(err, "handshake", "", false)
		}
		_ = json.Unmarshal(sbRaw, &out.ServerBanner)
		out.ServerBanner.Hostname = sysfallback.SanitizePeerDisplayString(out.ServerBanner.Hostname, 64)
		out.ServerBanner.DeviceID = sysfallback.SanitizePeerDisplayString(out.ServerBanner.DeviceID, 32)
		out.ServerBanner.OS = sysfallback.SanitizePeerDisplayString(out.ServerBanner.OS, 24)
		out.ServerBanner.Arch = sysfallback.SanitizePeerDisplayString(out.ServerBanner.Arch, 24)
	}
	out.NegotiatedCap = out.ServerBanner.ProtoCaps & cliBanner.ProtoCaps
	if tracer != nil {
		tracer.Debugf(1, "mrdp", "Received ServerHello from %s: device_id=%q host=%q os=%s/%s server_caps=%s negotiated=%s",
			peerAddr, out.ServerBanner.DeviceID, out.ServerBanner.Hostname, out.ServerBanner.OS, out.ServerBanner.Arch,
			FormatProtoCaps(out.ServerBanner.ProtoCaps), FormatProtoCaps(out.NegotiatedCap))
		tracer.Debugf(2, "mrdp", "Server ephemeral X25519 pub=%s salt=%s", HexPrefix(srvPubBytes, 8), HexPrefix(srvSalt, 8))
	}

	curve := ecdh.X25519()
	srvPub, err := curve.NewPublicKey(srvPubBytes)
	if err != nil {
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", fmt.Sprintf("mydesk: invalid server X25519 key: %v", err), err)
	}
	cliPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, out, err
	}
	cliPub := cliPriv.PublicKey().Bytes()
	var cliSalt [32]byte
	if _, err := io.ReadFull(rand.Reader, cliSalt[:]); err != nil {
		return nil, out, err
	}

	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", fmt.Sprintf("mydesk: X25519 ECDH failed: %v", err), err)
	}
	authKey, s2cKey, c2sKey, fp, err := deriveSessionKeys(shared, srvSalt, cliSalt[:], accessPassword)
	if err != nil {
		return nil, out, err
	}

	// 2. Send ClientAuth (encrypting ClientBanner with AEAD whenever Server advertises ProtoCapEncBanner)
	cliMAC := computeAuthMAC(authKey, "client-auth-v1", srvPubBytes, cliPub, srvSalt, cliSalt[:])
	cbJSON, _ := json.Marshal(cliBanner)
	cbWire := cbJSON
	bannerEncrypted := false
	if (out.NegotiatedCap & ProtoCapEncBanner) != 0 {
		if sealed, sErr := sealHandshakeClientBanner(authKey, srvSalt, cliSalt[:], cbJSON); sErr == nil {
			cbWire = sealed
			bannerEncrypted = true
		}
	}
	msg := make([]byte, 32+32+32+2+len(cbWire))
	copy(msg[0:32], cliPub)
	copy(msg[32:64], cliSalt[:])
	copy(msg[64:96], cliMAC)
	binary.BigEndian.PutUint16(msg[96:98], uint16(len(cbWire)))
	copy(msg[98:], cbWire)
	if tracer != nil {
		tracer.Debugf(2, "mrdp", "Sending ClientAuth (%dB, enc_banner=%v): cli_pub=%s cli_mac=%s quality=%s fps=%d view_only=%v",
			len(msg), bannerEncrypted, HexPrefix(cliPub, 8), HexPrefix(cliMAC, 8), cliBanner.QualityMode, cliBanner.MaxFPS, cliBanner.ViewOnly)
	}
	if err := writeFull(conn, msg); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", peerAddr, false)
	}

	// 3. Read ServerAuth verification (handle optional `0x10` MRDP-102 pending-approval progress heartbeat first)
	_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", peerAddr, false)
	}
	if tracer != nil {
		tracer.Debugf(1, "mrdp", "Received MRDP handshake wire status: %s", MRDPWireStatusName(status[0]))
	}
	if status[0] == wireStatusApprovalPending {
		if onProgress != nil {
			onProgress(StatusApprovalPending, "Password verified; waiting for remote host operator approval (30s window)...")
		}
		_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
		if _, err := io.ReadFull(conn, status[:]); err != nil {
			return nil, out, ClassifyProtocolError(err, "approval", peerAddr, false)
		}
		if tracer != nil {
			tracer.Debugf(1, "mrdp", "Received post-approval wire status: %s", MRDPWireStatusName(status[0]))
		}
	}

	switch status[0] {
	case wireStatusOK:
		// proceed to verify mutual server MAC
	case wireStatusAuthFailed:
		return nil, out, NewProtocolError(StatusAuthFailed, "auth", peerAddr, ErrAuthenticationFailed.Error(), ErrAuthenticationFailed)
	case wireStatusRateLimited:
		return nil, out, NewProtocolError(StatusRateLimited, "auth", peerAddr, ErrRateLimited.Error(), ErrRateLimited)
	case wireStatusRejected:
		return nil, out, NewProtocolError(StatusRejected, "approval", peerAddr, ErrConnectionRejected.Error(), ErrConnectionRejected)
	case wireStatusHostBusy:
		return nil, out, NewProtocolError(StatusHostBusy, "policy", peerAddr, ErrHostBusySingleSession.Error(), ErrHostBusySingleSession)
	case wireStatusApprovalTimeout:
		return nil, out, NewProtocolError(StatusApprovalTimeout, "approval", peerAddr, ErrApprovalTimeout.Error(), ErrApprovalTimeout)
	default:
		detail := fmt.Sprintf("mydesk: unexpected MRDP handshake status byte 0x%02x", status[0])
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", peerAddr, detail, errors.New(detail))
	}

	var srvVerify [32 + 5]byte
	if _, err := io.ReadFull(conn, srvVerify[:]); err != nil {
		return nil, out, ClassifyProtocolError(err, "handshake", "", false)
	}
	expectedSrvMAC := computeAuthMAC(authKey, "server-auth-v1", cliPub, srvPubBytes, cliSalt[:], srvSalt)
	if !hmac.Equal(srvVerify[0:32], expectedSrvMAC) {
		detail := "mydesk: mutual server authentication failed (possible relay MITM)"
		return nil, out, NewProtocolError(StatusProtocolMismatch, "handshake", "", detail, errors.New(detail))
	}

	out.InitPermFlags = srvVerify[32]
	out.AllowInput = (out.InitPermFlags & ServerInfoFlagInput) != 0
	out.InitWidth = int(binary.BigEndian.Uint16(srvVerify[33:35]))
	out.InitHeight = int(binary.BigEndian.Uint16(srvVerify[35:37]))
	out.Fingerprint = fp

	useAES := (out.NegotiatedCap & ProtoCapAES256GCM) != 0
	recvAEAD, cName, err := newDirectionalAEAD(s2cKey, useAES)
	if err != nil {
		return nil, out, err
	}
	sendAEAD, _, err := newDirectionalAEAD(c2sKey, useAES)
	if err != nil {
		return nil, out, err
	}
	zstdOn := (out.NegotiatedCap & ProtoCapZstdRecord) != 0
	if tracer != nil {
		tracer.Debugf(1, "mrdp", "[%s] Mutual E2EE verified: fingerprint=%s cipher=%s zstd=%v perms=0x%02x screen=%dx%d",
			StatusOK, out.Fingerprint, cName, zstdOn, out.InitPermFlags, out.InitWidth, out.InitHeight)
	}
	ec := &EncryptedConn{
		raw:         conn,
		send:        sendAEAD,
		recv:        recvAEAD,
		cipherName:  cName,
		zstdEnabled: zstdOn,
		tracer:      tracer,
	}
	if (out.NegotiatedCap & ProtoCapMediaDatagramV2) != 0 {
		if mediaKey, mErr := deriveMediaPlaneKey(shared, srvSalt, cliSalt[:], accessPassword); mErr == nil {
			_ = ec.EnableMediaPlane(mediaKey, useAES)
		}
	}
	return ec, out, nil
}

func describeUnexpectedWireMagic(prefix []byte) string {
	if desc, ok := DetectForeignWireBanner(prefix, false); ok {
		return "mydesk: unrecognized protocol magic (" + desc + ")"
	}
	p := string(prefix)
	switch {
	case strings.HasPrefix(p, "SSH-"):
		return "mydesk: unrecognized protocol magic (target port is running SSH instead of MyDesk port 21119)"
	case strings.HasPrefix(p, "RFB "):
		return "mydesk: unrecognized protocol magic (target port is running VNC/RFB instead of MyDesk port 21119)"
	case strings.HasPrefix(p, "HTTP"):
		return "mydesk: unrecognized protocol magic (target port is running HTTP instead of MyDesk port 21119)"
	default:
		return fmt.Sprintf("mydesk: unrecognized protocol magic 0x%s (not an MRDP v1 endpoint; verify MyDesk Direct port 21119)", HexPrefix(prefix, 6))
	}
}

// GenerateDeviceID generates a formatted 9-digit device identifier (`XXX-XXX-XXX`).
func GenerateDeviceID() string {
	var digits [9]byte
	for i := range digits {
		minDigit := int64(0)
		span := int64(10)
		if i == 0 {
			minDigit = 1
			span = 9
		}
		n, err := rand.Int(rand.Reader, big.NewInt(span))
		if err != nil {
			digits[i] = byte('1' + (i % 9))
		} else {
			digits[i] = byte('0' + minDigit + n.Int64())
		}
	}
	return fmt.Sprintf("%s-%s-%s", string(digits[0:3]), string(digits[3:6]), string(digits[6:9]))
}

// NormalizeDeviceID canonicalizes a user-entered Device ID by stripping hyphens, underscores, and spaces.
// Any string containing IPv4/DNS dots (`.`), port/IPv6 colons (`:`), URI slashes (`/`), or `@` is rejected (`""`)
// so network addresses (such as `172.20.5.150`) can never be misclassified as a 9-digit Device ID.
func NormalizeDeviceID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || strings.ContainsAny(trimmed, ".:/@[]") {
		return ""
	}
	var sb strings.Builder
	for _, r := range trimmed {
		if r == '-' || r == ' ' || r == '_' {
			continue
		}
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			sb.WriteRune(r)
		} else {
			return ""
		}
	}
	return strings.ToLower(sb.String())
}

// GenerateAccessPassword generates a strong 10-character unambiguous alphanumeric access password.
func GenerateAccessPassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	out := make([]byte, 10)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			out[i] = alphabet[(i*7+3)%len(alphabet)]
		} else {
			out[i] = alphabet[n.Int64()]
		}
	}
	return string(out)
}

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

// authRateLimiter enforces per-IP failed authentication throttling against brute-force attempts.
type authRateLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{failures: make(map[string][]time.Time)}
}

func (rl *authRateLimiter) isBlocked(remoteIP string) bool {
	if rl == nil || remoteIP == "" {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-30 * time.Second)
	rl.mu.Lock()
	defer rl.mu.Unlock()

	prev := rl.failures[remoteIP]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(rl.failures, remoteIP)
		return false
	}
	rl.failures[remoteIP] = kept
	return len(kept) >= 6
}

const (
	maxAuthRateLimitedIPs     = 2048
	maxAuthFailureHistPerIP   = 8
	authRateLimitWindowPeriod = 30 * time.Second
)

func (rl *authRateLimiter) recordFailure(remoteIP string) {
	if rl == nil || remoteIP == "" {
		return
	}
	now := time.Now()
	cutoff := now.Add(-authRateLimitWindowPeriod)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if _, exists := rl.failures[remoteIP]; !exists && len(rl.failures) >= maxAuthRateLimitedIPs {
		var oldestKey string
		var oldestTS time.Time
		for k, hist := range rl.failures {
			kept := hist[:0]
			for _, ts := range hist {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(rl.failures, k)
				continue
			}
			rl.failures[k] = kept
			if oldestKey == "" || kept[0].Before(oldestTS) {
				oldestKey = k
				oldestTS = kept[0]
			}
		}
		if len(rl.failures) >= maxAuthRateLimitedIPs && oldestKey != "" {
			delete(rl.failures, oldestKey)
		}
	}
	hist := rl.failures[remoteIP]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxAuthFailureHistPerIP {
		kept = kept[len(kept)-(maxAuthFailureHistPerIP-1):]
	}
	rl.failures[remoteIP] = append(kept, now)
}

func (rl *authRateLimiter) reset(remoteIP string) {
	if rl == nil || remoteIP == "" {
		return
	}
	rl.mu.Lock()
	delete(rl.failures, remoteIP)
	rl.mu.Unlock()
}
