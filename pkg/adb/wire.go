// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file wire.go
 * @brief Pure-Go Direct ADB 24-byte wire protocol engine (CNXN, AUTH RSA-2048, STLS TLS 1.3
 *        with TOFU SPKI SHA-256 pinning, OPEN, OKAY, WRTE, CLSE) with 1 MiB max payload negotiation,
 *        skip-checksum fast path, TCP_NODELAY + 2 MiB socket buffers, and bounded flow-controlled streams.
 * @ingroup adb
 */
package adb

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ADB 24-byte Wire Protocol command constants (little-endian 4-CC).
const (
	CmdSYNC uint32 = 0x434e5953 // "SYNC"
	CmdCNXN uint32 = 0x4e584e43 // "CNXN"
	CmdAUTH uint32 = 0x48545541 // "AUTH"
	CmdSTLS uint32 = 0x534c5453 // "STLS"
	CmdOPEN uint32 = 0x4e45504f // "OPEN"
	CmdOKAY uint32 = 0x59414b4f // "OKAY"
	CmdCLSE uint32 = 0x45534c43 // "CLSE"
	CmdWRTE uint32 = 0x45545257 // "WRTE"

	ADBVersion        uint32 = 0x01000001 // Protocol version supporting skip-checksum on modern peers
	ADBVersionLegacy  uint32 = 0x01000000
	ADBSTLSVersion    uint32 = 0x01000000
	ADBMaxData        uint32 = 1024 * 1024 // 1 MiB modern AOSP MAX_PAYLOAD
	AuthTypeToken     uint32 = 1
	AuthTypeSignature uint32 = 2
	AuthTypeRSAPubKey uint32 = 3

	// Per-stream receive buffer flow-control watermarks (engages native ADB WRTE/OKAY backpressure).
	maxWireStreamRXBuffer     = 4 * 1024 * 1024
	lowWaterWireStreamRX      = 2 * 1024 * 1024
	hardMaxWireStreamRXBuffer = 16 * 1024 * 1024
)

var (
	stlsPinsMu     sync.Mutex
	stlsPinsLoaded bool
	stlsPins       = make(map[string]string) // normalized deviceAddr -> uppercase SPKI SHA-256 hex
)

func stlsKnownPeersFilePath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "myterm", "adb_stls_known_peers.json")
	}
	return ""
}

func ensureSTLSPinsLoadedLocked() {
	if stlsPinsLoaded {
		return
	}
	stlsPinsLoaded = true
	p := stlsKnownPeersFilePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var disk map[string]string
	if json.Unmarshal(raw, &disk) == nil {
		for k, v := range disk {
			if k != "" && v != "" {
				stlsPins[k] = v
			}
		}
	}
}

func persistSTLSPinsLocked() {
	p := stlsKnownPeersFilePath()
	if p == "" {
		return
	}
	raw, err := json.MarshalIndent(stlsPins, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, raw, 0o600)
}

// ForgetSTLSPin clears a stored TOFU certificate pin for deviceAddr (e.g. after a device factory reset).
func ForgetSTLSPin(deviceAddr string) {
	key := strings.ToLower(strings.TrimSpace(ensureHostPort(deviceAddr, DefaultDevicePort)))
	stlsPinsMu.Lock()
	ensureSTLSPinsLoadedLocked()
	delete(stlsPins, key)
	persistSTLSPinsLocked()
	stlsPinsMu.Unlock()
}

// ResetSTLSPins clears all in-memory STLS TOFU pins (primarily for deterministic testing).
func ResetSTLSPins() {
	stlsPinsMu.Lock()
	stlsPinsLoaded = true
	stlsPins = make(map[string]string)
	stlsPinsMu.Unlock()
}

func verifyOrPinSTLSPeerCert(deviceAddr string, rawCerts [][]byte) error {
	if len(rawCerts) == 0 || len(rawCerts[0]) == 0 {
		return errors.New("adb: STLS peer presented no TLS certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("adb: parse STLS peer certificate: %w", err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	key := strings.ToLower(strings.TrimSpace(ensureHostPort(deviceAddr, DefaultDevicePort)))

	stlsPinsMu.Lock()
	defer stlsPinsMu.Unlock()
	ensureSTLSPinsLoadedLocked()
	if existing, ok := stlsPins[key]; ok && existing != "" {
		if existing != fp {
			return fmt.Errorf("adb: STLS peer certificate SPKI pin mismatch for %s (expected %s, got %s)", deviceAddr, existing[:16], fp[:16])
		}
		return nil
	}
	stlsPins[key] = fp
	persistSTLSPinsLocked()
	return nil
}

// tuneADBSocket disables Nagle's algorithm (eliminating 40ms delayed-ACK stalls on 24-byte
// CmdOKAY and 4-byte SmartSocket control frames) and enlarges kernel TCP buffers for high-FPS streams.
func tuneADBSocket(conn net.Conn) {
	if conn == nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(2 * 1024 * 1024)
		_ = tc.SetWriteBuffer(2 * 1024 * 1024)
		return
	}
	type netConnWrapper interface {
		NetConn() net.Conn
	}
	if w, ok := conn.(netConnWrapper); ok {
		if inner := w.NetConn(); inner != nil && inner != conn {
			tuneADBSocket(inner)
		}
	}
}

// WirePacket represents a single 24-byte header + variable payload ADB transport message.
type WirePacket struct {
	Command uint32
	Arg0    uint32
	Arg1    uint32
	Payload []byte
}

func payloadChecksum(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	return sum
}

func encodeWireHeader(hdr *[24]byte, pkt WirePacket, skipChecksum bool) {
	binary.LittleEndian.PutUint32(hdr[0:4], pkt.Command)
	binary.LittleEndian.PutUint32(hdr[4:8], pkt.Arg0)
	binary.LittleEndian.PutUint32(hdr[8:12], pkt.Arg1)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(pkt.Payload)))
	var csum uint32
	if !skipChecksum && len(pkt.Payload) > 0 {
		csum = payloadChecksum(pkt.Payload)
	}
	binary.LittleEndian.PutUint32(hdr[16:20], csum)
	binary.LittleEndian.PutUint32(hdr[20:24], pkt.Command^0xffffffff)
}

// WriteWirePacket serializes and writes an ADB 24-byte header + payload atomically to w.
func WriteWirePacket(w io.Writer, pkt WirePacket) error {
	var hdr [24]byte
	encodeWireHeader(&hdr, pkt, false)
	if len(pkt.Payload) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	buf := make([]byte, 24+len(pkt.Payload))
	copy(buf[:24], hdr[:])
	copy(buf[24:], pkt.Payload)
	_, err := w.Write(buf)
	return err
}

// ReadWirePacket reads a single 24-byte ADB header and its payload from r.
func ReadWirePacket(r io.Reader) (WirePacket, error) {
	return readWirePacketInto(r, nil)
}

func readWirePacketInto(r io.Reader, scratch *[]byte) (WirePacket, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return WirePacket{}, err
	}
	cmd := binary.LittleEndian.Uint32(hdr[0:4])
	arg0 := binary.LittleEndian.Uint32(hdr[4:8])
	arg1 := binary.LittleEndian.Uint32(hdr[8:12])
	dlen := binary.LittleEndian.Uint32(hdr[12:16])
	magic := binary.LittleEndian.Uint32(hdr[20:24])
	if magic != (cmd ^ 0xffffffff) {
		return WirePacket{}, fmt.Errorf("adb: wire packet magic mismatch (cmd=0x%08x magic=0x%08x)", cmd, magic)
	}
	if dlen > 16*1024*1024 {
		return WirePacket{}, fmt.Errorf("adb: wire packet payload too large (%d bytes)", dlen)
	}
	var payload []byte
	if dlen > 0 {
		if scratch != nil {
			if cap(*scratch) < int(dlen) {
				*scratch = make([]byte, dlen)
			}
			payload = (*scratch)[:dlen]
		} else {
			payload = make([]byte, dlen)
		}
		if _, err := io.ReadFull(r, payload); err != nil {
			return WirePacket{}, err
		}
	}
	return WirePacket{
		Command: cmd,
		Arg0:    arg0,
		Arg1:    arg1,
		Payload: payload,
	}, nil
}

// Identity holds the client RSA-2048 keypair and self-signed TLS certificate for ADB AUTH and STLS.
type Identity struct {
	PrivateKey    *rsa.PrivateKey
	CertTLS       tls.Certificate
	ADBPubLine    []byte // Null-terminated Base64 Android RSAPublicKey struct + " myterm@host\x00"
	SPKISHA256Hex string // Uppercase SHA-256 hex of DER SubjectPublicKeyInfo for Android AdbKey-0 matching
}

var (
	defaultIdentityMu sync.Mutex
	cachedIdentity    *Identity
)

func candidateLocalADBKeyPaths() []string {
	var paths []string
	if vendor := strings.TrimSpace(os.Getenv("ADB_VENDOR_KEYS")); vendor != "" {
		for _, p := range filepath.SplitList(vendor) {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				paths = append(paths, filepath.Join(p, "adbkey"))
			} else {
				paths = append(paths, p)
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".android", "adbkey"))
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		paths = append(paths, filepath.Join(cfgDir, "myterm", "adb_rsa_key.pem"))
	}
	return paths
}

// AllLocalIdentities loads all valid RSA-2048 ADB identities from $ADB_VENDOR_KEYS, ~/.android/adbkey, and myterm config.
func AllLocalIdentities() []*Identity {
	var out []*Identity
	seen := make(map[string]bool)
	for _, p := range candidateLocalADBKeyPaths() {
		if pemBytes, err := os.ReadFile(p); err == nil {
			if id, pErr := IdentityFromPEM(pemBytes); pErr == nil && !seen[id.SPKISHA256Hex] {
				seen[id.SPKISHA256Hex] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func selectClientCertificateHook(primary *Identity) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	candidates := AllLocalIdentities()
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if cri != nil && len(cri.AcceptableCAs) > 0 {
			all := make([]*Identity, 0, 1+len(candidates))
			if primary != nil {
				all = append(all, primary)
			}
			all = append(all, candidates...)
			for _, caRaw := range cri.AcceptableCAs {
				caUpper := strings.ToUpper(string(caRaw))
				for _, cand := range all {
					if cand != nil && cand.SPKISHA256Hex != "" && strings.Contains(caUpper, cand.SPKISHA256Hex) {
						return &cand.CertTLS, nil
					}
				}
			}
		}
		if primary != nil {
			return &primary.CertTLS, nil
		}
		if len(candidates) > 0 {
			return &candidates[0].CertTLS, nil
		}
		return &tls.Certificate{}, nil
	}
}

// DefaultIdentity loads or generates a persistent RSA-2048 ADB keypair prioritizing $ADB_VENDOR_KEYS and ~/.android/adbkey.
func DefaultIdentity() (*Identity, error) {
	defaultIdentityMu.Lock()
	defer defaultIdentityMu.Unlock()
	if cachedIdentity != nil {
		return cachedIdentity, nil
	}

	for _, p := range candidateLocalADBKeyPaths() {
		if pemBytes, rErr := os.ReadFile(p); rErr == nil {
			if id, pErr := IdentityFromPEM(pemBytes); pErr == nil {
				cachedIdentity = id
				return id, nil
			}
		}
	}

	var keyPath string
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		keyPath = filepath.Join(cfgDir, "myterm", "adb_rsa_key.pem")
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	if keyPath != "" {
		_ = os.MkdirAll(filepath.Dir(keyPath), 0o700)
		_ = os.WriteFile(keyPath, pemBytes, 0o600)
	}
	id, err := buildIdentity(priv)
	if err != nil {
		return nil, err
	}
	cachedIdentity = id
	return id, nil
}

// IdentityFromPEM parses a PKCS#1 or PKCS#8 RSA private key PEM into an ADB Identity.
func IdentityFromPEM(pemBytes []byte) (*Identity, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("adb: invalid RSA private key PEM")
	}
	if priv, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return buildIdentity(priv)
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("adb: private key is not RSA")
	}
	return buildIdentity(rsaKey)
}

func buildIdentity(priv *rsa.PrivateKey) (*Identity, error) {
	pubLine, err := encodeAndroidRSAPublicKey(&priv.PublicKey, "myterm@workstation")
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   "myterm-adb",
			Organization: []string{"myterm"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	var spkiHex string
	if spkiDER, sErr := x509.MarshalPKIXPublicKey(&priv.PublicKey); sErr == nil {
		sum := sha256.Sum256(spkiDER)
		spkiHex = strings.ToUpper(hex.EncodeToString(sum[:]))
	}
	return &Identity{
		PrivateKey: priv,
		CertTLS: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		},
		ADBPubLine:    pubLine,
		SPKISHA256Hex: spkiHex,
	}, nil
}

// encodeAndroidRSAPublicKey formats an RSA-2048 public key into Android's 524-byte RSAPublicKey binary struct.
func encodeAndroidRSAPublicKey(pub *rsa.PublicKey, comment string) ([]byte, error) {
	const numWords = 64
	if pub == nil || pub.N == nil || pub.N.BitLen() != 2048 {
		return nil, errors.New("adb: RSA-2048 key required for Android RSAPublicKey format")
	}
	two32 := new(big.Int).Lsh(big.NewInt(1), 32)
	n := new(big.Int).Set(pub.N)

	n0 := new(big.Int).Mod(n, two32)
	inv := new(big.Int).ModInverse(n0, two32)
	if inv == nil {
		return nil, errors.New("adb: RSA modulus not invertible mod 2^32")
	}
	n0inv := new(big.Int).Sub(two32, inv)
	n0inv.Mod(n0inv, two32)

	rr := new(big.Int).Lsh(big.NewInt(1), 4096)
	rr.Mod(rr, n)

	var buf [4 + 4 + numWords*4 + numWords*4 + 4]byte // 524 bytes
	binary.LittleEndian.PutUint32(buf[0:4], numWords)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(n0inv.Uint64()))

	nTmp := new(big.Int).Set(n)
	word := new(big.Int)
	for i := 0; i < numWords; i++ {
		word.Mod(nTmp, two32)
		binary.LittleEndian.PutUint32(buf[8+i*4:12+i*4], uint32(word.Uint64()))
		nTmp.Rsh(nTmp, 32)
	}
	rrTmp := new(big.Int).Set(rr)
	for i := 0; i < numWords; i++ {
		word.Mod(rrTmp, two32)
		off := 8 + numWords*4 + i*4
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(word.Uint64()))
		rrTmp.Rsh(rrTmp, 32)
	}
	binary.LittleEndian.PutUint32(buf[520:524], uint32(pub.E))

	b64 := base64.StdEncoding.EncodeToString(buf[:])
	if comment == "" {
		comment = "myterm@host"
	}
	return append([]byte(b64+" "+comment), 0), nil
}

func (id *Identity) signADBToken(token []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, id.PrivateKey, crypto.SHA1, token)
}

// DirectWireBackend multiplexes concurrent ADB streams directly over a single TCP or TLS 1.3 adbd socket.
type DirectWireBackend struct {
	conn         net.Conn
	writeMu      sync.Mutex
	txScratch    []byte
	skipChecksum atomic.Bool
	maxPayload   uint32
	banner       string
	deviceAddr   string

	nextLocalID atomic.Uint32
	streamsMu   sync.Mutex
	streams     map[uint32]*wireStream
	closed      atomic.Bool
	closeOnce   sync.Once

	fwdMu     sync.Mutex
	listeners map[string]directForwardListener
}

type directForwardListener struct {
	rule ForwardRule
	ln   net.Listener
}

// ConnectDirectWire dials an adbd TCP/TLS port directly, negotiates CNXN / AUTH / STLS, and starts the stream demuxer.
func ConnectDirectWire(ctx context.Context, dial DialFunc, deviceAddr string, forceTLS bool, id *Identity) (*DirectWireBackend, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	if id == nil {
		var err error
		id, err = DefaultIdentity()
		if err != nil {
			return nil, err
		}
	}
	deviceAddr = ensureHostPort(deviceAddr, DefaultDevicePort)
	rawConn, err := dial(ctx, "tcp", deviceAddr)
	if err != nil {
		return nil, err
	}
	tuneADBSocket(rawConn)
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	b := &DirectWireBackend{
		conn:       rawConn,
		txScratch:  make([]byte, 0, 64*1024+24),
		maxPayload: 256 * 1024,
		deviceAddr: deviceAddr,
		streams:    make(map[uint32]*wireStream),
		listeners:  make(map[string]directForwardListener),
	}

	sysIdent := []byte("host::features=shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,fixed_push_symlink_timestamp,abb_exec,remount_shell,track_app,sendrecv_v2,sendrecv_v2_brotli,sendrecv_v2_lz4,sendrecv_v2_zstd,sendrecv_v2_dry_run_send\x00")
	if err := b.sendPacket(WirePacket{
		Command: CmdCNXN,
		Arg0:    ADBVersion,
		Arg1:    ADBMaxData,
		Payload: sysIdent,
	}); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	sentSignature := false
	upgradedTLS := false

	for {
		pkt, rErr := ReadWirePacket(b.conn)
		if rErr != nil {
			_ = b.conn.Close()
			return nil, fmt.Errorf("adb: direct handshake failed with %s: %w", deviceAddr, rErr)
		}
		switch pkt.Command {
		case CmdCNXN:
			if pkt.Arg0 >= ADBVersion {
				b.skipChecksum.Store(true)
			}
			if pkt.Arg1 >= 4096 && pkt.Arg1 <= 4*1024*1024 {
				b.maxPayload = pkt.Arg1
			}
			b.banner = parseCNXNBanner(pkt.Payload, deviceAddr)
			_ = b.conn.SetDeadline(time.Time{})
			go b.readLoop()
			return b, nil

		case CmdSTLS:
			if upgradedTLS {
				_ = b.conn.Close()
				return nil, errors.New("adb: duplicate STLS upgrade requested by peer")
			}
			if err := b.sendPacket(WirePacket{
				Command: CmdSTLS,
				Arg0:    ADBSTLSVersion,
				Arg1:    0,
			}); err != nil {
				_ = b.conn.Close()
				return nil, err
			}
			targetAddr := deviceAddr
			tlsConn := tls.Client(b.conn, &tls.Config{
				GetClientCertificate: selectClientCertificateHook(id),
				InsecureSkipVerify:   true, // Self-signed adbd certificate verified via TOFU SPKI SHA-256 pinning below.
				MinVersion:           tls.VersionTLS12,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					return verifyOrPinSTLSPeerCert(targetAddr, rawCerts)
				},
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = b.conn.Close()
				return nil, fmt.Errorf("adb: STLS TLS handshake failed: %w", err)
			}
			b.conn = tlsConn
			upgradedTLS = true

		case CmdAUTH:
			if pkt.Arg0 != AuthTypeToken {
				_ = b.conn.Close()
				return nil, fmt.Errorf("adb: unexpected AUTH subtype %d", pkt.Arg0)
			}
			if !sentSignature {
				sig, sErr := id.signADBToken(pkt.Payload)
				if sErr != nil {
					_ = b.conn.Close()
					return nil, sErr
				}
				sentSignature = true
				if err := b.sendPacket(WirePacket{
					Command: CmdAUTH,
					Arg0:    AuthTypeSignature,
					Arg1:    0,
					Payload: sig,
				}); err != nil {
					_ = b.conn.Close()
					return nil, err
				}
			} else {
				_ = b.conn.SetDeadline(time.Now().Add(45 * time.Second))
				if err := b.sendPacket(WirePacket{
					Command: CmdAUTH,
					Arg0:    AuthTypeRSAPubKey,
					Arg1:    0,
					Payload: id.ADBPubLine,
				}); err != nil {
					_ = b.conn.Close()
					return nil, err
				}
			}

		default:
			if forceTLS && !upgradedTLS {
				_ = b.conn.Close()
				return nil, fmt.Errorf("adb: expected STLS or CNXN during TLS connection, got 0x%08x", pkt.Command)
			}
		}
	}
}

func parseCNXNBanner(payload []byte, fallback string) string {
	s := string(bytes.TrimRight(payload, "\x00"))
	props := s
	if idx := strings.Index(s, "::"); idx >= 0 {
		props = s[idx+2:]
	}
	for _, part := range strings.Split(props, ";") {
		if strings.HasPrefix(part, "ro.product.model=") {
			if m := strings.TrimSpace(strings.TrimPrefix(part, "ro.product.model=")); m != "" {
				return m
			}
		}
	}
	if idx := strings.Index(s, "::"); idx > 0 {
		return s[:idx] + " (" + fallback + ")"
	}
	return fallback
}

func (b *DirectWireBackend) ResolvedSerial() string { return b.deviceAddr }
func (b *DirectWireBackend) Banner() string         { return b.banner }

func (b *DirectWireBackend) sendPacket(pkt WirePacket) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if b.closed.Load() && pkt.Command != CmdCLSE {
		return io.ErrClosedPipe
	}
	skipCS := b.skipChecksum.Load() && pkt.Command != CmdCNXN && pkt.Command != CmdAUTH && pkt.Command != CmdSTLS
	var hdr [24]byte
	encodeWireHeader(&hdr, pkt, skipCS)
	if len(pkt.Payload) == 0 {
		_, err := b.conn.Write(hdr[:])
		return err
	}
	need := 24 + len(pkt.Payload)
	if cap(b.txScratch) < need {
		b.txScratch = make([]byte, need)
	}
	buf := b.txScratch[:need]
	copy(buf[:24], hdr[:])
	copy(buf[24:], pkt.Payload)
	_, err := b.conn.Write(buf)
	return err
}

func (b *DirectWireBackend) Close() error {
	var err error
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		b.fwdMu.Lock()
		for k, fl := range b.listeners {
			_ = fl.ln.Close()
			delete(b.listeners, k)
		}
		b.fwdMu.Unlock()

		b.streamsMu.Lock()
		for id, st := range b.streams {
			st.markRemoteClosed()
			delete(b.streams, id)
		}
		b.streamsMu.Unlock()
		err = b.conn.Close()
	})
	return err
}

func (b *DirectWireBackend) readLoop() {
	defer func() { _ = b.Close() }()
	br := bufio.NewReaderSize(b.conn, 256*1024)
	rxScratch := make([]byte, 0, 256*1024)

	for {
		pkt, err := readWirePacketInto(br, &rxScratch)
		if err != nil {
			return
		}
		switch pkt.Command {
		case CmdOKAY:
			localID := pkt.Arg1
			remoteID := pkt.Arg0
			b.streamsMu.Lock()
			st := b.streams[localID]
			b.streamsMu.Unlock()
			if st != nil {
				st.onRemoteOkay(remoteID)
			}

		case CmdWRTE:
			localID := pkt.Arg1
			remoteID := pkt.Arg0
			b.streamsMu.Lock()
			st := b.streams[localID]
			b.streamsMu.Unlock()
			if st != nil {
				ackNow, overflow := st.enqueueRXWithFlowControl(pkt.Payload, remoteID)
				if overflow {
					b.streamsMu.Lock()
					delete(b.streams, localID)
					b.streamsMu.Unlock()
					st.markRemoteClosed()
					_ = b.sendPacket(WirePacket{
						Command: CmdCLSE,
						Arg0:    localID,
						Arg1:    remoteID,
					})
				} else if ackNow {
					_ = b.sendPacket(WirePacket{
						Command: CmdOKAY,
						Arg0:    localID,
						Arg1:    remoteID,
					})
				}
			} else {
				_ = b.sendPacket(WirePacket{
					Command: CmdCLSE,
					Arg0:    localID,
					Arg1:    remoteID,
				})
			}

		case CmdCLSE:
			localID := pkt.Arg1
			b.streamsMu.Lock()
			st := b.streams[localID]
			if st != nil {
				delete(b.streams, localID)
			}
			b.streamsMu.Unlock()
			if st != nil {
				st.markRemoteClosed()
			}
		}
	}
}

// OpenService opens a new multiplexed ADB channel (OPEN -> OKAY) on the direct wire connection.
func (b *DirectWireBackend) OpenService(ctx context.Context, service string) (io.ReadWriteCloser, error) {
	if b.closed.Load() {
		return nil, io.ErrClosedPipe
	}
	localID := b.nextLocalID.Add(1)
	if localID == 0 {
		localID = b.nextLocalID.Add(1)
	}
	st := newWireStream(b, localID)
	b.streamsMu.Lock()
	b.streams[localID] = st
	b.streamsMu.Unlock()

	openPayload := append([]byte(service), 0)
	if err := b.sendPacket(WirePacket{
		Command: CmdOPEN,
		Arg0:    localID,
		Arg1:    0,
		Payload: openPayload,
	}); err != nil {
		b.streamsMu.Lock()
		delete(b.streams, localID)
		b.streamsMu.Unlock()
		return nil, err
	}

	if err := st.waitOpen(ctx); err != nil {
		b.streamsMu.Lock()
		delete(b.streams, localID)
		b.streamsMu.Unlock()
		return nil, fmt.Errorf("adb: open service %q failed: %w", service, err)
	}
	return st, nil
}

// ListForwards returns active host->device TCP forward listeners managed by this DirectWireBackend.
func (b *DirectWireBackend) ListForwards() []ForwardRule {
	b.fwdMu.Lock()
	defer b.fwdMu.Unlock()
	out := make([]ForwardRule, 0, len(b.listeners))
	for _, fl := range b.listeners {
		out = append(out, fl.rule)
	}
	return out
}

// AddForward binds a local TCP listener on the workstation and forwards accepted sockets to remoteSpec on the device.
func (b *DirectWireBackend) AddForward(localSpec, remoteSpec string) (string, error) {
	localSpec = strings.TrimSpace(localSpec)
	remoteSpec = strings.TrimSpace(remoteSpec)
	if !strings.HasPrefix(localSpec, "tcp:") {
		return "", errors.New("adb: direct-wire host forward requires local spec 'tcp:<port>'")
	}
	portPart := strings.TrimPrefix(localSpec, "tcp:")
	ln, err := net.Listen("tcp", "127.0.0.1:"+portPart)
	if err != nil {
		return "", err
	}
	_, actualPort, _ := net.SplitHostPort(ln.Addr().String())
	canonLocal := "tcp:" + actualPort

	b.fwdMu.Lock()
	if old, exists := b.listeners[canonLocal]; exists {
		_ = old.ln.Close()
	}
	rule := ForwardRule{
		Serial:    b.deviceAddr,
		Local:     canonLocal,
		Remote:    remoteSpec,
		Direction: "forward",
	}
	b.listeners[canonLocal] = directForwardListener{rule: rule, ln: ln}
	b.fwdMu.Unlock()

	go func() {
		for {
			cli, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			tuneADBSocket(cli)
			go func(c net.Conn) {
				defer c.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				devStream, oErr := b.OpenService(ctx, remoteSpec)
				cancel()
				if oErr != nil {
					return
				}
				defer devStream.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(devStream, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, devStream); done <- struct{}{} }()
				<-done
			}(cli)
		}
	}()
	return canonLocal, nil
}

// RemoveForward closes a local TCP port forward listener managed by this DirectWireBackend.
func (b *DirectWireBackend) RemoveForward(localSpec string) error {
	b.fwdMu.Lock()
	defer b.fwdMu.Unlock()
	fl, ok := b.listeners[strings.TrimSpace(localSpec)]
	if !ok {
		return fmt.Errorf("adb: forward rule %q not found", localSpec)
	}
	delete(b.listeners, strings.TrimSpace(localSpec))
	return fl.ln.Close()
}

type wireStream struct {
	parent   *DirectWireBackend
	localID  uint32
	remoteID atomic.Uint32

	openOnce sync.Once
	openCh   chan struct{}
	ackCh    chan struct{}

	rxMu             sync.Mutex
	rxCond           *sync.Cond
	rxBuf            bytes.Buffer
	deferredAck      bool
	deferredRemoteID uint32
	closed           bool
	localCls         sync.Once
}

func newWireStream(parent *DirectWireBackend, localID uint32) *wireStream {
	st := &wireStream{
		parent:  parent,
		localID: localID,
		openCh:  make(chan struct{}),
		ackCh:   make(chan struct{}, 1),
	}
	st.rxCond = sync.NewCond(&st.rxMu)
	return st
}

func (s *wireStream) onRemoteOkay(remoteID uint32) {
	if remoteID != 0 {
		s.remoteID.Store(remoteID)
	}
	s.openOnce.Do(func() {
		close(s.openCh)
	})
	select {
	case s.ackCh <- struct{}{}:
	default:
	}
}

func (s *wireStream) waitOpen(ctx context.Context) error {
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-s.openCh:
		if s.remoteID.Load() == 0 {
			return errors.New("stream rejected by remote device")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("timed out waiting for stream OKAY")
	}
}

func (s *wireStream) enqueueRXWithFlowControl(data []byte, remoteID uint32) (ackNow bool, overflow bool) {
	if len(data) == 0 {
		return true, false
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.closed {
		return false, false
	}
	if s.rxBuf.Len()+len(data) > hardMaxWireStreamRXBuffer {
		return false, true
	}
	_, _ = s.rxBuf.Write(data)
	s.rxCond.Broadcast()
	if s.rxBuf.Len() > maxWireStreamRXBuffer {
		s.deferredAck = true
		if remoteID != 0 {
			s.deferredRemoteID = remoteID
		} else {
			s.deferredRemoteID = s.remoteID.Load()
		}
		return false, false
	}
	return true, false
}

// BufferedRXLen reports the current unread byte count buffered inside the wireStream (for backpressure testing).
func (s *wireStream) BufferedRXLen() int {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	return s.rxBuf.Len()
}

func (s *wireStream) markRemoteClosed() {
	s.openOnce.Do(func() {
		close(s.openCh)
	})
	s.rxMu.Lock()
	s.closed = true
	s.deferredAck = false
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
	select {
	case s.ackCh <- struct{}{}:
	default:
	}
}

func (s *wireStream) Read(p []byte) (int, error) {
	s.rxMu.Lock()
	for s.rxBuf.Len() == 0 && !s.closed {
		s.rxCond.Wait()
	}
	if s.rxBuf.Len() == 0 {
		s.rxMu.Unlock()
		return 0, io.EOF
	}
	n, err := s.rxBuf.Read(p)
	if s.rxBuf.Len() == 0 {
		if s.rxBuf.Cap() > 1024*1024 {
			// Release transient >1 MiB burst capacity back to the Go heap immediately.
			s.rxBuf = bytes.Buffer{}
		} else {
			s.rxBuf.Reset()
		}
	}
	sendDeferred := false
	var ackRID uint32
	if s.deferredAck && !s.closed && s.rxBuf.Len() <= lowWaterWireStreamRX {
		s.deferredAck = false
		ackRID = s.deferredRemoteID
		if ackRID == 0 {
			ackRID = s.remoteID.Load()
		}
		sendDeferred = ackRID != 0
	}
	s.rxMu.Unlock()

	if sendDeferred {
		_ = s.parent.sendPacket(WirePacket{
			Command: CmdOKAY,
			Arg0:    s.localID,
			Arg1:    ackRID,
		})
	}
	return n, err
}

func (s *wireStream) Write(p []byte) (int, error) {
	total := 0
	maxChunk := int(s.parent.maxPayload)
	if maxChunk <= 0 {
		maxChunk = 32 * 1024
	}
	for len(p) > 0 {
		s.rxMu.Lock()
		isClosed := s.closed
		s.rxMu.Unlock()
		if isClosed {
			return total, io.ErrClosedPipe
		}
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		select {
		case <-s.ackCh:
		default:
		}
		rid := s.remoteID.Load()
		if err := s.parent.sendPacket(WirePacket{
			Command: CmdWRTE,
			Arg0:    s.localID,
			Arg1:    rid,
			Payload: chunk,
		}); err != nil {
			return total, err
		}
		select {
		case <-s.ackCh:
		case <-time.After(15 * time.Second):
			return total, errors.New("adb: timed out waiting for WRTE flow-control OKAY")
		}
		s.rxMu.Lock()
		closedAfter := s.closed && s.rxBuf.Len() == 0
		s.rxMu.Unlock()
		if closedAfter && s.parent.closed.Load() {
			return total, io.ErrClosedPipe
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *wireStream) Close() error {
	s.localCls.Do(func() {
		rid := s.remoteID.Load()
		s.parent.streamsMu.Lock()
		delete(s.parent.streams, s.localID)
		s.parent.streamsMu.Unlock()
		if rid != 0 {
			_ = s.parent.sendPacket(WirePacket{
				Command: CmdCLSE,
				Arg0:    s.localID,
				Arg1:    rid,
			})
		}
		s.markRemoteClosed()
	})
	return nil
}
