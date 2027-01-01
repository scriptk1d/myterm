// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file wireless_tls.go
 * @brief Pure-Go Android 11+ Wireless Debugging mDNS discovery (_adb-tls-connect._tcp,
 *        _adb-tls-pairing._tcp) and RFC 9382 NIST P-256 TLS 1.3 SPAKE2+ / Smart-Socket pairing handshake.
 * @ingroup adb
 */
package adb

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

// MDNSServiceType identifies whether a discovered wireless endpoint is ready to connect or awaiting pairing.
type MDNSServiceType string

const (
	MDNSConnectService MDNSServiceType = "_adb-tls-connect._tcp.local."
	MDNSPairingService MDNSServiceType = "_adb-tls-pairing._tcp.local."
)

// WirelessEndpoint describes an Android Wireless Debugging service discovered over LAN mDNS or QR pairing.
type WirelessEndpoint struct {
	InstanceName string
	ServiceType  MDNSServiceType
	Host         string
	IP           string
	Port         int
}

func (e WirelessEndpoint) Addr() string {
	ip := e.IP
	if ip == "" {
		ip = e.Host
	}
	return net.JoinHostPort(ip, strconv.Itoa(e.Port))
}

// GenerateQRPairingPayload formats the standard Android Wireless Debugging Wi-Fi QR code text
// ("WIFI:T:ADB;S:<serviceName>;P:<password>;;") and returns (serviceName, password, qrText).
func GenerateQRPairingPayload() (serviceName, password, qrPayload string) {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	serviceName = fmt.Sprintf("myterm-%02x%02x%02x", rnd[0], rnd[1], rnd[2])
	codeNum := (int(rnd[3])<<16 | int(rnd[4])<<8 | int(rnd[5])) % 900000
	password = fmt.Sprintf("%06d", 100000+codeNum)
	qrPayload = fmt.Sprintf("WIFI:T:ADB;S:%s;P:%s;;", serviceName, password)
	return serviceName, password, qrPayload
}

// PairWirelessDevice pairs with an Android 11+ Wireless Debugging pairing port (host:pairPort)
// using a 6-digit pairing code (or QR password). It first attempts direct pure-Go TLS 1.3
// SPAKE2+ pairing so zero external adb daemon is required, and falls back to the local/tunneled
// :5037 daemon host:pair command if available.
func PairWirelessDevice(ctx context.Context, dial DialFunc, serverAddr, pairAddr, pairingCode string, id *Identity) (string, error) {
	pairAddr = strings.TrimSpace(pairAddr)
	pairingCode = strings.TrimSpace(pairingCode)
	if pairAddr == "" {
		return "", errors.New("adb: wireless pairing address (IP:Port) is required")
	}
	if pairingCode == "" {
		return "", errors.New("adb: wireless pairing code is required")
	}
	if _, _, err := net.SplitHostPort(pairAddr); err != nil {
		return "", errors.New("adb: wireless pairing address must include port (e.g. 192.168.1.50:37123)")
	}
	if dial == nil {
		dial = defaultDialFunc
	}
	if id == nil {
		var err error
		id, err = DefaultIdentity()
		if err != nil {
			return "", err
		}
	}

	// 1. Try pure-Go direct TLS 1.3 SPAKE2+ pairing first (works with zero external adb installation).
	guid, directErr := pairWirelessDirectTLS(ctx, dial, pairAddr, pairingCode, id)
	if directErr == nil {
		if guid != "" {
			return "Paired directly with " + guid + " (" + pairAddr + ")", nil
		}
		return "Paired directly with " + pairAddr, nil
	}

	// 2. Fallback to ADB daemon (:5037) host:pair if a local/remote daemon is running.
	if serverAddr == "" {
		serverAddr = DefaultDaemonAddr
	}
	if msg, daemonErr := DaemonPairWireless(ctx, dial, serverAddr, pairAddr, pairingCode); daemonErr == nil {
		return msg, nil
	}
	return "", directErr
}

// Pairing protocol wire constants (Android Wireless Debugging PairingAuth / PairingConnectionCtx).
const (
	pairingPacketVersion uint8 = 1
	pairingTypeSPAKE2Msg uint8 = 0
	pairingTypePeerInfo  uint8 = 1
	adbPeerInfoTypeRSA   uint8 = 0
	adbPeerInfoTypeGUID  uint8 = 0
	adbPeerInfoSize      int   = 8192
	tlsExporterLabel           = "adb-label\x00"
)

// Pure-Go NIST P-256 SPAKE2 deterministic M and N generator points (RFC 9382 Section 4 Table 1 / BoringSSL):
//   M compressed = 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f
//   N compressed = 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49
var (
	spake2Mx, _ = new(big.Int).SetString("886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f", 16)
	spake2My, _ = new(big.Int).SetString("5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20", 16)
	spake2Nx, _ = new(big.Int).SetString("d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49", 16)
	spake2Ny, _ = new(big.Int).SetString("07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7", 16)
)

func requireSPAKE2CurvePoint(curve elliptic.Curve, x, y *big.Int, label string) (*big.Int, *big.Int, error) {
	if x == nil || y == nil || !curve.IsOnCurve(x, y) {
		return nil, nil, fmt.Errorf("adb: invalid RFC 9382 SPAKE2 generator point %s", label)
	}
	return x, y, nil
}

func pairWirelessDirectTLS(ctx context.Context, dial DialFunc, pairAddr, pairingCode string, id *Identity) (string, error) {
	rawConn, err := dial(ctx, "tcp", pairAddr)
	if err != nil {
		return "", fmt.Errorf("adb: dial pairing endpoint %s: %w", pairAddr, err)
	}
	defer rawConn.Close()
	if dl, ok := ctx.Deadline(); !ok {
		_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	} else {
		_ = rawConn.SetDeadline(dl)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		GetClientCertificate: selectClientCertificateHook(id),
		InsecureSkipVerify:   true,
		MinVersion:           tls.VersionTLS13,
		MaxVersion:           tls.VersionTLS13,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("adb: wireless pairing TLS 1.3 handshake failed: %w", err)
	}

	// Derive TLS 1.3 Keying Material Exporter mixed with pairing code as required by adbd PairingConnectionCtx.
	cs := tlsConn.ConnectionState()
	exported, expErr := (&cs).ExportKeyingMaterial(tlsExporterLabel, nil, 64)
	pwBytes := []byte(pairingCode)
	if expErr == nil && len(exported) > 0 {
		pwBytes = append(append([]byte{}, pwBytes...), exported...)
	}

	curve := elliptic.P256()
	mx, my, err := requireSPAKE2CurvePoint(curve, spake2Mx, spake2My, "M")
	if err != nil {
		return "", err
	}
	nx, ny, err := requireSPAKE2CurvePoint(curve, spake2Nx, spake2Ny, "N")
	if err != nil {
		return "", err
	}

	params := curve.Params()
	pwHash := sha256.Sum256(pwBytes)
	wScalar := new(big.Int).SetBytes(pwHash[:])
	wScalar.Mod(wScalar, params.N)
	if wScalar.Sign() == 0 {
		wScalar.SetInt64(1)
	}

	// Client ephemeral scalar x in [1, N-1]
	var xBuf [32]byte
	_, _ = rand.Read(xBuf[:])
	xScalar := new(big.Int).SetBytes(xBuf[:])
	xScalar.Mod(xScalar, params.N)
	if xScalar.Sign() == 0 {
		xScalar.SetInt64(1)
	}

	// X = x*G + w*M
	xGx, xGy := curve.ScalarBaseMult(xScalar.Bytes())
	wMx, wMy := curve.ScalarMult(mx, my, wScalar.Bytes())
	pubXx, pubXy := curve.Add(xGx, xGy, wMx, wMy)
	clientMsg := elliptic.Marshal(curve, pubXx, pubXy)

	if err := writePairingPacket(tlsConn, pairingTypeSPAKE2Msg, clientMsg); err != nil {
		return "", err
	}
	pktType, serverMsg, err := readPairingPacket(tlsConn)
	if err != nil {
		return "", fmt.Errorf("adb: wireless pairing rejected or closed: %w", err)
	}
	if pktType != pairingTypeSPAKE2Msg {
		return "", fmt.Errorf("adb: expected SPAKE2 message from pairing server, got type %d", pktType)
	}

	pubYx, pubYy := elliptic.Unmarshal(curve, serverMsg)
	if pubYx == nil || !curve.IsOnCurve(pubYx, pubYy) {
		return "", errors.New("adb: invalid SPAKE2 curve point from pairing endpoint")
	}

	// Shared point K = x * (Y - w*N)
	wNx, wNy := curve.ScalarMult(nx, ny, wScalar.Bytes())
	negWNy := new(big.Int).Sub(params.P, wNy)
	negWNy.Mod(negWNy, params.P)
	diffX, diffY := curve.Add(pubYx, pubYy, wNx, negWNy)
	kx, ky := curve.ScalarMult(diffX, diffY, xScalar.Bytes())
	sharedSecret := elliptic.Marshal(curve, kx, ky)

	// Derive symmetric AES-128-GCM key via HKDF-SHA256 transcript over (clientMsg || serverMsg || sharedSecret || pwHash).
	aesKey := derivePairingAESKey(clientMsg, serverMsg, sharedSecret, pwHash[:])
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// Construct 8192-byte PeerInfo struct carrying our ADB RSA-2048 public key.
	var peerPlain [adbPeerInfoSize]byte
	peerPlain[0] = adbPeerInfoTypeRSA
	copy(peerPlain[1:], id.ADBPubLine)

	var txNonce [12]byte // Sequence 0
	cipherPeer := aead.Seal(nil, txNonce[:], peerPlain[:], nil)
	if err := writePairingPacket(tlsConn, pairingTypePeerInfo, cipherPeer); err != nil {
		return "", err
	}

	respType, respCipher, err := readPairingPacket(tlsConn)
	if err != nil {
		return "", fmt.Errorf("adb: pairing code mismatch or peer rejected key: %w", err)
	}
	if respType != pairingTypePeerInfo {
		return "", fmt.Errorf("adb: unexpected pairing response packet type %d", respType)
	}
	var rxNonce [12]byte // Sequence 0 from server
	respPlain, err := aead.Open(nil, rxNonce[:], respCipher, nil)
	if err != nil {
		return "", errors.New("adb: invalid 6-digit wireless pairing code")
	}
	guid := ""
	if len(respPlain) > 1 {
		rawGUID := respPlain[1:]
		if idx := bytes.IndexByte(rawGUID, 0); idx >= 0 {
			rawGUID = rawGUID[:idx]
		}
		guid = strings.TrimSpace(string(rawGUID))
	}
	return guid, nil
}

func derivePairingAESKey(clientMsg, serverMsg, sharedSecret, pwHash []byte) []byte {
	// HKDF-Extract & Expand (RFC 5869) using HMAC-SHA256 -> 16-byte AES-128-GCM key.
	salt := make([]byte, 32)
	ext := hmac.New(sha256.New, salt)
	ext.Write(clientMsg)
	ext.Write(serverMsg)
	ext.Write(sharedSecret)
	ext.Write(pwHash)
	prk := ext.Sum(nil)

	exp := hmac.New(sha256.New, prk)
	exp.Write([]byte("adb pairing_auth aes-128-gcm key"))
	exp.Write([]byte{0x01})
	okm := exp.Sum(nil)
	return okm[:16]
}

func writePairingPacket(w io.Writer, pktType uint8, payload []byte) error {
	var hdr [6]byte
	hdr[0] = pairingPacketVersion
	hdr[1] = pktType
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readPairingPacket(r io.Reader) (uint8, []byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != pairingPacketVersion {
		return 0, nil, fmt.Errorf("adb: unsupported pairing packet version %d", hdr[0])
	}
	plen := binary.BigEndian.Uint32(hdr[2:6])
	if plen > 256*1024 {
		return 0, nil, fmt.Errorf("adb: pairing payload too large (%d bytes)", plen)
	}
	buf := make([]byte, plen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return hdr[1], buf, nil
}

// DiscoverWirelessEndpoints broadcasts an mDNS PTR query on 224.0.0.251:5353 for Android 11+
// Wireless Debugging connect and pairing services (_adb-tls-connect._tcp.local. and _adb-tls-pairing._tcp.local.).
// Pure-Go implementation with zero CGO dependencies.
func DiscoverWirelessEndpoints(ctx context.Context, waitDur time.Duration) ([]WirelessEndpoint, error) {
	if waitDur <= 0 {
		waitDur = 900 * time.Millisecond
	}
	mcastAddr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	query := buildMDNSPTRQuery([]string{
		"_adb-tls-connect._tcp.local",
		"_adb-tls-pairing._tcp.local",
	})
	_, _ = conn.WriteToUDP(query, mcastAddr)

	deadline := time.Now().Add(waitDur)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)

	seen := make(map[string]WirelessEndpoint)
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			break
		}
		n, src, rErr := conn.ReadFromUDP(buf)
		if rErr != nil {
			break
		}
		for _, ep := range parseMDNSResponse(buf[:n], src.IP.String()) {
			key := string(ep.ServiceType) + "|" + ep.Addr()
			seen[key] = ep
		}
	}

	out := make([]WirelessEndpoint, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	return out, nil
}

func buildMDNSPTRQuery(names []string) []byte {
	var b bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(names)))
	b.Write(hdr[:])
	for _, name := range names {
		for _, lbl := range strings.Split(strings.Trim(name, "."), ".") {
			b.WriteByte(byte(len(lbl)))
			b.WriteString(lbl)
		}
		b.WriteByte(0)
		var qtail [4]byte
		binary.BigEndian.PutUint16(qtail[0:2], 12) // QTYPE = PTR (12)
		binary.BigEndian.PutUint16(qtail[2:4], 1)  // QCLASS = IN (1)
		b.Write(qtail[:])
	}
	return b.Bytes()
}

func parseMDNSResponse(pkt []byte, fallbackIP string) []WirelessEndpoint {
	if len(pkt) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return nil
		}
		off = next + 4
	}

	hostIPs := make(map[string]string)
	type srvRec struct {
		instance string
		svcType  MDNSServiceType
		target   string
		port     int
	}
	var srvs []srvRec

	totalRR := an + ns + ar
	for i := 0; i < totalRR; i++ {
		name, next, ok := readDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(pkt) {
			break
		}
		switch rtype {
		case 1: // A record
			if rdlen == 4 {
				ip := net.IP(pkt[rdataOff : rdataOff+4]).String()
				hostIPs[strings.ToLower(name)] = ip
			}
		case 33: // SRV record
			if rdlen > 6 {
				port := int(binary.BigEndian.Uint16(pkt[rdataOff+4 : rdataOff+6]))
				target, _, tok := readDNSName(pkt, rdataOff+6)
				if tok && port > 0 {
					lower := strings.ToLower(name)
					var st MDNSServiceType
					if strings.Contains(lower, "_adb-tls-connect._tcp") {
						st = MDNSConnectService
					} else if strings.Contains(lower, "_adb-tls-pairing._tcp") {
						st = MDNSPairingService
					}
					if st != "" {
						inst := name
						if idx := strings.Index(lower, "._adb-tls-"); idx > 0 {
							inst = name[:idx]
						}
						srvs = append(srvs, srvRec{
							instance: inst,
							svcType:  st,
							target:   target,
							port:     port,
						})
					}
				}
			}
		}
		off = rdataOff + rdlen
	}

	out := make([]WirelessEndpoint, 0, len(srvs))
	for _, s := range srvs {
		ip := hostIPs[strings.ToLower(s.target)]
		if ip == "" {
			ip = fallbackIP
		}
		out = append(out, WirelessEndpoint{
			InstanceName: s.instance,
			ServiceType:  s.svcType,
			Host:         s.target,
			IP:           ip,
			Port:         s.port,
		})
	}
	return out
}

func readDNSName(pkt []byte, start int) (string, int, bool) {
	var labels []string
	cur := start
	jumped := false
	nextAfter := start
	for hops := 0; hops < 32; hops++ {
		if cur >= len(pkt) {
			return "", 0, false
		}
		b := pkt[cur]
		if b == 0 {
			if !jumped {
				nextAfter = cur + 1
			}
			return strings.Join(labels, "."), nextAfter, true
		}
		if b&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if !jumped {
				nextAfter = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		l := int(b)
		if cur+1+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[cur+1:cur+1+l]))
		cur += 1 + l
		if !jumped {
			nextAfter = cur
		}
	}
	return "", 0, false
}
