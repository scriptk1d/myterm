/**
 * @file rdp_nla_ntlm.go
 * @brief Zero-CGO MS-CSSP (CredSSP v2..v6) Network Level Authentication (NLA) over TLS with pure-Go MD4,
 *        NTLMv2 (MIC + EPA tls-server-end-point Channel Binding + RC4 Extended Session Security WrapEx/UnwrapEx),
 *        and ASN.1 DER TSRequest / TSCredentials encoding.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"strings"
	"time"
)

func md4Sum(data []byte) [16]byte {
	msgLen := uint64(len(data))
	pad := make([]byte, len(data)+1)
	copy(pad, data)
	pad[len(data)] = 0x80
	for len(pad)%64 != 56 {
		pad = append(pad, 0x00)
	}
	var bitLen [8]byte
	binary.LittleEndian.PutUint64(bitLen[:], msgLen*8)
	pad = append(pad, bitLen[:]...)

	var a, b, c, d uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
	var x [16]uint32

	for off := 0; off < len(pad); off += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(pad[off+i*4 : off+(i+1)*4])
		}
		aa, bb, cc, dd := a, b, c, d

		ff := func(u, v, w, z, k uint32, s int) uint32 {
			return bits.RotateLeft32(u+((v&w)|(^v&z))+x[k], s)
		}
		a = ff(a, b, c, d, 0, 3)
		d = ff(d, a, b, c, 1, 7)
		c = ff(c, d, a, b, 2, 11)
		b = ff(b, c, d, a, 3, 19)
		a = ff(a, b, c, d, 4, 3)
		d = ff(d, a, b, c, 5, 7)
		c = ff(c, d, a, b, 6, 11)
		b = ff(b, c, d, a, 7, 19)
		a = ff(a, b, c, d, 8, 3)
		d = ff(d, a, b, c, 9, 7)
		c = ff(c, d, a, b, 10, 11)
		b = ff(b, c, d, a, 11, 19)
		a = ff(a, b, c, d, 12, 3)
		d = ff(d, a, b, c, 13, 7)
		c = ff(c, d, a, b, 14, 11)
		b = ff(b, c, d, a, 15, 19)

		gg := func(u, v, w, z, k uint32, s int) uint32 {
			return bits.RotateLeft32(u+((v&w)|(v&z)|(w&z))+x[k]+0x5a827999, s)
		}
		a = gg(a, b, c, d, 0, 3)
		d = gg(d, a, b, c, 4, 5)
		c = gg(c, d, a, b, 8, 9)
		b = gg(b, c, d, a, 12, 13)
		a = gg(a, b, c, d, 1, 3)
		d = gg(d, a, b, c, 5, 5)
		c = gg(c, d, a, b, 9, 9)
		b = gg(b, c, d, a, 13, 13)
		a = gg(a, b, c, d, 2, 3)
		d = gg(d, a, b, c, 6, 5)
		c = gg(c, d, a, b, 10, 9)
		b = gg(b, c, d, a, 14, 13)
		a = gg(a, b, c, d, 3, 3)
		d = gg(d, a, b, c, 7, 5)
		c = gg(c, d, a, b, 11, 9)
		b = gg(b, c, d, a, 15, 13)

		hh := func(u, v, w, z, k uint32, s int) uint32 {
			return bits.RotateLeft32(u+(v^w^z)+x[k]+0x6ed9eba1, s)
		}
		a = hh(a, b, c, d, 0, 3)
		d = hh(d, a, b, c, 8, 9)
		c = hh(c, d, a, b, 4, 11)
		b = hh(b, c, d, a, 12, 15)
		a = hh(a, b, c, d, 2, 3)
		d = hh(d, a, b, c, 10, 9)
		c = hh(c, d, a, b, 6, 11)
		b = hh(b, c, d, a, 14, 15)
		a = hh(a, b, c, d, 1, 3)
		d = hh(d, a, b, c, 9, 9)
		c = hh(c, d, a, b, 5, 11)
		b = hh(b, c, d, a, 13, 15)
		a = hh(a, b, c, d, 3, 3)
		d = hh(d, a, b, c, 11, 9)
		c = hh(c, d, a, b, 7, 11)
		b = hh(b, c, d, a, 15, 15)

		a += aa
		b += bb
		c += cc
		d += dd
	}

	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	binary.LittleEndian.PutUint32(out[8:12], c)
	binary.LittleEndian.PutUint32(out[12:16], d)
	return out
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(md5.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

const (
	ntlmFlagUnicode       uint32 = 0x00000001
	ntlmFlagRequestTarget uint32 = 0x00000004
	ntlmFlagSign          uint32 = 0x00000010
	ntlmFlagSeal          uint32 = 0x00000020
	ntlmFlagNTLM          uint32 = 0x00000200
	ntlmFlagAlwaysSign    uint32 = 0x00008000
	ntlmFlagExtSessionSec uint32 = 0x00080000
	ntlmFlagTargetInfo    uint32 = 0x00800000
	ntlmFlagVersion       uint32 = 0x02000000
	ntlmFlag128           uint32 = 0x20000000
	ntlmFlagKeyExch       uint32 = 0x40000000
	ntlmFlag56            uint32 = 0x80000000
)

type ntlmv2Security struct {
	keyExch    bool
	cliSignKey [16]byte
	srvSignKey [16]byte
	cliRC4     *rc4.Cipher
	srvRC4     *rc4.Cipher
	cliSeq     uint32
	srvSeq     uint32
}

func newNTLMv2Security(exportedSessionKey []byte, keyExch bool) (*ntlmv2Security, error) {
	derive := func(magic string) [16]byte {
		h := md5.New()
		h.Write(exportedSessionKey)
		h.Write([]byte(magic))
		var sum [16]byte
		copy(sum[:], h.Sum(nil))
		return sum
	}
	csign := derive("session key to client-to-server signing key magic constant\x00")
	ssign := derive("session key to server-to-client signing key magic constant\x00")
	cseal := derive("session key to client-to-server sealing key magic constant\x00")
	sseal := derive("session key to server-to-client sealing key magic constant\x00")

	cCipher, err := rc4.NewCipher(cseal[:])
	if err != nil {
		return nil, err
	}
	sCipher, err := rc4.NewCipher(sseal[:])
	if err != nil {
		return nil, err
	}
	return &ntlmv2Security{
		keyExch:    keyExch,
		cliSignKey: csign,
		srvSignKey: ssign,
		cliRC4:     cCipher,
		srvRC4:     sCipher,
	}, nil
}

func (n *ntlmv2Security) WrapEx(plaintext []byte) []byte {
	cipherText := make([]byte, len(plaintext))
	n.cliRC4.XORKeyStream(cipherText, plaintext)

	var seqBytes [4]byte
	binary.LittleEndian.PutUint32(seqBytes[:], n.cliSeq)
	checksum := hmacMD5(n.cliSignKey[:], seqBytes[:], plaintext)[:8]
	if n.keyExch {
		n.cliRC4.XORKeyStream(checksum, checksum)
	}

	out := make([]byte, 16+len(cipherText))
	binary.LittleEndian.PutUint32(out[0:4], 1)
	copy(out[4:12], checksum)
	copy(out[12:16], seqBytes[:])
	copy(out[16:], cipherText)
	n.cliSeq++
	return out
}

func (n *ntlmv2Security) UnwrapEx(sealed []byte) ([]byte, error) {
	if len(sealed) < 16 {
		return nil, fmt.Errorf("ntlm unwrap: sealed token too short (%d bytes)", len(sealed))
	}
	sig := sealed[:16]
	cipherText := sealed[16:]

	plaintext := make([]byte, len(cipherText))
	n.srvRC4.XORKeyStream(plaintext, cipherText)

	gotChecksum := make([]byte, 8)
	copy(gotChecksum, sig[4:12])
	if n.keyExch {
		n.srvRC4.XORKeyStream(gotChecksum, gotChecksum)
	}

	var seqBytes [4]byte
	binary.LittleEndian.PutUint32(seqBytes[:], n.srvSeq)
	wantChecksum := hmacMD5(n.srvSignKey[:], seqBytes[:], plaintext)[:8]
	if !hmac.Equal(gotChecksum, wantChecksum) {
		return nil, fmt.Errorf("ntlm unwrap: server MAC verification failed")
	}
	n.srvSeq++
	return plaintext, nil
}

func buildNTLMNegotiate() []byte {
	flags := ntlmFlag56 | ntlmFlagKeyExch | ntlmFlag128 | ntlmFlagVersion |
		ntlmFlagTargetInfo | ntlmFlagExtSessionSec | ntlmFlagAlwaysSign |
		ntlmFlagNTLM | ntlmFlagSeal | ntlmFlagSign | ntlmFlagRequestTarget | ntlmFlagUnicode

	msg := make([]byte, 40)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 1)
	binary.LittleEndian.PutUint32(msg[12:16], flags)
	msg[32] = 10
	msg[33] = 0
	binary.LittleEndian.PutUint16(msg[34:36], 19041)
	msg[39] = 15
	return msg
}

func computeTLSEndpointChannelBinding(cert *x509.Certificate) [16]byte {
	var zero [16]byte
	if cert == nil {
		return zero
	}
	var certHash []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		sum := sha512.Sum384(cert.Raw)
		certHash = sum[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		sum := sha512.Sum512(cert.Raw)
		certHash = sum[:]
	case x509.DSAWithSHA1, x509.ECDSAWithSHA1, x509.SHA1WithRSA, x509.MD5WithRSA:
		sum := sha256.Sum256(cert.Raw)
		certHash = sum[:]
	default:
		_ = sha1.New
		sum := sha256.Sum256(cert.Raw)
		certHash = sum[:]
	}
	appData := append([]byte("tls-server-end-point:"), certHash...)
	gssBuf := make([]byte, 20+len(appData))
	binary.LittleEndian.PutUint32(gssBuf[16:20], uint32(len(appData)))
	copy(gssBuf[20:], appData)
	return md5.Sum(gssBuf)
}

func buildNTLMAuthenticate(type1, rawNegoToken []byte, domain, user, password string, peerCert *x509.Certificate) ([]byte, *ntlmv2Security, error) {
	idx := bytes.Index(rawNegoToken, []byte("NTLMSSP\x00"))
	if idx < 0 {
		return nil, nil, fmt.Errorf("credssp: server token does not contain NTLMSSP challenge")
	}
	type2 := rawNegoToken[idx:]
	if len(type2) < 32 || binary.LittleEndian.Uint32(type2[8:12]) != 2 {
		return nil, nil, fmt.Errorf("credssp: invalid NTLMSSP CHALLENGE_MESSAGE")
	}
	srvFlags := binary.LittleEndian.Uint32(type2[20:24])
	var serverChallenge [8]byte
	copy(serverChallenge[:], type2[24:32])

	var rawTargetInfo []byte
	if len(type2) >= 48 && (srvFlags&ntlmFlagTargetInfo) != 0 {
		tiLen := int(binary.LittleEndian.Uint16(type2[40:42]))
		tiOff := int(binary.LittleEndian.Uint32(type2[44:48]))
		if tiOff >= 0 && tiLen > 0 && tiOff+tiLen <= len(type2) {
			rawTargetInfo = type2[tiOff : tiOff+tiLen]
		}
	}

	var timestamp [8]byte
	hasTimestamp := false
	hasFlags := false
	var modTI bytes.Buffer

	pos := 0
	for pos+4 <= len(rawTargetInfo) {
		avID := binary.LittleEndian.Uint16(rawTargetInfo[pos : pos+2])
		avLen := int(binary.LittleEndian.Uint16(rawTargetInfo[pos+2 : pos+4]))
		pos += 4
		if avID == 0 || pos+avLen > len(rawTargetInfo) {
			break
		}
		avVal := rawTargetInfo[pos : pos+avLen]
		pos += avLen

		switch avID {
		case 7:
			if len(avVal) == 8 {
				copy(timestamp[:], avVal)
				hasTimestamp = true
			}
			var hdr [4]byte
			binary.LittleEndian.PutUint16(hdr[0:2], avID)
			binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(avVal)))
			modTI.Write(hdr[:])
			modTI.Write(avVal)
		case 6:
			hasFlags = true
			var fl uint32
			if len(avVal) >= 4 {
				fl = binary.LittleEndian.Uint32(avVal[:4])
			}
			fl |= 0x00000002
			var pair [8]byte
			binary.LittleEndian.PutUint16(pair[0:2], 6)
			binary.LittleEndian.PutUint16(pair[2:4], 4)
			binary.LittleEndian.PutUint32(pair[4:8], fl)
			modTI.Write(pair[:])
		case 10:
			// Replaced with fresh TLS channel binding
		default:
			var hdr [4]byte
			binary.LittleEndian.PutUint16(hdr[0:2], avID)
			binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(avVal)))
			modTI.Write(hdr[:])
			modTI.Write(avVal)
		}
	}

	if !hasTimestamp {
		ft := uint64(time.Now().UnixNano()/100) + 116444736000000000
		binary.LittleEndian.PutUint64(timestamp[:], ft)
	}
	if !hasFlags {
		var pair [8]byte
		binary.LittleEndian.PutUint16(pair[0:2], 6)
		binary.LittleEndian.PutUint16(pair[2:4], 4)
		binary.LittleEndian.PutUint32(pair[4:8], 0x00000002)
		modTI.Write(pair[:])
	}
	if peerCert != nil {
		cb := computeTLSEndpointChannelBinding(peerCert)
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], 10)
		binary.LittleEndian.PutUint16(hdr[2:4], 16)
		modTI.Write(hdr[:])
		modTI.Write(cb[:])
	}
	modTI.Write([]byte{0, 0, 0, 0})

	ntHash := md4Sum(utf16LEBytes(password))
	userDomU := utf16LEBytes(strings.ToUpper(user) + domain)
	responseKeyNT := hmacMD5(ntHash[:], userDomU)

	var clientChallenge [8]byte
	_, _ = rand.Read(clientChallenge[:])

	var temp bytes.Buffer
	temp.Write([]byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	temp.Write(timestamp[:])
	temp.Write(clientChallenge[:])
	temp.Write([]byte{0x00, 0x00, 0x00, 0x00})
	temp.Write(modTI.Bytes())
	temp.Write([]byte{0x00, 0x00, 0x00, 0x00})

	ntProofStr := hmacMD5(responseKeyNT, serverChallenge[:], temp.Bytes())
	ntChallengeResp := append(append([]byte{}, ntProofStr...), temp.Bytes()...)
	lmChallengeResp := make([]byte, 24)

	sessionBaseKey := hmacMD5(responseKeyNT, ntProofStr)
	keyExch := (srvFlags & ntlmFlagKeyExch) != 0
	exportedSessionKey := make([]byte, 16)
	var encryptedRandomSessionKey []byte
	if keyExch {
		_, _ = rand.Read(exportedSessionKey)
		rc, err := rc4.NewCipher(sessionBaseKey)
		if err != nil {
			return nil, nil, err
		}
		encryptedRandomSessionKey = make([]byte, 16)
		rc.XORKeyStream(encryptedRandomSessionKey, exportedSessionKey)
	} else {
		copy(exportedSessionKey, sessionBaseKey)
	}

	domU := utf16LEBytes(domain)
	usrU := utf16LEBytes(user)
	wksU := utf16LEBytes("MYTERM")

	const headerLen = 88
	var payload bytes.Buffer
	putField := func(hdr []byte, fieldOff int, data []byte) {
		off := headerLen + payload.Len()
		binary.LittleEndian.PutUint16(hdr[fieldOff:fieldOff+2], uint16(len(data)))
		binary.LittleEndian.PutUint16(hdr[fieldOff+2:fieldOff+4], uint16(len(data)))
		binary.LittleEndian.PutUint32(hdr[fieldOff+4:fieldOff+8], uint32(off))
		payload.Write(data)
	}

	hdr := make([]byte, headerLen)
	copy(hdr[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(hdr[8:12], 3)
	putField(hdr, 12, lmChallengeResp)
	putField(hdr, 20, ntChallengeResp)
	putField(hdr, 28, domU)
	putField(hdr, 36, usrU)
	putField(hdr, 44, wksU)
	putField(hdr, 52, encryptedRandomSessionKey)

	authFlags := srvFlags & (ntlmFlag56 | ntlmFlagKeyExch | ntlmFlag128 | ntlmFlagVersion |
		ntlmFlagTargetInfo | ntlmFlagExtSessionSec | ntlmFlagAlwaysSign |
		ntlmFlagNTLM | ntlmFlagSeal | ntlmFlagSign | ntlmFlagRequestTarget | ntlmFlagUnicode)
	authFlags |= ntlmFlagVersion
	binary.LittleEndian.PutUint32(hdr[60:64], authFlags)
	hdr[64] = 10
	hdr[65] = 0
	binary.LittleEndian.PutUint16(hdr[66:68], 19041)
	hdr[71] = 15

	type3 := append(hdr, payload.Bytes()...)
	mic := hmacMD5(exportedSessionKey, type1, type2, type3)
	copy(type3[72:88], mic)

	sec, err := newNTLMv2Security(exportedSessionKey, keyExch)
	if err != nil {
		return nil, nil, err
	}
	return type3, sec, nil
}

type tsNegoItem struct {
	NegoToken []byte `asn1:"explicit,tag:0"`
}

type tsRequest struct {
	Version     int          `asn1:"explicit,tag:0"`
	NegoTokens  []tsNegoItem `asn1:"optional,explicit,tag:1"`
	AuthInfo    []byte       `asn1:"optional,explicit,tag:2"`
	PubKeyAuth  []byte       `asn1:"optional,explicit,tag:3"`
	ErrorCode   int64        `asn1:"optional,explicit,tag:4"`
	ClientNonce []byte       `asn1:"optional,explicit,tag:5"`
}

type tsCredentials struct {
	CredType    int    `asn1:"explicit,tag:0"`
	Credentials []byte `asn1:"explicit,tag:1"`
}

type tsPasswordCreds struct {
	DomainName []byte `asn1:"explicit,tag:0"`
	UserName   []byte `asn1:"explicit,tag:1"`
	Password   []byte `asn1:"explicit,tag:2"`
}

type x509SPKI struct {
	Algo      asn1.RawValue
	PublicKey asn1.BitString
}

func extractServerPublicKeyBytes(cert *x509.Certificate) ([]byte, error) {
	if cert == nil {
		return nil, fmt.Errorf("credssp: missing TLS server certificate")
	}
	var spki x509SPKI
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil || len(spki.PublicKey.Bytes) == 0 {
		return cert.RawSubjectPublicKeyInfo, nil
	}
	return spki.PublicKey.Bytes, nil
}

func credSSPBindingHash(label string, clientNonce, pubKeyBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(clientNonce)
	h.Write(pubKeyBytes)
	return h.Sum(nil)
}

func readASN1DERSequence(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x30 {
		return nil, fmt.Errorf("credssp: expected ASN.1 SEQUENCE (0x30), got 0x%02X", hdr[0])
	}
	var bodyLen int
	var raw bytes.Buffer
	raw.Write(hdr[:])
	if hdr[1] < 0x80 {
		bodyLen = int(hdr[1])
	} else {
		nBytes := int(hdr[1] & 0x7F)
		if nBytes == 0 || nBytes > 4 {
			return nil, fmt.Errorf("credssp: invalid ASN.1 length byte 0x%02X", hdr[1])
		}
		lb := make([]byte, nBytes)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		raw.Write(lb)
		for _, b := range lb {
			bodyLen = (bodyLen << 8) | int(b)
		}
	}
	if bodyLen < 0 || bodyLen > 1024*1024 {
		return nil, fmt.Errorf("credssp: ASN.1 payload too large (%d bytes)", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	raw.Write(body)
	return raw.Bytes(), nil
}

// performCredSSP executes the complete MS-CSSP (CredSSP v2..v6) NTLMv2 NLA handshake over tlsConn.
func performCredSSP(tlsConn *tls.Conn, domain, user, password string, plog *ProtoLogBuffer) error {
	return performCredSSPWithPolicy(tlsConn, domain, user, password, false, plog)
}

func performCredSSPWithPolicy(tlsConn *tls.Conn, domain, user, password string, allowLegacy bool, plog *ProtoLogBuffer) error {
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("credssp: server provided no X.509 certificate during TLS handshake")
	}
	peerCert := state.PeerCertificates[0]
	pubKeyBytes, err := extractServerPublicKeyBytes(peerCert)
	if err != nil {
		return err
	}
	plog.Logf("CredSSP: starting NTLMv2 NLA (user=%q domain=%q certCN=%q)", user, domain, peerCert.Subject.CommonName)

	// 1. Send TSRequest #1 with NTLM Type 1 NEGOTIATE_MESSAGE (no ClientNonce yet per MS-CSSP §3.1.5)
	type1 := buildNTLMNegotiate()
	req1, err := asn1.Marshal(tsRequest{
		Version:    6,
		NegoTokens: []tsNegoItem{{NegoToken: type1}},
	})
	if err != nil {
		return err
	}
	if _, err := tlsConn.Write(req1); err != nil {
		return fmt.Errorf("credssp step 1 write: %w", err)
	}

	// 2. Read TSRequest #2 with NTLM Type 2 CHALLENGE_MESSAGE
	resp1Raw, err := readASN1DERSequence(tlsConn)
	if err != nil {
		return fmt.Errorf("credssp step 2 read: %w", err)
	}
	var resp1 tsRequest
	if _, err := asn1.Unmarshal(resp1Raw, &resp1); err != nil {
		return fmt.Errorf("credssp step 2 ASN.1 decode: %w", err)
	}
	if resp1.ErrorCode != 0 {
		return fmt.Errorf("credssp server rejected negotiate (NTSTATUS 0x%08X)", uint32(resp1.ErrorCode))
	}
	if len(resp1.NegoTokens) == 0 || len(resp1.NegoTokens[0].NegoToken) == 0 {
		return fmt.Errorf("credssp server returned empty NTLM challenge")
	}
	srvVer := resp1.Version
	if srvVer <= 0 {
		srvVer = 2
	}
	if srvVer < 5 && !allowLegacy {
		return fmt.Errorf("credssp server version %d < 5 rejected (CredSSP downgrade protection)", srvVer)
	}
	useVer := min(6, srvVer)
	plog.Logf("CredSSP: received server NTLM Type 2 Challenge (CredSSP v%d)", srvVer)

	// 3. Build NTLMv2 Type 3 AUTHENTICATE_MESSAGE + encrypt pubKeyAuth
	type3, ntlmSec, err := buildNTLMAuthenticate(type1, resp1.NegoTokens[0].NegoToken, domain, user, password, peerCert)
	if err != nil {
		return err
	}

	clientNonce := make([]byte, 32)
	_, _ = rand.Read(clientNonce)
	var pubKeyToSeal []byte
	var sendNonce []byte
	if srvVer >= 5 {
		pubKeyToSeal = credSSPBindingHash("CredSSP Client-To-Server Binding Hash\x00", clientNonce, pubKeyBytes)
		sendNonce = clientNonce
	} else {
		pubKeyToSeal = pubKeyBytes
	}
	pubKeyAuth := ntlmSec.WrapEx(pubKeyToSeal)

	req2, err := asn1.Marshal(tsRequest{
		Version:     useVer,
		NegoTokens:  []tsNegoItem{{NegoToken: type3}},
		PubKeyAuth:  pubKeyAuth,
		ClientNonce: sendNonce,
	})
	if err != nil {
		return err
	}
	if _, err := tlsConn.Write(req2); err != nil {
		return fmt.Errorf("credssp step 3 write: %w", err)
	}

	// 4. Read TSRequest #3 verifying NTLMv2 auth & server pubKeyAuth
	resp2Raw, err := readASN1DERSequence(tlsConn)
	if err != nil {
		return fmt.Errorf("credssp authentication failed (check RDP username/password/domain): %w", err)
	}
	var resp2 tsRequest
	if _, err := asn1.Unmarshal(resp2Raw, &resp2); err != nil {
		return fmt.Errorf("credssp step 4 ASN.1 decode: %w", err)
	}
	if resp2.ErrorCode != 0 {
		return fmt.Errorf("credssp NLA authentication rejected (NTSTATUS 0x%08X — check username/password)", uint32(resp2.ErrorCode))
	}
	if len(resp2.PubKeyAuth) == 0 {
		return fmt.Errorf("credssp server omitted pubKeyAuth verification")
	}
	srvPlain, err := ntlmSec.UnwrapEx(resp2.PubKeyAuth)
	if err != nil {
		return fmt.Errorf("credssp server pubKeyAuth unwrap failed (invalid credentials): %w", err)
	}
	if srvVer >= 5 {
		wantHash := credSSPBindingHash("CredSSP Server-To-Client Binding Hash\x00", clientNonce, pubKeyBytes)
		if !hmac.Equal(srvPlain, wantHash) {
			return fmt.Errorf("credssp server binding hash mismatch")
		}
	} else {
		if len(pubKeyBytes) == 0 || len(srvPlain) != len(pubKeyBytes) {
			return fmt.Errorf("credssp legacy pubKeyAuth length mismatch")
		}
		wantLegacy := append([]byte(nil), pubKeyBytes...)
		wantLegacy[0]++
		if !hmac.Equal(srvPlain, wantLegacy) {
			return fmt.Errorf("credssp legacy pubKeyAuth mismatch")
		}
	}

	// 5. Send TSRequest #4 with sealed TSCredentials (TSPasswordCreds)
	pwdCredsDER, err := asn1.Marshal(tsPasswordCreds{
		DomainName: utf16LEBytes(domain),
		UserName:   utf16LEBytes(user),
		Password:   utf16LEBytes(password),
	})
	if err != nil {
		return err
	}
	credsDER, err := asn1.Marshal(tsCredentials{
		CredType:    1,
		Credentials: pwdCredsDER,
	})
	if err != nil {
		return err
	}
	req3, err := asn1.Marshal(tsRequest{
		Version:  useVer,
		AuthInfo: ntlmSec.WrapEx(credsDER),
	})
	if err != nil {
		return err
	}
	if _, err := tlsConn.Write(req3); err != nil {
		return fmt.Errorf("credssp final credentials write: %w", err)
	}
	plog.Logf("CredSSP: NTLMv2 mutual authentication & TSCredentials transfer SUCCEEDED")
	return nil
}
