/**
 * @file rdp_stdsec.go
 * @brief Zero-CGO MS-RDPBCGR §5.3 Standard RDP Security (SC_SECURITY certificate parsing, SC_NET static channel array,
 *        RSA Security Exchange PDU, 40/56/128-bit RC4 session key derivation, MAC signing, and 4096-packet key rotation).
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
)

const (
	rdpSecExchangePkt uint32 = 0x00000001
	rdpSecEncrypt     uint32 = 0x00000008
	rdpSecInfoPkt     uint32 = 0x00000040
	rdpSecLicensePkt  uint32 = 0x00000080
)

type rdpServerSecurityInfo struct {
	encMethod     uint32
	encLevel      uint32
	serverRandom  []byte
	rsaModulusLE  []byte
	rsaPubExp     uint32
	rsaKeyBytes   int // modulus byte len (without 8-byte RSAPUB1 zero pad)
	rsaPadBytes   int // extra zero padding bytes in RSAPUB1 (typically 8)
	ioChannel     uint16
	extraChannels []uint16
	rawChannelIDs []uint16
}

// parseMCSConnectResponse extracts SC_SECURITY (0x0C02) and SC_NET (0x0C03) from the server's MCS Connect-Response PDU.
func parseMCSConnectResponse(pkt []byte) (*rdpServerSecurityInfo, error) {
	info := &rdpServerSecurityInfo{
		ioChannel: 1003,
	}
	mcs := pkt
	if len(mcs) >= 3 && mcs[1] == x224DataTPDU {
		mcs = mcs[3:]
	}
	if len(mcs) < 5 {
		return info, nil
	}
	if mcs[0] == 0x7F && mcs[1] == 0x66 {
		if idx := bytes.Index(mcs[:min(len(mcs), 20)], []byte{0x0A, 0x01}); idx >= 0 && idx+2 < len(mcs) {
			if res := mcs[idx+2]; res != 0 {
				return nil, fmt.Errorf("rdp mcs connect-response rejected with result code %d", res)
			}
		}
	}

	idx := bytes.Index(mcs, []byte("McDn"))
	if idx < 0 || idx+6 > len(mcs) {
		return info, nil
	}
	pos := idx + 4
	if mcs[pos]&0x80 != 0 {
		pos += 2
	} else {
		pos++
	}
	for pos+4 <= len(mcs) {
		blkType := binary.LittleEndian.Uint16(mcs[pos : pos+2])
		blkLen := int(binary.LittleEndian.Uint16(mcs[pos+2 : pos+4]))
		if blkLen < 4 || pos+blkLen > len(mcs) {
			break
		}
		blk := mcs[pos : pos+blkLen]
		pos += blkLen

		switch blkType {
		case 0x0C03: // SC_NET (MS-RDPBCGR §2.2.1.4.4): MCSChannelId(2) + channelCount(2) + channelIdArray
			if len(blk) >= 6 {
				ch := binary.LittleEndian.Uint16(blk[4:6])
				if ch >= 1001 {
					info.ioChannel = ch
				}
			}
			if len(blk) >= 8 {
				chCnt := int(binary.LittleEndian.Uint16(blk[6:8]))
				for i := 0; i < chCnt && 8+(i+1)*2 <= len(blk); i++ {
					cid := binary.LittleEndian.Uint16(blk[8+i*2 : 10+i*2])
					info.rawChannelIDs = append(info.rawChannelIDs, cid)
					if cid >= 1001 {
						info.extraChannels = append(info.extraChannels, cid)
					}
				}
			}
		case 0x0C02: // SC_SECURITY
			if len(blk) >= 12 {
				info.encMethod = binary.LittleEndian.Uint32(blk[4:8])
				info.encLevel = binary.LittleEndian.Uint32(blk[8:12])
			}
			if len(blk) >= 20 && (info.encMethod != 0 || info.encLevel != 0) {
				randLen := uint64(binary.LittleEndian.Uint32(blk[12:16]))
				certLen := uint64(binary.LittleEndian.Uint32(blk[16:20]))
				if randLen >= 32 && 20+randLen+certLen <= uint64(len(blk)) {
					rEnd := 20 + int(randLen)
					cEnd := rEnd + int(certLen)
					info.serverRandom = append([]byte{}, blk[20:rEnd]...)
					certData := blk[rEnd:cEnd]
					_ = parseRDPServerCertificate(certData, info)
				}
			}
		}
	}
	return info, nil
}

func parseRDPServerCertificate(cert []byte, info *rdpServerSecurityInfo) error {
	if len(cert) < 8 {
		return fmt.Errorf("rdp server cert too short")
	}
	ver := binary.LittleEndian.Uint32(cert[0:4]) & 0x7FFFFFFF
	switch ver {
	case 1: // Proprietary RSA Certificate ("RSA1")
		idx := bytes.Index(cert, []byte("RSA1"))
		if idx < 0 || idx+20 > len(cert) {
			return fmt.Errorf("rdp proprietary cert missing RSA1 magic")
		}
		keyLen := int(binary.LittleEndian.Uint32(cert[idx+4 : idx+8]))
		bitLen := int(binary.LittleEndian.Uint32(cert[idx+8 : idx+12]))
		pubExp := binary.LittleEndian.Uint32(cert[idx+16 : idx+20])
		modStart := idx + 20
		if keyLen <= 0 || modStart+keyLen > len(cert) {
			return fmt.Errorf("rdp proprietary cert truncated modulus")
		}
		modBytes := bitLen / 8
		if modBytes <= 0 || modBytes > keyLen {
			modBytes = keyLen
		}
		info.rsaModulusLE = append([]byte{}, cert[modStart:modStart+modBytes]...)
		info.rsaKeyBytes = modBytes
		info.rsaPadBytes = max(0, keyLen-modBytes)
		info.rsaPubExp = pubExp
		return nil

	case 2: // X.509 Certificate Chain
		numCerts := int(binary.LittleEndian.Uint32(cert[4:8]))
		pos := 8
		var lastDER []byte
		for i := 0; i < numCerts && pos+4 <= len(cert); i++ {
			cLen := int(binary.LittleEndian.Uint32(cert[pos : pos+4]))
			pos += 4
			if cLen <= 0 || pos+cLen > len(cert) {
				break
			}
			lastDER = cert[pos : pos+cLen]
			pos += cLen
		}
		if len(lastDER) == 0 {
			return fmt.Errorf("rdp x509 chain empty")
		}
		parsed, err := x509.ParseCertificate(lastDER)
		if err != nil {
			return err
		}
		rsaPub, ok := parsed.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("rdp x509 cert is not RSA")
		}
		modBE := rsaPub.N.Bytes()
		modLE := make([]byte, len(modBE))
		for i := range modBE {
			modLE[i] = modBE[len(modBE)-1-i]
		}
		info.rsaModulusLE = modLE
		info.rsaKeyBytes = len(modLE)
		info.rsaPadBytes = 8
		info.rsaPubExp = uint32(rsaPub.E)
		return nil
	}
	return fmt.Errorf("rdp unknown certificate version %d", ver)
}

type rdpStandardCipher struct {
	encMethod  uint32
	encLevel   uint32
	macKey     []byte
	initEncKey []byte
	initDecKey []byte
	curEncKey  []byte
	curDecKey  []byte
	encRC4     *rc4.Cipher
	decRC4     *rc4.Cipher
	encCount   int
	decCount   int
	keyLen     int
}

func rsaEncryptLittleEndian(plain []byte, secInfo *rdpServerSecurityInfo) []byte {
	modBE := reverseBytesCopy(secInfo.rsaModulusLE)
	nBig := new(big.Int).SetBytes(modBE)
	mBig := new(big.Int).SetBytes(reverseBytesCopy(plain))
	eBig := big.NewInt(int64(secInfo.rsaPubExp))
	cBig := new(big.Int).Exp(mBig, eBig, nBig)
	cLE := reverseBytesCopy(cBig.Bytes())
	wireBlob := make([]byte, secInfo.rsaKeyBytes+secInfo.rsaPadBytes)
	copy(wireBlob, cLE)
	return wireBlob
}

func setupRDPStandardSecurity(secInfo *rdpServerSecurityInfo) (*rdpStandardCipher, []byte, error) {
	if secInfo == nil || secInfo.encMethod == 0 || len(secInfo.rsaModulusLE) == 0 || len(secInfo.serverRandom) == 0 {
		return nil, nil, nil
	}
	if len(secInfo.serverRandom) < 24 {
		return nil, nil, fmt.Errorf("rdp standard security serverRandom too short (%d < 24)", len(secInfo.serverRandom))
	}
	clientRandom := make([]byte, 32)
	_, _ = rand.Read(clientRandom)

	wireBlob := rsaEncryptLittleEndian(clientRandom, secInfo)
	secExch := make([]byte, 8+len(wireBlob))
	binary.LittleEndian.PutUint32(secExch[0:4], rdpSecExchangePkt)
	binary.LittleEndian.PutUint32(secExch[4:8], uint32(len(wireBlob)))
	copy(secExch[8:], wireBlob)

	preMaster := make([]byte, 48)
	copy(preMaster[0:24], clientRandom[0:24])
	copy(preMaster[24:48], secInfo.serverRandom[0:24])

	saltedHash := func(secret, label, r1, r2 []byte) []byte {
		sh := sha1.New()
		sh.Write(label)
		sh.Write(secret)
		sh.Write(r1)
		sh.Write(r2)
		shaSum := sh.Sum(nil)

		mh := md5.New()
		mh.Write(secret)
		mh.Write(shaSum)
		return mh.Sum(nil)
	}

	var master bytes.Buffer
	master.Write(saltedHash(preMaster, []byte("A"), clientRandom, secInfo.serverRandom))
	master.Write(saltedHash(preMaster, []byte("BB"), clientRandom, secInfo.serverRandom))
	master.Write(saltedHash(preMaster, []byte("CCC"), clientRandom, secInfo.serverRandom))
	masterBytes := master.Bytes()

	var keyBlob bytes.Buffer
	keyBlob.Write(saltedHash(masterBytes, []byte("X"), clientRandom, secInfo.serverRandom))
	keyBlob.Write(saltedHash(masterBytes, []byte("YY"), clientRandom, secInfo.serverRandom))
	keyBlob.Write(saltedHash(masterBytes, []byte("ZZZ"), clientRandom, secInfo.serverRandom))
	blob := keyBlob.Bytes()

	finalMD5 := func(k16 []byte) []byte {
		mh := md5.New()
		mh.Write(k16)
		mh.Write(clientRandom)
		mh.Write(secInfo.serverRandom)
		return mh.Sum(nil)
	}

	mac16 := append([]byte{}, blob[0:16]...)
	dec16 := finalMD5(blob[16:32])
	enc16 := finalMD5(blob[32:48])

	keyLen := 16
	if secInfo.encMethod == 1 || secInfo.encMethod == 8 {
		keyLen = 8
	}
	saltKey := func(k []byte) []byte {
		out := append([]byte{}, k[:keyLen]...)
		if secInfo.encMethod == 1 {
			out[0], out[1], out[2] = 0xD1, 0x26, 0x9E
		} else if secInfo.encMethod == 8 {
			out[0] = 0xD1
		}
		return out
	}

	macK := saltKey(mac16)
	initEnc := saltKey(enc16)
	initDec := saltKey(dec16)
	curEnc := append([]byte{}, initEnc...)
	curDec := append([]byte{}, initDec...)

	encCiph, err := rc4.NewCipher(curEnc)
	if err != nil {
		return nil, nil, err
	}
	decCiph, err := rc4.NewCipher(curDec)
	if err != nil {
		return nil, nil, err
	}

	return &rdpStandardCipher{
		encMethod:  secInfo.encMethod,
		encLevel:   secInfo.encLevel,
		macKey:     macK,
		initEncKey: initEnc,
		initDecKey: initDec,
		curEncKey:  curEnc,
		curDecKey:  curDec,
		encRC4:     encCiph,
		decRC4:     decCiph,
		keyLen:     keyLen,
	}, secExch, nil
}

func (c *rdpStandardCipher) macSignature(data []byte) [8]byte {
	var pad1 [40]byte
	for i := range pad1 {
		pad1[i] = 0x36
	}
	var pad2 [48]byte
	for i := range pad2 {
		pad2[i] = 0x5C
	}
	var lenLE [4]byte
	binary.LittleEndian.PutUint32(lenLE[:], uint32(len(data)))

	sh := sha1.New()
	sh.Write(c.macKey)
	sh.Write(pad1[:])
	sh.Write(lenLE[:])
	sh.Write(data)
	shaComp := sh.Sum(nil)

	mh := md5.New()
	mh.Write(c.macKey)
	mh.Write(pad2[:])
	mh.Write(shaComp)
	sum := mh.Sum(nil)
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

func (c *rdpStandardCipher) rotateKey(initKey, curKey []byte) ([]byte, *rc4.Cipher) {
	var pad1 [40]byte
	for i := range pad1 {
		pad1[i] = 0x36
	}
	var pad2 [48]byte
	for i := range pad2 {
		pad2[i] = 0x5C
	}
	sh := sha1.New()
	sh.Write(initKey)
	sh.Write(pad1[:])
	sh.Write(curKey)
	shaComp := sh.Sum(nil)

	mh := md5.New()
	mh.Write(initKey)
	mh.Write(pad2[:])
	mh.Write(shaComp)
	tempKey := mh.Sum(nil)[:c.keyLen]

	tmpRC4, _ := rc4.NewCipher(tempKey)
	nextKey := make([]byte, c.keyLen)
	tmpRC4.XORKeyStream(nextKey, tempKey)
	if c.encMethod == 1 {
		nextKey[0], nextKey[1], nextKey[2] = 0xD1, 0x26, 0x9E
	} else if c.encMethod == 8 {
		nextKey[0] = 0xD1
	}
	finalRC4, _ := rc4.NewCipher(nextKey)
	return nextKey, finalRC4
}

func (c *rdpStandardCipher) WrapPDU(extraFlags uint32, plain []byte) []byte {
	if c == nil {
		if extraFlags == 0 {
			return plain
		}
		out := make([]byte, 4+len(plain))
		binary.LittleEndian.PutUint32(out[0:4], extraFlags)
		copy(out[4:], plain)
		return out
	}
	if c.encCount == 4096 {
		c.curEncKey, c.encRC4 = c.rotateKey(c.initEncKey, c.curEncKey)
		c.encCount = 0
	}
	sig := c.macSignature(plain)
	enc := make([]byte, len(plain))
	c.encRC4.XORKeyStream(enc, plain)
	c.encCount++

	out := make([]byte, 12+len(enc))
	binary.LittleEndian.PutUint32(out[0:4], rdpSecEncrypt|extraFlags)
	copy(out[4:12], sig[:])
	copy(out[12:], enc)
	return out
}

func (c *rdpStandardCipher) UnwrapServerPDU(pdu []byte) (uint32, []byte) {
	if c == nil || c.encLevel <= 1 || len(pdu) < 4 {
		if len(pdu) >= 4 {
			lo := binary.LittleEndian.Uint16(pdu[0:2])
			second := uint16(0)
			if len(pdu) >= 6 {
				second = binary.LittleEndian.Uint16(pdu[2:4])
			}
			if (lo&uint16(rdpSecLicensePkt)) != 0 && (second&0xFFF0) != 0x0010 {
				return uint32(lo), pdu[4:]
			}
		}
		return 0, pdu
	}
	flags := binary.LittleEndian.Uint32(pdu[0:4])
	if (flags & rdpSecEncrypt) == 0 {
		return flags, pdu[4:]
	}
	if len(pdu) < 12 {
		return flags, nil
	}
	if c.decCount == 4096 {
		c.curDecKey, c.decRC4 = c.rotateKey(c.initDecKey, c.curDecKey)
		c.decCount = 0
	}
	cipherBody := pdu[12:]
	plain := make([]byte, len(cipherBody))
	c.decRC4.XORKeyStream(plain, cipherBody)
	c.decCount++
	return flags, plain
}

func reverseBytesCopy(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}
