/**
 * @file kdbx.go
 * @brief KDBX 3.1 reader and KDBX 4.0/4.1 binary container reader, writer, and header inspector.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	kdbxSig1 uint32 = 0x9aa2d903
	kdbxSig2 uint32 = 0xb54bfb67

	kdbxMajor3 uint16 = 3
	kdbxMajor4 uint16 = 4

	compressionNone uint32 = 0
	compressionGZip uint32 = 1

	// Outer header field IDs.
	hdrEnd              byte = 0
	hdrCipherID         byte = 2
	hdrCompressionFlags byte = 3
	hdrMasterSeed       byte = 4
	hdrTransformSeed    byte = 5 // KDBX 3.1 only
	hdrTransformRounds  byte = 6 // KDBX 3.1 only
	hdrEncryptionIV     byte = 7
	hdrProtectedKey     byte = 8  // KDBX 3.1 only
	hdrStreamStartBytes byte = 9  // KDBX 3.1 only
	hdrInnerStreamID    byte = 10 // KDBX 3.1 only
	hdrKdfParameters    byte = 11 // KDBX 4.x only
	hdrPublicCustomData byte = 12 // KDBX 4.x only

	// KDBX 4.x inner header field IDs.
	innerHdrEnd      byte = 0
	innerHdrStreamID byte = 1
	innerHdrKey      byte = 2
	innerHdrBinary   byte = 3
)

type rawHeader struct {
	info             HeaderInfo
	rawBytes         []byte
	masterSeed       []byte
	encryptionIV     []byte
	transformSeed    []byte // KDBX 3.1
	transformRounds  uint64 // KDBX 3.1
	protectedKey     []byte // KDBX 3.1
	streamStartBytes []byte // KDBX 3.1
	innerStreamID    uint32 // KDBX 3.1
	publicCustomData []byte // KDBX 4.x
}

func cipherTypeFromUUID(u UUID) CipherType {
	switch u {
	case CipherUUIDAES256:
		return CipherAES256
	case CipherUUIDChaCha20:
		return CipherChaCha20
	case CipherUUIDTwofish:
		return CipherTwofish
	default:
		return CipherType(u.String())
	}
}

func cipherUUIDFromType(ct CipherType) (UUID, int, error) {
	switch ct {
	case CipherAES256, "":
		return CipherUUIDAES256, 16, nil
	case CipherChaCha20:
		return CipherUUIDChaCha20, 12, nil
	case CipherTwofish:
		return CipherUUIDTwofish, 16, nil
	default:
		return UUID{}, 0, fmt.Errorf("keepass: unsupported cipher %q", ct)
	}
}

func kdfTypeFromUUID(u UUID) KDFType {
	switch u {
	case KDFUUIDArgon2d:
		return KDFArgon2d
	case KDFUUIDArgon2id:
		return KDFArgon2id
	case KDFUUIDAES:
		return KDFAES
	default:
		return KDFType(u.String())
	}
}

func readHeader(r io.Reader) (*rawHeader, error) {
	var rawBuf bytes.Buffer
	tee := io.TeeReader(r, &rawBuf)

	var preamble [12]byte
	if _, err := io.ReadFull(tee, preamble[:]); err != nil {
		return nil, fmt.Errorf("keepass: read KDBX signature: %w", err)
	}
	sig1 := binary.LittleEndian.Uint32(preamble[0:4])
	sig2 := binary.LittleEndian.Uint32(preamble[4:8])
	if sig1 != kdbxSig1 || sig2 != kdbxSig2 {
		return nil, errors.New("keepass: invalid KDBX file signature")
	}
	minor := binary.LittleEndian.Uint16(preamble[8:10])
	major := binary.LittleEndian.Uint16(preamble[10:12])
	if major != kdbxMajor3 && major != kdbxMajor4 {
		return nil, fmt.Errorf("keepass: unsupported KDBX major version %d", major)
	}

	rh := &rawHeader{
		info: HeaderInfo{
			MajorVersion: major,
			MinorVersion: minor,
		},
	}

	for {
		var fieldID [1]byte
		if _, err := io.ReadFull(tee, fieldID[:]); err != nil {
			return nil, fmt.Errorf("keepass: read header field ID: %w", err)
		}
		var fieldLen uint32
		if major == kdbxMajor4 {
			if err := binary.Read(tee, binary.LittleEndian, &fieldLen); err != nil {
				return nil, fmt.Errorf("keepass: read KDBX 4 header field length: %w", err)
			}
		} else {
			var len16 uint16
			if err := binary.Read(tee, binary.LittleEndian, &len16); err != nil {
				return nil, fmt.Errorf("keepass: read KDBX 3 header field length: %w", err)
			}
			fieldLen = uint32(len16)
		}
		const maxOuterHeaderFieldBytes = 16 << 20
		if fieldLen > maxOuterHeaderFieldBytes {
			return nil, fmt.Errorf("keepass: outer header field %d length %d exceeds %d bytes", fieldID[0], fieldLen, maxOuterHeaderFieldBytes)
		}
		data := make([]byte, fieldLen)
		if fieldLen > 0 {
			if _, err := io.ReadFull(tee, data); err != nil {
				return nil, fmt.Errorf("keepass: read header field %d data: %w", fieldID[0], err)
			}
		}

		switch fieldID[0] {
		case hdrEnd:
			rh.rawBytes = rawBuf.Bytes()
			return rh, nil
		case hdrCipherID:
			if len(data) != 16 {
				return nil, errors.New("keepass: invalid CipherID header length")
			}
			copy(rh.info.CipherID[:], data)
			rh.info.Cipher = cipherTypeFromUUID(rh.info.CipherID)
		case hdrCompressionFlags:
			if len(data) != 4 {
				return nil, errors.New("keepass: invalid CompressionFlags header length")
			}
			rh.info.Compression = binary.LittleEndian.Uint32(data)
		case hdrMasterSeed:
			rh.masterSeed = data
		case hdrTransformSeed:
			rh.transformSeed = data
		case hdrTransformRounds:
			if len(data) != 8 {
				return nil, errors.New("keepass: invalid TransformRounds header length")
			}
			rh.transformRounds = binary.LittleEndian.Uint64(data)
		case hdrEncryptionIV:
			rh.encryptionIV = data
		case hdrProtectedKey:
			rh.protectedKey = data
		case hdrStreamStartBytes:
			rh.streamStartBytes = data
		case hdrInnerStreamID:
			if len(data) != 4 {
				return nil, errors.New("keepass: invalid InnerRandomStreamID header length")
			}
			rh.innerStreamID = binary.LittleEndian.Uint32(data)
		case hdrKdfParameters:
			dict, err := decodeVariantDictionary(data)
			if err != nil {
				return nil, err
			}
			rh.info.KDFParams = dict
			if uuidBytes, ok := dict["$UUID"].([]byte); ok && len(uuidBytes) == 16 {
				copy(rh.info.KDFID[:], uuidBytes)
				rh.info.KDF = kdfTypeFromUUID(rh.info.KDFID)
			}
		case hdrPublicCustomData:
			rh.publicCustomData = data
		}
	}
}

// InspectHeader parses KDBX outer header metadata without requiring credentials.
func InspectHeader(r io.Reader) (HeaderInfo, error) {
	rh, err := readHeader(r)
	if err != nil {
		return HeaderInfo{}, err
	}
	if rh.info.MajorVersion == kdbxMajor3 {
		rh.info.KDFID = KDFUUIDAES
		rh.info.KDF = KDFAES
	}
	return rh.info, nil
}

// InspectHeaderFile opens path and returns its KDBX header metadata without requiring credentials.
func InspectHeaderFile(path string) (HeaderInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return HeaderInfo{}, err
	}
	defer f.Close()
	return InspectHeader(f)
}

// Open decrypts and parses a KDBX 3.1 or KDBX 4.0/4.1 stream using creds.
func Open(r io.Reader, creds Credentials) (*Database, error) {
	rh, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	compKey, err := DeriveCompositeKey(creds)
	if err != nil {
		return nil, err
	}
	defer clear(compKey[:])
	if rh.info.MajorVersion == kdbxMajor4 {
		return openKDBX4(r, rh, compKey)
	}
	return openKDBX3(r, rh, compKey)
}

// OpenFile opens, decrypts, and parses a KDBX file from disk.
func OpenFile(path string, creds Credentials) (*Database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Open(f, creds)
}

func openKDBX4(r io.Reader, rh *rawHeader, compKey [32]byte) (*Database, error) {
	var headerHash [32]byte
	if _, err := io.ReadFull(r, headerHash[:]); err != nil {
		return nil, fmt.Errorf("keepass: read KDBX 4 header SHA-256: %w", err)
	}
	var headerMAC [32]byte
	if _, err := io.ReadFull(r, headerMAC[:]); err != nil {
		return nil, fmt.Errorf("keepass: read KDBX 4 header HMAC: %w", err)
	}

	gotHash := sha256.Sum256(rh.rawBytes)
	if !bytes.Equal(headerHash[:], gotHash[:]) {
		return nil, errors.New("keepass: KDBX 4 header SHA-256 mismatch")
	}

	transformed, err := DeriveTransformedKey(compKey, rh.info.KDFParams)
	if err != nil {
		return nil, err
	}
	defer clear(transformed[:])

	masterHash := sha256.New()
	masterHash.Write(rh.masterSeed)
	masterHash.Write(transformed[:])
	var masterKey [32]byte
	masterHash.Sum(masterKey[:0])
	defer clear(masterKey[:])

	hmacSeed := sha512.New()
	hmacSeed.Write(rh.masterSeed)
	hmacSeed.Write(transformed[:])
	hmacSeed.Write([]byte{0x01})
	var hmacBaseKey [64]byte
	hmacSeed.Sum(hmacBaseKey[:0])
	defer clear(hmacBaseKey[:])

	wantMAC := computeHeaderHMAC(hmacBaseKey, rh.rawBytes)
	if !hmac.Equal(headerMAC[:], wantMAC[:]) {
		return nil, errors.New("keepass: invalid credentials or corrupt header HMAC")
	}

	ciphertext, err := readHMACBlockStream(r, hmacBaseKey)
	if err != nil {
		return nil, err
	}
	payload, err := outerDecrypt(rh.info.CipherID, masterKey, rh.encryptionIV, ciphertext)
	if err != nil {
		return nil, err
	}
	if rh.info.Compression == compressionGZip {
		payload, err = gzipDecompress(payload)
		if err != nil {
			return nil, fmt.Errorf("keepass: decompress KDBX 4 payload: %w", err)
		}
	}

	streamID, streamKey, bins, xmlData, err := parseInnerHeader(payload)
	if err != nil {
		return nil, err
	}
	defer clear(streamKey)
	innerStream, err := newInnerStreamCipher(streamID, streamKey)
	if err != nil {
		return nil, err
	}
	defer innerStream.Zeroize()
	return parseKDBXPayload(xmlData, innerStream, bins, rh.info)
}

func parseInnerHeader(payload []byte) (streamID uint32, streamKey []byte, bins []Attachment, xmlData []byte, err error) {
	r := bytes.NewReader(payload)
	for {
		var fid [1]byte
		if _, err = io.ReadFull(r, fid[:]); err != nil {
			return 0, nil, nil, nil, fmt.Errorf("keepass: read inner header field ID: %w", err)
		}
		var flen uint32
		if err = binary.Read(r, binary.LittleEndian, &flen); err != nil {
			return 0, nil, nil, nil, fmt.Errorf("keepass: read inner header field length: %w", err)
		}
		const maxInnerHeaderFieldBytes = 64 << 20
		if flen > maxInnerHeaderFieldBytes || int64(flen) > int64(r.Len()) {
			return 0, nil, nil, nil, fmt.Errorf("keepass: inner header field %d length %d out of bounds", fid[0], flen)
		}
		data := make([]byte, flen)
		if flen > 0 {
			if _, err = io.ReadFull(r, data); err != nil {
				return 0, nil, nil, nil, fmt.Errorf("keepass: read inner header field %d data: %w", fid[0], err)
			}
		}
		switch fid[0] {
		case innerHdrEnd:
			rest, rErr := io.ReadAll(r)
			if rErr != nil {
				return 0, nil, nil, nil, rErr
			}
			return streamID, streamKey, bins, rest, nil
		case innerHdrStreamID:
			if len(data) != 4 {
				return 0, nil, nil, nil, errors.New("keepass: invalid inner stream ID length")
			}
			streamID = binary.LittleEndian.Uint32(data)
		case innerHdrKey:
			streamKey = data
		case innerHdrBinary:
			if len(data) < 1 {
				return 0, nil, nil, nil, errors.New("keepass: empty inner binary record")
			}
			bins = append(bins, Attachment{
				Protected: data[0]&0x01 != 0,
				Data:      append([]byte(nil), data[1:]...),
			})
		}
	}
}

func openKDBX3(r io.Reader, rh *rawHeader, compKey [32]byte) (*Database, error) {
	rh.info.KDFID = KDFUUIDAES
	rh.info.KDF = KDFAES

	transformed, err := deriveAESKDF(compKey, rh.transformSeed, rh.transformRounds)
	if err != nil {
		return nil, err
	}
	defer clear(transformed[:])
	masterHash := sha256.New()
	masterHash.Write(rh.masterSeed)
	masterHash.Write(transformed[:])
	var masterKey [32]byte
	masterHash.Sum(masterKey[:0])
	defer clear(masterKey[:])

	ciphertext, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("keepass: read KDBX 3 ciphertext: %w", err)
	}
	plain, err := outerDecrypt(rh.info.CipherID, masterKey, rh.encryptionIV, ciphertext)
	if err != nil {
		return nil, err
	}
	if len(plain) < 32 || !bytes.Equal(plain[:32], rh.streamStartBytes) {
		return nil, errors.New("keepass: invalid credentials (KDBX 3.1 stream start mismatch)")
	}
	xmlData, err := readHashedBlockStream(bytes.NewReader(plain[32:]))
	if err != nil {
		return nil, err
	}
	if rh.info.Compression == compressionGZip {
		xmlData, err = gzipDecompress(xmlData)
		if err != nil {
			return nil, fmt.Errorf("keepass: decompress KDBX 3 payload: %w", err)
		}
	}
	innerStream, err := newInnerStreamCipher(rh.innerStreamID, rh.protectedKey)
	if err != nil {
		return nil, err
	}
	defer innerStream.Zeroize()
	return parseKDBXPayload(xmlData, innerStream, nil, rh.info)
}

// Save encodes db into a KDBX 4.0 or 4.1 container encrypted with creds and opts.
func Save(w io.Writer, db *Database, creds Credentials, opts SaveOptions) error {
	compKey, err := DeriveCompositeKey(creds)
	if err != nil {
		return err
	}
	defer clear(compKey[:])
	if opts.Cipher == "" {
		opts.Cipher = CipherAES256
	}
	if opts.KDF == "" {
		opts.KDF = KDFArgon2id
	}
	if opts.InnerStreamID == 0 {
		opts.InnerStreamID = InnerStreamChaCha20
	}
	if opts.Argon2Memory < 8*1024 {
		opts.Argon2Memory = 16 * 1024 * 1024
	}
	if opts.Argon2Iters == 0 {
		opts.Argon2Iters = 2
	}
	if opts.Argon2Parallel == 0 {
		opts.Argon2Parallel = 2
	}
	if opts.AESRounds == 0 {
		opts.AESRounds = 60000
	}

	cipherUUID, ivLen, err := cipherUUIDFromType(opts.Cipher)
	if err != nil {
		return err
	}
	masterSeed := make([]byte, 32)
	if _, err := rand.Read(masterSeed); err != nil {
		return err
	}
	encIV := make([]byte, ivLen)
	if _, err := rand.Read(encIV); err != nil {
		return err
	}
	kdfSalt := make([]byte, 32)
	if _, err := rand.Read(kdfSalt); err != nil {
		return err
	}
	innerKey := make([]byte, 64)
	if _, err := rand.Read(innerKey); err != nil {
		return err
	}
	defer clear(innerKey)

	var kdfParams VariantDictionary
	var kdfOrder []string
	switch opts.KDF {
	case KDFArgon2d:
		kdfParams = VariantDictionary{
			"$UUID": KDFUUIDArgon2d[:],
			"S":     kdfSalt,
			"P":     opts.Argon2Parallel,
			"M":     opts.Argon2Memory,
			"I":     opts.Argon2Iters,
			"V":     argon2Version13,
		}
		kdfOrder = []string{"$UUID", "S", "P", "M", "I", "V"}
	case KDFArgon2id:
		kdfParams = VariantDictionary{
			"$UUID": KDFUUIDArgon2id[:],
			"S":     kdfSalt,
			"P":     opts.Argon2Parallel,
			"M":     opts.Argon2Memory,
			"I":     opts.Argon2Iters,
			"V":     argon2Version13,
		}
		kdfOrder = []string{"$UUID", "S", "P", "M", "I", "V"}
	case KDFAES:
		kdfParams = VariantDictionary{
			"$UUID": KDFUUIDAES[:],
			"S":     kdfSalt,
			"R":     opts.AESRounds,
		}
		kdfOrder = []string{"$UUID", "S", "R"}
	default:
		return fmt.Errorf("keepass: unsupported KDF %q", opts.KDF)
	}

	kdfBytes, err := encodeVariantDictionary(kdfParams, kdfOrder)
	if err != nil {
		return err
	}
	compFlag := compressionNone
	if opts.Compression {
		compFlag = compressionGZip
	}

	var hdrBuf bytes.Buffer
	_ = binary.Write(&hdrBuf, binary.LittleEndian, kdbxSig1)
	_ = binary.Write(&hdrBuf, binary.LittleEndian, kdbxSig2)
	_ = binary.Write(&hdrBuf, binary.LittleEndian, opts.MinorVersion)
	_ = binary.Write(&hdrBuf, binary.LittleEndian, kdbxMajor4)

	writeHdr4 := func(id byte, data []byte) {
		hdrBuf.WriteByte(id)
		_ = binary.Write(&hdrBuf, binary.LittleEndian, uint32(len(data)))
		hdrBuf.Write(data)
	}
	writeHdr4(hdrCipherID, cipherUUID[:])
	var compBytes [4]byte
	binary.LittleEndian.PutUint32(compBytes[:], compFlag)
	writeHdr4(hdrCompressionFlags, compBytes[:])
	writeHdr4(hdrMasterSeed, masterSeed)
	writeHdr4(hdrEncryptionIV, encIV)
	writeHdr4(hdrKdfParameters, kdfBytes)
	writeHdr4(hdrEnd, []byte("\r\n\r\n"))

	rawHdr := hdrBuf.Bytes()
	hdrHash := sha256.Sum256(rawHdr)

	transformed, err := DeriveTransformedKey(compKey, kdfParams)
	if err != nil {
		return err
	}
	defer clear(transformed[:])

	masterHash := sha256.New()
	masterHash.Write(masterSeed)
	masterHash.Write(transformed[:])
	var masterKey [32]byte
	masterHash.Sum(masterKey[:0])
	defer clear(masterKey[:])

	hmacSeed := sha512.New()
	hmacSeed.Write(masterSeed)
	hmacSeed.Write(transformed[:])
	hmacSeed.Write([]byte{0x01})
	var hmacBaseKey [64]byte
	hmacSeed.Sum(hmacBaseKey[:0])
	defer clear(hmacBaseKey[:])

	hdrMAC := computeHeaderHMAC(hmacBaseKey, rawHdr)

	innerStream, err := newInnerStreamCipher(opts.InnerStreamID, innerKey)
	if err != nil {
		return err
	}
	defer innerStream.Zeroize()
	xmlData, bins, err := buildKDBX4XML(db, innerStream)
	if err != nil {
		return err
	}

	var innerBuf bytes.Buffer
	writeInner := func(id byte, data []byte) {
		innerBuf.WriteByte(id)
		_ = binary.Write(&innerBuf, binary.LittleEndian, uint32(len(data)))
		innerBuf.Write(data)
	}
	var isIDBytes [4]byte
	binary.LittleEndian.PutUint32(isIDBytes[:], opts.InnerStreamID)
	writeInner(innerHdrStreamID, isIDBytes[:])
	writeInner(innerHdrKey, innerKey)
	for _, b := range bins {
		rec := make([]byte, 1+len(b.Data))
		if b.Protected {
			rec[0] = 0x01
		}
		copy(rec[1:], b.Data)
		writeInner(innerHdrBinary, rec)
	}
	writeInner(innerHdrEnd, nil)
	innerBuf.Write(xmlData)

	payload := innerBuf.Bytes()
	if opts.Compression {
		payload, err = gzipCompress(payload)
		if err != nil {
			return fmt.Errorf("keepass: compress KDBX 4 payload: %w", err)
		}
	}

	ciphertext, err := outerEncrypt(cipherUUID, masterKey, encIV, payload)
	if err != nil {
		return err
	}

	if _, err := w.Write(rawHdr); err != nil {
		return err
	}
	if _, err := w.Write(hdrHash[:]); err != nil {
		return err
	}
	if _, err := w.Write(hdrMAC[:]); err != nil {
		return err
	}
	return writeHMACBlockStream(w, hmacBaseKey, ciphertext)
}

// SaveFile atomically writes db to path with mode 0600.
func SaveFile(path string, db *Database, creds Credentials, opts SaveOptions) error {
	var buf bytes.Buffer
	if err := Save(&buf, db, creds, opts); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
