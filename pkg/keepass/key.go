/**
 * @file key.go
 * @brief KeePass composite key derivation, keyfile parser, VariantDictionary codec, and KDF runners.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Official KeePass KDF UUIDs.
var (
	KDFUUIDArgon2d  = UUID{0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c}
	KDFUUIDArgon2id = UUID{0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6}
	KDFUUIDAES      = UUID{0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea}
)

// Credentials holds authentication material for opening or saving a KDBX database.
type Credentials struct {
	Password    string
	HasPassword bool
	KeyFileData []byte
}

// NewPasswordCredentials constructs password-only credentials, supporting an empty password.
func NewPasswordCredentials(password string) Credentials {
	return Credentials{Password: password, HasPassword: true}
}

// NewKeyFileCredentials constructs keyfile-only credentials without a password component.
func NewKeyFileCredentials(keyFileData []byte) Credentials {
	return Credentials{KeyFileData: append([]byte(nil), keyFileData...)}
}

// NewCompositeCredentials constructs password + keyfile credentials.
func NewCompositeCredentials(password string, keyFileData []byte) Credentials {
	return Credentials{
		Password:    password,
		HasPassword: true,
		KeyFileData: append([]byte(nil), keyFileData...),
	}
}

// CompositeKey derives the 32-byte KeePass composite key from a password and optional keyfile.
// If password is empty and keyFileBytes is empty, the empty-password component is included.
func CompositeKey(password string, keyFileBytes []byte) ([32]byte, error) {
	if password == "" && len(keyFileBytes) == 0 {
		return DeriveCompositeKey(Credentials{Password: "", HasPassword: true})
	}
	return DeriveCompositeKey(Credentials{
		Password:    password,
		HasPassword: password != "",
		KeyFileData: keyFileBytes,
	})
}

// DeriveCompositeKey computes the 32-byte composite key from explicit Credentials.
func DeriveCompositeKey(creds Credentials) ([32]byte, error) {
	if !creds.HasPassword && len(creds.KeyFileData) == 0 {
		return [32]byte{}, errors.New("keepass: at least a password or keyfile is required")
	}

	h := sha256.New()
	if creds.HasPassword {
		pwHash := sha256.Sum256([]byte(creds.Password))
		h.Write(pwHash[:])
	}
	if len(creds.KeyFileData) > 0 {
		kfKey, err := ParseKeyFile(creds.KeyFileData)
		if err != nil {
			return [32]byte{}, err
		}
		h.Write(kfKey)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

type xmlKeyFile struct {
	Meta struct {
		Version string `xml:"Version"`
	} `xml:"Meta"`
	Key struct {
		Data struct {
			Hash  string `xml:"Hash,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"Key"`
}

// ParseKeyFile parses a KeePass keyfile into its 32-byte key component.
// Supported formats: XML v2.0 (hex with Hash attr), XML v1.0 (base64),
// raw 32-byte binary, 64-byte ASCII hex, and SHA-256 fallback for arbitrary files.
func ParseKeyFile(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("keepass: keyfile is empty")
	}

	trimmed := bytes.TrimSpace(data)
	// Strip UTF-8 BOM if present.
	trimmed = bytes.TrimPrefix(trimmed, []byte{0xef, 0xbb, 0xbf})

	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.Contains(trimmed, []byte("<KeyFile>")) {
		var kf xmlKeyFile
		if err := xml.Unmarshal(trimmed, &kf); err == nil {
			ver := strings.TrimSpace(kf.Meta.Version)
			rawVal := stripWhitespace(kf.Key.Data.Value)
			if strings.HasPrefix(ver, "2.") {
				decoded, err := hex.DecodeString(rawVal)
				if err != nil {
					return nil, fmt.Errorf("keepass: invalid XML v2.0 keyfile hex data: %w", err)
				}
				if hashAttr := strings.TrimSpace(kf.Key.Data.Hash); hashAttr != "" {
					sum := sha256.Sum256(decoded)
					wantHex := strings.ToUpper(hex.EncodeToString(sum[:4]))
					if !strings.EqualFold(hashAttr, wantHex) {
						return nil, errors.New("keepass: XML v2.0 keyfile hash mismatch")
					}
				}
				return decoded, nil
			}
			if rawVal != "" {
				decoded, err := base64.StdEncoding.DecodeString(rawVal)
				if err != nil {
					return nil, fmt.Errorf("keepass: invalid XML v1.0 keyfile base64 data: %w", err)
				}
				if len(decoded) != 32 {
					sum := sha256.Sum256(decoded)
					return sum[:], nil
				}
				return decoded, nil
			}
		}
	}

	if len(data) == 32 {
		return append([]byte(nil), data...), nil
	}

	if len(trimmed) == 64 {
		if decoded, err := hex.DecodeString(string(trimmed)); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}

	sum := sha256.Sum256(data)
	return sum[:], nil
}

func stripWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// VariantDictionary represents the KDBX 4 VariantDictionary (version 0x0100).
type VariantDictionary map[string]any

const (
	variantDictVersion uint16 = 0x0100

	vdTypeUInt32    byte = 0x04
	vdTypeUInt64    byte = 0x05
	vdTypeBool      byte = 0x08
	vdTypeInt32     byte = 0x0c
	vdTypeInt64     byte = 0x0d
	vdTypeString    byte = 0x18
	vdTypeByteArray byte = 0x42
)

func decodeVariantDictionary(data []byte) (VariantDictionary, error) {
	r := bytes.NewReader(data)
	var ver uint16
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil {
		return nil, fmt.Errorf("keepass: read variant dictionary version: %w", err)
	}
	if ver != variantDictVersion {
		return nil, fmt.Errorf("keepass: unsupported variant dictionary version 0x%04x", ver)
	}

	dict := make(VariantDictionary)
	for {
		t, err := r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("keepass: read variant dictionary entry type: %w", err)
		}
		if t == 0 {
			break
		}
		const (
			maxVDKeyBytes = 4096
			maxVDValBytes = 16 << 20
		)
		var keyLen uint32
		if err := binary.Read(r, binary.LittleEndian, &keyLen); err != nil {
			return nil, fmt.Errorf("keepass: read variant dictionary key length: %w", err)
		}
		if keyLen > maxVDKeyBytes {
			return nil, fmt.Errorf("keepass: variant dictionary key length %d exceeds %d bytes", keyLen, maxVDKeyBytes)
		}
		keyBytes := make([]byte, keyLen)
		if _, err := io.ReadFull(r, keyBytes); err != nil {
			return nil, fmt.Errorf("keepass: read variant dictionary key: %w", err)
		}
		var valLen uint32
		if err := binary.Read(r, binary.LittleEndian, &valLen); err != nil {
			return nil, fmt.Errorf("keepass: read variant dictionary value length: %w", err)
		}
		if valLen > maxVDValBytes {
			return nil, fmt.Errorf("keepass: variant dictionary value length %d exceeds %d bytes", valLen, maxVDValBytes)
		}
		valBytes := make([]byte, valLen)
		if _, err := io.ReadFull(r, valBytes); err != nil {
			return nil, fmt.Errorf("keepass: read variant dictionary value: %w", err)
		}

		key := string(keyBytes)
		switch t {
		case vdTypeUInt32:
			if len(valBytes) != 4 {
				return nil, fmt.Errorf("keepass: invalid uint32 length for %q", key)
			}
			dict[key] = binary.LittleEndian.Uint32(valBytes)
		case vdTypeUInt64:
			if len(valBytes) != 8 {
				return nil, fmt.Errorf("keepass: invalid uint64 length for %q", key)
			}
			dict[key] = binary.LittleEndian.Uint64(valBytes)
		case vdTypeBool:
			if len(valBytes) != 1 {
				return nil, fmt.Errorf("keepass: invalid bool length for %q", key)
			}
			dict[key] = valBytes[0] != 0
		case vdTypeInt32:
			if len(valBytes) != 4 {
				return nil, fmt.Errorf("keepass: invalid int32 length for %q", key)
			}
			dict[key] = int32(binary.LittleEndian.Uint32(valBytes))
		case vdTypeInt64:
			if len(valBytes) != 8 {
				return nil, fmt.Errorf("keepass: invalid int64 length for %q", key)
			}
			dict[key] = int64(binary.LittleEndian.Uint64(valBytes))
		case vdTypeString:
			dict[key] = string(valBytes)
		case vdTypeByteArray:
			dict[key] = valBytes
		default:
			dict[key] = valBytes
		}
	}
	return dict, nil
}

func encodeVariantDictionary(dict VariantDictionary, keyOrder []string) ([]byte, error) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, variantDictVersion)

	seen := make(map[string]bool, len(dict))
	writeItem := func(k string, v any) error {
		var t byte
		var valBytes []byte
		switch tv := v.(type) {
		case uint32:
			t = vdTypeUInt32
			valBytes = make([]byte, 4)
			binary.LittleEndian.PutUint32(valBytes, tv)
		case uint64:
			t = vdTypeUInt64
			valBytes = make([]byte, 8)
			binary.LittleEndian.PutUint64(valBytes, tv)
		case bool:
			t = vdTypeBool
			if tv {
				valBytes = []byte{1}
			} else {
				valBytes = []byte{0}
			}
		case int32:
			t = vdTypeInt32
			valBytes = make([]byte, 4)
			binary.LittleEndian.PutUint32(valBytes, uint32(tv))
		case int64:
			t = vdTypeInt64
			valBytes = make([]byte, 8)
			binary.LittleEndian.PutUint64(valBytes, uint64(tv))
		case string:
			t = vdTypeString
			valBytes = []byte(tv)
		case []byte:
			t = vdTypeByteArray
			valBytes = tv
		default:
			return fmt.Errorf("keepass: unsupported variant dictionary value type %T for %q", v, k)
		}
		buf.WriteByte(t)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(k)))
		buf.WriteString(k)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(valBytes)))
		buf.Write(valBytes)
		return nil
	}

	for _, k := range keyOrder {
		if v, ok := dict[k]; ok {
			if err := writeItem(k, v); err != nil {
				return nil, err
			}
			seen[k] = true
		}
	}
	for k, v := range dict {
		if seen[k] {
			continue
		}
		if err := writeItem(k, v); err != nil {
			return nil, err
		}
	}
	buf.WriteByte(0)
	return buf.Bytes(), nil
}

// DeriveTransformedKey transforms a 32-byte composite key using the KDF specified in params.
func DeriveTransformedKey(compositeKey [32]byte, params VariantDictionary) ([32]byte, error) {
	uuidBytes, ok := params["$UUID"].([]byte)
	if !ok || len(uuidBytes) != 16 {
		return [32]byte{}, errors.New("keepass: missing or invalid KDF $UUID parameter")
	}
	var kdfID UUID
	copy(kdfID[:], uuidBytes)

	switch kdfID {
	case KDFUUIDArgon2d, KDFUUIDArgon2id:
		mode := argon2d
		if kdfID == KDFUUIDArgon2id {
			mode = argon2id
		}
		salt, ok := params["S"].([]byte)
		if !ok || len(salt) == 0 {
			return [32]byte{}, errors.New("keepass: missing Argon2 salt parameter S")
		}
		const (
			maxArgon2MemoryBytes = uint64(1 << 30) // 1 GiB upper bound
			maxArgon2Iterations  = uint64(100)
			maxAESKDFRounds      = uint64(100_000_000)
		)
		memBytes, ok := asUint64(params["M"])
		if !ok || memBytes < 1024 || memBytes > maxArgon2MemoryBytes || (memBytes/1024) > uint64(^uint32(0)) {
			return [32]byte{}, errors.New("keepass: missing or out-of-bounds Argon2 memory parameter M")
		}
		iters, ok := asUint64(params["I"])
		if !ok || iters == 0 || iters > maxArgon2Iterations || iters > uint64(^uint32(0)) {
			return [32]byte{}, errors.New("keepass: missing or out-of-bounds Argon2 iterations parameter I")
		}
		par, ok := asUint32(params["P"])
		if !ok || par == 0 || par > 64 {
			return [32]byte{}, errors.New("keepass: missing or invalid Argon2 parallelism parameter P")
		}
		ver := argon2Version13
		if v, exists := params["V"]; exists {
			vu, ok := asUint32(v)
			if !ok {
				return [32]byte{}, errors.New("keepass: invalid Argon2 version parameter V")
			}
			ver = vu
		}
		var secret, aad []byte
		if k, ok := params["K"].([]byte); ok {
			secret = k
		}
		if a, ok := params["A"].([]byte); ok {
			aad = a
		}
		memKiB := uint32(memBytes / 1024)
		raw, err := deriveArgon2Key(mode, ver, compositeKey[:], salt, secret, aad, uint32(iters), memKiB, uint8(par), 32)
		if err != nil {
			return [32]byte{}, err
		}
		var out [32]byte
		copy(out[:], raw)
		clear(raw)
		return out, nil

	case KDFUUIDAES:
		const maxAESKDFRounds = uint64(100_000_000)
		seed, ok := params["S"].([]byte)
		if !ok || len(seed) != 32 {
			return [32]byte{}, errors.New("keepass: missing or invalid AES-KDF seed parameter S")
		}
		rounds, ok := asUint64(params["R"])
		if !ok || rounds == 0 || rounds > maxAESKDFRounds {
			return [32]byte{}, errors.New("keepass: missing or out-of-bounds AES-KDF rounds parameter R")
		}
		return deriveAESKDF(compositeKey, seed, rounds)

	default:
		return [32]byte{}, fmt.Errorf("keepass: unsupported KDF UUID %s", kdfID.String())
	}
}

// deriveAESKDF runs the official KeePass AES-256-ECB key transformation for `rounds` iterations,
// followed by SHA-256 of the 32-byte result.
func deriveAESKDF(compositeKey [32]byte, seed []byte, rounds uint64) ([32]byte, error) {
	if len(seed) != 32 {
		return [32]byte{}, errors.New("keepass: AES-KDF seed must be 32 bytes")
	}
	if rounds == 0 || rounds > 100_000_000 {
		return [32]byte{}, errors.New("keepass: AES-KDF rounds out of bounds")
	}
	blk, err := aes.NewCipher(seed)
	if err != nil {
		return [32]byte{}, fmt.Errorf("keepass: AES-KDF cipher init: %w", err)
	}
	var transformed [32]byte
	copy(transformed[:], compositeKey[:])
	for i := uint64(0); i < rounds; i++ {
		blk.Encrypt(transformed[:16], transformed[:16])
		blk.Encrypt(transformed[16:], transformed[16:])
	}
	return sha256.Sum256(transformed[:]), nil
}

func asUint64(v any) (uint64, bool) {
	switch tv := v.(type) {
	case uint64:
		return tv, true
	case uint32:
		return uint64(tv), true
	case int64:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	case int32:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	default:
		return 0, false
	}
}

func asUint32(v any) (uint32, bool) {
	u, ok := asUint64(v)
	if !ok || u > 0xFFFFFFFF {
		return 0, false
	}
	return uint32(u), true
}
