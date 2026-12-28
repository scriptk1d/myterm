// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_hash_kdf.go
 * @brief Hashing, HMAC, CRC/Adler checksums, KDFs, and bcrypt password hashing operations.
 */

package cryptolab

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"hash/crc64"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

func init() {
	registerHashAndKDFOps()
}

func digestFormatOptions() []ParamOption {
	return []ParamOption{
		{Value: "hex_lower", Label: "Hex (Lowercase)"},
		{Value: "hex_upper", Label: "Hex (Uppercase)"},
		{Value: "base64", Label: "Base64"},
	}
}

func registerHashAndKDFOps() {
	hashAlgos := []ParamOption{
		{Value: "MD4", Label: "MD4"},
		{Value: "MD5", Label: "MD5"},
		{Value: "RIPEMD-160", Label: "RIPEMD-160"},
		{Value: "SHA-1", Label: "SHA-1"},
		{Value: "SHA-224", Label: "SHA-224"},
		{Value: "SHA-256", Label: "SHA-256"},
		{Value: "SHA-384", Label: "SHA-384"},
		{Value: "SHA-512", Label: "SHA-512"},
		{Value: "SHA-512/256", Label: "SHA-512/256"},
		{Value: "SHA3-224", Label: "SHA3-224"},
		{Value: "SHA3-256", Label: "SHA3-256"},
		{Value: "SHA3-384", Label: "SHA3-384"},
		{Value: "SHA3-512", Label: "SHA3-512"},
		{Value: "Keccak-256", Label: "Keccak-256"},
		{Value: "BLAKE2s-256", Label: "BLAKE2s-256"},
		{Value: "BLAKE2b-256", Label: "BLAKE2b-256"},
		{Value: "BLAKE2b-512", Label: "BLAKE2b-512"},
	}

	Register(OpSpec{
		ID:       "hash_digest",
		Category: CategoryHash,
		Name:     "Hash Digest",
		Summary:  "Compute a cryptographic hash digest (MD4/5, RIPEMD, SHA-1/2/3, Keccak, BLAKE2).",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Algorithm", Kind: ParamSelect, Default: "SHA-256", Options: hashAlgos},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		h, err := newHashByName(p["algorithm"])
		if err != nil {
			return nil, err
		}
		h.Write(input)
		return formatOutputBytes(h.Sum(nil), p["format"]), nil
	})

	Register(OpSpec{
		ID:       "hash_all",
		Category: CategoryHash,
		Name:     "Hash All (Report)",
		Summary:  "Compute all major digests and checksums in a single aligned report.",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		algos := []string{"MD5", "SHA-1", "SHA-256", "SHA-512", "SHA3-256", "Keccak-256", "BLAKE2b-256"}
		var b strings.Builder
		for _, a := range algos {
			h, err := newHashByName(a)
			if err != nil {
				continue
			}
			h.Write(input)
			fmt.Fprintf(&b, "%-14s %x\n", a+":", h.Sum(nil))
		}
		fmt.Fprintf(&b, "%-14s %08x\n", "CRC-32/IEEE:", crc32.ChecksumIEEE(input))
		fmt.Fprintf(&b, "%-14s %04x", "CRC-16/MODBUS:", crc16Modbus(input))
		return []byte(b.String()), nil
	})

	hmacAlgos := []ParamOption{
		{Value: "SHA-256", Label: "SHA-256"},
		{Value: "SHA-512", Label: "SHA-512"},
		{Value: "SHA-384", Label: "SHA-384"},
		{Value: "SHA-1", Label: "SHA-1"},
		{Value: "MD5", Label: "MD5"},
		{Value: "SHA3-256", Label: "SHA3-256"},
		{Value: "BLAKE2b-256", Label: "BLAKE2b-256"},
	}

	Register(OpSpec{
		ID:       "hmac_sign",
		Category: CategoryHash,
		Name:     "HMAC",
		Summary:  "Compute a keyed-hash message authentication code (HMAC).",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Algorithm", Kind: ParamSelect, Default: "SHA-256", Options: hmacAlgos},
			{Key: "key", Label: "Key", Kind: ParamSecret, Default: "", Placeholder: "HMAC secret key"},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		key, err := ParseFormattedBytes(p["key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid key: %w", err)
		}
		algo := p["algorithm"]
		if _, err := newHashByName(algo); err != nil {
			return nil, err
		}
		mac := hmac.New(func() hash.Hash {
			h, _ := newHashByName(algo)
			return h
		}, key)
		mac.Write(input)
		return formatOutputBytes(mac.Sum(nil), p["format"]), nil
	})

	crcAlgos := []ParamOption{
		{Value: "CRC-8", Label: "CRC-8"},
		{Value: "CRC-16/MODBUS", Label: "CRC-16/MODBUS"},
		{Value: "CRC-16/CCITT-FALSE", Label: "CRC-16/CCITT-FALSE"},
		{Value: "CRC-32/IEEE", Label: "CRC-32/IEEE"},
		{Value: "CRC-32C", Label: "CRC-32C (Castagnoli)"},
		{Value: "CRC-64/ECMA", Label: "CRC-64/ECMA"},
		{Value: "Adler-32", Label: "Adler-32"},
	}

	Register(OpSpec{
		ID:       "checksum",
		Category: CategoryHash,
		Name:     "Checksum (CRC / Adler)",
		Summary:  "Compute CRC-8, CRC-16, CRC-32/32C, CRC-64, or Adler-32 checksums.",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Algorithm", Kind: ParamSelect, Default: "CRC-32/IEEE", Options: crcAlgos},
			{Key: "uppercase", Label: "Uppercase", Kind: ParamBool, Default: "false"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		var out string
		switch p["algorithm"] {
		case "CRC-8":
			out = fmt.Sprintf("%02x", crc8SMBus(input))
		case "CRC-16/MODBUS":
			out = fmt.Sprintf("%04x", crc16Modbus(input))
		case "CRC-16/CCITT-FALSE":
			out = fmt.Sprintf("%04x", crc16CCITTFalse(input))
		case "CRC-32/IEEE":
			out = fmt.Sprintf("%08x", crc32.ChecksumIEEE(input))
		case "CRC-32C":
			out = fmt.Sprintf("%08x", crc32.Checksum(input, crc32.MakeTable(crc32.Castagnoli)))
		case "CRC-64/ECMA":
			var buf [8]byte
			binary.BigEndian.PutUint64(buf[:], crc64.Checksum(input, crc64.MakeTable(crc64.ECMA)))
			out = fmt.Sprintf("%x", buf[:])
		case "Adler-32":
			out = fmt.Sprintf("%08x", adler32.Checksum(input))
		default:
			return nil, fmt.Errorf("unsupported checksum algorithm %q", p["algorithm"])
		}
		if paramBool(p, "uppercase", false) {
			out = strings.ToUpper(out)
		}
		return []byte(out), nil
	})

	// KDF & Password Hashing operations.
	Register(OpSpec{
		ID:       "pbkdf2_derive",
		Category: CategoryKDF,
		Name:     "PBKDF2 Derive",
		Summary:  "Derive a key from input password bytes using PBKDF2.",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Hash", Kind: ParamSelect, Default: "SHA-256", Options: []ParamOption{
				{Value: "SHA-256", Label: "SHA-256"},
				{Value: "SHA-512", Label: "SHA-512"},
				{Value: "SHA-1", Label: "SHA-1"},
			}},
			{Key: "salt", Label: "Salt", Kind: ParamText, Default: "salt", Placeholder: "Salt string"},
			{Key: "salt_format", Label: "Salt Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "iterations", Label: "Iterations", Kind: ParamInt, Default: "100000"},
			{Key: "key_len", Label: "Key Length (Bytes)", Kind: ParamInt, Default: "32"},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		salt, err := ParseFormattedBytes(p["salt"], p["salt_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid salt: %w", err)
		}
		iters, err := paramInt(p, "iterations", 100000)
		if err != nil || iters < 1 || iters > 10_000_000 {
			return nil, errors.New("iterations must be between 1 and 10000000")
		}
		keyLen, err := paramInt(p, "key_len", 32)
		if err != nil || keyLen < 1 || keyLen > 1024 {
			return nil, errors.New("key_len must be between 1 and 1024")
		}
		algo := p["algorithm"]
		var hfn func() hash.Hash
		switch algo {
		case "SHA-512":
			hfn = sha512.New
		case "SHA-1":
			hfn = sha1.New
		default:
			hfn = sha256.New
		}
		dk := pbkdf2.Key(input, salt, iters, keyLen, hfn)
		return formatOutputBytes(dk, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "argon2_derive",
		Category: CategoryKDF,
		Name:     "Argon2 Derive",
		Summary:  "Derive a key from input password bytes using Argon2id or Argon2i.",
		Params: []ParamSpec{
			{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "argon2id", Options: []ParamOption{
				{Value: "argon2id", Label: "Argon2id"},
				{Value: "argon2i", Label: "Argon2i"},
			}},
			{Key: "salt", Label: "Salt", Kind: ParamText, Default: "somesalt"},
			{Key: "salt_format", Label: "Salt Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "time", Label: "Time (Passes)", Kind: ParamInt, Default: "1"},
			{Key: "memory_kib", Label: "Memory (KiB)", Kind: ParamInt, Default: "65536"},
			{Key: "threads", Label: "Threads", Kind: ParamInt, Default: "4"},
			{Key: "key_len", Label: "Key Length (Bytes)", Kind: ParamInt, Default: "32"},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		salt, err := ParseFormattedBytes(p["salt"], p["salt_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid salt: %w", err)
		}
		t, _ := paramInt(p, "time", 1)
		mem, _ := paramInt(p, "memory_kib", 65536)
		thr, _ := paramInt(p, "threads", 4)
		klen, _ := paramInt(p, "key_len", 32)
		if t < 1 || t > 100 {
			return nil, errors.New("time must be between 1 and 100")
		}
		if mem < 8 || mem > 512*1024 {
			return nil, errors.New("memory_kib must be between 8 and 524288")
		}
		if thr < 1 || thr > 64 {
			return nil, errors.New("threads must be between 1 and 64")
		}
		if klen < 1 || klen > 1024 {
			return nil, errors.New("key_len must be between 1 and 1024")
		}
		var dk []byte
		if strings.EqualFold(p["variant"], "argon2i") {
			dk = argon2.Key(input, salt, uint32(t), uint32(mem), uint8(thr), uint32(klen))
		} else {
			dk = argon2.IDKey(input, salt, uint32(t), uint32(mem), uint8(thr), uint32(klen))
		}
		return formatOutputBytes(dk, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "scrypt_derive",
		Category: CategoryKDF,
		Name:     "scrypt Derive",
		Summary:  "Derive a key from input password bytes using scrypt.",
		Params: []ParamSpec{
			{Key: "salt", Label: "Salt", Kind: ParamText, Default: "salt"},
			{Key: "salt_format", Label: "Salt Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "n", Label: "N (Power of 2)", Kind: ParamInt, Default: "32768"},
			{Key: "r", Label: "r", Kind: ParamInt, Default: "8"},
			{Key: "p", Label: "p", Kind: ParamInt, Default: "1"},
			{Key: "key_len", Label: "Key Length (Bytes)", Kind: ParamInt, Default: "32"},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		salt, err := ParseFormattedBytes(p["salt"], p["salt_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid salt: %w", err)
		}
		n, err := paramInt(p, "n", 32768)
		if err != nil {
			return nil, fmt.Errorf("invalid scrypt N: %w", err)
		}
		r, err := paramInt(p, "r", 8)
		if err != nil {
			return nil, fmt.Errorf("invalid scrypt r: %w", err)
		}
		pv, err := paramInt(p, "p", 1)
		if err != nil {
			return nil, fmt.Errorf("invalid scrypt p: %w", err)
		}
		klen, err := paramInt(p, "key_len", 32)
		if err != nil {
			return nil, fmt.Errorf("invalid scrypt key_len: %w", err)
		}
		if n < 2 || n > (1<<20) || (n&(n-1)) != 0 {
			return nil, errors.New("scrypt N must be a power of 2 between 2 and 1048576")
		}
		if r < 1 || r > 64 {
			return nil, errors.New("scrypt r must be between 1 and 64")
		}
		if pv < 1 || pv > 16 {
			return nil, errors.New("scrypt p must be between 1 and 16")
		}
		const maxScryptBytes = int64(512 << 20) // 512 MiB memory budget
		if int64(128)*int64(n)*int64(r) > maxScryptBytes || int64(128)*int64(pv)*int64(r) > maxScryptBytes {
			return nil, errors.New("scrypt memory cost (128 * N * r) exceeds 512 MiB safety limit")
		}
		if klen < 1 || klen > 1024 {
			return nil, errors.New("key_len must be between 1 and 1024")
		}
		dk, err := scrypt.Key(input, salt, n, r, pv, klen)
		if err != nil {
			return nil, err
		}
		return formatOutputBytes(dk, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "hkdf_derive",
		Category: CategoryKDF,
		Name:     "HKDF Derive",
		Summary:  "Derive keying material from input IKM using RFC 5869 HKDF.",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Hash", Kind: ParamSelect, Default: "SHA-256", Options: []ParamOption{
				{Value: "SHA-256", Label: "SHA-256"},
				{Value: "SHA-512", Label: "SHA-512"},
			}},
			{Key: "salt", Label: "Salt", Kind: ParamText, Default: ""},
			{Key: "salt_format", Label: "Salt Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
			{Key: "info", Label: "Info", Kind: ParamText, Default: ""},
			{Key: "info_format", Label: "Info Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "key_len", Label: "Key Length (Bytes)", Kind: ParamInt, Default: "32"},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		salt, err := ParseFormattedBytes(p["salt"], p["salt_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid salt: %w", err)
		}
		info, err := ParseFormattedBytes(p["info"], p["info_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid info: %w", err)
		}
		klen, err := paramInt(p, "key_len", 32)
		if err != nil || klen < 1 || klen > 8192 {
			return nil, errors.New("key_len must be between 1 and 8192")
		}
		hfn := sha256.New
		if p["algorithm"] == "SHA-512" {
			hfn = sha512.New
		}
		r := hkdf.New(hfn, input, salt, info)
		dk := make([]byte, klen)
		if _, err := io.ReadFull(r, dk); err != nil {
			return nil, err
		}
		return formatOutputBytes(dk, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "bcrypt_hash",
		Category: CategoryKDF,
		Name:     "bcrypt Hash",
		Summary:  "Hash an input password using bcrypt with configurable cost (4..14).",
		Params: []ParamSpec{
			{Key: "cost", Label: "Cost (4-14)", Kind: ParamInt, Default: "10"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		cost, err := paramInt(p, "cost", 10)
		if err != nil || cost < 4 || cost > 14 {
			return nil, errors.New("bcrypt cost must be between 4 and 14")
		}
		return bcrypt.GenerateFromPassword(input, cost)
	})

	Register(OpSpec{
		ID:       "bcrypt_verify",
		Category: CategoryKDF,
		Name:     "bcrypt Verify",
		Summary:  "Verify input password bytes against a bcrypt hash string.",
		Params: []ParamSpec{
			{Key: "hash", Label: "bcrypt Hash", Kind: ParamText, Default: "", Placeholder: "$2a$10$..."},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		h := strings.TrimSpace(p["hash"])
		if h == "" {
			return nil, errors.New("bcrypt hash parameter is required")
		}
		err := bcrypt.CompareHashAndPassword([]byte(h), input)
		if err == nil {
			return []byte("MATCH: password matches bcrypt hash"), nil
		}
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return []byte("MISMATCH: password does not match bcrypt hash"), nil
		}
		return nil, err
	})
}

func newHashByName(name string) (hash.Hash, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "MD4":
		return md4.New(), nil
	case "MD5":
		return md5.New(), nil
	case "RIPEMD-160", "RIPEMD160":
		return ripemd160.New(), nil
	case "SHA-1", "SHA1":
		return sha1.New(), nil
	case "SHA-224", "SHA224":
		return sha256.New224(), nil
	case "SHA-256", "SHA256":
		return sha256.New(), nil
	case "SHA-384", "SHA384":
		return sha512.New384(), nil
	case "SHA-512", "SHA512":
		return sha512.New(), nil
	case "SHA-512/256", "SHA512/256":
		return sha512.New512_256(), nil
	case "SHA3-224":
		return sha3.New224(), nil
	case "SHA3-256":
		return sha3.New256(), nil
	case "SHA3-384":
		return sha3.New384(), nil
	case "SHA3-512":
		return sha3.New512(), nil
	case "KECCAK-256", "KECCAK256":
		return sha3.NewLegacyKeccak256(), nil
	case "BLAKE2S-256":
		return blake2s.New256(nil)
	case "BLAKE2B-256":
		return blake2b.New256(nil)
	case "BLAKE2B-512":
		return blake2b.New512(nil)
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %q", name)
	}
}

func crc8SMBus(data []byte) byte {
	var crc byte
	for _, b := range data {
		crc ^= b
		for i := 0; i < 8; i++ {
			if (crc & 0x80) != 0 {
				crc = (crc << 1) ^ 0x07
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func crc16Modbus(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if (crc & 0x0001) != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

func crc16CCITTFalse(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if (crc & 0x8000) != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}
