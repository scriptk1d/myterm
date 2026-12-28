// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_symmetric.go
 * @brief Symmetric block ciphers, AEADs, stream ciphers, XOR, and classical substitution operations
 *        with strict cryptographic mode separation (ECB has no IV; GCM/CTR/CFB/OFB have no block padding;
 *        NIST SP 800-38D arbitrary-length GCM IVs via GHASH; and explicit Empty-IV semantics:
 *        Zero/Null IV 0x00*N vs. CSPRNG Random-Prefix [IV||CT] vs. Strict error).
 */

package cryptolab

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rc4"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/salsa20"
	"golang.org/x/crypto/twofish"
	"golang.org/x/crypto/xtea"
)

func init() {
	registerSymmetricOps()
}

func byteFormatOptions() []ParamOption {
	return []ParamOption{
		{Value: "utf8", Label: "UTF-8"},
		{Value: "hex", Label: "Hex"},
		{Value: "base64", Label: "Base64"},
		{Value: "latin1", Label: "Latin-1"},
	}
}

func paddingOptions() []ParamOption {
	return []ParamOption{
		{Value: "pkcs7", Label: "PKCS#7"},
		{Value: "zero", Label: "Zero"},
		{Value: "iso7816", Label: "ISO 7816-4"},
		{Value: "none", Label: "None"},
	}
}

func emptyIVPolicyOptions() []ParamOption {
	return []ParamOption{
		{Value: "zero", Label: "All-Zero Null IV (0x00 * N)"},
		{Value: "random_prefix", Label: "Random IV + Prefix [IV || Ciphertext]"},
		{Value: "strict", Label: "Strict (Require Explicit IV)"},
	}
}

func resolveEmptyIVPolicy(p map[string]string) string {
	if raw, ok := p["empty_iv"]; ok && strings.TrimSpace(raw) != "" {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "zero", "null", "all_zero":
			return "zero"
		case "strict", "error", "require":
			return "strict"
		default:
			return "random_prefix"
		}
	}
	if legacy, ok := p["auto_iv"]; ok && strings.TrimSpace(legacy) != "" {
		if strings.EqualFold(strings.TrimSpace(legacy), "false") || legacy == "0" {
			return "strict"
		}
		return "random_prefix"
	}
	return "random_prefix"
}

func registerSymmetricOps() {
	aesModes := []ParamOption{
		{Value: "GCM", Label: "GCM (AEAD)"},
		{Value: "CBC", Label: "CBC"},
		{Value: "CTR", Label: "CTR"},
		{Value: "CFB", Label: "CFB"},
		{Value: "OFB", Label: "OFB"},
		{Value: "ECB", Label: "ECB (No IV)"},
	}
	gcmLayouts := []ParamOption{
		{Value: "nonce+ct+tag", Label: "Nonce + Ciphertext + Tag"},
		{Value: "ct+tag", Label: "Ciphertext + Tag"},
		{Value: "detached", Label: "Ciphertext Only (Detached Tag)"},
	}

	ivModes := map[string][]string{"mode": {"GCM", "CBC", "CTR", "CFB", "OFB"}}
	padModes := map[string][]string{"mode": {"CBC", "ECB"}}
	gcmOnly := map[string][]string{"mode": {"GCM"}}

	aesParams := []ParamSpec{
		{Key: "mode", Label: "Mode", Kind: ParamSelect, Default: "GCM", Options: aesModes},
		{Key: "key", Label: "Key", Kind: ParamSecret, Default: "", Placeholder: "16, 24, or 32 bytes (AES-128/192/256)"},
		{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
		{Key: "iv", Label: "IV / Nonce", Kind: ParamText, Default: "", Placeholder: "12B+ for GCM, 16B for CBC/CTR/CFB/OFB (empty uses policy below)", ShowWhen: ivModes},
		{Key: "iv_format", Label: "IV Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions(), ShowWhen: ivModes},
		{Key: "empty_iv", Label: "When IV Empty", Kind: ParamSelect, Default: "random_prefix", Options: emptyIVPolicyOptions(), ShowWhen: ivModes},
		{Key: "aad", Label: "AAD (GCM)", Kind: ParamText, Default: "", Placeholder: "Optional associated data", ShowWhen: gcmOnly},
		{Key: "aad_format", Label: "AAD Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions(), ShowWhen: gcmOnly},
		{Key: "padding", Label: "Padding", Kind: ParamSelect, Default: "pkcs7", Options: paddingOptions(), ShowWhen: padModes},
		{Key: "gcm_layout", Label: "GCM Output Layout", Kind: ParamSelect, Default: "ct+tag", Options: gcmLayouts, ShowWhen: gcmOnly},
	}

	Register(OpSpec{
		ID:               "aes_encrypt",
		Category:         CategorySymmetric,
		Name:             "AES Encrypt",
		Summary:          "Encrypt bytes with AES-128/192/256 (GCM, CBC, CTR, CFB, OFB, ECB).",
		ReversiblePairID: "aes_decrypt",
		Params:           aesParams,
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return aesRun(input, p, true)
	})

	Register(OpSpec{
		ID:               "aes_decrypt",
		Category:         CategorySymmetric,
		Name:             "AES Decrypt",
		Summary:          "Decrypt bytes with AES-128/192/256 (GCM, CBC, CTR, CFB, OFB, ECB).",
		ReversiblePairID: "aes_encrypt",
		Params:           aesParams,
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return aesRun(input, p, false)
	})

	chachaVariants := []ParamOption{
		{Value: "chacha20poly1305", Label: "ChaCha20-Poly1305 (12B Nonce)"},
		{Value: "xchacha20poly1305", Label: "XChaCha20-Poly1305 (24B Nonce)"},
	}
	chachaParams := []ParamSpec{
		{Key: "variant", Label: "Variant", Kind: ParamSelect, Default: "chacha20poly1305", Options: chachaVariants},
		{Key: "key", Label: "Key (32B)", Kind: ParamSecret, Default: "", Placeholder: "32-byte key"},
		{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
		{Key: "nonce", Label: "Nonce", Kind: ParamText, Default: "", Placeholder: "12B or 24B nonce (empty uses policy below)"},
		{Key: "nonce_format", Label: "Nonce Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
		{Key: "empty_iv", Label: "When Nonce Empty", Kind: ParamSelect, Default: "random_prefix", Options: emptyIVPolicyOptions()},
		{Key: "aad", Label: "AAD", Kind: ParamText, Default: "", Placeholder: "Optional associated data"},
		{Key: "aad_format", Label: "AAD Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
		{Key: "prepend_nonce", Label: "Prepend Nonce", Kind: ParamBool, Default: "false"},
	}

	Register(OpSpec{
		ID:               "chacha20poly1305_encrypt",
		Category:         CategorySymmetric,
		Name:             "ChaCha20-Poly1305 Encrypt",
		Summary:          "Authenticated encryption with ChaCha20-Poly1305 or XChaCha20-Poly1305.",
		ReversiblePairID: "chacha20poly1305_decrypt",
		Params:           chachaParams,
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return chachaAEADRun(input, p, true)
	})

	Register(OpSpec{
		ID:               "chacha20poly1305_decrypt",
		Category:         CategorySymmetric,
		Name:             "ChaCha20-Poly1305 Decrypt",
		Summary:          "Authenticated decryption with ChaCha20-Poly1305 or XChaCha20-Poly1305.",
		ReversiblePairID: "chacha20poly1305_encrypt",
		Params:           chachaParams,
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return chachaAEADRun(input, p, false)
	})

	Register(OpSpec{
		ID:               "chacha20_stream",
		Category:         CategorySymmetric,
		Name:             "ChaCha20 Stream Cipher",
		Summary:          "Raw ChaCha20/XChaCha20 XOR stream cipher (32B key, 12B or 24B nonce).",
		ReversiblePairID: "chacha20_stream",
		Params: []ParamSpec{
			{Key: "key", Label: "Key (32B)", Kind: ParamSecret, Default: ""},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
			{Key: "nonce", Label: "Nonce (12B/24B)", Kind: ParamText, Default: "", Placeholder: "12B or 24B (empty = 12B zero nonce)"},
			{Key: "nonce_format", Label: "Nonce Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
			{Key: "counter", Label: "Initial Counter", Kind: ParamInt, Default: "0"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		key, err := ParseFormattedBytes(p["key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid key: %w", err)
		}
		if len(key) != chacha20.KeySize {
			return nil, fmt.Errorf("chacha20 key must be %d bytes, got %d", chacha20.KeySize, len(key))
		}
		nonce, err := ParseFormattedBytes(p["nonce"], p["nonce_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid nonce: %w", err)
		}
		if len(nonce) == 0 {
			if strings.EqualFold(strings.TrimSpace(p["empty_iv"]), "zero") {
				nonce = make([]byte, chacha20.NonceSize)
			} else {
				return nil, fmt.Errorf("chacha20 nonce is empty (provide %d-byte nonce or explicitly set empty_iv=zero)", chacha20.NonceSize)
			}
		}
		c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
		if err != nil {
			return nil, err
		}
		ctr, err := paramInt(p, "counter", 0)
		if err != nil {
			return nil, err
		}
		if ctr > 0 {
			c.SetCounter(uint32(ctr))
		}
		out := make([]byte, len(input))
		c.XORKeyStream(out, input)
		return out, nil
	})

	classicBlockModes := []ParamOption{
		{Value: "CBC", Label: "CBC"},
		{Value: "ECB", Label: "ECB (No IV)"},
		{Value: "CTR", Label: "CTR"},
	}

	classicIVModes := map[string][]string{"mode": {"CBC", "CTR"}}
	classicPadModes := map[string][]string{"mode": {"CBC", "ECB"}}

	makeBlockParams := func(keyHint, ivHint string) []ParamSpec {
		return []ParamSpec{
			{Key: "mode", Label: "Mode", Kind: ParamSelect, Default: "CBC", Options: classicBlockModes},
			{Key: "key", Label: "Key", Kind: ParamSecret, Default: "", Placeholder: keyHint},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
			{Key: "iv", Label: "IV", Kind: ParamText, Default: "", Placeholder: ivHint + " (empty uses policy below)", ShowWhen: classicIVModes},
			{Key: "iv_format", Label: "IV Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions(), ShowWhen: classicIVModes},
			{Key: "empty_iv", Label: "When IV Empty", Kind: ParamSelect, Default: "random_prefix", Options: emptyIVPolicyOptions(), ShowWhen: classicIVModes},
			{Key: "padding", Label: "Padding", Kind: ParamSelect, Default: "pkcs7", Options: paddingOptions(), ShowWhen: classicPadModes},
		}
	}

	registerBlockPair := func(encID, decID, name, keyHint, ivHint string, newCipher func([]byte) (cipher.Block, error)) {
		params := makeBlockParams(keyHint, ivHint)
		Register(OpSpec{
			ID:               encID,
			Category:         CategorySymmetric,
			Name:             name + " Encrypt",
			Summary:          fmt.Sprintf("Encrypt bytes using %s (CBC, ECB, CTR).", name),
			ReversiblePairID: decID,
			Params:           params,
		}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
			return genericBlockRun(input, p, true, newCipher)
		})
		Register(OpSpec{
			ID:               decID,
			Category:         CategorySymmetric,
			Name:             name + " Decrypt",
			Summary:          fmt.Sprintf("Decrypt bytes using %s (CBC, ECB, CTR).", name),
			ReversiblePairID: encID,
			Params:           params,
		}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
			return genericBlockRun(input, p, false, newCipher)
		})
	}

	registerBlockPair("des_encrypt", "des_decrypt", "DES", "8 bytes", "8 bytes", des.NewCipher)
	registerBlockPair("triple_des_encrypt", "triple_des_decrypt", "3DES", "24 bytes", "8 bytes", des.NewTripleDESCipher)
	registerBlockPair("blowfish_encrypt", "blowfish_decrypt", "Blowfish", "1-56 bytes", "8 bytes", func(k []byte) (cipher.Block, error) { return blowfish.NewCipher(k) })
	registerBlockPair("twofish_encrypt", "twofish_decrypt", "Twofish", "16, 24, or 32 bytes", "16 bytes", func(k []byte) (cipher.Block, error) { return twofish.NewCipher(k) })
	registerBlockPair("cast5_encrypt", "cast5_decrypt", "CAST5", "16 bytes", "8 bytes", func(k []byte) (cipher.Block, error) { return cast5.NewCipher(k) })
	registerBlockPair("xtea_encrypt", "xtea_decrypt", "XTEA", "16 bytes", "8 bytes", func(k []byte) (cipher.Block, error) { return xtea.NewCipher(k) })

	Register(OpSpec{
		ID:               "rc4_stream",
		Category:         CategorySymmetric,
		Name:             "RC4 Stream Cipher",
		Summary:          "Encrypt or decrypt bytes using RC4 (stream cipher without IV/Nonce).",
		ReversiblePairID: "rc4_stream",
		Params: []ParamSpec{
			{Key: "key", Label: "Key", Kind: ParamSecret, Default: "", Placeholder: "1-256 bytes"},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		key, err := ParseFormattedBytes(p["key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid key: %w", err)
		}
		c, err := rc4.NewCipher(key)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(input))
		c.XORKeyStream(out, input)
		return out, nil
	})

	Register(OpSpec{
		ID:               "salsa20_stream",
		Category:         CategorySymmetric,
		Name:             "Salsa20 Stream Cipher",
		Summary:          "Encrypt or decrypt bytes using Salsa20 (32B key, 8B or 24B nonce).",
		ReversiblePairID: "salsa20_stream",
		Params: []ParamSpec{
			{Key: "key", Label: "Key (32B)", Kind: ParamSecret, Default: ""},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
			{Key: "nonce", Label: "Nonce (8B/24B)", Kind: ParamText, Default: "", Placeholder: "8B or 24B (empty = 8B zero nonce)"},
			{Key: "nonce_format", Label: "Nonce Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		key, err := ParseFormattedBytes(p["key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid key: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("salsa20 key must be 32 bytes, got %d", len(key))
		}
		nonce, err := ParseFormattedBytes(p["nonce"], p["nonce_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid nonce: %w", err)
		}
		if len(nonce) == 0 {
			if strings.EqualFold(strings.TrimSpace(p["empty_iv"]), "zero") {
				nonce = make([]byte, 8)
			} else {
				return nil, errors.New("salsa20 nonce is empty (provide 8/24-byte nonce or explicitly set empty_iv=zero)")
			}
		}
		if len(nonce) != 8 && len(nonce) != 24 {
			return nil, fmt.Errorf("salsa20 nonce must be 8 or 24 bytes, got %d", len(nonce))
		}
		var k [32]byte
		copy(k[:], key)
		out := make([]byte, len(input))
		salsa20.XORKeyStream(out, input, nonce, &k)
		return out, nil
	})

	Register(OpSpec{
		ID:               "xor_cipher",
		Category:         CategorySymmetric,
		Name:             "XOR Cipher",
		Summary:          "Apply repeating multi-byte XOR key to input bytes.",
		ReversiblePairID: "xor_cipher",
		Params: []ParamSpec{
			{Key: "key", Label: "Key", Kind: ParamText, Default: "", Placeholder: "Key bytes"},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "utf8", Options: byteFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		key, err := ParseFormattedBytes(p["key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid key: %w", err)
		}
		if len(key) == 0 {
			return nil, errors.New("xor key cannot be empty")
		}
		out := make([]byte, len(input))
		for i, b := range input {
			out[i] = b ^ key[i%len(key)]
		}
		return out, nil
	})

	Register(OpSpec{
		ID:       "xor_bruteforce",
		Category: CategorySymmetric,
		Name:     "XOR Brute Force (1-Byte)",
		Summary:  "Test all 256 single-byte XOR keys and return the top printable candidates.",
		Params: []ParamSpec{
			{Key: "top_n", Label: "Top Candidates", Kind: ParamInt, Default: "5"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		if len(input) == 0 {
			return []byte{}, nil
		}
		topN, err := paramInt(p, "top_n", 5)
		if err != nil || topN < 1 {
			topN = 5
		}
		if topN > 256 {
			topN = 256
		}
		type cand struct {
			key     byte
			score   float64
			preview string
		}
		cands := make([]cand, 256)
		buf := make([]byte, len(input))
		for k := 0; k < 256; k++ {
			var score float64
			for i, b := range input {
				c := b ^ byte(k)
				buf[i] = c
				switch {
				case c == ' ':
					score += 4.0
				case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
					score += 3.0
				case c >= '0' && c <= '9':
					score += 1.5
				case c >= 0x20 && c <= 0x7e:
					score += 0.5
				case c == '\n' || c == '\r' || c == '\t':
					score += 1.0
				default:
					score -= 4.0
				}
			}
			preview := makePreview(buf, 80)
			preview = strings.ReplaceAll(preview, "\n", "\\n")
			cands[k] = cand{key: byte(k), score: score, preview: preview}
		}
		sort.Slice(cands, func(i, j int) bool {
			return cands[i].score > cands[j].score
		})
		var b strings.Builder
		for i := 0; i < topN; i++ {
			c := cands[i]
			fmt.Fprintf(&b, "0x%02x (score=%.1f): %s\n", c.key, c.score, c.preview)
		}
		return []byte(strings.TrimRight(b.String(), "\n")), nil
	})

	Register(OpSpec{
		ID:               "rot_caesar",
		Category:         CategorySymmetric,
		Name:             "ROT13 / Caesar / ROT47",
		Summary:          "Rotate ASCII letters (ROT13 or shift 1..25) or printable ASCII (ROT47).",
		ReversiblePairID: "rot_caesar",
		Params: []ParamSpec{
			{Key: "mode", Label: "Variant", Kind: ParamSelect, Default: "rot13", Options: []ParamOption{
				{Value: "rot13", Label: "ROT13"},
				{Value: "caesar", Label: "Caesar Shift"},
				{Value: "rot47", Label: "ROT47"},
			}},
			{Key: "shift", Label: "Shift (Caesar)", Kind: ParamInt, Default: "13"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		mode := p["mode"]
		out := make([]byte, len(input))
		switch mode {
		case "rot47":
			for i, b := range input {
				if b >= 33 && b <= 126 {
					out[i] = 33 + ((b - 33 + 47) % 94)
				} else {
					out[i] = b
				}
			}
		default:
			shift := 13
			if mode == "caesar" {
				s, err := paramInt(p, "shift", 13)
				if err != nil {
					return nil, err
				}
				shift = ((s % 26) + 26) % 26
			}
			for i, b := range input {
				switch {
				case b >= 'a' && b <= 'z':
					out[i] = 'a' + byte((int(b-'a')+shift)%26)
				case b >= 'A' && b <= 'Z':
					out[i] = 'A' + byte((int(b-'A')+shift)%26)
				default:
					out[i] = b
				}
			}
		}
		return out, nil
	})
}

func newAESGCMForNonceLen(block cipher.Block, nonceLen int) (cipher.AEAD, error) {
	if nonceLen <= 0 || nonceLen == 12 {
		return cipher.NewGCM(block)
	}
	// NIST SP 800-38D Section 5.2.1.1 allows arbitrary positive IV bit lengths (e.g. 16-byte / 128-bit IVs),
	// deriving J0 via GHASH_H(IV || 0^s || [len(IV)_bits]_64).
	return cipher.NewGCMWithNonceSize(block, nonceLen)
}

func aesRun(input []byte, p map[string]string, encrypt bool) ([]byte, error) {
	key, err := ParseFormattedBytes(p["key"], p["key_format"])
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, fmt.Errorf("AES key must be 16, 24, or 32 bytes (AES-128/192/256), got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	mode := strings.ToUpper(strings.TrimSpace(p["mode"]))
	if mode == "" {
		mode = "GCM"
	}

	if mode == "GCM" {
		aad, err := ParseFormattedBytes(p["aad"], p["aad_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid AAD: %w", err)
		}
		layout := strings.ToLower(strings.TrimSpace(p["gcm_layout"]))
		if layout == "" {
			layout = "ct+tag"
		}
		nonce, err := ParseFormattedBytes(p["iv"], p["iv_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid nonce: %w", err)
		}
		emptyPol := resolveEmptyIVPolicy(p)
		const defaultGCMNonceLen = 12

		if encrypt {
			generatedPrefix := false
			if len(nonce) == 0 {
				switch emptyPol {
				case "zero":
					nonce = make([]byte, defaultGCMNonceLen)
				case "random_prefix":
					nonce = make([]byte, defaultGCMNonceLen)
					if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
						return nil, err
					}
					generatedPrefix = true
				default:
					return nil, fmt.Errorf("AES-GCM nonce is empty (set a 12+ byte nonce or change empty-IV policy)")
				}
			}
			gcm, err := newAESGCMForNonceLen(block, len(nonce))
			if err != nil {
				return nil, err
			}
			sealed := gcm.Seal(nil, nonce, input, aad)
			switch {
			case layout == "nonce+ct+tag" || (generatedPrefix && layout != "detached"):
				out := make([]byte, 0, len(nonce)+len(sealed))
				out = append(out, nonce...)
				out = append(out, sealed...)
				return out, nil
			case layout == "detached":
				if len(sealed) < gcm.Overhead() {
					return sealed, nil
				}
				return sealed[:len(sealed)-gcm.Overhead()], nil
			default:
				return sealed, nil
			}
		}

		// Decrypt GCM
		ct := input
		if len(nonce) == 0 {
			switch {
			case layout == "nonce+ct+tag" || emptyPol == "random_prefix":
				gcmTmp, err := cipher.NewGCM(block)
				if err != nil {
					return nil, err
				}
				if len(input) < gcmTmp.NonceSize()+gcmTmp.Overhead() {
					return nil, errors.New("input too short to contain 12-byte GCM nonce and 16-byte tag")
				}
				nonce = input[:gcmTmp.NonceSize()]
				ct = input[gcmTmp.NonceSize():]
			case emptyPol == "zero":
				nonce = make([]byte, defaultGCMNonceLen)
			default:
				return nil, fmt.Errorf("AES-GCM nonce is empty (provide explicit nonce or select Zero / Random-Prefix policy)")
			}
		} else if layout == "nonce+ct+tag" {
			// Explicit nonce supplied while layout is nonce+ct+tag: strip prefix ONLY when it matches nonce
			if len(input) >= len(nonce)+16 && bytes.HasPrefix(input, nonce) {
				ct = input[len(nonce):]
			}
		}

		gcm, err := newAESGCMForNonceLen(block, len(nonce))
		if err != nil {
			return nil, err
		}
		plain, err := gcm.Open(nil, nonce, ct, aad)
		if err != nil {
			return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
		}
		return plain, nil
	}

	return blockModeRun(block, input, p, mode, encrypt)
}

func genericBlockRun(input []byte, p map[string]string, encrypt bool, newCipher func([]byte) (cipher.Block, error)) ([]byte, error) {
	key, err := ParseFormattedBytes(p["key"], p["key_format"])
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}
	block, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	mode := strings.ToUpper(strings.TrimSpace(p["mode"]))
	if mode == "" {
		mode = "CBC"
	}
	return blockModeRun(block, input, p, mode, encrypt)
}

func blockModeRun(block cipher.Block, input []byte, p map[string]string, mode string, encrypt bool) ([]byte, error) {
	bs := block.BlockSize()
	padScheme := p["padding"]
	if padScheme == "" {
		padScheme = "pkcs7"
	}

	switch mode {
	case "ECB":
		// Cryptographic fact: ECB ($C_i = E_K(P_i)$) has NO IV register at all.
		if encrypt {
			padded, err := ApplyPadding(input, bs, padScheme)
			if err != nil {
				return nil, err
			}
			out := make([]byte, len(padded))
			for i := 0; i < len(padded); i += bs {
				block.Encrypt(out[i:i+bs], padded[i:i+bs])
			}
			return out, nil
		}
		if len(input)%bs != 0 {
			return nil, fmt.Errorf("ECB ciphertext length %d is not a multiple of block size %d", len(input), bs)
		}
		out := make([]byte, len(input))
		for i := 0; i < len(input); i += bs {
			block.Decrypt(out[i:i+bs], input[i:i+bs])
		}
		return RemovePadding(out, bs, padScheme)

	case "CBC", "CTR", "CFB", "OFB":
		iv, err := ParseFormattedBytes(p["iv"], p["iv_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid IV: %w", err)
		}
		emptyPol := resolveEmptyIVPolicy(p)
		generatedPrefix := false
		workInput := input

		if len(iv) == 0 {
			switch emptyPol {
			case "zero":
				// Standard Null/Zero IV (0x00 * blockSize): deterministic & compatible with external empty-IV tools
				iv = make([]byte, bs)
			case "random_prefix":
				if encrypt {
					iv = make([]byte, bs)
					if _, err := io.ReadFull(rand.Reader, iv); err != nil {
						return nil, err
					}
					generatedPrefix = true
				} else {
					if len(input) < bs {
						return nil, fmt.Errorf("%s input too short (%d B) to extract %d-byte prefix IV", mode, len(input), bs)
					}
					iv = input[:bs]
					workInput = input[bs:]
				}
			default:
				return nil, fmt.Errorf("%s IV must be %d bytes, got 0 (strict mode requires explicit IV)", mode, bs)
			}
		} else if len(iv) != bs {
			return nil, fmt.Errorf("%s IV must be %d bytes, got %d", mode, bs, len(iv))
		}

		prependIfRandom := func(ct []byte) []byte {
			if !generatedPrefix {
				return ct
			}
			framed := make([]byte, 0, len(iv)+len(ct))
			framed = append(framed, iv...)
			framed = append(framed, ct...)
			return framed
		}

		switch mode {
		case "CBC":
			if encrypt {
				padded, err := ApplyPadding(workInput, bs, padScheme)
				if err != nil {
					return nil, err
				}
				out := make([]byte, len(padded))
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
				return prependIfRandom(out), nil
			}
			if len(workInput)%bs != 0 {
				return nil, fmt.Errorf("CBC ciphertext length %d is not a multiple of block size %d", len(workInput), bs)
			}
			if len(workInput) == 0 {
				return []byte{}, nil
			}
			out := make([]byte, len(workInput))
			cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, workInput)
			return RemovePadding(out, bs, padScheme)
		case "CTR":
			out := make([]byte, len(workInput))
			cipher.NewCTR(block, iv).XORKeyStream(out, workInput)
			if encrypt {
				return prependIfRandom(out), nil
			}
			return out, nil
		case "CFB":
			out := make([]byte, len(workInput))
			if encrypt {
				cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, workInput)
				return prependIfRandom(out), nil
			}
			cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, workInput)
			return out, nil
		default: // OFB
			out := make([]byte, len(workInput))
			cipher.NewOFB(block, iv).XORKeyStream(out, workInput)
			if encrypt {
				return prependIfRandom(out), nil
			}
			return out, nil
		}

	default:
		return nil, fmt.Errorf("unsupported cipher mode %q", mode)
	}
}

func chachaAEADRun(input []byte, p map[string]string, encrypt bool) ([]byte, error) {
	key, err := ParseFormattedBytes(p["key"], p["key_format"])
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", chacha20poly1305.KeySize, len(key))
	}
	var aead cipher.AEAD
	if strings.EqualFold(p["variant"], "xchacha20poly1305") {
		aead, err = chacha20poly1305.NewX(key)
	} else {
		aead, err = chacha20poly1305.New(key)
	}
	if err != nil {
		return nil, err
	}
	aad, err := ParseFormattedBytes(p["aad"], p["aad_format"])
	if err != nil {
		return nil, fmt.Errorf("invalid AAD: %w", err)
	}
	nonce, err := ParseFormattedBytes(p["nonce"], p["nonce_format"])
	if err != nil {
		return nil, fmt.Errorf("invalid nonce: %w", err)
	}
	emptyPol := resolveEmptyIVPolicy(p)
	prepend := paramBool(p, "prepend_nonce", false)

	if encrypt {
		if len(nonce) == 0 {
			switch emptyPol {
			case "zero":
				nonce = make([]byte, aead.NonceSize())
			case "random_prefix":
				nonce = make([]byte, aead.NonceSize())
				if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
					return nil, err
				}
				prepend = true
			default:
				return nil, fmt.Errorf("nonce must be %d bytes, got 0", aead.NonceSize())
			}
		}
		if len(nonce) != aead.NonceSize() {
			return nil, fmt.Errorf("nonce must be %d bytes, got %d", aead.NonceSize(), len(nonce))
		}
		sealed := aead.Seal(nil, nonce, input, aad)
		if prepend {
			return append(append([]byte(nil), nonce...), sealed...), nil
		}
		return sealed, nil
	}

	ct := input
	if len(nonce) == 0 {
		switch {
		case prepend || emptyPol == "random_prefix":
			if len(input) < aead.NonceSize()+aead.Overhead() {
				return nil, errors.New("input too short to contain nonce and tag")
			}
			nonce = input[:aead.NonceSize()]
			ct = input[aead.NonceSize():]
		case emptyPol == "zero":
			nonce = make([]byte, aead.NonceSize())
		default:
			return nil, fmt.Errorf("nonce must be %d bytes, got 0", aead.NonceSize())
		}
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("nonce must be %d bytes, got %d", aead.NonceSize(), len(nonce))
	}
	plain, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("ChaCha20-Poly1305 authentication failed: %w", err)
	}
	return plain, nil
}
