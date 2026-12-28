// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file cryptolab_test.go
 * @brief Unit tests, RFC test vectors, InvertRecipe, DetectMagic, presets, and bomb protection for cryptolab.
 */

package cryptolab

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func mustBake(t *testing.T, input []byte, steps []RecipeStep) BakeResult {
	t.Helper()
	res, err := Bake(context.Background(), input, steps)
	if err != nil {
		t.Fatalf("Bake failed unexpectedly: %v", err)
	}
	return res
}

func TestCatalogAndCategories(t *testing.T) {
	cats := Categories()
	if len(cats) != 8 {
		t.Fatalf("expected 8 categories, got %d", len(cats))
	}
	ops := Catalog()
	if len(ops) < 55 {
		t.Fatalf("expected comprehensive catalog (>=55 ops), got %d", len(ops))
	}
	for _, op := range ops {
		if op.ReversiblePairID != "" {
			if _, ok := LookupOp(op.ReversiblePairID); !ok {
				t.Errorf("op %q references missing ReversiblePairID %q", op.ID, op.ReversiblePairID)
			}
		}
		if OpNameKey(op.ID) == "" || !strings.HasPrefix(OpNameKey(op.ID), "clab.op.") {
			t.Errorf("invalid i18n key for %q", op.ID)
		}
	}
}

func TestEncodingRoundTripsAndVectors(t *testing.T) {
	sample := []byte("Hello, myterm v2.3.0! \x00\x01\xff")

	pairs := []struct {
		enc, dec string
		params   map[string]string
	}{
		{"to_base64", "from_base64", map[string]string{"variant": "std"}},
		{"to_base64", "from_base64", map[string]string{"variant": "url"}},
		{"to_base64", "from_base64", map[string]string{"variant": "raw_std"}},
		{"to_base64", "from_base64", map[string]string{"variant": "raw_url"}},
		{"to_base32", "from_base32", map[string]string{"variant": "std"}},
		{"to_base32", "from_base32", map[string]string{"variant": "hex"}},
		{"to_base32", "from_base32", map[string]string{"variant": "std_raw"}},
		{"to_base58", "from_base58", nil},
		{"to_ascii85", "from_ascii85", nil},
		{"to_hex", "from_hex", map[string]string{"delimiter": "none"}},
		{"to_hex", "from_hex", map[string]string{"delimiter": "space", "uppercase": "true"}},
		{"to_hex", "from_hex", map[string]string{"delimiter": "colon"}},
		{"to_hex", "from_hex", map[string]string{"delimiter": "0x"}},
		{"to_hex", "from_hex", map[string]string{"delimiter": `\x`}},
		{"to_binary", "from_binary", map[string]string{"delimiter": "space"}},
		{"to_binary", "from_binary", map[string]string{"delimiter": "none"}},
	}

	for _, tc := range pairs {
		steps := []RecipeStep{
			{ID: "1", OpID: tc.enc, Params: tc.params},
			{ID: "2", OpID: tc.dec, Params: tc.params},
		}
		res := mustBake(t, sample, steps)
		if !bytes.Equal(res.Output, sample) {
			t.Errorf("%s/%s round-trip mismatch: got %x, want %x", tc.enc, tc.dec, res.Output, sample)
		}
	}

	// Base58 leading zero preservation & standard vector.
	b58In := []byte{0x00, 0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f}
	b58Enc := mustBake(t, b58In, []RecipeStep{{ID: "1", OpID: "to_base58"}})
	if !strings.HasPrefix(string(b58Enc.Output), "11") {
		t.Fatalf("expected leading '11' for two leading zero bytes, got %q", string(b58Enc.Output))
	}
	b58Vec := mustBake(t, []byte("Hello World!"), []RecipeStep{{ID: "1", OpID: "to_base58"}})
	if string(b58Vec.Output) != "2NEpo7TZRRrLZSi2U" {
		t.Fatalf("base58 vector mismatch: got %q, want %q", string(b58Vec.Output), "2NEpo7TZRRrLZSi2U")
	}

	// URL, HTML, Unicode, Punycode.
	urlTxt := []byte("a=1&b=hello world/test")
	res := mustBake(t, urlTxt, []RecipeStep{
		{ID: "1", OpID: "url_encode", Params: map[string]string{"mode": "query"}},
		{ID: "2", OpID: "url_decode", Params: map[string]string{"mode": "query"}},
	})
	if !bytes.Equal(res.Output, urlTxt) {
		t.Fatalf("url round-trip mismatch: %q", res.Output)
	}

	htmlTxt := []byte(`<div class="x">A & B 'ok'</div>`)
	res = mustBake(t, htmlTxt, []RecipeStep{
		{ID: "1", OpID: "html_encode"},
		{ID: "2", OpID: "html_decode"},
	})
	if !bytes.Equal(res.Output, htmlTxt) {
		t.Fatalf("html round-trip mismatch: %q", res.Output)
	}

	uniTxt := []byte("cafe\u00e9 \u03b1\u03b2")
	res = mustBake(t, uniTxt, []RecipeStep{
		{ID: "1", OpID: "unicode_escape"},
		{ID: "2", OpID: "unicode_unescape"},
	})
	if !bytes.Equal(res.Output, uniTxt) {
		t.Fatalf("unicode round-trip mismatch: %q", res.Output)
	}

	idn := []byte("m\u00fcnchen.de")
	puny := mustBake(t, idn, []RecipeStep{{ID: "1", OpID: "punycode_encode"}})
	if string(puny.Output) != "xn--mnchen-3ya.de" {
		t.Fatalf("punycode encode mismatch: got %q", string(puny.Output))
	}
	punyBack := mustBake(t, puny.Output, []RecipeStep{{ID: "1", OpID: "punycode_decode"}})
	if !bytes.Equal(punyBack.Output, idn) {
		t.Fatalf("punycode decode mismatch: got %q, want %q", punyBack.Output, idn)
	}
}

func TestRFCVectorsSymmetricAndHash(t *testing.T) {
	// AES-128-GCM NIST SP 800-38D Test Case 1 (empty plaintext, zero key, zero nonce).
	res := mustBake(t, []byte{}, []RecipeStep{{
		ID:   "gcm1",
		OpID: "aes_encrypt",
		Params: map[string]string{
			"mode":       "GCM",
			"key":        "00000000000000000000000000000000",
			"key_format": "hex",
			"iv":         "000000000000000000000000",
			"iv_format":  "hex",
			"gcm_layout": "ct+tag",
		},
	}})
	gotTag := hex.EncodeToString(res.Output)
	wantTag := "58e2fccefa7e3061367f1d57a4e7455a"
	if gotTag != wantTag {
		t.Fatalf("AES-128-GCM NIST TC1 mismatch: got %s, want %s", gotTag, wantTag)
	}

	// ChaCha20-Poly1305 RFC 8439 Section 2.8.2 test vector.
	rfcKey := "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	rfcNonce := "070000004041424344454647"
	rfcAAD := "50515253c0c1c2c3c4c5c6c7"
	rfcPlain := "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
	res = mustBake(t, []byte(rfcPlain), []RecipeStep{{
		ID:   "cc1",
		OpID: "chacha20poly1305_encrypt",
		Params: map[string]string{
			"variant":      "chacha20poly1305",
			"key":          rfcKey,
			"key_format":   "hex",
			"nonce":        rfcNonce,
			"nonce_format": "hex",
			"aad":          rfcAAD,
			"aad_format":   "hex",
		},
	}})
	wantPrefix := "d31a8d34648e60db7b86afbc53ef7ec2"
	wantTagSuffix := "1ae10b594f09e26a7e902ecbd0600691"
	gotHex := hex.EncodeToString(res.Output)
	if !strings.HasPrefix(gotHex, wantPrefix) || !strings.HasSuffix(gotHex, wantTagSuffix) {
		t.Fatalf("RFC 8439 ChaCha20-Poly1305 mismatch: got %s", gotHex)
	}

	// SHA3-256 and Keccak-256 empty string vectors.
	sha3Empty := mustBake(t, []byte{}, []RecipeStep{{ID: "h1", OpID: "hash_digest", Params: map[string]string{"algorithm": "SHA3-256"}}})
	if string(sha3Empty.Output) != "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" {
		t.Fatalf("SHA3-256 empty mismatch: %s", sha3Empty.Output)
	}
	keccakEmpty := mustBake(t, []byte{}, []RecipeStep{{ID: "h2", OpID: "hash_digest", Params: map[string]string{"algorithm": "Keccak-256"}}})
	if string(keccakEmpty.Output) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("Keccak-256 empty mismatch: %s", keccakEmpty.Output)
	}

	// HMAC-SHA256 RFC 4231 Test Case 2.
	hmacRes := mustBake(t, []byte("what do ya want for nothing?"), []RecipeStep{{
		ID:   "m1",
		OpID: "hmac_sign",
		Params: map[string]string{
			"algorithm":  "SHA-256",
			"key":        "Jefe",
			"key_format": "utf8",
			"format":     "hex_lower",
		},
	}})
	wantHMAC := "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	if string(hmacRes.Output) != wantHMAC {
		t.Fatalf("HMAC-SHA256 RFC 4231 TC2 mismatch: got %s, want %s", hmacRes.Output, wantHMAC)
	}

	// CRC-32/IEEE and CRC-16/MODBUS standard check values for "123456789".
	crc32Res := mustBake(t, []byte("123456789"), []RecipeStep{{ID: "c1", OpID: "checksum", Params: map[string]string{"algorithm": "CRC-32/IEEE"}}})
	if string(crc32Res.Output) != "cbf43926" {
		t.Fatalf("CRC-32/IEEE mismatch: got %s", crc32Res.Output)
	}
	crc16Res := mustBake(t, []byte("123456789"), []RecipeStep{{ID: "c2", OpID: "checksum", Params: map[string]string{"algorithm": "CRC-16/MODBUS"}}})
	if string(crc16Res.Output) != "4b37" {
		t.Fatalf("CRC-16/MODBUS mismatch: got %s", crc16Res.Output)
	}

	// HKDF-SHA256 RFC 5869 Test Case 1.
	ikm, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	hkdfRes := mustBake(t, ikm, []RecipeStep{{
		ID:   "k1",
		OpID: "hkdf_derive",
		Params: map[string]string{
			"algorithm":   "SHA-256",
			"salt":        "000102030405060708090a0b0c",
			"salt_format": "hex",
			"info":        "f0f1f2f3f4f5f6f7f8f9",
			"info_format": "hex",
			"key_len":     "42",
		},
	}})
	wantHKDF := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if string(hkdfRes.Output) != wantHKDF {
		t.Fatalf("HKDF-SHA256 RFC 5869 TC1 mismatch: got %s, want %s", hkdfRes.Output, wantHKDF)
	}
}

func TestSymmetricAllModesAndInvertRecipe(t *testing.T) {
	plain := []byte("Confidential telemetry payload for myterm!")

	// Test multi-step Encrypt -> Base64 and InvertRecipe.
	encSteps := []RecipeStep{
		{ID: "s1", OpID: "aes_encrypt", Params: map[string]string{
			"mode":       "GCM",
			"key":        "0123456789abcdef0123456789abcdef",
			"key_format": "utf8",
			"iv":         "000102030405060708090a0b",
			"iv_format":  "hex",
			"gcm_layout": "nonce+ct+tag",
		}},
		{ID: "s2", OpID: "to_base64", Params: map[string]string{"variant": "std"}},
	}
	enc := mustBake(t, plain, encSteps)
	invSteps, ok := InvertRecipe(encSteps)
	if !ok || len(invSteps) != 2 || invSteps[0].OpID != "from_base64" || invSteps[1].OpID != "aes_decrypt" {
		t.Fatalf("InvertRecipe failed or returned wrong ops: ok=%v steps=%+v", ok, invSteps)
	}
	dec := mustBake(t, enc.Output, invSteps)
	if !bytes.Equal(dec.Output, plain) {
		t.Fatalf("InvertRecipe round-trip failed: got %q, want %q", dec.Output, plain)
	}

	// Test remaining symmetric block/stream ciphers.
	cases := []struct {
		enc, dec string
		params   map[string]string
	}{
		{"aes_encrypt", "aes_decrypt", map[string]string{"mode": "CBC", "key": "0123456789abcdef", "iv": "00112233445566778899aabbccddeeff", "iv_format": "hex", "padding": "pkcs7"}},
		{"aes_encrypt", "aes_decrypt", map[string]string{"mode": "CTR", "key": "0123456789abcdef01234567", "iv": "00112233445566778899aabbccddeeff", "iv_format": "hex"}},
		{"aes_encrypt", "aes_decrypt", map[string]string{"mode": "CFB", "key": "0123456789abcdef", "iv": "00112233445566778899aabbccddeeff", "iv_format": "hex"}},
		{"aes_encrypt", "aes_decrypt", map[string]string{"mode": "OFB", "key": "0123456789abcdef", "iv": "00112233445566778899aabbccddeeff", "iv_format": "hex"}},
		{"aes_encrypt", "aes_decrypt", map[string]string{"mode": "ECB", "key": "0123456789abcdef", "padding": "iso7816"}},
		{"chacha20poly1305_encrypt", "chacha20poly1305_decrypt", map[string]string{"variant": "xchacha20poly1305", "key": strings.Repeat("aa", 32), "key_format": "hex", "nonce": strings.Repeat("bb", 24), "nonce_format": "hex"}},
		{"chacha20_stream", "chacha20_stream", map[string]string{"key": strings.Repeat("11", 32), "key_format": "hex", "nonce": strings.Repeat("22", 12), "nonce_format": "hex"}},
		{"des_encrypt", "des_decrypt", map[string]string{"mode": "CBC", "key": "12345678", "iv": "0102030405060708", "iv_format": "hex"}},
		{"triple_des_encrypt", "triple_des_decrypt", map[string]string{"mode": "CBC", "key": "123456789012345678901234", "iv": "0102030405060708", "iv_format": "hex"}},
		{"blowfish_encrypt", "blowfish_decrypt", map[string]string{"mode": "CBC", "key": "secretkey", "iv": "0102030405060708", "iv_format": "hex"}},
		{"twofish_encrypt", "twofish_decrypt", map[string]string{"mode": "CBC", "key": "0123456789abcdef", "iv": "00112233445566778899aabbccddeeff", "iv_format": "hex"}},
		{"cast5_encrypt", "cast5_decrypt", map[string]string{"mode": "CBC", "key": "0123456789abcdef", "iv": "0102030405060708", "iv_format": "hex"}},
		{"xtea_encrypt", "xtea_decrypt", map[string]string{"mode": "CBC", "key": "0123456789abcdef", "iv": "0102030405060708", "iv_format": "hex"}},
		{"rc4_stream", "rc4_stream", map[string]string{"key": "rc4key"}},
		{"salsa20_stream", "salsa20_stream", map[string]string{"key": strings.Repeat("33", 32), "key_format": "hex", "nonce": strings.Repeat("44", 8), "nonce_format": "hex"}},
		{"xor_cipher", "xor_cipher", map[string]string{"key": "K3Y"}},
		{"rot_caesar", "rot_caesar", map[string]string{"mode": "rot13"}},
		{"rot_caesar", "rot_caesar", map[string]string{"mode": "rot47"}},
	}

	for _, tc := range cases {
		res := mustBake(t, plain, []RecipeStep{
			{ID: "1", OpID: tc.enc, Params: tc.params},
			{ID: "2", OpID: tc.dec, Params: tc.params},
		})
		if !bytes.Equal(res.Output, plain) {
			t.Errorf("%s/%s round-trip failed: got %q, want %q", tc.enc, tc.dec, res.Output, plain)
		}
	}

	// XOR brute force should find key 0x42.
	xored := mustBake(t, []byte("The quick brown fox jumps over the lazy dog"), []RecipeStep{{
		ID: "x", OpID: "xor_cipher", Params: map[string]string{"key": "42", "key_format": "hex"},
	}})
	bf := mustBake(t, xored.Output, []RecipeStep{{ID: "bf", OpID: "xor_bruteforce", Params: map[string]string{"top_n": "3"}}})
	if !strings.Contains(string(bf.Output), "0x42") {
		t.Fatalf("xor_bruteforce failed to surface 0x42: %s", bf.Output)
	}
}

func TestKDFAndBcrypt(t *testing.T) {
	pw := []byte("password123")
	if out := mustBake(t, pw, []RecipeStep{{ID: "1", OpID: "pbkdf2_derive", Params: map[string]string{"iterations": "1000", "key_len": "32"}}}); len(out.Output) != 64 {
		t.Fatalf("pbkdf2 unexpected len: %d", len(out.Output))
	}
	if out := mustBake(t, pw, []RecipeStep{{ID: "1", OpID: "argon2_derive", Params: map[string]string{"variant": "argon2id", "memory_kib": "8192", "time": "1", "threads": "1", "key_len": "32"}}}); len(out.Output) != 64 {
		t.Fatalf("argon2id unexpected len: %d", len(out.Output))
	}
	if out := mustBake(t, pw, []RecipeStep{{ID: "1", OpID: "scrypt_derive", Params: map[string]string{"n": "1024", "r": "8", "p": "1", "key_len": "32"}}}); len(out.Output) != 64 {
		t.Fatalf("scrypt unexpected len: %d", len(out.Output))
	}
	bhash := mustBake(t, pw, []RecipeStep{{ID: "1", OpID: "bcrypt_hash", Params: map[string]string{"cost": "4"}}})
	bver := mustBake(t, pw, []RecipeStep{{ID: "2", OpID: "bcrypt_verify", Params: map[string]string{"hash": string(bhash.Output)}}})
	if !strings.HasPrefix(string(bver.Output), "MATCH") {
		t.Fatalf("expected MATCH, got %s", bver.Output)
	}
}

func TestAsymmetricJWTAndCertInspect(t *testing.T) {
	// RSA generate, encrypt/decrypt, sign/verify.
	kp := mustBake(t, nil, []RecipeStep{{ID: "g", OpID: "rsa_generate", Params: map[string]string{"bits": "2048"}}})
	parts := strings.Split(string(kp.Output), "\n\n")
	if len(parts) < 2 {
		t.Fatalf("expected PEM pair from rsa_generate")
	}
	privPEM, pubPEM := parts[0], parts[1]
	msg := []byte("secret session key")
	ct := mustBake(t, msg, []RecipeStep{{ID: "e", OpID: "rsa_encrypt", Params: map[string]string{"public_key": pubPEM}}})
	pt := mustBake(t, ct.Output, []RecipeStep{{ID: "d", OpID: "rsa_decrypt", Params: map[string]string{"private_key": privPEM}}})
	if !bytes.Equal(pt.Output, msg) {
		t.Fatalf("RSA OAEP round-trip mismatch")
	}
	sig := mustBake(t, msg, []RecipeStep{{ID: "s", OpID: "rsa_sign", Params: map[string]string{"private_key": privPEM}}})
	ver := mustBake(t, msg, []RecipeStep{{ID: "v", OpID: "rsa_verify", Params: map[string]string{"public_key": pubPEM, "signature": string(sig.Output)}}})
	if !strings.HasPrefix(string(ver.Output), "VALID") {
		t.Fatalf("RSA verify failed: %s", ver.Output)
	}

	// Ed25519 sign/verify + JWT EdDSA & HS256.
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edSig := mustBake(t, msg, []RecipeStep{{ID: "s", OpID: "ed25519_sign", Params: map[string]string{"private_key": hex.EncodeToString(edPriv)}}})
	edVer := mustBake(t, msg, []RecipeStep{{ID: "v", OpID: "ed25519_verify", Params: map[string]string{"public_key": hex.EncodeToString(edPub), "signature": string(edSig.Output)}}})
	if !strings.HasPrefix(string(edVer.Output), "VALID") {
		t.Fatalf("Ed25519 verify failed: %s", edVer.Output)
	}

	jwtPayload := []byte(`{"sub":"ops","iat":1735000000,"exp":1735003600}`)
	tok := mustBake(t, jwtPayload, []RecipeStep{{ID: "j", OpID: "jwt_sign", Params: map[string]string{"algorithm": "HS256", "secret_or_key": "topsecret"}}})
	dec := mustBake(t, tok.Output, []RecipeStep{{ID: "d", OpID: "jwt_decode", Params: map[string]string{"secret_or_key": "topsecret"}}})
	if !strings.Contains(string(dec.Output), "VALID SIGNATURE") || !strings.Contains(string(dec.Output), "2024-12-24") {
		t.Fatalf("JWT decode/verify unexpected output: %s", dec.Output)
	}

	// Self-signed ECDSA cert inspect.
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "myterm.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"myterm.local"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecPriv.PublicKey, ecPriv)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	insp := mustBake(t, certPEM, []RecipeStep{{ID: "c", OpID: "pem_cert_inspect"}})
	if !strings.Contains(string(insp.Output), "myterm.local") || !strings.Contains(string(insp.Output), "SHA-256 Fingerprint") {
		t.Fatalf("cert inspect missing fields: %s", insp.Output)
	}
}

func TestCompressionAndBombProtection(t *testing.T) {
	sample := bytes.Repeat([]byte("myterm compression test line 0123456789\n"), 50)
	for _, pair := range [][2]string{
		{"gzip_compress", "gzip_decompress"},
		{"zlib_compress", "zlib_decompress"},
		{"deflate_compress", "deflate_decompress"},
		{"zstd_compress", "zstd_decompress"},
	} {
		res := mustBake(t, sample, []RecipeStep{
			{ID: "1", OpID: pair[0]},
			{ID: "2", OpID: pair[1]},
		})
		if !bytes.Equal(res.Output, sample) {
			t.Errorf("%s/%s round-trip mismatch", pair[0], pair[1])
		}
	}

	// Build a gzip bomb slightly over MaxOutputBytes (32 MiB + 16 KiB of zeros).
	var bombBuf bytes.Buffer
	gw := gzip.NewWriter(&bombBuf)
	zeros := make([]byte, 1024*1024)
	for i := 0; i < 33; i++ {
		if _, err := gw.Write(zeros); err != nil {
			t.Fatalf("failed building bomb: %v", err)
		}
	}
	_ = gw.Close()
	if _, err := Bake(context.Background(), bombBuf.Bytes(), []RecipeStep{{ID: "b", OpID: "gzip_decompress"}}); err == nil {
		t.Fatalf("expected decompression bomb error exceeding %d bytes", MaxOutputBytes)
	}
}

func TestDataUtilitiesMagicAndPresets(t *testing.T) {
	// Hexdump round-trip.
	raw := []byte("0123456789abcdef\x00\x01\xfe\xff")
	hd := mustBake(t, raw, []RecipeStep{{ID: "1", OpID: "to_hexdump"}, {ID: "2", OpID: "from_hexdump"}})
	if !bytes.Equal(hd.Output, raw) {
		t.Fatalf("hexdump round-trip mismatch: got %x, want %x", hd.Output, raw)
	}

	// CIDR calc.
	cidr := mustBake(t, []byte("192.168.10.5/24"), []RecipeStep{{ID: "c", OpID: "cidr_calc"}})
	if !strings.Contains(string(cidr.Output), "192.168.10.0") || !strings.Contains(string(cidr.Output), "192.168.10.255") || !strings.Contains(string(cidr.Output), "254") {
		t.Fatalf("unexpected CIDR output: %s", cidr.Output)
	}

	// DetectMagic on Base64(Gzip(JSON)).
	gzJSON := mustBake(t, []byte(`{"ok":true}`), []RecipeStep{{ID: "1", OpID: "gzip_compress"}})
	b64Gz := []byte(base64.StdEncoding.EncodeToString(gzJSON.Output))
	sugs := DetectMagic(b64Gz)
	foundNested := false
	for _, s := range sugs {
		if strings.Contains(s.Label, "Gzip") {
			foundNested = true
		}
	}
	if !foundNested {
		t.Fatalf("expected nested Base64->Gzip magic suggestion, got %+v", sugs)
	}

	// Every built-in preset must execute cleanly.
	presets := BuiltinPresets()
	if len(presets) < 8 {
		t.Fatalf("expected >=8 built-in presets, got %d", len(presets))
	}
	for _, pr := range presets {
		if _, err := Bake(context.Background(), []byte(pr.SampleInput), pr.Steps); err != nil {
			t.Errorf("preset %q failed: %v", pr.ID, err)
		}
	}

	// Context cancellation safety.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Bake(ctx, []byte("abc"), []RecipeStep{{ID: "1", OpID: "to_base64"}}); err == nil {
		t.Fatalf("expected error on cancelled context")
	}
}

func TestCryptographicIVAndModeSemantics(t *testing.T) {
	keyHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	plain := []byte("AAAAAAAAAA") // 10 bytes -> 16 bytes with PKCS#7

	// 1. ECB genuinely uses NO IV (even if non-empty or empty IV is present, output is identical 16B).
	ecb1 := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "ECB", "key": keyHex, "key_format": "hex", "iv": "",
	}}})
	ecb2 := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "ECB", "key": keyHex, "key_format": "hex", "iv": "ffffffffffffffffffffffffffffffff", "iv_format": "hex",
	}}})
	if len(ecb1.Output) != 16 || !bytes.Equal(ecb1.Output, ecb2.Output) {
		t.Fatalf("ECB must ignore IV completely: len=%d match=%v", len(ecb1.Output), bytes.Equal(ecb1.Output, ecb2.Output))
	}

	// 2. CBC with empty IV under default "zero" policy == explicit 16-byte all-zero IV (0x00*16), 16B deterministic output!
	cbcEmptyZero := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "zero",
	}}})
	cbcExplicitZero := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "00000000000000000000000000000000", "iv_format": "hex",
	}}})
	if len(cbcEmptyZero.Output) != 16 || !bytes.Equal(cbcEmptyZero.Output, cbcExplicitZero.Output) {
		t.Fatalf("CBC empty_iv=zero must match 16-byte all-zero IV: len=%d", len(cbcEmptyZero.Output))
	}
	cbcZeroDec := mustBake(t, cbcEmptyZero.Output, []RecipeStep{{OpID: "aes_decrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "zero",
	}}})
	if !bytes.Equal(cbcZeroDec.Output, plain) {
		t.Fatalf("CBC empty_iv=zero decrypt mismatch: got %q", cbcZeroDec.Output)
	}

	// 3. CBC with empty IV under "random_prefix" policy -> 32B ([16B Random IV || 16B Ciphertext]), non-deterministic, reversible!
	cbcRand1 := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "random_prefix",
	}}})
	cbcRand2 := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "random_prefix",
	}}})
	if len(cbcRand1.Output) != 32 || bytes.Equal(cbcRand1.Output, cbcRand2.Output) {
		t.Fatalf("CBC empty_iv=random_prefix expected distinct 32B outputs, got len=%d equal=%v", len(cbcRand1.Output), bytes.Equal(cbcRand1.Output, cbcRand2.Output))
	}
	cbcRandDec := mustBake(t, cbcRand1.Output, []RecipeStep{{OpID: "aes_decrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "random_prefix",
	}}})
	if !bytes.Equal(cbcRandDec.Output, plain) {
		t.Fatalf("CBC empty_iv=random_prefix decrypt mismatch: got %q", cbcRandDec.Output)
	}

	// 4. CBC under "strict" policy rejects empty IV, and any mode rejects mistyped 7-byte IV!
	if _, err := Bake(context.Background(), plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "", "empty_iv": "strict",
	}}}); err == nil {
		t.Fatal("expected strict mode to reject empty CBC IV")
	}
	if _, err := Bake(context.Background(), plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "CBC", "key": keyHex, "key_format": "hex", "iv": "00112233445566", "iv_format": "hex",
	}}}); err == nil {
		t.Fatal("expected mistyped 7-byte CBC IV to fail strict block-size check")
	}

	// 5. AES-GCM with 16-byte (128-bit) explicit IV per NIST SP 800-38D Section 5.2.1.1 GHASH J0 derivation!
	iv16 := "000102030405060708090a0b0c0d0e0f"
	gcm16Enc := mustBake(t, plain, []RecipeStep{{OpID: "aes_encrypt", Params: map[string]string{
		"mode": "GCM", "key": keyHex, "key_format": "hex", "iv": iv16, "iv_format": "hex",
	}}})
	gcm16Dec := mustBake(t, gcm16Enc.Output, []RecipeStep{{OpID: "aes_decrypt", Params: map[string]string{
		"mode": "GCM", "key": keyHex, "key_format": "hex", "iv": iv16, "iv_format": "hex",
	}}})
	if !bytes.Equal(gcm16Dec.Output, plain) {
		t.Fatalf("AES-GCM 16-byte NIST SP 800-38D IV round-trip failed: got %q", gcm16Dec.Output)
	}
}

func TestMultiFormatHexAndHexdumpExhaustive(t *testing.T) {
	// 1. Exact 12-line ELF64 xxd dump from user screenshot (192 bytes).
	userScreenshotELFXXD := strings.TrimSpace(`
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
00000010: 0300 3e00 0100 0000 e05d 0000 0000 0000  ..>......]......
00000020: 4000 0000 0000 0000 18b7 0000 0000 0000  @...............
00000030: 0000 0000 4000 3800 0d00 4000 2000 1f00  ....@.8...@. ...
00000040: 0600 0000 0400 0000 4000 0000 0000 0000  ........@.......
00000050: 4000 0000 0000 0000 4000 0000 0000 0000  @.......@.......
00000060: d802 0000 0000 0000 d802 0000 0000 0000  ................
00000070: 0800 0000 0000 0000 0300 0000 0400 0000  ................
00000080: 3c03 0000 0000 0000 3c03 0000 0000 0000  <.......<.......
00000090: 3c03 0000 0000 0000 1c00 0000 0000 0000  <...............
000000a0: 1c00 0000 0000 0000 0100 0000 0000 0000  ................
000000b0: 0100 0000 0400 0000 0000 0000 0000 0000  ................
`)

	res := mustBake(t, []byte(userScreenshotELFXXD), []RecipeStep{{ID: "h1", OpID: "from_hex"}})
	if len(res.Output) != 192 {
		t.Fatalf("expected 192 decoded ELF bytes from xxd screenshot input, got %d", len(res.Output))
	}
	if !bytes.Equal(res.Output[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("expected ELF magic \\x7fELF, got %x", res.Output[:4])
	}
	if res.Output[16] != 0x03 || res.Output[18] != 0x3e || res.Output[24] != 0xe0 || res.Output[25] != 0x5d {
		t.Fatalf("ELF header fields mismatch: %x", res.Output[16:28])
	}

	// Verify from_hexdump decodes the exact same xxd dump identically.
	resHD := mustBake(t, []byte(userScreenshotELFXXD), []RecipeStep{{ID: "h2", OpID: "from_hexdump"}})
	if !bytes.Equal(resHD.Output, res.Output) {
		t.Fatalf("from_hexdump vs from_hex output mismatch on ELF xxd dump")
	}

	// Verify DetectMagic immediately offers Hex / Hexdump Decode on the ELF xxd dump.
	magics := DetectMagic([]byte(userScreenshotELFXXD))
	foundHexMagic := false
	for _, m := range magics {
		if len(m.Steps) > 0 && m.Steps[0].OpID == "from_hex" {
			foundHexMagic = true
			break
		}
	}
	if !foundHexMagic {
		t.Fatalf("expected DetectMagic to suggest from_hex on ELF xxd dump, got %+v", magics)
	}

	// 2. Treacherous ASCII gutter containing hex-looking words ("dead", "beef", "cafe", "00ff") and partial final line.
	treacherousPayload := []byte("deadbeefCAFE00ffABC")
	for _, fmtName := range []string{
		"none", "space", "word2", "colon", "hyphen", "0x", "c_array", `\x`, "xxd", "hexdump_c",
	} {
		for _, upper := range []string{"false", "true"} {
			encStep := RecipeStep{
				ID:     "enc",
				OpID:   "to_hex",
				Params: map[string]string{"delimiter": fmtName, "uppercase": upper},
			}
			encoded := mustBake(t, treacherousPayload, []RecipeStep{encStep})
			decoded := mustBake(t, encoded.Output, []RecipeStep{{ID: "dec", OpID: "from_hex"}})
			if !bytes.Equal(decoded.Output, treacherousPayload) {
				t.Fatalf("round-trip failed for format=%s upper=%s:\nencoded:\n%s\ndecoded=%q want=%q",
					fmtName, upper, string(encoded.Output), string(decoded.Output), string(treacherousPayload))
			}
			// Verify InvertRecipe round-trip as well.
			invSteps, ok := InvertRecipe([]RecipeStep{encStep})
			if !ok {
				t.Fatalf("InvertRecipe failed on to_hex format=%s", fmtName)
			}
			invDecoded := mustBake(t, encoded.Output, invSteps)
			if !bytes.Equal(invDecoded.Output, treacherousPayload) {
				t.Fatalf("InvertRecipe round-trip mismatch for format=%s", fmtName)
			}
		}
	}

	// 3. Canonical hexdump -C with '*' duplicate-row compression AND trailing EOF byte-count summary line.
	canonicalStarDump := strings.Join([]string{
		"00000000  00 11 22 33 44 55 66 77  88 99 aa bb cc dd ee ff  |..\"3DUfw........|",
		"*",
		"00000030  48 65 6c 6c 6f 21                                 |Hello!|",
		"00000036",
	}, "\n")
	starRes := mustBake(t, []byte(canonicalStarDump), []RecipeStep{{ID: "star", OpID: "from_hex"}})
	row0 := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	wantStar := append(bytes.Repeat(row0, 3), []byte("Hello!")...)
	if !bytes.Equal(starRes.Output, wantStar) {
		t.Fatalf("canonical '*' + EOF-offset decode mismatch: got %d B (%x), want %d B (%x)",
			len(starRes.Output), starRes.Output, len(wantStar), wantStar)
	}

	// 4. Wireshark / tcpdump -X, GDB x/bx, xxd -i C header, Python b"...", %HH, and to_hexdump styles.
	extraCases := []struct {
		name string
		in   string
		want []byte
	}{
		{
			name: "tcpdump_X",
			in:   "0x0000:  4500 0014 1c46 4000  E....F@.\n0x0008:  4006 b1e6 7f00 0001  @.......",
			want: []byte{0x45, 0x00, 0x00, 0x14, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0x7f, 0x00, 0x00, 0x01},
		},
		{
			name: "gdb_xbx",
			in:   "0x7fffffffe100:\t0x7f\t0x45\t0x4c\t0x46\t0x02\t0x01",
			want: []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01},
		},
		{
			name: "xxd_i_c_header",
			in:   "unsigned char elf_hdr[] = {\n  0x7f, 0x45, 0x4c, 0x46, 0x2, 0x1, 0x0\n};\nunsigned int elf_hdr_len = 7;",
			want: []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x00},
		},
		{
			name: "python_bytes_literal",
			in:   `b"\x7fELF\x02\x01\x00"`,
			want: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x00},
		},
		{
			name: "percent_hex",
			in:   "%7f%45%4c%46",
			want: []byte{0x7f, 'E', 'L', 'F'},
		},
		{
			name: "multiline_words_no_offset",
			in:   "7f45 4c46\n0201 0100",
			want: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00},
		},
		{
			name: "colon_no_space",
			in:   "0011:2233:4455:6677",
			want: []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
		},
	}
	for _, tc := range extraCases {
		got := mustBake(t, []byte(tc.in), []RecipeStep{{ID: "x", OpID: "from_hex"}})
		if !bytes.Equal(got.Output, tc.want) {
			t.Fatalf("%s mismatch: got %x, want %x", tc.name, got.Output, tc.want)
		}
	}

	// Verify all to_hexdump styles round-trip through both from_hexdump and from_hex.
	for _, hdStyle := range []string{"canonical", "xxd", "xxd_g1", "c_include"} {
		dumped := mustBake(t, res.Output[:35], []RecipeStep{{
			ID: "hd", OpID: "to_hexdump", Params: map[string]string{"hexdump_style": hdStyle},
		}})
		back1 := mustBake(t, dumped.Output, []RecipeStep{{ID: "b1", OpID: "from_hexdump"}})
		back2 := mustBake(t, dumped.Output, []RecipeStep{{ID: "b2", OpID: "from_hex"}})
		if !bytes.Equal(back1.Output, res.Output[:35]) || !bytes.Equal(back2.Output, res.Output[:35]) {
			t.Fatalf("to_hexdump(%s) round-trip mismatch:\n%s", hdStyle, string(dumped.Output))
		}
	}
}
