// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file ops_asymmetric.go
 * @brief Asymmetric cryptography (RSA, Ed25519, ECDSA, X25519), JWT encode/decode/verify, and PEM/X.509/OpenSSH inspection.
 */

package cryptolab

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func init() {
	registerAsymmetricOps()
}

func registerAsymmetricOps() {
	Register(OpSpec{
		ID:       "rsa_generate",
		Category: CategoryAsymmetric,
		Name:     "RSA Generate Keypair",
		Summary:  "Generate a new RSA private/public key pair in PEM format (2048 or 4096 bits).",
		Params: []ParamSpec{
			{Key: "bits", Label: "Key Size (Bits)", Kind: ParamSelect, Default: "2048", Options: []ParamOption{
				{Value: "2048", Label: "2048-bit"},
				{Value: "4096", Label: "4096-bit"},
			}},
		},
	}, func(_ context.Context, _ []byte, p map[string]string) ([]byte, error) {
		bits, err := paramInt(p, "bits", 2048)
		if err != nil || (bits != 2048 && bits != 4096) {
			return nil, errors.New("RSA key size must be 2048 or 4096")
		}
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		_ = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
		b.WriteByte('\n')
		_ = pem.Encode(&b, &pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
		return b.Bytes(), nil
	})

	rsaSchemes := []ParamOption{
		{Value: "oaep_sha256", Label: "OAEP-SHA256"},
		{Value: "pkcs1v15", Label: "PKCS#1 v1.5"},
	}

	Register(OpSpec{
		ID:               "rsa_encrypt",
		Category:         CategoryAsymmetric,
		Name:             "RSA Encrypt",
		Summary:          "Encrypt bytes with an RSA PEM public key (OAEP-SHA256 or PKCS1v15).",
		ReversiblePairID: "rsa_decrypt",
		Params: []ParamSpec{
			{Key: "public_key", Label: "Public Key (PEM)", Kind: ParamText, Default: ""},
			{Key: "scheme", Label: "Padding Scheme", Kind: ParamSelect, Default: "oaep_sha256", Options: rsaSchemes},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		pub, err := parseRSAPublicKey(p["public_key"])
		if err != nil {
			return nil, err
		}
		if p["scheme"] == "pkcs1v15" {
			return rsa.EncryptPKCS1v15(rand.Reader, pub, input)
		}
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, input, nil)
	})

	Register(OpSpec{
		ID:               "rsa_decrypt",
		Category:         CategoryAsymmetric,
		Name:             "RSA Decrypt",
		Summary:          "Decrypt bytes with an RSA PEM private key (OAEP-SHA256 or PKCS1v15).",
		ReversiblePairID: "rsa_encrypt",
		Params: []ParamSpec{
			{Key: "private_key", Label: "Private Key (PEM)", Kind: ParamSecret, Default: ""},
			{Key: "scheme", Label: "Padding Scheme", Kind: ParamSelect, Default: "oaep_sha256", Options: rsaSchemes},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		priv, err := parseRSAPrivateKey(p["private_key"])
		if err != nil {
			return nil, err
		}
		if p["scheme"] == "pkcs1v15" {
			return rsa.DecryptPKCS1v15(rand.Reader, priv, input)
		}
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, input, nil)
	})

	rsaSigSchemes := []ParamOption{
		{Value: "pss", Label: "RSASSA-PSS (SHA-256)"},
		{Value: "pkcs1v15", Label: "PKCS#1 v1.5 (SHA-256)"},
	}

	Register(OpSpec{
		ID:       "rsa_sign",
		Category: CategoryAsymmetric,
		Name:     "RSA Sign (SHA-256)",
		Summary:  "Sign input message bytes with an RSA PEM private key.",
		Params: []ParamSpec{
			{Key: "private_key", Label: "Private Key (PEM)", Kind: ParamSecret, Default: ""},
			{Key: "scheme", Label: "Scheme", Kind: ParamSelect, Default: "pss", Options: rsaSigSchemes},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "base64", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		priv, err := parseRSAPrivateKey(p["private_key"])
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(input)
		var sig []byte
		if p["scheme"] == "pkcs1v15" {
			sig, err = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		} else {
			sig, err = rsa.SignPSS(rand.Reader, priv, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return nil, err
		}
		return formatOutputBytes(sig, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "rsa_verify",
		Category: CategoryAsymmetric,
		Name:     "RSA Verify (SHA-256)",
		Summary:  "Verify an RSA signature over input message bytes.",
		Params: []ParamSpec{
			{Key: "public_key", Label: "Public Key (PEM)", Kind: ParamText, Default: ""},
			{Key: "signature", Label: "Signature", Kind: ParamText, Default: ""},
			{Key: "sig_format", Label: "Signature Format", Kind: ParamSelect, Default: "base64", Options: byteFormatOptions()},
			{Key: "scheme", Label: "Scheme", Kind: ParamSelect, Default: "pss", Options: rsaSigSchemes},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		pub, err := parseRSAPublicKey(p["public_key"])
		if err != nil {
			return nil, err
		}
		sig, err := ParseFormattedBytes(p["signature"], p["sig_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid signature: %w", err)
		}
		sum := sha256.Sum256(input)
		if p["scheme"] == "pkcs1v15" {
			err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
		} else {
			err = rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return []byte("INVALID SIGNATURE: " + err.Error()), nil
		}
		return []byte("VALID SIGNATURE (RSA SHA-256)"), nil
	})

	Register(OpSpec{
		ID:       "ed25519_sign",
		Category: CategoryAsymmetric,
		Name:     "Ed25519 Sign",
		Summary:  "Sign message bytes with an Ed25519 private key (PEM, OpenSSH, Hex, or Base64).",
		Params: []ParamSpec{
			{Key: "private_key", Label: "Private Key", Kind: ParamSecret, Default: ""},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		priv, err := parseEd25519PrivateKey(p["private_key"])
		if err != nil {
			return nil, err
		}
		sig := ed25519.Sign(priv, input)
		return formatOutputBytes(sig, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "ed25519_verify",
		Category: CategoryAsymmetric,
		Name:     "Ed25519 Verify",
		Summary:  "Verify an Ed25519 signature (PEM, OpenSSH, or 32B Hex/Base64 public key).",
		Params: []ParamSpec{
			{Key: "public_key", Label: "Public Key", Kind: ParamText, Default: ""},
			{Key: "signature", Label: "Signature", Kind: ParamText, Default: ""},
			{Key: "sig_format", Label: "Signature Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		pub, err := parseEd25519PublicKey(p["public_key"])
		if err != nil {
			return nil, err
		}
		sig, err := ParseFormattedBytes(p["signature"], p["sig_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid signature: %w", err)
		}
		if len(sig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("ed25519 signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
		}
		if ed25519.Verify(pub, input, sig) {
			return []byte("VALID SIGNATURE (Ed25519)"), nil
		}
		return []byte("INVALID SIGNATURE (Ed25519)"), nil
	})

	Register(OpSpec{
		ID:       "ecdsa_sign",
		Category: CategoryAsymmetric,
		Name:     "ECDSA Sign (P-256 / P-384)",
		Summary:  "Sign message bytes with an ECDSA PEM private key (SHA-256 for P-256, SHA-384 for P-384).",
		Params: []ParamSpec{
			{Key: "private_key", Label: "Private Key (PEM)", Kind: ParamSecret, Default: ""},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "base64", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		priv, err := parseECDSAPrivateKey(p["private_key"])
		if err != nil {
			return nil, err
		}
		digest := ecdsaDigest(priv.Curve, input)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
		if err != nil {
			return nil, err
		}
		return formatOutputBytes(sig, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "ecdsa_verify",
		Category: CategoryAsymmetric,
		Name:     "ECDSA Verify (P-256 / P-384)",
		Summary:  "Verify an ASN.1 DER ECDSA signature over input message bytes.",
		Params: []ParamSpec{
			{Key: "public_key", Label: "Public Key (PEM)", Kind: ParamText, Default: ""},
			{Key: "signature", Label: "Signature (DER)", Kind: ParamText, Default: ""},
			{Key: "sig_format", Label: "Signature Format", Kind: ParamSelect, Default: "base64", Options: byteFormatOptions()},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		pub, err := parseECDSAPublicKey(p["public_key"])
		if err != nil {
			return nil, err
		}
		sig, err := ParseFormattedBytes(p["signature"], p["sig_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid signature: %w", err)
		}
		digest := ecdsaDigest(pub.Curve, input)
		if ecdsa.VerifyASN1(pub, digest, sig) {
			return []byte("VALID SIGNATURE (ECDSA)"), nil
		}
		return []byte("INVALID SIGNATURE (ECDSA)"), nil
	})

	Register(OpSpec{
		ID:       "x25519_ecdh",
		Category: CategoryAsymmetric,
		Name:     "X25519 ECDH Shared Secret",
		Summary:  "Compute an X25519 shared secret from a local private key and peer public key.",
		Params: []ParamSpec{
			{Key: "private_key", Label: "Private Key (32B)", Kind: ParamSecret, Default: ""},
			{Key: "peer_public_key", Label: "Peer Public Key (32B)", Kind: ParamText, Default: ""},
			{Key: "key_format", Label: "Key Format", Kind: ParamSelect, Default: "hex", Options: byteFormatOptions()},
			{Key: "format", Label: "Output Format", Kind: ParamSelect, Default: "hex_lower", Options: digestFormatOptions()},
		},
	}, func(_ context.Context, _ []byte, p map[string]string) ([]byte, error) {
		privBytes, err := ParseFormattedBytes(p["private_key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %w", err)
		}
		peerBytes, err := ParseFormattedBytes(p["peer_public_key"], p["key_format"])
		if err != nil {
			return nil, fmt.Errorf("invalid peer public key: %w", err)
		}
		curve := ecdh.X25519()
		priv, err := curve.NewPrivateKey(privBytes)
		if err != nil {
			return nil, err
		}
		pub, err := curve.NewPublicKey(peerBytes)
		if err != nil {
			return nil, err
		}
		secret, err := priv.ECDH(pub)
		if err != nil {
			return nil, err
		}
		return formatOutputBytes(secret, p["format"]), nil
	})

	Register(OpSpec{
		ID:       "jwt_decode",
		Category: CategoryAsymmetric,
		Name:     "JWT Decode & Verify",
		Summary:  "Decode JWT header, payload, and timestamps; optionally verify HS/RS/ES/EdDSA signatures.",
		Params: []ParamSpec{
			{Key: "secret_or_key", Label: "Secret / Public Key (Optional)", Kind: ParamSecret, Default: "", Placeholder: "HMAC secret or PEM/SSH public key"},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return jwtDecodeAndVerify(strings.TrimSpace(string(input)), strings.TrimSpace(p["secret_or_key"]))
	})

	Register(OpSpec{
		ID:       "jwt_sign",
		Category: CategoryAsymmetric,
		Name:     "JWT Sign",
		Summary:  "Sign a JSON payload as a compact JWT (HS256/HS384/HS512/EdDSA).",
		Params: []ParamSpec{
			{Key: "algorithm", Label: "Algorithm", Kind: ParamSelect, Default: "HS256", Options: []ParamOption{
				{Value: "HS256", Label: "HS256"},
				{Value: "HS384", Label: "HS384"},
				{Value: "HS512", Label: "HS512"},
				{Value: "EdDSA", Label: "EdDSA"},
			}},
			{Key: "secret_or_key", Label: "Secret / Private Key", Kind: ParamSecret, Default: ""},
		},
	}, func(_ context.Context, input []byte, p map[string]string) ([]byte, error) {
		return jwtSign(input, p["algorithm"], p["secret_or_key"])
	})

	Register(OpSpec{
		ID:       "pem_cert_inspect",
		Category: CategoryAsymmetric,
		Name:     "PEM / X.509 / SSH Key Inspect",
		Summary:  "Inspect X.509 certificates, CSRs, PKCS#8/PKCS#1/SEC1/OpenSSH keys with fingerprints.",
	}, func(_ context.Context, input []byte, _ map[string]string) ([]byte, error) {
		return inspectPEMOrSSH(input)
	})
}

func ecdsaDigest(c elliptic.Curve, msg []byte) []byte {
	if c == elliptic.P384() {
		s := sha512.Sum384(msg)
		return s[:]
	}
	s := sha256.Sum256(msg)
	return s[:]
}

func parseRSAPublicKey(raw string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(raw)))
	if block == nil {
		return nil, errors.New("expected PEM-encoded RSA public key")
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			return pub, nil
		}
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rk, ok := pub.(*rsa.PublicKey); ok {
			return rk, nil
		}
	}
	if rk, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rk, nil
	}
	return nil, errors.New("failed to parse RSA public key from PEM")
}

func parseRSAPrivateKey(raw string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(raw)))
	if block == nil {
		return nil, errors.New("expected PEM-encoded RSA private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
	}
	return nil, errors.New("failed to parse RSA private key from PEM")
}

func parseECDSAPrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(raw)))
	if block == nil {
		return nil, errors.New("expected PEM-encoded ECDSA private key")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if ek, ok := k.(*ecdsa.PrivateKey); ok {
			return ek, nil
		}
	}
	return nil, errors.New("failed to parse ECDSA private key from PEM")
}

func parseECDSAPublicKey(raw string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(raw)))
	if block == nil {
		return nil, errors.New("expected PEM-encoded ECDSA public key")
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			return pub, nil
		}
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if ek, ok := pub.(*ecdsa.PublicKey); ok {
			return ek, nil
		}
	}
	return nil, errors.New("failed to parse ECDSA public key from PEM")
}

func parseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "-----BEGIN ") {
		if k, err := ssh.ParseRawPrivateKey([]byte(s)); err == nil {
			if ek, ok := k.(*ed25519.PrivateKey); ok {
				return *ek, nil
			}
			if ek, ok := k.(ed25519.PrivateKey); ok {
				return ek, nil
			}
		}
		if block, _ := pem.Decode([]byte(s)); block != nil {
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if ek, ok := k.(ed25519.PrivateKey); ok {
					return ek, nil
				}
			}
		}
		return nil, errors.New("failed to parse Ed25519 private key from PEM/OpenSSH")
	}
	if b, err := decodeHexTolerant([]byte(s)); err == nil {
		if len(b) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(b), nil
		}
		if len(b) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(b), nil
		}
	}
	if b, err := decodeBase64Flexible([]byte(s), "auto"); err == nil {
		if len(b) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(b), nil
		}
		if len(b) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(b), nil
		}
	}
	return nil, errors.New("expected Ed25519 private key in PEM, OpenSSH, Hex, or Base64 (32B seed or 64B key)")
}

func parseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "ssh-ed25519 ") {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
		if err != nil {
			return nil, err
		}
		if cp, ok := pk.(ssh.CryptoPublicKey); ok {
			if ek, ok := cp.CryptoPublicKey().(ed25519.PublicKey); ok {
				return ek, nil
			}
		}
		return nil, errors.New("OpenSSH key is not Ed25519")
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM block")
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			if ek, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				return ek, nil
			}
		}
		if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if ek, ok := pub.(ed25519.PublicKey); ok {
				return ek, nil
			}
		}
		return nil, errors.New("PEM block does not contain an Ed25519 public key")
	}
	if b, err := decodeHexTolerant([]byte(s)); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := decodeBase64Flexible([]byte(s), "auto"); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("expected Ed25519 public key in OpenSSH, PEM, Hex, or Base64 (32B)")
}

func jwtSign(payload []byte, alg, secretOrKey string) ([]byte, error) {
	if !json.Valid(payload) {
		return nil, errors.New("JWT payload must be valid JSON")
	}
	alg = strings.ToUpper(strings.TrimSpace(alg))
	if alg == "EDDSA" {
		alg = "EdDSA"
	}
	hdrJSON, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	hB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	pB64 := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := hB64 + "." + pB64

	var sig []byte
	switch alg {
	case "HS256":
		m := hmac.New(sha256.New, []byte(secretOrKey))
		m.Write([]byte(signingInput))
		sig = m.Sum(nil)
	case "HS384":
		m := hmac.New(sha512.New384, []byte(secretOrKey))
		m.Write([]byte(signingInput))
		sig = m.Sum(nil)
	case "HS512":
		m := hmac.New(sha512.New, []byte(secretOrKey))
		m.Write([]byte(signingInput))
		sig = m.Sum(nil)
	case "EdDSA":
		priv, err := parseEd25519PrivateKey(secretOrKey)
		if err != nil {
			return nil, err
		}
		sig = ed25519.Sign(priv, []byte(signingInput))
	default:
		return nil, fmt.Errorf("unsupported JWT signing algorithm %q", alg)
	}
	return []byte(signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)), nil
}

func jwtDecodeAndVerify(token, secretOrKey string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format: expected 3 dot-separated parts, got %d", len(parts))
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header base64url: %w", err)
	}
	payRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload base64url: %w", err)
	}
	sigRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil {
		return nil, fmt.Errorf("invalid JWT signature base64url: %w", err)
	}

	var hdr map[string]any
	_ = json.Unmarshal(hdrRaw, &hdr)
	var pay map[string]any
	_ = json.Unmarshal(payRaw, &pay)

	prettyHdr, _ := json.MarshalIndent(hdr, "", "  ")
	prettyPay, _ := json.MarshalIndent(pay, "", "  ")

	var b strings.Builder
	b.WriteString("=== HEADER ===\n")
	b.Write(prettyHdr)
	b.WriteString("\n\n=== PAYLOAD ===\n")
	b.Write(prettyPay)

	// Human-readable timestamps for standard registered claims.
	tsLines := make([]string, 0, 3)
	for _, claim := range []string{"iat", "nbf", "exp"} {
		if v, ok := pay[claim]; ok {
			if f, ok := v.(float64); ok {
				t := time.Unix(int64(f), 0).UTC()
				tsLines = append(tsLines, fmt.Sprintf("%-4s %d (%s)", claim+":", int64(f), t.Format(time.RFC3339)))
			}
		}
	}
	if len(tsLines) > 0 {
		b.WriteString("\n\n=== TIMESTAMPS (UTC) ===\n")
		b.WriteString(strings.Join(tsLines, "\n"))
	}

	alg, _ := hdr["alg"].(string)
	b.WriteString("\n\n=== SIGNATURE ===\n")
	if secretOrKey == "" {
		fmt.Fprintf(&b, "Algorithm: %s (not verified; provide secret or public key)", alg)
		return []byte(b.String()), nil
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	valid, verifyErr := verifyJWTSignature(alg, signingInput, sigRaw, secretOrKey)
	if verifyErr != nil {
		fmt.Fprintf(&b, "Algorithm: %s\nStatus: ERROR (%s)", alg, verifyErr.Error())
	} else if valid {
		fmt.Fprintf(&b, "Algorithm: %s\nStatus: VALID SIGNATURE", alg)
	} else {
		fmt.Fprintf(&b, "Algorithm: %s\nStatus: INVALID SIGNATURE", alg)
	}
	return []byte(b.String()), nil
}

func verifyJWTSignature(alg string, signingInput, sig []byte, secretOrKey string) (bool, error) {
	switch alg {
	case "HS256":
		m := hmac.New(sha256.New, []byte(secretOrKey))
		m.Write(signingInput)
		return hmac.Equal(m.Sum(nil), sig), nil
	case "HS384":
		m := hmac.New(sha512.New384, []byte(secretOrKey))
		m.Write(signingInput)
		return hmac.Equal(m.Sum(nil), sig), nil
	case "HS512":
		m := hmac.New(sha512.New, []byte(secretOrKey))
		m.Write(signingInput)
		return hmac.Equal(m.Sum(nil), sig), nil
	case "RS256":
		pub, err := parseRSAPublicKey(secretOrKey)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil, nil
	case "ES256":
		pub, err := parseECDSAPublicKey(secretOrKey)
		if err != nil {
			return false, err
		}
		if pub.Curve != elliptic.P256() {
			return false, errors.New("JWT ES256 requires a P-256 (secp256r1) ECDSA public key")
		}
		sum := sha256.Sum256(signingInput)
		// JWT ES256 signatures are raw R||S (64 bytes), fallback to strict trailing-free ASN.1 DER if different length.
		if len(sig) == 64 {
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			return ecdsa.Verify(pub, sum[:], r, s), nil
		}
		var es struct {
			R, S *big.Int
		}
		if rest, err := asn1.Unmarshal(sig, &es); err == nil && len(rest) == 0 && es.R != nil && es.S != nil {
			return ecdsa.Verify(pub, sum[:], es.R, es.S), nil
		}
		return false, nil
	case "EdDSA":
		pub, err := parseEd25519PublicKey(secretOrKey)
		if err != nil {
			return false, err
		}
		if len(sig) != ed25519.SignatureSize {
			return false, fmt.Errorf("expected %d-byte Ed25519 signature, got %d", ed25519.SignatureSize, len(sig))
		}
		return ed25519.Verify(pub, signingInput, sig), nil
	default:
		return false, fmt.Errorf("unsupported JWT verification algorithm %q", alg)
	}
}

func inspectPEMOrSSH(input []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, errors.New("input is empty")
	}

	// OpenSSH authorized_keys format.
	if bytes.HasPrefix(trimmed, []byte("ssh-")) || bytes.HasPrefix(trimmed, []byte("ecdsa-sha2-")) {
		pk, comment, _, _, err := ssh.ParseAuthorizedKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("failed to parse OpenSSH public key: %w", err)
		}
		var b strings.Builder
		b.WriteString("Type: OpenSSH Public Key\n")
		fmt.Fprintf(&b, "Key Algorithm: %s\n", pk.Type())
		if comment != "" {
			fmt.Fprintf(&b, "Comment: %s\n", comment)
		}
		fmt.Fprintf(&b, "SHA256 Fingerprint: %s", ssh.FingerprintSHA256(pk))
		return []byte(b.String()), nil
	}

	block, _ := pem.Decode(trimmed)
	if block == nil {
		return nil, errors.New("no PEM block or OpenSSH public key found")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "PEM Block Type: %s\n", block.Type)
	fp := sha256.Sum256(block.Bytes)
	fmt.Fprintf(&b, "SHA-256 Fingerprint: %s\n", colonHex(fp[:]))

	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse X.509 certificate: %w", err)
		}
		fmt.Fprintf(&b, "Subject: %s\n", cert.Subject.String())
		fmt.Fprintf(&b, "Issuer: %s\n", cert.Issuer.String())
		fmt.Fprintf(&b, "Serial: %s\n", cert.SerialNumber.Text(16))
		fmt.Fprintf(&b, "Not Before: %s\n", cert.NotBefore.UTC().Format(time.RFC3339))
		fmt.Fprintf(&b, "Not After: %s\n", cert.NotAfter.UTC().Format(time.RFC3339))
		if len(cert.DNSNames) > 0 {
			fmt.Fprintf(&b, "DNS SANs: %s\n", strings.Join(cert.DNSNames, ", "))
		}
		if len(cert.IPAddresses) > 0 {
			ips := make([]string, len(cert.IPAddresses))
			for i, ip := range cert.IPAddresses {
				ips[i] = ip.String()
			}
			fmt.Fprintf(&b, "IP SANs: %s\n", strings.Join(ips, ", "))
		}
		fmt.Fprintf(&b, "Public Key: %s", describePublicKey(cert.PublicKey))
		return []byte(b.String()), nil

	case "CERTIFICATE REQUEST":
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CSR: %w", err)
		}
		fmt.Fprintf(&b, "Subject: %s\n", csr.Subject.String())
		if len(csr.DNSNames) > 0 {
			fmt.Fprintf(&b, "DNS SANs: %s\n", strings.Join(csr.DNSNames, ", "))
		}
		fmt.Fprintf(&b, "Public Key: %s", describePublicKey(csr.PublicKey))
		return []byte(b.String()), nil

	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKIX public key: %w", err)
		}
		fmt.Fprintf(&b, "Public Key: %s", describePublicKey(pub))
		return []byte(b.String()), nil

	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "Public Key: %s", describePublicKey(pub))
		return []byte(b.String()), nil

	case "PRIVATE KEY":
		priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "Private Key (PKCS#8): %s", describePrivateKey(priv))
		return []byte(b.String()), nil

	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "Private Key (PKCS#1): %s", describePrivateKey(priv))
		return []byte(b.String()), nil

	case "EC PRIVATE KEY":
		priv, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "Private Key (SEC1): %s", describePrivateKey(priv))
		return []byte(b.String()), nil

	case "OPENSSH PRIVATE KEY":
		priv, err := ssh.ParseRawPrivateKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("failed to parse OpenSSH private key: %w", err)
		}
		fmt.Fprintf(&b, "Private Key (OpenSSH): %s", describePrivateKey(priv))
		return []byte(b.String()), nil

	default:
		fmt.Fprintf(&b, "DER Byte Length: %d", len(block.Bytes))
		return []byte(b.String()), nil
	}
}

func describePublicKey(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s (%d-bit)", k.Curve.Params().Name, k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "Ed25519 (256-bit)"
	case *ecdh.PublicKey:
		return "ECDH X25519 (256-bit)"
	default:
		return fmt.Sprintf("%T", pub)
	}
}

func describePrivateKey(priv any) string {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA %d-bit", k.N.BitLen())
	case *ecdsa.PrivateKey:
		return fmt.Sprintf("ECDSA %s (%d-bit)", k.Curve.Params().Name, k.Curve.Params().BitSize)
	case ed25519.PrivateKey:
		return "Ed25519 (256-bit)"
	case *ed25519.PrivateKey:
		return "Ed25519 (256-bit)"
	case *ecdh.PrivateKey:
		return "ECDH X25519 (256-bit)"
	default:
		return fmt.Sprintf("%T", priv)
	}
}

func colonHex(data []byte) string {
	s := strings.ToUpper(hex.EncodeToString(data))
	var b strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}
