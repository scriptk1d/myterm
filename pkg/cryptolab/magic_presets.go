// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file magic_presets.go
 * @brief Non-destructive Magic auto-detector and built-in DevOps/security recipe presets.
 */

package cryptolab

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

var (
	magicRegexOnce  sync.Once
	magicJWTRe      *regexp.Regexp
	magicHexRe      *regexp.Regexp
	magicBase64Re   *regexp.Regexp
	magicURLEncRe   *regexp.Regexp
	magicHTMLEntRe  *regexp.Regexp
	magicEpochNumRe *regexp.Regexp
)

func initMagicRegexes() {
	magicRegexOnce.Do(func() {
		magicJWTRe = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)
		magicHexRe = regexp.MustCompile(`^(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s:,\-]*){4,}$`)
		magicBase64Re = regexp.MustCompile(`^[A-Za-z0-9+/=_\-\s]{8,}$`)
		magicURLEncRe = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
		magicHTMLEntRe = regexp.MustCompile(`&(amp|lt|gt|quot|#39|#x[0-9a-fA-F]+|#[0-9]+);`)
		magicEpochNumRe = regexp.MustCompile(`^\d{10}(\d{3})?(\d{3})?(\d{3})?$`)
	})
}

// DetectMagic inspects input non-destructively and returns ranked decoding/inspection suggestions.
func DetectMagic(input []byte) []MagicSuggestion {
	initMagicRegexes()
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil
	}
	s := string(trimmed)
	ctx := context.Background()
	suggestions := make([]MagicSuggestion, 0, 6)

	addIfOK := func(label, conf string, steps []RecipeStep) {
		res, err := Bake(ctx, trimmed, steps)
		if err != nil || len(res.Output) == 0 {
			return
		}
		suggestions = append(suggestions, MagicSuggestion{
			Label:      label,
			Confidence: conf,
			Steps:      steps,
			Preview:    makePreview(res.Output, 160),
		})
	}

	// 1. JWT
	if magicJWTRe.MatchString(s) {
		addIfOK("Decode JWT Token", "high", []RecipeStep{
			{ID: "m_jwt", OpID: "jwt_decode"},
		})
	}

	// 2. PEM / X.509 / OpenSSH key
	if strings.HasPrefix(s, "-----BEGIN ") || strings.HasPrefix(s, "ssh-ed25519 ") || strings.HasPrefix(s, "ssh-rsa ") || strings.HasPrefix(s, "ecdsa-sha2-") {
		addIfOK("Inspect PEM / X.509 / SSH Key", "high", []RecipeStep{
			{ID: "m_pem", OpID: "pem_cert_inspect"},
		})
	}

	// 3. Binary compression magic bytes
	if len(trimmed) >= 2 && trimmed[0] == 0x1f && trimmed[1] == 0x8b {
		addIfOK("Gzip Decompress", "high", []RecipeStep{
			{ID: "m_gz", OpID: "gzip_decompress"},
		})
	}
	if len(trimmed) >= 2 && trimmed[0] == 0x78 && (trimmed[1] == 0x01 || trimmed[1] == 0x5e || trimmed[1] == 0x9c || trimmed[1] == 0xda) {
		addIfOK("Zlib Decompress", "medium", []RecipeStep{
			{ID: "m_zl", OpID: "zlib_decompress"},
		})
	}
	if len(trimmed) >= 4 && trimmed[0] == 0x28 && trimmed[1] == 0xb5 && trimmed[2] == 0x2f && trimmed[3] == 0xfd {
		addIfOK("Zstd Decompress", "high", []RecipeStep{
			{ID: "m_zstd", OpID: "zstd_decompress"},
		})
	}

	// 4. Valid JSON
	if (strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) || (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) {
		if json.Valid(trimmed) {
			addIfOK("JSON Beautify", "high", []RecipeStep{
				{ID: "m_json", OpID: "json_beautify"},
			})
		}
	}

	// 5. Base64 (including nested Gzip or JSON detection)
	if !magicJWTRe.MatchString(s) && magicBase64Re.MatchString(s) {
		if decoded, err := decodeBase64Flexible(trimmed, "auto"); err == nil && len(decoded) > 0 {
			if len(decoded) >= 2 && decoded[0] == 0x1f && decoded[1] == 0x8b {
				addIfOK("Base64 Decode -> Gzip Decompress", "high", []RecipeStep{
					{ID: "m_b64", OpID: "from_base64"},
					{ID: "m_gz", OpID: "gzip_decompress"},
				})
			} else if json.Valid(bytes.TrimSpace(decoded)) && (bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("{")) || bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("["))) {
				addIfOK("Base64 Decode -> JSON Beautify", "high", []RecipeStep{
					{ID: "m_b64", OpID: "from_base64"},
					{ID: "m_json", OpID: "json_beautify"},
				})
			} else if utf8.Valid(decoded) && isMostlyPrintable(decoded) {
				addIfOK("Base64 Decode", "medium", []RecipeStep{
					{ID: "m_b64", OpID: "from_base64"},
				})
			}
		}
	}

	// 6. Hexdump (xxd / hexdump -C / Wireshark) & Multi-Format Hex
	if LooksLikeHexdump(trimmed) {
		if decoded, err := DecodeHexMultiFormat(trimmed, "hexdump"); err == nil && len(decoded) > 0 {
			if len(decoded) >= 2 && decoded[0] == 0x1f && decoded[1] == 0x8b {
				addIfOK("Hexdump Decode -> Gzip Decompress", "high", []RecipeStep{
					{ID: "m_hex", OpID: "from_hex"},
					{ID: "m_gz", OpID: "gzip_decompress"},
				})
			} else {
				addIfOK("Hex / Hexdump Decode", "high", []RecipeStep{
					{ID: "m_hex", OpID: "from_hex"},
				})
			}
		}
	} else if magicHexRe.MatchString(s) || (strings.Contains(s, "0x") && strings.ContainsAny(s, "{,")) || strings.Contains(s, `\x`) {
		if decoded, err := DecodeHexMultiFormat(trimmed, "auto"); err == nil && len(decoded) > 0 {
			if len(decoded) >= 2 && decoded[0] == 0x1f && decoded[1] == 0x8b {
				addIfOK("Hex Decode -> Gzip Decompress", "high", []RecipeStep{
					{ID: "m_hex", OpID: "from_hex"},
					{ID: "m_gz", OpID: "gzip_decompress"},
				})
			} else if (utf8.Valid(decoded) && isMostlyPrintable(decoded)) || hasKnownBinaryMagic(decoded) {
				addIfOK("Hex Decode", "medium", []RecipeStep{
					{ID: "m_hex", OpID: "from_hex"},
				})
			}
		}
	}

	// 7. URL Encoding
	if magicURLEncRe.MatchString(s) {
		addIfOK("URL Decode", "medium", []RecipeStep{
			{ID: "m_url", OpID: "url_decode"},
		})
	}

	// 8. HTML Entities
	if magicHTMLEntRe.MatchString(s) {
		addIfOK("HTML Decode", "medium", []RecipeStep{
			{ID: "m_html", OpID: "html_decode"},
		})
	}

	// 9. Unix Epoch Timestamp
	if magicEpochNumRe.MatchString(s) {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 946684800 {
			addIfOK("Convert Unix Timestamp", "medium", []RecipeStep{
				{ID: "m_ts", OpID: "timestamp_convert"},
			})
		}
	}

	return suggestions
}

// BuiltinPresets returns ready-to-use DevOps and security engineering recipes.
func BuiltinPresets() []RecipePreset {
	return []RecipePreset{
		{
			ID:          "jwt_inspect",
			Name:        "JWT Decode & Verify (HS256)",
			Summary:     "Decode a JSON Web Token header, payload, and timestamps, verifying its HS256 signature.",
			SampleInput: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Im15dGVybSIsImlhdCI6MTczNTAwMDAwMH0.iJ_gQ5J8o_2mM7X0W5r5d2Q9e-7aJ8qK9fG3vP2xH1U",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "jwt_decode", Params: map[string]string{"secret_or_key": ""}},
			},
		},
		{
			ID:          "aes_gcm_b64_encrypt",
			Name:        "AES-256-GCM Encrypt -> Base64",
			Summary:     "Encrypt plaintext with AES-256-GCM (deterministic nonce) and encode output as Base64.",
			SampleInput: "service-token=myterm-v2.3.0-secret",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "aes_encrypt", Params: map[string]string{
					"mode":       "GCM",
					"key":        "0123456789abcdef0123456789abcdef",
					"key_format": "utf8",
					"iv":         "000102030405060708090a0b",
					"iv_format":  "hex",
					"gcm_layout": "nonce+ct+tag",
				}},
				{ID: "p2", OpID: "to_base64", Params: map[string]string{"variant": "std"}},
			},
		},
		{
			ID:          "b64_gzip_json",
			Name:        "Base64 -> Gzip -> JSON Beautify",
			Summary:     "Unpack a Base64-wrapped Gzip JSON payload common in webhooks and telemetry logs.",
			SampleInput: "H4sIAAAAAAACA6tWKk4tKstMTlWyUsqtLEktylXSUSouSSwpLQaK5Gcr1QIAA3/g4yIAAAA=",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "from_base64", Params: map[string]string{"variant": "auto"}},
				{ID: "p2", OpID: "gzip_decompress"},
				{ID: "p3", OpID: "json_beautify", Params: map[string]string{"indent": "2"}},
			},
		},
		{
			ID:          "hash_triage_report",
			Name:        "Hash & Checksum Triage Report",
			Summary:     "Compute MD5, SHA-1, SHA-256, SHA-512, SHA3-256, Keccak-256, BLAKE2b-256, and CRCs in one pass.",
			SampleInput: "myterm",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "hash_all"},
			},
		},
		{
			ID:          "hex_to_hexdump",
			Name:        "Hex -> Canonical Hexdump",
			Summary:     "Parse flexible hex bytes (with spaces, colons, or 0x prefixes) into a 16-byte/line hexdump.",
			SampleInput: "0x48 0x65 0x6c 0x6c 0x6f 0x20 0x6d 0x79 0x74 0x65 0x72 0x6d 0x21 0x0a 0x00 0xff",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "from_hex"},
				{ID: "p2", OpID: "to_hexdump"},
			},
		},
		{
			ID:          "hmac_webhook_sig",
			Name:        "Webhook HMAC-SHA256 Sign",
			Summary:     "Sign a JSON webhook body using HMAC-SHA256 with a shared secret key.",
			SampleInput: `{"event":"deploy.complete","env":"prod"}`,
			Steps: []RecipeStep{
				{ID: "p1", OpID: "hmac_sign", Params: map[string]string{
					"algorithm":  "SHA-256",
					"key":        "whsec_demo_secret",
					"key_format": "utf8",
					"format":     "hex_lower",
				}},
			},
		},
		{
			ID:          "url_b64_decode",
			Name:        "URL Decode -> Base64 Decode -> JSON",
			Summary:     "Decode a URL-escaped Base64 query parameter containing JSON data.",
			SampleInput: "eyJyb2xlIjoiYWRtaW4iLCJvayI6dHJ1ZX0%3D",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "url_decode", Params: map[string]string{"mode": "query"}},
				{ID: "p2", OpID: "from_base64", Params: map[string]string{"variant": "auto"}},
				{ID: "p3", OpID: "json_beautify"},
			},
		},
		{
			ID:          "ssh_key_inspect",
			Name:        "OpenSSH Key Fingerprint Inspector",
			Summary:     "Inspect an OpenSSH public key algorithm, comment, and SHA-256 fingerprint.",
			SampleInput: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@myterm.dev",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "pem_cert_inspect"},
			},
		},
		{
			ID:          "cidr_subnet_plan",
			Name:        "CIDR Subnet Planner",
			Summary:     "Compute network, broadcast, usable host range, netmask, and host count for a subnet.",
			SampleInput: "10.24.128.0/22",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "cidr_calc"},
			},
		},
		{
			ID:          "entropy_triage",
			Name:        "Entropy & Hex Preview Triage",
			Summary:     "Measure Shannon entropy of a payload to distinguish plaintext from encrypted or compressed blobs.",
			SampleInput: "The quick brown fox jumps over the lazy dog 1234567890",
			Steps: []RecipeStep{
				{ID: "p1", OpID: "entropy_analyze"},
			},
		},
	}
}

func hasKnownBinaryMagic(b []byte) bool {
	if len(b) >= 4 {
		switch {
		case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F': // ELF
			return true
		case b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G': // PNG
			return true
		case b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F': // PDF
			return true
		case b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04: // ZIP
			return true
		case b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe: // Mach-O / Java class
			return true
		case b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe: // Mach-O 64
			return true
		}
	}
	return len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
}
