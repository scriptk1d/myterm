/**
 * @file totp.go
 * @brief Pure-Go RFC 6238 / RFC 4226 TOTP and HOTP one-time password generator and otpauth:// URI codec.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
// Package totp implements RFC 6238 Time-Based One-Time Password (TOTP) and
// RFC 4226 HMAC-Based One-Time Password (HOTP) generation and otpauth:// URI parsing.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config holds normalized parameters for RFC 6238 TOTP and RFC 4226 HOTP code generation.
type Config struct {
	Type      string // "totp" (default) or "hotp"
	Secret    string // Base32-encoded shared secret (whitespace/hyphens stripped, uppercase)
	Algorithm string // "SHA1" (default), "SHA256", or "SHA512"
	Digits    int    // 6 (default), 7, or 8
	Period    int    // Time step in seconds (default 30, TOTP only)
	Counter   uint64 // Moving factor counter (HOTP only)
	Issuer    string
	Account   string
}

// Parse accepts either a raw Base32 secret (such as "JBSWY3DPEHPK3PXP" or "JBSW Y3DP-EHPK 3PXP")
// or a standard otpauth://totp/... or otpauth://hotp/... URI.
func Parse(raw string) (Config, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Config{}, errors.New("totp: empty secret or otpauth URI")
	}

	cfg := Config{
		Type:      "totp",
		Algorithm: "SHA1",
		Digits:    6,
		Period:    30,
	}

	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return Config{}, fmt.Errorf("totp: invalid otpauth URI: %w", err)
		}
		otpType := strings.ToLower(strings.TrimSpace(u.Host))
		switch otpType {
		case "totp", "hotp":
			cfg.Type = otpType
		default:
			return Config{}, fmt.Errorf("totp: unsupported otpauth type %q (expected totp or hotp)", u.Host)
		}

		// net/url.Parse already percent-decodes u.Path; do not double-unescape %2B / %25 labels.
		label := strings.TrimPrefix(u.Path, "/")
		if parts := strings.SplitN(label, ":", 2); len(parts) == 2 {
			cfg.Issuer = strings.TrimSpace(parts[0])
			cfg.Account = strings.TrimSpace(parts[1])
		} else {
			cfg.Account = strings.TrimSpace(label)
		}

		q := u.Query()
		cfg.Secret = normalizeBase32(q.Get("secret"))
		if iss := strings.TrimSpace(q.Get("issuer")); iss != "" {
			cfg.Issuer = iss
		}
		if alg := normalizeAlgorithm(q.Get("algorithm")); alg != "" {
			cfg.Algorithm = alg
		} else if strings.TrimSpace(q.Get("algorithm")) != "" {
			return Config{}, fmt.Errorf("totp: unsupported algorithm %q", q.Get("algorithm"))
		}
		if dStr := strings.TrimSpace(q.Get("digits")); dStr != "" {
			d, dErr := strconv.Atoi(dStr)
			if dErr != nil || (d != 6 && d != 7 && d != 8) {
				return Config{}, fmt.Errorf("totp: invalid digits %q (must be 6, 7, or 8)", dStr)
			}
			cfg.Digits = d
		}
		if pStr := strings.TrimSpace(q.Get("period")); pStr != "" {
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 5 || p > 300 {
				return Config{}, fmt.Errorf("totp: invalid period %q", pStr)
			}
			cfg.Period = p
		}
		if cStr := strings.TrimSpace(q.Get("counter")); cStr != "" {
			ctr, cErr := strconv.ParseUint(cStr, 10, 64)
			if cErr != nil {
				return Config{}, fmt.Errorf("totp: invalid counter %q", cStr)
			}
			cfg.Counter = ctr
		}
	} else {
		cfg.Secret = normalizeBase32(trimmed)
	}

	if cfg.Secret == "" {
		return Config{}, errors.New("totp: missing Base32 secret")
	}
	decodedKey, err := decodeBase32Secret(cfg.Secret)
	if err != nil {
		return Config{}, fmt.Errorf("totp: invalid Base32 secret: %w", err)
	}
	clear(decodedKey)
	return cfg, nil
}

// FormatURI encodes cfg as a canonical otpauth:// URI string.
func (c Config) FormatURI() string {
	otpType := strings.ToLower(strings.TrimSpace(c.Type))
	if otpType != "hotp" {
		otpType = "totp"
	}
	alg := strings.ToUpper(strings.TrimSpace(c.Algorithm))
	if alg != "SHA256" && alg != "SHA512" {
		alg = "SHA1"
	}
	digits := c.Digits
	if digits != 7 && digits != 8 {
		digits = 6
	}
	period := c.Period
	if period <= 0 {
		period = 30
	}

	label := strings.TrimSpace(c.Account)
	iss := strings.TrimSpace(c.Issuer)
	if iss != "" && label != "" {
		label = iss + ":" + label
	} else if label == "" {
		label = iss
	}

	q := url.Values{}
	q.Set("secret", normalizeBase32(c.Secret))
	if iss != "" {
		q.Set("issuer", iss)
	}
	q.Set("algorithm", alg)
	q.Set("digits", strconv.Itoa(digits))
	if otpType == "hotp" {
		q.Set("counter", strconv.FormatUint(c.Counter, 10))
	} else {
		q.Set("period", strconv.Itoa(period))
	}

	u := url.URL{
		Scheme:   "otpauth",
		Host:     otpType,
		Path:     "/" + label,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// GenerateAt computes the TOTP code and remaining validity seconds at timestamp at.
func GenerateAt(rawSecretOrURI string, at time.Time) (code string, remainingSec int, err error) {
	cfg, err := Parse(rawSecretOrURI)
	if err != nil {
		return "", 0, err
	}
	if cfg.Type == "hotp" {
		code, err := cfg.GenerateHOTPAt(cfg.Counter)
		return code, 0, err
	}
	return cfg.GenerateAt(at)
}

// GenerateLiveOTP computes the OTP code, remaining seconds, and period in seconds at timestamp now.
// For HOTP URIs, remainingSec and periodSec are 0.
func GenerateLiveOTP(raw string, now time.Time) (code string, remainingSec int, periodSec int, err error) {
	cfg, err := Parse(raw)
	if err != nil {
		return "", 0, 0, err
	}
	if cfg.Type == "hotp" {
		code, err = cfg.GenerateHOTPAt(cfg.Counter)
		return code, 0, 0, err
	}
	period := cfg.Period
	if period <= 0 {
		period = 30
	}
	code, rem, err := cfg.GenerateAt(now)
	if err != nil {
		return "", 0, 0, err
	}
	return code, rem, period, nil
}

// GenerateNow computes the current TOTP code and remaining validity seconds using time.Now().
func GenerateNow(rawSecretOrURI string) (code string, remainingSec int, err error) {
	return GenerateAt(rawSecretOrURI, time.Now())
}

// GenerateHOTP computes an RFC 4226 HOTP code for the given counter.
func GenerateHOTP(rawSecretOrURI string, counter uint64) (string, error) {
	cfg, err := Parse(rawSecretOrURI)
	if err != nil {
		return "", err
	}
	return cfg.GenerateHOTPAt(counter)
}

func resolveValidAlgorithm(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "SHA1", nil
	}
	alg := normalizeAlgorithm(raw)
	if alg == "" {
		return "", fmt.Errorf("totp: unsupported algorithm %q", raw)
	}
	return alg, nil
}

// GenerateHOTPAt computes an RFC 4226 HOTP code for cfg and counter.
func (c Config) GenerateHOTPAt(counter uint64) (string, error) {
	alg, err := resolveValidAlgorithm(c.Algorithm)
	if err != nil {
		return "", err
	}
	key, err := decodeBase32Secret(normalizeBase32(c.Secret))
	if err != nil {
		return "", err
	}
	defer clear(key)

	digits := c.Digits
	if digits != 7 && digits != 8 {
		digits = 6
	}
	return computeHOTP(key, counter, alg, digits), nil
}

// GenerateAt computes the TOTP code for cfg at timestamp at.
func (c Config) GenerateAt(at time.Time) (code string, remainingSec int, err error) {
	alg, err := resolveValidAlgorithm(c.Algorithm)
	if err != nil {
		return "", 0, err
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return "", 0, errors.New("totp: negative unix timestamp is not supported")
	}
	key, err := decodeBase32Secret(normalizeBase32(c.Secret))
	if err != nil {
		return "", 0, err
	}
	defer clear(key)

	period := c.Period
	if period <= 0 {
		period = 30
	}
	digits := c.Digits
	if digits != 7 && digits != 8 {
		digits = 6
	}

	counter := uint64(unixSec / int64(period))
	rem := period - int(unixSec%int64(period))
	return computeHOTP(key, counter, alg, digits), rem, nil
}

func computeHOTP(key []byte, counter uint64, algorithm string, digits int) string {
	var hashFn func() hash.Hash
	switch normalizeAlgorithm(algorithm) {
	case "SHA256":
		hashFn = sha256.New
	case "SHA512":
		hashFn = sha512.New
	default:
		hashFn = sha1.New
	}

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(hashFn, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(1000000)
	switch digits {
	case 7:
		mod = 10000000
	case 8:
		mod = 100000000
	}
	otp := binCode % mod
	return fmt.Sprintf("%0*d", digits, otp)
}

func isASCIIWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func containsWordBounded(haystack, needle string) bool {
	start := 0
	for {
		idx := strings.Index(haystack[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isASCIIWordChar(haystack[pos-1])
		rightOK := end == len(haystack) || !isASCIIWordChar(haystack[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

// LooksLikeOTPChallenge reports whether an SSH Keyboard-Interactive prompt question is asking for a 2FA/OTP token.
func LooksLikeOTPChallenge(question string) bool {
	q := strings.ToLower(strings.TrimSpace(question))
	for _, phrase := range []string{
		"verification code",
		"authenticator",
		"one-time",
		"one time",
		"passcode",
		"dynamic code",
		"mfa code",
	} {
		if strings.Contains(q, phrase) {
			return true
		}
	}
	for _, word := range []string{"otp", "totp", "2fa", "mfa", "token"} {
		if containsWordBounded(q, word) {
			return true
		}
	}
	return false
}

func normalizeAlgorithm(raw string) string {
	u := strings.ToUpper(strings.TrimSpace(raw))
	u = strings.ReplaceAll(u, "HMAC-", "")
	u = strings.ReplaceAll(u, "-", "")
	switch u {
	case "SHA1":
		return "SHA1"
	case "SHA256":
		return "SHA256"
	case "SHA512":
		return "SHA512"
	default:
		return ""
	}
}

func normalizeBase32(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		if r == ' ' || r == '-' || r == '=' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func decodeBase32Secret(clean string) ([]byte, error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return enc.DecodeString(clean)
}
