// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file protect.go
 * @brief Zero-allocation fast-path DLP secret redactor, URI credential masker, and terminal paste safety analyzer.
 * @ingroup dataprotect
 */
// Package dataprotect provides real-time credential masking, Data Loss Prevention (DLP)
// log/export secret redaction, multi-line & destructive command paste safety analysis,
// and master password entropy evaluation for myterm.
package dataprotect

import (
	"bytes"
	"crypto/sha256"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

const (
	MaskedPlaceholder   = "••••••••"
	redactQuerySentinel = "__MYTERM_DLP_MASK_9f3c7a__"
)

var sensitiveParamNames = map[string]bool{
	"password":              true,
	"pass":                  true,
	"passwd":                true,
	"pwd":                   true,
	"passphrase":            true,
	"key_passphrase":        true,
	"token":                 true,
	"access_token":          true,
	"refresh_token":         true,
	"auth_token":            true,
	"api_key":               true,
	"x_api_key":             true,
	"apikey":                true,
	"secret":                true,
	"secret_key":            true,
	"client_secret":         true,
	"private_key":           true,
	"aws_secret_access_key": true,
	"authorization":         true,
	"cookie":                true,
	"set_cookie":            true,
}

func isSensitiveKey(k string) bool {
	clean := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")
	if sensitiveParamNames[clean] {
		return true
	}
	return strings.HasSuffix(clean, "_password") ||
		strings.HasSuffix(clean, "_secret") ||
		strings.HasSuffix(clean, "_token") ||
		strings.HasSuffix(clean, "_apikey") ||
		strings.HasSuffix(clean, "_api_key") ||
		strings.HasSuffix(clean, "_passphrase")
}

// Bounded lock-free memo cache for RedactURI keyed strictly by SHA-256 digest (never pinning plaintext URIs in heap RAM).
var (
	redactURICache      sync.Map
	redactURICacheCount int64
	redactURICacheMu    sync.Mutex
)

// RedactURI masks userinfo passwords, sensitive query parameters, and sensitive URL fragments in a session URI
// for safe UI display without altering host, port, or benign parameters.
func RedactURI(rawURI string) string {
	// Ultra-fast O(N) zero-alloc bypass when URI has neither userinfo '@', query '?', nor fragment '#'
	if rawURI == "" || !strings.Contains(rawURI, "://") {
		return rawURI
	}
	if strings.IndexByte(rawURI, '@') < 0 && strings.IndexByte(rawURI, '?') < 0 && strings.IndexByte(rawURI, '#') < 0 {
		return rawURI
	}
	cacheKey := sha256.Sum256([]byte(rawURI))
	if cached, ok := redactURICache.Load(cacheKey); ok {
		return cached.(string)
	}
	res := transformURISecrets(rawURI, false)
	redactURICacheMu.Lock()
	if redactURICacheCount >= 2048 {
		redactURICache.Range(func(k, _ any) bool {
			redactURICache.Delete(k)
			return true
		})
		redactURICacheCount = 0
	}
	redactURICache.Store(cacheKey, res)
	redactURICacheCount++
	redactURICacheMu.Unlock()
	return res
}

// StripURISecrets completely removes embedded passwords, secret query parameters, and secret fragment values
// from a session URI so exported team-share backup bundles contain zero credentials.
func StripURISecrets(rawURI string) string {
	if rawURI == "" || !strings.Contains(rawURI, "://") {
		return rawURI
	}
	if strings.IndexByte(rawURI, '@') < 0 && strings.IndexByte(rawURI, '?') < 0 && strings.IndexByte(rawURI, '#') < 0 {
		return rawURI
	}
	return transformURISecrets(rawURI, true)
}

func transformQueryMapSecrets(raw string, strip bool) (string, bool) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return raw, false
	}
	qChanged := false
	for k := range q {
		if isSensitiveKey(k) {
			qChanged = true
			if strip {
				q.Del(k)
			} else {
				q.Set(k, redactQuerySentinel)
			}
		}
	}
	if !qChanged {
		return raw, false
	}
	return q.Encode(), true
}

func transformURISecrets(rawURI string, strip bool) string {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" || !strings.Contains(trimmed, "://") {
		return rawURI
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return func() *regexp.Regexp { initDLPRegexes(); return reURIPassword }().ReplaceAllString(rawURI, "${1}[REDACTED]@")
	}

	changed := false
	hasMaskedPassword := false
	maskedUsername := ""

	if u.User != nil {
		username := u.User.Username()
		if _, hasPw := u.User.Password(); hasPw {
			changed = true
			if strip {
				if username != "" {
					u.User = url.User(username)
				} else {
					u.User = nil
				}
			} else {
				hasMaskedPassword = true
				maskedUsername = username
				u.User = url.User(username)
			}
		}
	}

	if u.RawQuery != "" {
		if enc, ok := transformQueryMapSecrets(u.RawQuery, strip); ok {
			changed = true
			u.RawQuery = enc
		}
	}

	if u.Fragment != "" && strings.Contains(u.Fragment, "=") {
		if enc, ok := transformQueryMapSecrets(u.Fragment, strip); ok {
			changed = true
			u.Fragment = enc
			u.RawFragment = ""
		}
	}

	if !changed {
		return rawURI
	}

	out := u.String()
	if !strip {
		out = strings.ReplaceAll(out, "="+redactQuerySentinel, "="+MaskedPlaceholder)
		out = strings.ReplaceAll(out, "%3D"+redactQuerySentinel, "%3D"+MaskedPlaceholder)
		if hasMaskedPassword {
			prefix := u.Scheme + "://"
			if strings.HasPrefix(out, prefix) {
				rest := out[len(prefix):]
				if maskedUsername != "" {
					escUser := url.User(maskedUsername).String() + "@"
					if strings.HasPrefix(rest, escUser) {
						out = prefix + strings.TrimSuffix(escUser, "@") + ":" + MaskedPlaceholder + "@" + rest[len(escUser):]
					}
				} else {
					rest = strings.TrimPrefix(rest, "@")
					out = prefix + ":" + MaskedPlaceholder + "@" + rest
				}
			}
		}
	}
	return out
}

var (
	dlpRegexOnce     sync.Once
	rePEMPrivateKey  *regexp.Regexp
	reURIPassword    *regexp.Regexp
	reBearerToken    *regexp.Regexp
	reDigestAuth     *regexp.Regexp
	reJWT            *regexp.Regexp
	reAWSAccessKey   *regexp.Regexp
	reKeyValueQuoted *regexp.Regexp
	reKeyValueSec    *regexp.Regexp
)

func initDLPRegexes() {
	dlpRegexOnce.Do(func() {
		rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
		reURIPassword = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)([^@\s/]+)@`)
		reBearerToken = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+|Bearer\s+)([A-Za-z0-9\-._~+/]+=*)`)
		reDigestAuth = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*Digest\s+)([^\r\n]+)`)
		reJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
		reAWSAccessKey = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
		reKeyValueQuoted = regexp.MustCompile(`(?i)(["']?\b(?:password|passwd|pwd|pass|passphrase|key[_-]?passphrase|x[_-]?api[_-]?key|api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|authorization|set[_-]?cookie|cookie)\b["']?\s*[=:]\s*)(?:"([^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)"|'([^'\r\n]*)')`)
		reKeyValueSec = regexp.MustCompile(`(?i)\b(password|passwd|pwd|pass|passphrase|key[_-]?passphrase|x[_-]?api[_-]?key|api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|set[_-]?cookie|cookie)\s*([=:])\s*([^\s"'&;,}]+)`)
	})
}

// dlpMask flags which specific regex rules could possibly match input, skipping NFA regex engine 99.9% of the time!
const (
	dlpFlagPEM    uint8 = 1 << 0
	dlpFlagURI    uint8 = 1 << 1
	dlpFlagBearer uint8 = 1 << 2
	dlpFlagJWT    uint8 = 1 << 3
	dlpFlagAWS    uint8 = 1 << 4
	dlpFlagKV     uint8 = 1 << 5
)

func containsFoldToken(s, lowerNeedle string) bool {
	nLen := len(lowerNeedle)
	hLen := len(s)
	if hLen < nLen {
		return false
	}
	c0Lo := lowerNeedle[0]
	c0Hi := c0Lo - ('a' - 'A')
	off := 0
	limit := hLen - nLen
	for off <= limit {
		sub := s[off : limit+1]
		iLo := strings.IndexByte(sub, c0Lo)
		iHi := strings.IndexByte(sub, c0Hi)
		var rel int
		if iLo < 0 {
			if iHi < 0 {
				return false
			}
			rel = iHi
		} else if iHi < 0 || iLo < iHi {
			rel = iLo
		} else {
			rel = iHi
		}
		pos := off + rel
		match := true
		for j := 1; j < nLen; j++ {
			sc := s[pos+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 'a' - 'A'
			}
			if sc != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
		off = pos + 1
	}
	return false
}

// probeCandidateSecretFlags performs a zero-allocation byte pre-filter so clean terminal output,
// compiler logs, and binary telemetry frames skip all 6 NFA regex passes in ~15ns!
func probeCandidateSecretFlags(s string) uint8 {
	if len(s) < 6 {
		return 0
	}
	var flags uint8
	if strings.Contains(s, "PRIVATE KEY-----") {
		flags |= dlpFlagPEM
	}
	if strings.IndexByte(s, '@') >= 0 && strings.Contains(s, "://") {
		flags |= dlpFlagURI
	}
	if containsFoldToken(s, "bearer ") || containsFoldToken(s, "bearer\t") || containsFoldToken(s, "authorization") {
		flags |= dlpFlagBearer
	}
	if strings.Contains(s, "eyJ") && strings.IndexByte(s, '.') >= 0 {
		flags |= dlpFlagJWT
	}
	if len(s) >= 20 && (strings.Contains(s, "AKIA") || strings.Contains(s, "ASIA")) {
		flags |= dlpFlagAWS
	}
	if strings.IndexByte(s, '=') >= 0 || strings.IndexByte(s, ':') >= 0 {
		if containsFoldToken(s, "pass") ||
			containsFoldToken(s, "pwd") ||
			containsFoldToken(s, "token") ||
			containsFoldToken(s, "secret") ||
			containsFoldToken(s, "apikey") ||
			containsFoldToken(s, "api_key") ||
			containsFoldToken(s, "api-key") ||
			containsFoldToken(s, "private_key") ||
			containsFoldToken(s, "private-key") ||
			containsFoldToken(s, "authorization") ||
			containsFoldToken(s, "cookie") {
			flags |= dlpFlagKV
		}
	}
	return flags
}

// RedactSensitiveText scrubs credentials, tokens, JWTs, AWS keys, URI passwords, HTTP Authorization/Cookie headers,
// quoted JSON/shell secrets, and PEM private keys from terminal logs and exported captures.
func RedactSensitiveText(input string) string {
	flags := probeCandidateSecretFlags(input)
	if flags == 0 {
		return input
	}
	s := input
	if flags&dlpFlagPEM != 0 {
		s = rePEMPrivateKey.ReplaceAllString(s, "[REDACTED PRIVATE KEY BLOCK]")
	}
	if flags&dlpFlagURI != 0 {
		s = func() *regexp.Regexp { initDLPRegexes(); return reURIPassword }().ReplaceAllString(s, "${1}[REDACTED]@")
	}
	if flags&dlpFlagBearer != 0 {
		s = reDigestAuth.ReplaceAllString(s, "${1}[REDACTED]")
		s = reBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if flags&dlpFlagJWT != 0 {
		s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	}
	if flags&dlpFlagAWS != 0 {
		s = reAWSAccessKey.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	}
	if flags&dlpFlagKV != 0 {
		s = reKeyValueQuoted.ReplaceAllStringFunc(s, func(m string) string {
			sub := reKeyValueQuoted.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			quote := `"`
			if strings.HasSuffix(m, "'") {
				quote = "'"
			}
			return sub[1] + quote + "[REDACTED]" + quote
		})
		s = reKeyValueSec.ReplaceAllString(s, "${1}${2}[REDACTED]")
	}
	return s
}

// RedactSensitiveBytes applies DLP secret redaction to a raw byte slice with zero allocations when clean.
func RedactSensitiveBytes(raw []byte) []byte {
	if len(raw) < 6 {
		return raw
	}
	// Fast byte-level pre-check before converting []byte -> string!
	hasCandidate := bytes.Contains(raw, []byte("PRIVATE KEY")) ||
		(bytes.IndexByte(raw, '@') >= 0 && bytes.Contains(raw, []byte("://"))) ||
		bytes.Contains(raw, []byte("eyJ")) ||
		bytes.Contains(raw, []byte("AKIA")) ||
		bytes.Contains(raw, []byte("ASIA")) ||
		bytes.IndexByte(raw, '=') >= 0 ||
		bytes.IndexByte(raw, ':') >= 0
	if !hasCandidate {
		return raw
	}
	s := string(raw)
	flags := probeCandidateSecretFlags(s)
	if flags == 0 {
		return raw
	}
	return []byte(RedactSensitiveText(s))
}

// PasteAssessment summarizes potential execution or destructive-command hazards in a terminal paste payload.
type PasteAssessment struct {
	NeedsConfirm        bool
	IsMultiLine         bool
	HasTrailingNewline  bool
	IsDangerousCommand  bool
	LineCount           int
	MatchedHazards      []string
	SanitizedNoTrailing string
}

type dangerousPattern struct {
	Label string
	Regex *regexp.Regexp
}

var (
	destructivePatternsOnce    sync.Once
	destructiveCommandPatterns []dangerousPattern
)

func getDestructiveCommandPatterns() []dangerousPattern {
	destructivePatternsOnce.Do(func() {
		destructiveCommandPatterns = []dangerousPattern{
			{Label: "rm -rf root/system path", Regex: regexp.MustCompile(`(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive)\s+(/|\*|~|\$HOME|/etc|/var|/usr|/boot)(?:\s|$|[;&|])`)},
			{Label: "filesystem format (mkfs)", Regex: regexp.MustCompile(`(?i)\bmkfs(\.[a-z0-9]+)?\s+`)},
			{Label: "raw block device write (dd)", Regex: regexp.MustCompile(`(?i)\bdd\s+.*\bof=/dev/(sd|nvme|vd|mmcblk|hd|disk)`)},
			{Label: "fork bomb", Regex: regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)},
			{Label: "recursive world-writable chmod 777 /", Regex: regexp.MustCompile(`(?i)\bchmod\s+(-R\s+)?0?777\s+/\s*$`)},
			{Label: "host shutdown / reboot", Regex: regexp.MustCompile(`(?i)(^|[;&|]\s*)(sudo\s+)?(shutdown|reboot|poweroff|halt|init\s+[06])\b`)},
			{Label: "destructive SQL DROP / TRUNCATE", Regex: regexp.MustCompile(`(?i)\b(DROP\s+(DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b`)},
			{Label: "firewall flush (iptables -F / ufw disable)", Regex: regexp.MustCompile(`(?i)\b(iptables\s+-F|nft\s+flush\s+ruleset|ufw\s+disable)\b`)},
			{Label: "remote script pipe to shell (curl/wget | sh)", Regex: regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b`)},
		}
	})
	return destructiveCommandPatterns
}

// AnalyzePasteSafety evaluates whether a pasted text block should pause for interactive user confirmation
// before being injected into an active PTY or remote SSH/Telnet shell.
func AnalyzePasteSafety(text string, confirmMultiline, guardDangerous bool) PasteAssessment {
	if text == "" {
		return PasteAssessment{}
	}
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	hasNewline := strings.Contains(normalized, "\n")
	trimmedRight := strings.TrimRight(normalized, "\n")
	lines := 1
	if trimmedRight != "" {
		lines = strings.Count(trimmedRight, "\n") + 1
	}

	isMulti := hasNewline && (lines > 1 || strings.HasSuffix(normalized, "\n"))

	var hazards []string
	if guardDangerous {
		for _, pat := range getDestructiveCommandPatterns() {
			if pat.Regex.MatchString(normalized) {
				hazards = append(hazards, pat.Label)
			}
		}
	}

	needsConfirm := (confirmMultiline && isMulti) || (guardDangerous && len(hazards) > 0)
	return PasteAssessment{
		NeedsConfirm:        needsConfirm,
		IsMultiLine:         isMulti,
		HasTrailingNewline:  hasNewline,
		IsDangerousCommand:  len(hazards) > 0,
		LineCount:           lines,
		MatchedHazards:      hazards,
		SanitizedNoTrailing: trimmedRight,
	}
}

// PasswordStrength grades a master password or backup passphrase from 0 (None) to 4 (Fortress).
type PasswordStrength struct {
	Score int    // 0..4
	Label string // "none", "weak", "fair", "strong", "fortress"
}

// EvaluatePasswordStrength scores passphrase length and character class diversity.
func EvaluatePasswordStrength(pw string) PasswordStrength {
	if pw == "" {
		return PasswordStrength{Score: 0, Label: "none"}
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, ok := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if ok {
			classes++
		}
	}

	runeLen := len([]rune(pw))
	switch {
	case runeLen < 6:
		return PasswordStrength{Score: 1, Label: "weak"}
	case runeLen < 10 || classes < 2:
		return PasswordStrength{Score: 2, Label: "fair"}
	case runeLen >= 14 && classes >= 3:
		return PasswordStrength{Score: 4, Label: "fortress"}
	default:
		return PasswordStrength{Score: 3, Label: "strong"}
	}
}
