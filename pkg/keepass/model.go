/**
 * @file model.go
 * @brief Domain model for KeePass databases, groups, entries, attachments, and header metadata.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// UUID represents a 16-byte KeePass identifier.
type UUID [16]byte

// NewUUID generates a random 16-byte UUID.
func NewUUID() UUID {
	var u UUID
	_, _ = rand.Read(u[:])
	return u
}

// String formats u as a canonical lowercase hyphenated UUID string.
func (u UUID) String() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Base64 encodes u as standard Base64 for KDBX XML storage.
func (u UUID) Base64() string {
	return base64.StdEncoding.EncodeToString(u[:])
}

// IsZero reports whether u is all zero bytes.
func (u UUID) IsZero() bool {
	for _, b := range u {
		if b != 0 {
			return false
		}
	}
	return true
}

// ParseUUID parses either a standard hyphenated UUID or a 32-char hex string.
func ParseUUID(s string) (UUID, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return UUID{}, fmt.Errorf("keepass: invalid UUID %q", s)
	}
	var u UUID
	copy(u[:], b)
	return u, nil
}

// ParseUUIDBase64 decodes a Base64-encoded 16-byte UUID.
func ParseUUIDBase64(s string) (UUID, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 16 {
		return UUID{}, fmt.Errorf("keepass: invalid base64 UUID %q", s)
	}
	var u UUID
	copy(u[:], b)
	return u, nil
}

// KDFType names the key derivation function configured for a database.
type KDFType string

const (
	KDFArgon2d  KDFType = "argon2d"
	KDFArgon2id KDFType = "argon2id"
	KDFAES      KDFType = "aes-kdf"
)

// CipherType names the outer encryption cipher configured for a database.
type CipherType string

const (
	CipherAES256   CipherType = "aes-256-cbc"
	CipherChaCha20 CipherType = "chacha20"
	CipherTwofish  CipherType = "twofish-cbc"
)

// HeaderInfo summarizes KDBX container metadata without requiring decryption credentials.
type HeaderInfo struct {
	MajorVersion uint16
	MinorVersion uint16
	CipherID     UUID
	Cipher       CipherType
	Compression  uint32
	KDFID        UUID
	KDF          KDFType
	KDFParams    VariantDictionary
}

// FormatVersion returns a human-readable version string such as "4.0", "4.1", or "3.1".
func (h HeaderInfo) FormatVersion() string {
	return fmt.Sprintf("%d.%d", h.MajorVersion, h.MinorVersion)
}

// SaveOptions configures the format and cryptography used when writing a KDBX 4.0/4.1 file.
type SaveOptions struct {
	MinorVersion   uint16 // 0 for 4.0 (default), 1 for 4.1
	Cipher         CipherType
	KDF            KDFType
	Compression    bool // true enables GZip compression (default)
	InnerStreamID  uint32
	Argon2Memory   uint64 // bytes (default 16 MiB for fast interactive use when unset)
	Argon2Iters    uint64 // default 2
	Argon2Parallel uint32 // default 2
	AESRounds      uint64 // default 60000
}

// DefaultSaveOptions returns strong, interoperable KDBX 4.0 defaults (Argon2id + AES-256-CBC).
func DefaultSaveOptions() SaveOptions {
	return SaveOptions{
		MinorVersion:   0,
		Cipher:         CipherAES256,
		KDF:            KDFArgon2id,
		Compression:    true,
		InnerStreamID:  InnerStreamChaCha20,
		Argon2Memory:   16 * 1024 * 1024,
		Argon2Iters:    2,
		Argon2Parallel: 2,
		AESRounds:      60000,
	}
}

// StringField represents a key-value field on a KeePass entry.
type StringField struct {
	Key       string
	Value     string
	Protected bool
}

// Attachment represents a binary file attached to a database or entry.
type Attachment struct {
	Name      string
	Data      []byte
	Protected bool
}

// Entry represents a KeePass entry including custom fields, attachments, and history.
type Entry struct {
	UUID         UUID
	IconID       int
	Tags         []string
	Fields       map[string]StringField
	FieldOrder   []string
	Attachments  []Attachment
	History      []Entry
	CreatedAt    time.Time
	UpdatedAt    time.Time
	LastAccessed time.Time
}

// NewEntry initializes an Entry with a random UUID and current timestamps.
func NewEntry(title string) *Entry {
	now := time.Now().UTC().Truncate(time.Second)
	e := &Entry{
		UUID:         NewUUID(),
		Fields:       make(map[string]StringField),
		CreatedAt:    now,
		UpdatedAt:    now,
		LastAccessed: now,
	}
	if title != "" {
		e.SetField("Title", title, false)
	}
	return e
}

// GetField returns the string value of field key, or empty string if absent.
func (e *Entry) GetField(key string) string {
	if e == nil || e.Fields == nil {
		return ""
	}
	return e.Fields[key].Value
}

// SetField inserts or updates a field on e while preserving field insertion order.
func (e *Entry) SetField(key, value string, protected bool) {
	if e.Fields == nil {
		e.Fields = make(map[string]StringField)
	}
	if _, exists := e.Fields[key]; !exists {
		e.FieldOrder = append(e.FieldOrder, key)
	}
	e.Fields[key] = StringField{
		Key:       key,
		Value:     value,
		Protected: protected,
	}
}

// Title returns the entry Title field.
func (e *Entry) Title() string { return e.GetField("Title") }

// Username returns the entry UserName field.
func (e *Entry) Username() string { return e.GetField("UserName") }

// Password returns the entry Password field.
func (e *Entry) Password() string { return e.GetField("Password") }

// URL returns the entry URL field.
func (e *Entry) URL() string { return e.GetField("URL") }

// Notes returns the entry Notes field.
func (e *Entry) Notes() string { return e.GetField("Notes") }

// TOTPSecret returns any recognized KeePass/KeePassXC TOTP/HOTP secret or otpauth URI.
// Supported formats:
//   - "otp": standard KeePassXC otpauth://totp/... or otpauth://hotp/... URI (or Base32)
//   - "TimeOtp-Secret-Base32" (+ optional TimeOtp-Length, TimeOtp-Period, TimeOtp-Algorithm)
//   - "TimeOtp-Secret-Hex" (+ optional TimeOtp-Length, TimeOtp-Period, TimeOtp-Algorithm)
//   - "HmacOtp-Secret-Base32" (+ optional HmacOtp-Counter, HmacOtp-Length, HmacOtp-Algorithm)
//   - "TOTP Seed" (+ optional "TOTP Settings" formatted as "<period>;<digits>")
//   - "totp": generic custom field fallback
func (e *Entry) TOTPSecret() string {
	if e == nil {
		return ""
	}
	if v := strings.TrimSpace(e.GetField("otp")); v != "" {
		return v
	}
	if v := strings.TrimSpace(e.GetField("TimeOtp-Secret-Base32")); v != "" {
		return buildOTPAuthURI("totp", e.Title(), e.Username(), normalizeOTPBase32(v),
			e.GetField("TimeOtp-Length"), e.GetField("TimeOtp-Period"), e.GetField("TimeOtp-Algorithm"), "")
	}
	if v := strings.TrimSpace(e.GetField("TimeOtp-Secret-Hex")); v != "" {
		clean := strings.ReplaceAll(strings.ReplaceAll(v, " ", ""), "-", "")
		if raw, err := hex.DecodeString(clean); err == nil && len(raw) > 0 {
			b32 := encodeOTPBase32(raw)
			return buildOTPAuthURI("totp", e.Title(), e.Username(), b32,
				e.GetField("TimeOtp-Length"), e.GetField("TimeOtp-Period"), e.GetField("TimeOtp-Algorithm"), "")
		}
		return v
	}
	if v := strings.TrimSpace(e.GetField("HmacOtp-Secret-Base32")); v != "" {
		return buildOTPAuthURI("hotp", e.Title(), e.Username(), normalizeOTPBase32(v),
			e.GetField("HmacOtp-Length"), "", e.GetField("HmacOtp-Algorithm"), e.GetField("HmacOtp-Counter"))
	}
	if v := strings.TrimSpace(e.GetField("TOTP Seed")); v != "" {
		digits, period := "", ""
		if settings := strings.TrimSpace(e.GetField("TOTP Settings")); settings != "" {
			parts := strings.Split(settings, ";")
			if len(parts) >= 1 {
				period = strings.TrimSpace(parts[0])
			}
			if len(parts) >= 2 {
				digits = strings.TrimSpace(parts[1])
			}
		}
		return buildOTPAuthURI("totp", e.Title(), e.Username(), normalizeOTPBase32(v), digits, period, "", "")
	}
	if v := strings.TrimSpace(e.GetField("totp")); v != "" {
		return v
	}
	return ""
}

func normalizeOTPBase32(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		if r == ' ' || r == '-' || r == '=' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func encodeOTPBase32(data []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var out strings.Builder
	var buf uint32
	bits := 0
	for _, b := range data {
		buf = (buf << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(alpha[(buf>>bits)&0x1f])
		}
	}
	if bits > 0 {
		out.WriteByte(alpha[(buf<<(5-bits))&0x1f])
	}
	return out.String()
}

func normalizeOTPAlgorithm(raw string) string {
	u := strings.ToUpper(strings.TrimSpace(raw))
	u = strings.ReplaceAll(u, "HMAC-", "")
	u = strings.ReplaceAll(u, "-", "")
	switch u {
	case "SHA256":
		return "SHA256"
	case "SHA512":
		return "SHA512"
	default:
		return ""
	}
}

func buildOTPAuthURI(otpType, issuer, account, secret, digits, period, algorithm, counter string) string {
	digits = strings.TrimSpace(digits)
	period = strings.TrimSpace(period)
	alg := normalizeOTPAlgorithm(algorithm)
	counter = strings.TrimSpace(counter)
	if otpType == "totp" && (digits == "" || digits == "6") && (period == "" || period == "30") && alg == "" {
		return secret
	}
	label := strings.TrimSpace(account)
	iss := strings.TrimSpace(issuer)
	if iss != "" && label != "" {
		label = iss + ":" + label
	} else if label == "" {
		label = iss
	}
	var q []string
	q = append(q, "secret="+secret)
	if iss != "" {
		q = append(q, "issuer="+strings.ReplaceAll(iss, " ", "%20"))
	}
	if alg != "" {
		q = append(q, "algorithm="+alg)
	}
	if digits != "" {
		q = append(q, "digits="+digits)
	}
	if otpType == "hotp" {
		if counter == "" {
			counter = "0"
		}
		q = append(q, "counter="+counter)
	} else if period != "" {
		q = append(q, "period="+period)
	}
	return "otpauth://" + otpType + "/" + strings.ReplaceAll(label, " ", "%20") + "?" + strings.Join(q, "&")
}

// SSHPrivateKey returns an SSH private key PEM found in custom fields, Notes, or attachments.
func (e *Entry) SSHPrivateKey() string {
	for _, k := range []string{"SSHPrivateKey", "PrivateKey", "SSH Key", "ssh_private_key"} {
		if v := strings.TrimSpace(e.GetField(k)); v != "" {
			return v
		}
	}
	for _, att := range e.Attachments {
		if strings.Contains(string(att.Data), "PRIVATE KEY-----") {
			return strings.TrimSpace(string(att.Data))
		}
	}
	if notes := e.Notes(); strings.Contains(notes, "PRIVATE KEY-----") {
		return strings.TrimSpace(notes)
	}
	return ""
}

// Group represents a hierarchical KeePass folder containing subgroups and entries.
type Group struct {
	UUID        UUID
	Name        string
	Notes       string
	IconID      int
	Groups      []*Group
	Entries     []*Entry
	CreatedAt   time.Time
	UpdatedAt   time.Time
	IsExpanded  bool
}

// NewGroup initializes a Group with a random UUID and current timestamps.
func NewGroup(name string) *Group {
	now := time.Now().UTC().Truncate(time.Second)
	return &Group{
		UUID:       NewUUID(),
		Name:       name,
		CreatedAt:  now,
		UpdatedAt:  now,
		IsExpanded: true,
	}
}

// FindOrCreateSubgroup returns an existing direct child group by name or creates it.
func (g *Group) FindOrCreateSubgroup(name string) *Group {
	for _, sub := range g.Groups {
		if sub.Name == name {
			return sub
		}
	}
	sub := NewGroup(name)
	g.Groups = append(g.Groups, sub)
	return sub
}

// Database represents a complete decoded KeePass .kdbx database.
type Database struct {
	Header      HeaderInfo
	Name        string
	Description string
	Generator   string
	Root        *Group
	CustomData  map[string]string
}

// NewDatabase creates a fresh empty KeePass database with a Root group.
func NewDatabase(name string) *Database {
	if strings.TrimSpace(name) == "" {
		name = "myterm"
	}
	return &Database{
		Name:       name,
		Generator:  "myterm",
		Root:       NewGroup(name),
		CustomData: make(map[string]string),
	}
}

// WalkEntries visits every entry in the database along with its slash-separated group path.
func (db *Database) WalkEntries(fn func(groupPath string, entry *Entry) bool) {
	if db == nil || db.Root == nil {
		return
	}
	walkGroup(db.Root, "", fn)
}

func walkGroup(g *Group, prefix string, fn func(groupPath string, entry *Entry) bool) bool {
	for _, e := range g.Entries {
		if !fn(prefix, e) {
			return false
		}
	}
	for _, sub := range g.Groups {
		path := sub.Name
		if prefix != "" {
			path = prefix + "/" + sub.Name
		}
		if !walkGroup(sub, path, fn) {
			return false
		}
	}
	return true
}

// EnsureGroupPath returns (or creates) the nested group hierarchy described by a slash-separated path.
func (db *Database) EnsureGroupPath(path string) *Group {
	if db.Root == nil {
		db.Root = NewGroup(db.Name)
	}
	cur := db.Root
	trimmed := strings.Trim(strings.TrimSpace(path), "/")
	if trimmed == "" {
		return cur
	}
	for _, part := range strings.Split(trimmed, "/") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cur = cur.FindOrCreateSubgroup(part)
	}
	return cur
}

// FindEntry locates the first entry matching id.
func (db *Database) FindEntry(id UUID) (*Entry, bool) {
	var found *Entry
	db.WalkEntries(func(_ string, entry *Entry) bool {
		if entry.UUID == id {
			found = entry
			return false
		}
		return true
	})
	return found, found != nil
}
