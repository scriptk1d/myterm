/**
 * @file entry.go
 * @brief Unified keyring entry schema and lossless KeePass database conversion helpers.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"strings"
	"time"

	"myterm/pkg/keepass"
)

// Supported entry kinds.
const (
	KindPassword    = "password"
	KindSSHKey      = "ssh_key"
	KindAPIToken    = "api_token"
	KindCertificate = "certificate"
	KindOTP         = "otp"

	SourceBuiltin = "builtin"
)

// Entry is the unified, JSON-serializable credential record shared between
// myterm's built-in encrypted vault and mounted KeePass .kdbx databases.
type Entry struct {
	ID             string    `json:"id"`
	SourceID       string    `json:"source_id"`
	Folder         string    `json:"folder,omitempty"`
	Title          string    `json:"title"`
	Kind           string    `json:"kind"`
	Username       string    `json:"username,omitempty"`
	Password       string    `json:"password,omitempty"`
	PrivateKeyPEM  string    `json:"private_key_pem,omitempty"`
	PublicKeyLine  string    `json:"public_key_line,omitempty"`
	KeyPassphrase  string    `json:"key_passphrase,omitempty"`
	KeyFingerprint string    `json:"key_fingerprint,omitempty"`
	TOTPSecret     string    `json:"totp_secret,omitempty"`
	AccessKeyID    string    `json:"access_key_id,omitempty"`
	SecretKey      string    `json:"secret_key,omitempty"`
	HostPattern    string    `json:"host_pattern,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SourceInfo describes the built-in keyring or a mounted external KeePass .kdbx vault.
type SourceInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path,omitempty"`
	Format     string `json:"format,omitempty"`
	Cipher     string `json:"cipher,omitempty"`
	KDF        string `json:"kdf,omitempty"`
	Unlocked   bool   `json:"unlocked"`
	EntryCount int    `json:"entry_count"`
}

// FromKeepassDatabase converts every entry in db into a unified keyring Entry slice.
func FromKeepassDatabase(sourceID string, db *keepass.Database) []Entry {
	if db == nil {
		return nil
	}
	var out []Entry
	db.WalkEntries(func(groupPath string, ke *keepass.Entry) bool {
		out = append(out, FromKeepassEntry(sourceID, groupPath, ke))
		return true
	})
	return out
}

// FromKeepassEntry converts a single KeePass entry and group path into a keyring Entry.
func FromKeepassEntry(sourceID, folder string, ke *keepass.Entry) Entry {
	kind := strings.TrimSpace(ke.GetField("myterm_kind"))
	privPEM := strings.TrimSpace(ke.SSHPrivateKey())
	accessKeyID := strings.TrimSpace(ke.GetField("AccessKeyID"))
	secretKey := strings.TrimSpace(ke.GetField("SecretKey"))

	otpSec := ke.TOTPSecret()
	if kind == "" {
		switch {
		case privPEM != "":
			kind = KindSSHKey
		case accessKeyID != "" || secretKey != "":
			kind = KindAPIToken
		case ke.Password() == "" && otpSec != "":
			kind = KindOTP
		default:
			kind = KindPassword
		}
	}

	return Entry{
		ID:             ke.UUID.String(),
		SourceID:       sourceID,
		Folder:         folder,
		Title:          ke.Title(),
		Kind:           kind,
		Username:       ke.Username(),
		Password:       ke.Password(),
		PrivateKeyPEM:  privPEM,
		PublicKeyLine:  strings.TrimSpace(ke.GetField("SSHPublicKey")),
		KeyPassphrase:  ke.GetField("SSHKeyPassphrase"),
		KeyFingerprint: strings.TrimSpace(ke.GetField("SSHKeyFingerprint")),
		TOTPSecret:     ke.TOTPSecret(),
		AccessKeyID:    accessKeyID,
		SecretKey:      secretKey,
		HostPattern:    strings.TrimSpace(ke.URL()),
		Notes:          ke.Notes(),
		Tags:           append([]string(nil), ke.Tags...),
		CreatedAt:      ke.CreatedAt,
		UpdatedAt:      ke.UpdatedAt,
	}
}

// ToKeepassDatabase converts a slice of keyring entries into a new KeePass Database.
func ToKeepassDatabase(entries []Entry, dbName string) *keepass.Database {
	db := keepass.NewDatabase(dbName)
	for _, e := range entries {
		grp := db.EnsureGroupPath(e.Folder)
		grp.Entries = append(grp.Entries, ToKeepassEntry(e))
	}
	return db
}

// ToKeepassEntry converts a keyring Entry into a KeePass Entry preserving all fields.
func ToKeepassEntry(e Entry) *keepass.Entry {
	ke := keepass.NewEntry(e.Title)
	if u, err := keepass.ParseUUID(e.ID); err == nil && !u.IsZero() {
		ke.UUID = u
	}
	if !e.CreatedAt.IsZero() {
		ke.CreatedAt = e.CreatedAt.UTC()
	}
	if !e.UpdatedAt.IsZero() {
		ke.UpdatedAt = e.UpdatedAt.UTC()
	}
	ke.Tags = append([]string(nil), e.Tags...)
	if e.Kind != "" {
		ke.SetField("myterm_kind", e.Kind, false)
	}
	if e.Username != "" {
		ke.SetField("UserName", e.Username, false)
	}
	if e.Password != "" {
		ke.SetField("Password", e.Password, true)
	}
	if e.HostPattern != "" {
		ke.SetField("URL", e.HostPattern, false)
	}
	if e.Notes != "" {
		ke.SetField("Notes", e.Notes, false)
	}
	if e.TOTPSecret != "" {
		ke.SetField("otp", e.TOTPSecret, true)
	}
	if e.PrivateKeyPEM != "" {
		ke.SetField("SSHPrivateKey", e.PrivateKeyPEM, true)
		ke.Attachments = append(ke.Attachments, keepass.Attachment{
			Name:      safeAttachmentName(e.Title),
			Data:      []byte(e.PrivateKeyPEM),
			Protected: true,
		})
	}
	if e.PublicKeyLine != "" {
		ke.SetField("SSHPublicKey", e.PublicKeyLine, false)
	}
	if e.KeyPassphrase != "" {
		ke.SetField("SSHKeyPassphrase", e.KeyPassphrase, true)
	}
	if e.KeyFingerprint != "" {
		ke.SetField("SSHKeyFingerprint", e.KeyFingerprint, false)
	}
	if e.AccessKeyID != "" {
		ke.SetField("AccessKeyID", e.AccessKeyID, false)
	}
	if e.SecretKey != "" {
		ke.SetField("SecretKey", e.SecretKey, true)
	}
	return ke
}

func safeAttachmentName(title string) string {
	s := strings.TrimSpace(title)
	if s == "" {
		return "id_key"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "id_key"
	}
	return out
}
