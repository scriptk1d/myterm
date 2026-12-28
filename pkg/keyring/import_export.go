/**
 * @file import_export.go
 * @brief Live OTP helper plus OTPAuth URI, CSV (KeePassXC/Chrome/Bitwarden), and JSON import/export for keyring entries.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"myterm/pkg/keepass"
	"myterm/pkg/totp"
)

// GenerateLiveOTP computes the current OTP code, remaining seconds, and period in seconds
// for a Base32 secret or otpauth://totp|hotp URI.
func GenerateLiveOTP(raw string, now time.Time) (code string, remainingSec int, periodSec int, err error) {
	return totp.GenerateLiveOTP(raw, now)
}

// ExportOTPAuthList serializes every entry containing a TOTP/HOTP secret as newline-delimited otpauth:// URIs.
func ExportOTPAuthList(entries []Entry) string {
	var lines []string
	for _, e := range entries {
		raw := strings.TrimSpace(e.TOTPSecret)
		if raw == "" {
			continue
		}
		cfg, err := totp.Parse(raw)
		if err != nil {
			continue
		}
		if cfg.Issuer == "" {
			cfg.Issuer = strings.TrimSpace(e.Title)
		}
		if cfg.Account == "" {
			cfg.Account = strings.TrimSpace(e.Username)
		}
		lines = append(lines, cfg.FormatURI())
	}
	return strings.Join(lines, "\n")
}

// ImportOTPAuthList parses newline-delimited otpauth://totp|hotp URIs into KindOTP keyring entries.
func ImportOTPAuthList(raw string) ([]Entry, error) {
	now := time.Now().UTC().Truncate(time.Second)
	var out []Entry
	for idx, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		cfg, err := totp.Parse(trimmed)
		if err != nil {
			// Never echo raw otpauth:// URI (containing plaintext Base32 TOTP secret) into error messages or logs.
			return nil, fmt.Errorf("keyring: parse otpauth line %d: %w", idx+1, err)
		}
		title := cfg.Issuer
		if title == "" {
			title = cfg.Account
		}
		if title == "" {
			title = "OTP Entry"
		}
		out = append(out, Entry{
			ID:         keepass.NewUUID().String(),
			SourceID:   SourceBuiltin,
			Folder:     "OTP",
			Title:      title,
			Kind:       KindOTP,
			Username:   cfg.Account,
			TOTPSecret: cfg.FormatURI(),
			CreatedAt:  now,
			UpdatedAt:  now,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("keyring: no valid otpauth:// URIs found")
	}
	return out, nil
}

// ExportCSV serializes entries in KeePassXC-compatible CSV format:
// Group,Title,Username,Password,URL,Notes,TOTP
func ExportCSV(entries []Entry) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"Group", "Title", "Username", "Password", "URL", "Notes", "TOTP"}); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := w.Write([]string{
			e.Folder,
			e.Title,
			e.Username,
			e.Password,
			e.HostPattern,
			e.Notes,
			e.TOTPSecret,
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ImportCSV parses KeePassXC CSV (Group,Title,Username,Password,URL,Notes,TOTP)
// as well as Chrome/Bitwarden CSV (name,url,username,password,totp,notes,folder).
func ImportCSV(data []byte) ([]Entry, error) {
	cleaned := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	r := csv.NewReader(bytes.NewReader(cleaned))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("keyring: parse CSV: %w", err)
	}
	if len(rows) < 2 {
		return nil, errors.New("keyring: CSV contains no data rows")
	}

	col := make(map[string]int, len(rows[0]))
	for i, h := range rows[0] {
		key := strings.ToLower(strings.TrimSpace(h))
		col[key] = i
	}
	getField := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := col[n]; ok && idx < len(row) {
				if v := strings.TrimSpace(row[idx]); v != "" {
					return v
				}
			}
		}
		return ""
	}

	now := time.Now().UTC().Truncate(time.Second)
	var out []Entry
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		title := getField(row, "title", "name")
		user := getField(row, "username", "login_username", "user")
		pass := getField(row, "password", "login_password")
		host := getField(row, "url", "login_uri", "uri", "host")
		notes := getField(row, "notes", "note")
		folder := getField(row, "group", "folder")
		otp := getField(row, "totp", "login_totp", "otp")
		if title == "" && user == "" && pass == "" && otp == "" {
			continue
		}
		kind := KindPassword
		if pass == "" && otp != "" {
			kind = KindOTP
		}
		out = append(out, Entry{
			ID:          keepass.NewUUID().String(),
			SourceID:    SourceBuiltin,
			Folder:      folder,
			Title:       title,
			Kind:        kind,
			Username:    user,
			Password:    pass,
			HostPattern: host,
			Notes:       notes,
			TOTPSecret:  otp,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
	}
	return out, nil
}

// ExportJSON serializes entries as pretty-printed JSON.
func ExportJSON(entries []Entry) ([]byte, error) {
	if entries == nil {
		entries = []Entry{}
	}
	return json.MarshalIndent(entries, "", "  ")
}

// ImportJSON deserializes entries from JSON, assigning IDs and timestamps when absent.
func ImportJSON(data []byte) ([]Entry, error) {
	cleaned := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var out []Entry
	if err := json.Unmarshal(cleaned, &out); err != nil {
		return nil, fmt.Errorf("keyring: parse JSON: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for i := range out {
		if strings.TrimSpace(out[i].ID) == "" {
			out[i].ID = keepass.NewUUID().String()
		}
		out[i].SourceID = SourceBuiltin
		if out[i].Kind == "" {
			if out[i].Password == "" && out[i].TOTPSecret != "" {
				out[i].Kind = KindOTP
			} else {
				out[i].Kind = KindPassword
			}
		}
		if out[i].CreatedAt.IsZero() {
			out[i].CreatedAt = now
		}
		if out[i].UpdatedAt.IsZero() {
			out[i].UpdatedAt = now
		}
	}
	return out, nil
}
