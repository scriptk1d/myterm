// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParsedURI holds connection parameters parsed from pve://, proxmox://, or pve+ssh:// URIs.
type ParsedURI struct {
	Scheme                  string // "pve" or "pve+ssh"
	Host                    string
	Port                    int
	AuthMode                AuthMode
	Username                string
	Password                string
	TokenID                 string
	TokenSecret             string
	InsecureSkipVerify      bool
	PinnedFingerprintSHA256 string
	SSHMode                 string // "pvesh" or "tunnel"
	SSHBookmarkID           string // optional Vault SSH bookmark ID referenced by pve+ssh://
	PVEPort                 int    // remote PVE API port when SSHMode=="tunnel" (default 8006)
	Node                    string
	VMID                    int
}

// ParseURI parses a pve://, proxmox://, or pve+ssh:// URI into structured parameters.
// Supported forms:
//   - pve://root@pam:secret@192.168.1.10:8006?insecure=1
//   - pve://root@pam!myterm:token-uuid@192.168.1.10:8006?fp=<sha256>
//   - proxmox://192.168.1.10:8006
//   - pve+ssh://root@192.168.1.10:22?mode=pvesh
//   - pve+ssh://root@192.168.1.10:22?mode=tunnel&pve_port=8006
func ParseURI(raw string) (ParsedURI, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ParsedURI{}, errors.New("pve: empty URI")
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "proxmox://") {
		trimmed = "pve://" + trimmed[len("proxmox://"):]
	} else if strings.HasPrefix(lower, "proxmox+ssh://") {
		trimmed = "pve+ssh://" + trimmed[len("proxmox+ssh://"):]
	} else if !strings.Contains(trimmed, "://") {
		trimmed = "pve://" + trimmed
	}

	// Proxmox usernames contain "@" (e.g. root@pam:pass@host:8006), which breaks
	// standard url.Parse if left unescaped. Split authority at the last "@" before
	// any "/" or "?".
	schemeIdx := strings.Index(trimmed, "://")
	scheme := strings.ToLower(trimmed[:schemeIdx])
	if scheme != "pve" && scheme != "pve+ssh" && scheme != "https" && scheme != "http" {
		return ParsedURI{}, fmt.Errorf("pve: unsupported URI scheme %q", scheme)
	}
	rest := trimmed[schemeIdx+3:]
	pathStart := strings.IndexAny(rest, "/?")
	authority := rest
	suffix := ""
	if pathStart >= 0 {
		authority = rest[:pathStart]
		suffix = rest[pathStart:]
	}

	var rawUserInfo, hostPort string
	if atIdx := strings.LastIndex(authority, "@"); atIdx >= 0 {
		rawUserInfo = authority[:atIdx]
		hostPort = authority[atIdx+1:]
	} else {
		hostPort = authority
	}

	u, err := url.Parse(scheme + "://" + hostPort + suffix)
	if err != nil {
		return ParsedURI{}, fmt.Errorf("pve: invalid URI %q: %w", raw, err)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ParsedURI{}, fmt.Errorf("pve: missing host in URI %q", raw)
	}

	out := ParsedURI{
		Scheme:  scheme,
		Host:    host,
		PVEPort: 8006,
	}
	if pStr := u.Port(); pStr != "" {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			out.Port = p
		}
	}
	if out.Port == 0 {
		if scheme == "pve+ssh" {
			out.Port = 22
		} else {
			out.Port = 8006
		}
	}

	if rawUserInfo != "" {
		userPart := rawUserInfo
		passPart := ""
		if colonIdx := strings.IndexByte(rawUserInfo, ':'); colonIdx >= 0 {
			userPart = rawUserInfo[:colonIdx]
			passPart = rawUserInfo[colonIdx+1:]
		}
		if decUser, dErr := url.QueryUnescape(userPart); dErr == nil {
			userPart = decUser
		}
		if decPass, dErr := url.QueryUnescape(passPart); dErr == nil {
			passPart = decPass
		}
		if strings.Contains(userPart, "!") {
			out.AuthMode = AuthAPIToken
			out.TokenID = userPart
			out.TokenSecret = passPart
		} else {
			out.Username = userPart
			out.Password = passPart
			if scheme == "pve+ssh" {
				out.AuthMode = AuthSSHPvesh
			} else {
				out.AuthMode = AuthPassword
			}
		}
	}

	q := u.Query()
	if v := strings.TrimSpace(q.Get("token_id")); v != "" {
		out.TokenID = v
		out.AuthMode = AuthAPIToken
	}
	if v := strings.TrimSpace(q.Get("token_secret")); v != "" {
		out.TokenSecret = v
		out.AuthMode = AuthAPIToken
	}
	if v := strings.TrimSpace(q.Get("fp")); v != "" {
		out.PinnedFingerprintSHA256 = NormalizeFingerprint(v)
	}
	if v := strings.TrimSpace(q.Get("fingerprint")); v != "" {
		out.PinnedFingerprintSHA256 = NormalizeFingerprint(v)
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("insecure"))); v == "1" || v == "true" || v == "yes" {
		out.InsecureSkipVerify = true
	}
	if v := strings.TrimSpace(q.Get("ssh_bookmark")); v != "" {
		out.SSHBookmarkID = v
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("mode"))); v != "" {
		out.SSHMode = v
		if v == "pvesh" {
			out.AuthMode = AuthSSHPvesh
		}
	}
	if v := strings.TrimSpace(q.Get("pve_port")); v != "" {
		if p, pErr := strconv.Atoi(v); pErr == nil && p > 0 && p <= 65535 {
			out.PVEPort = p
		}
	}
	if v := strings.TrimSpace(q.Get("node")); v != "" {
		out.Node = v
	}
	if v := strings.TrimSpace(q.Get("vmid")); v != "" {
		if id, idErr := strconv.Atoi(v); idErr == nil && id > 0 {
			out.VMID = id
		}
	}
	if out.AuthMode == "" {
		if scheme == "pve+ssh" {
			out.AuthMode = AuthSSHPvesh
		} else {
			out.AuthMode = AuthAPIToken
		}
	}
	if scheme == "pve+ssh" && out.SSHMode == "" {
		out.SSHMode = "pvesh"
	}
	return out, nil
}

// ToConnectionConfig converts a ParsedURI into a ConnectionConfig for HTTPS direct mode.
func (p ParsedURI) ToConnectionConfig() ConnectionConfig {
	scheme := "https"
	if p.Scheme == "http" {
		scheme = "http"
	}
	return ConnectionConfig{
		Host:                    p.Host,
		Port:                    p.Port,
		Scheme:                  scheme,
		AuthMode:                p.AuthMode,
		Username:                p.Username,
		Password:                p.Password,
		TokenID:                 p.TokenID,
		TokenSecret:             p.TokenSecret,
		InsecureSkipVerify:      p.InsecureSkipVerify,
		PinnedFingerprintSHA256: p.PinnedFingerprintSHA256,
	}
}

// NormalizeFingerprint strips colons/spaces and uppercases a SHA-256 hex fingerprint.
func NormalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	fp = strings.TrimPrefix(strings.ToUpper(fp), "SHA256:")
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}
