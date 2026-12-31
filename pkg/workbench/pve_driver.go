// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file pve_driver.go
 * @brief Proxmox VE protocol driver for New Connection & Vault bookmark saving,
 *        canonical pve:// URI builder, and post-connect SSH PVE auto-detection.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/pve"
)

// RegisterPVEDriver registers the lightweight Proxmox VE protocol driver so it
// appears in the New Connection dialog and supports Vault bookmark persistence.
func RegisterPVEDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(&PVEProtocolDriver{App: app})
}

// PVEProtocolDriver exposes Proxmox VE connection schema for New Connection & Bookmarks.
type PVEProtocolDriver struct {
	App *AppState
}

func (d *PVEProtocolDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "pve",
		DisplayName: "Proxmox VE (PVE Cluster Manager)",
		Category:    "Graphical Desktop",
		Description: "Lightweight Proxmox VE cluster manager supporting Direct HTTPS API (API Token or Ticket/CSRF), in-memory SSH tunnel, and passwordless SSH pvesh mode.",
		Schemes:     []string{"pve", "proxmox", "pve+ssh"},
	}
}

func (d *PVEProtocolDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Proxmox VE (PVE) Cluster Connection",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "PVE Host / IP",
				Group:       "Basic",
				Placeholder: "192.168.1.10",
				Type:        protocol.FieldString,
				Required:    true,
			},
			{
				Key:     "port",
				Label:   "Port (8006 HTTPS / 22 SSH)",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 8006,
			},
			{
				Key:         "token_id",
				Label:       "API Token ID (e.g. root@pam!myterm)",
				Group:       "Authentication",
				Placeholder: "root@pam!myterm",
				Type:        protocol.FieldString,
			},
			{
				Key:   "token_secret",
				Label: "API Token Secret",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "user",
				Label:       "Username (Password Auth, e.g. root@pam)",
				Group:       "Authentication",
				Placeholder: "root@pam",
				Type:        protocol.FieldString,
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "fp",
				Label:       "Pinned TLS SHA-256 Fingerprint (Optional)",
				Group:       "Security",
				Placeholder: "Optional hex SHA-256",
				Type:        protocol.FieldString,
			},
			{
				Key:     "insecure",
				Label:   "Skip Self-Signed TLS Verification",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: false,
			},
		},
	}
}

func (d *PVEProtocolDriver) Open(_ context.Context, _ protocol.OpenRequest) (protocol.Session, error) {
	return nil, errors.New("pve: open via PVE Cluster Studio tab")
}

// IsPVEScheme reports whether rawURI targets a Proxmox VE endpoint.
func IsPVEScheme(rawURI string) bool {
	sch := ExtractURIScheme(rawURI)
	return sch == "pve" || sch == "proxmox" || sch == "pve+ssh" || sch == "proxmox+ssh"
}

// BuildCanonicalPVEURI constructs a clean pve:// or pve+ssh:// URI suitable for Vault bookmarks.
func BuildCanonicalPVEURI(mode, auth, host, portStr, tokenID, tokenSecret, user, pass, fp string, insecure bool) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	port, _ := strconv.Atoi(strings.TrimSpace(portStr))
	scheme := "pve"
	if mode == "ssh-pvesh" || mode == "ssh-tunnel" {
		scheme = "pve+ssh"
		if port <= 0 {
			port = 22
		}
	} else if port <= 0 {
		port = 8006
	}

	hostPort := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}
	hostPort = fmt.Sprintf("%s:%d", hostPort, port)

	var userInfo string
	if scheme == "pve" {
		if auth == "password" && strings.TrimSpace(user) != "" {
			userInfo = url.QueryEscape(strings.TrimSpace(user))
			if pass != "" {
				userInfo += ":" + url.QueryEscape(pass)
			}
		} else if strings.TrimSpace(tokenID) != "" {
			userInfo = url.QueryEscape(strings.TrimSpace(tokenID))
			if strings.TrimSpace(tokenSecret) != "" {
				userInfo += ":" + url.QueryEscape(strings.TrimSpace(tokenSecret))
			}
		}
	} else if strings.TrimSpace(user) != "" {
		userInfo = url.QueryEscape(strings.TrimSpace(user))
	}

	q := url.Values{}
	if fpNorm := pve.NormalizeFingerprint(fp); fpNorm != "" {
		q.Set("fp", fpNorm)
	}
	if insecure {
		q.Set("insecure", "1")
	}
	if mode == "ssh-pvesh" {
		q.Set("mode", "pvesh")
	} else if mode == "ssh-tunnel" {
		q.Set("mode", "tunnel")
	}

	uri := scheme + "://"
	if userInfo != "" {
		uri += userInfo + "@"
	}
	uri += hostPort
	if enc := q.Encode(); enc != "" {
		uri += "?" + enc
	}
	return uri
}

// SavePVEStudioAsBookmark saves or updates the current PVE Studio connection in the Vault bookmarks list.
func (a *AppState) SavePVEStudioAsBookmark(st *PVEStudioState) (Bookmark, error) {
	if a == nil || st == nil {
		return Bookmark{}, errors.New("pve: studio state unavailable")
	}
	host := strings.TrimSpace(st.Host.Peek())
	if host == "" {
		return Bookmark{}, errors.New("pve: host is required to save bookmark")
	}
	uri := BuildCanonicalPVEURI(
		st.TransportMode.Peek(),
		st.AuthMode.Peek(),
		host,
		st.Port.Peek(),
		st.TokenID.Peek(),
		st.TokenSecret.Peek(),
		st.Username.Peek(),
		st.Password.Peek(),
		st.PinnedFP.Peek(),
		st.InsecureSkipVerify.Peek(),
	)
	if uri == "" {
		return Bookmark{}, errors.New("pve: invalid connection parameters")
	}

	name := "PVE · " + host
	bms := a.Bookmarks.Peek()
	next := make([]Bookmark, 0, len(bms)+1)
	updated := false
	var saved Bookmark
	for _, bm := range bms {
		if IsPVEScheme(bm.URI) {
			if p, err := pve.ParseURI(bm.URI); err == nil && strings.EqualFold(p.Host, host) {
				bm.URI = uri
				bm.BadgeHex = "#f97316"
				saved = bm
				updated = true
			}
		}
		next = append(next, bm)
	}
	if !updated {
		saved = Bookmark{
			ID:          fmt.Sprintf("bm-pve-%d", time.Now().UnixNano()),
			Name:        name,
			URI:         uri,
			BadgeHex:    "#f97316",
			DefaultMode: ViewModeVT,
		}
		next = append(next, saved)
	}
	a.Bookmarks.Set(next)
	_ = a.SaveVault()
	st.TargetURI.Set(uri)
	st.StatusText.Set(a.TP("pve.bookmark_saved") + " (" + saved.Name + ")")
	return saved, nil
}

// ProbeTabPVEAsync checks in the background whether a freshly connected SSH tab
// is a Proxmox VE host (/usr/bin/pvesh + /etc/pve). If detected, it populates
// tab.DetectedPVEVersion so the active SSH tab surfaces a one-click PVE entry.
func (a *AppState) ProbeTabPVEAsync(tab *TabSession, sshSess *protocol.SSHSession) {
	if a == nil || tab == nil || sshSess == nil || tab.DetectedPVEVersion == nil {
		return
	}
	// Proxmox VE only runs on Debian Linux; never emit POSIX probe commands to Windows or macOS SSH hosts.
	if osHint := strings.ToLower(strings.TrimSpace(sshSess.DetectedServerOS())); osHint == "windows" || osHint == "darwin" {
		return
	}
	if tabOS := strings.ToLower(strings.TrimSpace(PeekTabTargetOS(tab))); tabOS == "windows" || tabOS == "darwin" {
		return
	}
	gen := tab.connGen.Load()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ok, rawVer := pve.DetectPVEOverSSH(ctx, sshSess.ExecCommand)
		if !ok {
			return
		}
		shortVer := parseShortPVEVersion(rawVer)
		a.PostUI(func() {
			if tab.connGen.Load() != gen {
				return
			}
			tab.DetectedPVEVersion.Set(shortVer)
		})
	}()
}

// parseShortPVEVersion extracts "8.3.2" from "pve-manager/8.3.2/3e76eec21c4a14a7".
func parseShortPVEVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "pve-manager/") {
		parts := strings.Split(s, "/")
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			return strings.TrimSpace(parts[1])
		}
	}
	if s == "" || s == "pve-detected" {
		return "PVE"
	}
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
