// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file uri.go
 * @brief Canonical URI parser and formatter for Out-of-Band Server Management
 *        over IPMI v2.0 RMCP+ SOL (ipmi://) and DMTF Redfish BMC (redfish://, redfish+ssh://).
 * @ingroup ipmi
 */
package ipmi

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	DefaultIPMIPort    = 623
	DefaultRedfishPort = 443
)

// EndpointConfig holds normalized parameters for IPMI v2.0 RMCP+ and Redfish BMC connections.
type EndpointConfig struct {
	Scheme      string // "ipmi", "redfish", "redfish+ssh"
	Host        string
	IPMIPort    int // UDP RMCP+ port (default 623)
	RedfishPort int // HTTPS Redfish port (default 443)
	Username    string
	Password    string
	InsecureTLS bool
	OpenSOL     bool // True when opening a direct interactive SOL StreamSession tab

	// Optional SSH Jump Host for redfish+ssh://
	SSHHost       string
	SSHPort       int
	SSHUser       string
	SSHBookmarkID string
}

// IsIPMIScheme reports whether scheme belongs to the Out-of-Band BMC / IPMI / Redfish driver.
func IsIPMIScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "ipmi", "redfish", "redfish+ssh":
		return true
	default:
		return false
	}
}

// IsIPMIURI reports whether rawURI uses an IPMI or Redfish scheme.
func IsIPMIURI(rawURI string) bool {
	rawURI = strings.TrimSpace(rawURI)
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return IsIPMIScheme(rawURI[:idx])
	}
	return false
}

// IsDirectSOLURI reports whether rawURI requests a direct Serial-Over-LAN terminal session (`?sol=1` or `/sol`).
func IsDirectSOLURI(rawURI string) bool {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return false
	}
	return cfg.OpenSOL
}

// ParseURI parses an ipmi://, redfish://, or redfish+ssh:// URI into EndpointConfig.
func ParseURI(raw string) (EndpointConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointConfig{
			Scheme:      "redfish",
			IPMIPort:    DefaultIPMIPort,
			RedfishPort: DefaultRedfishPort,
			InsecureTLS: false,
		}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "redfish://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("ipmi: invalid URI %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if !IsIPMIScheme(scheme) {
		return EndpointConfig{}, fmt.Errorf("ipmi: unsupported scheme %q", scheme)
	}

	q := u.Query()
	cfg := EndpointConfig{
		Scheme:        scheme,
		IPMIPort:      DefaultIPMIPort,
		RedfishPort:   DefaultRedfishPort,
		Username:      strings.TrimSpace(q.Get("user")),
		Password:      q.Get("password"),
		InsecureTLS:   parseIPMIInsecureFlag(q.Get("insecure")),
		OpenSOL:       q.Get("sol") == "1" || strings.EqualFold(strings.Trim(u.Path, "/"), "sol"),
		SSHBookmarkID: strings.TrimSpace(q.Get("ssh_bookmark")),
	}

	if u.User != nil {
		if scheme == "redfish+ssh" {
			cfg.SSHUser = u.User.Username()
		} else {
			if u.User.Username() != "" {
				cfg.Username = u.User.Username()
			}
			if pw, ok := u.User.Password(); ok {
				cfg.Password = pw
			}
		}
	}

	if ipStr := strings.TrimSpace(q.Get("ipmi_port")); ipStr != "" {
		if p, pErr := strconv.Atoi(ipStr); pErr == nil && p > 0 {
			cfg.IPMIPort = p
		}
	}
	if rfStr := strings.TrimSpace(q.Get("redfish_port")); rfStr != "" {
		if p, pErr := strconv.Atoi(rfStr); pErr == nil && p > 0 {
			cfg.RedfishPort = p
		}
	}

	switch scheme {
	case "redfish+ssh":
		sh, sp := splitBMCHostPort(u.Host, 22)
		cfg.SSHHost = sh
		cfg.SSHPort = sp
		if cfg.SSHUser == "" {
			cfg.SSHUser = strings.TrimSpace(q.Get("ssh_user"))
		}
		bmcRaw := strings.TrimSpace(q.Get("bmc"))
		if bmcRaw == "" {
			bmcRaw = strings.TrimSpace(q.Get("host"))
		}
		bh, bp := splitBMCHostPort(bmcRaw, DefaultRedfishPort)
		cfg.Host = bh
		cfg.RedfishPort = bp

	case "ipmi":
		h, p := splitBMCHostPort(u.Host, DefaultIPMIPort)
		if h == "" {
			h = strings.TrimSpace(q.Get("host"))
		}
		cfg.Host = h
		cfg.IPMIPort = p

	default: // "redfish"
		h, p := splitBMCHostPort(u.Host, DefaultRedfishPort)
		if h == "" {
			h = strings.TrimSpace(q.Get("host"))
		}
		cfg.Host = h
		cfg.RedfishPort = p
	}

	return cfg, nil
}

// FormatURI serializes EndpointConfig into a canonical URI.
func (c EndpointConfig) FormatURI() string {
	scheme := strings.ToLower(strings.TrimSpace(c.Scheme))
	if !IsIPMIScheme(scheme) {
		scheme = "redfish"
	}
	q := url.Values{}
	if c.InsecureTLS {
		q.Set("insecure", "1")
	}
	if c.OpenSOL {
		q.Set("sol", "1")
	}

	var base string
	switch scheme {
	case "redfish+ssh":
		sshUser := ""
		if c.SSHUser != "" {
			sshUser = url.User(c.SSHUser).String() + "@"
		}
		sh := c.SSHHost
		if sh == "" {
			sh = "localhost"
		}
		sp := c.SSHPort
		if sp <= 0 {
			sp = 22
		}
		base = "redfish+ssh://" + sshUser + net.JoinHostPort(strings.Trim(sh, "[]"), strconv.Itoa(sp))
		rp := c.RedfishPort
		if rp <= 0 {
			rp = DefaultRedfishPort
		}
		if c.Host != "" {
			q.Set("bmc", net.JoinHostPort(strings.Trim(c.Host, "[]"), strconv.Itoa(rp)))
		}
		if c.Username != "" {
			q.Set("user", c.Username)
		}
		if c.Password != "" {
			q.Set("password", c.Password)
		}
		if c.SSHBookmarkID != "" {
			q.Set("ssh_bookmark", c.SSHBookmarkID)
		}

	case "ipmi":
		userPrefix := ""
		if c.Username != "" {
			if c.Password != "" {
				userPrefix = url.UserPassword(c.Username, c.Password).String() + "@"
			} else {
				userPrefix = url.User(c.Username).String() + "@"
			}
		}
		h := c.Host
		if h == "" {
			h = "127.0.0.1"
		}
		p := c.IPMIPort
		if p <= 0 {
			p = DefaultIPMIPort
		}
		base = "ipmi://" + userPrefix + net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(p))
		if c.RedfishPort > 0 && c.RedfishPort != DefaultRedfishPort {
			q.Set("redfish_port", strconv.Itoa(c.RedfishPort))
		}

	default: // "redfish"
		userPrefix := ""
		if c.Username != "" {
			if c.Password != "" {
				userPrefix = url.UserPassword(c.Username, c.Password).String() + "@"
			} else {
				userPrefix = url.User(c.Username).String() + "@"
			}
		}
		h := c.Host
		if h == "" {
			h = "127.0.0.1"
		}
		p := c.RedfishPort
		if p <= 0 {
			p = DefaultRedfishPort
		}
		base = "redfish://" + userPrefix + net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(p))
		if c.IPMIPort > 0 && c.IPMIPort != DefaultIPMIPort {
			q.Set("ipmi_port", strconv.Itoa(c.IPMIPort))
		}
	}

	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func splitBMCHostPort(addr string, defPort int) (string, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", defPort
	}
	if h, pStr, err := net.SplitHostPort(addr); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
		return h, defPort
	}
	return strings.Trim(addr, "[]"), defPort
}

func parseIPMIInsecureFlag(raw string) bool {
	v := strings.TrimSpace(raw)
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}
