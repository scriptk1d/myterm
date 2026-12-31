// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vsphere

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParsedURI holds the canonical components of a vsphere:// or esxi:// connection URI.
type ParsedURI struct {
	Scheme     string // "vsphere" or "esxi"
	Host       string
	Port       int
	Username   string
	Password   string
	Datacenter string
	Insecure   bool
}

// ParseURI parses a vsphere:// or esxi:// URI (also tolerating https:// for convenience).
func ParseURI(raw string) (ParsedURI, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedURI{}, errors.New("vsphere: empty URI")
	}
	if !strings.Contains(s, "://") {
		s = "vsphere://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ParsedURI{}, fmt.Errorf("vsphere: invalid URI: %w", err)
	}

	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "vsphere", "esxi":
	case "https", "http":
		scheme = "vsphere"
	default:
		return ParsedURI{}, fmt.Errorf("vsphere: unsupported scheme %q", u.Scheme)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ParsedURI{}, errors.New("vsphere: host is required")
	}
	port := 443
	if ps := strings.TrimSpace(u.Port()); ps != "" {
		p, pErr := strconv.Atoi(ps)
		if pErr != nil || p <= 0 || p > 65535 {
			return ParsedURI{}, fmt.Errorf("vsphere: invalid port %q", ps)
		}
		port = p
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	q := u.Query()
	insecure := true
	if v := strings.TrimSpace(q.Get("insecure")); v != "" {
		insecure = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	dc := strings.TrimSpace(q.Get("datacenter"))
	if dc == "" {
		dc = strings.TrimSpace(strings.Trim(u.Path, "/"))
		if strings.EqualFold(dc, "sdk") {
			dc = ""
		}
	}

	return ParsedURI{
		Scheme:     scheme,
		Host:       host,
		Port:       port,
		Username:   user,
		Password:   pass,
		Datacenter: dc,
		Insecure:   insecure,
	}, nil
}

// FormatURI builds a canonical vsphere:// or esxi:// URI string.
func FormatURI(p ParsedURI, redactSecret bool) string {
	scheme := strings.ToLower(strings.TrimSpace(p.Scheme))
	if scheme != "esxi" {
		scheme = "vsphere"
	}
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return ""
	}
	port := p.Port
	if port <= 0 {
		port = 443
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	u := &url.URL{
		Scheme: scheme,
		Host:   hostPort,
	}
	if p.Username != "" {
		if p.Password != "" {
			if redactSecret {
				u.User = url.UserPassword(p.Username, "****")
			} else {
				u.User = url.UserPassword(p.Username, p.Password)
			}
		} else {
			u.User = url.User(p.Username)
		}
	}
	q := url.Values{}
	if p.Datacenter != "" {
		q.Set("datacenter", p.Datacenter)
	}
	if !p.Insecure {
		q.Set("insecure", "0")
	} else {
		q.Set("insecure", "1")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// SDKURL converts a ParsedURI into the HTTPS /sdk SOAP endpoint URL expected by govmomi.
func (p ParsedURI) SDKURL() (*url.URL, error) {
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return nil, errors.New("vsphere: host is required")
	}
	port := p.Port
	if port <= 0 {
		port = 443
	}
	u := &url.URL{
		Scheme: "https",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/sdk",
	}
	if p.Username != "" {
		if p.Password != "" {
			u.User = url.UserPassword(p.Username, p.Password)
		} else {
			u.User = url.User(p.Username)
		}
	}
	return u, nil
}
