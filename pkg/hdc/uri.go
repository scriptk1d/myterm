// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file uri.go
 * @brief Canonical URI parser and formatter for OpenHarmony HDC connections
 *        (hdc://, hdc+tcp://, hdc+ssh://).
 * @ingroup hdc
 */
package hdc

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TransportMode identifies how the HDC client reaches the OpenHarmony device.
type TransportMode string

const (
	ModeServerSocket TransportMode = "server-socket" // Local or TCP HDC server (:8710)
	ModeDirectTCP    TransportMode = "direct-tcp"    // Direct TCP connection to device hdcd (:55555)
	ModeSSHTunnel    TransportMode = "ssh-tunnel"    // Remote HDC server (:8710) over SSH jump host
)

const (
	DefaultServerAddr = "127.0.0.1:8710"
	DefaultDevicePort = 55555
)

// EndpointConfig holds normalized parameters for opening an OpenHarmony HDC session.
type EndpointConfig struct {
	Scheme        string
	Mode          TransportMode
	ServerAddr    string // Host:Port of HDC server for ModeServerSocket / ModeSSHTunnel (default 127.0.0.1:8710)
	DeviceAddr    string // Host:Port of OpenHarmony hdcd for ModeDirectTCP
	ConnectKey    string // Target device connectKey / serial ("" or "any" = auto-select first online target)
	InitialDir    string // Initial directory for Filer VFS (default "/data/local/tmp")
	PrivilegeMode string // "" (shell) or "root" (hdcd root / su)
	SSHHost       string // SSH jump host when Scheme == "hdc+ssh"
	SSHPort       int    // SSH jump port (default 22)
	SSHUser       string // SSH jump username
	SSHBookmarkID string // Optional saved Vault SSH bookmark ID
	ScreenMaxFPS  int    // Target max FPS when screen control view is active (default 12)
}

// IsHDCScheme reports whether scheme belongs to the OpenHarmony HDC protocol driver.
func IsHDCScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "hdc", "hdc+tcp", "hdc+ssh":
		return true
	default:
		return false
	}
}

// IsHDCURI reports whether rawURI starts with an HDC protocol scheme.
func IsHDCURI(rawURI string) bool {
	rawURI = strings.TrimSpace(rawURI)
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return IsHDCScheme(rawURI[:idx])
	}
	return false
}

// ParseURI parses an hdc://, hdc+tcp://, or hdc+ssh:// URI into EndpointConfig.
func ParseURI(raw string) (EndpointConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointConfig{
			Scheme:       "hdc",
			Mode:         ModeServerSocket,
			ServerAddr:   DefaultServerAddr,
			InitialDir:   "/data/local/tmp",
			ScreenMaxFPS: 30,
		}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "hdc://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("hdc: invalid URI %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if !IsHDCScheme(scheme) {
		return EndpointConfig{}, fmt.Errorf("hdc: unsupported URI scheme %q", scheme)
	}

	q := u.Query()
	cfg := EndpointConfig{
		Scheme:        scheme,
		ServerAddr:    DefaultServerAddr,
		InitialDir:    strings.TrimSpace(q.Get("dir")),
		PrivilegeMode: strings.ToLower(strings.TrimSpace(q.Get("priv"))),
		SSHBookmarkID: strings.TrimSpace(q.Get("ssh_bookmark")),
		ScreenMaxFPS:  30,
	}
	if cfg.InitialDir == "" {
		cfg.InitialDir = "/data/local/tmp"
	}
	if fps, err := strconv.Atoi(strings.TrimSpace(q.Get("fps"))); err == nil && fps >= 1 && fps <= 120 {
		cfg.ScreenMaxFPS = fps
	}
	if srv := strings.TrimSpace(q.Get("server")); srv != "" {
		cfg.ServerAddr = ensureHostPort(srv, 8710)
	}
	if ck := strings.TrimSpace(q.Get("key")); ck != "" {
		cfg.ConnectKey = ck
	}

	cleanPath := strings.Trim(strings.TrimSpace(u.Path), "/")

	switch scheme {
	case "hdc+tcp":
		cfg.Mode = ModeDirectTCP
		host := strings.TrimSpace(u.Host)
		if host == "" && cleanPath != "" {
			host = cleanPath
			cleanPath = ""
		}
		if host == "" {
			host = strings.TrimSpace(q.Get("host"))
		}
		if host == "" {
			return EndpointConfig{}, fmt.Errorf("hdc: hdc+tcp requires target device host[:port]")
		}
		defPort := DefaultDevicePort
		if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				defPort = p
			}
		}
		cfg.DeviceAddr = ensureHostPort(host, defPort)
		if cfg.ConnectKey == "" {
			cfg.ConnectKey = cfg.DeviceAddr
		}
		if cleanPath != "" && q.Get("dir") == "" {
			cfg.InitialDir = "/" + cleanPath
		}

	case "hdc+ssh":
		cfg.Mode = ModeSSHTunnel
		if u.User != nil {
			cfg.SSHUser = u.User.Username()
		}
		if cfg.SSHUser == "" {
			cfg.SSHUser = strings.TrimSpace(q.Get("user"))
		}
		hostOnly, portNum := splitHostPortDefault(u.Host, 22)
		if hostOnly == "" {
			hostOnly = strings.TrimSpace(q.Get("host"))
		}
		if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				portNum = p
			}
		}
		cfg.SSHHost = hostOnly
		cfg.SSHPort = portNum
		if rSrv := strings.TrimSpace(q.Get("remote_server")); rSrv != "" {
			cfg.ServerAddr = ensureHostPort(rSrv, 8710)
		}
		if cfg.ConnectKey == "" && cleanPath != "" {
			cfg.ConnectKey = cleanPath
		}

	default: // "hdc"
		cfg.Mode = ModeServerSocket
		hostPart := strings.TrimSpace(u.Host)
		if hostPart != "" {
			if strings.EqualFold(hostPart, "localhost") {
				cfg.ServerAddr = DefaultServerAddr
				if cfg.ConnectKey == "" && cleanPath != "" {
					cfg.ConnectKey = cleanPath
				}
			} else if strings.EqualFold(hostPart, "usb") {
				cfg.ServerAddr = DefaultServerAddr
				if cfg.ConnectKey == "" && cleanPath != "" {
					cfg.ConnectKey = cleanPath
				}
			} else if hasExplicitPort(hostPart) {
				hOnly, pOnly, _ := net.SplitHostPort(hostPart)
				isDaemon := strings.EqualFold(hOnly, "localhost") || net.ParseIP(strings.Trim(hOnly, "[]")) != nil || strings.Contains(hOnly, ".")
				if cleanPath != "" {
					cfg.ServerAddr = hostPart
					if cfg.ConnectKey == "" {
						cfg.ConnectKey = cleanPath
					}
				} else if pOnly == "8710" && isDaemon {
					cfg.ServerAddr = hostPart
				} else if pOnly == "8710" && !isDaemon {
					cfg.ServerAddr = DefaultServerAddr
					if cfg.ConnectKey == "" {
						cfg.ConnectKey = hOnly
					}
				} else if cfg.ConnectKey == "" {
					cfg.ConnectKey = hostPart
				}
			} else if net.ParseIP(strings.Trim(hostPart, "[]")) != nil {
				cfg.ServerAddr = ensureHostPort(hostPart, 8710)
				if cfg.ConnectKey == "" && cleanPath != "" {
					cfg.ConnectKey = cleanPath
				}
			} else {
				if cfg.ConnectKey == "" {
					cfg.ConnectKey = hostPart
				}
				if cleanPath != "" && q.Get("dir") == "" {
					cfg.InitialDir = "/" + cleanPath
				}
			}
		} else if cfg.ConnectKey == "" && cleanPath != "" {
			cfg.ConnectKey = cleanPath
		}
	}

	if strings.EqualFold(cfg.ConnectKey, "any") || strings.EqualFold(cfg.ConnectKey, "auto") {
		cfg.ConnectKey = ""
	}
	return cfg, nil
}

// FormatURI serializes EndpointConfig back into a canonical URI.
func (c EndpointConfig) FormatURI() string {
	scheme := strings.ToLower(strings.TrimSpace(c.Scheme))
	if !IsHDCScheme(scheme) {
		switch c.Mode {
		case ModeDirectTCP:
			scheme = "hdc+tcp"
		case ModeSSHTunnel:
			scheme = "hdc+ssh"
		default:
			scheme = "hdc"
		}
	}

	q := url.Values{}
	if c.InitialDir != "" && c.InitialDir != "/data/local/tmp" {
		q.Set("dir", c.InitialDir)
	}
	if c.PrivilegeMode != "" {
		q.Set("priv", c.PrivilegeMode)
	}
	if c.ScreenMaxFPS > 0 && c.ScreenMaxFPS != 30 {
		q.Set("fps", strconv.Itoa(c.ScreenMaxFPS))
	}

	var base string
	switch scheme {
	case "hdc+tcp":
		base = "hdc+tcp://" + ensureHostPort(c.DeviceAddr, DefaultDevicePort)

	case "hdc+ssh":
		userPrefix := ""
		if c.SSHUser != "" {
			userPrefix = url.User(c.SSHUser).String() + "@"
		}
		port := c.SSHPort
		if port <= 0 {
			port = 22
		}
		hostAddr := c.SSHHost
		if hostAddr == "" {
			hostAddr = "localhost"
		}
		if !hasExplicitPort(hostAddr) {
			hostAddr = net.JoinHostPort(hostAddr, strconv.Itoa(port))
		}
		base = "hdc+ssh://" + userPrefix + hostAddr
		if c.ConnectKey != "" {
			base += "/" + url.PathEscape(c.ConnectKey)
		}
		if c.SSHBookmarkID != "" {
			q.Set("ssh_bookmark", c.SSHBookmarkID)
		}
		if c.ServerAddr != "" && c.ServerAddr != DefaultServerAddr {
			q.Set("remote_server", c.ServerAddr)
		}

	default:
		srv := c.ServerAddr
		if srv == "" {
			srv = DefaultServerAddr
		}
		if srv != DefaultServerAddr {
			base = "hdc://" + srv
			if c.ConnectKey != "" {
				base += "/" + url.PathEscape(c.ConnectKey)
			}
		} else if c.ConnectKey != "" && !strings.EqualFold(c.ConnectKey, "usb") {
			base = "hdc://" + DefaultServerAddr + "/" + url.PathEscape(c.ConnectKey)
		} else {
			base = "hdc://usb"
		}
	}

	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func ensureHostPort(addr string, defaultPort int) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Sprintf("127.0.0.1:%d", defaultPort)
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(defaultPort))
}

func splitHostPortDefault(addr string, defaultPort int) (string, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", defaultPort
	}
	if h, pStr, err := net.SplitHostPort(addr); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
		return h, defaultPort
	}
	return strings.Trim(addr, "[]"), defaultPort
}

func hasExplicitPort(addr string) bool {
	_, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	return err == nil
}
