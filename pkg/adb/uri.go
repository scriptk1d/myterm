// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file uri.go
 * @brief Canonical URI parser and formatter for ADB connections (adb://, adb+tcp://, adb+tls://, adb+ssh://).
 * @ingroup adb
 */
package adb

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TransportMode identifies how the ADB client reaches the target Android device.
type TransportMode string

const (
	ModeSmartSocket TransportMode = "smart-socket" // Local or TCP ADB server daemon (:5037)
	ModeDirectTCP   TransportMode = "direct-tcp"   // Direct ADB 24-byte wire protocol over TCP (:5555)
	ModeDirectTLS   TransportMode = "direct-tls"   // Direct ADB wire protocol upgraded via STLS TLS 1.3
	ModeSSHTunnel   TransportMode = "ssh-tunnel"   // Remote ADB server (:5037) or device over SSH tunnel
)

const (
	DefaultDaemonAddr = "127.0.0.1:5037"
	DefaultDevicePort = 5555
)

// EndpointConfig holds normalized parameters for opening an ADB session.
type EndpointConfig struct {
	Scheme          string
	Mode            TransportMode
	ServerAddr      string // Host:Port of ADB daemon for ModeSmartSocket / ModeSSHTunnel (default 127.0.0.1:5037)
	DeviceAddr      string // Host:Port of Android device for ModeDirectTCP / ModeDirectTLS
	Serial          string // Target device serial ("", "any", "usb", or specific serial / ip:port)
	InitialDir      string // Initial working directory for Filer VFS (default "/sdcard")
	PrivilegeMode   string // "", "su", or "run-as"
	RunAsPackage    string // Target debuggable package when PrivilegeMode == "run-as"
	SSHHost         string // SSH jump host when Scheme == "adb+ssh"
	SSHPort         int    // SSH jump port (default 22)
	SSHUser         string // SSH jump username
	SSHBookmarkID   string // Optional saved Vault SSH bookmark ID
	TLSSkipVerify   bool   // Allow self-signed device TLS certificates (default true for ADB STLS)
	ScreenMaxFPS    int    // Target max FPS when screen control view is active (default 15)
}

// IsADBScheme reports whether scheme belongs to the ADB protocol driver.
func IsADBScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "adb", "adb+tcp", "adb+tls", "adb+ssh":
		return true
	default:
		return false
	}
}

// IsADBURI reports whether rawURI starts with an ADB protocol scheme.
func IsADBURI(rawURI string) bool {
	rawURI = strings.TrimSpace(rawURI)
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return IsADBScheme(rawURI[:idx])
	}
	return false
}

// ParseURI parses an adb://, adb+tcp://, adb+tls://, or adb+ssh:// URI into EndpointConfig.
//
// Supported forms:
//   - adb://                              -> local 127.0.0.1:5037, first available device
//   - adb://R58M42ABCDE                   -> local 127.0.0.1:5037, serial "R58M42ABCDE"
//   - adb://127.0.0.1:5037/R58M42ABCDE    -> explicit daemon host:port + serial
//   - adb+tcp://192.168.1.50:5555         -> direct pure-Go wire protocol to device TCP port
//   - adb+tls://192.168.1.50:39123        -> direct pure-Go wire protocol + STLS TLS 1.3 wireless debugging
//   - adb+ssh://root@10.0.0.5:22/R58M42   -> remote :5037 over SSH tunnel to jump host
func ParseURI(raw string) (EndpointConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointConfig{
			Scheme:        "adb",
			Mode:          ModeSmartSocket,
			ServerAddr:    DefaultDaemonAddr,
			InitialDir:    "/sdcard",
			TLSSkipVerify: true,
			ScreenMaxFPS:  15,
		}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "adb://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("adb: invalid URI %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if !IsADBScheme(scheme) {
		return EndpointConfig{}, fmt.Errorf("adb: unsupported URI scheme %q", scheme)
	}

	q := u.Query()
	cfg := EndpointConfig{
		Scheme:        scheme,
		ServerAddr:    DefaultDaemonAddr,
		InitialDir:    strings.TrimSpace(q.Get("dir")),
		PrivilegeMode: strings.ToLower(strings.TrimSpace(q.Get("priv"))),
		RunAsPackage:  strings.TrimSpace(q.Get("pkg")),
		SSHBookmarkID: strings.TrimSpace(q.Get("ssh_bookmark")),
		TLSSkipVerify: true,
		ScreenMaxFPS:  15,
	}
	if cfg.InitialDir == "" {
		cfg.InitialDir = "/sdcard"
	}
	if v := strings.TrimSpace(q.Get("insecure")); v == "0" || strings.EqualFold(v, "false") {
		cfg.TLSSkipVerify = false
	}
	if fps, err := strconv.Atoi(strings.TrimSpace(q.Get("fps"))); err == nil && fps >= 1 && fps <= 60 {
		cfg.ScreenMaxFPS = fps
	}
	if srv := strings.TrimSpace(q.Get("server")); srv != "" {
		cfg.ServerAddr = ensureHostPort(srv, 5037)
	}
	if ser := strings.TrimSpace(q.Get("serial")); ser != "" {
		cfg.Serial = ser
	}

	cleanPath := strings.Trim(strings.TrimSpace(u.Path), "/")

	switch scheme {
	case "adb+tcp", "adb+tls":
		if scheme == "adb+tls" {
			cfg.Mode = ModeDirectTLS
		} else {
			cfg.Mode = ModeDirectTCP
		}
		host := strings.TrimSpace(u.Host)
		if host == "" && cleanPath != "" {
			host = cleanPath
			cleanPath = ""
		}
		if host == "" {
			host = strings.TrimSpace(q.Get("host"))
		}
		if host == "" {
			return EndpointConfig{}, fmt.Errorf("adb: %s requires target device host[:port]", scheme)
		}
		defPort := DefaultDevicePort
		if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				defPort = p
			}
		}
		cfg.DeviceAddr = ensureHostPort(host, defPort)
		if cfg.Serial == "" {
			cfg.Serial = cfg.DeviceAddr
		}
		if cleanPath != "" && q.Get("dir") == "" {
			cfg.InitialDir = "/" + cleanPath
		}

	case "adb+ssh":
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
			cfg.ServerAddr = ensureHostPort(rSrv, 5037)
		}
		if cfg.Serial == "" && cleanPath != "" {
			cfg.Serial = cleanPath
		}

	default: // "adb"
		cfg.Mode = ModeSmartSocket
		hostPart := strings.TrimSpace(u.Host)
		if hostPart != "" {
			if strings.EqualFold(hostPart, "localhost") {
				cfg.ServerAddr = DefaultDaemonAddr
				if cfg.Serial == "" && cleanPath != "" {
					cfg.Serial = cleanPath
				}
			} else if strings.EqualFold(hostPart, "usb") {
				cfg.ServerAddr = DefaultDaemonAddr
				if cfg.Serial == "" {
					if cleanPath != "" {
						cfg.Serial = cleanPath
					} else {
						cfg.Serial = "usb"
					}
				}
			} else if hasExplicitPort(hostPart) {
				hOnly, pOnly, _ := net.SplitHostPort(hostPart)
				if cleanPath != "" {
					cfg.ServerAddr = hostPart
					if cfg.Serial == "" {
						cfg.Serial = cleanPath
					}
				} else if pOnly == "5037" && isLikelyDaemonHost(hOnly) {
					cfg.ServerAddr = hostPart
				} else if pOnly == "5037" && !isLikelyDaemonHost(hOnly) {
					// Legacy mangled bookmark e.g. adb://3B162B003MQ00000:5037 -> treat hOnly as USB serial on local 127.0.0.1:5037!
					cfg.ServerAddr = DefaultDaemonAddr
					if cfg.Serial == "" {
						cfg.Serial = hOnly
					}
				} else {
					// e.g. adb://192.168.1.20:5555 -> wireless device serial attached to local :5037 daemon
					if cfg.Serial == "" {
						cfg.Serial = hostPart
					}
				}
			} else if net.ParseIP(strings.Trim(hostPart, "[]")) != nil {
				cfg.ServerAddr = ensureHostPort(hostPart, 5037)
				if cfg.Serial == "" && cleanPath != "" {
					cfg.Serial = cleanPath
				}
			} else if cfg.Serial == "" {
				cfg.Serial = hostPart
				if cleanPath != "" && q.Get("dir") == "" {
					cfg.InitialDir = "/" + cleanPath
				}
			}
		} else if cfg.Serial == "" && cleanPath != "" {
			cfg.Serial = cleanPath
		}
	}

	if strings.EqualFold(cfg.Serial, "any") || strings.EqualFold(cfg.Serial, "auto") {
		cfg.Serial = ""
	}
	return cfg, nil
}

// FormatURI serializes EndpointConfig back into a clean canonical URI.
func (c EndpointConfig) FormatURI() string {
	scheme := strings.ToLower(strings.TrimSpace(c.Scheme))
	if !IsADBScheme(scheme) {
		switch c.Mode {
		case ModeDirectTLS:
			scheme = "adb+tls"
		case ModeDirectTCP:
			scheme = "adb+tcp"
		case ModeSSHTunnel:
			scheme = "adb+ssh"
		default:
			scheme = "adb"
		}
	}

	q := url.Values{}
	if c.InitialDir != "" && c.InitialDir != "/sdcard" {
		q.Set("dir", c.InitialDir)
	}
	if c.PrivilegeMode != "" {
		q.Set("priv", c.PrivilegeMode)
		if c.PrivilegeMode == "run-as" && c.RunAsPackage != "" {
			q.Set("pkg", c.RunAsPackage)
		}
	}
	if c.ScreenMaxFPS > 0 && c.ScreenMaxFPS != 15 {
		q.Set("fps", strconv.Itoa(c.ScreenMaxFPS))
	}

	var base string
	switch scheme {
	case "adb+tcp", "adb+tls":
		addr := ensureHostPort(c.DeviceAddr, DefaultDevicePort)
		base = scheme + "://" + addr

	case "adb+ssh":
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
		base = "adb+ssh://" + userPrefix + hostAddr
		if c.Serial != "" {
			base += "/" + url.PathEscape(c.Serial)
		}
		if c.SSHBookmarkID != "" {
			q.Set("ssh_bookmark", c.SSHBookmarkID)
		}
		if c.ServerAddr != "" && c.ServerAddr != DefaultDaemonAddr {
			q.Set("remote_server", c.ServerAddr)
		}

	default:
		srv := c.ServerAddr
		if srv == "" {
			srv = DefaultDaemonAddr
		}
		if srv != DefaultDaemonAddr {
			base = "adb://" + srv
			if c.Serial != "" {
				base += "/" + url.PathEscape(c.Serial)
			}
		} else if strings.EqualFold(c.Serial, "usb") {
			base = "adb://usb"
		} else if c.Serial != "" {
			base = "adb://" + DefaultDaemonAddr + "/" + url.PathEscape(c.Serial)
		} else {
			base = "adb://usb"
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

func isLikelyDaemonHost(h string) bool {
	h = strings.Trim(strings.TrimSpace(h), "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") || net.ParseIP(h) != nil || strings.Contains(h, ".") {
		return true
	}
	return false
}
