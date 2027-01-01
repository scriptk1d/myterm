// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file uri.go
 * @brief Canonical URI parser and formatter for Kubernetes cluster and pod connections
 *        (k8s://, k8s+ssh://) under the Virtualization family.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TransportMode identifies how the Kubernetes API server is reached.
type TransportMode string

const (
	ModeAPIServer  TransportMode = "api-server" // Direct HTTPS API server or local kubeconfig
	ModeSSHTunnel  TransportMode = "ssh-tunnel" // Remote API server reached over SSH jump host
)

const DefaultAPIPort = 6443

// EndpointConfig holds normalized connection and target parameters for Kubernetes.
type EndpointConfig struct {
	Scheme         string
	Mode           TransportMode
	APIServerURL   string // e.g. "https://10.0.0.20:6443"
	Host           string
	Port           int
	BearerToken    string
	Username       string
	Password       string
	KubeconfigPath string
	ContextName    string
	Namespace      string // Target namespace ("default" or "" for all)
	PodName        string // Non-empty when opening a direct Pod Exec / VFS session
	ContainerName  string // Optional target container name inside PodName
	ShellCommand   string // Optional shell binary (default "/bin/sh")
	InitialDir     string // Optional initial VFS directory inside container (default "/")
	InsecureTLS    bool
	CACertPEM      []byte
	ClientCertPEM  []byte
	ClientKeyPEM   []byte

	// SSH Jump Host parameters when Scheme == "k8s+ssh"
	SSHHost       string
	SSHPort       int
	SSHUser       string
	SSHBookmarkID string
}

// IsK8sScheme reports whether scheme belongs to the Kubernetes protocol driver.
func IsK8sScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "k8s", "k8s+ssh":
		return true
	default:
		return false
	}
}

// IsK8sURI reports whether rawURI uses a Kubernetes scheme.
func IsK8sURI(rawURI string) bool {
	rawURI = strings.TrimSpace(rawURI)
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return IsK8sScheme(rawURI[:idx])
	}
	return false
}

// IsPodSessionURI reports whether rawURI targets a specific Pod (opening a direct Pod shell/VFS tab)
// rather than the whole-cluster Kubernetes Studio.
func IsPodSessionURI(rawURI string) bool {
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return false
	}
	return strings.TrimSpace(cfg.PodName) != ""
}

// ParseURI parses a k8s:// or k8s+ssh:// URI into EndpointConfig.
func ParseURI(raw string) (EndpointConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointConfig{
			Scheme:    "k8s",
			Mode:      ModeAPIServer,
			Port:      DefaultAPIPort,
			Namespace: "default",
		}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "k8s://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("k8s: invalid URI %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if !IsK8sScheme(scheme) {
		return EndpointConfig{}, fmt.Errorf("k8s: unsupported scheme %q", scheme)
	}

	q := u.Query()
	cfg := EndpointConfig{
		Scheme:         scheme,
		Port:           DefaultAPIPort,
		BearerToken:    strings.TrimSpace(q.Get("token")),
		KubeconfigPath: strings.TrimSpace(q.Get("kubeconfig")),
		ContextName:    strings.TrimSpace(q.Get("context")),
		Namespace:      strings.TrimSpace(q.Get("ns")),
		PodName:        strings.TrimSpace(q.Get("pod")),
		ContainerName:  strings.TrimSpace(q.Get("container")),
		ShellCommand:   strings.TrimSpace(q.Get("shell")),
		InitialDir:     strings.TrimSpace(q.Get("dir")),
		SSHBookmarkID:  strings.TrimSpace(q.Get("ssh_bookmark")),
		InsecureTLS:    q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true"),
	}
	if cfg.Namespace == "" {
		cfg.Namespace = strings.TrimSpace(q.Get("namespace"))
	}

	// Path format: /<namespace>[/<pod>[/<container>]]
	trimmedPath := strings.Trim(strings.TrimSpace(u.Path), "/")
	if trimmedPath != "" {
		segs := strings.Split(trimmedPath, "/")
		if len(segs) >= 1 && cfg.Namespace == "" {
			cfg.Namespace = segs[0]
		}
		if len(segs) >= 2 && cfg.PodName == "" {
			cfg.PodName = segs[1]
		}
		if len(segs) >= 3 && cfg.ContainerName == "" {
			cfg.ContainerName = segs[2]
		}
	}

	switch scheme {
	case "k8s+ssh":
		cfg.Mode = ModeSSHTunnel
		if u.User != nil {
			cfg.SSHUser = u.User.Username()
		}
		if cfg.SSHUser == "" {
			cfg.SSHUser = strings.TrimSpace(q.Get("ssh_user"))
		}
		h, p := splitHostPortDef(u.Host, 22)
		if h == "" {
			h = strings.TrimSpace(q.Get("ssh_host"))
		}
		cfg.SSHHost = h
		cfg.SSHPort = p

		apiRaw := strings.TrimSpace(q.Get("api"))
		if apiRaw == "" {
			apiHost := strings.TrimSpace(q.Get("host"))
			if apiHost == "" {
				apiHost = "127.0.0.1"
			}
			apiPort := DefaultAPIPort
			if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
				if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv > 0 {
					apiPort = pv
				}
			}
			cfg.Host = apiHost
			cfg.Port = apiPort
			cfg.APIServerURL = "https://" + net.JoinHostPort(apiHost, strconv.Itoa(apiPort))
		} else {
			if !strings.HasPrefix(apiRaw, "http://") && !strings.HasPrefix(apiRaw, "https://") {
				apiRaw = "https://" + apiRaw
			}
			cfg.APIServerURL = strings.TrimRight(apiRaw, "/")
			if au, aErr := url.Parse(cfg.APIServerURL); aErr == nil {
				cfg.Host, cfg.Port = splitHostPortDef(au.Host, DefaultAPIPort)
			}
		}

	default: // "k8s"
		cfg.Mode = ModeAPIServer
		if u.User != nil {
			cfg.Username = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				cfg.Password = pw
			}
		}
		h, p := splitHostPortDef(u.Host, DefaultAPIPort)
		if strings.EqualFold(h, "kubeconfig") {
			h = ""
		}
		if h == "" {
			h = strings.TrimSpace(q.Get("host"))
		}
		if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
			if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv > 0 {
				p = pv
			}
		}
		cfg.Host = h
		cfg.Port = p
		if apiRaw := strings.TrimSpace(q.Get("api")); apiRaw != "" {
			if !strings.HasPrefix(apiRaw, "http://") && !strings.HasPrefix(apiRaw, "https://") {
				apiRaw = "https://" + apiRaw
			}
			cfg.APIServerURL = strings.TrimRight(apiRaw, "/")
		} else if h != "" {
			proto := "https"
			if q.Get("plain") == "1" {
				proto = "http"
			}
			cfg.APIServerURL = proto + "://" + net.JoinHostPort(h, strconv.Itoa(p))
		}
	}

	if cfg.InitialDir == "" {
		cfg.InitialDir = "/"
	}
	return cfg, nil
}

// FormatURI serializes EndpointConfig back into a canonical k8s:// or k8s+ssh:// URI.
func (c EndpointConfig) FormatURI() string {
	scheme := strings.ToLower(strings.TrimSpace(c.Scheme))
	if !IsK8sScheme(scheme) {
		if c.Mode == ModeSSHTunnel {
			scheme = "k8s+ssh"
		} else {
			scheme = "k8s"
		}
	}

	q := url.Values{}
	if c.BearerToken != "" {
		q.Set("token", c.BearerToken)
	}
	if c.KubeconfigPath != "" {
		q.Set("kubeconfig", c.KubeconfigPath)
	}
	if c.ContextName != "" {
		q.Set("context", c.ContextName)
	}
	if c.InsecureTLS {
		q.Set("insecure", "1")
	}
	if c.ShellCommand != "" && c.ShellCommand != "/bin/sh" {
		q.Set("shell", c.ShellCommand)
	}
	if c.InitialDir != "" && c.InitialDir != "/" {
		q.Set("dir", c.InitialDir)
	}

	var pathPart string
	if c.PodName != "" {
		ns := c.Namespace
		if ns == "" {
			ns = "default"
		}
		pathPart = "/" + url.PathEscape(ns) + "/" + url.PathEscape(c.PodName)
		if c.ContainerName != "" {
			pathPart += "/" + url.PathEscape(c.ContainerName)
		}
	} else if c.Namespace != "" && c.Namespace != "default" {
		q.Set("ns", c.Namespace)
	}

	var base string
	if scheme == "k8s+ssh" {
		userPrefix := ""
		if c.SSHUser != "" {
			userPrefix = url.User(c.SSHUser).String() + "@"
		}
		sshHost := c.SSHHost
		if sshHost == "" {
			sshHost = "localhost"
		}
		sshPort := c.SSHPort
		if sshPort <= 0 {
			sshPort = 22
		}
		base = "k8s+ssh://" + userPrefix + net.JoinHostPort(strings.Trim(sshHost, "[]"), strconv.Itoa(sshPort)) + pathPart
		if c.APIServerURL != "" {
			q.Set("api", c.APIServerURL)
		} else if c.Host != "" {
			p := c.Port
			if p <= 0 {
				p = DefaultAPIPort
			}
			q.Set("api", "https://"+net.JoinHostPort(strings.Trim(c.Host, "[]"), strconv.Itoa(p)))
		}
		if c.SSHBookmarkID != "" {
			q.Set("ssh_bookmark", c.SSHBookmarkID)
		}
	} else {
		if c.Host == "" && c.KubeconfigPath != "" {
			base = "k8s://kubeconfig" + pathPart
		} else {
			h := c.Host
			p := c.Port
			if h == "" && c.APIServerURL != "" {
				if au, err := url.Parse(c.APIServerURL); err == nil {
					h, p = splitHostPortDef(au.Host, DefaultAPIPort)
					if au.Scheme == "http" {
						q.Set("plain", "1")
					}
				}
			}
			if h == "" {
				h = "127.0.0.1"
			}
			if p <= 0 {
				p = DefaultAPIPort
			}
			userPrefix := ""
			if c.Username != "" {
				if c.Password != "" {
					userPrefix = url.UserPassword(c.Username, c.Password).String() + "@"
				} else {
					userPrefix = url.User(c.Username).String() + "@"
				}
			}
			base = "k8s://" + userPrefix + net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(p)) + pathPart
		}
	}

	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func splitHostPortDef(addr string, defPort int) (string, int) {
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
