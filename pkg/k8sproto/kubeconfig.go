// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file kubeconfig.go
 * @brief Zero-dependency Kubeconfig v1 YAML and JSON parser supporting multi-cluster,
 *        multi-context, inline base64 or file-referenced X.509 certificates, and Bearer tokens.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Kubeconfig represents a parsed Kubernetes client configuration file (~/.kube/config).
type Kubeconfig struct {
	CurrentContext string
	Clusters       map[string]KubeClusterEntry
	Users          map[string]KubeUserEntry
	Contexts       map[string]KubeContextEntry
}

type KubeClusterEntry struct {
	Name          string
	Server        string
	CADataBase64  string
	CAFilePath    string
	InsecureTLS   bool
}

type KubeUserEntry struct {
	Name             string
	Token            string
	TokenFile        string
	ClientCertBase64 string
	ClientCertFile   string
	ClientKeyBase64  string
	ClientKeyFile    string
	Username         string
	Password         string
}

type KubeContextEntry struct {
	Name      string
	Cluster   string
	User      string
	Namespace string
}

// DefaultKubeconfigPath resolves KUBECONFIG or ~/.kube/config on the local machine.
func DefaultKubeconfigPath() string {
	if env := strings.TrimSpace(os.Getenv("KUBECONFIG")); env != "" {
		parts := filepath.SplitList(env)
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".kube", "config")
	}
	return ""
}

// LoadKubeconfigFile reads and parses a kubeconfig YAML or JSON file from disk.
func LoadKubeconfigFile(path string) (*Kubeconfig, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		p = DefaultKubeconfigPath()
	}
	if p == "" {
		return nil, errors.New("k8s: kubeconfig path is empty")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ParseKubeconfigBytes(raw, filepath.Dir(p))
}

// ParseKubeconfigBytes parses either JSON or standard indentation-structured YAML kubeconfig v1 bytes.
func ParseKubeconfigBytes(raw []byte, baseDir string) (*Kubeconfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("k8s: empty kubeconfig")
	}
	if trimmed[0] == '{' {
		return parseKubeconfigJSON(trimmed, baseDir)
	}
	return parseKubeconfigYAML(string(trimmed), baseDir)
}

type rawJSONKubeconfig struct {
	CurrentContext string `json:"current-context"`
	Clusters       []struct {
		Name    string `json:"name"`
		Cluster struct {
			Server                   string `json:"server"`
			CertificateAuthorityData string `json:"certificate-authority-data"`
			CertificateAuthority     string `json:"certificate-authority"`
			InsecureSkipTLSVerify    bool   `json:"insecure-skip-tls-verify"`
		} `json:"cluster"`
	} `json:"clusters"`
	Users []struct {
		Name string `json:"name"`
		User struct {
			Token                 string `json:"token"`
			TokenFile             string `json:"tokenFile"`
			ClientCertificateData string `json:"client-certificate-data"`
			ClientCertificate     string `json:"client-certificate"`
			ClientKeyData         string `json:"client-key-data"`
			ClientKey             string `json:"client-key"`
			Username              string `json:"username"`
			Password              string `json:"password"`
		} `json:"user"`
	} `json:"users"`
	Contexts []struct {
		Name    string `json:"name"`
		Context struct {
			Cluster   string `json:"cluster"`
			User      string `json:"user"`
			Namespace string `json:"namespace"`
		} `json:"context"`
	} `json:"contexts"`
}

func parseKubeconfigJSON(raw []byte, baseDir string) (*Kubeconfig, error) {
	var j rawJSONKubeconfig
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("k8s: invalid JSON kubeconfig: %w", err)
	}
	kc := &Kubeconfig{
		CurrentContext: strings.TrimSpace(j.CurrentContext),
		Clusters:       make(map[string]KubeClusterEntry),
		Users:          make(map[string]KubeUserEntry),
		Contexts:       make(map[string]KubeContextEntry),
	}
	for _, c := range j.Clusters {
		kc.Clusters[c.Name] = KubeClusterEntry{
			Name:         c.Name,
			Server:       strings.TrimSpace(c.Cluster.Server),
			CADataBase64: strings.TrimSpace(c.Cluster.CertificateAuthorityData),
			CAFilePath:   resolveRelPath(baseDir, c.Cluster.CertificateAuthority),
			InsecureTLS:  c.Cluster.InsecureSkipTLSVerify,
		}
	}
	for _, u := range j.Users {
		kc.Users[u.Name] = KubeUserEntry{
			Name:             u.Name,
			Token:            strings.TrimSpace(u.User.Token),
			TokenFile:        resolveRelPath(baseDir, u.User.TokenFile),
			ClientCertBase64: strings.TrimSpace(u.User.ClientCertificateData),
			ClientCertFile:   resolveRelPath(baseDir, u.User.ClientCertificate),
			ClientKeyBase64:  strings.TrimSpace(u.User.ClientKeyData),
			ClientKeyFile:    resolveRelPath(baseDir, u.User.ClientKey),
			Username:         strings.TrimSpace(u.User.Username),
			Password:         u.User.Password,
		}
	}
	for _, ctx := range j.Contexts {
		kc.Contexts[ctx.Name] = KubeContextEntry{
			Name:      ctx.Name,
			Cluster:   strings.TrimSpace(ctx.Context.Cluster),
			User:      strings.TrimSpace(ctx.Context.User),
			Namespace: strings.TrimSpace(ctx.Context.Namespace),
		}
	}
	return kc, nil
}

func parseKubeconfigYAML(content string, baseDir string) (*Kubeconfig, error) {
	kc := &Kubeconfig{
		Clusters: make(map[string]KubeClusterEntry),
		Users:    make(map[string]KubeUserEntry),
		Contexts: make(map[string]KubeContextEntry),
	}

	section := "" // "clusters", "users", "contexts"
	var curCluster KubeClusterEntry
	var curUser KubeUserEntry
	var curCtx KubeContextEntry
	hasItem := false

	flushItem := func() {
		if !hasItem {
			return
		}
		switch section {
		case "clusters":
			if curCluster.Name != "" {
				kc.Clusters[curCluster.Name] = curCluster
			}
		case "users":
			if curUser.Name != "" {
				kc.Users[curUser.Name] = curUser
			}
		case "contexts":
			if curCtx.Name != "" {
				kc.Contexts[curCtx.Name] = curCtx
			}
		}
		curCluster = KubeClusterEntry{}
		curUser = KubeUserEntry{}
		curCtx = KubeContextEntry{}
		hasItem = false
	}

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))

		// Top-level keys (indent == 0)
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			flushItem()
			k, v := splitYAMLKV(trimmed)
			switch k {
			case "current-context":
				kc.CurrentContext = v
				section = ""
			case "clusters", "users", "contexts":
				section = k
			default:
				section = ""
			}
			continue
		}

		if section == "" {
			continue
		}

		isListStart := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		lineBody := trimmed
		if isListStart {
			flushItem()
			hasItem = true
			lineBody = strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if lineBody == "" {
				continue
			}
		}

		k, v := splitYAMLKV(lineBody)
		if k == "" {
			continue
		}
		if !hasItem {
			hasItem = true
		}

		switch section {
		case "clusters":
			switch k {
			case "name":
				curCluster.Name = v
			case "server":
				curCluster.Server = v
			case "certificate-authority-data":
				curCluster.CADataBase64 = v
			case "certificate-authority":
				curCluster.CAFilePath = resolveRelPath(baseDir, v)
			case "insecure-skip-tls-verify":
				curCluster.InsecureTLS = strings.EqualFold(v, "true") || v == "1"
			}
		case "users":
			switch k {
			case "name":
				curUser.Name = v
			case "token":
				curUser.Token = v
			case "tokenFile", "token-file":
				curUser.TokenFile = resolveRelPath(baseDir, v)
			case "client-certificate-data":
				curUser.ClientCertBase64 = v
			case "client-certificate":
				curUser.ClientCertFile = resolveRelPath(baseDir, v)
			case "client-key-data":
				curUser.ClientKeyBase64 = v
			case "client-key":
				curUser.ClientKeyFile = resolveRelPath(baseDir, v)
			case "username":
				curUser.Username = v
			case "password":
				curUser.Password = v
			}
		case "contexts":
			switch k {
			case "name":
				curCtx.Name = v
			case "cluster":
				curCtx.Cluster = v
			case "user":
				curCtx.User = v
			case "namespace":
				curCtx.Namespace = v
			}
		}
	}
	flushItem()

	if len(kc.Clusters) == 0 && len(kc.Contexts) == 0 {
		return nil, errors.New("k8s: kubeconfig contains no clusters or contexts")
	}
	return kc, nil
}

// ResolveIntoEndpoint merges the selected (or current-context) kubeconfig entry into cfg.
func (kc *Kubeconfig) ResolveIntoEndpoint(cfg *EndpointConfig) error {
	if kc == nil || cfg == nil {
		return errors.New("k8s: nil kubeconfig")
	}
	ctxName := strings.TrimSpace(cfg.ContextName)
	if ctxName == "" {
		ctxName = kc.CurrentContext
	}
	var ctxEnt KubeContextEntry
	var ok bool
	if ctxName != "" {
		ctxEnt, ok = kc.Contexts[ctxName]
		if !ok {
			return fmt.Errorf("k8s: context %q not found in kubeconfig", ctxName)
		}
	} else {
		for _, c := range kc.Contexts {
			ctxEnt = c
			ok = true
			break
		}
	}

	var clEnt KubeClusterEntry
	if ok && ctxEnt.Cluster != "" {
		clEnt = kc.Clusters[ctxEnt.Cluster]
	} else {
		for _, cl := range kc.Clusters {
			clEnt = cl
			break
		}
	}
	if clEnt.Server == "" && cfg.APIServerURL == "" {
		return errors.New("k8s: cluster server URL missing in kubeconfig")
	}
	if cfg.APIServerURL == "" {
		cfg.APIServerURL = strings.TrimRight(clEnt.Server, "/")
		if au, err := url.Parse(cfg.APIServerURL); err == nil {
			cfg.Host, cfg.Port = splitHostPortDef(au.Host, DefaultAPIPort)
		}
	}
	if clEnt.InsecureTLS {
		cfg.InsecureTLS = true
	}
	if len(cfg.CACertPEM) == 0 {
		if clEnt.CADataBase64 != "" {
			if dec, err := base64.StdEncoding.DecodeString(clEnt.CADataBase64); err == nil {
				cfg.CACertPEM = dec
			}
		} else if clEnt.CAFilePath != "" {
			if b, err := os.ReadFile(clEnt.CAFilePath); err == nil {
				cfg.CACertPEM = b
			}
		}
	}

	if ok && ctxEnt.Namespace != "" && (cfg.Namespace == "" || cfg.Namespace == "default") {
		cfg.Namespace = ctxEnt.Namespace
	}

	if ok && ctxEnt.User != "" {
		if uEnt, hasU := kc.Users[ctxEnt.User]; hasU {
			if cfg.BearerToken == "" {
				if uEnt.Token != "" {
					cfg.BearerToken = uEnt.Token
				} else if uEnt.TokenFile != "" {
					if b, err := os.ReadFile(uEnt.TokenFile); err == nil {
						cfg.BearerToken = strings.TrimSpace(string(b))
					}
				}
			}
			if len(cfg.ClientCertPEM) == 0 {
				if uEnt.ClientCertBase64 != "" {
					if dec, err := base64.StdEncoding.DecodeString(uEnt.ClientCertBase64); err == nil {
						cfg.ClientCertPEM = dec
					}
				} else if uEnt.ClientCertFile != "" {
					if b, err := os.ReadFile(uEnt.ClientCertFile); err == nil {
						cfg.ClientCertPEM = b
					}
				}
			}
			if len(cfg.ClientKeyPEM) == 0 {
				if uEnt.ClientKeyBase64 != "" {
					if dec, err := base64.StdEncoding.DecodeString(uEnt.ClientKeyBase64); err == nil {
						cfg.ClientKeyPEM = dec
					}
				} else if uEnt.ClientKeyFile != "" {
					if b, err := os.ReadFile(uEnt.ClientKeyFile); err == nil {
						cfg.ClientKeyPEM = b
					}
				}
			}
			if cfg.Username == "" && uEnt.Username != "" {
				cfg.Username = uEnt.Username
				cfg.Password = uEnt.Password
			}
		}
	}
	return nil
}

func splitYAMLKV(line string) (string, string) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", ""
	}
	k := strings.TrimSpace(line[:idx])
	v := strings.TrimSpace(line[idx+1:])
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	return k, v
}

func resolveRelPath(baseDir, p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) || baseDir == "" {
		return p
	}
	return filepath.Join(baseDir, p)
}
