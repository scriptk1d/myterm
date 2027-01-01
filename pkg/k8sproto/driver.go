// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file driver.go
 * @brief ProtocolDriver registration for Kubernetes (k8s://, k8s+ssh://) placed under
 *        the Virtualization family alongside Proxmox VE, VMware vSphere, and KVM.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"context"
	"fmt"
	"net"
	"strings"

	"myterm/pkg/protocol"
)

// SSHResolverFunc resolves a k8s+ssh:// EndpointConfig into a connected SSH TransportDialer.
type SSHResolverFunc func(ctx context.Context, cfg EndpointConfig) (protocol.TransportDialer, error)

// Driver implements protocol.Driver for Kubernetes clusters and Pod containers.
type Driver struct {
	SSHResolver SSHResolverFunc
}

// NewDriver constructs a standalone Kubernetes protocol driver.
func NewDriver() *Driver {
	return &Driver{}
}

func (d *Driver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "k8s",
		DisplayName:  "Kubernetes (Cluster Manager / Pod Exec / Logs / Port-Forward)",
		Category:     "Virtualization",
		Description:  "Kubernetes Cluster & Workload Manager supporting API Server Bearer Token, Kubeconfig contexts, SSH Jump Host, Node operations, Deployment scaling, Pod PTY Exec, container VFS, live Logs, and TCP Port-Forwarding.",
		Schemes:      []string{"k8s", "k8s+ssh"},
		Capabilities: protocol.CapStream | protocol.CapVFS | protocol.CapTunnel,
	}
}

func (d *Driver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Kubernetes Cluster & Pod Manager",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "API Server Host",
				Group:       "Basic",
				Placeholder: "10.0.0.20 or k8s.example.internal",
				Type:        protocol.FieldString,
			},
			{
				Key:     "port",
				Label:   "API Server Port",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 6443,
			},
			{
				Key:         "kubeconfig",
				Label:       "Kubeconfig File Path",
				Group:       "Basic",
				Placeholder: "~/.kube/config",
				Type:        protocol.FieldFilePath,
			},
			{
				Key:         "context",
				Label:       "Kubeconfig Context",
				Group:       "Basic",
				Placeholder: "Default current-context",
				Type:        protocol.FieldString,
			},
			{
				Key:   "token",
				Label: "Bearer Token",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "ns",
				Label:       "Default Namespace",
				Group:       "Cluster Scope",
				Placeholder: "default",
				Type:        protocol.FieldString,
				Default:     "default",
			},
			{
				Key:     "insecure",
				Label:   "Skip TLS Certificate Verification",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: true,
			},
		},
	}
}

func (d *Driver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	rawURI := strings.TrimSpace(req.URI)
	if rawURI == "" {
		sc := req.Scheme
		if sc == "" {
			sc = "k8s"
		}
		schema := d.Schema()
		rawURI = protocol.FormatURI(sc, req.Config, true, &schema)
	}
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}
	if req.Config != nil {
		if v := strings.TrimSpace(req.Config.String("token")); v != "" && cfg.BearerToken == "" {
			cfg.BearerToken = v
		}
		if v := strings.TrimSpace(req.Config.String("kubeconfig")); v != "" && cfg.KubeconfigPath == "" {
			cfg.KubeconfigPath = v
		}
		if v := strings.TrimSpace(req.Config.String("context")); v != "" && cfg.ContextName == "" {
			cfg.ContextName = v
		}
		if v := strings.TrimSpace(req.Config.String("ns")); v != "" && cfg.Namespace == "" {
			cfg.Namespace = v
		}
		if req.Config.Bool("insecure") {
			cfg.InsecureTLS = true
		}
	}

	dial := dialFromTransport(req.Transport)
	if cfg.Mode == ModeSSHTunnel && protocol.IsDirectTransport(req.Transport) && d.SSHResolver != nil {
		sshTr, sErr := d.SSHResolver(ctx, cfg)
		if sErr != nil {
			return nil, fmt.Errorf("k8s+ssh: resolve SSH jump host failed: %w", sErr)
		}
		dial = dialFromTransport(sshTr)
	}

	cli, err := NewClient(cfg, dial)
	if err != nil {
		return nil, err
	}
	return NewPodSession(ctx, req.SessionID, cfg.FormatURI(), cfg, cli, true)
}

func dialFromTransport(tr protocol.TransportDialer) DialFunc {
	if tr == nil {
		return defaultDial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return tr.DialContext(ctx, network, addr)
	}
}
