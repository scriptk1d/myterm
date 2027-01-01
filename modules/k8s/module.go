// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package k8s provides a standalone Kubernetes Cluster & Pod orchestration module
// placed under the Virtualization family for the composable workbench kernel.
package k8s

import (
	"errors"
	"strings"

	"myterm/pkg/k8sproto"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "k8s"

// Config controls startup defaults for the Kubernetes module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes a Kubernetes Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Kubernetes Cluster Manager automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default Kubernetes URI (e.g. "k8s://kubeconfig" or "k8s://10.0.0.20:6443").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("k8s", "k8s+ssh").
type Module struct {
	cfg Config
}

// New constructs a decoupled Kubernetes management module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.EnableFeature(workbench.FeatK8s)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenK8sWorkbenchTab(m.cfg.DefaultURI)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"k8s", "k8s+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("k8s: workbench app unavailable")
	}
	u := strings.TrimSpace(rawURI)
	if k8sproto.IsPodSessionURI(u) {
		k.App.OpenProtocolSessionAsync("", u, workbench.ProtocolAccentHexForURI(u), workbench.ViewModeVT, nil, nil)
		return nil
	}
	k.App.OpenK8sWorkbenchTab(u)
	return nil
}
