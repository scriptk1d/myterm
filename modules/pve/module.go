// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package pve provides a standalone Proxmox VE (PVE) cluster management module
// for the composable workbench kernel. It supports Direct HTTPS API access,
// in-memory SSH tunneling to 127.0.0.1:8006, and passwordless SSH pvesh mode.
package pve

import (
	"errors"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "pve"

// Config controls startup defaults for the Proxmox VE module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes a PVE Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the PVE Cluster Manager automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default PVE URI (e.g. "pve://root@pam!token:secret@192.168.1.10:8006").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("pve", "proxmox", "pve+ssh", "proxmox+ssh").
type Module struct {
	cfg Config
}

// New constructs a decoupled Proxmox VE management module.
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
	k.EnableFeature(workbench.FeatPVE)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenPVEWorkbenchTab(m.cfg.DefaultURI, nil)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"pve", "proxmox", "pve+ssh", "proxmox+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("pve: workbench app unavailable")
	}
	k.App.OpenPVEWorkbenchTab(strings.TrimSpace(rawURI), nil)
	return nil
}
