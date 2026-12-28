// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package kvm provides a standalone, pure-Go KVM / Libvirt Virtualization
// Studio module for the composable workbench kernel. It mounts the production
// pkg/workbench KVM Virtualization Studio (Libvirt XDR RPC hypervisor control,
// Quick-Create VM Wizard, unified Network Source selector for NAT/Routed/Bridge/
// Macvtap, multi-port Serial/VirtIO console switcher, Storage Pools, Snapshots,
// Domain XML editor, and embedded RFB 3.8 VNC console).
package kvm

import (
	"errors"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "kvm"

// Config controls startup defaults for the KVM Virtualization module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes a KVM Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the KVM Virtualization Studio automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default Libvirt connection URI (e.g. "libvirt:///system").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("libvirt", "libvirt+ssh", "qemu", "qemu+ssh").
type Module struct {
	cfg Config
}

// New constructs a decoupled KVM / Libvirt Virtualization Studio module.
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
	k.EnableFeature(workbench.FeatKVM)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenKVMWorkbenchTab(m.cfg.DefaultURI, nil, "")
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"libvirt", "libvirt+ssh", "qemu", "qemu+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("kvm: workbench app unavailable")
	}
	normalized := strings.TrimSpace(rawURI)
	if strings.HasPrefix(strings.ToLower(normalized), "qemu://") {
		normalized = "libvirt://" + normalized[len("qemu://"):]
	} else if strings.HasPrefix(strings.ToLower(normalized), "qemu+ssh://") {
		normalized = "libvirt+ssh://" + normalized[len("qemu+ssh://"):]
	}
	k.App.OpenKVMWorkbenchTab(normalized, nil, "")
	return nil
}
