// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package vsphere provides a standalone VMware vSphere / ESXi cluster management module
// for the composable workbench kernel.
package vsphere

import (
	"errors"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "vsphere"

// Config controls startup defaults for the VMware vSphere module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes a vSphere Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the vSphere Manager automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default vSphere URI (e.g. "vsphere://administrator@vsphere.local@192.168.1.20:443").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("vsphere", "esxi").
type Module struct {
	cfg Config
}

// New constructs a decoupled VMware vSphere management module.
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
	k.EnableFeature(workbench.FeatVSphere)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenVSphereWorkbenchTab(m.cfg.DefaultURI)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"vsphere", "esxi"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("vsphere: workbench app unavailable")
	}
	k.App.OpenVSphereWorkbenchTab(strings.TrimSpace(rawURI))
	return nil
}
