// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package ipmi provides a standalone Out-of-Band Bare-Metal Server BMC management
// module (DMTF Redfish & IPMI v2.0 RMCP+ SOL) placed under the Virtualization family.
package ipmi

import (
	"errors"
	"strings"

	"myterm/pkg/ipmi"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "ipmi"

// Config controls startup defaults for the Out-of-Band BMC module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes an IPMI / Redfish BMC Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Server BMC Manager automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default BMC URI (e.g. "redfish://10.0.100.50:443" or "ipmi://10.0.100.50:623?sol=1").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("redfish", "ipmi", "redfish+ssh").
type Module struct {
	cfg Config
}

// New constructs a decoupled Out-of-Band Server BMC management module.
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
	k.EnableFeature(workbench.FeatIPMI)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenBMCWorkbenchTab(m.cfg.DefaultURI)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"redfish", "ipmi", "redfish+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("ipmi: workbench app unavailable")
	}
	u := strings.TrimSpace(rawURI)
	if ipmi.IsDirectSOLURI(u) {
		k.App.OpenProtocolSessionAsync("", u, workbench.ProtocolAccentHexForURI(u), workbench.ViewModeVT, nil, nil)
		return nil
	}
	k.App.OpenBMCWorkbenchTab(u)
	return nil
}
