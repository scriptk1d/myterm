// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package adb provides a decoupled Android Debug Bridge (ADB) device debugging,
// remote screen control, file system, and Device Studio module for the composable
// workbench kernel.
package adb

import (
	"errors"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "adb"

// Config controls startup defaults for the ADB module.
type Config struct {
	AutoOpenDiscovery bool
	DefaultURI        string
}

// Option customizes an ADB Module instance.
type Option func(*Config)

// WithAutoOpenDiscovery opens the ADB Device Discovery & Wireless Pairing modal on boot.
func WithAutoOpenDiscovery(open bool) Option {
	return func(c *Config) { c.AutoOpenDiscovery = open }
}

// WithDefaultURI opens an initial ADB device session URI automatically on boot.
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("adb", "adb+tcp", "adb+tls", "adb+ssh").
type Module struct {
	cfg Config
}

// New constructs a decoupled ADB device debugging & screen control module.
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
	k.EnableFeature(workbench.FeatADB)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if kern.App == nil {
				return
			}
			if u := strings.TrimSpace(m.cfg.DefaultURI); u != "" {
				kern.App.OpenADBDeviceSession(u, "", workbench.ViewModeVT)
			} else if m.cfg.AutoOpenDiscovery {
				kern.App.OpenADBDeviceDiscoveryModal()
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"adb", "adb+tcp", "adb+tls", "adb+ssh"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("adb: workbench app unavailable")
	}
	k.App.OpenADBDeviceSession(strings.TrimSpace(rawURI), "", workbench.ViewModeVT)
	return nil
}
