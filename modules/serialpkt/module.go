// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package serialpkt provides a decoupled Hardware Serial UART, Raw TCP/UDP/WS/
// Unix Bus, and Framed Hex Packet Analyzer module for the composable workbench
// kernel. It activates the production pkg/workbench Serial, Raw Socket,
// Framing/CRC, and Packet Analyzer subsystems.
package serialpkt

import (
	"errors"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "serialpkt"

// Config configures startup behavior for the Serial & Packet Analyzer module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Serial & Packet Analyzer Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Packet Analyzer workspace tab automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module and wb.URIOpenerCap ("serial", "tcp", "udp", "ws", "wss", "unix").
type Module struct {
	cfg Config
}

// New constructs a decoupled Serial UART & Hex Packet Analyzer module.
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
	k.EnableFeature(workbench.FeatSerialPkt)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenPacketAnalyzerWindow(nil)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string {
	return []string{"serial", "tcp", "tcp-listen", "udp", "udp-listen", "udp-mcast", "ws", "wss", "unix", "unix-listen"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("serialpkt: workbench app unavailable")
	}
	k.App.OpenProtocolSessionAsync(
		k.App.DisplayURIPeek(rawURI),
		rawURI,
		workbench.ProtocolAccentHexForURI(rawURI),
		workbench.ViewModeSplit,
		nil,
		nil,
	)
	return nil
}
