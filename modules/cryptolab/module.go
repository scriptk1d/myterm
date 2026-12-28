// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package cryptolab provides a standalone Cryptography, Hashing, AEAD, KDF,
// and Encoding Recipe Pipeline Studio module for the composable workbench
// kernel. It mounts the production pkg/workbench CryptoLab Studio tab and
// implements wb.CryptoServiceCap so sibling modules (such as File Browser or
// KeePass) can hand off payloads or compute digests without direct coupling.
package cryptolab

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "cryptolab"

// Config controls startup defaults for the CryptoLab module.
type Config struct {
	AutoOpenTab  bool
	InitialInput string
}

// Option customizes a CryptoLab Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the CryptoLab Studio tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithInitialInput sets the starter payload when CryptoLab opens.
func WithInitialInput(input string) Option {
	return func(c *Config) { c.InitialInput = input }
}

// Module implements wb.Module and wb.CryptoServiceCap.
type Module struct {
	cfg    Config
	kernel *wb.Kernel
}

// New constructs a decoupled Cryptography Recipe Studio module.
func New(opts ...Option) *Module {
	cfg := Config{
		InitialInput: "myterm composable cryptography workbench",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.EnableFeature(workbench.FeatCryptoLab)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenCryptoLabTab(m.cfg.InitialInput)
			}
		},
	})

	wb.Provide[wb.CryptoServiceCap](k, m)
	return nil
}

func (m *Module) activeCryptoTab(k *wb.Kernel) *workbench.TabSession {
	kern := k
	if kern == nil {
		kern = m.kernel
	}
	if kern == nil || kern.App == nil {
		return nil
	}
	if cur := kern.App.ActiveTab(); cur != nil && cur.Kind == workbench.TabKindCrypto && cur.CryptoState != nil {
		return cur
	}
	for _, t := range kern.App.Tabs.Peek() {
		if t != nil && t.Kind == workbench.TabKindCrypto && t.CryptoState != nil {
			return t
		}
	}
	return nil
}

// AddStep appends operation opID to the active CryptoLab recipe pipeline and rebakes immediately.
func (m *Module) AddStep(k *wb.Kernel, opID string) {
	if k == nil || k.App == nil {
		return
	}
	tab := m.activeCryptoTab(k)
	if tab == nil {
		tab = k.App.OpenCryptoLabTab(m.cfg.InitialInput)
	}
	if tab != nil && tab.CryptoState != nil {
		tab.CryptoState.AppendOperation(opID)
		tab.CryptoState.BakeNow()
	}
}

// OutputText returns the current baked output string of the active CryptoLab tab.
func (m *Module) OutputText() string {
	tab := m.activeCryptoTab(m.kernel)
	if tab == nil || tab.CryptoState == nil || tab.CryptoState.OutputText == nil {
		return ""
	}
	return tab.CryptoState.OutputText.Peek()
}

func (m *Module) OpenPayloadInStudio(k *wb.Kernel, _ string, payload []byte, initialOpID string) {
	if k == nil || k.App == nil {
		return
	}
	tab := k.App.OpenCryptoLabTab(string(payload))
	if tab != nil && tab.CryptoState != nil {
		tab.CryptoState.SetRawInputBytes(payload)
		if strings.TrimSpace(initialOpID) != "" {
			tab.CryptoState.AppendOperation(strings.TrimSpace(initialOpID))
		}
		tab.CryptoState.BakeNow()
	}
}

func (m *Module) ComputeDigestHex(alg string, payload []byte) (string, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "sha256", "sha-256", "":
		sum := sha256.Sum256(payload)
		return hex.EncodeToString(sum[:]), nil
	case "sha512", "sha-512":
		sum := sha512.Sum512(payload)
		return hex.EncodeToString(sum[:]), nil
	case "blake2b", "blake2b-256":
		sum := blake2b.Sum256(payload)
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("cryptolab: unsupported digest algorithm %q", alg)
	}
}
