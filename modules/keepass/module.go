// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package keepass provides a standalone KeePass KDBX v3.1/v4.x (Argon2id /
// Argon2d / ChaCha20 / AES-256) Password Vault, SSH Keyring, and live RFC 6238
// TOTP authenticator module for the composable workbench kernel. It mounts the
// production pkg/workbench Keyring & KeePass Studio and implements
// wb.CredentialProviderCap and wb.URIOpenerCap.
package keepass

import (
	"errors"
	"strings"
	"time"

	"myterm/pkg/keyring"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "keepass"

// Config configures startup behavior for the KeePass module.
type Config struct {
	AutoOpenTab      bool
	DefaultVaultPath string
}

// Option customizes a KeePass Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Keyring & KeePass Studio workspace tab on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultVaultPath pre-populates the .kdbx file path input in Keyring Studio.
func WithDefaultVaultPath(path string) Option {
	return func(c *Config) { c.DefaultVaultPath = path }
}

// Module implements wb.Module, wb.CredentialProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg            Config
	kernel         *wb.Kernel
	activeSourceID string
}

// New constructs a decoupled KeePass KDBX & Keyring Vault module.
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
	m.kernel = k
	k.EnableFeature(workbench.FeatKeePass)

	if p := strings.TrimSpace(m.cfg.DefaultVaultPath); p != "" {
		k.RegisterPostInit(func(app *workbench.AppState) {
			st := app.KeyringState()
			if st != nil && st.KDBXPath != nil {
				st.KDBXPath.Set(p)
			}
		})
	}

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenKeyringStudioTab("vaults")
			}
		},
	})

	wb.Provide[wb.CredentialProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

// CreateVaultFile creates and unlocks a new .kdbx 4.x database on Kernel's production Keyring Manager.
func (m *Module) CreateVaultFile(k *wb.Kernel, vaultPath, password, dbName string) error {
	if k == nil || k.App == nil {
		return errors.New("keepass: workbench app unavailable")
	}
	srcID, err := k.App.MountKeyringKDBXDatabase(vaultPath, password, dbName, true)
	if err != nil {
		return err
	}
	m.activeSourceID = srcID
	k.NotifyCapabilitiesChanged()
	return nil
}

// UnlockVaultFile mounts and unlocks an existing .kdbx database on Kernel's production Keyring Manager.
func (m *Module) UnlockVaultFile(k *wb.Kernel, vaultPath, password string) error {
	if k == nil || k.App == nil {
		return errors.New("keepass: workbench app unavailable")
	}
	srcID, err := k.App.MountKeyringKDBXDatabase(vaultPath, password, "", false)
	if err != nil {
		return err
	}
	m.activeSourceID = srcID
	k.NotifyCapabilitiesChanged()
	return nil
}

// UpsertEntry adds or updates a credential record inside the active mounted .kdbx database (or built-in vault).
func (m *Module) UpsertEntry(k *wb.Kernel, group, title, username, password, targetURL, totpSecret, notes string) error {
	if k == nil || k.App == nil {
		return errors.New("keepass: workbench app unavailable")
	}
	st := k.App.KeyringState()
	srcID := m.activeSourceID
	if srcID == "" {
		srcID = st.SelectedSourceID.Peek()
	}
	if srcID == "" || srcID == "all" {
		srcID = keyring.SourceBuiltin
	}
	saved, err := st.Mgr.UpsertEntry(srcID, keyring.Entry{
		SourceID:   srcID,
		Kind:       keyring.KindPassword,
		Folder:      group,
		Title:      title,
		Username:   username,
		Password:   password,
		HostPattern: targetURL,
		TOTPSecret: totpSecret,
		Notes:      notes,
	})
	if err != nil {
		return err
	}
	st.SelectedEntryID.Set(saved.ID)
	st.Rev.Update(func(v uint64) uint64 { return v + 1 })
	k.NotifyCapabilitiesChanged()
	return nil
}

// SaveVaultFile persists pending changes to the active .kdbx database or workbench vault.
func (m *Module) SaveVaultFile(k *wb.Kernel) error {
	if k == nil || k.App == nil {
		return errors.New("keepass: workbench app unavailable")
	}
	st := k.App.KeyringState()
	if m.activeSourceID != "" && m.activeSourceID != keyring.SourceBuiltin {
		return st.Mgr.SaveKDBX(m.activeSourceID)
	}
	return k.App.SaveVault()
}

func (m *Module) ProviderID() string    { return ModuleID }
func (m *Module) ProviderTitle() string { return "KeePass & Keyring" }

func (m *Module) IsUnlocked() bool {
	if m.kernel == nil || m.kernel.App == nil {
		return false
	}
	return !m.kernel.App.ScreenLocked.Peek()
}

func (m *Module) ListCredentials(query string) []wb.CredentialRecord {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	entries := m.kernel.App.KeyringState().Mgr.ListAll(query, "")
	return toCredentialRecords(entries)
}

func (m *Module) MatchTarget(target string) []wb.CredentialRecord {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	entries := m.kernel.App.KeyringState().Mgr.MatchForHost(target, "", "")
	if len(entries) == 0 {
		entries = m.kernel.App.KeyringState().Mgr.ListAll(target, "")
	}
	return toCredentialRecords(entries)
}

func toCredentialRecords(entries []keyring.Entry) []wb.CredentialRecord {
	out := make([]wb.CredentialRecord, 0, len(entries))
	now := time.Now()
	for _, e := range entries {
		otp := ""
		if strings.TrimSpace(e.TOTPSecret) != "" {
			if code, _, _, err := keyring.GenerateLiveOTP(e.TOTPSecret, now); err == nil {
				otp = code
			}
		}
		out = append(out, wb.CredentialRecord{
			ID:       e.ID,
			Provider: ModuleID,
			Title:    e.Title,
			Username: e.Username,
			Password: e.Password,
			URL:      e.HostPattern,
			OTPCode:  otp,
			Notes:    e.Notes,
		})
	}
	return out
}

func (m *Module) OpenVaultUI(k *wb.Kernel) {
	if k != nil && k.App != nil {
		if k.App.IsModularSubset() {
			k.App.OpenKeyringStudioTab("vaults")
		} else {
			k.App.OpenKeyringStudio("vaults")
		}
	}
}

func (m *Module) Schemes() []string { return []string{"kdbx"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("keepass: workbench app unavailable")
	}
	p := strings.TrimPrefix(strings.TrimSpace(rawURI), "kdbx://")
	st := k.App.KeyringState()
	if p != "" {
		st.KDBXPath.Set(p)
		st.KDBXPanelMode.Set("unlock")
	}
	m.OpenVaultUI(k)
	return nil
}
