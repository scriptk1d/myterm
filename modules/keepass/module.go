// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package keepass provides a standalone KeePass KDBX v3.1/v4.x Password Vault
// and live RFC 6238 TOTP authenticator module for the composable workbench
// kernel. It implements wb.CredentialProviderCap so connection modules (such as
// remote SSH/VNC/RDP and MyDesk) automatically gain 1-click secret autofill
// whenever assembled together, without direct package coupling.
package keepass

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	kp "myterm/pkg/keepass"
	"myterm/pkg/totp"
	"myterm/pkg/wb"
)

const ModuleID = "keepass"

type persistedState struct {
	LastVaultPath string `json:"last_vault_path"`
}

// Config configures startup behavior for the KeePass module.
type Config struct {
	AutoOpenTab      bool
	DefaultVaultPath string
}

// Option customizes a KeePass Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the KeePass Vault studio tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultVaultPath pre-populates the .kdbx file path input.
func WithDefaultVaultPath(path string) Option {
	return func(c *Config) { c.DefaultVaultPath = path }
}

// Module implements wb.Module, wb.CredentialProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg    Config
	kernel *wb.Kernel

	mu       sync.RWMutex
	db       *kp.Database
	password string
	dirty    bool

	vaultPathSig  *ui.Signal[string]
	masterPassSig *ui.Signal[string]
	unlockedSig   *ui.Signal[bool]
	revisionSig   *ui.Signal[int]
	searchSig     *ui.Signal[string]
	activeGrpSig  *ui.Signal[string]
	selectedID    *ui.Signal[string]
	revealPassSig *ui.Signal[bool]
	errorSig      *ui.Signal[string]

	// Entry editor signals
	editTitleSig *ui.Signal[string]
	editUserSig  *ui.Signal[string]
	editPassSig  *ui.Signal[string]
	editURLSig   *ui.Signal[string]
	editOTPSig   *ui.Signal[string]
	editNotesSig *ui.Signal[string]
	editGroupSig *ui.Signal[string]
}

// New constructs a decoupled KeePass KDBX password manager module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:           cfg,
		vaultPathSig:  ui.NewSignal(cfg.DefaultVaultPath),
		masterPassSig: ui.NewSignal(""),
		unlockedSig:   ui.NewSignal(false),
		revisionSig:   ui.NewSignal(0),
		searchSig:     ui.NewSignal(""),
		activeGrpSig:  ui.NewSignal("ALL"),
		selectedID:    ui.NewSignal(""),
		revealPassSig: ui.NewSignal(false),
		errorSig:      ui.NewSignal(""),
		editTitleSig:  ui.NewSignal(""),
		editUserSig:   ui.NewSignal(""),
		editPassSig:   ui.NewSignal(""),
		editURLSig:    ui.NewSignal(""),
		editOTPSig:    ui.NewSignal(""),
		editNotesSig:  ui.NewSignal(""),
		editGroupSig:  ui.NewSignal("Servers"),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(keepassCatalog())

	var st persistedState
	if ok, err := k.Store.LoadJSON(ModuleID, &st); err == nil && ok && st.LastVaultPath != "" && m.vaultPathSig.Peek() == "" {
		m.vaultPathSig.Set(st.LastVaultPath)
	}

	wb.Provide[wb.CredentialProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "keepass.open_studio",
		ModuleID:      ModuleID,
		TitleKey:      "kp.launcher_title",
		FallbackTitle: "KeePass Vault",
		DescKey:       "kp.launcher_desc",
		FallbackDesc:  "Unlock KDBX 3.1/4.x encrypted vaults, manage secrets & live TOTP codes.",
		Badge:         "KDBX",
		AccentHex:     "#F59E0B",
		Order:         50,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenVaultUI(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "keepass.open",
		ModuleID:      ModuleID,
		TitleKey:      "kp.cmd_open",
		FallbackTitle: "Open KeePass Password Vault",
		Run: func(kern *wb.Kernel) {
			m.OpenVaultUI(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "keepass.lock",
		ModuleID:      ModuleID,
		TitleKey:      "kp.cmd_lock",
		FallbackTitle: "Lock KeePass Vault Immediately",
		Run: func(kern *wb.Kernel) {
			m.LockVault(kern)
		},
	})

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "keepass.status",
		ModuleID:   ModuleID,
		AlignRight: true,
		Order:      40,
		Text: func(_ *wb.Kernel) string {
			if m.unlockedSig.Get() {
				return "KDBX:Unlocked"
			}
			return "KDBX:Locked"
		},
		OnClick: func(kern *wb.Kernel) {
			m.OpenVaultUI(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenVaultUI(kern)
			}
		},
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			m.mu.RLock()
			dirty := m.dirty
			m.mu.RUnlock()
			if dirty {
				return false, "KeePass vault has unsaved changes. Save the .kdbx database before closing?"
			}
			return true, ""
		},
		OnShutdown: func(_ context.Context, kern *wb.Kernel) {
			m.LockVault(kern)
		},
	})

	return nil
}

// CreateVaultFile initializes a new KDBX 4.0 Argon2id + AES-256 database at path,
// unlocks it in memory, and saves it to disk.
func (m *Module) CreateVaultFile(k *wb.Kernel, path, password, name string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("keepass: vault file path is required")
	}
	if password == "" {
		return fmt.Errorf("keepass: master password is required")
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	db := kp.NewDatabase(name)
	db.EnsureGroupPath("Servers")
	db.EnsureGroupPath("Cloud & APIs")

	if err := kp.SaveFile(path, db, kp.NewPasswordCredentials(password), kp.DefaultSaveOptions()); err != nil {
		return err
	}
	m.mu.Lock()
	m.db = db
	m.password = password
	m.dirty = false
	m.mu.Unlock()

	m.vaultPathSig.Set(path)
	m.masterPassSig.Set("")
	m.errorSig.Set("")
	m.unlockedSig.Set(true)
	m.bumpRev(k)
	_ = k.Store.SaveJSON(ModuleID, persistedState{LastVaultPath: path})
	k.SetStatus("[KeePass] Created and unlocked " + filepath.Base(path))
	return nil
}

// UnlockVaultFile opens and decrypts an existing .kdbx file from disk.
func (m *Module) UnlockVaultFile(k *wb.Kernel, path, password string) error {
	path = strings.TrimSpace(path)
	db, err := kp.OpenFile(path, kp.NewPasswordCredentials(password))
	if err != nil {
		m.errorSig.Set(err.Error())
		return err
	}
	m.mu.Lock()
	m.db = db
	m.password = password
	m.dirty = false
	m.mu.Unlock()

	m.vaultPathSig.Set(path)
	m.masterPassSig.Set("")
	m.errorSig.Set("")
	m.unlockedSig.Set(true)
	m.bumpRev(k)
	_ = k.Store.SaveJSON(ModuleID, persistedState{LastVaultPath: path})
	k.SetStatus("[KeePass] Unlocked " + filepath.Base(path))
	return nil
}

// SaveVaultFile persists any in-memory additions/edits back to the .kdbx file.
func (m *Module) SaveVaultFile(k *wb.Kernel) error {
	m.mu.RLock()
	db := m.db
	pw := m.password
	m.mu.RUnlock()
	path := strings.TrimSpace(m.vaultPathSig.Peek())
	if db == nil || path == "" {
		return fmt.Errorf("keepass: no unlocked database to save")
	}
	if err := kp.SaveFile(path, db, kp.NewPasswordCredentials(pw), kp.DefaultSaveOptions()); err != nil {
		m.errorSig.Set(err.Error())
		return err
	}
	m.mu.Lock()
	m.dirty = false
	m.mu.Unlock()
	k.SetStatus("[KeePass] Saved KDBX 4.0 vault -> " + filepath.Base(path))
	return nil
}

// UpsertEntry creates or updates an entry inside groupPath and optionally saves.
func (m *Module) UpsertEntry(k *wb.Kernel, groupPath, title, username, password, urlStr, otpSecret, notes string) error {
	m.mu.Lock()
	if m.db == nil {
		m.mu.Unlock()
		return fmt.Errorf("keepass: vault is locked")
	}
	if strings.TrimSpace(groupPath) == "" {
		groupPath = "Servers"
	}
	grp := m.db.EnsureGroupPath(groupPath)
	entry := kp.NewEntry(title)
	entry.SetField("Title", title, false)
	entry.SetField("UserName", username, false)
	entry.SetField("Password", password, true)
	entry.SetField("URL", urlStr, false)
	if strings.TrimSpace(otpSecret) != "" {
		entry.SetField("otp", strings.TrimSpace(otpSecret), true)
	}
	entry.SetField("Notes", notes, false)
	grp.Entries = append(grp.Entries, entry)
	m.dirty = true
	idHex := fmt.Sprintf("%x", entry.UUID[:])
	m.mu.Unlock()

	m.selectedID.Set(idHex)
	m.bumpRev(k)
	return nil
}

// LockVault wipes the decrypted database from memory and notifies consumers.
func (m *Module) LockVault(k *wb.Kernel) {
	m.mu.Lock()
	m.db = nil
	m.password = ""
	m.dirty = false
	m.mu.Unlock()

	m.unlockedSig.Set(false)
	m.selectedID.Set("")
	m.revealPassSig.Set(false)
	m.bumpRev(k)
	if k != nil {
		k.SetStatus("[KeePass] Vault locked and memory cleared")
	}
}

func (m *Module) bumpRev(k *wb.Kernel) {
	m.revisionSig.Set(m.revisionSig.Peek() + 1)
	if k != nil {
		k.NotifyCapabilitiesChanged()
	}
}

// OpenVaultUI focuses an existing KeePass tab or opens a new one.
func (m *Module) OpenVaultUI(k *wb.Kernel) {
	if existing := k.FindTabByKind("keepass.vault"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "keepass-main",
		Kind:      "keepass.vault",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("kp.launcher_title", "KeePass Vault")),
		Badge:     "KDBX",
		AccentHex: "#F59E0B",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		ui.Dynamic(func() {
			if !m.unlockedSig.Get() {
				m.renderUnlockScreen(k)
				return
			}
			m.renderUnlockedWorkspace(k)
		})
	})
}

func (m *Module) renderUnlockScreen(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Padding(24),
	).Children(func() {
		ui.Column().Style(
			s.Width(460),
			s.Padding(20, 24),
			s.Gap(12),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Text(func() string { return k.T("kp.unlock_title", "KeePass KDBX 3.1 / 4.x Vault") }).Style(
					s.FontSize(15),
					s.FontWeight(s.Semibold),
				)
				wb.BadgePill("Argon2id + AES-256", "#F59E0B")
			})
			ui.Text(func() string { return k.T("kp.unlock_hint", "Open an existing .kdbx database or initialize a new encrypted vault.") }).Style(
				s.FontSize(11.5),
				s.TextColor(s.Palette.TextMuted),
			)

			wb.StyledInput(m.vaultPathSig, "/path/to/secrets.kdbx", 412)
			ui.TextInput(m.masterPassSig).Password(true).Placeholder("Master Password").Style(
				s.Width(412),
				s.Height(28),
				s.Padding(0, 8),
				s.Radius(4),
				s.FontSize(11.5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.BorderStrong),
				s.TextColor(s.Palette.Text),
			)

			ui.Dynamic(func() {
				if errMsg := m.errorSig.Get(); errMsg != "" {
					ui.Text(errMsg).Style(s.FontSize(11), s.TextColor(s.Hex("#EF4444")))
				}
			})

			ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
				wb.SecondaryButton(func() string { return k.T("kp.btn_create", "Create New Vault") }, func() {
					if err := m.CreateVaultFile(k, m.vaultPathSig.Peek(), m.masterPassSig.Peek(), ""); err != nil {
						m.errorSig.Set(err.Error())
					}
				})
				wb.PrimaryButton(func() string { return k.T("kp.btn_unlock", "Unlock Vault") }, func() {
					_ = m.UnlockVaultFile(k, m.vaultPathSig.Peek(), m.masterPassSig.Peek())
				})
			})
		})
	})
}

type flatEntry struct {
	idHex     string
	groupPath string
	entry     *kp.Entry
}

func (m *Module) collectEntries() ([]string, []flatEntry) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.db == nil {
		return nil, nil
	}
	groupSet := map[string]bool{}
	var groups []string
	var list []flatEntry
	m.db.WalkEntries(func(groupPath string, e *kp.Entry) bool {
		gp := strings.TrimPrefix(groupPath, "/")
		if gp == "" {
			gp = "Root"
		}
		if !groupSet[gp] {
			groupSet[gp] = true
			groups = append(groups, gp)
		}
		list = append(list, flatEntry{
			idHex:     fmt.Sprintf("%x", e.UUID[:]),
			groupPath: gp,
			entry:     e,
		})
		return true
	})
	return groups, list
}

func (m *Module) renderUnlockedWorkspace(k *wb.Kernel) {
	wb.SectionHeader(func() string {
		return "KDBX: " + filepath.Base(m.vaultPathSig.Get())
	}, func() {
		wb.CompactButton(func() string { return k.T("kp.btn_save", "Save .kdbx") }, false, func() {
			_ = m.SaveVaultFile(k)
		})
		wb.DangerButton(func() string { return k.T("kp.btn_lock", "Lock") }, func() {
			m.LockVault(k)
		})
	})

	ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
		// Left column: Group filter + Entry list
		ui.Column().Style(
			s.Width(320),
			s.Height(s.Fill),
			s.BorderWidth(0, 1, 0, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(6), s.Shrink(0)).Children(func() {
				wb.FullWidthInput(m.searchSig, k.TP("kp.search", "Search entries..."))
				ui.Dynamic(func() {
					_ = m.revisionSig.Get()
					groups, _ := m.collectEntries()
					cur := m.activeGrpSig.Get()
					ui.Row().Style(s.Gap(4), s.Wrap(true)).Children(func() {
						wb.CompactButton("ALL", cur == "ALL", func() { m.activeGrpSig.Set("ALL") })
						for _, g := range groups {
							grp := g
							wb.CompactButton(grp, cur == grp, func() { m.activeGrpSig.Set(grp) })
						}
					})
				})
			})

			ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(5)).Children(func() {
					ui.Dynamic(func() {
						_ = m.revisionSig.Get()
						q := strings.ToLower(strings.TrimSpace(m.searchSig.Get()))
						grp := m.activeGrpSig.Get()
						sel := m.selectedID.Get()
						_, entries := m.collectEntries()

						for _, item := range entries {
							it := item
							if grp != "ALL" && it.groupPath != grp {
								continue
							}
							title := it.entry.Title()
							user := it.entry.Username()
							urlStr := it.entry.URL()
							if q != "" &&
								!strings.Contains(strings.ToLower(title), q) &&
								!strings.Contains(strings.ToLower(user), q) &&
								!strings.Contains(strings.ToLower(urlStr), q) {
								continue
							}
							borderCol := s.Palette.Border
							if sel == it.idHex {
								borderCol = s.Palette.Accent
							}
							ui.Column().Style(
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Gap(3),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(borderCol),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								m.selectedID.Set(it.idHex)
								m.revealPassSig.Set(false)
							}).Children(func() {
								ui.Text(title).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
								ui.Text(user+"  "+urlStr).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
								)
							})
						}
					})
				})
			})
		})

		// Right column: Selected Entry Inspector + Quick Add Form
		ui.ScrollView().Style(s.Width(0), s.Grow(1), s.Height(s.Fill)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(16)).Children(func() {
				ui.Dynamic(func() {
					_ = m.revisionSig.Get()
					_ = k.CapabilityRevision.Get()
					sel := m.selectedID.Get()
					_, entries := m.collectEntries()
					var active *flatEntry
					for i := range entries {
						if entries[i].idHex == sel {
							active = &entries[i]
							break
						}
					}
					if active != nil {
						m.renderEntryInspector(k, *active)
					}
				})

				// Add Entry Card
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(14),
					s.Gap(8),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(func() string { return k.T("kp.add_entry", "Add Secret Entry") }).Style(
						s.FontSize(13),
						s.FontWeight(s.Semibold),
					)
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.editGroupSig, "Group (e.g. Servers)", 160)
						wb.StyledInput(m.editTitleSig, "Title (e.g. Prod Gateway)", 0)
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.editUserSig, "Username", 200)
						wb.StyledInput(m.editPassSig, "Password", 0)
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.editURLSig, "Target Host / URI (e.g. ssh://10.0.0.5:22)", 0)
						wb.StyledInput(m.editOTPSig, "TOTP Base32 or otpauth:// (optional)", 240)
					})
					wb.FullWidthInput(m.editNotesSig, "Notes")
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
						wb.PrimaryButton(func() string { return k.T("kp.btn_add", "+ Add to Vault") }, func() {
							title := strings.TrimSpace(m.editTitleSig.Peek())
							if title == "" {
								return
							}
							_ = m.UpsertEntry(
								k,
								m.editGroupSig.Peek(),
								title,
								m.editUserSig.Peek(),
								m.editPassSig.Peek(),
								m.editURLSig.Peek(),
								m.editOTPSig.Peek(),
								m.editNotesSig.Peek(),
							)
							m.editTitleSig.Set("")
							m.editPassSig.Set("")
							m.editOTPSig.Set("")
							m.editNotesSig.Set("")
						})
					})
				})
			})
		})
	})
}

func (m *Module) renderEntryInspector(k *wb.Kernel, fe flatEntry) {
	e := fe.entry
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(14),
		s.Gap(10),
		s.Radius(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Accent),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(e.Title()).Style(s.FontSize(14), s.FontWeight(s.Semibold))
			wb.BadgePill(fe.groupPath, "#F59E0B")
		})

		renderKVRow("Username", e.Username(), func() {
			if ctx := ui.Current(); ctx != nil {
				ctx.WriteClipboard(e.Username())
			}
			k.SetStatus("[KeePass] Copied username")
		})

		reveal := m.revealPassSig.Get()
		shownPw := "••••••••••••"
		if reveal {
			shownPw = e.Password()
		}
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text("Password: " + shownPw).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
			ui.Row().Style(s.Gap(6)).Children(func() {
				wb.CompactButton(func() string {
					if reveal {
						return "Hide"
					}
					return "Reveal"
				}, reveal, func() {
					m.revealPassSig.Set(!reveal)
				})
				wb.CompactButton("Copy", false, func() {
					if ctx := ui.Current(); ctx != nil {
						ctx.WriteClipboard(e.Password())
					}
					k.SetStatus("[KeePass] Copied password")
				})
				if cryptoSvc, ok := wb.Use[wb.CryptoServiceCap](k); ok {
					wb.CompactButton("Inspect in CryptoLab", false, func() {
						cryptoSvc.OpenPayloadInStudio(k, "KeePass:"+e.Title(), []byte(e.Password()), "")
					})
				}
			})
		})

		if u := strings.TrimSpace(e.URL()); u != "" {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Text("URL: " + u).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
				if strings.Contains(u, "://") && wb.HasCapability[wb.URIOpenerCap](k) {
					wb.CompactButton("Connect URI", false, func() {
						if err := wb.DispatchURI(k, u); err != nil {
							k.SetStatus(err.Error())
						}
					})
				}
			})
		}

		if otpRaw := strings.TrimSpace(e.TOTPSecret()); otpRaw != "" {
			if code, rem, _, err := totp.GenerateLiveOTP(otpRaw, time.Now()); err == nil {
				renderKVRow("Live TOTP", fmt.Sprintf("%s (%ds)", code, rem), func() {
					if ctx := ui.Current(); ctx != nil {
						ctx.WriteClipboard(code)
					}
					k.SetStatus("[KeePass] Copied 6-digit TOTP code")
				})
			}
		}
	})
}

func renderKVRow(label, val string, onCopy func()) {
	ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
		ui.Text(label + ": " + val).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true))
		if onCopy != nil {
			wb.CompactButton("Copy", false, onCopy)
		}
	})
}

// --- wb.CredentialProviderCap & wb.URIOpenerCap implementation ---

func (m *Module) ProviderID() string    { return ModuleID }
func (m *Module) ProviderTitle() string { return "KeePass KDBX" }
func (m *Module) IsUnlocked() bool      { return m.unlockedSig.Peek() }

func (m *Module) ListCredentials(query string) []wb.CredentialRecord {
	_, entries := m.collectEntries()
	q := strings.ToLower(strings.TrimSpace(query))
	var out []wb.CredentialRecord
	now := time.Now()
	for _, fe := range entries {
		e := fe.entry
		if q != "" &&
			!strings.Contains(strings.ToLower(e.Title()), q) &&
			!strings.Contains(strings.ToLower(e.Username()), q) &&
			!strings.Contains(strings.ToLower(e.URL()), q) {
			continue
		}
		otpCode := ""
		if raw := e.TOTPSecret(); raw != "" {
			if code, _, _, err := totp.GenerateLiveOTP(raw, now); err == nil {
				otpCode = code
			}
		}
		out = append(out, wb.CredentialRecord{
			ID:       fe.idHex,
			Provider: ModuleID,
			Title:    e.Title(),
			Username: e.Username(),
			Password: e.Password(),
			URL:      e.URL(),
			OTPCode:  otpCode,
			Notes:    e.Notes(),
		})
	}
	return out
}

func (m *Module) MatchTarget(target string) []wb.CredentialRecord {
	t := strings.ToLower(strings.TrimSpace(target))
	if idx := strings.Index(t, "://"); idx >= 0 {
		t = t[idx+3:]
	}
	if at := strings.LastIndex(t, "@"); at >= 0 {
		t = t[at+1:]
	}
	if colon := strings.Index(t, ":"); colon > 0 {
		t = t[:colon]
	}
	return m.ListCredentials(t)
}

func (m *Module) Schemes() []string { return []string{"kdbx"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	path := strings.TrimPrefix(rawURI, "kdbx://")
	m.vaultPathSig.Set(path)
	m.OpenVaultUI(k)
	return nil
}

func keepassCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"kp.launcher_title": "KeePass Vault",
			"kp.launcher_desc":  "Unlock KDBX 3.1/4.x Argon2id vaults, manage secrets & live TOTP codes.",
			"kp.cmd_open":       "Open KeePass Password Vault",
			"kp.cmd_lock":       "Lock KeePass Vault Immediately",
			"kp.unlock_title":   "KeePass KDBX 3.1 / 4.x Vault",
			"kp.unlock_hint":    "Open an existing .kdbx database or initialize a new encrypted vault.",
			"kp.btn_create":     "Create New Vault",
			"kp.btn_unlock":     "Unlock Vault",
			"kp.btn_save":       "Save .kdbx",
			"kp.btn_lock":       "Lock",
			"kp.search":         "Search entries...",
			"kp.add_entry":      "Add Secret Entry",
			"kp.btn_add":        "+ Add to Vault",
		},
		"zh-CN": {
			"kp.launcher_title": "KeePass 密码库",
			"kp.launcher_desc":  "打开或新建 KDBX 3.1/4.x 加密密码库、实时 TOTP 动态口令并向远控模块自动填充。",
			"kp.cmd_open":       "打开 KeePass 密码库",
			"kp.cmd_lock":       "立即锁定 KeePass 密码库",
			"kp.unlock_title":   "KeePass KDBX 3.1 / 4.x 加密保险箱",
			"kp.unlock_hint":    "解锁现有 .kdbx 密码库文件，或一键创建新的 Argon2id 加密库。",
			"kp.btn_create":     "创建新密码库",
			"kp.btn_unlock":     "解锁密码库",
			"kp.btn_save":       "保存 .kdbx",
			"kp.btn_lock":       "锁定",
			"kp.search":         "搜索条目...",
			"kp.add_entry":      "新增凭证条目",
			"kp.btn_add":        "+ 添加到密码库",
		},
		"zh-TW": {
			"kp.launcher_title": "KeePass 密碼庫",
			"kp.launcher_desc":  "開啟或建立 KDBX 3.1/4.x 加密密碼庫與即時 TOTP 驗證碼。",
			"kp.cmd_open":       "開啟 KeePass 密碼庫",
			"kp.cmd_lock":       "立即鎖定 KeePass 密碼庫",
			"kp.unlock_title":   "KeePass KDBX 3.1 / 4.x 密碼保險箱",
			"kp.unlock_hint":    "解鎖現有 .kdbx 資料庫或建立新加密庫。",
			"kp.btn_create":     "建立新密碼庫",
			"kp.btn_unlock":     "解鎖密碼庫",
			"kp.btn_save":       "儲存 .kdbx",
			"kp.btn_lock":       "鎖定",
			"kp.search":         "搜尋項目...",
			"kp.add_entry":      "新增憑證項目",
			"kp.btn_add":        "+ 新增至密碼庫",
		},
		"ja": {
			"kp.launcher_title": "KeePass 保管庫",
			"kp.launcher_desc":  "KDBX 3.1/4.x 暗号化保管庫と TOTP コードを管理します。",
			"kp.cmd_open":       "KeePass 保管庫を開く",
			"kp.cmd_lock":       "KeePass 保管庫をロック",
			"kp.unlock_title":   "KeePass KDBX 3.1 / 4.x 保管庫",
			"kp.unlock_hint":    "既存の .kdbx を開くか新規作成します。",
			"kp.btn_create":     "新規作成",
			"kp.btn_unlock":     "ロック解除",
			"kp.btn_save":       ".kdbx 保存",
			"kp.btn_lock":       "ロック",
			"kp.search":         "エントリ検索...",
			"kp.add_entry":      "新規エントリ追加",
			"kp.btn_add":        "+ 追加",
		},
	}
}
