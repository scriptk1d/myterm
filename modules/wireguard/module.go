// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package wireguard provides a decoupled Pure-Go Userspace WireGuard Mesh and
// Tunnel Profile Studio module for the composable workbench kernel, powered by
// pkg/wireguard (netstack userspace + optional system TUN).
package wireguard

import (
	"context"
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	wg "myterm/pkg/wireguard"
	"myterm/pkg/wb"
)

const ModuleID = "wireguard"

// Config configures startup behavior for the WireGuard module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a WireGuard Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the WireGuard Studio tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module for WireGuard tunnels.
type Module struct {
	cfg         Config
	mgr         *wg.Manager
	profilesSig *ui.Signal[[]wg.ClientProfileConfig]
	revSig      *ui.Signal[int]

	nameSig     *ui.Signal[string]
	addrSig     *ui.Signal[string]
	privKeySig  *ui.Signal[string]
	pubKeySig   *ui.Signal[string]
	peerPubSig  *ui.Signal[string]
	endpointSig *ui.Signal[string]
	allowedSig  *ui.Signal[string]
	confTextSig *ui.Signal[string]
	errorSig    *ui.Signal[string]
}

// New constructs a decoupled WireGuard Mesh & Tunnel module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	priv, pub, _ := wg.GenerateKeyPair()
	return &Module{
		cfg:         cfg,
		mgr:         wg.NewManager(),
		profilesSig: ui.NewSignalFunc([]wg.ClientProfileConfig{}, nil),
		revSig:      ui.NewSignal(0),
		nameSig:     ui.NewSignal("corp-mesh-01"),
		addrSig:     ui.NewSignal("10.200.0.2/24"),
		privKeySig:  ui.NewSignal(priv),
		pubKeySig:   ui.NewSignal(pub),
		peerPubSig:  ui.NewSignal(""),
		endpointSig: ui.NewSignal("127.0.0.1:51820"),
		allowedSig:  ui.NewSignal("10.200.0.0/24"),
		confTextSig: ui.NewSignal(""),
		errorSig:    ui.NewSignal(""),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(wgCatalog())

	var saved []wg.ClientProfileConfig
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok && len(saved) > 0 {
		m.mgr.ReplaceProfiles(saved)
		m.profilesSig.Set(m.mgr.Profiles())
	}

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "wireguard.open",
		ModuleID:      ModuleID,
		TitleKey:      "wg.launcher_title",
		FallbackTitle: "WireGuard Mesh",
		DescKey:       "wg.launcher_desc",
		FallbackDesc:  "Zero-CGO userspace netstack & system TUN WireGuard tunnel manager.",
		Badge:         "WG",
		AccentHex:     "#14B8A6",
		Order:         38,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "wireguard.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "wg.cmd_open",
		FallbackTitle: "Open WireGuard Tunnel Studio",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "wireguard.status",
		ModuleID:   ModuleID,
		AlignRight: true,
		Order:      35,
		Text: func(_ *wb.Kernel) string {
			_ = m.revSig.Get()
			if m.mgr.HasActiveClient() {
				return "WG:Active"
			}
			return ""
		},
		OnClick: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenStudio(kern)
			}
		},
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			if m.mgr.HasActiveClient() {
				return false, "Active WireGuard tunnel is running and will be torn down on exit."
			}
			return true, ""
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.mgr.StopAll()
		},
	})
	return nil
}

// OpenStudio focuses or mounts the WireGuard workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("wireguard.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "wireguard-main",
		Kind:      "wireguard.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("wg.launcher_title", "WireGuard Mesh")),
		Badge:     "WG",
		AccentHex: "#14B8A6",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// GenerateNewKeyPair rotates a fresh X25519 WireGuard keypair in the form.
func (m *Module) GenerateNewKeyPair() (string, string, error) {
	priv, pub, err := wg.GenerateKeyPair()
	if err != nil {
		return "", "", err
	}
	m.privKeySig.Set(priv)
	m.pubKeySig.Set(pub)
	return priv, pub, nil
}

func (m *Module) saveProfile(k *wb.Kernel) {
	peerPub := strings.TrimSpace(m.peerPubSig.Peek())
	if peerPub == "" {
		_, genPeerPub, _ := wg.GenerateKeyPair()
		peerPub = genPeerPub
		m.peerPubSig.Set(peerPub)
	}
	prof := wg.ClientProfileConfig{
		ID:                  k.NextID("wg"),
		Name:                strings.TrimSpace(m.nameSig.Peek()),
		Scope:               wg.ScopeApp,
		InterfaceAddress:    strings.TrimSpace(m.addrSig.Peek()),
		PrivateKey:          strings.TrimSpace(m.privKeySig.Peek()),
		MTU:                 1420,
		PeerPublicKey:       peerPub,
		Endpoint:            strings.TrimSpace(m.endpointSig.Peek()),
		AllowedIPs:          strings.TrimSpace(m.allowedSig.Peek()),
		PersistentKeepalive: 25,
	}
	if prof.Name == "" {
		prof.Name = prof.ID
	}
	m.mgr.UpsertProfile(prof)
	all := m.mgr.Profiles()
	m.profilesSig.Set(all)
	_ = k.Store.SaveJSON(ModuleID, all)
	m.errorSig.Set("")
	k.SetStatus("[WireGuard] Saved userspace profile " + prof.Name)
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("wg.launcher_title", "WireGuard Mesh") }, func() {
			wb.CompactButton("Rotate X25519 Keys", false, func() {
				_, _, _ = m.GenerateNewKeyPair()
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Left: Saved Tunnel Profiles & Live Up/Down Controls
			ui.ScrollView().Style(
				s.Width(360),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(12), s.Gap(8)).Children(func() {
					ui.Dynamic(func() {
						_ = m.revSig.Get()
						profs := m.profilesSig.Get()
						if len(profs) == 0 {
							ui.Text("No WireGuard profiles yet. Create or import a .conf profile on the right.").Style(
								s.FontSize(11.5),
								s.TextColor(s.Palette.TextMuted),
							)
							return
						}
						for _, p := range profs {
							prof := p
							st := m.mgr.Status(prof.ID)
							ui.Column().Style(
								s.Width(s.Fill),
								s.Padding(10),
								s.Gap(6),
								s.Radius(5),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.BorderStrong),
							).Children(func() {
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									ui.Text(prof.Name).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.SingleLine(true))
									if st.Running {
										wb.BadgePill("UP", "#10B981")
									} else {
										wb.BadgePill("DOWN", "#64748B")
									}
								})
								ui.Text(prof.InterfaceAddress + " -> " + prof.Endpoint).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
								)
								ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(6)).Children(func() {
									if st.Running {
										wb.DangerButton("Stop", func() {
											_ = m.mgr.StopProfile(prof.ID)
											m.revSig.Set(m.revSig.Peek() + 1)
											k.NotifyCapabilitiesChanged()
										})
									} else {
										wb.PrimaryButton("Activate", func() {
											if _, err := m.mgr.EnsureStarted(context.Background(), prof.ID); err != nil {
												m.errorSig.Set(err.Error())
											}
											m.revSig.Set(m.revSig.Peek() + 1)
											k.NotifyCapabilitiesChanged()
										})
									}
									wb.CompactButton("Delete", false, func() {
										_ = m.mgr.StopProfile(prof.ID)
										m.mgr.RemoveProfile(prof.ID)
										all := m.mgr.Profiles()
										m.profilesSig.Set(all)
										_ = k.Store.SaveJSON(ModuleID, all)
										m.revSig.Set(m.revSig.Peek() + 1)
									})
								})
							})
						}
					})
				})
			})

			// Right: Profile Builder & .conf Importer
			ui.ScrollView().Style(s.Width(0), s.Grow(1), s.Height(s.Fill)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(10)).Children(func() {
					ui.Text("Create Userspace Netstack Tunnel Profile").Style(s.FontSize(13), s.FontWeight(s.Semibold))
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.nameSig, "Profile Name", 200)
						wb.StyledInput(m.addrSig, "Interface CIDR (e.g. 10.200.0.2/24)", 0)
					})
					wb.FullWidthInput(m.pubKeySig, "Local Public Key (Derived)")
					wb.FullWidthInput(m.peerPubSig, "Peer Public Key (Base64)")
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.endpointSig, "Peer Endpoint (host:51820)", 240)
						wb.StyledInput(m.allowedSig, "AllowedIPs (e.g. 10.200.0.0/24)", 0)
					})
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End)).Children(func() {
						wb.PrimaryButton("+ Save Tunnel Profile", func() {
							m.saveProfile(k)
						})
					})

					ui.Text("Or Import Standard wg0.conf").Style(s.FontSize(12), s.FontWeight(s.Semibold))
					ui.TextArea(m.confTextSig).Placeholder("[Interface]\nPrivateKey = ...\nAddress = 10.200.0.2/24\n\n[Peer]\nPublicKey = ...\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 10.200.0.0/24").Style(
						s.Width(s.Fill),
						s.Height(140),
						s.Padding(8),
						s.Radius(4),
						s.Font("monospace"),
						s.FontSize(11),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.TextColor(s.Palette.Text),
					)
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						ui.Text(func() string { return m.errorSig.Get() }).Style(s.FontSize(11), s.TextColor(s.Hex("#EF4444")))
						wb.SecondaryButton("Import .conf", func() {
							parsed, err := wg.ParseClientConf(m.confTextSig.Peek())
							if err != nil {
								m.errorSig.Set(err.Error())
								return
							}
							parsed.ID = k.NextID("wg")
							if parsed.Name == "" {
								parsed.Name = fmt.Sprintf("wg-imported-%d", len(m.profilesSig.Peek())+1)
							}
							parsed.Scope = wg.ScopeApp
							m.mgr.UpsertProfile(parsed)
							all := m.mgr.Profiles()
							m.profilesSig.Set(all)
							_ = k.Store.SaveJSON(ModuleID, all)
							m.confTextSig.Set("")
							m.errorSig.Set("")
						})
					})
				})
			})
		})
	})
}

func wgCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"wg.launcher_title": "WireGuard Mesh",
			"wg.launcher_desc":  "Zero-CGO userspace netstack & system TUN WireGuard tunnel manager.",
			"wg.cmd_open":       "Open WireGuard Tunnel Studio",
		},
		"zh-CN": {
			"wg.launcher_title": "WireGuard 组网",
			"wg.launcher_desc":  "零 CGO 用户态 netstack 与系统网卡 WireGuard 加密隧道管理。",
			"wg.cmd_open":       "打开 WireGuard 隧道工坊",
		},
		"zh-TW": {
			"wg.launcher_title": "WireGuard 組網",
			"wg.launcher_desc":  "零 CGO 使用者空間與系統 TUN WireGuard 加密通道管理。",
			"wg.cmd_open":       "開啟 WireGuard 通道工坊",
		},
		"ja": {
			"wg.launcher_title": "WireGuard メッシュ",
			"wg.launcher_desc":  "ゼロ CGO ユーザ空間 WireGuard トンネル管理。",
			"wg.cmd_open":       "WireGuard スタジオを開く",
		},
	}
}
