// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package remote provides a decoupled SSHv2, SFTP, VNC (RFB 3.8), and RDP
// (MS-RDPBCGR) Remote Connection module for the composable workbench kernel.
// It provides wb.TerminalSinkCap (for active SSH shells), wb.VFSProviderCap
// (exposing active SSH/SFTP filesystems to File Browser), and wb.URIOpenerCap,
// while automatically consuming wb.CredentialProviderCap (such as KeePass) when
// assembled together.
package remote

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	terminal "myterm/pkg/vtterm"
	"myterm/pkg/wb"
)

const ModuleID = "remote"

// Bookmark stores a saved SSH, VNC, RDP, or SFTP host profile.
type Bookmark struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	User   string `json:"user"`
}

// Config configures slot defaults for the Remote Connection module.
type Config struct {
	MountBookmarksSidebar bool
	SidebarDefaultOpen    bool
}

// Option customizes a Remote Module instance.
type Option func(*Config)

// WithBookmarksSidebar controls whether the Bookmarks panel mounts in SlotLeft.
func WithBookmarksSidebar(enable, defaultOpen bool) Option {
	return func(c *Config) {
		c.MountBookmarksSidebar = enable
		c.SidebarDefaultOpen = defaultOpen
	}
}

type activeConn struct {
	tabID    string
	label    string
	scheme   string
	sess     protocol.Session
	vt       *terminal.Terminal
	vfs      protocol.VFSSession
	desk     remotedesk.DesktopSession
	bitmap   *ui.Bitmap
	scaleFit *ui.Signal[bool]
	viewOnly *ui.Signal[bool]
	resText  *ui.Signal[string]
	logOpen  *ui.Signal[bool]
	lastSeq  uint64
}

// Module implements wb.Module, wb.TerminalSinkCap, wb.VFSProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg      Config
	kernel   *wb.Kernel
	registry *protocol.ProtocolRegistry

	bookmarksSig *ui.Signal[[]Bookmark]
	schemeSig    *ui.Signal[string]
	nameSig      *ui.Signal[string]
	hostSig      *ui.Signal[string]
	portSig      *ui.Signal[string]
	userSig      *ui.Signal[string]
	passSig      *ui.Signal[string]
	errorSig     *ui.Signal[string]

	mu       sync.RWMutex
	conns    map[string]*activeConn
	lastSSH  string
	demoVNC  *remotedesk.EmbeddedVNCServer
}

// New constructs a decoupled SSH & Graphical Remote Desktop module.
func New(opts ...Option) *Module {
	cfg := Config{
		MountBookmarksSidebar: true,
		SidebarDefaultOpen:    true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	reg := protocol.NewDefaultRegistry()
	remotedesk.RegisterDesktopDrivers(reg)

	return &Module{
		cfg:          cfg,
		registry:     reg,
		bookmarksSig: ui.NewSignalFunc(defaultBookmarks(), nil),
		schemeSig:    ui.NewSignal("ssh"),
		nameSig:      ui.NewSignal(""),
		hostSig:      ui.NewSignal("127.0.0.1"),
		portSig:      ui.NewSignal("22"),
		userSig:      ui.NewSignal("root"),
		passSig:      ui.NewSignal(""),
		errorSig:     ui.NewSignal(""),
		conns:        make(map[string]*activeConn),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(remoteCatalog())

	var saved []Bookmark
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok && len(saved) > 0 {
		m.bookmarksSig.Set(saved)
	}

	wb.Provide[wb.TerminalSinkCap](k, m)
	wb.Provide[wb.VFSProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "remote.open_connect",
		ModuleID:      ModuleID,
		TitleKey:      "rem.launcher_title",
		FallbackTitle: "SSH & Remote Desktop",
		DescKey:       "rem.launcher_desc",
		FallbackDesc:  "Connect over SSHv2, SFTP, VNC (RFB 3.8), or RDP (NLA/TLS) with GPU rendering.",
		Badge:         "SSH/RDP",
		AccentHex:     "#06B6D4",
		ShortcutLabel: "Ctrl+N",
		Order:         20,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenConnectTab(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "remote.new_connection",
		ModuleID:      ModuleID,
		TitleKey:      "rem.cmd_connect",
		FallbackTitle: "New SSH / VNC / RDP Connection",
		ShortcutMod:   ui.Cmd,
		ShortcutKey:   ui.KeyN,
		ShortcutLabel: "Ctrl+N",
		Run: func(kern *wb.Kernel) {
			m.OpenConnectTab(kern)
		},
	})

	if m.cfg.MountBookmarksSidebar {
		k.RegisterPanel(wb.PanelSpec{
			ID:            "remote.bookmarks",
			ModuleID:      ModuleID,
			TitleKey:      "rem.panel_hosts",
			FallbackTitle: "Remote Hosts",
			Slot:          wb.SlotLeft,
			DefaultOpen:   m.cfg.SidebarDefaultOpen,
			Order:         10,
			BadgeText: func(_ *wb.Kernel) string {
				return strconv.Itoa(len(m.bookmarksSig.Get()))
			},
			Render: m.renderBookmarksSidebar,
		})
	}

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "remote.status",
		ModuleID:   ModuleID,
		AlignRight: false,
		Order:      20,
		Text: func(_ *wb.Kernel) string {
			m.mu.RLock()
			cnt := len(m.conns)
			m.mu.RUnlock()
			if cnt == 0 {
				return ""
			}
			return fmt.Sprintf("REMOTE:%d", cnt)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			m.mu.RLock()
			cnt := len(m.conns)
			m.mu.RUnlock()
			if cnt > 0 {
				return false, fmt.Sprintf("%d active remote SSH/Desktop connection(s) will be disconnected.", cnt)
			}
			return true, ""
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.mu.Lock()
			if m.demoVNC != nil {
				m.demoVNC.Stop()
				m.demoVNC = nil
			}
			conns := make([]*activeConn, 0, len(m.conns))
			for _, c := range m.conns {
				conns = append(conns, c)
			}
			m.conns = make(map[string]*activeConn)
			m.mu.Unlock()
			for _, c := range conns {
				if c.vt != nil {
					_ = c.vt.Close()
				}
				if c.sess != nil {
					_ = c.sess.Close()
				}
			}
		},
	})

	return nil
}

// OpenConnectTab focuses or opens the New Remote Connection Studio tab.
func (m *Module) OpenConnectTab(k *wb.Kernel) {
	if existing := k.FindTabByKind("remote.connect"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "remote-connect",
		Kind:      "remote.connect",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("rem.launcher_title", "SSH & Remote Desktop")),
		Badge:     "CONNECT",
		AccentHex: "#06B6D4",
		Closable:  true,
		Render:    m.renderConnectStudio,
	})
}

// StartLoopbackVNCDemo spins up the embedded zero-CGO RFB 3.8 server on
// 127.0.0.1:0 and opens an interactive graphical VNC desktop tab connected to it.
func (m *Module) StartLoopbackVNCDemo(k *wb.Kernel) error {
	m.mu.Lock()
	if m.demoVNC == nil {
		m.demoVNC = remotedesk.NewEmbeddedVNCServer()
	}
	srv := m.demoVNC
	m.mu.Unlock()

	var addr string
	var err error
	if srv.Running() {
		addr = srv.Addr()
	} else {
		addr, err = srv.Start(remotedesk.VNCServerConfig{
			BindAddr:    "127.0.0.1:0",
			DesktopName: "Modular Workbench VNC",
			FrameSource: remotedesk.DefaultWorkbenchBannerFrame,
		})
		if err != nil {
			return err
		}
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)
	return m.ConnectEndpoint(k, "vnc", host, port, "", "", "VNC Loopback")
}

// ConnectEndpoint dials scheme ("ssh", "vnc", "rdp", "sftp") and opens the
// corresponding live terminal, SFTP VFS mount, or GPU remote desktop tab.
func (m *Module) ConnectEndpoint(k *wb.Kernel, scheme, host string, port int, user, password, label string) error {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("remote: target host is required")
	}
	if port <= 0 {
		port = defaultPortForScheme(scheme)
	}
	if label == "" {
		if user != "" {
			label = fmt.Sprintf("%s@%s:%d", user, host, port)
		} else {
			label = fmt.Sprintf("%s:%d", host, port)
		}
	}

	var rawURI string
	if user != "" {
		rawURI = fmt.Sprintf("%s://%s@%s:%d", scheme, user, host, port)
	} else {
		rawURI = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}

	overrides := protocol.ConfigMap{
		"host": host,
		"port": port,
	}
	if user != "" {
		overrides["user"] = user
		overrides["username"] = user
	}
	if password != "" {
		overrides["password"] = password
	}
	if scheme == "rdp" {
		overrides["insecure_skip_verify"] = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	sess, err := m.registry.OpenURI(
		ctx,
		rawURI,
		protocol.WithConfigOverrides(overrides),
		protocol.WithHostKeyCallback(ssh.InsecureIgnoreHostKey()),
		protocol.WithAuthPromptCallback(func(_ context.Context, req protocol.AuthPromptRequest) ([]string, error) {
			ans := make([]string, len(req.Questions))
			for i := range ans {
				ans[i] = password
			}
			return ans, nil
		}),
	)
	if err != nil {
		m.errorSig.Set(err.Error())
		return err
	}
	m.errorSig.Set("")
	return m.mountConnectedSession(k, scheme, label, sess)
}

func (m *Module) mountConnectedSession(k *wb.Kernel, scheme, label string, sess protocol.Session) error {
	tabID := k.NextID("rem")
	ac := &activeConn{
		tabID:  tabID,
		label:  label,
		scheme: scheme,
		sess:   sess,
	}
	if vfs, ok := sess.(protocol.VFSSession); ok {
		ac.vfs = vfs
	}

	if desk, isDesk := sess.(remotedesk.DesktopSession); isDesk {
		ac.desk = desk
		initFrame := desk.SnapshotRGBA()
		if initFrame == nil {
			initFrame = remotedesk.WaitingDesktopPlaceholderFrame()
		}
		w, h := desk.Resolution()
		ac.bitmap = ui.NewBitmap(initFrame)
		ac.scaleFit = ui.NewSignal(true)
		ac.viewOnly = ui.NewSignal(false)
		ac.logOpen = ui.NewSignal(false)
		ac.resText = ui.NewSignal(fmt.Sprintf("%s · %dx%d", desk.DesktopProtocol(), w, h))
		ac.lastSeq = desk.FrameSeq()

		m.mu.Lock()
		m.conns[tabID] = ac
		m.mu.Unlock()

		k.OpenTab(&wb.TabSpec{
			ID:        tabID,
			Kind:      "remote.desktop",
			ModuleID:  ModuleID,
			Title:     ui.NewSignal(label),
			Badge:     strings.ToUpper(scheme),
			AccentHex: "#06B6D4",
			Closable:  true,
			OnClose: func() bool {
				m.closeConn(k, tabID)
				return true
			},
			Render: func(kern *wb.Kernel) {
				m.renderDesktopSessionTab(kern, ac)
			},
		})
		k.NotifyCapabilitiesChanged()
		k.SetStatus("[Remote Desktop] Connected -> " + label)
		return nil
	}

	if stream, isStream := sess.(protocol.StreamSession); isStream {
		vt, err := terminal.New(terminal.Options{
			Conn:          stream,
			Theme:         k.TerminalTheme(),
			DarkTheme:     k.TerminalTheme(),
			CursorPainter: wb.NewSmoothCursorPainter(nil),
		})
		if err != nil {
			_ = sess.Close()
			return err
		}
		ac.vt = vt
		m.mu.Lock()
		m.conns[tabID] = ac
		m.lastSSH = tabID
		m.mu.Unlock()

		k.OpenTab(&wb.TabSpec{
			ID:        tabID,
			Kind:      "remote.ssh",
			ModuleID:  ModuleID,
			Title:     ui.NewSignal(label),
			Badge:     strings.ToUpper(scheme),
			AccentHex: "#06B6D4",
			Closable:  true,
			OnActivate: func() {
				m.mu.Lock()
				m.lastSSH = tabID
				m.mu.Unlock()
			},
			OnClose: func() bool {
				m.closeConn(k, tabID)
				return true
			},
			Render: func(kern *wb.Kernel) {
				m.renderSSHTab(kern, ac)
			},
		})
		k.NotifyCapabilitiesChanged()
		k.SetStatus("[SSH Connected] " + label)
		return nil
	}

	// Pure VFS session (e.g. sftp://): expose directly via VFSProviderCap!
	m.mu.Lock()
	m.conns[tabID] = ac
	m.mu.Unlock()
	k.NotifyCapabilitiesChanged()
	k.SetStatus("[SFTP Mounted] " + label + " available in File Browser")
	return nil
}

func (m *Module) closeConn(k *wb.Kernel, tabID string) {
	m.mu.Lock()
	ac, ok := m.conns[tabID]
	delete(m.conns, tabID)
	if m.lastSSH == tabID {
		m.lastSSH = ""
	}
	m.mu.Unlock()
	if ok && ac != nil {
		if ac.vt != nil {
			_ = ac.vt.Close()
		}
		if ac.sess != nil {
			_ = ac.sess.Close()
		}
	}
	if k != nil {
		k.NotifyCapabilitiesChanged()
	}
}

func (m *Module) renderBookmarksSidebar(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("rem.panel_hosts", "Remote Hosts") }, func() {
			wb.CompactButton("+ Connect", false, func() {
				m.OpenConnectTab(k)
			})
		})

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(6)).Children(func() {
				ui.Dynamic(func() {
					for _, bm := range m.bookmarksSig.Get() {
						b := bm
						ui.Column().Style(
							s.Width(s.Fill),
							s.Padding(8, 10),
							s.Gap(3),
							s.Radius(4),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.BorderColor(s.Palette.Accent)),
							s.Cursor(s.CursorPointer),
						).OnClick(func() {
							m.schemeSig.Set(b.Scheme)
							m.nameSig.Set(b.Name)
							m.hostSig.Set(b.Host)
							m.portSig.Set(strconv.Itoa(b.Port))
							m.userSig.Set(b.User)
							m.OpenConnectTab(k)
						}).Children(func() {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
								ui.Text(b.Name).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
								ui.Text(strings.ToUpper(b.Scheme)).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.TextColor(s.Palette.Accent),
								)
							})
							ui.Text(fmt.Sprintf("%s@%s:%d", b.User, b.Host, b.Port)).Style(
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
}

func (m *Module) renderConnectStudio(k *wb.Kernel) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(24),
			s.Align(s.Center),
			s.Gap(16),
		).Children(func() {
			ui.Column().Style(
				s.Width(540),
				s.Padding(20, 24),
				s.Gap(12),
				s.Radius(6),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.BorderStrong),
			).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
					ui.Text(func() string { return k.T("rem.form_title", "Remote SSH & Graphical Desktop Connection") }).Style(
						s.FontSize(15),
						s.FontWeight(s.Semibold),
					)
					wb.CompactButton("VNC Loopback Demo", false, func() {
						if err := m.StartLoopbackVNCDemo(k); err != nil {
							m.errorSig.Set(err.Error())
						}
					})
				})

				// Protocol selector pills
				schemes := []string{"ssh", "vnc", "rdp", "sftp"}
				ui.Dynamic(func() {
					cur := m.schemeSig.Get()
					ui.Row().Style(s.Gap(6)).Children(func() {
						for _, sc := range schemes {
							scheme := sc
							wb.CompactButton(strings.ToUpper(scheme), cur == scheme, func() {
								m.schemeSig.Set(scheme)
								m.portSig.Set(strconv.Itoa(defaultPortForScheme(scheme)))
							})
						}
					})
				})

				ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
					wb.StyledInput(m.nameSig, "Bookmark Name (optional)", 190)
					wb.StyledInput(m.hostSig, "Host / IP (e.g. 10.0.0.12)", 0)
					wb.StyledInput(m.portSig, "Port", 80)
				})

				ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
					wb.StyledInput(m.userSig, "Username", 220)
					ui.TextInput(m.passSig).Password(true).Placeholder("Password").Style(
						s.Width(0),
						s.Grow(1),
						s.Height(28),
						s.Padding(0, 8),
						s.Radius(4),
						s.FontSize(11.5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.TextColor(s.Palette.Text),
					)
				})

				// Dynamic Cross-Module CredentialProviderCap (KeePass) Integration!
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					host := m.hostSig.Get()
					providers := wb.UseAll[wb.CredentialProviderCap](k)
					if len(providers) == 0 {
						return
					}
					matches := wb.CollectMatchingCredentials(k, host)
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(6),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						if len(matches) == 0 {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
								ui.Text(k.T("rem.cred_locked", "Credential Vault mounted (unlock or add entries to autofill)")).Style(
									s.FontSize(11),
									s.TextColor(s.Palette.TextMuted),
								)
								wb.CompactButton("Open Vault", false, func() {
									providers[0].OpenVaultUI(k)
								})
							})
							return
						}
						ui.Text(k.T("rem.cred_pick", "1-Click Autofill from Mounted Credential Vault:")).Style(
							s.FontSize(11),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Accent),
						)
						ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
							for _, cred := range matches {
								cr := cred
								lbl := cr.Title
								if cr.Username != "" {
									lbl += " (" + cr.Username + ")"
								}
								wb.CompactButton(lbl, false, func() {
									if cr.Username != "" {
										m.userSig.Set(cr.Username)
									}
									m.passSig.Set(cr.Password)
									k.SetStatus("[Autofill] Applied credentials from " + cr.Provider + ": " + cr.Title)
								})
							}
						})
					})
				})

				ui.Dynamic(func() {
					if errStr := m.errorSig.Get(); errStr != "" {
						ui.Text(errStr).Style(s.FontSize(11), s.TextColor(s.Hex("#EF4444")))
					}
				})

				ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
					wb.SecondaryButton(func() string { return k.T("rem.save_bm", "Save Bookmark") }, func() {
						p, _ := strconv.Atoi(m.portSig.Peek())
						if p <= 0 {
							p = defaultPortForScheme(m.schemeSig.Peek())
						}
						name := strings.TrimSpace(m.nameSig.Peek())
						if name == "" {
							name = m.hostSig.Peek()
						}
						next := append([]Bookmark(nil), m.bookmarksSig.Peek()...)
						next = append(next, Bookmark{
							ID:     k.NextID("bm"),
							Name:   name,
							Scheme: m.schemeSig.Peek(),
							Host:   m.hostSig.Peek(),
							Port:   p,
							User:   m.userSig.Peek(),
						})
						m.bookmarksSig.Set(next)
						_ = k.Store.SaveJSON(ModuleID, next)
						k.SetStatus("[Remote] Saved bookmark " + name)
					})
					wb.PrimaryButton(func() string { return k.T("rem.btn_connect", "Connect Now") }, func() {
						p, _ := strconv.Atoi(m.portSig.Peek())
						_ = m.ConnectEndpoint(
							k,
							m.schemeSig.Peek(),
							m.hostSig.Peek(),
							p,
							m.userSig.Peek(),
							m.passSig.Peek(),
							strings.TrimSpace(m.nameSig.Peek()),
						)
					})
				})
			})
		})
	})
}

func (m *Module) renderSSHTab(k *wb.Kernel, ac *activeConn) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Overflow(s.Clip)).Children(func() {
		wb.SectionHeader(ac.label, func() {
			if ac.vfs != nil && k.HasModule("filer") {
				wb.CompactButton("Browse SFTP in Filer", false, func() {
					_ = wb.DispatchURI(k, "file://")
				})
			}
			wb.CompactButton("Disconnect", false, func() {
				k.CloseTab(ac.tabID)
			})
		})
		terminal.View(ac.vt).Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0))
	})
}

func (m *Module) renderDesktopSessionTab(k *wb.Kernel, ac *activeConn) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Hex("#0B0E14")),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return ac.label + " — " + ac.resText.Get() }, func() {
			ui.Dynamic(func() {
				fit := ac.scaleFit.Get()
				wb.CompactButton("Scale Fit", fit, func() { ac.scaleFit.Set(!fit) })
			})
			ui.Dynamic(func() {
				ro := ac.viewOnly.Get()
				wb.CompactButton("View Only", ro, func() { ac.viewOnly.Set(!ro) })
			})
			wb.CompactButton("Ctrl+Alt+Del", false, func() {
				if !ac.viewOnly.Peek() {
					_ = ac.desk.SendSpecialCombo("ctrl+alt+del")
				}
			})
			wb.CompactButton("Logs", false, func() {
				ac.logOpen.Update(func(v bool) bool { return !v })
			})
			wb.DangerButton("Disconnect", func() {
				k.CloseTab(ac.tabID)
			})
		})

		ui.Show(ac.logOpen, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.MaxHeight(96),
				s.Padding(6, 10),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				logs := ac.desk.ProtocolLogs()
				line := "(no protocol logs yet)"
				if len(logs) > 0 {
					start := max(0, len(logs)-4)
					line = strings.Join(logs[start:], "\n")
				}
				ui.Text(line).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			})
		})

		var canvasEl ui.Element
		canvasEl = ui.Box().
			Focusable().
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).
			Draw(func(p *ui.Painter, r ui.Rect) {
				seq := ac.desk.FrameSeq()
				if seq != ac.lastSeq {
					ac.lastSeq = seq
					if rgba := ac.desk.SnapshotRGBA(); rgba != nil {
						ac.bitmap.Update(rgba)
						w, h := ac.desk.Resolution()
						ac.resText.Set(fmt.Sprintf("%s · %dx%d", ac.desk.DesktopProtocol(), w, h))
					}
				}
				if ac.desk.State() == protocol.StateConnected || ac.desk.State() == protocol.StateConnecting {
					p.RepaintAfter(33 * time.Millisecond)
				}
				bw, bh := ac.bitmap.Size()
				if bw <= 0 || bh <= 0 {
					return
				}
				dst := r
				if ac.scaleFit.Peek() && r.W > 0 && r.H > 0 {
					scale := min(r.W/float32(bw), r.H/float32(bh))
					dw := float32(bw) * scale
					dh := float32(bh) * scale
					dst = ui.Rect{
						X: r.X + (r.W-dw)*0.5,
						Y: r.Y + (r.H-dh)*0.5,
						W: dw,
						H: dh,
					}
				}
				p.Image(ac.bitmap, dst, ui.FillBox)
				p.Border(dst, s.RGBA(6, 182, 212, 0.4), 1, 0)
			}).
			OnPointer(func(pe ui.PointerEvent) {
				if pe.Kind == ui.PointerPress {
					canvasEl.Focus()
				}
				if ac.viewOnly.Peek() {
					return
				}
				w, h := ac.desk.Resolution()
				if w > 0 && h > 0 {
					var mask uint8
					if pe.Kind == ui.PointerPress {
						mask = remotedesk.ButtonLeft
					}
					_ = ac.desk.SendPointer(int(pe.X)%w, int(pe.Y)%h, mask)
				}
			})
	})
}

func defaultPortForScheme(scheme string) int {
	switch scheme {
	case "vnc":
		return 5900
	case "rdp":
		return 3389
	default:
		return 22
	}
}

func defaultBookmarks() []Bookmark {
	return []Bookmark{
		{ID: "bm-ssh-gw", Name: "Core SSH Bastion", Scheme: "ssh", Host: "10.0.0.10", Port: 22, User: "admin"},
		{ID: "bm-rdp-win", Name: "Windows Build Workstation", Scheme: "rdp", Host: "10.0.0.25", Port: 3389, User: "Administrator"},
		{ID: "bm-vnc-kvm", Name: "Lab KVM VNC Display", Scheme: "vnc", Host: "127.0.0.1", Port: 5901, User: "root"},
	}
}

// --- Capability implementations ---

func (m *Module) SinkModuleID() string { return ModuleID }

func (m *Module) OwnsTab(tabID string) bool {
	m.mu.RLock()
	ac, ok := m.conns[tabID]
	m.mu.RUnlock()
	return ok && ac != nil && ac.vt != nil
}

func (m *Module) activeSSH() *activeConn {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.kernel != nil && m.kernel.ActiveTabID != nil {
		if c, ok := m.conns[m.kernel.ActiveTabID.Peek()]; ok && c.vt != nil {
			return c
		}
	}
	if m.lastSSH != "" {
		if c, ok := m.conns[m.lastSSH]; ok && c.vt != nil {
			return c
		}
	}
	for _, c := range m.conns {
		if c.vt != nil {
			return c
		}
	}
	return nil
}

func (m *Module) HasActiveTerminal() bool { return m.activeSSH() != nil }

func (m *Module) ActiveTerminalLabel() string {
	if c := m.activeSSH(); c != nil {
		return "ssh:" + c.label
	}
	return ""
}

func (m *Module) SendTerminalBytes(data []byte) error {
	c := m.activeSSH()
	if c == nil || c.vt == nil {
		return errors.New("remote: no active SSH terminal")
	}
	c.vt.Send(data)
	return nil
}

func (m *Module) SendTerminalCommand(line string, appendNewline bool) error {
	c := m.activeSSH()
	if c == nil || c.vt == nil {
		return errors.New("remote: no active SSH terminal")
	}
	c.vt.Send([]byte(line))
	if appendNewline {
		c.vt.SendEnterKey()
	}
	return nil
}

func (m *Module) ProviderID() string { return ModuleID }

func (m *Module) ActiveVFSMounts() []wb.VFSMountInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []wb.VFSMountInfo
	for id, c := range m.conns {
		if c.vfs != nil {
			out = append(out, wb.VFSMountInfo{
				ID:       "remote-vfs-" + id,
				ModuleID: ModuleID,
				Label:    "SFTP: " + c.label,
				Scheme:   "sftp",
				RootPath: "/",
				VFS:      c.vfs,
			})
		}
	}
	return out
}

func (m *Module) Schemes() []string { return []string{"ssh", "vnc", "rdp", "sftp"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	scheme, cfg, err := protocol.ParseURI(rawURI)
	if err != nil {
		return err
	}
	host, _ := cfg["host"].(string)
	user, _ := cfg["user"].(string)
	pw, _ := cfg["password"].(string)
	port := defaultPortForScheme(scheme)
	if p, ok := cfg["port"].(int); ok && p > 0 {
		port = p
	}
	m.schemeSig.Set(scheme)
	m.hostSig.Set(host)
	m.portSig.Set(strconv.Itoa(port))
	if user != "" {
		m.userSig.Set(user)
	}
	if pw != "" {
		m.passSig.Set(pw)
	}
	m.OpenConnectTab(k)
	return nil
}

func remoteCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"rem.launcher_title": "SSH & Remote Desktop",
			"rem.launcher_desc":  "Connect over SSHv2, SFTP, VNC (RFB 3.8), or RDP (NLA/TLS) with GPU rendering.",
			"rem.cmd_connect":    "New SSH / VNC / RDP Connection",
			"rem.panel_hosts":    "Remote Hosts",
			"rem.form_title":     "Remote SSH & Graphical Desktop Connection",
			"rem.cred_locked":    "Credential Vault mounted (unlock or add entries to autofill)",
			"rem.cred_pick":      "1-Click Autofill from Mounted Credential Vault:",
			"rem.save_bm":        "Save Bookmark",
			"rem.btn_connect":    "Connect Now",
		},
		"zh-CN": {
			"rem.launcher_title": "SSH 与远程桌面",
			"rem.launcher_desc":  "支持 SSHv2 终端、SFTP 挂载以及零 CGO 的 VNC (RFB 3.8) / RDP 远程桌面控制。",
			"rem.cmd_connect":    "新建 SSH / VNC / RDP 远程连接",
			"rem.panel_hosts":    "远程主机库",
			"rem.form_title":     "新建 SSH 终端与图形远程桌面连接",
			"rem.cred_locked":    "检测到已挂载密码库模块（解锁密码库后即可一键自动填充凭证）",
			"rem.cred_pick":      "从已解锁密码库一键填充账号密码：",
			"rem.save_bm":        "保存书签",
			"rem.btn_connect":    "立即连接",
		},
		"zh-TW": {
			"rem.launcher_title": "SSH 與遠端桌面",
			"rem.launcher_desc":  "支援 SSHv2、SFTP 掛載及 VNC / RDP 圖形遠端桌面連線。",
			"rem.cmd_connect":    "新增 SSH / VNC / RDP 連線",
			"rem.panel_hosts":    "遠端主機",
			"rem.form_title":     "遠端 SSH 與圖形桌面連線",
			"rem.cred_locked":    "已掛載密碼庫模組（解鎖後可一鍵填入憑證）",
			"rem.cred_pick":      "從已解鎖密碼庫一鍵帶入憑證：",
			"rem.save_bm":        "儲存書籤",
			"rem.btn_connect":    "立即連線",
		},
		"ja": {
			"rem.launcher_title": "SSH & リモートデスクトップ",
			"rem.launcher_desc":  "SSHv2、SFTP、VNC、RDP によるリモート接続を提供します。",
			"rem.cmd_connect":    "新規 SSH / VNC / RDP 接続",
			"rem.panel_hosts":    "リモートホスト",
			"rem.form_title":     "SSH およびリモートデスクトップ接続",
			"rem.cred_locked":    "認証情報保管庫がマウントされています（ロック解除で自動入力）",
			"rem.cred_pick":      "保管庫からワンクリック自動入力:",
			"rem.save_bm":        "ブックマーク保存",
			"rem.btn_connect":    "接続",
		},
	}
}
