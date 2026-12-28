// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package mydesk provides a standalone Zero-Trust E2EE Remote Control Client,
// Host Server, and Public NAT Relay CLI module for the composable workbench
// kernel. Powered by pkg/mydesk (X25519 + ChaCha20-Poly1305), it can be
// assembled alone into a dedicated standalone remote desktop control and support tool
// or combined with KeePass, Filer, and SSH inside myterm.
package mydesk

import (
	"context"
	"flag"
	"fmt"
	"image"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	md "myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/wb"
)

const ModuleID = "mydesk"

// Config configures which roles (Client, Host Server, Relay CLI) are enabled.
type Config struct {
	AutoOpenTab   bool
	EnableClient  bool
	EnableHost    bool
	EnableRelay   bool
	DefaultBind   string
	CustomCapture func() (rgba *image.RGBA, jpegBytes []byte, width, height int, err error)
	CustomInput   md.InputInjector
}

// Option customizes a MyDesk Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the MyDesk Control Center tab automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithRoles selectively enables Client viewer, Host server, and headless Relay CLI.
func WithRoles(client, host, relayCLI bool) Option {
	return func(c *Config) {
		c.EnableClient = client
		c.EnableHost = host
		c.EnableRelay = relayCLI
	}
}

// WithCustomHostIO injects synthetic screen capture and input injectors (ideal
// for deterministic headless verification without an X11/Wayland compositor).
func WithCustomHostIO(capFn func() (*image.RGBA, []byte, int, int, error), inj md.InputInjector) Option {
	return func(c *Config) {
		c.CustomCapture = capFn
		c.CustomInput = inj
	}
}

type persistedConfig struct {
	RelayAddr  string `json:"relay_addr"`
	RelayToken string `json:"relay_token"`
	BindAddr   string `json:"bind_addr"`
	AllowInput bool   `json:"allow_input"`
	AllowFiles bool   `json:"allow_files"`
}

// Module implements wb.Module and wb.URIOpenerCap ("mydesk://").
type Module struct {
	cfg    Config
	kernel *wb.Kernel

	hostSrv       *md.HostServer
	deviceIDSig   *ui.Signal[string]
	accessPassSig *ui.Signal[string]
	bindAddrSig   *ui.Signal[string]
	hostRunSig    *ui.Signal[bool]
	hostAddrSig   *ui.Signal[string]
	allowInputSig *ui.Signal[bool]
	allowFilesSig *ui.Signal[bool]

	relayAddrSig  *ui.Signal[string]
	relayTokenSig *ui.Signal[string]

	remoteTargetSig *ui.Signal[string]
	remotePassSig   *ui.Signal[string]
	errorSig        *ui.Signal[string]

	cliRelayBind  string
	cliRelayToken string

	mu      sync.RWMutex
	viewers map[string]*md.ClientSession
}

// New constructs a decoupled MyDesk E2EE Remote Control module.
func New(opts ...Option) *Module {
	cfg := Config{
		EnableClient: true,
		EnableHost:   true,
		EnableRelay:  true,
		DefaultBind:  fmt.Sprintf("0.0.0.0:%d", md.DefaultDirectPort),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:             cfg,
		hostSrv:         md.NewHostServer(),
		deviceIDSig:     ui.NewSignal(md.HardwareBoundDeviceID()),
		accessPassSig:   ui.NewSignal(md.GenerateAccessPassword()),
		bindAddrSig:     ui.NewSignal(cfg.DefaultBind),
		hostRunSig:      ui.NewSignal(false),
		hostAddrSig:     ui.NewSignal(""),
		allowInputSig:   ui.NewSignal(true),
		allowFilesSig:   ui.NewSignal(true),
		relayAddrSig:    ui.NewSignal(""),
		relayTokenSig:   ui.NewSignal(""),
		remoteTargetSig: ui.NewSignal(""),
		remotePassSig:   ui.NewSignal(""),
		errorSig:        ui.NewSignal(""),
		viewers:         make(map[string]*md.ClientSession),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(mydeskCatalog())

	var saved persistedConfig
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok {
		if saved.BindAddr != "" {
			m.bindAddrSig.Set(saved.BindAddr)
		}
		m.relayAddrSig.Set(saved.RelayAddr)
		m.relayTokenSig.Set(saved.RelayToken)
		m.allowInputSig.Set(saved.AllowInput)
		m.allowFilesSig.Set(saved.AllowFiles)
	}

	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "mydesk.open_hub",
		ModuleID:      ModuleID,
		TitleKey:      "md.launcher_title",
		FallbackTitle: "MyDesk Remote Control",
		DescKey:       "md.launcher_desc",
		FallbackDesc:  "Zero-trust X25519 + ChaCha20-Poly1305 E2EE remote desktop host & viewer.",
		Badge:         "MYDESK",
		AccentHex:     "#F43F5E",
		Order:         25,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenHubTab(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "mydesk.open",
		ModuleID:      ModuleID,
		TitleKey:      "md.cmd_open",
		FallbackTitle: "Open MyDesk Remote Control Center",
		Run: func(kern *wb.Kernel) {
			m.OpenHubTab(kern)
		},
	})

	if m.cfg.EnableRelay {
		k.RegisterCLIHook(wb.CLIHookSpec{
			ModuleID: ModuleID,
			RegisterFlags: func(fs *flag.FlagSet) {
				fs.StringVar(&m.cliRelayBind, "mydesk-relay", "", "Run headless zero-trust MyDesk Public NAT Relay Hub (e.g. 0.0.0.0:21118)")
				fs.StringVar(&m.cliRelayToken, "mydesk-relay-token", "", "Authentication token for --mydesk-relay")
			},
			TryHandle: func(ctx context.Context) (bool, int, error) {
				addr := strings.TrimSpace(m.cliRelayBind)
				if addr == "" {
					return false, 0, nil
				}
				tok := strings.TrimSpace(os.Getenv("MYDESK_RELAY_TOKEN"))
				if tok == "" {
					tok = strings.TrimSpace(m.cliRelayToken)
				}
				srv := md.NewRelayServer()
				actual, err := srv.Start(addr, tok)
				if err != nil {
					return true, 1, err
				}
				fmt.Printf("MyDesk E2EE Public NAT Relay Hub listening on %s\n", actual)
				sigCh := make(chan os.Signal, 1)
				signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
				select {
				case <-ctx.Done():
				case <-sigCh:
				}
				srv.Stop()
				return true, 0, nil
			},
		})
	}

	k.RegisterStatusItem(wb.StatusItemSpec{
		ID:         "mydesk.status",
		ModuleID:   ModuleID,
		AlignRight: true,
		Order:      30,
		Text: func(_ *wb.Kernel) string {
			if m.hostRunSig.Get() {
				return "MYDESK:Hosting(" + m.hostAddrSig.Get() + ")"
			}
			return ""
		},
		OnClick: func(kern *wb.Kernel) {
			m.OpenHubTab(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenHubTab(kern)
			}
		},
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			m.mu.RLock()
			vcnt := len(m.viewers)
			m.mu.RUnlock()
			if m.hostRunSig.Peek() || vcnt > 0 {
				return false, "MyDesk Host service or remote control viewer session is currently active."
			}
			return true, ""
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.StopHost()
			m.mu.Lock()
			list := make([]*md.ClientSession, 0, len(m.viewers))
			for _, v := range m.viewers {
				list = append(list, v)
			}
			m.viewers = make(map[string]*md.ClientSession)
			m.mu.Unlock()
			for _, v := range list {
				_ = v.Close()
			}
		},
	})

	return nil
}

// OpenHubTab focuses or opens the MyDesk Control Center tab.
func (m *Module) OpenHubTab(k *wb.Kernel) {
	if existing := k.FindTabByKind("mydesk.hub"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "mydesk-hub",
		Kind:      "mydesk.hub",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("md.launcher_title", "MyDesk")),
		Badge:     "MYDESK",
		AccentHex: "#F43F5E",
		Closable:  true,
		Render:    m.renderHub,
	})
}

// StartHost launches the local MyDesk E2EE HostServer on bindAddr.
func (m *Module) StartHost(k *wb.Kernel, bindAddr string) (string, error) {
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = m.bindAddrSig.Peek()
	}
	actual, err := m.hostSrv.Start(md.HostConfig{
		BindAddr:            bindAddr,
		DeviceID:            m.deviceIDSig.Peek(),
		AccessPassword:      m.accessPassSig.Peek(),
		AllowInput:          m.allowInputSig.Peek(),
		AllowFiles:          m.allowFilesSig.Peek(),
		AllowShell:          true,
		RequireApproval:     false,
		RelayAddr:           strings.TrimSpace(m.relayAddrSig.Peek()),
		RelayToken:          strings.TrimSpace(m.relayTokenSig.Peek()),
		DisableLANDiscovery: bindAddr == "127.0.0.1:0",
		CustomCapturer:      m.cfg.CustomCapture,
		CustomInput:         m.cfg.CustomInput,
	})
	if err != nil {
		m.errorSig.Set(err.Error())
		return "", err
	}
	m.errorSig.Set("")
	m.hostAddrSig.Set(actual)
	m.hostRunSig.Set(true)
	m.persistSettings(k)
	if k != nil {
		k.SetStatus("[MyDesk Host] Listening E2EE on " + actual)
	}
	return actual, nil
}

// StopHost stops the local MyDesk HostServer cleanly.
func (m *Module) StopHost() {
	if m.hostSrv.IsRunning() {
		m.hostSrv.Stop()
	}
	m.hostRunSig.Set(false)
	m.hostAddrSig.Set("")
}

// ConnectPeer dials a remote MyDesk peer (either direct IP:Port or 9-digit
// Device ID via Relay) and mounts an interactive GPU viewer tab.
func (m *Module) ConnectPeer(k *wb.Kernel, target, password string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("mydesk: target Device ID or Host:Port is required")
	}

	var cfg md.ClientConfig
	cfg.Password = password
	cfg.RelayAddr = strings.TrimSpace(m.relayAddrSig.Peek())
	cfg.RelayToken = strings.TrimSpace(m.relayTokenSig.Peek())

	if md.IsValidFormattedDeviceID(target) || md.IsNineDigitDeviceID(target) {
		cfg.DeviceID = md.NormalizeDeviceID(target)
	} else {
		host, portStr, err := net.SplitHostPort(target)
		if err == nil {
			p, _ := strconv.Atoi(portStr)
			cfg.Host = host
			cfg.Port = p
		} else {
			cfg.Host = target
			cfg.Port = md.DefaultDirectPort
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := md.DialClient(ctx, cfg)
	if err != nil {
		m.errorSig.Set(err.Error())
		return err
	}
	m.errorSig.Set("")

	tabID := k.NextID("mdview")
	m.mu.Lock()
	m.viewers[tabID] = sess
	m.mu.Unlock()

	initImg := sess.SnapshotRGBA()
	if initImg == nil {
		initImg = remotedesk.WaitingDesktopPlaceholderFrame()
	}
	bmp := ui.NewBitmap(initImg)
	w, h := sess.Resolution()
	resSig := ui.NewSignal(fmt.Sprintf("MRDP E2EE · %dx%d", w, h))
	var lastSeq uint64

	k.OpenTab(&wb.TabSpec{
		ID:        tabID,
		Kind:      "mydesk.viewer",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal("MyDesk: " + target),
		Badge:     "E2EE",
		AccentHex: "#F43F5E",
		Closable:  true,
		OnClose: func() bool {
			m.mu.Lock()
			delete(m.viewers, tabID)
			m.mu.Unlock()
			_ = sess.Close()
			return true
		},
		Render: func(_ *wb.Kernel) {
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.Hex("#0B0E14"))).Children(func() {
				wb.SectionHeader(func() string { return target + " — " + resSig.Get() }, func() {
					wb.DangerButton("Disconnect", func() { k.CloseTab(tabID) })
				})
				ui.Box().Style(s.Width(s.Fill), s.Height(0), s.Grow(1)).Draw(func(p *ui.Painter, r ui.Rect) {
					seq := sess.FrameSeq()
					if seq != lastSeq {
						lastSeq = seq
						if rgba := sess.SnapshotRGBA(); rgba != nil {
							bmp.Update(rgba)
							rw, rh := sess.Resolution()
							resSig.Set(fmt.Sprintf("MRDP E2EE · %dx%d", rw, rh))
						}
					}
					if sess.State() == protocol.StateConnected {
						p.RepaintAfter(33 * time.Millisecond)
					}
					bw, bh := bmp.Size()
					if bw <= 0 || bh <= 0 || r.W <= 0 || r.H <= 0 {
						return
					}
					scale := min(r.W/float32(bw), r.H/float32(bh))
					dw, dh := float32(bw)*scale, float32(bh)*scale
					dst := ui.Rect{X: r.X + (r.W-dw)*0.5, Y: r.Y + (r.H-dh)*0.5, W: dw, H: dh}
					p.Image(bmp, dst, ui.FillBox)
					p.Border(dst, s.RGBA(244, 63, 94, 0.45), 1, 0)
				})
			})
		},
	})
	k.SetStatus("[MyDesk E2EE] Connected to " + target)
	return nil
}

func (m *Module) persistSettings(k *wb.Kernel) {
	if k == nil {
		return
	}
	_ = k.Store.SaveJSON(ModuleID, persistedConfig{
		RelayAddr:  m.relayAddrSig.Peek(),
		RelayToken: m.relayTokenSig.Peek(),
		BindAddr:   m.bindAddrSig.Peek(),
		AllowInput: m.allowInputSig.Peek(),
		AllowFiles: m.allowFilesSig.Peek(),
	})
}

func (m *Module) renderHub(k *wb.Kernel) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Padding(20), s.Gap(16)).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Gap(16), s.Wrap(true)).Children(func() {
				if m.cfg.EnableHost {
					m.renderHostCard(k)
				}
				if m.cfg.EnableClient {
					m.renderClientCard(k)
				}
			})

			ui.Dynamic(func() {
				if errTxt := m.errorSig.Get(); errTxt != "" {
					ui.Text(errTxt).Style(s.FontSize(11.5), s.TextColor(s.Hex("#EF4444")))
				}
			})
		})
	})
}

func (m *Module) renderHostCard(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(440),
		s.Padding(16, 18),
		s.Gap(10),
		s.Radius(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("md.host_title", "This Workstation (MyDesk Host)") }).Style(
				s.FontSize(14),
				s.FontWeight(s.Semibold),
			)
			ui.Dynamic(func() {
				if m.hostRunSig.Get() {
					wb.BadgePill("ONLINE", "#10B981")
				} else {
					wb.BadgePill("STOPPED", "#64748B")
				}
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text("Device ID").Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			ui.Text(func() string { return md.FormatCanonicalDeviceID(m.deviceIDSig.Get()) }).Style(
				s.Font("monospace"),
				s.FontSize(16),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Accent),
			)
		})

		ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
			wb.StyledInput(m.accessPassSig, "Access Password", 0)
			wb.CompactButton("Rotate", false, func() {
				pw := md.GenerateAccessPassword()
				m.accessPassSig.Set(pw)
				_ = m.hostSrv.SetAccessPassword(pw)
			})
		})

		wb.FullWidthInput(m.bindAddrSig, "Bind Address (e.g. 0.0.0.0:21119)")
		wb.FullWidthInput(m.relayAddrSig, "Optional Public Relay Hub (host:21118)")

		ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
			ui.Dynamic(func() {
				inOn := m.allowInputSig.Get()
				wb.CompactButton("Allow Input", inOn, func() {
					m.allowInputSig.Set(!inOn)
					m.hostSrv.SetAllowInput(!inOn)
				})
			})
			ui.Dynamic(func() {
				if m.hostRunSig.Get() {
					wb.DangerButton(func() string { return k.T("md.stop_host", "Stop Host Service") }, func() {
						m.StopHost()
						k.SetStatus("[MyDesk Host] Stopped")
					})
				} else {
					wb.PrimaryButton(func() string { return k.T("md.start_host", "Start Host Service") }, func() {
						_, _ = m.StartHost(k, m.bindAddrSig.Peek())
					})
				}
			})
		})
	})
}

func (m *Module) renderClientCard(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(440),
		s.Padding(16, 18),
		s.Gap(10),
		s.Radius(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(func() string { return k.T("md.client_title", "Control Remote Device (Viewer)") }).Style(
				s.FontSize(14),
				s.FontWeight(s.Semibold),
			)
			wb.BadgePill("X25519 + ChaCha20", "#F43F5E")
		})

		wb.FullWidthInput(m.remoteTargetSig, "Remote 9-Digit Device ID or Host:21119")
		ui.TextInput(m.remotePassSig).Password(true).Placeholder("Remote Access Password").Style(
			s.Width(s.Fill),
			s.Height(28),
			s.Padding(0, 8),
			s.Radius(4),
			s.FontSize(11.5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.TextColor(s.Palette.Text),
		)

		// Optional CredentialProviderCap autofill when KeePass is mounted!
		ui.Dynamic(func() {
			_ = k.CapabilityRevision.Get()
			creds := wb.CollectMatchingCredentials(k, m.remoteTargetSig.Get())
			if len(creds) == 0 {
				return
			}
			ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
				for _, cr := range creds {
					c := cr
					wb.CompactButton("Vault: "+c.Title, false, func() {
						if c.URL != "" && m.remoteTargetSig.Peek() == "" {
							m.remoteTargetSig.Set(strings.TrimPrefix(c.URL, "mydesk://"))
						}
						m.remotePassSig.Set(c.Password)
					})
				}
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
			ui.Dynamic(func() {
				if m.hostRunSig.Get() {
					wb.SecondaryButton("Connect Local Host", func() {
						addr := m.hostAddrSig.Peek()
						_, port, _ := net.SplitHostPort(addr)
						loopTarget := "127.0.0.1:" + port
						m.remoteTargetSig.Set(loopTarget)
						m.remotePassSig.Set(m.accessPassSig.Peek())
						_ = m.ConnectPeer(k, loopTarget, m.accessPassSig.Peek())
					})
				}
			})
			wb.PrimaryButton(func() string { return k.T("md.btn_connect", "Connect E2EE") }, func() {
				_ = m.ConnectPeer(k, m.remoteTargetSig.Peek(), m.remotePassSig.Peek())
			})
		})
	})
}

func (m *Module) Schemes() []string { return []string{"mydesk"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	target := strings.TrimPrefix(rawURI, "mydesk://")
	m.remoteTargetSig.Set(target)
	m.OpenHubTab(k)
	return nil
}

func mydeskCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"md.launcher_title": "MyDesk Remote",
			"md.launcher_desc":  "Zero-trust X25519 + ChaCha20-Poly1305 E2EE remote desktop host & viewer.",
			"md.cmd_open":       "Open MyDesk Remote Control Center",
			"md.host_title":     "This Workstation (MyDesk Host)",
			"md.client_title":   "Control Remote Device (Viewer)",
			"md.start_host":     "Start Host Service",
			"md.stop_host":      "Stop Host Service",
			"md.btn_connect":    "Connect E2EE",
		},
		"zh-CN": {
			"md.launcher_title": "MyDesk 远控",
			"md.launcher_desc":  "零信任端到端加密 (X25519 + ChaCha20) 远程桌面被控服务端与控制客户端。",
			"md.cmd_open":       "打开 MyDesk 远程控制中心",
			"md.host_title":     "允许远程控制本机 (MyDesk 服务端)",
			"md.client_title":   "控制远程设备 (MyDesk 客户端)",
			"md.start_host":     "启动被控服务",
			"md.stop_host":      "停止被控服务",
			"md.btn_connect":    "发起加密远控",
		},
		"zh-TW": {
			"md.launcher_title": "MyDesk 遠控",
			"md.launcher_desc":  "零信任端對端加密遠端桌面伺服端與控制端。",
			"md.cmd_open":       "開啟 MyDesk 遠端控制中心",
			"md.host_title":     "本機被控服務 (MyDesk Host)",
			"md.client_title":   "控制遠端設備 (Viewer)",
			"md.start_host":     "啟動被控服務",
			"md.stop_host":      "停止被控服務",
			"md.btn_connect":    "連線控制",
		},
		"ja": {
			"md.launcher_title": "MyDesk リモート",
			"md.launcher_desc":  "ゼロトラスト E2EE リモートデスクトップホストおよびクライアント。",
			"md.cmd_open":       "MyDesk コントロールセンターを開く",
			"md.host_title":     "この端末を共有 (MyDesk Host)",
			"md.client_title":   "リモート端末を操作 (Viewer)",
			"md.start_host":     "ホスト開始",
			"md.stop_host":      "ホスト停止",
			"md.btn_connect":    "E2EE 接続",
		},
	}
}
