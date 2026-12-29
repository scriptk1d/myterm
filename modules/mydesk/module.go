// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package mydesk provides a standalone Zero-Trust E2EE Remote Control Client,
// Host Server, Windows LocalSystem Service, UAC Input Helper, and Public NAT
// Relay CLI module for the composable workbench kernel. Powered by pkg/mydesk
// (X25519 + ChaCha20-Poly1305), it can be assembled alone into a dedicated
// remote desktop tool or combined with all sibling modules inside myterm.
package mydesk

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"image"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	md "myterm/pkg/mydesk"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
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

// WithCustomHostIO injects custom frame capture and input backends for headless tests.
func WithCustomHostIO(
	capture func() (rgba *image.RGBA, jpegBytes []byte, width, height int, err error),
	input md.InputInjector,
) Option {
	return func(c *Config) {
		c.CustomCapture = capture
		c.CustomInput = input
	}
}

// Module implements wb.Module and wb.URIOpenerCap ("mydesk").
type Module struct {
	cfg Config

	// Headless CLI daemon flags registered exclusively when MyDesk is mounted.
	relayAddr        string
	relayToken       string
	debugFlag        string
	uacAgent         string
	uacToken         string
	uacTokenFile     string
	serviceCfg       string
	serviceInstall   bool
	serviceStop      bool
	serviceUninstall bool
	serviceRun       bool
	sessionHost      bool
	userClip         string
	handoffConsole   bool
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
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.EnableFeature(workbench.FeatMyDesk)

	k.RegisterCLIHook(wb.CLIHookSpec{
		ModuleID: ModuleID,
		RegisterFlags: func(fs *flag.FlagSet) {
			fs.StringVar(&m.relayAddr, "mydesk-relay", "", "Run headless zero-trust MyDesk Public NAT Relay Hub on bind address (e.g. 0.0.0.0:21118)")
			fs.StringVar(&m.relayToken, "mydesk-relay-token", "", "Optional authentication token for --mydesk-relay (prefer MYDESK_RELAY_TOKEN env var)")
			fs.StringVar(&m.debugFlag, "mydesk-debug", "", "Set ssh -v style MyDesk protocol debug verbosity (0..3, v, vv, vvv; or MYDESK_DEBUG env var)")
			fs.StringVar(&m.uacAgent, "mydesk-uac-agent", "", "Internal elevated MyDesk input helper IPC endpoint (127.0.0.1:port)")
			fs.StringVar(&m.uacToken, "mydesk-uac-token", "", "Internal 256-bit hex token for --mydesk-uac-agent")
			fs.StringVar(&m.uacTokenFile, "mydesk-uac-token-file", "", "Internal one-time 0600 file containing 256-bit hex token for --mydesk-uac-agent")
			fs.StringVar(&m.serviceCfg, "mydesk-service-config", "", "Path to MyDesk LocalSystem service JSON configuration file")
			fs.BoolVar(&m.serviceInstall, "mydesk-service-install", false, "Install and start the Windows LocalSystem MyDesk Service (myterm-mydesk-svc)")
			fs.BoolVar(&m.serviceStop, "mydesk-service-stop", false, "Stop the running Windows LocalSystem MyDesk Service (myterm-mydesk-svc)")
			fs.BoolVar(&m.serviceUninstall, "mydesk-service-uninstall", false, "Stop and uninstall the Windows LocalSystem MyDesk Service (myterm-mydesk-svc)")
			fs.BoolVar(&m.serviceRun, "mydesk-service-run", false, "Internal Windows SCM dispatcher entrypoint for myterm-mydesk-svc")
			fs.BoolVar(&m.sessionHost, "mydesk-session-host", false, "Internal active-session LocalSystem MyDesk Host worker")
			fs.StringVar(&m.userClip, "mydesk-user-clip", "", "Internal de-elevated Windows desktop user clipboard helper (set|get)")
			fs.BoolVar(&m.handoffConsole, "mydesk-handoff-console", false, "Hand off current Windows RDP session to local console and exit")
		},
		TryHandle: m.tryHandleCLI,
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if kern.App == nil {
				return
			}
			if runtime.GOOS == "windows" {
				go triggerWindowsFirstRunFirewallWarmup(kern.App)
			}
			if m.cfg.AutoOpenTab {
				if kern.App.IsModularSubset() && !kern.App.HasFeature(workbench.FeatRemote) {
					kern.App.LeftDockOpen.Set(false)
					kern.App.RightDockOpen.Set(false)
				}
				kern.App.OpenMyDeskStudioTab()
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

// StartHost starts the production MyDesk E2EE Host Server on bindAddr (e.g. "127.0.0.1:0").
func (m *Module) StartHost(k *wb.Kernel, bindAddr string) (string, error) {
	if k == nil || k.App == nil || k.App.MyDeskHost == nil {
		return "", errors.New("mydesk: workbench host server unavailable")
	}
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = m.cfg.DefaultBind
	}
	pw := ""
	devID := ""
	if k.App.MyDeskUI != nil {
		if k.App.MyDeskUI.AccessPassword != nil {
			pw = strings.TrimSpace(k.App.MyDeskUI.AccessPassword.Peek())
		}
		if k.App.MyDeskUI.DeviceID != nil {
			devID = strings.TrimSpace(k.App.MyDeskUI.DeviceID.Peek())
		}
	}
	if pw == "" {
		pw = md.GenerateAccessPassword()
	}
	if devID == "" {
		devID = md.HardwareBoundDeviceID()
	}

	actual, err := k.App.MyDeskHost.Start(md.HostConfig{
		BindAddr:            bindAddr,
		DeviceID:            devID,
		AccessPassword:      pw,
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		DisableUDP:          m.cfg.CustomCapture != nil,
		DisableLANDiscovery: m.cfg.CustomCapture != nil,
		TargetFPS:           30,
		CustomCapturer:      m.cfg.CustomCapture,
		CustomInput:         m.cfg.CustomInput,
	})
	if err != nil {
		return "", err
	}
	if k.App.MyDeskUI != nil {
		k.App.MyDeskUI.Running.Set(true)
		k.App.MyDeskUI.BindAddr.Set(actual)
		k.App.MyDeskUI.AccessPassword.Set(pw)
		k.App.MyDeskUI.DeviceID.Set(devID)
	}
	return actual, nil
}

func (m *Module) Schemes() []string { return []string{"mydesk"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("mydesk: workbench app unavailable")
	}
	k.App.OpenProtocolSessionAsync(
		k.App.DisplayURIPeek(rawURI),
		rawURI,
		"#a855f7",
		workbench.ViewModeDesktop,
		nil,
		nil,
	)
	return nil
}

func (m *Module) tryHandleCLI(ctx context.Context) (bool, int, error) {
	if rawDbg := strings.TrimSpace(m.debugFlag); rawDbg != "" {
		lvl := md.ParseDebugLevel(rawDbg)
		md.SetGlobalDebugLevel(lvl)
		md.SetCLIDebugStderrLogging(lvl > 0)
	}
	if strings.TrimSpace(m.userClip) != "" {
		if err := md.RunUserClipboardHelperCLI(strings.TrimSpace(m.userClip)); err != nil {
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.handoffConsole {
		if err := md.HandoffSessionToConsole(0); err != nil {
			log.Printf("mydesk-handoff-console: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.serviceStop {
		if err := md.StopMyDeskWindowsService(); err != nil {
			log.Printf("mydesk-service-stop: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.serviceUninstall {
		if err := md.StopAndUninstallMyDeskWindowsService(); err != nil {
			log.Printf("mydesk-service-uninstall: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.serviceInstall {
		cfgPath := strings.TrimSpace(m.serviceCfg)
		var cfg md.ServiceHostFileConfig
		if cfgPath != "" {
			loadedCfg, err := md.LoadMyDeskServiceConfigFile(cfgPath)
			if err != nil {
				log.Printf("mydesk-service-install: failed to load explicit config %q: %v", cfgPath, err)
				return true, 1, nil
			}
			cfg = loadedCfg
		} else if loadedCfg, err := md.LoadMyDeskServiceConfigFile(""); err == nil {
			cfg = loadedCfg
		} else {
			cfg = md.ServiceHostFileConfig{
				BindAddr:           fmt.Sprintf("0.0.0.0:%d", md.DefaultDirectPort),
				DeviceID:           md.HardwareBoundDeviceID(),
				AccessPassword:     md.GenerateAccessPassword(),
				AllowInput:         true,
				AllowFiles:         true,
				RequireApproval:    true,
				AutoConsoleHandoff: true,
				PreferUDPP2P:       true,
				TargetFPS:          60,
			}
		}
		if err := md.InstallAndStartMyDeskWindowsService(cfg); err != nil {
			log.Printf("mydesk-service-install: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.serviceRun {
		if err := md.RunMyDeskWindowsServiceDispatcher(strings.TrimSpace(m.serviceCfg)); err != nil {
			log.Printf("mydesk-service-run: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if m.sessionHost {
		sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		err := md.RunSessionHostFromConfigFile(sigCtx, strings.TrimSpace(m.serviceCfg))
		stop()
		if err != nil {
			log.Printf("mydesk-session-host: %v", err)
			return true, 1, nil
		}
		return true, 0, nil
	}
	if strings.TrimSpace(m.uacAgent) != "" {
		uacTok := strings.TrimSpace(os.Getenv("MYDESK_UAC_TOKEN"))
		if tf := strings.TrimSpace(m.uacTokenFile); tf != "" {
			if raw, err := os.ReadFile(tf); err == nil {
				uacTok = strings.TrimSpace(string(raw))
			}
			_ = os.Remove(tf)
		}
		if uacTok == "" {
			uacTok = strings.TrimSpace(m.uacToken)
		}
		if err := md.RunElevatedUACInputAgent(strings.TrimSpace(m.uacAgent), uacTok); err != nil {
			return true, 1, nil
		}
		return true, 0, nil
	}
	if strings.TrimSpace(m.relayAddr) != "" {
		relayTok := strings.TrimSpace(os.Getenv("MYDESK_RELAY_TOKEN"))
		if relayTok == "" {
			relayTok = strings.TrimSpace(m.relayToken)
		}
		relaySrv := md.NewRelayServer()
		actual, err := relaySrv.Start(strings.TrimSpace(m.relayAddr), relayTok)
		if err != nil {
			return true, 1, fmt.Errorf("mydesk-relay failed to bind %s: %w", m.relayAddr, err)
		}
		log.Printf("zero-trust MyDesk Public NAT Relay Hub listening on %s (E2EE passthrough)", actual)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case <-ctx.Done():
		case <-sigCh:
		}
		relaySrv.Stop()
		return true, 0, nil
	}
	return false, 0, nil
}

func triggerWindowsFirstRunFirewallWarmup(appState *workbench.AppState) {
	if runtime.GOOS != "windows" || appState == nil || appState.Settings == nil || appState.Settings.WinFirewallAuthorizedExe == nil {
		return
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	exePath = strings.TrimSpace(exePath)
	if strings.EqualFold(strings.TrimSpace(appState.Settings.WinFirewallAuthorizedExe.Peek()), exePath) {
		return
	}
	if md.HasMyDeskFirewallRule(exePath) {
		appState.PostUI(func() {
			appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
			_ = appState.SaveVault()
		})
		return
	}
	if md.IsCurrentProcessElevated() {
		if err := md.EnsureMyDeskFirewallRules(exePath); err == nil {
			appState.PostUI(func() {
				appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
				_ = appState.SaveVault()
			})
		}
		return
	}
	tcpLn, tcpErr := net.Listen("tcp4", "0.0.0.0:0")
	udpConn, udpErr := net.ListenPacket("udp4", "0.0.0.0:0")
	time.Sleep(2500 * time.Millisecond)
	if tcpErr == nil && tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpErr == nil && udpConn != nil {
		_ = udpConn.Close()
	}
	appState.PostUI(func() {
		appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
		_ = appState.SaveVault()
	})
}
