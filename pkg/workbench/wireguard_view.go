// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file wireguard_view.go
 * @brief Toolkit card, Multi-Tenant Studio modal, Vault persistence, and Bastion picker for built-in WireGuard.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
)

// WireGuardUIState holds reactive state for the built-in WireGuard server, multi-tenant configs,
// and client tunnel controls.
type WireGuardUIState struct {
	app                 *AppState
	StudioOpen          *ui.Signal[bool]
	ActiveTab           *ui.Signal[string] // "server", "status", "client"
	ServerNICChoice     *ui.Signal[string] // "0.0.0.0", "127.0.0.1", "<lan-ip>", or "custom"
	ServerListenIP      *ui.Signal[string]
	ServerPort          *ui.Signal[string]
	ServerEndpoint      *ui.Signal[string]
	ServerSubnet        *ui.Signal[string]
	ServerDNS           *ui.Signal[string]
	ServerMTU           *ui.Signal[string]
	ServerKeepalive     *ui.Signal[string]
	ServerExposeLocal   *ui.Signal[bool]
	ServerIngressMode   *ui.Signal[string]
	ServerIngressRules  *ui.Signal[string]
	ServerEnableTUN     *ui.Signal[bool]
	EditingClientID     *ui.Signal[string]
	EditCliEndpoint     *ui.Signal[string]
	EditCliAllowedIPs   *ui.Signal[string]
	EditCliDNS          *ui.Signal[string]
	EditCliMTU          *ui.Signal[string]
	EditCliKeepalive    *ui.Signal[string]
	EditCliExposeLocal  *ui.Signal[bool]
	EditCliIngressMode  *ui.Signal[string]
	EditCliIngressRules *ui.Signal[string]
	AvailableNICs       *ui.Signal[[]mydesk.NetworkInterfaceOption]
	NewTenantName       *ui.Signal[string]
	NewTenantFullTunnel *ui.Signal[bool]

	ClientImportName  *ui.Signal[string]
	ClientImportScope *ui.Signal[string]
	ClientImportText  *ui.Signal[string]

	ConfigModalOpen  *ui.Signal[bool]
	ConfigModalTitle *ui.Signal[string]
	ConfigModalText  *ui.Signal[string]

	Notice   *ui.Signal[string]
	Revision *ui.Signal[int]

	mu            sync.Mutex
	srvCfg        wireguard.ServerConfig
	transitioning atomic.Bool
	nicsProbed    sync.Once
}

var (
	wgUIMapMu sync.Mutex
	wgUIMap   = map[*AppState]*WireGuardUIState{}
)

// WireGuardState returns (and lazily initializes) the WireGuardUIState bound to app.
// PeekWireGuardState returns the initialized WireGuardUIState for app without allocating UI signals if unmounted.
func PeekWireGuardState(app *AppState) *WireGuardUIState {
	wgUIMapMu.Lock()
	st := wgUIMap[app]
	wgUIMapMu.Unlock()
	return st
}

func WireGuardState(app *AppState) *WireGuardUIState {
	wgUIMapMu.Lock()
	defer wgUIMapMu.Unlock()
	if st, ok := wgUIMap[app]; ok {
		return st
	}
	def := wireguard.DefaultServerConfig()
	nics := mydesk.DefaultBootstrapNetworkInterfaces()
	if def.Endpoint == "" {
		def.Endpoint = fmt.Sprintf("127.0.0.1:%d", def.ListenPort)
	}
	st := &WireGuardUIState{
		app:                 app,
		StudioOpen:          ui.NewSignal(false),
		ActiveTab:           ui.NewSignal("server"),
		ServerNICChoice:     ui.NewSignal(def.ListenIP),
		ServerListenIP:      ui.NewSignal(def.ListenIP),
		ServerPort:          ui.NewSignal(strconv.Itoa(def.ListenPort)),
		ServerEndpoint:      ui.NewSignal(def.Endpoint),
		ServerSubnet:        ui.NewSignal(def.SubnetCIDR),
		ServerDNS:           ui.NewSignal(def.DNS),
		ServerMTU:           ui.NewSignal(strconv.Itoa(def.MTU)),
		ServerKeepalive:     ui.NewSignal(strconv.Itoa(def.EffectiveKeepalive())),
		ServerExposeLocal:   ui.NewSignal(def.ExposeLocalServicesEnabled()),
		ServerIngressMode:   ui.NewSignal(def.EffectiveIngressMode()),
		ServerIngressRules:  ui.NewSignal(def.IngressRules),
		ServerEnableTUN:     ui.NewSignal(false),
		EditingClientID:     ui.NewSignal(""),
		EditCliEndpoint:     ui.NewSignal(""),
		EditCliAllowedIPs:   ui.NewSignal(""),
		EditCliDNS:          ui.NewSignal(""),
		EditCliMTU:          ui.NewSignal("1420"),
		EditCliKeepalive:    ui.NewSignal("25"),
		EditCliExposeLocal:  ui.NewSignal(true),
		EditCliIngressMode:  ui.NewSignal(wireguard.IngressModeAllLocal),
		EditCliIngressRules: ui.NewSignal(""),
		AvailableNICs:       ui.NewSignalFunc(nics, nil),
		NewTenantName:       ui.NewSignal(""),
		NewTenantFullTunnel: ui.NewSignal(false),
		ClientImportName:    ui.NewSignal(""),
		ClientImportScope:   ui.NewSignal(wireguard.ScopeApp),
		ClientImportText:    ui.NewSignal(""),
		ConfigModalOpen:     ui.NewSignal(false),
		ConfigModalTitle:    ui.NewSignal(""),
		ConfigModalText:     ui.NewSignal(""),
		Notice:              ui.NewSignal(""),
		Revision:            ui.NewSignal(0),
		srvCfg:              def,
	}
	wgUIMap[app] = st
	return st
}

// IsWireGuardAnyActive returns true ONLY when the built-in WireGuard server is running
// OR at least one built-in WireGuard client tunnel is connected.
func IsWireGuardAnyActive() bool {
	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		return true
	}
	return wireguard.DefaultManager.HasActiveClient()
}

// WireGuardActiveSummary returns a human-readable summary of active WireGuard listeners/tunnels for Close Guard.
func (a *AppState) WireGuardActiveSummary() string {
	srv := wireguard.DefaultManager.Server()
	srvOn := srv != nil && srv.IsRunning()
	cliOn := wireguard.DefaultManager.HasActiveClient()
	if !srvOn && !cliOn {
		return ""
	}
	var parts []string
	if srvOn {
		snap := srv.StatusSnapshot()
		parts = append(parts, fmt.Sprintf("Server UDP :%d (%d/%d peers)", snap.ActualPort, snap.OnlinePeers, snap.TotalPeers))
	}
	if cliOn {
		activeCnt := 0
		for _, p := range wireguard.DefaultManager.Profiles() {
			if wireguard.DefaultManager.Status(p.ID).Running {
				activeCnt++
			}
		}
		parts = append(parts, fmt.Sprintf("%d active client tunnel(s)", activeCnt))
	}
	return strings.Join(parts, " + ")
}

// StopAllWireGuardServices cleanly shuts down the built-in WireGuard server and all running client tunnels.
func (a *AppState) StopAllWireGuardServices() {
	wireguard.DefaultManager.StopAll()
	if a != nil {
		wgUIMapMu.Lock()
		st := wgUIMap[a]
		wgUIMapMu.Unlock()
		if st != nil {
			a.RunOnUI(func() {
				st.bump()
			})
		}
	}
}

// ToStoredWireGuardSection serializes the WireGuard server config, multi-tenant list, and client profiles for Vault persistence.
func (st *WireGuardUIState) ToStoredWireGuardSection() *vault.WireGuardVaultSection {
	if st == nil {
		return nil
	}
	cfg := st.currentServerConfig()
	profiles := wireguard.DefaultManager.Profiles()
	return &vault.WireGuardVaultSection{
		Server:         cfg,
		ClientProfiles: profiles,
	}
}

// ApplyStoredWireGuardSection restores persisted WireGuard server config, tenants, and client profiles from Vault.
func (st *WireGuardUIState) ApplyStoredWireGuardSection(sec *vault.WireGuardVaultSection) {
	if st == nil || sec == nil {
		return
	}
	cfg := sec.Server
	if cfg.PrivateKey == "" || cfg.PublicKey == "" {
		if priv, pub, err := wireguard.GenerateKeyPair(); err == nil {
			cfg.PrivateKey = priv
			cfg.PublicKey = pub
		}
	}
	if strings.TrimSpace(cfg.ListenIP) == "" {
		cfg.ListenIP = "0.0.0.0"
	}
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = wireguard.DefaultPort
	}
	if strings.TrimSpace(cfg.SubnetCIDR) == "" {
		cfg.SubnetCIDR = wireguard.DefaultSubnetCIDR
	}
	if cfg.MTU <= 0 {
		cfg.MTU = wireguard.DefaultMTU
	}

	st.mu.Lock()
	st.srvCfg = cfg
	st.mu.Unlock()

	if cfg.ListenIP != "" && cfg.ListenIP != "0.0.0.0" && cfg.ListenIP != "127.0.0.1" {
		st.EnsureNICsProbed()
	}
	st.ServerListenIP.Set(cfg.ListenIP)
	if st.isKnownNICIP(cfg.ListenIP) {
		st.ServerNICChoice.Set(cfg.ListenIP)
	} else {
		st.ServerNICChoice.Set("custom")
	}
	st.ServerPort.Set(strconv.Itoa(cfg.ListenPort))
	st.ServerEndpoint.Set(cfg.Endpoint)
	st.ServerSubnet.Set(cfg.SubnetCIDR)
	st.ServerDNS.Set(cfg.DNS)
	st.ServerMTU.Set(strconv.Itoa(cfg.MTU))
	st.ServerKeepalive.Set(strconv.Itoa(cfg.EffectiveKeepalive()))
	st.ServerExposeLocal.Set(cfg.ExposeLocalServicesEnabled())
	st.ServerIngressMode.Set(cfg.EffectiveIngressMode())
	st.ServerIngressRules.Set(cfg.IngressRules)
	st.ServerEnableTUN.Set(cfg.EnableSystemTUN)

	wireguard.DefaultManager.ReplaceProfiles(sec.ClientProfiles)
	st.bump()
}

// EnsureNICsProbed enumerates active local IPv4 network interfaces on first WireGuard UI expansion or studio launch.
func (st *WireGuardUIState) EnsureNICsProbed() {
	if st == nil {
		return
	}
	st.nicsProbed.Do(func() {
		nics := mydesk.ListBindableNetworkInterfaces()
		st.AvailableNICs.Set(nics)
		defaultLoopback := fmt.Sprintf("127.0.0.1:%s", strings.TrimSpace(st.ServerPort.Peek()))
		if strings.TrimSpace(st.ServerEndpoint.Peek()) == defaultLoopback {
			for _, nic := range nics {
				if nic.IP != "" && nic.IP != "0.0.0.0" && nic.IP != "127.0.0.1" {
					ep := fmt.Sprintf("%s:%s", nic.IP, strings.TrimSpace(st.ServerPort.Peek()))
					st.ServerEndpoint.Set(ep)
					st.mu.Lock()
					if st.srvCfg.Endpoint == defaultLoopback || st.srvCfg.Endpoint == "" {
						st.srvCfg.Endpoint = ep
					}
					st.mu.Unlock()
					break
				}
			}
		}
	})
}

func (st *WireGuardUIState) isKnownNICIP(ip string) bool {
	if ip == "0.0.0.0" || ip == "127.0.0.1" {
		return true
	}
	for _, nic := range st.AvailableNICs.Peek() {
		if nic.IP == ip {
			return true
		}
	}
	return false
}

func (st *WireGuardUIState) bump() {
	if st == nil || st.Revision == nil {
		return
	}
	if st.app != nil {
		st.app.RunOnUI(func() {
			st.Revision.Set(st.Revision.Peek() + 1)
		})
		return
	}
	st.Revision.Set(st.Revision.Peek() + 1)
}

func (st *WireGuardUIState) persistVault() {
	if st.app != nil {
		_ = st.app.SaveVault()
	}
}

func (st *WireGuardUIState) effectiveListenIP() string {
	choice := strings.TrimSpace(st.ServerNICChoice.Peek())
	if choice == "" || choice == "0.0.0.0" {
		return "0.0.0.0"
	}
	if choice == "custom" {
		ip := strings.TrimSpace(st.ServerListenIP.Peek())
		if ip == "" {
			return "0.0.0.0"
		}
		return ip
	}
	return choice
}

func (st *WireGuardUIState) currentServerConfig() wireguard.ServerConfig {
	st.mu.Lock()
	defer st.mu.Unlock()
	cp := st.srvCfg
	cp.ListenIP = st.effectiveListenIP()
	if p, err := strconv.Atoi(strings.TrimSpace(st.ServerPort.Peek())); err == nil && p >= 0 && p <= 65535 {
		cp.ListenPort = p
	}
	cp.Endpoint = strings.TrimSpace(st.ServerEndpoint.Peek())
	if sub := strings.TrimSpace(st.ServerSubnet.Peek()); sub != "" {
		cp.SubnetCIDR = sub
	}
	cp.DNS = strings.TrimSpace(st.ServerDNS.Peek())
	if m, err := strconv.Atoi(strings.TrimSpace(st.ServerMTU.Peek())); err == nil && m >= 576 && m <= 9000 {
		cp.MTU = m
	}
	if ka, err := strconv.Atoi(strings.TrimSpace(st.ServerKeepalive.Peek())); err == nil && ka >= 0 && ka <= 3600 {
		if ka == 0 {
			cp.Keepalive = -1
		} else {
			cp.Keepalive = ka
		}
	}
	ingMode := wireguard.NormalizeIngressMode(st.ServerIngressMode.Peek(), nil)
	cp.IngressMode = ingMode
	cp.IngressRules = strings.TrimSpace(st.ServerIngressRules.Peek())
	cp.ExposeLocalServices = wireguard.BoolPtr(ingMode != wireguard.IngressModeOff)
	cp.EnableSystemTUN = st.ServerEnableTUN.Peek()
	cp.Tenants = append([]wireguard.TenantConfig(nil), st.srvCfg.Tenants...)
	st.srvCfg.ListenIP = cp.ListenIP
	st.srvCfg.ListenPort = cp.ListenPort
	st.srvCfg.Endpoint = cp.Endpoint
	st.srvCfg.SubnetCIDR = cp.SubnetCIDR
	st.srvCfg.DNS = cp.DNS
	st.srvCfg.MTU = cp.MTU
	st.srvCfg.Keepalive = cp.Keepalive
	st.srvCfg.IngressMode = cp.IngressMode
	st.srvCfg.IngressRules = cp.IngressRules
	st.srvCfg.ExposeLocalServices = cp.ExposeLocalServices
	st.srvCfg.EnableSystemTUN = cp.EnableSystemTUN
	return cp
}

func (st *WireGuardUIState) setNotice(msg string) {
	if st == nil || st.Notice == nil {
		return
	}
	if st.app != nil {
		st.app.RunOnUI(func() {
			st.Notice.Set(msg)
			st.Revision.Set(st.Revision.Peek() + 1)
		})
		return
	}
	st.Notice.Set(msg)
	st.Revision.Set(st.Revision.Peek() + 1)
}

func (st *WireGuardUIState) startServerSync() {
	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		_ = srv.Stop()
	}
	cfg := st.currentServerConfig()
	srv := wireguard.NewServer(cfg)
	if err := srv.Start(); err != nil {
		st.setNotice(err.Error())
		return
	}
	wireguard.DefaultManager.SetServer(srv)
	snap := srv.StatusSnapshot()
	st.setNotice(snap.FallbackNotice)
	if snap.FallbackReason != "" && st.app != nil {
		reason, notice := snap.FallbackReason, snap.FallbackNotice
		st.app.PostUI(func() {
			HandleWireGuardTUNFallback(st.app, reason, notice, "Server", func() {
				st.startServer()
			})
		})
	}
	st.persistVault()
}

func (st *WireGuardUIState) stopServerSync() {
	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		_ = srv.Stop()
	}
	st.setNotice("")
}

func (st *WireGuardUIState) startServer() {
	if st.app != nil && st.app.Window() != nil {
		if !st.transitioning.CompareAndSwap(false, true) {
			return
		}
		st.app.SafeGo("wireguard-server-start", func(_ context.Context) {
			defer st.transitioning.Store(false)
			st.startServerSync()
		})
		return
	}
	st.startServerSync()
}

func (st *WireGuardUIState) stopServer() {
	if st.app != nil && st.app.Window() != nil {
		if !st.transitioning.CompareAndSwap(false, true) {
			return
		}
		st.app.SafeGo("wireguard-server-stop", func(_ context.Context) {
			defer st.transitioning.Store(false)
			st.stopServerSync()
		})
		return
	}
	st.stopServerSync()
}

func (st *WireGuardUIState) toggleServer() {
	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		st.stopServer()
		return
	}
	st.startServer()
}

func (st *WireGuardUIState) applyServerBindLive() {
	st.persistVault()
	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		st.startServer()
		return
	}
	st.bump()
}

func (st *WireGuardUIState) addTenant(name string, fullTunnel bool) {
	cfg := st.currentServerConfig()
	st.mu.Lock()
	tenant, err := wireguard.NewTenantConfig(cfg, name, fullTunnel)
	if err != nil {
		st.mu.Unlock()
		st.Notice.Set(err.Error())
		st.bump()
		return
	}
	st.srvCfg.Tenants = append(st.srvCfg.Tenants, tenant)
	tenantsCopy := append([]wireguard.TenantConfig(nil), st.srvCfg.Tenants...)
	st.mu.Unlock()

	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		if err := srv.SyncTenants(tenantsCopy); err != nil {
			st.Notice.Set(err.Error())
		}
	}
	st.NewTenantName.Set("")
	st.persistVault()
	st.bump()
}

func (st *WireGuardUIState) toggleTenantEnabled(id string) {
	st.mu.Lock()
	for i := range st.srvCfg.Tenants {
		if st.srvCfg.Tenants[i].ID == id {
			st.srvCfg.Tenants[i].Enabled = !st.srvCfg.Tenants[i].Enabled
			break
		}
	}
	tenantsCopy := append([]wireguard.TenantConfig(nil), st.srvCfg.Tenants...)
	st.mu.Unlock()

	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		_ = srv.SyncTenants(tenantsCopy)
	}
	st.persistVault()
	st.bump()
}

func (st *WireGuardUIState) toggleTenantFullTunnel(id string) {
	st.mu.Lock()
	for i := range st.srvCfg.Tenants {
		if st.srvCfg.Tenants[i].ID == id {
			st.srvCfg.Tenants[i].FullTunnel = !st.srvCfg.Tenants[i].FullTunnel
			break
		}
	}
	st.mu.Unlock()
	st.persistVault()
	st.bump()
}

func (st *WireGuardUIState) deleteTenant(id string) {
	st.mu.Lock()
	kept := make([]wireguard.TenantConfig, 0, len(st.srvCfg.Tenants))
	for _, t := range st.srvCfg.Tenants {
		if t.ID != id {
			kept = append(kept, t)
		}
	}
	st.srvCfg.Tenants = kept
	tenantsCopy := append([]wireguard.TenantConfig(nil), st.srvCfg.Tenants...)
	st.mu.Unlock()

	if srv := wireguard.DefaultManager.Server(); srv != nil && srv.IsRunning() {
		_ = srv.SyncTenants(tenantsCopy)
	}
	st.persistVault()
	st.bump()
}

func (st *WireGuardUIState) regenerateServerKeys() {
	priv, pub, err := wireguard.GenerateKeyPair()
	if err != nil {
		st.Notice.Set(err.Error())
		st.bump()
		return
	}
	st.mu.Lock()
	st.srvCfg.PrivateKey = priv
	st.srvCfg.PublicKey = pub
	st.mu.Unlock()
	st.applyServerBindLive()
}

func (st *WireGuardUIState) importClientConf(name, scope, rawText string) bool {
	prof, err := wireguard.ParseClientConf(rawText)
	if err != nil {
		st.Notice.Set(err.Error())
		st.bump()
		return false
	}
	prof.ID = fmt.Sprintf("wgc-%d", time.Now().UnixNano()%1_000_000)
	if strings.TrimSpace(name) != "" {
		prof.Name = strings.TrimSpace(name)
	} else {
		prof.Name = fmt.Sprintf("wg-tunnel-%d", len(wireguard.DefaultManager.Profiles())+1)
	}
	if scope != wireguard.ScopeTUN {
		scope = wireguard.ScopeApp
	}
	prof.Scope = scope
	wireguard.DefaultManager.UpsertProfile(prof)
	st.ClientImportName.Set("")
	st.ClientImportText.Set("")
	st.Notice.Set("")
	st.persistVault()
	st.bump()
	return true
}

func (st *WireGuardUIState) buildNICChoiceOptions(app *AppState) ([]string, map[string]string) {
	nics := st.AvailableNICs.Get()
	opts := []string{"0.0.0.0", "127.0.0.1"}
	labels := map[string]string{
		"0.0.0.0":   app.T("wg.listen_all"),
		"127.0.0.1": "127.0.0.1 (Loopback)",
	}
	seen := map[string]bool{"0.0.0.0": true, "127.0.0.1": true}
	for _, nic := range nics {
		if nic.IP == "" || seen[nic.IP] {
			continue
		}
		seen[nic.IP] = true
		opts = append(opts, nic.IP)
		if nic.Name != "" && nic.Name != nic.IP {
			labels[nic.IP] = fmt.Sprintf("%s (%s)", nic.IP, nic.Name)
		} else {
			labels[nic.IP] = nic.IP
		}
	}
	opts = append(opts, "custom")
	labels["custom"] = app.T("wg.listen_custom")
	return opts, labels
}

func formatWGBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatWGHandshake(t time.Time, neverLabel string) string {
	if t.IsZero() {
		return neverLabel
	}
	d := time.Since(t)
	if d < time.Second {
		return "<1s"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh", int(d.Hours()))
}

// RenderWireGuardToolkitSection mounts the collapsible Built-in WireGuard Server & Client card inside the Toolkit panel.
func RenderWireGuardToolkitSection(app *AppState) {
	if app == nil {
		return
	}
	st := WireGuardState(app)

	RenderToolkitCollapsibleSection(
		app,
		"wireguard",
		IconShield,
		func() string { return app.T("wg.title") },
		func() bool {
			_ = st.Revision.Get()
			return IsWireGuardAnyActive()
		},
		func() {
			_ = st.Revision.Get()
			srv := wireguard.DefaultManager.Server()
			srvRunning := srv != nil && srv.IsRunning()
			lbl := app.T("wg.srv_start")
			if srvRunning {
				lbl = app.T("wg.srv_stop")
			}
			RenderToolkitServiceSwitch(lbl, srvRunning, false, func(next bool) {
				if next {
					st.startServer()
				} else {
					st.stopServer()
				}
			})
		},
		nil,
		func() {
			renderWireGuardToolkitBody(app, st)
		},
	)
}

func renderWireGuardToolkitBody(app *AppState, st *WireGuardUIState) {
	st.EnsureNICsProbed()
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		_ = st.Revision.Get()
		srv := wireguard.DefaultManager.Server()
		var srvSnap wireguard.ServerStatusSnapshot
		if srv != nil {
			srvSnap = srv.StatusSnapshot()
		} else {
			cfg := st.currentServerConfig()
			srvSnap.TotalPeers = len(cfg.Tenants)
			srvSnap.ActualPort = uint16(cfg.ListenPort)
		}
		profiles := wireguard.DefaultManager.Profiles()
		opts, labels := st.buildNICChoiceOptions(app)

		ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
			// 1. Server quick listen NIC / Custom IP + UDP Port row
			ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.SelectNamed(st.ServerNICChoice, opts, func(v string) string {
					if l, ok := labels[v]; ok {
						return l
					}
					return v
				}).OnChange(func() {
					choice := st.ServerNICChoice.Peek()
					if choice != "custom" {
						st.ServerListenIP.Set(choice)
						st.applyServerBindLive()
					}
				}).Style(s.Grow(1), s.MinWidth(0))

				ui.TextInput(st.ServerPort).
					Placeholder("51820").
					OnChange(func() { st.applyServerBindLive() }).
					Style(s.Font("monospace"), s.Width(68))

				GhostIconButton(IconRefresh, app.T("wg.refresh_status"), false, func() {
					st.AvailableNICs.Set(mydesk.ListBindableNetworkInterfaces())
					st.bump()
				})
			})

			if st.ServerNICChoice.Get() == "custom" {
				ui.TextInput(st.ServerListenIP).
					Placeholder(app.T("wg.custom_ip_ph")).
					OnChange(func() { st.applyServerBindLive() }).
					Style(s.Font("monospace"), s.Width(s.Fill))
			}

			// 2. Server live status + Quick Add Tenant + Open Studio
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
				statusCol := s.Palette.TextMuted
				statusTxt := app.T("wg.status_stopped")
				if srvSnap.Running {
					statusCol = s.Palette.Success
					statusTxt = fmt.Sprintf("%s (UDP %s:%d)", app.T("wg.status_running"), st.effectiveListenIP(), srvSnap.ActualPort)
				}
				ui.Text(statusTxt).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(statusCol), s.SingleLine(true))
				ui.Text(st.ServerSubnet.Get()).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			})

			ui.Text(fmt.Sprintf(
				app.T("wg.srv_summary_fmt"),
				srvSnap.OnlinePeers,
				srvSnap.TotalPeers,
				formatWGBytes(srvSnap.TotalTxBytes),
				formatWGBytes(srvSnap.TotalRxBytes),
			)).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))

			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("wg.quick_add_tenant"), app.TP("wg.quick_add_tenant"), false, func() {
					st.addTenant("", false)
					st.ActiveTab.Set("server")
					st.StudioOpen.Set(true)
				})
				GhostPillButton(app.T("wg.open_studio"), app.TP("wg.open_studio"), true, func() {
					st.StudioOpen.Set(true)
				})
			})

			// 3. Built-in Client Tunnels & Bastion quick controls
			ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Background(s.Palette.Border))
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("wg.cli_section")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold))
				GhostPillButton(app.T("wg.cli_new_import"), app.TP("wg.cli_new_import"), false, func() {
					st.ActiveTab.Set("client")
					st.StudioOpen.Set(true)
				})
			})

			for _, p := range profiles {
				prof := p
				cs := wireguard.DefaultManager.Status(prof.ID)
				ui.Row().Style(
					s.Gap(5),
					s.Align(s.Center),
					s.Width(s.Fill),
					s.Padding(4, 6),
					s.Radius(4),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					cDot := s.Palette.TextMuted
					if cs.Running {
						cDot = s.Palette.Success
					}
					ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(cDot))
					ui.Text(prof.Name).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.SingleLine(true), s.Grow(1), s.MinWidth(0))

					scopeLbl := app.T("wg.scope_app_short")
					if prof.Scope == wireguard.ScopeTUN {
						scopeLbl = app.T("wg.scope_tun_short")
					}
					GhostPillButton(scopeLbl, app.T("wg.scope_app")+" / "+app.T("wg.scope_tun"), prof.Scope == wireguard.ScopeTUN, func() {
						next := prof
						if next.Scope == wireguard.ScopeTUN {
							next.Scope = wireguard.ScopeApp
						} else {
							next.Scope = wireguard.ScopeTUN
						}
						wasRunning := cs.Running
						if wasRunning {
							_ = wireguard.DefaultManager.StopProfile(prof.ID)
						}
						wireguard.DefaultManager.UpsertProfile(next)
						st.persistVault()
						if wasRunning {
							app.SafeGo("wireguard-client-restart", func(parentCtx context.Context) {
								ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
								defer cancel()
								if tun, err := wireguard.DefaultManager.EnsureStarted(ctx, next.ID); err != nil {
									app.PostUI(func() { st.Notice.Set(err.Error()); st.bump() })
								} else if status := tun.Status(); status.FallbackNotice != "" {
									app.PostUI(func() {
										st.Notice.Set(status.FallbackNotice)
										if status.FallbackReason != "" {
											pID := next.ID
											HandleWireGuardTUNFallback(app, status.FallbackReason, status.FallbackNotice, next.Name, func() {
												app.SafeGo("wg-retry-tun", func(pCtx context.Context) {
													_ = wireguard.DefaultManager.StopProfile(pID)
													rCtx, rCancel := context.WithTimeout(pCtx, 10*time.Second)
													defer rCancel()
													_, _ = wireguard.DefaultManager.EnsureStarted(rCtx, pID)
													app.PostUI(func() { st.bump() })
												})
											})
										}
										st.bump()
									})
								} else {
									app.PostUI(func() { st.bump() })
								}
							})
						}
						st.bump()
					})

					toggleLbl := app.T("wg.cli_connect")
					if cs.Running {
						toggleLbl = app.T("wg.cli_disconnect")
					}
					GhostPillButton(toggleLbl, prof.Endpoint, cs.Running, func() {
						if cs.Running {
							_ = wireguard.DefaultManager.StopProfile(prof.ID)
							st.bump()
						} else {
							app.SafeGo("wireguard-client-start", func(parentCtx context.Context) {
								ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
								defer cancel()
								tun, err := wireguard.DefaultManager.EnsureStarted(ctx, prof.ID)
								app.PostUI(func() {
									if err != nil {
										st.Notice.Set(err.Error())
									} else if status := tun.Status(); status.FallbackNotice != "" {
										st.Notice.Set(status.FallbackNotice)
										if status.FallbackReason != "" {
											pID := prof.ID
											HandleWireGuardTUNFallback(app, status.FallbackReason, status.FallbackNotice, prof.Name, func() {
												app.SafeGo("wg-retry-tun", func(pCtx context.Context) {
													_ = wireguard.DefaultManager.StopProfile(pID)
													rCtx, rCancel := context.WithTimeout(pCtx, 10*time.Second)
													defer rCancel()
													_, _ = wireguard.DefaultManager.EnsureStarted(rCtx, pID)
													app.PostUI(func() { st.bump() })
												})
											})
										}
									} else {
										st.Notice.Set("")
									}
									st.bump()
								})
							})
						}
					})
				})
			}

			if note := strings.TrimSpace(st.Notice.Get()); note != "" {
				ui.Text(note).Style(s.FontSize(10), s.TextColor(s.Palette.Warning))
			}
		})
	})
}

// RenderWireGuardBastionPicker renders quick-picker pills in the connection dialog proxy section
// to fill wg://<id> cleanly.
func RenderWireGuardBastionPicker(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil {
		return
	}
	st := WireGuardState(app)
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		_ = st.Revision.Get()
		profiles := wireguard.DefaultManager.Profiles()
		ui.Column().Style(
			s.Gap(4),
			s.Width(s.Fill),
			s.Padding(6, 8),
			s.Radius(4),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Background(s.Palette.Surface),
		).Children(func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("wg.picker_label")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				GhostPillButton(app.T("wg.cli_new_import"), app.TP("wg.cli_new_import"), false, func() {
					st.ActiveTab.Set("client")
					st.StudioOpen.Set(true)
				})
			})
			if len(profiles) == 0 {
				ui.Text(app.T("wg.picker_empty")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
				return
			}
			curWG := strings.TrimSpace(d.RouteWGProfileID.Get())
			isDirect := d.RouteMode.Get() != RouteModeWireGuard || curWG == ""
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("route.wg_none_direct"), app.TP("route.clear_tip"), isDirect, func() {
					d.ClearNetworkRoute()
				})
				for _, p := range profiles {
					prof := p
					uri := "wg://" + prof.ID
					selected := d.RouteMode.Get() == RouteModeWireGuard &&
						(strings.EqualFold(curWG, prof.ID) || strings.EqualFold(curWG, prof.Name))
					GhostPillButton(prof.Name+" ("+uri+")", app.TP("route.wg_toggle_tip"), selected, func() {
						d.ToggleWireGuardRoute(prof.ID)
					})
				}
			})
		})
	})
}

// RenderWireGuardStudioModal renders the full 3-tab WireGuard Multi-Tenant & Mesh Studio modal.
func RenderWireGuardStudioModal(app *AppState) {
	if app == nil {
		return
	}
	st := WireGuardState(app)

	ui.DialogBase(st.StudioOpen, func(backdrop, panel ui.Element) {
		st.EnsureNICsProbed()
		MountAdaptiveAutoRefresh(nil, 3*time.Second, 1500*time.Millisecond, func() bool {
			return st.StudioOpen != nil && st.StudioOpen.Peek() &&
				st.ActiveTab != nil && st.ActiveTab.Peek() == "status"
		}, func() {
			st.bump()
		})
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "wg.title", 900, 620)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					// Studio Header (unified with Maximize + InfoHelpPopover + Close)
					RenderUnifiedStudioHeader(app, IconShield, "wg.title", "wg.subtitle", func() {
						SecondaryButtonSM(app.T("wg.refresh_status"), func() {
							st.AvailableNICs.Set(mydesk.ListBindableNetworkInterfaces())
							st.bump()
						})
					}, func() {
						st.StudioOpen.Set(false)
					})

					// 3-Tab Switcher (unified primary tab bar)
					RenderSignalSegmentedTabBar(app, st.ActiveTab, []UnifiedStudioTabItem{
						{ID: "server", Key: "wg.tab_server"},
						{ID: "status", Key: "wg.tab_status"},
						{ID: "client", Key: "wg.tab_client"},
					})

					ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
						ui.Dynamic(func() {
							_ = st.Revision.Get()
							switch st.ActiveTab.Get() {
							case "status":
								renderWireGuardStatusTab(app, st)
							case "client":
								renderWireGuardClientTab(app, st)
							default:
								renderWireGuardServerTab(app, st)
							}
						})
					})

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Text(strings.TrimSpace(st.Notice.Get())).Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
						SecondaryButton(app.T("wg.close"), func() {
							st.StudioOpen.Set(false)
						})
					})
				})
			})
		})
	})

	// Secondary Modal for Viewing & Copying `.conf` Text
	ui.DialogBase(st.ConfigModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(20), s.Background(StudioModalBackdropColor()))
		ApplyCompactDialogPanelStyle(panel, 640)
		panel.Style(s.Height(460)).Children(func() {
			ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Icon(IconFile).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
						ui.Text(func() string { return st.ConfigModalTitle.Get() }).Style(s.FontSize(13.5), s.FontWeight(s.Semibold))
					})
					GhostIconButton(IconClose, app.TP("wg.close"), false, func() {
						st.ConfigModalOpen.Set(false)
					})
				})
				ui.TextArea(st.ConfigModalText).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.Grow(1), s.MinHeight(0))
				ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					SecondaryButton(func() string { return app.T("wg.close") }, func() {
						st.ConfigModalOpen.Set(false)
					})
					ui.PrimaryButton(func() string { return app.T("wg.copy_conf") }).OnClick(func() {
						app.CopyTextToClipboard(st.ConfigModalText.Peek())
						st.Notice.Set(app.TP("wg.copied_toast"))
						st.bump()
					})
				})
			})
		})
	})
}

func renderWireGuardServerTab(app *AppState, st *WireGuardUIState) {
	cfg := st.currentServerConfig()
	opts, labels := st.buildNICChoiceOptions(app)
	srv := wireguard.DefaultManager.Server()
	srvRunning := srv != nil && srv.IsRunning()

	ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(
			s.Gap(8),
			s.Padding(10, 12),
			s.Radius(6),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Background(s.Palette.Surface),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				flexField(app.T("wg.srv_listen_ip"), func() {
					ui.SelectNamed(st.ServerNICChoice, opts, func(v string) string {
						if l, ok := labels[v]; ok {
							return l
						}
						return v
					}).OnChange(func() {
						choice := st.ServerNICChoice.Peek()
						if choice != "custom" {
							st.ServerListenIP.Set(choice)
							st.applyServerBindLive()
						}
					}).Style(s.Width(s.Fill))
				})
				flexField(app.T("wg.srv_port"), func() {
					ui.TextInput(st.ServerPort).
						Placeholder("51820").
						OnChange(func() { st.applyServerBindLive() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
				flexField(app.T("wg.srv_subnet"), func() {
					ui.TextInput(st.ServerSubnet).
						Placeholder("10.66.66.1/24").
						OnChange(func() { st.applyServerBindLive() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
			})

			if st.ServerNICChoice.Get() == "custom" {
				ui.TextInput(st.ServerListenIP).
					Placeholder(app.T("wg.custom_ip_ph")).
					OnChange(func() { st.applyServerBindLive() }).
					Style(s.Font("monospace"), s.Width(s.Fill))
			}

			ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				flexField(app.T("wg.srv_endpoint"), func() {
					ui.TextInput(st.ServerEndpoint).
						Placeholder("vpn.example.com:51820").
						OnChange(func() { st.persistVault() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
				flexField(app.T("wg.srv_dns"), func() {
					ui.TextInput(st.ServerDNS).
						Placeholder("1.1.1.1, 8.8.8.8").
						OnChange(func() { st.persistVault() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
				flexField(app.T("wg.srv_mtu"), func() {
					ui.TextInput(st.ServerMTU).
						Placeholder("1420").
						OnChange(func() { st.applyServerBindLive() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
				flexField(app.T("wg.keepalive_lbl"), func() {
					ui.TextInput(st.ServerKeepalive).
						Placeholder("25").
						OnChange(func() { st.persistVault() }).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
			})

			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("wg.srv_pubkey")+": "+cfg.PublicKey).
					Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Grow(1), s.SingleLine(true))
				ChipButton(app.T("wg.srv_regen_keys"), app.TP("wg.srv_regen_keys"), false, func() {
					st.regenerateServerKeys()
				})
				ChipButton(app.T("wg.view_conf")+" (wg0.conf)", "wg0.conf", false, func() {
					st.ConfigModalTitle.Set("wg0-server.conf")
					st.ConfigModalText.Set(wireguard.RenderServerConf(cfg))
					st.ConfigModalOpen.Set(true)
				})
				ui.Checkbox(st.ServerEnableTUN, app.T("wg.srv_enable_tun")).OnChange(func() {
					st.applyServerBindLive()
				})
				lbl := app.T("wg.srv_start")
				if srvRunning {
					lbl = app.T("wg.srv_stop")
				}
				ui.PrimaryButton(lbl).OnClick(func() { st.toggleServer() })
			})
			if !st.ServerEnableTUN.Get() {
				RenderWireGuardIngressPolicyCard(app, st, st.ServerIngressMode, st.ServerIngressRules, true, func(mode, rules string) {
					if mode == wireguard.IngressModeCustom && rules != "" {
						if _, err := wireguard.ParseIngressRules(rules); err != nil {
							st.Notice.Set(err.Error())
							st.bump()
							return
						}
					}
					st.Notice.Set("")
					st.ServerIngressMode.Set(mode)
					st.ServerIngressRules.Set(rules)
					_ = st.currentServerConfig()
					if liveSrv := wireguard.DefaultManager.Server(); liveSrv != nil && liveSrv.IsRunning() {
						if err := liveSrv.UpdateIngressPolicy(mode, rules); err != nil {
							st.Notice.Set(err.Error())
						}
					}
					st.persistVault()
					st.bump()
				})
			}
		})

		// Multi-Tenant Creation Bar
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.TextInput(st.NewTenantName).Placeholder(app.T("wg.tenant_name_ph")).Style(s.Grow(1))
			ui.Checkbox(st.NewTenantFullTunnel, app.T("wg.tenant_full"))
			SecondaryButton(app.T("wg.quick_add_tenant"), func() {
				st.addTenant(st.NewTenantName.Peek(), st.NewTenantFullTunnel.Peek())
			})
		})

		// Multi-Tenant List
		if len(cfg.Tenants) == 0 {
			RenderEmptyState(IconPeers, app.T("wg.empty_peers_title"), app.T("wg.empty_peers_hint"), nil)
		}
		for _, t := range cfg.Tenants {
			tenant := t
			ui.Row().Style(
				s.Gap(6),
				s.Align(s.Center),
				s.Wrap(true),
				s.Width(s.Fill),
				s.Padding(7, 10),
				s.Radius(5),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				dotCol := s.Palette.Success
				if !tenant.Enabled {
					dotCol = s.Palette.TextMuted
				}
				ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(dotCol))
				ui.Text(tenant.Name).Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
				ui.Text(tenant.Address).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Grow(1))

				modeLbl := app.T("wg.tenant_split")
				if tenant.FullTunnel {
					modeLbl = app.T("wg.tenant_full")
				}
				GhostPillButton(modeLbl, app.T("wg.tenant_split")+" / "+app.T("wg.tenant_full"), tenant.FullTunnel, func() {
					st.toggleTenantFullTunnel(tenant.ID)
				})

				toggleLbl := app.T("wg.tenant_disable")
				if !tenant.Enabled {
					toggleLbl = app.T("wg.tenant_enable")
				}
				GhostPillButton(toggleLbl, toggleLbl, tenant.Enabled, func() {
					st.toggleTenantEnabled(tenant.ID)
				})

				GhostPillButton(app.T("wg.copy_conf"), app.TP("wg.copy_conf"), false, func() {
					app.CopyTextToClipboard(wireguard.RenderTenantClientConf(cfg, tenant))
					st.Notice.Set(tenant.Name + ".conf: " + app.TP("wg.copied_toast"))
					st.bump()
				})
				GhostPillButton(app.T("wg.view_conf"), app.TP("wg.view_conf"), false, func() {
					st.ConfigModalTitle.Set(tenant.Name + ".conf")
					st.ConfigModalText.Set(wireguard.RenderTenantClientConf(cfg, tenant))
					st.ConfigModalOpen.Set(true)
				})
				GhostPillButton(app.T("wg.export_conf"), app.TP("wg.export_conf"), false, func() {
					outDir := os.TempDir()
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						dl := filepath.Join(home, "Downloads")
						if fi, sErr := os.Stat(dl); sErr == nil && fi.IsDir() {
							outDir = dl
						}
					}
					outPath := filepath.Join(outDir, tenant.Name+".conf")
					if err := os.WriteFile(outPath, []byte(wireguard.RenderTenantClientConf(cfg, tenant)), 0o600); err != nil {
						st.Notice.Set(err.Error())
					} else {
						st.Notice.Set(outPath)
					}
					st.bump()
				})
				GhostPillButton(app.T("wg.import_to_client"), app.TP("wg.import_to_client"), false, func() {
					conf := wireguard.RenderTenantClientConf(cfg, tenant)
					st.importClientConf(tenant.Name, wireguard.ScopeApp, conf)
					st.ActiveTab.Set("client")
				})
				GhostPillButton(app.T("wg.tenant_delete"), app.TP("wg.tenant_delete"), false, func() {
					st.deleteTenant(tenant.ID)
				})
			})
		}
	})
}

func renderWireGuardStatusTab(app *AppState, st *WireGuardUIState) {
	srv := wireguard.DefaultManager.Server()
	var snap wireguard.ServerStatusSnapshot
	if srv != nil {
		snap = srv.StatusSnapshot()
	} else {
		cfg := st.currentServerConfig()
		snap.TotalPeers = len(cfg.Tenants)
		for _, t := range cfg.Tenants {
			snap.Peers = append(snap.Peers, wireguard.PeerTelemetry{
				ID:        t.ID,
				Name:      t.Name,
				PublicKey: t.PublicKey,
				Address:   t.Address,
				Enabled:   t.Enabled,
			})
		}
	}

	ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(
			s.Gap(8),
			s.Width(s.Fill),
			s.Padding(6, 10),
			s.Radius(4),
			s.Background(s.Palette.Surface),
		).Children(func() {
			ui.Text(app.T("wg.col_tenant")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.Grow(1))
			ui.Text(app.T("wg.col_vip")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.Width(120))
			ui.Text(app.T("wg.col_endpoint")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.Width(150))
			ui.Text(app.T("wg.col_handshake")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.Width(90))
			ui.Text(app.T("wg.col_traffic")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.Width(140))
			ui.Box().Style(s.Width(76))
		})
		for _, p := range snap.Peers {
			peer := p
			ui.Row().Style(
				s.Gap(8),
				s.Align(s.Center),
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Radius(4),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				badge := app.T("wg.status_idle")
				col := s.Palette.TextMuted
				if !peer.Enabled {
					badge = app.T("wg.status_disabled")
				} else if peer.Online {
					badge = app.T("wg.status_online")
					col = s.Palette.Success
				}
				ui.Text("["+badge+"] "+peer.Name).Style(s.FontSize(11), s.FontWeight(s.Medium), s.TextColor(col), s.Grow(1))
				ui.Text(peer.Address).Style(s.Font("monospace"), s.FontSize(10.5), s.Width(120))
				ep := peer.Endpoint
				if ep == "" {
					ep = "-"
				}
				ui.Text(ep).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(150))
				ui.Text(formatWGHandshake(peer.LastHandshake, app.T("wg.never"))).Style(s.Font("monospace"), s.FontSize(10.5), s.Width(90))
				ui.Text(formatWGBytes(peer.TxBytes)+" / "+formatWGBytes(peer.RxBytes)).Style(s.Font("monospace"), s.FontSize(10.5), s.Width(140))
				GhostPillButton(app.T("wg.tenant_kick"), app.TP("wg.tenant_kick"), false, func() {
					st.toggleTenantEnabled(peer.ID)
				})
			})
		}
	})
}

func renderWireGuardClientTab(app *AppState, st *WireGuardUIState) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(
			s.Gap(8),
			s.Padding(10, 12),
			s.Radius(6),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Background(s.Palette.Surface),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.ClientImportName).Placeholder(app.T("wg.cli_name_ph")).Style(s.Grow(1))
				ui.SelectNamed(st.ClientImportScope, []string{wireguard.ScopeApp, wireguard.ScopeTUN}, func(v string) string {
					if v == wireguard.ScopeTUN {
						return app.T("wg.scope_tun")
					}
					return app.T("wg.scope_app")
				}).Style(s.Width(280))
			})
			ui.TextArea(st.ClientImportText).
				Placeholder(app.T("wg.cli_conf_ph")).
				Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.Height(130))
			ui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
				ui.PrimaryButton(app.T("wg.save_import")).OnClick(func() {
					st.importClientConf(st.ClientImportName.Peek(), st.ClientImportScope.Peek(), st.ClientImportText.Peek())
				})
			})
		})

		editID := st.EditingClientID.Get()
		for _, p := range wireguard.DefaultManager.Profiles() {
			prof := p
			cs := wireguard.DefaultManager.Status(prof.ID)
			isEditing := editID == prof.ID
			ui.Column().Style(
				s.Gap(6),
				s.Width(s.Fill),
				s.Padding(7, 10),
				s.Radius(5),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					dotCol := s.Palette.TextMuted
					if cs.Running {
						dotCol = s.Palette.Success
					}
					ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(dotCol))
					ui.Text(fmt.Sprintf("%s · %s -> %s (wg://%s)", prof.Name, prof.InterfaceAddress, prof.Endpoint, prof.ID)).
						Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(1), s.SingleLine(true))
					ui.Text(formatWGHandshake(cs.LastHandshake, app.T("wg.never"))+" · "+formatWGBytes(cs.TxBytes)+"/"+formatWGBytes(cs.RxBytes)).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))

					scopeLbl := app.T("wg.scope_app_short")
					scopeActive := false
					if prof.Scope == wireguard.ScopeTUN {
						if cs.Running && cs.EffectiveMode != wireguard.ScopeTUN {
							scopeLbl = app.T("wg.scope_tun_pending")
						} else {
							scopeLbl = app.T("wg.scope_tun_short")
							scopeActive = true
						}
					}
					GhostPillButton(scopeLbl, app.T("wg.scope_app")+" / "+app.T("wg.scope_tun"), scopeActive, func() {
						next := prof
						if next.Scope == wireguard.ScopeTUN {
							next.Scope = wireguard.ScopeApp
						} else {
							next.Scope = wireguard.ScopeTUN
						}
						wireguard.DefaultManager.UpsertProfile(next)
						st.persistVault()
						if cs.Running {
							app.SafeGo("wireguard-studio-scope-switch", func(parentCtx context.Context) {
								_ = wireguard.DefaultManager.StopProfile(next.ID)
								ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
								defer cancel()
								tun, err := wireguard.DefaultManager.EnsureStarted(ctx, next.ID)
								app.PostUI(func() {
									if err != nil {
										st.Notice.Set(err.Error())
									} else if status := tun.Status(); status.FallbackNotice != "" {
										st.Notice.Set(status.FallbackNotice)
										if status.FallbackReason != "" {
											pID := next.ID
											HandleWireGuardTUNFallback(app, status.FallbackReason, status.FallbackNotice, next.Name, func() {
												app.SafeGo("wg-retry-tun", func(pCtx context.Context) {
													_ = wireguard.DefaultManager.StopProfile(pID)
													rCtx, rCancel := context.WithTimeout(pCtx, 10*time.Second)
													defer rCancel()
													_, _ = wireguard.DefaultManager.EnsureStarted(rCtx, pID)
													app.PostUI(func() { st.bump() })
												})
											})
										}
									} else {
										st.Notice.Set("")
									}
									st.bump()
								})
							})
						} else {
							st.bump()
						}
					})

					GhostPillButton(app.T("wg.cli_edit_params"), app.TP("wg.cli_edit_params"), isEditing, func() {
						if isEditing {
							st.EditingClientID.Set("")
						} else {
							st.EditCliEndpoint.Set(prof.Endpoint)
							st.EditCliAllowedIPs.Set(prof.AllowedIPs)
							st.EditCliDNS.Set(prof.DNS)
							mtu := prof.MTU
							if mtu <= 0 {
								mtu = wireguard.DefaultMTU
							}
							st.EditCliMTU.Set(strconv.Itoa(mtu))
							ka := prof.PersistentKeepalive
							if ka < 0 {
								ka = 0
							}
							st.EditCliKeepalive.Set(strconv.Itoa(ka))
							st.EditCliExposeLocal.Set(prof.ExposeLocalServicesEnabled())
							st.EditCliIngressMode.Set(prof.EffectiveIngressMode())
							st.EditCliIngressRules.Set(prof.IngressRules)
							st.EditingClientID.Set(prof.ID)
						}
						st.bump()
					})

					GhostPillButton(app.T("wg.use_as_bastion"), "wg://"+prof.ID, false, func() {
						app.OpenNewConnectionDialog()
						if app.DraftState != nil {
							app.DraftState.SetWireGuardRoute(prof.ID)
						}
						st.StudioOpen.Set(false)
					})

					toggleLbl := app.T("wg.cli_connect")
					if cs.Running {
						toggleLbl = app.T("wg.cli_disconnect")
					}
					GhostPillButton(toggleLbl, prof.Endpoint, cs.Running, func() {
						if cs.Running {
							_ = wireguard.DefaultManager.StopProfile(prof.ID)
							st.bump()
						} else {
							app.SafeGo("wireguard-bastion-start", func(parentCtx context.Context) {
								ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
								defer cancel()
								tun, err := wireguard.DefaultManager.EnsureStarted(ctx, prof.ID)
								app.PostUI(func() {
									if err != nil {
										st.Notice.Set(err.Error())
									} else if status := tun.Status(); status.FallbackNotice != "" {
										st.Notice.Set(status.FallbackNotice)
										if status.FallbackReason != "" {
											pID := prof.ID
											HandleWireGuardTUNFallback(app, status.FallbackReason, status.FallbackNotice, prof.Name, func() {
												app.SafeGo("wg-retry-tun", func(pCtx context.Context) {
													_ = wireguard.DefaultManager.StopProfile(pID)
													rCtx, rCancel := context.WithTimeout(pCtx, 10*time.Second)
													defer rCancel()
													_, _ = wireguard.DefaultManager.EnsureStarted(rCtx, pID)
													app.PostUI(func() { st.bump() })
												})
											})
										}
									} else {
										st.Notice.Set("")
									}
									st.bump()
								})
							})
						}
					})

					GhostPillButton(app.T("wg.tenant_delete"), app.TP("wg.tenant_delete"), false, func() {
						if st.EditingClientID.Peek() == prof.ID {
							st.EditingClientID.Set("")
						}
						wireguard.DefaultManager.RemoveProfile(prof.ID)
						st.persistVault()
						st.bump()
					})
				})

				if isEditing {
					ui.Column().Style(
						s.Gap(6), s.Width(s.Fill), s.Padding(8, 10), s.Radius(5),
						s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					).Children(func() {
						paramField := func(lbl string, w float32, child func()) {
							ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(w)).Children(func() {
								ui.Text(lbl).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								child()
							})
						}
						ui.Row().Style(s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							paramField(app.T("wg.cli_endpoint_lbl"), 170, func() {
								ui.TextInput(st.EditCliEndpoint).Placeholder("host:51820").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							paramField(app.T("wg.cli_allowed_ips_lbl"), 190, func() {
								ui.TextInput(st.EditCliAllowedIPs).Placeholder("10.66.66.0/24").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							paramField(app.T("wg.srv_dns"), 150, func() {
								ui.TextInput(st.EditCliDNS).Placeholder("1.1.1.1, 8.8.8.8").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							paramField(app.T("wg.srv_mtu"), 84, func() {
								ui.TextInput(st.EditCliMTU).Placeholder("1420").Style(s.Font("monospace"), s.Width(s.Fill))
							})
							paramField(app.T("wg.keepalive_lbl"), 110, func() {
								ui.TextInput(st.EditCliKeepalive).Placeholder("25").Style(s.Font("monospace"), s.Width(s.Fill))
							})
						})
						if prof.Scope != wireguard.ScopeTUN {
							RenderWireGuardIngressPolicyCard(app, st, st.EditCliIngressMode, st.EditCliIngressRules, false, nil)
						}
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.End), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.PrimaryButton(app.T("wg.cli_save_params")).OnClick(func() {
								ingMode := wireguard.NormalizeIngressMode(st.EditCliIngressMode.Peek(), nil)
								ingRules := strings.TrimSpace(st.EditCliIngressRules.Peek())
								if ingMode == wireguard.IngressModeCustom && ingRules != "" {
									if _, err := wireguard.ParseIngressRules(ingRules); err != nil {
										st.Notice.Set(err.Error())
										st.bump()
										return
									}
								}
								next := prof
								if ep := strings.TrimSpace(st.EditCliEndpoint.Peek()); ep != "" {
									next.Endpoint = ep
								}
								if aips := strings.TrimSpace(st.EditCliAllowedIPs.Peek()); aips != "" {
									next.AllowedIPs = aips
								}
								next.DNS = strings.TrimSpace(st.EditCliDNS.Peek())
								if m, err := strconv.Atoi(strings.TrimSpace(st.EditCliMTU.Peek())); err == nil && m >= 576 && m <= 9000 {
									next.MTU = m
								}
								if ka, err := strconv.Atoi(strings.TrimSpace(st.EditCliKeepalive.Peek())); err == nil && ka >= 0 && ka <= 3600 {
									next.PersistentKeepalive = ka
								}
								next.IngressMode = ingMode
								next.IngressRules = ingRules
								next.ExposeLocalServices = wireguard.BoolPtr(ingMode != wireguard.IngressModeOff)
								st.EditCliExposeLocal.Set(ingMode != wireguard.IngressModeOff)
								wireguard.DefaultManager.UpsertProfile(next)
								st.Notice.Set("")
								st.persistVault()
								st.EditingClientID.Set("")
								if wireguard.DefaultManager.Status(next.ID).Running {
									pID := next.ID
									app.SafeGo("wg-apply-client-params", func(parentCtx context.Context) {
										_ = wireguard.DefaultManager.StopProfile(pID)
										ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
										defer cancel()
										_, _ = wireguard.DefaultManager.EnsureStarted(ctx, pID)
										app.PostUI(func() { st.bump() })
									})
								} else {
									st.bump()
								}
							})
						})
					})
				}
			})
		}
	})
}
