// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file modular_profile.go
 * @brief Dynamic feature, dock-slot, protocol-driver, command-palette, and studio-tab orchestration
 *        allowing the production workbench engine to power both the full 16-module myterm suite
 *        and lightweight subset or custom-module desktop tools with zero unused chrome.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	command "github.com/scriptk1d/nothing/palette"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/keepass"
	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/rsync"
	"myterm/pkg/vault"
	terminal "myterm/pkg/vtterm"
)

// TabKindCustom identifies a center workspace tab contributed by a modular studio or external wb.Module.
const TabKindCustom TabKind = "custom"

// FeatureID uniquely identifies one of the 16 composable domain modules in the workbench runtime.
type FeatureID string

const (
	FeatTerm       FeatureID = "term"
	FeatQuickCmd   FeatureID = "quickcmd"
	FeatRemote     FeatureID = "remote"
	FeatMyDesk     FeatureID = "mydesk"
	FeatFiler      FeatureID = "filer"
	FeatNetTopo    FeatureID = "nettopo"
	FeatS3Cloud    FeatureID = "s3cloud"
	FeatKVM        FeatureID = "kvm"
	FeatPVE        FeatureID = "pve"
	FeatVSphere    FeatureID = "vsphere"
	FeatK8s        FeatureID = "k8s"
	FeatIPMI       FeatureID = "ipmi"
	FeatADB        FeatureID = "adb"
	FeatHDC        FeatureID = "hdc"
	FeatWireGuard  FeatureID = "wireguard"
	FeatCryptoLab  FeatureID = "cryptolab"
	FeatSerialPkt  FeatureID = "serialpkt"
	FeatTunnels    FeatureID = "tunnels"
	FeatOpsMon     FeatureID = "opsmon"
	FeatAutomation FeatureID = "automation"
	FeatKeePass    FeatureID = "keepass"
	FeatEditor     FeatureID = "editor"
)

// AllFeatureIDs returns all 16 built-in workbench features in canonical registration order.
func AllFeatureIDs() []FeatureID {
	return []FeatureID{
		FeatTerm,
		FeatQuickCmd,
		FeatRemote,
		FeatMyDesk,
		FeatFiler,
		FeatNetTopo,
		FeatS3Cloud,
		FeatKVM,
		FeatPVE,
		FeatVSphere,
		FeatK8s,
		FeatIPMI,
		FeatADB,
		FeatHDC,
		FeatWireGuard,
		FeatCryptoLab,
		FeatSerialPkt,
		FeatTunnels,
		FeatOpsMon,
		FeatAutomation,
		FeatKeePass,
		FeatEditor,
	}
}

// CustomPanelExtension mounts an external wb.Module panel directly into the 5-zone dock.
type CustomPanelExtension struct {
	ID          PanelID
	ModuleID    string
	Title       func() string
	DefaultZone DockZone
	DefaultOpen bool
	Render      func()
}

// CustomLauncherExtension mounts an external wb.Module launcher into Welcome Hub and Tools menu.
type CustomLauncherExtension struct {
	ID            string
	ModuleID      string
	Title         func() string
	Description   func() string
	Badge         string
	AccentHex     string
	ShortcutLabel string
	OnLaunch      func()
}

// CustomCommandExtension mounts an external wb.Module command into Command Palette and hotkeys.
type CustomCommandExtension struct {
	ID            string
	ModuleID      string
	Title         func() string
	ShortcutMod   ui.Modifiers
	ShortcutKey   ui.Key
	ShortcutLabel string
	Run           func()
}

// CustomStatusExtension mounts an external wb.Module widget onto the bottom status bar.
type CustomStatusExtension struct {
	ID         string
	ModuleID   string
	AlignRight bool
	Text       func() string
	OnClick    func()
}

// ModularProfile configures which features, panels, protocol drivers, brand titles,
// isolated vault paths, and custom extension hooks are mounted in an AppState instance.
type ModularProfile struct {
	AppID              string
	BrandName          string
	Version            string
	VaultPath          string
	EphemeralVault     bool
	MasterPassword     string
	DefaultLocale      string
	DefaultTheme       string
	InitialZoomPct     int
	Features           map[FeatureID]bool
	PanelZoneOverrides map[PanelID]DockZone
	InitialDockOpen    map[string]bool // keys: "left", "right", "bottom"
	CustomPanels       []CustomPanelExtension
	CustomLaunchers    []CustomLauncherExtension
	CustomCommands     []CustomCommandExtension
	CustomStatusItems  []CustomStatusExtension
	SharedSignals      *SharedKernelSignals
}

// SharedKernelSignals allows pkg/wb.Kernel to inject its pre-allocated core UI signals
// directly into AppState so pointers captured during module registration stay identical.
type SharedKernelSignals struct {
	Locale            *ui.Signal[string]
	TerminalThemeName *ui.Signal[string]
	UITheme           *ui.Signal[*ui.Theme]
	StatusBanner      *ui.Signal[string]
	LeftDockOpen      *ui.Signal[bool]
	RightDockOpen     *ui.Signal[bool]
	BottomDockOpen    *ui.Signal[bool]
	ActiveTabID       *ui.Signal[string]
}

// HasAllBuiltinFeatures reports whether all 16 built-in FeatureIDs are enabled in prof.
func (p *ModularProfile) HasAllBuiltinFeatures() bool {
	if p == nil {
		return true
	}
	for _, f := range AllFeatureIDs() {
		if !p.Features[f] {
			return false
		}
	}
	return true
}

// NewModularAppState initializes the full production AppState tailored strictly to prof.
func NewModularAppState(prof ModularProfile) *AppState {
	cp := prof
	if cp.Features != nil {
		fMap := make(map[FeatureID]bool, len(cp.Features))
		for k, v := range cp.Features {
			fMap[k] = v
		}
		cp.Features = fMap
	}
	if cp.PanelZoneOverrides != nil {
		zMap := make(map[PanelID]DockZone, len(cp.PanelZoneOverrides))
		for k, v := range cp.PanelZoneOverrides {
			zMap[k] = v
		}
		cp.PanelZoneOverrides = zMap
	}
	if cp.InitialDockOpen != nil {
		dMap := make(map[string]bool, len(cp.InitialDockOpen))
		for k, v := range cp.InitialDockOpen {
			dMap[k] = v
		}
		cp.InitialDockOpen = dMap
	}
	return newAppStateWithProfile(&cp)
}

// BuildRegistryForProfile constructs a ProtocolRegistry containing only drivers enabled by prof.
func BuildRegistryForProfile(prof *ModularProfile) *protocol.ProtocolRegistry {
	if prof == nil || prof.HasAllBuiltinFeatures() {
		reg := protocol.NewDefaultRegistry()
		remotedesk.RegisterDesktopDrivers(reg)
		mydesk.RegisterMyDeskDriver(reg)
		return reg
	}

	reg := protocol.NewRegistry()
	has := func(f FeatureID) bool { return prof.Features[f] }

	if has(FeatRemote) {
		_ = reg.Register(protocol.NewSSHDriver())
		_ = reg.Register(protocol.NewSFTPDriver())
		_ = reg.Register(protocol.NewTelnetDriver())
		remotedesk.RegisterDesktopDrivers(reg)
	}
	if has(FeatMyDesk) {
		mydesk.RegisterMyDeskDriver(reg)
	}
	if has(FeatS3Cloud) {
		_ = reg.Register(protocol.NewS3Driver())
		_ = reg.Register(protocol.NewWebDAVDriver())
		_ = reg.Register(protocol.NewFTPDriver())
		_ = reg.Register(protocol.NewTFTPDriver())
	}
	if has(FeatSerialPkt) {
		_ = reg.Register(protocol.NewSerialDriver())
		_ = reg.Register(protocol.NewRawTCPDriver())
		_ = reg.Register(protocol.NewRawUDPDriver())
		_ = reg.Register(protocol.NewWebSocketDriver())
		_ = reg.Register(protocol.NewUnixSocketDriver())
	} else if has(FeatTunnels) {
		_ = reg.Register(protocol.NewRawTCPDriver())
		_ = reg.Register(protocol.NewRawUDPDriver())
	}
	if (has(FeatKVM) || has(FeatPVE) || has(FeatVSphere)) && !has(FeatRemote) {
		// Allow KVM Virtualization Studio to render embedded VM RFB 3.8 VNC displays even standalone.
		remotedesk.RegisterDesktopDrivers(reg)
	}
	return reg
}

func registerPostAppDriversForProfile(st *AppState, reg *protocol.ProtocolRegistry, prof *ModularProfile) {
	if prof == nil || prof.HasAllBuiltinFeatures() {
		RegisterLibvirtDriver(st, reg)
		RegisterPVEDriver(st, reg)
		RegisterVSphereDriver(st, reg)
		RegisterK8sDriver(st, reg)
		RegisterIPMIDriver(st, reg)
		RegisterADBDriver(st, reg)
		RegisterHDCDriver(st, reg)
		_ = reg.Register(rsync.NewDriver())
		return
	}
	if prof.Features[FeatKVM] {
		RegisterLibvirtDriver(st, reg)
	}
	if prof.Features[FeatPVE] {
		RegisterPVEDriver(st, reg)
	}
	if prof.Features[FeatVSphere] {
		RegisterVSphereDriver(st, reg)
	}
	if prof.Features[FeatK8s] {
		RegisterK8sDriver(st, reg)
	}
	if prof.Features[FeatIPMI] {
		RegisterIPMIDriver(st, reg)
	}
	if prof.Features[FeatADB] {
		RegisterADBDriver(st, reg)
	}
	if prof.Features[FeatHDC] {
		RegisterHDCDriver(st, reg)
	}
	if prof.Features[FeatRemote] {
		_ = reg.Register(rsync.NewDriver())
	}
}

func resolveVaultPathForProfile(prof *ModularProfile) string {
	if prof == nil {
		return vault.DefaultPath()
	}
	if prof.EphemeralVault {
		return ""
	}
	if strings.TrimSpace(prof.VaultPath) != "" {
		return strings.TrimSpace(prof.VaultPath)
	}
	if strings.EqualFold(strings.TrimSpace(prof.AppID), "myterm") || strings.TrimSpace(prof.AppID) == "" {
		return vault.DefaultPath()
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, strings.ToLower(strings.TrimSpace(prof.AppID)), "vault.json")
	}
	return ""
}

// ModularProfilePtr returns the active *ModularProfile, or nil when running in default full mode.
func (a *AppState) ModularProfilePtr() *ModularProfile {
	if a == nil {
		return nil
	}
	return a.modularProfile
}

// BrandTitle returns the configured application brand title (defaulting to "myterm").
func (a *AppState) BrandTitle() string {
	if a != nil && a.modularProfile != nil && strings.TrimSpace(a.modularProfile.BrandName) != "" {
		return strings.TrimSpace(a.modularProfile.BrandName)
	}
	return AppName
}

// AppVersionLabel returns the configured application version string (defaulting to AppVersion).
func (a *AppState) AppVersionLabel() string {
	if a != nil && a.modularProfile != nil && strings.TrimSpace(a.modularProfile.Version) != "" {
		return strings.TrimSpace(a.modularProfile.Version)
	}
	return AppVersion
}

// WindowTitle returns the localized OS window title reflecting custom brand overrides.
func (a *AppState) WindowTitle() string {
	brand := a.BrandTitle()
	if strings.EqualFold(brand, AppName) {
		return a.TP("app.window_title")
	}
	return brand
}

// HasFeature reports whether feature f is mounted in this workbench instance.
// When modularProfile is nil (default NewAppState), all 16 features are active.
func (a *AppState) HasFeature(f FeatureID) bool {
	if a == nil || a.modularProfile == nil {
		return true
	}
	return a.modularProfile.Features[f]
}

// HasAllBuiltinFeatures reports whether all 16 built-in workbench features are active.
func (a *AppState) HasAllBuiltinFeatures() bool {
	if a == nil || a.modularProfile == nil {
		return true
	}
	return a.modularProfile.HasAllBuiltinFeatures()
}

// IsModularSubset reports whether this AppState runs a selective subset of the 16 modules.
func (a *AppState) IsModularSubset() bool {
	return a != nil && a.modularProfile != nil && !a.modularProfile.HasAllBuiltinFeatures()
}

// HasAnyConnectionDrivers reports whether at least one remote/bus protocol driver is registered.
func (a *AppState) HasAnyConnectionDrivers() bool {
	return a != nil && a.Registry != nil && len(a.Registry.List()) > 0
}

// IsURISchemeEnabled reports whether scheme is backed by an active registered driver or local shell.
func (a *AppState) IsURISchemeEnabled(scheme string) bool {
	sch := strings.ToLower(strings.TrimSpace(scheme))
	if sch == "" {
		return false
	}
	if sch == "shell" || sch == "local" {
		return a.HasFeature(FeatTerm)
	}
	if sch == "serial-ssh" {
		return a.HasFeature(FeatRemote) && a.HasFeature(FeatSerialPkt)
	}
	if sch == "libvirt" || sch == "libvirt+ssh" {
		return a.HasFeature(FeatKVM)
	}
	if sch == "rsync" || sch == "rsync+ssh" {
		return a.HasFeature(FeatRemote)
	}
	if a == nil || a.Registry == nil {
		return true
	}
	_, ok := a.Registry.DriverByScheme(sch)
	return ok
}

// IsPanelModuleEnabled reports whether dock panel pid's owning module is mounted.
func (a *AppState) IsPanelModuleEnabled(pid PanelID) bool {
	if a == nil || a.modularProfile == nil || a.modularProfile.HasAllBuiltinFeatures() {
		return true
	}
	for _, cp := range a.modularProfile.CustomPanels {
		if cp.ID == pid {
			return true
		}
	}
	switch pid {
	case PanelExplorer:
		return a.HasFeature(FeatRemote) || a.HasFeature(FeatMyDesk) || a.HasFeature(FeatS3Cloud) || a.HasFeature(FeatSerialPkt)
	case PanelFiler:
		return a.HasFeature(FeatFiler)
	case PanelQuickBar:
		return a.HasFeature(FeatQuickCmd)
	case PanelHost:
		return a.HasFeature(FeatOpsMon)
	case PanelContainers:
		return a.HasFeature(FeatOpsMon)
	case PanelOutline:
		return a.HasFeature(FeatEditor) || a.HasFeature(FeatSerialPkt)
	case PanelTunnels:
		return a.HasFeature(FeatTunnels) || a.HasFeature(FeatMyDesk) || a.HasFeature(FeatWireGuard)
	case PanelPeers:
		return a.HasFeature(FeatSerialPkt) || a.HasFeature(FeatTunnels)
	case PanelPacket:
		return a.HasFeature(FeatSerialPkt) || a.HasFeature(FeatNetTopo)
	default:
		return false
	}
}

// EffectivePanelIDs returns AllPanelIDs filtered to enabled modules plus any registered CustomPanels.
func (a *AppState) EffectivePanelIDs() []PanelID {
	if a == nil || a.modularProfile == nil {
		return AllPanelIDs
	}
	out := make([]PanelID, 0, len(AllPanelIDs)+len(a.modularProfile.CustomPanels))
	for _, pid := range AllPanelIDs {
		if a.IsPanelModuleEnabled(pid) {
			out = append(out, pid)
		}
	}
	for _, cp := range a.modularProfile.CustomPanels {
		out = append(out, cp.ID)
	}
	return out
}

// HasAnyEnabledPanels reports whether at least one dockable panel exists in this application.
func (a *AppState) HasAnyEnabledPanels() bool {
	return len(a.EffectivePanelIDs()) > 0
}

// HasEnabledPanelsInZones reports whether any module-enabled panel is assigned to any of zones
// without subscribing to per-tab focus signals (preserving stable button identity across clicks).
func (a *AppState) HasEnabledPanelsInZones(zones ...DockZone) bool {
	if a == nil || !a.IsModularSubset() {
		return true
	}
	eff := a.EffectivePanelIDs()
	if len(eff) == 0 {
		return false
	}
	pz := a.PanelZones.Get()
	for _, pid := range eff {
		z := pz[pid]
		for _, target := range zones {
			if z == target {
				return true
			}
		}
	}
	return false
}

// LookupCustomPanel finds a CustomPanelExtension by PanelID if registered.
func (a *AppState) LookupCustomPanel(pid PanelID) (CustomPanelExtension, bool) {
	if a == nil || a.modularProfile == nil {
		return CustomPanelExtension{}, false
	}
	for _, cp := range a.modularProfile.CustomPanels {
		if cp.ID == pid {
			return cp, true
		}
	}
	return CustomPanelExtension{}, false
}

// EffectiveDefaultPanelZones merges DefaultPanelZones with any module-configured slot overrides and custom panels.
func (a *AppState) EffectiveDefaultPanelZones() map[PanelID]DockZone {
	zones := DefaultPanelZones()
	if a == nil || a.modularProfile == nil {
		return zones
	}
	for pid, z := range a.modularProfile.PanelZoneOverrides {
		zones[pid] = z
	}
	for _, cp := range a.modularProfile.CustomPanels {
		z := cp.DefaultZone
		if z == "" {
			z = ZoneRightTop
		}
		zones[cp.ID] = z
	}
	return zones
}

// EffectiveDefaultActiveZoneTabs selects the initial active panel tab per zone accounting for enabled modules.
func (a *AppState) EffectiveDefaultActiveZoneTabs(zones map[PanelID]DockZone) map[DockZone]PanelID {
	tabs := DefaultActiveZoneTabs()
	if a == nil || a.modularProfile == nil {
		return tabs
	}
	for _, z := range AllVisibleZones {
		cur := tabs[z]
		if cur != "" && zones[cur] == z && a.IsPanelModuleEnabled(cur) {
			continue
		}
		delete(tabs, z)
		for _, pid := range a.EffectivePanelIDs() {
			if zones[pid] == z {
				tabs[z] = pid
				break
			}
		}
	}
	return tabs
}

// HasAnyToolsMenuEntries reports whether the Tools menu has domain items beyond Settings/Lock.
func (a *AppState) HasAnyToolsMenuEntries() bool {
	if a == nil || a.modularProfile == nil || a.modularProfile.HasAllBuiltinFeatures() {
		return true
	}
	if len(a.modularProfile.CustomLaunchers) > 0 {
		return true
	}
	for _, f := range []FeatureID{
		FeatNetTopo, FeatKVM, FeatPVE, FeatVSphere, FeatK8s, FeatIPMI, FeatADB, FeatHDC, FeatCryptoLab, FeatKeePass, FeatRemote,
		FeatS3Cloud, FeatFiler, FeatOpsMon, FeatEditor, FeatAutomation,
		FeatQuickCmd, FeatSerialPkt, FeatTunnels, FeatMyDesk, FeatWireGuard, FeatTerm,
	} {
		if a.HasFeature(f) {
			return true
		}
	}
	return false
}

// IsCommandPaletteItemEnabled filters built-in Ctrl+K actions according to mounted modules.
func (a *AppState) IsCommandPaletteItemEnabled(id string) bool {
	if a == nil || a.modularProfile == nil || a.modularProfile.HasAllBuiltinFeatures() {
		return true
	}
	switch id {
	case "conn.new":
		return a.HasAnyConnectionDrivers()
	case "shell.new", "view.localmode", "history.toggle_live", "history.clear",
		"term.keyword_highlight", "term.cmd_blocks":
		return a.HasFeature(FeatTerm) || a.HasFeature(FeatRemote)
	case "session.reconnect", "session.clone_target", "session.split_right",
		"session.split_down", "session.new_window_target":
		return a.HasAnyConnectionDrivers()
	case "host.monitor", "ops.containers", "proc.manager", "tmux.open":
		return a.HasFeature(FeatOpsMon)
	case "filer.toggle_hidden":
		return a.HasFeature(FeatFiler)
	case "relay.tunnel", "fileshare.toggle":
		return a.HasFeature(FeatTunnels)
	case "tools.cryptolab":
		return a.HasFeature(FeatCryptoLab)
	case "terminal.selection_crypto":
		return a.HasFeature(FeatCryptoLab) && (a.HasFeature(FeatTerm) || a.HasFeature(FeatRemote))
	case "tools.keyring":
		return a.HasFeature(FeatKeePass)
	case "ssh.key_manager", "ssh.import_config", "ssh.known_hosts", "rsync.open":
		return a.HasFeature(FeatRemote)
	case "zmodem.send", "zmodem.recv":
		return a.HasFeature(FeatRemote) || a.HasFeature(FeatSerialPkt)
	case "xfer.queue":
		return a.HasFeature(FeatFiler) || a.HasFeature(FeatRemote) || a.HasFeature(FeatS3Cloud)
	case "term.expect_rules", "cluster.batch_runner", "session.migration_wizard", "ops.playbook_studio":
		return a.HasFeature(FeatAutomation)
	case "session.notes":
		return a.HasFeature(FeatEditor)
	case "tools.topology", "tools.remote_topo", "netdiag.path_tls_ssh_audit":
		return a.HasFeature(FeatNetTopo)
	case "netdiag.tcpdump":
		return a.HasFeature(FeatNetTopo) || a.HasFeature(FeatSerialPkt)
	case "s3.manager":
		return a.HasFeature(FeatS3Cloud)
	case "ops.kvm_studio":
		return a.HasFeature(FeatKVM)
	case "ops.pve_studio":
		return a.HasFeature(FeatPVE)
	case "ops.vsphere_studio":
		return a.HasFeature(FeatVSphere)
	case "layout.reset":
		return a.HasAnyEnabledPanels()
	default:
		return true
	}
}

// CustomCommandPaletteItems converts registered CustomCommandExtensions into command.Items.
func (a *AppState) CustomCommandPaletteItems() []command.Entry {
	if a == nil || a.modularProfile == nil || len(a.modularProfile.CustomCommands) == 0 {
		return nil
	}
	out := make([]command.Entry, 0, len(a.modularProfile.CustomCommands))
	for _, cc := range a.modularProfile.CustomCommands {
		ttl := cc.ID
		if cc.Title != nil {
			if v := strings.TrimSpace(cc.Title()); v != "" {
				ttl = v
			}
		}
		item := command.Entry{
			ID:       "wbcmd:" + cc.ID,
			Title:    ttl,
			Detail:   "Module: " + cc.ModuleID,
			Keywords: ttl + " " + cc.ModuleID + " " + cc.ID,
		}
		if cc.ShortcutKey != 0 {
			item.Shortcut = command.Shortcut{Mods: cc.ShortcutMod, Key: cc.ShortcutKey}
		}
		out = append(out, item)
	}
	return out
}

// TryRunCustomCommand executes a custom command by ID from Command Palette or keyboard shortcut.
func (a *AppState) TryRunCustomCommand(id string) bool {
	if a == nil || a.modularProfile == nil {
		return false
	}
	for _, cc := range a.modularProfile.CustomCommands {
		if cc.ID == id && cc.Run != nil {
			cc.Run()
			return true
		}
	}
	return false
}

// TryDispatchModularHotkey matches keyboard shortcuts registered by external wb.Modules.
func (a *AppState) TryDispatchModularHotkey(mods ui.Modifiers, key ui.Key) bool {
	if a == nil || a.modularProfile == nil || key == 0 {
		return false
	}
	for _, cc := range a.modularProfile.CustomCommands {
		if cc.ShortcutKey == key && cc.ShortcutMod == mods && cc.Run != nil {
			fn := cc.Run
			a.PostUI(fn)
			return true
		}
	}
	return false
}

// ============================================================================
// Production Studio Tab & Custom Stream Openers for Modular Workbench Assembly
// ============================================================================

// OpenCustomStreamShellTab opens a full production GPU VT terminal tab backed by a custom
// io.ReadWriteCloser stream (ideal for custom embedded REPLs or hermetic loopback tests).
func (a *AppState) OpenCustomStreamShellTab(title, badgeHex string, conn io.ReadWriteCloser) *TabSession {
	if strings.TrimSpace(title) == "" {
		title = a.TP("shell.local_default")
	}
	if strings.TrimSpace(badgeHex) == "" {
		badgeHex = "#10b981"
	}
	tab := a.newBlankTab(title, "stream › custom-pty", "shell://local", badgeHex, ViewModeVT)
	tab.IsLocalTerm = true
	a.EnsureTabCommandTracker(tab)
	gen := tab.connGen.Add(1)

	opts := a.buildTerminalOptionsForTab(tab, gen, nil, "")
	if conn != nil {
		opts.Conn = conn
		opts.ShellIntegration = false
	}
	term, err := terminal.New(opts)
	if err != nil {
		tab.Disconnected.Set(true)
		tab.DisconnectReason.Set(err.Error())
		tab.StateText.Set("error")
		a.mountTab(tab)
		return tab
	}
	tab.Term = term
	tab.StateText.Set("running")
	tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
	a.mountTab(tab)
	return tab
}

// OpenCustomStudioTab mounts or focuses a custom center-workspace tab inside the N-ary SplitTree,
// supporting tab dragging, floating sub-windows, and detached OS windows.
func (a *AppState) OpenCustomStudioTab(
	id, subKind, moduleID string,
	titleSig *ui.Signal[string],
	badgeHex string,
	closable bool,
	render func(),
	onActivate func(),
	onClose func() bool,
) *TabSession {
	if a == nil {
		return nil
	}
	for _, existing := range a.Tabs.Peek() {
		if existing != nil && existing.Kind == TabKindCustom &&
			((id != "" && existing.ID == id) || (subKind != "" && existing.CustomSubKind == subKind)) {
			a.ActiveTabID.Set(existing.ID)
			a.FocusedTabID.Set(existing.ID)
			if onActivate != nil {
				onActivate()
			}
			return existing
		}
	}
	initTitle := subKind
	if titleSig != nil && strings.TrimSpace(titleSig.Peek()) != "" {
		initTitle = titleSig.Peek()
	}
	if initTitle == "" {
		initTitle = "Studio"
	}
	if badgeHex == "" {
		badgeHex = "#06b6d4"
	}
	tab := a.newBlankTab(initTitle, moduleID, "studio://"+subKind, badgeHex, ViewModeVT)
	if strings.TrimSpace(id) != "" {
		tab.ID = strings.TrimSpace(id)
	}
	if titleSig != nil {
		tab.Title = titleSig
	}
	tab.Kind = TabKindCustom
	tab.CustomModuleID = moduleID
	tab.CustomSubKind = subKind
	tab.CustomRender = render
	tab.CustomOnActivate = onActivate
	tab.CustomOnClose = onClose
	if !closable && tab.Pinned != nil {
		tab.Pinned.Set(true)
	}
	tab.Disconnected.Set(false)
	tab.Connecting.Set(false)
	tab.StateText.Set("ready")
	a.mountTab(tab)
	if onActivate != nil {
		onActivate()
	}
	return tab
}

// FindCustomStudioTab returns the first open custom studio tab matching subKind, or nil.
func (a *AppState) FindCustomStudioTab(subKind string) *TabSession {
	if a == nil {
		return nil
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindCustom && t.CustomSubKind == subKind {
			return t
		}
	}
	return nil
}

// OpenKeyringStudioTab mounts the production 3-column Keyring & KeePass (.kdbx 3.1/4.x Argon2id + live OTP)
// Studio directly as a center workspace tab, enabling side-by-side split workflows with CryptoLab or SSH.
func (a *AppState) OpenKeyringStudioTab(initialSubTab string) *TabSession {
	st := a.KeyringState()
	if initialSubTab != "" {
		st.ActiveTab.Set(initialSubTab)
	}
	titleSig := ui.NewSignal(a.TP("menu.keyring_studio"))
	return a.OpenCustomStudioTab(
		"",
		"keepass.vault",
		string(FeatKeePass),
		titleSig,
		"#eab308",
		true,
		func() { RenderKeyringStudioWorkspaceTab(a) },
		nil,
		nil,
	)
}

// RenderKeyringStudioWorkspaceTab renders the full production Keyring & KeePass Studio inside a center tab.
func RenderKeyringStudioWorkspaceTab(app *AppState) {
	if app == nil {
		return
	}
	st := app.KeyringState()

	// Live 1-second OTP countdown & code rotation ticker while the tab is mounted.
	ui.Effect(func() {
		stopCh := make(chan struct{})
		go func() {
			tk := time.NewTicker(1 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-stopCh:
					return
				case now := <-tk.C:
					app.PostUI(func() {
						st.OTPTick.Set(now.Unix())
					})
				}
			}
		}()
		ui.OnCleanup(func() {
			close(stopCh)
		})
	})

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.MinHeight(0),
		s.Padding(12, 16),
		s.Gap(8),
		s.Background(s.Palette.Surface),
	).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = st.Rev.Get()
			curSub := st.ActiveTab.Get()
			vaultLbl := fmt.Sprintf("%s (%d)", app.T("kr.tab_vaults"), len(st.Mgr.ListAll("", "")))
			selID := st.SelectedEntryID.Get()

			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Icon(IconShield).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Accent))
				ui.Text(app.T("menu.keyring_studio")).Style(s.FontSize(14), s.FontWeight(s.Bold))
				ChipButton(vaultLbl, vaultLbl, curSub == "vaults", func() { st.ActiveTab.Set("vaults") })
				ChipButton(app.T("kr.tab_generator"), app.TP("kr.tab_generator"), curSub == "generator", func() { st.ActiveTab.Set("generator") })
				GhostPillButton("KeePass (.kdbx)", app.TP("kr.kdbx_unlock_title"), st.KDBXPanelMode.Get() == "unlock", func() {
					if st.KDBXPanelMode.Peek() == "unlock" {
						st.KDBXPanelMode.Set("")
					} else {
						st.KDBXPanelMode.Set("unlock")
					}
				})
				GhostPillButton("+ New .kdbx", app.TP("kr.kdbx_create_title"), st.KDBXPanelMode.Get() == "create", func() {
					if st.KDBXPanelMode.Peek() == "create" {
						st.KDBXPanelMode.Set("")
					} else {
						st.KDBXPanelMode.Set("create")
					}
				})
				ui.Spacer()
				if app.HasFeature(FeatCryptoLab) && selID != "" {
					GhostPillButton("Inspect in CryptoLab", app.TP("menu.cryptolab_studio"), true, func() {
						if e, ok := st.Mgr.Lookup(st.SelectedEntryID.Peek()); ok {
							sec := e.Password
							if sec == "" {
								sec = e.SecretKey
							}
							if sec == "" {
								sec = e.PrivateKeyPEM
							}
							if sec == "" {
								sec = e.Title
							}
							app.OpenCryptoLabTab(sec)
						}
					})
				}
				renderKeyringUniversalImportExportMenu(app, st)
			})
		})

		renderBuiltinKeyringEncryptionBanner(app, st)

		ui.Dynamic(func() {
			errTxt := st.ErrorMsg.Get()
			okTxt := st.StatusMsg.Get()
			if errTxt != "" {
				ui.Row().Style(
					s.Padding(5, 10), s.Radius(4),
					s.Background(s.RGBA(239, 68, 68, 0.14)),
					s.BorderWidth(1), s.BorderColor(s.Palette.Danger),
					s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
				).Children(func() {
					ui.Text(errTxt).Style(s.FontSize(11), s.TextColor(s.Palette.Danger), s.Grow(1), s.MinWidth(0))
					GhostPillButton("x", app.TP("conn.close"), false, func() { st.ErrorMsg.Set("") })
				})
			} else if okTxt != "" {
				ui.Row().Style(
					s.Padding(5, 10), s.Radius(4),
					s.Background(s.RGBA(16, 185, 129, 0.12)),
					s.BorderWidth(1), s.BorderColor(s.Hex("#10b981")),
					s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
				).Children(func() {
					ui.Text(okTxt).Style(s.FontSize(11), s.TextColor(s.Hex("#10b981")), s.Grow(1), s.MinWidth(0))
					GhostPillButton("x", app.TP("conn.close"), false, func() { st.StatusMsg.Set("") })
				})
			}
		})

		ui.Show(func() bool { return st.ActiveTab.Get() == "vaults" }, func() {
			renderKeyringVaultsThreeColumnBody(app, st)
		})
		ui.Show(func() bool { return st.ActiveTab.Get() == "generator" }, func() {
			renderKeyringGeneratorBody(app, st)
		})
	})
}

// OpenMyDeskStudioTab mounts a full-workspace MyDesk Zero-Trust E2EE Remote Control Center tab
// combining the production Host Server / Service / Public NAT Relay Hub controls with an instant
// Remote Viewer launcher.
func (a *AppState) OpenMyDeskStudioTab() *TabSession {
	a.SetToolkitSectionExpanded("mydesk", true)
	targetInput := ui.NewSignal("127.0.0.1:21119")
	passwordInput := ui.NewSignal("")
	titleSig := ui.NewSignal("MyDesk Control Center")

	return a.OpenCustomStudioTab(
		"",
		"mydesk.center",
		string(FeatMyDesk),
		titleSig,
		"#a855f7",
		true,
		func() {
			ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(16, 20),
					s.Gap(14),
					s.Background(s.Palette.Background),
				).Children(func() {
					ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Icon(IconProtoMyDesk).Style(s.Width(20), s.Height(20), s.TextColor(s.Hex("#a855f7")))
						ui.Text(func() string { return a.T("mydesk.title") }).Style(s.FontSize(16), s.FontWeight(s.Bold))
						ui.Spacer()
						GhostPillButton(a.TP("mydesk.relay.menu_item"), a.TP("mydesk.relay.menu_item"), false, func() {
							a.OpenMyDeskRelayManagerModal()
						})
						if a.HasFeature(FeatKeePass) {
							GhostPillButton(a.TP("menu.keyring_studio"), a.TP("menu.keyring_studio"), false, func() {
								a.OpenKeyringStudio("vaults")
							})
						}
					})

					ui.Row().Style(s.Gap(14), s.Align(s.Start), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						// Left Column: Outbound E2EE Remote Control Viewer Quick-Connect
						ui.Column().Style(
							s.Grow(1), s.Basis(360), s.MinWidth(300),
							s.Padding(14), s.Gap(10), s.Radius(6),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text("Remote Desktop Viewer (X25519 + ChaCha20-Poly1305 E2EE)").
								Style(s.FontSize(13), s.FontWeight(s.Bold))
							ui.TextInput(targetInput).
								Placeholder("host:21119 or device-id@relay:21118").
								Style(s.Font("monospace"), s.Width(s.Fill))
							PasswordInputWithEye(a, passwordInput, PasswordInputOptions{
								Placeholder: a.TP("mydesk.lbl_password"),
								OuterStyle:  []s.Attr{s.Width(s.Fill)},
							})
							ui.Row().Style(s.Gap(8), s.Wrap(true), s.Align(s.Center)).Children(func() {
								ui.PrimaryButton("Connect Remote Host").OnClick(func() {
									addr := strings.TrimSpace(targetInput.Peek())
									if addr == "" {
										return
									}
									rawURI := addr
									if !strings.Contains(rawURI, "://") {
										rawURI = "mydesk://" + rawURI
									}
									if pw := strings.TrimSpace(passwordInput.Peek()); pw != "" && !strings.Contains(rawURI, "password=") {
										sep := "?"
										if strings.Contains(rawURI, "?") {
											sep = "&"
										}
										rawURI += sep + "password=" + pw
									}
									a.OpenProtocolSessionAsync("MyDesk "+addr, rawURI, "#a855f7", ViewModeDesktop, nil, nil)
								})
								ui.Button("Connect Local Host").OnClick(func() {
									snap := a.MyDeskHost.Snapshot()
									addr := strings.TrimSpace(snap.ListenAddr)
									if addr == "" {
										addr = fmt.Sprintf("127.0.0.1:%d", mydesk.DefaultDirectPort)
									}
									if strings.HasPrefix(addr, "0.0.0.0:") {
										addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
									} else if strings.HasPrefix(addr, "[::]:") {
										addr = "127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
									}
									pw := ""
									if a.MyDeskUI != nil && a.MyDeskUI.AccessPassword != nil {
										pw = strings.TrimSpace(a.MyDeskUI.AccessPassword.Peek())
									}
									rawURI := "mydesk://" + addr
									if pw != "" {
										rawURI += "?password=" + pw
									}
									a.OpenProtocolSessionAsync("MyDesk Local "+addr, rawURI, "#a855f7", ViewModeDesktop, nil, nil)
								})
							})
						})

						// Right Column: Production MyDesk Host Server, Windows Service & Public NAT Relay Hub
						ui.Column().Style(
							s.Grow(1), s.Basis(420), s.MinWidth(320),
							s.Gap(8),
						).Children(func() {
							RenderMyDeskRemoteControlCard(a)
							RenderToolkitCollapsibleSection(
								a,
								"mydesk_hub",
								IconServer,
								func() string { return a.T("toolkit.hub_title") },
								func() bool { return a.MyDeskUI != nil && a.MyDeskUI.HubRunning.Get() },
								func() {
									u := a.MyDeskUI
									running := u.HubRunning.Get()
									lbl := a.T("mydesk.hub_start")
									if running {
										lbl = a.T("mydesk.hub_stop")
									}
									RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
										if next {
											_, _ = a.StartMyDeskRelayHub()
										} else {
											a.StopMyDeskRelayHub()
										}
									})
								},
								nil,
								func() {
									RenderToolkitRelayHubBody(a)
								},
							)
						})
					})
				})
			})
		},
		nil,
		nil,
	)
}

// OpenFilerStudioTab mounts the production Dual/VFS File Manager directly as a full-workspace tab.
func (a *AppState) OpenFilerStudioTab(initialDir string) *TabSession {
	if strings.TrimSpace(initialDir) != "" {
		a.BindFilerToLocal(strings.TrimSpace(initialDir))
	}
	titleSig := ui.NewSignal(a.PanelTitlePeek(PanelFiler))
	return a.OpenCustomStudioTab(
		"",
		"filer.browser",
		string(FeatFiler),
		titleSig,
		"#f59e0b",
		true,
		func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Grow(1),
				s.MinHeight(0),
				s.Background(s.Palette.Surface),
			).Children(func() {
				ui.Dynamic(func() {
					_ = a.Locale.Get()
					sel := strings.TrimSpace(a.SelectedFile.Get())
					dir := strings.TrimSpace(a.FilerDir.Get())
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 12),
						s.Gap(8),
						s.Align(s.Center),
						s.Wrap(true),
						s.BorderWidth(0, 0, 1, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Icon(IconFolder).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex("#f59e0b")))
						ui.Text(a.T("panel.filer")).Style(s.FontSize(13), s.FontWeight(s.Bold))
						GhostPillButton(a.T("fileradv.dir_sync"), a.TP("fileradv.dir_sync"), false, func() {
							a.OpenDirectorySyncModal()
						})
						GhostPillButton(a.T("fileradv.search_files"), a.TP("fileradv.search_files"), false, func() {
							a.OpenFilerSearchModal()
						})
						if a.HasFeature(FeatS3Cloud) {
							GhostPillButton(a.T("s3mgr.menu"), a.TP("s3mgr.menu"), false, func() {
								a.OpenS3ManagerModal()
							})
						}
						if a.HasFeature(FeatTerm) && dir != "" && a.FilerModeLabel.Get() == "LOCAL" {
							GhostPillButton("Open Shell Here", dir, false, func() {
								a.OpenLocalShellTabInDir(a.TP("shell.local_default"), "#10b981", dir)
							})
						}
						if a.HasFeature(FeatCryptoLab) && sel != "" && a.FilerModeLabel.Get() == "LOCAL" {
							GhostPillButton("Inspect in CryptoLab", sel, true, func() {
								if raw, err := os.ReadFile(sel); err == nil {
									if len(raw) > 256*1024 {
										raw = raw[:256*1024]
									}
									a.OpenCryptoLabTab(string(raw))
								}
							})
						}
					})
				})
				RenderFilerPane(a)
			})
		},
		nil,
		nil,
	)
}

// MountKeyringKDBXDatabase unlocks or creates a KeePass .kdbx database programmatically on AppState.
func (a *AppState) MountKeyringKDBXDatabase(path, password, dbName string, createIfMissing bool) (string, error) {
	st := a.KeyringState()
	if strings.TrimSpace(dbName) == "" {
		dbName = filepath.Base(path)
	}
	srcID := "kdbx:" + filepath.Clean(path)
	creds := keepass.NewPasswordCredentials(password)
	if createIfMissing {
		if _, statErr := os.Stat(path); statErr != nil {
			src, err := st.Mgr.CreateKDBX(srcID, dbName, path, creds, st.buildKDBXSaveOptions())
			if err != nil {
				return "", err
			}
			st.SelectedSourceID.Set(src.ID)
			st.bumpRev()
			return src.ID, nil
		}
	}
	src, err := st.Mgr.MountKDBX(srcID, dbName, path)
	if err != nil {
		return "", err
	}
	if _, err := st.Mgr.UnlockKDBX(src.ID, creds); err != nil {
		return "", err
	}
	st.SelectedSourceID.Set(src.ID)
	st.bumpRev()
	return src.ID, nil
}
