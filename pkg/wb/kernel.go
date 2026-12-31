// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	terminal "myterm/pkg/vtterm"
	"myterm/pkg/workbench"
)

// Kernel is the central, domain-agnostic orchestrator managing mounted modules,
// UI slots, workspace tabs, split panes, scoped persistence, capabilities,
// background tasks, and graceful shutdown guards directly atop the production
// pkg/workbench runtime.
type Kernel struct {
	Spec  AppSpec
	Store *ScopedStore
	App   *workbench.AppState

	// Reactive UI signals synchronized with AppState
	Locale             *ui.Signal[string]
	ThemeName          *ui.Signal[string]
	UITheme            *ui.Signal[*ui.Theme]
	ZoomPct            *ui.Signal[int]
	Tabs               *ui.Signal[[]*TabSpec]
	ActiveTabID        *ui.Signal[string]
	SplitTabID         *ui.Signal[string]
	LeftOpen           *ui.Signal[bool]
	RightOpen          *ui.Signal[bool]
	BottomOpen         *ui.Signal[bool]
	ActiveLeftPanel    *ui.Signal[string]
	ActiveRightPanel   *ui.Signal[string]
	ActiveBottomPanel  *ui.Signal[string]
	PaletteOpen        *ui.Signal[bool]
	PaletteQuery       *ui.Signal[string]
	SettingsOpen       *ui.Signal[bool]
	ActiveSettingsTab  *ui.Signal[string]
	CloseGuardOpen     *ui.Signal[bool]
	CloseGuardReason   *ui.Signal[string]
	StatusBanner       *ui.Signal[string]
	Tasks              *ui.Signal[[]TaskInfo]
	CapabilityRevision *ui.Signal[int]

	mu                 sync.RWMutex
	uiCtx              *ui.Context
	termTheme          *terminal.Theme
	moduleOrder        []string
	modulesByID        map[string]Module
	enabledFeatures    map[workbench.FeatureID]bool
	panelZoneOverrides map[workbench.PanelID]workbench.DockZone
	initialDockOpen    map[string]bool
	postInits          []func(app *workbench.AppState)
	panels             []PanelSpec
	launchers          []LauncherSpec
	commands           []CommandSpec
	statusItems        []StatusItemSpec
	settingsSections   []SettingsSectionSpec
	cliHooks           []CLIHookSpec
	lifecycles         []LifecycleSpec
	i18n               map[string]map[string]string

	capMu sync.RWMutex
	caps  map[reflect.Type][]any

	postMu      sync.Mutex
	taskMu      sync.Mutex
	taskCancels map[string]context.CancelFunc
	taskWG      sync.WaitGroup
	activeTasks atomic.Int32
	seqCounter  atomic.Uint64
	forceQuit   atomic.Bool
	startedOnce sync.Once
	shutOnce    sync.Once
}

// NewKernel constructs and wires a Kernel from AppSpec, registering all modules
// in deterministic order and binding a tailored production *workbench.AppState.
func NewKernel(spec AppSpec) (*Kernel, error) {
	if strings.TrimSpace(spec.ID) == "" {
		spec.ID = "myterm-wb"
	}
	if strings.TrimSpace(spec.Title) == "" {
		spec.Title = spec.ID
	}
	if strings.TrimSpace(spec.Version) == "" {
		spec.Version = workbench.AppVersion
	}
	if strings.TrimSpace(spec.DefaultTheme) == "" {
		spec.DefaultTheme = "Catppuccin Mocha"
	}
	if spec.InitialZoomPct < 50 || spec.InitialZoomPct > 250 {
		spec.InitialZoomPct = 100
	}
	if spec.Width <= 0 {
		spec.Width = 1440
	}
	if spec.Height <= 0 {
		spec.Height = 880
	}

	storeDir := strings.TrimSpace(spec.StoreDir)
	vaultPath := ""
	if storeDir != "" {
		vaultPath = filepath.Join(storeDir, "vault.json")
	} else if !spec.EphemeralVault && !strings.EqualFold(strings.TrimSpace(spec.ID), "myterm") {
		if cfgBase, err := os.UserConfigDir(); err == nil && cfgBase != "" {
			storeDir = filepath.Join(cfgBase, sanitizeNamespace(spec.ID))
			vaultPath = filepath.Join(storeDir, "vault.json")
		}
	}

	initLocale := strings.TrimSpace(spec.DefaultLocale)
	if initLocale == "" {
		initLocale = workbench.DetectSystemLanguage()
	}

	uiTheme, termTheme := DeriveThemeFromTerminal(spec.DefaultTheme)

	k := &Kernel{
		Spec:               spec,
		Store:              NewScopedStore(storeDir, spec.MasterPassword),
		Locale:             ui.NewSignal(initLocale),
		ThemeName:          ui.NewSignal(spec.DefaultTheme),
		UITheme:            ui.NewSignalFunc(uiTheme, nil),
		ZoomPct:            ui.NewSignal(spec.InitialZoomPct),
		Tabs:               ui.NewSignalFunc([]*TabSpec{}, slices.Equal[[]*TabSpec]),
		ActiveTabID:        ui.NewSignal(""),
		SplitTabID:         ui.NewSignal(""),
		LeftOpen:           ui.NewSignal(false),
		RightOpen:          ui.NewSignal(false),
		BottomOpen:         ui.NewSignal(false),
		ActiveLeftPanel:    ui.NewSignal(""),
		ActiveRightPanel:   ui.NewSignal(""),
		ActiveBottomPanel:  ui.NewSignal(""),
		PaletteOpen:        ui.NewSignal(false),
		PaletteQuery:       ui.NewSignal(""),
		SettingsOpen:       ui.NewSignal(false),
		ActiveSettingsTab:  ui.NewSignal("general"),
		CloseGuardOpen:     ui.NewSignal(false),
		CloseGuardReason:   ui.NewSignal(""),
		StatusBanner:       ui.NewSignal(workbench.LookupTranslation(initLocale, "app.ready")),
		Tasks:              ui.NewSignalFunc([]TaskInfo{}, slices.Equal[[]TaskInfo]),
		CapabilityRevision: ui.NewSignal(0),
		termTheme:          termTheme,
		modulesByID:        make(map[string]Module),
		enabledFeatures:    make(map[workbench.FeatureID]bool),
		panelZoneOverrides: make(map[workbench.PanelID]workbench.DockZone),
		initialDockOpen:    make(map[string]bool),
		i18n:               defaultKernelCatalog(),
		caps:               make(map[reflect.Type][]any),
		taskCancels:        make(map[string]context.CancelFunc),
	}

	for _, mod := range spec.Modules {
		if mod == nil {
			continue
		}
		id := strings.TrimSpace(mod.ID())
		if id == "" {
			return nil, fmt.Errorf("wb: module %T returned empty ID", mod)
		}
		if _, dup := k.modulesByID[id]; dup {
			return nil, fmt.Errorf("wb: duplicate module ID %q", id)
		}
		k.modulesByID[id] = mod
		k.moduleOrder = append(k.moduleOrder, id)
		if err := mod.Register(k); err != nil {
			return nil, fmt.Errorf("wb: register module %q: %w", id, err)
		}
	}

	k.finalizeSlotDefaults()
	k.initProductionWorkbenchApp(vaultPath)
	return k, nil
}

// EnableFeature activates one of the 16 built-in production subsystems on Kernel's AppState.
func (k *Kernel) EnableFeature(f workbench.FeatureID) {
	k.mu.Lock()
	k.enabledFeatures[f] = true
	k.mu.Unlock()
}

// HideBuiltinPanel defaults a built-in workbench panel to ZoneHidden on startup.
func (k *Kernel) HideBuiltinPanel(pid workbench.PanelID) {
	k.mu.Lock()
	k.panelZoneOverrides[pid] = workbench.ZoneHidden
	k.mu.Unlock()
}

// SetBuiltinPanelSlot repositions a built-in workbench panel into SlotLeft, SlotRight, or SlotBottom.
func (k *Kernel) SetBuiltinPanelSlot(pid workbench.PanelID, slot SlotKind, defaultOpen bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch slot {
	case SlotLeft:
		if pid == workbench.PanelQuickBar {
			k.panelZoneOverrides[pid] = workbench.ZoneLeftBottom
		} else {
			k.panelZoneOverrides[pid] = workbench.ZoneLeftTop
		}
		k.initialDockOpen["left"] = defaultOpen
	case SlotRight:
		k.panelZoneOverrides[pid] = workbench.ZoneRightTop
		k.initialDockOpen["right"] = defaultOpen
	case SlotBottom:
		k.panelZoneOverrides[pid] = workbench.ZoneBottom
		k.initialDockOpen["bottom"] = defaultOpen
	}
}

// RegisterPostInit schedules fn to run immediately after the production *workbench.AppState is constructed.
func (k *Kernel) RegisterPostInit(fn func(app *workbench.AppState)) {
	if fn == nil {
		return
	}
	k.mu.Lock()
	k.postInits = append(k.postInits, fn)
	k.mu.Unlock()
}

func (k *Kernel) initProductionWorkbenchApp(vaultPath string) {
	k.mu.RLock()
	features := make(map[workbench.FeatureID]bool, len(k.enabledFeatures))
	for f, on := range k.enabledFeatures {
		features[f] = on
	}
	zoneOverrides := make(map[workbench.PanelID]workbench.DockZone, len(k.panelZoneOverrides))
	for pid, z := range k.panelZoneOverrides {
		zoneOverrides[pid] = z
	}
	dockOpen := make(map[string]bool, len(k.initialDockOpen))
	for side, open := range k.initialDockOpen {
		dockOpen[side] = open
	}
	panels := append([]PanelSpec(nil), k.panels...)
	launchers := append([]LauncherSpec(nil), k.launchers...)
	commands := append([]CommandSpec(nil), k.commands...)
	statusItems := append([]StatusItemSpec(nil), k.statusItems...)
	postInits := append(([]func(*workbench.AppState))(nil), k.postInits...)
	k.mu.RUnlock()

	customPanels := make([]workbench.CustomPanelExtension, 0, len(panels))
	for _, p := range panels {
		ps := p
		defZone := workbench.ZoneRightTop
		switch ps.Slot {
		case SlotLeft:
			defZone = workbench.ZoneLeftTop
			if ps.DefaultOpen {
				dockOpen["left"] = true
			}
		case SlotRight:
			defZone = workbench.ZoneRightTop
			if ps.DefaultOpen {
				dockOpen["right"] = true
			}
		case SlotBottom:
			defZone = workbench.ZoneBottom
			if ps.DefaultOpen {
				dockOpen["bottom"] = true
			}
		}
		customPanels = append(customPanels, workbench.CustomPanelExtension{
			ID:          workbench.PanelID("custom:" + ps.ID),
			ModuleID:    ps.ModuleID,
			Title:       func() string { return k.T(ps.TitleKey, ps.FallbackTitle) },
			DefaultZone: defZone,
			DefaultOpen: ps.DefaultOpen,
			Render: func() {
				if ps.Render != nil {
					ps.Render(k)
				}
			},
		})
	}

	customLaunchers := make([]workbench.CustomLauncherExtension, 0, len(launchers))
	for _, l := range launchers {
		ls := l
		customLaunchers = append(customLaunchers, workbench.CustomLauncherExtension{
			ID:            ls.ID,
			ModuleID:      ls.ModuleID,
			Title:         func() string { return k.T(ls.TitleKey, ls.FallbackTitle) },
			Description:   func() string { return k.T(ls.DescKey, ls.FallbackDesc) },
			Badge:         ls.Badge,
			AccentHex:     ls.AccentHex,
			ShortcutLabel: ls.ShortcutLabel,
			OnLaunch: func() {
				if ls.OnLaunch != nil {
					ls.OnLaunch(k)
				}
			},
		})
	}

	customCommands := make([]workbench.CustomCommandExtension, 0, len(commands))
	for _, c := range commands {
		cs := c
		customCommands = append(customCommands, workbench.CustomCommandExtension{
			ID:            cs.ID,
			ModuleID:      cs.ModuleID,
			Title:         func() string { return k.T(cs.TitleKey, cs.FallbackTitle) },
			ShortcutMod:   cs.ShortcutMod,
			ShortcutKey:   cs.ShortcutKey,
			ShortcutLabel: cs.ShortcutLabel,
			Run: func() {
				if cs.Run != nil {
					cs.Run(k)
				}
			},
		})
	}

	customStatus := make([]workbench.CustomStatusExtension, 0, len(statusItems))
	for _, st := range statusItems {
		ss := st
		var onClick func()
		if ss.OnClick != nil {
			onClick = func() { ss.OnClick(k) }
		}
		customStatus = append(customStatus, workbench.CustomStatusExtension{
			ID:         ss.ID,
			ModuleID:   ss.ModuleID,
			AlignRight: ss.AlignRight,
			Text: func() string {
				if ss.Text != nil {
					return ss.Text(k)
				}
				return ""
			},
			OnClick: onClick,
		})
	}

	prof := workbench.ModularProfile{
		AppID:              k.Spec.ID,
		BrandName:          k.Spec.Title,
		Version:            k.Spec.Version,
		VaultPath:          vaultPath,
		EphemeralVault:     k.Spec.EphemeralVault,
		MasterPassword:     k.Spec.MasterPassword,
		DefaultLocale:      k.Spec.DefaultLocale,
		DefaultTheme:       k.Spec.DefaultTheme,
		InitialZoomPct:     k.Spec.InitialZoomPct,
		Features:           features,
		PanelZoneOverrides: zoneOverrides,
		InitialDockOpen:    dockOpen,
		CustomPanels:       customPanels,
		CustomLaunchers:    customLaunchers,
		CustomCommands:     customCommands,
		CustomStatusItems:  customStatus,
		SharedSignals: &workbench.SharedKernelSignals{
			Locale:            k.Locale,
			TerminalThemeName: k.ThemeName,
			UITheme:           k.UITheme,
			StatusBanner:      k.StatusBanner,
			LeftDockOpen:      k.LeftOpen,
			RightDockOpen:     k.RightOpen,
			BottomDockOpen:    k.BottomOpen,
			ActiveTabID:       k.ActiveTabID,
		},
	}

	app := workbench.NewModularAppState(prof)
	k.App = app
	mydesk.RegisterMacRelaunchShutdownHook(func() {
		k.ConfirmForceClose()
		k.Shutdown()
	})

	for _, fn := range postInits {
		fn(app)
	}
}

func (k *Kernel) finalizeSlotDefaults() {
	k.mu.Lock()
	sort.SliceStable(k.panels, func(i, j int) bool { return k.panels[i].Order < k.panels[j].Order })
	sort.SliceStable(k.launchers, func(i, j int) bool { return k.launchers[i].Order < k.launchers[j].Order })
	sort.SliceStable(k.statusItems, func(i, j int) bool { return k.statusItems[i].Order < k.statusItems[j].Order })
	sort.SliceStable(k.settingsSections, func(i, j int) bool { return k.settingsSections[i].Order < k.settingsSections[j].Order })
	panels := append([]PanelSpec(nil), k.panels...)
	k.mu.Unlock()

	for _, p := range panels {
		switch p.Slot {
		case SlotLeft:
			if k.ActiveLeftPanel.Peek() == "" {
				k.ActiveLeftPanel.Set(p.ID)
			}
			if p.DefaultOpen {
				k.LeftOpen.Set(true)
			}
		case SlotRight:
			if k.ActiveRightPanel.Peek() == "" {
				k.ActiveRightPanel.Set(p.ID)
			}
			if p.DefaultOpen {
				k.RightOpen.Set(true)
			}
		case SlotBottom:
			if k.ActiveBottomPanel.Peek() == "" {
				k.ActiveBottomPanel.Set(p.ID)
			}
			if p.DefaultOpen {
				k.BottomOpen.Set(true)
			}
		}
	}
}

// Start invokes all registered module OnStart hooks and AppSpec.OnReady once.
func (k *Kernel) Start() {
	k.startedOnce.Do(func() {
		k.mu.RLock()
		hooks := append([]LifecycleSpec(nil), k.lifecycles...)
		k.mu.RUnlock()
		for _, h := range hooks {
			if h.OnStart != nil {
				h.OnStart(k)
			}
		}
		if k.Spec.OnReady != nil {
			k.Spec.OnReady(k)
		}
	})
}

// BindUIContext associates the live MyGo *ui.Context with Kernel and AppState.
func (k *Kernel) BindUIContext(ctx *ui.Context) {
	k.mu.Lock()
	k.uiCtx = ctx
	k.mu.Unlock()
	if k.App != nil {
		k.App.BindUIContext(ctx)
	}
}

// PostUI schedules fn on the MyGo UI thread when a live UI context is bound,
// or executes fn directly during synchronous initialization / unit tests.
func (k *Kernel) PostUI(fn func()) {
	if fn == nil {
		return
	}
	k.mu.RLock()
	ctx := k.uiCtx
	k.mu.RUnlock()
	if ctx != nil {
		if k.App != nil {
			k.App.PostUI(fn)
		} else {
			ctx.Post(fn)
		}
		return
	}
	k.postMu.Lock()
	defer k.postMu.Unlock()
	fn()
}

func (k *Kernel) bumpCapRevision() {
	if k.CapabilityRevision == nil {
		return
	}
	k.PostUI(func() {
		k.CapabilityRevision.Set(k.CapabilityRevision.Peek() + 1)
	})
}

// NotifyCapabilitiesChanged triggers reactive re-evaluation for views watching
// dynamic capability state.
func (k *Kernel) NotifyCapabilitiesChanged() {
	k.bumpCapRevision()
}

// MountedModules returns the ordered list of mounted module IDs.
func (k *Kernel) MountedModules() []string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return append([]string(nil), k.moduleOrder...)
}

// HasModule reports whether moduleID is mounted in this Kernel.
func (k *Kernel) HasModule(moduleID string) bool {
	k.mu.RLock()
	_, ok := k.modulesByID[moduleID]
	k.mu.RUnlock()
	return ok
}

// TerminalTheme returns the active *terminal.Theme synchronized with UITheme.
func (k *Kernel) TerminalTheme() *terminal.Theme {
	if k.App != nil && k.App.TermTheme != nil {
		if th := k.App.TermTheme.Peek(); th != nil {
			return th
		}
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.termTheme != nil {
		return k.termTheme
	}
	return terminal.DarkTheme()
}

// SetTheme updates both the Workbench UITheme and synchronized TerminalTheme.
func (k *Kernel) SetTheme(themeName string) {
	if k.App != nil {
		k.App.ApplyBuiltinTheme(themeName)
		return
	}
	uiTheme, termTheme := DeriveThemeFromTerminal(themeName)
	k.mu.Lock()
	k.termTheme = termTheme
	k.mu.Unlock()
	k.ThemeName.Set(themeName)
	k.UITheme.Set(uiTheme)
}

// RegisterCatalog merges localized key-value maps ("en", "zh-CN", "zh-TW", "ja")
// contributed by a feature module.
func (k *Kernel) RegisterCatalog(catalog map[string]map[string]string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for loc, entries := range catalog {
		dst, ok := k.i18n[loc]
		if !ok {
			dst = make(map[string]string, len(entries))
			k.i18n[loc] = dst
		}
		for key, val := range entries {
			dst[key] = val
		}
	}
}

// T resolves a localized UI string reactively (subscribing to k.Locale).
func (k *Kernel) T(key, fallback string) string {
	loc := k.Locale.Get()
	return k.lookupLocale(loc, key, fallback)
}

// TP resolves a localized UI string without creating a reactive subscription.
func (k *Kernel) TP(key, fallback string) string {
	loc := k.Locale.Peek()
	return k.lookupLocale(loc, key, fallback)
}

func (k *Kernel) lookupLocale(loc, key, fallback string) string {
	if key == "" {
		return fallback
	}
	k.mu.RLock()
	if m, ok := k.i18n[loc]; ok {
		if v, exists := m[key]; exists && v != "" {
			k.mu.RUnlock()
			return v
		}
	}
	if m, ok := k.i18n["en"]; ok {
		if v, exists := m[key]; exists && v != "" {
			k.mu.RUnlock()
			return v
		}
	}
	k.mu.RUnlock()

	if k.App != nil {
		if v := workbench.LookupTranslation(loc, key); v != "" && v != key {
			return v
		}
	}
	if fallback != "" {
		return fallback
	}
	return key
}

// RegisterPanel mounts a custom dockable panel into SlotLeft, SlotRight, or SlotBottom.
func (k *Kernel) RegisterPanel(p PanelSpec) {
	k.mu.Lock()
	k.panels = append(k.panels, p)
	k.mu.Unlock()
}

// RegisterLauncher mounts a custom workspace entry point into menus, Welcome Hub, and Command Palette.
func (k *Kernel) RegisterLauncher(l LauncherSpec) {
	k.mu.Lock()
	k.launchers = append(k.launchers, l)
	k.mu.Unlock()
}

// RegisterCommand registers a global command action and optional shortcut.
func (k *Kernel) RegisterCommand(c CommandSpec) {
	k.mu.Lock()
	k.commands = append(k.commands, c)
	k.mu.Unlock()
}

// RegisterStatusItem registers a live status bar telemetry widget.
func (k *Kernel) RegisterStatusItem(item StatusItemSpec) {
	k.mu.Lock()
	k.statusItems = append(k.statusItems, item)
	k.mu.Unlock()
}

// RegisterSettingsSection adds a module-owned tab to the unified Settings metadata.
func (k *Kernel) RegisterSettingsSection(sec SettingsSectionSpec) {
	k.mu.Lock()
	k.settingsSections = append(k.settingsSections, sec)
	k.mu.Unlock()
}

// RegisterCLIHook adds module-specific command-line flags and headless runners.
func (k *Kernel) RegisterCLIHook(hook CLIHookSpec) {
	k.mu.Lock()
	k.cliHooks = append(k.cliHooks, hook)
	k.mu.Unlock()
}

// RegisterLifecycle hooks into Kernel startup, close guard, and shutdown.
func (k *Kernel) RegisterLifecycle(lc LifecycleSpec) {
	k.mu.Lock()
	k.lifecycles = append(k.lifecycles, lc)
	k.mu.Unlock()
}

// PanelsForSlot returns all registered custom panels assigned to slot.
func (k *Kernel) PanelsForSlot(slot SlotKind) []PanelSpec {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var out []PanelSpec
	for _, p := range k.panels {
		if p.Slot == slot {
			out = append(out, p)
		}
	}
	return out
}

// FocusPanel reveals slot and activates panelID inside the workbench dock.
func (k *Kernel) FocusPanel(panelID string) bool {
	if k.App != nil {
		for _, pid := range k.App.EffectivePanelIDs() {
			if string(pid) == panelID || string(pid) == "custom:"+panelID {
				k.App.RevealPanel(pid)
				return true
			}
		}
	}
	k.mu.RLock()
	var found *PanelSpec
	for i := range k.panels {
		if k.panels[i].ID == panelID {
			cp := k.panels[i]
			found = &cp
			break
		}
	}
	k.mu.RUnlock()
	if found == nil {
		return false
	}
	switch found.Slot {
	case SlotLeft:
		k.ActiveLeftPanel.Set(found.ID)
		k.LeftOpen.Set(true)
	case SlotRight:
		k.ActiveRightPanel.Set(found.ID)
		k.RightOpen.Set(true)
	case SlotBottom:
		k.ActiveBottomPanel.Set(found.ID)
		k.BottomOpen.Set(true)
	}
	return true
}

// NextID generates a unique monotonic identifier with prefix.
func (k *Kernel) NextID(prefix string) string {
	n := k.seqCounter.Add(1)
	return fmt.Sprintf("%s-%d", prefix, n)
}

type tabCloseTracker struct {
	mu     sync.Mutex
	closed bool
	fn     func() bool
}

func (g *tabCloseTracker) run() bool {
	if g == nil || g.fn == nil {
		return true
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return true
	}
	ok := g.fn()
	if ok {
		g.closed = true
	}
	g.mu.Unlock()
	return ok
}

func (k *Kernel) removeTabSpec(tabID string) {
	cur := k.Tabs.Peek()
	next := make([]*TabSpec, 0, len(cur))
	changed := false
	for _, t := range cur {
		if t.ID == tabID {
			changed = true
			continue
		}
		next = append(next, t)
	}
	if changed {
		k.Tabs.Set(next)
	}
}

// OpenTab mounts tab into the production center workspace (and N-ary SplitTree) and focuses it.
func (k *Kernel) OpenTab(tab *TabSpec) string {
	if tab == nil {
		return ""
	}
	if strings.TrimSpace(tab.ID) == "" {
		tab.ID = k.NextID("tab")
	}
	if tab.Title == nil {
		tab.Title = ui.NewSignal(tab.ID)
	}
	if !tab.Closable {
		tab.Closable = true
	}

	cur := append([]*TabSpec(nil), k.Tabs.Peek()...)
	for _, existing := range cur {
		if existing.ID == tab.ID || (tab.Kind != "" && existing.Kind == tab.Kind) {
			k.FocusTab(existing.ID)
			return existing.ID
		}
	}

	tracker := &tabCloseTracker{fn: tab.OnClose}
	ts := tab
	wrappedOnClose := func() bool {
		if !tracker.run() {
			return false
		}
		k.removeTabSpec(ts.ID)
		return true
	}
	ts.OnClose = wrappedOnClose

	if k.App != nil {
		mounted := k.App.OpenCustomStudioTab(
			ts.ID,
			ts.Kind,
			ts.ModuleID,
			ts.Title,
			ts.AccentHex,
			ts.Closable,
			func() {
				if ts.Render != nil {
					ts.Render(k)
				}
			},
			ts.OnActivate,
			wrappedOnClose,
		)
		if mounted != nil {
			ts.ID = mounted.ID
			for _, existing := range k.Tabs.Peek() {
				if existing.ID == mounted.ID {
					k.FocusTab(mounted.ID)
					return mounted.ID
				}
			}
		}
	}

	next := append(append([]*TabSpec(nil), k.Tabs.Peek()...), ts)
	k.Tabs.Set(next)
	if k.App == nil {
		k.FocusTab(ts.ID)
	}
	return ts.ID
}

// FocusTab activates tabID in the primary workspace pane.
func (k *Kernel) FocusTab(tabID string) {
	if k.App != nil {
		for _, t := range k.App.Tabs.Peek() {
			if t != nil && t.ID == tabID {
				k.App.ActiveTabID.Set(tabID)
				k.App.FocusedTabID.Set(tabID)
				break
			}
		}
	}
	for _, t := range k.Tabs.Peek() {
		if t.ID == tabID {
			k.ActiveTabID.Set(tabID)
			if t.OnActivate != nil {
				t.OnActivate()
			}
			return
		}
	}
}

// ActiveTab returns the currently focused *TabSpec if opened via OpenTab, or a synthesized descriptor.
func (k *Kernel) ActiveTab() *TabSpec {
	id := k.ActiveTabID.Peek()
	if id == "" {
		return nil
	}
	for _, t := range k.Tabs.Peek() {
		if t.ID == id {
			return t
		}
	}
	if k.App != nil {
		if cur := k.App.ActiveTab(); cur != nil {
			return &TabSpec{
				ID:        cur.ID,
				Kind:      tabSyntheticKind(cur),
				ModuleID:  cur.CustomModuleID,
				Title:     cur.Title,
				AccentHex: cur.BadgeHex,
				Closable:  !cur.IsPinnedPeek(),
			}
		}
	}
	return nil
}

func tabSyntheticKind(t *workbench.TabSession) string {
	if t == nil {
		return ""
	}
	if t.Kind == workbench.TabKindCustom && t.CustomSubKind != "" {
		return t.CustomSubKind
	}
	if t.Kind == workbench.TabKindSession && strings.HasPrefix(strings.ToLower(t.RawURI), "mydesk://") {
		return "mydesk.viewer"
	}
	return string(t.Kind)
}

// FindTabByKind returns the first open tab matching kind across both custom and native workbench tabs.
func (k *Kernel) FindTabByKind(kind string) *TabSpec {
	for _, t := range k.Tabs.Peek() {
		if t.Kind == kind {
			return t
		}
	}
	if k.App != nil {
		for _, cur := range k.App.Tabs.Peek() {
			if cur == nil {
				continue
			}
			if tabSyntheticKind(cur) == kind || string(cur.Kind) == kind {
				return &TabSpec{
					ID:        cur.ID,
					Kind:      kind,
					ModuleID:  cur.CustomModuleID,
					Title:     cur.Title,
					AccentHex: cur.BadgeHex,
					Closable:  !cur.IsPinnedPeek(),
				}
			}
		}
	}
	return nil
}

// CloseTab invokes the tab's OnClose hook and removes it from the workspace.
func (k *Kernel) CloseTab(tabID string) bool {
	if k.App != nil {
		before := len(k.App.Tabs.Peek())
		k.App.CloseTab(tabID)
		if len(k.App.Tabs.Peek()) < before {
			cur := k.Tabs.Peek()
			next := make([]*TabSpec, 0, len(cur))
			for _, t := range cur {
				if t.ID != tabID {
					next = append(next, t)
				}
			}
			k.Tabs.Set(next)
			return true
		}
	}

	cur := k.Tabs.Peek()
	idx := -1
	var target *TabSpec
	for i, t := range cur {
		if t.ID == tabID {
			idx = i
			target = t
			break
		}
	}
	if idx < 0 || target == nil {
		return false
	}
	if target.OnClose != nil && !target.OnClose() {
		return false
	}
	next := make([]*TabSpec, 0, len(cur)-1)
	next = append(next, cur[:idx]...)
	next = append(next, cur[idx+1:]...)
	k.Tabs.Set(next)
	return true
}

// ToggleSplitWorkspace toggles a side-by-side split pane in the center workspace.
func (k *Kernel) ToggleSplitWorkspace() {
	if k.App != nil {
		if k.App.IsWorkspaceSplit() {
			k.App.CloseWorkspaceSplit()
		} else if cur := k.App.ActiveTab(); cur != nil {
			k.App.SplitWorkspaceDirection(cur, workbench.SplitRight)
		}
		return
	}
}

// SetStatus updates the bottom status banner thread-safely.
func (k *Kernel) SetStatus(msg string) {
	k.PostUI(func() {
		k.StatusBanner.Set(msg)
	})
}

// SpawnTask runs fn asynchronously under Kernel's task scheduler, updating
// progress telemetry and canceling cleanly on application shutdown.
func (k *Kernel) SpawnTask(moduleID, title string, fn func(ctx context.Context, report func(pct int, detail string)) error) string {
	taskID := k.NextID("task")
	ctx, cancel := context.WithCancel(context.Background())

	k.taskMu.Lock()
	k.taskCancels[taskID] = cancel
	k.taskMu.Unlock()
	k.activeTasks.Add(1)
	k.taskWG.Add(1)

	info := TaskInfo{
		ID:          taskID,
		ModuleID:    moduleID,
		Title:       title,
		ProgressPct: 0,
		Status:      TaskRunning,
	}
	k.upsertTask(info)

	report := func(pct int, detail string) {
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		k.upsertTask(TaskInfo{
			ID:          taskID,
			ModuleID:    moduleID,
			Title:       title,
			Detail:      detail,
			ProgressPct: pct,
			Status:      TaskRunning,
		})
	}

	go func() {
		defer k.taskWG.Done()
		err := fn(ctx, report)
		k.taskMu.Lock()
		delete(k.taskCancels, taskID)
		k.taskMu.Unlock()
		k.activeTasks.Add(-1)

		final := TaskInfo{
			ID:          taskID,
			ModuleID:    moduleID,
			Title:       title,
			ProgressPct: 100,
			Status:      TaskCompleted,
		}
		if ctx.Err() != nil {
			final.Status = TaskCanceled
			final.ErrText = ctx.Err().Error()
		} else if err != nil {
			final.Status = TaskFailed
			final.ErrText = err.Error()
		}
		k.upsertTask(final)
	}()
	return taskID
}

func (k *Kernel) upsertTask(updated TaskInfo) {
	k.PostUI(func() {
		cur := append([]TaskInfo(nil), k.Tasks.Peek()...)
		replaced := false
		for i := range cur {
			if cur[i].ID == updated.ID {
				cur[i] = updated
				replaced = true
				break
			}
		}
		if !replaced {
			cur = append(cur, updated)
		}
		if len(cur) > 32 {
			cur = cur[len(cur)-32:]
		}
		k.Tasks.Set(cur)
	})
}

// CancelTask cancels an in-flight scheduled task by ID.
func (k *Kernel) CancelTask(taskID string) {
	k.taskMu.Lock()
	cancel, ok := k.taskCancels[taskID]
	k.taskMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

// ActiveTaskCount returns the count of currently running scheduled tasks.
func (k *Kernel) ActiveTaskCount() int {
	return int(k.activeTasks.Load())
}

// DispatchCLI parses args across all registered module CLI hooks and executes
// any matching headless daemon/utility entrypoint before GUI launch.
func (k *Kernel) DispatchCLI(ctx context.Context, args []string) (handled bool, exitCode int, err error) {
	_, handled, exitCode, err = k.dispatchCLIWithLaunchOpts(ctx, args)
	return handled, exitCode, err
}

type guiLaunchCLIFlags struct {
	connectURI   string
	connectMode  string
	workDir      string
	initZoom     string
	devTools     bool
	experimental bool
	autostart    bool
}

func (k *Kernel) dispatchCLIWithLaunchOpts(ctx context.Context, args []string) (opts guiLaunchCLIFlags, handled bool, exitCode int, err error) {
	k.mu.RLock()
	hooks := append([]CLIHookSpec(nil), k.cliHooks...)
	k.mu.RUnlock()

	fs := flag.NewFlagSet(k.Spec.ID, flag.ContinueOnError)
	fs.StringVar(&opts.connectURI, "connect", "", "Connect immediately to target URI on window launch")
	fs.StringVar(&opts.connectMode, "mode", "", "Initial view mode for --connect (vt, split, hex, vfs, desktop)")
	fs.StringVar(&opts.workDir, "workdir", "", "Initial local shell working directory")
	fs.StringVar(&opts.initZoom, "zoom", "", "Initial interface zoom multiplier or percentage (e.g. 1.25x or 125%)")
	fs.BoolVar(&opts.devTools, "devtools", false, "Enable MyGo UI Inspector")
	fs.BoolVar(&opts.experimental, "experimental", false, "Enable experimental extended features")
	fs.BoolVar(&opts.autostart, "autostart", false, "Internal marker when launched automatically at OS login")
	showVer := fs.Bool("version", false, "Print version, mounted modules, and copyright information")

	for _, h := range hooks {
		if h.RegisterFlags != nil {
			h.RegisterFlags(fs)
		}
	}
	if parseErr := fs.Parse(args); parseErr != nil {
		return opts, true, 2, parseErr
	}
	if opts.connectURI == "" && fs.NArg() > 0 && strings.Contains(fs.Arg(0), "://") {
		opts.connectURI = strings.TrimSpace(fs.Arg(0))
	}
	for _, h := range hooks {
		if h.TryHandle != nil {
			ok, code, hErr := h.TryHandle(ctx)
			if ok {
				return opts, true, code, hErr
			}
		}
	}
	if *showVer {
		if strings.EqualFold(k.Spec.ID, "myterm") && k.App != nil && k.App.HasAllBuiltinFeatures() {
			fmt.Println(workbench.FormatVersionAndCopyrightReport())
		} else {
			fmt.Printf("%s v%s (modules: %s)\n%s\n", k.Spec.Title, k.Spec.Version, strings.Join(k.MountedModules(), ", "), workbench.AppCopyright)
		}
		return opts, true, 0, nil
	}
	return opts, false, 0, nil
}

// RequestClose checks all module BeforeClose hooks and AppState's active-connection close guard.
func (k *Kernel) RequestClose() bool {
	if k.forceQuit.Load() || (k.App != nil && k.App.ForceQuitConfirmed()) {
		return true
	}
	k.mu.RLock()
	hooks := append([]LifecycleSpec(nil), k.lifecycles...)
	k.mu.RUnlock()

	for _, h := range hooks {
		if h.BeforeClose != nil {
			allow, reason := h.BeforeClose(k)
			if !allow {
				if strings.TrimSpace(reason) == "" {
					reason = fmt.Sprintf("Module %q has active sessions or unsaved changes.", h.ModuleID)
				}
				k.PostUI(func() {
					k.CloseGuardReason.Set(reason)
					k.CloseGuardOpen.Set(true)
					if k.App != nil && k.App.CloseGuardUI != nil {
						k.App.CloseGuardUI.ActiveCount.Set(1)
						k.App.CloseGuardUI.SummaryItems.Set([]string{reason})
						k.App.CloseGuardUI.Open.Set(true)
					}
				})
				return false
			}
		}
	}
	if k.App != nil {
		return k.App.RequestApplicationClose()
	}
	return true
}

// ConfirmForceClose bypasses remaining close guards and shuts down cleanly.
func (k *Kernel) ConfirmForceClose() {
	k.forceQuit.Store(true)
	k.PostUI(func() {
		k.CloseGuardOpen.Set(false)
		if k.App != nil && k.App.CloseGuardUI != nil {
			k.App.CloseGuardUI.Open.Set(false)
		}
	})
}

// Shutdown cancels running tasks, runs module OnShutdown hooks, and tears down all AppState sessions/daemons.
func (k *Kernel) Shutdown() {
	k.shutOnce.Do(func() {
		k.taskMu.Lock()
		cancels := make([]context.CancelFunc, 0, len(k.taskCancels))
		for _, fn := range k.taskCancels {
			cancels = append(cancels, fn)
		}
		k.taskCancels = make(map[string]context.CancelFunc)
		k.taskMu.Unlock()
		for _, cancel := range cancels {
			cancel()
		}
		k.taskWG.Wait()

		for _, t := range append([]*TabSpec(nil), k.Tabs.Peek()...) {
			if t.OnClose != nil {
				_ = t.OnClose()
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		k.mu.RLock()
		hooks := append([]LifecycleSpec(nil), k.lifecycles...)
		k.mu.RUnlock()
		for i := len(hooks) - 1; i >= 0; i-- {
			if hooks[i].OnShutdown != nil {
				hooks[i].OnShutdown(ctx, k)
			}
		}

		if k.App != nil {
			k.App.ShutdownAllRemoteServicesAndSessions()
		}
	})
}
