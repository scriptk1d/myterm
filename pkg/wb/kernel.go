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

	"github.com/egoist/mygo/ui"
	terminal "myterm/pkg/vtterm"
)

// Kernel is the central, domain-agnostic orchestrator managing mounted modules,
// UI slots, workspace tabs, split panes, scoped persistence, capabilities,
// background tasks, and graceful shutdown guards.
type Kernel struct {
	Spec  AppSpec
	Store *ScopedStore

	// Reactive UI signals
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

	mu               sync.RWMutex
	uiCtx            *ui.Context
	termTheme        *terminal.Theme
	moduleOrder      []string
	modulesByID      map[string]Module
	panels           []PanelSpec
	launchers        []LauncherSpec
	commands         []CommandSpec
	statusItems      []StatusItemSpec
	settingsSections []SettingsSectionSpec
	cliHooks         []CLIHookSpec
	lifecycles       []LifecycleSpec
	i18n             map[string]map[string]string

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
// in deterministic order without opening an OS window yet (enabling both real
// OS runs via Run and headless 1440x900 GUI tests via ui.NewTester).
func NewKernel(spec AppSpec) (*Kernel, error) {
	if strings.TrimSpace(spec.ID) == "" {
		spec.ID = "myterm-wb"
	}
	if strings.TrimSpace(spec.Title) == "" {
		spec.Title = spec.ID
	}
	if strings.TrimSpace(spec.Version) == "" {
		spec.Version = "2.3.6-beta.7"
	}
	if strings.TrimSpace(spec.DefaultLocale) == "" {
		spec.DefaultLocale = "en"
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
	if storeDir == "" {
		if cfgBase, err := os.UserConfigDir(); err == nil && cfgBase != "" {
			storeDir = filepath.Join(cfgBase, sanitizeNamespace(spec.ID))
		}
	}

	uiTheme, termTheme := DeriveThemeFromTerminal(spec.DefaultTheme)

	k := &Kernel{
		Spec:               spec,
		Store:              NewScopedStore(storeDir, spec.MasterPassword),
		Locale:             ui.NewSignal(spec.DefaultLocale),
		ThemeName:          ui.NewSignal(spec.DefaultTheme),
		UITheme:            ui.NewSignal(uiTheme),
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
		ActiveSettingsTab:  ui.NewSignal("wb.general"),
		CloseGuardOpen:     ui.NewSignal(false),
		CloseGuardReason:   ui.NewSignal(""),
		StatusBanner:       ui.NewSignal("Ready"),
		Tasks:              ui.NewSignalFunc([]TaskInfo{}, slices.Equal[[]TaskInfo]),
		CapabilityRevision: ui.NewSignal(0),
		termTheme:          termTheme,
		modulesByID:        make(map[string]Module),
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
	return k, nil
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

// BindUIContext associates the live MyGo *ui.Context with Kernel for thread-safe
// PostUI marshaling from background goroutines.
func (k *Kernel) BindUIContext(ctx *ui.Context) {
	k.mu.Lock()
	k.uiCtx = ctx
	k.mu.Unlock()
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
		ctx.Post(fn)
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
// dynamic capability state (such as unlocking a KeePass vault or connecting an
// SSH session that exposes a new SFTP VFS mount).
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
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.termTheme != nil {
		return k.termTheme
	}
	return terminal.DarkTheme()
}

// SetTheme updates both the Workbench UITheme and synchronized TerminalTheme.
func (k *Kernel) SetTheme(themeName string) {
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
	defer k.mu.RUnlock()
	if m, ok := k.i18n[loc]; ok {
		if v, exists := m[key]; exists && v != "" {
			return v
		}
	}
	if m, ok := k.i18n["en"]; ok {
		if v, exists := m[key]; exists && v != "" {
			return v
		}
	}
	if fallback != "" {
		return fallback
	}
	return key
}

// RegisterPanel mounts a dockable panel into SlotLeft, SlotRight, or SlotBottom.
func (k *Kernel) RegisterPanel(p PanelSpec) {
	k.mu.Lock()
	k.panels = append(k.panels, p)
	k.mu.Unlock()
}

// RegisterLauncher mounts a unified workspace entry point into the top bar,
// Welcome screen, and Command Palette.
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

// RegisterSettingsSection adds a module-owned tab to the unified Settings dialog.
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

// PanelsForSlot returns all registered panels assigned to slot.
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

// FocusPanel reveals slot and activates panelID inside it.
func (k *Kernel) FocusPanel(panelID string) bool {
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

// OpenTab mounts tab into the center workspace and focuses it.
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
		// Default workspace tabs to closable unless explicitly pinned.
		tab.Closable = true
	}
	cur := append([]*TabSpec(nil), k.Tabs.Peek()...)
	for _, existing := range cur {
		if existing.ID == tab.ID {
			k.FocusTab(tab.ID)
			return tab.ID
		}
	}
	cur = append(cur, tab)
	k.Tabs.Set(cur)
	k.FocusTab(tab.ID)
	return tab.ID
}

// FocusTab activates tabID in the primary workspace pane.
func (k *Kernel) FocusTab(tabID string) {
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

// ActiveTab returns the currently focused *TabSpec, or nil when none is open.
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
	return nil
}

// FindTabByKind returns the first open tab matching kind, or nil.
func (k *Kernel) FindTabByKind(kind string) *TabSpec {
	for _, t := range k.Tabs.Peek() {
		if t.Kind == kind {
			return t
		}
	}
	return nil
}

// CloseTab invokes the tab's OnClose hook and removes it from the workspace.
func (k *Kernel) CloseTab(tabID string) bool {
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

	if k.SplitTabID.Peek() == tabID {
		k.SplitTabID.Set("")
	}
	if k.ActiveTabID.Peek() == tabID {
		if len(next) == 0 {
			k.ActiveTabID.Set("")
		} else if idx < len(next) {
			k.FocusTab(next[idx].ID)
		} else {
			k.FocusTab(next[len(next)-1].ID)
		}
	}
	return true
}

// ToggleSplitWorkspace toggles a side-by-side secondary pane in the center
// workspace when 2 or more tabs are open.
func (k *Kernel) ToggleSplitWorkspace() {
	if k.SplitTabID.Peek() != "" {
		k.SplitTabID.Set("")
		return
	}
	tabs := k.Tabs.Peek()
	active := k.ActiveTabID.Peek()
	for _, t := range tabs {
		if t.ID != active {
			k.SplitTabID.Set(t.ID)
			return
		}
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
	k.mu.RLock()
	hooks := append([]CLIHookSpec(nil), k.cliHooks...)
	k.mu.RUnlock()
	if len(hooks) == 0 {
		return false, 0, nil
	}
	fs := flag.NewFlagSet(k.Spec.ID, flag.ContinueOnError)
	showVer := fs.Bool("version", false, "Print assembled application version and mounted modules")
	for _, h := range hooks {
		if h.RegisterFlags != nil {
			h.RegisterFlags(fs)
		}
	}
	if parseErr := fs.Parse(args); parseErr != nil {
		return true, 2, parseErr
	}
	if *showVer {
		fmt.Printf("%s v%s (modules: %s)\n", k.Spec.Title, k.Spec.Version, strings.Join(k.MountedModules(), ", "))
		return true, 0, nil
	}
	for _, h := range hooks {
		if h.TryHandle != nil {
			ok, code, hErr := h.TryHandle(ctx)
			if ok {
				return true, code, hErr
			}
		}
	}
	return false, 0, nil
}

// RequestClose checks all module BeforeClose hooks; if any module vetoes close,
// opens the Kernel's Close Guard confirmation modal and returns false.
func (k *Kernel) RequestClose() bool {
	if k.forceQuit.Load() {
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
				})
				return false
			}
		}
	}
	return true
}

// ConfirmForceClose bypasses remaining close guards and shuts down cleanly.
func (k *Kernel) ConfirmForceClose() {
	k.forceQuit.Store(true)
	k.PostUI(func() {
		k.CloseGuardOpen.Set(false)
	})
}

// Shutdown cancels running tasks, closes open tabs, and runs module OnShutdown
// hooks with a bounded timeout.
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
	})
}
