// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"flag"

	mygo "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"
)

// Module is the sole contract every pluggable feature package implements to
// participate in a workbench application. Feature modules must never import
// sibling feature modules; all cross-module collaboration happens through
// typed capabilities registered on Kernel.
type Module interface {
	ID() string
	Register(k *Kernel) error
}

// AppSpec declaratively describes a complete assembled desktop tool.
type AppSpec struct {
	ID              string
	Title           string
	Version         string
	StoreDir        string
	EphemeralVault  bool
	MasterPassword  string
	DefaultLocale   string
	DefaultTheme    string
	InitialZoomPct  int
	Width           int
	Height          int
	EnableDevTools  bool
	Modules         []Module
	OnReady         func(k *Kernel)
	PlatformPreInit func()
	OnWindowCreated func(win *mygo.Window)
}

// SlotKind identifies a standard dockable region around the center workspace.
type SlotKind string

const (
	SlotLeft   SlotKind = "left"
	SlotRight  SlotKind = "right"
	SlotBottom SlotKind = "bottom"
)

// PanelSpec mounts a dockable side or bottom panel into a Kernel slot.
type PanelSpec struct {
	ID            string
	ModuleID      string
	TitleKey      string
	FallbackTitle string
	Slot          SlotKind
	DefaultOpen   bool
	Order         int
	BadgeText     func(k *Kernel) string
	Render        func(k *Kernel)
}

// TabSpec mounts a primary document, session, or studio tab in the center
// workspace (supporting both single-pane and N-ary split views).
type TabSpec struct {
	ID         string
	Kind       string
	ModuleID   string
	Title      *ui.Signal[string]
	Badge      string
	AccentHex  string
	Closable   bool
	OnActivate func()
	OnClose    func() bool
	Render     func(k *Kernel)
}

// LauncherSpec registers a single unified entry point into the Main View
// (exposed in the top workbench menus, Welcome grid, and Command Palette).
type LauncherSpec struct {
	ID            string
	ModuleID      string
	TitleKey      string
	FallbackTitle string
	DescKey       string
	FallbackDesc  string
	Badge         string
	AccentHex     string
	ShortcutLabel string
	Order         int
	OnLaunch      func(k *Kernel)
}

// CommandSpec registers an action in the global Command Palette and optional
// keyboard shortcut dispatcher.
type CommandSpec struct {
	ID            string
	ModuleID      string
	TitleKey      string
	FallbackTitle string
	ShortcutMod   ui.Modifiers
	ShortcutKey   ui.Key
	ShortcutLabel string
	Run           func(k *Kernel)
}

// StatusItemSpec contributes a live reactive telemetry item to the bottom
// status bar.
type StatusItemSpec struct {
	ID         string
	ModuleID   string
	AlignRight bool
	Order      int
	Text       func(k *Kernel) string
	OnClick    func(k *Kernel)
}

// SettingsSectionSpec contributes a module-scoped page to the unified Settings
// modal dialog.
type SettingsSectionSpec struct {
	ID            string
	ModuleID      string
	TitleKey      string
	FallbackTitle string
	Order         int
	Render        func(k *Kernel)
}

// CLIHookSpec allows modules (such as MyDesk relay/service daemons or WireGuard
// Wintun helpers) to register optional command-line flags and headless daemon
// entrypoints without polluting applications that do not mount the module.
type CLIHookSpec struct {
	ModuleID      string
	RegisterFlags func(fs *flag.FlagSet)
	TryHandle     func(ctx context.Context) (handled bool, exitCode int, err error)
}

// LifecycleSpec hooks into application startup, graceful window close checks,
// and final shutdown cleanup.
type LifecycleSpec struct {
	ModuleID    string
	OnStart     func(k *Kernel)
	BeforeClose func(k *Kernel) (allow bool, reason string)
	OnShutdown  func(ctx context.Context, k *Kernel)
}

// TaskStatus describes the execution state of a managed background job.
type TaskStatus string

const (
	TaskRunning   TaskStatus = "running"
	TaskCompleted TaskStatus = "completed"
	TaskFailed    TaskStatus = "failed"
	TaskCanceled  TaskStatus = "canceled"
)

// TaskInfo snapshots a background task managed by Kernel's task scheduler.
type TaskInfo struct {
	ID          string
	ModuleID    string
	Title       string
	Detail      string
	ProgressPct int
	Status      TaskStatus
	ErrText     string
}
