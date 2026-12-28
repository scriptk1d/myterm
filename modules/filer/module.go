// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package filer provides a decoupled Local & Virtual File Browser module for
// the composable workbench kernel. It mounts the production pkg/workbench File
// Manager (supporting local OS navigation, remote SFTP/S3/WebDAV/FTP/Serial VFS,
// Directory Sync, Search, Chmod, Popup Text Editor, and 1-click CryptoLab or
// Terminal synergy when co-mounted).
package filer

import (
	"errors"
	"strings"

	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "filer"

// Config controls startup defaults for the File Browser module.
type Config struct {
	AutoOpenTab     bool
	InitialPath     string
	MountSidebar    bool
	sidebarExplicit bool
}

// Option customizes a File Browser Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts a full-workspace File Browser studio tab on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithInitialPath overrides the initial directory opened by Local Filesystem.
func WithInitialPath(dir string) Option {
	return func(c *Config) { c.InitialPath = dir }
}

// WithSidebarPanel explicitly controls whether PanelFiler docks in SlotLeft.
func WithSidebarPanel(enable bool) Option {
	return func(c *Config) {
		c.MountSidebar = enable
		c.sidebarExplicit = true
	}
}

// Module implements wb.Module and wb.URIOpenerCap ("file").
type Module struct {
	cfg Config
}

// New constructs a decoupled File Browser module.
func New(opts ...Option) *Module {
	cfg := Config{
		MountSidebar: true,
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
	k.EnableFeature(workbench.FeatFiler)

	if m.cfg.sidebarExplicit && !m.cfg.MountSidebar {
		k.HideBuiltinPanel(workbench.PanelFiler)
	} else if m.cfg.AutoOpenTab && !m.cfg.sidebarExplicit {
		k.HideBuiltinPanel(workbench.PanelFiler)
	}

	if initDir := strings.TrimSpace(m.cfg.InitialPath); initDir != "" {
		k.RegisterPostInit(func(app *workbench.AppState) {
			app.BindFilerToLocal(initDir)
		})
	}

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenFilerStudioTab(m.cfg.InitialPath)
			}
		},
	})

	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) Schemes() []string { return []string{"file"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("filer: workbench app unavailable")
	}
	dir := strings.TrimPrefix(strings.TrimSpace(rawURI), "file://")
	k.App.OpenFilerStudioTab(dir)
	return nil
}
