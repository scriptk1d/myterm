// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package s3cloud provides a decoupled Multi-Vendor S3 Object Storage, WebDAV,
// FTP/FTPS, and TFTP Cloud VFS module for the composable workbench kernel.
// It activates the production pkg/workbench Multi-Vendor S3 Manager (AWS, R2,
// OSS, COS, GCS, Spaces, B2, Wasabi, Hetzner, MinIO) and cloud VFS drivers.
package s3cloud

import (
	"errors"

	"myterm/pkg/protocol"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "s3cloud"

// Config configures startup options for the S3 & Cloud Storage module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Cloud Storage Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Multi-Vendor S3 Manager automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module, wb.VFSProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg    Config
	kernel *wb.Kernel
}

// New constructs a decoupled Multi-Vendor S3 & Cloud VFS module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.EnableFeature(workbench.FeatS3Cloud)

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab && kern.App != nil {
				kern.App.OpenS3ManagerModal()
			}
		},
	})

	wb.Provide[wb.VFSProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)
	return nil
}

func (m *Module) ProviderID() string { return ModuleID }

func (m *Module) ActiveVFSMounts() []wb.VFSMountInfo {
	if m.kernel == nil || m.kernel.App == nil {
		return nil
	}
	var out []wb.VFSMountInfo
	for _, t := range m.kernel.App.Tabs.Peek() {
		if t == nil || t.Kind != workbench.TabKindSession {
			continue
		}
		sch := workbench.ExtractURIScheme(t.RawURI)
		switch sch {
		case "s3", "s3s", "webdav", "webdavs", "ftp", "ftps", "tftp":
			if vfs, ok := t.Session().(protocol.VFSSession); ok && vfs != nil {
				out = append(out, wb.VFSMountInfo{
					ID:       t.ID,
					ModuleID: ModuleID,
					Label:    t.Title.Peek(),
					Scheme:   sch,
					RootPath: "/",
					VFS:      vfs,
				})
			}
		}
	}
	return out
}

func (m *Module) Schemes() []string {
	return []string{"s3", "s3s", "webdav", "webdavs", "ftp", "ftps", "tftp"}
}

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	if k == nil || k.App == nil {
		return errors.New("s3cloud: workbench app unavailable")
	}
	k.App.OpenProtocolSessionAsync(
		k.App.DisplayURIPeek(rawURI),
		rawURI,
		workbench.ProtocolAccentHexForURI(rawURI),
		workbench.ViewModeVFS,
		nil,
		nil,
	)
	return nil
}
