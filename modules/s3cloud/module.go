// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package s3cloud provides a decoupled Multi-Vendor S3 Object Storage, WebDAV,
// and FTP Cloud VFS module for the composable workbench kernel. Powered by
// pkg/s3vendor and pkg/protocol, it consumes wb.CredentialProviderCap for secret
// autofill and provides wb.VFSProviderCap so connected cloud buckets appear
// automatically as browsable filesystems inside File Browser.
package s3cloud

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/s3vendor"
	"myterm/pkg/wb"
)

const ModuleID = "s3cloud"

// SavedBucketProfile persists non-secret cloud endpoint metadata.
type SavedBucketProfile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VendorID  string `json:"vendor_id"`
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	AccessKey string `json:"access_key"`
	UseTLS    bool   `json:"use_tls"`
}

// Config configures startup options for the S3 & Cloud Storage module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Cloud Storage Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the S3 & Cloud VFS Studio automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

type mountedCloud struct {
	id     string
	label  string
	scheme string
	vfs    protocol.VFSSession
}

// Module implements wb.Module, wb.VFSProviderCap, and wb.URIOpenerCap.
type Module struct {
	cfg      Config
	registry *protocol.ProtocolRegistry

	profilesSig  *ui.Signal[[]SavedBucketProfile]
	vendorIDSig  *ui.Signal[string]
	nameSig      *ui.Signal[string]
	endpointSig  *ui.Signal[string]
	regionSig    *ui.Signal[string]
	accountIDSig *ui.Signal[string]
	bucketSig    *ui.Signal[string]
	accessKeySig *ui.Signal[string]
	secretKeySig *ui.Signal[string]
	useTLSSig    *ui.Signal[bool]
	statusSig    *ui.Signal[string]

	mu     sync.RWMutex
	mounts []mountedCloud
}

// New constructs a decoupled Multi-Vendor S3 & Cloud Storage module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:          cfg,
		registry:     protocol.NewDefaultRegistry(),
		profilesSig:  ui.NewSignalFunc([]SavedBucketProfile{}, nil),
		vendorIDSig:  ui.NewSignal("aws"),
		nameSig:      ui.NewSignal(""),
		endpointSig:  ui.NewSignal("s3.us-east-1.amazonaws.com"),
		regionSig:    ui.NewSignal("us-east-1"),
		accountIDSig: ui.NewSignal(""),
		bucketSig:    ui.NewSignal(""),
		accessKeySig: ui.NewSignal(""),
		secretKeySig: ui.NewSignal(""),
		useTLSSig:    ui.NewSignal(true),
		statusSig:    ui.NewSignal("Select a cloud vendor to resolve its canonical S3 endpoint."),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(s3Catalog())

	var saved []SavedBucketProfile
	if ok, err := k.Store.LoadJSON(ModuleID, &saved); err == nil && ok {
		m.profilesSig.Set(saved)
	}

	wb.Provide[wb.VFSProviderCap](k, m)
	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "s3cloud.open",
		ModuleID:      ModuleID,
		TitleKey:      "s3.launcher_title",
		FallbackTitle: "S3 & Cloud Storage",
		DescKey:       "s3.launcher_desc",
		FallbackDesc:  "Connect AWS S3, Cloudflare R2, OSS, COS, MinIO, WebDAV, and FTP buckets.",
		Badge:         "S3/CLOUD",
		AccentHex:     "#F97316",
		Order:         33,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "s3cloud.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "s3.cmd_open",
		FallbackTitle: "Open S3 & Cloud VFS Studio",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenStudio(kern)
			}
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.mu.Lock()
			list := append([]mountedCloud(nil), m.mounts...)
			m.mounts = nil
			m.mu.Unlock()
			for _, mc := range list {
				if mc.vfs != nil {
					_ = mc.vfs.Close()
				}
			}
		},
	})
	return nil
}

// OpenStudio focuses or creates the S3 & Cloud Storage workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("s3cloud.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "s3cloud-main",
		Kind:      "s3cloud.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("s3.launcher_title", "S3 & Cloud Storage")),
		Badge:     "S3",
		AccentHex: "#F97316",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

func (m *Module) applyVendorPreset(vendorID string) {
	m.vendorIDSig.Set(vendorID)
	spec := s3vendor.LookupVendor(vendorID)
	if spec.DefaultRegion != "" {
		m.regionSig.Set(spec.DefaultRegion)
	}
	m.useTLSSig.Set(spec.DefaultTLS)
	host, region, _ := s3vendor.ResolveEndpoint(vendorID, m.regionSig.Peek(), m.accountIDSig.Peek(), "")
	if host != "" {
		m.endpointSig.Set(host)
	} else if spec.HostExample != "" {
		m.endpointSig.Set(spec.HostExample)
	}
	if region != "" {
		m.regionSig.Set(region)
	}
}

func (m *Module) connectBucket(k *wb.Kernel) error {
	scheme := "s3s"
	if !m.useTLSSig.Peek() {
		scheme = "s3"
	}
	host := strings.TrimSpace(m.endpointSig.Peek())
	bucket := strings.Trim(strings.TrimSpace(m.bucketSig.Peek()), "/")
	ak := strings.TrimSpace(m.accessKeySig.Peek())
	sk := strings.TrimSpace(m.secretKeySig.Peek())
	region := strings.TrimSpace(m.regionSig.Peek())
	_, _, pathStyle := s3vendor.ResolveEndpoint(m.vendorIDSig.Peek(), region, m.accountIDSig.Peek(), host)

	q := url.Values{}
	if region != "" {
		q.Set("region", region)
	}
	if pathStyle {
		q.Set("path_style", "true")
	}
	rawURI := fmt.Sprintf("%s://%s/%s?%s", scheme, host, bucket, q.Encode())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := m.registry.OpenURI(ctx, rawURI, protocol.WithConfigOverrides(protocol.ConfigMap{
		"user":       ak,
		"access_key": ak,
		"password":   sk,
		"secret_key": sk,
		"bucket":     bucket,
		"region":     region,
		"path_style": pathStyle,
	}))
	if err != nil {
		m.statusSig.Set("Connect error: " + err.Error())
		return err
	}
	vfs, ok := sess.(protocol.VFSSession)
	if !ok {
		_ = sess.Close()
		return fmt.Errorf("s3cloud: driver did not return VFSSession")
	}

	label := strings.TrimSpace(m.nameSig.Peek())
	if label == "" {
		label = fmt.Sprintf("S3:%s/%s", m.vendorIDSig.Peek(), bucket)
	}
	m.mu.Lock()
	m.mounts = append(m.mounts, mountedCloud{
		id:     k.NextID("s3mnt"),
		label:  label,
		scheme: scheme,
		vfs:    vfs,
	})
	m.mu.Unlock()

	m.statusSig.Set("Mounted " + label + " (available in File Browser)")
	k.NotifyCapabilitiesChanged()
	k.SetStatus("[S3 Cloud] Mounted " + label)
	return nil
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string { return k.T("s3.launcher_title", "S3 & Cloud Storage") }, func() {
			if k.HasModule("filer") {
				wb.CompactButton("Open File Browser", false, func() {
					_ = wb.DispatchURI(k, "file://")
				})
			}
		})

		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Left: Saved Cloud Profiles
			ui.ScrollView().Style(
				s.Width(320),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(12), s.Gap(8)).Children(func() {
					ui.Dynamic(func() {
						for _, p := range m.profilesSig.Get() {
							prof := p
							ui.Column().Style(
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Gap(4),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								m.vendorIDSig.Set(prof.VendorID)
								m.nameSig.Set(prof.Name)
								m.endpointSig.Set(prof.Endpoint)
								m.regionSig.Set(prof.Region)
								m.bucketSig.Set(prof.Bucket)
								m.accessKeySig.Set(prof.AccessKey)
								m.useTLSSig.Set(prof.UseTLS)
							}).Children(func() {
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									ui.Text(prof.Name).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
									wb.BadgePill(strings.ToUpper(prof.VendorID), "#F97316")
								})
								ui.Text(prof.Endpoint + "/" + prof.Bucket).Style(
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

			// Right: Multi-Vendor Endpoint & Bucket Configurator
			ui.ScrollView().Style(s.Width(0), s.Grow(1), s.Height(s.Fill)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(12)).Children(func() {
					ui.Text("Cloud Storage Vendor Preset").Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
					ui.Dynamic(func() {
						curV := m.vendorIDSig.Get()
						ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
							for _, v := range s3vendor.Vendors() {
								vid := v.ID
								lbl := v.ShortLabel
								if lbl == "" {
									lbl = v.DisplayName
								}
								wb.CompactButton(lbl, curV == vid, func() {
									m.applyVendorPreset(vid)
								})
							}
						})
					})

					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.nameSig, "Profile Name (e.g. Prod Assets R2)", 220)
						wb.StyledInput(m.bucketSig, "Bucket Name", 0)
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.endpointSig, "S3 Endpoint Host", 0)
						wb.StyledInput(m.regionSig, "Region (e.g. auto / us-east-1)", 190)
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						wb.StyledInput(m.accessKeySig, "Access Key ID", 240)
						ui.TextInput(m.secretKeySig).Password(true).Placeholder("Secret Access Key").Style(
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

					// Automatic KeePass CredentialProviderCap Autofill
					ui.Dynamic(func() {
						_ = k.CapabilityRevision.Get()
						creds := wb.CollectMatchingCredentials(k, m.endpointSig.Get())
						if len(creds) == 0 {
							return
						}
						ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
							for _, cr := range creds {
								c := cr
								wb.CompactButton("Vault: "+c.Title, false, func() {
									m.accessKeySig.Set(c.Username)
									m.secretKeySig.Set(c.Password)
								})
							}
						})
					})

					ui.Text(func() string { return m.statusSig.Get() }).Style(
						s.Font("monospace"),
						s.FontSize(11),
						s.TextColor(s.Palette.TextMuted),
					)

					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
						wb.SecondaryButton("Save Profile", func() {
							name := strings.TrimSpace(m.nameSig.Peek())
							if name == "" {
								name = m.vendorIDSig.Peek() + "-" + m.bucketSig.Peek()
							}
							next := append([]SavedBucketProfile(nil), m.profilesSig.Peek()...)
							next = append(next, SavedBucketProfile{
								ID:        k.NextID("s3"),
								Name:      name,
								VendorID:  m.vendorIDSig.Peek(),
								Endpoint:  m.endpointSig.Peek(),
								Region:    m.regionSig.Peek(),
								Bucket:    m.bucketSig.Peek(),
								AccessKey: m.accessKeySig.Peek(),
								UseTLS:    m.useTLSSig.Peek(),
							})
							m.profilesSig.Set(next)
							_ = k.Store.SaveJSON(ModuleID, next)
							m.statusSig.Set("Saved profile " + name)
						})
						wb.PrimaryButton("Mount Cloud Bucket", func() {
							_ = m.connectBucket(k)
						})
					})
				})
			})
		})
	})
}

func (m *Module) ProviderID() string { return ModuleID }

func (m *Module) ActiveVFSMounts() []wb.VFSMountInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]wb.VFSMountInfo, 0, len(m.mounts))
	for _, mc := range m.mounts {
		out = append(out, wb.VFSMountInfo{
			ID:       mc.id,
			ModuleID: ModuleID,
			Label:    mc.label,
			Scheme:   mc.scheme,
			RootPath: "/",
			VFS:      mc.vfs,
		})
	}
	return out
}

func (m *Module) Schemes() []string { return []string{"s3", "s3s", "webdav", "webdavs", "ftp"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	_, cfg, err := protocol.ParseURI(rawURI)
	if err == nil {
		if h, ok := cfg["host"].(string); ok {
			m.endpointSig.Set(h)
		}
	}
	m.OpenStudio(k)
	return nil
}

func s3Catalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"s3.launcher_title": "S3 & Cloud Storage",
			"s3.launcher_desc":  "Connect AWS S3, Cloudflare R2, OSS, COS, MinIO, WebDAV, and FTP buckets.",
			"s3.cmd_open":       "Open S3 & Cloud VFS Studio",
		},
		"zh-CN": {
			"s3.launcher_title": "多云对象存储 S3",
			"s3.launcher_desc":  "支持 AWS S3、Cloudflare R2、阿里云 OSS、腾讯云 COS、MinIO 与 WebDAV 挂载。",
			"s3.cmd_open":       "打开多云对象存储 S3 工坊",
		},
		"zh-TW": {
			"s3.launcher_title": "多雲物件儲存 S3",
			"s3.launcher_desc":  "支援 AWS S3、Cloudflare R2、OSS、COS、MinIO 與 WebDAV 掛載。",
			"s3.cmd_open":       "開啟多雲物件儲存 S3 工坊",
		},
		"ja": {
			"s3.launcher_title": "S3 & クラウドストレージ",
			"s3.launcher_desc":  "AWS S3、Cloudflare R2、OSS、COS、MinIO、WebDAV をマウントします。",
			"s3.cmd_open":       "S3 クラウドスタジオを開く",
		},
	}
}
