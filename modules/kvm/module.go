// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package kvm provides a standalone, pure-Go KVM / Libvirt Virtualization
// Studio module for the composable workbench kernel. Powered by pkg/libvirt, it
// exposes a unified top-level entry point, live hypervisor inventory over
// Libvirt XDR RPC, Quick-Create VM Domain XML generation, virtual NIC and
// multi-port Serial/VirtIO console mutation, and VNC display handoff via
// wb.URIOpenerCap.
package kvm

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/libvirt"
	"myterm/pkg/wb"
)

const ModuleID = "kvm"

// Config controls startup defaults for the KVM Virtualization module.
type Config struct {
	AutoOpenTab bool
	DefaultURI  string
}

// Option customizes a KVM Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the KVM Virtualization Studio automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithDefaultURI sets the default Libvirt connection URI (e.g. "qemu:///system").
func WithDefaultURI(uri string) Option {
	return func(c *Config) { c.DefaultURI = uri }
}

// Module implements wb.Module and wb.URIOpenerCap ("qemu", "qemu+ssh").
type Module struct {
	cfg Config

	mu     sync.Mutex
	client *libvirt.Client

	uriSig        *ui.Signal[string]
	connectedSig  *ui.Signal[bool]
	domainsSig    *ui.Signal[[]libvirt.DomainSummary]
	statusMsgSig  *ui.Signal[string]

	// VM Architect / NIC / Multi-Console Domain XML Builder
	vmNameSig      *ui.Signal[string]
	archSig        *ui.Signal[string]
	firmwareSig    *ui.Signal[string]
	vcpuSig        *ui.Signal[string]
	memMiBSig      *ui.Signal[string]
	diskPathSig    *ui.Signal[string]
	netTypeSig     *ui.Signal[string]
	netSourceSig   *ui.Signal[string]
	nicModelSig    *ui.Signal[string]
	macAddrSig     *ui.Signal[string]
	consoleKindSig *ui.Signal[string]
	domainXMLSig   *ui.Signal[string]
}

// New constructs a decoupled KVM / Libvirt Virtualization Studio module.
func New(opts ...Option) *Module {
	cfg := Config{
		DefaultURI: "qemu:///system",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	m := &Module{
		cfg:            cfg,
		uriSig:         ui.NewSignal(cfg.DefaultURI),
		connectedSig:   ui.NewSignal(false),
		domainsSig:     ui.NewSignalFunc([]libvirt.DomainSummary{}, nil),
		statusMsgSig:   ui.NewSignal("Ready (Offline XML Architect + Live Libvirt XDR RPC)"),
		vmNameSig:      ui.NewSignal("ubuntu-node-01"),
		archSig:        ui.NewSignal("x86_64"),
		firmwareSig:    ui.NewSignal("efi"),
		vcpuSig:        ui.NewSignal("4"),
		memMiBSig:      ui.NewSignal("4096"),
		diskPathSig:    ui.NewSignal("/var/lib/libvirt/images/ubuntu-node-01.qcow2"),
		netTypeSig:     ui.NewSignal("network"),
		netSourceSig:   ui.NewSignal("default"),
		nicModelSig:    ui.NewSignal("virtio"),
		macAddrSig:     ui.NewSignal(libvirt.GenerateRandomKVMGuestMAC()),
		consoleKindSig: ui.NewSignal("serial"),
		domainXMLSig:   ui.NewSignal(""),
	}
	m.RegenerateDomainXML()
	return m
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(kvmCatalog())
	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "kvm.open_studio",
		ModuleID:      ModuleID,
		TitleKey:      "kvm.launcher_title",
		FallbackTitle: "KVM Studio",
		DescKey:       "kvm.launcher_desc",
		FallbackDesc:  "Manage KVM/QEMU hypervisors, virtual NICs, multi-port serial consoles & Domain XML.",
		Badge:         "KVM",
		AccentHex:     "#8B5CF6",
		Order:         35,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "kvm.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "kvm.cmd_open",
		FallbackTitle: "Open KVM / Libvirt Virtualization Studio",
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
			m.disconnect()
		},
	})
	return nil
}

// OpenStudio focuses or creates the KVM Virtualization Studio tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("kvm.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "kvm-main",
		Kind:      "kvm.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("kvm.launcher_title", "KVM Studio")),
		Badge:     "KVM",
		AccentHex: "#8B5CF6",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// RegenerateDomainXML synthesizes a complete Libvirt Domain XML from current UI
// specifications (including Unified Network Source and VNC graphics).
func (m *Module) RegenerateDomainXML() string {
	vcpus, _ := strconv.Atoi(m.vcpuSig.Peek())
	if vcpus <= 0 {
		vcpus = 2
	}
	memMiB, _ := strconv.ParseUint(m.memMiBSig.Peek(), 10, 64)
	if memMiB == 0 {
		memMiB = 2048
	}
	xmlStr, err := libvirt.BuildQuickCreateDomainXML(libvirt.QuickCreateVMSpec{
		Name:        strings.TrimSpace(m.vmNameSig.Peek()),
		Arch:        m.archSig.Peek(),
		Firmware:    m.firmwareSig.Peek(),
		VCPUs:       vcpus,
		MemoryMiB:   memMiB,
		DiskPath:    strings.TrimSpace(m.diskPathSig.Peek()),
		DiskFormat:  "qcow2",
		DiskBus:     "virtio",
		NetworkType: m.netTypeSig.Peek(),
		NetworkSrc:  strings.TrimSpace(m.netSourceSig.Peek()),
		NICModel:    m.nicModelSig.Peek(),
		MACAddress:  strings.TrimSpace(m.macAddrSig.Peek()),
		VNCKeymap:   "en-us",
	})
	if err != nil {
		m.statusMsgSig.Set("XML Error: " + err.Error())
		return ""
	}
	m.domainXMLSig.Set(xmlStr)
	return xmlStr
}

// AppendConsoleToXML attaches an additional serial or virtio console port to
// the generated Domain XML so multi-port console switching works out of the box.
func (m *Module) AppendConsoleToXML() error {
	_, updated, devName, err := libvirt.AttachSerialConsoleToDomainXML(m.domainXMLSig.Peek(), m.consoleKindSig.Peek())
	if err != nil {
		m.statusMsgSig.Set("Console XML error: " + err.Error())
		return err
	}
	m.domainXMLSig.Set(updated)
	m.statusMsgSig.Set("Attached console port " + devName)
	return nil
}

// DomainXML returns the current Domain XML buffer.
func (m *Module) DomainXML() string { return m.domainXMLSig.Peek() }

func (m *Module) connectHypervisor(k *wb.Kernel) {
	uri := strings.TrimSpace(m.uriSig.Peek())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := libvirt.Connect(ctx, libvirt.ConnectOptions{URI: uri})
	if err != nil {
		m.statusMsgSig.Set("Connect failed: " + err.Error())
		k.SetStatus("[KVM] " + err.Error())
		return
	}
	m.mu.Lock()
	if m.client != nil {
		_ = m.client.Close()
	}
	m.client = cli
	m.mu.Unlock()

	m.connectedSig.Set(true)
	if list, lErr := cli.ListDomainSummaries(ctx); lErr == nil {
		m.domainsSig.Set(list)
		m.statusMsgSig.Set(fmt.Sprintf("Connected to %s (%d domains)", uri, len(list)))
	} else {
		m.statusMsgSig.Set("Connected to " + uri)
	}
}

func (m *Module) disconnect() {
	m.mu.Lock()
	cli := m.client
	m.client = nil
	m.mu.Unlock()
	if cli != nil {
		_ = cli.Close()
	}
	m.connectedSig.Set(false)
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Hypervisor Connection Strip
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(38),
			s.Padding(0, 12),
			s.Gap(8),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			wb.StyledInput(m.uriSig, "qemu:///system or qemu+ssh://root@host/system", 340)
			ui.Dynamic(func() {
				if m.connectedSig.Get() {
					wb.DangerButton("Disconnect", func() { m.disconnect() })
				} else {
					wb.PrimaryButton("Connect Libvirt", func() { m.connectHypervisor(k) })
				}
			})
			ui.Text(func() string { return m.statusMsgSig.Get() }).Style(
				s.Font("monospace"),
				s.FontSize(10.5),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
			)
		})

		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Left Pane: VM Inventory + Hardware / NIC / Console Configurator
			ui.ScrollView().Style(
				s.Width(450),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(12)).Children(func() {
					ui.Dynamic(func() {
						doms := m.domainsSig.Get()
						if len(doms) > 0 {
							ui.Text("Hypervisor Domains").Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
							for _, d := range doms {
								dom := d
								ui.Row().Style(
									s.Width(s.Fill),
									s.Padding(8, 10),
									s.Radius(4),
									s.Align(s.Center),
									s.Justify(s.SpaceBetween),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(dom.Ref.Name).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
									wb.CompactButton("Load XML", false, func() {
										if dom.RawXML != "" {
											m.domainXMLSig.Set(dom.RawXML)
										}
									})
								})
							}
						}
					})

					ui.Text(func() string { return k.T("kvm.architect", "VM Hardware, Virtual NIC & Serial Console Architect") }).Style(
						s.FontSize(13),
						s.FontWeight(s.Semibold),
					)

					ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						wb.StyledInput(m.vmNameSig, "VM Name", 0)
						wb.StyledInput(m.vcpuSig, "vCPUs", 70)
						wb.StyledInput(m.memMiBSig, "RAM MiB", 95)
					})

					ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
						for _, arch := range []string{"x86_64", "aarch64"} {
							a := arch
							ui.Dynamic(func() {
								wb.CompactButton(a, m.archSig.Get() == a, func() {
									m.archSig.Set(a)
									m.RegenerateDomainXML()
								})
							})
						}
						for _, fw := range []string{"efi", "bios"} {
							f := fw
							ui.Dynamic(func() {
								wb.CompactButton(strings.ToUpper(f), m.firmwareSig.Get() == f, func() {
									m.firmwareSig.Set(f)
									m.RegenerateDomainXML()
								})
							})
						}
					})

					wb.FullWidthInput(m.diskPathSig, "Primary QCOW2 Disk Path")

					// Unified Network Source & NIC Model Section
					ui.Text("Virtual NIC Source & Adapter Model").Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
					ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
						for _, ntMode := range []string{"network", "bridge", "direct", "user"} {
							mode := ntMode
							ui.Dynamic(func() {
								wb.CompactButton("src:"+mode, m.netTypeSig.Get() == mode, func() {
									m.netTypeSig.Set(mode)
									switch mode {
									case "network":
										m.netSourceSig.Set("default")
									case "bridge":
										m.netSourceSig.Set("br0")
									case "direct":
										m.netSourceSig.Set("eth0")
									default:
										m.netSourceSig.Set("")
									}
									m.RegenerateDomainXML()
								})
							})
						}
					})

					ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						wb.StyledInput(m.netSourceSig, "Network / Bridge / Physical NIC", 0)
						wb.StyledInput(m.macAddrSig, "52:54:00:xx:xx:xx", 155)
						wb.CompactButton("MAC", false, func() {
							m.macAddrSig.Set(libvirt.GenerateRandomKVMGuestMAC())
							m.RegenerateDomainXML()
						})
					})

					ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
						for _, mdl := range []string{"virtio", "e1000e", "rtl8139", "vmxnet3"} {
							model := mdl
							ui.Dynamic(func() {
								wb.CompactButton(model, m.nicModelSig.Get() == model, func() {
									m.nicModelSig.Set(model)
									m.RegenerateDomainXML()
								})
							})
						}
					})

					// Multi-Port Serial / VirtIO Console Hot-Add
					ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Row().Style(s.Gap(5)).Children(func() {
							for _, ck := range []string{"serial", "virtio"} {
								kind := ck
								ui.Dynamic(func() {
									wb.CompactButton("tty:"+kind, m.consoleKindSig.Get() == kind, func() {
										m.consoleKindSig.Set(kind)
									})
								})
							}
						})
						wb.CompactButton("+ Add Console Port", false, func() {
							_ = m.AppendConsoleToXML()
						})
					})

					ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
						wb.SecondaryButton("Generate Domain XML", func() {
							m.RegenerateDomainXML()
						})
						ui.Dynamic(func() {
							if m.connectedSig.Get() {
								wb.PrimaryButton("Define VM on Hypervisor", func() {
									m.mu.Lock()
									cli := m.client
									m.mu.Unlock()
									if cli != nil {
										ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
										defer cancel()
										if ref, err := cli.DefineDomainXML(ctx, m.domainXMLSig.Peek()); err == nil {
											m.statusMsgSig.Set("Defined domain: " + ref.Name)
										} else {
											m.statusMsgSig.Set("Define error: " + err.Error())
										}
									}
								})
							}
						})
					})
				})
			})

			// Right Pane: Live Editable Libvirt Domain XML Inspector
			ui.Column().Style(s.Width(0), s.Grow(1), s.Height(s.Fill), s.Padding(12), s.Gap(8)).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
					ui.Text("Libvirt Domain XML").Style(s.FontSize(12), s.FontWeight(s.Semibold))
					wb.CompactButton("Copy XML", false, func() {
						if ctx := ui.Current(); ctx != nil {
							ctx.WriteClipboard(m.domainXMLSig.Peek())
						}
						k.SetStatus("[KVM] Copied Domain XML to clipboard")
					})
				})
				ui.TextArea(m.domainXMLSig).Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.Padding(10),
					s.Radius(4),
					s.Font("monospace"),
					s.FontSize(11),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.TextColor(s.Palette.Text),
				)
			})
		})
	})
}

func (m *Module) Schemes() []string { return []string{"qemu", "qemu+ssh"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	m.uriSig.Set(rawURI)
	m.OpenStudio(k)
	return nil
}

func kvmCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"kvm.launcher_title": "KVM Studio",
			"kvm.launcher_desc":  "Manage KVM/QEMU hypervisors, virtual NICs, multi-port serial consoles & Domain XML.",
			"kvm.cmd_open":       "Open KVM / Libvirt Virtualization Studio",
			"kvm.architect":      "VM Hardware, Virtual NIC & Serial Console Architect",
		},
		"zh-CN": {
			"kvm.launcher_title": "KVM 虚拟机工坊",
			"kvm.launcher_desc":  "纯 Go Libvirt 虚拟化管理、统一网络源网卡配置、多串口控制台与 Domain XML 工坊。",
			"kvm.cmd_open":       "打开 KVM 虚拟化管理面板",
			"kvm.architect":      "虚拟机硬件、虚拟网卡与多串口架构配置",
		},
		"zh-TW": {
			"kvm.launcher_title": "KVM 虛擬機工坊",
			"kvm.launcher_desc":  "純 Go Libvirt 虛擬化管理、虛擬網卡與多序列埠配置。",
			"kvm.cmd_open":       "開啟 KVM 虛擬化面板",
			"kvm.architect":      "虛擬機硬體、網卡與序列埠配置",
		},
		"ja": {
			"kvm.launcher_title": "KVM スタジオ",
			"kvm.launcher_desc":  "Libvirt 仮想マシン、仮想 NIC、マルチシリアルコンソールを管理します。",
			"kvm.cmd_open":       "KVM 仮想化スタジオを開く",
			"kvm.architect":      "VM ハードウェア・仮想 NIC・コンソール構成",
		},
	}
}
