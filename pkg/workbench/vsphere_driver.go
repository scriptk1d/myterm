// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vsphere_driver.go
 * @brief VMware vSphere / ESXi protocol driver for New Connection (Virtualization category)
 *        and Vault bookmark persistence, styled identically to Proxmox VE and KVM.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/vsphere"
)

// RegisterVSphereDriver registers the VMware vSphere / ESXi protocol driver under
// New Connection -> Virtualization with Vault bookmark persistence.
func RegisterVSphereDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(&VSphereProtocolDriver{App: app})
}

// VSphereProtocolDriver exposes VMware vSphere / ESXi connection schema for New Connection & Bookmarks.
type VSphereProtocolDriver struct {
	App *AppState
}

func (d *VSphereProtocolDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "vsphere",
		DisplayName: "VMware vSphere / ESXi",
		Category:    "Virtualization",
		Description: "Manage VMware vCenter Server clusters and standalone ESXi hosts, virtual machine lifecycle, snapshots, and remote consoles.",
		Schemes:     []string{"vsphere", "esxi"},
	}
}

func (d *VSphereProtocolDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "VMware vSphere / ESXi Connection",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "vCenter / ESXi Host",
				Group:       "Basic",
				Placeholder: "192.168.1.20",
				Type:        protocol.FieldString,
				Required:    true,
			},
			{
				Key:     "port",
				Label:   "HTTPS Port",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 443,
			},
			{
				Key:         "user",
				Label:       "Username",
				Group:       "Authentication",
				Placeholder: "administrator@vsphere.local",
				Type:        protocol.FieldString,
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "datacenter",
				Label:       "Datacenter (Optional)",
				Group:       "Basic",
				Placeholder: "Optional default datacenter",
				Type:        protocol.FieldString,
			},
			{
				Key:     "insecure",
				Label:   "Skip Self-Signed TLS Verification",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: true,
			},
		},
	}
}

func (d *VSphereProtocolDriver) Open(_ context.Context, _ protocol.OpenRequest) (protocol.Session, error) {
	return nil, errors.New("vsphere: open via vSphere Manager tab")
}

// IsVSphereScheme returns true if rawURI uses a VMware vSphere or ESXi scheme.
func IsVSphereScheme(rawURI string) bool {
	switch ExtractURIScheme(rawURI) {
	case "vsphere", "esxi":
		return true
	default:
		return false
	}
}

// VSphereNewConnUIState holds reactive state for the VMware vSphere / ESXi section
// inside the New Connection -> Virtualization dialog.
type VSphereNewConnUIState struct {
	Mode       *ui.Signal[string] // "vsphere" (vCenter) or "esxi" (ESXi standalone)
	Host       *ui.Signal[string]
	Port       *ui.Signal[string]
	Username   *ui.Signal[string]
	Password   *ui.Signal[string]
	Datacenter *ui.Signal[string]
	Insecure   *ui.Signal[bool]
}

var vsphereNewConnUIStore sync.Map // map[*AppState]*VSphereNewConnUIState

func (a *AppState) ensureVSphereNewConnUI() *VSphereNewConnUIState {
	if a == nil {
		return newVSphereNewConnUIState()
	}
	if v, ok := vsphereNewConnUIStore.Load(a); ok {
		return v.(*VSphereNewConnUIState)
	}
	st := newVSphereNewConnUIState()
	actual, _ := vsphereNewConnUIStore.LoadOrStore(a, st)
	return actual.(*VSphereNewConnUIState)
}

func newVSphereNewConnUIState() *VSphereNewConnUIState {
	return &VSphereNewConnUIState{
		Mode:       ui.NewSignal("vsphere"),
		Host:       ui.NewSignal(""),
		Port:       ui.NewSignal("443"),
		Username:   ui.NewSignal("administrator@vsphere.local"),
		Password:   ui.NewSignal(""),
		Datacenter: ui.NewSignal(""),
		Insecure:   ui.NewSignal(false),
	}
}

func (a *AppState) resetVSphereNewConnUI() {
	uiSt := a.ensureVSphereNewConnUI()
	uiSt.Mode.Set("vsphere")
	uiSt.Host.Set("")
	uiSt.Port.Set("443")
	uiSt.Username.Set("administrator@vsphere.local")
	uiSt.Password.Set("")
	uiSt.Datacenter.Set("")
	uiSt.Insecure.Set(false)
}

// LoadVSphereBookmarkIntoDialog populates the New Connection vSphere form from an existing bookmark.
func (a *AppState) LoadVSphereBookmarkIntoDialog(bm Bookmark) bool {
	if !IsVSphereScheme(bm.URI) {
		return false
	}
	parsed, err := vsphere.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	uiSt := a.ensureVSphereNewConnUI()
	mode := "vsphere"
	if parsed.Scheme == "esxi" {
		mode = "esxi"
	}
	uiSt.Mode.Set(mode)
	uiSt.Host.Set(parsed.Host)
	port := parsed.Port
	if port <= 0 {
		port = 443
	}
	uiSt.Port.Set(strconv.Itoa(port))
	uiSt.Username.Set(parsed.Username)
	pw := parsed.Password
	if pw == "" && bm.FramerCfg != nil {
		pw = bm.FramerCfg.String("vsphere_secret")
	}
	uiSt.Password.Set(pw)
	uiSt.Datacenter.Set(parsed.Datacenter)
	uiSt.Insecure.Set(parsed.Insecure)
	return true
}

// SyncVSphereNewConnIntoSnapshot synchronizes reactive vSphere New Connection fields
// into the canonical dialog ConfigMap and returns (scheme, canonicalURI).
func (a *AppState) SyncVSphereNewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (string, string) {
	uiSt := a.ensureVSphereNewConnUI()
	mode := strings.TrimSpace(uiSt.Mode.Peek())
	if mode != "esxi" {
		mode = "vsphere"
	}
	host := strings.TrimSpace(uiSt.Host.Peek())
	portNum, _ := strconv.Atoi(strings.TrimSpace(uiSt.Port.Peek()))
	if portNum <= 0 {
		portNum = 443
	}
	user := strings.TrimSpace(uiSt.Username.Peek())
	pass := uiSt.Password.Peek()
	dc := strings.TrimSpace(uiSt.Datacenter.Peek())
	insecure := uiSt.Insecure.Peek()

	if snap != nil {
		snap["host"] = host
		snap["port"] = portNum
		snap["user"] = user
		snap["password"] = pass
		snap["datacenter"] = dc
		snap["insecure"] = insecure
	}

	if pass != "" && host != "" {
		vsphereSessionSecretStore.Store(vsphereEndpointKey(mode, host, portNum), pass)
	}
	uri := vsphere.FormatURI(vsphere.ParsedURI{
		Scheme:     mode,
		Host:       host,
		Port:       portNum,
		Username:   user,
		Password:   pass,
		Datacenter: dc,
		Insecure:   insecure,
	}, true)
	return mode, uri
}

// RenderNewConnVSphereSection renders the native VMware vSphere / ESXi connection form
// inside New Connection -> Virtualization, matching the unified PVE & KVM segmented bar style.
func RenderNewConnVSphereSection(app *AppState, d *NewConnDialogState) {
	uiSt := app.ensureVSphereNewConnUI()
	accent := s.Hex("#0284c7")

	ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
		// Full-width segmented mode bar: vCenter Server | ESXi Standalone
		ui.Row().Style(
			s.Width(s.Fill),
			s.Padding(3),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(4),
		).Children(func() {
			modes := []struct {
				id    string
				label string
				user  string
			}{
				{"vsphere", app.T("vsphere.mode_vcenter"), "administrator@vsphere.local"},
				{"esxi", app.T("vsphere.mode_esxi"), "root"},
			}
			for _, m := range modes {
				m := m
				ui.Dynamic(func() {
					active := uiSt.Mode.Get() == m.id
					bg := s.Transparent
					fg := s.Palette.TextMuted
					weight := s.Regular
					if active {
						bg = accent
						fg = s.Hex("#ffffff")
						weight = s.Semibold
					}
					ui.ButtonBase().Label(m.label).OnClick(func() {
						prev := uiSt.Mode.Peek()
						uiSt.Mode.Set(m.id)
						curUser := strings.TrimSpace(uiSt.Username.Peek())
						if prev != m.id && (curUser == "" || curUser == "administrator@vsphere.local" || curUser == "root") {
							uiSt.Username.Set(m.user)
						}
					}).Style(
						s.Grow(1),
						s.Padding(6, 10),
						s.Radius(4),
						s.Background(bg),
						s.Justify(s.Center),
						s.Align(s.Center),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(m.label).Style(s.FontSize(12), s.FontWeight(weight), s.TextColor(fg), s.SingleLine(true))
					})
				})
			}
		})

		// Host + Port row
		ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Grow(3), s.Gap(4)).Children(func() {
				ui.Text(app.T("vsphere.host")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(uiSt.Host).Placeholder("192.168.1.20").Style(
					s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
				ui.Text(app.T("vsphere.port")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(uiSt.Port).Placeholder("443").Style(
					s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
		})

		// Username + Password row
		ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
				ui.Text(app.T("vsphere.user")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(uiSt.Username).Placeholder("administrator@vsphere.local").Style(
					s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
				ui.Text(app.T("vsphere.password")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(uiSt.Password).Password(true).Placeholder("••••••••").Style(
					s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
		})

		// Optional Datacenter (shown for vCenter mode) + Insecure TLS toggle
		ui.Dynamic(func() {
			if uiSt.Mode.Get() == "vsphere" {
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Text(app.T("vsphere.datacenter")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(uiSt.Datacenter).Placeholder("ha-datacenter / DC0").Style(
						s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
						s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.FontSize(12), s.TextColor(s.Palette.Text),
					)
				})
			}
		})

		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.Checkbox(uiSt.Insecure, app.T("vsphere.insecure"))
		})
	})
}
