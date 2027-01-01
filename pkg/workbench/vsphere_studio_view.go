// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vsphere_studio_view.go
 * @brief Native VMware vSphere / ESXi Manager (TabKindVSphere) supporting multiple
 *        concurrent vCenter/ESXi cluster tabs, Datacenter Overview 4-KPI dashboard,
 *        ESXi Host maintenance & Datastore inspection, VM lifecycle, inline Hardware
 *        reconfiguration, Snapshots, Clone/Delete, and WebMKS Remote Console tabs.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/vsphere"
)

// TabKindVSphere identifies the Main-View VMware vSphere / ESXi Manager tab.
const TabKindVSphere TabKind = "vsphere"

const vsphereAccentHex = "#0284c7"

// VSphereStudioState holds reactive UI state and the active client for a single TabKindVSphere tab.
type VSphereStudioState struct {
	mu     sync.Mutex
	client *vsphere.Client

	// Connection form state
	ConnExpanded *ui.Signal[bool]
	Mode         *ui.Signal[string] // "vsphere" or "esxi"
	Host         *ui.Signal[string]
	Port         *ui.Signal[string]
	Username     *ui.Signal[string]
	Password     *ui.Signal[string]
	Datacenter   *ui.Signal[string]
	Insecure     *ui.Signal[bool]

	// Runtime status
	Connected   *ui.Signal[bool]
	Connecting  *ui.Signal[bool]
	StatusText  *ui.Signal[string]
	ErrorText   *ui.Signal[string]
	AboutText   *ui.Signal[string]
	ConsoleInfo *ui.Signal[string]

	// Inventory & selection
	Inventory    *ui.Signal[*vsphere.Inventory]
	SearchQuery  *ui.Signal[string]
	StatusFilter *ui.Signal[string] // "all", "running", "stopped"
	SelectedKind *ui.Signal[string] // "overview", "host", "vm"
	SelectedRef  *ui.Signal[string]
	DetailTab    *ui.Signal[string] // "summary", "console", "config", "snapshots"

	// VM detail forms
	EditVCPU    *ui.Signal[string]
	EditMemMB   *ui.Signal[string]
	EditNotes   *ui.Signal[string]
	CloneName   *ui.Signal[string]
	SnapName    *ui.Signal[string]
	SnapDesc    *ui.Signal[string]
	Snapshots   *ui.Signal[*[]vsphere.SnapshotInfo]
	SnapLoading *ui.Signal[bool]

	// Fine-grained dirty badge memo (reactive value-equality cutoff) & concurrency/lifecycle guards
	dirtyReactive   func() bool
	EditNotesLoaded *ui.Signal[string]
	closed        atomic.Bool
	mutFlight     atomic.Bool
	snapSeq       atomic.Uint64
	webmksFlight  sync.Map // map[string]bool (vmRef -> WebMKS dial in flight)

	// Seamless background auto-refresh state
	AutoRefresh   *ui.Signal[bool]
	pollBurst     AdaptivePollBurst
	refreshFlight atomic.Bool
}

var vsphereSessionSecretStore sync.Map // map[string]string (canonical host key -> in-memory session password)

func vsphereEndpointKey(scheme, host string, port int) string {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s != "esxi" {
		s = "vsphere"
	}
	if port <= 0 {
		port = 443
	}
	return fmt.Sprintf("%s://%s:%d", s, strings.ToLower(strings.TrimSpace(host)), port)
}

var vsphereStudioStore sync.Map // map[*TabSession]*VSphereStudioState

func getVSphereStudioForTab(tab *TabSession) *VSphereStudioState {
	if tab == nil {
		return nil
	}
	if v, ok := vsphereStudioStore.Load(tab); ok {
		return v.(*VSphereStudioState)
	}
	st := &VSphereStudioState{
		ConnExpanded: ui.NewSignal(true),
		Mode:         ui.NewSignal("vsphere"),
		Host:         ui.NewSignal(""),
		Port:         ui.NewSignal("443"),
		Username:     ui.NewSignal("administrator@vsphere.local"),
		Password:     ui.NewSignal(""),
		Datacenter:   ui.NewSignal(""),
		Insecure:     ui.NewSignal(false),

		Connected:   ui.NewSignal(false),
		Connecting:  ui.NewSignal(false),
		StatusText:  ui.NewSignal(""),
		ErrorText:   ui.NewSignal(""),
		AboutText:   ui.NewSignal(""),
		ConsoleInfo: ui.NewSignal(""),

		Inventory:    ui.NewSignal(&vsphere.Inventory{}),
		SearchQuery:  ui.NewSignal(""),
		StatusFilter: ui.NewSignal("all"),
		SelectedKind: ui.NewSignal("overview"),
		SelectedRef:  ui.NewSignal(""),
		DetailTab:    ui.NewSignal("summary"),

		EditVCPU:    ui.NewSignal(""),
		EditMemMB:   ui.NewSignal(""),
		EditNotes:   ui.NewSignal(""),
		CloneName:   ui.NewSignal(""),
		SnapName:    ui.NewSignal(""),
		SnapDesc:    ui.NewSignal(""),
		Snapshots:   ui.NewSignal(&[]vsphere.SnapshotInfo{}),
		SnapLoading:     ui.NewSignal(false),
		EditNotesLoaded: ui.NewSignal(""),
		AutoRefresh:     ui.NewSignal(true),
	}
	dirtyMemo := ui.NewMemo(func() bool {
		return computeVSphereDirtyFromValues(
			st.Inventory.Get(),
			st.SelectedKind.Get(),
			st.SelectedRef.Get(),
			st.EditVCPU.Get(),
			st.EditMemMB.Get(),
			st.EditNotes.Get(),
			st.EditNotesLoaded.Get(),
		)
	})
	st.dirtyReactive = dirtyMemo.Get
	actual, _ := vsphereStudioStore.LoadOrStore(tab, st)
	return actual.(*VSphereStudioState)
}

func (a *AppState) isVSphereTabOpenPeek(tab *TabSession, st *VSphereStudioState) bool {
	if a == nil || tab == nil || st == nil || st.closed.Load() {
		return false
	}
	return a.findTabByIDPeek(tab.ID) == tab
}

func cleanupVSphereStudioForTab(tab *TabSession) {
	if tab == nil {
		return
	}
	if v, ok := vsphereStudioStore.LoadAndDelete(tab); ok {
		st := v.(*VSphereStudioState)
		st.closed.Store(true)
		st.mu.Lock()
		cli := st.client
		st.client = nil
		st.mu.Unlock()
		if cli != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = cli.Close(ctx)
			}()
		}
	}
}

// OpenVSphereWorkbenchTab opens or activates a Main-View TabKindVSphere tab.
// Each distinct vCenter/ESXi URI gets its own independent tab so multiple
// vSphere environments can be managed side-by-side.
func (a *AppState) OpenVSphereWorkbenchTab(rawURI string) *TabSession {
	if a == nil {
		return nil
	}
	rawURI = strings.TrimSpace(rawURI)
	var parsed vsphere.ParsedURI
	hasParsed := false
	if rawURI != "" {
		if p, err := vsphere.ParseURI(rawURI); err == nil && p.Host != "" {
			parsed = p
			hasParsed = true
		}
	}

	// Reuse an existing tab matching the same host+port+scheme if already open.
	if hasParsed {
		targetKey := strings.ToLower(fmt.Sprintf("%s://%s:%d", parsed.Scheme, parsed.Host, parsed.Port))
		for _, existing := range a.Tabs.Peek() {
			if existing == nil || existing.Kind != TabKindVSphere {
				continue
			}
			if ep, err := vsphere.ParseURI(existing.RawURI); err == nil && ep.Host != "" {
				ek := strings.ToLower(fmt.Sprintf("%s://%s:%d", ep.Scheme, ep.Host, ep.Port))
				if ek == targetKey {
					a.ActiveTabID.Set(existing.ID)
					return existing
				}
			}
		}
	} else {
		for _, existing := range a.Tabs.Peek() {
			if existing != nil && existing.Kind == TabKindVSphere && strings.TrimSpace(existing.RawURI) == "" {
				a.ActiveTabID.Set(existing.ID)
				return existing
			}
		}
	}

	title := "vSphere"
	sub := "VMware vSphere / ESXi"
	if hasParsed {
		if parsed.Scheme == "esxi" {
			title = "ESXi · " + parsed.Host
		} else {
			title = "vSphere · " + parsed.Host
		}
		sub = fmt.Sprintf("%s:%d", parsed.Host, parsed.Port)
	}

	safeInitURI := rawURI
	if hasParsed {
		if parsed.Password != "" {
			vsphereSessionSecretStore.Store(vsphereEndpointKey(parsed.Scheme, parsed.Host, parsed.Port), parsed.Password)
		} else {
			if v, ok := vsphereSessionSecretStore.Load(vsphereEndpointKey(parsed.Scheme, parsed.Host, parsed.Port)); ok {
				parsed.Password = v.(string)
			} else {
				for _, bm := range a.Bookmarks.Peek() {
					if bp, bErr := vsphere.ParseURI(bm.URI); bErr == nil && vsphereEndpointKey(bp.Scheme, bp.Host, bp.Port) == vsphereEndpointKey(parsed.Scheme, parsed.Host, parsed.Port) {
						if bm.FramerCfg != nil && bm.FramerCfg.String("vsphere_secret") != "" {
							parsed.Password = bm.FramerCfg.String("vsphere_secret")
							break
						}
					}
				}
			}
		}
		safeInitURI = vsphere.FormatURI(parsed, true)
	}
	tab := a.newBlankTab(title, sub, safeInitURI, vsphereAccentHex, ViewModeVT)
	tab.Kind = TabKindVSphere
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")
	st := getVSphereStudioForTab(tab)
	if hasParsed {
		if parsed.Scheme == "esxi" {
			st.Mode.Set("esxi")
		} else {
			st.Mode.Set("vsphere")
		}
		st.Host.Set(parsed.Host)
		port := parsed.Port
		if port <= 0 {
			port = 443
		}
		st.Port.Set(strconv.Itoa(port))
		if parsed.Username != "" {
			st.Username.Set(parsed.Username)
		}
		st.Password.Set(parsed.Password)
		st.Datacenter.Set(parsed.Datacenter)
		st.Insecure.Set(parsed.Insecure)
	}

	a.mountTab(tab)
	if hasParsed {
		a.ConnectVSphereTabAsync(tab)
	}
	return tab
}

func (st *VSphereStudioState) buildCurrentURI(redact bool) string {
	mode := strings.TrimSpace(st.Mode.Peek())
	if mode != "esxi" {
		mode = "vsphere"
	}
	port, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if port <= 0 {
		port = 443
	}
	return vsphere.FormatURI(vsphere.ParsedURI{
		Scheme:     mode,
		Host:       strings.TrimSpace(st.Host.Peek()),
		Port:       port,
		Username:   strings.TrimSpace(st.Username.Peek()),
		Password:   st.Password.Peek(),
		Datacenter: strings.TrimSpace(st.Datacenter.Peek()),
		Insecure:   st.Insecure.Peek(),
	}, redact)
}

// ConnectVSphereTabAsync dials the vCenter/ESXi endpoint and loads the full inventory.
func (a *AppState) ConnectVSphereTabAsync(tab *TabSession) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	host := strings.TrimSpace(st.Host.Peek())
	if host == "" {
		st.ErrorText.Set("Host is required")
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if port <= 0 {
		port = 443
	}
	cfg := vsphere.ConnectionConfig{
		Host:       host,
		Port:       port,
		Username:   strings.TrimSpace(st.Username.Peek()),
		Password:   st.Password.Peek(),
		Datacenter: strings.TrimSpace(st.Datacenter.Peek()),
		Insecure:   st.Insecure.Peek(),
	}

	st.Connecting.Set(true)
	st.ErrorText.Set("")
	st.StatusText.Set(a.TP("vsphere.connecting"))

	if cfg.Password != "" {
		vsphereSessionSecretStore.Store(vsphereEndpointKey(st.Mode.Peek(), host, port), cfg.Password)
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cli, err := vsphere.Connect(ctx, cfg)
		if err != nil {
			a.PostUI(func() {
				if !a.isVSphereTabOpenPeek(tab, st) {
					return
				}
				st.Connecting.Set(false)
				st.Connected.Set(false)
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				st.StatusText.Set(a.TP("vsphere.disconnected"))
			})
			return
		}
		if !a.isVSphereTabOpenPeek(tab, st) {
			_ = cli.Close(ctx)
			return
		}
		inv, invErr := cli.Inventory(ctx)
		about := cli.About()
		if !a.isVSphereTabOpenPeek(tab, st) {
			_ = cli.Close(ctx)
			return
		}

		a.PostUI(func() {
			if !a.isVSphereTabOpenPeek(tab, st) {
				go func() { _ = cli.Close(context.Background()) }()
				return
			}
			st.mu.Lock()
			oldCli := st.client
			st.client = cli
			st.mu.Unlock()
			if oldCli != nil {
				go func() { _ = oldCli.Close(context.Background()) }()
			}

			st.Connecting.Set(false)
			st.Connected.Set(true)
			st.ConnExpanded.Set(false)
			st.AboutText.Set(strings.TrimSpace(about.FullName))
			st.StatusText.Set(a.TP("vsphere.connected"))
			if tab != nil {
				tab.RawURI = st.buildCurrentURI(true)
				prefix := "vSphere"
				if st.Mode.Peek() == "esxi" {
					prefix = "ESXi"
				}
				tab.Title.Set(fmt.Sprintf("%s · %s", prefix, host))
				tab.Subtitle.Set(fmt.Sprintf("%s:%d", host, port))
				tab.StateText.Set("connected")
				a.Tabs.Update(func(ts []*TabSession) []*TabSession {
					cp := make([]*TabSession, len(ts))
					copy(cp, ts)
					return cp
				})
			}
			if inv != nil {
				st.Inventory.Set(inv)
			}
			if invErr != nil {
				st.ErrorText.Set(invErr.Error())
				a.ToastWarn("vSphere", invErr.Error())
			} else {
				st.ErrorText.Set("")
			}
		})
	}()
}

// DisconnectVSphereTabAsync closes the active vSphere session cleanly.
func (a *AppState) DisconnectVSphereTabAsync(tab *TabSession) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.client = nil
	st.mu.Unlock()
	st.Connected.Set(false)
	st.ConnExpanded.Set(true)
	st.StatusText.Set(a.TP("vsphere.disconnected"))
	st.AboutText.Set("")
	if cli != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = cli.Close(ctx)
		}()
	}
}

func vsphereInventoriesEqual(a, b *vsphere.Inventory) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.Datacenters) != len(b.Datacenters) || len(a.Hosts) != len(b.Hosts) ||
		len(a.Datastores) != len(b.Datastores) || len(a.VMs) != len(b.VMs) {
		return false
	}
	for i := range a.Hosts {
		x, y := a.Hosts[i], b.Hosts[i]
		if x.RefID != y.RefID || x.ConnectionState != y.ConnectionState || x.PowerState != y.PowerState ||
			x.InMaintenanceMode != y.InMaintenanceMode || x.CPUMHzUsed != y.CPUMHzUsed || x.MemUsedMB != y.MemUsedMB {
			return false
		}
	}
	for i := range a.VMs {
		x, y := a.VMs[i], b.VMs[i]
		if x.RefID != y.RefID || x.Name != y.Name || x.PowerState != y.PowerState ||
			x.NumCPU != y.NumCPU || x.MemoryMB != y.MemoryMB || x.CPUUsageMHz != y.CPUUsageMHz ||
			x.HostMemUsageMB != y.HostMemUsageMB || x.GuestIP != y.GuestIP || x.ToolsStatus != y.ToolsStatus ||
			x.Annotation != y.Annotation {
			return false
		}
	}
	return true
}

// RefreshVSphereInventoryAsync refreshes datacenters, hosts, datastores, and VMs.
func (a *AppState) RefreshVSphereInventoryAsync(tab *TabSession) {
	a.refreshVSphereInventoryInternal(tab, false)
}

// RefreshVSphereInventorySilentAsync performs a background auto-refresh without disrupting scroll,
// form inputs, or spamming error banners.
func (a *AppState) RefreshVSphereInventorySilentAsync(tab *TabSession) {
	a.refreshVSphereInventoryInternal(tab, true)
}

func (a *AppState) refreshVSphereInventoryInternal(tab *TabSession, silent bool) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	if !st.refreshFlight.CompareAndSwap(false, true) {
		return
	}
	wantSnapsRef := ""
	if st.SelectedKind.Peek() == "vm" && st.DetailTab.Peek() == "snapshots" {
		wantSnapsRef = st.SelectedRef.Peek()
	}
	go func() {
		defer st.refreshFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		inv, err := cli.Inventory(ctx)
		var snaps []vsphere.SnapshotInfo
		var hasSnaps bool
		if err == nil && wantSnapsRef != "" {
			if sn, sErr := cli.VMSnapshots(ctx, wantSnapsRef); sErr == nil {
				snaps = sn
				hasSnaps = true
			}
		}
		a.PostUI(func() {
			if err != nil {
				if !silent {
					st.ErrorText.Set(err.Error())
				}
				return
			}
			if inv != nil {
				if !vsphereInventoriesEqual(st.Inventory.Peek(), inv) {
					st.Inventory.Set(inv)
				}
				if st.ErrorText.Peek() != "" {
					st.ErrorText.Set("")
				}
			}
			if hasSnaps && st.SelectedKind.Peek() == "vm" && st.SelectedRef.Peek() == wantSnapsRef {
				cp := append([]vsphere.SnapshotInfo(nil), snaps...)
				st.Snapshots.Set(&cp)
			}
		})
	}()
}

// SaveVSphereBookmark saves or updates the current vSphere connection in Vault Bookmarks.
func (a *AppState) SaveVSphereBookmark(tab *TabSession) {
	st := getVSphereStudioForTab(tab)
	if a == nil || st == nil {
		return
	}
	host := strings.TrimSpace(st.Host.Peek())
	if host == "" {
		st.ErrorText.Set("Host is required")
		return
	}
	uri := st.buildCurrentURI(true)
	mode := st.Mode.Peek()
	portNum, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if portNum <= 0 {
		portNum = 443
	}
	pw := st.Password.Peek()
	if pw != "" {
		vsphereSessionSecretStore.Store(vsphereEndpointKey(mode, host, portNum), pw)
	}
	fCfg := protocol.ConfigMap{}
	if pw != "" {
		fCfg["vsphere_secret"] = pw
	}
	name := "vSphere · " + host
	if mode == "esxi" {
		name = "ESXi · " + host
	}

	cur := a.Bookmarks.Peek()
	updated := false
	next := make([]Bookmark, len(cur))
	copy(next, cur)
	for i := range next {
		if next[i].URI == uri {
			next[i].Name = name
			next[i].BadgeHex = vsphereAccentHex
			if len(fCfg) > 0 {
				next[i].FramerCfg = fCfg
			}
			updated = true
			break
		}
	}
	if !updated {
		next = append(next, Bookmark{
			ID:        fmt.Sprintf("bm-vsphere-%d", time.Now().UnixNano()),
			Name:      name,
			Group:     "Virtualization",
			URI:       uri,
			BadgeHex:  vsphereAccentHex,
			FramerCfg: fCfg,
		})
	}
	a.Bookmarks.Set(next)
	_ = a.SaveVault()
	st.StatusText.Set(a.TP("vsphere.saved_bookmark"))
}

// OpenVSphereWebMKSConsoleAsync acquires a WebMKS ticket and opens a dedicated VNC desktop tab,
// enforcing a per-VM in-flight guard and tearing down vncSess if the parent studio tab closed mid-dial.
func (a *AppState) OpenVSphereWebMKSConsoleAsync(tab *TabSession, vm vsphere.VMSummary) {
	st := getVSphereStudioForTab(tab)
	if st == nil || vm.RefID == "" || !a.isVSphereTabOpenPeek(tab, st) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	if _, busy := st.webmksFlight.LoadOrStore(vm.RefID, true); busy {
		return
	}
	st.DetailTab.Set("console")
	st.ConsoleInfo.Set("Requesting remote console ticket...")
	go func() {
		defer st.webmksFlight.Delete(vm.RefID)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ticket, err := cli.AcquireWebMKSTicket(ctx, vm.RefID)
		if err != nil {
			a.PostUI(func() {
				if a.isVSphereTabOpenPeek(tab, st) {
					st.ConsoleInfo.Set("Console ticket error: " + err.Error())
					a.ToastError("vSphere", err.Error())
				}
			})
			return
		}
		if !a.isVSphereTabOpenPeek(tab, st) {
			return
		}
		dialFn := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return cli.DialWebMKSConsole(dialCtx, ticket)
		}
		vncSess, err := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
			Host: ticket.Host,
			Port: int(ticket.Port),
			Dial: dialFn,
		})
		if err != nil {
			a.PostUI(func() {
				if a.isVSphereTabOpenPeek(tab, st) {
					st.ConsoleInfo.Set("Console connection error: " + err.Error())
					a.ToastError("vSphere", err.Error())
				}
			})
			return
		}
		if !a.isVSphereTabOpenPeek(tab, st) {
			_ = vncSess.Close()
			return
		}
		a.PostUI(func() {
			if !a.isVSphereTabOpenPeek(tab, st) {
				_ = vncSess.Close()
				return
			}
			vncTitle := fmt.Sprintf("Console · %s", vm.Name)
			vncURI := fmt.Sprintf("vnc://%s:%d/%s", ticket.Host, ticket.Port, vm.RefID)
			vncTab := a.newBlankTab(vncTitle, "vSphere "+vm.Name, vncURI, vsphereAccentHex, ViewModeDesktop)
			vncTab.sessMu.Lock()
			vncTab.ProtoSess = vncSess
			vncTab.sessMu.Unlock()
			vncTab.EnsureDesktopView()
			vncTab.Mode.Set(string(ViewModeDesktop))
			vncTab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
			vncTab.Connecting.Set(false)
			vncTab.Disconnected.Set(false)
			vncTab.StateText.Set("connected")
			a.mountTab(vncTab)
			st.ConsoleInfo.Set(fmt.Sprintf("Remote console opened in tab · %s", vm.Name))
		})
	}()
}

// RenderVSphereStudioTab renders the complete VMware vSphere / ESXi Manager inside the Main View.
func RenderVSphereStudioTab(app *AppState, tab *TabSession) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	accent := s.Hex(vsphereAccentHex)
	MountAdaptiveAutoRefresh(&st.pollBurst, 5*time.Second, 1500*time.Millisecond, func() bool {
		return st.AutoRefresh != nil && st.AutoRefresh.Peek() &&
			st.Connected != nil && st.Connected.Peek() &&
			app.IsTabCurrentlyVisiblePeek(tab) &&
			!app.HasBlockingModalOpenPeek()
	}, func() {
		app.RefreshVSphereInventorySilentAsync(tab)
	})

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Background(s.Palette.Background),
	).Children(func() {
		// 1. Unified Top Header Bar (matches PVE & KVM 1:1, wraps gracefully on compact viewports)
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(8, 14),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8), s.Wrap(true),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(180)).Children(func() {
				ui.Icon(IconServer).Style(s.Width(16), s.Height(16), s.TextColor(accent), s.Shrink(0))
				ui.Text(app.T("vsphere.welcome_pill")).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Shrink(0))
				ui.Dynamic(func() {
					connected := st.Connected.Get()
					connecting := st.Connecting.Get()
					badgeBg := s.Palette.SurfaceHover
					badgeFg := s.Palette.TextMuted
					label := app.T("vsphere.disconnected")
					if connecting {
						badgeBg = s.Hex("#d97706")
						badgeFg = s.Hex("#ffffff")
						label = app.T("vsphere.connecting")
					} else if connected {
						badgeBg = s.Hex("#10b981")
						badgeFg = s.Hex("#ffffff")
						label = app.T("vsphere.connected")
					}
					_ = badgeFg
					VirtStatusBadge(label, badgeBg)
					if about := strings.TrimSpace(st.AboutText.Get()); about != "" {
						ui.Text(about).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					}
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
				VirtHeaderActionBtn(app.T("vsphere.new_conn"), app.TP("vsphere.new_conn"), false, accent, func() {
					app.OpenNewVSphereConnectionDialog()
				})
				VirtHeaderActionBtn(app.T("vsphere.save_bookmark"), app.TP("vsphere.save_bookmark"), false, accent, func() {
					app.SaveVSphereBookmark(tab)
				})
				VirtHeaderActionBtn(app.T("vsphere.conn_panel"), app.TP("vsphere.conn_panel"), false, accent, func() {
					st.ConnExpanded.Set(!st.ConnExpanded.Peek())
				})

				ui.Dynamic(func() {
					if st.Connected.Get() {
						RenderVirtAutoRefreshToggle(app, st.AutoRefresh, accent, func() {
							app.RefreshVSphereInventorySilentAsync(tab)
						})
						VirtHeaderActionBtn(app.T("vsphere.refresh"), app.TP("vsphere.refresh"), false, accent, func() {
							app.RefreshVSphereInventoryAsync(tab)
						})
						VirtPowerActionBtn(app.T("vsphere.disconnect"), false, true, accent, func() {
							app.DisconnectVSphereTabAsync(tab)
						})
					} else {
						VirtHeaderActionBtn(app.T("vsphere.connect"), app.TP("vsphere.connect"), true, accent, func() {
							app.ConnectVSphereTabAsync(tab)
						})
					}
				})
			})
		})

		// Errors surface via bottom-right Toast (zero layout shift).

		// 2. Collapsible Connection Configuration Drawer
		ui.Dynamic(func() {
			if !st.ConnExpanded.Get() {
				return
			}
			renderVSphereConnectionDrawer(app, tab, st)
		})

		// 3. Main Split Workspace (Left Inventory Tree | Right Detail Dashboard)
		ui.Dynamic(func() {
			if !st.Connected.Get() {
				ui.Column().Style(
					s.Grow(1), s.Width(s.Fill), s.Padding(32),
					s.Align(s.Center), s.Justify(s.Center), s.Gap(8),
				).Children(func() {
					ui.Icon(IconServer).Style(s.Width(36), s.Height(36), s.TextColor(accent), s.Shrink(0))
					ui.Text(app.T("vsphere.empty_connect_title")).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
					ui.Text(app.T("vsphere.empty_connect_desc")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				})
				return
			}

			ui.Row().Style(s.Grow(1), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				renderVSphereSidebar(app, tab, st)
				renderVSphereDetailPane(app, tab, st)
			})
		})
	})
}

func renderVSphereConnectionDrawer(app *AppState, tab *TabSession, st *VSphereStudioState) {
	accent := s.Hex(vsphereAccentHex)
	ui.Column().Style(
		s.Width(s.Fill), s.Padding(12, 14),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		s.Gap(8),
	).Children(func() {
		// Full-width segmented mode bar: vCenter Server | ESXi Standalone
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(3), s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.Gap(4),
		).Children(func() {
			for _, m := range []struct {
				id    string
				label string
			}{
				{"vsphere", app.T("vsphere.mode_vcenter")},
				{"esxi", app.T("vsphere.mode_esxi")},
			} {
				m := m
				ui.Dynamic(func() {
					active := st.Mode.Get() == m.id
					bg := s.Transparent
					fg := s.Palette.TextMuted
					if active {
						bg = accent
						fg = s.Hex("#ffffff")
					}
					ui.ButtonBase().Label(m.label).OnClick(func() {
						st.Mode.Set(m.id)
					}).Style(
						s.Grow(1), s.Padding(5, 10), s.Radius(4),
						s.Background(bg), s.Justify(s.Center), s.Align(s.Center),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(m.label).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
					})
				})
			}
		})

		ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.End)).Children(func() {
			ui.Column().Style(s.Grow(2), s.Gap(3)).Children(func() {
				ui.Text(app.T("vsphere.host")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.Host).Placeholder("192.168.1.20").Style(
					s.Width(s.Fill), s.Padding(5, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.Column().Style(s.Width(s.Px(80)), s.Gap(3)).Children(func() {
				ui.Text(app.T("vsphere.port")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.Port).Placeholder("443").Style(
					s.Width(s.Fill), s.Padding(5, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.Column().Style(s.Grow(2), s.Gap(3)).Children(func() {
				ui.Text(app.T("vsphere.user")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.Username).Placeholder("administrator@vsphere.local").Style(
					s.Width(s.Fill), s.Padding(5, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.Column().Style(s.Grow(2), s.Gap(3)).Children(func() {
				ui.Text(app.T("vsphere.password")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.Password).Password(true).Placeholder("••••••••").Style(
					s.Width(s.Fill), s.Padding(5, 8), s.Radius(4),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.FontSize(12), s.TextColor(s.Palette.Text),
				)
			})
			ui.ButtonBase().Label(app.T("vsphere.connect")).OnClick(func() {
				app.ConnectVSphereTabAsync(tab)
			}).Style(
				s.Padding(6, 14), s.Radius(4), s.Background(accent), s.Cursor(s.CursorPointer),
			).Children(func() {
				ui.Text(app.T("vsphere.connect")).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")), s.SingleLine(true))
			})
		})

		ui.Row().Style(s.Align(s.Center), s.Gap(12)).Children(func() {
			ui.Checkbox(st.Insecure, app.T("vsphere.insecure"))
		})
	})
}

func renderVSphereSidebar(app *AppState, tab *TabSession, st *VSphereStudioState) {
	accent := s.Hex(vsphereAccentHex)
	ui.Column().Style(
		s.Width(VirtSidebarWidth), s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 1, 0, 0), s.BorderColor(s.Palette.Border),
		s.Padding(8), s.Gap(6),
	).Children(func() {
		// Search box
		ui.TextInput(st.SearchQuery).Placeholder(app.T("vsphere.search_placeholder")).Style(
			s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
			s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.FontSize(11), s.TextColor(s.Palette.Text),
		)

		// 3-segment status filter bar (unified VirtStudioKit)
		ui.Dynamic(func() {
			VirtFilterBar([]VirtFilterItem{
				{ID: "all", Label: app.T("vsphere.filter_all")},
				{ID: "running", Label: app.T("vsphere.filter_running")},
				{ID: "stopped", Label: app.T("vsphere.filter_stopped")},
			}, st.StatusFilter.Get(), accent, func(id string) {
				st.StatusFilter.Set(id)
			})
		})

		// Scrollable Inventory Tree
		ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				invPtr := st.Inventory.Get()
				var inv vsphere.Inventory
				if invPtr != nil {
					inv = *invPtr
				}
				q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
				filter := st.StatusFilter.Get()
				selKind := st.SelectedKind.Get()
				selRef := st.SelectedRef.Get()

				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					// Datacenter Overview item (unified VirtStudioKit)
					VirtTreeOverviewRow(app.T("vsphere.overview"), selKind == "overview", accent, func() {
						st.SelectedKind.Set("overview")
						st.SelectedRef.Set("")
					})

					// ESXi Hosts Section
					if len(inv.Hosts) > 0 {
						ui.Text(fmt.Sprintf("%s (%d)", app.T("vsphere.hosts"), len(inv.Hosts))).Style(
							s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Padding(6, 4, 2, 4),
						)
						for _, h := range inv.Hosts {
							h := h
							if q != "" && !strings.Contains(strings.ToLower(h.Name), q) {
								continue
							}
							active := selKind == "host" && selRef == h.RefID
							dotColor := s.Hex("#10b981")
							if h.InMaintenanceMode {
								dotColor = s.Hex("#f59e0b")
							} else if h.ConnectionState != "connected" {
								dotColor = s.Hex("#ef4444")
							}
							VirtTreeItemRow(VirtTreeRowOptions{
								Label:       h.Name,
								Meta:        fmt.Sprintf("%dc", h.NumCPUCores),
								DotColor:    dotColor,
								Active:      active,
								AccessLabel: h.Name,
								OnClick: func() {
									st.SelectedKind.Set("host")
									st.SelectedRef.Set(h.RefID)
								},
							})
						}
					}

					// Virtual Machines Section
					ui.Text(fmt.Sprintf("%s (%d)", app.T("vsphere.vms"), len(inv.VMs))).Style(
						s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Padding(6, 4, 2, 4),
					)
					for _, vm := range inv.VMs {
						vm := vm
						if q != "" && !strings.Contains(strings.ToLower(vm.Name), q) && !strings.Contains(strings.ToLower(vm.GuestIP), q) {
							continue
						}
						if filter == "running" && vm.PowerState != "poweredOn" {
							continue
						}
						if filter == "stopped" && vm.PowerState == "poweredOn" {
							continue
						}
						active := selKind == "vm" && selRef == vm.RefID
						dotColor := s.Hex("#6b7280")
						if vm.PowerState == "poweredOn" {
							dotColor = s.Hex("#10b981")
						} else if vm.PowerState == "suspended" {
							dotColor = s.Hex("#f59e0b")
						}
						VirtTreeItemRow(VirtTreeRowOptions{
							Label:       vm.Name,
							Meta:        fmt.Sprintf("%dv·%dM", vm.NumCPU, vm.MemoryMB),
							DotColor:    dotColor,
							Active:      active,
							AccessLabel: vm.Name,
							OnClick: func() {
								st.SelectedKind.Set("vm")
								st.SelectedRef.Set(vm.RefID)
								st.EditVCPU.Set(strconv.Itoa(int(vm.NumCPU)))
								st.EditMemMB.Set(strconv.Itoa(int(vm.MemoryMB)))
								st.EditNotes.Set(vm.Annotation)
								st.EditNotesLoaded.Set(vm.RefID)
								st.CloneName.Set(vm.Name + "-clone")
								if st.DetailTab.Peek() == "snapshots" {
									app.loadVSphereSnapshotsAsync(tab, vm.RefID)
								}
							},
						})
					}
				})
			})
		})
	})
}

func lookupVSphereHost(inv *vsphere.Inventory, ref string) (vsphere.HostSummary, bool) {
	if inv != nil {
		for _, h := range inv.Hosts {
			if h.RefID == ref {
				return h, true
			}
		}
	}
	return vsphere.HostSummary{}, false
}

func lookupVSphereVM(inv *vsphere.Inventory, ref string) (vsphere.VMSummary, bool) {
	if inv != nil {
		for _, vm := range inv.VMs {
			if vm.RefID == ref {
				return vm, true
			}
		}
	}
	return vsphere.VMSummary{}, false
}

func renderVSphereDetailPane(app *AppState, tab *TabSession, st *VSphereStudioState) {
	routeMemo := ui.NewMemo(func() string {
		inv := st.Inventory.Get()
		selKind := st.SelectedKind.Get()
		selRef := st.SelectedRef.Get()
		switch selKind {
		case "host":
			if _, ok := lookupVSphereHost(inv, selRef); ok {
				return "host:" + selRef
			}
		case "vm":
			if _, ok := lookupVSphereVM(inv, selRef); ok {
				return "vm:" + selRef
			}
		}
		return "overview"
	})

	ui.ScrollView().Style(s.Grow(1), s.Height(s.Fill)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Gap(14)).Children(func() {
			ui.Dynamic(func() {
				route := routeMemo.Get()
				switch {
				case strings.HasPrefix(route, "host:"):
					ref := strings.TrimPrefix(route, "host:")
					ui.Dynamic(func() {
						invPtr := st.Inventory.Get()
						if h, ok := lookupVSphereHost(invPtr, ref); ok {
							renderVSphereHostDetail(app, tab, st, h, *invPtr)
						}
					})
				case strings.HasPrefix(route, "vm:"):
					renderVSphereVMDetailByRef(app, tab, st, strings.TrimPrefix(route, "vm:"))
				default:
					ui.Dynamic(func() {
						invPtr := st.Inventory.Get()
						var inv vsphere.Inventory
						if invPtr != nil {
							inv = *invPtr
						}
						renderVSphereOverviewDashboard(app, st, inv)
					})
				}
			})
		})
	})
}

func renderVSphereOverviewDashboard(app *AppState, st *VSphereStudioState, inv vsphere.Inventory) {
	accent := s.Hex(vsphereAccentHex)
	var runningVMs int
	for _, vm := range inv.VMs {
		if vm.PowerState == "poweredOn" {
			runningVMs++
		}
	}
	var totalCPU, usedCPU, totalMemBytes, usedMemBytes int64
	for _, h := range inv.Hosts {
		totalCPU += h.CPUMHzTotal
		usedCPU += h.CPUMHzUsed
		totalMemBytes += (h.MemTotalMB * 1024 * 1024)
		usedMemBytes += (h.MemUsedMB * 1024 * 1024)
	}
	cpuPct := 0.0
	if totalCPU > 0 {
		cpuPct = float64(usedCPU) / float64(totalCPU) * 100
	}
	memPct := 0.0
	if totalMemBytes > 0 {
		memPct = float64(usedMemBytes) / float64(totalMemBytes) * 100
	}
	var totalCap, totalFree int64
	for _, ds := range inv.Datastores {
		totalCap += ds.CapacityBytes
		totalFree += ds.FreeBytes
	}
	usedStorage := totalCap - totalFree
	if usedStorage < 0 {
		usedStorage = 0
	}

	ui.Text(app.T("vsphere.overview")).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))

	// 4-KPI Row (matching PVE & KVM Overview 1:1)
	ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Wrap(true)).Children(func() {
		renderVSphereKPICard(app.T("vsphere.kpi_vms"), fmt.Sprintf("%d / %d", runningVMs, len(inv.VMs)), fmt.Sprintf("%d %s", len(inv.Hosts), app.T("vsphere.hosts")), accent)
		renderVSphereKPICard(app.T("vsphere.kpi_cpu"), fmt.Sprintf("%.1f%%", cpuPct), fmt.Sprintf("%d / %d MHz", usedCPU, totalCPU), s.Hex("#10b981"))
		renderVSphereKPICard(app.T("vsphere.kpi_mem"), fmt.Sprintf("%.1f%%", memPct), fmt.Sprintf("%.1f / %.1f GB", float64(usedMemBytes)/(1024*1024*1024), float64(totalMemBytes)/(1024*1024*1024)), s.Hex("#8b5cf6"))
		renderVSphereKPICard(app.T("vsphere.kpi_storage"), fmt.Sprintf("%.1f GB", float64(usedStorage)/(1024*1024*1024)), fmt.Sprintf("/ %.1f GB (%d)", float64(totalCap)/(1024*1024*1024), len(inv.Datastores)), s.Hex("#f59e0b"))
	})

	// Datastores panel
	if len(inv.Datastores) > 0 {
		ui.Column().Style(
			s.Width(s.Fill), s.Padding(12), s.Radius(8),
			s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.Gap(8),
		).Children(func() {
			ui.Text(app.T("vsphere.datastores")).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			for _, ds := range inv.Datastores {
				used := ds.CapacityBytes - ds.FreeBytes
				if used < 0 {
					used = 0
				}
				pct := 0.0
				if ds.CapacityBytes > 0 {
					pct = float64(used) / float64(ds.CapacityBytes) * 100
				}
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
					ui.Text(fmt.Sprintf("%s (%s)", ds.Name, ds.Type)).Style(s.FontSize(11), s.TextColor(s.Palette.Text))
					ui.Text(fmt.Sprintf("%.1f / %.1f GB (%.0f%%)", float64(used)/(1024*1024*1024), float64(ds.CapacityBytes)/(1024*1024*1024), pct)).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				})
			}
		})
	}
}

func renderVSphereKPICard(label, value, sub string, color s.Color) {
	VirtKPICard(label, value, sub, color)
}

func renderVSphereHostDetail(app *AppState, tab *TabSession, st *VSphereStudioState, h vsphere.HostSummary, inv vsphere.Inventory) {
	accent := s.Hex(vsphereAccentHex)
	ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
		ui.Column().Style(s.Gap(2)).Children(func() {
			ui.Text(h.Name).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			ui.Text(fmt.Sprintf("%s · %s · %s", h.ProductFullName, h.CPUModel, h.ConnectionState)).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		})
		maintLabel := app.T("vsphere.maint_enter")
		maintBg := s.Hex("#d97706")
		if h.InMaintenanceMode {
			maintLabel = app.T("vsphere.maint_exit")
			maintBg = s.Hex("#10b981")
		}
		ui.ButtonBase().Label(maintLabel).OnClick(func() {
			app.runVSphereHostMaintenanceAsync(tab, h.RefID, !h.InMaintenanceMode)
		}).Style(
			s.Padding(6, 12), s.Radius(4), s.Background(maintBg), s.Cursor(s.CursorPointer),
		).Children(func() {
			ui.Text(maintLabel).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")), s.SingleLine(true))
		})
	})

	ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Wrap(true)).Children(func() {
		renderVSphereKPICard("CPU", fmt.Sprintf("%d Cores", h.NumCPUCores), fmt.Sprintf("%d / %d MHz", h.CPUMHzUsed, h.CPUMHzTotal), accent)
		renderVSphereKPICard("Memory", fmt.Sprintf("%.1f GB", float64((h.MemUsedMB*1024*1024))/(1024*1024*1024)), fmt.Sprintf("/ %.1f GB", float64((h.MemTotalMB*1024*1024))/(1024*1024*1024)), s.Hex("#8b5cf6"))
		renderVSphereKPICard("VMs", strconv.Itoa(countHostVMs(inv, h.RefID)), h.PowerState, s.Hex("#10b981"))
	})
}

func renderVSphereVMDetailByRef(app *AppState, tab *TabSession, st *VSphereStudioState, vmRef string) {
	accent := s.Hex(vsphereAccentHex)

	// 1. VM Header + Power Action Toolbar (updates live when power/IP changes without unmounting forms below)
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		vm, ok := lookupVSphereVM(st.Inventory.Get(), vmRef)
		if !ok {
			return
		}
		ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.Column().Style(s.Gap(2)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
					ui.Text(vm.Name).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
					stBg := s.Hex("#6b7280")
					if vm.PowerState == "poweredOn" {
						stBg = s.Hex("#10b981")
					} else if vm.PowerState == "suspended" {
						stBg = s.Hex("#f59e0b")
					}
					VirtStatusBadge(vm.PowerState, stBg)
				})
				ui.Text(fmt.Sprintf("%d vCPU · %d MB RAM · %s · IP: %s", vm.NumCPU, vm.MemoryMB, vm.GuestOS, fallbackDash(vm.GuestIP))).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			})

			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
				if vm.PowerState != "poweredOn" {
					VirtPowerActionBtn(app.T("vsphere.power_on"), true, false, accent, func() {
						app.runVSphereVMPowerAsync(tab, vm.RefID, vsphere.PowerOn)
					})
				} else {
					VirtPowerActionBtn(app.T("vsphere.open_console"), true, false, accent, func() {
						app.OpenVSphereWebMKSConsoleAsync(tab, vm)
					})
					VirtPowerActionBtn(app.T("vsphere.shutdown"), false, false, accent, func() {
						app.runVSphereVMPowerAsync(tab, vm.RefID, vsphere.ShutdownGuest)
					})
					VirtPowerActionBtn(app.T("vsphere.reboot"), false, false, accent, func() {
						app.runVSphereVMPowerAsync(tab, vm.RefID, vsphere.RebootGuest)
					})
					VirtPowerActionBtn(app.T("vsphere.suspend"), false, false, accent, func() {
						app.runVSphereVMPowerAsync(tab, vm.RefID, vsphere.Suspend)
					})
					VirtPowerActionBtn(app.T("vsphere.power_off"), false, true, accent, func() {
						app.RequestConfirmDialog(ConfirmRequest{
							Title:        app.TP("vsphere.power_off") + " · " + vm.Name,
							Message:      fmt.Sprintf("Immediately cut virtual power to %q?", vm.Name),
							Impact:       app.TP("confirm.force_stop_impact"),
							Severity:     dialog.SeverityDanger,
							ConfirmLabel: app.TP("vsphere.power_off"),
							OnConfirm:    func() { app.runVSphereVMPowerAsync(tab, vm.RefID, vsphere.PowerOff) },
						})
					})
				}
			})
		})
	})

	// 2. Sub-tab bar: Summary | Console | Hardware & Config | Snapshots
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		VirtSubTabBar([]VirtTabItem{
			{ID: "summary", Label: app.T("vsphere.tab_summary")},
			{ID: "console", Label: app.T("vsphere.tab_console")},
			{ID: "config", Label: app.T("vsphere.tab_config")},
			{ID: "snapshots", Label: app.T("vsphere.tab_snapshots")},
		}, st.DetailTab.Get(), accent, func(id string) {
			st.DetailTab.Set(id)
			if id == "snapshots" {
				app.loadVSphereSnapshotsAsync(tab, vmRef)
			}
		})
	})

	// 3. Active Sub-tab body: forms stay permanently mounted across background refreshes!
	ui.Dynamic(func() {
		switch st.DetailTab.Get() {
		case "console":
			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
					renderVSphereActionBtn(app.T("vsphere.open_console"), accent, func() {
						if vm, ok := lookupVSphereVM(st.Inventory.Peek(), vmRef); ok {
							app.OpenVSphereWebMKSConsoleAsync(tab, vm)
						}
					})
					ui.Text(func() string { return st.ConsoleInfo.Get() }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				})
				ui.Box().Style(
					s.Width(s.Fill), s.Padding(16), s.Radius(6),
					s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("vsphere.console_hint")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				})
			})

		case "config":
			ui.Column().Style(
				s.Width(s.Fill), s.Padding(14), s.Radius(8),
				s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(10),
			).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
					ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
						ui.Text(app.T("vsphere.cfg_vcpu")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditVCPU).Style(
							s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
							s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.FontSize(12), s.TextColor(s.Palette.Text),
						)
					})
					ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
						ui.Text(app.T("vsphere.cfg_memory")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditMemMB).Style(
							s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
							s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.FontSize(12), s.TextColor(s.Palette.Text),
						)
					})
				})
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Text(app.T("vsphere.cfg_notes")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.TextInput(st.EditNotes).Style(
						s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
						s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.FontSize(12), s.TextColor(s.Palette.Text),
					)
				})
				ui.Row().Children(func() {
					renderVSphereActionBtn(app.T("vsphere.cfg_apply"), accent, func() {
						app.applyVSphereVMConfigAsync(tab, vmRef)
					})
				})
			})

		case "snapshots":
			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.End)).Children(func() {
					ui.Column().Style(s.Grow(1), s.Gap(3)).Children(func() {
						ui.Text(app.T("vsphere.snap_name")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.SnapName).Placeholder("pre-upgrade").Style(
							s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
							s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.FontSize(12), s.TextColor(s.Palette.Text),
						)
					})
					ui.Column().Style(s.Grow(2), s.Gap(3)).Children(func() {
						ui.Text(app.T("vsphere.snap_desc")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.SnapDesc).Style(
							s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
							s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.FontSize(12), s.TextColor(s.Palette.Text),
						)
					})
					renderVSphereActionBtn(app.T("vsphere.snap_create"), accent, func() {
						app.createVSphereSnapshotAsync(tab, vmRef)
					})
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					loading := st.SnapLoading.Get()
					snapsPtr := st.Snapshots.Get()
					var snaps []vsphere.SnapshotInfo
					if snapsPtr != nil {
						snaps = *snapsPtr
					}
					if loading {
						ui.Text(app.T("vsphere.connecting")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
						return
					}
					if len(snaps) == 0 {
						ui.Text(app.T("vsphere.snap_empty")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
						return
					}
					vmName := vmRef
					if vm, ok := lookupVSphereVM(st.Inventory.Peek(), vmRef); ok {
						vmName = vm.Name
					}
					ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						for _, sn := range snaps {
							sn := sn
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(8, 12), s.Radius(6),
								s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
							).Children(func() {
								ui.Column().Style(s.Gap(2)).Children(func() {
									ui.Text(sn.Name).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
									ui.Text(fmt.Sprintf("%s · %s", sn.CreateTime.Format("2006-01-02 15:04"), sn.Description)).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								})
								ui.Row().Style(s.Gap(6)).Children(func() {
									VirtPowerActionBtn(app.T("vsphere.snap_revert"), false, false, accent, func() {
										app.RequestConfirmDialog(ConfirmRequest{
											Title:        app.TP("vsphere.snap_revert") + " · " + sn.Name,
											Message:      fmt.Sprintf("Revert %q to snapshot %q?", vmName, sn.Name),
											Impact:       app.TP("confirm.snap_rollback_impact"),
											Severity:     dialog.SeverityWarning,
											ConfirmLabel: app.TP("vsphere.snap_revert"),
											OnConfirm:    func() { app.revertVSphereSnapshotAsync(tab, vmRef, sn.RefID) },
										})
									})
									VirtPowerActionBtn(app.T("vsphere.snap_delete"), false, true, accent, func() {
										app.RequestConfirmDialog(ConfirmRequest{
											Title:        app.TP("vsphere.snap_delete") + " · " + sn.Name,
											Message:      fmt.Sprintf("Permanently delete snapshot %q from %q?", sn.Name, vmName),
											Impact:       app.TP("confirm.snap_delete_impact"),
											Severity:     dialog.SeverityDanger,
											ConfirmLabel: app.TP("vsphere.snap_delete"),
											OnConfirm:    func() { app.removeVSphereSnapshotAsync(tab, vmRef, sn.RefID) },
										})
									})
								})
							})
						}
					})
				})
			})

		default: // summary
			ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
				// Live KPI cards re-render reactively without unmounting CloneName input below!
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					vm, ok := lookupVSphereVM(st.Inventory.Get(), vmRef)
					if !ok {
						return
					}
					ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Wrap(true)).Children(func() {
						renderVSphereKPICard("vCPU", strconv.Itoa(int(vm.NumCPU)), fmt.Sprintf("%d MHz", vm.CPUUsageMHz), accent)
						renderVSphereKPICard("Memory", fmt.Sprintf("%d MB", vm.MemoryMB), fmt.Sprintf("Active %d MB", vm.HostMemUsageMB), s.Hex("#8b5cf6"))
						renderVSphereKPICard("Guest IP", fallbackDash(vm.GuestIP), fallbackDash(vm.HostName), s.Hex("#10b981"))
						renderVSphereKPICard("VMware Tools", formatVSphereToolsStatus(app, vm.ToolsStatus), vm.UUID, s.Hex("#f59e0b"))
					})
				})

				// Clone & Delete bar (CloneName TextInput stays permanently mounted outside Inventory Dynamic!)
				ui.Row().Style(
					s.Width(s.Fill), s.Padding(12), s.Radius(8),
					s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
				).Children(func() {
					ui.Row().Style(s.Grow(1), s.Align(s.Center), s.Gap(8)).Children(func() {
						ui.TextInput(st.CloneName).Placeholder(app.T("vsphere.clone_placeholder")).Style(
							s.Grow(1), s.Padding(5, 8), s.Radius(4),
							s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.FontSize(11), s.TextColor(s.Palette.Text),
						)
						renderVSphereActionBtn(app.T("vsphere.clone_vm"), accent, func() {
							app.cloneVSphereVMAsync(tab, vmRef)
						})
					})
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						vm, ok := lookupVSphereVM(st.Inventory.Get(), vmRef)
						if !ok {
							return
						}
						VirtPowerActionBtnState(
							app.T("vsphere.delete_vm"),
							false,
							true,
							vm.PowerState == "poweredOn",
							app.TP("confirm.vm_must_stop_first"),
							accent,
							func() {
								app.RequestConfirmDialog(ConfirmRequest{
									Title:            app.TP("vsphere.delete_vm") + " · " + vm.Name,
									Message:          fmt.Sprintf(app.TP("vsphere.confirm_delete_msg"), vm.Name),
									Impact:           app.TP("confirm.destroy_vm_impact"),
									Severity:         dialog.SeverityDanger,
									ConfirmLabel:     app.TP("vsphere.delete_vm"),
									RequireTypedText: vm.Name,
									OnConfirm:        func() { app.deleteVSphereVMAsync(tab, vm.RefID) },
								})
							},
						)
					})
				})
			})
		}
	})
}

func renderVSphereActionBtn(label string, bg s.Color, onClick func()) {
	ui.ButtonBase().Label(label).OnClick(onClick).Style(
		s.Padding(5, 10), s.Radius(4), s.Background(bg), s.Cursor(s.CursorPointer),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")), s.SingleLine(true))
	})
}

func fallbackDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "—"
	}
	return v
}

// --- Async VM & Host Operations ---

func (a *AppState) runVSphereVMPowerAsync(tab *TabSession, vmRef string, action vsphere.PowerAction) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.VMPower(ctx, vmRef, action)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

func (a *AppState) runVSphereHostMaintenanceAsync(tab *TabSession, hostRef string, enter bool) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.SetHostMaintenance(ctx, hostRef, enter)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

func (a *AppState) applyVSphereVMConfigAsync(tab *TabSession, vmRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	vcpu, _ := strconv.Atoi(strings.TrimSpace(st.EditVCPU.Peek()))
	mem, _ := strconv.Atoi(strings.TrimSpace(st.EditMemMB.Peek()))
	notes := st.EditNotes.Peek()
	upd := vsphere.VMConfigUpdate{
		NumCPU:     int32(vcpu),
		MemoryMB:   int64(mem),
		Annotation: &notes,
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.UpdateVMConfig(ctx, vmRef, upd)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

func (a *AppState) loadVSphereSnapshotsAsync(tab *TabSession, vmRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	gen := st.snapSeq.Add(1)
	st.SnapLoading.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		snaps, err := cli.VMSnapshots(ctx, vmRef)
		a.PostUI(func() {
			if st.snapSeq.Load() != gen {
				return
			}
			if st.SelectedKind.Peek() != "vm" || st.SelectedRef.Peek() != vmRef {
				st.SnapLoading.Set(false)
				return
			}
			st.SnapLoading.Set(false)
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			cp := append([]vsphere.SnapshotInfo(nil), snaps...)
			st.Snapshots.Set(&cp)
		})
	}()
}

func (a *AppState) createVSphereSnapshotAsync(tab *TabSession, vmRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	name := strings.TrimSpace(st.SnapName.Peek())
	if name == "" {
		msg := "Snapshot name is required"
		st.ErrorText.Set(msg)
		a.ToastWarn("vSphere", msg)
		return
	}
	if !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	desc := strings.TrimSpace(st.SnapDesc.Peek())
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.CreateSnapshot(ctx, vmRef, name, desc, false, false)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.SnapName.Set("")
			st.SnapDesc.Set("")
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.loadVSphereSnapshotsAsync(tab, vmRef)
		})
	}()
}

func (a *AppState) revertVSphereSnapshotAsync(tab *TabSession, vmRef, snapRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.RevertSnapshot(ctx, vmRef, snapRef)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

func (a *AppState) removeVSphereSnapshotAsync(tab *TabSession, vmRef, snapRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.RemoveSnapshot(ctx, vmRef, snapRef, false)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.loadVSphereSnapshotsAsync(tab, vmRef)
		})
	}()
}

func (a *AppState) cloneVSphereVMAsync(tab *TabSession, vmRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil {
		return
	}
	target := strings.TrimSpace(st.CloneName.Peek())
	if target == "" {
		msg := a.TP("vsphere.clone_name_required")
		st.ErrorText.Set(msg)
		a.ToastWarn("vSphere / ESXi", msg)
		return
	}
	if !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		err := cli.CloneVM(ctx, vmRef, target, false)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

func (a *AppState) deleteVSphereVMAsync(tab *TabSession, vmRef string) {
	st := getVSphereStudioForTab(tab)
	if st == nil || !st.mutFlight.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		st.mutFlight.Store(false)
		return
	}
	go func() {
		defer st.mutFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := cli.DeleteVM(ctx, vmRef)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				a.ToastError("vSphere", err.Error())
				return
			}
			st.ErrorText.Set("")
			st.SelectedKind.Set("overview")
			st.SelectedRef.Set("")
			a.RefreshVSphereInventoryAsync(tab)
		})
	}()
}

// OpenNewVSphereConnectionDialog opens the New Connection dialog pre-selected to Virtualization -> VMware vSphere / ESXi.
func (a *AppState) OpenNewVSphereConnectionDialog() {
	if a == nil || a.DraftState == nil {
		return
	}
	a.DraftState.ResetForNewConnection("vsphere")
	a.DraftState.SelectedCategory.Set(string(FamilyVirt))
	a.DraftState.SelectedDriver.Set("vsphere")
	a.DraftState.SelectedScheme.Set("vsphere")
	a.NewConnOpen.Set(true)
}

func countHostVMs(inv vsphere.Inventory, hostRef string) int {
	n := 0
	for _, vm := range inv.VMs {
		if vm.HostRefID == hostRef {
			n++
		}
	}
	return n
}

func formatVSphereToolsStatus(app *AppState, raw string) string {
	switch strings.TrimSpace(raw) {
	case "toolsOk":
		return app.T("vsphere.tools_ok")
	case "toolsOld":
		return app.T("vsphere.tools_old")
	case "toolsNotRunning":
		return app.T("vsphere.tools_not_running")
	case "toolsNotInstalled":
		return app.T("vsphere.tools_not_installed")
	default:
		return fallbackDash(raw)
	}
}
