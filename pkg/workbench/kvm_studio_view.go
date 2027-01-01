// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file kvm_studio_view.go
 * @brief Native pure-Go KVM / Libvirt Virtualization Workbench (TabKindKVM), 7-tab VM Hardware & Snapshot Inspector,
 *        Live CD-ROM ISO Hot-Mount, Quick-Create VM Wizard, Dual-Mode SPICE Compatibility dialog,
 *        Remote Hypervisor File Picker, and New Connection live VM selector.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
)

// KVMStudioState holds reactive signals for a Main-View TabKindKVM Virtualization Workbench tab.
type KVMStudioState struct {
	TargetURI      *ui.Signal[string]
	BoundHostTabID *ui.Signal[string]
	Loading        *ui.Signal[bool]
	ErrorText      *ui.Signal[string]
	PermDenied     *ui.Signal[*libvirt.PermissionDeniedError]
	UseSudo        *ui.Signal[bool]
	SudoPassword   *ui.Signal[string]

	HostSummary      *ui.Signal[string]
	HostArch         *ui.Signal[string]
	hostNodeName     string
	hostCPUs         int32
	hostMemGiB       float64
	hostSockPath     string
	hasHostNode      bool
	Domains          *ui.Signal[[]libvirt.DomainSummary]
	Pools            *ui.Signal[[]libvirt.StoragePoolSummary]
	Networks         *ui.Signal[[]string]
	NetworkDetails   *ui.Signal[[]libvirt.NetworkSummary]
	HostBridges      *ui.Signal[[]string]
	HostPhysicalNICs *ui.Signal[[]string]

	FilterQuery  *ui.Signal[string]
	StateFilter  *ui.Signal[string] // "all", "running", "shutoff"
	SelectedVM   *ui.Signal[string]
	InspectorTab *ui.Signal[string] // "overview", "compute", "storage", "network", "display", "snapshots", "xml"

	// Compute & Boot Editor signals
	EditTitle     *ui.Signal[string]
	EditDesc      *ui.Signal[string]
	EditVCPUCur   *ui.Signal[string]
	EditVCPUMax   *ui.Signal[string]
	EditCPUMode   *ui.Signal[string]
	EditMemCurMiB *ui.Signal[string]
	EditMemMaxMiB *ui.Signal[string]
	EditBootOrder *ui.Signal[string]
	EditBootMenu  *ui.Signal[bool]

	// Storage & CD-ROM ISO Hot-Mount signals
	EditISOPath    *ui.Signal[string]
	NewVolPool     *ui.Signal[string]
	NewVolName     *ui.Signal[string]
	NewVolSizeGB   *ui.Signal[string]
	NewVolFormat   *ui.Signal[string]
	NewVolBus      *ui.Signal[string]
	AttachDiskPath *ui.Signal[string]

	// Network & Port Forward signals (full-featured)
	EditingNICIndex   *ui.Signal[int]
	EditingNICOrigMAC *ui.Signal[string]
	NICSourcePreset   *ui.Signal[string]
	NewNICType        *ui.Signal[string]
	NewNICSource      *ui.Signal[string]
	NewNICMode        *ui.Signal[string]
	NewNICModel       *ui.Signal[string]
	NewNICMAC         *ui.Signal[string]
	NewNICPortGroup   *ui.Signal[string]
	NewNICOVS         *ui.Signal[bool]
	NewNICLinkUp      *ui.Signal[bool]
	NewNICQueues      *ui.Signal[string]
	NewNICMTU         *ui.Signal[string]
	FwdLocalPort      *ui.Signal[string]
	FwdGuestPort      *ui.Signal[string]
	ActiveForwards    *ui.Signal[[]KVMLocalForwardItem]
	fwdMu             sync.Mutex
	fwdClosers        map[string]func()

	// Display VNC Password, Keymap & Snapshots & Raw XML
	EditVNCPasswd   *ui.Signal[string]
	EditVNCKeymap   *ui.Signal[string]
	Snapshots       *ui.Signal[[]libvirt.SnapshotInfo]
	NewSnapName     *ui.Signal[string]
	NewSnapDesc     *ui.Signal[string]
	EditRawXML      *ui.Signal[string]
	OrigRawXML      *ui.Signal[string]
	lastLoadedVMKey string

	// Seamless background auto-refresh state
	AutoRefresh   *ui.Signal[bool]
	pollBurst     AdaptivePollBurst
	refreshFlight atomic.Bool
}

// NewKVMStudioState constructs an isolated reactive model for a KVM Virtualization Workbench tab.
func NewKVMStudioState(initialURI string) *KVMStudioState {
	if strings.TrimSpace(initialURI) == "" {
		initialURI = "libvirt://local/system"
	}
	return &KVMStudioState{
		TargetURI:         ui.NewSignal(initialURI),
		BoundHostTabID:    ui.NewSignal(""),
		Loading:           ui.NewSignal(false),
		ErrorText:         ui.NewSignal(""),
		PermDenied:        ui.NewSignal[*libvirt.PermissionDeniedError](nil),
		UseSudo:           ui.NewSignal(false),
		SudoPassword:      ui.NewSignal(""),
		HostSummary:       ui.NewSignal(""),
		HostArch:          ui.NewSignal("x86_64"),
		Domains:           ui.NewSignalFunc([]libvirt.DomainSummary{}, nil),
		Pools:             ui.NewSignalFunc([]libvirt.StoragePoolSummary{}, nil),
		Networks:          ui.NewSignalFunc([]string{"default"}, nil),
		NetworkDetails:    ui.NewSignalFunc([]libvirt.NetworkSummary{}, nil),
		HostBridges:       ui.NewSignalFunc([]string{}, nil),
		HostPhysicalNICs:  ui.NewSignalFunc([]string{}, nil),
		FilterQuery:       ui.NewSignal(""),
		StateFilter:       ui.NewSignal("all"),
		SelectedVM:        ui.NewSignal(""),
		InspectorTab:      ui.NewSignal("overview"),
		EditTitle:         ui.NewSignal(""),
		EditDesc:          ui.NewSignal(""),
		EditVCPUCur:       ui.NewSignal("2"),
		EditVCPUMax:       ui.NewSignal("2"),
		EditCPUMode:       ui.NewSignal("host-passthrough"),
		EditMemCurMiB:     ui.NewSignal("2048"),
		EditMemMaxMiB:     ui.NewSignal("2048"),
		EditBootOrder:     ui.NewSignal("hd,cdrom"),
		EditBootMenu:      ui.NewSignal(true),
		EditISOPath:       ui.NewSignal(""),
		NewVolPool:        ui.NewSignal("default"),
		NewVolName:        ui.NewSignal("data-disk.qcow2"),
		NewVolSizeGB:      ui.NewSignal("40"),
		NewVolFormat:      ui.NewSignal("qcow2"),
		NewVolBus:         ui.NewSignal("virtio"),
		AttachDiskPath:    ui.NewSignal(""),
		EditingNICIndex:   ui.NewSignal(-1),
		EditingNICOrigMAC: ui.NewSignal(""),
		NICSourcePreset:   ui.NewSignal("net:default"),
		NewNICType:        ui.NewSignal("network"),
		NewNICSource:      ui.NewSignal("default"),
		NewNICMode:        ui.NewSignal("bridge"),
		NewNICModel:       ui.NewSignal("virtio"),
		NewNICMAC:         ui.NewSignal(""),
		NewNICPortGroup:   ui.NewSignal(""),
		NewNICOVS:         ui.NewSignal(false),
		NewNICLinkUp:      ui.NewSignal(true),
		NewNICQueues:      ui.NewSignal(""),
		NewNICMTU:         ui.NewSignal(""),
		FwdLocalPort:      ui.NewSignal("18080"),
		FwdGuestPort:      ui.NewSignal("80"),
		ActiveForwards:    ui.NewSignalFunc([]KVMLocalForwardItem{}, nil),
		fwdClosers:        make(map[string]func()),
		EditVNCPasswd:     ui.NewSignal(""),
		EditVNCKeymap:     ui.NewSignal(""),
		Snapshots:         ui.NewSignalFunc([]libvirt.SnapshotInfo{}, nil),
		NewSnapName:       ui.NewSignal(""),
		NewSnapDesc:       ui.NewSignal(""),
		EditRawXML:        ui.NewSignal(""),
		OrigRawXML:        ui.NewSignal(""),
		AutoRefresh:       ui.NewSignal(true),
	}
}

// KVMAuxUIState holds app-level modal states for Quick-Create VM Wizard, SPICE Compatibility, Remote Host Picker,
// and New Connection live VM probing.
type KVMAuxUIState struct {
	// Quick-Create VM Wizard
	CreateOpen      *ui.Signal[bool]
	CreateHostURI   *ui.Signal[string]
	CreateHostTabID *ui.Signal[string]
	CreateStudio    *KVMStudioState
	WizName         *ui.Signal[string]
	WizArch         *ui.Signal[string]
	WizMachine      *ui.Signal[string]
	WizFirmware     *ui.Signal[string]
	WizVCPUs        *ui.Signal[string]
	WizMemoryMiB    *ui.Signal[string]
	WizDiskMode     *ui.Signal[string] // "new" or "existing"
	WizPool         *ui.Signal[string]
	WizDiskSizeGB   *ui.Signal[string]
	WizDiskPath     *ui.Signal[string]
	WizISOPath      *ui.Signal[string]
	WizNetPreset    *ui.Signal[string]
	WizNetType      *ui.Signal[string]
	WizNetSource    *ui.Signal[string]
	WizNetMode      *ui.Signal[string]
	WizNICModel     *ui.Signal[string]
	WizNICMAC       *ui.Signal[string]
	WizStartNow     *ui.Signal[bool]
	WizBusy         *ui.Signal[bool]
	WizError        *ui.Signal[string]

	// Dual-Mode SPICE Compatibility Modal
	SPICEOpen       *ui.Signal[bool]
	SPICEHostURI    *ui.Signal[string]
	SPICEHostTabID  *ui.Signal[string]
	SPICEBoundSSH   *protocol.SSHSession
	SPICEStudio     *KVMStudioState
	SPICEUseSudo    *ui.Signal[bool]
	SPICESudoPass   *ui.Signal[string]
	SPICEError      *ui.Signal[string]
	SPICEVMName     *ui.Signal[string]
	SPICEGfx        libvirt.DomainGraphics
	SPICEBusy       *ui.Signal[bool]
	SPICENeedReboot *ui.Signal[bool]

	// Remote Hypervisor SFTP / Local File Browser Modal
	RPickOpen      *ui.Signal[bool]
	RPickHostURI   *ui.Signal[string]
	RPickHostTabID *ui.Signal[string]
	RPickDir       *ui.Signal[string]
	RPickLoading   *ui.Signal[bool]
	RPickEntries   *ui.Signal[[]remoteHostFileEntry]
	RPickSelected  *ui.Signal[string]
	RPickOnSelect  func(string)

	// New Connection Dialog Live KVM Picker
	ConnHostMode   *ui.Signal[string] // "local_system", "local_session", "saved_ssh", "custom_ssh"
	ConnSavedSSHID *ui.Signal[string]
	ConnSSHHost    *ui.Signal[string]
	ConnSSHPort    *ui.Signal[string]
	ConnSSHUser    *ui.Signal[string]
	ConnSSHPass    *ui.Signal[string]
	ConnVMTarget   *ui.Signal[string] // "" = whole host studio, or domain name
	ConnViewMode   *ui.Signal[string] // "auto", "vnc", "console", "ssh", "studio"
	ConnAutoStart  *ui.Signal[bool]
	ConnGuestUser  *ui.Signal[string]
	ConnManualOpen *ui.Signal[bool]
	ConnProbing    *ui.Signal[bool]
	ConnProbeErr   *ui.Signal[string]
	ConnDiscovered *ui.Signal[[]libvirt.DomainSummary]
}

type remoteHostFileEntry struct {
	Name  string
	Path  string
	IsDir bool
	Size  string
}

// KVMLocalForwardItem tracks one active KVM Guest local TCP port forward managed by a KVMStudioState tab.
type KVMLocalForwardItem struct {
	ID         string
	LocalAddr  string
	TargetAddr string
}

var (
	kvmAuxMap   sync.Map // map[*AppState]*KVMAuxUIState
	kvmTabState sync.Map // map[*TabSession]*KVMStudioState
)

// CleanupKVMStudioTabState closes all active KVM local port forwards bound to tab and removes tab from kvmTabState.
func CleanupKVMStudioTabState(tab *TabSession) {
	if tab == nil {
		return
	}
	v, ok := kvmTabState.LoadAndDelete(tab)
	if !ok || v == nil {
		return
	}
	st := v.(*KVMStudioState)
	st.StopAllLocalForwards()
}

// StopLocalForward closes and removes a single active KVM guest local TCP forward by ID.
func (st *KVMStudioState) StopLocalForward(id string) {
	if st == nil || id == "" {
		return
	}
	st.fwdMu.Lock()
	fn := st.fwdClosers[id]
	delete(st.fwdClosers, id)
	st.fwdMu.Unlock()
	if fn != nil {
		fn()
	}
}

// StopAllLocalForwards stops every active KVM guest local TCP forward on st.
func (st *KVMStudioState) StopAllLocalForwards() {
	if st == nil {
		return
	}
	st.fwdMu.Lock()
	fns := make([]func(), 0, len(st.fwdClosers))
	for k, fn := range st.fwdClosers {
		delete(st.fwdClosers, k)
		if fn != nil {
			fns = append(fns, fn)
		}
	}
	st.fwdMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// HasKVMAux reports whether KVMAuxUIState has been initialized for app without allocating it.
func (a *AppState) HasKVMAux() bool {
	if a == nil {
		return false
	}
	_, ok := kvmAuxMap.Load(a)
	return ok
}

func (a *AppState) ensureKVMAux() *KVMAuxUIState {
	if v, ok := kvmAuxMap.Load(a); ok {
		return v.(*KVMAuxUIState)
	}
	st := &KVMAuxUIState{
		CreateOpen:      ui.NewSignal(false),
		CreateHostURI:   ui.NewSignal("libvirt://local/system"),
		CreateHostTabID: ui.NewSignal(""),
		WizName:         ui.NewSignal("ubuntu-vm-01"),
		WizArch:         ui.NewSignal("x86_64"),
		WizMachine:      ui.NewSignal("q35"),
		WizFirmware:     ui.NewSignal("bios"),
		WizVCPUs:        ui.NewSignal("4"),
		WizMemoryMiB:    ui.NewSignal("4096"),
		WizDiskMode:     ui.NewSignal("new"),
		WizPool:         ui.NewSignal("default"),
		WizDiskSizeGB:   ui.NewSignal("40"),
		WizDiskPath:     ui.NewSignal(""),
		WizISOPath:      ui.NewSignal(""),
		WizNetPreset:    ui.NewSignal("net:default"),
		WizNetType:      ui.NewSignal("network"),
		WizNetSource:    ui.NewSignal("default"),
		WizNetMode:      ui.NewSignal("bridge"),
		WizNICModel:     ui.NewSignal("virtio"),
		WizNICMAC:       ui.NewSignal(""),
		WizStartNow:     ui.NewSignal(true),
		WizBusy:         ui.NewSignal(false),
		WizError:        ui.NewSignal(""),

		SPICEOpen:       ui.NewSignal(false),
		SPICEHostURI:    ui.NewSignal(""),
		SPICEHostTabID:  ui.NewSignal(""),
		SPICEUseSudo:    ui.NewSignal(false),
		SPICESudoPass:   ui.NewSignal(""),
		SPICEError:      ui.NewSignal(""),
		SPICEVMName:     ui.NewSignal(""),
		SPICEBusy:       ui.NewSignal(false),
		SPICENeedReboot: ui.NewSignal(false),

		RPickOpen:      ui.NewSignal(false),
		RPickHostURI:   ui.NewSignal(""),
		RPickHostTabID: ui.NewSignal(""),
		RPickDir:       ui.NewSignal("/var/lib/libvirt/images"),
		RPickLoading:   ui.NewSignal(false),
		RPickEntries:   ui.NewSignalFunc([]remoteHostFileEntry{}, nil),
		RPickSelected:  ui.NewSignal(""),

		ConnHostMode:   ui.NewSignal("saved_ssh"),
		ConnSavedSSHID: ui.NewSignal(""),
		ConnSSHHost:    ui.NewSignal(""),
		ConnSSHPort:    ui.NewSignal("22"),
		ConnSSHUser:    ui.NewSignal("root"),
		ConnSSHPass:    ui.NewSignal(""),
		ConnVMTarget:   ui.NewSignal(""),
		ConnViewMode:   ui.NewSignal("auto"),
		ConnAutoStart:  ui.NewSignal(true),
		ConnGuestUser:  ui.NewSignal(""),
		ConnManualOpen: ui.NewSignal(false),
		ConnProbing:    ui.NewSignal(false),
		ConnProbeErr:   ui.NewSignal(""),
		ConnDiscovered: ui.NewSignalFunc([]libvirt.DomainSummary{}, nil),
	}
	actual, loaded := kvmAuxMap.LoadOrStore(a, st)
	if !loaded {
		a.bumpLazyStudiosRev()
	}
	return actual.(*KVMAuxUIState)
}

func getKVMStudioForTab(tab *TabSession) *KVMStudioState {
	if tab == nil {
		return NewKVMStudioState("libvirt://local/system")
	}
	if v, ok := kvmTabState.Load(tab); ok {
		return v.(*KVMStudioState)
	}
	st := NewKVMStudioState(tab.RawURI)
	actual, _ := kvmTabState.LoadOrStore(tab, st)
	return actual.(*KVMStudioState)
}

// DeriveHypervisorLibvirtURIFromTab converts an active SSH or Local Shell tab into its corresponding libvirt(+ssh) URI.
func DeriveHypervisorLibvirtURIFromTab(tab *TabSession) string {
	if tab == nil || tab.IsLocalTerm || ExtractURIScheme(tab.RawURI) != "ssh" {
		return "libvirt://local/system"
	}
	_, parsedCfg, err := protocol.ParseURI(tab.RawURI)
	if err != nil {
		return "libvirt://local/system"
	}
	p := ParsedLibvirtURI{
		Scheme:     "libvirt+ssh",
		IsSSH:      true,
		SSHHost:    parsedCfg.String("host"),
		SSHPort:    max(1, parsedCfg.Int("port")),
		SSHUser:    parsedCfg.String("user"),
		KeyringID:  parsedCfg.String("keyring_id"),
		DriverMode: "system",
	}
	return BuildCanonicalLibvirtURI(p)
}

// OpenKVMWorkbenchTab opens or activates a Main-View TabKindKVM Virtualization Workbench tab for rawURI (or active SSH tab).
func (a *AppState) OpenKVMWorkbenchTab(rawURI string, hostTab *TabSession, focusVM string) *TabSession {
	if a == nil {
		return nil
	}
	if strings.TrimSpace(rawURI) == "" {
		if hostTab == nil {
			hostTab = a.ActiveTab()
		}
		rawURI = DeriveHypervisorLibvirtURIFromTab(hostTab)
	}
	// Strips vm= query for the host-level studio URI so re-selecting reuses the host studio cleanly.
	parsed, pErr := ParseLibvirtConnectionURI(rawURI)
	hostStudioURI := rawURI
	if pErr == nil {
		if focusVM == "" && parsed.VMName != "" {
			focusVM = parsed.VMName
		}
		parsed.VMName = ""
		parsed.View = ""
		parsed.ConsoleDev = ""
		hostStudioURI = BuildCanonicalLibvirtURI(parsed)
	}
	var recoveredSSH *protocol.SSHSession
	var recoveredSudo bool
	var recoveredSudoPW string
	if hostTab == nil {
		hostTab, recoveredSSH, recoveredSudo, recoveredSudoPW = a.resolveHypervisorContextByURI(hostStudioURI)
	}

	newHostKey := canonicalLibvirtHostDedupKey(hostStudioURI)
	for _, existing := range a.Tabs.Peek() {
		if existing != nil && existing.Kind == TabKindKVM {
			st := getKVMStudioForTab(existing)
			if st.TargetURI.Peek() == hostStudioURI || (newHostKey != "" && canonicalLibvirtHostDedupKey(st.TargetURI.Peek()) == newHostKey) {
				if a.IsTabDetachedOSPeek(existing.ID) {
					a.FocusDetachedOSTab(existing.ID)
				} else if a.IsTabFloatingPeek(existing.ID) {
					if ft := a.FindFloatingTabWindow(existing.ID); ft != nil && ft.Shaded != nil {
						ft.Shaded.Set(false)
					}
					a.BringFloatingTabToFront(existing.ID)
				} else {
					a.SetActiveTab(existing.ID)
				}
				if focusVM != "" {
					st.SelectedVM.Set(focusVM)
				}
				a.RefreshKVMStudio(existing, st)
				return existing
			}
		}
	}

	title := a.TP("kvm.studio_tab_title")
	if pErr == nil && parsed.IsSSH && parsed.SSHHost != "" && parsed.SSHHost != "ssh-bookmark" {
		title += " · " + parsed.SSHHost
	} else if hostTab != nil && !hostTab.IsLocalTerm {
		title += " · " + a.CompactTabLabel(hostTab)
	}

	redactedSub := formatRedactedLibvirtEndpoint(a, hostStudioURI)
	tab := a.newBlankTab(title, redactedSub, hostStudioURI, "#8b5cf6", ViewModeVT)
	tab.Kind = TabKindKVM
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")
	st := NewKVMStudioState(hostStudioURI)
	if hostTab != nil {
		st.BoundHostTabID.Set(hostTab.ID)
		tab.BoundRemoteSSH, _ = hostTab.Session().(*protocol.SSHSession)
		if hostTab.OpsState != nil {
			st.UseSudo.Set(hostTab.OpsState.UseSudo.Peek())
			st.SudoPassword.Set(hostTab.OpsState.SudoPassword.Peek())
		}
	}
	if tab.BoundRemoteSSH == nil && recoveredSSH != nil {
		tab.BoundRemoteSSH = recoveredSSH
	}
	if recoveredSudo && !st.UseSudo.Peek() {
		st.UseSudo.Set(true)
	}
	if recoveredSudoPW != "" && st.SudoPassword.Peek() == "" {
		st.SudoPassword.Set(recoveredSudoPW)
	}
	if focusVM != "" {
		st.SelectedVM.Set(focusVM)
	}
	kvmTabState.Store(tab, st)
	a.mountTab(tab)
	a.RefreshKVMStudio(tab, st)
	return tab
}

func (a *AppState) resolveBoundHostTabForKVM(studioTab *TabSession, st *KVMStudioState) (*TabSession, *protocol.SSHSession) {
	var hostTab *TabSession
	var boundSSH *protocol.SSHSession
	if studioTab != nil && studioTab.BoundRemoteSSH != nil {
		boundSSH = studioTab.BoundRemoteSSH
	}
	if st != nil {
		if id := st.BoundHostTabID.Peek(); id != "" {
			hostTab = a.findTabByIDPeek(id)
			if hostTab != nil && boundSSH == nil {
				boundSSH, _ = hostTab.Session().(*protocol.SSHSession)
			}
		}
	}
	return hostTab, boundSSH
}

func (a *AppState) syncKVMStudioTabTitleAndSubtitle(tb *TabSession, st *KVMStudioState) {
	if a == nil || tb == nil || tb.Kind != TabKindKVM {
		return
	}
	hostURI := strings.TrimSpace(tb.RawURI)
	if st != nil && strings.TrimSpace(st.TargetURI.Peek()) != "" {
		hostURI = strings.TrimSpace(st.TargetURI.Peek())
	}
	title := a.TP("kvm.studio_tab_title")
	if parsed, pErr := ParseLibvirtConnectionURI(hostURI); pErr == nil && parsed.IsSSH && parsed.SSHHost != "" && parsed.SSHHost != "ssh-bookmark" {
		title += " · " + parsed.SSHHost
	} else if st != nil {
		if ht, _ := a.resolveBoundHostTabForKVM(tb, st); ht != nil && !ht.IsLocalTerm {
			title += " · " + a.CompactTabLabel(ht)
		}
	}
	locked := tb.CustomTitleLocked != nil && tb.CustomTitleLocked.Peek()
	if !locked && tb.Title != nil {
		tb.Title.Set(title)
	}
	if tb.Subtitle != nil {
		tb.Subtitle.Set(formatRedactedLibvirtEndpoint(a, hostURI))
	}
	if st != nil && st.hasHostNode {
		st.HostSummary.Set(fmt.Sprintf(a.TP("kvm.host_summary_fmt"), st.hostNodeName, st.HostArch.Peek(), st.hostCPUs, st.hostMemGiB, st.hostSockPath))
	}
}

func (a *AppState) resolveHypervisorContextByURI(rawHypervisorURI string) (*TabSession, *protocol.SSHSession, bool, string) {
	if a == nil {
		return nil, nil, false, ""
	}
	wantKey := canonicalLibvirtHostDedupKey(rawHypervisorURI)
	for _, tb := range a.Tabs.Peek() {
		if tb != nil && tb.Kind == TabKindKVM {
			st := getKVMStudioForTab(tb)
			if wantKey != "" && canonicalLibvirtHostDedupKey(st.TargetURI.Peek()) == wantKey {
				ht, bs := a.resolveBoundHostTabForKVM(tb, st)
				useSudo := st.UseSudo.Peek()
				sudoPW := st.SudoPassword.Peek()
				if sudoPW == "" && ht != nil {
					if pw := a.CachedSessionSudoPassword(ht); pw != "" {
						sudoPW = pw
						useSudo = true
					} else if ht.OpsState != nil {
						sudoPW = ht.OpsState.SudoPassword.Peek()
						useSudo = useSudo || ht.OpsState.UseSudo.Peek() || sudoPW != ""
					}
				}
				return ht, bs, useSudo, sudoPW
			}
		}
	}
	parsed, err := ParseLibvirtConnectionURI(rawHypervisorURI)
	if err != nil || !parsed.IsSSH {
		return nil, nil, false, ""
	}
	wantHost := strings.ToLower(strings.TrimSpace(parsed.SSHHost))
	wantPort := parsed.SSHPort
	if wantPort <= 0 {
		wantPort = 22
	}
	wantUser := strings.TrimSpace(parsed.SSHUser)
	if (wantHost == "" || wantHost == "ssh-bookmark") && parsed.SSHBookmarkID != "" {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == parsed.SSHBookmarkID && ExtractURIScheme(bm.URI) == "ssh" {
				if _, bcfg, bErr := protocol.ParseURI(bm.URI); bErr == nil {
					wantHost = strings.ToLower(strings.TrimSpace(bcfg.String("host")))
					if p := bcfg.Int("port"); p > 0 {
						wantPort = p
					}
					if u := strings.TrimSpace(bcfg.String("user")); u != "" {
						wantUser = u
					}
				}
				break
			}
		}
	}
	if wantHost == "" || wantHost == "ssh-bookmark" {
		return nil, nil, false, ""
	}
	for _, tb := range a.Tabs.Peek() {
		if tb == nil || tb.Disconnected.Peek() || ExtractURIScheme(tb.RawURI) != "ssh" {
			continue
		}
		s, ok := tb.Session().(*protocol.SSHSession)
		if !ok || s == nil {
			continue
		}
		if _, tcfg, tErr := protocol.ParseURI(tb.RawURI); tErr == nil {
			tHost := strings.ToLower(strings.TrimSpace(tcfg.String("host")))
			tPort := tcfg.Int("port")
			if tPort <= 0 {
				tPort = 22
			}
			tUser := strings.TrimSpace(tcfg.String("user"))
			if tHost == wantHost && tPort == wantPort && (wantUser == "" || tUser == "" || tUser == wantUser) {
				useSudo := false
				sudoPW := a.CachedSessionSudoPassword(tb)
				if sudoPW != "" {
					useSudo = true
				} else if tb.OpsState != nil {
					sudoPW = tb.OpsState.SudoPassword.Peek()
					useSudo = tb.OpsState.UseSudo.Peek() || sudoPW != ""
				}
				return tb, s, useSudo, sudoPW
			}
		}
	}
	return nil, nil, false, ""
}

func kvmDomainSummariesEqual(a, b []libvirt.DomainSummary) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Ref.Name != y.Ref.Name || x.Ref.UUID != y.Ref.UUID || x.Ref.ID != y.Ref.ID ||
			x.Info.State != y.Info.State || x.Info.NrVirtCPU != y.Info.NrVirtCPU ||
			x.Info.MemoryKiB != y.Info.MemoryKiB || x.Info.MaxMemKiB != y.Info.MaxMemKiB ||
			x.Autostart != y.Autostart || len(x.RawXML) != len(y.RawXML) ||
			strings.Join(x.GuestIPs, ",") != strings.Join(y.GuestIPs, ",") {
			return false
		}
	}
	return true
}

// RefreshKVMStudio queries domains, hypervisor node info, storage pools, networks, and snapshots over pure-Go Libvirt XDR RPC.
func (a *AppState) RefreshKVMStudio(studioTab *TabSession, st *KVMStudioState) {
	a.refreshKVMStudioInternal(studioTab, st, false)
}

// RefreshKVMStudioSilent performs a background auto-refresh without flashing Loading spinners,
// overriding Host Overview selection, or spamming error/privilege modals.
func (a *AppState) RefreshKVMStudioSilent(studioTab *TabSession, st *KVMStudioState) {
	a.refreshKVMStudioInternal(studioTab, st, true)
}

func (a *AppState) refreshKVMStudioInternal(studioTab *TabSession, st *KVMStudioState, silent bool) {
	if a == nil || st == nil {
		return
	}
	if !st.refreshFlight.CompareAndSwap(false, true) {
		return
	}
	if !silent {
		st.Loading.Set(true)
		st.ErrorText.Set("")
	}

	targetURI := st.TargetURI.Peek()
	useSudo := st.UseSudo.Peek()
	sudoPW := st.SudoPassword.Peek()
	initSel := st.SelectedVM.Peek()
	hostTab, boundSSH := a.resolveBoundHostTabForKVM(studioTab, st)

	a.SafeGo("kvm-studio-refresh", func(appCtx context.Context) {
		defer st.refreshFlight.Store(false)
		ctx, cancel := context.WithTimeout(appCtx, 12*time.Second)
		defer cancel()

		handle, err := a.ConnectKVMHypervisor(ctx, targetURI, hostTab, boundSSH, nil, useSudo, sudoPW)
		if err != nil {
			a.PostUI(func() {
				if !silent {
					st.Loading.Set(false)
				}
				if silent {
					return
				}
				if pe, isPerm := libvirt.AsPermissionDenied(err); isPerm {
					st.PermDenied.Set(pe)
					st.ErrorText.Set(pe.Error())
					if !useSudo {
						if authPW, ok := ConsumeSessionAuthPasswordForSudo(hostTab); ok {
							st.UseSudo.Set(true)
							st.SudoPassword.Set(authPW)
							a.RefreshKVMStudio(studioTab, st)
							return
						}
					}
					a.RequestPrivilegeModal(hostTab, "libvirt-sock", pe.Error(), func(cred EscalationCredential) {
						st.UseSudo.Set(true)
						st.SudoPassword.Set(cred.Password)
						if hostTab != nil && hostTab.OpsState != nil {
							hostTab.OpsState.UseSudo.Set(true)
							hostTab.OpsState.SudoPassword.Set(cred.Password)
						}
						a.RefreshKVMStudio(studioTab, st)
					})
				} else {
					st.PermDenied.Set(nil)
					st.ErrorText.Set(err.Error())
					a.ToastError("KVM", err.Error())
				}
			})
			return
		}
		defer handle.Close()

		ni, _ := handle.Client.GetNodeInfo(ctx)
		doms, dErr := handle.Client.ListDomainSummaries(ctx)
		pools, _ := handle.Client.ListStoragePools(ctx)
		netInv := DiscoverHypervisorNetInventory(ctx, handle)
		var netNames []string
		for _, ns := range netInv.VirtualNetworks {
			netNames = append(netNames, ns.Ref.Name)
		}
		if len(netNames) == 0 {
			netNames = []string{"default"}
			netInv.VirtualNetworks = []libvirt.NetworkSummary{{Ref: libvirt.NetworkRef{Name: "default"}, Active: true, ForwardMode: "nat"}}
		}

		curSel := initSel
		var selRef *libvirt.DomainRef
		if curSel != "__host__" {
			for i := range doms {
				if doms[i].Ref.Name == curSel {
					selRef = &doms[i].Ref
					break
				}
			}
			// Auto-select first VM only on initial load (curSel == "") or when previously selected VM was deleted.
			// NEVER override an explicit Host Overview ("__host__") selection!
			if selRef == nil && len(doms) > 0 && curSel == "" {
				curSel = doms[0].Ref.Name
				selRef = &doms[0].Ref
			} else if selRef == nil && curSel != "" {
				curSel = "__host__"
			}
		}
		var snaps []libvirt.SnapshotInfo
		if selRef != nil {
			snaps, _ = handle.Client.ListSnapshots(ctx, *selRef)
		}

		sockUsed := handle.Client.SocketPath()
		hostName := handle.HostName

		a.PostUI(func() {
			if !silent {
				st.Loading.Set(false)
			}
			if st.PermDenied.Peek() != nil {
				st.PermDenied.Set(nil)
			}
			if dErr != nil {
				if !silent {
					st.ErrorText.Set(dErr.Error())
				}
				return
			}
			memGiB := float64(ni.MemoryKiB) / (1024.0 * 1024.0)
			arch := ni.Model
			if arch == "" {
				arch = "x86_64"
			}
			if st.HostArch.Peek() != arch {
				st.HostArch.Set(arch)
			}
			st.hostNodeName = hostName
			st.hostCPUs = ni.CPUs
			st.hostMemGiB = memGiB
			st.hostSockPath = sockUsed
			st.hasHostNode = true
			nextHostSum := fmt.Sprintf(a.TP("kvm.host_summary_fmt"), hostName, arch, ni.CPUs, memGiB, sockUsed)
			if st.HostSummary.Peek() != nextHostSum {
				st.HostSummary.Set(nextHostSum)
			}
			if !kvmDomainSummariesEqual(st.Domains.Peek(), doms) {
				st.Domains.Set(doms)
			}
			st.Pools.Set(pools)
			st.Networks.Set(netNames)
			st.NetworkDetails.Set(netInv.VirtualNetworks)
			st.HostBridges.Set(netInv.HostBridges)
			st.HostPhysicalNICs.Set(netInv.HostPhysicalNICs)
			st.Snapshots.Set(snaps)
			if len(pools) > 0 && st.NewVolPool.Peek() == "" {
				st.NewVolPool.Set(pools[0].Ref.Name)
			}
			selChanged := false
			if curSel != "" && st.SelectedVM.Peek() == initSel && st.SelectedVM.Peek() != curSel {
				st.SelectedVM.Set(curSel)
				selChanged = true
			}
			activeSel := st.SelectedVM.Peek()
			for _, d := range doms {
				if d.Ref.Name == activeSel {
					st.syncInspectorFieldsFromSummary(d, false)
					break
				}
			}
			if studioTab != nil && activeSel != "" && (selChanged || studioTab.HostInfo.Peek().Hostname != activeSel) {
				a.RefreshActiveHostTelemetry(studioTab)
			}
		})
	})
}

func (st *KVMStudioState) syncInspectorFieldsFromSummary(d libvirt.DomainSummary, force bool) {
	key := fmt.Sprintf("%s|%d|%d", d.Ref.Name, len(d.RawXML), d.Info.State)
	if !force && st.lastLoadedVMKey == key {
		return
	}
	st.lastLoadedVMKey = key
	st.EditTitle.Set(d.Config.Title)
	st.EditDesc.Set(d.Config.Description)
	vCur := d.Config.VCPUCurrent
	if vCur <= 0 {
		vCur = int(d.Info.NrVirtCPU)
	}
	if vCur <= 0 {
		vCur = 2
	}
	vMax := d.Config.VCPUMax
	if vMax < vCur {
		vMax = vCur
	}
	st.EditVCPUCur.Set(strconv.Itoa(vCur))
	st.EditVCPUMax.Set(strconv.Itoa(vMax))
	if d.Config.CPUMode != "" {
		st.EditCPUMode.Set(d.Config.CPUMode)
	}
	memMaxMiB := d.Config.MemoryKiB / 1024
	if memMaxMiB == 0 {
		memMaxMiB = d.Info.MaxMemKiB / 1024
	}
	if memMaxMiB == 0 {
		memMaxMiB = 2048
	}
	memCurMiB := d.Config.CurrentMemoryKiB / 1024
	if memCurMiB == 0 {
		memCurMiB = memMaxMiB
	}
	st.EditMemCurMiB.Set(strconv.FormatUint(memCurMiB, 10))
	st.EditMemMaxMiB.Set(strconv.FormatUint(memMaxMiB, 10))
	if len(d.Config.BootDevs) > 0 {
		st.EditBootOrder.Set(strings.Join(d.Config.BootDevs, ","))
	} else {
		st.EditBootOrder.Set("hd,cdrom")
	}
	st.EditBootMenu.Set(d.Config.BootMenu)

	isoFound := ""
	for _, dk := range d.Config.Disks {
		if dk.Device == "cdrom" {
			isoFound = dk.SourceFile
			break
		}
	}
	st.EditISOPath.Set(isoFound)
	st.EditingNICIndex.Set(-1)
	st.EditingNICOrigMAC.Set("")
	if vnc, ok := d.Config.PreferredVNC(); ok {
		st.EditVNCPasswd.Set(vnc.Passwd)
		st.EditVNCKeymap.Set(vnc.Keymap)
	} else if inactVNC, okInact := d.InactiveConfig.PreferredVNC(); okInact {
		st.EditVNCPasswd.Set(inactVNC.Passwd)
		st.EditVNCKeymap.Set(inactVNC.Keymap)
	} else {
		st.EditVNCPasswd.Set("")
		st.EditVNCKeymap.Set("")
	}
	xmlForEdit := d.InactiveXML
	if xmlForEdit == "" {
		xmlForEdit = d.RawXML
	}
	st.OrigRawXML.Set(xmlForEdit)
	st.EditRawXML.Set(xmlForEdit)
}

// OpenKVMDirectVMView opens an individual VM tab in "vnc", "console", or "ssh" view from KVM Studio, Right-Dock, or HUD.
func (a *AppState) OpenKVMDirectVMView(baseHypervisorURI string, hostTab *TabSession, vmName string, view string) *TabSession {
	return a.OpenKVMDirectVMViewWithSSH(baseHypervisorURI, hostTab, nil, vmName, view, "")
}

// OpenKVMDirectVMConsolePort opens (or switches an existing console tab to) a specific VM serial/console device (e.g. "serial0", "serial1", "console0").
func (a *AppState) OpenKVMDirectVMConsolePort(baseHypervisorURI string, hostTab *TabSession, boundSSH *protocol.SSHSession, vmName string, consoleDev string) *TabSession {
	return a.OpenKVMDirectVMViewWithSSH(baseHypervisorURI, hostTab, boundSSH, vmName, "console", consoleDev)
}

// OpenKVMDirectVMViewWithSSH opens a VM tab while preserving explicit or auto-resolved bound SSH hypervisor sessions and console port selection.
func (a *AppState) OpenKVMDirectVMViewWithSSH(
	baseHypervisorURI string,
	hostTab *TabSession,
	boundSSH *protocol.SSHSession,
	vmName string,
	view string,
	consoleDev string,
) *TabSession {
	if a == nil || strings.TrimSpace(vmName) == "" {
		return nil
	}
	if strings.TrimSpace(baseHypervisorURI) == "" {
		baseHypervisorURI = DeriveHypervisorLibvirtURIFromTab(hostTab)
	}
	parsed, err := ParseLibvirtConnectionURI(baseHypervisorURI)
	if err != nil {
		return nil
	}
	parsed.VMName = strings.TrimSpace(vmName)
	parsed.View = view
	if view == "console" {
		if strings.TrimSpace(consoleDev) != "" {
			parsed.ConsoleDev = strings.TrimSpace(consoleDev)
		}
	} else {
		parsed.ConsoleDev = ""
	}
	parsed.AutoStartVM = !a.IsKVMVMAutoStartSuppressed(parsed.SSHHost, vmName)
	fullURI := BuildCanonicalLibvirtURI(parsed)

	mode := ViewModeDesktop
	title := "KVM · " + vmName
	badge := "#06b6d4"
	if view == "console" {
		mode = ViewModeVT
		title = "TTY · " + vmName
		if parsed.ConsoleDev != "" {
			title += " (" + parsed.ConsoleDev + ")"
		}
		badge = "#a855f7"
	} else if view == "ssh" {
		mode = ViewModeVT
		title = "SSH · " + vmName
		badge = "#10b981"
	}
	if hostTab != nil && boundSSH == nil {
		boundSSH, _ = hostTab.Session().(*protocol.SSHSession)
	}
	if boundSSH == nil {
		_, boundSSH, _, _ = a.resolveHypervisorContextByURI(fullURI)
	}
	return a.openProtocolSessionInternal(title, fullURI, badge, mode, nil, nil, boundSSH)
}

// RunKVMDomainActionAsync executes a Libvirt RPC mutation on a background goroutine and refreshes KVM Studio & Right-Dock.
func (a *AppState) RunKVMDomainActionAsync(
	studioTab *TabSession,
	st *KVMStudioState,
	hostURI string,
	hostTab *TabSession,
	vmName string,
	actionFn func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error),
) {
	if a == nil || actionFn == nil {
		return
	}
	if hostURI == "" && st != nil {
		hostURI = st.TargetURI.Peek()
	}
	if hostURI == "" {
		hostURI = DeriveHypervisorLibvirtURIFromTab(hostTab)
	}
	var boundSSH *protocol.SSHSession
	var useSudo bool
	var sudoPW string
	if st != nil {
		ht, bs := a.resolveBoundHostTabForKVM(studioTab, st)
		if hostTab == nil {
			hostTab = ht
		}
		boundSSH = bs
		useSudo = st.UseSudo.Peek()
		sudoPW = st.SudoPassword.Peek()
	} else if hostTab != nil {
		boundSSH, _ = hostTab.Session().(*protocol.SSHSession)
		if hostTab.OpsState != nil {
			useSudo = hostTab.OpsState.UseSudo.Peek()
			sudoPW = hostTab.OpsState.SudoPassword.Peek()
		}
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
		defer cancel()
		handle, err := a.ConnectKVMHypervisor(ctx, hostURI, hostTab, boundSSH, nil, useSudo, sudoPW)
		if err != nil {
			a.PostUI(func() {
				if pe, isPerm := libvirt.AsPermissionDenied(err); isPerm && hostTab != nil {
					a.RequestSudoPasswordModal(hostTab, "libvirt-sock ("+vmName+")", pe.Error(), func(pw string) {
						if st != nil {
							st.UseSudo.Set(true)
							st.SudoPassword.Set(pw)
						}
						if hostTab.OpsState != nil {
							hostTab.OpsState.UseSudo.Set(true)
							hostTab.OpsState.SudoPassword.Set(pw)
						}
						a.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, vmName, actionFn)
					})
					return
				}
				a.StatusBanner.Set("KVM error: " + err.Error())
				if st != nil {
					st.ErrorText.Set(err.Error())
				}
			})
			return
		}
		defer handle.Close()

		var domRef libvirt.DomainRef
		if vmName != "" {
			domRef, err = handle.Client.LookupDomainByName(ctx, vmName)
			if err != nil {
				a.PostUI(func() {
					a.StatusBanner.Set("KVM lookup failed: " + err.Error())
					if st != nil {
						st.ErrorText.Set(err.Error())
					}
				})
				return
			}
		}

		msg, aErr := actionFn(ctx, handle, domRef)
		a.PostUI(func() {
			if aErr != nil {
				a.StatusBanner.Set("KVM operation failed: " + aErr.Error())
				if st != nil {
					st.ErrorText.Set(aErr.Error())
				}
				return
			}
			if msg != "" {
				a.StatusBanner.Set(msg)
			}
			if st != nil {
				st.lastLoadedVMKey = ""
				st.pollBurst.Trigger(18 * time.Second)
				a.RefreshKVMStudio(studioTab, st)
			}
			if hostTab != nil {
				a.RefreshServerWorkloads(hostTab)
			}
		})
	}()
}

// ExecuteKVMLifecycleAction dispatches start, shutdown, destroy, reboot, reset, pause, resume, managed_save, or undefine.
func (a *AppState) ExecuteKVMLifecycleAction(studioTab *TabSession, st *KVMStudioState, hostURI string, hostTab *TabSession, vmName, action string) {
	hint := hostURI
	if hint == "" && st != nil {
		hint = st.TargetURI.Peek()
	}
	if hint == "" {
		hint = DeriveHypervisorLibvirtURIFromTab(hostTab)
	}
	switch action {
	case "shutdown", "destroy", "pause", "suspend", "managed_save", "undefine":
		a.NotifyKVMVMIntentionalPowerDown(nil, hint, vmName)
	case "start", "reboot", "reset", "resume", "unpause":
		a.ClearKVMVMIntentionalPowerDown(hint, vmName)
	}
	a.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, vmName, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
		var err error
		switch action {
		case "start":
			a.ClearKVMVMIntentionalPowerDown(h.HostName, vmName)
			err = h.Client.StartDomain(ctx, dom)
		case "shutdown":
			a.NotifyKVMVMIntentionalPowerDown(h, hint, vmName)
			err = h.Client.ShutdownDomain(ctx, dom)
		case "destroy":
			a.NotifyKVMVMIntentionalPowerDown(h, hint, vmName)
			err = h.Client.DestroyDomain(ctx, dom)
		case "reboot":
			a.ClearKVMVMIntentionalPowerDown(h.HostName, vmName)
			err = h.Client.RebootDomain(ctx, dom)
		case "reset":
			a.ClearKVMVMIntentionalPowerDown(h.HostName, vmName)
			err = h.Client.ResetDomain(ctx, dom)
		case "pause", "suspend":
			a.NotifyKVMVMIntentionalPowerDown(h, hint, vmName)
			err = h.Client.SuspendDomain(ctx, dom)
		case "resume", "unpause":
			a.ClearKVMVMIntentionalPowerDown(h.HostName, vmName)
			err = h.Client.ResumeDomain(ctx, dom)
		case "managed_save":
			a.NotifyKVMVMIntentionalPowerDown(h, hint, vmName)
			err = h.Client.ManagedSaveDomain(ctx, dom)
		case "undefine":
			a.NotifyKVMVMIntentionalPowerDown(h, hint, vmName)
			_ = h.Client.DestroyDomain(ctx, dom)
			err = h.Client.UndefineDomain(ctx, dom)
		default:
			return "", fmt.Errorf("unknown VM lifecycle action %q", action)
		}
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("[OK] KVM %s -> %s", vmName, action), nil
	})
}

// OpenKVMSPICECompatModal opens the dual-mode SPICE compatibility dialog for SPICE-only virtual machines.
func (a *AppState) OpenKVMSPICECompatModal(rawHypervisorURI, vmName string, spiceGfx libvirt.DomainGraphics) {
	a.OpenKVMSPICECompatModalWithContext(nil, nil, nil, rawHypervisorURI, vmName, spiceGfx)
}

// OpenKVMSPICECompatModalWithContext opens the SPICE compatibility dialog while preserving bound SSH session and sudo elevation state.
func (a *AppState) OpenKVMSPICECompatModalWithContext(
	studio *KVMStudioState,
	hostTab *TabSession,
	boundSSH *protocol.SSHSession,
	rawHypervisorURI string,
	vmName string,
	spiceGfx libvirt.DomainGraphics,
) {
	aux := a.ensureKVMAux()
	if rawHypervisorURI == "" && studio != nil {
		rawHypervisorURI = studio.TargetURI.Peek()
	}
	useSudo := false
	sudoPW := ""
	if studio != nil {
		useSudo = studio.UseSudo.Peek()
		sudoPW = studio.SudoPassword.Peek()
		if hostTab == nil {
			if id := studio.BoundHostTabID.Peek(); id != "" {
				hostTab = a.findTabByIDPeek(id)
			}
		}
	}
	if hostTab == nil || boundSSH == nil || (!useSudo && sudoPW == "") {
		rt, rs, ru, rp := a.resolveHypervisorContextByURI(rawHypervisorURI)
		if hostTab == nil {
			hostTab = rt
		}
		if boundSSH == nil {
			boundSSH = rs
		}
		if !useSudo && sudoPW == "" {
			useSudo = ru
			sudoPW = rp
		}
	}
	if hostTab != nil {
		if boundSSH == nil {
			boundSSH, _ = hostTab.Session().(*protocol.SSHSession)
		}
		if sudoPW == "" {
			if pw := a.CachedSessionSudoPassword(hostTab); pw != "" {
				sudoPW = pw
				useSudo = true
			} else if hostTab.OpsState != nil {
				sudoPW = hostTab.OpsState.SudoPassword.Peek()
				useSudo = useSudo || hostTab.OpsState.UseSudo.Peek() || sudoPW != ""
			}
		}
		aux.SPICEHostTabID.Set(hostTab.ID)
	} else {
		aux.SPICEHostTabID.Set("")
	}
	aux.SPICEStudio = studio
	aux.SPICEBoundSSH = boundSSH
	aux.SPICEUseSudo.Set(useSudo)
	aux.SPICESudoPass.Set(sudoPW)
	aux.SPICEError.Set("")
	aux.SPICEHostURI.Set(rawHypervisorURI)
	aux.SPICEVMName.Set(vmName)
	aux.SPICEGfx = spiceGfx
	aux.SPICEBusy.Set(false)
	aux.SPICENeedReboot.Set(false)
	aux.SPICEOpen.Set(true)
}

func (a *AppState) resolveSPICEModalHostContext(aux *KVMAuxUIState) (*TabSession, *protocol.SSHSession, bool, string) {
	if a == nil || aux == nil {
		return nil, nil, false, ""
	}
	hostURI := aux.SPICEHostURI.Peek()
	var hostTab *TabSession
	if id := aux.SPICEHostTabID.Peek(); id != "" {
		hostTab = a.findTabByIDPeek(id)
	}
	boundSSH := aux.SPICEBoundSSH
	if boundSSH == nil && hostTab != nil && !hostTab.Disconnected.Peek() {
		boundSSH, _ = hostTab.Session().(*protocol.SSHSession)
	}
	useSudo := aux.SPICEUseSudo.Peek()
	sudoPW := aux.SPICESudoPass.Peek()
	if aux.SPICEStudio != nil {
		if !useSudo && aux.SPICEStudio.UseSudo.Peek() {
			useSudo = true
		}
		if sudoPW == "" {
			sudoPW = aux.SPICEStudio.SudoPassword.Peek()
		}
	}
	if hostTab == nil || boundSSH == nil || (!useSudo && sudoPW == "") {
		rt, rs, ru, rp := a.resolveHypervisorContextByURI(hostURI)
		if hostTab == nil {
			hostTab = rt
		}
		if boundSSH == nil {
			boundSSH = rs
		}
		if !useSudo && sudoPW == "" {
			useSudo = ru
			sudoPW = rp
		}
	}
	return hostTab, boundSSH, useSudo, sudoPW
}

// OpenKVMQuickCreateWizard opens the Quick-Create KVM Virtual Machine Wizard modal targeting hostURI.
func (a *AppState) OpenKVMQuickCreateWizard(studio *KVMStudioState, hostURI string, hostTab *TabSession) {
	aux := a.ensureKVMAux()
	if hostURI == "" && studio != nil {
		hostURI = studio.TargetURI.Peek()
	}
	if hostURI == "" {
		hostURI = DeriveHypervisorLibvirtURIFromTab(hostTab)
	}
	aux.CreateStudio = studio
	aux.CreateHostURI.Set(hostURI)
	if hostTab != nil {
		aux.CreateHostTabID.Set(hostTab.ID)
	} else if studio != nil {
		aux.CreateHostTabID.Set(studio.BoundHostTabID.Peek())
	} else {
		aux.CreateHostTabID.Set("")
	}
	if studio != nil && studio.HostArch.Peek() == "aarch64" {
		aux.WizArch.Set("aarch64")
		aux.WizMachine.Set("virt")
		aux.WizFirmware.Set("efi")
	}
	aux.WizBusy.Set(false)
	aux.WizError.Set("")
	aux.CreateOpen.Set(true)
}

// OpenRemoteHypervisorFilePicker opens an SFTP / Local directory browser for picking ISO or qcow2 images on the KVM host.
func (a *AppState) OpenRemoteHypervisorFilePicker(hostURI string, hostTabID string, startDir string, onPicked func(string)) {
	parsed, err := ParseLibvirtConnectionURI(hostURI)
	if err == nil && !parsed.IsSSH && hostTabID == "" {
		initDir := startDir
		if _, stErr := os.Stat(initDir); stErr != nil {
			initDir = ""
		}
		a.OpenVisualFilePicker(PickerOpenFile, a.TP("kvm.rpick_title"), initDir, nil, onPicked)
		return
	}
	aux := a.ensureKVMAux()
	aux.RPickHostURI.Set(hostURI)
	aux.RPickHostTabID.Set(hostTabID)
	if strings.TrimSpace(startDir) == "" {
		startDir = "/var/lib/libvirt/images"
	}
	aux.RPickDir.Set(startDir)
	aux.RPickSelected.Set("")
	aux.RPickOnSelect = onPicked
	aux.RPickOpen.Set(true)
	a.refreshRemoteHypervisorDir(aux, startDir)
}

func (a *AppState) refreshRemoteHypervisorDir(aux *KVMAuxUIState, dirPath string) {
	if aux == nil || aux.RPickLoading.Peek() {
		return
	}
	cleanDir := path.Clean(strings.TrimSpace(dirPath))
	if cleanDir == "" || cleanDir == "." {
		cleanDir = "/var/lib/libvirt/images"
	}
	aux.RPickDir.Set(cleanDir)
	aux.RPickLoading.Set(true)
	hostURI := aux.RPickHostURI.Peek()
	hostTab := a.findTabByIDPeek(aux.RPickHostTabID.Peek())

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		handle, err := a.ConnectKVMHypervisor(ctx, hostURI, hostTab, nil, nil, false, "")
		var entries []remoteHostFileEntry
		if err == nil {
			defer handle.Close()
			if handle.SSHSess != nil {
				if vfsItems, lErr := handle.SSHSess.ReadDir(ctx, cleanDir); lErr == nil {
					for _, fi := range vfsItems {
						if fi.Name == "." || fi.Name == ".." {
							continue
						}
						sz := ""
						if !fi.IsDir {
							sz = fmt.Sprintf("%.1f MiB", float64(fi.Size)/(1024.0*1024.0))
						}
						entries = append(entries, remoteHostFileEntry{
							Name:  fi.Name,
							Path:  path.Join(cleanDir, fi.Name),
							IsDir: fi.IsDir,
							Size:  sz,
						})
					}
				}
			} else if osItems, lErr := os.ReadDir(cleanDir); lErr == nil {
				for _, de := range osItems {
					sz := ""
					if !de.IsDir() {
						if inf, iErr := de.Info(); iErr == nil {
							sz = fmt.Sprintf("%.1f MiB", float64(inf.Size())/(1024.0*1024.0))
						}
					}
					entries = append(entries, remoteHostFileEntry{
						Name:  de.Name(),
						Path:  filepath.Join(cleanDir, de.Name()),
						IsDir: de.IsDir(),
						Size:  sz,
					})
				}
			}
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir != entries[j].IsDir {
				return entries[i].IsDir
			}
			return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
		})
		a.PostUI(func() {
			aux.RPickLoading.Set(false)
			aux.RPickEntries.Set(entries)
		})
	}()
}

// ============================================================================
// Main-View TabKindKVM Virtualization Workbench Renderer
// ============================================================================

func canonicalLibvirtHostDedupKey(rawURI string) string {
	p, err := ParseLibvirtConnectionURI(rawURI)
	if err != nil {
		return strings.TrimSpace(rawURI)
	}
	mode := p.DriverMode
	if mode == "" {
		mode = "system"
	}
	if !p.IsSSH {
		return "local|" + mode + "|" + p.CustomSocket
	}
	port := p.SSHPort
	if port <= 0 {
		port = 22
	}
	return fmt.Sprintf("ssh|%s|%s|%d|%s|%s", strings.ToLower(strings.TrimSpace(p.SSHUser)), strings.ToLower(strings.TrimSpace(p.SSHHost)), port, mode, p.CustomSocket)
}

func formatRedactedLibvirtEndpoint(app *AppState, rawURI string) string {
	p, err := ParseLibvirtConnectionURI(rawURI)
	if err != nil {
		return CompactEndpoint(rawURI)
	}
	if !p.IsSSH {
		if p.DriverMode == "session" {
			if app != nil {
				return app.TP("kvm.host_local_sess")
			}
			return "qemu:///session"
		}
		if app != nil {
			return app.TP("kvm.host_local_sys")
		}
		return "qemu:///system"
	}
	host := p.SSHHost
	if p.SSHPort > 0 && p.SSHPort != 22 && host != "" {
		host = net.JoinHostPort(host, strconv.Itoa(p.SSHPort))
	}
	if p.SSHUser != "" && host != "" {
		host = p.SSHUser + "@" + host
	}
	mode := p.DriverMode
	if mode == "" {
		mode = "system"
	}
	return fmt.Sprintf("[SSH] %s (qemu:///%s)", host, mode)
}

func kvmPrimaryBtn28(label string, disabled bool, onClick func()) ui.Element {
	return ui.PrimaryButton(label).
		Disabled(disabled).
		Style(s.Height(28), s.Padding(0, 12), s.FontSize(11.5), s.Shrink(0)).
		OnClick(onClick)
}

func kvmSecondaryBtn28(label string, disabled bool, onClick func()) ui.Element {
	fg := s.Palette.Text
	if disabled {
		fg = s.Palette.TextMuted
	}
	return ui.ButtonBase().
		Label(label).
		Disabled(disabled).
		OnClick(onClick).
		Style(
			s.Height(28),
			s.Padding(0, 11),
			s.Radius(5),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.SingleLine(true))
		})
}

func kvmFieldLabel(text string) {
	ui.Text(text).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
}

func kvmSectionCardStyle() s.Attr {
	return s.Of(
		s.Width(s.Fill),
		s.Padding(12, 14),
		s.Gap(10),
		s.Radius(7),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	)
}

// RenderKVMStudioTab renders the full full-featured KVM Virtualization Workbench inside a Main-View tab.
func RenderKVMStudioTab(app *AppState, tab *TabSession) {
	st := getKVMStudioForTab(tab)
	MountAdaptiveAutoRefresh(&st.pollBurst, 5*time.Second, 1500*time.Millisecond, func() bool {
		return st != nil && st.AutoRefresh != nil && st.AutoRefresh.Peek() &&
			st.PermDenied.Peek() == nil &&
			app.IsTabCurrentlyVisiblePeek(tab) &&
			!app.HasBlockingModalOpenPeek()
	}, func() {
		app.RefreshKVMStudioSilent(tab, st)
	})

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.Background(s.Palette.Background),
	).Children(func() {
		// 1. Unified 42px Top Hypervisor Toolbar (uniform 26px controls + password-redacted endpoint selector)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			loading := st.Loading.Get()
			hostSum := st.HostSummary.Get()
			curURI := st.TargetURI.Get()

			type hostOpt struct {
				uri   string
				label string
				tabID string
				key   string
			}
			opts := []hostOpt{
				{uri: "libvirt://local/system", label: app.T("kvm.host_local_sys"), key: canonicalLibvirtHostDedupKey("libvirt://local/system")},
				{uri: "libvirt://local/session", label: app.T("kvm.host_local_sess"), key: canonicalLibvirtHostDedupKey("libvirt://local/session")},
			}
			seenURI := map[string]bool{
				"libvirt://local/system":  true,
				"libvirt://local/session": true,
			}
			seenKey := map[string]int{
				opts[0].key: 0,
				opts[1].key: 1,
			}
			for _, openTab := range app.Tabs.Get() {
				if openTab != nil && !openTab.IsLocalTerm && ExtractURIScheme(openTab.RawURI) == "ssh" {
					u := DeriveHypervisorLibvirtURIFromTab(openTab)
					hk := canonicalLibvirtHostDedupKey(u)
					if _, dup := seenKey[hk]; !dup && !seenURI[u] {
						seenURI[u] = true
						seenKey[hk] = len(opts)
						opts = append(opts, hostOpt{uri: u, label: "[SSH] " + app.CompactTabLabel(openTab), tabID: openTab.ID, key: hk})
					}
				}
			}
			for _, bm := range app.Bookmarks.Get() {
				if ExtractURIScheme(bm.URI) == "ssh" {
					p := ParsedLibvirtURI{
						Scheme:        "libvirt+ssh",
						IsSSH:         true,
						SSHHost:       CompactEndpoint(bm.URI),
						SSHBookmarkID: bm.ID,
						DriverMode:    "system",
					}
					if _, parsedBM, err := protocol.ParseURI(bm.URI); err == nil {
						p.SSHHost = parsedBM.String("host")
						p.SSHPort = max(1, parsedBM.Int("port"))
						p.SSHUser = parsedBM.String("user")
						p.KeyringID = parsedBM.String("keyring_id")
					}
					u := BuildCanonicalLibvirtURI(p)
					hk := canonicalLibvirtHostDedupKey(u)
					if _, dup := seenKey[hk]; !dup && !seenURI[u] {
						seenURI[u] = true
						seenKey[hk] = len(opts)
						opts = append(opts, hostOpt{uri: u, label: "[SSH] " + CleanBookmarkDisplayName(bm), key: hk})
					}
				}
			}
			if !seenURI[curURI] {
				hk := canonicalLibvirtHostDedupKey(curURI)
				if existingIdx, dup := seenKey[hk]; dup {
					// Preserve curURI as the active key so SelectNamed stays bound while never leaking password in label
					opts[existingIdx].uri = curURI
				} else {
					opts = append(opts, hostOpt{uri: curURI, label: formatRedactedLibvirtEndpoint(app, curURI), key: hk})
				}
			}
			uriKeys := make([]string, 0, len(opts))
			lblMap := make(map[string]string, len(opts))
			tabMap := make(map[string]string, len(opts))
			for _, o := range opts {
				uriKeys = append(uriKeys, o.uri)
				lblMap[o.uri] = o.label
				tabMap[o.uri] = o.tabID
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(7, 12),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.Wrap(true),
			).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
					ui.Icon(IconServer).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(app.T("kvm.studio_title_short")).Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
					modeBadge := "libvirt"
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(st.TargetURI.Peek())), "libvirt+ssh://") {
						modeBadge = "ssh"
					}
					pveStatusBadge(modeBadge, "#10b981")
					ui.SelectNamed(st.TargetURI, uriKeys, func(k string) string {
						if l := lblMap[k]; l != "" {
							return l
						}
						return formatRedactedLibvirtEndpoint(app, k)
					}).OnChange(func() {
						chosen := st.TargetURI.Peek()
						st.BoundHostTabID.Set(tabMap[chosen])
						st.SelectedVM.Set("")
						if tab != nil {
							app.syncKVMStudioTabTitleAndSubtitle(tab, st)
						}
						app.RefreshKVMStudio(tab, st)
						app.RefreshActiveHostTelemetry(tab)
					}).Style(s.Width(240), s.Height(26), s.FontSize(11), s.MinWidth(0))

					if hostSum != "" {
						ui.Text(hostSum).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Ellipsis("…"))
					}
				})

				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0), s.Wrap(true)).Children(func() {
					GhostPillButton("+ "+app.T("kvm.new_host"), app.TP("kvm.new_host"), true, func() {
						app.OpenNewConnectionDialogInFolderAndFamily("", FamilyVirt)
						if app.DraftState != nil {
							app.DraftState.SelectCategory(FamilyVirt)
							app.DraftState.SelectedDriver.Set("libvirt")
							app.DraftState.SelectedScheme.Set("libvirt+ssh")
						}
					})
					GhostPillButton(app.T("kvm.save_bookmark"), app.TP("kvm.save_bookmark"), true, func() {
						curURI := strings.TrimSpace(st.TargetURI.Peek())
						if curURI == "" {
							return
						}
						bmName := "KVM · " + formatRedactedLibvirtEndpoint(app, curURI)
						bms := app.Bookmarks.Peek()
						next := make([]Bookmark, 0, len(bms)+1)
						found := false
						for _, bm := range bms {
							if strings.EqualFold(strings.TrimSpace(bm.URI), curURI) {
								bm.Name = bmName
								bm.Group = "Virtualization"
								found = true
							}
							next = append(next, bm)
						}
						if !found {
							next = append(next, Bookmark{
								ID:          fmt.Sprintf("bm-kvm-%d", time.Now().UnixNano()),
								Name:        bmName,
								Group:       "Virtualization",
								URI:         curURI,
								BadgeHex:    "#38bdf8",
								DefaultMode: ViewModeVT,
							})
						}
						app.Bookmarks.Set(next)
						_ = app.SaveVault()
						app.StatusBanner.Set(app.TP("kvm.saved_bookmark_ok") + " (" + bmName + ")")
					})
					RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Palette.Accent, func() {
						app.RefreshKVMStudioSilent(tab, st)
					})
					refLbl := app.T("ui.refresh")
					if loading {
						refLbl += " …"
					}
					GhostPillButton(refLbl, refLbl, !loading, func() {
						app.RefreshKVMStudio(tab, st)
					})
					if tab != nil && !app.IsTabDetachedOS(tab.ID) {
						ownID := tab.ID
						GhostPillButton(app.T("float.os_win_btn"), app.TP("float.os_win_menu"), true, func() {
							app.DetachTabToOSWindow(ownID)
						})
					}
					VirtHeaderActionBtn(app.T("kvm.btn_new_vm"), app.TP("kvm.btn_new_vm"), true, s.Palette.Accent, func() {
						ht, _ := app.resolveBoundHostTabForKVM(tab, st)
						app.OpenKVMQuickCreateWizard(st, st.TargetURI.Peek(), ht)
					})
				})
			})
		})

		// 1b. Privilege prompts use the unified modal and errors surface via bottom-right Toast (zero layout shift).

		// 2. Two-Pane Master (VM Inventory List + Host Pool/Network Footer) / Detail (7-Tab VM Inspector)
		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.MinHeight(0), s.Grow(1)).Children(func() {
			// Left Master Column
			ui.Column().Style(
				s.Width(VirtSidebarWidth),
				s.Shrink(0),
				s.Height(s.Fill),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Column().Style(s.Padding(8, 8, 7, 8), s.Gap(6), s.Width(s.Fill), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border)).Children(func() {
					ErgonomicSearchInput(app, st.FilterQuery, func() string { return app.T("ops.filter_ph") }, nil, nil)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						doms := st.Domains.Get()
						sf := st.StateFilter.Get()
						runCnt := 0
						for _, d := range doms {
							if d.Info.State.IsActive() {
								runCnt++
							}
						}
						offCnt := len(doms) - runCnt
						VirtFilterBar([]VirtFilterItem{
							{ID: "all", Label: fmt.Sprintf("%s %d", app.T("cat.all_short"), len(doms))},
							{ID: "running", Label: fmt.Sprintf("%s %d", app.T("ops.state_running"), runCnt)},
							{ID: "shutoff", Label: fmt.Sprintf("%s %d", app.T("ops.state_stopped"), offCnt)},
						}, sf, s.Palette.Accent, func(id string) { st.StateFilter.Set(id) })
					})
				})

				ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(0), s.MinHeight(0), s.Padding(7, 10, 7, 7)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						doms := st.Domains.Get()
						q := strings.ToLower(strings.TrimSpace(st.FilterQuery.Get()))
						sf := st.StateFilter.Get()
						selName := st.SelectedVM.Get()

						if len(doms) == 0 {
							ui.Column().Style(s.Padding(18, 10), s.Gap(8)).Children(func() {
								ui.Text(app.T("kvm.empty_vms")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}

						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							// Host Overview entry (unified VirtStudioKit tree row)
							hostSel := selName == "" || selName == "__host__"
							VirtTreeOverviewRow(app.T("kvm.host_overview"), hostSel, s.Palette.Accent, func() {
								st.SelectedVM.Set("__host__")
							})
							for _, dItem := range doms {
								d := dItem
								if sf == "running" && !d.Info.State.IsActive() {
									continue
								}
								if sf == "shutoff" && d.Info.State.IsActive() {
									continue
								}
								if q != "" && !strings.Contains(strings.ToLower(d.Ref.Name), q) &&
									!strings.Contains(strings.ToLower(strings.Join(d.GuestIPs, " ")), q) {
									continue
								}
								isSel := d.Ref.Name == selName
								stCol := s.Palette.TextMuted
								if d.Info.State == libvirt.DomainRunning {
									stCol = s.Palette.Success
								} else if d.Info.State == libvirt.DomainPaused {
									stCol = s.Palette.Warning
								}
								memMiB := d.Info.MemoryKiB / 1024
								if memMiB == 0 {
									memMiB = d.Config.MemoryKiB / 1024
								}
								metaStr := fmt.Sprintf("%dC·%dM", max(1, int(d.Info.NrVirtCPU)), memMiB)
								VirtTreeItemRow(VirtTreeRowOptions{
									Label:       d.Ref.Name,
									AccessLabel: "VM " + d.Ref.Name,
									Meta:        metaStr,
									DotColor:    stCol,
									Active:      isSel,
									Indent:      8,
									Accent:      s.Palette.Accent,
									OnClick: func() {
										st.SelectedVM.Set(d.Ref.Name)
										st.syncInspectorFieldsFromSummary(d, true)
										app.RefreshKVMStudio(tab, st)
										app.RefreshActiveHostTelemetry(tab)
									},
									ContextMenu: func(m *ui.Menu) {
										ht, _ := app.resolveBoundHostTabForKVM(tab, st)
										populateKVMVMContextMenu(m, app, tab, st, st.TargetURI.Peek(), ht, d.Ref.Name, d.Info.State.IsActive(), d.Info.State == libvirt.DomainPaused)
									},
								})
							}
						})
					})
				})

				// Pinned Hypervisor Storage Pools & Virtual Networks Summary Footer
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					pools := st.Pools.Get()
					nets := st.Networks.Get()
					poolNames := make([]string, 0, len(pools))
					for _, pl := range pools {
						poolNames = append(poolNames, pl.Ref.Name)
					}
					poolSummary := "default"
					if len(poolNames) > 0 {
						poolSummary = strings.Join(poolNames, ", ")
					}
					netSummary := "default"
					if len(nets) > 0 {
						netSummary = strings.Join(nets, ", ")
					}
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
						s.Align(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(1, 0, 0, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(fmt.Sprintf(app.T("kvm.host_res_fmt"), max(1, len(poolNames)), poolSummary, netSummary)).
							Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Grow(1), s.MinWidth(0), s.Ellipsis("…"))
					})
				})
			})

			// Right Detail Column: 7-Tab VM Hardware, ISO, Network, Display, Snapshot & XML Inspector
			ui.Column().Style(s.Grow(1), s.Width(0), s.MinWidth(0), s.Height(s.Fill), s.Padding(10, 14), s.Gap(10)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					VirtSubTabBar([]VirtTabItem{
						{ID: "overview", Label: app.T("kvm.tab_overview_short")},
						{ID: "compute", Label: app.T("kvm.tab_cpu_short")},
						{ID: "storage", Label: app.T("kvm.tab_disks_short")},
						{ID: "network", Label: app.T("kvm.tab_nics_short")},
						{ID: "display", Label: app.T("kvm.tab_display_short")},
						{ID: "snapshots", Label: app.T("kvm.tab_snaps_short")},
						{ID: "xml", Label: app.T("kvm.tab_xml_short")},
					}, st.InspectorTab.Get(), s.Palette.Accent, func(id string) {
						st.InspectorTab.Set(id)
					})
				})

				kvmRouteMemo := ui.NewMemo(func() string {
					selName := st.SelectedVM.Get()
					activeSection := st.InspectorTab.Get()
					if selName == "" || selName == "__host__" {
						return "host"
					}
					for _, d := range st.Domains.Get() {
						if d.Ref.Name == selName {
							return "vm:" + selName + ":" + activeSection
						}
					}
					return "host"
				})

				ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(0), s.MinHeight(0), s.PaddingRight(10)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						route := kvmRouteMemo.Get()
						if route == "host" {
							ui.Dynamic(func() {
								renderKVMHostOverviewDashboard(app, tab, st, st.Domains.Get())
							})
							return
						}
						selName := st.SelectedVM.Peek()
						activeSection := st.InspectorTab.Peek()
						ht, _ := app.resolveBoundHostTabForKVM(tab, st)
						lookupCur := func(reactive bool) (libvirt.DomainSummary, bool) {
							var list []libvirt.DomainSummary
							if reactive {
								list = st.Domains.Get()
							} else {
								list = st.Domains.Peek()
							}
							for _, item := range list {
								if item.Ref.Name == selName {
									return item, true
								}
							}
							return libvirt.DomainSummary{}, false
						}

						switch activeSection {
						case "compute":
							if d, ok := lookupCur(false); ok {
								renderKVMComputeInspector(app, tab, st, ht, d)
							}
						case "xml":
							if d, ok := lookupCur(false); ok {
								renderKVMRawXMLInspector(app, tab, st, ht, d)
							}
						case "snapshots":
							if d, ok := lookupCur(false); ok {
								renderKVMSnapshotsInspector(app, tab, st, ht, d)
							}
						case "storage":
							ui.Dynamic(func() {
								if d, ok := lookupCur(true); ok {
									renderKVMStorageAndISOInspector(app, tab, st, ht, d)
								}
							})
						case "network":
							ui.Dynamic(func() {
								if d, ok := lookupCur(true); ok {
									renderKVMNetworkInspector(app, tab, st, ht, d)
								}
							})
						case "display":
							ui.Dynamic(func() {
								if d, ok := lookupCur(true); ok {
									renderKVMDisplayInspector(app, tab, st, ht, d)
								}
							})
						default:
							ui.Dynamic(func() {
								if d, ok := lookupCur(true); ok {
									renderKVMOverviewInspector(app, tab, st, ht, d)
								}
							})
						}
					})
				})
			})
		})
	})
}

func populateKVMVMContextMenu(
	m *ui.Menu,
	app *AppState,
	studioTab *TabSession,
	st *KVMStudioState,
	hostURI string,
	hostTab *TabSession,
	vmName string,
	isRunning bool,
	isPaused bool,
) {
	m.Item(app.TP("kvm.btn_vnc")).OnClick(func() {
		app.OpenKVMDirectVMView(hostURI, hostTab, vmName, "vnc")
	})
	m.Item(app.TP("kvm.btn_console")).OnClick(func() {
		app.OpenKVMDirectVMView(hostURI, hostTab, vmName, "console")
	})
	m.Item(app.TP("kvm.btn_guest_ssh")).OnClick(func() {
		app.OpenKVMDirectVMView(hostURI, hostTab, vmName, "ssh")
	})
	m.Separator()
	if !isRunning {
		m.Item(app.TP("kvm.act_start")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "start")
		})
	} else {
		if isPaused {
			m.Item(app.TP("kvm.act_resume")).OnClick(func() {
				app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "resume")
			})
		} else {
			m.Item(app.TP("kvm.act_pause")).OnClick(func() {
				app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "pause")
			})
		}
		m.Item(app.TP("kvm.act_shutdown")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "shutdown")
		})
		m.Item(app.TP("kvm.act_reboot")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "reboot")
		})
		m.Item(app.TP("kvm.act_reset")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "reset")
		})
		m.Item(app.TP("kvm.act_managed_save")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "managed_save")
		})
		m.Item(app.TP("kvm.act_destroy")).OnClick(func() {
			app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "destroy")
		})
	}
	m.Separator()
	m.Item(app.TP("kvm.btn_config_snap")).OnClick(func() {
		if st != nil {
			st.SelectedVM.Set(vmName)
			st.InspectorTab.Set("storage")
		} else {
			app.OpenKVMWorkbenchTab(hostURI, hostTab, vmName)
		}
	})
	m.Item(app.TP("kvm.act_undefine")).OnClick(func() {
		app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, vmName, "undefine")
	})
}

func renderKVMOverviewInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()
	stCol := s.Palette.TextMuted
	if d.Info.State == libvirt.DomainRunning {
		stCol = s.Palette.Success
	} else if d.Info.State == libvirt.DomainPaused {
		stCol = s.Palette.Warning
	}

	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		// 1. Hero Action Card: Direct Connect (VNC / Serial / Guest SSH) + Power Lifecycle
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(stCol))
					ui.Text(d.Ref.Name).Style(s.Font("monospace"), s.FontSize(16), s.FontWeight(s.Bold))
					ui.Text(strings.ToUpper(d.Info.State.String())).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.Padding(2, 8),
						s.Radius(4),
						s.Background(stCol.Alpha(0.14)),
						s.BorderWidth(1),
						s.BorderColor(stCol.Alpha(0.45)),
						s.TextColor(stCol),
					)
				})

				ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center)).Children(func() {
					RenderUniformVMControlBtn(app.T("kvm.btn_vnc"), app.TP("kvm.btn_vnc"), false, false, func() {
						_, hasVNC := d.Config.PreferredVNC()
						spGfx, hasSPICE := d.Config.PreferredSPICE()
						if !hasVNC && hasSPICE {
							app.OpenKVMSPICECompatModalWithContext(st, hostTab, nil, hostURI, d.Ref.Name, spGfx)
							return
						}
						app.OpenKVMDirectVMView(hostURI, hostTab, d.Ref.Name, "vnc")
					})
					if len(d.Config.Consoles) > 1 {
						renderKVMConsolePortMenuBtn(app, hostURI, hostTab, d.Ref.Name, d.Config.Consoles)
					} else {
						RenderUniformVMControlBtn(app.T("kvm.btn_console"), app.TP("kvm.btn_console"), false, false, func() {
							dev := ""
							if len(d.Config.Consoles) == 1 {
								dev = d.Config.Consoles[0].DevName
							}
							app.OpenKVMDirectVMConsolePort(hostURI, hostTab, nil, d.Ref.Name, dev)
						})
					}
					RenderUniformVMControlBtn(app.T("kvm.btn_guest_ssh"), app.TP("kvm.btn_guest_ssh"), false, false, func() {
						app.OpenKVMDirectVMView(hostURI, hostTab, d.Ref.Name, "ssh")
					})
				})
			})

			// Power Lifecycle Row
			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill), s.Align(s.Center), s.Padding(4, 0, 0, 0)).Children(func() {
				if !d.Info.State.IsActive() {
					RenderUniformVMControlBtn(app.T("kvm.act_start"), "start", false, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "start")
					})
				} else {
					if d.Info.State == libvirt.DomainPaused {
						RenderUniformVMControlBtn(app.T("kvm.act_resume"), "resume", false, false, func() {
							app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "resume")
						})
					} else {
						RenderUniformVMControlBtn(app.T("kvm.act_pause"), "pause", false, false, func() {
							app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "pause")
						})
					}
					RenderUniformVMControlBtn(app.T("kvm.act_shutdown"), "ACPI shutdown", false, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "shutdown")
					})
					RenderUniformVMControlBtn(app.T("kvm.act_reboot"), "ACPI reboot", false, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "reboot")
					})
					RenderUniformVMControlBtn(app.T("kvm.act_reset"), "hard reset", false, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "reset")
					})
					RenderUniformVMControlBtn(app.T("kvm.act_managed_save"), "managed save", false, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "managed_save")
					})
					RenderUniformVMControlBtn(app.T("kvm.act_destroy"), "force power off", true, false, func() {
						app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "destroy")
					})
				}
				ui.Spacer()
				autoLbl := app.T("kvm.act_autostart_on")
				if d.Autostart {
					autoLbl = app.T("kvm.act_autostart_off")
				}
				RenderUniformVMControlBtn(autoLbl, app.TP("kvm.lbl_autostart"), false, false, func() {
					nextAuto := !d.Autostart
					app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
						return "", h.Client.SetDomainAutostart(ctx, dom, nextAuto)
					})
				})
				RenderUniformVMControlBtn(app.T("kvm.act_undefine"), app.TP("kvm.act_undefine"), true, false, func() {
					app.ExecuteKVMLifecycleAction(studioTab, st, hostURI, hostTab, d.Ref.Name, "undefine")
				})
			})
		})

		// 2. 4-Card Hardware & Resource KPI Strip
		vCur := max(1, d.Config.VCPUCurrent)
		if d.Config.VCPUCurrent == 0 && d.Info.NrVirtCPU > 0 {
			vCur = int(d.Info.NrVirtCPU)
		}
		vMax := max(vCur, d.Config.VCPUMax)
		memCurMiB := d.Config.CurrentMemoryKiB / 1024
		memMaxMiB := d.Config.MemoryKiB / 1024
		if memMaxMiB == 0 {
			memMaxMiB = d.Info.MaxMemKiB / 1024
		}
		if memCurMiB == 0 {
			memCurMiB = memMaxMiB
		}
		cpuMode := d.Config.CPUMode
		if cpuMode == "" {
			cpuMode = "host-passthrough"
		}

		ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Wrap(true)).Children(func() {
			kpiCard := func(title, primary, sub string, accent s.Color) {
				ui.Column().Style(
					s.Grow(1),
					s.Basis(112),
					s.MinWidth(110),
					s.Padding(9, 10),
					s.Gap(4),
					s.Radius(7),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(title).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Text(primary).Style(s.Font("monospace"), s.FontSize(13.5), s.FontWeight(s.Bold), s.TextColor(accent), s.SingleLine(true))
					ui.Text(sub).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})
			}
			autoTag := app.T("kvm.kpi_auto_off")
			if d.Autostart {
				autoTag = app.T("kvm.kpi_auto_on")
			}
			kpiCard(app.T("kvm.kpi_power"), strings.ToUpper(d.Info.State.String()), autoTag, stCol)
			kpiCard(app.T("kvm.kpi_compute"), fmt.Sprintf("%d / %d vCPU", vCur, vMax), fmt.Sprintf("%s · %.2fs", cpuMode, float64(d.Info.CPUTimeNanos)/1e9), s.Palette.Text)
			kpiCard(app.T("kvm.kpi_memory"), fmt.Sprintf("%d MiB", memCurMiB), fmt.Sprintf(app.T("kvm.kpi_max_fmt"), memMaxMiB), s.Palette.Accent)
			ipSub := app.T("kvm.kpi_no_ip")
			if len(d.GuestIPs) > 0 {
				ipSub = "IP: " + d.GuestIPs[0]
			}
			kpiCard(app.T("kvm.kpi_devices"), fmt.Sprintf(app.T("kvm.kpi_dev_fmt"), len(d.Config.Disks), len(d.Config.Interfaces)), ipSub, s.Palette.Text)
		})

		// 3. Structured Hardware & Runtime Summary Table Card
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			kvRow := func(k, v string) {
				ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Center), s.Padding(2, 0)).Children(func() {
					ui.Text(k).Style(s.Width(164), s.Shrink(0), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					ui.Text(v).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0))
				})
			}
			kvRow(app.T("kvm.lbl_uuid"), d.UUIDString)
			kvRow(app.T("kvm.lbl_arch_machine"), fmt.Sprintf("%s · %s (%s)", d.Config.Arch, d.Config.Machine, d.Config.Type))
			fwTag := strings.ToUpper(d.Config.Firmware)
			if fwTag == "" {
				fwTag = "BIOS"
			}
			kvRow(app.T("kvm.lbl_firmware"), fwTag)
			kvRow(app.T("kvm.lbl_vcpu_time"), fmt.Sprintf("%d / %d (%s) · %.2fs", vCur, vMax, cpuMode, float64(d.Info.CPUTimeNanos)/1e9))
			kvRow(app.T("kvm.lbl_ram_cur_max"), fmt.Sprintf("%d MiB / %d MiB", memCurMiB, memMaxMiB))
			ipVal := "—"
			if len(d.GuestIPs) > 0 {
				ipVal = strings.Join(d.GuestIPs, ", ")
			}
			kvRow(app.T("kvm.lbl_guest_ip"), ipVal)
		})
	})
}

func renderKVMComputeInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Text(app.T("kvm.tab_compute")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))

		ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
				kvmFieldLabel(app.T("kvm.lbl_vcpu_cur"))
				ui.TextInput(st.EditVCPUCur).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
			})
			ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
				kvmFieldLabel(app.T("kvm.lbl_vcpu_max"))
				ui.TextInput(st.EditVCPUMax).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
			})
			ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
				kvmFieldLabel(app.T("kvm.lbl_cpu_mode"))
				ui.Select(st.EditCPUMode, []string{"host-passthrough", "host-model", "custom"}).Style(s.Width(s.Fill), s.Height(28))
			})
		})

		ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
				kvmFieldLabel(app.T("kvm.lbl_mem_cur_mib"))
				ui.TextInput(st.EditMemCurMiB).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
			})
			ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
				kvmFieldLabel(app.T("kvm.lbl_mem_max_mib"))
				ui.TextInput(st.EditMemMaxMiB).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
			})
		})

		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			kvmFieldLabel(app.T("kvm.lbl_boot_order"))
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.TextInput(st.EditBootOrder).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(180), s.Height(28))
				for _, preset := range []string{"hd,cdrom", "cdrom,hd", "network,hd"} {
					pr := preset
					ChipButton(pr, pr, st.EditBootOrder.Get() == pr, func() { st.EditBootOrder.Set(pr) })
				}
			})
		})

		ui.Checkbox(st.EditBootMenu, app.T("kvm.lbl_boot_menu"))

		ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			kvmPrimaryBtn28(app.T("kvm.btn_apply_compute"), false, func() {
				vCur, _ := strconv.Atoi(strings.TrimSpace(st.EditVCPUCur.Peek()))
				vMax, _ := strconv.Atoi(strings.TrimSpace(st.EditVCPUMax.Peek()))
				if vCur <= 0 {
					vCur = 1
				}
				if vMax < vCur {
					vMax = vCur
				}
				mCur, _ := strconv.ParseUint(strings.TrimSpace(st.EditMemCurMiB.Peek()), 10, 64)
				mMax, _ := strconv.ParseUint(strings.TrimSpace(st.EditMemMaxMiB.Peek()), 10, 64)
				if mCur < 64 {
					mCur = 512
				}
				if mMax < mCur {
					mMax = mCur
				}
				var boots []string
				for _, part := range strings.Split(st.EditBootOrder.Peek(), ",") {
					if clean := strings.TrimSpace(part); clean != "" {
						boots = append(boots, clean)
					}
				}
				edit := libvirt.DomainComputeBootEdit{
					Title:            st.EditTitle.Peek(),
					Description:      st.EditDesc.Peek(),
					VCPUCurrent:      vCur,
					VCPUMax:          vMax,
					CPUMode:          st.EditCPUMode.Peek(),
					MemoryKiB:        mMax * 1024,
					CurrentMemoryKiB: mCur * 1024,
					BootDevs:         boots,
					BootMenu:         st.EditBootMenu.Peek(),
				}
				baseXML := d.InactiveXML
				if baseXML == "" {
					baseXML = d.RawXML
				}
				app.RunKVMDomainActionAsync(studioTab, st, st.TargetURI.Peek(), hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
					updated, err := libvirt.ApplyDomainComputeAndBootEdit(baseXML, edit)
					if err != nil {
						return "", err
					}
					if _, err := h.Client.DefineDomainXML(ctx, updated); err != nil {
						return "", err
					}
					if d.Info.State.IsActive() {
						_ = h.Client.SetDomainMemory(ctx, dom, edit.CurrentMemoryKiB, libvirt.DomainAffectLive)
						_ = h.Client.SetDomainVCPUs(ctx, dom, uint32(edit.VCPUCurrent), libvirt.DomainAffectLive)
					}
					return app.TP("kvm.compute_saved_ok"), nil
				})
			})
		})
	})
}

func renderKVMStorageAndISOInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()
	var cdTarget string
	for _, dk := range d.Config.Disks {
		if dk.Device == "cdrom" {
			cdTarget = dk.TargetDev
			break
		}
	}

	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		// 1. Live CD-ROM ISO Hot-Mount & Eject Card
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			ui.Text(app.T("kvm.cdrom_section")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.TextInput(st.EditISOPath).
					Placeholder(app.TF("kvm.iso_path_ph")).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(130), s.Height(28))
				kvmSecondaryBtn28(app.T("kvm.btn_browse_host"), false, func() {
					app.OpenRemoteHypervisorFilePicker(hostURI, st.BoundHostTabID.Peek(), "/var/lib/libvirt/images", func(picked string) {
						st.EditISOPath.Set(picked)
					})
				})
				kvmPrimaryBtn28(app.T("kvm.btn_mount_iso"), false, func() {
					isoPath := strings.TrimSpace(st.EditISOPath.Peek())
					if isoPath == "" {
						return
					}
					app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
						devXML, fullXML, err := libvirt.ExtractAndMutateCDROMDeviceXML(d.RawXML, cdTarget, isoPath)
						if err != nil {
							return "", err
						}
						if d.Info.State.IsActive() {
							flags := libvirt.DomainAffectLive | libvirt.DomainAffectConfig | libvirt.DomainDeviceForce
							if uErr := h.Client.UpdateDomainDevice(ctx, dom, devXML, flags); uErr != nil {
								if _, dErr := h.Client.DefineDomainXML(ctx, fullXML); dErr != nil {
									return "", uErr
								}
							}
						} else if _, err := h.Client.DefineDomainXML(ctx, fullXML); err != nil {
							return "", err
						}
						return fmt.Sprintf(app.TP("kvm.iso_mounted_ok"), filepath.Base(isoPath)), nil
					})
				})
				kvmSecondaryBtn28(app.T("kvm.btn_eject_iso"), false, func() {
					app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
						devXML, fullXML, err := libvirt.ExtractAndMutateCDROMDeviceXML(d.RawXML, cdTarget, "")
						if err != nil {
							return "", err
						}
						if d.Info.State.IsActive() {
							flags := libvirt.DomainAffectLive | libvirt.DomainAffectConfig | libvirt.DomainDeviceForce
							if uErr := h.Client.UpdateDomainDevice(ctx, dom, devXML, flags); uErr != nil {
								return "", uErr
							}
						} else if _, err := h.Client.DefineDomainXML(ctx, fullXML); err != nil {
							return "", err
						}
						return app.TP("kvm.iso_ejected_ok"), nil
					})
				})
			})
		})

		// 2. Virtual Disks & Storage Pool Volume Manager Card
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			ui.Text(app.T("kvm.disks_section")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))

			for _, dkItem := range d.Config.Disks {
				dk := dkItem
				isCD := dk.Device == "cdrom"
				badgeCol := s.Palette.Accent
				if isCD {
					badgeCol = s.Palette.Warning
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(7, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					srcDisp := dk.SourceFile
					if srcDisp == "" {
						srcDisp = app.T("kvm.empty_media")
					}
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(strings.ToUpper(dk.Device)).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.FontWeight(s.Bold),
							s.TextColor(badgeCol),
							s.Background(badgeCol.Alpha(0.14)),
							s.Padding(1, 6),
							s.Radius(3),
							s.Shrink(0),
						)
						ui.Text(fmt.Sprintf("%s (%s · %s) -> %s", dk.TargetDev, dk.Bus, dk.DriverType, srcDisp)).
							Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
					})
					if dk.Device == "disk" {
						RenderUniformVMControlBtn(app.T("kvm.btn_detach_disk"), dk.TargetDev, true, false, func() {
							baseXML := d.InactiveXML
							if baseXML == "" {
								baseXML = d.RawXML
							}
							app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
								updated, err := libvirt.DetachDiskFromDomainXML(baseXML, dk.TargetDev)
								if err != nil {
									return "", err
								}
								_, err = h.Client.DefineDomainXML(ctx, updated)
								return "[OK] Detached " + dk.TargetDev, err
							})
						})
					}
				})
			}

			// 2a. Labeled Form Grid: Create & Attach New Volume in Storage Pool
			pools := st.Pools.Get()
			poolNames := make([]string, 0, max(1, len(pools)))
			for _, pl := range pools {
				poolNames = append(poolNames, pl.Ref.Name)
			}
			if len(poolNames) == 0 {
				poolNames = []string{"default"}
			}

			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(10, 10),
				s.Gap(8),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Width(132), s.Shrink(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.new_vol_pool"))
						ui.Select(st.NewVolPool, poolNames).Style(s.Width(s.Fill), s.MinWidth(0), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(140)).Children(func() {
						kvmFieldLabel(app.T("kvm.new_vol_name"))
						ui.TextInput(st.NewVolName).Placeholder("data-disk.qcow2").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Width(96), s.Shrink(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.new_vol_size_gb"))
						ui.TextInput(st.NewVolSizeGB).Placeholder("40").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				})
				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Width(132), s.Shrink(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.new_vol_format"))
						ui.Select(st.NewVolFormat, []string{"qcow2", "raw"}).Style(s.Width(s.Fill), s.MinWidth(0), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Width(132), s.Shrink(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.new_vol_bus"))
						ui.Select(st.NewVolBus, []string{"virtio", "sata", "scsi"}).Style(s.Width(s.Fill), s.MinWidth(0), s.Height(28))
					})
					ui.Spacer()
					kvmPrimaryBtn28(app.T("kvm.btn_add_disk"), false, func() {
						poolName := st.NewVolPool.Peek()
						volName := strings.TrimSpace(st.NewVolName.Peek())
						szGB, _ := strconv.ParseUint(strings.TrimSpace(st.NewVolSizeGB.Peek()), 10, 64)
						if szGB == 0 {
							szGB = 20
						}
						fmtStr := st.NewVolFormat.Peek()
						busStr := st.NewVolBus.Peek()
						baseXML := d.InactiveXML
						if baseXML == "" {
							baseXML = d.RawXML
						}
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
							var pRef libvirt.StoragePoolRef
							pRef.Name = poolName
							for _, sp := range pools {
								if sp.Ref.Name == poolName {
									pRef = sp.Ref
									break
								}
							}
							_, volPath, err := h.Client.CreateStorageVolume(ctx, pRef, volName, szGB, fmtStr)
							if err != nil {
								return "", err
							}
							updated, err := libvirt.AttachDiskToDomainXML(baseXML, libvirt.DomainDisk{
								SourceFile: volPath,
								DriverType: fmtStr,
								Bus:        busStr,
							})
							if err != nil {
								return "", err
							}
							_, err = h.Client.DefineDomainXML(ctx, updated)
							return "[OK] Attached volume " + volPath, err
						})
					})
				})

				// 2b. Attach Existing Disk Image Row
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.TextInput(st.AttachDiskPath).
						Placeholder(app.TF("kvm.attach_exist_ph")).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(130), s.Height(28))
					kvmSecondaryBtn28(app.T("kvm.btn_browse_host"), false, func() {
						app.OpenRemoteHypervisorFilePicker(hostURI, st.BoundHostTabID.Peek(), "/var/lib/libvirt/images", func(picked string) {
							st.AttachDiskPath.Set(picked)
						})
					})
					kvmSecondaryBtn28(app.T("kvm.btn_attach_exist"), false, func() {
						diskPath := strings.TrimSpace(st.AttachDiskPath.Peek())
						if diskPath == "" {
							return
						}
						drvFmt := st.NewVolFormat.Peek()
						if strings.HasSuffix(strings.ToLower(diskPath), ".raw") || strings.HasSuffix(strings.ToLower(diskPath), ".img") {
							drvFmt = "raw"
						} else if drvFmt == "" {
							drvFmt = "qcow2"
						}
						busStr := st.NewVolBus.Peek()
						if busStr == "" {
							busStr = "virtio"
						}
						baseXML := d.InactiveXML
						if baseXML == "" {
							baseXML = d.RawXML
						}
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
							updated, err := libvirt.AttachDiskToDomainXML(baseXML, libvirt.DomainDisk{
								SourceFile: diskPath,
								DriverType: drvFmt,
								Bus:        busStr,
							})
							if err != nil {
								return "", err
							}
							_, err = h.Client.DefineDomainXML(ctx, updated)
							return "[OK] Attached disk " + diskPath, err
						})
						st.AttachDiskPath.Set("")
					})
				})
			})
		})
	})
}

func renderKVMConsolePortMenuBtn(app *AppState, hostURI string, hostTab *TabSession, vmName string, consoles []libvirt.DomainConsoleDevice) {
	lbl := app.T("kvm.btn_console") + " ▾"
	ui.ButtonBase().
		Label(app.T("kvm.btn_console")).
		Tooltip(app.TP("kvm.btn_console")).
		PopoverMenuButton(func(m *ui.Menu) {
			for _, cDev := range consoles {
				cd := cDev
				m.Item(cd.DisplayLabel()).OnClick(func() {
					app.OpenKVMDirectVMConsolePort(hostURI, hostTab, nil, vmName, cd.DevName)
				})
			}
		}).
		Style(
			s.Height(24),
			s.Padding(0, 9),
			s.Radius(4),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.TextColor(s.Palette.Text),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
		})
}

type kvmNICSourceChoice struct {
	Key     string
	Label   string
	NICType string
	Source  string
}

func buildVirtManagerNICSourceChoices(
	app *AppState,
	vnets []libvirt.NetworkSummary,
	fallbackNets []string,
	hostBridges []string,
	hostPhys []string,
) []kvmNICSourceChoice {
	var choices []kvmNICSourceChoice
	seenNet := make(map[string]bool)
	for _, vn := range vnets {
		if vn.Ref.Name == "" || seenNet[vn.Ref.Name] {
			continue
		}
		seenNet[vn.Ref.Name] = true
		modeDesc := strings.ToUpper(vn.ForwardMode)
		if modeDesc == "" {
			modeDesc = "NAT"
		}
		if vn.Bridge != "" {
			modeDesc += " (" + vn.Bridge + ")"
		}
		choices = append(choices, kvmNICSourceChoice{
			Key:     "net:" + vn.Ref.Name,
			Label:   fmt.Sprintf(app.T("kvm.nic_src_vnet_fmt"), vn.Ref.Name, modeDesc),
			NICType: "network",
			Source:  vn.Ref.Name,
		})
	}
	for _, fn := range fallbackNets {
		if fn == "" || seenNet[fn] {
			continue
		}
		seenNet[fn] = true
		choices = append(choices, kvmNICSourceChoice{
			Key:     "net:" + fn,
			Label:   fmt.Sprintf(app.T("kvm.nic_src_vnet_fmt"), fn, "NAT"),
			NICType: "network",
			Source:  fn,
		})
	}
	if len(choices) == 0 {
		choices = append(choices, kvmNICSourceChoice{
			Key:     "net:default",
			Label:   fmt.Sprintf(app.T("kvm.nic_src_vnet_fmt"), "default", "NAT"),
			NICType: "network",
			Source:  "default",
		})
	}
	for _, br := range hostBridges {
		choices = append(choices, kvmNICSourceChoice{
			Key:     "bridge:" + br,
			Label:   fmt.Sprintf(app.T("kvm.nic_src_bridge_fmt"), br),
			NICType: "bridge",
			Source:  br,
		})
	}
	choices = append(choices, kvmNICSourceChoice{
		Key:     "bridge_custom",
		Label:   app.T("kvm.nic_src_bridge_custom"),
		NICType: "bridge",
		Source:  "",
	})
	for _, ph := range hostPhys {
		choices = append(choices, kvmNICSourceChoice{
			Key:     "direct:" + ph,
			Label:   fmt.Sprintf(app.T("kvm.nic_src_macvtap_fmt"), ph),
			NICType: "direct",
			Source:  ph,
		})
	}
	choices = append(choices,
		kvmNICSourceChoice{
			Key:     "direct_custom",
			Label:   app.T("kvm.nic_src_macvtap_custom"),
			NICType: "direct",
			Source:  "",
		},
		kvmNICSourceChoice{
			Key:     "user",
			Label:   app.T("kvm.nic_src_usermode"),
			NICType: "user",
			Source:  "",
		},
	)
	return choices
}

func resolveNICPresetKeyForTypeAndSource(choices []kvmNICSourceChoice, nicType, nicSrc string) string {
	nicType = strings.ToLower(strings.TrimSpace(nicType))
	nicSrc = strings.TrimSpace(nicSrc)
	switch nicType {
	case "user":
		return "user"
	case "bridge":
		want := "bridge:" + nicSrc
		for _, c := range choices {
			if c.Key == want {
				return want
			}
		}
		return "bridge_custom"
	case "direct":
		want := "direct:" + nicSrc
		for _, c := range choices {
			if c.Key == want {
				return want
			}
		}
		return "direct_custom"
	default:
		if nicSrc == "" {
			nicSrc = "default"
		}
		want := "net:" + nicSrc
		for _, c := range choices {
			if c.Key == want {
				return want
			}
		}
		return choices[0].Key
	}
}

func formatVirtManagerNICSummary(app *AppState, nic libvirt.DomainNIC) string {
	switch strings.ToLower(strings.TrimSpace(nic.Type)) {
	case "user":
		return app.T("kvm.nic_src_usermode")
	case "bridge":
		lbl := fmt.Sprintf(app.T("kvm.nic_src_bridge_fmt"), nic.Source)
		if nic.VirtualPortType != "" {
			lbl += " [" + nic.VirtualPortType + "]"
		}
		return lbl
	case "direct":
		mode := nic.Mode
		if mode == "" {
			mode = "bridge"
		}
		return fmt.Sprintf(app.T("kvm.nic_src_macvtap_fmt"), nic.Source) + " [" + mode + "]"
	default:
		src := nic.Source
		if src == "" {
			src = "default"
		}
		lbl := fmt.Sprintf(app.T("kvm.nic_card_vnet_fmt"), src)
		if nic.PortGroup != "" {
			lbl += " (portgroup=" + nic.PortGroup + ")"
		}
		return lbl
	}
}

func loadNICIntoStudioForm(st *KVMStudioState, choices []kvmNICSourceChoice, idx int, nic libvirt.DomainNIC) {
	st.EditingNICIndex.Set(idx)
	st.EditingNICOrigMAC.Set(nic.MAC)
	nType := nic.Type
	if nType == "" {
		nType = "network"
	}
	st.NewNICType.Set(nType)
	st.NewNICSource.Set(nic.Source)
	st.NICSourcePreset.Set(resolveNICPresetKeyForTypeAndSource(choices, nType, nic.Source))
	mode := nic.Mode
	if mode == "" {
		mode = "bridge"
	}
	st.NewNICMode.Set(mode)
	mdl := nic.Model
	if mdl == "" {
		mdl = "virtio"
	}
	st.NewNICModel.Set(mdl)
	st.NewNICMAC.Set(nic.MAC)
	st.NewNICPortGroup.Set(nic.PortGroup)
	st.NewNICOVS.Set(strings.EqualFold(nic.VirtualPortType, "openvswitch"))
	st.NewNICLinkUp.Set(!strings.EqualFold(nic.LinkState, "down"))
	if nic.DriverQueues > 1 {
		st.NewNICQueues.Set(strconv.Itoa(nic.DriverQueues))
	} else {
		st.NewNICQueues.Set("")
	}
	if nic.MTU > 0 {
		st.NewNICMTU.Set(strconv.Itoa(nic.MTU))
	} else {
		st.NewNICMTU.Set("")
	}
}

func resetNICStudioFormToAdd(st *KVMStudioState, choices []kvmNICSourceChoice) {
	st.EditingNICIndex.Set(-1)
	st.EditingNICOrigMAC.Set("")
	defType := "network"
	defSrc := "default"
	defKey := "net:default"
	if len(choices) > 0 {
		defKey = choices[0].Key
		defType = choices[0].NICType
		defSrc = choices[0].Source
	}
	st.NICSourcePreset.Set(defKey)
	st.NewNICType.Set(defType)
	st.NewNICSource.Set(defSrc)
	st.NewNICMode.Set("bridge")
	st.NewNICModel.Set("virtio")
	st.NewNICMAC.Set("")
	st.NewNICPortGroup.Set("")
	st.NewNICOVS.Set(false)
	st.NewNICLinkUp.Set(true)
	st.NewNICQueues.Set("")
	st.NewNICMTU.Set("")
}

func renderKVMNetworkInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()
	nets := st.Networks.Get()
	vnets := st.NetworkDetails.Get()
	hostBridges := st.HostBridges.Get()
	hostPhys := st.HostPhysicalNICs.Get()
	editIdx := st.EditingNICIndex.Get()

	choices := buildVirtManagerNICSourceChoices(app, vnets, nets, hostBridges, hostPhys)
	choiceKeys := make([]string, 0, len(choices))
	choiceMap := make(map[string]kvmNICSourceChoice, len(choices))
	for _, c := range choices {
		choiceKeys = append(choiceKeys, c.Key)
		choiceMap[c.Key] = c
	}
	// Ensure NICSourcePreset stays synchronized if NewNICType/NewNICSource was updated externally or host switched.
	expectedPreset := resolveNICPresetKeyForTypeAndSource(choices, st.NewNICType.Get(), st.NewNICSource.Get())
	if _, ok := choiceMap[st.NICSourcePreset.Get()]; !ok {
		st.NICSourcePreset.Set(expectedPreset)
	}

	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Text(app.T("kvm.nics_section")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))

		for idx, nicItem := range d.Config.Interfaces {
			nicIdx := idx
			nic := nicItem
			isDown := strings.EqualFold(nic.LinkState, "down")
			isEditingThis := editIdx == nicIdx
			linkCol := s.Palette.Success
			linkBadge := "UP"
			if isDown {
				linkCol = s.Palette.Warning
				linkBadge = "DOWN"
			}
			bdrCol := s.Palette.Border
			if isEditingThis {
				bdrCol = s.Palette.Accent
			}
			var perNICIPs []string
			if d.NICIPs != nil && nic.MAC != "" {
				perNICIPs = d.NICIPs[strings.ToLower(strings.TrimSpace(nic.MAC))]
			}

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(bdrCol),
			).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Wrap(true)).Children(func() {
						ui.Text(linkBadge).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.FontWeight(s.Bold),
							s.TextColor(linkCol),
							s.Background(linkCol.Alpha(0.14)),
							s.Padding(1, 6),
							s.Radius(3),
							s.Shrink(0),
						)
						ui.Text(formatVirtManagerNICSummary(app, nic)).
							Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
						if len(perNICIPs) > 0 {
							ui.Text(strings.Join(perNICIPs, ", ")).Style(
								s.Font("monospace"),
								s.FontSize(10),
								s.TextColor(s.Palette.Accent),
								s.Background(s.Palette.Accent.Alpha(0.12)),
								s.Padding(1, 6),
								s.Radius(3),
							)
						}
					})
					metaParts := []string{
						"model=" + nic.Model,
						"MAC=" + nic.MAC,
					}
					if nic.TargetDev != "" {
						metaParts = append(metaParts, "dev="+nic.TargetDev)
					}
					if nic.DriverQueues > 1 {
						metaParts = append(metaParts, fmt.Sprintf("queues=%d", nic.DriverQueues))
					}
					if nic.MTU > 0 {
						metaParts = append(metaParts, fmt.Sprintf("mtu=%d", nic.MTU))
					}
					ui.Text(strings.Join(metaParts, " · ")).
						Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})

				ui.Row().Style(s.Gap(5), s.Shrink(0), s.Align(s.Center)).Children(func() {
					RenderUniformVMControlBtn(app.T("kvm.btn_edit_nic"), nic.MAC, false, isEditingThis, func() {
						if st.EditingNICIndex.Peek() == nicIdx {
							resetNICStudioFormToAdd(st, choices)
						} else {
							loadNICIntoStudioForm(st, choices, nicIdx, nic)
						}
					})
					toggleLbl := app.T("kvm.btn_link_down")
					if isDown {
						toggleLbl = app.T("kvm.btn_link_up")
					}
					RenderUniformVMControlBtn(toggleLbl, nic.MAC, false, false, func() {
						nextUp := isDown
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
							ifaceXML, fullXML, err := libvirt.SetNICLinkStateXML(d.RawXML, nic.MAC, nextUp)
							if err != nil {
								return "", err
							}
							if d.Info.State.IsActive() {
								if uErr := h.Client.UpdateDomainDevice(ctx, dom, ifaceXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); uErr == nil {
									return "[OK] NIC link updated", nil
								}
								_ = h.Client.UpdateDomainDevice(ctx, dom, ifaceXML, libvirt.DomainAffectLive)
							}
							if d.InactiveXML != "" && d.InactiveXML != d.RawXML {
								if _, inactFull, iErr := libvirt.SetNICLinkStateXML(d.InactiveXML, nic.MAC, nextUp); iErr == nil {
									fullXML = inactFull
								}
							}
							_, err = h.Client.DefineDomainXML(ctx, fullXML)
							return "[OK] NIC link updated", err
						})
					})
					RenderUniformVMControlBtn(app.T("kvm.btn_remove_nic"), nic.MAC, true, false, func() {
						if st.EditingNICIndex.Peek() == nicIdx {
							resetNICStudioFormToAdd(st, choices)
						}
						baseXML := d.InactiveXML
						if baseXML == "" {
							baseXML = d.RawXML
						}
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
							if d.Info.State.IsActive() {
								if devXML, fErr := libvirt.FindNICDeviceXML(d.RawXML, nic.MAC, nicIdx); fErr == nil {
									if dErr := h.Client.DetachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); dErr == nil {
										return "[OK] Hot-unplugged NIC " + nic.MAC, nil
									}
									_ = h.Client.DetachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive)
								}
							}
							updated, err := libvirt.DetachNICFromDomainXML(baseXML, nic.MAC)
							if err != nil {
								return "", err
							}
							_, err = h.Client.DefineDomainXML(ctx, updated)
							return "[OK] Removed NIC " + nic.MAC, err
						})
					})
				})
			})
		}

		// Full-Featured Add / Edit Virtual Network Interface Card
		nicType := st.NewNICType.Get()
		presetVal := st.NICSourcePreset.Get()
		mekanismModels := []string{"virtio", "e1000e", "e1000", "igb", "rtl8139", "vmxnet3"}
		modelLabels := map[string]string{
			"virtio":  "virtio (VirtIO Paravirt)",
			"e1000e":  "e1000e (Intel 82574L PCIe)",
			"e1000":   "e1000 (Intel 82540EM PCI)",
			"igb":     "igb (Intel 82576 Multi-Q)",
			"rtl8139": "rtl8139 (Realtek 10/100)",
			"vmxnet3": "vmxnet3 (VMware Paravirt)",
		}

		formBorder := s.Palette.Border
		formTitle := app.T("kvm.nic_form_add_title")
		if editIdx >= 0 {
			formBorder = s.Palette.Accent
			formTitle = fmt.Sprintf(app.T("kvm.nic_form_edit_fmt"), st.EditingNICOrigMAC.Get())
		}

		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(11, 12),
			s.Gap(9),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(formBorder),
		).Children(func() {
			ui.Text(formTitle).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))

			// Row 1: Unified Unified Network Source Dropdown + Device Model Dropdown
			ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(3), s.MinWidth(230)).Children(func() {
					kvmFieldLabel(app.T("kvm.nic_source_lbl"))
					ui.SelectNamed(st.NICSourcePreset, choiceKeys, func(k string) string {
						if c, ok := choiceMap[k]; ok {
							return c.Label
						}
						return k
					}).OnChange(func() {
						chosen := st.NICSourcePreset.Peek()
						if c, ok := choiceMap[chosen]; ok {
							st.NewNICType.Set(c.NICType)
							if c.Source != "" {
								st.NewNICSource.Set(c.Source)
							} else if c.NICType == "user" {
								st.NewNICSource.Set("")
							} else if c.NICType == "bridge" && (st.NewNICSource.Peek() == "" || st.NewNICSource.Peek() == "default") {
								if len(hostBridges) > 0 {
									st.NewNICSource.Set(hostBridges[0])
								} else {
									st.NewNICSource.Set("br0")
								}
							} else if c.NICType == "direct" && (st.NewNICSource.Peek() == "" || st.NewNICSource.Peek() == "default") {
								if len(hostPhys) > 0 {
									st.NewNICSource.Set(hostPhys[0])
								} else {
									st.NewNICSource.Set("eth0")
								}
							}
						}
					}).Style(s.Width(s.Fill), s.Height(28))
				})

				ui.Column().Style(s.Gap(3), s.Grow(2), s.MinWidth(200)).Children(func() {
					kvmFieldLabel(app.T("kvm.lbl_nic_model"))
					ui.SelectNamed(st.NewNICModel, mekanismModels, func(k string) string {
						if l := modelLabels[k]; l != "" {
							return l
						}
						return k
					}).Style(s.Width(s.Fill), s.Height(28))
				})
			})

			// Row 2 (Context-Sensitive Source Parameters — hidden cleanly for Usermode SLIRP!)
			switch nicType {
			case "bridge":
				ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(180)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_bridge_dev_lbl"))
						ui.TextInput(st.NewNICSource).Placeholder("br0").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Row().Style(s.Height(28), s.Align(s.Center)).Children(func() {
						ui.Checkbox(st.NewNICOVS, app.T("kvm.nic_ovs_chk"))
					})
				})
				if len(hostBridges) > 0 {
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true)).Children(func() {
						for _, brName := range hostBridges {
							bn := brName
							ChipButton(bn, bn, st.NewNICSource.Get() == bn, func() {
								st.NewNICSource.Set(bn)
								st.NICSourcePreset.Set("bridge:" + bn)
							})
						}
					})
				}

			case "direct":
				ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					if presetVal == "direct_custom" || len(hostPhys) == 0 {
						ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(160)).Children(func() {
							kvmFieldLabel(app.T("kvm.nic_macvtap_dev_lbl"))
							ui.TextInput(st.NewNICSource).Placeholder("eth0 / eno1").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
						})
					}
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(180)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_macvtap_mode_lbl"))
						ui.SelectNamed(st.NewNICMode, []string{"bridge", "vepa", "private", "passthrough"}, func(k string) string {
							switch k {
							case "vepa":
								return "VEPA (Virtual Ethernet Port Aggregator)"
							case "private":
								return "Private (Isolated Guests)"
							case "passthrough":
								return "Passthrough (Exclusive 1:1 Host NIC)"
							default:
								return "Bridge (Hairpin / Peer-to-Peer)"
							}
						}).Style(s.Width(s.Fill), s.Height(28))
					})
				})
				if len(hostPhys) > 0 {
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true)).Children(func() {
						for _, pName := range hostPhys {
							pn := pName
							ChipButton(pn, pn, st.NewNICSource.Get() == pn, func() {
								st.NewNICSource.Set(pn)
								st.NICSourcePreset.Set("direct:" + pn)
							})
						}
					})
				}

			case "user":
				// Usermode SLIRP requires no <source> device name.

			default: // "network"
				ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(150)).Children(func() {
						kvmFieldLabel(app.T("kvm.lbl_nic_source"))
						ui.TextInput(st.NewNICSource).Placeholder("default").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(150)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_portgroup_lbl"))
						ui.TextInput(st.NewNICPortGroup).Placeholder("vlan-trunk").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				})
			}

			// Row 3: MAC Address + Generate Button + VirtIO Multi-Queue + MTU
			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(2), s.MinWidth(190)).Children(func() {
					kvmFieldLabel(app.T("kvm.nic_mac_lbl"))
					ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.TextInput(st.NewNICMAC).Placeholder("52:54:00:xx:xx:xx (auto)").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.Height(28))
						kvmSecondaryBtn28(app.T("kvm.nic_mac_gen"), false, func() {
							st.NewNICMAC.Set(libvirt.GenerateRandomKVMGuestMAC())
						})
					})
				})
				if strings.EqualFold(st.NewNICModel.Get(), "virtio") {
					ui.Column().Style(s.Gap(3), s.Width(104), s.Shrink(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_queues_lbl"))
						ui.TextInput(st.NewNICQueues).Placeholder("auto").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				}
				ui.Column().Style(s.Gap(3), s.Width(104), s.Shrink(0)).Children(func() {
					kvmFieldLabel(app.T("kvm.nic_mtu_lbl"))
					ui.TextInput(st.NewNICMTU).Placeholder("1500").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
				})
			})

			// Row 4: Link State Active Checkbox + Primary Action Button(s)
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
				ui.Checkbox(st.NewNICLinkUp, app.T("kvm.nic_link_active_chk"))

				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					collectNICSpec := func() libvirt.DomainNIC {
						qVal, _ := strconv.Atoi(strings.TrimSpace(st.NewNICQueues.Peek()))
						mtuVal, _ := strconv.Atoi(strings.TrimSpace(st.NewNICMTU.Peek()))
						vp := ""
						if st.NewNICType.Peek() == "bridge" && st.NewNICOVS.Peek() {
							vp = "openvswitch"
						}
						lState := "up"
						if !st.NewNICLinkUp.Peek() {
							lState = "down"
						}
						return libvirt.DomainNIC{
							Type:            st.NewNICType.Peek(),
							Source:          st.NewNICSource.Peek(),
							Mode:            st.NewNICMode.Peek(),
							PortGroup:       st.NewNICPortGroup.Peek(),
							VirtualPortType: vp,
							Model:           st.NewNICModel.Peek(),
							MAC:             st.NewNICMAC.Peek(),
							LinkState:       lState,
							DriverQueues:    qVal,
							MTU:             mtuVal,
						}
					}

					if editIdx >= 0 {
						kvmSecondaryBtn28(app.T("kvm.btn_cancel_edit"), false, func() {
							resetNICStudioFormToAdd(st, choices)
						})
						kvmPrimaryBtn28(app.T("kvm.btn_save_nic"), false, func() {
							origMAC := st.EditingNICOrigMAC.Peek()
							targetIdx := st.EditingNICIndex.Peek()
							spec := collectNICSpec()
							baseXML := d.InactiveXML
							if baseXML == "" {
								baseXML = d.RawXML
							}
							var origNIC libvirt.DomainNIC
							if targetIdx >= 0 && targetIdx < len(d.Config.Interfaces) {
								origNIC = d.Config.Interfaces[targetIdx]
							}
							app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
								liveIfaceXML, _, lErr := libvirt.UpdateNICInDomainXML(d.RawXML, origMAC, targetIdx, spec)
								if lErr != nil {
									return "", lErr
								}
								_, fullInactXML, err := libvirt.UpdateNICInDomainXML(baseXML, origMAC, targetIdx, spec)
								if err != nil {
									return "", err
								}
								modelOrMACChanged := (origNIC.Model != "" && !strings.EqualFold(origNIC.Model, spec.Model)) ||
									(origMAC != "" && spec.MAC != "" && !strings.EqualFold(origMAC, spec.MAC))
								if d.Info.State.IsActive() && !modelOrMACChanged {
									if uErr := h.Client.UpdateDomainDevice(ctx, dom, liveIfaceXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); uErr == nil {
										return "[OK] Updated virtual NIC", nil
									}
									_ = h.Client.UpdateDomainDevice(ctx, dom, liveIfaceXML, libvirt.DomainAffectLive)
								}
								_, err = h.Client.DefineDomainXML(ctx, fullInactXML)
								if err == nil && d.Info.State.IsActive() && modelOrMACChanged {
									return app.TP("kvm.nic_pending_reboot"), nil
								}
								return "[OK] Updated virtual NIC", err
							})
							resetNICStudioFormToAdd(st, choices)
						})
					} else {
						kvmPrimaryBtn28(app.T("kvm.btn_add_nic"), false, func() {
							spec := collectNICSpec()
							baseXML := d.InactiveXML
							if baseXML == "" {
								baseXML = d.RawXML
							}
							app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
								devXML, normNIC, bErr := libvirt.BuildNICDeviceXML(spec)
								if bErr != nil {
									return "", bErr
								}
								if d.Info.State.IsActive() {
									if aErr := h.Client.AttachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); aErr == nil {
										return "[OK] Hot-plugged virtual NIC " + normNIC.MAC, nil
									}
									_ = h.Client.AttachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive)
								}
								updated, err := libvirt.AttachNICToDomainXML(baseXML, normNIC)
								if err != nil {
									return "", err
								}
								_, err = h.Client.DefineDomainXML(ctx, updated)
								return "[OK] Attached virtual NIC " + normNIC.MAC, err
							})
							st.NewNICMAC.Set("")
						})
					}
				})
			})
		})

		// 1-Click Local Port Forward to Guest IP + Active Forward Lifecycle Controls
		if len(d.GuestIPs) > 0 {
			guestIP := d.GuestIPs[0]
			ui.Row().Style(
				s.Gap(8),
				s.Align(s.Center),
				s.Width(s.Fill),
				s.Wrap(true),
				s.Padding(8, 10),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(app.T("kvm.fwd_local_port")+":").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.FwdLocalPort).Style(s.Font("monospace"), s.Width(72), s.Height(28))
				ui.Text("-> "+guestIP+" :").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				ui.TextInput(st.FwdGuestPort).Style(s.Font("monospace"), s.Width(68), s.Height(28))
				kvmPrimaryBtn28(app.T("kvm.btn_fwd_port"), false, func() {
					lPort := strings.TrimSpace(st.FwdLocalPort.Peek())
					gPort := strings.TrimSpace(st.FwdGuestPort.Peek())
					app.startKVMGuestLocalPortForward(st, hostURI, hostTab, guestIP, lPort, gPort)
				})
			})
		}
		ui.Dynamic(func() {
			fwds := st.ActiveForwards.Get()
			if len(fwds) == 0 {
				return
			}
			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				for _, item := range fwds {
					fw := item
					ui.Row().Style(
						s.Justify(s.SpaceBetween),
						s.Align(s.Center),
						s.Padding(5, 10),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Width(s.Fill),
					).Children(func() {
						ui.Text(fw.LocalAddr+" -> "+fw.TargetAddr).
							Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Success), s.SingleLine(true))
						GhostIconButton(IconClose, app.TP("about.close"), false, func() {
							st.StopLocalForward(fw.ID)
						})
					})
				}
			})
		})
	})
}

func (a *AppState) startKVMGuestLocalPortForward(st *KVMStudioState, hostURI string, hostTab *TabSession, guestIP, localPort, guestPort string) {
	useSudo := false
	sudoPW := ""
	if st != nil {
		useSudo = st.UseSudo.Peek()
		sudoPW = st.SudoPassword.Peek()
	}
	a.SafeGo("kvm-guest-port-forward-init", func(appCtx context.Context) {
		ctx, cancel := context.WithTimeout(appCtx, 10*time.Second)
		handle, err := a.ConnectKVMHypervisor(ctx, hostURI, hostTab, nil, nil, useSudo, sudoPW)
		cancel()
		if err != nil {
			a.PostUI(func() { a.StatusBanner.Set("Port forward failed: " + err.Error()) })
			return
		}
		_ = handle.Client.Close()
		handle.Client = nil

		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", localPort))
		if err != nil {
			_ = handle.Close()
			a.PostUI(func() { a.StatusBanner.Set("Local bind failed: " + err.Error()) })
			return
		}
		localAddr := ln.Addr().String()
		targetAddr := net.JoinHostPort(guestIP, guestPort)
		fwdID := fmt.Sprintf("kvm-fwd-%d", time.Now().UnixNano())
		var closeOnce sync.Once
		closeFn := func() {
			closeOnce.Do(func() {
				_ = ln.Close()
				_ = handle.Close()
				if st != nil {
					st.fwdMu.Lock()
					delete(st.fwdClosers, fwdID)
					st.fwdMu.Unlock()
					a.PostUI(func() {
						cur := st.ActiveForwards.Peek()
						next := make([]KVMLocalForwardItem, 0, len(cur))
						for _, it := range cur {
							if it.ID != fwdID {
								next = append(next, it)
							}
						}
						st.ActiveForwards.Set(next)
					})
				}
			})
		}
		if st != nil {
			st.fwdMu.Lock()
			st.fwdClosers[fwdID] = closeFn
			st.fwdMu.Unlock()
			a.PostUI(func() {
				st.ActiveForwards.Set(append(append([]KVMLocalForwardItem(nil), st.ActiveForwards.Peek()...), KVMLocalForwardItem{
					ID:         fwdID,
					LocalAddr:  localAddr,
					TargetAddr: targetAddr,
				}))
			})
		}

		a.SafeGo("kvm-guest-port-forward-accept", func(acceptCtx context.Context) {
			defer closeFn()
			a.SafeGo("kvm-guest-port-forward-ctx", func(wCtx context.Context) {
				<-wCtx.Done()
				closeFn()
			})
			for {
				cc, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				a.SafeGo("kvm-guest-port-forward-conn", func(_ context.Context) {
					c := cc
					defer c.Close()
					dCtx, dCancel := context.WithTimeout(acceptCtx, 8*time.Second)
					rc, dErr := handle.DialHypervisorTCP(dCtx, targetAddr)
					dCancel()
					if dErr != nil {
						return
					}
					defer rc.Close()
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(rc, c); done <- struct{}{} }()
					go func() { _, _ = io.Copy(c, rc); done <- struct{}{} }()
					<-done
				})
			}
		})
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf(a.TP("kvm.fwd_started_fmt"), localPort, guestIP, guestPort))
		})
	})
}

func renderKVMDisplayInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()
	keymapChoices := []string{"", "en-us", "ja", "de", "fr", "en-gb", "es", "it", "pt-br", "ru"}

	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		// 1. Graphical Display Channels (VNC / SPICE) + Keymap Config
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
				ui.Text(app.T("kvm.display_section")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))
				ui.Row().Style(s.Gap(6)).Children(func() {
					RenderUniformVMControlBtn(app.T("kvm.btn_vnc"), d.Ref.Name, false, false, func() {
						_, hasVNC := d.Config.PreferredVNC()
						spGfx, hasSPICE := d.Config.PreferredSPICE()
						if !hasVNC && hasSPICE {
							app.OpenKVMSPICECompatModalWithContext(st, hostTab, nil, hostURI, d.Ref.Name, spGfx)
							return
						}
						app.OpenKVMDirectVMView(hostURI, hostTab, d.Ref.Name, "vnc")
					})
					if len(d.Config.Consoles) > 1 {
						renderKVMConsolePortMenuBtn(app, hostURI, hostTab, d.Ref.Name, d.Config.Consoles)
					} else {
						RenderUniformVMControlBtn(app.T("kvm.btn_console"), d.Ref.Name, false, false, func() {
							dev := ""
							if len(d.Config.Consoles) == 1 {
								dev = d.Config.Consoles[0].DevName
							}
							app.OpenKVMDirectVMConsolePort(hostURI, hostTab, nil, d.Ref.Name, dev)
						})
					}
				})
			})

			if len(d.Config.Graphics) == 0 {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("kvm.display_headless")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
			}

			for _, gItem := range d.Config.Graphics {
				g := gItem
				isVNC := strings.EqualFold(g.Type, "vnc")
				badgeCol := s.Palette.Accent
				if !isVNC {
					badgeCol = s.Palette.Warning
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(8, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(strings.ToUpper(g.Type)).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.FontWeight(s.Bold),
							s.TextColor(badgeCol),
							s.Background(badgeCol.Alpha(0.14)),
							s.Padding(1, 6),
							s.Radius(3),
							s.Shrink(0),
						)
						sockDisp := g.Socket
						if sockDisp == "" {
							sockDisp = "-"
						}
						kmDisp := g.Keymap
						if kmDisp == "" {
							kmDisp = "auto(raw-scancode)"
						}
						ui.Text(fmt.Sprintf("listen=%s · port=%d · autoport=%v · keymap=%s · socket=%s", g.Listen, g.Port, g.AutoPort, kmDisp, sockDisp)).
							Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					})
					if isVNC {
						RenderUniformVMControlBtn(app.T("kvm.btn_vnc"), d.Ref.Name, false, false, func() {
							app.OpenKVMDirectVMView(hostURI, hostTab, d.Ref.Name, "vnc")
						})
					} else if strings.EqualFold(g.Type, "spice") {
						RenderUniformVMControlBtn(app.T("kvm.btn_spice_viewer"), d.Ref.Name, false, false, func() {
							app.LaunchSPICEExternalViewerViaTunnel(hostURI, d.Ref.Name, g)
						})
					}
				})
			}

			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill), s.Wrap(true), s.Padding(2, 0, 0, 0)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Width(220)).Children(func() {
					kvmFieldLabel(app.T("kvm.vnc_pw_lbl"))
					PasswordInputWithEye(app, st.EditVNCPasswd, PasswordInputOptions{
						Placeholder: app.TP("kvm.vnc_pw_ph"),
						OuterStyle:  []s.Attr{s.Width(s.Fill)},
					})
				})
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(210)).Children(func() {
					kvmFieldLabel(app.T("kvm.vnc_keymap_lbl"))
					curKM := st.EditVNCKeymap.Get()
					opts := keymapChoices
					hasKM := false
					for _, k := range opts {
						if k == curKM {
							hasKM = true
							break
						}
					}
					if !hasKM && curKM != "" {
						opts = append(append([]string{}, opts...), curKM)
					}
					ui.SelectNamed(st.EditVNCKeymap, opts, func(k string) string {
						if k == "" {
							return app.T("kvm.vnc_keymap_auto")
						}
						return k
					}).Style(s.Width(s.Fill), s.Height(28))
				})
				_, hasExistingVNC := d.Config.PreferredVNC()
				btnLabel := app.T("kvm.btn_enable_vnc")
				if hasExistingVNC {
					btnLabel = app.T("kvm.btn_save_vnc_cfg")
				}
				kvmPrimaryBtn28(btnLabel, false, func() {
					pw := st.EditVNCPasswd.Peek()
					km := st.EditVNCKeymap.Peek()
					baseXML := d.InactiveXML
					if baseXML == "" {
						baseXML = d.RawXML
					}
					app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
						updated, err := libvirt.ConfigureVNCGraphicsInDomainXML(baseXML, pw, km, true)
						if err != nil {
							return "", err
						}
						_, err = h.Client.DefineDomainXML(ctx, updated)
						if err != nil {
							return "", err
						}
						if d.Info.State.IsActive() {
							return app.TP("kvm.vnc_enabled_reboot"), nil
						}
						return "[OK] Saved VNC display & keymap settings", nil
					})
				})
				if spGfx, hasSPICE := d.Config.PreferredSPICE(); hasSPICE {
					kvmSecondaryBtn28(app.T("kvm.btn_spice_viewer"), false, func() {
						app.LaunchSPICEExternalViewerViaTunnel(hostURI, d.Ref.Name, spGfx)
					})
				}
			})
		})

		// 2. Serial & VirtIO Console Devices Card (Multi-Port Selection, Add PTY Serial / Add VirtIO Console)
		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
				ui.Text(app.T("kvm.serial_section")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))
				ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
					RenderUniformVMControlBtn(app.T("kvm.btn_add_serial_pty"), "ttyS", false, false, func() {
						baseXML := d.InactiveXML
						if baseXML == "" {
							baseXML = d.RawXML
						}
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
							devXML, updated, devName, err := libvirt.AttachSerialConsoleToDomainXML(baseXML, "isa-serial")
							if err != nil {
								return "", err
							}
							if d.Info.State.IsActive() {
								_ = h.Client.AttachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive)
							}
							_, err = h.Client.DefineDomainXML(ctx, updated)
							return "[OK] Added serial port " + devName, err
						})
					})
					RenderUniformVMControlBtn(app.T("kvm.btn_add_console_virtio"), "hvc", false, false, func() {
						baseXML := d.InactiveXML
						if baseXML == "" {
							baseXML = d.RawXML
						}
						app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
							devXML, updated, devName, err := libvirt.AttachSerialConsoleToDomainXML(baseXML, "virtio")
							if err != nil {
								return "", err
							}
							if d.Info.State.IsActive() {
								_ = h.Client.AttachDomainDevice(ctx, dom, devXML, libvirt.DomainAffectLive)
							}
							_, err = h.Client.DefineDomainXML(ctx, updated)
							return "[OK] Added VirtIO console " + devName, err
						})
					})
				})
			})

			consolesToShow := d.Config.Consoles
			if len(consolesToShow) == 0 && len(d.InactiveConfig.Consoles) > 0 {
				consolesToShow = d.InactiveConfig.Consoles
			}
			if len(consolesToShow) == 0 {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("kvm.serial_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
			}

			for _, cItem := range consolesToShow {
				cDev := cItem
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(8, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(strings.ToUpper(cDev.Kind)).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Accent),
							s.Background(s.Palette.Accent.Alpha(0.14)),
							s.Padding(1, 6),
							s.Radius(3),
							s.Shrink(0),
						)
						tType := cDev.TargetType
						if tType == "" {
							tType = "default"
						}
						ui.Text(fmt.Sprintf("%s  ·  type=%s · target=%s · port=%d", cDev.DisplayLabel(), cDev.SourceType, tType, cDev.Port)).
							Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					})
					ui.Row().Style(s.Gap(6), s.Shrink(0)).Children(func() {
						RenderUniformVMControlBtn(app.T("kvm.btn_open_this_serial"), cDev.DevName, false, false, func() {
							app.OpenKVMDirectVMConsolePort(hostURI, hostTab, nil, d.Ref.Name, cDev.DevName)
						})
						if len(consolesToShow) > 1 {
							RenderUniformVMControlBtn(app.T("kvm.btn_remove_nic"), cDev.DevName, true, false, func() {
								baseXML := d.InactiveXML
								if baseXML == "" {
									baseXML = d.RawXML
								}
								app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
									updated, err := libvirt.DetachSerialConsoleFromDomainXML(baseXML, cDev.DevName)
									if err != nil {
										return "", err
									}
									_, err = h.Client.DefineDomainXML(ctx, updated)
									return "[OK] Removed console " + cDev.DevName, err
								})
							})
						}
					})
				})
			}
		})
	})
}

func renderKVMSnapshotsInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()

	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Text(app.T("kvm.tab_snapshots")).Style(s.FontSize(12.5), s.FontWeight(s.Bold))

		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			ui.TextInput(st.NewSnapName).Placeholder(app.TF("kvm.snap_name_ph")).Style(s.Font("monospace"), s.Width(210), s.Height(28))
			ui.TextInput(st.NewSnapDesc).Placeholder(app.TF("kvm.snap_desc_ph")).Style(s.Grow(1), s.MinWidth(160), s.Height(28))
			kvmPrimaryBtn28(app.T("kvm.btn_create_snap"), false, func() {
				nm := strings.TrimSpace(st.NewSnapName.Peek())
				desc := strings.TrimSpace(st.NewSnapDesc.Peek())
				app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
					sr, err := h.Client.CreateSnapshot(ctx, dom, nm, desc)
					if err != nil {
						return "", err
					}
					return "[OK] Created snapshot " + sr.Name, nil
				})
				st.NewSnapName.Set("")
				st.NewSnapDesc.Set("")
			})
		})

		ui.Dynamic(func() {
			snaps := st.Snapshots.Get()
			if len(snaps) == 0 {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(12, 12),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("kvm.empty_snaps")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
				return
			}

			for _, snItem := range snaps {
				sn := snItem
				tsStr := ""
				if sn.CreationTime > 0 {
					tsStr = time.Unix(sn.CreationTime, 0).Format("2006-01-02 15:04:05")
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(9, 12),
					s.Gap(10),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
							ui.Text(sn.Name).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold))
							if sn.State != "" {
								ui.Text(strings.ToUpper(sn.State)).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.FontWeight(s.Bold),
									s.TextColor(s.Palette.Accent),
									s.Background(s.Palette.Accent.Alpha(0.14)),
									s.Padding(1, 6),
									s.Radius(3),
								)
							}
							if tsStr != "" {
								ui.Text(tsStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							}
						})
						if sn.Description != "" {
							ui.Text(sn.Description).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						}
					})
					ui.Row().Style(s.Gap(6), s.Shrink(0)).Children(func() {
						RenderUniformVMControlBtn(app.T("kvm.btn_revert_snap"), sn.Name, false, false, func() {
							app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
								err := h.Client.RevertToSnapshot(ctx, dom, sn.Name, true)
								return "[OK] Reverted to snapshot " + sn.Name, err
							})
						})
						RenderUniformVMControlBtn(app.T("kvm.btn_delete_snap"), sn.Name, true, false, func() {
							app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, dom libvirt.DomainRef) (string, error) {
								err := h.Client.DeleteSnapshot(ctx, dom, sn.Name, 0)
								return "[OK] Deleted snapshot " + sn.Name, err
							})
						})
					})
				})
			}
		})
	})
}

func renderKVMRawXMLInspector(app *AppState, studioTab *TabSession, st *KVMStudioState, hostTab *TabSession, d libvirt.DomainSummary) {
	hostURI := st.TargetURI.Peek()
	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
			ui.Text("virDomainDefineXML · "+d.Ref.Name+".xml").Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold))
			ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
				kvmSecondaryBtn28(app.T("kvm.btn_xml_reload"), false, func() {
					st.syncInspectorFieldsFromSummary(d, true)
				})
				kvmSecondaryBtn28(app.T("kvm.btn_xml_diff"), false, func() {
					app.OpenSideBySideDiffModal(
						d.Ref.Name+" (Current Libvirt XML)",
						d.Ref.Name+" (Edited Draft XML)",
						st.OrigRawXML.Peek(),
						st.EditRawXML.Peek(),
					)
				})
				kvmPrimaryBtn28(app.T("kvm.btn_xml_save"), false, func() {
					draft := st.EditRawXML.Peek()
					app.RunKVMDomainActionAsync(studioTab, st, hostURI, hostTab, d.Ref.Name, func(ctx context.Context, h *KVMHypervisorHandle, _ libvirt.DomainRef) (string, error) {
						_, err := h.Client.DefineDomainXML(ctx, draft)
						return app.TP("kvm.xml_saved_ok"), err
					})
				})
			})
		})

		ui.TextArea(st.EditRawXML).
			Style(s.Font("monospace"), s.FontSize(11.5), s.Width(s.Fill), s.Height(420))
	})
}

// ============================================================================
// Global Modals: Quick-Create VM Wizard, SPICE Compatibility & Remote File Picker
// ============================================================================

// RenderKVMModals mounts the Quick-Create VM Wizard, SPICE Dual-Mode Compatibility modal, and Remote Hypervisor File Picker.
func RenderKVMModals(app *AppState) {
	aux := app.ensureKVMAux()

	// 1. Quick-Create KVM Virtual Machine Wizard Modal
	ui.DialogBase(aux.CreateOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "kvm.wiz_title", 760, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			busy := aux.WizBusy.Get()
			dMode := aux.WizDiskMode.Get()
			errTxt := aux.WizError.Get()

			var poolChoices []string
			if aux.CreateStudio != nil {
				for _, sp := range aux.CreateStudio.Pools.Get() {
					poolChoices = append(poolChoices, sp.Ref.Name)
				}
			}

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderUnifiedStudioHeader(app, IconServer, "kvm.wiz_title", "kvm.wiz_subtitle", nil, func() {
					aux.CreateOpen.Set(false)
				})

				if errTxt != "" {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
						s.Radius(4),
						s.Background(s.Palette.Danger.Alpha(0.12)),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Danger),
					).Children(func() {
						ui.Text(errTxt).Style(s.FontSize(11), s.TextColor(s.Palette.Danger))
					})
				}

				ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(4), s.Grow(2), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.wiz_name"))
						ui.TextInput(aux.WizName).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.wiz_arch"))
						ui.Select(aux.WizArch, []string{"x86_64", "aarch64"}).OnChange(func() {
							if aux.WizArch.Peek() == "aarch64" {
								aux.WizMachine.Set("virt")
								aux.WizFirmware.Set("efi")
							} else {
								aux.WizMachine.Set("q35")
							}
						}).Style(s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.wiz_firmware"))
						ui.SelectNamed(aux.WizFirmware, []string{"bios", "efi"}, func(k string) string {
							if k == "efi" {
								return "UEFI (OVMF/EFI)"
							}
							return "BIOS (SeaBIOS)"
						}).Style(s.Width(s.Fill), s.Height(28))
					})
				})

				ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.lbl_vcpu_cur"))
						ui.TextInput(aux.WizVCPUs).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.lbl_mem_cur_mib"))
						ui.TextInput(aux.WizMemoryMiB).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.wiz_machine"))
						ui.Select(aux.WizMachine, []string{"q35", "pc", "virt"}).Style(s.Width(s.Fill), s.Height(28))
					})
				})

				// Primary Disk Mode (Bordered option card with segmented chips)
				ui.Column().Style(
					s.Gap(8),
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(6),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
						kvmFieldLabel(app.T("kvm.wiz_disk_mode"))
						ui.Row().Style(s.Gap(6)).Children(func() {
							ChipButton(app.T("kvm.wiz_disk_new"), "new qcow2", dMode == "new", func() { aux.WizDiskMode.Set("new") })
							ChipButton(app.T("kvm.wiz_disk_exist"), "existing image", dMode == "existing", func() { aux.WizDiskMode.Set("existing") })
						})
					})
					if dMode == "new" {
						ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
							ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
								kvmFieldLabel(app.T("kvm.new_vol_pool"))
								if len(poolChoices) > 0 {
									curP := aux.WizPool.Get()
									hasCur := false
									for _, pn := range poolChoices {
										if pn == curP {
											hasCur = true
											break
										}
									}
									opts := poolChoices
									if curP != "" && !hasCur {
										opts = append([]string{curP}, poolChoices...)
									}
									ui.Select(aux.WizPool, opts).Style(s.Width(s.Fill), s.Height(28))
								} else {
									ui.TextInput(aux.WizPool).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
								}
							})
							ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
								kvmFieldLabel(app.T("kvm.new_vol_size_gb"))
								ui.TextInput(aux.WizDiskSizeGB).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
							})
						})
					} else {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(aux.WizDiskPath).Placeholder("/var/lib/libvirt/images/disk.qcow2").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.Height(28))
							kvmSecondaryBtn28(app.T("kvm.btn_browse_host"), false, func() {
								app.OpenRemoteHypervisorFilePicker(aux.CreateHostURI.Peek(), aux.CreateHostTabID.Peek(), "/var/lib/libvirt/images", func(picked string) {
									aux.WizDiskPath.Set(picked)
								})
							})
						})
					}
				})

				// Installer ISO Image
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					kvmFieldLabel(app.T("kvm.wiz_iso_opt"))
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.TextInput(aux.WizISOPath).Placeholder(app.TF("kvm.iso_path_ph")).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.Height(28))
						kvmSecondaryBtn28(app.T("kvm.btn_browse_host"), false, func() {
							app.OpenRemoteHypervisorFilePicker(aux.CreateHostURI.Peek(), aux.CreateHostTabID.Peek(), "/var/lib/libvirt/images", func(picked string) {
								aux.WizISOPath.Set(picked)
							})
						})
					})
				})

				// Full-Featured Network Source, Device Model & Optional Bridge/Macvtap Fields
				var wizVNets []libvirt.NetworkSummary
				var wizNets, wizBridges, wizPhys []string
				if aux.CreateStudio != nil {
					wizVNets = aux.CreateStudio.NetworkDetails.Get()
					wizNets = aux.CreateStudio.Networks.Get()
					wizBridges = aux.CreateStudio.HostBridges.Get()
					wizPhys = aux.CreateStudio.HostPhysicalNICs.Get()
				}
				wizChoices := buildVirtManagerNICSourceChoices(app, wizVNets, wizNets, wizBridges, wizPhys)
				wizKeys := make([]string, 0, len(wizChoices))
				wizMap := make(map[string]kvmNICSourceChoice, len(wizChoices))
				for _, wc := range wizChoices {
					wizKeys = append(wizKeys, wc.Key)
					wizMap[wc.Key] = wc
				}
				if _, ok := wizMap[aux.WizNetPreset.Get()]; !ok {
					aux.WizNetPreset.Set(resolveNICPresetKeyForTypeAndSource(wizChoices, aux.WizNetType.Get(), aux.WizNetSource.Get()))
				}

				ui.Row().Style(s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Gap(4), s.Grow(2), s.MinWidth(220)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_source_lbl"))
						ui.SelectNamed(aux.WizNetPreset, wizKeys, func(k string) string {
							if c, ok := wizMap[k]; ok {
								return c.Label
							}
							return k
						}).OnChange(func() {
							if c, ok := wizMap[aux.WizNetPreset.Peek()]; ok {
								aux.WizNetType.Set(c.NICType)
								if c.Source != "" {
									aux.WizNetSource.Set(c.Source)
								} else if c.NICType == "user" {
									aux.WizNetSource.Set("")
								} else if c.NICType == "bridge" {
									aux.WizNetSource.Set("br0")
								} else if c.NICType == "direct" {
									aux.WizNetSource.Set("eth0")
								}
							}
						}).Style(s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(140)).Children(func() {
						kvmFieldLabel(app.T("kvm.lbl_nic_model"))
						ui.Select(aux.WizNICModel, []string{"virtio", "e1000e", "e1000", "igb", "rtl8139", "vmxnet3"}).Style(s.Width(s.Fill), s.Height(28))
					})
				})
				wNetType := aux.WizNetType.Get()
				if wNetType == "bridge" && aux.WizNetPreset.Get() == "bridge_custom" {
					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						kvmFieldLabel(app.T("kvm.nic_bridge_dev_lbl"))
						ui.TextInput(aux.WizNetSource).Placeholder("br0").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				} else if wNetType == "direct" {
					ui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
						if aux.WizNetPreset.Get() == "direct_custom" {
							ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
								kvmFieldLabel(app.T("kvm.nic_macvtap_dev_lbl"))
								ui.TextInput(aux.WizNetSource).Placeholder("eth0").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
							})
						}
						ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
							kvmFieldLabel(app.T("kvm.nic_macvtap_mode_lbl"))
							ui.Select(aux.WizNetMode, []string{"bridge", "vepa", "private", "passthrough"}).Style(s.Width(s.Fill), s.Height(28))
						})
					})
				}

				ui.Checkbox(aux.WizStartNow, app.T("kvm.wiz_start_now"))

				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
					kvmSecondaryBtn28(app.T("conn.cancel"), false, func() { aux.CreateOpen.Set(false) })
					kvmPrimaryBtn28(app.T("kvm.wiz_create_btn"), busy, func() {
						app.submitKVMQuickCreateWizard(aux)
					})
				})
			})
		})
	})

	// 2. Dual-Mode SPICE Compatibility Dialog (Structured Two-Card Choice + Reboot Guard)
	ui.DialogBase(aux.SPICEOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "kvm.spice_compat_title", 600, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			vmName := aux.SPICEVMName.Get()
			hostURI := aux.SPICEHostURI.Get()
			busy := aux.SPICEBusy.Get()
			needReboot := aux.SPICENeedReboot.Get()
			errTxt := aux.SPICEError.Get()

			ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Icon(IconDisplay).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Accent))
						ui.Text(app.T("kvm.spice_compat_title")+" · "+vmName).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
					})
					RenderStudioHeaderRightControls(app, "kvm.spice_compat_title", 600, 0, app.TP("conn.close"), func() {
						aux.SPICEOpen.Set(false)
					})
				})

				ui.Text(app.T("kvm.spice_compat_desc")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

				if errTxt != "" {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
						s.Radius(4),
						s.Background(s.Palette.Danger.Alpha(0.12)),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Danger),
					).Children(func() {
						ui.Text(errTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
					})
				}

				if needReboot {
					ui.Column().Style(s.Gap(8), s.Padding(10, 12), s.Radius(6), s.Background(s.Palette.Accent.Alpha(0.10)), s.BorderWidth(1), s.BorderColor(s.Palette.Accent)).Children(func() {
						ui.Text(app.T("kvm.vnc_enabled_reboot")).Style(s.FontSize(11.5), s.TextColor(s.Palette.Accent))
						ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
							kvmPrimaryBtn28(app.T("kvm.btn_reboot_open_vnc"), busy, func() {
								hostTab, boundSSH, useSudo, sudoPW := app.resolveSPICEModalHostContext(aux)
								aux.SPICEBusy.Set(true)
								aux.SPICEError.Set("")
								go func() {
									ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
									defer cancel()
									h, rbErr := app.ConnectKVMHypervisor(ctx, hostURI, hostTab, boundSSH, nil, useSudo, sudoPW)
									if rbErr == nil {
										defer h.Close()
										var dom libvirt.DomainRef
										dom, rbErr = h.Client.LookupDomainByName(ctx, vmName)
										if rbErr == nil {
											info, iErr := h.Client.GetDomainInfo(ctx, dom)
											if iErr == nil && info.State.IsActive() {
												rbErr = h.Client.DestroyDomain(ctx, dom)
											}
											if rbErr == nil {
												app.ClearKVMVMIntentionalPowerDown(h.HostName, vmName)
												rbErr = h.Client.StartDomain(ctx, dom)
											}
										}
									}
									app.PostUI(func() {
										aux.SPICEBusy.Set(false)
										if rbErr != nil {
											if pe, isPerm := libvirt.AsPermissionDenied(rbErr); isPerm && hostTab != nil {
												app.RequestSudoPasswordModal(hostTab, "libvirt-sock ("+vmName+")", pe.Error(), func(pw string) {
													aux.SPICEUseSudo.Set(true)
													aux.SPICESudoPass.Set(pw)
													if aux.SPICEStudio != nil {
														aux.SPICEStudio.UseSudo.Set(true)
														aux.SPICEStudio.SudoPassword.Set(pw)
													}
												})
											}
											aux.SPICEError.Set(rbErr.Error())
											app.StatusBanner.Set("Reboot VM failed: " + rbErr.Error())
											return
										}
										aux.SPICEOpen.Set(false)
										if hostTab != nil {
											app.RefreshServerWorkloads(hostTab)
										}
										app.OpenKVMDirectVMView(hostURI, hostTab, vmName, "vnc")
									})
								}()
							})
						})
					})
				}

				// Option Card A: Attach Embedded VNC Channel
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(11, 12),
					s.Gap(8),
					s.Radius(6),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Accent.Alpha(0.65)),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Text(app.T("kvm.spice_opt_a_badge")).Style(
							s.FontSize(10),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Accent),
							s.Background(s.Palette.Accent.Alpha(0.14)),
							s.Padding(2, 7),
							s.Radius(3),
						)
						kvmPrimaryBtn28(app.T("kvm.btn_enable_vnc"), busy, func() {
							hostTab, boundSSH, useSudo, sudoPW := app.resolveSPICEModalHostContext(aux)
							aux.SPICEBusy.Set(true)
							aux.SPICEError.Set("")
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
								defer cancel()
								h, err := app.ConnectKVMHypervisor(ctx, hostURI, hostTab, boundSSH, nil, useSudo, sudoPW)
								if err != nil {
									app.PostUI(func() {
										aux.SPICEBusy.Set(false)
										if pe, isPerm := libvirt.AsPermissionDenied(err); isPerm && hostTab != nil {
											app.RequestSudoPasswordModal(hostTab, "libvirt-sock ("+vmName+")", pe.Error(), func(pw string) {
												aux.SPICEUseSudo.Set(true)
												aux.SPICESudoPass.Set(pw)
												if aux.SPICEStudio != nil {
													aux.SPICEStudio.UseSudo.Set(true)
													aux.SPICEStudio.SudoPassword.Set(pw)
												}
											})
										}
										aux.SPICEError.Set(err.Error())
										app.StatusBanner.Set("Enable VNC failed: " + err.Error())
									})
									return
								}
								defer h.Close()
								dom, err := h.Client.LookupDomainByName(ctx, vmName)
								if err != nil {
									app.PostUI(func() {
										aux.SPICEBusy.Set(false)
										aux.SPICEError.Set(err.Error())
										app.StatusBanner.Set("Enable VNC failed: " + err.Error())
									})
									return
								}
								info, _ := h.Client.GetDomainInfo(ctx, dom)
								flag := libvirt.DomainXMLInactive
								if !info.State.IsActive() {
									flag = 0
								}
								rawXML, err := h.Client.GetDomainXMLDesc(ctx, dom, flag)
								if err != nil {
									rawXML, _ = h.Client.GetDomainXMLDesc(ctx, dom, 0)
								}
								updated, err := libvirt.EnsureEmbeddedVNCInDomainXML(rawXML, "", true)
								if err == nil {
									_, err = h.Client.DefineDomainXML(ctx, updated)
								}
								app.PostUI(func() {
									aux.SPICEBusy.Set(false)
									if err != nil {
										aux.SPICEError.Set(err.Error())
										app.StatusBanner.Set("Enable VNC failed: " + err.Error())
										return
									}
									if info.State.IsActive() {
										aux.SPICENeedReboot.Set(true)
									} else {
										aux.SPICEOpen.Set(false)
										app.OpenKVMDirectVMView(hostURI, hostTab, vmName, "vnc")
									}
								})
							}()
						})
					})
					ui.Text(app.T("kvm.spice_opt_a_desc")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				})

				// Option Card B: Ephemeral Encrypted SSH Tunnel + Local virt-viewer
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(11, 12),
					s.Gap(8),
					s.Radius(6),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Text(app.T("kvm.spice_opt_b_badge")).Style(
							s.FontSize(10),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.TextMuted),
							s.Background(s.Palette.Surface),
							s.Padding(2, 7),
							s.Radius(3),
						)
						kvmSecondaryBtn28(app.T("kvm.btn_spice_viewer"), busy, func() {
							hostTab, boundSSH, useSudo, sudoPW := app.resolveSPICEModalHostContext(aux)
							aux.SPICEOpen.Set(false)
							app.LaunchSPICEExternalViewerViaTunnelWithContext(hostURI, hostTab, boundSSH, useSudo, sudoPW, vmName, aux.SPICEGfx)
						})
					})
					ui.Text(app.T("kvm.spice_opt_b_desc")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				})

				ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
					kvmSecondaryBtn28(app.T("conn.cancel"), busy, func() { aux.SPICEOpen.Set(false) })
				})
			})
		})
	})

	// 3. Remote Hypervisor File / ISO Browser Modal
	ui.DialogBase(aux.RPickOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "kvm.rpick_title", 680, 500)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curDir := aux.RPickDir.Get()
			entries := aux.RPickEntries.Get()
			sel := aux.RPickSelected.Get()

			ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("kvm.rpick_title")).Style(s.FontSize(14), s.FontWeight(s.Bold))
					RenderStudioHeaderRightControls(app, "kvm.rpick_title", 680, 500, app.TP("conn.close"), func() {
						aux.RPickOpen.Set(false)
					})
				})

				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
					ChipButton("..", "Parent directory", false, func() {
						app.refreshRemoteHypervisorDir(aux, path.Dir(curDir))
					})
					for _, quickDir := range []string{"/var/lib/libvirt/images", "/var/lib/libvirt/boot", "/root", "/tmp"} {
						qd := quickDir
						ChipButton(qd, qd, curDir == qd, func() {
							app.refreshRemoteHypervisorDir(aux, qd)
						})
					}
				})

				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(aux.RPickDir).OnSubmit(func() {
						app.refreshRemoteHypervisorDir(aux, aux.RPickDir.Peek())
					}).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.Height(28))
					kvmSecondaryBtn28(app.T("ui.refresh"), false, func() {
						app.refreshRemoteHypervisorDir(aux, aux.RPickDir.Peek())
					})
				})

				ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(300), s.Padding(6), s.Radius(5), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						for _, entItem := range entries {
							ent := entItem
							isSel := sel == ent.Path
							bg := s.Transparent
							if isSel {
								bg = s.Palette.Accent.Alpha(0.18)
							}
							ui.Row().
								OnClick(func() {
									if ent.IsDir {
										app.refreshRemoteHypervisorDir(aux, ent.Path)
									} else {
										aux.RPickSelected.Set(ent.Path)
									}
								}).
								Style(s.Width(s.Fill), s.Padding(5, 8), s.Radius(4), s.Background(bg), s.Justify(s.SpaceBetween), s.Hover(s.Background(s.Palette.SurfaceHover)), s.Cursor(s.CursorPointer)).
								Children(func() {
									tag := "[FILE] "
									if ent.IsDir {
										tag = "[DIR]  "
									}
									ui.Text(tag+ent.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
									if ent.Size != "" {
										ui.Text(ent.Size).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
									}
								})
						}
					})
				})

				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
					kvmSecondaryBtn28(app.T("conn.cancel"), false, func() { aux.RPickOpen.Set(false) })
					kvmPrimaryBtn28(app.T("kvm.rpick_select"), sel == "", func() {
						chosen := aux.RPickSelected.Peek()
						cb := aux.RPickOnSelect
						aux.RPickOpen.Set(false)
						if cb != nil && chosen != "" {
							cb(chosen)
						}
					})
				})
			})
		})
	})
}

func (a *AppState) submitKVMQuickCreateWizard(aux *KVMAuxUIState) {
	vmName := strings.TrimSpace(aux.WizName.Peek())
	if vmName == "" {
		aux.WizError.Set("Virtual machine name is required")
		return
	}
	vcpus, _ := strconv.Atoi(strings.TrimSpace(aux.WizVCPUs.Peek()))
	if vcpus <= 0 {
		vcpus = 2
	}
	memMiB, _ := strconv.ParseUint(strings.TrimSpace(aux.WizMemoryMiB.Peek()), 10, 64)
	if memMiB < 128 {
		memMiB = 2048
	}
	diskMode := aux.WizDiskMode.Peek()
	poolName := strings.TrimSpace(aux.WizPool.Peek())
	if poolName == "" {
		poolName = "default"
	}
	szGB, _ := strconv.ParseUint(strings.TrimSpace(aux.WizDiskSizeGB.Peek()), 10, 64)
	if szGB == 0 {
		szGB = 20
	}
	diskPath := strings.TrimSpace(aux.WizDiskPath.Peek())
	isoPath := strings.TrimSpace(aux.WizISOPath.Peek())
	arch := aux.WizArch.Peek()
	machine := aux.WizMachine.Peek()
	firmware := aux.WizFirmware.Peek()
	netType := aux.WizNetType.Peek()
	netSrc := aux.WizNetSource.Peek()
	startNow := aux.WizStartNow.Peek()
	hostURI := aux.CreateHostURI.Peek()
	hostTab := a.findTabByIDPeek(aux.CreateHostTabID.Peek())
	studio := aux.CreateStudio

	var useSudo bool
	var sudoPW string
	if studio != nil {
		useSudo = studio.UseSudo.Peek()
		sudoPW = studio.SudoPassword.Peek()
	}
	aux.WizBusy.Set(true)
	aux.WizError.Set("")

	a.SafeGo("kvm-wizard-create", func(appCtx context.Context) {
		ctx, cancel := context.WithTimeout(appCtx, 18*time.Second)
		defer cancel()
		h, err := a.ConnectKVMHypervisor(ctx, hostURI, hostTab, nil, nil, useSudo, sudoPW)
		if err != nil {
			a.PostUI(func() {
				aux.WizBusy.Set(false)
				aux.WizError.Set(err.Error())
			})
			return
		}
		defer h.Close()

		finalDiskPath := diskPath
		if diskMode == "new" {
			pRef := libvirt.StoragePoolRef{Name: poolName}
			if pools, pErr := h.Client.ListStoragePools(ctx); pErr == nil {
				for _, sp := range pools {
					if sp.Ref.Name == poolName {
						pRef = sp.Ref
						break
					}
				}
			}
			_, createdPath, vErr := h.Client.CreateStorageVolume(ctx, pRef, vmName+".qcow2", szGB, "qcow2")
			if vErr != nil {
				a.PostUI(func() {
					aux.WizBusy.Set(false)
					aux.WizError.Set("Create disk volume failed: " + vErr.Error())
				})
				return
			}
			finalDiskPath = createdPath
		}

		domXML, xErr := libvirt.BuildQuickCreateDomainXML(libvirt.QuickCreateVMSpec{
			Name:        vmName,
			Arch:        arch,
			Machine:     machine,
			Firmware:    firmware,
			VCPUs:       vcpus,
			MemoryMiB:   memMiB,
			DiskPath:    finalDiskPath,
			ISOPath:     isoPath,
			NetworkType: netType,
			NetworkSrc:  netSrc,
			NetworkMode: aux.WizNetMode.Peek(),
			NICModel:    aux.WizNICModel.Peek(),
			MACAddress:  aux.WizNICMAC.Peek(),
		})
		if xErr != nil {
			a.PostUI(func() {
				aux.WizBusy.Set(false)
				aux.WizError.Set(xErr.Error())
			})
			return
		}

		domRef, dErr := h.Client.DefineDomainXML(ctx, domXML)
		if dErr != nil {
			a.PostUI(func() {
				aux.WizBusy.Set(false)
				aux.WizError.Set("DefineDomainXML failed: " + dErr.Error())
			})
			return
		}
		if startNow {
			_ = h.Client.StartDomain(ctx, domRef)
		}

		a.PostUI(func() {
			aux.WizBusy.Set(false)
			aux.CreateOpen.Set(false)
			a.StatusBanner.Set("[OK] Created KVM VM: " + vmName)
			if studio != nil {
				studio.SelectedVM.Set(vmName)
				for _, t := range a.Tabs.Peek() {
					if t != nil && t.Kind == TabKindKVM && getKVMStudioForTab(t) == studio {
						a.RefreshKVMStudio(t, studio)
						break
					}
				}
			}
			if hostTab != nil {
				a.RefreshServerWorkloads(hostTab)
			}
			if startNow {
				a.OpenKVMDirectVMView(hostURI, hostTab, vmName, "vnc")
			}
		})
	})
}

// ============================================================================
// New Connection Dialog — Live KVM / Libvirt Hypervisor & VM Picker Section
// ============================================================================

// SyncLibvirtNewConnIntoSnapshot synchronizes KVMAuxUIState connection picker controls into d's ConfigMap snapshot
// and returns the effective URI scheme ("libvirt" or "libvirt+ssh").
func (a *AppState) SyncLibvirtNewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) string {
	aux := a.ensureKVMAux()
	mode := aux.ConnHostMode.Peek()
	var sshBookmarks []Bookmark
	for _, bm := range a.Bookmarks.Peek() {
		if ExtractURIScheme(bm.URI) == "ssh" {
			sshBookmarks = append(sshBookmarks, bm)
		}
	}
	if mode == "saved_ssh" && len(sshBookmarks) == 0 {
		if runtime.GOOS == "windows" {
			mode = "custom_ssh"
		} else {
			mode = "local_system"
		}
	}

	scheme := "libvirt"
	snap["path"] = "/system"
	delete(snap, "ssh_bookmark")
	delete(snap, "password")

	switch mode {
	case "local_session":
		scheme = "libvirt"
		snap["host"] = "local"
		snap["path"] = "/session"
	case "saved_ssh":
		scheme = "libvirt+ssh"
		selID := aux.ConnSavedSSHID.Peek()
		var chosen *Bookmark
		for i := range sshBookmarks {
			if sshBookmarks[i].ID == selID {
				chosen = &sshBookmarks[i]
				break
			}
		}
		if chosen == nil && len(sshBookmarks) > 0 {
			chosen = &sshBookmarks[0]
		}
		if chosen != nil {
			snap["ssh_bookmark"] = chosen.ID
			if _, parsedSSH, err := protocol.ParseURI(chosen.URI); err == nil {
				snap["host"] = parsedSSH.String("host")
				snap["port"] = max(1, parsedSSH.Int("port"))
				snap["user"] = parsedSSH.String("user")
				if kr := parsedSSH.String("keyring_id"); kr != "" {
					snap["keyring_id"] = kr
				}
			}
		}
	case "custom_ssh":
		scheme = "libvirt+ssh"
		snap["host"] = strings.TrimSpace(aux.ConnSSHHost.Peek())
		p, _ := strconv.Atoi(strings.TrimSpace(aux.ConnSSHPort.Peek()))
		if p <= 0 {
			p = 22
		}
		snap["port"] = p
		snap["user"] = strings.TrimSpace(aux.ConnSSHUser.Peek())
		if pw := aux.ConnSSHPass.Peek(); pw != "" {
			snap["password"] = pw
		}
	default: // local_system
		scheme = "libvirt"
		snap["host"] = "local"
		snap["path"] = "/system"
	}

	vmTarget := strings.TrimSpace(aux.ConnVMTarget.Peek())
	if vmTarget != "" {
		snap["vm"] = vmTarget
		snap["view"] = aux.ConnViewMode.Peek()
		snap["autostart"] = aux.ConnAutoStart.Peek()
	} else {
		delete(snap, "vm")
		snap["view"] = "studio"
	}
	if gu := strings.TrimSpace(aux.ConnGuestUser.Peek()); gu != "" {
		snap["guest_user"] = gu
	} else {
		delete(snap, "guest_user")
	}
	_ = d
	return scheme
}

// RenderNewConnLibvirtSection renders the interactive Hypervisor selector + live "Fetch VM List" picker inside New Connection.
func RenderNewConnLibvirtSection(app *AppState, d *NewConnDialogState) {
	aux := app.ensureKVMAux()

	ui.Dynamic(func() {
		_ = app.Locale.Get()
		var sshBookmarks []Bookmark
		for _, bm := range app.Bookmarks.Get() {
			if ExtractURIScheme(bm.URI) == "ssh" {
				sshBookmarks = append(sshBookmarks, bm)
			}
		}
		mode := aux.ConnHostMode.Get()
		if mode == "saved_ssh" && len(sshBookmarks) == 0 {
			if runtime.GOOS == "windows" {
				mode = "custom_ssh"
			} else {
				mode = "local_system"
			}
			aux.ConnHostMode.Set(mode)
		}
		if mode == "saved_ssh" && aux.ConnSavedSSHID.Get() == "" && len(sshBookmarks) > 0 {
			aux.ConnSavedSSHID.Set(sshBookmarks[0].ID)
		}

		probing := aux.ConnProbing.Get()
		probeErr := aux.ConnProbeErr.Get()
		discovered := aux.ConnDiscovered.Get()
		curVM := aux.ConnVMTarget.Get()

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			// 1. Unified Full-Width Segmented Mode Selector (matches Proxmox VE New Connection)
			ui.Row().Style(
				s.Width(s.Fill), s.Gap(4), s.Padding(3),
				s.Radius(6), s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			).Children(func() {
				kvmModeSeg := func(id, lbl, targetScheme string) {
					active := mode == id
					bg := s.Transparent
					fg := s.Palette.TextMuted
					if active {
						bg = s.Palette.Accent
						fg = s.Palette.AccentText
					}
					ui.ButtonBase().Label(lbl).OnClick(func() {
						aux.ConnHostMode.Set(id)
						d.SelectedScheme.Set(targetScheme)
					}).Style(
						s.Grow(1), s.Basis(0), s.Padding(6, 6), s.Radius(4),
						s.Background(bg), s.Justify(s.Center), s.Align(s.Center),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
					})
				}
				if len(sshBookmarks) > 0 {
					kvmModeSeg("saved_ssh", app.T("kvm.host_saved_ssh"), "libvirt+ssh")
				}
				kvmModeSeg("custom_ssh", app.T("kvm.host_custom_ssh"), "libvirt+ssh")
				kvmModeSeg("local_system", app.T("kvm.host_local_sys"), "libvirt")
				kvmModeSeg("local_session", app.T("kvm.host_local_sess"), "libvirt")
			})

			// 2. Saved SSH Bookmark Selector OR Custom SSH Fields
			if mode == "saved_ssh" {
				bmIDs := make([]string, 0, len(sshBookmarks))
				bmLbl := make(map[string]string, len(sshBookmarks))
				for _, bm := range sshBookmarks {
					bmIDs = append(bmIDs, bm.ID)
					bmLbl[bm.ID] = CleanBookmarkDisplayName(bm) + " (" + CompactEndpoint(bm.URI) + ")"
				}
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					kvmFieldLabel(app.T("kvm.saved_ssh_pick"))
					ui.SelectNamed(aux.ConnSavedSSHID, bmIDs, func(k string) string { return bmLbl[k] }).Style(s.Width(s.Fill), s.Height(28))
				})
			} else if mode == "custom_ssh" {
				RenderNewConnKeyringBar(app, d, "libvirt")
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(3), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.ssh_host_lbl"))
						ui.TextInput(aux.ConnSSHHost).Placeholder("192.168.1.50").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.ssh_port_lbl"))
						ui.TextInput(aux.ConnSSHPort).Placeholder("22").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				})
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.ssh_user_lbl"))
						ui.TextInput(aux.ConnSSHUser).Placeholder("root").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						kvmFieldLabel(app.T("kvm.ssh_pass_lbl"))
						PasswordInputWithEye(app, aux.ConnSSHPass, PasswordInputOptions{
							OuterStyle: []s.Attr{s.Width(s.Fill)},
						})
					})
				})
			}

			// 3. Live Fetch VMs + Target VM Dropdown & Manual Name Input
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(10, 12),
				s.Gap(8),
				s.Radius(6),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8), s.Wrap(true)).Children(func() {
					ui.Text(app.T("kvm.target_vm_lbl")).Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ChipButton(app.T("kvm.btn_open_host_studio"), app.TP("kvm.target_whole_host"), false, func() {
							if drv, ok := d.Reg.DriverByName("libvirt"); ok {
								schema := drv.Schema()
								snap := d.SnapshotConfig("libvirt", schema)
								if krID := strings.TrimSpace(app.KeyringState().ConnBoundKeyringID.Peek()); krID != "" {
									snap["keyring_id"] = krID
								}
								scheme := app.SyncLibvirtNewConnIntoSnapshot(d, snap)
								delete(snap, "vm")
								snap["view"] = "studio"
								d.ApplyUnifiedRouteToConfig(scheme, snap, false)
								hostURI := protocol.FormatURI(scheme, snap, false, &schema)
								app.NewConnOpen.Set(false)
								app.OpenKVMWorkbenchTab(hostURI, nil, "")
							}
						})
						btnTxt := app.T("kvm.fetch_vms_btn")
						if probing {
							btnTxt = app.T("kvm.fetching_vms")
						}
						ChipButton(btnTxt, "Libvirt RPC ListDomainSummaries", !probing, func() {
							if !probing {
								app.probeVMsForNewConnDialog(d, aux)
							}
						})
					})
				})

				if probeErr != "" {
					ui.Text(probeErr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger))
				}

				vmChoices := []string{""}
				vmLabels := map[string]string{"": app.T("kvm.target_whole_host")}
				seenVM := map[string]bool{"": true}
				for _, dm := range discovered {
					seenVM[dm.Ref.Name] = true
					vmChoices = append(vmChoices, dm.Ref.Name)
					ipSuffix := ""
					if len(dm.GuestIPs) > 0 {
						ipSuffix = " · " + dm.GuestIPs[0]
					}
					vmLabels[dm.Ref.Name] = fmt.Sprintf("%s  [%s · %dC/%dM%s]", dm.Ref.Name, dm.Info.State.String(), max(1, int(dm.Info.NrVirtCPU)), dm.Info.MemoryKiB/1024, ipSuffix)
				}
				if curVM != "" && !seenVM[curVM] {
					vmChoices = append(vmChoices, curVM)
					vmLabels[curVM] = curVM
				}

				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.SelectNamed(aux.ConnVMTarget, vmChoices, func(k string) string {
						if l := vmLabels[k]; l != "" {
							return l
						}
						return k
					}).Style(s.Grow(1), s.Height(28))
					manualOpen := aux.ConnManualOpen.Get()
					GhostPillButton(app.T("kvm.manual_vm_toggle"), app.TP("kvm.vm_manual_ph"), manualOpen, func() {
						aux.ConnManualOpen.Update(func(v bool) bool { return !v })
					})
				})

				if aux.ConnManualOpen.Get() {
					ui.TextInput(aux.ConnVMTarget).
						Placeholder(app.TF("kvm.vm_manual_ph")).
						Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
				}

				if curVM != "" {
					ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0)).Children(func() {
							kvmFieldLabel(app.T("kvm.default_view_lbl"))
							viewKeys := []string{"auto", "vnc", "console", "ssh", "studio"}
							ui.SelectNamed(aux.ConnViewMode, viewKeys, func(k string) string {
								switch k {
								case "vnc":
									return app.T("kvm.view_vnc")
								case "console":
									return app.T("kvm.view_console")
								case "ssh":
									return app.T("kvm.view_ssh")
								case "studio":
									return app.T("kvm.view_studio")
								default:
									return app.T("kvm.view_auto")
								}
							}).Style(s.Width(s.Fill), s.Height(28))
						})
						ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
							kvmFieldLabel(app.T("kvm.guest_user_lbl"))
							ui.TextInput(aux.ConnGuestUser).Placeholder("root").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
						})
					})
					ui.Checkbox(aux.ConnAutoStart, app.T("kvm.autostart_on_open"))
				}
			})
		})
	})
}

func (a *AppState) probeVMsForNewConnDialog(d *NewConnDialogState, aux *KVMAuxUIState) {
	if aux.ConnProbing.Peek() {
		return
	}
	drv, ok := d.Reg.DriverByName("libvirt")
	if !ok {
		return
	}
	schema := drv.Schema()
	snap := d.SnapshotConfig("libvirt", schema)
	if krID := strings.TrimSpace(a.KeyringState().ConnBoundKeyringID.Peek()); krID != "" {
		snap["keyring_id"] = krID
	}
	scheme := a.SyncLibvirtNewConnIntoSnapshot(d, snap)
	delete(snap, "vm")
	probeURI := protocol.FormatURI(scheme, snap, false, &schema)

	aux.ConnProbing.Set(true)
	aux.ConnProbeErr.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		h, err := a.ConnectKVMHypervisor(ctx, probeURI, nil, nil, snap, false, "")
		if err != nil {
			a.PostUI(func() {
				aux.ConnProbing.Set(false)
				aux.ConnProbeErr.Set(err.Error())
			})
			return
		}
		defer h.Close()
		doms, dErr := h.Client.ListDomainSummaries(ctx)
		a.PostUI(func() {
			aux.ConnProbing.Set(false)
			if dErr != nil {
				aux.ConnProbeErr.Set(dErr.Error())
				return
			}
			aux.ConnDiscovered.Set(doms)
		})
	}()
}

// ============================================================================
// Right-Dock Containers & VMs Native Pure-Go Libvirt Socket Discovery
// ============================================================================

func (a *AppState) probeLibvirtWorkloadsOnTab(ctx context.Context, tab *TabSession, useSudo bool, sudoPW string) ([]ServerWorkloadItem, *containerctlPermAlias, bool) {
	if a == nil || tab == nil || IsTabWindowsTarget(tab) {
		return nil, nil, false
	}
	// When a legacy unit test sets OpsExecHook without OpsDialUnixHook, let the test's shell mock respond.
	if a.OpsExecHook != nil || a.OpsDialUnixHook != nil || a.OpsStreamExecHook != nil {
		return nil, nil, false
	}
	connOpts := libvirt.ConnectOptions{
		URI:          "qemu:///system",
		UseSudo:      useSudo,
		SudoPassword: sudoPW,
		DialUnix: func(c context.Context, sock string) (net.Conn, error) {
			return a.dialOpsUnixOnTab(c, tab, sock)
		},
	}
	if useSudo || sudoPW != "" {
		connOpts.Exec = func(c context.Context, cmd string) (string, error) {
			return a.execOpsCommandOnTab(c, tab, cmd)
		}
		connOpts.StreamExec = func(c context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer) error {
			return a.streamOpsCommandOnTab(c, tab, cmd, stdin, stdout, stderr)
		}
	}
	lvCli, err := libvirt.Connect(ctx, connOpts)
	if err != nil {
		if pe, isPerm := libvirt.AsPermissionDenied(err); isPerm {
			return nil, &containerctlPermAlias{
				SocketPath:        pe.SocketPath,
				Detail:            pe.Detail,
				SuggestedGroupCmd: pe.SuggestedGroupCmd,
			}, true
		}
		return nil, nil, false
	}
	defer lvCli.Close()

	doms, err := lvCli.ListDomainSummaries(ctx)
	if err != nil {
		return nil, nil, false
	}
	out := make([]ServerWorkloadItem, 0, len(doms))
	for _, dm := range doms {
		idStr := "-"
		if dm.Ref.ID > 0 {
			idStr = strconv.Itoa(int(dm.Ref.ID))
		}
		memMiB := dm.Info.MemoryKiB / 1024
		if memMiB == 0 {
			memMiB = dm.Config.MemoryKiB / 1024
		}
		spec := fmt.Sprintf("KVM/libvirt · %dC/%dM", max(1, int(dm.Info.NrVirtCPU)), memMiB)
		var portTags []string
		if len(dm.GuestIPs) > 0 {
			portTags = append(portTags, dm.GuestIPs[0])
		}
		if vnc, ok := dm.Config.PreferredVNC(); ok {
			if vnc.Port > 0 {
				portTags = append(portTags, fmt.Sprintf("VNC:%d", vnc.Port))
			} else {
				portTags = append(portTags, "VNC")
			}
		} else if sp, ok := dm.Config.PreferredSPICE(); ok {
			if sp.Port > 0 {
				portTags = append(portTags, fmt.Sprintf("SPICE:%d", sp.Port))
			} else {
				portTags = append(portTags, "SPICE")
			}
		}
		ipPrimary := ""
		if len(dm.GuestIPs) > 0 {
			ipPrimary = dm.GuestIPs[0]
		}
		out = append(out, ServerWorkloadItem{
			ID:          idStr,
			Name:        dm.Ref.Name,
			Kind:        WorkloadVM,
			Runtime:     "virsh",
			SocketPath:  lvCli.SocketPath(),
			ImageOrSpec: spec,
			State:       dm.Info.State.String(),
			Status:      dm.Info.State.String(),
			Ports:       strings.Join(portTags, " · "),
			IPAddress:   ipPrimary,
			Running:     dm.Info.State.IsActive(),
			Paused:      dm.Info.State == libvirt.DomainPaused,
		})
	}
	return out, nil, true
}

type containerctlPermAlias struct {
	SocketPath        string
	Detail            string
	SuggestedGroupCmd string
}

// renderKVMHostOverviewDashboard renders a PVE-style Host Overview dashboard with
// 4 KPI metric cards and a quick VM operations list when no specific VM is selected.
func renderKVMHostOverviewDashboard(app *AppState, tab *TabSession, st *KVMStudioState, doms []libvirt.DomainSummary) {
	runCnt := 0
	var totalVCPU int
	var totalMemMiB uint64
	for _, d := range doms {
		if d.Info.State.IsActive() {
			runCnt++
		}
		totalVCPU += max(1, int(d.Info.NrVirtCPU))
		memMiB := d.Info.MemoryKiB / 1024
		if memMiB == 0 {
			memMiB = d.Config.MemoryKiB / 1024
		}
		totalMemMiB += memMiB
	}
	hostName := st.hostNodeName
	if hostName == "" {
		hostName = formatRedactedLibvirtEndpoint(app, st.TargetURI.Peek())
	}
	arch := strings.TrimSpace(st.HostArch.Peek())
	if arch == "" {
		arch = "x86_64"
	}
	cpuText := fmt.Sprintf("%d vCPU (%s)", totalVCPU, arch)
	if st.hostCPUs > 0 {
		cpuText = fmt.Sprintf("%d cores (%s)", st.hostCPUs, arch)
	}
	ramText := fmt.Sprintf("%.1f GiB alloc", float64(totalMemMiB)/1024.0)
	if st.hostMemGiB > 0 {
		ramText = fmt.Sprintf("%.1f GiB Host", st.hostMemGiB)
	}
	ht, _ := app.resolveBoundHostTabForKVM(tab, st)
	hostURI := st.TargetURI.Peek()

	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		ui.Text(app.T("kvm.host_overview")).Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))

		ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			pveMetricCard("Host", hostName, "#10b981")
			pveMetricCard("Host CPU", cpuText, "#38bdf8")
			pveMetricCard("Host RAM", ramText, "#a855f7")
			pveMetricCard("KVM VMs", fmt.Sprintf("%d / %d Running", runCnt, len(doms)), "#f97316")
		})

		if len(doms) == 0 {
			ui.Box().Style(
				s.Width(s.Fill), s.Padding(20, 14), s.Radius(6),
				s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(app.T("kvm.empty_vms")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
			})
			return
		}

		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			for _, dItem := range doms {
				d := dItem
				isRun := d.Info.State.IsActive()
				dotColor := "#64748b"
				if isRun {
					dotColor = "#10b981"
				}
				memMiB := d.Info.MemoryKiB / 1024
				if memMiB == 0 {
					memMiB = d.Config.MemoryKiB / 1024
				}
				ui.Row().Style(
					s.Width(s.Fill), s.Padding(7, 10), s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(8), s.Align(s.Center),
				).Children(func() {
					ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(s.Hex(dotColor)), s.Shrink(0))
					ui.ButtonBase().Label(d.Ref.Name).OnClick(func() {
						st.SelectedVM.Set(d.Ref.Name)
						st.syncInspectorFieldsFromSummary(d, true)
						app.RefreshKVMStudio(tab, st)
					}).Style(s.Grow(1), s.Justify(s.Start), s.Align(s.Center), s.Cursor(s.CursorPointer)).Children(func() {
						ui.Text(d.Ref.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					ui.Text(fmt.Sprintf("%d vCPU · %d MiB", max(1, int(d.Info.NrVirtCPU)), memMiB)).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					if !isRun {
						GhostPillButton(app.T("kvm.act_start"), app.TP("kvm.act_start"), true, func() {
							app.ExecuteKVMLifecycleAction(tab, st, hostURI, ht, d.Ref.Name, "start")
						})
					} else {
						GhostPillButton(app.T("kvm.act_shutdown"), app.TP("kvm.act_shutdown"), true, func() {
							app.ExecuteKVMLifecycleAction(tab, st, hostURI, ht, d.Ref.Name, "shutdown")
						})
						GhostPillButton("VNC", app.TP("kvm.btn_vnc"), true, func() {
							app.OpenKVMDirectVMView(hostURI, ht, d.Ref.Name, "vnc")
						})
					}
				})
			}
		})
	})
}
