// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file remote_topo_view.go
 * @brief Main-View SSH Remote Host Live NIC, Route-Gateway, Socket Connection & Listener
 *        Topology Workbench (`TabKindRemoteTopo`) with collapsible 4-level tree canvas,
 *        Node Inspector, collapsible bottom Packet Capture Analyzer drawer (live SSH PCAP
 *        streaming into `pkg/netdiag`), and least-privilege sudo/setcap elevation modals.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"runtime"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/netdiag"
	"myterm/pkg/geoip"
	"myterm/pkg/nettopo"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

const (
	// TabKindRemoteTopo identifies the Main-View Host NIC & Route Topology tab (Local Host or Remote SSH).
	TabKindRemoteTopo TabKind = "remote_topo"

	rtopoLocalTargetID = "__local__"

	rtopoElevSudoOnce = "sudo_once"
	rtopoElevSetcap   = "setcap"
)

var (
	rtopoLocalHostOnce sync.Once
	rtopoLocalHostName string
)

func cachedLocalHostname() string {
	rtopoLocalHostOnce.Do(func() {
		if hn, err := os.Hostname(); err == nil {
			rtopoLocalHostName = strings.TrimSpace(hn)
		}
	})
	return rtopoLocalHostName
}



// RemoteTopoUIState holds reactive state for the SSH Remote Host Topology & Scoped Capture tab.
type RemoteTopoUIState struct {
	app *AppState

	TabID       *ui.Signal[string]
	TargetTabID *ui.Signal[string]
	ViewMode    *ui.Signal[string] // "host" or "fabric" 
	Snapshot    *ui.Signal[*nettopo.HostTopologySnapshot]
	AutoPoll    *ui.Signal[bool]
	Loading     *ui.Signal[bool]
	StatusNote  *ui.Signal[string]

	// Filter, focus, tree collapse & zoom controls
	DirFilter       *ui.Signal[string] // "all", "outbound", "inbound", "listening"
	ProtoFilter     *ui.Signal[string] // "all" or L7/L4 protocol label
	SearchQuery     *ui.Signal[string]
	CollapsedIDs    *ui.Signal[map[string]bool]
	FocusNIC        *ui.Signal[string]
	FocusPeerIP     *ui.Signal[string]
	FocusListenOnly *ui.Signal[bool]
	ZoomPercent     *ui.Signal[int]
	PanX            *ui.Signal[float32]
	PanY            *ui.Signal[float32]
	NodeOffsets     *ui.Signal[map[string]topoPoint]
	SelectedNodeID  *ui.Signal[string]
	Revision        *ui.Signal[int]
	CompactCanvas   *ui.Signal[bool]

	// Bottom Packet Capture Analyzer Drawer
	DrawerOpen         *ui.Signal[bool]
	Capturing          *ui.Signal[bool]
	Paused             *ui.Signal[bool]
	ExcludeSSHLoopback *ui.Signal[bool]
	CaptureScopeLabel  *ui.Signal[string]
	CaptureBPFPreview  *ui.Signal[string]
	CaptureStatusText  *ui.Signal[string]
	CaptureStatusOK    *ui.Signal[bool]
	Packets            *ui.Signal[[]netdiag.DiagPacketRow]
	SelectedPacketSeq  *ui.Signal[uint64]
	TotalCaptureBytes  *ui.Signal[uint64]

	// Elevation & Unsupported Diagnostic Modals
	ElevModalOpen     *ui.Signal[bool]
	ElevMethod        *ui.Signal[string] // rtopoElevSudoOnce or rtopoElevSetcap
	ElevPassword      *ui.Signal[string]
	ElevError         *ui.Signal[string]
	PendingCaptureSpec *ui.Signal[nettopo.CaptureSpec]
	PendingCaptureNode *ui.Signal[*nettopo.TreeNode]
	UnsupModalOpen     *ui.Signal[bool]

	mu                     sync.Mutex
	pollCancel             context.CancelFunc
	capCancel              context.CancelFunc
	capRunSeq              atomic.Uint64
	prevSnap               *nettopo.HostTopologySnapshot
	lastStructSig          string
	contextMenuUntil       time.Time
	pendingStructBump      bool
	initialCollapseApplied bool
	initialFitApplied      bool
	viewportW              float32
	viewportH              float32
	lastFittedW            float32
	lastFittedH            float32
	userPannedOrZoomed     bool
}

type topoPoint struct {
	DX float32
	DY float32
}

var (
	rtopoUIMapMu sync.Mutex
	rtopoUIMap   = map[*AppState]*RemoteTopoUIState{}
)

// RemoteTopoState returns (and lazily initializes) the RemoteTopoUIState bound to app.
func RemoteTopoState(app *AppState) *RemoteTopoUIState {
	rtopoUIMapMu.Lock()
	defer rtopoUIMapMu.Unlock()
	if st, ok := rtopoUIMap[app]; ok && st != nil {
		return st
	}
	st := &RemoteTopoUIState{
		app:                app,
		TabID:              ui.NewSignal(""),
		TargetTabID:        ui.NewSignal(""),
		ViewMode:           ui.NewSignal("host"),
		Snapshot:           ui.NewSignalFunc[*nettopo.HostTopologySnapshot](nil, nil),
		AutoPoll:           ui.NewSignal(true),
		Loading:            ui.NewSignal(false),
		StatusNote:         ui.NewSignal(""),
		DirFilter:          ui.NewSignal("all"),
		ProtoFilter:        ui.NewSignal("all"),
		SearchQuery:        ui.NewSignal(""),
		CollapsedIDs:       ui.NewSignalFunc(map[string]bool{}, nil),
		FocusNIC:           ui.NewSignal(""),
		FocusPeerIP:        ui.NewSignal(""),
		FocusListenOnly:    ui.NewSignal(false),
		ZoomPercent:        ui.NewSignal(90),
		PanX:               ui.NewSignal[float32](36),
		PanY:               ui.NewSignal[float32](44),
		NodeOffsets:        ui.NewSignalFunc(map[string]topoPoint{}, nil),
		SelectedNodeID:     ui.NewSignal(""),
		Revision:           ui.NewSignal(0),
		CompactCanvas:      ui.NewSignal(false),
		DrawerOpen:         ui.NewSignal(false),
		Capturing:          ui.NewSignal(false),
		Paused:             ui.NewSignal(false),
		ExcludeSSHLoopback: ui.NewSignal(true),
		CaptureScopeLabel:  ui.NewSignal(""),
		CaptureBPFPreview:  ui.NewSignal(""),
		CaptureStatusText:  ui.NewSignal(""),
		CaptureStatusOK:    ui.NewSignal(true),
		Packets:            ui.NewSignalFunc([]netdiag.DiagPacketRow{}, nil),
		SelectedPacketSeq:  ui.NewSignal[uint64](0),
		TotalCaptureBytes:  ui.NewSignal[uint64](0),
		ElevModalOpen:      ui.NewSignal(false),
		ElevMethod:         ui.NewSignal(rtopoElevSetcap),
		ElevPassword:       ui.NewSignal(""),
		ElevError:          ui.NewSignal(""),
		PendingCaptureSpec: ui.NewSignalFunc(nettopo.CaptureSpec{}, nil),
		PendingCaptureNode: ui.NewSignalFunc[*nettopo.TreeNode](nil, nil),
		UnsupModalOpen:     ui.NewSignal(false),
		viewportW:          840,
		viewportH:          720,
	}
	rtopoUIMap[app] = st
	return st
}

func (st *RemoteTopoUIState) bump() {
	if st != nil && st.Revision != nil {
		st.Revision.Set(st.Revision.Peek() + 1)
	}
}

func (st *RemoteTopoUIState) noteContextMenuOpened() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.contextMenuUntil = time.Now().Add(15 * time.Second)
	st.mu.Unlock()
}

func (st *RemoteTopoUIState) flushDeferredStructBump() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.contextMenuUntil = time.Time{}
	need := st.pendingStructBump
	st.pendingStructBump = false
	st.mu.Unlock()
	if need {
		st.bump()
	}
}

func (st *RemoteTopoUIState) isContextMenuActive() bool {
	if st == nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return !st.contextMenuUntil.IsZero() && time.Now().Before(st.contextMenuUntil)
}

func topoStructuralSignature(snap *nettopo.HostTopologySnapshot) string {
	if snap == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(snap.Hostname)
	b.WriteByte('|')
	b.WriteString(string(snap.Capture.Mode))
	b.WriteString("|N:")
	for _, n := range snap.NICs {
		b.WriteString(n.Name)
		b.WriteByte(':')
		b.WriteString(n.State)
		b.WriteByte(':')
		b.WriteString(n.PrimaryCIDR())
		b.WriteByte(',')
	}
	b.WriteString("|C:")
	for _, c := range snap.Connections {
		b.WriteString(c.OutNIC)
		b.WriteByte(':')
		b.WriteString(c.GatewayIP)
		b.WriteByte(':')
		b.WriteString(c.RemoteIP)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(c.RemotePort))
		b.WriteByte(':')
		b.WriteString(string(c.Direction))
		b.WriteByte(',')
	}
	b.WriteString("|L:")
	for _, l := range snap.Listeners {
		b.WriteString(l.NIC)
		b.WriteByte(':')
		b.WriteString(l.Proto)
		b.WriteByte(':')
		b.WriteString(l.BindIP)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(l.Port))
		b.WriteByte(',')
	}
	return b.String()
}

// OpenRemoteHostTopology opens or focuses the Main-View SSH Remote Host NIC & Route Topology tab
// bound to the preferred (or currently active) SSH session.
func (a *AppState) OpenRemoteHostTopology(preferredTab *TabSession) *TabSession {
	if a == nil {
		return nil
	}
	st := RemoteTopoState(a)

	var target *TabSession
	useLocal := false
	if preferredTab != nil && isConnectedSSHTab(preferredTab) {
		target = preferredTab
	} else if preferredTab != nil && preferredTab.IsLocalTerm {
		useLocal = true
	} else if cur := a.ResolveOpsTargetTabPeek(); isConnectedSSHTab(cur) {
		target = cur
	} else if cur := a.ResolveOpsTargetTabPeek(); cur != nil && cur.IsLocalTerm {
		useLocal = true
	} else {
		for _, t := range a.Tabs.Peek() {
			if isConnectedSSHTab(t) {
				target = t
				break
			}
		}
		if target == nil {
			useLocal = true
		}
	}
	prevTargetID := st.TargetTabID.Peek()
	newTargetID := rtopoLocalTargetID
	if target != nil && !useLocal {
		newTargetID = target.ID
	}
	if newTargetID != prevTargetID {
		st.TargetTabID.Set(newTargetID)
		st.resetForTargetSwitch()
	} else if st.TargetTabID.Peek() == "" {
		st.TargetTabID.Set(newTargetID)
	}

	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindTopology {
			a.CloseTab(t.ID)
		}
	}
	var existingTab *TabSession
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindRemoteTopo {
			existingTab = t
			break
		}
	}
	if existingTab != nil {
		if target != nil {
			existingTab.BoundServerTabID = target.ID
		} else {
			existingTab.BoundServerTabID = ""
		}
		a.syncRemoteTopoTabTitleAndSubtitle()
		if a.RightDockOpen != nil {
			a.RightDockOpen.Set(false)
		}
		if a.IsTabDetachedOSPeek(existingTab.ID) {
			a.FocusDetachedOSTab(existingTab.ID)
		} else if a.IsTabFloatingPeek(existingTab.ID) {
			if ft := a.FindFloatingTabWindow(existingTab.ID); ft != nil && ft.Shaded != nil {
				ft.Shaded.Set(false)
			}
			a.BringFloatingTabToFront(existingTab.ID)
		} else {
			a.SetActiveTab(existingTab.ID)
		}
		st.TabID.Set(existingTab.ID)
		if st.ViewMode == nil || st.ViewMode.Peek() != "fabric" {
			a.RefreshRemoteHostTopology()
		}
		a.ensureRemoteTopoAutoPoll()
		return existingTab
	}

	initTitle := a.TP("rtopo.tab_title")
	initSub := a.TP("rtopo.subtitle")
	if st.ViewMode != nil && st.ViewMode.Peek() == "fabric" {
		initTitle = a.TP("topo.tab_title")
		initSub = a.TP("topo.subtitle")
	} else if newTargetID == rtopoLocalTargetID {
		initTitle = a.TP("rtopo.title_local")
		initSub = a.TP("rtopo.subtitle_local")
	}
	tab := a.newBlankTab(initTitle, initSub, "remote-topo://host", "#3b82f6", ViewModeVT)
	tab.Kind = TabKindRemoteTopo
	if target != nil {
		tab.BoundServerTabID = target.ID
	}
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")
	tab.StatsText.Set("")
	if a.RightDockOpen != nil {
		a.RightDockOpen.Set(false)
	}
	a.mountTab(tab)
	st.TabID.Set(tab.ID)

	if st.ViewMode == nil || st.ViewMode.Peek() != "fabric" {
		a.RefreshRemoteHostTopology()
	}
	a.ensureRemoteTopoAutoPoll()
	return tab
}

// CleanupRemoteHostTopology stops polling and any active remote tcpdump stream when the tab closes.
func (a *AppState) CleanupRemoteHostTopology() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	st.mu.Lock()
	if st.pollCancel != nil {
		st.pollCancel()
		st.pollCancel = nil
	}
	st.mu.Unlock()
	a.StopRemoteTopoCapture()
}

func (st *RemoteTopoUIState) resetForTargetSwitch() {
	if st == nil {
		return
	}
	st.mu.Lock()
	st.prevSnap = nil
	st.lastStructSig = ""
	st.initialCollapseApplied = false
	st.initialFitApplied = false
	st.userPannedOrZoomed = false
	st.mu.Unlock()
	st.SelectedNodeID.Set("")
	st.FocusNIC.Set("")
	st.FocusPeerIP.Set("")
	st.FocusListenOnly.Set(false)
	st.NodeOffsets.Set(map[string]topoPoint{})
}

func (a *AppState) isRemoteTopoLocalTarget() bool {
	if a == nil {
		return false
	}
	st := RemoteTopoState(a)
	id := st.TargetTabID.Peek()
	if id == rtopoLocalTargetID {
		return true
	}
	if id != "" {
		if t := a.findTabByIDPeek(id); isConnectedSSHTab(t) {
			return false
		}
	}
	for _, t := range a.Tabs.Peek() {
		if isConnectedSSHTab(t) {
			return false
		}
	}
	return true
}

func (a *AppState) resolveRemoteTopoTargetTab() *TabSession {
	if a == nil {
		return nil
	}
	st := RemoteTopoState(a)
	id := st.TargetTabID.Peek()
	if id == rtopoLocalTargetID {
		return nil
	}
	if id != "" {
		if t := a.findTabByIDPeek(id); isConnectedSSHTab(t) {
			return t
		}
	}
	for _, t := range a.Tabs.Peek() {
		if isConnectedSSHTab(t) {
			st.TargetTabID.Set(t.ID)
			return t
		}
	}
	return nil
}

func (a *AppState) ensureRemoteTopoAutoPoll() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	st.mu.Lock()
	if st.pollCancel != nil {
		st.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	st.pollCancel = cancel
	st.mu.Unlock()

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if a.IsShuttingDown() {
					st.mu.Lock()
					if st.pollCancel != nil {
						st.pollCancel()
						st.pollCancel = nil
					}
					st.mu.Unlock()
					return
				}
				a.PostUI(func() {
					if a.IsShuttingDown() || !st.AutoPoll.Peek() {
						return
					}
					if st.ViewMode != nil && st.ViewMode.Peek() == "fabric" {
						return
					}
					tabOpen := false
					for _, t := range a.Tabs.Peek() {
						if t != nil && t.Kind == TabKindRemoteTopo {
							tabOpen = true
							break
						}
					}
					if !tabOpen {
						st.mu.Lock()
						if st.pollCancel != nil {
							st.pollCancel()
							st.pollCancel = nil
						}
						st.mu.Unlock()
						return
					}
					a.RefreshRemoteHostTopology()
				})
			}
		}
	}()
}

// RefreshRemoteHostTopology executes the single read-only SSH probe command on the target host
// and updates the reactive topology snapshot.
func (a *AppState) RefreshRemoteHostTopology() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	isLocal := a.isRemoteTopoLocalTarget()
	var target *TabSession
	var sshSess *protocol.SSHSession
	var hostAddr string
	var sshPort int
	if isLocal {
		if st.TargetTabID.Peek() != rtopoLocalTargetID {
			st.TargetTabID.Set(rtopoLocalTargetID)
		}
	} else {
		target = a.resolveRemoteTopoTargetTab()
		if target == nil {
			st.StatusNote.Set(a.TP("rtopo.host_disconnected"))
			return
		}
		var ok bool
		sshSess, ok = target.Session().(*protocol.SSHSession)
		if !ok || sshSess == nil {
			return
		}
		hostAddr, sshPort = extractHostPortFromSSHURI(target.RawURI)
	}
	if st.Loading.Peek() {
		return
	}
	st.Loading.Set(true)
	expectedTargetID := st.TargetTabID.Peek()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st.mu.Lock()
		prev := st.prevSnap
		st.mu.Unlock()

		var parsed nettopo.HostTopologySnapshot
		var probeErr error
		if isLocal {
			parsed, probeErr = nettopo.CollectLocalHostSnapshot(ctx, prev, time.Now())
		} else if PeekTabTargetOS(target) == "windows" {
			out, err := sshSess.ExecCommand(ctx, nettopo.BuildWindowsProbeCommand())
			if err != nil && strings.TrimSpace(out) == "" {
				probeErr = err
			} else {
				parsed = nettopo.ParseWindowsProbeOutput(out, hostAddr, prev, time.Now())
				if parsed.SSHPort == 0 && sshPort > 0 {
					parsed.SSHPort = sshPort
				}
			}
		} else {
			out, err := sshSess.ExecCommand(ctx, nettopo.BuildProbeCommand())
			if err != nil && strings.TrimSpace(out) == "" {
				probeErr = err
			} else {
				parsed = nettopo.ParseProbeOutput(out, hostAddr, prev, time.Now())
				if parsed.SSHPort == 0 && sshPort > 0 {
					parsed.SSHPort = sshPort
				}
			}
		}
		a.PostUI(func() {
			st.Loading.Set(false)
			if st.TargetTabID.Peek() != expectedTargetID {
				return
			}
			if probeErr != nil {
				st.StatusNote.Set(probeErr.Error())
				return
			}
			snapPtr := &parsed

			st.mu.Lock()
			st.prevSnap = snapPtr
			st.mu.Unlock()

			newSig := topoStructuralSignature(snapPtr)
			st.mu.Lock()
			structChanged := newSig != st.lastStructSig
			if structChanged {
				st.lastStructSig = newSig
			}
			st.mu.Unlock()

			st.Snapshot.Set(snapPtr)
			st.StatusNote.Set("")
			forceBump := false
			if !st.initialCollapseApplied {
				st.initialCollapseApplied = true
				st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(*snapPtr))
				forceBump = true
			}
			if !st.initialFitApplied {
				st.initialFitApplied = true
				tree := nettopo.BuildHostTopologyTree(*snapPtr, nettopo.TreeFilterOptions{
					Direction: st.DirFilter.Peek(),
					Collapsed: st.CollapsedIDs.Peek(),
				})
				st.FitToTree(tree, st.SelectedNodeID.Peek() != "")
				forceBump = true
			}
			if forceBump {
				st.bump()
			} else if structChanged {
				if st.isContextMenuActive() {
					st.mu.Lock()
					st.pendingStructBump = true
					st.mu.Unlock()
				} else {
					st.bump()
				}
			}
		})
	}()
}

func extractHostPortFromSSHURI(rawURI string) (string, int) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil || u == nil {
		return "", 22
	}
	port := 22
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	return u.Hostname(), port
}

func defaultInitialRemoteTopoSelection(snap *nettopo.HostTopologySnapshot) string {
	if snap == nil {
		return ""
	}
	tree := nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{Direction: "all"})
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindGateway {
			return n.ID
		}
	}
	for _, n := range tree.Nodes {
		if n.Kind == nettopo.NodeKindNIC {
			return n.ID
		}
	}
	if len(tree.Nodes) > 0 {
		return tree.Nodes[0].ID
	}
	return ""
}

// TriggerRemoteTopoCaptureForNode checks the 8-case privilege matrix and either starts capture
// immediately, opens the Sudo/setcap Elevation Modal, or opens the Unsupported Diagnostic Modal.
func (a *AppState) TriggerRemoteTopoCaptureForNode(node *nettopo.TreeNode) {
	if a == nil || node == nil {
		return
	}
	st := RemoteTopoState(a)
	snap := st.Snapshot.Peek()
	if snap == nil {
		return
	}
	spec := nettopo.BuildScopedCaptureSpec(*snap, node, st.ExcludeSSHLoopback.Peek())
	st.PendingCaptureSpec.Set(spec)
	st.PendingCaptureNode.Set(node)
	st.CaptureScopeLabel.Set(node.Title)
	st.CaptureBPFPreview.Set(spec.BPF)

	capInfo := snap.Capture
	switch capInfo.Mode {
	case nettopo.CaptureModeDirectRoot, nettopo.CaptureModeDirectCap:
		a.startRemoteTopoCaptureExec(spec, false, "")
	case nettopo.CaptureModeDirectSudoNOPASSWD:
		a.startRemoteTopoCaptureExec(spec, true, "")
	case nettopo.CaptureModeNeedsSudoPassword:
		target := a.resolveRemoteTopoTargetTab()
		if cached := a.CachedSessionSudoPassword(target); cached != "" {
			a.startRemoteTopoCaptureExec(spec, true, cached)
			return
		}
		// Try-first escalation: attempt non-privileged capture or passwordless sudo timestamp
		// before ever interrupting the user with a sudo password prompt (for both SSH and Local Host).
		iface := spec.Interface
		if iface == "" {
			iface = "any"
		}
		probe := fmt.Sprintf("if ( [ \"$(uname -s 2>/dev/null)\" = \"Darwin\" ] && [ -r /dev/bpf0 ] ) || tcpdump -i %s -c 0 >/dev/null 2>&1; then echo DIRECT_OK; elif sudo -n true >/dev/null 2>&1; then echo SUDO_NP_OK; else echo NEED_PASS; fi", iface)
		applyProbeResult := func(out string) {
			a.PostUI(func() {
				switch {
				case strings.Contains(out, "DIRECT_OK"):
					if cur := st.Snapshot.Peek(); cur != nil {
						cur.Capture.Mode = nettopo.CaptureModeDirectCap
						st.Snapshot.Set(cur)
					}
					a.startRemoteTopoCaptureExec(spec, false, "")
				case strings.Contains(out, "SUDO_NP_OK"):
					a.startRemoteTopoCaptureExec(spec, true, "")
				default:
					st.ElevError.Set("")
					st.ElevModalOpen.Set(true)
				}
			})
		}
		if target != nil {
			if sshSess, ok := target.Session().(*protocol.SSHSession); ok && sshSess != nil {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer cancel()
					out, _ := sshSess.ExecCommand(ctx, probe)
					applyProbeResult(out)
				}()
				return
			}
		} else if a.isRemoteTopoLocalTarget() && runtime.GOOS != "windows" && (snap.Hostname == "" || snap.Hostname == cachedLocalHostname()) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				probeCmd := exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", probe)
				sysfallback.HideSubprocessWindow(probeCmd)
				raw, _ := probeCmd.CombinedOutput()
				applyProbeResult(string(raw))
			}()
			return
		}
		st.ElevError.Set("")
		st.ElevModalOpen.Set(true)
	default:
		st.UnsupModalOpen.Set(true)
	}
}

// ConfirmRemoteTopoElevation executes either one-shot sudo -S capture or least-privilege setcap
// followed by direct non-root capture.
func (a *AppState) ConfirmRemoteTopoElevation() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	pass := st.ElevPassword.Peek()
	if strings.TrimSpace(pass) == "" {
		st.ElevError.Set(a.TP("rtopo.elev_err_empty"))
		return
	}
	spec := st.PendingCaptureSpec.Peek()
	method := st.ElevMethod.Peek()
	target := a.resolveRemoteTopoTargetTab()

	if method == rtopoElevSetcap && spec.SetcapCmd != "" {
		finishSetcap := func(err error, errText string) {
			a.PostUI(func() {
				if err != nil {
					if isSudoersOrNoPrivsError(errText) {
						a.downgradeRemoteTopoToNoPrivs(errText)
						st.ElevModalOpen.Set(false)
						st.UnsupModalOpen.Set(true)
						return
					}
					if isSetcapUnsupportedFSError(errText) {
						st.ElevPassword.Set("")
						st.ElevModalOpen.Set(false)
						a.startRemoteTopoCaptureExec(spec, true, pass)
						st.CaptureStatusOK.Set(true)
						st.CaptureStatusText.Set(a.TP("rtopo.elev_setcap_fallback"))
						return
					}
					st.ElevError.Set(firstNonEmptyLine(errText, err.Error()))
					return
				}
				if curSnap := st.Snapshot.Peek(); curSnap != nil {
					curSnap.Capture.HasCapNetRaw = true
					curSnap.Capture.Mode = nettopo.CaptureModeDirectCap
					st.Snapshot.Set(curSnap)
				}
				st.ElevPassword.Set("")
				st.ElevModalOpen.Set(false)
				a.startRemoteTopoCaptureExec(spec, false, "")
			})
		}
		setcapCmd := spec.SetcapCmd
		if target != nil {
			if sshSess, ok := target.Session().(*protocol.SSHSession); ok && sshSess != nil {
				st.ElevError.Set("")
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer cancel()
					var outBuf, errBuf bytes.Buffer
					err := sshSess.ExecStream(ctx, setcapCmd, strings.NewReader(pass+"\n"), &outBuf, &errBuf)
					finishSetcap(err, strings.TrimSpace(errBuf.String()))
				}()
				return
			}
		} else if a.isRemoteTopoLocalTarget() && runtime.GOOS != "windows" {
			st.ElevError.Set("")
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", setcapCmd)
				sysfallback.HideSubprocessWindow(cmd)
				cmd.Stdin = strings.NewReader(pass + "\n")
				var outBuf, errBuf bytes.Buffer
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
				err := cmd.Run()
				finishSetcap(err, strings.TrimSpace(errBuf.String()))
			}()
			return
		}
	}

	st.ElevModalOpen.Set(false)
	st.ElevPassword.Set("")
	a.startRemoteTopoCaptureExec(spec, true, pass)
}

func isSetcapUnsupportedFSError(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "operation not supported") ||
		strings.Contains(low, "read-only file system") ||
		strings.Contains(low, "failed to set capabilities") ||
		strings.Contains(low, "setcap: command not found") ||
		strings.Contains(low, "setcap: not found") ||
		strings.Contains(low, "eopnotsupp")
}

func isSudoersOrNoPrivsError(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "not in the sudoers") ||
		strings.Contains(low, "no new privileges") ||
		strings.Contains(low, "effective uid is not 0") ||
		(strings.Contains(low, "permission denied") && strings.Contains(low, "sudo"))
}

func firstNonEmptyLine(a, b string) string {
	for _, src := range []string{a, b} {
		for _, ln := range strings.Split(src, "\n") {
			ln = strings.TrimSpace(ln)
			if ln != "" {
				return ln
			}
		}
	}
	return ""
}

func (a *AppState) downgradeRemoteTopoToNoPrivs(reason string) {
	st := RemoteTopoState(a)
	if snap := st.Snapshot.Peek(); snap != nil {
		snap.Capture.Mode = nettopo.CaptureModeUnsupportedNoPrivs
		snap.Capture.Reason = reason
		st.Snapshot.Set(snap)
	}
	st.CaptureStatusOK.Set(false)
	st.CaptureStatusText.Set(a.TP("rtopo.elev_err_not_sudoer"))
	st.bump()
}

// ApplyRemoteTopoFilterToNetDiag transfers the scoped interface, host, port, protocol,
// custom BPF, SSH loopback guard, and privilege settings from Remote Host Topology into
// the unified built-in Wireshark Packet Analyzer (`app.NetDiag`).
func (a *AppState) ApplyRemoteTopoFilterToNetDiag(node *nettopo.TreeNode, spec nettopo.CaptureSpec, target *TabSession, useSudo bool, sudoPass string) {
	if a == nil || a.NetDiag == nil {
		return
	}
	st := RemoteTopoState(a)
	nd := a.NetDiag
	if target != nil {
		nd.TargetTabID.Set(target.ID)
		nd.ExcludeSSHPort.Set(st.ExcludeSSHLoopback.Peek())
	} else if a.isRemoteTopoLocalTarget() {
		nd.TargetTabID.Set(netDiagLocalTargetID)
		nd.ExcludeSSHPort.Set(false)
	} else {
		nd.ExcludeSSHPort.Set(st.ExcludeSSHLoopback.Peek())
	}
	iface := strings.TrimSpace(spec.Interface)
	if iface == "" {
		iface = "any"
	}
	nd.Interface.Set(iface)
	nd.UseSudo.Set(useSudo)
	if sudoPass != "" {
		nd.SudoPass.Set(sudoPass)
	}

	proto := "all"
	hostFilter := ""
	portFilter := ""
	customBPF := ""

	if node != nil {
		switch node.Kind {
		case nettopo.NodeKindPeer:
			hostFilter = strings.TrimSpace(node.PeerIP)
			if node.Proto == "tcp" || node.Proto == "udp" {
				proto = node.Proto
			}
			if node.Port > 0 && node.Port <= 65535 {
				portFilter = strconv.Itoa(node.Port)
			}
		case nettopo.NodeKindListener:
			if node.Proto == "tcp" || node.Proto == "udp" {
				proto = node.Proto
			}
			if node.Port > 0 && node.Port <= 65535 {
				portFilter = strconv.Itoa(node.Port)
			} else {
				// Aggregated listener group (e.g. "Idle LISTEN · 25 Ports"): build a protocol-qualified
				// multi-port BPF strictly from the grouped idle listeners.
				sourceListeners := node.GroupedListeners
				if len(sourceListeners) == 0 {
					if snap := st.Snapshot.Peek(); snap != nil {
						for _, ls := range snap.Listeners {
							if ls.NIC == node.NICName {
								sourceListeners = append(sourceListeners, ls)
							}
						}
					}
				}
				seenKey := map[string]bool{}
				clauses := make([]string, 0, 16)
				for _, ls := range sourceListeners {
					if ls.Port <= 0 || ls.Port > 65535 {
						continue
					}
					lp := strings.ToLower(strings.TrimSpace(ls.Proto))
					if lp != "tcp" && lp != "udp" {
						lp = "tcp"
					}
					k := lp + ":" + strconv.Itoa(ls.Port)
					if seenKey[k] {
						continue
					}
					seenKey[k] = true
					clauses = append(clauses, "("+lp+" port "+strconv.Itoa(ls.Port)+")")
					if len(clauses) >= 16 {
						break
					}
				}
				if len(clauses) > 0 {
					customBPF = strings.Join(clauses, " or ")
				}
			}
		case nettopo.NodeKindGateway:
			if mac := strings.TrimSpace(node.GatewayMAC); mac != "" {
				if _, err := net.ParseMAC(mac); err == nil {
					customBPF = "ether host " + mac
				}
			}
			if customBPF == "" {
				if cidr := strings.TrimSpace(node.RouteCIDR); cidr != "" && cidr != "0.0.0.0/0" && cidr != "::/0" {
					if _, _, err := net.ParseCIDR(cidr); err == nil {
						customBPF = "net " + cidr
					}
				}
			}
		}
	} else if rawBPF := strings.TrimSpace(spec.BPF); rawBPF != "" {
		customBPF = rawBPF
	}

	nd.Proto.Set(proto)
	nd.HostFilter.Set(hostFilter)
	nd.PortFilter.Set(portFilter)
	nd.CustomBPF.Set(customBPF)
}

// OpenPacketAnalyzerWindow opens the native Packet Analyzer (`PanelPacket`) as a draggable,
// resizable, dockable/floatable workbench window (or focuses its existing dock/float slot).
func (a *AppState) OpenPacketAnalyzerWindow(target *TabSession) {
	if a == nil || a.NetDiag == nil {
		return
	}
	if target != nil && isConnectedSSHTab(target) {
		a.NetDiag.TargetTabID.Set(target.ID)
	} else if a.isRemoteTopoLocalTarget() {
		a.NetDiag.TargetTabID.Set(netDiagLocalTargetID)
	}
	if a.IsPanelDetachedOSPeek(PanelPacket) {
		a.FocusDetachedOSPanel(PanelPacket)
		return
	}
	a.closePacketTabSilentForTransfer()
	zone := a.PanelZones.Peek()[PanelPacket]
	if zone == "" || zone == ZoneHidden {
		viewW, viewH := a.currentFloatingArenaSize()
		w, h := float32(840), float32(430)
		x, y := float32(36), float32(280)
		if viewW > 0 {
			w = min(w, max(float32(320), viewW-40))
			x = max(float32(16), (viewW-w)/2)
		}
		if viewH > 0 {
			h = min(h, max(float32(220), viewH-40))
			y = max(float32(16), viewH-h-18)
		}
		fw := a.FloatPanelAt(PanelPacket, x, y)
		if fw != nil {
			fw.X.Set(x)
			fw.Y.Set(y)
			fw.Width.Set(w)
			fw.Height.Set(h)
			fw.EdgePinMask = 0
		}
		return
	}
	if zone == ZoneFloating {
		a.BringFloatingToFront(PanelPacket)
		return
	}
	a.MovePanelToZone(PanelPacket, zone)
}

// OpenRemoteTopoInStandaloneAnalyzer transfers the current node/scope filter parameters into
// the full-screen Main-View Packet Analyzer tab (`TabKindPacket`).
func (a *AppState) OpenRemoteTopoInStandaloneAnalyzer(node *nettopo.TreeNode) {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	target := a.resolveRemoteTopoTargetTab()
	snap := st.Snapshot.Peek()
	var spec nettopo.CaptureSpec
	if snap != nil {
		spec = nettopo.BuildScopedCaptureSpec(*snap, node, st.ExcludeSSHLoopback.Peek())
	}
	useSudo := false
	if snap != nil && (snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword) {
		useSudo = true
	}
	a.ApplyRemoteTopoFilterToNetDiag(node, spec, target, useSudo, "")
	a.OpenRemoteTcpdumpDialog(target)
	if target == nil && a.isRemoteTopoLocalTarget() && a.NetDiag != nil {
		a.NetDiag.TargetTabID.Set(netDiagLocalTargetID)
	}
}

func (a *AppState) startRemoteTopoCaptureExec(spec nettopo.CaptureSpec, useSudo bool, sudoPass string) {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	target := a.resolveRemoteTopoTargetTab()
	if target == nil && !a.isRemoteTopoLocalTarget() {
		st.CaptureStatusOK.Set(false)
		st.CaptureStatusText.Set(a.TP("rtopo.host_disconnected"))
		return
	}
	a.ApplyRemoteTopoFilterToNetDiag(st.PendingCaptureNode.Peek(), spec, target, useSudo, sudoPass)
	a.OpenPacketAnalyzerWindow(target)
	a.StartRemoteTcpdumpDiagnostic()
	st.Capturing.Set(a.NetDiag != nil && a.NetDiag.Running.Peek())
	st.CaptureBPFPreview.Set(spec.BPF)
	st.CaptureStatusOK.Set(true)
	st.CaptureStatusText.Set(a.TP("rtopo.status_live"))
}

// StopRemoteTopoCapture cleanly cancels the active SSH tcpdump channel.
func (a *AppState) StopRemoteTopoCapture() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	st.capRunSeq.Add(1)
	st.mu.Lock()
	cancel := st.capCancel
	st.capCancel = nil
	st.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	st.Capturing.Set(false)
	st.CaptureStatusText.Set(a.TP("rtopo.status_idle"))
	if a.NetDiag != nil && a.NetDiag.Running.Peek() {
		a.StopRemoteTcpdumpDiagnostic()
	}
}

// findOpenTopologyTabPeek locates the open Topology workspace tab (preferring preferKind) without relying on ActiveTab,
// so split-pane and floating Topology views always act on their own tab rather than an active terminal tab.
func (a *AppState) findOpenTopologyTabPeek(preferKind TabKind) *TabSession {
	if a == nil {
		return nil
	}
	if preferKind == TabKindRemoteTopo {
		st := RemoteTopoState(a)
		if tid := st.TabID.Peek(); tid != "" {
			if t := a.findTabByIDPeek(tid); t != nil && t.Kind == TabKindRemoteTopo {
				return t
			}
		}
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == preferKind {
			return t
		}
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && (t.Kind == TabKindRemoteTopo || t.Kind == TabKindTopology) {
			return t
		}
	}
	return nil
}

func (a *AppState) findOpenTopologyTabReactive(preferKind TabKind) *TabSession {
	if a == nil {
		return nil
	}
	tabs := a.Tabs.Get()
	for _, t := range tabs {
		if t != nil && t.Kind == preferKind {
			return t
		}
	}
	for _, t := range tabs {
		if t != nil && (t.Kind == TabKindRemoteTopo || t.Kind == TabKindTopology) {
			return t
		}
	}
	return nil
}

// syncRemoteTopoTabTitleAndSubtitle keeps TabKindRemoteTopo's Title and status-bar Subtitle aligned
// with the active ViewMode ("host" vs "fabric"), local/remote target, and UI language.
func (a *AppState) syncRemoteTopoTabTitleAndSubtitle() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	isFabric := st.ViewMode != nil && st.ViewMode.Peek() == "fabric"
	isLocal := a.isRemoteTopoLocalTarget()

	titleKey := "rtopo.tab_title"
	subKey := "rtopo.subtitle"
	if isFabric {
		titleKey = "topo.tab_title"
		subKey = "topo.subtitle"
	} else if isLocal {
		titleKey = "rtopo.title_local"
		subKey = "rtopo.subtitle_local"
	}

	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindRemoteTopo {
			locked := t.CustomTitleLocked != nil && t.CustomTitleLocked.Peek()
			if !locked && t.Title != nil {
				t.Title.Set(a.TP(titleKey))
			}
			if t.Subtitle != nil {
				t.Subtitle.Set(a.TP(subKey))
			}
		}
	}
}

// OpenUnifiedTopologyFabric opens the single unified Topology tab in "Tunnels & Mesh" (fabric) mode
// and applies the requested focusScope (e.g. TopoScopeAll, TopoScopeWireGuard).
func (a *AppState) OpenUnifiedTopologyFabric(focusScope string) *TabSession {
	if a == nil {
		return nil
	}
	tst := TopologyState(a)
	if focusScope != "" {
		tst.FocusScope.Set(focusScope)
		tst.bump()
	}
	rst := RemoteTopoState(a)
	if rst.ViewMode != nil {
		rst.ViewMode.Set("fabric")
	}
	return a.OpenRemoteHostTopology(a.ResolveOpsTargetTabPeek())
}

// StopRemoteHostTopology halts background auto-polling and any active scoped capture when the Topology tab closes.
func (a *AppState) StopRemoteHostTopology() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	st.AutoPoll.Set(false)
	st.mu.Lock()
	pollCancel := st.pollCancel
	st.pollCancel = nil
	st.mu.Unlock()
	if pollCancel != nil {
		pollCancel()
	}
	a.StopRemoteTopoCapture()
}

// renderUnifiedTopoModeSwitcher renders the shared 2-mode segmented toggle ("Host & NICs" | "Tunnels & Mesh")
// so users can switch seamlessly between both topology lenses inside a single unified Topology workbench.
func renderUnifiedTopoModeSwitcher(app *AppState, activeMode string, onSelect func(string)) {
	ui.Row().Style(
		s.Align(s.Center), s.Gap(2), s.Padding(2), s.Radius(6), s.Shrink(0),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
	).Children(func() {
		pill := func(mode, label string) {
			active := activeMode == mode
			bg := s.Transparent
			fg := s.Palette.TextMuted
			fw := s.Medium
			if active {
				bg = s.Palette.Accent.Alpha(0.22)
				fg = s.Palette.Text
				fw = s.Semibold
			}
			ui.ButtonBase().OnClick(func() {
				if onSelect != nil {
					onSelect(mode)
				}
			}).Style(
				s.Height(22), s.Padding(0, 9), s.Radius(4), s.Shrink(0),
				s.Align(s.Center), s.Justify(s.Center),
				s.Background(bg),
				s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
				s.Cursor(s.CursorPointer),
			).Children(func() {
				ui.Text(label).Style(s.FontSize(10.5), s.FontWeight(fw), s.TextColor(fg), s.NoWrap(true))
			})
		}
		pill("host", app.T("topo.mode_host"))
		pill("fabric", app.T("topo.mode_fabric"))
	})
}

// ExportRemoteTopoPCAP writes the currently captured packets to a local .pcap file.
func (a *AppState) ExportRemoteTopoPCAP() {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	rows := st.Packets.Peek()
	if len(rows) == 0 {
		return
	}
	dir, err := os.UserHomeDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	outPath := filepath.Join(dir, fmt.Sprintf("myterm-remote-topo-%s.pcap", time.Now().Format("20060102-150405")))
	f, err := os.Create(outPath)
	if err != nil {
		st.CaptureStatusOK.Set(false)
		st.CaptureStatusText.Set(err.Error())
		return
	}
	wErr := netdiag.WritePCAP(f, rows)
	_ = f.Close()
	if wErr != nil {
		st.CaptureStatusOK.Set(false)
		st.CaptureStatusText.Set(wErr.Error())
		return
	}
	st.CaptureStatusOK.Set(true)
	st.CaptureStatusText.Set(fmt.Sprintf(a.TP("rtopo.pcap_exported"), outPath))
}

// RenderRemoteHostTopologyTab renders the full Main-View SSH Remote Host NIC, Route-Gateway
// & Connection Topology Studio with Node Inspector, Bottom Packet Capture Drawer, and Modals.
func RenderRemoteHostTopologyTab(app *AppState, _ *TabSession) {
	if app == nil {
		return
	}
	st := RemoteTopoState(app)

	ui.Box().Style(
		s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0), s.Position(s.Relative),
		s.Background(s.Palette.Background), s.Overflow(s.Clip),
	).Children(func() {
		ui.Dynamic(func() {
			if st.ViewMode != nil && st.ViewMode.Get() == "fabric" {
				RenderNetworkTopologyModalOrPane(app)
				return
			}
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
				// Unified Single-Row Native Toolbar (mode switcher, host selector, direction filters, search, Packet Analyzer & refresh)
				renderRemoteTopoToolbar(app, st)

			// Row 3: Main ReactFlow-style Interactive Canvas + Collapsible Right Inspector
			ui.Dynamic(func() {
				_ = st.Revision.Get()
				snap := st.Snapshot.Peek()
				dirFilter := st.DirFilter.Get()
				protoFilter := st.ProtoFilter.Get()
				query := st.SearchQuery.Get()
				collapsed := st.CollapsedIDs.Get()
				focusNIC := st.FocusNIC.Get()
				focusPeer := st.FocusPeerIP.Get()
				focusListen := st.FocusListenOnly.Get()

				var tree nettopo.TreeGraph
				if snap != nil {
					tree = nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{
						Direction:       dirFilter,
						Protocol:        protoFilter,
						SearchQuery:     query,
						FocusNIC:        focusNIC,
						FocusRemoteIP:   focusPeer,
						FocusListenOnly: focusListen,
						Collapsed:       collapsed,
					})
				}

				ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Gap(0)).Children(func() {
					// Left: Infinite Pannable, Zoomable, Draggable-Node Topology Canvas
					renderRemoteTopoCanvas(app, st, snap, tree)

					// Right 268px: Collapsible Node Inspector Panel (isolated Dynamic so selection never remounts canvas)
					ui.Dynamic(func() {
						selectedID := st.SelectedNodeID.Get()
						if selectedID == "" {
							return
						}
						var selectedNode *nettopo.TreeNode
						for _, n := range tree.Nodes {
							if n != nil && n.ID == selectedID {
								selectedNode = n
								break
							}
						}
						if selectedNode != nil {
							renderRemoteTopoInspector(app, st, snap, selectedNode)
						}
					})
				})
			})
			})
		})

		// Elevation Modal (sudo / setcap)
		ui.Dynamic(func() {
			if !st.ElevModalOpen.Get() {
				return
			}
			renderRemoteTopoElevationModal(app, st)
		})

		// Unsupported Diagnostic Modal
		ui.Dynamic(func() {
			if !st.UnsupModalOpen.Get() {
				return
			}
			renderRemoteTopoUnsupportedModal(app, st)
		})
	})
}

func renderRemoteTopoToolbar(app *AppState, st *RemoteTopoUIState) {
	ui.Row().Style(
		s.Width(s.Fill), s.Height(42), s.Shrink(0), s.Padding(0, 12),
		s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Left: Unified Mode Switcher + Host selector + compact Direction filter chips
		ui.Row().Style(s.Align(s.Center), s.Gap(6), s.MinWidth(0)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				renderUnifiedTopoModeSwitcher(app, "host", func(mode string) {
					if st.ViewMode != nil {
						st.ViewMode.Set(mode)
					}
					app.syncRemoteTopoTabTitleAndSubtitle()
				})
			})
			ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				snap := st.Snapshot.Get()
				var targetIDs []string
				labels := make(map[string]string)

				localLbl := app.TP("rtopo.local_host")
				if hn := cachedLocalHostname(); hn != "" {
					localLbl = localLbl + " (" + hn + ")"
				}
				targetIDs = append(targetIDs, rtopoLocalTargetID)
				labels[rtopoLocalTargetID] = localLbl

				for _, t := range app.Tabs.Get() {
					if t == nil {
						continue
					}
					_ = t.SessionRev.Get()
					if isConnectedSSHTab(t) {
						targetIDs = append(targetIDs, t.ID)
						labels[t.ID] = app.CompactTabLabelReactive(t)
					}
				}
				curTarget := st.TargetTabID.Get()
				if curTarget == "" || labels[curTarget] == "" {
					curTarget = rtopoLocalTargetID
				}
				online := snap != nil && snap.Hostname != ""
				dotCol := s.Palette.TextMuted
				if online {
					dotCol = s.Hex("#34d399")
				}
				ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Shrink(0)).Children(func() {
					ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(dotCol), s.Shrink(0))
					ui.SelectNamed(st.TargetTabID, targetIDs, func(id string) string {
						if l := labels[id]; l != "" {
							return l
						}
						return id
					}).OnChange(func() {
						newID := st.TargetTabID.Peek()
						st.resetForTargetSwitch()
						for _, t := range app.Tabs.Peek() {
							if t != nil && t.Kind == TabKindRemoteTopo {
								if newID == rtopoLocalTargetID {
									t.BoundServerTabID = ""
								} else {
									t.BoundServerTabID = newID
								}
								break
							}
						}
						app.syncRemoteTopoTabTitleAndSubtitle()
						app.RefreshRemoteHostTopology()
					}).Style(s.Width(196), s.Height(24), s.FontSize(11))
				})
			})

			ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))

			ui.Dynamic(func() {
				snap := st.Snapshot.Get()
				curDir := st.DirFilter.Get()
				focusListen := st.FocusListenOnly.Get()
				focusNIC := st.FocusNIC.Get()
				focusPeer := st.FocusPeerIP.Get()

				outCnt, inCnt, listenCnt := 0, 0, 0
				if snap != nil {
					for _, c := range snap.Connections {
						if c.Direction == nettopo.DirInbound {
							inCnt++
						} else {
							outCnt++
						}
					}
					listenCnt = len(snap.Listeners)
				}
				allCnt := outCnt + inCnt + listenCnt

				dirChip := func(key, label string, count int) {
					active := !focusListen && curDir == key
					if key == "listening" && focusListen {
						active = true
					}
					lbl := fmt.Sprintf("%s %d", label, count)
					bg := s.Palette.Background
					bd := s.Palette.BorderStrong
					fg := s.Palette.TextMuted
					if active {
						bg = s.Palette.Accent.Alpha(0.16)
						bd = s.Palette.Accent
						fg = s.Palette.Text
					}
					ui.ButtonBase().OnClick(func() {
						st.FocusListenOnly.Set(false)
						st.DirFilter.Set(key)
						st.userPannedOrZoomed = false
						st.bump()
					}).Style(
						s.Height(24), s.Padding(0, 8), s.Radius(4), s.Shrink(0),
						s.Align(s.Center), s.Justify(s.Center),
						s.Background(bg), s.BorderWidth(1), s.BorderColor(bd),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(fg), s.NoWrap(true))
					})
				}

				dirChip("all", app.T("rtopo.dir_all"), allCnt)
				dirChip("outbound", app.T("rtopo.dir_outbound"), outCnt)
				dirChip("inbound", app.T("rtopo.dir_inbound"), inCnt)
				dirChip("listening", app.T("rtopo.dir_listening"), listenCnt)

				if focusNIC != "" || focusPeer != "" || focusListen {
					ChipButton(app.T("rtopo.focus_clear"), app.T("rtopo.focus_clear"), true, func() {
						st.FocusNIC.Set("")
						st.FocusPeerIP.Set("")
						st.FocusListenOnly.Set(false)
						st.bump()
					})
				}
			})
		})

		// Right: Search + Packet Analyzer Window Toggle + 5s Auto-Poll + Refresh
		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0), s.Margin(0, 0, 0, 10)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.TextInput(st.SearchQuery).
					Placeholder(app.TP("rtopo.search_ph")).
					Style(
						s.Width(172), s.Height(24), s.FontSize(10.5), s.Radius(4), s.Padding(0, 8),
					)
			})

			ui.Dynamic(func() {
				zone := app.PanelZones.Get()[PanelPacket]
				open := zone != "" && zone != ZoneHidden
				capturing := app.NetDiag != nil && app.NetDiag.Running.Get()
				lbl := app.T("rtopo.drawer_toggle")
				if capturing {
					lbl = "● " + lbl
				}
				ChipButton(lbl, lbl, open || capturing, func() {
					if open {
						app.MovePanelToZone(PanelPacket, ZoneHidden)
						return
					}
					target := app.resolveRemoteTopoTargetTab()
					if snap := st.Snapshot.Peek(); snap != nil {
						var selNode *nettopo.TreeNode
						if selID := st.SelectedNodeID.Peek(); selID != "" {
							t := nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{Direction: st.DirFilter.Peek(), Collapsed: st.CollapsedIDs.Peek()})
							for _, n := range t.Nodes {
								if n != nil && n.ID == selID {
									selNode = n
									break
								}
							}
						}
						spec := nettopo.BuildScopedCaptureSpec(*snap, selNode, st.ExcludeSSHLoopback.Peek())
						useSudo := snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword
						app.ApplyRemoteTopoFilterToNetDiag(selNode, spec, target, useSudo, "")
					}
					app.OpenPacketAnalyzerWindow(target)
				})
			})

			renderGeoIPToolbarToggleChip(app)

			ui.Dynamic(func() {
				auto := st.AutoPoll.Get()
				lbl := app.T("rtopo.auto_poll_5s")
				if !auto {
					lbl = app.T("rtopo.auto_poll_off")
				}
				ChipButton(lbl, lbl, auto, func() {
					st.AutoPoll.Set(!auto)
				})
			})

			ui.Dynamic(func() {
				topoTab := app.findOpenTopologyTabReactive(TabKindRemoteTopo)
				if topoTab == nil || app.IsTabDetachedOS(topoTab.ID) {
					return
				}
				ChipButton(app.T("float.os_win_btn"), app.TP("float.os_win_menu"), false, func() {
					if t := app.findOpenTopologyTabPeek(TabKindRemoteTopo); t != nil {
						app.DetachTabToOSWindow(t.ID)
					}
				})
			})

			GhostIconButton(IconRefresh, app.TP("rtopo.refresh"), false, func() {
				app.RefreshRemoteHostTopology()
			})
		})
	})
}

func computeRemoteTopoFitZoom(tree nettopo.TreeGraph, inspectorOpen bool) int {
	availW := float32(1060)
	if inspectorOpen {
		availW = 790
	}
	if tree.CanvasW <= 0 {
		return 90
	}
	z := int((availW / tree.CanvasW) * 100.0)
	if z < 50 {
		z = 50
	} else if z > 105 {
		z = 105
	}
	return z
}

// FitToTree computes an ergonomic zoom and pan offset that frames all visible nodes
// (including any manual node offsets) inside the current canvas viewport.
func (st *RemoteTopoUIState) FitToTree(tree nettopo.TreeGraph, inspectorOpen bool) {
	if st == nil || len(tree.Nodes) == 0 {
		return
	}
	viewW := st.viewportW
	viewH := st.viewportH
	if viewW < 320 {
		viewW = 840
		if inspectorOpen {
			viewW = 572
		}
	}
	if viewH < 240 {
		viewH = 660
	}
	offs := st.NodeOffsets.Peek()
	minX, minY := float32(1e9), float32(1e9)
	maxX, maxY := float32(-1e9), float32(-1e9)
	for _, n := range tree.Nodes {
		if n == nil {
			continue
		}
		off := offs[n.ID]
		x1 := n.X + off.DX
		y1 := n.Y + off.DY
		x2 := x1 + n.W
		y2 := y1 + n.H
		if x1 < minX {
			minX = x1
		}
		if y1 < minY {
			minY = y1
		}
		if x2 > maxX {
			maxX = x2
		}
		if y2 > maxY {
			maxY = y2
		}
	}
	graphW := maxX - minX
	graphH := maxY - minY
	if graphW < 100 {
		graphW = 100
	}
	if graphH < 100 {
		graphH = 100
	}
	const padX float32 = 44
	padTop := float32(58)
	if viewW < 780 {
		// Reserve extra top safe area when stacked legend sits below the stats bar.
		padTop = 76
	}
	const padBottom float32 = 64
	usableW := viewW - padX*2
	usableH := viewH - padTop - padBottom
	if usableW < 200 {
		usableW = 200
	}
	if usableH < 160 {
		usableH = 160
	}
	scaleX := usableW / graphW
	scaleY := usableH / graphH
	scale := scaleX
	if scaleY < scale {
		scale = scaleY
	}
	z := int(scale * 100.0)
	if z < 35 {
		z = 35
	} else if z > 105 {
		z = 105
	}
	scale = float32(z) / 100.0
	panX := padX + (usableW-graphW*scale)*0.5 - minX*scale
	panY := padTop + (usableH-graphH*scale)*0.5 - minY*scale
	st.lastFittedW = viewW
	st.lastFittedH = viewH
	st.userPannedOrZoomed = false
	st.ZoomPercent.Set(z)
	st.PanX.Set(panX)
	st.PanY.Set(panY)
}

// ZoomCanvasAt adjusts ONLY the topology canvas zoom around pointer coordinates (anchorX, anchorY)
// without affecting the global workbench UI zoom scale.
func (st *RemoteTopoUIState) ZoomCanvasAt(deltaPct int, anchorX, anchorY float32) {
	if st == nil || deltaPct == 0 {
		return
	}
	oldPct := st.ZoomPercent.Peek()
	newPct := oldPct + deltaPct
	if newPct < 35 {
		newPct = 35
	} else if newPct > 180 {
		newPct = 180
	}
	if newPct == oldPct {
		return
	}
	oldScale := float32(oldPct) / 100.0
	newScale := float32(newPct) / 100.0
	if oldScale <= 0 {
		oldScale = 1.0
	}
	panX := st.PanX.Peek()
	panY := st.PanY.Peek()
	// Keep the graph coordinate under (anchorX, anchorY) stationary during zoom.
	graphX := (anchorX - panX) / oldScale
	graphY := (anchorY - panY) / oldScale
	st.ZoomPercent.Set(newPct)
	st.PanX.Set(anchorX - graphX*newScale)
	st.PanY.Set(anchorY - graphY*newScale)
}

func renderRemoteTopoCanvas(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, tree nettopo.TreeGraph) {
	nodeByID := make(map[string]*nettopo.TreeNode, len(tree.Nodes))
	for _, n := range tree.Nodes {
		if n != nil {
			nodeByID[n.ID] = n
		}
	}

	// Pre-compute fan-out / fan-in slot maps for smooth ReactFlow Bezier port distribution
	outSlots := make(map[string][]int)
	inSlots := make(map[string][]int)
	for idx, e := range tree.Edges {
		if _, ok1 := nodeByID[e.FromID]; !ok1 {
			continue
		}
		if _, ok2 := nodeByID[e.ToID]; !ok2 {
			continue
		}
		outSlots[e.FromID] = append(outSlots[e.FromID], idx)
		inSlots[e.ToID] = append(inSlots[e.ToID], idx)
	}
	portYFrac := func(slots []int, edgeIdx int) float32 {
		n := len(slots)
		if n <= 1 {
			return 0.5
		}
		for pos, id := range slots {
			if id == edgeIdx {
				return 0.24 + 0.52*float32(pos)/float32(n-1)
			}
		}
		return 0.5
	}

	var panDragging bool
	var panStartX, panStartY float32
	var panOrigX, panOrigY float32
	var panMoved bool

	ui.Box().OnScroll(func(se ui.ScrollEvent) bool {
		// Ctrl/Cmd + Wheel zooms ONLY the topology canvas (never global workbench UI zoom)
		if (se.Mods&ui.Ctrl != 0 || se.Mods&ui.Cmd != 0) && se.DY != 0 {
			step := 8
			if se.DY > 0 {
				step = -8
			}
			ax, ay := se.X, se.Y
			if ax <= 0 && ay <= 0 {
				ax = st.viewportW * 0.5
				ay = st.viewportH * 0.5
			}
			st.userPannedOrZoomed = true
			st.ZoomCanvasAt(step, ax, ay)
			return true
		}
		// Plain scroll / trackpad gesture pans the infinite canvas smoothly
		if se.DX != 0 || se.DY != 0 {
			dx, dy := se.DX, se.DY
			if se.Mods&ui.Shift != 0 && dx == 0 {
				dx, dy = dy, 0
			}
			st.PanX.Set(st.PanX.Peek() - dx)
			st.PanY.Set(st.PanY.Peek() - dy)
			return true
		}
		return false
	}).Style(
		s.Grow(1), s.Height(s.Fill), s.MinWidth(0), s.MinHeight(0),
		s.Position(s.Relative), s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Layer 1: Infinite dot-grid + Bezier edges + blank-canvas drag-to-pan surface
		edgeCanvas := ui.Box().OnPointer(func(ev ui.PointerEvent) {
			switch ev.Kind {
			case ui.PointerPress:
				if ev.Button == 1 {
					st.noteContextMenuOpened()
				} else if ev.Button == 0 || ev.Button == 2 {
					st.flushDeferredStructBump()
					panDragging = true
					panMoved = false
					panStartX = ev.Window.X
					panStartY = ev.Window.Y
					panOrigX = st.PanX.Peek()
					panOrigY = st.PanY.Peek()
				}
			case ui.PointerMove:
				if panDragging {
					dx := ev.Window.X - panStartX
					dy := ev.Window.Y - panStartY
					if math.Abs(float64(dx)) > 3 || math.Abs(float64(dy)) > 3 {
						panMoved = true
						st.userPannedOrZoomed = true
					}
					st.PanX.Set(panOrigX + dx)
					st.PanY.Set(panOrigY + dy)
				}
			case ui.PointerRelease, ui.PointerCancel:
				if panDragging && !panMoved && ev.Kind == ui.PointerRelease && ev.Button == 0 {
					// Clicking empty canvas deselects the node (closes Inspector), matching ReactFlow
					st.SelectedNodeID.Set("")
				}
				panDragging = false
			}
		}).ContextMenu(func(m *ui.Menu) {
			st.noteContextMenuOpened()
			m.Item(app.TP("rtopo.expand_all")).OnClick(func() {
				st.CollapsedIDs.Set(map[string]bool{})
				st.bump()
			})
			m.Item(app.TP("rtopo.collapse_gw")).OnClick(func() {
				if cur := st.Snapshot.Peek(); cur != nil {
					st.CollapsedIDs.Set(nettopo.DefaultCollapsedNodes(*cur))
					st.bump()
				}
			})
			m.Item(app.TP("rtopo.collapse_nic")).OnClick(func() {
				if cur := st.Snapshot.Peek(); cur != nil {
					cm := map[string]bool{}
					for _, nic := range cur.NICs {
						cm["nic:"+nic.Name] = true
					}
					st.CollapsedIDs.Set(cm)
					st.bump()
				}
			})
			m.Separator()
			m.Item(app.TP("rtopo.fit_canvas")).OnClick(func() {
				st.FitToTree(tree, st.SelectedNodeID.Peek() != "")
			})
			m.Item(app.TP("rtopo.reset_layout")).OnClick(func() {
				st.NodeOffsets.Set(map[string]topoPoint{})
				st.FocusNIC.Set("")
				st.FocusPeerIP.Set("")
				st.FocusListenOnly.Set(false)
				st.DirFilter.Set("all")
				st.ProtoFilter.Set("all")
				st.SearchQuery.Set("")
				if cur := st.Snapshot.Peek(); cur != nil {
					defCol := nettopo.DefaultCollapsedNodes(*cur)
					st.CollapsedIDs.Set(defCol)
					fresh := nettopo.BuildHostTopologyTree(*cur, nettopo.TreeFilterOptions{Direction: "all", Collapsed: defCol})
					st.FitToTree(fresh, st.SelectedNodeID.Peek() != "")
				}
				st.bump()
			})
			m.Item(app.TP("rtopo.refresh")).OnClick(func() {
				app.RefreshRemoteHostTopology()
			})
		}).Style(
			s.Position(s.Absolute), s.Left(0), s.Top(0), s.Width(s.Fill), s.Height(s.Fill),
			s.Cursor(s.CursorGrab),
		).Draw(func(p *ui.Painter, r ui.Rect) {
			prevW, prevH := st.viewportW, st.viewportH
			st.viewportW = r.W
			st.viewportH = r.H
			if r.W > 100 && r.H > 100 {
				compact := r.W < 780
				if st.CompactCanvas != nil && st.CompactCanvas.Peek() != compact {
					app.PostUI(func() { st.CompactCanvas.Set(compact) })
				}
				dw := math.Abs(float64(r.W - st.lastFittedW))
				dh := math.Abs(float64(r.H - st.lastFittedH))
				if !st.userPannedOrZoomed && len(tree.Nodes) > 0 && (prevW <= 0 || prevH <= 0 || dw > 40 || dh > 40) {
					st.lastFittedW = r.W
					st.lastFittedH = r.H
					treeCopy := tree
					app.PostUI(func() {
						st.FitToTree(treeCopy, st.SelectedNodeID.Peek() != "")
					})
				}
			}

			zoomPct := st.ZoomPercent.Peek()
			scale := float32(zoomPct) / 100.0
			if scale < 0.35 {
				scale = 0.35
			}
			panX := st.PanX.Peek()
			panY := st.PanY.Peek()
			offs := st.NodeOffsets.Peek()
			selectedID := st.SelectedNodeID.Peek()

			// Panning & zooming dot-grid background (ReactFlow style)
			step := float32(26) * scale
			if step < 12 {
				step = 12
			}
			offX := float32(math.Mod(float64(panX), float64(step)))
			if offX < 0 {
				offX += step
			}
			offY := float32(math.Mod(float64(panY), float64(step)))
			if offY < 0 {
				offY += step
			}
			gridDot := s.RGBA(128, 138, 168, 0.22)
			for gx := r.X + offX; gx < r.X+r.W; gx += step {
				for gy := r.Y + offY; gy < r.Y+r.H; gy += step {
					p.Fill(ui.Rect{X: gx, Y: gy, W: 1.5, H: 1.5}, gridDot, 1)
				}
			}

			// Smooth cubic Bezier edges following live node drag offsets, pan & zoom
			for idx, e := range tree.Edges {
				fn, ok1 := nodeByID[e.FromID]
				tn, ok2 := nodeByID[e.ToID]
				if !ok1 || !ok2 {
					continue
				}
				fo := offs[fn.ID]
				to := offs[tn.ID]
				x1 := r.X + (fn.X+fo.DX+fn.W)*scale + panX
				y1 := r.Y + (fn.Y+fo.DY+fn.H*portYFrac(outSlots[e.FromID], idx))*scale + panY
				x2 := r.X + (tn.X+to.DX)*scale + panX
				y2 := r.Y + (tn.Y+to.DY+tn.H*portYFrac(inSlots[e.ToID], idx))*scale + panY

				dx := float32(math.Abs(float64(x2 - x1)))
				ctrlOffset := dx * 0.48
				if ctrlOffset < 42*scale {
					ctrlOffset = 42 * scale
				}

				col := rtopoAccentColor(e.Accent)
				width := float32(1.8)
				incident := selectedID != "" && (e.FromID == selectedID || e.ToID == selectedID)
				if selectedID != "" {
					if incident {
						width = 2.6
					} else {
						col = col.Alpha(0.28)
					}
				}

				var path ui.Path
				path.MoveTo(x1, y1)
				path.CubeTo(x1+ctrlOffset, y1, x2-ctrlOffset, y2, x2, y2)
				if e.Dashed {
					path.Dash(0, 6*scale, 4*scale)
				}
				p.StrokePath(&path, width, col)

				// Source port dot & destination arrowhead
				dotD := float32(4.5) * scale
				if dotD < 3 {
					dotD = 3
				}
				p.Fill(ui.Rect{X: x1 - dotD*0.5, Y: y1 - dotD*0.5, W: dotD, H: dotD}, col, dotD*0.5)

				aw := float32(6.5) * scale
				ah := float32(4.0) * scale
				var arrow ui.Path
				arrow.MoveTo(x2, y2)
				arrow.LineTo(x2-aw, y2-ah)
				arrow.LineTo(x2-aw, y2+ah)
				arrow.Close()
				p.FillPath(&arrow, col)
			}
		})

		// MyGo Draw callbacks do not track reactive signals; explicitly repaint edgeCanvas on every pan/zoom/drag/selection change.
		ui.Effect(func() {
			_ = st.ZoomPercent.Get()
			_ = st.PanX.Get()
			_ = st.PanY.Get()
			_ = st.NodeOffsets.Get()
			_ = st.SelectedNodeID.Get()
			edgeCanvas.Repaint()
		})

		// Layer 2: Mid-edge protocol + port pill badges (follow live pan, zoom & node drags;
		// auto-suppressed on dense >6 fan-out bundles and scaled proportionally to fit inter-column gutters)
		for edgeIdx, edgeItem := range tree.Edges {
			e := edgeItem
			if e.Label == "" || len(outSlots[e.FromID]) > 6 {
				continue
			}
			fn, ok1 := nodeByID[e.FromID]
			tn, ok2 := nodeByID[e.ToID]
			if !ok1 || !ok2 {
				continue
			}
			col := rtopoAccentColor(e.Accent)
			fFrac := portYFrac(outSlots[e.FromID], edgeIdx)
			tFrac := portYFrac(inSlots[e.ToID], edgeIdx)

			ui.Row().PassThrough(true).Style(
				s.Position(s.Absolute),
				s.Align(s.Center), s.Justify(s.Center),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					panX := st.PanX.Get()
					panY := st.PanY.Get()
					offs := st.NodeOffsets.Get()
					fo := offs[fn.ID]
					to := offs[tn.ID]
					x1 := (fn.X+fo.DX+fn.W)*scale + panX
					y1 := (fn.Y+fo.DY+fn.H*fFrac)*scale + panY
					x2 := (tn.X+to.DX)*scale + panX
					y2 := (tn.Y+to.DY+tn.H*tFrac)*scale + panY
					midX := (x1 + x2) * 0.5
					midY := (y1 + y2) * 0.5
					boxW := float32(96) * scale
					boxH := float32(18) * scale
					return s.Of(
						s.Left(midX-boxW*0.5),
						s.Top(midY-boxH*0.5),
						s.Width(boxW),
						s.Height(boxH),
					)
				}),
			).Children(func() {
				ui.Box().Style(
					s.Background(s.Palette.Surface),
					s.BorderColor(col.Alpha(0.65)),
					s.Align(s.Center), s.Justify(s.Center),
					s.MaxWidth(s.Fill),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.Of(
							s.Height(float32(18)*scale),
							s.Padding(0, float32(5)*scale),
							s.Radius(float32(4)*scale),
							s.BorderWidth(max(0.6, float32(1.0)*scale)),
						)
					}),
				).Children(func() {
					ui.Text(e.Label).Style(
						s.FontWeight(s.Semibold), s.TextColor(col), s.SingleLine(true),
						s.Dynamic(func() s.Attr {
							scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
							return s.FontSize(float32(8.8) * scale)
						}),
					)
				})
			})
		}

		// Layer 3: Draggable Interactive Node Cards with ContextMenu & Collapse/Expand handles
		for _, nodeItem := range tree.Nodes {
			if nodeItem == nil {
				continue
			}
			n := nodeItem
			renderRemoteTopoNodeCard(app, st, snap, n)
		}

		// Layer 4: Top-Left Floating Stats Bar & Top-Right Legend (prototype layout)
		renderRemoteTopoFloatingStats(app, st, snap, tree)
		renderRemoteTopoFloatingLegend(app, st)

		// Layer 5: Bottom-Left Floating Zoom, Fit, Reset & Interaction Hint Bar
		renderRemoteTopoFloatingZoom(app, st, tree)
	})
}

func buildRemoteTopoNodeContextMenu(m *ui.Menu, app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, n *nettopo.TreeNode) {
	if m == nil || app == nil || st == nil || n == nil {
		return
	}
	m.Item(app.TP("rtopo.ctx_inspect")).OnClick(func() {
		st.SelectedNodeID.Set(n.ID)
	})
	if n.Collapsible {
		lbl := app.TP("rtopo.ctx_collapse")
		if n.Collapsed {
			lbl = app.TP("rtopo.ctx_expand")
		}
		m.Item(lbl).OnClick(func() {
			cur := st.CollapsedIDs.Peek()
			next := make(map[string]bool, len(cur)+1)
			for k, v := range cur {
				next[k] = v
			}
			if next[n.ID] {
				delete(next, n.ID)
			} else {
				next[n.ID] = true
			}
			st.CollapsedIDs.Set(next)
			st.bump()
		})
	}
	m.Separator()
	if n.NICName != "" {
		m.Item(fmt.Sprintf("%s (%s)", app.TP("rtopo.ctx_focus_nic"), n.NICName)).OnClick(func() {
			st.FocusListenOnly.Set(false)
			st.FocusPeerIP.Set("")
			st.FocusNIC.Set(n.NICName)
			st.bump()
		})
	}
	if n.PeerIP != "" {
		m.Item(fmt.Sprintf("%s (%s)", app.TP("rtopo.ctx_focus_peer"), n.PeerIP)).OnClick(func() {
			st.FocusListenOnly.Set(false)
			st.FocusNIC.Set("")
			st.FocusPeerIP.Set(n.PeerIP)
			st.bump()
		})
	}
	if n.Kind == nettopo.NodeKindListener {
		m.Item(app.TP("rtopo.ctx_focus_listen")).OnClick(func() {
			st.FocusNIC.Set("")
			st.FocusPeerIP.Set("")
			st.FocusListenOnly.Set(true)
			st.bump()
		})
	}
	if st.FocusNIC.Peek() != "" || st.FocusPeerIP.Peek() != "" || st.FocusListenOnly.Peek() {
		m.Item(app.TP("rtopo.focus_clear")).OnClick(func() {
			st.FocusNIC.Set("")
			st.FocusPeerIP.Set("")
			st.FocusListenOnly.Set(false)
			st.bump()
		})
	}
	m.Separator()
	m.Item(app.TP("rtopo.ctx_capture")).OnClick(func() {
		app.TriggerRemoteTopoCaptureForNode(n)
	})
	m.Item(app.TP("rtopo.ctx_open_float")).OnClick(func() {
		target := app.resolveRemoteTopoTargetTab()
		if snap != nil {
			spec := nettopo.BuildScopedCaptureSpec(*snap, n, st.ExcludeSSHLoopback.Peek())
			useSudo := snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword
			app.ApplyRemoteTopoFilterToNetDiag(n, spec, target, useSudo, "")
		}
		app.OpenPacketAnalyzerWindow(target)
	})
	m.Item(app.TP("rtopo.btn_open_full_pcap")).OnClick(func() {
		app.OpenRemoteTopoInStandaloneAnalyzer(n)
	})
	m.Separator()
	copyTarget := n.Title
	if n.PeerIP != "" {
		copyTarget = n.PeerIP
	} else if n.GatewayIP != "" {
		copyTarget = n.GatewayIP
	} else if n.NICRef != nil && n.NICRef.PrimaryCIDR() != "" {
		copyTarget = n.NICRef.PrimaryCIDR()
	}
	m.Item(app.TP("rtopo.ctx_copy_addr")).OnClick(func() {
		app.CopyTextToClipboard(copyTarget)
	})
	if snap != nil {
		spec := nettopo.BuildScopedCaptureSpec(*snap, n, st.ExcludeSSHLoopback.Peek())
		m.Item(app.TP("rtopo.btn_copy_cmd")).OnClick(func() {
			cmdStr := spec.DirectCmd
			if snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword {
				cmdStr = "sudo " + spec.DirectCmd
			}
			app.CopyTextToClipboard(cmdStr)
		})
	}
	if off, moved := st.NodeOffsets.Peek()[n.ID]; moved && (off.DX != 0 || off.DY != 0) {
		m.Separator()
		m.Item(app.TP("rtopo.ctx_reset_pos")).OnClick(func() {
			cur := st.NodeOffsets.Peek()
			next := make(map[string]topoPoint, len(cur))
			for k, v := range cur {
				if k != n.ID {
					next[k] = v
				}
			}
			st.NodeOffsets.Set(next)
		})
	}
}

func renderRemoteTopoNodeCard(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, n *nettopo.TreeNode) {
	accent := rtopoAccentColor(n.AccentKind)
	// Root host and listening pills center-align; NIC, Gateway, and Peer endpoint cards use structured left alignment
	// with a dedicated right-aligned GeoIP slot so long process names and IP addresses never collide or clip on the left.
	centered := n.Kind == nettopo.NodeKindHost || n.Kind == nettopo.NodeKindListener
	cardRadius := float32(10)
	if n.Dashed {
		cardRadius = 22
	}

	var dragging bool
	var dragMoved bool
	var startMouseX, startMouseY float32
	var origDX, origDY float32

	ui.Box().OnPointer(func(ev ui.PointerEvent) {
		switch ev.Kind {
		case ui.PointerPress:
			if ev.Button == 1 {
				st.noteContextMenuOpened()
			} else if ev.Button == 0 {
				st.flushDeferredStructBump()
				dragging = true
				dragMoved = false
				startMouseX = ev.Window.X
				startMouseY = ev.Window.Y
				off := st.NodeOffsets.Peek()[n.ID]
				origDX = off.DX
				origDY = off.DY
			}
		case ui.PointerMove:
			if dragging {
				dxPx := ev.Window.X - startMouseX
				dyPx := ev.Window.Y - startMouseY
				if math.Abs(float64(dxPx)) > 3 || math.Abs(float64(dyPx)) > 3 {
					dragMoved = true
				}
				if dragMoved {
					scale := max(0.35, float32(st.ZoomPercent.Peek())/100.0)
					cur := st.NodeOffsets.Peek()
					next := make(map[string]topoPoint, len(cur)+1)
					for k, v := range cur {
						next[k] = v
					}
					next[n.ID] = topoPoint{
						DX: origDX + dxPx/scale,
						DY: origDY + dyPx/scale,
					}
					st.NodeOffsets.Set(next)
				}
			}
		case ui.PointerRelease, ui.PointerCancel:
			if dragging && !dragMoved && ev.Kind == ui.PointerRelease && ev.Button == 0 {
				st.SelectedNodeID.Set(n.ID)
			}
			dragging = false
		}
	}).ContextMenu(func(m *ui.Menu) {
		st.noteContextMenuOpened()
		buildRemoteTopoNodeContextMenu(m, app, st, st.Snapshot.Peek(), n)
	}).Style(
		s.Position(s.Absolute),
		s.Cursor(s.CursorGrab),
		s.Dynamic(func() s.Attr {
			scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
			panX := st.PanX.Get()
			panY := st.PanY.Get()
			off := st.NodeOffsets.Get()[n.ID]
			selected := st.SelectedNodeID.Get() == n.ID

			bg := s.Palette.Surface
			borderCol := accent.Alpha(0.55)
			borderW := float32(1.2)
			if n.Kind == nettopo.NodeKindHost {
				bg = accent.Alpha(0.10)
				borderCol = accent.Alpha(0.85)
				borderW = 1.5
			} else if n.Dashed {
				bg = s.Hex("#f59e0b").Alpha(0.08)
				borderCol = s.Hex("#fbbf24").Alpha(0.80)
			} else if n.Kind == nettopo.NodeKindPeer {
				borderCol = s.Palette.BorderStrong
			}
			if selected {
				bg = accent.Alpha(0.16)
				borderCol = accent
				borderW = 2.0
			}

			x := (n.X+off.DX)*scale + panX
			y := (n.Y+off.DY)*scale + panY
			w := n.W * scale
			h := n.H * scale

			return s.Of(
				s.Left(x), s.Top(y), s.Width(w), s.Height(h),
				s.Radius(cardRadius*scale),
				s.Background(bg),
				s.BorderWidth(max(0.75, borderW*scale)),
				s.BorderColor(borderCol),
				s.Shadow(s.BoxShadow{Y: 4 * scale, Blur: 12 * scale, Color: s.RGBA(0, 0, 0, 0.28)}),
			)
		}),
	).Children(func() {
		// Left semantic accent stripe on NIC cards (zoom-proportional)
		if n.Kind == nettopo.NodeKindNIC {
			ui.Box().Style(
				s.Position(s.Absolute), s.Left(0), s.Background(accent),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					return s.Of(
						s.Top(5*scale), s.Bottom(5*scale),
						s.Width(max(2.0, 4.0*scale)), s.Radius(2.0*scale),
					)
				}),
			)
		}

		alignItems := s.Start
		padLeft := float32(11)
		if centered {
			alignItems = s.Center
			padLeft = 10
		} else if n.Kind == nettopo.NodeKindNIC {
			padLeft = 13
		}
		padRight := float32(11)
		if n.Collapsible {
			padRight = 16
		}

		ui.Column().Style(
			s.Width(s.Fill), s.Height(s.Fill),
			s.Align(alignItems), s.Justify(s.Center), s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
				return s.Of(
					s.Padding(5.0*scale, padRight*scale, 5.0*scale, padLeft*scale),
					s.Gap(1.8*scale),
				)
			}),
		).Children(func() {
			titleCol := s.Palette.Text
			if n.Dashed {
				titleCol = s.Hex("#fbbf24")
			}

			// Line 1: SingleLine Title + direct non-overlapping GeoIP pill (evaluated together so flex Shrink(1)/Shrink(0) never collides)
			ui.Dynamic(func() {
				scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
				showBadge := false
				var badgeInfo geoip.Info
				if app.ShowGeoIPBadgesReactive() {
					if info, ok := app.LookupGeoIPFirstReactive(n.PeerIP, n.GatewayIP, n.RouteCIDR, n.Subtitle, n.Title); ok {
						// Remote Peer cards display all resolved GeoIP scopes; local Host/NIC/Gateway/Listener cards
						// only show a pill when carrying a public/non-private IP (suppressing redundant LAN/LO noise).
						if n.Kind == nettopo.NodeKindPeer || !info.IsPrivate {
							showBadge = true
							badgeInfo = info
						}
					}
				}

				rowJustify := s.Start
				if showBadge && !centered {
					rowJustify = s.SpaceBetween
				} else if centered {
					rowJustify = s.Center
				}

				ui.Row().Style(
					s.Width(s.Fill), s.Align(s.Center), s.Justify(rowJustify),
					s.Gap(4.0*scale), s.Overflow(s.Clip), s.MinWidth(0),
				).Children(func() {
					tAttrs := []s.Attr{
						s.Font("monospace"),
						s.FontWeight(s.Semibold),
						s.TextColor(titleCol),
						s.FontSize(11.4 * scale),
						s.SingleLine(true),
						s.Shrink(1),
						s.MinWidth(0),
					}
					if centered && !showBadge {
						tAttrs = append(tAttrs, s.Width(s.Fill), s.TextAlign(s.Center))
					}
					ui.Text(n.Title).Style(tAttrs...)
					if showBadge {
						renderGeoIPBadgePill(badgeInfo, scale)
					}
				})
			})

			// Line 2: Subtitle (IP/CIDR/Gateway/Process+PID)
			if n.Subtitle != "" {
				subCol := s.Palette.TextMuted
				if n.Kind == nettopo.NodeKindHost {
					subCol = accent
				}
				subAttrs := []s.Attr{
					s.Font("monospace"),
					s.TextColor(subCol),
					s.SingleLine(true),
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(9.6 * scale)
					}),
				}
				if centered {
					subAttrs = append(subAttrs, s.TextAlign(s.Center))
				}
				ui.Text(n.Subtitle).Style(subAttrs...)
			}

			// Line 3: MetaLine (live NIC throughput updates reactively from st.Snapshot without remounting the card)
			if n.MetaLine != "" && (n.Kind == nettopo.NodeKindNIC || n.Kind == nettopo.NodeKindHost) {
				metaAttrs := []s.Attr{
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(8.8 * scale)
					}),
				}
				if centered {
					metaAttrs = append(metaAttrs, s.TextAlign(s.Center))
				}
				ui.Text(func() string {
					if n.Kind == nettopo.NodeKindNIC && n.NICName != "" {
						if curSnap := st.Snapshot.Get(); curSnap != nil {
							for _, nic := range curSnap.NICs {
								if nic.Name == n.NICName {
									if nic.RxRateBps+nic.TxRateBps <= 0 {
										return "Idle · 0 B/s"
									}
									return fmt.Sprintf("RX %s/s · TX %s/s", formatShortBytes(uint64(nic.RxRateBps)), formatShortBytes(uint64(nic.TxRateBps)))
								}
							}
						}
					}
					return n.MetaLine
				}).Style(metaAttrs...)
			}
		})

		// Right-edge Collapse / Expand Handle ("-" or "+N"), scaled proportionally with card zoom
		if n.Collapsible {
			handleLabel := "-"
			handleBaseW := float32(18)
			handleBg := s.Palette.Surface
			handleText := s.Palette.Text
			if n.Collapsed {
				handleBg = s.Palette.Accent
				handleText = s.Hex("#ffffff")
				if n.HiddenChildren > 0 {
					handleLabel = fmt.Sprintf("+%d", n.HiddenChildren)
					handleBaseW = 26
				} else {
					handleLabel = "+"
				}
			}
			ui.Box().OnPointer(func(ev ui.PointerEvent) {
				if ev.Kind == ui.PointerRelease && ev.Button == 0 {
					cur := st.CollapsedIDs.Peek()
					next := make(map[string]bool, len(cur)+1)
					for k, v := range cur {
						next[k] = v
					}
					if next[n.ID] {
						delete(next, n.ID)
					} else {
						next[n.ID] = true
					}
					st.CollapsedIDs.Set(next)
					st.bump()
				}
			}).Style(
				s.Position(s.Absolute),
				s.Background(handleBg),
				s.BorderColor(accent.Alpha(0.8)),
				s.Align(s.Center), s.Justify(s.Center),
				s.Cursor(s.CursorPointer),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					hw := handleBaseW * scale
					hh := float32(18) * scale
					return s.Of(
						s.Right(-hw*0.5),
						s.Top((n.H*scale-hh)*0.5),
						s.Width(hw),
						s.Height(hh),
						s.Radius(hh*0.5),
						s.BorderWidth(max(0.7, 1.0*scale)),
					)
				}),
			).Children(func() {
				ui.Text(handleLabel).Style(
					s.FontWeight(s.Bold), s.TextColor(handleText), s.SingleLine(true),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(9.2 * scale)
					}),
				)
			})
		}
	})
}

func renderRemoteTopoFloatingLegend(app *AppState, st *RemoteTopoUIState) {
	ui.Row().Style(
		s.Position(s.Absolute),
		s.Height(24), s.Padding(0, 10), s.Radius(6),
		s.Align(s.Center), s.Gap(10),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.24)}),
		s.Dynamic(func() s.Attr {
			if st != nil && st.CompactCanvas != nil && st.CompactCanvas.Get() {
				return s.Of(s.Left(10), s.Top(38))
			}
			return s.Of(s.Right(10), s.Top(8))
		}),
	).Children(func() {
		item := func(col s.Color, label string, dashed bool) {
			ui.Row().Style(s.Align(s.Center), s.Gap(4)).Children(func() {
				h := float32(2)
				if dashed {
					h = 2
				}
				ui.Box().Style(s.Width(10), s.Height(h), s.Radius(1), s.Background(col))
				ui.Text(label).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
			})
		}
		item(s.Hex("#60a5fa"), app.TP("rtopo.legend_gw"), false)
		item(s.Hex("#22d3ee"), app.TP("rtopo.legend_out"), false)
		item(s.Hex("#a78bfa"), app.TP("rtopo.legend_in"), false)
		item(s.Hex("#fbbf24"), app.TP("rtopo.legend_listen"), true)
	})
}

func renderRemoteTopoFloatingStats(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, tree nettopo.TreeGraph) {
	capText, capColor := rtopoCaptureStatusBadge(app, snap)
	ui.Row().Style(
		s.Position(s.Absolute), s.Left(10), s.Top(8), s.MaxWidth(s.Percent(96)),
		s.Height(26), s.Padding(0, 8), s.Radius(6),
		s.Align(s.Center), s.Gap(6), s.Overflow(s.Clip),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.28)}),
	).Children(func() {
		statItem := func(label string, val int) {
			ui.Row().Style(s.Align(s.Center), s.Gap(3)).Children(func() {
				ui.Text(label).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
				ui.Text(strconv.Itoa(val)).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.NoWrap(true))
			})
		}
		statItem(app.TP("rtopo.stat_nics"), tree.NICCount)
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		statItem(app.TP("rtopo.stat_hops"), tree.GatewayCount)
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		statItem(app.TP("rtopo.stat_conns"), tree.ActiveConnCnt)
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		statItem(app.TP("rtopo.stat_listeners"), tree.ListenerCount)
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))

		ui.Row().OnClick(func() {
			if snap != nil && !snap.Capture.Mode.IsSupported() {
				st.UnsupModalOpen.Set(true)
			}
		}).Style(
			s.Align(s.Center), s.Gap(5), s.Cursor(s.CursorPointer),
		).Children(func() {
			ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(capColor))
			ui.Text(capText).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(capColor), s.NoWrap(true))
		})
	})
}

func renderRemoteTopoFloatingZoom(app *AppState, st *RemoteTopoUIState, tree nettopo.TreeGraph) {
	ui.Row().Style(
		s.Position(s.Absolute), s.Left(10), s.Bottom(10),
		s.Height(28), s.Padding(0, 8), s.Radius(6),
		s.Align(s.Center), s.Gap(6),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.28)}),
	).Children(func() {
		SecondaryButtonSM("-", func() {
			st.ZoomCanvasAt(-10, st.viewportW*0.5, st.viewportH*0.5)
		})
		ui.Text(func() string {
			return fmt.Sprintf("%d%%", st.ZoomPercent.Get())
		}).Style(
			s.Width(38), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
			s.NoWrap(true),
		)
		SecondaryButtonSM("+", func() {
			st.ZoomCanvasAt(10, st.viewportW*0.5, st.viewportH*0.5)
		})
		ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
		SecondaryButtonSM(app.T("rtopo.fit_canvas"), func() {
			st.FitToTree(tree, st.SelectedNodeID.Peek() != "")
		})
		SecondaryButtonSM(app.T("rtopo.reset_layout"), func() {
			st.NodeOffsets.Set(map[string]topoPoint{})
			st.FocusNIC.Set("")
			st.FocusPeerIP.Set("")
			st.FocusListenOnly.Set(false)
			st.DirFilter.Set("all")
			st.ProtoFilter.Set("all")
			st.SearchQuery.Set("")
			if snap := st.Snapshot.Peek(); snap != nil {
				defCol := nettopo.DefaultCollapsedNodes(*snap)
				st.CollapsedIDs.Set(defCol)
				freshTree := nettopo.BuildHostTopologyTree(*snap, nettopo.TreeFilterOptions{Direction: "all", Collapsed: defCol})
				st.FitToTree(freshTree, st.SelectedNodeID.Peek() != "")
			}
			st.bump()
		})
		ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
		ui.Text(app.T("rtopo.pan_hint")).Style(
			s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.NoWrap(true),
		)
	})
}

func renderRemoteTopoInspector(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, node *nettopo.TreeNode) {
	ui.Column().Style(
		s.Width(268), s.Shrink(0), s.Height(s.Fill), s.MinHeight(0), s.Overflow(s.Clip),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 0, 1), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Inspector Header
		ui.Row().Style(
			s.Width(s.Fill), s.Height(40), s.Shrink(0), s.Padding(0, 14),
			s.Align(s.Center), s.Justify(s.SpaceBetween),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			if node != nil {
				accent := rtopoAccentColor(node.AccentKind)
				ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0)).Children(func() {
					ui.Box().Style(
						s.Height(18), s.Padding(0, 6), s.Radius(4), s.Shrink(0),
						s.Background(accent.Alpha(0.18)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Text(rtopoKindLabel(app, node)).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(accent), s.NoWrap(true))
					})
					ui.Text(node.Title).Style(
						s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
						s.NoWrap(true), s.Overflow(s.Clip),
					)
				})
				GhostIconButton(IconClose, app.TP("win.close"), false, func() {
					st.SelectedNodeID.Set("")
				})
			} else {
				ui.Text(app.T("rtopo.inspector_title")).Style(
					s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
				)
			}
		})

		if node == nil {
			ui.Box().Style(s.Width(s.Fill), s.Grow(1), s.Padding(18)).Children(func() {
				ui.Text(app.T("rtopo.inspector_empty")).Style(
					s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.LineHeight(1.55),
				)
			})
			return
		}

		// Scrollable Inspector Body
		ui.ScrollView().KeepScrollbars(true).Style(
			s.Width(s.Fill), s.Grow(1), s.MinHeight(0),
		).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(10, 12, 18, 12), s.Gap(10)).Children(func() {
				// Structured KV Metadata Card
				ui.Column().Style(
					s.Width(s.Fill), s.Padding(10, 12), s.Radius(6), s.Gap(6),
					s.Background(s.Palette.Background),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				).Children(func() {
					kvRow := func(k, v string) {
						if strings.TrimSpace(v) == "" {
							return
						}
						ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
							ui.Text(k).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
							ui.Text(v).Style(
								s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text),
								s.NoWrap(true), s.Overflow(s.Clip),
							)
						})
					}

					switch node.Kind {
					case nettopo.NodeKindNIC:
						kvRow(app.TP("rtopo.kv_nic_ip"), node.Subtitle)
						if node.NICRef != nil && node.NICRef.State != "" {
							kvRow(app.TP("rtopo.kv_nic_state"), node.NICRef.State)
						}
						kvRow(app.TP("rtopo.kv_nic_type"), node.Badge)
						kvRow(app.TP("rtopo.kv_traffic"), node.MetaLine)
						if node.NICRef != nil {
							kvRow(app.TP("rtopo.kv_nic_mac"), node.NICRef.MAC)
							if node.NICRef.MTU > 0 {
								kvRow(app.TP("rtopo.kv_nic_mtu"), strconv.Itoa(node.NICRef.MTU))
							}
						}
					case nettopo.NodeKindGateway:
						kvRow(app.TP("rtopo.kv_out_nic"), node.NICName)
						kvRow(app.TP("rtopo.kv_hop_type"), rtopoKindLabel(app, node))
						kvRow(app.TP("rtopo.kv_gateway_ip"), node.GatewayIP)
						kvRow(app.TP("rtopo.kv_arp_mac"), node.GatewayMAC)
						kvRow(app.TP("rtopo.kv_peers_cnt"), strconv.Itoa(len(node.Conns)))
					case nettopo.NodeKindListener:
						kvRow(app.TP("rtopo.kv_out_nic"), node.NICName)
						bindAddr := node.Subtitle
						if node.Listener != nil && node.Listener.BindIP != "" {
							bindAddr = node.Listener.BindIP
						}
						kvRow(app.TP("rtopo.kv_bind_addr"), bindAddr)
						kvRow(app.TP("rtopo.kv_exposure"), rtopoExposureLabel(app, node.Exposure))
						if node.Process != "" {
							kvRow(app.TP("rtopo.kv_process"), fmt.Sprintf("%s (pid %d)", node.Process, node.PID))
						}
						if len(node.Conns) > 0 {
							kvRow(app.TP("rtopo.kv_peers_cnt"), strconv.Itoa(len(node.Conns)))
						}
					case nettopo.NodeKindPeer:
						kvRow(app.TP("rtopo.kv_peer_ip"), node.PeerIP)
						kvRow(app.TP("rtopo.kv_out_nic"), node.NICName)
						kvRow(app.TP("rtopo.kv_gateway_ip"), node.GatewayIP)
						dirLabel := app.TP("rtopo.dir_outbound")
						if node.Direction == nettopo.DirInbound {
							dirLabel = app.TP("rtopo.dir_inbound")
						} else if node.Direction == nettopo.DirListening {
							dirLabel = app.TP("rtopo.dir_listening")
						}
						kvRow(app.TP("rtopo.kv_direction"), dirLabel)
						if node.Process != "" {
							kvRow(app.TP("rtopo.kv_process"), fmt.Sprintf("%s (pid %d)", node.Process, node.PID))
						}
					default:
						kvRow(app.TP("rtopo.target_host"), node.Title)
						kvRow(app.TP("rtopo.kv_nic_ip"), node.Subtitle)
					}
					ui.Dynamic(func() {
						loc := app.Locale.Get()
						if info, ok := app.LookupGeoIPFirstReactive(node.PeerIP, node.GatewayIP, node.RouteCIDR, node.Subtitle, node.Title); ok {
							kvRow(app.TP("geoip.field_region"), info.FullLabel(loc))
						}
					})
				})

				// Monospace ip -j route entry block
				if node.RouteRaw != "" {
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Text(app.T("rtopo.kv_route_cmd")).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
						ui.Box().Style(
							s.Width(s.Fill), s.Padding(8, 10), s.Radius(6),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(node.RouteRaw).Style(
								s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.Accent),
								s.LineHeight(1.4),
							)
						})
					})
				}

				// Related Endpoints list (from node.Conns)
				if len(node.Conns) > 0 {
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Text(app.T("rtopo.kv_related_ips")).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
						seen := map[string]bool{}
						shown := 0
						for _, c := range node.Conns {
							if shown >= 6 {
								break
							}
							key := fmt.Sprintf("%s:%d", c.RemoteIP, c.RemotePort)
							if seen[key] {
								continue
							}
							seen[key] = true
							shown++
							l7 := c.L7Proto
							if l7 == "" {
								l7 = strings.ToUpper(c.Proto)
							}
							badgeCol := rtopoProtoColor(l7)
							ui.Row().Style(
								s.Width(s.Fill), s.Height(26), s.Padding(0, 8), s.Radius(5),
								s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(key).Style(s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.Text), s.NoWrap(true), s.Overflow(s.Clip))
								ui.Text(l7).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(badgeCol), s.NoWrap(true))
							})
						}
					})
				}

				// Focus Mode Controls (clean equal-width native desktop toggle buttons)
				ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
					ui.Text(app.T("rtopo.focus_section")).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
					focusToggleBtn := func(label string, active bool, onClick func()) {
						bg := s.Palette.Background
						bd := s.Palette.BorderStrong
						fg := s.Palette.Text
						if active {
							bg = s.Palette.Accent.Alpha(0.16)
							bd = s.Palette.Accent
							fg = s.Palette.Accent
						}
						ui.ButtonBase().OnClick(onClick).Style(
							s.Grow(1), s.MinWidth(0), s.Height(26), s.Padding(0, 8), s.Radius(5),
							s.Align(s.Center), s.Justify(s.Center),
							s.Background(bg), s.BorderWidth(1), s.BorderColor(bd),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).Children(func() {
							ui.Text(label).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(fg), s.NoWrap(true), s.Overflow(s.Clip))
						})
					}
					ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						if node.NICName != "" && node.NICName != "wildcard" {
							nicName := node.NICName
							focusToggleBtn(app.TP("rtopo.focus_nic"), st.FocusNIC.Peek() == nicName, func() {
								if st.FocusNIC.Peek() == nicName {
									st.FocusNIC.Set("")
								} else {
									st.FocusNIC.Set(nicName)
								}
								st.bump()
							})
						}
						focusToggleBtn(app.TP("rtopo.focus_listening"), st.FocusListenOnly.Peek(), func() {
							st.FocusListenOnly.Set(!st.FocusListenOnly.Peek())
							st.bump()
						})
					})
					if node.PeerIP != "" {
						pIP := node.PeerIP
						ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
							focusToggleBtn(app.TP("rtopo.focus_peer")+" · "+pIP, st.FocusPeerIP.Peek() == pIP, func() {
								if st.FocusPeerIP.Peek() == pIP {
									st.FocusPeerIP.Set("")
								} else {
									st.FocusPeerIP.Set(pIP)
								}
								st.bump()
							})
						})
					}
				})

				// SSH Self-Loopback Guard (clean native checkbox settings card row)
				ui.Row().Style(
					s.Width(s.Fill), s.Padding(8, 10), s.Radius(6),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Checkbox(st.ExcludeSSHLoopback, app.T("rtopo.kv_ssh_guard"))
				})
			})
		})

		// Pinned Bottom Capture CTA Footer (full-width primary CTA + balanced 50/50 secondary actions)
		var spec nettopo.CaptureSpec
		if snap != nil {
			spec = nettopo.BuildScopedCaptureSpec(*snap, node, st.ExcludeSSHLoopback.Peek())
		}
		ctaFmt := app.TP("rtopo.btn_capture_node")
		if node.Kind == nettopo.NodeKindGateway {
			ctaFmt = app.TP("rtopo.btn_capture_scope")
		}
		ctaLabel := fmt.Sprintf(ctaFmt, node.Title)
		if utf8.RuneCountInString(node.Title) > 18 {
			ctaLabel = app.TP("rtopo.btn_capture_start")
		}

		ui.Column().Style(
			s.Width(s.Fill), s.Shrink(0), s.Padding(10, 12), s.Gap(8),
			s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
			s.Background(s.Palette.Surface),
		).Children(func() {
			ui.PrimaryButton(ctaLabel).Style(s.Width(s.Fill), s.Height(30)).OnClick(func() {
				app.TriggerRemoteTopoCaptureForNode(node)
			})

			ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
				equalFooterBtn := func(ic *ui.SVG, label string, onClick func()) {
					ui.ButtonBase().OnClick(onClick).Style(
						s.Grow(1), s.MinWidth(0), s.Height(28), s.Padding(0, 8), s.Radius(5),
						s.Align(s.Center), s.Justify(s.Center), s.Gap(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
						s.TextColor(s.Palette.Text),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						if ic != nil {
							ui.Icon(ic).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						}
						ui.Text(label).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.NoWrap(true), s.Overflow(s.Clip))
					})
				}
				equalFooterBtn(IconCopy, app.TP("rtopo.btn_copy_cmd"), func() {
					cmdStr := spec.DirectCmd
					if snap != nil && (snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword) {
						cmdStr = "sudo " + spec.DirectCmd
					}
					app.CopyTextToClipboard(cmdStr)
					st.CaptureStatusOK.Set(true)
					st.CaptureStatusText.Set(app.TP("rtopo.copied_cmd"))
				})
				equalFooterBtn(IconFloat, app.TP("rtopo.btn_open_full_pcap"), func() {
					app.OpenRemoteTopoInStandaloneAnalyzer(node)
				})
			})
		})
	})
}

func renderRemoteTopoElevationModal(app *AppState, st *RemoteTopoUIState) {
	snap := st.Snapshot.Peek()
	userName := "user"
	if snap != nil && snap.Username != "" {
		userName = snap.Username
	}
	spec := st.PendingCaptureSpec.Peek()
	method := st.ElevMethod.Get()
	errText := st.ElevError.Get()

	ui.Box().Style(
		s.Position(s.Absolute), s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
		s.Background(StudioModalBackdropColor()),
		s.Align(s.Center), s.Justify(s.Center),
	).Children(func() {
		panel := ui.Column().Style(s.Gap(12))
		ApplyCompactDialogPanelStyle(panel, 540)
		panel.Children(func() {
			// Amber Lock Header
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
					ui.Box().Style(
						s.Width(30), s.Height(30), s.Radius(6),
						s.Background(s.Hex("#f59e0b").Alpha(0.18)),
						s.BorderWidth(1), s.BorderColor(s.Hex("#f59e0b").Alpha(0.5)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Icon(IconLock).Style(s.Width(14), s.Height(14), s.TextColor(s.Hex("#fbbf24")))
					})
					ui.Column().Style(s.Gap(2)).Children(func() {
						ui.Text(app.T("rtopo.elev_title")).Style(s.FontSize(13.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
						ui.Text(fmt.Sprintf(app.TP("rtopo.elev_subtitle"), userName)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					})
				})
				GhostIconButton(IconClose, app.TP("win.close"), false, func() {
					st.ElevModalOpen.Set(false)
				})
			})

			// Option cards (Radio choice: setcap recommended vs one-shot sudo)
			optCard := func(val, title, desc string) {
				selected := method == val
				bd := s.Palette.Border
				bg := s.Palette.Background
				if selected {
					bd = s.Palette.Accent
					bg = s.Palette.Accent.Alpha(0.10)
				}
				ui.Row().OnClick(func() {
					st.ElevMethod.Set(val)
				}).Style(
					s.Width(s.Fill), s.Padding(10, 12), s.Radius(6), s.Gap(10), s.Align(s.Start),
					s.Background(bg), s.BorderWidth(1), s.BorderColor(bd), s.Cursor(s.CursorPointer),
				).Children(func() {
					dotBg := s.Palette.Surface
					if selected {
						dotBg = s.Palette.Accent
					}
					ui.Box().Style(
						s.Width(14), s.Height(14), s.Radius(7), s.Shrink(0), s.Margin(2, 0, 0, 0),
						s.Background(dotBg), s.BorderWidth(1.5), s.BorderColor(bd),
					)
					ui.Column().Style(s.Grow(1), s.Gap(2)).Children(func() {
						ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
						ui.Text(desc).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.LineHeight(1.4))
					})
				})
			}

			if spec.SetcapCmd != "" {
				optCard(rtopoElevSetcap, app.TP("rtopo.elev_opt_setcap"), app.TP("rtopo.elev_opt_setcap_desc"))
			} else if method == rtopoElevSetcap {
				method = rtopoElevSudoOnce
			}
			optCard(rtopoElevSudoOnce, app.TP("rtopo.elev_opt_sudo"), app.TP("rtopo.elev_opt_sudo_desc"))

			// Password input
			ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
				ui.Text(app.T("rtopo.elev_pass_lbl")).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(st.ElevPassword).
					Password(true).
					Placeholder(app.TP("rtopo.elev_pass_ph")).
					Style(s.Width(s.Fill), s.Height(30), s.FontSize(11.5), s.Radius(5), s.Padding(0, 10))
			})

			// Live Command Preview (with SSH loopback exclusion)
			preview := spec.SudoOneShotCmd
			if method == rtopoElevSetcap && spec.SetcapCmd != "" {
				preview = spec.SetcapCmd + " && " + spec.DirectCmd
			}
			ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
				ui.Text(app.T("rtopo.elev_cmd_preview")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.Box().Style(
					s.Width(s.Fill), s.Padding(8, 10), s.Radius(6),
					s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(preview).Style(s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.Accent), s.LineHeight(1.4))
				})
			})

			if errText != "" {
				ui.Text(errText).Style(s.FontSize(10.5), s.TextColor(s.Hex("#f87171")))
			}

			// Footer Actions
			ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
				SecondaryButton(app.T("rtopo.elev_cancel"), func() {
					st.ElevPassword.Set("")
					st.ElevModalOpen.Set(false)
				})
				ui.PrimaryButton(app.T("rtopo.elev_confirm")).OnClick(func() {
					app.ConfirmRemoteTopoElevation()
				})
			})
		})
	})
}

func renderRemoteTopoUnsupportedModal(app *AppState, st *RemoteTopoUIState) {
	snap := st.Snapshot.Peek()
	reasonMsg := app.TP("rtopo.unsup_no_privs")
	hintCmd := ""
	if snap != nil {
		switch snap.Capture.Mode {
		case nettopo.CaptureModeUnsupportedNoTool:
			reasonMsg = app.TP("rtopo.unsup_no_tool")
			hintCmd = snap.Capture.InstallHint
		case nettopo.CaptureModeUnsupportedNoSudo:
			reasonMsg = app.TP("rtopo.unsup_no_sudo")
			hintCmd = "su -c 'setcap cap_net_raw,cap_net_admin=eip /usr/bin/tcpdump'"
		default:
			reasonMsg = app.TP("rtopo.unsup_no_privs")
			if snap.Capture.Reason != "" {
				hintCmd = snap.Capture.Reason
			}
		}
	}

	ui.Box().Style(
		s.Position(s.Absolute), s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
		s.Background(StudioModalBackdropColor()),
		s.Align(s.Center), s.Justify(s.Center),
	).Children(func() {
		panel := ui.Column().Style(s.Gap(12))
		ApplyCompactDialogPanelStyle(panel, 500)
		panel.Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
					ui.Box().Style(
						s.Width(28), s.Height(28), s.Radius(6),
						s.Background(s.Hex("#ef4444").Alpha(0.18)),
						s.BorderWidth(1), s.BorderColor(s.Hex("#ef4444").Alpha(0.5)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Icon(IconWarning).Style(s.Width(14), s.Height(14), s.TextColor(s.Hex("#f87171")))
					})
					ui.Text(app.T("rtopo.unsup_title")).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				})
				GhostIconButton(IconClose, app.TP("win.close"), false, func() {
					st.UnsupModalOpen.Set(false)
				})
			})

			ui.Text(reasonMsg).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.LineHeight(1.5))

			if hintCmd != "" {
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Text(app.T("rtopo.unsup_install_lbl")).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
					ui.Box().Style(
						s.Width(s.Fill), s.Padding(8, 10), s.Radius(6),
						s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(hintCmd).Style(s.FontSize(10.5), s.Font("monospace"), s.TextColor(s.Hex("#fbbf24")), s.LineHeight(1.4))
					})
				})
			}

			ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
				if hintCmd != "" {
					SecondaryButton(app.T("rtopo.unsup_copy_hint"), func() {
						app.CopyTextToClipboard(hintCmd)
					})
				}
				SecondaryButton(app.T("rtopo.unsup_recheck"), func() {
					st.UnsupModalOpen.Set(false)
					app.RefreshRemoteHostTopology()
				})
				ui.PrimaryButton(app.T("rtopo.unsup_close")).OnClick(func() {
					st.UnsupModalOpen.Set(false)
				})
			})
		})
	})
}

func rtopoAccentColor(kind string) s.Color {
	switch kind {
	case "host", "gateway":
		return s.Hex("#3b82f6")
	case "wan", "lan", "outbound":
		return s.Hex("#22d3ee")
	case "wireguard", "inbound":
		return s.Hex("#a78bfa")
	case "listener":
		return s.Hex("#fbbf24")
	case "bridge", "tunnel":
		return s.Hex("#34d399")
	default:
		return s.Hex("#94a3b8")
	}
}

func rtopoProtoColor(proto string) s.Color {
	switch strings.ToUpper(proto) {
	case "TLS", "HTTPS", "HTTP":
		return s.Hex("#22d3ee")
	case "SSH":
		return s.Hex("#a78bfa")
	case "DNS", "UDP":
		return s.Hex("#fbbf24")
	case "TCP":
		return s.Hex("#60a5fa")
	default:
		return s.Hex("#94a3b8")
	}
}

func rtopoCaptureStatusBadge(app *AppState, snap *nettopo.HostTopologySnapshot) (string, s.Color) {
	if snap == nil {
		return app.TP("rtopo.host_disconnected"), s.Palette.TextMuted
	}
	ver := snap.Capture.TcpdumpVersion
	if ver != "" {
		ver = "tcpdump " + ver + " · "
	}
	switch snap.Capture.Mode {
	case nettopo.CaptureModeDirectRoot:
		return ver + app.TP("rtopo.cap_direct_root"), s.Hex("#34d399")
	case nettopo.CaptureModeDirectCap:
		return ver + app.TP("rtopo.cap_direct_cap"), s.Hex("#34d399")
	case nettopo.CaptureModeDirectSudoNOPASSWD:
		return ver + app.TP("rtopo.cap_direct_sudo"), s.Hex("#34d399")
	case nettopo.CaptureModeNeedsSudoPassword:
		return ver + app.TP("rtopo.cap_needs_sudo"), s.Hex("#fbbf24")
	case nettopo.CaptureModeUnsupportedNoTool:
		return app.TP("rtopo.cap_no_tool"), s.Hex("#f87171")
	case nettopo.CaptureModeUnsupportedNoSudo:
		return ver + app.TP("rtopo.cap_no_sudo"), s.Hex("#f87171")
	default:
		return ver + app.TP("rtopo.cap_no_privs"), s.Hex("#f87171")
	}
}

func rtopoKindLabel(app *AppState, n *nettopo.TreeNode) string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case nettopo.NodeKindHost:
		return app.TP("rtopo.kind_host")
	case nettopo.NodeKindNIC:
		return app.TP("rtopo.kind_nic")
	case nettopo.NodeKindGateway:
		switch n.HopKind {
		case nettopo.HopKindOnLink:
			return app.TP("rtopo.kind_onlink")
		case nettopo.HopKindWGTunnel:
			return app.TP("rtopo.kind_wg_tunnel")
		case nettopo.HopKindBridge:
			return app.TP("rtopo.kind_bridge")
		default:
			return app.TP("rtopo.kind_gateway")
		}
	case nettopo.NodeKindListener:
		return app.TP("rtopo.kind_listener")
	case nettopo.NodeKindPeer:
		return app.TP("rtopo.kind_peer")
	default:
		return string(n.Kind)
	}
}

func rtopoExposureLabel(app *AppState, exp nettopo.ExposureScope) string {
	switch exp {
	case nettopo.ExposurePublic:
		return app.TP("rtopo.exp_public")
	case nettopo.ExposureLoopback:
		return app.TP("rtopo.exp_loopback")
	default:
		return app.TP("rtopo.exp_lan")
	}
}

func formatShortBytes(b uint64) string {
	if b >= 1024*1024 {
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	}
	if b >= 1024 {
		return fmt.Sprintf("%.1f KB", math.Round(float64(b)/102.4)/10.0)
	}
	return fmt.Sprintf("%d B", b)
}
