// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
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
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/netdiag"
	"myterm/pkg/nettopo"
	"myterm/pkg/protocol"
)

const (
	// TabKindRemoteTopo identifies the Main-View SSH Remote Host NIC & Route Topology tab.
	TabKindRemoteTopo TabKind = "remote_topo"

	rtopoElevSudoOnce = "sudo_once"
	rtopoElevSetcap   = "setcap"
)

// RemoteTopoUIState holds reactive state for the SSH Remote Host Topology & Scoped Capture tab.
type RemoteTopoUIState struct {
	app *AppState

	TabID       *ui.Signal[string]
	TargetTabID *ui.Signal[string]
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
	SelectedNodeID  *ui.Signal[string]
	Revision        *ui.Signal[int]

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
	UnsupModalOpen    *ui.Signal[bool]

	mu         sync.Mutex
	pollCancel context.CancelFunc
	capCancel  context.CancelFunc
	capRunSeq  atomic.Uint64
	prevSnap   *nettopo.HostTopologySnapshot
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
		ZoomPercent:        ui.NewSignal(70),
		SelectedNodeID:     ui.NewSignal(""),
		Revision:           ui.NewSignal(0),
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
		UnsupModalOpen:     ui.NewSignal(false),
	}
	rtopoUIMap[app] = st
	return st
}

func (st *RemoteTopoUIState) bump() {
	if st != nil && st.Revision != nil {
		st.Revision.Set(st.Revision.Peek() + 1)
	}
}

// OpenRemoteHostTopology opens or focuses the Main-View SSH Remote Host NIC & Route Topology tab
// bound to the preferred (or currently active) SSH session.
func (a *AppState) OpenRemoteHostTopology(preferredTab *TabSession) *TabSession {
	if a == nil {
		return nil
	}
	st := RemoteTopoState(a)

	var target *TabSession
	if preferredTab != nil && isConnectedSSHTab(preferredTab) {
		target = preferredTab
	} else if cur := a.ActiveTab(); isConnectedSSHTab(cur) {
		target = cur
	} else {
		for _, t := range a.Tabs.Peek() {
			if isConnectedSSHTab(t) {
				target = t
				break
			}
		}
	}
	if target != nil {
		st.TargetTabID.Set(target.ID)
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
		}
		if existingTab.Title != nil && (existingTab.CustomTitleLocked == nil || !existingTab.CustomTitleLocked.Peek()) {
			existingTab.Title.Set(a.TP("rtopo.tab_title"))
		}
		a.SetActiveTab(existingTab.ID)
		st.TabID.Set(existingTab.ID)
		if target != nil {
			a.RefreshRemoteHostTopology()
			a.ensureRemoteTopoAutoPoll()
		}
		return existingTab
	}

	tab := a.newBlankTab(a.TP("rtopo.tab_title"), a.TP("rtopo.subtitle"), "remote-topo://host", "#3b82f6", ViewModeVT)
	tab.Kind = TabKindRemoteTopo
	if target != nil {
		tab.BoundServerTabID = target.ID
	}
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")
	tab.StatsText.Set("")
	a.mountTab(tab)
	st.TabID.Set(tab.ID)

	if target != nil {
		a.RefreshRemoteHostTopology()
		a.ensureRemoteTopoAutoPoll()
	}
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

func (a *AppState) resolveRemoteTopoTargetTab() *TabSession {
	if a == nil {
		return nil
	}
	st := RemoteTopoState(a)
	if id := st.TargetTabID.Peek(); id != "" {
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
				if !st.AutoPoll.Peek() {
					continue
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
	target := a.resolveRemoteTopoTargetTab()
	if target == nil {
		st.StatusNote.Set(a.TP("rtopo.host_disconnected"))
		return
	}
	if st.Loading.Peek() {
		return
	}
	sshSess, ok := target.Session().(*protocol.SSHSession)
	if !ok || sshSess == nil {
		return
	}
	st.Loading.Set(true)
	rawURI := target.RawURI
	hostAddr, sshPort := extractHostPortFromSSHURI(rawURI)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := sshSess.ExecCommand(ctx, nettopo.BuildProbeCommand())
		a.PostUI(func() {
			st.Loading.Set(false)
			if err != nil && strings.TrimSpace(out) == "" {
				st.StatusNote.Set(err.Error())
				return
			}
			st.mu.Lock()
			prev := st.prevSnap
			st.mu.Unlock()

			parsed := nettopo.ParseProbeOutput(out, hostAddr, prev, time.Now())
			if parsed.SSHPort == 0 && sshPort > 0 {
				parsed.SSHPort = sshPort
			}
			snapPtr := &parsed

			st.mu.Lock()
			st.prevSnap = snapPtr
			st.mu.Unlock()

			st.Snapshot.Set(snapPtr)
			st.StatusNote.Set("")
			if st.SelectedNodeID.Peek() == "" {
				st.SelectedNodeID.Set(defaultInitialRemoteTopoSelection(snapPtr))
			}
			st.bump()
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
	st.CaptureScopeLabel.Set(node.Title)
	st.CaptureBPFPreview.Set(spec.BPF)

	capInfo := snap.Capture
	switch capInfo.Mode {
	case nettopo.CaptureModeDirectRoot, nettopo.CaptureModeDirectCap:
		a.startRemoteTopoCaptureExec(spec, false, "")
	case nettopo.CaptureModeDirectSudoNOPASSWD:
		a.startRemoteTopoCaptureExec(spec, true, "")
	case nettopo.CaptureModeNeedsSudoPassword:
		st.ElevError.Set("")
		if cached := a.CachedSessionSudoPassword(a.resolveRemoteTopoTargetTab()); cached != "" && st.ElevPassword.Peek() == "" {
			st.ElevPassword.Set(cached)
		}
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

	if method == rtopoElevSetcap && spec.SetcapCmd != "" && target != nil {
		sshSess, ok := target.Session().(*protocol.SSHSession)
		if ok && sshSess != nil {
			st.ElevError.Set("")
			setcapCmd := spec.SetcapCmd
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				var outBuf, errBuf bytes.Buffer
				err := sshSess.ExecStream(ctx, setcapCmd, strings.NewReader(pass+"\n"), &outBuf, &errBuf)
				errText := strings.TrimSpace(errBuf.String())
				a.PostUI(func() {
					if err != nil {
						if isSudoersOrNoPrivsError(errText) {
							a.downgradeRemoteTopoToNoPrivs(errText)
							st.ElevModalOpen.Set(false)
							st.UnsupModalOpen.Set(true)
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
			}()
			return
		}
	}

	st.ElevModalOpen.Set(false)
	st.ElevPassword.Set("")
	a.startRemoteTopoCaptureExec(spec, true, pass)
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

func (a *AppState) startRemoteTopoCaptureExec(spec nettopo.CaptureSpec, useSudo bool, sudoPass string) {
	if a == nil {
		return
	}
	st := RemoteTopoState(a)
	a.StopRemoteTopoCapture()

	target := a.resolveRemoteTopoTargetTab()
	if target == nil {
		st.DrawerOpen.Set(true)
		st.CaptureStatusOK.Set(false)
		st.CaptureStatusText.Set(a.TP("rtopo.host_disconnected"))
		return
	}
	sshSess, ok := target.Session().(*protocol.SSHSession)
	if !ok || sshSess == nil {
		return
	}

	remoteCmd := spec.DirectCmd
	if useSudo {
		if sudoPass != "" {
			remoteCmd = spec.SudoOneShotCmd
		} else {
			remoteCmd = "sudo -n " + spec.DirectCmd
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	runID := st.capRunSeq.Add(1)
	st.mu.Lock()
	st.capCancel = cancel
	st.mu.Unlock()

	st.DrawerOpen.Set(true)
	st.Capturing.Set(true)
	st.Paused.Set(false)
	st.Packets.Set([]netdiag.DiagPacketRow{})
	st.SelectedPacketSeq.Set(0)
	st.TotalCaptureBytes.Set(0)
	st.CaptureBPFPreview.Set(spec.BPF)
	st.CaptureStatusOK.Set(true)
	st.CaptureStatusText.Set(a.TP("rtopo.status_live"))

	var stdinReader io.Reader
	if useSudo && sudoPass != "" {
		stdinReader = strings.NewReader(sudoPass + "\n")
	}

	pr, pw := io.Pipe()
	var stderrBuf bytes.Buffer
	var readerDone sync.WaitGroup
	readerDone.Add(1)

	go func() {
		defer readerDone.Done()
		defer pr.Close()

		var batchMu sync.Mutex
		var pending []netdiag.DiagPacketRow
		var pendingBytes uint64
		var flushScheduled atomic.Bool

		flushNow := func() {
			batchMu.Lock()
			chunk := pending
			addBytes := pendingBytes
			pending = nil
			pendingBytes = 0
			batchMu.Unlock()
			if len(chunk) == 0 {
				return
			}
			a.PostUI(func() {
				if st.capRunSeq.Load() != runID || st.Paused.Peek() {
					return
				}
				cur := st.Packets.Peek()
				combined := make([]netdiag.DiagPacketRow, 0, len(cur)+len(chunk))
				combined = append(combined, cur...)
				combined = append(combined, chunk...)
				if len(combined) > 5000 {
					combined = combined[len(combined)-5000:]
				}
				st.Packets.Set(combined)
				st.TotalCaptureBytes.Set(st.TotalCaptureBytes.Peek() + addBytes)
				if st.SelectedPacketSeq.Peek() == 0 && len(combined) > 0 {
					st.SelectedPacketSeq.Set(combined[0].Seq)
				}
			})
		}

		_, _ = netdiag.ReadCaptureStream(pr, func(pkt netdiag.DiagPacketRow) {
			batchMu.Lock()
			pending = append(pending, pkt)
			if pkt.Length > 0 {
				pendingBytes += uint64(pkt.Length)
			}
			batchMu.Unlock()
			if flushScheduled.CompareAndSwap(false, true) {
				go func() {
					time.Sleep(35 * time.Millisecond)
					flushScheduled.Store(false)
					flushNow()
				}()
			}
		})
		flushNow()
	}()

	go func() {
		execErr := sshSess.ExecStream(ctx, remoteCmd, stdinReader, pw, &stderrBuf)
		_ = pw.Close()
		readerDone.Wait()
		cancel()

		a.PostUI(func() {
			if st.capRunSeq.Load() != runID {
				return
			}
			st.Capturing.Set(false)
			st.mu.Lock()
			st.capCancel = nil
			st.mu.Unlock()

			errDetail := strings.TrimSpace(stderrBuf.String())
			captured := len(st.Packets.Peek())
			if execErr != nil && !errors.Is(execErr, context.Canceled) && captured == 0 {
				if isSudoersOrNoPrivsError(errDetail) {
					a.downgradeRemoteTopoToNoPrivs(errDetail)
					st.UnsupModalOpen.Set(true)
					return
				}
				st.CaptureStatusOK.Set(false)
				st.CaptureStatusText.Set(firstNonEmptyLine(errDetail, execErr.Error()))
				return
			}
			st.CaptureStatusOK.Set(true)
			st.CaptureStatusText.Set(a.TP("rtopo.status_idle"))
		})
	}()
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
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			// Row 1: Primary Header Bar
			renderRemoteTopoHeaderBar(app, st)

			// Row 2: Filter, Tree Collapse & Analyzer Toggle Bar
			renderRemoteTopoFilterBar(app, st)

			// Row 3: Main Canvas + Right Inspector
			ui.Dynamic(func() {
				_ = st.Revision.Get()
				snap := st.Snapshot.Get()
				dirFilter := st.DirFilter.Get()
				protoFilter := st.ProtoFilter.Get()
				query := st.SearchQuery.Get()
				collapsed := st.CollapsedIDs.Get()
				focusNIC := st.FocusNIC.Get()
				focusPeer := st.FocusPeerIP.Get()
				focusListen := st.FocusListenOnly.Get()
				zoomPct := st.ZoomPercent.Get()
				selectedID := st.SelectedNodeID.Get()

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

				var selectedNode *nettopo.TreeNode
				for _, n := range tree.Nodes {
					if n != nil && n.ID == selectedID {
						selectedNode = n
						break
					}
				}

				ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Gap(0)).Children(func() {
					// Left ~72%: Dot-Grid Interactive Topology Canvas
					renderRemoteTopoCanvas(app, st, snap, tree, zoomPct, selectedID)

					// Right 332px: Node Inspector Panel
					renderRemoteTopoInspector(app, st, snap, selectedNode)
				})
			})

			// Row 4: Collapsible Bottom Packet Capture Analyzer Drawer
			ui.Dynamic(func() {
				if !st.DrawerOpen.Get() {
					return
				}
				renderRemoteTopoCaptureDrawer(app, st)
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

func renderRemoteTopoHeaderBar(app *AppState, st *RemoteTopoUIState) {
	ui.Row().Style(
		s.Width(s.Fill), s.Height(46), s.Shrink(0), s.Padding(0, 14),
		s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Left: Blue Icon + Title + Online Host Pill
		ui.Row().Style(s.Align(s.Center), s.Gap(10), s.MinWidth(0)).Children(func() {
			ui.Box().Style(
				s.Width(28), s.Height(28), s.Radius(6), s.Shrink(0),
				s.Background(s.Hex("#3b82f6").Alpha(0.18)),
				s.BorderWidth(1), s.BorderColor(s.Hex("#3b82f6").Alpha(0.45)),
				s.Align(s.Center), s.Justify(s.Center),
			).Children(func() {
				ui.Icon(IconRelay).Style(s.Width(14), s.Height(14), s.TextColor(s.Hex("#60a5fa")))
			})

			ui.Text(app.T("rtopo.title")).Style(
				s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.NoWrap(true),
			)

			ui.Dynamic(func() {
				snap := st.Snapshot.Get()
				if snap != nil && snap.Hostname != "" {
					hostLabel := snap.Hostname
					if snap.Username != "" {
						hostLabel = snap.Username + "@" + snap.Hostname
					}
					ui.Row().Style(
						s.Height(22), s.Padding(0, 8), s.Radius(11), s.Align(s.Center), s.Gap(6),
						s.Background(s.Hex("#10b981").Alpha(0.14)),
						s.BorderWidth(1), s.BorderColor(s.Hex("#10b981").Alpha(0.4)),
					).Children(func() {
						ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex("#34d399")))
						ui.Text(hostLabel).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Hex("#6ee7b7")), s.NoWrap(true))
					})
					if snap.PartialTelemetry {
						ui.Text(app.T("rtopo.partial_telemetry")).Style(
							s.FontSize(10), s.TextColor(s.Hex("#fbbf24")),
							s.Padding(2, 6), s.Radius(4), s.Background(s.Hex("#f59e0b").Alpha(0.12)),
						)
					}
				} else {
					ui.Row().Style(
						s.Height(22), s.Padding(0, 8), s.Radius(11), s.Align(s.Center), s.Gap(6),
						s.Background(s.Palette.SurfaceHover),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Palette.TextMuted))
						ui.Text(app.T("rtopo.host_disconnected")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
					})
				}
			})
		})

		// Right: Auto-poll 5s toggle + Refresh button
		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
			ui.Dynamic(func() {
				auto := st.AutoPoll.Get()
				lbl := app.TP("rtopo.auto_poll_off")
				if auto {
					lbl = app.TP("rtopo.auto_poll_5s")
				}
				ChipButton(lbl, lbl, auto, func() {
					st.AutoPoll.Set(!auto)
					if !auto {
						app.ensureRemoteTopoAutoPoll()
					}
				})
			})
			SecondaryButtonSM(app.T("rtopo.refresh"), func() {
				app.RefreshRemoteHostTopology()
			})
		})
	})
}

func renderRemoteTopoFilterBar(app *AppState, st *RemoteTopoUIState) {
	ui.Row().Style(
		s.Width(s.Fill), s.MinHeight(38), s.Shrink(0), s.Padding(6, 12),
		s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6), s.Wrap(true),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Left group: Direction filter chips + Tree collapse buttons
		ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Wrap(true), s.MinWidth(0)).Children(func() {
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

				dirChip := func(key, label string, count int, dotColor s.Color, showDot bool) {
					active := !focusListen && curDir == key
					if key == "listening" && focusListen {
						active = true
					}
					bg := s.Palette.Background
					bd := s.Palette.Border
					fg := s.Palette.TextMuted
					if active {
						bg = s.Palette.Accent.Alpha(0.18)
						bd = s.Palette.Accent.Alpha(0.6)
						fg = s.Palette.Text
					}
					ui.ButtonBase().OnClick(func() {
						st.FocusListenOnly.Set(false)
						st.DirFilter.Set(key)
						st.bump()
					}).Style(
						s.Height(24), s.Padding(0, 8), s.Radius(4), s.Align(s.Center), s.Gap(5),
						s.Background(bg), s.BorderWidth(1), s.BorderColor(bd),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer), s.Shrink(0),
					).Children(func() {
						if showDot {
							ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(dotColor))
						}
						ui.Text(fmt.Sprintf("%s %d", label, count)).Style(
							s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(fg), s.NoWrap(true),
						)
					})
				}

				dirChip("all", app.TP("rtopo.dir_all"), allCnt, s.Palette.Accent, false)
				dirChip("outbound", app.TP("rtopo.dir_outbound"), outCnt, s.Hex("#22d3ee"), true)
				dirChip("inbound", app.TP("rtopo.dir_inbound"), inCnt, s.Hex("#a78bfa"), true)
				dirChip("listening", app.TP("rtopo.dir_listening"), listenCnt, s.Hex("#fbbf24"), true)

				if focusNIC != "" || focusPeer != "" || focusListen {
					ChipButton(app.TP("rtopo.focus_clear"), app.TP("rtopo.focus_clear"), true, func() {
						st.FocusNIC.Set("")
						st.FocusPeerIP.Set("")
						st.FocusListenOnly.Set(false)
						st.bump()
					})
				}
			})

			ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))

			SecondaryButtonSM(app.T("rtopo.expand_all"), func() {
				st.CollapsedIDs.Set(map[string]bool{})
				st.bump()
			})
			SecondaryButtonSM(app.T("rtopo.collapse_gw"), func() {
				snap := st.Snapshot.Peek()
				m := map[string]bool{}
				if snap != nil {
					m = nettopo.DefaultCollapsedNodes(*snap)
				}
				st.CollapsedIDs.Set(m)
				st.bump()
			})
			SecondaryButtonSM(app.T("rtopo.collapse_nic"), func() {
				snap := st.Snapshot.Peek()
				m := map[string]bool{}
				if snap != nil {
					for _, nic := range snap.NICs {
						m["nic:"+nic.Name] = true
					}
				}
				st.CollapsedIDs.Set(m)
				st.bump()
			})
		})

		// Right group: Protocol filter + Search input + Packet Analyzer drawer toggle
		ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
			protoVals := []string{"all", "HTTPS", "HTTP", "SSH", "DNS", "PostgreSQL", "Redis", "gRPC", "TCP", "UDP"}
			ui.SelectNamed(st.ProtoFilter, protoVals, func(v string) string {
				if v == "all" {
					return app.TP("rtopo.proto_all")
				}
				return v
			}).Style(
				s.Width(104), s.Height(24), s.FontSize(10.5), s.Radius(4),
			)

			ui.TextInput(st.SearchQuery).
				Placeholder(app.TP("rtopo.search_ph")).
				Style(
					s.Width(160), s.Height(24), s.FontSize(10.5), s.Radius(4), s.Padding(0, 8),
				)

			ui.Dynamic(func() {
				open := st.DrawerOpen.Get()
				capturing := st.Capturing.Get()
				lbl := app.TP("rtopo.drawer_toggle")
				if capturing {
					lbl = "● " + lbl
				}
				ChipButton(lbl, lbl, open || capturing, func() {
					st.DrawerOpen.Set(!open)
				})
			})
		})
	})
}

func renderRemoteTopoCanvas(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, tree nettopo.TreeGraph, zoomPct int, selectedID string) {
	scale := float32(zoomPct) / 100.0
	if scale < 0.55 {
		scale = 0.55
	} else if scale > 1.35 {
		scale = 1.35
	}
	const topOffset float32 = 28

	ui.Box().Style(
		s.Grow(1), s.Height(s.Fill), s.MinWidth(0), s.MinHeight(0),
		s.Position(s.Relative), s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Scrollable dot-grid topology viewport
		ui.Box().Style(
			s.Width(s.Fill), s.Height(s.Fill), s.Overflow(s.ScrollBoth),
		).Children(func() {
			cw := tree.CanvasW * scale
			ch := (tree.CanvasH + topOffset + 40) * scale
			if cw < 960 {
				cw = 960
			}
			if ch < 520 {
				ch = 520
			}

			nodeByID := make(map[string]*nettopo.TreeNode, len(tree.Nodes))
			for _, n := range tree.Nodes {
				if n != nil {
					nodeByID[n.ID] = n
				}
			}

			ui.Box().Style(
				s.Width(cw), s.Height(ch), s.Shrink(0), s.Position(s.Relative),
			).Draw(func(p *ui.Painter, r ui.Rect) {
				// Dot-grid background
				step := float32(26) * scale
				if step < 14 {
					step = 14
				}
				gridDot := s.RGBA(128, 138, 168, 0.20)
				for gx := r.X + step; gx < r.X+r.W; gx += step {
					for gy := r.Y + step; gy < r.Y+r.H; gy += step {
						p.Fill(ui.Rect{X: gx, Y: gy, W: 1.5, H: 1.5}, gridDot, 1)
					}
				}

				// Distribute fan-out & fan-in edge ports cleanly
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
							return 0.26 + 0.48*float32(pos)/float32(n-1)
						}
					}
					return 0.5
				}

				for idx, e := range tree.Edges {
					fn, ok1 := nodeByID[e.FromID]
					tn, ok2 := nodeByID[e.ToID]
					if !ok1 || !ok2 {
						continue
					}
					x1 := r.X + (fn.X+fn.W)*scale
					y1 := r.Y + (fn.Y+topOffset+fn.H*portYFrac(outSlots[e.FromID], idx))*scale
					x2 := r.X + tn.X*scale
					y2 := r.Y + (tn.Y+topOffset+tn.H*portYFrac(inSlots[e.ToID], idx))*scale
					midX := (x1 + x2) * 0.5

					col := rtopoAccentColor(e.Accent)
					width := float32(1.7)
					incident := selectedID != "" && (e.FromID == selectedID || e.ToID == selectedID)
					if selectedID != "" {
						if incident {
							width = 2.4
						} else {
							col = col.Alpha(0.28)
						}
					}

					var path ui.Path
					path.MoveTo(x1, y1)
					path.CubeTo(midX, y1, midX, y2, x2, y2)
					if e.Dashed {
						path.Dash(0, 6*scale, 4*scale)
					}
					p.StrokePath(&path, width, col)

					// Source port dot & destination arrowhead
					dotD := float32(4.5) * scale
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
			}).Children(func() {
				// Column headers above the 4 tree levels (shifted below top-left floating stats)
				colLabels := [4]string{
					app.TP("rtopo.col_host"),
					app.TP("rtopo.col_nic"),
					app.TP("rtopo.col_hop"),
					app.TP("rtopo.col_peer"),
				}
				var colXs [4]float32
				colXs = [4]float32{28, 286, 566, 868}
				for _, n := range tree.Nodes {
					if n != nil && n.Level >= 0 && n.Level < 4 {
						colXs[n.Level] = n.X
					}
				}
				for i, lbl := range colLabels {
					ui.Text(lbl).Style(
						s.Position(s.Absolute),
						s.Left(colXs[i]*scale), s.Top(46*scale),
						s.FontSize(10.5), s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.TextMuted), s.NoWrap(true),
					)
				}

				// Mid-edge protocol + port badges
				for _, e := range tree.Edges {
					if e.Label == "" {
						continue
					}
					fn, ok1 := nodeByID[e.FromID]
					tn, ok2 := nodeByID[e.ToID]
					if !ok1 || !ok2 {
						continue
					}
					midX := ((fn.X + fn.W + tn.X) * 0.5) * scale
					midY := ((fn.Y + topOffset + fn.H*0.5 + tn.Y + topOffset + tn.H*0.5) * 0.5) * scale
					col := rtopoAccentColor(e.Accent)
					ui.Box().Style(
						s.Position(s.Absolute),
						s.Left(midX-34*scale), s.Top(midY-9*scale),
						s.Height(18), s.Padding(0, 6), s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(col.Alpha(0.55)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Text(e.Label).Style(
							s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(col), s.NoWrap(true),
						)
					})
				}

				// 4-Level interactive node cards with collapse/expand handles
				for _, nodeItem := range tree.Nodes {
					if nodeItem == nil {
						continue
					}
					n := nodeItem
					renderRemoteTopoNodeCard(st, n, scale, topOffset, n.ID == selectedID)
				}
			})
		})

		// Top-Left Floating Stats Bar
		renderRemoteTopoFloatingStats(app, st, snap, tree)

		// Bottom-Left Floating Zoom & Layout Controls
		renderRemoteTopoFloatingZoom(app, st, zoomPct)
	})
}

func renderRemoteTopoNodeCard(st *RemoteTopoUIState, n *nettopo.TreeNode, scale float32, topOffset float32, selected bool) {
	accent := rtopoAccentColor(n.AccentKind)
	bg := s.Palette.Surface
	borderCol := accent.Alpha(0.45)
	borderW := float32(1)
	if n.Dashed {
		bg = s.Hex("#f59e0b").Alpha(0.08)
		borderCol = s.Hex("#fbbf24").Alpha(0.75)
	}
	if selected {
		bg = accent.Alpha(0.14)
		borderCol = accent
		borderW = 2
	}

	x := n.X * scale
	y := (n.Y + topOffset) * scale
	w := n.W * scale
	h := n.H * scale

	ui.Box().Style(
		s.Position(s.Absolute),
		s.Left(x), s.Top(y), s.Width(w), s.Height(h),
		s.Radius(8), s.Background(bg),
		s.BorderWidth(borderW), s.BorderColor(borderCol),
		s.Shadow(s.BoxShadow{Y: 4, Blur: 12, Color: s.RGBA(0, 0, 0, 0.28)}),
		s.Cursor(s.CursorPointer),
	).OnClick(func() {
		st.SelectedNodeID.Set(n.ID)
	}).Children(func() {
		// Left semantic accent stripe
		ui.Box().Style(
			s.Position(s.Absolute), s.Left(0), s.Top(6), s.Bottom(6),
			s.Width(3), s.Radius(2), s.Background(accent),
		)

		ui.Column().Style(
			s.Width(s.Fill), s.Height(s.Fill), s.Padding(7, 10, 7, 12),
			s.Justify(s.Center), s.Gap(2), s.Overflow(s.Clip),
		).Children(func() {
			// Line 1: Title + Semantic Badge
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(4)).Children(func() {
				ui.Text(n.Title).Style(
					s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
					s.NoWrap(true), s.Overflow(s.Clip), s.Grow(1), s.MinWidth(0),
				)
				if n.Badge != "" {
					ui.Box().Style(
						s.Height(16), s.Padding(0, 5), s.Radius(3), s.Shrink(0),
						s.Background(accent.Alpha(0.18)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Text(n.Badge).Style(s.FontSize(9), s.FontWeight(s.Semibold), s.TextColor(accent), s.NoWrap(true))
					})
				}
			})

			// Line 2: Subtitle (IP/CIDR/Gateway/Bind)
			if n.Subtitle != "" {
				ui.Text(n.Subtitle).Style(
					s.FontSize(9.5), s.TextColor(s.Palette.TextMuted),
					s.NoWrap(true), s.Overflow(s.Clip),
				)
			}

			// Line 3: MetaLine (Throughput / MAC / Process / Port)
			if n.MetaLine != "" {
				ui.Text(n.MetaLine).Style(
					s.FontSize(9), s.TextColor(accent.Alpha(0.92)),
					s.NoWrap(true), s.Overflow(s.Clip),
				)
			}
		})

		// Right-edge Collapse / Expand Handle ("-" or "+N")
		if n.Collapsible {
			handleLabel := "-"
			handleW := float32(18)
			if n.Collapsed {
				if n.HiddenChildren > 0 {
					handleLabel = fmt.Sprintf("+%d", n.HiddenChildren)
					handleW = 26
				} else {
					handleLabel = "+"
				}
			}
			ui.ButtonBase().OnClick(func() {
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
			}).Style(
				s.Position(s.Absolute),
				s.Right(-handleW*0.5), s.Top(h*0.5-9),
				s.Width(handleW), s.Height(18), s.Radius(9),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(accent),
				s.Align(s.Center), s.Justify(s.Center),
				s.Hover(s.Background(accent), s.TextColor(s.Hex("#0f172a"))),
				s.Cursor(s.CursorPointer),
			).Children(func() {
				ui.Text(handleLabel).Style(s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(accent), s.NoWrap(true))
			})
		}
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

		ui.ButtonBase().OnClick(func() {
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

func renderRemoteTopoFloatingZoom(app *AppState, st *RemoteTopoUIState, zoomPct int) {
	ui.Row().Style(
		s.Position(s.Absolute), s.Left(14), s.Bottom(12),
		s.Height(28), s.Padding(0, 8), s.Radius(6),
		s.Align(s.Center), s.Gap(6),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.28)}),
	).Children(func() {
		SecondaryButtonSM("-", func() {
			if z := st.ZoomPercent.Peek() - 10; z >= 60 {
				st.ZoomPercent.Set(z)
			}
		})
		ui.Text(fmt.Sprintf("%d%%", zoomPct)).Style(
			s.Width(36), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
			s.NoWrap(true),
		)
		SecondaryButtonSM("+", func() {
			if z := st.ZoomPercent.Peek() + 10; z <= 130 {
				st.ZoomPercent.Set(z)
			}
		})
		ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
		SecondaryButtonSM(app.T("rtopo.fit_canvas"), func() {
			st.ZoomPercent.Set(65)
		})
		SecondaryButtonSM(app.T("rtopo.reset_layout"), func() {
			st.ZoomPercent.Set(70)
			st.CollapsedIDs.Set(map[string]bool{})
			st.FocusNIC.Set("")
			st.FocusPeerIP.Set("")
			st.FocusListenOnly.Set(false)
			st.DirFilter.Set("all")
			st.ProtoFilter.Set("all")
			st.SearchQuery.Set("")
			st.bump()
		})
	})
}

func renderRemoteTopoInspector(app *AppState, st *RemoteTopoUIState, snap *nettopo.HostTopologySnapshot, node *nettopo.TreeNode) {
	ui.Column().Style(
		s.Width(286), s.Shrink(0), s.Height(s.Fill), s.MinHeight(0),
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
				ui.ButtonBase().OnClick(func() {
					st.SelectedNodeID.Set("")
				}).Style(
					s.Width(22), s.Height(22), s.Radius(4), s.Align(s.Center), s.Justify(s.Center),
					s.TextColor(s.Palette.TextMuted), s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
					s.Cursor(s.CursorPointer),
				).Children(func() {
					ui.Icon(IconClose).Style(s.Width(11), s.Height(11))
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
			ui.Column().Style(s.Width(s.Fill), s.Padding(12, 14), s.Gap(12)).Children(func() {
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
						kvRow(app.TP("rtopo.kv_nic_state"), node.Badge)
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
						kvRow(app.TP("rtopo.kv_bind_addr"), node.Subtitle)
						kvRow(app.TP("rtopo.kv_exposure"), rtopoExposureLabel(app, node.Exposure))
						if node.Process != "" {
							kvRow(app.TP("rtopo.kv_process"), fmt.Sprintf("%s (pid %d)", node.Process, node.PID))
						}
					case nettopo.NodeKindPeer:
						kvRow(app.TP("rtopo.kv_peer_ip"), node.PeerIP)
						kvRow(app.TP("rtopo.kv_out_nic"), node.NICName)
						kvRow(app.TP("rtopo.kv_gateway_ip"), node.GatewayIP)
						kvRow(app.TP("rtopo.kv_direction"), string(node.Direction))
						if node.Process != "" {
							kvRow(app.TP("rtopo.kv_process"), fmt.Sprintf("%s (pid %d)", node.Process, node.PID))
						}
					default:
						kvRow(app.TP("rtopo.target_host"), node.Title)
						kvRow(app.TP("rtopo.kv_nic_ip"), node.Subtitle)
					}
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
								s.FontSize(10), s.Font("monospace"), s.TextColor(s.Hex("#93c5fd")),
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

				// Focus Mode Actions
				ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Wrap(true)).Children(func() {
					if node.NICName != "" && node.NICName != "wildcard" {
						nicName := node.NICName
						ChipButton(app.TP("rtopo.focus_nic"), nicName, st.FocusNIC.Peek() == nicName, func() {
							if st.FocusNIC.Peek() == nicName {
								st.FocusNIC.Set("")
							} else {
								st.FocusNIC.Set(nicName)
							}
							st.bump()
						})
					}
					ChipButton(app.TP("rtopo.focus_listening"), app.TP("rtopo.focus_listening"), st.FocusListenOnly.Peek(), func() {
						st.FocusListenOnly.Set(!st.FocusListenOnly.Peek())
						st.bump()
					})
					if node.PeerIP != "" {
						pIP := node.PeerIP
						ChipButton(app.TP("rtopo.focus_peer"), pIP, st.FocusPeerIP.Peek() == pIP, func() {
							if st.FocusPeerIP.Peek() == pIP {
								st.FocusPeerIP.Set("")
							} else {
								st.FocusPeerIP.Set(pIP)
							}
							st.bump()
						})
					}
				})

				// SSH Self-Loopback Guard toggle
				ui.Dynamic(func() {
					guard := st.ExcludeSSHLoopback.Get()
					ChipButton(app.TP("rtopo.kv_ssh_guard"), app.TP("rtopo.kv_ssh_guard"), guard, func() {
						st.ExcludeSSHLoopback.Set(!guard)
					})
				})
			})
		})

		// Pinned Bottom Capture CTA Footer
		var spec nettopo.CaptureSpec
		if snap != nil {
			spec = nettopo.BuildScopedCaptureSpec(*snap, node, st.ExcludeSSHLoopback.Peek())
		}
		ctaLabel := fmt.Sprintf(app.TP("rtopo.btn_capture_scope"), node.Title)
		if len(node.Title) > 18 {
			ctaLabel = app.TP("rtopo.btn_capture_start")
		}

		ui.Column().Style(
			s.Width(s.Fill), s.Shrink(0), s.Padding(10, 14), s.Gap(6),
			s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
			s.Background(s.Palette.Surface),
		).Children(func() {
			ui.Button(ctaLabel).Style(
				s.Width(s.Fill), s.Height(30), s.Radius(6),
				s.FontSize(11.5), s.FontWeight(s.Semibold),
				s.Background(s.Hex("#2563eb")), s.TextColor(s.Hex("#ffffff")),
				s.Hover(s.Background(s.Hex("#1d4ed8"))),
				s.Cursor(s.CursorPointer),
			).OnClick(func() {
				app.TriggerRemoteTopoCaptureForNode(node)
			})

			ui.Row().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
				SecondaryButtonSM(app.T("rtopo.btn_copy_cmd"), func() {
					cmdStr := spec.DirectCmd
					if snap != nil && (snap.Capture.Mode == nettopo.CaptureModeDirectSudoNOPASSWD || snap.Capture.Mode == nettopo.CaptureModeNeedsSudoPassword) {
						cmdStr = "sudo " + spec.DirectCmd
					}
					app.CopyTextToClipboard(cmdStr)
					st.CaptureStatusOK.Set(true)
					st.CaptureStatusText.Set(app.TP("rtopo.copied_cmd"))
				})
				SecondaryButtonSM(app.T("rtopo.btn_open_full_pcap"), func() {
					app.OpenRemoteTcpdumpDialog(app.resolveRemoteTopoTargetTab())
				})
			})
		})
	})
}

func renderRemoteTopoCaptureDrawer(app *AppState, st *RemoteTopoUIState) {
	ui.Column().Style(
		s.Width(s.Fill), s.Height(236), s.Shrink(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.BorderStrong),
	).Children(func() {
		// Drawer Header Toolbar
		ui.Row().Style(
			s.Width(s.Fill), s.Height(36), s.Shrink(0), s.Padding(0, 14),
			s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0)).Children(func() {
				ui.Icon(IconBolt).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex("#38bdf8")))
				ui.Text(app.T("rtopo.drawer_title")).Style(
					s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.NoWrap(true),
				)

				ui.Dynamic(func() {
					capturing := st.Capturing.Get()
					paused := st.Paused.Get()
					pkts := st.Packets.Get()
					totalBytes := st.TotalCaptureBytes.Get()

					badgeText := app.TP("rtopo.status_idle")
					badgeCol := s.Palette.TextMuted
					if capturing && paused {
						badgeText = app.TP("rtopo.status_paused")
						badgeCol = s.Hex("#fbbf24")
					} else if capturing {
						badgeText = app.TP("rtopo.status_live")
						badgeCol = s.Hex("#34d399")
					}
					ui.Box().Style(
						s.Height(18), s.Padding(0, 7), s.Radius(9),
						s.Background(badgeCol.Alpha(0.16)),
						s.Align(s.Center), s.Justify(s.Center),
					).Children(func() {
						ui.Text(badgeText).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(badgeCol), s.NoWrap(true))
					})

					ui.Text(fmt.Sprintf("%d pkts · %s", len(pkts), formatShortBytes(totalBytes))).Style(
						s.FontSize(10.5), s.Font("monospace"), s.TextColor(s.Palette.TextMuted), s.NoWrap(true),
					)
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(func() {
				ui.Dynamic(func() {
					paused := st.Paused.Get()
					lbl := app.T("rtopo.btn_pause")
					if paused {
						lbl = app.T("rtopo.btn_resume")
					}
					SecondaryButtonSM(lbl, func() {
						st.Paused.Set(!paused)
					})
				})
				SecondaryButtonSM(app.T("rtopo.btn_clear"), func() {
					st.Packets.Set([]netdiag.DiagPacketRow{})
					st.SelectedPacketSeq.Set(0)
					st.TotalCaptureBytes.Set(0)
				})
				SecondaryButtonSM(app.T("rtopo.btn_export_pcap"), func() {
					app.ExportRemoteTopoPCAP()
				})
				DangerButtonSM(app.T("rtopo.btn_stop"), func() {
					app.StopRemoteTopoCapture()
				})
				ui.ButtonBase().OnClick(func() {
					st.DrawerOpen.Set(false)
				}).Style(
					s.Width(22), s.Height(22), s.Radius(4), s.Align(s.Center), s.Justify(s.Center),
					s.TextColor(s.Palette.TextMuted), s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
					s.Cursor(s.CursorPointer),
				).Children(func() {
					ui.Icon(IconClose).Style(s.Width(11), s.Height(11))
				})
			})
		})

		// Drawer Split Body: Left 70% Packet Table | Right 30% Protocol Dissector & Hex View
		ui.Dynamic(func() {
			rows := st.Packets.Get()
			selSeq := st.SelectedPacketSeq.Get()
			var selRow *netdiag.DiagPacketRow
			for i := range rows {
				if rows[i].Seq == selSeq {
					selRow = &rows[i]
					break
				}
			}

			ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
				// Left 70%: Packet Table
				ui.Column().Style(
					s.Grow(7), s.Height(s.Fill), s.MinWidth(0), s.MinHeight(0),
					s.BorderWidth(0, 1, 0, 0), s.BorderColor(s.Palette.Border),
				).Children(func() {
					// Table Header
					ui.Row().Style(
						s.Width(s.Fill), s.Height(24), s.Shrink(0), s.Padding(0, 10),
						s.Align(s.Center), s.Gap(8),
						s.Background(s.Palette.Background),
						s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
					).Children(func() {
						hdrCell := func(lbl string, w float32, grow float32) {
							stList := []s.Attr{s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.NoWrap(true)}
							if w > 0 {
								stList = append(stList, s.Width(w), s.Shrink(0))
							}
							if grow > 0 {
								stList = append(stList, s.Grow(grow), s.MinWidth(0))
							}
							ui.Text(lbl).Style(stList...)
						}
						hdrCell("#", 26, 0)
						hdrCell("Time", 52, 0)
						hdrCell("Source", 118, 0)
						hdrCell("Destination", 118, 0)
						hdrCell("Proto", 42, 0)
						hdrCell("Len", 34, 0)
						hdrCell("Info", 0, 1)
					})

					if len(rows) == 0 {
						ui.Box().Style(s.Width(s.Fill), s.Grow(1), s.Padding(16), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
							ui.Text(app.T("rtopo.drawer_empty")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						})
					} else {
						ui.ScrollView().KeepScrollbars(true).Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
							ui.Column().Style(s.Width(s.Fill)).Children(func() {
								for i := range rows {
									r := rows[i]
									isSel := r.Seq == selSeq
									rowBg := s.Palette.Surface
									if i%2 == 1 {
										rowBg = s.Palette.Background.Alpha(0.45)
									}
									if isSel {
										rowBg = s.Palette.Accent.Alpha(0.18)
									}
									protoCol := rtopoProtoColor(r.Proto)
									ui.Row().OnClick(func() {
										st.SelectedPacketSeq.Set(r.Seq)
									}).Style(
										s.Width(s.Fill), s.Height(23), s.Padding(0, 10),
										s.Align(s.Center), s.Gap(8), s.Background(rowBg),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
										s.Cursor(s.CursorPointer),
									).Children(func() {
										ui.Text(strconv.FormatUint(r.Seq, 10)).Style(s.Width(26), s.Shrink(0), s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.TextMuted))
										tTxt := r.TimeText
										if tTxt == "" {
											tTxt = fmt.Sprintf("%.3fs", r.RelSec)
										}
										ui.Text(tTxt).Style(s.Width(52), s.Shrink(0), s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
										ui.Text(r.Source).Style(s.Width(118), s.Shrink(0), s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.Text), s.NoWrap(true), s.Overflow(s.Clip))
										ui.Text(r.Dest).Style(s.Width(118), s.Shrink(0), s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.Text), s.NoWrap(true), s.Overflow(s.Clip))
										ui.Text(r.Proto).Style(s.Width(34), s.Shrink(0), s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(protoCol), s.NoWrap(true))
										ui.Text(strconv.Itoa(r.Length)).Style(s.Width(34), s.Shrink(0), s.FontSize(10), s.Font("monospace"), s.TextColor(s.Palette.TextMuted))
										ui.Text(r.Summary).Style(s.Grow(1), s.MinWidth(0), s.FontSize(10), s.TextColor(s.Palette.Text), s.NoWrap(true), s.Overflow(s.Clip))
									})
								}
							})
						})
					}
				})

				// Right 30%: L2-L7 Dissector & Hex Dump
				ui.Column().Style(
					s.Width(248), s.Shrink(0), s.Height(s.Fill), s.MinHeight(0),
					s.Background(s.Palette.Background),
				).Children(func() {
					ui.Row().Style(
						s.Width(s.Fill), s.Height(24), s.Shrink(0), s.Padding(0, 10),
						s.Align(s.Center), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("rtopo.dissector_title")).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
					})

					if selRow == nil {
						ui.Box().Style(s.Width(s.Fill), s.Grow(1), s.Padding(12)).Children(func() {
							ui.Text(app.T("rtopo.dissector_empty")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.LineHeight(1.5))
						})
					} else {
						ui.ScrollView().KeepScrollbars(true).Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
							ui.Column().Style(s.Width(s.Fill), s.Padding(8, 10), s.Gap(6)).Children(func() {
								for _, layer := range selRow.Layers {
									ui.Column().Style(
										s.Width(s.Fill), s.Padding(5, 7), s.Radius(4), s.Gap(2),
										s.Background(s.Palette.Surface),
										s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Text(layer.Title).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#93c5fd")))
										for fi, fld := range layer.Fields {
											if fi >= 3 {
												break
											}
											ui.Text(fld.Key + ": " + fld.Value).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.NoWrap(true), s.Overflow(s.Clip))
										}
									})
								}
								if len(selRow.RawBytes) > 0 {
									hexLines := netdiag.FormatHexASCIIDump(selRow.RawBytes, -1, -1)
									var sb strings.Builder
									for i, hl := range hexLines {
										if i >= 8 {
											break
										}
										fmt.Fprintf(&sb, "%s  %-23s  %-23s  %s\n", hl.OffsetText, hl.HexLeft, hl.HexRight, hl.ASCIIText)
									}
									ui.Box().Style(
										s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
										s.Background(s.Palette.Surface),
										s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Text(strings.TrimRight(sb.String(), "\n")).Style(
											s.FontSize(9.5), s.Font("monospace"), s.TextColor(s.Palette.Text),
											s.LineHeight(1.35),
										)
									})
								}
							})
						})
					}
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
				ui.ButtonBase().OnClick(func() {
					st.ElevModalOpen.Set(false)
				}).Style(s.Width(24), s.Height(24), s.Radius(4), s.Align(s.Center), s.Justify(s.Center), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Icon(IconClose).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.TextMuted))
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

			optCard(rtopoElevSetcap, app.TP("rtopo.elev_opt_setcap"), app.TP("rtopo.elev_opt_setcap_desc"))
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
					ui.Text(preview).Style(s.FontSize(10), s.Font("monospace"), s.TextColor(s.Hex("#93c5fd")), s.LineHeight(1.4))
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
				ui.Button(app.T("rtopo.elev_confirm")).Style(
					s.Height(28), s.Padding(0, 14), s.Radius(5),
					s.FontSize(11), s.FontWeight(s.Semibold),
					s.Background(s.Hex("#2563eb")), s.TextColor(s.Hex("#ffffff")),
					s.Hover(s.Background(s.Hex("#1d4ed8"))),
					s.Cursor(s.CursorPointer),
				).OnClick(func() {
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
				ui.ButtonBase().OnClick(func() {
					st.UnsupModalOpen.Set(false)
				}).Style(s.Width(24), s.Height(24), s.Radius(4), s.Align(s.Center), s.Justify(s.Center), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Icon(IconClose).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.TextMuted))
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
				ui.Button(app.T("rtopo.unsup_close")).Style(
					s.Height(28), s.Padding(0, 14), s.Radius(5),
					s.FontSize(11), s.FontWeight(s.Semibold),
					s.Background(s.Hex("#2563eb")), s.TextColor(s.Hex("#ffffff")), s.Hover(s.Background(s.Hex("#1d4ed8"))),
					s.Cursor(s.CursorPointer),
				).OnClick(func() {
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
