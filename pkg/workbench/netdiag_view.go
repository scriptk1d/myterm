/**
 * @file netdiag_view.go
 * @brief Full-screen Main-View Wireshark-Grade Packet Capture, L2-L7 Protocol Dissector, TCP/UDP Stream Follower,
 *        Traffic Statistics, and Binary `.pcap` Workbench (`TabKindPacket`), supporting resizable side-by-side
 *        terminal splits, Remote SSH & Local `tcpdump -nn -U -w -` streaming, Sudo Password Modal interception,
 *        and `.pcap` open/drag-drop/save.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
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

	"myterm/pkg/netdiag"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

const netDiagLocalTargetID = "__local__"

// NetDiagUIState holds reactive state for the Main-View Wireshark Packet Capture & Protocol Analyzer Workbench.
type NetDiagUIState struct {
	Open           *ui.Signal[bool]
	PacketTabID    *ui.Signal[string]
	TargetTabID    *ui.Signal[string]
	Interface      *ui.Signal[string]
	Proto          *ui.Signal[string]
	HostFilter     *ui.Signal[string]
	PortFilter     *ui.Signal[string]
	CustomBPF      *ui.Signal[string]
	SnapLenStr     *ui.Signal[string]
	MaxPacketsStr  *ui.Signal[string]
	DurationStr    *ui.Signal[string]
	Direction      *ui.Signal[string]
	BufferSizeStr  *ui.Signal[string]
	NoPromisc      *ui.Signal[bool]
	ResolveNames   *ui.Signal[bool]
	BPFAppendMode  *ui.Signal[bool]
	ExcludeSSHPort *ui.Signal[bool]
	UseSudo        *ui.Signal[bool]
	SudoPass       *ui.Signal[string]
	ConfigExpanded *ui.Signal[bool]

	// Wireshark Main-View Sub-Tabs & Resizable Pane Ratios
	ViewTab              *ui.Signal[string] // "packets", "stream", "hierarchy", "conversations"
	TopTableSplitPct     *ui.Signal[float32]
	BottomDetailSplitPct *ui.Signal[float32]

	// Display Filter, Selection, Protocol Tree Expansion & Byte Range Highlighting
	Running         *ui.Signal[bool]
	TableFilter     *ui.Signal[string]
	SelectedSeq     *ui.Signal[uint64]
	ExpandedLayers  *ui.Signal[map[string]bool]
	HighlightStart  *ui.Signal[int]
	HighlightEnd    *ui.Signal[int]
	FollowStreamID  *ui.Signal[int]
	StreamViewMode  *ui.Signal[string] // "ascii" or "hex"
	LoadedPCAPPath  *ui.Signal[string]
	CaptureLinkType *ui.Signal[uint32]

	Rows               *ui.Signal[[]netdiag.DiagPacketRow]
	StatusText         *ui.Signal[string]
	StatusOK           *ui.Signal[bool]
	SavedToPCAP        *ui.Signal[bool]
	CloseSaveModalOpen *ui.Signal[bool]

	mu                 sync.Mutex
	cancelFn           context.CancelFunc
	pendingCloseAction func()
	runSeq             atomic.Uint64
}

// NewNetDiagUIState initializes the Main-View Packet Capture & Protocol Analyzer state.
func NewNetDiagUIState() *NetDiagUIState {
	defaultExpanded := map[string]bool{
		"frame": true,
		"eth":   false,
		"sll":   false,
		"ip":    true,
		"ipv6":  true,
		"arp":   true,
		"tcp":   true,
		"udp":   true,
		"icmp":  true,
		"http":  true,
		"tls":   true,
		"dns":   true,
		"ssh":   true,
	}
	return &NetDiagUIState{
		Open:                 ui.NewSignal(false),
		PacketTabID:          ui.NewSignal(""),
		TargetTabID:          ui.NewSignal(""),
		Interface:            ui.NewSignal("any"),
		Proto:                ui.NewSignal("all"),
		HostFilter:           ui.NewSignal(""),
		PortFilter:           ui.NewSignal(""),
		CustomBPF:            ui.NewSignal(""),
		SnapLenStr:           ui.NewSignal("65535"),
		MaxPacketsStr:        ui.NewSignal("500"),
		DurationStr:          ui.NewSignal("0"),
		Direction:            ui.NewSignal("inout"),
		BufferSizeStr:        ui.NewSignal("0"),
		NoPromisc:            ui.NewSignal(false),
		ResolveNames:         ui.NewSignal(false),
		BPFAppendMode:        ui.NewSignal(false),
		ExcludeSSHPort:       ui.NewSignal(true),
		UseSudo:              ui.NewSignal(false),
		SudoPass:             ui.NewSignal(""),
		ConfigExpanded:       ui.NewSignal(true),
		ViewTab:              ui.NewSignal("packets"),
		TopTableSplitPct:     ui.NewSignal[float32](52),
		BottomDetailSplitPct: ui.NewSignal[float32](52),
		Running:              ui.NewSignal(false),
		TableFilter:          ui.NewSignal(""),
		SelectedSeq:          ui.NewSignal[uint64](0),
		ExpandedLayers:       ui.NewSignalFunc(defaultExpanded, nil),
		HighlightStart:       ui.NewSignal(-1),
		HighlightEnd:         ui.NewSignal(-1),
		FollowStreamID:       ui.NewSignal(0),
		StreamViewMode:       ui.NewSignal("ascii"),
		LoadedPCAPPath:       ui.NewSignal(""),
		CaptureLinkType:      ui.NewSignal[uint32](netdiag.LinkTypeEthernet),
		Rows:                 ui.NewSignalFunc([]netdiag.DiagPacketRow{}, nil),
		StatusText:           ui.NewSignal(""),
		StatusOK:             ui.NewSignal(true),
		SavedToPCAP:          ui.NewSignal(false),
		CloseSaveModalOpen:   ui.NewSignal(false),
	}
}

func (a *AppState) findOpenPacketAnalyzerTab() *TabSession {
	if a == nil {
		return nil
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindPacket {
			return t
		}
	}
	return nil
}

func (a *AppState) ensurePacketAnalyzerTabMounted() *TabSession {
	if existing := a.findOpenPacketAnalyzerTab(); existing != nil {
		a.NetDiag.PacketTabID.Set(existing.ID)
		return existing
	}
	subKey := "netdiag.title"
	if a.NetDiag.TargetTabID.Peek() == netDiagLocalTargetID {
		subKey = "netdiag.title_local"
	}
	tab := a.newBlankTab(a.TP("netdiag.tab_title"), a.TP(subKey), "", "#8b5cf6", ViewModeVT)
	tab.Kind = TabKindPacket
	tab.BoundServerTabID = a.NetDiag.TargetTabID.Peek()
	tab.StateText.Set("pcap")
	a.mountTab(tab)
	a.NetDiag.PacketTabID.Set(tab.ID)
	return tab
}

// closePacketTabSilentForTransfer unmounts TabKindPacket without stopping an active capture or clearing rows,
// allowing seamless container transitions between Main Tab, Floating Sub-Window, and Detached OS Window.
func (a *AppState) closePacketTabSilentForTransfer() {
	if a == nil {
		return
	}
	pktTab := a.findOpenPacketAnalyzerTab()
	if pktTab == nil {
		return
	}
	tabID := pktTab.ID
	a.closeDetachedTabWindowOnly(tabID)
	if a.IsTabFloatingPeek(tabID) {
		a.DockFloatingTabBack(tabID)
	}
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil {
		a.CloseSplitPane(tabID)
	} else if a.WorkspaceSplitAxis.Peek() != "" {
		if a.PrimaryTabID.Peek() == tabID {
			sec := a.SecondaryTabID.Peek()
			a.PrimaryTabID.Set(sec)
			a.SecondaryTabID.Set("")
			a.WorkspaceSplitAxis.Set("")
			a.FocusedPane.Set(0)
		} else if a.SecondaryTabID.Peek() == tabID {
			a.SecondaryTabID.Set("")
			a.WorkspaceSplitAxis.Set("")
			a.FocusedPane.Set(0)
		}
	}
	cur := a.Tabs.Peek()
	next := make([]*TabSession, 0, len(cur))
	for _, t := range cur {
		if t != nil && t.ID != tabID {
			next = append(next, t)
		}
	}
	a.Tabs.Set(next)
	if a.NetDiag != nil && a.NetDiag.PacketTabID != nil && a.NetDiag.PacketTabID.Peek() == tabID {
		a.NetDiag.PacketTabID.Set("")
	}
	if a.ActiveTabID.Peek() == tabID {
		if len(next) > 0 {
			a.SetActiveTab(next[len(next)-1].ID)
		} else {
			a.ActiveTabID.Set("")
		}
	}
}

// SyncNetDiagTabLifecycle keeps `NetDiag.Open` and the Main-View `TabKindPacket` workspace tab bidirectionally synced.
func SyncNetDiagTabLifecycle(app *AppState) {
	if app == nil || app.NetDiag == nil {
		return
	}
	nd := app.NetDiag
	wasOpen := nd.Open.Peek()
	ui.Effect(func() {
		openNow := nd.Open.Get()
		if openNow && !wasOpen {
			if app.findOpenPacketAnalyzerTab() == nil {
				_ = app.ensurePacketAnalyzerTabMounted()
			}
		} else if !openNow && wasOpen {
			if nd.Running.Peek() {
				app.StopRemoteTcpdumpDiagnostic()
			}
			if pktTab := app.findOpenPacketAnalyzerTab(); pktTab != nil {
				app.CloseTab(pktTab.ID)
			}
		}
		wasOpen = openNow
	})
}

// OpenRemoteTcpdumpDialog opens (or focuses) the full-screen Main-View Wireshark Packet Capture & Protocol Analyzer tab.
func (a *AppState) OpenRemoteTcpdumpDialog(preferredTab *TabSession) {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	var chosen *TabSession
	if preferredTab != nil && isConnectedSSHTab(preferredTab) {
		chosen = preferredTab
	} else if cur := a.ActiveTab(); isConnectedSSHTab(cur) {
		chosen = cur
	} else {
		for _, t := range a.Tabs.Peek() {
			if isConnectedSSHTab(t) {
				chosen = t
				break
			}
		}
	}
	if chosen != nil {
		nd.TargetTabID.Set(chosen.ID)
		if PeekTabTargetOS(chosen) == "windows" {
			nd.UseSudo.Set(false)
		} else if u := extractSSHUserFromURI(chosen.RawURI); u != "" && u != "root" {
			nd.UseSudo.Set(true)
		}
	} else if nd.TargetTabID.Peek() == "" {
		if (preferredTab != nil && preferredTab.IsLocalTerm) || (a.ActiveTab() != nil && a.ActiveTab().IsLocalTerm) {
			nd.TargetTabID.Set(netDiagLocalTargetID)
			if runtime.GOOS != "windows" && os.Geteuid() != 0 {
				nd.UseSudo.Set(true)
			}
		}
	}

	if a.IsPanelDetachedOSPeek(PanelPacket) {
		a.closeDetachedPanelSilentForTransfer(PanelPacket)
	}
	if a.IsPanelFloatingPeek(PanelPacket) {
		a.MovePanelToZone(PanelPacket, ZoneHidden)
	}
	pktTab := a.ensurePacketAnalyzerTabMounted()
	a.SetActiveTab(pktTab.ID)
	nd.Open.Set(true)
}

// OpenPacketAnalyzerSplitRight mounts the Wireshark Packet Analyzer tab side-by-side to the right of the active terminal.
func (a *AppState) OpenPacketAnalyzerSplitRight(preferredTab *TabSession) {
	if a == nil || a.NetDiag == nil {
		return
	}
	anchor := preferredTab
	if anchor == nil || anchor.Kind == TabKindPacket {
		anchor = a.findTabByID(a.NetDiag.TargetTabID.Peek())
	}
	if anchor == nil || anchor.Kind == TabKindPacket {
		for _, t := range a.Tabs.Peek() {
			if t != nil && t.Kind != TabKindPacket {
				anchor = t
				break
			}
		}
	}
	if a.IsPanelDetachedOSPeek(PanelPacket) {
		a.closeDetachedPanelSilentForTransfer(PanelPacket)
	}
	if a.IsPanelFloatingPeek(PanelPacket) {
		a.MovePanelToZone(PanelPacket, ZoneHidden)
	}
	a.OpenRemoteTcpdumpDialog(anchor)
	pktTab := a.findOpenPacketAnalyzerTab()
	if anchor != nil && pktTab != nil && anchor.ID != pktTab.ID {
		a.WorkspaceSplitPct.Set(44)
		a.SplitRightWithTab(anchor.ID, pktTab.ID)
	}
}

// TogglePacketAnalyzerSideSplit toggles the Packet Analyzer between side-by-side split view and full-width main tab view.
func (a *AppState) TogglePacketAnalyzerSideSplit() {
	if a == nil || a.NetDiag == nil {
		return
	}
	pktTab := a.findOpenPacketAnalyzerTab()
	if pktTab == nil {
		a.OpenPacketAnalyzerSplitRight(a.ActiveTab())
		return
	}
	if a.IsWorkspaceSplit() {
		a.CloseWorkspaceSplit()
		a.SetActiveTab(pktTab.ID)
		return
	}
	a.OpenPacketAnalyzerSplitRight(nil)
}

// StopRemoteTcpdumpDiagnostic immediately cancels any in-flight remote or local `tcpdump` capture stream.
func (a *AppState) StopRemoteTcpdumpDiagnostic() {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	nd.mu.Lock()
	cancel := nd.cancelFn
	nd.cancelFn = nil
	nd.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	nd.Running.Set(false)
}

func isNetDiagTargetWindows(targetTab *TabSession, isLocal bool) bool {
	if isLocal {
		return runtime.GOOS == "windows"
	}
	return PeekTabTargetOS(targetTab) == "windows"
}

func isNetDiagTargetWindowsReactive(targetTab *TabSession, isLocal bool) bool {
	if isLocal {
		return runtime.GOOS == "windows"
	}
	if targetTab == nil {
		return false
	}
	return ResolveTabTargetOS(targetTab) == "windows"
}

func (a *AppState) currentNetDiagCaptureOptions(targetTab *TabSession, isLocal bool) netdiag.CaptureOptions {
	nd := a.NetDiag
	portNum := 0
	if pStr := strings.TrimSpace(nd.PortFilter.Peek()); pStr != "" {
		if pv, err := strconv.Atoi(pStr); err == nil {
			portNum = pv
		} else {
			portNum = -1
		}
	}
	maxStr := strings.ToLower(strings.TrimSpace(nd.MaxPacketsStr.Peek()))
	unlimitedPkts := false
	maxPkts := 0
	if maxStr == "" || maxStr == "0" || maxStr == "unlimited" || maxStr == "inf" {
		unlimitedPkts = true
	} else if pv, err := strconv.Atoi(maxStr); err == nil {
		if pv <= 0 {
			unlimitedPkts = true
		} else {
			maxPkts = pv
		}
	} else {
		maxPkts = 500
	}
	durSec := 0
	if nd.DurationStr != nil {
		durSec, _ = strconv.Atoi(strings.TrimSpace(nd.DurationStr.Peek()))
		if durSec < 0 {
			durSec = 0
		}
	}
	bufKB := 0
	if nd.BufferSizeStr != nil {
		bufKB, _ = strconv.Atoi(strings.TrimSpace(nd.BufferSizeStr.Peek()))
		if bufKB < 0 {
			bufKB = 0
		}
	}
	dirVal := "inout"
	if nd.Direction != nil && strings.TrimSpace(nd.Direction.Peek()) != "" {
		dirVal = nd.Direction.Peek()
	}
	noPromisc := nd.NoPromisc != nil && nd.NoPromisc.Peek()
	resolveNames := nd.ResolveNames != nil && nd.ResolveNames.Peek()
	snapLen, _ := strconv.Atoi(strings.TrimSpace(nd.SnapLenStr.Peek()))
	if snapLen <= 0 {
		snapLen = 65535
	}
	exclPort := 0
	if !isLocal && nd.ExcludeSSHPort.Peek() {
		if targetTab != nil {
			exclPort = extractSSHPortFromURI(targetTab.RawURI)
		}
		if exclPort <= 0 {
			if st := RemoteTopoState(a); st != nil {
				if snap := st.Snapshot.Peek(); snap != nil && snap.SSHPort > 0 {
					exclPort = snap.SSHPort
				}
			}
		}
		if exclPort <= 0 {
			exclPort = 22
		}
	}
	targetOS := "linux"
	if isNetDiagTargetWindows(targetTab, isLocal) {
		targetOS = "windows"
	} else if isLocal {
		targetOS = runtime.GOOS
	} else if targetTab != nil {
		if t := PeekTabTargetOS(targetTab); t != "" {
			targetOS = t
		}
	}
	useSudo := nd.UseSudo.Peek() && targetOS != "windows"
	sudoPW := nd.SudoPass.Peek()
	if sudoPW == "" && useSudo && targetTab != nil {
		sudoPW = a.CachedSessionSudoPassword(targetTab)
	}
	hasPass := useSudo && sudoPW != ""
	return netdiag.CaptureOptions{
		Interface:        nd.Interface.Peek(),
		Proto:            nd.Proto.Peek(),
		Host:             nd.HostFilter.Peek(),
		Port:             portNum,
		CustomBPF:        nd.CustomBPF.Peek(),
		ExcludeSSHPort:   exclPort,
		SnapLen:          snapLen,
		MaxPackets:       maxPkts,
		UnlimitedPackets: unlimitedPkts,
		DurationSec:      durSec,
		Direction:        dirVal,
		NoPromisc:        noPromisc,
		ResolveNames:     resolveNames,
		BufferSizeKB:     bufKB,
		UseSudo:          useSudo,
		HasSudoPass:      hasPass,
		BinaryPCAP:       true,
		TargetOS:         targetOS,
	}
}

// StartRemoteTcpdumpDiagnostic launches a live binary `.pcap` (`tcpdump -nn -U -w -`) capture over Remote SSH or Local host,
// automatically falling back to text-line parsing when the remote binary emits text output, and intercepting sudo prompts.
func (a *AppState) StartRemoteTcpdumpDiagnostic() {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	if nd.Running.Peek() {
		a.StopRemoteTcpdumpDiagnostic()
	}

	targetID := nd.TargetTabID.Peek()
	isLocal := targetID == netDiagLocalTargetID
	var targetTab *TabSession
	if !isLocal {
		targetTab = a.findTabByIDPeek(targetID)
		if !isConnectedSSHTab(targetTab) {
			if cur := a.ActiveTab(); isConnectedSSHTab(cur) {
				targetTab = cur
				nd.TargetTabID.Set(cur.ID)
			} else {
				for _, t := range a.Tabs.Peek() {
					if isConnectedSSHTab(t) {
						targetTab = t
						nd.TargetTabID.Set(t.ID)
						break
					}
				}
			}
		}
		if !isConnectedSSHTab(targetTab) {
			nd.StatusOK.Set(false)
			nd.StatusText.Set(a.TP("netdiag.err_no_ssh"))
			return
		}
	}

	opts := a.currentNetDiagCaptureOptions(targetTab, isLocal)
	remoteCmd, err := netdiag.BuildRemoteExecCommand(opts)
	if err != nil {
		nd.StatusOK.Set(false)
		nd.StatusText.Set(err.Error())
		return
	}
	dispCmd, _ := netdiag.BuildDisplayCommand(opts)

	var ctx context.Context
	var cancel context.CancelFunc
	if opts.DurationSec > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(opts.DurationSec)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	runID := nd.runSeq.Add(1)
	nd.mu.Lock()
	nd.cancelFn = cancel
	nd.mu.Unlock()

	nd.LoadedPCAPPath.Set("")
	nd.SavedToPCAP.Set(false)
	nd.Rows.Set([]netdiag.DiagPacketRow{})
	nd.SelectedSeq.Set(0)
	nd.HighlightStart.Set(-1)
	nd.HighlightEnd.Set(-1)
	nd.Running.Set(true)
	nd.StatusOK.Set(true)
	nd.StatusText.Set(a.TP("netdiag.status_running") + " — " + dispCmd)

	sudoPass := nd.SudoPass.Peek()
	if sudoPass == "" && opts.UseSudo && targetTab != nil {
		sudoPass = a.CachedSessionSudoPassword(targetTab)
	}
	var stdinReader io.Reader
	if opts.UseSudo && sudoPass != "" {
		stdinReader = strings.NewReader(sudoPass + "\n")
	}

	pr, pw := io.Pipe()
	var stderrBuf bytes.Buffer

	// Stream & dissect binary `.pcap` (or text fallback) in real time with 35ms UI batching
	var readerDone sync.WaitGroup
	readerDone.Add(1)
	go func() {
		defer readerDone.Done()
		defer pr.Close()

		const maxLiveCaptureRows = 50000
		var batchMu sync.Mutex
		var pending []netdiag.DiagPacketRow
		var flushScheduled atomic.Bool
		var backing []netdiag.DiagPacketRow

		flushNow := func() {
			batchMu.Lock()
			chunk := pending
			pending = nil
			batchMu.Unlock()
			if len(chunk) == 0 {
				return
			}
			a.PostUI(func() {
				if nd.runSeq.Load() != runID {
					return
				}
				if backing == nil {
					if cur := nd.Rows.Peek(); len(cur) > 0 {
						backing = make([]netdiag.DiagPacketRow, len(cur), max(len(cur)+len(chunk), 1024))
						copy(backing, cur)
					}
				}
				if len(chunk) >= maxLiveCaptureRows {
					tail := chunk[len(chunk)-maxLiveCaptureRows:]
					if cap(backing) < maxLiveCaptureRows {
						backing = make([]netdiag.DiagPacketRow, maxLiveCaptureRows)
					} else {
						backing = backing[:maxLiveCaptureRows]
					}
					copy(backing, tail)
				} else if len(backing)+len(chunk) > maxLiveCaptureRows {
					drop := len(backing) + len(chunk) - maxLiveCaptureRows
					keep := len(backing) - drop
					copy(backing, backing[drop:])
					backing = append(backing[:keep], chunk...)
				} else {
					backing = append(backing, chunk...)
				}
				view := backing[:len(backing):len(backing)]
				nd.Rows.Set(view)
				if nd.SelectedSeq.Peek() == 0 && len(view) > 0 {
					nd.SelectedSeq.Set(view[0].Seq)
				}
			})
		}

		exclPort := opts.ExcludeSSHPort
		maxWinPkts := 0
		if opts.TargetOS == "windows" && !opts.UnlimitedPackets && opts.MaxPackets > 0 {
			maxWinPkts = opts.MaxPackets
		}
		var keptCount int
		lt, _ := netdiag.ReadCaptureStream(pr, func(pkt netdiag.DiagPacketRow) {
			if exclPort > 0 && (pkt.SrcPort == exclPort || pkt.DstPort == exclPort) {
				return
			}
			if maxWinPkts > 0 {
				keptCount++
				if keptCount > maxWinPkts {
					cancel()
					return
				}
			}
			batchMu.Lock()
			pending = append(pending, pkt)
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
		a.PostUI(func() {
			if nd.runSeq.Load() == runID && lt != 0 {
				nd.CaptureLinkType.Set(lt)
			}
		})
	}()

	go func() {
		var execErr error
		targetLabel := a.TP("netdiag.local_target")
		if isLocal {
			if runtime.GOOS == "windows" {
				targetLabel = a.TP("netdiag.local_target_win")
				binPath, binKind := netdiag.ResolveLocalWindowsCaptureBinary()
				if binPath == "" {
					_, _ = stderrBuf.WriteString(netdiag.WindowsPCAPToolMissingSentinel)
					execErr = errors.New(netdiag.WindowsPCAPToolMissingSentinel)
				} else {
					args, aErr := netdiag.BuildWindowsCaptureArgs(binKind, opts)
					if aErr != nil {
						execErr = aErr
					} else {
						execBin := binPath
						if binKind == "pktmon" {
							execBin = "cmd.exe"
						}
						cmd := exec.CommandContext(ctx, execBin, args...)
						sysfallback.HideSubprocessWindow(cmd)
						cmd.Stdin = stdinReader
						cmd.Stdout = pw
						cmd.Stderr = &stderrBuf
						execErr = cmd.Run()
						if binKind == "pktmon" {
							cleanupCmd := exec.Command("cmd.exe", "/d", "/s", "/c", "pktmon stop >nul 2>nul & pktmon filter remove >nul 2>nul")
							sysfallback.HideSubprocessWindow(cleanupCmd)
							_ = cleanupCmd.Run()
						}
					}
				}
			} else {
				cmd := exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", remoteCmd)
				sysfallback.HideSubprocessWindow(cmd)
				cmd.Stdin = stdinReader
				cmd.Stdout = pw
				cmd.Stderr = &stderrBuf
				execErr = cmd.Run()
			}
		} else {
			sshSess := targetTab.Session().(*protocol.SSHSession)
			targetLabel = a.CompactTabLabel(targetTab)
			execErr = sshSess.ExecStream(ctx, remoteCmd, stdinReader, pw, &stderrBuf)
			if opts.TargetOS == "windows" {
				// Best-effort teardown so remote Windows ETW pktmon sessions and myterm_cap filters never leak on cancel/disconnect.
				cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, _ = sshSess.ExecCommand(cleanCtx, `cmd.exe /d /s /c "pktmon stop >nul 2>nul & pktmon filter remove >nul 2>nul"`)
				cleanCancel()
			}
		}
		_ = pw.Close()
		readerDone.Wait()
		cancel()

		a.PostUI(func() {
			if nd.runSeq.Load() != runID {
				return
			}
			nd.Running.Set(false)
			nd.mu.Lock()
			nd.cancelFn = nil
			nd.mu.Unlock()

			captured := len(nd.Rows.Peek())
			errDetail := strings.TrimSpace(stderrBuf.String())
			if execErr != nil && !errors.Is(execErr, context.Canceled) && !errors.Is(execErr, context.DeadlineExceeded) && captured == 0 {
				nd.StatusOK.Set(false)
				msg := execErr.Error()
				if errDetail != "" {
					msg = strings.Split(errDetail, "\n")[0]
				}
				combined := errDetail + " " + execErr.Error()
				if strings.Contains(combined, netdiag.WindowsPCAPToolMissingSentinel) ||
					(opts.TargetOS == "windows" && strings.Contains(strings.ToLower(combined), "not recognized")) {
					winMsg := a.TP("netdiag.win_missing_tool")
					nd.StatusText.Set(winMsg)
					a.StatusBanner.Set(winMsg)
					return
				}
				if isSudoersOrNoPrivsError(combined) {
					nd.StatusText.Set(a.TP("netdiag.err_prefix") + ": " + msg)
					a.downgradeRemoteTopoToNoPrivs(msg)
					if st := RemoteTopoState(a); st != nil {
						st.UnsupModalOpen.Set(true)
					}
					return
				}
				lowComb := strings.ToLower(combined)
				needsPerm := strings.Contains(lowComb, "operation not permitted") ||
					strings.Contains(lowComb, "you don't have permission") ||
					strings.Contains(lowComb, "permission denied")
				if opts.TargetOS != "windows" && ((opts.UseSudo && IsSudoPasswordRequiredError(combined)) || (!opts.UseSudo && needsPerm)) {
					nd.UseSudo.Set(true)
					nd.SudoPass.Set("")
					if targetTab != nil {
						a.SetCachedSessionSudoPassword(targetTab, "")
					}
					nd.StatusText.Set(a.TP("netdiag.err_prefix") + ": " + msg)
					a.RequestSudoPasswordModal(targetTab, dispCmd, msg, func(pw string) {
						nd.SudoPass.Set(pw)
						a.StartRemoteTcpdumpDiagnostic()
					})
					if a.IsPanelDetachedOSPeek(PanelPacket) && a.SudoUI != nil && a.SudoUI.HostWindowKey != nil {
						a.SudoUI.HostWindowKey.Set("panel:" + string(PanelPacket))
					}
					return
				}
				nd.StatusText.Set(a.TP("netdiag.err_prefix") + ": " + msg)
				return
			}
			nd.StatusOK.Set(true)
			msg := fmt.Sprintf(a.TP("netdiag.status_done_fmt"), captured, targetLabel)
			nd.StatusText.Set(msg)
			a.StatusBanner.Set(msg)
		})
	}()
}

// LoadNetDiagPCAP opens and dissects a local binary `.pcap` file into the Main-View Packet Analyzer Workbench.
func (a *AppState) LoadNetDiagPCAP(openPath string) (int, error) {
	if a == nil || a.NetDiag == nil {
		return 0, errors.New("netdiag unavailable")
	}
	openPath = strings.TrimSpace(openPath)
	if openPath == "" {
		return 0, errors.New("empty pcap path")
	}
	if a.NetDiag.Running.Peek() {
		a.StopRemoteTcpdumpDiagnostic()
	}
	rows, lt, err := netdiag.LoadPCAPFile(openPath)
	if err != nil && len(rows) == 0 {
		a.NetDiag.StatusOK.Set(false)
		a.NetDiag.StatusText.Set(err.Error())
		return 0, err
	}
	nd := a.NetDiag
	nd.CaptureLinkType.Set(lt)
	nd.LoadedPCAPPath.Set(openPath)
	nd.SavedToPCAP.Set(true)
	nd.Rows.Set(rows)
	nd.HighlightStart.Set(-1)
	nd.HighlightEnd.Set(-1)
	if len(rows) > 0 {
		nd.SelectedSeq.Set(rows[0].Seq)
		if rows[0].StreamID >= 0 {
			nd.FollowStreamID.Set(rows[0].StreamID)
		}
	} else {
		nd.SelectedSeq.Set(0)
	}
	msg := fmt.Sprintf(a.TP("netdiag.loaded_pcap_fmt"), len(rows), filepath.Base(openPath))
	nd.StatusOK.Set(true)
	nd.StatusText.Set(msg)
	a.StatusBanner.Set(msg)
	return len(rows), nil
}

// ExportNetDiagPCAP saves captured (or display-filtered, when `onlyFiltered` is true) packets to a standard Wireshark `.pcap` file.
func (a *AppState) ExportNetDiagPCAP(savePath string, onlyFiltered bool) (string, error) {
	if a == nil || a.NetDiag == nil {
		return "", errors.New("netdiag unavailable")
	}
	nd := a.NetDiag
	rows := nd.Rows.Peek()
	if onlyFiltered {
		rows = a.filteredNetDiagRowsSnapshot()
	}
	if len(rows) == 0 {
		return "", errors.New("no captured packets to export")
	}
	if strings.TrimSpace(savePath) == "" {
		dir := a.ResolvedZModemDownloadDir()
		savePath = filepath.Join(dir, fmt.Sprintf("myterm-capture-%s.pcap", time.Now().Format("20060102-150405")))
	}
	if err := os.MkdirAll(filepath.Dir(savePath), 0755); err != nil {
		return "", err
	}
	if err := netdiag.SavePCAPFile(savePath, rows); err != nil {
		return "", err
	}
	nd.SavedToPCAP.Set(true)
	msg := fmt.Sprintf(a.TP("netdiag.saved_pcap_fmt"), len(rows), savePath)
	nd.StatusOK.Set(true)
	nd.StatusText.Set(msg)
	a.StatusBanner.Set(msg)
	return savePath, nil
}

// ClearNetDiagRows releases all in-memory packet rows and resets selection state.
func (a *AppState) ClearNetDiagRows() {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	nd.Rows.Set([]netdiag.DiagPacketRow{})
	nd.SelectedSeq.Set(0)
	nd.HighlightStart.Set(-1)
	nd.HighlightEnd.Set(-1)
	nd.LoadedPCAPPath.Set("")
	nd.SavedToPCAP.Set(false)
}

// RequestClosePacketAnalyzer immediately stops any active capture subprocess/stream to prevent resource leaks.
// When unsaved packets are present, it opens a save-PCAP confirmation dialog before completing close;
// otherwise it clears captured rows and executes onConfirm immediately.
func (a *AppState) RequestClosePacketAnalyzer(onConfirm func()) {
	if a == nil || a.NetDiag == nil {
		if onConfirm != nil {
			onConfirm()
		}
		return
	}
	nd := a.NetDiag
	a.StopRemoteTcpdumpDiagnostic()
	if len(nd.Rows.Peek()) > 0 && !nd.SavedToPCAP.Peek() {
		// Ensure the modal host is visible across Detached OS Window, Floating Sub-Window, or Main Tab.
		if a.IsPanelDetachedOSPeek(PanelPacket) {
			a.FocusDetachedOSPanel(PanelPacket)
		} else if a.IsPanelFloatingPeek(PanelPacket) {
			if fw := a.FindFloatingWindow(PanelPacket); fw != nil && fw.Shaded != nil {
				fw.Shaded.Set(false)
			}
			a.BringFloatingToFront(PanelPacket)
		} else if pktTab := a.findOpenPacketAnalyzerTab(); pktTab != nil {
			a.SetActiveTab(pktTab.ID)
		}
		nd.mu.Lock()
		nd.pendingCloseAction = onConfirm
		nd.mu.Unlock()
		nd.CloseSaveModalOpen.Set(true)
		return
	}
	a.ClearNetDiagRows()
	if onConfirm != nil {
		onConfirm()
	}
}

// ConfirmDiscardAndClosePacketAnalyzer discards unsaved packet rows, closes the modal, and runs the pending close action.
func (a *AppState) ConfirmDiscardAndClosePacketAnalyzer() {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	nd.CloseSaveModalOpen.Set(false)
	nd.mu.Lock()
	fn := nd.pendingCloseAction
	nd.pendingCloseAction = nil
	nd.mu.Unlock()
	a.ClearNetDiagRows()
	if fn != nil {
		fn()
	}
}

// CancelClosePacketAnalyzer dismisses the save-PCAP confirmation modal without closing the analyzer window/tab.
func (a *AppState) CancelClosePacketAnalyzer() {
	if a == nil || a.NetDiag == nil {
		return
	}
	nd := a.NetDiag
	nd.CloseSaveModalOpen.Set(false)
	nd.mu.Lock()
	nd.pendingCloseAction = nil
	nd.mu.Unlock()
}

// ExportNetDiagCSV exports the currently captured diagnostic packet rows to a local CSV file.
func (a *AppState) ExportNetDiagCSV(savePath string) (string, error) {
	if a == nil || a.NetDiag == nil {
		return "", errors.New("netdiag unavailable")
	}
	rows := a.NetDiag.Rows.Peek()
	if len(rows) == 0 {
		return "", errors.New("no captured packets to export")
	}
	if strings.TrimSpace(savePath) == "" {
		dir := a.ResolvedZModemDownloadDir()
		savePath = filepath.Join(dir, fmt.Sprintf("myterm-tcpdump-%s.csv", time.Now().Format("20060102-150405")))
	}
	data, err := netdiag.ExportCSV(rows)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(savePath), 0755); err != nil {
		return "", err
	}
	if err := os.WriteFile(savePath, data, 0644); err != nil {
		return "", err
	}
	msg := a.TP("netdiag.exported_csv") + ": " + savePath
	a.NetDiag.StatusOK.Set(true)
	a.NetDiag.StatusText.Set(msg)
	a.StatusBanner.Set(msg)
	return savePath, nil
}

func (a *AppState) filteredNetDiagRowsSnapshot() []netdiag.DiagPacketRow {
	all := a.NetDiag.Rows.Peek()
	expr := strings.TrimSpace(a.NetDiag.TableFilter.Peek())
	if expr == "" {
		return all
	}
	fn, _ := netdiag.CompileDisplayFilter(expr)
	out := make([]netdiag.DiagPacketRow, 0, len(all))
	for _, r := range all {
		if fn(r) {
			out = append(out, r)
		}
	}
	return out
}

// FollowNetDiagStream switches to the Follow TCP/UDP Stream sub-view for `streamID`.
func (a *AppState) FollowNetDiagStream(streamID int) {
	if a == nil || a.NetDiag == nil || streamID < 0 {
		return
	}
	a.NetDiag.FollowStreamID.Set(streamID)
	a.NetDiag.ViewTab.Set("stream")
}

// RenderPacketAnalyzerTab renders the full-screen Main-View Wireshark Packet Capture & Protocol Analyzer Workbench.
func RenderPacketAnalyzerTab(app *AppState, _ *TabSession) {
	nd := app.NetDiag
	if nd == nil {
		return
	}

	filteredRows := ui.NewMemoFunc(func() []netdiag.DiagPacketRow {
		all := nd.Rows.Get()
		expr := strings.TrimSpace(nd.TableFilter.Get())
		if expr == "" {
			return all
		}
		fn, _ := netdiag.CompileDisplayFilter(expr)
		out := make([]netdiag.DiagPacketRow, 0, len(all))
		for _, r := range all {
			if fn(r) {
				out = append(out, r)
			}
		}
		return out
	}, nil)

	ui.Box().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.Position(s.Relative),
		s.Overflow(s.Clip),
	).Children(func() {
	ui.Column().
		OnFileDrop(func(files []string) {
			for _, f := range files {
				low := strings.ToLower(strings.TrimSpace(f))
				if strings.HasSuffix(low, ".pcap") || strings.HasSuffix(low, ".cap") || strings.HasSuffix(low, ".dmp") {
					_, _ = app.LoadNetDiagPCAP(f)
					return
				}
			}
			if len(files) > 0 {
				_, _ = app.LoadNetDiagPCAP(files[0])
			}
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Padding(10, 12),
			s.Gap(8),
			s.Overflow(s.Clip),
			s.Background(s.Palette.Background),
		).
		Children(func() {
			// 1. Top Workbench Header Bar (Main-View Title + Side-by-Side Split Toggle + Open/Save PCAP + Config Collapse)
			renderPacketAnalyzerHeader(app, nd, filteredRows)

			// 2. Collapsible Capture Target & BPF Controls Card
			ui.Show(nd.ConfigExpanded, func() {
				renderPacketCaptureConfigCard(app, nd)
			})

			// 3. Wireshark Display Filter Bar + Quick Filter Chips + 4 Sub-View Tabs
			renderPacketDisplayFilterAndSubTabs(app, nd, filteredRows)

			// 4. Active Analytical View Body (100% remaining workspace height)
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Grow(1),
				s.MinHeight(0),
				s.Overflow(s.Clip),
			).Children(func() {
				ui.Dynamic(func() {
					switch nd.ViewTab.Get() {
					case "stream":
						renderFollowStreamView(app, nd)
					case "hierarchy":
						renderProtocolHierarchyAndIOView(app, nd, filteredRows)
					case "conversations":
						renderEndpointsAndConversationsView(app, nd, filteredRows)
					default:
						renderPacketsAndDissectorThreePane(app, nd, filteredRows)
					}
				})
			})

			// 5. Compact Bottom Status & Telemetry Bar
			renderPacketAnalyzerFooter(app, nd, filteredRows)
		})
		ui.Dynamic(func() {
			if nd.CloseSaveModalOpen != nil && nd.CloseSaveModalOpen.Get() {
				renderNetDiagCloseSaveModal(app, nd, filteredRows)
			}
		})
	})
}

func renderNetDiagCloseSaveModal(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.Box().Style(
		s.Position(s.Absolute),
		s.Left(0), s.Top(0), s.Width(s.Fill), s.Height(s.Fill),
		s.Background(s.RGBA(0, 0, 0, 0.56)),
		s.Align(s.Center), s.Justify(s.Center),
		s.ZIndex(90),
	).Children(func() {
		ui.Column().Style(
			s.Width(420), s.MaxWidth(440),
			s.Padding(18, 20), s.Gap(12), s.Radius(10),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
			s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.45)}),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
				ui.Icon(IconServer).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Accent))
				ui.Text(app.T("netdiag.close_save_title")).Style(s.FontSize(14), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			})
			count := len(nd.Rows.Peek())
			ui.Text(fmt.Sprintf(app.T("netdiag.close_save_desc"), count)).Style(
				s.FontSize(12), s.TextColor(s.Palette.TextMuted),
			)
			ui.Row().Style(s.Width(s.Fill), s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Padding(6, 0, 0, 0)).Children(func() {
				GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
					app.CancelClosePacketAnalyzer()
				})
				GhostPillButton(app.T("netdiag.close_discard_btn"), app.TP("netdiag.close_discard_btn"), false, func() {
					app.ConfirmDiscardAndClosePacketAnalyzer()
				})
				ui.PrimaryButton(app.T("netdiag.close_save_btn")).OnClick(func() {
					defaultName := filepath.Join(app.ResolvedZModemDownloadDir(), fmt.Sprintf("myterm-capture-%s.pcap", time.Now().Format("20060102-150405")))
					app.OpenVisualFilePicker(PickerSaveFile, app.TP("netdiag.save_pcap_btn"), defaultName, []string{".pcap"}, func(chosen string) {
						onlyFiltered := strings.TrimSpace(nd.TableFilter.Peek()) != "" && len(filteredRows.Peek()) < len(nd.Rows.Peek())
						if _, err := app.ExportNetDiagPCAP(chosen, onlyFiltered); err == nil {
							app.ConfirmDiscardAndClosePacketAnalyzer()
						}
					})
					if app.IsPanelDetachedOSPeek(PanelPacket) && app.FilePicker != nil && app.FilePicker.HostWindowKey != nil {
						app.FilePicker.HostWindowKey.Set("panel:" + string(PanelPacket))
					}
				})
			})
		})
	})
}

func renderPacketAnalyzerHeader(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Wrap(true),
		s.Gap(8),
	).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.MinWidth(0)).Children(func() {
			ui.Icon(IconServer).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.Text(func() string {
				if nd.TargetTabID.Get() == netDiagLocalTargetID {
					return app.T("netdiag.title_local")
				}
				return app.T("netdiag.title")
			}).
				Style(s.FontSize(14), s.FontWeight(s.Semibold), s.SingleLine(true), s.Shrink(0))
			ui.Text(func() string { return app.T("netdiag.ws_badge") }).
				Style(
					s.FontSize(10.5),
					s.Padding(2, 7),
					s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.TextColor(s.Palette.Accent),
					s.SingleLine(true),
					s.MinWidth(0),
					s.MaxWidth(210),
				)
			ui.Dynamic(func() {
				if p := nd.LoadedPCAPPath.Get(); p != "" {
					ui.Text(filepath.Base(p)).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.TextColor(s.Palette.Success),
						s.SingleLine(true),
					)
				}
			})
		})

		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.MinWidth(0)).Children(func() {
			// Primary Capture Start / Stop Action + Live Indicator (always visible even when config is collapsed)
			ui.Dynamic(func() {
				running := nd.Running.Get()
				if running {
					cnt := len(nd.Rows.Get())
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Row().Style(
							s.Gap(5), s.Align(s.Center), s.Padding(3, 8), s.Radius(4),
							s.Background(s.Hex("#ef4444").Alpha(0.16)),
							s.BorderWidth(1), s.BorderColor(s.Hex("#ef4444").Alpha(0.55)),
						).Children(func() {
							ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex("#ef4444")))
							ui.Text(fmt.Sprintf("%d", cnt)).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#fca5a5")), s.SingleLine(true))
						})
						ui.ButtonBase().OnClick(func() {
							app.StopRemoteTcpdumpDiagnostic()
						}).Style(
							s.Height(26), s.Padding(0, 11), s.Radius(5),
							s.Align(s.Center), s.Justify(s.Center),
							s.Background(s.Hex("#dc2626")),
							s.Hover(s.Background(s.Hex("#b91c1c"))),
							s.Cursor(s.CursorPointer),
						).Children(func() {
							ui.Text(app.T("netdiag.stop_btn")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")), s.SingleLine(true))
						})
					})
				} else {
					ui.PrimaryButton(app.T("netdiag.start_btn")).OnClick(func() {
						app.StartRemoteTcpdumpDiagnostic()
					})
				}
			})
			GhostPillButton(app.T("workspace.clear"), app.TP("workspace.clear"), false, func() {
				app.ClearNetDiagRows()
			})
			ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))
			// Open .pcap file
			GhostPillButton(app.T("netdiag.open_pcap_btn"), app.TP("netdiag.open_pcap_btn"), false, func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("netdiag.open_pcap_btn"), app.ResolvedZModemDownloadDir(), []string{".pcap", ".cap", ".dmp"}, func(chosen string) {
					_, _ = app.LoadNetDiagPCAP(chosen)
				})
				if app.IsPanelDetachedOSPeek(PanelPacket) && app.FilePicker != nil && app.FilePicker.HostWindowKey != nil {
					app.FilePicker.HostWindowKey.Set("panel:" + string(PanelPacket))
				}
			})
			// Save .pcap file
			GhostPillButton(app.T("netdiag.save_pcap_btn"), app.TP("netdiag.save_pcap_btn"), false, func() {
				defaultName := filepath.Join(app.ResolvedZModemDownloadDir(), fmt.Sprintf("myterm-capture-%s.pcap", time.Now().Format("20060102-150405")))
				app.OpenVisualFilePicker(PickerSaveFile, app.TP("netdiag.save_pcap_btn"), defaultName, []string{".pcap"}, func(chosen string) {
					onlyFiltered := strings.TrimSpace(nd.TableFilter.Peek()) != "" && len(filteredRows.Peek()) < len(nd.Rows.Peek())
					_, _ = app.ExportNetDiagPCAP(chosen, onlyFiltered)
				})
				if app.IsPanelDetachedOSPeek(PanelPacket) && app.FilePicker != nil && app.FilePicker.HostWindowKey != nil {
					app.FilePicker.HostWindowKey.Set("panel:" + string(PanelPacket))
				}
			})
			// Export .csv
			GhostPillButton(app.T("export.csv"), app.TP("export.csv"), false, func() {
				_, _ = app.ExportNetDiagCSV("")
			})
			// Copy Report
			GhostPillButton(app.T("netdiag.copy_btn"), app.TP("netdiag.copy_btn"), false, func() {
				selTab := app.findTabByID(nd.TargetTabID.Peek())
				targetLbl := app.TP("netdiag.local_target")
				isLocal := nd.TargetTabID.Peek() == netDiagLocalTargetID
				if !isLocal && selTab != nil {
					targetLbl = app.CompactTabLabel(selTab)
				}
				dispCmd, _ := netdiag.BuildDisplayCommand(app.currentNetDiagCaptureOptions(selTab, isLocal))
				rep := netdiag.FormatPlainReport(targetLbl, dispCmd, filteredRows.Peek())
				app.CopyTextToClipboard(rep)
				nd.StatusOK.Set(true)
				nd.StatusText.Set(app.TP("netdiag.copied_ok"))
			})
			// Side-by-Side Resizable Split Next to Terminal
			ui.Dynamic(func() {
				isSplit := app.IsWorkspaceSplit()
				lbl := app.T("netdiag.split_right_btn")
				if isSplit {
					lbl = app.T("netdiag.split_full_btn")
				}
				GhostPillButton(lbl, lbl, isSplit, func() {
					app.TogglePacketAnalyzerSideSplit()
				})
			})
			// 1-Click Pop Out into Independent Native OS Window (hidden when already inside detached OS window)
			ui.Dynamic(func() {
				if app.IsPanelDetachedOS(PanelPacket) || app.IsPanelFloating(PanelPacket) {
					return
				}
				GhostPillButton(app.T("float.os_win_btn"), app.TP("float.os_win_menu"), false, func() {
					app.DetachPanelToOSWindow(PanelPacket)
				})
			})
			// Collapse / Expand Capture Config Card
			ui.Dynamic(func() {
				exp := nd.ConfigExpanded.Get()
				lbl := app.T("netdiag.toggle_cfg_show")
				if exp {
					lbl = app.T("netdiag.toggle_cfg_hide")
				}
				GhostPillButton(lbl, lbl, exp, func() {
					nd.ConfigExpanded.Update(func(v bool) bool { return !v })
				})
			})
		})
	})
}

func renderPacketCaptureConfigCard(app *AppState, nd *NetDiagUIState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(9, 12),
		s.Gap(7),
		s.Radius(5),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			if strings.TrimSpace(nd.TargetTabID.Peek()) == "" {
				nd.TargetTabID.Set(netDiagLocalTargetID)
			}
			activeTargetID := nd.TargetTabID.Get()
			isLocal := activeTargetID == netDiagLocalTargetID
			selTab := app.findTabByID(activeTargetID)
			isWinTarget := isNetDiagTargetWindowsReactive(selTab, isLocal)

			buildIfaceOpts := func() []string {
				ifaceOpts := []string{"any"}
				seenIf := map[string]bool{"any": true}
				if !isLocal && selTab != nil && selTab.HostInfo != nil {
					for _, nic := range selTab.HostInfo.Get().Nets {
						n := strings.TrimSpace(nic.Name)
						if n != "" && !seenIf[n] {
							seenIf[n] = true
							ifaceOpts = append(ifaceOpts, n)
						}
					}
				} else if isLocal {
					if nics, err := net.Interfaces(); err == nil {
						for _, nic := range nics {
							n := strings.TrimSpace(nic.Name)
							if n != "" && !seenIf[n] {
								seenIf[n] = true
								ifaceOpts = append(ifaceOpts, n)
							}
						}
					}
				}
				fallbackList := []string{"eth0", "lo", "ens33", "en0", "docker0"}
				if isWinTarget {
					fallbackList = []string{"1", "2", "Ethernet", "Wi-Fi"}
				}
				for _, fallbackIf := range fallbackList {
					if !seenIf[fallbackIf] {
						seenIf[fallbackIf] = true
						ifaceOpts = append(ifaceOpts, fallbackIf)
					}
				}
				return ifaceOpts
			}

			snapValues := []string{"65535", "1518", "256", "128", "96", "64"}
			snapLabels := map[string]string{
				"65535": app.T("netdiag.snap_full"),
				"1518":  app.T("netdiag.snap_1518"),
				"256":   app.T("netdiag.snap_256"),
				"128":   "128 B",
				"96":    app.T("netdiag.snap_96"),
				"64":    "64 B",
			}
			dirValues := []string{"inout", "in", "out"}
			dirLabels := map[string]string{
				"inout": app.TP("netdiag.dir_all"),
				"in":    app.TP("netdiag.dir_in"),
				"out":   app.TP("netdiag.dir_out"),
			}
			durValues := []string{"0", "15", "30", "60", "180", "300"}
			durLabels := map[string]string{
				"0":   app.TP("netdiag.unlimited"),
				"15":  "15s",
				"30":  "30s",
				"60":  "60s",
				"180": "3m",
				"300": "5m",
			}
			bufValues := []string{"0", "4096", "16384", "65536"}
			bufLabels := map[string]string{
				"0":     app.TP("netdiag.buf_default"),
				"4096":  "4 MB",
				"16384": "16 MB",
				"65536": "64 MB",
			}
			countPresetValues := []string{"0", "100", "500", "2000", "10000", "50000"}
			countPresetLabels := map[string]string{
				"0":     app.TP("netdiag.unlimited"),
				"100":   "100",
				"500":   "500",
				"2000":  "2000",
				"10000": "10000",
				"50000": "50000",
			}

			// Row 1A: Primary Capture Target, NIC, Protocol, Direction (zero overflow even in Right Split / 1280px)
			ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(140)).Children(func() {
					ui.Text(func() string {
						if isLocal {
							return app.T("netdiag.lbl_target_any")
						}
						return app.T("netdiag.lbl_target")
					}).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						var tabIDs []string
						titleByID := make(map[string]string)
						for _, t := range app.Tabs.Get() {
							if t == nil {
								continue
							}
							_ = t.SessionRev.Get()
							if isConnectedSSHTab(t) {
								tabIDs = append(tabIDs, t.ID)
								titleByID[t.ID] = app.CompactTabLabelReactive(t)
							}
						}
						tabIDs = append(tabIDs, netDiagLocalTargetID)
						if runtime.GOOS == "windows" {
							titleByID[netDiagLocalTargetID] = app.T("netdiag.local_target_win")
						} else {
							titleByID[netDiagLocalTargetID] = app.T("netdiag.local_target")
						}
						curTarget := nd.TargetTabID.Peek()
						if curTarget == "" || titleByID[curTarget] == "" {
							nd.TargetTabID.Set(tabIDs[0])
						}
						ui.SelectNamed(nd.TargetTabID, tabIDs, func(id string) string {
							if lbl := titleByID[id]; lbl != "" {
								return lbl
							}
							return id
						}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
				})
				ui.Column().Style(s.Gap(3), s.Width(116), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_iface")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Dynamic(func() { ui.Select(nd.Interface, buildIfaceOpts()).Style(s.Width(s.Fill), s.MinWidth(0)) })
				})
				ui.Column().Style(s.Gap(3), s.Width(86), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_proto")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Select(nd.Proto, []string{"all", "tcp", "udp", "icmp", "icmp6", "arp", "ip", "ip6", "vlan"}).Style(s.Width(s.Fill), s.MinWidth(0))
				})
				if !isWinTarget {
					ui.Column().Style(s.Gap(3), s.Width(82), s.Shrink(0)).Children(func() {
						ui.Text(app.T("netdiag.lbl_dir")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.SelectNamed(nd.Direction, dirValues, func(v string) string {
							if l := dirLabels[v]; l != "" {
								return l
							}
							return v
						}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
				}
			})

			// Row 1B: Capture Limits & Performance (SnapLen, Max Packets Preset/Custom/Unlimited, Duration, Buffer)
			ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(132)).Children(func() {
					ui.Text(app.T("netdiag.lbl_snaplen")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.SelectNamed(nd.SnapLenStr, snapValues, func(v string) string {
						if l := snapLabels[v]; l != "" {
							return l
						}
						return v
					}).Style(s.Width(s.Fill), s.MinWidth(0))
				})
				ui.Column().Style(s.Gap(3), s.Width(204), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_count")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Row().Style(s.Gap(4), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
						ui.TextInput(nd.MaxPacketsStr).
							Placeholder(app.TP("netdiag.count_ph")).
							Keyboard(ui.KeyboardNumber).
							Style(s.Width(82), s.Shrink(0))
						ui.SelectNamed(nd.MaxPacketsStr, countPresetValues, func(v string) string {
							l := countPresetLabels[v]
							if l == "" {
								l = v
							}
							return fmt.Sprintf(app.T("netdiag.preset_fmt"), l)
						}).Style(s.Width(118), s.Shrink(0))
					})
				})
				ui.Column().Style(s.Gap(3), s.Width(92), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_duration")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.SelectNamed(nd.DurationStr, durValues, func(v string) string {
						if l := durLabels[v]; l != "" {
							return l
						}
						return v
					}).Style(s.Width(s.Fill), s.MinWidth(0))
				})
				ui.Column().Style(s.Gap(3), s.Width(92), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_buffer")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.SelectNamed(nd.BufferSizeStr, bufValues, func(v string) string {
						if l := bufLabels[v]; l != "" {
							return l
						}
						return v
					}).Style(s.Width(s.Fill), s.MinWidth(0))
				})
			})

			// Row 2: Host, Port, Custom BPF, Capture Toggles, Start/Stop + Clear (wraps cleanly in narrow panes)
			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Width(124), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_host")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(nd.HostFilter).Placeholder("e.g. 10.0.0.8").Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Width(76), s.Shrink(0)).Children(func() {
					ui.Text(app.T("netdiag.lbl_port")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(nd.PortFilter).Placeholder("80 / 443").Keyboard(ui.KeyboardNumber).Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(140)).Children(func() {
					ui.Text(app.T("netdiag.lbl_bpf")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(nd.CustomBPF).Placeholder(app.T("netdiag.bpf_ph")).Style(s.Width(s.Fill))
				})
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Padding(0, 4, 5, 4), s.Shrink(0)).Children(func() {
					if !isLocal {
						ui.Checkbox(nd.ExcludeSSHPort, app.T("netdiag.excl_ssh"))
					}
					ui.Checkbox(nd.NoPromisc, app.T("netdiag.no_promisc"))
					if !isWinTarget {
						ui.Checkbox(nd.ResolveNames, app.T("netdiag.resolve_names"))
						ui.Checkbox(nd.UseSudo, "sudo")
					}
				})

			})

			if !isLocal && isWinTarget {
				ui.Text(app.T("netdiag.win_pktmon_notice")).Style(
					s.FontSize(10.5),
					s.TextColor(s.Hex("#f59e0b")),
					s.Padding(2, 4),
				)
			}

			// 1-Click Capture BPF Preset Chips (supports Replace or AND-combine mode)
			ui.Dynamic(func() {
				curBPF := strings.TrimSpace(nd.CustomBPF.Get())
				appendMode := nd.BPFAppendMode != nil && nd.BPFAppendMode.Get()
				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					GhostPillButton(app.T("netdiag.bpf_combine"), app.TP("netdiag.bpf_combine_tip"), appendMode, func() {
						if nd.BPFAppendMode != nil {
							nd.BPFAppendMode.Set(!appendMode)
						}
					})
					for _, bp := range []struct{ lbl, expr string }{
						{app.TP("netdiag.qf_no_ssh"), "not port 22"},
						{"HTTP/S", "port 80 or port 443"},
						{"DNS", "port 53"},
						{"ICMP", "icmp or icmp6"},
						{"ARP", "arp"},
						{"SYN/RST/FIN", "tcp[tcpflags] & (tcp-syn|tcp-rst|tcp-fin) != 0"},
						{app.TP("netdiag.qf_tls_hs"), "tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16"},
						{app.TP("netdiag.qf_db_cache"), "port 3306 or port 5432 or port 6379 or port 27017"},
						{"IPv4", "ip"},
						{"IPv6", "ip6"},
						{app.TP("netdiag.qf_large_pkt"), "greater 1024"},
					} {
						p := bp
						active := curBPF == p.expr || strings.Contains(curBPF, "("+p.expr+")")
						GhostPillButton(p.lbl, p.expr, active, func() {
							cur := strings.TrimSpace(nd.CustomBPF.Peek())
							if cur == p.expr {
								nd.CustomBPF.Set("")
								return
							}
							if nd.BPFAppendMode != nil && nd.BPFAppendMode.Peek() && cur != "" {
								wrapped := "(" + p.expr + ")"
								if strings.Contains(cur, wrapped) {
									return
								}
								if !strings.HasPrefix(cur, "(") || !strings.HasSuffix(cur, ")") {
									cur = "(" + cur + ")"
								}
								nd.CustomBPF.Set(cur + " and " + wrapped)
							} else {
								nd.CustomBPF.Set(p.expr)
							}
						})
					}
					GhostPillButton(app.T("netdiag.reset_filters"), app.TP("netdiag.reset_filters"), false, func() {
						nd.Proto.Set("all")
						nd.Direction.Set("inout")
						nd.HostFilter.Set("")
						nd.PortFilter.Set("")
						nd.CustomBPF.Set("")
					})
					GhostPillButton(app.T("netdiag.pathdiag_short"), app.TP("pdiag.title"), false, func() {
						if h := strings.TrimSpace(nd.HostFilter.Peek()); h != "" && app.PathDiagUI != nil {
							port := strings.TrimSpace(nd.PortFilter.Peek())
							if port == "" {
								port = "443"
							}
							app.PathDiagUI.Target.Set(h + ":" + port)
						}
						app.OpenPathDiagModal("tcping")
					})
				})
			})

			// Live Command Preview + 1-Click Copy (isolated in its own ui.Dynamic so typing Host/Port/BPF never unmounts TextInputs!)
			ui.Dynamic(func() {
				_ = nd.Interface.Get()
				_ = nd.Proto.Get()
				_ = nd.HostFilter.Get()
				_ = nd.PortFilter.Get()
				_ = nd.CustomBPF.Get()
				_ = nd.SnapLenStr.Get()
				_ = nd.MaxPacketsStr.Get()
				_ = nd.DurationStr.Get()
				_ = nd.Direction.Get()
				_ = nd.BufferSizeStr.Get()
				_ = nd.NoPromisc.Get()
				_ = nd.ResolveNames.Get()
				_ = nd.ExcludeSSHPort.Get()
				_ = nd.UseSudo.Get()
				previewCmd, cErr := netdiag.BuildDisplayCommand(app.currentNetDiagCaptureOptions(selTab, isLocal))
				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
					if cErr != nil {
						ui.Text(cErr.Error()).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					} else {
						ui.Text("$ " + previewCmd).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
						GhostPillButton(app.T("netdiag.copy_cmd"), previewCmd, false, func() {
							app.CopyTextToClipboard(previewCmd)
							nd.StatusOK.Set(true)
							nd.StatusText.Set(app.TP("netdiag.copied_ok"))
						})
					}
				})
			})
		})
	})
}

func renderPacketDisplayFilterAndSubTabs(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
		// Row 1: Wireshark Display Filter Input + Syntax Indicator + Quick Filter Chips
		ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
			ui.Box().Style(s.Grow(1), s.MinWidth(180)).Children(func() {
				ui.TextInput(nd.TableFilter).
					Placeholder(app.TP("netdiag.dfilter_ph")).
					Style(s.Width(s.Fill), s.Font("monospace"), s.FontSize(11.5))
			})
			ui.Dynamic(func() {
				expr := strings.TrimSpace(nd.TableFilter.Get())
				if expr == "" {
					return
				}
				dotCol := s.Palette.Accent
				if _, structuredOK := netdiag.CompileDisplayFilter(expr); structuredOK {
					dotCol = s.Palette.Success
				}
				ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(dotCol), s.Shrink(0))
			})

			ui.Dynamic(func() {
				if strings.TrimSpace(nd.TableFilter.Get()) != "" {
					GhostPillButton(app.T("netdiag.dfilter_clear"), app.TP("netdiag.dfilter_clear"), false, func() {
						nd.TableFilter.Set("")
					})
				}
			})

			for _, preset := range []struct {
				label string
				expr  string
			}{
				{"HTTP", "http"},
				{"TLS", "tls"},
				{"DNS", "dns"},
				{"TCP", "tcp"},
				{"SYN/RST", "tcp.flags.syn || tcp.flags.rst"},
				{"Expert!", "expert"},
			} {
				p := preset
				ui.Dynamic(func() {
					active := strings.TrimSpace(nd.TableFilter.Get()) == p.expr
					GhostPillButton(p.label, p.expr, active, func() {
						if strings.TrimSpace(nd.TableFilter.Peek()) == p.expr {
							nd.TableFilter.Set("")
						} else {
							nd.TableFilter.Set(p.expr)
						}
					})
				})
			}
		})

		// Row 2: 4 Analytical Sub-Views + Live Packet Counter
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Dynamic(func() {
				curView := nd.ViewTab.Get()
				ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
					for _, vt := range []struct {
						id  string
						key string
					}{
						{"packets", "netdiag.view_packets"},
						{"stream", "netdiag.view_stream"},
						{"hierarchy", "netdiag.view_hierarchy"},
						{"conversations", "netdiag.view_conv"},
					} {
						item := vt
						GhostPillButton(app.T(item.key), app.TP(item.key), curView == item.id, func() {
							nd.ViewTab.Set(item.id)
						})
					}
				})
			})

			ui.Dynamic(func() {
				shown := len(filteredRows.Get())
				total := len(nd.Rows.Get())
				txt := fmt.Sprintf("%d %s", total, app.T("netdiag.pkts_unit"))
				if shown != total {
					txt = fmt.Sprintf("%d / %d %s", shown, total, app.T("netdiag.pkts_unit"))
				}
				ui.Text(txt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})
	})
}

func renderPacketsAndDissectorThreePane(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	pktSortSig := ui.NewSignal(ui.SortOrder{Column: "seq", Descending: false})
	sortedPacketRows := ui.NewMemoFunc(func() []netdiag.DiagPacketRow {
		return SortDiagPacketRows(filteredRows.Get(), pktSortSig.Get())
	}, nil)

	ui.SplitVerticalPercent(nd.TopTableSplitPct,
		func() {
			// Top Pane: Full-Width Virtualized Wireshark Packet List Table with Clickable Sortable Headers
			cols := []ui.TableColumn{
				{Title: app.TP("netdiag.col_no"), ID: "seq", Width: 64, Sortable: true},
				{Title: app.TP("netdiag.col_time"), ID: "time", Width: 132, Sortable: true},
				{Title: app.TP("netdiag.col_proto"), ID: "proto", Width: 78, Align: s.Center, Sortable: true},
				{Title: app.TP("netdiag.col_src"), ID: "src", Width: 186, Sortable: true},
				{Title: app.TP("netdiag.col_dst"), ID: "dst", Width: 186, Sortable: true},
				{Title: app.TP("netdiag.col_len"), ID: "len", Width: 68, Align: s.End, Sortable: true},
				{Title: app.TP("netdiag.col_stream"), ID: "stream", Width: 68, Align: s.Center, Sortable: true},
				{Title: app.TP("netdiag.col_info"), ID: "info", MinWidth: 260, Sortable: true},
			}
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Radius(5),
				s.Overflow(s.Clip),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Table(sortedPacketRows, func(r netdiag.DiagPacketRow) uint64 { return r.Seq }, cols, func(r netdiag.DiagPacketRow, col int) {
					mono := s.Of(s.Font("monospace"), s.FontSize(11.5), s.NoWrap(true), s.FontFeatures("tnum"))
					switch col {
					case 0:
						ui.Text(strconv.FormatUint(r.Seq, 10)).Style(mono, s.TextColor(s.Palette.TextMuted))
					case 1:
						ui.Text(r.TimeText).Style(mono, s.TextColor(s.Palette.TextMuted))
					case 2:
						ui.Text(r.Proto).Style(mono, s.FontWeight(s.Bold), s.TextColor(packetProtoColor(r.Proto)))
					case 3:
						ui.Text(r.Source).Style(mono)
					case 4:
						ui.Text(r.Dest).Style(mono)
					case 5:
						ui.Text(strconv.Itoa(r.Length)).Style(mono, s.TextColor(s.Palette.TextMuted))
					case 6:
						if r.StreamID >= 0 {
							ui.Text("#"+strconv.Itoa(r.StreamID)).Style(mono, s.TextColor(s.Palette.Accent))
						} else {
							ui.Text("-").Style(mono, s.TextColor(s.Palette.TextMuted))
						}
					case 7:
						sumCol := s.Palette.Text
						if r.ExpertNote != "" || strings.Contains(r.Summary, "[R") || strings.Contains(strings.ToLower(r.Summary), "unreachable") {
							sumCol = s.Palette.Danger
						}
						info := r.Summary
						if r.ExpertNote != "" && !strings.Contains(info, r.ExpertNote) {
							info = r.ExpertNote + " " + info
						}
						ui.Text(info).Style(mono, s.TextColor(sumCol))
					}
				}).Sort(pktSortSig).Select(nd.SelectedSeq).KeepOffset(true).Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		},
		func() {
			// Bottom Pane: Resizable Side-by-Side L2–L7 Protocol Tree (Left) + 16-Byte Hex & ASCII Inspector (Right)
			ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.SplitPercent(nd.BottomDetailSplitPct,
					func() {
						renderProtocolDissectionTreePane(app, nd)
					},
					func() {
						renderPacketHexASCIIInspectorPane(app, nd)
					},
				).Limits(ui.SplitLimits{FirstMin: 220, SecondMin: 220}).
					Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		},
	).Limits(ui.SplitLimits{FirstMin: 130, SecondMin: 150}).
		Style(s.Width(s.Fill), s.Height(s.Fill))
}

func findPacketBySeq(rows []netdiag.DiagPacketRow, seq uint64) (netdiag.DiagPacketRow, bool) {
	if seq == 0 || len(rows) == 0 {
		return netdiag.DiagPacketRow{}, false
	}
	if int(seq) >= 1 && int(seq) <= len(rows) && rows[seq-1].Seq == seq {
		return rows[seq-1], true
	}
	for _, r := range rows {
		if r.Seq == seq {
			return r, true
		}
	}
	return netdiag.DiagPacketRow{}, false
}

func renderProtocolDissectionTreePane(app *AppState, nd *NetDiagUIState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(0, 4, 0, 0),
	).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(5),
			s.Overflow(s.Clip),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			// Pane Header + Quick Stream Actions
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return app.T("netdiag.pane_tree") }).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

				ui.Dynamic(func() {
					sel, ok := findPacketBySeq(nd.Rows.Get(), nd.SelectedSeq.Get())
					if !ok || sel.StreamID < 0 {
						return
					}
					streamID := sel.StreamID
					protoLow := strings.ToLower(sel.L4Proto)
					if protoLow != "udp" {
						protoLow = "tcp"
					}
					ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
						GhostPillButton(
							fmt.Sprintf("%s #%d", app.T("netdiag.filter_stream_btn"), streamID),
							fmt.Sprintf("%s.stream == %d", protoLow, streamID),
							false,
							func() {
								nd.TableFilter.Set(fmt.Sprintf("%s.stream == %d", protoLow, streamID))
							},
						)
						GhostPillButton(
							fmt.Sprintf("%s #%d", app.T("netdiag.follow_this_btn"), streamID),
							app.TP("netdiag.follow_this_btn"),
							false,
							func() {
								app.FollowNetDiagStream(streamID)
							},
						)
					})
				})
			})

			ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				ui.Dynamic(func() {
					sel, ok := findPacketBySeq(nd.Rows.Get(), nd.SelectedSeq.Get())
					if !ok {
						ui.Box().Style(s.Width(s.Fill), s.Padding(18)).Children(func() {
							ui.Text(app.T("netdiag.no_pkt_sel")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}
					expMap := nd.ExpandedLayers.Get()
					hlS := nd.HighlightStart.Get()
					hlE := nd.HighlightEnd.Get()

					ui.Column().Style(s.Width(s.Fill), s.Padding(6, 10, 6, 8), s.Gap(4)).Children(func() {
						ui.Dynamic(func() {
							if !app.ShowGeoIPBadgesReactive() {
								return
							}
							loc := app.Locale.Get()
							srcInfo, srcOK := app.LookupGeoIPReactive(sel.SrcIP)
							dstInfo, dstOK := app.LookupGeoIPReactive(sel.DstIP)
							if !srcOK && !dstOK {
								return
							}
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(4, 8),
								s.Radius(4),
								s.Align(s.Center),
								s.Gap(6),
								s.Wrap(true),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Text(app.T("geoip.field_region")+":").Style(
									s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted),
								)
								if srcOK {
									renderGeoIPBadgePill(srcInfo, 1.0)
									ui.Text(srcInfo.FullLabel(loc)).Style(
										s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text),
									)
								} else {
									ui.Text(sel.SrcIP).Style(
										s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted),
									)
								}
								ui.Text("->").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								if dstOK {
									renderGeoIPBadgePill(dstInfo, 1.0)
									ui.Text(dstInfo.FullLabel(loc)).Style(
										s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text),
									)
								} else {
									ui.Text(sel.DstIP).Style(
										s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted),
									)
								}
							})
						})

						if sel.ExpertNote != "" {
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(5, 8),
								s.Radius(4),
								s.Background(s.RGBA(239, 68, 68, 0.14)),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Danger),
							).Children(func() {
								ui.Text("Expert Info: "+sel.ExpertNote).
									Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger))
							})
						}

						for li, layer := range sel.Layers {
							lyr := layer
							layerKey := fmt.Sprintf("%d:%s", li, lyr.ID)
							expanded, exists := expMap[lyr.ID]
							if !exists {
								expanded = true
							}
							if override, hasOverride := expMap[layerKey]; hasOverride {
								expanded = override
							}
							isLayerHL := lyr.ByteEnd > lyr.ByteStart && hlS == lyr.ByteStart && hlE == lyr.ByteEnd

							ui.Column().Style(
								s.Width(s.Fill),
								s.Radius(4),
								s.BorderWidth(1),
								s.BorderColor(func() s.Color {
									if isLayerHL {
										return s.Palette.Accent
									}
									return s.Palette.Border
								}()),
							).Children(func() {
								arrow := "▸ "
								if expanded {
									arrow = "▾ "
								}
								ui.ButtonBase().
									Label("Toggle Layer " + lyr.Title).
									OnClick(func() {
										cur := nd.ExpandedLayers.Peek()
										next := make(map[string]bool, len(cur)+2)
										for k, v := range cur {
											next[k] = v
										}
										next[layerKey] = !expanded
										nd.ExpandedLayers.Set(next)
										nd.HighlightStart.Set(lyr.ByteStart)
										nd.HighlightEnd.Set(lyr.ByteEnd)
									}).
									Style(
										s.Width(s.Fill),
										s.Padding(5, 8),
										s.Align(s.Center),
										s.Justify(s.SpaceBetween),
										s.Background(func() s.Color {
											if isLayerHL {
												return s.Palette.SurfaceHover
											}
											return s.Palette.Background
										}()),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Text(arrow+lyr.Title).Style(
											s.Font("monospace"),
											s.FontSize(11.5),
											s.FontWeight(s.Semibold),
											s.SingleLine(true),
											s.Grow(1),
											s.MinWidth(0),
										)
										if lyr.ByteEnd > lyr.ByteStart {
											ui.Text(fmt.Sprintf("[%d..%d]", lyr.ByteStart, lyr.ByteEnd-1)).
												Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
										}
									})

								if expanded && len(lyr.Fields) > 0 {
									ui.Column().Style(s.Width(s.Fill), s.Padding(4, 10, 6, 18), s.Gap(2)).Children(func() {
										for _, fld := range lyr.Fields {
											f := fld
											isFieldHL := f.ByteEnd > f.ByteStart && hlS == f.ByteStart && hlE == f.ByteEnd
											ui.ButtonBase().
												Label(f.Key + ": " + f.Value).
												OnClick(func() {
													if f.ByteEnd > f.ByteStart {
														nd.HighlightStart.Set(f.ByteStart)
														nd.HighlightEnd.Set(f.ByteEnd)
													} else {
														nd.HighlightStart.Set(lyr.ByteStart)
														nd.HighlightEnd.Set(lyr.ByteEnd)
													}
												}).
												Style(
													s.Width(s.Fill),
													s.Padding(2, 6),
													s.Radius(3),
													s.Align(s.Center),
													s.Justify(s.SpaceBetween),
													s.Background(func() s.Color {
														if isFieldHL {
															return s.Palette.SurfaceHover
														}
														return s.RGBA(0, 0, 0, 0)
													}()),
													s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Cursor(s.CursorPointer),
												).
												Children(func() {
													valCol := s.Palette.Text
													if strings.HasPrefix(f.Key, "Expert") {
														valCol = s.Palette.Danger
													}
													ui.Text(f.Key+": "+f.Value).Style(
														s.Font("monospace"),
														s.FontSize(11),
														s.TextColor(valCol),
														s.SingleLine(true),
														s.Grow(1),
														s.MinWidth(0),
													)
													if f.ByteEnd > f.ByteStart {
														ui.Text(fmt.Sprintf("%dB", f.ByteEnd-f.ByteStart)).
															Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
													}
												})
										}
									})
								}
							})
						}
					})
				})
			})
		})
	})
}

func renderPacketHexASCIIInspectorPane(app *AppState, nd *NetDiagUIState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(0, 0, 0, 4),
	).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Radius(5),
			s.Overflow(s.Clip),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(6, 10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return app.T("netdiag.pane_hex") }).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.Dynamic(func() {
					hs := nd.HighlightStart.Get()
					he := nd.HighlightEnd.Get()
					if hs >= 0 && he > hs {
						ui.Text(fmt.Sprintf("Selected Bytes [%d..%d] (%d B)", hs, he-1, he-hs)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
			})

			dumpLinesMemo := ui.NewMemoFunc(func() []netdiag.HexDumpLine {
				sel, ok := findPacketBySeq(nd.Rows.Get(), nd.SelectedSeq.Get())
				if !ok || len(sel.RawBytes) == 0 {
					return nil
				}
				return netdiag.FormatHexASCIIDump(sel.RawBytes, nd.HighlightStart.Get(), nd.HighlightEnd.Get())
			}, nil)

			ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Show(func() bool { return len(dumpLinesMemo.Get()) == 0 }, func() {
					ui.Box().Style(s.Width(s.Fill), s.Padding(18)).Children(func() {
						ui.Text(func() string { return app.T("netdiag.no_pkt_sel") }).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
				})
				ui.Show(func() bool { return len(dumpLinesMemo.Get()) > 0 }, func() {
					mono := s.Of(s.Font("monospace"), s.FontSize(11), s.FontFeatures("tnum"), s.SingleLine(true))
					hexKey := func(ln netdiag.HexDumpLine) string {
						if ln.Highlighted {
							return ln.OffsetText + ":H"
						}
						return ln.OffsetText
					}
					ui.List(dumpLinesMemo, hexKey, func(ln netdiag.HexDumpLine, _ ui.ListRow) {
						rowLine := fmt.Sprintf("%s   %-23s  %-23s   %s", ln.OffsetText, ln.HexLeft, ln.HexRight, ln.ASCIIText)
						bg := s.RGBA(0, 0, 0, 0)
						fg := s.Palette.Text
						if ln.Highlighted {
							bg = s.RGBA(139, 92, 246, 0.20)
							fg = s.Palette.Accent
						}
						ui.Box().Style(
							s.Width(s.Fill),
							s.Padding(1, 6),
							s.Radius(3),
							s.Background(bg),
						).Children(func() {
							ui.Text(rowLine).Style(mono, s.TextColor(fg))
						})
					}).
						EstimatedRowHeight(20).
						Overscan(8).
						KeepOffset(true).
						Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(6, 10, 6, 8), s.Gap(1))
				})
			})
		})
	})
}

func renderFollowStreamView(app *AppState, nd *NetDiagUIState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(5),
		s.Overflow(s.Clip),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			rows := nd.Rows.Get()
			stats := netdiag.ComputeCaptureStats(rows)

			var streamOpts []string
			streamLabels := make(map[string]string)
			for _, conv := range stats.Conversations {
				if conv.StreamID >= 0 {
					idStr := strconv.Itoa(conv.StreamID)
					if _, exists := streamLabels[idStr]; !exists {
						streamOpts = append(streamOpts, idStr)
						streamLabels[idStr] = fmt.Sprintf("#%d · %s %s <-> %s (%d pkts, %s)",
							conv.StreamID, conv.Proto, conv.EndpointA, conv.EndpointB, conv.TotalPkts, formatNetBytes(conv.TotalBytes))
					}
				}
			}

			curID := nd.FollowStreamID.Get()
			if len(streamOpts) > 0 {
				curStr := strconv.Itoa(curID)
				if _, ok := streamLabels[curStr]; !ok {
					firstID, _ := strconv.Atoi(streamOpts[0])
					curID = firstID
					nd.FollowStreamID.Set(firstID)
				}
			}

			res := netdiag.ReassembleStream(rows, "", curID)
			mode := nd.StreamViewMode.Get()

			// Stream Toolbar
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(8, 12),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(app.T("netdiag.stream_lbl")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
				if len(streamOpts) > 0 {
					streamSig := ui.NewSignal(strconv.Itoa(curID))
					ui.Effect(func() {
						if v, err := strconv.Atoi(streamSig.Get()); err == nil && v != nd.FollowStreamID.Peek() {
							nd.FollowStreamID.Set(v)
						}
					})
					ui.SelectNamed(streamSig, streamOpts, func(k string) string {
						if l := streamLabels[k]; l != "" {
							return l
						}
						return "#" + k
					}).Style(s.Width(360), s.MinWidth(0))
				}

				GhostPillButton(app.T("netdiag.stream_mode_ascii"), "ASCII", mode == "ascii", func() {
					nd.StreamViewMode.Set("ascii")
				})
				GhostPillButton(app.T("netdiag.stream_mode_hex"), "Hex", mode == "hex", func() {
					nd.StreamViewMode.Set("hex")
				})

				ui.Spacer()

				if res.TotalPackets > 0 {
					protoLow := strings.ToLower(res.Proto)
					if protoLow != "udp" {
						protoLow = "tcp"
					}
					GhostPillButton(app.T("netdiag.filter_stream_btn"), "", false, func() {
						nd.TableFilter.Set(fmt.Sprintf("%s.stream == %d", protoLow, curID))
						nd.ViewTab.Set("packets")
					})
					GhostPillButton(app.T("netdiag.stream_copy"), "", false, func() {
						var sb strings.Builder
						sb.WriteString(fmt.Sprintf("=== Stream #%d (%s): %s <-> %s ===\n", res.StreamID, res.Proto, res.EndpointA, res.EndpointB))
						for _, ch := range res.Chunks {
							dir := res.EndpointA + " -> " + res.EndpointB
							if ch.Dir == 1 {
								dir = res.EndpointB + " -> " + res.EndpointA
							}
							sb.WriteString(fmt.Sprintf("\n--- [%s] %s (%d B) ---\n", ch.TimeText, dir, len(ch.Bytes)))
							sb.WriteString(netdiag.FormatStreamChunkText(ch.Bytes, mode))
							sb.WriteByte('\n')
						}
						app.CopyTextToClipboard(sb.String())
						nd.StatusOK.Set(true)
						nd.StatusText.Set(app.TP("netdiag.copied_ok"))
					})
				}
			})

			// Stream Conversation Body
			ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				if len(res.Chunks) == 0 {
					ui.Box().Style(s.Width(s.Fill), s.Padding(20)).Children(func() {
						ui.Text(app.T("netdiag.stream_empty")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.Column().Style(s.Width(s.Fill), s.Padding(10, 12), s.Gap(8)).Children(func() {
					// Direction Legend Banner
					ui.Row().Style(s.Gap(16), s.Align(s.Center)).Children(func() {
						ui.Text(fmt.Sprintf("Client -> Server: %s (%s)", res.EndpointA, formatNetBytes(int64(res.BytesAtoB)))).
							Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						ui.Text(fmt.Sprintf("Server -> Client: %s (%s)", res.EndpointB, formatNetBytes(int64(res.BytesBtoA)))).
							Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Success))
					})

					for _, chunk := range res.Chunks {
						ch := chunk
						bg := s.RGBA(139, 92, 246, 0.08)
						bdr := s.Palette.Accent
						hdrTxt := fmt.Sprintf("#%d [%s] %s -> %s (%d B)", ch.PacketSeq, ch.TimeText, res.EndpointA, res.EndpointB, len(ch.Bytes))
						if ch.Dir == 1 {
							bg = s.RGBA(16, 185, 129, 0.08)
							bdr = s.Palette.Success
							hdrTxt = fmt.Sprintf("#%d [%s] %s -> %s (%d B)", ch.PacketSeq, ch.TimeText, res.EndpointB, res.EndpointA, len(ch.Bytes))
						}
						ui.Column().Style(
							s.Width(s.Fill),
							s.Padding(7, 10),
							s.Gap(4),
							s.Radius(4),
							s.Background(bg),
							s.BorderWidth(1),
							s.BorderColor(bdr),
						).Children(func() {
							ui.Text(hdrTxt).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(bdr))
							ui.Text(netdiag.FormatStreamChunkText(ch.Bytes, mode)).Style(
								s.Font("monospace"),
								s.FontSize(11.5),
								s.FontFeatures("tnum"),
							)
						})
					}
				})
			})
		})
	})
}

func renderProtocolHierarchyAndIOView(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			rows := filteredRows.Get()
			st := netdiag.ComputeCaptureStats(rows)

			expertTotal := st.ExpertWarnCount + st.ExpertErrCount
			var expertKinds []string
			for k := range st.ExpertByKind {
				expertKinds = append(expertKinds, k)
			}
			sort.Strings(expertKinds)

			rateText := fmt.Sprintf("%.2fs", st.DurationSec)
			if st.DurationSec > 0.001 {
				rateText = fmt.Sprintf("%.2fs · %s/s", st.DurationSec, formatNetBytes(int64(st.AvgBytesPerSec)))
			}

			ui.Column().Style(s.Width(s.Fill), s.Gap(10), s.Padding(2, 10, 10, 2)).Children(func() {
				// 1. 4 KPI Summary Cards
				ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
					renderStatKPICard(app.T("netdiag.stat_total_pkts"), strconv.Itoa(st.TotalPackets), s.Palette.Accent)
					renderStatKPICard(app.T("netdiag.stat_total_bytes"), formatNetBytes(st.TotalBytes), s.Palette.Success)
					renderStatKPICard(app.T("netdiag.stat_duration"), rateText, s.Palette.Text)
					exCol := s.Palette.TextMuted
					if expertTotal > 0 {
						exCol = s.Palette.Danger
					}
					renderStatKPICard(app.T("netdiag.stat_experts"), strconv.Itoa(expertTotal), exCol)
				})

				// 2. Side-by-Side Protocol Hierarchy & Packet Length Distribution
				ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Start)).Children(func() {
					// Protocol Hierarchy Card
					ui.Column().Style(
						s.Grow(1),
						s.Basis(0),
						s.Padding(10, 12),
						s.Gap(6),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("netdiag.sec_proto_hier")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
						for _, ph := range st.Protocols {
							item := ph
							ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
								ui.ButtonBase().
									Label("Filter Protocol " + item.Proto).
									OnClick(func() {
										nd.TableFilter.Set(strings.ToLower(item.Proto))
										nd.ViewTab.Set("packets")
									}).
									Style(s.Width(72), s.Cursor(s.CursorPointer)).
									Children(func() {
										ui.Text(item.Proto).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(packetProtoColor(item.Proto)))
									})
								renderHorizontalShareBar(float32(item.PctPackets), packetProtoColor(item.Proto))
								ui.Text(fmt.Sprintf("%5.1f%% · %d pkts · %s", item.PctPackets, item.Packets, formatNetBytes(item.Bytes))).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							})
						}
					})

					// Packet Length Distribution Card
					ui.Column().Style(
						s.Grow(1),
						s.Basis(0),
						s.Padding(10, 12),
						s.Gap(6),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("netdiag.sec_pkt_len")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
						for _, lb := range st.SizeBuckets {
							ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
								ui.Text(lb.Label).Style(s.Font("monospace"), s.FontSize(11), s.Width(104), s.Shrink(0))
								renderHorizontalShareBar(float32(lb.Pct), s.Palette.Accent)
								ui.Text(fmt.Sprintf("%5.1f%% (%d)", lb.Pct, lb.Packets)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							})
						}
					})
				})

				// 3. 1-Second IO Throughput Graph & Expert Info Breakdown
				ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Start)).Children(func() {
					ui.Column().Style(
						s.Grow(1),
						s.Basis(0),
						s.Padding(10, 12),
						s.Gap(6),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("netdiag.sec_io_graph")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
						var maxBytes int64 = 1
						for _, b := range st.IOSeries {
							if b.Bytes > maxBytes {
								maxBytes = b.Bytes
							}
						}
						limit := min(20, len(st.IOSeries))
						for i := 0; i < limit; i++ {
							b := st.IOSeries[i]
							pct := float32(b.Bytes) * 100 / float32(maxBytes)
							ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
								ui.Text(fmt.Sprintf("t+%02ds", b.SecondOffset)).Style(s.Font("monospace"), s.FontSize(10.5), s.Width(48), s.TextColor(s.Palette.TextMuted))
								renderHorizontalShareBar(pct, s.Palette.Success)
								ui.Text(fmt.Sprintf("%d pkts · %s/s", b.Packets, formatNetBytes(b.Bytes))).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							})
						}
					})

					ui.Column().Style(
						s.Grow(1),
						s.Basis(0),
						s.Padding(10, 12),
						s.Gap(6),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("netdiag.sec_expert_list")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
						if len(expertKinds) == 0 {
							ui.Text("0 anomalies detected").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Success))
						} else {
							for _, k := range expertKinds {
								cnt := st.ExpertByKind[k]
								ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
									ui.Text(k).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
									GhostPillButton(strconv.Itoa(cnt), "expert", false, func() {
										nd.TableFilter.Set("expert")
										nd.ViewTab.Set("packets")
									})
								})
							}
						}
					})
				})
			})
		})
	})
}

func renderEndpointsAndConversationsView(app *AppState, nd *NetDiagUIState, filteredRows *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			st := netdiag.ComputeCaptureStats(filteredRows.Get())

			ui.Column().Style(s.Width(s.Fill), s.Gap(10), s.Padding(2, 10, 10, 2)).Children(func() {
				// 1. TCP / UDP Conversations Card
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Gap(6),
					s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("netdiag.sec_conversations")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
					maxConv := min(40, len(st.Conversations))
					for i := 0; i < maxConv; i++ {
						conv := st.Conversations[i]
						protoLow := strings.ToLower(conv.Proto)
						if protoLow != "udp" {
							protoLow = "tcp"
						}
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(5, 8),
							s.Gap(8),
							s.Radius(4),
							s.Align(s.Center),
							s.Background(s.Palette.Background),
						).Children(func() {
							ui.Text(fmt.Sprintf("%s #%d", conv.Proto, conv.StreamID)).
								Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.Width(72), s.TextColor(packetProtoColor(conv.Proto)))
							ui.Text(fmt.Sprintf("%s <-> %s", conv.EndpointA, conv.EndpointB)).
								Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
							ui.Text(fmt.Sprintf("A->B %d (%s) · B->A %d (%s) · Total %s",
								conv.PktsAtoB, formatNetBytes(conv.BytesAtoB),
								conv.PktsBtoA, formatNetBytes(conv.BytesBtoA),
								formatNetBytes(conv.TotalBytes))).
								Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							if conv.StreamID >= 0 {
								sid := conv.StreamID
								pLow := protoLow
								GhostPillButton(app.T("netdiag.filter_stream_btn"), "", false, func() {
									nd.TableFilter.Set(fmt.Sprintf("%s.stream == %d", pLow, sid))
									nd.ViewTab.Set("packets")
								})
								GhostPillButton(app.T("netdiag.follow_this_btn"), "", false, func() {
									app.FollowNetDiagStream(sid)
								})
							}
						})
					}
				})

				// 2. IP Endpoints (Top Talkers) Card
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Gap(6),
					s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(app.T("netdiag.sec_endpoints")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
					var topBytes int64 = 1
					if len(st.Endpoints) > 0 && st.Endpoints[0].TotalBytes > 0 {
						topBytes = st.Endpoints[0].TotalBytes
					}
					maxEP := min(30, len(st.Endpoints))
					for i := 0; i < maxEP; i++ {
						ep := st.Endpoints[i]
						pct := float32(ep.TotalBytes) * 100 / float32(topBytes)
						ipAddr := ep.Address
						ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
							ui.ButtonBase().
								Label("Filter IP " + ipAddr).
								OnClick(func() {
									nd.TableFilter.Set("ip.addr == " + ipAddr)
									nd.ViewTab.Set("packets")
								}).
								Style(s.Width(170), s.Cursor(s.CursorPointer)).
								Children(func() {
									ui.Text(ipAddr).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								})
							renderHorizontalShareBar(pct, s.Palette.Accent)
							ui.Text(fmt.Sprintf("TX %d (%s) · RX %d (%s) · Total %s",
								ep.TxPkts, formatNetBytes(ep.TxBytes),
								ep.RxPkts, formatNetBytes(ep.RxBytes),
								formatNetBytes(ep.TotalBytes))).
								Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						})
					}
				})
			})
		})
	})
}

func renderPacketAnalyzerFooter(app *AppState, nd *NetDiagUIState, _ *ui.Memo[[]netdiag.DiagPacketRow]) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Gap(10),
	).Children(func() {
		ui.Dynamic(func() {
			st := nd.StatusText.Get()
			if st == "" {
				ui.Spacer()
				return
			}
			col := s.Palette.TextMuted
			if !nd.StatusOK.Get() {
				col = s.Palette.Danger
			}
			ui.Text(st).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
		})
		ui.Text(func() string { return app.T("netdiag.drop_hint") }).
			Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Shrink(0))
	})
}

func renderStatKPICard(label, value string, accent s.Color) {
	ui.Column().Style(
		s.Grow(1),
		s.Basis(0),
		s.Padding(8, 12),
		s.Gap(3),
		s.Radius(5),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(accent), s.SingleLine(true))
	})
}

func renderHorizontalShareBar(pct float32, barColor s.Color) {
	clamped := max(float32(2), min(float32(100), pct))
	ui.Box().Style(
		s.Grow(1),
		s.Height(7),
		s.Radius(4),
		s.Overflow(s.Clip),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Box().Style(
			s.Width(s.Percent(clamped)),
			s.Height(s.Fill),
			s.Radius(4),
			s.Background(barColor),
		)
	})
}

func packetProtoColor(proto string) s.Color {
	switch strings.ToUpper(proto) {
	case "HTTP":
		return s.Palette.Success
	case "TLS", "TLSV1.2", "TLSV1.3", "SSH":
		return s.Palette.Accent
	case "DNS", "MDNS", "DHCP", "NTP":
		return s.Palette.Warning
	case "UDP":
		return s.Palette.Warning
	case "ICMP", "ICMPV6", "ARP":
		return s.Palette.Success
	default:
		return s.Palette.Accent
	}
}

func formatNetBytes(b int64) string {
	switch {
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func isConnectedSSHTab(tab *TabSession) bool {
	if tab == nil || tab.Disconnected.Peek() {
		return false
	}
	_, ok := tab.Session().(*protocol.SSHSession)
	return ok
}

func extractSSHPortFromURI(rawURI string) int {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return 22
	}
	if pStr := u.Port(); pStr != "" {
		if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv >= 1 && pv <= 65535 {
			return pv
		}
	}
	if _, pStr, sErr := net.SplitHostPort(u.Host); sErr == nil {
		if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv >= 1 && pv <= 65535 {
			return pv
		}
	}
	return 22
}

func extractSSHUserFromURI(rawURI string) string {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil || u.User == nil {
		return ""
	}
	return u.User.Username()
}
