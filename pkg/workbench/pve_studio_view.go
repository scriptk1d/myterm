// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file pve_studio_view.go
 * @brief Lightweight native Proxmox VE (PVE) Cluster Studio (TabKindPVE) supporting
 *        Direct HTTPS API (Token / Password), in-memory SSH tunnel to 127.0.0.1:8006,
 *        and passwordless SSH pvesh JSON mode with sudo elevation and TLS TOFU pinning.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/pve"
	"myterm/pkg/remotedesk"
)

// TabKindPVE identifies the Main-View Proxmox VE Cluster Studio tab.
const TabKindPVE TabKind = "pve"

var pveTabState sync.Map // map[*TabSession]*PVEStudioState

// PVEStudioState holds reactive UI state and the active client for a TabKindPVE tab.
type PVEStudioState struct {
	TargetURI      *ui.Signal[string]
	BoundHostTabID *ui.Signal[string]

	// Connection form state
	ShowConnForm       *ui.Signal[bool]
	TransportMode      *ui.Signal[string] // "https", "ssh-tunnel", "ssh-pvesh"
	AuthMode           *ui.Signal[string] // "token", "password"
	Host               *ui.Signal[string]
	Port               *ui.Signal[string]
	TokenID            *ui.Signal[string]
	TokenSecret        *ui.Signal[string]
	Username           *ui.Signal[string]
	Password           *ui.Signal[string]
	PinnedFP           *ui.Signal[string]
	InsecureSkipVerify *ui.Signal[bool]

	// Inline TLS TOFU prompt state
	PendingTrustFP   *ui.Signal[string]
	PendingTrustHost *ui.Signal[string]

	// Inline sudo elevation prompt state (for non-root SSH pvesh)
	NeedsElevation *ui.Signal[bool]
	UseSudo        *ui.Signal[bool]
	SudoPassword   *ui.Signal[string]

	// Runtime cluster state
	Connected    *ui.Signal[bool]
	Loading      *ui.Signal[bool]
	VersionText  *ui.Signal[string]
	ActiveMode   *ui.Signal[string]
	StatusText   *ui.Signal[string]
	ErrorText    *ui.Signal[string]
	FilterQuery  *ui.Signal[string]
	SelectedKey  *ui.Signal[string]
	ActiveSubTab *ui.Signal[string] // "overview", "snapshots", "storage", "tasks"

	DataRev             *ui.Signal[uint64]
	SelectedNodeStatus  *ui.Signal[*pve.NodeStatus]
	SelectedGuestConfig *ui.Signal[*pve.GuestConfig]

	resources    []pve.ClusterResource
	snapshots    []pve.Snapshot
	storageItems []pve.StorageContent
	tasks        []pve.TaskSummary

	// Snapshot creation inputs
	NewSnapName *ui.Signal[string]
	NewSnapDesc *ui.Signal[string]

	mu     sync.Mutex
	client *pve.Client
}

// NewPVEStudioState allocates reactive signals for a PVE Studio tab.
func NewPVEStudioState(initialURI string) *PVEStudioState {
	return &PVEStudioState{
		TargetURI:           ui.NewSignal(initialURI),
		BoundHostTabID:      ui.NewSignal(""),
		ShowConnForm:        ui.NewSignal(true),
		TransportMode:       ui.NewSignal("https"),
		AuthMode:            ui.NewSignal("token"),
		Host:                ui.NewSignal(""),
		Port:                ui.NewSignal("8006"),
		TokenID:             ui.NewSignal(""),
		TokenSecret:         ui.NewSignal(""),
		Username:            ui.NewSignal("root@pam"),
		Password:            ui.NewSignal(""),
		PinnedFP:            ui.NewSignal(""),
		InsecureSkipVerify:  ui.NewSignal(false),
		PendingTrustFP:      ui.NewSignal(""),
		PendingTrustHost:    ui.NewSignal(""),
		NeedsElevation:      ui.NewSignal(false),
		UseSudo:             ui.NewSignal(false),
		SudoPassword:        ui.NewSignal(""),
		Connected:           ui.NewSignal(false),
		Loading:             ui.NewSignal(false),
		VersionText:         ui.NewSignal(""),
		ActiveMode:          ui.NewSignal(""),
		StatusText:          ui.NewSignal(""),
		ErrorText:           ui.NewSignal(""),
		FilterQuery:         ui.NewSignal(""),
		SelectedKey:         ui.NewSignal(""),
		ActiveSubTab:        ui.NewSignal("overview"),
		DataRev:             ui.NewSignal[uint64](0),
		SelectedNodeStatus:  ui.NewSignal[*pve.NodeStatus](nil),
		SelectedGuestConfig: ui.NewSignal[*pve.GuestConfig](nil),
		NewSnapName:         ui.NewSignal(""),
		NewSnapDesc:         ui.NewSignal(""),
	}
}

func getPVEStudioForTab(tab *TabSession) *PVEStudioState {
	if tab == nil {
		return nil
	}
	if v, ok := pveTabState.Load(tab); ok {
		if st, ok2 := v.(*PVEStudioState); ok2 {
			return st
		}
	}
	st := NewPVEStudioState(tab.RawURI)
	pveTabState.Store(tab, st)
	return st
}

// OpenPVEWorkbenchTab opens or activates a Main-View TabKindPVE Cluster Studio tab.
// When rawURI is provided (pve://, proxmox://, pve+ssh://), it populates credentials
// and connects automatically. When hostTab is an active SSH session, it binds that
// session for passwordless ssh-pvesh or in-memory SSH tunnel access.
func (a *AppState) OpenPVEWorkbenchTab(rawURI string, hostTab *TabSession) *TabSession {
	if a == nil {
		return nil
	}
	trimmedURI := strings.TrimSpace(rawURI)
	if hostTab == nil && trimmedURI == "" {
		if cur := a.ResolveOpsTargetTabPeek(); cur != nil {
			if _, ok := cur.Session().(*protocol.SSHSession); ok {
				hostTab = cur
			}
		}
	}

	// Reuse existing PVE tab matching the same URI or bound SSH host tab.
	for _, existing := range a.Tabs.Peek() {
		if existing == nil || existing.Kind != TabKindPVE {
			continue
		}
		st := getPVEStudioForTab(existing)
		sameURI := trimmedURI != "" && strings.EqualFold(strings.TrimSpace(st.TargetURI.Peek()), trimmedURI)
		sameHost := hostTab != nil && st.BoundHostTabID.Peek() == hostTab.ID
		sameBlank := trimmedURI == "" && hostTab == nil && st.TargetURI.Peek() == "" && st.BoundHostTabID.Peek() == ""
		if sameURI || sameHost || sameBlank {
			a.SetActiveTab(existing.ID)
			return existing
		}
	}

	title := a.TP("pve.studio_tab_title")
	subtitle := "Proxmox VE"
	var parsed pve.ParsedURI
	hasParsed := false
	if trimmedURI != "" {
		if p, err := pve.ParseURI(trimmedURI); err == nil {
			parsed = p
			hasParsed = true
			title += " · " + p.Host
			subtitle = fmt.Sprintf("%s:%d", p.Host, p.Port)
		}
	} else if hostTab != nil && !hostTab.IsLocalTerm {
		lbl := a.CompactTabLabel(hostTab)
		title += " · " + lbl
		subtitle = "[SSH] " + lbl
	}

	tab := a.newBlankTab(title, subtitle, trimmedURI, "#f97316", ViewModeVT)
	tab.Kind = TabKindPVE
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")

	st := NewPVEStudioState(trimmedURI)
	if hostTab != nil {
		st.BoundHostTabID.Set(hostTab.ID)
		tab.BoundRemoteSSH, _ = hostTab.Session().(*protocol.SSHSession)
		if hostTab.OpsState != nil {
			st.UseSudo.Set(hostTab.OpsState.UseSudo.Peek())
			st.SudoPassword.Set(hostTab.OpsState.SudoPassword.Peek())
		}
	}

	autoConnect := false
	if hasParsed {
		st.Host.Set(parsed.Host)
		st.Port.Set(strconv.Itoa(parsed.Port))
		st.PinnedFP.Set(parsed.PinnedFingerprintSHA256)
		st.InsecureSkipVerify.Set(parsed.InsecureSkipVerify)
		if parsed.Scheme == "pve+ssh" {
			if parsed.SSHMode == "tunnel" {
				st.TransportMode.Set("ssh-tunnel")
				st.Port.Set(strconv.Itoa(parsed.PVEPort))
			} else {
				st.TransportMode.Set("ssh-pvesh")
			}
		} else {
			st.TransportMode.Set("https")
		}
		if parsed.AuthMode == pve.AuthAPIToken {
			st.AuthMode.Set("token")
			st.TokenID.Set(parsed.TokenID)
			st.TokenSecret.Set(parsed.TokenSecret)
			if parsed.TokenID != "" && parsed.TokenSecret != "" {
				autoConnect = true
			}
		} else if parsed.AuthMode == pve.AuthPassword {
			st.AuthMode.Set("password")
			if parsed.Username != "" {
				st.Username.Set(parsed.Username)
			}
			st.Password.Set(parsed.Password)
			if parsed.Username != "" && parsed.Password != "" {
				autoConnect = true
			}
		}
	} else if tab.BoundRemoteSSH != nil {
		st.TransportMode.Set("ssh-pvesh")
		st.Host.Set("127.0.0.1")
		st.Port.Set("8006")
		autoConnect = true
	}

	pveTabState.Store(tab, st)
	a.mountTab(tab)

	if autoConnect {
		a.ConnectPVEStudio(tab, st)
	}
	return tab
}


func (st *PVEStudioState) bumpRev() {
	st.DataRev.Set(st.DataRev.Peek() + 1)
}

func (st *PVEStudioState) setResources(items []pve.ClusterResource) {
	st.mu.Lock()
	st.resources = append([]pve.ClusterResource(nil), items...)
	st.mu.Unlock()
	st.bumpRev()
}

func (st *PVEStudioState) getResources(reactive bool) []pve.ClusterResource {
	if reactive {
		_ = st.DataRev.Get()
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]pve.ClusterResource(nil), st.resources...)
}

func (st *PVEStudioState) setDetailSlices(snaps []pve.Snapshot, storage []pve.StorageContent, tasks []pve.TaskSummary) {
	st.mu.Lock()
	st.snapshots = append([]pve.Snapshot(nil), snaps...)
	st.storageItems = append([]pve.StorageContent(nil), storage...)
	st.tasks = append([]pve.TaskSummary(nil), tasks...)
	st.mu.Unlock()
	st.bumpRev()
}

func (st *PVEStudioState) getSnapshots() []pve.Snapshot {
	_ = st.DataRev.Get()
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]pve.Snapshot(nil), st.snapshots...)
}

func (st *PVEStudioState) getStorageItems() []pve.StorageContent {
	_ = st.DataRev.Get()
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]pve.StorageContent(nil), st.storageItems...)
}

func (st *PVEStudioState) getTasks() []pve.TaskSummary {
	_ = st.DataRev.Get()
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]pve.TaskSummary(nil), st.tasks...)
}

func (st *PVEStudioState) setClient(cli *pve.Client) {
	st.mu.Lock()
	old := st.client
	st.client = cli
	st.mu.Unlock()
	if old != nil && old != cli {
		_ = old.Close()
	}
}

func (st *PVEStudioState) getClient() *pve.Client {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.client
}

// ConnectPVEStudio establishes a PVE client using the form or bound SSH session
// and loads the initial cluster resource tree.
func (a *AppState) ConnectPVEStudio(tab *TabSession, st *PVEStudioState) {
	if a == nil || tab == nil || st == nil {
		return
	}
	mode := st.TransportMode.Peek()
	auth := st.AuthMode.Peek()
	host := strings.TrimSpace(st.Host.Peek())
	port, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if port <= 0 {
		port = 8006
	}
	tokenID := strings.TrimSpace(st.TokenID.Peek())
	tokenSecret := strings.TrimSpace(st.TokenSecret.Peek())
	username := strings.TrimSpace(st.Username.Peek())
	password := st.Password.Peek()
	pinnedFP := strings.TrimSpace(st.PinnedFP.Peek())
	insecure := st.InsecureSkipVerify.Peek()
	useSudo := st.UseSudo.Peek()
	sudoPW := st.SudoPassword.Peek()
	sshSess := tab.BoundRemoteSSH

	st.Loading.Set(true)
	st.ErrorText.Set("")
	st.PendingTrustFP.Set("")
	st.PendingTrustHost.Set("")
	st.NeedsElevation.Set(false)

	go func() {
		cfg := pve.ConnectionConfig{
			Host:                    host,
			Port:                    port,
			Scheme:                  "https",
			TokenID:                 tokenID,
			TokenSecret:             tokenSecret,
			Username:                username,
			Password:                password,
			PinnedFingerprintSHA256: pinnedFP,
			InsecureSkipVerify:      insecure,
			UseSudo:                 useSudo,
			SudoPassword:            sudoPW,
		}

		switch mode {
		case "ssh-pvesh":
			if sshSess == nil {
				a.PostUI(func() {
					st.Loading.Set(false)
					st.ErrorText.Set("No active SSH session bound to this PVE tab. Open PVE Studio from an SSH tab or switch to Direct HTTPS.")
				})
				return
			}
			cfg.AuthMode = pve.AuthSSHPvesh
			cfg.SSHExec = func(ctx context.Context, cmd string) (string, error) {
				return sshSess.ExecCommand(ctx, cmd)
			}
			cfg.SSHExecWithStdin = func(ctx context.Context, cmd string, stdin string) (string, error) {
				var stdout, stderr bytes.Buffer
				err := sshSess.ExecStream(ctx, cmd, strings.NewReader(stdin), &stdout, &stderr)
				if err != nil {
					if stderr.Len() > 0 {
						return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
					}
					return stdout.String(), err
				}
				return stdout.String(), nil
			}
		case "ssh-tunnel":
			if sshSess == nil {
				a.PostUI(func() {
					st.Loading.Set(false)
					st.ErrorText.Set("No active SSH session bound for SSH Tunnel mode.")
				})
				return
			}
			if cfg.Host == "" {
				cfg.Host = "127.0.0.1"
			}
			dialer := sshSess.Dialer()
			cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			}
			if auth == "password" {
				cfg.AuthMode = pve.AuthPassword
			} else {
				cfg.AuthMode = pve.AuthAPIToken
			}
		default:
			if auth == "password" {
				cfg.AuthMode = pve.AuthPassword
			} else {
				cfg.AuthMode = pve.AuthAPIToken
			}
		}

		cli, err := pve.NewClient(cfg)
		if err != nil {
			a.PostUI(func() {
				st.Loading.Set(false)
				st.ErrorText.Set(err.Error())
			})
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		ver, err := cli.Version(ctx)
		if err != nil {
			_ = cli.Close()
			a.handlePVEError(st, err)
			return
		}
		resources, err := cli.ClusterResources(ctx, "")
		if err != nil {
			_ = cli.Close()
			a.handlePVEError(st, err)
			return
		}

		sortPVEResources(resources)
		st.setClient(cli)

		a.PostUI(func() {
			st.Loading.Set(false)
			st.Connected.Set(true)
			st.ShowConnForm.Set(false)
			st.ActiveMode.Set(cli.Mode())
			st.VersionText.Set("PVE " + ver.Version)
			st.setResources(resources)
			st.StatusText.Set(fmt.Sprintf("Connected (%s) · %d resources", cli.Mode(), len(resources)))
			if st.SelectedKey.Peek() == "" && len(resources) > 0 {
				// Auto-select the first guest if available, otherwise the first node.
				pick := resources[0].ID
				for _, r := range resources {
					if r.IsGuest() {
						pick = r.ID
						break
					}
				}
				st.SelectedKey.Set(pick)
				a.LoadPVESelectionDetails(tab, st, pick)
			} else if sel := st.SelectedKey.Peek(); sel != "" {
				a.LoadPVESelectionDetails(tab, st, sel)
			}
		})
	}()
}

// RefreshPVEStudio reloads the cluster resources and currently selected item details.
func (a *AppState) RefreshPVEStudio(tab *TabSession, st *PVEStudioState) {
	cli := st.getClient()
	if cli == nil {
		a.ConnectPVEStudio(tab, st)
		return
	}
	st.Loading.Set(true)
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resources, err := cli.ClusterResources(ctx, "")
		if err != nil {
			a.handlePVEError(st, err)
			return
		}
		sortPVEResources(resources)
		a.PostUI(func() {
			st.Loading.Set(false)
			st.setResources(resources)
			st.StatusText.Set(fmt.Sprintf("Refreshed · %d resources", len(resources)))
			if sel := st.SelectedKey.Peek(); sel != "" {
				a.LoadPVESelectionDetails(tab, st, sel)
			}
		})
	}()
}

// LoadPVESelectionDetails fetches node status, guest config, snapshots, storage, and tasks for the selected resource.
func (a *AppState) LoadPVESelectionDetails(tab *TabSession, st *PVEStudioState, key string) {
	cli := st.getClient()
	if cli == nil || key == "" {
		return
	}
	var target *pve.ClusterResource
	for _, r := range st.getResources(false) {
		if r.ID == key {
			cp := r
			target = &cp
			break
		}
	}
	if target == nil {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		var nodeSt *pve.NodeStatus
		var guestCfg *pve.GuestConfig
		var snaps []pve.Snapshot
		var storageItems []pve.StorageContent
		var tasks []pve.TaskSummary

		if target.Node != "" {
			tasks, _ = cli.NodeTasks(ctx, target.Node, 20)
		}
		switch target.Type {
		case "node":
			nodeSt, _ = cli.NodeStatus(ctx, target.Node)
		case "qemu", "lxc":
			gType := pve.GuestType(target.Type)
			guestCfg, _ = cli.GuestConfig(ctx, target.Node, gType, target.VMID)
			snaps, _ = cli.Snapshots(ctx, target.Node, gType, target.VMID)
		case "storage":
			storageItems, _ = cli.StorageContent(ctx, target.Node, target.Storage, "")
		}

		a.PostUI(func() {
			if st.SelectedKey.Peek() != key {
				return
			}
			st.SelectedNodeStatus.Set(nodeSt)
			st.SelectedGuestConfig.Set(guestCfg)
			st.setDetailSlices(snaps, storageItems, tasks)
		})
	}()
}

func (a *AppState) runPVEGuestPower(tab *TabSession, st *PVEStudioState, res pve.ClusterResource, action pve.PowerAction) {
	cli := st.getClient()
	if cli == nil {
		return
	}
	st.Loading.Set(true)
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, err := cli.GuestPower(ctx, res.Node, pve.GuestType(res.Type), res.VMID, action)
		if err != nil {
			a.handlePVEError(st, err)
			return
		}
		_, _ = cli.WaitTask(ctx, res.Node, upid, 250*time.Millisecond)
		a.PostUI(func() {
			st.StatusText.Set(fmt.Sprintf("%s %s (%d): %s", strings.ToUpper(string(action)), res.DisplayName(), res.VMID, upid))
			a.RefreshPVEStudio(tab, st)
		})
	}()
}

func (a *AppState) openPVEVNCConsole(tab *TabSession, st *PVEStudioState, res pve.ClusterResource) {
	cli := st.getClient()
	if cli == nil {
		return
	}
	st.Loading.Set(true)
	st.ErrorText.Set("")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ticket, err := cli.CreateVNCProxy(ctx, res.Node, pve.GuestType(res.Type), res.VMID, true)
		if err != nil {
			a.handlePVEError(st, err)
			return
		}
		vncSess, err := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
			Host:     res.DisplayName(),
			Port:     5900,
			Password: ticket.Ticket,
			Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return cli.DialVNCWebSocket(dialCtx, res.Node, pve.GuestType(res.Type), res.VMID, ticket)
			},
		})
		if err != nil {
			a.PostUI(func() {
				st.Loading.Set(false)
				st.ErrorText.Set("VNC Console: " + err.Error())
			})
			return
		}
		a.PostUI(func() {
			st.Loading.Set(false)
			vncTitle := fmt.Sprintf("VNC · %s (%d)", res.DisplayName(), res.VMID)
			vncTab := a.newBlankTab(vncTitle, fmt.Sprintf("PVE %s/%s/%d", res.Node, res.Type, res.VMID), "", "#f97316", ViewModeDesktop)
			vncTab.sessMu.Lock()
			vncTab.ProtoSess = vncSess
			vncTab.sessMu.Unlock()
			vncTab.EnsureDesktopView()
			vncTab.Connecting.Set(false)
			vncTab.Disconnected.Set(false)
			vncTab.StateText.Set("connected")
			a.mountTab(vncTab)
		})
	}()
}

func (a *AppState) handlePVEError(st *PVEStudioState, err error) {
	var fpErr *pve.FingerprintMismatchError
	if errors.As(err, &fpErr) {
		a.PostUI(func() {
			st.Loading.Set(false)
			st.PendingTrustFP.Set(fpErr.Observed)
			st.PendingTrustHost.Set(fpErr.Host)
			st.ErrorText.Set(err.Error())
		})
		return
	}
	if errors.Is(err, pve.ErrElevationRequired) {
		a.PostUI(func() {
			st.Loading.Set(false)
			st.NeedsElevation.Set(true)
			st.ErrorText.Set(err.Error())
		})
		return
	}
	a.PostUI(func() {
		st.Loading.Set(false)
		st.ErrorText.Set(err.Error())
	})
}

func sortPVEResources(res []pve.ClusterResource) {
	typeRank := func(t string) int {
		switch t {
		case "node":
			return 0
		case "qemu":
			return 1
		case "lxc":
			return 2
		case "storage":
			return 3
		default:
			return 4
		}
	}
	sort.Slice(res, func(i, j int) bool {
		ri, rj := typeRank(res[i].Type), typeRank(res[j].Type)
		if ri != rj {
			return ri < rj
		}
		if res[i].Node != res[j].Node {
			return res[i].Node < res[j].Node
		}
		if res[i].VMID != res[j].VMID {
			return res[i].VMID < res[j].VMID
		}
		return res[i].ID < res[j].ID
	})
}

// RenderPVEStudioTab renders the Main-View Proxmox VE Cluster Studio tab.
func RenderPVEStudioTab(app *AppState, tab *TabSession) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
	).Children(func() {
		renderPVETopToolbar(app, tab, st)

		if st.ShowConnForm.Get() || !st.Connected.Get() {
			renderPVEConnectionPanel(app, tab, st)
		}
		if fp := st.PendingTrustFP.Get(); fp != "" {
			renderPVETOFUBanner(app, tab, st, fp)
		}
		if st.NeedsElevation.Get() {
			renderPVESudoBanner(app, tab, st)
		}
		if errMsg := st.ErrorText.Get(); errMsg != "" {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(6, 14),
				s.Background(s.Hex("#3b1d1d")),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Hex("#7f1d1d")),
			).Children(func() {
				ui.Text(errMsg).Style(s.FontSize(11.5), s.TextColor(s.Hex("#fca5a5")))
			})
		}

		// Main Master-Detail split
		ui.Row().Style(
			s.Width(s.Fill),
			s.Grow(1),
			s.Height(0),
			s.MinHeight(0),
		).Children(func() {
			renderPVESidebarTree(app, tab, st)
			renderPVEDetailPane(app, tab, st)
		})
	})
}

func renderPVETopToolbar(app *AppState, tab *TabSession, st *PVEStudioState) {
	connected := st.Connected.Get()
	loading := st.Loading.Get()
	ver := st.VersionText.Get()
	activeMode := st.ActiveMode.Get()
	showForm := st.ShowConnForm.Get()

	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(42),
		s.Padding(0, 14),
		s.Gap(8),
		s.Align(s.Center),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(app.T("pve.studio_tab_title")).Style(s.FontSize(13.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
		if ver != "" {
			ui.Row().Style(s.Padding(2, 8), s.Radius(4), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
				ui.Text(ver).Style(s.FontSize(10.5), s.TextColor(s.Hex("#f97316")), s.SingleLine(true))
			})
		}
		if activeMode != "" {
			ui.Row().Style(s.Padding(2, 8), s.Radius(4), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
				ui.Text(strings.ToUpper(activeMode)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		}
		if status := st.StatusText.Get(); status != "" {
			ui.Text(status).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}

		ui.Spacer()

		kvmSecondaryBtn28(app.T("pve.conn_settings"), false, func() {
			st.ShowConnForm.Set(!showForm)
		})
		if connected {
			kvmPrimaryBtn28(app.T("pve.refresh"), loading, func() {
				a := app
				a.RefreshPVEStudio(tab, st)
			})
		}
	})
}

func renderPVEConnectionPanel(app *AppState, tab *TabSession, st *PVEStudioState) {
	mode := st.TransportMode.Get()
	auth := st.AuthMode.Get()
	loading := st.Loading.Get()

	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(10, 14),
		s.Gap(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Row 1: Transport & Auth mode chips
		ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
			ChipButton(app.T("pve.mode_https"), "", mode == "https", func() { st.TransportMode.Set("https") })
			ChipButton(app.T("pve.mode_ssh_tunnel"), "", mode == "ssh-tunnel", func() { st.TransportMode.Set("ssh-tunnel") })
			ChipButton(app.T("pve.mode_ssh_pvesh"), "", mode == "ssh-pvesh", func() { st.TransportMode.Set("ssh-pvesh") })

			if mode != "ssh-pvesh" {
				ui.Box().Style(s.Width(1), s.Height(18), s.Background(s.Palette.Border))
				ChipButton(app.T("pve.auth_token"), "", auth == "token", func() { st.AuthMode.Set("token") })
				ChipButton(app.T("pve.auth_password"), "", auth == "password", func() { st.AuthMode.Set("password") })
			}

			ui.Spacer()
			if mode != "ssh-pvesh" {
				ui.Checkbox(st.InsecureSkipVerify, app.T("pve.insecure_tls"))
			}
			kvmSecondaryBtn28(app.T("pve.save_bookmark"), loading, func() {
				if _, err := app.SavePVEStudioAsBookmark(st); err != nil {
					st.ErrorText.Set(err.Error())
				}
			})
			kvmPrimaryBtn28(app.T("pve.connect"), loading, func() {
				app.ConnectPVEStudio(tab, st)
			})
		})

		// Row 2: Host / Port / Credentials (hidden in pure ssh-pvesh mode)
		if mode != "ssh-pvesh" {
			ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.Column().Style(s.Width(200), s.Gap(3)).Children(func() {
					kvmFieldLabel(app.T("pve.host"))
					ui.TextInput(st.Host).Placeholder("192.168.1.10").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
				})
				ui.Column().Style(s.Width(76), s.Gap(3)).Children(func() {
					kvmFieldLabel(app.T("pve.port"))
					ui.TextInput(st.Port).Placeholder("8006").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
				})
				if auth == "token" {
					ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(3)).Children(func() {
						kvmFieldLabel(app.T("pve.token_id"))
						ui.TextInput(st.TokenID).Placeholder("root@pam!myterm").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(3)).Children(func() {
						kvmFieldLabel(app.T("pve.token_secret"))
						ui.TextInput(st.TokenSecret).Placeholder("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				} else {
					ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(3)).Children(func() {
						kvmFieldLabel(app.T("pve.username"))
						ui.TextInput(st.Username).Placeholder("root@pam").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
					ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(3)).Children(func() {
						kvmFieldLabel(app.T("pve.password"))
						ui.TextInput(st.Password).Placeholder("••••••••").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(28))
					})
				}
			})
		}
	})
}

func renderPVETOFUBanner(app *AppState, tab *TabSession, st *PVEStudioState, observedFP string) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Padding(8, 14),
		s.Gap(10),
		s.Align(s.Center),
		s.Background(s.Hex("#2e2412")),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Hex("#78350f")),
	).Children(func() {
		shortFP := observedFP
		if len(shortFP) > 24 {
			shortFP = shortFP[:24] + "…"
		}
		ui.Text(fmt.Sprintf("TLS SHA-256 (%s): %s", st.PendingTrustHost.Get(), shortFP)).Style(s.FontSize(11.5), s.TextColor(s.Hex("#fde68a")))
		ui.Spacer()
		kvmPrimaryBtn28(app.T("pve.trust_fp_btn"), false, func() {
			st.PinnedFP.Set(observedFP)
			st.PendingTrustFP.Set("")
			app.ConnectPVEStudio(tab, st)
		})
	})
}

func renderPVESudoBanner(app *AppState, tab *TabSession, st *PVEStudioState) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Padding(8, 14),
		s.Gap(8),
		s.Align(s.Center),
		s.Background(s.Hex("#2e2412")),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Hex("#78350f")),
	).Children(func() {
		ui.Text(app.T("pve.sudo_prompt")).Style(s.FontSize(11.5), s.TextColor(s.Hex("#fde68a")))
		ui.TextInput(st.SudoPassword).Placeholder("sudo password").Style(s.Font("monospace"), s.Width(180), s.Height(28))
		kvmPrimaryBtn28(app.T("pve.sudo_apply"), false, func() {
			st.UseSudo.Set(true)
			st.NeedsElevation.Set(false)
			app.ConnectPVEStudio(tab, st)
		})
	})
}

func renderPVESidebarTree(app *AppState, tab *TabSession, st *PVEStudioState) {
	resources := st.getResources(true)
	q := strings.ToLower(strings.TrimSpace(st.FilterQuery.Get()))
	selected := st.SelectedKey.Get()

	ui.Column().Style(
		s.Width(260),
		s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 1, 0, 0),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Padding(8, 8, 6, 8)).Children(func() {
			ErgonomicSearchInput(app, st.FilterQuery, func() string { return app.T("pve.search_ph") }, nil, nil)
		})

		ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(0), s.MinHeight(0), s.Padding(4, 8, 8, 8)).Children(func() {
			if len(resources) == 0 {
				ui.Text(app.T("pve.empty_hint")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Padding(8))
				return
			}

			renderSection := func(title string, filter func(pve.ClusterResource) bool) {
				var items []pve.ClusterResource
				for _, r := range resources {
					if !filter(r) {
						continue
					}
					if q != "" {
						hay := strings.ToLower(r.DisplayName() + " " + r.Node + " " + strconv.Itoa(r.VMID) + " " + r.Tags + " " + r.Type)
						if !strings.Contains(hay, q) {
							continue
						}
					}
					items = append(items, r)
				}
				if len(items) == 0 {
					return
				}
				ui.Text(title).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Padding(8, 4, 4, 4))
				for _, item := range items {
					res := item
					isSel := res.ID == selected
					bg := s.Transparent
					if isSel {
						bg = s.Palette.SurfaceHover
					}
					dotColor := s.Palette.TextMuted
					switch res.Status {
					case "running", "online", "available":
						dotColor = s.Hex("#22c55e")
					case "paused":
						dotColor = s.Hex("#f59e0b")
					}
					ui.Row().
						OnClick(func() {
							st.SelectedKey.Set(res.ID)
							app.LoadPVESelectionDetails(tab, st, res.ID)
						}).
						Style(
							s.Width(s.Fill),
							s.Height(30),
							s.Padding(0, 8),
							s.Gap(8),
							s.Radius(5),
							s.Align(s.Center),
							s.Background(bg),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(dotColor), s.Shrink(0))
							label := res.DisplayName()
							if res.VMID > 0 {
								label = fmt.Sprintf("%d · %s", res.VMID, res.DisplayName())
							}
							ui.Text(label).Style(s.FontSize(12), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
							if res.Type == "qemu" || res.Type == "lxc" {
								ui.Text(strings.ToUpper(res.Type)).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							}
						})
				}
			}

			renderSection(app.T("pve.sec_nodes"), func(r pve.ClusterResource) bool { return r.Type == "node" })
			renderSection(app.T("pve.sec_guests"), func(r pve.ClusterResource) bool { return r.IsGuest() })
			renderSection(app.T("pve.sec_storage"), func(r pve.ClusterResource) bool { return r.Type == "storage" })
		})
	})
}

func renderPVEDetailPane(app *AppState, tab *TabSession, st *PVEStudioState) {
	selectedKey := st.SelectedKey.Get()
	var current *pve.ClusterResource
	for _, r := range st.getResources(true) {
		if r.ID == selectedKey {
			cp := r
			current = &cp
			break
		}
	}

	ui.Column().Style(s.Grow(1), s.Width(0), s.MinWidth(0), s.Height(s.Fill), s.Padding(12, 16), s.Gap(12)).Children(func() {
		if current == nil {
			ui.Column().Style(s.Width(s.Fill), s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Gap(6)).Children(func() {
				ui.Text(app.T("pve.studio_tab_title")).Style(s.FontSize(16), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				ui.Text(app.T("pve.empty_hint")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
			})
			return
		}

		res := *current
		loading := st.Loading.Get()

		// Header row 1: Name + status badge
		ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
			title := res.DisplayName()
			if res.VMID > 0 {
				title = fmt.Sprintf("%s (%s %d · %s)", res.DisplayName(), strings.ToUpper(res.Type), res.VMID, res.Node)
			}
			ui.Text(title).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
			ui.Row().Style(s.Padding(2, 8), s.Radius(4), s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
				ui.Text(strings.ToUpper(res.Status)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})

		// Header row 2: Aligned guest lifecycle & console controls
		if res.IsGuest() {
			ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
				if res.Status != "running" {
					kvmPrimaryBtn28(app.T("pve.act_start"), loading, func() { app.runPVEGuestPower(tab, st, res, pve.PowerStart) })
				} else {
					kvmSecondaryBtn28(app.T("pve.act_shutdown"), loading, func() { app.runPVEGuestPower(tab, st, res, pve.PowerShutdown) })
					kvmSecondaryBtn28(app.T("pve.act_reboot"), loading, func() { app.runPVEGuestPower(tab, st, res, pve.PowerReboot) })
					kvmSecondaryBtn28(app.T("pve.act_stop"), loading, func() { app.runPVEGuestPower(tab, st, res, pve.PowerStop) })
					if st.ActiveMode.Get() != "ssh-pvesh" {
						kvmPrimaryBtn28(app.T("pve.act_vnc"), loading, func() { app.openPVEVNCConsole(tab, st, res) })
					}
				}
			})
		}

		// Sub-tab switcher
		activeTab := st.ActiveSubTab.Get()
		ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
			ChipButton(app.T("pve.tab_overview"), "", activeTab == "overview", func() { st.ActiveSubTab.Set("overview") })
			if res.IsGuest() {
				ChipButton(app.T("pve.tab_snapshots"), "", activeTab == "snapshots", func() { st.ActiveSubTab.Set("snapshots") })
			}
			if res.Type == "storage" {
				ChipButton(app.T("pve.tab_storage"), "", activeTab == "storage", func() { st.ActiveSubTab.Set("storage") })
			}
			ChipButton(app.T("pve.tab_tasks"), "", activeTab == "tasks", func() { st.ActiveSubTab.Set("tasks") })
		})

		ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(0), s.MinHeight(0)).Children(func() {
			switch activeTab {
			case "snapshots":
				if res.IsGuest() {
					renderPVESnapshotsView(app, tab, st, res)
					return
				}
			case "storage":
				if res.Type == "storage" {
					renderPVEStorageView(st)
					return
				}
			case "tasks":
				renderPVETasksView(st)
				return
			}
			renderPVEOverviewView(st, res)
		})
	})
}

func renderPVEOverviewView(st *PVEStudioState, res pve.ClusterResource) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
		// KPI Cards Row
		ui.Row().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
			renderPVEKPICard("CPU", fmt.Sprintf("%.1f%%", res.CPU*100), fmt.Sprintf("%d vCPU", res.MaxCPU))
			renderPVEKPICard("Memory", formatPVEBytes(res.Mem), fmt.Sprintf("of %s", formatPVEBytes(res.MaxMem)))
			renderPVEKPICard("Disk", formatPVEBytes(res.Disk), fmt.Sprintf("of %s", formatPVEBytes(res.MaxDisk)))
			renderPVEKPICard("Uptime", formatPVEUptime(res.Uptime), res.Node)
		})

		if ns := st.SelectedNodeStatus.Get(); ns != nil && res.Type == "node" {
			ui.Column().Style(kvmSectionCardStyle()).Children(func() {
				ui.Text("Node Hardware & Software").Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				renderPVEKVRow("Proxmox Version", ns.PVEVersion)
				renderPVEKVRow("Kernel", ns.KernelVersion)
				renderPVEKVRow("CPU Model", fmt.Sprintf("%s (%d CPUs)", ns.CPUInfo.Model, ns.CPUInfo.CPUs))
				if len(ns.LoadAvg) > 0 {
					renderPVEKVRow("Load Average", strings.Join(ns.LoadAvg, "  "))
				}
			})
		}

		if cfg := st.SelectedGuestConfig.Get(); cfg != nil && res.IsGuest() {
			ui.Column().Style(kvmSectionCardStyle()).Children(func() {
				ui.Text("Guest Configuration").Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				renderPVEKVRow("OS Type", cfg.OSType)
				renderPVEKVRow("Compute", fmt.Sprintf("%d socket(s) × %d core(s)", maxInt(cfg.Sockets, 1), maxInt(cfg.Cores, 1)))
				renderPVEKVRow("Allocated RAM", fmt.Sprintf("%d MiB", cfg.Memory))
				renderPVEKVRow("Start at Boot", fmt.Sprintf("%v", cfg.OnBoot == 1))
				if res.Tags != "" {
					renderPVEKVRow("Tags", res.Tags)
				}
				if cfg.Description != "" {
					renderPVEKVRow("Notes", cfg.Description)
				}
			})
		}

		if res.Type == "storage" {
			renderPVEStorageView(st)
		}
	})
}

func renderPVESnapshotsView(app *AppState, tab *TabSession, st *PVEStudioState, res pve.ClusterResource) {
	snaps := st.getSnapshots()
	ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
		ui.Row().Style(kvmSectionCardStyle(), s.Align(s.Center)).Children(func() {
			ui.TextInput(st.NewSnapName).Placeholder(app.T("pve.snap_name_ph")).Style(s.Font("monospace"), s.Width(210), s.Height(28))
			ui.TextInput(st.NewSnapDesc).Placeholder(app.T("pve.snap_desc_ph")).Style(s.Grow(1), s.MinWidth(0), s.Height(28))
			kvmPrimaryBtn28(app.T("pve.snap_create"), st.Loading.Get(), func() {
				name := strings.TrimSpace(st.NewSnapName.Peek())
				desc := strings.TrimSpace(st.NewSnapDesc.Peek())
				if name == "" {
					return
				}
				cli := st.getClient()
				if cli == nil {
					return
				}
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					if _, err := cli.CreateSnapshot(ctx, res.Node, pve.GuestType(res.Type), res.VMID, name, desc, false); err != nil {
						app.handlePVEError(st, err)
						return
					}
					app.PostUI(func() {
						st.NewSnapName.Set("")
						st.NewSnapDesc.Set("")
						app.LoadPVESelectionDetails(tab, st, res.ID)
					})
				}()
			})
		})

		ui.Column().Style(kvmSectionCardStyle()).Children(func() {
			if len(snaps) == 0 {
				ui.Text("No snapshots found.").Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				return
			}
			for _, snap := range snaps {
				sn := snap
				ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Center), s.Padding(4, 0)).Children(func() {
					ui.Text(sn.Name).Style(s.FontSize(12.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.Width(160), s.SingleLine(true))
					ui.Text(sn.Description).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
					if sn.Name != "current" {
						kvmSecondaryBtn28(app.T("pve.snap_rollback"), false, func() {
							cli := st.getClient()
							if cli == nil {
								return
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
								defer cancel()
								if _, err := cli.RollbackSnapshot(ctx, res.Node, pve.GuestType(res.Type), res.VMID, sn.Name); err != nil {
									app.handlePVEError(st, err)
									return
								}
								app.PostUI(func() { app.LoadPVESelectionDetails(tab, st, res.ID) })
							}()
						})
						kvmSecondaryBtn28(app.T("pve.snap_delete"), false, func() {
							cli := st.getClient()
							if cli == nil {
								return
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
								defer cancel()
								if _, err := cli.DeleteSnapshot(ctx, res.Node, pve.GuestType(res.Type), res.VMID, sn.Name); err != nil {
									app.handlePVEError(st, err)
									return
								}
								app.PostUI(func() { app.LoadPVESelectionDetails(tab, st, res.ID) })
							}()
						})
					}
				})
			}
		})
	})
}

func renderPVEStorageView(st *PVEStudioState) {
	items := st.getStorageItems()
	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Text("Storage Volumes & Images").Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
		if len(items) == 0 {
			ui.Text("No volumes in this storage.").Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
			return
		}
		for _, it := range items {
			ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Center), s.Padding(3, 0)).Children(func() {
				ui.Text(it.VolID).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
				ui.Text(strings.ToUpper(it.Content)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(64), s.SingleLine(true))
				ui.Text(formatPVEBytes(it.Size)).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(80), s.SingleLine(true))
			})
		}
	})
}

func renderPVETasksView(st *PVEStudioState) {
	tasks := st.getTasks()
	ui.Column().Style(kvmSectionCardStyle()).Children(func() {
		ui.Text("Recent Node Tasks").Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
		if len(tasks) == 0 {
			ui.Text("No recent tasks.").Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
			return
		}
		for _, tk := range tasks {
			ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.Center), s.Padding(3, 0)).Children(func() {
				ui.Text(tk.Type).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Width(110), s.SingleLine(true))
				ui.Text(tk.ID).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(60), s.SingleLine(true))
				ui.Text(tk.User).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(110), s.SingleLine(true))
				statusColor := s.Hex("#22c55e")
				if tk.Status != "" && tk.Status != "OK" {
					statusColor = s.Hex("#f59e0b")
				}
				ui.Text(tk.Status).Style(s.FontSize(11.5), s.TextColor(statusColor), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
				if tk.StartTime > 0 {
					ui.Text(time.Unix(tk.StartTime, 0).Format("15:04:05")).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				}
			})
		}
	})
}

func renderPVEKPICard(title, value, sub string) {
	ui.Column().Style(
		s.Grow(1),
		s.MinWidth(0),
		s.Padding(10, 12),
		s.Gap(3),
		s.Radius(7),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		ui.Text(value).Style(s.FontSize(16), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
		ui.Text(sub).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

func renderPVEKVRow(k, v string) {
	ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.Center)).Children(func() {
		ui.Text(k).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(140), s.SingleLine(true))
		ui.Text(v).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
	})
}

func formatPVEBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatPVEUptime(sec int64) string {
	if sec <= 0 {
		return "—"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	if d > 0 {
		return fmt.Sprintf("%dd %dh", d, h)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
