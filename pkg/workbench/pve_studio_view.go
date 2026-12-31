// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file pve_studio_view.go
 * @brief Native Proxmox VE (PVE) Cluster Studio (TabKindPVE) supporting multiple
 *        independent PVE cluster tabs, Direct HTTPS API (Token / Ticket+CSRF),
 *        saved/new SSH Tunnel (:8006), and SSH pvesh JSON mode, with Cluster Overview,
 *        Node Services/Storage/Tasks+Log, and VM/LXC Power/Config/Clone/Migrate/Backup/
 *        Snapshot/VNC Console management.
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
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/pve"
	"myterm/pkg/remotedesk"
)

// TabKindPVE identifies the Main-View Proxmox VE Cluster Studio tab.
const TabKindPVE TabKind = "pve"

var pveTabState sync.Map // map[*TabSession]*PVEStudioState

// PVEStudioState holds reactive UI state and the active client for a single TabKindPVE tab.
// Each open PVE tab owns its own independent PVEStudioState so users can manage multiple
// Proxmox VE clusters simultaneously in parallel tabs.
type PVEStudioState struct {
	TargetURI      *ui.Signal[string]
	BoundHostTabID *ui.Signal[string]
	SSHBookmarkID  *ui.Signal[string]

	// Collapsible connection bar state (auto-collapses once connected)
	ConnDrawerOpen     *ui.Signal[bool]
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

	// Inline TLS TOFU prompt
	PendingTOFUHost *ui.Signal[string]
	PendingTOFUFP   *ui.Signal[string]

	// Inline sudo elevation prompt (pvesh mode)
	SudoPromptOpen *ui.Signal[bool]
	SudoPassword   *ui.Signal[string]
	ElevMode       *ui.Signal[string]
	SuAccount      *ui.Signal[string]

	// Connection & Cluster state
	Connected    *ui.Signal[bool]
	Loading      *ui.Signal[bool]
	VersionText  *ui.Signal[string]
	StatusText   *ui.Signal[string]
	ErrorText    *ui.Signal[string]
	FilterText   *ui.Signal[string]
	FilterKind   *ui.Signal[string] // "all", "qemu", "lxc", "running"
	SelectedID   *ui.Signal[string] // "cluster", "node/<name>", "qemu/<vmid>", "lxc/<vmid>"
	DetailTab    *ui.Signal[string] // "overview", "config", "snapshots", "backups", "storage", "services", "tasks", "console"
	Resources    *ui.Signal[[]pve.ClusterResource]
	NodeDetail   *ui.Signal[*pve.NodeStatus]
	NodeServices *ui.Signal[[]pve.NodeService]
	GuestDetail  *ui.Signal[*pve.GuestConfig]
	Snapshots    *ui.Signal[[]pve.Snapshot]
	StorageItems *ui.Signal[[]pve.StorageContent]
	BackupItems  *ui.Signal[[]pve.StorageContent]
	SelectedStor *ui.Signal[string]
	Tasks        *ui.Signal[[]pve.TaskSummary]
	SelectedUPID *ui.Signal[string]
	TaskLogLines *ui.Signal[[]pve.TaskLogLine]

	// Snapshot creation inputs
	SnapName    *ui.Signal[string]
	SnapDesc    *ui.Signal[string]
	SnapWithRAM *ui.Signal[bool]

	// Guest config editor inputs
	CfgName   *ui.Signal[string]
	CfgCores  *ui.Signal[string]
	CfgMemory *ui.Signal[string]
	CfgOnBoot *ui.Signal[bool]
	CfgTags   *ui.Signal[string]
	CfgDesc   *ui.Signal[string]

	// Inline Clone / Migrate / Backup panels
	ActionPanel   *ui.Signal[string] // "", "clone", "migrate"
	CloneNewID    *ui.Signal[string]
	CloneName     *ui.Signal[string]
	CloneFull     *ui.Signal[bool]
	MigrateTarget *ui.Signal[string]
	MigrateOnline *ui.Signal[bool]
	BackupStorage *ui.Signal[string]
	BackupMode    *ui.Signal[string] // "snapshot", "suspend", "stop"

	// Inline confirmation bar for destructive operations
	ConfirmMsg    *ui.Signal[string]
	confirmAction func()

	// Embedded VNC Console state
	VNCSession *ui.Signal[remotedesk.DesktopSession]
	VNCStatus  *ui.Signal[string]

	// Seamless background auto-refresh state
	AutoRefresh      *ui.Signal[bool]
	pollBurst        AdaptivePollBurst
	refreshFlight    atomic.Bool
	detailFlight     atomic.Bool
	lastCfgLoadedKey string

	mu       sync.Mutex
	client   *pve.Client
	ownedSSH *protocol.SSHSession
}

// NewPVEStudioState allocates reactive signals for a PVE Cluster Studio tab.
func NewPVEStudioState(rawURI string) *PVEStudioState {
	st := &PVEStudioState{
		TargetURI:          ui.NewSignal(strings.TrimSpace(rawURI)),
		BoundHostTabID:     ui.NewSignal(""),
		SSHBookmarkID:      ui.NewSignal(""),
		ConnDrawerOpen:     ui.NewSignal(true),
		TransportMode:      ui.NewSignal("https"),
		AuthMode:           ui.NewSignal("token"),
		Host:               ui.NewSignal(""),
		Port:               ui.NewSignal("8006"),
		TokenID:            ui.NewSignal(""),
		TokenSecret:        ui.NewSignal(""),
		Username:           ui.NewSignal("root@pam"),
		Password:           ui.NewSignal(""),
		PinnedFP:           ui.NewSignal(""),
		InsecureSkipVerify: ui.NewSignal(false),
		PendingTOFUHost:    ui.NewSignal(""),
		PendingTOFUFP:      ui.NewSignal(""),
		SudoPromptOpen:     ui.NewSignal(false),
		SudoPassword:       ui.NewSignal(""),
		ElevMode:           ui.NewSignal("sudo"),
		SuAccount:          ui.NewSignal("root"),
		Connected:          ui.NewSignal(false),
		Loading:            ui.NewSignal(false),
		VersionText:        ui.NewSignal(""),
		StatusText:         ui.NewSignal(""),
		ErrorText:          ui.NewSignal(""),
		FilterText:         ui.NewSignal(""),
		FilterKind:         ui.NewSignal("all"),
		SelectedID:         ui.NewSignal("cluster"),
		DetailTab:          ui.NewSignal("overview"),
		Resources:          ui.NewSignalFunc([]pve.ClusterResource(nil), nil),
		NodeDetail:         ui.NewSignal[*pve.NodeStatus](nil),
		NodeServices:       ui.NewSignalFunc([]pve.NodeService(nil), nil),
		GuestDetail:        ui.NewSignal[*pve.GuestConfig](nil),
		Snapshots:          ui.NewSignalFunc([]pve.Snapshot(nil), nil),
		StorageItems:       ui.NewSignalFunc([]pve.StorageContent(nil), nil),
		BackupItems:        ui.NewSignalFunc([]pve.StorageContent(nil), nil),
		SelectedStor:       ui.NewSignal("local"),
		Tasks:              ui.NewSignalFunc([]pve.TaskSummary(nil), nil),
		SelectedUPID:       ui.NewSignal(""),
		TaskLogLines:       ui.NewSignalFunc([]pve.TaskLogLine(nil), nil),
		SnapName:           ui.NewSignal(""),
		SnapDesc:           ui.NewSignal(""),
		SnapWithRAM:        ui.NewSignal(false),
		CfgName:            ui.NewSignal(""),
		CfgCores:           ui.NewSignal(""),
		CfgMemory:          ui.NewSignal(""),
		CfgOnBoot:          ui.NewSignal(false),
		CfgTags:            ui.NewSignal(""),
		CfgDesc:            ui.NewSignal(""),
		ActionPanel:        ui.NewSignal(""),
		CloneNewID:         ui.NewSignal(""),
		CloneName:          ui.NewSignal(""),
		CloneFull:          ui.NewSignal(true),
		MigrateTarget:      ui.NewSignal(""),
		MigrateOnline:      ui.NewSignal(true),
		BackupStorage:      ui.NewSignal("local"),
		BackupMode:         ui.NewSignal("snapshot"),
		ConfirmMsg:         ui.NewSignal(""),
		VNCSession:         ui.NewSignal[remotedesk.DesktopSession](nil),
		VNCStatus:          ui.NewSignal(""),
		AutoRefresh:        ui.NewSignal(true),
	}
	if strings.TrimSpace(rawURI) != "" {
		if parsed, err := pve.ParseURI(rawURI); err == nil {
			st.Host.Set(parsed.Host)
			st.Port.Set(strconv.Itoa(parsed.Port))
			st.PinnedFP.Set(parsed.PinnedFingerprintSHA256)
			st.InsecureSkipVerify.Set(parsed.InsecureSkipVerify)
			st.SSHBookmarkID.Set(parsed.SSHBookmarkID)
			if parsed.Scheme == "pve+ssh" {
				if parsed.SSHMode == "pvesh" {
					st.TransportMode.Set("ssh-pvesh")
				} else {
					st.TransportMode.Set("ssh-tunnel")
				}
				if parsed.Username != "" {
					st.Username.Set(parsed.Username)
					st.Password.Set(parsed.Password)
				}
				if parsed.TokenID != "" {
					st.AuthMode.Set("token")
					st.TokenID.Set(parsed.TokenID)
					st.TokenSecret.Set(parsed.TokenSecret)
				}
			} else if parsed.AuthMode == pve.AuthAPIToken && parsed.TokenID != "" {
				st.AuthMode.Set("token")
				st.TokenID.Set(parsed.TokenID)
				st.TokenSecret.Set(parsed.TokenSecret)
			} else if parsed.Username != "" {
				st.AuthMode.Set("password")
				st.Username.Set(parsed.Username)
				st.Password.Set(parsed.Password)
			}
			st.ConnDrawerOpen.Set(false)
		}
	}
	return st
}

func getPVEStudioForTab(tab *TabSession) *PVEStudioState {
	if tab == nil {
		return nil
	}
	if v, ok := pveTabState.Load(tab); ok {
		return v.(*PVEStudioState)
	}
	st := NewPVEStudioState(tab.RawURI)
	pveTabState.Store(tab, st)
	return st
}

func (st *PVEStudioState) closeResources() {
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.client = nil
	sshOwned := st.ownedSSH
	st.ownedSSH = nil
	st.mu.Unlock()
	if cli != nil {
		_ = cli.Close()
	}
	if sshOwned != nil {
		_ = sshOwned.Close()
	}
	if vnc := st.VNCSession.Peek(); vnc != nil {
		_ = vnc.Close()
		st.VNCSession.Set(nil)
	}
}

// OpenPVEWorkbenchTab opens or activates a Main-View TabKindPVE Cluster Studio tab.
// Each distinct PVE cluster URI or bound SSH host gets its own independent TabKindPVE tab,
// allowing simultaneous multi-cluster PVE management.
func (a *AppState) OpenPVEWorkbenchTab(rawURI string, hostTab *TabSession) *TabSession {
	if a == nil {
		return nil
	}
	trimmedURI := strings.TrimSpace(rawURI)
	if trimmedURI == "" && hostTab != nil {
		if _, parsedSSH, err := protocol.ParseURI(hostTab.RawURI); err == nil {
			if h := strings.TrimSpace(parsedSSH.String("host")); h != "" {
				trimmedURI = fmt.Sprintf("pve+ssh://%s?mode=pvesh", h)
			}
		}
	}

	// Reuse existing PVE tab only if it matches the exact same cluster URI or bound SSH host tab.
	for _, existing := range a.Tabs.Peek() {
		if existing == nil || existing.Kind != TabKindPVE {
			continue
		}
		st := getPVEStudioForTab(existing)
		sameURI := trimmedURI != "" && strings.EqualFold(strings.TrimSpace(st.TargetURI.Peek()), trimmedURI)
		sameHost := hostTab != nil && st.BoundHostTabID.Peek() == hostTab.ID
		bothBlank := trimmedURI == "" && hostTab == nil && strings.TrimSpace(st.TargetURI.Peek()) == "" && st.BoundHostTabID.Peek() == ""
		if sameURI || sameHost || bothBlank {
			a.ActiveTabID.Set(existing.ID)
			return existing
		}
	}

	title := a.TP("pve.title")
	subtitle := "Proxmox VE"
	if trimmedURI != "" {
		if parsed, err := pve.ParseURI(trimmedURI); err == nil && parsed.Host != "" {
			title = "PVE · " + parsed.Host
			subtitle = fmt.Sprintf("%s:%d", parsed.Host, parsed.Port)
		}
	}
	if hostTab != nil {
		lbl := strings.TrimSpace(hostTab.Title.Peek())
		if lbl != "" {
			title = "PVE · " + lbl
			subtitle = "[SSH] " + lbl
		}
	}

	tab := a.newBlankTab(title, subtitle, trimmedURI, "#f97316", ViewModeVT)
	tab.Kind = TabKindPVE
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")

	st := NewPVEStudioState(trimmedURI)
	if hostTab != nil {
		st.BoundHostTabID.Set(hostTab.ID)
		if strings.TrimSpace(rawURI) == "" {
			st.TransportMode.Set("ssh-pvesh")
		}
		st.ConnDrawerOpen.Set(false)
	}
	pveTabState.Store(tab, st)

	tabs := a.Tabs.Peek()
	next := make([]*TabSession, len(tabs)+1)
	copy(next, tabs)
	next[len(tabs)] = tab
	a.Tabs.Set(next)
	a.ActiveTabID.Set(tab.ID)

	if trimmedURI != "" || hostTab != nil {
		a.ConnectPVEStudioAsync(tab)
	}
	return tab
}

func (a *AppState) resolveBoundSSHSession(st *PVEStudioState) *protocol.SSHSession {
	if a == nil || st == nil {
		return nil
	}
	id := strings.TrimSpace(st.BoundHostTabID.Peek())
	if id != "" {
		for _, t := range a.Tabs.Peek() {
			if t != nil && t.ID == id {
				if sshSess, ok := t.Session().(*protocol.SSHSession); ok {
					return sshSess
				}
			}
		}
	}
	return nil
}

// ConnectPVEStudioAsync establishes a PVE Client using the active transport mode
// (Direct HTTPS, SSH Tunnel, or SSH pvesh) and refreshes the cluster resource tree.
func (a *AppState) ConnectPVEStudioAsync(tab *TabSession) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.Loading.Set(true)
	st.ErrorText.Set("")
	st.PendingTOFUHost.Set("")
	st.PendingTOFUFP.Set("")
	st.SudoPromptOpen.Set(false)

	mode := st.TransportMode.Peek()
	authMode := st.AuthMode.Peek()
	host := strings.TrimSpace(st.Host.Peek())
	portNum, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if portNum <= 0 {
		portNum = 8006
	}
	tokenID := strings.TrimSpace(st.TokenID.Peek())
	tokenSecret := strings.TrimSpace(st.TokenSecret.Peek())
	user := strings.TrimSpace(st.Username.Peek())
	pass := st.Password.Peek()
	fp := strings.TrimSpace(st.PinnedFP.Peek())
	insecure := st.InsecureSkipVerify.Peek()
	sudoPass := st.SudoPassword.Peek()
	elevMode := st.ElevMode.Peek()
	suAccount := st.SuAccount.Peek()
	rawURI := strings.TrimSpace(st.TargetURI.Peek())
	sshBmID := strings.TrimSpace(st.SSHBookmarkID.Peek())
	boundSSH := a.resolveBoundSSHSession(st)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		var cfg pve.ConnectionConfig
		var ownedSSH *protocol.SSHSession

		if mode == "ssh-pvesh" || mode == "ssh-tunnel" {
			sshSess := boundSSH
			if sshSess == nil {
				// Auto-resolve or dial saved/inline SSH connection for pve+ssh:// bookmarks!
				parsed, pErr := pve.ParseURI(rawURI)
				if pErr != nil {
					parsed = pve.ParsedURI{
						Scheme:        "pve+ssh",
						Host:          host,
						Port:          22,
						Username:      user,
						Password:      pass,
						SSHBookmarkID: sshBmID,
					}
				}
				dialed, owned, dErr := a.ResolveOrDialSSHForPVE(ctx, parsed)
				if dErr != nil {
					a.PostUI(func() {
						st.Loading.Set(false)
						st.Connected.Set(false)
						st.ErrorText.Set(dErr.Error())
						st.ConnDrawerOpen.Set(true)
					})
					return
				}
				sshSess = dialed
				if owned {
					ownedSSH = dialed
				}
			}

			if mode == "ssh-pvesh" {
				cfg = pve.ConnectionConfig{
					AuthMode: pve.AuthSSHPvesh,
					SSHExec: func(execCtx context.Context, cmd string) (string, error) {
						var stdout, stderr bytes.Buffer
						err := sshSess.ExecStream(execCtx, cmd, nil, &stdout, &stderr)
						if err != nil {
							if stderr.Len() > 0 {
								return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
							}
							return stdout.String(), err
						}
						if strings.TrimSpace(stdout.String()) == "" && strings.TrimSpace(stderr.String()) != "" {
							return "", errors.New(strings.TrimSpace(stderr.String()))
						}
						return stdout.String(), nil
					},
					SSHExecWithStdin: func(execCtx context.Context, cmd string, stdin string) (string, error) {
						var stdout, stderr bytes.Buffer
						err := sshSess.ExecStream(execCtx, cmd, strings.NewReader(stdin), &stdout, &stderr)
						if err != nil && stderr.Len() > 0 {
							return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
						}
						return stdout.String(), err
					},
					UseSudo:      sudoPass != "",
					SudoPassword:  sudoPass,
					ElevationMode: elevMode,
					SuAccount:     suAccount,
				}
			} else {
				dialer := sshSess.Dialer()
				cfg = pve.ConnectionConfig{
					Host:               "127.0.0.1",
					Port:               8006,
					Scheme:             "https",
					InsecureSkipVerify: true,
					DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
						return dialer.DialContext(dialCtx, network, addr)
					},
				}
				if authMode == "password" && user != "" {
					cfg.AuthMode = pve.AuthPassword
					cfg.Username = user
					cfg.Password = pass
				} else {
					cfg.AuthMode = pve.AuthAPIToken
					cfg.TokenID = tokenID
					cfg.TokenSecret = tokenSecret
				}
			}
		} else {
			cfg = pve.ConnectionConfig{
				Host:                    host,
				Port:                    portNum,
				Scheme:                  "https",
				InsecureSkipVerify:      insecure,
				PinnedFingerprintSHA256: fp,
			}
			if authMode == "password" {
				cfg.AuthMode = pve.AuthPassword
				cfg.Username = user
				cfg.Password = pass
			} else {
				cfg.AuthMode = pve.AuthAPIToken
				cfg.TokenID = tokenID
				cfg.TokenSecret = tokenSecret
			}
		}

		cli, err := pve.NewClient(cfg)
		if err != nil {
			if ownedSSH != nil {
				_ = ownedSSH.Close()
			}
			a.PostUI(func() {
				st.Loading.Set(false)
				st.Connected.Set(false)
				st.ErrorText.Set(err.Error())
				st.ConnDrawerOpen.Set(true)
			})
			return
		}

		ver, err := cli.Version(ctx)
		if err != nil {
			_ = cli.Close()
			if ownedSSH != nil {
				_ = ownedSSH.Close()
			}
			var fpErr *pve.FingerprintMismatchError
			a.PostUI(func() {
				st.Loading.Set(false)
				st.Connected.Set(false)
				if errors.As(err, &fpErr) {
					st.PendingTOFUHost.Set(fpErr.Host)
					st.PendingTOFUFP.Set(fpErr.Observed)
					st.ErrorText.Set(fpErr.Error())
				} else if errors.Is(err, pve.ErrElevationRequired) {
					st.ErrorText.Set(err.Error())
					boundTab := a.findTabByIDPeek(st.BoundHostTabID.Peek())
					if sudoPass == "" {
						if authPW, ok := ConsumeSessionAuthPasswordForSudo(boundTab); ok {
							st.SudoPassword.Set(authPW)
							st.ElevMode.Set("sudo")
							a.ConnectPVEStudioAsync(tab)
							return
						}
					}
					a.RequestPrivilegeModal(boundTab, "pvesh get /version", err.Error(), func(cred EscalationCredential) {
						st.SudoPassword.Set(cred.Password)
						st.ElevMode.Set(cred.Mode)
						st.SuAccount.Set(cred.Account)
						a.ConnectPVEStudioAsync(tab)
					})
				} else {
					st.ErrorText.Set(err.Error())
					a.ToastError("Proxmox VE", err.Error())
					st.ConnDrawerOpen.Set(true)
				}
			})
			return
		}

		resources, rErr := cli.ClusterResources(ctx, "")
		if rErr != nil {
			_ = cli.Close()
			if ownedSSH != nil {
				_ = ownedSSH.Close()
			}
			a.PostUI(func() {
				st.Loading.Set(false)
				st.Connected.Set(false)
				if errors.Is(rErr, pve.ErrElevationRequired) {
					st.SudoPromptOpen.Set(true)
					st.ErrorText.Set(rErr.Error())
				} else {
					st.ErrorText.Set(rErr.Error())
					st.ConnDrawerOpen.Set(true)
				}
			})
			return
		}

		sortClusterResources(resources)

		st.mu.Lock()
		oldCli := st.client
		oldSSH := st.ownedSSH
		st.client = cli
		st.ownedSSH = ownedSSH
		st.mu.Unlock()
		if oldCli != nil {
			_ = oldCli.Close()
		}
		if oldSSH != nil {
			_ = oldSSH.Close()
		}

		a.PostUI(func() {
			st.Loading.Set(false)
			st.Connected.Set(true)
			st.ConnDrawerOpen.Set(false)
			st.ErrorText.Set("")
			st.VersionText.Set("PVE " + ver.Version)
			st.StatusText.Set(fmt.Sprintf("%s · %d resources", cli.Mode(), len(resources)))
			st.Resources.Set(resources)
			if curSel := st.SelectedID.Peek(); curSel == "" {
				st.SelectedID.Set("cluster")
			}
			if sel := st.SelectedID.Peek(); sel != "" && sel != "cluster" {
				a.LoadPVEResourceDetailAsync(tab, sel)
			}
		})
	}()
}

func pveClusterResourcesEqual(a, b []pve.ClusterResource) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.ID != y.ID || x.Type != y.Type || x.Node != y.Node || x.VMID != y.VMID ||
			x.Name != y.Name || x.Status != y.Status || x.MaxCPU != y.MaxCPU ||
			x.Mem != y.Mem || x.MaxMem != y.MaxMem || x.Disk != y.Disk || x.MaxDisk != y.MaxDisk ||
			x.Uptime != y.Uptime || x.NetIn != y.NetIn || x.NetOut != y.NetOut ||
			x.DiskRead != y.DiskRead || x.DiskWrite != y.DiskWrite || x.Storage != y.Storage ||
			x.Content != y.Content || int(x.CPU*1000) != int(y.CPU*1000) {
			return false
		}
	}
	return true
}

// RefreshPVEClusterAsync reloads the cluster resource list and currently selected detail view.
func (a *AppState) RefreshPVEClusterAsync(tab *TabSession) {
	a.refreshPVEClusterInternal(tab, false)
}

// RefreshPVEClusterSilentAsync performs a background auto-refresh without flashing Loading spinners,
// resetting scroll positions, overwriting form inputs, or spamming error Toasts.
func (a *AppState) RefreshPVEClusterSilentAsync(tab *TabSession) {
	a.refreshPVEClusterInternal(tab, true)
}

func (a *AppState) refreshPVEClusterInternal(tab *TabSession, silent bool) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		if !silent {
			a.ConnectPVEStudioAsync(tab)
		}
		return
	}
	if !st.refreshFlight.CompareAndSwap(false, true) {
		return
	}
	if !silent {
		st.Loading.Set(true)
	}
	go func() {
		defer st.refreshFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		resources, err := cli.ClusterResources(ctx, "")
		if err != nil {
			a.PostUI(func() {
				if !silent {
					st.Loading.Set(false)
					st.ErrorText.Set(err.Error())
				}
			})
			return
		}
		sortClusterResources(resources)
		a.PostUI(func() {
			if !silent {
				st.Loading.Set(false)
			}
			if st.ErrorText.Peek() != "" {
				st.ErrorText.Set("")
			}
			if !pveClusterResourcesEqual(st.Resources.Peek(), resources) {
				st.Resources.Set(resources)
			}
			nextStatus := fmt.Sprintf("%s · %d resources", cli.Mode(), len(resources))
			if st.StatusText.Peek() != nextStatus {
				st.StatusText.Set(nextStatus)
			}
			if sel := st.SelectedID.Peek(); sel != "" && sel != "cluster" {
				a.loadPVEResourceDetailInternal(tab, sel, silent)
			}
		})
	}()
}

// LoadPVEResourceDetailAsync loads node status/services/storage/tasks or guest config/snapshots/backups/tasks.
func (a *AppState) LoadPVEResourceDetailAsync(tab *TabSession, resID string) {
	a.loadPVEResourceDetailInternal(tab, resID, false)
}

func (a *AppState) loadPVEResourceDetailInternal(tab *TabSession, resID string, silent bool) {
	st := getPVEStudioForTab(tab)
	if st == nil || resID == "" || resID == "cluster" {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	var target *pve.ClusterResource
	for _, r := range st.Resources.Peek() {
		if r.ID == resID {
			cp := r
			target = &cp
			break
		}
	}
	if target == nil {
		return
	}
	if silent && !st.detailFlight.CompareAndSwap(false, true) {
		return
	}

	// Find first storage that supports backups for this node.
	backupStor := st.BackupStorage.Peek()
	var nodeStorages []pve.ClusterResource
	for _, r := range st.Resources.Peek() {
		if r.Type == "storage" && r.Node == target.Node {
			nodeStorages = append(nodeStorages, r)
			if strings.Contains(r.Content, "backup") && (backupStor == "" || backupStor == "local") {
				backupStor = r.Storage
			}
		}
	}

	go func() {
		if silent {
			defer st.detailFlight.Store(false)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if target.Type == "node" {
			ns, _ := cli.NodeStatus(ctx, target.Node)
			svcs, _ := cli.NodeServices(ctx, target.Node)
			tasks, _ := cli.NodeTasks(ctx, target.Node, 30)
			storName := st.SelectedStor.Peek()
			if storName == "" && len(nodeStorages) > 0 {
				storName = nodeStorages[0].Storage
			}
			if storName == "" {
				storName = "local"
			}
			items, _ := cli.StorageContent(ctx, target.Node, storName, "")
			var activeLog []pve.TaskLogLine
			savedUPID := st.SelectedUPID.Peek()
			if savedUPID != "" && st.DetailTab.Peek() == "tasks" {
				activeLog, _ = cli.TaskLog(ctx, target.Node, savedUPID, 0, 200)
			}
			a.PostUI(func() {
				if st.SelectedID.Peek() != resID {
					return
				}
				st.NodeDetail.Set(ns)
				st.NodeServices.Set(svcs)
				st.Tasks.Set(tasks)
				if st.SelectedStor.Peek() != storName {
					st.SelectedStor.Set(storName)
				}
				st.StorageItems.Set(items)
				if savedUPID != "" && activeLog != nil && st.SelectedUPID.Peek() == savedUPID {
					st.TaskLogLines.Set(activeLog)
				}
			})
			return
		}
		if target.IsGuest() {
			gType := pve.GuestType(target.Type)
			cfg, _ := cli.GuestConfig(ctx, target.Node, gType, target.VMID)
			snaps, _ := cli.Snapshots(ctx, target.Node, gType, target.VMID)
			tasks, _ := cli.NodeTasks(ctx, target.Node, 40)
			var filteredTasks []pve.TaskSummary
			vmidStr := strconv.Itoa(target.VMID)
			for _, tk := range tasks {
				if tk.ID == vmidStr || strings.Contains(tk.UPID, ":"+vmidStr+":") {
					filteredTasks = append(filteredTasks, tk)
				}
			}
			var backups []pve.StorageContent
			if backupStor != "" {
				if allBk, err := cli.StorageContent(ctx, target.Node, backupStor, "backup"); err == nil {
					for _, bk := range allBk {
						if bk.VMID == target.VMID {
							backups = append(backups, bk)
						}
					}
				}
			}
			var activeLog []pve.TaskLogLine
			savedUPID := st.SelectedUPID.Peek()
			if savedUPID != "" && st.DetailTab.Peek() == "tasks" {
				activeLog, _ = cli.TaskLog(ctx, target.Node, savedUPID, 0, 200)
			}
			a.PostUI(func() {
				if st.SelectedID.Peek() != resID {
					return
				}
				st.GuestDetail.Set(cfg)
				st.Snapshots.Set(snaps)
				st.Tasks.Set(filteredTasks)
				if st.BackupStorage.Peek() != backupStor {
					st.BackupStorage.Set(backupStor)
				}
				st.BackupItems.Set(backups)
				if savedUPID != "" && activeLog != nil && st.SelectedUPID.Peek() == savedUPID {
					st.TaskLogLines.Set(activeLog)
				}
				if cfg != nil {
					nm := cfg.Name
					if nm == "" {
						nm = cfg.Hostname
					}
					cfgKey := fmt.Sprintf("%s|%s|%d|%d|%d|%s|%s", resID, nm, cfg.Cores, cfg.Memory, cfg.OnBoot, cfg.Tags, cfg.Description)
					// Never overwrite in-progress user edits during silent background polling unless selected guest or server config changed!
					if !silent || st.lastCfgLoadedKey != cfgKey {
						st.lastCfgLoadedKey = cfgKey
						st.CfgName.Set(nm)
						if cfg.Cores > 0 {
							st.CfgCores.Set(strconv.Itoa(cfg.Cores))
						} else {
							st.CfgCores.Set("")
						}
						if cfg.Memory > 0 {
							st.CfgMemory.Set(strconv.FormatInt(cfg.Memory, 10))
						} else {
							st.CfgMemory.Set("")
						}
						st.CfgOnBoot.Set(cfg.OnBoot == 1)
						st.CfgTags.Set(cfg.Tags)
						st.CfgDesc.Set(cfg.Description)
					}
				}
			})
		}
	}()
}

// RunPVEGuestPowerAsync sends a power lifecycle command and refreshes the cluster state.
func (a *AppState) RunPVEGuestPowerAsync(tab *TabSession, res pve.ClusterResource, action pve.PowerAction) {
	st := getPVEStudioForTab(tab)
	if st == nil || !res.IsGuest() {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	st.StatusText.Set(fmt.Sprintf("%s %s %d...", action, res.Type, res.VMID))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, err := cli.GuestPower(ctx, res.Node, pve.GuestType(res.Type), res.VMID, action)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.ErrorText.Set("")
			st.StatusText.Set(fmt.Sprintf("%s OK (%s)", action, upid))
		})
		if err == nil {
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshPVEClusterSilentAsync(tab)
		}
	}()
}

// OpenPVEVNCConsoleAsync creates a PVE VNC ticket and attaches a live remotedesk VNC session.
func (a *AppState) OpenPVEVNCConsoleAsync(tab *TabSession, res pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil || !res.IsGuest() {
		return
	}
	st.mu.Lock()
	cli := st.client
	ownedSSH := st.ownedSSH
	st.mu.Unlock()
	if cli == nil {
		return
	}
	activeSSH := a.resolveBoundSSHSession(st)
	if activeSSH == nil {
		activeSSH = ownedSSH
	}
	st.DetailTab.Set("console")
	st.VNCStatus.Set("Connecting VNC console...")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ticket, err := cli.CreateVNCProxy(ctx, res.Node, pve.GuestType(res.Type), res.VMID, true)
		if err != nil {
			a.PostUI(func() {
				st.VNCStatus.Set("VNC proxy error: " + err.Error())
			})
			return
		}
		vncPort, _ := strconv.Atoi(strings.TrimSpace(ticket.Port))
		if vncPort <= 0 {
			vncPort = 5900
		}
		vncHost := res.DisplayName()
		dialFn := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return cli.DialVNCWebSocket(dialCtx, res.Node, pve.GuestType(res.Type), res.VMID, ticket)
		}
		if cli.Mode() == "ssh-pvesh" {
			if activeSSH == nil {
				a.PostUI(func() {
					st.VNCStatus.Set("VNC error: SSH session unavailable for pvesh VNC tunnel")
				})
				return
			}
			vncHost = "127.0.0.1"
			targetAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(vncPort))
			sshDialer := activeSSH.Dialer()
			dialFn = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				// Proxmox vncproxy (with websocket=1) opens a plain RFB TCP listener on
				// 127.0.0.1:<ticket.Port>; retry briefly while qm/vncterm binds the socket.
				var lastErr error
				for attempt := 0; attempt < 8; attempt++ {
					c, dErr := sshDialer.DialContext(dialCtx, "tcp", targetAddr)
					if dErr == nil {
						return c, nil
					}
					lastErr = dErr
					select {
					case <-dialCtx.Done():
						return nil, dialCtx.Err()
					case <-time.After(120 * time.Millisecond):
					}
				}
				return nil, fmt.Errorf("ssh vnc tunnel to %s failed (ensure guest is on the SSH node, or use HTTPS/SSH-8006 mode): %w", targetAddr, lastErr)
			}
		}
		vncSess, err := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
			Host:     vncHost,
			Port:     vncPort,
			Password: ticket.Ticket,
			Dial:     dialFn,
		})
		if err != nil {
			a.PostUI(func() {
				st.VNCStatus.Set("VNC handshake error: " + err.Error())
			})
			return
		}
		a.PostUI(func() {
			vncTitle := fmt.Sprintf("VNC · %s (%d)", res.DisplayName(), res.VMID)
			vncURI := fmt.Sprintf("vnc://%s/%s/%d", res.Node, res.Type, res.VMID)
			vncTab := a.newBlankTab(vncTitle, fmt.Sprintf("PVE %s/%s/%d", res.Node, res.Type, res.VMID), vncURI, "#f97316", ViewModeDesktop)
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
			st.VNCStatus.Set(fmt.Sprintf("VNC opened in tab · %s (%d)", res.DisplayName(), res.VMID))
		})
	}()
}

// RenderPVEStudioTab renders the full Proxmox VE Cluster Studio inside the Main View.
func RenderPVEStudioTab(app *AppState, tab *TabSession) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	MountAdaptiveAutoRefresh(&st.pollBurst, 5*time.Second, 1500*time.Millisecond, func() bool {
		return st.AutoRefresh != nil && st.AutoRefresh.Peek() &&
			st.Connected != nil && st.Connected.Peek() &&
			app.IsTabCurrentlyVisiblePeek(tab) &&
			!app.HasBlockingModalOpenPeek()
	}, func() {
		app.RefreshPVEClusterSilentAsync(tab)
	})

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
	).Children(func() {
		renderPVEHeaderBar(app, tab, st)
		renderPVEConnectionDrawer(app, tab, st)
		renderPVEInlineBanners(app, tab, st)

		// Master-Detail split workspace
		ui.Row().Style(
			s.Width(s.Fill),
			s.Grow(1),
			s.Basis(0),
			s.MinHeight(0),
		).Children(func() {
			renderPVESidebar(app, tab, st)
			renderPVEDetailPane(app, tab, st)
		})
	})
}

func renderPVEHeaderBar(app *AppState, tab *TabSession, st *PVEStudioState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(8, 12),
		s.Gap(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			// Brand icon + title
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
				pveIcon(IconServer, 15, s.Hex("#f97316"))
				ui.Text(app.T("pve.title")).Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			})

			// Version / connection badge
			ui.Dynamic(func() {
				ver := st.VersionText.Get()
				if ver != "" {
					pveStatusBadge(ver, "#f97316")
				}
				if st.Connected.Get() {
					pveStatusBadge(st.TransportMode.Get(), "#10b981")
				}
			})

			// Saved PVE Clusters Quick Switcher (multi-PVE management)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				bms := app.Bookmarks.Get()
				var pveBMs []Bookmark
				for _, bm := range bms {
					if IsPVEScheme(bm.URI) {
						pveBMs = append(pveBMs, bm)
					}
				}
				if len(pveBMs) == 0 {
					return
				}
				ids := make([]string, len(pveBMs))
				labels := make(map[string]string, len(pveBMs))
				curID := ""
				curURI := strings.TrimSpace(st.TargetURI.Peek())
				for i, bm := range pveBMs {
					ids[i] = bm.ID
					labels[bm.ID] = CleanBookmarkDisplayName(bm)
					if curURI != "" && strings.EqualFold(strings.TrimSpace(bm.URI), curURI) {
						curID = bm.ID
					}
				}
				if curID == "" {
					curID = pveBMs[0].ID
				}
				selSig := ui.NewSignal(curID)
				ui.SelectNamed(selSig, ids, func(id string) string {
					if l, ok := labels[id]; ok {
						return l
					}
					return id
				}).Style(s.Width(170))
				GhostPillButton(app.T("pve.switch_cluster"), app.TP("pve.switch_cluster"), true, func() {
					picked := selSig.Peek()
					for _, bm := range pveBMs {
						if bm.ID == picked {
							app.OpenPVEWorkbenchTab(bm.URI, nil)
							return
						}
					}
				})
			})

			ui.Box().Style(s.Grow(1))

			// Compact status & action controls
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
				ui.Dynamic(func() {
					if sTxt := st.StatusText.Get(); sTxt != "" {
						ui.Text(sTxt).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
				GhostPillButton("+ "+app.T("pve.new_cluster"), app.TP("pve.new_cluster"), true, func() {
					if app.DraftState != nil {
						app.DraftState.ResetForNewConnection("")
						app.DraftState.SelectCategory(FamilyVirt)
						app.DraftState.SelectedDriver.Set("pve")
						app.DraftState.SelectedScheme.Set("pve")
					}
					app.NewConnOpen.Set(true)
				})
				GhostPillButton(app.T("pve.conn_settings"), app.TP("pve.conn_settings"), true, func() {
					st.ConnDrawerOpen.Set(!st.ConnDrawerOpen.Peek())
				})
				GhostPillButton(app.T("pve.save_bookmark"), app.TP("pve.save_bookmark"), true, func() {
					if _, err := app.SavePVEStudioAsBookmark(st); err != nil {
						st.ErrorText.Set(err.Error())
					}
				})
				RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Hex(VirtAccentPVEHex), func() {
					app.RefreshPVEClusterSilentAsync(tab)
				})
				GhostPillButton(app.T("pve.refresh"), app.TP("pve.refresh"), true, func() {
					app.RefreshPVEClusterAsync(tab)
				})
			})
		})
	})
}

func renderPVEConnectionDrawer(app *AppState, tab *TabSession, st *PVEStudioState) {
	ui.Show(func() bool { return st.ConnDrawerOpen.Get() }, func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(8, 12),
			s.Gap(8),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			// Mode switcher row
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
				curMode := st.TransportMode.Get()
				for _, m := range []struct{ id, key string }{
					{"https", "pve.mode_https"},
					{"ssh-tunnel", "pve.mode_ssh_tunnel"},
					{"ssh-pvesh", "pve.mode_ssh_pvesh"},
				} {
					mID := m.id
					active := curMode == mID
					btnBg := s.Palette.Surface
					btnBorder := s.Palette.Border
					if active {
						btnBg = s.Palette.SurfaceHover
						btnBorder = s.Hex("#f97316")
					}
					ui.ButtonBase().Label(app.T(m.key)).OnClick(func() {
						st.TransportMode.Set(mID)
					}).Style(
						s.Padding(4, 10), s.Radius(4),
						s.Background(btnBg), s.BorderWidth(1), s.BorderColor(btnBorder),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(app.T(m.key)).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
					})
				}

				ui.Box().Style(s.Grow(1))

				ui.ButtonBase().Label(app.T("pve.connect")).OnClick(func() {
					app.ConnectPVEStudioAsync(tab)
				}).Style(
					s.Padding(5, 14), s.Radius(4),
					s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer),
				).Children(func() {
					ui.Text(app.T("pve.connect")).Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex("#ffffff")))
				})
			})

			// Credential fields (shown for https and ssh-tunnel modes)
			ui.Dynamic(func() {
				mode := st.TransportMode.Get()
				if mode == "ssh-pvesh" {
					return
				}
				auth := st.AuthMode.Get()
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					if mode == "https" {
						ui.TextInput(st.Host).Placeholder(app.T("pve.host_ph")).Style(s.Width(170))
						ui.TextInput(st.Port).Placeholder(app.T("pve.port_ph")).Style(s.Width(64))
					}
					ui.SelectNamed(st.AuthMode, []string{"token", "password"}, func(v string) string {
						if v == "password" {
							return app.T("pve.auth_password")
						}
						return app.T("pve.auth_token")
					}).Style(s.Width(118))

					if auth == "password" {
						ui.TextInput(st.Username).Placeholder(app.T("pve.user_ph")).Style(s.Width(140))
						ui.TextInput(st.Password).Password(true).Placeholder(app.T("pve.pass_ph")).Style(s.Width(140))
					} else {
						ui.TextInput(st.TokenID).Placeholder(app.T("pve.token_id_ph")).Style(s.Width(185))
						ui.TextInput(st.TokenSecret).Password(true).Placeholder(app.T("pve.token_secret_ph")).Style(s.Width(175))
					}
					if mode == "https" {
						ui.Checkbox(st.InsecureSkipVerify, app.T("pve.skip_tls_verify"))
					}
				})
			})
		})
	})
}

func renderPVEInlineBanners(app *AppState, tab *TabSession, st *PVEStudioState) {
	// Errors surface via bottom-right Toast (zero layout shift).

	// Inline TLS TOFU prompt (theme-adaptive across dark & light palettes and wrapping cleanly on narrow screens)
	ui.Show(func() bool { return st.PendingTOFUFP.Get() != "" }, func() {
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(8, 12), s.Gap(10), s.Align(s.Center), s.Wrap(true),
			s.Background(s.Palette.Warning.Alpha(0.14)),
			s.BorderWidth(0, 0, 1, 3), s.BorderColor(s.Palette.Warning),
		).Children(func() {
			ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(200)).Children(func() {
				ui.Text(app.T("pve.tofu_title")).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Warning))
				ui.Text(func() string {
					return fmt.Sprintf("%s  SHA-256: %s", st.PendingTOFUHost.Get(), st.PendingTOFUFP.Get())
				}).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text))
			})
			ui.ButtonBase().Focusable().Label(app.T("pve.tofu_trust")).OnClick(func() {
				st.PinnedFP.Set(st.PendingTOFUFP.Peek())
				st.PendingTOFUFP.Set("")
				st.PendingTOFUHost.Set("")
				app.ConnectPVEStudioAsync(tab)
			}).Style(s.MinHeight(26), s.Padding(4, 12), s.Radius(4), s.Align(s.Center), s.Background(s.Hex("#d97706")), s.Cursor(s.CursorPointer), s.Shrink(0)).Children(func() {
				ui.Text(app.T("pve.tofu_trust")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")), s.SingleLine(true))
			})
		})
	})

	// Privilege elevation for pvesh uses the unified modal (zero layout shift).

	// Destructive confirmations use nothing/dialog.Confirm (UI2, zero layout shift).
}

func renderPVESidebar(app *AppState, tab *TabSession, st *PVEStudioState) {
	ui.Column().Style(
		s.Width(VirtSidebarWidth), s.Shrink(1), s.MinWidth(160),
		s.Height(s.Fill),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 1, 0, 0), s.BorderColor(s.Palette.Border),
		s.Padding(8),
		s.Gap(6),
	).Children(func() {
		ui.TextInput(st.FilterText).Placeholder(app.T("pve.filter_ph")).Style(s.Width(s.Fill))

		// Compact filter pills: All | VM | LXC | Running (unified VirtStudioKit)
		ui.Dynamic(func() {
			VirtFilterBar([]VirtFilterItem{
				{ID: "all", Label: app.T("pve.filter_all")},
				{ID: "qemu", Label: "VM"},
				{ID: "lxc", Label: "LXC"},
				{ID: "running", Label: app.T("pve.filter_running")},
			}, st.FilterKind.Get(), s.Hex(VirtAccentPVEHex), func(fid string) {
				st.FilterKind.Set(fid)
			})
		})

		ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				resList := st.Resources.Get()
				filter := strings.ToLower(strings.TrimSpace(st.FilterText.Get()))
				kindF := st.FilterKind.Get()
				selected := st.SelectedID.Get()

				if len(resList) == 0 {
					ui.Column().Style(s.Gap(8), s.Padding(8, 4)).Children(func() {
						ui.Text(app.T("pve.empty_hint")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						// List saved PVE bookmarks for 1-click connect
						for _, bm := range app.Bookmarks.Get() {
							if !IsPVEScheme(bm.URI) {
								continue
							}
							b := bm
							ui.ButtonBase().Label(CleanBookmarkDisplayName(b)).OnClick(func() {
								app.OpenPVEWorkbenchTab(b.URI, nil)
							}).Style(
								s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Cursor(s.CursorPointer),
							).Children(func() {
								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									pveIcon(IconServer, 13, s.Hex("#f97316"))
									ui.Text(CleanBookmarkDisplayName(b)).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
								})
							})
						}
					})
					return
				}

				ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
					// Top item: Cluster Overview
					ovBg := s.Transparent
					if selected == "cluster" {
						ovBg = s.Palette.SurfaceHover
					}
					ui.ButtonBase().Label(app.T("pve.cluster_overview")).OnClick(func() {
						st.SelectedID.Set("cluster")
						st.ActionPanel.Set("")
					}).Style(
						s.Width(s.Fill), s.Padding(6, 8), s.Radius(4),
						s.Background(ovBg), s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							pveIcon(IconServer, 13, s.Hex("#f97316"))
							ui.Text(app.T("pve.cluster_overview")).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
						})
					})

					for _, r := range resList {
						if r.Type != "node" && !r.IsGuest() {
							continue
						}
						if kindF == "qemu" && r.Type != "qemu" && r.Type != "node" {
							continue
						}
						if kindF == "lxc" && r.Type != "lxc" && r.Type != "node" {
							continue
						}
						if kindF == "running" && r.IsGuest() && r.Status != "running" {
							continue
						}
						if filter != "" {
							hay := strings.ToLower(fmt.Sprintf("%s %s %d %s %s", r.DisplayName(), r.Node, r.VMID, r.Type, r.Tags))
							if !strings.Contains(hay, filter) {
								continue
							}
						}
						item := r
						isSel := item.ID == selected
						rowBg := s.Transparent
						if isSel {
							rowBg = s.Palette.SurfaceHover
						}
						dotColor := "#64748b"
						if item.Status == "running" || item.Status == "online" {
							dotColor = "#10b981"
						} else if item.Status == "paused" {
							dotColor = "#f59e0b"
						}

						padLeft := 8
						if item.IsGuest() {
							padLeft = 18
						}
						label := item.DisplayName()
						if item.IsGuest() {
							prefix := "VM"
							if item.Type == "lxc" {
								prefix = "CT"
							}
							label = fmt.Sprintf("[%s %d] %s", prefix, item.VMID, item.DisplayName())
						}

						ui.ButtonBase().Label(label).OnClick(func() {
							st.SelectedID.Set(item.ID)
							st.DetailTab.Set("overview")
							st.ActionPanel.Set("")
							st.SelectedUPID.Set("")
							st.TaskLogLines.Set(nil)
							app.LoadPVEResourceDetailAsync(tab, item.ID)
						}).Style(
							s.Width(s.Fill),
							s.Padding(5, 8, 5, float32(padLeft)),
							s.Radius(4),
							s.Background(rowBg),
							s.Cursor(s.CursorPointer),
						).Children(func() {
							ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(s.Hex(dotColor)), s.Shrink(0))
								ui.Text(label).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1))
								if item.IsGuest() && item.Status == "running" {
									ui.Text(fmt.Sprintf("%.0f%%", item.CPU*100)).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								}
							})
						})
					}
				})
			})
		})
	})
}

func lookupPVEResource(list []pve.ClusterResource, id string) (pve.ClusterResource, bool) {
	for _, r := range list {
		if r.ID == id {
			return r, true
		}
	}
	return pve.ClusterResource{}, false
}

func renderPVEDetailPane(app *AppState, tab *TabSession, st *PVEStudioState) {
	// Derive structural route mode ("empty", "cluster", "node:<id>", "guest:<id>") via memo so
	// live CPU/RAM/status updates in st.Resources NEVER tear down the outer ScrollView or form inputs!
	routeMode := ui.NewMemo(func() string {
		resList := st.Resources.Get()
		if len(resList) == 0 {
			return "empty"
		}
		selID := st.SelectedID.Get()
		if selID == "" || selID == "cluster" {
			return "cluster"
		}
		sel, ok := lookupPVEResource(resList, selID)
		if !ok {
			return "cluster"
		}
		if sel.Type == "node" {
			return "node:" + sel.ID
		}
		if sel.IsGuest() {
			return "guest:" + sel.ID
		}
		return "cluster"
	})

	ui.Column().Style(
		s.Grow(1), s.Basis(0), s.MinWidth(180), s.Height(s.Fill), s.MinHeight(0),
		s.Padding(12, 16), s.Gap(10),
	).Children(func() {
		ui.Dynamic(func() {
			mode := routeMode.Get()
			switch {
			case mode == "empty":
				ui.Column().Style(s.Gap(10), s.Padding(20, 8), s.Align(s.Start)).Children(func() {
					ui.Text(app.T("pve.empty_hint")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					GhostPillButton("+ "+app.T("pve.new_cluster"), app.TP("pve.new_cluster"), true, func() {
						if app.DraftState != nil {
							app.DraftState.ResetForNewConnection("")
							app.DraftState.SelectCategory(FamilyVirt)
							app.DraftState.SelectedDriver.Set("pve")
							app.DraftState.SelectedScheme.Set("pve")
						}
						app.NewConnOpen.Set(true)
					})
				})
			case strings.HasPrefix(mode, "node:"):
				renderPVENodeDetail(app, tab, st, strings.TrimPrefix(mode, "node:"))
			case strings.HasPrefix(mode, "guest:"):
				renderPVEGuestDetail(app, tab, st, strings.TrimPrefix(mode, "guest:"))
			default:
				renderPVEClusterOverview(app, tab, st)
			}
		})
	})
}

func renderPVEClusterOverview(app *AppState, tab *TabSession, st *PVEStudioState) {
	// Outer ScrollView stays permanently mounted outside ui.Dynamic so background refreshes never reset scroll offset!
	ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			resList := st.Resources.Get()
			var totalNodes, onlineNodes, totalVMs, runningVMs, totalLXCs, runningLXCs, totalCores int
			var totalMem, usedMem int64
			var cpuWeighted float64
			for _, r := range resList {
				switch r.Type {
				case "node":
					totalNodes++
					if r.Status == "online" {
						onlineNodes++
					}
					totalCores += r.MaxCPU
					cpuWeighted += r.CPU * float64(r.MaxCPU)
					totalMem += r.MaxMem
					usedMem += r.Mem
				case "qemu":
					totalVMs++
					if r.Status == "running" {
						runningVMs++
					}
				case "lxc":
					totalLXCs++
					if r.Status == "running" {
						runningLXCs++
					}
				}
			}
			avgCPU := 0.0
			if totalCores > 0 {
				avgCPU = (cpuWeighted / float64(totalCores)) * 100
			}

			ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("pve.cluster_overview")).Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))

				ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					VirtKPICard("Nodes", fmt.Sprintf("%d / %d", onlineNodes, totalNodes), "Online", s.Hex("#10b981"))
					VirtKPICard("Cluster CPU", fmt.Sprintf("%.1f%%", avgCPU), fmt.Sprintf("%d cores", totalCores), s.Hex("#f97316"))
					VirtKPICard("Cluster RAM", formatPVEBytes(usedMem), "/ "+formatPVEBytes(totalMem), s.Hex("#38bdf8"))
					VirtKPICard("QEMU / LXC", fmt.Sprintf("%d / %d", runningVMs+runningLXCs, totalVMs+totalLXCs), fmt.Sprintf("VM %d/%d · CT %d/%d", runningVMs, totalVMs, runningLXCs, totalLXCs), s.Hex("#a855f7"))
				})

				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, r := range resList {
						if !r.IsGuest() {
							continue
						}
						item := r
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(7, 10), s.Radius(5),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Gap(8), s.Align(s.Center),
						).Children(func() {
							dotColor := "#64748b"
							if item.Status == "running" {
								dotColor = "#10b981"
							}
							ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(s.Hex(dotColor)), s.Shrink(0))
							ui.ButtonBase().Label(item.DisplayName()).OnClick(func() {
								st.SelectedID.Set(item.ID)
								st.DetailTab.Set("overview")
								app.LoadPVEResourceDetailAsync(tab, item.ID)
							}).Style(s.Grow(1), s.Justify(s.Start), s.Align(s.Center), s.Cursor(s.CursorPointer)).Children(func() {
								ui.Text(fmt.Sprintf("%s %d · %s (%s)", strings.ToUpper(item.Type), item.VMID, item.DisplayName(), item.Node)).
									Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
							})
							ui.Text(fmt.Sprintf("CPU %.1f%% · RAM %s", item.CPU*100, formatPVEBytes(item.Mem))).
								Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							if item.Status != "running" {
								GhostPillButton(app.T("pve.start"), app.TP("pve.start"), true, func() {
									app.RunPVEGuestPowerAsync(tab, item, pve.PowerStart)
								})
							} else {
								GhostPillButton(app.T("pve.shutdown"), app.TP("pve.shutdown"), true, func() {
									app.RunPVEGuestPowerAsync(tab, item, pve.PowerShutdown)
								})
								GhostPillButton("VNC", app.TP("pve.open_vnc"), true, func() {
									st.SelectedID.Set(item.ID)
									app.OpenPVEVNCConsoleAsync(tab, item)
								})
							}
						})
					}
				})
			})
		})
	})
}

func renderPVENodeDetail(app *AppState, tab *TabSession, st *PVEStudioState, nodeID string) {
	// Node header updates reactively without disturbing sub-tabs or ScrollViews below
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		nodeRes, ok := lookupPVEResource(st.Resources.Get(), nodeID)
		if !ok {
			return
		}
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Text("Node · " + nodeRes.Node).Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			pveStatusBadge(nodeRes.Status, "#10b981")
			ui.Box().Style(s.Grow(1))
			GhostPillButton(app.T("pve.open_ssh_node"), app.TP("pve.open_ssh_node"), true, func() {
				host := strings.TrimSpace(st.Host.Peek())
				if host == "" {
					host = nodeRes.Node
				}
				app.OpenProtocolSessionAsync("SSH · "+nodeRes.Node, "ssh://root@"+host+":22", "#10b981", ViewModeVT, nil, nil)
			})
			GhostPillButton(app.T("pve.reboot"), app.TP("pve.reboot"), true, func() {
				app.RequestConfirmDialog(ConfirmRequest{
					Title:        app.TP("pve.reboot") + " · " + nodeRes.Node,
					Message:      fmt.Sprintf("Confirm reboot of Proxmox VE node %q?", nodeRes.Node),
					Impact:       app.TP("confirm.node_power_impact"),
					Severity:     dialog.SeverityDanger,
					ConfirmLabel: app.TP("pve.reboot"),
					OnConfirm:    func() { app.runPVENodePowerAsync(tab, nodeRes.Node, "reboot") },
				})
			})
			GhostPillButton(app.T("pve.shutdown"), app.TP("pve.shutdown"), true, func() {
				app.RequestConfirmDialog(ConfirmRequest{
					Title:            app.TP("pve.shutdown") + " · " + nodeRes.Node,
					Message:          fmt.Sprintf("Confirm full host shutdown of Proxmox VE node %q?", nodeRes.Node),
					Impact:           app.TP("confirm.node_power_impact"),
					Severity:         dialog.SeverityDanger,
					ConfirmLabel:     app.TP("pve.shutdown"),
					RequireTypedText: nodeRes.Node,
					OnConfirm:        func() { app.runPVENodePowerAsync(tab, nodeRes.Node, "shutdown") },
				})
			})
		})
	})

	// Node sub-tabs
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		curTab := st.DetailTab.Get()
		ui.Row().Style(s.Gap(6), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Padding(0, 0, 6, 0), s.Width(s.Fill)).Children(func() {
			for _, dt := range []struct{ id, key string }{
				{"overview", "pve.tab_overview"},
				{"services", "pve.tab_services"},
				{"storage", "pve.tab_storage"},
				{"tasks", "pve.tab_tasks"},
			} {
				dtID := dt.id
				active := curTab == dtID
				fg := s.Palette.TextMuted
				if active {
					fg = s.Hex("#f97316")
				}
				ui.ButtonBase().Label(app.T(dt.key)).OnClick(func() {
					st.DetailTab.Set(dtID)
				}).Style(s.Padding(4, 10), s.Radius(4), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Text(app.T(dt.key)).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(fg))
				})
			}
		})
	})

	// Active Node sub-tab body: only rebuilds when st.DetailTab changes, keeping ScrollViews persistent across refreshes!
	ui.Dynamic(func() {
		curTab := st.DetailTab.Get()
		nodeRes, _ := lookupPVEResource(st.Resources.Peek(), nodeID)
		nodeName := nodeRes.Node
		if nodeName == "" {
			nodeName = strings.TrimPrefix(nodeID, "node/")
		}
		switch curTab {
		case "services":
			renderPVENodeServicesTab(app, tab, st, nodeName)
		case "storage":
			renderPVEStorageTab(app, tab, st, nodeName)
		case "tasks":
			renderPVETasksTab(app, tab, st, nodeName)
		default:
			ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					nr, ok := lookupPVEResource(st.Resources.Get(), nodeID)
					if !ok {
						return
					}
					ns := st.NodeDetail.Get()
					ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							pveMetricCard("CPU", fmt.Sprintf("%.1f%% (%d cores)", nr.CPU*100, nr.MaxCPU), "#f97316")
							pveMetricCard("Memory", fmt.Sprintf("%s / %s", formatPVEBytes(nr.Mem), formatPVEBytes(nr.MaxMem)), "#38bdf8")
							pveMetricCard("RootFS", fmt.Sprintf("%s / %s", formatPVEBytes(nr.Disk), formatPVEBytes(nr.MaxDisk)), "#a855f7")
							pveMetricCard("Uptime", formatPVEUptime(nr.Uptime), "#10b981")
						})
						if ns != nil {
							ui.Column().Style(
								s.Padding(10, 12), s.Radius(6),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Gap(4), s.Width(s.Fill),
							).Children(func() {
								ui.Text("PVE: " + ns.PVEVersion).Style(s.FontSize(11), s.TextColor(s.Palette.Text))
								ui.Text("Kernel: " + ns.KernelVersion).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								if ns.CPUInfo.Model != "" {
									ui.Text(fmt.Sprintf("CPU Model: %s (%d sockets / %d cores)", ns.CPUInfo.Model, ns.CPUInfo.Sockets, ns.CPUInfo.CPUs)).
										Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								}
								if len(ns.LoadAvg) > 0 {
									ui.Text("Load Average: " + strings.Join(ns.LoadAvg, ", ")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								}
							})
						}
					})
				})
			})
		}
	})
}

func renderPVENodeServicesTab(app *AppState, tab *TabSession, st *PVEStudioState, node string) {
	ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			svcs := st.NodeServices.Get()
			if len(svcs) == 0 {
				ui.Text("No services loaded.").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				return
			}
			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				for _, sv := range svcs {
					svc := sv
					ui.Row().Style(
						s.Width(s.Fill), s.Padding(6, 10), s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.Gap(8), s.Align(s.Center),
					).Children(func() {
						dot := "#64748b"
						if svc.State == "running" || svc.ActiveState == "active" {
							dot = "#10b981"
						}
						ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(s.Hex(dot)), s.Shrink(0))
						ui.Column().Style(s.Gap(1), s.Grow(1)).Children(func() {
							ui.Text(svc.Name).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
							if svc.Desc != "" {
								ui.Text(svc.Desc).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							}
						})
						ui.Text(svc.State).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						GhostPillButton(app.T("pve.svc_restart"), app.TP("pve.svc_restart"), true, func() {
							app.runPVEServiceActionAsync(tab, node, svc.Service, "restart")
						})
						if svc.State == "running" {
							GhostPillButton(app.T("pve.svc_stop"), app.TP("pve.svc_stop"), true, func() {
								app.runPVEServiceActionAsync(tab, node, svc.Service, "stop")
							})
						} else {
							GhostPillButton(app.T("pve.svc_start"), app.TP("pve.svc_start"), true, func() {
								app.runPVEServiceActionAsync(tab, node, svc.Service, "start")
							})
						}
					})
				}
			})
		})
	})
}

func renderPVEGuestDetail(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	// 1. Guest header + power/lifecycle toolbar (re-renders live on power state changes without touching forms/scrolls below)
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		resList := st.Resources.Get()
		guest, ok := lookupPVEResource(resList, guestID)
		if !ok {
			return
		}
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Text(fmt.Sprintf("%s %d · %s", strings.ToUpper(guest.Type), guest.VMID, guest.DisplayName())).
				Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			badgeColor := "#64748b"
			if guest.Status == "running" {
				badgeColor = "#10b981"
			}
			pveStatusBadge(guest.Status, badgeColor)
			ui.Box().Style(s.Grow(1))
			isRunning := guest.Status == "running"
			VirtPowerActionBtnState(app.T("pve.start"), !isRunning, false, isRunning, app.TP("confirm.already_running_reason"), s.Hex(VirtAccentPVEHex), func() {
				app.RunPVEGuestPowerAsync(tab, guest, pve.PowerStart)
			})
			VirtPowerActionBtnState(app.T("pve.shutdown"), false, false, !isRunning, app.TP("confirm.already_stopped_reason"), s.Hex(VirtAccentPVEHex), func() {
				app.RunPVEGuestPowerAsync(tab, guest, pve.PowerShutdown)
			})
			VirtPowerActionBtnState(app.T("pve.stop"), false, true, !isRunning, app.TP("confirm.already_stopped_reason"), s.Hex(VirtAccentPVEHex), func() {
				app.RequestConfirmDialog(ConfirmRequest{
					Title:        app.TP("pve.stop") + fmt.Sprintf(" · %d (%s)", guest.VMID, guest.DisplayName()),
					Message:      fmt.Sprintf("Immediately cut virtual power to %s %d (%s)?", strings.ToUpper(guest.Type), guest.VMID, guest.DisplayName()),
					Impact:       app.TP("confirm.force_stop_impact"),
					Severity:     dialog.SeverityDanger,
					ConfirmLabel: app.TP("pve.stop"),
					OnConfirm:    func() { app.RunPVEGuestPowerAsync(tab, guest, pve.PowerStop) },
				})
			})
			VirtPowerActionBtnState(app.T("pve.reboot"), false, false, !isRunning, app.TP("confirm.already_stopped_reason"), s.Hex(VirtAccentPVEHex), func() {
				app.RunPVEGuestPowerAsync(tab, guest, pve.PowerReboot)
			})
			GhostPillButton(app.T("pve.clone"), app.TP("pve.clone"), true, func() {
				if st.ActionPanel.Peek() == "clone" {
					st.ActionPanel.Set("")
					return
				}
				st.ActionPanel.Set("clone")
				st.CloneName.Set(guest.DisplayName() + "-clone")
				app.fetchNextVMIDAsync(tab)
			})
			GhostPillButton(app.T("pve.migrate"), app.TP("pve.migrate"), true, func() {
				if st.ActionPanel.Peek() == "migrate" {
					st.ActionPanel.Set("")
					return
				}
				st.ActionPanel.Set("migrate")
				for _, r := range st.Resources.Peek() {
					if r.Type == "node" && r.Node != guest.Node {
						st.MigrateTarget.Set(r.Node)
						break
					}
				}
			})
			VirtPowerActionBtnState(app.T("pve.delete_guest"), false, true, guest.Status == "running", app.TP("confirm.vm_must_stop_first"), s.Hex(VirtAccentPVEHex), func() {
				app.RequestConfirmDialog(ConfirmRequest{
					Title:            app.TP("pve.delete_guest") + fmt.Sprintf(" · %d (%s)", guest.VMID, guest.DisplayName()),
					Message:          fmt.Sprintf("Permanently destroy %s %d (%s) and its owned volumes?", strings.ToUpper(guest.Type), guest.VMID, guest.DisplayName()),
					Impact:           app.TP("confirm.destroy_vm_impact"),
					Severity:         dialog.SeverityDanger,
					ConfirmLabel:     app.TP("pve.delete_guest"),
					RequireTypedText: strconv.Itoa(guest.VMID),
					OnConfirm:        func() { app.runPVEDeleteGuestAsync(tab, guest) },
				})
			})
		})
	})

	// 2. Inline Clone or Migrate panel (isolated from st.Resources.Get() so typing Clone Name/VMID never loses focus!)
	renderPVEGuestActionPanel(app, tab, st, guestID)

	// 3. Guest sub-tabs
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		curTab := st.DetailTab.Get()
		ui.Row().Style(s.Gap(6), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Padding(0, 0, 6, 0), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			for _, dt := range []struct{ id, key string }{
				{"overview", "pve.tab_overview"},
				{"config", "pve.tab_config"},
				{"snapshots", "pve.tab_snapshots"},
				{"backups", "pve.tab_backups"},
				{"console", "pve.tab_console"},
				{"tasks", "pve.tab_tasks"},
			} {
				dtID := dt.id
				active := curTab == dtID
				fg := s.Palette.TextMuted
				if active {
					fg = s.Hex("#f97316")
				}
				ui.ButtonBase().Label(app.T(dt.key)).OnClick(func() {
					st.DetailTab.Set(dtID)
					if dtID == "console" && st.VNCSession.Peek() == nil {
						if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
							app.OpenPVEVNCConsoleAsync(tab, g)
						}
					}
				}).Style(s.Padding(4, 10), s.Radius(4), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Text(app.T(dt.key)).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(fg))
				})
			}
		})
	})

	// 4. Active Guest sub-tab body: outer ScrollViews and form inputs stay mounted across background refreshes!
	ui.Dynamic(func() {
		curTab := st.DetailTab.Get()
		guestSnap, _ := lookupPVEResource(st.Resources.Peek(), guestID)
		switch curTab {
		case "config":
			renderPVEGuestConfigTab(app, tab, st, guestID)
		case "snapshots":
			renderPVESnapshotsTab(app, tab, st, guestID)
		case "backups":
			renderPVEBackupsTab(app, tab, st, guestID)
		case "console":
			renderPVEConsoleTab(app, tab, st, guestID)
		case "tasks":
			renderPVETasksTab(app, tab, st, guestSnap.Node)
		default:
			ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					guest, ok := lookupPVEResource(st.Resources.Get(), guestID)
					if !ok {
						return
					}
					cfg := st.GuestDetail.Get()
					ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							pveMetricCard("CPU", fmt.Sprintf("%.1f%% (%d vCPU)", guest.CPU*100, guest.MaxCPU), "#f97316")
							pveMetricCard("Memory", fmt.Sprintf("%s / %s", formatPVEBytes(guest.Mem), formatPVEBytes(guest.MaxMem)), "#38bdf8")
							pveMetricCard("Disk", formatPVEBytes(guest.MaxDisk), "#a855f7")
							pveMetricCard("Uptime", formatPVEUptime(guest.Uptime), "#10b981")
						})
						ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							pveMetricCard("Net In / Out", fmt.Sprintf("%s / %s", formatPVEBytes(guest.NetIn), formatPVEBytes(guest.NetOut)), "#06b6d4")
							pveMetricCard("Disk Read / Write", fmt.Sprintf("%s / %s", formatPVEBytes(guest.DiskRead), formatPVEBytes(guest.DiskWrite)), "#eab308")
						})
						if cfg != nil {
							ui.Column().Style(
								s.Padding(10, 12), s.Radius(6),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Gap(4), s.Width(s.Fill),
							).Children(func() {
								ui.Text(fmt.Sprintf("Node: %s  ·  OS: %s  ·  OnBoot: %v  ·  Tags: %s",
									guest.Node, cfg.OSType, cfg.OnBoot == 1, cfg.Tags)).Style(s.FontSize(11), s.TextColor(s.Palette.Text))
								if cfg.Description != "" {
									ui.Text(cfg.Description).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								}
							})
						}
					})
				})
			})
		}
	})
}

func renderPVEGuestActionPanel(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	ui.Dynamic(func() {
		ap := st.ActionPanel.Get()
		if ap == "" {
			return
		}
		guest, ok := lookupPVEResource(st.Resources.Peek(), guestID)
		if !ok {
			return
		}
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(8, 10), s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1), s.BorderColor(s.Hex("#f97316")),
			s.Gap(8), s.Align(s.Center), s.Wrap(true),
		).Children(func() {
			if ap == "clone" {
				ui.Text(app.T("pve.clone")).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Hex("#f97316")))
				ui.TextInput(st.CloneNewID).Placeholder(app.T("pve.clone_newid")).Style(s.Width(90))
				ui.TextInput(st.CloneName).Placeholder(app.T("pve.clone_name")).Style(s.Width(170))
				ui.Checkbox(st.CloneFull, app.T("pve.clone_full"))
				ui.ButtonBase().Label(app.T("pve.clone_run")).OnClick(func() {
					if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
						app.runPVECloneGuestAsync(tab, g)
					}
				}).Style(s.Padding(4, 12), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Text(app.T("pve.clone_run")).Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex("#ffffff")))
				})
				GhostPillButton(app.T("pve.cancel"), app.TP("pve.cancel"), true, func() { st.ActionPanel.Set("") })
			} else if ap == "migrate" {
				ui.Text(app.T("pve.migrate")).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Hex("#f97316")))
				var targetNodes []string
				for _, r := range st.Resources.Peek() {
					if r.Type == "node" && r.Node != guest.Node {
						targetNodes = append(targetNodes, r.Node)
					}
				}
				if len(targetNodes) > 0 {
					ui.SelectNamed(st.MigrateTarget, targetNodes, func(n string) string { return n }).Style(s.Width(150))
				} else {
					ui.TextInput(st.MigrateTarget).Placeholder(app.T("pve.migrate_target")).Style(s.Width(150))
				}
				ui.Checkbox(st.MigrateOnline, app.T("pve.migrate_online"))
				ui.ButtonBase().Label(app.T("pve.migrate_run")).OnClick(func() {
					if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
						app.runPVEMigrateGuestAsync(tab, g)
					}
				}).Style(s.Padding(4, 12), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
					ui.Text(app.T("pve.migrate_run")).Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex("#ffffff")))
				})
				GhostPillButton(app.T("pve.cancel"), app.TP("pve.cancel"), true, func() { st.ActionPanel.Set("") })
			}
		})
	})
}

func renderPVEGuestConfigTab(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			// Inline Config Editor stays permanently mounted outside ui.Dynamic so typing never loses focus on poll!
			ui.Column().Style(
				s.Padding(10, 12), s.Radius(6),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("pve.cfg_name")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.CfgName).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("pve.cfg_cores")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.CfgCores).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("pve.cfg_memory")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.CfgMemory).Style(s.Width(s.Fill))
					})
				})
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("pve.cfg_tags")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.CfgTags).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("pve.cfg_desc")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.CfgDesc).Style(s.Width(s.Fill))
					})
				})
				ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Checkbox(st.CfgOnBoot, app.T("pve.cfg_onboot"))
					ui.Box().Style(s.Grow(1))
					ui.ButtonBase().Label(app.T("pve.cfg_apply")).OnClick(func() {
						if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
							app.applyPVEGuestConfigAsync(tab, g)
						}
					}).Style(s.Padding(5, 14), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
						ui.Text(app.T("pve.cfg_apply")).Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex("#ffffff")))
					})
				})
			})

			// Full Read-Only Hardware & Config Key-Value Table refreshes reactively below the editor
			ui.Dynamic(func() {
				cfg := st.GuestDetail.Get()
				if cfg == nil || len(cfg.Raw) == 0 {
					return
				}
				keys := make([]string, 0, len(cfg.Raw))
				for k := range cfg.Raw {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
					for _, k := range keys {
						val := fmt.Sprint(cfg.Raw[k])
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(5, 10), s.Radius(4),
							s.Background(s.Palette.Surface), s.Gap(10),
						).Children(func() {
							ui.Text(k).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Width(130), s.Shrink(0))
							ui.Text(val).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.Grow(1))
						})
					}
				})
			})
		})
	})
}

func renderPVESnapshotsTab(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	guestSnap, _ := lookupPVEResource(st.Resources.Peek(), guestID)
	ui.Column().Style(s.Gap(8), s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.TextInput(st.SnapName).Placeholder(app.T("pve.snap_name_ph")).Style(s.Width(150))
			ui.TextInput(st.SnapDesc).Placeholder(app.T("pve.snap_desc_ph")).Style(s.Width(200))
			if guestSnap.Type == string(pve.GuestQEMU) {
				ui.Checkbox(st.SnapWithRAM, app.T("pve.snap_ram"))
			}
			ui.ButtonBase().Label(app.T("pve.snap_create")).OnClick(func() {
				guest, ok := lookupPVEResource(st.Resources.Peek(), guestID)
				if !ok {
					return
				}
				name := strings.TrimSpace(st.SnapName.Peek())
				desc := strings.TrimSpace(st.SnapDesc.Peek())
				ram := st.SnapWithRAM.Peek()
				if name == "" {
					return
				}
				st.mu.Lock()
				cli := st.client
				st.mu.Unlock()
				if cli == nil {
					return
				}
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					_, err := cli.CreateSnapshot(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, name, desc, ram)
					app.PostUI(func() {
						if err != nil {
							st.ErrorText.Set(err.Error())
							return
						}
						st.SnapName.Set("")
						st.SnapDesc.Set("")
					})
					if err == nil {
						st.pollBurst.Trigger(18 * time.Second)
						app.LoadPVEResourceDetailAsync(tab, guest.ID)
					}
				}()
			}).Style(s.Padding(5, 12), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
				ui.Text(app.T("pve.snap_create")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")))
			})
		})

		ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				snaps := st.Snapshots.Get()
				guest, _ := lookupPVEResource(st.Resources.Peek(), guestID)
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, sn := range snaps {
						snap := sn
						if snap.Name == "current" {
							continue
						}
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(6, 10), s.Radius(4),
							s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Gap(8), s.Align(s.Center),
						).Children(func() {
							ui.Column().Style(s.Gap(2), s.Grow(1)).Children(func() {
								ui.Text(snap.Name).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
								if snap.Description != "" {
									ui.Text(snap.Description).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								}
							})
							GhostPillButton(app.T("pve.snap_rollback"), app.TP("pve.snap_rollback"), true, func() {
								app.RequestConfirmDialog(ConfirmRequest{
									Title:        app.TP("pve.snap_rollback") + " · " + snap.Name,
									Message:      fmt.Sprintf("Revert %s %d to snapshot %q?", strings.ToUpper(guest.Type), guest.VMID, snap.Name),
									Impact:       app.TP("confirm.snap_rollback_impact"),
									Severity:     dialog.SeverityWarning,
									ConfirmLabel: app.TP("pve.snap_rollback"),
									OnConfirm: func() {
										st.mu.Lock()
										cli := st.client
										st.mu.Unlock()
										if cli == nil {
											return
										}
										go func() {
											ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
											defer cancel()
											if _, err := cli.RollbackSnapshot(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, snap.Name); err != nil {
												app.PostUI(func() { st.ErrorText.Set(err.Error()); app.ToastError("Proxmox VE", err.Error()) })
											}
											st.pollBurst.Trigger(18 * time.Second)
											app.LoadPVEResourceDetailAsync(tab, guest.ID)
										}()
									},
								})
							})
							GhostPillButton(app.T("pve.snap_delete"), app.TP("pve.snap_delete"), true, func() {
								app.RequestConfirmDialog(ConfirmRequest{
									Title:        app.TP("pve.snap_delete") + " · " + snap.Name,
									Message:      fmt.Sprintf("Permanently delete snapshot %q from %s %d?", snap.Name, strings.ToUpper(guest.Type), guest.VMID),
									Impact:       app.TP("confirm.snap_delete_impact"),
									Severity:     dialog.SeverityDanger,
									ConfirmLabel: app.TP("pve.snap_delete"),
									OnConfirm: func() {
										st.mu.Lock()
										cli := st.client
										st.mu.Unlock()
										if cli == nil {
											return
										}
										go func() {
											ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
											defer cancel()
											if _, err := cli.DeleteSnapshot(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, snap.Name); err != nil {
												app.PostUI(func() { st.ErrorText.Set(err.Error()); app.ToastError("Proxmox VE", err.Error()) })
											}
											st.pollBurst.Trigger(18 * time.Second)
											app.LoadPVEResourceDetailAsync(tab, guest.ID)
										}()
									},
								})
							})
						})
					}
				})
			})
		})
	})
}

func renderPVEBackupsTab(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	guestSnap, _ := lookupPVEResource(st.Resources.Peek(), guestID)
	var backupStores []string
	for _, r := range st.Resources.Peek() {
		if r.Type == "storage" && r.Node == guestSnap.Node && (strings.Contains(r.Content, "backup") || r.Content == "") {
			backupStores = append(backupStores, r.Storage)
		}
	}
	if len(backupStores) == 0 {
		backupStores = []string{"local"}
	}

	ui.Column().Style(s.Gap(8), s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("pve.backup_storage")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			ui.SelectNamed(st.BackupStorage, backupStores, func(v string) string { return v }).Style(s.Width(140))
			ui.Text(app.T("pve.backup_mode")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			ui.SelectNamed(st.BackupMode, []string{"snapshot", "suspend", "stop"}, func(v string) string { return v }).Style(s.Width(110))
			ui.ButtonBase().Label(app.T("pve.backup_run")).OnClick(func() {
				if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
					app.runPVEBackupGuestAsync(tab, g)
				}
			}).Style(s.Padding(5, 12), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
				ui.Text(app.T("pve.backup_run")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")))
			})
		})

		ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				items := st.BackupItems.Get()
				guest, _ := lookupPVEResource(st.Resources.Peek(), guestID)
				if len(items) == 0 {
					ui.Text("No backups found for this VMID on selected storage.").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					return
				}
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, it := range items {
						bk := it
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(6, 10), s.Radius(4),
							s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Gap(8), s.Align(s.Center),
						).Children(func() {
							ui.Text(bk.VolID).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.Grow(1), s.SingleLine(true))
							ui.Text(formatPVEBytes(bk.Size)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							GhostPillButton(app.T("pve.delete_guest"), app.TP("pve.delete_guest"), true, func() {
								app.RequestConfirmDialog(ConfirmRequest{
									Title:    app.TP("pve.delete_guest"),
									Message:  "Delete backup archive " + bk.VolID + "?",
									Impact:   app.TP("confirm.vol_delete_impact"),
									Severity: dialog.SeverityDanger,
									OnConfirm: func() {
										app.runPVEDeleteStorageVolAsync(tab, guest.Node, st.BackupStorage.Peek(), bk.VolID, guest.ID)
									},
								})
							})
						})
					}
				})
			})
		})
	})
}

func renderPVEStorageTab(app *AppState, tab *TabSession, st *PVEStudioState, node string) {
	var storNames []string
	for _, r := range st.Resources.Peek() {
		if r.Type == "storage" && r.Node == node {
			storNames = append(storNames, r.Storage)
		}
	}
	if len(storNames) == 0 {
		storNames = []string{"local"}
	}

	ui.Column().Style(s.Gap(8), s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.SelectNamed(st.SelectedStor, storNames, func(v string) string { return v }).Style(s.Width(160))
			GhostPillButton(app.T("pve.refresh"), app.TP("pve.refresh"), true, func() {
				app.LoadPVEResourceDetailAsync(tab, "node/"+node)
			})
		})
		ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				items := st.StorageItems.Get()
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, it := range items {
						vol := it
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(6, 10), s.Radius(4),
							s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Gap(8), s.Align(s.Center),
						).Children(func() {
							ui.Text(vol.VolID).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.Grow(1), s.SingleLine(true))
							ui.Text(vol.Content).Style(s.FontSize(10.5), s.TextColor(s.Hex("#38bdf8")), s.Shrink(0))
							ui.Text(formatPVEBytes(vol.Size)).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							GhostPillButton(app.T("pve.delete_guest"), app.TP("pve.delete_guest"), true, func() {
								app.RequestConfirmDialog(ConfirmRequest{
									Title:    app.TP("pve.delete_guest"),
									Message:  "Delete storage volume " + vol.VolID + "?",
									Impact:   app.TP("confirm.vol_delete_impact"),
									Severity: dialog.SeverityDanger,
									OnConfirm: func() {
										app.runPVEDeleteStorageVolAsync(tab, node, st.SelectedStor.Peek(), vol.VolID, "node/"+node)
									},
								})
							})
						})
					}
				})
			})
		})
	})
}

func renderPVETasksTab(app *AppState, tab *TabSession, st *PVEStudioState, node string) {
	ui.Column().Style(s.Gap(8), s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				tasks := st.Tasks.Get()
				selUPID := st.SelectedUPID.Get()
				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, tk := range tasks {
						tItem := tk
						bg := s.Palette.Surface
						if tItem.UPID == selUPID {
							bg = s.Palette.SurfaceHover
						}
						ui.ButtonBase().Label(tItem.Type).OnClick(func() {
							st.SelectedUPID.Set(tItem.UPID)
							app.loadPVETaskLogAsync(tab, node, tItem.UPID)
						}).Style(
							s.Width(s.Fill), s.Padding(6, 10), s.Radius(4),
							s.Background(bg), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Cursor(s.CursorPointer),
						).Children(func() {
							ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Text(tItem.Type).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.Width(110))
								ui.Text(tItem.User).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(120))
								statusColor := "#10b981"
								if tItem.Status != "" && tItem.Status != "OK" {
									statusColor = "#f59e0b"
								}
								ui.Text(tItem.Status).Style(s.FontSize(10.5), s.TextColor(s.Hex(statusColor)), s.Grow(1))
							})
						})
					}
				})
			})
		})

		// Live Task Log viewer panel when a task row is selected
		ui.Show(func() bool { return st.SelectedUPID.Get() != "" }, func() {
			ui.Column().Style(
				s.Width(s.Fill), s.Height(170), s.Padding(8, 10), s.Radius(6),
				s.Background(s.Hex("#0f172a")), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(4),
			).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("pve.task_log")).Style(s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex("#94a3b8")), s.Grow(1))
					GhostPillButton("×", "Close Log", true, func() {
						st.SelectedUPID.Set("")
						st.TaskLogLines.Set(nil)
					})
				})
				ui.ScrollView().Style(s.Grow(1), s.Basis(0), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						lines := st.TaskLogLines.Get()
						ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
							for _, ln := range lines {
								ui.Text(ln.T).Style(s.FontSize(10), s.TextColor(s.Hex("#e2e8f0")))
							}
						})
					})
				})
			})
		})
	})
}

func renderPVEConsoleTab(app *AppState, tab *TabSession, st *PVEStudioState, guestID string) {
	ui.Column().Style(s.Gap(8), s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.ButtonBase().Label(app.T("pve.open_vnc")).OnClick(func() {
				if g, ok := lookupPVEResource(st.Resources.Peek(), guestID); ok {
					app.OpenPVEVNCConsoleAsync(tab, g)
				}
			}).Style(s.Padding(5, 12), s.Radius(4), s.Background(s.Hex("#f97316")), s.Cursor(s.CursorPointer)).Children(func() {
				ui.Text(app.T("pve.open_vnc")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex("#ffffff")))
			})
			ui.Text(func() string { return st.VNCStatus.Get() }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		})
		ui.Box().Style(
			s.Width(s.Fill), s.Padding(16), s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Text(app.T("pve.vnc_tab_hint")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
		})
	})
}

// --- Async Action Helpers ---

func (a *AppState) runPVENodePowerAsync(tab *TabSession, node, cmd string) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err := cli.NodePower(ctx, node, cmd)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.StatusText.Set(fmt.Sprintf("Node %s: %s sent", node, cmd))
		})
	}()
}

func (a *AppState) runPVEServiceActionAsync(tab *TabSession, node, service, action string) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := cli.NodeServiceAction(ctx, node, service, action)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.StatusText.Set(fmt.Sprintf("Service %s %s OK", service, action))
		})
		if err == nil {
			a.LoadPVEResourceDetailAsync(tab, "node/"+node)
		}
	}()
}

func (a *AppState) applyPVEGuestConfigAsync(tab *TabSession, guest pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	params := map[string]string{}
	if n := strings.TrimSpace(st.CfgName.Peek()); n != "" {
		if guest.Type == string(pve.GuestLXC) {
			params["hostname"] = n
		} else {
			params["name"] = n
		}
	}
	if c := strings.TrimSpace(st.CfgCores.Peek()); c != "" {
		params["cores"] = c
	}
	if m := strings.TrimSpace(st.CfgMemory.Peek()); m != "" {
		params["memory"] = m
	}
	if st.CfgOnBoot.Peek() {
		params["onboot"] = "1"
	} else {
		params["onboot"] = "0"
	}
	params["tags"] = strings.TrimSpace(st.CfgTags.Peek())
	params["description"] = strings.TrimSpace(st.CfgDesc.Peek())

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err := cli.UpdateGuestConfig(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, params)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.ErrorText.Set("")
			st.StatusText.Set(fmt.Sprintf("Updated config for %d", guest.VMID))
		})
		if err == nil {
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshPVEClusterSilentAsync(tab)
		}
	}()
}

func (a *AppState) fetchNextVMIDAsync(tab *TabSession) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if id, err := cli.NextVMID(ctx); err == nil && id >= 100 {
			a.PostUI(func() {
				st.CloneNewID.Set(strconv.Itoa(id))
			})
		}
	}()
}

func (a *AppState) runPVECloneGuestAsync(tab *TabSession, guest pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	newID, err := strconv.Atoi(strings.TrimSpace(st.CloneNewID.Peek()))
	if err != nil || newID < 100 {
		st.ErrorText.Set("Invalid target VMID (>= 100 required)")
		return
	}
	name := strings.TrimSpace(st.CloneName.Peek())
	full := st.CloneFull.Peek()
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, cErr := cli.CloneGuest(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, newID, name, full)
		a.PostUI(func() {
			if cErr != nil {
				st.ErrorText.Set(cErr.Error())
				return
			}
			st.ActionPanel.Set("")
			st.StatusText.Set(fmt.Sprintf("Clone -> %d started (%s)", newID, upid))
		})
		if cErr == nil {
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshPVEClusterSilentAsync(tab)
		}
	}()
}

func (a *AppState) runPVEMigrateGuestAsync(tab *TabSession, guest pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	target := strings.TrimSpace(st.MigrateTarget.Peek())
	if target == "" {
		st.ErrorText.Set("Target node is required")
		return
	}
	online := st.MigrateOnline.Peek()
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, mErr := cli.MigrateGuest(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, target, online)
		a.PostUI(func() {
			if mErr != nil {
				st.ErrorText.Set(mErr.Error())
				return
			}
			st.ActionPanel.Set("")
			st.StatusText.Set(fmt.Sprintf("Migrate -> %s started (%s)", target, upid))
		})
		if mErr == nil {
			st.pollBurst.Trigger(18 * time.Second)
			a.RefreshPVEClusterSilentAsync(tab)
		}
	}()
}

func (a *AppState) runPVEDeleteGuestAsync(tab *TabSession, guest pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, dErr := cli.DeleteGuest(ctx, guest.Node, pve.GuestType(guest.Type), guest.VMID, true)
		a.PostUI(func() {
			if dErr != nil {
				st.ErrorText.Set(dErr.Error())
				return
			}
			st.SelectedID.Set("cluster")
			st.StatusText.Set(fmt.Sprintf("Delete %d started (%s)", guest.VMID, upid))
		})
		if dErr == nil {
			a.RefreshPVEClusterAsync(tab)
		}
	}()
}

func (a *AppState) runPVEBackupGuestAsync(tab *TabSession, guest pve.ClusterResource) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	stor := strings.TrimSpace(st.BackupStorage.Peek())
	mode := strings.TrimSpace(st.BackupMode.Peek())
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		upid, bErr := cli.BackupGuest(ctx, guest.Node, guest.VMID, stor, mode, "zstd")
		a.PostUI(func() {
			if bErr != nil {
				st.ErrorText.Set(bErr.Error())
				return
			}
			st.StatusText.Set(fmt.Sprintf("Backup %d -> %s started (%s)", guest.VMID, stor, upid))
		})
		if bErr == nil {
			st.pollBurst.Trigger(18 * time.Second)
			a.LoadPVEResourceDetailAsync(tab, guest.ID)
		}
	}()
}

func (a *AppState) runPVEDeleteStorageVolAsync(tab *TabSession, node, storage, volid, reloadResID string) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := cli.DeleteStorageVolume(ctx, node, storage, volid)
		a.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.StatusText.Set("Deleted " + volid)
		})
		if err == nil {
			a.LoadPVEResourceDetailAsync(tab, reloadResID)
		}
	}()
}

func (a *AppState) loadPVETaskLogAsync(tab *TabSession, node, upid string) {
	st := getPVEStudioForTab(tab)
	if st == nil {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		lines, err := cli.TaskLog(ctx, node, upid, 0, 200)
		a.PostUI(func() {
			if err != nil {
				st.TaskLogLines.Set([]pve.TaskLogLine{{N: 1, T: "Failed to load log: " + err.Error()}})
				return
			}
			st.TaskLogLines.Set(lines)
		})
	}()
}

func pveMetricCard(title, value, accentHex string) {
	VirtKPICard(title, value, "", s.Hex(accentHex))
}

func sortClusterResources(list []pve.ClusterResource) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		if a.Type == "node" && b.Type != "node" {
			return true
		}
		if b.Type == "node" && a.Type != "node" {
			return false
		}
		if a.VMID != b.VMID {
			return a.VMID < b.VMID
		}
		return a.ID < b.ID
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
		return "0m"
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

func pveIcon(svg *ui.SVG, size float32, col s.Color) {
	ui.Icon(svg).Style(s.Width(size), s.Height(size), s.TextColor(col), s.Shrink(0))
}

func pveStatusBadge(label, hexColor string) {
	if strings.TrimSpace(label) == "" {
		return
	}
	VirtStatusBadge(label, s.Hex(hexColor))
}
