/**
 * @file ops_manager.go
 * @brief Graphical Multi-Runtime Container (Docker, Podman, nerdctl, crictl, Incus, LXC) & VM Manager
 *        supporting direct Unix Domain Socket connections, Sudo Privilege Escalation prompts,
 *        direct local .tar container/image import & export, and full container lifecycle operations.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/containerctl"
	"myterm/pkg/memguard"
	"myterm/pkg/opsprobe"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// WorkloadKind distinguishes Server Containers from Virtual Machines.
type WorkloadKind string

const (
	WorkloadContainer WorkloadKind = "container"
	WorkloadVM        WorkloadKind = "vm"
)

// ServerWorkloadItem represents one discovered Container (Docker/Podman/nerdctl/crictl/Incus/LXC)
// or Virtual Machine (KVM virsh / Proxmox qm / VirtualBox) on the connected server.
type ServerWorkloadItem struct {
	ID          string
	Name        string
	Kind        WorkloadKind
	Runtime     string // "docker", "podman", "nerdctl", "crictl", "incus", "lxc", "virsh", "qm", "vbox"
	SocketPath  string
	PodName     string // Podman / CRI Pod name
	ImageOrSpec string // Container image or VM vCPU/RAM spec
	State       string // "running", "exited", "paused", "shut off", "stopped"
	Status      string // Human status e.g. "Up 4 days" or "KVM Domain #2"
	Ports       string // Container exposed ports / IP
	IPAddress   string
	Running     bool
	Paused      bool
}

func (w ServerWorkloadItem) toContainerInfo() containerctl.ContainerInfo {
	return containerctl.ContainerInfo{
		ID:         w.ID,
		Name:       w.Name,
		Runtime:    containerctl.RuntimeKind(w.Runtime),
		SocketPath: w.SocketPath,
		Image:      w.ImageOrSpec,
		PodName:    w.PodName,
		State:      w.State,
		Status:     w.Status,
		Ports:      w.Ports,
		IPAddress:  w.IPAddress,
		Running:    w.Running,
		Paused:     w.Paused,
	}
}

// OpsManagerState holds per-tab reactive state for the Graphical Multi-Runtime Container & VM Manager panel.
type OpsManagerState struct {
	SubTab           *ui.Signal[string] // "containers", "vms", "systemd", "k8s", "tmux", "cron"
	Filter           *ui.Signal[string]
	StateFilter      *ui.Signal[string]
	ToolbarExpanded  *ui.Signal[bool]
	AutoRefresh      *ui.Signal[bool]
	pollBurst        AdaptivePollBurst
	SortAlpha        *ui.Signal[bool]
	ShowSystemTasks  *ui.Signal[bool] // "all", "active", "attention"
	Items            *ui.Signal[[]ServerWorkloadItem]
	ContainerRuntime *ui.Signal[string]
	VMRuntime        *ui.Signal[string]
	Probing          *ui.Signal[bool]
	LogTitle         *ui.Signal[string]
	LogContent       *ui.Signal[string]
	LastUpdated      *ui.Signal[string]

	// Multi-Runtime & Unix Domain Socket Selection
	PreferredRuntime *ui.Signal[string] // "auto", "docker", "podman", "nerdctl", "crictl", "incus", "lxc"
	SocketPath       *ui.Signal[string] // e.g. "" (auto) or "unix:///var/run/docker.sock"
	Endpoint         *ui.Signal[containerctl.RuntimeEndpoint]

	// Permission-Denied & Sudo Privilege Escalation Prompt State
	PermDenied    *ui.Signal[*containerctl.PermissionDeniedError]
	UseSudo       *ui.Signal[bool]
	SudoPassword  *ui.Signal[string] // Ephemeral UI input signal (wiped after use/lock/shutdown)
	sudoCacheMu   sync.Mutex
	sudoCachedBuf []byte // Zeroizable session-only sudo password buffer

	// Local .tar Import / Export, Commit & Rename Modal State
	TarModalOpen           *ui.Signal[bool]
	TarModalMode           *ui.Signal[string] // "export", "import", "commit", "rename"
	TarImportKind          *ui.Signal[string] // "import" (container fs tar) or "load" (saved image tar)
	TarTargetItem          *ui.Signal[ServerWorkloadItem]
	TarLocalPath           *ui.Signal[string]
	TarRepoOrName          *ui.Signal[string]
	TarBusy                *ui.Signal[bool]
	TarProgressText        *ui.Signal[string]
	SystemdUnits           *ui.Signal[[]opsprobe.SystemdUnit]
	K8sPods                *ui.Signal[[]opsprobe.K8sPod]
	K8sNamespace           *ui.Signal[string]
	TmuxSessions           *ui.Signal[[]opsprobe.TmuxSession]
	NewTmuxName            *ui.Signal[string]
	CronJobs               *ui.Signal[[]opsprobe.CronJob]
	UserCrontabRaw         *ui.Signal[string]
	WinServices            *ui.Signal[[]opsprobe.WindowsService]
	WinTasks               *ui.Signal[[]opsprobe.WindowsScheduledTask]
	WSLDistros             *ui.Signal[[]opsprobe.WSLDistro]
	LaunchdServices        *ui.Signal[[]opsprobe.LaunchdService]
	reprobeQueued          atomic.Bool
	secondaryCountsWarmed  atomic.Bool
	secondaryProbing       atomic.Bool
	startupWarmupScheduled atomic.Bool
}

// SetCachedSudoBytes stores or wipes the mutable session-only sudo password buffer.
func (o *OpsManagerState) SetCachedSudoBytes(pw string) {
	if o == nil {
		return
	}
	o.sudoCacheMu.Lock()
	memguard.WipeBytes(o.sudoCachedBuf)
	if pw == "" {
		o.sudoCachedBuf = nil
	} else {
		o.sudoCachedBuf = append([]byte(nil), pw...)
	}
	o.sudoCacheMu.Unlock()
	if pw == "" && o.SudoPassword != nil {
		o.SudoPassword.Set("")
	}
}

// CachedSudoString returns the session-cached sudo password, falling back to any transient UI input signal.
func (o *OpsManagerState) CachedSudoString() string {
	if o == nil {
		return ""
	}
	o.sudoCacheMu.Lock()
	if len(o.sudoCachedBuf) > 0 {
		s := string(o.sudoCachedBuf)
		o.sudoCacheMu.Unlock()
		return s
	}
	o.sudoCacheMu.Unlock()
	if o.SudoPassword != nil {
		return o.SudoPassword.Peek()
	}
	return ""
}

// WipeSudoBytesOnly zeroizes the in-memory cached sudo byte slice safely from any background goroutine without mutating UI signals.
func (o *OpsManagerState) WipeSudoBytesOnly() {
	if o == nil {
		return
	}
	o.sudoCacheMu.Lock()
	memguard.WipeBytes(o.sudoCachedBuf)
	o.sudoCachedBuf = nil
	o.sudoCacheMu.Unlock()
}

// WipeSudoSecrets zeroizes the cached sudo byte slice and clears the UI input signal.
func (o *OpsManagerState) WipeSudoSecrets() {
	if o == nil {
		return
	}
	o.SetCachedSudoBytes("")
}

// NewOpsManagerState initializes clean per-tab reactive container & VM management signals.
func NewOpsManagerState() *OpsManagerState {
	return &OpsManagerState{
		SubTab:           ui.NewSignal("containers"),
		Filter:           ui.NewSignal(""),
		StateFilter:      ui.NewSignal("all"),
		ToolbarExpanded:  ui.NewSignal(false),
		AutoRefresh:      ui.NewSignal(true),
		SortAlpha:        ui.NewSignal(false),
		ShowSystemTasks:  ui.NewSignal(false),
		Items:            ui.NewSignalFunc([]ServerWorkloadItem{}, nil),
		ContainerRuntime: ui.NewSignal(""),
		VMRuntime:        ui.NewSignal(""),
		Probing:          ui.NewSignal(false),
		LogTitle:         ui.NewSignal(""),
		LogContent:       ui.NewSignal(""),
		LastUpdated:      ui.NewSignal(""),

		PreferredRuntime: ui.NewSignal(string(containerctl.RuntimeAuto)),
		SocketPath:       ui.NewSignal(""),
		Endpoint:         ui.NewSignalFunc(containerctl.RuntimeEndpoint{}, nil),

		PermDenied:   ui.NewSignalFunc[*containerctl.PermissionDeniedError](nil, nil),
		UseSudo:      ui.NewSignal(false),
		SudoPassword: ui.NewSignal(""),

		TarModalOpen:    ui.NewSignal(false),
		TarModalMode:    ui.NewSignal("export"),
		TarImportKind:   ui.NewSignal("import"),
		TarTargetItem:   ui.NewSignalFunc(ServerWorkloadItem{}, nil),
		TarLocalPath:    ui.NewSignal(""),
		TarRepoOrName:   ui.NewSignal(""),
		TarBusy:         ui.NewSignal(false),
		TarProgressText: ui.NewSignal(""),
		SystemdUnits:    ui.NewSignalFunc([]opsprobe.SystemdUnit{}, nil),
		K8sPods:         ui.NewSignalFunc([]opsprobe.K8sPod{}, nil),
		K8sNamespace:    ui.NewSignal("all"),
		TmuxSessions:    ui.NewSignalFunc([]opsprobe.TmuxSession{}, nil),
		NewTmuxName:     ui.NewSignal("ops"),
		CronJobs:        ui.NewSignalFunc([]opsprobe.CronJob{}, nil),
		UserCrontabRaw:  ui.NewSignal(""),
		WinServices:     ui.NewSignalFunc([]opsprobe.WindowsService{}, nil),
		WinTasks:        ui.NewSignalFunc([]opsprobe.WindowsScheduledTask{}, nil),
		WSLDistros:      ui.NewSignalFunc([]opsprobe.WSLDistro{}, nil),
		LaunchdServices: ui.NewSignalFunc([]opsprobe.LaunchdService{}, nil),
	}
}

// OpsCommandRunner executes a non-interactive management command on the target server (SSH or Local).
type OpsCommandRunner func(ctx context.Context, tab *TabSession, command string) (string, error)

// OpsUnixDialRunner dials a Unix domain socket on the target server (locally or via SSH streamlocal).
type OpsUnixDialRunner func(ctx context.Context, tab *TabSession, socketPath string) (net.Conn, error)

// OpsStreamExecRunner executes a command with streaming binary stdin/stdout/stderr (for sudo -S & .tar streaming).
type OpsStreamExecRunner func(ctx context.Context, tab *TabSession, command string, stdin io.Reader, stdout, stderr io.Writer) error

func (a *AppState) dialOpsUnixOnTab(ctx context.Context, tab *TabSession, socketPath string) (net.Conn, error) {
	if a.OpsDialUnixHook != nil {
		return a.OpsDialUnixHook(ctx, tab, socketPath)
	}
	if a.OpsExecHook != nil {
		return nil, fmt.Errorf("unix socket disabled when custom OpsExecHook is active")
	}
	if tab == nil {
		return nil, fmt.Errorf("no active server session")
	}
	if ps := tab.Session(); ps != nil {
		if sshSess, ok := ps.(*protocol.SSHSession); ok {
			return sshSess.DialUnix(ctx, socketPath)
		}
	}
	if tab.IsLocalTerm && runtime.GOOS != "windows" {
		d := net.Dialer{Timeout: 4 * time.Second}
		return d.DialContext(ctx, "unix", socketPath)
	}
	return nil, fmt.Errorf("unix domain socket unavailable on session")
}

func wrapWindowsPowerShellCommand(command string) string {
	return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + opsprobe.EncodePowerShellUTF16Base64(command)
}

func (a *AppState) execOpsCommandOnTab(ctx context.Context, tab *TabSession, command string) (string, error) {
	if a.OpsExecHook != nil {
		return a.OpsExecHook(ctx, tab, command)
	}
	if tab == nil {
		return "", fmt.Errorf("no active server session")
	}
	if ps := tab.Session(); ps != nil {
		if sshSess, ok := ps.(*protocol.SSHSession); ok {
			if IsTabWindowsTarget(tab) || sshSess.DetectedServerOS() == "windows" {
				return sysfallback.ExecRemoteWindowsWithFallback(ctx, sshSess.ExecCommand, command, "", "")
			}
			return sshSess.ExecCommand(ctx, command)
		}
	}
	if tab.IsLocalTerm {
		if runtime.GOOS == "windows" {
			return sysfallback.ExecHostWindowsPowerShellWithFallback(ctx, command, command, nil)
		}
		return sysfallback.ExecHostShCommand(ctx, command, nil)
	}
	return "", fmt.Errorf("session does not support remote command execution")
}

func (a *AppState) streamOpsCommandOnTab(ctx context.Context, tab *TabSession, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	if a.OpsStreamExecHook != nil {
		return a.OpsStreamExecHook(ctx, tab, command, stdin, stdout, stderr)
	}
	if tab == nil {
		return fmt.Errorf("no active server session")
	}
	if ps := tab.Session(); ps != nil {
		if sshSess, ok := ps.(*protocol.SSHSession); ok {
			if IsTabWindowsTarget(tab) {
				return sshSess.ExecStream(ctx, wrapWindowsPowerShellCommand(command), stdin, stdout, stderr)
			}
			return sshSess.ExecStream(ctx, command, stdin, stdout, stderr)
		}
	}
	if tab.IsLocalTerm {
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
				enc := opsprobe.EncodePowerShellUTF16Base64(command)
				cmd = exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc)
			} else {
				cmd = exec.CommandContext(ctx, sysfallback.ResolveHostWindowsCmdExe(), "/d", "/s", "/c", sysfallback.PrependCmdUTF8(command))
			}
		} else {
			cmd = exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", sysfallback.PrependStandardPOSIXPath(command))
		}
		sysfallback.HideSubprocessWindow(cmd)
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		return cmd.Run()
	}
	return fmt.Errorf("session does not support streaming remote command execution")
}

// NewContainerClientForTab builds a configured containerctl.Client bound to tab's Unix socket & SSH/Local hooks.
func (a *AppState) NewContainerClientForTab(tab *TabSession) *containerctl.Client {
	if tab != nil && tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	var pref containerctl.RuntimeKind = containerctl.RuntimeAuto
	var sock, sudoPW string
	var useSudo bool
	var hintEP containerctl.RuntimeEndpoint
	if tab != nil && tab.OpsState != nil {
		pref = containerctl.RuntimeKind(tab.OpsState.PreferredRuntime.Peek())
		sock = strings.TrimSpace(tab.OpsState.SocketPath.Peek())
		useSudo = tab.OpsState.UseSudo.Peek()
		sudoPW = tab.OpsState.SudoPassword.Peek()
		hintEP = tab.OpsState.Endpoint.Peek()
	}
	return containerctl.NewClient(containerctl.ClientOptions{
		TargetOS:         PeekTabTargetOS(tab),
		PreferredRuntime: pref,
		CustomSocketPath: sock,
		HintEndpoint:     hintEP,
		UseSudo:          useSudo,
		SudoPassword:     sudoPW,
		DialUnix: func(ctx context.Context, socketPath string) (net.Conn, error) {
			return a.dialOpsUnixOnTab(ctx, tab, socketPath)
		},
		Exec: func(ctx context.Context, command string) (string, error) {
			return a.execOpsCommandOnTab(ctx, tab, command)
		},
		StreamExec: func(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
			return a.streamOpsCommandOnTab(ctx, tab, command, stdin, stdout, stderr)
		},
	})
}

func buildVMDiscoveryScript() string {
	return strings.Join([]string{
		`# __CTR_RT__ VM probe`,
		`PATH="$PATH:/usr/sbin:/sbin"`,
		`export PATH`,
		`if command -v qm >/dev/null 2>&1 || command -v pct >/dev/null 2>&1 || [ -d /etc/pve ]; then`,
		`  echo "__VM_RT__|pve"`,
		`  __pve_perm=0`,
		`  if command -v qm >/dev/null 2>&1; then`,
		`    if __qm_out=$(LC_ALL=C qm list 2>&1); then`,
		`      printf '%s\n' "$__qm_out" | awk 'NR>1 && $1 ~ /^[0-9]+$/ && NF>=3 {mem=$4; if(mem=="") mem="?"; print "__VM__|qm|"$1"|"$2"|PVE VM · "mem"MB|"$3}'`,
		`    elif __qm_sudo=$(sudo -n env PATH="$PATH" LC_ALL=C qm list 2>/dev/null); then`,
		`      printf '%s\n' "$__qm_sudo" | awk 'NR>1 && $1 ~ /^[0-9]+$/ && NF>=3 {mem=$4; if(mem=="") mem="?"; print "__VM__|qm|"$1"|"$2"|PVE VM · "mem"MB|"$3}'`,
		`    else`,
		`      case "$(printf '%s' "$__qm_out" | tr '[:upper:]' '[:lower:]')" in`,
		`        *"ipcc_send_rec"*|*"only root"*|*"permission denied"*|*"access denied"*|*"operation not permitted"*|*"eacces"*) __pve_perm=1 ;;`,
		`      esac`,
		`    fi`,
		`  fi`,
		`  if command -v pct >/dev/null 2>&1; then`,
		`    if __pct_out=$(LC_ALL=C pct list 2>&1); then`,
		`      printf '%s\n' "$__pct_out" | awk 'NR>1 && $1 ~ /^[0-9]+$/ && NF>=3 {print "__VM__|pct|"$1"|"$NF"|PVE LXC|"$2}'`,
		`    elif __pct_sudo=$(sudo -n env PATH="$PATH" LC_ALL=C pct list 2>/dev/null); then`,
		`      printf '%s\n' "$__pct_sudo" | awk 'NR>1 && $1 ~ /^[0-9]+$/ && NF>=3 {print "__VM__|pct|"$1"|"$NF"|PVE LXC|"$2}'`,
		`    else`,
		`      case "$(printf '%s' "$__pct_out" | tr '[:upper:]' '[:lower:]')" in`,
		`        *"ipcc_send_rec"*|*"only root"*|*"permission denied"*|*"access denied"*|*"operation not permitted"*|*"eacces"*) __pve_perm=1 ;;`,
		`      esac`,
		`    fi`,
		`  fi`,
		`  if [ "$__pve_perm" = "1" ]; then`,
		`    echo "__VM_PERM__|pve|/etc/pve"`,
		`  fi`,
		`elif command -v virsh >/dev/null 2>&1; then`,
		`  echo "__VM_RT__|virsh"`,
		`  __virsh_uri="${LIBVIRT_DEFAULT_URI:-qemu:///system}"`,
		`  if __virsh_out=$(virsh -c "$__virsh_uri" list --all 2>&1); then`,
		`    printf '%s\n' "$__virsh_out"`,
		`  elif __sudo_out=$(sudo -n virsh -c qemu:///system list --all 2>/dev/null); then`,
		`    printf '%s\n' "$__sudo_out"`,
		`  else`,
		`    case "$(printf '%s' "$__virsh_out" | tr '[:upper:]' '[:lower:]')" in`,
		`      *"permission denied"*|*"operation not permitted"*|*"access denied"*|*"authentication"*|*"polkit"*|*"eacces"*)`,
		`        echo "__VM_PERM__|virsh|$__virsh_uri" ;;`,
		`    esac`,
		`  fi | awk '/^__VM_PERM__\|/ {print; next} $1 ~ /^([0-9]+|-)$/ && NF>=3 && !seen[$2]++ {id=$1; name=$2; st=$3; for(i=4;i<=NF;i++) st=st" "$i; print "__VM__|virsh|"id"|"name"|KVM/libvirt|"st}'`,
		`  if [ -S "${XDG_RUNTIME_DIR:-/nonexistent}/libvirt/virtqemud-sock" ] || [ -S "${XDG_RUNTIME_DIR:-/nonexistent}/libvirt/libvirt-sock" ]; then`,
		`    virsh -c qemu:///session list --all 2>/dev/null | awk '$1 ~ /^([0-9]+|-)$/ && NF>=3 {id=$1; name=$2; st=$3; for(i=4;i<=NF;i++) st=st" "$i; print "__VM__|virsh|"id"|"name"|KVM/session|"st}'`,
		`  fi`,
		`elif command -v VBoxManage >/dev/null 2>&1; then`,
		`  echo "__VM_RT__|vbox"`,
		`  RUNNING=$(VBoxManage list runningvms 2>/dev/null)`,
		`  VBoxManage list vms 2>/dev/null | while read -r line; do`,
		`    [ -z "$line" ] && continue`,
		`    nm=$(echo "$line" | sed -n 's/^"\(.*\)" {.*/\1/p')`,
		`    id=$(echo "$line" | sed -n 's/^".*" {\(.*\)}/\1/p')`,
		`    st="powered off"`,
		`    echo "$RUNNING" | grep -qF "{$id}" && st="running"`,
		`    echo "__VM__|vbox|$id|$nm|VirtualBox|$st"`,
		`  done`,
		`fi`,
		`true`,
	}, "\n")
}

// ParseOpsDiscoveryOutput parses batched `__CTR__` and `__VM__` lines emitted by discovery probes.
func ParseOpsDiscoveryOutput(raw string) (ctrRuntime, vmRuntime string, items []ServerWorkloadItem) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "__CTR_RT__":
			if len(parts) >= 2 {
				ctrRuntime = strings.TrimSpace(parts[1])
			}
		case "__VM_RT__":
			if len(parts) >= 2 {
				vmRuntime = strings.TrimSpace(parts[1])
			}
		case "__CTR__":
			if len(parts) >= 7 {
				rt := strings.TrimSpace(parts[1])
				if ctrRuntime == "" {
					ctrRuntime = rt
				}
				state := strings.ToLower(strings.TrimSpace(parts[5]))
				status := strings.TrimSpace(parts[6])
				ports := ""
				if len(parts) >= 8 {
					ports = strings.TrimSpace(parts[7])
				}
				pod := ""
				if len(parts) >= 9 {
					pod = strings.TrimSpace(parts[8])
				}
				running := state == "running" || strings.HasPrefix(strings.ToLower(status), "up ")
				paused := strings.Contains(state, "pause") || strings.Contains(strings.ToLower(status), "paused")
				if paused {
					running = false
				}
				items = append(items, ServerWorkloadItem{
					ID:          strings.TrimSpace(parts[2]),
					Name:        strings.TrimSpace(parts[3]),
					Kind:        WorkloadContainer,
					Runtime:     rt,
					PodName:     pod,
					ImageOrSpec: strings.TrimSpace(parts[4]),
					State:       state,
					Status:      status,
					Ports:       ports,
					Running:     running,
					Paused:      paused,
				})
			}
		case "__VM__":
			if len(parts) >= 6 {
				rt := strings.TrimSpace(parts[1])
				if vmRuntime == "" {
					vmRuntime = rt
				}
				state := strings.ToLower(strings.TrimSpace(parts[5]))
				running := strings.Contains(state, "running")
				items = append(items, ServerWorkloadItem{
					ID:          strings.TrimSpace(parts[2]),
					Name:        strings.TrimSpace(parts[3]),
					Kind:        WorkloadVM,
					Runtime:     rt,
					ImageOrSpec: strings.TrimSpace(parts[4]),
					State:       state,
					Status:      state,
					Running:     running,
				})
			}
		}
	}
	return ctrRuntime, vmRuntime, items
}

// RefreshServerWorkloads queries Containers (via Unix socket REST API or multi-runtime CLI)
// and VMs (`virsh` / `qm` / `VBoxManage`) on the active SSH or Local Shell server.
func (a *AppState) RefreshServerWorkloads(tab *TabSession) {
	a.refreshServerWorkloadsInternal(tab, false)
}

func (a *AppState) refreshServerWorkloadsInternal(tab *TabSession, quietBanner bool) {
	if tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	if ops.Probing.Peek() {
		ops.reprobeQueued.Store(true)
		return
	}
	ops.reprobeQueued.Store(false)
	ops.Probing.Set(true)

	cli := a.NewContainerClientForTab(tab)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var (
			ep        containerctl.RuntimeEndpoint
			ctrs      []containerctl.ContainerInfo
			ctrErr    error
			vmOut     string
			lvVMs     []ServerWorkloadItem
			lvPerm    *containerctlPermAlias
			lvHandled bool
			wg        sync.WaitGroup
		)
		vmCtx, vmCancel := context.WithTimeout(ctx, 4*time.Second)
		defer vmCancel()
		useSudo := ops.UseSudo.Peek()
		sudoPW := ops.SudoPassword.Peek()

		wg.Add(2)
		go func() {
			defer wg.Done()
			ep, ctrs, ctrErr = cli.ListContainers(ctx)
			if _, isPerm := containerctl.AsPermissionDenied(ctrErr); isPerm {
				vmCancel()
			}
		}()
		vmScript := buildVMDiscoveryScript()
		winTarget := IsTabWindowsTarget(tab)
		if winTarget {
			vmScript = opsprobe.BuildWindowsVMDiscoveryCommand()
		}
		go func() {
			defer wg.Done()
			if !winTarget {
				lvVMs, lvPerm, lvHandled = a.probeLibvirtWorkloadsOnTab(vmCtx, tab, useSudo, sudoPW)
				if lvHandled && lvPerm == nil {
					return
				}
			}
			if a.OpsDialUnixHook != nil && a.OpsExecHook == nil {
				return
			}
			if winTarget && tab.IsLocalTerm && runtime.GOOS == "windows" && a.OpsExecHook == nil {
				if directVM, ok := probeLocalWindowsVMsDirect(vmCtx); ok {
					vmOut = directVM
					return
				}
			}
			if useSudo && sudoPW != "" && !winTarget && a.OpsExecHook == nil {
				var outBuf, errBuf bytes.Buffer
				cred, ok := a.CachedSessionEscalation(tab)
				if !ok || cred.Password == "" {
					cred = EscalationCredential{Mode: "sudo", Password: sudoPW}
				}
				elevCmd, stdinData := WrapRemotePrivilegeCommand(vmScript, cred)
				if sErr := a.streamOpsCommandOnTab(vmCtx, tab, elevCmd, strings.NewReader(stdinData), &outBuf, &errBuf); sErr == nil || outBuf.Len() > 0 {
					vmOut = outBuf.String()
					return
				}
			}
			vmOut, _ = a.execOpsCommandOnTab(vmCtx, tab, vmScript)
		}()
		wg.Wait()
		_, vRT, vmParsed := ParseOpsDiscoveryOutput(vmOut)
		if lvHandled && len(lvVMs) > 0 {
			vRT = "libvirt"
			vmParsed = append(lvVMs, vmParsed...)
		}
		var vmPermErr *containerctl.PermissionDeniedError
		if lvPerm != nil {
			vmPermErr = &containerctl.PermissionDeniedError{
				Runtime:           "virsh",
				SocketPath:        lvPerm.SocketPath,
				Detail:            lvPerm.Detail,
				SuggestedGroupCmd: lvPerm.SuggestedGroupCmd,
			}
		}
		for _, ln := range strings.Split(vmOut, "\n") {
			ln = strings.TrimSpace(strings.TrimRight(ln, "\r"))
			if strings.HasPrefix(ln, "__VM_PERM__|") {
				parts := strings.SplitN(ln, "|", 3)
				rtName := "virsh"
				if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
					rtName = strings.TrimSpace(parts[1])
				}
				sockURI := "qemu:///system"
				if len(parts) == 3 && strings.TrimSpace(parts[2]) != "" {
					sockURI = strings.TrimSpace(parts[2])
				}
				if rtName == "pve" {
					vmPermErr = &containerctl.PermissionDeniedError{
						Runtime:           "pve",
						SocketPath:        sockURI,
						Detail:            "Proxmox VE (qm/pct): root or sudo privileges required",
						SuggestedGroupCmd: "sudo qm list",
					}
				} else {
					vmPermErr = &containerctl.PermissionDeniedError{
						Runtime:           "virsh",
						SocketPath:        sockURI,
						Detail:            "virsh -c " + sockURI + ": permission denied",
						SuggestedGroupCmd: "sudo usermod -aG libvirt $USER",
					}
				}
				break
			}
		}

		var merged []ServerWorkloadItem
		for _, c := range ctrs {
			ports := c.Ports
			if c.IPAddress != "" {
				if ports != "" {
					ports = c.IPAddress + " · " + ports
				} else {
					ports = c.IPAddress
				}
			}
			merged = append(merged, ServerWorkloadItem{
				ID:          c.ID,
				Name:        c.Name,
				Kind:        WorkloadContainer,
				Runtime:     string(c.Runtime),
				SocketPath:  c.SocketPath,
				PodName:     c.PodName,
				ImageOrSpec: c.Image,
				State:       c.State,
				Status:      c.Status,
				Ports:       ports,
				IPAddress:   c.IPAddress,
				Running:     c.Running,
				Paused:      c.Paused,
			})
		}
		seenVMNames := make(map[string]bool, len(vmParsed))
		for _, vm := range vmParsed {
			if vm.Kind == WorkloadVM {
				if seenVMNames[vm.Name] {
					continue
				}
				seenVMNames[vm.Name] = true
				merged = append(merged, vm)
			}
		}

		a.PostUI(func() {
			ops.Probing.Set(false)
			defer func() {
				if ops.reprobeQueued.Swap(false) {
					a.RefreshServerWorkloads(tab)
				}
			}()
			if pe, isPerm := containerctl.AsPermissionDenied(ctrErr); isPerm {
				ops.PermDenied.Set(pe)
				ops.Endpoint.Set(containerctl.RuntimeEndpoint{
					Kind:       pe.Runtime,
					SocketPath: pe.SocketPath,
				})
				ops.ContainerRuntime.Set(string(pe.Runtime))
				ops.VMRuntime.Set(vRT)
				ops.Items.Set(merged)
				ops.LastUpdated.Set(time.Now().Format("15:04:05"))
				if !ops.UseSudo.Peek() {
					if authPW, ok := ConsumeSessionAuthPasswordForSudo(tab); ok {
						a.EscalateOpsWithSudo(tab, authPW)
						return
					}
				}
				a.StatusBanner.Set(a.TP("ops.perm_title") + ": " + pe.SocketPath)
				return
			}

			if vmPermErr != nil && !ops.UseSudo.Peek() {
				ops.PermDenied.Set(vmPermErr)
				if authPW, ok := ConsumeSessionAuthPasswordForSudo(tab); ok {
					a.EscalateOpsWithSudo(tab, authPW)
					return
				}
			} else {
				ops.PermDenied.Set(nil)
			}
			if ctrErr != nil && len(merged) == 0 {
				if !quietBanner {
					a.StatusBanner.Set("Container/VM probe: " + ctrErr.Error())
				}
				ops.LastUpdated.Set(time.Now().Format("15:04:05"))
				return
			}
			if quietBanner && len(ops.Items.Peek()) > 0 && len(merged) == 0 {
				ops.LastUpdated.Set(time.Now().Format("15:04:05"))
				return
			}
			if ops.Endpoint.Peek() != ep {
				ops.Endpoint.Set(ep)
			}
			if ops.ContainerRuntime.Peek() != string(ep.Kind) {
				ops.ContainerRuntime.Set(string(ep.Kind))
			}
			if ops.VMRuntime.Peek() != vRT {
				ops.VMRuntime.Set(vRT)
			}
			if !serverWorkloadSlicesEqual(ops.Items.Peek(), merged) {
				ops.Items.Set(merged)
			}
			ops.LastUpdated.Set(time.Now().Format("15:04:05"))
		})
	}()
}

// RefreshAllOpsWorkloadsAndCounts refreshes Containers, VMs, and all 4 OS-specific secondary categories
// (`systemd`/`win_services`/`launchd`, `k8s`, `tmux`/`wsl`, `cron`/`win_tasks`) concurrently so all 6 category badges show live counts.
func (a *AppState) RefreshAllOpsWorkloadsAndCounts(tab *TabSession) {
	if a == nil || tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	a.RefreshServerWorkloads(tab)
	a.RefreshAllOpsSecondaryCategoriesQuiet(tab, true)
}

// EnsureOpsSecondaryCountsWarmed triggers a one-time non-blocking background count discovery across
// the 4 secondary sub-tabs (`systemd`/`win_services`/`launchd`, `k8s`, `tmux`/`wsl`, `cron`/`win_tasks`).
func (a *AppState) EnsureOpsSecondaryCountsWarmed(tab *TabSession) {
	if a == nil || tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	// On remote tabs whose OS detection probe has not resolved yet, wait for SetTabTargetOS
	// so we never send POSIX `command -v` to an undetected Windows OpenSSH target.
	if !tab.IsLocalTerm {
		if tab.osProbeInFlight.Load() || tab.TargetOS == nil || strings.TrimSpace(tab.TargetOS.Peek()) == "" {
			return
		}
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	if tab.OpsState.secondaryCountsWarmed.CompareAndSwap(false, true) {
		a.RefreshAllOpsSecondaryCategoriesQuiet(tab, false)
	}
}

// SchedulePostStartupOpsCountsWarmup schedules a deferred background count warmup for the active session tab
// after application launch so all 6 categories in `Containers & VMs` have real counts without adding 1ms to startup time.
func (a *AppState) SchedulePostStartupOpsCountsWarmup(delay time.Duration) {
	if a == nil {
		return
	}
	if delay < 0 {
		delay = 0
	}
	time.AfterFunc(delay, func() {
		a.PostUI(func() {
			tab := a.ResolveOpsTargetTab()
			if tab == nil {
				tab = a.ActiveTab()
			}
			if tab != nil && !tab.userClosing.Load() && tab.CapabilitiesPeek().AllowOpsManager {
				a.ScheduleTabOpsCountsWarmup(tab, 0)
			}
		})
	})
}

// ScheduleTabOpsCountsWarmup runs a one-time deferred background count probe for all 6 sub-tabs of `Containers & VMs`
// on `tab` without modifying `StatusBanner` or interfering with interactive startup rendering.
func (a *AppState) ScheduleTabOpsCountsWarmup(tab *TabSession, delay time.Duration) {
	if a == nil || tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	if !tab.OpsState.startupWarmupScheduled.CompareAndSwap(false, true) {
		return
	}
	runWarmup := func() {
		if tab.userClosing.Load() || tab.Disconnected.Peek() {
			return
		}
		if !tab.IsLocalTerm && tab.Session() == nil && a.OpsExecHook == nil {
			return
		}
		a.PostUI(func() {
			if tab.userClosing.Load() || tab.Disconnected.Peek() {
				return
			}
			a.EnsureTabTargetOSDetected(tab)
			ops := tab.OpsState
			// On a local Windows shell tab at startup, avoid spawning unsolicited background CLI/PowerShell processes
			// that trigger Windows AV/EDR heuristics; populate WinServices natively via in-process Win32 SCM instead.
			if runtime.GOOS == "windows" && tab.IsLocalTerm && a.OpsExecHook == nil {
				go func() {
					if svcs, ok := probeLocalWindowsServicesNative(); ok && len(svcs) > 0 {
						a.PostUI(func() {
							if !tab.userClosing.Load() && len(ops.WinServices.Peek()) == 0 {
								ops.WinServices.Set(svcs)
							}
						})
					}
				}()
				return
			}
			if ops.LastUpdated.Peek() == "" && !ops.Probing.Peek() && len(ops.Items.Peek()) == 0 {
				a.refreshServerWorkloadsInternal(tab, true)
			}
			a.EnsureOpsSecondaryCountsWarmed(tab)
		})
	}
	if delay <= 0 {
		runWarmup()
		return
	}
	time.AfterFunc(delay, runWarmup)
}

func splitCombinedOpsSections(raw string) map[string]string {
	out := make(map[string]string, 4)
	cur := ""
	var sb strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimSpace(sb.String())
		}
		sb.Reset()
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "__MYTERM_OPS_SEC_") && strings.HasSuffix(trimmed, "__") {
			flush()
			cur = trimmed
			continue
		}
		if cur != "" {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}
	flush()
	return out
}

// RefreshAllOpsSecondaryCategoriesQuiet probes the 4 secondary Ops categories for `tab`'s TargetOS in a single
// combined background execution (avoiding multi-process PowerShell/SSH spawn overhead) and updates their reactive slices.
// When `overwriteExisting` is false, any category already populated by the user or test mocks is preserved untouched.
func (a *AppState) RefreshAllOpsSecondaryCategoriesQuiet(tab *TabSession, overwriteExisting bool) {
	if a == nil || tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	if !ops.secondaryProbing.CompareAndSwap(false, true) {
		return
	}

	go func() {
		defer ops.secondaryProbing.Store(false)
		if tab.userClosing.Load() || tab.Disconnected.Peek() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		targetOS := PeekTabTargetOS(tab)
		ns := strings.TrimSpace(ops.K8sNamespace.Peek())

		switch targetOS {
		case "windows":
			if tab.IsLocalTerm && runtime.GOOS == "windows" && a.OpsExecHook == nil {
				svcs, pods, wsls, tasks, ok := probeLocalWindowsSecondaryDirect(ctx, ns)
				if ok {
					a.PostUI(func() {
						if tab.userClosing.Load() {
							return
						}
						if (overwriteExisting || len(ops.WinServices.Peek()) == 0) && len(svcs) > 0 {
							ops.WinServices.Set(svcs)
						}
						if (overwriteExisting || len(ops.K8sPods.Peek()) == 0) && len(pods) > 0 {
							ops.K8sPods.Set(pods)
						}
						if (overwriteExisting || len(ops.WSLDistros.Peek()) == 0) && len(wsls) > 0 {
							ops.WSLDistros.Set(wsls)
						}
						if (overwriteExisting || len(ops.WinTasks.Peek()) == 0) && len(tasks) > 0 {
							ops.WinTasks.Set(tasks)
						}
					})
					return
				}
			}
			k8sCmd, kErr := opsprobe.BuildWindowsKubectlPodsDiscoveryCommand(ns)
			if kErr != nil {
				k8sCmd = "Write-Output '__MYTERM_NO_KUBECTL__'"
			} else {
				k8sCmd = strings.Replace(k8sCmd, "kubectl get pods ", "kubectl get pods --request-timeout=2s ", 1)
			}
			combinedPS := strings.Join([]string{
				"$ErrorActionPreference='SilentlyContinue'",
				"Write-Output '__MYTERM_OPS_SEC_WINSVC__'",
				"& { " + opsprobe.BuildWindowsServicesDiscoveryCommand() + " }",
				"Write-Output '__MYTERM_OPS_SEC_K8S__'",
				"& { " + k8sCmd + " }",
				"Write-Output '__MYTERM_OPS_SEC_WSL__'",
				"& { " + opsprobe.BuildWSLDistrosDiscoveryCommand() + " }",
				"Write-Output '__MYTERM_OPS_SEC_WINTASK__'",
				"& { " + opsprobe.BuildWindowsTasksDiscoveryCommand() + " }",
			}, "; ")
			raw, err := a.execOpsCommandOnTab(ctx, tab, combinedPS)
			if err != nil && strings.TrimSpace(raw) == "" {
				return
			}
			secs := splitCombinedOpsSections(opsprobe.StripUTF16Nulls(raw))
			svcs, svcErr := opsprobe.ParseWindowsServices(secs["__MYTERM_OPS_SEC_WINSVC__"])
			pods, podErr := opsprobe.ParseKubectlPodsWide(secs["__MYTERM_OPS_SEC_K8S__"], ns)
			wsls, wslErr := opsprobe.ParseWSLDistros(secs["__MYTERM_OPS_SEC_WSL__"])
			tasks, taskErr := opsprobe.ParseWindowsScheduledTasks(secs["__MYTERM_OPS_SEC_WINTASK__"])
			a.PostUI(func() {
				if tab.userClosing.Load() {
					return
				}
				if svcErr == nil && (overwriteExisting || len(ops.WinServices.Peek()) == 0) && len(svcs) > 0 {
					ops.WinServices.Set(svcs)
				}
				if podErr == nil && (overwriteExisting || len(ops.K8sPods.Peek()) == 0) && len(pods) > 0 {
					ops.K8sPods.Set(pods)
				}
				if wslErr == nil && (overwriteExisting || len(ops.WSLDistros.Peek()) == 0) && len(wsls) > 0 {
					ops.WSLDistros.Set(wsls)
				}
				if taskErr == nil && (overwriteExisting || len(ops.WinTasks.Peek()) == 0) && len(tasks) > 0 {
					ops.WinTasks.Set(tasks)
				}
			})

		case "darwin":
			k8sCmd, kErr := opsprobe.BuildKubectlPodsDiscoveryCommand(ns)
			if kErr != nil {
				k8sCmd = "echo __MYTERM_NO_KUBECTL__"
			} else {
				k8sCmd = strings.Replace(k8sCmd, " get pods ", " get pods --request-timeout=2s ", 1)
			}
			combinedSH := strings.Join([]string{
				"echo '__MYTERM_OPS_SEC_LAUNCHD__'",
				"( " + opsprobe.BuildLaunchdDiscoveryCommand() + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_K8S__'",
				"( " + k8sCmd + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_TMUX__'",
				"( " + opsprobe.BuildTmuxDiscoveryCommand() + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_CRON__'",
				"( " + opsprobe.BuildCrontabDiscoveryCommand() + " ) 2>/dev/null || true",
			}, "\n")
			raw, err := a.execOpsCommandOnTab(ctx, tab, combinedSH)
			if err != nil && strings.TrimSpace(raw) == "" {
				return
			}
			secs := splitCombinedOpsSections(raw)
			ldList, ldErr := opsprobe.ParseLaunchdServices(secs["__MYTERM_OPS_SEC_LAUNCHD__"])
			pods, podErr := opsprobe.ParseKubectlPodsWide(secs["__MYTERM_OPS_SEC_K8S__"], ns)
			tmuxList, tmuxErr := opsprobe.ParseTmuxSessions(secs["__MYTERM_OPS_SEC_TMUX__"])
			userCron, cronList := opsprobe.ParseCrontabDiscovery(secs["__MYTERM_OPS_SEC_CRON__"])
			a.PostUI(func() {
				if tab.userClosing.Load() {
					return
				}
				if ldErr == nil && (overwriteExisting || len(ops.LaunchdServices.Peek()) == 0) && len(ldList) > 0 {
					ops.LaunchdServices.Set(ldList)
				}
				if podErr == nil && (overwriteExisting || len(ops.K8sPods.Peek()) == 0) && len(pods) > 0 {
					ops.K8sPods.Set(pods)
				}
				if tmuxErr == nil && (overwriteExisting || len(ops.TmuxSessions.Peek()) == 0) && len(tmuxList) > 0 {
					ops.TmuxSessions.Set(tmuxList)
				}
				if (overwriteExisting || len(ops.CronJobs.Peek()) == 0) && len(cronList) > 0 {
					ops.CronJobs.Set(cronList)
					if ops.UserCrontabRaw.Peek() == "" && userCron != "" {
						ops.UserCrontabRaw.Set(userCron)
					}
				}
			})

		default:
			k8sCmd, kErr := opsprobe.BuildKubectlPodsDiscoveryCommand(ns)
			if kErr != nil {
				k8sCmd = "echo __MYTERM_NO_KUBECTL__"
			} else {
				k8sCmd = strings.Replace(k8sCmd, " get pods ", " get pods --request-timeout=2s ", 1)
			}
			combinedSH := strings.Join([]string{
				"echo '__MYTERM_OPS_SEC_SYSTEMD__'",
				"( " + opsprobe.BuildSystemdDiscoveryCommand() + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_K8S__'",
				"( " + k8sCmd + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_TMUX__'",
				"( " + opsprobe.BuildTmuxDiscoveryCommand() + " ) 2>/dev/null || true",
				"echo '__MYTERM_OPS_SEC_CRON__'",
				"( " + opsprobe.BuildCrontabDiscoveryCommand() + " ) 2>/dev/null || true",
			}, "\n")
			raw, err := a.execOpsCommandOnTab(ctx, tab, combinedSH)
			if err != nil && strings.TrimSpace(raw) == "" {
				return
			}
			secs := splitCombinedOpsSections(raw)
			units, sysErr := opsprobe.ParseSystemdUnits(secs["__MYTERM_OPS_SEC_SYSTEMD__"])
			pods, podErr := opsprobe.ParseKubectlPodsWide(secs["__MYTERM_OPS_SEC_K8S__"], ns)
			tmuxList, tmuxErr := opsprobe.ParseTmuxSessions(secs["__MYTERM_OPS_SEC_TMUX__"])
			userCron, cronList := opsprobe.ParseCrontabDiscovery(secs["__MYTERM_OPS_SEC_CRON__"])
			a.PostUI(func() {
				if tab.userClosing.Load() {
					return
				}
				if sysErr == nil && (overwriteExisting || len(ops.SystemdUnits.Peek()) == 0) && len(units) > 0 {
					ops.SystemdUnits.Set(units)
				}
				if podErr == nil && (overwriteExisting || len(ops.K8sPods.Peek()) == 0) && len(pods) > 0 {
					ops.K8sPods.Set(pods)
				}
				if tmuxErr == nil && (overwriteExisting || len(ops.TmuxSessions.Peek()) == 0) && len(tmuxList) > 0 {
					ops.TmuxSessions.Set(tmuxList)
				}
				if (overwriteExisting || len(ops.CronJobs.Peek()) == 0) && len(cronList) > 0 {
					ops.CronJobs.Set(cronList)
					if ops.UserCrontabRaw.Peek() == "" && userCron != "" {
						ops.UserCrontabRaw.Set(userCron)
					}
				}
			})
		}
	}()
}

// EscalateOpsWithSudo enables sudo privilege escalation on tab's Container Manager and immediately reprobes.
func (a *AppState) EscalateOpsWithSudo(tab *TabSession, sudoPassword string) {
	if tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	tab.OpsState.SudoPassword.Set(sudoPassword)
	tab.OpsState.UseSudo.Set(true)
	tab.OpsState.PermDenied.Set(nil)
	a.RefreshServerWorkloads(tab)
}

func shellQuoteArg(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func buildVMWorkloadActionCommand(item ServerWorkloadItem, action string) string {
	target := item.Name
	if (item.Runtime == "qm" || item.Runtime == "pct") && item.ID != "" && item.ID != "-" {
		target = item.ID
	}
	qTarget := shellQuoteArg(target)

	switch item.Runtime {
	case "hyperv":
		psName := "'" + strings.ReplaceAll(target, "'", "''") + "'"
		switch action {
		case "start":
			return "Start-VM -Name " + psName + " -ErrorAction Stop"
		case "stop", "shutdown":
			return "Stop-VM -Name " + psName + " -Force -ErrorAction Stop"
		case "restart", "reboot":
			return "Restart-VM -Name " + psName + " -Force -ErrorAction Stop"
		case "logs":
			return "Get-VM -Name " + psName + " | Format-List *"
		}
	case "qm":
		switch action {
		case "start":
			return `PATH="$PATH:/usr/sbin:/sbin" qm start ` + qTarget
		case "stop", "shutdown":
			return `PATH="$PATH:/usr/sbin:/sbin" qm shutdown ` + qTarget
		case "restart", "reboot":
			return `PATH="$PATH:/usr/sbin:/sbin" qm reboot ` + qTarget
		case "logs":
			return `PATH="$PATH:/usr/sbin:/sbin" qm status ` + qTarget + ` --verbose 2>&1; echo "---"; PATH="$PATH:/usr/sbin:/sbin" qm config ` + qTarget + ` 2>&1`
		}
	case "pct":
		switch action {
		case "start":
			return `PATH="$PATH:/usr/sbin:/sbin" pct start ` + qTarget
		case "stop", "shutdown":
			return `PATH="$PATH:/usr/sbin:/sbin" pct shutdown ` + qTarget
		case "restart", "reboot":
			return `PATH="$PATH:/usr/sbin:/sbin" pct reboot ` + qTarget
		case "logs":
			return `PATH="$PATH:/usr/sbin:/sbin" pct status ` + qTarget + ` --verbose 2>&1; echo "---"; PATH="$PATH:/usr/sbin:/sbin" pct config ` + qTarget + ` 2>&1`
		}
	case "vbox":
		switch action {
		case "start":
			return "VBoxManage startvm " + qTarget + " --type headless"
		case "stop", "shutdown":
			return "VBoxManage controlvm " + qTarget + " acpipowerbutton"
		case "restart", "reboot":
			return "VBoxManage controlvm " + qTarget + " reset"
		}
	default: // virsh (KVM / libvirt — explicitly target qemu:///system so all system VMs are managed)
		switch action {
		case "start":
			return "LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system} virsh start " + qTarget
		case "stop", "shutdown":
			return "LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system} virsh shutdown " + qTarget
		case "restart", "reboot":
			return "LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system} virsh reboot " + qTarget
		case "logs":
			return "LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system} virsh dominfo " + qTarget + " 2>&1"
		}
	}
	return ""
}

// RunWorkloadLifecycleAction executes start / stop / restart / pause / unpause / kill / remove / force_remove
// on a Container (via Unix Socket REST API or sudo/CLI) or VM (`virsh` / `qm` / `VBoxManage`) and refreshes.
func (a *AppState) RunWorkloadLifecycleAction(tab *TabSession, item ServerWorkloadItem, action string) {
	if tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	a.StatusBanner.Set(fmt.Sprintf("%s %s …", action, item.Name))

	if item.Kind == WorkloadVM && (item.Runtime == "virsh" || item.Runtime == "libvirt") && item.SocketPath != "" {
		lvAct := action
		if lvAct == "stop" {
			lvAct = "shutdown"
		} else if lvAct == "restart" {
			lvAct = "reboot"
		}
		hostHint := DeriveHypervisorLibvirtURIFromTab(tab)
		switch lvAct {
		case "shutdown", "destroy", "pause", "suspend", "managed_save", "undefine":
			a.NotifyKVMVMIntentionalPowerDown(nil, hostHint, item.Name)
		case "start", "reboot", "reset", "resume", "unpause":
			a.ClearKVMVMIntentionalPowerDown(hostHint, item.Name)
		}
		a.ExecuteKVMLifecycleAction(nil, nil, "", tab, item.Name, lvAct)
		return
	}
	if item.Kind == WorkloadContainer {
		cli := a.NewContainerClientForTab(tab)
		ep := ops.Endpoint.Peek()
		cInfo := item.toContainerInfo()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			err := cli.PerformAction(ctx, ep, cInfo, action)
			a.PostUI(func() {
				if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
					ops.PermDenied.Set(pe)
					a.StatusBanner.Set(a.TP("ops.perm_title") + ": " + pe.SocketPath)
					a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo %s %s %s", item.Runtime, action, item.Name), pe.SocketPath, func(pw string) {
						ops.SudoPassword.Set(pw)
						ops.UseSudo.Set(true)
						a.RunWorkloadLifecycleAction(tab, item, action)
					})
					return
				}
				if err != nil {
					if IsSudoPasswordRequiredError(err.Error()) {
						ops.SudoPassword.Set("")
						ops.UseSudo.Set(true)
						a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo %s %s %s", item.Runtime, action, item.Name), err.Error(), func(pw string) {
							ops.SudoPassword.Set(pw)
							a.RunWorkloadLifecycleAction(tab, item, action)
						})
						return
					}
					a.StatusBanner.Set(fmt.Sprintf("%s %s failed: %s", action, item.Name, err.Error()))
					return
				}
				a.StatusBanner.Set(fmt.Sprintf("%s %s OK", strings.ToUpper(action), item.Name))
				a.RefreshServerWorkloads(tab)
			})
		}()
		return
	}

	cmd := buildVMWorkloadActionCommand(item, action)
	if cmd == "" {
		return
	}
	useSudo := ops.UseSudo.Peek()
	sudoPW := ops.SudoPassword.Peek()
	winTarget := IsTabWindowsTarget(tab)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var out string
		var err error
		if useSudo && sudoPW != "" && !winTarget && a.OpsExecHook == nil {
			var outBuf, errBuf bytes.Buffer
			sudoCmd := "sudo -S -p '' sh -c " + shellQuoteArg(cmd)
			err = a.streamOpsCommandOnTab(ctx, tab, sudoCmd, strings.NewReader(sudoPW+"\n"), &outBuf, &errBuf)
			out = strings.TrimSpace(outBuf.String() + "\n" + errBuf.String())
		} else {
			out, err = a.execOpsCommandOnTab(ctx, tab, cmd)
		}
		a.PostUI(func() {
			if err != nil {
				msg := strings.TrimSpace(out)
				if msg == "" {
					msg = err.Error()
				}
				if !winTarget && containerctl.IsPermissionDeniedText(msg+" "+err.Error()) {
					a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo virsh -c qemu:///system %s %s", action, item.Name), msg, func(pw string) {
						ops.SudoPassword.Set(pw)
						ops.UseSudo.Set(true)
						a.RunWorkloadLifecycleAction(tab, item, action)
					})
					return
				}
				a.StatusBanner.Set(fmt.Sprintf("%s %s failed: %s", action, item.Name, msg))
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("%s %s OK", strings.ToUpper(action), item.Name))
			a.RefreshServerWorkloads(tab)
		})
	}()
}

// FetchWorkloadLogs fetches recent container or VM logs into the Main-View Structured Log & JSONL Workbench tab.
func (a *AppState) FetchWorkloadLogs(tab *TabSession, item ServerWorkloadItem) {
	a.fetchWorkloadLogsWithTail(tab, item, 200)
}

func (a *AppState) fetchWorkloadLogsWithTail(tab *TabSession, item ServerWorkloadItem, tailLines int) {
	if tab == nil {
		return
	}
	if tailLines == 0 {
		tailLines = 1000
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.LogTitle.Set(item.Name)
	ops.LogContent.Set(a.TP("ops.loading_logs"))

	srvLabel := a.CompactTabLabel(tab)
	inspTab := a.OpenOrUpdateOpsInspectorTab(
		tab,
		a.TP("ops.btn_logs")+" · "+item.Name,
		a.TP("ops.btn_logs")+" · "+item.Name,
		strings.ToUpper(item.Runtime)+" · "+srvLabel,
		"logs",
		a.TP("ops.loading_logs"),
		true,
		func(nextTail int) {
			a.fetchWorkloadLogsWithTail(tab, item, nextTail)
		},
	)

	if item.Kind == WorkloadContainer {
		cli := a.NewContainerClientForTab(tab)
		ep := ops.Endpoint.Peek()
		cInfo := item.toContainerInfo()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := cli.FetchLogs(ctx, ep, cInfo, tailLines)
			a.PostUI(func() {
				if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
					ops.PermDenied.Set(pe)
					ops.LogContent.Set(pe.Error())
					if inspTab != nil && inspTab.InspectorState != nil {
						inspTab.InspectorState.SetContent(pe.Error(), false)
					}
					return
				}
				if err != nil && strings.TrimSpace(out) == "" {
					msg := "Error: " + err.Error()
					ops.LogContent.Set(msg)
					if inspTab != nil && inspTab.InspectorState != nil {
						inspTab.InspectorState.SetContent(msg, false)
					}
					return
				}
				if strings.TrimSpace(out) == "" {
					out = "(empty log output)"
				}
				ops.LogContent.Set(out)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(out, false)
				}
			})
		}()
		return
	}

	cmd := buildVMWorkloadActionCommand(item, "logs")
	if cmd == "" {
		return
	}
	useSudo := ops.UseSudo.Peek()
	sudoPW := ops.SudoPassword.Peek()
	winTarget := IsTabWindowsTarget(tab)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		var out string
		var err error
		if useSudo && sudoPW != "" && !winTarget && a.OpsExecHook == nil {
			var outBuf, errBuf bytes.Buffer
			sudoCmd := "sudo -S -p '' sh -c " + shellQuoteArg(cmd)
			err = a.streamOpsCommandOnTab(ctx, tab, sudoCmd, strings.NewReader(sudoPW+"\n"), &outBuf, &errBuf)
			out = strings.TrimSpace(outBuf.String() + "\n" + errBuf.String())
		} else {
			out, err = a.execOpsCommandOnTab(ctx, tab, cmd)
		}
		a.PostUI(func() {
			if err != nil && strings.TrimSpace(out) == "" {
				msg := "Error: " + err.Error()
				ops.LogContent.Set(msg)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(msg, true)
				}
				return
			}
			if strings.TrimSpace(out) == "" {
				out = "(empty log output)"
			}
			ops.LogContent.Set(out)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(out, true)
			}
		})
	}()
}

// InspectWorkloadContainer fetches container configuration details and renders them as an interactive KV Property Tree in the Main View.
func (a *AppState) InspectWorkloadContainer(tab *TabSession, item ServerWorkloadItem) {
	if tab == nil || item.Kind != WorkloadContainer {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.LogTitle.Set("Inspect · " + item.Name)
	ops.LogContent.Set("Inspecting " + item.Name + " …")
	cli := a.NewContainerClientForTab(tab)
	ep := ops.Endpoint.Peek()
	cInfo := item.toContainerInfo()

	srvLabel := a.CompactTabLabel(tab)
	inspTab := a.OpenOrUpdateOpsInspectorTab(
		tab,
		appInspectorShortTitle(a, item.Name),
		a.TP("ops.act_inspect")+" · "+item.Name,
		strings.ToUpper(item.Runtime)+" · "+srvLabel,
		"inspect",
		"Inspecting "+item.Name+" …",
		true,
		func(_ int) {
			a.InspectWorkloadContainer(tab, item)
		},
	)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, err := cli.InspectContainer(ctx, ep, cInfo)
		a.PostUI(func() {
			if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
				ops.PermDenied.Set(pe)
				ops.LogContent.Set(pe.Error())
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(pe.Error(), false)
				}
				return
			}
			if err != nil && strings.TrimSpace(out) == "" {
				msg := "Inspect error: " + err.Error()
				ops.LogContent.Set(msg)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(msg, false)
				}
				return
			}
			ops.LogContent.Set(out)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(out, true)
			}
		})
	}()
}

func appInspectorShortTitle(a *AppState, name string) string {
	return a.TP("insp.tab_prefix") + " · " + name
}

// FetchWorkloadStats samples live CPU %, Memory usage/limit, Network RX/TX, and PIDs into the Main-View Inspector tab.
func (a *AppState) FetchWorkloadStats(tab *TabSession, item ServerWorkloadItem) {
	if tab == nil || item.Kind != WorkloadContainer {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.LogTitle.Set("Stats · " + item.Name)
	ops.LogContent.Set("Sampling live resource telemetry for " + item.Name + " …")
	cli := a.NewContainerClientForTab(tab)
	ep := ops.Endpoint.Peek()
	cInfo := item.toContainerInfo()

	srvLabel := a.CompactTabLabel(tab)
	inspTab := a.OpenOrUpdateOpsInspectorTab(
		tab,
		"Stats · "+item.Name,
		a.TP("ops.act_stats")+" · "+item.Name,
		strings.ToUpper(item.Runtime)+" · "+srvLabel,
		"logs",
		"Sampling live resource telemetry for "+item.Name+" …",
		true,
		func(_ int) {
			a.FetchWorkloadStats(tab, item)
		},
	)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		st, err := cli.FetchStats(ctx, ep, cInfo)
		a.PostUI(func() {
			if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
				ops.PermDenied.Set(pe)
				ops.LogContent.Set(pe.Error())
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(pe.Error(), false)
				}
				return
			}
			if err != nil && st.SummaryLine == "" {
				msg := "Stats error: " + err.Error()
				ops.LogContent.Set(msg)
				if inspTab != nil && inspTab.InspectorState != nil {
					inspTab.InspectorState.SetContent(msg, false)
				}
				return
			}
			ops.LogContent.Set(st.SummaryLine)
			if inspTab != nil && inspTab.InspectorState != nil {
				inspTab.InspectorState.SetContent(st.SummaryLine, true)
			}
		})
	}()
}

// ExportContainerTarToLocal exports a container's filesystem directly from the remote/local engine to a local .tar file.
func (a *AppState) ExportContainerTarToLocal(tab *TabSession, item ServerWorkloadItem, localDestPath string) error {
	if tab == nil {
		return fmt.Errorf("no active server session")
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	localDestPath = strings.TrimSpace(localDestPath)
	if localDestPath == "" {
		localDestPath = filepath.Join(a.defaultExportDir(), fmt.Sprintf("%s-%s.tar", item.Name, time.Now().Format("20060102-150405")))
	}
	cli := a.NewContainerClientForTab(tab)
	ep := ops.Endpoint.Peek()
	cInfo := item.toContainerInfo()

	a.RunOnUI(func() {
		ops.TarBusy.Set(true)
		ops.TarProgressText.Set("Exporting " + item.Name + " → " + localDestPath + " …")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	written, err := cli.ExportContainerToLocalTar(ctx, ep, cInfo, localDestPath, func(done, _ int64) {
		a.PostUI(func() {
			ops.TarProgressText.Set(fmt.Sprintf("Exporting %s … %s", item.Name, formatByteCount(uint64(max(int64(0), done)))))
		})
	})

	a.RunOnUI(func() {
		ops.TarBusy.Set(false)
		if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
			ops.PermDenied.Set(pe)
			ops.TarProgressText.Set(pe.Error())
			return
		}
		if err != nil {
			ops.TarProgressText.Set("Export failed: " + err.Error())
			a.StatusBanner.Set("Container export failed: " + err.Error())
			return
		}
		msg := fmt.Sprintf("Exported %s (%s) → %s", item.Name, formatByteCount(uint64(max(int64(0), written))), localDestPath)
		ops.TarProgressText.Set(msg)
		ops.TarModalOpen.Set(false)
		a.StatusBanner.Set(msg)
	})
	return err
}

// ImportContainerTarFromLocal streams a local .tar archive directly from the workstation into the remote/local container engine.
func (a *AppState) ImportContainerTarFromLocal(tab *TabSession, localSrcPath, mode, repoTag string) (string, error) {
	if tab == nil {
		return "", fmt.Errorf("no active server session")
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	localSrcPath = strings.TrimSpace(localSrcPath)
	if localSrcPath == "" {
		return "", fmt.Errorf("local .tar file path is required")
	}
	if _, err := os.Stat(localSrcPath); err != nil {
		return "", err
	}

	cli := a.NewContainerClientForTab(tab)
	ep := ops.Endpoint.Peek()
	a.RunOnUI(func() {
		ops.TarBusy.Set(true)
		ops.TarProgressText.Set("Importing " + filepath.Base(localSrcPath) + " …")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	res, err := cli.ImportFromLocalTar(ctx, ep, localSrcPath, mode, repoTag, func(done, total int64) {
		a.PostUI(func() {
			if total > 0 {
				ops.TarProgressText.Set(fmt.Sprintf("Uploading %s … %d%% (%s / %s)",
					filepath.Base(localSrcPath), int(done*100/total), formatByteCount(uint64(done)), formatByteCount(uint64(total))))
			} else {
				ops.TarProgressText.Set(fmt.Sprintf("Uploading %s … %s", filepath.Base(localSrcPath), formatByteCount(uint64(done))))
			}
		})
	})

	a.RunOnUI(func() {
		ops.TarBusy.Set(false)
		if pe, isPerm := containerctl.AsPermissionDenied(err); isPerm {
			ops.PermDenied.Set(pe)
			ops.TarProgressText.Set(pe.Error())
			return
		}
		if err != nil {
			ops.TarProgressText.Set("Import failed: " + err.Error())
			a.StatusBanner.Set("Container import failed: " + err.Error())
			return
		}
		msg := fmt.Sprintf("Imported %s → %s", filepath.Base(localSrcPath), res)
		ops.TarProgressText.Set(msg)
		ops.TarModalOpen.Set(false)
		a.StatusBanner.Set(msg)
		a.RefreshServerWorkloads(tab)
	})
	return res, err
}

// OpenContainerTarOrActionModal opens the clean modal for local .tar export, local .tar import, commit, or rename.
func (a *AppState) OpenContainerTarOrActionModal(tab *TabSession, mode string, item ServerWorkloadItem) {
	if tab == nil {
		return
	}
	if tab.OpsState == nil {
		tab.OpsState = NewOpsManagerState()
	}
	ops := tab.OpsState
	ops.TarModalMode.Set(mode)
	ops.TarTargetItem.Set(item)
	ops.TarProgressText.Set("")
	ops.TarBusy.Set(false)

	switch mode {
	case "export":
		defPath := filepath.Join(a.defaultExportDir(), fmt.Sprintf("%s-%s.tar", item.Name, time.Now().Format("20060102-150405")))
		ops.TarLocalPath.Set(defPath)
	case "import":
		ops.TarImportKind.Set("import")
		if ops.TarRepoOrName.Peek() == "" {
			ops.TarRepoOrName.Set("imported-app:latest")
		}
	case "commit":
		ops.TarRepoOrName.Set(item.Name + "-snapshot:latest")
	case "rename":
		ops.TarRepoOrName.Set(item.Name)
	}
	ops.TarModalOpen.Set(true)
}

// OpenWorkloadInteractiveTerminal opens a dedicated interactive Container shell (`docker/podman/nerdctl/incus/lxc exec`)
// or VM console tab directly via SSH `remote_command` (`inject_osc=false`), avoiding host shell paste races and `/bin/sh` syntax errors.
// BuildWorkloadInteractiveShellCommand constructs a TargetOS-aware interactive container shell or VM console command
// with automatic fallback across Linux containers (`bash` -> `sh`) and Windows containers (`powershell.exe` -> `cmd.exe`),
// avoiding POSIX single-quoting or `sudo` errors on Windows hosts.
func BuildWorkloadInteractiveShellCommand(item ServerWorkloadItem, targetOS string, useSudo bool) string {
	isWinHost := opsprobe.NormalizeTargetOS(targetOS) == "windows"
	sudoPfx := ""
	if useSudo && !isWinHost {
		sudoPfx = "sudo "
	}

	if item.Kind == WorkloadContainer {
		rt := strings.TrimSpace(item.Runtime)
		if rt == "" {
			rt = "docker"
		}
		if isWinHost {
			psName := "'" + strings.ReplaceAll(item.Name, "'", "''") + "'"
			return fmt.Sprintf(
				`powershell -NoProfile -Command "%s exec -it %s sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'; if ($LASTEXITCODE -ne 0) { %s exec -it %s powershell.exe; if ($LASTEXITCODE -ne 0) { %s exec -it %s cmd.exe } }"`,
				rt, psName, rt, psName, rt, psName,
			)
		}
		q := shellQuoteArg(item.Name)
		switch rt {
		case "incus", "lxc":
			return fmt.Sprintf("%s%s exec %s -- /bin/sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'", sudoPfx, rt, q)
		default:
			return fmt.Sprintf(
				"%s%s exec -it %s /bin/sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi' || %s%s exec -it %s powershell.exe || %s%s exec -it %s cmd.exe",
				sudoPfx, rt, q, sudoPfx, rt, q, sudoPfx, rt, q,
			)
		}
	}

	switch item.Runtime {
	case "hyperv":
		psName := "'" + strings.ReplaceAll(item.Name, "'", "''") + "'"
		return fmt.Sprintf(`powershell -NoProfile -NoExit -Command "Enter-PSSession -VMName %s"`, psName)
	case "qm":
		return fmt.Sprintf(`PATH="$PATH:/usr/sbin:/sbin" %sqm terminal %s`, sudoPfx, shellQuoteArg(item.ID))
	case "pct":
		return fmt.Sprintf(`PATH="$PATH:/usr/sbin:/sbin" %spct enter %s`, sudoPfx, shellQuoteArg(item.ID))
	default:
		return fmt.Sprintf("%svirsh -c qemu:///system console %s", sudoPfx, shellQuoteArg(item.Name))
	}
}

func (a *AppState) OpenWorkloadInteractiveTerminal(srcTab *TabSession, item ServerWorkloadItem) *TabSession {
	if srcTab == nil {
		return nil
	}
	if item.Kind == WorkloadVM && (item.Runtime == "virsh" || item.Runtime == "libvirt") && item.SocketPath != "" {
		return a.OpenKVMDirectVMView("", srcTab, item.Name, "console")
	}
	targetOS := PeekTabTargetOS(srcTab)
	useSudo := srcTab.OpsState != nil && srcTab.OpsState.UseSudo.Peek()
	execCmd := BuildWorkloadInteractiveShellCommand(item, targetOS, useSudo)

	tabTitle := "CTR · " + item.Name
	if item.Kind != WorkloadContainer {
		tabTitle = "VM · " + item.Name
	}

	// Direct SSH PTY channel execution (`remote_command`, `inject_osc=false`) — zero host shell prompt echo or OSC hook syntax errors!
	if !srcTab.IsLocalTerm && ExtractURIScheme(srcTab.RawURI) == "ssh" {
		if u, err := url.Parse(srcTab.RawURI); err == nil {
			q := u.Query()
			q.Set("remote_command", execCmd)
			q.Set("inject_osc", "false")
			u.RawQuery = q.Encode()
			return a.OpenProtocolSessionAsync(tabTitle, u.String(), "#8b5cf6", ViewModeVT, nil, nil)
		}
	}

	// Local Shell tab fallback (no POSIX `exec` builtin on Windows ConPTY!)
	if srcTab.IsLocalTerm {
		nt := a.OpenLocalShellTab(tabTitle, "#8b5cf6")
		if nt != nil && nt.Term != nil {
			pasteCmd := "exec " + execCmd + "\n"
			if targetOS == "windows" || runtime.GOOS == "windows" {
				pasteCmd = execCmd + "\r\n"
			}
			tabCtx := nt.LifecycleContext()
			a.SafeGo("workload-local-paste", func(appCtx context.Context) {
				tmr := time.NewTimer(140 * time.Millisecond)
				defer tmr.Stop()
				select {
				case <-appCtx.Done():
					return
				case <-tabCtx.Done():
					return
				case <-tmr.C:
				}
				a.PostUI(func() {
					if !nt.userClosing.Load() && nt.Term != nil {
						nt.Term.Paste(pasteCmd)
					}
				})
			})
		}
		return nt
	}

	newTab := a.CloneTabToCurrentTarget(srcTab)
	if newTab == nil {
		return nil
	}
	newTab.Title.Set(tabTitle)
	return newTab
}

func serverWorkloadSlicesEqual(a, b []ServerWorkloadItem) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RefreshOpsActiveSubTabSilent refreshes only the currently selected Ops Manager category silently
// so visible Containers, KVM/PVE-SSH VMs, Systemd, K8s, Tmux, or Cron views stay live without full-host probe storms.
func (a *AppState) RefreshOpsActiveSubTabSilent(tab *TabSession) {
	if a == nil || tab == nil || !tab.CapabilitiesPeek().AllowOpsManager {
		return
	}
	if tab.OpsState == nil {
		return
	}
	ops := tab.OpsState
	if ops.Probing.Peek() || ops.PermDenied.Peek() != nil {
		return
	}
	if !tab.IsLocalTerm && tab.Session() == nil && a.OpsExecHook == nil {
		return
	}
	sub := SanitizeOpsSubTabForOS(ops.SubTab.Peek(), ResolveTabTargetOS(tab))
	switch sub {
	case "containers", "vms":
		a.refreshServerWorkloadsInternal(tab, true)
	case "systemd":
		a.RefreshTabSystemdUnits(tab)
	case "k8s":
		a.RefreshTabK8sPods(tab)
	case "tmux":
		a.RefreshTabTmuxSessions(tab)
	case "cron":
		a.RefreshTabCrontabs(tab)
	case "win_services":
		a.RefreshTabWindowsServices(tab)
	case "win_tasks":
		a.RefreshTabWindowsTasks(tab)
	case "wsl":
		a.RefreshTabWSLDistros(tab)
	case "launchd":
		a.RefreshTabLaunchdServices(tab)
	}
}

// renderContainersAndVMsPanelBody renders the Multi-Runtime Container (Docker/Podman/nerdctl/crictl/Incus/LXC) & VM Manager.
func renderContainersAndVMsPanelBody(app *AppState) {
	MountAdaptiveAutoRefresh(nil, 6*time.Second, 2*time.Second, func() bool {
		if !app.IsPanelCurrentlyVisiblePeek(PanelContainers) || app.HasBlockingModalOpenPeek() {
			return false
		}
		tab := app.ResolveOpsTargetTabPeek()
		if tab == nil || tab.OpsState == nil || tab.OpsState.AutoRefresh == nil {
			return false
		}
		return tab.OpsState.AutoRefresh.Peek()
	}, func() {
		if tab := app.ResolveOpsTargetTabPeek(); tab != nil {
			app.RefreshOpsActiveSubTabSilent(tab)
		}
	})
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		_ = app.ActiveTabID.Get()
		tab := app.ResolveOpsTargetTab()
		if tab == nil || !tab.Capabilities().AllowOpsManager {
			return
		}
		if tab.OpsState == nil {
			tab.OpsState = NewOpsManagerState()
		}
		ops := tab.OpsState

		app.EnsureTabTargetOSDetected(tab)
		if ops.LastUpdated.Peek() == "" && !ops.Probing.Peek() && (tab.IsLocalTerm || tab.Session() != nil || app.OpsExecHook != nil) {
			app.RefreshServerWorkloads(tab)
		}
		if app.OpsExecHook == nil && app.OpsDialUnixHook == nil && (tab.IsLocalTerm || tab.Session() != nil) {
			app.EnsureOpsSecondaryCountsWarmed(tab)
		}

		if ops.ToolbarExpanded == nil {
			ops.ToolbarExpanded = ui.NewSignal(false)
		}
		type workloadCounts struct {
			ctrTotal, ctrRunning int
			vmTotal, vmRunning   int
		}
		countsMemo := ui.NewMemoFunc(func() workloadCounts {
			var c workloadCounts
			for _, it := range ops.Items.Get() {
				if it.Kind == WorkloadContainer {
					c.ctrTotal++
					if it.Running {
						c.ctrRunning++
					}
				} else {
					c.vmTotal++
					if it.Running {
						c.vmRunning++
					}
				}
			}
			return c
		}, nil)

		ui.Column().
			OnFileDrop(func(files []string) {
				if len(files) == 0 {
					return
				}
				app.OpenContainerTarOrActionModal(tab, "import", ServerWorkloadItem{})
				ops.TarLocalPath.Set(files[0])
			}).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Row 1: OS-Aware 2x3 Sub-Tab Switcher + Target Runtime Environment Badge
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				targetOS := ResolveTabTargetOS(tab)
				wc := countsMemo.Get()
				ctrCnt, vmCnt := wc.ctrTotal, wc.vmTotal
				rawSub := ops.SubTab.Get()
				sub := SanitizeOpsSubTabForOS(rawSub, targetOS)
				if sub != rawSub {
					app.PostUI(func() { ops.SubTab.Set(sub) })
				}
				ep := ops.Endpoint.Get()
				rtBadge := ops.ContainerRuntime.Get()
				if sub == "vms" {
					rtBadge = ops.VMRuntime.Get()
				} else if ep.Kind != "" {
					rtBadge = strings.ToUpper(string(ep.Kind))
					if ep.ViaSocket && targetOS != "windows" {
						rtBadge += "·SOCK"
					}
					if ops.UseSudo.Get() && targetOS != "windows" {
						rtBadge += "·SUDO"
					}
				}
				envBadge := strings.ToUpper(targetOS)
				if envBadge == "DARWIN" {
					envBadge = "MACOS"
				}
				if rtBadge != "" {
					rtBadge = envBadge + " · " + rtBadge
				} else {
					rtBadge = envBadge
				}

				type opsCatSpec struct {
					id    string
					label string
					tip   string
					onSel func()
				}
				var cats []opsCatSpec
				switch targetOS {
				case "windows":
					cats = []opsCatSpec{
						{
							id:    "containers",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_containers"), ctrCnt),
							tip:   "Docker Desktop / Podman for Windows",
							onSel: func() { ops.SubTab.Set("containers") },
						},
						{
							id:    "vms",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_vms"), vmCnt),
							tip:   "Hyper-V (Get-VM) & VirtualBox",
							onSel: func() { ops.SubTab.Set("vms") },
						},
						{
							id:    "win_services",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_win_services"), len(ops.WinServices.Get())),
							tip:   "Windows NT Services (Get-Service)",
							onSel: func() {
								ops.SubTab.Set("win_services")
								if len(ops.WinServices.Peek()) == 0 {
									app.RefreshTabWindowsServices(tab)
								}
							},
						},
						{
							id:    "k8s",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_k8s"), len(ops.K8sPods.Get())),
							tip:   "Kubernetes Pods (kubectl)",
							onSel: func() {
								ops.SubTab.Set("k8s")
								if len(ops.K8sPods.Peek()) == 0 {
									app.RefreshTabK8sPods(tab)
								}
							},
						},
						{
							id:    "wsl",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_wsl"), len(ops.WSLDistros.Get())),
							tip:   "Windows Subsystem for Linux (wsl.exe -l -v)",
							onSel: func() {
								ops.SubTab.Set("wsl")
								if len(ops.WSLDistros.Peek()) == 0 {
									app.RefreshTabWSLDistros(tab)
								}
							},
						},
						{
							id:    "win_tasks",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_win_tasks"), len(ops.WinTasks.Get())),
							tip:   "Windows Task Scheduler (Get-ScheduledTask)",
							onSel: func() {
								ops.SubTab.Set("win_tasks")
								if len(ops.WinTasks.Peek()) == 0 {
									app.RefreshTabWindowsTasks(tab)
								}
							},
						},
					}
				case "darwin":
					cats = []opsCatSpec{
						{
							id:    "containers",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_containers"), ctrCnt),
							tip:   app.TP("ops.tab_containers"),
							onSel: func() { ops.SubTab.Set("containers") },
						},
						{
							id:    "vms",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_vms"), vmCnt),
							tip:   app.TP("ops.tab_vms"),
							onSel: func() { ops.SubTab.Set("vms") },
						},
						{
							id:    "launchd",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_launchd"), len(ops.LaunchdServices.Get())),
							tip:   "macOS launchctl daemons & agents",
							onSel: func() {
								ops.SubTab.Set("launchd")
								if len(ops.LaunchdServices.Peek()) == 0 {
									app.RefreshTabLaunchdServices(tab)
								}
							},
						},
						{
							id:    "k8s",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_k8s"), len(ops.K8sPods.Get())),
							tip:   "kubectl get pods",
							onSel: func() {
								ops.SubTab.Set("k8s")
								if len(ops.K8sPods.Peek()) == 0 {
									app.RefreshTabK8sPods(tab)
								}
							},
						},
						{
							id:    "tmux",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_tmux"), len(ops.TmuxSessions.Get())),
							tip:   "tmux persistent sessions",
							onSel: func() {
								ops.SubTab.Set("tmux")
								if len(ops.TmuxSessions.Peek()) == 0 {
									app.RefreshTabTmuxSessions(tab)
								}
							},
						},
						{
							id:    "cron",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_cron"), len(ops.CronJobs.Get())),
							tip:   "crontab scheduled jobs",
							onSel: func() {
								ops.SubTab.Set("cron")
								if len(ops.CronJobs.Peek()) == 0 {
									app.RefreshTabCrontabs(tab)
								}
							},
						},
					}
				default:
					cats = []opsCatSpec{
						{
							id:    "containers",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_containers"), ctrCnt),
							tip:   app.TP("ops.tab_containers"),
							onSel: func() { ops.SubTab.Set("containers") },
						},
						{
							id:    "vms",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_vms"), vmCnt),
							tip:   app.TP("ops.tab_vms"),
							onSel: func() { ops.SubTab.Set("vms") },
						},
						{
							id:    "systemd",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_systemd"), len(ops.SystemdUnits.Get())),
							tip:   "systemctl services & timers",
							onSel: func() {
								ops.SubTab.Set("systemd")
								if len(ops.SystemdUnits.Peek()) == 0 {
									app.RefreshTabSystemdUnits(tab)
								}
							},
						},
						{
							id:    "k8s",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_k8s"), len(ops.K8sPods.Get())),
							tip:   "kubectl get pods",
							onSel: func() {
								ops.SubTab.Set("k8s")
								if len(ops.K8sPods.Peek()) == 0 {
									app.RefreshTabK8sPods(tab)
								}
							},
						},
						{
							id:    "tmux",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_tmux"), len(ops.TmuxSessions.Get())),
							tip:   "tmux persistent sessions",
							onSel: func() {
								ops.SubTab.Set("tmux")
								if len(ops.TmuxSessions.Peek()) == 0 {
									app.RefreshTabTmuxSessions(tab)
								}
							},
						},
						{
							id:    "cron",
							label: fmt.Sprintf("%s (%d)", app.T("ops.tab_cron"), len(ops.CronJobs.Get())),
							tip:   "crontab scheduled jobs",
							onSel: func() {
								ops.SubTab.Set("cron")
								if len(ops.CronJobs.Peek()) == 0 {
									app.RefreshTabCrontabs(tab)
								}
							},
						},
					}
				}

				renderCatCell := func(c opsCatSpec) {
					active := sub == c.id
					bg := s.Palette.Background
					bdr := s.Palette.Border
					fg := s.Palette.TextMuted
					weight := s.Medium
					if active {
						bg = s.Palette.SurfaceHover
						bdr = s.Palette.Accent
						fg = s.Palette.Accent
						weight = s.Semibold
					}
					ui.ButtonBase().
						Label(c.label).
						Tooltip(c.tip).
						OnClick(c.onSel).
						Style(
							s.Grow(1),
							s.Basis(0),
							s.MinWidth(0),
							s.Height(24),
							s.Padding(0, 5),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.Background(bg),
							s.BorderWidth(1),
							s.BorderColor(bdr),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(c.label).Style(
								s.FontSize(10.5),
								s.FontWeight(weight),
								s.TextColor(fg),
								s.SingleLine(true),
							)
						})
				}

				// Zero-Overflow 2x3 Equal-Width Category Switcher Grid
				ui.Column().Style(s.Width(s.Fill), s.Padding(5, 6, 4, 6), s.Gap(3)).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.MinWidth(0)).Children(func() {
						for i := 0; i < 3; i++ {
							renderCatCell(cats[i])
						}
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.MinWidth(0)).Children(func() {
						for i := 3; i < 6; i++ {
							renderCatCell(cats[i])
						}
					})
					if sub == "vms" {
						ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6), s.Padding(2, 0, 0, 0)).Children(func() {
							if rtBadge != "" {
								ui.Text(strings.ToUpper(rtBadge)).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.FontWeight(s.Bold),
									s.TextColor(s.Palette.Accent),
									s.SingleLine(true),
								)
							} else {
								ui.Spacer()
							}
							isPVEHost := strings.EqualFold(rtBadge, "pve") || strings.EqualFold(rtBadge, "qm") || strings.EqualFold(rtBadge, "pct") || (tab != nil && tab.DetectedPVEVersion != nil && strings.TrimSpace(tab.DetectedPVEVersion.Get()) != "")
							if isPVEHost && app.HasFeature(FeatPVE) {
								GhostPillButton(app.T("pve.welcome_pill"), app.TP("pve.menu_studio"), true, func() {
									app.OpenPVEWorkbenchTab("", tab)
								})
							} else {
								GhostPillButton(app.T("kvm.open_studio_btn"), app.TP("kvm.menu_studio"), true, func() {
									app.OpenKVMWorkbenchTab("", tab, "")
								})
							}
						})
					} else if sub != "containers" && rtBadge != "" {
						ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.End), s.Padding(1, 0, 0, 0)).Children(func() {
							ui.Text(strings.ToUpper(rtBadge)).Style(
								s.Font("monospace"),
								s.FontSize(9.5),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.SingleLine(true),
							)
						})
					}
				})
			})

			opsToolbarExpanded := ops.ToolbarExpanded

			// Collapsible Runtime & Unix Socket Drawer (collapsed by default; toggled via '...' or runtime pill)
			ui.Show(func() bool { return ops.SubTab.Get() == "containers" && opsToolbarExpanded.Get() }, func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(0, 6, 5, 6), s.Gap(4)).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Gap(5), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						ui.Dynamic(func() {
							winTarget := ResolveTabTargetOS(tab) == "windows"
							rtOpts := []string{"auto", "docker", "podman", "nerdctl", "crictl", "incus", "lxc"}
							if winTarget {
								rtOpts = []string{"auto", "docker", "podman", "nerdctl"}
							}
							ui.Row().Style(s.Gap(5), s.Align(s.Center), s.MinWidth(0)).Children(func() {
								ui.Select(ops.PreferredRuntime, rtOpts).OnChange(func() {
									if !IsTabWindowsTarget(tab) {
										switch ops.PreferredRuntime.Peek() {
										case "docker":
											if ops.SocketPath.Peek() == "" {
												ops.SocketPath.Set("/var/run/docker.sock")
											}
										case "podman":
											if ops.SocketPath.Peek() == "" {
												ops.SocketPath.Set("/run/podman/podman.sock")
											}
										}
									}
									app.RefreshServerWorkloads(tab)
								}).Style(s.Width(88), s.MinWidth(0))

								ui.Dynamic(func() {
									rtBadge := ops.ContainerRuntime.Get()
									if rtBadge != "" {
										ui.Text(strings.ToUpper(rtBadge)).Style(
											s.Font("monospace"),
											s.FontSize(9.5),
											s.FontWeight(s.Bold),
											s.Padding(2, 6),
											s.Radius(3),
											s.Background(s.Palette.Background),
											s.BorderWidth(1),
											s.BorderColor(s.Palette.Border),
											s.TextColor(s.Palette.Accent),
											s.SingleLine(true),
										)
									}
								})
							})
						})

						ui.Row().Style(s.Gap(3), s.Align(s.Center), s.Shrink(0)).Children(func() {
							GhostPillButton(
								app.T("ops.btn_import_tar"),
								app.TP("ops.tar_import_title"),
								false,
								func() { app.OpenContainerTarOrActionModal(tab, "import", ServerWorkloadItem{}) },
							)
							GhostIconButton(IconRefresh, app.TP("insp.refresh_btn"), false, func() {
								app.RefreshServerWorkloads(tab)
							})
						})
					})

					ui.Show(func() bool { return ResolveTabTargetOS(tab) != "windows" }, func() {
						ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Align(s.Center)).Children(func() {
							ui.TextInput(ops.SocketPath).
								Placeholder(app.TP("ops.sock_auto_ph")).
								OnSubmit(func() { app.RefreshServerWorkloads(tab) }).
								Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0))
							GhostIconButton(IconFolder, app.TP("picker.browse_file"), false, func() {
								app.OpenVisualFilePicker(PickerOpenFile, "Unix Socket (.sock)", "/var/run", []string{".sock"}, func(chosen string) {
									ops.SocketPath.Set(chosen)
									app.RefreshServerWorkloads(tab)
								})
							})
							GhostPillButton(app.T("ops.connect_sock"), app.TP("insp.refresh_btn"), false, func() {
								app.RefreshServerWorkloads(tab)
							})
						})
					})
				})
			})

			// Inline Sudo / Privilege Escalation Prompt Banner (automatically shown when Unix Socket or qemu:///system hits EACCES!)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				pe := ops.PermDenied.Get()
				curSub := ops.SubTab.Get()
				if pe == nil || ResolveTabTargetOS(tab) == "windows" {
					return
				}
				if pe.Runtime == "virsh" && curSub != "vms" {
					return
				}
				sockLabel := pe.SocketPath
				if sockLabel == "" {
					sockLabel = "/var/run/docker.sock"
				}
				dispURI := sockLabel
				if !strings.Contains(dispURI, "://") {
					dispURI = "unix://" + dispURI
				}
				ui.Column().Style(
					s.Width(s.Fill),
					s.Margin(0, 6, 5, 6),
					s.Padding(7, 9),
					s.Gap(5),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1.5),
					s.BorderColor(s.Palette.Warning),
				).Children(func() {
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning))
						ui.Text(app.T("ops.perm_title")).Style(
							s.FontSize(11.5),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Warning),
							s.SingleLine(true),
						)
					})
					ui.Text(dispURI).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					ui.Text(app.T("ops.perm_desc")).Style(
						s.FontSize(10.5),
						s.TextColor(s.Palette.TextMuted),
					)
					ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ui.PrimaryButton(app.T("sudo.btn_open_modal")).OnClick(func() {
							app.RequestPrivilegeModal(tab, dispURI, pe.Detail, func(cred EscalationCredential) {
								if app.SudoUI != nil && app.SudoUI.RememberSession.Peek() {
									app.SetCachedSessionEscalation(tab, cred)
								}
								app.EscalateOpsWithSudo(tab, cred.Password)
							})
						})
						if pe.SuggestedGroupCmd != "" {
							GhostPillButton(app.T("ops.btn_copy_usermod"), pe.SuggestedGroupCmd, false, func() {
								if c := ui.Current(); c != nil {
									c.Clipboard().SetText(pe.SuggestedGroupCmd)
								}
								app.StatusBanner.Set("Copied: " + pe.SuggestedGroupCmd)
							})
						}
					})
				})
			})

			ui.Show(func() bool { return ops.SubTab.Get() == "k8s" }, func() {
				ui.Row().Style(s.Padding(0, 6, 4, 6), s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(ops.K8sNamespace).Placeholder(app.TP("ops.k8s_ns_ph")).OnSubmit(func() { app.RefreshTabK8sPods(tab) }).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
					GhostPillButton(app.T("ui.refresh"), "kubectl get pods", false, func() { app.RefreshTabK8sPods(tab) })
				})
			})

			// Unified Search Row + "..." Overflow Menu + Collapsible State/Sort Drawer
			ui.Column().Style(s.Padding(0, 6, 4, 6), s.Gap(4), s.Width(s.Fill)).Children(func() {
				ErgonomicSearchInput(
					app,
					ops.Filter,
					func() string { return app.T("ops.filter_ph") },
					nil,
					func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							rtBadge := strings.ToUpper(strings.TrimSpace(ops.ContainerRuntime.Get()))
							if rtBadge == "" {
								rtBadge = strings.ToUpper(ops.PreferredRuntime.Get())
							}
							if ops.SubTab.Get() == "containers" && rtBadge != "" {
								GhostPillButton(rtBadge, app.TP("ops.toggle_runtime_cfg"), opsToolbarExpanded.Get(), func() {
									opsToolbarExpanded.Update(func(v bool) bool { return !v })
								})
							}
						})
						ui.ButtonBase().
							Label("Ops More Menu").
							Tooltip(app.TP("ui.more_actions")).
							PopoverMenuButton(func(m *ui.Menu) {
								m.Item(app.TP("ops.toggle_runtime_cfg")).Checked(opsToolbarExpanded.Peek()).OnClick(func() {
									opsToolbarExpanded.Update(func(v bool) bool { return !v })
								})
								m.Separator()
								stCur := ops.StateFilter.Peek()
								m.Item(app.TP("ops.state_all")).Checked(stCur == "all").OnClick(func() { ops.StateFilter.Set("all") })
								m.Item(app.TP("ops.state_running")).Checked(stCur == "active").OnClick(func() { ops.StateFilter.Set("active") })
								m.Item(app.TP("ops.state_stopped")).Checked(stCur == "attention").OnClick(func() { ops.StateFilter.Set("attention") })
								if ops.SortAlpha != nil {
									m.Item(app.TP("ops.sort_az")).Checked(ops.SortAlpha.Peek()).OnClick(func() {
										ops.SortAlpha.Update(func(v bool) bool { return !v })
									})
								}
								if ops.SubTab.Peek() == "containers" {
									m.Separator()
									m.Item(app.TP("ops.btn_import_tar")).OnClick(func() {
										app.OpenContainerTarOrActionModal(tab, "import", ServerWorkloadItem{})
									})
								}
								m.Separator()
								if ops.AutoRefresh != nil {
									m.Item(app.TP("virt.auto_refresh")).Checked(ops.AutoRefresh.Peek()).OnClick(func() {
										next := !ops.AutoRefresh.Peek()
										ops.AutoRefresh.Set(next)
										if next {
											app.RefreshOpsActiveSubTabSilent(tab)
										}
									})
								}
								m.Item(app.TP("insp.refresh_btn")).OnClick(func() {
									app.RefreshServerWorkloads(tab)
								})
							}).
							Style(
								s.Width(22),
								s.Height(22),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Radius(4),
								s.TextColor(s.Palette.TextMuted),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
								s.Cursor(s.CursorPointer),
								s.Shrink(0),
							).
							Children(func() {
								ui.Icon(IconMoreDots).Style(s.Width(13), s.Height(13))
							})
					},
				)

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					sub := ops.SubTab.Get()
					if sub == "containers" && !opsToolbarExpanded.Get() && ops.StateFilter.Get() == "all" {
						return
					}
					if sub == "tmux" || sub == "cron" {
						return
					}
					stMode := ops.StateFilter.Get()
					var allCnt, actCnt, attCnt int
					actKey := "ops.state_running"
					attKey := "ops.state_stopped"

					switch sub {
					case "win_services":
						svcs := ops.WinServices.Get()
						allCnt = len(svcs)
						for _, sv := range svcs {
							if strings.EqualFold(sv.Status, "Running") {
								actCnt++
							} else {
								attCnt++
							}
						}
					case "win_tasks":
						tks := ops.WinTasks.Get()
						showSys := ops.ShowSystemTasks != nil && ops.ShowSystemTasks.Get()
						nonSysCnt := 0
						for _, tk := range tks {
							if !tk.IsSystemBuiltin() || strings.EqualFold(tk.State, "Running") {
								nonSysCnt++
							}
						}
						if nonSysCnt == 0 {
							showSys = true
						}
						for _, tk := range tks {
							if !showSys && tk.IsSystemBuiltin() && !strings.EqualFold(tk.State, "Running") {
								continue
							}
							allCnt++
							if strings.EqualFold(tk.State, "Disabled") {
								attCnt++
							} else {
								actCnt++
							}
						}
					case "wsl":
						ds := ops.WSLDistros.Get()
						allCnt = len(ds)
						for _, d := range ds {
							if strings.EqualFold(d.State, "Running") {
								actCnt++
							} else {
								attCnt++
							}
						}
					case "launchd":
						actKey = "ops.state_active"
						attKey = "ops.state_failed"
						lsvcs := ops.LaunchdServices.Get()
						allCnt = len(lsvcs)
						for _, sv := range lsvcs {
							if sv.Running {
								actCnt++
							} else if sv.Failed {
								attCnt++
							}
						}
					case "systemd":
						actKey = "ops.state_active"
						attKey = "ops.state_failed"
						units := ops.SystemdUnits.Get()
						allCnt = len(units)
						for _, u := range units {
							if u.ActiveState == "active" {
								actCnt++
							} else if u.ActiveState == "failed" {
								attCnt++
							}
						}
					case "k8s":
						actKey = "ops.state_running"
						attKey = "ops.state_abnormal"
						pods := ops.K8sPods.Get()
						allCnt = len(pods)
						for _, p := range pods {
							if strings.EqualFold(p.Status, "Running") || strings.EqualFold(p.Status, "Completed") {
								actCnt++
							} else {
								attCnt++
							}
						}
					case "vms":
						wc := countsMemo.Get()
						allCnt = wc.vmTotal
						actCnt = wc.vmRunning
						attCnt = wc.vmTotal - wc.vmRunning
					default:
						wc := countsMemo.Get()
						allCnt = wc.ctrTotal
						actCnt = wc.ctrRunning
						attCnt = wc.ctrTotal - wc.ctrRunning
					}

					sortAZ := ops.SortAlpha != nil && ops.SortAlpha.Get()
					ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Align(s.Center), s.Wrap(true)).Children(func() {
						GhostPillButton(fmt.Sprintf("%s (%d)", app.T("ops.state_all"), allCnt), app.TP("ops.state_all"), stMode == "all", func() {
							ops.StateFilter.Set("all")
						})
						GhostPillButton(fmt.Sprintf("%s (%d)", app.T(actKey), actCnt), app.TP(actKey), stMode == "active", func() {
							ops.StateFilter.Set("active")
						})
						GhostPillButton(fmt.Sprintf("%s (%d)", app.T(attKey), attCnt), app.TP(attKey), stMode == "attention", func() {
							ops.StateFilter.Set("attention")
						})
						GhostPillButton(app.T("ops.sort_az"), app.TP("ops.sort_az_tip"), sortAZ, func() {
							if ops.SortAlpha != nil {
								ops.SortAlpha.Update(func(v bool) bool { return !v })
							}
						})
						if sub == "win_tasks" && ops.ShowSystemTasks != nil {
							sysOn := ops.ShowSystemTasks.Get()
							GhostPillButton(app.T("ops.show_sys_tasks"), app.TP("ops.show_sys_tasks_tip"), sysOn, func() {
								ops.ShowSystemTasks.Update(func(v bool) bool { return !v })
							})
						}

					})
				})
			})

			// Bounded Viewport Host for O(1) GPU-Virtualized Lists (NEVER wrap ui.List in ui.ScrollView!)
			ui.Column().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					sub := SanitizeOpsSubTabForOS(ops.SubTab.Get(), ResolveTabTargetOS(tab))
					switch sub {
					case "win_services":
						renderOpsWindowsServicesVirtualized(app, tab, ops)
						return
					case "win_tasks":
						renderOpsWindowsTasksVirtualized(app, tab, ops)
						return
					case "wsl":
						renderOpsWSLDistrosVirtualized(app, tab, ops)
						return
					case "launchd":
						renderOpsLaunchdVirtualized(app, tab, ops)
						return
					case "systemd":
						renderOpsSystemdUnitsVirtualized(app, tab, ops)
						return
					}
					if sub == "k8s" {
						renderOpsK8sPodsVirtualized(app, tab, ops)
						return
					}
					if sub == "tmux" {
						ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.PaddingRight(10)).Children(func() {
							renderOpsTmuxList(app, tab, ops)
						})
						return
					}
					if sub == "cron" {
						ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.PaddingRight(10)).Children(func() {
							renderOpsCrontabList(app, tab, ops)
						})
						return
					}

					wantKind := WorkloadContainer
					if sub == "vms" {
						wantKind = WorkloadVM
					}
					filteredMemo := ui.NewMemoFunc(func() []ServerWorkloadItem {
						q := strings.ToLower(strings.TrimSpace(ops.Filter.Get()))
						stMode := ops.StateFilter.Get()
						all := ops.Items.Get()
						out := make([]ServerWorkloadItem, 0, len(all))
						seenKeys := make(map[string]int, len(all))
						for _, it := range all {
							if it.Kind != wantKind {
								continue
							}
							if stMode == "active" && !it.Running {
								continue
							}
							if stMode == "attention" && it.Running {
								continue
							}
							if q != "" &&
								!ContainsFoldFast(it.Name, q) &&
								!ContainsFoldFast(it.ImageOrSpec, q) &&
								!ContainsFoldFast(it.Runtime, q) &&
								!ContainsFoldFast(it.PodName, q) &&
								!ContainsFoldFast(it.Ports, q) &&
								!ContainsFoldFast(it.State, q) {
								continue
							}
							baseKey := workloadRowKey(it)
							if cnt := seenKeys[baseKey]; cnt > 0 {
								it.ID = it.ID + "#" + strconv.Itoa(cnt)
							}
							seenKeys[baseKey]++
							out = append(out, it)
						}
						return out
					}, nil)

					ui.Show(func() bool { return len(filteredMemo.Get()) == 0 }, func() {
						ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
							emptyKey := "ops.no_containers"
							if wantKind == WorkloadVM {
								emptyKey = "ops.no_vms"
							}
							ui.Text(app.T(emptyKey)).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Justify(s.Center)).Children(func() {
								GhostPillButton(app.T("ui.refresh"), app.TP("ui.refresh"), true, func() {
									app.RefreshServerWorkloads(tab)
								})
								if wantKind == WorkloadVM {
									GhostPillButton(app.T("kvm.open_studio_btn"), app.TP("kvm.menu_studio"), true, func() {
										app.OpenKVMWorkbenchTab("", tab, "")
									})
								}
							})
						})
					})

					ui.Show(func() bool { return len(filteredMemo.Get()) > 0 }, func() {
						ui.List(filteredMemo, workloadRowKey, func(item ServerWorkloadItem, _ ui.ListRow) {
							renderWorkloadCard(app, tab, item)
						}).
							EstimatedRowHeight(84).
							Overscan(4).
							RowLabel(func(item ServerWorkloadItem) string { return item.Name }).
							KeepOffset(true).
							Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(2, 10, 8, 6), s.Gap(5))
					})
				})
			})

		})
	})
}

func populateContainerExtendedMenu(m *ui.Menu, app *AppState, tab *TabSession, item ServerWorkloadItem) {
	if item.Kind != WorkloadContainer {
		return
	}
	m.Item(app.TP("ops.act_inspect")).OnClick(func() {
		app.InspectWorkloadContainer(tab, item)
	})
	m.Item(app.TP("ops.act_stats")).OnClick(func() {
		app.FetchWorkloadStats(tab, item)
	})
	// Cross-Feature Linkage: 1-Click SSH Local Port Tunnel (-L) for exposed container services
	if tab != nil && ExtractURIScheme(tab.RawURI) == "ssh" {
		if remoteTarget, localPort := inferContainerForwardPort(item); remoteTarget != "" && localPort > 0 {
			m.Item(app.TP("ops.forward_port_ssh") + fmt.Sprintf(" (127.0.0.1:%d → %s)", localPort, remoteTarget)).OnClick(func() {
				bind := fmt.Sprintf("127.0.0.1:%d", localPort)
				app.StartAndTrackTabPortForwardAsync(tab, protocol.ForwardLocal, bind, remoteTarget, func(_ *protocol.PortForwardRule, err error) {
					if err == nil {
						app.RevealPanel(PanelTunnels)
						app.StatusBanner.Set("SSH -L " + bind + " → " + remoteTarget)
					} else {
						app.StatusBanner.Set("Port forward failed: " + err.Error())
					}
				})
			})
		}
	}
	m.Separator()
	if item.Paused {
		m.Item(app.TP("ops.act_unpause")).OnClick(func() {
			app.RunWorkloadLifecycleAction(tab, item, "unpause")
		})
	} else if item.Running {
		m.Item(app.TP("ops.act_pause")).OnClick(func() {
			app.RunWorkloadLifecycleAction(tab, item, "pause")
		})
		m.Item(app.TP("ops.act_kill")).OnClick(func() {
			app.RunWorkloadLifecycleAction(tab, item, "kill")
		})
	}
	m.Item(app.TP("ops.btn_export_tar")).OnClick(func() {
		app.OpenContainerTarOrActionModal(tab, "export", item)
	})
	m.Item(app.TP("ops.act_commit")).OnClick(func() {
		app.OpenContainerTarOrActionModal(tab, "commit", item)
	})
	m.Item(app.TP("ops.act_rename")).OnClick(func() {
		app.OpenContainerTarOrActionModal(tab, "rename", item)
	})
	m.Separator()
	m.Item(app.TP("ops.act_remove")).Danger().OnClick(func() {
		app.RunWorkloadLifecycleAction(tab, item, "remove")
	})
	m.Item(app.TP("ops.act_force_remove")).Danger().OnClick(func() {
		app.RunWorkloadLifecycleAction(tab, item, "force_remove")
	})
}

func workloadRowKey(item ServerWorkloadItem) string {
	return string(item.Kind) + ":" + item.Runtime + ":" + item.ID + ":" + item.Name
}

func renderWorkloadCard(app *AppState, tab *TabSession, item ServerWorkloadItem) {
	dotHex := "#6b7280"
	stateCol := s.Palette.TextMuted
	if item.Paused || strings.Contains(item.State, "pause") {
		dotHex = "#f59e0b"
		stateCol = s.Palette.Warning
	} else if item.Running {
		dotHex = "#10b981"
		stateCol = s.Palette.Success
	}

	focusMemo := ui.NewMemoFunc(func() uint8 {
		if tab == nil || tab.OpsState == nil || tab.OpsState.LogTitle == nil {
			return 0
		}
		activeLogTitle := tab.OpsState.LogTitle.Get()
		if activeLogTitle == "Inspect · "+item.Name {
			return 1
		}
		if activeLogTitle == item.Name || activeLogTitle == "Stats · "+item.Name {
			return 2
		}
		return 0
	}, nil)

	ui.Dynamic(func() {
		fState := focusMemo.Get()
		isInspectFocused := fState == 1
		isLogsFocused := fState == 2
		isCardFocused := fState != 0

		cardBorderCol := s.Palette.Border
		if isCardFocused {
			cardBorderCol = s.Palette.Accent
		}

		ui.Column().
			ContextMenu(func(m *ui.Menu) {
				if item.Kind == WorkloadContainer {
					populateContainerExtendedMenu(m, app, tab, item)
				} else if item.Runtime == "virsh" || item.Runtime == "libvirt" {
					populateKVMVMContextMenu(m, app, nil, nil, "", tab, item.Name, item.Running, item.Paused)
				}
			}).
			Style(
				s.Width(s.Fill),
				s.Padding(6, 8),
				s.Gap(4),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(cardBorderCol),
			).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
				ui.Box().Style(BadgeStyle(dotHex))
				if item.Runtime != "" {
					ui.Text(strings.ToUpper(item.Runtime)).Style(
						s.Font("monospace"),
						s.FontSize(8.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
						s.Shrink(0),
					)
				}
				ui.Text(item.Name).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				if item.PodName != "" {
					ui.Text("Pod:"+item.PodName).Style(
						s.Font("monospace"),
						s.FontSize(9),
						s.TextColor(s.Palette.Warning),
						s.SingleLine(true),
					)
				}
				ui.Text(strings.ToUpper(item.State)).Style(s.Font("monospace"), s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(stateCol), s.Shrink(0))
			})

			subLine := item.ImageOrSpec
			if item.Status != "" && !strings.EqualFold(item.Status, item.State) {
				subLine += " · " + item.Status
			}
			ui.Text(subLine).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))

			if item.Ports != "" {
				ui.Text(item.Ports).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
			}

			// Clean 1-Click Lifecycle, Shell, Export (.tar) & More Actions Row
			rowWrap := item.Kind != WorkloadVM
			ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Align(s.Center), s.Wrap(rowWrap), s.Padding(2, 0, 0, 0)).Children(func() {
				if item.Kind == WorkloadVM {
					isLibvirtVM := item.Runtime == "virsh" || item.Runtime == "libvirt"
					if item.Running {
						RenderUniformVMControlBtn(app.T("ops.btn_console"), app.TP("ops.btn_console")+" ("+item.Name+")", false, true, func() {
							app.OpenWorkloadInteractiveTerminal(tab, item)
						}).Label(app.TP("ops.btn_console") + " " + item.Name)
						if isLibvirtVM {
							RenderUniformVMControlBtn(app.T("kvm.btn_vnc_short"), app.TP("kvm.btn_vnc")+" ("+item.Name+")", false, true, func() {
								app.OpenKVMDirectVMView("", tab, item.Name, "vnc")
							}).Label("VNC " + item.Name)
						}
					}
					if item.Paused {
						RenderUniformVMControlBtn(app.T("ops.act_unpause"), "unpause "+item.Name, false, true, func() {
							app.RunWorkloadLifecycleAction(tab, item, "unpause")
						}).Label("Unpause " + item.Name)
					} else if !item.Running {
						RenderUniformVMControlBtn(app.T("ops.btn_start"), "start "+item.Name, false, true, func() {
							app.RunWorkloadLifecycleAction(tab, item, "start")
						}).Label(app.TP("ops.btn_start") + " " + item.Name)
					}
					if isLibvirtVM {
						RenderUniformVMControlBtn(app.T("kvm.btn_config_short"), app.TP("kvm.btn_config_snap")+" ("+item.Name+")", false, true, func() {
							app.OpenKVMWorkbenchTab("", tab, item.Name)
						}).Label("Config " + item.Name)
					} else if (item.Runtime == "qm" || item.Runtime == "pct") && app.HasFeature(FeatPVE) {
						RenderUniformVMControlBtn(app.T("pve.welcome_pill"), app.TP("pve.menu_studio")+" ("+item.Name+")", false, true, func() {
							app.OpenPVEWorkbenchTab("", tab)
						}).Label("PVE " + item.Name)
					}
					if item.Running && !item.Paused {
						RenderUniformVMControlBtn(app.T("ops.btn_shutdown"), "shutdown "+item.Name, false, true, func() {
							app.RunWorkloadLifecycleAction(tab, item, "shutdown")
						}).Label(app.TP("ops.btn_shutdown") + " " + item.Name)
						RenderUniformVMControlBtn(app.T("ops.btn_restart"), "reboot "+item.Name, false, true, func() {
							app.RunWorkloadLifecycleAction(tab, item, "reboot")
						}).Label(app.TP("ops.btn_restart") + " " + item.Name)
					}
					return
				}

				if item.Running {
					GhostPillButton(app.T("ops.btn_exec"), app.TP("ops.btn_exec")+" ("+item.Name+")", true, func() {
						app.OpenWorkloadInteractiveTerminal(tab, item)
					}).Label(app.TP("ops.btn_exec") + " " + item.Name)
				}
				if item.Kind == WorkloadContainer {
					GhostPillButton(app.T("ops.btn_logs"), app.TP("ops.btn_logs")+" ("+item.Name+")", isLogsFocused, func() {
						app.FetchWorkloadLogs(tab, item)
					}).Label(app.TP("ops.btn_logs") + " " + item.Name)
					GhostPillButton(app.T("ops.btn_inspect_short"), app.TP("ops.act_inspect")+" ("+item.Name+")", isInspectFocused, func() {
						app.InspectWorkloadContainer(tab, item)
					}).Label("Inspect " + item.Name)
				}

				if item.Paused {
					GhostPillButton(app.T("ops.act_unpause"), "unpause "+item.Name, true, func() {
						app.RunWorkloadLifecycleAction(tab, item, "unpause")
					}).Label("Unpause " + item.Name)
				} else if item.Running {
					GhostPillButton(app.T("ops.btn_stop"), "stop "+item.Name, false, func() {
						app.RunWorkloadLifecycleAction(tab, item, "stop")
					}).Label(app.TP("ops.btn_stop") + " " + item.Name)
					GhostPillButton(app.T("ops.btn_restart"), "restart "+item.Name, false, func() {
						app.RunWorkloadLifecycleAction(tab, item, "restart")
					}).Label(app.TP("ops.btn_restart") + " " + item.Name)
				} else {
					GhostPillButton(app.T("ops.btn_start"), "start "+item.Name, true, func() {
						app.RunWorkloadLifecycleAction(tab, item, "start")
					}).Label(app.TP("ops.btn_start") + " " + item.Name)
				}

				if item.Kind == WorkloadContainer {
					GhostPillButton(app.T("ops.btn_export_tar"), app.TP("ops.tar_export_title"), false, func() {
						app.OpenContainerTarOrActionModal(tab, "export", item)
					}).Label("Export " + item.Name)

					ui.ButtonBase().
						Label("More "+item.Name).
						Tooltip(app.TP("ops.act_inspect")+" / "+app.TP("ops.act_stats")).
						PopoverMenuButton(func(m *ui.Menu) {
							populateContainerExtendedMenu(m, app, tab, item)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 6),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(app.T("ops.btn_more")).Style(s.FontSize(10.5))
						})
				}
			})
		})
	})
}

// RenderContainerTarAndActionModal mounts the modal for local .tar container Export/Import, Image Commit, and Container Rename.
func RenderContainerTarAndActionModal(app *AppState) {
	ui.Dynamic(func() {
		tab := app.ResolveOpsTargetTab()
		if tab == nil || tab.OpsState == nil {
			return
		}
		ops := tab.OpsState

		ui.DialogBase(ops.TarModalOpen, func(backdrop, panel ui.Element) {
			backdrop.Style(
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Padding(20),
				s.Background(StudioModalBackdropColor()),
			)
			ApplyResizableStudioPanelStyle(app, panel, "ops.tar_export_title", 520, 0)
			panel.Style(s.Shadow(s.BoxShadow{Y: 16, Blur: 38, Color: s.RGBA(0, 0, 0, 0.4)}))

			runSubmit := func() {
				if ops.TarBusy.Peek() {
					return
				}
				mode := ops.TarModalMode.Peek()
				target := ops.TarTargetItem.Peek()
				switch mode {
				case "export":
					p := ops.TarLocalPath.Peek()
					go func() { _ = app.ExportContainerTarToLocal(tab, target, p) }()
				case "import":
					p := ops.TarLocalPath.Peek()
					impKind := ops.TarImportKind.Peek()
					repo := ops.TarRepoOrName.Peek()
					go func() { _, _ = app.ImportContainerTarFromLocal(tab, p, impKind, repo) }()
				case "commit":
					repo := strings.TrimSpace(ops.TarRepoOrName.Peek())
					if repo == "" {
						return
					}
					ops.TarBusy.Set(true)
					cli := app.NewContainerClientForTab(tab)
					ep := ops.Endpoint.Peek()
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
						defer cancel()
						imgID, err := cli.CommitContainer(ctx, ep, target.toContainerInfo(), repo)
						app.PostUI(func() {
							ops.TarBusy.Set(false)
							if err != nil {
								ops.TarProgressText.Set("Commit failed: " + err.Error())
								return
							}
							ops.TarModalOpen.Set(false)
							app.StatusBanner.Set("Committed " + target.Name + " → " + repo + " (" + imgID + ")")
						})
					}()
				case "rename":
					newName := strings.TrimSpace(ops.TarRepoOrName.Peek())
					if newName == "" {
						return
					}
					ops.TarBusy.Set(true)
					cli := app.NewContainerClientForTab(tab)
					ep := ops.Endpoint.Peek()
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
						defer cancel()
						err := cli.RenameContainer(ctx, ep, target.toContainerInfo(), newName)
						app.PostUI(func() {
							ops.TarBusy.Set(false)
							if err != nil {
								ops.TarProgressText.Set("Rename failed: " + err.Error())
								return
							}
							ops.TarModalOpen.Set(false)
							app.StatusBanner.Set("Renamed " + target.Name + " → " + newName)
							app.RefreshServerWorkloads(tab)
						})
					}()
				}
			}

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string {
						switch ops.TarModalMode.Get() {
						case "import":
							return app.T("ops.tar_import_title")
						case "commit":
							return app.T("ops.tar_commit_title")
						case "rename":
							return app.T("ops.tar_rename_title")
						default:
							return app.T("ops.tar_export_title")
						}
					}).Style(s.FontSize(15), s.FontWeight(s.Semibold))
					RenderStudioHeaderRightControls(app, "ops.tar_export_title", 520, 0, app.TP("conn.close"), func() {
						ops.TarModalOpen.Set(false)
					})
				})

				ui.Show(func() bool {
					m := ops.TarModalMode.Get()
					return m == "export" || m == "import"
				}, func() {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return app.T("ops.tar_local_path") }).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.Dynamic(func() {
							pMode := PickerSaveFile
							hint := ""
							if ops.TarModalMode.Get() == "import" {
								pMode = PickerOpenFile
								hint = app.TP("picker.drop_tar_hint")
							}
							RenderFileDropAndBrowseField(
								app,
								ops.TarLocalPath,
								pMode,
								hint,
								[]string{".tar", ".tar.gz", ".tgz", ".oci.tar"},
								nil,
								nil,
							)
						})
					})
				})

				ui.Show(func() bool { return ops.TarModalMode.Get() == "import" }, func() {
					ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
						ui.Dynamic(func() {
							k := ops.TarImportKind.Get()
							GhostPillButton(app.T("ops.tar_mode_import"), "docker/podman import", k == "import", func() {
								ops.TarImportKind.Set("import")
							})
							GhostPillButton(app.T("ops.tar_mode_load"), "docker/podman load", k == "load", func() {
								ops.TarImportKind.Set("load")
							})
						})
					})
				})

				ui.Show(func() bool {
					m := ops.TarModalMode.Get()
					return (m == "import" && ops.TarImportKind.Get() == "import") || m == "commit" || m == "rename"
				}, func() {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string {
							if ops.TarModalMode.Get() == "rename" {
								return app.T("ops.tar_new_name")
							}
							return app.T("ops.tar_repo_tag")
						}).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ops.TarRepoOrName).
							OnSubmit(runSubmit).
							Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				ui.Show(func() bool { return ops.TarProgressText.Get() != "" }, func() {
					ui.Text(ops.TarProgressText).
						Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				})

				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
					ui.Button(app.T("conn.cancel")).OnClick(func() {
						ops.TarModalOpen.Set(false)
					})
					ui.PrimaryButton(func() string {
						switch ops.TarModalMode.Get() {
						case "import":
							return app.T("ops.tar_confirm_import")
						case "commit":
							return app.T("ops.tar_confirm_commit")
						case "rename":
							return app.T("ops.tar_confirm_rename")
						default:
							return app.T("ops.tar_confirm_export")
						}
					}).OnClick(runSubmit)
				})
			})
		})
	})
}

func inferContainerDatabaseEndpoint(item ServerWorkloadItem) (scheme string, port int) {
	img := strings.ToLower(item.ImageOrSpec + " " + item.Name)
	switch {
	case strings.Contains(img, "redis") || strings.Contains(img, "valkey"):
		return "redis", 6379
	case strings.Contains(img, "postgres") || strings.Contains(img, "postgis"):
		return "postgres", 5432
	case strings.Contains(img, "mysql") || strings.Contains(img, "mariadb"):
		return "mysql", 3306
	default:
		return "", 0
	}
}

func inferContainerForwardPort(item ServerWorkloadItem) (remoteTarget string, localPort int) {
	// Parse patterns like "0.0.0.0:18080->8080/tcp" or "127.0.0.1:6379->6379/tcp"
	if arrow := strings.Index(item.Ports, "->"); arrow > 0 {
		left := item.Ports[:arrow]
		if colon := strings.LastIndexByte(left, ':'); colon >= 0 {
			var hp int
			if _, err := fmt.Sscanf(left[colon+1:], "%d", &hp); err == nil && hp > 0 {
				return fmt.Sprintf("127.0.0.1:%d", hp), hp
			}
		}
	}
	if item.IPAddress != "" {
		if _, p := inferContainerDatabaseEndpoint(item); p > 0 {
			return fmt.Sprintf("%s:%d", item.IPAddress, p), p
		}
	}
	return "", 0
}

// RenderUniformVMControlBtn renders a strictly uniform bordered VM control button so adjacent
// actions share identical height, padding, corner radius, border, background, and typography.
// When compact is true (Right-Dock VM card), height is 22 with min width 40 and 10.5px font;
// when compact is false (KVM Studio), height is 26 with 0/10 padding and 11px font.
// Only isDanger subtly tints the label text to Danger without changing geometry or border.
func RenderUniformVMControlBtn(label, tooltip string, isDanger bool, compact bool, onClick func()) ui.Element {
	fg := s.Palette.Text
	if isDanger {
		fg = s.Palette.Danger
	}
	h := float32(26)
	padH := float32(10)
	fs := float32(11)
	minW := float32(0)
	if compact {
		h = 22
		padH = 7
		fs = 10.5
		minW = 40
	}
	attrs := []s.Attr{
		s.Height(h),
		s.Padding(0, padH),
		s.Radius(4),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Background(s.Palette.Surface),
		s.TextColor(fg),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Shrink(0),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
	}
	if minW > 0 {
		attrs = append(attrs, s.MinWidth(minW))
	}
	return ui.ButtonBase().
		Tooltip(tooltip).
		OnClick(onClick).
		Style(attrs...).
		Children(func() {
			ui.Text(label).Style(
				s.FontSize(fs),
				s.FontWeight(s.Medium),
				s.SingleLine(true),
				s.TextColor(fg),
			)
		})
}

// renderOpsActionChip renders a uniform compact bordered action button delegating to RenderUniformVMControlBtn.
func renderOpsActionChip(label, tooltip, tone string, onClick func()) ui.Element {
	return RenderUniformVMControlBtn(label, tooltip, tone == "danger", true, onClick)
}
