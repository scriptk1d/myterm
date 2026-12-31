/**
 * @file host_monitor.go
 * @brief Connected SSH and Local Host OS telemetry monitor (CPU, RAM, Disk mounts, NIC RX/TX rates).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// KVMVMTelemetry holds live runtime and hardware telemetry for a KVM/QEMU virtual machine.
type KVMVMTelemetry struct {
	Name              string
	DomainID          int32
	UUID              string
	State             libvirt.DomainState
	StateText         string
	HostEndpoint      string
	Arch              string
	Machine           string
	Firmware          string
	Autostart         bool
	HasManagedSave    bool
	NrVirtCPU         uint32
	MaxVCPU           int
	CPUTimeNanos      uint64
	CPUUsagePct       float64
	HasCPUPct         bool
	MemoryKiB         uint64
	MaxMemKiB         uint64
	Disks             []libvirt.DomainDisk
	NICs              []libvirt.DomainNIC
	GuestIPs          []string
	Graphics          []libvirt.DomainGraphics
	HasSerialConsole  bool
	HasQemuGuestAgent bool
}

// HostDiskInfo holds capacity and usage metrics for a mounted filesystem.
type HostDiskInfo struct {
	Filesystem string
	Mount      string
	TotalBytes uint64
	UsedBytes  uint64
	AvailBytes uint64
	UsedPct    float64
}

// HostNetInterface holds link addresses, cumulative traffic, and live throughput for one NIC.
type HostNetInterface struct {
	Name        string
	Kind        string // "physical", "bridge", "virtual"
	MAC         string
	SpeedText   string
	State       string
	Addrs       []string
	RXBytes     uint64
	TXBytes     uint64
	RXRateBps   float64
	TXRateBps   float64
	CanBlinkLED bool
}

// HostTelemetrySnapshot represents one parsed point-in-time status snapshot of a connected SSH server or local workstation.
type HostTelemetrySnapshot struct {
	TargetLabel string
	IsRemoteSSH bool
	IsKVMVM     bool
	KVM         *KVMVMTelemetry
	Hostname    string
	OSRelease   string
	KernelArch  string
	UptimeText  string
	CPUCores    int
	LoadAvg     string
	CPUUsagePct float64
	HasCPUPct   bool

	MemTotalBytes  uint64
	MemUsedBytes   uint64
	MemAvailBytes  uint64
	MemUsedPct     float64
	SwapTotalBytes uint64
	SwapUsedBytes  uint64
	SwapUsedPct    float64

	Disks      []HostDiskInfo
	Nets       []HostNetInterface
	HasEthtool bool
	ProbeRTTMs int64
	UpdatedAt  string
	ErrorText  string
}

// hostDeltaState tracks prior CPU jiffies and NIC byte counters per tab to compute real-time CPU % and RX/TX B/s rates.
// HostDeltaState tracks prior CPU jiffies and NIC byte counters per tab to compute real-time CPU % and RX/TX B/s rates.
type HostDeltaState struct {
	mu          sync.Mutex
	prevCPUTot  uint64
	prevCPUIdle uint64
	prevSampleT        time.Time
	prevVMKey          string
	prevVMCPUTimeNanos uint64
	prevVMCPUSampleT   time.Time
	prevNetRX          map[string]uint64
	prevNetTX          map[string]uint64
	probing            bool
	pendingReprobe     bool
}

func NewHostDeltaState() *HostDeltaState {
	return &HostDeltaState{
		prevNetRX: make(map[string]uint64),
		prevNetTX: make(map[string]uint64),
	}
}

// posixHostProbeScript is a compact, read-only POSIX sh probe compatible with Linux (glibc/musl/BusyBox), macOS, and BSD.
// Executed over a separate non-PTY multiplexed SSH channel so it never touches the user's interactive terminal.
const posixHostProbeScript = `export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/sbin:/opt/homebrew/bin:/run/current-system/sw/bin"
echo "@@HOST@@"
hostname 2>/dev/null || uname -n 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null
uname -srm 2>/dev/null || cat /proc/version 2>/dev/null
if [ -f /etc/os-release ]; then
  sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -n 1
elif command -v sw_vers >/dev/null 2>&1; then
  echo "$(sw_vers -productName 2>/dev/null) $(sw_vers -productVersion 2>/dev/null)"
else
  uname -sr 2>/dev/null
fi
echo "@@UPTIME@@"
if [ -f /proc/uptime ]; then cat /proc/uptime; else uptime 2>/dev/null; fi
echo "@@LOAD@@"
if [ -f /proc/loadavg ]; then cat /proc/loadavg; else sysctl -n vm.loadavg 2>/dev/null || uptime 2>/dev/null; fi
echo "@@CORES@@"
nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || awk '/^processor/{n++} END{if(n>0)print n; else print 1}' /proc/cpuinfo 2>/dev/null || echo 1
echo "@@CPUSTAT@@"
if [ -f /proc/stat ]; then head -n 1 /proc/stat; fi
echo "@@MEM@@"
if [ -f /proc/meminfo ]; then
  head -n 40 /proc/meminfo 2>/dev/null
elif command -v sysctl >/dev/null 2>&1; then
  echo "DarwinMemTotal: $(sysctl -n hw.memsize 2>/dev/null)"
fi
echo "@@DISK@@"
(df -Pk 2>/dev/null || df -k 2>/dev/null) | head -n 40
echo "@@NETDEV@@"
if [ -f /proc/net/dev ]; then
  cat /proc/net/dev
elif command -v netstat >/dev/null 2>&1; then
  netstat -ibn 2>/dev/null | head -n 40
fi
echo "@@NETADDR@@"
if command -v ip >/dev/null 2>&1; then
  ip -o addr show 2>/dev/null
elif command -v ifconfig >/dev/null 2>&1; then
  ifconfig 2>/dev/null
else
  [ -r /proc/net/if_inet6 ] && echo "##PROC_INET6##" && cat /proc/net/if_inet6 2>/dev/null
  [ -r /proc/net/route ] && echo "##PROC_ROUTE##" && cat /proc/net/route 2>/dev/null
  [ -r /proc/net/fib_trie ] && echo "##PROC_FIB_TRIE##" && cat /proc/net/fib_trie 2>/dev/null
fi
echo "@@NETKIND@@"
command -v ethtool >/dev/null 2>&1 && echo "##ETHTOOL:1##"
if [ -d /sys/class/net ]; then
  for _np in /sys/class/net/*; do
    [ -e "$_np" ] || continue
    _ifn="${_np##*/}"
    _k="virtual"
    if [ -d "$_np/bridge" ]; then
      _k="bridge"
    elif [ -e "$_np/device" ]; then
      _k="physical"
    fi
    _mac=""
    [ -r "$_np/address" ] && read -r _mac < "$_np/address"
    _spd=""
    [ -r "$_np/speed" ] && read -r _spd < "$_np/speed" 2>/dev/null
    printf '%s|%s|%s|%s\n' "$_ifn" "$_k" "$_mac" "$_spd"
  done
fi
echo "@@END@@"
`

// kvmHandleProvider is satisfied by *kvmVNCWrappedSession and *KVMSerialConsoleSession.
type kvmHandleProvider interface {
	KVMHandle() (*KVMHypervisorHandle, string)
}

func isKVMTab(tab *TabSession) bool {
	if tab == nil {
		return false
	}
	if tab.Kind == TabKindKVM {
		return true
	}
	if ps := tab.Session(); ps != nil {
		if _, ok := ps.(kvmHandleProvider); ok {
			return true
		}
	}
	scheme := strings.ToLower(ExtractURIScheme(tab.RawURI))
	return scheme == "libvirt" || scheme == "libvirt+ssh"
}

type kvmTelemetryTargetSnap struct {
	isKVMStudio bool
	selectedVM  string
	targetURI   string
	hostTab     *TabSession
	sshSess     *protocol.SSHSession
	useSudo     bool
	sudoPW      string
	noVMMsg     string
}

func (a *AppState) snapshotKVMTelemetryTargetUI(tab *TabSession) kvmTelemetryTargetSnap {
	if tab == nil || tab.Kind != TabKindKVM {
		return kvmTelemetryTargetSnap{}
	}
	st := getKVMStudioForTab(tab)
	sel := strings.TrimSpace(st.SelectedVM.Peek())
	targetURI := strings.TrimSpace(st.TargetURI.Peek())
	if targetURI == "" {
		targetURI = tab.RawURI
	}
	hostTab, sshSess := a.resolveBoundHostTabForKVM(tab, st)
	sudoPW := st.SudoPassword.Peek()
	if sudoPW == "" && hostTab != nil {
		sudoPW = a.CachedSessionSudoPassword(hostTab)
	}
	return kvmTelemetryTargetSnap{
		isKVMStudio: true,
		selectedVM:  sel,
		targetURI:   targetURI,
		hostTab:     hostTab,
		sshSess:     sshSess,
		useSudo:     st.UseSudo.Peek(),
		sudoPW:      sudoPW,
		noVMMsg:     a.TP("host.kvm_no_vm_selected"),
	}
}

func (a *AppState) resolveKVMVMTargetWithSnap(ctx context.Context, tab *TabSession, snap kvmTelemetryTargetSnap) (client *libvirt.Client, vmName, hostEndpoint string, closeFn func(), isKVM bool, err error) {
	if tab == nil {
		return nil, "", "", nil, false, nil
	}
	if ps := tab.Session(); ps != nil {
		if prov, ok := ps.(kvmHandleProvider); ok {
			h, name := prov.KVMHandle()
			if h != nil {
				ep := h.HostName
				if h.Client != nil && h.Client.SocketPath() != "" {
					if ep != "" {
						ep += " (" + h.Client.SocketPath() + ")"
					} else {
						ep = h.Client.SocketPath()
					}
				} else if h.Parsed.SSHHost != "" {
					ep = h.Parsed.SSHHost
				}
				return h.Client, name, ep, nil, true, nil
			}
			return nil, name, "", nil, true, fmt.Errorf("KVM hypervisor handle unavailable for VM %q", name)
		}
	}
	if snap.isKVMStudio {
		if snap.selectedVM == "" {
			return nil, "", "", nil, true, fmt.Errorf("%s", snap.noVMMsg)
		}
		h, cErr := a.ConnectKVMHypervisor(ctx, snap.targetURI, snap.hostTab, snap.sshSess, nil, snap.useSudo, snap.sudoPW)
		if cErr != nil {
			return nil, snap.selectedVM, snap.targetURI, nil, true, cErr
		}
		ep := h.HostName
		if h.Client != nil && h.Client.SocketPath() != "" {
			if ep != "" {
				ep += " (" + h.Client.SocketPath() + ")"
			} else {
				ep = h.Client.SocketPath()
			}
		} else if h.Parsed.SSHHost != "" {
			ep = h.Parsed.SSHHost
		}
		return h.Client, snap.selectedVM, ep, func() { _ = h.Close() }, true, nil
	}
	return nil, "", "", nil, false, nil
}

// collectKVMVMTelemetry gathers live domain state, CPU %, memory, disks, NICs, guest IPs, and console channels via pkg/libvirt.
func collectKVMVMTelemetry(ctx context.Context, client *libvirt.Client, vmName, hostEndpoint string, delta *HostDeltaState, now time.Time) HostTelemetrySnapshot {
	snap := HostTelemetrySnapshot{
		TargetLabel: hostEndpoint,
		IsKVMVM:     true,
		Hostname:    vmName,
		UpdatedAt:   now.Format("15:04:05"),
		KVM: &KVMVMTelemetry{
			Name:         vmName,
			HostEndpoint: hostEndpoint,
		},
	}
	if client == nil {
		snap.ErrorText = fmt.Sprintf("libvirt client is nil for VM %q", vmName)
		return snap
	}
	domRef, err := client.LookupDomainByName(ctx, vmName)
	if err != nil {
		snap.ErrorText = err.Error()
		return snap
	}
	info, err := client.GetDomainInfo(ctx, domRef)
	if err != nil {
		snap.ErrorText = err.Error()
		return snap
	}
	autostart, _ := client.GetDomainAutostart(ctx, domRef)
	hasManagedSave, _ := client.HasManagedSaveImage(ctx, domRef)

	var cfg libvirt.DomainConfig
	if rawXML, xErr := client.GetDomainXMLDesc(ctx, domRef, libvirt.DomainXMLSecure); xErr == nil && rawXML != "" {
		if parsed, pErr := libvirt.ParseDomainXML(rawXML); pErr == nil {
			cfg = parsed
		}
	}

	var guestIPs []string
	if info.State.IsActive() {
		macs := make([]string, 0, len(cfg.Interfaces))
		for _, nic := range cfg.Interfaces {
			if strings.TrimSpace(nic.MAC) != "" {
				macs = append(macs, nic.MAC)
			}
		}
		guestIPs = client.ResolveDomainIPs(ctx, domRef, macs)
	}

	cpuPct := 0.0
	hasCPUPct := false
	vmSampleKey := hostEndpoint + "|" + vmName
	if delta != nil {
		delta.mu.Lock()
		if delta.prevVMKey != vmSampleKey {
			delta.prevVMKey = vmSampleKey
			delta.prevVMCPUTimeNanos = 0
			delta.prevVMCPUSampleT = time.Time{}
		}
		if info.State.IsActive() {
			if !delta.prevVMCPUSampleT.IsZero() && info.CPUTimeNanos >= delta.prevVMCPUTimeNanos {
				wallNanos := now.Sub(delta.prevVMCPUSampleT).Nanoseconds()
				if wallNanos > 0 {
					vcpus := info.NrVirtCPU
					if vcpus == 0 {
						vcpus = 1
					}
					dCPU := float64(info.CPUTimeNanos - delta.prevVMCPUTimeNanos)
					cpuPct = clampPct((dCPU / (float64(wallNanos) * float64(vcpus))) * 100.0)
					hasCPUPct = true
				}
			}
			delta.prevVMCPUTimeNanos = info.CPUTimeNanos
			delta.prevVMCPUSampleT = now
		} else {
			delta.prevVMCPUTimeNanos = 0
			delta.prevVMCPUSampleT = time.Time{}
		}
		delta.mu.Unlock()
	}

	fw := cfg.Firmware
	switch strings.ToLower(fw) {
	case "efi", "uefi":
		fw = "UEFI"
	case "bios", "seabios", "":
		fw = "SeaBIOS"
	}

	stateText := "OTHER"
	switch info.State {
	case libvirt.DomainRunning:
		stateText = "RUNNING"
	case libvirt.DomainPaused:
		stateText = "PAUSED"
	case libvirt.DomainShutoff, libvirt.DomainShutdown:
		stateText = "SHUT OFF"
	case libvirt.DomainCrashed:
		stateText = "CRASHED"
	case libvirt.DomainPMSuspended:
		stateText = "SUSPENDED"
	}

	memPct := 0.0
	if info.MaxMemKiB > 0 {
		memPct = clampPct(float64(info.MemoryKiB) / float64(info.MaxMemKiB) * 100.0)
	}

	vm := &KVMVMTelemetry{
		Name:              domRef.Name,
		DomainID:          domRef.ID,
		UUID:              libvirt.FormatUUID(domRef.UUID),
		State:             info.State,
		StateText:         stateText,
		HostEndpoint:      hostEndpoint,
		Arch:              cfg.Arch,
		Machine:           cfg.Machine,
		Firmware:          fw,
		Autostart:         autostart,
		HasManagedSave:    hasManagedSave,
		NrVirtCPU:         info.NrVirtCPU,
		MaxVCPU:           cfg.VCPUMax,
		CPUTimeNanos:      info.CPUTimeNanos,
		CPUUsagePct:       cpuPct,
		HasCPUPct:         hasCPUPct,
		MemoryKiB:         info.MemoryKiB,
		MaxMemKiB:         info.MaxMemKiB,
		Disks:             cfg.Disks,
		NICs:              cfg.Interfaces,
		GuestIPs:          guestIPs,
		Graphics:          cfg.Graphics,
		HasSerialConsole:  cfg.HasSerialConsole,
		HasQemuGuestAgent: cfg.HasQemuGuestAgent,
	}
	snap.KVM = vm
	snap.Hostname = domRef.Name
	snap.CPUCores = int(info.NrVirtCPU)
	snap.CPUUsagePct = cpuPct
	snap.HasCPUPct = hasCPUPct
	snap.MemUsedBytes = info.MemoryKiB * 1024
	snap.MemTotalBytes = info.MaxMemKiB * 1024
	snap.MemUsedPct = memPct
	return snap
}

// RefreshActiveHostTelemetry triggers an asynchronous, non-blocking host status probe for tab.
func (a *AppState) RefreshActiveHostTelemetry(tab *TabSession) {
	if tab == nil || (tab.Kind != TabKindSession && tab.Kind != TabKindKVM) {
		return
	}
	caps := tab.CapabilitiesPeek()
	if !caps.AllowHostInfo {
		return
	}
	if tab.hostDelta == nil {
		return
	}

	tab.hostDelta.mu.Lock()
	if tab.hostDelta.probing {
		tab.hostDelta.pendingReprobe = true
		tab.hostDelta.mu.Unlock()
		return
	}
	tab.hostDelta.probing = true
	tab.hostDelta.pendingReprobe = false
	tab.hostDelta.mu.Unlock()

	prevUpdated := tab.HostInfo.Peek().UpdatedAt
	kvmSnap := a.snapshotKVMTelemetryTargetUI(tab)
	tab.HostProbing.Set(true)

	tab.SafeGo(a, "host-telemetry", func(parentCtx context.Context) {
		defer func() {
			tab.hostDelta.mu.Lock()
			reprobe := tab.hostDelta.pendingReprobe
			tab.hostDelta.pendingReprobe = false
			tab.hostDelta.probing = false
			tab.hostDelta.mu.Unlock()
			a.PostUI(func() {
				if tab.IsClosed() || a.IsShuttingDown() {
					return
				}
				tab.HostProbing.Set(false)
				if reprobe {
					a.RefreshActiveHostTelemetry(tab)
				}
			})
		}()

		ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
		defer cancel()

		t0 := time.Now()
		var snap HostTelemetrySnapshot

		if kvmCli, vmName, hostEP, closeFn, isKVM, kvmErr := a.resolveKVMVMTargetWithSnap(ctx, tab, kvmSnap); isKVM {
			if closeFn != nil {
				defer closeFn()
			}
			if kvmErr != nil {
				snap = HostTelemetrySnapshot{
					TargetLabel: hostEP,
					IsKVMVM:     true,
					Hostname:    vmName,
					ProbeRTTMs:  max(int64(1), time.Since(t0).Milliseconds()),
					UpdatedAt:   time.Now().Format("15:04:05"),
					ErrorText:   kvmErr.Error(),
				}
			} else {
				snap = collectKVMVMTelemetry(ctx, kvmCli, vmName, hostEP, tab.hostDelta, time.Now())
				snap.ProbeRTTMs = max(int64(1), time.Since(t0).Milliseconds())
			}
		} else if tab.IsLocalTerm {
			snap = collectLocalHostTelemetry(ctx, tab.hostDelta)
			snap.ProbeRTTMs = max(int64(1), time.Since(t0).Milliseconds())
		} else if ps := tab.Session(); ps != nil {
			sshSess, ok := ps.(*protocol.SSHSession)
			if !ok {
				snap = HostTelemetrySnapshot{
					TargetLabel: ps.URI(),
					ProbeRTTMs:  max(int64(1), time.Since(t0).Milliseconds()),
					UpdatedAt:   time.Now().Format("15:04:05"),
					ErrorText:   fmt.Sprintf("host telemetry unsupported for protocol %s", ps.Protocol()),
				}
			} else {
			winTarget := IsTabWindowsTarget(tab) || sshSess.DetectedServerOS() == "windows"
			if winTarget && !IsTabWindowsTarget(tab) {
				a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
			}

			if !winTarget {
				if agentCli, aErr := sshSess.EnsureRemoteAgent(ctx, false); aErr == nil {
					if rec, cErr := agentCli.CollectHostTelemetry(ctx); cErr == nil && rec != nil {
						rtt := max(int64(1), time.Since(t0).Milliseconds())
						snap = ConvertAgentHostTelemetry(rec, tab.hostDelta, time.Now())
						snap.TargetLabel = sshSess.RemoteAddr() + " [" + agentCli.Hello().ExecMode + "]"
						snap.IsRemoteSSH = true
						snap.ProbeRTTMs = rtt
					}
				}
			}

			if snap.UpdatedAt == "" {
				if winTarget {
					rawOut, err := sysfallback.ExecRemoteWindowsWithFallback(
						ctx,
						sshSess.ExecCommand,
						windowsHostProbeScript,
						windowsCmdHostProbeFallback,
						"@@WIN_",
					)
					rtt := max(int64(1), time.Since(t0).Milliseconds())
					parsedWin := ParseWindowsHostProbeOutput(rawOut, tab.hostDelta, time.Now())
					if err != nil && parsedWin.Hostname == "" && parsedWin.MemTotalBytes == 0 {
						snap = HostTelemetrySnapshot{
							TargetLabel: sshSess.RemoteAddr(),
							IsRemoteSSH: true,
							ProbeRTTMs:  rtt,
							UpdatedAt:   time.Now().Format("15:04:05"),
							ErrorText:   err.Error(),
						}
					} else {
						snap = parsedWin
						snap.TargetLabel = sshSess.RemoteAddr()
						snap.IsRemoteSSH = true
						snap.ProbeRTTMs = rtt
					}
				} else {
					rawOut, err := sshSess.ExecCommand(ctx, posixHostProbeScript)
					rtt := max(int64(1), time.Since(t0).Milliseconds())
					parsed := ParsePOSIXHostProbeOutput(rawOut, tab.hostDelta, time.Now())
					if (err != nil || (parsed.Hostname == "" && parsed.MemTotalBytes == 0)) && !strings.Contains(strings.ToLower(rawOut), "linux") && !strings.Contains(strings.ToLower(rawOut), "darwin") {
						winOut, wErr := sysfallback.ExecRemoteWindowsWithFallback(
							ctx,
							sshSess.ExecCommand,
							windowsHostProbeScript,
							windowsCmdHostProbeFallback,
							"@@WIN_",
						)
						if wErr == nil || strings.Contains(winOut, "@@WIN_") {
							winSnap := ParseWindowsHostProbeOutput(winOut, tab.hostDelta, time.Now())
							if winSnap.Hostname != "" || winSnap.MemTotalBytes > 0 {
								winSnap.TargetLabel = sshSess.RemoteAddr()
								winSnap.IsRemoteSSH = true
								winSnap.ProbeRTTMs = max(int64(1), time.Since(t0).Milliseconds())
								snap = winSnap
								a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
							}
						}
					}
					if snap.UpdatedAt == "" {
						if err != nil && parsed.Hostname == "" {
							snap = HostTelemetrySnapshot{
								TargetLabel: sshSess.RemoteAddr(),
								IsRemoteSSH: true,
								ProbeRTTMs:  rtt,
								UpdatedAt:   time.Now().Format("15:04:05"),
								ErrorText:   err.Error(),
							}
						} else {
							snap = parsed
							snap.TargetLabel = sshSess.RemoteAddr()
							snap.IsRemoteSSH = true
							snap.ProbeRTTMs = rtt
							if strings.Contains(strings.ToLower(parsed.KernelArch+" "+parsed.OSRelease), "darwin") {
								a.PostUI(func() { a.SetTabTargetOS(tab, "darwin") })
							} else if parsed.Hostname != "" {
								a.PostUI(func() { a.SetTabTargetOS(tab, "linux") })
							}
						}
					}
				}
			}
			}
		} else {
			// SSH session still dialing
			return
		}

		a.PostUI(func() {
			if tab.IsClosed() || a.IsShuttingDown() {
				return
			}
			if kvmSnap.isKVMStudio {
				curSnap := a.snapshotKVMTelemetryTargetUI(tab)
				if curSnap.selectedVM != kvmSnap.selectedVM || curSnap.targetURI != kvmSnap.targetURI {
					a.RefreshActiveHostTelemetry(tab)
					return
				}
			} else if tab.HostInfo.Peek().UpdatedAt != prevUpdated && !a.HostAutoRefresh.Peek() {
				return
			}
			tab.HostInfo.Set(snap)
		})
	})
}

func collectLocalHostTelemetry(ctx context.Context, delta *HostDeltaState) HostTelemetrySnapshot {
	now := time.Now()
	var snap HostTelemetrySnapshot

	if runtime.GOOS == "windows" {
		if winSnap, ok := collectLocalWindowsHostTelemetry(ctx, delta, now); ok {
			snap = winSnap
		}
	} else if runtime.GOOS == "linux" {
		if lnxSnap, ok := collectLocalLinuxHostTelemetryNative(delta, now); ok {
			snap = lnxSnap
		} else if out, err := sysfallback.ExecHostShCommand(ctx, posixHostProbeScript, nil); err == nil && len(out) > 0 {
			snap = ParsePOSIXHostProbeOutput(out, delta, now)
		}
	} else {
		if out, err := sysfallback.ExecHostShCommand(ctx, posixHostProbeScript, nil); err == nil && len(out) > 0 {
			snap = ParsePOSIXHostProbeOutput(out, delta, now)
		}
	}

	if snap.Hostname == "" {
		h, _ := os.Hostname()
		snap.Hostname = h
	}
	if snap.KernelArch == "" {
		snap.KernelArch = runtime.GOOS + "/" + runtime.GOARCH
	}
	if snap.OSRelease == "" {
		snap.OSRelease = runtime.GOOS
	}
	if snap.CPUCores <= 0 {
		snap.CPUCores = runtime.NumCPU()
	}
	snap.TargetLabel = "localhost (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	snap.IsRemoteSSH = false
	snap.UpdatedAt = now.Format("15:04:05")

	// Enrich/fallback local network interface IP addresses via Go's native net.Interfaces()
	if len(snap.Nets) == 0 {
		snap.Nets = collectGoNativeInterfaces()
	} else {
		addrMap := make(map[string][]string)
		stateMap := make(map[string]string)
		for _, ni := range collectGoNativeInterfaces() {
			addrMap[ni.Name] = ni.Addrs
			stateMap[ni.Name] = ni.State
		}
		for i := range snap.Nets {
			if len(snap.Nets[i].Addrs) == 0 {
				snap.Nets[i].Addrs = addrMap[snap.Nets[i].Name]
			}
			if snap.Nets[i].State == "" {
				snap.Nets[i].State = stateMap[snap.Nets[i].Name]
			}
		}
	}
	return snap
}

func collectGoNativeInterfaces() []HostNetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []HostNetInterface
	for _, ifc := range ifaces {
		st := "DOWN"
		if ifc.Flags&net.FlagUp != 0 {
			st = "UP"
		}
		if ifc.Flags&net.FlagLoopback != 0 {
			st = "LOOPBACK"
		}
		addrs, _ := ifc.Addrs()
		var ips []string
		for _, a := range addrs {
			s := a.String()
			if strings.HasPrefix(s, "fe80:") {
				continue
			}
			ips = append(ips, s)
		}
		if st == "DOWN" && len(ips) == 0 {
			continue
		}
		kind := ClassifyNetInterfaceKind(ifc.Name, "", "")
		if ifc.Flags&net.FlagLoopback != 0 {
			kind = NICCategoryVirtual
		}
		out = append(out, HostNetInterface{
			Name:  ifc.Name,
			Kind:  kind,
			MAC:   ifc.HardwareAddr.String(),
			State: st,
			Addrs: ips,
		})
	}
	return out
}

// ParsePOSIXHostProbeOutput parses the structured sections emitted by posixHostProbeScript
// and computes delta CPU utilization % and per-NIC RX/TX throughput rates when delta != nil.
func ParsePOSIXHostProbeOutput(raw string, delta *HostDeltaState, now time.Time) HostTelemetrySnapshot {
	sections := make(map[string][]string)
	curSec := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "@@") && strings.HasSuffix(trimmed, "@@") && len(trimmed) > 4 {
			curSec = trimmed[2 : len(trimmed)-2]
			if curSec == "END" {
				break
			}
			continue
		}
		if curSec != "" && trimmed != "" {
			sections[curSec] = append(sections[curSec], trimmed)
		}
	}

	var snap HostTelemetrySnapshot
	snap.UpdatedAt = now.Format("15:04:05")

	// 1. Host, Kernel & OS Release
	if hostLines := sections["HOST"]; len(hostLines) > 0 {
		snap.Hostname = hostLines[0]
		if len(hostLines) >= 2 {
			snap.KernelArch = hostLines[1]
		}
		if len(hostLines) >= 3 {
			snap.OSRelease = hostLines[2]
		} else {
			snap.OSRelease = snap.KernelArch
		}
	}

	// 2. Uptime
	if upLines := sections["UPTIME"]; len(upLines) > 0 {
		fields := strings.Fields(upLines[0])
		if len(fields) >= 1 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil && secs >= 0 {
				snap.UptimeText = formatUptimeSeconds(int64(secs))
			} else {
				snap.UptimeText = upLines[0]
			}
		}
	}

	// 3. Load Average & Cores
	if loadLines := sections["LOAD"]; len(loadLines) > 0 {
		l := strings.Trim(loadLines[0], "{}")
		if idx := strings.Index(strings.ToLower(l), "load average:"); idx >= 0 {
			snap.LoadAvg = strings.TrimSpace(l[idx+len("load average:"):])
		} else if idx := strings.Index(strings.ToLower(l), "load averages:"); idx >= 0 {
			snap.LoadAvg = strings.TrimSpace(l[idx+len("load averages:"):])
		} else {
			f := strings.Fields(l)
			if len(f) >= 3 {
				snap.LoadAvg = f[0] + " · " + f[1] + " · " + f[2]
			} else {
				snap.LoadAvg = l
			}
		}
	}
	if coreLines := sections["CORES"]; len(coreLines) > 0 {
		if n, err := strconv.Atoi(strings.Fields(coreLines[0])[0]); err == nil && n > 0 {
			snap.CPUCores = n
		}
	}

	// 4. CPU Usage % from /proc/stat jiffies delta
	if cpuLines := sections["CPUSTAT"]; len(cpuLines) > 0 {
		f := strings.Fields(cpuLines[0])
		if len(f) >= 5 && strings.HasPrefix(f[0], "cpu") {
			var vals []uint64
			var total uint64
			for _, tok := range f[1:] {
				v, _ := strconv.ParseUint(tok, 10, 64)
				vals = append(vals, v)
				total += v
			}
			idle := vals[3]
			if len(vals) > 4 {
				idle += vals[4] // iowait
			}
			if delta != nil {
				delta.mu.Lock()
				if delta.prevCPUTot > 0 && total > delta.prevCPUTot {
					dTot := float64(total - delta.prevCPUTot)
					dIdle := float64(0)
					if idle >= delta.prevCPUIdle {
						dIdle = float64(idle - delta.prevCPUIdle)
					}
					pct := clampPct((1.0 - dIdle/dTot) * 100.0)
					snap.CPUUsagePct = pct
					snap.HasCPUPct = true
				}
				delta.prevCPUTot = total
				delta.prevCPUIdle = idle
				delta.mu.Unlock()
			}
		}
	}

	// 5. Memory & Swap (/proc/meminfo in KiB or DarwinMemTotal)
	memKB := make(map[string]uint64)
	for _, ln := range sections["MEM"] {
		parts := strings.SplitN(ln, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		valFields := strings.Fields(parts[1])
		if len(valFields) == 0 {
			continue
		}
		num, err := strconv.ParseUint(valFields[0], 10, 64)
		if err != nil {
			continue
		}
		if key == "DarwinMemTotal" {
			snap.MemTotalBytes = num
		} else {
			memKB[key] = num
		}
	}
	if totKB := memKB["MemTotal"]; totKB > 0 {
		snap.MemTotalBytes = totKB * 1024
		availKB, hasAvail := memKB["MemAvailable"]
		if !hasAvail {
			availKB = memKB["MemFree"] + memKB["Buffers"] + memKB["Cached"]
		}
		if availKB > totKB {
			availKB = totKB
		}
		snap.MemAvailBytes = availKB * 1024
		snap.MemUsedBytes = (totKB - availKB) * 1024
		snap.MemUsedPct = clampPct(float64(snap.MemUsedBytes) * 100.0 / float64(snap.MemTotalBytes))
	}
	if swTotKB := memKB["SwapTotal"]; swTotKB > 0 {
		swFreeKB := min(swTotKB, memKB["SwapFree"])
		snap.SwapTotalBytes = swTotKB * 1024
		snap.SwapUsedBytes = (swTotKB - swFreeKB) * 1024
		snap.SwapUsedPct = clampPct(float64(snap.SwapUsedBytes) * 100.0 / float64(snap.SwapTotalBytes))
	}

	// 6. Disk Space (`df -Pk`)
	seenMounts := make(map[string]bool)
	for i, ln := range sections["DISK"] {
		if i == 0 && strings.HasPrefix(strings.ToLower(ln), "filesystem") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 6 {
			continue
		}
		fs := f[0]
		mount := strings.Join(f[5:], " ")
		if shouldSkipPseudoFilesystem(fs, mount) || seenMounts[mount] {
			continue
		}
		totKB, err1 := strconv.ParseUint(f[1], 10, 64)
		usedKB, err2 := strconv.ParseUint(f[2], 10, 64)
		availKB, err3 := strconv.ParseUint(f[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || totKB == 0 {
			continue
		}
		seenMounts[mount] = true
		pct := clampPct(float64(usedKB) * 100.0 / float64(totKB))
		snap.Disks = append(snap.Disks, HostDiskInfo{
			Filesystem: fs,
			Mount:      mount,
			TotalBytes: totKB * 1024,
			UsedBytes:  usedKB * 1024,
			AvailBytes: availKB * 1024,
			UsedPct:    pct,
		})
	}
	sort.SliceStable(snap.Disks, func(i, j int) bool {
		if snap.Disks[i].Mount == "/" {
			return true
		}
		if snap.Disks[j].Mount == "/" {
			return false
		}
		return snap.Disks[i].Mount < snap.Disks[j].Mount
	})

	// 7. Network Interfaces (/proc/net/dev + ip -o addr / ifconfig + /sys/class/net classification)
	kindByIface := make(map[string]string)
	macByIface := make(map[string]string)
	speedByIface := make(map[string]string)
	for _, kl := range sections["NETKIND"] {
		if kl == "##ETHTOOL:1##" {
			snap.HasEthtool = true
			continue
		}
		kp := strings.Split(kl, "|")
		if len(kp) >= 2 {
			ifn := strings.TrimSpace(kp[0])
			kindByIface[ifn] = strings.TrimSpace(kp[1])
			if len(kp) >= 3 {
				macByIface[ifn] = strings.TrimSpace(kp[2])
			}
			if len(kp) >= 4 {
				if spd, sErr := strconv.Atoi(strings.TrimSpace(kp[3])); sErr == nil && spd > 0 {
					if spd >= 1000 && spd%1000 == 0 {
						speedByIface[ifn] = fmt.Sprintf("%d Gbps", spd/1000)
					} else {
						speedByIface[ifn] = fmt.Sprintf("%d Mbps", spd)
					}
				}
			}
		}
	}
	ipByIface, stateByIface := parseNetAddrSection(sections["NETADDR"])
	netMap := make(map[string]*HostNetInterface)
	var netOrder []string

	for _, ln := range sections["NETDEV"] {
		colonIdx := strings.IndexByte(ln, ':')
		if colonIdx <= 0 {
			continue
		}
		ifName := strings.TrimSpace(ln[:colonIdx])
		if ifName == "" || strings.Contains(ifName, " ") {
			continue
		}
		rest := strings.Fields(ln[colonIdx+1:])
		if len(rest) < 9 {
			continue
		}
		rxB, err1 := strconv.ParseUint(rest[0], 10, 64)
		txB, err2 := strconv.ParseUint(rest[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		st := stateByIface[ifName]
		if st == "" {
			if ifName == "lo" || strings.HasPrefix(ifName, "lo0") {
				st = "LOOPBACK"
			} else if rxB > 0 || txB > 0 || len(ipByIface[ifName]) > 0 {
				st = "UP"
			} else {
				st = "IDLE"
			}
		}
		kind := ClassifyNetInterfaceKind(ifName, kindByIface[ifName], "")
		ni := &HostNetInterface{
			Name:        ifName,
			Kind:        kind,
			MAC:         macByIface[ifName],
			SpeedText:   speedByIface[ifName],
			State:       st,
			Addrs:       ipByIface[ifName],
			RXBytes:     rxB,
			TXBytes:     txB,
			CanBlinkLED: snap.HasEthtool && kind == NICCategoryPhysical,
		}
		netMap[ifName] = ni
		netOrder = append(netOrder, ifName)
	}

	// Include any interfaces from `ip -o addr` that weren't in /proc/net/dev (e.g. macOS/BSD)
	for ifName, ips := range ipByIface {
		if _, exists := netMap[ifName]; !exists && len(ips) > 0 {
			st := stateByIface[ifName]
			if st == "" {
				st = "UP"
			}
			kind := ClassifyNetInterfaceKind(ifName, kindByIface[ifName], "")
			netMap[ifName] = &HostNetInterface{
				Name:        ifName,
				Kind:        kind,
				MAC:         macByIface[ifName],
				SpeedText:   speedByIface[ifName],
				State:       st,
				Addrs:       ips,
				CanBlinkLED: snap.HasEthtool && kind == NICCategoryPhysical,
			}
			netOrder = append(netOrder, ifName)
		}
	}

	// Compute live RX/s & TX/s bandwidth rates across polls
	if delta != nil {
		delta.mu.Lock()
		dt := now.Sub(delta.prevSampleT).Seconds()
		if delta.prevNetRX == nil {
			delta.prevNetRX = make(map[string]uint64)
			delta.prevNetTX = make(map[string]uint64)
		}
		for _, name := range netOrder {
			ni := netMap[name]
			if dt >= 0.2 {
				if prevRX, ok := delta.prevNetRX[name]; ok && ni.RXBytes >= prevRX {
					ni.RXRateBps = float64(ni.RXBytes-prevRX) / dt
				}
				if prevTX, ok := delta.prevNetTX[name]; ok && ni.TXBytes >= prevTX {
					ni.TXRateBps = float64(ni.TXBytes-prevTX) / dt
				}
			}
			delta.prevNetRX[name] = ni.RXBytes
			delta.prevNetTX[name] = ni.TXBytes
		}
		delta.prevSampleT = now
		delta.mu.Unlock()
	}

	sort.SliceStable(netOrder, func(i, j int) bool {
		aLoop := netOrder[i] == "lo" || strings.HasPrefix(netOrder[i], "lo0")
		bLoop := netOrder[j] == "lo" || strings.HasPrefix(netOrder[j], "lo0")
		if aLoop != bLoop {
			return !aLoop // Put external NICs before loopback!
		}
		return netOrder[i] < netOrder[j]
	})
	for _, name := range netOrder {
		snap.Nets = append(snap.Nets, *netMap[name])
	}

	return snap
}

func parseNetAddrSection(lines []string) (map[string][]string, map[string]string) {
	var inet6Lines, routeLines, fibLines []string
	procMode := ""
	hasProcFallback := false
	for _, ln := range lines {
		switch strings.TrimSpace(ln) {
		case "##PROC_INET6##":
			procMode = "inet6"
			hasProcFallback = true
			continue
		case "##PROC_ROUTE##":
			procMode = "route"
			hasProcFallback = true
			continue
		case "##PROC_FIB_TRIE##":
			procMode = "fib"
			hasProcFallback = true
			continue
		}
		switch procMode {
		case "inet6":
			inet6Lines = append(inet6Lines, ln)
		case "route":
			routeLines = append(routeLines, ln)
		case "fib":
			fibLines = append(fibLines, ln)
		}
	}
	if hasProcFallback {
		return ParseProcNetAddrFallback(inet6Lines, routeLines, fibLines)
	}

	ips := make(map[string][]string)
	states := make(map[string]string)
	curIfconfigIface := ""

	for _, ln := range lines {
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		// Format 1: Linux `ip -o addr show` -> `2: eth0    inet 172.16.7.205/24 brd ...`
		if strings.HasSuffix(f[0], ":") && len(f) >= 4 && (f[2] == "inet" || f[2] == "inet6") {
			ifName := strings.TrimRight(f[1], ":")
			if at := strings.IndexByte(ifName, '@'); at > 0 {
				ifName = ifName[:at]
			}
			addr := f[3]
			if !strings.HasPrefix(addr, "fe80:") {
				ips[ifName] = appendUniqueStr(ips[ifName], addr)
			}
			if ifName == "lo" {
				states[ifName] = "LOOPBACK"
			} else {
				states[ifName] = "UP"
			}
			continue
		}

		// Format 2: BSD / macOS / BusyBox `ifconfig`
		if !strings.HasPrefix(ln, "inet") && strings.Contains(f[0], ":") && !strings.HasPrefix(f[0], "ether") {
			curIfconfigIface = strings.TrimRight(f[0], ":")
			if strings.Contains(ln, "LOOPBACK") {
				states[curIfconfigIface] = "LOOPBACK"
			} else if strings.Contains(ln, "UP") {
				states[curIfconfigIface] = "UP"
			}
			continue
		}
		if curIfconfigIface != "" && (f[0] == "inet" || f[0] == "inet6") && len(f) >= 2 {
			addr := strings.TrimPrefix(f[1], "addr:")
			if !strings.HasPrefix(addr, "fe80:") {
				ips[curIfconfigIface] = appendUniqueStr(ips[curIfconfigIface], addr)
			}
		}
	}
	return ips, states
}

func appendUniqueStr(list []string, val string) []string {
	for _, existing := range list {
		if existing == val {
			return list
		}
	}
	return append(list, val)
}

func shouldSkipPseudoFilesystem(fs, mount string) bool {
	fsLower := strings.ToLower(fs)
	switch fsLower {
	case "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
		"pstore", "securityfs", "debugfs", "tracefs", "configfs", "fusectl",
		"mqueue", "hugetlbfs", "autofs", "binfmt_misc", "nsfs", "efivarfs", "squashfs", "devfs":
		return true
	}
	for _, prefix := range []string{"/proc", "/sys", "/dev", "/run", "/snap/", "/var/lib/docker/overlay2", "/System/Volumes/VM", "/System/Volumes/Preboot", "/etc/resolv.conf", "/etc/hostname", "/etc/hosts"} {
		if mount == prefix || strings.HasPrefix(mount, prefix+"/") {
			return true
		}
	}
	return false
}

func formatUptimeSeconds(sec int64) string {
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm %ds", mins, sec%60)
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// renderHostMonitorPanelBody renders the dockable Host Info & Telemetry Dashboard (CPU, RAM, Disk Space, Network Interfaces).
func renderHostMonitorPanelBody(app *AppState) {
	c := ui.Current()

	// Periodic 3-second live auto-refresh while Host panel is mounted and HostAutoRefresh is enabled
	var scheduleTick func()
	var stopTimer func()
	scheduleTick = func() {
		dur := 3 * time.Second
		if app.Settings != nil {
			dur = app.Settings.ResolvedHostRefreshDuration()
		}
		stopTimer = c.After(dur, func() {
			if app.HostAutoRefresh.Peek() {
				if tab := app.ResolveOpsTargetTabPeek(); tab != nil && tab.CapabilitiesPeek().AllowHostInfo {
					app.RefreshActiveHostTelemetry(tab)
				}
			}
			scheduleTick()
		})
	}
	scheduleTick()
	ui.OnCleanup(func() {
		if stopTimer != nil {
			stopTimer()
		}
	})

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			tab := app.ResolveOpsTargetTab()
			if tab == nil || (tab.Kind != TabKindSession && tab.Kind != TabKindKVM) {
				ui.Column().Style(s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(16)).Children(func() {
					ui.Text(func() string { return app.T("outline.no_session") }).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
				return
			}

			caps := tab.Capabilities()
			if !caps.AllowHostInfo {
				// Clean protocol-aware explanation when focused on UART / Raw TCP / UDP / VFS
				ui.Column().Style(s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(18), s.Gap(6)).Children(func() {
					ui.Icon(IconServer).Style(s.Width(20), s.Height(20), s.TextColor(s.Palette.TextMuted))
					ui.Text(func() string { return app.T("host.unsupported_title") }).
						Style(s.FontSize(12), s.FontWeight(s.Semibold))
					ui.Text(func() string { return app.T("host.unsupported_sub") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.Text(tab.StatsText).
						Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent))
				})
				return
			}

			// Trigger initial probe once when focusing an eligible SSH / Local Shell tab with no snapshot yet.
			// Use .Peek() here so the outer ui.Dynamic NEVER subscribes to tab.HostInfo or tab.HostProbing
			// (preventing ScrollView teardown & scroll-offset reset on periodic auto-refresh!).
			if tab.HostInfo.Peek().UpdatedAt == "" && !tab.HostProbing.Peek() {
				c.After(20*time.Millisecond, func() {
					app.RefreshActiveHostTelemetry(tab)
				})
			}

			// Compact Header Bar: Scope Pill + RTT + Auto-Refresh + Manual Refresh
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(5, 8),
				s.Gap(6),
				s.Align(s.Center),
				s.Shrink(0),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					snapPeek := tab.HostInfo.Get()
					scopeTag := "LOCAL"
					scopeColor := s.Palette.Success
					if snapPeek.IsKVMVM || isKVMTab(tab) {
						scopeTag = app.T("host.kvm_scope")
						scopeColor = s.Palette.Accent
					} else if !tab.IsLocalTerm {
						scopeTag = "SSH"
						scopeColor = s.Palette.Accent
					}
					ui.Text(scopeTag).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Bold),
						s.TextColor(scopeColor),
					)
				})
				ui.Dynamic(func() {
					rtt := tab.HostInfo.Get().ProbeRTTMs
					if rtt > 0 {
						ui.Text(fmt.Sprintf("%d ms", rtt)).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.TextColor(s.Palette.TextMuted),
						)
					}
				})
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					if app.ExperimentalEnabled() && ExtractURIScheme(tab.RawURI) == "ssh" {
						GhostPillButton(app.T("host.open_remote_serial"), app.TP("host.remote_serial_tip"), false, func() {
							app.OpenRemoteSerialForSSHTab(tab)
						})
					}
				})
				ui.Spacer()
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Checkbox(app.HostAutoRefresh, app.T("host.auto")).OnChange(func() {
						_ = app.SaveVault()
					})
				})
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					GhostIconButton(IconRefresh, app.TP("host.refresh"), tab.HostProbing.Get(), func() {
						app.RefreshActiveHostTelemetry(tab)
					})
				})
			})

			// Permanently mounted ScrollView (mounted OUTSIDE tab.HostInfo.Get() so periodic auto-refreshes
			// and manual refreshes preserve exact scroll position with 0.0px jump!)
			ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					snap := tab.HostInfo.Get()
					if snap.ErrorText != "" {
						ui.Column().Style(s.Padding(12), s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("host.probe_err")).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger))
							ui.Text(snap.ErrorText).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}
					if snap.UpdatedAt == "" {
						ui.Column().Style(s.Padding(18), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("host.loading")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}

					if snap.IsKVMVM && snap.KVM != nil {
						renderKVMHostMonitorCards(app, snap)
						return
					}

					sysBadge := snap.Hostname
					resBadge := ""
					if snap.HasCPUPct && snap.MemTotalBytes > 0 {
						resBadge = fmt.Sprintf("CPU %.0f%% · RAM %.0f%%", snap.CPUUsagePct, snap.MemUsedPct)
					} else if snap.MemTotalBytes > 0 {
						resBadge = fmt.Sprintf("RAM %.0f%%", snap.MemUsedPct)
					}
					diskBadge := fmt.Sprintf("%d", len(snap.Disks))
					upNICs := 0
					for _, n := range snap.Nets {
						if n.State == "UP" {
							upNICs++
						}
					}
					netBadge := fmt.Sprintf("%d UP / %d", upNICs, len(snap.Nets))

					ui.Column().Style(s.Padding(7, 10, 7, 7), s.Gap(7), s.Width(s.Fill)).Children(func() {
						// Card 1: Collapsible Host Identity, OS, Kernel, Uptime & Load
						renderCollapsibleHostSectionCard(app, "system", app.T("host.sec_system"), sysBadge, false, func() {
							renderHostKVRow(app.T("host.hostname"), snap.Hostname)
							if snap.TargetLabel != "" {
								renderHostKVRow(app.T("host.endpoint"), snap.TargetLabel)
							}
							if snap.OSRelease != "" {
								renderHostKVRow(app.T("host.os"), snap.OSRelease)
							}
							if snap.KernelArch != "" && snap.KernelArch != snap.OSRelease {
								renderHostKVRow(app.T("host.kernel"), snap.KernelArch)
							}
							if snap.UptimeText != "" {
								renderHostKVRow(app.T("host.uptime"), snap.UptimeText)
							}
							if snap.LoadAvg != "" {
								coresSuffix := ""
								if snap.CPUCores > 0 {
									coresSuffix = fmt.Sprintf(" (%dC)", snap.CPUCores)
								}
								renderHostKVRow(app.T("host.load"), snap.LoadAvg+coresSuffix)
							}
						})

						// Card 2: Collapsible CPU & Memory / Swap Usage Bars
						renderCollapsibleHostSectionCard(app, "resources", app.T("host.sec_resources"), resBadge, false, func() {
							if snap.HasCPUPct {
								renderUsageMeterRow(
									"CPU",
									fmt.Sprintf("%.1f%%", snap.CPUUsagePct),
									snap.CPUUsagePct,
								)
							} else if snap.CPUCores > 0 {
								renderHostKVRow("CPU", fmt.Sprintf("%d Cores", snap.CPUCores))
							}

							if snap.MemTotalBytes > 0 {
								renderUsageMeterRow(
									app.T("host.ram"),
									fmt.Sprintf("%s / %s (%.0f%%)",
										formatByteCount(snap.MemUsedBytes),
										formatByteCount(snap.MemTotalBytes),
										snap.MemUsedPct,
									),
									snap.MemUsedPct,
								)
							}
							if snap.SwapTotalBytes > 0 {
								renderUsageMeterRow(
									"Swap",
									fmt.Sprintf("%s / %s (%.0f%%)",
										formatByteCount(snap.SwapUsedBytes),
										formatByteCount(snap.SwapTotalBytes),
										snap.SwapUsedPct,
									),
									snap.SwapUsedPct,
								)
							}
						})

						// Card 3: Collapsible Disk Space
						renderCollapsibleHostSectionCard(app, "disks", app.T("host.sec_disks"), diskBadge, false, func() {
							if len(snap.Disks) == 0 {
								ui.Text(app.T("host.no_disks")).
									Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								return
							}
							for _, d := range snap.Disks {
								disk := d
								ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
									renderUsageMeterRow(
										disk.Mount,
										fmt.Sprintf("%s / %s (%.0f%%)",
											formatByteCount(disk.UsedBytes),
											formatByteCount(disk.TotalBytes),
											disk.UsedPct,
										),
										disk.UsedPct,
									)
									ui.Text(fmt.Sprintf("%s · %s %s",
										disk.Filesystem,
										app.T("host.free"),
										formatByteCount(disk.AvailBytes),
									)).Style(
										s.Font("monospace"),
										s.FontSize(9.5),
										s.TextColor(s.Palette.TextMuted),
										s.SingleLine(true),
									)
								})
							}
						})

						// Card 4: Collapsible Categorized Tree Network Interfaces & Traffic + Copy + Physical LED Blink
						renderCollapsibleHostSectionCard(app, "network", app.T("host.sec_network"), netBadge, false, func() {
							renderCategorizedNetworkTree(app, tab, snap)
						})

						ui.Text(app.T("host.updated") + ": " + snap.UpdatedAt).
							Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
					})
				})
			})
		})
	})
}

func renderHostSectionCard(title string, body func()) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(7, 8),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(5),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
		body()
	})
}

func renderHostKVRow(k, v string) {
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Text(k).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
		ui.Text(v).Style(
			s.Font("monospace"),
			s.FontSize(10.5),
			s.SingleLine(true),
		)
	})
}

func renderUsageMeterRow(label, detail string, pct float64) {
	clamped := float32(clampPct(pct))
	barColor := s.Palette.Success
	if clamped >= 90 {
		barColor = s.Palette.Danger
	} else if clamped >= 75 {
		barColor = s.Palette.Warning
	}

	ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
			ui.Text(label).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Medium), s.SingleLine(true))
			ui.Text(detail).Style(
				s.Font("monospace"),
				s.FontSize(10),
				s.FontFeatures("tnum"),
				s.TextColor(s.Palette.TextMuted),
				s.Shrink(0),
			)
		})
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(5),
			s.Radius(2.5),
			s.Background(s.Palette.SurfaceHover),
		).Draw(func(p *ui.Painter, r ui.Rect) {
			if clamped <= 0 || r.W <= 0 || r.H <= 0 {
				return
			}
			fillW := r.W * (clamped / 100.0)
			if fillW < 2 {
				fillW = min(r.W, 2)
			}
			p.Fill(ui.Rect{X: r.X, Y: r.Y, W: fillW, H: r.H}, barColor, 2.5)
		})
	})
}

func formatCPUTimeDuration(nanos uint64) string {
	d := time.Duration(nanos)
	if d < time.Second {
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	sec := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, m, sec)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %02ds", m, sec)
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

func renderKVMHostMonitorCards(app *AppState, snap HostTelemetrySnapshot) {
	vm := snap.KVM
	if vm == nil {
		return
	}
	boolTxt := func(b bool) string {
		if b {
			return app.T("host.kvm_yes")
		}
		return app.T("host.kvm_no")
	}
	stateBadge := vm.StateText
	if stateBadge == "" {
		stateBadge = app.T("host.kvm_state_other")
	}
	resBadge := ""
	if vm.HasCPUPct && vm.MaxMemKiB > 0 {
		resBadge = fmt.Sprintf("CPU %.0f%% · RAM %.0f%%", vm.CPUUsagePct, snap.MemUsedPct)
	} else if vm.NrVirtCPU > 0 {
		resBadge = fmt.Sprintf("%d vCPU", vm.NrVirtCPU)
	}
	diskBadge := fmt.Sprintf("%d", len(vm.Disks))
	nicBadge := fmt.Sprintf("%d", len(vm.NICs))
	if len(vm.GuestIPs) > 0 {
		nicBadge = fmt.Sprintf("%d · %d IP", len(vm.NICs), len(vm.GuestIPs))
	}

	ui.Column().Style(s.Padding(7, 10, 7, 7), s.Gap(7), s.Width(s.Fill)).Children(func() {
		// Section 1: VM State & Identity
		renderCollapsibleHostSectionCard(app, "kvm_vm", app.T("host.kvm_sec_vm"), stateBadge, false, func() {
			renderHostKVRow(app.T("host.kvm_state"), stateBadge)
			if vm.DomainID > 0 {
				renderHostKVRow(app.T("host.kvm_dom_id"), fmt.Sprintf("%d", vm.DomainID))
			}
			if vm.UUID != "" {
				renderHostKVRow(app.T("host.kvm_uuid"), vm.UUID)
			}
			if vm.HostEndpoint != "" {
				renderHostKVRow(app.T("host.kvm_hypervisor"), vm.HostEndpoint)
			}
			archMach := strings.TrimSpace(vm.Arch)
			if vm.Machine != "" {
				if archMach != "" {
					archMach += " / " + vm.Machine
				} else {
					archMach = vm.Machine
				}
			}
			if archMach != "" {
				renderHostKVRow(app.T("host.kvm_arch_machine"), archMach)
			}
			if vm.Firmware != "" {
				renderHostKVRow(app.T("host.kvm_firmware"), vm.Firmware)
			}
			renderHostKVRow(app.T("host.kvm_autostart"), boolTxt(vm.Autostart))
			renderHostKVRow(app.T("host.kvm_managed_save"), boolTxt(vm.HasManagedSave))
		})

		// Section 2: vCPU & Memory
		renderCollapsibleHostSectionCard(app, "kvm_compute", app.T("host.kvm_sec_compute"), resBadge, false, func() {
			vcpuTxt := fmt.Sprintf("%d", vm.NrVirtCPU)
			if vm.MaxVCPU > int(vm.NrVirtCPU) {
				vcpuTxt = fmt.Sprintf("%d / %d", vm.NrVirtCPU, vm.MaxVCPU)
			}
			if vm.HasCPUPct {
				renderUsageMeterRow(app.T("host.kvm_vcpu")+" ("+vcpuTxt+")", fmt.Sprintf("%.1f%%", vm.CPUUsagePct), vm.CPUUsagePct)
			} else {
				renderHostKVRow(app.T("host.kvm_vcpu"), vcpuTxt)
			}
			if vm.CPUTimeNanos > 0 {
				renderHostKVRow(app.T("host.kvm_cpu_time"), formatCPUTimeDuration(vm.CPUTimeNanos))
			}
			if vm.MaxMemKiB > 0 {
				renderUsageMeterRow(
					app.T("host.kvm_memory"),
					fmt.Sprintf("%s / %s (%.0f%%)",
						formatByteCount(vm.MemoryKiB*1024),
						formatByteCount(vm.MaxMemKiB*1024),
						snap.MemUsedPct,
					),
					snap.MemUsedPct,
				)
			}
		})

		// Section 3: Virtual Disks & CD-ROMs
		renderCollapsibleHostSectionCard(app, "kvm_disks", app.T("host.kvm_sec_disks"), diskBadge, false, func() {
			if len(vm.Disks) == 0 {
				ui.Text(app.T("host.kvm_no_disks")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				return
			}
			for _, d := range vm.Disks {
				disk := d
				ui.Column().Style(s.Gap(1.5), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Width(s.Fill)).Children(func() {
						devLbl := disk.TargetDev
						if devLbl == "" {
							devLbl = disk.Device
						}
						ui.Text(devLbl).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold))
						meta := strings.TrimSpace(disk.Bus)
						if disk.DriverType != "" {
							if meta != "" {
								meta += " · " + disk.DriverType
							} else {
								meta = disk.DriverType
							}
						}
						if disk.Device != "" && disk.Device != "disk" {
							meta = disk.Device + " · " + meta
						}
						if meta != "" {
							ui.Text(meta).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
						}
						ui.Spacer()
						if disk.ReadOnly {
							ui.Text(app.T("host.kvm_ro")).Style(
								s.Font("monospace"),
								s.FontSize(8.5),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Warning),
								s.Background(s.Palette.Warning.Alpha(0.14)),
								s.Padding(0.5, 3.5),
								s.Radius(3),
							)
						}
					})
					if disk.SourceFile != "" {
						ui.Text(disk.SourceFile).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.SingleLine(true),
						)
					}
				})
			}
		})

		// Section 4: Virtual NICs & Guest IPs
		renderCollapsibleHostSectionCard(app, "kvm_nics", app.T("host.kvm_sec_nics"), nicBadge, false, func() {
			if len(vm.GuestIPs) > 0 {
				renderHostKVRow(app.T("host.kvm_guest_ips"), strings.Join(vm.GuestIPs, ", "))
			} else if vm.State.IsActive() {
				renderHostKVRow(app.T("host.kvm_guest_ips"), app.T("host.kvm_ip_pending"))
			}
			if len(vm.NICs) == 0 {
				ui.Text(app.T("host.kvm_no_nics")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				return
			}
			for _, n := range vm.NICs {
				nic := n
				linkState := strings.ToUpper(nic.LinkState)
				if linkState == "" {
					linkState = "UP"
				}
				linkCol := s.Palette.Success
				if linkState == "DOWN" {
					linkCol = s.Palette.TextMuted
				}
				ui.Column().Style(s.Gap(1.5), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Align(s.Center), s.Gap(5), s.Width(s.Fill)).Children(func() {
						src := nic.Source
						if src == "" {
							src = nic.Type
						}
						ui.Text(src).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Semibold))
						if nic.Model != "" {
							ui.Text(nic.Model).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
						}
						ui.Spacer()
						ui.Text(linkState).Style(s.Font("monospace"), s.FontSize(9), s.FontWeight(s.Bold), s.TextColor(linkCol))
					})
					if nic.MAC != "" {
						ui.Text(nic.MAC).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
			}
		})

		// Section 5: Display & Console Channels
		renderCollapsibleHostSectionCard(app, "kvm_channels", app.T("host.kvm_sec_channels"), fmt.Sprintf("%d", len(vm.Graphics)), false, func() {
			if len(vm.Graphics) == 0 {
				ui.Text(app.T("host.kvm_no_graphics")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
			} else {
				for _, g := range vm.Graphics {
					gType := strings.ToUpper(g.Type)
					addr := g.Listen
					if g.Port > 0 {
						if addr == "" {
							addr = fmt.Sprintf(":%d", g.Port)
						} else {
							addr = fmt.Sprintf("%s:%d", addr, g.Port)
						}
					} else if g.Socket != "" {
						addr = g.Socket
					} else if g.AutoPort {
						addr = "auto"
					}
					renderHostKVRow(gType, addr)
				}
			}
			serVal := app.T("host.kvm_not_configured")
			if vm.HasSerialConsole {
				serVal = app.T("host.kvm_configured")
			}
			gaVal := app.T("host.kvm_not_configured")
			if vm.HasQemuGuestAgent {
				gaVal = app.T("host.kvm_configured")
			}
			renderHostKVRow(app.T("host.kvm_serial_console"), serVal)
			renderHostKVRow(app.T("host.kvm_guest_agent"), gaVal)
		})

		ui.Text(app.T("host.updated") + ": " + snap.UpdatedAt).
			Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
	})
}
