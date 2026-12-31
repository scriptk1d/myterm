/**
 * @file target_os.go
 * @brief Per-tab runtime OS detection (`windows` vs `darwin` vs `linux`) using zero-RTT SSH handshake banners,
 *        SFTP drive-root paths, terminal RX stream banners, and polyglot probes; automatic sub-tab migration away
 *        from incompatible POSIX-only panels on Windows/macOS targets; and sub-250ms `.NET` + `cmd.exe` Windows host telemetry.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/opsprobe"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

func ensureTabTargetOSSignal(tab *TabSession) *ui.Signal[string] {
	if tab == nil {
		return nil
	}
	if tab.TargetOS == nil {
		initOS := inferInitialTabTargetOS(tab)
		if initOS != "" {
			tab.targetOSAtomic.Store(initOS)
		}
		tab.TargetOS = ui.NewSignal(initOS)
	}
	return tab.TargetOS
}

func inferInitialTabTargetOSSafe(tab *TabSession) string {
	if tab == nil {
		return opsprobe.NormalizeTargetOS(runtime.GOOS)
	}
	if tab.IsLocalTerm {
		if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
			return norm
		}
		return "linux"
	}
	scheme := ExtractURIScheme(tab.RawURI)
	switch scheme {
	case "rdp", "rdps", "rdp-ps":
		return "windows"
	case "mydesk", "mydesk-sh":
		if md, ok := tab.Session().(*mydesk.ClientSession); ok && md != nil {
			return md.RemoteOSName()
		}
		if tab.App != nil {
			if md := tab.App.ResolveTabMyDeskClient(tab); md != nil {
				return md.RemoteOSName()
			}
		}
	case "ssh", "sftp":
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			if bannerOS := sshSess.DetectedServerOS(); bannerOS != "" {
				return bannerOS
			}
		}
		if isWindowsDriveStylePath(tab.CurrentWorkDir()) {
			return "windows"
		}
	}
	return ""
}

func inferInitialTabTargetOS(tab *TabSession) string {
	if inferred := inferInitialTabTargetOSSafe(tab); inferred != "" {
		return inferred
	}
	if tab != nil && tab.HostInfo != nil {
		hi := tab.HostInfo.Peek()
		if norm := opsprobe.NormalizeTargetOS(hi.OSRelease + " " + hi.KernelArch); norm != "" {
			return norm
		}
	}
	return ""
}

// DetectTargetOSFromTerminalBanner inspects initial terminal RX stream chunks for unambiguous Windows shell banners
// (such as `Microsoft Windows [Version 10.0...]`, `(c) Microsoft Corporation`, `Windows PowerShell`, or `C:\Users\`).
func DetectTargetOSFromTerminalBanner(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	sample := payload
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	s := string(sample)
	low := strings.ToLower(s)
	if strings.Contains(low, "microsoft windows [version") ||
		strings.Contains(low, "(c) microsoft corporation") ||
		strings.Contains(low, "windows powershell") ||
		strings.Contains(s, `C:\Users\`) ||
		strings.Contains(s, `C:\Windows\`) ||
		strings.Contains(s, `PS C:\`) {
		return "windows"
	}
	if strings.Contains(s, "Darwin Kernel Version") ||
		(strings.Contains(s, "Darwin ") && strings.Contains(low, "root:xnu-")) {
		return "darwin"
	}
	return ""
}

// ResolveTabTargetOS reactively returns the normalized target operating system (`"windows"`, `"darwin"`, or `"linux"`)
// for `tab` (or the local workstation OS when `tab == nil`), subscribing the caller to `tab.TargetOS`.
func ResolveTabTargetOS(tab *TabSession) string {
	if tab == nil {
		if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
			return norm
		}
		return "linux"
	}
	sig := ensureTabTargetOSSignal(tab)
	val := strings.TrimSpace(sig.Get())
	if val != "" {
		return val
	}
	if inferred := inferInitialTabTargetOSSafe(tab); inferred != "" {
		return inferred
	}
	return "linux"
}

// PeekTabTargetOS returns the target operating system (`"windows"`, `"darwin"`, or `"linux"`) without reactive tracking.
func PeekTabTargetOS(tab *TabSession) string {
	if tab == nil {
		if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
			return norm
		}
		return "linux"
	}
	if raw := tab.targetOSAtomic.Load(); raw != nil {
		if val, ok := raw.(string); ok && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	if inferred := inferInitialTabTargetOSSafe(tab); inferred != "" {
		return inferred
	}
	return "linux"
}

// IsTabTargetOSConfirmed reports whether `tab`'s TargetOS has already been explicitly determined
// (rather than falling back to the default `"linux"` placeholder before SSH probing completes).
func IsTabTargetOSConfirmed(tab *TabSession) bool {
	if tab == nil || tab.IsLocalTerm {
		return true
	}
	if raw := tab.targetOSAtomic.Load(); raw != nil {
		if val, ok := raw.(string); ok && strings.TrimSpace(val) != "" {
			return true
		}
	}
	return inferInitialTabTargetOSSafe(tab) != ""
}

// IsTabWindowsTarget reports whether `tab` targets a local or remote Windows environment (non-reactive).
func IsTabWindowsTarget(tab *TabSession) bool {
	return PeekTabTargetOS(tab) == "windows"
}

// SanitizeOpsSubTabForOS maps an Ops panel sub-tab ID to the closest native equivalent for `targetOS`
// so Linux-only tabs (`systemd`, `tmux`, `cron`) never remain active on Windows or macOS sessions.
func SanitizeOpsSubTabForOS(subTab, targetOS string) string {
	switch targetOS {
	case "windows":
		switch subTab {
		case "systemd", "launchd":
			return "win_services"
		case "tmux":
			return "wsl"
		case "cron":
			return "win_tasks"
		case "containers", "vms", "k8s", "win_services", "wsl", "win_tasks":
			return subTab
		default:
			return "containers"
		}
	case "darwin":
		switch subTab {
		case "systemd", "win_services":
			return "launchd"
		case "wsl":
			return "tmux"
		case "win_tasks":
			return "cron"
		case "containers", "vms", "k8s", "launchd", "tmux", "cron":
			return subTab
		default:
			return "containers"
		}
	default: // linux / bsd
		switch subTab {
		case "win_services", "launchd":
			return "systemd"
		case "wsl":
			return "tmux"
		case "win_tasks":
			return "cron"
		case "containers", "vms", "systemd", "k8s", "tmux", "cron":
			return subTab
		default:
			return "containers"
		}
	}
}

// SetTabTargetOS updates `tab.TargetOS` and immediately adapts `tab.OpsState` to remove incompatible POSIX/Windows state.
func (a *AppState) SetTabTargetOS(tab *TabSession, osName string) {
	if tab == nil {
		return
	}
	norm := opsprobe.NormalizeTargetOS(osName)
	if norm == "" {
		return
	}
	if norm == "windows" {
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			sshSess.DisableRemoteAgent()
		}
	}
	sig := ensureTabTargetOSSignal(tab)
	prev := sig.Peek()
	tab.targetOSAtomic.Store(norm)
	sig.Set(norm)

	if tab.OpsState != nil {
		ops := tab.OpsState
		curSub := ops.SubTab.Peek()
		nextSub := SanitizeOpsSubTabForOS(curSub, norm)
		if nextSub != curSub {
			ops.SubTab.Set(nextSub)
		}
		if norm == "windows" {
			ops.PermDenied.Set(nil)
			ops.UseSudo.Set(false)
			if strings.HasPrefix(ops.SocketPath.Peek(), "/") || strings.HasPrefix(ops.SocketPath.Peek(), "unix://") {
				ops.SocketPath.Set("")
			}
			switch ops.PreferredRuntime.Peek() {
			case "crictl", "incus", "lxc":
				ops.PreferredRuntime.Set("auto")
			}
		}
		if prev != norm {
			ops.secondaryCountsWarmed.Store(false)
		}
		if (prev != "" || tab.Session() != nil) && prev != norm && a != nil {
			a.RefreshActiveOpsSubTab(tab)
			if a.OpsExecHook == nil && a.OpsDialUnixHook == nil && (tab.IsLocalTerm || tab.Session() != nil) {
				a.EnsureOpsSecondaryCountsWarmed(tab)
			}
		}
	}
}

// RefreshActiveOpsSubTab triggers a live refresh for whichever Ops sub-tab is currently selected on `tab`.
func (a *AppState) RefreshActiveOpsSubTab(tab *TabSession) {
	if a == nil || tab == nil || tab.OpsState == nil {
		return
	}
	switch tab.OpsState.SubTab.Peek() {
	case "win_services":
		a.RefreshTabWindowsServices(tab)
	case "win_tasks":
		a.RefreshTabWindowsTasks(tab)
	case "wsl":
		a.RefreshTabWSLDistros(tab)
	case "launchd":
		a.RefreshTabLaunchdServices(tab)
	case "systemd":
		a.RefreshTabSystemdUnits(tab)
	case "k8s":
		a.RefreshTabK8sPods(tab)
	case "tmux":
		a.RefreshTabTmuxSessions(tab)
	case "cron":
		a.RefreshTabCrontabs(tab)
	default:
		a.RefreshServerWorkloads(tab)
	}
}

// EnsureTabTargetOSDetected probes remote SSH tabs once using the zero-RTT SSH banner or polyglot OS detector if `TargetOS` is not yet known.
func (a *AppState) EnsureTabTargetOSDetected(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	sig := ensureTabTargetOSSignal(tab)
	if sig.Peek() != "" {
		return
	}
	if inferred := inferInitialTabTargetOS(tab); inferred != "" {
		a.SetTabTargetOS(tab, inferred)
		return
	}
	ps := tab.Session()
	sshSess, isSSH := ps.(*protocol.SSHSession)
	if !isSSH && a.OpsExecHook == nil {
		return
	}
	if !tab.osProbeInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer tab.osProbeInFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		var out string
		var err error
		probeCmd := opsprobe.BuildTargetOSDetectCommand()
		if a.OpsExecHook != nil {
			out, err = a.OpsExecHook(ctx, tab, probeCmd)
		} else if sshSess != nil {
			out, err = sshSess.ExecCommand(ctx, probeCmd)
		}
		detected := opsprobe.ParseTargetOSOutput(out)
		if detected == "" && err == nil {
			detected = "linux"
		}
		if detected != "" {
			a.PostUI(func() {
				a.SetTabTargetOS(tab, detected)
				if detected == "windows" {
					a.RefreshActiveHostTelemetry(tab)
				}
			})
		}
	}()
}

// windowsHostProbeScript collects OS caption, uptime, CPU load %, physical RAM, pagefile/swap, fixed drives, and NIC stats on Windows
// in < 250ms using .NET BCL (`DriveInfo`, `NetworkInterface`, Registry `ProcessorNameString`) + fast `Win32_OperatingSystem`
// without triggering slow 2s `Win32_Processor.LoadPercentage` WMI stalls or 3s `NetAdapter`/`NetTCPIP` CDXML module cold loads.
const windowsHostProbeScript = `$ErrorActionPreference='SilentlyContinue'
$hostName = [System.Net.Dns]::GetHostName()
$arch = if ($env:PROCESSOR_ARCHITECTURE) { "windows/" + $env:PROCESSOR_ARCHITECTURE.ToLower() } else { "windows/amd64" }
$cores = [math]::Max(1, [Environment]::ProcessorCount)
$cpuName = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name ProcessorNameString -ErrorAction SilentlyContinue).ProcessorNameString
if (-not $cpuName) { $cpuName = "Windows Processor" } else { $cpuName = ([string]$cpuName).Trim() }
$os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 3
if (-not $os -and (Get-Command Get-WmiObject -ErrorAction SilentlyContinue)) { $os = Get-WmiObject Win32_OperatingSystem }
$caption = if ($os -and $os.Caption) { ("{0} ({1})" -f ([string]$os.Caption).Trim(), ([string]$os.Version).Trim()).Trim() } else { ([System.Environment]::OSVersion.VersionString) }
$upSec = 0
if ($os -and $os.LastBootUpTime) {
    try { $upSec = [int64]((Get-Date) - [datetime]$os.LastBootUpTime).TotalSeconds } catch {}
}
if ($upSec -le 0) {
    try { $upSec = [int64]([System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency) } catch {}
}
$cpuLoad = 0.0
$perf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -OperationTimeoutSec 2
if (-not $perf -and (Get-Command Get-WmiObject -ErrorAction SilentlyContinue)) {
    $perf = Get-WmiObject Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
}
if ($perf -and $null -ne $perf.PercentProcessorTime) {
    $cpuLoad = [math]::Min(100.0, [math]::Max(0.0, [math]::Round([double]$perf.PercentProcessorTime, 1)))
}
$totMemBytes = if ($os -and $os.TotalVisibleMemorySize) { [uint64]$os.TotalVisibleMemorySize * 1024 } else { 0 }
$freeMemBytes = if ($os -and $os.FreePhysicalMemory) { [uint64]$os.FreePhysicalMemory * 1024 } else { 0 }
$totVirtBytes = if ($os -and $os.TotalVirtualMemorySize) { [uint64]$os.TotalVirtualMemorySize * 1024 } else { 0 }
$freeVirtBytes = if ($os -and $os.FreeVirtualMemory) { [uint64]$os.FreeVirtualMemory * 1024 } else { 0 }
$swapTot = if ($totVirtBytes -gt $totMemBytes) { $totVirtBytes - $totMemBytes } else { 0 }
$swapFree = if ($freeVirtBytes -gt $freeMemBytes) { $freeVirtBytes - $freeMemBytes } else { 0 }
Write-Output ("@@WIN_META@@|{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $hostName, $caption, $arch, $upSec, $cores, ($cpuName -replace '\|','/'), $cpuLoad)
Write-Output ("@@WIN_MEM@@|{0}|{1}|{2}|{3}" -f $totMemBytes, $freeMemBytes, $swapTot, $swapFree)
[System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object {
    $sz = [uint64]$_.TotalSize
    if ($sz -gt 0) {
        $used = $sz - [uint64]$_.TotalFreeSpace
        $mnt = ($_.Name).TrimEnd('\')
        $fs = if ($_.DriveFormat) { $_.DriveFormat } else { 'NTFS' }
        Write-Output ("@@WIN_DISK@@|{0}|{1}|{2}|{3}" -f $mnt, $fs, $sz, $used)
    }
}
[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } | ForEach-Object {
    $ifName = $_.Name -replace '\|','/'
    $rx = [uint64]0; $tx = [uint64]0
    try {
        $st = $_.GetIPStatistics()
        if ($st) { $rx = [uint64]$st.BytesReceived; $tx = [uint64]$st.BytesSent }
    } catch {
        try {
            $st4 = $_.GetIPv4Statistics()
            if ($st4) { $rx = [uint64]$st4.BytesReceived; $tx = [uint64]$st4.BytesSent }
        } catch {}
    }
    $ipList = @()
    try {
        $ipProps = $_.GetIPProperties()
        if ($ipProps) {
            foreach ($ua in $ipProps.UnicastAddresses) {
                $aStr = $ua.Address.IPAddressToString
                if ($aStr -and -not $aStr.StartsWith('fe80:') -and -not $aStr.StartsWith('169.254.')) {
                    $pfx = $ua.PrefixLength
                    if ($pfx -gt 0) { $ipList += ("{0}/{1}" -f $aStr, $pfx) } else { $ipList += $aStr }
                }
            }
        }
    } catch {}
    $ips = $ipList -join ","
    $hw = if ($_.NetworkInterfaceType -match 'Ethernet|Wireless80211|GigabitEthernet') { "physical" } else { "" }
    $mac = ""
    try {
        $macBytes = $_.GetPhysicalAddress().GetAddressBytes()
        if ($macBytes -and $macBytes.Length -ge 6) {
            $mac = ($macBytes | ForEach-Object { $_.ToString("x2") }) -join ':'
        }
    } catch {}
    $spd = if ($_.Speed -ge 1000000000) { "{0} Gbps" -f [math]::Round($_.Speed / 1000000000.0, 1) } elseif ($_.Speed -ge 1000000) { "{0} Mbps" -f [int]($_.Speed / 1000000) } else { "" }
    $dsc = ([string]$_.Description) -replace '\|','/'
    Write-Output ("@@WIN_NET@@|{0}|UP|{1}|{2}|{3}|{4}|{5}|{6}|{7}" -f $ifName, $rx, $tx, $ips, $hw, $mac, $spd, $dsc)
}`

// windowsCmdHostProbeFallback is a quote-free pure `cmd.exe` telemetry probe executed automatically
// if PowerShell (`powershell.exe` and `pwsh.exe`) is blocked by AppLocker or Group Policy on a Windows SSH target.
const windowsCmdHostProbeFallback = `echo @@WIN_CMD_HOST@@ & hostname & ver & echo @@WIN_CMD_WMIC_OS@@ & wmic os get Caption,Version,TotalVisibleMemorySize,FreePhysicalMemory,TotalVirtualMemorySize,FreeVirtualMemory /format:list 2>nul & echo @@WIN_CMD_WMIC_DISK@@ & wmic logicaldisk where DriveType=3 get DeviceID,FileSystem,FreeSpace,Size /format:list 2>nul & echo @@WIN_CMD_IPCFG@@ & ipconfig & echo @@WIN_CMD_END@@`

func formatWindowsUptimeSeconds(sec int64) string {
	if sec <= 0 {
		return "—"
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", max(int64(1), mins))
}

// ParseWindowsHostProbeOutput parses `windowsHostProbeScript` (or `windowsCmdHostProbeFallback`) stdout into a complete `HostTelemetrySnapshot`.
func ParseWindowsHostProbeOutput(raw string, delta *HostDeltaState, now time.Time) HostTelemetrySnapshot {
	clean := opsprobe.StripUTF16Nulls(raw)
	if strings.Contains(clean, "@@WIN_CMD_HOST@@") && !strings.Contains(clean, "@@WIN_META@@") {
		return parseWindowsCmdFallbackHostProbe(clean, now)
	}
	snap := HostTelemetrySnapshot{
		UpdatedAt: now.Format("15:04:05"),
	}
	var netSamples map[string][2]uint64

	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "@@WIN_META@@":
			if len(parts) >= 8 {
				snap.Hostname = strings.TrimSpace(parts[1])
				snap.OSRelease = strings.TrimSpace(parts[2])
				snap.KernelArch = strings.TrimSpace(parts[3])
				upSec, _ := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64)
				snap.UptimeText = formatWindowsUptimeSeconds(upSec)
				snap.CPUCores, _ = strconv.Atoi(strings.TrimSpace(parts[5]))
				snap.LoadAvg = strings.TrimSpace(parts[6])
				if cpuPct, err := strconv.ParseFloat(strings.TrimSpace(parts[7]), 64); err == nil {
					snap.CPUUsagePct = cpuPct
					snap.HasCPUPct = true
				}
			}
		case "@@WIN_MEM@@":
			if len(parts) >= 5 {
				tot, _ := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
				avail, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
				swTot, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
				swFree, _ := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
				snap.MemTotalBytes = tot
				snap.MemAvailBytes = avail
				if tot >= avail && tot > 0 {
					snap.MemUsedBytes = tot - avail
					snap.MemUsedPct = (float64(snap.MemUsedBytes) / float64(tot)) * 100.0
				}
				snap.SwapTotalBytes = swTot
				if swTot >= swFree && swTot > 0 {
					snap.SwapUsedBytes = swTot - swFree
					snap.SwapUsedPct = (float64(snap.SwapUsedBytes) / float64(swTot)) * 100.0
				}
			}
		case "@@WIN_DISK@@":
			if len(parts) >= 5 {
				tot, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
				used, _ := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
				if tot > 0 {
					pct := (float64(used) / float64(tot)) * 100.0
					snap.Disks = append(snap.Disks, HostDiskInfo{
						Mount:      strings.TrimSpace(parts[1]),
						Filesystem: strings.TrimSpace(parts[2]),
						TotalBytes: tot,
						UsedBytes:  used,
						AvailBytes: max(uint64(0), tot-used),
						UsedPct:    pct,
					})
				}
			}
		case "@@WIN_NET@@":
			if len(parts) >= 6 {
				name := strings.TrimSpace(parts[1])
				st := strings.TrimSpace(parts[2])
				rx, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
				tx, _ := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
				var ips []string
				for _, ip := range strings.Split(strings.TrimSpace(parts[5]), ",") {
					if ip = strings.TrimSpace(ip); ip != "" {
						ips = append(ips, ip)
					}
				}
				if netSamples == nil {
					netSamples = make(map[string][2]uint64)
				}
				netSamples[name] = [2]uint64{rx, tx}
				hwHint, macStr, spdStr, descStr := "", "", "", ""
				if len(parts) >= 7 {
					hwHint = strings.TrimSpace(parts[6])
				}
				if len(parts) >= 8 {
					macStr = strings.TrimSpace(parts[7])
				}
				if len(parts) >= 9 {
					spdStr = strings.TrimSpace(parts[8])
				}
				if len(parts) >= 10 {
					descStr = strings.TrimSpace(parts[9])
				}
				snap.Nets = append(snap.Nets, HostNetInterface{
					Name:        name,
					Kind:        ClassifyNetInterfaceKind(name, hwHint, descStr),
					MAC:         macStr,
					SpeedText:   spdStr,
					State:       st,
					Addrs:       ips,
					RXBytes:     rx,
					TXBytes:     tx,
					CanBlinkLED: false,
				})
			}
		}
	}

	if delta != nil && len(netSamples) > 0 {
		delta.mu.Lock()
		if !delta.prevSampleT.IsZero() && delta.prevNetRX != nil && delta.prevNetTX != nil {
			dt := now.Sub(delta.prevSampleT).Seconds()
			if dt >= 0.2 {
				for i := range snap.Nets {
					nm := snap.Nets[i].Name
					if prevRX, ok := delta.prevNetRX[nm]; ok && snap.Nets[i].RXBytes >= prevRX {
						snap.Nets[i].RXRateBps = float64(snap.Nets[i].RXBytes-prevRX) / dt
					}
					if prevTX, ok := delta.prevNetTX[nm]; ok && snap.Nets[i].TXBytes >= prevTX {
						snap.Nets[i].TXRateBps = float64(snap.Nets[i].TXBytes-prevTX) / dt
					}
				}
			}
		}
		if delta.prevNetRX == nil {
			delta.prevNetRX = make(map[string]uint64)
		}
		if delta.prevNetTX == nil {
			delta.prevNetTX = make(map[string]uint64)
		}
		for nm, pair := range netSamples {
			delta.prevNetRX[nm] = pair[0]
			delta.prevNetTX[nm] = pair[1]
		}
		delta.prevSampleT = now
		delta.mu.Unlock()
	}
	return snap
}

func parseWindowsCmdFallbackHostProbe(clean string, now time.Time) HostTelemetrySnapshot {
	snap := HostTelemetrySnapshot{
		KernelArch: "windows/amd64",
		OSRelease:  "Microsoft Windows",
		CPUCores:   1,
		UpdatedAt:  now.Format("15:04:05"),
	}
	sec := ""
	var curDiskMount, curDiskFS string
	var curDiskSize, curDiskFree uint64
	flushDisk := func() {
		if curDiskMount != "" && curDiskSize > 0 {
			used := uint64(0)
			if curDiskSize >= curDiskFree {
				used = curDiskSize - curDiskFree
			}
			if curDiskFS == "" {
				curDiskFS = "NTFS"
			}
			snap.Disks = append(snap.Disks, HostDiskInfo{
				Mount:      curDiskMount,
				Filesystem: curDiskFS,
				TotalBytes: curDiskSize,
				UsedBytes:  used,
				AvailBytes: curDiskFree,
				UsedPct:    (float64(used) / float64(curDiskSize)) * 100.0,
			})
		}
		curDiskMount, curDiskFS = "", ""
		curDiskSize, curDiskFree = 0, 0
	}

	var curAdapter string
	var curIPs []string
	flushAdapter := func() {
		if curAdapter != "" && len(curIPs) > 0 {
			snap.Nets = append(snap.Nets, HostNetInterface{
				Name:  curAdapter,
				Kind:  ClassifyNetInterfaceKind(curAdapter, "", ""),
				State: "UP",
				Addrs: append([]string(nil), curIPs...),
			})
		}
		curAdapter = ""
		curIPs = nil
	}

	var osCaption, osVer string
	var totKB, freeKB uint64
	for _, rawLine := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "@@WIN_CMD_") && strings.HasSuffix(trimmed, "@@") {
			flushDisk()
			flushAdapter()
			sec = trimmed
			continue
		}
		switch sec {
		case "@@WIN_CMD_HOST@@":
			if strings.Contains(strings.ToLower(trimmed), "microsoft windows") {
				snap.OSRelease = trimmed
			} else if snap.Hostname == "" {
				snap.Hostname = trimmed
			}
		case "@@WIN_CMD_WMIC_OS@@":
			k, v, ok := strings.Cut(trimmed, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Caption":
				osCaption = strings.TrimSpace(v)
			case "Version":
				osVer = strings.TrimSpace(v)
			case "TotalVisibleMemorySize":
				totKB, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			case "FreePhysicalMemory":
				freeKB, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			}
		case "@@WIN_CMD_WMIC_DISK@@":
			k, v, ok := strings.Cut(trimmed, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "DeviceID":
				if curDiskMount != "" {
					flushDisk()
				}
				curDiskMount = strings.TrimSpace(v)
			case "FileSystem":
				curDiskFS = strings.TrimSpace(v)
			case "FreeSpace":
				curDiskFree, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			case "Size":
				curDiskSize, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			}
		case "@@WIN_CMD_IPCFG@@":
			if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") && strings.HasSuffix(trimmed, ":") {
				flushAdapter()
				curAdapter = strings.TrimSuffix(trimmed, ":")
			} else if strings.Contains(strings.ToLower(trimmed), "ipv4") {
				if idx := strings.LastIndex(trimmed, ":"); idx >= 0 {
					ip := strings.TrimSpace(strings.TrimSuffix(trimmed[idx+1:], "(Preferred)"))
					if ip != "" {
						curIPs = append(curIPs, ip)
					}
				}
			}
		}
	}
	flushDisk()
	flushAdapter()
	if osCaption != "" {
		if osVer != "" {
			snap.OSRelease = osCaption + " (" + osVer + ")"
		} else {
			snap.OSRelease = osCaption
		}
	}
	if totKB > 0 {
		snap.MemTotalBytes = totKB * 1024
		snap.MemAvailBytes = freeKB * 1024
		if totKB >= freeKB {
			snap.MemUsedBytes = (totKB - freeKB) * 1024
			snap.MemUsedPct = (float64(snap.MemUsedBytes) / float64(snap.MemTotalBytes)) * 100.0
		}
	}
	return snap
}

func collectLocalWindowsHostTelemetry(ctx context.Context, delta *HostDeltaState, now time.Time) (HostTelemetrySnapshot, bool) {
	if nativeSnap, ok := collectLocalWindowsHostTelemetryNative(delta, now); ok {
		return nativeSnap, true
	}
	out, err := sysfallback.ExecHostWindowsPowerShellWithFallback(
		ctx,
		windowsHostProbeScript,
		windowsCmdHostProbeFallback,
		nil,
	)
	if err != nil && strings.TrimSpace(out) == "" {
		return HostTelemetrySnapshot{}, false
	}
	snap := ParseWindowsHostProbeOutput(out, delta, now)
	return snap, snap.Hostname != "" || snap.MemTotalBytes > 0
}
