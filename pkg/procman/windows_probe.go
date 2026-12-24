/**
 * @file windows_probe.go
 * @brief Sub-second pure-Go Windows process table (`Get-Process` real-time CPU% delta with `tasklist /FO CSV /NH` cmd.exe fallback)
 *        and listening TCP/UDP socket (`netstat.exe -ano` / `Get-NetTCPConnection`) inspector and validated `Stop-Process` / `taskkill` builders.
 * @ingroup procman
 */
package procman

import (
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"

	"myterm/pkg/sysfallback"
)

// WindowsInspectScript is a fast (< 350ms), read-only PowerShell script querying all Windows processes
// (with real-time 0..100% CPU utilization measured over a 90ms `TotalProcessorTime` tick delta divided by logical processor count)
// and listening TCP/UDP sockets via native `netstat.exe -ano` (avoiding 2.5s `NetTCPIP` CDXML CIM module cold-load delays over SSH).
const WindowsInspectScript = `$ErrorActionPreference='SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 3
if (-not $os -and (Get-Command Get-WmiObject -ErrorAction SilentlyContinue)) {
    $os = Get-WmiObject Win32_OperatingSystem
}
$totalKB = if ($os -and $os.TotalVisibleMemorySize -gt 0) { [double]$os.TotalVisibleMemorySize } else { 16777216.0 }
$cores = [math]::Max(1, [Environment]::ProcessorCount)
$t0 = @{}
$sw = [System.Diagnostics.Stopwatch]::StartNew()
[System.Diagnostics.Process]::GetProcesses() | ForEach-Object {
    try { $t0[$_.Id] = $_.TotalProcessorTime.Ticks } catch {}
}
Start-Sleep -Milliseconds 90
$procs = [System.Diagnostics.Process]::GetProcesses()
$sw.Stop()
$wallTicks = [math]::Max(10000.0, [double]$sw.Elapsed.Ticks)
Write-Output '@@PROCMAN_WIN_PS@@'
$procs | Sort-Object -Property WorkingSet64 -Descending | ForEach-Object {
    $id = $_.Id
    if ($id -le 0) { return }
    $wsKB = [int64]($_.WorkingSet64 / 1024)
    $memPct = [math]::Round(($wsKB / $totalKB) * 100.0, 1)
    $cpuPct = 0.0
    try {
        if ($t0.ContainsKey($id)) {
            $dt = [double]($_.TotalProcessorTime.Ticks - $t0[$id])
            if ($dt -gt 0) {
                $cpuPct = [math]::Min(100.0, [math]::Max(0.0, [math]::Round((($dt / $wallTicks) * 100.0) / $cores, 1)))
            }
        }
    } catch {}
    $st = 'RUN'
    try { if (-not $_.Responding) { $st = 'NR' } } catch {}
    $pName = $_.ProcessName
    $cmd = $pName
    try {
        $mp = $_.MainModule.FileName
        if ($mp) { $cmd = ($mp -replace '\|','/') }
    } catch {}
    Write-Output ('{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $id, $pName, $cpuPct, $memPct, $wsKB, $st, $cmd)
}
Write-Output '@@PROCMAN_WIN_PORTS@@'
if (Get-Command netstat.exe -ErrorAction SilentlyContinue) {
    Write-Output '##WIN_NETSTAT##'
    netstat.exe -ano
} elseif (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    Write-Output '##WIN_NETTCP##'
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Output ('tcp|{0}|{1}|{2}' -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess)
    }
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Output ('udp|{0}|{1}|{2}' -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess)
    }
}
Write-Output '@@PROCMAN_END@@'`

// WindowsCmdFallbackInspectCommand is a pure `cmd.exe` fallback command executed automatically when
// PowerShell (`powershell.exe` / `pwsh.exe`) is absent or blocked by AppLocker / Group Policy on a Windows host or target.
const WindowsCmdFallbackInspectCommand = `echo @@PROCMAN_WIN_CMD_PS@@ & tasklist /FO CSV /NH & echo @@PROCMAN_WIN_PORTS@@ & echo ##WIN_NETSTAT## & netstat -ano & echo @@PROCMAN_END@@`

func parseTasklistMemKB(raw string) int64 {
	// Handles locale-formatted numbers such as "42,180 K", "42.180 K", "42 180 KB", "42180"
	var digits strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			digits.WriteByte(c)
		}
	}
	if digits.Len() == 0 {
		return 0
	}
	v, _ := strconv.ParseInt(digits.String(), 10, 64)
	return v
}

func isLocalizedNetstatListenState(stateTok, remAddr string) bool {
	up := strings.ToUpper(strings.TrimSpace(stateTok))
	switch up {
	case "LISTENING", "LISTEN":
		return true
	case "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECEIVED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "LAST_ACK", "BOUND":
		return false
	}
	switch strings.TrimSpace(stateTok) {
	case "\u4fa6\u542c", "\u63a5\u807d", "\u76e3\u807d", "\u5f85\u3061\u53d7\u3051":
		return true
	}
	// Language-neutral structural check: on every localized Windows `netstat -ano`,
	// TCP listening sockets have a `:0` or `:*` foreign port (`0.0.0.0:0` or `[::]:0`)!
	return strings.HasSuffix(remAddr, ":0") || strings.HasSuffix(remAddr, ":*")
}

// ParseWindowsSnapshot parses stdout from either `WindowsInspectScript` (PowerShell) or `WindowsCmdFallbackInspectCommand` (`tasklist` + `netstat`),
// normalizing UTF-8, UTF-16LE, and GB18030/GBK/CP936 Chinese paths and process names automatically.
func ParseWindowsSnapshot(raw string) Snapshot {
	var snap Snapshot
	section := ""
	portFmt := ""
	pidNames := make(map[int]string, 256)
	pidExes := make(map[int]string, 256)

	clean := sysfallback.NormalizeWindowsText(raw)
	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		switch trimmed {
		case "@@PROCMAN_WIN_PS@@":
			section = "ps"
			continue
		case "@@PROCMAN_WIN_CMD_PS@@":
			section = "cmd_ps"
			continue
		case "@@PROCMAN_WIN_PORTS@@":
			section = "ports"
			continue
		case "@@PROCMAN_END@@":
			section = ""
			continue
		}

		switch section {
		case "ps":
			parts := strings.SplitN(trimmed, "|", 7)
			if len(parts) < 7 {
				continue
			}
			pid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil || pid <= 0 {
				continue
			}
			procName := strings.TrimSpace(parts[1])
			cpuVal, _ := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
			if cpuVal < 0 {
				cpuVal = 0
			}
			memPct, _ := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
			rssKB, _ := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64)
			st := strings.TrimSpace(parts[5])
			cmd := strings.TrimSpace(parts[6])
			if cmd == "" {
				cmd = procName
			}
			if IsSelfProbeProcessCommand(cmd) {
				continue
			}
			pidNames[pid] = procName
			if cmd != procName {
				pidExes[pid] = cmd
			}
			snap.Processes = append(snap.Processes, ProcessEntry{
				ExePath: pidExes[pid],
				PID:     pid,
				User:    procName,
				CPUPct:  cpuVal,
				MemPct:  memPct,
				RSSKB:   rssKB,
				State:   st,
				Command: cmd,
			})

		case "cmd_ps":
			// CSV row from `tasklist /FO CSV /NH`: `"sshd.exe","1840","Services","0","12,480 K"`
			r := csv.NewReader(strings.NewReader(trimmed))
			rec, err := r.Read()
			if err != nil || len(rec) < 5 {
				continue
			}
			pid, pErr := strconv.Atoi(strings.TrimSpace(rec[1]))
			if pErr != nil || pid <= 0 {
				continue
			}
			imgName := strings.TrimSpace(rec[0])
			sessName := strings.TrimSpace(rec[2])
			rssKB := parseTasklistMemKB(rec[4])
			shortName := strings.TrimSuffix(imgName, ".exe")
			pidNames[pid] = shortName
			snap.Processes = append(snap.Processes, ProcessEntry{
				PID:     pid,
				User:    sessName,
				RSSKB:   rssKB,
				State:   "RUN",
				Command: imgName,
			})

		case "ports":
			if strings.HasPrefix(trimmed, "##") && strings.HasSuffix(trimmed, "##") {
				portFmt = strings.Trim(trimmed, "#")
				continue
			}
			if portFmt == "WIN_NETTCP" {
				parts := strings.Split(trimmed, "|")
				if len(parts) < 4 {
					continue
				}
				proto := strings.ToLower(strings.TrimSpace(parts[0]))
				addr := strings.TrimSpace(parts[1])
				port, pErr := strconv.Atoi(strings.TrimSpace(parts[2]))
				pid, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
				if pErr != nil || port <= 0 {
					continue
				}
				if strings.Contains(addr, ":") && !strings.HasSuffix(proto, "6") {
					proto += "6"
				}
				snap.Ports = append(snap.Ports, ListeningPort{
					Proto:    proto,
					BindAddr: addr,
					Port:     port,
					PID:      pid,
					Process:  pidNames[pid],
					ExePath:  pidExes[pid],
				})
			} else if portFmt == "WIN_NETSTAT" {
				fields := strings.Fields(trimmed)
				if len(fields) < 4 {
					continue
				}
				proto := strings.ToLower(fields[0])
				if proto != "tcp" && proto != "udp" {
					continue
				}
				var pid int
				if proto == "tcp" {
					if len(fields) < 5 {
						continue
					}
					remAddr := strings.TrimSpace(fields[2])
					stateTok := strings.Join(fields[3:len(fields)-1], " ")
					if !isLocalizedNetstatListenState(stateTok, remAddr) {
						continue
					}
					pid, _ = strconv.Atoi(fields[len(fields)-1])
				} else {
					pid, _ = strconv.Atoi(fields[len(fields)-1])
				}
				host, port, ok := splitEndpointHostPort(fields[1])
				if !ok || port <= 0 {
					continue
				}
				if strings.Contains(host, ":") {
					proto += "6"
				}
				procName := pidNames[pid]
				if procName == "" && pid == 4 {
					procName = "System"
				}
				snap.Ports = append(snap.Ports, ListeningPort{
					Proto:    proto,
					BindAddr: host,
					Port:     port,
					PID:      pid,
					Process:  procName,
					ExePath:  pidExes[pid],
				})
			}
		}
	}

	snap.Ports = deduplicatePorts(snap.Ports)
	SortProcesses(snap.Processes, "cpu", true)
	SortListeningPorts(snap.Ports)
	return snap
}

// BuildWindowsTerminateCommand constructs a validated Windows `Stop-Process` command with `taskkill.exe` fallback for positive PIDs (> 4).
func BuildWindowsTerminateCommand(pid int, force bool) (string, error) {
	if pid <= 4 {
		return "", fmt.Errorf("refusing to terminate protected Windows system PID %d", pid)
	}
	if force {
		return fmt.Sprintf("Stop-Process -Id %d -Force -ErrorAction Stop", pid), nil
	}
	return fmt.Sprintf("Stop-Process -Id %d -ErrorAction Stop", pid), nil
}

// BuildWindowsCmdTaskkillFallback constructs a pure `cmd.exe` `taskkill` fallback command when PowerShell is unavailable.
func BuildWindowsCmdTaskkillFallback(pid int, force bool) (string, error) {
	if pid <= 4 {
		return "", fmt.Errorf("refusing to terminate protected Windows system PID %d", pid)
	}
	if force {
		return fmt.Sprintf("taskkill /PID %d /F", pid), nil
	}
	return fmt.Sprintf("taskkill /PID %d", pid), nil
}
