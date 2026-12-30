// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file windows_ops.go
 * @brief Pure-Go target OS polyglot detection and native Windows (`Get-Service`, `Get-ScheduledTask` / `schtasks`,
 *        `wsl.exe`, Hyper-V `Get-VM`, PowerShell `kubectl`) & macOS (`launchctl`) command builders and parsers
 *        with full UTF-8 / UTF-16 / GB18030 CJK output normalization and Unicode scheduled-task support.
 * @ingroup opsprobe
 */
package opsprobe

import (
	"encoding/csv"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"myterm/pkg/sysfallback"
)

func isSafeWinServiceName(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	n := 0
	for _, r := range s {
		n++
		if n > 128 {
			return false
		}
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '.' || r == '$' || r == '@' || r == '-' {
			continue
		}
		return false
	}
	return n >= 1
}

// isSafeWinTaskSegment allows Unicode letters and digits while blocking shell/PowerShell metacharacters.
func isSafeWinTaskSegment(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	n := 0
	for _, r := range s {
		n++
		if n > 260 {
			return false
		}
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			continue
		}
		switch r {
		case '_', '.', ' ', '\t', '\n', '\f', '\r', '(', ')', '\\', ',', '[', ']', '+', '-':
			continue
		default:
			return false
		}
	}
	return n >= 1
}

func isSafeWSLDistro(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	n := 0
	for _, r := range s {
		n++
		if n > 128 {
			return false
		}
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '.' || r == '-' {
			continue
		}
		return false
	}
	return n >= 1
}

func isSafeLaunchdLabel(s string) bool {
	return isSafeASCIIIdent(s, 180, false)
}

// WindowsService describes one Windows NT Service queried via PowerShell `Get-Service`.
type WindowsService struct {
	Name        string
	DisplayName string
	Status      string // "Running", "Stopped", "Paused"
	StartType   string // "Automatic", "Manual", "Disabled"
}

// WindowsScheduledTask describes one Windows Task Scheduler entry queried via `Get-ScheduledTask` or `schtasks.exe`.
type WindowsScheduledTask struct {
	TaskPath       string // e.g. "\\MyApp\\" or "\\"
	TaskName       string // e.g. "NightlyBackup"
	State          string // "Ready", "Running", "Disabled"
	NextRunTime    string
	LastRunTime    string
	LastTaskResult string
	Description    string
}

// FullName returns the canonical `\Path\TaskName` identifier of a Windows scheduled task.
func (t WindowsScheduledTask) FullName() string {
	p := strings.TrimSpace(t.TaskPath)
	if p == "" {
		p = `\`
	}
	if !strings.HasSuffix(p, `\`) {
		p += `\`
	}
	return p + strings.TrimSpace(t.TaskName)
}

// IsSystemBuiltin reports whether the scheduled task resides under `\Microsoft\Windows\*`.
func (t WindowsScheduledTask) IsSystemBuiltin() bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(t.TaskPath)), `\microsoft\windows\`)
}

// WSLDistro describes one Windows Subsystem for Linux distribution queried via `wsl.exe -l -v`.
type WSLDistro struct {
	Name    string
	State   string // "Running", "Stopped"
	Version string // "2", "1"
	Default bool
}

// LaunchdService describes one macOS `launchd` daemon/agent queried via `launchctl list`.
type LaunchdService struct {
	PID            string // "-" when not currently running
	LastExitStatus string // "0", "-9", etc.
	Label          string
	Running        bool
	Failed         bool
}

// NormalizeTargetOS canonicalizes an OS identifier into `"windows"`, `"darwin"`, or `"linux"`.
func NormalizeTargetOS(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "windows"), strings.Contains(s, "win32"), strings.Contains(s, "win64"),
		strings.Contains(s, "mingw"), strings.Contains(s, "msys"), strings.Contains(s, "cygwin"):
		return "windows"
	case strings.Contains(s, "darwin"), strings.Contains(s, "macos"), strings.Contains(s, "mac os"):
		return "darwin"
	case s == "linux", strings.Contains(s, "linux"), strings.Contains(s, "freebsd"),
		strings.Contains(s, "openbsd"), strings.Contains(s, "netbsd"):
		return "linux"
	default:
		return ""
	}
}

// BuildTargetOSDetectCommand returns a single-RTT polyglot probe compatible with POSIX `sh`/`bash`/`zsh`,
// Windows `cmd.exe`, Windows PowerShell 5.1, and PowerShell 7 (`pwsh`).
func BuildTargetOSDetectCommand() string {
	return `echo "$env:OS|%OS%" ; uname -s`
}

// ParseTargetOSOutput classifies stdout returned by `BuildTargetOSDetectCommand()` into `"windows"`, `"darwin"`, or `"linux"`.
func ParseTargetOSOutput(raw string) string {
	lower := strings.ToLower(sysfallback.NormalizeWindowsText(raw))
	if strings.Contains(lower, "windows_nt") || strings.Contains(lower, "microsoft windows") ||
		strings.Contains(lower, "mingw") || strings.Contains(lower, "msys") || strings.Contains(lower, "cygwin") {
		return "windows"
	}
	if strings.Contains(lower, "darwin") {
		return "darwin"
	}
	if strings.Contains(lower, "linux") || strings.Contains(lower, "freebsd") ||
		strings.Contains(lower, "openbsd") || strings.Contains(lower, "netbsd") {
		return "linux"
	}
	return ""
}

// EncodePowerShellUTF16Base64 encodes a PowerShell script (with automatic UTF-8 console encoding setup)
// as UTF-16LE Base64 for `-EncodedCommand`.
func EncodePowerShellUTF16Base64(script string) string {
	return sysfallback.EncodePowerShellUTF16LEBase64(script)
}

// StripUTF16Nulls normalizes UTF-16LE/BE (such as `wsl.exe`), UTF-8 BOM, and legacy Windows OEM/ANSI
// (`CP936 / GBK / GB18030`, `Big5`, `Shift-JIS`) command output into clean UTF-8 without NUL bytes.
func StripUTF16Nulls(raw string) string {
	return sysfallback.NormalizeWindowsText(raw)
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ValidateWindowsServiceName ensures a Windows service short name contains no shell injection metacharacters.
func ValidateWindowsServiceName(name string) error {
	n := strings.TrimSpace(name)
	if !isSafeWinServiceName(n) {
		return fmt.Errorf("opsprobe: invalid Windows service name %q", name)
	}
	return nil
}

// BuildWindowsServicesDiscoveryCommand builds a non-interactive PowerShell probe listing all Windows services.
func BuildWindowsServicesDiscoveryCommand() string {
	return `$ErrorActionPreference='SilentlyContinue'; Get-Service | ForEach-Object { $st = if ($_.StartType) { [string]$_.StartType } else { 'Manual' }; Write-Output ('__WINSVC__|{0}|{1}|{2}|{3}' -f $_.Name, ($_.DisplayName -replace '\|','/'), [string]$_.Status, $st) }`
}

// ParseWindowsServices parses `__WINSVC__` records emitted by `BuildWindowsServicesDiscoveryCommand()`.
func ParseWindowsServices(raw string) ([]WindowsService, error) {
	clean := strings.TrimSpace(StripUTF16Nulls(raw))
	if clean == "" {
		return nil, nil
	}
	var list []WindowsService
	seen := make(map[string]struct{})
	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "__WINSVC__|") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 5 {
			continue
		}
		name := strings.TrimSpace(parts[1])
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		disp := strings.TrimSpace(parts[2])
		if disp == "" {
			disp = name
		}
		status := strings.TrimSpace(parts[3])
		startType := strings.TrimSpace(parts[4])
		list = append(list, WindowsService{
			Name:        name,
			DisplayName: disp,
			Status:      status,
			StartType:   startType,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		ri := strings.EqualFold(list[i].Status, "Running")
		rj := strings.EqualFold(list[j].Status, "Running")
		if ri != rj {
			return ri
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	return list, nil
}

// BuildWindowsServiceActionCommand builds a validated PowerShell command to manage or inspect a Windows service.
func BuildWindowsServiceActionCommand(serviceName, action string) (string, error) {
	if err := ValidateWindowsServiceName(serviceName); err != nil {
		return "", err
	}
	q := psSingleQuote(strings.TrimSpace(serviceName))
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		return fmt.Sprintf("Start-Service -Name %s -ErrorAction Stop", q), nil
	case "stop":
		return fmt.Sprintf("Stop-Service -Name %s -Force -ErrorAction Stop", q), nil
	case "restart":
		return fmt.Sprintf("Restart-Service -Name %s -Force -ErrorAction Stop", q), nil
	case "auto", "enable":
		return fmt.Sprintf("Set-Service -Name %s -StartupType Automatic -ErrorAction Stop", q), nil
	case "manual":
		return fmt.Sprintf("Set-Service -Name %s -StartupType Manual -ErrorAction Stop", q), nil
	case "disable":
		return fmt.Sprintf("Set-Service -Name %s -StartupType Disabled -ErrorAction Stop", q), nil
	case "status":
		return fmt.Sprintf("Get-CimInstance Win32_Service -Filter (\"Name=\" + %s) | Format-List Name,DisplayName,State,StartMode,ProcessId,StartName,PathName,Description", psSingleQuote("'"+strings.ReplaceAll(strings.TrimSpace(serviceName), "'", "''")+"'")), nil
	case "logs":
		return fmt.Sprintf("$n=%s; Get-WinEvent -LogName System,Application -MaxEvents 250 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match [regex]::Escape($n) -or $_.ProviderName -match [regex]::Escape($n) } | Select-Object -First 500 TimeCreated,LevelDisplayName,ProviderName,Message | Format-Table -AutoSize -Wrap | Out-String -Width 200", q), nil
	default:
		return "", fmt.Errorf("opsprobe: unsupported Windows service action %q", action)
	}
}

// ValidateWindowsTaskIdentifier validates a Windows Task Scheduler path and name (including Unicode/CJK task names).
func ValidateWindowsTaskIdentifier(taskPath, taskName string) error {
	tp := strings.TrimSpace(taskPath)
	tn := strings.TrimSpace(taskName)
	if tn == "" || !isSafeWinTaskSegment(tn) || strings.Contains(tn, `\`) {
		return fmt.Errorf("opsprobe: invalid Windows scheduled task name %q", taskName)
	}
	if tp != "" && (!isSafeWinTaskSegment(tp) || !strings.HasPrefix(tp, `\`)) {
		return fmt.Errorf("opsprobe: invalid Windows scheduled task path %q", taskPath)
	}
	return nil
}

// BuildWindowsTasksDiscoveryCommand builds an uncapped, sub-second PowerShell probe listing all Windows Scheduled Tasks
// without per-task `Get-ScheduledTaskInfo` WMI RPC stalls, falling back to `schtasks.exe /Query /FO CSV /NH`.
func BuildWindowsTasksDiscoveryCommand() string {
	return `$ErrorActionPreference='SilentlyContinue'; if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { Get-ScheduledTask | ForEach-Object { $desc = ([string]$_.Description -replace '[\r\n\|]+',' ').Trim(); $auth = ([string]$_.Author -replace '[\r\n\|]+',' ').Trim(); if (-not $desc -and $auth) { $desc = $auth }; Write-Output ('__WINTASK__|{0}|{1}|{2}|-|-|0|{3}' -f $_.TaskPath, $_.TaskName, [string]$_.State, $desc) } } elseif (Get-Command schtasks.exe -ErrorAction SilentlyContinue) { Write-Output '__WINTASK_CSV__'; schtasks.exe /Query /FO CSV /NH } else { Write-Output '__MYTERM_NO_SCHTASKS__' }`
}

// ParseWindowsScheduledTasks parses `__WINTASK__` (PowerShell) or `__WINTASK_CSV__` (`schtasks.exe`) records,
// normalizing localized Chinese/CJK encodings and localized `schtasks` status strings automatically.
func ParseWindowsScheduledTasks(raw string) ([]WindowsScheduledTask, error) {
	clean := strings.TrimSpace(StripUTF16Nulls(raw))
	if strings.Contains(clean, "__MYTERM_NO_SCHTASKS__") {
		return nil, errors.New("Windows ScheduledTasks module unavailable on target host")
	}
	if clean == "" {
		return nil, nil
	}
	var tasks []WindowsScheduledTask
	seen := make(map[string]struct{})
	csvMode := false

	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "__WINTASK_CSV__" {
			csvMode = true
			continue
		}
		if strings.HasPrefix(line, "__WINTASK__|") {
			csvMode = false
			parts := strings.Split(line, "|")
			if len(parts) < 8 {
				continue
			}
			tp := strings.TrimSpace(parts[1])
			tn := strings.TrimSpace(parts[2])
			if tn == "" {
				continue
			}
			if tp == "" {
				tp = `\`
			}
			key := strings.ToLower(tp + "::" + tn)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			tasks = append(tasks, WindowsScheduledTask{
				TaskPath:       tp,
				TaskName:       tn,
				State:          normalizeWinTaskState(parts[3]),
				NextRunTime:    strings.TrimSpace(parts[4]),
				LastRunTime:    strings.TrimSpace(parts[5]),
				LastTaskResult: strings.TrimSpace(parts[6]),
				Description:    strings.TrimSpace(parts[7]),
			})
			continue
		}
		if csvMode && strings.HasPrefix(line, `"`) {
			rec, err := csv.NewReader(strings.NewReader(line)).Read()
			if err != nil || len(rec) < 3 {
				continue
			}
			full := strings.TrimSpace(rec[0])
			if full == "" || !strings.HasPrefix(full, `\`) {
				continue
			}
			st := normalizeWinTaskState(rec[2])
			slashIdx := strings.LastIndex(full, `\`)
			tp := full[:slashIdx+1]
			tn := full[slashIdx+1:]
			if tn == "" {
				continue
			}
			key := strings.ToLower(tp + "::" + tn)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			nxt := strings.TrimSpace(rec[1])
			if nxt == "" {
				nxt = "-"
			}
			tasks = append(tasks, WindowsScheduledTask{
				TaskPath:       tp,
				TaskName:       tn,
				State:          st,
				NextRunTime:    nxt,
				LastRunTime:    "-",
				LastTaskResult: "0",
			})
		}
	}
	sort.Slice(tasks, func(i, j int) bool {
		rank := func(st string) int {
			switch strings.ToLower(st) {
			case "running":
				return 0
			case "ready":
				return 1
			default:
				return 2
			}
		}
		ri, rj := rank(tasks[i].State), rank(tasks[j].State)
		if ri != rj {
			return ri < rj
		}
		return tasks[i].FullName() < tasks[j].FullName()
	})
	return tasks, nil
}

func normalizeWinTaskState(raw string) string {
	s := strings.TrimSpace(raw)
	switch s {
	case "\u5c31\u7eea": // Localized Chinese schtasks "Ready"
		return "Ready"
	case "\u6b63\u5728\u8fd0\u884c": // Localized Chinese schtasks "Running"
		return "Running"
	case "\u5df2\u7981\u7528", "\u7981\u7528": // Localized Chinese schtasks "Disabled"
		return "Disabled"
	default:
		return s
	}
}

// BuildWindowsTaskActionCommand builds a validated PowerShell command to run, stop, enable, disable, or inspect a Scheduled Task
// (with `schtasks.exe` fallback when `ScheduledTasks` module cmdlets are absent).
func BuildWindowsTaskActionCommand(taskPath, taskName, action string) (string, error) {
	if err := ValidateWindowsTaskIdentifier(taskPath, taskName); err != nil {
		return "", err
	}
	tp := strings.TrimSpace(taskPath)
	if tp == "" {
		tp = `\`
	}
	if !strings.HasSuffix(tp, `\`) {
		tp += `\`
	}
	tn := strings.TrimSpace(taskName)
	qPath := psSingleQuote(tp)
	qName := psSingleQuote(tn)
	qFull := psSingleQuote(tp + tn)
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "run", "start":
		return fmt.Sprintf("if (Get-Command Start-ScheduledTask -ErrorAction SilentlyContinue) { Start-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction Stop } else { schtasks.exe /Run /TN %s }", qPath, qName, qFull), nil
	case "stop", "end":
		return fmt.Sprintf("if (Get-Command Stop-ScheduledTask -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction Stop } else { schtasks.exe /End /TN %s }", qPath, qName, qFull), nil
	case "enable":
		return fmt.Sprintf("if (Get-Command Enable-ScheduledTask -ErrorAction SilentlyContinue) { Enable-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction Stop | Out-Null } else { schtasks.exe /Change /TN %s /ENABLE }", qPath, qName, qFull), nil
	case "disable":
		return fmt.Sprintf("if (Get-Command Disable-ScheduledTask -ErrorAction SilentlyContinue) { Disable-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction Stop | Out-Null } else { schtasks.exe /Change /TN %s /DISABLE }", qPath, qName, qFull), nil
	case "info", "status":
		return fmt.Sprintf("if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { $t = Get-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction Stop; $i = Get-ScheduledTaskInfo -TaskPath %s -TaskName %s -ErrorAction SilentlyContinue; $t | Format-List TaskPath,TaskName,State,Author,Description; $i | Format-List LastRunTime,LastTaskResult,NextRunTime,NumberOfMissedRuns; $t.Actions | Format-List Execute,Arguments,WorkingDirectory } else { schtasks.exe /Query /TN %s /V /FO LIST }", qPath, qName, qPath, qName, qFull), nil
	default:
		return "", fmt.Errorf("opsprobe: unsupported Windows scheduled task action %q", action)
	}
}

// BuildWSLDistrosDiscoveryCommand builds a PowerShell probe querying `wsl.exe -l -v`.
func BuildWSLDistrosDiscoveryCommand() string {
	return `$ErrorActionPreference='SilentlyContinue'; if (Get-Command wsl.exe -ErrorAction SilentlyContinue) { wsl.exe -l -v } else { Write-Output '__MYTERM_NO_WSL__' }`
}

// ParseWSLDistros parses `wsl.exe -l -v` output (decoding UTF-16LE automatically) into WSLDistro records.
func ParseWSLDistros(raw string) ([]WSLDistro, error) {
	clean := strings.TrimSpace(StripUTF16Nulls(raw))
	if strings.Contains(clean, "__MYTERM_NO_WSL__") {
		return nil, errors.New("WSL (wsl.exe) is not installed on target Windows host")
	}
	if clean == "" {
		return nil, nil
	}
	lowerClean := strings.ToLower(clean)
	if strings.Contains(lowerClean, "has no installed distributions") || strings.Contains(lowerClean, "wsl --install") {
		return nil, nil
	}

	var out []WSLDistro
	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		isDefault := false
		if strings.HasPrefix(line, "*") {
			isDefault = true
			line = strings.TrimSpace(strings.TrimPrefix(line, "*"))
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if strings.EqualFold(fields[0], "NAME") && strings.EqualFold(fields[1], "STATE") {
			continue
		}
		ver := fields[len(fields)-1]
		if _, err := strconv.Atoi(ver); err != nil {
			continue
		}
		state := fields[len(fields)-2]
		name := strings.Join(fields[:len(fields)-2], " ")
		if !isSafeWSLDistro(name) {
			continue
		}
		out = append(out, WSLDistro{
			Name:    name,
			State:   state,
			Version: ver,
			Default: isDefault,
		})
	}
	return out, nil
}

// BuildWSLActionCommand builds a validated `wsl.exe` lifecycle management command.
func BuildWSLActionCommand(distroName, action string) (string, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "shutdown_all" {
		return "wsl.exe --shutdown", nil
	}
	d := strings.TrimSpace(distroName)
	if !isSafeWSLDistro(d) {
		return "", fmt.Errorf("opsprobe: invalid WSL distribution name %q", distroName)
	}
	q := psSingleQuote(d)
	switch act {
	case "terminate", "stop":
		return fmt.Sprintf("wsl.exe --terminate %s", q), nil
	case "setdefault":
		return fmt.Sprintf("wsl.exe --set-default %s", q), nil
	default:
		return "", fmt.Errorf("opsprobe: unsupported WSL action %q", action)
	}
}

// BuildWindowsVMDiscoveryCommand builds a PowerShell probe discovering Hyper-V (`Get-VM`) and VirtualBox (`VBoxManage`) VMs.
func BuildWindowsVMDiscoveryCommand() string {
	return `$ErrorActionPreference='SilentlyContinue'; if (Get-Command Get-VM -ErrorAction SilentlyContinue) { $vms = @(Get-VM -ErrorAction SilentlyContinue); if ($vms.Count -gt 0) { Write-Output '__VM_RT__|hyperv'; foreach ($v in $vms) { $ramMB = [int]($v.MemoryAssigned / 1MB); if ($ramMB -le 0) { $ramMB = [int]($v.MemoryStartup / 1MB) }; $spec = ('Hyper-V · {0} vCPU · {1}MB' -f $v.ProcessorCount, $ramMB); Write-Output ('__VM__|hyperv|{0}|{1}|{2}|{3}' -f $v.Id, ($v.Name -replace '\|','/'), $spec, ([string]$v.State).ToLower()) }; return } }; $vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue; if ($vbox) { Write-Output '__VM_RT__|vbox'; $run = (VBoxManage.exe list runningvms) -join "` + "`n" + `"; VBoxManage.exe list vms | ForEach-Object { if ($_ -match '^"(.+)" \{(.+)\}$') { $nm=$Matches[1]; $id=$Matches[2]; $st=if ($run -match [regex]::Escape($id)) { 'running' } else { 'powered off' }; Write-Output ('__VM__|vbox|{0}|{1}|VirtualBox|{2}' -f $id, $nm, $st) } } }`
}

// BuildWindowsKubectlPodsDiscoveryCommand returns a PowerShell-compatible `kubectl get pods -o wide` probe.
func BuildWindowsKubectlPodsDiscoveryCommand(namespace string) (string, error) {
	ns := strings.TrimSpace(namespace)
	if ns == "" || strings.EqualFold(ns, "all") || ns == "*" {
		return `if (Get-Command kubectl -ErrorAction SilentlyContinue) { kubectl get pods --all-namespaces -o wide --no-headers 2>&1 } else { Write-Output '__MYTERM_NO_KUBECTL__' }`, nil
	}
	if err := ValidateK8sIdentifier(ns); err != nil {
		return "", err
	}
	return fmt.Sprintf(`if (Get-Command kubectl -ErrorAction SilentlyContinue) { kubectl get pods -n %s -o wide --no-headers 2>&1 } else { Write-Output '__MYTERM_NO_KUBECTL__' }`, psSingleQuote(ns)), nil
}

// BuildLaunchdDiscoveryCommand returns a macOS `launchctl list` discovery command.
func BuildLaunchdDiscoveryCommand() string {
	return `if command -v launchctl >/dev/null 2>&1; then launchctl list 2>/dev/null; else echo "__MYTERM_NO_LAUNCHCTL__"; fi`
}

// ParseLaunchdServices parses macOS `launchctl list` tabular output (`PID  Status  Label`).
func ParseLaunchdServices(raw string) ([]LaunchdService, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "__MYTERM_NO_LAUNCHCTL__") {
		return nil, errors.New("launchctl is not available on target host")
	}
	if trimmed == "" {
		return nil, nil
	}
	var out []LaunchdService
	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		if strings.EqualFold(fields[0], "PID") && strings.EqualFold(fields[1], "Status") {
			continue
		}
		pid := fields[0]
		status := fields[1]
		label := fields[2]
		if !isSafeLaunchdLabel(label) {
			continue
		}
		running := pid != "-" && pid != "0"
		exitCode, err := strconv.Atoi(status)
		failed := !running && err == nil && exitCode != 0
		out = append(out, LaunchdService{
			PID:            pid,
			LastExitStatus: status,
			Label:          label,
			Running:        running,
			Failed:         failed,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Failed != out[j].Failed {
			return out[i].Failed
		}
		if out[i].Running != out[j].Running {
			return out[i].Running
		}
		return out[i].Label < out[j].Label
	})
	return out, nil
}

// BuildLaunchdActionCommand builds a safe macOS `launchctl` lifecycle command (`start`, `stop`, `status`).
func BuildLaunchdActionCommand(label, action string) (string, error) {
	lb := strings.TrimSpace(label)
	if !isSafeLaunchdLabel(lb) {
		return "", fmt.Errorf("opsprobe: invalid launchd service label %q", label)
	}
	q := shellSingleQuote(lb)
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		return fmt.Sprintf("launchctl start %s 2>&1", q), nil
	case "stop":
		return fmt.Sprintf("launchctl stop %s 2>&1", q), nil
	case "status":
		return fmt.Sprintf("launchctl list %s 2>&1", q), nil
	default:
		return "", fmt.Errorf("opsprobe: unsupported launchd action %q", action)
	}
}
