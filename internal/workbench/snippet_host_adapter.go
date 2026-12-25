/**
 * @file snippet_host_adapter.go
 * @brief Host-type-aware Quick Command (Snippet) target profile resolver and automatic cross-OS shell command
 *        converter (Linux GNU/POSIX <-> macOS BSD/Darwin <-> Windows PowerShell, plus automatic Serial/Embedded
 *        profile switching for `serial://` sessions).
 * @ingroup workbench
 */
package workbench

import (
	"regexp"
	"strings"

	"myterm/pkg/opsprobe"
	"myterm/pkg/vault"
)

var (
	rePipeHeadN    = regexp.MustCompile(`\|\s*head\s+(?:-n\s*|-)?(\d+)\b`)
	rePipeTailN    = regexp.MustCompile(`\|\s*tail\s+(?:-n\s*|-)?(\d+)\b`)
	rePipeGrepI    = regexp.MustCompile(`\|\s*grep\s+-i\s+([^\|\r\n;]+)`)
	rePipeGrepBare = regexp.MustCompile(`\|\s*grep\s+([^-\|\r\n;][^\|\r\n;]*)`)
	reExportVar    = regexp.MustCompile(`^export\s+([A-Za-z_][A-Za-z0-9_]*)=['"]?([^'";\r\n]+)['"]?$`)
)

// ActiveTabIsSerialSession reports reactively whether the active tab is a Serial / UART session (`serial://`).
func (a *AppState) ActiveTabIsSerialSession() bool {
	if a == nil {
		return false
	}
	_ = a.ActiveTabID.Get()
	if tab := a.ActiveTab(); tab != nil {
		return ExtractURIScheme(tab.RawURI) == "serial"
	}
	return false
}

// ActiveTabIsSerialSessionPeek is the non-reactive variant of ActiveTabIsSerialSession.
func (a *AppState) ActiveTabIsSerialSessionPeek() bool {
	if a == nil {
		return false
	}
	if tab := a.ActiveTab(); tab != nil {
		return ExtractURIScheme(tab.RawURI) == "serial"
	}
	return false
}

// EffectiveSnippetTargetForTab resolves the effective QuickBar target profile (`"windows"`, `"darwin"`, `"linux"`,
// `"embedded"`, or `"all"`) given the user's filter selector (`targetMode`), `osFilterOn`, and the active session tab.
func (a *AppState) EffectiveSnippetTarget() (effectiveMode string, activeOS string) {
	osOn := a.IsSnippetOSFilterEnabled()
	mode := "auto"
	if a != nil && a.SnippetTargetMode != nil {
		mode = strings.ToLower(strings.TrimSpace(a.SnippetTargetMode.Get()))
	}
	if !osOn && (mode == "" || mode == "auto") {
		mode = "all"
	}
	curOS := a.ActiveSnippetTargetOS()
	switch mode {
	case "", "auto":
		if a.ActiveTabIsSerialSession() {
			return "embedded", curOS
		}
		return curOS, curOS
	case "windows":
		return "windows", "windows"
	case "linux":
		return "linux", "linux"
	case "darwin":
		return "darwin", "darwin"
	case "embedded":
		return "embedded", curOS
	default:
		return "all", curOS
	}
}

// EffectiveSnippetTargetPeek is the non-reactive variant of EffectiveSnippetTarget.
func (a *AppState) EffectiveSnippetTargetPeek() (effectiveMode string, activeOS string) {
	osOn := a.IsSnippetOSFilterEnabledPeek()
	mode := "auto"
	if a != nil && a.SnippetTargetMode != nil {
		mode = strings.ToLower(strings.TrimSpace(a.SnippetTargetMode.Peek()))
	}
	if !osOn && (mode == "" || mode == "auto") {
		mode = "all"
	}
	curOS := a.ActiveSnippetTargetOSPeek()
	switch mode {
	case "", "auto":
		if a.ActiveTabIsSerialSessionPeek() {
			return "embedded", curOS
		}
		return curOS, curOS
	case "windows":
		return "windows", "windows"
	case "linux":
		return "linux", "linux"
	case "darwin":
		return "darwin", "darwin"
	case "embedded":
		return "embedded", curOS
	default:
		return "all", curOS
	}
}

// IsSnippetCompatibleWithDarwin checks whether a POSIX snippet makes sense on macOS (`darwin`),
// filtering out Linux-only `linPEAS`, `systemd`, `journalctl`, `/proc/`, `iptables/ufw/nft`, and `apt/dnf` commands
// that have no direct automatic Darwin conversion.
func IsSnippetCompatibleWithDarwin(qc vault.QuickCommand) bool {
	if qc.IsHex {
		return true
	}
	nf := strings.TrimSpace(qc.Folder)
	if nf == catLinPeasZH || nf == catLinPeasEN || nf == catWinZH || nf == catWinEN || nf == catWinPeasZH || nf == catWinPeasEN {
		return false
	}
	if _, ok := lookupSemanticHostEquivalent(qc, "darwin"); ok {
		return true
	}
	ensureBuiltInSnippetIndex()
	if _, isBuiltIn := builtInByIDMap[qc.ID]; !isBuiltIn {
		// Custom user snippets are always shown and adapted if possible.
		return true
	}
	pay := qc.Payload
	for _, linuxOnly := range []string{
		"systemctl ", "journalctl ", "/proc/", "getcap ", "aa-status", "sestatus",
		"iptables ", "nft ", "ufw ", "apt-get ", "dnf ", "yum ", "ip route", "ip neigh",
		"vmstat ", "iostat -x", "dmesg -T", "lsblk",
	} {
		if strings.Contains(pay, linuxOnly) {
			return false
		}
	}
	return true
}

func lookupSemanticHostEquivalent(qc vault.QuickCommand, normOS string) (string, bool) {
	id := strings.TrimSpace(qc.ID)
	trig := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(qc.Trigger), "/"))

	switch normOS {
	case "darwin":
		switch {
		case id == "qc-1" || trig == "sysinfo" || id == "qc-103" || trig == "ps-sysinfo":
			return "sw_vers && uname -a && uptime && ifconfig | grep -E '^[a-z0-9]+:|inet '", true
		case id == "qc-10" || trig == "topcpu":
			return "ps -Ao pid,ppid,user,%cpu,%mem,etime,command -r | head -n 16", true
		case id == "qc-11" || trig == "topmem" || id == "qc-33" || trig == "ps-top":
			return "vm_stat && sysctl hw.memsize && echo '---' && ps -Ao pid,user,%mem,rss,command -m | head -n 16", true
		case id == "qc-12" || trig == "diskcheck" || id == "qc-100" || trig == "ps-disks":
			return "df -h && df -i", true
		case id == "qc-40" || trig == "hwspec":
			return "sw_vers && sysctl -n machdep.cpu.brand_string hw.ncpu hw.memsize", true
		case id == "qc-2" || trig == "ports" || id == "qc-32" || trig == "ps-ports" || id == "qc-111":
			return "lsof -nP -iTCP -sTCP:LISTEN -iUDP", true
		case id == "qc-4" || trig == "ncprobe" || id == "qc-101" || trig == "ps-tnc":
			return "nc -zv -G 3 {{host=127.0.0.1}} {{port=443}}", true
		case id == "qc-15" || trig == "who-port":
			return "lsof -nP -i :{{port=8080}}", true
		case id == "qc-16" || trig == "tcpstates":
			return `netstat -an -p tcp | awk '/^tcp/ {c[$6]++} END {for (s in c) printf "%-15s %d\n", s, c[s]}'`, true
		case id == "qc-39" || trig == "openfiles":
			return `lsof -n 2>/dev/null | awk 'NR>1 {c[$1" ("$2")"]++} END {for (p in c) printf "%8d  %s\n", c[p], p}' | sort -nr | head -n 15`, true
		}

	case "windows":
		switch {
		case id == "qc-1" || trig == "sysinfo":
			return `$os=Get-CimInstance Win32_OperatingSystem; [PSCustomObject]@{Caption=$os.Caption;Version=$os.Version;Uptime=((Get-Date)-$os.LastBootUpTime).ToString('dd\.hh\:mm\:ss')}; Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1' | Select-Object InterfaceAlias,IPAddress,PrefixLength | Format-Table -AutoSize`, true
		case id == "qc-10" || trig == "topcpu":
			return `Get-Process | Sort-Object CPU -Descending | Select-Object -First 15 Id,ProcessName,@{N='CPU_s';E={[math]::Round($_.CPU,1)}},@{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize`, true
		case id == "qc-11" || trig == "topmem":
			return `Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Id,ProcessName,@{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}},CPU | Format-Table -AutoSize`, true
		case id == "qc-12" || trig == "diskcheck":
			return `Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,@{N='TotalGB';E={[math]::Round($_.Size/1GB,1)}},@{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,1)}},@{N='FreePct';E={[math]::Round(($_.FreeSpace/$_.Size)*100,1)}} | Format-Table -AutoSize`, true
		case id == "qc-40" || trig == "hwspec":
			return `Get-ComputerInfo -Property WindowsProductName,WindowsVersion,OsArchitecture,CsProcessors,CsTotalPhysicalMemory`, true
		case id == "qc-2" || trig == "ports":
			return `Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).ProcessName}} | Sort-Object LocalPort | Format-Table -AutoSize`, true
		case id == "qc-4" || trig == "ncprobe":
			return `Test-NetConnection -ComputerName {{host=127.0.0.1}} -Port {{port=443}} -InformationLevel Detailed`, true
		case id == "qc-15" || trig == "who-port":
			return `Get-NetTCPConnection -LocalPort {{port=8080}} -EA SilentlyContinue | Select-Object LocalAddress,LocalPort,State,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).ProcessName}} | Format-Table -AutoSize`, true
		case id == "qc-16" || trig == "tcpstates":
			return `Get-NetTCPConnection | Group-Object State | Select-Object Count,Name | Sort-Object Count -Descending | Format-Table -AutoSize`, true
		}

	case "linux":
		switch {
		case id == "qc-32" || trig == "ps-ports" || id == "qc-111" || trig == "ps-listen-exe":
			return "ss -tulpn 2>/dev/null || netstat -tulpn", true
		case id == "qc-33" || trig == "ps-top":
			return "ps -eo pid,user,%cpu,%mem,rss,cmd --sort=-%mem | head -n 15", true
		case id == "qc-34" || trig == "ps-errlog":
			return "journalctl -p 3 -xb -n 25 --no-pager 2>/dev/null || dmesg --level=err,crit | tail -n 25", true
		case id == "qc-99" || trig == "ps-stopped-svc":
			return "systemctl --failed --no-pager", true
		case id == "qc-100" || trig == "ps-disks":
			return "df -hT && echo '--- Inodes ---' && df -ih", true
		case id == "qc-101" || trig == "ps-tnc":
			return "nc -zv -w 3 {{host=127.0.0.1}} {{port=443}}", true
		case id == "qc-103" || trig == "ps-sysinfo" || id == "qc-112" || trig == "ps-hotfix":
			return "uname -a && uptime && (ip -br addr 2>/dev/null || ifconfig)", true
		case id == "qc-117" || trig == "wp-privs":
			return "id && (sudo -n -l 2>/dev/null || true)", true
		}
	}
	return "", false
}

func replaceDoubleAmpersandOutsideQuotes(in string) string {
	if !strings.Contains(in, "&&") {
		return in
	}
	var b strings.Builder
	b.Grow(len(in))
	inSingle := false
	inDouble := false
	for i := 0; i < len(in); i++ {
		ch := in[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle && (i == 0 || in[i-1] != '\\') {
			inDouble = !inDouble
			b.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble && ch == '&' && i+1 < len(in) && in[i+1] == '&' {
			// Trim trailing space already written before &&
			cur := b.String()
			trimmed := strings.TrimRight(cur, " \t")
			b.Reset()
			b.WriteString(trimmed)
			b.WriteString("; ")
			i++ // skip second '&'
			for i+1 < len(in) && (in[i+1] == ' ' || in[i+1] == '\t') {
				i++
			}
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func looksLikeNativePowerShellPayload(pay string) bool {
	for _, tok := range []string{
		"Get-CimInstance", "Get-Process", "Get-NetTCPConnection", "Get-WinEvent",
		"Select-Object", "Where-Object", "Format-Table", "[PSCustomObject]",
		"Test-NetConnection", "$env:", "-EA SilentlyContinue", "Get-ItemProperty",
	} {
		if strings.Contains(pay, tok) {
			return true
		}
	}
	return false
}

func translatePOSIXToWindowsPowerShell(pay string) (string, bool) {
	trimmed := strings.TrimSpace(pay)
	if trimmed == "" || looksLikeNativePowerShellPayload(trimmed) {
		return pay, false
	}

	// Refuse heuristic mangling on intricate POSIX-only shell scripts (`awk`, `/proc/`, `systemctl`, `for ... in ...; do`)
	for _, unsafeTok := range []string{
		"awk ", "/proc/", "systemctl ", "journalctl ", "iptables ", "find / ",
		"do [ ", "IFS=", "sestatus", "getcap ", "tmux ", "screen -",
	} {
		if strings.Contains(trimmed, unsafeTok) {
			return pay, false
		}
	}

	out := trimmed

	// 1. Standalone / single-command POSIX -> PowerShell idioms
	switch {
	case out == "ls -la" || out == "ls -al" || out == "ls -lah" || out == "ll":
		return "Get-ChildItem -Force", true
	case out == "uname -a" || out == "uname -sr":
		return "[System.Environment]::OSVersion | Format-List", true
	case out == "ip addr" || out == "ip a" || out == "ip -br addr" || out == "ip -br a" || out == "ifconfig":
		return "Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength | Format-Table -AutoSize", true
	case out == "free -h" || out == "free -m":
		return "Get-CimInstance Win32_OperatingSystem | Select-Object @{N='TotalGB';E={[math]::Round($_.TotalVisibleMemorySize/1MB,2)}},@{N='FreeGB';E={[math]::Round($_.FreePhysicalMemory/1MB,2)}}", true
	case out == "df -h" || out == "df -hT":
		return "Get-PSDrive -PSProvider FileSystem | Select-Object Name,@{N='UsedGB';E={[math]::Round($_.Used/1GB,2)}},@{N='FreeGB';E={[math]::Round($_.Free/1GB,2)}} | Format-Table -AutoSize", true
	case out == "ss -tulpn" || out == "netstat -tulpn":
		return "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize", true
	case strings.HasPrefix(out, "which ") && !strings.ContainsAny(out, "|;&"):
		return "Get-Command " + strings.TrimSpace(strings.TrimPrefix(out, "which ")), true
	case strings.HasPrefix(out, "cat ") && !strings.Contains(out, "<<") && !strings.ContainsAny(out, "|;&"):
		return "Get-Content " + strings.TrimSpace(strings.TrimPrefix(out, "cat ")), true
	case strings.HasPrefix(out, "rm -rf ") && !strings.ContainsAny(out, "|;&"):
		return "Remove-Item -Recurse -Force " + strings.TrimSpace(strings.TrimPrefix(out, "rm -rf ")), true
	}
	if m := reExportVar.FindStringSubmatch(out); len(m) == 3 {
		return `$env:` + m[1] + `="` + m[2] + `"`, true
	}

	// 2. Multi-stage cross-platform pipeline adaptations (Docker, Kubernetes, Git, Python, Curl, Custom Commands)
	if strings.HasPrefix(out, "python3 ") {
		out = "python " + strings.TrimPrefix(out, "python3 ")
	}
	out = strings.ReplaceAll(out, " 2>/dev/null || true", " 2>$null")
	out = strings.ReplaceAll(out, " || true", "")
	out = strings.ReplaceAll(out, "2>/dev/null", "2>$null")
	out = strings.ReplaceAll(out, ">/dev/null", ">$null")
	out = replaceDoubleAmpersandOutsideQuotes(out)
	out = rePipeHeadN.ReplaceAllString(out, "| Select-Object -First $1")
	out = rePipeTailN.ReplaceAllString(out, "| Select-Object -Last $1")
	out = rePipeGrepI.ReplaceAllStringFunc(out, func(seg string) string {
		sub := rePipeGrepI.FindStringSubmatch(seg)
		if len(sub) == 2 {
			return "| Select-String " + strings.TrimSpace(sub[1])
		}
		return seg
	})
	out = rePipeGrepBare.ReplaceAllStringFunc(out, func(seg string) string {
		sub := rePipeGrepBare.FindStringSubmatch(seg)
		if len(sub) == 2 {
			return "| Select-String -CaseSensitive " + strings.TrimSpace(sub[1])
		}
		return seg
	})

	// Unwrap `(cmd 2>$null)` subshells left behind after stripping `|| true`
	if strings.Contains(out, "(git stash show") && strings.HasSuffix(out, ")") {
		out = strings.Replace(out, "(git stash show", "git stash show", 1)
		out = strings.TrimSuffix(out, ")")
	}

	return out, out != trimmed
}

func translateLinuxToDarwinBSD(pay string) (string, bool) {
	trimmed := strings.TrimSpace(pay)
	if trimmed == "" {
		return pay, false
	}
	out := trimmed
	switch {
	case out == "free -h" || out == "free -m":
		return "vm_stat && sysctl hw.memsize", true
	case out == "ss -tulpn" || out == "ss -tulnp":
		return "lsof -nP -iTCP -sTCP:LISTEN -iUDP", true
	case out == "ip -br addr" || out == "ip -br a" || out == "ip addr":
		return "ifconfig | grep -E '^[a-z0-9]+:|inet '", true
	}
	if strings.Contains(out, "ps -eo ") {
		if strings.Contains(out, "--sort=-%cpu") {
			out = strings.ReplaceAll(out, "ps -eo ", "ps -Ao ")
			out = strings.ReplaceAll(out, ",cmd ", ",command ")
			out = strings.ReplaceAll(out, "--sort=-%cpu", "-r")
		} else if strings.Contains(out, "--sort=-%mem") {
			out = strings.ReplaceAll(out, "ps -eo ", "ps -Ao ")
			out = strings.ReplaceAll(out, ",cmd ", ",command ")
			out = strings.ReplaceAll(out, "--sort=-%mem", "-m")
		}
	}
	if strings.Contains(out, "df -hT") {
		out = strings.ReplaceAll(out, "df -hT", "df -h")
	}
	if strings.Contains(out, "sha256sum ") {
		out = strings.ReplaceAll(out, "sha256sum ", "shasum -a 256 ")
	}
	return out, out != trimmed
}

func translateWindowsToPOSIX(pay string, normOS string) (string, bool) {
	trimmed := strings.TrimSpace(pay)
	if trimmed == "" {
		return pay, false
	}
	switch strings.ToLower(trimmed) {
	case "ipconfig", "ipconfig /all":
		if normOS == "darwin" {
			return "ifconfig", true
		}
		return "ip -br addr 2>/dev/null || ifconfig", true
	case "cls":
		return "clear", true
	case "dir":
		return "ls -la", true
	case "get-childitem", "gci":
		return "ls -la", true
	}
	if strings.HasPrefix(trimmed, "Test-NetConnection ") {
		// Leave parameterized `ps-tnc` to lookupSemanticHostEquivalent; handle custom Test-NetConnection if simple
		return pay, false
	}
	return pay, false
}

// AdaptQuickCommandForTargetOS automatically converts a QuickCommand's shell syntax, tool flags, and line ending
// to match the connected target host's OS (`"windows"`, `"darwin"`, `"linux"`), leaving raw Hex frames and
// embedded Serial/AT/U-Boot commands untouched.
func AdaptQuickCommandForTargetOS(qc vault.QuickCommand, targetOS string) (adapted vault.QuickCommand, converted bool) {
	adapted = qc
	if qc.IsHex {
		return adapted, false
	}
	nf := strings.TrimSpace(qc.Folder)
	if nf == catEmbZH || nf == catEmbEN || strings.EqualFold(targetOS, "embedded") {
		return adapted, false
	}
	normOS := opsprobe.NormalizeTargetOS(targetOS)
	if normOS == "" {
		return adapted, false
	}

	// 1. Direct semantic equivalent mapping for built-in or trigger-matched OS diagnostic commands
	if eqPayload, ok := lookupSemanticHostEquivalent(qc, normOS); ok && eqPayload != "" && eqPayload != qc.Payload {
		adapted.Payload = eqPayload
		if normOS == "windows" {
			adapted.LineEnding = "crlf"
		} else if adapted.LineEnding == "crlf" {
			adapted.LineEnding = "lf"
		}
		return adapted, true
	}

	// 2. General shell pipeline & command syntax conversion across POSIX <-> PowerShell and GNU <-> BSD/macOS
	switch normOS {
	case "windows":
		if nextPay, ok := translatePOSIXToWindowsPowerShell(qc.Payload); ok {
			adapted.Payload = nextPay
			adapted.LineEnding = "crlf"
			return adapted, true
		}
		// Even when syntax is already portable (e.g. `kubectl config get-contexts`), ensure CRLF on Windows
		if SnippetOSCompatibility(qc) == "any" && (adapted.LineEnding == "" || adapted.LineEnding == "lf") {
			adapted.LineEnding = "crlf"
		}
	case "darwin":
		if nextPay, ok := translateLinuxToDarwinBSD(qc.Payload); ok {
			adapted.Payload = nextPay
			if adapted.LineEnding == "crlf" {
				adapted.LineEnding = "lf"
			}
			return adapted, true
		}
	case "linux":
		if nextPay, ok := translateWindowsToPOSIX(qc.Payload, "linux"); ok {
			adapted.Payload = nextPay
			if adapted.LineEnding == "crlf" {
				adapted.LineEnding = "lf"
			}
			return adapted, true
		}
	}
	return adapted, false
}
