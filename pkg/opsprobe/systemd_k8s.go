// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file systemd_k8s.go
 * @brief Pure-Go multi-init POSIX service discovery/control (`systemd` -> `OpenRC` -> `SysVinit/OpenWrt/BSD` -> `launchd`)
 *        and Kubernetes (`kubectl` -> `k3s kubectl` -> `microk8s kubectl`) Pod explorer command builders and parsers.
 * @ingroup opsprobe
 */
package opsprobe

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"myterm/pkg/sysfallback"
)

func isSafeASCIIIdent(s string, maxLen int, allowAt bool) bool {
	if s == "" || (maxLen > 0 && len(s) > maxLen) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-' || (allowAt && c == '@')
		if !ok {
			return false
		}
	}
	return true
}

func isSafeSystemdUnit(u string) bool {
	dot := strings.LastIndexByte(u, '.')
	if dot <= 0 || dot >= len(u)-1 {
		return false
	}
	switch u[dot+1:] {
	case "service", "timer", "socket", "target", "mount", "path", "initd", "openrc", "launchd":
		return isSafeASCIIIdent(u[:dot], 0, true)
	default:
		return false
	}
}

func isSafeServiceBase(s string) bool { return isSafeASCIIIdent(s, 0, true) }
func isSafeK8sIdent(s string) bool    { return isSafeASCIIIdent(s, 0, false) }

const k8sPathAndResolverSnippet = `export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/bin:/snap/bin:/run/current-system/sw/bin"
_myterm_kubectl() {
  if command -v kubectl >/dev/null 2>&1; then
    kubectl "$@"
  elif command -v k3s >/dev/null 2>&1; then
    k3s kubectl "$@"
  elif command -v microk8s >/dev/null 2>&1; then
    microk8s kubectl "$@"
  else
    echo "__MYTERM_NO_KUBECTL__"
    return 127
  fi
}`

// SystemdUnit represents one service, daemon, or timer discovered across `systemd`, `OpenRC`, `SysVinit`, or `launchd`.
type SystemdUnit struct {
	Name        string
	LoadState   string // e.g. "loaded", "openrc", "sysvinit", "launchd"
	ActiveState string // e.g. "active", "inactive", "failed"
	SubState    string // e.g. "running", "exited", "dead", "waiting", "stopped"
	Description string
	Backend     string // "systemd" (default), "openrc", "sysvinit", "launchd"
}

// K8sPod represents one Kubernetes Pod discovered via `kubectl` / `k3s kubectl` / `microk8s kubectl`.
type K8sPod struct {
	Namespace string
	Name      string
	Ready     string // e.g. "1/1", "0/2"
	Status    string // e.g. "Running", "CrashLoopBackOff", "Pending"
	Restarts  string // e.g. "0" or "4 (2m ago)"
	Age       string
	IP        string
	Node      string
}

// ValidateSystemdUnitName verifies that unit is a strict, shell-safe unit identifier.
func ValidateSystemdUnitName(unit string) error {
	u := strings.TrimSpace(unit)
	if !isSafeSystemdUnit(u) {
		return fmt.Errorf("opsprobe: invalid systemd unit name %q", unit)
	}
	return nil
}

// ValidateK8sIdentifier verifies a Kubernetes namespace, pod, or container name against shell metacharacters.
func ValidateK8sIdentifier(name string) error {
	s := strings.TrimSpace(name)
	if !isSafeK8sIdent(s) {
		return fmt.Errorf("opsprobe: invalid Kubernetes identifier %q", name)
	}
	return nil
}

func shellSingleQuote(s string) string {
	return sysfallback.ShellSingleQuote(s)
}

func stripInitSuffix(unit string) (baseName string, backendHint string) {
	u := strings.TrimSpace(unit)
	switch {
	case strings.HasSuffix(u, ".openrc"):
		return strings.TrimSuffix(u, ".openrc"), "openrc"
	case strings.HasSuffix(u, ".initd"):
		return strings.TrimSuffix(u, ".initd"), "sysvinit"
	case strings.HasSuffix(u, ".launchd"):
		return strings.TrimSuffix(u, ".launchd"), "launchd"
	case strings.HasSuffix(u, ".service"):
		return strings.TrimSuffix(u, ".service"), ""
	default:
		return u, ""
	}
}

// BuildSystemdDiscoveryCommand returns a non-interactive 4-tier POSIX service discovery script:
//   - Tier 1: `systemctl` (systemd on Linux)
//   - Tier 2: `rc-status` (OpenRC on Alpine / Gentoo / Artix)
//   - Tier 3: `service --status-all` or `/etc/init.d/*` (SysVinit / Debian containers / OpenWrt / BSD)
//   - Tier 4: `launchctl list` (macOS launchd)
func BuildSystemdDiscoveryCommand() string {
	return sysfallback.StandardPOSIXPathExport + "\n" +
		`if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "@@INIT:SYSTEMD@@"
  systemctl list-units --type=service,timer --all --no-pager --no-legend --plain 2>&1
elif command -v rc-status >/dev/null 2>&1; then
  echo "@@INIT:OPENRC@@"
  rc-status -a 2>/dev/null || rc-status 2>/dev/null
elif [ -d /etc/init.d ]; then
  echo "@@INIT:SYSVINIT@@"
  if command -v service >/dev/null 2>&1 && service --status-all >/dev/null 2>&1; then
    service --status-all 2>&1
  else
    for _s in /etc/init.d/*; do
      [ -f "$_s" ] && [ -x "$_s" ] || continue
      _bn=$(basename "$_s")
      case "$_bn" in README*|skeleton*|rc|rcS|functions*|*.sh) continue ;; esac
      _st="inactive"
      "$_s" status >/dev/null 2>&1 && _st="active"
      printf '%s\t%s\n' "$_bn" "$_st"
    done
  fi
elif command -v systemctl >/dev/null 2>&1; then
  echo "@@INIT:SYSTEMD@@"
  systemctl list-units --type=service,timer --all --no-pager --no-legend --plain 2>&1
elif command -v launchctl >/dev/null 2>&1; then
  echo "@@INIT:LAUNCHD@@"
  launchctl list 2>/dev/null
else
  echo "__MYTERM_NO_SYSTEMCTL__"
fi`
}

// ParseSystemdUnits parses `systemctl`, `rc-status` (OpenRC), `service --status-all` / `/etc/init.d` (SysVinit/OpenWrt),
// or `launchctl list` (macOS) output into sorted SystemdUnit records.
func ParseSystemdUnits(raw string) ([]SystemdUnit, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "__MYTERM_NO_SYSTEMCTL__") {
		return nil, errors.New("no supported service manager (systemd / OpenRC / SysVinit / launchctl) found on target host")
	}
	if trimmed == "" {
		return nil, nil
	}

	mode := "systemd"
	estLines := strings.Count(trimmed, "\n") + 1
	units := make([]SystemdUnit, 0, estLines)
	seenUnits := make(map[string]struct{}, estLines)
	curRunlevel := ""

	for rem := trimmed; rem != ""; {
		var line string
		if nl := strings.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = ""
		}
		line = strings.TrimRight(line, "\r")
		clean := strings.TrimSpace(line)
		if clean == "" {
			continue
		}
		switch clean {
		case "@@INIT:SYSTEMD@@":
			mode = "systemd"
			continue
		case "@@INIT:OPENRC@@":
			mode = "openrc"
			continue
		case "@@INIT:SYSVINIT@@":
			mode = "sysvinit"
			continue
		case "@@INIT:LAUNCHD@@":
			mode = "launchd"
			continue
		}

		switch mode {
		case "openrc":
			// Example OpenRC lines:
			// Runlevel: default
			//  sshd                                                              [  started  ]
			//  chronyd                                                           [  stopped  ]
			if strings.HasPrefix(strings.ToLower(clean), "runlevel:") {
				curRunlevel = strings.TrimSpace(clean[len("runlevel:"):])
				continue
			}
			lb := strings.IndexByte(clean, '[')
			rb := strings.LastIndexByte(clean, ']')
			if lb > 0 && rb > lb {
				svc := strings.TrimSpace(clean[:lb])
				stRaw := strings.ToLower(strings.TrimSpace(clean[lb+1 : rb]))
				if !isSafeServiceBase(svc) {
					continue
				}
				unitName := svc + ".openrc"
				if _, dup := seenUnits[unitName]; dup {
					continue
				}
				seenUnits[unitName] = struct{}{}
				actState := "inactive"
				subState := stRaw
				if strings.Contains(stRaw, "started") || strings.Contains(stRaw, "running") {
					actState = "active"
					subState = "running"
				} else if strings.Contains(stRaw, "crashed") || strings.Contains(stRaw, "failed") {
					actState = "failed"
				}
				desc := "OpenRC service"
				if curRunlevel != "" {
					desc = "OpenRC (" + curRunlevel + ")"
				}
				units = append(units, SystemdUnit{
					Name:        unitName,
					LoadState:   "openrc",
					ActiveState: actState,
					SubState:    subState,
					Description: desc,
					Backend:     "openrc",
				})
			}

		case "sysvinit":
			// Format A (`service --status-all`): ` [ + ]  ssh` or ` [ - ]  cron`
			// Format B (`/etc/init.d/*` loop): `dropbear\tactive`
			if strings.HasPrefix(clean, "[") {
				rb := strings.IndexByte(clean, ']')
				if rb > 1 {
					sym := strings.TrimSpace(clean[1:rb])
					svc := strings.TrimSpace(clean[rb+1:])
					if !isSafeServiceBase(svc) {
						continue
					}
					unitName := svc + ".initd"
					if _, dup := seenUnits[unitName]; dup {
						continue
					}
					seenUnits[unitName] = struct{}{}
					actState, subState := "inactive", "stopped"
					if sym == "+" {
						actState, subState = "active", "running"
					}
					units = append(units, SystemdUnit{
						Name:        unitName,
						LoadState:   "sysvinit",
						ActiveState: actState,
						SubState:    subState,
						Description: "SysVinit / init.d service",
						Backend:     "sysvinit",
					})
				}
				continue
			}
			parts := strings.Fields(clean)
			if len(parts) >= 2 && isSafeServiceBase(parts[0]) {
				unitName := parts[0] + ".initd"
				if _, dup := seenUnits[unitName]; dup {
					continue
				}
				seenUnits[unitName] = struct{}{}
				actState := "inactive"
				subState := "stopped"
				if parts[1] == "active" {
					actState = "active"
					subState = "running"
				}
				units = append(units, SystemdUnit{
					Name:        unitName,
					LoadState:   "sysvinit",
					ActiveState: actState,
					SubState:    subState,
					Description: "/etc/init.d/" + parts[0],
					Backend:     "sysvinit",
				})
			}

		case "launchd":
			// `PID  Status  Label`
			if strings.HasPrefix(clean, "PID") {
				continue
			}
			fields := strings.Fields(clean)
			if len(fields) >= 3 && isSafeServiceBase(fields[2]) {
				lbl := fields[2]
				unitName := lbl + ".launchd"
				if _, dup := seenUnits[unitName]; dup {
					continue
				}
				seenUnits[unitName] = struct{}{}
				pidStr, exitStr := fields[0], fields[1]
				actState, subState := "inactive", "stopped"
				if pidStr != "-" && pidStr != "0" {
					actState, subState = "active", "running (PID "+pidStr+")"
				} else if exitStr != "0" && exitStr != "-" {
					actState, subState = "failed", "exit "+exitStr
				}
				units = append(units, SystemdUnit{
					Name:        unitName,
					LoadState:   "launchd",
					ActiveState: actState,
					SubState:    subState,
					Description: "macOS launchd job",
					Backend:     "launchd",
				})
			}

		default:
			cleanSys := strings.TrimSpace(strings.TrimLeft(clean, "●* "))
			fields := strings.Fields(cleanSys)
			if len(fields) < 4 {
				continue
			}
			name := fields[0]
			if !strings.Contains(name, ".") {
				continue
			}
			if _, dup := seenUnits[name]; dup {
				continue
			}
			seenUnits[name] = struct{}{}
			desc := ""
			if len(fields) > 4 {
				desc = strings.Join(fields[4:], " ")
			}
			units = append(units, SystemdUnit{
				Name:        name,
				LoadState:   fields[1],
				ActiveState: fields[2],
				SubState:    fields[3],
				Description: desc,
				Backend:     "systemd",
			})
		}
	}

	sort.Slice(units, func(i, j int) bool {
		rank := func(state string) int {
			switch state {
			case "failed":
				return 0
			case "active":
				return 1
			default:
				return 2
			}
		}
		ri, rj := rank(units[i].ActiveState), rank(units[j].ActiveState)
		if ri != rj {
			return ri < rj
		}
		return units[i].Name < units[j].Name
	})
	return units, nil
}

// BuildSystemdActionCommand builds a validated service control command (`systemctl` -> `rc-service` -> `service` -> `/etc/init.d` -> `launchctl`)
// wrapped with multi-tier privilege escalation (`uid==0` direct bypass -> `sudo -S -p ''` -> `doas` -> `su`).
func BuildSystemdActionCommand(unit, action string, useSudo bool) (string, error) {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return "", err
	}
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "start", "stop", "restart", "reload", "enable", "disable", "status":
	default:
		return "", fmt.Errorf("opsprobe: unsupported systemctl action %q", action)
	}

	cleanUnit := strings.TrimSpace(unit)
	baseSvc, backend := stripInitSuffix(cleanUnit)
	qUnit := shellSingleQuote(cleanUnit)
	qBase := shellSingleQuote(baseSvc)

	var inner string
	switch backend {
	case "openrc":
		switch act {
		case "enable":
			inner = fmt.Sprintf("rc-update add %s default 2>&1", qBase)
		case "disable":
			inner = fmt.Sprintf("rc-update del %s default 2>&1", qBase)
		default:
			inner = fmt.Sprintf("rc-service %s %s 2>&1", qBase, act)
		}
	case "sysvinit":
		inner = fmt.Sprintf("(if command -v service >/dev/null 2>&1; then service %s %s; else /etc/init.d/%s %s; fi) 2>&1", qBase, act, qBase, act)
	case "launchd":
		switch act {
		case "stop":
			inner = fmt.Sprintf("launchctl stop %s 2>&1", qBase)
		case "start", "restart":
			inner = fmt.Sprintf("(launchctl stop %s 2>/dev/null || true; launchctl start %s) 2>&1", qBase, qBase)
		default:
			inner = fmt.Sprintf("launchctl list %s 2>&1", qBase)
		}
	default:
		if act == "status" {
			return sysfallback.PrependStandardPOSIXPath(
				fmt.Sprintf("if command -v systemctl >/dev/null 2>&1; then systemctl status --no-pager -n 40 %s 2>&1; elif command -v rc-service >/dev/null 2>&1; then rc-service %s status 2>&1; elif command -v service >/dev/null 2>&1; then service %s status 2>&1; else /etc/init.d/%s status 2>&1; fi",
					qUnit, qBase, qBase, qBase),
			), nil
		}
		inner = fmt.Sprintf("if command -v systemctl >/dev/null 2>&1; then systemctl %s %s 2>&1; elif command -v rc-service >/dev/null 2>&1; then rc-service %s %s 2>&1; elif command -v service >/dev/null 2>&1; then service %s %s 2>&1; else /etc/init.d/%s %s 2>&1; fi",
			act, qUnit, qBase, act, qBase, act, qBase, act)
	}

	if act == "status" || !useSudo {
		return sysfallback.PrependStandardPOSIXPath(inner), nil
	}
	return sysfallback.WrapPOSIXPrivilegeCommand(inner, true, true), nil
}

// BuildSystemdJournalCommand builds a safe service log tail command with multi-tier fallbacks
// (`journalctl -u` -> `logread` [OpenWrt/BusyBox] -> `/var/log/<service>.log` / `/var/log/syslog` / `/var/log/messages`).
func BuildSystemdJournalCommand(unit string, tailLines int) (string, error) {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return "", err
	}
	cleanUnit := strings.TrimSpace(unit)
	baseSvc, _ := stripInitSuffix(cleanUnit)
	qUnit := shellSingleQuote(cleanUnit)
	qBase := shellSingleQuote(baseSvc)
	if tailLines < 0 {
		// Unbounded full service log retrieval (`tailLines < 0`, e.g. "all")
		scriptAll := fmt.Sprintf(
			`if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then `+
				`journalctl -u %s --no-pager -o short-iso 2>&1; `+
				`elif command -v logread >/dev/null 2>&1; then `+
				`logread 2>&1 | grep -i -F -- %s; `+
				`elif [ -r "/var/log/%s.log" ]; then `+
				`cat "/var/log/%s.log" 2>&1; `+
				`elif [ -r /var/log/syslog ]; then `+
				`grep -i -F -- %s /var/log/syslog 2>/dev/null; `+
				`elif [ -r /var/log/messages ]; then `+
				`grep -i -F -- %s /var/log/messages 2>/dev/null; `+
				`elif command -v log >/dev/null 2>&1 && [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then `+
				`log show --last 2h --style compact --predicate "process CONTAINS[c] %s" 2>&1; `+
				`else journalctl -u %s --no-pager -o short-iso 2>&1; fi`,
			qUnit, qBase, baseSvc, baseSvc, qBase, qBase, qBase, qUnit,
		)
		return sysfallback.PrependStandardPOSIXPath(scriptAll), nil
	}
	if tailLines == 0 {
		tailLines = 1000
	} else if tailLines > 100000 {
		tailLines = 100000
	}
	script := fmt.Sprintf(
		`if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then `+
			`journalctl -u %s -n %d --no-pager -o short-iso 2>&1; `+
			`elif command -v logread >/dev/null 2>&1; then `+
			`logread 2>&1 | grep -i -F -- %s | tail -n %d; `+
			`elif [ -r "/var/log/%s.log" ]; then `+
			`tail -n %d "/var/log/%s.log" 2>&1; `+
			`elif [ -r /var/log/syslog ]; then `+
			`grep -i -F -- %s /var/log/syslog 2>/dev/null | tail -n %d; `+
			`elif [ -r /var/log/messages ]; then `+
			`grep -i -F -- %s /var/log/messages 2>/dev/null | tail -n %d; `+
			`elif command -v log >/dev/null 2>&1 && [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then `+
			`log show --last 1h --style compact --predicate "process CONTAINS[c] %s" 2>&1 | tail -n %d; `+
			`else journalctl -u %s -n %d --no-pager -o short-iso 2>&1; fi`,
		qUnit, tailLines,
		qBase, tailLines,
		baseSvc, tailLines, baseSvc,
		qBase, tailLines,
		qBase, tailLines,
		qBase, tailLines,
		qUnit, tailLines,
	)
	return sysfallback.PrependStandardPOSIXPath(script), nil
}

// BuildSystemdUnitPathProbeCommand resolves the on-disk definition file path (`FragmentPath`, `/etc/init.d/<svc>`, or `LaunchDaemons` plist).
func BuildSystemdUnitPathProbeCommand(unit string) (string, error) {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return "", err
	}
	cleanUnit := strings.TrimSpace(unit)
	baseSvc, _ := stripInitSuffix(cleanUnit)
	qUnit := shellSingleQuote(cleanUnit)
	qBase := shellSingleQuote("/etc/init.d/" + baseSvc)
	return sysfallback.PrependStandardPOSIXPath(fmt.Sprintf(
		`if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then `+
			`systemctl show -p FragmentPath --value %s 2>/dev/null; `+
			`elif [ -f %s ]; then printf '%%s\n' %s; `+
			`elif [ -f "/Library/LaunchDaemons/%s.plist" ]; then printf '%%s\n' "/Library/LaunchDaemons/%s.plist"; `+
			`fi`,
		qUnit, qBase, qBase, baseSvc, baseSvc,
	)), nil
}

// BuildKubectlPodsDiscoveryCommand returns a `kubectl get pods -o wide` command supporting `kubectl`, `k3s kubectl`, and `microk8s kubectl`.
func BuildKubectlPodsDiscoveryCommand(namespace string) (string, error) {
	ns := strings.TrimSpace(namespace)
	if ns == "" || strings.EqualFold(ns, "all") || ns == "*" {
		return k8sPathAndResolverSnippet + "\n_myterm_kubectl get pods --all-namespaces -o wide --no-headers 2>&1", nil
	}
	if err := ValidateK8sIdentifier(ns); err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"%s\n_myterm_kubectl get pods -n %s -o wide --no-headers 2>&1",
		k8sPathAndResolverSnippet,
		shellSingleQuote(ns),
	), nil
}

// ParseKubectlPodsWide parses `kubectl get pods [--all-namespaces] -o wide --no-headers` output into K8sPod records.
func ParseKubectlPodsWide(raw string, fixedNamespace string) ([]K8sPod, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "__MYTERM_NO_KUBECTL__") {
		return nil, errors.New("kubectl (or k3s / microk8s) is not installed on target host")
	}
	if trimmed == "" || strings.HasPrefix(strings.ToLower(trimmed), "no resources found") {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "error") || strings.HasPrefix(strings.ToLower(trimmed), "the connection to the server") {
		return nil, errors.New(trimmed)
	}

	allNS := fixedNamespace == "" || strings.EqualFold(fixedNamespace, "all") || fixedNamespace == "*"
	var pods []K8sPod

	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		offset := 0
		ns := fixedNamespace
		if allNS {
			if len(fields) < 6 {
				continue
			}
			ns = fields[0]
			offset = 1
		} else if len(fields) < 5 {
			continue
		}

		name := fields[offset]
		ready := fields[offset+1]
		status := fields[offset+2]

		idx := offset + 3
		restarts := fields[idx]
		idx++
		if idx+1 < len(fields) && strings.HasPrefix(fields[idx], "(") {
			for idx < len(fields) {
				restarts += " " + fields[idx]
				endsParen := strings.HasSuffix(fields[idx], ")")
				idx++
				if endsParen {
					break
				}
			}
		}

		age := ""
		if idx < len(fields) {
			age = fields[idx]
			idx++
		}
		ip := ""
		if idx < len(fields) && fields[idx] != "<none>" {
			ip = fields[idx]
			idx++
		} else if idx < len(fields) {
			idx++
		}
		node := ""
		if idx < len(fields) && fields[idx] != "<none>" {
			node = fields[idx]
		}

		pods = append(pods, K8sPod{
			Namespace: ns,
			Name:      name,
			Ready:     ready,
			Status:    status,
			Restarts:  restarts,
			Age:       age,
			IP:        ip,
			Node:      node,
		})
	}
	return pods, nil
}

// BuildKubectlLogsCommand builds a safe `kubectl logs` (with `k3s`/`microk8s` fallback) tail command for a Pod.
func BuildKubectlLogsCommand(namespace, podName string, tailLines int) (string, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return "", err
	}
	if err := ValidateK8sIdentifier(podName); err != nil {
		return "", err
	}
	if tailLines < 0 {
		return fmt.Sprintf("%s\n_myterm_kubectl logs -n %s %s --all-containers=true 2>&1",
			k8sPathAndResolverSnippet, shellSingleQuote(namespace), shellSingleQuote(podName)), nil
	}
	if tailLines == 0 {
		tailLines = 1000
	} else if tailLines > 100000 {
		tailLines = 100000
	}
	return fmt.Sprintf("%s\n_myterm_kubectl logs -n %s %s --tail=%d --all-containers=true 2>&1",
		k8sPathAndResolverSnippet, shellSingleQuote(namespace), shellSingleQuote(podName), tailLines), nil
}

// BuildKubectlExecShellCommand builds an interactive shell command (`sh` / `bash` / `powershell.exe` / `cmd.exe` fallback) inside a Kubernetes Pod on a POSIX host.
func BuildKubectlExecShellCommand(namespace, podName string) (string, error) {
	return BuildKubectlExecShellCommandForOS(namespace, podName, "linux")
}

// BuildKubectlExecShellCommandForOS builds a host-OS-safe interactive `kubectl exec -it` command with automatic fallback
// across Linux containers (`bash` -> `sh`) and Windows Server containers (`powershell.exe` -> `cmd.exe`).
func BuildKubectlExecShellCommandForOS(namespace, podName, hostTargetOS string) (string, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return "", err
	}
	if err := ValidateK8sIdentifier(podName); err != nil {
		return "", err
	}
	if NormalizeTargetOS(hostTargetOS) == "windows" {
		psNS := psSingleQuote(namespace)
		psPod := psSingleQuote(podName)
		return fmt.Sprintf(
			`powershell -NoProfile -Command "kubectl exec -it -n %s %s -- sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'; if ($LASTEXITCODE -ne 0) { kubectl exec -it -n %s %s -- powershell.exe; if ($LASTEXITCODE -ne 0) { kubectl exec -it -n %s %s -- cmd.exe } }"`,
			psNS, psPod, psNS, psPod, psNS, psPod,
		), nil
	}
	qNS := shellSingleQuote(namespace)
	qPod := shellSingleQuote(podName)
	return fmt.Sprintf(
		"KCTL=$(command -v kubectl 2>/dev/null || echo 'k3s kubectl'); $KCTL exec -it -n %s %s -- sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi' || kubectl exec -it -n %s %s -- powershell.exe || kubectl exec -it -n %s %s -- cmd.exe",
		qNS, qPod, qNS, qPod, qNS, qPod,
	), nil
}

// BuildKubectlPortForwardCommand builds a `kubectl port-forward` command binding 127.0.0.1:localPort -> remotePort.
func BuildKubectlPortForwardCommand(namespace, podName string, localPort, podPort int) (string, error) {
	if err := ValidateK8sIdentifier(namespace); err != nil {
		return "", err
	}
	if err := ValidateK8sIdentifier(podName); err != nil {
		return "", err
	}
	if localPort <= 0 || localPort > 65535 || podPort <= 0 || podPort > 65535 {
		return "", errors.New("opsprobe: port numbers must be in range 1..65535")
	}
	return fmt.Sprintf("kubectl port-forward -n %s pod/%s --address 127.0.0.1 %s:%s",
		shellSingleQuote(namespace), shellSingleQuote(podName), strconv.Itoa(localPort), strconv.Itoa(podPort)), nil
}
