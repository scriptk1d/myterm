// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file tmux_cron.go
 * @brief Remote `tmux` persistent session discovery/attach/kill builders and `crontab` 5-field schedule validator & atomic installer.
 * @ingroup opsprobe
 */
package opsprobe

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"myterm/pkg/sysfallback"
)

func isSafeTmuxSession(s string) bool { return isSafeASCIIIdent(s, 0, false) }

// TmuxSession describes an active or detached `tmux` multiplexer session on a remote/local host.
type TmuxSession struct {
	Name      string
	Windows   int
	Attached  bool
	CreatedAt string
	Size      string
}

// CronJob describes a scheduled job parsed from a user `crontab -l` or system `/etc/cron*` table.
type CronJob struct {
	Source   string // "user-crontab" or file path under /etc/cron*
	Schedule string // e.g. "*/15 * * * *" or "@daily"
	User     string // Non-empty for system /etc/crontab entries
	Command  string
	Summary  string
}

// ValidateTmuxSessionName ensures a tmux session identifier contains no shell or tmux target metacharacters.
func ValidateTmuxSessionName(name string) error {
	s := strings.TrimSpace(name)
	if !isSafeTmuxSession(s) {
		return fmt.Errorf("opsprobe: invalid tmux session name %q (use letters, digits, '.', '_', or '-')", name)
	}
	return nil
}

// BuildTmuxDiscoveryCommand returns a non-interactive POSIX command listing all tmux sessions on the target host.
func BuildTmuxDiscoveryCommand() string {
	return sysfallback.PrependStandardPOSIXPath(
		`if command -v tmux >/dev/null 2>&1; then tmux list-sessions -F '#{session_name}|#{session_windows}|#{session_attached}|#{session_created_string}|#{session_width}x#{session_height}' 2>/dev/null || true; else echo "__MYTERM_NO_TMUX__"; fi`,
	)
}

// ParseTmuxSessions parses formatted `tmux list-sessions -F` lines into TmuxSession records.
func ParseTmuxSessions(raw string) ([]TmuxSession, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "__MYTERM_NO_TMUX__") {
		return nil, errors.New("tmux is not installed on target host")
	}
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "no server running") {
		return nil, nil
	}

	var list []TmuxSession
	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		wins, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
		attCount, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
		created := ""
		if len(parts) >= 4 {
			created = strings.TrimSpace(parts[3])
		}
		sz := ""
		if len(parts) >= 5 {
			sz = strings.TrimSpace(parts[4])
		}
		list = append(list, TmuxSession{
			Name:      strings.TrimSpace(parts[0]),
			Windows:   max(wins, 1),
			Attached:  attCount > 0,
			CreatedAt: created,
			Size:      sz,
		})
	}
	return list, nil
}

// BuildTmuxAttachOrCreateCommand returns an interactive command attaching to `name` (or creating it if absent).
func BuildTmuxAttachOrCreateCommand(name string) (string, error) {
	if err := ValidateTmuxSessionName(name); err != nil {
		return "", err
	}
	return fmt.Sprintf("tmux new-session -As %s", shellSingleQuote(strings.TrimSpace(name))), nil
}

// BuildTmuxKillSessionCommand returns a safe `tmux kill-session -t <name>` command.
func BuildTmuxKillSessionCommand(name string) (string, error) {
	if err := ValidateTmuxSessionName(name); err != nil {
		return "", err
	}
	return fmt.Sprintf("tmux kill-session -t %s 2>&1", shellSingleQuote(strings.TrimSpace(name))), nil
}

// --- Crontab Discovery, 5-Field Schedule Validator & Atomic Installer ---

const (
	userCronBeginMarker = "===MYTERM_USER_CRON_BEGIN==="
	userCronEndMarker   = "===MYTERM_USER_CRON_END==="
	sysCronBeginMarker  = "===MYTERM_SYS_CRON_BEGIN==="
)

// BuildCrontabDiscoveryCommand queries both the current user's `crontab -l` and readable `/etc/crontab` / `/etc/cron.d/*` lines.
func BuildCrontabDiscoveryCommand() string {
	return sysfallback.PrependStandardPOSIXPath(fmt.Sprintf(
		`echo "%s"; (crontab -l 2>/dev/null || true); echo "%s"; echo "%s"; `+
			`(for _cf in /etc/crontab /etc/cron.d/* /etc/crontabs/* /var/spool/cron/crontabs/*; do `+
			`[ -r "$_cf" ] && [ -f "$_cf" ] || continue; `+
			`awk -v f="$_cf" '!/^[ 	]*(#|$)/ { print f ":" $0 }' "$_cf" 2>/dev/null; `+
			`done || true)`,
		userCronBeginMarker, userCronEndMarker, sysCronBeginMarker,
	))
}

// ParseCrontabDiscovery extracts the raw editable user crontab text and parses both user and system CronJob rows.
func ParseCrontabDiscovery(raw string) (userCrontabText string, jobs []CronJob) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	bIdx := strings.Index(norm, userCronBeginMarker)
	eIdx := strings.Index(norm, userCronEndMarker)
	sIdx := strings.Index(norm, sysCronBeginMarker)

	if bIdx >= 0 && eIdx > bIdx {
		uPart := norm[bIdx+len(userCronBeginMarker) : eIdx]
		userCrontabText = strings.Trim(uPart, "\n")
		for _, line := range strings.Split(userCrontabText, "\n") {
			if job, ok := parseCronLine("user-crontab", line, false); ok {
				jobs = append(jobs, job)
			}
		}
	}

	if sIdx >= 0 {
		sPart := norm[sIdx+len(sysCronBeginMarker):]
		for _, line := range strings.Split(sPart, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			src := "/etc/crontab"
			rest := trimmed
			if colon := strings.IndexByte(trimmed, ':'); colon > 0 && strings.HasPrefix(trimmed, "/etc/") {
				src = trimmed[:colon]
				rest = strings.TrimSpace(trimmed[colon+1:])
			}
			if job, ok := parseCronLine(src, rest, true); ok {
				jobs = append(jobs, job)
			}
		}
	}
	return userCrontabText, jobs
}

func isCronEnvAssignment(line string) bool {
	if strings.HasPrefix(line, "@") {
		return false
	}
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return false
	}
	lhs := strings.TrimSpace(line[:eq])
	if lhs == "" || strings.ContainsAny(lhs, " \t*") {
		return false
	}
	for i := 0; i < len(lhs); i++ {
		c := lhs[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func parseCronLine(source, rawLine string, hasUserField bool) (CronJob, bool) {
	line := strings.TrimSpace(rawLine)
	if line == "" || strings.HasPrefix(line, "#") || isCronEnvAssignment(line) {
		return CronJob{}, false
	}

	fields := strings.Fields(line)
	if strings.HasPrefix(line, "@") {
		minFields := 2
		if hasUserField {
			minFields = 3
		}
		if len(fields) < minFields {
			return CronJob{}, false
		}
		sched := fields[0]
		summary, err := ValidateCronSchedule(sched)
		if err != nil {
			return CronJob{}, false
		}
		user := ""
		cmdIdx := 1
		if hasUserField {
			user = fields[1]
			cmdIdx = 2
		}
		cmd := extractRemainingAfterFields(line, cmdIdx)
		return CronJob{Source: source, Schedule: sched, User: user, Command: cmd, Summary: summary}, true
	}

	minFields := 6
	if hasUserField {
		minFields = 7
	}
	if len(fields) < minFields {
		return CronJob{}, false
	}
	sched := strings.Join(fields[:5], " ")
	summary, err := ValidateCronSchedule(sched)
	if err != nil {
		return CronJob{}, false
	}
	user := ""
	cmdIdx := 5
	if hasUserField {
		user = fields[5]
		cmdIdx = 6
	}
	cmd := extractRemainingAfterFields(line, cmdIdx)
	return CronJob{Source: source, Schedule: sched, User: user, Command: cmd, Summary: summary}, true
}

func extractRemainingAfterFields(s string, skipFields int) string {
	cur := strings.TrimSpace(s)
	for i := 0; i < skipFields; i++ {
		idx := strings.IndexAny(cur, " \t")
		if idx < 0 {
			return ""
		}
		cur = strings.TrimLeft(cur[idx:], " \t")
	}
	return cur
}

var (
	cronMonthNames = map[string]int{
		"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
		"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
	}
	cronDowNames = map[string]int{
		"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
	}
)

// ValidateCronSchedule validates a `@macro` or 5-field (`min hour dom mon dow`) cron schedule expression
// and returns a concise human-readable English cadence summary.
func ValidateCronSchedule(expr string) (string, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return "", errors.New("cron schedule is empty")
	}
	if strings.HasPrefix(trimmed, "@") {
		switch strings.ToLower(trimmed) {
		case "@reboot":
			return "At system boot", nil
		case "@hourly":
			return "Every hour (:00)", nil
		case "@daily", "@midnight":
			return "Daily at 00:00", nil
		case "@weekly":
			return "Weekly on Sunday at 00:00", nil
		case "@monthly":
			return "Monthly on day 1 at 00:00", nil
		case "@yearly", "@annually":
			return "Yearly on Jan 1 at 00:00", nil
		default:
			return "", fmt.Errorf("unsupported cron macro %q", trimmed)
		}
	}

	parts := strings.Fields(trimmed)
	if len(parts) != 5 {
		return "", fmt.Errorf("expected 5 cron fields (min hour dom mon dow), got %d", len(parts))
	}
	bounds := []struct {
		name  string
		lo    int
		hi    int
		names map[string]int
	}{
		{"minute", 0, 59, nil},
		{"hour", 0, 23, nil},
		{"day-of-month", 1, 31, nil},
		{"month", 1, 12, cronMonthNames},
		{"day-of-week", 0, 7, cronDowNames},
	}
	for i, b := range bounds {
		if err := validateCronField(parts[i], b.lo, b.hi, b.names); err != nil {
			return "", fmt.Errorf("cron %s field %q: %w", b.name, parts[i], err)
		}
	}

	return summarizeFiveFieldCron(parts), nil
}

func validateCronField(field string, lo, hi int, names map[string]int) error {
	for _, seg := range strings.Split(field, ",") {
		if seg == "" {
			return errors.New("empty list item")
		}
		base := seg
		if slash := strings.IndexByte(seg, '/'); slash >= 0 {
			base = seg[:slash]
			stepStr := seg[slash+1:]
			step, err := strconv.Atoi(stepStr)
			if err != nil || step <= 0 {
				return fmt.Errorf("invalid step %q", stepStr)
			}
		}
		if base == "*" {
			continue
		}
		if dash := strings.IndexByte(base, '-'); dash >= 0 {
			v1, err1 := parseCronAtom(base[:dash], lo, hi, names)
			v2, err2 := parseCronAtom(base[dash+1:], lo, hi, names)
			if err1 != nil || err2 != nil || v1 > v2 {
				return fmt.Errorf("invalid range %q", base)
			}
			continue
		}
		if _, err := parseCronAtom(base, lo, hi, names); err != nil {
			return err
		}
	}
	return nil
}

func parseCronAtom(tok string, lo, hi int, names map[string]int) (int, error) {
	low := strings.ToLower(strings.TrimSpace(tok))
	if names != nil {
		if v, ok := names[low]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(low)
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("value %q out of bounds [%d..%d]", tok, lo, hi)
	}
	return v, nil
}

func summarizeFiveFieldCron(p []string) string {
	switch {
	case p[0] == "*" && p[1] == "*" && p[2] == "*" && p[3] == "*" && p[4] == "*":
		return "Every minute"
	case strings.HasPrefix(p[0], "*/") && p[1] == "*" && p[2] == "*" && p[3] == "*" && p[4] == "*":
		return "Every " + strings.TrimPrefix(p[0], "*/") + " minutes"
	case p[2] == "*" && p[3] == "*" && p[4] == "*":
		if _, e0 := strconv.Atoi(p[0]); e0 == nil {
			if _, e1 := strconv.Atoi(p[1]); e1 == nil {
				return fmt.Sprintf("Daily at %02s:%02s", p[1], p[0])
			}
			if p[1] == "*" {
				return fmt.Sprintf("Hourly at minute :%02s", p[0])
			}
		}
	}
	return "Cron: " + strings.Join(p, " ")
}

// ValidateUserCrontabText validates every non-comment, non-environment line in a full user crontab document.
func ValidateUserCrontabText(text string) error {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	for idx, rawLine := range strings.Split(norm, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || isCronEnvAssignment(line) {
			continue
		}
		fields := strings.Fields(line)
		if strings.HasPrefix(line, "@") {
			if len(fields) < 2 {
				return fmt.Errorf("line %d: missing command after %s", idx+1, fields[0])
			}
			if _, err := ValidateCronSchedule(fields[0]); err != nil {
				return fmt.Errorf("line %d: %w", idx+1, err)
			}
			continue
		}
		if len(fields) < 6 {
			return fmt.Errorf("line %d: expected 5 schedule fields + command", idx+1)
		}
		if _, err := ValidateCronSchedule(strings.Join(fields[:5], " ")); err != nil {
			return fmt.Errorf("line %d: %w", idx+1, err)
		}
	}
	return nil
}

// BuildInstallUserCrontabCommand validates crontabText and constructs an injection-proof atomic `crontab -` install command.
func BuildInstallUserCrontabCommand(crontabText string) (string, error) {
	if err := ValidateUserCrontabText(crontabText); err != nil {
		return "", err
	}
	clean := strings.TrimRight(strings.ReplaceAll(crontabText, "\r\n", "\n"), "\n")
	if clean != "" {
		clean += "\n"
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(clean))
	script := fmt.Sprintf(
		`if printf '%%s' '%s' | base64 -d >/dev/null 2>&1; then printf '%%s' '%s' | base64 -d | crontab -; `+
			`elif printf '%%s' '%s' | base64 -D >/dev/null 2>&1; then printf '%%s' '%s' | base64 -D | crontab -; `+
			`elif command -v openssl >/dev/null 2>&1; then printf '%%s' '%s' | openssl enc -base64 -d | crontab -; `+
			`else printf '%%s' '%s' | python3 -c "import sys,base64;sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))" | crontab -; fi`,
		b64, b64, b64, b64, b64, b64,
	)
	return sysfallback.PrependStandardPOSIXPath(script), nil
}

// --- Extended Remote Tmux Topology (Sessions + Windows + Panes), Live Pane Capture & Direct Attach ---

const (
	tmuxSecSessions = "===MYTERM_TMUX_SESSIONS==="
	tmuxSecWindows  = "===MYTERM_TMUX_WINDOWS==="
	tmuxSecPanes    = "===MYTERM_TMUX_PANES==="
)

// TmuxWindow describes a window inside a remote or local `tmux` session.
type TmuxWindow struct {
	SessionName   string
	Index         int
	Name          string
	Active        bool
	Panes         int
	Size          string
	ActiveCommand string
	ActivePath    string
}

// TmuxPane describes an individual pane inside a `tmux` window.
type TmuxPane struct {
	SessionName string
	WindowIndex int
	PaneIndex   int
	Active      bool
	Size        string
	Command     string
	Path        string
	PID         int
	Title       string
}

// TmuxTopology aggregates all discovered sessions, windows, and panes on a target host.
type TmuxTopology struct {
	Installed bool
	Sessions  []TmuxSession
	Windows   []TmuxWindow
	Panes     []TmuxPane
}

// BuildTmuxFullTopologyCommand builds a single multiplexed POSIX query discovering all tmux sessions, windows, and panes.
func BuildTmuxFullTopologyCommand() string {
	return sysfallback.PrependStandardPOSIXPath(fmt.Sprintf(
		`if ! command -v tmux >/dev/null 2>&1; then echo "__MYTERM_NO_TMUX__"; else `+
			`echo "%s"; (tmux list-sessions -F '#{session_name}|#{session_windows}|#{session_attached}|#{session_created_string}|#{session_width}x#{session_height}' 2>/dev/null || true); `+
			`echo "%s"; (tmux list-windows -a -F '#{session_name}|#{window_index}|#{window_name}|#{window_active}|#{window_panes}|#{window_width}x#{window_height}|#{pane_current_command}|#{pane_current_path}' 2>/dev/null || true); `+
			`echo "%s"; (tmux list-panes -a -F '#{session_name}|#{window_index}|#{pane_index}|#{pane_active}|#{pane_width}x#{pane_height}|#{pane_current_command}|#{pane_current_path}|#{pane_pid}|#{pane_title}' 2>/dev/null || true); `+
			`fi`,
		tmuxSecSessions, tmuxSecWindows, tmuxSecPanes,
	))
}

// ParseTmuxTopology parses the output of BuildTmuxFullTopologyCommand into a structured TmuxTopology.
func ParseTmuxTopology(raw string) (TmuxTopology, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "__MYTERM_NO_TMUX__") {
		return TmuxTopology{Installed: false}, errors.New("tmux is not installed on target host")
	}
	topo := TmuxTopology{Installed: true}
	if trimmed == "" {
		return topo, nil
	}

	section := ""
	var sessLines []string
	for _, rawLn := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" {
			continue
		}
		switch ln {
		case tmuxSecSessions:
			section = "sessions"
			continue
		case tmuxSecWindows:
			section = "windows"
			continue
		case tmuxSecPanes:
			section = "panes"
			continue
		}
		if strings.Contains(strings.ToLower(ln), "no server running") || strings.Contains(strings.ToLower(ln), "error connecting to") {
			continue
		}

		switch section {
		case "sessions":
			sessLines = append(sessLines, ln)
		case "windows":
			p := strings.Split(ln, "|")
			if len(p) < 6 {
				continue
			}
			wIdx, _ := strconv.Atoi(strings.TrimSpace(p[1]))
			pCnt, _ := strconv.Atoi(strings.TrimSpace(p[4]))
			var actCmd, actPath string
			if len(p) >= 7 {
				actCmd = strings.TrimSpace(p[6])
			}
			if len(p) >= 8 {
				actPath = strings.TrimSpace(p[7])
			}
			topo.Windows = append(topo.Windows, TmuxWindow{
				SessionName:   strings.TrimSpace(p[0]),
				Index:         wIdx,
				Name:          strings.TrimSpace(p[2]),
				Active:        strings.TrimSpace(p[3]) == "1",
				Panes:         max(1, pCnt),
				Size:          strings.TrimSpace(p[5]),
				ActiveCommand: actCmd,
				ActivePath:    actPath,
			})
		case "panes":
			p := strings.Split(ln, "|")
			if len(p) < 7 {
				continue
			}
			wIdx, _ := strconv.Atoi(strings.TrimSpace(p[1]))
			pIdx, _ := strconv.Atoi(strings.TrimSpace(p[2]))
			pid := 0
			title := ""
			if len(p) >= 8 {
				pid, _ = strconv.Atoi(strings.TrimSpace(p[7]))
			}
			if len(p) >= 9 {
				title = strings.TrimSpace(p[8])
			}
			topo.Panes = append(topo.Panes, TmuxPane{
				SessionName: strings.TrimSpace(p[0]),
				WindowIndex: wIdx,
				PaneIndex:   pIdx,
				Active:      strings.TrimSpace(p[3]) == "1",
				Size:        strings.TrimSpace(p[4]),
				Command:     strings.TrimSpace(p[5]),
				Path:        strings.TrimSpace(p[6]),
				PID:         pid,
				Title:       title,
			})
		}
	}

	if len(sessLines) > 0 {
		sessions, _ := ParseTmuxSessions(strings.Join(sessLines, "\n"))
		topo.Sessions = sessions
	}
	return topo, nil
}

// BuildTmuxCapturePaneCommand constructs a read-only `tmux capture-pane -p` snapshot command for previewing a remote session/window/pane.
func BuildTmuxCapturePaneCommand(sessionName string, windowIdx, paneIdx, historyLines int) (string, error) {
	if err := ValidateTmuxSessionName(sessionName); err != nil {
		return "", err
	}
	target := strings.TrimSpace(sessionName)
	if windowIdx >= 0 {
		target = fmt.Sprintf("%s:%d", target, windowIdx)
		if paneIdx >= 0 {
			target = fmt.Sprintf("%s.%d", target, paneIdx)
		}
	}
	if historyLines <= 0 {
		historyLines = 30
	}
	return fmt.Sprintf("tmux capture-pane -p -t %s -S -%d 2>/dev/null || true", shellSingleQuote(target), historyLines), nil
}

// BuildTmuxAttachTargetCommand constructs an interactive `tmux` command attaching to a specific session (and optional window index, optionally detaching other clients with `-d`).
func BuildTmuxAttachTargetCommand(sessionName string, windowIdx int, detachOthers bool) (string, error) {
	if err := ValidateTmuxSessionName(sessionName); err != nil {
		return "", err
	}
	qSess := shellSingleQuote(strings.TrimSpace(sessionName))
	dFlag := ""
	if detachOthers {
		dFlag = "-d "
	}
	if windowIdx >= 0 {
		qWin := shellSingleQuote(fmt.Sprintf("%s:%d", strings.TrimSpace(sessionName), windowIdx))
		return fmt.Sprintf("tmux select-window -t %s 2>/dev/null; exec tmux attach-session %s-t %s", qWin, dFlag, qSess), nil
	}
	return fmt.Sprintf("exec tmux new-session -A %s-s %s", dFlag, qSess), nil
}

// BuildTmuxNewSessionDetachedCommand creates a new background tmux session with an optional initial window name and working directory.
func BuildTmuxNewSessionDetachedCommand(sessionName, windowName, startDir string) (string, error) {
	if err := ValidateTmuxSessionName(sessionName); err != nil {
		return "", err
	}
	cmd := fmt.Sprintf("tmux new-session -d -s %s", shellSingleQuote(strings.TrimSpace(sessionName)))
	if wn := strings.TrimSpace(windowName); wn != "" {
		if err := ValidateTmuxSessionName(wn); err != nil {
			return "", err
		}
		cmd += " -n " + shellSingleQuote(wn)
	}
	if sd := strings.TrimSpace(startDir); sd != "" {
		cmd += " -c " + shellSingleQuote(sd)
	}
	return cmd + " 2>&1", nil
}

// BuildTmuxNewWindowCommand opens a new window inside an existing tmux session.
func BuildTmuxNewWindowCommand(sessionName, windowName, startDir string) (string, error) {
	if err := ValidateTmuxSessionName(sessionName); err != nil {
		return "", err
	}
	cmd := fmt.Sprintf("tmux new-window -t %s", shellSingleQuote(strings.TrimSpace(sessionName)))
	if wn := strings.TrimSpace(windowName); wn != "" {
		if err := ValidateTmuxSessionName(wn); err != nil {
			return "", err
		}
		cmd += " -n " + shellSingleQuote(wn)
	}
	if sd := strings.TrimSpace(startDir); sd != "" {
		cmd += " -c " + shellSingleQuote(sd)
	}
	return cmd + " 2>&1", nil
}

// BuildTmuxRenameSessionCommand renames an existing tmux session safely.
func BuildTmuxRenameSessionCommand(oldName, newName string) (string, error) {
	if err := ValidateTmuxSessionName(oldName); err != nil {
		return "", err
	}
	if err := ValidateTmuxSessionName(newName); err != nil {
		return "", err
	}
	return fmt.Sprintf("tmux rename-session -t %s %s 2>&1", shellSingleQuote(strings.TrimSpace(oldName)), shellSingleQuote(strings.TrimSpace(newName))), nil
}

// BuildTmuxKillWindowCommand closes a specific window inside a tmux session.
func BuildTmuxKillWindowCommand(sessionName string, windowIdx int) (string, error) {
	if err := ValidateTmuxSessionName(sessionName); err != nil {
		return "", err
	}
	if windowIdx < 0 {
		return "", errors.New("opsprobe: invalid negative window index")
	}
	target := fmt.Sprintf("%s:%d", strings.TrimSpace(sessionName), windowIdx)
	return fmt.Sprintf("tmux kill-window -t %s 2>&1", shellSingleQuote(target)), nil
}
