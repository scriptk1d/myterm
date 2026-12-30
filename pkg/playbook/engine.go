// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file engine.go
 * @brief Stateful multi-step automated Runbook Playbook Engine supporting `exec`, `upload`, `download`, `wait_tcp`, and `sleep` steps.
 * @ingroup playbook
 */
package playbook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"strconv"

	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// StepKind identifies the action performed by a single step in a Playbook.
type StepKind string

const (
	StepExec     StepKind = "exec"
	StepUpload   StepKind = "upload"
	StepDownload StepKind = "download"
	StepWaitTCP  StepKind = "wait_tcp"
	StepSleep    StepKind = "sleep"
)

// ErrorPolicy controls whether a step failure aborts the playbook or continues to subsequent steps.
type ErrorPolicy string

const (
	PolicyAbort    ErrorPolicy = "abort"
	PolicyContinue ErrorPolicy = "continue"
)

// StepStatus tracks the execution lifecycle of one Playbook step.
type StepStatus string

const (
	StatusPending   StepStatus = "pending"
	StatusRunning   StepStatus = "running"
	StatusSucceeded StepStatus = "succeeded"
	StatusFailed    StepStatus = "failed"
	StatusSkipped   StepStatus = "skipped"
)

// Step defines one declarative action inside a multi-step Playbook.
type Step struct {
	Name       string      `json:"name"`
	Kind       StepKind    `json:"kind"`
	Command    string      `json:"command,omitempty"`
	LocalPath  string      `json:"local_path,omitempty"`
	RemotePath string      `json:"remote_path,omitempty"`
	TargetAddr string      `json:"target_addr,omitempty"`
	TimeoutMS  int         `json:"timeout_ms,omitempty"`
	DurationMS int         `json:"duration_ms,omitempty"`
	ExpectExit     int         `json:"expect_exit,omitempty"`
	AssertContains string      `json:"assert_contains,omitempty"`
	RetryCount     int         `json:"retry_count,omitempty"`
	OnError        ErrorPolicy `json:"on_error,omitempty"`
}

// Spec serializes a reusable multi-step DevOps Runbook Playbook.
type Spec struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	BuiltIn     bool              `json:"built_in,omitempty"`
	Vars        map[string]string `json:"vars,omitempty"`
	Steps       []Step            `json:"steps"`
}

// StepResult records the timing, exit status, and captured output of a single executed Step.
type StepResult struct {
	Index    int           `json:"index"`
	Name     string        `json:"name"`
	Kind     StepKind      `json:"kind"`
	Status   StepStatus    `json:"status"`
	ExitCode int           `json:"exit_code"`
	Duration time.Duration `json:"duration_ns"`
	Output   string        `json:"output,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// Report aggregates the overall outcome and step-by-step trace of a Playbook execution.
type Report struct {
	PlaybookName string        `json:"playbook_name"`
	Succeeded    bool          `json:"succeeded"`
	StartedAt    time.Time     `json:"started_at"`
	Duration     time.Duration `json:"duration_ns"`
	Steps        []StepResult  `json:"steps"`
}

// TargetEnv binds the execution callbacks for running a Playbook against a live SSH/Local session or URI.
type TargetEnv struct {
	Exec    func(ctx context.Context, command string) (stdout, stderr string, exitCode int, err error)
	VFS     protocol.VFSSession
	DialTCP func(ctx context.Context, addr string) error
}

var (
	pbVarOnce sync.Once
	pbVarRe   *regexp.Regexp
)

func getPBVarRe() *regexp.Regexp {
	pbVarOnce.Do(func() {
		pbVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)(?:=([^}|]*))?(?:\|\s*([a-zA-Z0-9_]+))?\s*\}\}`)
	})
	return pbVarRe
}

func isSafePlaybookServiceUnit(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '@' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validatePlaybookLocalPath(rawTemplate, expanded string, forWrite bool) (string, error) {
	if strings.ContainsRune(expanded, 0) || strings.ContainsAny(expanded, "\r\n") {
		return "", errors.New("playbook: invalid control characters in local_path")
	}
	if strings.HasPrefix(expanded, "-") {
		return "", errors.New("playbook: local_path must not start with '-'")
	}
	for _, src := range []string{rawTemplate, expanded} {
		for _, seg := range strings.Split(strings.ReplaceAll(src, "\\", "/"), "/") {
			if seg == ".." {
				return "", errors.New("playbook: parent directory '..' traversal in local_path is rejected")
			}
		}
	}
	cleaned := filepath.Clean(expanded)
	if st, err := os.Lstat(cleaned); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("playbook: refusing symlink local_path %q", cleaned)
		}
		if st.IsDir() {
			return "", fmt.Errorf("playbook: local_path %q is a directory", cleaned)
		}
		if !forWrite && !st.Mode().IsRegular() {
			return "", fmt.Errorf("playbook: refusing non-regular local_path %q", cleaned)
		}
	}
	return cleaned, nil
}

func validateBuiltInVars(spec Spec, vars map[string]string) error {
	if !spec.BuiltIn {
		return nil
	}
	if c, ok := vars["container"]; ok && strings.TrimSpace(c) != "" {
		if !isSafePlaybookServiceUnit(strings.TrimSpace(c)) {
			return fmt.Errorf("playbook: invalid container identifier %q", c)
		}
	}
	if svc, ok := vars["service"]; ok && strings.TrimSpace(svc) != "" {
		if !isSafePlaybookServiceUnit(strings.TrimSpace(svc)) {
			return fmt.Errorf("playbook: invalid service unit identifier %q", svc)
		}
	}
	if rd, ok := vars["retain_days"]; ok && strings.TrimSpace(rd) != "" {
		days, err := strconv.Atoi(strings.TrimSpace(rd))
		if err != nil || days < 1 || days > 3650 {
			return fmt.Errorf("playbook: invalid retain_days %q (must be 1..3650)", rd)
		}
	}
	return nil
}

// ExpandVars resolves `{{key}}`, `{{key=default}}`, and `{{key=default|sh}}` templates against merged playbook and runtime variables.
func ExpandVars(input string, vars map[string]string) string {
	if !strings.Contains(input, "{{") {
		return input
	}
	return getPBVarRe().ReplaceAllStringFunc(input, func(m string) string {
		sub := getPBVarRe().FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		k := strings.TrimSpace(sub[1])
		val := ""
		hasVal := false
		if vars != nil {
			if v, ok := vars[k]; ok && v != "" {
				val = v
				hasVal = true
			}
		}
		if !hasVal && len(sub) >= 3 {
			val = sub[2]
		}
		filter := ""
		if len(sub) >= 4 {
			filter = strings.ToLower(strings.TrimSpace(sub[3]))
		}
		val = strings.ReplaceAll(val, "\x00", "")
		if filter == "sh" {
			return sysfallback.ShellSingleQuote(val)
		}
		return val
	})
}

// ExtractTemplateVars scans all steps in spec and returns a map of discovered variable names to their default values.
func ExtractTemplateVars(spec Spec) map[string]string {
	out := make(map[string]string)
	for k, v := range spec.Vars {
		out[k] = v
	}
	scan := func(s string) {
		for _, sub := range getPBVarRe().FindAllStringSubmatch(s, -1) {
			if len(sub) >= 2 {
				k := strings.TrimSpace(sub[1])
				if _, exists := out[k]; !exists {
					defVal := ""
					if len(sub) >= 3 {
						defVal = sub[2]
					}
					out[k] = defVal
				}
			}
		}
	}
	for _, st := range spec.Steps {
		scan(st.Command)
		scan(st.LocalPath)
		scan(st.RemotePath)
		scan(st.TargetAddr)
	}
	return out
}

// ParseSpecJSON parses and validates a JSON-encoded Playbook Spec.
func ParseSpecJSON(raw string) (Spec, error) {
	var sp Spec
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &sp); err != nil {
		return Spec{}, fmt.Errorf("playbook json: %w", err)
	}
	if strings.TrimSpace(sp.Name) == "" {
		return Spec{}, errors.New("playbook: name is required")
	}
	if len(sp.Steps) == 0 {
		return Spec{}, errors.New("playbook: at least one step is required")
	}
	if sp.ID == "" {
		sp.ID = fmt.Sprintf("pb-%d", time.Now().UnixNano())
	}
	return sp, nil
}

// FormatSpecJSON serializes a Playbook Spec as human-editable indented JSON.
func FormatSpecJSON(sp Spec) string {
	b, _ := json.MarshalIndent(sp, "", "  ")
	return string(b)
}

// Run executes all steps in spec sequentially against env, emitting live step updates via onStep.
func Run(
	ctx context.Context,
	spec Spec,
	overrideVars map[string]string,
	env TargetEnv,
	onStep func(StepResult),
) Report {
	mergedVars := ExtractTemplateVars(spec)
	for k, v := range overrideVars {
		if v != "" {
			mergedVars[k] = v
		}
	}

	startAll := time.Now()
	results := make([]StepResult, len(spec.Steps))
	for i, st := range spec.Steps {
		results[i] = StepResult{
			Index:  i,
			Name:   st.Name,
			Kind:   st.Kind,
			Status: StatusPending,
		}
	}

	emit := func(r StepResult) {
		results[r.Index] = r
		if onStep != nil {
			onStep(r)
		}
	}

	allOK := true
	aborted := false
	builtInErr := validateBuiltInVars(spec, mergedVars)
	if builtInErr != nil {
		aborted = true
		allOK = false
	}

	for i, st := range spec.Steps {
		if builtInErr != nil && i == 0 {
			emit(StepResult{
				Index:  0,
				Name:   st.Name,
				Kind:   st.Kind,
				Status: StatusFailed,
				Error:  builtInErr.Error(),
			})
			continue
		}
		if aborted || ctx.Err() != nil {
			emit(StepResult{
				Index:  i,
				Name:   st.Name,
				Kind:   st.Kind,
				Status: StatusSkipped,
			})
			allOK = false
			continue
		}

		stepStart := time.Now()
		emit(StepResult{
			Index:  i,
			Name:   st.Name,
			Kind:   st.Kind,
			Status: StatusRunning,
		})

		stepTimeout := 60 * time.Second
		if st.TimeoutMS > 0 {
			stepTimeout = time.Duration(st.TimeoutMS) * time.Millisecond
		}
		attempts := 1
		if st.RetryCount > 0 {
			attempts = 1 + st.RetryCount
		}
		var outStr string
		var exitCode int
		var stepErr error
		for try := 0; try < attempts; try++ {
			if ctx.Err() != nil {
				stepErr = ctx.Err()
				break
			}
			sCtx, cancel := context.WithTimeout(ctx, stepTimeout)
			outStr, exitCode, stepErr = executeSingleStep(sCtx, st, mergedVars, env)
			cancel()
			if stepErr == nil && strings.TrimSpace(st.AssertContains) != "" {
				want := strings.TrimSpace(ExpandVars(st.AssertContains, mergedVars))
				if want != "" && !strings.Contains(outStr, want) {
					stepErr = fmt.Errorf("output assertion failed: missing %q", want)
				}
			}
			if stepErr == nil {
				break
			}
			if try+1 < attempts {
				select {
				case <-ctx.Done():
				case <-time.After(400 * time.Millisecond):
				}
			}
		}

		dur := max(time.Since(stepStart), time.Duration(0))
		if stepErr != nil {
			allOK = false
			emit(StepResult{
				Index:    i,
				Name:     st.Name,
				Kind:     st.Kind,
				Status:   StatusFailed,
				ExitCode: exitCode,
				Duration: dur,
				Output:   outStr,
				Error:    stepErr.Error(),
			})
			if st.OnError != PolicyContinue {
				aborted = true
			}
			continue
		}

		emit(StepResult{
			Index:    i,
			Name:     st.Name,
			Kind:     st.Kind,
			Status:   StatusSucceeded,
			ExitCode: exitCode,
			Duration: dur,
			Output:   outStr,
		})
	}

	return Report{
		PlaybookName: spec.Name,
		Succeeded:    allOK,
		StartedAt:    startAll,
		Duration:     max(time.Since(startAll), time.Duration(0)),
		Steps:        results,
	}
}

func executeSingleStep(ctx context.Context, st Step, vars map[string]string, env TargetEnv) (string, int, error) {
	switch st.Kind {
	case StepExec, "":
		if env.Exec == nil {
			return "", -1, errors.New("playbook: target session does not support command execution")
		}
		cmd := strings.TrimSpace(ExpandVars(st.Command, vars))
		if cmd == "" {
			return "", -1, errors.New("playbook: empty exec command")
		}
		stdout, stderr, exitCode, err := env.Exec(ctx, cmd)
		combined := strings.TrimSpace(stdout)
		if strings.TrimSpace(stderr) != "" {
			if combined != "" {
				combined += "\n"
			}
			combined += strings.TrimSpace(stderr)
		}
		if err != nil {
			return combined, exitCode, err
		}
		if exitCode != st.ExpectExit {
			return combined, exitCode, fmt.Errorf("command exited with status %d (expected %d)", exitCode, st.ExpectExit)
		}
		return combined, exitCode, nil

	case StepUpload:
		if env.VFS == nil {
			return "", -1, errors.New("playbook: target session has no VFS channel for upload")
		}
		localP := strings.TrimSpace(ExpandVars(st.LocalPath, vars))
		remoteP := strings.TrimSpace(ExpandVars(st.RemotePath, vars))
		if localP == "" || remoteP == "" {
			return "", -1, errors.New("playbook: upload requires local_path and remote_path")
		}
		safeLocalP, vErr := validatePlaybookLocalPath(st.LocalPath, localP, false)
		if vErr != nil {
			return "", -1, vErr
		}
		f, err := os.Open(safeLocalP)
		if err != nil {
			return "", -1, err
		}
		defer f.Close()
		fi, _ := f.Stat()
		var total int64
		if fi != nil {
			total = fi.Size()
		}
		_ = env.VFS.MkdirAll(ctx, path.Dir(strings.ReplaceAll(remoteP, "\\", "/")), 0o755)
		wc, err := env.VFS.OpenWriter(ctx, remoteP, protocol.WriteOptions{Overwrite: true, TotalSize: total})
		if err != nil {
			return "", -1, err
		}
		n, cErr := io.Copy(wc, f)
		closeErr := wc.Close()
		if cErr != nil {
			return "", -1, cErr
		}
		if closeErr != nil {
			return "", -1, closeErr
		}
		return fmt.Sprintf("Uploaded %d bytes -> %s", n, remoteP), 0, nil

	case StepDownload:
		if env.VFS == nil {
			return "", -1, errors.New("playbook: target session has no VFS channel for download")
		}
		remoteP := strings.TrimSpace(ExpandVars(st.RemotePath, vars))
		localP := strings.TrimSpace(ExpandVars(st.LocalPath, vars))
		if remoteP == "" || localP == "" {
			return "", -1, errors.New("playbook: download requires remote_path and local_path")
		}
		safeLocalP, vErr := validatePlaybookLocalPath(st.LocalPath, localP, true)
		if vErr != nil {
			return "", -1, vErr
		}
		if err := os.MkdirAll(filepath.Dir(safeLocalP), 0o755); err != nil {
			return "", -1, err
		}
		rc, err := env.VFS.OpenReader(ctx, remoteP, 0)
		if err != nil {
			return "", -1, err
		}
		defer rc.Close()
		outF, err := os.OpenFile(safeLocalP, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return "", -1, err
		}
		n, cErr := io.Copy(outF, rc)
		closeErr := outF.Close()
		if cErr != nil {
			return "", -1, cErr
		}
		if closeErr != nil {
			return "", -1, closeErr
		}
		return fmt.Sprintf("Downloaded %d bytes -> %s", n, localP), 0, nil

	case StepWaitTCP:
		target := strings.TrimSpace(ExpandVars(st.TargetAddr, vars))
		if target == "" {
			return "", -1, errors.New("playbook: wait_tcp requires target_addr (host:port)")
		}
		dialFn := env.DialTCP
		if dialFn == nil {
			dialFn = func(dCtx context.Context, addr string) error {
				var d net.Dialer
				c, err := d.DialContext(dCtx, "tcp", addr)
				if err != nil {
					return err
				}
				return c.Close()
			}
		}
		attempts := 0
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			attempts++
			if err := dialFn(ctx, target); err == nil {
				return fmt.Sprintf("TCP %s reachable after %d probe(s)", target, attempts), 0, nil
			}
			select {
			case <-ctx.Done():
				return "", -1, fmt.Errorf("wait_tcp %s timed out after %d probe(s): %w", target, attempts, ctx.Err())
			case <-ticker.C:
			}
		}

	case StepSleep:
		dur := time.Duration(max(st.DurationMS, 0)) * time.Millisecond
		select {
		case <-ctx.Done():
			return "", -1, ctx.Err()
		case <-time.After(dur):
			return fmt.Sprintf("Slept %s", dur), 0, nil
		}

	default:
		return "", -1, fmt.Errorf("playbook: unsupported step kind %q", st.Kind)
	}
}

// BuiltInPlaybooks returns 3 production-ready DevOps runbook templates preloaded into Playbook Studio.
func BuiltInPlaybooks() []Spec {
	return []Spec{
		{
			ID:          "builtin-pb-health-check",
			Name:        "System Health Inspection",
			Description: "Checks kernel/uptime, memory/disk space, and failed systemd services.",
			BuiltIn:     true,
			Steps: []Step{
				{Name: "Kernel and uptime", Kind: StepExec, Command: "uname -a && uptime", TimeoutMS: 15000},
				{Name: "Memory and disk space", Kind: StepExec, Command: "free -h && df -h", TimeoutMS: 15000},
				{Name: "Failed services check", Kind: StepExec, Command: "systemctl --failed --no-pager || true", TimeoutMS: 15000, OnError: PolicyContinue},
			},
		},
		{
			ID:          "builtin-pb-docker-restart",
			Name:        "Docker Restart & Status Verify",
			Description: "Restarts a Docker container and asserts its status becomes running.",
			BuiltIn:     true,
			Vars:        map[string]string{"container": "app"},
			Steps: []Step{
				{Name: "Restart container", Kind: StepExec, Command: "docker restart {{container=app|sh}}", TimeoutMS: 30000},
				{Name: "Wait 1.5s for startup", Kind: StepSleep, DurationMS: 1500},
				{Name: "Verify running state", Kind: StepExec, Command: "docker inspect -f '{{.State.Status}}' {{container=app|sh}}", AssertContains: "running", RetryCount: 2, TimeoutMS: 15000},
			},
		},
		{
			ID:          "builtin-pb-disk-cleanup",
			Name:        "Log Cleanup & Disk Check",
			Description: "Compares disk free space before and after journal log vacuum.",
			BuiltIn:     true,
			Vars:        map[string]string{"retain_days": "7"},
			Steps: []Step{
				{Name: "Disk usage before", Kind: StepExec, Command: "df -h / /var", TimeoutMS: 15000},
				{Name: "Vacuum old journal logs", Kind: StepExec, Command: "sudo journalctl --vacuum-time={{retain_days=7|sh}}d", TimeoutMS: 30000, OnError: PolicyContinue},
				{Name: "Disk usage after", Kind: StepExec, Command: "df -h / /var", TimeoutMS: 15000},
			},
		},
		{
			ID:          "builtin-pb-rolling-deploy",
			Name:        "Service Binary Upload, Restart & Health Verify",
			Description: "Uploads a local release binary via SFTP, swaps permissions atomically, restarts the systemd unit, and verifies active status.",
			BuiltIn:     true,
			Steps: []Step{
				{Name: "Upload release binary to staging", Kind: StepUpload, LocalPath: "{{local_bin=./dist/app}}", RemotePath: "/tmp/{{service=myapp}}.new"},
				{Name: "Install binary & restart systemd service", Kind: StepExec, Command: "chmod 0755 /tmp/{{service=myapp|sh}}.new && sudo mv /tmp/{{service=myapp|sh}}.new /usr/local/bin/{{service=myapp|sh}} && sudo systemctl restart {{service=myapp|sh}}.service"},
				{Name: "Settle grace window", Kind: StepSleep, DurationMS: 800},
				{Name: "Verify service active", Kind: StepExec, Command: "systemctl is-active {{service=myapp|sh}}.service"},
			},
		},
		{
			ID:          "builtin-pb-nginx-safe-reload",
			Name:        "Nginx Config Backup, Syntax Test & Zero-Downtime Reload",
			Description: "Creates a timestamped backup of /etc/nginx, validates configuration syntax (`nginx -t`), and reloads only when valid.",
			BuiltIn:     true,
			Steps: []Step{
				{Name: "Archive current /etc/nginx", Kind: StepExec, Command: "sudo tar -czf /tmp/nginx-backup-$(date +%Y%m%d-%H%M%S).tar.gz -C /etc nginx"},
				{Name: "Validate nginx syntax", Kind: StepExec, Command: "sudo nginx -t"},
				{Name: "Reload nginx gracefully", Kind: StepExec, Command: "sudo systemctl reload nginx"},
			},
		},
		{
			ID:          "builtin-pb-diag-bundle",
			Name:        "Collect Host Diagnostic Bundle & Download Archive",
			Description: "Packages kernel dmesg, systemd failed units, listening sockets, and resource snapshot into a tarball and downloads it locally.",
			BuiltIn:     true,
			Steps: []Step{
				{Name: "Generate remote diagnostic archive", Kind: StepExec, Command: "mkdir -p /tmp/myterm-diag && (uname -a; uptime; df -h; free -m; ss -tulpn) > /tmp/myterm-diag/summary.txt 2>&1 && (systemctl --failed --no-pager > /tmp/myterm-diag/failed-units.txt 2>&1 || true) && tar -czf /tmp/myterm-diag.tar.gz -C /tmp myterm-diag"},
				{Name: "Download diagnostic archive", Kind: StepDownload, RemotePath: "/tmp/myterm-diag.tar.gz", LocalPath: "{{local_dest=./myterm-diag.tar.gz}}"},
				{Name: "Clean temporary remote staging", Kind: StepExec, Command: "rm -rf /tmp/myterm-diag /tmp/myterm-diag.tar.gz", OnError: PolicyContinue},
			},
		},
	}
}
