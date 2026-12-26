/**
 * @file runner.go
 * @brief Agentless parallel multi-host SSH batch command executor, template expander, outlier detector, and CSV/JSON exporter.
 * @ingroup batchrun
 */
package batchrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

const maxCapturedBytesPerStream = 512 * 1024

// HostStatus represents the lifecycle state of one target host inside a batch execution run.
type HostStatus string

const (
	StatusPending   HostStatus = "pending"
	StatusRunning   HostStatus = "running"
	StatusSucceeded HostStatus = "succeeded"
	StatusFailed    HostStatus = "failed"
	StatusCancelled HostStatus = "cancelled"
)

// TargetHost identifies a single remote endpoint selected for parallel batch execution.
type TargetHost struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Folder string `json:"folder,omitempty"`
	URI    string `json:"uri"`
}

// BatchRequest specifies the target host inventory, command template, concurrency limit, and per-host timeout.
type BatchRequest struct {
	Targets        []TargetHost
	Command        string
	Vars           map[string]string
	Concurrency    int
	PerHostTimeout time.Duration
}

// HostResult stores the execution telemetry, exit code, and captured output streams of a single host.
type HostResult struct {
	Index       int           `json:"index"`
	Target      TargetHost    `json:"target"`
	Status      HostStatus    `json:"status"`
	ExitCode    int           `json:"exit_code"`
	Multiplexed bool          `json:"multiplexed"`
	StartedAt   time.Time     `json:"started_at"`
	Duration    time.Duration `json:"duration_ns"`
	DurationStr string        `json:"duration"`
	Stdout      string        `json:"stdout"`
	Stderr      string        `json:"stderr"`
	OutputHash  string        `json:"output_hash"`
	Error       string        `json:"error,omitempty"`
}

// BatchSummary aggregates cluster-wide completion counts and output consistency metrics.
type BatchSummary struct {
	Total           int
	Succeeded       int
	Failed          int
	Cancelled       int
	Running         int
	DistinctOutputs int
	MajorityHash    string
}

// HostExecutorFunc executes an expanded command against one TargetHost.
type HostExecutorFunc func(ctx context.Context, target TargetHost, command string) (stdout, stderr string, exitCode int, muxShared bool, err error)

var templateVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)(?:=([^}|]*))?(?:\|\s*([a-zA-Z0-9_]+))?\s*\}\}`)

// ExpandTemplate resolves `{{var}}`, `{{var=default}}`, and `{{var=default|sh}}` placeholders using vars.
// Explicit entries in vars (including explicit empty strings `""`) take precedence over inline defaults;
// placeholders with `|sh` (or without `|raw` when containing shell metacharacters? Wait: default `|sh` filter quotes via ShellSingleQuote).
func ExpandTemplate(rawCommand string, vars map[string]string) string {
	if !strings.Contains(rawCommand, "{{") {
		return rawCommand
	}
	return templateVarRe.ReplaceAllStringFunc(rawCommand, func(match string) string {
		sub := templateVarRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		key := strings.TrimSpace(sub[1])
		val := ""
		found := false
		if vars != nil {
			if v, ok := vars[key]; ok {
				val = v
				found = true
			}
		}
		if !found && len(sub) >= 3 {
			val = sub[2]
		}
		val = strings.ReplaceAll(val, "\x00", "")
		filter := ""
		if len(sub) >= 4 {
			filter = strings.ToLower(strings.TrimSpace(sub[3]))
		}
		if filter == "sh" {
			return sysfallback.ShellSingleQuote(val)
		}
		return val
	})
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		c.truncated = true
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

func (c *cappedBuffer) String() string {
	s := c.buf.String()
	if c.truncated {
		s += "\n... [output truncated at 512 KiB]"
	}
	return s
}

// NewSSHRegistryExecutor builds a HostExecutorFunc backed by ProtocolRegistry and DefaultSSHPool() connection multiplexing.
func NewSSHRegistryExecutor(reg *protocol.ProtocolRegistry, opts ...protocol.OpenOption) HostExecutorFunc {
	if reg == nil {
		reg = protocol.NewDefaultRegistry()
	}
	return func(ctx context.Context, target TargetHost, command string) (string, string, int, bool, error) {
		var outBuf = &cappedBuffer{limit: maxCapturedBytesPerStream}
		var errBuf = &cappedBuffer{limit: maxCapturedBytesPerStream}

		muxShared, err := reg.ExecSSHCommand(ctx, target.URI, command, outBuf, errBuf, opts...)
		exitCode := 0
		if err != nil {
			var exitErr *ssh.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitStatus()
				return outBuf.String(), errBuf.String(), exitCode, muxShared, nil
			}
			exitCode = -1
		}
		return outBuf.String(), errBuf.String(), exitCode, muxShared, err
	}
}

// RunBatch executes req.Command concurrently across req.Targets using a bounded worker pool,
// invoking onProgress whenever a host transitions to Running or completes.
func RunBatch(
	ctx context.Context,
	req BatchRequest,
	execFn HostExecutorFunc,
	onProgress func(res HostResult),
) []HostResult {
	n := len(req.Targets)
	if n == 0 {
		return nil
	}
	expandedCmd := strings.TrimSpace(ExpandTemplate(req.Command, req.Vars))
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	if concurrency > 64 {
		concurrency = 64
	}
	if concurrency > n {
		concurrency = n
	}
	timeout := req.PerHostTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	results := make([]HostResult, n)
	for i, tgt := range req.Targets {
		results[i] = HostResult{
			Index:  i,
			Target: tgt,
			Status: StatusPending,
		}
	}

	var resMu sync.Mutex
	var progMu sync.Mutex
	emit := func(r HostResult) {
		resMu.Lock()
		results[r.Index] = r
		resMu.Unlock()
		if onProgress != nil {
			progMu.Lock()
			onProgress(r)
			progMu.Unlock()
		}
	}

	jobs := make(chan int, n)
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				tgt := req.Targets[idx]
				if err := ctx.Err(); err != nil {
					emit(HostResult{
						Index:    idx,
						Target:   tgt,
						Status:   StatusCancelled,
						ExitCode: -1,
						Error:    err.Error(),
					})
					continue
				}

				start := time.Now()
				emit(HostResult{
					Index:     idx,
					Target:    tgt,
					Status:    StatusRunning,
					StartedAt: start,
				})

				hostCtx, cancel := context.WithTimeout(ctx, timeout)
				stdout, stderr, exitCode, muxShared, err := execFn(hostCtx, tgt, expandedCmd)
				cancel()

				dur := max(time.Since(start), time.Duration(0))
				normOut := strings.TrimSpace(strings.ReplaceAll(stdout, "\r\n", "\n"))
				sum := sha256.Sum256([]byte(normOut))
				outHash := hex.EncodeToString(sum[:8])

				status := StatusSucceeded
				errMsg := ""
				if err != nil {
					if errors.Is(err, context.Canceled) {
						status = StatusCancelled
					} else {
						status = StatusFailed
					}
					errMsg = err.Error()
				} else if exitCode != 0 {
					status = StatusFailed
					errMsg = fmt.Sprintf("exit status %d", exitCode)
				}

				emit(HostResult{
					Index:       idx,
					Target:      tgt,
					Status:      status,
					ExitCode:    exitCode,
					Multiplexed: muxShared,
					StartedAt:   start,
					Duration:    dur,
					DurationStr: dur.Round(time.Millisecond).String(),
					Stdout:      stdout,
					Stderr:      stderr,
					OutputHash:  outHash,
					Error:       errMsg,
				})
			}
		}()
	}
	wg.Wait()

	resMu.Lock()
	out := append([]HostResult(nil), results...)
	resMu.Unlock()
	return out
}

// Summarize computes cluster-wide pass/fail counts and identifies the majority stdout hash for outlier detection.
func Summarize(results []HostResult) BatchSummary {
	var s BatchSummary
	s.Total = len(results)
	hashCounts := make(map[string]int)
	bestCount := 0

	for _, r := range results {
		switch r.Status {
		case StatusSucceeded:
			s.Succeeded++
		case StatusFailed:
			s.Failed++
		case StatusCancelled:
			s.Cancelled++
		case StatusRunning:
			s.Running++
		}
		if r.OutputHash != "" && (r.Status == StatusSucceeded || r.Status == StatusFailed) {
			hashCounts[r.OutputHash]++
			if hashCounts[r.OutputHash] > bestCount {
				bestCount = hashCounts[r.OutputHash]
				s.MajorityHash = r.OutputHash
			}
		}
	}
	s.DistinctOutputs = len(hashCounts)
	return s
}

func sanitizeCSVFormulaCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// ExportCSV serializes multi-host batch execution results into an RFC 4180 CSV audit table
// while neutralizing spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
func ExportCSV(results []HostResult) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{"host_name", "folder", "uri", "status", "exit_code", "duration_ms", "multiplexed", "output_hash", "stdout", "stderr", "error"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, r := range results {
		row := []string{
			sanitizeCSVFormulaCell(r.Target.Name),
			sanitizeCSVFormulaCell(r.Target.Folder),
			sanitizeCSVFormulaCell(r.Target.URI),
			string(r.Status),
			strconv.Itoa(r.ExitCode),
			strconv.FormatInt(r.Duration.Milliseconds(), 10),
			strconv.FormatBool(r.Multiplexed),
			r.OutputHash,
			sanitizeCSVFormulaCell(r.Stdout),
			sanitizeCSVFormulaCell(r.Stderr),
			sanitizeCSVFormulaCell(r.Error),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// ExportJSON serializes multi-host batch execution results into formatted JSON.
func ExportJSON(results []HostResult) ([]byte, error) {
	return json.MarshalIndent(results, "", "  ")
}
