// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file runner.go
 * @brief Non-stopping (Continue-on-Failure) automated QA & CI/CD pipeline orchestrator with 6-state item traceability
 *        (`PASSED`, `FAILED`, `ERROR`, `TIMEOUT`, `SKIPPED`, `NOT_RUN`), signal-interruption partial-scope reporting,
 *        `go test -json` event decoding, benchmark/coverage extraction, and Markdown/JSON report archival.
 * @ingroup qatrace
 */
package qatrace

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sysfallback"
)

var reSafeStageID = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

func sanitizeStageID(id string, idx int) (string, error) {
	clean := strings.TrimSpace(id)
	if clean == "" {
		return fmt.Sprintf("stage_%02d", idx), nil
	}
	if clean == "." || clean == ".." || !reSafeStageID.MatchString(clean) {
		return "", fmt.Errorf("qatrace: unsafe stage ID %q (must match ^[a-zA-Z0-9._-]+$)", id)
	}
	return clean, nil
}

// Status classifies the exact verifiable outcome of a test case or QA stage.
type Status string

const (
	StatusPassed  Status = "PASSED"
	StatusFailed  Status = "FAILED"
	StatusError   Status = "ERROR"
	StatusTimeout Status = "TIMEOUT"
	StatusSkipped Status = "SKIPPED"
	StatusNotRun  Status = "NOT_RUN"
)

// CaseRecord captures one individual test case, security check, benchmark, or build target.
type CaseRecord struct {
	StageID    string  `json:"stage_id"`
	Package    string  `json:"package,omitempty"`
	Name       string  `json:"name"`
	Status     Status  `json:"status"`
	DurationMs int64   `json:"duration_ms"`
	Reason     string  `json:"reason,omitempty"`
	LogFile    string  `json:"log_file,omitempty"`
	Metric     string  `json:"metric,omitempty"`
}

// StageSpec defines one stage in the non-stopping QA pipeline.
type StageSpec struct {
	ID           string
	Title        string
	Timeout      time.Duration
	Prerequisite func() (ok bool, skipReason string)
	Execute      func(ctx context.Context, logWriter *bytes.Buffer, outDir string) ([]CaseRecord, Status, string)
}

// StageReport summarizes one stage's execution results and linked diagnostics.
type StageReport struct {
	ID          string       `json:"id"`
	Title       string       `json:"title"`
	Status      Status       `json:"status"`
	DurationMs  int64        `json:"duration_ms"`
	Reason      string       `json:"reason,omitempty"`
	LogFile     string       `json:"log_file,omitempty"`
	Counts      StatusCounts `json:"counts"`
	Cases       []CaseRecord `json:"cases,omitempty"`
}

// StatusCounts tallies every outcome category explicitly so missing/skipped/failed items are never conflated.
type StatusCounts struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Error   int `json:"error"`
	Timeout int `json:"timeout"`
	Skipped int `json:"skipped"`
	NotRun  int `json:"not_run"`
	Total   int `json:"total"`
}

func (c *StatusCounts) Add(st Status) {
	c.Total++
	switch st {
	case StatusPassed:
		c.Passed++
	case StatusFailed:
		c.Failed++
	case StatusError:
		c.Error++
	case StatusTimeout:
		c.Timeout++
	case StatusSkipped:
		c.Skipped++
	default:
		c.NotRun++
	}
}

// BlockingFailures returns the total count of statuses that MUST block merge or release (`FAILED + ERROR + TIMEOUT + NOT_RUN`).
func (c StatusCounts) BlockingFailures() int {
	return c.Failed + c.Error + c.Timeout + c.NotRun
}

// FullReport is the root traceable QA report archived regardless of success, failure, or interruption.
type FullReport struct {
	StartedAt        string        `json:"started_at"`
	CompletedAt      string        `json:"completed_at"`
	TotalDurationMs  int64         `json:"total_duration_ms"`
	OverallStatus    Status        `json:"overall_status"`
	ReleaseGatePass  bool          `json:"release_gate_pass"`
	Interrupted      bool          `json:"interrupted"`
	InterruptReason  string        `json:"interrupt_reason,omitempty"`
	MissingStages    []string      `json:"missing_stages,omitempty"`
	StageCounts      StatusCounts  `json:"stage_counts"`
	CaseCounts       StatusCounts  `json:"case_counts"`
	CoveragePct      float64       `json:"coverage_pct,omitempty"`
	CoverageFile     string        `json:"coverage_file,omitempty"`
	BenchmarkMetrics []string      `json:"benchmark_metrics,omitempty"`
	Stages           []StageReport `json:"stages"`
}

// Orchestrator executes a sequence of StageSpecs without stopping on individual stage/test failures,
// and always writes full JSON + Markdown reports even if interrupted mid-flight.
type Orchestrator struct {
	OutDir string
	Stages []StageSpec
}

// Run executes all configured stages under rootCtx, continuing past failures/errors/timeouts and marking
// any unreached stages as `NOT_RUN` (never `PASSED`) if `rootCtx` is canceled by SIGINT/SIGTERM.
func (o *Orchestrator) Run(rootCtx context.Context) (FullReport, error) {
	if rootCtx == nil {
		rootCtx = context.Background()
	}
	outDir := strings.TrimSpace(o.OutDir)
	if outDir == "" {
		tmpOut, err := os.MkdirTemp("", fmt.Sprintf("myterm-qa-artifacts-%d-*", os.Getuid()))
		if err != nil {
			return FullReport{}, err
		}
		outDir = tmpOut
	}
	logsDir := filepath.Join(outDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		return FullReport{}, err
	}

	started := time.Now().UTC()
	rep := FullReport{
		StartedAt: started.Format(time.RFC3339),
		Stages:    make([]StageReport, 0, len(o.Stages)),
	}

	for idx, spec := range o.Stages {
		// Check whether external interruption (SIGINT / SIGTERM) occurred before starting this stage
		if rootCtx.Err() != nil {
			rep.Interrupted = true
			if rep.InterruptReason == "" {
				rep.InterruptReason = rootCtx.Err().Error()
			}
			for rem := idx; rem < len(o.Stages); rem++ {
				remSpec := o.Stages[rem]
				reason := "pipeline interrupted before stage started: " + rep.InterruptReason
				sr := StageReport{
					ID:     remSpec.ID,
					Title:  remSpec.Title,
					Status: StatusNotRun,
					Reason: reason,
				}
				sr.Counts.Add(StatusNotRun)
				rep.MissingStages = append(rep.MissingStages, remSpec.ID)
				rep.StageCounts.Add(StatusNotRun)
				rep.CaseCounts.Add(StatusNotRun)
				rep.Stages = append(rep.Stages, sr)
			}
			break
		}

		stageStart := time.Now()
		safeID, idErr := sanitizeStageID(spec.ID, idx)
		if idErr != nil {
			sr := StageReport{
				ID:     spec.ID,
				Title:  spec.Title,
				Status: StatusError,
				Reason: idErr.Error(),
			}
			sr.Counts.Add(StatusError)
			rep.StageCounts.Add(StatusError)
			rep.CaseCounts.Add(StatusError)
			rep.Stages = append(rep.Stages, sr)
			o.finalizeAndWriteReport(&rep, started, outDir, false)
			continue
		}
		logRel := filepath.ToSlash(filepath.Join("logs", safeID+".log"))
		logAbs, confErr := sysfallback.ConfineLocalPathWithSymlinkCheck(logsDir, safeID+".log", false)
		if confErr != nil {
			return FullReport{}, confErr
		}

		if spec.Prerequisite != nil {
			ok, skipWhy := spec.Prerequisite()
			if !ok {
				if strings.TrimSpace(skipWhy) == "" {
					skipWhy = "prerequisite unavailable"
				}
				_ = os.WriteFile(logAbs, []byte("SKIPPED: "+skipWhy+"\n"), 0o600)
				cRec := CaseRecord{
					StageID: spec.ID,
					Name:    spec.Title,
					Status:  StatusSkipped,
					Reason:  skipWhy,
					LogFile: logRel,
				}
				sr := StageReport{
					ID:         spec.ID,
					Title:      spec.Title,
					Status:     StatusSkipped,
					DurationMs: time.Since(stageStart).Milliseconds(),
					Reason:     skipWhy,
					LogFile:    logRel,
					Cases:      []CaseRecord{cRec},
				}
				sr.Counts.Add(StatusSkipped)
				rep.StageCounts.Add(StatusSkipped)
				rep.CaseCounts.Add(StatusSkipped)
				rep.Stages = append(rep.Stages, sr)
				continue
			}
		}

		timeout := spec.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Minute
		}
		stageCtx, cancel := context.WithTimeout(rootCtx, timeout)
		var logBuf bytes.Buffer
		var cases []CaseRecord
		var st Status
		var reason string

		// Panic-isolated stage execution so an internal runner panic becomes ERROR instead of aborting later stages!
		func() {
			defer func() {
				if r := recover(); r != nil {
					st = StatusError
					reason = fmt.Sprintf("stage panic recovered: %v", r)
					fmt.Fprintf(&logBuf, "\n[PANIC RECOVERED] %v\n", r)
				}
			}()
			if spec.Execute == nil {
				st = StatusSkipped
				reason = "no execute callback configured"
				return
			}
			cases, st, reason = spec.Execute(stageCtx, &logBuf, outDir)
		}()

		stageTimedOut := errors.Is(stageCtx.Err(), context.DeadlineExceeded) && rootCtx.Err() == nil
		rootInterrupted := rootCtx.Err() != nil
		cancel()

		if stageTimedOut {
			st = StatusTimeout
			if reason == "" {
				reason = fmt.Sprintf("stage exceeded timeout (%s)", timeout)
			}
		} else if rootInterrupted && st != StatusPassed {
			rep.Interrupted = true
			rep.InterruptReason = rootCtx.Err().Error()
			rep.MissingStages = append(rep.MissingStages, spec.ID+" (interrupted mid-stage)")
			if st == "" {
				st = StatusNotRun
			}
			if reason == "" {
				reason = "interrupted during stage execution: " + rep.InterruptReason
			}
		}

		_ = os.WriteFile(logAbs, logBuf.Bytes(), 0o600)

		sr := StageReport{
			ID:         spec.ID,
			Title:      spec.Title,
			Status:     st,
			DurationMs: time.Since(stageStart).Milliseconds(),
			Reason:     reason,
			LogFile:    logRel,
		}
		if len(cases) == 0 {
			cases = []CaseRecord{{
				StageID:    spec.ID,
				Name:       spec.Title,
				Status:     st,
				DurationMs: sr.DurationMs,
				Reason:     reason,
				LogFile:    logRel,
			}}
		}
		for i := range cases {
			if cases[i].StageID == "" {
				cases[i].StageID = spec.ID
			}
			if cases[i].LogFile == "" {
				cases[i].LogFile = logRel
			}
			sr.Counts.Add(cases[i].Status)
			rep.CaseCounts.Add(cases[i].Status)
			if cases[i].Metric != "" {
				rep.BenchmarkMetrics = append(rep.BenchmarkMetrics, cases[i].Name+": "+cases[i].Metric)
			}
		}
		sr.Cases = cases
		// Reconcile stage status with worst child case status so no child failure is ever masked!
		worst := deriveWorstStatus(st, sr.Counts)
		sr.Status = worst
		rep.StageCounts.Add(worst)
		rep.Stages = append(rep.Stages, sr)

		// Flush incremental checkpoint after every stage so even an uncatchable SIGKILL preserves completed stages!
		o.finalizeAndWriteReport(&rep, started, outDir, false)
	}

	o.finalizeAndWriteReport(&rep, started, outDir, true)
	return rep, nil
}

func deriveWorstStatus(explicit Status, counts StatusCounts) Status {
	switch {
	case explicit == StatusError || counts.Error > 0:
		return StatusError
	case explicit == StatusTimeout || counts.Timeout > 0:
		return StatusTimeout
	case explicit == StatusFailed || counts.Failed > 0:
		return StatusFailed
	case explicit == StatusNotRun || counts.NotRun > 0:
		return StatusNotRun
	case explicit == StatusSkipped || (counts.Skipped > 0 && counts.Passed == 0):
		return StatusSkipped
	default:
		return StatusPassed
	}
}

func (o *Orchestrator) finalizeAndWriteReport(rep *FullReport, started time.Time, outDir string, writeStepSummary bool) {
	now := time.Now().UTC()
	rep.CompletedAt = now.Format(time.RFC3339)
	rep.TotalDurationMs = now.Sub(started).Milliseconds()
	rep.OverallStatus = deriveWorstStatus(StatusPassed, rep.StageCounts)
	if rep.Interrupted && rep.OverallStatus == StatusPassed {
		rep.OverallStatus = StatusNotRun
	}
	rep.ReleaseGatePass = !rep.Interrupted && rep.StageCounts.BlockingFailures() == 0 && rep.CaseCounts.BlockingFailures() == 0

	if covData, err := os.ReadFile(filepath.Join(outDir, "total_coverage_pct.txt")); err == nil {
		var pct float64
		if _, sErr := fmt.Sscanf(strings.TrimSpace(string(covData)), "%f", &pct); sErr == nil && pct > 0 {
			rep.CoveragePct = pct
			rep.CoverageFile = "coverage.out"
		}
	}

	if js, err := json.MarshalIndent(rep, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(outDir, "qa-report.json"), js, 0o644)
	}
	md := RenderMarkdownReport(*rep)
	_ = os.WriteFile(filepath.Join(outDir, "qa-report.md"), []byte(md), 0o644)
	if writeStepSummary {
		if stepSum := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY")); stepSum != "" {
			f, err := os.OpenFile(stepSum, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err == nil {
				_, _ = f.WriteString("\n" + md)
				_ = f.Close()
			}
		}
	}
}

// RenderMarkdownReport generates a full human-readable traceability report distinguishing
// PASSED, FAILED, ERROR, TIMEOUT, SKIPPED, and NOT_RUN, plus missing/interrupted scope warnings.
func RenderMarkdownReport(rep FullReport) string {
	var b strings.Builder
	b.WriteString("# Full-Pipeline Automated QA & Acceptance Report\n\n")
	fmt.Fprintf(&b, "- **Overall Verdict**: `%s` (Release Gate Pass: `%v`)\n", rep.OverallStatus, rep.ReleaseGatePass)
	fmt.Fprintf(&b, "- **Started**: `%s` | **Completed**: `%s` | **Duration**: `%d ms`\n", rep.StartedAt, rep.CompletedAt, rep.TotalDurationMs)
	fmt.Fprintf(&b, "- **Stage Breakdown**: `PASSED=%d` · `FAILED=%d` · `ERROR=%d` · `TIMEOUT=%d` · `SKIPPED=%d` · `NOT_RUN=%d` (Total `%d`)\n",
		rep.StageCounts.Passed, rep.StageCounts.Failed, rep.StageCounts.Error, rep.StageCounts.Timeout, rep.StageCounts.Skipped, rep.StageCounts.NotRun, rep.StageCounts.Total)
	fmt.Fprintf(&b, "- **Case Breakdown**: `PASSED=%d` · `FAILED=%d` · `ERROR=%d` · `TIMEOUT=%d` · `SKIPPED=%d` · `NOT_RUN=%d` (Total `%d`)\n",
		rep.CaseCounts.Passed, rep.CaseCounts.Failed, rep.CaseCounts.Error, rep.CaseCounts.Timeout, rep.CaseCounts.Skipped, rep.CaseCounts.NotRun, rep.CaseCounts.Total)
	if rep.CoveragePct > 0 {
		fmt.Fprintf(&b, "- **Core Statement Coverage**: `%.1f%%` (`%s`)\n", rep.CoveragePct, rep.CoverageFile)
	}
	if rep.Interrupted || len(rep.MissingStages) > 0 {
		b.WriteString("\n> **INCOMPLETE / INTERRUPTED RUN WARNING**: Pipeline execution was interrupted. Missing/unreached scope (`NOT_RUN`, strictly NOT counted as `PASSED`): `" +
			strings.Join(rep.MissingStages, ", ") + "` (" + rep.InterruptReason + ")\n")
	}

	b.WriteString("\n## Stage Traceability Matrix\n\n")
	b.WriteString("| Stage ID | Title | Status | Duration | Pass / Fail / Err / Timeout / Skip / NotRun | Log & Reason |\n")
	b.WriteString("| :--- | :--- | :---: | ---: | :---: | :--- |\n")
	for _, st := range rep.Stages {
		note := "`" + st.LogFile + "`"
		if st.Reason != "" {
			cleanWhy := strings.ReplaceAll(strings.ReplaceAll(st.Reason, "|", "/"), "\n", " ")
			if note == "``" {
				note = cleanWhy
			} else {
				note += " — " + cleanWhy
			}
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %d ms | `%d / %d / %d / %d / %d / %d` | %s |\n",
			st.ID, st.Title, st.Status, st.DurationMs,
			st.Counts.Passed, st.Counts.Failed, st.Counts.Error, st.Counts.Timeout, st.Counts.Skipped, st.Counts.NotRun,
			note)
	}

	// Non-Passed Case Details (Failures, Errors, Timeouts, Skips, NotRun)
	var nonPassed []CaseRecord
	for _, st := range rep.Stages {
		for _, c := range st.Cases {
			if c.Status != StatusPassed {
				nonPassed = append(nonPassed, c)
			}
		}
	}
	if len(nonPassed) > 0 {
		b.WriteString("\n## Non-Passed Case Diagnostics (Failed / Error / Timeout / Skipped / NotRun)\n\n")
		b.WriteString("| Stage | Package | Case | Status | Reason & Log |\n")
		b.WriteString("| :--- | :--- | :--- | :---: | :--- |\n")
		for _, c := range nonPassed {
			cleanWhy := strings.ReplaceAll(strings.ReplaceAll(c.Reason, "|", "/"), "\n", " ")
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s (`%s`) |\n",
				c.StageID, c.Package, c.Name, c.Status, cleanWhy, c.LogFile)
		}
	}

	if len(rep.BenchmarkMetrics) > 0 {
		b.WriteString("\n## Performance Benchmark Summary\n\n")
		for _, m := range rep.BenchmarkMetrics {
			fmt.Fprintf(&b, "- `%s`\n", m)
		}
	}
	return b.String()
}

// GoTestJSONEvent represents one NDJSON line emitted by `go test -json`.
type GoTestJSONEvent struct {
	Time    time.Time `json:"Time"`
	Action  string    `json:"Action"`
	Package string    `json:"Package"`
	Test    string    `json:"Test"`
	Elapsed float64   `json:"Elapsed"`
	Output  string    `json:"Output"`
}

// RunGoTestJSON runs `go test -json <args>` without stopping on package failures, decoding every individual
// test outcome (`PASSED`, `FAILED`, `ERROR` on panic/build failure, `TIMEOUT` on test timeout, `SKIPPED` with skip message).
func RunGoTestJSON(ctx context.Context, workDir string, env []string, extraArgs []string, logBuf *bytes.Buffer) ([]CaseRecord, Status, string) {
	args := append([]string{"test", "-json"}, extraArgs...)
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = workDir
	if len(env) > 0 {
		cmd.Env = env
	}
	sysfallback.HideSubprocessWindow(cmd)
	configureProcessGroupCancel(cmd)

	const maxPipeCaptureBytes = 128 << 20 // 128 MiB stream cap
	var stdoutPipe, stderrPipe bytes.Buffer
	var outMu sync.Mutex
	stdoutWriter := &lockedBufferWriter{mu: &outMu, dst: &stdoutPipe, maxBytes: maxPipeCaptureBytes}
	stderrWriter := &lockedBufferWriter{mu: &outMu, dst: &stderrPipe, maxBytes: maxPipeCaptureBytes}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	runErr := cmd.Run()

	rawOut := stdoutPipe.Bytes()
	rawErr := stderrPipe.Bytes()
	logBuf.Write(rawOut)
	if len(rawErr) > 0 {
		logBuf.WriteString("\n--- STDERR ---\n")
		logBuf.Write(rawErr)
	}

	type testAcc struct {
		pkg     string
		name    string
		status  Status
		elapsed float64
		out     strings.Builder
	}
	var order []string
	byKey := make(map[string]*testAcc)
	pkgOutputs := make(map[string]*strings.Builder)
	pkgFailed := make(map[string]bool)
	pkgHasTests := make(map[string]bool)

	br := bufio.NewReaderSize(bytes.NewReader(rawOut), 64*1024)
	var streamReadErr error
	for {
		line, rErr := br.ReadBytes('\n')
		if len(line) == 0 && rErr != nil {
			if rErr != io.EOF {
				streamReadErr = rErr
			}
			break
		}
		var ev GoTestJSONEvent
		if err := json.Unmarshal(line, &ev); err != nil || ev.Package == "" {
			continue
		}
		if ev.Test == "" {
			pb, ok := pkgOutputs[ev.Package]
			if !ok {
				pb = &strings.Builder{}
				pkgOutputs[ev.Package] = pb
			}
			if ev.Output != "" {
				pb.WriteString(ev.Output)
			}
			if ev.Action == "fail" {
				pkgFailed[ev.Package] = true
			}
			continue
		}
		pkgHasTests[ev.Package] = true
		key := ev.Package + "::" + ev.Test
		acc, ok := byKey[key]
		if !ok {
			acc = &testAcc{pkg: ev.Package, name: ev.Test, status: StatusNotRun}
			byKey[key] = acc
			order = append(order, key)
		}
		if ev.Output != "" {
			acc.out.WriteString(ev.Output)
		}
		if ev.Elapsed > 0 {
			acc.elapsed = ev.Elapsed
		}
		switch ev.Action {
		case "pass":
			acc.status = StatusPassed
		case "skip":
			acc.status = StatusSkipped
		case "fail":
			outTxt := acc.out.String()
			if strings.Contains(outTxt, "panic:") || strings.Contains(outTxt, "DATA RACE") {
				acc.status = StatusError
			} else if strings.Contains(outTxt, "test timed out") {
				acc.status = StatusTimeout
			} else {
				acc.status = StatusFailed
			}
		}
	}

	var cases []CaseRecord
	if streamReadErr != nil || stdoutWriter.overflowed {
		why := "go test -json output stream exceeded buffer limit or failed to decode completely"
		if streamReadErr != nil {
			why = streamReadErr.Error()
		}
		cases = append(cases, CaseRecord{
			Name:   "go_test_json_stream",
			Status: StatusError,
			Reason: why,
		})
	}
	for _, k := range order {
		acc := byKey[k]
		reason := ""
		if acc.status != StatusPassed {
			reason = summarizeTestOutputSnippet(acc.out.String())
		}
		cases = append(cases, CaseRecord{
			Package:    acc.pkg,
			Name:       acc.name,
			Status:     acc.status,
			DurationMs: int64(acc.elapsed * 1000),
			Reason:     reason,
		})
	}

	// Capture package-level build/panic/timeout failures where no individual test event ran
	for pkg, failed := range pkgFailed {
		pbTxt := ""
		if pb := pkgOutputs[pkg]; pb != nil {
			pbTxt = pb.String()
		}
		hasPanic := strings.Contains(pbTxt, "panic:") || strings.Contains(pbTxt, "DATA RACE") || strings.Contains(pbTxt, "[build failed]")
		hasTimeout := strings.Contains(pbTxt, "test timed out")
		if failed && (!pkgHasTests[pkg] || hasPanic || hasTimeout) {
			st := StatusError
			if hasTimeout {
				st = StatusTimeout
			}
			cases = append(cases, CaseRecord{
				Package: pkg,
				Name:    "(package_execution)",
				Status:  st,
				Reason:  summarizeTestOutputSnippet(pbTxt),
			})
		}
	}

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return cases, StatusTimeout, "go test timed out"
	}
	var counts StatusCounts
	for _, c := range cases {
		counts.Add(c.Status)
	}
	if runErr != nil && counts.BlockingFailures() == 0 {
		errTxt := strings.TrimSpace(string(rawErr))
		if errTxt == "" {
			errTxt = runErr.Error()
		}
		cases = append(cases, CaseRecord{
			Name:   "go_test_invocation",
			Status: StatusError,
			Reason: summarizeTestOutputSnippet(errTxt),
		})
		return cases, StatusError, summarizeTestOutputSnippet(errTxt)
	}
	worst := deriveWorstStatus(StatusPassed, counts)
	reason := ""
	if worst != StatusPassed {
		reason = fmt.Sprintf("%d failed, %d error, %d timeout", counts.Failed, counts.Error, counts.Timeout)
	}
	return cases, worst, reason
}

func summarizeTestOutputSnippet(out string) string {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	for _, ln := range lines {
		tr := strings.TrimSpace(ln)
		if tr == "" || strings.HasPrefix(tr, "=== RUN") || strings.HasPrefix(tr, "=== PAUSE") || strings.HasPrefix(tr, "=== CONT") {
			continue
		}
		if strings.Contains(tr, "panic:") || strings.Contains(tr, "DATA RACE") || strings.Contains(tr, "Error") || strings.Contains(tr, "FAIL") || strings.Contains(tr, ".go:") {
			if len(tr) > 180 {
				return tr[:180] + "..."
			}
			return tr
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		tr := strings.TrimSpace(lines[i])
		if tr != "" && !strings.HasPrefix(tr, "--- ") {
			if len(tr) > 180 {
				return tr[:180] + "..."
			}
			return tr
		}
	}
	return ""
}

type lockedBufferWriter struct {
	mu         *sync.Mutex
	dst        *bytes.Buffer
	maxBytes   int
	overflowed bool
}

func (w *lockedBufferWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	origLen := len(p)
	if w.maxBytes > 0 {
		rem := w.maxBytes - w.dst.Len()
		if rem <= 0 {
			w.overflowed = true
			return origLen, nil
		}
		if len(p) > rem {
			p = p[:rem]
			w.overflowed = true
		}
	}
	_, _ = w.dst.Write(p)
	return origLen, nil
}
