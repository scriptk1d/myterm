// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package qatrace

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrchestratorNonStoppingAllFiveStates(t *testing.T) {
	outDir := t.TempDir()
	summaryFile := filepath.Join(outDir, "step_summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)
	if err := os.WriteFile(filepath.Join(outDir, "total_coverage_pct.txt"), []byte("88.5\n"), 0o644); err != nil {
		t.Fatalf("write coverage file: %v", err)
	}

	var order []string
	orch := &Orchestrator{
		OutDir: outDir,
		Stages: []StageSpec{
			{
				ID:    "stage-fail",
				Title: "Stage 1 Fail",
				Execute: func(_ context.Context, log *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					order = append(order, "stage-fail")
					log.WriteString("assertion failed\n")
					return []CaseRecord{{Name: "case-fail", Status: StatusFailed, Reason: "bad value"}}, StatusFailed, "failed"
				},
			},
			{
				ID:    "stage-panic",
				Title: "Stage 2 Panic",
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					order = append(order, "stage-panic")
					panic("boom in stage 2")
				},
			},
			{
				ID:      "stage-timeout",
				Title:   "Stage 3 Timeout",
				Timeout: 40 * time.Millisecond,
				Execute: func(ctx context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					order = append(order, "stage-timeout")
					<-ctx.Done()
					return nil, "", ""
				},
			},
			{
				ID:    "stage-skip",
				Title: "Stage 4 Skip",
				Prerequisite: func() (bool, string) {
					order = append(order, "stage-skip")
					return false, "" // exercises default skip reason
				},
			},
			{
				ID:    "stage-pass",
				Title: "Stage 5 Pass",
				Execute: func(_ context.Context, log *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					order = append(order, "stage-pass")
					log.WriteString("all good\n")
					return []CaseRecord{{Name: "case-pass", Status: StatusPassed, Metric: "123 ns/op"}}, StatusPassed, ""
				},
			},
		},
	}

	rep, err := orch.Run(context.Background())
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if len(order) != 5 {
		t.Fatalf("expected all 5 stages to execute in order, got %v", order)
	}
	if rep.ReleaseGatePass {
		t.Fatalf("expected ReleaseGatePass=false")
	}
	if rep.StageCounts.Passed != 1 || rep.StageCounts.Failed != 1 || rep.StageCounts.Error != 1 ||
		rep.StageCounts.Timeout != 1 || rep.StageCounts.Skipped != 1 || rep.StageCounts.Total != 5 {
		t.Fatalf("unexpected stage counts: %+v", rep.StageCounts)
	}
	if rep.CoveragePct != 88.5 || rep.CoverageFile != "coverage.out" {
		t.Fatalf("expected coverage loaded, got %.1f (%s)", rep.CoveragePct, rep.CoverageFile)
	}

	// Verify qa-report.json, qa-report.md, and GITHUB_STEP_SUMMARY exist and parse cleanly.
	jsBytes, err := os.ReadFile(filepath.Join(outDir, "qa-report.json"))
	if err != nil {
		t.Fatalf("read qa-report.json: %v", err)
	}
	var decoded FullReport
	if err := json.Unmarshal(jsBytes, &decoded); err != nil {
		t.Fatalf("unmarshal qa-report.json: %v", err)
	}
	if decoded.StageCounts.Total != 5 {
		t.Fatalf("decoded JSON mismatch: %+v", decoded.StageCounts)
	}
	mdBytes, err := os.ReadFile(filepath.Join(outDir, "qa-report.md"))
	if err != nil {
		t.Fatalf("read qa-report.md: %v", err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "Performance Benchmark Summary") || !strings.Contains(md, "Core Statement Coverage") {
		t.Fatalf("markdown report missing expected sections:\n%s", md)
	}
	sumBytes, err := os.ReadFile(summaryFile)
	if err != nil || len(sumBytes) == 0 {
		t.Fatalf("expected GITHUB_STEP_SUMMARY written, err=%v len=%d", err, len(sumBytes))
	}
}

func TestOrchestratorNilExecuteAndCanceledRoot(t *testing.T) {
	outDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	orch := &Orchestrator{
		OutDir: outDir,
		Stages: []StageSpec{
			{ID: "empty-exec", Title: "No Callback"},
			{
				ID:    "canceler",
				Title: "Cancels Root",
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					cancel()
					return nil, "", ""
				},
			},
			{ID: "unreached", Title: "Should Be NOT_RUN"},
		},
	}
	rep, err := orch.Run(ctx)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !rep.Interrupted || rep.ReleaseGatePass {
		t.Fatalf("expected interrupted=true and release_gate_pass=false, got %+v", rep)
	}
	if rep.Stages[0].Status != StatusSkipped {
		t.Fatalf("expected nil Execute stage to be SKIPPED, got %s", rep.Stages[0].Status)
	}
	if rep.Stages[2].Status != StatusNotRun {
		t.Fatalf("expected unreached stage to be NOT_RUN, got %s", rep.Stages[2].Status)
	}
	if deriveWorstStatus(StatusPassed, StatusCounts{NotRun: 1}) != StatusNotRun {
		t.Fatalf("expected StatusNotRun from deriveWorstStatus")
	}
}

func TestRunGoTestJSONOutcomesAndSnippet(t *testing.T) {
	tmpMod := t.TempDir()
	goMod := "module example.com/qasample\n\ngo 1.22\n"
	if err := os.WriteFile(filepath.Join(tmpMod, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	testSrc := `package qasample
import (
	"testing"
)
func TestPass(t *testing.T) {}
func TestSkip(t *testing.T) { t.Skip("not applicable") }
func TestFail(t *testing.T) { t.Fatalf("Error: expected 1 got 2") }
func TestPanic(t *testing.T) { panic("boom") }
`
	if err := os.WriteFile(filepath.Join(tmpMod, "sample_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatalf("write sample_test.go: %v", err)
	}

	var logBuf bytes.Buffer
	cases, st, _ := RunGoTestJSON(context.Background(), tmpMod, nil, []string{"."}, &logBuf)
	if st != StatusError {
		t.Fatalf("expected StatusError due to panic, got %s (cases=%+v)", st, cases)
	}
	seen := map[string]Status{}
	for _, c := range cases {
		seen[c.Name] = c.Status
	}
	if seen["TestPass"] != StatusPassed || seen["TestSkip"] != StatusSkipped || seen["TestFail"] != StatusFailed || seen["TestPanic"] != StatusError {
		t.Fatalf("unexpected per-test statuses: %+v", seen)
	}

	// Test summarizeTestOutputSnippet truncation and fallback branches.
	longLine := "Error: " + strings.Repeat("x", 220)
	sn := summarizeTestOutputSnippet("=== RUN TestA\n" + longLine + "\n")
	if !strings.HasSuffix(sn, "...") || len(sn) != 183 {
		t.Fatalf("expected truncated error snippet, got len=%d %q", len(sn), sn)
	}
	longFallback := strings.Repeat("y", 220)
	sn2 := summarizeTestOutputSnippet(longFallback + "\n--- PASS: TestA\n")
	if !strings.HasSuffix(sn2, "...") || len(sn2) != 183 {
		t.Fatalf("expected truncated fallback snippet, got len=%d %q", len(sn2), sn2)
	}
	if sn3 := summarizeTestOutputSnippet("--- PASS: TestA\n"); sn3 != "" {
		t.Fatalf("expected empty snippet, got %q", sn3)
	}

	// Build failure capture.
	badMod := t.TempDir()
	_ = os.WriteFile(filepath.Join(badMod, "go.mod"), []byte(goMod), 0o644)
	_ = os.WriteFile(filepath.Join(badMod, "bad.go"), []byte("package bad\nfunc broken( {\n"), 0o644)
	var logBuf2 bytes.Buffer
	cases2, st2, _ := RunGoTestJSON(context.Background(), badMod, nil, []string{"."}, &logBuf2)
	if st2 != StatusError || len(cases2) == 0 {
		t.Fatalf("expected StatusError on build failure, got %s cases=%+v", st2, cases2)
	}
}
