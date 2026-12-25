// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file runner_test.go
 * @brief Unit & concurrency tests verifying non-stopping execution across assertion failures, recovered panics,
 *        stage timeouts, missing-prerequisite skips, and mid-pipeline context interruptions (`NOT_RUN` != `PASSED`).
 * @ingroup qatrace
 */
package qatrace

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNonStoppingOrchestratorContinuesAcrossFailPanicTimeoutAndSkip(t *testing.T) {
	outDir := t.TempDir()
	ranFinalStage := false

	orch := &Orchestrator{
		OutDir: outDir,
		Stages: []StageSpec{
			{
				ID:    "stage_1_pass",
				Title: "Baseline Passing Stage",
				Execute: func(_ context.Context, logBuf *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					logBuf.WriteString("ok\n")
					return []CaseRecord{{Name: "TestAlpha", Status: StatusPassed}}, StatusPassed, ""
				},
			},
			{
				ID:    "stage_2_fail",
				Title: "Assertion Failure Stage",
				Execute: func(_ context.Context, logBuf *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					logBuf.WriteString("expected 200, got 500\n")
					return []CaseRecord{{Name: "TestBeta", Status: StatusFailed, Reason: "expected 200, got 500"}}, StatusFailed, "1 assertion failed"
				},
			},
			{
				ID:    "stage_3_panic",
				Title: "Unexpected Panic Stage",
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					panic("simulated nil pointer dereference")
				},
			},
			{
				ID:      "stage_4_timeout",
				Title:   "Hanging Stage",
				Timeout: 35 * time.Millisecond,
				Execute: func(ctx context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					<-ctx.Done()
					return nil, StatusFailed, "aborted"
				},
			},
			{
				ID:    "stage_5_skip",
				Title: "Optional Prerequisite Stage",
				Prerequisite: func() (bool, string) {
					return false, "external hardware dongle not attached"
				},
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					t.Fatal("skipped stage MUST NOT execute")
					return nil, StatusPassed, ""
				},
			},
			{
				ID:    "stage_6_after_all_failures",
				Title: "Downstream Unaffected Stage",
				Execute: func(_ context.Context, logBuf *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					ranFinalStage = true
					logBuf.WriteString("final stage still ran!\n")
					return []CaseRecord{{Name: "TestOmega", Status: StatusPassed}}, StatusPassed, ""
				},
			},
		},
	}

	rep, err := orch.Run(context.Background())
	if err != nil {
		t.Fatalf("Orchestrator.Run error: %v", err)
	}
	if !ranFinalStage {
		t.Fatal("CRITICAL: pipeline stopped early instead of continuing to unaffected downstream stages!")
	}
	if rep.ReleaseGatePass {
		t.Fatal("ReleaseGatePass MUST be false when any failure/error/timeout occurred")
	}
	if rep.StageCounts.Passed != 2 || rep.StageCounts.Failed != 1 || rep.StageCounts.Error != 1 || rep.StageCounts.Timeout != 1 || rep.StageCounts.Skipped != 1 {
		t.Fatalf("unexpected stage counts: %+v", rep.StageCounts)
	}

	mdBytes, err := os.ReadFile(filepath.Join(outDir, "qa-report.md"))
	if err != nil {
		t.Fatalf("missing qa-report.md: %v", err)
	}
	md := string(mdBytes)
	for _, want := range []string{"stage_2_fail", "FAILED", "stage_3_panic", "ERROR", "stage_4_timeout", "TIMEOUT", "stage_5_skip", "SKIPPED", "external hardware dongle not attached", "stage_6_after_all_failures"} {
		if !strings.Contains(md, want) {
			t.Fatalf("qa-report.md missing expected traceability token %q:\n%s", want, md)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "qa-report.json")); err != nil {
		t.Fatalf("missing qa-report.json: %v", err)
	}
}

func TestInterruptedPipelineMarksRemainingStagesNotRunNeverPassed(t *testing.T) {
	outDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())

	orch := &Orchestrator{
		OutDir: outDir,
		Stages: []StageSpec{
			{
				ID:    "stage_1",
				Title: "First Stage Cancels Root Context",
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					cancel()
					return []CaseRecord{{Name: "FirstCase", Status: StatusPassed}}, StatusPassed, ""
				},
			},
			{
				ID:    "stage_2_unreached",
				Title: "Unreached Stage",
				Execute: func(_ context.Context, _ *bytes.Buffer, _ string) ([]CaseRecord, Status, string) {
					return []CaseRecord{{Name: "Unreached", Status: StatusPassed}}, StatusPassed, ""
				},
			},
		},
	}

	rep, err := orch.Run(ctx)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !rep.Interrupted || rep.ReleaseGatePass {
		t.Fatalf("interrupted run must set Interrupted=true and ReleaseGatePass=false: %+v", rep)
	}
	if rep.Stages[1].Status != StatusNotRun {
		t.Fatalf("expected unreached stage to be marked NOT_RUN, got %s", rep.Stages[1].Status)
	}
	if len(rep.MissingStages) == 0 || rep.MissingStages[0] != "stage_2_unreached" {
		t.Fatalf("expected MissingStages to record stage_2_unreached, got %v", rep.MissingStages)
	}
}

func TestRunGoTestJSONDecodesPassAndSkip(t *testing.T) {
	var logBuf bytes.Buffer
	cases, st, _ := RunGoTestJSON(context.Background(), "..", os.Environ(), []string{"-count=1", "./dataprotect"}, &logBuf)
	if st != StatusPassed || len(cases) == 0 {
		t.Fatalf("expected StatusPassed with decoded cases, got st=%s cases=%d log=%s", st, len(cases), logBuf.String())
	}
}
