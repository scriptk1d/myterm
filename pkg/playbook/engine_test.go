package playbook_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
)

func TestPlaybookEngineExecWaitTCPAbortAndContinuePolicies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var executed []string
	env := playbook.TargetEnv{
		Exec: func(_ context.Context, cmd string) (string, string, int, error) {
			executed = append(executed, cmd)
			if strings.Contains(cmd, "fail-soft") {
				return "", "soft warning", 1, nil
			}
			if strings.Contains(cmd, "fail-hard") {
				return "", "critical failure", 2, nil
			}
			return "OK:" + cmd, "", 0, nil
		},
		VFS: protocol.VFSSession(nil),
	}

	spec := playbook.Spec{
		ID:   "pb-test",
		Name: "Deploy Verification",
		Steps: []playbook.Step{
			{Name: "Wait readiness", Kind: playbook.StepWaitTCP, TargetAddr: ln.Addr().String(), TimeoutMS: 2000},
			{Name: "Non-fatal check", Kind: playbook.StepExec, Command: "check --mode={{mode=prod}} fail-soft", OnError: playbook.PolicyContinue},
			{Name: "Brief pause", Kind: playbook.StepSleep, DurationMS: 10},
			{Name: "Fatal check", Kind: playbook.StepExec, Command: "run fail-hard", OnError: playbook.PolicyAbort},
			{Name: "Must skip after abort", Kind: playbook.StepExec, Command: "echo unreachable"},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep := playbook.Run(ctx, spec, map[string]string{"mode": "canary"}, env, nil)
	if rep.Succeeded {
		t.Fatal("expected overall report Succeeded=false due to failed steps")
	}
	if len(rep.Steps) != 5 {
		t.Fatalf("expected 5 step results, got %d", len(rep.Steps))
	}
	if rep.Steps[0].Status != playbook.StatusSucceeded ||
		rep.Steps[1].Status != playbook.StatusFailed ||
		rep.Steps[2].Status != playbook.StatusSucceeded ||
		rep.Steps[3].Status != playbook.StatusFailed ||
		rep.Steps[4].Status != playbook.StatusSkipped {
		t.Fatalf("unexpected step status progression: %+v", rep.Steps)
	}
	if len(executed) != 2 || !strings.Contains(executed[0], "--mode=canary") {
		t.Fatalf("unexpected executed commands: %+v", executed)
	}

	// Verify JSON round-trip and BuiltInPlaybooks
	jsonStr := playbook.FormatSpecJSON(spec)
	parsed, err := playbook.ParseSpecJSON(jsonStr)
	if err != nil || len(parsed.Steps) != 5 {
		t.Fatalf("ParseSpecJSON failed: %v", err)
	}
	if len(playbook.BuiltInPlaybooks()) < 3 {
		t.Fatal("expected at least 3 built-in starter playbooks")
	}
	_ = os.TempDir()
	_ = filepath.Separator
}
