// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file rsyncctl_test.go
 * @brief Unit tests for rsyncctl command construction, SSH transport, progress parsing, and sudo detection.
 * @ingroup rsyncctl
 */
package rsyncctl

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestBuildArgsAndDisplayCommand(t *testing.T) {
	opts := Options{
		Direction:        DirectionPush,
		LocalPath:        "/workspace/build/",
		RemotePath:       "/var/www/app/",
		SSHHost:          "172.16.7.205",
		SSHPort:          2222,
		SSHUser:          "r00t",
		SSHPassword:      "topsecret-never-in-argv",
		SSHKeyPath:       "/home/ops/.ssh/id_ed25519",
		Archive:          true,
		Compress:         true,
		PartialProg:      true,
		DeleteExtraneous: true,
		DryRun:           true,
		RemoteSudo:       true,
		BWLimitKBps:      5120,
		Excludes:         []string{".git", "node_modules"},
	}

	args, err := BuildArgs(opts)
	if err != nil {
		t.Fatalf("BuildArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "topsecret-never-in-argv") {
		t.Fatalf("SSH password leaked into argv: %s", joined)
	}
	for _, want := range []string{"-azPn", "--delete", "--bwlimit=5120", "--exclude=.git", "--exclude=node_modules", "--rsync-path=sudo -n rsync", "-p 2222", "/workspace/build/", "r00t@172.16.7.205:/var/www/app/"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args %q", want, joined)
		}
	}

	// Pull direction flips remoteSpec and localPath
	opts.Direction = DirectionPull
	pullArgs, err := BuildArgs(opts)
	if err != nil {
		t.Fatal(err)
	}
	if pullArgs[len(pullArgs)-2] != "r00t@172.16.7.205:/var/www/app/" || pullArgs[len(pullArgs)-1] != "/workspace/build/" {
		t.Fatalf("unexpected pull endpoints: %v", pullArgs[len(pullArgs)-2:])
	}

	disp, err := BuildDisplayCommand(opts)
	if err != nil || !strings.HasPrefix(disp, "rsync ") {
		t.Fatalf("unexpected display command: %q (%v)", disp, err)
	}
}

func TestParseProgressAndSudoDetection(t *testing.T) {
	snap, ok := ParseProgressLine("     48,234,496  67%   21.45MB/s    0:00:02 (xfr#4, to-chk=12/30)")
	if !ok || snap.Percentage != 67 || snap.Speed != "21.45MB/s" || snap.ETA != "0:00:02" {
		t.Fatalf("unexpected progress parse: %+v (ok=%v)", snap, ok)
	}
	fileSnap, ok := ParseProgressLine("deploy/myterm-linux-amd64")
	if !ok || fileSnap.CurrentFile != "deploy/myterm-linux-amd64" {
		t.Fatalf("expected active filename snapshot, got %+v (ok=%v)", fileSnap, ok)
	}
	if !IsSudoPasswordRequired("sudo: a password is required\nrsync error: error in IPC code") {
		t.Fatal("expected IsSudoPasswordRequired=true")
	}
}

func TestRunPureGoLocalFallback(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	payload := strings.Repeat("myterm-pure-go-rsync-block-", 2000)
	if err := os.WriteFile(src+"/data.bin", []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	var lastPct int
	out, err := Run(context.Background(), Options{
		Direction:   DirectionLocal,
		LocalPath:   src,
		RemotePath:  dst,
		ForcePureGo: true,
	}, func(ln string) {
		lines = append(lines, ln)
	}, func(snap ProgressSnapshot) {
		lastPct = snap.Percentage
	})
	if err != nil {
		t.Fatalf("Run pure-Go local failed: %v (out=%s)", err, out)
	}
	if lastPct != 100 || len(lines) == 0 {
		t.Fatalf("expected progress 100%% and log lines, got pct=%d lines=%d", lastPct, len(lines))
	}
	if !strings.Contains(out, "pure-Go rsync") {
		t.Fatalf("expected pure-Go engine notice, got %q", out)
	}
}
