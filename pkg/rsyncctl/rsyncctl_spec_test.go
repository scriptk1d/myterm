// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package rsyncctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/rsync"
)

func TestBuildArgsAllModesAndQuoting(t *testing.T) {
	// Validation errors.
	if _, err := BuildArgs(Options{}); err == nil {
		t.Fatalf("expected error for missing LocalPath")
	}
	if _, err := BuildArgs(Options{LocalPath: "/tmp/a", Direction: DirectionPush}); err == nil {
		t.Fatalf("expected error for missing SSHHost")
	}
	if _, err := BuildArgs(Options{LocalPath: "/tmp/a", SSHHost: "h"}); err == nil {
		t.Fatalf("expected error for missing RemotePath")
	}
	if _, err := BuildArgs(Options{LocalPath: "/tmp/a", Direction: DirectionLocal}); err == nil {
		t.Fatalf("expected error for missing local destination")
	}
	if _, err := BuildArgs(Options{LocalPath: "/tmp/a", RemotePath: "rsync://"}); err == nil {
		t.Fatalf("expected error for invalid rsync:// URL")
	}

	// SSH push with custom port, key path with spaces, jump host, sudo password, excludes, bwlimit, IPv6 host.
	opts := Options{
		Direction:        DirectionPush,
		LocalPath:        "/tmp/my dir",
		RemotePath:       "/var/www/app",
		SSHHost:          "2001:db8::1",
		SSHPort:          2222,
		SSHUser:          "deploy",
		SSHPassword:      "top-secret-pw",
		SSHKeyPath:       "/home/u/my key/id_ed25519",
		JumpHost:         "bastion:2200",
		Archive:          true,
		Compress:         true,
		PartialProg:      true,
		DeleteExtraneous: true,
		Checksum:         true,
		DryRun:           true,
		Verbose:          true,
		RemoteSudo:       true,
		SudoPassword:     "sudo-secret-pw",
		BWLimitKBps:      512,
		Excludes:         []string{"*.tmp", " ", "node_modules"},
	}
	args, err := BuildArgs(opts)
	if err != nil {
		t.Fatalf("BuildArgs SSH push failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, secret := range []string{"top-secret-pw", "sudo-secret-pw"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("password leaked onto argv: %s", joined)
		}
	}
	for _, want := range []string{
		"-avzcPn", "--delete", "--bwlimit=512", "--exclude=*.tmp", "--exclude=node_modules",
		"--rsync-path=sudo -S -p '[MYTERM_SUDO_PW] ' rsync",
		"deploy@[2001:db8::1]:/var/www/app",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args: %s", want, joined)
		}
	}
	disp, err := BuildDisplayCommand(opts)
	if err != nil || !strings.HasPrefix(disp, "rsync ") || !strings.Contains(disp, "'--rsync-path=sudo rsync'") {
		t.Fatalf("unexpected display command: %q err=%v", disp, err)
	}

	// Daemon URL with embedded password stripped from argv.
	dArgs, err := BuildArgs(Options{
		Direction:  DirectionPull,
		LocalPath:  "/tmp/dst",
		RemotePath: "rsync://alice:secret@example.com:8873/mod/sub",
	})
	if err != nil {
		t.Fatalf("BuildArgs daemon failed: %v", err)
	}
	dJoined := strings.Join(dArgs, " ")
	if strings.Contains(dJoined, "secret") || !strings.Contains(dJoined, "rsync://alice@example.com:8873/mod/sub") {
		t.Fatalf("unexpected daemon args: %s", dJoined)
	}

	// Local mode without short flags.
	lArgs, err := BuildArgs(Options{
		Direction:  DirectionLocal,
		LocalPath:  "/tmp/src",
		RemotePath: "/tmp/dst",
	})
	if err != nil {
		t.Fatalf("BuildArgs local failed: %v", err)
	}
	if len(lArgs) < 3 || lArgs[len(lArgs)-2] != "/tmp/src" || lArgs[len(lArgs)-1] != "/tmp/dst" {
		t.Fatalf("unexpected local args: %v", lArgs)
	}

	// shellQuoteDisplay empty & single-quote escaping.
	if shellQuoteDisplay("") != "''" {
		t.Fatalf("empty quote mismatch")
	}
	if got := shellQuoteDisplay("a'b c"); got != `'a'\''b c'` {
		t.Fatalf("quote escaping mismatch: %q", got)
	}
}

func TestSpecParseProgressAndSudoDetection(t *testing.T) {
	if _, ok := ParseProgressLine("   "); ok {
		t.Fatalf("empty line should not parse")
	}
	snap, ok := ParseProgressLine("  1,234,567  57%   12.34MB/s    0:00:42 (xfr#3, to-chk=10/20)")
	if !ok || snap.Percentage != 57 || snap.BytesTransferred != "1,234,567" || snap.Speed != "12.34MB/s" || snap.ETA != "0:00:42" {
		t.Fatalf("unexpected progress snapshot: %+v ok=%v", snap, ok)
	}
	// Active filename line.
	fSnap, ok := ParseProgressLine("dir/file.bin")
	if !ok || fSnap.Percentage != -1 || fSnap.CurrentFile != "dir/file.bin" {
		t.Fatalf("unexpected file snapshot: %+v ok=%v", fSnap, ok)
	}
	// Ignored summary lines.
	for _, ignore := range []string{
		"sending incremental file list",
		"receiving incremental file list",
		"sent 100 bytes  received 20 bytes",
		"total size is 1234  speedup is 1.00",
		"rsync error: unexplained error",
		"user@host's password:",
	} {
		if _, ok := ParseProgressLine(ignore); ok {
			t.Fatalf("expected summary line ignored: %q", ignore)
		}
	}

	// Sudo prompt detection.
	for _, s := range []string{
		"sudo: a password is required",
		"[sudo] password for root:",
		"[MYTERM_SUDO_PW] ",
		"Sorry, try again.",
	} {
		if !IsSudoPasswordRequired(s) {
			t.Fatalf("expected sudo detection for %q", s)
		}
	}
	if IsSudoPasswordRequired("transfer complete") {
		t.Fatalf("unexpected sudo detection on clean output")
	}
}

func TestRunPureGoLocalAndDaemon(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("hello pure go rsync"), 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}

	var lines []string
	var snaps []ProgressSnapshot
	out, err := Run(ctx, Options{
		Direction:   DirectionLocal,
		LocalPath:   src,
		RemotePath:  dst,
		ForcePureGo: true,
	}, func(ln string) { lines = append(lines, ln) }, func(s ProgressSnapshot) { snaps = append(snaps, s) })
	if err != nil {
		t.Fatalf("Run local pure-Go failed: %v out=%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dst, "a.txt"))
	if err != nil || string(got) != "hello pure go rsync" {
		t.Fatalf("synced content mismatch: %q err=%v", got, err)
	}
	if len(lines) == 0 || len(snaps) == 0 {
		t.Fatalf("expected progress callbacks, lines=%d snaps=%d", len(lines), len(snaps))
	}

	// Live daemon pull & push via Run.
	modDir := t.TempDir()
	srv := rsync.NewServer(rsync.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []rsync.Module{
			{Name: "data", Path: modDir, Writable: true, Users: map[string]string{"u": "p"}},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("start rsync server: %v", err)
	}
	defer srv.Close()

	pushOut, err := Run(ctx, Options{
		Direction:   DirectionPush,
		LocalPath:   src,
		RemotePath:  "rsync://" + addr + "/data",
		SSHUser:     "u",
		SSHPassword: "p",
		ForcePureGo: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run daemon push failed: %v out=%s", err, pushOut)
	}

	pullDst := t.TempDir()
	pullOut, err := Run(ctx, Options{
		Direction:   DirectionPull,
		LocalPath:   pullDst,
		RemotePath:  "rsync://" + addr + "/data",
		SSHUser:     "u",
		SSHPassword: "p",
		ForcePureGo: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run daemon pull failed: %v out=%s", err, pullOut)
	}
	pulled, err := os.ReadFile(filepath.Join(pullDst, "a.txt"))
	if err != nil || string(pulled) != "hello pure go rsync" {
		t.Fatalf("pulled content mismatch: %q err=%v", pulled, err)
	}
}

func FuzzParseRsyncProgress(f *testing.F) {
	f.Add("  1,234,567  57%   12.34MB/s    0:00:42 (xfr#3, to-chk=10/20)")
	f.Add("sending incremental file list")
	f.Add("path/to/file.dat")
	f.Fuzz(func(t *testing.T, line string) {
		_, _ = ParseProgressLine(line)
		_ = IsSudoPasswordRequired(line)
	})
}

func TestRunWithFakeRsyncBinaryPTYAndNonPTY(t *testing.T) {
	binDir := t.TempDir()
	fakeRsync := filepath.Join(binDir, "rsync")
	script := `#!/bin/sh
echo "sending incremental file list"
echo "file1.bin"
printf "  512  50%%   1.00MB/s    0:00:01\r"
if [ "$1" = "PROMPT_SSH" ]; then
  printf "user@host password: "
  read -r pw
  echo ""
  echo "got_ssh=$pw"
fi
if [ "$1" = "PROMPT_SUDO" ]; then
  printf "[MYTERM_SUDO_PW] "
  read -r spw
  echo ""
  echo "got_sudo=$spw"
fi
echo "  1024 100%%   2.00MB/s    0:00:00"
echo "trailing line without newline"
exit 0
`
	if err := os.WriteFile(fakeRsync, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rsync: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Non-PTY execution path.
	var lines []string
	var snaps []ProgressSnapshot
	out, err := Run(context.Background(), Options{
		Direction:   DirectionLocal,
		LocalPath:   "/tmp/src",
		RemotePath:  "/tmp/dst",
		SSHAuthSock: "/tmp/fake-agent.sock",
	}, func(ln string) { lines = append(lines, ln) }, func(s ProgressSnapshot) { snaps = append(snaps, s) })
	if err != nil {
		t.Fatalf("Run non-PTY failed: %v out=%s", err, out)
	}
	if len(lines) == 0 || len(snaps) == 0 {
		t.Fatalf("expected callbacks from non-PTY Run, lines=%d snaps=%d", len(lines), len(snaps))
	}

	// PTY interactive execution path (SSHPassword).
	out2, err := Run(context.Background(), Options{
		Direction:   DirectionPush,
		LocalPath:   "/tmp/src",
		RemotePath:  "/tmp/dst",
		SSHHost:     "example.com",
		SSHPassword: "pw-value",
		RemoteSudo:  true,
		SudoPassword: "sudo-value",
	}, func(string) {}, func(ProgressSnapshot) {})
	if err != nil {
		t.Fatalf("Run PTY failed: %v out=%s", err, out2)
	}

	// Daemon URL routes to pure-Go fallback even when rsync is on PATH.
	_, dErr := Run(context.Background(), Options{
		Direction:  DirectionPull,
		LocalPath:  t.TempDir(),
		RemotePath: "rsync://",
	}, nil, nil)
	if dErr == nil {
		t.Fatalf("expected error on invalid rsync:// URL")
	}

	// BuildArgs pull direction & RemoteSudo without password.
	pArgs, err := BuildArgs(Options{
		Direction:  DirectionPull,
		LocalPath:  "/tmp/loc",
		RemotePath: "/rem",
		SSHHost:    "h",
		RemoteSudo: true,
	})
	if err != nil || !strings.Contains(strings.Join(pArgs, " "), "--rsync-path=sudo -n rsync") {
		t.Fatalf("unexpected pull sudo args: %v err=%v", pArgs, err)
	}
}
