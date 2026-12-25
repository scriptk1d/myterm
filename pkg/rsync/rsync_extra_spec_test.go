// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package rsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

func TestDaemonDeltaPushPullAndDryRunAndErrors(t *testing.T) {
	ctx := context.Background()
	modDir := t.TempDir()
	localDir := t.TempDir()

	base := bytes.Repeat([]byte("block-delta-basis-0123456789abcdef"), 2048)
	updated := append([]byte("PREPEND_SHIFT_"), base...)
	updated = append(updated, []byte("_APPEND_SHIFT")...)

	if err := os.WriteFile(filepath.Join(modDir, "data.bin"), base, 0o644); err != nil {
		t.Fatalf("seed remote: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "data.bin"), updated, 0o644); err != nil {
		t.Fatalf("seed local: %v", err)
	}

	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "syncmod", Path: modDir, Writable: true},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	host, port, _ := net.SplitHostPort(addr)
	target := Target{Host: host, Port: port, Module: "syncmod"}
	cli := NewClient()

	// Push delta against existing remote basis file.
	var pushLines int
	var pushProgs int
	pRes, err := cli.Push(ctx, TransferOptions{
		Target:     target,
		LocalPath:  localDir,
		OnLine:     func(string) { pushLines++ },
		OnProgress: func(done, total int, _ string, _, _ int64) { pushProgs++ },
	})
	if err != nil {
		t.Fatalf("delta Push failed: %v", err)
	}
	if pRes.FilesTransferred != 1 || pushLines == 0 || pushProgs == 0 {
		t.Fatalf("unexpected delta Push result: %+v lines=%d progs=%d", pRes, pushLines, pushProgs)
	}
	if got, _ := os.ReadFile(filepath.Join(modDir, "data.bin")); !bytes.Equal(got, updated) {
		t.Fatalf("remote file content mismatch after delta Push")
	}

	// Pull DryRun leaves local untouched.
	pullDst := t.TempDir()
	if err := os.WriteFile(filepath.Join(pullDst, "data.bin"), base, 0o644); err != nil {
		t.Fatalf("seed pull basis: %v", err)
	}
	var dryMsgs []string
	if _, err := cli.Pull(ctx, TransferOptions{
		Target:    target,
		LocalPath: pullDst,
		DryRun:    true,
		OnLine:    func(s string) { dryMsgs = append(dryMsgs, s) },
	}); err != nil {
		t.Fatalf("DryRun Pull failed: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(pullDst, "data.bin")); !bytes.Equal(got, base) {
		t.Fatalf("DryRun Pull modified destination file")
	}

	// Real delta Pull updates local file.
	var pullLines, pullProgs int
	lRes, err := cli.Pull(ctx, TransferOptions{
		Target:     target,
		LocalPath:  pullDst,
		OnLine:     func(string) { pullLines++ },
		OnProgress: func(done, total int, _ string, _, _ int64) { pullProgs++ },
	})
	if err != nil {
		t.Fatalf("delta Pull failed: %v", err)
	}
	if lRes.FilesTransferred != 1 || pullLines == 0 || pullProgs == 0 {
		t.Fatalf("unexpected delta Pull result: %+v lines=%d progs=%d", lRes, pullLines, pullProgs)
	}
	if got, _ := os.ReadFile(filepath.Join(pullDst, "data.bin")); !bytes.Equal(got, updated) {
		t.Fatalf("local file mismatch after delta Pull")
	}

	// Driver.Open with Config map (no URI) targeting module directly.
	drv := NewDriver()
	sessRaw, err := drv.Open(ctx, protocol.OpenRequest{
		Config: protocol.ConfigMap{
			"scheme": "rsync",
			"host":   host,
			"port":   port,
			"path":   "/syncmod",
		},
	})
	if err != nil {
		t.Fatalf("Driver.Open via Config failed: %v", err)
	}
	_ = sessRaw.Close()
	// Driver.Open without host fails cleanly.
	if _, err := drv.Open(ctx, protocol.OpenRequest{}); err == nil {
		t.Fatalf("expected error from Driver.Open without URI or host")
	}

	// Bad client greeting rejected by server.
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	_, _ = rawConn.Read(buf)
	_, _ = rawConn.Write([]byte("HELLO BAD\n"))
	n, _ := rawConn.Read(buf)
	if !strings.Contains(string(buf[:n]), "@ERROR:") {
		t.Fatalf("expected @ERROR for bad greeting, got %q", string(buf[:n]))
	}
}

func TestSyncSSHDeltaUpdateDryRunAndDialValidation(t *testing.T) {
	// Dial validation errors (no external SSH needed).
	if _, err := SyncSSH(context.Background(), SSHSyncOptions{}); err == nil {
		t.Fatalf("expected error for missing paths")
	}
	if _, _, err := dialPureGoSSHClient(context.Background(), SSHSyncOptions{}); err == nil {
		t.Fatalf("expected error for missing host")
	}
	if _, _, err := dialPureGoSSHClient(context.Background(), SSHSyncOptions{SSHHost: "127.0.0.1", SSHPort: 22}); err == nil {
		t.Fatalf("expected error for missing auth methods")
	}
	// Dial to closed port with password.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	var portNum int
	for i := 0; i < len(portStr); i++ {
		portNum = portNum*10 + int(portStr[i]-'0')
	}
	if _, _, err := dialPureGoSSHClient(context.Background(), SSHSyncOptions{
		SSHHost:     "127.0.0.1",
		SSHPort:     portNum,
		SSHPassword: "pw",
	}); err == nil {
		t.Fatalf("expected dial error to closed port")
	}

	// Delta update & DryRun over in-process SSH+SFTP server.
	sshCli, cleanup := startInProcessSFTPServer(t)
	defer cleanup()

	ctx := context.Background()
	localDir := t.TempDir()
	remoteDir := t.TempDir()
	base := bytes.Repeat([]byte("ssh-delta-block-0123456789ABCDEF"), 2048)
	mod := append([]byte("HEAD!"), base...)
	mod = append(mod, []byte("!TAIL")...)

	_ = os.MkdirAll(filepath.Join(localDir, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(localDir, "sub", "f.bin"), mod, 0o644)
	_ = os.MkdirAll(filepath.Join(remoteDir, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(remoteDir, "sub", "f.bin"), base, 0o644)
	_ = os.WriteFile(filepath.Join(remoteDir, "extra.txt"), []byte("x"), 0o644)

	// Push dry-run.
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:             true,
		LocalPath:        localDir,
		RemotePath:       remoteDir,
		SSHClient:        sshCli,
		DryRun:           true,
		DeleteExtraneous: true,
		Checksum:         true,
		OnLine:           func(string) {},
	}); err != nil {
		t.Fatalf("SyncSSH push dry-run failed: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(remoteDir, "sub", "f.bin")); !bytes.Equal(got, base) {
		t.Fatalf("DryRun push mutated remote file")
	}

	// Real delta push with callbacks.
	var pushLines, pushProgs int
	res, err := SyncSSH(ctx, SSHSyncOptions{
		Push:             true,
		LocalPath:        localDir,
		RemotePath:       remoteDir,
		SSHClient:        sshCli,
		DeleteExtraneous: true,
		Checksum:         true,
		OnLine:           func(string) { pushLines++ },
		OnProgress:       func(int, int, string, int64, int64) { pushProgs++ },
	})
	if err != nil {
		t.Fatalf("SyncSSH delta push failed: %v", err)
	}
	if res.FilesTransferred != 1 || pushLines == 0 || pushProgs == 0 {
		t.Fatalf("unexpected delta push result: %+v", res)
	}
	if got, _ := os.ReadFile(filepath.Join(remoteDir, "sub", "f.bin")); !bytes.Equal(got, mod) {
		t.Fatalf("remote file mismatch after delta push")
	}

	// Pull delta back into seeded localDir with older basis.
	_ = os.WriteFile(filepath.Join(localDir, "sub", "f.bin"), base, 0o644)
	_ = os.WriteFile(filepath.Join(localDir, "local_extra.txt"), []byte("del"), 0o644)
	// Pull dry-run.
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:             false,
		LocalPath:        localDir,
		RemotePath:       remoteDir,
		SSHClient:        sshCli,
		DryRun:           true,
		DeleteExtraneous: true,
		Checksum:         true,
		OnLine:           func(string) {},
	}); err != nil {
		t.Fatalf("SyncSSH pull dry-run failed: %v", err)
	}
	// Real pull delta.
	var pullLines, pullProgs int
	pRes, err := SyncSSH(ctx, SSHSyncOptions{
		Push:             false,
		LocalPath:        localDir,
		RemotePath:       remoteDir,
		SSHClient:        sshCli,
		DeleteExtraneous: true,
		Checksum:         true,
		OnLine:           func(string) { pullLines++ },
		OnProgress:       func(int, int, string, int64, int64) { pullProgs++ },
	})
	if err != nil {
		t.Fatalf("SyncSSH delta pull failed: %v", err)
	}
	if pRes.FilesTransferred != 1 || pullLines == 0 || pullProgs == 0 {
		t.Fatalf("unexpected delta pull result: %+v", pRes)
	}
	if got, _ := os.ReadFile(filepath.Join(localDir, "sub", "f.bin")); !bytes.Equal(got, mod) {
		t.Fatalf("local file mismatch after delta pull")
	}
	if _, err := os.Stat(filepath.Join(localDir, "local_extra.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected local_extra.txt deleted")
	}
}

func TestChecksumEdgeCasesAndWireErrors(t *testing.T) {
	if OptimalBlockSize(0) <= 0 || OptimalBlockSize(1024*1024*1024) <= 0 {
		t.Fatalf("OptimalBlockSize returned non-positive")
	}
	if !bytesEqual([]byte("abc"), []byte("abc")) || bytesEqual([]byte("ab"), []byte("abc")) {
		t.Fatalf("bytesEqual mismatch")
	}
	// Invalid multiplex tag returns error.
	var badBuf bytes.Buffer
	_ = WriteInt32(&badBuf, 1<<24) // tag 1 < MplexBase(7)
	mr := NewMuxReader(&badBuf, nil)
	tmp := make([]byte, 8)
	if _, err := mr.Read(tmp); err == nil {
		t.Fatalf("expected invalid multiplex tag error")
	}
	// SafeJoin rejects NUL, absolute, drive prefix, and .. traversal.
	for _, bad := range []string{"a\x00b", "/etc/passwd", "C:\\Windows", "../secret", "a/../../b"} {
		if _, err := SafeJoin(t.TempDir(), bad); err == nil {
			t.Fatalf("SafeJoin should reject %q", bad)
		}
	}
}

func TestStartNativeAndDialPureGoSSHAuthAndMoreVFS(t *testing.T) {
	// Test startNative using a harmless fake rsync script that sleeps until killed.
	binDir := t.TempDir()
	fakeRsync := filepath.Join(binDir, "rsync")
	if err := os.WriteFile(fakeRsync, []byte("#!/bin/sh\nsleep 10\n"), 0o755); err != nil {
		t.Fatalf("write fake rsync: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ns := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		UseNative:  true,
		Modules: []Module{
			{Name: "m1", Path: t.TempDir(), Comment: "native ro", Writable: false},
			{Name: "m2", Path: t.TempDir(), Writable: true},
		},
	})
	bound, err := ns.Start(context.Background())
	if err != nil || bound == "" {
		t.Fatalf("startNative failed: bound=%q err=%v", bound, err)
	}
	if err := ns.Close(); err != nil {
		t.Fatalf("native Close failed: %v", err)
	}

	// Test dialPureGoSSHClient against an in-process SSH server with password auth.
	sshAddr, stopSSH := startInProcessPasswordSSH(t, "tester", "secret123")
	defer stopSSH()
	host, portStr, _ := net.SplitHostPort(sshAddr)
	var portNum int
	for i := 0; i < len(portStr); i++ {
		portNum = portNum*10 + int(portStr[i]-'0')
	}
	cli, conn, err := dialPureGoSSHClient(context.Background(), SSHSyncOptions{
		SSHHost:     host,
		SSHPort:     portNum,
		SSHUser:     "tester",
		SSHPassword: "secret123",
	})
	if err != nil {
		t.Fatalf("dialPureGoSSHClient password auth failed: %v", err)
	}
	_ = cli.Close()
	_ = conn.Close()

	// Test server single-file pull, handshake errors, and sshDeltaVFSSession OpenReader/OpenWriter.
	ctx := context.Background()
	modDir := t.TempDir()
	singleFile := filepath.Join(modDir, "one.txt")
	if err := os.WriteFile(singleFile, []byte("single-file-body"), 0o644); err != nil {
		t.Fatalf("write single: %v", err)
	}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules:    []Module{{Name: "docs", Path: modDir, Writable: true}},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	sh, sp, _ := net.SplitHostPort(addr)
	dst := t.TempDir()
	if _, err := NewClient().Pull(ctx, TransferOptions{
		Target:    Target{Host: sh, Port: sp, Module: "docs", Path: "one.txt"},
		LocalPath: dst,
	}); err != nil {
		t.Fatalf("single-file Pull failed: %v", err)
	}

	base, err := NewVFSSession("rsync://"+addr+"/docs", NewClient())
	if err != nil {
		t.Fatalf("NewVFSSession: %v", err)
	}
	wrap := newSSHDeltaVFSSession("", "rsync+ssh://"+addr+"/docs", base)
	w, err := wrap.OpenWriter(ctx, "/w.txt", WriteOptsDefault())
	if err != nil {
		t.Fatalf("wrap OpenWriter: %v", err)
	}
	_, _ = w.Write([]byte("via-wrapper"))
	if err := w.Close(); err != nil {
		t.Fatalf("wrap writer close: %v", err)
	}
	r, err := wrap.OpenReader(ctx, "/w.txt", 4)
	if err != nil {
		t.Fatalf("wrap OpenReader: %v", err)
	}
	tail := make([]byte, 32)
	n, _ := r.Read(tail)
	_ = r.Close()
	if string(tail[:n]) != "wrapper" {
		t.Fatalf("unexpected wrapped read: %q", string(tail[:n]))
	}
	_ = wrap.Close()
}

func startInProcessPasswordSSH(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	signer := mustTestSSHSigner(t)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(signer)
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					_ = nc.Reject(ssh.UnknownChannelType, "none")
				}
			}(c)
		}
	}()
	return ln2.Addr().String(), func() { _ = ln2.Close() }
}

func mustTestSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}
