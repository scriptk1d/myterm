// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file rsync_test.go
 * @brief Unit and end-to-end tests for pure-Go Rsync v27 engine (MD4, rolling checksum delta sync, traversal guard, AUTHREQD, mux MSG_SUCCESS, Server/Client, VFS).
 * @ingroup rsync
 */
package rsync_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/rsync"
)

func TestMD4RFC1320Vectors(t *testing.T) {
	vectors := []struct {
		in   string
		want string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
	}
	for _, tc := range vectors {
		sum := rsync.MD4Sum([]byte(tc.in))
		got := hex.EncodeToString(sum[:])
		if got != tc.want {
			t.Fatalf("MD4(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestSafeJoinRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	okPath, err := rsync.SafeJoin(root, "sub/file.txt")
	if err != nil || !strings.HasPrefix(okPath, root) {
		t.Fatalf("SafeJoin valid failed: %q err=%v", okPath, err)
	}
	badInputs := []string{
		"../etc/passwd",
		"sub/../../etc/shadow",
		"/etc/passwd",
		"C:\\Windows\\System32",
		"foo\x00bar",
	}
	for _, bad := range badInputs {
		if _, err := rsync.SafeJoin(root, bad); err == nil {
			t.Fatalf("expected SafeJoin(%q) to reject traversal", bad)
		}
	}
}

func TestMuxSkipsOpenRsyncMsgSuccess(t *testing.T) {
	var wire bytes.Buffer
	mw := rsync.NewMuxWriter(&wire)
	if err := mw.WriteFrame(rsync.MsgSuccess, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteFrame(rsync.MsgData, []byte("hello-rsync")); err != nil {
		t.Fatal(err)
	}
	mr := rsync.NewMuxReader(&wire, nil)
	got, err := io.ReadAll(mr)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-rsync" {
		t.Fatalf("got %q, want hello-rsync", string(got))
	}
}

func TestDeltaSyncSavingsAndReconstruction(t *testing.T) {
	base := make([]byte, 256*1024)
	for i := range base {
		base[i] = byte((i*31 + 17) & 0xff)
	}
	modified := make([]byte, len(base))
	copy(modified, base)
	// Edit 128 bytes in the middle of a 256 KiB file.
	for i := 0; i < 128; i++ {
		modified[100000+i] = byte(0xAA ^ i)
	}

	seed := []byte{1, 2, 3, 4}
	head, sigs, err := rsync.GenerateSignatures(bytes.NewReader(base), int64(len(base)), seed, false)
	if err != nil {
		t.Fatal(err)
	}
	ops, litBytes, err := rsync.GenerateDelta(bytes.NewReader(modified), head, sigs, seed, false)
	if err != nil {
		t.Fatal(err)
	}
	if litBytes >= int64(len(base))/20 {
		t.Fatalf("expected >95%% delta savings, got literal=%d of %d", litBytes, len(base))
	}

	var out bytes.Buffer
	if _, err := rsync.ApplyDelta(bytes.NewReader(base), head, ops, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), modified) {
		t.Fatalf("delta reconstruction mismatch (got %d bytes, want %d bytes)", out.Len(), len(modified))
	}
}

func TestDaemonClientAuthDeltaAndVFS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	modDir := t.TempDir()
	dstDir := t.TempDir()
	data := make([]byte, 64*1024)
	for i := range data {
		data[i] = byte((i * 13) & 0xff)
	}
	if err := os.WriteFile(filepath.Join(modDir, "archive.bin"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	var evMu sync.Mutex
	var events []rsync.TransferEvent
	srv := rsync.NewServer(rsync.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []rsync.Module{
			{
				Name:     "backup",
				Path:     modDir,
				Comment:  "Encrypted backup module",
				Writable: true,
				Users:    map[string]string{"ops": "s3cr3t"},
			},
		},
		OnEvent: func(ev rsync.TransferEvent) {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli := rsync.NewClient()
	mods, err := cli.ListModules(ctx, addr)
	if err != nil || len(mods) != 1 || mods[0].Name != "backup" {
		t.Fatalf("ListModules got %+v err=%v", mods, err)
	}

	host, port := splitAddr(addr)
	badTarget := rsync.Target{Host: host, Port: port, Module: "backup", Username: "ops", Password: "wrong"}
	if _, err := cli.ListDir(ctx, badTarget); err == nil {
		t.Fatal("expected auth failure for wrong password")
	}

	goodTarget := rsync.Target{Host: host, Port: port, Module: "backup", Username: "ops", Password: "s3cr3t"}
	// Initial pull.
	res1, err := cli.Pull(ctx, rsync.TransferOptions{Target: goodTarget, LocalPath: dstDir})
	if err != nil || res1.FilesTransferred != 1 {
		t.Fatalf("Pull failed: %+v err=%v", res1, err)
	}
	// Modify 16 bytes on server and re-pull -> verify delta savings!
	data[4096] ^= 0xFF
	data[4097] ^= 0xFF
	if err := os.WriteFile(filepath.Join(modDir, "archive.bin"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := cli.Pull(ctx, rsync.TransferOptions{Target: goodTarget, LocalPath: dstDir})
	if err != nil {
		t.Fatalf("second Pull failed: %v", err)
	}
	if res2.LiteralBytes >= int64(len(data))/10 {
		t.Fatalf("expected huge delta savings on 2nd pull, got literal=%d of %d", res2.LiteralBytes, len(data))
	}
	gotBytes, _ := os.ReadFile(filepath.Join(dstDir, "archive.bin"))
	if !bytes.Equal(gotBytes, data) {
		t.Fatal("pulled file does not match updated server file")
	}

	// Test VFS ReadDir + OpenWriter + OpenReader + Remove.
	vfsURI := "rsync://ops:s3cr3t@" + addr + "/backup"
	vs, err := rsync.NewVFSSession(vfsURI, cli)
	if err != nil {
		t.Fatal(err)
	}
	defer vs.Close()

	entries, err := vs.ReadDir(ctx, "/")
	if err != nil || len(entries) == 0 {
		t.Fatalf("VFS ReadDir got %+v err=%v", entries, err)
	}
	wc, err := vs.OpenWriter(ctx, "/hello.txt", rsync.WriteOptsDefault())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(wc, "pure-go-rsync-vfs")
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
	rc, err := vs.OpenReader(ctx, "/hello.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	readBack, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(readBack) != "pure-go-rsync-vfs" {
		t.Fatalf("VFS readBack=%q", string(readBack))
	}
	if err := vs.Remove(ctx, "/hello.txt", false); err != nil {
		t.Fatalf("VFS Remove failed: %v", err)
	}
}

func splitAddr(addr string) (string, string) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "873"
	}
	return addr[:i], addr[i+1:]
}
