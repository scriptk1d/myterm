// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file rsync_fuzz_bench_test.go
 * @brief Fuzzing and throughput/delta benchmarks for the pure-Go Rsync v27 protocol engine.
 * @ingroup rsync
 */
package rsync

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/protocol"
)

func FuzzRsyncSafeJoinTraversalGuard(f *testing.F) {
	f.Add("sub/file.txt")
	f.Add("../../etc/passwd")
	f.Add(`..\..\Windows\System32\cmd.exe`)
	f.Add("/leading/slash/../../secret")
	f.Add("a/b/c/../../../..")

	root := f.TempDir()
	cleanRoot := filepath.Clean(root)
	f.Fuzz(func(t *testing.T, rel string) {
		if strings.ContainsRune(rel, '\x00') {
			return
		}
		joined, err := SafeJoin(cleanRoot, rel)
		if err == nil {
			cleanJoined := filepath.Clean(joined)
			if cleanJoined != cleanRoot && !strings.HasPrefix(cleanJoined, cleanRoot+string(filepath.Separator)) {
				t.Fatalf("SafeJoin escaped root %q with input %q -> %q", cleanRoot, rel, cleanJoined)
			}
		}
	})
}

func FuzzRsyncDeltaRoundTrip(f *testing.F) {
	f.Add([]byte("Hello pure-Go Rsync v27 rolling checksum block delta!"), []byte("Hello pure-Go Rsync v27 UPDATED rolling checksum block delta!!"))
	f.Add([]byte{}, []byte("brand new payload"))
	f.Add([]byte("existing payload"), []byte{})

	seed := []byte{0x12, 0x34, 0x56, 0x78}
	f.Fuzz(func(t *testing.T, basis, target []byte) {
		if len(basis) > 64*1024 || len(target) > 64*1024 {
			return
		}
		head, sigs, err := GenerateSignatures(bytes.NewReader(basis), int64(len(basis)), seed, false)
		if err != nil {
			t.Fatalf("GenerateSignatures failed: %v", err)
		}
		ops, _, err := GenerateDelta(bytes.NewReader(target), head, sigs, seed, false)
		if err != nil {
			t.Fatalf("GenerateDelta failed: %v", err)
		}
		var out bytes.Buffer
		if _, err := ApplyDelta(bytes.NewReader(basis), head, ops, &out); err != nil {
			t.Fatalf("ApplyDelta failed: %v", err)
		}
		if !bytes.Equal(out.Bytes(), target) {
			t.Fatalf("reconstructed payload mismatch (got %d bytes, want %d bytes)", out.Len(), len(target))
		}
	})
}

func BenchmarkMD4Throughput64KB(b *testing.B) {
	buf := bytes.Repeat([]byte("myterm-pure-go-rsync-v27-md4-block-"), 2000)
	buf = buf[:65536]
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MD4Sum(buf)
	}
}

func BenchmarkWeakChecksum64KB(b *testing.B) {
	buf := bytes.Repeat([]byte("rolling-adler-signed-char-rsync27-"), 2000)
	buf = buf[:65536]
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = WeakChecksum(buf)
	}
}

func BenchmarkDeltaSync1MB_5PctChange(b *testing.B) {
	basis := make([]byte, 1024*1024)
	for i := range basis {
		basis[i] = byte((i*31 + 17) & 0xff)
	}
	target := append([]byte(nil), basis...)
	for i := 500 * 1024; i < 552*1024; i++ {
		target[i] ^= 0x5A
	}
	seed := []byte{0x01, 0x02, 0x03, 0x04}
	head, sigs, err := GenerateSignatures(bytes.NewReader(basis), int64(len(basis)), seed, false)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(target)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ops, _, err := GenerateDelta(bytes.NewReader(target), head, sigs, seed, false)
		if err != nil {
			b.Fatal(err)
		}
		var out bytes.Buffer
		out.Grow(len(target))
		if _, err := ApplyDelta(bytes.NewReader(basis), head, ops, &out); err != nil {
			b.Fatal(err)
		}
	}
}


func TestSyncLocalDeltaDryRunDeleteAndDriverVirtualRootVFS(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	for _, sz := range []int64{0, 512, 64 * 1024, 16 * 1024 * 1024, 512 * 1024 * 1024} {
		if blk := OptimalBlockSize(sz); blk <= 0 {
			t.Fatalf("OptimalBlockSize(%d) returned %d", sz, blk)
		}
	}
	h := NewMD4()
	if h.Size() != 16 || h.BlockSize() != 64 {
		t.Fatalf("unexpected MD4 Size/BlockSize: %d/%d", h.Size(), h.BlockSize())
	}
	_ = NewStrongHash(true)

	// Test WriteDeltaStream / ReadDeltaStream wire encoding
	var wireBuf bytes.Buffer
	sampleOps := []DeltaOp{
		{BlockIndex: -1, Data: []byte("header-literal")},
		{BlockIndex: 0},
		{BlockIndex: 2},
		{BlockIndex: -1, Data: []byte("footer")},
	}
	if err := WriteDeltaStream(&wireBuf, sampleOps); err != nil {
		t.Fatalf("WriteDeltaStream: %v", err)
	}
	decodedOps, litTotal, err := ReadDeltaStream(&wireBuf)
	if err != nil || len(decodedOps) != len(sampleOps) || litTotal != 20 {
		t.Fatalf("ReadDeltaStream mismatch: ops=%d lit=%d err=%v", len(decodedOps), litTotal, err)
	}

	// Populate srcDir & stale file in dstDir for SyncLocal
	if err := os.MkdirAll(filepath.Join(srcDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataA := bytes.Repeat([]byte("LOCAL-DELTA-BLOCK-PAYLOAD-12345678\n"), 512)
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "data.bin"), dataA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "stale.txt"), []byte("remove-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. DryRun must not delete stale.txt or create nested/data.bin
	if _, err := SyncLocal(ctx, srcDir, dstDir, TransferOptions{DryRun: true, Delete: true}); err != nil {
		t.Fatalf("SyncLocal DryRun: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "stale.txt")); err != nil {
		t.Fatal("SyncLocal DryRun should not have deleted stale.txt")
	}

	// 2. Real SyncLocal with Delete=true
	if _, err := SyncLocal(ctx, srcDir, dstDir, TransferOptions{Delete: true}); err != nil {
		t.Fatalf("SyncLocal real: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "stale.txt")); !os.IsNotExist(err) {
		t.Fatal("expected SyncLocal Delete=true to remove stale.txt")
	}
	// Modify middle bytes and re-run incremental delta SyncLocal
	mutated := append([]byte(nil), dataA...)
	copy(mutated[4096:], []byte("PATCHED-BYTES"))
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "data.bin"), mutated, 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := SyncLocal(ctx, srcDir, dstDir, TransferOptions{Delete: true})
	if err != nil {
		t.Fatalf("SyncLocal delta update: %v", err)
	}
	if res2.LiteralBytes >= int64(len(mutated)) {
		t.Fatalf("expected SyncLocal delta savings: literal=%d total=%d", res2.LiteralBytes, len(mutated))
	}

	// 3. Exercise Driver Meta/Schema and virtual-root (#list) VFSSession operations
	drv := NewDriver()
	if drv.Meta().Name != "rsync" || len(drv.Schema().Fields) == 0 {
		t.Fatal("unexpected Driver Meta/Schema")
	}
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "alpha", Path: dstDir, Writable: true},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.Addr() == "" || srv.ActiveSessions() < 0 {
		t.Fatal("unexpected server Addr/ActiveSessions")
	}

	sess, err := drv.Open(ctx, protocol.OpenRequest{URI: "rsync://" + addr + "/"})
	if err != nil {
		t.Fatalf("Driver.Open virtual root: %v", err)
	}
	defer sess.Close()
	vfs := sess.(protocol.VFSSession)
	_, _ = vfs.Pwd(ctx)
	_ = vfs.Chmod(ctx, "/alpha/nested", 0o755)
	unsub1 := vfs.Tap(func(protocol.Frame) {})
	unsub1()
	unsub2 := vfs.OnStateChange(func(protocol.SessionState, error) {})
	unsub2()
	_ = vfs.ID()
	_ = vfs.URI()
	_ = vfs.State()
	_ = vfs.Stats()

	mods, err := vfs.ReadDir(ctx, "/")
	if err != nil || len(mods) != 1 || mods[0].Name != "alpha" {
		t.Fatalf("virtual root ReadDir('/'): mods=%v err=%v", mods, err)
	}
	if err := vfs.MkdirAll(ctx, "/alpha/vfsdir", 0o755); err != nil {
		t.Fatalf("VFS MkdirAll: %v", err)
	}
	w, err := vfs.OpenWriter(ctx, "/alpha/vfsdir/hello.txt", WriteOptsDefault())
	if err != nil {
		t.Fatalf("VFS OpenWriter: %v", err)
	}
	_, _ = w.Write([]byte("vfs-hello"))
	if err := w.Close(); err != nil {
		t.Fatalf("VFS Write Close: %v", err)
	}
	fi, err := vfs.Stat(ctx, "/alpha/vfsdir/hello.txt")
	if err != nil || fi.Size != 9 {
		t.Fatalf("VFS Stat: fi=%+v err=%v", fi, err)
	}
	if err := vfs.Rename(ctx, "/alpha/vfsdir/hello.txt", "/alpha/vfsdir/renamed.txt"); err != nil {
		t.Fatalf("VFS Rename: %v", err)
	}
	r, err := vfs.OpenReader(ctx, "/alpha/vfsdir/renamed.txt", 4)
	if err != nil {
		t.Fatalf("VFS OpenReader offset: %v", err)
	}
	tailBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if string(tailBytes) != "hello" {
		t.Fatalf("expected offset reader 'hello', got %q", string(tailBytes))
	}
	if err := vfs.Remove(ctx, "/alpha/vfsdir/renamed.txt", false); err != nil {
		t.Fatalf("VFS Remove: %v", err)
	}
}
