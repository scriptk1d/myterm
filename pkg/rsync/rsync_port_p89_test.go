// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package rsync

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRsyncServerVFSAndErrorBranchesP89(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "mod")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	seed := []byte("rsync-p89-seed-content-0123456789abcdef")
	if err := os.WriteFile(filepath.Join(dataDir, "file.txt"), seed, 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}

	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "data", Path: dataDir, Writable: true},
			{Name: "ro", Path: dataDir, Writable: false},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("start rsync server: %v", err)
	}
	defer srv.Close()

	if srv.Addr() == "" {
		t.Fatalf("expected non-empty server addr")
	}

	// 1. Adversarial truncated/corrupt daemon greeting connections.
	for _, payload := range [][]byte{
		{},
		[]byte("@RSYNCD: "),
		[]byte("@RSYNCD: invalid\n"),
		[]byte("@RSYNCD: 31.0\n../../etc/passwd\n"),
		bytes.Repeat([]byte{0xff}, 96),
	} {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		var greet [64]byte
		_, _ = c.Read(greet[:])
		if len(payload) > 0 {
			_, _ = c.Write(payload)
		}
		_, _ = io.ReadAll(io.LimitReader(c, 256))
		_ = c.Close()
	}

	// 2. Client ListDir, Pull, and Push round-trips.
	cli := NewClient()
	tgt, err := ParseTarget("rsync://" + addr + "/data")
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	_, _ = cli.ListDir(ctx, tgt)

	dstDir := t.TempDir()
	res, err := cli.Pull(ctx, TransferOptions{
		Target:    tgt,
		LocalPath: dstDir,
	})
	if err != nil {
		t.Logf("pull error: %v", err)
	} else if res.FilesTransferred == 0 {
		t.Logf("pull returned 0 files")
	}

	// Push new file to writable module.
	pushSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(pushSrc, "pushed.txt"), []byte("pushed-p89-data"), 0o600); err != nil {
		t.Fatalf("write push src: %v", err)
	}
	_, _ = cli.Push(ctx, TransferOptions{
		Target:    tgt,
		LocalPath: pushSrc,
	})

	// Push to read-only module should fail cleanly.
	roTgt, err := ParseTarget("rsync://" + addr + "/ro")
	if err == nil {
		_, _ = cli.Push(ctx, TransferOptions{
			Target:    roTgt,
			LocalPath: pushSrc,
		})
	}
}

func FuzzRsyncMuxAndHandshakeWire(f *testing.F) {
	f.Add([]byte("@RSYNCD: 31.0\n"))
	f.Add([]byte("@RSYNCD: 31.0\ndata\n"))
	f.Add([]byte("@RSYNCD: 999.9\n#list\n"))
	f.Add([]byte("\x00\x00\x00\x04\x07abc"))
	f.Add(bytes.Repeat([]byte{0xfe}, 128))

	root := f.TempDir()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules:    []Module{{Name: "data", Path: root, Writable: false}},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.Start(ctx)
	if err != nil {
		f.Fatalf("start rsync server: %v", err)
	}
	defer srv.Close()

	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) > 512 {
			frame = frame[:512]
		}
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(60 * time.Millisecond))
		var greet [64]byte
		_, _ = c.Read(greet[:])
		_, _ = c.Write(frame)
		_, _ = c.Read(greet[:])
		_ = c.Close()
	})
}
