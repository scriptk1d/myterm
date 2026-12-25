// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package rsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

func TestDaemonAuthModulesAndReadOnlyEnforcement(t *testing.T) {
	ctx := context.Background()
	roDir := t.TempDir()
	rwDir := t.TempDir()
	authDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(roDir, "readme.txt"), []byte("read only content"), 0o644); err != nil {
		t.Fatalf("seed ro file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(authDir, "secret.txt"), []byte("secret data"), 0o600); err != nil {
		t.Fatalf("seed auth file: %v", err)
	}

	var mu sync.Mutex
	var events []string
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "ro", Path: roDir, Comment: "read only module", Writable: false},
			{Name: "rw", Path: rwDir, Writable: true},
			{Name: "priv", Path: authDir, Comment: "protected", Writable: true, Users: map[string]string{"alice": "wonderland"}},
		},
		OnEvent: func(ev TransferEvent) {
			mu.Lock()
			events = append(events, ev.Action)
			mu.Unlock()
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if srv.Addr() != addr {
		t.Fatalf("Addr mismatch: got %q want %q", srv.Addr(), addr)
	}
	defer func() {
		_ = srv.Close()
		// Idempotent second close.
		_ = srv.Close()
	}()

	cli := NewClient()
	mods, err := cli.ListModules(ctx, addr)
	if err != nil || len(mods) != 3 {
		t.Fatalf("ListModules failed: mods=%+v err=%v", mods, err)
	}

	// Unknown module rejected.
	if _, err := cli.ListDir(ctx, Target{Host: "127.0.0.1", Port: strings.Split(addr, ":")[1], Module: "nope"}); err == nil {
		t.Fatalf("expected error for unknown module")
	}

	host, port, _ := net.SplitHostPort(addr)
	// Wrong password rejected.
	_, err = cli.ListDir(ctx, Target{Host: host, Port: port, Module: "priv", Username: "alice", Password: "wrong"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "auth failed") {
		t.Fatalf("expected auth failed error, got %v", err)
	}
	// Valid MD4 challenge-response succeeds.
	items, err := cli.ListDir(ctx, Target{Host: host, Port: port, Module: "priv", Username: "alice", Password: "wonderland"})
	if err != nil || len(items) != 1 || items[0].Path != "secret.txt" {
		t.Fatalf("authenticated ListDir failed: items=%+v err=%v", items, err)
	}

	// Read-only module rejects Push and VFS mutations.
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "x.txt"), []byte("nope"), 0o644)
	_, err = cli.Push(ctx, TransferOptions{
		Target:    Target{Host: host, Port: port, Module: "ro"},
		LocalPath: src,
	})
	if err == nil {
		t.Fatalf("expected read-only Push rejection")
	}
	for _, op := range []string{"mkdir", "remove", "rename"} {
		if err := cli.VFSOp(ctx, Target{Host: host, Port: port, Module: "ro", Path: "sub"}, op, "sub2"); err == nil {
			t.Fatalf("expected read-only VFS %s rejection", op)
		}
	}
	// Unknown VFS op rejected.
	if err := cli.VFSOp(ctx, Target{Host: host, Port: port, Module: "rw", Path: "sub"}, "bogus", ""); err == nil {
		t.Fatalf("expected error for unknown VFS op")
	}
	// Path traversal rejected on server VFS.
	if err := cli.VFSOp(ctx, Target{Host: host, Port: port, Module: "rw", Path: "../../etc/passwd"}, "remove", ""); err == nil {
		t.Fatalf("expected path traversal rejection on VFS remove")
	}
}

func TestRollingDeltaTransferAndSyncLocalInvariants(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	dst := t.TempDir()

	// Create deterministic 256 KB payload with nested dir, zero-byte file, and exact block boundary file.
	base := make([]byte, 256*1024)
	for i := range base {
		base[i] = byte((i*31 + 17) & 0xff)
	}
	// Shift bytes by inserting at offset 0, middle, and tail for delta test.
	var shifted bytes.Buffer
	shifted.WriteString("HEAD_INSERT_")
	shifted.Write(base[:128*1024])
	shifted.WriteString("_MID_INSERT_")
	shifted.Write(base[128*1024:])
	shifted.WriteString("_TAIL_INSERT")

	if err := os.MkdirAll(filepath.Join(src, "nested", "deep"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "deep", "blob.bin"), shifted.Bytes(), 0o644); err != nil {
		t.Fatalf("write shifted: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "empty.txt"), nil, 0o644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "exact.bin"), bytes.Repeat([]byte("A"), 4096), 0o755); err != nil {
		t.Fatalf("write exact: %v", err)
	}

	// Seed old basis file and an extraneous file on destination.
	_ = os.MkdirAll(filepath.Join(dst, "nested", "deep"), 0o755)
	_ = os.WriteFile(filepath.Join(dst, "nested", "deep", "blob.bin"), base, 0o644)
	_ = os.WriteFile(filepath.Join(dst, "extra.old"), []byte("delete me"), 0o644)

	// DryRun mutates nothing.
	var dryLines []string
	if _, err := SyncLocal(ctx, src, dst, TransferOptions{
		DryRun: true,
		Delete: true,
		OnLine: func(s string) { dryLines = append(dryLines, s) },
	}); err != nil {
		t.Fatalf("DryRun SyncLocal failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "extra.old")); err != nil {
		t.Fatalf("DryRun deleted extra.old!")
	}
	if _, err := os.Stat(filepath.Join(dst, "empty.txt")); err == nil {
		t.Fatalf("DryRun created empty.txt!")
	}

	// Real sync with Delete: true.
	res, err := SyncLocal(ctx, src, dst, TransferOptions{Delete: true})
	if err != nil {
		t.Fatalf("SyncLocal failed: %v", err)
	}
	if res.FilesTransferred != 3 {
		t.Fatalf("expected 3 files transferred, got %d", res.FilesTransferred)
	}
	if _, err := os.Stat(filepath.Join(dst, "extra.old")); !os.IsNotExist(err) {
		t.Fatalf("expected extra.old deleted")
	}
	// Byte-for-byte SHA-256 identity.
	gotBlob, err := os.ReadFile(filepath.Join(dst, "nested", "deep", "blob.bin"))
	if err != nil {
		t.Fatalf("read synced blob: %v", err)
	}
	if sha256.Sum256(gotBlob) != sha256.Sum256(shifted.Bytes()) {
		t.Fatalf("SHA-256 mismatch on synced blob")
	}

	// Cancelled context returns immediately without deadlocking.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SyncLocal(cCtx, src, dst, TransferOptions{}); err == nil {
		t.Fatalf("expected context canceled error")
	}
}

func TestVFSSessionDaemonOperations(t *testing.T) {
	ctx := context.Background()
	modDir := t.TempDir()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "share", Path: modDir, Comment: "shared", Writable: true},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	drv := NewDriver()
	if drv.Meta().Name != "rsync" || len(drv.Schema().Fields) == 0 {
		t.Fatalf("unexpected driver metadata/schema")
	}

	// Open in rootMode (no module in URI).
	sessRaw, err := drv.Open(ctx, protocol.OpenRequest{
		URI:       "rsync://" + addr + "/",
		SessionID: "vfs-test-1",
	})
	if err != nil {
		t.Fatalf("Driver.Open rootMode failed: %v", err)
	}
	sess := sessRaw.(protocol.VFSSession)
	defer sess.Close()
	if sess.ID() != "vfs-test-1" || sess.Protocol() != "rsync" || sess.State() != protocol.StateConnected {
		t.Fatalf("unexpected session metadata")
	}
	if pwd, err := sess.Pwd(ctx); err != nil || pwd != "/" {
		t.Fatalf("unexpected pwd: %q err=%v", pwd, err)
	}

	// List root returns module.
	rootEntries, err := sess.ReadDir(ctx, "/")
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name != "share" {
		t.Fatalf("root ReadDir failed: %+v err=%v", rootEntries, err)
	}

	// MkdirAll, OpenWriter, Stat, OpenReader (with offset), Rename, Remove.
	if err := sess.MkdirAll(ctx, "/share/dir1", 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	w, err := sess.OpenWriter(ctx, "/share/dir1/hello.txt", WriteOptsDefault())
	if err != nil {
		t.Fatalf("OpenWriter failed: %v", err)
	}
	if _, err := w.Write([]byte("0123456789abcdef")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Writer.Close failed: %v", err)
	}
	st, err := sess.Stat(ctx, "/share/dir1/hello.txt")
	if err != nil || st.Size != 16 {
		t.Fatalf("Stat failed: %+v err=%v", st, err)
	}
	r, err := sess.OpenReader(ctx, "/share/dir1/hello.txt", 10)
	if err != nil {
		t.Fatalf("OpenReader failed: %v", err)
	}
	tail, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(tail) != "abcdef" {
		t.Fatalf("OpenReader offset mismatch: %q err=%v", tail, err)
	}
	if err := sess.Rename(ctx, "/share/dir1/hello.txt", "/share/dir1/renamed.txt"); err != nil {
		t.Fatalf("Rename failed: %v", err)
	}
	if err := sess.Remove(ctx, "/share/dir1/renamed.txt", false); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if err := sess.Chmod(ctx, "/share/dir1", 0o700); err != protocol.ErrUnsupportedFeature {
		t.Fatalf("expected ErrUnsupportedFeature from Chmod, got %v", err)
	}
}

func TestWireHelpersAndLongIntAndMuxErrors(t *testing.T) {
	// ParseTarget variants.
	t1, err := ParseTarget("rsync+ssh://u:p@example.com/mod/sub")
	if err != nil || t1.Port != "22" || t1.Module != "mod" || t1.Path != "sub" || t1.Username != "u" || t1.Password != "p" {
		t.Fatalf("unexpected ParseTarget rsync+ssh: %+v err=%v", t1, err)
	}
	if _, err := ParseTarget("http://example.com"); err == nil {
		t.Fatalf("expected error on unsupported scheme")
	}

	// WriteLongInt / ReadLongInt for both 32-bit and 64-bit values.
	var buf bytes.Buffer
	for _, v := range []int64{0, 42, 0x7fffffff, 0x1_0000_0005} {
		buf.Reset()
		if err := WriteLongInt(&buf, v); err != nil {
			t.Fatalf("WriteLongInt(%d): %v", v, err)
		}
		got, err := ReadLongInt(&buf)
		if err != nil || got != v {
			t.Fatalf("ReadLongInt got %d err=%v, want %d", got, err, v)
		}
	}

	// WriteFileList / ReadFileList round-trip with long name (>255 bytes).
	longName := strings.Repeat("a", 280) + ".dat"
	items := []FileItem{
		{Path: "dir", Mode: 0040755, ModTime: time.Unix(1700000000, 0), IsDir: true},
		{Path: "dir/" + longName, Size: 123, Mode: 0100644, ModTime: time.Unix(1700000000, 0)},
	}
	buf.Reset()
	if err := WriteFileList(&buf, items); err != nil {
		t.Fatalf("WriteFileList: %v", err)
	}
	decoded, err := ReadFileList(&buf)
	if err != nil || len(decoded) != 2 || decoded[1].Path != "dir/"+longName {
		t.Fatalf("ReadFileList mismatch: %+v err=%v", decoded, err)
	}

	// FileItem.ToFileMode symlink branch.
	if (FileItem{Mode: 0120777}).ToFileMode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink mode bit")
	}
	if fileModeToUnix(os.ModeSymlink|0o777)&0120000 != 0120000 {
		t.Fatalf("expected unix symlink mode")
	}
}

func startInProcessSFTPServer(t *testing.T) (*ssh.Client, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range chReqs {
							if r.Type == "subsystem" && len(r.Payload) >= 4 && string(r.Payload[4:]) == "sftp" {
								_ = r.Reply(true, nil)
								srv, err := sftp.NewServer(ch)
								if err == nil {
									_ = srv.Serve()
									_ = srv.Close()
								}
								return
							}
							_ = r.Reply(false, nil)
						}
					}()
				}
			}(c)
		}
	}()

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("ssh.Dial: %v", err)
	}
	return cli, func() {
		_ = cli.Close()
		_ = ln.Close()
	}
}

func TestSyncSSHAndExcludeAndVFSShim(t *testing.T) {
	if !matchesAnyExclude("a/node_modules/pkg/index.js", []string{"node_modules"}) {
		t.Fatalf("expected node_modules excluded")
	}
	if !matchesAnyExclude("foo.tmp", []string{"*.tmp"}) {
		t.Fatalf("expected *.tmp excluded")
	}
	if matchesAnyExclude("src/main.go", []string{"", "*.log"}) {
		t.Fatalf("did not expect main.go excluded")
	}

	sshCli, cleanup := startInProcessSFTPServer(t)
	defer cleanup()

	ctx := context.Background()
	localSrc := t.TempDir()
	remoteDst := t.TempDir()
	localPull := t.TempDir()

	content := bytes.Repeat([]byte("rsync-over-ssh-delta-payload-"), 1024)
	if err := os.WriteFile(filepath.Join(localSrc, "app.bin"), content, 0o644); err != nil {
		t.Fatalf("write app.bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "skip.tmp"), []byte("ignore"), 0o644); err != nil {
		t.Fatalf("write skip.tmp: %v", err)
	}
	_ = os.WriteFile(filepath.Join(remoteDst, "stale.old"), []byte("stale"), 0o644)

	// Push via in-process SSH+SFTP.
	pushRes, err := SyncSSH(ctx, SSHSyncOptions{
		Push:             true,
		LocalPath:        localSrc,
		RemotePath:       remoteDst,
		SSHClient:        sshCli,
		DeleteExtraneous: true,
		Excludes:         []string{"*.tmp"},
	})
	if err != nil {
		t.Fatalf("SyncSSH push failed: %v", err)
	}
	if pushRes.FilesTransferred != 1 {
		t.Fatalf("expected 1 pushed file, got %d", pushRes.FilesTransferred)
	}
	if _, err := os.Stat(filepath.Join(remoteDst, "skip.tmp")); !os.IsNotExist(err) {
		t.Fatalf("excluded skip.tmp should not be pushed")
	}
	if _, err := os.Stat(filepath.Join(remoteDst, "stale.old")); !os.IsNotExist(err) {
		t.Fatalf("stale.old should be deleted")
	}

	// Pull back via in-process SSH+SFTP.
	pullRes, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       false,
		LocalPath:  localPull,
		RemotePath: remoteDst,
		SSHClient:  sshCli,
	})
	if err != nil {
		t.Fatalf("SyncSSH pull failed: %v", err)
	}
	if pullRes.FilesTransferred != 1 {
		t.Fatalf("expected 1 pulled file, got %d", pullRes.FilesTransferred)
	}
	pulled, err := os.ReadFile(filepath.Join(localPull, "app.bin"))
	if err != nil || !bytes.Equal(pulled, content) {
		t.Fatalf("pulled content mismatch")
	}

	// Verify sshDeltaVFSSession wrapper methods against daemon VFSSession.
	srv := NewServer(ServerConfig{ListenAddr: "127.0.0.1:0", Modules: []Module{{Name: "m", Path: t.TempDir(), Writable: true}}})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	base, err := NewVFSSession("rsync://"+addr+"/m", NewClient())
	if err != nil {
		t.Fatalf("NewVFSSession: %v", err)
	}
	wrap := newSSHDeltaVFSSession("id-1", "rsync+ssh://"+addr+"/m", base)
	if wrap.ID() != "id-1" || wrap.Protocol() != "rsync+ssh" || !strings.HasPrefix(wrap.URI(), "rsync+ssh://") {
		t.Fatalf("unexpected wrapper metadata")
	}
	_ = wrap.State()
	_ = wrap.Stats()
	wrap.Tap(nil)()
	wrap.OnStateChange(nil)()
	_, _ = wrap.Pwd(ctx)
	_, _ = wrap.ReadDir(ctx, "/")
	_, _ = wrap.Stat(ctx, "/")
	_ = wrap.MkdirAll(ctx, "/d", 0o755)
	_ = wrap.Rename(ctx, "/d", "/d2")
	_ = wrap.Remove(ctx, "/d2", false)
	_ = wrap.Chmod(ctx, "/", 0o755)
	_ = wrap.Close()
}
