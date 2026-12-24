package vfsops_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/vfsops"
)

type memVFS struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
	mtime map[string]time.Time
}

func newMemVFS() *memVFS {
	return &memVFS{
		files: make(map[string][]byte),
		dirs:  map[string]bool{"/": true, "/srv": true},
		mtime: make(map[string]time.Time),
	}
}

func (m *memVFS) ID() string                                                      { return "mem-vfs" }
func (m *memVFS) Protocol() string                                                { return "sftp" }
func (m *memVFS) URI() string                                                     { return "sftp://mem/srv" }
func (m *memVFS) State() protocol.SessionState                                    { return protocol.StateConnected }
func (m *memVFS) Stats() protocol.SessionStats                                    { return protocol.SessionStats{} }
func (m *memVFS) OnStateChange(func(protocol.SessionState, error)) func()         { return func() {} }
func (m *memVFS) Tap(func(protocol.Frame)) func()                                 { return func() {} }
func (m *memVFS) Close() error                                                    { return nil }
func (m *memVFS) Pwd(context.Context) (string, error)                             { return "/srv", nil }
func (m *memVFS) Rename(context.Context, string, string) error                    { return nil }
func (m *memVFS) Remove(context.Context, string, bool) error                      { return nil }
func (m *memVFS) Chmod(context.Context, string, fs.FileMode) error                { return nil }

func (m *memVFS) MkdirAll(_ context.Context, p string, _ fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean("/" + p)
	for cur := clean; cur != "/" && cur != "."; cur = path.Dir(cur) {
		m.dirs[cur] = true
	}
	m.dirs["/"] = true
	return nil
}

func (m *memVFS) Stat(_ context.Context, p string) (protocol.FileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean("/" + p)
	if m.dirs[clean] {
		return protocol.FileEntry{Name: path.Base(clean), Path: clean, IsDir: true, Mode: fs.ModeDir | 0o755}, nil
	}
	if b, ok := m.files[clean]; ok {
		return protocol.FileEntry{Name: path.Base(clean), Path: clean, Size: int64(len(b)), Mode: 0o644, ModTime: m.mtime[clean]}, nil
	}
	return protocol.FileEntry{}, os.ErrNotExist
}

func (m *memVFS) ReadDir(_ context.Context, dir string) ([]protocol.FileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cleanDir := path.Clean("/" + dir)
	if !m.dirs[cleanDir] {
		return nil, os.ErrNotExist
	}
	var out []protocol.FileEntry
	for d := range m.dirs {
		if d != cleanDir && path.Dir(d) == cleanDir {
			out = append(out, protocol.FileEntry{Name: path.Base(d), Path: d, IsDir: true, Mode: fs.ModeDir | 0o755})
		}
	}
	for f, b := range m.files {
		if path.Dir(f) == cleanDir {
			out = append(out, protocol.FileEntry{Name: path.Base(f), Path: f, Size: int64(len(b)), Mode: 0o644, ModTime: m.mtime[f]})
		}
	}
	return out, nil
}

func (m *memVFS) OpenReader(_ context.Context, p string, offset int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean("/" + p)
	b, ok := m.files[clean]
	if !ok {
		return nil, os.ErrNotExist
	}
	if offset > int64(len(b)) {
		offset = int64(len(b))
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), b[offset:]...))), nil
}

type memWriter struct {
	vfs  *memVFS
	path string
	buf  bytes.Buffer
}

func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memWriter) Close() error {
	w.vfs.mu.Lock()
	w.vfs.files[w.path] = append([]byte(nil), w.buf.Bytes()...)
	w.vfs.mtime[w.path] = time.Now()
	w.vfs.mu.Unlock()
	return nil
}

func (m *memVFS) OpenWriter(ctx context.Context, p string, _ protocol.WriteOptions) (io.WriteCloser, error) {
	clean := path.Clean("/" + p)
	_ = m.MkdirAll(ctx, path.Dir(clean), 0o755)
	return &memWriter{vfs: m, path: clean}, nil
}

func TestDirectoryDiffBidirectionalSyncSearchAndTarGzConfinement(t *testing.T) {
	ctx := context.Background()
	localDir := t.TempDir()
	remote := newMemVFS()

	// Seed local-only file + remote-only file
	if err := os.MkdirAll(filepath.Join(localDir, "conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "conf", "app.yaml"), []byte("listen: :8080\nmode: prod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = remote.MkdirAll(ctx, "/srv/logs", 0o755)
	remote.files["/srv/logs/boot.log"] = []byte("kernel: eth0 link up\nERROR: sensor timeout\n")
	remote.mtime["/srv/logs/boot.log"] = time.Now()

	diffs, err := vfsops.CompareDirectories(ctx, localDir, remote, "/srv", false, 5)
	if err != nil {
		t.Fatalf("CompareDirectories: %v", err)
	}
	if len(diffs) < 2 {
		t.Fatalf("expected >= 2 diff entries, got %+v", diffs)
	}

	sum, err := vfsops.SyncDirectories(ctx, localDir, remote, "/srv", diffs, vfsops.SyncBidirectional)
	if err != nil {
		t.Fatalf("SyncDirectories: %v", err)
	}
	if sum.Uploaded != 1 || sum.Downloaded != 1 {
		t.Fatalf("unexpected sync summary: %+v", sum)
	}
	if _, ok := remote.files["/srv/conf/app.yaml"]; !ok {
		t.Fatal("expected local conf/app.yaml uploaded to remote")
	}
	if gotLocal, err := os.ReadFile(filepath.Join(localDir, "logs", "boot.log")); err != nil || !strings.Contains(string(gotLocal), "sensor timeout") {
		t.Fatalf("expected remote logs/boot.log synced locally: err=%v", err)
	}

	// Test remote content search
	hits, err := vfsops.SearchVFS(ctx, remote, "/srv", "*.log", "sensor timeout", 20)
	if err != nil || len(hits) != 1 || hits[0].Line != 2 {
		t.Fatalf("SearchVFS unexpected result: hits=%+v err=%v", hits, err)
	}

	// Test PackRemoteToTarGz & ExtractLocalTarGzToRemote
	tarPath := filepath.Join(t.TempDir(), "srv-backup.tar.gz")
	packedFiles, _, err := vfsops.PackRemoteToTarGz(ctx, remote, "/srv", tarPath)
	if err != nil || packedFiles != 2 {
		t.Fatalf("PackRemoteToTarGz: packed=%d err=%v", packedFiles, err)
	}

	remote2 := newMemVFS()
	_ = remote2.MkdirAll(ctx, "/restore", 0o755)
	extracted, _, err := vfsops.ExtractLocalTarGzToRemote(ctx, tarPath, remote2, "/restore")
	if err != nil || extracted != 2 {
		t.Fatalf("ExtractLocalTarGzToRemote: extracted=%d err=%v", extracted, err)
	}

	// Verify Tar-Slip ("../../etc/passwd") archive is strictly rejected!
	evilTar := filepath.Join(t.TempDir(), "evil.tar.gz")
	f, _ := os.Create(evilTar)
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "../../etc/evil", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("pwn\n"))
	_ = tw.Close()
	_ = gw.Close()
	_ = f.Close()

	if _, _, err := vfsops.ExtractLocalTarGzToRemote(ctx, evilTar, remote2, "/restore"); err == nil {
		t.Fatal("expected tar-slip path traversal to be rejected")
	} else if !strings.Contains(err.Error(), "traversal") && !errors.Is(err, os.ErrInvalid) {
		t.Logf("tar-slip blocked cleanly: %v", err)
	}
}
