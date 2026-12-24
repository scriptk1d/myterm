package xferqueue_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/xferqueue"
)

type memVFS struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
}

func newMemVFS() *memVFS {
	return &memVFS{
		files: make(map[string][]byte),
		dirs:  map[string]bool{"/": true},
	}
}

func (m *memVFS) ID() string                                                      { return "mem-vfs" }
func (m *memVFS) Protocol() string                                                { return "sftp" }
func (m *memVFS) URI() string                                                     { return "sftp://mem" }
func (m *memVFS) State() protocol.SessionState                                    { return protocol.StateConnected }
func (m *memVFS) Stats() protocol.SessionStats                                    { return protocol.SessionStats{} }
func (m *memVFS) OnStateChange(func(protocol.SessionState, error)) func()         { return func() {} }
func (m *memVFS) Tap(func(protocol.Frame)) func()                                 { return func() {} }
func (m *memVFS) Close() error                                                    { return nil }
func (m *memVFS) Pwd(context.Context) (string, error)                             { return "/", nil }
func (m *memVFS) Rename(_ context.Context, o, n string) error                     { m.mu.Lock(); defer m.mu.Unlock(); m.files[n] = m.files[o]; delete(m.files, o); return nil }
func (m *memVFS) Remove(_ context.Context, p string, _ bool) error                { m.mu.Lock(); defer m.mu.Unlock(); delete(m.files, p); return nil }
func (m *memVFS) Chmod(context.Context, string, fs.FileMode) error                { return nil }
func (m *memVFS) MkdirAll(_ context.Context, p string, _ fs.FileMode) error       { m.mu.Lock(); defer m.mu.Unlock(); m.dirs[p] = true; return nil }

func (m *memVFS) Stat(_ context.Context, p string) (protocol.FileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirs[p] {
		return protocol.FileEntry{Name: path.Base(p), Path: p, IsDir: true}, nil
	}
	b, ok := m.files[p]
	if !ok {
		return protocol.FileEntry{}, os.ErrNotExist
	}
	return protocol.FileEntry{Name: path.Base(p), Path: p, Size: int64(len(b))}, nil
}

func (m *memVFS) ReadDir(_ context.Context, dir string) ([]protocol.FileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []protocol.FileEntry
	for k, b := range m.files {
		if path.Dir(k) == dir {
			out = append(out, protocol.FileEntry{Name: path.Base(k), Path: k, Size: int64(len(b))})
		}
	}
	return out, nil
}

func (m *memVFS) OpenReader(_ context.Context, p string, offset int64) (io.ReadCloser, error) {
	m.mu.Lock()
	b, ok := m.files[p]
	m.mu.Unlock()
	if !ok {
		return nil, os.ErrNotExist
	}
	if offset > int64(len(b)) {
		offset = int64(len(b))
	}
	cp := append([]byte(nil), b[offset:]...)
	return io.NopCloser(bytes.NewReader(cp)), nil
}

type memWriter struct {
	vfs    *memVFS
	path   string
	append bool
	buf    bytes.Buffer
}

func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memWriter) Close() error {
	w.vfs.mu.Lock()
	defer w.vfs.mu.Unlock()
	if w.append {
		w.vfs.files[w.path] = append(w.vfs.files[w.path], w.buf.Bytes()...)
	} else {
		w.vfs.files[w.path] = append([]byte(nil), w.buf.Bytes()...)
	}
	return nil
}

func (m *memVFS) OpenWriter(_ context.Context, p string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	return &memWriter{vfs: m, path: p, append: opts.Append}, nil
}

func TestTransferQueueBreakpointResumeAndExternalEditorAutoSync(t *testing.T) {
	vfs := newMemVFS()
	fullPayload := []byte("0123456789-RESUMABLE-LARGE-REMOTE-ARTIFACT-PAYLOAD-ABCDEF")
	vfs.files["/srv/release.bin"] = fullPayload
	vfs.files["/etc/nginx.conf"] = []byte("worker_processes 2;\n")

	mgr := xferqueue.NewManager(2, nil)
	defer mgr.Close()

	// 1. Pre-seed partial `.mytermpart` file (first 15 bytes) and verify EnqueueDownload resumes from offset 15!
	tmpDir := t.TempDir()
	dstFile := filepath.Join(tmpDir, "release.bin")
	if err := os.WriteFile(dstFile+".mytermpart", fullPayload[:15], 0644); err != nil {
		t.Fatal(err)
	}

	ids, err := mgr.EnqueueDownload(vfs, "prod-sftp", "/srv/release.bin", dstFile, true)
	if err != nil || len(ids) != 1 {
		t.Fatalf("EnqueueDownload: ids=%v err=%v", ids, err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snaps := mgr.Snapshots()
		if len(snaps) == 1 && snaps[0].State == xferqueue.StateCompleted {
			if snaps[0].ResumedFrom != 15 {
				t.Fatalf("expected ResumedFrom=15, got %d", snaps[0].ResumedFrom)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(got, fullPayload) {
		t.Fatalf("resumed file content mismatch: err=%v got=%q", err, string(got))
	}

	// 2. Test External Editor Watcher auto-uploading on local disk save!
	syncedCh := make(chan int, 1)
	localEditPath, err := mgr.StartExternalEdit(context.Background(), vfs, "prod-sftp", "/etc/nginx.conf", func(rp string, n int, sErr error) {
		if rp == "/etc/nginx.conf" && sErr == nil {
			select {
			case syncedCh <- n:
			default:
			}
		}
	})
	if err != nil {
		t.Fatalf("StartExternalEdit: %v", err)
	}
	updatedConf := []byte("worker_processes auto;\nworker_connections 4096;\n")
	if err := os.WriteFile(localEditPath, updatedConf, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-syncedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for external editor file modification to auto-upload to VFS")
	}

	vfs.mu.Lock()
	remoteNow := append([]byte(nil), vfs.files["/etc/nginx.conf"]...)
	vfs.mu.Unlock()
	if !bytes.Equal(remoteNow, updatedConf) {
		t.Fatalf("remote /etc/nginx.conf was not updated: got %q", string(remoteNow))
	}
}
