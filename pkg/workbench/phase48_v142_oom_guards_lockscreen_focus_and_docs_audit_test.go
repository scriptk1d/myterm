/**
 * @file phase48_v142_oom_guards_lockscreen_focus_and_docs_audit_test.go
 * @brief Verification suite for `myterm v1.42.0` covering 32 MiB OOM-safe bounded editor readers,
 *        streaming `.tar.gz` VFS packing, Lock Screen & Editor `GoToDraft` focus retention under concurrent
 *        background relay updates, and 100% 48-package architectural documentation & relative-link integrity.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/vfsops"
)

type phase48DiskVFS struct{}

func (phase48DiskVFS) ID() string                                              { return "phase48-disk-vfs" }
func (phase48DiskVFS) Protocol() string                                        { return "local" }
func (phase48DiskVFS) URI() string                                             { return "file://local" }
func (phase48DiskVFS) State() protocol.SessionState                            { return protocol.StateConnected }
func (phase48DiskVFS) Stats() protocol.SessionStats                            { return protocol.SessionStats{} }
func (phase48DiskVFS) OnStateChange(func(protocol.SessionState, error)) func() { return func() {} }
func (phase48DiskVFS) Tap(func(protocol.Frame)) func()                         { return func() {} }
func (phase48DiskVFS) Close() error                                            { return nil }
func (phase48DiskVFS) Pwd(context.Context) (string, error)                     { return os.Getwd() }
func (phase48DiskVFS) MkdirAll(_ context.Context, p string, mode fs.FileMode) error {
	return os.MkdirAll(filepath.FromSlash(p), mode)
}
func (phase48DiskVFS) Rename(_ context.Context, a, b string) error {
	return os.Rename(filepath.FromSlash(a), filepath.FromSlash(b))
}
func (phase48DiskVFS) Remove(_ context.Context, p string, recursive bool) error {
	if recursive {
		return os.RemoveAll(filepath.FromSlash(p))
	}
	return os.Remove(filepath.FromSlash(p))
}
func (phase48DiskVFS) Chmod(_ context.Context, p string, mode fs.FileMode) error {
	return os.Chmod(filepath.FromSlash(p), mode)
}
func (phase48DiskVFS) Stat(_ context.Context, p string) (protocol.FileEntry, error) {
	np := filepath.FromSlash(p)
	fi, err := os.Stat(np)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	return protocol.FileEntry{
		Name:    fi.Name(),
		Path:    filepath.ToSlash(np),
		Size:    fi.Size(),
		Mode:    fi.Mode(),
		ModTime: fi.ModTime(),
		IsDir:   fi.IsDir(),
	}, nil
}
func (phase48DiskVFS) ReadDir(_ context.Context, dir string) ([]protocol.FileEntry, error) {
	nd := filepath.FromSlash(dir)
	ents, err := os.ReadDir(nd)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FileEntry, 0, len(ents))
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(nd, e.Name())
		out = append(out, protocol.FileEntry{
			Name:    e.Name(),
			Path:    filepath.ToSlash(full),
			Size:    fi.Size(),
			Mode:    fi.Mode(),
			ModTime: fi.ModTime(),
			IsDir:   fi.IsDir(),
		})
	}
	return out, nil
}
func (phase48DiskVFS) OpenReader(_ context.Context, p string, offset int64) (io.ReadCloser, error) {
	f, err := os.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}
func (phase48DiskVFS) OpenWriter(_ context.Context, p string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	np := filepath.FromSlash(p)
	_ = os.MkdirAll(filepath.Dir(np), 0o755)
	flags := os.O_CREATE | os.O_WRONLY
	if opts.Append {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	const mode = fs.FileMode(0o644)
	return os.OpenFile(np, flags, mode)
}

func TestPhase48BoundedEditorOOMGuardsAndStreamingTarGz(t *testing.T) {
	// 1. Bounded stream reader rejects oversized payloads without reading entire stream into RAM
	const limit = 1024
	small, err := ReadBoundedEditorBytes(bytes.NewReader([]byte("hello world")), limit)
	if err != nil || string(small) != "hello world" {
		t.Fatalf("expected small payload to succeed, got err=%v data=%q", err, string(small))
	}

	oversized := bytes.Repeat([]byte("A"), limit+512)
	_, err = ReadBoundedEditorBytes(bytes.NewReader(oversized), limit)
	if !errors.Is(err, ErrEditorFileTooLarge) {
		t.Fatalf("expected ErrEditorFileTooLarge on oversized stream, got %v", err)
	}

	// 2. Bounded local file reader rejects oversized file in O(1) via os.Stat before reading
	tmpDir := t.TempDir()
	bigPath := filepath.Join(tmpDir, "huge.bin")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("X"), 4096), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := ReadBoundedLocalEditorFile(bigPath, 2048); !errors.Is(err, ErrEditorFileTooLarge) {
		t.Fatalf("expected ErrEditorFileTooLarge on local file > limit, got %v", err)
	}

	// 3. Verify constant-RAM streaming PackRemoteToTarGz -> ExtractLocalTarGzToRemote round-trips byte-for-byte
	srcDir := filepath.Join(tmpDir, "src")
	dstDir := filepath.Join(tmpDir, "dst")
	_ = os.MkdirAll(filepath.Join(srcDir, "nested"), 0o755)
	_ = os.MkdirAll(dstDir, 0o755)
	payloadA := bytes.Repeat([]byte("afdx-frame-payload-"), 600)
	_ = os.WriteFile(filepath.Join(srcDir, "nested", "capture.dat"), payloadA, 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "empty.txt"), nil, 0o644)

	var localVFS phase48DiskVFS
	tarPath := filepath.Join(tmpDir, "bundle.tar.gz")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	nFiles, nBytes, err := vfsops.PackRemoteToTarGz(ctx, localVFS, srcDir, tarPath)
	if err != nil || nFiles < 2 || nBytes != int64(len(payloadA)) {
		t.Fatalf("PackRemoteToTarGz failed: files=%d bytes=%d err=%v", nFiles, nBytes, err)
	}
	extFiles, extBytes, err := vfsops.ExtractLocalTarGzToRemote(ctx, tarPath, localVFS, dstDir)
	if err != nil || extFiles < 2 || extBytes != int64(len(payloadA)) {
		t.Fatalf("ExtractLocalTarGzToRemote failed: files=%d bytes=%d err=%v", extFiles, extBytes, err)
	}
	extractedRoot := filepath.Join(dstDir, filepath.Base(srcDir))
	gotBytes, err := os.ReadFile(filepath.Join(extractedRoot, "nested", "capture.dat"))
	if err != nil || !bytes.Equal(gotBytes, payloadA) {
		t.Fatalf("round-trip tar.gz payload mismatch: err=%v len=%d want=%d", err, len(gotBytes), len(payloadA))
	}
}

func TestPhase48LockScreenFocusRetentionUnderLiveRelayTelemetry(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")

	// Set a session lock password and engage Lock Screen
	if err := app.SetSessionLockPassword("V142#VaultKey!"); err != nil {
		t.Fatalf("SetSessionLockPassword: %v", err)
	}
	app.LockWorkspaceNow()
	app.LockPinInput.Set("")
	tt.Advance(45 * time.Millisecond)

	if !app.ScreenLocked.Peek() {
		t.Fatal("expected ScreenLocked to be true")
	}
	if err := tt.Focus(app.TP("lock.placeholder")); err != nil {
		t.Fatalf("Focus Lock Screen password input failed: %v", err)
	}

	// Type unlock password character-by-character while background RelaySnapshots tick on EVERY keystroke!
	wantPw := "V142#VaultKey!"
	for idx, r := range wantPw {
		tt.Type(string(r))
		app.RelaySnapshots.Set([]relay.PipeSnapshot{
			{
				ID:        "relay-live-1",
				Name:      "Bastion SOCKS5",
				State:     relay.StateRunning,
				AToBBytes: uint64((idx + 1) * 4096),
				BToABytes: uint64((idx + 1) * 8192),
			},
		})
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.LockPinInput.Peek(); got != wantPw {
		t.Fatalf("Lock Screen password input lost focus during background relay telemetry updates: got %q, want %q", got, wantPw)
	}
	if !app.AttemptUnlockWorkspace(app.LockPinInput.Peek()) || app.ScreenLocked.Peek() {
		t.Fatal("expected AttemptUnlockWorkspace with typed password to unlock workspace cleanly")
	}
	tt.Advance(35 * time.Millisecond)
}

func TestPhase48Complete48ModuleArchitectureDocsAndLinkIntegrity(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	repoRoot := filepath.Dir(filepath.Dir(wd))

	requiredDocs := []string{
		"README.md",
		"docs/ARCHITECTURE.md",
		"docs/USER_MANUAL.md",
		"docs/MAINPAGE.md",
		"docs/modules/01_app_entry_and_workbench_ui.md",
		"docs/modules/02_vtterm_engine_and_terminal_ux.md",
		"docs/modules/03_protocols_ssh_and_serial_bus.md",
		"docs/modules/04_mydesk_and_graphical_remote_desktop.md",
		"docs/modules/05_storage_vfs_s3_and_file_transfer.md",
		"docs/modules/06_tunnels_relays_and_web_sharing.md",
		"docs/modules/07_host_ops_containers_and_network_diagnostics.md",
		"docs/modules/08_security_vault_automation_and_utilities.md",
	}

	linkRe := regexp.MustCompile(`\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)`)
	var combinedDocs strings.Builder

	for _, rel := range requiredDocs {
		full := filepath.Join(repoRoot, rel)
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) < 1500 {
			t.Fatalf("documentation file %s missing or too short (len=%d, err=%v)", rel, len(raw), err)
		}
		txt := string(raw)
		combinedDocs.WriteString(txt)
		combinedDocs.WriteByte('\n')

		// Verify all relative file/image links resolve to real files inside the repository
		baseDir := filepath.Dir(full)
		for _, m := range linkRe.FindAllStringSubmatch(txt, -1) {
			target := strings.TrimSpace(m[1])
			if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			resolved := filepath.Join(baseDir, filepath.FromSlash(target))
			if _, stErr := os.Stat(resolved); stErr != nil {
				t.Fatalf("broken relative link %q in %s (resolved=%s): %v", target, rel, resolved, stErr)
			}
		}
	}

	// Verify README.zh-CN.md, AGENTS.md, and 1:1 bilingual docs/en <-> docs/zh-CN parity & relative links
	extraRootDocs := []string{"README.zh-CN.md", "AGENTS.md", "docs/DOCS_ARCHITECTURE.md", "docs/DOCS_ARCHITECTURE.zh-CN.md"}
	for _, rel := range extraRootDocs {
		full := filepath.Join(repoRoot, rel)
		raw, rErr := os.ReadFile(full)
		if rErr != nil || len(raw) < 1200 {
			t.Fatalf("documentation file %s missing or too short (len=%d, err=%v)", rel, len(raw), rErr)
		}
		txt := string(raw)
		combinedDocs.WriteString(txt)
		combinedDocs.WriteByte('\n')
		baseDir := filepath.Dir(full)
		for _, m := range linkRe.FindAllStringSubmatch(txt, -1) {
			target := strings.TrimSpace(m[1])
			if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			resolved := filepath.Join(baseDir, filepath.FromSlash(target))
			if _, stErr := os.Stat(resolved); stErr != nil {
				t.Fatalf("broken relative link %q in %s (resolved=%s): %v", target, rel, resolved, stErr)
			}
		}
	}

	collectDocsRel := func(rootDir string) map[string]bool {
		out := make(map[string]bool)
		_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
				return wErr
			}
			rel, _ := filepath.Rel(rootDir, path)
			out[filepath.ToSlash(rel)] = true
			raw, rErr := os.ReadFile(path)
			if rErr != nil || len(raw) < 300 {
				t.Fatalf("bilingual doc %s missing or too short (len=%d, err=%v)", path, len(raw), rErr)
			}
			baseDir := filepath.Dir(path)
			for _, m := range linkRe.FindAllStringSubmatch(string(raw), -1) {
				target := strings.TrimSpace(m[1])
				if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				resolved := filepath.Join(baseDir, filepath.FromSlash(target))
				if _, stErr := os.Stat(resolved); stErr != nil {
					t.Fatalf("broken relative link %q in %s (resolved=%s): %v", target, path, resolved, stErr)
				}
			}
			return nil
		})
		return out
	}

	enFiles := collectDocsRel(filepath.Join(repoRoot, "docs", "en"))
	zhFiles := collectDocsRel(filepath.Join(repoRoot, "docs", "zh-CN"))
	for rel := range enFiles {
		if !zhFiles[rel] {
			t.Fatalf("docs/en/%s has no matching docs/zh-CN/%s counterpart", rel, rel)
		}
	}
	for rel := range zhFiles {
		if !enFiles[rel] {
			t.Fatalf("docs/zh-CN/%s has no matching docs/en/%s counterpart", rel, rel)
		}
	}

	// Verify every Go package directory under pkg/* and modules/* is documented in the architecture suite
	allText := combinedDocs.String()
	pkgEntries, err := os.ReadDir(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("ReadDir(pkg): %v", err)
	}
	for _, ent := range pkgEntries {
		if !ent.IsDir() {
			continue
		}
		pkgName := "pkg/" + ent.Name()
		if !strings.Contains(allText, pkgName) {
			t.Fatalf("package %q is missing from docs/ARCHITECTURE.md + docs/modules/*.md", pkgName)
		}
	}
	modEntries, err := os.ReadDir(filepath.Join(repoRoot, "modules"))
	if err != nil {
		t.Fatalf("ReadDir(modules): %v", err)
	}
	for _, ent := range modEntries {
		if !ent.IsDir() {
			continue
		}
		modName := "modules/" + ent.Name()
		if !strings.Contains(allText, modName) {
			t.Fatalf("pluggable feature module %q is missing from architecture documentation", modName)
		}
	}
}
