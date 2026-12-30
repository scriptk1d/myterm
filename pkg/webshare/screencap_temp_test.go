// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
package webshare

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestCreatePrivateCaptureTempFile(t *testing.T) {
	const count = 16
	paths := make([]string, count)
	cleanups := make([]func(), count)
	errs := make([]error, count)

	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p, cleanup, err := createPrivateCaptureTempFile("capture.png")
			paths[idx] = p
			cleanups[idx] = cleanup
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	seenDirs := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed: %v", i, errs[i])
		}
		dir := filepath.Dir(paths[i])
		if _, dup := seenDirs[dir]; dup {
			t.Fatalf("concurrent calls returned duplicate temp dir %q", dir)
		}
		seenDirs[dir] = struct{}{}

		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat temp dir %q: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("temp path %q is not a directory", dir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Fatalf("temp dir %q mode = %#o, want 0700", dir, info.Mode().Perm())
		}
		if err := os.WriteFile(paths[i], []byte("test"), 0o600); err != nil {
			t.Fatalf("write temp file %q: %v", paths[i], err)
		}
		cleanups[i]()
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("cleanup did not remove temp dir %q (err=%v)", dir, err)
		}
	}
}
