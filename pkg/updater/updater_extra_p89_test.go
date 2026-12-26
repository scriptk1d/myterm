// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdaterExtraBranchesP89(t *testing.T) {
	// 1. copyFileWithMode round-trip and missing-source error branch.
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	if err := os.WriteFile(src, []byte("updater-copy-ok"), 0o755); err != nil {
		t.Fatalf("write src: %v", err)
	}
	if err := copyFileWithMode(src, dst, 0o755); err != nil {
		t.Fatalf("copyFileWithMode: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "updater-copy-ok" {
		t.Fatalf("dst mismatch: %q err=%v", got, err)
	}
	if err := copyFileWithMode(filepath.Join(dir, "missing"), dst, 0o600); err == nil {
		t.Fatalf("expected error on missing source file")
	}

	// 2. atomicReplaceExecutable round-trip.
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}
	replacement := filepath.Join(dir, "new.bin")
	if err := os.WriteFile(replacement, []byte("new-binary"), 0o755); err != nil {
		t.Fatalf("write replacement: %v", err)
	}
	if err := atomicReplaceExecutable(replacement, target); err != nil {
		t.Fatalf("atomicReplaceExecutable: %v", err)
	}
	replaced, err := os.ReadFile(target)
	if err != nil || string(replaced) != "new-binary" {
		t.Fatalf("target not replaced: %q err=%v", replaced, err)
	}

	// 3. HasInstalledBinaryChangedSinceStartup smoke check.
	_, _ = HasInstalledBinaryChangedSinceStartup()

	// 4. assetMatchesArch coverage across common arch strings.
	for _, tc := range []struct {
		name string
		goos string
		arch string
		want bool
	}{
		{"myterm-linux-amd64.tar.gz", "linux", "amd64", true},
		{"myterm-linux-x86_64.tar.gz", "linux", "amd64", true},
		{"myterm-linux-arm64.tar.gz", "linux", "arm64", true},
		{"myterm-linux-aarch64.tar.gz", "linux", "arm64", true},
		{"myterm-linux-arm64.tar.gz", "linux", "amd64", false},
		{"myterm-darwin-universal.zip", "darwin", "arm64", true},
		{"myterm-windows-386.zip", "windows", "386", true},
		{"myterm-linux-riscv64.tar.gz", "linux", "riscv64", true},
		{"myterm-linux-loong64.tar.gz", "linux", "loong64", true},
	} {
		if got, _ := assetMatchesArch(tc.name, tc.goos, tc.arch); got != tc.want {
			t.Fatalf("assetMatchesArch(%q, %q, %q) = %v, want %v", tc.name, tc.goos, tc.arch, got, tc.want)
		}
	}

	// 5. decodeReleasePayloads error/empty cases.
	if _, err := decodeReleasePayloads([]byte("not-json")); err == nil {
		t.Fatalf("expected error on invalid JSON")
	}
	if rels, err := decodeReleasePayloads([]byte("[]")); err != nil || len(rels) != 0 {
		t.Fatalf("expected empty releases list, got len=%d err=%v", len(rels), err)
	}

	// 6. CleanupStaleUpdateArtifacts smoke check.
	CleanupStaleUpdateArtifacts()
}
