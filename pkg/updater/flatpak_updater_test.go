// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"context"
	"errors"
	"testing"

	"myterm/pkg/flatpak"
)

func TestDetectRuntimeEnvironmentFlatpakAndApplyGuard(t *testing.T) {
	envByID := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/app/bin/myterm",
		FlatpakID:      flatpak.DefaultAppID,
	})
	if envByID.Method != InstallFlatpak || envByID.Ambiguous || envByID.DirWritable {
		t.Fatalf("expected unambiguous read-only InstallFlatpak, got %+v", envByID)
	}
	if envByID.FlatpakID != flatpak.DefaultAppID {
		t.Fatalf("expected FlatpakID=%q, got %q", flatpak.DefaultAppID, envByID.FlatpakID)
	}

	envByInfo := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "arm64",
		ExecutablePath: "/app/bin/myterm",
		FileExistsFn: func(p string) bool {
			return p == flatpak.FlatpakInfoPath
		},
	})
	if envByInfo.Method != InstallFlatpak {
		t.Fatalf("expected InstallFlatpak via /.flatpak-info, got %+v", envByInfo)
	}

	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		Env: envByID,
	}, ApplyOptions{}); !errors.Is(err, ErrFlatpakManagedUpdate) {
		t.Fatalf("expected ErrFlatpakManagedUpdate, got %v", err)
	}

	// Verify .flatpak bundles are excluded from non-Flatpak self-updater candidates.
	best, cands, _ := MatchAssetsForEnvironment(
		[]ReleaseAsset{
			{Name: "myterm-2.3.6-linux-x86_64.flatpak", DownloadURL: "https://example.com/a.flatpak"},
			{Name: "myterm-2.3.6-linux-amd64.deb", DownloadURL: "https://example.com/a.deb"},
		},
		RuntimeEnv{GOOS: "linux", GOARCH: "amd64", Method: InstallDEB},
	)
	if best == nil || best.Format != FormatDEB || len(cands) != 1 {
		t.Fatalf("expected only .deb candidate when .flatpak is present, got best=%+v cands=%+v", best, cands)
	}
}
