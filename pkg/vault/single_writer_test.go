// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestSingleWriterUpdateMyDeskPreservesSiblingSectionsAndSanitizesToken(t *testing.T) {
	dir := t.TempDir()
	vp := filepath.Join(dir, "vault.json")

	initial := Payload{
		Language:  "en",
		ThemeName: "Dracula",
		Bookmarks: []StoredBookmark{
			{ID: "bm-1", Name: "Prod", URI: "ssh://root@10.0.0.10:22"},
		},
		MyDesk: &StoredMyDeskConfig{
			DeviceID:            "123-456-789",
			AccessPassword:      "secret-pw-1",
			RelayToken:          "relay-tok-1",
			WaylandRestoreToken: "portal-restore-tok-abc",
		},
	}
	if err := SaveWithOptions(vp, "master-key-99", 10_000, initial); err != nil {
		t.Fatalf("SaveWithOptions: %v", err)
	}

	// Encrypted load without password or keychain entry must fail closed with ErrPasswordRequired.
	if _, enc, err := LoadMyDeskSection(vp, ""); !enc || !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("expected encrypted ErrPasswordRequired, got enc=%v err=%v", enc, err)
	}

	// Update MyDesk section with valid master password and verify bookmarks/theme remain untouched.
	allowView := true
	updated, err := UpdateMyDeskSection(vp, "master-key-99", func(cur *StoredMyDeskConfig) error {
		cur.AllowViewOnlyDowngrade = &allowView
		cur.WaylandRestoreToken = "portal-restore-tok-rotated"
		cur.TargetFPS = 45
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateMyDeskSection: %v", err)
	}
	if updated.WaylandRestoreToken != "portal-restore-tok-rotated" || updated.TargetFPS != 45 {
		t.Fatalf("unexpected updated section: %+v", updated)
	}

	loaded, enc, err := Load(vp, "master-key-99")
	if err != nil || !enc {
		t.Fatalf("Load after UpdateMyDeskSection: enc=%v err=%v", enc, err)
	}
	if len(loaded.Bookmarks) != 1 || loaded.Bookmarks[0].ID != "bm-1" || loaded.ThemeName != "Dracula" {
		t.Fatalf("sibling sections lost after UpdateMyDeskSection: %+v", loaded)
	}
	if loaded.MyDesk == nil || loaded.MyDesk.AllowViewOnlyDowngrade == nil || !*loaded.MyDesk.AllowViewOnlyDowngrade {
		t.Fatalf("MyDesk section not persisted: %+v", loaded.MyDesk)
	}

	// Verify SanitizePayloadForShare strips AccessPassword, RelayToken, and WaylandRestoreToken.
	san := SanitizePayloadForShare(loaded)
	if san.MyDesk == nil {
		t.Fatal("expected sanitized MyDesk section to remain non-nil")
	}
	if san.MyDesk.AccessPassword != "" || san.MyDesk.RelayToken != "" || san.MyDesk.WaylandRestoreToken != "" {
		t.Fatalf("expected all MyDesk tokens scrubbed in sanitized export, got %+v", san.MyDesk)
	}
}

func TestSingleWriterConcurrentGoroutinesAndLockContention(t *testing.T) {
	dir := t.TempDir()
	vp := filepath.Join(dir, "concurrent_vault.json")

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := UpdateMyDeskSection(vp, "", func(cur *StoredMyDeskConfig) error {
				cur.RelayServers = append(cur.RelayServers, StoredMyDeskRelayServer{
					ID:   "r-" + strconv.Itoa(idx),
					Name: "Relay " + strconv.Itoa(idx),
					Addr: "127.0.0.1:21118",
				})
				cur.TargetFPS = 60
				return nil
			})
			if err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent UpdateMyDeskSection failed: %v", err)
	}

	sec, enc, err := LoadMyDeskSection(vp, "")
	if err != nil || enc {
		t.Fatalf("LoadMyDeskSection: enc=%v err=%v", enc, err)
	}
	if len(sec.RelayServers) != workers {
		t.Fatalf("lost concurrent updates: got %d relay servers, want %d", len(sec.RelayServers), workers)
	}

	// Reject symlink lockfile abuse.
	symDir := t.TempDir()
	symVault := filepath.Join(symDir, "sym_vault.json")
	targetDummy := filepath.Join(symDir, "target_dummy")
	_ = os.WriteFile(targetDummy, []byte("x"), 0o600)
	if sErr := os.Symlink(targetDummy, symVault+".lock"); sErr == nil {
		if err := WithVaultFileLock(symVault, 200*time.Millisecond, func() error { return nil }); err == nil {
			t.Fatal("expected symlink lockfile to be rejected")
		}
	}
}
