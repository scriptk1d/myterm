// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"myterm/pkg/pve"
)

func TestPVEStudioEndToEndRealGUIAndScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	mock := pve.NewMockServer()
	defer mock.Close()

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 860)
	app.SetLanguage("zh-CN")

	waitUntil := func(cond func() bool, desc string) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// Verify PVE driver is registered for New Connection & Bookmarks
	if _, ok := app.Registry.DriverByName("pve"); !ok {
		t.Fatal("expected pve protocol driver to be registered")
	}
	desktopDrivers := DriversInFamily(app.Registry, FamilyDesktop)
	foundPVEDriver := false
	for _, d := range desktopDrivers {
		if d == "pve" {
			foundPVEDriver = true
			break
		}
	}
	if !foundPVEDriver {
		t.Fatalf("expected pve in FamilyDesktop drivers, got %v", desktopDrivers)
	}
	if got := parseShortPVEVersion("pve-manager/8.3.2/3e76eec21c4a14a7"); got != "8.3.2" {
		t.Fatalf("parseShortPVEVersion = %q, want 8.3.2", got)
	}

	host, port := mock.HostPort()
	cfg := mock.TokenConfig()
	rawURI := fmt.Sprintf("pve://%s:%s@%s:%d?fp=%s", cfg.TokenID, cfg.TokenSecret, host, port, cfg.PinnedFingerprintSHA256)

	tab := app.OpenPVEWorkbenchTab(rawURI, nil)
	if tab == nil || tab.Kind != TabKindPVE {
		t.Fatalf("expected TabKindPVE tab, got %+v", tab)
	}
	st := getPVEStudioForTab(tab)
	if st == nil {
		t.Fatal("missing PVEStudioState")
	}

	waitUntil(func() bool {
		return st.Connected.Peek() && len(st.getResources(false)) >= 6 && st.SelectedGuestConfig.Peek() != nil
	}, "PVE cluster auto-connect and initial guest selection")

	// Save current PVE connection as a Vault bookmark and verify it appears in Bookmarks
	savedBM, err := app.SavePVEStudioAsBookmark(st)
	if err != nil {
		t.Fatalf("SavePVEStudioAsBookmark: %v", err)
	}
	if !IsPVEScheme(savedBM.URI) {
		t.Fatalf("expected pve scheme in saved bookmark URI, got %q", savedBM.URI)
	}
	foundBM := false
	for _, bm := range app.Bookmarks.Peek() {
		if bm.ID == savedBM.ID {
			foundBM = true
			break
		}
	}
	if !foundBM {
		t.Fatalf("saved PVE bookmark %q missing from app.Bookmarks", savedBM.ID)
	}

	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_01_overview.png")

	// Switch to Snapshots sub-tab and verify snapshot list renders
	st.ActiveSubTab.Set("snapshots")
	tt.Advance(80 * time.Millisecond)
	if len(st.getSnapshots()) < 2 {
		t.Fatalf("expected >= 2 mock snapshots for qemu/100, got %d", len(st.getSnapshots()))
	}
	savePhase70Shot(t, tt, shotDir, "pve_02_snapshots.png")

	// Select storage resource and verify Storage volumes load
	st.SelectedKey.Set("storage/pve-node1/local")
	st.ActiveSubTab.Set("storage")
	app.LoadPVESelectionDetails(tab, st, "storage/pve-node1/local")
	waitUntil(func() bool {
		return len(st.getStorageItems()) >= 2
	}, "PVE storage content load")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_03_storage.png")

	// Verify power action: start stopped VM 101
	var vm101 pve.ClusterResource
	for _, r := range st.getResources(false) {
		if r.ID == "qemu/101" {
			vm101 = r
			break
		}
	}
	if vm101.Status != "stopped" {
		t.Fatalf("expected qemu/101 initially stopped, got %q", vm101.Status)
	}
	app.runPVEGuestPower(tab, st, vm101, pve.PowerStart)
	waitUntil(func() bool {
		for _, r := range st.getResources(false) {
			if r.ID == "qemu/101" && r.Status == "running" {
				return true
			}
		}
		return false
	}, "qemu/101 power start")

	// Open New Connection dialog on FamilyDesktop and verify PVE driver shows up cleanly
	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyDesktop)
	if app.DraftState != nil {
		app.DraftState.SelectCategory(FamilyDesktop)
		app.DraftState.SelectedDriver.Set("pve")
		app.DraftState.SelectedScheme.Set("pve")
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_04_new_conn.png")
}
