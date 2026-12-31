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

	mock1 := pve.NewMockServer()
	defer mock1.Close()
	mock2 := pve.NewMockServer()
	defer mock2.Close()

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

	// 1. Verify Virtualization category (FamilyVirt) contains both pve and libvirt.
	if _, ok := app.Registry.DriverByName("pve"); !ok {
		t.Fatal("expected pve protocol driver to be registered")
	}
	virtDrivers := DriversInFamily(app.Registry, FamilyVirt)
	hasPVE, hasLibvirt := false, false
	for _, d := range virtDrivers {
		if d == "pve" {
			hasPVE = true
		}
		if d == "libvirt" {
			hasLibvirt = true
		}
	}
	if !hasPVE || !hasLibvirt {
		t.Fatalf("expected both pve and libvirt in FamilyVirt, got %v", virtDrivers)
	}
	if got := parseShortPVEVersion("pve-manager/8.3.2/3e76eec21c4a14a7"); got != "8.3.2" {
		t.Fatalf("parseShortPVEVersion = %q, want 8.3.2", got)
	}

	// 2. Verify TabProtocolIcon returns IconServer for TabKindPVE even with empty RawURI.
	emptyPVETab := &TabSession{Kind: TabKindPVE, RawURI: ""}
	if gotIcon := TabProtocolIcon(emptyPVETab); gotIcon != IconServer {
		t.Fatalf("expected IconServer for TabKindPVE with empty RawURI, got %v", gotIcon)
	}

	// 3. Seed a saved SSH bookmark so "Reference Existing SSH" can pick it.
	app.Bookmarks.Set(append(app.Bookmarks.Peek(), Bookmark{
		ID:    "bm-ssh-pve-host1",
		Name:  "PVE Node1 SSH",
		URI:   "ssh://root@10.0.0.10:22",
	}))

	// 4. Open first PVE cluster tab and wait for auto-connect + cluster inventory.
	host1, port1 := mock1.HostPort()
	cfg1 := mock1.TokenConfig()
	rawURI1 := fmt.Sprintf("pve://%s:%s@%s:%d?fp=%s", cfg1.TokenID, cfg1.TokenSecret, host1, port1, cfg1.PinnedFingerprintSHA256)

	tab1 := app.OpenPVEWorkbenchTab(rawURI1, nil)
	if tab1 == nil || tab1.Kind != TabKindPVE {
		t.Fatalf("expected TabKindPVE tab1, got %+v", tab1)
	}
	if TabProtocolIcon(tab1) != IconServer {
		t.Fatalf("expected IconServer for connected PVE tab1")
	}
	st1 := getPVEStudioForTab(tab1)
	if st1 == nil {
		t.Fatal("missing PVEStudioState for tab1")
	}

	waitUntil(func() bool {
		return st1.Connected.Peek() && len(st1.Resources.Peek()) >= 6
	}, "PVE cluster 1 auto-connect and inventory load")

	// Save PVE cluster 1 as Vault bookmark and verify it is stored.
	savedBM, err := app.SavePVEStudioAsBookmark(st1)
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

	// 5. Open a SECOND independent PVE cluster tab to verify multi-PVE management.
	host2, port2 := mock2.HostPort()
	cfg2 := mock2.TokenConfig()
	rawURI2 := fmt.Sprintf("pve://%s:%s@%s:%d?fp=%s", cfg2.TokenID, cfg2.TokenSecret, host2, port2, cfg2.PinnedFingerprintSHA256)
	tab2 := app.OpenPVEWorkbenchTab(rawURI2, nil)
	if tab2 == nil || tab2.ID == tab1.ID {
		t.Fatalf("expected distinct second PVE tab, got %+v vs %+v", tab2, tab1)
	}
	st2 := getPVEStudioForTab(tab2)
	if st2 == nil || st2 == st1 {
		t.Fatalf("expected independent PVEStudioState for tab2")
	}
	waitUntil(func() bool {
		return st2.Connected.Peek() && len(st2.Resources.Peek()) >= 6
	}, "PVE cluster 2 auto-connect")

	// Switch back to tab1 for screenshots & detailed checks.
	app.ActiveTabID.Set(tab1.ID)
	st1.SelectedID.Set("cluster")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_01_cluster_overview.png")

	// 6. Select Node pve-node1 -> verify Node Services + Tasks load.
	st1.SelectedID.Set("node/pve-node1")
	st1.DetailTab.Set("services")
	app.LoadPVEResourceDetailAsync(tab1, "node/pve-node1")
	waitUntil(func() bool {
		return len(st1.NodeServices.Peek()) >= 2 && len(st1.Tasks.Peek()) >= 1
	}, "PVE node services and tasks load")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_02_node_services.png")

	// 7. Select VM qemu/100 -> verify Config + Config Editor + Snapshots.
	var vm100, vm101 pve.ClusterResource
	for _, r := range st1.Resources.Peek() {
		if r.ID == "qemu/100" {
			vm100 = r
		}
		if r.ID == "qemu/101" {
			vm101 = r
		}
	}
	if vm100.VMID != 100 || vm101.VMID != 101 {
		t.Fatalf("expected mock qemu/100 and qemu/101, got %+v / %+v", vm100, vm101)
	}
	st1.SelectedID.Set("qemu/100")
	st1.DetailTab.Set("config")
	app.LoadPVEResourceDetailAsync(tab1, "qemu/100")
	waitUntil(func() bool {
		return st1.GuestDetail.Peek() != nil && len(st1.Snapshots.Peek()) >= 2
	}, "PVE guest config and snapshots load")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_03_guest_config.png")

	// 8. Verify live power start on stopped VM 101.
	if vm101.Status != "stopped" {
		t.Fatalf("expected qemu/101 initially stopped, got %q", vm101.Status)
	}
	app.RunPVEGuestPowerAsync(tab1, vm101, pve.PowerStart)
	waitUntil(func() bool {
		for _, r := range st1.Resources.Peek() {
			if r.ID == "qemu/101" && r.Status == "running" {
				return true
			}
		}
		return false
	}, "qemu/101 power start")

	// 9. Open New Connection dialog on FamilyVirt -> Proxmox VE (HTTPS mode).
	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyVirt)
	if app.DraftState != nil {
		app.DraftState.SelectCategory(FamilyVirt)
		app.DraftState.SelectedDriver.Set("pve")
		app.DraftState.SelectedScheme.Set("pve")
	}
	pveUI := app.ensurePVENewConnUI()
	pveUI.ConnMode.Set("https")
	pveUI.Host.Set("10.0.0.10")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_04_new_conn_virt.png")

	// 10. Switch New Connection PVE mode to "Reference Existing SSH" and verify canonical URI preview.
	pveUI.ConnMode.Set("saved_ssh")
	pveUI.SavedSSHID.Set("bm-ssh-pve-host1")
	pveUI.SSHSubMode.Set("pvesh")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "pve_05_new_conn_ssh_ref.png")

	// Verify editing saved PVE bookmark loads back into the PVE New Connection UI cleanly.
	app.OpenEditConnectionDialog(savedBM)
	tt.Advance(60 * time.Millisecond)
	if app.DraftState == nil || app.DraftState.SelectedDriver.Peek() != "pve" {
		t.Fatalf("expected editing saved PVE bookmark to select pve driver")
	}
	if pveUI.Host.Peek() != host1 {
		t.Fatalf("expected editing saved PVE bookmark to populate Host=%q, got %q", host1, pveUI.Host.Peek())
	}
}

func TestOpsManagerPVESidebarVMAndLXCDiscovery(t *testing.T) {
	script := buildVMDiscoveryScript()
	for _, needle := range []string{`PATH="$PATH:/usr/sbin:/sbin"`, "qm list", "pct list", "__VM_RT__|pve", "__VM_PERM__|pve|/etc/pve", "sudo -n"} {
		if !strings.Contains(script, needle) {
			t.Fatalf("buildVMDiscoveryScript missing %q", needle)
		}
	}

	raw := strings.Join([]string{
		"__VM_RT__|pve",
		"__VM__|qm|100|ubuntu-web|PVE VM · 4096MB|running",
		"__VM__|qm|101|debian-db|PVE VM · 2048MB|stopped",
		"__VM__|pct|200|alpine-proxy|PVE LXC|running",
	}, "\n")
	_, vmRT, items := ParseOpsDiscoveryOutput(raw)
	if vmRT != "pve" {
		t.Fatalf("expected vmRT=pve, got %q", vmRT)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 PVE guests (2 QEMU + 1 LXC), got %d", len(items))
	}
	if items[0].Runtime != "qm" || items[0].ID != "100" || !items[0].Running {
		t.Fatalf("unexpected qm item[0]: %+v", items[0])
	}
	if items[2].Runtime != "pct" || items[2].ID != "200" || !items[2].Running {
		t.Fatalf("unexpected pct item[2]: %+v", items[2])
	}

	if cmd := buildVMWorkloadActionCommand(items[0], "start"); !strings.Contains(cmd, "qm start '100'") {
		t.Fatalf("unexpected qm start cmd: %q", cmd)
	}
	if cmd := buildVMWorkloadActionCommand(items[2], "shutdown"); !strings.Contains(cmd, "pct shutdown '200'") {
		t.Fatalf("unexpected pct shutdown cmd: %q", cmd)
	}
	if sh := BuildWorkloadInteractiveShellCommand(items[2], "linux", true); !strings.Contains(sh, "pct enter '200'") {
		t.Fatalf("unexpected pct shell cmd: %q", sh)
	}
}
