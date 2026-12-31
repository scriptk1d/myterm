// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"crypto/tls"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/vmware/govmomi/simulator"
)

func TestVSphereStudioEndToEndGUIWithVCSim(t *testing.T) {
	// 1. Start an authentic in-process VMware vCenter Server simulator (vcsim).
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatalf("vcsim model.Create: %v", err)
	}
	defer model.Remove()
	model.Service.TLS = new(tls.Config)
	srv := model.Service.NewServer()
	defer srv.Close()

	// 2. Boot real myterm workbench GUI in Simplified Chinese.
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	shotDir := "/tmp/vsphere_gui_shots"
	_ = os.MkdirAll(shotDir, 0o755)
	tt.Advance(60 * time.Millisecond)

	// Verify TabProtocolIcon returns IconServer for TabKindVSphere even with empty RawURI.
	if got := TabProtocolIcon(&TabSession{Kind: TabKindVSphere, RawURI: ""}); got != IconServer {
		t.Fatalf("expected IconServer for TabKindVSphere, got %v", got)
	}

	// 3. Open New Connection -> Virtualization -> vSphere and capture screenshot.
	app.OpenNewVSphereConnectionDialog()
	uiSt := app.ensureVSphereNewConnUI()
	uiSt.Host.Set(srv.URL.Hostname())
	uiSt.Port.Set(srv.URL.Port())
	uiSt.Username.Set("user")
	uiSt.Password.Set("pass")
	uiSt.Insecure.Set(true)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "01_new_conn_vsphere.png")
	app.NewConnOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// 4. Open TabKindVSphere against live vcsim and wait for inventory load.
	rawURI := fmt.Sprintf("vsphere://user:pass@%s:%s?insecure=1", srv.URL.Hostname(), srv.URL.Port())
	tab := app.OpenVSphereWorkbenchTab(rawURI)
	if tab == nil || tab.Kind != TabKindVSphere {
		t.Fatalf("expected TabKindVSphere tab, got %+v", tab)
	}
	st := getVSphereStudioForTab(tab)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(80 * time.Millisecond)
		if st.Connected.Peek() && len(st.Inventory.Peek().VMs) > 0 {
			break
		}
	}
	if !st.Connected.Peek() {
		t.Fatalf("vSphere tab failed to connect to vcsim: err=%q", st.ErrorText.Peek())
	}
	inv := st.Inventory.Peek()
	if len(inv.Hosts) == 0 || len(inv.VMs) == 0 {
		t.Fatalf("expected non-empty vcsim inventory, got hosts=%d vms=%d", len(inv.Hosts), len(inv.VMs))
	}

	// Capture Datacenter Overview 4-KPI dashboard.
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "02_vsphere_overview.png")

	// 5. Select first ESXi Host and capture Host Detail view.
	st.SelectedKind.Set("host")
	st.SelectedRef.Set(inv.Hosts[0].RefID)
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "03_vsphere_host_detail.png")

	// 6. Select first VM, capture Summary view, then switch to Snapshots and create a live snapshot.
	vm := inv.VMs[0]
	st.SelectedKind.Set("vm")
	st.SelectedRef.Set(vm.RefID)
	st.EditVCPU.Set(fmt.Sprintf("%d", vm.NumCPU))
	st.EditMemMB.Set(fmt.Sprintf("%d", vm.MemoryMB))
	st.EditNotes.Set(vm.Annotation)
	st.CloneName.Set(vm.Name + "-clone")
	st.DetailTab.Set("summary")
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "04_vsphere_vm_summary.png")

	st.DetailTab.Set("snapshots")
	st.SnapName.Set("gui-release-checkpoint")
	st.SnapDesc.Set("Created from myterm vSphere Manager")
	app.createVSphereSnapshotAsync(tab, vm.RefID)
	snapDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(snapDeadline) {
		tt.Advance(80 * time.Millisecond)
		if len(*st.Snapshots.Peek()) > 0 {
			break
		}
	}
	if len(*st.Snapshots.Peek()) == 0 {
		t.Fatalf("expected snapshot created on vcsim, err=%q", st.ErrorText.Peek())
	}
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "05_vsphere_vm_snapshots.png")

	// 7. Save bookmark to Vault and verify it persists with vsphere:// scheme.
	app.SaveVSphereBookmark(tab)
	foundBM := false
	for _, bm := range app.Bookmarks.Peek() {
		if IsVSphereScheme(bm.URI) {
			foundBM = true
			break
		}
	}
	if !foundBM {
		t.Fatalf("expected saved vsphere bookmark in Vault")
	}

	// 8. Close tab and verify clean cleanup.
	app.CloseTab(tab.ID)
	tt.Advance(50 * time.Millisecond)
}

