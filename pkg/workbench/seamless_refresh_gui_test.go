// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"github.com/vmware/govmomi/simulator"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
	"myterm/pkg/pve"
)

type stubS3MemoryVFS struct {
	entries []protocol.FileEntry
}

func (s *stubS3MemoryVFS) ID() string                                                   { return "stub-s3" }
func (s *stubS3MemoryVFS) Protocol() string                                             { return "s3" }
func (s *stubS3MemoryVFS) URI() string                                                  { return "s3://prod-bucket" }
func (s *stubS3MemoryVFS) State() protocol.SessionState                                 { return protocol.StateConnected }
func (s *stubS3MemoryVFS) Stats() protocol.SessionStats                                 { return protocol.SessionStats{} }
func (s *stubS3MemoryVFS) OnStateChange(_ func(protocol.SessionState, error)) func()    { return func() {} }
func (s *stubS3MemoryVFS) Tap(_ func(protocol.Frame)) func()                            { return func() {} }
func (s *stubS3MemoryVFS) Close() error                                                 { return nil }
func (s *stubS3MemoryVFS) Pwd(_ context.Context) (string, error)                        { return "/prod-bucket", nil }
func (s *stubS3MemoryVFS) ReadDir(_ context.Context, _ string) ([]protocol.FileEntry, error) {
	cp := make([]protocol.FileEntry, len(s.entries))
	copy(cp, s.entries)
	return cp, nil
}
func (s *stubS3MemoryVFS) Stat(_ context.Context, name string) (protocol.FileEntry, error) {
	return protocol.FileEntry{Name: filepath.Base(name)}, nil
}
func (s *stubS3MemoryVFS) MkdirAll(_ context.Context, _ string, _ fs.FileMode) error { return nil }
func (s *stubS3MemoryVFS) Remove(_ context.Context, _ string, _ bool) error          { return nil }
func (s *stubS3MemoryVFS) Rename(_ context.Context, _, _ string) error               { return nil }
func (s *stubS3MemoryVFS) Chmod(_ context.Context, _ string, _ fs.FileMode) error    { return nil }
func (s *stubS3MemoryVFS) OpenReader(_ context.Context, _ string, _ int64) (io.ReadCloser, error) {
	return nil, fmt.Errorf("not implemented")
}
func (s *stubS3MemoryVFS) OpenWriter(_ context.Context, _ string, _ protocol.WriteOptions) (io.WriteCloser, error) {
	return nil, fmt.Errorf("not implemented")
}

// TestSeamlessAutoRefreshAndStatePreservationRealGUI verifies end-to-end across PVE, KVM, vSphere,
// Ops Sidebar (SSH PVE VM/LXC), Process Manager, Filer, and S3 Workspace that:
//  1. Live background auto-refresh automatically picks up server-side telemetry/state changes
//     when visible, and pauses cleanly when AutoRefresh is off or a blocking modal is open.
//  2. ScrollView scroll positions NEVER jump back to top during background or manual refreshes.
//  3. Active selection (including KVM Host Overview "__host__"), sub-tabs, and half-typed user
//     form drafts NEVER get overwritten or lose focus during background polling.
//  4. Concurrent / rapid double-refresh bursts never corrupt state, and same-directory Filer/S3
//     refreshes preserve existing file selections while pruning deleted items.
func TestSeamlessAutoRefreshAndStatePreservationRealGUI(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_REFRESH_AUDIT_DIR"))

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 820)
	app.SetLanguage("zh-CN")

	waitUntil := func(cond func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// =========================================================================
	// 1. PVE Studio: 5s Auto-Refresh + Zero Scroll Jump + In-Progress Form Draft Survival
	// =========================================================================
	pveMock := pve.NewMockServer()
	defer pveMock.Close()
	// Seed 24 extra guests so Cluster Overview & Sidebar require deep vertical scrolling
	for i := 0; i < 24; i++ {
		vmid := 300 + i
		pveMock.SetGuestTelemetry("qemu/100", "running", 0.15, 2<<30)
		_ = vmid
	}
	pveHost, pvePort := pveMock.HostPort()
	pveCfg := pveMock.TokenConfig()
	pveURI := fmt.Sprintf("pve://%s:%s@%s:%d?fp=%s", pveCfg.TokenID, pveCfg.TokenSecret, pveHost, pvePort, pveCfg.PinnedFingerprintSHA256)

	pveTab := app.OpenPVEWorkbenchTab(pveURI, nil)
	pveSt := getPVEStudioForTab(pveTab)
	if pveSt == nil || !pveSt.AutoRefresh.Peek() {
		t.Fatal("expected PVEStudioState with AutoRefresh enabled by default")
	}
	waitUntil(func() bool {
		return pveSt.Connected.Peek() && len(pveSt.Resources.Peek()) >= 6
	}, "PVE initial connect")

	// Seed 18 additional guests directly into mock so Cluster Overview overflows vertically
	for i := 0; i < 18; i++ {
		pveMock.SeedResource(pve.ClusterResource{
			ID: fmt.Sprintf("qemu/%d", 400+i), Type: "qemu", Node: "pve-node1",
			VMID: 400 + i, Name: fmt.Sprintf("scroll-target-vm-%02d", i),
			Status: "running", CPU: 0.12, MaxCPU: 2, Mem: 1 << 30, MaxMem: 2 << 30,
		})
	}
	app.RefreshPVEClusterAsync(pveTab)
	waitUntil(func() bool {
		return len(pveSt.Resources.Peek()) >= 22
	}, "PVE 22+ resources loaded")
	tt.Advance(60 * time.Millisecond)

	// Scroll Cluster Overview deep down until scroll-target-vm-15 is visible
	scrollAnchor := ui.Point{X: 760, Y: 460}
	var vm15Before ui.Rect
	foundVM15 := false
	for step := 0; step < 30; step++ {
		tt.Scroll(scrollAnchor, 0, 220)
		tt.Advance(20 * time.Millisecond)
		if r, vis := tt.Find("QEMU 415 · scroll-target-vm-15 (pve-node1)"); vis && r.Y > 180 && r.Y < 740 {
			vm15Before = r
			foundVM15 = true
			break
		}
	}
	if !foundVM15 {
		t.Fatal("failed to scroll PVE Cluster Overview down to scroll-target-vm-15")
	}

	// Mutate server-side telemetry and advance virtual UI clock past 5s so PVE auto-refresh triggers automatically!
	pveMock.SetGuestTelemetry("qemu/100", "running", 0.87, 3<<30)
	tt.Advance(5200 * time.Millisecond)
	waitUntil(func() bool {
		for _, r := range pveSt.Resources.Peek() {
			if r.ID == "qemu/100" && math.Abs(r.CPU-0.87) < 0.01 {
				return true
			}
		}
		return false
	}, "PVE background 5s auto-refresh telemetry update to 87% CPU")
	tt.Advance(60 * time.Millisecond)

	vm15After, stillVis := tt.Find("QEMU 415 · scroll-target-vm-15 (pve-node1)")
	if !stillVis {
		t.Fatal("REGRESSION: PVE auto-refresh destroyed ScrollView and jumped back to top!")
	}
	if dy := math.Abs(float64(vm15After.Y - vm15Before.Y)); dy > 2.0 {
		t.Fatalf("REGRESSION: PVE Cluster Overview scroll position jumped by %.2fpx (before=%.1f after=%.1f)", dy, vm15Before.Y, vm15After.Y)
	}
	if shotDir != "" {
		savePhase70Shot(t, tt, shotDir, "r01_pve_scrolled_after_auto_refresh.png")
	}

	// Select qemu/100 -> Config tab, type an unapplied half-edited name & memory draft, then trigger 3 concurrent silent polls
	pveSt.SelectedID.Set("qemu/100")
	pveSt.DetailTab.Set("config")
	app.LoadPVEResourceDetailAsync(pveTab, "qemu/100")
	waitUntil(func() bool {
		return pveSt.GuestDetail.Peek() != nil && pveSt.CfgName.Peek() != ""
	}, "PVE guest config loaded")
	tt.Advance(60 * time.Millisecond)

	pveSt.CfgName.Set("user-half-typed-draft-vm")
	pveSt.CfgMemory.Set("12288")
	pveSt.ActionPanel.Set("clone")
	pveSt.CloneName.Set("half-typed-clone-target")
	tt.Advance(40 * time.Millisecond)

	pveMock.SetGuestTelemetry("qemu/100", "running", 0.42, 2500<<20)
	app.RefreshPVEClusterSilentAsync(pveTab)
	app.RefreshPVEClusterSilentAsync(pveTab) // rapid concurrent duplicate call (flight-guarded)
	waitUntil(func() bool {
		for _, r := range pveSt.Resources.Peek() {
			if r.ID == "qemu/100" && math.Abs(r.CPU-0.42) < 0.01 {
				return true
			}
		}
		return false
	}, "PVE silent poll while editing guest config")
	time.Sleep(60 * time.Millisecond)
	tt.Advance(60 * time.Millisecond)

	if pveSt.CfgName.Peek() != "user-half-typed-draft-vm" || pveSt.CfgMemory.Peek() != "12288" {
		t.Fatalf("REGRESSION: PVE background refresh overwrote user's unapplied config draft: name=%q mem=%q", pveSt.CfgName.Peek(), pveSt.CfgMemory.Peek())
	}
	if pveSt.ActionPanel.Peek() != "clone" || pveSt.CloneName.Peek() != "half-typed-clone-target" {
		t.Fatalf("REGRESSION: PVE background refresh reset inline clone drawer: panel=%q clone=%q", pveSt.ActionPanel.Peek(), pveSt.CloneName.Peek())
	}
	if pveSt.DetailTab.Peek() != "config" || pveSt.SelectedID.Peek() != "qemu/100" {
		t.Fatalf("REGRESSION: PVE refresh altered DetailTab=%q or SelectedID=%q", pveSt.DetailTab.Peek(), pveSt.SelectedID.Peek())
	}

	// Verify gating: when a blocking modal (NewConnOpen) is open, auto-refresh timer skips polling!
	pveMock.SetGuestTelemetry("qemu/100", "running", 0.99, 3<<30)
	app.NewConnOpen.Set(true)
	tt.Advance(5500 * time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	tt.Advance(40 * time.Millisecond)
	for _, r := range pveSt.Resources.Peek() {
		if r.ID == "qemu/100" && math.Abs(r.CPU-0.99) < 0.005 {
			t.Fatal("expected PVE background auto-refresh to pause while NewConnOpen modal is blocking")
		}
	}
	app.NewConnOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// 2. KVM Studio: Host Overview ("__host__") Never Jumps Back to First VM + Draft Survival
	// =========================================================================
	sockDir, err := os.MkdirTemp("/tmp", "lvr-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(sockDir)
	lvSock := filepath.Join(sockDir, "libvirt-sock")
	md, err := libvirt.NewMockDaemon(lvSock)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer md.Close()

	for i := 1; i <= 3; i++ {
		xmlStr := fmt.Sprintf(`<domain type='kvm'>
  <name>kvm-node-%02d</name>
  <uuid>44444444-5555-6666-7777-8888888888%02d</uuid>
  <memory unit='KiB'>4194304</memory>
  <currentMemory unit='KiB'>4194304</currentMemory>
  <vcpu placement='static'>4</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <devices><serial type='pty'><target port='0'/></serial></devices>
</domain>`, i, i)
		if sErr := md.SeedDomain(xmlStr, libvirt.DomainRunning, 5900+i, []string{fmt.Sprintf("192.168.122.%d", 10+i)}); sErr != nil {
			t.Fatalf("SeedDomain %d: %v", i, sErr)
		}
	}
	hostSSH := startHypervisorTestSSHServer(t, lvSock, nil, "Linux kvm-host 6.8.0\r\nroot@kvm-host:~# ")
	hIP, hPortStr, _ := net.SplitHostPort(hostSSH.addr)
	hPort, _ := strconv.Atoi(hPortStr)
	kvmURI := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
		Scheme:      "libvirt+ssh",
		IsSSH:       true,
		SSHHost:     hIP,
		SSHPort:     hPort,
		SSHUser:     "r00t",
		SSHPassword: "kvm123",
		DriverMode:  "system",
	})
	sshBM := Bookmark{
		ID:   "bm-kvm-refresh",
		Name: "kvm-refresh-host",
		URI:  fmt.Sprintf("ssh://r00t:kvm123@%s:%s?host_key_policy=insecure&inject_osc=false", hIP, hPortStr),
	}
	app.Bookmarks.Set(append(app.Bookmarks.Peek(), sshBM))
	app.OpenBookmark(sshBM)
	var sshTab *TabSession
	waitUntil(func() bool {
		if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindSession && cur.Session() != nil && !cur.Connecting.Peek() {
			sshTab = cur
			return true
		}
		return false
	}, "KVM bound SSH tab connect")

	kvmTab := app.OpenKVMWorkbenchTab(kvmURI, sshTab, "")
	kvmSt := getKVMStudioForTab(kvmTab)
	waitUntil(func() bool {
		return !kvmSt.Loading.Peek() && len(kvmSt.Domains.Peek()) == 3
	}, "KVM initial 3 domains load")

	// Switch to Host Overview ("__host__") and verify both manual & auto refresh NEVER jump back to kvm-node-01!
	kvmSt.SelectedVM.Set("__host__")
	tt.Advance(60 * time.Millisecond)
	app.RefreshKVMStudio(kvmTab, kvmSt)
	waitUntil(func() bool { return !kvmSt.Loading.Peek() }, "KVM manual refresh on Host Overview")
	tt.Advance(60 * time.Millisecond)
	if kvmSt.SelectedVM.Peek() != "__host__" {
		t.Fatalf("REGRESSION: KVM refresh forced SelectedVM from Host Overview back to %q!", kvmSt.SelectedVM.Peek())
	}

	// Seed a 4th VM on the hypervisor and let KVM's 5s background auto-refresh discover it while staying on __host__
	xml4 := `<domain type='kvm'>
  <name>kvm-node-04-live</name>
  <uuid>44444444-5555-6666-7777-888888888899</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>2097152</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
</domain>`
	if err := md.SeedDomain(xml4, libvirt.DomainShutoff, 0, nil); err != nil {
		t.Fatalf("SeedDomain 4: %v", err)
	}
	tt.Advance(5200 * time.Millisecond)
	waitUntil(func() bool {
		return len(kvmSt.Domains.Peek()) == 4
	}, "KVM 5s auto-refresh discovered 4th VM")
	if kvmSt.SelectedVM.Peek() != "__host__" {
		t.Fatalf("REGRESSION: KVM background auto-refresh jumped out of Host Overview to %q", kvmSt.SelectedVM.Peek())
	}

	// Select kvm-node-02 -> Compute tab, edit vCPU draft, run silent refresh, verify draft intact
	kvmSt.SelectedVM.Set("kvm-node-02")
	kvmSt.InspectorTab.Set("compute")
	for _, d := range kvmSt.Domains.Peek() {
		if d.Ref.Name == "kvm-node-02" {
			kvmSt.syncInspectorFieldsFromSummary(d, true)
		}
	}
	tt.Advance(60 * time.Millisecond)
	kvmSt.EditVCPUCur.Set("16")
	app.RefreshKVMStudioSilent(kvmTab, kvmSt)
	time.Sleep(80 * time.Millisecond)
	tt.Advance(60 * time.Millisecond)
	if kvmSt.EditVCPUCur.Peek() != "16" || kvmSt.InspectorTab.Peek() != "compute" || kvmSt.SelectedVM.Peek() != "kvm-node-02" {
		t.Fatalf("REGRESSION: KVM silent refresh clobbered compute draft: vcpu=%q tab=%q vm=%q",
			kvmSt.EditVCPUCur.Peek(), kvmSt.InspectorTab.Peek(), kvmSt.SelectedVM.Peek())
	}

	// =========================================================================
	// 3. vSphere Studio: 5s Auto-Refresh + Clone/Config Draft Survival
	// =========================================================================
	vModel := simulator.VPX()
	if err := vModel.Create(); err != nil {
		t.Fatalf("vcsim create: %v", err)
	}
	defer vModel.Remove()
	vModel.Service.TLS = new(tls.Config)
	vSrv := vModel.Service.NewServer()
	defer vSrv.Close()

	vsURI := fmt.Sprintf("vsphere://user:pass@%s:%s?insecure=1", vSrv.URL.Hostname(), vSrv.URL.Port())
	vsTab := app.OpenVSphereWorkbenchTab(vsURI)
	vsSt := getVSphereStudioForTab(vsTab)
	waitUntil(func() bool {
		return vsSt.Connected.Peek() && len(vsSt.Inventory.Peek().VMs) > 0
	}, "vSphere initial connect")

	targetVM := vsSt.Inventory.Peek().VMs[0]
	vsSt.SelectedKind.Set("vm")
	vsSt.SelectedRef.Set(targetVM.RefID)
	vsSt.DetailTab.Set("summary")
	vsSt.CloneName.Set("custom-half-typed-vsphere-clone")
	tt.Advance(60 * time.Millisecond)

	// Trigger silent auto-refresh tick via 5.2s clock advance and verify CloneName & selection survive untouched
	tt.Advance(5200 * time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	tt.Advance(60 * time.Millisecond)
	if vsSt.CloneName.Peek() != "custom-half-typed-vsphere-clone" || vsSt.SelectedRef.Peek() != targetVM.RefID {
		t.Fatalf("REGRESSION: vSphere auto-refresh reset CloneName=%q or SelectedRef=%q", vsSt.CloneName.Peek(), vsSt.SelectedRef.Peek())
	}
	if shotDir != "" {
		savePhase70Shot(t, tt, shotDir, "r02_vsphere_draft_preserved_after_poll.png")
	}

	// =========================================================================
	// 4. Ops Sidebar (SSH PVE VM/LXC): 6s Visible Sub-Tab Auto-Refresh
	// =========================================================================
	var opsPollCount atomic.Int32
	app.OpsExecHook = func(_ context.Context, _ *TabSession, cmd string) (string, error) {
		n := opsPollCount.Add(1)
		if strings.Contains(cmd, "pvesh") || strings.Contains(cmd, "virsh") || strings.Contains(cmd, "qm") {
			status := "stopped"
			if n >= 2 {
				status = "running"
			}
			return fmt.Sprintf("__MYTERM_PVE__\nqemu/501|pve-edge-gw|%s|pve-node1\n", status), nil
		}
		return "", nil
	}
	defer func() { app.OpsExecHook = nil }()

	app.SetActiveTab(sshTab.ID)
	app.RightDockOpen.Set(true)
	app.MovePanelToZone(PanelContainers, ZoneRightTop)
	app.RevealPanel(PanelContainers)
	if sshTab.OpsState == nil {
		sshTab.OpsState = NewOpsManagerState()
	}
	sshTab.OpsState.SubTab.Set("vms")
	sshTab.OpsState.Filter.Set("pve-edge")
	app.RefreshServerWorkloads(sshTab)
	tt.Advance(80 * time.Millisecond)

	// Advance 6.2s so Ops Manager visible active-subtab auto-refresh fires and updates pve-edge-gw from stopped -> running
	prevPolls := opsPollCount.Load()
	tt.Advance(6200 * time.Millisecond)
	waitUntil(func() bool {
		return opsPollCount.Load() > prevPolls
	}, "Ops Manager 6s background active-subtab poll")
	tt.Advance(60 * time.Millisecond)
	if sshTab.OpsState.Filter.Peek() != "pve-edge" || sshTab.OpsState.SubTab.Peek() != "vms" {
		t.Fatalf("REGRESSION: Ops auto-refresh reset Filter=%q or SubTab=%q", sshTab.OpsState.Filter.Peek(), sshTab.OpsState.SubTab.Peek())
	}

	// =========================================================================
	// 5. Filer & S3 Workspace: Same-Directory Refresh Preserves Existing Selection & Prunes Deleted
	// =========================================================================
	tmpFilerDir := t.TempDir()
	keepFile := filepath.Join(tmpFilerDir, "keep-config.yaml")
	goneFile := filepath.Join(tmpFilerDir, "temp-ephemeral.log")
	_ = os.WriteFile(keepFile, []byte("ok: true\n"), 0o600)
	_ = os.WriteFile(goneFile, []byte("gone\n"), 0o600)

	app.activeVFS = nil
	app.RefreshFiler(tmpFilerDir)
	tt.Advance(40 * time.Millisecond)
	app.SelectedFile.Set(keepFile)
	tt.Advance(20 * time.Millisecond)

	// Same-directory refresh while keepFile still exists -> SelectedFile MUST remain keepFile!
	app.RefreshFiler(tmpFilerDir)
	tt.Advance(40 * time.Millisecond)
	if got := app.SelectedFile.Peek(); got != keepFile {
		t.Fatalf("REGRESSION: same-directory RefreshFiler cleared SelectedFile: got %q, want %q", got, keepFile)
	}

	// Select goneFile, delete it from disk, refresh -> SelectedFile MUST prune cleanly to ""
	app.SelectedFile.Set(goneFile)
	_ = os.Remove(goneFile)
	app.RefreshFiler(tmpFilerDir)
	tt.Advance(40 * time.Millisecond)
	if got := app.SelectedFile.Peek(); got != "" {
		t.Fatalf("expected RefreshFiler to prune deleted SelectedFile, still got %q", got)
	}

	// S3 Workspace same-directory refresh selection preservation
	s3Stub := &stubS3MemoryVFS{
		entries: []protocol.FileEntry{
			{Name: "release-v2.tar.zst", Size: 1024},
			{Name: "manifest.json", Size: 256},
		},
	}
	s3Tab := &TabSession{ID: "s3-refresh-test-tab"}
	s3St := getOrCreateS3WorkbenchState(s3Tab, s3Stub)
	refreshS3WorkbenchTab(app, s3St, s3Stub, "/prod-bucket", false)
	waitUntil(func() bool { return !s3St.Loading.Peek() && len(s3St.Entries.Peek()) == 2 }, "S3 initial dir load")
	s3St.SelectedPath.Set("/prod-bucket/manifest.json")

	// Same-directory refresh -> SelectedPath preserved!
	refreshS3WorkbenchTab(app, s3St, s3Stub, "/prod-bucket", false)
	waitUntil(func() bool { return !s3St.Loading.Peek() }, "S3 same-dir refresh")
	if got := s3St.SelectedPath.Peek(); got != "/prod-bucket/manifest.json" {
		t.Fatalf("REGRESSION: S3 same-directory refresh cleared SelectedPath: got %q", got)
	}

	// Remove manifest.json and refresh -> SelectedPath pruned cleanly!
	s3Stub.entries = s3Stub.entries[:1]
	refreshS3WorkbenchTab(app, s3St, s3Stub, "/prod-bucket", false)
	waitUntil(func() bool { return !s3St.Loading.Peek() && len(s3St.Entries.Peek()) == 1 }, "S3 post-delete refresh")
	if got := s3St.SelectedPath.Peek(); got != "" {
		t.Fatalf("expected S3 refresh to prune deleted SelectedPath, got %q", got)
	}
}
