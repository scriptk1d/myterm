// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	"github.com/vmware/govmomi/simulator"

	"myterm/pkg/libvirt"
	"myterm/pkg/pve"
)

func TestFullWorkbenchVisualAuditScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_FULL_AUDIT_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_FULL_AUDIT_DIR to run full visual audit screenshot sweep")
	}
	if err := os.MkdirAll(shotDir, 0o755); err != nil {
		t.Fatalf("mkdir shotDir: %v", err)
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	tt.Advance(80 * time.Millisecond)

	// 01: Main workbench + docks (Welcome / Shell + Explorer + QuickCmd + Host + Toolkit)
	savePhase70Shot(t, tt, shotDir, "01_main_welcome_and_docks.png")

	// 02: Left Filer panel with multi-selection bar + UI1 hidden-by-filter badge
	app.RevealPanel(PanelFiler)
	app.FilerItems.Set([]FilerItem{
		{Name: "..", Path: "/srv", IsDir: true},
		{Name: "deploy.yaml", Path: "/srv/deploy.yaml", Size: 2048},
		{Name: "docker-compose.yml", Path: "/srv/docker-compose.yml", Size: 4096},
		{Name: "secrets.env", Path: "/srv/secrets.env", Size: 512},
		{Name: "nginx.conf", Path: "/srv/nginx.conf", Size: 3072},
	})
	app.SelectedFiles.Replace("/srv/deploy.yaml", "/srv/secrets.env")
	app.FilerFilter.Set("deploy")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "02_filer_multi_select_hidden_guard.png")
	app.FilerFilter.Set("")
	app.ClearFilerSelection()
	app.RevealPanel(PanelExplorer)

	// 03: New Connection Dialog -> Remote Terminal -> SSH
	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyShell)
	if app.DraftState != nil {
		app.DraftState.SelectCategory(FamilyShell)
		app.DraftState.SelectedDriver.Set("ssh")
		app.DraftState.SelectedScheme.Set("ssh")
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "03_new_conn_ssh.png")

	// 04: New Connection Dialog -> Virtualization -> Proxmox VE
	if app.DraftState != nil {
		app.DraftState.SelectCategory(FamilyVirt)
		app.DraftState.SelectedDriver.Set("pve")
		app.DraftState.SelectedScheme.Set("pve")
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "04_new_conn_virt_pve.png")

	// 05: New Connection Dialog -> Virtualization -> vSphere / ESXi
	if app.DraftState != nil {
		app.DraftState.SelectCategory(FamilyVirt)
		app.DraftState.SelectedDriver.Set("vsphere")
		app.DraftState.SelectedScheme.Set("vsphere")
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "05_new_conn_virt_vsphere.png")
	app.NewConnOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	// 06: KVM Virtualization Studio (populated realistic domains + unified VirtStudioKit)
	kvmTab := app.OpenKVMWorkbenchTab("qemu+ssh://root@10.0.0.11/system", nil, "ubuntu-2404-prod")
	kvmSt := getKVMStudioForTab(kvmTab)
	kvmSt.Loading.Set(false)
	kvmSt.ErrorText.Set("")
	kvmSt.HostSummary.Set("prod-kvm-01 · 32 vCPU · 128.0 GiB · x86_64")
	kvmSt.HostArch.Set("x86_64")
	kvmSt.Domains.Set([]libvirt.DomainSummary{
		{
			Ref:      libvirt.DomainRef{Name: "ubuntu-2404-prod", ID: 1},
			Info:     libvirt.DomainInfo{State: libvirt.DomainRunning, NrVirtCPU: 4, MemoryKiB: 8192 * 1024},
			GuestIPs: []string{"192.168.122.42"},
			Config:   libvirt.DomainConfig{MemoryKiB: 8192 * 1024, Firmware: "efi", Graphics: []libvirt.DomainGraphics{{Type: "vnc", Port: 5901}}},
		},
		{
			Ref:    libvirt.DomainRef{Name: "debian-db-standby", ID: -1},
			Info:   libvirt.DomainInfo{State: libvirt.DomainShutoff, NrVirtCPU: 8, MemoryKiB: 16384 * 1024},
			Config: libvirt.DomainConfig{MemoryKiB: 16384 * 1024, Firmware: "bios"},
		},
	})
	kvmSt.SelectedVM.Set("ubuntu-2404-prod")
	kvmSt.InspectorTab.Set("overview")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "06_kvm_studio.png")

	// 07 & 08: PVE Cluster Studio Overview + Guest Detail
	mockPVE := pve.NewMockServer()
	defer mockPVE.Close()
	pveURI := "pve://root@pam:pvepass@" + strings.TrimPrefix(mockPVE.Server.URL, "https://") + "?insecure=1"
	pveTab := app.OpenPVEWorkbenchTab(pveURI, nil)
	pveSt := getPVEStudioForTab(pveTab)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if pveSt.Connected.Peek() && len(pveSt.Resources.Peek()) > 0 {
			break
		}
	}
	pveSt.SelectedID.Set("")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "07_pve_studio_overview.png")

	pveSt.SelectedID.Set("qemu/100")
	pveSt.DetailTab.Set("config")
	app.LoadPVEResourceDetailAsync(pveTab, "qemu/100")
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if pveSt.GuestDetail.Peek() != nil {
			break
		}
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "08_pve_studio_guest.png")

	// 09 & 10: vSphere / ESXi Studio Overview + VM Detail
	model := simulator.VPX()
	if err := model.Create(); err == nil {
		defer model.Remove()
		model.Service.TLS = new(tls.Config)
		srv := model.Service.NewServer()
		defer srv.Close()
		vsURI := fmt.Sprintf("vsphere://user:pass@%s:%s?insecure=1", srv.URL.Hostname(), srv.URL.Port())
		vsTab := app.OpenVSphereWorkbenchTab(vsURI)
		vsSt := getVSphereStudioForTab(vsTab)
		vsDeadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(vsDeadline) {
			tt.Advance(50 * time.Millisecond)
			if vsSt.Connected.Peek() && len(vsSt.Inventory.Peek().VMs) > 0 {
				break
			}
		}
		vsSt.SelectedKind.Set("overview")
		tt.Advance(80 * time.Millisecond)
		savePhase70Shot(t, tt, shotDir, "09_vsphere_studio_overview.png")

		if inv := vsSt.Inventory.Peek(); inv != nil && len(inv.VMs) > 0 {
			vm := inv.VMs[0]
			vsSt.SelectedKind.Set("vm")
			vsSt.SelectedRef.Set(vm.RefID)
			vsSt.DetailTab.Set("summary")
			tt.Advance(80 * time.Millisecond)
			savePhase70Shot(t, tt, shotDir, "10_vsphere_studio_vm.png")
		}
	}

	// 11: Split Workspace (2-pane)
	shTab := app.OpenLocalShellTab("prod-app-01", "#10b981")
	app.SplitWorkspaceDirection(shTab, SplitRight)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "11_split_workspace_2pane.png")
	app.CloseWorkspaceSplit()

	// 12: Built-in Code Editor tab with Find bar open & Dirty state
	edFile := filepath.Join(t.TempDir(), "nginx.conf")
	_ = os.WriteFile(edFile, []byte("worker_processes auto;\nevents {\n    worker_connections 4096;\n}\nhttp {\n    include mime.types;\n}\n"), 0o644)
	app.OpenFileInBuiltInEditor(FilerItem{Name: "nginx.conf", Path: edFile})
	edDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(edDeadline) {
		tt.Advance(40 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindEditor && cur.EditorDirty != nil {
			cur.EditorDirty.Set(true)
			cur.FindBarOpen.Set(true)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "12_builtin_editor.png")

	// 13: Unified Network Topology Fabric Main View
	app.OpenUnifiedTopologyFabric(TopoScopeAll)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "13_topology_fabric.png")

	// 14: CryptoLab Studio Main View
	app.OpenCryptoLabStudio("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "14_cryptolab_studio.png")

	// 15: Settings Dialog
	app.OpenSettingsDialog("general")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "15_settings_dialog.png")
	if app.Settings != nil {
		app.Settings.DialogOpen.Set(false)
	}
	tt.Advance(50 * time.Millisecond)

	// 16: Keyring / SSH Security Center
	app.OpenKeyringStudio("vaults")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "16_keyring_studio.png")
	app.CloseSSHSecurityCenter()
	tt.Advance(50 * time.Millisecond)

	// 17: Command Palette Overlay
	if app.CommandPalette != nil {
		app.CommandPalette.Open.Set(true)
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "17_command_palette.png")
	if app.CommandPalette != nil {
		app.CommandPalette.Open.Set(false)
	}
	tt.Advance(50 * time.Millisecond)

	// 18: 3-Tier Privilege Escalation Modal (root/su mode)
	app.RequestPrivilegeModal(shTab, "pvesh get /cluster/resources --output-format json", "sudo: user is not in the sudoers file.", nil)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "18_privilege_su_modal.png")
	app.SudoUI.Open.Set(false)
	tt.Advance(50 * time.Millisecond)

	// 19: UI2 Danger Confirm Modal (nothing/dialog)
	app.RequestConfirmDialog(ConfirmRequest{
		Title:            app.TP("pve.delete_guest") + " · 101 (win11-dev-box)",
		Message:          "确认永久销毁 QEMU 101 (win11-dev-box) 及其关联磁盘卷？",
		Impact:           app.TP("confirm.destroy_vm_impact"),
		Severity:         dialog.SeverityDanger,
		ConfirmLabel:     app.TP("pve.delete_guest"),
		RequireTypedText: "101",
	})
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "19_confirm_danger_modal.png")
	app.ensureConfirmHub().open.Set(false)
	tt.Advance(50 * time.Millisecond)

	// 20: UI3 Floating Toast Stack + Status-Bar Alert History Pill
	app.ClearToasts()
	app.ShowToastWithAction(ToastWarning, "SFTP 传输中断", "upload /var/www/release.tar.zst 连接超时 (已保留 68% 断点)", "重试传输", func() {})
	app.ToastError("MyDesk", "中继鉴权失败 (127.0.0.1:21118)：请检查 Relay Token 配置")
	app.ToastSuccess("Proxmox VE", "已通过 root (su) 提权通道连接 pve-node1")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "20_toast_stack_and_history.png")
}
