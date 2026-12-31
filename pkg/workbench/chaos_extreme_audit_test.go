// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/ui"
	"github.com/vmware/govmomi/simulator"

	"myterm/pkg/libvirt"
	"myterm/pkg/pve"
)

func TestChaosAndExtremeWorkbenchAudit(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_CHAOS_AUDIT_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_CHAOS_AUDIT_DIR to run adversarial chaos visual audit")
	}
	if err := os.MkdirAll(shotDir, 0o755); err != nil {
		t.Fatalf("mkdir shotDir: %v", err)
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")
	tt.Advance(80 * time.Millisecond)

	// =========================================================================
	// CHAOS 1: Half-filled New Connection -> Submit -> Switch Category -> Submit -> Esc -> Reopen
	// =========================================================================
	_ = tt.Click("新建多协议连接…")
	tt.Advance(60 * time.Millisecond)
	if app.DraftState != nil {
		app.DraftState.SessionTitle.Set("填了一半的生产跳板机")
		if sig, ok := app.DraftState.strSignals["ssh:port"]; ok && sig != nil {
			sig.Set("999999")
		}
	}
	_ = tt.Click("立即连接")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c01_newconn_half_filled_ssh_submit.png")

	// Without fixing error, wildly click Virtualization -> vSphere -> click Connect with empty host!
	_ = tt.Click("虚拟化")
	tt.Advance(50 * time.Millisecond)
	if app.DraftState != nil {
		app.DraftState.SelectedDriver.Set("vsphere")
		app.DraftState.SelectedScheme.Set("vsphere")
	}
	tt.Advance(50 * time.Millisecond)
	_ = tt.Click("立即连接")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c02_newconn_switch_cat_stale_or_empty_submit.png")

	// Close via Escape (NOT Cancel button!) and immediately reopen SSH to check for state/error bleed!
	tt.Key(0, ui.KeyEscape)
	tt.Advance(60 * time.Millisecond)
	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyShell)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c03_newconn_reopen_after_esc_bleed_check.png")
	app.NewConnOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// CHAOS 2: nothing/dialog.Confirm Torture — Wrong typed text, Backdrop click on Danger, Esc OnCancel check
	// =========================================================================
	cancelCalled := 0
	confirmCalled := 0
	app.RequestConfirmDialog(ConfirmRequest{
		Title:            "高危销毁测试 · QEMU 100",
		Message:          "故意输错确认词并测试点击遮罩外部与 Esc 关闭行为。",
		Impact:           "此操作不可逆，点击遮罩空白处绝不应误关高危确认框，按 Esc 必须触发 OnCancel。",
		Severity:         dialog.SeverityDanger,
		ConfirmLabel:     "永久销毁",
		RequireTypedText: "100",
		OnConfirm:        func() { confirmCalled++ },
		OnCancel:         func() { cancelCalled++ },
	})
	tt.Advance(80 * time.Millisecond)
	// Click backdrop corner (10, 10) when PreventBackdropDismiss is true!
	tt.ClickAt(ui.Point{X: 10, Y: 10})
	tt.Advance(60 * time.Millisecond)
	stillOpenAfterBackdrop := app.ConfirmDialogOpenPeek()
	if !stillOpenAfterBackdrop {
		t.Fatalf("Danger ConfirmDialog must NOT close on backdrop click (PreventBackdropDismiss)")
	}
	savePhase70Shot(t, tt, shotDir, "c04_danger_confirm_after_backdrop_click.png")

	// Re-open if backdrop erroneously closed it, then press Escape to check if OnCancel is invoked!
	if !app.ConfirmDialogOpenPeek() {
		app.RequestConfirmDialog(ConfirmRequest{
			Title:            "高危销毁测试 · Esc 回调检查",
			Message:          "测试按 Esc 键关闭弹窗时 OnCancel 是否被调用。",
			Severity:         dialog.SeverityDanger,
			RequireTypedText: "100",
			OnCancel:         func() { cancelCalled++ },
		})
		tt.Advance(60 * time.Millisecond)
	}
	beforeEscCancel := cancelCalled
	tt.Key(0, ui.KeyEscape)
	tt.Advance(60 * time.Millisecond)
	if cancelCalled-beforeEscCancel != 1 || confirmCalled != 0 {
		t.Fatalf("expected Escape on ConfirmDialog to invoke OnCancel exactly once (got cancelDelta=%d confirm=%d)", cancelCalled-beforeEscCancel, confirmCalled)
	}

	// =========================================================================
	// CHAOS 3: Modal Stacking / Out-of-Order Shortcut Trigger (Settings open -> Ctrl+K -> Privilege Modal)
	// =========================================================================
	app.OpenSettingsDialog("general")
	tt.Advance(60 * time.Millisecond)
	tt.Key(ui.Cmd, ui.KeyK) // Try firing Ctrl+K while Settings modal is already open!
	tt.Advance(60 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c05_modal_stacking_settings_plus_ctrl_k.png")
	if app.CommandPalette != nil {
		app.CommandPalette.Open.Set(false)
	}
	if app.Settings != nil {
		app.Settings.DialogOpen.Set(false)
	}
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// CHAOS 4: Sudo / su Modal — Empty password submit, empty root user submit, super-long command & error
	// =========================================================================
	shTab := app.OpenLocalShellTab("bastion-prod-eu-central-01", "#10b981")
	// Craft UTF-8 multi-byte string that crosses byte 180 right inside a 3-byte Chinese rune!
	longSudoErr := strings.Repeat("权限拒绝：", 14) + "sudo:抱歉，用户 deploy 无权以 root 身份在 bastion-prod-eu-central-01 上执行 /usr/sbin/pvesh"
	longCmd := "pvesh get /cluster/resources --output-format json --noborder 1 --full-details-flag-with-extremely-long-parameter-value=https://internal-pve-cluster-api.corp.example.internal:8006/api2/json/nodes"
	app.RequestPrivilegeModal(shTab, longCmd, longSudoErr, nil)
	tt.Advance(60 * time.Millisecond)
	// Clear account input and click Authorize with empty fields!
	app.SudoUI.AccountInput.Set("")
	app.SudoUI.PasswordInput.Set("")
	_ = tt.Click("授权并继续执行")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c06_sudo_modal_empty_submit_and_utf8_trunc.png")
	app.SudoUI.Open.Set(false)
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// CHAOS 5: Extreme Small Window (780x500) with 10 Tabs Open + Both Docks + Modals
	// =========================================================================
	for i := 1; i <= 8; i++ {
		app.OpenLocalShellTab(fmt.Sprintf("node-cluster-%02d", i), "#38bdf8")
	}
	tt.Resize(780, 500)
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c07_extreme_780x500_many_tabs_both_docks.png")

	// Open New Connection Dialog inside 780x500 tiny window!
	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyShell)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c08_extreme_780x500_newconn_modal.png")
	app.NewConnOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	// Open 3-Column Keyring Studio inside 780x500 tiny window!
	app.OpenKeyringStudio("vaults")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c09_extreme_780x500_keyring_3col_modal.png")
	app.CloseSSHSecurityCenter()
	tt.Advance(50 * time.Millisecond)

	// Open Settings Dialog inside 780x500 tiny window!
	app.OpenSettingsDialog("general")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c10_extreme_780x500_settings_modal.png")
	if app.Settings != nil {
		app.Settings.DialogOpen.Set(false)
	}
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// CHAOS 6: PVE & vSphere Studios at Compact 820x520 + Half-Filled Inline Forms + Drawer Open
	// =========================================================================
	mockPVE := pve.NewMockServer()
	defer mockPVE.Close()
	pveURI := "pve://root@pam:pvepass@" + strings.TrimPrefix(mockPVE.Server.URL, "https://") + "?insecure=1"
	pveTab := app.OpenPVEWorkbenchTab(pveURI, nil)
	pveSt := getPVEStudioForTab(pveTab)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if pveSt.Connected.Peek() && len(pveSt.Resources.Peek()) > 0 {
			break
		}
	}
	pveSt.ConnDrawerOpen.Set(true)
	pveSt.PendingTOFUHost.Set("10.0.10.50:8006")
	pveSt.PendingTOFUFP.Set("AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11")
	pveSt.SelectedID.Set("")
	tt.Resize(820, 520)
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c11_pve_820x520_drawer_and_tofu_banner.png")

	// vSphere Studio with empty clone submit & long names at 820x520
	model := simulator.VPX()
	if err := model.Create(); err == nil {
		defer model.Remove()
		model.Service.TLS = new(tls.Config)
		srv := model.Service.NewServer()
		defer srv.Close()
		vsURI := fmt.Sprintf("vsphere://user:pass@%s:%s?insecure=1", srv.URL.Hostname(), srv.URL.Port())
		vsTab := app.OpenVSphereWorkbenchTab(vsURI)
		vsSt := getVSphereStudioForTab(vsTab)
		vsDeadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(vsDeadline) {
			tt.Advance(50 * time.Millisecond)
			if vsSt.Connected.Peek() && len(vsSt.Inventory.Peek().VMs) > 0 {
				break
			}
		}
		if inv := vsSt.Inventory.Peek(); inv != nil && len(inv.VMs) > 0 {
			vsSt.SelectedKind.Set("vm")
			vsSt.SelectedRef.Set(inv.VMs[0].RefID)
			vsSt.DetailTab.Set("summary")
			vsSt.CloneName.Set("")
			tt.Advance(60 * time.Millisecond)
			_ = tt.Click("克隆虚拟机") // Click Clone with empty name!
			tt.Advance(80 * time.Millisecond)
			savePhase70Shot(t, tt, shotDir, "c12_vsphere_820x520_empty_clone_submit.png")
		}
	}

	// =========================================================================
	// CHAOS 7: 150% High-DPI UI Zoom at 1024x640 across Workbench & NewConn
	// =========================================================================
	tt.Resize(1024, 640)
	app.SetUIZoomPct(150)
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c13_zoom_150pct_1024x640_workbench.png")

	app.OpenNewConnectionDialogInFolderAndFamily("", FamilyVirt)
	tt.Advance(80 * time.Millisecond)
	if app.DraftState != nil && app.DraftState.SelectedDriver.Peek() == "ssh" {
		t.Fatalf("FamilyVirt must NOT stay on ssh driver (got %q)", app.DraftState.SelectedDriver.Peek())
	}
	savePhase70Shot(t, tt, shotDir, "c14_zoom_150pct_1024x640_newconn.png")
	app.NewConnOpen.Set(false)
	app.ResetUIZoom()
	tt.Resize(1440, 900)
	tt.Advance(80 * time.Millisecond)

	// =========================================================================
	// CHAOS 8: Wild Floating Windows + Off-Screen Drag + Extreme Shrink & Restore
	// =========================================================================
	fw1 := app.FloatPanelAt(PanelFiler, -250, -180) // Violently negative coordinates!
	fw2 := app.FloatPanelAt(PanelHost, 1650, 980)   // Violently past bottom-right!
	fw3 := app.FloatPanelAt(PanelTunnels, 320, 140)
	if fw3 != nil {
		// Violently drag floating window header via real pointer drag toward (-400, -300)
		x0 := fw3.X.Peek() + 60
		y0 := fw3.Y.Peek() + 12
		tt.PressButton(ui.Point{X: x0, Y: y0}, 0, 1)
		tt.MoveTo(ui.Point{X: -400, Y: -300})
		tt.ReleaseButton(ui.Point{X: -400, Y: -300}, 0)
	}
	_ = fw1
	_ = fw2
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c15_floating_panels_violent_offscreen_drag.png")

	// Shrink main window violently to 760x480 while 3 floating panels are active!
	tt.Resize(760, 480)
	tt.Advance(100 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c16_floating_panels_after_760x480_crush.png")

	app.DockFloatingPanelBack(PanelFiler)
	app.DockFloatingPanelBack(PanelHost)
	app.DockFloatingPanelBack(PanelTunnels)
	tt.Resize(1440, 900)
	tt.Advance(80 * time.Millisecond)

	// =========================================================================
	// CHAOS 9: 4-Pane Recursive Split + Extreme Pointer Dragging + Dock Width Torture
	// =========================================================================
	s1 := app.OpenLocalShellTab("split-A", "#10b981")
	app.ActiveTabID.Set(s1.ID)
	app.SplitWorkspaceDirection(s1, SplitRight)
	if s2 := app.ActiveTab(); s2 != nil {
		app.SplitWorkspaceDirection(s2, SplitDown)
	}
	if s3 := app.ActiveTab(); s3 != nil {
		app.SplitWorkspaceDirection(s3, SplitLeft)
	}
	// Drag Left Dock seam wildly toward X=1100!
	leftW := app.LeftSidebarWidth.Peek()
	tt.PressButton(ui.Point{X: leftW, Y: 400}, 0, 1)
	tt.MoveTo(ui.Point{X: 1100, Y: 400})
	tt.ReleaseButton(ui.Point{X: 1100, Y: 400}, 0)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c17_4pane_split_and_extreme_dock_drag.png")
	app.LeftSidebarWidth.Set(250)
	app.CloseWorkspaceSplit()
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// CHAOS 10: LIGHT THEME ("Catppuccin Latte") Contrast & Hardcoded Dark-Color Torture!
	// =========================================================================
	uiTh, termTh := DeriveWorkbenchTheme("Catppuccin Latte")
	app.TerminalThemeName.Set("Catppuccin Latte")
	app.UITheme.Set(uiTh)
	app.TermTheme.Set(termTh)
	tt.Advance(80 * time.Millisecond)

	// Check KVM Studio in Light Theme!
	kvmTab := app.OpenKVMWorkbenchTab("qemu+ssh://root@10.0.0.11/system", nil, "ubuntu-2404-prod")
	kvmSt := getKVMStudioForTab(kvmTab)
	kvmSt.Loading.Set(false)
	kvmSt.Domains.Set([]libvirt.DomainSummary{
		{
			Ref:      libvirt.DomainRef{Name: "ubuntu-2404-prod", ID: 1},
			Info:     libvirt.DomainInfo{State: libvirt.DomainRunning, NrVirtCPU: 4, MemoryKiB: 8192 * 1024},
			GuestIPs: []string{"192.168.122.42"},
		},
	})
	kvmSt.SelectedVM.Set("ubuntu-2404-prod")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c18_light_theme_kvm_studio.png")

	// Check PVE Studio with TOFU banner in Light Theme!
	app.ActiveTabID.Set(pveTab.ID)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "c19_light_theme_pve_tofu_and_cards.png")

	// Check Danger Confirm Dialog + UTF-8 Boundary Toast Flood in Light Theme!
	app.ClearToasts()
	// Exact multi-byte UTF-8 boundary torture + unbroken 200-char URL!
	utf8Torture := strings.Repeat("告警边界测试", 15) + " https://super-long-unbroken-domain-name-without-spaces.internal.corp.example.com:8443/api/v2/nodes/pve-node-01/qemu/100/snapshot/rollback?ticket=PVE:root@pam:6789ABCDEF0123456789ABCDEF"
	app.ShowToastWithAction(ToastWarning, "断点续传超长告警测试", utf8Torture, "立即重试", func() {})
	for i := 1; i <= 5; i++ {
		app.ToastError(fmt.Sprintf("并发错误 #%d", i), utf8Torture)
	}
	app.RequestConfirmDialog(ConfirmRequest{
		Title:            "浅色主题高危弹窗与超长通知叠压测试",
		Message:          "检查浅色主题下警告/危险文字对比度、Type 100 英文硬编码，以及右下角超长无空格 URL Toast 是否撑破容器。",
		Impact:           "浅色主题背景上绝不能出现暗色硬编码底色或看不清的浅黄/纯白文字。",
		Severity:         dialog.SeverityWarning,
		RequireTypedText: "100",
	})
	tt.Advance(100 * time.Millisecond)
	hasActionToast := false
	for _, it := range app.ActiveToastsPeek() {
		if it.ActionLabel == "立即重试" {
			hasActionToast = true
		}
		if strings.ContainsRune(it.Message, '\uFFFD') {
			t.Fatalf("UTF-8 replacement mojibake U+FFFD found in toast message: %q", it.Message)
		}
	}
	if !hasActionToast {
		t.Fatalf("actionable toast with Retry button must NOT be evicted by passive error flood")
	}
	savePhase70Shot(t, tt, shotDir, "c20_light_theme_warning_confirm_and_toast_flood.png")
}
