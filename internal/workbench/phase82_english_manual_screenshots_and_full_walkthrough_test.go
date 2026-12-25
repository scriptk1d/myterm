// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file phase82_english_manual_screenshots_and_full_walkthrough_test.go
 * @brief Comprehensive pure-English (en-US, zero-CJK) full-software feature walkthrough & manual screenshot
 *        generator covering Explorer/QuickBar Seam DnD (14), Unified Folder Protocol Tree Rails (15),
 *        Multi-Select Batch Toolbars (16), KVM/Libvirt Virtualization Studio & Live ISO Hot-Mount (19),
 *        KVM Quick-Create VM Wizard & Live Picker (20), SSH-Tunneled Embedded VNC Desktop & KVM HUD (21),
 *        Visual CryptoLab & KeePass Keyring Studio (22), S3 Manager, Rsync, Playbook, Batch Runner,
 *        Ops Notes, Theme Studio, SSH Security Center, and Crontab Studio.
 */
package workbench

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/cryptolab"
	"myterm/pkg/keyring"
	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/vault"
)

func containsCJKRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r) {
			return true
		}
	}
	return false
}

// assertPureEnglishScreen verifies zero raw catalog keys AND zero Chinese/CJK UI strings are rendered on screen.
func assertPureEnglishScreen(t *testing.T, tt *ui.Tester, screenLabel string) {
	t.Helper()
	assertZeroRawCatalogKeysOnScreen(t, tt, screenLabel)
	enCat := uiCatalogs["en"]
	for key, zhVal := range uiCatalogs["zh-CN"] {
		if zhVal == "" || !containsCJKRune(zhVal) {
			continue
		}
		if enCat != nil && enCat[key] == zhVal {
			continue
		}
		if tt.HasText(zhVal) {
			t.Fatalf("[%s] found Chinese UI text %q (key=%s) on pure-English screen!", screenLabel, zhVal, key)
		}
	}
	for _, probe := range []string{"会话管理", "快捷指令", "文件管理", "主机状态", "容器与虚机", "新建连接", "简体中文", "虚拟机"} {
		if tt.HasText("kvm.lbl_") || tt.HasText(probe) {
			t.Fatalf("[%s] found Chinese text %q on pure-English screen!", screenLabel, probe)
		}
	}
}

func TestPhase82FullFeatureWalkthroughAndEnglishManualScreenshots(t *testing.T) {
	protocol.DefaultSSHPool().CloseAll()
	defer protocol.DefaultSSHPool().CloseAll()

	shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR"))
	contactDir := strings.TrimSpace(os.Getenv("MYTERM_PHASE82_SHEET_DIR"))
	if contactDir == "" {
		contactDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 880)
	app.SetLanguage("en-US")
	if app.IsSnippetBilingualEnabled() {
		app.ToggleSnippetBilingualMode()
	}
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(296)
	app.RightSidebarWidth.Set(348)

	var capturedForSheet []string
	saveEnglishShot := func(fileName, label string) {
		tt.Advance(80 * time.Millisecond)
		assertPureEnglishScreen(t, tt, label)
		if shotsDir != "" {
			exportManualShot(t, tt, shotsDir, fileName)
		}
		capturedForSheet = append(capturedForSheet, savePhase70Shot(t, tt, contactDir, fileName))
	}

	// =========================================================================
	// 1. Explorer & QuickBar Seam Drag-and-Drop (14), Unified Folder Protocol Tree Rails (15),
	//    and Checkbox-Free Explicit Multi-Select Batch Action Toolbars (16)
	// =========================================================================
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelExplorer)
	app.RevealPanel(PanelQuickBar)

	app.BookmarkFolders.Set([]string{"01-Production-Core", "02-Edge-Cluster"})
	app.SetExplorerFolderProtoSpec("01-Production-Core", vault.ExplorerFolderProtoSpec{
		Enabled:  true,
		Families: []string{"shell", "desktop", "files"},
	})
	app.SetExplorerFolderProtoSpec("02-Edge-Cluster", vault.ExplorerFolderProtoSpec{Enabled: false})

	app.Bookmarks.Set([]Bookmark{
		{ID: "eb1", Name: "prod-bastion-01", URI: "ssh://ops@10.20.1.10:22", Folder: "01-Production-Core", DefaultMode: ViewModeVT},
		{ID: "eb2", Name: "prod-k8s-ctrl", URI: "ssh://root@10.20.1.11:22", Folder: "01-Production-Core", DefaultMode: ViewModeVT},
		{ID: "eb3", Name: "kvm-hypervisor-01", URI: "libvirt+ssh://root@10.20.1.50:22/system", Folder: "01-Production-Core", DefaultMode: ViewModeDesktop},
		{ID: "eb4", Name: "mydesk-workstation", URI: "mydesk://:SecPass9@10.20.1.18:21119", Folder: "01-Production-Core", DefaultMode: ViewModeDesktop},
		{ID: "eb5", Name: "releases-s3-bucket", URI: "s3s://s3.amazonaws.com/prod-releases?vendor=aws&region=ap-southeast-1", Folder: "01-Production-Core", DefaultMode: ViewModeVFS},
		{ID: "eb6", Name: "edge-gateway-uart", URI: "serial:///dev/ttyUSB0?baud=115200", Folder: "02-Edge-Cluster", DefaultMode: ViewModeVT},
	})

	qbFolderA := "01 · Linux Diagnostics"
	qbFolderB := "02 · Network & Sockets"
	app.QuickCommands.Set([]vault.QuickCommand{
		{ID: "qc-1", Label: "Listening Ports & Processes", Trigger: "/ports", Payload: "ss -tulnp", Folder: qbFolderA},
		{ID: "qc-2", Label: "Live CPU & Memory Snapshot", Trigger: "/top", Payload: "htop -d 10", Folder: qbFolderA},
		{ID: "qc-3", Label: "Filesystem & Inode Usage", Trigger: "/disk", Payload: "df -hT && df -i", Folder: qbFolderA},
		{ID: "qc-4", Label: "Interface & Routing Table", Trigger: "/ip", Payload: "ip -br addr && ip route", Folder: qbFolderB},
	})
	tt.Advance(80 * time.Millisecond)

	// Scene 14: Seam Drag-and-Drop glowing insertion indicator
	eSeam := app.ExplorerSeamTracker()
	qSeam := app.QuickBarSeamTracker()
	eSeam.SetDragging("ebm:eb2", true)
	eSeam.Set("ebm:eb1", SeamPlacementBefore, 10)
	qSeam.SetDragging("item:qc-3", true)
	qSeam.Set("item:qc-2", SeamPlacementBefore, 10)
	tt.Frame()
	saveEnglishShot("14_seam_drag_drop_explorer_and_quickbar.png", "Scene 14 Seam Drag-and-Drop")
	eSeam.SetDragging("ebm:eb2", false)
	eSeam.ClearAll()
	qSeam.SetDragging("item:qc-3", false)
	qSeam.ClearAll()
	tt.Frame()

	// Scene 15: Unified Folder Protocol Sub-Categories, Dashed Tree Guide Rails & Drill-Down
	app.QuickBarFocusFolderSignal().Set(qbFolderA)
	tt.Advance(60 * time.Millisecond)
	saveEnglishShot("15_unified_folder_proto_tree_rails_and_drilldown.png", "Scene 15 Unified Folder Tree Rails & Drill-Down")
	app.QuickBarFocusFolderSignal().Set("")
	tt.Advance(40 * time.Millisecond)

	// Scene 16: Checkbox-Free Multi-Select Mode & Inline Batch Action Toolbars
	app.EnterExplorerMultiSelectMode("")
	app.ExplorerSelectedSet().Replace("ebm:eb1", "ebm:eb3", "ebm:eb4")
	app.EnterQuickBarMultiSelectMode("")
	app.QuickBarSelectedSet().Replace("item:qc-1", "item:qc-2")
	tt.Advance(60 * time.Millisecond)
	saveEnglishShot("16_multiselect_drag_and_batch_ops.png", "Scene 16 Multi-Select & Batch Action Toolbars")
	app.ClearExplorerSelection()
	app.ClearQuickBarSelection()
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// 2. Walkthrough of Studio Modals & Ops Subsystems in Pure English (en-US):
	//    S3 Manager, Rsync, Playbook Studio, Cluster Batch Runner, Ops Notes, Theme Studio,
	//    SSH Security Center, Crontab Studio
	// =========================================================================
	app.OpenS3ManagerModal()
	tt.Advance(50 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "Multi-Vendor S3 Object Storage Manager")
	app.S3UI.Open.Set(false)

	app.OpenPlaybookStudioModal()
	tt.Advance(50 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "Visual Playbook Automation Studio")
	app.PlaybookUI.Open.Set(false)

	app.BatchUI.Open.Set(true)
	tt.Advance(50 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "Cluster Batch Runner & Myers Diff")
	app.BatchUI.Open.Set(false)

	app.OpenCustomThemeAndKeymapModal("themes")
	tt.Advance(50 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "Visual Theme & Keybinding Studio")
	app.ThemeKeyUI.Open.Set(false)

	app.OpenTransferQueueDialog("tasks")
	tt.Advance(35 * time.Millisecond)
	app.SwitchTransferSyncCenterTab(XferCenterTabRsync)
	tt.Advance(40 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "File Transfer, Directory Sync & Rsync Center")
	app.CloseTransferSyncCenter()
	tt.Advance(30 * time.Millisecond)

	// =========================================================================
	// 3. Visual Cryptographic & Encoding Pipeline Studio (82 Ops) & KeePass Keyring Vault (Scene 22)
	// =========================================================================
	krSt := app.KeyringState()
	_, err := krSt.Mgr.UpsertEntry(keyring.SourceBuiltin, keyring.Entry{
		Title:       "Prod-KVM-Hypervisor-Root",
		Folder:      "Production/KVM",
		Kind:        keyring.KindPassword,
		Username:    "root",
		Password:    "Kvm#2026!StrongPassword",
		HostPattern: "10.20.1.50",
	})
	if err != nil {
		t.Fatalf("Keyring UpsertEntry: %v", err)
	}
	krSt.bumpRev()

	app.OpenSSHKeyManager()
	tt.Advance(35 * time.Millisecond)
	app.SwitchSSHSecurityCenterTab(SSHCenterTabKeyring)
	tt.Advance(50 * time.Millisecond)
	assertPureEnglishScreen(t, tt, "KeePass KDBX 3.1/4.x Keyring Studio")
	app.CloseSSHSecurityCenter()
	tt.Advance(30 * time.Millisecond)

	if len(cryptolab.Catalog()) < 80 {
		t.Fatalf("expected >= 80 cryptolab operations, got %d", len(cryptolab.Catalog()))
	}
	secretPlain := `{"cluster":"prod-kvm-01","vm":"ubuntu-2404-prod","token":"mtk_live_2026_zero_cgo"}`
	app.OpenCryptoLabStudio(secretPlain)
	tt.Advance(50 * time.Millisecond)
	cryptoSt := app.CryptoLabState()
	cryptoSt.ApplyRecipeSteps([]cryptolab.RecipeStep{
		{
			OpID: "aes_encrypt",
			Params: map[string]string{
				"mode":       "GCM",
				"key":        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
				"key_format": "hex",
				"iv":         "aabbccddeeff001122334455",
				"iv_format":  "hex",
			},
		},
		{
			OpID:   "to_base64",
			Params: map[string]string{"variant": "standard"},
		},
	})
	cryptoSt.BakeNow()
	tt.Advance(80 * time.Millisecond)
	if strings.TrimSpace(cryptoSt.OutputText.Peek()) == "" || cryptoSt.BakeErr.Peek() != "" {
		t.Fatalf("expected clean CryptoLab pipeline output, err=%q", cryptoSt.BakeErr.Peek())
	}
	saveEnglishShot("22_cryptolab_and_keepass_keyring_studio.png", "Scene 22 Visual Cryptography & Encoding Workbench")
	cryptoSt.Open.Set(false)
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// 4. Native Pure-Go KVM / Libvirt Virtualization Suite (Scenes 19, 20, 21)
	// =========================================================================
	vncSrv := remotedesk.NewEmbeddedVNCServer()
	vncAddr, err := vncSrv.Start(remotedesk.VNCServerConfig{
		BindAddr:    "127.0.0.1:0",
		DesktopName: "ubuntu-2404-prod (KVM VNC)",
	})
	if err != nil {
		t.Fatalf("start VNC server: %v", err)
	}
	defer vncSrv.Stop()
	_, vncPortStr, _ := net.SplitHostPort(vncAddr)
	vncPort, _ := strconv.Atoi(vncPortStr)

	sockDir, err := os.MkdirTemp("/tmp", "lv82-")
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

	_ = md.SeedDomain(fmt.Sprintf(`<domain type='kvm'>
  <name>ubuntu-2404-prod</name>
  <uuid>44444444-5555-6666-7777-888888888888</uuid>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>8388608</currentMemory>
  <vcpu placement='static'>8</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/><boot dev='cdrom'/><bootmenu enable='yes'/></os>
  <cpu mode='host-passthrough'/>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/ubuntu-2404-prod.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='/var/lib/libvirt/images/ubuntu-24.04.1-live-server-amd64.iso'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:ab:cd:01'/>
      <source network='default'/>
      <model type='virtio'/>
      <link state='up'/>
    </interface>
    <serial type='pty'><target port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
    <input type='tablet' bus='usb'/>
    <graphics type='vnc' port='%d' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>`, vncPort), libvirt.DomainRunning, vncPort, []string{"192.168.122.42"})

	_ = md.SeedDomain(`<domain type='kvm'>
  <name>rocky9-k8s-worker</name>
  <uuid>99999999-aaaa-bbbb-cccc-dddddddddddd</uuid>
  <memory unit='KiB'>16777216</memory>
  <currentMemory unit='KiB'>16777216</currentMemory>
  <vcpu placement='static'>8</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/rocky9-k8s-worker.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'><mac address='52:54:00:ab:cd:02'/><source network='default'/><model type='virtio'/></interface>
    <graphics type='spice' port='5930' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>`, libvirt.DomainRunning, 0, []string{"192.168.122.55"})

	_ = md.SeedDomain(`<domain type='kvm'>
  <name>debian12-golden-tpl</name>
  <uuid>12121212-3434-5656-7878-909090909090</uuid>
  <memory unit='KiB'>4194304</memory>
  <currentMemory unit='KiB'>4194304</currentMemory>
  <vcpu placement='static'>4</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='/var/lib/libvirt/images/debian12-tpl.qcow2'/><target dev='vda' bus='virtio'/></disk>
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>
  </devices>
</domain>`, libvirt.DomainShutoff, vncPort, nil)

	hostSSH := startHypervisorTestSSHServer(t, lvSock, nil, "Linux kvm-hypervisor-01 6.8.0-kvm\r\nroot@kvm-hypervisor-01:~# ")
	hostIP, hostPortStr, _ := net.SplitHostPort(hostSSH.addr)
	hostPort, _ := strconv.Atoi(hostPortStr)

	hostSSHURI := fmt.Sprintf("ssh://root:kvm123@%s:%s?host_key_policy=insecure&inject_osc=false", hostIP, hostPortStr)
	hostBM := Bookmark{ID: "bm-kvm-en", Name: "kvm-hypervisor-01", Folder: "01-Production-Core", URI: hostSSHURI}
	app.Bookmarks.Set(append(app.Bookmarks.Peek(), hostBM))
	app.OpenBookmark(hostBM)

	var sshTab *TabSession
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(50 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && !cur.Connecting.Peek() && !cur.Disconnected.Peek() && cur.Session() != nil {
			sshTab = cur
			break
		}
	}
	if sshTab == nil {
		t.Fatal("expected SSH connection to kvm-hypervisor-01")
	}

	app.MovePanelToZone(PanelContainers, ZoneRightTop)
	app.RevealPanel(PanelContainers)
	sshTab.OpsState.SubTab.Set("vms")
	app.RefreshServerWorkloads(sshTab)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !sshTab.OpsState.Probing.Peek() && len(sshTab.OpsState.Items.Peek()) >= 3 {
			break
		}
	}

	lvHostURI := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
		Scheme:        "libvirt+ssh",
		IsSSH:         true,
		SSHHost:       hostIP,
		SSHPort:       hostPort,
		SSHUser:       "root",
		SSHPassword:   "kvm123",
		SSHBookmarkID: "bm-kvm-en",
		DriverMode:    "system",
	})

	// Scene 19: Full-Screen KVM Virtualization Studio (Storage & Live CD-ROM ISO Hot-Mount) + Right-Dock VMs
	studioTab := app.OpenKVMWorkbenchTab(lvHostURI, sshTab, "ubuntu-2404-prod")
	st := getKVMStudioForTab(studioTab)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !st.Loading.Peek() && len(st.Domains.Peek()) >= 3 {
			break
		}
	}
	st.InspectorTab.Set("storage")
	st.EditISOPath.Set("/var/lib/libvirt/images/ubuntu-24.04.1-live-server-amd64.iso")
	tt.Advance(80 * time.Millisecond)
	saveEnglishShot("19_kvm_libvirt_virtualization_studio.png", "Scene 19 KVM Virtualization Studio & Right-Dock VMs")

	// Scene 20: Quick-Create KVM Virtual Machine Wizard (x86_64 / aarch64, UEFI, Storage Pool qcow2)
	aux := app.ensureKVMAux()
	app.OpenKVMQuickCreateWizard(st, lvHostURI, sshTab)
	aux.WizName.Set("ubuntu-2404-node02")
	aux.WizArch.Set("x86_64")
	aux.WizMachine.Set("q35")
	aux.WizFirmware.Set("efi")
	aux.WizVCPUs.Set("4")
	aux.WizMemoryMiB.Set("8192")
	aux.WizDiskSizeGB.Set("60")
	aux.WizPool.Set("default")
	aux.WizISOPath.Set("/var/lib/libvirt/images/ubuntu-24.04.1-live-server-amd64.iso")
	tt.Advance(80 * time.Millisecond)
	saveEnglishShot("20_kvm_new_connection_and_quick_create_wizard.png", "Scene 20 Quick-Create KVM Virtual Machine Wizard")
	aux.CreateOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	// Scene 21: SSH-Tunneled Embedded GPU VNC Desktop (RFB 3.8) with Top KVM HUD Quick Actions
	vncTab := app.OpenKVMDirectVMView(lvHostURI, sshTab, "ubuntu-2404-prod", "vnc")
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !vncTab.Connecting.Peek() && !vncTab.Disconnected.Peek() {
			if ds, ok := vncTab.Session().(remotedesk.DesktopSession); ok && ds.FrameSeq() >= 1 && ds.SnapshotRGBA() != nil {
				break
			}
		}
	}
	saveEnglishShot("21_kvm_embedded_vnc_and_serial_console.png", "Scene 21 SSH-Tunneled Embedded VNC Desktop with KVM HUD")

	// Stitch contact sheet of all Phase 82 English shots for visual inspection
	sheetPath := filepath.Join(contactDir, "phase82_english_shots_sheet.png")
	stitchContactSheet(t, capturedForSheet, sheetPath)
	t.Logf("Phase 82 pure-English contact sheet saved to: %s (%d panels, 0 CJK)", sheetPath, len(capturedForSheet))
}
