// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d. Dual-licensed under MIT-No-Anthropic and MIT-NC 1.1.

package workbench

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"myterm/pkg/libvirt"
)

func disc42SplitTreeHasTab(n *SplitNode, tabID string) bool {
	if n == nil {
		return false
	}
	if n.isLeaf() {
		return n.TabID == tabID
	}
	return disc42SplitTreeHasTab(n.First, tabID) || disc42SplitTreeHasTab(n.Second, tabID)
}

func TestDisc42AllFiveFindingsEndToEndAndScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC42_SHOT_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	sockDir, err := os.MkdirTemp("/tmp", "lv42-")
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

	ubuntuXML := `<domain type='kvm'>
  <name>ubuntu-2404-prod</name>
  <uuid>44444444-5555-6666-7777-888888888888</uuid>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>4194304</currentMemory>
  <vcpu placement='static' current='4'>8</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <cpu mode='host-passthrough'/>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/ubuntu-2404-prod.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:ab:cd:01'/>
      <source network='default'/>
      <model type='virtio'/>
      <link state='up'/>
    </interface>
    <serial type='pty'><target port='0'/></serial>
    <graphics type='vnc' port='5901' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>`
	if err := md.SeedDomain(ubuntuXML, libvirt.DomainRunning, 5901, []string{"192.168.122.42"}); err != nil {
		t.Fatalf("seed ubuntu-2404-prod: %v", err)
	}

	alpineXML := `<domain type='kvm'>
  <name>alpine-headless-gw</name>
  <uuid>12121212-3434-5656-7878-909090909090</uuid>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/alpine-gw.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <serial type='pty'><target port='0'/></serial>
  </devices>
</domain>`
	if err := md.SeedDomain(alpineXML, libvirt.DomainShutoff, 0, nil); err != nil {
		t.Fatalf("seed alpine-headless-gw: %v", err)
	}

	fedoraSpiceXML := `<domain type='kvm'>
  <name>fedora-spice-ws</name>
  <uuid>99999999-aaaa-bbbb-cccc-dddddddddddd</uuid>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>8388608</currentMemory>
  <vcpu placement='static'>6</vcpu>
  <os><type arch='x86_64' machine='pc-q35-8.2'>hvm</type><boot dev='hd'/></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/fedora-spice.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <serial type='pty'><target port='0'/></serial>
    <graphics type='spice' port='5930' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>`
	if err := md.SeedDomain(fedoraSpiceXML, libvirt.DomainRunning, 0, []string{"192.168.122.55"}); err != nil {
		t.Fatalf("seed fedora-spice-ws: %v", err)
	}

	hostSSH := startHypervisorTestSSHServer(t, lvSock, nil, "Linux kvm-hypervisor-01 6.8.0-kvm\r\nr00t@kvm-hypervisor-01:~# ")
	hostIP, hostPortStr, _ := net.SplitHostPort(hostSSH.addr)
	hostPort, _ := strconv.Atoi(hostPortStr)

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.HostAutoRefresh.Set(false)

	// Connect SSH tab (password lives only in this active session, NOT in libvirt+ssh URI below)
	hostSSHURI := fmt.Sprintf("ssh://r00t:kvm123@%s:%s?host_key_policy=insecure&inject_osc=false", hostIP, hostPortStr)
	app.OpenBookmark(Bookmark{ID: "bm-live", Name: "kvm-hypervisor-01", URI: hostSSHURI})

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
		t.Fatal("expected connected SSH tab")
	}

	// =========================================================================
	// FINDING 1: Floating / Detached-OS Tab Split Never Double-Mounts into SplitRoot
	// =========================================================================
	app.FloatTab(sshTab.ID)
	tt.Advance(60 * time.Millisecond)
	if !app.IsTabFloatingPeek(sshTab.ID) {
		t.Fatal("expected sshTab to be floating")
	}

	sessMenu := &ui.Menu{}
	PopulateSessionMenu(sessMenu, app)
	// Programmatic SplitWorkspaceDirection on a floating tab must dock it back first (never double-mounted)
	splitClone := app.SplitWorkspaceDirection(sshTab, SplitRight)
	tt.Advance(60 * time.Millisecond)
	if app.IsTabFloatingPeek(sshTab.ID) {
		t.Fatal("Finding 1 regression: sshTab remained floating while mounted into SplitRoot")
	}
	if !disc42SplitTreeHasTab(app.SplitRoot.Peek(), sshTab.ID) {
		t.Fatal("expected docked sshTab to be in SplitRoot after SplitWorkspaceDirection")
	}
	if splitClone != nil && splitClone.ID != sshTab.ID {
		app.CloseTab(splitClone.ID)
	}
	app.CloseWorkspaceSplit()
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// FINDING 2: KVM Studio VM Selection Immediately Syncs Right-Sidebar Host Info + Per-VM CPU% Delta
	// =========================================================================
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelHost)
	tt.Advance(40 * time.Millisecond)

	// Use a credential-free libvirt+ssh URI (no password, no ssh_bookmark) so all RPCs rely on bound sshTab
	passwordlessLVURI := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
		Scheme:     "libvirt+ssh",
		IsSSH:      true,
		SSHHost:    hostIP,
		SSHPort:    hostPort,
		SSHUser:    "r00t",
		DriverMode: "system",
	})
	kvmTab := app.OpenKVMWorkbenchTab(passwordlessLVURI, sshTab, "ubuntu-2404-prod")
	if kvmTab == nil {
		t.Fatal("expected non-nil KVM Studio tab")
	}
	st := getKVMStudioForTab(kvmTab)

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !st.Loading.Peek() && len(st.Domains.Peek()) >= 3 && kvmTab.HostInfo.Peek().Hostname == "ubuntu-2404-prod" {
			break
		}
	}
	if got := kvmTab.HostInfo.Peek().Hostname; got != "ubuntu-2404-prod" {
		t.Fatalf("expected initial Right-Sidebar HostInfo VM 'ubuntu-2404-prod', got %q (err=%s)", got, kvmTab.HostInfo.Peek().ErrorText)
	}

	// Click "VM alpine-headless-gw" in the GUI while HostAutoRefresh is disabled!
	tt.Click("VM alpine-headless-gw")
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if kvmTab.HostInfo.Peek().Hostname == "alpine-headless-gw" && !kvmTab.HostProbing.Peek() {
			break
		}
	}
	if got := kvmTab.HostInfo.Peek().Hostname; got != "alpine-headless-gw" {
		t.Fatalf("Finding 2 regression: Right-Sidebar HostInfo remained stuck on %q after selecting alpine-headless-gw", got)
	}
	if kvmTab.HostInfo.Peek().KVM == nil || kvmTab.HostInfo.Peek().KVM.StateText != "SHUT OFF" {
		t.Fatalf("expected Right-Sidebar HostInfo state SHUT OFF for alpine-headless-gw, got %+v", kvmTab.HostInfo.Peek().KVM)
	}
	savePhase70Shot(t, tt, shotDir, "disc42_01_kvm_vm_switch_right_sidebar_synced.png")

	// Verify per-VM CPU delta baseline isolation on HostDeltaState across VM switches
	lvConn, err := libvirt.Connect(context.Background(), libvirt.ConnectOptions{SocketPath: lvSock})
	if err != nil {
		t.Fatalf("direct libvirt connect: %v", err)
	}
	defer lvConn.Close()

	delta := NewHostDeltaState()
	t0 := time.Now()
	_ = collectKVMVMTelemetry(context.Background(), lvConn, "ubuntu-2404-prod", "hostA", delta, t0)
	// Artificially seed high prior CPU time for ubuntu-2404-prod, then switch to fedora-spice-ws
	delta.mu.Lock()
	delta.prevVMKey = "hostA|ubuntu-2404-prod"
	delta.prevVMCPUTimeNanos = 10_000_000
	delta.prevVMCPUSampleT = t0
	delta.mu.Unlock()

	snapFedora1 := collectKVMVMTelemetry(context.Background(), lvConn, "fedora-spice-ws", "hostA", delta, t0.Add(100*time.Millisecond))
	if snapFedora1.KVM == nil || snapFedora1.KVM.HasCPUPct {
		t.Fatalf("Finding 2 regression: switching VMs must reset CPU delta baseline (got HasCPUPct=%v, pct=%v)", snapFedora1.KVM != nil && snapFedora1.KVM.HasCPUPct, math.Round(snapFedora1.CPUUsagePct))
	}

	// =========================================================================
	// FINDING 5: SetLanguage Re-Localizes Open TabKindKVM Titles & Subtitles
	// =========================================================================
	localKVMTab := app.OpenKVMWorkbenchTab("libvirt://local/system", nil, "")
	tt.Advance(60 * time.Millisecond)
	if !strings.Contains(localKVMTab.Title.Peek(), "KVM 虚拟化") {
		t.Fatalf("expected zh-CN KVM title, got %q", localKVMTab.Title.Peek())
	}
	app.SetLanguage("en")
	tt.Advance(80 * time.Millisecond)
	if strings.Contains(st.HostSummary.Peek(), "宿主机") || !strings.Contains(st.HostSummary.Peek(), "Host:") {
		t.Fatalf("expected KVM HostSummary pill re-localized to English, got %q", st.HostSummary.Peek())
	}
	if !strings.Contains(kvmTab.Title.Peek(), "KVM Studio") {
		t.Fatalf("Finding 5 regression: remote TabKindKVM title not re-localized to English: %q", kvmTab.Title.Peek())
	}
	if localKVMTab.Title.Peek() != "KVM Studio" {
		t.Fatalf("Finding 5 regression: local TabKindKVM title not re-localized to 'KVM Studio', got %q", localKVMTab.Title.Peek())
	}
	if !strings.Contains(localKVMTab.Subtitle.Peek(), "Local Libvirt") {
		t.Fatalf("Finding 5 regression: local TabKindKVM subtitle not re-localized to English, got %q", localKVMTab.Subtitle.Peek())
	}
	app.SetActiveTab(kvmTab.ID)
	tt.Advance(60 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Disc42 English Re-Localized KVM Studio")
	savePhase70Shot(t, tt, shotDir, "disc42_02_kvm_relocalized_english_title_and_subtitle.png")
	app.CloseTab(localKVMTab.ID)
	app.SetLanguage("zh-CN")
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// FINDING 3: SPICE Dual-Mode Dialog Preserves Bound SSH Context & Surfaces Reboot Errors
	// =========================================================================
	aux := app.ensureKVMAux()
	app.OpenKVMSPICECompatModalWithContext(st, sshTab, nil, passwordlessLVURI, "fedora-spice-ws", libvirt.DomainGraphics{
		Type:   "spice",
		Port:   5930,
		Listen: "127.0.0.1",
	})
	tt.Advance(80 * time.Millisecond)
	if !aux.SPICEOpen.Peek() {
		t.Fatal("expected SPICE modal to open")
	}

	// Click "Enable Embedded VNC" -> must succeed over bound sshTab even though passwordlessLVURI has no SSH password!
	tt.Click(app.T("kvm.btn_enable_vnc"))
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !aux.SPICEBusy.Peek() && (aux.SPICENeedReboot.Peek() || aux.SPICEError.Peek() != "") {
			break
		}
	}
	if !aux.SPICENeedReboot.Peek() {
		t.Fatalf("Finding 3 regression: Enable Embedded VNC over bound SSH tab failed (err=%q, banner=%q)", aux.SPICEError.Peek(), app.StatusBanner.Peek())
	}

	// Now point SPICEVMName at a non-existent domain to simulate a reboot failure and verify the dialog stays open and surfaces the error!
	aux.SPICEVMName.Set("missing-vm-during-reboot")
	tt.Advance(40 * time.Millisecond)
	tt.Click(app.T("kvm.btn_reboot_open_vnc"))
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !aux.SPICEBusy.Peek() && aux.SPICEError.Peek() != "" {
			break
		}
	}
	if !aux.SPICEOpen.Peek() {
		t.Fatal("Finding 3 regression: SPICE dialog silently closed despite reboot error")
	}
	if aux.SPICEError.Peek() == "" || !strings.Contains(app.StatusBanner.Peek(), "Reboot VM failed:") {
		t.Fatalf("Finding 3 regression: expected reboot failure surfaced in modal & StatusBanner, got modalErr=%q banner=%q", aux.SPICEError.Peek(), app.StatusBanner.Peek())
	}
	savePhase70Shot(t, tt, shotDir, "disc42_03_spice_modal_reboot_error_surfaced.png")
	aux.SPICEOpen.Set(false)
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// FINDING 4: Tab Strip + and v Buttons Stay Visible & Clickable Outside s.Overflow(s.Clip)
	// =========================================================================
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	for i := 1; i <= 12; i++ {
		tb := app.newBlankTab(fmt.Sprintf("prod-gateway-cluster-node-%02d", i), "ssh", "ssh://root@10.0.0.1:22", "#10b981", ViewModeVT)
		tb.Connecting.Set(false)
		app.mountTab(tb)
	}
	tt.Advance(80 * time.Millisecond)

	beforeCnt := len(app.Tabs.Peek())
	mb, ok := tt.Find("New Session Menu")
	if !ok {
		t.Fatal("Finding 4 regression: 'New Session Menu' chevron button not found in tab strip")
	}
	if mb.W <= 10 || mb.X <= 0 || mb.X+mb.W > 1440 {
		t.Fatalf("Finding 4 regression: 'New Session Menu' button clipped or out of viewport bounds: %+v", mb)
	}
	plusTooltip := app.T("menu.new_shell") + " (Ctrl+Shift+T)"
	pb, ok := tt.Find(plusTooltip)
	if !ok {
		t.Fatalf("Finding 4 regression: '+' New Shell button (%q) not found", plusTooltip)
	}
	if pb.W <= 10 || pb.X <= 0 || pb.X+pb.W > mb.X+4 {
		t.Fatalf("Finding 4 regression: '+' button clipped or overlapping chevron: plus=%+v chevron=%+v", pb, mb)
	}
	savePhase70Shot(t, tt, shotDir, "disc42_04_dense_tabs_plus_and_menu_unclipped.png")

	tt.Click(plusTooltip)
	tt.Advance(60 * time.Millisecond)
	if len(app.Tabs.Peek()) != beforeCnt+1 {
		t.Fatalf("expected clicking unclipped '+' button to open a new shell tab, count stayed %d", len(app.Tabs.Peek()))
	}
}
