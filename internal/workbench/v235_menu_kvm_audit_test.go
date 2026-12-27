// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d. Dual-licensed under MIT-No-Anthropic and MIT-NC 1.1.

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

	"github.com/egoist/mygo/ui"
	"myterm/pkg/libvirt"
)

func TestV235MenuAndKVMStudioAuditRegression(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V235_SHOT_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	sockDir, err := os.MkdirTemp("/tmp", "lv235-")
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
  <os>
    <type arch='x86_64' machine='pc-q35-8.2'>hvm</type>
    <boot dev='hd'/>
    <boot dev='cdrom'/>
    <bootmenu enable='yes'/>
  </os>
  <cpu mode='host-passthrough'/>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/ubuntu-2404-prod.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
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
    <graphics type='vnc' port='5901' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>`
	if err := md.SeedDomain(ubuntuXML, libvirt.DomainRunning, 5901, []string{"192.168.122.42"}); err != nil {
		t.Fatalf("seed ubuntu-2404-prod: %v", err)
	}

	headlessXML := `<domain type='kvm'>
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
	if err := md.SeedDomain(headlessXML, libvirt.DomainShutoff, 0, nil); err != nil {
		t.Fatalf("seed alpine-headless-gw: %v", err)
	}

	hostSSH := startHypervisorTestSSHServer(t, lvSock, nil, "Linux kvm-hypervisor-01 6.8.0-kvm\r\nr00t@kvm-hypervisor-01:~# ")
	hostIP, hostPortStr, _ := net.SplitHostPort(hostSSH.addr)
	hostPort, _ := strconv.Atoi(hostPortStr)

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	// 1. Verify URI redaction and host deduplication never leak cleartext credentials
	rawWithSecret := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
		Scheme:        "libvirt+ssh",
		IsSSH:         true,
		SSHHost:       hostIP,
		SSHPort:       hostPort,
		SSHUser:       "r00t",
		SSHPassword:   "kvm123",
		SSHBookmarkID: "bm-kvm-host",
		DriverMode:    "system",
	})
	rawWithoutSecret := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
		Scheme:     "libvirt+ssh",
		IsSSH:      true,
		SSHHost:    hostIP,
		SSHPort:    hostPort,
		SSHUser:    "r00t",
		DriverMode: "system",
	})
	if canonicalLibvirtHostDedupKey(rawWithSecret) != canonicalLibvirtHostDedupKey(rawWithoutSecret) {
		t.Fatalf("expected identical dedup keys across credentialed and non-credentialed URIs")
	}
	redacted := formatRedactedLibvirtEndpoint(app, rawWithSecret)
	if strings.Contains(redacted, "kvm123") {
		t.Fatalf("formatRedactedLibvirtEndpoint leaked cleartext password: %q", redacted)
	}

	// 2. Connect SSH tab and open KVM Studio Workbench
	hostSSHURI := fmt.Sprintf("ssh://r00t:kvm123@%s:%s?host_key_policy=insecure&inject_osc=false", hostIP, hostPortStr)
	hostBM := Bookmark{ID: "bm-kvm-host", Name: "kvm-hypervisor-01", Folder: "KVM Cluster", URI: hostSSHURI}
	app.BookmarkFolders.Set([]string{"KVM Cluster"})
	app.Bookmarks.Set([]Bookmark{hostBM})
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
		t.Fatal("expected connected SSH tab")
	}

	kvmTab := app.OpenKVMWorkbenchTab(rawWithSecret, sshTab, "ubuntu-2404-prod")
	if kvmTab == nil || getKVMStudioForTab(kvmTab) == nil {
		t.Fatal("expected KVM Studio tab")
	}
	st := getKVMStudioForTab(kvmTab)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !st.Loading.Peek() && len(st.Domains.Peek()) >= 2 {
			break
		}
	}
	if len(st.Domains.Peek()) < 2 {
		t.Fatalf("expected >= 2 domains in KVM Studio, got %d (err=%s)", len(st.Domains.Peek()), st.ErrorText.Peek())
	}
	if tt.HasText("kvm123") {
		t.Fatal("KVM Studio rendered cleartext SSH password on screen")
	}
	if strings.Contains(kvmTab.Subtitle.Peek(), "kvm123") {
		t.Fatalf("KVM tab subtitle leaked cleartext SSH password: %q", kvmTab.Subtitle.Peek())
	}

	// Capture screenshots across Overview, Compute, Storage, Network, and Display tabs
	st.InspectorTab.Set("overview")
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Overview KPI Strip")
	savePhase70Shot(t, tt, shotDir, "v235_01_kvm_overview_kpi.png")

	st.InspectorTab.Set("compute")
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Compute & Boot Tab")
	savePhase70Shot(t, tt, shotDir, "v235_02_kvm_compute_boot.png")

	st.InspectorTab.Set("storage")
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Storage & Attach Existing Disk Tab")
	savePhase70Shot(t, tt, shotDir, "v235_03_kvm_storage_unclipped_selects.png")

	st.InspectorTab.Set("network")
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Network & Port Forward Tab")
	savePhase70Shot(t, tt, shotDir, "v235_04_kvm_network_tab.png")

	st.SelectedVM.Set("alpine-headless-gw")
	st.InspectorTab.Set("display")
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Display Headless Tab")
	savePhase70Shot(t, tt, shotDir, "v235_05_kvm_display_headless_tab.png")

	// 3. Verify all 5 top menus across all 4 locales + floating window dock-all-back action
	app.FloatPanel(PanelPacket)
	tt.Advance(60 * time.Millisecond)
	if !app.HasAnyFloatingOrDetachedWindowsPeek() {
		t.Fatal("expected HasAnyFloatingOrDetachedWindowsPeek() == true when PanelPacket is floating")
	}

	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(loc)
		tt.Advance(40 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "V235 KVM Studio locale="+loc)

		m1 := &ui.Menu{}
		PopulateSessionMenu(m1, app)
		m2 := &ui.Menu{}
		PopulateViewMenu(m2, app)
		m3 := &ui.Menu{}
		PopulatePanelsMenu(m3, app)
		m4 := &ui.Menu{}
		PopulateToolsMenu(m4, app)
		m5 := &ui.Menu{}
		PopulateHelpMenu(m5, app)
	}

	app.SetLanguage("zh-CN")
	app.DockAllFloatingAndDetachedBack()
	tt.Advance(60 * time.Millisecond)
	if app.HasAnyFloatingOrDetachedWindowsPeek() {
		t.Fatal("expected HasAnyFloatingOrDetachedWindowsPeek() == false after DockAllFloatingAndDetachedBack()")
	}
}
