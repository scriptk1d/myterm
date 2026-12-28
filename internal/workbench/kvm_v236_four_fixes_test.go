// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
)

type recordedVNCWireKey struct {
	isQEMUExt bool
	down      bool
	keysym    uint32
	keycode   uint32
}

func startQEMUExtKeyTestVNCServer(t *testing.T) (int, func() []recordedVNCWireKey) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test VNC: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu     sync.Mutex
		events []recordedVNCWireKey
	)

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("RFB 003.008\n"))
				var ver [12]byte
				if _, err := io.ReadFull(c, ver[:]); err != nil {
					return
				}
				_, _ = c.Write([]byte{1, 1})
				var sec [1]byte
				if _, err := io.ReadFull(c, sec[:]); err != nil {
					return
				}
				var okBuf [4]byte
				_, _ = c.Write(okBuf[:])
				var shared [1]byte
				if _, err := io.ReadFull(c, shared[:]); err != nil {
					return
				}

				const w, h = 640, 360
				var initMsg [24 + 14]byte
				binary.BigEndian.PutUint16(initMsg[0:2], w)
				binary.BigEndian.PutUint16(initMsg[2:4], h)
				initMsg[4] = 32
				initMsg[5] = 24
				initMsg[7] = 1
				binary.BigEndian.PutUint16(initMsg[8:10], 255)
				binary.BigEndian.PutUint16(initMsg[10:12], 255)
				binary.BigEndian.PutUint16(initMsg[12:14], 255)
				initMsg[14] = 16
				initMsg[15] = 8
				binary.BigEndian.PutUint32(initMsg[20:24], 14)
				copy(initMsg[24:], "QEMU-VNC-Guest")
				_, _ = c.Write(initMsg[:])

				sentInitial := false
				var mt [1]byte
				for {
					if _, err := io.ReadFull(c, mt[:]); err != nil {
						return
					}
					switch mt[0] {
					case 0:
						var pad [19]byte
						_, _ = io.ReadFull(c, pad[:])
					case 2:
						var hdr [3]byte
						if _, err := io.ReadFull(c, hdr[:]); err != nil {
							return
						}
						n := int(binary.BigEndian.Uint16(hdr[1:3]))
						_, _ = io.ReadFull(c, make([]byte, n*4))
					case 3:
						var req [9]byte
						if _, err := io.ReadFull(c, req[:]); err != nil {
							return
						}
						if !sentInitial {
							sentInitial = true
							// Send 2 rectangles: (1) Raw 640x360 dark-teal desktop, (2) QEMU Extended Key Event (-258)
							rawPixels := make([]byte, w*h*4)
							for i := 0; i < len(rawPixels); i += 4 {
								rawPixels[i+0] = 0x38
								rawPixels[i+1] = 0x26
								rawPixels[i+2] = 0x16
								rawPixels[i+3] = 0xFF
							}
							pkt := make([]byte, 4+12+len(rawPixels)+12)
							pkt[0] = 0
							binary.BigEndian.PutUint16(pkt[2:4], 2)
							binary.BigEndian.PutUint16(pkt[4:6], 0)
							binary.BigEndian.PutUint16(pkt[6:8], 0)
							binary.BigEndian.PutUint16(pkt[8:10], w)
							binary.BigEndian.PutUint16(pkt[10:12], h)
							binary.BigEndian.PutUint32(pkt[12:16], 0) // Raw
							copy(pkt[16:16+len(rawPixels)], rawPixels)
							extOff := 16 + len(rawPixels)
							extEnc := int32(-258)
							binary.BigEndian.PutUint32(pkt[extOff+8:extOff+12], uint32(extEnc))
							_, _ = c.Write(pkt)
						}
					case 4:
						var b [7]byte
						if _, err := io.ReadFull(c, b[:]); err != nil {
							return
						}
						mu.Lock()
						events = append(events, recordedVNCWireKey{
							isQEMUExt: false,
							down:      b[0] != 0,
							keysym:    binary.BigEndian.Uint32(b[3:7]),
						})
						mu.Unlock()
					case 5:
						var b [5]byte
						_, _ = io.ReadFull(c, b[:])
					case 6:
						var b [7]byte
						if _, err := io.ReadFull(c, b[:]); err != nil {
							return
						}
						lnTxt := binary.BigEndian.Uint32(b[3:7])
						if lnTxt <= 65536 {
							_, _ = io.ReadFull(c, make([]byte, lnTxt))
						}
					case 255:
						var b [11]byte
						if _, err := io.ReadFull(c, b[:]); err != nil {
							return
						}
						if b[0] == 0 {
							mu.Lock()
							events = append(events, recordedVNCWireKey{
								isQEMUExt: true,
								down:      binary.BigEndian.Uint16(b[1:3]) != 0,
								keysym:    binary.BigEndian.Uint32(b[3:7]),
								keycode:   binary.BigEndian.Uint32(b[7:11]),
							})
							mu.Unlock()
						}
					}
				}
			}(conn)
		}
	}()

	_, pStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(pStr)
	return port, func() []recordedVNCWireKey {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedVNCWireKey(nil), events...)
	}
}

func TestKVMFourFixesEndToEndRealGUIAndScreenshots(t *testing.T) {
	protocol.DefaultSSHPool().CloseAll()
	defer protocol.DefaultSSHPool().CloseAll()

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	vncPort, getVNCKeys := startQEMUExtKeyTestVNCServer(t)

	lvSock := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-kvm4-%d.sock", time.Now().UnixNano()%1000000))
	defer os.Remove(lvSock)
	md, err := libvirt.NewMockDaemon(lvSock)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer md.Close()

	md.SeedNetwork("isolated-lab", "isolated", "virbr-lab", "10.88.0.1")
	md.ConsolePrompts["serial0"] = "Ubuntu 24.04 LTS ttyS0\r\nubuntu-prod login: "
	md.ConsolePrompts["serial1"] = "Serial-1 Kernel kdb / U-Boot ttyS1\r\nkdb> "
	md.ConsolePrompts["console1"] = "VirtIO Console hvc0 Rescue\r\nrescue# "

	vmXML, err := libvirt.BuildQuickCreateDomainXML(libvirt.QuickCreateVMSpec{
		Name:        "ubuntu-2404-prod",
		Arch:        "x86_64",
		Machine:     "q35",
		VCPUs:       4,
		MemoryMiB:   8192,
		DiskPath:    "/var/lib/libvirt/images/ubuntu-2404-prod.qcow2",
		NetworkType: "network",
		NetworkSrc:  "default",
		NICModel:    "virtio",
		MACAddress:  "52:54:00:12:34:56",
	})
	if err != nil {
		t.Fatalf("BuildQuickCreateDomainXML: %v", err)
	}
	_, vmXML, _, _ = libvirt.AttachSerialConsoleToDomainXML(vmXML, "isa-serial")
	_, vmXML, _, _ = libvirt.AttachSerialConsoleToDomainXML(vmXML, "virtio")
	if err := md.SeedDomain(vmXML, libvirt.DomainRunning, vncPort, []string{"192.168.122.42"}); err != nil {
		t.Fatalf("SeedDomain: %v", err)
	}

	guestSSH := startHypervisorTestSSHServer(t, "", nil, "Welcome Guest\r\nroot@ubuntu-2404-prod:~# ")
	hostSSH := startHypervisorTestSSHServer(t, lvSock, map[string]string{
		"192.168.122.42:22":    guestSSH.addr,
		fmt.Sprintf("127.0.0.1:%d", vncPort): fmt.Sprintf("127.0.0.1:%d", vncPort),
	}, "Linux kvm-hypervisor-01 6.8.0-kvm\r\nr00t@kvm-hypervisor-01:~# ")
	hostIP, hostPortStr, _ := net.SplitHostPort(hostSSH.addr)

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	recordShot := func(name string) string {
		tt.Advance(80 * time.Millisecond)
		return savePhase70Shot(t, tt, shotDir, name)
	}

	hostSSHURI := fmt.Sprintf("ssh://r00t:kvm123@%s:%s?host_key_policy=insecure&inject_osc=false", hostIP, hostPortStr)
	hostBM := Bookmark{ID: "bm-kvm-host", Name: "kvm-hypervisor-01", Folder: "KVM Hosts", URI: hostSSHURI}
	app.BookmarkFolders.Set([]string{"KVM Hosts"})
	app.Bookmarks.Set([]Bookmark{hostBM})

	// =========================================================================
	// FIX 1A: Welcome Screen + Right-Dock Toolkit Standalone KVM Studio Entry
	// =========================================================================
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Welcome + Toolkit KVM Studio Entry")
	recordShot("01_welcome_and_toolkit_kvm_entry.png")

	if err := tt.Click(app.T("kvm.welcome_pill")); err != nil {
		t.Fatalf("click Welcome KVM Studio pill: %v", err)
	}
	tt.Advance(100 * time.Millisecond)
	if cur := app.ActiveTab(); cur == nil || cur.Kind != TabKindKVM {
		t.Fatalf("expected Welcome KVM pill to open TabKindKVM, got %+v", cur)
	}
	app.CloseTab(app.ActiveTab().ID)
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// FIX 1B: New Connection -> Libvirt Direct "Open Host KVM Studio" & Non-Clobbering Probe
	// =========================================================================
	app.OpenNewConnectionDialog()
	tt.Advance(60 * time.Millisecond)
	app.DraftState.SelectCategory(FamilyDesktop)
	app.DraftState.SelectedDriver.Set("libvirt")
	app.DraftState.SelectedScheme.Set("libvirt")
	tt.Advance(60 * time.Millisecond)

	aux := app.ensureKVMAux()
	aux.ConnHostMode.Set("saved_ssh")
	aux.ConnSavedSSHID.Set("bm-kvm-host")
	aux.ConnVMTarget.Set("") // Whole-host studio selected!
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click(app.T("kvm.fetch_vms_btn")); err != nil {
		t.Fatalf("click Fetch VM List: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !aux.ConnProbing.Peek() && len(aux.ConnDiscovered.Peek()) >= 1 {
			break
		}
	}
	if aux.ConnVMTarget.Peek() != "" {
		t.Fatalf("expected probeVMsForNewConnDialog NOT to overwrite '' ([Host Studio]) selection, got %q", aux.ConnVMTarget.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "New Connection Libvirt Host Studio Button")
	recordShot("02_new_conn_libvirt_host_studio_entry.png")

	if err := tt.Click(app.T("kvm.btn_open_host_studio")); err != nil {
		t.Fatalf("click Open Host KVM Studio in New Connection: %v", err)
	}
	tt.Advance(100 * time.Millisecond)
	if app.NewConnOpen.Peek() {
		t.Fatal("expected New Connection dialog to close after clicking Open Host KVM Studio")
	}
	app.CloseTab(app.ActiveTab().ID)
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// FIX 1C: Right-Dock Operations -> VMs Header Standalone KVM Studio Button
	// =========================================================================
	app.OpenBookmark(hostBM)
	var sshTab *TabSession
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && !cur.Connecting.Peek() && !cur.Disconnected.Peek() && cur.Session() != nil {
			sshTab = cur
			break
		}
	}
	if sshTab == nil {
		t.Fatal("expected connected SSH hypervisor tab")
	}

	app.RevealPanel(PanelContainers)
	if sshTab.OpsState == nil {
		sshTab.OpsState = NewOpsManagerState()
	}
	sshTab.OpsState.SubTab.Set("vms")
	app.RefreshServerWorkloads(sshTab)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !sshTab.OpsState.Probing.Peek() && len(sshTab.OpsState.Items.Peek()) >= 1 {
			break
		}
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Right-Dock VMs Header KVM Studio Button")
	recordShot("03_right_dock_vms_header_studio_btn.png")

	if err := tt.Click(app.T("kvm.open_studio_btn")); err != nil {
		t.Fatalf("click Right-Dock VMs header KVM Studio button: %v", err)
	}
	var studioTab *TabSession
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindKVM {
			st := getKVMStudioForTab(cur)
			if !st.Loading.Peek() && len(st.Domains.Peek()) >= 1 {
				studioTab = cur
				break
			}
		}
	}
	if studioTab == nil {
		t.Fatal("expected KVM Studio tab loaded from Right-Dock VMs header button")
	}
	st := getKVMStudioForTab(studioTab)
	if len(st.HostBridges.Peek()) == 0 || len(st.HostPhysicalNICs.Peek()) == 0 {
		t.Fatalf("expected discovered host bridges and physical NICs, got bridges=%v phys=%v", st.HostBridges.Peek(), st.HostPhysicalNICs.Peek())
	}

	// =========================================================================
	// FIX 2: virt-manager Aligned NIC Configuration (Edit-in-Place + Live Hot-Plug)
	// =========================================================================
	if err := tt.Click("网卡"); err != nil {
		t.Fatalf("click NICs & Port Forward tab: %v", err)
	}
	tt.Advance(80 * time.Millisecond)

	// Click "Edit" on the existing primary NIC -> verify form switches to Edit Mode with highlighted card
	if err := tt.Click(app.T("kvm.btn_edit_nic")); err != nil {
		t.Fatalf("click Edit NIC button: %v", err)
	}
	tt.Advance(80 * time.Millisecond)
	if st.EditingNICIndex.Peek() != 0 || st.NewNICMAC.Peek() != "52:54:00:12:34:56" {
		t.Fatalf("expected Edit NIC to load index 0 MAC 52:54:00:12:34:56, got idx=%d mac=%q", st.EditingNICIndex.Peek(), st.NewNICMAC.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM NIC Edit-in-Place Mode")
	recordShot("04_kvm_nic_edit_in_place.png")

	// Exercise real Edit-in-Place save via UI dropdown click: switch NIC 0 to isolated-lab and click Apply NIC Changes
	if err := tt.Click("虚拟网络 'default' : NAT (virbr0)"); err != nil {
		t.Fatalf("click Network Source dropdown in Edit Mode: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("虚拟网络 'isolated-lab' : ISOLATED (virbr-lab)"); err != nil {
		t.Fatalf("choose isolated-lab network in Edit Mode: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click(app.T("kvm.btn_save_nic")); err != nil {
		t.Fatalf("click Apply NIC Changes: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if d, ok := findSelectedDomainInStudio(st); ok && len(d.Config.Interfaces) == 1 && d.Config.Interfaces[0].Source == "isolated-lab" {
			break
		}
	}
	dEdited, ok := findSelectedDomainInStudio(st)
	if !ok || len(dEdited.Config.Interfaces) != 1 || dEdited.Config.Interfaces[0].Source != "isolated-lab" || dEdited.Config.Interfaces[0].MAC != "52:54:00:12:34:56" {
		t.Fatalf("expected NIC 0 edited in-place to isolated-lab preserving MAC, got %+v", dEdited.Config.Interfaces)
	}

	// Verify Edit -> Cancel Edit selection/deselection toggle cleanly restores Add mode
	if err := tt.Click(app.T("kvm.btn_edit_nic")); err != nil {
		t.Fatalf("click Edit NIC second time: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click(app.T("kvm.btn_cancel_edit")); err != nil {
		t.Fatalf("click Cancel Edit NIC: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if st.EditingNICIndex.Peek() != -1 {
		t.Fatalf("expected Cancel Edit to reset EditingNICIndex to -1, got %d", st.EditingNICIndex.Peek())
	}

	// Drive Add NIC (Live Hot-Plug on running VM!) purely through real UI dropdown clicks!
	if err := tt.Click("虚拟网络 'default' : NAT (virbr0)"); err != nil {
		t.Fatalf("click Network Source dropdown in Add Mode: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("Macvtap 设备 'eth0'"); err != nil {
		t.Fatalf("choose Macvtap eth0 from dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click("Bridge (Hairpin / Peer-to-Peer)"); err != nil {
		t.Fatalf("click Macvtap Source Mode dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("VEPA (Virtual Ethernet Port Aggregator)"); err != nil {
		t.Fatalf("choose VEPA mode from dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click("virtio (VirtIO Paravirt)"); err != nil {
		t.Fatalf("click Adapter Model dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("e1000e (Intel 82574L PCIe)"); err != nil {
		t.Fatalf("choose e1000e model from dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	if err := tt.Click(app.T("kvm.nic_mac_gen")); err != nil {
		t.Fatalf("click Generate MAC: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	genMAC := st.NewNICMAC.Peek()
	if !strings.HasPrefix(genMAC, "52:54:00:") {
		t.Fatalf("expected generated KVM MAC 52:54:00:..., got %q", genMAC)
	}
	if err := tt.Click(app.T("kvm.btn_add_nic")); err != nil {
		t.Fatalf("click + Add NIC: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if d, ok := findSelectedDomainInStudio(st); ok && len(d.Config.Interfaces) == 2 {
			break
		}
	}
	dAfterNIC, ok := findSelectedDomainInStudio(st)
	if !ok || len(dAfterNIC.Config.Interfaces) != 2 || dAfterNIC.Config.Interfaces[1].Type != "direct" || dAfterNIC.Config.Interfaces[1].Mode != "vepa" || dAfterNIC.Config.Interfaces[1].Model != "e1000e" {
		t.Fatalf("expected 2 live NICs on running VM after hot-plug, got %+v", dAfterNIC.Config.Interfaces)
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM NIC Live Hot-Plugged Macvtap eth0 VEPA")
	recordShot("05_kvm_nic_hotplugged_macvtap_vepa.png")

	// Also verify New VM Wizard virt-manager Network Source selector via real clicks
	if err := tt.Click(app.T("kvm.btn_new_vm")); err != nil {
		t.Fatalf("click + New VM wizard button: %v", err)
	}
	tt.Advance(80 * time.Millisecond)
	if err := tt.Click("虚拟网络 'default' : NAT (virbr0)"); err != nil {
		t.Fatalf("click New VM Wizard Network Source dropdown: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("桥接设备 'br0'"); err != nil {
		t.Fatalf("choose bridge br0 in New VM Wizard: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if aux.WizNetType.Peek() != "bridge" || aux.WizNetSource.Peek() != "br0" {
		t.Fatalf("expected New VM Wizard network bridge:br0, got type=%q src=%q", aux.WizNetType.Peek(), aux.WizNetSource.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM Quick-Create VM Wizard Network Source")
	recordShot("05b_kvm_quick_create_wizard_bridge_br0.png")
	if err := tt.Click(app.T("conn.cancel")); err != nil {
		t.Fatalf("close New VM Wizard: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	// Also inspect Display & Console tab (VNC Keymap + Multi-Port Serial & VirtIO Console cards)
	if err := tt.Click("显示"); err != nil {
		t.Fatalf("click Display & Console tab: %v", err)
	}
	tt.Advance(80 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM Display VNC Keymap & Multi-Port Serial Consoles")
	recordShot("06_kvm_display_keymap_and_multi_serial_cards.png")

	// =========================================================================
	// FIX 3: VNC Desktop QEMU Extended Key Event (-258) Scancodes & Early-Shift KeyUp Release
	// =========================================================================
	if err := tt.Click(app.T("kvm.btn_vnc")); err != nil {
		t.Fatalf("click VNC Desktop button: %v", err)
	}
	var vncTab *TabSession
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindSession && !cur.Connecting.Peek() && !cur.Disconnected.Peek() {
			if ws, ok := cur.Session().(*kvmVNCWrappedSession); ok && ws.QEMUExtendedKeyActive() {
				vncTab = cur
				break
			}
		}
	}
	if vncTab == nil {
		t.Fatal("expected connected VNC tab with QEMUExtendedKeyActive == true")
	}
	// Click inside the remote desktop canvas to focus keyboard capture!
	tt.ClickAt(ui.Point{X: 720, Y: 460})
	tt.Advance(60 * time.Millisecond)

	// Press ShiftLeft -> Digit2 -> release ShiftLeft BEFORE releasing Digit2, plus ArrowRight, NumpadEnter, IntlRo, IntlYen!
	tt.CodeDown(ui.Shift, ui.CodeShiftLeft)
	tt.CodeDown(ui.Shift, ui.CodeDigit2)
	tt.CodeUp(0, ui.CodeShiftLeft)
	tt.CodeUp(0, ui.CodeDigit2)
	tt.CodeDown(0, ui.CodeArrowRight)
	tt.CodeUp(0, ui.CodeArrowRight)
	tt.CodeDown(0, ui.CodeNumpadEnter)
	tt.CodeUp(0, ui.CodeNumpadEnter)
	tt.CodeDown(0, ui.CodeIntlRo)
	tt.CodeUp(0, ui.CodeIntlRo)
	tt.CodeDown(0, ui.CodeIntlYen)
	tt.CodeUp(0, ui.CodeIntlYen)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if len(getVNCKeys()) >= 12 {
			break
		}
	}
	vKeys := getVNCKeys()
	if len(vKeys) < 12 {
		t.Fatalf("expected >= 12 QEMU Extended Key Events on VNC server, got %d: %+v", len(vKeys), vKeys)
	}
	for i, vk := range vKeys {
		if !vk.isQEMUExt {
			t.Fatalf("expected VNC key event[%d] to use QEMU Extended Key Event (-258), got %+v", i, vk)
		}
	}
	// Verify ShiftLeft (0x2A), Digit2 (0x03) down & symmetric release (same keysym/keycode on up!), ArrowRight (0xCD), NumpadEnter (0x9C), IntlRo (0x73), IntlYen (0x7D)
	if vKeys[0].keycode != 0x2A || !vKeys[0].down ||
		vKeys[1].keycode != 0x03 || !vKeys[1].down ||
		vKeys[2].keycode != 0x2A || vKeys[2].down ||
		vKeys[3].keycode != 0x03 || vKeys[3].down || vKeys[3].keysym != vKeys[1].keysym {
		t.Fatalf("Shift+2 early-shift-release sequence mismatch: %+v", vKeys[0:4])
	}
	if vKeys[4].keycode != 0xCD || vKeys[6].keycode != 0x9C || vKeys[8].keycode != 0x73 || vKeys[10].keycode != 0x7D {
		t.Fatalf("ArrowRight/NumpadEnter/IntlRo/IntlYen scancode mismatch: %+v", vKeys[4:12])
	}
	recordShot("07_vnc_desktop_qemu_ext_key_and_multi_serial_hud.png")

	// =========================================================================
	// FIX 4: Switch from VNC HUD -> Multi-Port Serial Console & Live In-Place Port Switching (serial0 -> serial1 -> console1)
	// =========================================================================
	if err := tt.Click("KVM Serial Console"); err != nil {
		t.Fatalf("click KVM Serial Console menu in VNC HUD: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if err := tt.Click("serial0 · ttyS0"); err != nil {
		t.Fatalf("choose serial0 · ttyS0 from VNC HUD menu: %v", err)
	}

	var serialTab *TabSession
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil && cur.ID != vncTab.ID && !cur.Connecting.Peek() && !cur.Disconnected.Peek() && cur.Term != nil {
			if strings.Contains(string(cur.Term.History()), "ttyS0") {
				serialTab = cur
				break
			}
		}
	}
	if serialTab == nil {
		t.Fatal("expected Serial Console tab connected to serial0 (ttyS0) from VNC HUD without losing boundSSH")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM Serial Console Tab serial0 Active")
	recordShot("08_kvm_serial_console_port0_active.png")

	// Click "serial1 · ttyS1" pill in the Serial Console HUD bar -> switches stream in-place inside the same tab!
	if err := tt.Click("serial1 · ttyS1"); err != nil {
		t.Fatalf("click serial1 · ttyS1 pill: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !serialTab.Connecting.Peek() && !serialTab.Disconnected.Peek() && serialTab.Term != nil {
			if strings.Contains(string(serialTab.Term.History()), "ttyS1") {
				break
			}
		}
	}
	if !strings.Contains(string(serialTab.Term.History()), "ttyS1") || app.LookupKVMTabActiveConsoleDev(serialTab) != "serial1" {
		t.Fatalf("expected in-place switch to serial1 (ttyS1), activeDev=%q history=%q",
			app.LookupKVMTabActiveConsoleDev(serialTab), string(serialTab.Term.History()))
	}

	// Click "console1 · hvc1 (virtio)" pill -> switches stream in-place to VirtIO console!
	if err := tt.Click("console1 · hvc1 (virtio)"); err != nil {
		t.Fatalf("click console1 · hvc1 (virtio) pill: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(60 * time.Millisecond)
		if !serialTab.Connecting.Peek() && !serialTab.Disconnected.Peek() && serialTab.Term != nil {
			if strings.Contains(string(serialTab.Term.History()), "VirtIO Console hvc0 Rescue") {
				break
			}
		}
	}
	if !strings.Contains(string(serialTab.Term.History()), "VirtIO Console hvc0 Rescue") || app.LookupKVMTabActiveConsoleDev(serialTab) != "console1" {
		t.Fatalf("expected in-place switch to console1 (virtio), activeDev=%q history=%q",
			app.LookupKVMTabActiveConsoleDev(serialTab), string(serialTab.Term.History()))
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "KVM Serial Console In-Place Switched serial0 -> serial1 -> console1")
	recordShot("09_kvm_serial_console_switched_serial1_and_virtio.png")
}
