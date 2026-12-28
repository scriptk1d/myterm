// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package libvirt

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestVirtManagerNICLiveHotPlugInPlaceEditAndMultiSerialConsoleSwitching(t *testing.T) {
	daemon, err := NewMockDaemon("tcp")
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer daemon.Close()

	daemon.SeedNetwork("isolated-lab", "isolated", "virbr-lab", "10.99.0.1")
	daemon.ConsolePrompts["serial0"] = "Ubuntu 24.04 ttyS0 login: "
	daemon.ConsolePrompts["serial1"] = "Bootloader Diagnostics ttyS1> "
	daemon.ConsolePrompts["console1"] = "VirtIO hvc0 Emergency Shell # "

	baseXML, err := BuildQuickCreateDomainXML(QuickCreateVMSpec{
		Name:        "vm-nic-serial-test",
		Arch:        "x86_64",
		Machine:     "q35",
		VCPUs:       4,
		MemoryMiB:   4096,
		DiskPath:    "/var/lib/libvirt/images/vm-nic-serial.qcow2",
		NetworkType: "network",
		NetworkSrc:  "default",
		NICModel:    "virtio",
		MACAddress:  "52:54:00:aa:bb:01",
		VNCKeymap:   "ja",
	})
	if err != nil {
		t.Fatalf("BuildQuickCreateDomainXML: %v", err)
	}
	// Inject a PCI <address> onto the primary NIC so we can verify in-place editing preserves PCI slot!
	baseXML = strings.Replace(
		baseXML,
		`<model type="virtio"/>`,
		`<model type="virtio"/><address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0"/>`,
		1,
	)
	// Add serial1 (ttyS1) and VirtIO console1 (hvc)
	_, baseXML, serial1Dev, err := AttachSerialConsoleToDomainXML(baseXML, "isa-serial")
	if err != nil || serial1Dev != "serial1" {
		t.Fatalf("AttachSerialConsoleToDomainXML serial1: dev=%q err=%v", serial1Dev, err)
	}
	_, baseXML, virtioDev, err := AttachSerialConsoleToDomainXML(baseXML, "virtio")
	if err != nil || virtioDev != "console1" {
		t.Fatalf("AttachSerialConsoleToDomainXML virtio: dev=%q err=%v", virtioDev, err)
	}

	if err := daemon.SeedDomain(baseXML, DomainRunning, 5911, []string{"192.168.122.88"}); err != nil {
		t.Fatalf("SeedDomain: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := Connect(ctx, ConnectOptions{TCPAddr: daemon.Addr()})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	// 1. Verify ListNetworkSummaries returns both 'default' (NAT, virbr0) and 'isolated-lab' (isolated)
	nets, err := cli.ListNetworkSummaries(ctx)
	if err != nil || len(nets) < 2 {
		t.Fatalf("ListNetworkSummaries: nets=%+v err=%v", nets, err)
	}

	domRef, err := cli.LookupDomainByName(ctx, "vm-nic-serial-test")
	if err != nil {
		t.Fatalf("LookupDomainByName: %v", err)
	}

	// 2. Verify VNC Keymap + deduplicated 3-port Consoles (serial0, serial1, console1)
	liveXML, err := cli.GetDomainXMLDesc(ctx, domRef, DomainXMLSecure)
	if err != nil {
		t.Fatalf("GetDomainXMLDesc: %v", err)
	}
	cfg, err := ParseDomainXML(liveXML)
	if err != nil {
		t.Fatalf("ParseDomainXML: %v", err)
	}
	vnc, ok := cfg.PreferredVNC()
	if !ok || vnc.Keymap != "ja" {
		t.Fatalf("expected VNC keymap='ja', got %+v", vnc)
	}
	if len(cfg.Consoles) != 3 {
		t.Fatalf("expected 3 deduplicated consoles (serial0, serial1, console1), got %+v", cfg.Consoles)
	}

	// 3. Live Hot-Plug a Macvtap (direct, mode=vepa, queues=4, mtu=9000) NIC and a Usermode SLIRP NIC
	macvtapXML, macvtapNIC, err := BuildNICDeviceXML(DomainNIC{
		Type:         "direct",
		Source:       "eth0",
		Mode:         "vepa",
		Model:        "virtio",
		MAC:          "52:54:00:aa:bb:02",
		DriverQueues: 4,
		MTU:          9000,
	})
	if err != nil {
		t.Fatalf("BuildNICDeviceXML macvtap: %v", err)
	}
	if err := cli.AttachDomainDevice(ctx, domRef, macvtapXML, DomainAffectLive|DomainAffectConfig); err != nil {
		t.Fatalf("AttachDomainDevice macvtap: %v", err)
	}
	slirpXML, _, err := BuildNICDeviceXML(DomainNIC{
		Type:  "user",
		Model: "e1000e",
		MAC:   "52:54:00:aa:bb:03",
	})
	if err != nil || strings.Contains(slirpXML, "<source") {
		t.Fatalf("Usermode SLIRP NIC must not emit <source>, got xml=%s err=%v", slirpXML, err)
	}
	if err := cli.AttachDomainDevice(ctx, domRef, slirpXML, DomainAffectLive|DomainAffectConfig); err != nil {
		t.Fatalf("AttachDomainDevice slirp: %v", err)
	}

	// 4. In-place edit primary NIC to OpenvSwitch Bridge br0 while preserving PCI <address slot="0x00"/>!
	afterAttachXML, _ := cli.GetDomainXMLDesc(ctx, domRef, DomainXMLSecure)
	ifaceXML, fullEditedXML, err := UpdateNICInDomainXML(afterAttachXML, "52:54:00:aa:bb:01", 0, DomainNIC{
		Type:            "bridge",
		Source:          "br0",
		VirtualPortType: "openvswitch",
		Model:           "virtio",
		MAC:             "52:54:00:aa:bb:01",
		LinkState:       "up",
	})
	if err != nil {
		t.Fatalf("UpdateNICInDomainXML: %v", err)
	}
	if !strings.Contains(ifaceXML, `slot="0x00"`) || !strings.Contains(ifaceXML, `type="openvswitch"`) {
		t.Fatalf("expected UpdateNICInDomainXML to preserve PCI address and add openvswitch virtualport, got: %s", ifaceXML)
	}
	if err := cli.UpdateDomainDevice(ctx, domRef, ifaceXML, DomainAffectLive|DomainAffectConfig); err != nil {
		t.Fatalf("UpdateDomainDevice: %v", err)
	}
	_, _ = cli.DefineDomainXML(ctx, fullEditedXML)

	// 5. Live Hot-Unplug Macvtap NIC
	detachXML, err := FindNICDeviceXML(fullEditedXML, macvtapNIC.MAC, -1)
	if err != nil {
		t.Fatalf("FindNICDeviceXML: %v", err)
	}
	if err := cli.DetachDomainDevice(ctx, domRef, detachXML, DomainAffectLive|DomainAffectConfig); err != nil {
		t.Fatalf("DetachDomainDevice: %v", err)
	}
	finalXML, _ := cli.GetDomainXMLDesc(ctx, domRef, DomainXMLSecure)
	finalCfg, _ := ParseDomainXML(finalXML)
	if len(finalCfg.Interfaces) != 2 || finalCfg.Interfaces[0].Type != "bridge" || finalCfg.Interfaces[0].Source != "br0" || finalCfg.Interfaces[1].Type != "user" {
		t.Fatalf("unexpected final interfaces after hot-plug/edit/hot-unplug: %+v", finalCfg.Interfaces)
	}

	// 6. Verify switching OpenDomainConsole across serial0, serial1, and console1 returns each distinct stream!
	for _, tc := range []struct {
		dev  string
		want string
	}{
		{"serial0", "ttyS0 login"},
		{"serial1", "Bootloader Diagnostics ttyS1>"},
		{"console1", "VirtIO hvc0 Emergency Shell"},
	} {
		st, cErr := cli.OpenDomainConsole(ctx, domRef, tc.dev, true)
		if cErr != nil {
			t.Fatalf("OpenDomainConsole(%s): %v", tc.dev, cErr)
		}
		buf := make([]byte, 256)
		n, rErr := st.Read(buf)
		_ = st.Close()
		if rErr != nil {
			t.Fatalf("Read(%s): %v", tc.dev, rErr)
		}
		if got := string(buf[:n]); !strings.Contains(got, tc.want) {
			t.Fatalf("console %q expected %q, got %q", tc.dev, tc.want, got)
		}
	}
}
