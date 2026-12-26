// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package libvirt_test

import (
	"io"
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/libvirt"
)

func TestPureGoLibvirtXDRLifecycleXMLConsoleSnapshotsAndStorage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "libvirt-sock")
	daemon, err := libvirt.NewMockDaemon(sockPath)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer daemon.Close()

	seedXML := `<domain type="kvm">
  <name>ubuntu-prod-01</name>
  <uuid>4d92ec27-8b6e-4c72-9f44-1a2b3c4d5e6f</uuid>
  <memory unit="KiB">4194304</memory>
  <currentMemory unit="KiB">4194304</currentMemory>
  <vcpu placement="static">4</vcpu>
  <os>
    <type arch="x86_64" machine="pc-q35-8.2">hvm</type>
    <boot dev="hd"/>
  </os>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="/var/lib/libvirt/images/ubuntu-prod-01.qcow2"/>
      <target dev="vda" bus="virtio"/>
      <address type="pci" domain="0x0000" bus="0x04" slot="0x00" function="0x0"/>
    </disk>
    <disk type="file" device="cdrom">
      <driver name="qemu" type="raw" cache="none"/>
      <source file="/var/lib/libvirt/images/seed.iso"/>
      <target dev="sda" bus="sata"/>
      <readonly/>
    </disk>
    <interface type="network">
      <mac address="52:54:00:aa:bb:cc"/>
      <source network="default"/>
      <model type="virtio"/>
    </interface>
    <graphics type="spice" port="5930" autoport="yes" listen="127.0.0.1"/>
  </devices>
</domain>`
	if err := daemon.SeedDomain(seedXML, libvirt.DomainRunning, 5907, []string{"192.168.122.45"}); err != nil {
		t.Fatalf("SeedDomain: %v", err)
	}

	cli, err := libvirt.Connect(ctx, libvirt.ConnectOptions{
		URI:        "qemu:///system",
		SocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	host, err := cli.GetHostname(ctx)
	if err != nil || host != "kvm-hypervisor-01" {
		t.Fatalf("GetHostname got %q, err=%v", host, err)
	}
	ni, err := cli.GetNodeInfo(ctx)
	if err != nil || ni.CPUs != 16 || ni.Model != "x86_64" {
		t.Fatalf("GetNodeInfo unexpected: %+v err=%v", ni, err)
	}

	// 1. Enumerate domain summaries & verify DHCP Guest IP + SPICE graphics detection
	sums, err := cli.ListDomainSummaries(ctx)
	if err != nil || len(sums) != 1 {
		t.Fatalf("ListDomainSummaries got %d, err=%v", len(sums), err)
	}
	vm := sums[0]
	if vm.Ref.Name != "ubuntu-prod-01" || !vm.Info.State.IsActive() {
		t.Fatalf("unexpected domain summary: %+v", vm)
	}
	if len(vm.GuestIPs) != 1 || vm.GuestIPs[0] != "192.168.122.45" {
		t.Fatalf("expected DHCP lease IP 192.168.122.45, got %v", vm.GuestIPs)
	}
	if _, hasSPICE := vm.Config.PreferredSPICE(); !hasSPICE {
		t.Fatalf("expected SPICE graphics detected")
	}

	// 2. Enable embedded VNC channel alongside SPICE while preserving PCI <address> verbatim
	withVNCXML, err := libvirt.EnsureEmbeddedVNCInDomainXML(vm.RawXML, "vncpass1", true)
	if err != nil {
		t.Fatalf("EnsureEmbeddedVNCInDomainXML: %v", err)
	}
	if !strings.Contains(withVNCXML, `slot="0x00"`) {
		t.Fatalf("PCI address lost during XML mutation:\n%s", withVNCXML)
	}
	if _, err := cli.DefineDomainXML(ctx, withVNCXML); err != nil {
		t.Fatalf("DefineDomainXML: %v", err)
	}
	liveXML, err := cli.GetDomainXMLDesc(ctx, vm.Ref, libvirt.DomainXMLSecure)
	if err != nil {
		t.Fatalf("GetDomainXMLDesc: %v", err)
	}
	parsedLive, err := libvirt.ParseDomainXML(liveXML)
	if err != nil {
		t.Fatalf("ParseDomainXML: %v", err)
	}
	vncGfx, ok := parsedLive.PreferredVNC()
	if !ok || vncGfx.Port != 5907 || vncGfx.Passwd != "vncpass1" {
		t.Fatalf("expected live VNC port 5907 & password, got ok=%v gfx=%+v", ok, vncGfx)
	}

	// 3. Live CD-ROM ISO eject (verifying cache="none" is stripped on empty CD-ROM!) & hot-mount
	ejectDevXML, _, err := libvirt.ExtractAndMutateCDROMDeviceXML(liveXML, "sda", "")
	if err != nil {
		t.Fatalf("ExtractAndMutateCDROMDeviceXML eject: %v", err)
	}
	if strings.Contains(ejectDevXML, "cache=") || strings.Contains(ejectDevXML, "<source") {
		t.Fatalf("ejected CD-ROM XML must strip <source> and cache attribute:\n%s", ejectDevXML)
	}
	if err := cli.UpdateDomainDevice(ctx, vm.Ref, ejectDevXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); err != nil {
		t.Fatalf("UpdateDomainDevice eject: %v", err)
	}
	mountDevXML, _, err := libvirt.ExtractAndMutateCDROMDeviceXML(liveXML, "sda", "/var/lib/libvirt/images/rescue.iso")
	if err != nil {
		t.Fatalf("ExtractAndMutateCDROMDeviceXML mount: %v", err)
	}
	if err := cli.UpdateDomainDevice(ctx, vm.Ref, mountDevXML, libvirt.DomainAffectLive|libvirt.DomainAffectConfig); err != nil {
		t.Fatalf("UpdateDomainDevice mount: %v", err)
	}

	// 4. Bidirectional VIR_NET_STREAM Out-of-Band Serial Console
	stream, err := cli.OpenDomainConsole(ctx, vm.Ref, "", true)
	if err != nil {
		t.Fatalf("OpenDomainConsole: %v", err)
	}
	buf := make([]byte, 256)
	n, err := stream.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "kvm-guest login:") {
		t.Fatalf("expected initial console prompt, got %q err=%v", string(buf[:n]), err)
	}
	if _, err := stream.Write([]byte("root\n")); err != nil {
		t.Fatalf("console Write: %v", err)
	}
	n, err = stream.Read(buf)
	if err != nil || string(buf[:n]) != "echo:root\n" {
		t.Fatalf("expected console stream echo, got %q err=%v", string(buf[:n]), err)
	}
	_ = stream.Close()

	// 5. Snapshots Create / List / Revert / Delete
	if _, err := cli.CreateSnapshot(ctx, vm.Ref, "pre-upgrade", "Before kernel upgrade"); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snaps, err := cli.ListSnapshots(ctx, vm.Ref)
	if err != nil || len(snaps) != 1 || snaps[0].Name != "pre-upgrade" {
		t.Fatalf("ListSnapshots unexpected: %+v err=%v", snaps, err)
	}
	if err := cli.RevertToSnapshot(ctx, vm.Ref, "pre-upgrade", false); err != nil {
		t.Fatalf("RevertToSnapshot: %v", err)
	}
	if err := cli.DeleteSnapshot(ctx, vm.Ref, "pre-upgrade", 0); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}

	// 6. Storage Pool Volume Creation & Quick-Create VM Wizard End-to-End
	pools, err := cli.ListStoragePools(ctx)
	if err != nil || len(pools) != 1 {
		t.Fatalf("ListStoragePools: %+v err=%v", pools, err)
	}
	_, diskPath, err := cli.CreateStorageVolume(ctx, pools[0].Ref, "win11-dev.qcow2", 60, "qcow2")
	if err != nil || !strings.HasSuffix(diskPath, "win11-dev.qcow2") {
		t.Fatalf("CreateStorageVolume got path=%q err=%v", diskPath, err)
	}
	newVMXML, err := libvirt.BuildQuickCreateDomainXML(libvirt.QuickCreateVMSpec{
		Name:      "win11-dev",
		Arch:      "x86_64",
		Machine:   "q35",
		Firmware:  "efi",
		VCPUs:     8,
		MemoryMiB: 8192,
		DiskPath:  diskPath,
		ISOPath:   "/var/lib/libvirt/images/Win11_24H2.iso",
	})
	if err != nil {
		t.Fatalf("BuildQuickCreateDomainXML: %v", err)
	}
	newRef, err := cli.DefineDomainXML(ctx, newVMXML)
	if err != nil {
		t.Fatalf("DefineDomainXML new VM: %v", err)
	}
	if err := cli.StartDomain(ctx, newRef); err != nil {
		t.Fatalf("StartDomain new VM: %v", err)
	}
	newInfo, err := cli.GetDomainInfo(ctx, newRef)
	if err != nil || newInfo.State != libvirt.DomainRunning {
		t.Fatalf("expected win11-dev running, got %+v err=%v", newInfo, err)
	}
}

func TestLibvirtSudoStreamBridgeFallbackWhenPermissionDenied(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "virtqemud-sock")
	daemon, err := libvirt.NewMockDaemon(sockPath)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer daemon.Close()

	// Simulate an unprivileged SSH user whose direct streamlocal DialUnix gets EACCES,
	// while StreamExec strips `sudo -S -p '' `, consumes the sudo password line, and injects banner noise before python3 starts.
	cli2, err := libvirt.Connect(ctx, libvirt.ConnectOptions{
		URI:          "qemu:///system",
		SocketPath:   sockPath,
		UseSudo:      true,
		SudoPassword: "secret-sudo-pw",
		DialUnix: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, &libvirt.PermissionDeniedError{SocketPath: sockPath}
		},
		StreamExec: func(sCtx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
			realCmd := strings.TrimPrefix(command, "sudo -S -p '__MYTERM_SUDO_PROMPT__\n' ")
			// Emit the custom sudo prompt sentinel on stderr, consume the password line, and emit sudo lecture noise before python3 starts!
			wrapped := "printf '__MYTERM_SUDO_PROMPT__\\n' >&2; read _pw_line; printf 'sudo: lecture banner noise\\n'; exec " + realCmd
			cmd := exec.CommandContext(sCtx, "sh", "-c", wrapped)
			cmd.Stdin = stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			return cmd.Run()
		},
	})
	if err != nil {
		t.Fatalf("Connect via Sudo StreamExec relay failed: %v", err)
	}
	defer cli2.Close()

	hn, err := cli2.GetHostname(ctx)
	if err != nil || hn != "kvm-hypervisor-01" {
		t.Fatalf("GetHostname over sudo relay got %q, err=%v", hn, err)
	}
}

func TestLibvirtOpenFailedFallsBackToDirectStreamExecWithBashrcNoise(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "libvirt-sock")
	daemon, err := libvirt.NewMockDaemon(sockPath)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer daemon.Close()

	var calls []string
	cli, err := libvirt.Connect(ctx, libvirt.ConnectOptions{
		URI:        "qemu:///system",
		SocketPath: sockPath,
		DialUnix: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, io.ErrUnexpectedEOF
		},
		StreamExec: func(sCtx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
			calls = append(calls, command)
			wrapped := "printf 'Welcome Debian 12 bashrc noise\\n'; " + command
			cmd := exec.CommandContext(sCtx, "sh", "-c", wrapped)
			cmd.Stdin = stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			return cmd.Run()
		},
	})
	if err != nil {
		t.Fatalf("Connect failed after DialUnix open failed: %v", err)
	}
	defer cli.Close()

	if len(calls) != 1 || strings.HasPrefix(calls[0], "sudo ") {
		t.Fatalf("expected single direct non-sudo StreamExec call, got %d calls: %v", len(calls), calls)
	}
	hn, err := cli.GetHostname(ctx)
	if err != nil || hn != "kvm-hypervisor-01" {
		t.Fatalf("GetHostname got %q, err=%v", hn, err)
	}
}

func TestLibvirtOpenFailedTier2SudoAndPermDenied(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "libvirt-sock")
	daemon, err := libvirt.NewMockDaemon(sockPath)
	if err != nil {
		t.Fatalf("NewMockDaemon: %v", err)
	}
	defer daemon.Close()

	// Case A: Direct StreamExec returns permission denied, sudo -n succeeds.
	cli, err := libvirt.Connect(ctx, libvirt.ConnectOptions{
		URI:        "qemu:///system",
		SocketPath: sockPath,
		DialUnix: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, &staticErr{`ssh: rejected: connect failed ("open failed")`}
		},
		StreamExec: func(sCtx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
			if strings.HasPrefix(command, "sudo -n ") {
				realCmd := strings.TrimPrefix(command, "sudo -n ")
				cmd := exec.CommandContext(sCtx, "sh", "-c", realCmd)
				cmd.Stdin = stdin
				cmd.Stdout = stdout
				cmd.Stderr = stderr
				return cmd.Run()
			}
			_, _ = io.WriteString(stderr, "permission denied: "+sockPath+"\n")
			return &staticErr{"exit status 13"}
		},
	})
	if err != nil {
		t.Fatalf("expected Tier 2 sudo -n fallback to succeed, got: %v", err)
	}
	_ = cli.Close()

	// Case B: Direct returns permission denied, sudo -n requires password -> returns *PermissionDeniedError.
	_, err = libvirt.Connect(ctx, libvirt.ConnectOptions{
		URI:        "qemu:///system",
		SocketPath: sockPath,
		DialUnix: func(_ context.Context, _ string) (net.Conn, error) {
			return nil, &staticErr{`ssh: rejected: connect failed ("open failed")`}
		},
		StreamExec: func(_ context.Context, command string, _ io.Reader, _, stderr io.Writer) error {
			if strings.HasPrefix(command, "sudo -n ") {
				_, _ = io.WriteString(stderr, "sudo: a password is required\n")
				return &staticErr{"exit status 1"}
			}
			_, _ = io.WriteString(stderr, "permission denied: "+sockPath+"\n")
			return &staticErr{"exit status 13"}
		},
	})
	if pe, ok := libvirt.AsPermissionDenied(err); !ok || pe == nil {
		t.Fatalf("expected *PermissionDeniedError, got %T: %v", err, err)
	}
}

func TestDialTCPViaStreamExec(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(buf[:n])
	}()

	c, err := libvirt.DialTCPViaStreamExec(ctx, func(sCtx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
		cmd := exec.CommandContext(sCtx, "sh", "-c", "printf 'bashrc noise\\n'; "+command)
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		return cmd.Run()
	}, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialTCPViaStreamExec: %v", err)
	}
	defer c.Close()

	if _, err := c.Write([]byte("RFB 003.008\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "RFB 003.008\n" {
		t.Fatalf("echo mismatch: got %q err=%v", string(buf[:n]), err)
	}
}

type staticErr struct{ msg string }

func (e *staticErr) Error() string { return e.msg }

