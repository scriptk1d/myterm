// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
package libvirt

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestLibvirtRPCAllLifecycleStorageNetworksAndErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Start MockDaemon over TCP to also exercise Addr() and NewClientFromConn.
	daemon, err := NewMockDaemon("tcp")
	if err != nil {
		t.Fatalf("NewMockDaemon tcp: %v", err)
	}
	defer daemon.Close()

	seedXML := `<domain type="kvm">
  <name>p88-vm</name>
  <uuid>4d92ec27-8b6e-4c72-9f44-1a2b3c4d5e99</uuid>
  <memory unit="MiB">2048</memory>
  <currentMemory unit="MiB">2048</currentMemory>
  <vcpu placement="static">2</vcpu>
  <os>
    <type arch="x86_64" machine="pc-q35-8.2">hvm</type>
    <boot dev="hd"/>
  </os>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="/var/lib/libvirt/images/p88.qcow2"/>
      <target dev="vda" bus="virtio"/>
    </disk>
    <interface type="network">
      <mac address="52:54:00:aa:bb:ee"/>
      <source network="default"/>
      <model type="virtio"/>
    </interface>
    <graphics type="vnc" port="5901" listen="127.0.0.1"/>
  </devices>
</domain>`
	if err := daemon.SeedDomain(seedXML, DomainRunning, 5901, []string{"192.168.122.99"}); err != nil {
		t.Fatalf("SeedDomain: %v", err)
	}

	conn, err := net.DialTimeout("tcp", daemon.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp mock daemon: %v", err)
	}
	cli, err := NewClientFromConn(ctx, conn, "qemu+tcp://"+daemon.Addr()+"/system", false)
	if err != nil {
		t.Fatalf("NewClientFromConn: %v", err)
	}
	defer cli.Close()

	if cli.URI() == "" {
		t.Fatalf("unexpected empty URI")
	}
	_ = cli.SocketPath()

	// Host / version / capabilities
	if _, err := cli.GetVersion(ctx); err != nil {
		t.Fatalf("GetVersion: %v", err)
	}
	if _, err := cli.GetLibVersion(ctx); err != nil {
		t.Fatalf("GetLibVersion: %v", err)
	}
	if _, err := cli.GetCapabilities(ctx); err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}

	// LookupDomainByName & LookupDomainByUUID
	ref, err := cli.LookupDomainByName(ctx, "p88-vm")
	if err != nil || ref.Name != "p88-vm" {
		t.Fatalf("LookupDomainByName: %+v err=%v", ref, err)
	}
	_, _ = cli.LookupDomainByUUID(ctx, ref.UUID)
	// Error decoding on missing domain triggers VIR_NET_ERROR -> DecodeRemoteError
	if _, err := cli.LookupDomainByName(ctx, "does-not-exist"); err == nil {
		t.Fatal("expected remote error for missing domain")
	}

	// Autostart get/set
	if err := cli.SetDomainAutostart(ctx, ref, true); err != nil {
		t.Fatalf("SetDomainAutostart: %v", err)
	}
	auto, err := cli.GetDomainAutostart(ctx, ref)
	if err != nil || !auto {
		t.Fatalf("GetDomainAutostart = %v err=%v, want true", auto, err)
	}

	// Power lifecycle: suspend, resume, reboot, reset, managed save, shutdown, start, destroy
	if err := cli.SuspendDomain(ctx, ref); err != nil {
		t.Fatalf("SuspendDomain: %v", err)
	}
	if err := cli.ResumeDomain(ctx, ref); err != nil {
		t.Fatalf("ResumeDomain: %v", err)
	}
	if err := cli.RebootDomain(ctx, ref); err != nil {
		t.Fatalf("RebootDomain: %v", err)
	}
	if err := cli.ResetDomain(ctx, ref); err != nil {
		t.Fatalf("ResetDomain: %v", err)
	}
	if err := cli.ManagedSaveDomain(ctx, ref); err != nil {
		t.Fatalf("ManagedSaveDomain: %v", err)
	}
	hasSave, err := cli.HasManagedSaveImage(ctx, ref)
	if err != nil || !hasSave {
		t.Fatalf("HasManagedSaveImage = %v err=%v", hasSave, err)
	}
	if err := cli.StartDomain(ctx, ref); err != nil {
		t.Fatalf("StartDomain: %v", err)
	}
	if err := cli.ShutdownDomain(ctx, ref); err != nil {
		t.Fatalf("ShutdownDomain: %v", err)
	}
	if err := cli.StartDomain(ctx, ref); err != nil {
		t.Fatalf("StartDomain 2: %v", err)
	}
	if err := cli.DestroyDomain(ctx, ref); err != nil {
		t.Fatalf("DestroyDomain: %v", err)
	}

	// SetDomainVCPUs & SetDomainMemory (exercise wire encoding)
	_ = cli.SetDomainVCPUs(ctx, ref, 4, DomainAffectConfig)
	_ = cli.SetDomainMemory(ctx, ref, 4194304, DomainAffectConfig)

	// Storage volumes & networks
	pools, err := cli.ListStoragePools(ctx)
	if err != nil || len(pools) == 0 {
		t.Fatalf("ListStoragePools: %+v err=%v", pools, err)
	}
	if _, _, err := cli.CreateStorageVolume(ctx, pools[0].Ref, "extra.qcow2", 10, "qcow2"); err != nil {
		t.Fatalf("CreateStorageVolume: %v", err)
	}
	vols, err := cli.ListStorageVolumes(ctx, pools[0].Ref)
	if err != nil || len(vols) == 0 {
		t.Fatalf("ListStorageVolumes: %+v err=%v", vols, err)
	}
	nets, err := cli.ListNetworks(ctx)
	if err != nil || len(nets) == 0 {
		t.Fatalf("ListNetworks: %+v err=%v", nets, err)
	}

	// ResolveDomainIPs
	ips := cli.ResolveDomainIPs(ctx, ref, []string{"52:54:00:aa:bb:ee"})
	if len(ips) == 0 || ips[0] != "192.168.122.99" {
		t.Fatalf("ResolveDomainIPs = %v, want [192.168.122.99]", ips)
	}

	// Undefine
	if err := cli.UndefineDomain(ctx, ref); err != nil {
		t.Fatalf("UndefineDomain: %v", err)
	}

	// Idempotent Close & error on closed client
	_ = cli.Close()
	if _, err := cli.GetHostname(ctx); err == nil {
		t.Fatal("expected error calling RPC on closed client")
	}
}

func TestLibvirtXMLMutationHelpers(t *testing.T) {
	baseXML := `<domain type="kvm">
  <name>edit-vm</name>
  <uuid>4d92ec27-8b6e-4c72-9f44-1a2b3c4d5e11</uuid>
  <memory unit="GiB">2</memory>
  <currentMemory unit="GiB">2</currentMemory>
  <vcpu placement="static">2</vcpu>
  <os>
    <type arch="x86_64" machine="pc-q35-8.2">hvm</type>
    <boot dev="hd"/>
  </os>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="/images/root.qcow2"/>
      <target dev="vda" bus="virtio"/>
      <address type="pci" domain="0x0000" bus="0x04" slot="0x00" function="0x0"/>
    </disk>
    <interface type="network">
      <mac address="52:54:00:11:22:33"/>
      <source network="default"/>
      <model type="virtio"/>
    </interface>
  </devices>
</domain>`

	// ApplyDomainComputeAndBootEdit
	edited, err := ApplyDomainComputeAndBootEdit(baseXML, DomainComputeBootEdit{
		Title:            "Edit VM",
		Description:      "Phase 88 test VM",
		VCPUCurrent:      4,
		VCPUMax:          6,
		CPUMode:          "host-passthrough",
		MemoryKiB:        4194304,
		CurrentMemoryKiB: 4194304,
		BootDevs:         []string{"cdrom", "hd"},
		BootMenu:         true,
	})
	if err != nil {
		t.Fatalf("ApplyDomainComputeAndBootEdit: %v", err)
	}
	if !strings.Contains(edited, `>6<`) || !strings.Contains(edited, `slot="0x00"`) {
		t.Fatalf("unexpected edited XML:\n%s", edited)
	}

	// Attach & Detach Disk
	withDisk, err := AttachDiskToDomainXML(edited, DomainDisk{
		Type:       "file",
		Device:     "disk",
		DriverName: "qemu",
		DriverType: "qcow2",
		SourceFile: "/images/data.qcow2",
		TargetDev:  "vdb",
		Bus:        "virtio",
	})
	if err != nil {
		t.Fatalf("AttachDiskToDomainXML: %v", err)
	}
	if !strings.Contains(withDisk, "/images/data.qcow2") {
		t.Fatalf("disk not attached:\n%s", withDisk)
	}
	withoutDisk, err := DetachDiskFromDomainXML(withDisk, "vdb")
	if err != nil {
		t.Fatalf("DetachDiskFromDomainXML: %v", err)
	}
	if strings.Contains(withoutDisk, "/images/data.qcow2") {
		t.Fatalf("disk not detached:\n%s", withoutDisk)
	}

	// Attach, SetNICLinkState, Detach NIC
	withNIC, err := AttachNICToDomainXML(withoutDisk, DomainNIC{
		Type:   "network",
		Source: "default",
		Model:  "virtio",
		MAC:    "52:54:00:99:88:77",
	})
	if err != nil {
		t.Fatalf("AttachNICToDomainXML: %v", err)
	}
	if !strings.Contains(withNIC, "52:54:00:99:88:77") {
		t.Fatalf("NIC not attached:\n%s", withNIC)
	}
	ifaceXML, downNIC, err := SetNICLinkStateXML(withNIC, "52:54:00:99:88:77", false)
	if err != nil {
		t.Fatalf("SetNICLinkStateXML down: %v", err)
	}
	if !strings.Contains(ifaceXML, `state="down"`) || !strings.Contains(downNIC, `state="down"`) {
		t.Fatalf("NIC link state down missing:\niface=%s\ndom=%s", ifaceXML, downNIC)
	}
	withoutNIC, err := DetachNICFromDomainXML(downNIC, "52:54:00:99:88:77")
	if err != nil {
		t.Fatalf("DetachNICFromDomainXML: %v", err)
	}
	if strings.Contains(withoutNIC, "52:54:00:99:88:77") {
		t.Fatalf("NIC not detached:\n%s", withoutNIC)
	}

	// parseMemoryToKiB variants
	if got := parseMemoryToKiB("2", "GiB"); got != 2*1024*1024 {
		t.Fatalf("2 GiB = %d KiB", got)
	}
	if got := parseMemoryToKiB("512", "MiB"); got != 512*1024 {
		t.Fatalf("512 MiB = %d KiB", got)
	}
	if got := parseMemoryToKiB("1024", "bytes"); got != 1 {
		t.Fatalf("1024 bytes = %d KiB", got)
	}
	if got := parseMemoryToKiB("100", "MB"); got != (100*1000*1000)/1024 {
		t.Fatalf("100 MB = %d KiB", got)
	}

	// BuildStorageVolCreateXML
	volXML := BuildStorageVolCreateXML("disk.qcow2", 20, "qcow2")
	if !strings.Contains(volXML, "disk.qcow2") || !strings.Contains(volXML, "qcow2") {
		t.Fatalf("unexpected BuildStorageVolCreateXML:\n%s", volXML)
	}
}

func TestLibvirtXDRHelpersAndErrorStrings(t *testing.T) {
	u, err := ParseUUID("11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	enc := NewEncoder(128)
	enc.WriteInt64(-9876543210)
	enc.WriteOpaque([]byte{0xDE, 0xAD, 0xBE})
	enc.WriteNetworkRef(NetworkRef{Name: "default", UUID: u})
	dec := NewDecoder(enc.Bytes())
	if dec.Remaining() == 0 {
		t.Fatal("expected remaining bytes > 0")
	}
	v64, err := dec.ReadInt64()
	if err != nil || v64 != -9876543210 {
		t.Fatalf("ReadInt64 = %d err=%v", v64, err)
	}
	op, err := dec.ReadUint32()
	if err != nil || op != 3 {
		t.Fatalf("opaque len = %d err=%v", op, err)
	}
	if _, err := dec.ReadFixedBytes(3); err != nil {
		t.Fatalf("ReadFixedBytes: %v", err)
	}
	nref, err := dec.ReadNetworkRef()
	if err != nil || nref.Name != "default" {
		t.Fatalf("ReadNetworkRef = %+v err=%v", nref, err)
	}

	// Error() stringers
	if msg := (&PermissionDeniedError{SocketPath: "/run/libvirt/libvirt-sock"}).Error(); !strings.Contains(msg, "libvirt-sock") {
		t.Fatalf("unexpected PermissionDeniedError: %q", msg)
	}
	if msg := (&RemoteError{Code: 42, Domain: 10, Message: "domain not found"}).Error(); !strings.Contains(msg, "domain not found") {
		t.Fatalf("unexpected RemoteError: %q", msg)
	}

	// DomainState String()
	for _, st := range []DomainState{DomainNoState, DomainRunning, DomainBlocked, DomainPaused, DomainShutdown, DomainShutoff, DomainCrashed, DomainPMSuspended, DomainState(99)} {
		if st.String() == "" {
			t.Fatalf("empty DomainState string for %d", st)
		}
	}

	// Truncated frame ReadFrame error
	var tiny [2]byte
	if _, _, err := ReadFrame(bytes.NewReader(tiny[:])); err == nil {
		t.Fatal("expected error for truncated XDR frame")
	}
	var hdrBuf [4]byte
	binary.BigEndian.PutUint32(hdrBuf[:], 4)
	if _, _, err := ReadFrame(io.MultiReader(bytes.NewReader(hdrBuf[:]))); err == nil {
		t.Fatal("expected error for EOF mid-frame")
	}
}

func FuzzLibvirtXDRFrameDecode(f *testing.F) {
	hdr := MessageHeader{Program: RemoteProgram, Version: RemoteProtocolVersion, Proc: 1, Type: MsgCall, Serial: 1}
	f.Add(EncodeFrame(hdr, nil))
	f.Add([]byte{0x00, 0x00, 0x00, 0x04})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ReadFrame(bytes.NewReader(data))
	})
}

func TestLibvirtAdditionalCoverage(t *testing.T) {
	// DefaultSocketCandidates for system, session, and custom socket query
	for _, uri := range []string{"qemu:///system", "qemu:///session", "qemu+unix:///system?socket=/tmp/custom.sock"} {
		if cands := DefaultSocketCandidates(uri, ""); len(cands) == 0 {
			t.Fatalf("DefaultSocketCandidates(%q) returned empty", uri)
		}
	}
	if cands := DefaultSocketCandidates("qemu:///system", "/tmp/explicit.sock"); len(cands) == 0 || cands[0] != "/tmp/explicit.sock" {
		t.Fatalf("unexpected explicit socket candidates: %v", cands)
	}

	// ConsoleStream.handleIncomingFrame + abortFromServer
	pr, pw := io.Pipe()
	s := &ConsoleStream{
		client: &Client{streams: make(map[uint32]*ConsoleStream)},
		pipeR:  pr,
		pipeW:  pw,
	}
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 32)
		n, _ := pr.Read(buf)
		done <- buf[:n]
	}()
	s.handleIncomingFrame(MessageHeader{Status: StatusContinue}, []byte("hello"))
	if got := string(<-done); got != "hello" {
		t.Fatalf("got stream bytes %q, want hello", got)
	}
	s.handleIncomingFrame(MessageHeader{Status: StatusOK}, nil)
	s.abortFromServer(&RemoteError{Code: 99, Message: "stream reset"})
	_ = pr.Close()

	// RemoteError.Error() with zero message / domain code
	if msg := (&RemoteError{Code: 5}).Error(); msg == "" {
		t.Fatal("expected non-empty RemoteError string")
	}

	// AttachDiskToDomainXML defaults + AttachNICToDomainXML bridge/direct/user
	domXML := `<domain type="kvm"><name>d</name><uuid>4d92ec27-8b6e-4c72-9f44-1a2b3c4d5e22</uuid><memory>1024</memory><vcpu>1</vcpu><os><type>hvm</type></os><devices></devices></domain>`
	d1, err := AttachDiskToDomainXML(domXML, DomainDisk{SourceFile: "/img/a.iso", Device: "cdrom", ReadOnly: true})
	if err != nil || !strings.Contains(d1, "/img/a.iso") {
		t.Fatalf("AttachDisk failed: err=%v xml=%s", err, d1)
	}
	if _, err := AttachDiskToDomainXML("<broken>", DomainDisk{SourceFile: "/img/b.qcow2"}); err == nil {
		t.Fatal("expected error for broken XML")
	}
	if _, err := AttachNICToDomainXML("<broken>", DomainNIC{Type: "network"}); err == nil {
		t.Fatal("expected error for broken XML")
	}
	d2, err := AttachNICToDomainXML(d1, DomainNIC{Type: "bridge", Source: "br0"})
	if err != nil || !strings.Contains(d2, "br0") {
		t.Fatalf("AttachNIC bridge failed: err=%v", err)
	}
	d3, err := AttachNICToDomainXML(d2, DomainNIC{Type: "direct", Source: "eth0", Mode: "bridge"})
	if err != nil || !strings.Contains(d3, "eth0") {
		t.Fatalf("AttachNIC direct failed: err=%v", err)
	}
	d4, err := AttachNICToDomainXML(d3, DomainNIC{Type: "user"})
	if err != nil {
		t.Fatalf("AttachNIC user failed: err=%v", err)
	}
	// EnsureEmbeddedVNCInDomainXML on domain with no graphics, then again on domain with VNC
	withVNC, err := EnsureEmbeddedVNCInDomainXML(d4, "", false)
	if err != nil || !strings.Contains(withVNC, `type="vnc"`) {
		t.Fatalf("EnsureEmbeddedVNCInDomainXML failed: err=%v", err)
	}
	withVNC2, err := EnsureEmbeddedVNCInDomainXML(withVNC, "pw2", true)
	if err != nil || !strings.Contains(withVNC2, "pw2") {
		t.Fatalf("EnsureEmbeddedVNCInDomainXML update failed: err=%v", err)
	}
	// BuildStorageVolCreateXML default format
	if vol := BuildStorageVolCreateXML("raw.img", 5, ""); !strings.Contains(vol, "raw.img") {
		t.Fatalf("unexpected BuildStorageVolCreateXML: %s", vol)
	}
	// staticSocketAddr methods
	a := staticSocketAddr("ssh-unix")
	if a.Network() != "unix" || a.String() != "ssh-unix" {
		t.Fatalf("unexpected staticSocketAddr: %s / %s", a.Network(), a.String())
	}
	// ParseMemoryToKiB unknown / KiB / KB
	if got := parseMemoryToKiB("1024", "KiB"); got != 1024 {
		t.Fatalf("1024 KiB = %d", got)
	}
	if got := parseMemoryToKiB("2000", "KB"); got != 1953 {
		t.Fatalf("2000 KB = %d", got)
	}
	if got := parseMemoryToKiB("bad", "GiB"); got != 0 {
		t.Fatalf("bad GiB = %d", got)
	}
}

func TestLibvirtRelayAndXDRErrorBoundaries(t *testing.T) {
	// Exercise isDefaultSystemOrSessionSocket
	if !isDefaultSystemOrSessionSocket([]string{"/var/run/libvirt/libvirt-sock"}) {
		t.Fatal("expected true for /var/run/libvirt/libvirt-sock")
	}
	if isDefaultSystemOrSessionSocket([]string{"/tmp/my-custom.sock"}) {
		t.Fatal("expected false for custom socket")
	}

	// Exercise ReadHeader / ReadString / ReadUint64 / ReadBool / ReadOptString / ReadDomainRef errors on truncated buffer
	short := NewDecoder([]byte{0x00, 0x01})
	if _, err := short.ReadHeader(); err == nil {
		t.Fatal("expected ReadHeader error on truncated buffer")
	}
	if _, err := short.ReadUint64(); err == nil {
		t.Fatal("expected ReadUint64 error on truncated buffer")
	}
	if _, err := short.ReadString(); err == nil {
		t.Fatal("expected ReadString error on truncated buffer")
	}
	if _, err := short.ReadOptString(); err == nil {
		t.Fatal("expected ReadOptString error on truncated buffer")
	}
	if _, err := short.ReadBool(); err == nil {
		t.Fatal("expected ReadBool error on truncated buffer")
	}
	if _, err := short.ReadDomainRef(); err == nil {
		t.Fatal("expected ReadDomainRef error on truncated buffer")
	}
	if _, err := short.ReadStoragePoolRef(); err == nil {
		t.Fatal("expected ReadStoragePoolRef error on truncated buffer")
	}
	if _, err := short.ReadStorageVolRef(); err == nil {
		t.Fatal("expected ReadStorageVolRef error on truncated buffer")
	}
	if _, err := short.ReadSnapshotRef(); err == nil {
		t.Fatal("expected ReadSnapshotRef error on truncated buffer")
	}
	if _, err := short.ReadNetworkRef(); err == nil {
		t.Fatal("expected ReadNetworkRef error on truncated buffer")
	}

	// ParseStoragePoolTargetPath missing/empty & ParseSnapshotXML
	if got := ParseStoragePoolTargetPath("<pool/>"); got != "" {
		t.Fatalf("expected empty pool target path, got %q", got)
	}
	_ = ParseSnapshotXML("<broken")
}

func FuzzParseDomainXMLP88(f *testing.F) {
	f.Add(`<domain type="kvm"><name>vm</name><uuid>4d92ec27-8b6e-4c72-9f44-1a2b3c4d5e6f</uuid><memory unit="KiB">1024</memory><vcpu>1</vcpu><os><type>hvm</type></os><devices/></domain>`)
	f.Add(`<broken`)
	f.Add(``)
	f.Fuzz(func(t *testing.T, xmlStr string) {
		_, _ = ParseDomainXML(xmlStr)
	})
}
