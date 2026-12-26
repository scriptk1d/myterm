// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file discussions_hardening_test.go
 * @brief Unit tests covering IPv6 extension-header chain walking, endpoint IP extraction,
 *        built-in service ingress registry, netbridge flow caps, Wintun verification, and privilege CLI guards.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSkipIPv6ExtHeadersAndParseL3L4(t *testing.T) {
	src6 := netip.MustParseAddr("fd00::1").As16()
	dst6 := netip.MustParseAddr("fd00::2").As16()

	buildIPv6Base := func(nextHdr uint8, payload []byte) []byte {
		pkt := make([]byte, 40+len(payload))
		pkt[0] = 0x60 // IPv6
		binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
		pkt[6] = nextHdr
		pkt[7] = 64
		copy(pkt[8:24], src6[:])
		copy(pkt[24:40], dst6[:])
		copy(pkt[40:], payload)
		return pkt
	}

	// Build TCP SYN L4 header (20 bytes)
	tcpHdr := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpHdr[0:2], 51234)
	binary.BigEndian.PutUint16(tcpHdr[2:4], 21119)
	tcpHdr[13] = 0x02 // SYN

	// Hop-by-Hop (0, 8B) -> Fragment (44, 8B, offset=0) -> AH (51, 16B: hdrLen=2 -> (2+2)*4=16) -> TCP (6)
	hbh := []byte{44, 0, 0, 0, 0, 0, 0, 0}
	frag0 := []byte{51, 0, 0x00, 0x01, 0, 0, 0, 1} // M=1, fragOffset=0
	ah := make([]byte, 16)
	ah[0] = 6 // TCP
	ah[1] = 2 // (2+2)*4 = 16 bytes
	chain := append(append(append([]byte{}, hbh...), frag0...), ah...)
	chain = append(chain, tcpHdr...)

	pkt := buildIPv6Base(0, chain)
	proto, off, ok := skipIPv6ExtHeaders(pkt)
	if !ok || proto != 6 || off != 40+8+8+16 {
		t.Fatalf("skipIPv6ExtHeaders mismatch: ok=%v proto=%d off=%d", ok, proto, off)
	}
	info, ok := parseL3L4(pkt)
	if !ok || info.ipVersion != 6 || info.proto != 6 || info.srcPort != 51234 || info.dstPort != 21119 || info.tcpFlags != 0x02 {
		t.Fatalf("parseL3L4 IPv6 ext-header chain mismatch: ok=%v info=%+v", ok, info)
	}

	// IPv6 UDP + Routing/Destination Options headers
	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], 53000)
	binary.BigEndian.PutUint16(udpHdr[2:4], 5353)
	routing := []byte{60, 0, 0, 0, 0, 0, 0, 0}
	destOpt := []byte{17, 0, 0, 0, 0, 0, 0, 0}
	pktUDP := buildIPv6Base(43, append(append(routing, destOpt...), udpHdr...))
	infoUDP, ok := parseL3L4(pktUDP)
	if !ok || infoUDP.proto != 17 || infoUDP.srcPort != 53000 || infoUDP.dstPort != 5353 {
		t.Fatalf("parseL3L4 IPv6 UDP mismatch: ok=%v info=%+v", ok, infoUDP)
	}

	// Non-initial IPv6 fragment (offset != 0) must return ok=false
	fragNonZero := []byte{6, 0, 0x00, 0x08, 0, 0, 0, 1}
	pktFrag := buildIPv6Base(44, append(fragNonZero, tcpHdr...))
	if _, _, ok := skipIPv6ExtHeaders(pktFrag); ok {
		t.Fatal("expected non-zero IPv6 fragment offset to report ok=false")
	}

	// Depth > 8 extension header chain must be rejected cleanly
	var deep []byte
	for i := 0; i < 10; i++ {
		deep = append(deep, 60, 0, 0, 0, 0, 0, 0, 0)
	}
	deep = append(deep, tcpHdr...)
	if _, _, ok := skipIPv6ExtHeaders(buildIPv6Base(60, deep)); ok {
		t.Fatal("expected >8 IPv6 extension header chain to return ok=false")
	}

	// Truncated packet checks
	if _, _, ok := skipIPv6ExtHeaders(make([]byte, 20)); ok {
		t.Fatal("expected short IPv6 header to fail")
	}
	if _, _, ok := skipIPv6ExtHeaders(buildIPv6Base(0, []byte{6})); ok {
		t.Fatal("expected truncated Hop-by-Hop header to fail")
	}
	if _, _, ok := skipIPv6ExtHeaders(buildIPv6Base(44, []byte{6, 0, 0})); ok {
		t.Fatal("expected truncated Fragment header to fail")
	}
	if _, _, ok := skipIPv6ExtHeaders(buildIPv6Base(51, []byte{6, 4})); ok {
		t.Fatal("expected truncated AH header to fail")
	}
}

func TestExtractEndpointIPsAndIngressPolicyRegistry(t *testing.T) {
	if ips := extractEndpointIPs(""); len(ips) != 0 {
		t.Fatalf("expected empty slice, got %v", ips)
	}
	if ip := extractEndpointIP(""); ip.IsValid() {
		t.Fatalf("expected invalid Addr on empty endpoint, got %v", ip)
	}
	if ip := extractEndpointIP("203.0.113.10:51820"); ip.String() != "203.0.113.10" {
		t.Fatalf("unexpected IPv4 endpoint IP: %v", ip)
	}
	if ip := extractEndpointIP("[2001:db8::9]:51820"); ip.String() != "2001:db8::9" {
		t.Fatalf("unexpected IPv6 endpoint IP: %v", ip)
	}
	if ip := extractEndpointIP("198.51.100.7"); ip.String() != "198.51.100.7" {
		t.Fatalf("unexpected bare endpoint IP: %v", ip)
	}
	if ips := extractEndpointIPs("localhost:51820"); len(ips) == 0 {
		t.Fatal("expected localhost to resolve at least one loopback IP")
	}
	if ipv4MaskString(-1) != "0.0.0.0" || ipv4MaskString(24) != "255.255.255.0" || ipv4MaskString(40) != "255.255.255.255" {
		t.Fatal("ipv4MaskString boundary check failed")
	}

	cfgDefault := ClientProfileConfig{}
	if !cfgDefault.ExposeLocalServicesEnabled() || cfgDefault.EffectiveIngressMode() != IngressModeBuiltin {
		t.Fatalf("expected default profile to enable built-in ingress, mode=%q", cfgDefault.EffectiveIngressMode())
	}
	cfgOff := ClientProfileConfig{IngressMode: IngressModeOff}
	if cfgOff.ExposeLocalServicesEnabled() {
		t.Fatal("expected IngressModeOff to report ExposeLocalServicesEnabled=false")
	}

	// Built-in services registry & dynamic provider
	RegisterBuiltinService("test-mydesk", "", "other", 21119)
	SetBuiltinServicesProvider(func() []BuiltinServiceEntry {
		return []BuiltinServiceEntry{
			{Tag: "dyn-zero", Port: 0},
			{Tag: "dyn-http", Label: "HTTP Share", Proto: "any", Port: 8799},
		}
	})
	defer func() {
		UnregisterBuiltinService("test-mydesk")
		SetBuiltinServicesProvider(nil)
	}()
	svcs := SnapshotBuiltinServices()
	if len(svcs) < 2 {
		t.Fatalf("expected >= 2 built-in services, got %+v", svcs)
	}

	rules, err := ParseIngressRules("8080->3000, 3306->192.168.1.50:3306")
	if err != nil || len(rules) != 2 {
		t.Fatalf("ParseIngressRules failed: err=%v rules=%+v", err, rules)
	}
	if got := rules[0].ResolveRuleTarget(netip.MustParseAddr("10.66.66.2")); got != "127.0.0.1:3000" {
		t.Fatalf("unexpected v4 loopback target %q", got)
	}
	if got := rules[0].ResolveRuleTarget(netip.MustParseAddr("fd00::2")); got != "[::1]:3000" {
		t.Fatalf("unexpected v6 loopback target %q", got)
	}
	if got := rules[1].ResolveRuleTarget(netip.MustParseAddr("10.66.66.2")); got != "192.168.1.50:3306" {
		t.Fatalf("unexpected explicit host target %q", got)
	}

	// Manager.UpdateProfileIngressPolicy
	mgr := NewManager()
	if err := mgr.UpdateProfileIngressPolicy("missing", IngressModeBuiltin, ""); err == nil {
		t.Fatal("expected missing profile error")
	}
	mgr.UpsertProfile(ClientProfileConfig{ID: "p1", Name: "p1"})
	if err := mgr.UpdateProfileIngressPolicy("p1", IngressModeCustom, "invalid->999999"); err == nil {
		t.Fatal("expected invalid rule spec error")
	}
	if err := mgr.UpdateProfileIngressPolicy("p1", IngressModeCustom, "22, 8443->443"); err != nil {
		t.Fatalf("UpdateProfileIngressPolicy failed: %v", err)
	}
	if mgr.Profiles()[0].IngressMode != IngressModeCustom {
		t.Fatalf("expected updated profile mode=custom, got %+v", mgr.Profiles()[0])
	}
}

func TestNetbridgeClassifyAndFlowCaps(t *testing.T) {
	b := &localServiceBridge{
		tcpFlows:         make(map[flowKey]flowTarget),
		udpFlows:         make(map[flowKey]flowTarget),
		nsOutUDPPorts:    make(map[uint16]time.Time),
		reservedTCPPorts: map[uint16]struct{}{53: {}},
		reservedUDPPorts: map[uint16]struct{}{53: {}},
	}
	_ = b.SetPolicy(IngressModeAllLocal, "")

	src := netip.MustParseAddr("10.66.66.3")
	dst := netip.MustParseAddr("10.66.66.2")

	if got := b.classifyTCP(flowKey{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 53}, 0x02); got != flowTargetBase {
		t.Fatalf("expected reserved TCP port 53 -> base, got %v", got)
	}
	if got := b.classifyTCP(flowKey{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 22}, 0x10); got != flowTargetBase {
		t.Fatalf("expected ACK-only TCP -> base, got %v", got)
	}
	fk22 := flowKey{srcIP: src, dstIP: dst, srcPort: 40001, dstPort: 22}
	if got := b.classifyTCP(fk22, 0x02); got != flowTargetForward {
		t.Fatalf("expected inbound SYN -> forward, got %v", got)
	}
	b.activeTCPCount.Store(bridgeMaxTCPFlows)
	if got := b.classifyTCP(flowKey{srcIP: src, dstIP: dst, srcPort: 40002, dstPort: 22}, 0x02); got != flowTargetBase {
		t.Fatalf("expected TCP flow cap to fallback cleanly, got %v", got)
	}
	b.activeTCPCount.Store(0)

	b.recordOutboundUDPPort(55111)
	if got := b.classifyUDP(flowKey{srcIP: src, dstIP: dst, srcPort: 51820, dstPort: 55111}); got != flowTargetBase {
		t.Fatalf("expected outbound UDP reply port to route to base, got %v", got)
	}
	if got := b.classifyUDP(flowKey{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 53}); got != flowTargetBase {
		t.Fatalf("expected reserved UDP port 53 -> base, got %v", got)
	}
	if got := b.classifyUDP(flowKey{srcIP: src, dstIP: dst, srcPort: 40000, dstPort: 8873}); got != flowTargetForward {
		t.Fatalf("expected inbound UDP -> forward, got %v", got)
	}
	b.activeUDPCount.Store(bridgeMaxUDPFlows)
	if got := b.classifyUDP(flowKey{srcIP: src, dstIP: dst, srcPort: 40001, dstPort: 8873}); got != flowTargetBase {
		t.Fatalf("expected UDP flow cap to fallback cleanly, got %v", got)
	}
}

func TestWintunHardeningAndCLIPrivilegeHelpers(t *testing.T) {
	// Build minimal valid PE/COFF amd64 image (machine 0x8664)
	peBuf := make([]byte, 160)
	peBuf[0] = 'M'
	peBuf[1] = 'Z'
	binary.LittleEndian.PutUint32(peBuf[0x3c:0x40], 0x40)
	copy(peBuf[0x40:0x44], "PE\x00\x00")
	binary.LittleEndian.PutUint16(peBuf[0x44:0x46], 0x8664) // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(peBuf[0x56:0x58], 0x2000) // IMAGE_FILE_DLL

	if err := VerifyPEHeader(peBuf); err != nil {
		t.Fatalf("VerifyPEHeader valid PE failed: %v", err)
	}
	if err := VerifyPEHeaderForArch(peBuf, "amd64"); err != nil {
		t.Fatalf("VerifyPEHeaderForArch amd64 failed: %v", err)
	}
	if err := VerifyPEHeaderForArch(peBuf, "arm64"); err == nil {
		t.Fatal("expected machine mismatch error for arm64 vs amd64 PE")
	}
	if err := VerifyPEHeader([]byte("not-a-pe")); err == nil {
		t.Fatal("expected short non-PE buffer to fail")
	}

	tmp := t.TempDir()
	staged := filepath.Join(tmp, "staged-wintun.dll")
	if err := atomicWriteFile(staged, peBuf, 0o600); err != nil {
		t.Fatalf("atomicWriteFile: %v", err)
	}
	sum := sha256.Sum256(peBuf)
	sumHex := hex.EncodeToString(sum[:])

	// CopyWintunFileElevatedCLI confinement & digest checks
	if err := CopyWintunFileElevatedCLI("", sumHex); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := CopyWintunFileElevatedCLI(staged, sumHex); err == nil {
		t.Fatal("expected non-canonical staging path confinement rejection")
	}
	canon, err := WintunStagingPath()
	if err == nil {
		if err := CopyWintunFileElevatedCLI(canon, "badlen"); err == nil {
			t.Fatal("expected invalid sha256 length error")
		}
		if err := CopyWintunFileElevatedCLI(canon, strings.Repeat("z", 64)); err == nil {
			t.Fatal("expected invalid sha256 hex error")
		}
	}

	// CopyWintunFileElevated & copyWintunVerifiedInternal checks
	if err := CopyWintunFileElevated("", tmp); err == nil {
		t.Fatal("expected empty staged path error")
	}
	if err := copyWintunVerifiedInternal(staged, filepath.Join(tmp, "out"), strings.Repeat("0", 64), "amd64", false); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if runtime.GOOS != "windows" {
		outDir := filepath.Join(tmp, "installed")
		if err := copyWintunVerifiedInternal(staged, outDir, sumHex, "amd64", false); err != nil {
			t.Fatalf("copyWintunVerifiedInternal valid failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(outDir, "wintun.dll")); err != nil {
			t.Fatalf("expected installed wintun.dll: %v", err)
		}
		// Symlink must be rejected
		sym := filepath.Join(tmp, "sym-wintun.dll")
		_ = os.Symlink(staged, sym)
		if err := copyWintunVerifiedInternal(sym, outDir, sumHex, "amd64", false); err == nil {
			t.Fatal("expected symlink staged dll to be rejected")
		}
	}

	// isWritePermissionError branches
	if isWritePermissionError(nil) {
		t.Fatal("nil must not be permission error")
	}
	if !isWritePermissionError(os.ErrPermission) ||
		!isWritePermissionError(errors.New("Access is denied")) ||
		!isWritePermissionError(errors.New("read-only file system")) ||
		isWritePermissionError(errors.New("network unreachable")) {
		t.Fatal("isWritePermissionError classification mismatch")
	}

	// EscapeWindowsCLIArg & BuildInstallWintunCLIArgWithHash
	if got := EscapeWindowsCLIArg(""); got != `""` {
		t.Fatalf("EscapeWindowsCLIArg empty = %q", got)
	}
	if got := EscapeWindowsCLIArg(`C:\Temp\wintun.dll`); got != `"C:\Temp\wintun.dll"` {
		t.Fatalf("EscapeWindowsCLIArg simple = %q", got)
	}
	escaped := EscapeWindowsCLIArg(`C:\Program Files\My "App"\dir\`)
	if !strings.HasPrefix(escaped, `"`) || !strings.HasSuffix(escaped, `\\"`) {
		t.Fatalf("EscapeWindowsCLIArg trailing backslash & quote mismatch: %s", escaped)
	}
	cliWithHash := BuildInstallWintunCLIArgWithHash(`C:\Temp\wintun.dll`, sumHex)
	if !strings.Contains(cliWithHash, "--install-wintun-sha256 "+sumHex) {
		t.Fatalf("unexpected CLI arg with hash: %s", cliWithHash)
	}
	if strings.Contains(BuildInstallWintunCLIArgWithHash(`C:\Temp\wintun.dll`, "short"), "--install-wintun-sha256") {
		t.Fatal("short hash should be omitted")
	}

	// Linux capability allowlist guards & non-Windows RunElevatedInstallWintun guard
	if !IsAllowedLinuxCapSpec("cap_net_admin+ep") || IsAllowedLinuxCapSpec("cap_sys_admin+ep") {
		t.Fatal("Linux capability allowlist check failed")
	}
	if _, err := GrantLinuxCapabilities(context.Background(), "", "cap_net_admin+ep", "", false); err == nil {
		t.Fatal("expected empty exePath error")
	}
	if _, err := GrantLinuxCapabilities(context.Background(), "/usr/bin/true", "cap_sys_admin+ep", "", false); err == nil {
		t.Fatal("expected disallowed capability spec error")
	}
	if runtime.GOOS != "windows" {
		if isCurrentProcessAdminWindows() {
			t.Fatal("expected false on non-Windows")
		}
		if err := RunElevatedInstallWintun(staged); err == nil {
			t.Fatal("expected non-Windows error from RunElevatedInstallWintun")
		}
	}
}

func TestServerUpdateIngressPolicyAndHostValidation(t *testing.T) {
	srv := NewServer(ServerConfig{ListenPort: 51820, SubnetCIDR: "10.66.66.1/24"})
	if err := srv.UpdateIngressPolicy(IngressModeCustom, "invalid->999999"); err == nil {
		t.Fatal("expected invalid rule error on Server.UpdateIngressPolicy")
	}
	if err := srv.UpdateIngressPolicy(IngressModeCustom, "22, 8080->3000"); err != nil {
		t.Fatalf("Server.UpdateIngressPolicy valid failed: %v", err)
	}
	if err := srv.UpdateIngressPolicy(IngressModeOff, ""); err != nil {
		t.Fatalf("Server.UpdateIngressPolicy off failed: %v", err)
	}

	for _, bad := range []string{
		"80->0.0.0.0:80",
		"80->[::]:80",
		"80->169.254.169.254:80",
		"80->224.0.0.1:80",
		"80->255.255.255.255:80",
	} {
		if _, err := ParseIngressRules(bad); err == nil {
			t.Fatalf("expected unsafe target in %q to be rejected", bad)
		}
	}
	if rules, err := ParseIngressRules("8080->localhost:8080"); err != nil || len(rules) != 1 {
		t.Fatalf("expected localhost target to succeed, err=%v", err)
	}
}

func TestValidateWintunSignerSubjectPinning(t *testing.T) {
	if err := validateWintunSignerSubject("WireGuard LLC", "WireGuard LLC", []string{"WireGuard LLC"}); err != nil {
		t.Fatalf("expected official WireGuard LLC signer to pass, got %v", err)
	}
	if err := validateWintunSignerSubject("Microsoft Corporation", "Microsoft Corporation", []string{"Microsoft Corporation"}); err == nil {
		t.Fatal("expected arbitrary Microsoft-signed DLL to be rejected")
	}
	if err := validateWintunSignerSubject("WireGuard LLC", "Other Corp", []string{"WireGuard LLC"}); err == nil {
		t.Fatal("expected mismatched display name to be rejected")
	}
	if err := validateWintunSignerSubject("WireGuard LLC", "WireGuard LLC", []string{"Untrusted Org"}); err == nil {
		t.Fatal("expected mismatched Organization to be rejected")
	}
	if err := validateWintunSignerSubject("", "", nil); err == nil {
		t.Fatal("expected empty signer CN to be rejected")
	}
}
