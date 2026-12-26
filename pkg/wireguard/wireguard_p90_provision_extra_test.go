// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wireguard_p90_provision_extra_test.go
 * @brief Unit tests for Wintun local installation/staging, Server.Ping, and localServiceBridge packet helpers.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("simulated offline transport")
}

func TestWintunLocalInstallStagingAndDiscoveryFallback(t *testing.T) {
	// Offline transport must deterministically return DefaultWintunRelease().
	offlineClient := &http.Client{Transport: failingRoundTripper{}}
	rel := DiscoverLatestWintunRelease(context.Background(), offlineClient)
	if !rel.FromFallback || rel.Version != DefaultWintunVersion || rel.ZipURL != DefaultWintunZipURL {
		t.Fatalf("expected offline fallback to %s, got %+v", DefaultWintunVersion, rel)
	}

	// Invalid URL in DiscoverLatestWintunReleaseFromURL must also fall back cleanly.
	badURLRel := DiscoverLatestWintunReleaseFromURL(context.Background(), offlineClient, "://bad-url", true)
	if !badURLRel.FromFallback {
		t.Fatalf("expected invalid URL fallback, got %+v", badURLRel)
	}

	// Check architecture mappings including arm and unsupported.
	if arch, err := WintunArchForGOARCH("arm"); err != nil || arch != "arm" {
		t.Fatalf("expected arm -> arm, got %q err=%v", arch, err)
	}
	if _, err := WintunArchForGOARCH("mips64"); err == nil {
		t.Fatal("expected unsupported arch error for mips64")
	}

	// Check WintunStagingPath and CheckWintunInstalled.
	stagePath, err := WintunStagingPath()
	if err != nil || stagePath == "" {
		t.Fatalf("WintunStagingPath failed: path=%q err=%v", stagePath, err)
	}
	_, _ = CheckWintunInstalled()

	// InstallLocalWintunFile validation: empty path, missing file, invalid PE, valid DLL, valid ZIP.
	destDir := t.TempDir()
	if _, _, err := InstallLocalWintunFile("", "amd64", destDir); err == nil {
		t.Fatal("expected empty path error")
	}
	if _, _, err := InstallLocalWintunFile(filepath.Join(destDir, "missing.dll"), "amd64", destDir); err == nil {
		t.Fatal("expected missing file error")
	}

	badDLL := filepath.Join(destDir, "bad.dll")
	if err := os.WriteFile(badDLL, []byte("NOT-A-PE-BINARY-HEADER-AT-ALL..................................................."), 0o644); err != nil {
		t.Fatalf("write bad dll: %v", err)
	}
	if _, _, err := InstallLocalWintunFile(badDLL, "amd64", destDir); err == nil {
		t.Fatal("expected invalid PE error on bad.dll")
	}

	goodDLLSrc := filepath.Join(destDir, "source_wintun.dll")
	if err := os.WriteFile(goodDLLSrc, buildFakePE("LOCAL-DLL"), 0o644); err != nil {
		t.Fatalf("write good dll: %v", err)
	}
	outDir1 := t.TempDir()
	installed, needsUAC, err := InstallLocalWintunFile(goodDLLSrc, "amd64", outDir1)
	if err != nil || needsUAC || installed != filepath.Join(outDir1, "wintun.dll") {
		t.Fatalf("InstallLocalWintunFile(.dll) failed: path=%q uac=%v err=%v", installed, needsUAC, err)
	}

	zipSrc := filepath.Join(destDir, "wintun-0.14.1.zip")
	zipBytes := buildTestZip(t, map[string][]byte{
		"wintun/bin/arm64/wintun.dll": buildFakePE("LOCAL-ZIP-ARM64"),
	})
	if err := os.WriteFile(zipSrc, zipBytes, 0o644); err != nil {
		t.Fatalf("write local zip: %v", err)
	}
	outDir2 := t.TempDir()
	installedZip, needsUACZip, err := InstallLocalWintunFile(zipSrc, "arm64", outDir2)
	if err != nil || needsUACZip || installedZip != filepath.Join(outDir2, "wintun.dll") {
		t.Fatalf("InstallLocalWintunFile(.zip) failed: path=%q uac=%v err=%v", installedZip, needsUACZip, err)
	}

	// Empty destDir triggers staging path + needsElevation=true cleanly on any platform.
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	staged, needsStageUAC, err := InstallLocalWintunFile(goodDLLSrc, "amd64", "")
	if err != nil || !needsStageUAC || staged == "" {
		t.Fatalf("expected staging fallback when destDir empty, got path=%q uac=%v err=%v", staged, needsStageUAC, err)
	}

	// CopyWintunFileElevated validation.
	if err := CopyWintunFileElevated("", outDir2); err == nil {
		t.Fatal("expected empty stagedPath error")
	}
	if err := CopyWintunFileElevated(badDLL, outDir2); err == nil {
		t.Fatal("expected invalid PE error in CopyWintunFileElevated")
	}
	elevDest := t.TempDir()
	if err := CopyWintunFileElevated(staged, elevDest); err != nil {
		t.Fatalf("CopyWintunFileElevated failed: %v", err)
	}
}

func TestServerPingAndNetbridgeHelpers(t *testing.T) {
	// Exercise parseL3L4 on IPv4 TCP/UDP, IPv6 TCP/UDP, and truncated packets.
	if _, ok := parseL3L4([]byte{0x45, 0x00}); ok {
		t.Fatal("expected short packet to fail parseL3L4")
	}

	v4TCP := make([]byte, 40)
	v4TCP[0] = 0x45
	v4TCP[9] = 6 // TCP
	copy(v4TCP[12:16], []byte{10, 66, 66, 2})
	copy(v4TCP[16:20], []byte{10, 66, 66, 1})
	binary.BigEndian.PutUint16(v4TCP[20:22], 54321)
	binary.BigEndian.PutUint16(v4TCP[22:24], 21119)
	v4TCP[33] = 0x02 // SYN
	info4, ok := parseL3L4(v4TCP)
	if !ok || info4.ipVersion != 4 || info4.dstPort != 21119 || info4.tcpFlags != 0x02 {
		t.Fatalf("unexpected v4TCP parse result: ok=%v info=%+v", ok, info4)
	}

	v6UDP := make([]byte, 48)
	v6UDP[0] = 0x60
	v6UDP[6] = 17 // UDP
	v6UDP[23] = 2
	v6UDP[39] = 1
	binary.BigEndian.PutUint16(v6UDP[40:42], 5353)
	binary.BigEndian.PutUint16(v6UDP[42:44], 53)
	info6, ok := parseL3L4(v6UDP)
	if !ok || info6.ipVersion != 6 || info6.srcPort != 5353 || info6.dstPort != 53 {
		t.Fatalf("unexpected v6UDP parse result: ok=%v info=%+v", ok, info6)
	}

	if got := loopbackAddrForPort(netip.MustParseAddr("10.66.66.1"), 22); got != "127.0.0.1:22" {
		t.Fatalf("unexpected IPv4 loopbackAddrForPort: %s", got)
	}
	if got := loopbackAddrForPort(netip.MustParseAddr("fd00::1"), 22); got != "[::1]:22" {
		t.Fatalf("unexpected IPv6 loopbackAddrForPort: %s", got)
	}

	if _, ok := buildICMPv4EchoReply(v4TCP); ok {
		t.Fatal("expected TCP packet not to produce ICMPv4 echo reply")
	}

	// Verify Server.Ping -> connected ClientTunnel and Server self-ping + bridge method accessors.
	srvCfg := DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.SubnetCIDR = "10.66.77.1/24"
	tenant, err := NewTenantConfig(srvCfg, "ping-target", false)
	if err != nil {
		t.Fatalf("NewTenantConfig: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tenant)

	srv := NewServer(srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	srvCfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", srv.ActualPort())
	cCfg, err := ParseClientConf(RenderTenantClientConf(srvCfg, tenant))
	if err != nil {
		t.Fatalf("ParseClientConf: %v", err)
	}
	client := NewClientTunnel(cCfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	defer client.Stop()

	// Exercise bridge tun.Device wrapper methods.
	client.mu.RLock()
	br := client.bridge
	client.mu.RUnlock()
	if br != nil {
		_ = br.File()
		_, _ = br.Name()
		_, _ = br.MTU()
		_ = br.BatchSize()
		br.ReservePort("tcp", 65500)
		br.ReservePort("udp", 65500)
		br.SetEnabled(false)
		br.SetEnabled(true)
	}

	// Client pings gateway first to establish WireGuard handshake, then Server pings Client back.
	if _, err := client.Ping(ctx, "10.66.77.1"); err != nil {
		t.Fatalf("client.Ping gateway: %v", err)
	}
	clientIP := netip.MustParsePrefix(tenant.Address).Addr().String()
	rtt, err := srv.Ping(ctx, clientIP)
	if err != nil {
		t.Fatalf("srv.Ping(%s) failed: %v", clientIP, err)
	}
	if rtt < 0 || rtt > 5*time.Second {
		t.Fatalf("unexpected srv.Ping RTT: %v", rtt)
	}
}
