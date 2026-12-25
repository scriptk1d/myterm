// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wireguard_test.go
 * @brief Unit and end-to-end encrypted WireGuard handshake, L3 mesh switching, and hot-reload tests.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestKeyGenAndConfigRoundTrip(t *testing.T) {
	srv := DefaultServerConfig()
	if err := ValidateBase64Key(srv.PrivateKey); err != nil {
		t.Fatalf("server privkey invalid: %v", err)
	}
	if err := ValidateBase64Key(srv.PublicKey); err != nil {
		t.Fatalf("server pubkey invalid: %v", err)
	}
	pubDerived, err := PublicKeyFromPrivate(srv.PrivateKey)
	if err != nil || pubDerived != srv.PublicKey {
		t.Fatalf("derived pubkey mismatch: %v", err)
	}
	hexPriv, err := HexKey(srv.PrivateKey)
	if err != nil || len(hexPriv) != 64 {
		t.Fatalf("expected 64-char hex key, got len=%d err=%v", len(hexPriv), err)
	}

	t1, err := NewTenantConfig(srv, "laptop", false)
	if err != nil {
		t.Fatalf("NewTenantConfig t1: %v", err)
	}
	if t1.Address != "10.66.66.2/32" {
		t.Fatalf("expected 10.66.66.2/32, got %s", t1.Address)
	}
	srv.Tenants = append(srv.Tenants, t1)

	t2, err := NewTenantConfig(srv, "phone", true)
	if err != nil {
		t.Fatalf("NewTenantConfig t2: %v", err)
	}
	if t2.Address != "10.66.66.3/32" {
		t.Fatalf("expected 10.66.66.3/32, got %s", t2.Address)
	}
	if !strings.Contains(t2.AllowedIPs, "0.0.0.0/0") {
		t.Fatalf("expected full tunnel AllowedIPs, got %s", t2.AllowedIPs)
	}

	conf := RenderTenantClientConf(srv, t1)
	parsed, err := ParseClientConf(conf)
	if err != nil {
		t.Fatalf("ParseClientConf: %v", err)
	}
	if parsed.PrivateKey != t1.PrivateKey || parsed.PeerPublicKey != srv.PublicKey || parsed.PresharedKey != t1.PresharedKey {
		t.Fatalf("round-trip key mismatch")
	}
	if parsed.InterfaceAddress != t1.Address {
		t.Fatalf("round-trip address mismatch: %s vs %s", parsed.InterfaceAddress, t1.Address)
	}

	srvConf := RenderServerConf(srv)
	if !strings.Contains(srvConf, t1.PublicKey) {
		t.Fatalf("server conf missing tenant pubkey")
	}
}

func TestEndToEndWireGuardHandshakeAndMeshRouting(t *testing.T) {
	srvCfg := DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0 // ephemeral UDP port
	srvCfg.SubnetCIDR = "10.66.66.1/24"
	srvCfg.DNS = ""

	tA, err := NewTenantConfig(srvCfg, "peer-a", false)
	if err != nil {
		t.Fatalf("NewTenantConfig A: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tA)

	tB, err := NewTenantConfig(srvCfg, "peer-b", false)
	if err != nil {
		t.Fatalf("NewTenantConfig B: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tB)

	srv := NewServer(srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	defer srv.Stop()

	actualPort := srv.ActualPort()
	if actualPort == 0 {
		t.Fatalf("expected non-zero actual UDP port")
	}
	srvCfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", actualPort)

	confA, err := ParseClientConf(RenderTenantClientConf(srvCfg, tA))
	if err != nil {
		t.Fatalf("parse confA: %v", err)
	}
	confA.ID = "client-a"
	confA.Name = "peer-a"

	confB, err := ParseClientConf(RenderTenantClientConf(srvCfg, tB))
	if err != nil {
		t.Fatalf("parse confB: %v", err)
	}
	confB.ID = "client-b"
	confB.Name = "peer-b"

	clientA := NewClientTunnel(confA)
	clientB := NewClientTunnel(confB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := clientA.Start(ctx); err != nil {
		t.Fatalf("clientA Start: %v", err)
	}
	defer clientA.Stop()

	if err := clientB.Start(ctx); err != nil {
		t.Fatalf("clientB Start: %v", err)
	}
	defer clientB.Stop()

	// Listen on Tenant B's virtual IP inside userspace netstack.
	lnB, err := clientB.Netstack().ListenTCPAddrPort(netip.MustParseAddrPort("10.66.66.3:9090"))
	if err != nil {
		t.Fatalf("clientB ListenTCP: %v", err)
	}
	defer lnB.Close()

	go func() {
		for {
			conn, aErr := lnB.Accept()
			if aErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	// 1. Peer-to-peer mesh routing: Tenant A -> Server meshSwitchTUN -> Tenant B
	connAB, err := clientA.DialContext(ctx, "tcp", "10.66.66.3:9090")
	if err != nil {
		t.Fatalf("clientA dial clientB over WG mesh failed: %v", err)
	}
	defer connAB.Close()

	msg := "hello-over-wireguard-noise-ikpsk2"
	if _, err := connAB.Write([]byte(msg)); err != nil {
		t.Fatalf("write A->B: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(connAB, buf); err != nil {
		t.Fatalf("read echo B->A: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}

	// 2. Host-to-tenant routing: Server Netstack -> Tenant B
	connSB, err := srv.DialContext(ctx, "tcp", "10.66.66.3:9090")
	if err != nil {
		t.Fatalf("server dial clientB failed: %v", err)
	}
	defer connSB.Close()
	msgS := "server-to-tenant-echo"
	if _, err := connSB.Write([]byte(msgS)); err != nil {
		t.Fatalf("write S->B: %v", err)
	}
	bufS := make([]byte, len(msgS))
	if _, err := io.ReadFull(connSB, bufS); err != nil {
		t.Fatalf("read echo B->S: %v", err)
	}
	if string(bufS) != msgS {
		t.Fatalf("server echo mismatch: got %q want %q", string(bufS), msgS)
	}

	// 3. Telemetry check on Server
	snap := srv.StatusSnapshot()
	if !snap.Running {
		t.Fatalf("expected server snapshot running=true")
	}
	if snap.OnlinePeers < 2 {
		t.Fatalf("expected at least 2 online peers, got %d (peers=%+v)", snap.OnlinePeers, snap.Peers)
	}
	if snap.TotalTxBytes == 0 || snap.TotalRxBytes == 0 {
		t.Fatalf("expected non-zero tx/rx bytes, got tx=%d rx=%d", snap.TotalTxBytes, snap.TotalRxBytes)
	}

	// 4. Live tenant hot-reload without restarting UDP socket
	tC, err := NewTenantConfig(srvCfg, "peer-c", false)
	if err != nil {
		t.Fatalf("NewTenantConfig C: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tC)
	if err := srv.SyncTenants(srvCfg.Tenants); err != nil {
		t.Fatalf("SyncTenants hot-reload: %v", err)
	}
	if srv.ActualPort() != actualPort {
		t.Fatalf("expected port unchanged after hot-reload: %d vs %d", srv.ActualPort(), actualPort)
	}
}


func FuzzWireGuardParseClientConf(f *testing.F) {
	f.Add("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.66.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n")
	f.Add("")
	f.Add("[Interface]\nAddress = invalid\n")
	f.Fuzz(func(t *testing.T, raw string) {
		cfg, err := ParseClientConf(raw)
		if err == nil {
			_ = RenderClientConf(cfg)
		}
	})
}
