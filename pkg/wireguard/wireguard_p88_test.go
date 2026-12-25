// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
package wireguard

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

func TestExtractPacketDstIPAndMeshSwitch(t *testing.T) {
	// Empty and invalid IP version
	if _, ok := extractPacketDstIP(nil); ok {
		t.Fatal("expected false for empty packet")
	}
	if _, ok := extractPacketDstIP([]byte{0x50, 0x00}); ok {
		t.Fatal("expected false for IP version 5")
	}
	// Truncated IPv4 (<20B) and IPv6 (<40B)
	if _, ok := extractPacketDstIP(append([]byte{0x45}, make([]byte, 18)...)); ok {
		t.Fatal("expected false for 19-byte IPv4 packet")
	}
	if _, ok := extractPacketDstIP(append([]byte{0x60}, make([]byte, 38)...)); ok {
		t.Fatal("expected false for 39-byte IPv6 packet")
	}
	// Valid IPv4 (20B)
	v4 := make([]byte, 20)
	v4[0] = 0x45
	copy(v4[16:20], []byte{10, 66, 66, 42})
	if ip, ok := extractPacketDstIP(v4); !ok || ip != netip.MustParseAddr("10.66.66.42") {
		t.Fatalf("IPv4 dst = %v ok=%v, want 10.66.66.42", ip, ok)
	}
	// Valid IPv6 (40B)
	v6 := make([]byte, 40)
	v6[0] = 0x60
	wantV6 := netip.MustParseAddr("fd00::42")
	b16 := wantV6.As16()
	copy(v6[24:40], b16[:])
	if ip, ok := extractPacketDstIP(v6); !ok || ip != wantV6 {
		t.Fatalf("IPv6 dst = %v ok=%v, want %v", ip, ok, wantV6)
	}

	// Verify meshSwitchTUN routes peer-to-peer packets back into mergedCh and non-peer to base TUN.
	base := &stubTUN{
		events: make(chan tun.Event),
		readCh: make(chan []byte, 4),
	}
	srvVIP := netip.MustParseAddr("10.66.66.1")
	peerIP := netip.MustParseAddr("10.66.66.42")
	m := newMeshSwitchTUN(base, srvVIP)
	m.SetPeerIPs(map[netip.Addr]struct{}{peerIP: {}})

	if gotName, err := m.Name(); err != nil || gotName != "stub0" {
		t.Fatalf("Name() = %q, %v", gotName, err)
	}
	if m.BatchSize() != 1 || m.File() != nil || m.Events() != base.events {
		t.Fatal("unexpected meshSwitchTUN metadata")
	}

	// Write peer packet -> should NOT hit base.written, MUST appear in m.Read
	if n, err := m.Write([][]byte{v4}, 0); err != nil || n != 1 {
		t.Fatalf("Write peer pkt: n=%d err=%v", n, err)
	}
	if base.written != 0 {
		t.Fatalf("peer packet leaked to base TUN: written=%d", base.written)
	}
	readBuf := make([]byte, 64)
	sizes := make([]int, 1)
	if n, err := m.Read([][]byte{readBuf}, sizes, 0); err != nil || n != 1 || !bytes.Equal(readBuf[:sizes[0]], v4) {
		t.Fatalf("Read peer pkt failed: n=%d sz=%d err=%v", n, sizes[0], err)
	}

	// Write server-bound packet -> MUST hit base.written
	srvPkt := make([]byte, 20)
	srvPkt[0] = 0x45
	copy(srvPkt[16:20], []byte{10, 66, 66, 1})
	if n, err := m.Write([][]byte{srvPkt}, 0); err != nil || n != 1 || base.written != 1 {
		t.Fatalf("Write server pkt: n=%d written=%d err=%v", n, base.written, err)
	}

	// Idempotent Close
	if err := m.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
}

type stubTUN struct {
	events  chan tun.Event
	readCh  chan []byte
	written int
}

func (s *stubTUN) File() *os.File          { return nil }
func (s *stubTUN) Events() <-chan tun.Event { return s.events }
func (s *stubTUN) MTU() (int, error)       { return 1420, nil }
func (s *stubTUN) Name() (string, error)   { return "stub0", nil }
func (s *stubTUN) BatchSize() int          { return 1 }
func (s *stubTUN) Close() error            { close(s.readCh); return nil }
func (s *stubTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt, ok := <-s.readCh
	if !ok {
		return 0, net.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], pkt)
	return 1, nil
}
func (s *stubTUN) Write(bufs [][]byte, offset int) (int, error) {
	s.written += len(bufs)
	return len(bufs), nil
}

func TestSpecificIPBindAndPortTrackingBind(t *testing.T) {
	b1 := &specificIPBind{listenIP: netip.MustParseAddr("127.0.0.1")}
	b2 := &specificIPBind{listenIP: netip.MustParseAddr("127.0.0.1")}

	fns1, port1, err := b1.Open(0)
	if err != nil || len(fns1) != 1 || port1 == 0 || b1.ActualPort() != port1 {
		t.Fatalf("b1.Open failed: port=%d actual=%d err=%v", port1, b1.ActualPort(), err)
	}
	if _, _, err := b1.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("double Open err = %v, want ErrBindAlreadyOpen", err)
	}
	fns2, port2, err := b2.Open(0)
	if err != nil || port2 == 0 {
		t.Fatalf("b2.Open failed: port=%d err=%v", port2, err)
	}
	defer b2.Close()

	if err := b1.SetMark(42); err != nil {
		t.Fatalf("SetMark: %v", err)
	}
	if b1.BatchSize() != 1 {
		t.Fatalf("BatchSize = %d, want 1", b1.BatchSize())
	}

	epStr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port2).String()
	ep, err := b1.ParseEndpoint(epStr)
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	if _, err := b1.ParseEndpoint("not-an-addrport"); err == nil {
		t.Fatal("expected error for invalid endpoint")
	}
	// Exercise udpEndpoint helpers
	ep.ClearSrc()
	if ep.SrcToString() != "" || ep.DstToString() != epStr || len(ep.DstToBytes()) == 0 || !ep.DstIP().IsValid() || ep.SrcIP().IsValid() {
		t.Fatalf("unexpected udpEndpoint accessors for %q", ep.DstToString())
	}
	// Wrong endpoint type rejection
	if err := b1.Send([][]byte{[]byte("hi")}, nil); !errors.Is(err, conn.ErrWrongEndpointType) {
		t.Fatalf("wrong endpoint err = %v, want ErrWrongEndpointType", err)
	}

	// Real UDP round-trip b1 -> b2
	payload := []byte("wireguard-bind-ping")
	if err := b1.Send([][]byte{payload}, ep); err != nil {
		t.Fatalf("b1.Send: %v", err)
	}
	pkts := [][]byte{make([]byte, 128)}
	sizes := []int{0}
	eps := make([]conn.Endpoint, 1)
	n, err := fns2[0](pkts, sizes, eps)
	if err != nil || n != 1 || !bytes.Equal(pkts[0][:sizes[0]], payload) {
		t.Fatalf("recv failed: n=%d got=%q err=%v", n, pkts[0][:sizes[0]], err)
	}

	// Close b1 and verify idempotency + send-after-close error
	if err := b1.Close(); err != nil {
		t.Fatalf("b1.Close 1: %v", err)
	}
	if err := b1.Close(); err != nil {
		t.Fatalf("b1.Close 2: %v", err)
	}
	if err := b1.Send([][]byte{payload}, ep); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send after close err = %v, want net.ErrClosed", err)
	}

	// Exercise portTrackingBind wrapper
	pb := newServerBind("0.0.0.0")
	if _, p, err := pb.Open(0); err != nil || p == 0 || pb.ActualPort() != p {
		t.Fatalf("portTrackingBind.Open failed: p=%d actual=%d err=%v", p, pb.ActualPort(), err)
	}
	_ = pb.BatchSize()
	_ = pb.SetMark(0)
	_, _ = pb.ParseEndpoint("127.0.0.1:51820")
	_ = pb.Close()
	if pb.ActualPort() != 0 {
		t.Fatalf("expected ActualPort() == 0 after Close, got %d", pb.ActualPort())
	}
}

func TestConfigValidationAllocatorAndConfRendering(t *testing.T) {
	// Key validation error paths
	if _, err := PublicKeyFromPrivate(""); err == nil {
		t.Fatal("expected error for empty private key")
	}
	if _, err := HexKey("not-base64!!!"); err == nil {
		t.Fatal("expected error for invalid base64 key")
	}
	if err := ValidateBase64Key("c2hvcnQ="); err == nil {
		t.Fatal("expected error for short key")
	}

	// AllocateNextTenantIP edge cases
	if _, err := AllocateNextTenantIP("invalid-cidr", nil); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	if _, err := AllocateNextTenantIP("fd00::1/64", nil); err == nil {
		t.Fatal("expected error for IPv6 CIDR")
	}
	if _, err := AllocateNextTenantIP("10.99.0.1/31", nil); err == nil {
		t.Fatal("expected error for /31 subnet")
	}
	// /30 has .0 (network), .1 (server), .2 (usable), .3 (broadcast)
	ip, err := AllocateNextTenantIP("10.99.0.1/30", nil)
	if err != nil || ip != "10.99.0.2/32" {
		t.Fatalf("allocated = %q err=%v, want 10.99.0.2/32", ip, err)
	}
	if _, err := AllocateNextTenantIP("10.99.0.1/30", []string{"10.99.0.2/32"}); err == nil {
		t.Fatal("expected error when /30 is exhausted")
	}

	// RenderServerConf & RenderTenantClientConf full vs split tunnel + derived pubkey
	srvPriv, srvPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srv := ServerConfig{
		ListenIP:   "0.0.0.0",
		ListenPort: 0,
		SubnetCIDR: "10.66.66.1/24",
		DNS:        DefaultDNS,
		MTU:        DefaultMTU,
		PrivateKey: srvPriv,
		PublicKey:  "", // force derivation from PrivateKey
	}
	tFull, err := NewTenantConfig(srv, "FullPeer", true)
	if err != nil {
		t.Fatal(err)
	}
	tSplit, err := NewTenantConfig(srv, "SplitPeer", false)
	if err != nil {
		t.Fatal(err)
	}
	tSplit.Enabled = false
	srv.Tenants = []TenantConfig{tFull, tSplit}

	srvConf := RenderServerConf(srv)
	if !strings.Contains(srvConf, tFull.PublicKey) || strings.Contains(srvConf, tSplit.PublicKey) {
		t.Fatal("RenderServerConf should include only enabled tenants")
	}
	cliConf := RenderTenantClientConf(srv, tFull)
	if !strings.Contains(cliConf, srvPub) || !strings.Contains(cliConf, "0.0.0.0/0, ::/0") {
		t.Fatalf("unexpected RenderTenantClientConf:\n%s", cliConf)
	}

	// ParseClientConf with comments, inline comments, duplicate [Peer], and error cases
	raw := `
# leading comment
; semicolon comment
[Interface]
PrivateKey = ` + tFull.PrivateKey + ` # inline
Address = 10.66.66.2/32, fd00::2/128
DNS = 1.1.1.1, 9.9.9.9
MTU = 1380

[Peer]
PublicKey = ` + srvPub + `
PresharedKey = ` + tFull.PresharedKey + `
AllowedIPs = 10.66.66.0/24, 192.168.1.0/24
Endpoint = 127.0.0.1:51820
PersistentKeepalive = 15

[Peer]
PublicKey = should-be-ignored
`
	parsed, err := ParseClientConf(raw)
	if err != nil {
		t.Fatalf("ParseClientConf: %v", err)
	}
	if parsed.PeerPublicKey != srvPub || parsed.MTU != 1380 || parsed.PersistentKeepalive != 15 {
		t.Fatalf("unexpected parsed config: %+v", parsed)
	}
	if _, err := ParseClientConf("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + srvPub); err == nil {
		t.Fatal("expected error for missing PrivateKey")
	}
	if _, err := ParseClientConf("[Interface]\nPrivateKey = " + tFull.PrivateKey + "\n[Peer]\nPublicKey = " + srvPub); err == nil {
		t.Fatal("expected error for missing Address")
	}

	if ifaces := ListLocalIPv4Interfaces(); len(ifaces) < 2 {
		t.Fatalf("expected at least 2 local interfaces, got %v", ifaces)
	}
}

func TestServerClientTunnelAndManagerLifecycle(t *testing.T) {
	srvCfg := DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.EnableSystemTUN = true // triggers graceful unprivileged fallback notice in sandbox
	t1, err := NewTenantConfig(srvCfg, "Alice", false)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg.Tenants = []TenantConfig{t1}

	srv := NewServer(srvCfg)
	if srv.IsRunning() {
		t.Fatal("server should not be running before Start")
	}
	if _, err := srv.DialContext(context.Background(), "tcp", "10.66.66.2:22"); err == nil {
		t.Fatal("DialContext before Start should fail")
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()
	if !srv.IsRunning() || srv.ActualPort() == 0 {
		t.Fatalf("unexpected running server state: running=%v port=%d", srv.IsRunning(), srv.ActualPort())
	}
	if got := srv.Config(); len(got.Tenants) != 1 {
		t.Fatalf("Config() tenants = %d, want 1", len(got.Tenants))
	}

	// SyncTenants: rotate PSK and disable peer
	t1Rot := t1
	newPSK, _ := GeneratePresharedKey()
	t1Rot.PresharedKey = newPSK
	if err := srv.SyncTenants([]TenantConfig{t1Rot}); err != nil {
		t.Fatalf("SyncTenants rotate: %v", err)
	}
	t1Rot.Enabled = false
	if err := srv.SyncTenants([]TenantConfig{t1Rot}); err != nil {
		t.Fatalf("SyncTenants disable: %v", err)
	}

	// ClientTunnel + Manager lifecycle
	cliCfg := ClientProfileConfig{
		ID:               "prof-1",
		Name:             "CorpVPN",
		Scope:            ScopeTUN, // graceful fallback to ScopeApp when unprivileged
		InterfaceAddress: "10.66.66.2/32",
		PrivateKey:       t1.PrivateKey,
		PeerPublicKey:    srvCfg.PublicKey,
		Endpoint:         net.JoinHostPort("127.0.0.1", "51820"),
		AllowedIPs:       "10.66.66.0/24",
	}
	mgr := NewManager()
	mgr.SetServer(srv)
	if mgr.Server() != srv {
		t.Fatal("mgr.Server mismatch")
	}
	mgr.UpsertProfile(cliCfg)
	if len(mgr.Profiles()) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(mgr.Profiles()))
	}
	if _, err := mgr.EnsureStarted(context.Background(), "nonexistent"); err == nil {
		t.Fatal("expected error for unknown profile")
	}
	// Case-insensitive lookup by Name
	tunObj, err := mgr.EnsureStarted(context.Background(), "corpvpn")
	if err != nil {
		t.Fatalf("EnsureStarted case-insensitive: %v", err)
	}
	if !strings.Contains(tunObj.Name(), "CorpVPN") || !mgr.HasActiveClient() {
		t.Fatalf("unexpected active tunnel state: name=%q active=%v", tunObj.Name(), mgr.HasActiveClient())
	}
	if st := mgr.Status("prof-1"); !st.Running {
		t.Fatalf("expected running status, got %+v", st)
	}
	// ListenStream & ListenPacket over netstack
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ln, err := tunObj.ListenStream(ctx, "tcp", "10.66.66.2:0")
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	_ = ln.Close()
	pc, err := tunObj.ListenPacket(ctx, "udp", "10.66.66.2:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	_ = pc.Close()

	// ReplaceProfiles stops removed active tunnel
	mgr.ReplaceProfiles([]ClientProfileConfig{{ID: "prof-2", Name: "Other", InterfaceAddress: "10.66.66.3/32"}})
	if mgr.HasActiveClient() {
		t.Fatal("ReplaceProfiles should have stopped removed active tunnel")
	}
	mgr.RemoveProfile("prof-2")
	mgr.StopAll()

	// extractWGProfileKey helper
	if got := extractWGProfileKey("wg://CorpVPN?foo=bar"); got != "CorpVPN" {
		t.Fatalf("extractWGProfileKey = %q, want CorpVPN", got)
	}
	if got := extractWGProfileKey("wireguard://my-id/"); got != "my-id" {
		t.Fatalf("extractWGProfileKey = %q, want my-id", got)
	}
}

func FuzzAllocateNextTenantIP(f *testing.F) {
	f.Add("10.66.66.1/24", "10.66.66.2/32")
	f.Add("192.168.10.1/30", "")
	f.Add("invalid", "bad")
	f.Add("fd00::1/64", "")
	f.Fuzz(func(t *testing.T, cidr, existing string) {
		ip, err := AllocateNextTenantIP(cidr, []string{existing})
		if err != nil {
			return
		}
		if _, pErr := netip.ParsePrefix(ip); pErr != nil {
			t.Fatalf("allocated invalid prefix %q: %v", ip, pErr)
		}
	})
}

func TestWireGuardAdditionalBoundaries(t *testing.T) {
	// parsePrefixList: bare IPv4, bare IPv6, CIDR, empty
	gotPref := parsePrefixList("10.0.0.1, fd00::1, 192.168.0.0/24, , invalid")
	if len(gotPref) != 3 || gotPref[0] != "10.0.0.1/32" || gotPref[1] != "fd00::1/128" || gotPref[2] != "192.168.0.0/24" {
		t.Fatalf("parsePrefixList = %v", gotPref)
	}

	// resolveEndpointIP: addrport literal, localhost hostname, unresolvable, missing port
	if got := resolveEndpointIP("127.0.0.1:51820"); got != "127.0.0.1:51820" {
		t.Fatalf("literal endpoint = %q", got)
	}
	if got := resolveEndpointIP("localhost:51820"); !strings.HasSuffix(got, ":51820") {
		t.Fatalf("localhost endpoint = %q", got)
	}
	if got := resolveEndpointIP("no-port"); got != "no-port" {
		t.Fatalf("no-port endpoint = %q", got)
	}
	if got := resolveEndpointIP("invalid.invalid.invalid:51820"); got != "invalid.invalid.invalid:51820" {
		t.Fatalf("unresolvable endpoint = %q", got)
	}

	// NewServer defaults & Start validation errors
	sEmpty := NewServer(ServerConfig{})
	if sEmpty.Config().SubnetCIDR != DefaultSubnetCIDR || sEmpty.Config().MTU != DefaultMTU {
		t.Fatalf("unexpected NewServer defaults: %+v", sEmpty.Config())
	}
	if err := sEmpty.Start(); err == nil {
		t.Fatal("expected error starting server with empty private key")
	}
	priv, _, _ := GenerateKeyPair()
	sBadCIDR := NewServer(ServerConfig{PrivateKey: priv, SubnetCIDR: "not-a-cidr"})
	if err := sBadCIDR.Start(); err == nil {
		t.Fatal("expected error starting server with invalid subnet CIDR")
	}
	_ = sBadCIDR.Stop()

	// ClientTunnel DialContext before Start, invalid keys, invalid interface address
	ct := NewClientTunnel(ClientProfileConfig{ID: "bad"})
	if _, err := ct.DialContext(context.Background(), "tcp", "10.0.0.1:22"); err == nil {
		t.Fatal("expected DialContext error before Start")
	}
	if err := ct.Start(context.Background()); err == nil {
		t.Fatal("expected Start error with empty private key")
	}
	_, peerPub, _ := GenerateKeyPair()
	ct2 := NewClientTunnel(ClientProfileConfig{ID: "bad2", PrivateKey: priv, PeerPublicKey: peerPub, InterfaceAddress: "invalid"})
	if err := ct2.Start(context.Background()); err == nil {
		t.Fatal("expected Start error with invalid interface address")
	}

	// Manager: Status for registered stopped & unknown, Profiles sorting, StopProfile
	mgr := NewManager()
	mgr.UpsertProfile(ClientProfileConfig{Name: "Zulu", InterfaceAddress: "10.66.66.5/32", PrivateKey: priv, PeerPublicKey: peerPub})
	mgr.UpsertProfile(ClientProfileConfig{ID: "a-id", Name: "Alpha", InterfaceAddress: "10.66.66.6/32", PrivateKey: priv, PeerPublicKey: peerPub})
	mgr.UpsertProfile(ClientProfileConfig{ID: "b-id", Name: "Alpha", InterfaceAddress: "10.66.66.7/32", PrivateKey: priv, PeerPublicKey: peerPub})
	profs := mgr.Profiles()
	if len(profs) != 3 || profs[0].ID != "a-id" || profs[1].ID != "b-id" {
		t.Fatalf("unexpected profile sort order: %+v", profs)
	}
	if st := mgr.Status("a-id"); st.Name != "Alpha" || st.Running {
		t.Fatalf("unexpected stopped status: %+v", st)
	}
	if st := mgr.Status("missing-id"); st.ID != "missing-id" || st.Name != "" {
		t.Fatalf("unexpected missing status: %+v", st)
	}
	if _, err := mgr.EnsureStarted(context.Background(), "a-id"); err != nil {
		t.Fatalf("EnsureStarted a-id: %v", err)
	}
	if _, err := mgr.EnsureStarted(context.Background(), "a-id"); err != nil {
		t.Fatalf("EnsureStarted idempotent a-id: %v", err)
	}
	if err := mgr.StopProfile("a-id"); err != nil {
		t.Fatalf("StopProfile: %v", err)
	}
	if err := mgr.StopProfile("nonexistent"); err != nil {
		t.Fatalf("StopProfile nonexistent: %v", err)
	}
	mgr.StopAll()
}
