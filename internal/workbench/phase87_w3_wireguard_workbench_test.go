// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file phase87_w3_wireguard_workbench_test.go
 * @brief Integration tests for Phase 87 Item 9: WireGuard Built-In Server, App-Scoped/OS-TUN Client,
 *        Vault Persistence & Secret Sanitization, and Universal WireGuard Bastion / ProxyJump.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
)

func TestPhase87_W3_WireGuardWorkbenchPersistenceSanitizationAndBastion(t *testing.T) {
	defer wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)

	app := NewAppState()
	defer app.ShutdownAll()

	st := WireGuardState(app)
	if IsWireGuardAnyActive() {
		t.Fatalf("expected IsWireGuardAnyActive() == false before starting server or client")
	}

	// 1. Add two multi-tenant profiles and verify auto IP allocation + .conf generation.
	st.ServerListenIP.Set("127.0.0.1")
	st.ServerNICChoice.Set("127.0.0.1")
	st.ServerPort.Set("0")
	st.addTenant("alice-laptop", false)
	st.addTenant("bob-bastion", true)

	// Even with saved tenants, non-running service MUST NOT highlight green (Item 8 + Item 9 rule).
	if IsWireGuardAnyActive() {
		t.Fatalf("expected IsWireGuardAnyActive() == false when tenants exist but server is stopped")
	}

	sec := st.ToStoredWireGuardSection()
	if sec == nil || len(sec.Server.Tenants) != 2 {
		t.Fatalf("expected 2 persisted tenants, got %+v", sec)
	}
	if sec.Server.Tenants[0].Address != "10.66.66.2/32" || sec.Server.Tenants[1].Address != "10.66.66.3/32" {
		t.Fatalf("unexpected auto-allocated tenant IPs: %q, %q", sec.Server.Tenants[0].Address, sec.Server.Tenants[1].Address)
	}

	// 2. Start Built-in WireGuard Server on ephemeral port and verify active state.
	st.startServer()
	srv := wireguard.DefaultManager.Server()
	if srv == nil || !srv.IsRunning() || !IsWireGuardAnyActive() {
		t.Fatalf("expected WireGuard built-in server to be running, notice=%q", st.Notice.Peek())
	}
	actualPort := srv.ActualPort()
	if actualPort == 0 {
		t.Fatalf("expected non-zero bound UDP port")
	}

	// Point server endpoint to 127.0.0.1:<actualPort> and import Alice's .conf into Built-in Client (ScopeApp).
	st.ServerEndpoint.Set("127.0.0.1:" + strings.TrimSpace(itoaTest(int(actualPort))))
	cfg := st.currentServerConfig()
	aliceConf := wireguard.RenderTenantClientConf(cfg, cfg.Tenants[0])
	if !st.importClientConf("alice-app-tunnel", wireguard.ScopeApp, aliceConf) {
		t.Fatalf("importClientConf failed: %s", st.Notice.Peek())
	}

	profiles := wireguard.DefaultManager.Profiles()
	if len(profiles) != 1 || profiles[0].Scope != wireguard.ScopeApp {
		t.Fatalf("expected 1 ScopeApp client profile, got %+v", profiles)
	}
	profID := profiles[0].ID

	// 3. Test Vault snapshot & SanitizePayloadForShare strips all private keys and PSKs.
	payload := app.BuildVaultPayloadSnapshot()
	if payload.WireGuard == nil || payload.WireGuard.Server.PrivateKey == "" || len(payload.WireGuard.ClientProfiles) != 1 {
		t.Fatalf("expected WireGuard section in Vault payload snapshot")
	}
	sanitized := vault.SanitizePayloadForShare(payload)
	if sanitized.WireGuard == nil {
		t.Fatalf("expected sanitized WireGuard section structure preserved")
	}
	if sanitized.WireGuard.Server.PrivateKey != "" {
		t.Fatalf("SanitizePayloadForShare leaked WireGuard server private key")
	}
	for _, tn := range sanitized.WireGuard.Server.Tenants {
		if tn.PrivateKey != "" || tn.PresharedKey != "" {
			t.Fatalf("SanitizePayloadForShare leaked tenant private key or PSK")
		}
	}
	for _, cp := range sanitized.WireGuard.ClientProfiles {
		if cp.PrivateKey != "" || cp.PresharedKey != "" {
			t.Fatalf("SanitizePayloadForShare leaked client profile private key or PSK")
		}
	}

	// 4. Verify Universal Bastion / ProxyJump (`ProxyURIMiddleware` dialing over `wg://<profID>`!)
	ns := srv.Netstack()
	if ns == nil {
		t.Fatalf("expected non-nil server netstack")
	}
	ln, err := ns.ListenTCPAddrPort(netip.MustParseAddrPort("10.66.66.1:18022"))
	if err != nil {
		t.Fatalf("server netstack ListenTCPAddrPort failed: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		_, _ = conn.Write([]byte("WG-BASTION-OK:" + string(buf[:n])))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mw, err := protocol.ProxyURIMiddleware("wg://" + profID)
	if err != nil {
		t.Fatalf("ProxyURIMiddleware(wg://%s) failed: %v", profID, err)
	}
	if mw == nil {
		t.Fatalf("expected non-nil TransportMiddleware for wg:// bastion")
	}
	dialer := mw(&protocol.DirectTransport{})

	conn, err := dialer.DialContext(ctx, "tcp", "10.66.66.1:18022")
	if err != nil {
		t.Fatalf("DialContext over WireGuard Bastion failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("write over WireGuard bastion failed: %v", err)
	}
	reply := make([]byte, 32)
	n, err := io.ReadAtLeast(conn, reply, len("WG-BASTION-OK:PING"))
	if err != nil {
		t.Fatalf("read over WireGuard bastion failed: %v", err)
	}
	if got := string(reply[:n]); got != "WG-BASTION-OK:PING" {
		t.Fatalf("unexpected reply over WireGuard bastion: %q", got)
	}

	// Verify Server live peer telemetry shows OnlinePeers == 1 and non-zero handshake + traffic.
	snap := srv.StatusSnapshot()
	if snap.OnlinePeers < 1 || snap.TotalRxBytes == 0 || snap.TotalTxBytes == 0 {
		t.Fatalf("expected OnlinePeers>=1 and non-zero traffic, got %+v", snap)
	}
}

func itoaTest(v int) string {
	if v == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	return string(digits[i:])
}


func TestPhase87_W3_WireGuardAndToolkitHeadlessGUIRender(t *testing.T) {
	defer wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	st := WireGuardState(app)
	st.addTenant("ops-node-1", false)

	// Open right-dock Toolkit and expand WireGuard + Rsync Daemon + Crypto sections.
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.SetToolkitSectionExpanded("wireguard", true)
	app.SetToolkitSectionExpanded("rsync_daemon", true)
	app.SetToolkitSectionExpanded("crypto_kr", true)
	tt.Advance(50 * time.Millisecond)

	for _, want := range []string{
		app.T("wg.title"),
		app.T("wg.open_studio"),
		app.T("wg.cli_section"),
		app.T("rsync.srv_title"),
	} {
		if _, ok := tt.Find(want); !ok {
			t.Fatalf("expected Toolkit panel to render %q", want)
		}
	}

	// Open WireGuard Multi-Tenant & Mesh Studio Modal across all 3 tabs + .conf viewer modal.
	st.StudioOpen.Set(true)
	for _, tabKey := range []string{"server", "status", "client"} {
		st.ActiveTab.Set(tabKey)
		tt.Advance(40 * time.Millisecond)
	}
	if _, ok := tt.Find(app.T("wg.save_import")); !ok {
		t.Fatalf("expected WireGuard Studio client tab to render %q", app.T("wg.save_import"))
	}

	st.StudioOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Open New Connection Dialog and verify WireGuard Bastion Picker renders inside Proxy/Bastion section.
	cfg := st.currentServerConfig()
	confText := wireguard.RenderTenantClientConf(cfg, cfg.Tenants[0])
	if !st.importClientConf("bastion-wg0", wireguard.ScopeApp, confText) {
		t.Fatalf("importClientConf failed")
	}
	app.OpenNewConnectionDialog()
	if app.DraftState != nil {
		app.DraftState.SelectedScheme.Set("ssh")
		app.DraftState.ActiveSection.Set("proxy")
		app.DraftState.RouteMode.Set(RouteModeWireGuard)
	}
	tt.Advance(50 * time.Millisecond)
	if _, ok := tt.Find(app.T("route.mode_wireguard")); !ok {
		t.Fatalf("expected New Connection route card to render WireGuard mode pill %q", app.T("route.mode_wireguard"))
	}
}
