// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file phase90_e2e_mesh_mydesk_ssh_route_test.go
 * @brief End-to-end 3-node WireGuard userspace mesh verification proving gateway ICMP ping,
 *        peer-to-peer ICMP ping, pure-URI `mydesk://...@10.66.66.4:<port>?proxy_url=wg://...`
 *        remote desktop over userspace mesh + localServiceBridge, stacked `RawTCP -> SSH -> WireGuard`
 *        protocol-over-protocol tunneling, and inline Client Parameter Editor + cross-tab route persistence.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"image"
	"image/color"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/wireguard"
)

func TestPhase90_ThreeNodeUserspaceMesh_MyDeskAndStackedSSHOverWireGuard(t *testing.T) {
	app, _ := newIsolatedTestApp(t)
	wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)
	defer func() {
		wireguard.DefaultManager.StopAll()
		wireguard.DefaultManager.ReplaceProfiles(nil)
	}()

	// 1. Start WireGuard Mesh Server (10.66.66.1/24) on ephemeral localhost UDP port with 3 tenants:
	//    peer-1 = 10.66.66.2/32, peer-2 = 10.66.66.3/32, peer-3 = 10.66.66.4/32 (matching user screenshots).
	srvCfg := wireguard.DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.SubnetCIDR = "10.66.66.1/24"
	srvCfg.Keepalive = 25
	srvCfg.ExposeLocalServices = wireguard.BoolPtr(true)

	tPeer1, err := wireguard.NewTenantConfig(srvCfg, "peer-1", false)
	if err != nil {
		t.Fatalf("NewTenantConfig peer-1: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tPeer1)
	tPeer2, err := wireguard.NewTenantConfig(srvCfg, "peer-2", false)
	if err != nil {
		t.Fatalf("NewTenantConfig peer-2: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tPeer2)
	tPeer3, err := wireguard.NewTenantConfig(srvCfg, "peer-3", false)
	if err != nil {
		t.Fatalf("NewTenantConfig peer-3: %v", err)
	}
	srvCfg.Tenants = append(srvCfg.Tenants, tPeer3)

	srv := wireguard.NewServer(srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("WireGuard Server.Start failed: %v", err)
	}
	defer srv.Stop()
	wireguard.DefaultManager.SetServer(srv)

	snap := srv.StatusSnapshot()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = int(snap.ActualPort)

	// 2. Import and start both peer-2 (10.66.66.3) and peer-3 (10.66.66.4) in App-Scoped Userspace mode.
	confPeer2, err := wireguard.ParseClientConf(wireguard.RenderTenantClientConf(srvCfg, tPeer2))
	if err != nil {
		t.Fatalf("ParseClientConf peer-2: %v", err)
	}
	confPeer2.ID = "wgc-peer2"
	confPeer2.Name = "peer-2"
	confPeer2.Scope = wireguard.ScopeApp
	if confPeer2.PersistentKeepalive != 25 {
		t.Fatalf("expected exported tenant .conf to default PersistentKeepalive=25, got %d", confPeer2.PersistentKeepalive)
	}
	wireguard.DefaultManager.UpsertProfile(confPeer2)

	confPeer3, err := wireguard.ParseClientConf(wireguard.RenderTenantClientConf(srvCfg, tPeer3))
	if err != nil {
		t.Fatalf("ParseClientConf peer-3: %v", err)
	}
	confPeer3.ID = "wgc-peer3"
	confPeer3.Name = "peer-3"
	confPeer3.Scope = wireguard.ScopeApp
	confPeer3.IngressMode = wireguard.IngressModeAllLocal
	wireguard.DefaultManager.UpsertProfile(confPeer3)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	tunPeer2, err := wireguard.DefaultManager.EnsureStarted(ctx, "wgc-peer2")
	if err != nil {
		t.Fatalf("EnsureStarted peer-2: %v", err)
	}
	if _, err := wireguard.DefaultManager.EnsureStarted(ctx, "wgc-peer3"); err != nil {
		t.Fatalf("EnsureStarted peer-3: %v", err)
	}

	// 3. Verify ICMP Ping from peer-2 (10.66.66.3) -> Server Gateway (10.66.66.1) AND -> peer-3 (10.66.66.4).
	if _, err := tunPeer2.Ping(ctx, "10.66.66.1"); err != nil {
		t.Fatalf("peer-2 Ping gateway 10.66.66.1 failed: %v", err)
	}
	if _, err := tunPeer2.Ping(ctx, "10.66.66.4"); err != nil {
		t.Fatalf("peer-2 Ping peer-3 10.66.66.4 failed: %v", err)
	}

	// 4. Start a real MyDesk HostServer on 127.0.0.1:0 (representing peer-3's local MyDesk service)
	//    and connect from peer-2 using the EXACT pure-URI format from user screenshot (`?proxy_url=wg%3A%2F%2Fwgc-peer2&transport=auto`).
	testImg := image.NewRGBA(image.Rect(0, 0, 128, 96))
	for y := 0; y < 96; y++ {
		for x := 0; x < 128; x++ {
			testImg.SetRGBA(x, y, color.RGBA{R: 40, G: 160, B: 220, A: 255})
		}
	}
	mdHost := mydesk.NewHostServer()
	listenAddr, err := mdHost.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "541-025-454",
		AccessPassword: "1234567890",
		AllowInput:     true,
		QualityMode:    "auto",
		TargetFPS:      20,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return testImg, nil, 128, 96, nil
		},
	})
	if err != nil {
		t.Fatalf("MyDesk HostServer.Start failed: %v", err)
	}
	defer mdHost.Stop()
	_, mdPort, _ := net.SplitHostPort(listenAddr)

	mydeskURI := fmt.Sprintf(
		"mydesk://:1234567890@10.66.66.4:%s?max_fps=60&proxy_url=%s&quality_mode=auto&resolution=native&transport=auto&view_only=false",
		mdPort,
		url.QueryEscape("wg://wgc-peer2"),
	)
	mdSess, err := app.Registry.OpenURI(ctx, mydeskURI)
	if err != nil {
		t.Fatalf("MyDesk over WireGuard userspace mesh (%s) failed: %v", mydeskURI, err)
	}
	defer mdSess.Close()

	deskSess, ok := mdSess.(remotedesk.DesktopSession)
	if !ok {
		t.Fatalf("expected DesktopSession from mydesk://, got %T", mdSess)
	}
	deadline := time.Now().Add(5 * time.Second)
	gotFrame := false
	for time.Now().Before(deadline) {
		w, h := deskSess.Resolution()
		if w == 128 && h == 96 && deskSess.FrameSeq() > 0 {
			gotFrame = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotFrame {
		w, h := deskSess.Resolution()
		t.Fatalf("expected 128x96 desktop frame streamed over WireGuard mesh, got %dx%d seq=%d", w, h, deskSess.FrameSeq())
	}

	// 5. Start a real SSH Server + local TCP echo server on 127.0.0.1:0 and verify stacked 3-layer
	//    Protocol-over-Protocol: RawTCP -> SSH Bastion (10.66.66.4) -> WireGuard Mesh (wg://wgc-peer2).
	sshSrv := startRotatableTestSSHServer(t, t.TempDir(), generateTestEd25519Signer(t))
	_, sshPort, _ := net.SplitHostPort(sshSrv.addr)

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	stackedProxy := "wg://wgc-peer2,ssh://ops:secret@10.66.66.4:" + sshPort
	tcpURI := fmt.Sprintf("tcp://%s?proxy_url=%s", echoLn.Addr().String(), url.QueryEscape(stackedProxy))
	rawTCPSess, err := app.Registry.OpenURI(ctx, tcpURI)
	if err != nil {
		t.Fatalf("3-layer stacked RawTCP -> SSH -> WireGuard (%s) failed: %v", tcpURI, err)
	}
	defer rawTCPSess.Close()

	tcpSess, ok := rawTCPSess.(protocol.StreamSession)
	if !ok {
		t.Fatalf("expected StreamSession from tcp://, got %T", rawTCPSess)
	}
	payload := []byte("myterm-stacked-over-wg-and-ssh-ok")
	if _, err := tcpSess.Write(payload); err != nil {
		t.Fatalf("stacked Write failed: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(tcpSess, reply); err != nil {
		t.Fatalf("stacked ReadFull failed: %v", err)
	}
	if string(reply) != string(payload) {
		t.Fatalf("stacked echo mismatch: got %q, want %q", string(reply), string(payload))
	}
}

func TestPhase90_ClientInlineParamsEditorAndBastionTabSwitch(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)
	defer func() {
		wireguard.DefaultManager.StopAll()
		wireguard.DefaultManager.ReplaceProfiles(nil)
	}()
	app.SetLanguage("zh-CN")

	st := WireGuardState(app)
	st.addTenant("office-1", false)
	cfg := st.currentServerConfig()
	confText := wireguard.RenderTenantClientConf(cfg, cfg.Tenants[0])
	if !st.importClientConf("office-mesh", wireguard.ScopeApp, confText) {
		t.Fatal("importClientConf failed")
	}
	profiles := wireguard.DefaultManager.Profiles()
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	profID := profiles[0].ID

	// Open WireGuard Studio -> Client tab -> inline Parameters editor.
	st.ActiveTab.Set("client")
	st.StudioOpen.Set(true)
	tt.Advance(50 * time.Millisecond)

	if err := tt.Click(app.T("wg.cli_edit_params")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("wg.cli_edit_params"), err)
	}
	tt.Advance(40 * time.Millisecond)

	st.EditCliKeepalive.Set("15")
	st.EditCliMTU.Set("1380")
	st.EditCliDNS.Set("9.9.9.9")
	st.EditCliAllowedIPs.Set("10.66.66.0/24, 192.168.50.0/24")
	if err := tt.Click(app.T("wg.cli_save_params")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("wg.cli_save_params"), err)
	}
	tt.Advance(40 * time.Millisecond)

	updated := wireguard.DefaultManager.Profiles()[0]
	if updated.PersistentKeepalive != 15 || updated.MTU != 1380 || updated.DNS != "9.9.9.9" || !strings.Contains(updated.AllowedIPs, "192.168.50.0/24") {
		t.Fatalf("inline parameter save mismatch: %+v", updated)
	}

	// Click "New Connection via Tunnel" -> verify tunnel stays bound across SSH -> RDP -> MyDesk -> VNC -> S3!
	if err := tt.Click(app.T("wg.use_as_bastion")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("wg.use_as_bastion"), err)
	}
	tt.Advance(50 * time.Millisecond)

	if !app.NewConnOpen.Peek() {
		t.Fatal("expected New Connection dialog to open")
	}
	for _, scheme := range []string{"ssh", "rdp", "mydesk", "vnc", "s3"} {
		app.DraftState.SelectedScheme.Set(scheme)
		tt.Advance(25 * time.Millisecond)
		if got := app.DraftState.BuildUnifiedProxyURL(); got != "wg://"+profID {
			t.Fatalf("scheme=%s dropped WireGuard tunnel route: got %q, want wg://%s", scheme, got, profID)
		}
	}
}
