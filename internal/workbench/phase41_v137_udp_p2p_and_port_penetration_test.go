/**
 * @file phase41_v137_udp_p2p_and_port_penetration_test.go
 * @brief End-to-end `-race` verification suite for `myterm v1.44.0`:
 *        1. 3-Tier MyDesk E2EE Transport Auto-Negotiation (`LAN UDP` Direct -> `UDP P2P` Simultaneous NAT Hole Punching
 *           with `0` relayed desktop bytes -> `TCP RELAY` Zero-Trust Fallback) and live `[TransportMode]` HUD telemetry.
 *        2. Self-Hosted Public Raw TCP & Raw UDP Port Penetration (`PortTunnelManager` -> `RelayServer`) wired through
 *           `RenderPublicPortPenetrationCard` inside `PanelTunnels`, verified with external raw TCP & multi-peer UDP clients.
 * @ingroup workbench
 */
package workbench_test

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/mydesk"
)

func TestPhase41MyDeskV137UDPP2P3TierNegotiationAndPublicPortPenetrationEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.0" {
		t.Fatalf("expected AppVersion 2.3.0, got %s", workbench.AppVersion)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	app := workbench.NewAppState()
	defer func() {
		app.StopAllPublicPortTunnels()
		app.StopAllCloudflareTunnels()
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	app.TunnelsPanelFilter.Set("mydesk")
	tt.Advance(30 * time.Millisecond)

	// 1. Start built-in Public NAT Relay Hub (`TCP + UDP STUN + P2P Rendezvous + Port Penetration`)
	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.HubToken.Set("v137-relay-secret")
	hubAddr, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}
	if !app.MyDeskRelay.Snapshot().UDPEnabled {
		t.Fatal("expected RelayServer UDP STUN listener to be enabled on same port")
	}

	// 2. Start MyDesk Host Server with UDP + P2P enabled
	sharedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sharedDir, "p2p_probe.txt"), []byte("hello-over-udp-p2p"), 0o644); err != nil {
		t.Fatal(err)
	}
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DeviceID.Set("842-519-307")
	app.MyDeskUI.AccessPassword.Set("P2P#V137!")
	app.MyDeskUI.PreferUDPP2P.Set(true)
	app.MyDeskUI.AllowInput.Set(true)
	app.MyDeskUI.AllowFiles.Set(true)
	app.MyDeskUI.AllowShell.Set(false)
	app.MyDeskUI.RequireApproval.Set(false)
	app.MyDeskUI.SharedRootDir.Set(sharedDir)
	app.MyDeskUI.RelayAddr.Set(hubAddr)
	app.MyDeskUI.RelayToken.Set("v137-relay-secret")

	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !app.MyDeskHost.Snapshot().RelayConnected {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if !app.MyDeskHost.Snapshot().RelayConnected {
		t.Fatal("expected HostServer to register with RelayServer")
	}

	// --- TIER 1: Direct LAN UDP (`TransportLANDirectUDP`) ---
	directHostPort := strings.TrimPrefix(app.MyDeskHost.Snapshot().ListenAddr, "")
	app.MyDeskUI.RemoteTarget.Set(directHostPort)
	app.MyDeskUI.RemotePassword.Set("P2P#V137!")
	lanTab, err := app.ConnectMyDeskQuick()
	if err != nil || lanTab == nil {
		t.Fatalf("ConnectMyDeskQuick (LAN UDP): %v", err)
	}

	var lanSess *mydesk.ClientSession
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if s, ok := lanTab.Session().(*mydesk.ClientSession); ok && s != nil {
			lanSess = s
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if lanSess == nil {
		t.Fatal("expected direct LAN MyDesk session")
	}
	if lanSess.TransportMode() != mydesk.TransportLANDirectUDP {
		t.Fatalf("expected direct session transport %q, got %q", mydesk.TransportLANDirectUDP, lanSess.TransportMode())
	}
	app.CloseTab(lanTab.ID)
	tt.Advance(40 * time.Millisecond)

	// --- TIER 2: Relay-Coordinated Simultaneous UDP P2P Hole Punching (`0` Relayed Desktop Bytes) ---
	relayedBeforeP2P := app.MyDeskRelay.Snapshot().TotalBytesRelayed
	app.MyDeskUI.RemoteTarget.Set("842-519-307")
	app.MyDeskUI.RemotePassword.Set("P2P#V137!")
	p2pTab, err := app.ConnectMyDeskQuick()
	if err != nil || p2pTab == nil {
		t.Fatalf("ConnectMyDeskQuick (UDP P2P): %v", err)
	}

	var p2pSess *mydesk.ClientSession
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if s, ok := p2pTab.Session().(*mydesk.ClientSession); ok && s != nil && s.AllowFiles() {
			p2pSess = s
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p2pSess == nil {
		t.Fatal("expected authenticated UDP P2P MyDesk session")
	}
	if p2pSess.TransportMode() != mydesk.TransportUDPP2P {
		t.Fatalf("expected Relay-punched session transport %q, got %q", mydesk.TransportUDPP2P, p2pSess.TransportMode())
	}

	// Push an E2EE file upload over the punched UDP P2P stream and verify Relay relayed ZERO desktop bytes!
	p2pUpload := filepath.Join(t.TempDir(), "via_udp_p2p.bin")
	payloadP2P := bytes.Repeat([]byte("MUDP-ZERO-RELAY-P2P-DATA!"), 200)
	if err := os.WriteFile(p2pUpload, payloadP2P, 0o644); err != nil {
		t.Fatal(err)
	}
	workbench.UploadLocalFilesToMyDesk(app, p2pTab, []string{p2pUpload})
	deadline = time.Now().Add(4 * time.Second)
	var gotP2PBytes []byte
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if b, rErr := os.ReadFile(filepath.Join(sharedDir, "via_udp_p2p.bin")); rErr == nil && len(b) == len(payloadP2P) {
			gotP2PBytes = b
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !bytes.Equal(gotP2PBytes, payloadP2P) {
		t.Fatalf("UDP P2P file upload mismatch: got %d bytes, want %d", len(gotP2PBytes), len(payloadP2P))
	}

	rSnapP2P := app.MyDeskRelay.Snapshot()
	if rSnapP2P.P2PSessions < 1 {
		t.Fatalf("expected RelaySnapshot.P2PSessions >= 1, got %d", rSnapP2P.P2PSessions)
	}
	if rSnapP2P.TotalBytesRelayed != relayedBeforeP2P {
		t.Fatalf("expected 0 bytes relayed through RelayServer during UDP P2P session, got delta=%d",
			rSnapP2P.TotalBytesRelayed-relayedBeforeP2P)
	}

	// Verify desktop HUD TelemetryStr prefixes `[UDP P2P]`
	if p2pTab.DesktopView == nil || !strings.HasPrefix(p2pTab.DesktopView.TelemetryStr.Peek(), "[UDP P2P]") {
		t.Fatalf("expected DesktopView TelemetryStr to start with '[UDP P2P]', got %q", p2pTab.DesktopView.TelemetryStr.Peek())
	}
	app.CloseTab(p2pTab.ID)
	tt.Advance(40 * time.Millisecond)

	// --- TIER 3: Automatic Seamless Zero-Trust `TCP RELAY` Fallback when UDP/P2P is Disabled/Blocked ---
	app.MyDeskUI.PreferUDPP2P.Set(false)
	tcpTab, err := app.ConnectMyDeskQuick()
	if err != nil || tcpTab == nil {
		t.Fatalf("ConnectMyDeskQuick (TCP RELAY fallback): %v", err)
	}
	var tcpSess *mydesk.ClientSession
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if s, ok := tcpTab.Session().(*mydesk.ClientSession); ok && s != nil {
			tcpSess = s
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tcpSess == nil {
		t.Fatal("expected authenticated TCP RELAY fallback MyDesk session")
	}
	if tcpSess.TransportMode() != mydesk.TransportTCPRelay {
		t.Fatalf("expected fallback transport %q, got %q", mydesk.TransportTCPRelay, tcpSess.TransportMode())
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && app.MyDeskRelay.Snapshot().TotalBytesRelayed == 0 {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if app.MyDeskRelay.Snapshot().TotalBytesRelayed == 0 {
		t.Fatal("expected TotalBytesRelayed > 0 during TCP RELAY fallback session")
	}
	app.CloseTab(tcpTab.ID)
	tt.Advance(40 * time.Millisecond)

	// --- PART 4: Self-Hosted Public Raw TCP & Raw UDP Port Penetration (`RenderPublicPortPenetrationCard`) ---
	app.TunnelsPanelFilter.Set("relay")
	tt.Advance(40 * time.Millisecond)

	// 4A. Spin up a local raw TCP echo service
	tcpOriginLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpOriginLn.Close()
	go func() {
		for {
			c, aErr := tcpOriginLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 4B. Spin up a local raw UDP echo service (echoes "ECHO:" + payload)
	udpOriginConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpOriginConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, sender, rErr := udpOriginConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			reply := append([]byte("UDP-ECHO:"), buf[:n]...)
			_, _ = udpOriginConn.WriteTo(reply, sender)
		}
	}()

	// Configure & launch Public Raw TCP Port Penetration via Workbench UI state
	app.PortTunnelUI.RelayAddr.Set(hubAddr)
	app.PortTunnelUI.RelayToken.Set("v137-relay-secret")
	app.PortTunnelUI.Name.Set("Office Raw TCP")
	app.PortTunnelUI.Protocol.Set("tcp")
	app.PortTunnelUI.LocalTarget.Set(tcpOriginLn.Addr().String())
	app.PortTunnelUI.RemotePort.Set("0")

	tcpTunSnap, err := app.StartPublicPortTunnel()
	if err != nil {
		t.Fatalf("StartPublicPortTunnel (TCP): %v", err)
	}
	if tcpTunSnap.PublicPort <= 0 || tcpTunSnap.PublicEndpoint == "" {
		t.Fatalf("expected valid assigned PublicEndpoint for TCP tunnel, got %+v", tcpTunSnap)
	}

	// Configure & launch Public Raw UDP Port Penetration via Workbench UI state
	app.PortTunnelUI.Name.Set("FPGA Telemetry Raw UDP")
	app.PortTunnelUI.Protocol.Set("udp")
	app.PortTunnelUI.LocalTarget.Set(udpOriginConn.LocalAddr().String())
	app.PortTunnelUI.RemotePort.Set("0")

	udpTunSnap, err := app.StartPublicPortTunnel()
	if err != nil {
		t.Fatalf("StartPublicPortTunnel (UDP): %v", err)
	}
	if udpTunSnap.PublicPort <= 0 || udpTunSnap.PublicEndpoint == "" {
		t.Fatalf("expected valid assigned PublicEndpoint for UDP tunnel, got %+v", udpTunSnap)
	}
	tt.Advance(40 * time.Millisecond)

	// Verify external raw TCP client connects directly to `tcpTunSnap.PublicEndpoint` with ZERO agents
	extTCP, err := net.DialTimeout("tcp", tcpTunSnap.PublicEndpoint, 3*time.Second)
	if err != nil {
		t.Fatalf("external TCP dial to penetrated public port %s failed: %v", tcpTunSnap.PublicEndpoint, err)
	}
	defer extTCP.Close()
	_ = extTCP.SetDeadline(time.Now().Add(3 * time.Second))
	wantTCP := []byte("RAW-PUBLIC-TCP-PENETRATION-OK-V137")
	if _, err := extTCP.Write(wantTCP); err != nil {
		t.Fatalf("external TCP write: %v", err)
	}
	gotTCP := make([]byte, len(wantTCP))
	if _, err := io.ReadFull(extTCP, gotTCP); err != nil {
		t.Fatalf("external TCP read: %v", err)
	}
	if !bytes.Equal(gotTCP, wantTCP) {
		t.Fatalf("external TCP echo mismatch: got %q, want %q", gotTCP, wantTCP)
	}

	// Verify two concurrent external raw UDP clients talk independently through `udpTunSnap.PublicEndpoint`
	for _, msg := range []string{"FPGA-AFDX-FRAME-A", "FPGA-AFDX-FRAME-B"} {
		extUDP, uErr := net.DialTimeout("udp", udpTunSnap.PublicEndpoint, 3*time.Second)
		if uErr != nil {
			t.Fatalf("external UDP dial to %s: %v", udpTunSnap.PublicEndpoint, uErr)
		}
		_ = extUDP.SetDeadline(time.Now().Add(3 * time.Second))
		if _, wErr := extUDP.Write([]byte(msg)); wErr != nil {
			_ = extUDP.Close()
			t.Fatalf("external UDP write (%s): %v", msg, wErr)
		}
		ubuf := make([]byte, 256)
		n, rErr := extUDP.Read(ubuf)
		_ = extUDP.Close()
		if rErr != nil {
			t.Fatalf("external UDP read (%s): %v", msg, rErr)
		}
		wantUDP := "UDP-ECHO:" + msg
		if string(ubuf[:n]) != wantUDP {
			t.Fatalf("external UDP echo mismatch: got %q, want %q", string(ubuf[:n]), wantUDP)
		}
	}

	// Confirm RelaySnapshot tracks both active PortMappings (1 TCP + 1 UDP)
	if gotMappings := len(app.MyDeskRelay.Snapshot().PortMappings); gotMappings != 2 {
		t.Fatalf("expected 2 active RelayPortMappingInfo entries on RelayServer, got %d", gotMappings)
	}

	app.StopPublicPortTunnel(tcpTunSnap.ID)
	app.StopPublicPortTunnel(udpTunSnap.ID)
	if len(app.PortTunnelUI.Snapshots.Peek()) != 0 {
		t.Fatalf("expected 0 remaining PortTunnelUI snapshots after stop, got %d", len(app.PortTunnelUI.Snapshots.Peek()))
	}
}
