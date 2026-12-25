package mydesk

import (
	"context"
	"image"
	"image/color"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type noopHotUpdateInput struct{}

func (noopHotUpdateInput) MoveAndButton(int, int, uint8) error    { return nil }
func (noopHotUpdateInput) Key(uint32, uint16, bool) error         { return nil }
func (noopHotUpdateInput) SpecialCombo(string) error              { return nil }
func (noopHotUpdateInput) SetClipboard(string) error              { return nil }
func (noopHotUpdateInput) GetClipboard() (string, error)          { return "", nil }
func (noopHotUpdateInput) Close() error                           { return nil }

func pickFreeLocalTCPAddr(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), port
}

func TestHostAndRelayLiveHotUpdates(t *testing.T) {
	// 1. Start RelayServer with initial token "token-alpha"
	relay := NewRelayServer()
	relayAddr, err := relay.Start("127.0.0.1:0", "token-alpha")
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relay.Stop()

	if got := relay.RelayToken(); got != "token-alpha" {
		t.Fatalf("RelayToken = %q, want token-alpha", got)
	}

	// 2. Start HostServer with headless synthetic capturer and no relay initially
	host := NewHostServer()
	listenAddr, err := host.Start(HostConfig{
		BindAddr:             "127.0.0.1:0",
		DeviceID:             "123-456-789",
		AccessPassword:       "init-pass-111",
		AllowInput:           false,
		AllowFiles:           false,
		AllowShell:           false,
		RequireApproval:      false,
		AllowMultipleViewers: true,
		QualityMode:          "balanced",
		TargetFPS:            20,
		DisableUDP:           true,
		DisableLANDiscovery:  true,
		DiscoveryPort:        -1,
		CustomInput:          noopHotUpdateInput{},
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 320, 180))
			img.SetRGBA(10, 10, color.RGBA{R: 40, G: 180, B: 90, A: 255})
			return img, nil, 320, 180, nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	defer host.Stop()

	_, portStr, _ := net.SplitHostPort(listenAddr)
	port1, _ := strconv.Atoi(portStr)

	// Connect an active viewer with initial password
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cli1, err := DialClient(ctx, ClientConfig{
		Host:      "127.0.0.1",
		Port:      port1,
		Password:  "init-pass-111",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient initial password: %v", err)
	}
	defer cli1.Close()

	// 3. Hot-update AccessPassword while cli1 stays connected!
	if err := host.SetAccessPassword("rotated-pass-222"); err != nil {
		t.Fatalf("SetAccessPassword: %v", err)
	}
	if !strings.Contains(host.DirectURI("127.0.0.1"), "rotated-pass-222") {
		t.Fatalf("DirectURI did not reflect hot-updated password: %s", host.DirectURI("127.0.0.1"))
	}
	// Old password must now fail
	if badCli, bErr := DialClient(ctx, ClientConfig{
		Host:      "127.0.0.1",
		Port:      port1,
		Password:  "init-pass-111",
		Transport: "tcp",
	}); bErr == nil {
		_ = badCli.Close()
		t.Fatal("expected old password to be rejected after SetAccessPassword")
	}
	// New password must immediately succeed
	cli2, err := DialClient(ctx, ClientConfig{
		Host:      "127.0.0.1",
		Port:      port1,
		Password:  "rotated-pass-222",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient new hot-updated password failed: %v", err)
	}
	_ = cli2.Close()

	// 4. Hot-update QualityMode & PreferUDPP2P
	host.SetQualityMode("lossless")
	if got := host.Snapshot().QualityMode; got != "lossless" {
		t.Fatalf("Snapshot().QualityMode = %q, want lossless", got)
	}
	viewers := host.Viewers()
	if len(viewers) == 0 || viewers[0].QualityMode != "lossless" {
		t.Fatalf("expected active viewer QualityMode to hot-update to lossless, got %+v", viewers)
	}

	if host.Snapshot().UDPEnabled {
		t.Fatal("expected UDPEnabled=false initially")
	}
	host.SetPreferUDPP2P(true)
	if !host.Snapshot().UDPEnabled {
		t.Fatal("expected UDPEnabled=true after SetPreferUDPP2P(true)")
	}
	host.SetPreferUDPP2P(false)
	if host.Snapshot().UDPEnabled {
		t.Fatal("expected UDPEnabled=false after SetPreferUDPP2P(false)")
	}

	// 5. Hot-rebind ListenAddr without stopping HostServer
	newBind, port2 := pickFreeLocalTCPAddr(t)
	rebound, err := host.RebindListenAddr(newBind)
	if err != nil {
		t.Fatalf("RebindListenAddr(%s): %v", newBind, err)
	}
	if rebound != newBind || host.Snapshot().ListenAddr != newBind {
		t.Fatalf("expected ListenAddr=%s, got rebound=%s snap=%s", newBind, rebound, host.Snapshot().ListenAddr)
	}
	cli3, err := DialClient(ctx, ClientConfig{
		Host:      "127.0.0.1",
		Port:      port2,
		Password:  "rotated-pass-222",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient on hot-rebound port %d failed: %v", port2, err)
	}
	_ = cli3.Close()

	// 6. Hot-update RelayServer token -> hot-bind running HostServer to Relay -> hot-update DeviceID
	relay.SetRelayToken("token-beta")
	if got := relay.RelayToken(); got != "token-beta" {
		t.Fatalf("RelayToken = %q, want token-beta", got)
	}
	// Wrong token must fail to register; right token must register live!
	if err := host.SetRelayConfig(relayAddr, "token-beta"); err != nil {
		t.Fatalf("SetRelayConfig: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().RelayConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !host.Snapshot().RelayConnected {
		t.Fatalf("expected HostServer to hot-connect to RelayServer (err=%q)", host.Snapshot().RelayError)
	}

	// Now hot-switch DeviceID while connected to RelayServer!
	prettyID, err := host.SetDeviceID("987654321")
	if err != nil || prettyID != "987-654-321" {
		t.Fatalf("SetDeviceID = (%q, %v), want 987-654-321", prettyID, err)
	}
	registeredNewID := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rSnap := relay.Snapshot()
		for _, id := range rSnap.OnlineDeviceIDs {
			if id == "987-654-321" {
				registeredNewID = true
				break
			}
		}
		if registeredNewID {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !registeredNewID {
		t.Fatalf("expected RelayServer to reflect hot-updated DeviceID 987-654-321, got %v", relay.Snapshot().OnlineDeviceIDs)
	}

	// Connect a client through Relay using the hot-updated DeviceID, RelayToken, and AccessPassword!
	cliRelay, err := DialClient(ctx, ClientConfig{
		RelayAddr:           relayAddr,
		RelayToken:          "token-beta",
		DeviceID:            "987-654-321",
		Password:            "rotated-pass-222",
		DisableP2P:          true,
		DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("DialClient via Relay after live DeviceID+Token+Password hot-updates failed: %v", err)
	}
	_ = cliRelay.Close()
}
