/**
 * @file relay_discovery_test.go
 * @brief End-to-end verification of `NormalizeRelayAddr`, `ProbeRelayServer` (`MRLY v1` role `0x08`),
 *        and the 4-stage RustDesk-style Relay connection pipeline (Relay Auth -> Device-ID Discovery on Relay
 *        with strict `MRLY-404` when peer is not connected to that Relay -> UDP P2P Direct -> TCP Relay Fallback).
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"image"
	"image/color"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRelayAddrAndRole08DiscoveryAndFourStagePipeline(t *testing.T) {
	if got := NormalizeRelayAddr("203.0.113.10"); got != "203.0.113.10:21118" {
		t.Fatalf("NormalizeRelayAddr bare IPv4 = %q", got)
	}
	if got := NormalizeRelayAddr("tcp://relay.example.com:22118/path"); got != "relay.example.com:22118" {
		t.Fatalf("NormalizeRelayAddr scheme+port = %q", got)
	}
	if got := NormalizeRelayAddr("2001:db8::9"); got != "[2001:db8::9]:21118" {
		t.Fatalf("NormalizeRelayAddr bare IPv6 = %q", got)
	}

	relayA := NewRelayServer()
	addrA, err := relayA.Start("127.0.0.1:0", "RelayTokenA")
	if err != nil {
		t.Fatalf("relayA.Start: %v", err)
	}
	defer relayA.Stop()

	relayB := NewRelayServer()
	addrB, err := relayB.Start("127.0.0.1:0", "RelayTokenB")
	if err != nil {
		t.Fatalf("relayB.Start: %v", err)
	}
	defer relayB.Stop()

	// Start a local Controlled Host registered ONLY to relayA (with LAN discovery enabled on localhost,
	// proving that explicitly dialing via relayB strictly checks relayB and does NOT bypass relayB via LAN broadcast!).
	img := image.NewRGBA(image.Rect(0, 0, 320, 200))
	img.SetRGBA(10, 10, color.RGBA{R: 40, G: 180, B: 240, A: 255})
	host := NewHostServer()
	_, err = host.Start(HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "715-204-839",
		AccessPassword: "RelayPass#2026",
		RelayAddr:      addrA,
		RelayToken:     "RelayTokenA",
		AllowInput:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return img, nil, 320, 200, nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Wait until host is registered on relayA
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().RelayConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 1. Wrong token on relayA -> StatusRelayUnauthorized (MRLY-401)
	if _, err := ProbeRelayServer(ctx, addrA, "BadToken", ""); ExtractStatusCode(err.Error()) != StatusRelayUnauthorized {
		t.Fatalf("expected MRLY-401 from ProbeRelayServer with bad token, got %v", err)
	}

	// 2. Valid token on relayA discovers 715-204-839 online + UDP STUN available
	resA, err := ProbeRelayServer(ctx, addrA, "RelayTokenA", "715204839")
	if err != nil {
		t.Fatalf("ProbeRelayServer relayA: %v", err)
	}
	if !resA.AuthOK || !resA.UDPAvailable || !resA.TargetOnline || resA.OnlineCount != 1 || len(resA.OnlineDevices) != 1 || resA.OnlineDevices[0] != "715-204-839" {
		t.Fatalf("unexpected ProbeRelayServer relayA: %+v", resA)
	}

	// 3. Dialing 715-204-839 through relayB (where host is NOT registered) MUST fail with MRLY-404 (StatusRelayHostOffline)!
	_, errB := DialClient(ctx, ClientConfig{
		DeviceID:   "715-204-839",
		RelayAddr:  addrB,
		RelayToken: "RelayTokenB",
		Password:   "RelayPass#2026",
	})
	if errB == nil || ExtractStatusCode(errB.Error()) != StatusRelayHostOffline {
		t.Fatalf("expected MRLY-404 when peer is not connected to selected relayB, got %v", errB)
	}

	// 4. Dialing 715-204-839 through relayA succeeds via Stage 1->2->3 (UDP P2P Direct)!
	var p2pLogs []string
	sessP2P, err := DialClient(ctx, ClientConfig{
		DeviceID:   "715-204-839",
		RelayAddr:  addrA,
		RelayToken: "RelayTokenA",
		Password:   "RelayPass#2026",
		OnLog: func(line string) {
			p2pLogs = append(p2pLogs, line)
		},
	})
	if err != nil {
		t.Fatalf("DialClient via relayA P2P failed: %v", err)
	}
	if sessP2P.TransportMode() != TransportUDPP2P {
		_ = sessP2P.Close()
		t.Fatalf("expected UDP P2P Direct transport via relayA, got %q", sessP2P.TransportMode())
	}
	_ = sessP2P.Close()
	joinedP2PLogs := strings.Join(p2pLogs, "\n")
	for _, wantStage := range []string{"Stage 1/4 (relay_auth)", "Stage 2/4 (device_lookup)", "Stage 3/4 (p2p_connected)"} {
		if !strings.Contains(joinedP2PLogs, wantStage) {
			t.Fatalf("missing stage %q in P2P protocol logs:\n%s", wantStage, joinedP2PLogs)
		}
	}

	// 5. When UDP P2P fails/is blocked (`DisableP2P: true`), Stage 4 automatically falls back to E2EE TCP Relay forwarding!
	var fallbackLogs []string
	sessRelay, err := DialClient(ctx, ClientConfig{
		DeviceID:   "715-204-839",
		RelayAddr:  addrA,
		RelayToken: "RelayTokenA",
		Password:   "RelayPass#2026",
		DisableP2P: true,
		OnLog: func(line string) {
			fallbackLogs = append(fallbackLogs, line)
		},
	})
	if err != nil {
		t.Fatalf("DialClient via relayA TCP fallback failed: %v", err)
	}
	if sessRelay.TransportMode() != TransportTCPRelay {
		_ = sessRelay.Close()
		t.Fatalf("expected TCP Relay fallback transport, got %q", sessRelay.TransportMode())
	}
	_ = sessRelay.Close()
	joinedFallbackLogs := strings.Join(fallbackLogs, "\n")
	if !strings.Contains(joinedFallbackLogs, "Stage 4/4 (relay_forwarding)") {
		t.Fatalf("missing Stage 4/4 (relay_forwarding) in fallback protocol logs:\n%s", joinedFallbackLogs)
	}
}
