// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package mydesk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func sendMRLYRawGreet(t *testing.T, addr string, role uint8, token, targetID string) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var hdr [7]byte
	copy(hdr[0:6], relayWireMagic)
	hdr[6] = role
	if _, err := conn.Write(hdr[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("write hdr: %v", err)
	}
	var chal [16]byte
	if _, err := io.ReadFull(conn, chal[:]); err != nil {
		return conn, 0xff
	}
	idBytes := []byte(targetID)
	mac := computeRelayTokenMAC(token, chal, role, targetID)
	pkt := make([]byte, 0, 1+len(idBytes)+32)
	pkt = append(pkt, byte(len(idBytes)))
	pkt = append(pkt, idBytes...)
	pkt = append(pkt, mac[:]...)
	if _, err := conn.Write(pkt); err != nil {
		_ = conn.Close()
		t.Fatalf("write auth pkt: %v", err)
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return conn, 0xff
	}
	return conn, resp[0]
}

func TestMRLYRelayServerAdversarialAndRoles(t *testing.T) {
	rs := NewRelayServer()
	addr, err := rs.Start("127.0.0.1:0", "secret-token-p89")
	if err != nil {
		t.Fatalf("start relay: %v", err)
	}
	defer rs.Stop()

	// 1. Truncated magic (<6B) must close cleanly without panic.
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = c1.Write([]byte("MRL"))
	_ = c1.Close()

	// 2. Bad magic must close cleanly.
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = c2.Write(bytes.Repeat([]byte("X"), 71))
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var tmp [1]byte
	_, _ = c2.Read(tmp[:])
	_ = c2.Close()

	// 3. HMAC-SHA256 mismatch must return unauthorized status.
	c3, code := sendMRLYRawGreet(t, addr, relayRoleQueryDevices, "wrong-token", "123456789")
	_ = c3.Close()
	if code != relayStatusUnauthorized {
		t.Fatalf("expected unauthorized code 0x%02x, got 0x%02x", relayStatusUnauthorized, code)
	}

	// 4. Unknown role byte (0xff) with valid HMAC must close cleanly.
	c4, _ := sendMRLYRawGreet(t, addr, 0xff, "secret-token-p89", "123456789")
	_ = c4.Close()

	// 5. Connect to unregistered target device must return HostOffline.
	c5, code := sendMRLYRawGreet(t, addr, relayRoleConnectClient, "secret-token-p89", "999888777")
	_ = c5.Close()
	if code != relayStatusHostOffline {
		t.Fatalf("expected host offline code 0x%02x, got 0x%02x", relayStatusHostOffline, code)
	}

	// 6. Register host (0x01) + authenticated role 0x08 device discovery JSON.
	hostConn, code := sendMRLYRawGreet(t, addr, relayRoleRegisterHost, "secret-token-p89", "111222333")
	if code != relayStatusOK {
		_ = hostConn.Close()
		t.Fatalf("expected host register ok 0x%02x, got 0x%02x", relayStatusOK, code)
	}
	defer hostConn.Close()

	qConn, code := sendMRLYRawGreet(t, addr, relayRoleQueryDevices, "secret-token-p89", "111222333")
	if code != relayStatusOK {
		_ = qConn.Close()
		t.Fatalf("expected query ok 0x%02x, got 0x%02x", relayStatusOK, code)
	}
	payload, _ := io.ReadAll(io.LimitReader(qConn, 4096))
	_ = qConn.Close()
	if len(payload) > 0 {
		var parsed map[string]any
		_ = json.Unmarshal(payload, &parsed)
	}

	// 7. UDP STUN reflexive binding request/response on same port.
	localUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer localUDP.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	refl, err := DiscoverSTUNReflexiveEndpoint(ctx, localUDP, addr)
	if err != nil || refl == "" {
		t.Fatalf("STUN reflexive discovery failed: %q err=%v", refl, err)
	}

	// Verify relay server is still alive and responsive after adversarial inputs.
	probeRes, err := ProbeRelayServer(ctx, addr, "secret-token-p89", "111222333")
	if err != nil || !probeRes.AuthOK {
		t.Fatalf("relay probe failed after adversarial traffic: %+v err=%v", probeRes, err)
	}
}

func FuzzMRLYRelayServerRawConn(f *testing.F) {
	f.Add([]byte("MRL"))
	f.Add(append([]byte(relayWireMagic), 0xff, 0x01, 0x02))
	f.Add(bytes.Repeat([]byte{0x00}, 71))
	f.Add(bytes.Repeat([]byte{0xff}, 128))

	rs := NewRelayServer()
	addr, err := rs.Start("127.0.0.1:0", "fuzz-tok")
	if err != nil {
		f.Fatalf("start relay: %v", err)
	}
	defer rs.Stop()

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512 {
			data = data[:512]
		}
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(80 * time.Millisecond))
		_, _ = conn.Write(data)
		var buf [64]byte
		_, _ = conn.Read(buf[:])
		_ = conn.Close()
	})
}

func FuzzMUDPWirePacket(f *testing.F) {
	f.Add([]byte("STUN?"))
	f.Add([]byte("MUDP\x00\x01"))
	f.Add(bytes.Repeat([]byte{0xaa}, 32))
	f.Add([]byte{})

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		f.Fatalf("listen udp: %v", err)
	}
	defer pconn.Close()
	sender := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}

	f.Fuzz(func(t *testing.T, pkt []byte) {
		if len(pkt) > 1500 {
			pkt = pkt[:1500]
		}
		_ = HandleRelayUDPSTUNPacket(pconn, pkt, sender)
	})
}

func FuzzNormalizeRelayAddr(f *testing.F) {
	f.Add("127.0.0.1")
	f.Add("http://relay.example.com:21118/path")
	f.Add("https://[::1]:21118")
	f.Add("")
	f.Add("   :   ")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = NormalizeRelayAddr(raw)
	})
}
