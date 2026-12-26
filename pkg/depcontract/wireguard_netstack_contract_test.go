// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func mustWGKeyPair(t *testing.T) (privHex, pubHex string) {
	t.Helper()
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		t.Fatalf("rand priv: %v", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519 pub: %v", err)
	}
	return hex.EncodeToString(priv[:]), hex.EncodeToString(pub)
}

func parseUAPIMap(uapi string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(uapi, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			m[k] = v
		}
	}
	return m
}

func TestWireGuardNetstackContract(t *testing.T) {
	privA, pubA := mustWGKeyPair(t)
	privB, pubB := mustWGKeyPair(t)
	var psk [32]byte
	if _, err := io.ReadFull(rand.Reader, psk[:]); err != nil {
		t.Fatalf("rand psk: %v", err)
	}
	pskHex := hex.EncodeToString(psk[:])

	ipA := netip.MustParseAddr("10.201.0.1")
	ipB := netip.MustParseAddr("10.201.0.2")

	tunA, netA, err := netstack.CreateNetTUN([]netip.Addr{ipA}, nil, 1420)
	if err != nil {
		t.Fatalf("CreateNetTUN A: %v", err)
	}
	devA := device.NewDevice(tunA, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer devA.Close()

	tunB, netB, err := netstack.CreateNetTUN([]netip.Addr{ipB}, nil, 1420)
	if err != nil {
		t.Fatalf("CreateNetTUN B: %v", err)
	}
	devB := device.NewDevice(tunB, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer devB.Close()

	if err := devA.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", privA)); err != nil {
		t.Fatalf("devA IpcSet base: %v", err)
	}
	if err := devB.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", privB)); err != nil {
		t.Fatalf("devB IpcSet base: %v", err)
	}
	if err := devA.Up(); err != nil {
		t.Fatalf("devA.Up: %v", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatalf("devB.Up: %v", err)
	}

	uapiA0, err := devA.IpcGet()
	if err != nil {
		t.Fatalf("devA IpcGet: %v", err)
	}
	uapiB0, err := devB.IpcGet()
	if err != nil {
		t.Fatalf("devB IpcGet: %v", err)
	}
	portA := parseUAPIMap(uapiA0)["listen_port"]
	portB := parseUAPIMap(uapiB0)["listen_port"]
	if portA == "" || portA == "0" || portB == "" || portB == "0" {
		t.Fatalf("expected non-zero listen_port from UAPI: A=%q B=%q", portA, portB)
	}

	// Register responder peer on devB first (without immediate keepalive) so devB recognizes pubA
	// before devA triggers its initial Noise IK handshake initiation, avoiding unknown-peer drops
	// and simultaneous dual-initiator handshake collisions.
	if err := devB.IpcSet(fmt.Sprintf(
		"public_key=%s\npreshared_key=%s\nallowed_ip=10.201.0.1/32\nendpoint=127.0.0.1:%s\n",
		pubA, pskHex, portA,
	)); err != nil {
		t.Fatalf("devB IpcSet peer: %v", err)
	}
	if err := devA.IpcSet(fmt.Sprintf(
		"public_key=%s\npreshared_key=%s\nallowed_ip=10.201.0.2/32\nendpoint=127.0.0.1:%s\npersistent_keepalive_interval=25\n",
		pubB, pskHex, portB,
	)); err != nil {
		t.Fatalf("devA IpcSet peer: %v", err)
	}

	// Verify gvisor netstack TCP bidirectional stream over WireGuard tunnel.
	ln, err := netB.ListenTCPAddrPort(netip.AddrPortFrom(ipB, 8443))
	if err != nil {
		t.Fatalf("ListenTCPAddrPort: %v", err)
	}
	defer ln.Close()

	tcpErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			tcpErr <- err
			return
		}
		defer c.Close()
		_, err = io.Copy(c, c)
		tcpErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tc, err := netA.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ipB, 8443))
	if err != nil {
		t.Fatalf("DialContextTCPAddrPort: %v", err)
	}
	payload := bytes.Repeat([]byte("wg-netstack-tcp-ok-"), 128)
	if _, err := tc.Write(payload); err != nil {
		_ = tc.Close()
		t.Fatalf("TCP write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tc, got); err != nil {
		_ = tc.Close()
		t.Fatalf("TCP read: %v", err)
	}
	_ = tc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("TCP echo payload mismatch over WireGuard netstack")
	}
	if err := <-tcpErr; err != nil && err != io.EOF {
		t.Fatalf("server TCP error: %v", err)
	}

	// Verify gvisor netstack UDP bidirectional datagram over WireGuard tunnel.
	udpB, err := netB.ListenUDPAddrPort(netip.AddrPortFrom(ipB, 9443))
	if err != nil {
		t.Fatalf("ListenUDPAddrPort: %v", err)
	}
	defer udpB.Close()

	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buf := make([]byte, 2048)
		n, addr, err := udpB.ReadFrom(buf)
		if err == nil {
			_, _ = udpB.WriteTo(buf[:n], addr)
		}
	}()

	udpA, err := netA.DialUDPAddrPort(netip.AddrPortFrom(ipA, 0), netip.AddrPortFrom(ipB, 9443))
	if err != nil {
		t.Fatalf("DialUDPAddrPort: %v", err)
	}
	defer udpA.Close()
	udpMsg := []byte("wg-netstack-udp-ping")
	if _, err := udpA.Write(udpMsg); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = udpA.SetReadDeadline(time.Now().Add(5 * time.Second))
	udpBuf := make([]byte, 256)
	n, err := udpA.Read(udpBuf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if !bytes.Equal(udpBuf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", udpBuf[:n], udpMsg)
	}
	<-udpDone

	// Verify UAPI IpcGet wire key stability.
	uapiAfter, err := devA.IpcGet()
	if err != nil {
		t.Fatalf("devA IpcGet after traffic: %v", err)
	}
	kv := parseUAPIMap(uapiAfter)
	requiredKeys := []string{
		"private_key",
		"listen_port",
		"public_key",
		"preshared_key",
		"allowed_ip",
		"endpoint",
		"last_handshake_time_sec",
		"rx_bytes",
		"tx_bytes",
	}
	for _, k := range requiredKeys {
		if _, ok := kv[k]; !ok {
			t.Fatalf("missing required wireguard-go UAPI key %q in output:\n%s", k, uapiAfter)
		}
	}
}
