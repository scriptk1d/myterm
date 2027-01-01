// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package adb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

type interceptLoopbackTransport struct {
	daemonActualAddr string
	dialedAddrs      []string
}

func (t *interceptLoopbackTransport) Name() string { return "direct" }

func (t *interceptLoopbackTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	t.dialedAddrs = append(t.dialedAddrs, addr)
	if addr == DefaultDaemonAddr {
		var d net.Dialer
		return d.DialContext(ctx, network, t.daemonActualAddr)
	}
	return nil, fmt.Errorf("unexpected non-daemon network dial to %q (USB serial must NEVER be DNS-resolved!)", addr)
}

func (t *interceptLoopbackTransport) ListenStream(context.Context, string, string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (t *interceptLoopbackTransport) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func TestUSBPlugAndPlayAndSerialOpenURINeverDialsSerialAsHostname(t *testing.T) {
	mock, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	mock.Serial = "3B162B003MQ00000"
	defer mock.Close()

	reg := protocol.NewRegistry()
	if err := reg.Register(NewDriver()); err != nil {
		t.Fatalf("Register adb: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Test every USB URI variant through the full ProtocolRegistry.OpenURI pipeline:
	// 1. Zero-config plug & play: adb://usb
	// 2. Exact Screenshot 2 URI: adb://3B162B003MQ00000?fps=30
	// 3. Legacy mangled bookmark from beta.1..3: adb://3B162B003MQ00000:5037?fps=30
	// 4. Canonical multi-device URI: adb://127.0.0.1:5037/3B162B003MQ00000?fps=30
	uris := []string{
		"adb://usb",
		"adb://3B162B003MQ00000?fps=30",
		"adb://3B162B003MQ00000:5037?fps=30",
		"adb://127.0.0.1:5037/3B162B003MQ00000?fps=30",
	}

	for _, u := range uris {
		tr := &interceptLoopbackTransport{daemonActualAddr: mock.DaemonAddr()}
		sess, err := reg.OpenURI(ctx, u, protocol.WithTransport(tr))
		if err != nil {
			t.Fatalf("OpenURI(%q) failed: %v (dialed=%v)", u, err, tr.dialedAddrs)
		}
		adbSess := sess.(*Session)
		if adbSess.ResolvedSerial() != "3B162B003MQ00000" {
			_ = sess.Close()
			t.Fatalf("OpenURI(%q) bound wrong serial: %q", u, adbSess.ResolvedSerial())
		}
		for _, da := range tr.dialedAddrs {
			if da != DefaultDaemonAddr {
				_ = sess.Close()
				t.Fatalf("OpenURI(%q) dialed %q instead of %s", u, da, DefaultDaemonAddr)
			}
		}
		_ = sess.Close()
	}
}

func TestAndroid11WirelessSTLSAcceptableCAsAndAndroidKeyPriority(t *testing.T) {
	// 1. Verify ~/.android/adbkey ALWAYS takes precedence over myterm/adb_rsa_key.pem
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, ".config"))
	t.Setenv("ADB_VENDOR_KEYS", "")

	writeRSAKey := func(path string) *rsa.PrivateKey {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(priv),
		})
		if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return priv
	}

	androidKeyPriv := writeRSAKey(filepath.Join(tmpDir, ".android", "adbkey"))
	_ = writeRSAKey(filepath.Join(tmpDir, ".config", "myterm", "adb_rsa_key.pem"))

	defaultIdentityMu.Lock()
	cachedIdentity = nil
	defaultIdentityMu.Unlock()

	defID, err := DefaultIdentity()
	if err != nil {
		t.Fatalf("DefaultIdentity: %v", err)
	}
	if defID.PrivateKey.N.Cmp(androidKeyPriv.N) != 0 {
		t.Fatal("DefaultIdentity did not prioritize ~/.android/adbkey over myterm/adb_rsa_key.pem!")
	}

	// 2. Reproduce exact Screenshot 3 failure: Android 11+ adbd sends CertificateRequest with
	// non-matching AcceptableCAs (O=AdbKey-0, CN=...). Without GetClientCertificate, Go's crypto/tls
	// sent 0 client certs and triggered `remote error: tls: certificate required`!
	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject: pkix.Name{
			Organization: []string{"AdbKey-0"},
			CommonName:   "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &srvKey.PublicKey, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvID, err := buildIdentity(srvKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer raw.Close()
		pkt, rErr := ReadWirePacket(raw)
		if rErr != nil || pkt.Command != CmdCNXN {
			return
		}
		_ = WriteWirePacket(raw, WirePacket{Command: CmdSTLS, Arg0: ADBSTLSVersion})
		stlsPkt, rErr := ReadWirePacket(raw)
		if rErr != nil || stlsPkt.Command != CmdSTLS {
			return
		}
		tlsSrv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{srvID.CertTLS},
			ClientAuth:   tls.RequireAnyClientCert,
			ClientCAs:    caPool, // Populates CertificateRequest.AcceptableCAs with AdbKey-0!
			MinVersion:   tls.VersionTLS13,
		})
		if hErr := tlsSrv.Handshake(); hErr != nil {
			return
		}
		// Verify client actually presented ~/.android/adbkey certificate!
		peers := tlsSrv.ConnectionState().PeerCertificates
		if len(peers) == 0 {
			return
		}
		_ = WriteWirePacket(tlsSrv, WirePacket{
			Command: CmdCNXN,
			Arg0:    ADBVersion,
			Arg1:    ADBMaxData,
			Payload: []byte("device::ro.product.model=OnePlus_USB_TLS\x00"),
		})
		// Keep alive until client closes
		_, _ = ReadWirePacket(tlsSrv)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	backend, err := ConnectDirectWire(ctx, nil, ln.Addr().String(), true, defID)
	if err != nil {
		t.Fatalf("ConnectDirectWire against Android 11+ AcceptableCAs server failed: %v", err)
	}
	defer backend.Close()
	if !strings.Contains(backend.Banner(), "OnePlus_USB_TLS") {
		t.Fatalf("unexpected banner after STLS: %q", backend.Banner())
	}
}
