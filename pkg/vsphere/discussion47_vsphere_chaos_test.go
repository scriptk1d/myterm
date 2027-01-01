// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vsphere

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// TestDiscussion47_Finding18_20_26_40_VSphereSecurityWebMKSAndPasswordRedaction verifies:
// - Finding #26: ParseURI defaults Insecure=false without ?insecure=1.
// - Finding #40: FormatURI(..., true) omits password completely rather than embedding plaintext or "****".
// - Finding #18: DialWebMKSConsole rejects mismatched SSLThumbprint and enforces timeouts on stalled headers.
// - Finding #20: Client.Close() tears down active WebMKS NetConn.Read promptly.
func TestDiscussion47_Finding18_20_26_40_VSphereSecurityWebMKSAndPasswordRedaction(t *testing.T) {
	pDefault, err := ParseURI("vsphere://vc.local")
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if pDefault.Insecure {
		t.Fatal("expected vsphere://vc.local without ?insecure= to default Insecure=false")
	}

	pWithSecret, err := ParseURI("vsphere://admin:SuperS3cr3t!@vc.local:443?datacenter=DC1&insecure=1")
	if err != nil {
		t.Fatalf("ParseURI secret: %v", err)
	}
	redacted := FormatURI(pWithSecret, true)
	if strings.Contains(redacted, "SuperS3cr3t") || strings.Contains(redacted, "****") {
		t.Fatalf("expected FormatURI(..., true) to strip password completely, got %q", redacted)
	}
	reparsed, err := ParseURI(redacted)
	if err != nil || reparsed.Password != "" || reparsed.Username != "admin" {
		t.Fatalf("expected reparsed redacted URI to have empty Password, got %+v err=%v", reparsed, err)
	}

	// Start TLS WebSocket server for WebMKS thumbprint and lifecycle testing.
	stallCh := make(chan struct{})
	wsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			<-stallCh
			return
		}
		c, uErr := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}})
		if uErr != nil {
			return
		}
		defer c.CloseNow()
		for {
			if _, _, rErr := c.Read(r.Context()); rErr != nil {
				return
			}
		}
	}))
	defer wsSrv.Close()
	defer close(stallCh)

	leafDER := wsSrv.TLS.Certificates[0].Certificate[0]
	goodSHA256 := sha256.Sum256(leafDER)
	goodThumb := hex.EncodeToString(goodSHA256[:])
	badThumb := strings.Repeat("00", 32)
	wsBase := "wss://" + strings.TrimPrefix(wsSrv.URL, "https://")

	streamCtx, streamCancel := context.WithCancel(context.Background())
	cli := &Client{
		cfg:          ConnectionConfig{Insecure: true},
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
	}

	// 1. Mismatched SSLThumbprint must fail handshake even when Insecure=true!
	if conn, dErr := cli.DialWebMKSConsole(context.Background(), &WebMKSTicket{
		Ticket:        "t1",
		SSLThumbprint: badThumb,
		WebSocketURL:  wsBase + "/ticket/t1",
	}); dErr == nil {
		_ = conn.Close()
		t.Fatal("expected mismatched WebMKS SSLThumbprint to be rejected")
	}

	// 2. Stalled headers must time out promptly via dial context.
	shortCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	_, stallErr := cli.DialWebMKSConsole(shortCtx, &WebMKSTicket{
		Ticket:        "t2",
		SSLThumbprint: goodThumb,
		WebSocketURL:  wsBase + "/stall",
	})
	cancel()
	if stallErr == nil {
		t.Fatal("expected stalled WebMKS endpoint to time out")
	}

	// 3. Matching SSLThumbprint succeeds, and Client.Close() immediately unblocks NetConn.Read!
	nc, err := cli.DialWebMKSConsole(context.Background(), &WebMKSTicket{
		Ticket:        "t3",
		SSLThumbprint: goodThumb,
		WebSocketURL:  wsBase + "/ticket/t3",
	})
	if err != nil {
		t.Fatalf("DialWebMKSConsole with valid thumbprint failed: %v", err)
	}
	defer nc.Close()

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		_, rErr := nc.Read(buf)
		readErrCh <- rErr
	}()

	time.Sleep(25 * time.Millisecond)
	_ = cli.Close(context.Background())

	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected WebMKS NetConn.Read to return error when Client.Close() is called")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("WebMKS NetConn.Read hung after Client.Close()")
	}
}
