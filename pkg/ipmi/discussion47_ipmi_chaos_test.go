// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ipmi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestDiscussion47_Finding15_RMCPPersistentUDPErrorBackoff verifies rxLoop backs off and terminates
// instead of spinning at 100% CPU when the UDP socket fails persistently.
func TestDiscussion47_Finding15_RMCPPersistentUDPErrorBackoff(t *testing.T) {
	bmc, err := NewMockBMCServer()
	if err != nil {
		t.Fatalf("NewMockBMCServer: %v", err)
	}
	defer bmc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := DialRMCPPlus(ctx, bmc.Host(), bmc.IPMIPort(), bmc.ValidUser, bmc.ValidPass)
	if err != nil {
		t.Fatalf("DialRMCPPlus: %v", err)
	}
	defer cli.Close()

	// Force underlying UDP socket closed WITHOUT setting cli.closed first to simulate persistent read error.
	_ = cli.conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !cli.closed.Load() {
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.closed.Load() {
		t.Fatal("expected rxLoop to auto-close RMCPPlusClient after bounded consecutive UDP read errors")
	}
}

// TestDiscussion47_Finding16_ExecIPMBSequenceCorrelation verifies delayed/out-of-order IPMB replies
// from a previous command do not corrupt a subsequent command's response.
func TestDiscussion47_Finding16_ExecIPMBSequenceCorrelation(t *testing.T) {
	u1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer u1.Close()

	rAddr := u1.LocalAddr().(*net.UDPAddr)
	cConn, err := net.DialUDP("udp", nil, rAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer cConn.Close()

	k1 := []byte("01234567890123456789")
	k2 := []byte("0123456789abcdef")
	cli := &RMCPPlusClient{
		conn:       cConn,
		remoteAddr: rAddr,
		bmcSID:     0x11223344,
		k1:         k1,
		k2:         k2,
		pending:    make(map[uint16]chan []byte),
		solRxCh:    make(chan []byte, 16),
		stopCh:     make(chan struct{}),
	}
	go cli.rxLoop()
	defer cli.Close()

	mockPeer := &mockRMCPPeer{bmcSID: 0x11223344, k1: k1, k2: k2}
	sendMockResp := func(clientAddr *net.UDPAddr, netFnResp, rqSeq, cmd, cc byte, data []byte) {
		ipmb := buildIPMBResp(netFnResp, rqSeq, cmd, cc, data)
		enc, _ := encryptAESCBC128IPMI(mockPeer.k2, ipmb)
		var hdr [12]byte
		hdr[0] = ipmiAuthTypeRMCPPlus
		hdr[1] = payloadIPMI | payloadFlagEncrypted | payloadFlagAuthenticated
		hdr[10] = byte(len(enc))
		hdr[11] = byte(len(enc) >> 8)
		covered := 12 + len(enc) + 2
		padLen := (4 - (covered % 4)) % 4
		var auth []byte
		auth = append(auth, hdr[:]...)
		auth = append(auth, enc...)
		for i := 0; i < padLen; i++ {
			auth = append(auth, 0xff)
		}
		auth = append(auth, byte(padLen), 0x07)
		// Compute HMAC-SHA1-96 via unwrap-compatible format using temporary RMCPPlusClient helper
		tmpCli := &RMCPPlusClient{conn: u1, bmcSID: 0x11223344, k1: k1, k2: k2}
		_ = tmpCli
		// Directly write via u1.WriteToUDP using MockBMCServer framing
		m := &MockBMCServer{udpConn: u1}
		mockPeer.addr = clientAddr
		m.sendRMCPEncrypted(mockPeer, payloadIPMI, ipmb)
	}
	_ = sendMockResp

	// Server goroutine: read Request A, time it out, then when Request B arrives send stale A first, then real B!
	go func() {
		buf := make([]byte, 2048)
		nA, addrA, rErr := u1.ReadFromUDP(buf)
		if rErr != nil {
			return
		}
		_, plainA, uErr := unwrapRMCPPacket(buf[:nA], k1, k2)
		if uErr != nil || len(plainA) < 7 {
			return
		}
		seqA, cmdA := plainA[4], plainA[5]

		nB, addrB, rErr := u1.ReadFromUDP(buf)
		if rErr != nil {
			return
		}
		_, plainB, uErr := unwrapRMCPPacket(buf[:nB], k1, k2)
		if uErr != nil || len(plainB) < 7 {
			return
		}
		seqB, cmdB := plainB[4], plainB[5]

		m := &MockBMCServer{udpConn: u1}
		mockPeer.addr = addrA
		// Deliver stale reply A first with marker 0xAA!
		m.sendRMCPEncrypted(mockPeer, payloadIPMI, buildIPMBResp(0x01, seqA, cmdA, 0x00, []byte{0xaa, 0xaa}))
		time.Sleep(10 * time.Millisecond)
		// Deliver real reply B with marker 0x55!
		mockPeer.addr = addrB
		m.sendRMCPEncrypted(mockPeer, payloadIPMI, buildIPMBResp(0x01, seqB, cmdB, 0x00, []byte{0x55, 0x01}))
	}()

	ctxA, cancelA := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _, errA := cli.ExecIPMB(ctxA, 0x00, 0x01, nil)
	cancelA()
	if errA == nil {
		t.Fatal("expected Request A to time out")
	}

	ctxB, cancelB := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelB()
	ccB, dataB, errB := cli.ExecIPMB(ctxB, 0x00, 0x01, nil)
	if errB != nil || ccB != 0x00 || len(dataB) != 2 || dataB[0] != 0x55 {
		t.Fatalf("expected correlated reply B [0x55 0x01], got cc=0x%02x data=%x err=%v", ccB, dataB, errB)
	}
}

// TestDiscussion47_Finding24_25_26_RedfishParallelCloseAndTLSDefault verifies:
// - Finding #24: FetchSummary fans out sub-endpoints concurrently (~1-2 RTTs on 120ms delayed BMC).
// - Finding #25: Close(canceledCtx) still transmits DELETE /redfish/v1/SessionService/Sessions/<id>.
// - Finding #26: ParseURI defaults InsecureTLS=false unless ?insecure=1 is specified.
func TestDiscussion47_Finding24_25_26_RedfishParallelCloseAndTLSDefault(t *testing.T) {
	cfgSecure, err := ParseURI("redfish://bmc.local")
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if cfgSecure.InsecureTLS {
		t.Fatal("expected redfish://bmc.local without ?insecure= to default InsecureTLS=false")
	}
	cfgOptIn, err := ParseURI("redfish://bmc.local?insecure=1")
	if err != nil || !cfgOptIn.InsecureTLS {
		t.Fatalf("expected ?insecure=1 to set InsecureTLS=true: %+v err=%v", cfgOptIn, err)
	}

	var deleteCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions" {
			w.Header().Set("X-Auth-Token", "tok-47")
			w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/47")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"47"}`))
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/47" {
			deleteCount.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		time.Sleep(110 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/redfish/v1/Systems":
			_ = json.NewEncoder(w).Encode(map[string]any{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Systems/1"}}})
		case "/redfish/v1/Chassis":
			_ = json.NewEncoder(w).Encode(map[string]any{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Chassis/1"}}})
		case "/redfish/v1/Managers":
			_ = json.NewEncoder(w).Encode(map[string]any{"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/BMC"}}})
		case "/redfish/v1/Systems/1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Manufacturer": "Supermicro", "Model": "SYS-47", "PowerState": "On"})
		case "/redfish/v1/Managers/BMC":
			_ = json.NewEncoder(w).Encode(map[string]any{"FirmwareVersion": "1.99"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"Members": []any{}})
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// Verify TLS verification rejects untrusted cert when InsecureTLS=false.
	strictCli, err := NewRedfishClient(EndpointConfig{
		Scheme:      "redfish",
		Host:        u.Hostname(),
		RedfishPort: port,
		Username:    "ADMIN",
		Password:    "sec",
		InsecureTLS: false,
	}, nil)
	if err != nil {
		t.Fatalf("NewRedfishClient(strict): %v", err)
	}
	if lErr := strictCli.Login(context.Background()); lErr == nil {
		t.Fatal("expected strict TLS RedfishClient to reject self-signed server certificate")
	}
	_ = strictCli.Close(context.Background())
	_ = tls.VersionTLS12

	cli, err := NewRedfishClient(EndpointConfig{
		Scheme:      "redfish",
		Host:        u.Hostname(),
		RedfishPort: port,
		Username:    "ADMIN",
		Password:    "sec",
		InsecureTLS: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewRedfishClient: %v", err)
	}
	if err := cli.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}

	t0 := time.Now()
	sum, err := cli.FetchSummary(context.Background())
	elapsed := time.Since(t0)
	if err != nil || sum == nil || sum.BMCVersion != "1.99" {
		t.Fatalf("FetchSummary failed: sum=%+v err=%v", sum, err)
	}
	// 6 endpoints * 110ms sequentially would take >660ms; concurrent fan-out completes in ~115-350ms.
	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected concurrent FetchSummary < 500ms, took %v", elapsed)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cli.Close(canceledCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if deleteCount.Load() != 1 {
		t.Fatalf("expected DELETE session on Close(canceledCtx), got %d", deleteCount.Load())
	}
}
