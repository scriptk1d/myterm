// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestExhaustiveProtocolErrorBranchesAndVerboseDebugTraces(t *testing.T) {
	defer SetGlobalDebugLevel(0)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. DNS failure classification: MRDP-501 (direct) vs MRLY-501 (relay)
	dnsErr := &net.DNSError{
		Err:        "no such host",
		Name:       "nonexistent-host.example.invalid",
		IsNotFound: true,
	}
	directDNSErr := ClassifyProtocolError(dnsErr, "dial", "nonexistent-host.example.invalid:21119", false)
	if ExtractStatusCode(directDNSErr.Error()) != StatusDNSFailed {
		t.Fatalf("expected MRDP-501 for direct DNS failure, got %v", directDNSErr)
	}
	relayDNSErr := ClassifyProtocolError(dnsErr, "relay", "nonexistent-relay.example.invalid:21118", true)
	if ExtractStatusCode(relayDNSErr.Error()) != StatusRelayDNSFailed {
		t.Fatalf("expected MRLY-501 for relay DNS failure, got %v", relayDNSErr)
	}

	// 2. Start an in-process Go HostServer and Go RelayServer to verify wrong-port (MRLY-426 / MRDP-426),
	//    DeviceConflict (MRLY-409), SessionLimit (MRLY-503), SessionGone (MRLY-410), BadRequest (MRLY-400),
	//    ConnectP2P Wake Drop (MRLY-504), AEAD corruption (MRDP-507), and Graceful Disconnect (MRDP-410).
	relaySrv := NewRelayServer()
	relaySrv.SetMaxSessions(1)
	const relayTok = "RelaySecret#9012"
	relayAddr, err := relaySrv.Start("127.0.0.1:0", relayTok)
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relaySrv.Stop()

	const hostPass = "HostSecret#3456"
	const devID = "615-204-839"
	hostSrv := NewHostServer()
	hostAddr, err := hostSrv.Start(HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       devID,
		AccessPassword: hostPass,
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		RelayAddr:      relayAddr,
		RelayToken:     relayTok,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 128, 96))
			img.SetRGBA(4, 4, color.RGBA{R: 60, G: 140, B: 240, A: 255})
			return img, nil, 128, 96, nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	defer hostSrv.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !hostSrv.Snapshot().RelayConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if !hostSrv.Snapshot().RelayConnected {
		t.Fatal("expected Go HostServer to connect to Go RelayServer")
	}

	// 2a. Wrong-port: Relay client pointed at MRDP Host direct port (21119 instead of 21118) -> MRLY-426!
	_, wrongRelayPortErr := ProbeRelayServer(ctx, hostAddr, relayTok, devID)
	if wrongRelayPortErr == nil || ExtractStatusCode(wrongRelayPortErr.Error()) != StatusRelayProtocolMismatch {
		t.Fatalf("expected MRLY-426 when pointing Relay address at MRDP Host port %s, got %v", hostAddr, wrongRelayPortErr)
	}

	// 2b. Wrong-port: Direct MRDP client pointed at MRLY Relay port (21118 instead of 21119) -> MRDP-426 or MRDP-504,
	//     and pointed at TLS/HTTPS record -> MRDP-426!
	tlsMockLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tlsMockLn: %v", err)
	}
	defer tlsMockLn.Close()
	go func() {
		c, aErr := tlsMockLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		// TLS 1.2 Alert record
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46})
		time.Sleep(50 * time.Millisecond)
	}()
	tlsHost, tlsPortStr, _ := net.SplitHostPort(tlsMockLn.Addr().String())
	var tlsPort int
	_, _ = fmt.Sscanf(tlsPortStr, "%d", &tlsPort)
	_, tlsErr := DialClient(ctx, ClientConfig{
		Host:      tlsHost,
		Port:      tlsPort,
		Password:  hostPass,
		Transport: "tcp",
	})
	if tlsErr == nil || ExtractStatusCode(tlsErr.Error()) != StatusProtocolMismatch {
		t.Fatalf("expected MRDP-426 against TLS record speaker, got %v", tlsErr)
	}

	// 2c. DeviceConflict (MRLY-409): second host attempting to hijack pinned Device ID with a different Ed25519 key!
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, conflictErr := performRelayHandshakeWithHostKey(ctx, nil, relayAddr, relayTok, relayRoleRegisterHost, NormalizeDeviceID(devID), attackerPriv)
	if conflictErr == nil || ExtractStatusCode(conflictErr.Error()) != StatusRelayDeviceConflict {
		t.Fatalf("expected MRLY-409 on pinned Device ID conflict, got %v", conflictErr)
	}

	// 2d. SessionGone (MRLY-410) & BadRequest (MRLY-400) on RelayServer
	_, goneErr := performRelayHandshake(ctx, nil, relayAddr, relayTok, relayRoleAcceptSession, "00112233445566778899aabbccddeeff")
	if goneErr == nil || ExtractStatusCode(goneErr.Error()) != StatusRelaySessionGone {
		t.Fatalf("expected MRLY-410 on unknown/expired session nonce, got %v", goneErr)
	}
	_, badRoleErr := performRelayHandshake(ctx, nil, relayAddr, relayTok, 0xFE, "123456789")
	if badRoleErr == nil || ExtractStatusCode(badRoleErr.Error()) != StatusRelayBadRequest {
		t.Fatalf("expected MRLY-400 on unknown MRLY role 0xFE, got %v", badRoleErr)
	}

	// 2e. Verbose DebugLevel=3 (-vvv) session via Relay + SessionLimit (MRLY-503) while session 1 is active!
	sess1, err := DialClient(ctx, ClientConfig{
		DeviceID:   devID,
		RelayAddr:  relayAddr,
		RelayToken: relayTok,
		Password:   hostPass,
		Transport:  "tcp",
		DebugLevel: 3,
	})
	if err != nil {
		t.Fatalf("DialClient sess1 (DebugLevel=3): %v", err)
	}
	defer sess1.Close()

	// Wait for at least 1 frame + keepalive trace
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess1.FrameSeq() < 1 {
		time.Sleep(25 * time.Millisecond)
	}
	logsJoined := strings.Join(sess1.ProtocolLogs(), "\n")
	if !strings.Contains(logsJoined, "debug1:") || !strings.Contains(logsJoined, "debug2:") {
		t.Fatalf("expected debug1: and debug2: ssh -v traces in ProtocolLogs, got:\n%s", logsJoined)
	}
	if strings.Contains(logsJoined, hostPass) || strings.Contains(logsJoined, relayTok) {
		t.Fatalf("SECURITY VIOLATION: raw password or relay token leaked in debug trace:\n%s", logsJoined)
	}
	if !strings.Contains(logsJoined, "<set:len=") {
		t.Fatalf("expected <set:len=...,fp=...> secret redaction tag in debug trace:\n%s", logsJoined)
	}

	// While sess1 holds the single relay slot (maxSessions=1), sess2 MUST fail with MRLY-503 (NOT generic EOF / MRLY-502)!
	_, limitErr := DialClient(ctx, ClientConfig{
		DeviceID:   devID,
		RelayAddr:  relayAddr,
		RelayToken: relayTok,
		Password:   hostPass,
	})
	if limitErr == nil || ExtractStatusCode(limitErr.Error()) != StatusRelaySessionLimit {
		t.Fatalf("expected MRLY-503 when relay maxSessions=1 is saturated, got %v", limitErr)
	}
	_ = sess1.Close()

	// 2f. ConnectP2P (0x04) host wake drop after 0x01 OK -> MUST classify as MRLY-504 (NOT MRLY-502)!
	mockWakeDropLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mockWakeDropLn: %v", err)
	}
	defer mockWakeDropLn.Close()
	go func() {
		c, aErr := mockWakeDropLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		var hdr [7]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		var chal [16]byte
		_, _ = c.Write(chal[:])
		var idLen [1]byte
		if _, err := io.ReadFull(c, idLen[:]); err != nil {
			return
		}
		buf := make([]byte, int(idLen[0])+32)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		// Reply 0x01 OK, read client's P2P candidate bundle, then close socket simulating 8s host wake timeout!
		_, _ = c.Write([]byte{relayStatusOK})
		var blen [2]byte
		if _, err := io.ReadFull(c, blen[:]); err == nil {
			 discard := make([]byte, int(blen[0])<<8|int(blen[1]))
			 _, _ = io.ReadFull(c, discard)
		}
	}()
	_, wakeDropErr := DialClient(ctx, ClientConfig{
		DeviceID:   devID,
		RelayAddr:  mockWakeDropLn.Addr().String(),
		RelayToken: relayTok,
		Password:   hostPass,
	})
	if wakeDropErr == nil || ExtractStatusCode(wakeDropErr.Error()) != StatusRelayTimeout {
		t.Fatalf("expected MRLY-504 when host wake times out during ConnectP2P, got %v", wakeDropErr)
	}

	// 2g. Mid-stream AEAD integrity failure -> MRDP-507, and Graceful MsgDisconnect -> MRDP-410!
	cSide, sSide := net.Pipe()
	errCh := make(chan error, 1)
	var srvEnc *EncryptedConn
	go func() {
		var hErr error
		srvEnc, _, hErr = PerformServerHandshake(sSide, ServerBanner{
			DeviceID:  devID,
			Hostname:  "pipe-host",
			OS:        "linux",
			Arch:      "amd64",
			ProtoCaps: ProtoCapsCurrent,
		}, hostPass, true, 800, 600)
		errCh <- hErr
	}()
	cliEnc, _, cErr := PerformClientHandshake(cSide, ClientBanner{
		ClientName: "pipe-viewer",
		ProtoCaps:  ProtoCapsCurrent,
	}, hostPass)
	if cErr != nil || <-errCh != nil {
		t.Fatalf("pipe handshake failed: cli=%v", cErr)
	}
	// Inject corrupted AEAD ciphertext frame from server side
	go func() {
		// 5B header (MsgPing, len=8) + 8B garbage + 16B garbage tag
		badFrame := make([]byte, 5+8+16)
		badFrame[0] = MsgPing
		badFrame[4] = 8
		badFrame[9] = 0xAA
		_, _ = sSide.Write(badFrame)
	}()
	_, _, aeadErr := cliEnc.ReadMessage()
	_ = cliEnc.Close()
	_ = srvEnc.Close()
	if aeadErr == nil || !errors.Is(aeadErr, ErrAEADIntegrity) || ExtractStatusCode(aeadErr.Error()) != StatusAEADIntegrity {
		t.Fatalf("expected MRDP-507 ErrAEADIntegrity on tampered AEAD frame, got %v", aeadErr)
	}

	// Graceful Host Stop -> connected Viewer receives MsgDisconnect -> MRDP-410 (StatusSessionClosed)!
	directHostStr, directPortStr, _ := net.SplitHostPort(hostAddr)
	var directPort int
	_, _ = fmt.Sscanf(directPortStr, "%d", &directPort)
	sessDisc, err := DialClient(ctx, ClientConfig{
		Host:      directHostStr,
		Port:      directPort,
		Password:  hostPass,
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient direct for graceful disconnect check: %v", err)
	}
	discStateCh := make(chan error, 4)
	sessDisc.OnStateChange(func(st protocol.SessionState, sErr error) {
		if st == protocol.StateError && sErr != nil {
			select {
			case discStateCh <- sErr:
			default:
			}
		}
	})
	hostSrv.Stop()
	select {
	case dErr := <-discStateCh:
		if ExtractStatusCode(dErr.Error()) != StatusSessionClosed || !IsPermanentFailureCode(StatusSessionClosed) {
			t.Fatalf("expected permanent MRDP-410 on graceful host stop, got %v", dErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MRDP-410 graceful disconnect notification")
	}
	_ = sessDisc.Close()
}

func TestC11MydeskdErrorBranchesRateLimitShellDenyAndVerboseLogs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX C11 daemon CLI test runs on Linux/macOS")
	}
	ccPath, err := exec.LookPath("clang")
	if err != nil {
		ccPath, err = exec.LookPath("gcc")
		if err != nil {
			t.Skip("neither clang nor gcc installed")
		}
	}

	cRoot, err := filepath.Abs(filepath.Join("..", "..", "mydesk-c"))
	if err != nil {
		t.Fatalf("resolve mydesk-c: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "mydeskd")
	cSrcs := []string{
		filepath.Join(cRoot, "src", "mydesk_plat.c"),
		filepath.Join(cRoot, "src", "mydesk_crypto.c"),
		filepath.Join(cRoot, "src", "mydesk_json.c"),
		filepath.Join(cRoot, "src", "mydesk_relay.c"),
		filepath.Join(cRoot, "src", "mydesk_codec.c"),
		filepath.Join(cRoot, "src", "mydesk_os_backend.c"),
		filepath.Join(cRoot, "src", "mydesk_host.c"),
		filepath.Join(cRoot, "src", "main.c"),
	}
	args := append([]string{"-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-I" + filepath.Join(cRoot, "include")}, cSrcs...)
	args = append(args, "-o", binPath, "-pthread")
	if out, cErr := exec.Command(ccPath, args...).CombinedOutput(); cErr != nil {
		t.Fatalf("compile mydeskd: %v\n%s", cErr, string(out))
	}

	relayPort := reserveFreeLoopbackPort(t)
	hostPort := reserveFreeLoopbackPort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	hostAddr := fmt.Sprintf("127.0.0.1:%d", hostPort)
	const relayTok = "C11DiagRelay#777"
	const hostPass = "C11DiagPass#888"
	const devID = "519-402-763"

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var daemonLog syncBuffer
	cmd := exec.CommandContext(ctx, binPath,
		"-vvv",
		"--both",
		"--relay-bind", relayAddr,
		"--relay-token", relayTok,
		"--no-port-tunnels",
		"--max-sessions", "1",
		"--host-bind", hostAddr,
		"--device-id", devID,
		"--password", hostPass,
		"--single-viewer",
		"--no-shell",
		"--no-lan",
		"--status-interval", "0",
	)
	cmd.Env = append(os.Environ(), "DISPLAY=", "WAYLAND_DISPLAY=")
	cmd.Stdout = &daemonLog
	cmd.Stderr = &daemonLog
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mydeskd -vvv: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		c1, e1 := net.DialTimeout("tcp", relayAddr, 150*time.Millisecond)
		if e1 == nil {
			_ = c1.Close()
		}
		c2, e2 := net.DialTimeout("tcp", hostAddr, 150*time.Millisecond)
		if e2 == nil {
			_ = c2.Close()
		}
		if e1 == nil && e2 == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)

	// 1. --no-port-tunnels on C11 Relay -> Go PortTunnelManager MUST receive MRLY-403!
	ptm := NewPortTunnelManager()
	defer ptm.StopAll()
	_, ptErr := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name:        "BlockedTunnel",
		RelayAddr:   relayAddr,
		RelayToken:  relayTok,
		Protocol:    "tcp",
		LocalTarget: hostAddr,
	})
	if ptErr == nil || ExtractStatusCode(ptErr.Error()) != StatusRelayFeatureDisabled {
		t.Fatalf("expected MRLY-403 from C11 --no-port-tunnels, got %v", ptErr)
	}

	// 2. Connect active viewer #1 directly to C11 Host (--single-viewer --no-shell)
	sess1, err := DialClient(ctx, ClientConfig{
		Host:      "127.0.0.1",
		Port:      hostPort,
		Password:  hostPass,
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient #1 to C11 Host: %v\nlog:\n%s", err, daemonLog.String())
	}
	defer sess1.Close()

	// 2a. --no-shell: OpenRemoteShellVT MUST fail fast with explicit policy message (NOT hang until context timeout!)
	shCtx, shCancel := context.WithTimeout(ctx, 2*time.Second)
	shStream, shErr := sess1.OpenRemoteShellVT(shCtx, 80, 24)
	shCancel()
	if shErr == nil && shStream != nil {
		buf := make([]byte, 128)
		_, rErr := shStream.Read(buf)
		_ = shStream.Close()
		shErr = rErr
	}
	if shErr == nil || !strings.Contains(strings.ToLower(shErr.Error()), "disabled") {
		t.Fatalf("expected explicit shell disabled error from C11 --no-shell host, got %v", shErr)
	}

	// 2b. 8 consecutive valid-password attempts while busy MUST ALL return MRDP-409 (HOST_BUSY)
	//     and MUST NEVER trip the 5-attempt MRDP-429 brute-force rate limiter!
	for attempt := 1; attempt <= 8; attempt++ {
		_, busyErr := DialClient(ctx, ClientConfig{
			Host:      "127.0.0.1",
			Port:      hostPort,
			Password:  hostPass,
			Transport: "tcp",
		})
		if busyErr == nil || ExtractStatusCode(busyErr.Error()) != StatusHostBusy {
			t.Fatalf("attempt #%d: expected MRDP-409 (HOST_BUSY) without false MRDP-429 lockout, got %v", attempt, busyErr)
		}
	}

	// 3. Inspect C11 mydeskd -vvv diagnostic output: must contain debug1:, debug2:, [MRDP-409], and ZERO leaked secrets!
	cLogs := daemonLog.String()
	for _, want := range []string{"debug1:", "debug2:", "[MRDP-409]", "<set:len="} {
		if !strings.Contains(cLogs, want) {
			t.Fatalf("expected %q in C11 mydeskd -vvv logs, got:\n%s", want, cLogs)
		}
	}
	// Note: main.c startup banner prints `[mydeskd] password  : ...` once on stdout, so check only debug1..3 lines for redaction!
	for _, ln := range strings.Split(cLogs, "\n") {
		if strings.Contains(ln, "debug1:") || strings.Contains(ln, "debug2:") || strings.Contains(ln, "debug3:") {
			if strings.Contains(ln, hostPass) || strings.Contains(ln, relayTok) {
				t.Fatalf("SECURITY VIOLATION: C11 debug line leaked plaintext credential:\n%s", ln)
			}
		}
	}
}
