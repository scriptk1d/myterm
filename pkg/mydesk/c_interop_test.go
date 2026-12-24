/**
 * @file c_interop_test.go
 * @brief Cross-language end-to-end wire interoperability test verifying that Go `myterm`
 *        (`ClientSession`, `DiscoverSTUNReflexiveEndpoint`, `PortTunnelManager`, `HostServer`,
 *        `VFSSession`, and `OpenRemoteShellVT`) interoperates seamlessly with the standalone
 *        zero-dependency C11 `mydeskd` daemon (`mydesk-c`) in both `--relay` (`MRLY v1`)
 *        and `--host` / `--both` (`MRDP v1`) modes.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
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
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestC11MydeskdCrossLanguageInterop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX gcc C11 interop harness runs on Linux/macOS CI hosts")
	}
	ccPath, err := exec.LookPath("clang")
	if err != nil {
		ccPath, err = exec.LookPath("gcc")
		if err != nil {
			t.Skip("neither clang nor gcc installed on test host")
		}
	}

	cRoot, err := filepath.Abs(filepath.Join("..", "..", "mydesk-c"))
	if err != nil {
		t.Fatalf("resolve mydesk-c path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cRoot, "src", "main.c")); err != nil {
		t.Fatalf("mydesk-c source tree missing at %s: %v", cRoot, err)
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
	compileArgs := append([]string{
		"-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
		"-I" + filepath.Join(cRoot, "include"),
	}, cSrcs...)
	compileArgs = append(compileArgs, "-o", binPath, "-pthread")

	buildCmd := exec.Command(ccPath, compileArgs...)
	if out, cErr := buildCmd.CombinedOutput(); cErr != nil {
		t.Fatalf("gcc build mydeskd failed: %v\n%s", cErr, string(out))
	}

	relayPort := reserveFreeLoopbackPort(t)
	hostPort := reserveFreeLoopbackPort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	hostAddr := fmt.Sprintf("127.0.0.1:%d", hostPort)
	sharedDir := t.TempDir()
	relayTok := "c11-relay-tok-2026"
	hostPass := "C11Host#2026!"
	cDeviceID := "804-612-937"

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var daemonLog syncBuffer
	daemonCmd := exec.CommandContext(ctx, binPath,
		"--both",
		"--relay-bind", relayAddr,
		"--relay-token", relayTok,
		"--host-bind", hostAddr,
		"--device-id", cDeviceID,
		"--password", hostPass,
		"--shared-root", sharedDir,
		"--fps", "15",
		"--quality", "balanced",
		"--no-lan",
		"--status-interval", "0",
	)
	// Force deterministic headless backend in automated tests when DISPLAY points to a multi-4K compositor.
	daemonCmd.Env = append(os.Environ(), "DISPLAY=", "WAYLAND_DISPLAY=")
	daemonCmd.Stdout = &daemonLog
	daemonCmd.Stderr = &daemonLog
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start C11 mydeskd: %v", err)
	}
	defer func() {
		_ = daemonCmd.Process.Kill()
		_ = daemonCmd.Wait()
	}()

	// Wait until C11 Relay TCP port and C11 Host direct TCP port are accepting connections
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
	// Give C11 Host 150ms to finish outbound MRLY registration with C11 Relay
	time.Sleep(150 * time.Millisecond)

	// 1. Verify Go UDP STUN client <-> C11 Relay single-port UDP STUN responder
	localUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp4: %v", err)
	}
	defer localUDP.Close()
	reflexive, err := DiscoverSTUNReflexiveEndpoint(ctx, localUDP, relayAddr)
	if err != nil {
		t.Fatalf("DiscoverSTUNReflexiveEndpoint against C11 Relay failed: %v\ndaemon log:\n%s", err, daemonLog.String())
	}
	if !strings.HasPrefix(reflexive, "127.0.0.1:") {
		t.Fatalf("unexpected STUN reflexive endpoint %q", reflexive)
	}

	// 1b. Verify Go ProbeRelayServer (MRLY v1 role 0x08 authenticated device discovery) <-> C11 Relay Hub
	_, badProbeErr := ProbeRelayServer(ctx, relayAddr, "wrong-token", cDeviceID)
	if ExtractStatusCode(badProbeErr.Error()) != StatusRelayUnauthorized {
		t.Fatalf("expected StatusRelayUnauthorized on wrong token against C11 Relay role 0x08, got %v", badProbeErr)
	}
	probeRes, err := ProbeRelayServer(ctx, relayAddr, relayTok, cDeviceID)
	if err != nil {
		t.Fatalf("ProbeRelayServer against C11 Relay failed: %v\ndaemon log:\n%s", err, daemonLog.String())
	}
	if !probeRes.AuthOK || !probeRes.UDPAvailable || !probeRes.TargetOnline || probeRes.OnlineCount != 1 || len(probeRes.OnlineDevices) != 1 || probeRes.OnlineDevices[0] != cDeviceID {
		t.Fatalf("unexpected ProbeRelayServer result from C11 Relay: %+v", probeRes)
	}
	offlineRes, err := ProbeRelayServer(ctx, relayAddr, relayTok, "999-888-777")
	if err != nil || offlineRes.TargetOnline {
		t.Fatalf("expected TargetOnline=false for unregistered device on C11 Relay, got res=%+v err=%v", offlineRes, err)
	}

	// 2. Verify Go PortTunnelManager (Public Raw TCP & UDP Port Penetration) <-> C11 Relay Hub
	localEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local TCP echo listen: %v", err)
	}
	defer localEchoLn.Close()
	go func() {
		for {
			c, aErr := localEchoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ptm := NewPortTunnelManager()
	defer ptm.StopAll()

	tcpSnap, err := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name:        "C11-Relay-TCP-Echo",
		RelayAddr:   relayAddr,
		RelayToken:  relayTok,
		Protocol:    "tcp",
		LocalTarget: localEchoLn.Addr().String(),
		RemotePort:  0,
	})
	if err != nil {
		t.Fatalf("PortTunnelManager TCP StartTunnel against C11 Relay: %v\ndaemon log:\n%s", err, daemonLog.String())
	}
	pubTCPConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpSnap.PublicPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial C11 Relay assigned public TCP port %d: %v", tcpSnap.PublicPort, err)
	}
	wantTCP := []byte("GO-CLIENT-THROUGH-C11-PORT-TUNNEL-TCP")
	if _, err := pubTCPConn.Write(wantTCP); err != nil {
		t.Fatalf("write public TCP port: %v", err)
	}
	gotTCP := make([]byte, len(wantTCP))
	if _, err := io.ReadFull(pubTCPConn, gotTCP); err != nil {
		t.Fatalf("read public TCP port echo: %v", err)
	}
	_ = pubTCPConn.Close()
	if !bytes.Equal(gotTCP, wantTCP) {
		t.Fatalf("TCP port tunnel echo mismatch: got %q want %q", gotTCP, wantTCP)
	}

	// Raw UDP Port Penetration through C11 Relay Hub
	localUDPEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local UDP echo listen: %v", err)
	}
	defer localUDPEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rErr := localUDPEcho.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = localUDPEcho.WriteTo(append([]byte("ACK:"), buf[:n]...), addr)
		}
	}()

	udpSnap, err := ptm.StartTunnel(ctx, PortTunnelSpec{
		Name:        "C11-Relay-UDP-Echo",
		RelayAddr:   relayAddr,
		RelayToken:  relayTok,
		Protocol:    "udp",
		LocalTarget: localUDPEcho.LocalAddr().String(),
		RemotePort:  0,
	})
	if err != nil {
		t.Fatalf("PortTunnelManager UDP StartTunnel against C11 Relay: %v", err)
	}
	extUDP, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", udpSnap.PublicPort))
	if err != nil {
		t.Fatalf("dial public UDP port: %v", err)
	}
	defer extUDP.Close()
	_ = extUDP.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := extUDP.Write([]byte("AFDX-FRAME-77")); err != nil {
		t.Fatalf("write public UDP port: %v", err)
	}
	udpBuf := make([]byte, 128)
	un, err := extUDP.Read(udpBuf)
	if err != nil {
		t.Fatalf("read public UDP port reply: %v", err)
	}
	if string(udpBuf[:un]) != "ACK:AFDX-FRAME-77" {
		t.Fatalf("UDP port tunnel reply mismatch: got %q", string(udpBuf[:un]))
	}

	// 3. Verify Go Viewer -> C11 Relay Hub -> C11 Controlled Host Agent (wrong password rejected with MRDP-401)
	_, badErr := DialClient(ctx, ClientConfig{
		DeviceID:   cDeviceID,
		RelayAddr:  relayAddr,
		RelayToken: relayTok,
		Password:   "WrongPassword!",
	})
	if !errors.Is(badErr, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed from C11 Host for wrong password, got %v", badErr)
	}

	// 4. Verify Go Viewer -> C11 Relay Hub -> C11 Controlled Host Agent full E2EE desktop, VFS, and PTY session!
	sess, err := DialClient(ctx, ClientConfig{
		DeviceID:    cDeviceID,
		RelayAddr:   relayAddr,
		RelayToken:  relayTok,
		Password:    hostPass,
		QualityMode: "balanced",
		MaxFPS:      15,
	})
	if err != nil {
		t.Fatalf("Go DialClient -> C11 Relay -> C11 Host failed: %v\ndaemon log:\n%s", err, daemonLog.String())
	}
	defer sess.Close()

	if !sess.AllowInput() || !sess.AllowFiles() || !sess.AllowShell() {
		t.Fatalf("expected full permissions from C11 Host, got input=%v files=%v shell=%v",
			sess.AllowInput(), sess.AllowFiles(), sess.AllowShell())
	}

	// Wait for Go Viewer to decode live RGBA video frame from C11 Host (JPEG 4:2:0 + Zstd RFC 8878)
	var frame *image.RGBA
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() >= 1 {
			frame = sess.SnapshotRGBA()
			if frame != nil && frame.Bounds().Dx() > 0 && frame.Bounds().Dy() > 0 {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if frame == nil {
		t.Fatalf("timed out waiting for decoded RGBA frame from C11 Host (seq=%d)\ndaemon log:\n%s",
			sess.FrameSeq(), daemonLog.String())
	}

	// Switch C11 Host dynamically to "lossless" (RFC 8878 Zstd blocks) and force a keyframe
	prevSeq := sess.FrameSeq()
	if err := sess.UpdateSessionControls("screen:primary", "lossless", 20); err != nil {
		t.Fatalf("UpdateSessionControls lossless: %v", err)
	}
	if err := sess.RequestKeyframe(); err != nil {
		t.Fatalf("RequestKeyframe: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && sess.FrameSeq() <= prevSeq {
		time.Sleep(25 * time.Millisecond)
	}
	if sess.FrameSeq() <= prevSeq {
		t.Fatalf("expected lossless keyframe after RequestKeyframe (seq remained %d)", prevSeq)
	}

	// Input & clipboard calls
	if err := sess.SendPointer(120, 80, 1); err != nil {
		t.Fatalf("SendPointer: %v", err)
	}
	if err := sess.SendKey('a', 30, true); err != nil {
		t.Fatalf("SendKey down: %v", err)
	}
	if err := sess.SendKey('a', 30, false); err != nil {
		t.Fatalf("SendKey up: %v", err)
	}
	if err := sess.SendClipboard("clipboard-from-go-to-c11"); err != nil {
		t.Fatalf("SendClipboard: %v", err)
	}

	// Multiplexed E2EE VFS operations against C11 Host (--shared-root confined)
	pwd, err := sess.Pwd(ctx)
	if err != nil {
		t.Fatalf("VFS Pwd against C11 Host: %v", err)
	}
	if pwd != "/" {
		t.Fatalf("expected sandboxed VFS Pwd '/', got %q", pwd)
	}
	if err := sess.MkdirAll(ctx, "/embedded/logs", 0o755); err != nil {
		t.Fatalf("VFS MkdirAll: %v", err)
	}
	payloadBytes := []byte("C11 Controlled Host VFS payload verified end-to-end from Go myterm!\n")
	wr, err := sess.OpenWriter(ctx, "/embedded/logs/telemetry.txt", protocol.WriteOptions{Perm: 0o644, Overwrite: true})
	if err != nil {
		t.Fatalf("VFS OpenWriter: %v", err)
	}
	if _, err := wr.Write(payloadBytes); err != nil {
		t.Fatalf("VFS Write: %v", err)
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("VFS Writer Close: %v", err)
	}

	entries, err := sess.ReadDir(ctx, "/embedded/logs")
	if err != nil {
		t.Fatalf("VFS ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "telemetry.txt" || entries[0].Size != int64(len(payloadBytes)) {
		t.Fatalf("unexpected VFS ReadDir entries from C11 Host: %+v", entries)
	}

	st, err := sess.Stat(ctx, "/embedded/logs/telemetry.txt")
	if err != nil {
		t.Fatalf("VFS Stat: %v", err)
	}
	if st.Size != int64(len(payloadBytes)) || st.IsDir {
		t.Fatalf("unexpected VFS Stat entry from C11 Host: %+v", st)
	}

	rd, err := sess.OpenReader(ctx, "/embedded/logs/telemetry.txt", 0)
	if err != nil {
		t.Fatalf("VFS OpenReader: %v", err)
	}
	readBack, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil {
		t.Fatalf("VFS ReadAll: %v", err)
	}
	if !bytes.Equal(readBack, payloadBytes) {
		t.Fatalf("VFS readBack mismatch: got %q want %q", readBack, payloadBytes)
	}

	// Path traversal escape attempt MUST be rejected by C11 Host
	if _, escErr := sess.Stat(ctx, "/../../etc/passwd"); escErr == nil {
		t.Fatal("expected C11 Host --shared-root confinement to reject path traversal")
	}

	// Multiplexed E2EE one-shot command execution against C11 Host
	execOut, err := sess.ExecRemoteCommand(ctx, "echo C11_EXEC_BRIDGE_OK")
	if err != nil {
		t.Fatalf("ExecRemoteCommand against C11 Host: %v", err)
	}
	if !strings.Contains(execOut, "C11_EXEC_BRIDGE_OK") {
		t.Fatalf("unexpected ExecRemoteCommand output: %q", execOut)
	}

	// Multiplexed E2EE interactive PTY shell against C11 Host
	ptySess, err := sess.OpenRemoteShellVT(ctx, 100, 30)
	if err != nil {
		t.Fatalf("OpenRemoteShellVT against C11 Host: %v", err)
	}
	defer ptySess.Close()

	if _, err := ptySess.Write([]byte("echo C11_PTY_STREAM_READY\n")); err != nil {
		t.Fatalf("PTY Write: %v", err)
	}
	var ptyOut bytes.Buffer
	ptyDone := make(chan struct{})
	go func() {
		defer close(ptyDone)
		buf := make([]byte, 1024)
		for {
			n, rErr := ptySess.Read(buf)
			if n > 0 {
				ptyOut.Write(buf[:n])
				if strings.Contains(ptyOut.String(), "C11_PTY_STREAM_READY") {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	select {
	case <-ptyDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for interactive PTY echo from C11 Host; got %q", ptyOut.String())
	}
	if !strings.Contains(ptyOut.String(), "C11_PTY_STREAM_READY") {
		t.Fatalf("PTY output missing token: %q", ptyOut.String())
	}

	// 5. Verify Go HostServer <-> C11 Relay Hub <-> Go Viewer (UDP P2P hole-punch rendezvous via C11 Relay!)
	goHost := NewHostServer()
	defer goHost.Stop()
	_, err = goHost.Start(HostConfig{
		BindAddr:       "relay-only",
		DeviceID:       "712-309-481",
		AccessPassword: "GoHostViaC11Relay!",
		AllowInput:     true,
		RelayAddr:      relayAddr,
		RelayToken:     relayTok,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 160, 120))
			img.SetRGBA(8, 8, color.RGBA{R: 20, G: 200, B: 120, A: 255})
			return img, nil, 160, 120, nil
		},
	})
	if err != nil {
		t.Fatalf("Go HostServer.Start on C11 Relay: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !goHost.Snapshot().RelayConnected {
		time.Sleep(20 * time.Millisecond)
	}
	if !goHost.Snapshot().RelayConnected {
		t.Fatalf("Go HostServer failed to register on C11 Relay Hub")
	}

	goViewer, err := DialClient(ctx, ClientConfig{
		DeviceID:   "712-309-481",
		RelayAddr:  relayAddr,
		RelayToken: relayTok,
		Password:   "GoHostViaC11Relay!",
	})
	if err != nil {
		t.Fatalf("Go Viewer -> C11 Relay -> Go HostServer failed: %v", err)
	}
	defer goViewer.Close()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && goViewer.FrameSeq() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if goViewer.FrameSeq() < 1 {
		t.Fatalf("expected Go Viewer to receive frame from Go HostServer through C11 Relay Hub")
	}
}
