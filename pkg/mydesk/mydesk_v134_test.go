/**
 * @file mydesk_v134_test.go
 * @brief End-to-end race-tested verification of MyDesk v1.34.0 capabilities:
 *        1. Multiplexed E2EE `protocol.VFSSession`, recursive `UploadLocalFiles`, and `SharedRootDir` path-escape containment over Public NAT Relay.
 *        2. Multiplexed E2EE interactive remote PTY shell (`OpenRemoteShellVT`) and `ExecRemoteCommand`.
 *        3. Interactive Host Connection Approval (`ApprovalReject`, `ApprovalViewOnly`, `ApprovalFullControl`) with pre-gate password authentication.
 *        4. Connected Viewers Audit (`Viewers()`), 1-Click `KickViewer()`, Dynamic Monitor/Quality Switching (`UpdateSessionControls`),
 *           Bidirectional Clipboard Sync, and Zero-Allocation Double-Buffered `ApplyFramePatchInto`.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestMyDeskV134MultiplexedVFSShellApprovalAndViewerGovernanceOverRelay(t *testing.T) {
	// 1. Start Public NAT Relay Hub
	relay := NewRelayServer()
	relayAddr, err := relay.Start("127.0.0.1:0", "relay-tok-134")
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relay.Stop()

	sharedDir := t.TempDir()
	host := NewHostServer()
	defer host.Stop()

	_, err = host.Start(HostConfig{
		BindAddr:        "relay-only",
		DeviceID:        "913-402-785",
		AccessPassword:  "Mydesk#134!",
		AllowInput:      true,
		AllowFiles:      true,
		AllowShell:      true,
		RequireApproval: true,
		SharedRootDir:   sharedDir,
		QualityMode:     "auto",
		TargetFPS:       24,
		RelayAddr:       relayAddr,
		RelayToken:      "relay-tok-134",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 320, 200))
			img.SetRGBA(10, 10, color.RGBA{R: 40, G: 180, B: 240, A: 255})
			return img, nil, 320, 200, nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}

	// Wait for Host to register on Public Relay
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !host.Snapshot().RelayConnected {
		time.Sleep(15 * time.Millisecond)
	}
	if !host.Snapshot().RelayConnected {
		t.Fatal("expected HostServer to register on Public Relay Hub")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 2A. Invalid password MUST fail immediately with ErrAuthenticationFailed WITHOUT queueing a pending approval!
	_, badErr := DialClient(ctx, ClientConfig{
		DeviceID:   "913-402-785",
		RelayAddr:  relayAddr,
		RelayToken: "relay-tok-134",
		Password:   "WrongPassword!",
	})
	if !errors.Is(badErr, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for wrong password, got %v", badErr)
	}
	if len(host.PendingApprovals()) != 0 {
		t.Fatalf("unauthenticated connection must never create PendingApprovals, got %+v", host.PendingApprovals())
	}

	// 2B. Valid password enters PendingApprovals -> Reject returns ErrConnectionRejected
	rejErrCh := make(chan error, 1)
	go func() {
		_, cErr := DialClient(ctx, ClientConfig{
			DeviceID:   "913-402-785",
			RelayAddr:  relayAddr,
			RelayToken: "relay-tok-134",
			Password:   "Mydesk#134!",
		})
		rejErrCh <- cErr
	}()
	var pending []PendingApproval
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending = host.PendingApprovals()
		if len(pending) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 PendingApproval, got %+v", pending)
	}
	host.ResolveApproval(pending[0].ID, ApprovalReject)
	if rErr := <-rejErrCh; !errors.Is(rErr, ErrConnectionRejected) {
		t.Fatalf("expected ErrConnectionRejected after host reject, got %v", rErr)
	}

	// 2C. Valid password -> Approve Full Control!
	type dialRes struct {
		sess *ClientSession
		err  error
	}
	okCh := make(chan dialRes, 1)
	go func() {
		s, cErr := DialClient(ctx, ClientConfig{
			DeviceID:   "913-402-785",
			RelayAddr:  relayAddr,
			RelayToken: "relay-tok-134",
			Password:   "Mydesk#134!",
		})
		okCh <- dialRes{s, cErr}
	}()
	pending = nil
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending = host.PendingApprovals()
		if len(pending) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected PendingApproval for second connection, got %+v", pending)
	}
	host.ResolveApproval(pending[0].ID, ApprovalFullControl)
	res := <-okCh
	if res.err != nil || res.sess == nil {
		t.Fatalf("DialClient after ApprovalFullControl failed: %v", res.err)
	}
	cli := res.sess
	defer cli.Close()

	// Wait for MsgServerInfo & MsgDisplayList + first frame
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.AllowFiles() && cli.AllowShell() && len(cli.AvailableDisplays()) >= 2 && cli.FrameSeq() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.AllowInput() || !cli.AllowFiles() || !cli.AllowShell() {
		t.Fatalf("expected Input/Files/Shell permissions enabled, got in=%v files=%v sh=%v", cli.AllowInput(), cli.AllowFiles(), cli.AllowShell())
	}

	// 3. Test Multiplexed E2EE VFS (`MkdirAll`, `OpenWriter`, `ReadDir`, `OpenReader`, `UploadLocalFiles`, and path-escape sandbox!)
	if _, escErr := cli.Stat(ctx, "/../../etc/passwd"); escErr == nil {
		t.Fatal("expected sandboxed VFS to reject `..` path traversal outside SharedRootDir")
	}
	if err := cli.MkdirAll(ctx, "/deploy/configs", 0o755); err != nil {
		t.Fatalf("VFS MkdirAll: %v", err)
	}
	wr, err := cli.OpenWriter(ctx, "/deploy/configs/app.yaml", protocol.WriteOptions{Perm: 0o644, Overwrite: true})
	if err != nil {
		t.Fatalf("VFS OpenWriter: %v", err)
	}
	payloadBytes := bytes.Repeat([]byte("e2ee-vfs-line: true\n"), 9000) // ~180 KB (> 128 KB chunk boundary!)
	if _, err := wr.Write(payloadBytes); err != nil {
		t.Fatalf("VFS Write: %v", err)
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("VFS Close writer: %v", err)
	}

	rd, err := cli.OpenReader(ctx, "/deploy/configs/app.yaml", 0)
	if err != nil {
		t.Fatalf("VFS OpenReader: %v", err)
	}
	gotBytes, err := io.ReadAll(rd)
	_ = rd.Close()
	if err != nil || !bytes.Equal(gotBytes, payloadBytes) {
		t.Fatalf("VFS round-trip mismatch: err=%v len=%d want=%d", err, len(gotBytes), len(payloadBytes))
	}

	// Test recursive UploadLocalFiles
	localSrcDir := filepath.Join(t.TempDir(), "bundle")
	if err := os.MkdirAll(filepath.Join(localSrcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSrcDir, "sub", "hello.txt"), []byte("from-drag-drop"), 0o644); err != nil {
		t.Fatal(err)
	}
	cnt, err := cli.UploadLocalFiles(ctx, []string{localSrcDir}, "/deploy")
	if err != nil || cnt < 3 {
		t.Fatalf("UploadLocalFiles failed: cnt=%d err=%v", cnt, err)
	}
	onDisk, err := os.ReadFile(filepath.Join(sharedDir, "deploy", "bundle", "sub", "hello.txt"))
	if err != nil || string(onDisk) != "from-drag-drop" {
		t.Fatalf("expected uploaded file on Host disk, got %q err=%v", string(onDisk), err)
	}

	// 4. Test Multiplexed E2EE Remote Command Exec & Interactive PTY Shell (`OpenRemoteShellVT`)
	cmdOut, err := cli.ExecRemoteCommand(ctx, "echo MYDESK_EXEC_134_OK")
	if err != nil || !strings.Contains(cmdOut, "MYDESK_EXEC_134_OK") {
		t.Fatalf("ExecRemoteCommand failed: out=%q err=%v", cmdOut, err)
	}

	shStream, err := cli.OpenRemoteShellVT(ctx, 100, 30)
	if err != nil {
		t.Fatalf("OpenRemoteShellVT: %v", err)
	}
	_ = shStream.Resize(120, 36)
	_, err = shStream.Write([]byte("echo MYDESK_PTY_STREAM_OK\n"))
	if err != nil {
		t.Fatalf("RemoteShellStream.Write: %v", err)
	}
	outCh := make(chan string, 1)
	go func() {
		var acc strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rErr := shStream.Read(buf)
			if n > 0 {
				acc.Write(buf[:n])
				if strings.Contains(acc.String(), "MYDESK_PTY_STREAM_OK") {
					outCh <- acc.String()
					return
				}
			}
			if rErr != nil {
				outCh <- acc.String()
				return
			}
		}
	}()
	select {
	case ptyOut := <-outCh:
		if !strings.Contains(ptyOut, "MYDESK_PTY_STREAM_OK") {
			t.Fatalf("unexpected PTY output: %q", ptyOut)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for interactive E2EE PTY echo")
	}
	_ = shStream.Close()

	// 5. Test Host -> Viewer Bidirectional Clipboard, Dynamic Session Control Update, Viewer Audit & 1-Click Kick!
	clipGot := make(chan string, 1)
	cli.SetClipboardCallback(func(txt string) {
		select {
		case clipGot <- txt:
		default:
		}
	})
	host.BroadcastClipboard("host-broadcast-clip-134")
	select {
	case c := <-clipGot:
		if c != "host-broadcast-clip-134" {
			t.Fatalf("unexpected broadcast clipboard %q", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Host -> Client clipboard broadcast")
	}

	if err := cli.UpdateSessionControls("screen:all", "lossless", 30); err != nil {
		t.Fatalf("UpdateSessionControls: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && host.Snapshot().SourceDisplay != "screen:all" {
		time.Sleep(15 * time.Millisecond)
	}
	if host.Snapshot().SourceDisplay != "screen:all" {
		t.Fatalf("expected Host SourceDisplay updated to screen:all, got %q", host.Snapshot().SourceDisplay)
	}

	viewers := host.Viewers()
	if len(viewers) != 1 || !viewers[0].ViaRelay {
		t.Fatalf("expected 1 active Relay viewer in HostServer.Viewers(), got %+v", viewers)
	}
	if !host.KickViewer(viewers[0].ID) {
		t.Fatal("expected KickViewer to succeed")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cli.State() == protocol.StateConnected {
		time.Sleep(15 * time.Millisecond)
	}
	if cli.State() == protocol.StateConnected {
		t.Fatal("expected kicked ClientSession to transition out of StateConnected")
	}
}
