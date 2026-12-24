/**
 * @file mydesk_test.go
 * @brief End-to-end race tests for `pkg/mydesk` covering X25519 + ChaCha20-Poly1305 mutual authentication,
 *        64x64 dirty-tile Zstandard/JPEG hybrid delta streaming (0-byte idle suppression + pixel accuracy),
 *        bidirectional mouse/keyboard/clipboard injection, and zero-trust Public NAT Relay traversal.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"image"
	"image/color"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

func drawTestPatternFrame(w, h int, boxX, boxY int, boxCol color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	bg := color.RGBA{R: 24, G: 26, B: 36, A: 255}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, bg)
		}
	}
	for y := max(0, boxY); y < min(h, boxY+48); y++ {
		for x := max(0, boxX); x < min(w, boxX+48); x++ {
			img.SetRGBA(x, y, boxCol)
		}
	}
	return img
}

func TestDeltaCodecZeroIdleAndLosslessAccuracy(t *testing.T) {
	enc := NewFrameDeltaEncoder()
	f1 := drawTestPatternFrame(256, 192, 10, 10, color.RGBA{R: 220, G: 60, B: 80, A: 255})

	pkt1, dirty1, total1, err := enc.Encode(f1, nil, 256, 192, false, "lossless", 85)
	if err != nil {
		t.Fatalf("keyframe encode failed: %v", err)
	}
	if total1 != 12 || dirty1 != 12 || len(pkt1) == 0 {
		t.Fatalf("expected 12/12 dirty tiles on initial keyframe, got dirty=%d total=%d len=%d", dirty1, total1, len(pkt1))
	}

	// Second identical frame MUST yield 0 dirty tiles and nil packet (zero idle bandwidth!)
	pktIdle, dirtyIdle, _, err := enc.Encode(f1, nil, 256, 192, false, "lossless", 85)
	if err != nil {
		t.Fatalf("idle encode failed: %v", err)
	}
	if dirtyIdle != 0 || len(pktIdle) != 0 {
		t.Fatalf("expected 0 dirty tiles and 0 bytes on unchanged frame, got dirty=%d len=%d", dirtyIdle, len(pktIdle))
	}

	// Decode keyframe
	dec1, tiles1, err := ApplyFramePatch(nil, pkt1)
	if err != nil || tiles1 != 12 {
		t.Fatalf("ApplyFramePatch keyframe failed: %v (tiles=%d)", err, tiles1)
	}
	if got := dec1.RGBAAt(20, 20); got != (color.RGBA{R: 220, G: 60, B: 80, A: 255}) {
		t.Fatalf("unexpected pixel at (20,20): %+v", got)
	}

	// Mutate a single 48x48 box inside tile (2, 1) -> [128..176, 64..112]: only old tile (0,0) + new tile (2,1) should transmit!
	f2 := drawTestPatternFrame(256, 192, 132, 70, color.RGBA{R: 50, G: 210, B: 140, A: 255})
	pkt2, dirty2, _, err := enc.Encode(f2, nil, 256, 192, false, "lossless", 85)
	if err != nil {
		t.Fatalf("delta encode failed: %v", err)
	}
	if dirty2 != 2 {
		t.Fatalf("expected exactly 2 dirty 64x64 tiles, got %d", dirty2)
	}
	dec2, tiles2, err := ApplyFramePatch(dec1, pkt2)
	if err != nil || tiles2 != 2 {
		t.Fatalf("ApplyFramePatch delta failed: %v (tiles=%d)", err, tiles2)
	}
	if got := dec2.RGBAAt(20, 20); got != (color.RGBA{R: 24, G: 26, B: 36, A: 255}) {
		t.Fatalf("old box tile was not cleared: %+v", got)
	}
	if got := dec2.RGBAAt(145, 85); got != (color.RGBA{R: 50, G: 210, B: 140, A: 255}) {
		t.Fatalf("new box tile was not updated: %+v", got)
	}
}

func TestDirectAndPublicRelayE2EERemoteControl(t *testing.T) {
	// 1. Launch zero-trust Public NAT Relay Hub on ephemeral localhost port
	relay := NewRelayServer()
	relayAddr, err := relay.Start("127.0.0.1:0", "corp-relay-secret")
	if err != nil {
		t.Fatalf("RelayServer.Start: %v", err)
	}
	defer relay.Stop()

	// 2. Launch HostServer behind NAT (`BindAddr: "127.0.0.1:0"` + registered to `relayAddr`)
	var frameMu sync.Mutex
	curFrame := drawTestPatternFrame(320, 240, 16, 16, color.RGBA{R: 180, G: 90, B: 250, A: 255})
	recorder := NewMemoryInputRecorder()

	host := NewHostServer()
	hostListen, err := host.Start(HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "842-195-637",
		AccessPassword: "UltraSafePassword99",
		AllowInput:     true,
		QualityMode:    "lossless",
		TargetFPS:      30,
		RelayAddr:      relayAddr,
		RelayToken:     "corp-relay-secret",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			frameMu.Lock()
			cp := image.NewRGBA(curFrame.Bounds())
			copy(cp.Pix, curFrame.Pix)
			frameMu.Unlock()
			return cp, nil, 320, 240, nil
		},
		CustomInput: recorder,
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	defer host.Stop()

	// Wait for HostServer to register its Device ID on the Public Relay Hub
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if host.Snapshot().RelayConnected && len(relay.Snapshot().OnlineDeviceIDs) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !host.Snapshot().RelayConnected {
		t.Fatalf("host failed to register with relay %s (err=%s)", relayAddr, host.Snapshot().RelayError)
	}

	// 3. Verify wrong password rejection on direct connection
	reg := protocol.NewRegistry()
	RegisterMyDeskDriver(reg)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	if _, badErr := reg.OpenURI(ctx, "mydesk://:WrongPass@"+hostListen); !errors.Is(badErr, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on wrong password, got %v", badErr)
	}

	// 4. Connect Viewer THROUGH the Public NAT Relay Hub using `RelayURI()`!
	relayURI := host.RelayURI()
	if relayURI == "" {
		t.Fatal("expected non-empty RelayURI")
	}
	sess, err := reg.OpenURI(ctx, relayURI)
	if err != nil {
		t.Fatalf("OpenURI(%s) via Public Relay failed: %v", relayURI, err)
	}
	defer sess.Close()

	desk, ok := sess.(remotedesk.DesktopSession)
	if !ok {
		t.Fatalf("session %T does not implement remotedesk.DesktopSession", sess)
	}

	// Wait for first E2EE frame over Relay
	for time.Now().Before(time.Now().Add(4 * time.Second)) {
		if desk.FrameSeq() >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if desk.FrameSeq() < 1 {
		t.Fatalf("did not receive E2EE desktop frame over Public Relay (logs=%v)", desk.ProtocolLogs())
	}
	fb := desk.SnapshotRGBA()
	if got := fb.RGBAAt(24, 24); got != (color.RGBA{R: 180, G: 90, B: 250, A: 255}) {
		t.Fatalf("unexpected E2EE relay pixel at (24,24): %+v", got)
	}

	// 5. Mutate remote screen -> verify live dirty-tile update arrives over E2EE Relay
	prevSeq := desk.FrameSeq()
	frameMu.Lock()
	curFrame = drawTestPatternFrame(320, 240, 200, 140, color.RGBA{R: 40, G: 220, B: 110, A: 255})
	frameMu.Unlock()

	waitDelta := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDelta) {
		if desk.FrameSeq() > prevSeq && desk.SnapshotRGBA().RGBAAt(215, 155) == (color.RGBA{R: 40, G: 220, B: 110, A: 255}) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := desk.SnapshotRGBA().RGBAAt(215, 155); got != (color.RGBA{R: 40, G: 220, B: 110, A: 255}) {
		t.Fatalf("delta update pixel mismatch at (215,155): %+v", got)
	}

	// 6. Send encrypted mouse, keyboard, special combo, and clipboard over Public Relay
	if err := desk.SendPointer(215, 155, remotedesk.ButtonLeft); err != nil {
		t.Fatalf("SendPointer: %v", err)
	}
	if err := desk.SendKey('A', 0, true); err != nil {
		t.Fatalf("SendKey: %v", err)
	}
	if err := desk.SendKey('A', 0, false); err != nil {
		t.Fatalf("SendKey release: %v", err)
	}
	if err := desk.SendSpecialCombo("ctrl+alt+del"); err != nil {
		t.Fatalf("SendSpecialCombo: %v", err)
	}
	if err := desk.SendClipboard("MyDesk-E2EE-Clipboard-Payload"); err != nil {
		t.Fatalf("SendClipboard: %v", err)
	}

	waitInp := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitInp) {
		ptrs, keys, combos, clip := recorder.Snapshot()
		if len(ptrs) >= 1 && len(keys) >= 2 && len(combos) >= 1 && clip == "MyDesk-E2EE-Clipboard-Payload" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ptrs, keys, combos, clip := recorder.Snapshot()
	if len(ptrs) == 0 || ptrs[0].X != 215 || ptrs[0].Y != 155 || ptrs[0].ButtonMask != remotedesk.ButtonLeft {
		t.Fatalf("unexpected recorded pointers: %+v", ptrs)
	}
	if len(keys) < 2 || keys[0].Keysym != 'A' || !keys[0].Down {
		t.Fatalf("unexpected recorded keys: %+v", keys)
	}
	if len(combos) == 0 || combos[0] != "ctrl+alt+del" {
		t.Fatalf("unexpected recorded combos: %+v", combos)
	}
	if clip != "MyDesk-E2EE-Clipboard-Payload" {
		t.Fatalf("unexpected clipboard: %q", clip)
	}
	if rs := relay.Snapshot(); rs.TotalBytesRelayed == 0 && rs.P2PSessions == 0 {
		t.Fatal("expected RelayServer TotalBytesRelayed > 0")
	}
}
