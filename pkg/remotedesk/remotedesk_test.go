/**
 * @file remotedesk_test.go
 * @brief Unit & integration tests for VNC RFB 3.8 Client/Server (with DES auth) and RDP X.224/MCS Bitmap & Input.
 * @ingroup remotedesk
 */
package remotedesk_test

import (
	"context"
	"image"
	"image/color"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"myterm/pkg/remotedesk"
)

func TestVNCServerAndClientDESAuthFramebufferAndInput(t *testing.T) {
	srcImg := image.NewRGBA(image.Rect(0, 0, 320, 200))
	for y := 0; y < 200; y++ {
		for x := 0; x < 320; x++ {
			srcImg.SetRGBA(x, y, color.RGBA{R: 40, G: 180, B: 230, A: 255})
		}
	}

	var (
		evMu   sync.Mutex
		events []remotedesk.VNCServerEvent
	)
	srv := remotedesk.NewEmbeddedVNCServer()
	addr, err := srv.Start(remotedesk.VNCServerConfig{
		BindAddr:    "127.0.0.1:0",
		DesktopName: "FPGA-Lab-Desktop",
		Password:    "VncSecret",
		FrameSource: func() *image.RGBA { return srcImg },
		OnEvent: func(ev remotedesk.VNCServerEvent) {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("EmbeddedVNCServer.Start failed: %v", err)
	}
	defer srv.Stop()

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong VNC password MUST fail DES authentication
	if _, err := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
		Host: host, Port: port, Password: "WrongPassword",
	}); err == nil {
		t.Fatal("expected VNC DES auth failure with wrong password")
	}

	// Valid VNC password succeeds and streams exact RGBA pixels!
	cli, err := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
		SessionID: "vnc-1",
		URI:       "vnc://" + addr,
		Host:      host,
		Port:      port,
		Password:  "VncSecret",
		Shared:    true,
	})
	if err != nil {
		t.Fatalf("DialVNC failed: %v", err)
	}
	defer cli.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.FrameSeq() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cli.FrameSeq() == 0 {
		t.Fatal("expected VNC FrameSeq() > 0 after initial FramebufferUpdate")
	}
	snap := cli.SnapshotRGBA()
	px := snap.RGBAAt(100, 80)
	if px.R != 40 || px.G != 180 || px.B != 230 {
		t.Fatalf("expected VNC pixel (40,180,230), got %+v", px)
	}

	// Send pointer click & keyboard press -> verify VNC server received both!
	_ = cli.SendPointer(120, 95, remotedesk.ButtonLeft)
	_ = cli.SendKey('a', 0, true)
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		n := len(events)
		evMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	evMu.Lock()
	defer evMu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected >= 2 VNC input events on server, got %+v", events)
	}
}

func TestRDPSessionX224MCSBitmapAndInput(t *testing.T) {
	rdpFrame := image.NewRGBA(image.Rect(0, 0, 320, 180))
	for y := 0; y < 180; y++ {
		for x := 0; x < 320; x++ {
			rdpFrame.SetRGBA(x, y, color.RGBA{R: 16, G: 185, B: 129, A: 255})
		}
	}

	var (
		inMu      sync.Mutex
		inputCnt  int
	)
	ln, err := remotedesk.StartEmbeddedRDPTestServer("127.0.0.1:0", rdpFrame, func(_, _, _, _ uint16) {
		inMu.Lock()
		inputCnt++
		inMu.Unlock()
	})
	if err != nil {
		t.Fatalf("StartEmbeddedRDPTestServer failed: %v", err)
	}
	defer ln.Close()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := remotedesk.DialRDP(ctx, remotedesk.RDPConfig{
		SessionID: "rdp-1",
		URI:       "rdp://" + ln.Addr().String(),
		Host:      host,
		Port:      port,
		Domain:    "WORKGROUP",
		User:      "Administrator",
		Password:  "WinServer#2026",
		Width:     320,
		Height:    180,
	})
	if err != nil {
		t.Fatalf("DialRDP failed: %v", err)
	}
	defer sess.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() > 0 && sess.SnapshotRGBA().RGBAAt(160, 90).G == 185 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	gotPx := sess.SnapshotRGBA().RGBAAt(160, 90)
	if gotPx.R != 16 || gotPx.G != 185 || gotPx.B != 129 {
		t.Fatalf("expected RDP decoded bitmap pixel (16,185,129), got %+v", gotPx)
	}

	_ = sess.SendPointer(80, 60, remotedesk.ButtonLeft)
	_ = sess.SendSpecialCombo("ctrl-alt-del")
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		inMu.Lock()
		c := inputCnt
		inMu.Unlock()
		if c >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	inMu.Lock()
	defer inMu.Unlock()
	if inputCnt < 3 {
		t.Fatalf("expected >= 3 RDP input PDUs on server, got %d", inputCnt)
	}
}
