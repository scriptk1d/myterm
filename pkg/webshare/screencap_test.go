/**
 * @file screencap_test.go
 * @brief Live tests for Zero-CGO Host OS Computer Screen Capture (`HostScreenCapturer` + `x11DesktopGrabber`),
 *        `xrandr` multi-monitor geometry parsing, and live Web Screen Share pause/resume streaming.
 */
package webshare

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"os/exec"
	"testing"
	"time"
)

func TestParseXrandrMultiMonitors(t *testing.T) {
	sample := `Screen 0: minimum 320 x 200, current 4480 x 1440, maximum 16384 x 16384
eDP-1 connected primary 1920x1080+0+360 (normal left inverted right x axis y axis) 309mm x 174mm
   1920x1080     60.02*+
DP-1 connected 2560x1440+1920+0 (normal left inverted right x axis y axis) 597mm x 336mm
   2560x1440     144.00*+
HDMI-1 disconnected (normal left inverted right x axis y axis)`

	mons := ParseXrandrMonitors(sample)
	if len(mons) != 2 {
		t.Fatalf("expected 2 connected monitors, got %d: %+v", len(mons), mons)
	}
	if mons[0].Name != "eDP-1" || !mons[0].Primary || mons[0].Bounds.Dx() != 1920 || mons[0].Bounds.Dy() != 1080 {
		t.Fatalf("unexpected primary monitor 0: %+v", mons[0])
	}
	if mons[1].Name != "DP-1" || mons[1].Primary || mons[1].Bounds.Min.X != 1920 || mons[1].Bounds.Dx() != 2560 {
		t.Fatalf("unexpected secondary monitor 1: %+v", mons[1])
	}
}

// paintX11RootWindowTestPattern draws a distinctive colored desktop bar directly onto the X11 Root Window
// using pure-Go X11 wire requests (`CreateGC` + `PolyFillRectangle`) so we can verify real OS desktop capture!
func paintX11RootWindowTestPattern(displaySpec string) error {
	host, dispNum, _, err := parseX11DisplaySpec(displaySpec)
	if err != nil {
		return err
	}
	var conn net.Conn
	if host == "" {
		conn, err = net.DialTimeout("unix", fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum), time.Second)
	}
	if conn == nil {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", 6000+dispNum), time.Second)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	var setup [12]byte
	setup[0] = 'l'
	binary.LittleEndian.PutUint16(setup[2:4], 11)
	if _, err := conn.Write(setup[:]); err != nil {
		return err
	}
	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 1 {
		return fmt.Errorf("x11 setup status=%d err=%v", hdr[0], err)
	}
	body := make([]byte, int(binary.LittleEndian.Uint16(hdr[6:8]))*4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	resBase := binary.LittleEndian.Uint32(body[4:8])
	vLen := int(binary.LittleEndian.Uint16(body[16:18]))
	nFmt := int(body[21])
	pos := 32 + vLen + pad4(vLen) + nFmt*8
	rootWin := binary.LittleEndian.Uint32(body[pos : pos+4])

	gcID := resBase | 1
	// CreateGC (opcode 55) with GCForeground (0x00000004) = emerald green 0x10B981
	var createGC [20]byte
	createGC[0] = 55
	binary.LittleEndian.PutUint16(createGC[2:4], 5)
	binary.LittleEndian.PutUint32(createGC[4:8], gcID)
	binary.LittleEndian.PutUint32(createGC[8:12], rootWin)
	binary.LittleEndian.PutUint32(createGC[12:16], 0x00000004) // GCForeground
	binary.LittleEndian.PutUint32(createGC[16:20], 0x0010B981) // RGB(16, 185, 129)
	if _, err := conn.Write(createGC[:]); err != nil {
		return err
	}

	// PolyFillRectangle (opcode 70) filling (40, 40, 320, 180) on Root Window
	var fillRect [20]byte
	fillRect[0] = 70
	binary.LittleEndian.PutUint16(fillRect[2:4], 5)
	binary.LittleEndian.PutUint32(fillRect[4:8], rootWin)
	binary.LittleEndian.PutUint32(fillRect[8:12], gcID)
	binary.LittleEndian.PutUint16(fillRect[12:14], 40)
	binary.LittleEndian.PutUint16(fillRect[14:16], 40)
	binary.LittleEndian.PutUint16(fillRect[16:18], 320)
	binary.LittleEndian.PutUint16(fillRect[18:20], 180)
	if _, err := conn.Write(fillRect[:]); err != nil {
		return err
	}

	// Sync via GetInputFocus (opcode 43) so X server flushes drawing before conn closes!
	var syncReq [4]byte
	syncReq[0] = 43
	binary.LittleEndian.PutUint16(syncReq[2:4], 1)
	_, _ = conn.Write(syncReq[:])
	var syncRep [32]byte
	_, _ = io.ReadFull(conn, syncRep[:])
	return nil
}

func TestLiveX11HostComputerScreenCaptureAndWebStreamPauseResume(t *testing.T) {
	xtigerPath, err := exec.LookPath("Xtigervnc")
	if err != nil {
		t.Skip("Xtigervnc not installed; skipping live X11 physical desktop capture test")
	}

	const disp = ":97"
	xCmd := exec.Command(xtigerPath, disp, "-geometry", "640x360", "-depth", "24", "-SecurityTypes", "None", "-rfbport", "-1", "-nolisten", "tcp")
	if err := xCmd.Start(); err != nil {
		t.Skipf("could not start Xtigervnc: %v", err)
	}
	defer func() {
		if xCmd.Process != nil {
			_ = xCmd.Process.Kill()
			_ = xCmd.Wait()
		}
	}()

	// Wait for /tmp/.X11-unix/X97 socket readiness and paint desktop window rectangle
	var readyErr error
	for i := 0; i < 40; i++ {
		if pErr := paintX11RootWindowTestPattern(disp); pErr == nil {
			readyErr = nil
			break
		} else {
			readyErr = pErr
		}
		time.Sleep(50 * time.Millisecond)
	}
	if readyErr != nil {
		t.Fatalf("X11 desktop test server %s did not become ready: %v", disp, readyErr)
	}

	capturer := NewHostScreenCapturer()
	defer capturer.Close()
	capturer.SetX11Display(disp)

	_, rgba, w, h, label, err := capturer.Capture("screen:primary", 82)
	if err != nil || rgba == nil {
		t.Fatalf("HostScreenCapturer.Capture(screen:primary) failed: err=%v rgba=%v", err, rgba)
	}
	if w != 640 || h != 360 {
		t.Fatalf("expected 640x360 host computer desktop frame, got %dx%d (%s)", w, h, label)
	}
	px := rgba.RGBAAt(120, 100)
	if px.R != 0x10 || px.G != 0xB9 || px.B != 0x81 {
		t.Fatalf("expected painted X11 desktop emerald pixel RGB(16,185,129) at (120,100), got %+v", px)
	}

	// Stream the captured Host OS Computer Screen via webshare.Streamer and test Pause / Resume!
	streamer := NewStreamer()
	defer streamer.Stop()

	shareURL, err := streamer.Start(Config{
		BindAddr:    "127.0.0.1:0",
		FPS:         15,
		JPEGQuality: 85,
		Title:       "电脑屏幕实时共享",
		RawProvider: func(q int) ([]byte, *image.RGBA, int, int, string, error) {
			return capturer.Capture("screen:primary", q)
		},
	})
	if err != nil {
		t.Fatalf("streamer.Start failed: %v", err)
	}

	resp, err := http.Get(shareURL + "/frame.jpg")
	if err != nil {
		t.Fatalf("GET /frame.jpg failed: %v", err)
	}
	jpgRaw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	decoded, err := jpeg.Decode(bytes.NewReader(jpgRaw))
	if err != nil {
		t.Fatalf("failed to decode streamed desktop JPEG: %v", err)
	}
	if decoded.Bounds().Dx() != 640 || decoded.Bounds().Dy() != 360 {
		t.Fatalf("unexpected streamed desktop JPEG bounds: %v", decoded.Bounds())
	}

	// Test live Pause / Resume
	streamer.SetPaused(true)
	if !streamer.IsPaused() {
		t.Fatal("expected streamer.IsPaused() == true")
	}
	stResp, err := http.Get(shareURL + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	var stMap map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&stMap)
	_ = stResp.Body.Close()
	if pausedVal, _ := stMap["paused"].(bool); !pausedVal {
		t.Fatalf("expected /stats paused=true, got %+v", stMap)
	}
	streamer.SetPaused(false)
	if streamer.IsPaused() {
		t.Fatal("expected streamer.IsPaused() == false after resume")
	}
}
