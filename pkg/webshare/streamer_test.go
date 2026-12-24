/**
 * @file streamer_test.go
 * @brief End-to-end HTTP, MJPEG multipart stream, PIN auth, and token rotation tests for `pkg/webshare`.
 */
package webshare

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveWebScreenStreamerMJPEGAndPINAuth(t *testing.T) {
	var tick atomic.Uint32
	s := NewStreamer()
	defer s.Stop()

	shareURL, err := s.Start(Config{
		BindAddr:          "127.0.0.1:0",
		AllowPortFallback: true,
		FPS:               20,
		JPEGQuality:       80,
		Title:             "myterm Demo Machine",
		Provider: func() (*image.RGBA, string, error) {
			n := tick.Add(1)
			img := image.NewRGBA(image.Rect(0, 0, 320, 180))
			c := color.RGBA{R: uint8(40 + (n*30)%200), G: 120, B: 210, A: 255}
			for y := 0; y < 180; y++ {
				for x := 0; x < 320; x++ {
					img.SetRGBA(x, y, c)
				}
			}
			return img, "RDP 172.21.5.228:3389", nil
		},
	})
	if err != nil {
		t.Fatalf("Streamer.Start failed: %v", err)
	}
	if !strings.Contains(shareURL, "/s/") {
		t.Fatalf("unexpected shareURL: %q", shareURL)
	}

	// 1. HTML5 Presentation Viewer page
	resp, err := http.Get(shareURL)
	if err != nil {
		t.Fatalf("GET viewer failed: %v", err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(htmlBytes, []byte("/stream.mjpg")) {
		t.Fatalf("expected 200 HTML5 viewer with /stream.mjpg, got status=%d len=%d", resp.StatusCode, len(htmlBytes))
	}

	// 2. Single JPEG snapshot endpoint
	fResp, err := http.Get(shareURL + "/frame.jpg")
	if err != nil {
		t.Fatalf("GET /frame.jpg failed: %v", err)
	}
	jpgBytes, _ := io.ReadAll(fResp.Body)
	_ = fResp.Body.Close()
	decoded, err := jpeg.Decode(bytes.NewReader(jpgBytes))
	if err != nil || decoded.Bounds().Dx() != 320 || decoded.Bounds().Dy() != 180 {
		t.Fatalf("invalid frame.jpg: err=%v bounds=%v", err, decoded)
	}

	// 3. Live multipart/x-mixed-replace MJPEG stream (verify >= 2 consecutive frames & viewer count!)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, shareURL+"/stream.mjpg", nil)
	mResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /stream.mjpg failed: %v", err)
	}
	if !strings.Contains(mResp.Header.Get("Content-Type"), "multipart/x-mixed-replace") {
		t.Fatalf("unexpected MJPEG Content-Type: %q", mResp.Header.Get("Content-Type"))
	}

	br := bufio.NewReader(mResp.Body)
	framesRead := 0
	for framesRead < 2 {
		line, lErr := br.ReadString('\n')
		if lErr != nil {
			t.Fatalf("failed reading MJPEG boundary header: %v", lErr)
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "--mytermframe") {
			continue
		}
		contentLen := 0
		for {
			hline, hErr := br.ReadString('\n')
			if hErr != nil {
				t.Fatalf("failed reading part headers: %v", hErr)
			}
			trimmed := strings.TrimSpace(hline)
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
				val := strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[1])
				contentLen, _ = strconv.Atoi(val)
			}
		}
		if contentLen <= 0 {
			t.Fatalf("missing Content-Length in MJPEG part")
		}
		part := make([]byte, contentLen)
		if _, rErr := io.ReadFull(br, part); rErr != nil {
			t.Fatalf("failed reading MJPEG frame bytes: %v", rErr)
		}
		if _, dErr := jpeg.Decode(bytes.NewReader(part)); dErr != nil {
			t.Fatalf("corrupt JPEG frame #%d in MJPEG stream: %v", framesRead+1, dErr)
		}
		framesRead++
	}

	// Verify /stats reflects active viewer == 1 while MJPEG connection is open
	stResp, err := http.Get(shareURL + "/stats")
	if err != nil {
		t.Fatalf("GET /stats failed: %v", err)
	}
	var stMap map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&stMap)
	_ = stResp.Body.Close()
	if int(stMap["viewers"].(float64)) < 1 {
		t.Fatalf("expected viewers >= 1 while MJPEG open, got %v", stMap)
	}
	cancel()
	_ = mResp.Body.Close()

	// 4. Optional PIN protection & Token rotation
	s.UpdateAccessPIN("8899")
	unauthResp, err := http.Get(shareURL)
	if err != nil {
		t.Fatalf("GET PIN-protected URL failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when PIN set, got %d", unauthResp.StatusCode)
	}

	authResp, err := http.Get(shareURL + "?pin=" + url.QueryEscape("8899"))
	if err != nil {
		t.Fatalf("GET with ?pin=8899 failed: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid PIN, got %d", authResp.StatusCode)
	}

	oldURL := shareURL
	newURL := s.RotateToken()
	if newURL == oldURL {
		t.Fatalf("expected RotateToken to produce a new URL")
	}
	expiredResp, _ := http.Get(oldURL + "?pin=8899")
	_ = expiredResp.Body.Close()
	if expiredResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected rotated-out URL to return 404, got %d", expiredResp.StatusCode)
	}
}
