// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

package mydesk

import (
	"context"
	"errors"
	"image"
	"image/color"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostCapturePanicRecoveryKeepsHostOnlineAndSelfHeals(t *testing.T) {
	var attempts atomic.Int32
	host := NewHostServer()
	addr, err := host.Start(HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "268-298-317",
		AccessPassword: "MacSafe#26",
		AllowInput:     true,
		TargetFPS:      25,
		DisableUDP:     true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			n := attempts.Add(1)
			if n <= 2 {
				panic("simulated macOS display framework FFI trap on initial connect")
			}
			img := image.NewRGBA(image.Rect(0, 0, 1280, 720))
			img.SetRGBA(640, 360, color.RGBA{R: 32, G: 180, B: 96, A: 255})
			return img, nil, 1280, 720, nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	hStr, pStr, _ := net.SplitHostPort(addr)
	pNum, _ := strconv.Atoi(pStr)

	cli, err := DialClient(ctx, ClientConfig{
		SessionID: "mac-panic-guard",
		Host:      hStr,
		Port:      pNum,
		DeviceID:  "268-298-317",
		Password:  "MacSafe#26",
		MaxFPS:    25,
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if attempts.Load() >= 3 {
			fb := cli.SnapshotRGBA()
			if fb != nil && fb.Bounds().Dx() == 1280 && fb.Bounds().Dy() == 720 {
				px := fb.RGBAAt(640, 360)
				if px.G > 140 && px.B > 70 {
					return
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected HostServer to survive initial capture panic and deliver live 1280x720 frame (attempts=%d)", attempts.Load())
}

func TestDirectPort21119WithDeviceIDReportsMRDP502OnConnectionRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var logs []string
	_, err := DialClient(ctx, ClientConfig{
		SessionID:           "direct-21119-refused",
		Host:                "127.0.0.1",
		Port:                DefaultDirectPort, // 21119
		DeviceID:            "268-298-317",
		Password:            "MacSafe#26",
		Transport:           "tcp",
		DisableLANDiscovery: true,
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			return nil, &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: DefaultDirectPort},
				Err:  errors.New("connect: connection refused (" + addr + ")"),
			}
		},
		OnLog: func(line string) {
			logs = append(logs, line)
		},
	})
	if err == nil {
		t.Fatal("expected error when direct port 21119 refuses TCP connection")
	}
	if strings.Contains(err.Error(), string(StatusRelayUnreachable)) {
		t.Fatalf("expected direct host refusal [MRDP-502], got relay error: %v (logs=%v)", err, logs)
	}
	if !strings.Contains(err.Error(), string(StatusConnRefused)) {
		t.Fatalf("expected [%s] on direct port 21119 refusal, got: %v", StatusConnRefused, err)
	}
}
