// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mydesk_h264_yuv_gui_test.go
 * @brief End-to-end GUI verification of MyDesk MRDP v2 H.264 -> NV12 `Bitmap.UpdateYUV`
 *        rendering inside `RenderRemoteDesktopPane` and live hot-switch to lossless RGBA.
 * @ingroup workbench
 */
package workbench_test

import (
	"image"
	"image/color"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/workbench"
)

func TestMyDeskH264NV12BitmapUpdateYUVAndLosslessHotSwitchGUI(t *testing.T) {
	if !mydesk.CanEncodeH264() || !mydesk.CanDecodeH264YUV() {
		t.Skip("platform H.264 encoder/decoder unavailable")
	}

	app := workbench.NewAppState()
	defer func() {
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	const w, h = 640, 360
	var frameMu sync.Mutex
	remoteFrame := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			remoteFrame.SetRGBA(x, y, color.RGBA{R: 36, G: 128, B: 224, A: 255})
		}
	}

	listenAddr, err := app.MyDeskHost.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "924-319-777",
		AccessPassword:      "MyDeskH264GUIPass!",
		AllowInput:          true,
		QualityMode:         "balanced",
		TargetFPS:           60,
		DisableUDP:          false,
		DisableLANDiscovery: true,
		DiscoveryPort:       -1,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			frameMu.Lock()
			cp := image.NewRGBA(remoteFrame.Bounds())
			copy(cp.Pix, remoteFrame.Pix)
			frameMu.Unlock()
			return cp, nil, w, h, nil
		},
	})
	if err != nil {
		t.Fatalf("MyDeskHost.Start: %v", err)
	}

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("MyDeskH264GUIPass!")
	app.MyDeskUI.RemoteViewOnly.Set(false)

	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick(%s): %v", listenAddr, err)
	}

	var mdSess *mydesk.ClientSession
	switchedBalanced := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if cs, ok := deskTab.Session().(*mydesk.ClientSession); ok && cs != nil && cs.FrameSeq() >= 1 {
			if !switchedBalanced {
				switchedBalanced = true
				_ = cs.UpdateSessionControls("", "balanced", 60)
				frameMu.Lock()
				for y := 0; y < h; y++ {
					for x := 0; x < w; x++ {
						remoteFrame.SetRGBA(x, y, color.RGBA{R: 52, G: 148, B: 236, A: 255})
					}
				}
				frameMu.Unlock()
			}
			if cs.SnapshotYUV() != nil {
			if deskTab.DesktopView != nil && deskTab.DesktopView.Bitmap != nil {
				bw, bh := deskTab.DesktopView.Bitmap.Size()
					if bw == w && bh == h {
						mdSess = cs
						break
					}
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if mdSess == nil {
		t.Fatal("RenderRemoteDesktopPane did not sync NV12 YUV frame into dv.Bitmap via UpdateYUV")
	}

	// Verify live hot-switch to lossless RGBA inside the active GUI tab
	exactGreen := color.RGBA{R: 35, G: 205, B: 95, A: 255}
	if err := mdSess.UpdateSessionControls("", "lossless", 60); err != nil {
		t.Fatalf("UpdateSessionControls(lossless): %v", err)
	}
	frameMu.Lock()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			remoteFrame.SetRGBA(x, y, exactGreen)
		}
	}
	frameMu.Unlock()

	switched := false
	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		tt.Advance(25 * time.Millisecond)
		if mdSess.SnapshotYUV() == nil {
			if snap := mdSess.SnapshotRGBA(); snap != nil && snap.RGBAAt(120, 120) == exactGreen {
				switched = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !switched {
		t.Fatal("GUI tab failed to hot-switch from Bitmap.UpdateYUV (NV12) to Bitmap.Update (lossless RGBA)")
	}
}
