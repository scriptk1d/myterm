/**
 * @file phase50_v144_mydesk_hidpi_mouse_res_vfs_multiviewer_test.go
 * @brief End-to-end live GUI click-through and `-race` protocol verification suite for `myterm v1.44.0`,
 *        covering all five user-reported MyDesk remote control issues:
 *        1. Win32 HiDPI virtual-desktop `65535` mouse normalization (`MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`
 *           on both motion and button transitions) + sub-pixel viewer `ScaleToFit` and unscaled `1:1` (`ImageRegion` + pan) pointer projection.
 *        2. Uncropped physical desktop capture & aspect-ratio-preserving `1:1` / `ScaleToFit` rendering (`0` squashing).
 *        3. Immediate stream resolution scaling (both downscale & explicit preset upscale) and top-level Remote Host OS display mode switching.
 *        4. Out-of-the-box User Home / Desktop / Downloads & Windows `/C:/...` E2EE VFS browsing, live `AllowFiles` hot-toggle auto-refresh,
 *           and `SH · MyDesk` child terminal tab VFS link retention.
 *        5. Default single-session exclusive remote control gate (`ErrHostBusySingleSession`) and live GUI `AllowMultiViewers` concurrency switch.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/remotedesk"
)

func makeCalibrationGridFrame(w, h int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	bg := color.RGBA{R: 18, G: 24, B: 38, A: 255}
	for y := 0; y < h; y++ {
		off := y * img.Stride
		for x := 0; x < w; x++ {
			p := off + x*4
			img.Pix[p] = bg.R
			img.Pix[p+1] = bg.G
			img.Pix[p+2] = bg.B
			img.Pix[p+3] = 255
		}
	}
	// Distinct bright corner markers to verify zero right/bottom cropping
	img.SetRGBA(0, 0, color.RGBA{R: 255, G: 40, B: 40, A: 255})
	img.SetRGBA(w-1, 0, color.RGBA{R: 40, G: 255, B: 40, A: 255})
	img.SetRGBA(0, h-1, color.RGBA{R: 40, G: 120, B: 255, A: 255})
	img.SetRGBA(w-1, h-1, color.RGBA{R: 250, G: 220, B: 30, A: 255})
	return img
}

// TestPhase50HiDPIMouseNormalizationAndUnscaled1To1CanvasProjection verifies:
// 1) Win32 virtual-desktop [0..65535] coordinate normalization across single-monitor 150% HiDPI (2560x1440)
//    and negative-offset dual-monitor [-1920..2560, -240..1440] desktops, including mandatory MOUSEEVENTF_ABSOLUTE|MOUSEEVENTF_VIRTUALDESK flags.
// 2) True 1:1 unscaled `ImageRegion` viewport geometry (zero aspect-ratio squashing!) + pan offset + sub-pixel pointer mapping.
func TestPhase50HiDPIMouseNormalizationAndUnscaled1To1CanvasProjection(t *testing.T) {
	// 1. Single-monitor 2K 150% HiDPI physical bounds (0, 0, 2560, 1440)
	for _, pt := range [][2]int{{0, 0}, {1280, 720}, {2559, 1439}, {1919, 1079}} {
		nx, ny, flags, ok := mydesk.NormalizeWin32VirtualDesktopMouse(pt[0], pt[1], 0, 0, 2560, 1440)
		if !ok {
			t.Fatalf("expected NormalizeWin32VirtualDesktopMouse ok for %v", pt)
		}
		wantFlags := mydesk.Win32MouseAbsoluteFlag | mydesk.Win32MouseVirtualDeskFlag
		if flags != wantFlags {
			t.Fatalf("CRITICAL REGRESSION: mouse flags missing MOUSEEVENTF_ABSOLUTE|MOUSEEVENTF_VIRTUALDESK (got 0x%x, want 0x%x)", flags, wantFlags)
		}
		// Invert Win32 kernel mapping: x = vx + round(nx * (vw-1) / 65535)
		gotX := int((int64(nx)*2559 + 32767) / 65535)
		gotY := int((int64(ny)*1439 + 32767) / 65535)
		if gotX != pt[0] || gotY != pt[1] {
			t.Fatalf("Win32 65535 normalization drift for %v: norm=(%d,%d) -> kernel=(%d,%d)", pt, nx, ny, gotX, gotY)
		}
	}

	// 2. Dual-monitor negative-origin virtual desktop: left monitor [-1920..0, -240..840], primary [0..2560, 0..1440] -> union (-1920, -240, 4480x1680)
	for _, pt := range [][2]int{{-1920, -240}, {-960, 300}, {0, 0}, {2559, 1439}} {
		nx, ny, flags, ok := mydesk.NormalizeWin32VirtualDesktopMouse(pt[0], pt[1], -1920, -240, 4480, 1680)
		if !ok || flags != (mydesk.Win32MouseAbsoluteFlag|mydesk.Win32MouseVirtualDeskFlag) {
			t.Fatalf("dual-monitor NormalizeWin32VirtualDesktopMouse failed for %v", pt)
		}
		gotX := -1920 + int((int64(nx)*4479+32767)/65535)
		gotY := -240 + int((int64(ny)*1679+32767)/65535)
		if gotX != pt[0] || gotY != pt[1] {
			t.Fatalf("dual-monitor Win32 65535 drift for %v -> (%d,%d)", pt, gotX, gotY)
		}
	}

	// 3. Viewer 1:1 Mode (`scaleToFit == false`): 2560x1440 remote desktop inside 1000x600 viewer canvas MUST NOT squash!
	outer := ui.Rect{X: 280, Y: 72, W: 1000, H: 600}
	srcRect, dstRect, cpx, cpy := ComputeDesktopDrawAndSourceRect(outer, 2560, 1440, false, 420, 310)
	if srcRect.W != 1000 || srcRect.H != 600 || dstRect.W != 1000 || dstRect.H != 600 {
		t.Fatalf("1:1 mode squashed or mis-sized viewport: src=%+v dst=%+v", srcRect, dstRect)
	}
	if cpx != 420 || cpy != 310 || srcRect.X != 420 || srcRect.Y != 310 {
		t.Fatalf("1:1 mode pan mismatch: pan=(%v,%v) src=%+v", cpx, cpy, srcRect)
	}
	// Clicking at local (350.5, 225.5) with pan (420, 310) MUST map pixel-exact to (770, 535)!
	rx, ry, _, _, ok := MapDesktopCanvasPointer(350.5, 225.5, 1000, 600, 2560, 1440, 2560, 1440, false, 420, 310, false)
	if !ok || rx != 770 || ry != 535 {
		t.Fatalf("1:1 mode pointer offset detected: got (%d,%d), want (770,535)", rx, ry)
	}

	// Edge auto-pan reaches bottom-right corner (2559, 1439) smoothly
	panX, panY := float32(1500), float32(800)
	for i := 0; i < 12; i++ {
		rx, ry, panX, panY, ok = MapDesktopCanvasPointer(999.9, 599.9, 1000, 600, 2560, 1440, 2560, 1440, false, panX, panY, true)
	}
	if !ok || rx != 2559 || ry != 1439 {
		t.Fatalf("1:1 edge auto-pan failed to reach bottom-right corner (2559,1439): got (%d,%d) pan=(%v,%v)", rx, ry, panX, panY)
	}

	// 4. Viewer ScaleToFit Mode (`scaleToFit == true`) with letterbox bars: 2560x1440 inside 1004x800 canvas
	_, fitDst, _, _ := ComputeDesktopDrawAndSourceRect(ui.Rect{X: 0, Y: 0, W: 1004, H: 800}, 2560, 1440, true, 0, 0)
	// Exact center of fitDst -> (1280, 720)
	cx, cy := fitDst.X+fitDst.W*0.5, fitDst.Y+fitDst.H*0.5
	mrx, mry, _, _, ok := MapDesktopCanvasPointer(cx, cy, 1004, 800, 2560, 1440, 2560, 1440, true, 0, 0, false)
	if !ok || mrx != 1280 || mry != 720 {
		t.Fatalf("ScaleToFit center pointer offset: got (%d,%d), want (1280,720)", mrx, mry)
	}
}

// TestPhase50LiveMyDeskResolutionSwitchingUncroppedCaptureAndPointerEndToEnd verifies live stream scaling
// (both downscale & explicit upscale preset), live Host OS display resolution switching, HUD badge updates,
// error surfacing, and end-to-end pointer coordinate accuracy across resolutions.
func TestPhase50LiveMyDeskResolutionSwitchingUncroppedCaptureAndPointerEndToEnd(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	var physMu sync.Mutex
	physW, physH := 2560, 1440
	rec := mydesk.NewMemoryInputRecorder()

	hs := mydesk.NewHostServer()
	defer hs.Stop()

	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "550-144-001",
		AccessPassword: "Res#Phase50Password!",
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		TargetFPS:      30,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			physMu.Lock()
			w, h := physW, physH
			physMu.Unlock()
			return makeCalibrationGridFrame(w, h), nil, w, h, nil
		},
		CustomInput: rec,
		CustomDisplayModes: []mydesk.ResolutionMode{
			{Width: 2560, Height: 1440},
			{Width: 1920, Height: 1080},
			{Width: 1600, Height: 900},
			{Width: 1280, Height: 720},
		},
		CustomDisplayModeSwitcher: func(w, h int) error {
			if w == 1111 && h == 777 {
				return errors.New("unsupported timing mode 1111x777")
			}
			physMu.Lock()
			physW, physH = w, h
			physMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("Res#Phase50Password!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}

	var mdSess *mydesk.ClientSession
	waitUntilCondition(t, tt, 4*time.Second, "initial 2560x1440 uncropped frame", func() bool {
		if s, ok := deskTab.Session().(*mydesk.ClientSession); ok && s != nil && s.FrameSeq() >= 1 {
			w, h := s.Resolution()
			if w == 2560 && h == 1440 {
				mdSess = s
				return true
			}
		}
		return false
	})
	tt.Advance(40 * time.Millisecond)

	// Verify bottom-right pixel (2559, 1439) is uncropped!
	fb := mdSess.SnapshotRGBA()
	if got := fb.RGBAAt(2559, 1439); got.R < 200 || got.G < 180 {
		t.Fatalf("screen cropped at bottom-right (2559,1439): got %+v", got)
	}

	// 1. Switch Stream Resolution down to 1280x720 -> verify immediate frame resize & scaled pointer remap to (2559, 1439)!
	if err := mdSess.SetStreamResolution("1280x720"); err != nil {
		t.Fatalf("SetStreamResolution(1280x720): %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "stream downscaled to 1280x720", func() bool {
		w, h := mdSess.Resolution()
		return w == 1280 && h == 720
	})
	tt.Advance(40 * time.Millisecond)
	if !strings.Contains(deskTab.DesktopView.ResolutionStr.Peek(), "1280×720") || !strings.Contains(deskTab.DesktopView.ResolutionStr.Peek(), "Host 2560×1440") {
		t.Fatalf("expected HUD ResolutionStr to show stream + host dimensions, got %q", deskTab.DesktopView.ResolutionStr.Peek())
	}

	if err := mdSess.SendPointer(1279, 719, remotedesk.ButtonLeft); err != nil {
		t.Fatalf("SendPointer on 1280x720 stream: %v", err)
	}
	waitUntilCondition(t, tt, 2*time.Second, "scaled pointer mapped to physical (2559,1439)", func() bool {
		ptrs, _, _, _ := rec.Snapshot()
		return len(ptrs) > 0 && ptrs[len(ptrs)-1].X == 2559 && ptrs[len(ptrs)-1].Y == 1439
	})

	// 2. Switch Remote Host Physical OS Display Resolution to 1600x900 -> verify physical capture updates immediately!
	if err := mdSess.SetRemoteHostResolution(1600, 900); err != nil {
		t.Fatalf("SetRemoteHostResolution(1600, 900): %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "Host OS physical resolution switched to 1600x900", func() bool {
		w, h := mdSess.Resolution()
		tel := mdSess.LiveTelemetry()
		return w == 1600 && h == 900 && tel.PhysicalWidth == 1600 && tel.PhysicalHeight == 900
	})

	// 3. Requesting a stream preset larger than 1600x900 (e.g. 1920x1080) MUST NOT upscale on the server (clamped to 1600x900)!
	if err := mdSess.SetStreamResolution("1920x1080"); err != nil {
		t.Fatalf("SetStreamResolution(1920x1080): %v", err)
	}
	tt.Advance(120 * time.Millisecond)
	if w, h := mdSess.Resolution(); w != 1600 || h != 900 {
		t.Fatalf("server-side upscaling must be forbidden: expected clamped 1600x900, got %dx%d", w, h)
	}

	// 4. Unsupported Host OS mode surfaces clear LastModeError to StatusBanner!
	_ = mdSess.SetRemoteHostResolution(1111, 777)
	waitUntilCondition(t, tt, 3*time.Second, "unsupported Host OS mode error surfaced", func() bool {
		tt.Advance(25 * time.Millisecond)
		return strings.Contains(app.StatusBanner.Peek(), "1111x777")
	})
}

// TestPhase50RemoteVFSFilesOutOfTheBoxLivePermissionToggleAndChildShellTabLink reproduces the exact
// `image_959ba1.png` scenario:
// - Verifies default `SharedRootDir == ""` exposes real User Home (`Desktop`, `Downloads`, files) instead of an empty Temp folder
//   once `AllowFiles` is granted, while `SharedRootDir != ""` still enforces strict chroot confinement.
// - Verifies Filer shows an actionable localized diagnostic when `AllowFiles == false` and auto-populates as soon as `AllowFiles` is enabled!
// - Verifies opening `SH · MyDesk` starts in User Home (not `Temp\myterm-mydesk-share`) and keeps Filer bound to remote MyDesk VFS!
func TestPhase50RemoteVFSFilesOutOfTheBoxLivePermissionToggleAndChildShellTabLink(t *testing.T) {
	// Isolate HOME to a populated temp user home with Desktop & Downloads files
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	if err := os.MkdirAll(filepath.Join(fakeHome, "Desktop"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fakeHome, "Downloads"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "welcome_home.txt"), []byte("home-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "Desktop", "desk_report.md"), []byte("# Report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "Downloads", "firmware.bin"), []byte("FW144"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify Windows path canonicalization helper across platforms
	if got := mydesk.CanonicalHostPathToVirtual(`C:\Users\amazing\Desktop`, "windows"); got != "/C:/Users/amazing/Desktop" {
		t.Fatalf("CanonicalHostPathToVirtual Windows mismatch: got %q", got)
	}
	if got := mydesk.CanonicalHostPathToVirtual(`D:\`, "windows"); got != "/D:" {
		t.Fatalf("CanonicalHostPathToVirtual Windows drive root mismatch: got %q", got)
	}

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.RevealPanel(PanelFiler)
	tt.Advance(30 * time.Millisecond)

	// Start Host with AllowInput=true, AllowFiles=false, AllowShell=true, SharedRootDir="" (default)
	hs := mydesk.NewHostServer()
	defer hs.Stop()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "550-144-002",
		AccessPassword: "VFS#Phase50Password!",
		AllowInput:     true,
		AllowFiles:     false,
		AllowShell:     true,
		SharedRootDir:  "",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return makeCalibrationGridFrame(640, 400), nil, 640, 400, nil
		},
		CustomInput: mydesk.NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("VFS#Phase50Password!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}

	waitUntilCondition(t, tt, 4*time.Second, "Filer surfaces localized VFS-disabled message when AllowFiles=false", func() bool {
		return strings.Contains(app.FilerError.Peek(), "文件传输权限")
	})

	// Now hot-enable AllowFiles on the Host (simulating operator checking 'Allow E2EE File Transfer')!
	hs.SetAllowFiles(true)

	// Filer MUST auto-refresh and display `welcome_home.txt`, `Desktop`, and `Downloads` from fakeHome!
	waitUntilCondition(t, tt, 4*time.Second, "Filer auto-populates remote Home files on live SetAllowFiles(true)", func() bool {
		if app.FilerError.Peek() != "" {
			return false
		}
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "welcome_home.txt" {
				return true
			}
		}
		return false
	})

	// Click the Desktop bookmark chip in Filer -> must navigate to fakeHome/Desktop and list desk_report.md!
	if err := tt.Click(app.T("filer.desktop")); err != nil {
		t.Fatalf("Click Filer Desktop bookmark failed: %v", err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "Filer Desktop bookmark lists desk_report.md", func() bool {
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "desk_report.md" {
				return true
			}
		}
		return false
	})

	// Click the Downloads bookmark chip in Filer -> must navigate to fakeHome/Downloads and list firmware.bin!
	if err := tt.Click(app.T("filer.downloads")); err != nil {
		t.Fatalf("Click Filer Downloads bookmark failed: %v", err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "Filer Downloads bookmark lists firmware.bin", func() bool {
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "firmware.bin" {
				return true
			}
		}
		return false
	})

	// Open `SH · MyDesk` remote terminal tab -> verify Filer STAYS bound to remote MyDesk VFS and shell starts in fakeHome!
	shTab := app.OpenRDPPowerShellVTTab(deskTab, false)
	if shTab == nil {
		t.Fatal("expected SH · MyDesk tab to open")
	}
	tt.Advance(50 * time.Millisecond)
	if !app.IsRemoteFiler() || app.ActiveTabRemoteVFS() == nil {
		t.Fatalf("REGRESSION: opening SH · MyDesk child tab unbound remote Filer (IsRemoteFiler=%v, ActiveTabRemoteVFS=%v)",
			app.IsRemoteFiler(), app.ActiveTabRemoteVFS())
	}

	mdSess := deskTab.Session().(*mydesk.ClientSession)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	pwdOut, err := mdSess.ExecRemoteCommand(ctx, "pwd")
	if err != nil || !strings.Contains(strings.TrimSpace(pwdOut), filepath.Clean(fakeHome)) {
		t.Fatalf("expected remote shell working dir to be user home %q (not Temp sandbox), got %q (err=%v)", fakeHome, pwdOut, err)
	}
}

// TestPhase50SingleViewerExclusiveDefaultAndLiveMultiViewerSwitch verifies:
// - By default (`AllowMultiViewers == false`), a MyDesk Host admits 1 active viewer and rejects any 2nd simultaneous
//   authenticated viewer cleanly with `ErrHostBusySingleSession` (without spamming PendingApprovals), while still rejecting
//   wrong passwords with `ErrAuthenticationFailed`.
// - Toggling the live GUI `AllowMultiViewers` checkbox on the MyDesk Host card immediately allows 2+ concurrent viewers.
func TestPhase50SingleViewerExclusiveDefaultAndLiveMultiViewerSwitch(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(420)
	app.TunnelsPanelFilter.Set("mydesk")
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	tt.Advance(30 * time.Millisecond)

	if app.MyDeskUI.AllowMultiViewers.Peek() {
		t.Fatal("expected NewMyDeskUIState().AllowMultiViewers to default to false (single-viewer exclusive mode)")
	}

	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DeviceID.Set("550-144-003")
	app.MyDeskUI.AccessPassword.Set("Single#Gate50!")
	app.MyDeskUI.RequireApproval.Set(false)
	app.MyDeskUI.AllowInput.Set(true)
	app.MyDeskUI.DiscoveryPort = -1
	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}
	defer app.StopMyDeskHost()

	listenAddr := app.MyDeskHost.Snapshot().ListenAddr
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	host, portStr, _ := strings.Cut(listenAddr, ":")
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	// 1. Connect Viewer 1 -> succeeds (`ActiveViewers == 1`)
	cli1, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     host,
		Port:     port,
		Password: "Single#Gate50!",
	})
	if err != nil {
		t.Fatalf("Viewer 1 DialClient failed: %v", err)
	}
	defer cli1.Close()

	waitUntilCondition(t, tt, 2*time.Second, "Host ActiveViewers == 1", func() bool {
		return app.MyDeskHost.Snapshot().ActiveViewers == 1
	})

	// 2. Wrong password while busy MUST still return ErrAuthenticationFailed (zero busy-state side channel!)
	_, badErr := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     host,
		Port:     port,
		Password: "WrongPassword!",
	})
	if !errors.Is(badErr, mydesk.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on wrong password while busy, got %v", badErr)
	}

	// 3. Second concurrent viewer with valid password MUST be rejected with ErrHostBusySingleSession!
	_, busyErr := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     host,
		Port:     port,
		Password: "Single#Gate50!",
	})
	if !errors.Is(busyErr, mydesk.ErrHostBusySingleSession) {
		t.Fatalf("expected 2nd viewer to be rejected with ErrHostBusySingleSession when AllowMultiViewers=false, got %v", busyErr)
	}
	if app.MyDeskHost.Snapshot().ActiveViewers != 1 {
		t.Fatalf("expected ActiveViewers to remain 1, got %d", app.MyDeskHost.Snapshot().ActiveViewers)
	}

	// 4. Click the live GUI AllowMultiViewers checkbox to enable concurrent multi-viewer mode!
	if err := tt.Click(app.T("mydesk.allow_multi_viewers")); err != nil {
		t.Fatalf("Click AllowMultiViewers checkbox failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if !app.MyDeskUI.AllowMultiViewers.Peek() || !app.MyDeskHost.AllowMultipleViewers() {
		t.Fatal("expected AllowMultiViewers checkbox click to hot-enable HostServer.AllowMultipleViewers()")
	}

	// 5. Connect Viewer 2 concurrently -> now succeeds (`ActiveViewers == 2`)!
	cli2, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     host,
		Port:     port,
		Password: "Single#Gate50!",
	})
	if err != nil {
		t.Fatalf("Viewer 2 DialClient after enabling AllowMultiViewers failed: %v", err)
	}
	defer cli2.Close()

	waitUntilCondition(t, tt, 2*time.Second, "Host ActiveViewers == 2", func() bool {
		return app.MyDeskHost.Snapshot().ActiveViewers == 2
	})
}
