/**
 * @file phase56_v150_win_rdp_console_service_winlogon_diag_test.go
 * @brief End-to-end `-race` protocol, IPC, service-worker, Filer multi-select + Pro operations, protocol visual
 *        distinction, and live MyGo GUI (`ui.NewTester`) click-through + manual screenshot generation for `myterm v1.50.0`:
 *        1. Automatic `tscon /dest:console` self-healing when a Windows RDP (`3389`) session disconnects (`WTSDisconnected`).
 *        2. `[MRDP-505]` (disconnected RDP / unloaded display) and `[MRDP-506]` (`Winlogon` lock screen without `LocalSystem`
 *           service) `1280x720` diagnostic frame synthesis, uninterrupted VFS file access, 4-locale interactive Viewer
 *           recovery banner, and 1-click remote Console Handoff & Service Enablement recovery.
 *        3. `ServiceHostFileConfig` `0600` persistence, `RunSessionHostFromConfigFile` worker lifecycle, and Vault round-trip.
 *        4. Complete protocol visual distinction (`MYDESK` vs `RDP` vs `VNC` vs `SSH` vs `S3`), dedicated vector icons,
 *           per-protocol accent colors, legacy `scheme://` title cleanup, and `cat.desk_full` localization.
 *        5. Filer multi-select of folders + files (`SelectMany` + per-row checkboxes), batch upload/download, Cross-FS
 *           Clipboard (`Copy`/`Cut`/`Paste`/`Duplicate` across `Local <-> Remote MyDesk VFS`), safe delete confirmation
 *           guard, New Empty File creation, pure-Go `.zip` pack/extract (with Zip-Slip traversal block), SHA-256/MD5 +
 *           recursive folder size Properties modal, Back/Forward directory history, and manual screenshot export (`12..13`).
 * @ingroup workbench
 */
package workbench

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
)

func makePhase56RGBAFrame(w, h int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		off := y * img.Stride
		for x := 0; x < w; x++ {
			p := off + x*4
			img.Pix[p] = c.R
			img.Pix[p+1] = c.G
			img.Pix[p+2] = c.B
			img.Pix[p+3] = c.A
		}
	}
	return img
}

func TestPhase56AutoConsoleHandoffOnRDP3389DisconnectSelfHealsLiveStream(t *testing.T) {
	var rdpDisconnected atomic.Bool
	var onConsoleGPU atomic.Bool
	var handoffCalls atomic.Int32
	var handoffSID atomic.Uint32

	blueRDPFrame := makePhase56RGBAFrame(640, 360, color.RGBA{R: 20, G: 90, B: 210, A: 255})
	greenConsoleFrame := makePhase56RGBAFrame(640, 360, color.RGBA{R: 24, G: 185, B: 95, A: 255})

	hs := mydesk.NewHostServer()
	defer hs.Stop()

	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "560-150-001",
		AccessPassword:      "Heal#3389!",
		AllowInput:          true,
		AllowFiles:          true,
		RequireApproval:     false,
		AutoConsoleHandoff:  true,
		TargetFPS:           30,
		DisableLANDiscovery: true,
		CustomSessionProbe: func() mydesk.DesktopSessionState {
			if onConsoleGPU.Load() {
				return mydesk.DesktopSessionState{
					Supported:         true,
					SessionID:         2,
					ConsoleSessionID:  2,
					ConnectState:      "active",
					ProtocolType:      0,
					IsRDPSession:      false,
					IsDisconnected:    false,
					ActiveDesktop:     "Default",
					DesktopAccessible: true,
				}
			}
			if rdpDisconnected.Load() {
				return mydesk.DesktopSessionState{
					Supported:         true,
					SessionID:         2,
					ConsoleSessionID:  1,
					ConnectState:      "disconnected",
					ProtocolType:      2,
					IsRDPSession:      true,
					IsDisconnected:    true,
					ActiveDesktop:     "",
					DesktopAccessible: false,
				}
			}
			return mydesk.DesktopSessionState{
				Supported:         true,
				SessionID:         2,
				ConsoleSessionID:  1,
				ConnectState:      "active",
				ProtocolType:      2,
				IsRDPSession:      true,
				IsDisconnected:    false,
				ActiveDesktop:     "Default",
				DesktopAccessible: true,
			}
		},
		CustomConsoleHandoff: func(sessionID uint32) error {
			handoffCalls.Add(1)
			handoffSID.Store(sessionID)
			rdpDisconnected.Store(false)
			onConsoleGPU.Store(true)
			return nil
		},
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			if rdpDisconnected.Load() && !onConsoleGPU.Load() {
				return nil, nil, 0, 0, errors.New("win32 gdi: GetDC(0) returned NULL (RDP 3389 disconnected)")
			}
			if onConsoleGPU.Load() {
				return greenConsoleFrame, nil, 640, 360, nil
			}
			return blueRDPFrame, nil, 640, 360, nil
		},
	})
	if err != nil {
		t.Fatalf("hs.Start: %v", err)
	}

	host, pStr, _ := net.SplitHostPort(listenAddr)
	port, _ := strconv.Atoi(pStr)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cli, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     host,
		Port:     port,
		Password: "Heal#3389!",
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap := cli.SnapshotRGBA(); snap != nil && snap.Bounds().Dx() == 640 && snap.RGBAAt(32, 32).B > 180 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Simulate user closing Windows 3389 mstsc window -> session enters WTSDisconnected!
	rdpDisconnected.Store(true)

	recovered := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap := cli.SnapshotRGBA(); snap != nil && snap.Bounds().Dx() == 640 && snap.RGBAAt(32, 32).G > 160 && snap.RGBAAt(32, 32).B < 120 {
			recovered = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("expected live stream to self-heal to green Console GPU frame after 3389 disconnect (calls=%d)", handoffCalls.Load())
	}
	if handoffCalls.Load() != 1 || handoffSID.Load() != 2 {
		t.Fatalf("expected exactly 1 auto console handoff for sessionID=2, got calls=%d sid=%d", handoffCalls.Load(), handoffSID.Load())
	}
	if cli.LiveTelemetry().HostDesktopUnavailable {
		t.Fatal("expected HostDesktopUnavailable=false after auto console self-healing")
	}
}

func TestPhase56MRDP505AndMRDP506DiagnosticFrameAndViewerOneClickRecovery(t *testing.T) {
	var simMode atomic.Int32
	simMode.Store(1)

	healthyFrame := makePhase56RGBAFrame(800, 600, color.RGBA{R: 35, G: 170, B: 140, A: 255})
	vfsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vfsDir, "vfs_alive_after_3389_close.txt"), []byte("VFS-STILL-ONLINE"), 0o644); err != nil {
		t.Fatal(err)
	}

	hs := mydesk.NewHostServer()
	defer hs.Stop()

	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "560-150-002",
		AccessPassword:      "Diag#150!",
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		AutoConsoleHandoff:  false,
		SharedRootDir:       vfsDir,
		TargetFPS:           30,
		DisableLANDiscovery: true,
		CustomSessionProbe: func() mydesk.DesktopSessionState {
			switch simMode.Load() {
			case 1:
				return mydesk.DesktopSessionState{
					Supported:         true,
					SessionID:         3,
					ConsoleSessionID:  1,
					ConnectState:      "disconnected",
					ProtocolType:      2,
					IsRDPSession:      true,
					IsDisconnected:    true,
					DesktopAccessible: false,
				}
			case 2:
				return mydesk.DesktopSessionState{
					Supported:         true,
					SessionID:         1,
					ConsoleSessionID:  1,
					ConnectState:      "active",
					IsLocalSystem:     false,
					ActiveDesktop:     "Winlogon",
					DesktopAccessible: false,
					IsWinlogonLocked:  true,
				}
			default:
				return mydesk.DesktopSessionState{
					Supported:         true,
					SessionID:         1,
					ConsoleSessionID:  1,
					ConnectState:      "active",
					IsLocalSystem:     true,
					ActiveDesktop:     "Winlogon",
					DesktopAccessible: true,
				}
			}
		},
		CustomConsoleHandoff: func(sessionID uint32) error {
			if sessionID != 3 {
				return fmt.Errorf("unexpected sessionID %d", sessionID)
			}
			simMode.Store(0)
			return nil
		},
		CustomServiceInstaller: func() error {
			simMode.Store(0)
			return nil
		},
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			switch simMode.Load() {
			case 1:
				return nil, nil, 0, 0, errors.New("win32 capture: no interactive input desktop available (RDP 3389 disconnected)")
			case 2:
				return nil, nil, 0, 0, errors.New("win32 capture: active desktop is Winlogon lock/UAC secure desktop (winlogon=true)")
			default:
				return healthyFrame, nil, 800, 600, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("hs.Start: %v", err)
	}

	app, tt := newIsolatedTestApp(t)
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()
	app.SetLanguage("zh-CN")

	uri := fmt.Sprintf("mydesk://:Diag%%23150%%21@%s", listenAddr)
	tab := app.OpenProtocolSessionAsync("WinServer · 3389 Test", uri, ProtocolAccentHexForURI(uri), ViewModeDesktop, nil, nil)

	var mdSess *mydesk.ClientSession
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if s, ok := tab.Session().(*mydesk.ClientSession); ok && s != nil {
			mdSess = s
			w, h := s.Resolution()
			if w == 1280 && h == 720 && tt.HasText(app.TP("desk.headless_505_banner")) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if mdSess == nil {
		t.Fatal("expected MyDesk ClientSession to connect even while remote 3389 GUI is disconnected")
	}
	w, h := mdSess.Resolution()
	if w != 1280 || h != 720 {
		t.Fatalf("expected 1280x720 synthetic MRDP-505 diagnostic frame, got %dx%d", w, h)
	}
	if !tt.HasText(app.TP("desk.headless_505_banner")) {
		t.Fatal("expected localized [MRDP-505] top recovery banner in Remote Desktop Viewer")
	}

	// Optional manual screenshot 13 when MYTERM_MANUAL_SHOTS_DIR is set
	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		app.SetLanguage("en-US")
		if app.IsSnippetBilingualEnabled() {
			app.ToggleSnippetBilingualMode()
		}
		app.RightDockOpen.Set(true)
		app.RightSidebarWidth.Set(388)
		app.MovePanelToZone(PanelTunnels, ZoneRightTop)
		app.RevealPanel(PanelTunnels)
		app.TunnelsPanelFilter.Set("mydesk")
		app.MovePanelToZone(PanelFiler, ZoneLeftTop)
		app.RevealPanel(PanelFiler)
		tt.Advance(60 * time.Millisecond)
		exportManualShot(t, tt, shotsDir, "13_mydesk_3389_console_recovery_and_toolkit.png")
		app.SetLanguage("zh-CN")
		tt.Advance(30 * time.Millisecond)
	}

	// Verify VFS file service remains 100% operational while GUI is in MRDP-505!
	entries, vErr := mdSess.ReadDir(context.Background(), "/")
	if vErr != nil || len(entries) == 0 {
		t.Fatalf("expected VFS ReadDir('/') to succeed while GUI is suspended, got entries=%d err=%v", len(entries), vErr)
	}

	// Click Console Handoff button right in the Viewer diagnostic banner -> recovers 800x600 live desktop & clears banner!
	if err := tt.Click(app.TP("desk.btn_remote_handoff_console")); err != nil {
		t.Fatalf("Click Console Handoff button failed: %v", err)
	}
	recovered505 := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		rw, rh := mdSess.Resolution()
		if rw == 800 && rh == 600 && !tt.HasText(app.TP("desk.headless_505_banner")) {
			recovered505 = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recovered505 {
		t.Fatal("expected clicking Console Handoff button to restore 800x600 live stream and dismiss MRDP-505 banner")
	}

	// Transition host into Winlogon Lock Screen without LocalSystem Service (`simMode = 2` -> `[MRDP-506]`)
	simMode.Store(2)
	saw506 := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if tt.HasText(app.TP("desk.headless_506_banner")) {
			saw506 = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !saw506 {
		t.Fatal("expected Viewer to display localized [MRDP-506] Winlogon lock-screen banner")
	}

	if err := tt.Click(app.TP("desk.btn_remote_install_service")); err != nil {
		t.Fatalf("Click Service Install button failed: %v", err)
	}
	recovered506 := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		rw, rh := mdSess.Resolution()
		if rw == 800 && rh == 600 && !tt.HasText(app.TP("desk.headless_506_banner")) {
			recovered506 = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recovered506 {
		t.Fatal("expected clicking Service Install button to restore Winlogon capture and dismiss MRDP-506 banner")
	}
}

func TestPhase56ServiceConfigWorkerAndVaultPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "mydesk_service.json")

	svcCfg := mydesk.ServiceHostFileConfig{
		BindAddr:           "127.0.0.1:0",
		DeviceID:           "560-150-003",
		AccessPassword:     "Svc#Worker9",
		AllowInput:         true,
		AllowFiles:         true,
		RequireApproval:    false,
		AutoConsoleHandoff: true,
		PreferUDPP2P:       true,
		SharedRootDir:      tmpDir,
		QualityMode:        "auto",
		TargetFPS:          60,
		DiscoveryPort:      -1,
	}
	if err := mydesk.SaveMyDeskServiceConfigFile(cfgPath, svcCfg); err != nil {
		t.Fatalf("SaveMyDeskServiceConfigFile: %v", err)
	}
	loaded, err := mydesk.LoadMyDeskServiceConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadMyDeskServiceConfigFile: %v", err)
	}
	if loaded.DeviceID != "560-150-003" || !loaded.AutoConsoleHandoff || loaded.AccessPassword != "Svc#Worker9" {
		t.Fatalf("unexpected loaded ServiceHostFileConfig: %+v", loaded)
	}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- mydesk.RunSessionHostFromConfigFile(ctx, cfgPath)
	}()
	time.Sleep(180 * time.Millisecond)
	cancel()
	select {
	case runErr := <-doneCh:
		if runErr != nil {
			t.Fatalf("RunSessionHostFromConfigFile returned error: %v", runErr)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("RunSessionHostFromConfigFile did not shut down within 8s")
	}

	u1 := NewMyDeskUIState()
	if !u1.AutoConsoleHandoff.Peek() {
		t.Fatal("expected AutoConsoleHandoff to default to true")
	}
	u1.AutoConsoleHandoff.Set(false)
	stored := u1.ToStoredMyDeskConfig()
	u2 := NewMyDeskUIState()
	u2.ApplyStoredMyDeskConfig(stored)
	if u2.AutoConsoleHandoff.Peek() {
		t.Fatal("expected ApplyStoredMyDeskConfig to restore AutoConsoleHandoff=false")
	}
}

func TestPhase56ProtocolBadgesIconsAndCleanTitlesClickThrough(t *testing.T) {
	// 1. Verify protocol badge, color, icon, and legacy URI title cleanup
	if got := ProtocolShortBadgeForURI("mydesk://:secret@172.21.5.228:21119"); got != "MYDESK" {
		t.Fatalf("expected MYDESK badge (never TCP!), got %q", got)
	}
	if got := ProtocolShortBadgeForURI("rdp://zhb@172.21.5.228:3389"); got != "RDP" {
		t.Fatalf("expected RDP badge, got %q", got)
	}
	if got := ProtocolShortBadgeForURI("vnc://172.20.7.96:5900"); got != "VNC" {
		t.Fatalf("expected VNC badge, got %q", got)
	}
	if !strings.Contains(strings.ToLower(DriverHumanLabel("mydesk")), "zero-trust") {
		t.Fatalf("expected detailed DriverHumanLabel for mydesk, got %q", DriverHumanLabel("mydesk"))
	}

	mdHex := ProtocolAccentHexForURI("mydesk://172.21.5.228")
	rdpHex := ProtocolAccentHexForURI("rdp://172.21.5.228")
	vncHex := ProtocolAccentHexForURI("vnc://172.20.7.96")
	if mdHex == rdpHex || mdHex == vncHex || rdpHex == vncHex {
		t.Fatalf("expected distinct colors for MyDesk/RDP/VNC, got mydesk=%s rdp=%s vnc=%s", mdHex, rdpHex, vncHex)
	}
	if ProtocolIconForURI("mydesk://1.2.3.4") != IconProtoMyDesk ||
		ProtocolIconForURI("rdp://1.2.3.4") != IconProtoRDP ||
		ProtocolIconForURI("vnc://1.2.3.4") != IconProtoVNC {
		t.Fatal("expected dedicated vector icons IconProtoMyDesk, IconProtoRDP, and IconProtoVNC")
	}

	// Legacy saved bookmark with family default `#06b6d4` and `mydesk://172.21.5.228` name upgrades cleanly!
	legacyBM := Bookmark{
		ID:       "bm-legacy-md",
		Name:     "mydesk://172.21.5.228",
		URI:      "mydesk://:pw@172.21.5.228:21119",
		BadgeHex: "#06b6d4",
	}
	if BookmarkEffectiveAccentHex(legacyBM) != "#a855f7" {
		t.Fatalf("expected legacy #06b6d4 MyDesk bookmark to upgrade to #a855f7, got %s", BookmarkEffectiveAccentHex(legacyBM))
	}
	if CleanBookmarkDisplayName(legacyBM) != "172.21.5.228" {
		t.Fatalf("expected CleanBookmarkDisplayName to strip redundant mydesk:// prefix, got %q", CleanBookmarkDisplayName(legacyBM))
	}
	customColorBM := Bookmark{ID: "bm-prod", Name: "Prod Core", URI: "mydesk://10.0.0.1", BadgeHex: "#ef4444"}
	if BookmarkEffectiveAccentHex(customColorBM) != "#ef4444" {
		t.Fatalf("expected custom user color #ef4444 to be preserved, got %s", BookmarkEffectiveAccentHex(customColorBM))
	}

	// 2. Render live Explorer in `ui.NewTester` and verify visual badges & updated Desktop category title
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-1", Name: "172.21.5.228", URI: "rdp://zhb@172.21.5.228:3389", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-2", Name: "vnc://172.20.7.96", URI: "vnc://172.20.7.96:5900", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-3", Name: "mydesk://172.21.5.228", URI: "mydesk://:pw@172.21.5.228:21119", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-4", Name: "FPGA-Build-Gateway", URI: "ssh://r00t@10.192.168.139:22", BadgeHex: "#10b981", DefaultMode: ViewModeVT},
		{ID: "bm-5", Name: "Telemetry-Archive", URI: "s3://telemetry-bucket@s3.ap-southeast-1.amazonaws.com", BadgeHex: "#f59e0b", DefaultMode: ViewModeVFS},
	})
	app.LeftDockOpen.Set(true)
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.RevealPanel(PanelExplorer)
	tt.Advance(60 * time.Millisecond)

	if !tt.HasText("MYDESK") || !tt.HasText("RDP") || !tt.HasText("VNC") || !tt.HasText("SSH") || !tt.HasText("S3") {
		t.Fatal("expected Explorer to render distinct MYDESK, RDP, VNC, SSH, and S3 badges")
	}
	if !tt.HasText("172.21.5.228") || !tt.HasText("172.20.7.96") {
		t.Fatal("expected cleaned host display titles 172.21.5.228 and 172.20.7.96 to render in Explorer")
	}
	if !strings.Contains(app.T("cat.desk_full"), "MyDesk") {
		t.Fatalf("expected cat.desk_full to mention MyDesk, got %q", app.T("cat.desk_full"))
	}
}

func TestPhase56FilerMultiSelectFoldersFilesClipboardZipHashHistoryClickThrough(t *testing.T) {
	remoteRoot := t.TempDir()
	localUploadSrc := t.TempDir()
	localDownloadDst := t.TempDir()

	// Populate remote MyDesk VFS root with 2 nested folders + 2 files
	if err := os.MkdirAll(filepath.Join(remoteRoot, "folder_alpha", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteRoot, "folder_alpha", "sub", "deep.txt"), []byte("DEEP-ALPHA-PAYLOAD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(remoteRoot, "folder_beta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteRoot, "folder_beta", "beta.cfg"), []byte("port=21119\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reportBytes := []byte("myterm v1.50.0 multi-select SHA-256 verification payload\n")
	if err := os.WriteFile(filepath.Join(remoteRoot, "report.txt"), reportBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteRoot, "scratch.tmp"), []byte("delete-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Populate local upload source with 1 folder + 1 file
	if err := os.MkdirAll(filepath.Join(localUploadSrc, "up_bundle"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localUploadSrc, "up_bundle", "firmware.bin"), []byte("FW-V150"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localUploadSrc, "up_note.md"), []byte("# Upload Note\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hs := mydesk.NewHostServer()
	defer hs.Stop()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "560-150-099",
		AccessPassword:      "Filer#Multi9!",
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		SharedRootDir:       remoteRoot,
		TargetFPS:           20,
		DisableLANDiscovery: true,
		CustomCapturer:      makeRealisticDesktopPreviewFrame(960, 540),
	})
	if err != nil {
		t.Fatalf("hs.Start: %v", err)
	}

	app, tt := newIsolatedTestApp(t)
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()
	app.SetLanguage("zh-CN")
	app.LeftDockOpen.Set(true)
	app.LeftSidebarWidth.Set(312)
	app.LeftFilerSplitPct.Set(44)
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-md", Name: "mydesk://172.21.5.228", URI: "mydesk://:pw@172.21.5.228:21119", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-rdp", Name: "WinServer-Prod", URI: "rdp://zhb@172.21.5.228:3389", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-vnc", Name: "vnc://172.20.7.96", URI: "vnc://172.20.7.96:5900", BadgeHex: "#06b6d4", DefaultMode: ViewModeDesktop},
		{ID: "bm-ssh", Name: "Core-Router-SSH", URI: "ssh://root@10.192.168.139:22", BadgeHex: "#10b981", DefaultMode: ViewModeVT},
		{ID: "bm-s3", Name: "Artifact-Vault-S3", URI: "s3://releases@s3.amazonaws.com", BadgeHex: "#f59e0b", DefaultMode: ViewModeVFS},
	})
	app.MovePanelToZone(PanelExplorer, ZoneLeftTop)
	app.RevealPanel(PanelExplorer)
	app.MovePanelToZone(PanelFiler, ZoneLeftBottom)
	app.RevealPanel(PanelFiler)
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(320)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("all")

	uri := fmt.Sprintf("mydesk://:Filer%%23Multi9%%21@%s", listenAddr)
	tab := app.OpenProtocolSessionAsync("MyDesk · Lab-Node", uri, ProtocolAccentHexForURI(uri), ViewModeDesktop, nil, nil)

	waitUntilCondition(t, tt, 5*time.Second, "MyDesk connected & Remote Filer populated", func() bool {
		return !tab.Connecting.Peek() && app.IsRemoteFiler() && len(app.FilerItems.Peek()) >= 4
	})
	tt.Advance(60 * time.Millisecond)

	// 1. Live GUI Click-Through: Click checkboxes on TWO folders + ONE file!
	for _, itemName := range []string{"folder_alpha", "folder_beta", "report.txt"} {
		if err := tt.Click("Toggle Select " + itemName); err != nil {
			t.Fatalf("Click checkbox for %s failed: %v", itemName, err)
		}
		tt.Advance(30 * time.Millisecond)
	}
	if app.SelectedFiles.PeekLen() != 3 {
		t.Fatalf("expected 3 items (2 folders + 1 file) selected in Filer, got %d", app.SelectedFiles.PeekLen())
	}
	if !tt.HasText(fmt.Sprintf(app.T("filer.sel_count_fmt"), 3)) {
		t.Fatal("expected live Multi-Selection Batch Action Strip (3 items selected) to appear in GUI")
	}

	// Optional manual screenshot 12 when MYTERM_MANUAL_SHOTS_DIR is set!
	if shotsDir := strings.TrimSpace(os.Getenv("MYTERM_MANUAL_SHOTS_DIR")); shotsDir != "" {
		app.SetLanguage("en-US")
		if app.IsSnippetBilingualEnabled() {
			app.ToggleSnippetBilingualMode()
		}
		tt.Advance(60 * time.Millisecond)
		exportManualShot(t, tt, shotsDir, "12_explorer_protocol_icons_and_filer_multiselect.png")
		app.SetLanguage("zh-CN")
		tt.Advance(30 * time.Millisecond)
	}

	// 2. Batch Multi-Item Download (2 recursive folders + 1 file) -> verify every nested file arrives intact!
	selTargets := app.SelectedTargetFilerItems()
	if len(selTargets) != 3 {
		t.Fatalf("expected 3 SelectedTargetFilerItems, got %d", len(selTargets))
	}
	if _, err := app.BatchDownloadItemsToLocalDir(selTargets, localDownloadDst); err != nil {
		t.Fatalf("BatchDownloadItemsToLocalDir: %v", err)
	}
	waitUntilCondition(t, tt, 5*time.Second, "Batch download of 2 folders + 1 file completed", func() bool {
		b1, e1 := os.ReadFile(filepath.Join(localDownloadDst, "folder_alpha", "sub", "deep.txt"))
		b2, e2 := os.ReadFile(filepath.Join(localDownloadDst, "folder_beta", "beta.cfg"))
		b3, e3 := os.ReadFile(filepath.Join(localDownloadDst, "report.txt"))
		return e1 == nil && string(b1) == "DEEP-ALPHA-PAYLOAD" &&
			e2 == nil && string(b2) == "port=21119\n" &&
			e3 == nil && bytes.Equal(b3, reportBytes)
	})

	// 3. Multi-Select Built-In Visual File Picker Click-Through: upload 1 folder + 1 file in a single dialog!
	var uploadedDone atomic.Bool
	app.OpenVisualMultiPicker(app.TP("picker.multi_upload_title"), localUploadSrc, func(chosen []string) {
		go func() {
			_, _ = app.BatchUploadLocalPaths(chosen)
			uploadedDone.Store(true)
		}()
	})
	tt.Advance(50 * time.Millisecond)
	if err := tt.Click("Picker Toggle up_bundle"); err != nil {
		t.Fatalf("Click Picker Toggle up_bundle failed: %v", err)
	}
	if err := tt.Click("Picker Toggle up_note.md"); err != nil {
		t.Fatalf("Click Picker Toggle up_note.md failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	confirmBtnLbl := fmt.Sprintf(app.T("picker.confirm_multi_fmt"), 2)
	if err := tt.Click(confirmBtnLbl); err != nil {
		t.Fatalf("Click multi-picker confirm button %q failed: %v", confirmBtnLbl, err)
	}
	waitUntilCondition(t, tt, 5*time.Second, "Batch multi-upload of folder + file arrived on remote MyDesk VFS", func() bool {
		if !uploadedDone.Load() {
			return false
		}
		b1, e1 := os.ReadFile(filepath.Join(remoteRoot, "up_bundle", "firmware.bin"))
		b2, e2 := os.ReadFile(filepath.Join(remoteRoot, "up_note.md"))
		return e1 == nil && string(b1) == "FW-V150" && e2 == nil && string(b2) == "# Upload Note\n"
	})

	// 4. Create New Empty File via GUI `+ File` footer button
	if err := tt.Click(app.T("filer.new_file_short")); err != nil {
		t.Fatalf("Click '+ 文件' button failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	app.FilerPro.NewFileName.Set("created_via_gui.yaml")
	tt.Advance(20 * time.Millisecond)
	if err := tt.Click(app.TP("filer.create")); err != nil {
		t.Fatalf("Click Create button for new file failed: %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "created_via_gui.yaml exists on remote VFS", func() bool {
		_, sErr := os.Stat(filepath.Join(remoteRoot, "created_via_gui.yaml"))
		return sErr == nil
	})

	// 5. Cross-FS Copy & Paste (copy remote folder_beta -> switch Filer to Local dir -> Paste!)
	localPasteDir := t.TempDir()
	app.ClearFilerSelection()
	app.RefreshFiler("/")
	waitUntilCondition(t, tt, 3*time.Second, "Remote root refreshed", func() bool {
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "folder_beta" {
				app.SelectedFiles.Replace(it.Path)
				return true
			}
		}
		return false
	})
	if n := app.CopySelectedFilerItems(false); n != 1 {
		t.Fatalf("expected CopySelectedFilerItems to copy 1 folder, got %d", n)
	}
	app.BindFilerToLocal(localPasteDir)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click(app.T("filer.paste_here")); err != nil {
		t.Fatalf("Click Paste Here button failed: %v", err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "Cross-FS Remote->Local folder paste completed", func() bool {
		b, rErr := os.ReadFile(filepath.Join(localPasteDir, "folder_beta", "beta.cfg"))
		return rErr == nil && string(b) == "port=21119\n"
	})

	// Switch back to Remote VFS
	app.BindActiveTabVFS()
	waitUntilCondition(t, tt, 3*time.Second, "Re-bound to Remote VFS", func() bool {
		return app.IsRemoteFiler() && len(app.FilerItems.Peek()) >= 5
	})

	// 6. Pure-Go Cross-Platform `.zip` Pack + Extract + Zip-Slip Security Guard!
	zipOut := filepath.Join(t.TempDir(), "selected_bundle.zip")
	var packTargets []FilerItem
	for _, it := range app.FilerItems.Peek() {
		if it.Name == "folder_alpha" || it.Name == "report.txt" {
			packTargets = append(packTargets, it)
		}
	}
	if err := app.PackFilerItemsToLocalZip(packTargets, zipOut); err != nil {
		t.Fatalf("PackFilerItemsToLocalZip: %v", err)
	}
	extractVerifyDir := t.TempDir()
	app.BindFilerToLocal(extractVerifyDir)
	if err := app.ExtractLocalZipToFilerDir(zipOut, extractVerifyDir); err != nil {
		t.Fatalf("ExtractLocalZipToFilerDir: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(extractVerifyDir, "folder_alpha", "sub", "deep.txt")); err != nil || string(got) != "DEEP-ALPHA-PAYLOAD" {
		t.Fatalf("unexpected extracted deep.txt: %q err=%v", string(got), err)
	}

	// Verify Zip-Slip archive (`../../evil.sh`) is strictly rejected without writing outside destDir!
	maliciousZip := filepath.Join(t.TempDir(), "malicious.zip")
	mf, err := os.Create(maliciousZip)
	if err != nil {
		t.Fatal(err)
	}
	mzw := zip.NewWriter(mf)
	mw, _ := mzw.Create("../../evil_escape.txt")
	_, _ = mw.Write([]byte("pwn"))
	_ = mzw.Close()
	_ = mf.Close()
	if err := app.ExtractLocalZipToFilerDir(maliciousZip, extractVerifyDir); err == nil || !strings.Contains(err.Error(), "zip-slip blocked") {
		t.Fatalf("expected Zip-Slip guard error, got %v", err)
	}

	// 7. Properties & Streaming SHA-256 Checksum Modal over Remote VFS
	app.BindActiveTabVFS()
	waitUntilCondition(t, tt, 3*time.Second, "Remote VFS ready for SHA-256 properties", func() bool {
		return app.IsRemoteFiler() && len(app.FilerItems.Peek()) >= 5
	})
	var reportItem FilerItem
	for _, it := range app.FilerItems.Peek() {
		if it.Name == "report.txt" {
			reportItem = it
			break
		}
	}
	app.OpenFilerPropertiesModal([]FilerItem{reportItem})
	wantSHA := ComputeBytesSHA256Hex(reportBytes)
	waitUntilCondition(t, tt, 3*time.Second, "Remote SHA-256 computed in Properties Modal", func() bool {
		snap := app.FilerPro.PropsSnap.Peek()
		return !snap.Computing && snap.SHA256Hex == wantSHA && snap.TotalBytes == int64(len(reportBytes))
	})
	app.FilerPro.PropsOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 8. Safe Delete Confirmation Guard + Back/Forward Directory History
	for _, it := range app.FilerItems.Peek() {
		if it.Name == "scratch.tmp" {
			app.SelectedFiles.Replace(it.Path)
			break
		}
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.TP("filer.delete")); err != nil {
		t.Fatalf("Click Filer Trash icon failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	// File MUST still exist before clicking Confirm Delete!
	if _, err := os.Stat(filepath.Join(remoteRoot, "scratch.tmp")); err != nil {
		t.Fatal("scratch.tmp was deleted prematurely without user confirmation!")
	}
	if err := tt.Click(app.TP("filer.confirm_del_btn")); err != nil {
		t.Fatalf("Click Confirm Delete button failed: %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "Confirmed delete removed scratch.tmp", func() bool {
		if _, sErr := os.Stat(filepath.Join(remoteRoot, "scratch.tmp")); !os.IsNotExist(sErr) {
			return false
		}
		if app.FilerLoading.Peek() {
			return false
		}
		for _, it := range app.FilerItems.Peek() {
			if it.Name == "scratch.tmp" {
				return false
			}
		}
		return true
	})

	// Navigate into /folder_alpha -> Back -> Forward
	app.RefreshFiler("/folder_alpha")
	waitUntilCondition(t, tt, 3*time.Second, "Entered /folder_alpha", func() bool {
		return app.FilerDir.Peek() == "/folder_alpha" && app.FilerPro.CanBack.Peek()
	})
	if err := tt.Click(app.T("filer.nav_back")); err != nil {
		t.Fatalf("Click Filer Back button failed: %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "Navigated Back to /", func() bool {
		return app.FilerDir.Peek() == "/" && app.FilerPro.CanForward.Peek()
	})
	if err := tt.Click(app.T("filer.nav_forward")); err != nil {
		t.Fatalf("Click Filer Forward button failed: %v", err)
	}
	waitUntilCondition(t, tt, 3*time.Second, "Navigated Forward to /folder_alpha", func() bool {
		return app.FilerDir.Peek() == "/folder_alpha"
	})
	_ = ui.KeyEscape
}
