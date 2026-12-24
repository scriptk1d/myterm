/**
 * @file phase47_v141_deep_optimization_test.go
 * @brief Comprehensive verification suite for `myterm v1.42.0` covering macOS CoreGraphics pixel unswizzling,
 *        Windows zero-popup `CREATE_NO_WINDOW` enforcement, zero-alloc MyDesk dirty-tile codec & file-clipboard
 *        progress/symlink safety, WebShare/HTTPFileShare CSP/CWE-601/HMAC-cookie/429-rate-limit hardening,
 *        100% pure English localization, and live-GUI input focus retention under concurrent background signal ticks.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"image"
	"image/color"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/batchrun"
	"myterm/pkg/httpfileshare"
	"myterm/pkg/mydesk"
	"myterm/pkg/pathdiag"
	"myterm/pkg/webshare"
)

func TestPhase47CoreGraphicsPixelConverterAndZeroAllocReuse(t *testing.T) {
	const w, h = 64, 32
	const stride = (w + 4) * 4 // Padded Retina row stride (272 bytes/row > 256 bytes/row)

	// 1. macOS native BGRA (kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst = 0x2002)
	bgra := make([]byte, h*stride)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := y*stride + x*4
			bgra[off+0] = uint8(30 + x)  // B
			bgra[off+1] = uint8(80 + y)  // G
			bgra[off+2] = uint8(190)     // R
			bgra[off+3] = uint8(200)     // Premultiplied A (normalized to 0xFF for opaque desktop stream)
		}
	}

	const macNativeBitmapInfo uint32 = (2 << 12) | 2
	rgba, err := webshare.ConvertCoreGraphicsPixelBufferToRGBA(bgra, w, h, stride, macNativeBitmapInfo, nil)
	if err != nil {
		t.Fatalf("ConvertCoreGraphicsPixelBufferToRGBA BGRA failed: %v", err)
	}
	got := rgba.RGBAAt(12, 7)
	want := color.RGBA{R: 190, G: 87, B: 42, A: 255}
	if got != want {
		t.Fatalf("BGRA unswizzle mismatch at (12,7): got %+v, want %+v", got, want)
	}

	// 2. Verify zero heap allocations when reusing destination *image.RGBA
	allocs := testing.AllocsPerRun(50, func() {
		out, cErr := webshare.ConvertCoreGraphicsPixelBufferToRGBA(bgra, w, h, stride, macNativeBitmapInfo, rgba)
		if cErr != nil || out != rgba {
			t.Fatalf("expected in-place reuse of dst *image.RGBA, err=%v", cErr)
		}
	})
	if allocs > 0 {
		t.Fatalf("expected 0 heap allocations on in-place CoreGraphics RGBA conversion, got %.1f", allocs)
	}

	// 3. Big-endian ARGB (0x4002)
	argb := make([]byte, w*h*4)
	argb[0], argb[1], argb[2], argb[3] = 0xFF, 0x11, 0x22, 0x33
	outARGB, err := webshare.ConvertCoreGraphicsPixelBufferToRGBA(argb, w, h, w*4, (4<<12)|2, nil)
	if err != nil || outARGB.RGBAAt(0, 0) != (color.RGBA{R: 0x11, G: 0x22, B: 0x33, A: 0xFF}) {
		t.Fatalf("ARGB unswizzle mismatch: err=%v px=%+v", err, outARGB.RGBAAt(0, 0))
	}
}

func TestPhase47WindowsCreateNoWindowEnforcement(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	for _, rel := range []string{
		"pkg/sysfallback/proc_windows.go",
		"pkg/cftunnel/proc_windows.go",
		"pkg/webshare/screencap_windows.go",
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", rel, err)
		}
		txt := string(raw)
		if !strings.Contains(txt, "HideWindow") || !strings.Contains(txt, "0x08000000") {
			t.Fatalf("%s must enforce both HideWindow: true and CREATE_NO_WINDOW (0x08000000)", rel)
		}
	}

	// Verify all cross-platform background exec.CommandContext call sites configure hidden subprocess windows
	for _, rel := range []string{
		"internal/workbench/netdiag_view.go",
		"internal/workbench/ops_manager.go",
		"internal/workbench/os_clipboard_sync.go",
		"internal/workbench/playbook_view.go",
		"pkg/cftunnel/access_ws.go",
		"pkg/cftunnel/binary.go",
		"pkg/cftunnel/supervisor.go",
		"pkg/mydesk/shell.go",
		"pkg/oskeychain/keychain.go",
		"pkg/rsyncctl/rsyncctl.go",
		"pkg/sysfallback/host_exec.go",
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", rel, err)
		}
		txt := string(raw)
		if !strings.Contains(txt, "HideSubprocessWindow") && !strings.Contains(txt, "hideConsoleWindow") {
			t.Fatalf("%s invokes exec.CommandContext without HideSubprocessWindow/hideConsoleWindow", rel)
		}
	}
}

func TestPhase47MyDeskZeroAllocDeltaCodecAndClipboardSymlinkSafety(t *testing.T) {
	enc := mydesk.NewFrameDeltaEncoder()
	frame1 := image.NewRGBA(image.Rect(0, 0, 320, 192))
	frame2 := image.NewRGBA(image.Rect(0, 0, 320, 192))
	for i := 0; i < len(frame1.Pix); i += 4 {
		frame1.Pix[i+0] = 24
		frame1.Pix[i+1] = 36
		frame1.Pix[i+2] = 52
		frame1.Pix[i+3] = 255
	}
	copy(frame2.Pix, frame1.Pix)

	keyPkt, dirty, total, err := enc.Encode(frame1, nil, 320, 192, true, "lossless", 80)
	if err != nil || dirty != total || len(keyPkt) == 0 {
		t.Fatalf("keyframe encode failed: err=%v dirty=%d/%d", err, dirty, total)
	}

	// Stationary frame must emit nil packet and allocate 0 bytes
	idleAllocs := testing.AllocsPerRun(30, func() {
		pkt, d, _, eErr := enc.Encode(frame2, nil, 320, 192, false, "lossless", 80)
		if eErr != nil || d != 0 || pkt != nil {
			t.Fatalf("expected nil delta packet on unchanged desktop, got d=%d len=%d err=%v", d, len(pkt), eErr)
		}
	})
	if idleAllocs > 0 {
		t.Fatalf("expected 0 heap allocations on idle desktop delta scan, got %.1f", idleAllocs)
	}

	// Mutate one 64x64 tile and verify double-buffered ApplyFramePatchInto decodes with 0 heap allocations!
	frame2.SetRGBA(10, 10, color.RGBA{R: 250, G: 120, B: 40, A: 255})
	deltaPkt, dirtyDelta, _, err := enc.Encode(frame2, nil, 320, 192, false, "lossless", 80)
	if err != nil || dirtyDelta != 1 || len(deltaPkt) == 0 {
		t.Fatalf("expected 1 dirty tile delta packet, got dirty=%d err=%v", dirtyDelta, err)
	}

	dstA := image.NewRGBA(image.Rect(0, 0, 320, 192))
	prevImg, _, err := mydesk.ApplyFramePatchInto(nil, nil, keyPkt)
	if err != nil {
		t.Fatalf("keyframe decode failed: %v", err)
	}
	decodeAllocs := testing.AllocsPerRun(30, func() {
		out, nTiles, dErr := mydesk.ApplyFramePatchInto(dstA, prevImg, deltaPkt)
		if dErr != nil || nTiles != 1 || out != dstA {
			t.Fatalf("ApplyFramePatchInto failed: nTiles=%d err=%v", nTiles, dErr)
		}
	})
	if decodeAllocs > 0 {
		t.Fatalf("expected 0 heap allocations in pooled ApplyFramePatchInto, got %.1f", decodeAllocs)
	}
	if got := dstA.RGBAAt(10, 10); got.R != 250 || got.G != 120 || got.B != 40 {
		t.Fatalf("decoded pixel mismatch: %+v", got)
	}

	// Verify HostServer OfferHostFilesToViewers safely skips top-level & nested symlinks without failing
	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "config.yaml")
	_ = os.WriteFile(realFile, []byte("port: 21119\n"), 0o600)
	symLink := filepath.Join(tmpDir, "escape_link")
	_ = os.Symlink("/etc/passwd", symLink)

	hs := mydesk.NewHostServer()
	defer hs.Stop()
	cnt, err := hs.OfferHostFilesToViewers([]string{symLink, realFile})
	if err != nil || cnt != 1 {
		t.Fatalf("expected symlink to be skipped and 1 regular file staged, got cnt=%d err=%v", cnt, err)
	}
}

func TestPhase47WebAndFileShareSecurityHeadersOpenRedirectAndPINLockout(t *testing.T) {
	// 1. HTTP File Share: CSP + X-Frame-Options + CWE-601 //evil open-redirect prevention + 429 PIN brute-force lockout
	fsSrv := httpfileshare.NewServer()
	defer fsSrv.Stop()
	shareDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(shareDir, "readme.txt"), []byte("hello-v141"), 0o644)

	fsURL, err := fsSrv.Start(httpfileshare.Config{
		BindAddr:          "127.0.0.1:0",
		AllowPortFallback: true,
		RootDir:           shareDir,
		AccessPIN:         "948271",
	})
	if err != nil {
		t.Fatalf("httpfileshare.Start: %v", err)
	}
	u, _ := url.Parse(fsURL)
	localBase := "http://127.0.0.1:" + u.Port()

	noRedirClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Verify CWE-601 protocol-relative open redirect (`next=//evil.example.com`) is sanitized to `/`
	form := url.Values{"pin": {"948271"}, "next": {"//evil.example.com/phish"}}
	resp, err := noRedirClient.PostForm(localBase+"/__api/login", form)
	if err != nil {
		t.Fatalf("POST /__api/login: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers on httpfileshare: %+v", resp.Header)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("CWE-601 open redirect was NOT neutralized: Location=%q, want %q", loc, "/")
	}

	// Verify 8 consecutive wrong PIN attempts trigger HTTP 429 Too Many Requests
	var lastCode int
	for i := 0; i < 9; i++ {
		r, rErr := noRedirClient.Get(fmt.Sprintf("%s/?pin=00000%d", localBase, i))
		if rErr != nil {
			t.Fatalf("GET wrong pin #%d: %v", i, rErr)
		}
		lastCode = r.StatusCode
		_ = r.Body.Close()
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 after 8 wrong PIN attempts on httpfileshare, got %d", lastCode)
	}

	// 2. WebShare Streamer: HMAC-signed cookie (never leaks raw PIN) + CSP + 429 brute-force lockout
	ws := webshare.NewStreamer()
	defer ws.Stop()
	secretPIN := "731905"
	wsURL, err := ws.Start(webshare.Config{
		BindAddr:          "127.0.0.1:0",
		AllowPortFallback: true,
		FPS:               4,
		AccessPIN:         secretPIN,
		Provider: func() (*image.RGBA, string, error) {
			return image.NewRGBA(image.Rect(0, 0, 64, 48)), "TestScreen", nil
		},
	})
	if err != nil {
		t.Fatalf("webshare.Start: %v", err)
	}
	wu, _ := url.Parse(wsURL)
	localWS := "http://127.0.0.1:" + wu.Port() + wu.Path

	okResp, err := noRedirClient.Get(localWS + "?pin=" + secretPIN)
	if err != nil {
		t.Fatalf("GET webshare with valid PIN: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with valid PIN, got %d", okResp.StatusCode)
	}
	if okResp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(okResp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers on webshare: %+v", okResp.Header)
	}
	var authCookie *http.Cookie
	for _, ck := range okResp.Cookies() {
		if ck.Name == "myterm_share_pin" {
			authCookie = ck
		}
	}
	if authCookie == nil || authCookie.Value == "" || authCookie.Value == secretPIN {
		t.Fatalf("webshare cookie must be HMAC-signed and never equal raw PIN: %+v", authCookie)
	}

	var wsLastCode int
	for i := 0; i < 9; i++ {
		r, rErr := noRedirClient.Get(fmt.Sprintf("%s?pin=bad%d", localWS, i))
		if rErr != nil {
			t.Fatalf("GET webshare wrong pin #%d: %v", i, rErr)
		}
		wsLastCode = r.StatusCode
		_ = r.Body.Close()
	}
	if wsLastCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 after 8 wrong PIN attempts on webshare, got %d", wsLastCode)
	}
}

func TestPhase47LiveGUIFocusRetentionUnderSignalStormAndPureEnglishAudit(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.MovePanelToZone(PanelQuickBar, ZoneLeftBottom)
	app.RevealPanel(PanelQuickBar)
	tt.Advance(45 * time.Millisecond)

	// 1. Expand QuickBar collapsible filter strip and verify bilingual toggle pill renders "ZH/EN" (zero leaked CJK pill label in English UI)
	_ = tt.Click("LNX")
	tt.Advance(25 * time.Millisecond)
	if _, ok := tt.Find("ZH/EN"); !ok {
		t.Fatal("expected QuickBar bilingual pill to render localized 'ZH/EN' when locale is en-US")
	}
	if _, leaked := tt.Find("中/EN"); leaked {
		t.Fatal("unexpected hardcoded '中/EN' pill visible in en-US locale")
	}

	// 2. NetDiag (PCAP Analyzer): type HostFilter char-by-char while HostInfo ticks on EVERY keystroke
	sshTab := app.OpenLocalShellTab("Edge-Node", "#38bdf8")
	app.OpenPacketAnalyzerSplitRight(sshTab)
	app.NetDiag.HostFilter.Set("")
	tt.Advance(45 * time.Millisecond)
	if err := tt.Focus("e.g. 10.0.0.8"); err != nil {
		t.Fatalf("Focus NetDiag HostFilter failed: %v", err)
	}
	for idx, ch := range "10.24.8.99" {
		tt.Type(string(ch))
		sshTab.HostInfo.Set(HostTelemetrySnapshot{
			Hostname:    "edge-node",
			CPUUsagePct: float64(10 + idx),
			HasCPUPct:   true,
			Nets:        []HostNetInterface{{Name: "eth0", Kind: "physical", State: "UP"}},
		})
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.NetDiag.HostFilter.Peek(); got != "10.24.8.99" {
		t.Fatalf("NetDiag HostFilter lost focus during 3s HostInfo telemetry updates: got %q, want %q", got, "10.24.8.99")
	}

	// 3. Asciicast Player: type CastFilePath char-by-char while 30 Hz playback signals tick on EVERY keystroke
	app.CastUI.CastFilePath.Set("")
	app.CastUI.PlayerOpen.Set(true)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Focus("/path/to/session.cast"); err != nil {
		t.Fatalf("Focus Asciicast CastFilePath failed: %v", err)
	}
	for idx, ch := range "/tmp/audit.cast" {
		tt.Type(string(ch))
		app.CastUI.Playing.Set(true)
		app.CastUI.TotalSec.Set(60.0)
		app.CastUI.CurrentSec.Set(float64(idx) * 0.5)
		app.CastUI.TermRev.Update(func(v int) int { return v + 1 })
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.CastUI.CastFilePath.Peek(); got != "/tmp/audit.cast" {
		t.Fatalf("Asciicast CastFilePath lost focus during 30 Hz playback tick: got %q", got)
	}
	app.CastUI.PlayerOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 4. Tmux Manager: type NewSessionName char-by-char while PanePreview & Loading mutate live
	app.TmuxUI.NewSessionName.Set("")
	app.TmuxUI.Open.Set(true)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Focus(app.T("tmux.new_sess_ph")); err != nil {
		t.Fatalf("Focus Tmux NewSessionName failed: %v", err)
	}
	for idx, ch := range "prod-main" {
		tt.Type(string(ch))
		app.TmuxUI.Loading.Set(idx%2 == 0)
		app.TmuxUI.PanePreview.Set(fmt.Sprintf("pane tick %d", idx))
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.TmuxUI.NewSessionName.Peek(); got != "prod-main" {
		t.Fatalf("Tmux NewSessionName lost focus during PanePreview refresh: got %q", got)
	}
	app.TmuxUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 5. Path Diagnostics: type Target char-by-char while PingRep & Busy mutate live
	app.PathDiagUI.Target.Set("")
	app.PathDiagUI.SubTab.Set("tcping")
	app.PathDiagUI.Open.Set(true)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Focus("host:port (e.g. prod.example.com:443 or 10.0.0.10:22)"); err != nil {
		t.Fatalf("Focus PathDiag Target failed: %v", err)
	}
	for idx, ch := range "10.0.0.15:443" {
		tt.Type(string(ch))
		app.PathDiagUI.Busy.Set(idx%2 == 1)
		app.PathDiagUI.PingRep.Set(&pathdiag.TCPingReport{Target: "10.0.0.15:443", Sent: idx + 1, Received: idx + 1})
		tt.Advance(20 * time.Millisecond)
	}
	if got := app.PathDiagUI.Target.Peek(); got != "10.0.0.15:443" {
		t.Fatalf("PathDiag Target lost focus during live TCPing updates: got %q", got)
	}
	app.PathDiagUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 6. Cluster Batch Runner: type Command char-by-char while live batch Results stream in
	app.BatchUI.Command.Set("")
	app.BatchUI.Open.Set(true)
	tt.Advance(40 * time.Millisecond)
	if err := tt.Focus(app.T("batch.cmd_ph")); err != nil {
		t.Fatalf("Focus BatchUI Command failed: %v", err)
	}
	for idx, ch := range "uptime -p" {
		tt.Type(string(ch))
		app.BatchUI.Running.Set(true)
		app.BatchUI.Results.Set([]batchrun.HostResult{{Index: idx, Stdout: "up 10 days"}})
		tt.Advance(20 * time.Millisecond)
	}
	app.BatchUI.Running.Set(false)
	if got := app.BatchUI.Command.Peek(); got != "uptime -p" {
		t.Fatalf("BatchUI Command lost focus while batch results streamed in: got %q", got)
	}
	app.BatchUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)
}
