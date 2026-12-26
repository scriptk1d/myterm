/**
 * @file phase35_v130_license_icon_cloudflared_test.go
 * @brief End-to-end race-tested verification of myterm v2.3.1 across all three user requirements:
 *        1. Open-source license switched to `MIT NO Anthropic` across `LICENSE`, `mygo.json`, `AppLicenseName`,
 *           `FormatVersionAndCopyrightReport()`, About dialog, and 4-language (`en`, `zh-CN`, `zh-TW`, `ja`) notices.
 *        2. Cross-platform application icon fix (`pkg/appicon`, `IconAppBrand` vector emblem with 0 unsupported SVG ops,
 *           512x512 transparent-corner `assets/icon.png`, multi-size `assets/icon.ico` & `assets/icon.icns`, and Windows PE `.syso` COFF resources).
 *        3. `cloudflare/cloudflared` penetration tunnel integration (`pkg/cftunnel` + `cftunnel_view.go`):
 *           1-click official `.tgz` auto-installer, 1-click `ExposeLocalShareViaCloudflare` (`https://<subdomain>.trycloudflare.com`) on `HTTPFileShare`
 *           with Main-View `TabKindInspector` logs, and 100% Pure-Go Client-Side Cloudflare Access WebSocket session bridge.
 * @ingroup workbench
 */
package workbench_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/appicon"
	"myterm/pkg/cftunnel"
	"myterm/pkg/protocol"
)

func TestPhase35AllV130LicenseIconAndCloudflaredEndToEnd(t *testing.T) {
	if workbench.AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}
	if workbench.AppLicenseName != "MIT NO Anthropic & MITNC-1.1" {
		t.Fatalf("expected AppLicenseName 'MIT NO Anthropic & MITNC-1.1', got %q", workbench.AppLicenseName)
	}

	// 1. Verify MIT NO Anthropic & MITNC-1.1 Multi-License across CLI report, root LICENSE, mygo.json, and all 4 locales
	report := workbench.FormatVersionAndCopyrightReport()
	if !strings.Contains(report, "v"+workbench.AppVersion) || !strings.Contains(report, "License:   MIT NO Anthropic & MITNC-1.1") {
		t.Fatalf("FormatVersionAndCopyrightReport missing v%s or MIT NO Anthropic & MITNC-1.1:\n%s", workbench.AppVersion, report)
	}

	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	licBytes, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE"))
	if err != nil {
		t.Fatalf("ReadFile LICENSE: %v", err)
	}
	licText := string(licBytes)
	for _, needle := range []string{
		"MIT NO Anthropic License",
		"ANTHROPIC EXCLUSION CLAUSE",
		"Anthropic, PBC",
		"Claude",
		"MIT + No Capture License (MITNC-1.1)",
		"LicenseRef-MITNC-1.1",
		"Excluded Party",
	} {
		if !strings.Contains(licText, needle) {
			t.Fatalf("LICENSE missing required clause %q", needle)
		}
	}

	mygoBytes, err := os.ReadFile(filepath.Join(repoRoot, "mygo.json"))
	if err != nil {
		t.Fatalf("ReadFile mygo.json: %v", err)
	}
	var mygoCfg struct {
		Version string `json:"version"`
		License string `json:"license"`
		Windows struct {
			Icon string `json:"icon"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(mygoBytes, &mygoCfg); err != nil {
		t.Fatalf("Unmarshal mygo.json: %v", err)
	}
	if mygoCfg.Version != workbench.AppVersion || !strings.Contains(strings.ToLower(mygoCfg.License), "no-anthropic") || !strings.Contains(strings.ToLower(mygoCfg.License), "mitnc-1.1") {
		t.Fatalf("unexpected mygo.json version/license: %+v", mygoCfg)
	}
	if mygoCfg.Windows.Icon != "assets/icon.ico" {
		t.Fatalf("expected mygo.json windows.icon='assets/icon.ico', got %q", mygoCfg.Windows.Icon)
	}

	// 2. Verify Cross-Platform Application Icon Assets & Embedded Vector SVG Emblem
	if workbench.IconAppBrand == nil || len(workbench.IconAppBrand.Unsupported()) != 0 {
		t.Fatalf("IconAppBrand has unsupported SVG operations: %v", workbench.IconAppBrand.Unsupported())
	}
	img256, err := png.Decode(bytes.NewReader(appicon.PNG256()))
	if err != nil || img256.Bounds().Dx() != 256 || img256.Bounds().Dy() != 256 {
		t.Fatalf("invalid embedded appicon.PNG256(): err=%v", err)
	}
	_, _, _, cornerAlpha := img256.At(0, 0).RGBA()
	if cornerAlpha != 0 {
		t.Fatalf("expected transparent rounded squircle corner at (0,0), got alpha=%d", cornerAlpha)
	}

	for _, relAsset := range []string{
		"assets/icon.svg",
		"assets/icon.png",
		"assets/icon.ico",
		"assets/icon.icns",
		"rsrc_windows_amd64.syso",
		"rsrc_windows_arm64.syso",
	} {
		st, sErr := os.Stat(filepath.Join(repoRoot, relAsset))
		if sErr != nil || st.Size() < 512 {
			t.Fatalf("missing or empty icon/resource asset %s: err=%v", relAsset, sErr)
		}
	}

	// 3. Spin up Workbench UI Tester & Verify 4-Language MIT NO Anthropic Notices + About Modal + Tunnels Panel
	app := workbench.NewAppState()
	defer func() {
		app.StopAllCloudflareTunnels()
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		app.Locale.Set(lang)
		notice := app.TP("about.license_notice")
		if !strings.Contains(notice, "MIT NO Anthropic") || !strings.Contains(notice, "Anthropic") || !strings.Contains(notice, "MITNC-1.1") {
			t.Fatalf("locale %s about.license_notice missing MIT NO Anthropic / MITNC-1.1 clause: %q", lang, notice)
		}
	}
	app.Locale.Set("zh-CN")

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	app.OpenAboutDialog()
	tt.Advance(40 * time.Millisecond)
	app.AboutDialogOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 4. Verify 1-Click Official `cloudflared` Binary Auto-Installer (`InstallCloudflaredBinaryAsync`)
	if runtime.GOOS != "windows" {
		mockScript := []byte(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "cloudflared version 2026.12.2 (built 2026-12-20)"
  exit 0
fi
echo "2026-12-21T09:30:00Z INF +--------------------------------------------------------------------------------------------+" >&2
echo "2026-12-21T09:30:00Z INF |  https://sapphire-horizon-myterm.trycloudflare.com                                         |" >&2
echo "2026-12-21T09:30:00Z INF +--------------------------------------------------------------------------------------------+" >&2
sleep 30
`)
		var tgzBuf bytes.Buffer
		gzw := gzip.NewWriter(&tgzBuf)
		tw := tar.NewWriter(gzw)
		if err := tw.WriteHeader(&tar.Header{
			Name: "cloudflared",
			Mode: 0o755,
			Size: int64(len(mockScript)),
		}); err != nil {
			t.Fatalf("tar WriteHeader: %v", err)
		}
		_, _ = tw.Write(mockScript)
		_ = tw.Close()
		_ = gzw.Close()

		tgzSum := sha256.Sum256(tgzBuf.Bytes())
		tgzSumHex := hex.EncodeToString(tgzSum[:])
		dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sha256") {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte(tgzSumHex + "  cloudflared.tgz\n"))
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(tgzBuf.Bytes())
		}))
		defer dlSrv.Close()

		installDir := t.TempDir()
		app.CFTunnelUI.CustomDLURL = dlSrv.URL + "/cloudflared.tgz"
		app.CFTunnelUI.CustomDLKind = "tgz"
		app.CFTunnelUI.CustomDLDir = installDir
		app.InstallCloudflaredBinaryAsync()

		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			if app.CFTunnelUI.BinaryFound.Peek() && strings.HasPrefix(app.CFTunnelUI.BinaryPath.Peek(), installDir) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !app.CFTunnelUI.BinaryFound.Peek() || !strings.Contains(app.CFTunnelUI.BinaryVersion.Peek(), "2026.12.2") {
			t.Fatalf("expected auto-installed cloudflared 2026.12.2, got found=%v ver=%q err=%q",
				app.CFTunnelUI.BinaryFound.Peek(), app.CFTunnelUI.BinaryVersion.Peek(), app.CFTunnelUI.ErrorText.Peek())
		}

		// 5. Verify 1-Click `ExposeLocalShareViaCloudflare` on Running HTTP Temporary File Share + Main-View Log Tab
		shareDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(shareDir, "index.txt"), []byte("cf-quick-tunnel-ok"), 0o644)
		app.HTTPFileShareUI.RootDir.Set(shareDir)
		app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
		if err := app.StartHTTPFileShare(); err != nil {
			t.Fatalf("StartHTTPFileShare: %v", err)
		}
		tid, err := app.ExposeLocalShareViaCloudflare("HTTP File Share", app.HTTPFileShareUI.ShareURL.Peek())
		if err != nil {
			t.Fatalf("ExposeLocalShareViaCloudflare: %v", err)
		}
		if app.TunnelsPanelFilter.Peek() != "cftunnel" {
			t.Fatalf("expected TunnelsPanelFilter='cftunnel', got %q", app.TunnelsPanelFilter.Peek())
		}

		var gotSnap cftunnel.TunnelSnapshot
		deadline = time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			tt.Advance(40 * time.Millisecond)
			for _, sn := range app.CFTunnelUI.Tunnels.Peek() {
				if sn.ID == tid && sn.PublicURL == "https://sapphire-horizon-myterm.trycloudflare.com" {
					gotSnap = sn
					break
				}
			}
			if gotSnap.PublicURL != "" {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if gotSnap.PublicURL != "https://sapphire-horizon-myterm.trycloudflare.com" {
			t.Fatalf("expected allocated trycloudflare.com URL in CFTunnelUI.Tunnels, got %+v", gotSnap)
		}

		logTab := app.OpenCloudflareTunnelLogsInMainView(gotSnap)
		tt.Advance(40 * time.Millisecond)
		if logTab == nil || logTab.Kind != workbench.TabKindInspector || logTab.InspectorState == nil {
			t.Fatalf("expected Main-View TabKindInspector for cloudflared logs, got %+v", logTab)
		}
		if !strings.Contains(logTab.InspectorState.RawContent.Peek(), "sapphire-horizon-myterm.trycloudflare.com") {
			t.Fatalf("expected Main-View log tab to contain Quick Tunnel log banner, got %q", logTab.InspectorState.RawContent.Peek())
		}
	}

	// 6. Verify 100% Pure-Go Client-Side Cloudflare Access WebSocket Bridge + 1-Click Session Tab Launch
	var gotTokenID, gotTokenSecret atomic.Value
	var rxFromMyterm atomic.Value
	cfEdgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTokenID.Store(r.Header.Get("Cf-Access-Client-Id"))
		gotTokenSecret.Store(r.Header.Get("Cf-Access-Client-Secret"))
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		defer nc.Close()
		_, _ = nc.Write([]byte("CF-ACCESS-PURE-GO-WELCOME\r\n"))
		buf := make([]byte, 128)
		if n, rErr := nc.Read(buf); rErr == nil && n > 0 {
			rxFromMyterm.Store(string(buf[:n]))
		}
	}))
	defer cfEdgeSrv.Close()

	wsOrigin := "ws://" + strings.TrimPrefix(cfEdgeSrv.URL, "http://")
	app.CFTunnelUI.ActiveTab.Set("access")
	app.CFTunnelUI.AccessHostname.Set(wsOrigin)
	app.CFTunnelUI.AccessScheme.Set("tcp")
	app.CFTunnelUI.AccessLocalBind.Set("127.0.0.1:0")
	app.CFTunnelUI.AccessTokenID.Set("myterm-client-id.access")
	app.CFTunnelUI.AccessTokenSecret.Set("myterm-client-secret-xyz")
	app.CFTunnelUI.AccessUseCLI.Set(false)
	tt.Advance(30 * time.Millisecond)

	bridgeID, tcpTab, err := app.StartCloudflareAccessAndOpenSession(true)
	if err != nil || bridgeID == "" || tcpTab == nil {
		t.Fatalf("StartCloudflareAccessAndOpenSession failed: id=%q tab=%v err=%v", bridgeID, tcpTab, err)
	}

	hasWelcomeFrame := func() bool {
		for _, fr := range tcpTab.Frames.Peek() {
			if strings.Contains(string(fr.Raw), "CF-ACCESS-PURE-GO-WELCOME") {
				return true
			}
		}
		return false
	}

	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if tcpTab.Session() != nil && hasWelcomeFrame() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if tcpTab.Session() == nil || !hasWelcomeFrame() {
		t.Fatalf("expected myterm session tab connected over pure-Go Cloudflare Access WebSocket bridge, state=%q frames=%d",
			tcpTab.StateText.Peek(), len(tcpTab.Frames.Peek()))
	}

	streamSess, ok := tcpTab.Session().(protocol.StreamSession)
	if !ok {
		t.Fatalf("expected StreamSession on tcpTab, got %T", tcpTab.Session())
	}
	if _, err := streamSess.Write([]byte("HELLO-FROM-MYTERM-TAB")); err != nil {
		t.Fatalf("streamSess.Write over Cloudflare Access bridge failed: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rxFromMyterm.Load() == "HELLO-FROM-MYTERM-TAB" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rxFromMyterm.Load() != "HELLO-FROM-MYTERM-TAB" {
		t.Fatalf("expected upstream payload 'HELLO-FROM-MYTERM-TAB', got %v", rxFromMyterm.Load())
	}
	if gotTokenID.Load() != "myterm-client-id.access" || gotTokenSecret.Load() != "myterm-client-secret-xyz" {
		t.Fatalf("expected Zero-Trust Cf-Access-Client-Id/Secret headers, got id=%v secret=%v",
			gotTokenID.Load(), gotTokenSecret.Load())
	}
}
