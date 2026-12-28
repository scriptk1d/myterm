package workbench

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/updater"
)

func buildPhase74TarGz(t *testing.T, innerName string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name: innerName,
		Mode: 0o755,
		Size: int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestPhase74EnvironmentAwareUpdaterDownloadInstallRestartAndScrollableChangelog(t *testing.T) {
	newPortableBin := bytes.Repeat([]byte("MYTERM_V990_PORTABLE_UPGRADED_"), 96)
	tarBytes := buildPhase74TarGz(t, "myterm-v9.9.0-linux-amd64/myterm", newPortableBin)
	rpmBytes := []byte("RPM_V990_PACKAGE_CONTENT")
	debArmBytes := []byte("DEB_V990_ARM64_PACKAGE_CONTENT")

	shaHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	sumsManifest := fmt.Sprintf(
		"%s  myterm-9.9.0-1.x86_64.rpm\n%s  myterm-v9.9.0-linux-amd64-standalone.tar.gz\n%s  myterm_9.9.0_arm64.deb\n",
		shaHex(rpmBytes), shaHex(tarBytes), shaHex(debArmBytes),
	)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"tag_name":     "v9.9.0",
				"name":         "myterm v9.9.0",
				"published_at": "2026-12-25T13:30:00Z",
				"html_url":     srvURL + "/html/v9.9.0",
				"body": "## myterm v9.9.0\n\n" +
					"100% Pure-Go, Zero-CGO (`CGO_ENABLED=0`) Cross-Platform Native GPU Multi-Protocol Terminal (`pkg/vtterm`).\n\n" +
					"- **Smart Environment Updater (`pkg/updater`)**: Auto-detects RPM, DEB, Portable, macOS .app, and Windows Setup installations with in-app SHA-256 verified downloads.\n" +
					"- **Security Dependency Refresh**: Upgraded klauspost/compress v1.21.0 and cloudflare/circl v1.6.5 with zero CVEs.\n" +
					"- **Concise Scrollable Changelog**: Clean visual bullet summary inside a bounded ScrollView.\n\n" +
					"### Supported Platforms & Architectures\n" +
					"- **Linux**: .deb, .rpm, .tar.gz\n\n" +
					"**Full Changelog**: https://github.com/scriptk1d/myterm/compare/v2.3.1...v9.9.0",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": srvURL + "/dl/SHA256SUMS.txt", "size": len(sumsManifest)},
					{"name": "mydeskd-v9.9.0-linux-amd64", "browser_download_url": srvURL + "/dl/mydeskd", "size": 102400},
					{"name": "myterm-9.9.0-1.x86_64.rpm", "browser_download_url": srvURL + "/dl/myterm-9.9.0-1.x86_64.rpm", "size": len(rpmBytes)},
					{"name": "myterm_9.9.0_amd64.deb", "browser_download_url": srvURL + "/dl/myterm_9.9.0_amd64.deb", "size": 1024},
					{"name": "myterm-v9.9.0-linux-amd64-standalone.tar.gz", "browser_download_url": srvURL + "/dl/myterm-v9.9.0-linux-amd64-standalone.tar.gz", "size": len(tarBytes)},
					{"name": "myterm-9.9.0-1.aarch64.rpm", "browser_download_url": srvURL + "/dl/myterm-9.9.0-1.aarch64.rpm", "size": 1024},
					{"name": "myterm_9.9.0_arm64.deb", "browser_download_url": srvURL + "/dl/myterm_9.9.0_arm64.deb", "size": len(debArmBytes)},
					{"name": "myterm-9.9.0-linux-arm64.tar.gz", "browser_download_url": srvURL + "/dl/myterm-9.9.0-linux-arm64.tar.gz", "size": 1024},
					{"name": "myterm-setup-9.9.0-amd64.exe", "browser_download_url": srvURL + "/dl/myterm-setup-9.9.0-amd64.exe", "size": 1024},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/dl/SHA256SUMS.txt":
			_, _ = w.Write([]byte(sumsManifest))
		case "/dl/myterm-9.9.0-1.x86_64.rpm":
			_, _ = w.Write(rpmBytes)
		case "/dl/myterm-v9.9.0-linux-amd64-standalone.tar.gz":
			_, _ = w.Write(tarBytes)
		case "/dl/myterm_9.9.0_arm64.deb":
			_, _ = w.Write(debArmBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	// =========================================================================
	// Scenario A: RPM-Installed Environment -> Auto-matches .rpm -> In-App Download -> Modal Restart & Upgrade
	// =========================================================================
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")

	fakeRPMExe := filepath.Join(t.TempDir(), "myterm")
	if err := os.WriteFile(fakeRPMExe, []byte("INSTALLED_RPM_BIN"), 0o755); err != nil {
		t.Fatal(err)
	}

	upd := app.UpdaterState()
	upd.CheckConfigOverride = &updater.Config{
		APILatestURL: srv.URL + "/releases/latest",
		Client:       srv.Client(),
		EnvOverride: &updater.RuntimeEnv{
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: fakeRPMExe,
			TargetDir:      filepath.Dir(fakeRPMExe),
			Method:         updater.InstallRPM,
			Ambiguous:      false,
		},
	}
	var privCmdRan atomic.Value
	var relaunchedBin atomic.Value
	var quitFired atomic.Bool
	upd.PrivilegedRunnerOverride = func(_ context.Context, script string, sudoPw string) (string, error) {
		privCmdRan.Store(sudoPw + "|" + script)
		return "RPM Upgraded OK", nil
	}
	upd.RelaunchOverride = func(binPath string, _ []string) error {
		relaunchedBin.Store(binPath)
		return nil
	}
	app.OnQuitConfirmedHook = func() {
		quitFired.Store(true)
	}

	app.CheckForUpdatesAsync(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if upd.Result.Peek().Status == updater.StatusUpdateAvailable {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if upd.Result.Peek().AssetName != "myterm-9.9.0-1.x86_64.rpm" {
		t.Fatalf("expected RPM environment to auto-match myterm-9.9.0-1.x86_64.rpm, got %q", upd.Result.Peek().AssetName)
	}
	// Verify boilerplate was stripped from visual scrollable changelog while concise titles are visible!
	if tt.HasText("### Supported Platforms") || tt.HasText("## myterm v9.9.0") {
		t.Fatal("regression: raw markdown boilerplate leaked into About update changelog")
	}
	if !tt.HasText("Smart Environment Updater") || !tt.HasText(app.T("upd.env_rpm")) {
		t.Fatal("expected concise visual changelog highlight 'Smart Environment Updater' and RPM environment badge")
	}

	// Click [Download & Update] -> downloads inside app (not external URL!), verifies SHA-256, and opens Restart modal!
	if err := tt.Click(app.T("upd.btn_download")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("upd.btn_download"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if upd.RestartModalOpen.Peek() && upd.Downloaded.Peek() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !upd.RestartModalOpen.Peek() || upd.Downloaded.Peek() == nil || !upd.Downloaded.Peek().SHA256Verified {
		t.Fatalf("expected RestartModalOpen with SHA-256 verified .rpm download, got open=%v dl=%+v", upd.RestartModalOpen.Peek(), upd.Downloaded.Peek())
	}

	// Enter sudo password and click [Install & Restart Now] inside the modal
	upd.SudoPassword.Set("rpm-sudo-74")
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.T("upd.btn_restart_now")); err != nil {
		t.Fatalf("click %q in Restart modal failed: %v", app.T("upd.btn_restart_now"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if quitFired.Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !quitFired.Load() {
		t.Fatal("expected ConfirmDisconnectAndQuit to fire after RPM install & restart")
	}
	ranStr, _ := privCmdRan.Load().(string)
	if !strings.HasPrefix(ranStr, "rpm-sudo-74|") || !strings.Contains(ranStr, "myterm-9.9.0-1.x86_64.rpm") {
		t.Fatalf("expected privileged RPM upgrade command, got %q", ranStr)
	}
	if gotRel, _ := relaunchedBin.Load().(string); gotRel != fakeRPMExe {
		t.Fatalf("expected relaunch of %q, got %q", fakeRPMExe, gotRel)
	}

	// =========================================================================
	// Scenario B: Portable Directory -> Updates directly into current portable folder & restarts!
	// =========================================================================
	app2, tt2 := newIsolatedTestApp(t)
	defer tt2.Close()
	app2.SetLanguage("zh-CN")

	portableDir := t.TempDir()
	portableExe := filepath.Join(portableDir, "myterm")
	if err := os.WriteFile(portableExe, []byte("OLD_PORTABLE_V231"), 0o755); err != nil {
		t.Fatal(err)
	}
	upd2 := app2.UpdaterState()
	upd2.CheckConfigOverride = &updater.Config{
		APILatestURL: srv.URL + "/releases/latest",
		Client:       srv.Client(),
		EnvOverride: &updater.RuntimeEnv{
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: portableExe,
			TargetDir:      portableDir,
			Method:         updater.InstallPortable,
			DirWritable:    true,
		},
	}
	var portRelaunched atomic.Value
	upd2.RelaunchOverride = func(binPath string, _ []string) error {
		portRelaunched.Store(binPath)
		return nil
	}

	app2.CheckForUpdatesAsync(true)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt2.Advance(35 * time.Millisecond)
		if upd2.Result.Peek().Status == updater.StatusUpdateAvailable {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := tt2.Click(app2.T("upd.btn_download")); err != nil {
		t.Fatalf("portable click download failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt2.Advance(35 * time.Millisecond)
		if upd2.RestartModalOpen.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !tt2.HasText(portableDir) {
		t.Fatalf("expected Restart modal to display target portable directory %q", portableDir)
	}
	if err := tt2.Click(app2.T("upd.btn_restart_now")); err != nil {
		t.Fatalf("portable click restart failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt2.Advance(35 * time.Millisecond)
		if portRelaunched.Load() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	diskBytes, err := os.ReadFile(portableExe)
	if err != nil || !bytes.Equal(diskBytes, newPortableBin) {
		t.Fatalf("expected portable binary %s updated in-place on disk, got len=%d err=%v", portableExe, len(diskBytes), err)
	}

	// =========================================================================
	// Scenario C: Ambiguous Environment -> Prompts user with OS+Arch-filtered variants ONLY!
	// =========================================================================
	app3, tt3 := newIsolatedTestApp(t)
	defer tt3.Close()
	app3.SetLanguage("zh-CN")

	upd3 := app3.UpdaterState()
	upd3.CheckConfigOverride = &updater.Config{
		APILatestURL: srv.URL + "/releases/latest",
		Client:       srv.Client(),
		EnvOverride: &updater.RuntimeEnv{
			GOOS:                  "linux",
			GOARCH:                "arm64",
			ExecutablePath:        "/usr/local/bin/myterm",
			TargetDir:             "/usr/local/bin",
			Method:                updater.InstallUnknown,
			Ambiguous:             true,
			PreferredDistroFormat: updater.FormatDEB,
		},
	}

	app3.CheckForUpdatesAsync(true)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt3.Advance(35 * time.Millisecond)
		if upd3.Result.Peek().Status == updater.StatusUpdateAvailable {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Button must ask user to choose package format first
	if err := tt3.Click(app3.T("upd.btn_choose_download")); err != nil {
		t.Fatalf("expected %q button when install environment is ambiguous: %v", app3.T("upd.btn_choose_download"), err)
	}
	tt3.Advance(35 * time.Millisecond)
	if !upd3.PackagePickerOpen.Peek() {
		t.Fatal("expected OS+Arch-filtered PackagePickerOpen modal to appear")
	}
	// Must list linux/arm64 variants ONLY — never x86_64/amd64 or Windows .exe!
	if _, leakedX86 := tt3.Find("Select Update Package myterm-9.9.0-1.x86_64.rpm"); leakedX86 {
		t.Fatal("package picker leaked amd64 RPM onto linux/arm64!")
	}
	if _, leakedWin := tt3.Find("Select Update Package myterm-setup-9.9.0-amd64.exe"); leakedWin {
		t.Fatal("package picker leaked Windows .exe onto linux/arm64!")
	}

	// Select `myterm_9.9.0_arm64.deb` -> downloads in-app and pops up Restart modal!
	if err := tt3.Click("Select Update Package myterm_9.9.0_arm64.deb"); err != nil {
		t.Fatalf("click arm64 DEB in picker failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt3.Advance(35 * time.Millisecond)
		if upd3.RestartModalOpen.Peek() && upd3.Downloaded.Peek() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if upd3.Downloaded.Peek() == nil || upd3.Downloaded.Peek().Asset.Name != "myterm_9.9.0_arm64.deb" {
		t.Fatalf("expected arm64 DEB downloaded after user selection, got %+v", upd3.Downloaded.Peek())
	}

	for _, lang := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app3.SetLanguage(lang)
		tt3.Advance(30 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt3, "Phase 74 Smart Updater ("+lang+")")
	}
}
