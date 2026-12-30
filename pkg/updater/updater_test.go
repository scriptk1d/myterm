// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.3.0", "2.3.0", 0},
		{"v2.3.0", "2.3.0", 0},
		{"v2.3.0", "v2.3.1", -1},
		{"2.3.0", "2.4.0", -1},
		{"2.4.0", "2.3.9", 1},
		{"2.3.0-beta.1", "2.3.0", -1},
		{"2.3.0", "2.3.0-rc.1", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckLatest_NoReleaseYet404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL: srv.URL + "/repos/scriptk1d/myterm/releases/latest",
		ReleasesURL:  DefaultReleasesURL,
		Client:       srv.Client(),
	})
	if res.Status != StatusNoReleaseYet {
		t.Fatalf("expected StatusNoReleaseYet on HTTP 404, got %q (%s)", res.Status, res.ErrorMessage)
	}
	if res.HTMLURL != DefaultReleasesURL {
		t.Fatalf("expected fallback HTMLURL %q, got %q", DefaultReleasesURL, res.HTMLURL)
	}
}

func TestCheckLatest_UpdateAvailableAndAssetMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v2.4.0",
			"name": "myterm v2.4.0",
			"body": "Multi-arch native release",
			"html_url": "https://github.com/scriptk1d/myterm/releases/tag/v2.4.0",
			"published_at": "2026-12-24T12:00:00Z",
			"assets": [
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/SHA256SUMS.txt", "size": 512},
				{"name": "mydeskd-linux-arm64", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/mydeskd-linux-arm64", "size": 102400},
				{"name": "myterm-v2.4.0-linux-arm64.tar.gz", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/myterm-v2.4.0-linux-arm64.tar.gz", "size": 18400000},
				{"name": "myterm-v2.4.0-windows-amd64-setup.exe", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/myterm-v2.4.0-windows-amd64-setup.exe", "size": 19200000}
			]
		}`))
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "v2.3.0", Config{
		APILatestURL: srv.URL + "/latest",
		GOOS:         "linux",
		GOARCH:       "arm64",
		Client:       srv.Client(),
	})
	if res.Status != StatusUpdateAvailable {
		t.Fatalf("expected StatusUpdateAvailable, got %q", res.Status)
	}
	if res.LatestVersion != "2.4.0" {
		t.Fatalf("expected LatestVersion 2.4.0, got %q", res.LatestVersion)
	}
	if res.AssetName != "myterm-v2.4.0-linux-arm64.tar.gz" {
		t.Fatalf("expected linux/arm64 myterm asset (not mydeskd), got %q", res.AssetName)
	}

	resSame := CheckLatestWithConfig(context.Background(), "2.4.0", Config{
		APILatestURL: srv.URL + "/latest",
		GOOS:         "windows",
		GOARCH:       "amd64",
		Client:       srv.Client(),
	})
	if resSame.Status != StatusUpToDate {
		t.Fatalf("expected StatusUpToDate, got %q", resSame.Status)
	}
	if resSame.AssetName != "myterm-v2.4.0-windows-amd64-setup.exe" {
		t.Fatalf("expected windows/amd64 setup asset, got %q", resSame.AssetName)
	}
}

func TestCheckLatest_RateLimitHTMLRedirectFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.WriteHeader(http.StatusForbidden)
		case "/html/latest":
			w.Header().Set("Location", "https://github.com/scriptk1d/myterm/releases/tag/v2.5.1")
			w.WriteHeader(http.StatusFound)
		case "/html/unreleased":
			w.Header().Set("Location", "https://github.com/scriptk1d/myterm/releases")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL:  srv.URL + "/api/latest",
		HTMLLatestURL: srv.URL + "/html/latest",
		Client:        srv.Client(),
	})
	if res.Status != StatusUpdateAvailable || res.LatestVersion != "2.5.1" {
		t.Fatalf("expected HTML redirect fallback to detect v2.5.1, got status=%q ver=%q", res.Status, res.LatestVersion)
	}

	resNoRel := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL:  srv.URL + "/api/latest",
		HTMLLatestURL: srv.URL + "/html/unreleased",
		Client:        srv.Client(),
	})
	if resNoRel.Status != StatusNoReleaseYet {
		t.Fatalf("expected StatusNoReleaseYet when HTML redirects to /releases, got %q", resNoRel.Status)
	}
}

func sampleFullReleaseAssets() []ReleaseAsset {
	names := []string{
		"SHA256SUMS.txt",
		"myterm-agent-SHA256SUMS.txt",
		"myterm-agent-linux-amd64.gz",
		"myterm-agent-linux-arm64.gz",
		"mydeskd-v2.4.0-linux-amd64",
		"mydeskd-v2.4.0-darwin-arm64",
		"PKGBUILD-linux-amd64",
		"myterm-2.4.0-1.x86_64.rpm",
		"myterm-2.4.0-1.aarch64.rpm",
		"myterm_2.4.0_amd64.deb",
		"myterm_2.4.0_arm64.deb",
		"myterm-2.4.0-linux-amd64.tar.gz",
		"myterm-2.4.0-linux-arm64.tar.gz",
		"myterm-v2.4.0-linux-amd64-standalone.tar.gz",
		"myterm-v2.4.0-linux-arm64-standalone.tar.gz",
		"myterm-setup-2.4.0-amd64.exe",
		"myterm-setup-2.4.0-arm64.exe",
		"myterm-2.4.0-windows-amd64-portable.zip",
		"myterm-2.4.0-windows-arm64-portable.zip",
		"myterm-2.4.0-arm64.dmg",
		"myterm-2.4.0-amd64.dmg",
		"myterm-2.4.0-macos-universal.dmg",
		"myterm-2.4.0-macos-arm64.app.zip",
		"myterm-2.4.0-macos-amd64.app.zip",
		"myterm-2.4.0-macos-universal.app.zip",
	}
	out := make([]ReleaseAsset, 0, len(names))
	for _, n := range names {
		out = append(out, ReleaseAsset{
			Name:        n,
			DownloadURL: "https://example.invalid/releases/" + n,
			Size:        50 * 1024 * 1024,
		})
	}
	return out
}

func TestEnvironmentDetectionAndExactAssetMatching(t *testing.T) {
	assets := sampleFullReleaseAssets()

	// 1. Linux RPM installed (`/usr/bin/myterm` owned by rpm)
	envRPM := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "linux",
		GOARCH:           "amd64",
		ExecutablePath:   "/usr/bin/myterm",
		OSReleaseContent: "ID=fedora\n",
		DirWritableFn:    func(string) bool { return false },
		HasBinaryFn:      func(n string) bool { return n == "rpm" || n == "dnf" },
		RunCmdFn: func(name string, args ...string) (string, error) {
			if name == "rpm" && len(args) == 2 && args[0] == "-qf" {
				return "myterm-2.3.1-1.x86_64", nil
			}
			return "", errors.New("not matched")
		},
	})
	if envRPM.Method != InstallRPM || envRPM.Ambiguous {
		t.Fatalf("expected unambiguous InstallRPM, got %+v", envRPM)
	}
	selRPM, _, askRPM := MatchAssetsForEnvironment(assets, envRPM)
	if selRPM == nil || selRPM.Asset.Name != "myterm-2.4.0-1.x86_64.rpm" || askRPM {
		t.Fatalf("expected exact RPM match without prompt, got sel=%+v ask=%v", selRPM, askRPM)
	}

	// 2. Linux DEB installed (`/usr/bin/myterm` owned by dpkg on arm64)
	envDEB := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "linux",
		GOARCH:           "arm64",
		ExecutablePath:   "/usr/bin/myterm",
		OSReleaseContent: "ID=ubuntu\nID_LIKE=debian\n",
		DirWritableFn:    func(string) bool { return false },
		HasBinaryFn:      func(n string) bool { return n == "dpkg" || n == "apt-get" },
		RunCmdFn: func(name string, args ...string) (string, error) {
			if name == "dpkg" && len(args) == 2 && args[0] == "-S" {
				return "myterm: /usr/bin/myterm", nil
			}
			return "", errors.New("not matched")
		},
	})
	if envDEB.Method != InstallDEB || envDEB.Ambiguous {
		t.Fatalf("expected unambiguous InstallDEB, got %+v", envDEB)
	}
	selDEB, _, askDEB := MatchAssetsForEnvironment(assets, envDEB)
	if selDEB == nil || selDEB.Asset.Name != "myterm_2.4.0_arm64.deb" || askDEB {
		t.Fatalf("expected exact arm64 DEB match without prompt, got sel=%+v ask=%v", selDEB, askDEB)
	}

	// 3. Linux Portable directory (`/home/ops/tools/myterm/myterm` writable, no rpm/dpkg package installed)
	envPort := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/home/ops/tools/myterm/myterm",
		DirWritableFn:  func(string) bool { return true },
		HasBinaryFn:    func(string) bool { return true },
		RunCmdFn:       func(string, ...string) (string, error) { return "", errors.New("not owned") },
	})
	if envPort.Method != InstallPortable || envPort.Ambiguous {
		t.Fatalf("expected unambiguous InstallPortable, got %+v", envPort)
	}
	selPort, _, askPort := MatchAssetsForEnvironment(assets, envPort)
	if selPort == nil || selPort.Format != FormatStandaloneTar || askPort {
		t.Fatalf("expected standalone tar.gz portable match without prompt, got sel=%+v ask=%v", selPort, askPort)
	}

	// 4. Ambiguous Linux (`/usr/local/bin/myterm` not owned by rpm/dpkg) -> filters strictly to linux/arm64 & asks user!
	envAmb := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "linux",
		GOARCH:           "arm64",
		ExecutablePath:   "/usr/local/bin/myterm",
		OSReleaseContent: "ID=debian\n",
		DirWritableFn:    func(string) bool { return false },
		HasBinaryFn:      func(n string) bool { return n == "dpkg" },
		RunCmdFn:         func(string, ...string) (string, error) { return "", errors.New("not owned") },
	})
	if !envAmb.Ambiguous {
		t.Fatalf("expected Ambiguous=true for unowned /usr/local/bin/myterm, got %+v", envAmb)
	}
	selAmb, candsAmb, askAmb := MatchAssetsForEnvironment(assets, envAmb)
	if !askAmb || selAmb == nil || selAmb.Format != FormatDEB {
		t.Fatalf("expected NeedsAssetChoice=true with DEB pre-recommended on Debian arm64, got sel=%+v ask=%v", selAmb, askAmb)
	}
	for _, c := range candsAmb {
		low := strings.ToLower(c.Asset.Name)
		if strings.Contains(low, "amd64") || strings.Contains(low, "x86_64") || strings.Contains(low, "windows") || strings.Contains(low, "macos") || strings.HasSuffix(low, ".dmg") {
			t.Fatalf("candidate list leaked non-linux/arm64 package: %s", c.Asset.Name)
		}
	}

	// 5. Windows NSIS Setup vs Windows Portable
	envWinSetup := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "windows",
		GOARCH:           "amd64",
		ExecutablePath:   `C:\Program Files\myterm\myterm.exe`,
		ProgramFilesDirs: []string{`C:\Program Files`},
		DirWritableFn:    func(string) bool { return false },
		FileExistsFn:     func(p string) bool { return strings.HasSuffix(strings.ToLower(p), "uninstall.exe") },
	})
	selWinSetup, _, askWinSetup := MatchAssetsForEnvironment(assets, envWinSetup)
	if selWinSetup == nil || selWinSetup.Asset.Name != "myterm-setup-2.4.0-amd64.exe" || askWinSetup {
		t.Fatalf("expected Windows setup .exe without prompt, got sel=%+v ask=%v", selWinSetup, askWinSetup)
	}

	envWinPort := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "windows",
		GOARCH:           "amd64",
		ExecutablePath:   `D:\Apps\myterm\myterm.exe`,
		ProgramFilesDirs: []string{`C:\Program Files`},
		DirWritableFn:    func(string) bool { return true },
		FileExistsFn:     func(string) bool { return false },
	})
	selWinPort, _, askWinPort := MatchAssetsForEnvironment(assets, envWinPort)
	if selWinPort == nil || selWinPort.Asset.Name != "myterm-2.4.0-windows-amd64-portable.zip" || askWinPort {
		t.Fatalf("expected Windows portable .zip without prompt, got sel=%+v ask=%v", selWinPort, askWinPort)
	}

	// 6. macOS .app bundle on Apple Silicon
	envMac := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "darwin",
		GOARCH:         "arm64",
		ExecutablePath: "/Applications/myterm.app/Contents/MacOS/myterm",
		DirWritableFn:  func(string) bool { return true },
	})
	selMac, _, askMac := MatchAssetsForEnvironment(assets, envMac)
	if selMac == nil || selMac.Asset.Name != "myterm-2.4.0-macos-arm64.app.zip" || askMac {
		t.Fatalf("expected macOS arm64 .app.zip without prompt, got sel=%+v ask=%v", selMac, askMac)
	}
}

func TestParseConciseChangelogStripsBoilerplate(t *testing.T) {
	raw := `## myterm v2.3.1

100% Pure-Go, Zero-CGO (` + "`CGO_ENABLED=0`" + `) Cross-Platform Native GPU Multi-Protocol Terminal (` + "`pkg/vtterm`" + `), Cryptography & Encoding Workbench.

- **Adaptive Cross-OS HiDPI (` + "`pkg/mydesk`" + `, ` + "`pkg/webshare`" + `)**: Automatic backing-pixel to Quartz logical-point translation on macOS Retina.
- **Live Running-Service Hot-Updates**: Modify MyDesk Host password, quality preset, and HTTP File Share PIN live without restart.

### Supported Platforms & Architectures
- **Linux**: .deb, .rpm, .tar.gz
- **Windows**: setup.exe, portable.zip

Repository: [github.com/scriptk1d/myterm](https://github.com/scriptk1d/myterm) · Author: **scriptk1d**

**Full Changelog**: https://github.com/scriptk1d/myterm/compare/v2.3.0...v2.3.1`

	cl := ParseConciseChangelog(raw, "2.3.1")
	if len(cl.Items) != 2 {
		t.Fatalf("expected exactly 2 concise highlight items (boilerplate stripped), got %d: %+v", len(cl.Items), cl.Items)
	}
	if cl.Items[0].Title != "Adaptive Cross-OS HiDPI" {
		t.Fatalf("expected package list stripped from title, got %q", cl.Items[0].Title)
	}
	if cl.CompareURL != "https://github.com/scriptk1d/myterm/compare/v2.3.0...v2.3.1" {
		t.Fatalf("unexpected CompareURL: %q", cl.CompareURL)
	}
}

func buildTestTarGzWithBinary(t *testing.T, innerPath string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name: innerPath,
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

func buildTestZipWithBinary(t *testing.T, innerPath string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(innerPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestDownloadVerifySHA256AndApplyPortableAndRPMDEB(t *testing.T) {
	origPub := ReleaseSigningPublicKeyHex()
	_ = SetReleaseSigningPublicKeyHex("")
	defer func() { _ = SetReleaseSigningPublicKeyHex(origPub) }()
	newBinPayload := bytes.Repeat([]byte("MYTERM_V240_NEW_BIN_"), 120) // > 1024 bytes
	tarGzBytes := buildTestTarGzWithBinary(t, "myterm-v2.4.0-linux-amd64/myterm", newBinPayload)
	zipBytes := buildTestZipWithBinary(t, "myterm-2.4.0-windows-amd64/myterm.exe", newBinPayload)
	rpmBytes := []byte("FAKE_RPM_BINARY_PAYLOAD_FOR_TEST")

	sumOf := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	manifest := fmt.Sprintf(
		"%s  myterm-v2.4.0-linux-amd64-standalone.tar.gz\n%s  myterm-2.4.0-windows-amd64-portable.zip\n%s  myterm-2.4.0-1.x86_64.rpm\n",
		sumOf(tarGzBytes), sumOf(zipBytes), sumOf(rpmBytes),
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			_, _ = w.Write([]byte(manifest))
		case "/bad-SHA256SUMS.txt":
			_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  myterm-v2.4.0-linux-amd64-standalone.tar.gz\n"))
		case "/myterm-v2.4.0-linux-amd64-standalone.tar.gz":
			_, _ = w.Write(tarGzBytes)
		case "/myterm-2.4.0-windows-amd64-portable.zip":
			_, _ = w.Write(zipBytes)
		case "/myterm-2.4.0-1.x86_64.rpm":
			_, _ = w.Write(rpmBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Checksum mismatch MUST fail and delete temp file
	candTar := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        "myterm-v2.4.0-linux-amd64-standalone.tar.gz",
			DownloadURL: srv.URL + "/myterm-v2.4.0-linux-amd64-standalone.tar.gz",
			Size:        int64(len(tarGzBytes)),
		},
		Format: FormatStandaloneTar,
	}
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.4.0", candTar, srv.URL+"/bad-SHA256SUMS.txt", RuntimeEnv{}, nil); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}

	// 2. Valid SHA-256 download + Portable .tar.gz in-directory replacement
	portDir := t.TempDir()
	portExe := filepath.Join(portDir, "myterm")
	if err := os.WriteFile(portExe, []byte("OLD_V231_BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	portEnv := RuntimeEnv{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: portExe,
		TargetDir:      portDir,
		Method:         InstallPortable,
		DirWritable:    true,
	}
	dlTar, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.4.0", candTar, srv.URL+"/SHA256SUMS.txt", portEnv, nil)
	if err != nil || !dlTar.SHA256Verified {
		t.Fatalf("DownloadAndVerifyAsset tar.gz failed: err=%v verified=%v", err, dlTar.SHA256Verified)
	}
	applyTarRes, err := ApplyUpdate(context.Background(), dlTar, ApplyOptions{})
	if err != nil || applyTarRes.RelaunchBin != portExe {
		t.Fatalf("ApplyUpdate portable tar.gz failed: res=%+v err=%v", applyTarRes, err)
	}
	updatedBytes, err := os.ReadFile(portExe)
	if err != nil || !bytes.Equal(updatedBytes, newBinPayload) {
		t.Fatalf("expected portable executable replaced with new binary bytes, got len=%d err=%v", len(updatedBytes), err)
	}

	// 3. Valid SHA-256 download + Portable .zip in-directory replacement
	winDir := t.TempDir()
	winExe := filepath.Join(winDir, "myterm.exe")
	if err := os.WriteFile(winExe, []byte("OLD_WIN_EXE"), 0o755); err != nil {
		t.Fatal(err)
	}
	candZip := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        "myterm-2.4.0-windows-amd64-portable.zip",
			DownloadURL: srv.URL + "/myterm-2.4.0-windows-amd64-portable.zip",
			Size:        int64(len(zipBytes)),
		},
		Format: FormatPortableZip,
	}
	dlZip, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.4.0", candZip, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{
		GOOS:           "windows",
		GOARCH:         "amd64",
		ExecutablePath: winExe,
		TargetDir:      winDir,
		Method:         InstallPortable,
		DirWritable:    true,
	}, nil)
	if err != nil || !dlZip.SHA256Verified {
		t.Fatalf("DownloadAndVerifyAsset zip failed: err=%v", err)
	}
	if _, err := ApplyUpdate(context.Background(), dlZip, ApplyOptions{}); err != nil {
		t.Fatalf("ApplyUpdate portable zip failed: %v", err)
	}
	gotWinBytes, _ := os.ReadFile(winExe)
	if !bytes.Equal(gotWinBytes, newBinPayload) {
		t.Fatal("expected portable myterm.exe replaced with new payload")
	}

	// 4. RPM download + privileged package manager invocation
	candRPM := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        "myterm-2.4.0-1.x86_64.rpm",
			DownloadURL: srv.URL + "/myterm-2.4.0-1.x86_64.rpm",
			Size:        int64(len(rpmBytes)),
		},
		Format: FormatRPM,
	}
	dlRPM, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.4.0", candRPM, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: portExe,
		Method:         InstallRPM,
	}, nil)
	if err != nil || !dlRPM.SHA256Verified {
		t.Fatalf("DownloadAndVerifyAsset rpm failed: %v", err)
	}
	var ranScript, ranPw string
	_, err = ApplyUpdate(context.Background(), dlRPM, ApplyOptions{
		SudoPassword: "ops-sudo-pass",
		PrivilegedRunner: func(_ context.Context, script, pw string) (string, error) {
			ranScript = script
			ranPw = pw
			return "Upgraded myterm-2.4.0-1.x86_64.rpm", nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate RPM failed: %v", err)
	}
	if ranPw != "ops-sudo-pass" || !strings.Contains(ranScript, "dnf upgrade -y") || !strings.Contains(ranScript, "rpm -Uvh") {
		t.Fatalf("unexpected privileged RPM install command: pw=%q script=%q", ranPw, ranScript)
	}
}


func TestCompareVersions_SemVer20PrereleaseNumeric(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.3.4-beta.1", "2.3.4-beta.2", -1},
		{"2.3.4-beta.2", "2.3.4-beta.10", -1},
		{"2.3.4-beta.10", "2.3.4-rc.1", -1},
		{"2.3.4-rc.1", "2.3.4", -1},
		{"2.3.3", "2.3.4-beta.1", -1},
		{"2.3.4-1", "2.3.4-alpha", -1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckLatest_PrereleaseChannelAndBidirectionalSwitch(t *testing.T) {
	releasesJSON := `[
		{
			"tag_name": "v2.3.5-draft.1",
			"name": "myterm v2.3.5-draft.1",
			"draft": true,
			"prerelease": true,
			"assets": []
		},
		{
			"tag_name": "v2.3.4-beta.1",
			"name": "myterm v2.3.4-beta.1",
			"body": "- **Pure-Go Rsync v27 Engine**: Zero-CGO delta sync.\n- **Repo-Subscribed Quick Commands**: Zero AV false positives.",
			"html_url": "https://github.com/scriptk1d/myterm/releases/tag/v2.3.4-beta.1",
			"published_at": "2026-12-25T17:00:00Z",
			"draft": false,
			"prerelease": true,
			"assets": [
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://example.test/v2.3.4-beta.1/SHA256SUMS.txt", "size": 512},
				{"name": "myterm_2.3.4~beta.1_amd64.deb", "browser_download_url": "https://example.test/v2.3.4-beta.1/myterm_2.3.4~beta.1_amd64.deb", "size": 24700000},
				{"name": "myterm-2.3.4~beta.1-1.x86_64.rpm", "browser_download_url": "https://example.test/v2.3.4-beta.1/myterm-2.3.4~beta.1-1.x86_64.rpm", "size": 24710000},
				{"name": "myterm-setup-2.3.4-beta.1-amd64.exe", "browser_download_url": "https://example.test/v2.3.4-beta.1/myterm-setup-2.3.4-beta.1-amd64.exe", "size": 18600000}
			]
		},
		{
			"tag_name": "v2.3.3",
			"name": "myterm v2.3.3",
			"body": "- **Pure-Go KVM Suite**: Libvirt XDR RPC.",
			"html_url": "https://github.com/scriptk1d/myterm/releases/tag/v2.3.3",
			"published_at": "2026-12-25T12:00:00Z",
			"draft": false,
			"prerelease": false,
			"assets": [
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://example.test/v2.3.3/SHA256SUMS.txt", "size": 512},
				{"name": "myterm_2.3.3_amd64.deb", "browser_download_url": "https://example.test/v2.3.3/myterm_2.3.3_amd64.deb", "size": 24500000},
				{"name": "myterm-2.3.3-1.x86_64.rpm", "browser_download_url": "https://example.test/v2.3.3/myterm-2.3.3-1.x86_64.rpm", "size": 24510000},
				{"name": "myterm-setup-2.3.3-amd64.exe", "browser_download_url": "https://example.test/v2.3.3/myterm-setup-2.3.3-amd64.exe", "size": 18400000}
			]
		}
	]`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(releasesJSON))
		case "/ratelimited":
			w.WriteHeader(http.StatusForbidden)
		case "/html-releases":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="/scriptk1d/myterm/releases/tag/v2.3.3">v2.3.3</a><a href="/scriptk1d/myterm/releases/tag/v2.3.4-beta.2">v2.3.4-beta.2</a>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	debEnv := &RuntimeEnv{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/usr/bin/myterm",
		TargetDir:      "/usr/bin",
		Method:         InstallDEB,
	}

	// 1. User on 2.3.3 checking Stable channel: up-to-date on Stable, AND surfaces AltPrereleaseVersion = 2.3.4-beta.1!
	resStable := CheckLatestWithConfig(context.Background(), "2.3.3", Config{
		APIReleasesURL: srv.URL + "/releases",
		Channel:        ChannelStable,
		EnvOverride:    debEnv,
		Client:         srv.Client(),
	})
	if resStable.Status != StatusUpToDate || resStable.LatestVersion != "2.3.3" || resStable.Prerelease {
		t.Fatalf("expected Stable check on 2.3.3 to be StatusUpToDate (2.3.3), got %+v", resStable)
	}
	if resStable.AltPrereleaseVersion != "2.3.4-beta.1" {
		t.Fatalf("expected Stable check to surface AltPrereleaseVersion=2.3.4-beta.1, got %q", resStable.AltPrereleaseVersion)
	}

	// 2. User on 2.3.3 switching to Pre-release channel: finds 2.3.4-beta.1 and matches myterm_2.3.4~beta.1_amd64.deb!
	resPre := CheckLatestWithConfig(context.Background(), "2.3.3", Config{
		APIReleasesURL: srv.URL + "/releases",
		Channel:        ChannelPrerelease,
		EnvOverride:    debEnv,
		Client:         srv.Client(),
	})
	if resPre.Status != StatusUpdateAvailable || !resPre.Prerelease || resPre.LatestVersion != "2.3.4-beta.1" {
		t.Fatalf("expected Pre-release check on 2.3.3 to find 2.3.4-beta.1 update, got %+v", resPre)
	}
	if resPre.AssetName != "myterm_2.3.4~beta.1_amd64.deb" {
		t.Fatalf("expected DEB package match myterm_2.3.4~beta.1_amd64.deb, got %q", resPre.AssetName)
	}

	// 3. User running 2.3.4-beta.1 switching channel back to Stable: offers IsChannelRollback -> 2.3.3!
	resRollback := CheckLatestWithConfig(context.Background(), "2.3.4-beta.1", Config{
		APIReleasesURL: srv.URL + "/releases",
		Channel:        ChannelStable,
		EnvOverride:    debEnv,
		Client:         srv.Client(),
	})
	if resRollback.Status != StatusUpdateAvailable || !resRollback.IsChannelRollback || resRollback.LatestVersion != "2.3.3" {
		t.Fatalf("expected switching from 2.3.4-beta.1 to Stable channel to offer rollback to 2.3.3, got %+v", resRollback)
	}
	if resRollback.AssetName != "myterm_2.3.3_amd64.deb" {
		t.Fatalf("expected rollback asset myterm_2.3.3_amd64.deb, got %q", resRollback.AssetName)
	}

	// 4. Rate-limited Pre-release channel falls back to HTML /releases tag extraction.
	resHTML := CheckLatestWithConfig(context.Background(), "2.3.4-beta.1", Config{
		APIReleasesURL: srv.URL + "/ratelimited",
		ReleasesURL:    srv.URL + "/html-releases",
		Channel:        ChannelPrerelease,
		EnvOverride:    debEnv,
		Client:         srv.Client(),
	})
	if resHTML.Status != StatusUpdateAvailable || resHTML.LatestVersion != "2.3.4-beta.2" || !resHTML.Prerelease {
		t.Fatalf("expected HTML fallback on Pre-release channel to find 2.3.4-beta.2, got %+v", resHTML)
	}
}


func TestCanonicalPackvectorReleaseArtifactNaming(t *testing.T) {
	canonRe := regexp.MustCompile(`^[a-z0-9]+-v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?-(linux|macos|windows)-(amd64|arm64|universal|386|riscv64|loong64)(-(setup|portable|cli|PKGBUILD))?(\.(deb|rpm|dmg|exe|zip|app\.zip|tar\.gz|tar\.zst|flatpak))?$`)

	canonicalNames := []string{
		"mydeskd-v2.4.1-beta.1-linux-amd64",
		"mydeskd-v2.4.1-beta.1-linux-arm64",
		"mydeskd-v2.4.1-beta.1-linux-riscv64",
		"mydeskd-v2.4.1-beta.1-macos-amd64",
		"mydeskd-v2.4.1-beta.1-macos-arm64",
		"mydeskd-v2.4.1-beta.1-macos-universal",
		"mydeskd-v2.4.1-beta.1-windows-amd64.exe",
		"myterm-v2.4.1-beta.1-linux-386-portable.tar.gz",
		"myterm-v2.4.1-beta.1-linux-amd64-PKGBUILD",
		"myterm-v2.4.1-beta.1-linux-amd64-portable.tar.gz",
		"myterm-v2.4.1-beta.1-linux-amd64.deb",
		"myterm-v2.4.1-beta.1-linux-amd64.flatpak",
		"myterm-v2.4.1-beta.1-linux-amd64.rpm",
		"myterm-v2.4.1-beta.1-linux-amd64.tar.gz",
		"myterm-v2.4.1-beta.1-linux-arm64-PKGBUILD",
		"myterm-v2.4.1-beta.1-linux-arm64-portable.tar.gz",
		"myterm-v2.4.1-beta.1-linux-arm64.deb",
		"myterm-v2.4.1-beta.1-linux-arm64.rpm",
		"myterm-v2.4.1-beta.1-linux-arm64.tar.gz",
		"myterm-v2.4.1-beta.1-linux-loong64-portable.tar.gz",
		"myterm-v2.4.1-beta.1-linux-riscv64-portable.tar.gz",
		"myterm-v2.4.1-beta.1-macos-amd64.app.zip",
		"myterm-v2.4.1-beta.1-macos-amd64.dmg",
		"myterm-v2.4.1-beta.1-macos-arm64.app.zip",
		"myterm-v2.4.1-beta.1-macos-arm64.dmg",
		"myterm-v2.4.1-beta.1-macos-universal.app.zip",
		"myterm-v2.4.1-beta.1-macos-universal.dmg",
		"myterm-v2.4.1-beta.1-windows-386-portable.zip",
		"myterm-v2.4.1-beta.1-windows-amd64-portable.zip",
		"myterm-v2.4.1-beta.1-windows-amd64-setup.exe",
		"myterm-v2.4.1-beta.1-windows-arm64-portable.zip",
		"myterm-v2.4.1-beta.1-windows-arm64-setup.exe",
	}

	assets := make([]ReleaseAsset, 0, len(canonicalNames))
	for _, n := range canonicalNames {
		if !canonRe.MatchString(n) {
			t.Fatalf("filename failed canonical naming regex: %q", n)
		}
		assets = append(assets, ReleaseAsset{Name: n, DownloadURL: "https://example.invalid/" + n})
	}

	// Ensure canonical -PKGBUILD and mydeskd assets are excluded from desktop updater candidates
	for _, skip := range []string{
		"myterm-v2.4.1-beta.1-linux-amd64-PKGBUILD",
		"myterm-v2.4.1-beta.1-linux-amd64.flatpak",
		"mydeskd-v2.4.1-beta.1-macos-universal",
	} {
		if _, _, ok := ClassifyAssetFormat(skip); ok {
			t.Fatalf("expected non-app asset %q to be excluded from ClassifyAssetFormat", skip)
		}
	}

	// Strict arch matching including loong64, riscv64, 386
	if got := SelectBestAssetForPlatform(assets, "linux", "loong64"); got == nil || got.Name != "myterm-v2.4.1-beta.1-linux-loong64-portable.tar.gz" {
		t.Fatalf("linux/loong64 mismatch: %+v", got)
	}
	if got := SelectBestAssetForPlatform(assets, "linux", "riscv64"); got == nil || got.Name != "myterm-v2.4.1-beta.1-linux-riscv64-portable.tar.gz" {
		t.Fatalf("linux/riscv64 mismatch: %+v", got)
	}
	if got := SelectBestAssetForPlatform(assets, "windows", "386"); got == nil || got.Name != "myterm-v2.4.1-beta.1-windows-386-portable.zip" {
		t.Fatalf("windows/386 mismatch: %+v", got)
	}
	if got := SelectBestAssetForPlatform(assets, "windows", "amd64"); got == nil || got.Name != "myterm-v2.4.1-beta.1-windows-amd64-setup.exe" {
		t.Fatalf("windows/amd64 mismatch: %+v", got)
	}
	if got := SelectBestAssetForPlatform(assets, "darwin", "arm64"); got == nil || got.Name != "myterm-v2.4.1-beta.1-macos-arm64.dmg" {
		t.Fatalf("darwin/arm64 mismatch: %+v", got)
	}
	// Unknown arch must NOT match amd64/arm64/loong64/riscv64/386
	if got := SelectBestAssetForPlatform(assets, "linux", "mips64"); got != nil {
		t.Fatalf("expected nil for unsupported arch linux/mips64, got %+v", got)
	}
}
