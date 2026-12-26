// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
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
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdaterHelpersPathsAndScripts(t *testing.T) {
	CleanupStaleUpdateArtifacts()
	_, _ = HasInstalledBinaryChangedSinceStartup()

	// NormalizeWindowsInstallDir
	if got := NormalizeWindowsInstallDir(`"C:/Program Files/myterm\\\"`); got != `C:\Program Files\myterm` {
		t.Fatalf("NormalizeWindowsInstallDir = %q", got)
	}
	if got := NormalizeWindowsInstallDir(`C:`); got != `C:\` {
		t.Fatalf("NormalizeWindowsInstallDir drive root = %q", got)
	}
	if got := NormalizeWindowsInstallDir(`.`); got != "" {
		t.Fatalf("NormalizeWindowsInstallDir dot = %q", got)
	}

	// ResolveEffectiveInstallDir (Windows & POSIX)
	winDL := DownloadedUpdate{Format: FormatWinSetup, Env: RuntimeEnv{GOOS: "windows", ExecutablePath: `C:\Apps\myterm\myterm.exe`}}
	if got := ResolveEffectiveInstallDir(winDL, ApplyOptions{}); got != `C:\Apps\myterm` {
		t.Fatalf("ResolveEffectiveInstallDir win = %q", got)
	}
	if got := ResolveEffectiveInstallDir(winDL, ApplyOptions{TargetInstallDir: `D:/Custom/MyTerm/`}); got != `D:\Custom\MyTerm` {
		t.Fatalf("ResolveEffectiveInstallDir custom win = %q", got)
	}
	linDL := DownloadedUpdate{Format: FormatPortableTar, Env: RuntimeEnv{GOOS: "linux", ExecutablePath: "/opt/myterm/myterm"}}
	if got := ResolveEffectiveInstallDir(linDL, ApplyOptions{}); got != "/opt/myterm" {
		t.Fatalf("ResolveEffectiveInstallDir linux = %q", got)
	}

	_ = RequiresLinuxRootInstall(DownloadedUpdate{Format: FormatDEB})

	// BuildPOSIXWaitPIDAndExecScript & BuildWindowsInstallerPowerShell
	posixScript := BuildPOSIXWaitPIDAndExecScript()
	if !strings.Contains(posixScript, "kill -0") || !strings.Contains(posixScript, "exec") {
		t.Fatalf("unexpected POSIX relaunch script: %q", posixScript)
	}
	ps := BuildWindowsInstallerPowerShell(1234, FormatWinSetup, `C:\tmp\setup.exe`, `C:\Program Files\myterm`, false, `C:\Program Files\myterm\myterm.exe`)
	if !strings.Contains(ps, "1234") || !strings.Contains(ps, "setup.exe") {
		t.Fatalf("unexpected PowerShell installer script:\n%s", ps)
	}
	psMSI := BuildWindowsInstallerPowerShell(5678, FormatWinMSI, `C:\tmp\myterm.msi`, `C:\Program Files\myterm`, true, `C:\Program Files\myterm\myterm.exe`)
	if !strings.Contains(psMSI, "msiexec") {
		t.Fatalf("unexpected MSI PowerShell script:\n%s", psMSI)
	}

	// formatInstallErr & hasHostBin & copyFileWithMode
	if err := formatInstallErr("rpm", "bad signature", errors.New("exit 1")); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Fatalf("formatInstallErr = %v", err)
	}
	if err := formatInstallErr("deb", "", errors.New("exit 2")); err == nil || !strings.Contains(err.Error(), "exit 2") {
		t.Fatalf("formatInstallErr empty out = %v", err)
	}
	_ = hasHostBin("sh")

	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	if err := os.WriteFile(src, []byte("binary-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyFileWithMode(src, dst, 0o755); err != nil {
		t.Fatalf("copyFileWithMode: %v", err)
	}

	// ResolveLinuxSystemPackageBinaryWithStat
	resolved := ResolveLinuxSystemPackageBinaryWithStat("/old/myterm", func(p string) bool {
		return p == "/usr/bin/myterm"
	})
	if resolved != "/usr/bin/myterm" {
		t.Fatalf("ResolveLinuxSystemPackageBinaryWithStat = %q", resolved)
	}
}

func TestDownloadVerifyChecksumTamperAndInterrupts(t *testing.T) {
	origPub := ReleaseSigningPublicKeyHex()
	_ = SetReleaseSigningPublicKeyHex("")
	defer func() { _ = SetReleaseSigningPublicKeyHex(origPub) }()
	payload := bytes.Repeat([]byte("MYTERM-BIN-"), 200)
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])

	var badChecksum bool
	statusCode := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/SHA256SUMS.txt" {
			h := goodHex
			if badChecksum {
				h = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "# comment\n%s *myterm-linux-amd64.tar.gz\n", h)
			return
		}
		if statusCode != http.StatusOK {
			http.Error(w, "server error", statusCode)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cand := CandidateAsset{
		Asset:  ReleaseAsset{Name: "myterm-linux-amd64.tar.gz", DownloadURL: srv.URL + "/pkg.tar.gz", Size: int64(len(payload))},
		Format: FormatPortableTar,
	}
	env := RuntimeEnv{GOOS: "linux", GOARCH: "amd64"}

	var sawVerify bool
	dl, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "v9.9.9-p88test", cand, srv.URL+"/SHA256SUMS.txt", env, func(p DownloadProgress) {
		if p.Verifying {
			sawVerify = true
		}
	})
	if err != nil {
		t.Fatalf("DownloadAndVerifyAsset valid: %v", err)
	}
	defer os.Remove(dl.LocalPath)
	if !dl.SHA256Verified || !sawVerify {
		t.Fatalf("expected SHA256Verified=true and Verifying progress callback")
	}

	// Tampered SHA-256 MUST fail and clean up .part file
	badChecksum = true
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "v9.9.9-p88bad", cand, srv.URL+"/SHA256SUMS.txt", env, nil); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	partPath := filepath.Join(os.TempDir(), "myterm-updates", "v9.9.9-p88bad", "myterm-linux-amd64.tar.gz.part")
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf("tampered .part file was not cleaned up: %s", partPath)
	}

	// HTTP 500, empty URL, and canceled context errors
	badChecksum = false
	statusCode = http.StatusInternalServerError
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "v9.9.9-p88err", cand, "", env, nil); err == nil {
		t.Fatal("expected HTTP 500 download error")
	}
	if _, err := DownloadAndVerifyAsset(context.Background(), nil, "1.0.0", CandidateAsset{}, "", env, nil); err == nil {
		t.Fatal("expected empty URL error")
	}
	statusCode = http.StatusOK
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DownloadAndVerifyAsset(ctx, srv.Client(), "v9.9.9-p88cancel", cand, "", env, nil); err == nil {
		t.Fatal("expected canceled context error")
	}
}

func TestArchiveExtractorsAndAppImageAndZipSlipSafety(t *testing.T) {
	dir := t.TempDir()
	fakeBin := bytes.Repeat([]byte("ELF-MYTERM-"), 150)

	// Tar-Slip path-prefixed entry must stay inside targetDir
	tgzPath := filepath.Join(dir, "update.tar.gz")
	tf, err := os.Create(tgzPath)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(tf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "../../evil-dir/myterm", Mode: 0o755, Size: int64(len(fakeBin))})
	_, _ = tw.Write(fakeBin)
	_ = tw.Close()
	_ = gw.Close()
	_ = tf.Close()

	targetDir := filepath.Join(dir, "install")
	targetExe := filepath.Join(targetDir, "myterm")
	dlTar := DownloadedUpdate{
		Format:    FormatPortableTar,
		LocalPath: tgzPath,
		Env:       RuntimeEnv{GOOS: "linux", ExecutablePath: targetExe},
	}
	resTar, err := applyPortableTarGz(dlTar, ApplyOptions{TargetInstallDir: targetDir})
	if err != nil || resTar.RelaunchBin != targetExe {
		t.Fatalf("applyPortableTarGz: res=%+v err=%v", resTar, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil-dir", "myterm")); !os.IsNotExist(err) {
		t.Fatal("Tar-Slip vulnerability: binary escaped target directory!")
	}

	// Zip-Slip path-prefixed entry must stay inside targetDir2
	zipPath := filepath.Join(dir, "update.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("../../evil-zip/myterm")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(fakeBin)
	_ = zw.Close()
	_ = zf.Close()

	targetDir2 := filepath.Join(dir, "install2")
	dlZip := DownloadedUpdate{
		Format:    FormatPortableZip,
		LocalPath: zipPath,
		Env:       RuntimeEnv{GOOS: "linux", ExecutablePath: filepath.Join(targetDir2, "myterm")},
	}
	if _, err := applyPortableZip(dlZip, ApplyOptions{TargetInstallDir: targetDir2}); err != nil {
		t.Fatalf("applyPortableZip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil-zip", "myterm")); !os.IsNotExist(err) {
		t.Fatal("Zip-Slip vulnerability: binary escaped target directory!")
	}

	// AppImage in-place update
	appImgSrc := filepath.Join(dir, "new.AppImage")
	appImgDst := filepath.Join(dir, "current.AppImage")
	_ = os.WriteFile(appImgSrc, fakeBin, 0o755)
	_ = os.WriteFile(appImgDst, []byte("old"), 0o755)
	resAI, err := applyLinuxAppImage(DownloadedUpdate{
		Format:    FormatAppImage,
		LocalPath: appImgSrc,
		Env:       RuntimeEnv{GOOS: "linux", AppImagePath: appImgDst},
	})
	if err != nil || resAI.RelaunchBin != appImgDst {
		t.Fatalf("applyLinuxAppImage: res=%+v err=%v", resAI, err)
	}

	// Empty tar.gz & ApplyUpdate errors
	emptyTar := filepath.Join(dir, "empty.tar.gz")
	ef, _ := os.Create(emptyTar)
	egw := gzip.NewWriter(ef)
	etw := tar.NewWriter(egw)
	_ = etw.Close()
	_ = egw.Close()
	_ = ef.Close()
	if _, err := applyPortableTarGz(DownloadedUpdate{LocalPath: emptyTar, Env: RuntimeEnv{ExecutablePath: targetExe}}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for tar.gz without myterm binary")
	}
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for empty LocalPath")
	}
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: filepath.Join(dir, "missing.pkg")}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for missing LocalPath")
	}
}

func TestSelectBestAssetAndEnvDetectAndChangelog(t *testing.T) {
	assets := []ReleaseAsset{
		{Name: "myterm-linux-amd64.tar.gz", DownloadURL: "https://example.com/lin-amd64.tar.gz"},
		{Name: "myterm-linux-arm64.tar.gz", DownloadURL: "https://example.com/lin-arm64.tar.gz"},
		{Name: "myterm-darwin-arm64.zip", DownloadURL: "https://example.com/mac-arm64.zip"},
		{Name: "myterm-windows-amd64-setup.exe", DownloadURL: "https://example.com/win.exe"},
		{Name: "SHA256SUMS.txt", DownloadURL: "https://example.com/sums"},
	}
	if a := SelectBestAssetForPlatform(assets, "linux", "amd64"); a == nil || !strings.Contains(a.Name, "linux-amd64") {
		t.Fatalf("SelectBestAssetForPlatform linux/amd64 = %+v", a)
	}
	if a := SelectBestAssetForPlatform(assets, "darwin", "arm64"); a == nil || !strings.Contains(a.Name, "darwin-arm64") {
		t.Fatalf("SelectBestAssetForPlatform darwin/arm64 = %+v", a)
	}
	if a := SelectBestAssetForPlatform(assets, "windows", "amd64"); a == nil || !strings.Contains(a.Name, "windows-amd64") {
		t.Fatalf("SelectBestAssetForPlatform windows/amd64 = %+v", a)
	}
	if a := SelectBestAssetForPlatform(assets, "plan9", "riscv64"); a != nil {
		t.Fatalf("expected nil for unsupported OS/arch, got %+v", a)
	}

	macEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "darwin",
		GOARCH:         "arm64",
		ExecutablePath: "/Applications/MyTerm.app/Contents/MacOS/myterm",
	})
	if macEnv.Method == "" {
		t.Fatalf("expected non-empty mac Method: %+v", macEnv)
	}
	appImgEnv := DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: "/tmp/.mount_xyz/usr/bin/myterm",
		AppImageEnv:    "/home/user/MyTerm.AppImage",
	})
	if appImgEnv.AppImagePath == "" {
		t.Fatalf("expected AppImagePath set: %+v", appImgEnv)
	}

	if _, _, ok := ClassifyAssetFormat("README.md"); ok {
		t.Fatal("expected README.md to be unclassified")
	}
	for _, fn := range []string{"myterm.deb", "myterm.rpm", "myterm.AppImage", "myterm.dmg", "myterm.msi", "myterm-setup.exe"} {
		if _, _, ok := ClassifyAssetFormat(fn); !ok {
			t.Fatalf("expected %q to be classified", fn)
		}
	}

	cl := ParseConciseChangelog("## What's Changed\n- feat: "+strings.Repeat("x", 150)+"\n- fix: bug\n", "v2.0.0")
	if cl.FallbackSummary == "" && len(cl.Items) == 0 {
		t.Fatalf("expected non-empty parsed changelog: %+v", cl)
	}
	if got := truncateRunes("abcdef", 3); got != "ab…" {
		t.Fatalf("truncateRunes = %q", got)
	}
}

func FuzzCompareVersions(f *testing.F) {
	f.Add("v1.2.3", "1.2.3")
	f.Add("2.3.4-beta.2", "2.3.3")
	f.Add("0.0.0", "1.0.0-alpha.1")
	f.Add("invalid", "v1.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		ab := CompareVersions(a, b)
		ba := CompareVersions(b, a)
		if ab != -ba {
			t.Fatalf("antisymmetry violated: cmp(%q,%q)=%d cmp(%q,%q)=%d", a, b, ab, b, a, ba)
		}
	})
}

func FuzzParseSHA256Sums(f *testing.F) {
	validHash := strings.Repeat("a", 64)
	f.Add(validHash+"  myterm.tar.gz\n", "myterm.tar.gz")
	f.Add(validHash+" *myterm.zip\n", "myterm.zip")
	f.Add("# comment\ninvalid line\n", "myterm.tar.gz")
	f.Fuzz(func(t *testing.T, manifest, assetName string) {
		h, ok := ParseSHA256Sums(manifest, assetName)
		if !ok {
			return
		}
		if len(h) != 64 {
			t.Fatalf("invalid hash len %d: %q", len(h), h)
		}
		if _, err := hex.DecodeString(h); err != nil {
			t.Fatalf("non-hex hash returned: %q", h)
		}
	})
}

func TestUpdaterMacBundleSwapRelaunchAndDispatch(t *testing.T) {
	dir := t.TempDir()

	// 1. applyMacAppZip + replaceMacAppBundle (pure Go zip fallback path on Linux)
	appZip := filepath.Join(dir, "myterm-darwin-arm64.app.zip")
	zf, err := os.Create(appZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("myterm.app/Contents/MacOS/myterm")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(bytes.Repeat([]byte("MACHO"), 300))
	_ = zw.Close()
	_ = zf.Close()

	targetApp := filepath.Join(dir, "Applications", "myterm.app")
	if err := os.MkdirAll(filepath.Join(targetApp, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(targetApp, "Contents", "MacOS", "myterm"), []byte("old-mac"), 0o755)
	if _, err := applyMacAppZip(context.Background(), DownloadedUpdate{
		Format:    FormatMacAppZip,
		LocalPath: appZip,
		Env:       RuntimeEnv{GOOS: "darwin", AppBundlePath: targetApp},
	}); err == nil {
		t.Log("applyMacAppZip succeeded using host ditto")
	}
	stagedApp := filepath.Join(dir, "staged", "myterm.app")
	if err := os.MkdirAll(filepath.Join(stagedApp, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stagedApp, "Contents", "MacOS", "myterm"), []byte("new-mac"), 0o755)
	_ = replaceMacAppBundle(context.Background(), stagedApp, targetApp, true)

	// Empty zip without .app bundle -> error
	emptyZip := filepath.Join(dir, "noapp.zip")
	ezf, _ := os.Create(emptyZip)
	ezw := zip.NewWriter(ezf)
	_, _ = ezw.Create("README.txt")
	_ = ezw.Close()
	_ = ezf.Close()
	if _, err := applyMacAppZip(context.Background(), DownloadedUpdate{LocalPath: emptyZip, Env: RuntimeEnv{AppBundlePath: targetApp}}); err == nil {
		t.Fatal("expected error for app.zip without .app bundle")
	}
	if _, err := applyPortableZip(DownloadedUpdate{LocalPath: emptyZip, Env: RuntimeEnv{ExecutablePath: filepath.Join(dir, "myterm")}}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for portable zip without myterm binary")
	}

	// 2. SpawnDetachedRelaunch & SpawnDetachedRelaunchAfterPIDExit (covers detach_unix.go)
	if err := SpawnDetachedRelaunch("", nil); err == nil {
		t.Fatal("expected error for empty binPath")
	}
	if err := SpawnDetachedRelaunchAfterPIDExit(0, "", nil); err == nil {
		t.Fatal("expected error for empty binPath after PID exit")
	}
	if err := SpawnDetachedRelaunch("/bin/true", nil); err != nil {
		t.Fatalf("SpawnDetachedRelaunch /bin/true: %v", err)
	}
	if err := SpawnDetachedRelaunchAfterPIDExit(99999999, "/bin/true", nil); err != nil {
		t.Fatalf("SpawnDetachedRelaunchAfterPIDExit /bin/true: %v", err)
	}

	// 3. ApplyUpdate unsupported format error & FormatAppImage dispatch
	dummyPkg := filepath.Join(dir, "dummy.pkg")
	_ = os.WriteFile(dummyPkg, []byte("pkg"), 0o644)
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: dummyPkg, Format: FormatUnknown}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for FormatUnknown")
	}
	aiDst := filepath.Join(dir, "app.AppImage")
	_ = os.WriteFile(aiDst, []byte("old"), 0o755)
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: dummyPkg,
		Format:    FormatAppImage,
		Env:       RuntimeEnv{GOOS: "linux", AppImagePath: aiDst},
	}, ApplyOptions{}); err != nil {
		t.Fatalf("ApplyUpdate FormatAppImage: %v", err)
	}

	// 4. comparePrereleaseIdentifiers & assetMatchesArch & DetectRuntimeEnvironmentWithProbe Windows/Linux
	if CompareVersions("1.0.0-alpha.1", "1.0.0-alpha.2") >= 0 {
		t.Fatal("expected alpha.1 < alpha.2")
	}
	if CompareVersions("1.0.0-alpha.1", "1.0.0-alpha.beta") >= 0 {
		t.Fatal("expected numeric prerelease < alpha prerelease")
	}
	if CompareVersions("1.0.0-alpha", "1.0.0-alpha.1") >= 0 {
		t.Fatal("expected shorter prerelease < longer prerelease")
	}
	if CompareVersions("1.0.0-alpha.1", "1.0.0-1") <= 0 {
		t.Fatal("expected alpha > numeric prerelease")
	}

	_ = DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "windows",
		GOARCH:           "amd64",
		ExecutablePath:   `C:\Program Files\myterm\myterm.exe`,
		ProgramFilesDirs: []string{`C:\Program Files`},
		DirWritableFn:    func(string) bool { return false },
	})
	_ = DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:           "linux",
		GOARCH:         "arm64",
		ExecutablePath: "/usr/bin/myterm",
		HasBinaryFn:    func(n string) bool { return n == "dpkg-query" },
		RunCmdFn:       func(string, ...string) (string, error) { return "install ok installed", nil },
	})
	_ = DetectRuntimeEnvironmentWithProbe(EnvProbe{
		GOOS:             "linux",
		GOARCH:           "amd64",
		ExecutablePath:   "/opt/custom/myterm",
		OSReleaseContent: "ID=fedora\n",
		DirWritableFn:    func(string) bool { return true },
	})
}

func TestUpdaterRateLimitRollbackAndArchMatrix(t *testing.T) {
	// 1. CheckLatestWithConfig 403 rate-limit fallback to HTML redirect (stable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
		case r.URL.Path == "/releases/latest":
			w.Header().Set("Location", "/releases/tag/v2.5.0")
			w.WriteHeader(http.StatusFound)
		case r.URL.Path == "/releases":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="/owner/repo/releases/tag/v2.6.0-beta.1">v2.6.0-beta.1</a>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	resStable := CheckLatestWithConfig(context.Background(), "2.4.0", Config{
		APILatestURL:   srv.URL + "/api/latest",
		APIReleasesURL: srv.URL + "/api/releases",
		HTMLLatestURL:  srv.URL + "/releases/latest",
		ReleasesURL:    srv.URL + "/releases",
		Client:         srv.Client(),
		Channel:        ChannelStable,
	})
	if resStable.Status != StatusUpdateAvailable || resStable.LatestVersion != "2.5.0" {
		t.Fatalf("403 stable HTML fallback failed: %+v", resStable)
	}

	resPre := CheckLatestWithConfig(context.Background(), "2.5.0", Config{
		APILatestURL:   srv.URL + "/api/latest",
		APIReleasesURL: srv.URL + "/api/releases",
		HTMLLatestURL:  srv.URL + "/releases/latest",
		ReleasesURL:    srv.URL + "/releases",
		Client:         srv.Client(),
		Channel:        ChannelPrerelease,
	})
	if resPre.Status != StatusUpdateAvailable || resPre.LatestVersion != "2.6.0-beta.1" {
		t.Fatalf("403 prerelease HTML fallback failed: %+v", resPre)
	}

	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"tag_name":"v2.4.0-rc.1","prerelease":true,"draft":false,"html_url":"https://example.com/rc1","body":"- feat: rc","assets":[]},
			{"tag_name":"v2.3.3","prerelease":false,"draft":false,"html_url":"https://example.com/233","body":"- fix: stable","assets":[]}
		]`))
	}))
	defer jsonSrv.Close()

	rb := CheckLatestWithConfig(context.Background(), "2.3.4-beta.2", Config{
		APIReleasesURL: jsonSrv.URL,
		Client:         jsonSrv.Client(),
		Channel:        ChannelStable,
	})
	if rb.Status == StatusError || rb.LatestVersion != "2.3.3" || rb.AltPrereleaseVersion != "2.4.0-rc.1" || !rb.IsChannelRollback {
		t.Fatalf("unexpected rollback/hint result: %+v", rb)
	}

	// assetMatchesArch variants
	if ok, _ := assetMatchesArch("myterm-x86_64.rpm", "linux", "amd64"); !ok {
		t.Fatal("expected x86_64 to match amd64")
	}
	if ok, _ := assetMatchesArch("myterm-aarch64.rpm", "linux", "arm64"); !ok {
		t.Fatal("expected aarch64 to match arm64")
	}
	if ok, univ := assetMatchesArch("myterm-universal.dmg", "darwin", "arm64"); !ok || !univ {
		t.Fatal("expected universal to match arm64")
	}
	if ok, _ := assetMatchesArch("myterm-arm64.tar.gz", "linux", "amd64"); ok {
		t.Fatal("expected arm64 not to match amd64")
	}

	for _, name := range []string{
		"myterm-linux-amd64-standalone.tar.gz",
		"myterm-linux-amd64.tar.gz",
		"myterm-darwin-arm64.app.zip",
		"myterm-windows-amd64-portable.zip",
		"myterm-linux-x86_64.rpm",
		"myterm-linux-amd64.deb",
	} {
		if _, _, ok := ClassifyAssetFormat(name); !ok {
			t.Fatalf("expected %q to be classified", name)
		}
	}

	for _, env := range []RuntimeEnv{
		{GOOS: "linux", Method: InstallRPM},
		{GOOS: "linux", Method: InstallDEB},
		{GOOS: "linux", Method: InstallAppImage},
		{GOOS: "linux", Method: InstallPortable},
		{GOOS: "darwin", Method: InstallMacApp},
		{GOOS: "windows", Method: InstallWinSetup},
		{GOOS: "windows", Method: InstallPortable},
	} {
		if pf := preferredFormatsForEnv(env); len(pf) == 0 {
			t.Fatalf("preferredFormatsForEnv(%+v) returned empty", env)
		}
	}

	dir := t.TempDir()
	bin := bytes.Repeat([]byte("BIN"), 400)
	tgz := filepath.Join(dir, "a.tar.gz")
	tf, _ := os.Create(tgz)
	gw := gzip.NewWriter(tf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "myterm", Mode: 0o755, Size: int64(len(bin))})
	_, _ = tw.Write(bin)
	_ = tw.Close()
	_ = gw.Close()
	_ = tf.Close()
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: tgz,
		Format:    FormatPortableTar,
		Env:       RuntimeEnv{GOOS: "linux", ExecutablePath: filepath.Join(dir, "out", "myterm")},
	}, ApplyOptions{TargetInstallDir: filepath.Join(dir, "out")}); err != nil {
		t.Fatalf("ApplyUpdate FormatPortableTar: %v", err)
	}

	if _, err := applyLinuxDEB(context.Background(), DownloadedUpdate{LocalPath: filepath.Join(dir, "fake.deb")}, ApplyOptions{}); err == nil {
		t.Fatal("expected error for fake.deb install")
	}

	moreAssets := []ReleaseAsset{
		{Name: "myterm-darwin-universal.dmg", DownloadURL: "https://example.com/u.dmg"},
		{Name: "myterm-windows-amd64.msi", DownloadURL: "https://example.com/w.msi"},
		{Name: "myterm-linux-x86_64.AppImage", DownloadURL: "https://example.com/l.AppImage"},
	}
	if a := SelectBestAssetForPlatform(moreAssets, "darwin", "arm64"); a == nil {
		t.Fatal("expected darwin universal dmg match")
	}
	if a := SelectBestAssetForPlatform(moreAssets, "windows", "amd64"); a == nil {
		t.Fatal("expected windows msi match")
	}
	if a := SelectBestAssetForPlatform(moreAssets, "linux", "amd64"); a == nil {
		t.Fatal("expected linux AppImage match")
	}
}
