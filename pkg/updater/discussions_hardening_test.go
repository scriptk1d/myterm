// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file discussions_hardening_test.go
 * @brief Unit tests covering Ed25519 manifest signature verification, fail-closed SHA256SUMS checks,
 *        RPM/DEB downgrade & unsigned flag gating, AppImage/PortableZip/Windows/POSIX update helpers, and startup exe watch.
 * @ingroup updater
 */
package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseSigningEd25519AndFailClosedDownload(t *testing.T) {
	origPub := ReleaseSigningPublicKeyHex()
	defer func() { _ = SetReleaseSigningPublicKeyHex(origPub) }()

	if err := SetReleaseSigningPublicKeyHex("not-hex"); err == nil {
		t.Fatal("expected invalid hex key to fail")
	}
	if err := SetReleaseSigningPublicKeyHex("001122"); err == nil {
		t.Fatal("expected wrong-length key to fail")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	if err := SetReleaseSigningPublicKeyHex(pubHex); err != nil {
		t.Fatalf("SetReleaseSigningPublicKeyHex: %v", err)
	}

	manifest := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  myterm.AppImage\n")
	rawSig := ed25519.Sign(priv, manifest)
	hexSig := []byte(hex.EncodeToString(rawSig) + "  SHA256SUMS.txt\n")
	b64Sig := []byte(base64.StdEncoding.EncodeToString(rawSig) + "\n")

	if err := VerifyManifestEd25519(manifest, rawSig, pubHex); err != nil {
		t.Fatalf("raw sig verify failed: %v", err)
	}
	if err := VerifyManifestEd25519(manifest, hexSig, pubHex); err != nil {
		t.Fatalf("hex sig verify failed: %v", err)
	}
	if err := VerifyManifestEd25519(manifest, b64Sig, pubHex); err != nil {
		t.Fatalf("base64 sig verify failed: %v", err)
	}
	if err := VerifyManifestEd25519(manifest, []byte("bad-sig"), pubHex); err == nil {
		t.Fatal("expected bad signature to fail")
	}
	if err := VerifyManifestEd25519(append([]byte("tamper"), manifest...), hexSig, pubHex); err == nil {
		t.Fatal("expected tampered manifest to fail")
	}
	if err := VerifyManifestEd25519(manifest, hexSig, "zz"); err == nil {
		t.Fatal("expected invalid pubkey hex to fail")
	}

	payload := []byte("fake-myterm-appimage-binary-payload-v2.3.5")
	sum := sha256.Sum256(payload)
	sumsBody := fmt.Sprintf("%x  myterm-x86_64.AppImage\n", sum)
	validSig := hex.EncodeToString(ed25519.Sign(priv, []byte(sumsBody)))

	serveBadSig := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/myterm-x86_64.AppImage":
			_, _ = w.Write(payload)
		case "/SHA256SUMS.txt":
			_, _ = w.Write([]byte(sumsBody))
		case "/SHA256SUMS.txt.sig":
			if serveBadSig {
				_, _ = w.Write([]byte(strings.Repeat("00", 64)))
				return
			}
			_, _ = w.Write([]byte(validSig))
		case "/SHA256SUMS-wrong.txt":
			_, _ = w.Write([]byte(strings.Repeat("ff", 32) + "  myterm-x86_64.AppImage\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cand := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        "myterm-x86_64.AppImage",
			DownloadURL: srv.URL + "/myterm-x86_64.AppImage",
			Size:        int64(len(payload)),
		},
		Format: FormatAppImage,
	}

	// Empty download URL & missing checksumsURL must fail closed
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5", CandidateAsset{}, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{}, nil); err == nil {
		t.Fatal("expected empty DownloadURL error")
	}
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5", cand, "", RuntimeEnv{}, nil); err == nil {
		t.Fatal("expected fail-closed error when checksumsURL is empty")
	}

	// Valid Ed25519 signature + valid SHA-256
	var progCalls int
	dl, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5", cand, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{}, func(DownloadProgress) {
		progCalls++
	})
	if err != nil || !dl.SHA256Verified || progCalls == 0 {
		t.Fatalf("expected verified download, err=%v dl=%+v progCalls=%d", err, dl, progCalls)
	}
	_ = os.RemoveAll(filepath.Dir(dl.LocalPath))

	// Bad Ed25519 signature must fail closed
	serveBadSig = true
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5", cand, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{}, nil); err == nil {
		t.Fatal("expected bad detached Ed25519 signature to reject update")
	}

	// Disable Ed25519 key and verify SHA-256 mismatch still fails closed
	_ = SetReleaseSigningPublicKeyHex("")
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5", cand, srv.URL+"/SHA256SUMS-wrong.txt", RuntimeEnv{}, nil); err == nil {
		t.Fatal("expected SHA-256 mismatch to reject update")
	}
}

func TestApplyUpdateFormatsDowngradeFlagsAndOrchestrators(t *testing.T) {
	tmp := t.TempDir()
	pkgFile := filepath.Join(tmp, "myterm.pkg")
	if err := os.WriteFile(pkgFile, []byte("new-binary-content"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Empty / missing path & unsupported format
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{}, ApplyOptions{}); err == nil {
		t.Fatal("expected empty path error")
	}
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: filepath.Join(tmp, "missing")}, ApplyOptions{}); err == nil {
		t.Fatal("expected missing file error")
	}
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: pkgFile, Format: "unknown"}, ApplyOptions{}); err == nil {
		t.Fatal("expected unsupported format error")
	}

	// RPM: verify no --allow-unsigned-rpm or downgrade flags by default, and presence when enabled
	var capturedScript string
	dlRPM := DownloadedUpdate{
		LocalPath: pkgFile,
		Format:    FormatRPM,
		Env:       RuntimeEnv{ExecutablePath: "/opt/myterm/myterm (deleted)"},
	}
	_, err := ApplyUpdate(context.Background(), dlRPM, ApplyOptions{
		AllowDowngrade:   false,
		AllowUnsignedRPM: false,
		PrivilegedRunner: func(_ context.Context, script, _ string) (string, error) {
			capturedScript = script
			return "ok", nil
		},
	})
	if err != nil {
		t.Fatalf("applyLinuxRPM default: %v", err)
	}
	if strings.Contains(capturedScript, "--allow-unsigned-rpm") || strings.Contains(capturedScript, "--oldpackage") {
		t.Fatalf("unexpected downgrade/unsigned flags in default RPM script: %s", capturedScript)
	}

	_, err = ApplyUpdate(context.Background(), dlRPM, ApplyOptions{
		AllowDowngrade:   true,
		AllowUnsignedRPM: true,
		PrivilegedRunner: func(_ context.Context, script, _ string) (string, error) {
			capturedScript = script
			return "ok", nil
		},
	})
	if err != nil || !strings.Contains(capturedScript, "--oldpackage") || !strings.Contains(capturedScript, "--allow-unsigned-rpm") {
		t.Fatalf("expected downgrade & unsigned flags when opted in: err=%v script=%s", err, capturedScript)
	}

	// RPM elevation failure formatting
	_, err = ApplyUpdate(context.Background(), dlRPM, ApplyOptions{
		PrivilegedRunner: func(_ context.Context, _, _ string) (string, error) {
			return "authentication failed", ErrElevationRequired
		},
	})
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired, got %v", err)
	}

	// DEB with AllowDowngrade=true
	dlDEB := DownloadedUpdate{
		LocalPath: pkgFile,
		Format:    FormatDEB,
		Env:       RuntimeEnv{ExecutablePath: "/usr/bin/myterm"},
	}
	_, err = ApplyUpdate(context.Background(), dlDEB, ApplyOptions{
		AllowDowngrade: true,
		PrivilegedRunner: func(_ context.Context, script, _ string) (string, error) {
			capturedScript = script
			return "ok", nil
		},
	})
	if err != nil || !strings.Contains(capturedScript, "--allow-downgrades") {
		t.Fatalf("expected --allow-downgrades in DEB rollback script: err=%v script=%s", err, capturedScript)
	}

	// AppImage in-place update
	appImgTarget := filepath.Join(tmp, "myterm.AppImage")
	_ = os.WriteFile(appImgTarget, []byte("old-appimage"), 0o755)
	resAppImg, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: pkgFile,
		Format:    FormatAppImage,
		Env:       RuntimeEnv{AppImagePath: appImgTarget},
	}, ApplyOptions{})
	if err != nil || resAppImg.RelaunchBin != appImgTarget {
		t.Fatalf("applyLinuxAppImage failed: err=%v res=%+v", err, resAppImg)
	}
	if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: pkgFile, Format: FormatAppImage}, ApplyOptions{}); err == nil {
		t.Fatal("expected error when AppImage target path is empty")
	}

	// Portable ZIP update (entry size >= 1024 bytes per sanity guard)
	zipPath := filepath.Join(tmp, "portable.zip")
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	zf, _ := zw.Create("myterm-2.3.5/myterm")
	_, _ = zf.Write(bytes.Repeat([]byte("M"), 2048))
	_ = zw.Close()
	_ = os.WriteFile(zipPath, zbuf.Bytes(), 0o600)

	portDir := filepath.Join(tmp, "portable-install")
	_ = os.MkdirAll(portDir, 0o755)
	portExe := filepath.Join(portDir, "myterm")
	_ = os.WriteFile(portExe, []byte("old"), 0o755)
	resZip, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: zipPath,
		Format:    FormatPortableZip,
		Env:       RuntimeEnv{GOOS: "linux", ExecutablePath: portExe, TargetDir: portDir},
	}, ApplyOptions{})
	if err != nil || resZip.RelaunchBin != portExe {
		t.Fatalf("applyPortableZip failed: err=%v res=%+v", err, resZip)
	}

	// Windows NSIS & MSI PowerShell orchestrator script generation
	psNSISSilent := BuildWindowsInstallerPowerShell(1234, FormatWinSetup, `C:\Temp\setup.exe`, `D:\Apps\O'Connor\myterm\`, false, `D:\Apps\O'Connor\myterm\myterm.exe`)
	if !strings.Contains(psNSISSilent, "/S /D=") || !strings.Contains(psNSISSilent, "myterm-mydesk-svc") {
		t.Fatalf("unexpected NSIS silent script: %s", psNSISSilent)
	}
	psNSISInteractive := BuildWindowsInstallerPowerShell(1234, FormatWinSetup, `C:\Temp\setup.exe`, `C:\Program Files\myterm`, true, "")
	if strings.Contains(psNSISInteractive, "/S /D=") || !strings.Contains(psNSISInteractive, "'/D=' + $targetDir") {
		t.Fatalf("unexpected NSIS interactive script: %s", psNSISInteractive)
	}
	psMSIPassive := BuildWindowsInstallerPowerShell(1234, FormatWinMSI, `C:\Temp\myterm.msi`, `C:\Program Files\myterm`, false, "")
	if !strings.Contains(psMSIPassive, "'/passive'") {
		t.Fatalf("unexpected MSI passive script: %s", psMSIPassive)
	}
	psMSIInteractive := BuildWindowsInstallerPowerShell(1234, FormatWinMSI, `C:\Temp\myterm.msi`, `C:\Program Files\myterm`, true, "")
	if strings.Contains(psMSIInteractive, "'/passive'") {
		t.Fatalf("unexpected MSI interactive script: %s", psMSIInteractive)
	}

	if runtime.GOOS != "windows" {
		if _, err := ApplyUpdate(context.Background(), DownloadedUpdate{LocalPath: pkgFile, Format: FormatWinSetup}, ApplyOptions{}); err == nil {
			t.Fatal("expected non-Windows guard on FormatWinSetup")
		}
	}
	if runtime.GOOS == "linux" {
		if err := replaceMacAppBundle(context.Background(), filepath.Join(tmp, "a.app"), filepath.Join(tmp, "b.app"), false); err == nil {
			t.Fatal("expected osascript unavailable error on Linux")
		}
	}

	// Detached relaunch helpers
	if sh := BuildPOSIXWaitPIDAndExecScript(); !strings.Contains(sh, "kill -0") {
		t.Fatalf("unexpected POSIX wait-PID script: %s", sh)
	}
	if err := SpawnDetachedRelaunch("", nil); err == nil {
		t.Fatal("expected empty relaunch path error")
	}
	if err := SpawnDetachedRelaunchAfterPIDExit(999999, "", nil); err == nil {
		t.Fatal("expected empty relaunch path error")
	}
	if runtime.GOOS != "windows" {
		noopSh := filepath.Join(tmp, "noop.sh")
		_ = os.WriteFile(noopSh, []byte("#!/bin/sh\nexit 0\n"), 0o755)
		if err := SpawnDetachedRelaunchAfterPIDExit(99999999, noopSh, []string{"--check"}); err != nil {
			t.Fatalf("SpawnDetachedRelaunchAfterPIDExit: %v", err)
		}
		if err := SpawnDetachedRelaunchAfterPIDExit(0, noopSh, nil); err != nil {
			t.Fatalf("SpawnDetachedRelaunchAfterPIDExit(waitPID=0): %v", err)
		}
	}

	// Startup exe watch snapshot comparison
	prevSnap := initialExeSnap
	defer func() { initialExeSnap = prevSnap }()
	watchBin := filepath.Join(tmp, "watched-myterm")
	_ = os.WriteFile(watchBin, []byte("v1"), 0o755)
	st1, _ := os.Stat(watchBin)
	initialExeSnap = startupExeSnapshot{
		cleanPath: watchBin,
		size:      st1.Size(),
		modNano:   st1.ModTime().UnixNano(),
		valid:     true,
	}
	if changed, _ := HasInstalledBinaryChangedSinceStartup(); changed {
		t.Fatal("expected unchanged binary before overwrite")
	}
	_ = os.WriteFile(watchBin, []byte("v2-longer-binary"), 0o755)
	_ = os.Chtimes(watchBin, time.Now().Add(2*time.Second), time.Now().Add(2*time.Second))
	if changed, rel := HasInstalledBinaryChangedSinceStartup(); !changed || rel == "" {
		t.Fatalf("expected changed=true after binary replacement, got changed=%v rel=%q", changed, rel)
	}
}

func TestMacBundleDMGSimulationAndHelpers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock skipped on Windows")
	}
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "fakebin")
	_ = os.MkdirAll(binDir, 0o755)

	dittoScript := "#!/bin/sh\nif [ \"$1\" = \"-x\" ]; then\n  mkdir -p \"$4/myterm.app/Contents/MacOS\"\n  printf 'new-mac-binary' > \"$4/myterm.app/Contents/MacOS/myterm\"\n  chmod 755 \"$4/myterm.app/Contents/MacOS/myterm\"\n  exit 0\nfi\ncp -R \"$1\" \"$2\"\n"
	_ = os.WriteFile(filepath.Join(binDir, "ditto"), []byte(dittoScript), 0o755)

	hdiScript := "#!/bin/sh\nif [ \"$1\" = \"attach\" ]; then\n  mkdir -p \"$5/myterm.app/Contents/MacOS\"\n  printf 'dmg-mac-binary' > \"$5/myterm.app/Contents/MacOS/myterm\"\n  exit 0\nfi\nexit 0\n"
	_ = os.WriteFile(filepath.Join(binDir, "hdiutil"), []byte(hdiScript), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "xattr"), []byte("#!/bin/sh\nexit 0\n"), 0o755)

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	fakeArchive := filepath.Join(tmp, "myterm-darwin.app.zip")
	_ = os.WriteFile(fakeArchive, []byte("fake"), 0o644)

	destBundle := filepath.Join(tmp, "Applications", "myterm.app")
	_ = os.MkdirAll(filepath.Join(destBundle, "Contents", "MacOS"), 0o755)
	_ = os.WriteFile(filepath.Join(destBundle, "Contents", "MacOS", "myterm"), []byte("old"), 0o755)

	resApp, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: fakeArchive,
		Format:    FormatMacAppZip,
		Env:       RuntimeEnv{AppBundlePath: destBundle, DirWritable: true},
	}, ApplyOptions{})
	if err != nil || len(resApp.RelaunchArgs) == 0 {
		t.Fatalf("applyMacAppZip bundle failed: err=%v res=%+v", err, resApp)
	}

	// Standalone macOS binary extraction path
	standaloneExe := filepath.Join(tmp, "myterm-standalone")
	_ = os.WriteFile(standaloneExe, []byte("old"), 0o755)
	resStandalone, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: fakeArchive,
		Format:    FormatMacAppZip,
		Env:       RuntimeEnv{ExecutablePath: standaloneExe, DirWritable: true},
	}, ApplyOptions{})
	if err != nil || resStandalone.RelaunchBin != standaloneExe {
		t.Fatalf("applyMacAppZip standalone failed: err=%v res=%+v", err, resStandalone)
	}

	// DMG mount + atomic bundle replace
	fakeDMG := filepath.Join(tmp, "myterm.dmg")
	_ = os.WriteFile(fakeDMG, []byte("fake-dmg"), 0o644)
	resDMG, err := ApplyUpdate(context.Background(), DownloadedUpdate{
		LocalPath: fakeDMG,
		Format:    FormatDMG,
		Env:       RuntimeEnv{AppBundlePath: destBundle, DirWritable: true},
	}, ApplyOptions{})
	if err != nil || len(resDMG.RelaunchArgs) == 0 {
		t.Fatalf("applyMacDMG failed: err=%v res=%+v", err, resDMG)
	}

	// formatInstallErr & CheckLatest with canceled context
	if !errors.Is(formatInstallErr("rpm", "sudo: password is required", errors.New("exit 1")), ErrElevationRequired) {
		t.Fatal("expected ErrElevationRequired classification")
	}
	if formatInstallErr("rpm", "disk full", errors.New("exit 1")) == nil {
		t.Fatal("expected non-nil error")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = CheckLatest(cctx, "2.3.5-beta.1")
}

func TestParseSHA256SumsGitHubTildeSanitizationRPMAndDEB(t *testing.T) {
	const rpmHash = "7c977cbef80229e35d4f91c6016bd9c79eb5363786a63036136a8d483932820e"
	const debHash = "a8ef3aee5a08f413be25369aee908ae9afca405c57ab6db01744c72a81e2bb4f"
	manifest := rpmHash + "  myterm-2.3.5~beta.3-1.x86_64.rpm\n" +
		debHash + "  myterm_2.3.5~beta.3_amd64.deb\n"

	// GitHub Releases sanitizes '~' -> '.' on uploaded RPM/DEB filenames
	if got, ok := ParseSHA256Sums(manifest, "myterm-2.3.5.beta.3-1.x86_64.rpm"); !ok || got != rpmHash {
		t.Fatalf("expected RPM tilde-sanitized match %q, got (%q, %v)", rpmHash, got, ok)
	}
	if got, ok := ParseSHA256Sums(manifest, "myterm_2.3.5.beta.3_amd64.deb"); !ok || got != debHash {
		t.Fatalf("expected DEB tilde-sanitized match %q, got (%q, %v)", debHash, got, ok)
	}

	// Conflicting digests under normalized filename matching MUST fail closed
	conflict := rpmHash + "  myterm-2.3.5~beta.3-1.x86_64.rpm\n" +
		debHash + "  myterm-2.3.5~beta~3-1.x86_64.rpm\n"
	if got, ok := ParseSHA256Sums(conflict, "myterm-2.3.5.beta.3-1.x86_64.rpm"); ok {
		t.Fatalf("expected fail-closed on conflicting normalized digests, got %q", got)
	}
}

func TestProductionDefaultEd25519KeyEnforcedFailClosed(t *testing.T) {
	pubHex := ReleaseSigningPublicKeyHex()
	if pubHex == "" {
		t.Skip("default production Ed25519 release signing key is commented out / disabled")
	}
	raw, err := hex.DecodeString(pubHex)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Fatalf("invalid default production Ed25519 public key %q: %v", pubHex, err)
	}

	payload := []byte("myterm-test-binary")
	sum := sha256.Sum256(payload)
	manifest := fmt.Sprintf("%x  myterm-test.tar.gz\n", sum)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/myterm-test.tar.gz":
			_, _ = w.Write(payload)
		case "/SHA256SUMS.txt":
			_, _ = w.Write([]byte(manifest))
		case "/SHA256SUMS.txt.sig":
			_, _ = w.Write([]byte(strings.Repeat("00", ed25519.SignatureSize)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cand := CandidateAsset{
		Asset: ReleaseAsset{
			Name:        "myterm-test.tar.gz",
			DownloadURL: srv.URL + "/myterm-test.tar.gz",
			Size:        int64(len(payload)),
		},
		Format: FormatAppImage,
	}
	if _, err := DownloadAndVerifyAsset(context.Background(), srv.Client(), "2.3.5-beta.4", cand, srv.URL+"/SHA256SUMS.txt", RuntimeEnv{}, nil); err == nil {
		t.Fatal("expected DownloadAndVerifyAsset to fail closed with invalid SHA256SUMS.txt.sig using default production key")
	}
}
