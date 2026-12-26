// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wintun_privilege_p90_test.go
 * @brief Unit tests for Wintun discovery/extraction/SHA-256 verification and Linux CAP_NET_ADMIN helpers.
 * @ingroup wireguard
 */
package wireguard

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildFakePEForArch(tag, goarch string) []byte {
	buf := make([]byte, 160)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 64)
	buf[64] = 'P'
	buf[65] = 'E'
	buf[66] = 0
	buf[67] = 0
	mach := coffMachineForGOARCH(goarch)
	if mach == 0 {
		mach = 0x8664
	}
	binary.LittleEndian.PutUint16(buf[68:70], mach)
	binary.LittleEndian.PutUint16(buf[86:88], 0x2000) // IMAGE_FILE_DLL
	copy(buf[96:], tag)
	return buf
}

func buildFakePE(tag string) []byte {
	low := strings.ToLower(tag)
	switch {
	case strings.Contains(low, "arm64"):
		return buildFakePEForArch(tag, "arm64")
	case strings.Contains(low, "x86") || strings.Contains(low, "386"):
		return buildFakePEForArch(tag, "386")
	case strings.Contains(low, "arm"):
		return buildFakePEForArch(tag, "arm")
	default:
		return buildFakePEForArch(tag, "amd64")
	}
}

func buildTestZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestParseAndDiscoverWintunRelease(t *testing.T) {
	sampleHTML := `<html><body>
<ul>
  <li><a href="builds/wintun-0.14.9.zip">Download Wintun 0.14.9</a>
  SHA2-256: 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51</li>
</ul></body></html>`

	rel, err := ParseWintunReleaseHTML("https://www.wintun.net/", sampleHTML)
	if err != nil {
		t.Fatalf("ParseWintunReleaseHTML failed: %v", err)
	}
	if rel.Version != "0.14.9" || rel.FromFallback {
		t.Fatalf("unexpected release: %+v", rel)
	}
	if rel.ZipURL != "https://www.wintun.net/builds/wintun-0.14.9.zip" {
		t.Fatalf("unexpected zip url: %s", rel.ZipURL)
	}
	if rel.SHA256 != "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51" {
		t.Fatalf("unexpected sha256: %s", rel.SHA256)
	}

	// Reject untrusted external host in strict mode.
	evilHTML := `<a href="https://evil.example/builds/wintun-9.9.9.zip">dl</a> ` + DefaultWintunZipSHA256
	if _, err := ParseWintunReleaseHTML("https://www.wintun.net/", evilHTML); err == nil {
		t.Fatal("expected ParseWintunReleaseHTML to reject untrusted host")
	}

	// Mock HTTP discovery server (allowAnyHost=true for httptest localhost).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleHTML))
	}))
	defer srv.Close()
	got := DiscoverLatestWintunReleaseFromURL(context.Background(), srv.Client(), srv.URL+"/", true)
	if got.Version != "0.14.9" || got.FromFallback {
		t.Fatalf("expected mock server discovery 0.14.9, got %+v", got)
	}

	// HTTP 500 falls back deterministically to DefaultWintunRelease().
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	fb := DiscoverLatestWintunReleaseFromURL(context.Background(), badSrv.Client(), badSrv.URL+"/", true)
	if !fb.FromFallback || fb.Version != DefaultWintunVersion || fb.SHA256 != DefaultWintunZipSHA256 {
		t.Fatalf("expected deterministic fallback, got %+v", fb)
	}
}

func TestDownloadAndInstallWintun_ArchsAndSecurity(t *testing.T) {
	zipBytes := buildTestZip(t, map[string][]byte{
		"wintun/bin/amd64/wintun.dll": buildFakePE("AMD64"),
		"wintun/bin/arm64/wintun.dll": buildFakePE("ARM64"),
		"wintun/bin/x86/wintun.dll":   buildFakePE("X86"),
	})
	sum := sha256.Sum256(zipBytes)
	goodSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	// Verify all three architectures extract cleanly with progress callbacks.
	for goarch, tag := range map[string]string{"amd64": "AMD64", "arm64": "ARM64", "386": "X86"} {
		dest := t.TempDir()
		var progressCalled bool
		rel := WintunReleaseInfo{Version: "0.14.1", ZipURL: srv.URL + "/wintun.zip", SHA256: goodSHA}
		installed, needsUAC, err := DownloadAndInstallWintun(context.Background(), srv.Client(), rel, goarch, dest, func(written, _ int64) {
			if written > 0 {
				progressCalled = true
			}
		})
		if err != nil {
			t.Fatalf("arch %s failed: %v", goarch, err)
		}
		if needsUAC {
			t.Fatalf("arch %s unexpectedly needed UAC on temp dir", goarch)
		}
		if !progressCalled {
			t.Fatalf("arch %s expected progress callback", goarch)
		}
		raw, err := os.ReadFile(installed)
		if err != nil {
			t.Fatalf("read installed %s: %v", installed, err)
		}
		if !bytes.Contains(raw, []byte(tag)) {
			t.Fatalf("arch %s extracted wrong DLL content", goarch)
		}
	}

	// SHA-256 mismatch must reject before writing anything to disk.
	badDest := t.TempDir()
	badRel := WintunReleaseInfo{Version: "0.14.1", ZipURL: srv.URL + "/wintun.zip", SHA256: strings.Repeat("0", 64)}
	if _, _, err := DownloadAndInstallWintun(context.Background(), srv.Client(), badRel, "amd64", badDest, nil); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if _, err := os.Stat(filepath.Join(badDest, "wintun.dll")); !os.IsNotExist(err) {
		t.Fatal("wintun.dll must not be written when SHA-256 fails")
	}

	// Zip-slip rejection.
	slipZip := buildTestZip(t, map[string][]byte{
		"../../evil/wintun.dll": buildFakePE("EVIL"),
	})
	if _, err := ExtractWintunDLLFromZip(slipZip, "amd64"); err == nil {
		t.Fatal("expected zip-slip rejection")
	}

	// Invalid PE header rejection.
	badPEZip := buildTestZip(t, map[string][]byte{
		"wintun/bin/amd64/wintun.dll": bytes.Repeat([]byte("X"), 128),
	})
	if _, err := ExtractWintunDLLFromZip(badPEZip, "amd64"); err == nil {
		t.Fatal("expected invalid PE header rejection")
	}
}

func TestWintunSearchPathsAndElevatedCopy(t *testing.T) {
	paths := WintunSearchPaths("/app/dir", "/win/System32")
	if len(paths) != 2 || !strings.HasSuffix(paths[0], "wintun.dll") || !strings.HasSuffix(paths[1], "wintun.dll") {
		t.Fatalf("unexpected search paths: %+v", paths)
	}

	stage := filepath.Join(t.TempDir(), "staged.dll")
	if err := os.WriteFile(stage, buildFakePE("STAGE"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetDir := t.TempDir()
	if err := CopyWintunFileElevated(stage, targetDir); err != nil {
		t.Fatalf("CopyWintunFileElevated failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(targetDir, "wintun.dll"))
	if err != nil || !bytes.Contains(got, []byte("STAGE")) {
		t.Fatalf("expected copied dll in targetDir, err=%v", err)
	}
}

func TestLinuxCapNetAdminAndErrorClassification(t *testing.T) {
	// CAP_NET_ADMIN is bit 12 (0x1000).
	withCap := "Name:\tmyterm\nCapEff:\t0000000000001000\n"
	withoutCap := "Name:\tmyterm\nCapEff:\t0000000000000000\n"
	otherCap := "Name:\tmyterm\nCapEff:\t0000000000002000\n"

	if !ParseProcStatusHasCapNetAdmin(withCap) {
		t.Fatal("expected CapEff 0x1000 to match CAP_NET_ADMIN")
	}
	if ParseProcStatusHasCapNetAdmin(withoutCap) {
		t.Fatal("expected CapEff 0x0 to not match CAP_NET_ADMIN")
	}
	if ParseProcStatusHasCapNetAdmin(otherCap) {
		t.Fatal("expected CapEff 0x2000 to not match CAP_NET_ADMIN")
	}

	if got := ClassifyTUNError(errors.New("Error loading wintun.dll DLL: The specified module could not be found.")); got != FallbackReasonWintunMissing {
		t.Fatalf("expected wintun_missing, got %q", got)
	}
	if got := ClassifyTUNError(errors.New("CreateTUN: operation not permitted")); got != FallbackReasonPrivilege {
		t.Fatalf("expected privilege_denied, got %q", got)
	}
	if got := ClassifyTUNError(errors.New("Access is denied.")); got != FallbackReasonPrivilege {
		t.Fatalf("expected privilege_denied for Access is denied, got %q", got)
	}

	cmd := BuildLinuxSetcapCommand("/usr/local/bin/myterm")
	if len(cmd) != 3 || cmd[1] != "cap_net_admin+ep" || cmd[2] != "/usr/local/bin/myterm" {
		t.Fatalf("unexpected setcap argv: %+v", cmd)
	}
	if unsup, _ := DetectSetcapFilesystemUnsupported("/tmp/.mount_mytermXYZ/usr/bin/myterm"); !unsup {
		t.Fatal("expected AppImage FUSE mount to be detected as unsupported for setcap")
	}
	if arg := BuildInstallWintunCLIArg(`C:\Users\Test\wintun.dll`); !strings.HasPrefix(arg, `--install-wintun "`) {
		t.Fatalf("unexpected install-wintun CLI arg: %s", arg)
	}
}
