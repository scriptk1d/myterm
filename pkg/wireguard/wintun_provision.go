// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wintun_provision.go
 * @brief Cross-platform Wintun discovery, SHA-256 verified download, safe zip extraction,
 *        PE header validation, and local DLL installation helpers.
 * @ingroup wireguard
 */
package wireguard

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// WintunOfficialHomeURL is the official Wintun release landing page.
	WintunOfficialHomeURL = "https://www.wintun.net/"

	// DefaultWintunVersion is the deterministic fallback release version verified against wintun.net.
	DefaultWintunVersion = "0.14.1"

	// DefaultWintunZipURL is the fallback official release archive URL.
	DefaultWintunZipURL = "https://www.wintun.net/builds/wintun-0.14.1.zip"

	// DefaultWintunZipSHA256 is the official SHA-256 digest of wintun-0.14.1.zip from wintun.net.
	DefaultWintunZipSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

	maxWintunPageBytes = 1 << 20  // 1 MiB
	maxWintunZipBytes  = 32 << 20 // 32 MiB
	maxWintunDLLBytes  = 16 << 20 // 16 MiB
)

var (
	wintunHrefRe   = regexp.MustCompile(`(?i)href\s*=\s*["']([^"']*builds/wintun-([0-9]+(?:\.[0-9]+)+)\.zip)["']`)
	wintunSHA256Re = regexp.MustCompile(`(?i)\b([0-9a-f]{64})\b`)

	// Pinned known official Wintun release archive SHA-256 digests.
	knownWintunReleaseSHA256 = map[string]string{
		"0.14.1": DefaultWintunZipSHA256,
	}

	wintunSkipAuthenticodeForTest atomic.Bool
)

// WintunReleaseInfo describes a verified Wintun archive release.
type WintunReleaseInfo struct {
	Version      string `json:"version"`
	ZipURL       string `json:"zip_url"`
	SHA256       string `json:"sha256"`
	FromFallback bool   `json:"from_fallback"`
}

// DefaultWintunRelease returns the pinned fallback Wintun release metadata.
func DefaultWintunRelease() WintunReleaseInfo {
	return WintunReleaseInfo{
		Version:      DefaultWintunVersion,
		ZipURL:       DefaultWintunZipURL,
		SHA256:       DefaultWintunZipSHA256,
		FromFallback: true,
	}
}

// WintunArchForGOARCH maps a Go GOARCH value to the directory name inside wintun-<ver>.zip.
func WintunArchForGOARCH(goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return "amd64", nil
	case "arm64":
		return "arm64", nil
	case "386":
		return "x86", nil
	case "arm":
		return "arm", nil
	default:
		return "", fmt.Errorf("wintun: unsupported architecture %q", goarch)
	}
}

// WintunSearchPaths returns the exact directories searched by golang.zx2c4.com/wintun.
// Because golang.zx2c4.com/wintun/dll.go calls LoadLibraryEx with
// LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32, SetDllDirectoryW is ignored
// and wintun.dll must reside beside the executable or inside System32.
func WintunSearchPaths(exeDir, system32Dir string) []string {
	var out []string
	if d := strings.TrimSpace(exeDir); d != "" {
		out = append(out, filepath.Join(d, "wintun.dll"))
	}
	if d := strings.TrimSpace(system32Dir); d != "" {
		out = append(out, filepath.Join(d, "wintun.dll"))
	}
	return out
}

// CheckWintunInstalled reports whether wintun.dll exists in a directory searched by golang.zx2c4.com/wintun.
func CheckWintunInstalled() (bool, string) {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		if realExe, err2 := filepath.EvalSymlinks(exe); err2 == nil {
			exe = realExe
		}
		exeDir = filepath.Dir(exe)
	}
	sys32 := ""
	if runtime.GOOS == "windows" {
		root := strings.TrimSpace(os.Getenv("SystemRoot"))
		if root == "" {
			root = `C:\Windows`
		}
		sys32 = filepath.Join(root, "System32")
	}
	for _, p := range WintunSearchPaths(exeDir, sys32) {
		st, err := os.Stat(p)
		if err != nil || st.IsDir() || st.Size() < 128 || st.Size() > maxWintunDLLBytes {
			continue
		}
		f, oErr := os.Open(p)
		if oErr != nil {
			continue
		}
		hdr := make([]byte, 4096)
		n, _ := io.ReadFull(f, hdr)
		_ = f.Close()
		if n >= 128 && VerifyPEHeaderForArch(hdr[:n], runtime.GOARCH) == nil {
			return true, p
		}
	}
	return false, ""
}

// WintunStagingPath returns a user-writable staging path for wintun.dll before optional UAC copy.
func WintunStagingPath() (string, error) {
	base := ""
	if runtime.GOOS == "windows" {
		base = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if base == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		} else {
			base = dir
		}
	}
	return filepath.Join(base, "myterm", "staging", "wintun.dll"), nil
}

// ParseWintunReleaseHTML extracts the latest Wintun zip URL, version, and SHA-256 digest from wintun.net HTML.
func ParseWintunReleaseHTML(baseURL, html string) (WintunReleaseInfo, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return WintunReleaseInfo{}, err
	}
	matches := wintunHrefRe.FindAllStringSubmatchIndex(html, -1)
	if len(matches) == 0 {
		return WintunReleaseInfo{}, errors.New("wintun: no builds/wintun-<ver>.zip link found")
	}
	for _, m := range matches {
		rawHref := html[m[2]:m[3]]
		ver := html[m[4]:m[5]]
		ref, err := url.Parse(rawHref)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(ref)
		if !isAllowedWintunURL(resolved) {
			continue
		}
		if pinned, hasPin := knownWintunReleaseSHA256[ver]; hasPin {
			return WintunReleaseInfo{
				Version:      ver,
				ZipURL:       resolved.String(),
				SHA256:       pinned,
				FromFallback: false,
			}, nil
		}
		// Inspect only up to the end of the enclosing list/table item or next anchor (max 384 bytes).
		windowEnd := m[1] + 384
		if windowEnd > len(html) {
			windowEnd = len(html)
		}
		window := html[m[1]:windowEnd]
		for _, stopTag := range []string{"</li>", "</tr>", "<a ", "<A "} {
			if idx := strings.Index(window, stopTag); idx >= 0 {
				window = window[:idx]
			}
		}
		shaMatch := wintunSHA256Re.FindStringSubmatch(window)
		if len(shaMatch) < 2 {
			continue
		}
		return WintunReleaseInfo{
			Version:      ver,
			ZipURL:       resolved.String(),
			SHA256:       strings.ToLower(shaMatch[1]),
			FromFallback: false,
		}, nil
	}
	return WintunReleaseInfo{}, errors.New("wintun: release link found without valid SHA-256 checksum")
}

func isAllowedWintunURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "https" && (host == "wintun.net" || host == "www.wintun.net") {
		return true
	}
	return false
}

// DiscoverLatestWintunRelease fetches wintun.net to discover the latest official zip URL and SHA-256,
// falling back deterministically to DefaultWintunRelease() if unreachable or unparseable.
func DiscoverLatestWintunRelease(ctx context.Context, client *http.Client) WintunReleaseInfo {
	return DiscoverLatestWintunReleaseFromURL(ctx, client, WintunOfficialHomeURL, false)
}

// DiscoverLatestWintunReleaseFromURL is the configurable implementation of DiscoverLatestWintunRelease.
func DiscoverLatestWintunReleaseFromURL(ctx context.Context, client *http.Client, pageURL string, allowAnyHost bool) WintunReleaseInfo {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, pageURL, nil)
	if err != nil {
		return DefaultWintunRelease()
	}
	req.Header.Set("User-Agent", "myterm-wintun-provisioner/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return DefaultWintunRelease()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DefaultWintunRelease()
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWintunPageBytes))
	if err != nil {
		return DefaultWintunRelease()
	}
	if allowAnyHost {
		if rel, err := parseWintunReleaseHTMLUnrestricted(pageURL, string(body)); err == nil {
			return rel
		}
		return DefaultWintunRelease()
	}
	rel, err := ParseWintunReleaseHTML(pageURL, string(body))
	if err != nil {
		return DefaultWintunRelease()
	}
	return rel
}

func parseWintunReleaseHTMLUnrestricted(baseURL, html string) (WintunReleaseInfo, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return WintunReleaseInfo{}, err
	}
	matches := wintunHrefRe.FindAllStringSubmatchIndex(html, -1)
	if len(matches) == 0 {
		return WintunReleaseInfo{}, errors.New("wintun: no release link found")
	}
	m := matches[0]
	rawHref := html[m[2]:m[3]]
	ver := html[m[4]:m[5]]
	ref, err := url.Parse(rawHref)
	if err != nil {
		return WintunReleaseInfo{}, err
	}
	resolved := base.ResolveReference(ref)
	windowEnd := m[1] + 512
	if windowEnd > len(html) {
		windowEnd = len(html)
	}
	shaMatch := wintunSHA256Re.FindStringSubmatch(html[m[1]:windowEnd])
	if len(shaMatch) < 2 {
		return WintunReleaseInfo{}, errors.New("wintun: missing sha256")
	}
	return WintunReleaseInfo{
		Version:      ver,
		ZipURL:       resolved.String(),
		SHA256:       strings.ToLower(shaMatch[1]),
		FromFallback: false,
	}, nil
}

func coffMachineForGOARCH(goarch string) uint16 {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return 0x8664 // IMAGE_FILE_MACHINE_AMD64
	case "arm64":
		return 0xAA64 // IMAGE_FILE_MACHINE_ARM64
	case "386":
		return 0x014C // IMAGE_FILE_MACHINE_I386
	case "arm":
		return 0x01C4 // IMAGE_FILE_MACHINE_ARMNT
	default:
		return 0
	}
}

// VerifyPEHeader validates the DOS "MZ" header, PE "PE\0\0" signature, and COFF IMAGE_FILE_DLL flag.
func VerifyPEHeader(data []byte) error {
	return VerifyPEHeaderForArch(data, "")
}

// VerifyPEHeaderForArch validates the PE/COFF DLL structure and (when goarch != "") COFF target machine architecture.
func VerifyPEHeaderForArch(data []byte, goarch string) error {
	if len(data) < 96 {
		return fmt.Errorf("wintun: dll too small (%d bytes)", len(data))
	}
	if data[0] != 'M' || data[1] != 'Z' {
		return errors.New("wintun: invalid PE/DLL header (missing MZ signature)")
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff < 64 || peOff+24 > len(data) {
		return fmt.Errorf("wintun: invalid PE header offset (%d)", peOff)
	}
	if data[peOff] != 'P' || data[peOff+1] != 'E' || data[peOff+2] != 0 || data[peOff+3] != 0 {
		return errors.New("wintun: missing PE00 signature")
	}
	machine := binary.LittleEndian.Uint16(data[peOff+4 : peOff+6])
	characteristics := binary.LittleEndian.Uint16(data[peOff+22 : peOff+24])
	const imageFileDLL = 0x2000
	if characteristics&imageFileDLL == 0 {
		return errors.New("wintun: PE binary is not marked as a DLL (missing IMAGE_FILE_DLL)")
	}
	if wantMachine := coffMachineForGOARCH(goarch); wantMachine != 0 && machine != wantMachine {
		return fmt.Errorf("wintun: PE COFF machine 0x%04x does not match %s (0x%04x)", machine, goarch, wantMachine)
	}
	return nil
}

// ExtractWintunDLLFromZip safely extracts wintun/bin/<wintunArch>/wintun.dll from zipBytes.
// It rejects zip-slip paths, oversized entries, missing entries, and invalid PE headers.
func ExtractWintunDLLFromZip(zipBytes []byte, goarch string) ([]byte, error) {
	wintunArch, err := WintunArchForGOARCH(goarch)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("wintun: open zip: %w", err)
	}
	wantEntry := "wintun/bin/" + wintunArch + "/wintun.dll"
	for _, f := range zr.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, ":") {
			return nil, fmt.Errorf("wintun: unsafe zip entry path %q", f.Name)
		}
		if strings.EqualFold(name, wantEntry) {
			if f.FileInfo().IsDir() {
				continue
			}
			if f.UncompressedSize64 > maxWintunDLLBytes {
				return nil, fmt.Errorf("wintun: dll entry exceeds limit (%d bytes)", f.UncompressedSize64)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("wintun: open zip entry: %w", err)
			}
			data, err := io.ReadAll(io.LimitReader(rc, maxWintunDLLBytes+1))
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("wintun: read zip entry: %w", err)
			}
			if len(data) > maxWintunDLLBytes {
				return nil, errors.New("wintun: extracted dll exceeds safety limit")
			}
			if err := VerifyPEHeaderForArch(data, goarch); err != nil {
				return nil, err
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("wintun: archive missing %s", wantEntry)
}

// DownloadAndInstallWintun downloads rel.ZipURL, verifies SHA-256 before extraction,
// extracts the matching architecture wintun.dll, validates its PE MZ header, and writes atomically to destDir.
// If destDir is write-protected (permission denied), it stages the DLL into WintunStagingPath()
// and returns (stagedPath, true, nil) so the caller can invoke UAC elevation.
func DownloadAndInstallWintun(
	ctx context.Context,
	client *http.Client,
	rel WintunReleaseInfo,
	goarch string,
	destDir string,
	progressFn func(written, total int64),
) (installedPath string, needsElevation bool, err error) {
	if strings.TrimSpace(rel.ZipURL) == "" {
		rel = DefaultWintunRelease()
	}
	expectedHash := strings.ToLower(strings.TrimSpace(rel.SHA256))
	if len(expectedHash) != 64 {
		return "", false, errors.New("wintun: invalid expected SHA-256 checksum")
	}
	if _, err := hex.DecodeString(expectedHash); err != nil {
		return "", false, fmt.Errorf("wintun: invalid expected SHA-256 hex: %w", err)
	}
	parsedZipURL, err := url.Parse(strings.TrimSpace(rel.ZipURL))
	if err != nil {
		return "", false, fmt.Errorf("wintun: invalid download URL: %w", err)
	}
	allowLoopbackTest := client != nil && (parsedZipURL.Hostname() == "127.0.0.1" || parsedZipURL.Hostname() == "::1" || parsedZipURL.Hostname() == "localhost")
	if !allowLoopbackTest && !isAllowedWintunURL(parsedZipURL) {
		return "", false, fmt.Errorf("wintun: untrusted download URL %q (only https://www.wintun.net is allowed)", rel.ZipURL)
	}
	baseClient := client
	if baseClient == nil {
		baseClient = &http.Client{Timeout: 90 * time.Second}
	}
	dlClient := *baseClient
	if dlClient.Timeout <= 0 {
		dlClient.Timeout = 90 * time.Second
	}
	dlClient.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("wintun: too many HTTP redirects")
		}
		if r.URL == nil {
			return errors.New("wintun: nil redirect URL")
		}
		if allowLoopbackTest && (r.URL.Hostname() == "127.0.0.1" || r.URL.Hostname() == "::1" || r.URL.Hostname() == "localhost") {
			return nil
		}
		if !isAllowedWintunURL(r.URL) {
			return fmt.Errorf("wintun: blocked redirect to untrusted URL %q", r.URL.String())
		}
		return nil
	}
	client = &dlClient
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.ZipURL, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("User-Agent", "myterm-wintun-provisioner/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("wintun: download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("wintun: HTTP %d downloading %s", resp.StatusCode, rel.ZipURL)
	}

	hasher := sha256.New()
	var buf bytes.Buffer
	total := resp.ContentLength
	tmp := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			written += int64(n)
			if written > maxWintunZipBytes {
				return "", false, errors.New("wintun: archive exceeds maximum size limit")
			}
			_, _ = hasher.Write(tmp[:n])
			_, _ = buf.Write(tmp[:n])
			if progressFn != nil {
				progressFn(written, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", false, fmt.Errorf("wintun: stream read failed: %w", rerr)
		}
	}

	gotHash := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		return "", false, fmt.Errorf("wintun: SHA-256 mismatch (expected %s, got %s)", expectedHash, gotHash)
	}

	dllBytes, err := ExtractWintunDLLFromZip(buf.Bytes(), goarch)
	if err != nil {
		return "", false, err
	}
	return writeWintunBytesWithStaging(dllBytes, destDir)
}

// InstallLocalWintunFile installs a user-selected local wintun.dll or wintun-*.zip into destDir.
func InstallLocalWintunFile(srcPath, goarch, destDir string) (installedPath string, needsElevation bool, err error) {
	srcPath = strings.TrimSpace(srcPath)
	if srcPath == "" {
		return "", false, errors.New("wintun: empty source file path")
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		return "", false, fmt.Errorf("wintun: stat local file: %w", err)
	}
	if st.IsDir() {
		return "", false, errors.New("wintun: local path is a directory")
	}
	if st.Size() > maxWintunZipBytes {
		return "", false, errors.New("wintun: local file exceeds maximum size limit")
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return "", false, fmt.Errorf("wintun: open local file: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxWintunZipBytes+1))
	_ = f.Close()
	if err != nil {
		return "", false, fmt.Errorf("wintun: read local file: %w", err)
	}
	if len(raw) > maxWintunZipBytes {
		return "", false, errors.New("wintun: local file exceeds maximum size limit")
	}
	var dllBytes []byte
	if strings.EqualFold(filepath.Ext(srcPath), ".zip") {
		dllBytes, err = ExtractWintunDLLFromZip(raw, goarch)
		if err != nil {
			return "", false, err
		}
	} else {
		if err := VerifyPEHeaderForArch(raw, goarch); err != nil {
			return "", false, err
		}
		dllBytes = raw
	}
	return writeWintunBytesWithStaging(dllBytes, destDir)
}

func writeWintunBytesWithStaging(dllBytes []byte, destDir string) (string, bool, error) {
	if strings.TrimSpace(destDir) != "" {
		targetPath := filepath.Join(destDir, "wintun.dll")
		if err := atomicWriteFileWithVerify(targetPath, dllBytes, 0o644, true); err == nil {
			return targetPath, false, nil
		} else if !isWritePermissionError(err) {
			return "", false, err
		}
	}
	stagedPath, err := WintunStagingPath()
	if err != nil {
		return "", false, err
	}
	stageDir := filepath.Dir(stagedPath)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return "", false, fmt.Errorf("wintun: create staging dir: %w", err)
	}
	_ = hardenStagingDirACLOS(stageDir)
	if err := atomicWriteFileWithVerify(stagedPath, dllBytes, 0o600, true); err != nil {
		return "", false, fmt.Errorf("wintun: write staging dll: %w", err)
	}
	return stagedPath, true, nil
}

// CopyWintunFileElevatedCLI is invoked strictly by `myterm --install-wintun <path> --install-wintun-sha256 <hex>`.
// It confines <path> to canonical WintunStagingPath(), verifies expectedSHA256 in constant time,
// validates the PE/COFF architecture and Windows Authenticode signature, atomically installs beside myterm.exe,
// and deletes the staged file.
func CopyWintunFileElevatedCLI(stagedPath, expectedSHA256 string) error {
	stagedPath = strings.TrimSpace(stagedPath)
	if stagedPath == "" {
		return errors.New("wintun: missing staged dll path")
	}
	canonStage, err := WintunStagingPath()
	if err != nil {
		return fmt.Errorf("wintun: resolve canonical staging path: %w", err)
	}
	cleanArg := filepath.Clean(stagedPath)
	cleanCanon := filepath.Clean(canonStage)
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(cleanArg, cleanCanon) {
			return fmt.Errorf("wintun: refusing non-canonical staging path %q", stagedPath)
		}
	} else if cleanArg != cleanCanon {
		return fmt.Errorf("wintun: refusing non-canonical staging path %q", stagedPath)
	}
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expectedSHA256) != 64 {
		return errors.New("wintun: missing or invalid --install-wintun-sha256 digest")
	}
	if _, err := hex.DecodeString(expectedSHA256); err != nil {
		return fmt.Errorf("wintun: invalid --install-wintun-sha256 hex: %w", err)
	}
	return copyWintunVerifiedInternal(cleanCanon, "", expectedSHA256, runtime.GOARCH, true)
}

// CopyWintunFileElevated validates stagedPath as a PE DLL and atomically copies it to targetDir/wintun.dll.
// When targetDir is empty, it enforces canonical WintunStagingPath() confinement and deletes the staged file.
func CopyWintunFileElevated(stagedPath, targetDir string) error {
	stagedPath = strings.TrimSpace(stagedPath)
	if stagedPath == "" {
		return errors.New("wintun: missing staged dll path")
	}
	removeStaged := false
	archCheck := ""
	if strings.TrimSpace(targetDir) == "" {
		canonStage, err := WintunStagingPath()
		if err != nil {
			return err
		}
		if !strings.EqualFold(filepath.Clean(stagedPath), filepath.Clean(canonStage)) {
			return fmt.Errorf("wintun: refusing non-canonical staging path %q", stagedPath)
		}
		removeStaged = true
		archCheck = runtime.GOARCH
	}
	return copyWintunVerifiedInternal(stagedPath, targetDir, "", archCheck, removeStaged)
}

func copyWintunVerifiedInternal(stagedPath, targetDir, expectedSHA256, goarch string, removeStaged bool) error {
	lst, err := os.Lstat(stagedPath)
	if err != nil {
		return fmt.Errorf("wintun: stat staged dll: %w", err)
	}
	if lst.Mode()&os.ModeSymlink != 0 || lst.IsDir() {
		return errors.New("wintun: staged dll must be a regular file (not symlink or directory)")
	}
	if lst.Size() < 96 || lst.Size() > maxWintunDLLBytes {
		return fmt.Errorf("wintun: staged dll size %d out of bounds", lst.Size())
	}
	f, err := os.Open(stagedPath)
	if err != nil {
		return fmt.Errorf("wintun: open staged dll: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWintunDLLBytes+1))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("wintun: read staged dll: %w", err)
	}
	if len(data) > maxWintunDLLBytes {
		return errors.New("wintun: staged dll exceeds maximum size")
	}
	if expectedSHA256 != "" {
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(expectedSHA256)) != 1 {
			return fmt.Errorf("wintun: staged dll SHA-256 mismatch (got %s, expected %s)", gotHex, expectedSHA256)
		}
	}
	if err := VerifyPEHeaderForArch(data, goarch); err != nil {
		return err
	}
	if strings.TrimSpace(targetDir) == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("wintun: resolve exe path: %w", err)
		}
		if realExe, err2 := filepath.EvalSymlinks(exe); err2 == nil {
			exe = realExe
		}
		targetDir = filepath.Dir(exe)
	}
	if err := atomicWriteFileWithVerify(filepath.Join(targetDir, "wintun.dll"), data, 0o644, true); err != nil {
		return err
	}
	if removeStaged {
		_ = os.Remove(stagedPath)
	}
	return nil
}

func atomicWriteFile(dstPath string, data []byte, perm os.FileMode) error {
	return atomicWriteFileWithVerify(dstPath, data, perm, false)
}

func atomicWriteFileWithVerify(dstPath string, data []byte, perm os.FileMode, checkAuthenticode bool) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wintun-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if checkAuthenticode {
		if err := verifyWintunAuthenticodeOS(tmpName); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isWritePermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "permission denied") ||
		strings.Contains(low, "access is denied") ||
		strings.Contains(low, "read-only file system") ||
		strings.Contains(low, "operation not permitted")
}

const expectedWintunSignerCN = "WireGuard LLC"

// validateWintunSignerSubject enforces that the Authenticode leaf signer certificate
// belongs strictly to WireGuard LLC, rejecting arbitrary validly-signed Windows/third-party DLLs.
func validateWintunSignerSubject(x509CN, displayCN string, org []string) error {
	cn := strings.TrimSpace(x509CN)
	disp := strings.TrimSpace(displayCN)
	if !strings.EqualFold(cn, expectedWintunSignerCN) {
		return fmt.Errorf("wintun: untrusted Authenticode signer CN %q (expected %q)", cn, expectedWintunSignerCN)
	}
	if disp != "" && !strings.EqualFold(disp, expectedWintunSignerCN) {
		return fmt.Errorf("wintun: Authenticode signer display name mismatch %q (expected %q)", disp, expectedWintunSignerCN)
	}
	if len(org) > 0 {
		matched := false
		for _, o := range org {
			if strings.EqualFold(strings.TrimSpace(o), expectedWintunSignerCN) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("wintun: untrusted Authenticode signer Organization %v (expected %q)", org, expectedWintunSignerCN)
		}
	}
	return nil
}
