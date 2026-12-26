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
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() >= 64 {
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
		// Inspect the window immediately following the anchor for its published SHA2-256 hash.
		windowEnd := m[1] + 512
		if windowEnd > len(html) {
			windowEnd = len(html)
		}
		shaMatch := wintunSHA256Re.FindStringSubmatch(html[m[1]:windowEnd])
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

// VerifyPEHeader checks that data starts with the DOS/PE "MZ" signature and meets minimum length.
func VerifyPEHeader(data []byte) error {
	if len(data) < 64 {
		return fmt.Errorf("wintun: dll too small (%d bytes)", len(data))
	}
	if data[0] != 'M' || data[1] != 'Z' {
		return errors.New("wintun: invalid PE/DLL header (missing MZ signature)")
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
			if err := VerifyPEHeader(data); err != nil {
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
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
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
	if gotHash != expectedHash {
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
	raw, err := os.ReadFile(srcPath)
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
		if err := VerifyPEHeader(raw); err != nil {
			return "", false, err
		}
		dllBytes = raw
	}
	return writeWintunBytesWithStaging(dllBytes, destDir)
}

func writeWintunBytesWithStaging(dllBytes []byte, destDir string) (string, bool, error) {
	if strings.TrimSpace(destDir) != "" {
		targetPath := filepath.Join(destDir, "wintun.dll")
		if err := atomicWriteFile(targetPath, dllBytes, 0o644); err == nil {
			return targetPath, false, nil
		} else if !isWritePermissionError(err) {
			return "", false, err
		}
	}
	stagedPath, err := WintunStagingPath()
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(filepath.Dir(stagedPath), 0o755); err != nil {
		return "", false, fmt.Errorf("wintun: create staging dir: %w", err)
	}
	if err := atomicWriteFile(stagedPath, dllBytes, 0o644); err != nil {
		return "", false, fmt.Errorf("wintun: write staging dll: %w", err)
	}
	return stagedPath, true, nil
}

// CopyWintunFileElevated validates stagedPath as a PE DLL and atomically copies it to targetDir/wintun.dll.
// Intended to be called by the elevated `--install-wintun <staged_dll_path>` CLI helper.
func CopyWintunFileElevated(stagedPath, targetDir string) error {
	stagedPath = strings.TrimSpace(stagedPath)
	if stagedPath == "" {
		return errors.New("wintun: missing staged dll path")
	}
	data, err := os.ReadFile(stagedPath)
	if err != nil {
		return fmt.Errorf("wintun: read staged dll: %w", err)
	}
	if err := VerifyPEHeader(data); err != nil {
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
	return atomicWriteFile(filepath.Join(targetDir, "wintun.dll"), data, 0o644)
}

func atomicWriteFile(dstPath string, data []byte, perm os.FileMode) error {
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
