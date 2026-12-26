/**
 * @file binary.go
 * @brief Cross-platform `cloudflared` (`github.com/cloudflare/cloudflared`) binary discovery, version probing,
 *        managed vs. system path classification, 1-click official GitHub Releases installer, in-place updater,
 *        and safe managed-binary uninstaller (`~/.myterm/bin/cloudflared`).
 * @ingroup cftunnel
 */
package cftunnel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const maxCloudflaredDownloadBytes = int64(256 << 20)

var reHex64 = regexp.MustCompile(`(?i)\b([0-9a-f]{64})\b`)

func isAllowedDownloadURL(u *url.URL, allowLoopbackHTTP bool) error {
	if u == nil {
		return errors.New("cftunnel: empty download URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && allowLoopbackHTTP {
		host := strings.TrimSpace(u.Hostname())
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("cftunnel: insecure non-HTTPS download URL rejected (%s)", u.Scheme)
}

func parseExpectedSHA256FromSidecar(body, assetBase string) (string, bool) {
	wantBase := strings.ToLower(strings.TrimSpace(assetBase))
	for _, rawLine := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 1 && len(fields[0]) == 64 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				return strings.ToLower(fields[0]), true
			}
		}
		if len(fields) >= 2 && len(fields[0]) == 64 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				cand := strings.ToLower(filepath.Base(strings.TrimLeft(fields[1], "*")))
				if wantBase == "" || cand == wantBase {
					return strings.ToLower(fields[0]), true
				}
			}
		}
	}
	return "", false
}

func resolveCloudflaredExpectedSHA256(ctx context.Context, cli *http.Client, u *url.URL) (string, error) {
	if u.Fragment != "" {
		if q, err := url.ParseQuery(u.Fragment); err == nil {
			if h := strings.ToLower(strings.TrimSpace(q.Get("sha256"))); len(h) == 64 {
				if _, dErr := hex.DecodeString(h); dErr == nil {
					return h, nil
				}
			}
		}
	}
	cleanU := *u
	cleanU.Fragment = ""
	assetBase := path.Base(cleanU.Path)

	fetchText := func(target string) (string, int, error) {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("User-Agent", "myterm-cftunnel-installer/2.3.5")
		resp, err := cli.Do(req)
		if err != nil {
			return "", 0, err
		}
		defer resp.Body.Close()
		b, rErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if rErr != nil {
			return "", resp.StatusCode, rErr
		}
		return string(b), resp.StatusCode, nil
	}

	// 1. Direct <url>.sha256 sidecar
	if body, code, err := fetchText(cleanU.String() + ".sha256"); err == nil && code == http.StatusOK {
		if h, ok := parseExpectedSHA256FromSidecar(body, assetBase); ok {
			return h, nil
		}
	}

	// 2. Directory SHA256SUMS / SHA256SUMS.txt manifest
	dirU := cleanU
	dirU.Path = path.Dir(cleanU.Path)
	baseDirURL := strings.TrimRight(dirU.String(), "/")
	for _, sumName := range []string{"SHA256SUMS", "SHA256SUMS.txt"} {
		if body, code, err := fetchText(baseDirURL + "/" + sumName); err == nil && code == http.StatusOK {
			if h, ok := parseExpectedSHA256FromSidecar(body, assetBase); ok {
				return h, nil
			}
		}
	}

	// 3. Official GitHub Releases metadata (`assets[].digest` or release notes SHA256 table)
	if strings.EqualFold(cleanU.Hostname(), "github.com") && strings.HasPrefix(cleanU.Path, "/cloudflare/cloudflared/releases/") {
		if body, code, err := fetchText("https://api.github.com/repos/cloudflare/cloudflared/releases/latest"); err == nil && code == http.StatusOK {
			var rel struct {
				Body   string `json:"body"`
				Assets []struct {
					Name   string `json:"name"`
					Digest string `json:"digest"`
				} `json:"assets"`
			}
			if json.Unmarshal([]byte(body), &rel) == nil {
				for _, a := range rel.Assets {
					if strings.EqualFold(a.Name, assetBase) {
						d := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a.Digest)), "sha256:")
						if len(d) == 64 {
							if _, hErr := hex.DecodeString(d); hErr == nil {
								return d, nil
							}
						}
					}
				}
				for _, line := range strings.Split(rel.Body, "\n") {
					if strings.Contains(strings.ToLower(line), strings.ToLower(assetBase)) {
						if m := reHex64.FindStringSubmatch(line); len(m) == 2 {
							return strings.ToLower(m[1]), nil
						}
					}
				}
			}
		}
	}

	return "", fmt.Errorf("cftunnel: missing or invalid SHA-256 checksum manifest for %s", assetBase)
}

// BinaryInfo describes a discovered or installed local `cloudflared` executable and whether it is managed by `myterm`.
type BinaryInfo struct {
	Found       bool
	Path        string
	Version     string
	IsManaged   bool   // true when Path is the managed downloaded binary inside managedDir (~/.myterm/bin)
	ManagedPath string // resolved managed binary path (<managedDir>/cloudflared[.exe]) when present on disk, else ""
}

// DefaultInstallDir returns `~/.myterm/bin` where 1-click downloaded `cloudflared` binaries reside.
func DefaultInstallDir() string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".myterm", "bin")
	}
	return filepath.Join(os.TempDir(), "myterm-bin")
}

func executableFileName(goos string) string {
	if strings.EqualFold(strings.TrimSpace(goos), "windows") {
		return "cloudflared.exe"
	}
	return "cloudflared"
}

// ManagedBinaryPath returns the canonical path for the `myterm`-managed `cloudflared` executable inside `destDir`.
func ManagedBinaryPath(goos, destDir string) string {
	if strings.TrimSpace(goos) == "" {
		goos = runtime.GOOS
	}
	if strings.TrimSpace(destDir) == "" {
		destDir = DefaultInstallDir()
	}
	return filepath.Join(destDir, executableFileName(goos))
}

// IsManagedBinaryPath reports whether `binPath` resolves inside `destDir` (defaulting to `DefaultInstallDir()`).
func IsManagedBinaryPath(binPath, destDir string) bool {
	binPath = strings.TrimSpace(binPath)
	if binPath == "" {
		return false
	}
	if strings.TrimSpace(destDir) == "" {
		destDir = DefaultInstallDir()
	}
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(destDir)
	if err != nil {
		return false
	}
	cleanBin := filepath.Clean(absBin)
	cleanDir := filepath.Clean(absDir)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Dir(cleanBin), cleanDir)
	}
	return filepath.Dir(cleanBin) == cleanDir
}

func isRegularFile(p string) bool {
	st, err := os.Stat(p)
	if err != nil {
		return false
	}
	return st.Mode().IsRegular()
}

// DetectBinary searches `customPath`, `~/.myterm/bin`, `$PATH`, and common OS package manager locations for `cloudflared`.
func DetectBinary(customPath string) BinaryInfo {
	return DetectBinaryInDir(customPath, DefaultInstallDir())
}

// DetectBinaryInDir searches `customPath`, `managedDir`, `$PATH`, and standard OS locations for `cloudflared`,
// populating `IsManaged` and `ManagedPath` relative to `managedDir`.
func DetectBinaryInDir(customPath, managedDir string) BinaryInfo {
	if strings.TrimSpace(managedDir) == "" {
		managedDir = DefaultInstallDir()
	}
	exeName := executableFileName(runtime.GOOS)
	managedTarget := ManagedBinaryPath(runtime.GOOS, managedDir)

	var info BinaryInfo
	if isRegularFile(managedTarget) {
		if absM, err := filepath.Abs(managedTarget); err == nil {
			info.ManagedPath = filepath.Clean(absM)
		} else {
			info.ManagedPath = filepath.Clean(managedTarget)
		}
	}

	var candidates []string
	if cp := strings.TrimSpace(customPath); cp != "" {
		candidates = append(candidates, cp)
	}
	candidates = append(candidates, managedTarget)
	if p, err := exec.LookPath(exeName); err == nil && p != "" {
		candidates = append(candidates, p)
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates,
			"/opt/homebrew/bin/cloudflared",
			"/usr/local/bin/cloudflared",
			"/usr/bin/cloudflared",
		)
	}

	seen := make(map[string]bool, len(candidates))
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		absCand := cand
		if a, err := filepath.Abs(cand); err == nil {
			absCand = filepath.Clean(a)
		}
		key := absCand
		if runtime.GOOS == "windows" {
			key = strings.ToLower(absCand)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if !isRegularFile(absCand) {
			continue
		}
		info.Found = true
		info.Path = absCand
		info.Version = probeBinaryVersion(absCand)
		info.IsManaged = IsManagedBinaryPath(absCand, managedDir)
		return info
	}
	return info
}

func probeBinaryVersion(binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "--version")
	hideConsoleWindow(cmd)
	out, err := cmd.CombinedOutput()
	line := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if line != "" {
		return line
	}
	if err != nil {
		return "cloudflared (detected)"
	}
	return "cloudflared"
}

// OfficialDownloadURL resolves the official `github.com/cloudflare/cloudflared/releases/latest/download/...` asset URL
// and archive format (`"raw"` or `"tgz"`) for `(goos, goarch)`.
func OfficialDownloadURL(goos, goarch string) (downloadURL string, archiveKind string, err error) {
	base := "https://github.com/cloudflare/cloudflared/releases/latest/download/"
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "linux":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64":
			return base + "cloudflared-linux-amd64", "raw", nil
		case "arm64":
			return base + "cloudflared-linux-arm64", "raw", nil
		case "386":
			return base + "cloudflared-linux-386", "raw", nil
		case "arm":
			return base + "cloudflared-linux-arm", "raw", nil
		}
	case "windows":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64", "arm64":
			return base + "cloudflared-windows-amd64.exe", "raw", nil
		case "386":
			return base + "cloudflared-windows-386.exe", "raw", nil
		}
	case "darwin":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64":
			return base + "cloudflared-darwin-amd64.tgz", "tgz", nil
		case "arm64":
			return base + "cloudflared-darwin-arm64.tgz", "tgz", nil
		}
	}
	return "", "", fmt.Errorf("cftunnel: unsupported official binary platform %s/%s", goos, goarch)
}

// InstallBinary downloads (and extracts `.tgz` on macOS) `cloudflared` into `destDir`, returning the installed executable path.
func InstallBinary(
	ctx context.Context,
	goos, goarch string,
	overrideURL, overrideArchiveKind string,
	destDir string,
	onProgress func(downloaded, total int64),
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(goos) == "" {
		goos = runtime.GOOS
	}
	if strings.TrimSpace(goarch) == "" {
		goarch = runtime.GOARCH
	}
	dlURL := strings.TrimSpace(overrideURL)
	kind := strings.TrimSpace(overrideArchiveKind)
	if dlURL == "" {
		var err error
		dlURL, kind, err = OfficialDownloadURL(goos, goarch)
		if err != nil {
			return "", err
		}
	} else if kind == "" {
		if strings.HasSuffix(strings.ToLower(dlURL), ".tgz") || strings.HasSuffix(strings.ToLower(dlURL), ".tar.gz") {
			kind = "tgz"
		} else {
			kind = "raw"
		}
	}

	parsedURL, err := url.Parse(dlURL)
	if err != nil {
		return "", fmt.Errorf("cftunnel: invalid download URL: %w", err)
	}
	allowLoopback := strings.EqualFold(parsedURL.Scheme, "http")
	if err := isAllowedDownloadURL(parsedURL, true); err != nil {
		return "", err
	}

	if strings.TrimSpace(destDir) == "" {
		destDir = DefaultInstallDir()
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}

	cli := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("cftunnel: too many redirects")
			}
			return isAllowedDownloadURL(req.URL, allowLoopback)
		},
	}

	expectedSHA256, err := resolveCloudflaredExpectedSHA256(ctx, cli, parsedURL)
	if err != nil {
		return "", err
	}

	fetchURL := *parsedURL
	fetchURL.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "myterm-cftunnel-installer/2.3.5")

	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("cftunnel: download failed with HTTP %d from %s", resp.StatusCode, fetchURL.Redacted())
	}

	finalPath := ManagedBinaryPath(goos, destDir)
	rawPartFile, err := os.CreateTemp(destDir, ".cloudflared-dl-*.part")
	if err != nil {
		return "", err
	}
	rawPartPath := rawPartFile.Name()
	defer func() { _ = os.Remove(rawPartPath) }()
	_ = rawPartFile.Chmod(0o600)

	pr := &progressReader{
		r:          io.LimitReader(resp.Body, maxCloudflaredDownloadBytes+1),
		total:      resp.ContentLength,
		onProgress: onProgress,
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(rawPartFile, hasher), pr)
	_ = rawPartFile.Sync()
	rawCloseErr := rawPartFile.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if rawCloseErr != nil {
		return "", rawCloseErr
	}
	if written > maxCloudflaredDownloadBytes {
		return "", fmt.Errorf("cftunnel: download exceeded %d bytes cap", maxCloudflaredDownloadBytes)
	}

	gotSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA256), []byte(expectedSHA256)) != 1 {
		return "", fmt.Errorf("cftunnel: SHA-256 checksum mismatch (expected %s, got %s)", expectedSHA256[:12], gotSHA256[:12])
	}

	var tmpPath string
	cleanupTmp := true
	defer func() {
		if cleanupTmp && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if kind == "tgz" {
		srcArchive, oErr := os.Open(rawPartPath)
		if oErr != nil {
			return "", oErr
		}
		outFile, cErr := os.CreateTemp(destDir, ".cloudflared-bin-*.part")
		if cErr != nil {
			_ = srcArchive.Close()
			return "", cErr
		}
		tmpPath = outFile.Name()
		_ = outFile.Chmod(0o600)
		err = extractCloudflaredFromTGZ(srcArchive, outFile)
		_ = srcArchive.Close()
		_ = outFile.Sync()
		closeErr := outFile.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
	} else {
		tmpPath = rawPartPath
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil && goos != "windows" {
		return "", err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		// On Windows, os.Rename cannot overwrite an existing destination file directly.
		_ = os.Remove(finalPath)
		if retryErr := os.Rename(tmpPath, finalPath); retryErr != nil {
			return "", retryErr
		}
	}
	cleanupTmp = false
	return finalPath, nil
}

// UpdateBinary re-downloads the latest official `cloudflared` release (or `overrideURL`) and atomically replaces the managed binary in `destDir`.
func UpdateBinary(
	ctx context.Context,
	goos, goarch string,
	overrideURL, overrideArchiveKind string,
	destDir string,
	onProgress func(downloaded, total int64),
) (string, error) {
	return InstallBinary(ctx, goos, goarch, overrideURL, overrideArchiveKind, destDir, onProgress)
}

// RemoveManagedBinary safely removes the downloaded `myterm`-managed `cloudflared` binary inside `destDir`
// (defaulting to `DefaultInstallDir()`), along with any stale `.part.*` temp files. It refuses to delete paths outside `destDir`.
func RemoveManagedBinary(goos, destDir string) (string, error) {
	if strings.TrimSpace(goos) == "" {
		goos = runtime.GOOS
	}
	if strings.TrimSpace(destDir) == "" {
		destDir = DefaultInstallDir()
	}
	absDir, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(absDir)

	target := ManagedBinaryPath(goos, cleanDir)
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	cleanTarget := filepath.Clean(absTarget)

	sameDir := filepath.Dir(cleanTarget) == cleanDir
	if runtime.GOOS == "windows" {
		sameDir = strings.EqualFold(filepath.Dir(cleanTarget), cleanDir)
	}
	if !sameDir {
		return "", fmt.Errorf("cftunnel: refusing to remove binary outside managed directory: %s", cleanTarget)
	}

	if entries, rErr := os.ReadDir(cleanDir); rErr == nil {
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasPrefix(ent.Name(), "cloudflared") && strings.Contains(ent.Name(), ".part.") {
				_ = os.Remove(filepath.Join(cleanDir, ent.Name()))
			}
		}
	}

	if err := os.Remove(cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

func extractCloudflaredFromTGZ(r io.Reader, dst io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		base := filepath.Base(hdr.Name)
		if hdr.Typeflag == tar.TypeReg && (base == "cloudflared" || base == "cloudflared.exe") {
			_, cErr := io.Copy(dst, io.LimitReader(tr, 256*1024*1024))
			return cErr
		}
	}
	return errors.New("cftunnel: cloudflared executable not found inside .tgz archive")
}

type progressReader struct {
	r          io.Reader
	read       int64
	total      int64
	onProgress func(int64, int64)
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.read += int64(n)
		if p.onProgress != nil {
			p.onProgress(p.read, p.total)
		}
	}
	return n, err
}
