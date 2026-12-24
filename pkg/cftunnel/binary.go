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
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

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

	if strings.TrimSpace(destDir) == "" {
		destDir = DefaultInstallDir()
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "myterm-cftunnel-installer/2.1.0")

	cli := &http.Client{Timeout: 5 * time.Minute}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("cftunnel: download failed with HTTP %d from %s", resp.StatusCode, dlURL)
	}

	finalPath := ManagedBinaryPath(goos, destDir)
	tmpPath := fmt.Sprintf("%s.part.%d", finalPath, time.Now().UnixNano())
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	pr := &progressReader{
		r:          resp.Body,
		total:      resp.ContentLength,
		onProgress: onProgress,
	}

	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}

	if kind == "tgz" {
		err = extractCloudflaredFromTGZ(pr, outFile)
	} else {
		_, err = io.Copy(outFile, pr)
	}
	closeErr := outFile.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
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
