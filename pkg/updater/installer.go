// Copyright (c) 2026 scriptk1d. MIT NO Anthropic License.

/**
 * @file installer.go
 * @brief In-app streaming package downloader with SHA-256 verification, cross-platform installer
 *        (Linux RPM/DEB via root/sudo/pkexec, AppImage & Portable .tar.gz/.zip atomic replacement,
 *        macOS .app.zip/.dmg replacement, Windows NSIS Setup & Portable .zip self-update),
 *        and detached process relauncher.
 * @ingroup updater
 */
package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

// ErrElevationRequired indicates that installing a system package (.rpm/.deb) requires administrator authentication.
var ErrElevationRequired = errors.New("administrator privilege (pkexec or sudo password) is required to install system package")

// DownloadProgress reports live streaming download telemetry to the UI.
type DownloadProgress struct {
	Downloaded  int64
	Total       int64
	BytesPerSec int64
	Percent     float64
	Verifying   bool
}

// DownloadedUpdate represents a verified local update package ready to be applied.
type DownloadedUpdate struct {
	Version        string
	Asset          ReleaseAsset
	Format         PackageFormat
	LocalPath      string
	SHA256Hex      string
	SHA256Verified bool
	Env            RuntimeEnv
}

// ApplyOptions configures privilege escalation and test hooks during ApplyUpdate.
type ApplyOptions struct {
	SudoPassword string
	// PrivilegedRunner overrides root/pkexec/sudo execution in unit tests.
	PrivilegedRunner func(ctx context.Context, script string, sudoPassword string) (string, error)
}

// ApplyResult describes how to relaunch myterm once ApplyUpdate succeeds.
type ApplyResult struct {
	RelaunchBin   string
	RelaunchArgs  []string
	ExternalAsync bool // True when an external OS installer (e.g. Windows Setup) will relaunch after exit
	Summary       string
}

// CleanupStaleUpdateArtifacts silently deletes any `<exe>.old` left behind by a prior Windows/portable update.
func CleanupStaleUpdateArtifacts() {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return
	}
	_ = os.Remove(exe + ".old")
	if realExe, rErr := filepath.EvalSymlinks(exe); rErr == nil && realExe != "" && realExe != exe {
		_ = os.Remove(realExe + ".old")
	}
}

// ParseSHA256Sums parses a standard `sha256sum` manifest (`<64-hex>  <filename>`) and looks up assetName.
func ParseSHA256Sums(manifest string, assetName string) (string, bool) {
	wantName := filepath.Base(strings.TrimSpace(assetName))
	if wantName == "" {
		return "", false
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != 64 {
			continue
		}
		hashHex := strings.ToLower(fields[0])
		if _, err := hex.DecodeString(hashHex); err != nil {
			continue
		}
		candFile := filepath.Base(strings.TrimLeft(strings.TrimSpace(line[len(fields[0]):]), " *"))
		if candFile == wantName {
			return hashHex, true
		}
	}
	return "", false
}

// DownloadAndVerifyAsset downloads asset into a clean local update staging directory with live progress
// and automatically verifies its SHA-256 digest against checksumsURL whenever available.
func DownloadAndVerifyAsset(
	ctx context.Context,
	client *http.Client,
	version string,
	cand CandidateAsset,
	checksumsURL string,
	env RuntimeEnv,
	onProgress func(DownloadProgress),
) (DownloadedUpdate, error) {
	var dl DownloadedUpdate
	dlURL := strings.TrimSpace(cand.Asset.DownloadURL)
	if dlURL == "" {
		return dl, errors.New("empty package download URL")
	}
	safeName := sysfallback.CoerceSafeSingleFileName(filepath.Base(cand.Asset.Name), "myterm-update.pkg")
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Minute}
	}

	// Stage inside a 0755 directory under os.TempDir() (with UserCacheDir fallback) so Linux `_apt` / `rpm` / `pkexec`
	// can always traverse to the verified package file without 0700 home-directory EACCES errors.
	stageRoot := filepath.Join(os.TempDir(), "myterm-updates", "v"+NormalizeVersion(version))
	if err := os.MkdirAll(stageRoot, 0o755); err != nil {
		if cacheDir, cErr := os.UserCacheDir(); cErr == nil && cacheDir != "" {
			stageRoot = filepath.Join(cacheDir, "myterm", "updates", "v"+NormalizeVersion(version))
			if err2 := os.MkdirAll(stageRoot, 0o755); err2 != nil {
				return dl, fmt.Errorf("create update staging dir: %w", err2)
			}
		} else {
			return dl, fmt.Errorf("create update staging dir: %w", err)
		}
	}
	_ = os.Chmod(filepath.Dir(stageRoot), 0o755)
	_ = os.Chmod(stageRoot, 0o755)

	partPath := filepath.Join(stageRoot, safeName+".part")
	finalPath := filepath.Join(stageRoot, safeName)
	_ = os.Remove(partPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return dl, err
	}
	req.Header.Set("User-Agent", "myterm-updater/"+NormalizeVersion(version))

	resp, err := httpClient.Do(req)
	if err != nil {
		return dl, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return dl, fmt.Errorf("download failed with HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 && cand.Asset.Size > 0 {
		total = cand.Asset.Size
	}

	outFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return dl, err
	}

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var downloaded int64
	start := time.Now()
	lastReport := time.Time{}

	for {
		if err := ctx.Err(); err != nil {
			_ = outFile.Close()
			_ = os.Remove(partPath)
			return dl, err
		}
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := outFile.Write(buf[:n]); wErr != nil {
				_ = outFile.Close()
				_ = os.Remove(partPath)
				return dl, wErr
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)

			now := time.Now()
			if onProgress != nil && (lastReport.IsZero() || now.Sub(lastReport) >= 45*time.Millisecond || rErr == io.EOF) {
				lastReport = now
				var bps int64
				if elapsed := now.Sub(start).Seconds(); elapsed > 0.02 {
					bps = int64(float64(downloaded) / elapsed)
				}
				var pct float64
				if total > 0 {
					pct = float64(downloaded) * 100.0 / float64(total)
					if pct > 100 {
						pct = 100
					}
				}
				onProgress(DownloadProgress{
					Downloaded:  downloaded,
					Total:       total,
					BytesPerSec: bps,
					Percent:     pct,
				})
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = outFile.Close()
			_ = os.Remove(partPath)
			return dl, rErr
		}
	}

	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		_ = os.Remove(partPath)
		return dl, err
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(partPath)
		return dl, err
	}

	gotHash := hex.EncodeToString(hasher.Sum(nil))
	verified := false

	if strings.TrimSpace(checksumsURL) != "" {
		if onProgress != nil {
			onProgress(DownloadProgress{
				Downloaded: downloaded,
				Total:      max(total, downloaded),
				Percent:    100,
				Verifying:  true,
			})
		}
		sumCtx, sumCancel := context.WithTimeout(ctx, 15*time.Second)
		sumReq, sReqErr := http.NewRequestWithContext(sumCtx, http.MethodGet, strings.TrimSpace(checksumsURL), nil)
		if sReqErr == nil {
			sumReq.Header.Set("User-Agent", "myterm-updater/"+NormalizeVersion(version))
			if sumResp, sErr := httpClient.Do(sumReq); sErr == nil {
				sumBytes, _ := io.ReadAll(io.LimitReader(sumResp.Body, 512*1024))
				_ = sumResp.Body.Close()
				if sumResp.StatusCode == http.StatusOK {
					if expectedHash, ok := ParseSHA256Sums(string(sumBytes), cand.Asset.Name); ok {
						if subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
							sumCancel()
							_ = os.Remove(partPath)
							return dl, fmt.Errorf("SHA-256 checksum mismatch for %s (expected %s, got %s)", cand.Asset.Name, expectedHash[:12], gotHash[:12])
						}
						verified = true
					}
				}
			}
		}
		sumCancel()
	}

	_ = os.Remove(finalPath)
	if err := os.Rename(partPath, finalPath); err != nil {
		return dl, err
	}
	_ = os.Chmod(finalPath, 0o644)

	return DownloadedUpdate{
		Version:        NormalizeVersion(version),
		Asset:          cand.Asset,
		Format:         cand.Format,
		LocalPath:      finalPath,
		SHA256Hex:      gotHash,
		SHA256Verified: verified,
		Env:            env,
	}, nil
}

// RequiresLinuxRootInstall reports whether applying dl requires Linux root package-manager privileges (.rpm / .deb).
func RequiresLinuxRootInstall(dl DownloadedUpdate) bool {
	return (dl.Format == FormatRPM || dl.Format == FormatDEB) && os.Geteuid() != 0
}

// ApplyUpdate installs or replaces the active myterm installation from a verified DownloadedUpdate.
func ApplyUpdate(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	if strings.TrimSpace(dl.LocalPath) == "" {
		return ApplyResult{}, errors.New("downloaded update path is empty")
	}
	if _, err := os.Stat(dl.LocalPath); err != nil {
		return ApplyResult{}, fmt.Errorf("downloaded package missing: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	switch dl.Format {
	case FormatRPM:
		return applyLinuxRPM(ctx, dl, opts)
	case FormatDEB:
		return applyLinuxDEB(ctx, dl, opts)
	case FormatAppImage:
		return applyLinuxAppImage(dl)
	case FormatPortableTar, FormatStandaloneTar:
		return applyPortableTarGz(dl)
	case FormatPortableZip:
		return applyPortableZip(dl)
	case FormatWinSetup, FormatWinMSI:
		return applyWindowsInstaller(dl)
	case FormatMacAppZip:
		return applyMacAppZip(ctx, dl)
	case FormatDMG:
		return applyMacDMG(ctx, dl)
	default:
		return ApplyResult{}, fmt.Errorf("unsupported package format %q", dl.Format)
	}
}

func applyLinuxRPM(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	qPkg := sysfallback.ShellSingleQuote(dl.LocalPath)
	script := fmt.Sprintf(
		`if command -v dnf >/dev/null 2>&1; then dnf upgrade -y %s || dnf install -y %s; `+
			`elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install --allow-unsigned-rpm %s; `+
			`elif command -v yum >/dev/null 2>&1; then yum localinstall -y %s; `+
			`else rpm -Uvh --replacepkgs %s; fi`,
		qPkg, qPkg, qPkg, qPkg, qPkg,
	)
	if out, err := runLinuxPrivilegedScript(ctx, script, opts); err != nil {
		return ApplyResult{}, formatInstallErr("RPM upgrade", out, err)
	}
	relaunch := resolveInstalledLinuxBinary(dl.Env.ExecutablePath)
	return ApplyResult{
		RelaunchBin: relaunch,
		Summary:     "RPM package upgraded (" + filepath.Base(dl.LocalPath) + ")",
	}, nil
}

func applyLinuxDEB(ctx context.Context, dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	_ = os.Chmod(dl.LocalPath, 0o644)
	qPkg := sysfallback.ShellSingleQuote(dl.LocalPath)
	script := fmt.Sprintf(
		`export DEBIAN_FRONTEND=noninteractive; `+
			`if command -v apt-get >/dev/null 2>&1; then apt-get install -y --allow-downgrades %s; `+
			`else dpkg -i %s || (apt-get install -f -y && dpkg -i %s); fi`,
		qPkg, qPkg, qPkg,
	)
	if out, err := runLinuxPrivilegedScript(ctx, script, opts); err != nil {
		return ApplyResult{}, formatInstallErr("DEB upgrade", out, err)
	}
	relaunch := resolveInstalledLinuxBinary(dl.Env.ExecutablePath)
	return ApplyResult{
		RelaunchBin: relaunch,
		Summary:     "DEB package upgraded (" + filepath.Base(dl.LocalPath) + ")",
	}, nil
}

func resolveInstalledLinuxBinary(prevExe string) string {
	for _, cand := range []string{prevExe, "/usr/bin/myterm", "/usr/local/bin/myterm"} {
		if strings.TrimSpace(cand) == "" {
			continue
		}
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return cand
		}
	}
	if p, ok := sysfallback.LookupHostBinary("myterm"); ok {
		return p
	}
	return prevExe
}

func runLinuxPrivilegedScript(ctx context.Context, script string, opts ApplyOptions) (string, error) {
	if opts.PrivilegedRunner != nil {
		return opts.PrivilegedRunner(ctx, script, opts.SudoPassword)
	}
	withPath := sysfallback.PrependStandardPOSIXPath(script)

	// 1. Already running as root
	if os.Geteuid() == 0 {
		return sysfallback.ExecHostShCommand(ctx, withPath, nil)
	}

	// 2. Explicit sudo password supplied in the modal UI
	if pw := opts.SudoPassword; pw != "" {
		wrapped := sysfallback.WrapPOSIXPrivilegeCommand(withPath, true, true)
		return sysfallback.ExecHostShCommand(ctx, wrapped, strings.NewReader(pw+"\n"))
	}

	// 3. Passwordless sudo / doas if configured (NOPASSWD)
	if out, err := sysfallback.ExecHostShCommand(ctx, sysfallback.WrapPOSIXPrivilegeCommand(withPath, true, false), nil); err == nil {
		return out, nil
	}

	// 4. Native desktop Polkit graphical prompt (`pkexec`) when running under X11/Wayland
	if (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") && hasHostBin("pkexec") {
		pkBin, _ := sysfallback.LookupHostBinary("pkexec")
		shBin := sysfallback.ResolveHostShCommand()
		cmd := exec.CommandContext(ctx, pkBin, shBin, "-c", withPath)
		sysfallback.HideSubprocessWindow(cmd)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return string(out), nil
		}
		if sysfallback.IsPrivilegeEscalationError(string(out)) || strings.Contains(strings.ToLower(string(out)), "dismissed") || strings.Contains(strings.ToLower(string(out)), "not authorized") {
			return string(out), ErrElevationRequired
		}
		return string(out), err
	}

	return "", ErrElevationRequired
}

func hasHostBin(name string) bool {
	_, ok := sysfallback.LookupHostBinary(name)
	return ok
}

func formatInstallErr(stage, out string, err error) error {
	trimmed := strings.TrimSpace(out)
	if errors.Is(err, ErrElevationRequired) || sysfallback.IsPrivilegeEscalationError(trimmed) {
		if trimmed != "" {
			return fmt.Errorf("%w: %s", ErrElevationRequired, trimmed)
		}
		return ErrElevationRequired
	}
	if trimmed != "" {
		return fmt.Errorf("%s failed: %s", stage, trimmed)
	}
	return fmt.Errorf("%s failed: %w", stage, err)
}

func applyLinuxAppImage(dl DownloadedUpdate) (ApplyResult, error) {
	target := strings.TrimSpace(dl.Env.AppImagePath)
	if target == "" {
		target = strings.TrimSpace(dl.Env.ExecutablePath)
	}
	if target == "" {
		return ApplyResult{}, errors.New("cannot determine target AppImage path")
	}
	tmpNew := target + ".update.new"
	if err := copyFileWithMode(dl.LocalPath, tmpNew, 0o755); err != nil {
		return ApplyResult{}, err
	}
	if err := os.Rename(tmpNew, target); err != nil {
		_ = os.Remove(tmpNew)
		return ApplyResult{}, err
	}
	return ApplyResult{
		RelaunchBin: target,
		Summary:     "Updated AppImage in-place: " + target,
	}, nil
}

func applyPortableTarGz(dl DownloadedUpdate) (ApplyResult, error) {
	targetExe := strings.TrimSpace(dl.Env.ExecutablePath)
	if targetExe == "" || targetExe == "." {
		return ApplyResult{}, errors.New("cannot resolve current portable executable path")
	}
	targetDir := filepath.Dir(targetExe)

	f, err := os.Open(dl.LocalPath)
	if err != nil {
		return ApplyResult{}, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("open tar.gz: %w", err)
	}
	defer gz.Close()

	tmpNew := filepath.Join(targetDir, "."+filepath.Base(targetExe)+".update.new")
	_ = os.Remove(tmpNew)

	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, rErr := tr.Next()
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return ApplyResult{}, fmt.Errorf("read tar entry: %w", rErr)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		entryBase := path.Base(strings.TrimSpace(filepath.ToSlash(hdr.Name)))
		if entryBase != "myterm" && entryBase != "myterm.exe" {
			continue
		}
		// Skip tiny wrapper files or icons if any
		if hdr.Size < 1024 {
			continue
		}
		out, cErr := os.OpenFile(tmpNew, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if cErr != nil {
			return ApplyResult{}, fmt.Errorf("stage portable binary in %s: %w", targetDir, cErr)
		}
		n, cpErr := io.Copy(out, tr)
		sErr := out.Sync()
		clErr := out.Close()
		if cpErr != nil || sErr != nil || clErr != nil || n == 0 {
			_ = os.Remove(tmpNew)
			return ApplyResult{}, fmt.Errorf("write extracted binary failed (bytes=%d err=%v)", n, cpErr)
		}
		found = true
		break
	}
	if !found {
		return ApplyResult{}, errors.New("archive does not contain a myterm executable")
	}

	if err := atomicReplaceExecutable(tmpNew, targetExe); err != nil {
		_ = os.Remove(tmpNew)
		return ApplyResult{}, err
	}
	return ApplyResult{
		RelaunchBin: targetExe,
		Summary:     "Updated portable executable in " + targetDir,
	}, nil
}

func applyPortableZip(dl DownloadedUpdate) (ApplyResult, error) {
	targetExe := strings.TrimSpace(dl.Env.ExecutablePath)
	if targetExe == "" || targetExe == "." {
		return ApplyResult{}, errors.New("cannot resolve current portable executable path")
	}
	targetDir := filepath.Dir(targetExe)

	zr, err := zip.OpenReader(dl.LocalPath)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	wantNames := map[string]bool{"myterm.exe": true, "myterm": true}
	tmpNew := filepath.Join(targetDir, "."+filepath.Base(targetExe)+".update.new")
	_ = os.Remove(tmpNew)

	found := false
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		base := strings.ToLower(path.Base(filepath.ToSlash(zf.Name)))
		if !wantNames[base] || zf.UncompressedSize64 < 1024 {
			continue
		}
		rc, oErr := zf.Open()
		if oErr != nil {
			return ApplyResult{}, oErr
		}
		out, cErr := os.OpenFile(tmpNew, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if cErr != nil {
			_ = rc.Close()
			return ApplyResult{}, fmt.Errorf("stage portable binary in %s: %w", targetDir, cErr)
		}
		n, cpErr := io.Copy(out, rc)
		_ = rc.Close()
		_ = out.Sync()
		_ = out.Close()
		if cpErr != nil || n == 0 {
			_ = os.Remove(tmpNew)
			return ApplyResult{}, fmt.Errorf("extract portable zip binary: %w", cpErr)
		}
		found = true
		break
	}
	if !found {
		return ApplyResult{}, errors.New("zip archive does not contain myterm executable")
	}

	if err := atomicReplaceExecutable(tmpNew, targetExe); err != nil {
		_ = os.Remove(tmpNew)
		return ApplyResult{}, err
	}
	return ApplyResult{
		RelaunchBin: targetExe,
		Summary:     "Updated portable executable in " + targetDir,
	}, nil
}

// atomicReplaceExecutable replaces targetExe with stagedNew across POSIX (direct atomic rename)
// and Windows (rename live running targetExe -> targetExe.old, then rename stagedNew -> targetExe).
func atomicReplaceExecutable(stagedNew, targetExe string) error {
	if runtime.GOOS != "windows" {
		if err := os.Chmod(stagedNew, 0o755); err != nil {
			return err
		}
		if err := os.Rename(stagedNew, targetExe); err == nil {
			return nil
		}
	}
	oldPath := targetExe + ".old"
	_ = os.Remove(oldPath)
	if _, err := os.Stat(targetExe); err == nil {
		if err := os.Rename(targetExe, oldPath); err != nil {
			return fmt.Errorf("rename running executable %s: %w", targetExe, err)
		}
	}
	if err := os.Rename(stagedNew, targetExe); err != nil {
		// Roll back!
		_ = os.Rename(oldPath, targetExe)
		return fmt.Errorf("activate updated executable %s: %w", targetExe, err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Remove(oldPath)
	}
	return nil
}

func applyMacAppZip(ctx context.Context, dl DownloadedUpdate) (ApplyResult, error) {
	extractDir, err := os.MkdirTemp(filepath.Dir(dl.LocalPath), "mac-app-*")
	if err != nil {
		return ApplyResult{}, err
	}
	defer os.RemoveAll(extractDir)

	if dittoBin, ok := sysfallback.LookupHostBinary("ditto"); ok {
		cmd := exec.CommandContext(ctx, dittoBin, "-x", "-k", dl.LocalPath, extractDir)
		sysfallback.HideSubprocessWindow(cmd)
		if out, dErr := cmd.CombinedOutput(); dErr != nil {
			return ApplyResult{}, fmt.Errorf("ditto extract .app.zip: %s (%w)", strings.TrimSpace(string(out)), dErr)
		}
	} else {
		return ApplyResult{}, errors.New("macOS ditto utility unavailable")
	}

	stagedApp := filepath.Join(extractDir, "myterm.app")
	if st, sErr := os.Stat(stagedApp); sErr != nil || !st.IsDir() {
		return ApplyResult{}, errors.New("extracted .app.zip did not contain myterm.app")
	}
	if xattrBin, ok := sysfallback.LookupHostBinary("xattr"); ok {
		xCmd := exec.CommandContext(ctx, xattrBin, "-dr", "com.apple.quarantine", stagedApp)
		sysfallback.HideSubprocessWindow(xCmd)
		_ = xCmd.Run()
	}

	// If running as a bare portable binary outside a .app bundle, replace the portable binary directly!
	if dl.Env.AppBundlePath == "" && dl.Env.DirWritable && dl.Env.ExecutablePath != "" {
		innerBin := filepath.Join(stagedApp, "Contents", "MacOS", "myterm")
		tmpNew := dl.Env.ExecutablePath + ".update.new"
		if err := copyFileWithMode(innerBin, tmpNew, 0o755); err != nil {
			return ApplyResult{}, err
		}
		if err := atomicReplaceExecutable(tmpNew, dl.Env.ExecutablePath); err != nil {
			_ = os.Remove(tmpNew)
			return ApplyResult{}, err
		}
		return ApplyResult{
			RelaunchBin: dl.Env.ExecutablePath,
			Summary:     "Updated macOS binary from myterm.app bundle",
		}, nil
	}

	destApp := dl.Env.AppBundlePath
	if destApp == "" {
		destApp = "/Applications/myterm.app"
	}
	if err := replaceMacAppBundle(ctx, stagedApp, destApp, dl.Env.DirWritable); err != nil {
		return ApplyResult{}, err
	}
	openBin, _ := sysfallback.LookupHostBinary("open")
	if openBin == "" {
		openBin = "/usr/bin/open"
	}
	return ApplyResult{
		RelaunchBin:  openBin,
		RelaunchArgs: []string{"-n", destApp},
		Summary:      "Updated " + destApp,
	}, nil
}

func applyMacDMG(ctx context.Context, dl DownloadedUpdate) (ApplyResult, error) {
	if dl.Env.AppBundlePath == "" {
		if err := sysfallback.OpenHostURLOrFile(dl.LocalPath); err != nil {
			return ApplyResult{}, err
		}
		return ApplyResult{
			ExternalAsync: true,
			Summary:       "Opened macOS disk image " + filepath.Base(dl.LocalPath),
		}, nil
	}

	mntDir, err := os.MkdirTemp(filepath.Dir(dl.LocalPath), "dmg-mnt-*")
	if err != nil {
		return ApplyResult{}, err
	}
	defer os.RemoveAll(mntDir)

	hdiBin, ok := sysfallback.LookupHostBinary("hdiutil")
	if !ok {
		return ApplyResult{}, errors.New("hdiutil not found on macOS")
	}
	attachCmd := exec.CommandContext(ctx, hdiBin, "attach", "-nobrowse", "-readonly", "-mountpoint", mntDir, dl.LocalPath)
	sysfallback.HideSubprocessWindow(attachCmd)
	if out, aErr := attachCmd.CombinedOutput(); aErr != nil {
		return ApplyResult{}, fmt.Errorf("mount .dmg failed: %s (%w)", strings.TrimSpace(string(out)), aErr)
	}
	defer func() {
		detCmd := exec.Command(hdiBin, "detach", "-quiet", mntDir)
		sysfallback.HideSubprocessWindow(detCmd)
		_ = detCmd.Run()
	}()

	srcApp := filepath.Join(mntDir, "myterm.app")
	if st, sErr := os.Stat(srcApp); sErr != nil || !st.IsDir() {
		return ApplyResult{}, errors.New("mounted .dmg does not contain myterm.app")
	}
	if err := replaceMacAppBundle(ctx, srcApp, dl.Env.AppBundlePath, dl.Env.DirWritable); err != nil {
		return ApplyResult{}, err
	}
	openBin, _ := sysfallback.LookupHostBinary("open")
	if openBin == "" {
		openBin = "/usr/bin/open"
	}
	return ApplyResult{
		RelaunchBin:  openBin,
		RelaunchArgs: []string{"-n", dl.Env.AppBundlePath},
		Summary:      "Updated " + dl.Env.AppBundlePath + " from DMG",
	}, nil
}

func replaceMacAppBundle(ctx context.Context, srcApp, destApp string, dirWritable bool) error {
	if dirWritable {
		stageCopy := destApp + ".update-new"
		oldCopy := destApp + ".update-old"
		_ = os.RemoveAll(stageCopy)
		_ = os.RemoveAll(oldCopy)
		dittoBin, _ := sysfallback.LookupHostBinary("ditto")
		if dittoBin == "" {
			dittoBin = "/usr/bin/ditto"
		}
		dittoCmd := exec.CommandContext(ctx, dittoBin, srcApp, stageCopy)
		sysfallback.HideSubprocessWindow(dittoCmd)
		if out, err := dittoCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("copy myterm.app: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		if _, err := os.Stat(destApp); err == nil {
			if err := os.Rename(destApp, oldCopy); err != nil {
				_ = os.RemoveAll(stageCopy)
				return err
			}
		}
		if err := os.Rename(stageCopy, destApp); err != nil {
			_ = os.Rename(oldCopy, destApp)
			return err
		}
		_ = os.RemoveAll(oldCopy)
		return nil
	}

	// Non-writable /Applications -> invoke native macOS Security Authorization dialog via osascript
	osaBin, ok := sysfallback.LookupHostBinary("osascript")
	if !ok {
		return errors.New("osascript unavailable for /Applications elevation")
	}
	shCmd := fmt.Sprintf("rm -rf %s && /usr/bin/ditto %s %s && /usr/bin/xattr -dr com.apple.quarantine %s || true",
		sysfallback.ShellSingleQuote(destApp),
		sysfallback.ShellSingleQuote(srcApp),
		sysfallback.ShellSingleQuote(destApp),
		sysfallback.ShellSingleQuote(destApp),
	)
	appleScript := fmt.Sprintf("do shell script %q with administrator privileges", shCmd)
	osaCmd := exec.CommandContext(ctx, osaBin, "-e", appleScript)
	sysfallback.HideSubprocessWindow(osaCmd)
	out, err := osaCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("macOS authorization failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func applyWindowsInstaller(dl DownloadedUpdate) (ApplyResult, error) {
	if runtime.GOOS != "windows" {
		return ApplyResult{}, errors.New("Windows installer can only be executed on Windows")
	}
	pid := os.Getpid()
	relaunchExe := strings.TrimSpace(dl.Env.ExecutablePath)
	installerPath := dl.LocalPath

	// Spawn a detached hidden PowerShell updater that waits for current PID to release file locks,
	// executes the NSIS/MSI installer, and relaunches myterm.exe automatically.
	psEsc := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	var ps strings.Builder
	fmt.Fprintf(&ps, "for ($i = 0; $i -lt 60; $i++) { if (-not (Get-Process -Id %d -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 250 }; ", pid)
	if dl.Format == FormatWinMSI {
		fmt.Fprintf(&ps, "$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', %s, '/passive', '/norestart') -Wait -PassThru; ", psEsc(installerPath))
	} else {
		fmt.Fprintf(&ps, "try { $p = Start-Process -FilePath %s -ArgumentList '/S' -Wait -PassThru -ErrorAction Stop } catch { $p = Start-Process -FilePath %s -Verb RunAs -Wait -PassThru }; ", psEsc(installerPath), psEsc(installerPath))
	}
	if relaunchExe != "" {
		fmt.Fprintf(&ps, "if (Test-Path -LiteralPath %s) { Start-Process -FilePath %s }", psEsc(relaunchExe), psEsc(relaunchExe))
	}

	if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
		enc := sysfallback.EncodePowerShellUTF16LEBase64(ps.String())
		cmd := exec.Command(psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
		sysfallback.HideSubprocessWindow(cmd)
		if err := cmd.Start(); err == nil {
			return ApplyResult{
				ExternalAsync: true,
				Summary:       "Launched Windows installer " + filepath.Base(installerPath),
			}, nil
		}
	}

	// Direct fallback: launch installer executable directly
	cmd := exec.Command(installerPath)
	sysfallback.HideSubprocessWindow(cmd)
	if err := cmd.Start(); err != nil {
		return ApplyResult{}, fmt.Errorf("launch Windows installer: %w", err)
	}
	return ApplyResult{
		ExternalAsync: true,
		Summary:       "Launched Windows installer " + filepath.Base(installerPath),
	}, nil
}

// SpawnDetachedRelaunch starts the updated binary as an independent OS process before the old instance exits.
func SpawnDetachedRelaunch(binPath string, args []string) error {
	clean := strings.TrimSpace(binPath)
	if clean == "" {
		return errors.New("empty relaunch binary path")
	}
	cmd := exec.Command(clean, args...)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if wd, err := os.Getwd(); err == nil && wd != "" {
		cmd.Dir = wd
	}
	return cmd.Start()
}

func copyFileWithMode(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	_ = buf
	_, cpErr := io.Copy(out, in)
	sErr := out.Sync()
	clErr := out.Close()
	if cpErr != nil {
		_ = os.Remove(dst)
		return cpErr
	}
	if sErr != nil {
		_ = os.Remove(dst)
		return sErr
	}
	if clErr != nil {
		_ = os.Remove(dst)
		return clErr
	}
	return os.Chmod(dst, perm)
}
