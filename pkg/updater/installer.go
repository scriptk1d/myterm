// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file installer.go
 * @brief In-app streaming package downloader with SHA-256 verification, cross-platform installer
 *        (Linux RPM/DEB via root/sudo/pkexec, AppImage & Portable .tar.gz/.zip atomic replacement,
 *        macOS .app.zip/.dmg replacement, Windows NSIS Setup & Portable .zip self-update preserving
 *        the original or user-selected directory), and detached PID-exit process relauncher.
 * @ingroup updater
 */
package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/flatpak"
	"myterm/pkg/sysfallback"
)

const maxPortableExtractBytes = int64(512 << 20) // 512 MiB cap against decompression bombs

var (
	releaseSigMu sync.RWMutex
	// Optional Ed25519 release signing public key (uncomment or inject via -ldflags -X when ready).
	// releaseEd25519PubHex = "070480df5b33d3679b5d4334ccc2c4cdf57d0f0f1ccbcc1251375ec9394bccdf"
	releaseEd25519PubHex = ""
)

// ReleaseSigningPublicKeyHex returns the active hex-encoded Ed25519 release signing public key.
func ReleaseSigningPublicKeyHex() string {
	releaseSigMu.RLock()
	defer releaseSigMu.RUnlock()
	return strings.TrimSpace(releaseEd25519PubHex)
}

// SetReleaseSigningPublicKeyHex configures an optional hex-encoded 32-byte Ed25519 public key used to enforce
// detached cryptographic signature verification (`SHA256SUMS.txt.sig`) on downloaded update manifests.
func SetReleaseSigningPublicKeyHex(pubHex string) error {
	trimmed := strings.TrimSpace(pubHex)
	if trimmed != "" {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return errors.New("updater: invalid Ed25519 release signing public key hex")
		}
	}
	releaseSigMu.Lock()
	releaseEd25519PubHex = trimmed
	releaseSigMu.Unlock()
	return nil
}

// VerifyManifestEd25519 verifies a detached raw, hex-encoded, or base64-encoded Ed25519 signature over manifestBytes.
func VerifyManifestEd25519(manifestBytes, sigPayload []byte, pubKeyHex string) error {
	pubRaw, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return errors.New("updater: invalid Ed25519 public key")
	}
	sig := sigPayload
	if len(sig) != ed25519.SignatureSize {
		trimmed := strings.TrimSpace(string(sigPayload))
		if fields := strings.Fields(trimmed); len(fields) > 0 {
			trimmed = fields[0]
		}
		if decHex, hErr := hex.DecodeString(trimmed); hErr == nil && len(decHex) == ed25519.SignatureSize {
			sig = decHex
		} else if decB64, bErr := base64.StdEncoding.DecodeString(trimmed); bErr == nil && len(decB64) == ed25519.SignatureSize {
			sig = decB64
		}
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pubRaw), manifestBytes, sig) {
		return errors.New("updater: Ed25519 manifest signature verification failed")
	}
	return nil
}

// ErrElevationRequired indicates that installing a system package (.rpm/.deb) requires administrator authentication.
var ErrElevationRequired = errors.New("administrator privilege (pkexec or sudo password) is required to install system package")

// ErrFlatpakManagedUpdate indicates that in-app self-update is disabled inside a Flatpak sandbox
// because updates are managed by Flatpak / Flathub.
var ErrFlatpakManagedUpdate = errors.New("updates are managed by Flatpak; run: flatpak update io.github.scriptk1d.myterm")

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

// ApplyOptions configures target directory preservation, interactive wizard launch, privilege escalation, and test hooks.
type ApplyOptions struct {
	SudoPassword string
	// TargetInstallDir overrides the target installation folder on Windows / portable updates.
	// When empty, ApplyUpdate defaults strictly to dl.Env.TargetDir (the user's existing original directory).
	TargetInstallDir string
	// InteractiveSetup launches the Windows NSIS/MSI installer UI interactively (without /S, pre-filled with
	// TargetInstallDir via unquoted /D=) so the user can choose or browse for any target directory in the wizard.
	InteractiveSetup bool
	// AllowDowngrade explicitly permits package-manager version downgrades (e.g. user-requested Prerelease -> Stable rollback).
	AllowDowngrade bool
	// AllowUnsignedRPM explicitly permits installing unsigned RPMs on zypper systems (disabled by default).
	AllowUnsignedRPM bool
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
	clean := CleanExecutablePath(exe)
	_ = os.Remove(clean + ".old")
	if realExe, rErr := filepath.EvalSymlinks(clean); rErr == nil && realExe != "" && realExe != clean {
		_ = os.Remove(CleanExecutablePath(realExe) + ".old")
	}
}

// NormalizeWindowsInstallDir cleans a Windows installation directory path while preserving drive roots
// and trimming trailing path separators (required by NSIS `/D=<path>`).
func NormalizeWindowsInstallDir(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" || s == "." {
		return ""
	}
	s = strings.ReplaceAll(s, "/", `\`)
	for len(s) > 3 && strings.HasSuffix(s, `\`) {
		s = strings.TrimSuffix(s, `\`)
	}
	if len(s) == 2 && s[1] == ':' {
		s += `\`
	}
	return s
}

// ResolveEffectiveInstallDir returns the user-chosen TargetInstallDir when non-empty, otherwise the user's
// original installation directory (`dl.Env.TargetDir` / `filepath.Dir(dl.Env.ExecutablePath)`).
// It never substitutes a hardcoded `%LOCALAPPDATA%\Programs\myterm` path.
func ResolveEffectiveInstallDir(dl DownloadedUpdate, opts ApplyOptions) string {
	isWin := dl.Env.GOOS == "windows" || dl.Format == FormatWinSetup || dl.Format == FormatWinMSI || strings.Contains(dl.Env.ExecutablePath, `\`)
	for _, cand := range []string{opts.TargetInstallDir, dl.Env.TargetDir} {
		trimmed := strings.TrimSpace(cand)
		if trimmed == "" || trimmed == "." {
			continue
		}
		if isWin {
			return NormalizeWindowsInstallDir(trimmed)
		}
		return filepath.Clean(trimmed)
	}
	cleanExe := CleanExecutablePath(dl.Env.ExecutablePath)
	if cleanExe == "" || cleanExe == "." {
		return ""
	}
	if isWin {
		idx := strings.LastIndexAny(cleanExe, `\/`)
		if idx > 0 {
			return NormalizeWindowsInstallDir(cleanExe[:idx])
		}
		return ""
	}
	return filepath.Dir(cleanExe)
}

// ParseSHA256Sums parses a standard `sha256sum` manifest (`<64-hex>  <filename>`) and looks up assetName.
// normalizeGitHubAssetFilename folds GitHub Releases asset filename sanitization
// (notably replacing RPM/DEB pre-release tilde '~' separators with '.') so local
// sha256sum manifests generated before upload still match uploaded GitHub asset names.
func normalizeGitHubAssetFilename(name string) string {
	return strings.ReplaceAll(filepath.Base(strings.TrimSpace(name)), "~", ".")
}

func ParseSHA256Sums(manifest string, assetName string) (string, bool) {
	wantName := filepath.Base(strings.TrimSpace(assetName))
	if wantName == "" {
		return "", false
	}
	wantNorm := normalizeGitHubAssetFilename(wantName)
	var normMatchHash string
	normMatchCount := 0
	for _, rawLine := range strings.Split(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields[0]) != 64 || len(fields) < 2 {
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
		if normalizeGitHubAssetFilename(candFile) == wantNorm {
			if normMatchCount == 0 {
				normMatchHash = hashHex
				normMatchCount = 1
			} else if normMatchHash != hashHex {
				// Fail closed on conflicting digests under normalized filename matching.
				normMatchCount++
			}
		}
	}
	if normMatchCount == 1 {
		return normMatchHash, true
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

	cleanSumsURL := strings.TrimSpace(checksumsURL)
	if cleanSumsURL == "" {
		return dl, errors.New("refusing unverified update download: missing SHA256SUMS manifest URL")
	}

	// Stage inside a private 0700 randomized temporary directory with O_EXCL (0600) to prevent /tmp symlink & TOCTOU races.
	stageRoot, err := os.MkdirTemp("", "myterm-update-*")
	if err != nil {
		if cacheDir, cErr := os.UserCacheDir(); cErr == nil && cacheDir != "" && os.MkdirAll(cacheDir, 0o700) == nil {
			stageRoot, err = os.MkdirTemp(cacheDir, "myterm-update-*")
		}
		if err != nil {
			return dl, fmt.Errorf("create private update staging dir: %w", err)
		}
	}
	_ = os.Chmod(stageRoot, 0o700)
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageRoot)
		}
	}()

	partPath := filepath.Join(stageRoot, safeName+".part")
	finalPath := filepath.Join(stageRoot, safeName)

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

	outFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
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

	if onProgress != nil {
		onProgress(DownloadProgress{
			Downloaded: downloaded,
			Total:      max(total, downloaded),
			Percent:    100,
			Verifying:  true,
		})
	}
	sumCtx, sumCancel := context.WithTimeout(ctx, 15*time.Second)
	defer sumCancel()
	sumReq, err := http.NewRequestWithContext(sumCtx, http.MethodGet, cleanSumsURL, nil)
	if err != nil {
		_ = os.Remove(partPath)
		return dl, fmt.Errorf("build SHA256SUMS request: %w", err)
	}
	sumReq.Header.Set("User-Agent", "myterm-updater/"+NormalizeVersion(version))
	sumResp, err := httpClient.Do(sumReq)
	if err != nil {
		_ = os.Remove(partPath)
		return dl, fmt.Errorf("fetch SHA256SUMS manifest failed: %w", err)
	}
	sumBytes, rSumErr := io.ReadAll(io.LimitReader(sumResp.Body, 512*1024))
	_ = sumResp.Body.Close()
	if rSumErr != nil || sumResp.StatusCode != http.StatusOK {
		_ = os.Remove(partPath)
		return dl, fmt.Errorf("SHA256SUMS manifest returned HTTP %d", sumResp.StatusCode)
	}

	releaseSigMu.RLock()
	pinnedPubHex := releaseEd25519PubHex
	releaseSigMu.RUnlock()
	if pinnedPubHex != "" {
		sigReq, sigReqErr := http.NewRequestWithContext(sumCtx, http.MethodGet, cleanSumsURL+".sig", nil)
		if sigReqErr != nil {
			_ = os.Remove(partPath)
			return dl, fmt.Errorf("build SHA256SUMS.sig request: %w", sigReqErr)
		}
		sigReq.Header.Set("User-Agent", "myterm-updater/"+NormalizeVersion(version))
		sigResp, sigErr := httpClient.Do(sigReq)
		if sigErr != nil {
			_ = os.Remove(partPath)
			return dl, fmt.Errorf("fetch SHA256SUMS.sig failed: %w", sigErr)
		}
		sigBytes, _ := io.ReadAll(io.LimitReader(sigResp.Body, 8192))
		_ = sigResp.Body.Close()
		if sigResp.StatusCode != http.StatusOK {
			_ = os.Remove(partPath)
			return dl, fmt.Errorf("SHA256SUMS.sig returned HTTP %d", sigResp.StatusCode)
		}
		if vErr := VerifyManifestEd25519(sumBytes, sigBytes, pinnedPubHex); vErr != nil {
			_ = os.Remove(partPath)
			return dl, vErr
		}
	}

	expectedHash, ok := ParseSHA256Sums(string(sumBytes), cand.Asset.Name)
	if !ok {
		_ = os.Remove(partPath)
		return dl, fmt.Errorf("SHA256SUMS manifest has no entry for %s", cand.Asset.Name)
	}
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		_ = os.Remove(partPath)
		return dl, fmt.Errorf("SHA-256 checksum mismatch for %s (expected %s, got %s)", cand.Asset.Name, expectedHash[:12], gotHash[:12])
	}
	verified := true

	if err := os.Rename(partPath, finalPath); err != nil {
		return dl, err
	}
	_ = os.Chmod(finalPath, 0o600)
	keepStage = true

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
	if dl.Env.Method == InstallFlatpak || flatpak.IsFlatpak() {
		return ApplyResult{}, ErrFlatpakManagedUpdate
	}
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
		return applyPortableTarGz(dl, opts)
	case FormatPortableZip:
		return applyPortableZip(dl, opts)
	case FormatWinSetup, FormatWinMSI:
		return applyWindowsInstaller(dl, opts)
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
	dnfTail := ""
	zypperFlags := ""
	yumTail := ""
	rpmOldFlag := ""
	if opts.AllowDowngrade {
		dnfTail = ` || dnf downgrade -y "$TMP_PKG"`
		zypperFlags += " --oldpackage"
		yumTail = ` || yum downgrade -y "$TMP_PKG"`
		rpmOldFlag = " --oldpackage"
	}
	if opts.AllowUnsignedRPM {
		zypperFlags += " --allow-unsigned-rpm"
	}
	script := fmt.Sprintf(
		`TMP_PKG=$(mktemp /tmp/myterm-root-pkg.XXXXXXXX.rpm) && trap 'rm -f "$TMP_PKG"' EXIT && cp -f -- %s "$TMP_PKG" && chmod 0644 "$TMP_PKG" && `+
			`if command -v dnf >/dev/null 2>&1; then dnf upgrade -y "$TMP_PKG" || dnf install -y "$TMP_PKG"%s; `+
			`elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install%s "$TMP_PKG"; `+
			`elif command -v yum >/dev/null 2>&1; then yum localinstall -y "$TMP_PKG"%s; `+
			`else rpm -Uvh%s --replacepkgs "$TMP_PKG"; fi`,
		qPkg, dnfTail, zypperFlags, yumTail, rpmOldFlag,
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
	qPkg := sysfallback.ShellSingleQuote(dl.LocalPath)
	aptFlags := ""
	if opts.AllowDowngrade {
		aptFlags = " --allow-downgrades"
	}
	script := fmt.Sprintf(
		`export DEBIAN_FRONTEND=noninteractive; `+
			`TMP_PKG=$(mktemp /tmp/myterm-root-pkg.XXXXXXXX.deb) && trap 'rm -f "$TMP_PKG"' EXIT && cp -f -- %s "$TMP_PKG" && chmod 0644 "$TMP_PKG" && `+
			`if command -v apt-get >/dev/null 2>&1; then apt-get install -y%s "$TMP_PKG"; `+
			`else dpkg -i "$TMP_PKG" || (apt-get install -f -y && dpkg -i "$TMP_PKG"); fi`,
		qPkg, aptFlags,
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

// ResolveLinuxSystemPackageBinaryWithStat resolves the authoritative Linux binary after a .deb or .rpm upgrade.
// System package locations (/usr/bin/myterm and /opt/myterm/myterm) take strict precedence over prevExe so
// upgrading from an older standalone binary (or a "/opt/myterm/myterm (deleted)" /proc/self/exe path) always
// relaunches the newly installed system package binary.
func ResolveLinuxSystemPackageBinaryWithStat(prevExe string, isExecFn func(string) bool) string {
	cleanPrev := CleanExecutablePath(prevExe)
	for _, cand := range []string{"/usr/bin/myterm", "/opt/myterm/myterm", cleanPrev, "/usr/local/bin/myterm"} {
		if strings.TrimSpace(cand) == "" {
			continue
		}
		if isExecFn != nil && isExecFn(cand) {
			return cand
		}
	}
	return cleanPrev
}

func resolveInstalledLinuxBinary(prevExe string) string {
	chosen := ResolveLinuxSystemPackageBinaryWithStat(prevExe, func(cand string) bool {
		st, err := os.Stat(cand)
		return err == nil && !st.IsDir() && st.Mode()&0o111 != 0
	})
	if chosen != "" {
		if st, err := os.Stat(chosen); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return chosen
		}
	}
	if p, ok := sysfallback.LookupHostBinary("myterm"); ok {
		return p
	}
	return CleanExecutablePath(prevExe)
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
		target = CleanExecutablePath(dl.Env.ExecutablePath)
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

func resolvePortableTargetExecutable(dl DownloadedUpdate, opts ApplyOptions) (targetDir string, targetExe string, err error) {
	origExe := CleanExecutablePath(dl.Env.ExecutablePath)
	exeBase := filepath.Base(origExe)
	if exeBase == "" || exeBase == "." || exeBase == "/" || exeBase == `\` {
		if dl.Env.GOOS == "windows" || runtime.GOOS == "windows" {
			exeBase = "myterm.exe"
		} else {
			exeBase = "myterm"
		}
	}
	if customDir := strings.TrimSpace(opts.TargetInstallDir); customDir != "" && customDir != "." {
		targetDir = filepath.Clean(customDir)
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return "", "", fmt.Errorf("create target install directory %s: %w", targetDir, err)
		}
		return targetDir, filepath.Join(targetDir, exeBase), nil
	}
	if origExe == "" || origExe == "." {
		return "", "", errors.New("cannot resolve current portable executable path")
	}
	targetDir = filepath.Dir(origExe)
	return targetDir, origExe, nil
}

func applyPortableTarGz(dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	targetDir, targetExe, err := resolvePortableTargetExecutable(dl, opts)
	if err != nil {
		return ApplyResult{}, err
	}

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
		if hdr.Size < 1024 {
			continue
		}
		if hdr.Size > maxPortableExtractBytes {
			return ApplyResult{}, fmt.Errorf("portable binary entry exceeds %d bytes limit", maxPortableExtractBytes)
		}
		out, cErr := os.OpenFile(tmpNew, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if cErr != nil {
			return ApplyResult{}, fmt.Errorf("stage portable binary in %s: %w", targetDir, cErr)
		}
		n, cpErr := io.Copy(out, io.LimitReader(tr, maxPortableExtractBytes+1))
		sErr := out.Sync()
		clErr := out.Close()
		if cpErr != nil || sErr != nil || clErr != nil || n == 0 || n > maxPortableExtractBytes {
			_ = os.Remove(tmpNew)
			if n > maxPortableExtractBytes {
				return ApplyResult{}, fmt.Errorf("extracted portable binary exceeded %d bytes limit", maxPortableExtractBytes)
			}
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

func applyPortableZip(dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	targetDir, targetExe, err := resolvePortableTargetExecutable(dl, opts)
	if err != nil {
		return ApplyResult{}, err
	}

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
		if zf.UncompressedSize64 > uint64(maxPortableExtractBytes) {
			return ApplyResult{}, fmt.Errorf("portable zip binary entry exceeds %d bytes limit", maxPortableExtractBytes)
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
		n, cpErr := io.Copy(out, io.LimitReader(rc, maxPortableExtractBytes+1))
		_ = rc.Close()
		_ = out.Sync()
		_ = out.Close()
		if cpErr != nil || n == 0 || n > maxPortableExtractBytes {
			_ = os.Remove(tmpNew)
			if n > maxPortableExtractBytes {
				return ApplyResult{}, fmt.Errorf("extracted portable zip binary exceeded %d bytes limit", maxPortableExtractBytes)
			}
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

// BuildWindowsInstallerPowerShell builds the detached PowerShell upgrade orchestrator for Windows NSIS / MSI updates.
// Key guarantees:
// 1. Never arbitrarily forces `%LOCALAPPDATA%\Programs\myterm`: always passes the user's original directory
//    (or custom directory chosen in the update modal) via NSIS's unquoted trailing `/D=<TargetDir>` parameter,
//    or opens the interactive NSIS Setup Wizard (`interactiveSetup == true`, without `/S`) pre-filled with `<TargetDir>`
//    so the user can review or choose any installation folder.
// 2. Waits for the outgoing GUI PID to exit AND stops `myterm-mydesk-svc` (`LocalSystem` service) first.
// 3. During direct in-place upgrades (`interactiveSetup == false`), pre-renames `<TargetDir>\myterm.exe` -> `myterm.exe.old`
//    before running NSIS `/S /D=<TargetDir>`, then verifies the brand-new `myterm.exe` exists on disk (escalating via
//    `-Verb RunAs` if UAC is required and restoring `myterm.exe.old` if canceled) so NSIS can never silently skip `myterm.exe`.
// 4. Synchronizes `myterm-mydesk-svc` `binPath` if installed and restarts it if previously active.
func BuildWindowsInstallerPowerShell(
	pid int,
	format PackageFormat,
	installerPath string,
	targetInstallDir string,
	interactiveSetup bool,
	fallbackRelaunchExe string,
) string {
	psEsc := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	cleanTargetDir := NormalizeWindowsInstallDir(targetInstallDir)

	var ps strings.Builder
	// 1. Wait for outgoing GUI PID to terminate completely so single-instance mutex & file handles close.
	fmt.Fprintf(&ps, "for ($i = 0; $i -lt 80; $i++) { if (-not (Get-Process -Id %d -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 150 }; ", pid)

	// 2. Resolve target installation directory (strictly preserving user's chosen/original directory; never forcing %LOCALAPPDATA%\Programs\myterm).
	fmt.Fprintf(&ps, "$targetDir = %s; ", psEsc(cleanTargetDir))
	ps.WriteString("if (-not $targetDir) { try { $regDir = (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\io.github.scriptk1d.myterm' -Name 'InstallLocation' -ErrorAction SilentlyContinue).InstallLocation; if ($regDir) { $targetDir = $regDir.Trim().Trim('\"') } } catch {} }; ")
	if strings.TrimSpace(fallbackRelaunchExe) != "" {
		fmt.Fprintf(&ps, "if (-not $targetDir) { $targetDir = Split-Path -Parent %s }; ", psEsc(fallbackRelaunchExe))
	}
	ps.WriteString("if ($targetDir -and $targetDir.Length -gt 3) { $targetDir = $targetDir.TrimEnd('\\') }; ")

	// 3. Stop LocalSystem myterm-mydesk-svc if running so Session 0 never holds an image lock on myterm.exe.
	ps.WriteString("$svc = Get-Service -Name 'myterm-mydesk-svc' -ErrorAction SilentlyContinue; ")
	ps.WriteString("$svcInstalled = ($null -ne $svc); ")
	ps.WriteString("$restartSvc = ($svcInstalled -and ($svc.Status -eq 'Running' -or $svc.StartType -eq 'Automatic')); ")
	ps.WriteString("if ($svcInstalled -and $svc.Status -ne 'Stopped') { ")
	ps.WriteString("try { Stop-Service -Name 'myterm-mydesk-svc' -Force -ErrorAction Stop } catch { ")
	ps.WriteString("try { Start-Process -FilePath 'sc.exe' -ArgumentList @('stop','myterm-mydesk-svc') -Verb RunAs -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue } catch {} }; ")
	ps.WriteString("for ($w = 0; $w -lt 40; $w++) { $s2 = Get-Service -Name 'myterm-mydesk-svc' -ErrorAction SilentlyContinue; if (-not $s2 -or $s2.Status -eq 'Stopped') { break }; Start-Sleep -Milliseconds 150 } }; ")

	if format == FormatWinMSI {
		if interactiveSetup {
			fmt.Fprintf(&ps, "$msiArgs = @('/i', %s); if ($targetDir) { $msiArgs += ('INSTALLDIR=\"' + $targetDir + '\"') }; $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru; ", psEsc(installerPath))
		} else {
			fmt.Fprintf(&ps, "$msiArgs = @('/i', %s, '/passive', '/norestart'); if ($targetDir) { $msiArgs += ('INSTALLDIR=\"' + $targetDir + '\"') }; $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru; ", psEsc(installerPath))
		}
	} else if interactiveSetup {
		// Interactive NSIS Setup Wizard: pass unquoted trailing /D=<targetDir> WITHOUT /S so MUI_PAGE_DIRECTORY
		// opens pre-filled with the user's original/chosen directory and lets them confirm or browse freely.
		ps.WriteString("$wizArgs = if ($targetDir) { '/D=' + $targetDir } else { '' }; ")
		fmt.Fprintf(&ps, "if ($wizArgs) { $p = Start-Process -FilePath %s -ArgumentList $wizArgs -Wait -PassThru } else { $p = Start-Process -FilePath %s -Wait -PassThru }; ",
			psEsc(installerPath), psEsc(installerPath))
	} else {
		// Direct upgrade into $targetDir: pre-rename existing myterm.exe -> myterm.exe.old so NSIS `/S` can never
		// silently skip overwriting myterm.exe, and pass unquoted trailing `/S /D=<targetDir>`.
		ps.WriteString("$needsAdmin = $false; $expectedExe = ''; $oldExe = ''; ")
		ps.WriteString("if ($targetDir) { ")
		ps.WriteString("if (-not (Test-Path -LiteralPath $targetDir)) { try { New-Item -ItemType Directory -Path $targetDir -Force -ErrorAction Stop | Out-Null } catch { $needsAdmin = $true } }; ")
		ps.WriteString("$expectedExe = Join-Path $targetDir 'myterm.exe'; $oldExe = $expectedExe + '.old'; ")
		ps.WriteString("if (Test-Path -LiteralPath $oldExe) { try { Remove-Item -LiteralPath $oldExe -Force -ErrorAction Stop } catch {} }; ")
		ps.WriteString("if (Test-Path -LiteralPath $expectedExe) { ")
		ps.WriteString("$moved = $false; for ($r = 0; $r -lt 25; $r++) { try { Move-Item -LiteralPath $expectedExe -Destination $oldExe -Force -ErrorAction Stop; $moved = $true; break } catch [System.UnauthorizedAccessException] { $needsAdmin = $true; break } catch { Start-Sleep -Milliseconds 150 } }; ")
		ps.WriteString("if (-not $moved) { $needsAdmin = $true } } }; ")

		ps.WriteString("$silentArgs = if ($targetDir) { '/S /D=' + $targetDir } else { '/S' }; ")
		fmt.Fprintf(&ps, "$p = $null; if (-not $needsAdmin) { try { $p = Start-Process -FilePath %s -ArgumentList $silentArgs -Wait -PassThru -ErrorAction Stop } catch { $needsAdmin = $true } }; ", psEsc(installerPath))
		ps.WriteString("$ok = (-not $needsAdmin -and $null -ne $p -and $p.ExitCode -eq 0 -and (-not $expectedExe -or (Test-Path -LiteralPath $expectedExe))); ")
		fmt.Fprintf(&ps, "if (-not $ok) { try { $p = Start-Process -FilePath %s -ArgumentList $silentArgs -Verb RunAs -Wait -PassThru -ErrorAction Stop } catch {} }; ", psEsc(installerPath))
		ps.WriteString("$ok = ($null -ne $p -and $p.ExitCode -eq 0 -and (-not $expectedExe -or (Test-Path -LiteralPath $expectedExe))); ")
		fmt.Fprintf(&ps, "if (-not $ok) { if ($oldExe -and (Test-Path -LiteralPath $oldExe) -and -not (Test-Path -LiteralPath $expectedExe)) { try { Move-Item -LiteralPath $oldExe -Destination $expectedExe -Force -ErrorAction SilentlyContinue } catch {} }; $wizArgs = if ($targetDir) { '/D=' + $targetDir } else { '' }; if ($wizArgs) { Start-Process -FilePath %s -ArgumentList $wizArgs -Wait | Out-Null } else { Start-Process -FilePath %s -Wait | Out-Null } }; ",
			psEsc(installerPath), psEsc(installerPath))
		ps.WriteString("if ($oldExe -and $expectedExe -and (Test-Path -LiteralPath $expectedExe) -and (Test-Path -LiteralPath $oldExe)) { Remove-Item -LiteralPath $oldExe -Force -ErrorAction SilentlyContinue }; ")
	}

	// 4. Resolve final installed myterm.exe path (preferring $targetDir\myterm.exe, then updated HKCU InstallLocation).
	ps.WriteString("$finalExe = ''; ")
	if !interactiveSetup {
		ps.WriteString("if ($targetDir) { $cand = Join-Path $targetDir 'myterm.exe'; if (Test-Path -LiteralPath $cand) { $finalExe = $cand } }; ")
	}
	ps.WriteString("if (-not $finalExe) { try { $instLoc = (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\io.github.scriptk1d.myterm' -Name 'InstallLocation' -ErrorAction SilentlyContinue).InstallLocation; if ($instLoc) { $cand = Join-Path ($instLoc.Trim().Trim('\"')) 'myterm.exe'; if (Test-Path -LiteralPath $cand) { $finalExe = $cand } } } catch {} }; ")
	if interactiveSetup {
		ps.WriteString("if (-not $finalExe -and $targetDir) { $cand = Join-Path $targetDir 'myterm.exe'; if (Test-Path -LiteralPath $cand) { $finalExe = $cand } }; ")
	}
	if strings.TrimSpace(fallbackRelaunchExe) != "" {
		fmt.Fprintf(&ps, "if (-not $finalExe -and (Test-Path -LiteralPath %s)) { $finalExe = %s }; ", psEsc(fallbackRelaunchExe), psEsc(fallbackRelaunchExe))
	}

	// 5. Synchronize myterm-mydesk-svc binary path (if installed & directory moved) and restart if previously running.
	ps.WriteString("if ($svcInstalled -and $finalExe) { ")
	ps.WriteString("$pd = if ($env:ProgramData) { $env:ProgramData } else { 'C:\\ProgramData' }; ")
	ps.WriteString("$cfg = Join-Path $pd 'myterm\\mydesk_service.json'; ")
	ps.WriteString("$wantPath = '\"' + $finalExe + '\" --mydesk-service-run --mydesk-service-config \"' + $cfg + '\"'; ")
	ps.WriteString("$wmiSvc = Get-CimInstance Win32_Service -Filter \"Name='myterm-mydesk-svc'\" -ErrorAction SilentlyContinue; ")
	ps.WriteString("if ($wmiSvc -and $wmiSvc.PathName -and ($wmiSvc.PathName.Trim() -ne $wantPath)) { ")
	ps.WriteString("try { Start-Process -FilePath $finalExe -ArgumentList @('--mydesk-service-install','--mydesk-service-config',$cfg) -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue } catch {}; $restartSvc = $false } }; ")
	ps.WriteString("if ($restartSvc) { try { Start-Service -Name 'myterm-mydesk-svc' -ErrorAction Stop } catch { ")
	ps.WriteString("try { Start-Process -FilePath 'sc.exe' -ArgumentList @('start','myterm-mydesk-svc') -Verb RunAs -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue } catch {} } }; ")

	// 6. Relaunch myterm.exe automatically after direct upgrades (interactive NSIS wizard has its own Finish Page Run checkbox).
	if !interactiveSetup {
		ps.WriteString("if ($finalExe) { Start-Process -FilePath $finalExe }")
	}
	return ps.String()
}

func applyWindowsInstaller(dl DownloadedUpdate, opts ApplyOptions) (ApplyResult, error) {
	if runtime.GOOS != "windows" {
		return ApplyResult{}, errors.New("Windows installer can only be executed on Windows")
	}
	pid := os.Getpid()
	relaunchExe := CleanExecutablePath(dl.Env.ExecutablePath)
	targetDir := ResolveEffectiveInstallDir(dl, opts)
	installerPath := dl.LocalPath

	psScript := BuildWindowsInstallerPowerShell(pid, dl.Format, installerPath, targetDir, opts.InteractiveSetup, relaunchExe)
	if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
		enc := sysfallback.EncodePowerShellUTF16LEBase64(psScript)
		cmd := exec.Command(psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
		sysfallback.HideSubprocessWindow(cmd)
		if err := cmd.Start(); err == nil {
			return ApplyResult{
				ExternalAsync: true,
				Summary:       "Launched Windows installer " + filepath.Base(installerPath) + " -> " + targetDir,
			}, nil
		}
	}

	// Direct fallback without PowerShell: launch interactive installer (no /S so user can confirm/choose directory).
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

// BuildPOSIXWaitPIDAndExecScript returns a POSIX sh snippet that waits for waitPID ($1) to exit before
// exec'ing the updated binary ($2) with remaining arguments ($@), preventing single-instance D-Bus/app-lock races.
func BuildPOSIXWaitPIDAndExecScript() string {
	return `wpid="$1"; shift; bin="$1"; shift; i=0; while [ "$i" -lt 150 ] && kill -0 "$wpid" 2>/dev/null; do sleep 0.08 2>/dev/null || sleep 1; i=$((i + 1)); done; exec "$bin" "$@"`
}

// SpawnDetachedRelaunchAfterPIDExit spawns an independent detached helper that waits for waitPID to terminate
// completely (releasing single-instance D-Bus / Mutex / NSApplication locks) before launching binPath.
func SpawnDetachedRelaunchAfterPIDExit(waitPID int, binPath string, args []string) error {
	clean := CleanExecutablePath(binPath)
	if clean == "" {
		return errors.New("empty relaunch binary path")
	}
	if waitPID <= 0 {
		return SpawnDetachedRelaunch(clean, args)
	}

	if runtime.GOOS == "windows" {
		psEsc := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		var ps strings.Builder
		fmt.Fprintf(&ps, "for ($i = 0; $i -lt 100; $i++) { if (-not (Get-Process -Id %d -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 120 }; ", waitPID)
		if len(args) == 0 {
			fmt.Fprintf(&ps, "Start-Process -FilePath %s", psEsc(clean))
		} else {
			var qArgs []string
			for _, a := range args {
				qArgs = append(qArgs, psEsc(a))
			}
			fmt.Fprintf(&ps, "Start-Process -FilePath %s -ArgumentList @(%s)", psEsc(clean), strings.Join(qArgs, ","))
		}
		if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
			enc := sysfallback.EncodePowerShellUTF16LEBase64(ps.String())
			cmd := exec.Command(psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
			sysfallback.HideSubprocessWindow(cmd)
			return cmd.Start()
		}
		return SpawnDetachedRelaunch(clean, args)
	}

	shBin := sysfallback.ResolveHostShCommand()
	if strings.TrimSpace(shBin) == "" {
		shBin = "/bin/sh"
	}
	shArgs := make([]string, 0, 5+len(args))
	shArgs = append(shArgs, "-c", BuildPOSIXWaitPIDAndExecScript(), "myterm-relaunch", strconv.Itoa(waitPID), clean)
	shArgs = append(shArgs, args...)

	cmd := exec.Command(shBin, shArgs...)
	sysfallback.HideSubprocessWindow(cmd)
	configureDetachedSession(cmd)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if wd, err := os.Getwd(); err == nil && wd != "" {
		cmd.Dir = wd
	}
	return cmd.Start()
}

// SpawnDetachedRelaunch starts binPath as an independent detached OS process.
func SpawnDetachedRelaunch(binPath string, args []string) error {
	clean := CleanExecutablePath(binPath)
	if clean == "" {
		return errors.New("empty relaunch binary path")
	}
	cmd := exec.Command(clean, args...)
	sysfallback.HideSubprocessWindow(cmd)
	configureDetachedSession(cmd)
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
