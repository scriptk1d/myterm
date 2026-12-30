// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

/**
 * @file env_detect.go
 * @brief Runtime installation environment detector (RPM, DEB, AppImage, Portable directory,
 *        Windows NSIS Setup vs Portable, macOS .app bundle vs bare binary) and strict
 *        OS+Architecture release asset classifier & matcher.
 * @ingroup updater
 */
package updater

import (
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"myterm/pkg/flatpak"
	"myterm/pkg/sysfallback"
)

// InstallMethod identifies how the currently running myterm binary was installed on the host.
type InstallMethod string

const (
	InstallUnknown  InstallMethod = "unknown"
	InstallRPM      InstallMethod = "rpm"
	InstallDEB      InstallMethod = "deb"
	InstallAppImage InstallMethod = "appimage"
	InstallFlatpak  InstallMethod = "flatpak"
	InstallPortable InstallMethod = "portable"
	InstallWinSetup InstallMethod = "win_setup"
	InstallMacApp   InstallMethod = "mac_app"
)

// PackageFormat classifies a downloadable GitHub Release package artifact.
type PackageFormat string

const (
	FormatUnknown       PackageFormat = "unknown"
	FormatRPM           PackageFormat = "rpm"
	FormatDEB           PackageFormat = "deb"
	FormatAppImage      PackageFormat = "appimage"
	FormatPortableTar   PackageFormat = "tar.gz"
	FormatStandaloneTar PackageFormat = "standalone.tar.gz"
	FormatWinSetup      PackageFormat = "win-setup"
	FormatWinMSI        PackageFormat = "msi"
	FormatPortableZip   PackageFormat = "portable.zip"
	FormatDMG           PackageFormat = "dmg"
	FormatMacAppZip     PackageFormat = "app.zip"
)

// RuntimeEnv describes the detected runtime environment of the active myterm process.
type RuntimeEnv struct {
	GOOS                  string
	GOARCH                string
	ExecutablePath        string
	TargetDir             string
	AppBundlePath         string // Non-empty on macOS when running inside .../myterm.app
	AppImagePath          string // Non-empty on Linux when running from $APPIMAGE
	FlatpakID             string // Non-empty on Linux when running inside a Flatpak sandbox
	Method                InstallMethod
	Ambiguous             bool
	PreferredDistroFormat PackageFormat // Hint on Linux when Method is ambiguous (FormatRPM / FormatDEB)
	DirWritable           bool
}

// CandidateAsset pairs a platform-compatible ReleaseAsset with its parsed PackageFormat and recommendation rank.
type CandidateAsset struct {
	Asset       ReleaseAsset
	Format      PackageFormat
	IsUniversal bool
	Recommended bool
}

// EnvProbe abstracts filesystem and package-manager queries so DetectRuntimeEnvironmentWithProbe
// is 100% deterministic in cross-platform unit tests.
type EnvProbe struct {
	GOOS             string
	GOARCH           string
	ExecutablePath   string
	AppImageEnv      string
	FlatpakID        string
	OSReleaseContent string
	ProgramFilesDirs []string
	DirWritableFn    func(dir string) bool
	FileExistsFn     func(path string) bool
	HasBinaryFn      func(name string) bool
	RunCmdFn         func(name string, args ...string) (string, error)
}

// DetectRuntimeEnvironment inspects the live host process and OS package managers to determine how myterm is installed.
func DetectRuntimeEnvironment() RuntimeEnv {
	exe, _ := os.Executable()
	exe = CleanExecutablePath(exe)
	if realExe, err := filepath.EvalSymlinks(exe); err == nil && strings.TrimSpace(realExe) != "" {
		exe = CleanExecutablePath(realExe)
	}
	osRel, _ := os.ReadFile("/etc/os-release")
	var pfDirs []string
	for _, k := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			pfDirs = append(pfDirs, v)
		}
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		pfDirs = append(pfDirs, filepath.Join(localApp, "Programs"))
	}

	probe := EnvProbe{
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		ExecutablePath:   exe,
		AppImageEnv:      strings.TrimSpace(os.Getenv("APPIMAGE")),
		FlatpakID:        flatpak.AppID(),
		OSReleaseContent: string(osRel),
		ProgramFilesDirs: pfDirs,
		DirWritableFn:    isDirectoryWritable,
		FileExistsFn: func(p string) bool {
			st, err := os.Stat(p)
			return err == nil && !st.IsDir()
		},
		HasBinaryFn: func(name string) bool {
			_, err := exec.LookPath(name)
			return err == nil
		},
		RunCmdFn: func(name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			sysfallback.HideSubprocessWindow(cmd)
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
	}
	return DetectRuntimeEnvironmentWithProbe(probe)
}

// DetectRuntimeEnvironmentWithProbe classifies the installation mode from probe signals.
func DetectRuntimeEnvironmentWithProbe(p EnvProbe) RuntimeEnv {
	goos := strings.ToLower(strings.TrimSpace(p.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.ToLower(strings.TrimSpace(p.GOARCH))
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	rawExe := strings.TrimSpace(p.ExecutablePath)
	var exe, targetDir string
	if goos == "windows" {
		normExe := path.Clean(strings.ReplaceAll(rawExe, `\`, `/`))
		targetDir = path.Dir(normExe)
		if runtime.GOOS == "windows" {
			exe = filepath.FromSlash(normExe)
			targetDir = filepath.FromSlash(targetDir)
		} else {
			exe = rawExe
			if strings.Contains(rawExe, `\`) {
				targetDir = strings.ReplaceAll(targetDir, `/`, `\`)
			}
		}
	} else {
		exe = filepath.Clean(rawExe)
		targetDir = filepath.Dir(exe)
	}
	dirWritable := false
	if p.DirWritableFn != nil && targetDir != "" && targetDir != "." {
		dirWritable = p.DirWritableFn(targetDir)
	}

	env := RuntimeEnv{
		GOOS:           goos,
		GOARCH:         goarch,
		ExecutablePath: exe,
		TargetDir:      targetDir,
		DirWritable:    dirWritable,
	}

	switch goos {
	case "linux":
		env.PreferredDistroFormat = detectLinuxDistroFormatHint(p)
		if strings.TrimSpace(p.FlatpakID) != "" ||
			(p.FileExistsFn != nil && p.FileExistsFn(flatpak.FlatpakInfoPath)) ||
			hasAnyPathPrefix(exe, "/app/") {
			env.Method = InstallFlatpak
			env.FlatpakID = strings.TrimSpace(p.FlatpakID)
			if env.FlatpakID == "" {
				env.FlatpakID = flatpak.DefaultAppID
			}
			env.Ambiguous = false
			env.DirWritable = false
			return env
		}
		if p.AppImageEnv != "" {
			env.Method = InstallAppImage
			env.AppImagePath = p.AppImageEnv
			env.TargetDir = filepath.Dir(p.AppImageEnv)
			if p.DirWritableFn != nil {
				env.DirWritable = p.DirWritableFn(env.TargetDir)
			}
			return env
		}
		// 1. Authoritative package ownership check on the running binary path (`rpm -qf` / `dpkg -S`).
		if exe != "" && exe != "." && p.RunCmdFn != nil {
			if p.HasBinaryFn != nil && p.HasBinaryFn("rpm") {
				if out, err := p.RunCmdFn("rpm", "-qf", exe); err == nil && out != "" && !strings.Contains(strings.ToLower(out), "not owned") {
					env.Method = InstallRPM
					return env
				}
			}
			if p.HasBinaryFn != nil && p.HasBinaryFn("dpkg") {
				if out, err := p.RunCmdFn("dpkg", "-S", exe); err == nil && out != "" {
					env.Method = InstallDEB
					return env
				}
			}
		}

		isSysPrefix := hasAnyPathPrefix(exe, "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")
		// Check whether a system package named `myterm` is ALSO installed even if user ran a standalone binary.
		sysRPMInstalled := p.HasBinaryFn != nil && p.RunCmdFn != nil && p.HasBinaryFn("rpm") && cmdSucceeded(p.RunCmdFn, "rpm", "-q", "myterm")
		sysDEBInstalled := p.HasBinaryFn != nil && p.RunCmdFn != nil && p.HasBinaryFn("dpkg") && dpkgPackageInstalled(p.RunCmdFn, "myterm")

		if !isSysPrefix && dirWritable {
			if sysRPMInstalled || sysDEBInstalled {
				// User launched a portable binary, yet a system package is also installed -> ask user!
				env.Method = InstallPortable
				env.Ambiguous = true
				return env
			}
			env.Method = InstallPortable
			return env
		}

		// Installed under a system directory (/usr/local/bin, /opt, etc.) without rpm/dpkg ownership, or non-writable dir:
		// We know OS + Arch, and may have a distro format hint, so mark Ambiguous = true to let user confirm package format.
		env.Method = InstallUnknown
		env.Ambiguous = true
		return env

	case "darwin":
		if bundle := findMacAppBundlePath(exe); bundle != "" {
			env.Method = InstallMacApp
			env.AppBundlePath = bundle
			env.TargetDir = filepath.Dir(bundle)
			if p.DirWritableFn != nil {
				env.DirWritable = p.DirWritableFn(env.TargetDir)
			}
			return env
		}
		if dirWritable {
			// Running bare binary outside a .app bundle on macOS: let user choose between portable update vs .dmg/.app.zip
			env.Method = InstallPortable
			env.Ambiguous = true
			return env
		}
		env.Method = InstallUnknown
		env.Ambiguous = true
		return env

	case "windows":
		sep := "/"
		if strings.Contains(targetDir, `\`) {
			sep = `\`
		}
		hasUninstaller := false
		if p.FileExistsFn != nil && targetDir != "" {
			for _, uName := range []string{"uninstall.exe", "Uninstall.exe", "uninst.exe", "unins000.exe"} {
				if p.FileExistsFn(strings.TrimRight(targetDir, `/\`) + sep + uName) {
					hasUninstaller = true
					break
				}
			}
		}
		inProgramFiles := false
		lowExe := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(exe), `\`, `/`))
		for _, pf := range p.ProgramFilesDirs {
			cleanPF := strings.ToLower(strings.TrimRight(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(pf)), `\`, `/`), "/"))
			if cleanPF != "" && strings.HasPrefix(lowExe, cleanPF+"/") {
				inProgramFiles = true
				break
			}
		}

		if hasUninstaller || (inProgramFiles && !dirWritable) {
			env.Method = InstallWinSetup
			return env
		}
		if inProgramFiles && dirWritable {
			// E.g. %LOCALAPPDATA%\Programs\myterm without uninstall.exe -> ask whether installer or portable zip
			env.Method = InstallWinSetup
			env.Ambiguous = true
			return env
		}
		if dirWritable {
			env.Method = InstallPortable
			return env
		}
		env.Method = InstallUnknown
		env.Ambiguous = true
		return env

	default:
		if dirWritable {
			env.Method = InstallPortable
			return env
		}
		env.Method = InstallUnknown
		env.Ambiguous = true
		return env
	}
}

func cmdSucceeded(run func(string, ...string) (string, error), name string, args ...string) bool {
	_, err := run(name, args...)
	return err == nil
}

func dpkgPackageInstalled(run func(string, ...string) (string, error), pkg string) bool {
	out, err := run("dpkg", "-s", pkg)
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(out), "install ok installed")
}

func detectLinuxDistroFormatHint(p EnvProbe) PackageFormat {
	low := strings.ToLower(p.OSReleaseContent)
	for _, debToken := range []string{"debian", "ubuntu", "linuxmint", "pop", "kali", "deepin", "uos", "raspbian"} {
		if strings.Contains(low, debToken) {
			return FormatDEB
		}
	}
	for _, rpmToken := range []string{"fedora", "rhel", "centos", "rocky", "almalinux", "opensuse", "suse", "anolis", "openeuler", "kylin"} {
		if strings.Contains(low, rpmToken) {
			return FormatRPM
		}
	}
	if p.HasBinaryFn != nil {
		hasAPT := p.HasBinaryFn("apt-get") || p.HasBinaryFn("dpkg")
		hasRPM := p.HasBinaryFn("dnf") || p.HasBinaryFn("zypper") || p.HasBinaryFn("yum") || p.HasBinaryFn("rpm")
		if hasRPM && !hasAPT {
			return FormatRPM
		}
		if hasAPT && !hasRPM {
			return FormatDEB
		}
	}
	return FormatUnknown
}

func hasAnyPathPrefix(p string, prefixes ...string) bool {
	sl := filepath.ToSlash(p)
	for _, pre := range prefixes {
		if strings.HasPrefix(sl, pre) {
			return true
		}
	}
	return false
}

func findMacAppBundlePath(exePath string) string {
	sl := filepath.ToSlash(exePath)
	idx := strings.Index(sl, ".app/Contents/MacOS/")
	if idx < 0 {
		return ""
	}
	return filepath.FromSlash(sl[:idx+len(".app")])
}

func isDirectoryWritable(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".myterm-wrcheck-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// FindChecksumsAssetURL locates SHA256SUMS.txt in the release asset list (excluding agent-only checksum files).
func FindChecksumsAssetURL(assets []ReleaseAsset) string {
	for _, a := range assets {
		low := strings.ToLower(strings.TrimSpace(a.Name))
		if low == "sha256sums.txt" || low == "sha256sums" || low == "checksums.txt" {
			return strings.TrimSpace(a.DownloadURL)
		}
	}
	return ""
}

// ClassifyAssetFormat inspects an asset filename and returns its target OS, package format, and whether it is a valid myterm desktop package.
func ClassifyAssetFormat(name string) (assetOS string, format PackageFormat, ok bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return "", FormatUnknown, false
	}
	// Skip non-app metadata, standalone mydeskd relay daemons, remote fileless agents, and PKGBUILD scripts.
	if strings.Contains(low, "sha256") || strings.Contains(low, "checksum") ||
		strings.HasSuffix(low, ".sig") || strings.HasSuffix(low, ".asc") ||
		strings.HasPrefix(low, "mydeskd") || strings.HasPrefix(low, "myterm-agent") ||
		strings.HasPrefix(low, "pkgbuild") || strings.HasSuffix(low, "-pkgbuild") || strings.HasSuffix(low, ".flatpak") {
		return "", FormatUnknown, false
	}

	switch {
	case strings.HasSuffix(low, ".rpm"):
		return "linux", FormatRPM, true
	case strings.HasSuffix(low, ".deb"):
		return "linux", FormatDEB, true
	case strings.HasSuffix(low, ".appimage"):
		return "linux", FormatAppImage, true
	case strings.HasSuffix(low, ".dmg"):
		return "darwin", FormatDMG, true
	case strings.HasSuffix(low, ".app.zip"):
		return "darwin", FormatMacAppZip, true
	case strings.HasSuffix(low, ".msi"):
		return "windows", FormatWinMSI, true
	case strings.HasSuffix(low, ".exe"):
		return "windows", FormatWinSetup, true
	case strings.HasSuffix(low, ".zip"):
		if strings.Contains(low, "windows") || strings.Contains(low, "win") {
			return "windows", FormatPortableZip, true
		}
		if strings.Contains(low, "darwin") || strings.Contains(low, "macos") || strings.Contains(low, "osx") {
			return "darwin", FormatMacAppZip, true
		}
		return "", FormatUnknown, false
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		osTag := ""
		switch {
		case strings.Contains(low, "linux"):
			osTag = "linux"
		case strings.Contains(low, "darwin") || strings.Contains(low, "macos") || strings.Contains(low, "osx"):
			osTag = "darwin"
		case strings.Contains(low, "freebsd"):
			osTag = "freebsd"
		}
		if osTag == "" {
			return "", FormatUnknown, false
		}
		if strings.Contains(low, "standalone") {
			return osTag, FormatStandaloneTar, true
		}
		return osTag, FormatPortableTar, true
	default:
		return "", FormatUnknown, false
	}
}

func assetMatchesArch(nameLow, goos, goarch string) (matched bool, isUniversal bool) {
	switch goarch {
	case "amd64":
		if strings.Contains(nameLow, "amd64") || strings.Contains(nameLow, "x86_64") || strings.Contains(nameLow, "x64") {
			return true, false
		}
		if goos == "darwin" && strings.Contains(nameLow, "universal") {
			return true, true
		}
	case "arm64":
		if strings.Contains(nameLow, "arm64") || strings.Contains(nameLow, "aarch64") {
			return true, false
		}
		if goos == "darwin" && strings.Contains(nameLow, "universal") {
			return true, true
		}
	case "riscv64":
		if strings.Contains(nameLow, "riscv64") {
			return true, false
		}
	case "loong64":
		if strings.Contains(nameLow, "loong64") {
			return true, false
		}
	case "386":
		if strings.Contains(nameLow, "386") || (strings.Contains(nameLow, "x86") && !strings.Contains(nameLow, "x86_64")) {
			return true, false
		}
	default:
		if goarch != "" && strings.Contains(nameLow, goarch) {
			return true, false
		}
	}
	return false, false
}

// FilterCandidatesForOSArch returns all valid myterm packages matching goos and goarch strictly.
func FilterCandidatesForOSArch(assets []ReleaseAsset, goos, goarch string) []CandidateAsset {
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))
	var out []CandidateAsset
	for _, a := range assets {
		aOS, fmtKind, ok := ClassifyAssetFormat(a.Name)
		if !ok || aOS != goos {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(a.Name))
		archOK, isUniv := assetMatchesArch(low, goos, goarch)
		if !archOK {
			continue
		}
		out = append(out, CandidateAsset{
			Asset:       a,
			Format:      fmtKind,
			IsUniversal: isUniv,
		})
	}
	return out
}

// MatchAssetsForEnvironment matches the best release package for env after filtering strictly by env.GOOS and env.GOARCH.
// When env.Ambiguous is true (or the exact installed package format is absent in the release and multiple formats exist),
// needsChoice is returned as true so the UI prompts the user to choose among the OS+Arch-matched candidates.
func MatchAssetsForEnvironment(assets []ReleaseAsset, env RuntimeEnv) (selected *CandidateAsset, candidates []CandidateAsset, needsChoice bool) {
	candidates = FilterCandidatesForOSArch(assets, env.GOOS, env.GOARCH)
	if len(candidates) == 0 {
		return nil, nil, false
	}

	preferredFormats := preferredFormatsForEnv(env)
	rankOf := func(c CandidateAsset) int {
		score := 10
		for idx, pf := range preferredFormats {
			if c.Format == pf {
				score = 100 - idx*10
				break
			}
		}
		if c.IsUniversal {
			score -= 3 // Prefer native arch over universal binary when both exist
		}
		return score
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return rankOf(candidates[i]) > rankOf(candidates[j])
	})
	candidates[0].Recommended = true

	// Determine whether we have an exact, unambiguous match for the current installation method.
	exactMatched := false
	if !env.Ambiguous && len(preferredFormats) > 0 {
		switch env.Method {
		case InstallRPM:
			exactMatched = candidates[0].Format == FormatRPM
		case InstallDEB:
			exactMatched = candidates[0].Format == FormatDEB
		case InstallAppImage:
			exactMatched = candidates[0].Format == FormatAppImage
		case InstallWinSetup:
			exactMatched = candidates[0].Format == FormatWinSetup || candidates[0].Format == FormatWinMSI
		case InstallMacApp:
			exactMatched = candidates[0].Format == FormatMacAppZip || candidates[0].Format == FormatDMG
		case InstallPortable:
			exactMatched = candidates[0].Format == FormatStandaloneTar ||
				candidates[0].Format == FormatPortableTar ||
				candidates[0].Format == FormatPortableZip
		}
	}

	best := candidates[0]
	// Only prompt the user when detection is ambiguous/unknown (or exact format missing) AND there are distinct formats to choose from.
	distinctFormats := countDistinctFormats(candidates)
	needsChoice = (!exactMatched || env.Ambiguous) && distinctFormats > 1
	return &best, candidates, needsChoice
}

func preferredFormatsForEnv(env RuntimeEnv) []PackageFormat {
	switch env.Method {
	case InstallRPM:
		return []PackageFormat{FormatRPM, FormatPortableTar, FormatStandaloneTar}
	case InstallDEB:
		return []PackageFormat{FormatDEB, FormatPortableTar, FormatStandaloneTar}
	case InstallAppImage:
		return []PackageFormat{FormatAppImage, FormatPortableTar, FormatStandaloneTar}
	case InstallPortable:
		switch env.GOOS {
		case "windows":
			return []PackageFormat{FormatPortableZip, FormatWinSetup, FormatWinMSI}
		case "darwin":
			return []PackageFormat{FormatMacAppZip, FormatDMG}
		default:
			return []PackageFormat{FormatStandaloneTar, FormatPortableTar, FormatAppImage}
		}
	case InstallWinSetup:
		return []PackageFormat{FormatWinSetup, FormatWinMSI, FormatPortableZip}
	case InstallMacApp:
		return []PackageFormat{FormatMacAppZip, FormatDMG}
	default:
		switch env.GOOS {
		case "linux":
			if env.PreferredDistroFormat == FormatRPM {
				return []PackageFormat{FormatRPM, FormatPortableTar, FormatStandaloneTar, FormatDEB}
			}
			if env.PreferredDistroFormat == FormatDEB {
				return []PackageFormat{FormatDEB, FormatPortableTar, FormatStandaloneTar, FormatRPM}
			}
			return []PackageFormat{FormatPortableTar, FormatStandaloneTar, FormatDEB, FormatRPM}
		case "windows":
			return []PackageFormat{FormatWinSetup, FormatPortableZip, FormatWinMSI}
		case "darwin":
			return []PackageFormat{FormatDMG, FormatMacAppZip}
		default:
			return nil
		}
	}
}

func countDistinctFormats(cands []CandidateAsset) int {
	seen := make(map[PackageFormat]struct{}, len(cands))
	for _, c := range cands {
		norm := c.Format
		// Treat desktop tar.gz and standalone.tar.gz as distinct choices so user can pick either if ambiguous
		seen[norm] = struct{}{}
	}
	return len(seen)
}
