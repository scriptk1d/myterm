// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file about_view.go
 * @brief Application version, author (`scriptk1d`), GitHub repository (`scriptk1d/myterm`) & X links,
 *        environment-aware online GitHub Release update checker, in-app downloader with SHA-256 verification,
 *        ambiguous-environment OS+Arch package picker, 1-click install & restart modal, concise scrollable
 *        visual changelog, and Copyright / MIT & MITNC-1.0 license cards.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/sysfallback"
	"myterm/pkg/updater"
)

// Build-time overridable version (`-ldflags "-X myterm/pkg/workbench.AppVersion=2.3.2"`).
var AppVersion = "2.4.2-beta.10"

const (
	AppName           = "myterm"
	AppAuthor         = "scriptk1d"
	AppGitHubHandle   = "scriptk1d"
	AppGitHubURL      = "https://github.com/scriptk1d"
	AppGitHubRepoSlug = "scriptk1d/myterm"
	AppGitHubRepoURL  = "https://github.com/scriptk1d/myterm"
	AppXHandle        = "scriptk1d"
	AppXURL           = "https://x.com/scriptk1d"
	AppCopyright      = "Copyright © 2026 scriptk1d. All rights reserved."
	AppLicenseName    = "MIT & MITNC-1.0"
)

// UpdaterUIState holds per-AppState reactive signals for environment-aware online GitHub Release checks,
// in-app streaming downloads, package variant disambiguation, and 1-click install + restart.
type UpdaterUIState struct {
	Checking          *ui.Signal[bool]
	Result            *ui.Signal[updater.Result]
	SelectedCand      *ui.Signal[updater.CandidateAsset]
	ChoiceConfirmed   *ui.Signal[bool]
	PackagePickerOpen *ui.Signal[bool]

	Downloading      *ui.Signal[bool]
	DownloadProgress *ui.Signal[updater.DownloadProgress]
	DownloadError    *ui.Signal[string]
	Downloaded       *ui.Signal[*updater.DownloadedUpdate]

	RestartModalOpen *ui.Signal[bool]
	Applying         *ui.Signal[bool]
	ApplyError       *ui.Signal[string]
	SudoPassword     *ui.Signal[string]
	TargetInstallDir *ui.Signal[string]

	checkMu     sync.Mutex
	checkCancel context.CancelFunc
	checkGen    atomic.Uint64
	dlMu        sync.Mutex
	dlCancel    context.CancelFunc
	applyLocks  atomic.Bool

	// Optional unit-test overrides (nil in production).
	CheckConfigOverride      *updater.Config
	PrivilegedRunnerOverride func(ctx context.Context, script string, sudoPassword string) (string, error)
	ApplyUpdateOverride      func(ctx context.Context, dl updater.DownloadedUpdate, opts updater.ApplyOptions) (updater.ApplyResult, error)
	RelaunchOverride         func(binPath string, args []string) error
}

var appUpdaterMap sync.Map // map[*AppState]*UpdaterUIState

func newUpdaterUIState() *UpdaterUIState {
	return &UpdaterUIState{
		Checking:          ui.NewSignal(false),
		Result:            ui.NewSignalFunc(updater.Result{Status: updater.StatusIdle}, nil),
		SelectedCand:      ui.NewSignalFunc(updater.CandidateAsset{}, nil),
		ChoiceConfirmed:   ui.NewSignal(false),
		PackagePickerOpen: ui.NewSignal(false),
		Downloading:       ui.NewSignal(false),
		DownloadProgress:  ui.NewSignalFunc(updater.DownloadProgress{}, nil),
		DownloadError:     ui.NewSignal(""),
		Downloaded:        ui.NewSignalFunc[*updater.DownloadedUpdate](nil, nil),
		RestartModalOpen:  ui.NewSignal(false),
		Applying:          ui.NewSignal(false),
		ApplyError:        ui.NewSignal(""),
		SudoPassword:      ui.NewSignal(""),
		TargetInstallDir:  ui.NewSignal(""),
	}
}

// UpdaterState returns the reactive online update-check & installer state bound to AppState.
func (a *AppState) UpdaterState() *UpdaterUIState {
	if a == nil {
		return newUpdaterUIState()
	}
	if v, ok := appUpdaterMap.Load(a); ok {
		return v.(*UpdaterUIState)
	}
	st := newUpdaterUIState()
	actual, _ := appUpdaterMap.LoadOrStore(a, st)
	return actual.(*UpdaterUIState)
}

// ApplyCheckResultToUpdaterState populates reactive candidate selection and disambiguation flags from res.
func (a *AppState) ApplyCheckResultToUpdaterState(res updater.Result) {
	u := a.UpdaterState()
	u.Checking.Set(false)
	u.DownloadError.Set("")
	u.ApplyError.Set("")
	u.Downloaded.Set(nil)
	if origDir := strings.TrimSpace(res.Env.TargetDir); origDir != "" && origDir != "." {
		u.TargetInstallDir.Set(origDir)
	}
	if len(res.Candidates) > 0 {
		u.SelectedCand.Set(res.Candidates[0])
		u.ChoiceConfirmed.Set(!res.NeedsAssetChoice)
	} else if res.AssetName != "" && res.DownloadURL != "" {
		_, fmtKind, _ := updater.ClassifyAssetFormat(res.AssetName)
		u.SelectedCand.Set(updater.CandidateAsset{
			Asset: updater.ReleaseAsset{
				Name:        res.AssetName,
				DownloadURL: res.DownloadURL,
				Size:        res.AssetSize,
			},
			Format:      fmtKind,
			Recommended: true,
		})
		u.ChoiceConfirmed.Set(true)
	} else {
		u.SelectedCand.Set(updater.CandidateAsset{})
		u.ChoiceConfirmed.Set(false)
	}
	u.Result.Set(res)
}

// EffectiveUpdateChannel returns the active update channel ("stable" or "prerelease") from user settings.
func (a *AppState) EffectiveUpdateChannel() updater.Channel {
	if a == nil || a.Settings == nil || a.Settings.UpdateChannel == nil {
		return updater.ChannelStable
	}
	return updater.NormalizeChannel(a.Settings.UpdateChannel.Peek())
}

// SetUpdateChannel updates and persists the user's preferred update channel ("stable" or "prerelease").
// When triggerCheck is true, any in-flight download/check is cancelled and a fresh check runs immediately.
func (a *AppState) SetUpdateChannel(ch updater.Channel, triggerCheck bool) {
	if a == nil {
		return
	}
	norm := updater.NormalizeChannel(string(ch))
	if a.Settings != nil && a.Settings.UpdateChannel != nil {
		prev := updater.NormalizeChannel(a.Settings.UpdateChannel.Peek())
		a.Settings.UpdateChannel.Set(string(norm))
		if prev != norm {
			_ = a.SaveVault()
		}
	}
	u := a.UpdaterState()
	if u.Downloading.Peek() {
		a.CancelUpdateDownload()
	}
	u.Downloaded.Set(nil)
	u.PackagePickerOpen.Set(false)
	if triggerCheck {
		a.CheckForUpdatesAsync(false)
	}
}

// CheckForUpdatesAsync queries https://github.com/scriptk1d/myterm releases on the active update channel
// ("stable" or "prerelease") in a background goroutine with cancellation & generation isolation.
func (a *AppState) CheckForUpdatesAsync(openAbout bool) {
	if a == nil {
		return
	}
	if openAbout {
		a.OpenAboutDialog()
	}
	u := a.UpdaterState()
	ch := a.EffectiveUpdateChannel()

	cfg := updater.Config{Channel: ch}
	if u.CheckConfigOverride != nil {
		cfg = *u.CheckConfigOverride
		if cfg.Channel == "" {
			cfg.Channel = ch
		} else {
			ch = updater.NormalizeChannel(string(cfg.Channel))
			cfg.Channel = ch
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	u.checkMu.Lock()
	if u.checkCancel != nil {
		u.checkCancel()
	}
	u.checkCancel = cancel
	gen := u.checkGen.Add(1)
	u.checkMu.Unlock()

	u.Checking.Set(true)
	u.Result.Set(updater.Result{Status: updater.StatusChecking, Channel: ch, CurrentVersion: AppVersion})

	go func() {
		res := updater.CheckLatestWithConfig(ctx, AppVersion, cfg)
		cancel()

		if ctx.Err() != nil && u.checkGen.Load() != gen {
			return
		}
		a.PostUI(func() {
			if u.checkGen.Load() != gen {
				return
			}
			a.ApplyCheckResultToUpdaterState(res)
			switch res.Status {
			case updater.StatusUpdateAvailable:
				if res.IsChannelRollback {
					a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.rollback_stable_fmt"), res.LatestVersion, res.CurrentVersion))
				} else if res.Prerelease {
					a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.available_beta_fmt"), res.LatestVersion, res.CurrentVersion))
				} else {
					a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.available_fmt"), res.LatestVersion, res.CurrentVersion))
				}
			case updater.StatusUpToDate:
				if res.Channel == updater.ChannelPrerelease {
					a.StatusBanner.Set("[OK] " + a.TP("upd.up_to_date_beta") + " (v" + AppVersion + ")")
				} else {
					a.StatusBanner.Set("[OK] " + a.TP("upd.up_to_date") + " (v" + AppVersion + ")")
				}
			case updater.StatusNoReleaseYet:
				a.StatusBanner.Set(a.TP("upd.no_release_yet"))
			case updater.StatusError:
				a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.err_fmt"), res.ErrorMessage))
			}
		})
	}()
}

// TriggerInAppUpdateDownload initiates the in-app streaming download for the matched package,
// or opens the OS+Arch-filtered package variant picker first when the runtime install method is ambiguous.
func (a *AppState) TriggerInAppUpdateDownload() {
	if a == nil {
		return
	}
	u := a.UpdaterState()
	res := u.Result.Peek()
	if res.Status != updater.StatusUpdateAvailable {
		return
	}
	if res.Env.Method == updater.InstallFlatpak {
		a.StatusBanner.Set(a.TP("upd.flatpak_managed_hint"))
		return
	}
	// If already downloaded for the currently selected asset, open the Restart & Install modal right away!
	if dl := u.Downloaded.Peek(); dl != nil && dl.Asset.Name == u.SelectedCand.Peek().Asset.Name {
		u.ApplyError.Set("")
		u.RestartModalOpen.Set(true)
		return
	}
	// If installation environment was ambiguous and user hasn't picked a variant yet, prompt first!
	if !u.ChoiceConfirmed.Peek() && len(res.Candidates) > 1 {
		u.PackagePickerOpen.Set(true)
		return
	}
	cand := u.SelectedCand.Peek()
	if strings.TrimSpace(cand.Asset.DownloadURL) == "" {
		a.OpenExternalURL(res.HTMLURL)
		return
	}
	a.StartUpdateCandidateDownload(cand)
}

// StartUpdateCandidateDownload streams cand inside the app, verifies SHA-256 against SHA256SUMS.txt,
// and pops up the Install & Restart confirmation dialog upon completion.
func (a *AppState) StartUpdateCandidateDownload(cand updater.CandidateAsset) {
	if a == nil {
		return
	}
	u := a.UpdaterState()
	if u.Downloading.Peek() {
		a.CancelUpdateDownload()
	}

	u.SelectedCand.Set(cand)
	u.ChoiceConfirmed.Set(true)
	u.PackagePickerOpen.Set(false)
	u.Downloaded.Set(nil)
	u.DownloadError.Set("")
	u.ApplyError.Set("")
	u.DownloadProgress.Set(updater.DownloadProgress{Total: cand.Asset.Size})
	u.Downloading.Set(true)

	res := u.Result.Peek()
	var hc *http.Client
	if u.CheckConfigOverride != nil {
		hc = u.CheckConfigOverride.Client
	}

	ctx, cancel := context.WithCancel(context.Background())
	u.dlMu.Lock()
	u.dlCancel = cancel
	u.dlMu.Unlock()

	go func() {
		dl, err := updater.DownloadAndVerifyAsset(
			ctx,
			hc,
			res.LatestVersion,
			cand,
			res.ChecksumsURL,
			res.Env,
			func(p updater.DownloadProgress) {
				a.PostUI(func() {
					u.DownloadProgress.Set(p)
				})
			},
		)

		a.PostUI(func() {
			u.Downloading.Set(false)
			if err != nil {
				if ctx.Err() != nil {
					u.DownloadError.Set("")
					return
				}
				u.DownloadError.Set(err.Error())
				a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.err_fmt"), err.Error()))
				return
			}
			dlCopy := dl
			u.Downloaded.Set(&dlCopy)
			if origDir := updater.ResolveEffectiveInstallDir(dlCopy, updater.ApplyOptions{}); origDir != "" {
				u.TargetInstallDir.Set(origDir)
			}
			u.SudoPassword.Set("")
			u.ApplyError.Set("")
			u.RestartModalOpen.Set(true)
			a.StatusBanner.Set("[OK] " + a.TP("upd.dl_ready_badge") + ": " + dl.Asset.Name)
		})
	}()
}

// CancelUpdateDownload aborts an in-flight update package download.
func (a *AppState) CancelUpdateDownload() {
	if a == nil {
		return
	}
	u := a.UpdaterState()
	u.dlMu.Lock()
	cancel := u.dlCancel
	u.dlCancel = nil
	u.dlMu.Unlock()
	if cancel != nil {
		cancel()
	}
	u.Downloading.Set(false)
}

// ExecuteInstallAndRestartUpdate applies the downloaded package directly into the user's original
// (or user-edited) installation directory and restarts myterm cleanly.
func (a *AppState) ExecuteInstallAndRestartUpdate() {
	a.ExecuteInstallAndRestartUpdateWithMode(false)
}

// ExecuteInstallAndRestartUpdateWithMode applies the downloaded package (or, when interactiveSetup is true
// on Windows NSIS/MSI packages, launches the interactive Setup Wizard pre-filled with TargetInstallDir so
// the user can review or choose any installation folder in the native installer) and exits myterm cleanly.
func (a *AppState) ExecuteInstallAndRestartUpdateWithMode(interactiveSetup bool) {
	if a == nil {
		return
	}
	u := a.UpdaterState()
	dl := u.Downloaded.Peek()
	if dl == nil {
		return
	}
	if !u.applyLocks.CompareAndSwap(false, true) {
		return
	}
	u.Applying.Set(true)
	u.ApplyError.Set("")
	sudoPw := u.SudoPassword.Peek()
	targetDir := strings.TrimSpace(u.TargetInstallDir.Peek())
	dlSnap := *dl
	if targetDir == "" {
		targetDir = updater.ResolveEffectiveInstallDir(dlSnap, updater.ApplyOptions{})
	}
	privOverride := u.PrivilegedRunnerOverride
	applyOverride := u.ApplyUpdateOverride
	relaunchOverride := u.RelaunchOverride

	go func() {
		defer u.applyLocks.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		// Stop Windows LocalSystem MyDesk Service (`myterm-mydesk-svc`) BEFORE replacing or installing myterm.exe
		// so SYSTEM never holds an exclusive image lock during portable .zip rename or NSIS upgrade.
		if (a.MyDeskUI != nil && a.MyDeskUI.WinServiceRunning.Peek()) || a.queryMyDeskWinServiceStatus().Running {
			_ = a.stopMyDeskWinService()
			a.PostUI(func() {
				if a.MyDeskUI != nil {
					a.MyDeskUI.WinServiceRunning.Set(false)
				}
			})
			svcDeadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(svcDeadline) {
				if !a.queryMyDeskWinServiceStatus().Running {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}

		applyOpts := updater.ApplyOptions{
			SudoPassword:     sudoPw,
			TargetInstallDir: targetDir,
			InteractiveSetup: interactiveSetup,
			AllowDowngrade:   u.Result.Peek().IsChannelRollback,
			PrivilegedRunner: privOverride,
		}
		var (
			applyRes updater.ApplyResult
			err      error
		)
		if applyOverride != nil {
			applyRes, err = applyOverride(ctx, dlSnap, applyOpts)
		} else {
			applyRes, err = updater.ApplyUpdate(ctx, dlSnap, applyOpts)
		}

		a.PostUI(func() {
			u.Applying.Set(false)
			if err != nil {
				u.ApplyError.Set(err.Error())
				return
			}
			u.SudoPassword.Set("")
			u.RestartModalOpen.Set(false)

			if !applyRes.ExternalAsync && strings.TrimSpace(applyRes.RelaunchBin) != "" {
				var rErr error
				if relaunchOverride != nil {
					rErr = relaunchOverride(applyRes.RelaunchBin, applyRes.RelaunchArgs)
				} else {
					rErr = updater.SpawnDetachedRelaunchAfterPIDExit(os.Getpid(), applyRes.RelaunchBin, applyRes.RelaunchArgs)
				}
				if rErr != nil {
					u.RestartModalOpen.Set(true)
					u.ApplyError.Set(rErr.Error())
					return
				}
			}
			isTestHarness := relaunchOverride != nil || applyOverride != nil || a.OnQuitConfirmedHook != nil
			a.ConfirmDisconnectAndQuit()
			if !isTestHarness {
				go func() {
					time.Sleep(600 * time.Millisecond)
					os.Exit(0)
				}()
			}
		})
	}()
}

// FormatVersionAndCopyrightReport returns a clean plain-text version, author, and copyright block
// suitable for `--version` CLI output and 1-click clipboard diagnostics.
func FormatVersionAndCopyrightReport() string {
	return strings.Join([]string{
		fmt.Sprintf("%s v%s (%s/%s, %s, Zero-CGO)", AppName, AppVersion, runtime.GOOS, runtime.GOARCH, runtime.Version()),
		fmt.Sprintf("Author:    %s", AppAuthor),
		fmt.Sprintf("Repo:      %s", AppGitHubRepoURL),
		fmt.Sprintf("GitHub:    %s (@%s)", AppGitHubURL, AppGitHubHandle),
		fmt.Sprintf("X:         %s (@%s)", AppXURL, AppXHandle),
		fmt.Sprintf("License:   %s", AppLicenseName),
		AppCopyright,
	}, "\n")
}

// OpenExternalURL launches rawURL in the user's default OS web browser asynchronously
// while copying the URL to clipboard as a reliable fallback on headless/minimal environments.
func (a *AppState) OpenExternalURL(rawURL string) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return
	}
	if a != nil {
		a.CopyTextToClipboard(u)
		a.StatusBanner.Set(a.TP("about.opened_or_copied") + ": " + u)
	}
	go func() {
		_ = sysfallback.OpenHostURLOrFile(u)
	}()
}

// OpenAboutDialog opens the standalone About & Copyright modal dialog.
func (a *AppState) OpenAboutDialog() {
	if a == nil || a.AboutDialogOpen == nil {
		return
	}
	a.AboutDialogOpen.Set(true)
}

func formatUpdaterBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func localizedEnvBadge(app *AppState, env updater.RuntimeEnv, needsChoice bool) string {
	if needsChoice || env.Ambiguous {
		return app.T("upd.env_ambiguous")
	}
	switch env.Method {
	case updater.InstallRPM:
		return app.T("upd.env_rpm")
	case updater.InstallDEB:
		return app.T("upd.env_deb")
	case updater.InstallAppImage:
		return app.T("upd.env_appimage")
	case updater.InstallFlatpak:
		return app.T("upd.env_flatpak")
	case updater.InstallPortable:
		return app.T("upd.env_portable")
	case updater.InstallWinSetup:
		return app.T("upd.env_win_setup")
	case updater.InstallMacApp:
		return app.T("upd.env_mac_app")
	default:
		return app.T("upd.env_ambiguous")
	}
}

func localizedPackageFormatMeta(app *AppState, f updater.PackageFormat) (title, desc string) {
	switch f {
	case updater.FormatRPM:
		return app.T("upd.pkg_rpm_label"), app.T("upd.pkg_rpm_desc")
	case updater.FormatDEB:
		return app.T("upd.pkg_deb_label"), app.T("upd.pkg_deb_desc")
	case updater.FormatAppImage:
		return app.T("upd.pkg_appimage_label"), app.T("upd.pkg_appimage_desc")
	case updater.FormatPortableTar:
		return app.T("upd.pkg_tar_label"), app.T("upd.pkg_tar_desc")
	case updater.FormatStandaloneTar:
		return app.T("upd.pkg_standalone_label"), app.T("upd.pkg_standalone_desc")
	case updater.FormatWinSetup:
		return app.T("upd.pkg_win_setup_label"), app.T("upd.pkg_win_setup_desc")
	case updater.FormatWinMSI:
		return app.T("upd.pkg_win_msi_label"), app.T("upd.pkg_win_msi_desc")
	case updater.FormatPortableZip:
		return app.T("upd.pkg_win_zip_label"), app.T("upd.pkg_win_zip_desc")
	case updater.FormatMacAppZip:
		return app.T("upd.pkg_mac_appzip_label"), app.T("upd.pkg_mac_appzip_desc")
	case updater.FormatDMG:
		return app.T("upd.pkg_mac_dmg_label"), app.T("upd.pkg_mac_dmg_desc")
	default:
		return string(f), ""
	}
}

// renderUpdateChannelSegmentedToggle renders a compact 2-segment Stable / Pre-release (Beta) channel switcher.
func renderUpdateChannelSegmentedToggle(app *AppState, autoCheckOnSwitch bool) {
	if app == nil {
		return
	}
	upd := app.UpdaterState()
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		curCh := updater.ChannelStable
		if app.Settings != nil && app.Settings.UpdateChannel != nil {
			curCh = updater.NormalizeChannel(app.Settings.UpdateChannel.Get())
		}
		isDL := upd.Downloading.Get()

		renderPill := func(target updater.Channel, labelKey, tipKey string, activeAccent s.Color) {
			active := curCh == target
			bg := s.Transparent
			fg := s.Palette.TextMuted
			fw := s.Regular
			if active {
				bg = activeAccent.Alpha(0.18)
				fg = activeAccent
				fw = s.Semibold
			}
			lbl := app.T(labelKey)
			btn := ui.ButtonBase().
				Label(lbl).
				Tooltip(app.T(tipKey)).
				Style(
					s.Height(22),
					s.Padding(0, 8),
					s.Radius(4),
					s.Align(s.Center),
					s.Background(bg),
					s.Hover(s.Background(activeAccent.Alpha(0.12))),
					s.Cursor(s.CursorPointer),
					s.Shrink(0),
				)
			if !isDL {
				btn = btn.OnClick(func() {
					if app.EffectiveUpdateChannel() != target {
						app.SetUpdateChannel(target, autoCheckOnSwitch)
					} else if autoCheckOnSwitch && upd.Result.Peek().Status == updater.StatusIdle {
						app.CheckForUpdatesAsync(false)
					}
				})
			}
			btn.Children(func() {
				ui.Text(lbl).Style(s.FontSize(10.5), s.FontWeight(fw), s.TextColor(fg), s.SingleLine(true))
			})
		}

		ui.Row().Style(
			s.Gap(2),
			s.Padding(2),
			s.Radius(5),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			renderPill(updater.ChannelStable, "upd.channel_stable", "upd.channel_stable_tip", s.Palette.Accent)
			renderPill(updater.ChannelPrerelease, "upd.channel_prerelease", "upd.channel_prerelease_tip", s.Palette.Warning)
		})
	})
}

// RenderAboutInfoContent renders the author (`scriptk1d`), GitHub/X links, environment-aware online updater
// with scrollable concise visual changelog, build architecture, and Copyright / License cards.
func RenderAboutInfoContent(app *AppState) {
	upd := app.UpdaterState()
	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		// 1. Brand Hero & Live Update Card
		ui.Column().Style(
			s.Padding(14, 16),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(8),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.Row().Style(s.Gap(9), s.Align(s.Center)).Children(func() {
					RenderAppBrandLogo(34)
					ui.Column().Style(s.Gap(1)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
							ui.Text(app.BrandTitle()).Style(s.FontSize(17), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							ui.Text("v" + app.AppVersionLabel()).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.FontWeight(s.Semibold),
								s.TextColor(s.Palette.Accent),
								s.Padding(1, 6),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
							)
						})
						ui.Text(fmt.Sprintf("%s/%s · %s · Zero-CGO Native GPU UI", runtime.GOOS, runtime.GOARCH, runtime.Version())).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					})
				})

				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
					renderUpdateChannelSegmentedToggle(app, true)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						busy := upd.Checking.Get() || upd.Downloading.Get()
						lbl := app.T("upd.btn_check")
						if upd.Checking.Get() {
							lbl = app.T("upd.checking")
						}
						GhostPillButton(lbl, updater.DefaultReleasesURL, !busy, func() {
							if !busy {
								app.CheckForUpdatesAsync(false)
							}
						})
					})
				})
			})
			ui.Text(func() string { return app.T("about.tagline") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
			if app.IsModularSubset() {
				var activeMods []string
				for _, fid := range AllFeatureIDs() {
					if app.HasFeature(fid) {
						activeMods = append(activeMods, string(fid))
					}
				}
				ui.Row().Style(s.Gap(5), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text("Modular Workbench · Mounted:").
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					for _, modID := range activeMods {
						m := modID
						ui.Text(m).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Accent),
							s.Padding(1, 6),
							s.Radius(3),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						)
					}
				})
			}

			// Live Online Update Status & Scrollable Visual Changelog Card
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				res := upd.Result.Get()
				if res.Status == "" || res.Status == updater.StatusIdle {
					return
				}
				selCand := upd.SelectedCand.Get()
				choiceOK := upd.ChoiceConfirmed.Get()
				isDL := upd.Downloading.Get()
				dlProg := upd.DownloadProgress.Get()
				dlErr := upd.DownloadError.Get()
				readyDL := upd.Downloaded.Get()

				statusCol := s.Palette.TextMuted
				msg := app.T("upd.checking")
				switch res.Status {
				case updater.StatusUpToDate:
					statusCol = s.Palette.Success
					if res.Channel == updater.ChannelPrerelease {
						msg = "[OK] " + app.T("upd.up_to_date_beta") + " (v" + AppVersion + ")"
					} else {
						msg = "[OK] " + app.T("upd.up_to_date") + " (v" + AppVersion + ")"
					}
				case updater.StatusUpdateAvailable:
					statusCol = s.Palette.Accent
					if res.IsChannelRollback {
						msg = fmt.Sprintf(app.T("upd.rollback_stable_fmt"), res.LatestVersion, res.CurrentVersion)
					} else if res.Prerelease {
						statusCol = s.Palette.Warning
						msg = fmt.Sprintf(app.T("upd.available_beta_fmt"), res.LatestVersion, res.CurrentVersion)
					} else {
						msg = fmt.Sprintf(app.T("upd.available_fmt"), res.LatestVersion, res.CurrentVersion)
					}
					if res.PublishedAt != "" {
						msg += " · " + res.PublishedAt
					}
				case updater.StatusNoReleaseYet:
					statusCol = s.Palette.TextMuted
					msg = app.T("upd.no_release_yet") + " (v" + AppVersion + ")"
				case updater.StatusError:
					statusCol = s.Palette.Danger
					msg = fmt.Sprintf(app.T("upd.err_fmt"), res.ErrorMessage)
				}

				ui.Column().Style(
					s.Padding(10, 12),
					s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(8),
					s.Width(s.Fill),
				).Children(func() {
					// Row 1: Version Headline (+ BETA badge) + Primary Download / Restart / Releases Actions
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(170), s.Wrap(true)).Children(func() {
							if res.Prerelease && res.Status == updater.StatusUpdateAvailable {
								ui.Text(app.T("upd.badge_prerelease")).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.FontWeight(s.Bold),
									s.TextColor(s.Palette.Warning),
									s.Background(s.Palette.Warning.Alpha(0.16)),
									s.Padding(1.5, 5),
									s.Radius(3),
									s.Shrink(0),
								)
							}
							ui.Text(msg).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(statusCol))
						})
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Shrink(0)).Children(func() {
							if res.Status == updater.StatusUpdateAvailable {
								if res.Env.Method == updater.InstallFlatpak {
									ui.Text(app.T("upd.flatpak_managed_hint")).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.TextColor(s.Palette.Accent),
										s.Background(s.Palette.Accent.Alpha(0.12)),
										s.Padding(3, 7),
										s.Radius(4),
									)
								} else if isDL {
									GhostPillButton(app.T("upd.btn_cancel_dl"), app.TP("upd.btn_cancel_dl"), false, func() {
										app.CancelUpdateDownload()
									})
								} else if readyDL != nil && readyDL.Asset.Name == selCand.Asset.Name {
									ui.PrimaryButton(app.T("upd.btn_restart_now")).
										Style(s.Height(24), s.Padding(0, 10), s.FontSize(11)).
										OnClick(func() {
											upd.ApplyError.Set("")
											upd.RestartModalOpen.Set(true)
										})
								} else {
									dlBtnLbl := app.T("upd.btn_download")
									if !choiceOK && len(res.Candidates) > 1 {
										dlBtnLbl = app.T("upd.btn_choose_download")
									} else if res.IsChannelRollback {
										dlBtnLbl = app.T("upd.btn_switch_to_stable")
									} else if res.Prerelease {
										dlBtnLbl = app.T("upd.btn_install_prerelease")
									}
									ui.PrimaryButton(dlBtnLbl).
										Style(s.Height(24), s.Padding(0, 10), s.FontSize(11)).
										OnClick(func() {
											app.TriggerInAppUpdateDownload()
										})
								}
							}
							targetPage := res.HTMLURL
							if targetPage == "" {
								targetPage = updater.DefaultReleasesURL
							}
							GhostPillButton(app.T("upd.btn_open_releases"), targetPage, false, func() {
								app.OpenExternalURL(targetPage)
							})
						})
					})

					// Row 1b: Proactive Pre-release availability callout when on Stable channel and a newer Beta exists
					if res.Channel == updater.ChannelStable && res.AltPrereleaseVersion != "" && !isDL {
						ui.Row().Style(
							s.Justify(s.SpaceBetween),
							s.Align(s.Center),
							s.Gap(8),
							s.Wrap(true),
							s.Width(s.Fill),
							s.Padding(5, 8),
							s.Radius(4),
							s.Background(s.Palette.Warning.Alpha(0.10)),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Warning.Alpha(0.30)),
						).Children(func() {
							ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1)).Children(func() {
								ui.Text(app.T("upd.badge_prerelease")).Style(
									s.Font("monospace"),
									s.FontSize(9),
									s.FontWeight(s.Bold),
									s.TextColor(s.Palette.Warning),
									s.Background(s.Palette.Warning.Alpha(0.18)),
									s.Padding(1, 5),
									s.Radius(3),
								)
								ui.Text(fmt.Sprintf(app.T("upd.alt_beta_hint_fmt"), res.AltPrereleaseVersion)).
									Style(s.FontSize(10.5), s.TextColor(s.Palette.Text))
							})
							GhostPillButton(app.T("upd.btn_switch_to_beta"), app.TP("upd.channel_prerelease_tip"), false, func() {
								app.SetUpdateChannel(updater.ChannelPrerelease, true)
							})
						})
					}

					// Row 2: Detected Environment Badge + Matched Package Pill + Switch Format Button
					if res.Status == updater.StatusUpdateAvailable && (selCand.Asset.Name != "" || len(res.Candidates) > 0) {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							badgeCol := s.Palette.Accent
							if !choiceOK && len(res.Candidates) > 1 {
								badgeCol = s.Palette.Warning
							}
							ui.Text(localizedEnvBadge(app, res.Env, !choiceOK && len(res.Candidates) > 1)).Style(
								s.FontSize(10),
								s.FontWeight(s.Semibold),
								s.TextColor(badgeCol),
								s.Background(badgeCol.Alpha(0.14)),
								s.Padding(1.5, 6),
								s.Radius(3),
								s.Shrink(0),
							)
							if choiceOK && selCand.Asset.Name != "" {
								pkgSummary := selCand.Asset.Name
								if selCand.Asset.Size > 0 {
									pkgSummary += " (" + formatUpdaterBytes(selCand.Asset.Size) + ")"
								}
								ui.Text(pkgSummary).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(s.Palette.Text),
									s.SingleLine(true),
									s.Grow(1),
									s.MinWidth(100),
								)
							} else if len(res.Candidates) > 1 {
								ui.Text(fmt.Sprintf("%s/%s · %d", res.Env.GOOS, res.Env.GOARCH, len(res.Candidates))).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(s.Palette.TextMuted),
								)
							}
							if len(res.Candidates) > 1 && !isDL {
								GhostPillButton(app.T("upd.btn_switch_pkg"), app.TP("upd.picker_title"), false, func() {
									upd.PackagePickerOpen.Set(true)
								})
							}
						})
					}

					// Row 3: Live In-App Download Progress Bar / Ready Banner / Error
					if isDL {
						ui.Column().Style(s.Gap(4), s.Width(s.Fill), s.Padding(4, 0, 2, 0)).Children(func() {
							progText := app.T("upd.dl_verifying")
							if !dlProg.Verifying {
								totDisp := formatUpdaterBytes(dlProg.Total)
								if dlProg.Total <= 0 {
									totDisp = "?"
								}
								progText = fmt.Sprintf(app.T("upd.dl_progress_fmt"), formatUpdaterBytes(dlProg.Downloaded), totDisp, dlProg.Percent)
								if dlProg.BytesPerSec > 0 {
									progText += " · " + formatUpdaterBytes(dlProg.BytesPerSec) + "/s"
								}
							}
							ui.Text(progText).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent))
							pct := float32(dlProg.Percent)
							if pct < 2 {
								pct = 2
							}
							if pct > 100 {
								pct = 100
							}
							ui.Box().Style(
								s.Width(s.Fill),
								s.Height(5),
								s.Radius(2.5),
								s.Background(s.Palette.Background),
							).Children(func() {
								ui.Box().Style(
									s.Width(s.Percent(pct)),
									s.Height(5),
									s.Radius(2.5),
									s.Background(s.Palette.Accent),
								)
							})
						})
					} else if dlErr != "" {
						ui.Text(dlErr).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
					} else if readyDL != nil && readyDL.Asset.Name == selCand.Asset.Name {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.Text("● " + app.T("upd.dl_ready_badge")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Success))
							if readyDL.SHA256Verified {
								ui.Text("✓ " + app.T("upd.sha256_verified")).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.TextColor(s.Palette.Success),
									s.Background(s.Palette.Success.Alpha(0.14)),
									s.Padding(1, 5),
									s.Radius(3),
								)
							}
						})
					}

					// Row 4: Concise, Visual, Bounded Scrollable Changelog View
					if res.Status == updater.StatusUpdateAvailable && (len(res.Changelog.Items) > 0 || res.Changelog.CompareURL != "") {
						renderConciseScrollableChangelog(app, res.Changelog)
					}
				})
			})
		})

		// 2. Author, Repository & Social Links Card (scriptk1d · github.com/scriptk1d/myterm · X)
		ui.Column().Style(
			s.Padding(12, 16),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(8),
			s.Width(s.Fill),
		).Children(func() {
			ui.Text(func() string { return app.T("about.sec_author") }).
				Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))

			renderAboutKVRow(app.T("about.author_label"), AppAuthor, "", nil, nil)

			renderAboutKVRow(
				app.T("upd.repo_label"),
				"github.com/"+AppGitHubRepoSlug,
				AppGitHubRepoURL,
				func() { app.OpenExternalURL(AppGitHubRepoURL) },
				func() {
					app.CopyTextToClipboard(AppGitHubRepoURL)
					app.StatusBanner.Set(app.TP("webshare.copied") + ": " + AppGitHubRepoURL)
				},
			)

			renderAboutKVRow(
				"GitHub",
				"github.com/"+AppGitHubHandle,
				AppGitHubURL,
				func() { app.OpenExternalURL(AppGitHubURL) },
				func() {
					app.CopyTextToClipboard(AppGitHubURL)
					app.StatusBanner.Set(app.TP("webshare.copied") + ": " + AppGitHubURL)
				},
			)

			renderAboutKVRow(
				"X (Twitter)",
				"@"+AppXHandle+"  (x.com/"+AppXHandle+")",
				AppXURL,
				func() { app.OpenExternalURL(AppXURL) },
				func() {
					app.CopyTextToClipboard(AppXURL)
					app.StatusBanner.Set(app.TP("webshare.copied") + ": " + AppXURL)
				},
			)
		})

		// 3. Copyright & Open-Source License Notice Card
		ui.Column().Style(
			s.Padding(12, 16),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(5),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("about.sec_copyright") }).
					Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
				ui.Text(AppLicenseName).Style(
					s.Font("monospace"),
					s.FontSize(10.5),
					s.TextColor(s.Palette.Success),
				)
			})
			ui.Text(AppCopyright).
				Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			ui.Text(func() string { return app.T("about.license_notice") }).
				Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
		})
	})
}

func renderConciseScrollableChangelog(app *AppState, cl updater.ParsedChangelog) {
	ui.Column().Style(
		s.Gap(5),
		s.Width(s.Fill),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("upd.changelog_title")).
				Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
			if cl.CompareURL != "" {
				ui.ButtonBase().
					Label(app.T("upd.full_changelog")).
					Tooltip(cl.CompareURL).
					OnClick(func() {
						app.OpenExternalURL(cl.CompareURL)
					}).
					Style(
						s.Padding(1, 4),
						s.Radius(3),
						s.TextColor(s.Palette.Accent),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Text(app.T("upd.full_changelog")).Style(s.FontSize(10), s.FontWeight(s.Medium))
					})
			}
		})

		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(7, 4, 7, 9),
			s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.ScrollView().Style(
				s.Width(s.Fill),
				s.MaxHeight(152),
				s.PaddingRight(8),
			).Children(func() {
				ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
					if len(cl.Items) == 0 {
						ui.Text(app.T("upd.changelog_see_diff")).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
						return
					}
					lastSec := ""
					for _, item := range cl.Items {
						if item.Section != "" && item.Section != lastSec {
							lastSec = item.Section
							ui.Text(item.Section).Style(
								s.FontSize(10),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.Padding(2, 0, 0, 0),
							)
						}
						ui.Row().Style(s.Gap(6), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							ui.Text("•").Style(
								s.FontSize(11),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.Shrink(0),
							)
							ui.Column().Style(s.Gap(1), s.Grow(1), s.MinWidth(0)).Children(func() {
								if item.Title != "" && item.Summary != "" {
									ui.Text(item.Title).Style(
										s.FontSize(10.5),
										s.FontWeight(s.Semibold),
										s.TextColor(s.Palette.Text),
										s.Width(s.Fill),
									)
									ui.Text(item.Summary).Style(
										s.FontSize(10.5),
										s.TextColor(s.Palette.TextMuted),
										s.Width(s.Fill),
									)
								} else if item.Title != "" {
									ui.Text(item.Title).Style(
										s.FontSize(10.5),
										s.TextColor(s.Palette.Text),
										s.Width(s.Fill),
									)
								} else {
									ui.Text(item.Summary).Style(
										s.FontSize(10.5),
										s.TextColor(s.Palette.Text),
										s.Width(s.Fill),
									)
								}
							})
						})
					}
				})
			})
		})
	})
}

func renderAboutKVRow(label, displayValue, openLabelTip string, onOpen func(), onCopy func()) {
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(96), s.Shrink(0))
		ui.Text(displayValue).Style(
			s.Font("monospace"),
			s.FontSize(11.5),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.Text),
			s.SingleLine(true),
			s.Grow(1),
			s.MinWidth(0),
		)
		if onOpen != nil {
			ui.Row().Style(s.Gap(4), s.Shrink(0)).Children(func() {
				GhostIconButton(IconArrowRight, openLabelTip, true, onOpen)
				if onCopy != nil {
					GhostIconButton(IconClone, "Copy "+openLabelTip, false, onCopy)
				}
			})
		}
	})
}

// RenderAboutDialog mounts the standalone About & Copyright modal dialog.
func RenderAboutDialog(app *AppState) {
	if app == nil || app.AboutDialogOpen == nil {
		return
	}
	ui.DialogBase(app.AboutDialogOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "about.dialog_title", 580, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.40)}))

		ui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconShield, "about.dialog_title", "", nil, func() {
				app.AboutDialogOpen.Set(false)
			})

			ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					RenderAboutInfoContent(app)
				})
			})

			ui.Divider()

			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				SecondaryButton(func() string { return app.T("about.copy_info") }, func() {
					rep := FormatVersionAndCopyrightReport()
					app.CopyTextToClipboard(rep)
					app.StatusBanner.Set(app.TP("about.copied_info"))
				})
				SecondaryButton(func() string { return app.T("conn.close") }, func() {
					app.AboutDialogOpen.Set(false)
				})
			})
			RenderStudioResizeCornerGrip(app, "about.dialog_title", 580, 0)
		})
	})
}

// RenderUpdaterModals mounts:
//  1. The OS+Arch-matched Package Variant Picker modal (when runtime install method is ambiguous or user clicks Switch Package).
//  2. The Post-Download "Install & Restart Now" modal (with optional sudo password box for Linux RPM/DEB upgrades).
func RenderUpdaterModals(app *AppState) {
	if app == nil {
		return
	}
	upd := app.UpdaterState()

	// 1. OS+Arch-Matched Package Variant Picker Modal
	ui.DialogBase(upd.PackagePickerOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "upd.picker_title", 510, 0)
		panel.Style(
			s.Padding(16, 18),
			s.Radius(8),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.45)}),
		)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			res := upd.Result.Get()
			curSel := upd.SelectedCand.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("upd.picker_title")).
						Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
					GhostIconButton(IconClose, app.TP("conn.close"), false, func() {
						upd.PackagePickerOpen.Set(false)
					})
				})

				subText := app.T("upd.picker_arch_unknown")
				if strings.TrimSpace(res.Env.GOOS) != "" && strings.TrimSpace(res.Env.GOARCH) != "" {
					subText = fmt.Sprintf(app.T("upd.picker_sub_fmt"), res.Env.GOOS, res.Env.GOARCH)
				}
				ui.Text(subText).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

				ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(320), s.PaddingRight(6)).Children(func() {
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						if len(res.Candidates) == 0 {
							RenderEmptyState(IconDownload, app.T("upd.picker_empty_title"), app.T("upd.picker_empty_hint"), nil)
						}
						for _, cand := range res.Candidates {
							candSnap := cand
							fmtTitle, fmtDesc := localizedPackageFormatMeta(app, candSnap.Format)
							isSel := curSel.Asset.Name == candSnap.Asset.Name
							bdr := s.Palette.Border
							bg := s.Palette.Background
							if isSel || candSnap.Recommended {
								bdr = s.Palette.Accent
							}
							if isSel {
								bg = s.Palette.Accent.Alpha(0.10)
							}

							ui.ButtonBase().
								Label("Select Update Package " + candSnap.Asset.Name).
								OnClick(func() {
									app.StartUpdateCandidateDownload(candSnap)
								}).
								Style(
									s.Width(s.Fill),
									s.Padding(9, 11),
									s.Radius(5),
									s.Background(bg),
									s.BorderWidth(1),
									s.BorderColor(bdr),
									s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
										ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
											ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
												ui.Text(fmtTitle).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
												if candSnap.Recommended {
													ui.Text(app.T("upd.recommended_tag")).Style(
														s.FontSize(9.5),
														s.FontWeight(s.Bold),
														s.TextColor(s.Palette.Accent),
														s.Background(s.Palette.Accent.Alpha(0.16)),
														s.Padding(1, 5),
														s.Radius(3),
														s.Shrink(0),
													)
												}
											})
											if candSnap.Asset.Size > 0 {
												ui.Text(formatUpdaterBytes(candSnap.Asset.Size)).
													Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
											}
										})
										if fmtDesc != "" {
											ui.Text(fmtDesc).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
										}
										ui.Text(candSnap.Asset.Name).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true))
									})
								})
						}
					})
				})

				ui.Row().Style(s.Justify(s.End), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
					SecondaryButton(app.T("conn.cancel"), func() {
						upd.PackagePickerOpen.Set(false)
					})
				})
			})
		})
	})

	// 2. Post-Download "Install & Restart Now" Modal
	ui.DialogBase(upd.RestartModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "upd.restart_modal_title", 530, 0)
		panel.Style(
			s.Padding(16, 18),
			s.Radius(8),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1.5),
			s.BorderColor(s.Palette.Accent),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.45)}),
		)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			dl := upd.Downloaded.Get()
			if dl == nil {
				return
			}
			applying := upd.Applying.Get()
			applyErr := upd.ApplyError.Get()
			curTargetDir := upd.TargetInstallDir.Get()
			origDir := updater.ResolveEffectiveInstallDir(*dl, updater.ApplyOptions{})
			isWindowsDirConfigurable := dl.Env.GOOS == "windows" ||
				dl.Format == updater.FormatWinSetup ||
				dl.Format == updater.FormatWinMSI ||
				dl.Format == updater.FormatPortableZip
			hasSetupWizard := dl.Format == updater.FormatWinSetup || dl.Format == updater.FormatWinMSI

			actionDesc := app.T("upd.restart_installer_desc")
			targetPathNote := ""
			switch dl.Format {
			case updater.FormatRPM:
				actionDesc = app.T("upd.restart_rpm_desc")
			case updater.FormatDEB:
				actionDesc = app.T("upd.restart_deb_desc")
			case updater.FormatPortableTar, updater.FormatStandaloneTar, updater.FormatPortableZip, updater.FormatAppImage:
				actionDesc = app.T("upd.restart_portable_desc")
				if !isWindowsDirConfigurable {
					targetPathNote = dl.Env.TargetDir
					if dl.Format == updater.FormatAppImage && dl.Env.AppImagePath != "" {
						targetPathNote = dl.Env.AppImagePath
					}
				}
			}

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("upd.restart_modal_title")).
						Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
					if !applying {
						GhostIconButton(IconClose, app.TP("conn.close"), false, func() {
							upd.RestartModalOpen.Set(false)
						})
					}
				})

				// Package & SHA-256 summary card
				ui.Column().Style(
					s.Padding(8, 10),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(4),
					s.Width(s.Fill),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text("v" + dl.Version + " · " + dl.Asset.Name).
							Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						if dl.SHA256Verified {
							ui.Text("[OK] " + app.T("upd.sha256_verified")).Style(
								s.Font("monospace"),
								s.FontSize(9.5),
								s.TextColor(s.Palette.Success),
								s.Background(s.Palette.Success.Alpha(0.14)),
								s.Padding(1, 5),
								s.Radius(3),
							)
						}
					})
					if dl.SHA256Hex != "" {
						ui.Text("SHA-256: " + dl.SHA256Hex).
							Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})

				ui.Text(actionDesc).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
				if targetPathNote != "" {
					ui.Text(targetPathNote).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.TextColor(s.Palette.Text),
						s.Padding(5, 8),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Width(s.Fill),
					)
				}

				// Windows Installation Directory Selector: defaults strictly to the user's original folder (`origDir`),
				// while allowing direct path editing, graphical Browse..., or launching the interactive Setup Wizard.
				if isWindowsDirConfigurable {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("upd.win_dir_label")).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							if origDir != "" && strings.TrimSpace(curTargetDir) != origDir {
								GhostPillButton(app.T("upd.btn_orig_dir"), origDir, !applying, func() {
									if !applying {
										upd.TargetInstallDir.Set(origDir)
									}
								})
							}
						})
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(upd.TargetInstallDir).
								Placeholder(app.TF("upd.win_dir_ph")).
								Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0))
							ui.Button(app.T("upd.btn_browse_dir")).OnClick(func() {
								if !applying {
									seedDir := strings.TrimSpace(upd.TargetInstallDir.Peek())
									if seedDir == "" {
										seedDir = origDir
									}
									app.OpenVisualFilePicker(PickerOpenDir, app.TP("upd.win_dir_label"), seedDir, nil, func(chosen string) {
										if strings.TrimSpace(chosen) != "" {
											upd.TargetInstallDir.Set(chosen)
										}
									})
								}
							})
						})
						ui.Text(app.T("upd.win_dir_hint")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
					})
				}

				// Inline Sudo Password Input (with right-side open/closed eye toggle) when installing .rpm/.deb on Linux as non-root
				if updater.RequiresLinuxRootInstall(*dl) && upd.PrivilegedRunnerOverride == nil || (dl.Format == updater.FormatRPM || dl.Format == updater.FormatDEB) {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("upd.sudo_pw_label")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						PasswordInputWithEye(app, upd.SudoPassword, PasswordInputOptions{
							Placeholder: app.TP("upd.sudo_pw_ph"),
							OnSubmit: func() {
								if !upd.Applying.Peek() {
									app.ExecuteInstallAndRestartUpdate()
								}
							},
							OuterStyle: []s.Attr{s.Width(s.Fill)},
						})
					})
				}

				if applyErr != "" {
					ui.Text(applyErr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
				}

				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
					GhostPillButton(app.T("upd.btn_reveal_file"), dl.LocalPath, !applying, func() {
						if !applying {
							go func(dir string) {
								_ = sysfallback.OpenHostURLOrFile(dir)
							}(filepath.Dir(dl.LocalPath))
						}
					})
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
						if !applying {
							ui.Button(app.T("upd.btn_later")).OnClick(func() {
								upd.RestartModalOpen.Set(false)
							})
						}
						if hasSetupWizard && !applying {
							ui.Button(app.T("upd.btn_open_wizard")).OnClick(func() {
								if !upd.Applying.Peek() {
									app.ExecuteInstallAndRestartUpdateWithMode(true)
								}
							})
						}
						btnLbl := app.T("upd.btn_restart_now")
						if applying {
							btnLbl = app.T("upd.applying_busy")
						}
						ui.PrimaryButton(btnLbl).OnClick(func() {
							if !applying {
								app.ExecuteInstallAndRestartUpdate()
							}
						})
					})
				})
			})
		})
	})
}
