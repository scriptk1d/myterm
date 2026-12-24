/**
 * @file about_view.go
 * @brief Application version, author (`scriptk1d`), GitHub repository (`scriptk1d/myterm`) & X links,
 *        non-blocking online GitHub Release update checker, copyright & MIT NO Anthropic license metadata,
 *        standalone maximizable About modal dialog, and Settings About tab.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/sysfallback"
	"myterm/pkg/updater"
)

// Build-time overridable version (`-ldflags "-X myterm/internal/workbench.AppVersion=2.3.0"`).
var AppVersion = "2.3.0"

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
	AppLicenseName    = "MIT NO Anthropic & MITNC-1.1"
)

// UpdaterUIState holds per-AppState reactive signals for online GitHub Release checks.
type UpdaterUIState struct {
	Checking *ui.Signal[bool]
	Result   *ui.Signal[updater.Result]
	inFlight atomic.Bool
}

var appUpdaterMap sync.Map // map[*AppState]*UpdaterUIState

// UpdaterState returns the reactive online update-check state bound to AppState.
func (a *AppState) UpdaterState() *UpdaterUIState {
	if a == nil {
		return &UpdaterUIState{
			Checking: ui.NewSignal(false),
			Result:   ui.NewSignalFunc(updater.Result{Status: updater.StatusIdle}, nil),
		}
	}
	if v, ok := appUpdaterMap.Load(a); ok {
		return v.(*UpdaterUIState)
	}
	st := &UpdaterUIState{
		Checking: ui.NewSignal(false),
		Result:   ui.NewSignalFunc(updater.Result{Status: updater.StatusIdle}, nil),
	}
	actual, _ := appUpdaterMap.LoadOrStore(a, st)
	return actual.(*UpdaterUIState)
}

// CheckForUpdatesAsync queries https://github.com/scriptk1d/myterm latest release on a background goroutine
// with an 8-second timeout, updating reactive UI signals exclusively via PostUI.
func (a *AppState) CheckForUpdatesAsync(openAbout bool) {
	if a == nil {
		return
	}
	if openAbout {
		a.OpenAboutDialog()
	}
	u := a.UpdaterState()
	if !u.inFlight.CompareAndSwap(false, true) {
		return
	}
	u.Checking.Set(true)
	u.Result.Set(updater.Result{Status: updater.StatusChecking, CurrentVersion: AppVersion})

	go func() {
		defer u.inFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		res := updater.CheckLatest(ctx, AppVersion)
		cancel()

		a.PostUI(func() {
			u.Checking.Set(false)
			u.Result.Set(res)
			switch res.Status {
			case updater.StatusUpdateAvailable:
				a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.available_fmt"), res.LatestVersion, res.CurrentVersion))
			case updater.StatusUpToDate:
				a.StatusBanner.Set("[OK] " + a.TP("upd.up_to_date") + " (v" + AppVersion + ")")
			case updater.StatusNoReleaseYet:
				a.StatusBanner.Set(a.TP("upd.no_release_yet"))
			case updater.StatusError:
				a.StatusBanner.Set(fmt.Sprintf(a.TP("upd.err_fmt"), res.ErrorMessage))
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

// RenderAboutInfoContent renders the author (`scriptk1d`), GitHub/X links, online update checker,
// build architecture, and Copyright / MIT NO Anthropic License cards.
func RenderAboutInfoContent(app *AppState) {
	upd := app.UpdaterState()
	ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
		// 1. Brand Hero Card
		ui.Column().Style(
			s.Padding(14, 16),
			s.Radius(6),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Gap(6),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
				ui.Row().Style(s.Gap(9), s.Align(s.Center)).Children(func() {
					RenderAppBrandLogo(34)
					ui.Column().Style(s.Gap(1)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
							ui.Text(AppName).Style(s.FontSize(17), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							ui.Text("v" + AppVersion).Style(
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

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					busy := upd.Checking.Get()
					lbl := app.T("upd.btn_check")
					if busy {
						lbl = app.T("upd.checking")
					}
					GhostPillButton(lbl, updater.DefaultReleasesURL, !busy, func() {
						app.CheckForUpdatesAsync(false)
					})
				})
			})
			ui.Text(func() string { return app.T("about.tagline") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

			// Live Online Update Status Strip (shown once user runs Check for Updates)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				res := upd.Result.Get()
				if res.Status == "" || res.Status == updater.StatusIdle {
					return
				}
				statusCol := s.Palette.TextMuted
				msg := app.T("upd.checking")
				switch res.Status {
				case updater.StatusUpToDate:
					statusCol = s.Palette.Success
					msg = "[OK] " + app.T("upd.up_to_date") + " (v" + AppVersion + ")"
				case updater.StatusUpdateAvailable:
					statusCol = s.Palette.Accent
					msg = fmt.Sprintf(app.T("upd.available_fmt"), res.LatestVersion, res.CurrentVersion)
					if res.AssetName != "" {
						msg += " · " + res.AssetName
					}
				case updater.StatusNoReleaseYet:
					statusCol = s.Palette.TextMuted
					msg = app.T("upd.no_release_yet") + " (v" + AppVersion + ")"
				case updater.StatusError:
					statusCol = s.Palette.Danger
					msg = fmt.Sprintf(app.T("upd.err_fmt"), res.ErrorMessage)
				}

				ui.Column().Style(
					s.Padding(8, 10),
					s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Gap(5),
					s.Width(s.Fill),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(msg).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(statusCol), s.Grow(1), s.MinWidth(160))
						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
							if res.Status == updater.StatusUpdateAvailable && res.DownloadURL != "" {
								GhostPillButton(app.T("upd.btn_download"), res.DownloadURL, true, func() {
									app.OpenExternalURL(res.DownloadURL)
								})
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
					if res.Status == updater.StatusUpdateAvailable && res.ReleaseNotes != "" {
						ui.Text(res.ReleaseNotes).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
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
				GhostPillButton("->", openLabelTip, true, onOpen)
				if onCopy != nil {
					GhostIconButton(IconClone, "Copy "+openLabelTip, false, onCopy)
				}
			})
		}
	})
}

// RenderAboutDialog mounts the standalone maximizable & resizable About & Copyright modal dialog.
func RenderAboutDialog(app *AppState) {
	if app == nil || app.AboutDialogOpen == nil {
		return
	}
	ui.DialogBase(app.AboutDialogOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(s.RGBA(0, 0, 0, 0.58)),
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
				GhostPillButton(app.T("about.copy_info"), app.TP("about.copy_info"), false, func() {
					rep := FormatVersionAndCopyrightReport()
					app.CopyTextToClipboard(rep)
					app.StatusBanner.Set(app.TP("about.copied_info"))
				})
				ui.PrimaryButton(app.T("conn.close")).OnClick(func() {
					app.AboutDialogOpen.Set(false)
				})
			})
			RenderStudioResizeCornerGrip(app, "about.dialog_title", 580, 0)
		})
	})
}
