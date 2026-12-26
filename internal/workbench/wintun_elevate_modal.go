// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wintun_elevate_modal.go
 * @brief Interactive Wintun auto-provisioning modal (Windows) and Linux least-privilege
 *        CAP_NET_ADMIN (setcap via sudo/pkexec + 1-click relaunch) authorization modal.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/sysfallback"
	"myterm/pkg/wireguard"
)

// ElevationProvisionUIState holds reactive state for Wintun provisioning and Linux setcap modals.
type ElevationProvisionUIState struct {
	// Windows Wintun provisioning modal state
	WintunOpen        *ui.Signal[bool]
	WintunBusy        *ui.Signal[bool]
	WintunVersion     *ui.Signal[string]
	WintunURL         *ui.Signal[string]
	WintunSHA256      *ui.Signal[string]
	WintunFromDefault *ui.Signal[bool]
	WintunArch        *ui.Signal[string]
	WintunProgressPct *ui.Signal[int]
	WintunProgressTxt *ui.Signal[string]
	WintunLocalPath   *ui.Signal[string]
	WintunError       *ui.Signal[string]
	WintunInstalledAt *ui.Signal[string]

	// Linux TUN least-privilege setcap modal state
	LinuxTunOpen        *ui.Signal[bool]
	LinuxTunBusy        *ui.Signal[bool]
	LinuxTunExePath     *ui.Signal[string]
	LinuxTunCmdPreview  *ui.Signal[string]
	LinuxTunPassword    *ui.Signal[string]
	LinuxTunError       *ui.Signal[string]
	LinuxTunGranted     *ui.Signal[bool]
	LinuxTunUnsupported *ui.Signal[string]

	mu           sync.Mutex
	onRetry      func()
	capSpec      string
	release      wireguard.WintunReleaseInfo
	relaunch     func(exePath string) error
	grantFn      func(ctx context.Context, exePath, pw string, usePkexec bool) (string, error)
	wintunBusy   atomic.Bool
	linuxBusy    atomic.Bool
	wintunCancel context.CancelFunc
	linuxCancel  context.CancelFunc
}

var (
	elevUIMapMu sync.Mutex
	elevUIMap   = map[*AppState]*ElevationProvisionUIState{}
)

// ElevationUIState returns (and lazily initializes) the ElevationProvisionUIState for app.
func ElevationUIState(app *AppState) *ElevationProvisionUIState {
	elevUIMapMu.Lock()
	defer elevUIMapMu.Unlock()
	if st, ok := elevUIMap[app]; ok {
		return st
	}
	def := wireguard.DefaultWintunRelease()
	archLabel := runtime.GOARCH
	if mapped, err := wireguard.WintunArchForGOARCH(runtime.GOARCH); err == nil {
		archLabel = mapped
	}
	exePath, _ := wireguard.ResolveCurrentExecutablePath()
	unsupported, unsupReason := wireguard.DetectSetcapFilesystemUnsupported(exePath)
	if !unsupported {
		unsupReason = ""
	}
	st := &ElevationProvisionUIState{
		WintunOpen:          ui.NewSignal(false),
		WintunBusy:          ui.NewSignal(false),
		WintunVersion:       ui.NewSignal(def.Version),
		WintunURL:           ui.NewSignal(def.ZipURL),
		WintunSHA256:        ui.NewSignal(def.SHA256),
		WintunFromDefault:   ui.NewSignal(true),
		WintunArch:          ui.NewSignal(archLabel),
		WintunProgressPct:   ui.NewSignal(0),
		WintunProgressTxt:   ui.NewSignal(""),
		WintunLocalPath:     ui.NewSignal(""),
		WintunError:         ui.NewSignal(""),
		WintunInstalledAt:   ui.NewSignal(""),
		LinuxTunOpen:        ui.NewSignal(false),
		LinuxTunBusy:        ui.NewSignal(false),
		LinuxTunExePath:     ui.NewSignal(exePath),
		LinuxTunCmdPreview:  ui.NewSignal(wireguard.BuildLinuxSetcapPreview(exePath)),
		LinuxTunPassword:    ui.NewSignal(""),
		LinuxTunError:       ui.NewSignal(""),
		LinuxTunGranted:     ui.NewSignal(false),
		LinuxTunUnsupported: ui.NewSignal(unsupReason),
		release:             def,
	}
	elevUIMap[app] = st
	return st
}

// HandleWireGuardTUNFallback proactively opens the appropriate least-privilege authorization
// or Wintun driver provisioning modal when a WireGuard Client or Server OS TUN start falls back.
func HandleWireGuardTUNFallback(app *AppState, reason, detail, profileLabel string, onRetry func()) {
	if app == nil || reason == "" {
		return
	}
	switch reason {
	case wireguard.FallbackReasonWintunMissing:
		OpenWintunProvisionModal(app, detail, onRetry)
	case wireguard.FallbackReasonPrivilege:
		if runtime.GOOS == "windows" {
			op := fmt.Sprintf(app.TP("lintun.win_uac_op_fmt"), profileLabel)
			app.RequestWindowsUACElevationModal(nil, op, "Start-Process -FilePath '"+exePathForUAC()+"' -Verb RunAs", detail, func(_ string) {
				if onRetry != nil {
					onRetry()
				}
			})
			return
		}
		OpenLinuxTunAuthModal(app, detail, onRetry)
	}
}

func exePathForUAC() string {
	exe, err := os.Executable()
	if err != nil {
		return "myterm.exe"
	}
	return strings.ReplaceAll(exe, "'", "''")
}

// DismissAndScrubElevationModals cancels any in-flight elevation/download tasks, wipes LinuxTunPassword,
// and closes both elevation modals when locking or shutting down the workspace.
func DismissAndScrubElevationModals(app *AppState) {
	if app == nil {
		return
	}
	elevUIMapMu.Lock()
	st, ok := elevUIMap[app]
	elevUIMapMu.Unlock()
	if !ok || st == nil {
		return
	}
	st.mu.Lock()
	wCancel := st.wintunCancel
	st.wintunCancel = nil
	lCancel := st.linuxCancel
	st.linuxCancel = nil
	st.mu.Unlock()
	if wCancel != nil {
		wCancel()
	}
	if lCancel != nil {
		lCancel()
	}
	st.LinuxTunPassword.Set("")
	st.LinuxTunOpen.Set(false)
	st.WintunOpen.Set(false)
}

// OpenWintunProvisionModal displays the Wintun provisioning dialog and asynchronously refreshes
// the latest version metadata from https://www.wintun.net/.
func OpenWintunProvisionModal(app *AppState, errDetail string, onRetry func()) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	if st.wintunBusy.Load() {
		st.WintunOpen.Set(true)
		return
	}
	st.mu.Lock()
	st.onRetry = onRetry
	if st.wintunCancel != nil {
		st.wintunCancel()
	}
	discCtx, discCancel := context.WithTimeout(context.Background(), 8*time.Second)
	st.wintunCancel = discCancel
	st.mu.Unlock()

	st.WintunError.Set(strings.TrimSpace(errDetail))
	st.WintunProgressPct.Set(0)
	st.WintunProgressTxt.Set("")
	st.WintunInstalledAt.Set("")
	st.WintunBusy.Set(false)
	st.WintunOpen.Set(true)

	app.SafeGo("wintun-discover-release", func(_ context.Context) {
		defer discCancel()
		rel := wireguard.DiscoverLatestWintunRelease(discCtx, nil)
		if discCtx.Err() != nil {
			return
		}
		app.PostUI(func() {
			st.mu.Lock()
			st.release = rel
			st.mu.Unlock()
			st.WintunVersion.Set(rel.Version)
			st.WintunURL.Set(rel.ZipURL)
			st.WintunSHA256.Set(rel.SHA256)
			st.WintunFromDefault.Set(rel.FromFallback)
		})
	})
}

// StartWintunAutoDownload downloads, SHA-256 verifies, extracts, and installs wintun.dll.
func StartWintunAutoDownload(app *AppState) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	if !st.wintunBusy.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	rel := st.release
	onRetry := st.onRetry
	if st.wintunCancel != nil {
		st.wintunCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	st.wintunCancel = cancel
	st.mu.Unlock()

	st.WintunBusy.Set(true)
	st.WintunError.Set("")
	st.WintunProgressPct.Set(0)

	app.SafeGo("wintun-auto-download", func(_ context.Context) {
		defer func() {
			cancel()
			st.wintunBusy.Store(false)
		}()
		exePath, _ := wireguard.ResolveCurrentExecutablePath()
		destDir := ""
		if exePath != "" {
			destDir = filepath.Dir(exePath)
		}
		installedPath, needsUAC, err := wireguard.DownloadAndInstallWintun(
			ctx,
			nil,
			rel,
			runtime.GOARCH,
			destDir,
			func(written, total int64) {
				pct := 0
				if total > 0 {
					pct = int((written * 100) / total)
					if pct > 100 {
						pct = 100
					}
				}
				app.PostUI(func() {
					st.WintunProgressPct.Set(pct)
					st.WintunProgressTxt.Set(fmt.Sprintf(app.TP("wintun.dl_progress_fmt"), pct, formatHumanBytes(written), formatHumanBytes(total)))
				})
			},
		)
		if err != nil {
			app.PostUI(func() {
				st.WintunBusy.Set(false)
				if ctx.Err() == nil {
					st.WintunError.Set(err.Error())
				}
			})
			return
		}
		if needsUAC {
			app.PostUI(func() {
				st.WintunProgressTxt.Set(app.TP("wintun.uac_needed_notice"))
			})
			if uacErr := wireguard.RunElevatedInstallWintun(installedPath); uacErr != nil {
				app.PostUI(func() {
					st.WintunBusy.Set(false)
					st.WintunError.Set(uacErr.Error())
				})
				return
			}
			if destDir != "" {
				installedPath = filepath.Join(destDir, "wintun.dll")
			}
		}
		app.PostUI(func() {
			st.WintunBusy.Set(false)
			st.WintunProgressPct.Set(100)
			st.WintunInstalledAt.Set(installedPath)
			app.StatusBanner.Set(fmt.Sprintf(app.TP("wintun.install_ok_fmt"), installedPath))
			st.WintunOpen.Set(false)
			if onRetry != nil {
				onRetry()
			}
		})
	})
}

// InstallWintunFromLocalPath installs a user-provided local wintun.dll or wintun-*.zip file.
func InstallWintunFromLocalPath(app *AppState, localPath string) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	localPath = strings.TrimSpace(localPath)
	if localPath == "" {
		st.WintunError.Set("missing local file path")
		return
	}
	if !st.wintunBusy.CompareAndSwap(false, true) {
		return
	}
	st.mu.Lock()
	onRetry := st.onRetry
	st.mu.Unlock()

	st.WintunBusy.Set(true)
	st.WintunError.Set("")
	app.SafeGo("wintun-local-install", func(_ context.Context) {
		defer st.wintunBusy.Store(false)
		exePath, _ := wireguard.ResolveCurrentExecutablePath()
		destDir := ""
		if exePath != "" {
			destDir = filepath.Dir(exePath)
		}
		installedPath, needsUAC, err := wireguard.InstallLocalWintunFile(localPath, runtime.GOARCH, destDir)
		if err != nil {
			app.PostUI(func() {
				st.WintunBusy.Set(false)
				st.WintunError.Set(err.Error())
			})
			return
		}
		if needsUAC {
			app.PostUI(func() {
				st.WintunProgressTxt.Set(app.TP("wintun.uac_needed_notice"))
			})
			if uacErr := wireguard.RunElevatedInstallWintun(installedPath); uacErr != nil {
				app.PostUI(func() {
					st.WintunBusy.Set(false)
					st.WintunError.Set(uacErr.Error())
				})
				return
			}
			if destDir != "" {
				installedPath = filepath.Join(destDir, "wintun.dll")
			}
		}
		app.PostUI(func() {
			st.WintunBusy.Set(false)
			st.WintunInstalledAt.Set(installedPath)
			app.StatusBanner.Set(fmt.Sprintf(app.TP("wintun.install_ok_fmt"), installedPath))
			st.WintunOpen.Set(false)
			if onRetry != nil {
				onRetry()
			}
		})
	})
}

// OpenLinuxTunAuthModal opens the Linux least-privilege CAP_NET_ADMIN authorization dialog.
func OpenLinuxTunAuthModal(app *AppState, errDetail string, onRetry func()) {
	OpenLinuxCapabilityAuthModal(app, "cap_net_admin+ep", errDetail, onRetry)
}

// OpenLinuxCapabilityAuthModal opens the Linux least-privilege setcap authorization dialog for capSpec.
func OpenLinuxCapabilityAuthModal(app *AppState, capSpec, errDetail string, onRetry func()) {
	if app == nil {
		return
	}
	if strings.TrimSpace(capSpec) == "" {
		capSpec = "cap_net_admin+ep"
	}
	st := ElevationUIState(app)
	if st.linuxBusy.Load() {
		st.LinuxTunOpen.Set(true)
		return
	}
	exePath, _ := wireguard.ResolveCurrentExecutablePath()
	unsupported, unsupReason := wireguard.DetectSetcapFilesystemUnsupported(exePath)
	if !unsupported {
		unsupReason = ""
	}
	st.mu.Lock()
	st.onRetry = onRetry
	st.capSpec = capSpec
	st.mu.Unlock()

	st.LinuxTunExePath.Set(exePath)
	st.LinuxTunCmdPreview.Set(wireguard.BuildLinuxSetcapSpecPreview(exePath, capSpec))
	st.LinuxTunUnsupported.Set(unsupReason)
	st.LinuxTunError.Set(strings.TrimSpace(errDetail))
	st.LinuxTunPassword.Set("")
	st.LinuxTunGranted.Set(false)
	st.LinuxTunBusy.Set(false)
	st.LinuxTunOpen.Set(true)
}

// SubmitLinuxTunAuthorization runs `setcap <capSpec> <exePath>` via sudo -S or pkexec.
func SubmitLinuxTunAuthorization(app *AppState, usePkexec bool) bool {
	if app == nil {
		return false
	}
	st := ElevationUIState(app)
	pw := st.LinuxTunPassword.Peek()
	if !usePkexec && pw == "" {
		st.LinuxTunError.Set(app.TP("lintun.err_empty_pw"))
		return false
	}
	if !st.linuxBusy.CompareAndSwap(false, true) {
		return false
	}
	uiExePath := st.LinuxTunExePath.Peek()
	st.mu.Lock()
	customGrantFn := st.grantFn
	capSpec := st.capSpec
	if st.linuxCancel != nil {
		st.linuxCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	st.linuxCancel = cancel
	st.mu.Unlock()

	// Re-resolve live executable path right before executing setcap to eliminate UI signal TOCTOU (#29.11).
	exePath := uiExePath
	if customGrantFn == nil {
		if liveExe, err := wireguard.ResolveCurrentExecutablePath(); err == nil && liveExe != "" {
			exePath = liveExe
		}
	}
	grantFn := customGrantFn
	if grantFn == nil {
		grantFn = func(c context.Context, exe, pwd string, pk bool) (string, error) {
			return wireguard.GrantLinuxCapabilities(c, exe, capSpec, pwd, pk)
		}
	}

	st.LinuxTunBusy.Set(true)
	st.LinuxTunError.Set("")
	st.LinuxTunPassword.Set("")

	app.SafeGo("linux-setcap-auth", func(_ context.Context) {
		defer func() {
			cancel()
			st.linuxBusy.Store(false)
		}()
		out, err := grantFn(ctx, exePath, pw, usePkexec)
		app.PostUI(func() {
			st.LinuxTunBusy.Set(false)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				msg := strings.TrimSpace(out)
				if msg == "" {
					msg = err.Error()
				}
				st.LinuxTunError.Set(msg)
				return
			}
			st.LinuxTunGranted.Set(true)
			st.LinuxTunError.Set("")
			app.StatusBanner.Set(app.TP("lintun.granted_notice"))
		})
	})
	return true
}

// RelaunchForLinuxCapNetAdmin gracefully persists vault state and closes active remote sessions before
// restarting the current executable so kernel execve loads the newly granted file capability.
func RelaunchForLinuxCapNetAdmin(app *AppState) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	st.mu.Lock()
	fn := st.relaunch
	st.mu.Unlock()
	exePath, _ := wireguard.ResolveCurrentExecutablePath()
	if exePath == "" || fn != nil {
		if uiExe := st.LinuxTunExePath.Peek(); uiExe != "" {
			exePath = uiExe
		}
	}
	if fn != nil {
		if err := fn(exePath); err != nil {
			st.LinuxTunError.Set(err.Error())
		}
		return
	}
	app.SaveVault()
	app.ShutdownAllRemoteServicesAndSessions()
	cmd := exec.Command(exePath, os.Args[1:]...)
	sysfallback.HideSubprocessWindow(cmd)
	if err := cmd.Start(); err != nil {
		st.LinuxTunError.Set(err.Error())
		return
	}
	os.Exit(0)
}

func formatHumanBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const kb = 1024
	const mb = 1024 * kb
	if n >= mb {
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	}
	if n >= kb {
		return fmt.Sprintf("%.0f KB", float64(n)/float64(kb))
	}
	return fmt.Sprintf("%d B", n)
}

// RenderWintunProvisionDialog mounts the Windows Wintun auto-provisioning modal dialog.
func RenderWintunProvisionDialog(app *AppState) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	closeFn := func() {
		st.mu.Lock()
		c := st.wintunCancel
		st.wintunCancel = nil
		st.mu.Unlock()
		if c != nil {
			c()
		}
		st.WintunBusy.Set(false)
		st.WintunOpen.Set(false)
	}

	ui.DialogBase(st.WintunOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 540)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ver := st.WintunVersion.Get()
				srcURL := st.WintunURL.Get()
				sha := st.WintunSHA256.Get()
				arch := st.WintunArch.Get()
				busy := st.WintunBusy.Get()
				fromFallback := st.WintunFromDefault.Get()
				progTxt := st.WintunProgressTxt.Get()
				errTxt := st.WintunError.Get()

				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
							ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(app.T("wintun.title")).Style(s.FontSize(14), s.FontWeight(s.Bold))
						})
						GhostIconButton(IconClose, app.TP("about.close"), false, closeFn)
					})
					ui.Text(app.T("wintun.subtitle")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(4),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						verText := ver
						if fromFallback {
							verText = ver + " (" + app.T("wintun.fallback_tag") + ")"
						}
						ui.Text(app.T("wintun.version_lbl")+": "+verText).Style(s.Font("monospace"), s.FontSize(11))
						ui.Text(app.T("wintun.arch_lbl")+": "+arch).Style(s.Font("monospace"), s.FontSize(11))
						ui.Text(app.T("wintun.source_lbl")+": "+srcURL).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent))
						ui.Text(app.T("wintun.sha_lbl")+": "+sha).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
					})

					if progTxt != "" {
						ui.Text(progTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					}
					if errTxt != "" {
						ui.Text(errTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
					}

					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.TextInput(st.WintunLocalPath).Placeholder(app.T("wintun.local_path_ph")).Style(s.Grow(1), s.MinWidth(0))
						SecondaryButtonSM(app.T("ui.browse_btn"), func() {
							app.OpenVisualFilePicker(PickerOpenFile, app.TP("wintun.title"), st.WintunLocalPath.Peek(), []string{".dll", ".zip"}, func(chosen string) {
								st.WintunLocalPath.Set(chosen)
							})
						})
						SecondaryButtonSM(app.T("wintun.btn_apply_local"), func() {
							InstallWintunFromLocalPath(app, st.WintunLocalPath.Peek())
						})
					})

					ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						SecondaryButton(app.T("wintun.btn_cancel"), closeFn)
						btnLabel := app.T("wintun.btn_download")
						if busy {
							btnLabel = app.T("wintun.btn_downloading")
						}
						ui.PrimaryButton(btnLabel).OnClick(func() {
							StartWintunAutoDownload(app)
						})
					})
				})
			})
		})
	})
}

// RenderLinuxTunAuthDialog mounts the Linux least-privilege CAP_NET_ADMIN authorization modal.
func RenderLinuxTunAuthDialog(app *AppState) {
	if app == nil {
		return
	}
	st := ElevationUIState(app)
	closeFn := func() {
		st.mu.Lock()
		c := st.linuxCancel
		st.linuxCancel = nil
		st.mu.Unlock()
		if c != nil {
			c()
		}
		st.LinuxTunBusy.Set(false)
		st.LinuxTunPassword.Set("")
		st.LinuxTunOpen.Set(false)
	}

	ui.DialogBase(st.LinuxTunOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 540)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				exePath := st.LinuxTunExePath.Get()
				cmdStr := st.LinuxTunCmdPreview.Get()
				unsup := st.LinuxTunUnsupported.Get()
				granted := st.LinuxTunGranted.Get()
				errTxt := st.LinuxTunError.Get()

				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
							ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(app.T("lintun.title")).Style(s.FontSize(14), s.FontWeight(s.Bold))
						})
						GhostIconButton(IconClose, app.TP("about.close"), false, closeFn)
					})
					ui.Text(app.T("lintun.subtitle")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(4),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("lintun.target_lbl")+": "+exePath).Style(s.Font("monospace"), s.FontSize(11))
						ui.Text("$ "+cmdStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					})

					if unsup != "" {
						ui.Text(app.T("lintun.appimage_warn")).Style(s.FontSize(11), s.TextColor(s.Palette.Warning))
					}
					if granted {
						ui.Text(app.T("lintun.granted_notice")).Style(s.FontSize(11.5), s.TextColor(s.Palette.Success))
					}
					if errTxt != "" {
						ui.Text(errTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
					}

					if !granted {
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("lintun.pw_lbl")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							PasswordInputWithEye(app, st.LinuxTunPassword, PasswordInputOptions{
								Placeholder: app.T("lintun.pw_ph"),
								OnSubmit:    func() { SubmitLinuxTunAuthorization(app, false) },
								OuterStyle:  []s.Attr{s.Width(s.Fill)},
							})
						})
					}

					ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						SecondaryButton(app.T("lintun.btn_cancel"), closeFn)
						if granted {
							ui.PrimaryButton(app.T("lintun.btn_relaunch")).OnClick(func() {
								RelaunchForLinuxCapNetAdmin(app)
							})
						} else {
							SecondaryButton(app.T("lintun.btn_pkexec"), func() {
								SubmitLinuxTunAuthorization(app, true)
							})
							ui.PrimaryButton(app.T("lintun.btn_sudo")).OnClick(func() {
								SubmitLinuxTunAuthorization(app, false)
							})
						}
					})
				})
			})
		})
	})
}

// PromptPrivilegeElevationIfDenied checks if err is an OS privilege / Access Denied error (e.g. binding
// ports < 1024 or creating privileged interfaces) and proactively opens a least-privilege authorization dialog
// (Windows UAC or Linux setcap with minimal capability spec such as cap_net_bind_service+ep).
func (a *AppState) PromptPrivilegeElevationIfDenied(err error, serviceName, linuxCapSpec string, onRetry func()) bool {
	if a == nil || err == nil || !wireguard.IsTUNPrivilegeError(err) {
		return false
	}
	if strings.TrimSpace(linuxCapSpec) == "" {
		linuxCapSpec = "cap_net_bind_service+ep"
	}
	a.PostUI(func() {
		if runtime.GOOS == "windows" {
			op := fmt.Sprintf(a.TP("lintun.win_uac_op_fmt"), serviceName)
			a.RequestWindowsUACElevationModal(nil, op, "Start-Process -FilePath '"+exePathForUAC()+"' -Verb RunAs", err.Error(), func(_ string) {
				if onRetry != nil {
					onRetry()
				}
			})
			return
		}
		if runtime.GOOS == "linux" {
			OpenLinuxCapabilityAuthModal(a, linuxCapSpec, err.Error(), onRetry)
		}
	})
	return true
}
