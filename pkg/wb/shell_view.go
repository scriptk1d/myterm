// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/ja"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	_ "github.com/egoist/mygo/locales/zh-Hant"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/appicon"
	"myterm/pkg/updater"
	"myterm/pkg/workbench"
)

// sharpWindowGTKCSS overrides GTK 4's default client-side decoration rounding
// (`window.csd { border-radius: 12px }`), enforcing exact 0px square outer corners
// on Wayland and X11 while preserving native resize borders and window shadows.
const sharpWindowGTKCSS = `
window,
window.csd,
window.solid-csd,
window.background,
window.unified,
window > contents,
headerbar {
	border-radius: 0px;
}
`

// Run executes registered CLI daemon/helper hooks first and, if none claim the
// invocation, boots the full production native GPU desktop window configured
// strictly with the modules declared in spec.
func Run(spec AppSpec) error {
	defer workbench.RecoverFatalMainPanic()
	updater.CleanupStaleUpdateArtifacts()

	k, err := NewKernel(spec)
	if err != nil {
		return err
	}

	launchOpts, handled, code, cliErr := k.dispatchCLIWithLaunchOpts(context.Background(), os.Args[1:])
	if cliErr != nil {
		return cliErr
	}
	if handled {
		os.Exit(code)
	}

	if spec.PlatformPreInit != nil {
		spec.PlatformPreInit()
	}

	if err := mygo.Theme.SetGTKCSS(sharpWindowGTKCSS); err != nil {
		log.Printf("warning: SetGTKCSS: %v", err)
	}

	appState := k.App
	appState.SyncLaunchAtLoginStateFromOS()
	_ = launchOpts.autostart
	if launchOpts.experimental {
		appState.SetExperimentalFeatures(true)
	}
	if strings.TrimSpace(launchOpts.initZoom) != "" {
		appState.SetUIZoomPct(workbench.ParseUIZoomPct(launchOpts.initZoom))
	}
	enableDevTools := spec.EnableDevTools || launchOpts.devTools

	mygo.App.SetLanguages(workbench.SupportedLanguageTags()...)
	if runtime.GOOS == "darwin" {
		mygo.App.SetMenu(workbench.BuildMacOSApplicationMenu(appState))
	} else {
		mygo.App.SetMenu(nil)
	}

	stateKey := sanitizeNamespace(k.Spec.ID) + "-main-window"

	mygo.App.WhenReady(func() {
		appicon.BootstrapAppIcon()
		if lang := appState.Locale.Peek(); lang != "" {
			mygo.App.SetLocale(lang)
		}

		targetURI := strings.TrimSpace(launchOpts.connectURI)
		workDir := strings.TrimSpace(launchOpts.workDir)

		if targetURI != "" {
			appState.OpenProtocolSessionAsync(
				appState.DisplayURIPeek(targetURI),
				targetURI,
				"#06b6d4",
				workbench.ViewMode(launchOpts.connectMode),
				nil,
				nil,
			)
			k.Start()
		} else if workDir != "" && appState.HasFeature(workbench.FeatTerm) {
			appState.OpenLocalShellTabInDir(appState.TP("shell.local_default"), "#10b981", workDir)
			k.Start()
		} else {
			k.Start()
			if len(appState.Tabs.Peek()) == 0 && appState.HasFeature(workbench.FeatTerm) &&
				(appState.Settings == nil || appState.Settings.StartupLocalShell.Peek()) {
				appState.OpenLocalShellTab(appState.TP("shell.local_default"), "#10b981")
			}
		}

		win := mygo.NewWindow(mygo.WindowOptions{
			Title:             appState.WindowTitle(),
			Width:             k.Spec.Width,
			Height:            k.Spec.Height,
			MinWidth:          880,
			MinHeight:         540,
			StateKey:          stateKey,
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			BackgroundColor:   appState.CurrentBackgroundHex(),
			Page:              workbench.BuildWindowPageOptions(enableDevTools),
			Content:           ui.View(func() { RenderShell(k) }),
		})
		if runtime.GOOS != "darwin" {
			win.SetMenu(mygo.NewMenu(nil))
		}
		appicon.ApplyWindowIcon(win)
		if spec.OnWindowCreated != nil {
			spec.OnWindowCreated(win)
		}
		appState.BindWindow(win)
		if appState.HasFeature(workbench.FeatOpsMon) {
			appState.SchedulePostStartupOpsCountsWarmup(380 * time.Millisecond)
		}

		mygo.App.OnLocaleChanged(func(string) {
			appState.PostUI(func() {
				win.SetTitle(appState.WindowTitle())
				if runtime.GOOS == "darwin" {
					mygo.App.SetMenu(workbench.BuildMacOSApplicationMenu(appState))
				}
			})
		})

		win.OnMaximize(func() {
			appState.PostUI(func() { appState.WindowMaximized.Set(true) })
		})
		win.OnUnmaximize(func() {
			appState.PostUI(func() { appState.WindowMaximized.Set(false) })
		})
		win.OnClose(func(e *mygo.CloseEvent) {
			if !k.RequestClose() {
				e.PreventDefault()
			}
		})
		win.OnClosed(func() {
			k.Shutdown()
		})
	})

	mygo.App.OnWindowAllClosed(func() {
		if k.forceQuit.Load() || appState.ForceQuitConfirmed() {
			mygo.App.Quit()
		}
	})

	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows {
			if changed, newBin := updater.HasInstalledBinaryChangedSinceStartup(); changed && newBin != "" {
				if !appState.ActiveRemoteActivitySummary().HasActive() {
					if err := updater.SpawnDetachedRelaunchAfterPIDExit(os.Getpid(), newBin, nil); err == nil {
						appState.PostUI(func() {
							appState.ConfirmDisconnectAndQuit()
							go func() {
								time.Sleep(500 * time.Millisecond)
								os.Exit(0)
							}()
						})
						return
					}
				} else {
					appState.PostUI(func() {
						appState.RestoreFromSystemTray()
						brand := appState.BrandTitle()
						appState.StatusBanner.Set("[Update] A newer " + brand + " binary was installed on disk — restart " + brand + " to switch to the updated version.")
					})
					return
				}
			}
			appState.PostUI(func() {
				appState.RestoreFromSystemTray()
			})
		}
	})

	mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
		if e != nil && !e.SessionEnding && !k.forceQuit.Load() && !appState.ForceQuitConfirmed() {
			if !k.RequestClose() {
				e.PreventDefault()
				return
			}
		}
		k.Shutdown()
	})

	return mygo.App.Run()
}

// RenderShell mounts the production 5-zone workbench UI configured strictly by
// Kernel's mounted modules (usable both inside a native OS window and inside
// headless 1440x900 ui.NewTester verification).
func RenderShell(k *Kernel) {
	if k == nil || k.App == nil {
		return
	}
	k.BindUIContext(ui.Current())
	workbench.RenderRootView(k.App)
}
