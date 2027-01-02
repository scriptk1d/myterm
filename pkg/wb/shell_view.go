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

	mygo "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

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

// Run executes registered CLI daemon/helper hooks first (when non-GUI CLI flags are passed)
// and otherwise opens the native desktop window immediately on Frame 1 with a smooth animated
// startup progress bar while initializing Kernel, Vault, and the initial session in the background.
func Run(spec AppSpec) error {
	defer workbench.RecoverFatalMainPanic()

	if handled, code := TryRunTopLevelHelpOrVersionCLI(spec, os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if handled, code := TryRunServiceOrBackgroundCLI(context.Background(), spec, os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}

	fastOpts, isPureGUI := ParseFastGUILaunchFlags(os.Args[1:])
	if !isPureGUI {
		return runSynchronousCLIOrWindow(spec)
	}

	if spec.PlatformPreInit != nil {
		spec.PlatformPreInit()
	}

	if err := mygo.Theme.SetGTKCSS(sharpWindowGTKCSS); err != nil {
		log.Printf("warning: SetGTKCSS: %v", err)
	}

	hint := PeekBootstrapWindowHint(spec)
	boot := NewStartupBootState(hint)
	enableDevTools := spec.EnableDevTools || fastOpts.devTools
	specID := strings.TrimSpace(spec.ID)
	if specID == "" {
		specID = "myterm"
	}
	stateKey := sanitizeNamespace(specID) + "-main-window"

	mygo.App.SetLanguages(workbench.SupportedLanguageTags()...)
	if runtime.GOOS != "darwin" {
		mygo.App.SetMenu(nil)
	}

	mygo.App.WhenReady(func() {
		if hint.Locale != "" {
			mygo.App.SetLocale(hint.Locale)
		}

		var win *mygo.Window
		win = mygo.NewWindow(mygo.WindowOptions{
			Title:             hint.Title,
			Width:             hint.Width,
			Height:            hint.Height,
			MinWidth:          880,
			MinHeight:         540,
			StateKey:          stateKey,
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			BackgroundColor:   hint.BgHex,
			Page:              workbench.BuildWindowPageOptions(enableDevTools),
			Content: ui.View(func() {
				RenderProgressiveShell(boot, func() {
					if win != nil {
						win.Close()
					}
				})
			}),
		})
		if runtime.GOOS != "darwin" {
			win.SetMenu(mygo.NewMenu(nil))
		}
		appicon.ApplyWindowIcon(win)
		if spec.OnWindowCreated != nil {
			spec.OnWindowCreated(win)
		}

		win.OnMaximize(func() {
			if k := boot.Kernel(); k != nil && k.App != nil {
				k.App.PostUI(func() { k.App.WindowMaximized.Set(true) })
			}
		})
		win.OnUnmaximize(func() {
			if k := boot.Kernel(); k != nil && k.App != nil {
				k.App.PostUI(func() { k.App.WindowMaximized.Set(false) })
			}
		})
		win.OnClose(func(e *mygo.CloseEvent) {
			if k := boot.Kernel(); k != nil {
				if !k.RequestClose() {
					e.PreventDefault()
					return
				}
			}
			boot.MarkClosed()
		})
		win.OnClosed(func() {
			boot.MarkClosed()
			if k := boot.Kernel(); k != nil {
				k.Shutdown()
			}
		})

		mygo.App.OnLocaleChanged(func(string) {
			if k := boot.Kernel(); k != nil && k.App != nil {
				k.App.PostUI(func() {
					win.SetTitle(k.App.WindowTitle())
					if runtime.GOOS == "darwin" {
						mygo.App.SetMenu(workbench.BuildMacOSApplicationMenu(k.App))
					}
				})
			}
		})

		// Start smooth 60 FPS progress animation ticker on UI thread until workspace handoff completes.
		splashStartedAt := time.Now()
		minSplashDur := resolveSplashMinDuration()
		go func() {
			ticker := time.NewTicker(16 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				if boot.IsClosed() || boot.Ready.Peek() {
					return
				}
				elapsed := time.Since(splashStartedAt)
				allowFinish := elapsed >= minSplashDur
				pacedRatio := float32(1.0)
				if minSplashDur > 0 && !allowFinish {
					pacedRatio = float32(elapsed) / float32(minSplashDur)
				}
				doneCh := make(chan bool, 1)
				boot.PostUI(func() {
					doneCh <- boot.StepPacedAnimationOnUI(pacedRatio, allowFinish)
				})
				select {
				case finished := <-doneCh:
					if finished {
						return
					}
				case <-time.After(200 * time.Millisecond):
				}
			}
		}()

		// Run staged background bootstrap off the main thread while Frame 1 splash animates smoothly.
		go func() {
			// Stage 1: Cleanup stale update artifacts & construct Kernel + Vault + AppState
			boot.AdvanceStage(StartupStageConfig, 32)
			updater.CleanupStaleUpdateArtifacts()
			k, err := NewKernel(spec)
			if err != nil {
				boot.PostUI(func() {
					boot.ErrorText.Set(err.Error())
				})
				return
			}
			if boot.IsClosed() {
				k.Shutdown()
				return
			}

			appState := k.App
			_ = fastOpts.autostart
			if fastOpts.experimental {
				appState.SetExperimentalFeatures(true)
			}
			if strings.TrimSpace(fastOpts.initZoom) != "" {
				appState.SetUIZoomPct(workbench.ParseUIZoomPct(fastOpts.initZoom))
			}

			// Synchronize splash theme & locale immediately if Vault loaded custom settings
			boot.PostUI(func() {
				if lang := appState.Locale.Peek(); lang != "" && lang != boot.Locale.Peek() {
					boot.Locale.Set(lang)
					mygo.App.SetLocale(lang)
				}
				if th := appState.UITheme.Peek(); th != nil && th != boot.UITheme.Peek() {
					boot.UITheme.Set(th)
				}
			})

			// Stage 2: Sync OS autostart state & seed platform/XDG desktop icons
			boot.AdvanceStage(StartupStageDesktop, 64)
			appState.SyncLaunchAtLoginStateFromOS()
			appicon.BootstrapAppIcon()
			if boot.IsClosed() {
				k.Shutdown()
				return
			}

			// Stage 3: Start Kernel lifecycle hooks & spawn initial terminal PTY / target connection
			boot.AdvanceStage(StartupStageSession, 90)
			targetURI := strings.TrimSpace(fastOpts.connectURI)
			workDir := strings.TrimSpace(fastOpts.workDir)
			if targetURI != "" {
				appState.OpenProtocolSessionAsync(
					appState.DisplayURIPeek(targetURI),
					targetURI,
					"#06b6d4",
					workbench.ViewMode(fastOpts.connectMode),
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

			if boot.IsClosed() {
				k.Shutdown()
				return
			}

			// Stage 4: Bind native window & hand off smoothly to interactive workspace at 100%
			boot.PostUI(func() {
				if boot.IsClosed() {
					k.Shutdown()
					return
				}
				appState.BindWindow(win)
				win.SetTitle(appState.WindowTitle())
				appicon.ApplyWindowIcon(win)
				if runtime.GOOS == "darwin" {
					mygo.App.SetMenu(workbench.BuildMacOSApplicationMenu(appState))
				}
				if appState.HasFeature(workbench.FeatOpsMon) {
					appState.SchedulePostStartupOpsCountsWarmup(380 * time.Millisecond)
				}
				boot.SetBackendReady(k)
				if time.Since(splashStartedAt) >= minSplashDur {
					boot.CompleteImmediately(k)
				}
			})
		}()
	})

	registerGlobalAppLifecycleHandlers(func() *Kernel { return boot.Kernel() }, boot)
	return mygo.App.Run()
}

func runSynchronousCLIOrWindow(spec AppSpec) error {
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

	registerGlobalAppLifecycleHandlers(func() *Kernel { return k }, nil)
	return mygo.App.Run()
}

func registerGlobalAppLifecycleHandlers(getKernel func() *Kernel, boot *StartupBootState) {
	mygo.App.OnWindowAllClosed(func() {
		k := getKernel()
		if k == nil {
			if boot == nil || boot.IsClosed() {
				mygo.App.Quit()
			}
			return
		}
		if k.forceQuit.Load() || (k.App != nil && k.App.ForceQuitConfirmed()) {
			mygo.App.Quit()
		}
	})

	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		k := getKernel()
		if k == nil || k.App == nil {
			return
		}
		appState := k.App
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
		if boot != nil {
			boot.MarkClosed()
		}
		k := getKernel()
		if k == nil {
			return
		}
		if e != nil && !e.SessionEnding && !k.forceQuit.Load() && (k.App == nil || !k.App.ForceQuitConfirmed()) {
			if !k.RequestClose() {
				e.PreventDefault()
				return
			}
		}
		k.Shutdown()
	})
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
