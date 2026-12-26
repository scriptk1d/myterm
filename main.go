/**
 * @file main.go
 * @brief myterm native GPU application entrypoint, CLI flag parser, and window bootstrapper.
 * @ingroup app_entry
 */
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/ja"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	_ "github.com/egoist/mygo/locales/zh-Hant"
	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/appicon"
	"myterm/pkg/mydesk"
	"myterm/pkg/updater"
	"myterm/pkg/wireguard"
)

// squareWindowGTKCSS overrides GTK 4's default client-side decoration rounding (`window.csd { border-radius: 12px }`)
// at GTK_STYLE_PROVIDER_PRIORITY_USER (800), forcing exact 0px square outer corners on Wayland (KDE Plasma, GNOME)
// and X11 while preserving GTK's native 8-edge resize borders and window drop shadow.
const squareWindowGTKCSS = `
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

func main() {
	defer workbench.RecoverFatalMainPanic()
	updater.CleanupStaleUpdateArtifacts()
	connectURI := flag.String("connect", "", "Connect immediately to target URI on window launch (e.g. ssh://user@host:22)")
	connectMode := flag.String("mode", "", "Initial view mode for --connect (vt, split, hex, vfs, desktop)")
	workDir := flag.String("workdir", "", "Initial local shell working directory")
	initZoom := flag.String("zoom", "", "Initial interface zoom multiplier or percentage (e.g. 1.25x or 125%)")
	enableDevTools := flag.Bool("devtools", false, "Enable MyGo UI Inspector (disabled by default so Ctrl+Shift+C belongs strictly to Terminal Copy)")
	experimentalFlag := flag.Bool("experimental", false, "Enable experimental extended features (default: false)")
	autostartFlag := flag.Bool("autostart", false, "Internal marker when launched automatically at OS login")
	mydeskRelayAddr := flag.String("mydesk-relay", "", "Run headless zero-trust MyDesk Public NAT Relay Hub on bind address (e.g. 0.0.0.0:21118)")
	mydeskRelayToken := flag.String("mydesk-relay-token", "", "Optional authentication token for --mydesk-relay (prefer MYDESK_RELAY_TOKEN env var)")
	mydeskUACAgent := flag.String("mydesk-uac-agent", "", "Internal elevated MyDesk input helper IPC endpoint (127.0.0.1:port)")
	mydeskUACToken := flag.String("mydesk-uac-token", "", "Internal 256-bit hex token for --mydesk-uac-agent (prefer MYDESK_UAC_TOKEN or --mydesk-uac-token-file)")
	mydeskUACTokenFile := flag.String("mydesk-uac-token-file", "", "Internal one-time 0600 file containing 256-bit hex token for --mydesk-uac-agent")
	mydeskServiceCfg := flag.String("mydesk-service-config", "", "Path to MyDesk LocalSystem service JSON configuration file")
	mydeskServiceInstall := flag.Bool("mydesk-service-install", false, "Install and start the Windows LocalSystem MyDesk Service (myterm-mydesk-svc)")
	mydeskServiceStop := flag.Bool("mydesk-service-stop", false, "Stop the running Windows LocalSystem MyDesk Service (myterm-mydesk-svc) without uninstalling")
	mydeskServiceUninstall := flag.Bool("mydesk-service-uninstall", false, "Stop and uninstall the Windows LocalSystem MyDesk Service (myterm-mydesk-svc)")
	mydeskServiceRun := flag.Bool("mydesk-service-run", false, "Internal Windows SCM dispatcher entrypoint for myterm-mydesk-svc")
	mydeskSessionHost := flag.Bool("mydesk-session-host", false, "Internal active-session LocalSystem MyDesk Host worker spawned by myterm-mydesk-svc")
	mydeskUserClip := flag.String("mydesk-user-clip", "", "Internal de-elevated Windows desktop user clipboard helper (set|get)")
	mydeskHandoffConsole := flag.Bool("mydesk-handoff-console", false, "Hand off current Windows RDP (3389) session to local console (tscon /dest:console) and exit")
	installWintunPath := flag.String("install-wintun", "", "Internal elevated helper to atomically install a staged wintun.dll beside myterm executable")
	installWintunSHA256 := flag.String("install-wintun-sha256", "", "Expected SHA-256 hex digest for --install-wintun")
	showVersion := flag.Bool("version", false, "Print myterm version, author, GitHub/X links, and copyright information")
	flag.Parse()

	if strings.TrimSpace(*installWintunPath) != "" {
		if err := wireguard.CopyWintunFileElevatedCLI(strings.TrimSpace(*installWintunPath), strings.TrimSpace(*installWintunSHA256)); err != nil {
			log.Printf("install-wintun: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if strings.TrimSpace(*mydeskUserClip) != "" {
		if err := mydesk.RunUserClipboardHelperCLI(strings.TrimSpace(*mydeskUserClip)); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskHandoffConsole {
		if err := mydesk.HandoffSessionToConsole(0); err != nil {
			log.Printf("mydesk-handoff-console: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskServiceStop {
		if err := mydesk.StopMyDeskWindowsService(); err != nil {
			log.Printf("mydesk-service-stop: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskServiceUninstall {
		if err := mydesk.StopAndUninstallMyDeskWindowsService(); err != nil {
			log.Printf("mydesk-service-uninstall: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskServiceInstall {
		cfgPath := strings.TrimSpace(*mydeskServiceCfg)
		var cfg mydesk.ServiceHostFileConfig
		if cfgPath != "" {
			loadedCfg, err := mydesk.LoadMyDeskServiceConfigFile(cfgPath)
			if err != nil {
				log.Printf("mydesk-service-install: failed to load explicit config %q: %v", cfgPath, err)
				os.Exit(1)
			}
			cfg = loadedCfg
		} else if loadedCfg, err := mydesk.LoadMyDeskServiceConfigFile(""); err == nil {
			cfg = loadedCfg
		} else {
			cfg = mydesk.ServiceHostFileConfig{
				BindAddr:           fmt.Sprintf("0.0.0.0:%d", mydesk.DefaultDirectPort),
				DeviceID:           mydesk.HardwareBoundDeviceID(),
				AccessPassword:     mydesk.GenerateAccessPassword(),
				AllowInput:         true,
				AllowFiles:         true,
				RequireApproval:    true,
				AutoConsoleHandoff: true,
				PreferUDPP2P:       true,
				TargetFPS:          60,
			}
		}
		if err := mydesk.InstallAndStartMyDeskWindowsService(cfg); err != nil {
			log.Printf("mydesk-service-install: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskServiceRun {
		if err := mydesk.RunMyDeskWindowsServiceDispatcher(strings.TrimSpace(*mydeskServiceCfg)); err != nil {
			log.Printf("mydesk-service-run: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *mydeskSessionHost {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := mydesk.RunSessionHostFromConfigFile(ctx, strings.TrimSpace(*mydeskServiceCfg))
		stop()
		if err != nil {
			log.Printf("mydesk-session-host: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if strings.TrimSpace(*mydeskUACAgent) != "" {
		uacTok := strings.TrimSpace(os.Getenv("MYDESK_UAC_TOKEN"))
		if tf := strings.TrimSpace(*mydeskUACTokenFile); tf != "" {
			if raw, err := os.ReadFile(tf); err == nil {
				uacTok = strings.TrimSpace(string(raw))
			}
			_ = os.Remove(tf)
		}
		if uacTok == "" {
			uacTok = strings.TrimSpace(*mydeskUACToken)
		}
		if err := mydesk.RunElevatedUACInputAgent(strings.TrimSpace(*mydeskUACAgent), uacTok); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if strings.TrimSpace(*mydeskRelayAddr) != "" {
		relayTok := strings.TrimSpace(os.Getenv("MYDESK_RELAY_TOKEN"))
		if relayTok == "" {
			relayTok = strings.TrimSpace(*mydeskRelayToken)
		}
		relaySrv := mydesk.NewRelayServer()
		actual, err := relaySrv.Start(strings.TrimSpace(*mydeskRelayAddr), relayTok)
		if err != nil {
			log.Fatalf("myterm mydesk-relay failed to bind %s: %v", *mydeskRelayAddr, err)
		}
		log.Printf("myterm zero-trust MyDesk Public NAT Relay Hub listening on %s (E2EE passthrough)", actual)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		relaySrv.Stop()
		os.Exit(0)
	}

	if *showVersion {
		fmt.Println(workbench.FormatVersionAndCopyrightReport())
		os.Exit(0)
	}

	preparePlatformGUIEnvironment()

	targetURI := strings.TrimSpace(*connectURI)
	if targetURI == "" && flag.NArg() > 0 && strings.Contains(flag.Arg(0), "://") {
		targetURI = strings.TrimSpace(flag.Arg(0))
	}

	if err := mygo.Theme.SetGTKCSS(squareWindowGTKCSS); err != nil {
		log.Printf("warning: SetGTKCSS: %v", err)
	}

	appState := workbench.NewAppState()
	appState.SyncLaunchAtLoginStateFromOS()
	_ = *autostartFlag
	if *experimentalFlag {
		appState.SetExperimentalFeatures(true)
	}
	if strings.TrimSpace(*initZoom) != "" {
		appState.SetUIZoomPct(workbench.ParseUIZoomPct(*initZoom))
	}
	mygo.App.SetLanguages(workbench.SupportedLanguageTags()...)

	if runtime.GOOS == "darwin" {
		mygo.App.SetMenu(workbench.BuildMacOSApplicationMenu(appState))
	} else {
		mygo.App.SetMenu(nil)
	}

	mygo.App.WhenReady(func() {
		appicon.BootstrapAppIcon()
		if lang := appState.Locale.Peek(); lang != "" {
			mygo.App.SetLocale(lang)
		}
		if targetURI != "" {
			appState.OpenProtocolSessionAsync(
				appState.DisplayURIPeek(targetURI),
				targetURI,
				"#06b6d4",
				workbench.ViewMode(*connectMode),
				nil,
				nil,
			)
		} else if strings.TrimSpace(*workDir) != "" {
			appState.OpenLocalShellTabInDir(appState.TP("shell.local_default"), "#10b981", strings.TrimSpace(*workDir))
		} else if appState.Settings == nil || appState.Settings.StartupLocalShell.Peek() {
			appState.OpenLocalShellTab(appState.TP("shell.local_default"), "#10b981")
		}

		win := mygo.NewWindow(mygo.WindowOptions{
			Title:             appState.TP("app.window_title"),
			Width:             1440,
			Height:            880,
			MinWidth:          880,
			MinHeight:         540,
			StateKey:          "myterm-main-window",
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			HideWindowButtons: runtime.GOOS != "darwin",
			CornerRadius:      0,
			BackgroundColor:   appState.CurrentBackgroundHex(),
			Page:              workbench.BuildWindowPageOptions(*enableDevTools),
			Content:           ui.View(func() { workbench.RenderRootView(appState) }),
		})
		if runtime.GOOS != "darwin" {
			win.SetMenu(mygo.NewMenu(nil))
		}
		appicon.ApplyWindowIcon(win)
		enforceNativeSquareCorners(win)
		appState.BindWindow(win)
		appState.SchedulePostStartupOpsCountsWarmup(380 * time.Millisecond)
		if runtime.GOOS == "windows" {
			go TriggerWindowsFirstRunFirewallWarmup(appState)
		}

		mygo.App.OnLocaleChanged(func(string) {
			appState.PostUI(func() {
				win.SetTitle(appState.TP("app.window_title"))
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
			if !appState.RequestApplicationClose() {
				e.PreventDefault()
			}
		})

		win.OnClosed(func() {
			appState.ShutdownAllRemoteServicesAndSessions()
		})
	})

	mygo.App.OnWindowAllClosed(func() {
		if appState.ForceQuitConfirmed() {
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
						appState.StatusBanner.Set("[Update] A newer myterm binary was installed on disk — restart myterm to switch to the updated version.")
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
		if e != nil && !e.SessionEnding && !appState.ForceQuitConfirmed() {
			if !appState.RequestApplicationClose() {
				e.PreventDefault()
				return
			}
		}
		appState.ShutdownAllRemoteServicesAndSessions()
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

// TriggerWindowsFirstRunFirewallWarmup ensures inbound firewall authorization on Windows first launch.
// It runs asynchronously off the UI thread with zero startup blocking.
func TriggerWindowsFirstRunFirewallWarmup(appState *workbench.AppState) {
	if runtime.GOOS != "windows" || appState == nil || appState.Settings == nil || appState.Settings.WinFirewallAuthorizedExe == nil {
		return
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	exePath = strings.TrimSpace(exePath)
	if strings.EqualFold(strings.TrimSpace(appState.Settings.WinFirewallAuthorizedExe.Peek()), exePath) {
		return
	}
	if mydesk.HasMyDeskFirewallRule(exePath) {
		appState.PostUI(func() {
			appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
			appState.SaveVault()
		})
		return
	}
	if mydesk.IsCurrentProcessElevated() {
		if err := mydesk.EnsureMyDeskFirewallRules(exePath); err == nil {
			appState.PostUI(func() {
				appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
				appState.SaveVault()
			})
		}
		return
	}
	// Non-elevated interactive session: bind temporary non-loopback TCP4 + UDP4 sockets briefly
	// to trigger Windows Defender Firewall's native interactive allow prompt before Session-0 service install.
	tcpLn, tcpErr := net.Listen("tcp4", "0.0.0.0:0")
	udpConn, udpErr := net.ListenPacket("udp4", "0.0.0.0:0")
	time.Sleep(2500 * time.Millisecond)
	if tcpErr == nil && tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpErr == nil && udpConn != nil {
		_ = udpConn.Close()
	}
	appState.PostUI(func() {
		appState.Settings.WinFirewallAuthorizedExe.Set(exePath)
		appState.SaveVault()
	})
}
