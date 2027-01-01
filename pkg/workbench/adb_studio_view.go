// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file adb_studio_view.go
 * @brief Shared 4-mode Smart Device Workbench viewports driving both Android ADB (*adb.Session)
 *        and OpenHarmony HDC (*hdc.Session):
 *          1. Remote Screen Control wrapper (lifecycle-gated RGBA screen stream, hardware
 *             navigation bar, lossless PNG screenshot, and drag-and-drop APK/HAP installer),
 *          2. Privileged VFS File Manager wrapper (live shell / root / run-as context switcher),
 *          3. Seamless non-jumping Device Studio (System & Power, live Logcat / HiLog stream,
 *             APK / HAP Manager, and Port Forwarding / Process Inspector) powered by
 *             MountAdaptiveAutoRefresh and nothing v0.9.1 confirmation & toast components.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/adb"
	"myterm/pkg/protocol"
)

const maxStudioLogcatEntries = 1500

// ADBStudioTabState holds per-tab reactive state for an open ADB or HDC session's Device Studio.
// Outer scroll states and form input signals live permanently here so background
// MountAdaptiveAutoRefresh polls never reset scroll offsets or input focus.
type ADBStudioTabState struct {
	ActiveSubTab   *ui.Signal[string] // "overview", "logcat", "apps", "forwards"
	AutoRefresh    *ui.Signal[bool]
	Burst          *AdaptivePollBurst
	inFlight       atomic.Bool
	pendingRefresh atomic.Bool
	boundSessionID string

	// 1. Overview & Privilege Context
	Summary         *ui.Signal[adb.SystemSummary]
	PrivMode        *ui.Signal[string]
	RunAsPkg        *ui.Signal[string]
	RunAsCustomOpen *ui.Signal[bool]
	LastErrText     *ui.Signal[string]

	// 2. Live Logcat / HiLog Stream
	LogEntries     *ui.Signal[[]adb.LogcatEntry]
	LogMinLevel    *ui.Signal[string] // "V", "D", "I", "W", "E"
	LogFilterQuery *ui.Signal[string]
	LogPaused      *ui.Signal[bool]
	logCancelMu    sync.Mutex
	logCancel      context.CancelFunc
	logBoundSessID string
	logBatchMu     sync.Mutex
	logPending     []adb.LogcatEntry

	// 3. APK / HAP Package Manager
	Packages       *ui.Signal[[]adb.PackageInfo]
	PkgShowSystem  *ui.Signal[bool]
	PkgGrantPerms  *ui.Signal[bool]
	PkgFilterQuery *ui.Signal[string]
	SelectedPkg    *ui.Signal[string]
	APKBusy        *ui.Signal[bool]
	installMu      sync.Mutex
	installQueue   []string
	installRunning bool

	// 4. Port Forwarding & Processes
	Forwards        *ui.Signal[[]adb.ForwardRule]
	FwdDirection    *ui.Signal[string] // "forward" or "reverse"
	FwdTargetType   *ui.Signal[string] // "tcp", "localabstract", "localfilesystem"
	FwdLocalSpec    *ui.Signal[string]
	FwdRemoteSpec   *ui.Signal[string]
	Processes       *ui.Signal[[]adb.ProcessEntry]
	ProcFilter      *ui.Signal[string]
	ScreenConfigRev *ui.Signal[int]
	ScreenStatsText *ui.Signal[string]
}

var adbStudioStore sync.Map // map[*TabSession]*ADBStudioTabState

func getOrCreateADBStudioState(tab *TabSession) *ADBStudioTabState {
	if tab == nil {
		return newADBStudioTabState()
	}
	if v, ok := adbStudioStore.Load(tab); ok {
		return v.(*ADBStudioTabState)
	}
	st := newADBStudioTabState()
	actual, _ := adbStudioStore.LoadOrStore(tab, st)
	return actual.(*ADBStudioTabState)
}

func newADBStudioTabState() *ADBStudioTabState {
	return &ADBStudioTabState{
		ActiveSubTab:    ui.NewSignal("overview"),
		AutoRefresh:     ui.NewSignal(true),
		Burst:           &AdaptivePollBurst{},
		Summary:         ui.NewSignalFunc(adb.SystemSummary{}, nil),
		PrivMode:        ui.NewSignal(""),
		RunAsPkg:        ui.NewSignal(""),
		RunAsCustomOpen: ui.NewSignal(false),
		LastErrText:     ui.NewSignal(""),
		LogEntries:      ui.NewSignalFunc([]adb.LogcatEntry{}, nil),
		LogMinLevel:     ui.NewSignal("V"),
		LogFilterQuery:  ui.NewSignal(""),
		LogPaused:       ui.NewSignal(false),
		Packages:        ui.NewSignalFunc([]adb.PackageInfo{}, nil),
		PkgShowSystem:   ui.NewSignal(false),
		PkgGrantPerms:   ui.NewSignal(true),
		PkgFilterQuery:  ui.NewSignal(""),
		SelectedPkg:     ui.NewSignal(""),
		APKBusy:         ui.NewSignal(false),
		Forwards:        ui.NewSignalFunc([]adb.ForwardRule{}, nil),
		FwdDirection:    ui.NewSignal("forward"),
		FwdTargetType:   ui.NewSignal("tcp"),
		FwdLocalSpec:    ui.NewSignal("18080"),
		FwdRemoteSpec:   ui.NewSignal("8080"),
		Processes:       ui.NewSignalFunc([]adb.ProcessEntry{}, nil),
		ProcFilter:      ui.NewSignal(""),
		ScreenConfigRev: ui.NewSignal(0),
		ScreenStatsText: ui.NewSignal(""),
	}
}

func cleanupADBStudioForTab(tab *TabSession) {
	if tab == nil {
		return
	}
	if v, ok := adbStudioStore.LoadAndDelete(tab); ok {
		st := v.(*ADBStudioTabState)
		st.stopLogcatStream()
	}
}

func (st *ADBStudioTabState) stopLogcatStream() {
	st.logCancelMu.Lock()
	cancel := st.logCancel
	st.logCancel = nil
	st.logBoundSessID = ""
	st.logCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// --- 1. Remote Screen Control Pane (Hardware Nav Bar + RemoteDesktopPane + Drop APK/HAP/File) ---

// RenderADBScreenControlPane wraps RenderRemoteDesktopPane with lifecycle-bound screen streaming,
// a virtual hardware navigation bar, lossless PNG screenshot saving, and APK/HAP drag-and-drop install.
func RenderADBScreenControlPane(app *AppState, tab *TabSession) {
	tab.EnsureDesktopView()
	if tab.DesktopView != nil {
		tab.DesktopView.CanvasMouseCaptured.Set(true)
	}
	st := getOrCreateADBStudioState(tab)

	// Lifecycle-gate background screen frame capture strictly to while Screen view is visible!
	boundAdp := activeDeviceAdapterForTab(tab)
	if boundAdp != nil {
		boundAdp.SetScreenActive(true)
	}

	// Lightweight leaf-only live FPS & KB/s telemetry updater (never rebuilds toolbar buttons).
	uiCtx := ui.Current()
	var stopTelemetry func()
	var pollTelemetry func()
	pollTelemetry = func() {
		stopTelemetry = uiCtx.After(600*time.Millisecond, func() {
			if cur := activeDeviceAdapterForTab(tab); cur != nil && cur.IsConnected() && !tab.Disconnected.Peek() {
				fps, kbps := cur.ScreenLiveStats()
				var badge string
				if fps >= 0.2 || kbps >= 0.2 {
					if kbps >= 1024 {
						badge = fmt.Sprintf("%.0f FPS · %.2f MB/s", fps, kbps/1024.0)
					} else {
						badge = fmt.Sprintf("%.0f FPS · %.0f KB/s", fps, kbps)
					}
				}
				if st.ScreenStatsText.Peek() != badge {
					st.ScreenStatsText.Set(badge)
				}
			} else if st.ScreenStatsText.Peek() != "" {
				st.ScreenStatsText.Set("")
			}
			pollTelemetry()
		})
	}
	pollTelemetry()

	ui.OnCleanup(func() {
		if stopTelemetry != nil {
			stopTelemetry()
		}
		cur := boundAdp
		if cur == nil {
			cur = activeDeviceAdapterForTab(tab)
		}
		if cur != nil && (ViewMode(tab.Mode.Peek()) != ViewModeDesktop || !app.IsTabCurrentlyVisiblePeek(tab)) {
			cur.SetScreenActive(false)
		}
	})

	ui.Column().
		OnFileDrop(func(files []string) {
			handleADBFileDrop(app, tab, files)
		}).
		Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
		Children(func() {
			// Compact 28px Device Virtual Hardware & Stream Quality/Hz Control Strip
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = tab.SessionRev.Get()
				_ = st.ScreenConfigRev.Get()
				adp := activeDeviceAdapterForTab(tab)
				hdcMode := isHDCTab(tab)
				accentHex := deviceAccentHexForTab(tab)
				disabled := adp == nil || tab.Disconnected.Get()
				if adp != nil && !disabled {
					adp.SetScreenActive(true)
				}

				curQual := adb.ScreenQualityHD
				curFPS := adb.DefaultScreenFPS
				if adp != nil {
					if q := adp.ScreenQuality(); q != "" {
						curQual = q
					}
					if f := adp.ScreenTargetFPS(); f > 0 {
						curFPS = f
					}
				}

				ui.Row().Style(
					s.Width(s.Fill), s.MinHeight(28),
					s.Padding(2, 8), s.Gap(4),
					s.Align(s.Center), s.Wrap(true),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Icon(IconDeviceMobile).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex(accentHex)), s.Shrink(0))
					navBtns := []struct {
						action string
						key    string
					}{
						{"back", "adb.nav_back"},
						{"home", "adb.nav_home"},
						{"recents", "adb.nav_recents"},
						{"power", "adb.nav_power"},
						{"wake", "adb.nav_wake"},
						{"vol_up", "adb.nav_vol_up"},
						{"vol_down", "adb.nav_vol_down"},
						{"rotate", "adb.nav_rotate"},
					}
					for _, nb := range navBtns {
						act := nb.action
						lbl := app.T(nb.key)
						GhostPillButton(lbl, lbl, false, func() {
							if disabled {
								return
							}
							if cur := activeDeviceAdapterForTab(tab); cur != nil {
								_ = cur.SendNavAction(act)
							}
						})
					}

					GhostPillButton(app.T("adb.nav_screenshot"), app.TP("adb.nav_screenshot"), true, func() {
						if disabled {
							return
						}
						saveADBScreenshotFlow(app, tab)
					})

					ui.Spacer()

					// Live wire bandwidth & FPS indicator (leaf reactive text, zero button rebuilds)
					ui.Text(func() string { return st.ScreenStatsText.Get() }).
						Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)), s.SingleLine(true))

					// 1-Click Live Stream Quality Switcher (Smooth 720p | HD 1080p | Original)
					if !hdcMode {
						qualBtns := []struct {
							id  string
							key string
						}{
							{adb.ScreenQualitySmooth, "adb.qual_smooth"},
							{adb.ScreenQualityHD, "adb.qual_hd"},
							{adb.ScreenQualityUltra, "adb.qual_ultra"},
						}
						for _, qb := range qualBtns {
							qID := qb.id
							lbl := app.T(qb.key)
							GhostPillButton(lbl, lbl, curQual == qID, func() {
								if disabled {
									return
								}
								if cur := activeDeviceAdapterForTab(tab); cur != nil {
									cur.SetScreenQuality(qID)
									st.ScreenConfigRev.Update(func(v int) int { return v + 1 })
								}
							})
						}
					}

					// 1-Click High-Refresh-Rate Switcher (30Hz | 60Hz | 90Hz | 120Hz)
					for _, hzVal := range []int{30, 60, 90, 120} {
						hz := hzVal
						lbl := fmt.Sprintf("%dHz", hz)
						GhostPillButton(lbl, lbl, curFPS == hz, func() {
							if disabled {
								return
							}
							if cur := activeDeviceAdapterForTab(tab); cur != nil {
								cur.SetScreenTargetFPS(hz)
								st.ScreenConfigRev.Update(func(v int) int { return v + 1 })
							}
						})
					}
				})
			})

			RenderRemoteDesktopPane(app, tab)
		})
}

func saveADBScreenshotFlow(app *AppState, tab *TabSession) {
	adp := activeDeviceAdapterForTab(tab)
	if app == nil || adp == nil {
		return
	}
	prefix := "adb_screen"
	if adp.IsHDC() {
		prefix = "hdc_screen"
	}
	defName := fmt.Sprintf("%s_%s.png", prefix, time.Now().Format("20060102_150405"))
	defPath := defName
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		defPath = filepath.Join(home, defName)
	}
	app.OpenVisualFilePicker(PickerSaveFile, app.TP("adb.nav_screenshot"), defPath, []string{".png"}, func(dest string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			pngBytes, err := adp.CaptureSinglePNG(ctx)
			if err == nil {
				err = os.WriteFile(dest, pngBytes, 0o644)
			}
			app.PostUI(func() {
				if err != nil {
					app.ToastError(app.TP("adb.shot_err_title"), err.Error())
					return
				}
				app.ToastSuccess(app.TP("adb.shot_saved_title"), dest)
			})
		}()
	})
}

func handleADBFileDrop(app *AppState, tab *TabSession, files []string) {
	adp := activeDeviceAdapterForTab(tab)
	if app == nil || adp == nil || len(files) == 0 {
		return
	}
	st := getOrCreateADBStudioState(tab)
	for _, fp := range files {
		localPath := strings.TrimSpace(fp)
		if localPath == "" {
			continue
		}
		low := strings.ToLower(localPath)
		if adp.IsHDC() {
			if strings.HasSuffix(low, ".hap") || strings.HasSuffix(low, ".hsp") {
				installLocalDevicePackageAsync(app, tab, st, adp, localPath)
				continue
			}
		} else {
			if strings.HasSuffix(low, ".apk") {
				installLocalDevicePackageAsync(app, tab, st, adp, localPath)
				continue
			}
		}

		// Push non-installer dropped files directly to the device's default staging folder
		dropDir := adp.DefaultDropDir()
		vfsSess := adp.VFSSession()
		go func(src string) {
			f, err := os.Open(src)
			if err != nil {
				app.PostUI(func() { app.ToastError("Upload Failed", err.Error()) })
				return
			}
			defer f.Close()
			dst := path.Join(dropDir, filepath.Base(src))
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			w, err := vfsSess.OpenWriter(ctx, dst, protocol.WriteOptions{Perm: 0o644, Overwrite: true})
			if err == nil {
				_, err = io.Copy(w, f)
				if cErr := w.Close(); err == nil {
					err = cErr
				}
			}
			app.PostUI(func() {
				if err != nil {
					app.ToastError("Upload Failed", err.Error())
					return
				}
				app.ToastSuccess("Uploaded to Device", dst)
			})
		}(localPath)
	}
}

// --- 2. Privileged Device VFS File Manager Pane ---

func ensureStudioUserAppsForRunAs(app *AppState, tab *TabSession, st *ADBStudioTabState, onApply func(string)) {
	adp := activeDeviceAdapterForTab(tab)
	if app == nil || adp == nil || st == nil || !adp.IsConnected() {
		return
	}
	if len(st.Packages.Peek()) > 0 {
		if strings.TrimSpace(st.RunAsPkg.Peek()) == "" {
			st.RunAsPkg.Set(st.Packages.Peek()[0].PackageName)
			if onApply != nil {
				onApply("run-as")
			}
		}
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pkgs, err := adp.ListApps(ctx, false)
		if err != nil || len(pkgs) == 0 {
			return
		}
		app.PostUI(func() {
			if len(st.Packages.Peek()) == 0 {
				st.Packages.Set(pkgs)
			}
			if strings.TrimSpace(st.RunAsPkg.Peek()) == "" && len(pkgs) > 0 {
				st.RunAsPkg.Set(pkgs[0].PackageName)
				if st.PrivMode.Peek() == "run-as" && onApply != nil {
					onApply("run-as")
				}
			}
		})
	}()
}

func collectInstalledAppNamesForPicker(pkgs []adb.PackageInfo, currentPkg string) []string {
	var names []string
	seen := make(map[string]bool, len(pkgs)+1)
	cur := strings.TrimSpace(currentPkg)
	if cur != "" {
		seen[cur] = true
		names = append(names, cur)
	}
	for _, p := range pkgs {
		n := strings.TrimSpace(p.PackageName)
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return names
}

func normalizeDeviceForwardSpec(raw, targetType string, isHostSide bool) string {
	sVal := strings.TrimSpace(raw)
	if sVal == "" {
		if isHostSide {
			return "tcp:0"
		}
		return ""
	}
	for _, knownPrefix := range []string{"tcp:", "localabstract:", "localfilesystem:", "localreserved:", "dev:", "jdwp:"} {
		if strings.HasPrefix(strings.ToLower(sVal), knownPrefix) {
			return sVal
		}
	}
	if isHostSide {
		return "tcp:" + sVal
	}
	switch targetType {
	case "localabstract":
		return "localabstract:" + sVal
	case "localfilesystem":
		return "localfilesystem:" + sVal
	default:
		return "tcp:" + sVal
	}
}

func extractLocalTCPPortForCopy(spec string) string {
	clean := strings.TrimSpace(spec)
	if strings.HasPrefix(strings.ToLower(clean), "tcp:") {
		p := strings.TrimSpace(clean[4:])
		if p != "" && p != "0" {
			return "127.0.0.1:" + p
		}
	}
	return ""
}

// RenderADBVFSWorkbenchPane wraps RenderDedicatedVFSWorkbench with an inline live privilege
// escalation switcher (Standard Shell | Root | optional App Sandbox run-as).
func RenderADBVFSWorkbenchPane(app *AppState, tab *TabSession) {
	st := getOrCreateADBStudioState(tab)
	if adp := activeDeviceAdapterForTab(tab); adp != nil {
		m, p := adp.PrivilegeContext()
		if st.PrivMode.Peek() != m {
			st.PrivMode.Set(m)
		}
		if p != "" && st.RunAsPkg.Peek() == "" {
			st.RunAsPkg.Set(p)
		}
	}

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			hdcMode := isHDCTab(tab)
			curPriv := st.PrivMode.Get()
			rootKey := "su"
			rootLabelKey := "adb.priv_root"
			if hdcMode {
				rootKey = "root"
				rootLabelKey = "hdc.priv_root"
			}
			isRootActive := curPriv == "su" || curPriv == "root"

			ui.Row().Style(
				s.Width(s.Fill), s.MinHeight(28),
				s.Padding(2, 10), s.Gap(6),
				s.Align(s.Center), s.Wrap(true),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(app.T("adb.priv_label")+":").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
				applyPriv := func(nextMode string) {
					st.PrivMode.Set(nextMode)
					if adp := activeDeviceAdapterForTab(tab); adp != nil {
						adp.SetPrivilegeContext(nextMode, st.RunAsPkg.Peek())
						vfsSess := adp.VFSSession()
						vfsSt := getOrCreateS3WorkbenchState(tab, vfsSess)
						refreshS3WorkbenchTab(app, vfsSt, vfsSess, vfsSt.CurrentDir.Peek(), true)
						if app.activeVFS == vfsSess {
							app.RefreshFiler(app.FilerDir.Peek())
						}
					}
				}
				GhostPillButton(app.T("adb.priv_shell"), "", curPriv == "", func() { applyPriv("") })
				GhostPillButton(app.T(rootLabelKey), rootKey, isRootActive, func() { applyPriv(rootKey) })
				if !hdcMode {
					GhostPillButton(app.T("adb.priv_runas"), "run-as", curPriv == "run-as", func() {
						st.PrivMode.Set("run-as")
						ensureStudioUserAppsForRunAs(app, tab, st, applyPriv)
						if strings.TrimSpace(st.RunAsPkg.Peek()) != "" {
							applyPriv("run-as")
						}
					})
					if curPriv == "run-as" {
						appNames := collectInstalledAppNamesForPicker(st.Packages.Get(), st.RunAsPkg.Get())
						customOpen := st.RunAsCustomOpen.Get()
						if len(appNames) > 0 && !customOpen {
							ui.Select(st.RunAsPkg, appNames).OnChange(func() {
								applyPriv("run-as")
							}).Style(s.Width(220))
						} else {
							ui.TextInput(st.RunAsPkg).Placeholder("com.example.app").OnSubmit(func() {
								applyPriv("run-as")
							}).Label("ADB VFS RunAs Package").Style(s.Width(190))
						}
						if len(appNames) > 0 {
							GhostPillButton(app.T("adb.runas_custom_toggle"), "", customOpen, func() {
								st.RunAsCustomOpen.Update(func(v bool) bool { return !v })
							})
						}
						SecondaryButtonSM(app.T("adb.btn_refresh"), func() {
							ensureStudioUserAppsForRunAs(app, tab, st, applyPriv)
							applyPriv("run-as")
						})
					}
				}
			})
		})

		RenderDedicatedVFSWorkbench(app, tab)
	})
}

// --- 3. Seamless Non-Jumping Device Studio Pane (ADB & OpenHarmony HDC) ---

// RefreshADBStudioSilent polls the active Device Studio subtab in the background without
// resetting scroll offsets, list selections, or half-typed form inputs.
func RefreshADBStudioSilent(app *AppState, tab *TabSession, st *ADBStudioTabState, forceAll bool) {
	adp := activeDeviceAdapterForTab(tab)
	if app == nil || adp == nil || st == nil || !adp.IsConnected() {
		return
	}
	if !st.inFlight.CompareAndSwap(false, true) {
		st.pendingRefresh.Store(true)
		return
	}
	subTab := st.ActiveSubTab.Peek()
	showSys := st.PkgShowSystem.Peek()

	go func() {
		defer func() {
			st.inFlight.Store(false)
			if st.pendingRefresh.Swap(false) {
				RefreshADBStudioSilent(app, tab, st, forceAll)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()

		var (
			sum     adb.SystemSummary
			gotSum  bool
			pkgs    []adb.PackageInfo
			gotPkgs bool
			fwds    []adb.ForwardRule
			procs   []adb.ProcessEntry
			gotFwds bool
			lastErr error
		)

		if forceAll || subTab == "overview" {
			if sOut, err := adp.QuerySummary(ctx); err == nil {
				sum = sOut
				gotSum = true
			} else {
				lastErr = err
			}
		}
		if forceAll || subTab == "apps" {
			if pOut, err := adp.ListApps(ctx, showSys); err == nil {
				pkgs = pOut
				gotPkgs = true
			} else if lastErr == nil {
				lastErr = err
			}
		}
		if forceAll || subTab == "forwards" {
			if fOut, err := adp.ListForwards(ctx); err == nil {
				fwds = fOut
				gotFwds = true
			}
			if prOut, err := adp.ListProcesses(ctx); err == nil {
				procs = prOut
				gotFwds = true
			}
		}

		app.PostUI(func() {
			if lastErr != nil {
				st.LastErrText.Set(lastErr.Error())
			} else {
				st.LastErrText.Set("")
			}
			if gotSum {
				st.Summary.Set(sum)
			}
			if gotPkgs {
				st.Packages.Set(pkgs)
				// Preserve existing SelectedPkg if still installed!
				curSel := st.SelectedPkg.Peek()
				stillExists := false
				for _, p := range pkgs {
					if p.PackageName == curSel {
						stillExists = true
						break
					}
				}
				if !stillExists {
					if len(pkgs) > 0 {
						st.SelectedPkg.Set(pkgs[0].PackageName)
					} else {
						st.SelectedPkg.Set("")
					}
				}
			}
			if gotFwds {
				if fwds != nil {
					st.Forwards.Set(fwds)
				} else {
					st.Forwards.Set([]adb.ForwardRule{})
				}
				if procs != nil {
					st.Processes.Set(procs)
				}
			}
		})
	}()
}

func ensureStudioLogStreamRunning(app *AppState, adp deviceWorkbenchAdapter, st *ADBStudioTabState) {
	if app == nil || adp == nil || st == nil {
		return
	}
	sid := adp.SessionID()
	st.logCancelMu.Lock()
	if st.logBoundSessID == sid && st.logCancel != nil {
		st.logCancelMu.Unlock()
		return
	}
	if st.logCancel != nil {
		st.logCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	st.logCancel = cancel
	st.logBoundSessID = sid
	st.logCancelMu.Unlock()

	// Coalesce incoming Logcat/HiLog lines into 90ms batches so high-rate device logs never stutter the UI!
	go func() {
		ticker := time.NewTicker(90 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if st.LogPaused.Peek() {
					continue
				}
				st.logBatchMu.Lock()
				if len(st.logPending) == 0 {
					st.logBatchMu.Unlock()
					continue
				}
				batch := st.logPending
				st.logPending = nil
				st.logBatchMu.Unlock()

				app.PostUI(func() {
					cur := st.LogEntries.Peek()
					combined := make([]adb.LogcatEntry, 0, len(cur)+len(batch))
					combined = append(combined, cur...)
					combined = append(combined, batch...)
					if len(combined) > maxStudioLogcatEntries {
						combined = combined[len(combined)-maxStudioLogcatEntries:]
					}
					st.LogEntries.Set(combined)
				})
			}
		}
	}()

	go func() {
		_ = adp.StreamLogs(ctx, func(ent adb.LogcatEntry) {
			if st.LogPaused.Peek() {
				return
			}
			st.logBatchMu.Lock()
			st.logPending = append(st.logPending, ent)
			if len(st.logPending) > maxStudioLogcatEntries {
				st.logPending = st.logPending[len(st.logPending)-maxStudioLogcatEntries:]
			}
			st.logBatchMu.Unlock()
		})
	}()
}

// RenderADBDeviceStudioPane renders the 4-subtab Device Studio directly inside an ADB or HDC session tab.
func RenderADBDeviceStudioPane(app *AppState, tab *TabSession) {
	st := getOrCreateADBStudioState(tab)

	MountAdaptiveAutoRefresh(
		st.Burst,
		5*time.Second,
		1500*time.Millisecond,
		func() bool {
			return st.AutoRefresh.Peek() &&
				app.IsTabCurrentlyVisiblePeek(tab) &&
				!app.HasBlockingModalOpenPeek() &&
				!tab.Disconnected.Peek() &&
				!tab.Connecting.Peek()
		},
		func() {
			RefreshADBStudioSilent(app, tab, st, false)
		},
	)

	ui.ZStack().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().
			OnFileDrop(func(files []string) {
				handleADBFileDrop(app, tab, files)
			}).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.Background(s.Palette.Background)).
			Children(func() {
				// Bind newly connected session once without disturbing outer scrollbars/forms
				ui.Dynamic(func() {
					_ = tab.SessionRev.Get()
					if adp := activeDeviceAdapterForTab(tab); adp != nil && st.boundSessionID != adp.SessionID() {
						st.boundSessionID = adp.SessionID()
						m, p := adp.PrivilegeContext()
						st.PrivMode.Set(m)
						if p != "" {
							st.RunAsPkg.Set(p)
						}
						RefreshADBStudioSilent(app, tab, st, true)
						ensureStudioLogStreamRunning(app, adp, st)
					}
				})

				// 1. Studio Subtab Header & Auto-Refresh Bar
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					curSub := st.ActiveSubTab.Get()
					hdcMode := isHDCTab(tab)
					accentHex := deviceAccentHexForTab(tab)
					logTabKey := "adb.tab_logcat"
					appTabKey := "adb.tab_apps"
					if hdcMode {
						logTabKey = "hdc.tab_hilog"
						appTabKey = "hdc.tab_bundles"
					}
					subTabs := []struct {
						id  string
						key string
					}{
						{"overview", "adb.tab_overview"},
						{"logcat", logTabKey},
						{"apps", appTabKey},
						{"forwards", "adb.tab_forwards"},
					}

					ui.Row().Style(
						s.Width(s.Fill), s.MinHeight(34),
						s.Padding(4, 12), s.Gap(6),
						s.Align(s.Center), s.Wrap(true),
						s.Background(s.Palette.Surface),
						s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Icon(IconDeviceMobile).Style(s.Width(14), s.Height(14), s.TextColor(s.Hex(accentHex)), s.Shrink(0))
						for _, tItem := range subTabs {
							tid := tItem.id
							lbl := app.T(tItem.key)
							GhostPillButton(lbl, lbl, curSub == tid, func() {
								st.ActiveSubTab.Set(tid)
								RefreshADBStudioSilent(app, tab, st, false)
								if tid == "logcat" {
									if adp := activeDeviceAdapterForTab(tab); adp != nil {
										ensureStudioLogStreamRunning(app, adp, st)
									}
								}
							})
						}
						ui.Spacer()
						RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Hex(accentHex), func() {
							RefreshADBStudioSilent(app, tab, st, true)
						})
						SecondaryButtonSM(app.T("adb.btn_refresh"), func() {
							st.Burst.Trigger(10 * time.Second)
							RefreshADBStudioSilent(app, tab, st, true)
						})
					})
				})

				// 2. Subtab Viewport (each subtab owns a persistent outer ScrollView + decoupled form inputs!)
				ui.Show(func() bool { return st.ActiveSubTab.Get() == "overview" }, func() {
					renderADBStudioOverviewTab(app, tab, st)
				})
				ui.Show(func() bool { return st.ActiveSubTab.Get() == "logcat" }, func() {
					renderADBStudioLogcatTab(app, tab, st)
				})
				ui.Show(func() bool { return st.ActiveSubTab.Get() == "apps" }, func() {
					renderADBStudioAppsTab(app, tab, st)
				})
				ui.Show(func() bool { return st.ActiveSubTab.Get() == "forwards" }, func() {
					renderADBStudioForwardsTab(app, tab, st)
				})
			})

		RenderDisconnectedOverlay(app, tab)
	})
}

func renderADBStudioOverviewTab(app *AppState, tab *TabSession, st *ADBStudioTabState) {
	// Outer ScrollView stays permanently mounted so background refresh never jumps scroll!
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(14, 16), s.Gap(12), s.Width(s.Fill)).Children(func() {
			// Privilege Context Card (inputs mounted outside Summary.Get()!)
			ui.Column().Style(
				s.Padding(10, 12), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					hdcMode := isHDCTab(tab)
					curP := st.PrivMode.Get()
					rootKey := "su"
					rootLabelKey := "adb.priv_root"
					if hdcMode {
						rootKey = "root"
						rootLabelKey = "hdc.priv_root"
					}
					isRootActive := curP == "su" || curP == "root"

					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("adb.priv_label")+":").Style(s.FontSize(12), s.FontWeight(s.Semibold))
						setP := func(m string) {
							st.PrivMode.Set(m)
							if adp := activeDeviceAdapterForTab(tab); adp != nil {
								adp.SetPrivilegeContext(m, st.RunAsPkg.Peek())
								st.Burst.Trigger(10 * time.Second)
								RefreshADBStudioSilent(app, tab, st, true)
							}
						}
						GhostPillButton(app.T("adb.priv_shell"), "", curP == "", func() { setP("") })
						GhostPillButton(app.T(rootLabelKey), rootKey, isRootActive, func() { setP(rootKey) })
						if !hdcMode {
							GhostPillButton(app.T("adb.priv_runas"), "run-as", curP == "run-as", func() {
								st.PrivMode.Set("run-as")
								ensureStudioUserAppsForRunAs(app, tab, st, setP)
								if strings.TrimSpace(st.RunAsPkg.Peek()) != "" {
									setP("run-as")
								}
							})
						}
					})
				})
				ui.Show(func() bool { return !isHDCTab(tab) && st.PrivMode.Get() == "run-as" }, func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						appNames := collectInstalledAppNamesForPicker(st.Packages.Get(), st.RunAsPkg.Get())
						customOpen := st.RunAsCustomOpen.Get()
						applyNow := func() {
							if adp := activeDeviceAdapterForTab(tab); adp != nil {
								adp.SetPrivilegeContext("run-as", st.RunAsPkg.Peek())
								RefreshADBStudioSilent(app, tab, st, true)
							}
						}
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							if len(appNames) > 0 && !customOpen {
								ui.Select(st.RunAsPkg, appNames).OnChange(func() {
									applyNow()
								}).Style(s.Width(260))
							} else {
								ui.TextInput(st.RunAsPkg).Placeholder("com.example.app").OnSubmit(applyNow).Label("Studio RunAs Package").Style(s.Width(240))
							}
							if len(appNames) > 0 {
								GhostPillButton(app.T("adb.runas_custom_toggle"), "", customOpen, func() {
									st.RunAsCustomOpen.Update(func(v bool) bool { return !v })
								})
							}
							SecondaryButtonSM(app.T("adb.btn_refresh"), func() {
								ensureStudioUserAppsForRunAs(app, tab, st, func(string) { applyNow() })
								applyNow()
							})
						})
					})
				})
			})

			// Live Hardware, OS, Battery, Memory & Storage Cards
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				sum := st.Summary.Get()
				hdcMode := isHDCTab(tab)
				accentHex := deviceAccentHexForTab(tab)
				ui.Row().Style(s.Gap(12), s.Align(s.Start), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					// Card A: Hardware & OS Identity
					ui.Column().Style(
						s.Grow(1), s.Basis(0), s.MinWidth(280),
						s.Padding(12, 14), s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.Gap(6),
					).Children(func() {
						ui.Text(app.T("adb.card_hardware")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)))
						modelStr := strings.TrimSpace(sum.Brand + " " + sum.Model)
						if modelStr == "" {
							modelStr = sum.Serial
						}
						verStr := sum.AndroidRelease
						if !hdcMode && sum.SDKInt > 0 {
							verStr = fmt.Sprintf("Android %s (API %d)", sum.AndroidRelease, sum.SDKInt)
						}
						osLblKey := "adb.lbl_android"
						if hdcMode {
							osLblKey = "hdc.lbl_ohos"
						}
						dispStr := sum.Resolution
						if sum.Density != "" {
							dispStr += " · " + sum.Density
						}
						secStr := sum.CurrentUID
						if sum.SELinuxMode != "" {
							secStr += " · SELinux: " + sum.SELinuxMode
						}
						renderKVMetricRow(app.T("adb.lbl_model"), modelStr)
						renderKVMetricRow(app.T(osLblKey), verStr)
						renderKVMetricRow(app.T("adb.lbl_abi"), sum.ABI)
						renderKVMetricRow(app.T("adb.lbl_build"), sum.BuildID)
						renderKVMetricRow(app.T("adb.lbl_display"), dispStr)
						renderKVMetricRow(app.T("adb.lbl_security"), secStr)
						renderKVMetricRow(app.T("adb.lbl_uptime"), sum.UptimeText)
					})

					// Card B: Battery, RAM & /data Storage
					ui.Column().Style(
						s.Grow(1), s.Basis(0), s.MinWidth(280),
						s.Padding(12, 14), s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.Gap(8),
					).Children(func() {
						ui.Text(app.T("adb.card_resources")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)))
						battStr := "-"
						if sum.BatteryLevel > 0 {
							battStr = fmt.Sprintf("%d%% (%s · %.1f°C)", sum.BatteryLevel, sum.BatteryStatus, sum.BatteryTempC)
						}
						memStr := "-"
						if sum.MemTotalMB > 0 {
							memStr = fmt.Sprintf("%d MB / %d MB", sum.MemAvailableMB, sum.MemTotalMB)
						}
						dataStr := "-"
						if sum.DataTotalMB > 0 {
							dataStr = fmt.Sprintf("%d MB / %d MB", sum.DataUsedMB, sum.DataTotalMB)
						}
						renderKVMetricRow(app.T("adb.lbl_battery"), battStr)
						renderKVMetricRow(app.T("adb.lbl_memory"), memStr)
						renderKVMetricRow(app.T("adb.lbl_storage"), dataStr)
					})
				})
			})

			// Reboot & Bootloader Power Card (consequence-graded ConfirmDialog!)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(8), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("adb.card_power")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
					ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
						confirmReboot := func(targetMode, modeDisplay, label string, sev dialog.Severity) {
							adp := activeDeviceAdapterForTab(tab)
							if adp == nil {
								return
							}
							devName := adp.DeviceDisplayID()
							app.RequestConfirmDialog(ConfirmRequest{
								Title:        app.TP("adb.reboot_confirm_title"),
								Message:      fmt.Sprintf(app.TP("adb.reboot_confirm_msg_fmt"), devName, modeDisplay),
								Severity:     sev,
								ConfirmLabel: label,
								OnConfirm: func() {
									go func() {
										ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
										defer cancel()
										err := adp.Reboot(ctx, targetMode)
										app.PostUI(func() {
											if err != nil {
												app.ToastError(app.TP("adb.reboot_confirm_title"), err.Error())
												return
											}
											app.ToastInfo(app.TP("adb.reboot_sent"), devName+" -> "+label)
										})
									}()
								},
							})
						}
						SecondaryButtonSM(app.T("adb.reboot_normal"), func() {
							confirmReboot("system", "System", app.TP("adb.reboot_normal"), dialog.SeverityWarning)
						})
						SecondaryButtonSM(app.T("adb.reboot_recovery"), func() {
							confirmReboot("recovery", "Recovery", app.TP("adb.reboot_recovery"), dialog.SeverityDanger)
						})
						SecondaryButtonSM(app.T("adb.reboot_bootloader"), func() {
							confirmReboot("bootloader", "Bootloader", app.TP("adb.reboot_bootloader"), dialog.SeverityDanger)
						})
					})
				})
			})
		})
	})
}

func renderKVMetricRow(label, value string) {
	if strings.TrimSpace(value) == "" {
		value = "-"
	}
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill)).Children(func() {
		ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
	})
}

func logLevelRank(lvl string) int {
	switch strings.ToUpper(strings.TrimSpace(lvl)) {
	case "D":
		return 1
	case "I":
		return 2
	case "W":
		return 3
	case "E", "F", "S":
		return 4
	default:
		return 0 // "V"
	}
}

func logLevelColorHex(lvl string) string {
	switch strings.ToUpper(strings.TrimSpace(lvl)) {
	case "E", "F":
		return "#ef4444"
	case "W":
		return "#f59e0b"
	case "I":
		return "#22c55e"
	case "D":
		return "#38bdf8"
	default:
		return "#94a3b8"
	}
}

func filterLogcatEntries(entries []adb.LogcatEntry, minLvl, query string) []adb.LogcatEntry {
	minR := logLevelRank(minLvl)
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]adb.LogcatEntry, 0, len(entries))
	for _, e := range entries {
		if logLevelRank(e.Level) < minR {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(e.Tag), q) &&
			!strings.Contains(strings.ToLower(e.Message), q) &&
			!strings.Contains(strings.ToLower(e.PID), q) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func renderADBStudioLogcatTab(app *AppState, tab *TabSession, st *ADBStudioTabState) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		// Toolbar (Filter TextInput mounted permanently outside LogEntries.Get()!)
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(6, 12), s.Gap(6),
			s.Align(s.Center), s.Wrap(true),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				curL := st.LogMinLevel.Get()
				for _, lv := range []string{"V", "D", "I", "W", "E"} {
					lvl := lv
					lbl := lvl + "+"
					if lvl == "V" {
						lbl = "ALL"
					}
					GhostPillButton(lbl, "Device Log "+lbl, curL == lvl, func() {
						st.LogMinLevel.Set(lvl)
					})
				}
			})

			ui.Dynamic(func() {
				_ = app.Locale.Get()
				filterPhKey := "adb.log_filter_ph"
				if isHDCTab(tab) {
					filterPhKey = "hdc.log_filter_ph"
				}
				ui.TextInput(st.LogFilterQuery).
					Placeholder(app.T(filterPhKey)).
					Label("Device Log Filter").
					Style(s.Grow(1), s.MinWidth(180))
			})

			ui.Dynamic(func() {
				_ = app.Locale.Get()
				hdcMode := isHDCTab(tab)
				paused := st.LogPaused.Get()
				pLbl := app.T("adb.log_pause")
				if paused {
					pLbl = app.T("adb.log_resume")
				}
				GhostPillButton(pLbl, pLbl, paused, func() {
					st.LogPaused.Update(func(v bool) bool { return !v })
				})
				SecondaryButtonSM(app.T("adb.log_clear_view"), func() {
					st.LogEntries.Set(nil)
				})
				SecondaryButtonSM(app.T("adb.log_clear_dev"), func() {
					if adp := activeDeviceAdapterForTab(tab); adp != nil {
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
							defer cancel()
							_ = adp.ClearDeviceLogs(ctx)
						}()
					}
					st.LogEntries.Set(nil)
				})
				SecondaryButtonSM(app.T("adb.log_copy"), func() {
					vis := filterLogcatEntries(st.LogEntries.Peek(), st.LogMinLevel.Peek(), st.LogFilterQuery.Peek())
					var sb strings.Builder
					for _, e := range vis {
						sb.WriteString(e.Raw)
						sb.WriteByte('\n')
					}
					app.CopyTextToClipboard(sb.String())
					logTitle := "Logcat"
					if hdcMode {
						logTitle = "HiLog"
					}
					app.ToastInfo(logTitle, fmt.Sprintf("%d lines copied", len(vis)))
				})
				SecondaryButtonSM(app.T("adb.log_export"), func() {
					prefix := "logcat"
					exportedKey := "adb.log_exported"
					if hdcMode {
						prefix = "hilog"
						exportedKey = "hdc.log_exported"
					}
					defPath := fmt.Sprintf("%s_%s.log", prefix, time.Now().Format("20060102_150405"))
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						defPath = filepath.Join(home, defPath)
					}
					app.OpenVisualFilePicker(PickerSaveFile, app.TP("adb.log_export"), defPath, []string{".log", ".txt"}, func(dest string) {
						vis := filterLogcatEntries(st.LogEntries.Peek(), st.LogMinLevel.Peek(), st.LogFilterQuery.Peek())
						var sb strings.Builder
						for _, e := range vis {
							sb.WriteString(e.Raw)
							sb.WriteByte('\n')
						}
						if err := os.WriteFile(dest, []byte(sb.String()), 0o644); err != nil {
							app.ToastError("Export Failed", err.Error())
							return
						}
						app.ToastSuccess(app.TP(exportedKey), dest)
					})
				})
			})
		})

		// Persistent Outer ScrollView for Logcat / HiLog Lines
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				entries := filterLogcatEntries(st.LogEntries.Get(), st.LogMinLevel.Get(), st.LogFilterQuery.Get())
				if len(entries) == 0 {
					emptyKey := "adb.log_empty"
					if isHDCTab(tab) {
						emptyKey = "hdc.log_empty"
					}
					ui.Box().Style(s.Padding(24), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T(emptyKey)).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					})
					return
				}
				// Cap rendered DOM rows to latest 350 matching lines for snappy 60fps layout.
				if len(entries) > 350 {
					entries = entries[len(entries)-350:]
				}
				ui.Column().Style(s.Padding(6, 10), s.Gap(2), s.Width(s.Fill)).Children(func() {
					for _, eItem := range entries {
						e := eItem
						colHex := logLevelColorHex(e.Level)
						ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							ui.Text(e.Timestamp).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							ui.Text(e.Level).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex(colHex)), s.Shrink(0))
							if e.Tag != "" {
								ui.Text(e.Tag+":").Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Hex(colHex)), s.Shrink(0))
							}
							ui.Text(e.Message).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
						})
					}
				})
			})
		})
	})
}

func installLocalDevicePackageAsync(app *AppState, tab *TabSession, st *ADBStudioTabState, adp deviceWorkbenchAdapter, pkgFilePath string) {
	if app == nil || adp == nil || pkgFilePath == "" {
		return
	}
	grant := true
	if st != nil {
		grant = st.PkgGrantPerms.Peek()
		st.installMu.Lock()
		st.installQueue = append(st.installQueue, pkgFilePath)
		if st.installRunning {
			st.installMu.Unlock()
			return
		}
		st.installRunning = true
		st.installMu.Unlock()
		st.APKBusy.Set(true)
	}
	installingKey := "adb.apk_installing"
	okKey := "adb.apk_install_ok"
	errKey := "adb.apk_install_err"
	if adp.IsHDC() {
		installingKey = "hdc.hap_installing"
		okKey = "hdc.hap_install_ok"
		errKey = "hdc.hap_install_err"
	}

	runOne := func(targetPath string) {
		app.PostUI(func() {
			app.ToastInfo(app.TP(installingKey), filepath.Base(targetPath))
		})
		f, err := os.Open(targetPath)
		if err != nil {
			app.PostUI(func() { app.ToastError(app.TP(errKey), err.Error()) })
			return
		}
		defer f.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		msg, err := adp.InstallPackage(ctx, f, filepath.Base(targetPath), grant)
		app.PostUI(func() {
			if err != nil {
				app.ToastError(app.TP(errKey), err.Error())
				return
			}
			app.ToastSuccess(app.TP(okKey), filepath.Base(targetPath)+" ("+msg+")")
			if st != nil {
				st.Burst.Trigger(12 * time.Second)
				RefreshADBStudioSilent(app, tab, st, true)
			}
		})
	}

	go func() {
		if st == nil {
			runOne(pkgFilePath)
			return
		}
		for {
			st.installMu.Lock()
			if len(st.installQueue) == 0 {
				st.installRunning = false
				st.installMu.Unlock()
				app.PostUI(func() { st.APKBusy.Set(false) })
				return
			}
			nextPath := st.installQueue[0]
			st.installQueue = st.installQueue[1:]
			st.installMu.Unlock()
			runOne(nextPath)
		}
	}()
}

func renderADBStudioAppsTab(app *AppState, tab *TabSession, st *ADBStudioTabState) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		// Top APK / HAP Install & Filter Bar (Filter input mounted outside Packages.Get()!)
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(6, 12), s.Gap(8),
			s.Align(s.Center), s.Wrap(true),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				hdcMode := isHDCTab(tab)
				busy := st.APKBusy.Get()
				installBtnKey := "adb.apk_install_btn"
				exts := []string{".apk"}
				if hdcMode {
					installBtnKey = "hdc.hap_install_btn"
					exts = []string{".hap", ".hsp"}
				}
				ui.PrimaryButton(app.T(installBtnKey)).Disabled(busy).OnClick(func() {
					adp := activeDeviceAdapterForTab(tab)
					if adp == nil {
						return
					}
					app.OpenVisualFilePicker(PickerOpenFile, app.TP(installBtnKey), "", exts, func(chosen string) {
						installLocalDevicePackageAsync(app, tab, st, adp, chosen)
					})
				})
				if !hdcMode {
					ui.Checkbox(st.PkgGrantPerms, app.T("adb.apk_grant_perms"))
				}
				GhostPillButton(app.T("adb.apk_show_system"), "", st.PkgShowSystem.Get(), func() {
					st.PkgShowSystem.Update(func(v bool) bool { return !v })
					RefreshADBStudioSilent(app, tab, st, false)
				})
			})
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				filterPhKey := "adb.apk_filter_ph"
				if isHDCTab(tab) {
					filterPhKey = "hdc.hap_filter_ph"
				}
				ui.TextInput(st.PkgFilterQuery).
					Placeholder(app.T(filterPhKey)).
					Label("Device Package Filter").
					Style(s.Grow(1), s.MinWidth(180))
			})
		})

		// Selected Package / Bundle Action Bar
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			selPkg := strings.TrimSpace(st.SelectedPkg.Get())
			if selPkg == "" {
				return
			}
			hdcMode := isHDCTab(tab)
			accentHex := deviceAccentHexForTab(tab)

			ui.Row().Style(
				s.Width(s.Fill), s.Padding(6, 12), s.Gap(6),
				s.Align(s.Center), s.Wrap(true),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(selPkg).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)))
				ui.Spacer()

				runPkgOp := func(op func(context.Context, deviceWorkbenchAdapter) error, label string) {
					adp := activeDeviceAdapterForTab(tab)
					if adp == nil {
						return
					}
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
						defer cancel()
						err := op(ctx, adp)
						app.PostUI(func() {
							if err != nil {
								app.ToastError(label, err.Error())
								return
							}
							app.ToastSuccess(app.TP("adb.apk_action_ok"), selPkg+" · "+label)
							st.Burst.Trigger(10 * time.Second)
							RefreshADBStudioSilent(app, tab, st, false)
						})
					}()
				}

				SecondaryButtonSM(app.T("adb.apk_launch"), func() {
					runPkgOp(func(ctx context.Context, adp deviceWorkbenchAdapter) error {
						return adp.StartApp(ctx, selPkg)
					}, app.TP("adb.apk_launch"))
				})
				SecondaryButtonSM(app.T("adb.apk_stop"), func() {
					runPkgOp(func(ctx context.Context, adp deviceWorkbenchAdapter) error {
						return adp.ForceStopApp(ctx, selPkg)
					}, app.TP("adb.apk_stop"))
				})

				sandboxBtnKey := "adb.apk_use_runas"
				if hdcMode {
					sandboxBtnKey = "hdc.hap_open_el2"
				}
				SecondaryButtonSM(app.T(sandboxBtnKey), func() {
					adp := activeDeviceAdapterForTab(tab)
					if adp == nil {
						return
					}
					if adp.IsHDC() {
						st.PrivMode.Set("root")
						adp.SetPrivilegeContext("root", "")
						tab.Mode.Set(string(ViewModeVFS))
						vfsSess := adp.VFSSession()
						vfsSt := getOrCreateS3WorkbenchState(tab, vfsSess)
						refreshS3WorkbenchTab(app, vfsSt, vfsSess, "/data/app/el2/100/base/"+selPkg, true)
					} else {
						st.PrivMode.Set("run-as")
						st.RunAsPkg.Set(selPkg)
						adp.SetPrivilegeContext("run-as", selPkg)
						tab.Mode.Set(string(ViewModeVFS))
						vfsSess := adp.VFSSession()
						vfsSt := getOrCreateS3WorkbenchState(tab, vfsSess)
						refreshS3WorkbenchTab(app, vfsSt, vfsSess, "/data/data/"+selPkg, true)
					}
				})

				exportBtnKey := "adb.apk_export"
				exportExt := ".apk"
				if hdcMode {
					exportBtnKey = "hdc.hap_export"
					exportExt = ".hap"
				}
				SecondaryButtonSM(app.T(exportBtnKey), func() {
					adp := activeDeviceAdapterForTab(tab)
					if adp == nil {
						return
					}
					defSave := selPkg + exportExt
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						defSave = filepath.Join(home, defSave)
					}
					app.OpenVisualFilePicker(PickerSaveFile, app.TP(exportBtnKey), defSave, []string{exportExt}, func(dest string) {
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
							defer cancel()
							rc, err := adp.OpenAppReadStream(ctx, selPkg)
							if err == nil {
								defer rc.Close()
								var outF *os.File
								outF, err = os.Create(dest)
								if err == nil {
									_, err = io.Copy(outF, rc)
									_ = outF.Close()
								}
							}
							app.PostUI(func() {
								if err != nil {
									app.ToastError(app.TP(exportBtnKey), err.Error())
									return
								}
								app.ToastSuccess(app.TP(exportBtnKey), dest)
							})
						}()
					})
				})

				SecondaryButtonSM(app.T("adb.apk_clear"), func() {
					app.RequestConfirmDialog(ConfirmRequest{
						Title:        app.TP("adb.apk_clear_title"),
						Message:      fmt.Sprintf(app.TP("adb.apk_clear_msg_fmt"), selPkg),
						Severity:     dialog.SeverityWarning,
						ConfirmLabel: app.TP("adb.apk_clear"),
						OnConfirm: func() {
							runPkgOp(func(ctx context.Context, adp deviceWorkbenchAdapter) error {
								return adp.ClearAppData(ctx, selPkg)
							}, app.TP("adb.apk_clear"))
						},
					})
				})

				uninstBtnKey := "adb.apk_uninstall"
				uninstTitleKey := "adb.apk_uninstall_title"
				uninstMsgKey := "adb.apk_uninstall_msg_fmt"
				if hdcMode {
					uninstBtnKey = "hdc.hap_uninstall"
					uninstTitleKey = "hdc.hap_uninstall_title"
					uninstMsgKey = "hdc.hap_uninstall_msg"
				}
				SecondaryButtonSM(app.T(uninstBtnKey), func() {
					app.RequestConfirmDialog(ConfirmRequest{
						Title:        app.TP(uninstTitleKey),
						Message:      fmt.Sprintf(app.TP(uninstMsgKey), selPkg),
						Severity:     dialog.SeverityDanger,
						ConfirmLabel: app.TP(uninstBtnKey),
						OnConfirm: func() {
							runPkgOp(func(ctx context.Context, adp deviceWorkbenchAdapter) error {
								return adp.UninstallApp(ctx, selPkg)
							}, app.TP(uninstBtnKey))
						},
					})
				})
			})
		})

		// Persistent Outer ScrollView for Package / Bundle Rows
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				pkgs := st.Packages.Get()
				q := strings.ToLower(strings.TrimSpace(st.PkgFilterQuery.Get()))
				sel := st.SelectedPkg.Get()
				accentHex := deviceAccentHexForTab(tab)

				ui.Column().Style(s.Padding(8, 12), s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, pItem := range pkgs {
						p := pItem
						if q != "" && !strings.Contains(strings.ToLower(p.PackageName), q) && !strings.Contains(strings.ToLower(p.APKPath), q) {
							continue
						}
						isSel := sel == p.PackageName
						bg := s.Palette.Surface
						border := s.Palette.Border
						if isSel {
							border = s.Hex(accentHex)
						}
						ui.Row().
							Label("Device Pkg: "+p.PackageName).
							OnClick(func() { st.SelectedPkg.Set(p.PackageName) }).
							Style(
								s.Padding(7, 10), s.Radius(4), s.Gap(10),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(bg),
								s.BorderWidth(1), s.BorderColor(border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer), s.Width(s.Fill),
							).
							Children(func() {
								ui.Column().Style(s.Gap(2), s.MinWidth(0), s.Grow(1)).Children(func() {
									ui.Text(p.PackageName).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
									if p.APKPath != "" {
										ui.Text(p.APKPath).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									}
								})
								tag := "USER"
								tagCol := accentHex
								if p.IsSystem {
									tag = "SYSTEM"
									tagCol = "#64748b"
								}
								ui.Text(tag).Style(s.Font("monospace"), s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Hex(tagCol)), s.Shrink(0))
							})
					}
				})
			})
		})
	})
}

func renderADBStudioForwardsTab(app *AppState, tab *TabSession, st *ADBStudioTabState) {
	// Persistent Outer ScrollView; form inputs stay mounted outside Forwards.Get() & Processes.Get()!
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12, 14), s.Gap(12), s.Width(s.Fill)).Children(func() {
			accentHex := deviceAccentHexForTab(tab)

			// 1. Add Port Rule Form Card (permanently mounted!)
			ui.Column().Style(
				s.Padding(10, 12), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Text(func() string { return app.T("adb.fwd_title") }).
					Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)))

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.Column().Style(s.Gap(3), s.Width(205)).Children(func() {
							ui.Text(app.T("adb.fwd_dir_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.SelectNamed(st.FwdDirection, []string{"forward", "reverse"}, func(v string) string {
								if v == "reverse" {
									return app.T("adb.fwd_dir_reverse")
								}
								return app.T("adb.fwd_dir_forward")
							}).Style(s.Width(s.Fill))
						})
					})
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						fwdLbl := "ADB Forward Local"
						if isHDCTab(tab) {
							fwdLbl = "HDC Forward Local"
						}
						ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(145)).Children(func() {
							ui.Text(app.T("adb.fwd_local_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(st.FwdLocalSpec).Placeholder(app.T("adb.fwd_local_ph")).Label(fwdLbl).Style(s.Width(s.Fill))
						})
					})
					if !isHDCTab(tab) {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							ui.Column().Style(s.Gap(3), s.Width(160)).Children(func() {
								ui.Text(app.T("adb.fwd_target_type")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								ui.SelectNamed(st.FwdTargetType, []string{"tcp", "localabstract", "localfilesystem"}, func(v string) string {
									switch v {
									case "localabstract":
										return app.T("adb.fwd_type_abstract")
									case "localfilesystem":
										return app.T("adb.fwd_type_filesystem")
									default:
										return app.T("adb.fwd_type_tcp")
									}
								}).Style(s.Width(s.Fill))
							})
						})
					}
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						tType := st.FwdTargetType.Get()
						ph := app.T("adb.fwd_remote_ph")
						if !isHDCTab(tab) && tType != "tcp" {
							ph = app.T("adb.fwd_remote_sock_ph")
						}
						ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(155)).Children(func() {
							ui.Text(app.T("adb.fwd_remote_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(st.FwdRemoteSpec).Placeholder(ph).Label("Device Forward Remote").Style(s.Width(s.Fill))
						})
					})
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.PrimaryButton(app.T("adb.fwd_add_btn")).OnClick(func() {
							adp := activeDeviceAdapterForTab(tab)
							if adp == nil {
								return
							}
							dir := st.FwdDirection.Peek()
							tType := st.FwdTargetType.Peek()
							if isHDCTab(tab) {
								tType = "tcp"
							}
							var loc, rem string
							if dir == "reverse" {
								loc = normalizeDeviceForwardSpec(st.FwdRemoteSpec.Peek(), tType, false)
								rem = normalizeDeviceForwardSpec(st.FwdLocalSpec.Peek(), "tcp", true)
							} else {
								loc = normalizeDeviceForwardSpec(st.FwdLocalSpec.Peek(), "tcp", true)
								rem = normalizeDeviceForwardSpec(st.FwdRemoteSpec.Peek(), tType, false)
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
								defer cancel()
								err := adp.AddForward(ctx, dir, loc, rem)
								app.PostUI(func() {
									if err != nil {
										app.ToastError(app.TP("adb.fwd_title"), err.Error())
										return
									}
									app.ToastSuccess(app.TP("adb.fwd_title"), dir+": "+loc+" <-> "+rem)
									st.Burst.Trigger(10 * time.Second)
									RefreshADBStudioSilent(app, tab, st, false)
								})
							}()
						})
					})
				})

				// Quick-Pick Common Debug Port Pills (1-click port fill without typing protocol prefixes)
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					curRem := strings.TrimSpace(st.FwdRemoteSpec.Get())
					curType := st.FwdTargetType.Get()
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("adb.fwd_common_ports")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						for _, pNum := range []string{"8080", "3000", "5173", "8000", "8443"} {
							portVal := pNum
							GhostPillButton(portVal, "TCP "+portVal, curType == "tcp" && curRem == portVal, func() {
								st.FwdTargetType.Set("tcp")
								st.FwdLocalSpec.Set(portVal)
								st.FwdRemoteSpec.Set(portVal)
							})
						}
						if !isHDCTab(tab) {
							GhostPillButton("9222 (WebView)", "localabstract:chrome_devtools_remote", curType == "localabstract" && curRem == "chrome_devtools_remote", func() {
								st.FwdDirection.Set("forward")
								st.FwdTargetType.Set("localabstract")
								st.FwdLocalSpec.Set("9222")
								st.FwdRemoteSpec.Set("chrome_devtools_remote")
							})
						}
					})
				})

				// Active Rules List
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					rules := st.Forwards.Get()
					if len(rules) == 0 {
						ui.Text(app.T("adb.fwd_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						for _, rItem := range rules {
							r := rItem
							arrow := " -> "
							copyAddr := extractLocalTCPPortForCopy(r.Local)
							if r.Direction == "reverse" {
								arrow = " <- "
								copyAddr = extractLocalTCPPortForCopy(r.Remote)
							}
							ui.Row().Style(
								s.Padding(6, 10), s.Radius(4),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(fmt.Sprintf("[%s] %s%s%s", strings.ToUpper(r.Direction), r.Local, arrow, r.Remote)).
									Style(s.Font("monospace"), s.FontSize(11.5))
								ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
									if copyAddr != "" {
										GhostPillButton(app.T("adb.fwd_copy_local"), copyAddr, false, func() {
											app.CopyTextToClipboard(copyAddr)
											app.ToastSuccess(app.TP("adb.fwd_copy_local"), copyAddr)
										})
									}
									SecondaryButtonSM(app.T("adb.fwd_remove_btn"), func() {
										adp := activeDeviceAdapterForTab(tab)
										if adp == nil {
											return
										}
										go func() {
											ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
											defer cancel()
											err := adp.RemoveForward(ctx, r.Direction, r.Local, r.Remote)
											app.PostUI(func() {
												if err != nil {
													app.ToastError(app.TP("adb.fwd_title"), err.Error())
													return
												}
												RefreshADBStudioSilent(app, tab, st, false)
											})
										}()
									})
								})
							})
						}
					})
				})
			})

			// 2. Running Device Processes Card (Filter input permanently mounted!)
			ui.Column().Style(
				s.Padding(10, 12), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("adb.proc_title") }).
						Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(accentHex)))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.TextInput(st.ProcFilter).Placeholder(app.T("adb.proc_filter_ph")).Label("Device Process Filter").Style(s.Width(285))
					})
				})

				ui.Dynamic(func() {
					procs := st.Processes.Get()
					q := strings.ToLower(strings.TrimSpace(st.ProcFilter.Get()))
					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						shown := 0
						for _, pr := range procs {
							if q != "" &&
								!strings.Contains(strings.ToLower(pr.Command), q) &&
								!strings.Contains(strings.ToLower(pr.User), q) &&
								!strings.Contains(fmt.Sprint(pr.PID), q) {
								continue
							}
							shown++
							if shown > 200 {
								break
							}
							p := pr
							ui.Row().Style(
								s.Padding(4, 8), s.Radius(3), s.Gap(10),
								s.Align(s.Center), s.Background(s.Palette.Background),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(fmt.Sprintf("%6d", p.PID)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Text(fmt.Sprintf("%-10s", p.User)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Text(fmt.Sprintf("%5s%%  %6d MB", p.CPUPct, p.MemKib/1024)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Text(p.Command).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
							})
						}
					})
				})
			})
		})
	})
}
