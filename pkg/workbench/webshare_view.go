/**
 * @file webshare_view.go
 * @brief Workbench controller & overflow-proof UI card for Live Host OS Computer Screen Web Sharing (`pkg/webshare`),
 *        supporting asynchronous Wayland `xdg-desktop-portal` (`org.freedesktop.portal.ScreenCast`) screen-recording permission
 *        dialogs + PipeWire streaming, pure-Go X11 multi-monitor capture, Windows `.NET CopyFromScreen`, and macOS `screencapture`.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"strconv"
	"strings"
	"sync"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/remotedesk"
	"myterm/pkg/webshare"
)

// webShareTargetSnap caches non-reactive values mirrored from the UI thread so background MJPEG
// capture goroutines never read `ui.Signal` instances concurrently with the UI thread.
type webShareTargetSnap struct {
	mu          sync.RWMutex
	sourceMode  string
	tabTitle    string
	desktopSess remotedesk.DesktopSession
	win         *mygo.Window
}

// WebShareUIState holds reactive controls and telemetry for Live Computer Screen Web Sharing.
type WebShareUIState struct {
	BindAddr    *ui.Signal[string]
	AccessPIN   *ui.Signal[string]
	SourceMode  *ui.Signal[string] // Default "screen:primary" (Host OS Computer Screen!), "screen:all", "screen:0".., "window", "session"
	Monitors    *ui.Signal[[]webshare.HostDisplay]
	FPS         *ui.Signal[string]
	Authorizing *ui.Signal[bool]
	Running     *ui.Signal[bool]
	Paused      *ui.Signal[bool]
	ShareURL    *ui.Signal[string]
	ViewerBadge *ui.Signal[string]
	ErrorText   *ui.Signal[string]
	Status      *ui.Signal[string]

	capturer *webshare.HostScreenCapturer
	snap     webShareTargetSnap
}

// NewWebShareUIState constructs default controls for live computer screen web streaming,
// defaulting to `"screen:primary"` (sharing the user's full computer desktop across all apps).
func NewWebShareUIState() *WebShareUIState {
	capEngine := webshare.NewHostScreenCapturer()
	return &WebShareUIState{
		BindAddr:    ui.NewSignal("0.0.0.0:8788"),
		AccessPIN:   ui.NewSignal(""),
		SourceMode:  ui.NewSignal("screen:primary"),
		Monitors:    ui.NewSignalFunc([]webshare.HostDisplay{}, nil),
		FPS:         ui.NewSignal("12"),
		Authorizing: ui.NewSignal(false),
		Running:     ui.NewSignal(false),
		Paused:      ui.NewSignal(false),
		ShareURL:    ui.NewSignal(""),
		ViewerBadge: ui.NewSignal(""),
		ErrorText:   ui.NewSignal(""),
		Status:      ui.NewSignal(""),
		capturer:    capEngine,
	}
}

// RefreshHostMonitors enumerates true physical computer monitor pixel bounds via `webshare.DiscoverOSMonitors()`
// first (preventing HiDPI 125%/150%/200% logical-DIP cropping), falling back to `mygo.Screen.Displays()` scaled by
// `ScaleFactor` only when native OS monitor discovery is unavailable.
func (a *AppState) RefreshHostMonitors() []webshare.HostDisplay {
	if a == nil {
		return nil
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	list := webshare.DiscoverOSMonitors()
	if len(list) == 0 && mygo.App.IsReady() {
		for idx, d := range mygo.Screen.Displays() {
			name := strings.TrimSpace(d.Label)
			if name == "" {
				name = fmt.Sprintf("Display %d", idx+1)
			}
			sf := float64(d.ScaleFactor)
			if sf < 1.0 {
				sf = 1.0
			}
			px := int(float64(d.Bounds.X)*sf + 0.5)
			py := int(float64(d.Bounds.Y)*sf + 0.5)
			pw := int(float64(d.Bounds.Width)*sf + 0.5)
			ph := int(float64(d.Bounds.Height)*sf + 0.5)
			list = append(list, webshare.HostDisplay{
				ID:      fmt.Sprintf("screen:%d", idx),
				Index:   idx,
				Name:    name,
				Bounds:  image.Rect(px, py, px+pw, py+ph),
				Primary: d.Primary,
			})
		}
	}
	if a.WebShareUI.capturer != nil && len(list) > 0 {
		a.WebShareUI.capturer.UpdateDisplays(list)
	}
	a.WebShareUI.Monitors.Set(list)
	return list
}

// SyncWebShareTargetFromUI mirrors the current window, active tab title, and active DesktopSession
// into a mutex-guarded snapshot. Must be called from the UI thread (or test setup thread).
func (a *AppState) SyncWebShareTargetFromUI(reactiveTrack bool) {
	if a == nil || a.WebShareUI == nil {
		return
	}
	var mode, title string
	var ds remotedesk.DesktopSession

	if reactiveTrack {
		mode = a.WebShareUI.SourceMode.Get()
		_ = a.ActiveTabID.Get()
		if tab := a.ActiveTab(); tab != nil {
			_ = tab.SessionRev.Get()
			title = tab.Title.Get()
			if d, ok := tab.Session().(remotedesk.DesktopSession); ok {
				ds = d
			}
		}
	} else {
		mode = a.WebShareUI.SourceMode.Peek()
		activeID := a.ActiveTabID.Peek()
		for _, tab := range a.Tabs.Peek() {
			if tab.ID == activeID {
				title = tab.Title.Peek()
				if d, ok := tab.Session().(remotedesk.DesktopSession); ok {
					ds = d
				}
				break
			}
		}
	}

	win := a.Window()
	a.WebShareUI.snap.mu.Lock()
	a.WebShareUI.snap.sourceMode = mode
	a.WebShareUI.snap.tabTitle = title
	a.WebShareUI.snap.desktopSess = ds
	a.WebShareUI.snap.win = win
	a.WebShareUI.snap.mu.Unlock()
}

// CopyTextToClipboard safely writes text to the OS clipboard via MyGo native Clipboard & bound UI Context.
func (a *AppState) CopyTextToClipboard(text string) {
	if a == nil || text == "" {
		return
	}
	a.RecordLocalTextFromRemoteOrApp(text)
	if mygo.App.IsReady() {
		mygo.Clipboard.WriteText(text)
	}
	a.postMu.RLock()
	ctx := a.uiCtx
	a.postMu.RUnlock()
	if ctx != nil {
		a.PostUI(func() {
			ctx.Clipboard().SetText(text)
		})
	}
}

func imageToRGBA(src image.Image) *image.RGBA {
	if src == nil {
		return nil
	}
	if rgba, ok := src.(*image.RGBA); ok {
		return rgba
	}
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)
	return dst
}

// CaptureLiveRawPresentationFrame captures the physical Host OS Computer Screen (default `"screen:primary"`,
// `"screen:all"`, `"screen:0"`...), or optionally only the myterm window (`"window"`) or active session (`"session"`).
// Safe to invoke from background streaming goroutines with zero `ui.Signal` data races.
func (a *AppState) CaptureLiveRawPresentationFrame(jpegQuality int) ([]byte, *image.RGBA, int, int, string, error) {
	mode := "screen:primary"
	var tabTitle string
	var ds remotedesk.DesktopSession
	var win *mygo.Window
	var capEngine *webshare.HostScreenCapturer

	if a != nil && a.WebShareUI != nil {
		capEngine = a.WebShareUI.capturer
		a.WebShareUI.snap.mu.RLock()
		if a.WebShareUI.snap.sourceMode != "" {
			mode = a.WebShareUI.snap.sourceMode
		}
		tabTitle = a.WebShareUI.snap.tabTitle
		ds = a.WebShareUI.snap.desktopSess
		win = a.WebShareUI.snap.win
		a.WebShareUI.snap.mu.RUnlock()
	}

	// 1. Live Host OS Computer Screen mode ("screen:primary", "screen:all", "screen:<idx>")
	if strings.HasPrefix(mode, "screen") && capEngine != nil {
		jpg, rgba, w, h, screenLabel, err := capEngine.Capture(mode, jpegQuality)
		if err == nil && (len(jpg) > 0 || rgba != nil) {
			return jpg, rgba, w, h, screenLabel, nil
		}
		// In a real desktop window on Wayland (where permission was denied or PipeWire plugin is missing),
		// report the error cleanly rather than silently capturing myterm's own window!
		if win != nil && err != nil {
			return nil, nil, 0, 0, a.TP("webshare.not_ready"), err
		}
	}

	fullTitle := a.TP("webshare.win_frame_title")
	if tabTitle != "" {
		fullTitle = "myterm — " + tabTitle
	}

	// 2. Active session-only mode
	if mode == "session" {
		if ds != nil {
			if snap := ds.SnapshotRGBA(); snap != nil && snap.Bounds().Dx() > 0 {
				b := snap.Bounds()
				return nil, snap, b.Dx(), b.Dy(), ds.DesktopTitle(), nil
			}
		}
	}

	// 3. myterm Window mode (or headless test fallback when no physical OS monitor exists)
	if win != nil && mode == "window" {
		if pngBytes, err := win.CapturePage(); err == nil && len(pngBytes) > 0 {
			if decoded, dErr := png.Decode(bytes.NewReader(pngBytes)); dErr == nil {
				rgba := imageToRGBA(decoded)
				b := rgba.Bounds()
				return nil, rgba, b.Dx(), b.Dy(), fullTitle, nil
			}
		}
	}

	if ds != nil {
		if snap := ds.SnapshotRGBA(); snap != nil && snap.Bounds().Dx() > 0 {
			b := snap.Bounds()
			return nil, snap, b.Dx(), b.Dy(), ds.DesktopTitle(), nil
		}
	}
	banner := remotedesk.DefaultWorkbenchBannerFrame()
	b := banner.Bounds()
	return nil, banner, b.Dx(), b.Dy(), fullTitle, nil
}

// CaptureLivePresentationFrame returns an `*image.RGBA` snapshot of the selected screen share source.
func (a *AppState) CaptureLivePresentationFrame() (*image.RGBA, string, error) {
	jpg, rgba, _, _, title, err := a.CaptureLiveRawPresentationFrame(80)
	if err != nil {
		return nil, title, err
	}
	if rgba != nil {
		return rgba, title, nil
	}
	if len(jpg) > 0 {
		if img, dErr := webshareDecodeJPEGToRGBA(jpg); dErr == nil {
			return img, title, nil
		}
	}
	return remotedesk.DefaultWorkbenchBannerFrame(), title, nil
}

func webshareDecodeJPEGToRGBA(jpg []byte) (*image.RGBA, error) {
	img, _, err := image.Decode(bytes.NewReader(jpg))
	if err != nil {
		return nil, err
	}
	return imageToRGBA(img), nil
}

// ApplyWebShareSourceModeLive hot-switches the active Web Screen Share capture target (`screen:*`, `window`, `session`)
// and pushes an immediate frame update to connected MJPEG viewers without restarting the HTTP listener.
func (a *AppState) ApplyWebShareSourceModeLive() {
	if a == nil {
		return
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	ws := a.WebShareUI
	a.SyncWebShareTargetFromUI(false)
	if !ws.Running.Peek() {
		return
	}
	mode := ws.SourceMode.Peek()
	if strings.HasPrefix(mode, "screen") && webshare.IsWaylandSession() && ws.capturer != nil && !ws.capturer.IsWaylandPortalActive() {
		if ws.Authorizing.Peek() {
			return
		}
		ws.Authorizing.Set(true)
		a.StatusBanner.Set(a.TP("webshare.auth_hint"))
		capEngine := ws.capturer
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
			err := capEngine.PrepareSession(ctx, mode, 78)
			cancel()
			a.PostUI(func() {
				ws.Authorizing.Set(false)
				if err != nil {
					ws.ErrorText.Set(err.Error())
					return
				}
				ws.ErrorText.Set("")
				if a.WebStreamer != nil {
					a.WebStreamer.RefreshNow()
				}
			})
		}()
		return
	}
	if ws.capturer != nil && strings.HasPrefix(mode, "screen") {
		ws.capturer.RefreshDisplays()
	}
	if a.WebStreamer != nil {
		a.WebStreamer.RefreshNow()
	}
}

// ApplyWebShareFPSLive hot-updates the live Web Screen Share frame rate without restarting the HTTP listener.
func (a *AppState) ApplyWebShareFPSLive(fps int) {
	if a == nil {
		return
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	if fps < 1 {
		fps = 1
	} else if fps > 30 {
		fps = 30
	}
	a.WebShareUI.FPS.Set(strconv.Itoa(fps))
	if a.WebStreamer != nil && a.WebStreamer.IsRunning() {
		a.WebStreamer.SetFPS(fps)
	}
}

// RebindWebScreenShareLive hot-rebinds the running Web Screen Share HTTP listener while preserving the share token,
// PIN, pause state, and active OS screen capture stream.
func (a *AppState) RebindWebScreenShareLive(copyURL bool) error {
	if a == nil || a.WebStreamer == nil || !a.WebStreamer.IsRunning() {
		return nil
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	ws := a.WebShareUI
	bind := strings.TrimSpace(ws.BindAddr.Peek())
	if bind == "" {
		bind = "0.0.0.0:8788"
	}
	shareURL, err := a.WebStreamer.Rebind(bind, false)
	if err != nil {
		ws.ErrorText.Set(err.Error())
		if a.StatusBanner != nil {
			a.StatusBanner.Set("Web Share error: " + err.Error())
		}
		return err
	}
	ws.ErrorText.Set("")
	ws.ShareURL.Set(shareURL)
	ws.Status.Set(shareURL)
	if copyURL {
		a.CopyTextToClipboard(shareURL)
		if a.StatusBanner != nil {
			a.StatusBanner.Set(fmt.Sprintf(a.TP("webshare.sharing_url_fmt"), shareURL))
		}
	}
	return nil
}

// RequestStartWebScreenShareAsync initiates screen sharing without blocking the UI thread:
// on Wayland (`xdg-desktop-portal` `org.freedesktop.portal.ScreenCast`), it asynchronously opens the
// system Screen Recording Permission & Monitor Picker dialog before starting the HTTP stream.
func (a *AppState) RequestStartWebScreenShareAsync() {
	if a == nil {
		return
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	ws := a.WebShareUI
	if ws.Authorizing.Peek() {
		return
	}
	ws.ErrorText.Set("")
	a.RefreshHostMonitors()
	a.SyncWebShareTargetFromUI(false)

	mode := ws.SourceMode.Peek()
	if strings.HasPrefix(mode, "screen") && webshare.IsWaylandSession() && ws.capturer != nil && !ws.capturer.IsWaylandPortalActive() {
		ws.Authorizing.Set(true)
		a.StatusBanner.Set(a.TP("webshare.auth_hint"))
		capEngine := ws.capturer
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
			err := capEngine.PrepareSession(ctx, mode, 78)
			cancel()
			a.PostUI(func() {
				ws.Authorizing.Set(false)
				if err != nil {
					ws.Running.Set(false)
					ws.ErrorText.Set(err.Error())
					a.StatusBanner.Set(fmt.Sprintf(a.TP("webshare.err_start_fmt"), err.Error()))
					return
				}
				_, _ = a.StartWebScreenShare()
			})
		}()
		return
	}
	_, _ = a.StartWebScreenShare()
}

// ReselectWaylandScreenShare resets the active Wayland Portal stream and re-opens the OS screen selection dialog.
func (a *AppState) ReselectWaylandScreenShare() {
	if a == nil || a.WebShareUI == nil || a.WebShareUI.capturer == nil {
		return
	}
	wasRunning := a.WebShareUI.Running.Peek()
	if wasRunning {
		a.StopWebScreenShare()
	}
	a.WebShareUI.capturer.ResetWaylandSelection()
	a.RequestStartWebScreenShareAsync()
}

// StartWebScreenShare starts the Live live computer screen HTTP MJPEG server and copies the URL.
func (a *AppState) StartWebScreenShare() (string, error) {
	if a.WebStreamer == nil {
		a.WebStreamer = webshare.NewStreamer()
	}
	if a.WebShareUI == nil {
		a.WebShareUI = NewWebShareUIState()
	}
	a.RefreshHostMonitors()
	a.SyncWebShareTargetFromUI(false)

	ws := a.WebShareUI
	ws.ErrorText.Set("")
	fps, _ := strconv.Atoi(strings.TrimSpace(ws.FPS.Peek()))
	if fps <= 0 {
		fps = 12
	}

	// Verify OS screen permission synchronously if called directly on Wayland without pre-authorization
	mode := ws.SourceMode.Peek()
	if a.Window() != nil && strings.HasPrefix(mode, "screen") && webshare.IsWaylandSession() && ws.capturer != nil && !ws.capturer.IsWaylandPortalActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		pErr := ws.capturer.PrepareSession(ctx, mode, 78)
		cancel()
		if pErr != nil {
			ws.Running.Set(false)
			ws.ErrorText.Set(pErr.Error())
			a.StatusBanner.Set(fmt.Sprintf(a.TP("webshare.err_auth_fmt"), pErr.Error()))
			return "", pErr
		}
	}

	shareURL, err := a.WebStreamer.Start(webshare.Config{
		BindAddr:          strings.TrimSpace(ws.BindAddr.Peek()),
		AllowPortFallback: true,
		FPS:               fps,
		JPEGQuality:       78,
		AccessPIN:         strings.TrimSpace(ws.AccessPIN.Peek()),
		Title:             a.TP("webshare.live_title"),
		RawProvider:       a.CaptureLiveRawPresentationFrame,
		Provider:          a.CaptureLivePresentationFrame,
	})
	if err != nil {
		a.PromptPrivilegeElevationIfDenied(err, "Web Screen Share", "cap_net_bind_service+ep", nil)
		ws.Running.Set(false)
		ws.Paused.Set(false)
		ws.ErrorText.Set(err.Error())
		ws.Status.Set("WebShare error: " + err.Error())
		a.StatusBanner.Set("Web Share error: " + err.Error())
		return "", err
	}

	st := a.WebStreamer.Stats()
	ws.Running.Set(true)
	ws.Paused.Set(false)
	ws.BindAddr.Set(st.ListenAddr)
	ws.ShareURL.Set(shareURL)
	ws.ViewerBadge.Set(fmt.Sprintf("%d×%d · %d FPS · Viewers: %d", st.Width, st.Height, st.FPS, st.ActiveViewers))
	ws.Status.Set(shareURL)
	a.CopyTextToClipboard(shareURL)
	a.StatusBanner.Set(fmt.Sprintf(a.TP("webshare.sharing_url_fmt"), shareURL))
	return shareURL, nil
}

// TogglePauseWebScreenShare pauses or resumes live computer screen updates (live screen stream pause/resume toggle).
func (a *AppState) TogglePauseWebScreenShare() bool {
	if a == nil || a.WebStreamer == nil || !a.WebStreamer.IsRunning() {
		return false
	}
	next := !a.WebStreamer.IsPaused()
	a.WebStreamer.SetPaused(next)
	if a.WebShareUI != nil {
		a.WebShareUI.Paused.Set(next)
	}
	if next {
		a.StatusBanner.Set(a.TP("webshare.paused_banner"))
	} else {
		a.StatusBanner.Set(a.TP("webshare.resumed_banner"))
	}
	return next
}

// StopWebScreenShare stops the live HTTP computer screen share server and releases OS capture resources.
func (a *AppState) StopWebScreenShare() {
	if a.WebStreamer != nil {
		a.WebStreamer.Stop()
	}
	if a.WebShareUI != nil {
		if a.WebShareUI.capturer != nil {
			a.WebShareUI.capturer.Close()
		}
		a.WebShareUI.Authorizing.Set(false)
		a.WebShareUI.Running.Set(false)
		a.WebShareUI.Paused.Set(false)
		a.WebShareUI.ShareURL.Set("")
		a.WebShareUI.ViewerBadge.Set("")
		a.WebShareUI.Status.Set("")
	}
}

// RotateWebScreenShareURL rotates the share token and copies the new URL to clipboard.
func (a *AppState) RotateWebScreenShareURL() string {
	if a.WebStreamer == nil || !a.WebStreamer.IsRunning() {
		return ""
	}
	newURL := a.WebStreamer.RotateToken()
	if a.WebShareUI != nil {
		a.WebShareUI.ShareURL.Set(newURL)
		a.WebShareUI.Status.Set(newURL)
	}
	a.CopyTextToClipboard(newURL)
	a.StatusBanner.Set("Reset Web Share URL -> " + newURL)
	return newURL
}

func (a *AppState) webShareSourceOptions(mons []webshare.HostDisplay) []string {
	opts := []string{"screen:primary", "screen:all"}
	if len(mons) > 1 {
		for _, m := range mons {
			opts = append(opts, fmt.Sprintf("screen:%d", m.Index))
		}
	}
	opts = append(opts, "window", "session")
	return opts
}

func (a *AppState) webShareSourceLabel(v string, mons []webshare.HostDisplay) string {
	switch v {
	case "screen:primary":
		if webshare.IsWaylandSession() {
			return a.TP("webshare.src_screen_primary") + " (Wayland Portal)"
		}
		for _, m := range mons {
			if m.Primary && m.Bounds.Dx() > 0 {
				return fmt.Sprintf("%s (%d×%d)", a.TP("webshare.src_screen_primary"), m.Bounds.Dx(), m.Bounds.Dy())
			}
		}
		if len(mons) == 1 && mons[0].Bounds.Dx() > 0 {
			return fmt.Sprintf("%s (%d×%d)", a.TP("webshare.src_screen_primary"), mons[0].Bounds.Dx(), mons[0].Bounds.Dy())
		}
		return a.TP("webshare.src_screen_primary")
	case "screen:all":
		return a.TP("webshare.src_screen_all")
	case "window":
		return a.TP("webshare.src_window")
	case "session":
		return a.TP("webshare.src_session")
	default:
		if strings.HasPrefix(v, "screen:") {
			idx, err := strconv.Atoi(strings.TrimPrefix(v, "screen:"))
			if err == nil {
				for _, m := range mons {
					if m.Index == idx {
						return fmt.Sprintf(a.TP("webshare.display_named"), idx+1, m.Label())
					}
				}
				return fmt.Sprintf(a.TP("webshare.display_idx"), idx+1)
			}
		}
		return a.TP("webshare.src_screen_primary")
	}
}

// RenderWebScreenShareCard renders the overflow-proof Live Computer Screen Web Share card.
func RenderWebScreenShareCard(app *AppState) {
	if app.WebShareUI == nil {
		app.WebShareUI = NewWebShareUIState()
	}
	ws := app.WebShareUI
	c := ui.Current()

	if len(ws.Monitors.Peek()) == 0 {
		app.RefreshHostMonitors()
	}

	ui.Effect(func() {
		app.SyncWebShareTargetFromUI(true)
	})

	var poll func()
	var stopPoll func()
	poll = func() {
		stopPoll = c.After(1500*time.Millisecond, func() {
			if app.WebStreamer != nil && app.WebStreamer.IsRunning() {
				st := app.WebStreamer.Stats()
				stateTag := ""
				if st.Paused {
					stateTag = "PAUSED · "
				}
				badge := fmt.Sprintf("%s%d×%d · %d FPS · Viewers: %d", stateTag, st.Width, st.Height, st.FPS, st.ActiveViewers)
				if ws.ViewerBadge.Peek() != badge {
					ws.ViewerBadge.Set(badge)
				}
			}
			poll()
		})
	}
	poll()
	var cancelBindDebounce func()
	ui.OnCleanup(func() {
		if stopPoll != nil {
			stopPoll()
		}
		if cancelBindDebounce != nil {
			cancelBindDebounce()
		}
	})

	RenderToolkitCollapsibleSection(
		app,
		"webshare",
		IconDisplay,
		func() string { return app.T("webshare.title") },
		func() bool { return ws.Running.Get() },
		func() {
			busy := ws.Authorizing.Get()
			running := ws.Running.Get()
			lbl := app.T("webshare.start")
			if busy {
				lbl = app.T("webshare.authorizing")
			} else if running {
				lbl = app.T("webshare.stop")
			}
			RenderToolkitServiceSwitch(lbl, running, busy, func(next bool) {
				if next {
					app.RequestStartWebScreenShareAsync()
				} else {
					app.StopWebScreenShare()
				}
			})
		},
		nil,
		func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				mons := ws.Monitors.Get()
				opts := app.webShareSourceOptions(mons)
				ui.SelectNamed(ws.SourceMode, opts, func(v string) string {
					return app.webShareSourceLabel(v, mons)
				}).OnChange(func() {
					app.ApplyWebShareSourceModeLive()
				}).Style(s.Width(s.Fill), s.MinWidth(0))
			})

			ui.Row().Style(s.Gap(6), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.TextInput(ws.BindAddr).
					Placeholder("0.0.0.0:8788").
					OnChange(func() {
						if cancelBindDebounce != nil {
							cancelBindDebounce()
							cancelBindDebounce = nil
						}
						if ws.Running.Peek() && isValidDebouncedBindAddr(ws.BindAddr.Peek()) {
							cancelBindDebounce = c.After(550*time.Millisecond, func() {
								cancelBindDebounce = nil
								if ws.Running.Peek() {
									_ = app.RebindWebScreenShareLive(false)
								}
							})
						}
					}).
					OnSubmit(func() {
						if cancelBindDebounce != nil {
							cancelBindDebounce()
							cancelBindDebounce = nil
						}
						if ws.Running.Peek() {
							_ = app.RebindWebScreenShareLive(true)
						}
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
				PasswordInputWithEye(app, ws.AccessPIN, PasswordInputOptions{
					Placeholder: app.T("webshare.pin_ph"),
					Font:        "monospace",
					FontSize:    11,
					Height:      28,
					OnChange: func() {
						if app.WebStreamer != nil {
							app.WebStreamer.UpdateAccessPIN(ws.AccessPIN.Peek())
						}
					},
					OnSubmit: func() {
						if app.WebStreamer != nil {
							app.WebStreamer.UpdateAccessPIN(ws.AccessPIN.Peek())
						}
					},
					OuterStyle: []s.Attr{s.Width(112), s.Shrink(0)},
				})
			})

			ui.Show(ws.Authorizing, func() {
				ui.Box().Style(
					s.Width(s.Fill),
					s.Padding(6, 8),
					s.Radius(3),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Accent),
				).Children(func() {
					ui.Text(func() string { return app.T("webshare.auth_hint") }).
						Style(s.FontSize(10), s.TextColor(s.Palette.Accent))
				})
			})

			ui.Show(func() bool { return ws.ErrorText.Get() != "" }, func() {
				ui.Box().Style(
					s.Width(s.Fill),
					s.Padding(6, 8),
					s.Radius(3),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Warning),
				).Children(func() {
					ui.Text(ws.ErrorText).
						Style(s.FontSize(10), s.TextColor(s.Palette.Warning))
				})
			})

			ui.Show(ws.Running, func() {
				ui.Column().Style(
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Padding(6, 8),
					s.Gap(5),
					s.Radius(3),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Success),
				).Children(func() {
					ui.Text(ws.ShareURL).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.TextColor(s.Palette.Success),
						s.SingleLine(true),
						s.Width(s.Fill),
						s.MinWidth(0),
					)
					ui.Text(ws.ViewerBadge).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
						s.Width(s.Fill),
						s.MinWidth(0),
					)
					ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						GhostPillButton(app.T("webshare.copy_url"), "Copy URL", true, func() {
							app.CopyTextToClipboard(ws.ShareURL.Peek())
							app.StatusBanner.Set("Copied Web Share URL -> " + ws.ShareURL.Peek())
						})
						ui.Dynamic(func() {
							paused := ws.Paused.Get()
							pauseLabel := app.T("webshare.pause")
							if paused {
								pauseLabel = app.T("webshare.resume")
							}
							GhostPillButton(pauseLabel, "Pause / Resume Screen Capture", paused, func() {
								app.TogglePauseWebScreenShare()
							})
						})
						GhostPillButton(app.T("cftunnel.expose_public_btn"), app.TP("cftunnel.title"), false, func() {
							_, _ = app.ExposeLocalShareViaCloudflare(app.TP("webshare.title"), ws.ShareURL.Peek())
						})
						GhostPillButton(app.T("webshare.rotate_url"), "Rotate Token", false, func() {
							app.RotateWebScreenShareURL()
						})
						if webshare.IsWaylandSession() && strings.HasPrefix(ws.SourceMode.Peek(), "screen") {
							GhostPillButton(app.T("webshare.reselect_screen"), "Wayland ScreenCast Picker", false, func() {
								app.ReselectWaylandScreenShare()
							})
						}
					})
				})
			})
		},
	)
}
