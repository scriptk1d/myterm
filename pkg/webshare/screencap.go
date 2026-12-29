/**
 * @file screencap.go
 * @brief Cross-platform Zero-CGO Host OS Physical Computer Screen & Multi-Monitor Capturer (`pkg/webshare`),
 *        enabling live full computer desktop sharing across Windows (Per-Monitor V2 HiDPI Win32 GDI `BitBlt` +
 *        hardware cursor hotspot compositing), Linux (pure-Go X11 Root Window + cursor / Wayland `xdg-desktop-portal` + `grim`),
 *        and macOS (`screencapture -x -C`).
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"myterm/pkg/sysfallback"
)

// HostDisplay describes a physical monitor or full virtual desktop on the local computer.
type HostDisplay struct {
	ID             string          `json:"id"`      // e.g. "screen:primary", "screen:all", "screen:0", "screen:1"
	Index          int             `json:"index"`   // 0-based OS monitor index (-1 for virtual all-monitors)
	Name           string          `json:"name"`    // e.g. "DP-1", "HDMI-1", "DISPLAY1"
	Bounds         image.Rectangle `json:"bounds"`
	PhysicalWidth  int             `json:"physical_width,omitempty"`
	PhysicalHeight int             `json:"physical_height,omitempty"`
	ScaleFactor    float64         `json:"scale_factor,omitempty"`
	Primary        bool            `json:"primary"`
}

// Label returns a human-friendly monitor description with resolution (e.g. "Display 1 - DP-1 (1920x1080)").
func (d HostDisplay) Label() string {
	w, h := d.Bounds.Dx(), d.Bounds.Dy()
	tag := FormatHiDPIScaleTag(d.ScaleFactor)
	if tag != "" && d.PhysicalWidth > 0 && d.PhysicalHeight > 0 && (d.PhysicalWidth != w || d.PhysicalHeight != h) {
		name := d.Name
		if name == "" {
			name = fmt.Sprintf("Display %d", d.Index+1)
		}
		if w > 0 && h > 0 {
			return fmt.Sprintf("%s (%d×%d · HiDPI %s / %d×%d pt)", name, d.PhysicalWidth, d.PhysicalHeight, tag, w, h)
		}
		return fmt.Sprintf("%s (%d×%d · HiDPI %s)", name, d.PhysicalWidth, d.PhysicalHeight, tag)
	}
	if w > 0 && h > 0 {
		if d.Name != "" {
			return fmt.Sprintf("%s (%d×%d)", d.Name, w, h)
		}
		return fmt.Sprintf("Display %d (%d×%d)", d.Index+1, w, h)
	}
	if d.Name != "" {
		return d.Name
	}
	return fmt.Sprintf("Display %d", d.Index+1)
}

var xrandrLineRe = regexp.MustCompile(`^(\S+)\s+connected\s+(primary\s+)?(\d+)x(\d+)\+(\d+)\+(\d+)`)

// ParseXrandrMonitors parses `xrandr --query` output into physical monitor descriptors.
func ParseXrandrMonitors(output string) []HostDisplay {
	var out []HostDisplay
	idx := 0
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		m := xrandrLineRe.FindStringSubmatch(line)
		if len(m) != 7 {
			continue
		}
		w, _ := strconv.Atoi(m[3])
		h, _ := strconv.Atoi(m[4])
		x, _ := strconv.Atoi(m[5])
		y, _ := strconv.Atoi(m[6])
		if w <= 0 || h <= 0 {
			continue
		}
		out = append(out, HostDisplay{
			ID:      fmt.Sprintf("screen:%d", idx),
			Index:   idx,
			Name:    m[1],
			Bounds:  image.Rect(x, y, x+w, y+h),
			Primary: strings.TrimSpace(m[2]) == "primary",
		})
		idx++
	}
	if len(out) > 0 {
		hasPrimary := false
		for _, d := range out {
			if d.Primary {
				hasPrimary = true
				break
			}
		}
		if !hasPrimary {
			out[0].Primary = true
		}
	}
	return out
}

// DiscoverOSMonitors queries the host operating system for physical monitor bounds when UI display hints are unavailable.
func DiscoverOSMonitors() []HostDisplay {
	if native := discoverNativePlatformMonitors(); len(native) > 0 {
		return native
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	if runtime.GOOS == "linux" {
		if disp := strings.TrimSpace(os.Getenv("DISPLAY")); disp != "" {
			if path, err := exec.LookPath("xrandr"); err == nil {
				cmd := exec.CommandContext(ctx, path, "--query")
				sysfallback.HideSubprocessWindow(cmd)
				if raw, err := cmd.Output(); err == nil {
					if mons := ParseXrandrMonitors(string(raw)); len(mons) > 0 {
						return mons
					}
				}
			}
			var g x11DesktopGrabber
			defer g.Close()
			if w, h, err := g.RootBounds(disp); err == nil && w > 0 && h > 0 {
				return []HostDisplay{{
					ID:      "screen:0",
					Index:   0,
					Name:    disp,
					Bounds:  image.Rect(0, 0, w, h),
					Primary: true,
				}}
			}
		}
	}
	return nil
}

// HostScreenCapturer captures the physical Host OS desktop (primary monitor, specific monitor, or all monitors)
// across Linux, Windows, and macOS with zero CGO.
type HostScreenCapturer struct {
	x11        x11DesktopGrabber
	nativeGrab nativePlatformGrabber
	wayland    waylandPortalCapturer

	mu       sync.RWMutex
	displays []HostDisplay
	x11Disp  string // Optional override for testing against dedicated Xtigervnc / Xvfb displays
}

// NewHostScreenCapturer creates a reusable zero-CGO Host OS Physical Computer Screen Capturer.
func NewHostScreenCapturer() *HostScreenCapturer {
	return &HostScreenCapturer{}
}

// SetX11Display overrides `$DISPLAY` (used by automated tests or multi-X-server workstations).
func (c *HostScreenCapturer) SetX11Display(display string) {
	c.mu.Lock()
	c.x11Disp = strings.TrimSpace(display)
	c.mu.Unlock()
}

// UpdateDisplays caches known physical monitors (from `mygo.Screen.Displays()` or `DiscoverOSMonitors()`).
func (c *HostScreenCapturer) UpdateDisplays(list []HostDisplay) {
	cp := make([]HostDisplay, len(list))
	copy(cp, list)
	c.mu.Lock()
	c.displays = cp
	c.mu.Unlock()
}

// RefreshDisplays forces a fresh OS-level physical monitor discovery so dynamic display mode changes
// (`ChangeDisplaySettingsExW` / `xrandr`) or hot-plugged monitors take immediate uncropped effect.
func (c *HostScreenCapturer) RefreshDisplays() []HostDisplay {
	discovered := DiscoverOSMonitors()
	if len(discovered) > 0 {
		c.UpdateDisplays(discovered)
		return discovered
	}
	c.mu.RLock()
	cur := append([]HostDisplay(nil), c.displays...)
	c.mu.RUnlock()
	return cur
}

// Displays returns the cached physical monitors, probing the OS on demand if empty.
func (c *HostScreenCapturer) Displays() []HostDisplay {
	c.mu.RLock()
	cur := append([]HostDisplay(nil), c.displays...)
	c.mu.RUnlock()
	if len(cur) > 0 {
		return cur
	}
	return c.RefreshDisplays()
}

// Close releases any persistent X11 socket, Wayland stream, or Win32 GDI DIB resources.
func (c *HostScreenCapturer) Close() {
	c.x11.Close()
	c.nativeGrab.Close()
	c.wayland.Close()
}

// IsWaylandPortalActive reports whether a Wayland ScreenCast Portal + PipeWire session is currently active.
func (c *HostScreenCapturer) IsWaylandPortalActive() bool {
	return c.wayland.IsAuthorized()
}

// CancelPendingWaylandAuth immediately aborts any in-flight Wayland Portal D-Bus permission wait without acquiring the session mutex.
func (c *HostScreenCapturer) CancelPendingWaylandAuth() {
	if c == nil {
		return
	}
	c.wayland.CancelPendingAuth()
}

// ResetWaylandSelection clears the cached Wayland ScreenCast stream/restore token so the next start pops up the OS screen picker again.
func (c *HostScreenCapturer) ResetWaylandSelection() {
	c.wayland.ResetSelection()
}

// PrepareSession pre-authorizes OS screen-recording permission when required (specifically Wayland xdg-desktop-portal
// `org.freedesktop.portal.ScreenCast`, which opens the native system monitor/window selection popup).
func (c *HostScreenCapturer) PrepareSession(ctx context.Context, sourceMode string, jpegQuality int) error {
	return c.prepareSessionInternal(ctx, sourceMode, jpegQuality, false)
}

// PrepareRemoteDesktopSession pre-authorizes both Wayland screen capture and native compositor-level remote mouse/keyboard
// input (`org.freedesktop.portal.RemoteDesktop` + `ScreenCast`), falling back to `ScreenCast` if `RemoteDesktop` is unsupported.
func (c *HostScreenCapturer) PrepareRemoteDesktopSession(ctx context.Context, sourceMode string, jpegQuality int) error {
	return c.prepareSessionInternal(ctx, sourceMode, jpegQuality, true)
}

func (c *HostScreenCapturer) prepareSessionInternal(ctx context.Context, sourceMode string, jpegQuality int, wantRemoteInput bool) error {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(sourceMode)), "screen") {
		return nil
	}
	c.mu.RLock()
	explicitX11 := c.x11Disp
	c.mu.RUnlock()
	if explicitX11 != "" || !IsWaylandSession() {
		return nil
	}
	if !wantRemoteInput {
		if _, _, _, gErr := tryCaptureWaylandGrimJPEG(image.Rectangle{}, jpegQuality); gErr == nil {
			return nil
		}
	}
	c.wayland.ClearAuthBackoff()
	return c.wayland.AuthorizeAndStartEx(ctx, jpegQuality, wantRemoteInput)
}

// HasWaylandRemoteInput reports whether native Wayland compositor remote input (`org.freedesktop.portal.RemoteDesktop`) is active.
func (c *HostScreenCapturer) HasWaylandRemoteInput() bool {
	if c == nil || !IsWaylandSession() {
		return false
	}
	return c.wayland.HasRemoteInput()
}

// WaylandInjectPointer injects stream-logical absolute pointer motion, buttons, and wheel steps via `org.freedesktop.portal.RemoteDesktop`.
func (c *HostScreenCapturer) WaylandInjectPointer(x, y, frameW, frameH int, buttonMask uint8) bool {
	if c == nil || !IsWaylandSession() {
		return false
	}
	return c.wayland.InjectPointer(x, y, frameW, frameH, buttonMask)
}

// WaylandInjectKey injects an X11 keysym press/release via `org.freedesktop.portal.RemoteDesktop`.
func (c *HostScreenCapturer) WaylandInjectKey(keysym uint32, down bool) bool {
	if c == nil || !IsWaylandSession() {
		return false
	}
	return c.wayland.InjectKey(keysym, down)
}

func (c *HostScreenCapturer) resolveTargetDisplay(sourceMode string) (targetKey string, crop image.Rectangle, label string, monitorIdx int) {
	mode := strings.TrimSpace(strings.ToLower(sourceMode))
	mons := c.Displays()

	switch {
	case mode == "" || mode == "screen" || mode == "screen:primary":
		for _, m := range mons {
			if m.Primary {
				return strconv.Itoa(m.Index), m.Bounds, "电脑主屏幕 · " + m.Label(), m.Index
			}
		}
		if len(mons) > 0 {
			return strconv.Itoa(mons[0].Index), mons[0].Bounds, "电脑主屏幕 · " + mons[0].Label(), mons[0].Index
		}
		return "primary", image.Rectangle{}, "当前电脑主屏幕", 0

	case mode == "screen:all":
		return "all", image.Rectangle{}, "当前电脑完整桌面 (全部显示器)", -1

	case strings.HasPrefix(mode, "screen:"):
		idxStr := strings.TrimPrefix(mode, "screen:")
		if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 {
			for _, m := range mons {
				if m.Index == idx {
					return strconv.Itoa(idx), m.Bounds, fmt.Sprintf("Display %d · %s", idx+1, m.Label()), idx
				}
			}
			return strconv.Itoa(idx), image.Rectangle{}, fmt.Sprintf("Display %d", idx+1), idx
		}
	}
	return "primary", image.Rectangle{}, "Primary Desktop Display", 0
}

// CaptureRGBA grabs a live frame of the Host OS desktop, returning direct `*image.RGBA` without intermediate JPEG re-encoding
// whenever supported (Windows Win32 GDI `BitBlt` and Linux X11), plus the top-left virtual desktop origin of the captured display.
// CaptureDesktopEx captures the physical desktop with optional out-of-band hardware cursor separation (`separateCursor = true`),
// returning DXGI `Unchanged` zero-copy idle status, kernel `MoveRects` motion hints, and capture backend telemetry.
func (c *HostScreenCapturer) CaptureDesktopEx(sourceMode string, jpegQuality int, separateCursor bool) (DesktopCaptureResult, error) {
	if jpegQuality < 35 || jpegQuality > 95 {
		jpegQuality = 78
	}
	targetKey, crop, label, monIdx := c.resolveTargetDisplay(sourceMode)
	origin := crop.Min

	c.mu.RLock()
	explicitX11 := c.x11Disp
	c.mu.RUnlock()

	if explicitX11 != "" {
		useCrop := crop
		if targetKey == "all" {
			useCrop = image.Rectangle{}
			origin = image.Point{}
		}
		img, cur, xErr := c.x11.CaptureEx(explicitX11, useCrop, separateCursor)
		if xErr == nil && img != nil {
			b := img.Bounds()
			return DesktopCaptureResult{
				RGBA:    img,
				Width:   b.Dx(),
				Height:  b.Dy(),
				Origin:  origin,
				Title:   label,
				Backend: "x11",
				Cursor:  cur,
			}, nil
		}
		return DesktopCaptureResult{Origin: origin, Title: label}, xErr
	}

	if natRes, supported, natErr := c.nativeGrab.CaptureEx(targetKey, crop, separateCursor); supported {
		natRes.Title = label
		if natErr != nil {
			return natRes, natErr
		}
		if natRes.RGBA != nil {
			if natRes.Width <= 0 || natRes.Height <= 0 {
				b := natRes.RGBA.Bounds()
				natRes.Width, natRes.Height = b.Dx(), b.Dy()
			}
			return natRes, nil
		}
	}

	if !IsWaylandSession() && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		if x11Disp := strings.TrimSpace(os.Getenv("DISPLAY")); x11Disp != "" {
			useCrop := crop
			if targetKey == "all" {
				useCrop = image.Rectangle{}
				origin = image.Point{}
			}
			img, cur, xErr := c.x11.CaptureEx(x11Disp, useCrop, separateCursor)
			if xErr == nil && img != nil {
				b := img.Bounds()
				logicalBounds := image.Rect(origin.X, origin.Y, origin.X+b.Dx(), origin.Y+b.Dy())
				if useCrop.Dx() > 0 && useCrop.Dy() > 0 {
					logicalBounds = useCrop
					origin = useCrop.Min
				}
				return DesktopCaptureResult{
					RGBA:          img,
					Width:         b.Dx(),
					Height:        b.Dy(),
					Origin:        origin,
					LogicalBounds: logicalBounds,
					Title:         label,
					Backend:       "x11",
					Cursor:        cur,
				}, nil
			}
		}
	}

	// Fallback to Wayland / CLI / macOS JPEG path
	_ = monIdx
	rgba, jpg, w, h, orig, ttl, err := c.captureLegacyFallback(sourceMode, jpegQuality, targetKey, crop, label, monIdx, origin)
	var logicalBounds image.Rectangle
	backend := "fallback"
	if IsWaylandSession() && err == nil {
		backend = "wayland"
		if c.wayland.IsAuthorized() {
			if pBounds, ok := c.wayland.LatestFrameGeometry(); ok {
				logicalBounds = pBounds
				orig = pBounds.Min
			}
		}
		if logicalBounds.Empty() && crop.Dx() > 0 && crop.Dy() > 0 && targetKey != "all" {
			logicalBounds = crop
			orig = crop.Min
		}
	} else if runtime.GOOS == "darwin" {
		if crop.Dx() > 0 && crop.Dy() > 0 {
			logicalBounds = crop
			orig = crop.Min
		} else if targetKey == "all" {
			var union image.Rectangle
			for _, m := range c.Displays() {
				if m.Bounds.Dx() > 0 && m.Bounds.Dy() > 0 {
					if union.Empty() {
						union = m.Bounds
					} else {
						union = union.Union(m.Bounds)
					}
				}
			}
			logicalBounds = union
			if !union.Empty() {
				orig = union.Min
			}
		}
	}
	return DesktopCaptureResult{
		RGBA:          rgba,
		JPEG:          jpg,
		Width:         w,
		Height:        h,
		Origin:        orig,
		LogicalBounds: logicalBounds,
		Title:         ttl,
		Backend:       backend,
	}, err
}

func (c *HostScreenCapturer) CaptureRGBA(sourceMode string, jpegQuality int) (rgba *image.RGBA, jpegBytes []byte, width, height int, origin image.Point, title string, err error) {
	res, cErr := c.CaptureDesktopEx(sourceMode, jpegQuality, false)
	return res.RGBA, res.JPEG, res.Width, res.Height, res.Origin, res.Title, cErr
}

func (c *HostScreenCapturer) captureLegacyFallback(sourceMode string, jpegQuality int, targetKey string, crop image.Rectangle, label string, monIdx int, origin image.Point) (rgba *image.RGBA, jpegBytes []byte, width, height int, outOrigin image.Point, title string, err error) {
	_ = sourceMode
	outOrigin = origin
	// 3. Native Wayland session (xdg-desktop-portal PipeWire or wlroots grim)
	if IsWaylandSession() {
		if c.wayland.IsAuthorized() {
			jpg, w, h, pTitle, pErr := c.wayland.LatestFrame()
			if pErr == nil && len(jpg) > 0 {
				return nil, jpg, w, h, outOrigin, pTitle, nil
			}
		}
		useCrop := crop
		if targetKey == "all" {
			useCrop = image.Rectangle{}
			outOrigin = image.Point{}
		}
		if jpg, w, h, gErr := tryCaptureWaylandGrimJPEG(useCrop, jpegQuality); gErr == nil && len(jpg) > 0 {
			return nil, jpg, w, h, outOrigin, label, nil
		}
		if c.wayland.InAuthBackoff() {
			return nil, nil, 0, 0, outOrigin, label, fmt.Errorf("Wayland 屏幕共享尚未授权或已关闭")
		}
		authCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		aErr := c.wayland.AuthorizeAndStart(authCtx, jpegQuality)
		cancel()
		if aErr != nil {
			return nil, nil, 0, 0, outOrigin, label, aErr
		}
		jpg, w, h, pTitle, pErr := c.wayland.LatestFrame()
		if pErr == nil && len(jpg) > 0 {
			return nil, jpg, w, h, outOrigin, pTitle, nil
		}
		return nil, nil, 0, 0, outOrigin, label, pErr
	}

	// 4. Native X11 session on Linux/BSD
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		if x11Disp := strings.TrimSpace(os.Getenv("DISPLAY")); x11Disp != "" {
			useCrop := crop
			if targetKey == "all" {
				useCrop = image.Rectangle{}
				outOrigin = image.Point{}
			}
			img, xErr := c.x11.Capture(x11Disp, useCrop)
			if xErr == nil && img != nil {
				b := img.Bounds()
				return img, nil, b.Dx(), b.Dy(), outOrigin, label, nil
			}
			err = xErr
		}
	}

	switch runtime.GOOS {
	case "darwin":
		jpg, w, h, mErr := captureMacOSScreenJPEG(monIdx, targetKey == "all")
		if mErr == nil && len(jpg) > 0 {
			return nil, jpg, w, h, outOrigin, label, nil
		}
		return nil, nil, 0, 0, outOrigin, label, mErr

	default:
		jpg, w, h, lErr := captureWaylandOrCLIScreenJPEG(crop, jpegQuality)
		if lErr == nil && len(jpg) > 0 {
			return nil, jpg, w, h, outOrigin, label, nil
		}
		if err != nil {
			return nil, nil, 0, 0, outOrigin, label, err
		}
		return nil, nil, 0, 0, outOrigin, label, lErr
	}
}

// Capture grabs a live frame of the Host OS computer screen for sourceMode ("screen:primary", "screen:all", "screen:0"...).
// It returns either pre-encoded `jpegBytes` or `*image.RGBA`.
func (c *HostScreenCapturer) Capture(sourceMode string, jpegQuality int) (jpegBytes []byte, rgba *image.RGBA, width, height int, title string, err error) {
	img, jpg, w, h, _, label, cErr := c.CaptureRGBA(sourceMode, jpegQuality)
	return jpg, img, w, h, label, cErr
}

func captureMacOSScreenJPEG(monitorIdx int, allScreens bool) ([]byte, int, int, error) {
	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-maccap-%d.jpg", time.Now().UnixNano()))
	defer os.Remove(tmpFile)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	args := []string{"-x", "-C", "-t", "jpg"}
	if !allScreens && monitorIdx >= 0 {
		args = append(args, "-D", strconv.Itoa(monitorIdx+1))
	}
	args = append(args, tmpFile)

	scBin, ok := sysfallback.LookupHostBinary("screencapture")
	if !ok {
		scBin = "/usr/sbin/screencapture"
	}
	cmd := exec.CommandContext(ctx, scBin, args...)
	sysfallback.HideSubprocessWindow(cmd)
	if err := cmd.Run(); err != nil {
		return nil, 0, 0, err
	}
	raw, err := os.ReadFile(tmpFile)
	if err != nil || len(raw) == 0 {
		return nil, 0, 0, fmt.Errorf("screencapture produced empty output")
	}
	cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(raw))
	if cErr != nil {
		return raw, 1920, 1080, nil
	}
	return raw, cfg.Width, cfg.Height, nil
}

func tryCaptureWaylandGrimJPEG(crop image.Rectangle, quality int) ([]byte, int, int, error) {
	grimPath, err := exec.LookPath("grim")
	if err != nil || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return nil, 0, 0, fmt.Errorf("grim unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	args := []string{"-c", "-t", "jpeg", "-q", strconv.Itoa(quality)}
	if crop.Dx() > 0 && crop.Dy() > 0 {
		args = append(args, "-g", fmt.Sprintf("%d,%d %dx%d", crop.Min.X, crop.Min.Y, crop.Dx(), crop.Dy()))
	}
	args = append(args, "-")
	gCmd := exec.CommandContext(ctx, grimPath, args...)
	sysfallback.HideSubprocessWindow(gCmd)
	raw, gErr := gCmd.Output()
	if gErr != nil || len(raw) == 0 {
		return nil, 0, 0, fmt.Errorf("grim failed: %v", gErr)
	}
	cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(raw))
	if cErr != nil {
		return nil, 0, 0, cErr
	}
	return raw, cfg.Width, cfg.Height, nil
}

func captureWaylandOrCLIScreenJPEG(crop image.Rectangle, quality int) ([]byte, int, int, error) {
	if raw, w, h, gErr := tryCaptureWaylandGrimJPEG(crop, quality); gErr == nil {
		return raw, w, h, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// `gnome-screenshot` PNG fallback
	if gsPath, err := exec.LookPath("gnome-screenshot"); err == nil {
		tmpPNG := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-gscap-%d.png", time.Now().UnixNano()))
		defer os.Remove(tmpPNG)
		gsCmd := exec.CommandContext(ctx, gsPath, "-p", "-f", tmpPNG)
		sysfallback.HideSubprocessWindow(gsCmd)
		if err := gsCmd.Run(); err == nil {
			if rawPNG, rErr := os.ReadFile(tmpPNG); rErr == nil {
				if img, dErr := png.Decode(bytes.NewReader(rawPNG)); dErr == nil {
					var buf bytes.Buffer
					if eErr := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); eErr == nil {
						b := img.Bounds()
						return buf.Bytes(), b.Dx(), b.Dy(), nil
					}
				}
			}
		}
	}

	return nil, 0, 0, fmt.Errorf("no physical X11 or Wayland desktop display available")
}
