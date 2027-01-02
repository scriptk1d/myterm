// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file screencap.go
 * @brief OS-agnostic Host Screen & Multi-Monitor Capturer coordinator (`pkg/webshare`),
 *        delegating to dedicated per-platform backends (`*_windows.go`, `*_darwin.go`, `*_linux.go`).
 * @ingroup webshare
 */
package webshare

import (
	"context"
	"fmt"
	"image"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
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
	return discoverPlatformFallbackMonitors(ctx)
}

// HostScreenCapturer captures the physical Host OS desktop (primary monitor, specific monitor, or all monitors)
// via isolated per-platform backends.
type HostScreenCapturer struct {
	x11        x11DesktopGrabber
	nativeGrab nativePlatformGrabber
	wayland    waylandPortalCapturer

	mu             sync.RWMutex
	displays       []HostDisplay
	x11Disp        string // Optional override for testing against dedicated Xtigervnc / Xvfb displays
	lastWaylandSeq uint64
}

// NewHostScreenCapturer creates a reusable Host OS Physical Computer Screen Capturer.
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
// or hot-plugged monitors take immediate uncropped effect.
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

// Close releases any persistent X11 socket, Wayland stream, macOS ScreenCaptureKit cache, or Win32 GDI/DXGI resources.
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
// `org.freedesktop.portal.ScreenCast`).
func (c *HostScreenCapturer) PrepareSession(ctx context.Context, sourceMode string, jpegQuality int) error {
	return c.prepareSessionInternal(ctx, sourceMode, jpegQuality, false)
}

// PrepareRemoteDesktopSession pre-authorizes both Wayland screen capture and native compositor-level remote mouse/keyboard
// input (`org.freedesktop.portal.RemoteDesktop` + `ScreenCast`).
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

// WaylandGrantedDevices returns the RemoteDesktop portal device bitmask (`1` = keyboard, `2` = pointer) granted in the active Wayland session.
func (c *HostScreenCapturer) WaylandGrantedDevices() uint32 {
	if c == nil || !IsWaylandSession() {
		return 0
	}
	return c.wayland.GrantedDevices()
}

// WaylandPipelineBackend returns the active Wayland PipeWire/GStreamer backend name.
func (c *HostScreenCapturer) WaylandPipelineBackend() string {
	if c == nil || !IsWaylandSession() {
		return ""
	}
	return c.wayland.PipelineBackend()
}

// SetWaylandRestoreToken configures the single-use RemoteDesktop restore token to present on next authorization.
func (c *HostScreenCapturer) SetWaylandRestoreToken(tok string) {
	if c == nil {
		return
	}
	c.wayland.SetRestoreTokenRD(tok)
}

// WaylandRestoreToken returns the latest rotated RemoteDesktop restore token.
func (c *HostScreenCapturer) WaylandRestoreToken() string {
	if c == nil {
		return ""
	}
	return c.wayland.RestoreTokenRD()
}

// SetWaylandSessionClosedCallback registers a callback invoked when the Wayland compositor revokes the active portal session.
func (c *HostScreenCapturer) SetWaylandSessionClosedCallback(fn func()) {
	if c == nil {
		return
	}
	c.wayland.SetOnSessionClosed(fn)
}

// SetWaylandRestoreTokenCallback registers a callback invoked whenever a single-use RemoteDesktop restore token is consumed or rotated.
func (c *HostScreenCapturer) SetWaylandRestoreTokenCallback(fn func(string)) {
	if c == nil {
		return
	}
	c.wayland.SetOnRestoreToken(fn)
}

// PreflightX11Capture verifies X11 connection, MIT-MAGIC-COOKIE-1 authorization, and root-window pixel readback on displayOverride.
func (c *HostScreenCapturer) PreflightX11Capture(displayOverride string) error {
	if c == nil {
		return fmt.Errorf("nil screen capturer")
	}
	disp := strings.TrimSpace(displayOverride)
	if disp == "" {
		c.mu.RLock()
		disp = c.x11Disp
		c.mu.RUnlock()
	}
	img, err := c.x11.Capture(disp, image.Rect(0, 0, 4, 4))
	if err != nil {
		return err
	}
	if img == nil || img.Bounds().Dx() <= 0 || img.Bounds().Dy() <= 0 {
		return fmt.Errorf("X11 capture returned empty root frame")
	}
	return nil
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

	if dispRes, handled, dErr := c.tryPlatformDisplayServerCapture(targetKey, crop, origin, label, separateCursor); handled {
		return dispRes, dErr
	}

	if IsWaylandSession() && c.wayland.IsAuthorized() {
		c.mu.RLock()
		prevSeq := c.lastWaylandSeq
		c.mu.RUnlock()
		if wRGBA, wSeq, wW, wH, wTitle, wUnchanged, wErr := c.wayland.LatestFrameRGBA(prevSeq); wErr == nil {
			c.mu.Lock()
			c.lastWaylandSeq = wSeq
			c.mu.Unlock()
			var logicalBounds image.Rectangle
			if pBounds, ok := c.wayland.LatestFrameGeometry(); ok {
				logicalBounds = pBounds
				origin = pBounds.Min
			}
			if logicalBounds.Empty() && crop.Dx() > 0 && crop.Dy() > 0 && targetKey != "all" {
				logicalBounds = crop
				origin = crop.Min
			}
			return DesktopCaptureResult{
				RGBA:          wRGBA,
				Width:         wW,
				Height:        wH,
				Origin:        origin,
				LogicalBounds: logicalBounds,
				Title:         wTitle,
				Backend:       "wayland",
				Unchanged:     wUnchanged,
			}, nil
		}
	}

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
	} else {
		logicalBounds, orig = c.resolvePlatformFallbackBounds(targetKey, crop, orig)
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

// CaptureRGBA grabs a live frame of the Host OS desktop, returning direct `*image.RGBA` or pre-encoded `jpegBytes`.
func (c *HostScreenCapturer) CaptureRGBA(sourceMode string, jpegQuality int) (rgba *image.RGBA, jpegBytes []byte, width, height int, origin image.Point, title string, err error) {
	res, cErr := c.CaptureDesktopEx(sourceMode, jpegQuality, false)
	return res.RGBA, res.JPEG, res.Width, res.Height, res.Origin, res.Title, cErr
}

func (c *HostScreenCapturer) captureLegacyFallback(sourceMode string, jpegQuality int, targetKey string, crop image.Rectangle, label string, monIdx int, origin image.Point) (rgba *image.RGBA, jpegBytes []byte, width, height int, outOrigin image.Point, title string, err error) {
	outOrigin = origin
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

	return c.capturePlatformCLIFallback(sourceMode, jpegQuality, targetKey, crop, label, monIdx, outOrigin)
}

// Capture grabs a live frame of the Host OS computer screen for sourceMode ("screen:primary", "screen:all", "screen:0"...).
func (c *HostScreenCapturer) Capture(sourceMode string, jpegQuality int) (jpegBytes []byte, rgba *image.RGBA, width, height int, title string, err error) {
	img, jpg, w, h, _, label, cErr := c.CaptureRGBA(sourceMode, jpegQuality)
	return jpg, img, w, h, label, cErr
}
