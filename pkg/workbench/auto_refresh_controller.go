// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file auto_refresh_controller.go
 * @brief Unified lifecycle-bound, visibility-gated, non-disruptive background auto-refresh
 *        scheduler across Virtualization Studios (PVE, KVM, vSphere), Ops Sidebars,
 *        Process & Port Manager, and WireGuard Telemetry.
 *
 *        Enforces four core invariants:
 *          1. Zero goroutine leaks: uses ui.Current().After + ui.OnCleanup.
 *          2. Visibility & modal gating: polls only when the host tab/panel/modal is
 *             visible on screen and no blocking modal or lockscreen is active.
 *          3. Fast-poll burst mode: temporarily drops interval to 1.5s for 18s after
 *             a lifecycle/power/snapshot/UPID action so state transitions feel instant,
 *             then automatically relaxes back to the steady interval.
 *          4. Zero UI disruption: background polls never flash Loading spinners, never
 *             spam error Toasts, and never rebuild outer ScrollView or active form inputs.
 * @ingroup workbench
 */
package workbench

import (
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// AdaptivePollBurst tracks temporary post-action fast polling (e.g. 1.5s for 18s after VM start/stop/snapshot).
type AdaptivePollBurst struct {
	fastUntilUnixMs atomic.Int64
}

// Trigger schedules high-frequency polling for dur (default 18s if <= 0).
func (b *AdaptivePollBurst) Trigger(dur time.Duration) {
	if b == nil {
		return
	}
	if dur <= 0 {
		dur = 18 * time.Second
	}
	b.fastUntilUnixMs.Store(time.Now().Add(dur).UnixMilli())
}

// IsFastActive reports whether fast-poll burst mode is currently active.
func (b *AdaptivePollBurst) IsFastActive() bool {
	if b == nil {
		return false
	}
	until := b.fastUntilUnixMs.Load()
	return until > 0 && time.Now().UnixMilli() < until
}

// ResolveInterval returns fastDur while a post-action burst is active, otherwise normalDur.
func (b *AdaptivePollBurst) ResolveInterval(normalDur, fastDur time.Duration) time.Duration {
	if normalDur <= 0 {
		normalDur = 5 * time.Second
	}
	if fastDur <= 0 {
		fastDur = 1500 * time.Millisecond
	}
	if b != nil && b.IsFastActive() {
		return fastDur
	}
	return normalDur
}

// IsTabCurrentlyVisiblePeek reports whether tab is currently visible in the active main pane,
// an active split pane, a floating sub-window, or a detached OS window.
func (a *AppState) IsTabCurrentlyVisiblePeek(tab *TabSession) bool {
	if a == nil || tab == nil || tab.ID == "" {
		return false
	}
	if a.ScreenLocked != nil && a.ScreenLocked.Peek() {
		return false
	}
	if a.IsTabDetachedOSPeek(tab.ID) || a.IsTabFloatingPeek(tab.ID) {
		return true
	}
	if a.ZoomedSplitTabID != nil {
		if z := a.ZoomedSplitTabID.Peek(); z != "" {
			return z == tab.ID
		}
	}
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil {
		for _, id := range a.SplitLeafTabIDs() {
			if id == tab.ID {
				return true
			}
		}
	}
	if a.WorkspaceSplitAxis != nil && a.WorkspaceSplitAxis.Peek() != "" {
		if (a.PrimaryTabID != nil && a.PrimaryTabID.Peek() == tab.ID) ||
			(a.SecondaryTabID != nil && a.SecondaryTabID.Peek() == tab.ID) {
			return true
		}
	}
	return a.ActiveTabID != nil && a.ActiveTabID.Peek() == tab.ID
}

// IsPanelCurrentlyVisiblePeek reports whether dock/floating panel pid is currently visible on screen.
func (a *AppState) IsPanelCurrentlyVisiblePeek(pid PanelID) bool {
	if a == nil {
		return false
	}
	if a.ScreenLocked != nil && a.ScreenLocked.Peek() {
		return false
	}
	if a.RemoteFullscreen != nil && a.RemoteFullscreen.Peek() {
		return false
	}
	zones := a.PanelZones.Peek()
	z := zones[pid]
	switch z {
	case ZoneHidden, "":
		return false
	case ZoneFloating:
		return true
	case ZoneLeftTop, ZoneLeftBottom:
		if a.FocusMode != nil && a.FocusMode.Peek() {
			return false
		}
		if a.LeftDockOpen == nil || !a.LeftDockOpen.Peek() {
			return false
		}
	case ZoneRightTop, ZoneRightBottom:
		if a.FocusMode != nil && a.FocusMode.Peek() {
			return false
		}
		if a.RightDockOpen == nil || !a.RightDockOpen.Peek() {
			return false
		}
	case ZoneBottom:
		if a.FocusMode != nil && a.FocusMode.Peek() {
			return false
		}
		if a.BottomDockOpen == nil || !a.BottomDockOpen.Peek() {
			return false
		}
	}
	if a.ActiveZoneTab != nil {
		if act := a.ActiveZoneTab.Peek()[z]; act != "" && act != pid {
			return false
		}
	}
	return true
}

// HasBlockingModalOpenPeek reports whether a modal overlay is currently open so background
// auto-refresh avoids competing with modal authentication or editing flows.
func (a *AppState) HasBlockingModalOpenPeek() bool {
	if a == nil {
		return false
	}
	if a.ScreenLocked != nil && a.ScreenLocked.Peek() {
		return true
	}
	if a.NewConnOpen != nil && a.NewConnOpen.Peek() {
		return true
	}
	if a.SudoUI != nil && a.SudoUI.Open != nil && a.SudoUI.Open.Peek() {
		return true
	}
	if a.ConfirmDialogOpenPeek() {
		return true
	}
	if v, ok := adbNewConnUIStore.Load(a); ok && v.(*ADBNewConnUIState).DiscoveryModalOpen.Peek() {
		return true
	}
	if v, ok := hdcNewConnUIStore.Load(a); ok && v.(*HDCNewConnUIState).DiscoveryModalOpen.Peek() {
		return true
	}
	return false
}

// MountAdaptiveAutoRefresh binds a lifecycle-safe UI timer to the current component scope.
// Whenever the timer fires, if shouldPoll() is true, onPoll() is invoked asynchronously/silently.
func MountAdaptiveAutoRefresh(
	burst *AdaptivePollBurst,
	normalInterval time.Duration,
	fastInterval time.Duration,
	shouldPoll func() bool,
	onPoll func(),
) {
	c := ui.Current()
	if c == nil {
		return
	}
	var schedule func()
	var stopTimer func()
	disposed := false
	schedule = func() {
		if disposed {
			return
		}
		dur := normalInterval
		if burst != nil {
			dur = burst.ResolveInterval(normalInterval, fastInterval)
		} else if dur <= 0 {
			dur = 5 * time.Second
		}
		stopTimer = c.After(dur, func() {
			if disposed {
				return
			}
			if shouldPoll == nil || shouldPoll() {
				if onPoll != nil {
					onPoll()
				}
			}
			schedule()
		})
	}
	schedule()
	ui.OnCleanup(func() {
		disposed = true
		if stopTimer != nil {
			stopTimer()
		}
	})
}

// RenderVirtAutoRefreshToggle renders a compact >=24px theme-consistent Auto-Refresh toggle pill
// shared across PVE, KVM, vSphere, Ops Sidebar, and Process Manager toolbars.
func RenderVirtAutoRefreshToggle(app *AppState, enabled *ui.Signal[bool], accent s.Color, onEnable func()) {
	if app == nil || enabled == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		on := enabled.Get()
		bg := s.Transparent
		borderCol := s.Palette.Border
		fg := s.Palette.TextMuted
		dotCol := s.Palette.TextMuted
		if on {
			bg = accent.Alpha(0.12)
			borderCol = accent.Alpha(0.50)
			fg = accent
			dotCol = s.Palette.Success
		}
		ui.ButtonBase().
			Role(ui.RoleCheckBox).
			Checked(on).
			Focusable().
			Label(app.T("virt.auto_refresh")).
			Tooltip(app.TP("virt.auto_refresh_tip")).
			OnClick(func() {
				next := !enabled.Peek()
				enabled.Set(next)
				if next && onEnable != nil {
					onEnable()
				}
			}).
			Style(
				s.MinHeight(24),
				s.Padding(0, 8),
				s.Gap(5),
				s.Radius(4),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(bg),
				s.BorderWidth(1),
				s.BorderColor(borderCol),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
				s.Shrink(0),
			).
			Children(func() {
				ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(dotCol), s.Shrink(0))
				ui.Text(app.T("virt.auto_refresh")).Style(
					s.FontSize(11),
					s.FontWeight(s.Semibold),
					s.TextColor(fg),
					s.SingleLine(true),
				)
			})
	})
}
