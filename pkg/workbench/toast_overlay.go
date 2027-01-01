// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file toast_overlay.go
 * @brief Non-blocking bottom-right floating Toast notification stack backed directly by
 *        `github.com/scriptk1d/nothing/feedback` (v0.9.1+) top-layer overlay, 3-tier priority
 *        eviction, UTF-8 rune truncation, and unbroken-token soft-wrapping, plus myterm's
 *        deduplication and status-bar notification history pill.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"sync"

	"github.com/scriptk1d/nothing/feedback"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// truncateUTF8Runes delegates to nothing/feedback.TruncateRunes for UTF-8 safe truncation.
func truncateUTF8Runes(str string, maxRunes int) string {
	return feedback.TruncateRunes(str, maxRunes)
}

// softWrapUnbrokenToken delegates to nothing/feedback.SoftWrapTokens for long unbroken tokens.
func softWrapUnbrokenToken(str string, chunk int) string {
	return feedback.SoftWrapTokens(str, chunk)
}

// ToastLevel classifies visual styling and auto-dismiss behavior for floating toasts.
type ToastLevel string

const (
	ToastInfo    ToastLevel = "info"
	ToastSuccess ToastLevel = "success"
	ToastWarning ToastLevel = "warning"
	ToastError   ToastLevel = "error"
)

// ToastItem is an alias of feedback.Toast for workbench callers and tests.
type ToastItem = feedback.Toast

type toastHub struct {
	mgr        *feedback.ToastManager
	layerEpoch *ui.Signal[uint64]
}

var toastHubStore sync.Map // map[*AppState]*toastHub

func (a *AppState) ensureToastHub() *toastHub {
	if a == nil {
		return nil
	}
	if v, ok := toastHubStore.Load(a); ok {
		return v.(*toastHub)
	}
	h := &toastHub{
		mgr:        feedback.NewToastManager(4),
		layerEpoch: ui.NewSignal[uint64](1),
	}
	actual, _ := toastHubStore.LoadOrStore(a, h)
	return actual.(*toastHub)
}

func (a *AppState) bumpToastOverlayLayer() {
	if a == nil {
		return
	}
	if h := a.ensureToastHub(); h != nil && h.layerEpoch != nil {
		h.layerEpoch.Update(func(v uint64) uint64 { return v + 1 })
	}
}

func levelToFeedbackTone(level ToastLevel) feedback.Tone {
	switch level {
	case ToastError:
		return feedback.ToneDanger
	case ToastWarning:
		return feedback.ToneWarning
	case ToastSuccess:
		return feedback.ToneSuccess
	default:
		return feedback.ToneAccent
	}
}

// ShowToast pushes a non-blocking floating toast notification to the bottom-right corner.
func (a *AppState) ShowToast(level ToastLevel, title, message string) string {
	return a.ShowToastWithAction(level, title, message, "", nil)
}

// ShowToastWithAction pushes a sticky interactive toast with an inline action button (UI3-6).
func (a *AppState) ShowToastWithAction(level ToastLevel, title, message, actionLabel string, onAction func()) string {
	if a == nil {
		return ""
	}
	title = feedback.TruncateRunes(strings.TrimSpace(title), 64)
	message = feedback.TruncateRunes(strings.TrimSpace(message), 140)
	if title == "" && message == "" {
		return ""
	}
	h := a.ensureToastHub()
	if h == nil || h.mgr == nil {
		return ""
	}
	tone := levelToFeedbackTone(level)
	actLbl := strings.TrimSpace(actionLabel)
	for _, existing := range h.mgr.Items.Peek() {
		if existing.Tone == tone && existing.Title == title && existing.Message == message && existing.ActionLabel == actLbl {
			return existing.ID
		}
	}

	var id string
	if strings.TrimSpace(actionLabel) != "" && onAction != nil {
		id = h.mgr.PushWithAction(title, message, tone, strings.TrimSpace(actionLabel), onAction)
	} else {
		id = h.mgr.Push(title, message, tone)
	}
	a.bumpToastOverlayLayer()
	return id
}

// ToastError displays a sticky bottom-right error toast (ToneDanger).
func (a *AppState) ToastError(title, message string) { a.ShowToast(ToastError, title, message) }

// ToastWarn displays a bottom-right warning toast (ToneWarning).
func (a *AppState) ToastWarn(title, message string) { a.ShowToast(ToastWarning, title, message) }

// ToastSuccess displays a bottom-right success toast (ToneSuccess).
func (a *AppState) ToastSuccess(title, message string) { a.ShowToast(ToastSuccess, title, message) }

// ToastInfo displays a bottom-right info toast (ToneAccent).
func (a *AppState) ToastInfo(title, message string) { a.ShowToast(ToastInfo, title, message) }

// DismissToast removes an active toast by its string ID.
func (a *AppState) DismissToast(id string) {
	if a == nil || id == "" {
		return
	}
	if h := a.ensureToastHub(); h != nil && h.mgr != nil {
		h.mgr.Dismiss(id)
	}
}

// ClearToasts dismisses all currently visible toasts.
func (a *AppState) ClearToasts() {
	if a == nil {
		return
	}
	if h := a.ensureToastHub(); h != nil && h.mgr != nil {
		h.mgr.Clear()
	}
}

// ActiveToastsPeek returns a snapshot of currently visible toasts.
func (a *AppState) ActiveToastsPeek() []ToastItem {
	h := a.ensureToastHub()
	if h == nil || h.mgr == nil || h.mgr.Items == nil {
		return nil
	}
	cur := h.mgr.Items.Peek()
	cp := make([]ToastItem, len(cur))
	copy(cp, cur)
	return cp
}

// RecentToastsPeek returns recently archived danger/actionable toasts (UI3-6).
func (a *AppState) RecentToastsPeek() []ToastItem {
	h := a.ensureToastHub()
	if h == nil || h.mgr == nil {
		return nil
	}
	return h.mgr.Recent()
}

// ClearToastHistory clears the archived recent toast history list.
func (a *AppState) ClearToastHistory() {
	h := a.ensureToastHub()
	if h == nil || h.mgr == nil || h.mgr.History == nil {
		return
	}
	h.mgr.History.Set([]ToastItem{})
}

// RenderToastOverlay mounts the top-layer non-blocking Toast stack via nothing/feedback.RenderToastOverlay
// and re-elevates it whenever a modal opens so notifications never dim behind modal scrims.
func RenderToastOverlay(app *AppState) {
	if app == nil {
		return
	}
	h := app.ensureToastHub()
	if h == nil || h.mgr == nil {
		return
	}
	ui.Dynamic(func() {
		_ = h.layerEpoch.Get()
		// Watch common modal signals so opening a modal re-pushes the non-blocking toast overlay above its scrim.
		if app.NewConnOpen != nil {
			_ = app.NewConnOpen.Get()
		}
		if app.Settings != nil && app.Settings.DialogOpen != nil {
			_ = app.Settings.DialogOpen.Get()
		}
		if app.SudoUI != nil && app.SudoUI.Open != nil {
			_ = app.SudoUI.Open.Get()
		}
		if app.RelayDialogOpen != nil {
			_ = app.RelayDialogOpen.Get()
		}
		if app.ScreenLocked != nil {
			_ = app.ScreenLocked.Get()
		}
		if ch := app.ensureConfirmHub(); ch != nil && ch.open != nil {
			_ = ch.open.Get()
		}
		feedback.RenderToastOverlay(h.mgr)
	})
}

// RenderStatusBarToastHistoryPill renders a compact status-bar notification history menu
// whenever recent danger or actionable toasts exist so dismissed alerts remain reachable (UI3-6).
func RenderStatusBarToastHistoryPill(app *AppState) {
	if app == nil {
		return
	}
	h := app.ensureToastHub()
	if h == nil || h.mgr == nil || h.mgr.History == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		hist := h.mgr.History.Get()
		if len(hist) == 0 {
			return
		}
		lbl := fmt.Sprintf("%s (%d)", app.T("toast.history_short"), len(hist))
		ui.ButtonBase().
			Label("Notification History").
			Tooltip(app.TP("toast.history_tip")).
			PopoverMenuButton(func(m *ui.Menu) {
				for _, item := range hist {
					t := item
					prefix := "[ERR] "
					if t.Tone != feedback.ToneDanger {
						prefix = "[ACT] "
					}
					summary := prefix + t.Title
					if t.Message != "" {
						summary += ": " + t.Message
					}
					summary = feedback.TruncateRunes(summary, 56)
					if t.OnAction != nil {
						actLbl := t.ActionLabel
						if actLbl == "" {
							actLbl = "Run"
						}
						m.Item(summary + "  [" + actLbl + "]").OnClick(t.OnAction)
					} else {
						m.Item(summary).OnClick(func() {
							app.ShowToast(ToastError, t.Title, t.Message)
						})
					}
				}
				m.Separator()
				m.Item(app.TP("toast.history_clear")).OnClick(func() {
					app.ClearToastHistory()
				})
			}).
			Style(
				s.MinHeight(20),
				s.Padding(0, 6),
				s.Radius(4),
				s.Align(s.Center),
				s.Gap(4),
				s.Background(s.Palette.Danger.Alpha(0.14)),
				s.Hover(s.Background(s.Palette.Danger.Alpha(0.24))),
				s.Cursor(s.CursorPointer),
				s.Shrink(0),
			).
			Children(func() {
				ui.Icon(IconWarning).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Danger))
				ui.Text(lbl).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger), s.SingleLine(true))
			})
	})
}

// CleanupAppStateStores evicts app from package-level overlay, dialog, split-history, and driver stores when closing an AppState instance.
func CleanupAppStateStores(app *AppState) {
	if app == nil {
		return
	}
	toastHubStore.Delete(app)
	confirmHubStore.Delete(app)
	splitHistoryStore.Delete(app)
	vsphereNewConnUIStore.Delete(app)
}
