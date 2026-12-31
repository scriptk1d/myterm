// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file toast_overlay.go
 * @brief Non-blocking bottom-right floating Toast notification stack (zero layout shift).
 * @ingroup workbench
 */
package workbench

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// ToastLevel classifies visual styling and auto-dismiss duration for floating toasts.
type ToastLevel string

const (
	ToastInfo    ToastLevel = "info"
	ToastSuccess ToastLevel = "success"
	ToastWarning ToastLevel = "warning"
	ToastError   ToastLevel = "error"
)

// ToastItem represents one active floating toast notification.
type ToastItem struct {
	ID        uint64
	Level     ToastLevel
	Title     string
	Message   string
	CreatedAt time.Time
}

type toastHub struct {
	mu    sync.Mutex
	seq   atomic.Uint64
	items []ToastItem
	rev   *ui.Signal[uint64]
}

var toastHubStore sync.Map // map[*AppState]*toastHub

func (a *AppState) ensureToastHub() *toastHub {
	if a == nil {
		return nil
	}
	if v, ok := toastHubStore.Load(a); ok {
		return v.(*toastHub)
	}
	h := &toastHub{rev: ui.NewSignal[uint64](0)}
	actual, _ := toastHubStore.LoadOrStore(a, h)
	return actual.(*toastHub)
}

// ShowToast pushes a non-blocking floating toast notification to the bottom-right corner.
func (a *AppState) ShowToast(level ToastLevel, title, message string) {
	if a == nil {
		return
	}
	title = strings.TrimSpace(title)
	message = strings.TrimSpace(message)
	if title == "" && message == "" {
		return
	}
	if len(message) > 220 {
		message = message[:220] + "…"
	}
	h := a.ensureToastHub()
	if h == nil {
		return
	}

	h.mu.Lock()
	// Deduplicate identical active toast messages to avoid spam.
	for _, existing := range h.items {
		if existing.Level == level && existing.Title == title && existing.Message == message {
			h.mu.Unlock()
			return
		}
	}
	id := h.seq.Add(1)
	h.items = append(h.items, ToastItem{
		ID:        id,
		Level:     level,
		Title:     title,
		Message:   message,
		CreatedAt: time.Now(),
	})
	if len(h.items) > 4 {
		h.items = h.items[len(h.items)-4:]
	}
	h.mu.Unlock()

	a.PostUI(func() {
		h.rev.Update(func(v uint64) uint64 { return v + 1 })
	})

	ttl := 4500 * time.Millisecond
	if level == ToastError || level == ToastWarning {
		ttl = 6500 * time.Millisecond
	}
	time.AfterFunc(ttl, func() {
		a.DismissToast(id)
	})
}

// ToastError displays a bottom-right error toast.
func (a *AppState) ToastError(title, message string) { a.ShowToast(ToastError, title, message) }

// ToastWarn displays a bottom-right warning toast.
func (a *AppState) ToastWarn(title, message string) { a.ShowToast(ToastWarning, title, message) }

// ToastSuccess displays a bottom-right success toast.
func (a *AppState) ToastSuccess(title, message string) { a.ShowToast(ToastSuccess, title, message) }

// ToastInfo displays a bottom-right info toast.
func (a *AppState) ToastInfo(title, message string) { a.ShowToast(ToastInfo, title, message) }

// DismissToast removes an active toast by ID.
func (a *AppState) DismissToast(id uint64) {
	if a == nil {
		return
	}
	h := a.ensureToastHub()
	if h == nil {
		return
	}
	h.mu.Lock()
	changed := false
	next := h.items[:0]
	for _, it := range h.items {
		if it.ID == id {
			changed = true
			continue
		}
		next = append(next, it)
	}
	h.items = next
	h.mu.Unlock()
	if changed {
		a.PostUI(func() {
			h.rev.Update(func(v uint64) uint64 { return v + 1 })
		})
	}
}

// ActiveToastsPeek returns a snapshot of currently visible toasts (for tests & inspection).
func (a *AppState) ActiveToastsPeek() []ToastItem {
	h := a.ensureToastHub()
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]ToastItem, len(h.items))
	copy(cp, h.items)
	return cp
}

// RenderToastOverlay mounts the non-blocking bottom-right floating Toast stack.
func RenderToastOverlay(app *AppState) {
	if app == nil {
		return
	}
	h := app.ensureToastHub()
	if h == nil {
		return
	}
	ui.Dynamic(func() {
		_ = h.rev.Get()
		h.mu.Lock()
		items := make([]ToastItem, len(h.items))
		copy(items, h.items)
		h.mu.Unlock()
		if len(items) == 0 {
			return
		}
		ui.Column().Style(
			s.Position(s.Absolute),
			s.Right(16),
			s.Bottom(34),
			s.ZIndex(9500),
			s.Width(360),
			s.MaxWidth(s.Percent(42)),
			s.Gap(8),
		).Children(func() {
			for _, it := range items {
				it := it
				accent := s.Palette.Accent
				icon := IconInfo
				switch it.Level {
				case ToastError:
					accent = s.Palette.Danger
					icon = IconWarning
				case ToastWarning:
					accent = s.Palette.Warning
					icon = IconShield
				case ToastSuccess:
					accent = s.Palette.Success
					icon = IconCheckSquare
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1, 1, 1, 3),
					s.BorderColor(accent),
					s.Align(s.Start),
					s.Gap(8),
				).Children(func() {
					ui.Icon(icon).Style(s.Width(14), s.Height(14), s.TextColor(accent), s.Shrink(0), s.Margin(2, 0, 0, 0))
					ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(2)).Children(func() {
						if it.Title != "" {
							ui.Text(it.Title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
						}
						if it.Message != "" {
							ui.Text(it.Message).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						}
					})
					GhostIconButton(IconClose, app.TP("about.close"), false, func() {
						app.DismissToast(it.ID)
					})
				})
			}
		})
	})
}
