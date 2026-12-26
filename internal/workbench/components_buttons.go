// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file components_buttons.go
 * @brief Standardized Design System primitives (SecondaryButton, DangerButton, ChipButton,
 *        StudioModalBackdropAlpha, ApplyCompactDialogPanelStyle, RenderEmptyState) unifying
 *        button hierarchy, modal chrome, and empty states across the workbench.
 * @ingroup workbench
 */
package workbench

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// StudioModalBackdropAlpha is the single standardized backdrop opacity for all modal dialogs.
const StudioModalBackdropAlpha = 0.60

// StudioModalBackdropColor returns the unified modal backdrop scrim color.
func StudioModalBackdropColor() s.Color {
	return s.RGBA(0, 0, 0, StudioModalBackdropAlpha)
}

// ApplyCompactDialogPanelStyle applies standardized chrome to compact Alert/Form modals
// that should not expose a Maximize toggle button.
func ApplyCompactDialogPanelStyle(panel ui.Element, preferredW float32) {
	w := preferredW
	if w <= 0 {
		w = 460
	}
	panel.Role(ui.RoleDialog).Style(
		s.Width(w),
		s.MinWidth(300),
		s.MaxWidth(s.Percent(95)),
		s.MaxHeight(s.Percent(92)),
		s.Padding(16, 20),
		s.Radius(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.42)}),
		s.Overflow(s.Clip),
	)
}

// SecondaryButton renders a standardized neutral-outlined secondary button (28px modal footer height).
func SecondaryButton[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(28),
		s.Padding(0, 12),
		s.Radius(5),
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
		s.Cursor(s.CursorPointer),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// SecondaryButtonSM renders a standardized compact neutral-outlined button (24px toolbar height).
func SecondaryButtonSM[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(24),
		s.Padding(0, 9),
		s.Radius(4),
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
		s.Cursor(s.CursorPointer),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// DangerButton renders a standardized solid semantic-danger CTA button (28px modal footer height)
// with guaranteed high-contrast white text on the danger fill.
func DangerButton[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(28),
		s.Padding(0, 12),
		s.Radius(5),
		s.FontSize(11),
		s.FontWeight(s.Semibold),
		s.Background(s.Hex("#DC2626")),
		s.BorderWidth(1),
		s.BorderColor(s.Hex("#DC2626")),
		s.TextColor(s.Hex("#FFFFFF")),
		s.Hover(s.Opacity(0.88)),
		s.Cursor(s.CursorPointer),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// DangerButtonSM renders a standardized compact semantic-danger button (24px toolbar height).
func DangerButtonSM[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(24),
		s.Padding(0, 9),
		s.Radius(4),
		s.FontSize(11),
		s.FontWeight(s.Semibold),
		s.Background(s.Hex("#DC2626")),
		s.BorderWidth(1),
		s.BorderColor(s.Hex("#DC2626")),
		s.TextColor(s.Hex("#FFFFFF")),
		s.Hover(s.Opacity(0.88)),
		s.Cursor(s.CursorPointer),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// ChipButton renders a compact clickable pill chip with an explicit subtle border so presets,
// quick-insert helpers, and secondary toggles are clearly distinguishable from static labels.
func ChipButton(text string, tip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.Text
	bg := s.Palette.Background
	border := s.Palette.Border
	weight := s.Regular
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
		border = s.Palette.Accent
		weight = s.Semibold
	}
	btn := ui.ButtonBase().
		Label(text).
		Tooltip(tip).
		Style(
			s.Height(24),
			s.Padding(0, 8),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Text(text).Style(
			s.FontSize(11),
			s.FontWeight(weight),
			s.TextColor(fg),
			s.SingleLine(true),
		)
	})
}

// RenderEmptyState renders a centered empty-state placeholder with icon, title, hint, and optional action.
func RenderEmptyState(icon *ui.SVG, title string, hint string, action func()) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(20, 16),
		s.Gap(6),
		s.Align(s.Center),
		s.Justify(s.Center),
	).Children(func() {
		if icon != nil {
			ui.Icon(icon).Style(s.Width(22), s.Height(22), s.TextColor(s.Palette.TextMuted), s.Opacity(0.7))
		}
		if title != "" {
			ui.Text(title).Style(
				s.FontSize(12),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Text),
			)
		}
		if hint != "" {
			ui.Text(hint).Style(
				s.FontSize(11),
				s.TextColor(s.Palette.TextMuted),
			)
		}
		if action != nil {
			ui.Row().Style(s.Padding(4, 0, 0, 0)).Children(action)
		}
	})
}
