// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file components_buttons.go
 * @brief Standardized Design System primitives delegating directly to `nothing/button`,
 *        `nothing/dialog`, and `nothing/feedback` (UI1 disabled reason tooltips,
 *        UI4 >=24px hit targets, 3-tier height hierarchy, modal chrome, and empty states).
 * @ingroup workbench
 */
package workbench

import (
	"github.com/scriptk1d/nothing/button"
	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/feedback"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// StudioModalBackdropAlpha is the single standardized backdrop opacity for all modal dialogs.
const StudioModalBackdropAlpha = dialog.BackdropAlpha

// StudioModalBackdropColor returns the unified modal backdrop scrim color from nothing/dialog.
func StudioModalBackdropColor() s.Color {
	return dialog.BackdropColor()
}

// ApplyCompactDialogPanelStyle delegates standardized modal chrome to nothing/dialog.
func ApplyCompactDialogPanelStyle(panel ui.Element, preferredW float32) {
	dialog.ApplyPanelStyle(panel, preferredW)
}

// ActionButton renders an atomic nothing/button control supporting DisabledReason,
// Loading spinner, LoadingTooltip, and 3-tier heights (UI1 & UI4).
func ActionButton(opts button.Options) ui.Element {
	return button.Render(opts)
}

// SecondaryButton renders a standardized neutral-outlined secondary button (28px modal footer height).
func SecondaryButton[T ui.StringValue](label T, onClick func()) ui.Element {
	return button.Secondary(label, onClick)
}

// SecondaryButtonSM renders a standardized compact neutral-outlined button (24px toolbar height).
func SecondaryButtonSM[T ui.StringValue](label T, onClick func()) ui.Element {
	return button.SecondarySM(label, onClick)
}

// DangerButton renders a standardized solid semantic-danger CTA button (28px modal footer height).
func DangerButton[T ui.StringValue](label T, onClick func()) ui.Element {
	return button.Danger(label, onClick)
}

// DangerButtonSM renders a standardized compact semantic-danger button (24px toolbar height).
func DangerButtonSM[T ui.StringValue](label T, onClick func()) ui.Element {
	return button.DangerSM(label, onClick)
}

// ChipButton renders a standardized 24px clickable pill chip via nothing/button.
func ChipButton(text string, tip string, active bool, onClick func()) ui.Element {
	return button.Chip(text, tip, active, onClick)
}

// RenderEmptyState renders a centered empty-state placeholder via nothing/feedback.
func RenderEmptyState(icon *ui.SVG, title string, hint string, action func()) {
	feedback.EmptyState(icon, title, hint, action)
}
