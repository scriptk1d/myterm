// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file confirm_dialog.go
 * @brief Unified consequence-aware confirmation modal controller powered by
 *        `github.com/scriptk1d/nothing/dialog.Confirm` (v0.9.1+), providing localized
 *        typed-phrase confirmation, WCAG-safe semantic colors, and Escape/backdrop
 *        OnCancel semantics without shifting page layout.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"sync"

	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/ui"
)

// ConfirmRequest describes a consequence-graded confirmation prompt (UI2).
type ConfirmRequest struct {
	Title            string
	Message          string
	Impact           string
	Severity         dialog.Severity
	ConfirmLabel     string
	CancelLabel      string
	RequireTypedText string
	OnConfirm        func()
	OnCancel         func()
}

type workbenchConfirmHub struct {
	open *ui.Signal[bool]
	rev  *ui.Signal[uint64]
	mu   sync.Mutex
	req  ConfirmRequest
}

var confirmHubStore sync.Map // map[*AppState]*workbenchConfirmHub

func (a *AppState) ensureConfirmHub() *workbenchConfirmHub {
	if a == nil {
		return nil
	}
	if v, ok := confirmHubStore.Load(a); ok {
		return v.(*workbenchConfirmHub)
	}
	h := &workbenchConfirmHub{
		open: ui.NewSignal(false),
		rev:  ui.NewSignal[uint64](0),
	}
	actual, _ := confirmHubStore.LoadOrStore(a, h)
	return actual.(*workbenchConfirmHub)
}

// RequestConfirmDialog opens the unified consequence-aware confirmation modal without shifting page layout.
func (a *AppState) RequestConfirmDialog(req ConfirmRequest) {
	if a == nil {
		return
	}
	h := a.ensureConfirmHub()
	if h == nil {
		return
	}
	if req.Severity == "" {
		req.Severity = dialog.SeverityWarning
	}
	if strings.TrimSpace(req.CancelLabel) == "" {
		req.CancelLabel = a.TP("sudo.cancel")
	}
	if strings.TrimSpace(req.ConfirmLabel) == "" {
		if req.Severity == dialog.SeverityDanger {
			req.ConfirmLabel = a.TP("confirm.danger_btn")
		} else {
			req.ConfirmLabel = a.TP("confirm.ok_btn")
		}
	}
	h.mu.Lock()
	h.req = req
	h.mu.Unlock()
	h.rev.Update(func(v uint64) uint64 { return v + 1 })
	h.open.Set(true)
	a.bumpToastOverlayLayer()
}

// ConfirmDialogOpenPeek reports whether the unified confirmation modal is currently open.
func (a *AppState) ConfirmDialogOpenPeek() bool {
	h := a.ensureConfirmHub()
	return h != nil && h.open.Peek()
}

// CurrentConfirmRequestPeek returns a copy of the active confirmation request (for tests & inspection).
func (a *AppState) CurrentConfirmRequestPeek() ConfirmRequest {
	h := a.ensureConfirmHub()
	if h == nil {
		return ConfirmRequest{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.req
}

// RenderWorkbenchConfirmDialog mounts the localized, theme-adaptive UI2 confirmation modal via nothing/dialog.Confirm.
func RenderWorkbenchConfirmDialog(app *AppState) {
	if app == nil {
		return
	}
	h := app.ensureConfirmHub()
	if h == nil {
		return
	}

	ui.Dynamic(func() {
		_ = app.Locale.Get()
		rev := h.rev.Get()
		if rev == 0 {
			return
		}
		h.mu.Lock()
		req := h.req
		h.mu.Unlock()

		sev := req.Severity
		if sev == "" {
			sev = dialog.SeverityWarning
		}
		required := strings.TrimSpace(req.RequireTypedText)
		typedPrompt := ""
		typedReason := ""
		if required != "" {
			typedPrompt = fmt.Sprintf(app.T("confirm.type_to_confirm_fmt"), required)
			typedReason = fmt.Sprintf(app.TP("confirm.type_to_enable_fmt"), required)
		}

		dialog.Confirm(dialog.ConfirmConfig{
			Open:                   h.open,
			Title:                  req.Title,
			Message:                req.Message,
			Impact:                 req.Impact,
			Severity:               sev,
			ConfirmLabel:           req.ConfirmLabel,
			CancelLabel:            req.CancelLabel,
			TypedPromptLabel:       typedPrompt,
			TypedDisabledReason:    typedReason,
			CloseTooltip:           app.TP("conn.close") + " (Esc)",
			RequireTypedText:       required,
			PreventBackdropDismiss: sev == dialog.SeverityDanger,
			Width:                  460,
			OnConfirm:              req.OnConfirm,
			OnCancel:               req.OnCancel,
		})
	})
}
