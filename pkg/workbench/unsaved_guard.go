// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file unsaved_guard.go
 * @brief HCI UI5 Input-as-Commitment & Unsaved Protection: blur/touched field validation
 *        gating (`FormTouchTracker`), cross-studio dirty tab detection (`IsTabDirtyPeek`),
 *        and consequence-aware close interception (`RequestCloseTab` & window close summary).
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/scriptk1d/nothing/dialog"
	"github.com/scriptk1d/nothing/ui"
)

// FormTouchTracker implements UI5 blur/touched validation gating so form errors only appear
// after the user interacts with a field (or attempts submission), and never wipe user input on error.
type FormTouchTracker struct {
	touched   *ui.Set[string]
	submitted *ui.Signal[bool]
}

// NewFormTouchTracker creates a reactive field-touch & submit-attempt tracker.
func NewFormTouchTracker() *FormTouchTracker {
	return &FormTouchTracker{
		touched:   ui.NewSet[string](),
		submitted: ui.NewSignal(false),
	}
}

// MarkTouched records that fieldKey has been blurred or edited.
func (ft *FormTouchTracker) MarkTouched(fieldKey string) {
	if ft != nil && ft.touched != nil && fieldKey != "" {
		ft.touched.Add(fieldKey)
	}
}

// IsTouched reports reactively whether fieldKey has been interacted with.
func (ft *FormTouchTracker) IsTouched(fieldKey string) bool {
	if ft == nil || ft.touched == nil {
		return false
	}
	return ft.touched.Has(fieldKey)
}

// IsTouchedPeek reports non-reactively whether fieldKey has been interacted with.
func (ft *FormTouchTracker) IsTouchedPeek(fieldKey string) bool {
	if ft == nil || ft.touched == nil {
		return false
	}
	return ft.touched.PeekHas(fieldKey)
}

// MarkSubmitted reveals validation errors on all fields after a submit attempt.
func (ft *FormTouchTracker) MarkSubmitted() {
	if ft != nil && ft.submitted != nil {
		ft.submitted.Set(true)
	}
}

// Reset clears touched and submitted flags without wiping form field values.
func (ft *FormTouchTracker) Reset() {
	if ft == nil {
		return
	}
	if ft.touched != nil {
		ft.touched.Clear()
	}
	if ft.submitted != nil {
		ft.submitted.Set(false)
	}
}

// ShouldShowError returns errText only when fieldKey was touched or form submission was attempted (UI5).
func (ft *FormTouchTracker) ShouldShowError(fieldKey, errText string) string {
	if strings.TrimSpace(errText) == "" {
		return ""
	}
	if ft == nil {
		return errText
	}
	if (ft.submitted != nil && ft.submitted.Get()) || (ft.touched != nil && ft.touched.Has(fieldKey)) {
		return errText
	}
	return ""
}

// IsTabDirtyPeek checks non-reactively whether tab holds unsaved editor or studio configuration edits (UI5).
func (a *AppState) IsTabDirtyPeek(tab *TabSession) bool {
	if tab == nil {
		return false
	}
	switch tab.Kind {
	case TabKindEditor:
		return tab.EditorDirty != nil && tab.EditorDirty.Peek()
	case TabKindVSphere:
		st := getVSphereStudioForTab(tab)
		if st == nil || st.SelectedKind.Peek() != "vm" {
			return false
		}
		selRef := st.SelectedRef.Peek()
		inv := st.Inventory.Peek()
		if inv == nil || selRef == "" {
			return false
		}
		for _, vm := range inv.VMs {
			if vm.RefID == selRef {
				curCPU := strings.TrimSpace(st.EditVCPU.Peek())
				curMem := strings.TrimSpace(st.EditMemMB.Peek())
				curNotes := st.EditNotes.Peek()
				if curCPU != "" && curCPU != strconv.Itoa(int(vm.NumCPU)) {
					return true
				}
				if curMem != "" && curMem != strconv.Itoa(int(vm.MemoryMB)) {
					return true
				}
				if curNotes != vm.Annotation && (curCPU != "" || curMem != "") {
					return true
				}
				return false
			}
		}
	}
	return false
}

// IsTabDirtyReactive checks reactively whether tab holds unsaved edits so the tab strip renders a "● " badge (UI5).
func (a *AppState) IsTabDirtyReactive(tab *TabSession) bool {
	if tab == nil {
		return false
	}
	switch tab.Kind {
	case TabKindEditor:
		return tab.EditorDirty != nil && tab.EditorDirty.Get()
	case TabKindVSphere:
		st := getVSphereStudioForTab(tab)
		if st == nil || st.SelectedKind.Get() != "vm" {
			return false
		}
		selRef := st.SelectedRef.Get()
		inv := st.Inventory.Get()
		if inv == nil || selRef == "" {
			return false
		}
		curCPU := strings.TrimSpace(st.EditVCPU.Get())
		curMem := strings.TrimSpace(st.EditMemMB.Get())
		curNotes := st.EditNotes.Get()
		for _, vm := range inv.VMs {
			if vm.RefID == selRef {
				if curCPU != "" && curCPU != strconv.Itoa(int(vm.NumCPU)) {
					return true
				}
				if curMem != "" && curMem != strconv.Itoa(int(vm.MemoryMB)) {
					return true
				}
				if curNotes != vm.Annotation && (curCPU != "" || curMem != "") {
					return true
				}
				return false
			}
		}
	}
	return false
}

// DirtyTabsSummaryPeek returns titles of all open tabs that currently have unsaved modifications.
func (a *AppState) DirtyTabsSummaryPeek() []string {
	if a == nil || a.Tabs == nil {
		return nil
	}
	var out []string
	for _, t := range a.Tabs.Peek() {
		if a.IsTabDirtyPeek(t) {
			ttl := t.ID
			if t.Title != nil && strings.TrimSpace(t.Title.Peek()) != "" {
				ttl = strings.TrimSpace(t.Title.Peek())
			}
			out = append(out, ttl)
		}
	}
	return out
}

// RequestCloseTab closes tabID immediately if clean, or opens a UI5 unsaved-changes confirmation
// dialog when the tab contains unsaved editor or configuration changes.
func (a *AppState) RequestCloseTab(tabID string) bool {
	if a == nil || tabID == "" {
		return false
	}
	tab := a.findTabByIDPeek(tabID)
	if tab == nil {
		return false
	}
	if tab.IsPinnedPeek() {
		a.StatusBanner.Set(a.TP("tab.pinned_guard"))
		return false
	}
	if !a.IsTabDirtyPeek(tab) {
		a.CloseTab(tabID)
		return true
	}
	ttl := tab.ID
	if tab.Title != nil && strings.TrimSpace(tab.Title.Peek()) != "" {
		ttl = strings.TrimSpace(tab.Title.Peek())
	}
	a.RequestConfirmDialog(ConfirmRequest{
		Title:        a.TP("unsaved.close_tab_title"),
		Message:      fmt.Sprintf(a.TP("unsaved.close_tab_msg"), ttl),
		Impact:       a.TP("unsaved.close_tab_impact"),
		Severity:     dialog.SeverityWarning,
		ConfirmLabel: a.TP("unsaved.discard_btn"),
		CancelLabel:  a.TP("sudo.cancel"),
		OnConfirm: func() {
			a.CloseTab(tabID)
		},
	})
	return false
}
