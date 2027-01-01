/**
 * @file tab_ergonomics.go
 * @brief Tab pinning, custom tab rename lock, semantic environment color tagging, drag-to-reorder tabs,
 *        and non-destructive temporary split-pane maximize/zoom (`Ctrl+Shift+Z`).
 * @ingroup workbench
 */
package workbench

import (
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// DraggedTab carries the tab ID during horizontal tab-strip drag-and-drop reordering.
type DraggedTab struct {
	ID string
}

// TabColorPreset defines one semantic environment color tag for quick visual tab differentiation.
type TabColorPreset struct {
	Hex      string
	LabelKey string
}

// BuiltInTabColorPresets lists the 6 semantic environment badge colors.
var BuiltInTabColorPresets = []TabColorPreset{
	{Hex: "#ef4444", LabelKey: "tab.color_prod"},
	{Hex: "#f59e0b", LabelKey: "tab.color_stage"},
	{Hex: "#10b981", LabelKey: "tab.color_dev"},
	{Hex: "#3b82f6", LabelKey: "tab.color_net"},
	{Hex: "#a855f7", LabelKey: "tab.color_jump"},
	{Hex: "#64748b", LabelKey: "tab.color_muted"},
}

// TabRenameUIState drives the lightweight inline tab rename modal.
type TabRenameUIState struct {
	Open       *ui.Signal[bool]
	TabID      string
	TitleDraft *ui.Signal[string]
}

func NewTabRenameUIState() *TabRenameUIState {
	return &TabRenameUIState{
		Open:       ui.NewSignal(false),
		TitleDraft: ui.NewSignal(""),
	}
}

// EffectiveBadgeHex returns the reactive badge color of tab (falling back to tab.BadgeHex).
func (t *TabSession) EffectiveBadgeHex() string {
	if t == nil {
		return "#3b82f6"
	}
	if t.BadgeColor != nil {
		if c := strings.TrimSpace(t.BadgeColor.Get()); c != "" {
			return c
		}
	}
	if t.BadgeHex != "" {
		return t.BadgeHex
	}
	return "#3b82f6"
}

// EffectiveBadgeHexPeek returns the non-tracking badge color of tab.
func (t *TabSession) EffectiveBadgeHexPeek() string {
	if t == nil {
		return "#3b82f6"
	}
	if t.BadgeColor != nil {
		if c := strings.TrimSpace(t.BadgeColor.Peek()); c != "" {
			return c
		}
	}
	if t.BadgeHex != "" {
		return t.BadgeHex
	}
	return "#3b82f6"
}

// IsPinnedPeek reports whether tab is currently pinned against accidental closure.
func (t *TabSession) IsPinnedPeek() bool {
	return t != nil && t.Pinned != nil && t.Pinned.Peek()
}

// ToggleTabPinned pins or unpins tab, moving newly pinned tabs neatly next to existing pinned tabs at the left.
func (a *AppState) ToggleTabPinned(tab *TabSession) {
	if a == nil || tab == nil || tab.Pinned == nil {
		return
	}
	nextPinned := !tab.Pinned.Peek()
	tab.Pinned.Set(nextPinned)

	cur := a.Tabs.Peek()
	if len(cur) <= 1 {
		return
	}
	pinned := make([]*TabSession, 0, len(cur))
	unpinned := make([]*TabSession, 0, len(cur))
	for _, item := range cur {
		if item.IsPinnedPeek() {
			pinned = append(pinned, item)
		} else {
			unpinned = append(unpinned, item)
		}
	}
	reordered := make([]*TabSession, 0, len(cur))
	reordered = append(reordered, pinned...)
	reordered = append(reordered, unpinned...)
	a.Tabs.Set(reordered)
}

// ReorderTabBefore moves dragID immediately before targetID in the tab strip (respecting pinned vs unpinned grouping).
func (a *AppState) ReorderTabBefore(dragID, targetID string) {
	if a == nil || dragID == "" || targetID == "" || dragID == targetID {
		return
	}
	cur := a.Tabs.Peek()
	dragIdx, targetIdx := -1, -1
	for i, t := range cur {
		if t.ID == dragID {
			dragIdx = i
		}
		if t.ID == targetID {
			targetIdx = i
		}
	}
	if dragIdx < 0 || targetIdx < 0 {
		return
	}
	dragTab := cur[dragIdx]
	targetTab := cur[targetIdx]
	if dragTab.IsPinnedPeek() != targetTab.IsPinnedPeek() {
		return
	}

	without := make([]*TabSession, 0, len(cur)-1)
	for i, t := range cur {
		if i != dragIdx {
			without = append(without, t)
		}
	}
	insertAt := 0
	for i, t := range without {
		if t.ID == targetID {
			insertAt = i
			break
		}
	}
	if dragIdx < targetIdx {
		insertAt++
	}
	next := make([]*TabSession, 0, len(cur))
	next = append(next, without[:insertAt]...)
	next = append(next, dragTab)
	next = append(next, without[insertAt:]...)
	a.Tabs.Set(next)
}

// OpenTabRenameDialog opens the custom tab title dialog pre-populated with tab's current title.
func (a *AppState) OpenTabRenameDialog(tab *TabSession) {
	if a == nil || tab == nil || a.TabRenameUI == nil {
		return
	}
	a.TabRenameUI.TabID = tab.ID
	a.TabRenameUI.TitleDraft.Set(tab.Title.Peek())
	a.TabRenameUI.Open.Set(true)
}

// RenameTab assigns a custom user title to tab and locks it against OSC 0/2 overwrites.
func (a *AppState) RenameTab(tab *TabSession, customTitle string) {
	if a == nil || tab == nil {
		return
	}
	trimmed := strings.TrimSpace(customTitle)
	if trimmed == "" {
		return
	}
	tab.Title.Set(trimmed)
	if tab.CustomTitleLocked != nil {
		tab.CustomTitleLocked.Set(true)
	}
}

// ResetTabCustomTitle unlocks tab's custom title so automatic shell/session titles resume.
func (a *AppState) ResetTabCustomTitle(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if tab.CustomTitleLocked != nil {
		tab.CustomTitleLocked.Set(false)
	}
}

// SetTabBadgeColor updates tab's live badge color across both the tab bar and split-pane mini-headers.
func (a *AppState) SetTabBadgeColor(tab *TabSession, hexColor string) {
	if a == nil || tab == nil || strings.TrimSpace(hexColor) == "" {
		return
	}
	tab.BadgeHex = hexColor
	if tab.BadgeColor != nil {
		tab.BadgeColor.Set(hexColor)
	}
}

// CloseOtherUnpinnedTabs closes all unpinned tabs except keepTabID.
func (a *AppState) CloseOtherUnpinnedTabs(keepTabID string) {
	if a == nil {
		return
	}
	for _, other := range a.Tabs.Peek() {
		if other.ID != keepTabID && !other.IsPinnedPeek() {
			a.RequestCloseTab(other.ID)
		}
	}
}

// CloseUnpinnedTabsToRight closes all unpinned tabs positioned to the right of tabID.
func (a *AppState) CloseUnpinnedTabsToRight(tabID string) {
	if a == nil {
		return
	}
	seen := false
	for _, item := range a.Tabs.Peek() {
		if item.ID == tabID {
			seen = true
			continue
		}
		if seen && !item.IsPinnedPeek() {
			a.RequestCloseTab(item.ID)
		}
	}
}

// ToggleSplitPaneZoom temporarily maximizes a single split pane to 100% of the center workspace
// (or restores the multi-pane split tree) without altering SplitRoot structure or split ratios!
func (a *AppState) ToggleSplitPaneZoom(tab *TabSession) {
	if a == nil || a.ZoomedSplitTabID == nil {
		return
	}
	if !a.IsWorkspaceSplit() {
		a.ZoomedSplitTabID.Set("")
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil {
		return
	}
	if a.ZoomedSplitTabID.Peek() == tab.ID {
		a.ZoomedSplitTabID.Set("")
		return
	}
	// Verify tab is actually one of the split panes
	inSplit := false
	for _, id := range a.SplitLeafTabIDs() {
		if id == tab.ID {
			inSplit = true
			break
		}
	}
	if !inSplit && a.WorkspaceSplitAxis.Peek() != "" {
		inSplit = a.PrimaryTabID.Peek() == tab.ID || a.SecondaryTabID.Peek() == tab.ID
	}
	if !inSplit {
		return
	}
	a.SetActiveTab(tab.ID)
	a.ZoomedSplitTabID.Set(tab.ID)
}

// PopulateTabColorSubmenu populates the 6 semantic environment color tags inside a tab context menu.
func (a *AppState) PopulateTabColorSubmenu(m *ui.Menu, tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	curHex := strings.ToLower(tab.EffectiveBadgeHexPeek())
	for _, preset := range BuiltInTabColorPresets {
		p := preset
		m.Item("● " + a.TP(p.LabelKey)).
			Subtitle(p.Hex).
			Checked(curHex == strings.ToLower(p.Hex)).
			OnClick(func() {
				a.SetTabBadgeColor(tab, p.Hex)
			})
	}
}

// RenderTabRenameDialog mounts the modal dialog for custom tab renaming.
func RenderTabRenameDialog(app *AppState) {
	if app == nil || app.TabRenameUI == nil {
		return
	}
	st := app.TabRenameUI

	applyFn := func() {
		target := app.findTabByIDPeek(st.TabID)
		if target != nil {
			app.RenameTab(target, st.TitleDraft.Peek())
		}
		st.Open.Set(false)
	}

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 440)
		panel.Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("tab.rename_title")).Style(s.FontSize(13.5), s.FontWeight(s.Bold))
						GhostIconButton(IconClose, app.TP("conn.close"), false, func() { st.Open.Set(false) })
					})
					ui.TextInput(st.TitleDraft).
						Placeholder(app.T("tab.rename_ph")).
						OnSubmit(applyFn).
						Style(s.Width(s.Fill))
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						SecondaryButton(app.T("tab.reset_title"), func() {
							if target := app.findTabByIDPeek(st.TabID); target != nil {
								app.ResetTabCustomTitle(target)
							}
							st.Open.Set(false)
						})
						ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
							SecondaryButton(app.T("conn.cancel"), func() { st.Open.Set(false) })
							ui.PrimaryButton(app.T("filer.apply_btn")).OnClick(applyFn)
						})
					})
				})
			})
		})
	})
}
