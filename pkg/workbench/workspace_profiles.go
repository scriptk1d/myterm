/**
 * @file workspace_profiles.go
 * @brief Multi-Tab & Recursive 4-Directional Split-Tree Workspace Profiles (Session Groups):
 *        snapshot and restore open session tabs, split ratios, sync-input channels, working directories, and SSH tunnels.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

// WorkspaceProfilesUIState holds reactive state for the Workspace Profiles / Session Groups modal.
type WorkspaceProfilesUIState struct {
	Open           *ui.Signal[bool]
	NewName        *ui.Signal[string]
	ReplaceCurrent *ui.Signal[bool]
	SelectedID     *ui.Signal[string]
}

// NewWorkspaceProfilesUIState initializes reactive signals for the Workspace Profiles manager.
func NewWorkspaceProfilesUIState() *WorkspaceProfilesUIState {
	return &WorkspaceProfilesUIState{
		Open:           ui.NewSignal(false),
		NewName:        ui.NewSignal(""),
		ReplaceCurrent: ui.NewSignal(true),
		SelectedID:     ui.NewSignal(""),
	}
}

// OpenWorkspaceProfilesDialog opens the Workspace Profiles & Multi-Pane Session Groups dialog.
func (a *AppState) OpenWorkspaceProfilesDialog() {
	if a == nil || a.ProfilesUI == nil {
		return
	}
	if strings.TrimSpace(a.ProfilesUI.NewName.Peek()) == "" {
		a.ProfilesUI.NewName.Set(fmt.Sprintf("Workspace %s", time.Now().Format("01-02 15:04")))
	}
	a.ProfilesUI.Open.Set(true)
}

// SaveCurrentWorkspaceProfile snapshots all currently open session tabs, their recursive SplitRoot layout & percentages,
// sync-input channels, working directories, and SSH port-forward specs into `a.WorkspaceProfiles` and persists to `vault.json`.
func (a *AppState) SaveCurrentWorkspaceProfile(name string) (vault.StoredWorkspaceProfile, error) {
	if a == nil {
		return vault.StoredWorkspaceProfile{}, fmt.Errorf("nil app state")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = fmt.Sprintf("Workspace %s", time.Now().Format("2006-01-02 15:04"))
	}

	openTabs := a.Tabs.Peek()
	var storedTabs []vault.StoredProfileTab
	tabIDToSlot := make(map[string]string, len(openTabs))

	for _, t := range openTabs {
		if t == nil || t.Kind != TabKindSession {
			continue
		}
		uri := t.RawURI
		if t.IsLocalTerm || uri == "" {
			uri = "shell://local"
		}
		slotID := fmt.Sprintf("slot-%d", len(storedTabs)+1)
		tabIDToSlot[t.ID] = slotID

		var framerMap map[string]any
		if len(t.SavedFramerCfg) > 0 {
			framerMap = make(map[string]any, len(t.SavedFramerCfg))
			for k, v := range t.SavedFramerCfg {
				framerMap[k] = v
			}
		}

		storedTabs = append(storedTabs, vault.StoredProfileTab{
			SlotID:      slotID,
			Title:       t.Title.Peek(),
			URI:         uri,
			BadgeHex:    t.BadgeHex,
			Mode:        t.Mode.Peek(),
			WorkDir:     t.CurrentWorkDir(),
			SyncChannel: t.SyncChannel.Peek(),
			FramerCfg:   framerMap,
			Forwards:    t.SnapshotSavedForwardSpecs(),
		})
	}

	if len(storedTabs) == 0 {
		return vault.StoredWorkspaceProfile{}, fmt.Errorf("no open session tabs to snapshot")
	}

	activeSlot := tabIDToSlot[a.ActiveTabID.Peek()]
	if activeSlot == "" {
		activeSlot = storedTabs[0].SlotID
	}

	var storedTree *vault.StoredSplitNode
	if a.SplitRoot != nil {
		if rootSnap := a.SplitRoot.Peek(); rootSnap != nil {
			storedTree = serializeSplitNodeForProfile(rootSnap, tabIDToSlot)
		}
	}

	prof := vault.StoredWorkspaceProfile{
		ID:           fmt.Sprintf("wprof-%d", time.Now().UnixNano()),
		Name:         name,
		CreatedAt:    time.Now().Format("2006-01-02 15:04"),
		Tabs:         storedTabs,
		ActiveSlotID: activeSlot,
		SplitTree:    storedTree,
	}

	cur := a.WorkspaceProfiles.Peek()
	replaced := false
	next := make([]vault.StoredWorkspaceProfile, 0, len(cur)+1)
	for _, existing := range cur {
		if strings.EqualFold(existing.Name, name) {
			prof.ID = existing.ID
			next = append(next, prof)
			replaced = true
		} else {
			next = append(next, existing)
		}
	}
	if !replaced {
		next = append(next, prof)
	}
	a.WorkspaceProfiles.Set(next)
	_ = a.SaveVault()
	a.StatusBanner.Set(fmt.Sprintf("Saved workspace profile %q (%d tab(s))", prof.Name, len(prof.Tabs)))
	return prof, nil
}

func serializeSplitNodeForProfile(n *SplitNode, tabIDToSlot map[string]string) *vault.StoredSplitNode {
	if n == nil {
		return nil
	}
	if n.isLeaf() {
		slot, ok := tabIDToSlot[n.TabID]
		if !ok || slot == "" {
			return nil
		}
		return &vault.StoredSplitNode{SlotID: slot}
	}
	left := serializeSplitNodeForProfile(n.First, tabIDToSlot)
	right := serializeSplitNodeForProfile(n.Second, tabIDToSlot)
	if left == nil && right == nil {
		return nil
	}
	if left == nil {
		return right
	}
	if right == nil {
		return left
	}
	pct := float32(50)
	if n.Pct != nil {
		pct = n.Pct.Peek()
	}
	return &vault.StoredSplitNode{
		Axis:   n.Axis,
		Pct:    pct,
		First:  left,
		Second: right,
	}
}

// RestoreWorkspaceProfile launches all tabs saved in `profileID`, reconstructs the exact multi-pane `SplitRoot`
// hierarchy and percentages, restores Sync Input channels, and self-heals saved SSH `-L / -R / -D` tunnels upon connect!
func (a *AppState) RestoreWorkspaceProfile(profileID string, replaceCurrent bool) error {
	if a == nil || a.WorkspaceProfiles == nil {
		return fmt.Errorf("workspace profiles unavailable")
	}
	var target *vault.StoredWorkspaceProfile
	for _, wp := range a.WorkspaceProfiles.Peek() {
		if wp.ID == profileID || strings.EqualFold(wp.Name, profileID) {
			cp := wp
			target = &cp
			break
		}
	}
	if target == nil {
		return fmt.Errorf("workspace profile %q not found", profileID)
	}
	if len(target.Tabs) == 0 {
		return fmt.Errorf("workspace profile %q has no tabs", target.Name)
	}

	if replaceCurrent {
		existing := append([]*TabSession(nil), a.Tabs.Peek()...)
		for _, t := range existing {
			a.CloseTab(t.ID)
		}
		if a.SplitRoot != nil {
			a.SplitRoot.Set(nil)
		}
		a.WorkspaceSplitAxis.Set("")
		a.PrimaryTabID.Set("")
		a.SecondaryTabID.Set("")
	}

	slotToTabID := make(map[string]string, len(target.Tabs))
	var firstOpenedID string

	for _, st := range target.Tabs {
		var opened *TabSession
		if st.URI == "shell://local" || st.URI == "" {
			title := st.Title
			if title == "" {
				title = a.TP("shell.local_default")
			}
			opened = a.OpenLocalShellTabInDir(title, st.BadgeHex, st.WorkDir)
		} else {
			mode := ViewMode(st.Mode)
			if mode == "" {
				mode = ViewModeVT
			}
			opened = a.OpenProtocolSessionAsync(
				st.Title,
				st.URI,
				st.BadgeHex,
				mode,
				protocol.ConfigMap(st.FramerCfg),
				nil,
			)
			if opened != nil {
				if st.WorkDir != "" {
					opened.setWorkDir(st.WorkDir)
				}
				for _, fw := range st.Forwards {
					opened.RecordTabPortForward(protocol.ForwardType(fw.Type), fw.BindAddr, fw.TargetAddr)
				}
			}
		}
		if opened != nil {
			if st.SyncChannel >= 0 && st.SyncChannel <= 4 {
				opened.SyncChannel.Set(st.SyncChannel)
			}
			slotToTabID[st.SlotID] = opened.ID
			if firstOpenedID == "" {
				firstOpenedID = opened.ID
			}
		}
	}

	if target.SplitTree != nil && a.SplitRoot != nil {
		if rebuilt := deserializeSplitNodeFromProfile(target.SplitTree, slotToTabID); rebuilt != nil {
			a.SplitRoot.Set(rebuilt)
			if !rebuilt.isLeaf() && rebuilt.Pct != nil {
				a.WorkspaceSplitPct.Set(rebuilt.Pct.Peek())
			}
			a.syncLegacySplitSignals()
		}
	}

	activeID := slotToTabID[target.ActiveSlotID]
	if activeID == "" {
		activeID = firstOpenedID
	}
	if activeID != "" {
		a.SetActiveTab(activeID)
	}
	a.StatusBanner.Set(fmt.Sprintf("Restored workspace profile %q (%d tab(s))", target.Name, len(target.Tabs)))
	return nil
}

func deserializeSplitNodeFromProfile(sn *vault.StoredSplitNode, slotToTabID map[string]string) *SplitNode {
	if sn == nil {
		return nil
	}
	if sn.SlotID != "" && sn.First == nil && sn.Second == nil {
		tid := slotToTabID[sn.SlotID]
		if tid == "" {
			return nil
		}
		return newSplitLeaf(tid)
	}
	left := deserializeSplitNodeFromProfile(sn.First, slotToTabID)
	right := deserializeSplitNodeFromProfile(sn.Second, slotToTabID)
	if left == nil {
		return right
	}
	if right == nil {
		return left
	}
	axis := sn.Axis
	if axis != "vertical" {
		axis = "horizontal"
	}
	pct := sn.Pct
	if pct < 10 || pct > 90 {
		pct = 50
	}
	return &SplitNode{
		ID:     fmt.Sprintf("sp-node-%d", splitNodeSeq.Add(1)),
		Axis:   axis,
		Pct:    ui.NewSignal(pct),
		First:  left,
		Second: right,
	}
}

// DeleteWorkspaceProfile deletes a saved Workspace Profile by ID and persists to `vault.json`.
func (a *AppState) DeleteWorkspaceProfile(profileID string) {
	if a == nil || a.WorkspaceProfiles == nil {
		return
	}
	cur := a.WorkspaceProfiles.Peek()
	next := make([]vault.StoredWorkspaceProfile, 0, len(cur))
	for _, wp := range cur {
		if wp.ID != profileID {
			next = append(next, wp)
		}
	}
	a.WorkspaceProfiles.Set(next)
	_ = a.SaveVault()
}

func countSplitPanesInStoredNode(n *vault.StoredSplitNode) int {
	if n == nil {
		return 1
	}
	if n.SlotID != "" && n.First == nil && n.Second == nil {
		return 1
	}
	return countSplitPanesInStoredNode(n.First) + countSplitPanesInStoredNode(n.Second)
}

// RenderWorkspaceProfilesDialog mounts the Workspace Profiles & Multi-Pane Session Groups dialog.
func RenderWorkspaceProfilesDialog(app *AppState) {
	if app == nil || app.ProfilesUI == nil {
		return
	}
	st := app.ProfilesUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "wprof.title", 840, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(IconSplitH).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return app.T("wprof.title") }).
						Style(s.FontSize(15), s.FontWeight(s.Bold), s.SingleLine(true))
					InfoHelpPopover(app, func() string { return app.T("wprof.subtitle") })
				})
				RenderStudioHeaderRightControls(app, "wprof.title", 840, 0, app.TP("conn.close"), func() { st.Open.Set(false) })
			})

			// Save Current Snapshot Bar
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.NewName).
					Placeholder(app.TP("wprof.name_ph")).
					OnSubmit(func() {
						_, _ = app.SaveCurrentWorkspaceProfile(st.NewName.Peek())
					}).
					Style(s.Grow(1), s.MinWidth(0))

				ui.PrimaryButton(app.T("wprof.save_btn")).OnClick(func() {
					_, _ = app.SaveCurrentWorkspaceProfile(st.NewName.Peek())
				})
			})

			ui.Checkbox(st.ReplaceCurrent, app.T("wprof.replace_chk"))

			ui.ScrollView().Style(s.Height(290), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					profiles := app.WorkspaceProfiles.Get()
					if len(profiles) == 0 {
						ui.Box().Style(s.Padding(28, 12), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
							ui.Text(app.T("wprof.empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}

					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						for _, wpItem := range profiles {
							wp := wpItem
							panes := 1
							if wp.SplitTree != nil {
								panes = countSplitPanesInStoredNode(wp.SplitTree)
							}
							var uriPreview []string
							for i, tb := range wp.Tabs {
								if i >= 3 {
									uriPreview = append(uriPreview, fmt.Sprintf("+%d more", len(wp.Tabs)-3))
									break
								}
								uriPreview = append(uriPreview, app.DisplayURI(tb.URI))
							}

							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(9, 11),
								s.Radius(4),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Justify(s.SpaceBetween),
								s.Align(s.Center),
								s.Gap(10),
							).Children(func() {
								ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
									headline := fmt.Sprintf("%s  ·  %d Tabs / %d Split Pane(s)", wp.Name, len(wp.Tabs), panes)
									if wp.CreatedAt != "" {
										headline += "  (" + wp.CreatedAt + ")"
									}
									ui.Text(headline).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
									ui.Text(strings.Join(uriPreview, "  |  ")).
										Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})

								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
									GhostPillButton(app.T("wprof.restore_btn"), app.TP("wprof.restore_btn"), true, func() {
										_ = app.RestoreWorkspaceProfile(wp.ID, st.ReplaceCurrent.Peek())
										st.Open.Set(false)
									})
									GhostPillButton(app.T("wprof.delete_btn"), app.TP("wprof.delete_btn"), false, func() {
										app.DeleteWorkspaceProfile(wp.ID)
									})
								})
							})
						}
					})
				})
			})
		})
	})
}
