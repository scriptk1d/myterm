/**
 * @file split_tree.go
 * @brief Recursive 4-directional (Up / Down / Left / Right) center workspace split tree
 *        and interactive terminal right-click context menu.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/cryptolab"
)

// SplitDirection specifies one of the 4 cardinal window split directions around a terminal pane.
type SplitDirection string

const (
	SplitUp    SplitDirection = "up"
	SplitDown  SplitDirection = "down"
	SplitLeft  SplitDirection = "left"
	SplitRight SplitDirection = "right"
)

// SplitNode represents either a single terminal/session leaf (`TabID != ""`)
// or an internal horizontal/vertical split container (`First` and `Second` non-nil).
type SplitNode struct {
	ID     string
	TabID  string              // Leaf tab ID (empty on internal split nodes)
	Axis   string              // "horizontal" (Left | Right) or "vertical" (Up / Down)
	Pct    *ui.Signal[float32] // Reactive split ratio (default 50)
	First  *SplitNode
	Second *SplitNode
}

var splitNodeSeq atomic.Uint64

func newSplitLeaf(tabID string) *SplitNode {
	return &SplitNode{
		ID:    fmt.Sprintf("sp-leaf-%d", splitNodeSeq.Add(1)),
		TabID: tabID,
	}
}

func (n *SplitNode) isLeaf() bool {
	return n != nil && n.First == nil && n.Second == nil
}

func cloneSplitTree(n *SplitNode) *SplitNode {
	if n == nil {
		return nil
	}
	cp := *n
	cp.First = cloneSplitTree(n.First)
	cp.Second = cloneSplitTree(n.Second)
	return &cp
}

func collectSplitLeaves(n *SplitNode, out *[]string) {
	if n == nil {
		return
	}
	if n.isLeaf() {
		if n.TabID != "" {
			*out = append(*out, n.TabID)
		}
		return
	}
	collectSplitLeaves(n.First, out)
	collectSplitLeaves(n.Second, out)
}

// SplitLeafTabIDs returns all open tab IDs currently mounted in the center split tree in visual order.
func (a *AppState) SplitLeafTabIDs() []string {
	if a == nil || a.SplitRoot == nil {
		return nil
	}
	var leaves []string
	collectSplitLeaves(a.SplitRoot.Peek(), &leaves)
	return leaves
}

// IsWorkspaceSplit reports whether the center workspace currently shows 2 or more split panes.
func (a *AppState) IsWorkspaceSplit() bool {
	if len(a.SplitLeafTabIDs()) >= 2 {
		return true
	}
	return a.WorkspaceSplitAxis.Peek() != ""
}

// syncLegacySplitSignals keeps the 2-pane signals (`WorkspaceSplitAxis`, `PrimaryTabID`, `SecondaryTabID`, `FocusedPane`)
// 100% synchronized with `SplitRoot` so all keyboard shortcuts and existing tests operate seamlessly.
func (a *AppState) syncLegacySplitSignals() {
	if a == nil || a.SplitRoot == nil {
		return
	}
	root := a.SplitRoot.Peek()
	var leaves []string
	collectSplitLeaves(root, &leaves)

	if root == nil || root.isLeaf() || len(leaves) < 2 {
		if a.ZoomedSplitTabID != nil && a.ZoomedSplitTabID.Peek() != "" {
			a.ZoomedSplitTabID.Set("")
		}
		if len(leaves) == 1 {
			a.PrimaryTabID.Set(leaves[0])
		} else if cur := a.ActiveTabID.Peek(); cur != "" {
			a.PrimaryTabID.Set(cur)
		}
		a.SecondaryTabID.Set("")
		a.WorkspaceSplitAxis.Set("")
		a.WorkspaceSplitPct.Set(50)
		a.FocusedPane.Set(0)
		return
	}

	a.PrimaryTabID.Set(leaves[0])
	a.SecondaryTabID.Set(leaves[1])
	a.WorkspaceSplitAxis.Set(root.Axis)

	activeID := a.ActiveTabID.Peek()
	focusedIdx := 0
	for i, id := range leaves {
		if id == activeID {
			focusedIdx = i
			break
		}
	}
	a.FocusedPane.Set(focusedIdx)
}

func replaceLeafWithSplit(node *SplitNode, targetTabID, newTabID string, dir SplitDirection, pctSig *ui.Signal[float32]) (*SplitNode, bool) {
	if node == nil {
		return nil, false
	}
	if node.isLeaf() {
		if node.TabID != targetTabID {
			return node, false
		}
		axis := "horizontal"
		if dir == SplitUp || dir == SplitDown {
			axis = "vertical"
		}
		existingLeaf := newSplitLeaf(targetTabID)
		createdLeaf := newSplitLeaf(newTabID)
		first, second := existingLeaf, createdLeaf
		if dir == SplitUp || dir == SplitLeft {
			first, second = createdLeaf, existingLeaf
		}
		if pctSig == nil {
			pctSig = ui.NewSignal[float32](50)
		} else {
			pctSig.Set(50)
		}
		return &SplitNode{
			ID:     fmt.Sprintf("sp-branch-%d", splitNodeSeq.Add(1)),
			Axis:   axis,
			Pct:    pctSig,
			First:  first,
			Second: second,
		}, true
	}
	if f, ok := replaceLeafWithSplit(node.First, targetTabID, newTabID, dir, nil); ok {
		cp := *node
		cp.First = f
		return &cp, true
	}
	if sec, ok := replaceLeafWithSplit(node.Second, targetTabID, newTabID, dir, nil); ok {
		cp := *node
		cp.Second = sec
		return &cp, true
	}
	return node, false
}

func removeLeafFromSplitTree(node *SplitNode, removeTabID string) (*SplitNode, bool) {
	if node == nil {
		return nil, false
	}
	if node.isLeaf() {
		if node.TabID == removeTabID {
			return nil, true
		}
		return node, false
	}
	if nextFirst, removed := removeLeafFromSplitTree(node.First, removeTabID); removed {
		if nextFirst == nil {
			return node.Second, true
		}
		cp := *node
		cp.First = nextFirst
		return &cp, true
	}
	if nextSec, removed := removeLeafFromSplitTree(node.Second, removeTabID); removed {
		if nextSec == nil {
			return node.First, true
		}
		cp := *node
		cp.Second = nextSec
		return &cp, true
	}
	return node, false
}

func collapseBranchInSplitTree(node *SplitNode, branchID string, keepSecond bool) (*SplitNode, bool) {
	if node == nil || node.isLeaf() {
		return node, false
	}
	if node.ID == branchID {
		if keepSecond {
			return node.Second, true
		}
		return node.First, true
	}
	if nf, ok := collapseBranchInSplitTree(node.First, branchID, keepSecond); ok {
		cp := *node
		cp.First = nf
		return &cp, true
	}
	if ns, ok := collapseBranchInSplitTree(node.Second, branchID, keepSecond); ok {
		cp := *node
		cp.Second = ns
		return &cp, true
	}
	return node, false
}

func replaceLeafTabIDInTree(node *SplitNode, oldTabID, newTabID string) (*SplitNode, bool) {
	if node == nil {
		return nil, false
	}
	if node.isLeaf() {
		if node.TabID == oldTabID {
			cp := *node
			cp.TabID = newTabID
			return &cp, true
		}
		return node, false
	}
	if nf, ok := replaceLeafTabIDInTree(node.First, oldTabID, newTabID); ok {
		cp := *node
		cp.First = nf
		return &cp, true
	}
	if ns, ok := replaceLeafTabIDInTree(node.Second, oldTabID, newTabID); ok {
		cp := *node
		cp.Second = ns
		return &cp, true
	}
	return node, false
}

// SplitWorkspaceDirection splits the pane holding src (or the active tab) Up, Down, Left, or Right,
// spawning a companion session connected to the exact same target in the requested direction!
func (a *AppState) SplitWorkspaceDirection(src *TabSession, dir SplitDirection) *TabSession {
	if src == nil {
		src = a.ActiveTab()
	}
	if src == nil {
		if !a.HasFeature(FeatTerm) {
			return nil
		}
		return a.OpenLocalShellTabInDir(a.TP("shell.local_default"), "#10b981", "")
	}

	scheme := ExtractURIScheme(src.RawURI)
	if !src.IsLocalTerm && (scheme == "serial" || scheme == "serial-ssh") {
		src.Mode.Set(string(ViewModeSplit))
		a.StatusBanner.Set("UART device is hardware-exclusive; enabled side-by-side VT + Hex Split view.")
		return src
	}

	// Prevent double-mounting: if src is currently floating or detached into a native OS window,
	// dock it back into Main View before mounting its ID into SplitRoot.
	if a.IsTabDetachedOSPeek(src.ID) {
		a.ReattachTabFromOSWindow(src.ID, true)
	}
	if a.IsTabFloatingPeek(src.ID) {
		a.DockFloatingTabBack(src.ID)
	}

	targetID := src.ID
	cloned := a.CloneTabToCurrentTarget(src)
	if cloned == nil || cloned.ID == targetID {
		return src
	}

	root := a.SplitRoot.Peek()
	if root == nil || root.isLeaf() {
		// Top-level split shares WorkspaceSplitPct directly so drag-to-snap & legacy callers bind to the same signal!
		root = newSplitLeaf(targetID)
		nextRoot, _ := replaceLeafWithSplit(root, targetID, cloned.ID, dir, a.WorkspaceSplitPct)
		a.SplitRoot.Set(nextRoot)
	} else {
		nextRoot, ok := replaceLeafWithSplit(cloneSplitTree(root), targetID, cloned.ID, dir, nil)
		if !ok {
			// Target tab was not yet in the split tree; split the root container cleanly
			axis := "horizontal"
			if dir == SplitUp || dir == SplitDown {
				axis = "vertical"
			}
			createdLeaf := newSplitLeaf(cloned.ID)
			first, second := cloneSplitTree(root), createdLeaf
			if dir == SplitUp || dir == SplitLeft {
				first, second = createdLeaf, cloneSplitTree(root)
			}
			nextRoot = &SplitNode{
				ID:     fmt.Sprintf("sp-branch-%d", splitNodeSeq.Add(1)),
				Axis:   axis,
				Pct:    ui.NewSignal[float32](50),
				First:  first,
				Second: second,
			}
		}
		a.SplitRoot.Set(nextRoot)
	}

	a.ActiveTabID.Set(cloned.ID)
	a.syncLegacySplitSignals()

	dirKey := "menu.split_right"
	switch dir {
	case SplitUp:
		dirKey = "menu.split_up"
	case SplitDown:
		dirKey = "menu.split_down"
	case SplitLeft:
		dirKey = "menu.split_left"
	}
	a.StatusBanner.Set(a.TP(dirKey) + " → " + CompactEndpoint(cloned.RawURI))
	return cloned
}

// CloseSplitPane removes a single pane (`tabID`) from the center split layout (keeping the tab open in the Tab Strip).
func (a *AppState) CloseSplitPane(tabID string) {
	if a == nil || a.SplitRoot == nil {
		return
	}
	root := a.SplitRoot.Peek()
	if root == nil || root.isLeaf() {
		a.CloseWorkspaceSplit()
		return
	}
	nextRoot, removed := removeLeafFromSplitTree(cloneSplitTree(root), tabID)
	if !removed {
		return
	}
	if nextRoot != nil && nextRoot.isLeaf() {
		keep := nextRoot.TabID
		a.SplitRoot.Set(nil)
		if a.WorkspaceSplitPct != nil {
			a.WorkspaceSplitPct.Set(50)
		}
		if keep != "" && a.findTabByIDPeek(keep) != nil {
			a.ActiveTabID.Set(keep)
		}
		a.syncLegacySplitSignals()
		return
	}
	a.SplitRoot.Set(nextRoot)
	var leaves []string
	collectSplitLeaves(nextRoot, &leaves)
	if a.ActiveTabID.Peek() == tabID && len(leaves) > 0 {
		a.ActiveTabID.Set(leaves[0])
	}
	a.syncLegacySplitSignals()
}

// collapseSplitBranchByDrag handles Drag-to-Snap Auto-Collapse (`<= 14%` or `>= 86%`) on any internal split node.
func (a *AppState) collapseSplitBranchByDrag(branchID string, keepSecond bool) {
	root := a.SplitRoot.Peek()
	if root == nil || root.isLeaf() {
		return
	}
	nextRoot, ok := collapseBranchInSplitTree(cloneSplitTree(root), branchID, keepSecond)
	if !ok {
		return
	}
	var leaves []string
	collectSplitLeaves(nextRoot, &leaves)
	if nextRoot == nil || nextRoot.isLeaf() || len(leaves) <= 1 {
		a.SplitRoot.Set(nil)
		if a.WorkspaceSplitPct != nil {
			a.WorkspaceSplitPct.Set(50)
		}
		if len(leaves) == 1 && a.findTabByIDPeek(leaves[0]) != nil {
			a.ActiveTabID.Set(leaves[0])
		}
		a.syncLegacySplitSignals()
		return
	}
	a.SplitRoot.Set(nextRoot)
	curActive := a.ActiveTabID.Peek()
	stillVisible := false
	for _, id := range leaves {
		if id == curActive {
			stillVisible = true
			break
		}
	}
	if !stillVisible && len(leaves) > 0 {
		a.ActiveTabID.Set(leaves[0])
	}
	a.syncLegacySplitSignals()
}

// RenderSplitNodeTree recursively renders an arbitrary N-pane 4-directional split layout in the center workspace.
func RenderSplitNodeTree(app *AppState, node *SplitNode, leafIndexMap map[string]int) {
	if node == nil {
		return
	}
	if node.isLeaf() {
		paneTab := app.findTabByID(node.TabID)
		if paneTab == nil {
			return
		}
		paneIdx := leafIndexMap[paneTab.ID]
		ui.Column().
			OnPressInside(func() {
				if app.FocusedPane.Peek() != paneIdx || app.ActiveTabID.Peek() != paneTab.ID {
					app.FocusedPane.Set(paneIdx)
					app.ActiveTabID.Set(paneTab.ID)
				}
			}).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).
			Children(func() {
				renderSplitPaneMiniHeader(app, paneIdx, paneTab)
				renderSingleTabBody(app, paneTab)
			})
		return
	}

	pctSig := node.Pct
	if pctSig == nil {
		pctSig = ui.NewSignal[float32](50)
	}
	branchID := node.ID
	firstChild := node.First
	secondChild := node.Second

	ui.Effect(func() {
		p := pctSig.Get()
		if p <= 14.0 {
			app.collapseSplitBranchByDrag(branchID, true)
		} else if p >= 86.0 {
			app.collapseSplitBranchByDrag(branchID, false)
		}
	})

	if node.Axis == "vertical" {
		ui.SplitVerticalPercent(pctSig,
			func() { RenderSplitNodeTree(app, firstChild, leafIndexMap) },
			func() { RenderSplitNodeTree(app, secondChild, leafIndexMap) },
		).Limits(ui.SplitLimits{FirstMin: 0, SecondMin: 0}).
			Reset(50).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
	} else {
		ui.SplitPercent(pctSig,
			func() { RenderSplitNodeTree(app, firstChild, leafIndexMap) },
			func() { RenderSplitNodeTree(app, secondChild, leafIndexMap) },
		).Limits(ui.SplitLimits{FirstMin: 0, SecondMin: 0}).
			Reset(50).
			Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
	}
}

// PopulateTerminalContextMenu builds the rich right-click context menu for interactive terminal panes
// supporting Copy, Paste (with Paste Safety Firewall), Find, Clear Screen, and 4-way Up/Down/Left/Right window splitting.
func (a *AppState) PopulateTerminalContextMenu(m *ui.Menu, tab *TabSession) {
	if a == nil || tab == nil {
		return
	}

	sel := a.ResolveTerminalSelectionText(tab)
	if sel != "" {
		m.Item(a.TP("term.ctx_copy")).Shortcut(ui.Cmd|ui.Shift, ui.KeyC).OnClick(func() {
			if c := ui.Current(); c != nil {
				c.Clipboard().SetText(sel)
			}
			a.ScheduleClipboardAutoClear()
		})
	} else {
		m.Item(a.TP("term.ctx_copy_screen")).Shortcut(ui.Cmd|ui.Shift, ui.KeyC).
			Disabled(tab.Term == nil).
			OnClick(func() {
				if tab.Term != nil {
					txt := strings.TrimRight(tab.Term.Text(), "\n ")
					if c := ui.Current(); c != nil && txt != "" {
						c.Clipboard().SetText(txt)
					}
					a.ScheduleClipboardAutoClear()
				}
			})
	}

	m.Item(a.TP("term.ctx_paste")).Shortcut(ui.Cmd|ui.Shift, ui.KeyV).OnClick(func() {
		a.SetActiveTab(tab.ID)
		var clipText string
		if c := ui.Current(); c != nil {
			clipText = c.Clipboard().Text()
		}
		if clipText == "" {
			return
		}
		if a.InterceptOrAllowPaste(tab, clipText, false) {
			return
		}
		if tab.Term != nil {
			tab.Term.Paste(clipText)
		} else {
			a.dispatchBytesWithSync(tab, []byte(clipText))
		}
	})

	if tab.CapabilitiesPeek().AllowFind {
		m.Item(a.TP("menu.find")).Shortcut(ui.Cmd|ui.Shift, ui.KeyF).OnClick(func() {
			tab.FindBarOpen.Set(true)
		})
	}

	m.Item(a.TP("term.ctx_clear")).Disabled(tab.Term == nil).OnClick(func() {
		if tab.Term != nil {
			tab.Term.ClearScreen()
			tab.Term.ClearScrollback()
		}
	})

	m.Separator()

	// 4-Directional Window Splitting (Up / Down / Left / Right)
	m.Item(a.TP("menu.split_up")).OnClick(func() {
		a.SplitWorkspaceDirection(tab, SplitUp)
	})
	m.Item(a.TP("menu.split_down")).Shortcut(ui.Cmd|ui.Shift, ui.KeyO).OnClick(func() {
		a.SplitWorkspaceDirection(tab, SplitDown)
	})
	m.Item(a.TP("menu.split_left")).OnClick(func() {
		a.SplitWorkspaceDirection(tab, SplitLeft)
	})
	m.Item(a.TP("menu.split_right")).Shortcut(ui.Cmd|ui.Shift, ui.KeyE).OnClick(func() {
		a.SplitWorkspaceDirection(tab, SplitRight)
	})

	if a.IsWorkspaceSplit() {
		isZoomed := a.ZoomedSplitTabID != nil && a.ZoomedSplitTabID.Peek() == tab.ID
		zKey := "split.zoom_pane"
		if isZoomed {
			zKey = "split.unzoom_pane"
		}
		m.Item(a.TP(zKey)).Shortcut(ui.Cmd|ui.Shift, ui.KeyZ).Checked(isZoomed).OnClick(func() {
			a.ToggleSplitPaneZoom(tab)
		})
		m.Item(a.TP("menu.close_split")).Shortcut(ui.Alt|ui.Shift, ui.KeyW).OnClick(func() {
			a.CloseSplitPane(tab.ID)
		})
	}

	candidateText := sel
	if strings.TrimSpace(candidateText) == "" {
		candidateText = strings.TrimSpace(tab.TermPromptPrefix.Peek())
	}
	if a.HasFeature(FeatQuickCmd) || a.HasFeature(FeatCryptoLab) {
		m.Separator()
		if a.HasFeature(FeatQuickCmd) {
			m.Submenu(a.TP("snippet.insert_menu"), func(sub *ui.Menu) {
				a.PopulateTerminalSnippetsSubmenu(sub)
			})
			m.Item(a.TP("snippet.save_from_term")).OnClick(func() {
				a.OpenSnippetEditorModal(nil, "", candidateText)
			})
		}
		if a.HasFeature(FeatCryptoLab) {
			m.Submenu(a.TP("clab.term_ctx_menu"), func(sub *ui.Menu) {
				sub.Item(a.TP("clab.term_ctx_open_popup")).Shortcut(ui.Ctrl|ui.Alt, ui.KeyC).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, nil)
				})
				sub.Separator()
				sub.Item(a.TP("clab.op.from_base64")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "from_base64"}})
				})
				sub.Item(a.TP("clab.op.to_base64")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "to_base64"}})
				})
				sub.Item(a.TP("clab.op.from_hex")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "from_hex"}})
				})
				sub.Item(a.TP("clab.op.url_decode")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "url_decode"}})
				})
				sub.Item(a.TP("clab.op.jwt_decode")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "jwt_decode"}})
				})
				sub.Item(a.TP("clab.op.pem_cert_inspect")).OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "pem_cert_inspect"}})
				})
				sub.Item("SHA-256").OnClick(func() {
					a.OpenQuickSelectionCryptoDialog(tab, candidateText, []cryptolab.RecipeStep{{OpID: "hash_digest", Params: map[string]string{"algorithm": "SHA-256"}}})
				})
				sub.Separator()
				sub.Item(a.TP("clab.term_ctx_open_main")).OnClick(func() {
					_ = a.OpenCryptoLabTab(candidateText)
				})
			})
		}
	}
	if tab.StreamFilter != nil {
		m.Separator()
		if a.HasFeature(FeatRemote) || a.HasFeature(FeatSerialPkt) {
			m.Item(a.TP("menu.zmodem_send")).OnClick(func() {
				a.StartTabZModemUploadDialog(tab)
			})
			m.Item(a.TP("menu.zmodem_recv")).OnClick(func() {
				_ = a.StartTabZModemReceiveManual(tab, "")
			})
		}
		m.Item(a.TP("menu.keyword_highlight")).
			Checked(a.Settings == nil || a.Settings.KeywordHighlight.Peek()).
			OnClick(func() {
				a.ToggleKeywordHighlight()
			})
		if ExtractURIScheme(tab.RawURI) == "ssh" && (a.HasFeature(FeatNetTopo) || a.HasFeature(FeatSerialPkt)) {
			m.Item(a.TP("menu.remote_tcpdump")).OnClick(func() {
				a.OpenRemoteTcpdumpDialog(tab)
			})
		}
	}
	if a.HasFeature(FeatSerialPkt) && a.ExperimentalEnabledPeek() && ExtractURIScheme(tab.RawURI) == "ssh" {
		m.Item(a.TP("menu.open_remote_serial")).OnClick(func() {
			a.OpenRemoteSerialForSSHTab(tab)
		})
	}

	if a.HasFeature(FeatOpsMon) || a.HasFeature(FeatEditor) {
		m.Separator()
		if a.HasFeature(FeatOpsMon) {
			m.Item(a.TP("menu.proc_manager")).OnClick(func() {
				a.OpenProcessManagerDialog(tab)
			})
		}
		if a.HasFeature(FeatEditor) {
			m.Item(a.TP("menu.session_notes")).OnClick(func() {
				a.OpenSessionNotesForTab(tab)
			})
		}
	}
	canClone := (tab.IsLocalTerm && a.HasFeature(FeatTerm)) || (!tab.IsLocalTerm && a.HasAnyConnectionDrivers())
	if canClone {
		m.Separator()
		m.Item(a.TP("menu.clone_target")).Shortcut(ui.Cmd|ui.Shift, ui.KeyD).OnClick(func() {
			a.CloneTabToCurrentTarget(tab)
		})
		m.Item(a.TP("menu.reconnect")).Shortcut(ui.Alt, ui.KeyR).OnClick(func() {
			a.ReconnectTab(tab)
		})
	}
}

// SplitRightWithTab mounts an already-created tab `rightTabID` directly to the right of `leftTabID` in the center split tree.
func (a *AppState) SplitRightWithTab(leftTabID, rightTabID string) {
	if a == nil || leftTabID == "" || rightTabID == "" || leftTabID == rightTabID {
		return
	}
	root := a.SplitRoot.Peek()
	if root == nil || root.isLeaf() {
		base := newSplitLeaf(leftTabID)
		nextRoot, _ := replaceLeafWithSplit(base, leftTabID, rightTabID, SplitRight, a.WorkspaceSplitPct)
		a.SplitRoot.Set(nextRoot)
	} else {
		nextRoot, ok := replaceLeafWithSplit(cloneSplitTree(root), leftTabID, rightTabID, SplitRight, nil)
		if !ok {
			nextRoot = &SplitNode{
				ID:     fmt.Sprintf("sp-branch-%d", splitNodeSeq.Add(1)),
				Axis:   "horizontal",
				Pct:    ui.NewSignal[float32](50),
				First:  cloneSplitTree(root),
				Second: newSplitLeaf(rightTabID),
			}
		}
		a.SplitRoot.Set(nextRoot)
	}
	a.ActiveTabID.Set(rightTabID)
	a.syncLegacySplitSignals()
}
