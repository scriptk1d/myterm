/**
 * @file inspector_tab_view.go
 * @brief Spacious Center Main-View IDE / File-Explorer Grade JSON Folder-Tree Visualizer & Log Workbench (`TabKindInspector`),
 *        featuring open/closed folder icons, vertical/branch tree guide rails (`│`, `├─`, `└─`), clickable folder breadcrumbs,
 *        keyboard arrow navigation (`↑`/`↓`/`←`/`→`/`Enter`), depth quick-expand (`0`/`L1`/`L2`/`All`), subtree JSON copy,
 *        bottom wrapped value detail bar, and a level-filtered NDJSON-aware log analyzer.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/kvtree"
)

// InspectorViewState holds per-tab reactive state for a Main-View `TabKindInspector` tab.
type InspectorViewState struct {
	Title          *ui.Signal[string]
	Subtitle       *ui.Signal[string]
	Kind           *ui.Signal[string] // "inspect" or "logs"
	ViewMode       *ui.Signal[string] // "tree", "logs", "raw"
	RawContent     *ui.Signal[string]
	Loading        *ui.Signal[bool]
	SearchQuery    *ui.Signal[string]
	LogLevel       *ui.Signal[string] // "all", "error", "warn", "info", "json"
	TailLinesStr   *ui.Signal[string]
	WrapLines      *ui.Signal[bool]
	LogSortBy      *ui.Signal[string]
	LogSortDesc    *ui.Signal[bool]
	ParsedDoc      *ui.Signal[*kvtree.ParsedDocument]
	ExpandedNodes  *ui.Signal[map[string]bool]
	SelectedNodeID *ui.Signal[string]
	FocusNodeID    *ui.Signal[string]

	// Selected NDJSON log line side-by-side Folder Tree inspector
	SelectedLogIdx    *ui.Signal[int]
	SelectedLogTree   *ui.Signal[*kvtree.ParsedDocument]
	LogTreeExpanded   *ui.Signal[map[string]bool]
	LogTreeSelectedID *ui.Signal[string]
	LogSplitPct       *ui.Signal[float32]

	RefreshFn func(tailLines int)
}

// NewInspectorViewState creates initialized reactive state for a Main-View Log / Folder-Tree Inspector tab.
func NewInspectorViewState(title, subtitle, kind string) *InspectorViewState {
	initMode := "logs"
	if kind == "inspect" {
		initMode = "tree"
	}
	return &InspectorViewState{
		Title:             ui.NewSignal(title),
		Subtitle:          ui.NewSignal(subtitle),
		Kind:              ui.NewSignal(kind),
		ViewMode:          ui.NewSignal(initMode),
		RawContent:        ui.NewSignal(""),
		Loading:           ui.NewSignal(false),
		SearchQuery:       ui.NewSignal(""),
		LogLevel:          ui.NewSignal("all"),
		TailLinesStr:      ui.NewSignal("1000"),
		WrapLines:         ui.NewSignal(true),
		LogSortBy:         ui.NewSignal("line"),
		LogSortDesc:       ui.NewSignal(false),
		ParsedDoc:         ui.NewSignalFunc[*kvtree.ParsedDocument](nil, nil),
		ExpandedNodes:     ui.NewSignalFunc(map[string]bool{}, nil),
		SelectedNodeID:    ui.NewSignal(""),
		FocusNodeID:       ui.NewSignal(""),
		SelectedLogIdx:    ui.NewSignal(-1),
		SelectedLogTree:   ui.NewSignalFunc[*kvtree.ParsedDocument](nil, nil),
		LogTreeExpanded:   ui.NewSignalFunc(map[string]bool{}, nil),
		LogTreeSelectedID: ui.NewSignal(""),
		LogSplitPct:       ui.NewSignal[float32](58),
	}
}

// SetContent updates the Inspector tab's raw payload and automatically builds a hierarchical Folder Tree
// whenever the payload contains valid JSON (e.g. Docker/Podman/K8s inspect) or structured Key-Value output.
func (st *InspectorViewState) SetContent(raw string, autoSelectMode bool) {
	if st == nil {
		return
	}
	st.Loading.Set(false)
	st.RawContent.Set(raw)
	if st.FocusNodeID != nil {
		st.FocusNodeID.Set("")
	}
	st.SelectedLogIdx.Set(-1)
	st.SelectedLogTree.Set(nil)

	if doc, ok := kvtree.ParseStructured(raw); ok && doc != nil {
		st.ParsedDoc.Set(doc)
		st.ExpandedNodes.Set(kvtree.DefaultExpandedMap(doc.Root))
		if doc.Root != nil && len(doc.Root.Children) > 0 {
			st.SelectedNodeID.Set(doc.Root.Children[0].ID)
		} else {
			st.SelectedNodeID.Set("")
		}
		if autoSelectMode && st.Kind.Peek() == "inspect" {
			st.ViewMode.Set("tree")
		}
	} else {
		st.ParsedDoc.Set(nil)
		st.SelectedNodeID.Set("")
		if autoSelectMode && st.ViewMode.Peek() == "tree" {
			st.ViewMode.Set("logs")
		}
	}
}

// HandleTreeKey processes keyboard folder-tree navigation (`Up`/`Down`/`Left`/`Right`/`Enter`/`Space`/`Ctrl+C`)
// on the active `ParsedDocument`, updating `expandedSig` and `selectedSig` deterministically.
func HandleTreeKey(
	app *AppState,
	doc *kvtree.ParsedDocument,
	expandedSig *ui.Signal[map[string]bool],
	selectedSig *ui.Signal[string],
	querySig *ui.Signal[string],
	ev ui.KeyEvent,
) bool {
	if doc == nil || doc.Root == nil || expandedSig == nil || selectedSig == nil {
		return false
	}
	q := ""
	if querySig != nil {
		q = querySig.Peek()
	}
	curExp := expandedSig.Peek()
	flat := kvtree.FlattenVisible(doc.Root, curExp, q)
	if len(flat) == 0 {
		return false
	}

	selID := selectedSig.Peek()
	selIdx := -1
	for i, r := range flat {
		if r.Node.ID == selID {
			selIdx = i
			break
		}
	}

	toggleBranch := func(n *kvtree.KVNode, open bool) {
		next := make(map[string]bool, len(curExp)+2)
		for k, v := range curExp {
			next[k] = v
		}
		next[n.ID] = open
		expandedSig.Set(next)
	}

	if (ev.Mods == ui.Ctrl || ev.Mods == ui.Cmd) && ev.Key == ui.KeyC {
		if selIdx >= 0 && app != nil {
			n := flat[selIdx].Node
			if n.IsBranch() {
				txt := kvtree.SubtreePrettyJSON(n)
				app.CopyTextToClipboard(txt)
				app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Key)
			} else {
				app.CopyTextToClipboard(n.ValueText)
				app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Key + " = " + n.ValueText)
			}
			return true
		}
	}

	if ev.Mods != 0 {
		return false
	}

	switch ev.Key {
	case ui.KeyDown:
		nextIdx := 0
		if selIdx >= 0 && selIdx+1 < len(flat) {
			nextIdx = selIdx + 1
		} else if selIdx >= len(flat)-1 {
			nextIdx = len(flat) - 1
		}
		selectedSig.Set(flat[nextIdx].Node.ID)
		return true

	case ui.KeyUp:
		prevIdx := 0
		if selIdx > 0 {
			prevIdx = selIdx - 1
		}
		selectedSig.Set(flat[prevIdx].Node.ID)
		return true

	case ui.KeyRight:
		if selIdx < 0 {
			selectedSig.Set(flat[0].Node.ID)
			return true
		}
		curRow := flat[selIdx]
		n := curRow.Node
		if n.IsBranch() {
			if !curRow.Expanded {
				toggleBranch(n, true)
			} else if len(n.Children) > 0 {
				selectedSig.Set(n.Children[0].ID)
			}
			return true
		}

	case ui.KeyLeft:
		if selIdx < 0 {
			selectedSig.Set(flat[0].Node.ID)
			return true
		}
		curRow := flat[selIdx]
		n := curRow.Node
		if n.IsBranch() && curRow.Expanded {
			toggleBranch(n, false)
			return true
		}
		if n.ParentID != "" && n.ParentID != "root" {
			selectedSig.Set(n.ParentID)
			return true
		}

	case ui.KeyEnter, ui.KeySpace:
		if selIdx < 0 {
			selectedSig.Set(flat[0].Node.ID)
			return true
		}
		curRow := flat[selIdx]
		n := curRow.Node
		if n.IsBranch() {
			toggleBranch(n, !curRow.Expanded)
		} else if app != nil {
			app.CopyTextToClipboard(n.ValueText)
			app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Key + " = " + n.ValueText)
		}
		return true
	}
	return false
}

// ResolveOpsTargetTab returns the active server/terminal tab, or the bound parent server tab when the active tab
// is a Main-View `TabKindInspector` or `TabKindPacket` diagnostic tab, keeping sidebar panels alive and interactive.
// ResolveOpsTargetTab returns the focused server/terminal tab (supporting floating tabs),
// or the bound parent server tab when focused on a diagnostic/topology tab, or the last focused
// live session tab when focused on a non-session tool tab (falling back cleanly to nil/local).
func (a *AppState) ResolveOpsTargetTab() *TabSession {
	if a == nil {
		return nil
	}
	cur := a.FocusedTab()
	if cur != nil {
		if (cur.Kind == TabKindInspector || cur.Kind == TabKindPacket || cur.Kind == TabKindRemoteTopo) && cur.BoundServerTabID != "" {
			if parent := a.findTabByID(cur.BoundServerTabID); parent != nil {
				return parent
			}
		}
		if cur.Kind == TabKindRemoteTopo {
			if st := RemoteTopoState(a); st != nil {
				if tid := st.TargetTabID.Get(); tid != "" {
					if parent := a.findTabByID(tid); parent != nil {
						return parent
					}
				}
			}
		}
		if cur.Kind == TabKindSession || cur.Kind == TabKindKVM {
			return cur
		}
	}
	if a.LastFocusedSessionTabID != nil {
		if lastID := a.LastFocusedSessionTabID.Get(); lastID != "" && !a.isFloatingTabShadedPeek(lastID) {
			if last := a.findTabByID(lastID); last != nil {
				return last
			}
		}
	}
	return cur
}

// ResolveOpsTargetTabPeek is the non-reactive snapshot variant of ResolveOpsTargetTab.
func (a *AppState) ResolveOpsTargetTabPeek() *TabSession {
	if a == nil {
		return nil
	}
	cur := a.FocusedTabPeek()
	if cur != nil {
		if (cur.Kind == TabKindInspector || cur.Kind == TabKindPacket || cur.Kind == TabKindRemoteTopo) && cur.BoundServerTabID != "" {
			if parent := a.findTabByIDPeek(cur.BoundServerTabID); parent != nil {
				return parent
			}
		}
		if cur.Kind == TabKindRemoteTopo {
			if st := RemoteTopoState(a); st != nil {
				if tid := st.TargetTabID.Peek(); tid != "" {
					if parent := a.findTabByIDPeek(tid); parent != nil {
						return parent
					}
				}
			}
		}
		if cur.Kind == TabKindSession || cur.Kind == TabKindKVM {
			return cur
		}
	}
	if a.LastFocusedSessionTabID != nil {
		if lastID := a.LastFocusedSessionTabID.Peek(); lastID != "" && !a.isFloatingTabShadedPeek(lastID) {
			if last := a.findTabByIDPeek(lastID); last != nil {
				return last
			}
		}
	}
	return cur
}

// OpenOrUpdateOpsInspectorTab mounts (or reuses for the same server & kind) a spacious Main-View `TabKindInspector` tab
// in the center workspace while preserving `BoundServerTabID` so the right-hand Ops panel remains bound to `serverTab`.
func (a *AppState) OpenOrUpdateOpsInspectorTab(
	serverTab *TabSession,
	tabTitle string,
	headerTitle string,
	subtitle string,
	kind string, // "inspect" or "logs"
	initialText string,
	loading bool,
	refreshFn func(tailLines int),
) *TabSession {
	if a == nil {
		return nil
	}
	serverID := ""
	if serverTab != nil {
		serverID = serverTab.ID
	}

	var target *TabSession
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindInspector && t.InspectorState != nil &&
			t.BoundServerTabID == serverID && t.InspectorState.Kind.Peek() == kind {
			target = t
			break
		}
	}

	badgeColor := "#06b6d4"
	if kind == "inspect" {
		badgeColor = "#a855f7"
	}

	if target == nil {
		st := NewInspectorViewState(headerTitle, subtitle, kind)
		st.RefreshFn = refreshFn
		if initialText != "" {
			st.SetContent(initialText, !loading)
		}
		st.Loading.Set(loading)
		target = a.newBlankTab(tabTitle, subtitle, "", badgeColor, ViewModeVT)
		target.Kind = TabKindInspector
		target.BoundServerTabID = serverID
		target.InspectorState = st
		target.StateText.Set(kind)
		a.mountTab(target)
	} else {
		target.Title.Set(tabTitle)
		target.Subtitle.Set(subtitle)
		st := target.InspectorState
		st.Title.Set(headerTitle)
		st.Subtitle.Set(subtitle)
		st.Kind.Set(kind)
		st.RefreshFn = refreshFn
		if initialText != "" {
			st.SetContent(initialText, !loading)
		}
		st.Loading.Set(loading)
		a.SetActiveTab(target.ID)
	}
	return target
}

// ToggleInspectorTabSideSplit toggles a `TabKindInspector` tab between side-by-side split view next to its server terminal
// and 100% full-width main workspace view.
func (a *AppState) ToggleInspectorTabSideSplit(inspTab *TabSession) {
	if a == nil || inspTab == nil {
		return
	}
	if a.IsWorkspaceSplit() {
		a.CloseWorkspaceSplit()
		a.SetActiveTab(inspTab.ID)
		return
	}
	anchor := a.findTabByID(inspTab.BoundServerTabID)
	if anchor == nil || anchor.ID == inspTab.ID {
		for _, t := range a.Tabs.Peek() {
			if t != nil && t.Kind == TabKindSession {
				anchor = t
				break
			}
		}
	}
	if anchor != nil && anchor.ID != inspTab.ID {
		a.WorkspaceSplitPct.Set(46)
		a.SplitRightWithTab(anchor.ID, inspTab.ID)
	}
}

// RenderOpsInspectorTab renders the full-screen Main-View JSON Folder Tree Visualizer & Structured Log Workbench.
func RenderOpsInspectorTab(app *AppState, tab *TabSession) {
	if tab == nil || tab.InspectorState == nil {
		return
	}
	st := tab.InspectorState

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.Padding(10, 12),
		s.Gap(7),
		s.Overflow(s.Clip),
		s.Background(s.Palette.Background),
	).Children(func() {
		// 1. Top Header Bar: Title, Server Badge, Mode Switcher (JSON Folder Tree | Logs | Formatted Raw), Refresh, Copy, Export, Split
		ui.Row().Style(
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
				ui.Icon(IconFolderOpen).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex("#fbbf24")), s.Shrink(0))
				ui.Text(st.Title).Style(s.FontSize(13.5), s.FontWeight(s.Semibold), s.SingleLine(true))
				ui.Dynamic(func() {
					sub := strings.TrimSpace(st.Subtitle.Get())
					if sub != "" {
						ui.Text(sub).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.Padding(2, 7),
							s.Radius(4),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.TextColor(s.Palette.TextMuted),
							s.SingleLine(true),
						)
					}
				})
				ui.Show(st.Loading, func() {
					ui.Text(func() string { return app.T("insp.loading") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.Warning), s.SingleLine(true))
				})
			})

			ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
				ui.Dynamic(func() {
					hasTree := st.ParsedDoc.Get() != nil
					vm := st.ViewMode.Get()
					if hasTree {
						GhostPillButton(app.T("insp.mode_tree"), app.TP("insp.mode_tree"), vm == "tree", func() {
							st.ViewMode.Set("tree")
						})
					}
					if st.Kind.Get() == "logs" || !hasTree {
						GhostPillButton(app.T("insp.mode_logs"), app.TP("insp.mode_logs"), vm == "logs", func() {
							st.ViewMode.Set("logs")
						})
					}
					GhostPillButton(app.T("insp.mode_raw"), app.TP("insp.mode_raw"), vm == "raw", func() {
						st.ViewMode.Set("raw")
					})
				})

				if st.RefreshFn != nil {
					GhostPillButton(app.T("insp.refresh_btn"), app.TP("insp.refresh_btn"), false, func() {
						rawTail := strings.ToLower(strings.TrimSpace(st.TailLinesStr.Peek()))
						tail := 1000
						if rawTail == "all" {
							tail = -1
						} else if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
							tail = n
						}
						st.Loading.Set(true)
						st.RefreshFn(tail)
					})
				}

				GhostPillButton(app.T("insp.copy_all"), app.TP("insp.copy_all"), false, func() {
					raw := st.RawContent.Peek()
					if st.ParsedDoc.Peek() != nil && st.ParsedDoc.Peek().Format == "json" {
						raw = kvtree.PrettyJSON(raw)
					}
					app.CopyTextToClipboard(raw)
					app.StatusBanner.Set(app.TP("webshare.copied"))
				})

				GhostPillButton(app.T("insp.export_btn"), app.TP("insp.export_btn"), false, func() {
					ext := ".log"
					outText := st.RawContent.Peek()
					if st.ParsedDoc.Peek() != nil && st.ParsedDoc.Peek().Format == "json" {
						ext = ".json"
						outText = kvtree.PrettyJSON(outText)
					}
					defName := filepath.Join(app.ResolvedZModemDownloadDir(), fmt.Sprintf("myterm-inspect-%s%s", time.Now().Format("20060102-150405"), ext))
					app.OpenVisualFilePicker(PickerSaveFile, app.TP("insp.export_btn"), defName, []string{ext}, func(chosen string) {
						if err := os.MkdirAll(filepath.Dir(chosen), 0755); err == nil {
							if wErr := os.WriteFile(chosen, []byte(outText), 0644); wErr == nil {
								app.StatusBanner.Set("Saved: " + chosen)
							}
						}
					})
				})

				ui.Dynamic(func() {
					isSplit := app.IsWorkspaceSplit()
					lbl := app.T("netdiag.split_right_btn")
					if isSplit {
						lbl = app.T("netdiag.split_full_btn")
					}
					GhostPillButton(lbl, lbl, isSplit, func() {
						app.ToggleInspectorTabSideSplit(tab)
					})
				})
			})
		})

		// 2. Main Body Switcher
		ui.Box().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.MinHeight(0),
			s.Overflow(s.Clip),
		).Children(func() {
			ui.Dynamic(func() {
				vm := st.ViewMode.Get()
				doc := st.ParsedDoc.Get()
				if vm == "tree" && doc != nil {
					renderKVPropertyTreeWorkbench(app, st, doc)
					return
				}
				if vm == "raw" {
					renderPrettyRawTextPane(app, st)
					return
				}
				renderStructuredLogWorkbench(app, st)
			})
		})
	})
}

func renderKVPropertyTreeWorkbench(app *AppState, st *InspectorViewState, doc *kvtree.ParsedDocument) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Gap(6)).Children(func() {
		// 1. Dynamic Summary Highlights (automatically extracted when common fields exist)
		if len(doc.Highlights) > 0 {
			ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Wrap(true)).Children(func() {
				for _, hf := range doc.Highlights {
					fact := hf
					ui.Column().Style(
						s.Grow(1),
						s.Basis(135),
						s.MinWidth(105),
						s.Padding(5, 9),
						s.Gap(1),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(fact.Label).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						valCol := s.Palette.Text
						lowVal := strings.ToLower(fact.Value)
						if lowVal == "running" || lowVal == "healthy" || lowVal == "active" {
							valCol = s.Palette.Success
						} else if strings.Contains(lowVal, "exit") || strings.Contains(lowVal, "fail") || strings.Contains(lowVal, "dead") {
							valCol = s.Palette.Danger
						}
						ui.Text(fact.Value).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(valCol), s.SingleLine(true))
					})
				}
			})
		}

		// 2. Search Bar + Live Match/Node Counter + Multi-Level Depth Quick-Expand Pills (`Fold` | `L1` | `L2` | `Expand All`)
		ui.Row().Style(s.Width(s.Fill), s.Gap(5), s.Align(s.Center), s.Wrap(true)).Children(func() {
			ui.TextInput(st.SearchQuery).
				Placeholder(app.T("insp.tree_search_ph")).
				Style(s.Font("monospace"), s.FontSize(11.5), s.Grow(1), s.MinWidth(190))

			ui.Dynamic(func() {
				q := strings.TrimSpace(st.SearchQuery.Get())
				expMap := st.ExpandedNodes.Get()
				vis := kvtree.FlattenVisible(doc.Root, expMap, q)
				var statTxt string
				statCol := s.Palette.TextMuted
				if q != "" {
					directHits := 0
					for _, r := range vis {
						if r.MatchDirect {
							directHits++
						}
					}
					statTxt = fmt.Sprintf(app.T("insp.matches_stat"), directHits)
					statCol = s.Palette.Accent
				} else {
					total := max(0, doc.TotalNodes-1)
					statTxt = fmt.Sprintf(app.T("insp.nodes_stat"), len(vis), total)
				}
				ui.Text(statTxt).Style(
					s.Font("monospace"),
					s.FontSize(10),
					s.Padding(2, 7),
					s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.TextColor(statCol),
					s.SingleLine(true),
					s.Shrink(0),
				)
				if q != "" {
					GhostPillButton(app.T("netdiag.dfilter_clear"), "", false, func() {
						st.SearchQuery.Set("")
					})
				}
			})

			// Depth Quick-Expand Controls: Collapse (0) | 1 Level | 2 Levels | Expand All
			GhostPillButton(app.T("insp.collapse_all"), app.TP("insp.collapse_all"), false, func() {
				st.ExpandedNodes.Set(kvtree.CollapsedMap(doc.Root))
			})
			GhostPillButton(app.T("insp.depth_1"), "Depth 1", false, func() {
				st.ExpandedNodes.Set(kvtree.ExpandToDepth(doc.Root, 1))
			})
			GhostPillButton(app.T("insp.depth_2"), "Depth 2", false, func() {
				st.ExpandedNodes.Set(kvtree.ExpandToDepth(doc.Root, 2))
			})
			GhostPillButton(app.T("insp.expand_all"), app.TP("insp.expand_all"), false, func() {
				st.ExpandedNodes.Set(kvtree.SetAllExpanded(doc.Root, true))
			})
		})

		// 3. Top-Level Directory Quick-Jump Chips (with Folder Open/Closed icon)
		if len(doc.Sections) > 0 {
			ui.Row().Style(s.Width(s.Fill), s.Gap(4), s.Align(s.Center), s.Wrap(true)).Children(func() {
				maxSecs := min(10, len(doc.Sections))
				for i := 0; i < maxSecs; i++ {
					secName := doc.Sections[i]
					secID := "root." + secName
					ui.Dynamic(func() {
						expMap := st.ExpandedNodes.Get()
						isOpen := expMap[secID]
						isSel := st.SelectedNodeID.Get() == secID
						ic := IconFolder
						icCol := s.Hex("#f59e0b")
						if isOpen {
							ic = IconFolderOpen
							icCol = s.Hex("#fbbf24")
						}
						if n := doc.NodeByID(secID); n != nil && n.Kind == kvtree.KindArray {
							icCol = s.Hex("#38bdf8")
						}
						ui.ButtonBase().
							Label(secName).
							OnClick(func() {
								cur := st.ExpandedNodes.Peek()
								next := make(map[string]bool, len(cur)+2)
								for k, v := range cur {
									next[k] = v
								}
								next[secID] = !cur[secID]
								st.ExpandedNodes.Set(next)
								st.SelectedNodeID.Set(secID)
							}).
							Style(
								s.Height(22),
								s.Padding(0, 7),
								s.Gap(4),
								s.Radius(4),
								s.Align(s.Center),
								s.Background(func() s.Color {
									if isSel || isOpen {
										return s.Palette.SurfaceHover
									}
									return s.Palette.Surface
								}()),
								s.BorderWidth(1),
								s.BorderColor(func() s.Color {
									if isSel {
										return s.Palette.Accent
									}
									return s.Palette.Border
								}()),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Icon(ic).Style(s.Width(12), s.Height(12), s.TextColor(icCol), s.Shrink(0))
								ui.Text(secName).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Medium), s.SingleLine(true))
							})
					})
				}
			})
		}

		// 4. Interactive Folder Breadcrumb Bar (`root › Config › ExposedPorts › 2222/tcp`) + 1-Click Path / Subtree JSON Copy
		renderFolderBreadcrumbBar(app, doc, st.ExpandedNodes, st.SelectedNodeID)

		// 5. Interactive Collapsible File-Explorer Folder Tree Virtualized Pane (Keyboard Navigable)
		var revealSelected func()
		ui.Column().
			Focusable().
			FocusRing(false).
			OnKey(func(ev ui.KeyEvent) bool {
				handled := HandleTreeKey(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery, ev)
				if handled && revealSelected != nil {
					revealSelected()
				}
				return handled
			}).
			Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Grow(1),
				s.MinHeight(0),
				s.Radius(5),
				s.Overflow(s.Clip),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
			revealSelected = renderKVTreeNodesScroll(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery)
		})

		// 6. Selected Node Full Value / Folder Inspector Footer (Word-Wrapped so long values never get cut off)
		renderSelectedNodeDetailFooter(app, doc, st.SelectedNodeID)
	})
}

func renderFolderBreadcrumbBar(
	app *AppState,
	doc *kvtree.ParsedDocument,
	expandedSig *ui.Signal[map[string]bool],
	selectedSig *ui.Signal[string],
) {
	ui.Dynamic(func() {
		selID := selectedSig.Get()
		selNode := doc.NodeByID(selID)
		crumbs := doc.Breadcrumbs(selID)

		ui.Row().Style(
			s.Width(s.Fill),
			s.Padding(4, 8),
			s.Gap(4),
			s.Radius(5),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			// Left: Clickable Folder Path Trail
			ui.Row().Style(s.Gap(3), s.Align(s.Center), s.Wrap(true), s.Grow(1), s.MinWidth(0)).Children(func() {
				GhostPillButton(app.T("insp.breadcrumb_root"), "root", selID == "", func() {
					expandedSig.Set(kvtree.CollapsedMap(doc.Root))
					if doc.Root != nil && len(doc.Root.Children) > 0 {
						selectedSig.Set(doc.Root.Children[0].ID)
					}
				})
				for idx, item := range crumbs {
					cr := item
					isLast := idx == len(crumbs)-1
					ui.Icon(IconChevronRight).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					ui.ButtonBase().
						Label(cr.Label).
						OnClick(func() {
							selectedSig.Set(cr.NodeID)
							if cr.IsFolder {
								cur := expandedSig.Peek()
								next := make(map[string]bool, len(cur)+2)
								for k, v := range cur {
									next[k] = v
								}
								next[cr.NodeID] = true
								expandedSig.Set(next)
							}
						}).
						Style(
							s.Height(20),
							s.Padding(0, 6),
							s.Gap(4),
							s.Radius(3),
							s.Align(s.Center),
							s.Background(func() s.Color {
								if isLast {
									return s.Palette.SurfaceHover
								}
								return s.Transparent
							}()),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							if cr.IsFolder {
								ui.Icon(IconFolderOpen).Style(s.Width(11.5), s.Height(11.5), s.TextColor(s.Hex("#fbbf24")), s.Shrink(0))
							} else {
								ui.Icon(IconFile).Style(s.Width(11), s.Height(11), s.TextColor(s.Hex("#93c5fd")), s.Shrink(0))
							}
							ui.Text(cr.Label).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.FontWeight(func() s.Weight {
									if isLast {
										return s.Semibold
									}
									return s.Regular
								}()),
								s.TextColor(func() s.Color {
									if isLast {
										return s.Palette.Text
									}
									return s.Palette.TextMuted
								}()),
								s.SingleLine(true),
							)
						})
				}
			})

			// Right: Contextual 1-Click Actions for Selected Folder or File
			if selNode != nil {
				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
					if selNode.Path != "" {
						GhostPillButton(app.T("insp.copy_path"), selNode.Path, false, func() {
							app.CopyTextToClipboard(selNode.Path)
							app.StatusBanner.Set(app.TP("webshare.copied") + ": " + selNode.Path)
						})
					}
					if selNode.IsBranch() {
						GhostPillButton(app.T("insp.copy_subtree_json"), selNode.Key, true, func() {
							subJSON := kvtree.SubtreePrettyJSON(selNode)
							app.CopyTextToClipboard(subJSON)
							app.StatusBanner.Set(app.TP("webshare.copied") + ": " + selNode.Key + " JSON")
						})
					} else {
						GhostPillButton(app.T("insp.copy_val"), selNode.ValueText, true, func() {
							app.CopyTextToClipboard(selNode.ValueText)
							app.StatusBanner.Set(app.TP("webshare.copied") + ": " + selNode.ValueText)
						})
					}
				})
			}
		})
	})
}

func renderSelectedNodeDetailFooter(
	app *AppState,
	doc *kvtree.ParsedDocument,
	selectedSig *ui.Signal[string],
) {
	ui.Dynamic(func() {
		selNode := doc.NodeByID(selectedSig.Get())
		if selNode == nil {
			return
		}
		ui.Row().Style(
			s.Width(s.Fill),
			s.Padding(5, 10),
			s.Gap(8),
			s.Radius(5),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			if selNode.IsBranch() {
				info := fmt.Sprintf(app.T("insp.detail_folder_tip"), selNode.ValueText)
				ui.Text(selNode.Path + "  ·  " + info).Style(
					s.Font("monospace"),
					s.FontSize(10.5),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.Grow(1),
					s.MinWidth(0),
				)
			} else {
				// Full word-wrapped value preview so long PATH / Cmd / URLs / tokens are completely readable
				val := selNode.ValueText
				if val == "" {
					val = `""`
				}
				if len(val) > 420 {
					val = val[:420] + "…"
				}
				ui.Row().Style(s.Gap(6), s.Align(s.Start), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Text(selNode.Key + " =").Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Hex("#93c5fd")),
						s.Shrink(0),
					)
					ui.Text(val).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.TextColor(leafValueColor(selNode.Kind, selNode.ValueText)),
						s.SingleLine(false),
						s.Grow(1),
						s.MinWidth(0),
					)
				})
			}
			ui.Text(app.T("insp.key_nav_hint")).Style(
				s.Font("monospace"),
				s.FontSize(9.5),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
				s.Shrink(0),
			)
		})
	})
}

// renderKVTreeNodesScroll renders a ParsedDocument like an IDE / File-Explorer Folder Tree:
//   - Collapsible directory rows (`> Config {19}`, `v ExposedPorts {2}`, `v Env [16]`)
//   - Vertical & horizontal folder-tree connector guide rails (`│`, `├─`, `└─`)
//   - Active selection bar & clean unquoted file/property leaf rows (`2222/tcp : {}`, `GITEA__server__HTTP_PORT : 3000`)
func renderKVTreeNodesScroll(
	app *AppState,
	doc *kvtree.ParsedDocument,
	expandedSig *ui.Signal[map[string]bool],
	selectedSig *ui.Signal[string],
	querySig *ui.Signal[string],
) func() {
	flatMemo := ui.NewMemoFunc(func() []kvtree.FlatRow {
		expMap := expandedSig.Get()
		q := ""
		if querySig != nil {
			q = querySig.Get()
		}
		return kvtree.FlattenVisible(doc.Root, expMap, q)
	}, nil)

	var treeList *ui.ListElement[kvtree.FlatRow, string]

	ui.Show(func() bool { return len(flatMemo.Get()) == 0 }, func() {
		ui.Box().Style(s.Width(s.Fill), s.Padding(18)).Children(func() {
			ui.Text(app.T("insp.tree_no_match")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
		})
	})

	ui.Show(func() bool { return len(flatMemo.Get()) > 0 }, func() {
		treeList = ui.List(
			flatMemo,
			func(r kvtree.FlatRow) string { return r.Node.ID },
			func(r kvtree.FlatRow, _ ui.ListRow) {
				n := r.Node
				isSelMemo := ui.NewMemoFunc(func() bool {
					return selectedSig != nil && selectedSig.Get() == n.ID
				}, nil)
				ui.Dynamic(func() {
					isSelected := isSelMemo.Get()

					rowBg := s.RGBA(0, 0, 0, 0)
					leftBorderCol := s.RGBA(0, 0, 0, 0)
					if isSelected {
						rowBg = s.RGBA(99, 102, 241, 0.18)
						leftBorderCol = s.Palette.Accent
					} else if r.MatchDirect {
						rowBg = s.RGBA(139, 92, 246, 0.12)
						leftBorderCol = s.Hex("#a855f7")
					}

					ui.ButtonBase().
						Label(n.Path + ": " + n.ValueText).
						ContextMenu(func(m *ui.Menu) {
							if n.IsBranch() {
								m.Item(app.TP("insp.copy_subtree_json") + " (" + n.Key + ")").OnClick(func() {
									subJSON := kvtree.SubtreePrettyJSON(n)
									app.CopyTextToClipboard(subJSON)
									app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Key + " JSON")
								})
								m.Separator()
								m.Item(app.TP("insp.expand_all") + " (" + n.Key + ")").OnClick(func() {
									cur := expandedSig.Peek()
									next := make(map[string]bool, len(cur)+16)
									for k, v := range cur {
										next[k] = v
									}
									for k, v := range kvtree.SetAllExpanded(n, true) {
										next[k] = v
									}
									expandedSig.Set(next)
								})
								m.Item(app.TP("insp.collapse_all") + " (" + n.Key + ")").OnClick(func() {
									cur := expandedSig.Peek()
									next := make(map[string]bool, len(cur))
									prefix := n.ID + "."
									for k, v := range cur {
										if k == n.ID || strings.HasPrefix(k, prefix) {
											continue
										}
										next[k] = v
									}
									expandedSig.Set(next)
								})
							} else {
								m.Item(app.TP("insp.copy_val")).OnClick(func() {
									app.CopyTextToClipboard(n.ValueText)
									app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.ValueText)
								})
							}
							if n.Path != "" {
								m.Item(app.TP("insp.copy_path") + " (" + n.Path + ")").OnClick(func() {
									app.CopyTextToClipboard(n.Path)
									app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Path)
								})
							}
						}).
						OnClick(func() {
							if selectedSig != nil {
								selectedSig.Set(n.ID)
							}
							if n.IsBranch() {
								cur := expandedSig.Peek()
								next := make(map[string]bool, len(cur)+2)
								for k, v := range cur {
									next[k] = v
								}
								next[n.ID] = !r.Expanded
								expandedSig.Set(next)
							} else if isSelected {
								// Clicking an already-selected leaf copies its value cleanly
								app.CopyTextToClipboard(n.ValueText)
								app.StatusBanner.Set(app.TP("webshare.copied") + ": " + n.Key + " = " + n.ValueText)
							}
						}).
						Style(
							s.Width(s.Fill),
							s.Height(25),
							s.Padding(0, 8, 0, 6),
							s.Gap(0),
							s.Radius(4),
							s.Align(s.Center),
							s.Background(rowBg),
							s.BorderWidth(0, 0, 0, 2),
							s.BorderColor(leftBorderCol),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							// 1. Dashed Parent-Child Tree Guide Rails (`| ->`, zero lines when Depth == 0)
							if n.Depth > 0 {
								var anc []bool
								if len(r.AncestorContinues) > 1 {
									anc = r.AncestorContinues[:len(r.AncestorContinues)-1]
								}
								meta := NewTreeRailMeta(n.Depth, anc, r.IsLastChild)
								ui.Box().
									DrawOver(func(p *ui.Painter, rct ui.Rect) {
										PaintDashedTreeRails(p, rct, meta)
									}).
									Style(s.Width(meta.IndentPx()), s.Height(25), s.Shrink(0))
							}

							// 2. Folder Row (Open/Closed Folder SVG + Item Count) vs. Leaf File/Property Row
							if n.IsBranch() {
								chev := IconChevronRight
								folderIcon := IconFolder
								folderCol := s.Hex("#f59e0b")
								if r.Expanded {
									chev = IconChevronDown
									folderIcon = IconFolderOpen
									folderCol = s.Hex("#fbbf24")
								}
								countBadge := fmt.Sprintf("{%d}", len(n.Children))
								if n.Kind == kvtree.KindArray {
									folderCol = s.Hex("#38bdf8")
									countBadge = fmt.Sprintf("[%d]", len(n.Children))
								}

								ui.Icon(chev).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Box().Style(s.Width(4), s.Shrink(0))
								ui.Icon(folderIcon).Style(s.Width(14), s.Height(14), s.TextColor(folderCol), s.Shrink(0))
								ui.Box().Style(s.Width(6), s.Shrink(0))

								ui.Text(n.Key).Style(
									s.Font("monospace"),
									s.FontSize(12),
									s.FontWeight(s.Semibold),
									s.TextColor(s.Palette.Text),
									s.SingleLine(true),
									s.Shrink(0),
								)
								ui.Box().Style(s.Width(7), s.Shrink(0))
								ui.Text(countBadge).Style(
									s.Font("monospace"),
									s.FontSize(10),
									s.Padding(1, 5),
									s.Radius(3),
									s.Background(s.Palette.Background),
									s.TextColor(s.Palette.TextMuted),
									s.Shrink(0),
								)
								ui.Spacer()
							} else {
								ui.Box().Style(s.Width(16), s.Shrink(0))
								ui.Icon(IconFile).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Box().Style(s.Width(6), s.Shrink(0))

								ui.Text(n.Key).Style(
									s.Font("monospace"),
									s.FontSize(11.5),
									s.FontWeight(s.Medium),
									s.TextColor(s.Hex("#93c5fd")),
									s.SingleLine(true),
									s.Shrink(0),
								)
								ui.Text(" : ").Style(
									s.Font("monospace"),
									s.FontSize(11.5),
									s.TextColor(s.Palette.TextMuted),
									s.Shrink(0),
								)

								if n.Kind == kvtree.KindBool {
									pillBg := s.RGBA(16, 185, 129, 0.16)
									pillFg := s.Palette.Success
									if n.ValueText != "true" {
										pillBg = s.RGBA(245, 158, 11, 0.15)
										pillFg = s.Palette.Warning
									}
									ui.Text(n.ValueText).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.FontWeight(s.Semibold),
										s.Padding(1, 6),
										s.Radius(3),
										s.Background(pillBg),
										s.TextColor(pillFg),
										s.Shrink(0),
									)
									ui.Spacer()
								} else {
									displayVal := n.ValueText
									valCol := leafValueColor(n.Kind, n.ValueText)
									if n.Kind == kvtree.KindString && displayVal == "" {
										displayVal = `""`
										valCol = s.Palette.TextMuted
									}
									ui.Text(displayVal).Style(
										s.Font("monospace"),
										s.FontSize(11.5),
										s.TextColor(valCol),
										s.SingleLine(true),
										s.Grow(1),
										s.MinWidth(0),
									)
								}
							}
						})
				})
			},
		).
			RowHeight(25).
			Overscan(8).
			RowLabel(func(r kvtree.FlatRow) string { return r.Node.Path }).
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(6, 10, 6, 8), s.Gap(0))
		treeList.KeepOffset(true)
	})

	return func() {
		if treeList == nil || selectedSig == nil {
			return
		}
		selID := selectedSig.Peek()
		if selID == "" {
			return
		}
		rows := flatMemo.Peek()
		for i, r := range rows {
			if r.Node.ID == selID {
				treeList.ScrollTo(i, 0)
				return
			}
		}
	}
}

func leafValueColor(kind kvtree.NodeKind, val string) s.Color {
	switch kind {
	case kvtree.KindNumber:
		return s.Hex("#c084fc")
	case kvtree.KindBool:
		if val == "true" {
			return s.Palette.Success
		}
		return s.Palette.Warning
	case kvtree.KindNull, kvtree.KindObject, kvtree.KindArray:
		return s.Palette.TextMuted
	default:
		return s.Palette.Success
	}
}

func renderStructuredLogWorkbench(app *AppState, st *InspectorViewState) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Gap(6)).Children(func() {
		// Log Filter & Tail Toolbar
		ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
			ui.TextInput(st.SearchQuery).
				Placeholder(app.T("insp.log_search_ph")).
				Style(s.Font("monospace"), s.FontSize(11.5), s.Grow(1), s.MinWidth(180))

			ui.Dynamic(func() {
				lvl := st.LogLevel.Get()
				for _, item := range []struct {
					id    string
					label string
				}{
					{"all", "ALL"},
					{"error", "ERROR"},
					{"warn", "WARN"},
					{"info", "INFO"},
					{"json", "FIELDS"},
				} {
					it := item
					GhostPillButton(it.label, it.label, lvl == it.id, func() {
						st.LogLevel.Set(it.id)
					})
				}
			})

			if st.RefreshFn != nil {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.SelectNamed(st.TailLinesStr, []string{"200", "500", "1000", "5000", "20000", "all"}, func(v string) string {
						if v == "all" {
							return app.T("insp.tail_all")
						}
						return fmt.Sprintf(app.T("insp.tail_lines_fmt"), v)
					}).
						OnChange(func() {
							val := strings.ToLower(strings.TrimSpace(st.TailLinesStr.Peek()))
							if val == "all" {
								st.Loading.Set(true)
								st.RefreshFn(-1)
							} else if n, err := strconv.Atoi(val); err == nil && n > 0 {
								st.Loading.Set(true)
								st.RefreshFn(n)
							}
						}).
						Style(s.Width(116), s.MinWidth(0))
				})
			}

			ui.Checkbox(st.WrapLines, app.T("insp.wrap_lines"))
		})

		// Log Lines Pane (+ Side-by-Side Folder Tree Pane whenever a JSON log line is clicked!)
		ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Dynamic(func() {
				selTree := st.SelectedLogTree.Get()
				if selTree == nil {
					renderLogLinesScrollCard(app, st)
					return
				}
				ui.SplitPercent(st.LogSplitPct,
					func() {
						ui.Box().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(0, 4, 0, 0)).Children(func() {
							renderLogLinesScrollCard(app, st)
						})
					},
					func() {
						ui.Column().Style(
							s.Width(s.Fill),
							s.Height(s.Fill),
							s.Radius(5),
							s.Overflow(s.Clip),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Accent),
						).Children(func() {
							ui.Row().Style(
								s.Width(s.Fill),
								s.Padding(6, 10),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background),
								s.BorderWidth(0, 0, 1, 0),
								s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
									ui.Icon(IconFolderOpen).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex("#fbbf24")))
									ui.Text(fmt.Sprintf("%s (Line #%d)", app.T("insp.json_line_tree"), st.SelectedLogIdx.Get()+1)).
										Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								})
								GhostIconButton(IconClose, app.TP("about.close"), false, func() {
									st.SelectedLogTree.Set(nil)
									st.SelectedLogIdx.Set(-1)
								})
							})
							_ = renderKVTreeNodesScroll(app, selTree, st.LogTreeExpanded, st.LogTreeSelectedID, nil)
						})
					},
				).Limits(ui.SplitLimits{FirstMin: 240, SecondMin: 240}).
					Style(s.Width(s.Fill), s.Height(s.Fill))
			})
		})
	})
}

type parsedInspectorLogLine struct {
	LineNum int
	Text    string
	IsErr   bool
	IsWarn  bool
	IsJSON  bool
}

func renderLogLinesScrollCard(app *AppState, st *InspectorViewState) {
	parsedMemo := ui.NewMemoFunc(func() []parsedInspectorLogLine {
		raw := strings.TrimRight(st.RawContent.Get(), "\n")
		if raw == "" {
			return nil
		}
		est := strings.Count(raw, "\n") + 1
		out := make([]parsedInspectorLogLine, 0, est)
		idx := 0
		for rem := raw; ; idx++ {
			var rawLn string
			hasMore := false
			if nl := strings.IndexByte(rem, '\n'); nl >= 0 {
				rawLn = rem[:nl]
				rem = rem[nl+1:]
				hasMore = true
			} else {
				rawLn = rem
			}
			ln := strings.TrimRight(rawLn, "\r")
			if ln != "" || est > 1 {
				isErr := ContainsFoldASCII(ln, "error") || ContainsFoldASCII(ln, "fatal") || ContainsFoldASCII(ln, "panic") || ContainsFoldASCII(ln, `"status":5`)
				isWarn := !isErr && (ContainsFoldASCII(ln, "warn") || ContainsFoldASCII(ln, `"status":4`))
				isJSON := strings.IndexByte(ln, '{') >= 0 && strings.IndexByte(ln, '}') >= 0
				out = append(out, parsedInspectorLogLine{
					LineNum: idx,
					Text:    ln,
					IsErr:   isErr,
					IsWarn:  isWarn,
					IsJSON:  isJSON,
				})
			}
			if !hasMore {
				break
			}
		}
		return out
	}, nil)

	filteredMemo := ui.NewMemoFunc(func() []parsedInspectorLogLine {
		all := parsedMemo.Get()
		lvl := st.LogLevel.Get()
		q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
		sBy := st.LogSortBy.Get()
		sDesc := st.LogSortDesc.Get()
		var out []parsedInspectorLogLine
		if lvl == "all" && q == "" {
			out = all
		} else {
			out = make([]parsedInspectorLogLine, 0, len(all))
			for _, item := range all {
				switch lvl {
				case "error":
					if !item.IsErr {
						continue
					}
				case "warn":
					if !item.IsWarn && !item.IsErr {
						continue
					}
				case "info":
					if item.IsErr || item.IsWarn {
						continue
					}
				case "json":
					if !item.IsJSON {
						continue
					}
				}
				if q != "" && !ContainsFoldFast(item.Text, q) {
					continue
				}
				out = append(out, item)
			}
		}
		return SortInspectorLogLines(out, sBy, sDesc)
	}, nil)

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.MinHeight(0),
		s.Radius(5),
		s.Overflow(s.Clip),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			lBy := st.LogSortBy.Get()
			lDesc := st.LogSortDesc.Get()
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(26),
				s.Padding(0, 10),
				s.Gap(8),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				RenderSortableHeaderCell(app.T("insp.col_line"), "line", lBy, lDesc, 62, false, false, func() {
					CycleCustomSortColumn(st.LogSortBy, st.LogSortDesc, "line", true)
				})
				RenderSortableHeaderCell(app.T("insp.col_level"), "level", lBy, lDesc, 68, false, false, func() {
					CycleCustomSortColumn(st.LogSortBy, st.LogSortDesc, "level", true)
				})
				RenderSortableHeaderCell(app.T("insp.col_message"), "msg", lBy, lDesc, 0, true, false, func() {
					CycleCustomSortColumn(st.LogSortBy, st.LogSortDesc, "msg", false)
				})
			})
		})

		ui.Show(func() bool { return len(filteredMemo.Get()) == 0 }, func() {
			ui.Box().Style(s.Padding(14)).Children(func() {
				ui.Text(app.T("insp.log_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			})
		})

		ui.Show(func() bool { return len(filteredMemo.Get()) > 0 }, func() {
			ui.List(
				filteredMemo,
				func(item parsedInspectorLogLine) int { return item.LineNum },
				func(item parsedInspectorLogLine, _ ui.ListRow) {
					isSelMemo := ui.NewMemoFunc(func() bool {
						return st.SelectedLogIdx.Get() == item.LineNum
					}, nil)
					ui.Dynamic(func() {
						wrap := st.WrapLines.Get()
						fg := s.Palette.Text
						if item.IsErr {
							fg = s.Palette.Danger
						} else if item.IsWarn {
							fg = s.Palette.Warning
						}
						bg := s.RGBA(0, 0, 0, 0)
						if isSelMemo.Get() {
							bg = s.RGBA(139, 92, 246, 0.16)
						}

						ui.ButtonBase().
							Label(fmt.Sprintf("Log Line %d", item.LineNum+1)).
							OnClick(func() {
								if doc, ok := kvtree.TryParseJSONLogLine(item.Text); ok && doc != nil {
									st.SelectedLogIdx.Set(item.LineNum)
									st.SelectedLogTree.Set(doc)
									st.LogTreeExpanded.Set(kvtree.SetAllExpanded(doc.Root, true))
									if doc.Root != nil && len(doc.Root.Children) > 0 {
										st.LogTreeSelectedID.Set(doc.Root.Children[0].ID)
									}
								} else {
									app.CopyTextToClipboard(item.Text)
									app.StatusBanner.Set(app.TP("webshare.copied"))
								}
							}).
							Style(
								s.Width(s.Fill),
								s.Padding(2, 6),
								s.Gap(8),
								s.Radius(3),
								s.Align(s.Start),
								s.Background(bg),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Text(fmt.Sprintf("%4d", item.LineNum+1)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								if item.IsJSON {
									ui.Icon(IconOutline).Style(
										s.Width(11),
										s.Height(11),
										s.TextColor(s.Palette.Accent),
										s.Shrink(0),
									)
								}
								ui.Text(item.Text).Style(
									s.Font("monospace"),
									s.FontSize(11.5),
									s.TextColor(fg),
									s.SingleLine(!wrap),
									s.Grow(1),
									s.MinWidth(0),
								)
							})
					})
				},
			).
				EstimatedRowHeight(22).
				Overscan(10).
				KeepOffset(true).
				Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(6, 10, 6, 8), s.Gap(2))
		})
	})
}

func renderPrettyRawTextPane(app *AppState, st *InspectorViewState) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(5),
		s.Overflow(s.Clip),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				raw := st.RawContent.Get()
				if st.ParsedDoc.Get() != nil && st.ParsedDoc.Get().Format == "json" {
					raw = kvtree.PrettyJSON(raw)
				}
				ui.Box().Style(s.Width(s.Fill), s.Padding(10, 12)).Children(func() {
					ui.Text(raw).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text))
				})
			})
		})
	})
}
