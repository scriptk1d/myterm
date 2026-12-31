/**
 * @file panels_view.go
 * @brief Explorer folder/category bookmark tree, Outline timeline, QuickBar macros, Tunnels, and Peers views.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

// renderExplorerPanelBody builds the hierarchical session bookmark tree supporting user-created nested folders,
// custom connection display names, and 5-family protocol categorization.
func renderExplorerPanelBody(app *AppState) {
	collapsedCategories := ui.NewSignalFunc(map[string]bool{}, nil)
	collapsedFolders := ui.NewSignalFunc(map[string]bool{}, nil)
	explorerToolbarExpanded := ui.NewSignal(false)

	selSet := app.ExplorerSelectedSet()
	multiModeSig := app.ExplorerMultiSelectModeSignal()

	toggleAllExplorerFolders := func() {
		allF := app.AllBookmarkFoldersPeek()
		prev := collapsedFolders.Peek()
		allCollapsed := len(allF) > 0
		for _, f := range allF {
			if !prev[f] {
				allCollapsed = false
			}
		}
		if allCollapsed {
			collapsedFolders.Set(map[string]bool{})
		} else {
			next := make(map[string]bool, len(allF))
			for _, f := range allF {
				next[f] = true
			}
			collapsedFolders.Set(next)
		}
	}

	populateExplorerOverflowMenu := func(m *ui.Menu) {
		if app.HasAnyConnectionDrivers() {
			m.Item(app.TP("menu.new_conn")).OnClick(func() {
				app.OpenNewConnectionDialog()
			})
		}
		m.Item(app.TP("explorer.new_folder")).OnClick(func() {
			app.OpenCreateFolderModal("", "")
		})
		if app.HasFeature(FeatS3Cloud) {
			m.Item(app.TP("s3mgr.menu")).OnClick(func() {
				app.OpenS3ManagerModal()
			})
		}
		if app.HasFeature(FeatKVM) {
			m.Item(app.TP("kvm.menu_studio")).OnClick(func() {
				app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "")
			})
		}
		m.Separator()
		toolbarLbl := app.TP("ui.expand_filters")
		if explorerToolbarExpanded.Peek() {
			toolbarLbl = app.TP("ui.collapse_filters")
		}
		m.Item(toolbarLbl).Checked(explorerToolbarExpanded.Peek()).OnClick(func() {
			explorerToolbarExpanded.Update(func(v bool) bool { return !v })
		})
		m.Submenu(app.TP("explorer.cat_filter_menu"), func(sub *ui.Menu) {
			curCat := ConnFamily(app.ExplorerCategory.Peek())
			for _, f := range app.VisibleExplorerFilterFamilies() {
				fam := f
				sub.Item(app.TP(FamilyTitleKey(fam))).Checked(curCat == fam).OnClick(func() {
					app.ExplorerCategory.Set(string(fam))
				})
			}
		})
		m.Item(app.TP("msel.toggle_btn")).Checked(multiModeSig.Peek()).OnClick(func() {
			if multiModeSig.Peek() {
				app.ClearExplorerSelection()
				return
			}
			app.EnterExplorerMultiSelectMode("")
		})
		m.Item(app.TP("explorer.toggle_folders")).OnClick(toggleAllExplorerFolders)
		rootGrouped := app.GetExplorerFolderProtoSpecPeek("").Enabled
		m.Item(app.TP("folder.proto_root_menu")).Checked(rootGrouped).OnClick(func() {
			app.ToggleExplorerFolderProtoGrouping("")
		})
		if app.HasFeature(FeatRemote) || app.HasFeature(FeatKeePass) {
			m.Separator()
			if app.HasFeature(FeatRemote) {
				m.Item(app.TP("menu.import_ssh_config")).OnClick(func() {
					app.TriggerImportLocalSSHConfig()
				})
			}
			m.Item(app.TP("menu.ssh_key_mgr")).OnClick(func() {
				app.OpenSSHKeyManager()
			})
		}
	}

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		// Compact Single-Row Search & Quick-Connect Omnibox + "..." Overflow Menu
		ui.Row().Style(
			s.Padding(5, 6, 4, 6),
			s.Width(s.Fill),
			s.MinWidth(0),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ErgonomicSearchInput(
				app,
				app.ExplorerFilter,
				func() string { return app.T("explorer.search_connect_ph") },
				func() {
					q := strings.TrimSpace(app.ExplorerFilter.Peek())
					if app.QuickConnectFromOmnibox(q) {
						if _, isSmart := ParseSmartConnectionInput(q); isSmart {
							app.ExplorerFilter.Set("")
						}
					}
				},
				func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						raw := strings.TrimSpace(app.ExplorerFilter.Get())
						if _, ok := ParseSmartConnectionInput(raw); ok {
							GhostPillButton(app.T("explorer.quick_connect_btn"), raw, true, func() {
								if app.QuickConnectFromOmnibox(raw) {
									app.ExplorerFilter.Set("")
								}
							})
						}
						curCat := ConnFamily(app.ExplorerCategory.Get())
						if curCat != FamilyAll && curCat != "" {
							GhostPillButton(app.T(FamilyMiniKey(curCat)), app.TP(FamilyTitleKey(curCat)), true, func() {
								app.ExplorerCategory.Set(string(FamilyAll))
							})
						}
					})
					ui.ButtonBase().
						Label("Explorer More Menu").
						Tooltip(app.TP("ui.more_actions")).
						PopoverMenuButton(populateExplorerOverflowMenu).
						Style(
							s.Width(22),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconMoreDots).Style(s.Width(13), s.Height(13))
						})
				},
			)
		})

		// Collapsible Secondary Category & Multi-Select Strip (collapsed by default)
		ui.Show(func() bool { return explorerToolbarExpanded.Get() }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				curCat := ConnFamily(app.ExplorerCategory.Get())
				multiOn := multiModeSig.Get()
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(3, 5, 4, 5),
					s.Gap(2),
					s.Wrap(true),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					for _, f := range app.VisibleExplorerFilterFamilies() {
						fam := f
						active := curCat == fam
						lbl := app.T(FamilyMiniKey(fam))
						GhostPillButton(lbl, app.TP(FamilyTitleKey(fam)), active, func() {
							app.ExplorerCategory.Set(string(fam))
						})
					}
					ui.Spacer()
					GhostPillButton(app.T("msel.toggle_btn"), app.TP("msel.toggle_tip"), multiOn, func() {
						if multiModeSig.Peek() {
							app.ClearExplorerSelection()
							return
						}
						app.EnterExplorerMultiSelectMode("")
					})
				})
			})
		})

		// Unified Hierarchical Folder -> Optional Protocol Categories -> Bookmark Tree (100% Value-Comparable Row Struct!)
		type explorerRowKind uint8
		const (
			explorerRowFolder explorerRowKind = iota
			explorerRowBookmark
			explorerRowCategory
		)
		type explorerVirtualRow struct {
			Key            string
			Kind           explorerRowKind
			FolderPath     string
			FolderBaseName string
			SubCount       int
			BMID           string
			BMName         string
			BMURI          string
			BMFolder       string
			BMBadgeHex     string
			BMDefaultMode  ViewMode
			BMNotesRev     string
			CategoryScope  string // "" for Root, or folderPath when nested under a folder
			CategoryFam    ConnFamily
			CategoryCount  int
			RelDepth       int
			Rails          TreeRailMeta
			IndentPx       float32
		}

		focusSig := app.ExplorerFocusFolderSignal()
		bmByIDSnap := make(map[string]Bookmark)

		explorerRowsMemo := ui.NewMemoFunc(func() []explorerVirtualRow {
			_ = app.Locale.Get()
			q := strings.ToLower(strings.TrimSpace(app.ExplorerFilter.Get()))
			catFilter := ConnFamily(app.ExplorerCategory.Get())
			bms := app.Bookmarks.Get()
			allFolders := app.AllBookmarkFoldersSorted()
			colCats := collapsedCategories.Get()
			colFolders := collapsedFolders.Get()
			protoSpecs := app.ExplorerFolderProtoSpecsSignal().Get()
			focusVal := strings.TrimSpace(focusSig.Get())
			focusFP, focusFam, isProtoFocus := DecodeExplorerFocus(focusVal)

			nextMap := make(map[string]Bookmark, len(bms))
			for _, b := range bms {
				nextMap[b.ID] = b
			}
			bmByIDSnap = nextMap

			byFolder := make(map[string][]Bookmark)
			for _, bm := range bms {
				if !app.IsBookmarkVisible(bm) {
					continue
				}
				fam := FamilyForURI(bm.URI)
				if catFilter != FamilyAll && catFilter != "" && fam != catFilter {
					continue
				}
				normF := NormalizeFolderPath(bm.Folder)
				if q != "" &&
					!ContainsFoldFast(bm.Name, q) &&
					!ContainsFoldFast(bm.URI, q) &&
					!ContainsFoldFast(normF, q) &&
					!ContainsFoldFast(ProtocolShortBadgeForURI(bm.URI), q) &&
					!ContainsFoldFast(bm.Group, q) {
					continue
				}
				byFolder[normF] = append(byFolder[normF], bm)
			}

			parentOfFolder := func(fp string) string {
				if idx := strings.LastIndexByte(fp, '/'); idx >= 0 {
					return fp[:idx]
				}
				return ""
			}
			childFoldersByParent := make(map[string][]string, len(allFolders)+1)
			folderExists := make(map[string]bool, len(allFolders))
			for _, fp := range allFolders {
				folderExists[fp] = true
				par := parentOfFolder(fp)
				childFoldersByParent[par] = append(childFoldersByParent[par], fp)
			}

			if focusFP != "" && !folderExists[focusFP] {
				focusFP, focusFam, isProtoFocus = "", "", false
			}

			countSubtree := func(fp string) int {
				total := len(byFolder[fp])
				pfx := fp + "/"
				for k, list := range byFolder {
					if strings.HasPrefix(k, pfx) {
						total += len(list)
					}
				}
				return total
			}

			makeBMRow := func(bm Bookmark, relDepth int) explorerVirtualRow {
				return explorerVirtualRow{
					Key:           "ebm:" + bm.ID,
					Kind:          explorerRowBookmark,
					BMID:          bm.ID,
					BMName:        bm.Name,
					BMURI:         bm.URI,
					BMFolder:      NormalizeFolderPath(bm.Folder),
					BMBadgeHex:    bm.BadgeHex,
					BMDefaultMode: bm.DefaultMode,
					BMNotesRev:    strings.TrimSpace(app.LookupNotesForTarget(bm.ID, bm.URI)),
					RelDepth:      relDepth,
				}
			}

			visFams := app.VisibleConnFamilies()
			rows := make([]explorerVirtualRow, 0, len(allFolders)+len(bms)+len(AllConnFamilies)*2)

			if isProtoFocus && focusFam != "" {
				for _, bm := range byFolder[focusFP] {
					if FamilyForURI(bm.URI) == focusFam {
						rows = append(rows, makeBMRow(bm, 0))
					}
				}
				return rows
			}

			var emitScope func(scopeFolder string, relDepth int)
			emitScope = func(scopeFolder string, relDepth int) {
				for _, fp := range childFoldersByParent[scopeFolder] {
					subCount := countSubtree(fp)
					showEmptyFolder := (catFilter == FamilyAll || catFilter == "") && (q == "" || strings.Contains(strings.ToLower(fp), q))
					if subCount == 0 && !showEmptyFolder {
						continue
					}
					baseName := fp
					if slash := strings.LastIndexByte(fp, '/'); slash >= 0 {
						baseName = fp[slash+1:]
					}
					isFoldCollapsed := colFolders[fp] && q == ""
					rows = append(rows, explorerVirtualRow{
						Key:            "efold:" + fp,
						Kind:           explorerRowFolder,
						FolderPath:     fp,
						FolderBaseName: baseName,
						SubCount:       subCount,
						RelDepth:       relDepth,
					})
					if !isFoldCollapsed {
						emitScope(fp, relDepth+1)
					}
				}

				directBMs := byFolder[scopeFolder]
				spec := resolveExplorerFolderProtoSpecFromMap(protoSpecs, scopeFolder)
				if !spec.Enabled {
					for _, bm := range directBMs {
						rows = append(rows, makeBMRow(bm, relDepth))
					}
					return
				}

				byFam := make(map[ConnFamily][]Bookmark, len(AllConnFamilies))
				for _, bm := range directBMs {
					fam := FamilyForURI(bm.URI)
					byFam[fam] = append(byFam[fam], bm)
				}
				explicitSet := make(map[string]bool, len(spec.Families))
				for _, fk := range spec.Families {
					explicitSet[fk] = true
				}

				for _, famItem := range visFams {
					fam := famItem
					if catFilter != FamilyAll && catFilter != "" && fam != catFilter {
						continue
					}
					groupItems := byFam[fam]
					isExplicitFam := len(explicitSet) > 0 && explicitSet[string(fam)] && q == ""
					if len(groupItems) == 0 && !isExplicitFam {
						continue
					}
					catStateKey := scopeFolder + "::" + string(fam)
					isCollapsed := colCats[catStateKey] && q == ""
					rowKey := "ecat:" + string(fam)
					if scopeFolder != "" {
						rowKey = "ecat:" + scopeFolder + ":" + string(fam)
					}
					rows = append(rows, explorerVirtualRow{
						Key:           rowKey,
						Kind:          explorerRowCategory,
						CategoryScope: scopeFolder,
						CategoryFam:   fam,
						CategoryCount: len(groupItems),
						RelDepth:      relDepth,
					})
					if isCollapsed {
						continue
					}
					for _, bm := range groupItems {
						rows = append(rows, makeBMRow(bm, relDepth+1))
					}
				}
			}

			emitScope(focusFP, 0)

			depths := make([]int, len(rows))
			for i := range rows {
				depths[i] = rows[i].RelDepth
			}
			rails := ComputeTreeRails(depths)
			for i := range rows {
				rows[i].Rails = rails[i]
				rows[i].IndentPx = rails[i].IndentPx()
			}
			return rows
		}, func(_, _ []explorerVirtualRow) bool { return false })

		visibleExplorerKeys := func() []string {
			items := explorerRowsMemo.Peek()
			keys := make([]string, 0, len(items))
			for _, it := range items {
				if it.Kind != explorerRowCategory {
					keys = append(keys, it.Key)
				}
			}
			return keys
		}

		// Inline Multi-Select Batch Action Toolbar
		RenderExplorerMultiSelectBar(app, visibleExplorerKeys)

		// File-Manager Style Focused Folder Breadcrumb Navigation Bar (shown after double-clicking into a folder or category)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			focusVal := strings.TrimSpace(focusSig.Get())
			if focusVal == "" {
				return
			}
			fp, fam, isProto := DecodeExplorerFocus(focusVal)
			segments := []TreeBreadcrumbSegment{
				{Label: app.T("tree.root_crumb"), FocusValue: "", DropFolder: ""},
			}
			parentFocus := ""
			parentDrop := ""
			if fp != "" {
				parts := strings.Split(fp, "/")
				for i := range parts {
					p := strings.Join(parts[:i+1], "/")
					segments = append(segments, TreeBreadcrumbSegment{
						Label:      parts[i],
						FocusValue: p,
						DropFolder: p,
					})
				}
				if isProto {
					parentFocus = fp
					parentDrop = fp
				} else if len(parts) > 1 {
					parentFocus = strings.Join(parts[:len(parts)-1], "/")
					parentDrop = parentFocus
				}
			}
			if isProto && fam != "" {
				segments = append(segments, TreeBreadcrumbSegment{
					Label:      app.T(FamilyShortKey(fam)),
					FocusValue: focusVal,
					DropFolder: fp,
					AccentHex:  FamilyBadgeHex(fam),
				})
			}

			RenderTreeFocusBreadcrumbBar(
				app,
				parentFocus,
				parentDrop,
				segments,
				func(targetFocus string) {
					focusSig.Set(targetFocus)
				},
				func(el ui.Element, dropFolder string) ui.Element {
					return el.
						OnDrop(func(v DraggedBookmark, _ ui.Point) {
							app.MoveBookmarksAndFoldersBatchToFolder(v.AllIDs(), v.Folders, dropFolder, false)
						}).
						OnDrop(func(v DraggedBookmarkFolder, _ ui.Point) {
							app.MoveBookmarksAndFoldersBatchToFolder(nil, v.AllPaths(), dropFolder, false)
						})
				},
				nil,
			)
		})

		enterExplorerFolder := func(fp string) {
			if fp == "" {
				return
			}
			if collapsedFolders.Peek()[fp] {
				prev := collapsedFolders.Peek()
				next := make(map[string]bool, len(prev))
				for k, v := range prev {
					if k != fp {
						next[k] = v
					}
				}
				collapsedFolders.Set(next)
			}
			app.ClearExplorerSelection()
			focusSig.Set(fp)
		}

		seam := app.ExplorerSeamTracker()
		ui.Column().
			ContextMenu(func(m *ui.Menu) {
				if strings.TrimSpace(focusSig.Peek()) != "" {
					m.Item(app.TP("tree.exit_focus_menu")).OnClick(func() {
						focusSig.Set("")
					})
					m.Separator()
				}
				populateExplorerOverflowMenu(m)
			}).
			Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).
			Children(func() {
				ui.Show(func() bool { return len(explorerRowsMemo.Get()) == 0 }, func() {
					ui.Column().Style(s.Padding(18, 8), s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string {
							if strings.TrimSpace(focusSig.Get()) != "" {
								return app.T("tree.empty_folder")
							}
							return app.T("explorer.empty_cat")
						}).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					})
				})
				ui.Show(func() bool { return len(explorerRowsMemo.Get()) > 0 }, func() {
					renderExplorerRow := func(r explorerVirtualRow, row ui.ListRow) {
						slotKey := r.Key
						railIndent := r.IndentPx
						rails := r.Rails

						var lastPressClicks int
						var savedKeysBeforePress []string
						row.Element().OnPointer(func(ev ui.PointerEvent) {
							if ev.Kind == ui.PointerPress && ev.Button == 0 {
								lastPressClicks = ev.Clicks
								if multiModeSig.Peek() && ev.Clicks == 1 {
									savedKeysBeforePress = append([]string(nil), selSet.PeekKeys()...)
								} else {
									savedKeysBeforePress = nil
								}
							}
						})
						row.Element().OnClick(func() {
							if lastPressClicks >= 2 {
								return
							}
							mods := ui.Current().Modifiers()
							st := app.explorerMultiState()
							if multiModeSig.Peek() {
								if r.Kind == explorerRowCategory {
									selSet.Replace(savedKeysBeforePress...)
									return
								}
								if (mods&ui.Shift) != 0 && st.LastAnchor != "" {
									selSet.Replace(savedKeysBeforePress...)
									app.ToggleExplorerCheckboxKey(slotKey, visibleExplorerKeys())
									return
								}
								inPrev := false
								next := make([]string, 0, len(savedKeysBeforePress)+1)
								for _, k := range savedKeysBeforePress {
									if k == slotKey {
										inPrev = true
										continue
									}
									next = append(next, k)
								}
								if !inPrev {
									next = append(next, slotKey)
								}
								selSet.Replace(next...)
								st.LastAnchor = slotKey
								st.ExplicitBar.Set(true)
								st.ConfirmDel.Set(false)
								return
							}
							// Power-user shortcut: Ctrl/Cmd+Click auto-enters checkbox-free Multi-Select Mode.
							if (mods&ui.Cmd) != 0 && slotKey != "" && r.Kind != explorerRowCategory {
								app.EnterExplorerMultiSelectMode(slotKey)
								return
							}
							// Normal mode: keep at most single-item focus, never multi-select outside MultiMode.
							if slotKey != "" && r.Kind == explorerRowBookmark {
								selSet.Replace(slotKey)
							} else {
								selSet.Clear()
							}
							st.LastAnchor = slotKey
							st.ExplicitBar.Set(false)
							switch r.Kind {
							case explorerRowFolder:
								fp := r.FolderPath
								prev := collapsedFolders.Peek()
								next := make(map[string]bool, len(prev)+1)
								for k, v := range prev {
									next[k] = v
								}
								next[fp] = !prev[fp]
								collapsedFolders.Set(next)
							case explorerRowCategory:
								catStateKey := r.CategoryScope + "::" + string(r.CategoryFam)
								prev := collapsedCategories.Peek()
								next := make(map[string]bool, len(prev)+1)
								for k, v := range prev {
									next[k] = v
								}
								next[catStateKey] = !prev[catStateKey]
								collapsedCategories.Set(next)
							}
						})

						if r.Kind != explorerRowCategory {
							row.Element().OnDragging(func(on bool) {
								if !on {
									seam.SetDraggingKeys(nil, false)
								} else {
									seam.SetDragging(slotKey, true)
								}
							})
						}

						switch r.Kind {
						case explorerRowFolder:
							fp := r.FolderPath
							baseName := r.FolderBaseName
							subCount := r.SubCount

							var foldSlot ui.Element
							foldSlot = ui.Box().
								OnDragOver(func(_ DraggedBookmark, over bool) {
									if !over {
										seam.ClearKey(slotKey)
									}
								}).
								OnDragMove(func(_ DraggedBookmark, at ui.Point) {
									pl := ComputeFolderSeamPlacementForItem(foldSlot.Bounds(), at, r.RelDepth)
									seam.Set(slotKey, pl, railIndent)
								}).
								OnDrop(func(v DraggedBookmark, at ui.Point) {
									pl := ComputeFolderSeamPlacementForItem(foldSlot.Bounds(), at, r.RelDepth)
									seam.ClearAll()
									if pl == SeamPlacementBefore {
										app.MoveBookmarksAndFoldersBatchToFolder(v.AllIDs(), v.Folders, "", false)
										return
									}
									app.MoveBookmarksAndFoldersBatchToFolder(v.AllIDs(), v.Folders, fp, true)
								}).
								OnDragOver(func(_ DraggedBookmarkFolder, over bool) {
									if !over {
										seam.ClearKey(slotKey)
									}
								}).
								OnDragMove(func(v DraggedBookmarkFolder, at ui.Point) {
									if v.ConflictsWithTarget(fp) {
										seam.ClearKey(slotKey)
										return
									}
									pl := ComputeFolderSeamPlacementForFolder(foldSlot.Bounds(), at)
									seam.Set(slotKey, pl, railIndent)
								}).
								OnDrop(func(v DraggedBookmarkFolder, at ui.Point) {
									pl := ComputeFolderSeamPlacementForFolder(foldSlot.Bounds(), at)
									seam.ClearAll()
									switch pl {
									case SeamPlacementBefore:
										app.ReorderBookmarkFoldersBatchRelative(v.AllPaths(), fp, false)
									case SeamPlacementAfter:
										app.ReorderBookmarkFoldersBatchRelative(v.AllPaths(), fp, true)
									default:
										app.MoveBookmarksAndFoldersBatchToFolder(nil, v.AllPaths(), fp, false)
									}
								}).
								DrawOver(func(p *ui.Painter, rct ui.Rect) {
									PaintDashedTreeRails(p, rct, rails)
									PaintSeamDropIndicator(p, rct, seam, slotKey, railIndent)
								}).
								Style(s.Width(s.Fill), s.MinWidth(0), s.Padding(1, 0, 1, railIndent)).
								Children(func() {
									ui.Dynamic(func() {
										checked := multiModeSig.Get() && selSet.Has(slotKey)
										isFoldCollapsed := collapsedFolders.Get()[fp] && strings.TrimSpace(app.ExplorerFilter.Get()) == ""
										bgCol := s.Transparent
										bdrCol := s.Transparent
										if checked {
											bgCol = s.Palette.Accent.Alpha(0.18)
											bdrCol = s.Palette.Accent
										}
										ui.Row().
											Tooltip(app.TP("tree.dblclick_tip")).
											ContextMenu(func(m *ui.Menu) {
												PrependExplorerMultiSelectContextMenu(m, app, slotKey)
												m.Item(app.TP("tree.enter_menu")).OnClick(func() { enterExplorerFolder(fp) })
												m.Separator()
												m.Item(app.TP("explorer.new_conn_here")).OnClick(func() {
													app.OpenNewConnectionDialogInFolder(fp)
												})
												m.Item(app.TP("explorer.new_subfolder")).OnClick(func() {
													app.OpenCreateFolderModal(fp, "")
												})
												m.Item(app.TP("folder.proto_cfg_menu")).OnClick(func() {
													app.OpenRenameFolderModal(fp)
												})
												curSpec := app.GetExplorerFolderProtoSpecPeek(fp)
												m.Item(app.TP("folder.proto_toggle_menu")).Checked(curSpec.Enabled).OnClick(func() {
													app.ToggleExplorerFolderProtoGrouping(fp)
												})
												m.Separator()
												m.Item(app.TP("snippet.folder_move_up")).OnClick(func() {
													app.MoveBookmarkFolderStep(fp, -1)
												})
												m.Item(app.TP("snippet.folder_move_down")).OnClick(func() {
													app.MoveBookmarkFolderStep(fp, 1)
												})
												if strings.Contains(fp, "/") {
													m.Item(app.TP("snippet.folder_promote_root")).OnClick(func() {
														app.NestBookmarkFolder(fp, "")
													})
												}
												m.Separator()
												m.Item(app.TP("explorer.delete_folder")).Danger().OnClick(func() {
													app.DeleteBookmarkFolder(fp)
												})
											}).
											Style(
												s.Width(s.Fill),
												s.MinWidth(0),
												s.Padding(4, 6, 4, 5),
												s.Gap(5),
												s.Align(s.Center),
												s.Radius(4),
												s.Background(bgCol),
												s.BorderWidth(1),
												s.BorderColor(bdrCol),
												s.Hover(s.Background(s.Palette.SurfaceHover)),
												s.Cursor(s.CursorPointer),
											).
											Children(func() {
												if checked {
													RenderMultiSelectAccentBar()
												}
												chev := IconChevronDown
												fIc := IconFolderOpen
												if isFoldCollapsed {
													chev = IconChevronRight
													fIc = IconFolder
												}
												ui.ButtonBase().
													Label("Toggle Folder " + fp).
													OnClick(func() {
														prev := collapsedFolders.Peek()
														next := make(map[string]bool, len(prev)+1)
														for k, v := range prev {
															next[k] = v
														}
														next[fp] = !prev[fp]
														collapsedFolders.Set(next)
													}).
													Style(s.Width(15), s.Height(15), s.Align(s.Center), s.Justify(s.Center), s.Radius(3), s.Shrink(0), s.Cursor(s.CursorPointer)).
													Children(func() {
														ui.Icon(chev).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.Accent))
													})
												ui.Icon(fIc).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
												ui.Text(baseName).Style(
													s.FontSize(11.5),
													s.FontWeight(s.Semibold),
													s.TextColor(s.Palette.Text),
													s.SingleLine(true),
													s.Grow(1),
													s.MinWidth(0),
												)
												ui.Text(fmt.Sprintf("%d", subCount)).Style(
													s.Font("monospace"),
													s.FontSize(9.5),
													s.TextColor(s.Palette.TextMuted),
													s.Shrink(0),
												)
											})
									})
								})
							seam.BindSlot(slotKey, foldSlot)

						case explorerRowCategory:
							fam := r.CategoryFam
							scopeFP := r.CategoryScope
							catStateKey := scopeFP + "::" + string(fam)
							famColor := FamilyBadgeHex(fam)
							enterCategory := func() {
								if collapsedCategories.Peek()[catStateKey] {
									prev := collapsedCategories.Peek()
									next := make(map[string]bool, len(prev))
									for k, v := range prev {
										if k != catStateKey {
											next[k] = v
										}
									}
									collapsedCategories.Set(next)
								}
								app.ClearExplorerSelection()
								focusSig.Set(EncodeExplorerProtoFocus(scopeFP, fam))
							}

							catSlot := ui.Box().
								OnDragOver(func(v DraggedBookmark, over bool) {
									if !over {
										seam.ClearKey(slotKey)
										return
									}
									canDrop := len(v.Folders) > 0
									for _, id := range v.AllIDs() {
										if srcBM, ok := bmByIDSnap[id]; ok && NormalizeFolderPath(srcBM.Folder) != scopeFP {
											canDrop = true
											break
										}
									}
									if canDrop {
										seam.Set(slotKey, SeamPlacementInside, railIndent)
									}
								}).
								OnDrop(func(v DraggedBookmark, _ ui.Point) {
									seam.ClearAll()
									app.MoveBookmarksAndFoldersBatchToFolder(v.AllIDs(), v.Folders, scopeFP, true)
								}).
								OnDragOver(func(v DraggedBookmarkFolder, over bool) {
									if !over {
										seam.ClearKey(slotKey)
									} else if !v.ConflictsWithTarget(scopeFP) {
										seam.Set(slotKey, SeamPlacementInside, railIndent)
									}
								}).
								OnDrop(func(v DraggedBookmarkFolder, _ ui.Point) {
									seam.ClearAll()
									app.MoveBookmarksAndFoldersBatchToFolder(nil, v.AllPaths(), scopeFP, false)
								}).
								DrawOver(func(p *ui.Painter, rct ui.Rect) {
									PaintDashedTreeRails(p, rct, rails)
									PaintSeamDropIndicator(p, rct, seam, slotKey, railIndent)
								}).
								Style(s.Width(s.Fill), s.MinWidth(0), s.Padding(2, 0, 2, railIndent)).
								Children(func() {
									ui.Dynamic(func() {
										isCollapsed := collapsedCategories.Get()[catStateKey] && strings.TrimSpace(app.ExplorerFilter.Get()) == ""
										ui.Row().
											Tooltip(app.TP("tree.dblclick_tip")).
											ContextMenu(func(m *ui.Menu) {
												m.Item(app.TP("tree.enter_menu")).OnClick(enterCategory)
												m.Item(app.TP("folder.new_conn_in_cat")).OnClick(func() {
													app.OpenNewConnectionDialogInFolderAndFamily(scopeFP, fam)
												})
												m.Separator()
												if scopeFP != "" {
													m.Item(app.TP("folder.proto_cfg_menu")).OnClick(func() {
														app.OpenRenameFolderModal(scopeFP)
													})
													curSpec := app.GetExplorerFolderProtoSpecPeek(scopeFP)
													m.Item(app.TP("folder.proto_toggle_menu")).Checked(curSpec.Enabled).OnClick(func() {
														app.ToggleExplorerFolderProtoGrouping(scopeFP)
													})
												} else {
													rootSpec := app.GetExplorerFolderProtoSpecPeek("")
													m.Item(app.TP("folder.proto_root_menu")).Checked(rootSpec.Enabled).OnClick(func() {
														app.ToggleExplorerFolderProtoGrouping("")
													})
												}
											}).
											Style(
												s.Width(s.Fill),
												s.MinWidth(0),
												s.Padding(4, 5, 3, 5),
												s.Gap(5),
												s.Align(s.Center),
												s.Radius(3),
												s.Hover(s.Background(s.Palette.SurfaceHover)),
												s.Cursor(s.CursorPointer),
											).
											Children(func() {
												chev := IconChevronDown
												if isCollapsed {
													chev = IconChevronRight
												}
												ui.Icon(chev).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Hex(famColor)), s.Shrink(0))
												titleFn := func() string {
													if scopeFP != "" {
														return app.T(FamilyShortKey(fam))
													}
													return strings.ToUpper(app.T(FamilyTitleKey(fam)))
												}
												ui.Text(titleFn).Style(
													s.FontSize(10),
													s.FontWeight(s.Bold),
													s.TextColor(s.Hex(famColor)),
													s.SingleLine(true),
													s.Grow(1),
													s.MinWidth(0),
												)
												ui.Text(fmt.Sprintf("%d", r.CategoryCount)).Style(
													s.Font("monospace"),
													s.FontSize(9.5),
													s.TextColor(s.Palette.TextMuted),
													s.Shrink(0),
												)
											})
									})
								})
							seam.BindSlot(slotKey, catSlot)

						case explorerRowBookmark:
							bm, ok := bmByIDSnap[r.BMID]
							if !ok {
								bm = Bookmark{
									ID:          r.BMID,
									Name:        r.BMName,
									URI:         r.BMURI,
									Folder:      r.BMFolder,
									BadgeHex:    r.BMBadgeHex,
									DefaultMode: r.BMDefaultMode,
								}
							}
							renderBookmarkSeamSlot(app, seam, bmByIDSnap, bm, r.IndentPx, r.Rails, visibleExplorerKeys)
						}
					}
					ui.List(explorerRowsMemo, func(r explorerVirtualRow) string { return r.Key }, renderExplorerRow).
						KeepOffset(true).
						SelectMany(selSet).
						SelectionColor(s.Transparent).
						MenuKeepsSelection().
						OnActivate(func(r explorerVirtualRow) {
							switch r.Kind {
							case explorerRowFolder:
								enterExplorerFolder(r.FolderPath)
							case explorerRowCategory:
								catKey := r.CategoryScope + "::" + string(r.CategoryFam)
								if collapsedCategories.Peek()[catKey] {
									prev := collapsedCategories.Peek()
									next := make(map[string]bool, len(prev))
									for k, v := range prev {
										if k != catKey {
											next[k] = v
										}
									}
									collapsedCategories.Set(next)
								}
								app.ClearExplorerSelection()
								focusSig.Set(EncodeExplorerProtoFocus(r.CategoryScope, r.CategoryFam))
							case explorerRowBookmark:
								if bm, ok := bmByIDSnap[r.BMID]; ok {
									app.OpenBookmark(bm)
								}
							}
						}).
						DragRows(func(rows []int) any {
							items := explorerRowsMemo.Peek()
							var bmIDs []string
							var folders []string
							var dragSlotKeys []string
							for _, idx := range rows {
								if idx < 0 || idx >= len(items) {
									continue
								}
								it := items[idx]
								switch it.Kind {
								case explorerRowBookmark:
									bmIDs = append(bmIDs, it.BMID)
									dragSlotKeys = append(dragSlotKeys, it.Key)
								case explorerRowFolder:
									folders = append(folders, it.FolderPath)
									dragSlotKeys = append(dragSlotKeys, it.Key)
								}
							}
							if len(bmIDs) == 0 && len(folders) == 0 {
								return nil
							}
							seam.SetDraggingKeys(dragSlotKeys, true)
							if len(bmIDs) == 0 {
								return DraggedBookmarkFolder{Path: folders[0], Paths: folders}
							}
							return DraggedBookmark{ID: bmIDs[0], IDs: bmIDs, Folders: folders}
						}).
						DragLabel(func(rows []int) string {
							items := explorerRowsMemo.Peek()
							var firstLabel string
							validCnt := 0
							for _, idx := range rows {
								if idx < 0 || idx >= len(items) {
									continue
								}
								it := items[idx]
								if it.Kind == explorerRowCategory {
									continue
								}
								validCnt++
								if firstLabel == "" {
									if it.Kind == explorerRowFolder {
										firstLabel = it.FolderBaseName
									} else {
										bm := Bookmark{ID: it.BMID, Name: it.BMName, URI: it.BMURI}
										firstLabel = ProtocolShortBadgeForURI(it.BMURI) + " · " + CleanBookmarkDisplayName(bm)
									}
								}
							}
							if validCnt > 1 {
								return fmt.Sprintf("%s (+%d)", firstLabel, validCnt-1)
							}
							return firstLabel
						}).
						EstimatedRowHeight(27).
						Overscan(10).
						Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(3, 10, 6, 4), s.Gap(0))
				})
			})
	})
}

func renderBookmarkSeamSlot(
	app *AppState,
	seam *SeamDropTracker,
	bmByID map[string]Bookmark,
	bm Bookmark,
	indentPx float32,
	rails TreeRailMeta,
	visibleKeysFn func() []string,
) {
	slotKey := "ebm:" + bm.ID
	normFolder := NormalizeFolderPath(bm.Folder)
	bmFam := FamilyForURI(bm.URI)

	canSeamInsertBatch := func(v DraggedBookmark) bool {
		ids := v.AllIDs()
		if len(ids) == 0 || v.ContainsID(bm.ID) {
			return false
		}
		spec := app.GetExplorerFolderProtoSpecPeek(normFolder)
		if !spec.Enabled {
			return true
		}
		for _, dragID := range ids {
			if srcBM, ok := bmByID[dragID]; ok && FamilyForURI(srcBM.URI) != bmFam {
				return false
			}
		}
		return true
	}

	canMoveIntoFolder := func(v DraggedBookmark) bool {
		if len(v.Folders) > 0 {
			return true
		}
		for _, dragID := range v.AllIDs() {
			if srcBM, ok := bmByID[dragID]; ok && NormalizeFolderPath(srcBM.Folder) != normFolder {
				return true
			}
		}
		return false
	}

	var slotEl ui.Element
	slotEl = ui.Box().
		OnDragOver(func(_ DraggedBookmark, over bool) {
			if !over {
				seam.ClearKey(slotKey)
			}
		}).
		OnDragMove(func(v DraggedBookmark, at ui.Point) {
			if v.ContainsID(bm.ID) {
				seam.ClearKey(slotKey)
				return
			}
			if canSeamInsertBatch(v) {
				seam.Set(slotKey, ComputeItemSeamPlacement(slotEl.Bounds(), at), indentPx)
			} else if canMoveIntoFolder(v) {
				seam.Set(slotKey, SeamPlacementInside, indentPx)
			} else {
				seam.ClearKey(slotKey)
			}
		}).
		OnDrop(func(v DraggedBookmark, at ui.Point) {
			pl := ComputeItemSeamPlacement(slotEl.Bounds(), at)
			seam.ClearAll()
			if v.ContainsID(bm.ID) {
				return
			}
			if len(v.Folders) > 0 {
				app.MoveBookmarksAndFoldersBatchToFolder(nil, v.Folders, normFolder, false)
			}
			if !canSeamInsertBatch(v) {
				app.MoveBookmarksAndFoldersBatchToFolder(v.AllIDs(), nil, normFolder, false)
				return
			}
			app.ReorderOrMoveBookmarksBatchPos(v.AllIDs(), bm.ID, bm.Folder, pl == SeamPlacementAfter)
		}).
		OnDragOver(func(_ DraggedBookmarkFolder, over bool) {
			if !over {
				seam.ClearKey(slotKey)
			}
		}).
		OnDragMove(func(v DraggedBookmarkFolder, at ui.Point) {
			if normFolder != "" && !v.ConflictsWithTarget(normFolder) {
				seam.Set(slotKey, ComputeItemSeamPlacement(slotEl.Bounds(), at), 0)
			} else {
				seam.ClearKey(slotKey)
			}
		}).
		OnDrop(func(v DraggedBookmarkFolder, at ui.Point) {
			pl := ComputeItemSeamPlacement(slotEl.Bounds(), at)
			seam.ClearAll()
			if normFolder != "" {
				app.ReorderBookmarkFoldersBatchRelative(v.AllPaths(), normFolder, pl == SeamPlacementAfter)
			} else {
				app.MoveBookmarksAndFoldersBatchToFolder(nil, v.AllPaths(), "", false)
			}
		}).
		DrawOver(func(p *ui.Painter, r ui.Rect) {
			PaintDashedTreeRails(p, r, rails)
			PaintSeamDropIndicator(p, r, seam, slotKey, indentPx)
		}).
		Style(s.Width(s.Fill), s.MinWidth(0), s.Padding(2, 0, 2, indentPx)).
		Children(func() {
			renderCategorizedBookmarkRow(app, slotKey, bm, visibleKeysFn)
		})
	seam.BindSlot(slotKey, slotEl)
}

func renderCategorizedBookmarkRow(app *AppState, slotKey string, bm Bookmark, visibleKeysFn func() []string) {
	caps := FilterCapabilitiesForMode(CapabilitiesForURI(bm.URI), app.ExperimentalEnabled())
	defMode := caps.SanitizeView(bm.DefaultMode)
	protoTag := ProtocolShortBadgeForURI(bm.URI)
	protoIcon := ProtocolIconForURI(bm.URI)
	dotHex := BookmarkEffectiveAccentHex(bm)
	displayTitle := CleanBookmarkDisplayName(bm)
	_ = visibleKeysFn
	selSet := app.ExplorerSelectedSet()
	multiSig := app.ExplorerMultiSelectModeSignal()

	ui.Dynamic(func() {
		inMulti := multiSig.Get()
		isSel := selSet.Has(slotKey)
		checked := inMulti && isSel
		bgCol := s.Transparent
		bdrCol := s.Transparent
		if checked {
			bgCol = s.Palette.Accent.Alpha(0.18)
			bdrCol = s.Palette.Accent
		} else if isSel {
			bgCol = s.Palette.SurfaceHover
		}
		ui.Row().
			Label(bm.Name).
			ContextMenu(func(m *ui.Menu) {
				PrependExplorerMultiSelectContextMenu(m, app, slotKey)
				m.Item(app.TP("explorer.connect") + " (" + string(defMode) + ")").OnClick(func() {
					app.OpenBookmark(bm)
				})
				if bm.URI != "shell://local" {
					if caps.IsPureVFS {
						m.Item(app.TP("explorer.connect_vfs")).OnClick(func() {
							app.OpenProtocolSessionAsync(bm.Name, bm.URI, dotHex, ViewModeVFS, nil, nil)
						})
					} else if len(caps.AllowedViews) > 1 {
						if caps.SupportsView(ViewModeVT) {
							m.Item(app.TP("explorer.connect_vt")).OnClick(func() {
								app.OpenProtocolSessionAsync(bm.Name, bm.URI, dotHex, ViewModeVT, bm.FramerCfg, nil)
							})
						}
						if caps.SupportsView(ViewModeSplit) {
							m.Item(app.TP("explorer.connect_split")).OnClick(func() {
								app.OpenProtocolSessionAsync(bm.Name, bm.URI, dotHex, ViewModeSplit, bm.FramerCfg, nil)
							})
						}
						if caps.SupportsView(ViewModeHex) {
							m.Item(app.TP("explorer.connect_hex")).OnClick(func() {
								app.OpenProtocolSessionAsync(bm.Name, bm.URI, dotHex, ViewModeHex, bm.FramerCfg, nil)
							})
						}
					}
					if sch := ExtractURIScheme(bm.URI); app.HasFeature(FeatKVM) && (sch == "libvirt" || sch == "libvirt+ssh") {
						m.Separator()
						if parsedLV, pErr := ParseLibvirtConnectionURI(bm.URI); pErr == nil && parsedLV.VMName != "" {
							m.Item(app.TP("kvm.btn_vnc")).OnClick(func() {
								app.OpenKVMDirectVMView(bm.URI, nil, parsedLV.VMName, "vnc")
							})
							m.Item(app.TP("kvm.btn_console")).OnClick(func() {
								app.OpenKVMDirectVMView(bm.URI, nil, parsedLV.VMName, "console")
							})
							m.Item(app.TP("kvm.btn_guest_ssh")).OnClick(func() {
								app.OpenKVMDirectVMView(bm.URI, nil, parsedLV.VMName, "ssh")
							})
							m.Item(app.TP("kvm.btn_config_snap")).OnClick(func() {
								app.OpenKVMWorkbenchTab(bm.URI, nil, parsedLV.VMName)
							})
						}
						m.Item(app.TP("kvm.btn_open_host_studio")).OnClick(func() {
							app.OpenKVMWorkbenchTab(bm.URI, nil, "")
						})
					}
					if app.HasFeature(FeatPVE) && IsPVEScheme(bm.URI) {
						m.Separator()
						m.Item(app.TP("pve.menu_studio")).OnClick(func() {
							app.OpenPVEWorkbenchTab(bm.URI, nil)
						})
					}
					if ExtractURIScheme(bm.URI) == "ssh" && (app.HasFeature(FeatKVM) || app.HasFeature(FeatPVE) || app.HasFeature(FeatOpsMon) || app.HasFeature(FeatRemote)) {
						m.Separator()
						if app.HasFeature(FeatKVM) {
							m.Item(app.TP("kvm.menu_studio")).OnClick(func() {
								if _, cfg, pErr := protocol.ParseURI(bm.URI); pErr == nil {
									lURI := BuildCanonicalLibvirtURI(ParsedLibvirtURI{
										Scheme:        "libvirt+ssh",
										IsSSH:         true,
										SSHHost:       cfg.String("host"),
										SSHPort:       max(1, cfg.Int("port")),
										SSHUser:       cfg.String("user"),
										SSHBookmarkID: bm.ID,
										KeyringID:     cfg.String("keyring_id"),
										DriverMode:    "system",
									})
									app.OpenKVMWorkbenchTab(lURI, nil, "")
								}
							})
						}
						if app.HasFeature(FeatPVE) {
							m.Item(app.TP("pve.menu_studio")).OnClick(func() {
								if _, cfg, pErr := protocol.ParseURI(bm.URI); pErr == nil {
									pURI := BuildCanonicalPVEURI("ssh-pvesh", "", cfg.String("host"), fmt.Sprintf("%d", max(22, cfg.Int("port"))), "", "", cfg.String("user"), "", "", false)
									app.OpenPVEWorkbenchTab(pURI, nil)
								}
							})
						}
						if app.HasFeature(FeatOpsMon) {
							m.Item(app.TP("tmux.menu")).OnClick(func() {
								app.OpenTmuxManagerForBookmark(bm)
							})
						}
						if app.HasFeature(FeatRemote) {
							m.Item(app.TP("rsync.menu")).OnClick(func() {
								app.OpenRsyncModalForBookmark(bm)
							})
						}
					}
					if app.HasFeature(FeatSerialPkt) && app.ExperimentalEnabledPeek() && ExtractURIScheme(bm.URI) == "ssh" {
						m.Separator()
						m.Item(app.TP("menu.open_remote_serial")).OnClick(func() {
							app.OpenRemoteSerialForBookmark(bm)
						})
					}
					if sch := ExtractURIScheme(bm.URI); app.HasFeature(FeatTerm) && (sch == "rdp" || sch == "rdps") {
						m.Separator()
						m.Item(app.TP("explorer.connect_rdp_ps_split")).OnClick(func() {
							app.OpenBookmarkWithPowerShellVTSplit(bm)
						})
					}
					if caps.AllowBridge && app.HasFeature(FeatTunnels) {
						m.Separator()
						m.Item(app.TP("menu.tunnel_chain")).OnClick(func() {
							app.RelayDraft.StudioTab.Set("uri")
							app.RelayDraft.RightURI.Set(bm.URI)
							app.RelayDialogOpen.Set(true)
						})
					}
				}

				m.Separator()
				if app.HasFeature(FeatEditor) {
					m.Item(app.TP("menu.session_notes")).OnClick(func() {
						app.OpenSessionNotesForBookmark(bm)
					})
				}
				if bm.URI != "shell://local" {
					m.Item(app.TP("explorer.edit_full_conn")).OnClick(func() {
						app.OpenEditConnectionDialog(bm)
					})
				}
				m.Item(app.TP("explorer.edit_conn")).OnClick(func() {
					app.OpenEditBookmarkModal(bm)
				})
				m.Submenu(app.TP("explorer.move_folder"), func(sub *ui.Menu) {
					curF := NormalizeFolderPath(bm.Folder)
					sub.Item(app.TP("explorer.move_root")).
						Checked(curF == "").
						OnClick(func() {
							app.MoveBookmarkToFolder(bm.ID, "")
						})
					folders := app.AllBookmarkFoldersPeek()
					if len(folders) > 0 {
						sub.Separator()
						for _, fItem := range folders {
							fp := fItem
							sub.Item(fp).
								Checked(curF == fp).
								OnClick(func() {
									app.MoveBookmarkToFolder(bm.ID, fp)
								})
						}
					}
					sub.Separator()
					sub.Item(app.TP("explorer.move_new_folder")).OnClick(func() {
						app.OpenCreateFolderModal("", bm.ID)
					})
				})

				m.Separator()
				m.Item(app.TP("explorer.new_folder")).OnClick(func() {
					app.OpenCreateFolderModal(bm.Folder, "")
				})
				m.Item(app.TP("menu.new_conn")).OnClick(func() {
					app.OpenNewConnectionDialogInFolder(bm.Folder)
				})
				m.Item(app.TP("explorer.remove")).Danger().OnClick(func() {
					removeBookmark(app, bm.ID)
				})
			}).
			Tooltip(displayTitle + "  (" + CompactEndpoint(bm.URI) + ")").
			Style(
				s.Width(s.Fill),
				s.MinWidth(0),
				s.Padding(3, 6),
				s.Gap(5),
				s.Align(s.Center),
				s.Radius(4),
				s.Background(bgCol),
				s.BorderWidth(1),
				s.BorderColor(bdrCol),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				if checked {
					RenderMultiSelectAccentBar()
				}
				ui.Icon(protoIcon).Style(
					s.Width(12.5),
					s.Height(12.5),
					s.TextColor(s.Hex(dotHex)),
					s.Shrink(0),
				)
				ui.Text(protoTag).Style(
					s.Font("monospace"),
					s.FontSize(8.5),
					s.FontWeight(s.Bold),
					s.TextColor(s.Hex(dotHex)),
					s.Background(s.Hex(dotHex).Alpha(0.14)),
					s.Padding(1, 4),
					s.Radius(3),
					s.Shrink(0),
				)
				ui.Text(displayTitle).Style(
					s.FontSize(11.5),
					s.FontWeight(s.Medium),
					s.TextColor(s.Palette.Text),
					s.SingleLine(true),
					s.Grow(1),
					s.MinWidth(0),
				)
				if hint := compactBookmarkInlineHint(bm, displayTitle); hint != "" {
					ui.Text(hint).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
						s.MaxWidth(76),
						s.Shrink(0),
					)
				}
				if strings.TrimSpace(app.LookupNotesForTarget(bm.ID, bm.URI)) != "" {
					ui.Icon(IconNote).Style(s.Width(10.5), s.Height(10.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
				}
			})
	})
}

func compactBookmarkInlineHint(bm Bookmark, displayTitle string) string {
	ep := strings.TrimSpace(CompactEndpoint(bm.URI))
	ttl := strings.TrimSpace(displayTitle)
	if ep == "" || strings.EqualFold(ep, ttl) || bm.URI == "shell://local" {
		return ""
	}
	if at := strings.IndexByte(ep, '@'); at > 0 {
		user := ep[:at]
		hostPart := ep[at+1:]
		if strings.EqualFold(hostPart, ttl) || strings.HasPrefix(strings.ToLower(hostPart), strings.ToLower(ttl)+":") {
			return user
		}
	}
	if lp := strings.IndexByte(ep, '('); lp >= 0 && strings.HasSuffix(ep, ")") {
		inner := strings.TrimSpace(ep[lp+1 : len(ep)-1])
		if inner != "" && !strings.Contains(strings.ToLower(ttl), strings.ToLower(inner)) {
			return inner
		}
	}
	if strings.Contains(strings.ToLower(ttl), strings.ToLower(ep)) {
		return ""
	}
	return ep
}

// DeleteBookmarkByID removes a saved connection bookmark by ID and persists the vault.
func (a *AppState) DeleteBookmarkByID(id string) {
	if a != nil {
		removeBookmark(a, id)
	}
}

func removeBookmark(app *AppState, id string) {
	cur := app.Bookmarks.Peek()
	next := make([]Bookmark, 0, len(cur))
	for _, b := range cur {
		if b.ID != id {
			next = append(next, b)
		}
	}
	app.Bookmarks.Set(next)
	_ = app.SaveVault()
}

// renderOutlinePanelBody displays OSC directory/title jumps, TX frames, and connection events.
func renderOutlinePanelBody(app *AppState) {
	outlineFilter := ui.NewSignal("")

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Box().Style(s.Padding(5, 6), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				ui.TextInput(outlineFilter).Placeholder(app.T("outline.filter")).Style(s.Width(s.Fill))
			})
		})

		ui.Dynamic(func() {
			tab := app.ActiveTab()
			if tab == nil || tab.OutlineItems == nil {
				ui.Column().Style(s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(16)).Children(func() {
					ui.Text(func() string { return app.T("outline.no_session") }).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
				})
				return
			}

			ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1)).Children(func() {
				ui.Dynamic(func() {
					items := tab.OutlineItems.Get()
					q := strings.ToLower(strings.TrimSpace(outlineFilter.Get()))
					if len(items) == 0 {
						ui.Column().Style(s.Padding(20), s.Align(s.Center)).Children(func() {
							ui.Text(func() string { return app.T("outline.empty") }).
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						})
						return
					}

					ui.Column().Style(s.Padding(2, 10, 6, 5), s.Gap(2), s.Width(s.Fill)).Children(func() {
						for i := len(items) - 1; i >= 0; i-- {
							it := items[i]
							if q != "" &&
								!strings.Contains(strings.ToLower(it.Title), q) &&
								!strings.Contains(strings.ToLower(it.Subtitle), q) {
								continue
							}
							ui.Column().
								OnClick(func() {
									if it.FrameSeq > 0 {
										tab.AutoScrollHex.Set(false)
										tab.SelectedSeq.Set(it.FrameSeq)
									} else if tab.Term != nil && it.TermRow >= 0 {
										tab.Term.ScrollToRow(it.TermRow)
									}
								}).
								ContextMenu(func(m *ui.Menu) {
									m.Item(app.TP("outline.clear")).OnClick(func() {
										tab.OutlineItems.Set([]OutlineItem{})
									})
								}).
								Style(
									s.Width(s.Fill),
									s.Padding(4, 7),
									s.Radius(4),
									s.Gap(1),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(it.Title).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
									ui.Text(it.TimeText + " · " + it.Subtitle).
										Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
						}
					})
				})
			})
		})
	})
}

// renderQuickBarPanelBody renders the folder-organized, searchable Input Snippet Library.
func renderQuickBarPanelBody(app *AppState, horizontal bool) {
	renderSnippetLibraryPanelBody(app, horizontal)
}

func deleteQuickCommand(app *AppState, id string) {
	cur := app.QuickCommands.Peek()
	next := make([]vault.QuickCommand, 0, len(cur))
	for _, c := range cur {
		if c.ID != id {
			next = append(next, c)
		}
	}
	app.QuickCommands.Set(next)
	_ = app.SaveVault()
}

// renderTunnelsPanelBody unifies:
//  1. Live Computer Screen Web Sharing & HTTP Temporary Web File Sharing (Download / Upload)
//  2. Modular Tunnel Services, Multi-Node Forwarders, Multi-Hop Forwarding Chains & Stream Bridges
//  3. SSH Port Forwarding (-L / -R / -D SOCKS5) & Embedded TFTP / VNC Local Services
func renderTunnelsPanelBody(app *AppState) {
	if app.TunnelsPanelFilter == nil {
		app.TunnelsPanelFilter = ui.NewSignal("all")
	}
	if app.MyDeskUI == nil {
		app.MyDeskUI = NewMyDeskUIState()
	}
	selectedSSHTab := ui.NewSignal("")
	fwdType := ui.NewSignal("local")
	fwdBind := ui.NewSignal("127.0.0.1:8080")
	fwdTarget := ui.NewSignal("127.0.0.1:80")

	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Column().Style(s.Padding(4, 8, 8, 6), s.Gap(2), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				if app.HasFeature(FeatTunnels) {
					// 1. Computer Screen Web Share (`IconDisplay` + Switch)
					RenderWebScreenShareCard(app)

					// 2. HTTP Temporary Web File Share (`IconFolder` + Switch)
					RenderHTTPFileShareCard(app)
				}

				if app.HasFeature(FeatMyDesk) {
					// 3. MyDesk E2EE Remote Control Host Service (`IconShield` + Switch, with unified Relay Manager launcher)
					RenderMyDeskRemoteControlCard(app)

					// 4. Self-Hosted Public NAT Relay Hub (`IconServer` + Switch)
					RenderToolkitCollapsibleSection(
						app,
						"mydesk_hub",
						IconServer,
						func() string { return app.T("toolkit.hub_title") },
						func() bool { return app.MyDeskUI != nil && app.MyDeskUI.HubRunning.Get() },
						func() {
							u := app.MyDeskUI
							running := u.HubRunning.Get()
							lbl := app.T("mydesk.hub_start")
							if running {
								lbl = app.T("mydesk.hub_stop")
							}
							RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
								if next {
									_, _ = app.StartMyDeskRelayHub()
								} else {
									app.StopMyDeskRelayHub()
								}
							})
						},
						nil,
						func() {
							RenderToolkitRelayHubBody(app)
						},
					)
				}

				if app.HasFeature(FeatTunnels) {
					// 5. Cloudflare Penetration Tunnel (`IconGlobe` + Switch)
					RenderCloudflareTunnelCard(app)

					// 7. Self-Hosted Public Port Penetration (`IconBolt` + Switch)
					RenderPublicPortPenetrationCard(app)
				}

				if app.HasFeature(FeatRemote) {
					// 7b. Built-in Pure-Go Rsync Daemon File Server (`IconFolder` + Switch)
					RenderRsyncDaemonToolkitCard(app)
				}

				if app.HasFeature(FeatWireGuard) {
					// 7c. Built-in Pure-Go WireGuard Mesh Server, Client & Bastion (`IconShield` + Switch)
					RenderWireGuardToolkitSection(app)
				}

				if app.HasFeature(FeatTunnels) {
					// 8. Port Forwarding & Multi-Hop Proxy Chains (`IconRelay` + Switch)
					RenderTunnelChainPanelSection(app)
				}

				// 9. Active SSH Port Forwarding (-L / -R / -D) when an SSH session is active
				ui.Show(func() bool {
					_ = app.ActiveTabID.Get()
					if tab := app.ActiveTab(); tab != nil && tab.Capabilities().AllowSSHTunnel {
						return true
					}
					for _, t := range app.Tabs.Get() {
						if t.ProtoSess != nil && t.CapabilitiesPeek().AllowSSHTunnel {
							return true
						}
					}
					return false
				}, func() {
					isSSHFwdLive := func() bool {
						for _, t := range app.Tabs.Get() {
							if len(t.ForwardsList.Get()) > 0 {
								return true
							}
						}
						return false
					}
					RenderToolkitCollapsibleSection(
						app,
						"ssh_fwd",
						IconTunnel,
						func() string { return app.T("tunnels.ssh_title") },
						isSSHFwdLive,
						func() {
							live := isSSHFwdLive()
							lbl := app.T("tunnels.ssh_add")
							if live {
								lbl = app.T("tunnels.stop") + " (SSH)"
							}
							RenderToolkitServiceSwitch(lbl, live, false, func(next bool) {
								if next {
									app.SetToolkitSectionExpanded("ssh_fwd", true)
								} else {
									for _, t := range app.Tabs.Peek() {
										tabRef := t
										if sshSess, ok := tabRef.Session().(*protocol.SSHSession); ok && sshSess != nil {
											rules := append([]*protocol.PortForwardRule(nil), tabRef.ForwardsList.Peek()...)
											for _, r := range rules {
												tabRef.RemoveTabSavedPortForward(r.Type, r.BindAddr, r.TargetAddr)
											}
											go func(ss *protocol.SSHSession, tb *TabSession, list []*protocol.PortForwardRule) {
												for _, r := range list {
													_ = ss.StopForward(r.ID)
												}
												rem := ss.Forwards()
												app.PostUI(func() {
													tb.ForwardsList.Set(rem)
												})
											}(sshSess, tabRef, rules)
										}
									}
								}
							})
						},
						nil,
						func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								var sshTabs []*TabSession
								var sshIDs []string
								for _, t := range app.Tabs.Get() {
									if t.ProtoSess != nil && t.CapabilitiesPeek().AllowSSHTunnel {
										if _, ok := t.ProtoSess.(*protocol.SSHSession); ok {
											sshTabs = append(sshTabs, t)
											sshIDs = append(sshIDs, t.ID)
										}
									}
								}
								if len(sshTabs) == 0 {
									ui.Text(app.T("tunnels.ssh_hint")).
										Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									return
								}

								curID := selectedSSHTab.Get()
								var targetTab *TabSession
								for _, t := range sshTabs {
									if t.ID == curID {
										targetTab = t
										break
									}
								}
								if targetTab == nil {
									targetTab = sshTabs[0]
									selectedSSHTab.Set(targetTab.ID)
								}
								sshSess, _ := targetTab.ProtoSess.(*protocol.SSHSession)

								ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
									if len(sshIDs) > 1 {
										tabTitles := make(map[string]string, len(sshTabs))
										for _, st := range sshTabs {
											tabTitles[st.ID] = st.Title.Peek()
										}
										ui.SelectNamed(selectedSSHTab, sshIDs, func(v string) string {
											if lbl, ok := tabTitles[v]; ok && lbl != "" {
												return lbl
											}
											return v
										}).Style(s.Width(s.Fill))
									}
									if sshSess != nil {
										gst := sshSess.GUIForwardStatus()
										if gst.Mode != "" && gst.Mode != protocol.GUIForwardNone {
											renderSSHGUIForwardSummaryCard(app, gst)
										}
									}
									ui.Dynamic(func() {
										ft := fwdType.Get()
										ui.Row().Style(s.Gap(4), s.Wrap(true), s.Width(s.Fill)).Children(func() {
											GhostPillButton("-L Local", "local (-L)", ft == "local", func() { fwdType.Set("local") })
											GhostPillButton("-R Remote", "remote (-R)", ft == "remote", func() { fwdType.Set("remote") })
											GhostPillButton("-D SOCKS5", "dynamic (-D)", ft == "dynamic", func() { fwdType.Set("dynamic") })
										})
									})
									ui.TextInput(fwdBind).Placeholder("Bind (127.0.0.1:1080)").Style(s.Font("monospace"), s.Width(s.Fill))
									ui.Show(func() bool { return fwdType.Get() != "dynamic" }, func() {
										ui.TextInput(fwdTarget).Placeholder("Target (10.0.0.5:5432)").Style(s.Font("monospace"), s.Width(s.Fill))
									})
									ui.PrimaryButton(app.T("tunnels.ssh_add")).OnClick(func() {
										if sshSess == nil {
											return
										}
										ft := protocol.ForwardType(fwdType.Peek())
										bindSpec := fwdBind.Peek()
										targetSpec := fwdTarget.Peek()
										app.StartAndTrackTabPortForwardAsync(targetTab, ft, bindSpec, targetSpec, func(_ *protocol.PortForwardRule, err error) {
											if err != nil {
												app.StatusBanner.Set("SSH tunnel error: " + err.Error())
												return
											}
											app.StatusBanner.Set("Started SSH " + string(ft) + " tunnel on " + bindSpec)
										})
									})
									ui.Dynamic(func() {
										for _, r := range targetTab.ForwardsList.Get() {
											rule := r
											ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
												desc := fmt.Sprintf("[%s] %s", strings.ToUpper(string(rule.Type)), rule.BindAddr)
												if rule.Type != protocol.ForwardDynamic {
													desc += " → " + rule.TargetAddr
												}
												ui.Text(desc).Style(s.Font("monospace"), s.FontSize(10.5), s.SingleLine(true))
												GhostIconButton(IconClose, "Stop tunnel", false, func() {
													targetTab.RemoveTabSavedPortForward(rule.Type, rule.BindAddr, rule.TargetAddr)
													tb := targetTab
													ss := sshSess
													rid := rule.ID
													go func() {
														_ = ss.StopForward(rid)
														rem := ss.Forwards()
														app.PostUI(func() {
															tb.ForwardsList.Set(rem)
														})
													}()
												})
											})
										}
									})
								})
							})
						},
					)
				})

				// 9A. Unified Network Topology Studio Launcher (single non-collapsible entry -> matches sibling Toolkit rows cleanly)
				if app.HasFeature(FeatNetTopo) {
				ui.Column().Style(
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Radius(4),
					s.Background(s.Transparent),
					s.BorderWidth(1),
					s.BorderColor(s.Transparent),
				).Children(func() {
					ui.Row().Style(
						s.Width(s.Fill),
						s.MinWidth(0),
						s.Height(26),
						s.Padding(0, 6, 0, 5),
						s.Gap(5),
						s.Align(s.Center),
						s.Justify(s.SpaceBetween),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Radius(3),
					).Children(func() {
						ui.ButtonBase().
							Label(func() string { return app.T("topo.title") }).
							OnClick(func() { app.OpenNetworkTopology(TopoScopeAll) }).
							Style(
								s.Grow(1),
								s.Basis(0),
								s.MinWidth(0),
								s.Height(24),
								s.Gap(5),
								s.Align(s.Center),
								s.Justify(s.Start),
								s.Radius(3),
								s.Padding(0, 1),
								s.Background(s.Transparent),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Box().Style(s.Width(9.5), s.Height(9.5), s.Shrink(0))
								ui.Icon(IconRelay).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Text(func() string { return app.T("topo.title") }).
									Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							})
						SecondaryButtonSM(app.T("topo.open_main_btn"), func() {
							app.OpenNetworkTopology(TopoScopeAll)
						})
					})
				})
				}

				// 9A-2. Unified KVM Virtualization Studio Launcher (single non-collapsible entry -> matches Network Topology row)
				if app.HasFeature(FeatKVM) {
				ui.Column().Style(
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Radius(4),
					s.Background(s.Transparent),
					s.BorderWidth(1),
					s.BorderColor(s.Transparent),
				).Children(func() {
					ui.Row().Style(
						s.Width(s.Fill),
						s.MinWidth(0),
						s.Height(26),
						s.Padding(0, 6, 0, 5),
						s.Gap(5),
						s.Align(s.Center),
						s.Justify(s.SpaceBetween),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Radius(3),
					).Children(func() {
						ui.ButtonBase().
							Label(func() string { return app.T("kvm.toolkit_title") }).
							OnClick(func() { app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "") }).
							Style(
								s.Grow(1),
								s.Basis(0),
								s.MinWidth(0),
								s.Height(24),
								s.Gap(5),
								s.Align(s.Center),
								s.Justify(s.Start),
								s.Radius(3),
								s.Padding(0, 1),
								s.Background(s.Transparent),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Box().Style(s.Width(9.5), s.Height(9.5), s.Shrink(0))
								ui.Icon(IconServer).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Text(func() string { return app.T("kvm.toolkit_title") }).
									Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							})
						SecondaryButtonSM(app.T("topo.open_main_btn"), func() {
							app.OpenKVMWorkbenchTab("", app.ResolveOpsTargetTabPeek(), "")
						})
					})
				})
				}

				// 9A-3. Unified Proxmox VE Cluster Studio Launcher (matches KVM & Network Topology row)
				if app.HasFeature(FeatPVE) {
				ui.Column().Style(
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Radius(4),
					s.Background(s.Transparent),
					s.BorderWidth(1),
					s.BorderColor(s.Transparent),
				).Children(func() {
					ui.Row().Style(
						s.Width(s.Fill),
						s.MinWidth(0),
						s.Height(26),
						s.Padding(0, 6, 0, 5),
						s.Gap(5),
						s.Align(s.Center),
						s.Justify(s.SpaceBetween),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Radius(3),
					).Children(func() {
						ui.ButtonBase().
							Label(func() string { return app.T("pve.toolkit_title") }).
							OnClick(func() { app.OpenPVEWorkbenchTab("", app.ResolveOpsTargetTabPeek()) }).
							Style(
								s.Grow(1),
								s.Basis(0),
								s.MinWidth(0),
								s.Height(24),
								s.Gap(5),
								s.Align(s.Center),
								s.Justify(s.Start),
								s.Radius(3),
								s.Padding(0, 1),
								s.Background(s.Transparent),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Box().Style(s.Width(9.5), s.Height(9.5), s.Shrink(0))
								ui.Icon(IconServer).Style(s.Width(12), s.Height(12), s.TextColor(s.Hex("#f97316")), s.Shrink(0))
								ui.Text(func() string { return app.T("pve.toolkit_title") }).
									Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							})
						SecondaryButtonSM(app.T("topo.open_main_btn"), func() {
							app.OpenPVEWorkbenchTab("", app.ResolveOpsTargetTabPeek())
						})
					})
				})
				}

				// 9B. Crypto Workbench Studio & KeePass Keyring Quick Launcher (collapsed by default)
				if app.HasFeature(FeatCryptoLab) || app.HasFeature(FeatKeePass) {
				RenderToolkitCollapsibleSection(
					app,
					"crypto_kr",
					IconKey,
					func() string { return app.T("toolkit.sec_crypto_kr") },
					nil,
					func() {
						SecondaryButtonSM(app.T("kr.manage_short"), func() {
							app.OpenKeyringStudio("vaults")
						})
					},
					nil,
					func() {
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string { return app.T("toolkit.crypto_kr_desc") }).
								Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
								if app.HasFeature(FeatCryptoLab) {
									SecondaryButtonSM(func() string { return app.T("menu.cryptolab_studio") }, func() { app.OpenCryptoLabStudio("") })
								}
								if app.HasFeature(FeatKeePass) {
									SecondaryButtonSM(func() string { return app.T("menu.keyring_studio") }, func() { app.OpenKeyringStudio("vaults") })
								}
							})
						})
					},
				)
				}

				// 10. Experimental Embedded TFTP & VNC Local Daemons
				ui.Show(func() bool {
					return app.ExperimentalEnabled() && (app.HasFeature(FeatTunnels) || app.HasFeature(FeatRemote))
				}, func() {
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						RenderToolkitCollapsibleSection(
							app,
							"tftp",
							IconUpload,
							func() string { return app.T("tunnels.tftp_title") },
							func() bool { return app.TFTPRunning.Get() },
							func() {
								running := app.TFTPRunning.Get()
								lbl := app.T("tunnels.start")
								if running {
									lbl = app.T("tunnels.stop")
								}
								RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
									if !next {
										if app.TFTPServer.IsRunning() {
											app.TFTPServer.Stop()
										}
										app.TFTPRunning.Set(false)
										return
									}
									if err := app.TFTPServer.Start(
										strings.TrimSpace(app.TFTPBindAddr.Peek()),
										app.localFilerDir,
										app.TFTPAllowWrite.Peek(),
									); err != nil {
										app.StatusBanner.Set("TFTP error: " + err.Error())
										app.PromptPrivilegeElevationIfDenied(err, "TFTP Server", "cap_net_bind_service+ep", nil)
										return
									}
									app.TFTPRunning.Set(true)
								})
							},
							nil,
							func() {
								tftpCtx := ui.Current()
								var cancelTFTPBindDebounce func()
								ui.OnCleanup(func() {
									if cancelTFTPBindDebounce != nil {
										cancelTFTPBindDebounce()
									}
								})
								ui.TextInput(app.TFTPBindAddr).
									Placeholder("127.0.0.1:6969 or 0.0.0.0:69").
									OnChange(func() {
										if cancelTFTPBindDebounce != nil {
											cancelTFTPBindDebounce()
											cancelTFTPBindDebounce = nil
										}
										if app.TFTPRunning.Peek() && isValidDebouncedBindAddr(app.TFTPBindAddr.Peek()) {
											cancelTFTPBindDebounce = tftpCtx.After(550*time.Millisecond, func() {
												cancelTFTPBindDebounce = nil
												if app.TFTPRunning.Peek() && app.TFTPServer != nil && app.TFTPServer.IsRunning() {
													if err := app.TFTPServer.Rebind(strings.TrimSpace(app.TFTPBindAddr.Peek())); err != nil {
														app.StatusBanner.Set("TFTP error: " + err.Error())
													}
												}
											})
										}
									}).
									OnSubmit(func() {
										if cancelTFTPBindDebounce != nil {
											cancelTFTPBindDebounce()
											cancelTFTPBindDebounce = nil
										}
										if app.TFTPRunning.Peek() && app.TFTPServer != nil && app.TFTPServer.IsRunning() {
											if err := app.TFTPServer.Rebind(strings.TrimSpace(app.TFTPBindAddr.Peek())); err != nil {
												app.StatusBanner.Set("TFTP error: " + err.Error())
											}
										}
									}).
									Style(s.Font("monospace"), s.Width(s.Fill))
								ui.Dynamic(func() {
									ui.Checkbox(app.TFTPAllowWrite, app.T("tunnels.tftp_wrq")).
										OnChange(func() {
											if app.TFTPServer != nil {
												app.TFTPServer.SetAllowWrite(app.TFTPAllowWrite.Peek())
											}
										})
								})
								ui.Dynamic(func() {
									logs := app.TFTPLogs.Get()
									if len(logs) == 0 {
										return
									}
									start := max(0, len(logs)-4)
									for _, ln := range logs[start:] {
										ui.Text(ln).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									}
								})
							},
						)

						RenderEmbeddedVNCServiceCard(app)
					})
				})
			})
		})
	})
}

func renderSSHGUIForwardSummaryCard(app *AppState, gst protocol.GUIForwardSnapshot) {
	var protoParts []string
	if gst.X11Enabled {
		protoParts = append(protoParts, "X11")
	}
	if gst.WaylandEnabled {
		protoParts = append(protoParts, "Wayland")
	}
	badge := strings.Join(protoParts, " + ")
	if badge == "" {
		badge = strings.ToUpper(string(gst.Mode))
	}

	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(6, 8),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(2),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
			ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
				ui.Icon(IconDisplay).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Success))
				ui.Text(app.T("gui.title") + ": " + badge).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Success))
			})
			ui.Text(fmt.Sprintf("%d wins · %s", gst.TotalWindows, formatByteCount(gst.BytesForwarded))).
				Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
		})
		if gst.X11Enabled && gst.X11LocalTarget != "" {
			ui.Text("X11 → " + gst.X11LocalTarget).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}
		if gst.WaylandEnabled && gst.WaylandRemoteSocket != "" {
			ui.Text("Wayland → " + gst.WaylandRemoteSocket).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}
	})
}

// renderPeersPanelBody renders connected multi-client TCP/UDP/Unix server peers (strictly capability-gated).
func renderPeersPanelBody(app *AppState) {
	ui.Dynamic(func() {
		tab := app.ActiveTab()
		if tab == nil || tab.Kind != TabKindSession {
			ui.Column().Style(s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(16)).Children(func() {
				ui.Text(func() string { return app.T("outline.no_session") }).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			})
			return
		}

		if !tab.Capabilities().AllowPeers {
			ui.Column().Style(s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Padding(18)).Children(func() {
				ui.Text(func() string { return app.T("peers.unsupported") }).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
			})
			return
		}

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				peers := tab.PeersList.Get()
				if len(peers) == 0 {
					ui.Column().Style(s.Padding(20), s.Align(s.Center)).Children(func() {
						ui.Text(func() string { return app.T("peers.empty") }).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.Column().Style(s.Padding(6, 10, 6, 6), s.Gap(5), s.Width(s.Fill)).Children(func() {
					for _, p := range peers {
						peer := p
						ui.Column().
							OnClick(func() {
								tab.SelectedPeer.Set(peer.ID)
							}).
							Style(
								s.Width(s.Fill),
								s.Padding(6, 8),
								s.Radius(4),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Gap(2),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									ui.Text(peer.ID).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
									GhostIconButton(IconClose, "Disconnect peer "+peer.ID, false, func() {
										if srv, ok := tab.ProtoSess.(protocol.ServerSession); ok {
											_ = srv.DisconnectPeer(peer.ID)
										}
									})
								})
								ui.Text(peer.RemoteAddr).Style(s.Font("monospace"), s.FontSize(11))
								ui.Text(fmt.Sprintf("RX %s · TX %s", formatByteCount(peer.RXBytes), formatByteCount(peer.TXBytes))).
									Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							})
					}
				})
			})
		})
	})
}
