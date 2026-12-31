/**
 * @file filer_view.go
 * @brief Unified Local, MyDesk VFS, SFTP, S3, FTP, TFTP, WebDAV, RDP, and Serial MYTP-1 graphical file manager
 *        featuring true multi-selection of files and folders (`SelectMany` + per-row checkboxes + drag-select),
 *        batch file+folder upload/download, Cross-FS Copy/Cut/Paste/Duplicate, safe delete confirmation guard,
 *        New Empty File creation, pure-Go cross-platform `.zip` pack/extract, SHA-256/recursive-size Properties,
 *        Back/Forward directory history, and bottom folder/selection summary status bar.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

// IsHiddenFilerEntry reports whether a directory entry name is a dotfile / hidden file (excluding "..").
func IsHiddenFilerEntry(name string) bool {
	return name != "" && name != ".." && name != "." && strings.HasPrefix(name, ".")
}

// filerToolbarIconBtn renders a compact 22x22 strictly non-shrinking toolbar button so all Filer control icons
// stay locked onto a single aligned horizontal axis even inside narrow sidebars.
func filerToolbarIconBtn(icon *ui.SVG, labelAndTip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	bg := s.Transparent
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
	}
	btn := ui.ButtonBase().
		Label(labelAndTip).
		Tooltip(labelAndTip).
		Style(
			s.Width(22),
			s.Height(22),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Icon(icon).Style(s.Width(13), s.Height(13))
	})
}

func filerNavMiniBtn(icon *ui.SVG, tip string, enabled bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	cursor := s.CursorPointer
	if !enabled {
		fg = s.Palette.BorderStrong
		cursor = s.CursorDefault
	}
	btn := ui.ButtonBase().
		Label(tip).
		Tooltip(tip).
		Style(
			s.Width(19),
			s.Height(20),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(3),
			s.TextColor(fg),
			s.Cursor(cursor),
			s.Shrink(0),
		)
	if enabled && onClick != nil {
		btn = btn.Style(s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text))).OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Icon(icon).Style(s.Width(11.5), s.Height(11.5))
	})
}

// filerBookmarkChip renders a compact single-line bookmark chip inside the dedicated Filer Bookmarks Strip.
func filerBookmarkChip(label string, tip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	bg := s.Transparent
	border := s.Transparent
	weight := s.Regular
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
		border = s.Palette.BorderStrong
		weight = s.Semibold
	}
	return ui.ButtonBase().
		Label(label).
		Tooltip(tip).
		OnClick(onClick).
		Style(
			s.Height(20),
			s.Padding(0, 6),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Text(label).Style(
				s.FontSize(10.5),
				s.FontWeight(weight),
				s.TextColor(fg),
				s.SingleLine(true),
			)
		})
}

func cleanComparableDir(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if trimmed == "/" {
		return "/"
	}
	return strings.TrimRight(filepath.ToSlash(trimmed), "/")
}

// RenderFilerPane builds myterm's unified Local + Remote VFS file manager with multi-selection and Pro operations.
func RenderFilerPane(app *AppState) {
	if app.SelectedFiles == nil {
		app.SelectedFiles = ui.NewSet[string]()
	}
	if app.FilerPro == nil {
		app.FilerPro = NewFilerProState()
	}

	showMkdir := ui.NewSignal(false)
	filerBookmarksCollapsed := ui.NewSignal(false)
	connectingRDP := ui.NewSignal(false)
	pathDraft := ui.NewSignal(app.FilerDir.Peek())

	// Keep editable path bar synchronized whenever Filer navigates to a new folder
	ui.Effect(func() {
		cur := app.FilerDir.Get()
		if pathDraft.Peek() != cur {
			pathDraft.Set(cur)
		}
	})

	// Keep single-item `app.SelectedFile` synchronized with multi-select `app.SelectedFiles`
	var prevMultiCount int
	ui.Effect(func() {
		keys := app.SelectedFiles.Keys()
		if len(keys) == 0 {
			if prevMultiCount > 0 && app.SelectedFile.Peek() != "" {
				app.SelectedFile.Set("")
			}
			prevMultiCount = 0
			return
		}
		prevMultiCount = len(keys)
		// Never keep ".." inside multi-selection if other real items exist
		var realKeys []string
		for _, k := range keys {
			if !strings.HasSuffix(k, "/..") && filepath.Base(k) != ".." {
				realKeys = append(realKeys, k)
			}
		}
		cur := app.SelectedFile.Peek()
		if cur != "" && app.SelectedFiles.PeekHas(cur) {
			return
		}
		if len(realKeys) > 0 {
			SortedStringsInPlace(realKeys)
			app.SelectedFile.Set(realKeys[0])
		} else {
			app.SelectedFile.Set(keys[0])
		}
	})

	ui.Column().
		OnFileDrop(func(files []string) {
			go func() {
				if _, err := app.BatchUploadLocalPaths(files); err != nil {
					app.PostUI(func() { app.StatusBanner.Set("Drop upload error: " + err.Error()) })
				}
			}()
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Background(s.Palette.Surface),
			s.MinWidth(0),
		).Children(func() {

		// =========================================================================
		// Row 1: Source Indicator/Switcher + Unified Non-Wrapping Control Toolbar
		// =========================================================================
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = app.ActiveTabID.Get()
			_ = app.FilerModeLabel.Get()
			loading := app.FilerLoading != nil && app.FilerLoading.Get()
			isRemote := app.IsRemoteFiler()

			sourceShort := app.T("filer.local_short")
			sourceTip := app.T("filer.target_local")
			dotHex := "#8b5cf6"
			var rdpCap remotedesk.RemoteFilesystemCapable

			if isRemote {
				dotHex = "#22c55e"
				if rfc, ok := app.activeVFS.(remotedesk.RemoteFilesystemCapable); ok {
					rdpCap = rfc
					sourceShort = "RDP"
					sourceTip = rfc.RemoteFilesystemLabel()
					if !rfc.HasLiveRemoteFilesystem() {
						dotHex = "#f59e0b"
					}
				} else if app.activeVFS != nil {
					sourceShort = strings.ToUpper(app.activeVFS.Protocol())
					if tab := app.ResolveOpsTargetTab(); tab != nil {
						sourceTip = sourceShort + " · " + tab.Title.Get()
					} else {
						sourceTip = app.T("filer.target_remote")
					}
				}
			}
			if loading {
				sourceShort += " ⟳"
			}

			narrowFiler := app.EffectivePanelSidebarWidth(PanelFiler) < 252

			ui.Column().Style(
				s.Width(s.Fill),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.MinWidth(0),
			).Children(func() {
				ui.Row().Style(
					s.Width(s.Fill),
					s.MinHeight(28),
					s.Padding(2, 6),
					s.Gap(4),
					s.Wrap(true),
					s.Justify(s.SpaceBetween),
					s.Align(s.Center),
					s.MinWidth(0),
				).Children(func() {
					hasAltRemote := !isRemote && app.ActiveTabRemoteVFS() != nil
					if isRemote || hasAltRemote {
						switchTip := sourceTip
						if isRemote {
							switchTip = app.TP("filer.switch_local")
						} else {
							switchTip = app.TP("filer.switch_remote")
						}
						ui.ButtonBase().
							Label(sourceShort).
							Tooltip(switchTip).
							OnClick(func() {
								if app.IsRemoteFiler() {
									app.BindFilerToLocal("")
								} else {
									app.BindActiveTabVFS()
								}
							}).
							Style(
								s.Height(20),
								s.Padding(0, 6),
								s.Gap(4),
								s.Align(s.Center),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong)),
								s.Cursor(s.CursorPointer),
								s.MinWidth(0),
							).
							Children(func() {
								ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex(dotHex)), s.Shrink(0))
								ui.Text(sourceShort).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true), s.MinWidth(0))
								ui.Icon(IconRelay).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
							})
					} else {
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Padding(0, 2), s.MinWidth(0)).Children(func() {
							ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex(dotHex)), s.Shrink(0))
							ui.Text(sourceShort).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Semibold),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
								s.MinWidth(0),
							)
						})
					}

					// Right: Responsive Action Cluster — preserves exact single-line 9-icon alignment at >= 252px!
					ui.Row().Style(s.Gap(1), s.Wrap(true), s.Align(s.Center), s.MinWidth(0)).Children(func() {
						filerToolbarIconBtn(IconUpload, app.TP("filer.upload"), false, func() { triggerFilerUpload(app) }).
							ContextMenu(func(m *ui.Menu) {
								m.Item(app.TP("filer.upload_multi")).OnClick(func() { triggerFilerMultiUploadPicker(app) })
								m.Item(app.TP("filer.upload")).OnClick(func() { triggerFilerUpload(app) })
								m.Item(app.TP("filer.upload_dir")).OnClick(func() { triggerFilerUploadDir(app) })
								m.Item(app.TP("filer.upload_extract_zip")).OnClick(func() { triggerFilerUploadExtractZip(app) })
								m.Separator()
								m.Item(app.TP("rsync.menu")).OnClick(func() { app.OpenRsyncModal(app.ResolveOpsTargetTabPeek()) })
							})
						if isRemote && !narrowFiler {
							filerToolbarIconBtn(IconFolder, app.TP("filer.upload_dir"), false, func() { triggerFilerUploadDir(app) })
						}
						filerToolbarIconBtn(IconDownload, app.TP("filer.download"), false, func() { triggerFilerDownload(app) }).
							ContextMenu(func(m *ui.Menu) {
								m.Item(app.TP("filer.download")).OnClick(func() { triggerFilerDownload(app) })
								m.Item(app.TP("filer.pack_zip")).OnClick(func() { triggerFilerPackZip(app) })
							})
						if !narrowFiler {
							ui.Dynamic(func() {
								hasQ := app.ActiveTransferCount() > 0 || (app.XferUI != nil && len(app.XferUI.Watches.Get()) > 0)
								filerToolbarIconBtn(IconHistory, app.TP("filer.open_queue"), hasQ, func() {
									app.OpenTransferQueueDialog("tasks")
								})
							})
						}
						ui.Dynamic(func() {
							mkOn := showMkdir.Get()
							filerToolbarIconBtn(IconNewFolder, app.TP("filer.new_folder"), mkOn, func() {
								app.FilerPro.CreateKind.Set("folder")
								showMkdir.Update(func(v bool) bool { return !v })
							}).ContextMenu(func(m *ui.Menu) {
								m.Item(app.TP("filer.new_folder")).OnClick(func() {
									app.FilerPro.CreateKind.Set("folder")
									showMkdir.Set(true)
								})
								m.Item(app.TP("filer.new_file")).OnClick(func() {
									app.FilerPro.CreateKind.Set("file")
									showMkdir.Set(true)
								})
							})
						})
						filerToolbarIconBtn(IconTrash, app.TP("filer.delete"), false, func() { triggerFilerDelete(app) })

						if !narrowFiler {
							ui.Box().Style(s.Width(1), s.Height(13), s.Margin(0, 2), s.Background(s.Palette.Border), s.Shrink(0))
							filerToolbarIconBtn(IconSearch, app.TP("fileradv.search_files"), false, func() {
								app.OpenFilerSearchModal()
							})
							filerToolbarIconBtn(IconTerminal, app.TP("filer.cd_terminal"), false, func() {
								app.JumpActiveTerminalToFilerDir(app.FilerDir.Peek())
							})
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								follow := app.IsFilerFollowTerminalEnabled()
								tip := app.T("filer.follow_term_off")
								if follow {
									tip = app.T("filer.follow_term_on")
								}
								filerToolbarIconBtn(IconLink, tip, follow, func() {
									app.ToggleFilerFollowTerminal()
								})
							})
							if !isRemote {
								ui.Dynamic(func() {
									sharingCur := app.HTTPFileShareUI != nil &&
										app.HTTPFileShareUI.Running.Get() &&
										cleanComparableDir(app.HTTPFileShareUI.RootDir.Get()) == cleanComparableDir(app.FilerDir.Get())
									filerToolbarIconBtn(IconShare, app.TP("filer.http_share_dir"), sharingCur, func() {
										app.ShareLocalDirViaHTTP(app.FilerDir.Peek())
									})
								})
							}
						}

						ui.Dynamic(func() {
							_ = app.Locale.Get()
							showHidden := app.FilerShowHidden.Get()
							ic := IconEyeOff
							tip := app.T("filer.show_hidden")
							if showHidden {
								ic = IconEye
								tip = app.T("filer.hide_hidden")
							}
							filerToolbarIconBtn(ic, tip, showHidden, func() {
								app.ToggleFilerHiddenFiles()
							})
						})

						if true {
							ui.ButtonBase().
								Label(app.TP("filer.more_tools")).
								Tooltip(app.TP("filer.more_tools")).
								PopoverMenuButton(func(m *ui.Menu) {
									m.Item(app.TP("filer.toggle_bookmarks")).Checked(!filerBookmarksCollapsed.Peek()).OnClick(func() {
										filerBookmarksCollapsed.Update(func(v bool) bool { return !v })
									})
									m.Separator()
									m.Item(app.TP("filer.upload_multi")).OnClick(func() { triggerFilerMultiUploadPicker(app) })
									if isRemote {
										m.Item(app.TP("filer.upload_dir")).OnClick(func() { triggerFilerUploadDir(app) })
									}
									m.Item(app.TP("filer.new_file")).OnClick(func() {
										app.FilerPro.CreateKind.Set("file")
										showMkdir.Set(true)
									})
									m.Item(app.TP("filer.pack_zip")).OnClick(func() { triggerFilerPackZip(app) })
									m.Item(app.TP("filer.upload_extract_zip")).OnClick(func() { triggerFilerUploadExtractZip(app) })
									if len(app.FilerPro.Clipboard.Peek().Entries) > 0 {
										m.Item(app.TP("filer.paste_here")).OnClick(func() { triggerFilerPaste(app) })
									}
									m.Separator()
									m.Item(app.TP("filer.open_queue")).OnClick(func() { app.OpenTransferQueueDialog("tasks") })
									m.Item(app.TP("fileradv.search_files")).OnClick(func() { app.OpenFilerSearchModal() })
									m.Separator()
									m.Item(app.TP("filer.cd_terminal")).OnClick(func() { app.JumpActiveTerminalToFilerDir(app.FilerDir.Peek()) })
									m.Item(app.TP("filer.follow_term_on")).Checked(app.IsFilerFollowTerminalEnabled()).OnClick(func() {
										app.ToggleFilerFollowTerminal()
									})
									if !isRemote {
										m.Separator()
										m.Item(app.TP("filer.http_share_dir")).OnClick(func() { app.ShareLocalDirViaHTTP(app.FilerDir.Peek()) })
									}
								}).
								Style(
									s.Width(21),
									s.Height(21),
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
						}
					})
				})

				// Optional RDP Remote Disk Mount Banner
				if rdpCap != nil && !rdpCap.HasLiveRemoteFilesystem() {
					ui.Row().Style(s.Padding(2, 6, 5, 6), s.Width(s.Fill)).Children(func() {
						busy := connectingRDP.Get()
						btnLbl := app.T("filer.mount_rdp_disks")
						if busy {
							btnLbl = app.T("filer.mounting_rdp")
						}
						GhostPillButton(btnLbl, `Connect Remote Windows C:\ / D:\`, !busy, func() {
							if connectingRDP.Peek() {
								return
							}
							connectingRDP.Set(true)
							go func(targetRFC remotedesk.RemoteFilesystemCapable) {
								ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
								homeDir, err := targetRFC.ConnectRemoteFilesystem(ctx)
								cancel()
								app.PostUI(func() {
									connectingRDP.Set(false)
									if err != nil {
										app.StatusBanner.Set(fmt.Sprintf(app.TP("filer.rdp_disk_err_fmt"), err.Error()))
										return
									}
									app.BindFilerToVFS(targetRFC, homeDir)
									app.StatusBanner.Set(fmt.Sprintf(app.TP("filer.rdp_disk_ok_fmt"), homeDir))
								})
							}(rdpCap)
						})
					})
				}
			})
		})

		// =========================================================================
		// Row 2: Collapsible Directory Bookmarks Strip (1-Click Toggle via '...' Menu)
		// =========================================================================
		ui.Dynamic(func() {
			if filerBookmarksCollapsed.Get() {
				return
			}
			_ = app.Locale.Get()
			curDir := cleanComparableDir(app.FilerDir.Get())
			isRemote := app.IsRemoteFiler()

			homeDir, _ := os.UserHomeDir()
			cleanHome := cleanComparableDir(homeDir)
			cleanDesk := ""
			cleanDown := ""
			if cleanHome != "" {
				cleanDesk = cleanHome + "/Desktop"
				cleanDown = cleanHome + "/Downloads"
			}

			remoteHome := ""
			if app.FilerRemoteHome != nil {
				remoteHome = cleanComparableDir(app.FilerRemoteHome.Get())
			}
			isHomeActive := (!isRemote && cleanHome != "" && curDir == cleanHome) || (isRemote && remoteHome != "" && curDir == remoteHome)
			isDeskActive := (!isRemote && cleanDesk != "" && curDir == cleanDesk) || (isRemote && strings.HasSuffix(curDir, "/Desktop"))
			isDownActive := (!isRemote && cleanDown != "" && curDir == cleanDown) || (isRemote && strings.HasSuffix(curDir, "/Downloads"))
			isRootActive := curDir == "/" && (!isRemote || remoteHome != "/")
			isPinned := app.IsFilerBookmark(app.FilerDir.Get())

			jumpSubfolderOfHome := func(sub string) {
				if app.IsRemoteFiler() {
					vfs := app.activeVFS
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						pwd, err := vfs.Pwd(ctx)
						cancel()
						if err != nil {
							app.PostUI(func() { app.RefreshFiler("") })
							return
						}
						base := strings.ReplaceAll(strings.TrimSpace(pwd), `\`, "/")
						if base == "" {
							base = "/"
						}
						target := path.Join(base, sub)
						if sub == "Desktop" {
							stCtx, stCancel := context.WithTimeout(context.Background(), 3*time.Second)
							_, sErr := vfs.Stat(stCtx, target)
							stCancel()
							if sErr != nil {
								odCand := path.Join(base, "OneDrive", "Desktop")
								odCtx, odCancel := context.WithTimeout(context.Background(), 3*time.Second)
								if fi, odErr := vfs.Stat(odCtx, odCand); odErr == nil && fi.IsDir {
									target = odCand
								}
								odCancel()
							}
						}
						app.PostUI(func() { app.RefreshFiler(target) })
					}()
				} else if homeDir != "" {
					app.RefreshFiler(filepath.Join(homeDir, sub))
				}
			}

			narrowBm := app.EffectivePanelSidebarWidth(PanelFiler) < 236
			ui.Row().Style(
				s.Width(s.Fill),
				s.MinHeight(26),
				s.Padding(3, 6),
				s.Gap(3),
				s.Wrap(true),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
				s.MinWidth(0),
			).Children(func() {
				filerBookmarkChip(app.T("filer.home"), app.TP("filer.home"), isHomeActive, func() {
					if app.IsRemoteFiler() {
						app.RefreshFiler("")
					} else if homeDir != "" {
						app.RefreshFiler(homeDir)
					}
				})
				filerBookmarkChip(app.T("filer.desktop"), app.TP("filer.desktop"), isDeskActive, func() {
					jumpSubfolderOfHome("Desktop")
				})
				filerBookmarkChip(app.T("filer.downloads"), app.TP("filer.downloads"), isDownActive, func() {
					jumpSubfolderOfHome("Downloads")
				})
				filerBookmarkChip(app.T("filer.root_short"), "/", isRootActive, func() {
					app.RefreshFiler("/")
				})

				if !narrowBm {
					ui.Spacer()
				}

				starColor := s.Palette.TextMuted
				starBg := s.Transparent
				if isPinned {
					starColor = s.Palette.Accent
					starBg = s.Palette.SurfaceHover
				}
				ui.ButtonBase().
					Label(app.TP("filer.bookmark_menu")).
					Tooltip(app.TP("filer.bookmark_menu")).
					PopoverMenuButton(func(m *ui.Menu) {
						nowDir := strings.TrimSpace(app.FilerDir.Peek())
						if nowDir != "" {
							if app.IsFilerBookmark(nowDir) {
								m.Item(app.TP("filer.unpin_cur_dir")).Checked(true).OnClick(func() {
									app.ToggleFilerBookmark(nowDir)
								})
							} else {
								m.Item(app.TP("filer.pin_cur_dir")).Subtitle(nowDir).OnClick(func() {
									app.ToggleFilerBookmark(nowDir)
								})
							}
							m.Separator()
						}

						saved := app.FilerBookmarksPeek()
						if len(saved) == 0 {
							m.Item(app.TP("filer.no_saved_dirs")).Disabled(true)
						} else {
							for _, item := range saved {
								bmPath := item
								base := path.Base(filepath.ToSlash(bmPath))
								if base == "" || base == "." {
									base = bmPath
								}
								m.Item(base).
									Subtitle(bmPath).
									Checked(cleanComparableDir(bmPath) == cleanComparableDir(nowDir)).
									OnClick(func() {
										app.RefreshFiler(bmPath)
									})
							}
							m.Separator()
							m.Submenu(app.TP("filer.remove_saved_dir"), func(sub *ui.Menu) {
								for _, item := range saved {
									bmPath := item
									sub.Item(bmPath).Danger().OnClick(func() {
										app.RemoveFilerBookmark(bmPath)
									})
								}
							})
						}
					}).
					Style(
						s.Height(20),
						s.Padding(0, 5),
						s.Gap(2),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.Background(starBg),
						s.TextColor(starColor),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Icon(IconStar).Style(s.Width(11.5), s.Height(11.5))
						ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5))
					})
			})
		})

		// =========================================================================
		// Row 3: Back/Forward History + Parent + Interactive Clickable Breadcrumb Path Bar
		// =========================================================================
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			editMode := app.FilerEditPathMode != nil && app.FilerEditPathMode.Get()
			curDir := app.FilerDir.Get()
			isRemote := app.IsRemoteFiler()
			canBack := app.FilerPro != nil && app.FilerPro.CanBack.Get()
			canFwd := app.FilerPro != nil && app.FilerPro.CanForward.Get()

			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(4, 6, 2, 6),
				s.Gap(2),
				s.Align(s.Center),
				s.MinWidth(0),
			).Children(func() {
				filerNavMiniBtn(IconArrowLeft, app.T("filer.nav_back"), canBack, func() {
					app.FilerGoBack()
				})
				filerNavMiniBtn(IconArrowRight, app.T("filer.nav_forward"), canFwd, func() {
					app.FilerGoForward()
				})
				filerToolbarIconBtn(IconArrowUp, "Parent Directory (..)", false, func() {
					cur := app.FilerDir.Peek()
					if app.IsRemoteFiler() {
						trimmed := strings.TrimRight(strings.ReplaceAll(cur, `\`, "/"), "/")
						parent := "/"
						if trimmed != "" && cur != "/" {
							p := path.Dir(trimmed)
							if p != "" && p != "." && p != trimmed {
								parent = p
							}
						}
						app.RefreshFiler(parent)
					} else {
						app.RefreshFiler(filepath.Dir(cur))
					}
				})

				if editMode {
					ui.TextInput(pathDraft).
						Placeholder(app.TP("filer.path_placeholder")).
						OnSubmit(func() {
							target := strings.TrimSpace(pathDraft.Peek())
							if target != "" {
								app.RefreshFiler(target)
							}
							if app.FilerEditPathMode != nil {
								app.FilerEditPathMode.Set(false)
							}
						}).
						Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.MinWidth(0))
				} else {
					segs := SplitBreadcrumbSegments(curDir, isRemote)
					ui.Row().Style(
						s.Grow(1),
						s.MinWidth(0),
						s.Height(22),
						s.Padding(0, 4),
						s.Gap(1),
						s.Align(s.Center),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						for idx, segItem := range segs {
							seg := segItem
							isLast := idx == len(segs)-1
							if idx > 0 {
								ui.Text("›").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							}
							fg := s.Palette.TextMuted
							wt := s.Regular
							if isLast {
								fg = s.Palette.Text
								wt = s.Semibold
							}
							ui.ButtonBase().
								Label(seg.Label).
								Tooltip(seg.FullPath).
								OnClick(func() { app.RefreshFiler(seg.FullPath) }).
								Style(
									s.Height(18),
									s.Padding(0, 3),
									s.Radius(3),
									s.Align(s.Center),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
									s.MinWidth(0),
								).
								Children(func() {
									ui.Text(seg.Label).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(wt), s.TextColor(fg), s.SingleLine(true))
								})
						}
					})
				}

				filerToolbarIconBtn(IconEdit, app.TP("filer.edit_path_toggle"), editMode, func() {
					if app.FilerEditPathMode != nil {
						app.FilerEditPathMode.Update(func(v bool) bool { return !v })
					}
				})
				filerToolbarIconBtn(IconRefresh, app.TP("filer.refresh"), false, func() {
					app.RefreshFiler(app.FilerDir.Peek())
				})
			})
		})

		// =========================================================================
		// Row 4: Full-Width Instant Filename Filter Bar (Search + Filter + Clear)
		// =========================================================================
		ui.Row().Style(
			s.Width(s.Fill),
			s.Padding(2, 6, 4, 6),
			s.Gap(4),
			s.Align(s.Center),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.MinWidth(0),
		).Children(func() {
			ui.Icon(IconSearch).Style(s.Width(11.5), s.Height(11.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
			ui.Dynamic(func() {
				ui.TextInput(app.FilerFilter).
					Placeholder(app.T("filer.filter")).
					Style(s.Grow(1), s.MinWidth(0))
			})
			ui.Show(func() bool { return strings.TrimSpace(app.FilerFilter.Get()) != "" }, func() {
				filerToolbarIconBtn(IconClose, app.TP("filer.clear_filter"), false, func() {
					app.FilerFilter.Set("")
				})
			})
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				sBy := "name"
				sDesc := false
				if app.FilerSortBy != nil {
					sBy = app.FilerSortBy.Get()
				}
				if app.FilerSortDesc != nil {
					sDesc = app.FilerSortDesc.Get()
				}
				arrow := "↑"
				if sDesc {
					arrow = "↓"
				}
				sLbl := app.T("filer.sort_name")
				switch sBy {
				case "size":
					sLbl = app.T("filer.sort_size")
				case "time":
					sLbl = app.T("filer.sort_time")
				}
				ui.ButtonBase().
					Label("Filer Sort Mode").
					PopoverMenuButton(func(m *ui.Menu) {
						m.Item(app.TP("filer.sort_name")).Checked(sBy == "name").OnClick(func() { app.CycleFilerSort("name") })
						m.Item(app.TP("filer.sort_size")).Checked(sBy == "size").OnClick(func() { app.CycleFilerSort("size") })
						m.Item(app.TP("filer.sort_time")).Checked(sBy == "time").OnClick(func() { app.CycleFilerSort("time") })
					}).
					Style(
						s.Height(20),
						s.Padding(0, 5),
						s.Align(s.Center),
						s.Radius(3),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Text(sLbl + arrow).Style(s.FontSize(10), s.SingleLine(true))
					})
			})
		})

		// =========================================================================
		// Inline New Folder / New Empty File Creation Drawer
		// =========================================================================
		ui.Show(showMkdir, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				kind := app.FilerPro.CreateKind.Get()
				isFile := kind == "file"

				createFolderFn := func() {
					name := strings.TrimSpace(app.FilerNewDir.Peek())
					if name == "" {
						return
					}
					triggerFilerMkdir(app, name)
					app.FilerNewDir.Set("")
					showMkdir.Set(false)
				}
				createFileFn := func(openEd bool) {
					name := strings.TrimSpace(app.FilerPro.NewFileName.Peek())
					if name == "" {
						return
					}
					app.FilerPro.NewFileName.Set("")
					showMkdir.Set(false)
					go func() {
						if err := app.CreateEmptyFilerFile(name, openEd); err != nil {
							app.PostUI(func() { app.StatusBanner.Set("Create file error: " + err.Error()) })
						}
					}()
				}

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(4, 6),
					s.Gap(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						GhostIconTextPillButton(IconNewFolder, app.T("filer.new_folder"), app.TP("filer.new_folder"), !isFile, func() {
							app.FilerPro.CreateKind.Set("folder")
						})
						GhostIconTextPillButton(IconFilePlus, app.T("filer.new_file"), app.TP("filer.new_file"), isFile, func() {
							app.FilerPro.CreateKind.Set("file")
						})
						ui.Spacer()
						filerToolbarIconBtn(IconClose, "Close", false, func() { showMkdir.Set(false) })
					})
					if !isFile {
						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(app.FilerNewDir).
								Placeholder(app.TP("filer.folder_name")).
								OnSubmit(createFolderFn).
								Style(s.Grow(1), s.MinWidth(0))
							GhostPillButton(app.TP("filer.create"), app.TP("filer.create"), true, createFolderFn)
						})
					} else {
						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(app.FilerPro.NewFileName).
								Placeholder(app.TP("filer.file_name_ph")).
								OnSubmit(func() { createFileFn(false) }).
								Style(s.Grow(1), s.MinWidth(0))
							GhostPillButton(app.TP("filer.create"), app.TP("filer.create"), true, func() { createFileFn(false) })
							GhostPillButton(app.TP("filer.create_and_edit"), app.TP("filer.create_and_edit"), false, func() { createFileFn(true) })
						})
					}
				})
			})
		})

		// =========================================================================
		// Safe Delete Confirmation Guard Bar (prevents 1-click accidental RemoveAll!)
		// =========================================================================
		ui.Show(func() bool { return len(app.FilerPro.PendingDelete.Get()) > 0 }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				pend := app.FilerPro.PendingDelete.Get()
				if len(pend) == 0 {
					return
				}
				names := make([]string, 0, min(3, len(pend)))
				for i := 0; i < len(pend) && i < 3; i++ {
					names = append(names, pend[i].Name)
				}
				summary := strings.Join(names, ", ")
				if len(pend) > 3 {
					summary += fmt.Sprintf(" +%d", len(pend)-3)
				}

				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(5, 8),
					s.Gap(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Hex("#ef4444")),
				).Children(func() {
					ui.Text(fmt.Sprintf(app.T("filer.confirm_del_fmt"), len(pend), summary)).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Hex("#ef4444")),
						s.Width(s.Fill),
					)
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.ButtonBase().
							Label(app.TP("filer.confirm_del_btn")).
							OnClick(func() { app.ExecuteConfirmedFilerDelete() }).
							Style(
								s.Height(21),
								s.Padding(0, 8),
								s.Align(s.Center),
								s.Radius(4),
								s.Background(s.Hex("#dc2626")),
								s.Hover(s.Background(s.Hex("#ef4444"))),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Text(app.T("filer.confirm_del_btn")).Style(s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex("#ffffff")))
							})
						GhostPillButton(app.T("filer.sel_clear"), app.TP("filer.sel_clear"), false, func() {
							app.CancelFilerDelete()
						})
					})
				})
			})
		})

		// =========================================================================
		// Cross-FS Clipboard Pending Paste Bar (`Local <-> Remote VFS`)
		// =========================================================================
		ui.Show(func() bool { return len(app.FilerPro.Clipboard.Get().Entries) > 0 }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				clip := app.FilerPro.Clipboard.Get()
				if len(clip.Entries) == 0 {
					return
				}
				lblFmt := app.T("filer.clipboard_copy_fmt")
				if clip.IsCut {
					lblFmt = app.T("filer.clipboard_cut_fmt")
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(3, 6),
					s.Gap(4),
					s.Wrap(true),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Accent),
				).Children(func() {
					ui.Text(fmt.Sprintf(lblFmt, len(clip.Entries))).Style(
						s.FontSize(10),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					ui.Row().Style(s.Gap(3), s.Align(s.Center)).Children(func() {
						GhostIconTextPillButton(IconClipboardPaste, app.T("filer.paste_here"), app.TP("filer.paste_here"), true, func() {
							triggerFilerPaste(app)
						})
						filerToolbarIconBtn(IconClose, "Clear Clipboard", false, func() {
							app.ClearFilerClipboard()
						})
					})
				})
			})
		})

		filerSortSig := ui.NewSignal(ui.SortOrder{Column: "name", Descending: false})

		filteredFiles := ui.NewMemoFunc(func() []FilerItem {
			all := app.FilerItems.Get()
			showHidden := app.FilerShowHidden.Get()
			q := strings.ToLower(strings.TrimSpace(app.FilerFilter.Get()))
			ord := filerSortSig.Get()
			out := make([]FilerItem, 0, len(all))
			for _, f := range all {
				if f.Name == ".." {
					out = append(out, f)
					continue
				}
				if !showHidden && IsHiddenFilerEntry(f.Name) {
					continue
				}
				if q == "" || ContainsFoldFast(f.Name, q) {
					out = append(out, f)
				}
			}
			return SortFilerItems(out, ord)
		}, nil)

		// =========================================================================
		// Multi-Selection Batch Action Strip (appears automatically when >= 2 items selected!)
		// =========================================================================
		ui.Show(func() bool {
			return app.SelectedFiles.Len() >= 2 || (app.SelectedFiles.Len() >= 1 && app.HiddenSelectedFilerCountReactive() > 0)
		}, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				nSel := app.SelectedFiles.Len()
				hiddenSel := app.HiddenSelectedFilerCountReactive()
				if nSel < 2 && hiddenSel == 0 {
					return
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(3, 6),
					s.Gap(3),
					s.Wrap(true),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Accent),
				).Children(func() {
					ui.Text(fmt.Sprintf(app.T("filer.sel_count_fmt"), nSel)).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
					)
					if hiddenSel > 0 {
						ui.Box().Style(
							s.Padding(1, 6), s.Radius(4),
							s.Background(s.Palette.Warning.Alpha(0.16)),
							s.BorderWidth(1), s.BorderColor(s.Palette.Warning.Alpha(0.55)),
						).Children(func() {
							ui.Text(fmt.Sprintf(app.T("filer.hidden_sel_fmt"), hiddenSel)).Style(
								s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Warning), s.SingleLine(true),
							)
						})
					}
					GhostIconTextPillButton(IconDownload, app.T("filer.batch_download"), app.TP("filer.batch_download"), true, func() {
						triggerFilerDownload(app)
					})
					GhostIconTextPillButton(IconArchiveZip, app.T("filer.pack_zip"), app.TP("filer.pack_zip"), false, func() {
						triggerFilerPackZip(app)
					})
					GhostIconTextPillButton(IconCopy, app.T("filer.copy_items"), app.TP("filer.copy_items"), false, func() {
						app.CopySelectedFilerItems(false)
					})
					GhostIconTextPillButton(IconScissors, app.T("filer.cut_items"), app.TP("filer.cut_items"), false, func() {
						app.CopySelectedFilerItems(true)
					})
					GhostPillButton(app.T("filer.sel_invert"), app.TP("filer.sel_invert"), false, func() {
						app.InvertFilerSelection(filteredFiles.Peek())
					})
					GhostPillButton(app.T("filer.sel_clear"), app.TP("filer.sel_clear"), false, func() {
						app.ClearFilerSelection()
					})
				})
			})
		})

		// Active Transfer Progress Banner
		ui.Show(func() bool { return app.FilerTransferText.Get() != "" }, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(4, 8),
				s.Gap(3),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.FilerTransferText).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					filerToolbarIconBtn(IconClose, "Dismiss", false, func() {
						app.FilerTransferText.Set("")
						app.FilerTransferPct.Set(0)
					})
				})
				ui.Box().Style(
					s.Width(s.Fill),
					s.Height(4),
					s.Radius(2),
					s.Background(s.Palette.Surface),
				).Children(func() {
					ui.Dynamic(func() {
						pct := max(0, min(100, app.FilerTransferPct.Get()))
						ui.Box().Style(
							s.Width(s.Percent(float32(pct))),
							s.Height(4),
							s.Radius(2),
							s.Background(s.Palette.Accent),
						)
					})
				})
			})
		})

		// Inline Diagnostic & Empty-Folder Status Strip
		ui.Show(func() bool { return app.FilerError != nil && app.FilerError.Get() != "" }, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(7, 8),
				s.Gap(5),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Warning),
			).Children(func() {
				ui.Text(func() string {
					if app.FilerError == nil {
						return ""
					}
					return app.FilerError.Get()
				}).Style(
					s.FontSize(10),
					s.TextColor(s.Palette.Warning),
					s.Width(s.Fill),
				)
				ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
					GhostPillButton(app.T("filer.retry_btn"), app.TP("filer.retry_btn"), true, func() {
						app.RefreshFiler(app.FilerDir.Peek())
					})
				})
			})
		})

		ui.Show(func() bool {
			if app.FilerLoading != nil && app.FilerLoading.Get() {
				return false
			}
			if app.FilerError != nil && app.FilerError.Get() != "" {
				return false
			}
			list := app.FilerItems.Get()
			return len(list) == 0 || (len(list) == 1 && list[0].Name == "..")
		}, func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(4, 8),
				s.Align(s.Center),
				s.Background(s.Palette.Background),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return app.T("filer.empty_dir_hint") }).Style(
					s.FontSize(10),
					s.TextColor(s.Palette.TextMuted),
				)
			})
		})

		// =========================================================================
		// Multi-Select File & Directory Table (`SelectMany` + Per-Row Checkboxes + DragSelect)
		// =========================================================================
		ui.Dynamic(func() {
			cols := []ui.TableColumn{
				{Title: app.T("filer.col_name"), ID: "name", MinWidth: 126, Sortable: true},
				{Title: app.T("filer.col_size"), ID: "size", Width: 66, Align: s.End, Sortable: true},
				{Title: app.T("filer.col_mtime"), ID: "mtime", Width: 104, Sortable: true},
			}

			ui.Table(filteredFiles, func(f FilerItem) string { return f.Path }, cols, func(f FilerItem, col int) {
				itemPath := f.Path
				itemName := f.Name
				switch col {
				case 0:
					ui.Dynamic(func() {
						checked := f.Name != ".." && app.SelectedFiles.Has(itemPath)
						fg := s.Palette.Text
						if checked {
							fg = s.Palette.Text
						} else if IsHiddenFilerEntry(f.Name) {
							fg = s.Palette.TextMuted
						}
						dirRowEl := ui.Row().Style(s.Gap(5), s.Align(s.Center), s.MinWidth(0), s.Width(s.Fill))
						if f.IsDir {
							dstDir := itemPath
							dirRowEl = dirRowEl.OnDrop(func(v DraggedFilerBatch, _ ui.Point) {
								app.BatchMoveFilerPathsToDir(v.Paths, dstDir)
							})
						}
						dirRowEl.Children(func() {
							if f.Name == ".." {
								ui.Box().Style(s.Width(14), s.Height(14), s.Shrink(0))
								ui.Icon(IconArrowUp).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							} else {
								chkIcon := IconSquareEmpty
								chkCol := s.Palette.TextMuted
								if checked {
									chkIcon = IconCheckSquare
									chkCol = s.Palette.Accent
								}
								ui.ButtonBase().
									Label("Toggle Select " + itemName).
									OnClick(func() {
										app.SelectedFiles.Toggle(itemPath)
									}).
									Style(
										s.Width(15),
										s.Height(15),
										s.Align(s.Center),
										s.Justify(s.Center),
										s.Radius(3),
										s.TextColor(chkCol),
										s.Cursor(s.CursorPointer),
										s.Shrink(0),
									).
									Children(func() {
										ui.Icon(chkIcon).Style(s.Width(12.5), s.Height(12.5))
									})
								if f.IsDir {
									icColor := s.Palette.Accent
									if checked {
										icColor = s.Palette.AccentText
									} else if IsHiddenFilerEntry(f.Name) {
										icColor = s.Palette.TextMuted
									}
									ui.Icon(IconFolder).Style(s.Width(12.5), s.Height(12.5), s.TextColor(icColor), s.Shrink(0))
								} else {
									fCol := s.Palette.TextMuted
									if checked {
										fCol = s.Palette.AccentText
									}
									ui.Icon(IconFile).Style(s.Width(12.5), s.Height(12.5), s.TextColor(fCol), s.Shrink(0))
								}
							}
							fw := s.Regular
							if checked {
								fw = s.Semibold
							}
							ui.Text(f.Name).Style(s.FontSize(11.5), s.FontWeight(fw), s.SingleLine(true), s.NoWrap(true), s.TextColor(fg), s.MinWidth(0))
						})
					})
				case 1:
					ui.Dynamic(func() {
						colFg := s.Palette.TextMuted
						if f.Name != ".." && app.SelectedFiles.Has(itemPath) {
							colFg = s.Palette.Text
						}
						ui.Text(f.SizeStr).Style(
							s.Font("monospace"),
							s.FontSize(10.5),
							s.NoWrap(true),
							s.TextColor(colFg),
						)
					})
				case 2:
					ui.Dynamic(func() {
						colFg := s.Palette.TextMuted
						if f.Name != ".." && app.SelectedFiles.Has(itemPath) {
							colFg = s.Palette.Text
						}
						ui.Text(f.ModStr).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.NoWrap(true),
							s.TextColor(colFg),
						)
					})
				}
			}).Sort(filerSortSig).
				SelectMany(app.SelectedFiles).
				DragRows(func(rows []int) any {
					items := filteredFiles.Peek()
					paths := make([]string, 0, len(rows))
					for _, idx := range rows {
						if idx >= 0 && idx < len(items) && items[idx].Name != ".." {
							paths = append(paths, items[idx].Path)
						}
					}
					if len(paths) == 0 {
						return nil
					}
					return DraggedFilerBatch{Paths: paths}
				}).
				DragLabel(func(rows []int) string {
					items := filteredFiles.Peek()
					var first string
					cnt := 0
					for _, idx := range rows {
						if idx >= 0 && idx < len(items) && items[idx].Name != ".." {
							cnt++
							if first == "" {
								first = items[idx].Name
							}
						}
					}
					if cnt > 1 {
						return fmt.Sprintf("%s (+%d)", first, cnt-1)
					}
					return first
				}).
				MenuKeepsSelection().
				KeepOffset(true).
				OnActivate(func(item FilerItem) {
					if item.IsDir {
						app.ClearFilerSelection()
						app.RefreshFiler(item.Path)
					} else {
						app.OpenFileInBuiltInEditor(item)
					}
				}).
				ContextMenu(func(m *ui.Menu) {
					selectedList := app.SelectedTargetFilerItems()
					var primaryItem *FilerItem
					if len(selectedList) == 1 {
						cp := selectedList[0]
						primaryItem = &cp
					}

					if len(selectedList) > 1 {
						m.Item(fmt.Sprintf("%s (%d)", app.TP("filer.batch_download"), len(selectedList))).OnClick(func() {
							triggerFilerDownload(app)
						})
						m.Item(fmt.Sprintf("%s (%d)", app.TP("filer.pack_zip"), len(selectedList))).OnClick(func() {
							triggerFilerPackZip(app)
						})
						m.Separator()
						m.Item(app.TP("filer.copy_items")).OnClick(func() { app.CopySelectedFilerItems(false) })
						m.Item(app.TP("filer.cut_items")).OnClick(func() { app.CopySelectedFilerItems(true) })
						m.Item(app.TP("filer.props_menu")).OnClick(func() { app.OpenFilerPropertiesModal(selectedList) })
						m.Separator()
					} else if primaryItem != nil {
						if primaryItem.IsDir {
							dirItem := *primaryItem
							m.Item(app.TP("filer.open_dir")).OnClick(func() {
								app.ClearFilerSelection()
								app.RefreshFiler(dirItem.Path)
							})
							if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) {
								m.Item(app.TP("filer.cd_terminal")).OnClick(func() { app.JumpActiveTerminalToFilerDir(dirItem.Path) })
							}
							m.Item(app.TP("filer.queue_download_dir")).OnClick(func() { triggerFilerDownload(app) })
							m.Item(app.TP("filer.pack_zip")).OnClick(func() { triggerFilerPackZip(app) })
							m.Item(app.TP("filer.pin_cur_dir")).OnClick(func() { app.ToggleFilerBookmark(dirItem.Path) })
							if !app.IsRemoteFiler() && app.HasFeature(FeatTunnels) {
								m.Item(app.TP("filer.http_share_dir")).OnClick(func() { app.ShareLocalDirViaHTTP(dirItem.Path) })
							}
						} else {
							fileItem := *primaryItem
							m.Item(app.TP("filer.edit_code")).OnClick(func() { app.OpenFileInBuiltInEditor(fileItem) })
							if !app.IsRemoteFiler() && app.HasFeature(FeatCryptoLab) && fileItem.Size <= 8*1024*1024 {
								m.Item(app.TP("clab.term_ctx_open_main")).OnClick(func() {
									if raw, rErr := os.ReadFile(fileItem.Path); rErr == nil {
										_ = app.OpenCryptoLabTab(string(raw))
									} else {
										app.StatusBanner.Set("CryptoLab read error: " + rErr.Error())
									}
								})
							}
							if app.IsRemoteFiler() {
								m.Item(app.TP("filer.edit_external")).OnClick(func() {
									go func() { _, _ = app.OpenRemoteFileInExternalEditor(fileItem) }()
								})
							}
							m.Item(app.TP("filer.queue_download")).OnClick(func() { triggerFilerDownload(app) })
							m.Item(app.TP("filer.pack_zip")).OnClick(func() { triggerFilerPackZip(app) })
							if strings.HasSuffix(strings.ToLower(fileItem.Name), ".zip") {
								m.Item(app.TP("filer.extract_zip")).OnClick(func() {
									go func() {
										if err := app.ExtractCurrentFilerZipItem(fileItem); err != nil {
											app.PostUI(func() { app.StatusBanner.Set("ZIP extract error: " + err.Error()) })
										}
									}()
								})
							}
						}

						heit := *primaryItem
						m.Separator()
						m.Item(app.TP("filer.copy_items")).OnClick(func() { app.CopySelectedFilerItems(false) })
						m.Item(app.TP("filer.cut_items")).OnClick(func() { app.CopySelectedFilerItems(true) })
						m.Item(app.TP("filer.duplicate_item")).OnClick(func() {
							go func() {
								if err := app.DuplicateFilerItem(heit); err != nil {
									app.PostUI(func() { app.StatusBanner.Set("Duplicate error: " + err.Error()) })
								}
							}()
						})
						m.Item(app.TP("filer.rename_item")).OnClick(func() {
							app.OpenFilerRenameModal(heit)
						})
						m.Item(app.TP("filer.copy_path")).OnClick(func() {
							if c := ui.Current(); c != nil {
								c.Clipboard().SetText(heit.Path)
							}
							app.StatusBanner.Set("Copied path: " + heit.Path)
						})
						m.Item(app.TP("filer.props_menu")).OnClick(func() {
							app.OpenFilerPropertiesModal([]FilerItem{heit})
						})
						if app.IsFilerPOSIXCapable() {
							m.Item(app.TP("filer.chmod_item")).OnClick(func() {
								app.OpenFilerChmodModal(heit)
							})
							m.Item(app.TP("fileradv.new_symlink")).OnClick(func() {
								app.OpenCreateSymlinkModal(heit.Path)
							})
							if app.IsRemoteFiler() {
								m.Item(app.TP("fileradv.pack_targz")).OnClick(func() {
									app.PackRemoteFilerTargetToTarGz(heit.Path, "")
								})
							}
						}
						m.Separator()
					}

					if len(app.FilerPro.Clipboard.Peek().Entries) > 0 {
						m.Item(app.TP("filer.paste_here")).OnClick(func() { triggerFilerPaste(app) })
						m.Separator()
					}

					m.Item(app.TP("filer.sel_all")).OnClick(func() { app.SelectAllVisibleFilerItems(filteredFiles.Peek()) })
					m.Item(app.TP("filer.sel_invert")).OnClick(func() { app.InvertFilerSelection(filteredFiles.Peek()) })
					if app.SelectedFiles.PeekLen() > 0 {
						m.Item(app.TP("filer.sel_clear")).OnClick(func() { app.ClearFilerSelection() })
					}
					m.Separator()

					m.Item(app.TP("filer.new_folder")).OnClick(func() {
						app.FilerPro.CreateKind.Set("folder")
						showMkdir.Set(true)
					})
					m.Item(app.TP("filer.new_file")).OnClick(func() {
						app.FilerPro.CreateKind.Set("file")
						showMkdir.Set(true)
					})
					m.Item(app.TP("filer.upload_multi")).OnClick(func() { triggerFilerMultiUploadPicker(app) })
					m.Item(app.TP("filer.upload_dir")).OnClick(func() { triggerFilerUploadDir(app) })
					m.Item(app.TP("filer.upload_extract_zip")).OnClick(func() { triggerFilerUploadExtractZip(app) })
					m.Item(app.TP("menu.xfer_queue")).OnClick(func() { app.OpenTransferQueueDialog("tasks") })
					m.Item(app.TP("fileradv.search_files")).OnClick(func() { app.OpenFilerSearchModal() })
					m.Item(app.TP("fileradv.dir_sync")).OnClick(func() { app.OpenDirectorySyncModal() })
					if app.IsFilerPOSIXCapable() {
						m.Item(app.TP("fileradv.new_symlink")).OnClick(func() { app.OpenCreateSymlinkModal("") })
					}
					if app.IsRemoteFiler() && app.IsFilerPOSIXCapable() {
						m.Item(app.TP("fileradv.extract_targz")).OnClick(func() {
							app.OpenVisualFilePicker(PickerOpenFile, app.TP("fileradv.extract_targz"), app.localFilerDir, []string{".tar.gz", ".tgz"}, func(chosen string) {
								app.ExtractLocalTarGzToActiveRemote(chosen, app.FilerDir.Peek())
							})
						})
					}
					curP := strings.TrimSpace(app.FilerDir.Peek())
					if curP != "" {
						if app.IsFilerBookmark(curP) {
							m.Item(app.TP("filer.unpin_cur_dir")).Checked(true).OnClick(func() { app.ToggleFilerBookmark(curP) })
						} else {
							m.Item(app.TP("filer.pin_cur_dir")).OnClick(func() { app.ToggleFilerBookmark(curP) })
						}
					}
					m.Item(app.TP("filer.show_hidden")).
						Checked(app.FilerShowHidden.Peek()).
						OnClick(func() { app.ToggleFilerHiddenFiles() })
					m.Item(app.TP("filer.refresh")).OnClick(func() { app.RefreshFiler(app.FilerDir.Peek()) })
					if app.IsRemoteFiler() {
						m.Item(app.TP("filer.switch_local")).OnClick(func() { app.BindFilerToLocal("") })
					} else {
						m.Item(app.TP("filer.http_share_dir")).OnClick(func() { app.ShareLocalDirViaHTTP(app.FilerDir.Peek()) })
					}
					if len(selectedList) > 0 {
						m.Separator()
						delLbl := app.TP("filer.delete")
						if len(selectedList) == 1 {
							delLbl += " " + selectedList[0].Name
						} else {
							delLbl += fmt.Sprintf(" (%d)", len(selectedList))
						}
						m.Item(delLbl).Danger().OnClick(func() { app.RequestFilerDelete(selectedList) })
					}
				}).
				Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0))
		})

		// =========================================================================
		// Row 5: Bottom Folder / File Count & Quick Selection / New-File Footer
		// =========================================================================
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			vis := filteredFiles.Get()
			nDirs, nFiles := 0, 0
			var selBytes int64
			selCount := 0
			for _, it := range vis {
				if it.Name == ".." {
					continue
				}
				if it.IsDir {
					nDirs++
				} else {
					nFiles++
				}
				if app.SelectedFiles.Has(it.Path) {
					selCount++
					if !it.IsDir {
						selBytes += it.Size
					}
				}
			}

			summary := fmt.Sprintf(app.T("filer.footer_counts_fmt"), nDirs, nFiles)
			if selCount > 0 {
				summary += " · " + fmt.Sprintf(app.T("filer.sel_count_fmt"), selCount)
				if selBytes > 0 {
					summary += " (" + formatByteCount(uint64(selBytes)) + ")"
				}
			}

			totalSelectable := nDirs + nFiles
			allSelected := totalSelectable > 0 && selCount == totalSelectable

			ui.Row().Style(
				s.Width(s.Fill),
				s.MinHeight(22),
				s.Padding(2, 6),
				s.Gap(4),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Background(s.Palette.Background),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.MinWidth(0),
			).Children(func() {
				ui.Text(summary).Style(
					s.Font("monospace"),
					s.FontSize(9.5),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.Grow(1),
					s.MinWidth(0),
				)
				ui.Row().Style(s.Gap(2), s.Align(s.Center), s.Shrink(0)).Children(func() {
					if totalSelectable > 0 {
						selLbl := app.T("filer.sel_all")
						if allSelected {
							selLbl = app.T("filer.sel_clear")
						}
						GhostPillButton(selLbl, selLbl, allSelected, func() {
							if allSelected {
								app.ClearFilerSelection()
							} else {
								app.SelectAllVisibleFilerItems(filteredFiles.Peek())
							}
						})
					}
					GhostPillButton(app.T("filer.new_file_short"), app.TP("filer.new_file"), false, func() {
						app.FilerPro.CreateKind.Set("file")
						showMkdir.Set(true)
					})
				})
			})
		})
	})
}

func SortedStringsInPlace(ss []string) {
	for i := 1; i < len(ss); i++ {
		for j := i; j > 0 && ss[j] < ss[j-1]; j-- {
			ss[j], ss[j-1] = ss[j-1], ss[j]
		}
	}
}

func triggerFilerMkdir(app *AppState, folderName string) {
	base := app.FilerDir.Peek()
	vfs := app.activeVFS
	go func() {
		var err error
		if vfs == nil {
			err = os.MkdirAll(filepath.Join(base, folderName), 0o755)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err = vfs.MkdirAll(ctx, path.Join(base, folderName), 0o755)
		}
		app.PostUI(func() {
			if err != nil {
				app.StatusBanner.Set("Mkdir error: " + err.Error())
			} else {
				app.RefreshFiler(base)
			}
		})
	}()
}

func triggerFilerDelete(app *AppState) {
	app.RequestFilerDelete(nil)
}

func triggerFilerPaste(app *AppState) {
	dest := app.FilerDir.Peek()
	go func() {
		if err := app.PasteFilerClipboardInto(dest); err != nil {
			app.PostUI(func() { app.StatusBanner.Set("Paste error: " + err.Error()) })
		}
	}()
}

func triggerFilerPackZip(app *AppState) {
	targets := app.SelectedTargetFilerItems()
	if len(targets) == 0 {
		app.StatusBanner.Set("Select one or more files/folders to pack into .zip")
		return
	}
	defaultZipName := targets[0].Name + ".zip"
	if len(targets) > 1 {
		defaultZipName = baseNameAnyFS(app.FilerDir.Peek()) + "_bundle.zip"
	}
	startDir := app.localFilerDir
	if strings.TrimSpace(startDir) == "" {
		startDir = os.TempDir()
	}
	defSave := filepath.Join(startDir, defaultZipName)
	app.OpenVisualFilePicker(PickerSaveFile, app.TP("filer.pack_zip"), defSave, []string{".zip"}, func(saveZipPath string) {
		if !strings.HasSuffix(strings.ToLower(saveZipPath), ".zip") {
			saveZipPath += ".zip"
		}
		go func() {
			if err := app.PackFilerItemsToLocalZip(targets, saveZipPath); err != nil {
				app.PostUI(func() { app.StatusBanner.Set("Pack .zip error: " + err.Error()) })
			}
		}()
	})
}

func triggerFilerUploadExtractZip(app *AppState) {
	destDir := app.FilerDir.Peek()
	app.OpenVisualFilePicker(PickerOpenFile, app.TP("filer.upload_extract_zip"), app.localFilerDir, []string{".zip"}, func(chosenZip string) {
		go func() {
			if err := app.ExtractLocalZipToFilerDir(chosenZip, destDir); err != nil {
				app.PostUI(func() { app.StatusBanner.Set("Extract .zip error: " + err.Error()) })
			}
		}()
	})
}

func triggerFilerMultiUploadPicker(app *AppState) {
	app.OpenVisualMultiPicker(app.TP("picker.multi_upload_title"), app.localFilerDir, func(chosenPaths []string) {
		go func() {
			if _, err := app.BatchUploadLocalPaths(chosenPaths); err != nil {
				app.PostUI(func() { app.StatusBanner.Set("Batch upload error: " + err.Error()) })
			}
		}()
	})
}

func triggerFilerUploadDir(app *AppState) {
	if win := app.Window(); win != nil && app.NativeFilePickerHook == nil {
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent:      win,
				Title:       app.TP("filer.upload_dir"),
				ButtonLabel: app.TP("filer.upload"),
				Directory:   true,
				Multiple:    true,
			})
			if err != nil || len(paths) == 0 {
				return
			}
			_, _ = app.BatchUploadLocalPaths(paths)
		}()
		return
	}
	app.OpenVisualMultiPicker(app.TP("picker.multi_upload_title"), app.localFilerDir, func(chosenDirs []string) {
		go func() { _, _ = app.BatchUploadLocalPaths(chosenDirs) }()
	})
}

func triggerFilerDownloadDir(app *AppState, remoteDir string) {
	baseName := path.Base(strings.TrimRight(remoteDir, "/"))
	if baseName == "" || baseName == "." {
		baseName = "remote_folder"
	}
	app.OpenVisualFilePicker(PickerOpenDir, app.TP("filer.queue_download_dir"), app.localFilerDir, nil, func(localParent string) {
		go func() { _, _ = app.EnqueueFilerDownload(remoteDir, filepath.Join(localParent, baseName)) }()
	})
}

func triggerFilerUpload(app *AppState) {
	if app.NativeFilePickerHook != nil {
		app.OpenVisualFilePicker(PickerOpenFile, app.TP("filer.upload"), app.localFilerDir, nil, func(chosen string) {
			go func() { _, _ = app.BatchUploadLocalPaths([]string{chosen}) }()
		})
		return
	}
	win := app.Window()
	if win == nil {
		triggerFilerMultiUploadPicker(app)
		return
	}

	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      win,
			Title:       "Select Local File(s) to Upload",
			ButtonLabel: "Upload",
			Multiple:    true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		_, _ = app.BatchUploadLocalPaths(paths)
	}()
}

func triggerFilerDownload(app *AppState) {
	targets := app.SelectedTargetFilerItems()
	if len(targets) == 0 {
		app.StatusBanner.Set("Select one or more files/folders in Filer to download")
		return
	}

	// Multi-selection OR folder selection -> pick destination directory once and transfer every file & recursive folder!
	if len(targets) > 1 || targets[0].IsDir {
		win := app.Window()
		if win != nil && app.NativeFilePickerHook == nil {
			go func() {
				dirs, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
					Parent:      win,
					Title:       app.TP("filer.batch_download"),
					ButtonLabel: app.TP("filer.download"),
					Directory:   true,
				})
				if err != nil || len(dirs) == 0 {
					return
				}
				_, _ = app.BatchDownloadItemsToLocalDir(targets, dirs[0])
			}()
			return
		}
		app.OpenVisualFilePicker(PickerOpenDir, app.TP("filer.batch_download"), app.localFilerDir, nil, func(destLocalDir string) {
			go func() {
				if _, err := app.BatchDownloadItemsToLocalDir(targets, destLocalDir); err != nil {
					app.PostUI(func() { app.StatusBanner.Set("Batch download error: " + err.Error()) })
				}
			}()
		})
		return
	}

	// Single regular file -> Save As
	sel := targets[0].Path
	defaultName := path.Base(filepath.ToSlash(sel))
	win := app.Window()
	if win == nil || app.NativeFilePickerHook != nil {
		baseDir := app.localFilerDir
		if strings.TrimSpace(baseDir) == "" {
			baseDir = os.TempDir()
		}
		defSave := filepath.Join(baseDir, defaultName)
		app.OpenVisualFilePicker(PickerSaveFile, app.TP("filer.download"), defSave, nil, func(savePath string) {
			go func() { _, _ = app.EnqueueFilerDownload(sel, savePath) }()
		})
		return
	}

	go func() {
		savePath, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:      win,
			Title:       "Save File As",
			DefaultPath: defaultName,
			ButtonLabel: "Download",
		})
		if err != nil || savePath == "" {
			return
		}
		_, _ = app.EnqueueFilerDownload(sel, savePath)
	}()
}

// UploadFileToFiler uploads localPath into the currently bound Filer directory (Local, MyDesk, SFTP, S3, FTP, TFTP, WebDAV, RDP, or Serial VFS).
func (a *AppState) UploadFileToFiler(localPath string) error {
	if st, sErr := os.Stat(localPath); sErr == nil && st.IsDir() {
		ids, err := a.EnqueueFilerUpload(localPath)
		if err == nil && len(ids) == 0 {
			a.PostUI(func() { a.RefreshFiler(a.FilerDir.Peek()) })
		}
		return err
	}
	destDir := a.FilerDir.Peek()
	vfs := a.activeVFS
	srcFile, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	fi, _ := srcFile.Stat()
	var total int64
	var modTime time.Time
	if fi != nil {
		total = fi.Size()
		modTime = fi.ModTime()
	}
	baseName := filepath.Base(localPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if vfs != nil && destDir == "" {
		if pwd, pErr := vfs.Pwd(ctx); pErr == nil && pwd != "" {
			destDir = pwd
		} else {
			destDir = "/"
		}
	}
	res, cErr := a.ResolveTransferFileConflict(
		ctx, vfs, a.currentFilerTargetLabel(), destDir, baseName,
		SourceFileMeta{Name: baseName, Size: total, ModTime: modTime},
		false, nil,
	)
	if cErr != nil {
		if errors.Is(cErr, ErrTransferCancelledByUser) {
			return nil
		}
		return cErr
	}
	if !res.Proceed {
		return nil
	}
	baseName = res.FinalName

	reportUpload := func(prefix string) func(done, tot, bps int64) {
		return func(done, tot, bps int64) {
			pct, det := FormatTransferProgressSummary(done, tot, bps)
			a.UpdateLiveTransferProgress(prefix+" ↑ "+baseName, done, tot, bps)
			a.PostUI(func() {
				a.FilerTransferPct.Set(pct)
				a.FilerTransferText.Set(prefix + " ↑ " + baseName + " · " + det)
			})
		}
	}

	if vfs == nil {
		dstFile, cErr := os.Create(res.FinalPath)
		if cErr != nil {
			return cErr
		}
		_, copyErr := CopyStreamWithProgress(ctx, dstFile, srcFile, 0, total, reportUpload("LOCAL"))
		_ = dstFile.Close()
		a.CompleteLiveTransferProgress("LOCAL ↑ "+baseName, total, copyErr)
		if copyErr != nil {
			return copyErr
		}
		a.PostUI(func() {
			a.FilerTransferPct.Set(100)
			a.FilerTransferText.Set("LOCAL ↑ " + baseName + " · 100%")
			a.RefreshFiler(destDir)
		})
		return nil
	}

	protoTag := strings.ToUpper(vfs.Protocol())
	wc, err := vfs.OpenWriter(ctx, res.FinalPath, protocol.WriteOptions{
		Perm:      0o644,
		Overwrite: true,
		TotalSize: total,
	})
	if err != nil {
		a.CompleteLiveTransferProgress(protoTag+" ↑ "+baseName, total, err)
		return err
	}
	if _, err := CopyStreamWithProgress(ctx, wc, srcFile, 0, total, reportUpload(protoTag)); err != nil {
		_ = wc.Close()
		a.CompleteLiveTransferProgress(protoTag+" ↑ "+baseName, total, err)
		return err
	}
	if err := wc.Close(); err != nil {
		a.CompleteLiveTransferProgress(protoTag+" ↑ "+baseName, total, err)
		return err
	}
	a.CompleteLiveTransferProgress(protoTag+" ↑ "+baseName, total, nil)
	a.PostUI(func() {
		a.FilerTransferPct.Set(100)
		a.FilerTransferText.Set(protoTag + " ↑ " + baseName + " · 100%")
		a.RefreshFiler(destDir)
	})
	return nil
}

// DownloadFileFromFiler downloads remotePath from the currently bound Filer VFS into savePath on the local machine.
func (a *AppState) DownloadFileFromFiler(remotePath, savePath string) error {
	vfs := a.activeVFS
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	baseName := path.Base(filepath.ToSlash(remotePath))
	protoTag := "LOCAL"
	var total int64
	var modTime time.Time
	var rc io.ReadCloser
	var err error
	if vfs == nil {
		if fi, sErr := os.Stat(remotePath); sErr == nil {
			total = fi.Size()
			modTime = fi.ModTime()
		}
		rc, err = os.Open(remotePath)
	} else {
		protoTag = strings.ToUpper(vfs.Protocol())
		if fi, sErr := vfs.Stat(ctx, remotePath); sErr == nil {
			total = fi.Size
			modTime = fi.ModTime
		}
		rc, err = vfs.OpenReader(ctx, remotePath, 0)
	}
	if err != nil {
		return err
	}
	defer rc.Close()

	res, cErr := a.ResolveTransferFileConflict(
		ctx, nil, "LOCAL", filepath.Dir(savePath), filepath.Base(savePath),
		SourceFileMeta{Name: filepath.Base(savePath), Size: total, ModTime: modTime},
		false, nil,
	)
	if cErr != nil {
		if errors.Is(cErr, ErrTransferCancelledByUser) {
			return nil
		}
		return cErr
	}
	if !res.Proceed {
		return nil
	}
	savePath = res.FinalPath
	baseName = res.FinalName

	dst, err := os.Create(savePath)
	if err != nil {
		return err
	}
	n, copyErr := CopyStreamWithProgress(ctx, dst, rc, 0, total, func(done, tot, bps int64) {
		pct, det := FormatTransferProgressSummary(done, tot, bps)
		a.UpdateLiveTransferProgress(protoTag+" ↓ "+baseName, done, tot, bps)
		a.PostUI(func() {
			a.FilerTransferPct.Set(pct)
			a.FilerTransferText.Set(protoTag + " ↓ " + baseName + " · " + det)
		})
	})
	_ = dst.Close()
	a.CompleteLiveTransferProgress(protoTag+" ↓ "+baseName, max(total, n), copyErr)
	if copyErr != nil {
		return copyErr
	}
	a.PostUI(func() {
		a.FilerTransferPct.Set(100)
		a.FilerTransferText.Set(protoTag + " ↓ " + baseName + " · 100%")
		a.StatusBanner.Set("Downloaded " + formatByteCount(uint64(n)) + " -> " + savePath)
	})
	return nil
}
