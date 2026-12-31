/**
 * @file file_picker_drop.go
 * @brief Native OS drag-and-drop dropzones, visual file/directory picker modal, enumerated connection folder selector,
 *        and guided protocol/endpoint builders eliminating raw path and URI typing.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	"myterm/pkg/sysfallback"
)

// FilePickerMode specifies what kind of filesystem selection the visual picker dialog performs.
type FilePickerMode string

const (
	PickerOpenFile  FilePickerMode = "open_file"
	PickerOpenDir   FilePickerMode = "open_dir"
	PickerSaveFile  FilePickerMode = "save_file"
	PickerOpenMulti FilePickerMode = "open_multi" // Multi-select mixed files & directories for batch upload
)

// VisualFilePickerEntry describes one row inside the in-app visual file & directory browser modal.
type VisualFilePickerEntry struct {
	Name    string
	Path    string
	IsDir   bool
	Size    int64
	SizeStr string
}

// VisualFilePickerState manages the non-blocking in-app graphical file & directory picker dialog.
type VisualFilePickerState struct {
	Open         *ui.Signal[bool]
	Mode         *ui.Signal[string] // FilePickerMode
	Title        *ui.Signal[string]
	CurrentDir   *ui.Signal[string]
	Entries      *ui.Signal[[]VisualFilePickerEntry]
	SelectedPath *ui.Signal[string]
	SelectedSet  *ui.Set[string]
	SaveFileName *ui.Signal[string]
	SearchFilter *ui.Signal[string]
	ShowHidden   *ui.Signal[bool]
	Extensions   *ui.Signal[[]string] // allowed extensions such as .tar or .tar.gz
	FilterActive *ui.Signal[bool]
	NewDirName    *ui.Signal[string]
	NewDirOpen    *ui.Signal[bool]
	HostWindowKey *ui.Signal[string]

	onConfirm      func(chosenPath string)
	onConfirmMulti func(chosenPaths []string)
}

// NewVisualFilePickerState initializes reactive state for the visual file/directory picker dialog.
func NewVisualFilePickerState() *VisualFilePickerState {
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		cwd = os.TempDir()
	}
	return &VisualFilePickerState{
		Open:         ui.NewSignal(false),
		Mode:         ui.NewSignal(string(PickerOpenFile)),
		Title:        ui.NewSignal(""),
		CurrentDir:   ui.NewSignal(cwd),
		Entries:      ui.NewSignalFunc([]VisualFilePickerEntry{}, nil),
		SelectedPath: ui.NewSignal(""),
		SelectedSet:  ui.NewSet[string](),
		SaveFileName: ui.NewSignal(""),
		SearchFilter: ui.NewSignal(""),
		ShowHidden:   ui.NewSignal(false),
		Extensions:   ui.NewSignalFunc([]string{}, nil),
		FilterActive: ui.NewSignal(true),
		NewDirName:    ui.NewSignal(""),
		NewDirOpen:    ui.NewSignal(false),
		HostWindowKey: ui.NewSignal(modalHostMain),
	}
}

// NativeFileDialogHook allows wiring native OS Open/Save file dialogs when an active OS window is attached,
// falling back automatically to the built-in graphical file browser modal in headless/remote/sandbox environments.
type NativeFileDialogHook func(mode FilePickerMode, title, defaultPath string, exts []string) (string, bool)

// OpenVisualFilePicker launches the native OS picker (if hooked) or opens the in-app graphical File/Directory Picker Modal.
func (a *AppState) OpenVisualFilePicker(mode FilePickerMode, title, initialPath string, exts []string, onPicked func(string)) {
	if a == nil {
		return
	}
	if a.NativeFilePickerHook != nil {
		if chosen, handled := a.NativeFilePickerHook(mode, title, initialPath, exts); handled {
			if chosen != "" && onPicked != nil {
				onPicked(chosen)
			}
			return
		}
	}
	if a.FilePicker == nil {
		a.FilePicker = NewVisualFilePickerState()
	}
	fp := a.FilePicker
	fp.Mode.Set(string(mode))
	if title == "" {
		switch mode {
		case PickerOpenDir:
			title = a.TP("picker.modal_open_dir")
		case PickerSaveFile:
			title = a.TP("picker.modal_save_file")
		default:
			title = a.TP("picker.modal_open_file")
		}
	}
	fp.Title.Set(title)
	fp.Extensions.Set(exts)
	fp.FilterActive.Set(len(exts) > 0)
	fp.SearchFilter.Set("")
	fp.NewDirOpen.Set(false)
	if fp.SelectedSet != nil {
		fp.SelectedSet.Clear()
	}
	fp.onConfirm = onPicked
	fp.onConfirmMulti = nil

	// Auto-enable dotfiles when browsing ~/.ssh
	if strings.Contains(initialPath, ".ssh") {
		fp.ShowHidden.Set(true)
	}

	startDir := strings.TrimSpace(initialPath)
	saveBase := ""
	if startDir != "" {
		if strings.HasPrefix(startDir, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				startDir = filepath.Join(home, startDir[2:])
			}
		}
		startDir = strings.TrimPrefix(startDir, "unix://")
		if st, err := os.Stat(startDir); err == nil {
			if !st.IsDir() {
				saveBase = filepath.Base(startDir)
				startDir = filepath.Dir(startDir)
			}
		} else {
			saveBase = filepath.Base(startDir)
			parent := filepath.Dir(startDir)
			if pst, pErr := os.Stat(parent); pErr == nil && pst.IsDir() {
				startDir = parent
			} else {
				startDir = ""
			}
		}
	}
	if startDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			startDir = home
		} else if cwd, err := os.Getwd(); err == nil {
			startDir = cwd
		} else {
			startDir = os.TempDir()
		}
	}
	if mode == PickerSaveFile && saveBase == "" {
		if len(exts) > 0 {
			saveBase = "export" + exts[0]
		} else {
			saveBase = "output.dat"
		}
	}
	fp.SaveFileName.Set(saveBase)
	fp.SelectedPath.Set("")
	fp.NavigateDir(startDir)
	if fp.HostWindowKey != nil {
		fp.HostWindowKey.Set(a.ResolveActiveModalHostKey(""))
	}
	fp.Open.Set(true)
}

// OpenVisualMultiPicker opens the built-in graphical browser allowing the user to select multiple files AND folders at once.
func (a *AppState) OpenVisualMultiPicker(title, initialPath string, onPickedMulti func([]string)) {
	if a == nil {
		return
	}
	if a.FilePicker == nil {
		a.FilePicker = NewVisualFilePickerState()
	}
	fp := a.FilePicker
	a.OpenVisualFilePicker(PickerOpenMulti, title, initialPath, nil, nil)
	fp.onConfirmMulti = onPickedMulti
	if fp.SelectedSet != nil {
		fp.SelectedSet.Clear()
	}
}

// NavigateDir reads dirPath and populates the visual file browser entries sorted directories-first.
func (fp *VisualFilePickerState) NavigateDir(dirPath string) {
	abs, err := filepath.Abs(dirPath)
	if err == nil {
		dirPath = abs
	}
	rawEntries, err := os.ReadDir(dirPath)
	if err != nil {
		return
	}
	fp.CurrentDir.Set(dirPath)
	list := make([]VisualFilePickerEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		info, _ := e.Info()
		var sz int64
		szStr := "<DIR>"
		isDir := e.IsDir()
		if info != nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if targetInfo, sErr := os.Stat(filepath.Join(dirPath, e.Name())); sErr == nil && targetInfo.IsDir() {
					isDir = true
				}
			}
			if !isDir {
				sz = info.Size()
				szStr = formatByteCount(uint64(max(int64(0), sz)))
			}
		}
		list = append(list, VisualFilePickerEntry{
			Name:    e.Name(),
			Path:    filepath.Join(dirPath, e.Name()),
			IsDir:   isDir,
			Size:    sz,
			SizeStr: szStr,
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].IsDir != list[j].IsDir {
			return list[i].IsDir
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	fp.Entries.Set(list)
}

func matchesExtensionList(fileName string, exts []string) bool {
	if len(exts) == 0 {
		return true
	}
	lower := strings.ToLower(fileName)
	for _, ext := range exts {
		e := strings.ToLower(strings.TrimSpace(ext))
		if e == "" || e == "*" {
			return true
		}
		if strings.HasPrefix(e, "id_") && strings.HasPrefix(lower, "id_") && !strings.HasSuffix(lower, ".pub") {
			return true
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if strings.HasSuffix(lower, e) {
			return true
		}
	}
	return false
}

// RenderFileDropAndBrowseField renders an intuitive Drag-and-Drop + Popup Browse File/Folder selector
// so users never have to type filesystem paths by hand.
func RenderFileDropAndBrowseField(
	app *AppState,
	pathSig *ui.Signal[string],
	mode FilePickerMode,
	dropHint string,
	exts []string,
	quickCandidates []string,
	onSelected func(chosen string),
) {
	isDragOver := ui.NewSignal(false)
	manualEdit := ui.NewSignal(false)

	applyChosen := func(chosen string) {
		chosen = strings.TrimSpace(chosen)
		if chosen == "" {
			return
		}
		pathSig.Set(chosen)
		if onSelected != nil {
			onSelected(chosen)
		}
	}

	ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
		// Interactive OS Drag & Drop Zone + Selected Path Display + 1-Click Popup Picker Button
		btnKey := "picker.browse_file"
		switch mode {
		case PickerOpenDir:
			btnKey = "picker.browse_dir"
		case PickerSaveFile:
			btnKey = "picker.browse_save"
		}

		ui.Column().
			Label("File Drop Zone").
			OnFileDragOver(func(in bool) {
				isDragOver.Set(in)
			}).
			OnFileDrop(func(files []string) {
				isDragOver.Set(false)
				if len(files) == 0 {
					return
				}
				picked := files[0]
				curP := strings.TrimSpace(pathSig.Peek())
				if mode == PickerOpenDir {
					if st, err := os.Stat(picked); err == nil && !st.IsDir() {
						picked = filepath.Dir(picked)
					}
				} else if mode == PickerSaveFile {
					if st, err := os.Stat(picked); err == nil && st.IsDir() {
						base := "export.tar"
						if curP != "" {
							base = filepath.Base(curP)
						}
						picked = filepath.Join(picked, base)
					}
				}
				applyChosen(picked)
			}).
			Style(
				s.Width(s.Fill),
				s.Padding(8, 10),
				s.Gap(5),
				s.Radius(4),
				s.Dynamic(func() s.Attr {
					over := isDragOver.Get()
					borderCol := s.Palette.BorderStrong
					bgCol := s.Palette.Background
					bw := float32(1)
					if over {
						borderCol = s.Palette.Accent
						bgCol = s.Palette.SurfaceHover
						bw = 1.5
					}
					return s.Of(
						s.Background(bgCol),
						s.BorderWidth(bw),
						s.BorderColor(borderCol),
					)
				}),
			).
			Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					over := isDragOver.Get()
					curPath := strings.TrimSpace(pathSig.Get())

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center), s.MinWidth(0), s.Grow(1)).Children(func() {
							ic := IconUpload
							if mode == PickerOpenDir {
								ic = IconFolder
							} else if mode == PickerSaveFile {
								ic = IconDownload
							}
							ui.Icon(ic).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))

							hintText := dropHint
							if hintText == "" {
								hintText = app.T("picker.drop_hint")
							}
							fg := s.Palette.TextMuted
							if over {
								hintText = app.T("picker.drop_active")
								fg = s.Palette.Accent
							}
							ui.Text(hintText).Style(
								s.FontSize(11),
								s.TextColor(fg),
								s.SingleLine(true),
							)
						})

						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
							ChipButton(app.T(btnKey), app.TP(btnKey), true, func() {
								app.OpenVisualFilePicker(mode, "", pathSig.Peek(), exts, applyChosen)
							})
							ChipButton(app.T("picker.manual_edit"), app.TP("picker.manual_edit"), manualEdit.Get(), func() {
								manualEdit.Update(func(v bool) bool { return !v })
							})
						})
					})

					if curPath != "" {
						baseName := filepath.Base(curPath)
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(4, 7),
							s.Gap(6),
							s.Align(s.Center),
							s.Radius(3),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(baseName).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.Shrink(0),
							)
							ui.Text(curPath).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
								s.MinWidth(0),
								s.Grow(1),
							)
						})
					}
				})
			})

		// Optional Discovered Quick-Pick Chips (e.g., detected ~/.ssh/id_ed25519, local .sqlite, Unix .sock)
		if len(quickCandidates) > 0 {
			ui.Dynamic(func() {
				cur := strings.TrimSpace(pathSig.Get())
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					for _, item := range quickCandidates {
						cand := item
						lbl := filepath.Base(cand)
						if len(cand) <= 32 {
							lbl = cand
						}
						GhostPillButton(lbl, cand, cur == cand, func() {
							applyChosen(cand)
						})
					}
				})
			})
		}

		// Optional Collapsible Raw Text Override for advanced editing
		ui.Show(manualEdit, func() {
			ui.TextInput(pathSig).
				Style(s.Font("monospace"), s.Width(s.Fill))
		})
	})
}

// DiscoverQuickFilesForField scans common non-sensitive local directories (like ~/.ssh for SSH private keys,
// or current working directory for .sqlite/.db/.tar files) so users can click detected files directly.
func DiscoverQuickFilesForField(driverName, fieldKey string) (exts []string, found []string) {
	dk := strings.ToLower(driverName)
	fk := strings.ToLower(fieldKey)

	switch {
	case strings.Contains(fk, "key_file") || dk == "ssh":
		exts = []string{"id_ed25519", "id_rsa", "id_ecdsa", ".pem", ".key"}
		if home, err := os.UserHomeDir(); err == nil {
			sshDir := filepath.Join(home, ".ssh")
			if entries, err := os.ReadDir(sshDir); err == nil {
				for _, e := range entries {
					if e.IsDir() || strings.HasSuffix(e.Name(), ".pub") || e.Name() == "known_hosts" || e.Name() == "config" || e.Name() == "authorized_keys" {
						continue
					}
					if strings.HasPrefix(e.Name(), "id_") || strings.HasSuffix(e.Name(), ".pem") || strings.HasSuffix(e.Name(), ".key") {
						found = append(found, filepath.Join(sshDir, e.Name()))
					}
				}
			}
		}

	case dk == "unix-socket" || strings.Contains(fk, "sock"):
		exts = []string{".sock", ".socket"}
		for _, p := range []string{
			"/var/run/docker.sock",
			fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid()),
			"/run/podman/podman.sock",
			sysfallback.DefaultLocalSocketPath("myterm.sock"),
		} {
			if _, err := os.Stat(p); err == nil {
				found = append(found, p)
			}
		}
	}
	return exts, found
}

// RenderConnectionFolderSelector renders a clean, uniform 32px-height folder selector aligned flush with sibling inputs:
//   - Enumerated mode: full-width `ui.Select` dropdown listing Root, all existing folders, and "+ Create New Folder…".
//   - New-folder input mode: switches in-place (same 32px height, zero vertical bloat, zero focus loss while typing)
//     to `[ TextInput | Existing ▾ ]` with 1-click popover access back to all existing folders.
func RenderConnectionFolderSelector(app *AppState, folderSig *ui.Signal[string]) {
	createNewMode := ui.NewSignal(false)
	dropSig := ui.NewSignal("")

	ui.Box().Style(s.Width(s.Fill)).Children(func() {
		ui.Show(func() bool { return !createNewMode.Get() }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = app.Bookmarks.Get()
				_ = app.BookmarkFolders.Get()
				existing := app.AllBookmarkFoldersSorted()
				curVal := NormalizeFolderPath(folderSig.Get())

				rootLabel := app.T("conn.folder_root_opt")
				newLabel := app.T("conn.folder_new_opt")

				options := make([]string, 0, len(existing)+3)
				options = append(options, rootLabel)
				matched := curVal == ""
				for _, f := range existing {
					options = append(options, f)
					if f == curVal {
						matched = true
					}
				}
				if !matched && curVal != "" {
					options = append(options, curVal)
				}
				options = append(options, newLabel)

				if curVal == "" {
					dropSig.Set(rootLabel)
				} else {
					dropSig.Set(curVal)
				}

				ui.Select(dropSig, options).
					Label("Target Folder Select").
					OnChange(func() {
						picked := dropSig.Peek()
						switch picked {
						case rootLabel:
							folderSig.Set("")
						case newLabel:
							folderSig.Set("")
							createNewMode.Set(true)
						default:
							folderSig.Set(picked)
						}
					}).
					Style(s.Width(s.Fill))
			})
		})

		ui.Show(createNewMode, func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				inp := ui.TextInput(folderSig).
					Placeholder(app.TP("conn.folder_new_input_ph")).
					Label("New Folder Path Input").
					Style(s.Grow(1), s.MinWidth(0))
				inp.Focus()

				ui.ButtonBase().
					Label("Choose Existing Folder").
					Tooltip(app.TP("conn.folder_select_existing")).
					PopoverMenuButton(func(m *ui.Menu) {
						rootLbl := app.TP("conn.folder_root_opt")
						curF := NormalizeFolderPath(folderSig.Peek())
						m.Item(rootLbl).Checked(curF == "").OnClick(func() {
							folderSig.Set("")
							createNewMode.Set(false)
						})
						existing := app.AllBookmarkFoldersPeek()
						if len(existing) > 0 {
							m.Separator()
							for _, item := range existing {
								fp := item
								m.Item(fp).Checked(curF == fp).OnClick(func() {
									folderSig.Set(fp)
									createNewMode.Set(false)
								})
							}
						}
					}).
					Style(
						s.Height(30.5),
						s.Padding(0, 9),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.TextColor(s.Palette.Accent),
						s.Hover(s.Background(s.Palette.SurfaceHover)),
						s.Cursor(s.CursorPointer),
						s.Shrink(0),
					).
					Children(func() {
						ui.Text(func() string { return app.T("conn.folder_existing_btn") + " ▾" }).
							Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
					})
			})
		})
	})
}

// RenderVisualFilePickerModal mounts the in-app graphical File & Directory Browser modal on the main window.
func RenderVisualFilePickerModal(app *AppState) {
	RenderVisualFilePickerModalForHost(app, modalHostMain)
}

// RenderVisualFilePickerModalForHost mounts the File & Directory Browser modal scoped exclusively to hostKey.
func RenderVisualFilePickerModalForHost(app *AppState, hostKey string) {
	if app.FilePicker == nil {
		app.FilePicker = NewVisualFilePickerState()
	}
	fp := app.FilePicker

	ui.Show(func() bool {
		return app.EffectiveModalHostKeyReactive(fp.HostWindowKey) == hostKey
	}, func() {
	ui.DialogBase(fp.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "filepicker.title", 820, 0)

		confirmSelection := func() {
			mode := FilePickerMode(fp.Mode.Peek())
			curDir := fp.CurrentDir.Peek()
			if mode == PickerOpenMulti {
				chosen := SortedSelectedPaths(fp.SelectedSet)
				if len(chosen) == 0 {
					if sel := strings.TrimSpace(fp.SelectedPath.Peek()); sel != "" {
						chosen = []string{sel}
					}
				}
				if len(chosen) == 0 {
					return
				}
				cbMulti := fp.onConfirmMulti
				fp.Open.Set(false)
				if cbMulti != nil {
					cbMulti(chosen)
				}
				return
			}
			var finalPath string
			switch mode {
			case PickerOpenDir:
				if sel := strings.TrimSpace(fp.SelectedPath.Peek()); sel != "" {
					if st, err := os.Stat(sel); err == nil && st.IsDir() {
						finalPath = sel
					}
				}
				if finalPath == "" {
					finalPath = curDir
				}
			case PickerSaveFile:
				name := strings.TrimSpace(fp.SaveFileName.Peek())
				if name == "" {
					return
				}
				finalPath = filepath.Join(curDir, name)
			default:
				sel := strings.TrimSpace(fp.SelectedPath.Peek())
				if sel == "" {
					return
				}
				if st, err := os.Stat(sel); err == nil && st.IsDir() {
					fp.NavigateDir(sel)
					fp.SelectedPath.Set("")
					return
				}
				finalPath = sel
			}
			cb := fp.onConfirm
			fp.Open.Set(false)
			if cb != nil && finalPath != "" {
				cb(finalPath)
			}
		}

		ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
			// Header Row
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(fp.Title).Style(s.FontSize(15), s.FontWeight(s.Bold))
				RenderStudioHeaderRightControls(app, "filepicker.title", 820, 0, "Esc", func() {
					fp.Open.Set(false)
				})
			})

			// Quick Location Jump Bar (Home, Downloads, Desktop, ~/.ssh, /tmp, Workspace)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				home, _ := os.UserHomeDir()
				cwd, _ := os.Getwd()
				type jumpLoc struct {
					label string
					path  string
				}
				var locs []jumpLoc
				if home != "" {
					locs = append(locs,
						jumpLoc{app.T("picker.quick_home"), home},
						jumpLoc{app.T("picker.quick_downloads"), filepath.Join(home, "Downloads")},
						jumpLoc{app.T("picker.quick_desktop"), filepath.Join(home, "Desktop")},
						jumpLoc{app.T("picker.quick_ssh"), filepath.Join(home, ".ssh")},
					)
				}
				locs = append(locs, jumpLoc{app.T("picker.quick_tmp"), os.TempDir()})
				if filerDir := strings.TrimSpace(app.localFilerDir); filerDir != "" {
					locs = append(locs, jumpLoc{app.T("fileshare.use_filer_dir"), filerDir})
				}
				if cwd != "" {
					locs = append(locs, jumpLoc{app.T("picker.quick_cwd"), cwd})
				}

				curDir := fp.CurrentDir.Get()
				ui.Row().Style(s.Gap(4), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					for _, item := range locs {
						loc := item
						if st, err := os.Stat(loc.path); err == nil && st.IsDir() {
							GhostPillButton(loc.label, loc.path, curDir == loc.path, func() {
								if strings.HasSuffix(loc.path, ".ssh") {
									fp.ShowHidden.Set(true)
								}
								fp.NavigateDir(loc.path)
							})
						}
					}
				})
			})

			// Current Directory Breadcrumb + Up / New Folder / Dotfiles / Search Filter
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostIconButton(IconArrowUp, "..", false, func() {
					cur := fp.CurrentDir.Peek()
					parent := filepath.Dir(cur)
					if parent != "" && parent != cur {
						fp.NavigateDir(parent)
					}
				})
				ui.Box().Style(
					s.Grow(1),
					s.MinWidth(0),
					s.Padding(5, 8),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(fp.CurrentDir).Style(s.Font("monospace"), s.FontSize(11), s.SingleLine(true))
				})
				GhostIconButton(IconNewFolder, app.TP("filer.new_folder"), fp.NewDirOpen.Get(), func() {
					fp.NewDirOpen.Update(func(v bool) bool { return !v })
				})
				ui.Dynamic(func() {
					sh := fp.ShowHidden.Get()
					GhostPillButton(".*", app.TP("filer.show_hidden"), sh, func() {
						fp.ShowHidden.Set(!sh)
					})
				})
			})

			ui.Show(fp.NewDirOpen, func() {
				mkFn := func() {
					nm := strings.TrimSpace(fp.NewDirName.Peek())
					if nm == "" {
						return
					}
					target := filepath.Join(fp.CurrentDir.Peek(), nm)
					if os.MkdirAll(target, 0755) == nil {
						fp.NewDirName.Set("")
						fp.NewDirOpen.Set(false)
						fp.NavigateDir(target)
					}
				}
				ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					ui.TextInput(fp.NewDirName).Placeholder(app.TP("filer.folder_name")).OnSubmit(mkFn).Style(s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
					GhostPillButton(app.TP("filer.create"), app.TP("filer.create"), true, mkFn)
				})
			})

			// Search & Extension Filter Strip
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(fp.SearchFilter).
					Placeholder(app.TP("filer.filter")).
					Style(s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))

				ui.Dynamic(func() {
					exts := fp.Extensions.Get()
					if len(exts) == 0 {
						return
					}
					active := fp.FilterActive.Get()
					extLabel := strings.Join(exts, " / ")
					GhostPillButton(extLabel, extLabel, active, func() {
						fp.FilterActive.Set(true)
					})
					GhostPillButton(app.T("picker.filter_all"), "*", !active, func() {
						fp.FilterActive.Set(false)
					})
				})
			})

			// File & Directory Listing Table
			filtered := ui.NewMemoFunc(func() []VisualFilePickerEntry {
				all := fp.Entries.Get()
				showHidden := fp.ShowHidden.Get()
				q := strings.ToLower(strings.TrimSpace(fp.SearchFilter.Get()))
				exts := fp.Extensions.Get()
				useExt := fp.FilterActive.Get() && FilePickerMode(fp.Mode.Get()) != PickerOpenDir

				out := make([]VisualFilePickerEntry, 0, len(all))
				for _, item := range all {
					if !showHidden && strings.HasPrefix(item.Name, ".") {
						continue
					}
					if q != "" && !strings.Contains(strings.ToLower(item.Name), q) {
						continue
					}
					if FilePickerMode(fp.Mode.Get()) == PickerOpenDir && !item.IsDir {
						continue
					}
					if !item.IsDir && useExt && !matchesExtensionList(item.Name, exts) {
						continue
					}
					out = append(out, item)
				}
				return out
			}, nil)

			pickerSortSig := ui.NewSignal(ui.SortOrder{Column: "name", Descending: false})
			sortedPickerMemo := ui.NewMemoFunc(func() []VisualFilePickerEntry {
				return SortVisualPickerEntries(filtered.Get(), pickerSortSig.Get())
			}, nil)

			ui.Show(func() bool { return FilePickerMode(fp.Mode.Get()) == PickerOpenMulti }, func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string {
						return fmt.Sprintf(app.T("filer.sel_count_fmt"), fp.SelectedSet.Len())
					}).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
					ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
						GhostPillButton(app.T("filer.sel_all"), app.TP("filer.sel_all"), false, func() {
							for _, item := range sortedPickerMemo.Peek() {
								fp.SelectedSet.Add(item.Path)
							}
						})
						GhostPillButton(app.T("filer.sel_clear"), app.TP("filer.sel_clear"), false, func() {
							fp.SelectedSet.Clear()
						})
					})
				})
			})

			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(250),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Radius(4),
				s.Background(s.Palette.Background),
			).Children(func() {
				ui.Dynamic(func() {
					isMulti := FilePickerMode(fp.Mode.Get()) == PickerOpenMulti
					cols := []ui.TableColumn{
						{Title: app.TP("filer.col_name"), ID: "name", MinWidth: 320, Sortable: true},
						{Title: app.TP("filer.col_size"), ID: "size", Width: 96, Align: s.End, Sortable: true},
					}
					tbl := ui.Table(sortedPickerMemo, func(e VisualFilePickerEntry) string { return e.Path }, cols, func(e VisualFilePickerEntry, col int) {
						p := e.Path
						nm := e.Name
						if col == 0 {
							ui.Dynamic(func() {
								checked := isMulti && fp.SelectedSet.Has(p)
								fg := s.Palette.Text
								ic := IconFile
								icCol := s.Palette.TextMuted
								if e.IsDir {
									fg = s.Palette.Accent
									ic = IconFolder
									icCol = s.Palette.Accent
								}
								if checked {
									fg = s.Palette.AccentText
									icCol = s.Palette.AccentText
								}
								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.MinWidth(0)).Children(func() {
									if isMulti {
										chkIc := IconSquareEmpty
										chkColor := s.Palette.TextMuted
										if checked {
											chkIc = IconCheckSquare
											chkColor = s.Palette.AccentText
										}
										ui.ButtonBase().
											Label("Picker Toggle " + nm).
											OnClick(func() { fp.SelectedSet.Toggle(p) }).
											Style(s.Width(16), s.Height(16), s.Align(s.Center), s.Justify(s.Center), s.TextColor(chkColor), s.Cursor(s.CursorPointer), s.Shrink(0)).
											Children(func() { ui.Icon(chkIc).Style(s.Width(13), s.Height(13)) })
									}
									ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(icCol), s.Shrink(0))
									ui.Text(e.Name).Style(s.FontSize(12), s.SingleLine(true), s.TextColor(fg), s.MinWidth(0))
								})
							})
						} else {
							ui.Dynamic(func() {
								colFg := s.Palette.TextMuted
								if isMulti && fp.SelectedSet.Has(p) {
									colFg = s.Palette.AccentText
								}
								ui.Text(e.SizeStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(colFg))
							})
						}
					}).
						Sort(pickerSortSig).
						KeepOffset(true).
						Style(s.Width(s.Fill), s.Height(s.Fill))

					if isMulti {
						tbl.SelectMany(fp.SelectedSet).DragSelect().OnActivate(func(item VisualFilePickerEntry) {
							if item.IsDir {
								fp.SelectedSet.Delete(item.Path)
								fp.NavigateDir(item.Path)
								return
							}
							fp.SelectedSet.Add(item.Path)
							confirmSelection()
						})
					} else {
						tbl.Select(fp.SelectedPath).OnActivate(func(item VisualFilePickerEntry) {
							if item.IsDir {
								fp.NavigateDir(item.Path)
								fp.SelectedPath.Set("")
								return
							}
							fp.SelectedPath.Set(item.Path)
							if FilePickerMode(fp.Mode.Peek()) == PickerSaveFile {
								fp.SaveFileName.Set(item.Name)
							}
							confirmSelection()
						})
					}
				})
			})

			// Save Filename Row (only in PickerSaveFile mode)
			ui.Show(func() bool { return FilePickerMode(fp.Mode.Get()) == PickerSaveFile }, func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("picker.save_filename") }).
						Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					ui.TextInput(fp.SaveFileName).
						OnSubmit(confirmSelection).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
				})
			})

			// Live Target Folder Preview in PickerOpenDir mode
			ui.Show(func() bool { return FilePickerMode(fp.Mode.Get()) == PickerOpenDir }, func() {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(6, 10),
					s.Gap(6),
					s.Radius(4),
					s.Align(s.Center),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Accent),
				).Children(func() {
					ui.Icon(IconFolder).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string {
						if sel := strings.TrimSpace(fp.SelectedPath.Get()); sel != "" {
							return app.T("picker.target_dir_lbl") + ": " + sel
						}
						return app.T("picker.target_dir_lbl") + ": " + fp.CurrentDir.Get()
					}).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				})
			})

			// Footer Confirm / Cancel
			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					fp.Open.Set(false)
				})
				ui.PrimaryButton(func() string {
					switch FilePickerMode(fp.Mode.Get()) {
					case PickerOpenMulti:
						return fmt.Sprintf(app.T("picker.confirm_multi_fmt"), fp.SelectedSet.Len())
					case PickerSaveFile:
						return app.T("picker.confirm_save")
					case PickerOpenDir:
						return app.T("picker.confirm_select_dir")
					default:
						return app.T("picker.confirm_select")
					}
				}).OnClick(confirmSelection)
			})
		})
	})
	})
}

// RenderStructuredEndpointBuilder renders a no-typing-required visual protocol pill + host/port/device selector
// for cross-protocol stream bridge endpoints.
func RenderStructuredEndpointBuilder(app *AppState, label string, targetURISig *ui.Signal[string]) {
	protoMode := ui.NewSignal("tcp-listen")
	hostSig := ui.NewSignal("127.0.0.1")
	portSig := ui.NewSignal("9100")
	pathSig := ui.NewSignal(sysfallback.DefaultLocalSocketPath("myterm.sock"))
	baudSig := ui.NewSignal("115200")
	expanded := ui.NewSignal(false)

	synthesizeURI := func() {
		pm := protoMode.Peek()
		h := strings.TrimSpace(hostSig.Peek())
		if h == "" {
			h = "127.0.0.1"
		}
		p := strings.TrimSpace(portSig.Peek())
		if p == "" {
			p = "9000"
		}
		switch pm {
		case "tcp-listen", "tcp", "udp-listen", "udp":
			targetURISig.Set(fmt.Sprintf("%s://%s:%s", pm, h, p))
		case "ws", "wss":
			targetURISig.Set(fmt.Sprintf("%s://%s:%s/ws", pm, h, p))
		case "serial":
			dev := strings.TrimSpace(pathSig.Peek())
			if dev == "" {
				dev = "/dev/ttyUSB0"
			}
			targetURISig.Set(fmt.Sprintf("serial://%s?baud=%s", dev, baudSig.Peek()))
		case "unix":
			sp := strings.TrimSpace(pathSig.Peek())
			if sp == "" {
				sp = sysfallback.DefaultLocalSocketPath("myterm.sock")
			}
			targetURISig.Set("unix://" + sp)
		}
	}

	ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			type protoChoice struct {
				code  string
				title string
				defP  string
			}
			choices := []protoChoice{
				{"tcp-listen", app.T("picker.proto_tcp_listen"), "9100"},
				{"tcp", app.T("picker.proto_tcp"), "9000"},
				{"udp-listen", app.T("picker.proto_udp_listen"), "9001"},
				{"udp", app.T("picker.proto_udp"), "9001"},
				{"serial", app.T("picker.proto_serial"), ""},
				{"unix", app.T("picker.proto_unix"), ""},
				{"ws", "WebSocket", "8080"},
			}
			curURI := targetURISig.Get()
			curScheme := ExtractURIScheme(curURI)
			for _, item := range choices {
				ch := item
				GhostPillButton(ch.title, ch.code+"://", curScheme == ch.code, func() {
					protoMode.Set(ch.code)
					if ch.defP != "" {
						portSig.Set(ch.defP)
					}
					expanded.Set(true)
					synthesizeURI()
				})
			}
		})

		ui.Show(expanded, func() {
			ui.Dynamic(func() {
				pm := protoMode.Get()
				ui.Row().Style(
					s.Gap(6),
					s.Align(s.Center),
					s.Width(s.Fill),
					s.Padding(5, 8),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					switch pm {
					case "serial":
						ports := app.DraftState.SerialPicker.Ports.Get()
						if len(ports) > 0 {
							opts := make([]string, len(ports))
							for i, pt := range ports {
								opts[i] = pt.Path
							}
							ui.Select(pathSig, opts).OnChange(synthesizeURI).Style(s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
						} else {
							GhostPillButton(app.T("picker.browse_file"), "/dev/tty*", false, func() {
								app.OpenVisualFilePicker(PickerOpenFile, label, "/dev", nil, func(chosen string) {
									pathSig.Set(chosen)
									synthesizeURI()
								})
							})
							ui.TextInput(pathSig).OnChange(synthesizeURI).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
						}
						ui.Select(baudSig, []string{"9600", "19200", "38400", "57600", "115200", "921600", "1500000"}).
							OnChange(synthesizeURI).Style(s.Width(105))

					case "unix":
						RenderFileDropAndBrowseField(app, pathSig, PickerOpenFile, "", []string{".sock"}, nil, func(_ string) {
							synthesizeURI()
						})

					default:
						ui.TextInput(hostSig).Placeholder("127.0.0.1").OnChange(synthesizeURI).Style(s.Font("monospace"), s.Grow(2), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
						ui.Text(":").Style(s.Font("monospace"), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(portSig).Placeholder("9000").Keyboard(ui.KeyboardNumber).OnChange(synthesizeURI).Style(s.Font("monospace"), s.Width(86))
					}
				})
			})
		})
	})
}
