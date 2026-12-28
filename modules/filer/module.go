// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package filer provides a decoupled multi-source Virtual File Browser module
// for the composable workbench kernel. Out of the box it browses the local OS
// filesystem; when assembled alongside modules providing wb.VFSProviderCap
// (such as remote SSH/SFTP), it automatically mounts remote virtual filesystems;
// and when assembled alongside wb.CryptoServiceCap or wb.TerminalSinkCap, it
// unlocks 1-click cryptographic file inspection and terminal directory sync.
package filer

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/vfsops"
	"myterm/pkg/wb"
)

const ModuleID = "filer"

// Config controls startup defaults for the File Browser module.
type Config struct {
	AutoOpenTab bool
	InitialPath string
	MountSidebar bool
}

// Option customizes a File Browser Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts a full File Browser studio tab automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithInitialPath overrides the initial directory opened by Local Filesystem.
func WithInitialPath(dir string) Option {
	return func(c *Config) { c.InitialPath = dir }
}

// WithSidebarPanel also mounts a compact File Tree panel in SlotLeft.
func WithSidebarPanel(enable bool) Option {
	return func(c *Config) { c.MountSidebar = enable }
}

// Module implements wb.Module and wb.URIOpenerCap ("file://").
type Module struct {
	cfg            Config
	kernel         *wb.Kernel
	activeMountSig *ui.Signal[string] // "local" or VFSMountInfo.ID
	pathSig        *ui.Signal[string]
	filterSig      *ui.Signal[string]
	newDirSig      *ui.Signal[string]
	newDirOpenSig  *ui.Signal[bool]
	entriesSig     *ui.Signal[[]protocol.FileEntry]
	selectedSig    *ui.Signal[*protocol.FileEntry]
	previewSig     *ui.Signal[string]
	previewMetaSig *ui.Signal[string]
}

// New constructs a decoupled Virtual File Browser module.
func New(opts ...Option) *Module {
	initDir := ""
	if wd, err := os.Getwd(); err == nil {
		initDir = wd
	}
	cfg := Config{
		InitialPath: initDir,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:            cfg,
		activeMountSig: ui.NewSignal("local"),
		pathSig:        ui.NewSignal(cfg.InitialPath),
		filterSig:      ui.NewSignal(""),
		newDirSig:      ui.NewSignal(""),
		newDirOpenSig:  ui.NewSignal(false),
		entriesSig:     ui.NewSignalFunc([]protocol.FileEntry{}, nil),
		selectedSig:    ui.NewSignal[*protocol.FileEntry](nil),
		previewSig:     ui.NewSignal(""),
		previewMetaSig: ui.NewSignal(""),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(filerCatalog())

	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "filer.open_browser",
		ModuleID:      ModuleID,
		TitleKey:      "filer.launcher_title",
		FallbackTitle: "File Browser",
		DescKey:       "filer.launcher_desc",
		FallbackDesc:  "Browse local and mounted remote SFTP/VFS directories with live preview.",
		Badge:         "FILES",
		AccentHex:     "#38BDF8",
		Order:         30,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenBrowserTab(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "filer.open",
		ModuleID:      ModuleID,
		TitleKey:      "filer.cmd_open",
		FallbackTitle: "Open Virtual File Browser",
		Run: func(kern *wb.Kernel) {
			m.OpenBrowserTab(kern)
		},
	})

	if m.cfg.MountSidebar {
		k.RegisterPanel(wb.PanelSpec{
			ID:            "filer.sidebar",
			ModuleID:      ModuleID,
			TitleKey:      "filer.launcher_title",
			FallbackTitle: "Files",
			Slot:          wb.SlotLeft,
			DefaultOpen:   false,
			Order:         30,
			Render:        m.renderCompactSidebar,
		})
	}

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			m.Refresh(kern)
			if m.cfg.AutoOpenTab {
				m.OpenBrowserTab(kern)
			}
		},
	})

	return nil
}

// OpenBrowserTab focuses or creates the primary File Browser workspace tab.
func (m *Module) OpenBrowserTab(k *wb.Kernel) {
	m.Refresh(k)
	if existing := k.FindTabByKind("filer.browser"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "filer-main",
		Kind:      "filer.browser",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("filer.launcher_title", "File Browser")),
		Badge:     "FILES",
		AccentHex: "#38BDF8",
		Closable:  true,
		Render:    m.renderBrowserStudio,
	})
}

func (m *Module) resolveRemoteMount(k *wb.Kernel, id string) (wb.VFSMountInfo, bool) {
	if id == "" || id == "local" {
		return wb.VFSMountInfo{}, false
	}
	for _, mnt := range wb.CollectVFSMounts(k) {
		if mnt.ID == id && mnt.VFS != nil {
			return mnt, true
		}
	}
	return wb.VFSMountInfo{}, false
}

// Refresh reloads entries from the active local or remote VFS mount.
func (m *Module) Refresh(k *wb.Kernel) {
	mountID := m.activeMountSig.Peek()
	curPath := strings.TrimSpace(m.pathSig.Peek())

	if mnt, isRemote := m.resolveRemoteMount(k, mountID); isRemote {
		ctx := context.Background()
		if curPath == "" {
			if pwd, err := mnt.VFS.Pwd(ctx); err == nil && pwd != "" {
				curPath = pwd
				m.pathSig.Set(curPath)
			} else {
				curPath = "/"
				m.pathSig.Set("/")
			}
		}
		list, err := mnt.VFS.ReadDir(ctx, curPath)
		if err != nil {
			if k != nil {
				k.SetStatus("[Filer VFS] " + err.Error())
			}
			return
		}
		sortEntries(list)
		m.entriesSig.Set(list)
		return
	}

	if curPath == "" {
		if wd, err := os.Getwd(); err == nil {
			curPath = wd
		} else {
			curPath = "."
		}
		m.pathSig.Set(curPath)
	}
	dirEntries, err := os.ReadDir(curPath)
	if err != nil {
		if k != nil {
			k.SetStatus("[Filer] " + err.Error())
		}
		return
	}
	out := make([]protocol.FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, iErr := de.Info()
		var sz int64
		var mode os.FileMode
		var modT = infoModTime(info, iErr)
		if iErr == nil && info != nil {
			sz = info.Size()
			mode = info.Mode()
		}
		out = append(out, protocol.FileEntry{
			Name:    de.Name(),
			Path:    filepath.Join(curPath, de.Name()),
			Size:    sz,
			Mode:    mode,
			ModTime: modT,
			IsDir:   de.IsDir(),
		})
	}
	sortEntries(out)
	m.entriesSig.Set(out)
}

func infoModTime(info os.FileInfo, err error) time.Time {
	if err == nil && info != nil {
		return info.ModTime()
	}
	return time.Time{}
}

func sortEntries(list []protocol.FileEntry) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].IsDir != list[j].IsDir {
			return list[i].IsDir
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
}

// SelectEntry navigates into a directory or loads a safe preview of a file.
func (m *Module) SelectEntry(k *wb.Kernel, entry protocol.FileEntry) {
	if entry.IsDir {
		m.pathSig.Set(entry.Path)
		m.selectedSig.Set(nil)
		m.previewSig.Set("")
		m.Refresh(k)
		return
	}
	cp := entry
	m.selectedSig.Set(&cp)
	data, err := m.readEntryHead(k, entry, 8192)
	if err != nil {
		m.previewMetaSig.Set(entry.Name + " — read error")
		m.previewSig.Set(err.Error())
		return
	}
	m.previewMetaSig.Set(fmt.Sprintf("%s (%s)", entry.Name, formatByteSize(entry.Size)))
	if utf8.Valid(data) {
		m.previewSig.Set(string(data))
	} else {
		m.previewSig.Set(hex.Dump(data))
	}
}

func (m *Module) readEntryHead(k *wb.Kernel, entry protocol.FileEntry, maxBytes int64) ([]byte, error) {
	if mnt, isRemote := m.resolveRemoteMount(k, m.activeMountSig.Peek()); isRemote {
		rc, err := mnt.VFS.OpenReader(context.Background(), entry.Path, 0)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, maxBytes))
	}
	f, err := os.Open(entry.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (m *Module) navigateUp(k *wb.Kernel) {
	cur := strings.TrimSpace(m.pathSig.Peek())
	if _, isRemote := m.resolveRemoteMount(k, m.activeMountSig.Peek()); isRemote {
		m.pathSig.Set(path.Dir(cur))
	} else {
		m.pathSig.Set(filepath.Dir(cur))
	}
	m.Refresh(k)
}

func (m *Module) createSubdir(k *wb.Kernel, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	cur := m.pathSig.Peek()
	if mnt, isRemote := m.resolveRemoteMount(k, m.activeMountSig.Peek()); isRemote {
		target := path.Join(cur, name)
		if err := mnt.VFS.MkdirAll(context.Background(), target, 0o755); err != nil {
			k.SetStatus("[Filer] mkdir error: " + err.Error())
			return
		}
	} else {
		target := filepath.Join(cur, name)
		if err := os.MkdirAll(target, 0o755); err != nil {
			k.SetStatus("[Filer] mkdir error: " + err.Error())
			return
		}
	}
	m.newDirSig.Set("")
	m.newDirOpenSig.Set(false)
	m.Refresh(k)
}

func (m *Module) renderBrowserStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Source mount selector strip (Local + any VFSProviderCap mounts!)
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(34),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					curMnt := m.activeMountSig.Get()
					wb.CompactButton(func() string { return k.T("filer.local_fs", "Local FS") }, curMnt == "local", func() {
						m.activeMountSig.Set("local")
						m.pathSig.Set(m.cfg.InitialPath)
						m.Refresh(k)
					})
					for _, mnt := range wb.CollectVFSMounts(k) {
						info := mnt
						wb.CompactButton(info.Label, curMnt == info.ID, func() {
							m.activeMountSig.Set(info.ID)
							m.pathSig.Set(info.RootPath)
							m.Refresh(k)
						})
					}
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					_ = k.ActiveTabID.Get()
					if m.activeMountSig.Get() == "local" {
						if sink, ok := wb.ResolveActiveTerminalSink(k); ok {
							wb.CompactButton("cd in Terminal", false, func() {
								_ = sink.SendTerminalCommand(fmt.Sprintf("cd %q", m.pathSig.Peek()), true)
							})
						}
					}
				})
				wb.CompactButton("+ Folder", false, func() {
					m.newDirOpenSig.Update(func(v bool) bool { return !v })
				})
				wb.CompactButton(func() string { return k.T("filer.refresh", "Refresh") }, false, func() {
					m.Refresh(k)
				})
			})
		})

		// Path & filter bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(36),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			wb.CompactButton("..", false, func() { m.navigateUp(k) })
			wb.StyledInput(m.pathSig, "/path", 0)
			wb.CompactButton("Go", false, func() { m.Refresh(k) })
			wb.StyledInput(m.filterSig, k.TP("filer.filter", "Filter / Search..."), 180)
			wb.CompactButton("Search Tree", false, func() {
				m.runRecursiveSearch(k)
			})
		})

		ui.Show(m.newDirOpenSig, func() {
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(34),
				s.Padding(0, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Accent),
				s.Shrink(0),
			).Children(func() {
				wb.StyledInput(m.newDirSig, "New directory name...", 260)
				wb.PrimaryButton("Create", func() {
					m.createSubdir(k, m.newDirSig.Peek())
				})
			})
		})

		// Main Dual Pane: File Table (left) + File Inspector & Cross-Module Actions (right)
		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.ScrollView().Style(
				s.Width(0),
				s.Grow(3),
				s.MinWidth(180),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(3)).Children(func() {
					ui.Dynamic(func() {
						q := strings.ToLower(strings.TrimSpace(m.filterSig.Get()))
						sel := m.selectedSig.Get()
						for _, entry := range m.entriesSig.Get() {
							en := entry
							if q != "" && !strings.Contains(strings.ToLower(en.Name), q) {
								continue
							}
							isSelected := sel != nil && sel.Path == en.Path
							bg := s.Palette.Surface
							border := s.Palette.Border
							if isSelected {
								bg = s.Palette.SurfaceHover
								border = s.Palette.Accent
							}
							ui.Row().Style(
								s.Width(s.Fill),
								s.Height(28),
								s.Padding(0, 10),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Background(bg),
								s.BorderWidth(1),
								s.BorderColor(border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								m.SelectEntry(k, en)
							}).Children(func() {
								prefix := "[FILE] "
								col := s.Palette.Text
								if en.IsDir {
									prefix = "[DIR]  "
									col = s.Palette.Accent
								}
								ui.Text(prefix + en.Name).Style(
									s.Font("monospace"),
									s.FontSize(11.5),
									s.TextColor(col),
									s.SingleLine(true),
								)
								if !en.IsDir {
									ui.Text(formatByteSize(en.Size)).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.TextColor(s.Palette.TextMuted),
										s.Shrink(0),
									)
								}
							})
						}
					})
				})
			})

			// Right Inspector Pane
			ui.Column().Style(
				s.Width(0),
				s.Grow(2),
				s.MinWidth(180),
				s.MaxWidth(420),
				s.Height(s.Fill),
				s.Padding(12),
				s.Gap(10),
			).Children(func() {
				ui.Dynamic(func() {
					_ = k.CapabilityRevision.Get()
					sel := m.selectedSig.Get()
					if sel == nil {
						ui.Text(k.T("filer.select_hint", "Select any file to preview or inspect.")).Style(
							s.FontSize(11.5),
							s.TextColor(s.Palette.TextMuted),
						)
						return
					}
					ui.Text(func() string { return m.previewMetaSig.Get() }).Style(
						s.FontSize(12),
						s.FontWeight(s.Semibold),
						s.SingleLine(true),
					)

					// Cross-module CryptoServiceCap actions appear automatically when cryptolab is mounted!
					if cryptoSvc, ok := wb.Use[wb.CryptoServiceCap](k); ok {
						ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
							wb.CompactButton("SHA-256", false, func() {
								if data, err := m.readEntryHead(k, *sel, 4*1024*1024); err == nil {
									if sum, dErr := cryptoSvc.ComputeDigestHex("sha256", data); dErr == nil {
										k.SetStatus("SHA-256 (" + sel.Name + "): " + sum)
										m.previewSig.Set("SHA-256:\n" + sum + "\n\n" + m.previewSig.Peek())
									}
								}
							})
							wb.CompactButton("Open in CryptoLab", false, func() {
								if data, err := m.readEntryHead(k, *sel, 512*1024); err == nil {
									cryptoSvc.OpenPayloadInStudio(k, "File:"+sel.Name, data, "")
								}
							})
						})
					}

					ui.TextArea(m.previewSig).Style(
						s.Width(s.Fill),
						s.Height(0),
						s.Grow(1),
						s.Padding(8),
						s.Radius(4),
						s.Font("monospace"),
						s.FontSize(11),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.TextColor(s.Palette.Text),
					)
				})
			})
		})
	})
}

func (m *Module) renderCompactSidebar(k *wb.Kernel) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		wb.SectionHeader(func() string { return k.T("filer.launcher_title", "File Browser") }, func() {
			wb.CompactButton("Open Studio", false, func() { m.OpenBrowserTab(k) })
		})
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(6), s.Gap(3)).Children(func() {
				ui.Dynamic(func() {
					for _, en := range m.entriesSig.Get() {
						item := en
						ui.Text(item.Name).Style(
							s.Font("monospace"),
							s.FontSize(11),
							s.Padding(3, 6),
							s.SingleLine(true),
							s.Cursor(s.CursorPointer),
						).OnClick(func() {
							m.OpenBrowserTab(k)
							m.SelectEntry(k, item)
						})
					}
				})
			})
		})
	})
}

func (m *Module) runRecursiveSearch(k *wb.Kernel) {
	q := strings.TrimSpace(m.filterSig.Peek())
	if q == "" {
		return
	}
	root := m.pathSig.Peek()
	mnt, isRemote := m.resolveRemoteMount(k, m.activeMountSig.Peek())
	k.SpawnTask(ModuleID, "Searching "+q, func(ctx context.Context, report func(int, string)) error {
		report(25, root)
		var hits []vfsops.SearchHit
		var err error
		if isRemote {
			hits, err = vfsops.SearchVFS(ctx, mnt.VFS, root, "*"+q+"*", "", 100)
		} else {
			hits, err = vfsops.SearchLocal(ctx, root, "*"+q+"*", "", 100)
		}
		if err != nil {
			return err
		}
		found := make([]protocol.FileEntry, 0, len(hits))
		for _, h := range hits {
			found = append(found, protocol.FileEntry{
				Name:  filepath.Base(h.FullPath),
				Path:  h.FullPath,
				Size:  h.Size,
				IsDir: h.IsDir,
			})
		}
		k.PostUI(func() {
			m.filterSig.Set("")
			m.entriesSig.Set(found)
			k.SetStatus(fmt.Sprintf("[Filer] Found %d matches for %q", len(found), q))
		})
		return nil
	})
}

func formatByteSize(b int64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (m *Module) Schemes() []string { return []string{"file"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	p := strings.TrimPrefix(rawURI, "file://")
	m.activeMountSig.Set("local")
	m.pathSig.Set(p)
	m.OpenBrowserTab(k)
	return nil
}

func filerCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"filer.launcher_title": "File Browser",
			"filer.launcher_desc":  "Browse local and mounted SFTP/VFS filesystems with live preview.",
			"filer.cmd_open":       "Open Virtual File Browser",
			"filer.local_fs":       "Local FS",
			"filer.refresh":        "Refresh",
			"filer.filter":         "Filter / Search...",
			"filer.select_hint":    "Select any file to preview or inspect.",
		},
		"zh-CN": {
			"filer.launcher_title": "文件浏览器",
			"filer.launcher_desc":  "统一浏览本地目录与已挂载远程 SFTP/VFS 文件系统并支持实时预览。",
			"filer.cmd_open":       "打开虚拟文件浏览器",
			"filer.local_fs":       "本地文件系统",
			"filer.refresh":        "刷新",
			"filer.filter":         "过滤或搜索文件名...",
			"filer.select_hint":    "点击左侧任意文件即可实时预览内容或联动密码学校验。",
		},
		"zh-TW": {
			"filer.launcher_title": "檔案瀏覽器",
			"filer.launcher_desc":  "統一瀏覽本機與已掛載的遠端 SFTP/VFS 檔案系統。",
			"filer.cmd_open":       "開啟虛擬檔案瀏覽器",
			"filer.local_fs":       "本機檔案",
			"filer.refresh":        "重新整理",
			"filer.filter":         "篩選或搜尋...",
			"filer.select_hint":    "選取任一檔案以即時預覽。",
		},
		"ja": {
			"filer.launcher_title": "ファイルブラウザ",
			"filer.launcher_desc":  "ローカルおよびマウント済み SFTP/VFS を閲覧・プレビューします。",
			"filer.cmd_open":       "ファイルブラウザを開く",
			"filer.local_fs":       "ローカルFS",
			"filer.refresh":        "更新",
			"filer.filter":         "フィルタ / 検索...",
			"filer.select_hint":    "ファイルを選択してプレビューします。",
		},
	}
}
