// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file unified_hubs_v220.go
 * @brief Shared unified modal chrome (header with Maximize/Restore toggle + bottom-right drag-to-resize grip +
 *        solid-accent segmented tab bar) and zero-fragmentation in-place tabbed studio controllers for
 *        SSH Security & Keyring Center (4 tabs including in-place ~/.ssh/config scanner), File Transfer/Sync/Rsync,
 *        and Data Backup/Migration.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/migration"
	"myterm/pkg/vault"
)

// UnifiedStudioTabItem defines one tab inside a unified segmented studio tab bar.
type UnifiedStudioTabItem struct {
	ID      string
	Key     string
	LabelFn func() string
}

// StudioWindowFrame tracks interactive Maximize/Restore and mouse drag-resize dimensions for a studio dialog.
type StudioWindowFrame struct {
	Maximized *ui.Signal[bool]
	Width     *ui.Signal[float32]
	Height    *ui.Signal[float32]

	dragActive bool
	startX     float32
	startY     float32
	origW      float32
	origH      float32
}

var studioFramesMu sync.Mutex
var studioFramesMap = make(map[string]*StudioWindowFrame)

func studioFrameBucketKey(app *AppState, frameKey string) string {
	return fmt.Sprintf("%p::%s", app, frameKey)
}

// CanonicalStudioFrameKey maps multi-tab unified studio header keys onto a single shared window geometry
// so switching tabs inside a unified center never causes the dialog to jump in width or height.
func CanonicalStudioFrameKey(titleKey string) string {
	switch titleKey {
	case "sshcenter.title", "kr.title", "sshkey.title", "hostkey.mgr_title":
		return "studio:sshcenter"
	case "xfercenter.title", "xfer.title", "rsync.title", "fileradv.dir_sync", "fileradv.search_files":
		return "studio:xfercenter"
	case "pb.center_title", "pb.title", "batch.title", "expect.title":
		return "studio:automation"
	default:
		return "studio:" + titleKey
	}
}

// GetStudioWindowFrame returns the reactive Maximize + Width/Height frame controller for frameKey.
func GetStudioWindowFrame(app *AppState, frameKey string, defaultW, defaultH float32) *StudioWindowFrame {
	canon := CanonicalStudioFrameKey(frameKey)
	k := studioFrameBucketKey(app, canon)
	studioFramesMu.Lock()
	defer studioFramesMu.Unlock()
	if f, ok := studioFramesMap[k]; ok {
		if defaultW > 0 && f.Width.Peek() <= 0 {
			f.Width.Set(defaultW)
		}
		if defaultH > 0 && f.Height.Peek() <= 0 {
			f.Height.Set(defaultH)
		}
		return f
	}
	f := &StudioWindowFrame{
		Maximized: ui.NewSignal(false),
		Width:     ui.NewSignal(defaultW),
		Height:    ui.NewSignal(defaultH),
	}
	studioFramesMap[k] = f
	return f
}

// ApplyResizableStudioPanelStyle applies responsive width/height, 1-click Maximize/Restore support, and clean studio chrome to panel.
func ApplyResizableStudioPanelStyle(app *AppState, panel ui.Element, frameKey string, defaultW, defaultH float32) *StudioWindowFrame {
	f := GetStudioWindowFrame(app, frameKey, defaultW, defaultH)
	panel.Role(ui.RoleDialog).Style(
		s.MinWidth(320),
		s.MaxWidth(s.Percent(96)),
		s.MaxHeight(s.Percent(94)),
		s.MinHeight(0),
		s.Padding(14, 18),
		s.Radius(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.Overflow(s.Clip),
		s.Dynamic(func() s.Attr {
			if f.Maximized.Get() {
				return s.Width(s.Percent(96))
			}
			w := f.Width.Get()
			if w <= 0 {
				w = defaultW
			}
			return s.Width(w)
		}),
	)
	if defaultH > 0 {
		panel.Style(s.Dynamic(func() s.Attr {
			if f.Maximized.Get() {
				return s.Height(s.Percent(94))
			}
			h := f.Height.Get()
			if h <= 0 {
				h = defaultH
			}
			return s.Height(h)
		}))
	} else {
		panel.Style(s.Dynamic(func() s.Attr {
			if f.Maximized.Get() {
				return s.Height(s.Percent(94))
			}
			if h := f.Height.Get(); h > 240 {
				return s.Height(h)
			}
			return s.Height(s.Auto)
		}))
	}
	return f
}

// RenderStudioResizeCornerGrip is intentionally a no-op so pop-up dialogs stay cleanly proportioned
// without exposing a free-drag resize handle that can desync inner panel heights.
func RenderStudioResizeCornerGrip(_ *AppState, _ string, _, _ float32) {}

// RenderStudioMaximizeIconButton renders a standalone Maximize/Restore toggle icon button for custom modal headers.
func RenderStudioMaximizeIconButton(app *AppState, frameKey string, defaultW, defaultH float32) {
	f := GetStudioWindowFrame(app, frameKey, defaultW, defaultH)
	ui.Dynamic(func() {
		isMax := f.Maximized.Get()
		ic := IconMaximize
		tip := app.TP("dialog.maximize_tip")
		if isMax {
			ic = IconWinRestore
			tip = app.TP("dialog.restore_tip")
		}
		GhostIconButton(ic, tip, isMax, func() {
			f.Maximized.Update(func(v bool) bool { return !v })
		})
	})
}

// RenderStudioHeaderRightControls renders paired Maximize/Restore + Close buttons for compact dialogs.
func RenderStudioHeaderRightControls(app *AppState, frameKey string, defaultW, defaultH float32, closeTip string, onClose func()) {
	ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
		RenderStudioMaximizeIconButton(app, frameKey, defaultW, defaultH)
		GhostIconButton(IconClose, closeTip, false, func() {
			if onClose != nil {
				onClose()
			}
		})
	})
}

// RenderUnifiedStudioHeader renders the standardized modal header row with Maximize/Restore and Close buttons.
func RenderUnifiedStudioHeader(app *AppState, icon *ui.SVG, titleKey, subtitleKey string, extraRight func(), onClose func()) {
	f := GetStudioWindowFrame(app, titleKey, 0, 0)
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
			if icon != nil {
				ui.Icon(icon).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
			}
			ui.Text(func() string {
				txt := app.T(titleKey)
				if titleKey == "about.dialog_title" && app != nil && app.IsModularSubset() {
					return strings.ReplaceAll(txt, "myterm", app.BrandTitle())
				}
				return txt
			}).
				Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true))
			if subtitleKey != "" {
				InfoHelpPopover(app, func() string { return app.T(subtitleKey) })
			}
		})
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
			if extraRight != nil {
				extraRight()
			}
			ui.Dynamic(func() {
				isMax := f.Maximized.Get()
				ic := IconMaximize
				tip := app.TP("dialog.maximize_tip")
				if isMax {
					ic = IconWinRestore
					tip = app.TP("dialog.restore_tip")
				}
				GhostIconButton(ic, tip, isMax, func() {
					f.Maximized.Update(func(v bool) bool { return !v })
				})
			})
			GhostIconButton(IconClose, app.TP("conn.close"), false, func() {
				if onClose != nil {
					onClose()
				}
			})
		})
	})
}

// RenderUnifiedStudioTabBar renders the standardized equal-width solid-Accent segmented tab bar.
func RenderUnifiedStudioTabBar(app *AppState, activeID string, tabs []UnifiedStudioTabItem, onSelect func(id string)) {
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		ui.Row().Style(
			s.Gap(4),
			s.Padding(3),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			for _, item := range tabs {
				tItem := item
				isAct := activeID == tItem.ID
				bg := s.Transparent
				fg := s.Palette.TextMuted
				if isAct {
					bg = s.Palette.Accent
					fg = s.Hex("#ffffff")
				}
				lbl := ""
				if tItem.LabelFn != nil {
					lbl = tItem.LabelFn()
				} else {
					lbl = app.T(tItem.Key)
				}
				ui.ButtonBase().
					OnClick(func() {
						if !isAct && onSelect != nil {
							onSelect(tItem.ID)
						}
					}).
					Style(
						s.Grow(1),
						s.Basis(0),
						s.Height(28),
						s.Padding(0, 8),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.Background(bg),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Text(lbl).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(fg), s.SingleLine(true))
					})
			}
		})
	})
}

// RenderSignalSegmentedTabBar binds a *ui.Signal[string] directly to the standardized segmented tab bar.
func RenderSignalSegmentedTabBar(app *AppState, sig *ui.Signal[string], tabs []UnifiedStudioTabItem) {
	ui.Dynamic(func() {
		cur := sig.Get()
		RenderUnifiedStudioTabBar(app, cur, tabs, func(next string) {
			sig.Set(next)
		})
	})
}

// ============================================================================
// 1. Unified 4-Tab SSH Security, Known Hosts, ~/.ssh/config & Keyring Center
// ============================================================================

const (
	SSHCenterTabKeys       = "keys"
	SSHCenterTabKnownHosts = "known_hosts"
	SSHCenterTabConfig     = "ssh_config"
	SSHCenterTabKeyring    = "keyring"
)

// SwitchSSHSecurityCenterTab transitions seamlessly in-place among all 4 tabs of the SSH Security & Keyring Center
// with zero modal jump and shared window geometry.
func (a *AppState) SwitchSSHSecurityCenterTab(target string) {
	if a == nil {
		return
	}
	aux := getV220Aux(a)
	if a.SSHKeyMgr != nil && target != SSHCenterTabKeys {
		a.SSHKeyMgr.Open.Set(false)
	}
	if a.HostKeyUI != nil && target != SSHCenterTabKnownHosts {
		a.HostKeyUI.ManagerOpen.Set(false)
	}
	if target != SSHCenterTabConfig {
		aux.sshCfgTabOpen.Set(false)
	}
	if target != SSHCenterTabKeyring {
		a.KeyringState().Open.Set(false)
	}

	switch target {
	case SSHCenterTabKnownHosts:
		a.OpenKnownHostsManager()
	case SSHCenterTabConfig:
		a.OpenInPlaceSSHConfigTab()
	case SSHCenterTabKeyring:
		a.OpenKeyringStudio("vaults")
	default:
		a.OpenSSHKeyManager()
	}
}

// CloseSSHSecurityCenter closes all tabs of the unified SSH Security & Keyring Center cleanly.
func (a *AppState) CloseSSHSecurityCenter() {
	if a == nil {
		return
	}
	if a.SSHKeyMgr != nil {
		a.SSHKeyMgr.Open.Set(false)
	}
	if a.HostKeyUI != nil {
		a.HostKeyUI.ManagerOpen.Set(false)
	}
	getV220Aux(a).sshCfgTabOpen.Set(false)
	a.KeyringState().Open.Set(false)
}

// RenderSSHSecurityCenterHeader renders the shared title bar and 4-tab switcher for SSH Security & Keyring Center.
func RenderSSHSecurityCenterHeader(app *AppState, activeTab string) {
	RenderSSHSecurityCenterHeaderWithExtra(app, activeTab, nil, func() {
		app.CloseSSHSecurityCenter()
	})
}

// RenderSSHSecurityCenterHeaderWithClose renders the shared 4-tab SSH Security & Keyring header with custom close hook.
func RenderSSHSecurityCenterHeaderWithClose(app *AppState, activeTab string, onClose func()) {
	RenderSSHSecurityCenterHeaderWithExtra(app, activeTab, nil, onClose)
}

// RenderSSHSecurityCenterHeaderWithExtra renders the shared 4-tab SSH Security & Keyring header with optional right actions.
func RenderSSHSecurityCenterHeaderWithExtra(app *AppState, activeTab string, extraRight func(), onClose func()) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		titleKey, subKey := "sshcenter.title", "sshcenter.subtitle"
		if app != nil && !app.HasFeature(FeatRemote) {
			titleKey, subKey = "kr.title", "kr.subtitle"
		}
		RenderUnifiedStudioHeader(app, IconShield, titleKey, subKey, extraRight, onClose)
		if app == nil || app.HasFeature(FeatRemote) {
			tabs := []UnifiedStudioTabItem{
				{ID: SSHCenterTabKeys, Key: "sshcenter.tab_keys"},
				{ID: SSHCenterTabKnownHosts, Key: "sshcenter.tab_known_hosts"},
				{ID: SSHCenterTabConfig, Key: "sshcenter.tab_ssh_config"},
			}
			if app == nil || app.HasFeature(FeatKeePass) {
				tabs = append(tabs, UnifiedStudioTabItem{ID: SSHCenterTabKeyring, Key: "sshcenter.tab_keyring"})
			}
			RenderUnifiedStudioTabBar(app, activeTab, tabs, func(next string) {
				app.SwitchSSHSecurityCenterTab(next)
			})
		}
	})
}

// OpenInPlaceSSHConfigTab opens Tab 3 (`~/.ssh/config` scanner & importer) strictly inside the SSH Security & Keyring Center.
func (a *AppState) OpenInPlaceSSHConfigTab() {
	if a == nil {
		return
	}
	aux := getV220Aux(a)
	if strings.TrimSpace(aux.sshCfgPath.Peek()) == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			aux.sshCfgPath.Set(filepath.Join(home, ".ssh", "config"))
		}
	}
	a.RefreshInPlaceSSHConfigPreview()
	aux.sshCfgTabOpen.Set(true)
}

// RefreshInPlaceSSHConfigPreview parses the selected OpenSSH config file into the in-place Tab 3 preview table.
func (a *AppState) RefreshInPlaceSSHConfigPreview() {
	if a == nil {
		return
	}
	aux := getV220Aux(a)
	cfgPath := strings.TrimSpace(aux.sshCfgPath.Peek())
	if cfgPath == "" {
		aux.sshCfgStatus.Set(a.TP("sshcfg_tab.empty_path"))
		aux.sshCfgItems.Set(nil)
		return
	}
	st, err := os.Stat(cfgPath)
	if err != nil || st.IsDir() {
		aux.sshCfgStatus.Set(a.TP("sshcfg_tab.not_found") + ": " + cfgPath)
		aux.sshCfgItems.Set(nil)
		return
	}
	_, list, pErr := migration.ImportFile(cfgPath, migration.FormatOpenSSH)
	if pErr != nil {
		aux.sshCfgStatus.Set(pErr.Error())
		aux.sshCfgItems.Set(nil)
		return
	}
	aux.sshCfgItems.Set(list)
	aux.sshCfgStatus.Set(fmt.Sprintf(a.TP("sshcfg_tab.found_fmt"), len(list), cfgPath))
}

func importSingleSSHConfigItem(app *AppState, item migration.ImportedSession) bool {
	if app == nil || strings.TrimSpace(item.URI) == "" {
		return false
	}
	curBMs := append([]Bookmark(nil), app.Bookmarks.Peek()...)
	fld := strings.Trim(strings.TrimSpace(item.Folder), "/")
	if fld != "" {
		fld = app.CreateBookmarkFolder(fld)
	}
	for idx, bm := range curBMs {
		if bm.URI == item.URI {
			return false
		}
		if NormalizeFolderPath(bm.Folder) == NormalizeFolderPath(fld) && strings.EqualFold(bm.Name, item.Name) {
			curBMs[idx].URI = item.URI
			if len(item.Forwards) > 0 {
				var fwSpecs []vault.StoredPortForwardSpec
				for _, fw := range item.Forwards {
					fwSpecs = append(fwSpecs, vault.StoredPortForwardSpec{
						Type:       fw.Type,
						BindAddr:   fw.BindAddr,
						TargetAddr: fw.TargetAddr,
					})
				}
				curBMs[idx].Forwards = fwSpecs
			}
			app.Bookmarks.Set(curBMs)
			_ = app.SaveVault()
			return true
		}
	}
	fam := FamilyForURI(item.URI)
	var fwSpecs []vault.StoredPortForwardSpec
	for _, fw := range item.Forwards {
		fwSpecs = append(fwSpecs, vault.StoredPortForwardSpec{
			Type:       fw.Type,
			BindAddr:   fw.BindAddr,
			TargetAddr: fw.TargetAddr,
		})
	}
	curBMs = append(curBMs, Bookmark{
		ID:          fmt.Sprintf("bm-sshcfg-%d", time.Now().UnixNano()),
		Name:        item.Name,
		URI:         item.URI,
		Folder:      fld,
		BadgeHex:    FamilyBadgeHex(fam),
		DefaultMode: CapabilitiesForURI(item.URI).DefaultView,
		Forwards:    fwSpecs,
	})
	app.Bookmarks.Set(curBMs)
	_ = app.SaveVault()
	return true
}

// RenderSSHConfigCenterTabDialog mounts Tab 3 (Tab 3: in-place ~/.ssh/config scanner) inside the exact same 1140px resizable SSH Center shell.
func RenderSSHConfigCenterTabDialog(app *AppState) {
	if app == nil {
		return
	}
	aux := getV220Aux(app)

	ui.DialogBase(aux.sshCfgTabOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "sshcenter.title", 1140, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			RenderSSHSecurityCenterHeader(app, SSHCenterTabConfig)

			// Path Selector + Rescan + Import All + Open External Migration Center Bridge
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Box().Style(s.Grow(1), s.MinWidth(260)).Children(func() {
					RenderFileDropAndBrowseField(app, aux.sshCfgPath, PickerOpenFile, "", nil, nil, func(picked string) {
						aux.sshCfgPath.Set(picked)
						app.RefreshInPlaceSSHConfigPreview()
					})
				})
				ui.Button(func() string { return app.T("ui.refresh") }).OnClick(func() {
					app.RefreshInPlaceSSHConfigPreview()
				})
				ui.PrimaryButton(func() string { return app.T("sshcfg_tab.import_all_btn") }).OnClick(func() {
					items := aux.sshCfgItems.Peek()
					added := 0
					for _, it := range items {
						if importSingleSSHConfigItem(app, it) {
							added++
						}
					}
					msg := fmt.Sprintf(app.TP("sshcfg_tab.imported_fmt"), added, len(items)-added)
					aux.sshCfgStatus.Set(msg)
					app.StatusBanner.Set(msg)
				})
				GhostPillButton(app.T("sshcfg_tab.other_formats_btn"), app.TP("mig.title"), false, func() {
					app.CloseSSHSecurityCenter()
					app.OpenSessionMigrationModal()
				})
			})

			ui.Dynamic(func() {
				stTxt := aux.sshCfgStatus.Get()
				if stTxt != "" {
					ui.Text(stTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
				}
			})

			// In-place parsed OpenSSH Host Entries List (matching height & style of Tabs 1, 2, 4)
			ui.ScrollView().Style(
				s.Grow(1),
				s.MinHeight(430),
				s.Width(s.Fill),
				s.Padding(8, 10, 8, 8),
				s.Radius(5),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					list := aux.sshCfgItems.Get()
					if len(list) == 0 {
						ui.Column().Style(s.Padding(36, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("sshcfg_tab.empty_hosts")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
						})
						return
					}
					ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
						for _, rowItem := range list {
							it := rowItem
							ui.Row().Style(
								s.Justify(s.SpaceBetween),
								s.Align(s.Center),
								s.Gap(10),
								s.Padding(7, 10),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
									ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
										ui.Text(it.Name).Style(s.FontSize(12), s.FontWeight(s.Bold), s.SingleLine(true))
										if it.Folder != "" {
											ui.Text("[" + it.Folder + "]").Style(s.FontSize(10.5), s.TextColor(s.Palette.Accent))
										}
									})
									ui.Text(it.URI).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
									ui.Button(app.T("sshcfg_tab.import_one")).OnClick(func() {
										if importSingleSSHConfigItem(app, it) {
											aux.sshCfgStatus.Set(app.TP("sshcfg_tab.imported_one") + ": " + it.Name)
										} else {
											aux.sshCfgStatus.Set(app.TP("sshcfg_tab.already_exists") + ": " + it.Name)
										}
									})
									ui.PrimaryButton(app.T("sshcfg_tab.connect_one")).OnClick(func() {
										app.CloseSSHSecurityCenter()
										caps := CapabilitiesForURI(it.URI)
										app.OpenProtocolSessionAsync(it.Name, it.URI, FamilyBadgeHex(FamilyForURI(it.URI)), caps.DefaultView, nil, nil)
									})
								})
							})
						}
					})
				})
			})

			RenderStudioResizeCornerGrip(app, "sshcenter.title", 1140, 0)
		})
	})
}

// OpenSSHConfigMigrationPreview loads ~/.ssh/config into the standalone Session Migration Center when explicitly requested from Migration UI.
func (a *AppState) OpenSSHConfigMigrationPreview() {
	if a == nil || a.MigrationUI == nil {
		return
	}
	SetMigrationCenterTab(a, "import")
	a.MigrationUI.Format.Set(string(migration.FormatOpenSSH))
	a.MigrationUI.RawContent.Set("")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cfgPath := filepath.Join(home, ".ssh", "config")
		if st, sErr := os.Stat(cfgPath); sErr == nil && !st.IsDir() {
			a.MigrationUI.FilePath.Set(cfgPath)
			_, _ = a.PreviewSessionMigration()
		}
	}
	a.MigrationUI.Open.Set(true)
}

// ============================================================================
// 2. Unified File Transfer, Directory Sync, Rsync & Search Center
// ============================================================================

const (
	XferCenterTabTasks   = "tasks"
	XferCenterTabWatches = "watches"
	XferCenterTabDirSync = "dirsync"
	XferCenterTabRsync   = "rsync"
	XferCenterTabSearch  = "search"
)

// SwitchTransferSyncCenterTab transitions seamlessly in-place among Transfer Queue, Watches, Dir Sync, Rsync, and File Search.
func (a *AppState) SwitchTransferSyncCenterTab(target string) {
	if a == nil {
		return
	}
	if a.XferUI != nil && target != XferCenterTabTasks && target != XferCenterTabWatches {
		a.XferUI.Open.Set(false)
	}
	if a.FilerAdv != nil {
		if target != XferCenterTabDirSync {
			a.FilerAdv.SyncOpen.Set(false)
		}
		if target != XferCenterTabSearch {
			a.FilerAdv.SearchOpen.Set(false)
		}
	}
	if a.RsyncUI != nil && target != XferCenterTabRsync {
		a.RsyncUI.Open.Set(false)
	}
	switch target {
	case XferCenterTabWatches:
		a.OpenTransferQueueDialog("watches")
	case XferCenterTabDirSync:
		a.OpenDirectorySyncModal()
	case XferCenterTabRsync:
		a.OpenRsyncModal(a.ActiveTab())
	case XferCenterTabSearch:
		a.OpenFilerSearchModal()
	default:
		a.OpenTransferQueueDialog("tasks")
	}
}

// CloseTransferSyncCenter closes any open tab of the unified File Transfer & Sync Center.
func (a *AppState) CloseTransferSyncCenter() {
	if a == nil {
		return
	}
	if a.XferUI != nil {
		a.XferUI.Open.Set(false)
	}
	if a.FilerAdv != nil {
		a.FilerAdv.SyncOpen.Set(false)
		a.FilerAdv.SearchOpen.Set(false)
	}
	if a.RsyncUI != nil {
		a.RsyncUI.Open.Set(false)
	}
}

// RenderTransferSyncCenterHeader renders the shared title bar and 5-tab navigation strip for File Transfer & Sync Center.
func RenderTransferSyncCenterHeader(app *AppState, activeTab string) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		RenderUnifiedStudioHeader(app, IconFolder, "xfercenter.title", "xfercenter.subtitle", nil, func() {
			app.CloseTransferSyncCenter()
		})
		RenderUnifiedStudioTabBar(app, activeTab, []UnifiedStudioTabItem{
			{
				ID: XferCenterTabTasks,
				LabelFn: func() string {
					n := 0
					if app.XferUI != nil {
						n = len(app.XferUI.Tasks.Get())
					}
					return fmt.Sprintf("%s (%d)", app.T("xfercenter.tab_tasks"), n)
				},
			},
			{
				ID: XferCenterTabWatches,
				LabelFn: func() string {
					n := 0
					if app.XferUI != nil {
						n = len(app.XferUI.Watches.Get())
					}
					return fmt.Sprintf("%s (%d)", app.T("xfercenter.tab_watches"), n)
				},
			},
			{ID: XferCenterTabDirSync, Key: "xfercenter.tab_dirsync"},
			{ID: XferCenterTabRsync, Key: "xfercenter.tab_rsync"},
			{ID: XferCenterTabSearch, Key: "xfercenter.tab_search"},
		}, func(next string) {
			app.SwitchTransferSyncCenterTab(next)
		})
	})
}

// ============================================================================
// 3. Per-App Visual Builder Auxiliary UI State Registry
// ============================================================================

type v220AuxUIState struct {
	migTab         *ui.Signal[string] // "import" | "backup"
	migShowPaste   *ui.Signal[bool]
	sshCfgTabOpen  *ui.Signal[bool]
	sshCfgPath     *ui.Signal[string]
	sshCfgStatus   *ui.Signal[string]
	sshCfgItems    *ui.Signal[[]migration.ImportedSession]
	themeSelSlot   *ui.Signal[int] // -1 = none, 0..15 = ANSI slot
	themeShowRaw   *ui.Signal[bool]
	keyRecordingID *ui.Signal[string]
	cronMin        *ui.Signal[string]
	cronHour       *ui.Signal[string]
	cronDom        *ui.Signal[string]
	cronMon        *ui.Signal[string]
	cronDow        *ui.Signal[string]
	cronCmd        *ui.Signal[string]
	relayHopProto  *ui.Signal[string]
	relayHopAddr   *ui.Signal[string]
	bridgeShowURI  *ui.Signal[bool]
}

var appV220AuxMap sync.Map // map[*AppState]*v220AuxUIState

func newV220AuxState() *v220AuxUIState {
	return &v220AuxUIState{
		migTab:         ui.NewSignal("import"),
		migShowPaste:   ui.NewSignal(false),
		sshCfgTabOpen:  ui.NewSignal(false),
		sshCfgPath:     ui.NewSignal(""),
		sshCfgStatus:   ui.NewSignal(""),
		sshCfgItems:    ui.NewSignalFunc([]migration.ImportedSession(nil), nil),
		themeSelSlot:   ui.NewSignal(0),
		themeShowRaw:   ui.NewSignal(false),
		keyRecordingID: ui.NewSignal(""),
		cronMin:        ui.NewSignal("*/15"),
		cronHour:       ui.NewSignal("*"),
		cronDom:        ui.NewSignal("*"),
	cronMon:        ui.NewSignal("*"),
		cronDow:        ui.NewSignal("*"),
		cronCmd:        ui.NewSignal(""),
		relayHopProto:  ui.NewSignal("socks5"),
		relayHopAddr:   ui.NewSignal("127.0.0.1:1081"),
		bridgeShowURI:  ui.NewSignal(false),
	}
}

func hasV220Aux(app *AppState) bool {
	if app == nil {
		return false
	}
	_, ok := appV220AuxMap.Load(app)
	return ok
}

func isV220SSHCfgTabOpenPeek(app *AppState) bool {
	if app == nil {
		return false
	}
	if v, ok := appV220AuxMap.Load(app); ok {
		return v.(*v220AuxUIState).sshCfgTabOpen.Peek()
	}
	return false
}

func getV220Aux(app *AppState) *v220AuxUIState {
	if app == nil {
		return newV220AuxState()
	}
	if existing, ok := appV220AuxMap.Load(app); ok {
		return existing.(*v220AuxUIState)
	}
	created := newV220AuxState()
	actual, loaded := appV220AuxMap.LoadOrStore(app, created)
	if !loaded {
		app.bumpLazyStudiosRev()
	}
	return actual.(*v220AuxUIState)
}

// SetMigrationCenterTab switches the active tab ("import" | "backup") on the Data Backup & Session Migration Center.
func SetMigrationCenterTab(app *AppState, tab string) {
	getV220Aux(app).migTab.Set(strings.TrimSpace(tab))
}
