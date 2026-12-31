// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file migration_diff_view.go
 * @brief Built-in Vault SSH Agent UI controls & ForwardAgent approval hook, Multi-Format Session Migration Wizard,
 *        and Side-by-Side Myers Text Diff Viewer for Filer Sync, Code Editor, and Batch Runner.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/migration"
	"myterm/pkg/sysfallback"
	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
	"myterm/pkg/textdiff"
	"myterm/pkg/vault"
)

// --- 1. Built-In Vault SSH Agent Workbench Binding ---

// BindBuiltinSSHAgentApproval wires the interactive UI sign-confirmation dialog onto DefaultVaultAgent()
// so remote ForwardAgent (`auth-agent@openssh.com`) signature requests require explicit user approval.
func (a *AppState) BindBuiltinSSHAgentApproval() {
	if a == nil {
		return
	}
	va := sshagent.DefaultVaultAgent()
	va.SetSignApprovalCallback(func(ctx context.Context, req sshagent.SignApprovalRequest) (bool, error) {
		instruction := fmt.Sprintf("Remote host %s is requesting a signature from forwarded SSH key %s (%s %s).",
			req.RemoteTarget, req.KeyComment, req.KeyType, req.KeyFingerprint)
		ans, err := a.PromptSSHAuthChallenge(ctx, protocol.AuthPromptRequest{
			Kind:        "agent-sign",
			Target:      req.RemoteTarget,
			User:        req.KeyComment,
			Instruction: instruction,
			Questions: []protocol.AuthPromptQuestion{
				{
					Prompt:       "Approve forwarded signature? (yes / no):",
					Echo:         true,
					DefaultValue: "yes",
				},
			},
		})
		if err != nil || len(ans) == 0 {
			return false, err
		}
		v := strings.ToLower(strings.TrimSpace(ans[0]))
		return v == "yes" || v == "y" || v == "ok" || v == "approve" || v == "true" || v == "1", nil
	})
}

// UnlockKeyIntoBuiltinAgent loads a private key from disk into DefaultVaultAgent() in RAM.
func (a *AppState) UnlockKeyIntoBuiltinAgent(privPath, passphrase string) (string, error) {
	va := sshagent.DefaultVaultAgent()
	fp, err := va.LoadPrivateKeyFile(privPath, []byte(passphrase))
	if err != nil {
		return "", err
	}
	if a != nil {
		cnt := va.Count()
		a.RunOnUI(func() {
			if a.AgentRev != nil {
				a.AgentRev.Update(func(v int) int { return v + 1 })
			}
			a.StatusBanner.Set(fmt.Sprintf("Loaded key into built-in SSH Agent (%s, total: %d)", fp, cnt))
		})
	}
	return fp, nil
}

// PurgeBuiltinSSHAgent wipes all unlocked private keys from DefaultVaultAgent() (invoked manually or on LockWorkspaceNow).
func (a *AppState) PurgeBuiltinSSHAgent() {
	_ = sshagent.DefaultVaultAgent().PurgeAll()
	if a != nil && a.AgentRev != nil {
		a.AgentRev.Update(func(v int) int { return v + 1 })
	}
}

// --- 2. Multi-Format Session Migration Wizard ---

// SessionMigrationUIState holds reactive state for the Multi-Format Session Migration Wizard modal.
type SessionMigrationUIState struct {
	Open       *ui.Signal[bool]
	Format     *ui.Signal[string]
	FilePath   *ui.Signal[string]
	RawContent *ui.Signal[string]
	Preview    *ui.Signal[[]migration.ImportedSession]
	Detected   *ui.Signal[string]
	StatusText *ui.Signal[string]
}

// NewSessionMigrationUIState initializes reactive state for the Session Migration Wizard.
func NewSessionMigrationUIState() *SessionMigrationUIState {
	return &SessionMigrationUIState{
		Open:       ui.NewSignal(false),
		Format:     ui.NewSignal(string(migration.FormatAuto)),
		FilePath:   ui.NewSignal(""),
		RawContent: ui.NewSignal(""),
		Preview:    ui.NewSignalFunc([]migration.ImportedSession{}, nil),
		Detected:   ui.NewSignal(""),
		StatusText: ui.NewSignal(""),
	}
}

// OpenSessionMigrationModal opens the multi-format session importer dialog.
func (a *AppState) OpenSessionMigrationModal() {
	if a == nil || a.MigrationUI == nil {
		return
	}
	a.MigrationUI.StatusText.Set("")
	a.MigrationUI.Open.Set(true)
}

// PreviewSessionMigration parses either `MigrationUI.RawContent` or `MigrationUI.FilePath` and populates the preview list.
func (a *AppState) PreviewSessionMigration() ([]migration.ImportedSession, error) {
	if a == nil || a.MigrationUI == nil {
		return nil, fmt.Errorf("migration wizard unavailable")
	}
	st := a.MigrationUI
	fmtKind := migration.FormatKind(strings.TrimSpace(st.Format.Peek()))
	fp := strings.TrimSpace(st.FilePath.Peek())
	raw := strings.TrimSpace(st.RawContent.Peek())

	var detected migration.FormatKind
	var list []migration.ImportedSession
	var err error
	if raw != "" {
		detected, list, err = migration.DetectAndImport(filepath.Base(fp), raw, fmtKind)
	} else if fp != "" {
		detected, list, err = migration.ImportFile(fp, fmtKind)
	} else {
		err = fmt.Errorf("paste session config text or specify a file path first")
	}
	if err != nil {
		st.StatusText.Set("Parse error: " + err.Error())
		return nil, err
	}
	st.Detected.Set(string(detected))
	st.Preview.Set(list)
	fmtLabel := a.TP("mig.fmt_" + string(detected))
	if fmtLabel == "" || strings.HasPrefix(fmtLabel, "mig.fmt_") {
		fmtLabel = strings.ToUpper(string(detected))
	}
	st.StatusText.Set(fmt.Sprintf(a.TP("mig.status_detected"), fmtLabel, len(list)))
	return list, nil
}

// CommitSessionMigration imports all previewed (or newly parsed) sessions into Bookmarks & ExplorerFolders without duplicates.
func (a *AppState) CommitSessionMigration() (int, error) {
	if a == nil || a.MigrationUI == nil {
		return 0, fmt.Errorf("migration wizard unavailable")
	}
	list := a.MigrationUI.Preview.Peek()
	if len(list) == 0 {
		var err error
		list, err = a.PreviewSessionMigration()
		if err != nil {
			return 0, err
		}
	}

	curBMs := append([]Bookmark(nil), a.Bookmarks.Peek()...)
	seenURI := make(map[string]bool, len(curBMs))
	for _, bm := range curBMs {
		seenURI[bm.URI] = true
	}

	added := 0
	nowNano := time.Now().UnixNano()
	for i, item := range list {
		if strings.TrimSpace(item.URI) == "" || seenURI[item.URI] {
			continue
		}
		seenURI[item.URI] = true
		fld := strings.Trim(strings.TrimSpace(item.Folder), "/")
		if fld != "" {
			fld = a.CreateBookmarkFolder(fld)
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
			ID:          fmt.Sprintf("bm-mig-%d-%d", nowNano, i),
			Name:        item.Name,
			URI:         item.URI,
			Folder:      fld,
			BadgeHex:    FamilyBadgeHex(fam),
			DefaultMode: CapabilitiesForURI(item.URI).DefaultView,
			Forwards:    fwSpecs,
		})
		added++
	}

	if added > 0 {
		a.Bookmarks.Set(curBMs)
		_ = a.SaveVault()
	}
	msg := fmt.Sprintf(a.TP("mig.status_imported"), added, len(list)-added)
	a.MigrationUI.StatusText.Set(msg)
	a.StatusBanner.Set(msg)
	return added, nil
}

// ExportBookmarksToCSV exports all current saved bookmarks to a portable CSV host inventory file.
func (a *AppState) ExportBookmarksToCSV(explicitDest string) (string, error) {
	if a == nil {
		return "", fmt.Errorf("app unavailable")
	}
	var items []migration.ImportedSession
	for _, bm := range a.Bookmarks.Peek() {
		items = append(items, migration.ImportedSession{
			Name:   bm.Name,
			Folder: bm.Folder,
			Scheme: ExtractURIScheme(bm.URI),
			URI:    bm.URI,
		})
	}
	raw, err := migration.ExportCSVInventory(items)
	if err != nil {
		return "", err
	}
	dest := strings.TrimSpace(explicitDest)
	if dest == "" {
		dest = filepath.Join(a.defaultExportDir(), fmt.Sprintf("myterm-bookmarks-%s.csv", time.Now().Format("20060102-150405")))
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, raw, 0600); err != nil {
		return "", err
	}
	if a.MigrationUI != nil {
		a.MigrationUI.StatusText.Set("Exported CSV inventory -> " + dest)
	}
	a.StatusBanner.Set("Exported bookmarks CSV -> " + dest)
	return dest, nil
}

// RenderSessionMigrationDialog mounts the Unified Data Backup & Session Migration Center dialog.
func RenderSessionMigrationDialog(app *AppState) {
	if app == nil || app.MigrationUI == nil {
		return
	}
	st := app.MigrationUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		aux := getV220Aux(app)
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "mig.center_title", 980, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			actTab := aux.migTab.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderUnifiedStudioHeader(app, IconExplorer, "mig.center_title", "", nil, func() {
					st.Open.Set(false)
				})
				RenderSignalSegmentedTabBar(app, aux.migTab, []UnifiedStudioTabItem{
					{ID: "import", Key: "mig.tab_import"},
					{ID: "backup", Key: "mig.tab_backup"},
				})

				if actTab == "backup" {
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(12, 14),
						s.Gap(10),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("settings.sec_backup")).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						if app.Settings != nil {
							ws := app.Settings
							RenderFileDropAndBrowseField(app, ws.BackupFilePath, PickerOpenFile, "", []string{".mytermvault"}, nil, nil)
							PasswordInputWithEye(app, ws.BackupPassInput, PasswordInputOptions{
								Placeholder: app.T("settings.backup_pass"),
								Height:      28,
								OuterStyle:  []s.Attr{s.Width(s.Fill)},
							})
							ui.Row().Style(s.Gap(16), s.Wrap(true)).Children(func() {
								ui.Checkbox(ws.BackupStripSec, app.T("settings.strip_secrets"))
								ui.Checkbox(ws.BackupMergeMode, app.T("settings.merge_import"))
							})
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(8), s.Width(s.Fill)).Children(func() {
								ui.Button(app.T("mig.export_csv")).OnClick(func() {
									defCSV := filepath.Join(app.defaultExportDir(), fmt.Sprintf("myterm-bookmarks-%s.csv", time.Now().Format("20060102-150405")))
									app.OpenVisualFilePicker(PickerSaveFile, app.TP("mig.export_csv"), defCSV, []string{".csv"}, func(dest string) {
										_, _ = app.ExportBookmarksToCSV(dest)
									})
								})
								ui.Row().Style(s.Gap(8)).Children(func() {
									ui.Button(app.T("settings.btn_import_bundle")).OnClick(func() {
										if cnt, _, iErr := app.ImportVaultBackupFromFile(ws.BackupFilePath.Peek(), ws.BackupPassInput.Peek(), ws.BackupMergeMode.Peek()); iErr != nil {
											st.StatusText.Set(iErr.Error())
										} else {
											st.StatusText.Set(fmt.Sprintf("%s (%d)", app.TP("mig.backup_imported"), cnt))
										}
									})
									ui.PrimaryButton(app.T("settings.btn_export_bundle")).OnClick(func() {
										defVault := filepath.Join(app.defaultExportDir(), fmt.Sprintf("myterm-backup-%s.mytermvault", time.Now().Format("20060102-150405")))
										app.OpenVisualFilePicker(PickerSaveFile, app.TP("settings.btn_export_bundle"), defVault, []string{".mytermvault"}, func(dest string) {
											ws.BackupFilePath.Set(dest)
											if _, eErr := app.ExportVaultBackupToFile(dest, ws.BackupPassInput.Peek(), ws.BackupStripSec.Peek()); eErr != nil {
												st.StatusText.Set(eErr.Error())
											} else {
												st.StatusText.Set(app.TP("mig.backup_exported") + " -> " + dest)
											}
										})
									})
								})
							})
						}
					})
					ui.Show(func() bool { return st.StatusText.Get() != "" }, func() {
						ui.Text(st.StatusText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					})
					return
				}

				// Tab 1: Multi-Format Session Import with 1-Click ~/.ssh/config & Drag-and-Drop File Picker
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.SelectNamed(st.Format, []string{
						string(migration.FormatAuto),
						string(migration.FormatOpenSSH),
						string(migration.FormatPuTTYReg),
						string(migration.FormatMobaXterm),
						string(migration.FormatSecureCRT),
						string(migration.FormatAnsibleINI),
						string(migration.FormatCSV),
					}, func(v string) string {
						switch migration.FormatKind(v) {
						case migration.FormatOpenSSH:
							return app.T("mig.fmt_openssh")
						case migration.FormatPuTTYReg:
							return app.T("mig.fmt_putty")
						case migration.FormatMobaXterm:
							return app.T("mig.fmt_mobaxterm")
						case migration.FormatSecureCRT:
							return app.T("mig.fmt_securecrt")
						case migration.FormatAnsibleINI:
							return app.T("mig.fmt_ansible")
						case migration.FormatCSV:
							return app.T("mig.fmt_csv")
						default:
							return app.T("mig.fmt_auto")
						}
					}).Style(s.Width(215), s.Shrink(0))

					ui.Box().Style(s.Grow(1), s.MinWidth(220)).Children(func() {
						RenderFileDropAndBrowseField(app, st.FilePath, PickerOpenFile, "", []string{".reg", ".mxtsessions", ".ini", ".xml", ".csv", ""}, nil, func(chosen string) {
							st.FilePath.Set(chosen)
							_, _ = app.PreviewSessionMigration()
						})
					})

					GhostPillButton(app.T("mig.quick_ssh_cfg"), "~/.ssh/config", false, func() {
						app.OpenSSHConfigMigrationPreview()
					})
					GhostPillButton(app.T("mig.toggle_paste"), app.TP("mig.paste_hint"), aux.migShowPaste.Get(), func() {
						aux.migShowPaste.Update(func(v bool) bool { return !v })
					})
				})

				ui.Show(func() bool { return aux.migShowPaste.Get() || strings.TrimSpace(st.RawContent.Get()) != "" }, func() {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("mig.paste_hint")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextArea(st.RawContent).Placeholder("Host prod-api\n    HostName 10.0.1.15\n    User ubuntu").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(95))
					})
				})

				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(st.StatusText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
					ui.Row().Style(s.Gap(8)).Children(func() {
						ui.Button(app.T("mig.preview_btn")).OnClick(func() { _, _ = app.PreviewSessionMigration() })
						ui.PrimaryButton(app.T("mig.import_btn")).OnClick(func() {
							if n, err := app.CommitSessionMigration(); err == nil && n > 0 {
								st.Open.Set(false)
							}
						})
					})
				})

				ui.Show(func() bool { return len(st.Preview.Get()) > 0 }, func() {
					ui.ScrollView().Style(
						s.Height(165),
						s.Width(s.Fill),
						s.Padding(6, 10, 6, 6),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Dynamic(func() {
							preview := st.Preview.Get()
							ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
								for _, item := range preview {
								p := item
								ui.Row().Style(
									s.Justify(s.SpaceBetween),
									s.Align(s.Center),
									s.Padding(4, 8),
									s.Radius(3),
									s.Background(s.Palette.Surface),
									s.Width(s.Fill),
								).Children(func() {
									lbl := p.Name
									if p.Folder != "" {
										lbl = "[" + p.Folder + "] " + p.Name
									}
									ui.Text(lbl).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
									ui.Text(app.DisplayURIPeek(p.URI)).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
								}
							})
						})
					})
				})
			})
		})
	})
}

// --- 3. Side-by-Side Myers Text Diff Viewer ---

// TextDiffUIState holds reactive state for the Side-by-Side Myers Text Diff Viewer dialog.
type TextDiffUIState struct {
	Open        *ui.Signal[bool]
	LeftTitle   *ui.Signal[string]
	RightTitle  *ui.Signal[string]
	LeftText    *ui.Signal[string]
	RightText   *ui.Signal[string]
	Rows        *ui.Signal[[]textdiff.SideBySideRow]
	Summary     *ui.Signal[textdiff.Summary]
	ChangesOnly *ui.Signal[bool]
}

// NewTextDiffUIState creates reactive signals for the Side-by-Side Diff Viewer.
func NewTextDiffUIState() *TextDiffUIState {
	return &TextDiffUIState{
		Open:        ui.NewSignal(false),
		LeftTitle:   ui.NewSignal("Left"),
		RightTitle:  ui.NewSignal("Right"),
		LeftText:    ui.NewSignal(""),
		RightText:   ui.NewSignal(""),
		Rows:        ui.NewSignalFunc([]textdiff.SideBySideRow{}, nil),
		Summary:     ui.NewSignalFunc(textdiff.Summary{}, nil),
		ChangesOnly: ui.NewSignal(false),
	}
}

// OpenSideBySideDiffModal computes a Myers line diff between leftText and rightText and displays the side-by-side modal.
func (a *AppState) OpenSideBySideDiffModal(leftTitle, rightTitle, leftText, rightText string) {
	if a == nil || a.DiffUI == nil {
		return
	}
	rows, sum := textdiff.SideBySide(leftText, rightText)
	st := a.DiffUI
	st.LeftTitle.Set(leftTitle)
	st.RightTitle.Set(rightTitle)
	st.LeftText.Set(leftText)
	st.RightText.Set(rightText)
	st.Rows.Set(rows)
	st.Summary.Set(sum)
	st.Open.Set(true)
}

// DiffEditorAgainstSaved compares the live built-in Code Editor buffer against its saved disk or remote VFS file.
func (a *AppState) DiffEditorAgainstSaved(tab *TabSession) {
	if a == nil || tab == nil || tab.Kind != TabKindEditor || tab.EditorState == nil {
		return
	}
	liveText := tab.EditorState.Buffer.String()
	targetPath := tab.EditorPath
	remoteVFS := tab.EditorRemote

	a.SafeGo("diff-editor-against-saved", func(appCtx context.Context) {
		const maxDiffBytes = 4 * 1024 * 1024
		var savedBytes []byte
		var err error
		if remoteVFS != nil {
			ctx, cancel := context.WithTimeout(appCtx, 10*time.Second)
			rc, oErr := remoteVFS.OpenReader(ctx, targetPath, 0)
			if oErr != nil {
				err = oErr
			} else {
				savedBytes, err = io.ReadAll(io.LimitReader(rc, maxDiffBytes))
				_ = rc.Close()
			}
			cancel()
		} else if f, oErr := os.Open(targetPath); oErr != nil {
			err = oErr
		} else {
			savedBytes, err = io.ReadAll(io.LimitReader(f, maxDiffBytes))
			_ = f.Close()
		}
		if err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Diff read failed: " + err.Error())
			})
			return
		}
		savedStr := string(savedBytes)
		rows, sum := textdiff.SideBySide(savedStr, liveText)
		a.PostUI(func() {
			if a.DiffUI == nil {
				return
			}
			st := a.DiffUI
			st.LeftTitle.Set("Saved: " + targetPath)
			st.RightTitle.Set("Unsaved Buffer: " + targetPath)
			st.LeftText.Set(savedStr)
			st.RightText.Set(liveText)
			st.Rows.Set(rows)
			st.Summary.Set(sum)
			st.Open.Set(true)
		})
	})
}

// PreviewFilerSyncFileDiff loads both the local and remote versions of relPath in Filer Directory Sync and opens the Diff Viewer.
func (a *AppState) PreviewFilerSyncFileDiff(relPath string) {
	if a == nil || a.FilerAdv == nil {
		return
	}
	localRoot := strings.TrimSpace(a.FilerAdv.SyncLocalDir.Peek())
	remoteRoot := strings.TrimSpace(a.FilerAdv.SyncRemoteDir.Peek())
	vfs := a.activeVFS
	if vfs == nil {
		vfs = a.ActiveTabRemoteVFS()
	}
	if vfs == nil || localRoot == "" || remoteRoot == "" {
		return
	}

	cleanRel := path.Clean("/" + strings.TrimLeft(strings.ReplaceAll(relPath, "\\", "/"), "/"))
	cleanRel = strings.TrimPrefix(cleanRel, "/")
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		a.StatusBanner.Set("Invalid relative path for sync diff")
		return
	}
	localFile, confErr := sysfallback.ConfineLocalPathWithSymlinkCheck(localRoot, filepath.FromSlash(cleanRel), false)
	if confErr != nil {
		a.StatusBanner.Set("Sync diff path blocked: " + confErr.Error())
		return
	}
	remoteFile := path.Join(remoteRoot, cleanRel)

	a.SafeGo("preview-filer-sync-diff", func(appCtx context.Context) {
		const maxDiffBytes = 4 * 1024 * 1024
		var localBytes []byte
		if f, oErr := os.Open(localFile); oErr == nil {
			localBytes, _ = io.ReadAll(io.LimitReader(f, maxDiffBytes))
			_ = f.Close()
		}
		var remoteBytes []byte
		ctx, cancel := context.WithTimeout(appCtx, 10*time.Second)
		if rc, err := vfs.OpenReader(ctx, remoteFile, 0); err == nil {
			remoteBytes, _ = io.ReadAll(io.LimitReader(rc, maxDiffBytes))
			_ = rc.Close()
		}
		cancel()

		leftStr, rightStr := string(localBytes), string(remoteBytes)
		rows, sum := textdiff.SideBySide(leftStr, rightStr)
		a.PostUI(func() {
			if a.DiffUI == nil {
				return
			}
			st := a.DiffUI
			st.LeftTitle.Set("Local: " + localFile)
			st.RightTitle.Set("Remote: " + remoteFile)
			st.LeftText.Set(leftStr)
			st.RightText.Set(rightStr)
			st.Rows.Set(rows)
			st.Summary.Set(sum)
			st.Open.Set(true)
		})
	})
}

// RenderSideBySideDiffDialog mounts the Side-by-Side Myers Text Diff Viewer modal.
func RenderSideBySideDiffDialog(app *AppState) {
	if app == nil || app.DiffUI == nil {
		return
	}
	st := app.DiffUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "diff.title", 980, 620)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			rows := st.Rows.Get()
			sum := st.Summary.Get()
			onlyChanges := st.ChangesOnly.Get()
			lTitle := st.LeftTitle.Get()
			rTitle := st.RightTitle.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				// Header & Summary Chips
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
						ui.Text(app.T("diff.title")).Style(s.FontSize(14), s.FontWeight(s.Semibold))
						ui.Text(fmt.Sprintf("+%d  -%d  ~%d  (=%d)", sum.AddedLines, sum.RemovedLines, sum.ModifiedPairs, sum.EqualLines)).
							Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
					})
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Checkbox(st.ChangesOnly, app.T("diff.changes_only"))
						GhostPillButton(app.T("diff.copy_patch"), "diff -u", false, func() {
							patch := textdiff.UnifiedDiff(lTitle, rTitle, st.LeftText.Peek(), st.RightText.Peek(), 3)
							if patch == "" {
								patch = "(files are identical)"
							}
							app.CopyTextToClipboard(patch)
							app.StatusBanner.Set("Copied unified diff patch to clipboard")
						})
						RenderStudioHeaderRightControls(app, "diff.title", 980, 620, app.TP("conn.close"), func() { st.Open.Set(false) })
					})
				})

				// Column Headers
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Text(lTitle).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Width(s.Percent(50)), s.SingleLine(true))
					ui.Text(rTitle).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted), s.Width(s.Percent(50)), s.SingleLine(true))
				})

				// Side-by-Side Diff Rows Viewport
				ui.ScrollView().Style(
					s.Grow(1),
					s.MinHeight(240),
					s.Width(s.Fill),
					s.Padding(6, 10, 6, 6),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					if sum.Identical {
						ui.Box().Style(s.Padding(24), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
							ui.Text(app.T("diff.identical_msg")).Style(s.FontSize(12), s.TextColor(s.Palette.Success))
						})
						return
					}
					ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
						shown := 0
						for _, rowItem := range rows {
							r := rowItem
							if onlyChanges && r.Kind == textdiff.RowEqual {
								continue
							}
							shown++
							if shown > 800 {
								ui.Text(app.T("diff.capped_msg")).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								break
							}
							leftCol := s.Palette.TextMuted
							rightCol := s.Palette.TextMuted
							rowBg := s.RGBA(0, 0, 0, 0)
							switch r.Kind {
							case textdiff.RowRemoved:
								leftCol = s.Hex("#f87171")
								rowBg = s.RGBA(239, 68, 68, 0.10)
							case textdiff.RowAdded:
								rightCol = s.Hex("#4ade80")
								rowBg = s.RGBA(34, 197, 94, 0.10)
							case textdiff.RowModified:
								leftCol = s.Hex("#fbbf24")
								rightCol = s.Hex("#38bdf8")
								rowBg = s.RGBA(56, 189, 248, 0.09)
							}

							lNum := "    "
							if r.LeftLine > 0 {
								lNum = fmt.Sprintf("%4d", r.LeftLine)
							}
							rNum := "    "
							if r.RightLine > 0 {
								rNum = fmt.Sprintf("%4d", r.RightLine)
							}

							ui.Row().Style(
								s.Width(s.Fill),
								s.Gap(8),
								s.Padding(1, 4),
								s.Radius(2),
								s.Background(rowBg),
							).Children(func() {
								ui.Text(lNum+" │ "+r.LeftText).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(leftCol), s.Width(s.Percent(50)), s.SingleLine(true))
								ui.Text(rNum+" │ "+r.RightText).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(rightCol), s.Width(s.Percent(50)), s.SingleLine(true))
							})
						}
					})
				})
			})
		})
	})
}
