/**
 * @file ssh_key_and_config_view.go
 * @brief Built-in SSH Key Pair Generator, Public Key Manager, One-Click `authorized_keys` Deployer,
 *        and OpenSSH `~/.ssh/config` auto-discovery session importer.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
	"myterm/pkg/sshconfig"
	"myterm/pkg/sshkeys"
	"myterm/pkg/sysfallback"
	"myterm/pkg/vault"
)

// SSHKeyManagerState holds reactive UI state for the built-in SSH Key Manager & Key Pair Generator modal.
type SSHKeyManagerState struct {
	Open       *ui.Signal[bool]
	ScanDir    *ui.Signal[string]
	Keys       *ui.Signal[[]sshkeys.KeyInfo]
	SelectedID *ui.Signal[string] // PrivatePath or PublicPath

	// Key Pair Generator inputs
	NewName     *ui.Signal[string]
	NewAlgo     *ui.Signal[string]
	NewComment  *ui.Signal[string]
	NewPass     *ui.Signal[string]
	Busy        *ui.Signal[bool]
	Feedback    *ui.Signal[string]
	FeedbackOK  *ui.Signal[bool]
}

// NewSSHKeyManagerState initializes the SSH Key Manager dialog model targeting `~/.ssh`.
func NewSSHKeyManagerState() *SSHKeyManagerState {
	host, _ := os.Hostname()
	if host == "" {
		host = "workstation"
	}
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	if user == "" {
		user = "ops"
	}
	return &SSHKeyManagerState{
		Open:       ui.NewSignal(false),
		ScanDir:    ui.NewSignal(sshkeys.DefaultSSHDir()),
		Keys:       ui.NewSignalFunc([]sshkeys.KeyInfo{}, nil),
		SelectedID: ui.NewSignal(""),
		NewName:    ui.NewSignal("id_ed25519_myterm"),
		NewAlgo:    ui.NewSignal(string(sshkeys.AlgoEd25519)),
		NewComment: ui.NewSignal(user + "@" + host),
		NewPass:    ui.NewSignal(""),
		Busy:       ui.NewSignal(false),
		Feedback:   ui.NewSignal(""),
		FeedbackOK: ui.NewSignal(true),
	}
}

// OpenSSHKeyManager refreshes discovered keys from `~/.ssh` and opens the SSH Key Manager modal.
func (a *AppState) OpenSSHKeyManager() {
	if a == nil || a.SSHKeyMgr == nil {
		return
	}
	if a.HostKeyUI != nil {
		a.HostKeyUI.ManagerOpen.Set(false)
	}
	getV220Aux(a).sshCfgTabOpen.Set(false)
	a.KeyringState().Open.Set(false)
	a.RefreshSSHKeyList()
	a.SSHKeyMgr.Feedback.Set("")
	a.SSHKeyMgr.Open.Set(true)
}

// RefreshSSHKeyList rescans `SSHKeyMgr.ScanDir` for OpenSSH key pairs.
func (a *AppState) RefreshSSHKeyList() {
	if a == nil || a.SSHKeyMgr == nil {
		return
	}
	dir := strings.TrimSpace(a.SSHKeyMgr.ScanDir.Peek())
	if dir == "" {
		dir = sshkeys.DefaultSSHDir()
		a.SSHKeyMgr.ScanDir.Set(dir)
	}
	found, err := sshkeys.ScanDir(dir)
	if err != nil {
		a.SSHKeyMgr.FeedbackOK.Set(false)
		a.SSHKeyMgr.Feedback.Set(err.Error())
		return
	}
	a.SSHKeyMgr.Keys.Set(found)
	if len(found) > 0 && a.SSHKeyMgr.SelectedID.Peek() == "" {
		a.SSHKeyMgr.SelectedID.Set(keyRowID(found[0]))
	}
}

func keyRowID(k sshkeys.KeyInfo) string {
	if k.PrivatePath != "" {
		return k.PrivatePath
	}
	return k.PublicPath
}

// GenerateSSHKeyFromDialog generates a new OpenSSH key pair in `SSHKeyMgr.ScanDir` and selects it.
func (a *AppState) GenerateSSHKeyFromDialog() {
	if a == nil || a.SSHKeyMgr == nil {
		return
	}
	km := a.SSHKeyMgr
	if km.Busy.Peek() {
		return
	}
	dir := strings.TrimSpace(km.ScanDir.Peek())
	name := strings.TrimSpace(km.NewName.Peek())
	algo := sshkeys.KeyAlgorithm(km.NewAlgo.Peek())
	comment := strings.TrimSpace(km.NewComment.Peek())
	pass := km.NewPass.Peek()

	km.Busy.Set(true)
	km.Feedback.Set("")

	go func() {
		info, err := sshkeys.GenerateKeyPair(dir, name, algo, comment, pass, false)
		a.PostUI(func() {
			km.Busy.Set(false)
			if err != nil {
				km.FeedbackOK.Set(false)
				km.Feedback.Set(err.Error())
				return
			}
			km.NewPass.Set("")
			a.RefreshSSHKeyList()
			km.SelectedID.Set(keyRowID(info))
			msg := fmt.Sprintf("%s: %s (%s)", a.TP("sshkey.generated_ok"), info.PrivatePath, info.Fingerprint)
			km.FeedbackOK.Set(true)
			km.Feedback.Set(msg)
			a.StatusBanner.Set(msg)
		})
	}()
}

// UseSSHKeyInNewConnection pre-fills the selected private key path into the New Connection dialog (`auth_method=key`).
func (a *AppState) UseSSHKeyInNewConnection(k sshkeys.KeyInfo) {
	if a == nil || a.DraftState == nil || k.PrivatePath == "" {
		return
	}
	d := a.DraftState
	if !a.NewConnOpen.Peek() {
		d.ResetForNewConnection("")
		a.NewConnOpen.Set(true)
	}
	d.SelectCategory(FamilyShell)
	d.SelectedDriver.Set("ssh")
	d.SelectedScheme.Set("ssh")
	d.strSig("ssh", "auth_method").Set("key")
	d.strSig("ssh", "key_path").Set(k.PrivatePath)
	a.SSHKeyMgr.Open.Set(false)
	a.StatusBanner.Set(a.TP("sshkey.applied_new_conn") + ": " + k.PrivatePath)
}

// DeployPublicKeyToActiveSSHTab installs `k.AuthorizedLine` idempotently into `~/.ssh/authorized_keys`
// on the currently active SSH session over an independent multiplexed channel (`ssh-copy-id` equivalent).
func (a *AppState) DeployPublicKeyToActiveSSHTab(k sshkeys.KeyInfo) {
	if a == nil || a.SSHKeyMgr == nil {
		return
	}
	km := a.SSHKeyMgr
	if strings.TrimSpace(k.AuthorizedLine) == "" {
		km.FeedbackOK.Set(false)
		km.Feedback.Set(a.TP("sshkey.err_no_pub"))
		return
	}
	tab := a.ActiveTab()
	var sshSess *protocol.SSHSession
	if tab != nil && tab.Session() != nil {
		sshSess, _ = tab.Session().(*protocol.SSHSession)
	}
	if sshSess == nil {
		// Fall back to first connected SSH tab if active tab isn't SSH
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.Session() != nil {
				if ss, ok := candidate.Session().(*protocol.SSHSession); ok {
					tab = candidate
					sshSess = ss
					break
				}
			}
		}
	}
	if sshSess == nil {
		km.FeedbackOK.Set(false)
		km.Feedback.Set(a.TP("sshkey.err_no_active_ssh"))
		return
	}

	deployCmd, err := sshkeys.BuildAuthorizedKeysDeployCommand(k.AuthorizedLine)
	if err != nil {
		km.FeedbackOK.Set(false)
		km.Feedback.Set(err.Error())
		return
	}

	isWinSSH := IsTabWindowsTarget(tab) || sshSess.DetectedServerOS() == "windows"
	winKeyLine := strings.ReplaceAll(strings.TrimSpace(k.AuthorizedLine), "'", "''")
	winDeployPS := fmt.Sprintf(
		"$ErrorActionPreference='Stop'; $k='%s'; "+
			"$sshDir = Join-Path $HOME '.ssh'; if (-not (Test-Path -LiteralPath $sshDir)) { New-Item -ItemType Directory -Path $sshDir -Force | Out-Null }; "+
			"$ak = Join-Path $sshDir 'authorized_keys'; "+
			"$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); "+
			"if ($isAdmin -and (Test-Path 'C:\\ProgramData\\ssh')) { $ak = 'C:\\ProgramData\\ssh\\administrators_authorized_keys' }; "+
			"$existing = if (Test-Path -LiteralPath $ak) { @(Get-Content -LiteralPath $ak -ErrorAction SilentlyContinue) } else { @() }; "+
			"if ($existing -contains $k) { Write-Output 'ALREADY_PRESENT' } else { "+
			"  $next = ($existing + $k) -join \"`n\"; [System.IO.File]::WriteAllText($ak, $next + \"`n\", (New-Object System.Text.UTF8Encoding($false))); "+
			"  if ($ak -like '*administrators_authorized_keys') { icacls.exe $ak /inheritance:r /grant 'SYSTEM:(F)' /grant '*S-1-5-32-544:(F)' | Out-Null }; "+
			"  Write-Output 'DEPLOYED_OK' }",
		winKeyLine,
	)

	km.Busy.Set(true)
	targetTitle := tab.Title.Peek()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		var out string
		var execErr error
		if isWinSSH {
			out, execErr = sysfallback.ExecRemoteWindowsWithFallback(ctx, sshSess.ExecCommand, winDeployPS, "", "")
		} else {
			out, execErr = sshSess.ExecCommand(ctx, deployCmd)
		}
		a.PostUI(func() {
			km.Busy.Set(false)
			if execErr != nil && !strings.Contains(out, "DEPLOYED_OK") && !strings.Contains(out, "ALREADY_PRESENT") {
				km.FeedbackOK.Set(false)
				km.Feedback.Set(fmt.Sprintf("%s (%s): %v", a.TP("sshkey.deploy_err"), targetTitle, execErr))
				return
			}
			var msg string
			if strings.Contains(out, "ALREADY_PRESENT") {
				msg = fmt.Sprintf("%s → %s (~/.ssh/authorized_keys)", a.TP("sshkey.deploy_exists"), targetTitle)
			} else {
				msg = fmt.Sprintf("%s → %s (~/.ssh/authorized_keys)", a.TP("sshkey.deploy_ok"), targetTitle)
			}
			km.FeedbackOK.Set(true)
			km.Feedback.Set(msg)
			a.StatusBanner.Set(msg)
		})
	}()
}

// ImportOpenSSHConfigFile parses an OpenSSH config file (`~/.ssh/config` by default) and merges all
// discovered concrete Host entries into Explorer bookmarks under `targetFolder` (default `"SSH Config"`).
func (a *AppState) ImportOpenSSHConfigFile(configPath, targetFolder string) (added int, total int, err error) {
	if a == nil {
		return 0, 0, nil
	}
	if strings.TrimSpace(configPath) == "" {
		configPath = sshconfig.DefaultConfigPath()
	}
	if strings.TrimSpace(targetFolder) == "" {
		targetFolder = "SSH Config"
	}
	entries, err := sshconfig.ParseFile(configPath)
	if err != nil {
		return 0, 0, err
	}
	total = len(entries)
	if total == 0 {
		return 0, 0, nil
	}

	normFolder := a.CreateBookmarkFolder(targetFolder)
	existing := a.Bookmarks.Peek()
	seenURI := make(map[string]bool, len(existing))
	idxByNameInFolder := make(map[string]int, len(existing))
	for idx, bm := range existing {
		seenURI[bm.URI] = true
		if NormalizeFolderPath(bm.Folder) == normFolder {
			idxByNameInFolder[strings.ToLower(bm.Name)] = idx
		}
	}

	next := append([]Bookmark{}, existing...)
	for i, ent := range entries {
		uri := ent.ToURI()
		var fwSpecs []vault.StoredPortForwardSpec
		for _, fw := range ent.Forwards {
			fwSpecs = append(fwSpecs, vault.StoredPortForwardSpec{
				Type:       fw.Type,
				BindAddr:   fw.BindAddr,
				TargetAddr: fw.TargetAddr,
			})
		}
		lowAlias := strings.ToLower(ent.Alias)
		if existingIdx, ok := idxByNameInFolder[lowAlias]; ok {
			// Refresh existing imported bookmark if its resolved URI changed (e.g. updated HostName/Port/ProxyJump).
			if next[existingIdx].URI != uri {
				next[existingIdx].URI = uri
				if len(fwSpecs) > 0 {
					next[existingIdx].Forwards = fwSpecs
				}
				seenURI[uri] = true
				added++
			}
			continue
		}
		if seenURI[uri] {
			continue
		}
		seenURI[uri] = true
		idxByNameInFolder[lowAlias] = len(next)
		next = append(next, Bookmark{
			ID:          fmt.Sprintf("bm-sshcfg-%d-%d", time.Now().UnixNano(), i),
			Name:        ent.Alias,
			Folder:      normFolder,
			Group:       "Shell & DevOps",
			URI:         uri,
			BadgeHex:    "#10b981",
			DefaultMode: ViewModeVT,
			Forwards:    fwSpecs,
		})
		added++
	}

	if added > 0 {
		a.Bookmarks.Set(next)
		_ = a.SaveVault()
	}
	return added, total, nil
}

// TriggerImportLocalSSHConfig imports `~/.ssh/config` directly if present, or opens the visual file picker
// so the user can pick any custom OpenSSH config file.
func (a *AppState) TriggerImportLocalSSHConfig() {
	if a == nil {
		return
	}
	defPath := sshconfig.DefaultConfigPath()
	if defPath != "" {
		if st, err := os.Stat(defPath); err == nil && !st.IsDir() {
			added, total, iErr := a.ImportOpenSSHConfigFile(defPath, "SSH Config")
			if iErr != nil {
				a.StatusBanner.Set(a.TP("sshcfg.import_err") + ": " + iErr.Error())
				return
			}
			msg := fmt.Sprintf(a.TP("sshcfg.imported_fmt"), added, total, filepath.Base(defPath))
			a.StatusBanner.Set(msg)
			a.LeftDockOpen.Set(true)
			a.RevealPanel(PanelExplorer)
			return
		}
	}

	// Fallback: let user pick a custom ssh_config file
	startDir := sshkeys.DefaultSSHDir()
	if _, err := os.Stat(startDir); err != nil {
		startDir = a.FilerDir.Peek()
	}
	a.OpenVisualFilePicker(
		PickerOpenFile,
		a.TP("sshcfg.pick_title"),
		startDir,
		nil,
		func(chosen string) {
			added, total, iErr := a.ImportOpenSSHConfigFile(chosen, "SSH Config")
			if iErr != nil {
				a.StatusBanner.Set(a.TP("sshcfg.import_err") + ": " + iErr.Error())
				return
			}
			msg := fmt.Sprintf(a.TP("sshcfg.imported_fmt"), added, total, filepath.Base(chosen))
			a.StatusBanner.Set(msg)
			a.LeftDockOpen.Set(true)
			a.RevealPanel(PanelExplorer)
		},
	)
}

// RenderSSHKeyManagerDialog mounts the 700px SSH Key Manager, Key Pair Generator, and One-Click Public Key Deployer modal.
func RenderSSHKeyManagerDialog(app *AppState) {
	km := app.SSHKeyMgr
	if km == nil {
		return
	}

	ui.DialogBase(km.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "sshcenter.title", 1140, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			RenderSSHSecurityCenterHeader(app, SSHCenterTabKeys)
			ui.Text(func() string { return app.T("sshkey.title") }).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))

			// Directory Bar + Rescan + Import ssh_config shortcut
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
					RenderFileDropAndBrowseField(app, km.ScanDir, PickerOpenDir, "", nil, nil, func(_ string) {
						app.RefreshSSHKeyList()
					})
				})
				ui.Button(app.T("ui.refresh")).OnClick(func() {
					app.RefreshSSHKeyList()
				})
				ui.Button(app.T("sshcfg.import_btn")).OnClick(func() {
					app.TriggerImportLocalSSHConfig()
				})
			})

			// Discovered Keys List
			ui.ScrollView().Style(
				s.Width(s.Fill),
				s.Height(210),
				s.Padding(6, 10, 6, 6),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					keys := km.Keys.Get()
					hasConnectedSSH := app.hasAnyConnectedSSHTabReactive()
					if len(keys) == 0 {
						ui.Box().Style(s.Width(s.Fill), s.Padding(28, 12), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
							ui.Text(app.T("sshkey.empty")).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
						})
						return
					}

					ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
						for _, item := range keys {
							k := item
							id := keyRowID(k)
							isSel := km.SelectedID.Get() == id
							ui.Row().
								OnClick(func() { km.SelectedID.Set(id) }).
								Style(
									s.Width(s.Fill),
									s.Padding(7, 10),
									s.Gap(10),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(func() s.Color {
										if isSel {
											return s.Palette.SurfaceHover
										}
										return s.Palette.Surface
									}),
									s.BorderWidth(1),
									s.BorderColor(func() s.Color {
										if isSel {
											return s.Palette.Accent
										}
										return s.Palette.Border
									}),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Text(k.ShortAlgo).Style(
										s.Font("monospace"),
										s.FontSize(10),
										s.FontWeight(s.Bold),
										s.TextColor(s.Palette.Accent),
										s.Width(56),
										s.Shrink(0),
									)
									ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
										title := k.Name
										if k.Comment != "" {
											title += "  (" + k.Comment + ")"
										}
										if k.Encrypted {
											title += " [LOCKED]"
										}
										ui.Text(title).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
										ui.Text(k.Fingerprint).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})

									ui.Row().Style(s.Gap(4), s.Shrink(0)).Children(func() {
										if k.AuthorizedLine != "" {
											GhostPillButton(app.T("sshkey.copy_pub"), k.AuthorizedLine, false, func() {
												app.CopyTextToClipboard(k.AuthorizedLine)
												msg := app.TP("sshkey.copied_pub") + ": " + k.Name + ".pub"
												km.FeedbackOK.Set(true)
												km.Feedback.Set(msg)
												app.StatusBanner.Set(msg)
											})
										}
										if k.PrivatePath != "" {
											GhostPillButton(app.T("agent.load_btn"), "Load into memory-safe Vault SSH Agent", false, func() {
												go func(priv string) {
													pw := ""
													if k.Encrypted {
														ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
														ans, err := app.PromptSSHAuthChallenge(ctx, protocol.AuthPromptRequest{
															Kind:        "passphrase",
															Target:      filepath.Base(priv),
															Instruction: "Unlock private key into Built-In Memory SSH Agent",
															Questions:   []protocol.AuthPromptQuestion{{Prompt: "Key Passphrase:", Echo: false}},
														})
														cancel()
														if err != nil || len(ans) == 0 {
															return
														}
														pw = ans[0]
													}
													fp, err := app.UnlockKeyIntoBuiltinAgent(priv, pw)
													app.PostUI(func() {
														if err != nil {
															km.FeedbackOK.Set(false)
															km.Feedback.Set(err.Error())
														} else {
															km.FeedbackOK.Set(true)
															km.Feedback.Set("Agent unlocked: " + fp)
														}
													})
												}(k.PrivatePath)
											})
											GhostPillButton(app.T("sshkey.use_conn"), k.PrivatePath, false, func() {
												app.UseSSHKeyInNewConnection(k)
											})
										}
										if k.AuthorizedLine != "" && hasConnectedSSH {
											GhostPillButton(app.T("sshkey.deploy_btn"), app.TP("sshkey.deploy_tip"), true, func() {
												app.DeployPublicKeyToActiveSSHTab(k)
											})
										}
									})
								})
						}
					})
				})
			})

			// Built-In Memory-Safe SSH Agent & ControlMaster Multiplex Pool Bar
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				if app.AgentRev != nil {
					_ = app.AgentRev.Get()
				}
				va := sshagent.DefaultVaultAgent()
				muxStats := protocol.DefaultSSHPool().Stats()
				ui.Row().Style(
					s.Width(s.Fill),
					s.Padding(6, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(fmt.Sprintf(app.T("agent.status_fmt"), va.Count(), muxStats.ActiveMasters, muxStats.MultiplexHits)).
						Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						GhostPillButton(app.T("agent.require_confirm"), "Prompt before signing over ForwardAgent", va.RequireForwardApproval(), func() {
							va.SetRequireForwardApproval(!va.RequireForwardApproval())
							if app.AgentRev != nil {
								app.AgentRev.Update(func(v int) int { return v + 1 })
							}
						})
						GhostPillButton(app.T("agent.export_local_sock"), "Expose SSH_AUTH_SOCK to local shell tabs", app.ExportLocalAgentSock != nil && app.ExportLocalAgentSock.Get(), func() {
							if app.ExportLocalAgentSock != nil {
								next := !app.ExportLocalAgentSock.Peek()
								app.ExportLocalAgentSock.Set(next)
								if next {
									sock := app.EnsureLocalAgentSocketServer()
									km.FeedbackOK.Set(true)
									km.Feedback.Set("SSH_AUTH_SOCK=" + sock)
								} else {
									app.StopLocalAgentSocketServer()
								}
							}
						})
						GhostPillButton(app.T("agent.purge_btn"), "Wipe all keys from RAM", false, func() {
							app.PurgeBuiltinSSHAgent()
							km.FeedbackOK.Set(true)
							km.Feedback.Set("Purged all unlocked keys from built-in SSH Agent.")
						})
					})
				})
			})

			// Key Pair Generator Card
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(10, 12),
				s.Gap(8),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(app.T("sshkey.gen_title")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					flexField(app.T("sshkey.lbl_name"), func() {
						ui.TextInput(km.NewName).Placeholder("id_ed25519").Style(s.Width(s.Fill))
					})
					flexField(app.T("sshkey.lbl_algo"), func() {
						algos := []string{
							string(sshkeys.AlgoEd25519),
							string(sshkeys.AlgoECDSAP256),
							string(sshkeys.AlgoECDSAP384),
							string(sshkeys.AlgoRSA4096),
							string(sshkeys.AlgoRSA2048),
						}
						ui.Select(km.NewAlgo, algos).Style(s.Width(s.Fill))
					})
				})
				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					flexField(app.T("sshkey.lbl_comment"), func() {
						ui.TextInput(km.NewComment).Placeholder("ops@host").Style(s.Width(s.Fill))
					})
					flexField(app.T("sshkey.lbl_pass"), func() {
						PasswordInputWithEye(app, km.NewPass, PasswordInputOptions{
							Placeholder: app.T("chain.optional"),
							Height:      28,
							OuterStyle:  []s.Attr{s.Width(s.Fill)},
						})
					})
					ui.PrimaryButton(app.T("sshkey.gen_btn")).
						Disabled(km.Busy.Get()).
						OnClick(func() {
							app.GenerateSSHKeyFromDialog()
						})
				})
			})

			// Status Feedback & Close Footer
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					fb := km.Feedback.Get()
					if fb == "" {
						ui.Spacer()
						return
					}
					col := s.Palette.Success
					if !km.FeedbackOK.Get() {
						col = s.Palette.Danger
					}
					ui.Text(fb).Style(s.FontSize(11.5), s.TextColor(col), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				})
				ui.Button(app.T("about.close")).OnClick(func() {
					km.Open.Set(false)
				})
			})
			RenderStudioResizeCornerGrip(app, "sshcenter.title", 1140, 0)
		})
	})
}

func (a *AppState) hasAnyConnectedSSHTabReactive() bool {
	if a == nil || a.Tabs == nil {
		return false
	}
	_ = a.ActiveTabID.Get()
	for _, t := range a.Tabs.Get() {
		if t == nil {
			continue
		}
		_ = t.SessionRev.Get()
		if _, ok := t.Session().(*protocol.SSHSession); ok {
			return true
		}
	}
	return false
}
