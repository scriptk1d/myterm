/**
 * @file httpfileshare_view.go
 * @brief Workbench controller & overflow-proof UI card for the built-in HTTP Temporary File Download & Upload Web Service (`pkg/httpfileshare`),
 *        featuring a 1-click graphical Folder Picker popup button, OS folder drag-and-drop, quick directory chips, and balanced inputs.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/httpfileshare"
)

// HTTPFileShareUIState holds reactive controls and live transfer telemetry for temporary HTTP Web file sharing.
type HTTPFileShareUIState struct {
	BindAddr    *ui.Signal[string]
	AccessPIN   *ui.Signal[string]
	RootDir     *ui.Signal[string]
	AllowUpload *ui.Signal[bool]
	Running     *ui.Signal[bool]
	ShareURL    *ui.Signal[string]
	StatsBadge  *ui.Signal[string]
	RecentLogs  *ui.Signal[[]string]
	ErrorText   *ui.Signal[string]

	pollMu   sync.Mutex
	pollStop chan struct{}
}

// NewHTTPFileShareUIState creates default controls for the temporary HTTP Web file share card.
func NewHTTPFileShareUIState(defaultDir string) *HTTPFileShareUIState {
	dir := strings.TrimSpace(defaultDir)
	if dir == "" {
		if cwd, err := os.Getwd(); err == nil && cwd != "" {
			dir = cwd
		} else {
			dir = "."
		}
	}
	return &HTTPFileShareUIState{
		BindAddr:    ui.NewSignal("127.0.0.1:8799"),
		AccessPIN:   ui.NewSignal(""),
		RootDir:     ui.NewSignal(dir),
		AllowUpload: ui.NewSignal(true),
		Running:     ui.NewSignal(false),
		ShareURL:    ui.NewSignal(""),
		StatsBadge:  ui.NewSignal(""),
		RecentLogs:  ui.NewSignalFunc([]string{}, nil),
		ErrorText:   ui.NewSignal(""),
	}
}

func (u *HTTPFileShareUIState) stopPollLoop() {
	if u == nil {
		return
	}
	u.pollMu.Lock()
	ch := u.pollStop
	u.pollStop = nil
	u.pollMu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// StartHTTPFileShare launches the embedded HTTP file share server on the configured directory and port.
func (a *AppState) StartHTTPFileShare() error {
	if a == nil {
		return fmt.Errorf("nil app state")
	}
	if a.HTTPFileServer == nil {
		a.HTTPFileServer = httpfileshare.NewServer()
	}
	if a.HTTPFileShareUI == nil {
		a.HTTPFileShareUI = NewHTTPFileShareUIState(a.localFilerDir)
	}
	uiState := a.HTTPFileShareUI
	uiState.ErrorText.Set("")

	rootDir := strings.TrimSpace(uiState.RootDir.Peek())
	if rootDir == "" {
		rootDir = a.localFilerDir
		if rootDir == "" {
			rootDir = "."
		}
		uiState.RootDir.Set(rootDir)
	}
	bind := strings.TrimSpace(uiState.BindAddr.Peek())
	if bind == "" {
		bind = "127.0.0.1:8799"
		uiState.BindAddr.Set(bind)
	}
	pin := strings.TrimSpace(uiState.AccessPIN.Peek())
	allowUp := uiState.AllowUpload.Peek()

	shareURL, err := a.HTTPFileServer.Start(httpfileshare.Config{
		BindAddr:          bind,
		AllowPortFallback: true,
		RootDir:           rootDir,
		AllowUpload:       allowUp,
		AccessPIN:         pin,
	})
	if err != nil {
		uiState.Running.Set(false)
		uiState.ErrorText.Set(err.Error())
		a.StatusBanner.Set(a.TP("fileshare.err_prefix") + err.Error())
		a.PromptPrivilegeElevationIfDenied(err, "HTTP File Share", "cap_net_bind_service+ep", nil)
		return err
	}

	uiState.Running.Set(true)
	if pin == "" {
		if hostPart, _, spErr := net.SplitHostPort(bind); spErr == nil {
			h := strings.TrimSpace(hostPart)
			ip := net.ParseIP(h)
			if !strings.EqualFold(h, "localhost") && (ip == nil || !ip.IsLoopback()) {
				a.StatusBanner.Set("Warning: HTTP File Share exposed on non-loopback address without an Access PIN")
			}
		}
	}
	uiState.ShareURL.Set(shareURL)
	a.syncHTTPFileShareStats()
	a.CopyTextToClipboard(shareURL)
	a.StatusBanner.Set(a.TP("fileshare.started_copied") + ": " + shareURL)

	uiState.stopPollLoop()
	stopCh := make(chan struct{})
	uiState.pollMu.Lock()
	uiState.pollStop = stopCh
	uiState.pollMu.Unlock()

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if a.HTTPFileServer == nil || !a.HTTPFileServer.IsRunning() {
					return
				}
				snap := a.HTTPFileServer.Stats()
				badge := formatHTTPFileShareStatsBadge(snap)
				a.PostUI(func() {
					if uiState.StatsBadge.Peek() != badge {
						uiState.StatsBadge.Set(badge)
					}
					if len(snap.RecentLogs) != len(uiState.RecentLogs.Peek()) ||
						(len(snap.RecentLogs) > 0 && (len(uiState.RecentLogs.Peek()) == 0 || snap.RecentLogs[len(snap.RecentLogs)-1] != uiState.RecentLogs.Peek()[len(uiState.RecentLogs.Peek())-1])) {
						uiState.RecentLogs.Set(snap.RecentLogs)
					}
				})
			}
		}
	}()

	return nil
}

// StopHTTPFileShare stops the embedded HTTP file share service cleanly.
func (a *AppState) StopHTTPFileShare() {
	if a == nil {
		return
	}
	if a.HTTPFileShareUI != nil {
		a.HTTPFileShareUI.stopPollLoop()
	}
	if a.HTTPFileServer != nil {
		a.HTTPFileServer.Stop()
	}
	if a.HTTPFileShareUI != nil {
		a.HTTPFileShareUI.Running.Set(false)
		a.HTTPFileShareUI.ShareURL.Set("")
		a.HTTPFileShareUI.StatsBadge.Set("")
	}
	a.StatusBanner.Set(a.TP("fileshare.stopped"))
}

// RebindHTTPFileShareLive hot-rebinds the running HTTP Temporary File Share service to `uiState.BindAddr`
// while preserving transfer statistics, recent logs, shared directory, PIN, and upload permissions.
func (a *AppState) RebindHTTPFileShareLive(copyURL bool) error {
	if a == nil || a.HTTPFileServer == nil || !a.HTTPFileServer.IsRunning() {
		return nil
	}
	if a.HTTPFileShareUI == nil {
		a.HTTPFileShareUI = NewHTTPFileShareUIState(a.localFilerDir)
	}
	uiState := a.HTTPFileShareUI
	bind := strings.TrimSpace(uiState.BindAddr.Peek())
	if bind == "" {
		bind = "0.0.0.0:8799"
	}
	shareURL, err := a.HTTPFileServer.Rebind(bind, false)
	if err != nil {
		uiState.ErrorText.Set(err.Error())
		if a.StatusBanner != nil {
			a.StatusBanner.Set(a.TP("fileshare.err_prefix") + err.Error())
		}
		return err
	}
	uiState.ErrorText.Set("")
	uiState.ShareURL.Set(shareURL)
	a.syncHTTPFileShareStats()
	if copyURL {
		a.CopyTextToClipboard(shareURL)
		if a.StatusBanner != nil {
			a.StatusBanner.Set(a.TP("fileshare.started_copied") + ": " + shareURL)
		}
	}
	return nil
}

// SetHTTPFileShareDirectory updates the shared folder (resolving parent directory if a file path is dropped)
// and hot-switches the running HTTP server root immediately.
func (a *AppState) SetHTTPFileShareDirectory(dirPath string) {
	if a == nil {
		return
	}
	if a.HTTPFileShareUI == nil {
		a.HTTPFileShareUI = NewHTTPFileShareUIState(a.localFilerDir)
	}
	clean := strings.TrimSpace(dirPath)
	if clean == "" {
		return
	}
	if fi, err := os.Stat(clean); err == nil && !fi.IsDir() {
		clean = filepath.Dir(clean)
	}
	a.HTTPFileShareUI.RootDir.Set(clean)
	if a.HTTPFileServer != nil && a.HTTPFileServer.IsRunning() {
		if err := a.HTTPFileServer.SetRootDir(clean); err != nil {
			a.HTTPFileShareUI.ErrorText.Set(err.Error())
		} else {
			a.HTTPFileShareUI.ErrorText.Set("")
			a.StatusBanner.Set(a.TP("fileshare.dir_switched") + ": " + clean)
		}
	}
}

// OpenHTTPFileShareFolderPicker opens the visual folder selection modal bound to the HTTP File Share root directory.
func (a *AppState) OpenHTTPFileShareFolderPicker() {
	if a == nil {
		return
	}
	if a.HTTPFileShareUI == nil {
		a.HTTPFileShareUI = NewHTTPFileShareUIState(a.localFilerDir)
	}
	a.OpenVisualFilePicker(PickerOpenDir, a.TP("fileshare.pick_dir_title"), a.HTTPFileShareUI.RootDir.Peek(), nil, func(chosen string) {
		a.SetHTTPFileShareDirectory(chosen)
	})
}

// ShareLocalDirViaHTTP switches the shared folder to dirPath, opens the right-dock service card, and starts HTTP sharing immediately.
func (a *AppState) ShareLocalDirViaHTTP(dirPath string) {
	if a == nil {
		return
	}
	a.SetHTTPFileShareDirectory(dirPath)
	a.SetToolkitSectionExpanded("fileshare", true)
	a.RightDockOpen.Set(true)
	a.RevealPanel(PanelTunnels)
	_ = a.StartHTTPFileShare()
}

func (a *AppState) syncHTTPFileShareStats() {
	if a == nil || a.HTTPFileServer == nil || a.HTTPFileShareUI == nil {
		return
	}
	snap := a.HTTPFileServer.Stats()
	a.HTTPFileShareUI.StatsBadge.Set(formatHTTPFileShareStatsBadge(snap))
	a.HTTPFileShareUI.RecentLogs.Set(snap.RecentLogs)
}

func formatHTTPFileShareStatsBadge(snap httpfileshare.Snapshot) string {
	return fmt.Sprintf("↑ %d (%s)  ·  ↓ %d (%s)",
		snap.UploadedFiles, formatByteCount(snap.BytesUploaded),
		snap.DownloadedFiles, formatByteCount(snap.BytesDownloaded),
	)
}

// RenderHTTPFileShareCard renders the collapsible HTTP Temporary File Share service item inside `Toolkit` (`Toolkit`).
func RenderHTTPFileShareCard(app *AppState) {
	if app.HTTPFileShareUI == nil {
		app.HTTPFileShareUI = NewHTTPFileShareUIState(app.localFilerDir)
	}
	uiState := app.HTTPFileShareUI
	c := ui.Current()
	var cancelBindDebounce func()
	ui.OnCleanup(func() {
		if cancelBindDebounce != nil {
			cancelBindDebounce()
		}
	})

	RenderToolkitCollapsibleSection(
		app,
		"fileshare",
		IconFolder,
		func() string { return app.T("fileshare.title") },
		func() bool { return uiState.Running.Get() },
		func() {
			running := uiState.Running.Get()
			lbl := app.T("fileshare.start")
			if running {
				lbl = app.T("fileshare.stop")
			}
			RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
				if next {
					_ = app.StartHTTPFileShare()
				} else {
					app.StopHTTPFileShare()
				}
			})
		},
		nil,
		func() {
			ui.Column().
				OnFileDrop(func(files []string) {
					if len(files) > 0 {
						app.SetHTTPFileShareDirectory(files[0])
					}
				}).
				Style(s.Gap(6), s.Width(s.Fill), s.MinWidth(0)).
				Children(func() {
					ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
							ui.TextInput(uiState.RootDir).
								Placeholder(app.TP("fileshare.dir_ph")).
								OnChange(func() {
									if app.HTTPFileServer == nil || !app.HTTPFileServer.IsRunning() {
										return
									}
									trimmed := strings.TrimSpace(uiState.RootDir.Peek())
									if trimmed == "" {
										return
									}
									if fi, err := os.Stat(trimmed); err == nil && fi.IsDir() {
										if err := app.HTTPFileServer.SetRootDir(trimmed); err == nil {
											uiState.ErrorText.Set("")
										}
									}
								}).
								OnSubmit(func() {
									app.SetHTTPFileShareDirectory(uiState.RootDir.Peek())
								}).
								Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.Basis(0), s.MinWidth(0))

							ui.ButtonBase().
								Label("Choose Shared Folder").
								Tooltip(app.TP("fileshare.pick_dir_title")).
								OnClick(func() {
									app.OpenHTTPFileShareFolderPicker()
								}).
								Style(
									s.Height(30),
									s.Padding(0, 9),
									s.Gap(4),
									s.Align(s.Center),
									s.Justify(s.Center),
									s.Radius(4),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Accent),
									s.TextColor(s.Palette.Accent),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
									s.Shrink(0),
								).
								Children(func() {
									ui.Icon(IconFolder).Style(s.Width(12), s.Height(12))
									ui.Text(func() string { return app.T("fileshare.pick_dir_btn") }).
										Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
								})
						})

						ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							GhostPillButton(app.T("fileshare.use_filer_dir"), app.TP("fileshare.use_filer_dir"), false, func() {
								cur := app.localFilerDir
								if !app.IsRemoteFiler() && strings.TrimSpace(app.FilerDir.Peek()) != "" {
									cur = strings.TrimSpace(app.FilerDir.Peek())
								}
								if cur != "" {
									app.SetHTTPFileShareDirectory(cur)
								}
							})
							if home, err := os.UserHomeDir(); err == nil && home != "" {
								GhostPillButton(app.T("picker.quick_home"), home, false, func() {
									app.SetHTTPFileShareDirectory(home)
								})
								dl := filepath.Join(home, "Downloads")
								if st, sErr := os.Stat(dl); sErr == nil && st.IsDir() {
									GhostPillButton(app.T("picker.quick_downloads"), dl, false, func() {
										app.SetHTTPFileShareDirectory(dl)
									})
								}
							}
						})
					})

					ui.Row().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.TextInput(uiState.BindAddr).
							Placeholder("0.0.0.0:8799").
							OnChange(func() {
								if cancelBindDebounce != nil {
									cancelBindDebounce()
									cancelBindDebounce = nil
								}
								if uiState.Running.Peek() && isValidDebouncedBindAddr(uiState.BindAddr.Peek()) {
									cancelBindDebounce = c.After(550*time.Millisecond, func() {
										cancelBindDebounce = nil
										if uiState.Running.Peek() {
											_ = app.RebindHTTPFileShareLive(false)
										}
									})
								}
							}).
							OnSubmit(func() {
								if cancelBindDebounce != nil {
									cancelBindDebounce()
									cancelBindDebounce = nil
								}
								if uiState.Running.Peek() {
									_ = app.RebindHTTPFileShareLive(true)
								}
							}).
							Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.Basis(0), s.MinWidth(0))
						PasswordInputWithEye(app, uiState.AccessPIN, PasswordInputOptions{
							Placeholder: app.TP("webshare.pin_ph"),
							Font:        "monospace",
							FontSize:    11,
							Height:      28,
							OnChange: func() {
								if app.HTTPFileServer != nil && app.HTTPFileServer.IsRunning() {
									app.HTTPFileServer.UpdateAccessPIN(uiState.AccessPIN.Peek())
								}
							},
							OnSubmit: func() {
								if app.HTTPFileServer != nil && app.HTTPFileServer.IsRunning() {
									app.HTTPFileServer.UpdateAccessPIN(uiState.AccessPIN.Peek())
								}
							},
							OuterStyle: []s.Attr{s.Grow(1), s.Basis(0), s.MinWidth(0)},
						})
					})

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.Checkbox(uiState.AllowUpload, app.T("fileshare.allow_upload")).OnChange(func() {
							if app.HTTPFileServer != nil {
								app.HTTPFileServer.SetAllowUpload(uiState.AllowUpload.Peek())
							}
						})
					})

					ui.Show(func() bool { return uiState.ErrorText.Get() != "" }, func() {
						ui.Column().Style(
							s.Padding(6, 8),
							s.Radius(5),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Warning),
							s.Width(s.Fill),
							s.MinWidth(0),
						).Children(func() {
							ui.Text(uiState.ErrorText).
								Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Warning), s.Width(s.Fill))
						})
					})

					ui.Show(uiState.Running, func() {
						ui.Column().Style(
							s.Padding(7, 8),
							s.Radius(5),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Success),
							s.Gap(5),
							s.Width(s.Fill),
							s.MinWidth(0),
						).Children(func() {
							ui.Text(uiState.ShareURL).
								Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Success), s.SingleLine(true), s.Width(s.Fill), s.MinWidth(0))

							ui.Text(uiState.StatsBadge).
								Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Width(s.Fill), s.MinWidth(0))

							ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								GhostPillButton(app.T("webshare.copy_link"), app.TP("webshare.copy_link"), true, func() {
									u := uiState.ShareURL.Peek()
									app.CopyTextToClipboard(u)
									app.StatusBanner.Set(app.TP("webshare.copied") + ": " + u)
								})
								GhostPillButton(app.T("cftunnel.expose_public_btn"), app.TP("cftunnel.title"), false, func() {
									_, _ = app.ExposeLocalShareViaCloudflare(app.TP("fileshare.title"), uiState.ShareURL.Peek())
								})
								ui.Show(uiState.AllowUpload, func() {
									GhostPillButton(app.T("fileshare.copy_curl"), app.TP("fileshare.copy_curl"), false, func() {
										u := strings.TrimRight(uiState.ShareURL.Peek(), "/")
										pin := strings.TrimSpace(uiState.AccessPIN.Peek())
										authFlag := ""
										if pin != "" {
											authFlag = `-u :"$MYTERM_PIN" `
										}
										cmd := fmt.Sprintf("curl %s-T ./file.bin %s/file.bin", authFlag, u)
										app.CopyTextToClipboard(cmd)
										app.StatusBanner.Set(app.TP("fileshare.copied_curl") + ": " + cmd)
									})
								})
							})

							ui.Dynamic(func() {
								logs := uiState.RecentLogs.Get()
								if len(logs) == 0 {
									return
								}
								start := 0
								if len(logs) > 3 {
									start = len(logs) - 3
								}
								for _, line := range logs[start:] {
									ui.Text(line).Style(
										s.Font("monospace"),
										s.FontSize(9.5),
										s.TextColor(s.Palette.TextMuted),
										s.SingleLine(true),
										s.Width(s.Fill),
									)
								}
							})
						})
					})
				})
		},
	)
}
