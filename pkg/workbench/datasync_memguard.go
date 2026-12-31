/**
 * @file datasync_memguard.go
 * @brief Peer IP / Aliyun OSS / S3 cloud data sync controller (with startup auto-sync) and
 *        X25519 + AES-256-GCM zero-key-in-RAM anti-memory-dump workspace sealing on Screen Lock.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/dataprotect"
	"myterm/pkg/datasync"
	"myterm/pkg/memguard"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

// DataSyncUIState holds reactive settings & runtime status for Peer IP sync, LAN sync server, and OSS cloud backup.
type DataSyncUIState struct {
	AutoOnOpen    *ui.Signal[bool]
	MergeOnPull   *ui.Signal[bool]
	Mode          *ui.Signal[string] // "peer_ip" or "oss"
	Passphrase    *ui.Signal[string]

	PeerEndpoint  *ui.Signal[string]
	PeerToken     *ui.Signal[string]

	LANBindAddr   *ui.Signal[string]
	LANRunning    *ui.Signal[bool]
	LANStatusText *ui.Signal[string]

	OSSEndpoint   *ui.Signal[string]
	OSSRegion     *ui.Signal[string]
	OSSBucket     *ui.Signal[string]
	OSSObjectKey  *ui.Signal[string]
	OSSAccessKey  *ui.Signal[string]
	OSSSecretKey  *ui.Signal[string]
	OSSAuthStyle        *ui.Signal[string] // "s3v4" or "aliyun"
	OSSPathStyle        *ui.Signal[bool]
	SelectedOSSBookmark *ui.Signal[string]

	Busy          *ui.Signal[bool]
	StatusMsg     *ui.Signal[string]
	StatusOK      *ui.Signal[bool]

	HTTPClient    *http.Client
}

// NewDataSyncUIState initializes default Peer IP & OSS cloud sync reactive state.
func NewDataSyncUIState() *DataSyncUIState {
	return &DataSyncUIState{
		AutoOnOpen:    ui.NewSignal(false),
		MergeOnPull:   ui.NewSignal(true),
		Mode:          ui.NewSignal(string(datasync.ModePeerIP)),
		Passphrase:    ui.NewSignal(""),
		PeerEndpoint:  ui.NewSignal(""),
		PeerToken:     ui.NewSignal(""),
		LANBindAddr:   ui.NewSignal(fmt.Sprintf("0.0.0.0:%d", datasync.DefaultPeerSyncPort)),
		LANRunning:    ui.NewSignal(false),
		LANStatusText: ui.NewSignal(""),
		OSSEndpoint:   ui.NewSignal("oss-cn-hangzhou.aliyuncs.com"),
		OSSRegion:     ui.NewSignal("cn-hangzhou"),
		OSSBucket:     ui.NewSignal("myterm-vault-backup"),
		OSSObjectKey:  ui.NewSignal("myterm/workspace-sync.mytermvault"),
		OSSAccessKey:  ui.NewSignal(""),
		OSSSecretKey:  ui.NewSignal(""),
		OSSAuthStyle:        ui.NewSignal("aliyun"),
		OSSPathStyle:        ui.NewSignal(false),
		SelectedOSSBookmark: ui.NewSignal(""),
		Busy:                ui.NewSignal(false),
		StatusMsg:     ui.NewSignal(""),
		StatusOK:      ui.NewSignal(true),
	}
}

// SyncIntoVaultSettings copies DataSyncUIState preferences into vault.AppSettings for persistence.
func (ds *DataSyncUIState) SyncIntoVaultSettings(vs *vault.AppSettings) {
	if ds == nil || vs == nil {
		return
	}
	autoOn := ds.AutoOnOpen.Peek()
	mergeOn := ds.MergeOnPull.Peek()
	pathStyle := ds.OSSPathStyle.Peek()
	vs.SyncAutoOnOpen = &autoOn
	vs.SyncMergeOnPull = &mergeOn
	vs.SyncMode = ds.Mode.Peek()
	vs.SyncPassphrase = ds.Passphrase.Peek()
	vs.SyncPeerEndpoint = strings.TrimSpace(ds.PeerEndpoint.Peek())
	vs.SyncPeerToken = strings.TrimSpace(ds.PeerToken.Peek())
	vs.SyncOSSEndpoint = strings.TrimSpace(ds.OSSEndpoint.Peek())
	vs.SyncOSSRegion = strings.TrimSpace(ds.OSSRegion.Peek())
	vs.SyncOSSBucket = strings.TrimSpace(ds.OSSBucket.Peek())
	vs.SyncOSSObjectKey = strings.TrimSpace(ds.OSSObjectKey.Peek())
	vs.SyncOSSAccessKey = strings.TrimSpace(ds.OSSAccessKey.Peek())
	vs.SyncOSSSecretKey = strings.TrimSpace(ds.OSSSecretKey.Peek())
	vs.SyncOSSAuthStyle = strings.TrimSpace(ds.OSSAuthStyle.Peek())
	vs.SyncOSSPathStyle = &pathStyle
}

// LoadFromVaultSettings populates DataSyncUIState from persisted vault.AppSettings.
func (ds *DataSyncUIState) LoadFromVaultSettings(vs *vault.AppSettings) {
	if ds == nil || vs == nil {
		return
	}
	if vs.SyncAutoOnOpen != nil {
		ds.AutoOnOpen.Set(*vs.SyncAutoOnOpen)
	}
	if vs.SyncMergeOnPull != nil {
		ds.MergeOnPull.Set(*vs.SyncMergeOnPull)
	}
	if vs.SyncMode == string(datasync.ModeOSS) || vs.SyncMode == string(datasync.ModePeerIP) {
		ds.Mode.Set(vs.SyncMode)
	}
	if vs.SyncPassphrase != "" {
		ds.Passphrase.Set(vs.SyncPassphrase)
	}
	if vs.SyncPeerEndpoint != "" {
		ds.PeerEndpoint.Set(vs.SyncPeerEndpoint)
	}
	if vs.SyncPeerToken != "" {
		ds.PeerToken.Set(vs.SyncPeerToken)
	}
	if vs.SyncOSSEndpoint != "" {
		ds.OSSEndpoint.Set(vs.SyncOSSEndpoint)
	}
	if vs.SyncOSSRegion != "" {
		ds.OSSRegion.Set(vs.SyncOSSRegion)
	}
	if vs.SyncOSSBucket != "" {
		ds.OSSBucket.Set(vs.SyncOSSBucket)
	}
	if vs.SyncOSSObjectKey != "" {
		ds.OSSObjectKey.Set(vs.SyncOSSObjectKey)
	}
	if vs.SyncOSSAccessKey != "" {
		ds.OSSAccessKey.Set(vs.SyncOSSAccessKey)
	}
	if vs.SyncOSSSecretKey != "" {
		ds.OSSSecretKey.Set(vs.SyncOSSSecretKey)
	}
	if vs.SyncOSSAuthStyle != "" {
		ds.OSSAuthStyle.Set(vs.SyncOSSAuthStyle)
	}
	if vs.SyncOSSPathStyle != nil {
		ds.OSSPathStyle.Set(*vs.SyncOSSPathStyle)
	}
}

// TriggerStartupAutoSync executes automatic data pull from the configured Peer IP or OSS bucket
// when "Auto-sync on startup" (automatic startup pull from the configured sync endpoint) is enabled!
func (a *AppState) TriggerStartupAutoSync() {
	if a == nil || a.DataSync == nil || !a.DataSync.AutoOnOpen.Peek() {
		return
	}
	mode := a.DataSync.Mode.Peek()
	if mode == string(datasync.ModeOSS) {
		if strings.TrimSpace(a.DataSync.OSSEndpoint.Peek()) == "" || strings.TrimSpace(a.DataSync.OSSBucket.Peek()) == "" {
			return
		}
	} else {
		if strings.TrimSpace(a.DataSync.PeerEndpoint.Peek()) == "" {
			return
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = a.ExecuteDataSyncPull(ctx)
	}()
}

// ExecuteDataSyncPull pulls and decrypts workspace data from either the configured Peer IP or OSS bucket,
// merging or replacing local bookmarks, folders, snippets, and relay rules safely.
func (a *AppState) ExecuteDataSyncPull(ctx context.Context) (datasync.SyncResult, error) {
	if a == nil || a.DataSync == nil {
		return datasync.SyncResult{}, fmt.Errorf("datasync not initialized")
	}
	ds := a.DataSync
	a.RunOnUI(func() { ds.Busy.Set(true) })
	defer a.RunOnUI(func() { ds.Busy.Set(false) })

	var (
		pulled vault.Payload
		res    datasync.SyncResult
		err    error
	)
	pass := ds.Passphrase.Peek()
	if pass == "" && a.MasterPassword != "" {
		pass = a.MasterPassword
	}

	if ds.Mode.Peek() == string(datasync.ModeOSS) {
		pulled, res, err = datasync.PullFromOSS(ctx, datasync.OSSConfig{
			Endpoint:   ds.OSSEndpoint.Peek(),
			Region:     ds.OSSRegion.Peek(),
			Bucket:     ds.OSSBucket.Peek(),
			ObjectKey:  ds.OSSObjectKey.Peek(),
			AccessKey:  ds.OSSAccessKey.Peek(),
			SecretKey:  ds.OSSSecretKey.Peek(),
			AuthStyle:  ds.OSSAuthStyle.Peek(),
			PathStyle:  ds.OSSPathStyle.Peek(),
			Passphrase: pass,
		}, ds.HTTPClient)
	} else {
		pulled, res, err = datasync.PullFromPeer(ctx, datasync.PeerSyncConfig{
			Endpoint:   ds.PeerEndpoint.Peek(),
			Token:      ds.PeerToken.Peek(),
			Passphrase: pass,
		}, ds.HTTPClient)
	}

	if err != nil {
		a.RunOnUI(func() {
			ds.StatusOK.Set(false)
			ds.StatusMsg.Set("Sync pull failed: " + err.Error())
			a.StatusBanner.Set("Sync error: " + err.Error())
		})
		return res, err
	}

	mergeMode := ds.MergeOnPull.Peek()
	a.RunOnUI(func() {
		a.applyPulledSyncPayload(pulled, mergeMode)
		msg := fmt.Sprintf("Synced %d bookmarks & %d snippets (%s · SHA256:%s)",
			len(a.Bookmarks.Peek()), len(a.QuickCommands.Peek()), formatByteCount(uint64(res.Bytes)), res.SHA256Short)
		ds.StatusOK.Set(true)
		ds.StatusMsg.Set(msg)
		a.StatusBanner.Set(msg)
	})
	return res, nil
}

// ExecuteDataSyncPush encrypts the current workspace configuration and pushes it to the Peer IP or OSS bucket.
func (a *AppState) ExecuteDataSyncPush(ctx context.Context) (datasync.SyncResult, error) {
	if a == nil || a.DataSync == nil {
		return datasync.SyncResult{}, fmt.Errorf("datasync not initialized")
	}
	ds := a.DataSync
	a.RunOnUI(func() { ds.Busy.Set(true) })
	defer a.RunOnUI(func() { ds.Busy.Set(false) })

	payload := a.buildVaultPayload()
	pass := ds.Passphrase.Peek()
	if pass == "" && a.MasterPassword != "" {
		pass = a.MasterPassword
	}

	var (
		res datasync.SyncResult
		err error
	)
	if ds.Mode.Peek() == string(datasync.ModeOSS) {
		res, err = datasync.PushToOSS(ctx, datasync.OSSConfig{
			Endpoint:   ds.OSSEndpoint.Peek(),
			Region:     ds.OSSRegion.Peek(),
			Bucket:     ds.OSSBucket.Peek(),
			ObjectKey:  ds.OSSObjectKey.Peek(),
			AccessKey:  ds.OSSAccessKey.Peek(),
			SecretKey:  ds.OSSSecretKey.Peek(),
			AuthStyle:  ds.OSSAuthStyle.Peek(),
			PathStyle:  ds.OSSPathStyle.Peek(),
			Passphrase: pass,
		}, payload, ds.HTTPClient)
	} else {
		res, err = datasync.PushToPeer(ctx, datasync.PeerSyncConfig{
			Endpoint:   ds.PeerEndpoint.Peek(),
			Token:      ds.PeerToken.Peek(),
			Passphrase: pass,
		}, payload, ds.HTTPClient)
	}

	if err != nil {
		a.RunOnUI(func() {
			ds.StatusOK.Set(false)
			ds.StatusMsg.Set("Sync push failed: " + err.Error())
			a.StatusBanner.Set("Sync push error: " + err.Error())
		})
		return res, err
	}

	a.SaveVaultOrWarn()
	a.RunOnUI(func() {
		msg := fmt.Sprintf("Backed up %s -> %s (SHA256:%s)", formatByteCount(uint64(res.Bytes)), res.EndpointURL, res.SHA256Short)
		ds.StatusOK.Set(true)
		ds.StatusMsg.Set(msg)
		a.StatusBanner.Set(msg)
	})
	return res, nil
}

func (a *AppState) applyPulledSyncPayload(p vault.Payload, merge bool) {
	if !merge {
		a.applyVaultPayload(p)
		a.SaveVaultOrWarn()
		return
	}
	// Merge Bookmarks by URI / ID
	existingBM := a.Bookmarks.Peek()
	seenURI := make(map[string]bool, len(existingBM))
	mergedBM := make([]Bookmark, 0, len(existingBM)+len(p.Bookmarks))
	for _, b := range existingBM {
		seenURI[b.ID+"|"+b.URI] = true
		mergedBM = append(mergedBM, b)
	}
	for _, sb := range p.Bookmarks {
		key := sb.ID + "|" + sb.URI
		if !seenURI[key] {
			seenURI[key] = true
			mergedBM = append(mergedBM, Bookmark{
				ID:          sb.ID,
				Name:        sb.Name,
				Folder:      NormalizeFolderPath(sb.Folder),
				Group:       sb.Group,
				URI:         sb.URI,
				BadgeHex:    sb.BadgeHex,
				DefaultMode: ViewMode(sb.DefaultMode),
				FramerCfg:   sb.FramerCfg,
			})
		}
	}
	a.Bookmarks.Set(mergedBM)

	// Merge Bookmark Folders
	fSet := make(map[string]bool)
	var mergedFolders []string
	for _, f := range append(append([]string{}, a.BookmarkFolders.Peek()...), p.BookmarkFolders...) {
		nf := NormalizeFolderPath(f)
		if nf != "" && !fSet[nf] {
			fSet[nf] = true
			mergedFolders = append(mergedFolders, nf)
		}
	}
	a.BookmarkFolders.Set(mergedFolders)

	// Merge QuickCommands (Snippets) & SnippetFolders
	curQC := a.QuickCommands.Peek()
	seenQC := make(map[string]bool, len(curQC))
	mergedQC := make([]vault.QuickCommand, 0, len(curQC)+len(p.QuickCommands))
	for _, qc := range curQC {
		seenQC[qc.Label+"|"+qc.Payload] = true
		mergedQC = append(mergedQC, qc)
	}
	for _, qc := range p.QuickCommands {
		k := qc.Label + "|" + qc.Payload
		if !seenQC[k] {
			seenQC[k] = true
			mergedQC = append(mergedQC, qc)
		}
	}
	a.QuickCommands.Set(mergedQC)

	sfSet := make(map[string]bool)
	var mergedSF []string
	for _, sf := range append(append([]string{}, a.SnippetFolders.Peek()...), p.SnippetFolders...) {
		nsf := NormalizeFolderPath(sf)
		if nsf != "" && !sfSet[nsf] {
			sfSet[nsf] = true
			mergedSF = append(mergedSF, nsf)
		}
	}
	a.SnippetFolders.Set(mergedSF)
	a.SaveVaultOrWarn()
}

// StartEmbeddedLANSyncHost starts the built-in PeerSyncServer so other workstations can pull/push via this host's IP!
func (a *AppState) StartEmbeddedLANSyncHost() (string, error) {
	if a.PeerSyncSrv == nil {
		a.PeerSyncSrv = datasync.NewPeerSyncServer(
			func() ([]byte, error) {
				pass := a.DataSync.Passphrase.Peek()
				if pass == "" {
					pass = a.MasterPassword
				}
				return vault.ExportPortableBundle(a.buildVaultPayload(), pass, false)
			},
			func(bundle []byte) error {
				pass := a.DataSync.Passphrase.Peek()
				if pass == "" {
					pass = a.MasterPassword
				}
				pulled, _, err := vault.ImportPortableBundle(bundle, pass)
				if err != nil {
					return err
				}
				a.PostUI(func() {
					a.applyPulledSyncPayload(pulled, true)
					a.StatusBanner.Set("Received LAN sync update from peer")
				})
				return nil
			},
		)
	}
	addr, err := a.PeerSyncSrv.Start(a.DataSync.LANBindAddr.Peek(), a.DataSync.PeerToken.Peek())
	if err != nil {
		a.DataSync.StatusOK.Set(false)
		a.DataSync.StatusMsg.Set("LAN sync host error: " + err.Error())
		return "", err
	}
	a.DataSync.LANRunning.Set(true)
	a.DataSync.LANStatusText.Set("http://" + addr + datasync.DefaultPeerSyncPath)
	a.StatusBanner.Set("LAN Sync Host listening on " + addr)
	return addr, nil
}

// StopEmbeddedLANSyncHost stops the built-in LAN sync HTTP daemon.
func (a *AppState) StopEmbeddedLANSyncHost() {
	if a.PeerSyncSrv != nil {
		a.PeerSyncSrv.Stop()
	}
	if a.DataSync != nil {
		a.DataSync.LANRunning.Set(false)
		a.DataSync.LANStatusText.Set("")
	}
}

// RenderSettingsDataSyncTab renders the "Data Sync & OSS" settings tab (Peer IP startup sync and S3/OSS cloud backup configuration).
func RenderSettingsDataSyncTab(app *AppState) {
	ds := app.DataSync
	if ds == nil {
		return
	}

	ui.Column().Style(s.Gap(11), s.Width(s.Fill)).Children(func() {
		// 1. Startup Auto-Sync & Merge Strategy Card
		renderSettingsGroupCard(app.T("sync.sec_auto"), func() {
			ui.Checkbox(ds.AutoOnOpen, app.T("sync.auto_on_open")).OnChange(func() {
				_ = app.SaveVault()
			})
			ui.Checkbox(ds.MergeOnPull, app.T("sync.merge_on_pull")).OnChange(func() {
				_ = app.SaveVault()
			})

			// Channel Selector Pills: Peer IP vs OSS Cloud Backup
			ui.Column().Style(s.Gap(4), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Text(app.T("sync.mode_label")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.Dynamic(func() {
					curMode := ds.Mode.Get()
					ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
						GhostPillButton(app.T("sync.mode_peer"), "http(s)://<ip>:9760", curMode == string(datasync.ModePeerIP), func() {
							ds.Mode.Set(string(datasync.ModePeerIP))
							_ = app.SaveVault()
						})
						GhostPillButton(app.T("sync.mode_oss"), "Aliyun OSS / AWS S3 / MinIO", curMode == string(datasync.ModeOSS), func() {
							ds.Mode.Set(string(datasync.ModeOSS))
							_ = app.SaveVault()
						})
					})
				})
			})

			// Client-side AES-256-GCM Sync Passphrase
			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("sync.passphrase")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				PasswordInputWithEye(app, ds.Passphrase, PasswordInputOptions{
					Placeholder: app.TP("sync.passphrase_ph"),
					OnChange:    func() { _ = app.SaveVault() },
					OuterStyle:  []s.Attr{s.Width(s.Fill)},
				})
			})
		})

		// 2A. Peer IP / LAN Sync Configuration Card
		ui.Show(func() bool { return ds.Mode.Get() == string(datasync.ModePeerIP) }, func() {
			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				renderSettingsGroupCard(app.T("sync.peer_sec"), func() {
					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("sync.peer_ip_label")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.PeerEndpoint).
							Placeholder(app.T("sync.peer_endpoint_ph")).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("sync.peer_token")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						PasswordInputWithEye(app, ds.PeerToken, PasswordInputOptions{
							Placeholder: "Bearer / X-Myterm-Token",
							Font:        "monospace",
							OnChange:    func() { _ = app.SaveVault() },
							OuterStyle:  []s.Attr{s.Width(s.Fill)},
						})
					})
					ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
						ui.PrimaryButton(app.T("sync.btn_pull_now")).OnClick(func() {
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
								defer cancel()
								_, _ = app.ExecuteDataSyncPull(ctx)
							}()
						})
						ui.Button(app.T("sync.btn_push_now")).OnClick(func() {
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
								defer cancel()
								_, _ = app.ExecuteDataSyncPush(ctx)
							}()
						})
					})
				})

				// Built-in LAN Sync Host Daemon (so another workstation can pull from this PC's IP!)
				renderSettingsGroupCard(app.T("sync.lan_srv_sec"), func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.TextInput(ds.LANBindAddr).
							Placeholder("0.0.0.0:9760").
							Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
						ui.Dynamic(func() {
							if ds.LANRunning.Get() {
								ui.Button(app.T("sync.lan_srv_stop")).OnClick(func() {
									app.StopEmbeddedLANSyncHost()
								})
							} else {
								GhostPillButton(app.T("sync.lan_srv_start"), "HTTP :9760", true, func() {
									_, _ = app.StartEmbeddedLANSyncHost()
								})
							}
						})
					})
					ui.Show(func() bool { return ds.LANStatusText.Get() != "" }, func() {
						ui.Text(ds.LANStatusText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Success))
					})
				})
			})
		})

		// 2B. Aliyun OSS / AWS S3 / MinIO Object Storage Backup Card
		ui.Show(func() bool { return ds.Mode.Get() == string(datasync.ModeOSS) }, func() {
			renderSettingsGroupCard(app.T("sync.oss_sec"), func() {
				// Reuse Saved OSS / S3 Connection Bookmark (or save current OSS settings as a connection item)
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					bms := app.ListSavedOSSBookmarks()
					opts := make([]string, 0, len(bms)+1)
					opts = append(opts, "")
					labels := map[string]string{"": app.TP("sync.oss_select_ph")}
					for _, bm := range bms {
						opts = append(opts, bm.ID)
						labels[bm.ID] = bm.Name
					}
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("sync.oss_saved_label")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						ui.SelectNamed(ds.SelectedOSSBookmark, opts, func(v string) string {
							if lbl, ok := labels[v]; ok {
								return lbl
							}
							return v
						}).OnChange(func() {
							id := ds.SelectedOSSBookmark.Peek()
							if id == "" {
								return
							}
							if err := app.ApplySavedOSSBookmarkToDataSync(id); err != nil {
								ds.StatusOK.Set(false)
								ds.StatusMsg.Set(err.Error())
							}
						}).Style(s.Grow(1), s.MinWidth(180))
						GhostPillButton(app.T("sync.oss_manage_btn"), app.TP("sync.oss_manage_btn"), false, func() {
							app.OpenS3ManagerModal()
						})
						GhostPillButton(app.T("sync.oss_save_bm_btn"), app.TP("sync.oss_save_bm_btn"), false, func() {
							if _, err := app.SaveCurrentDataSyncOSSAsBookmark(); err != nil {
								ds.StatusOK.Set(false)
								ds.StatusMsg.Set(err.Error())
							}
						})
					})
				})

				// Quick Provider Presets (No need to memorize OSS/S3 endpoints!)
				ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
					GhostPillButton(app.T("sync.preset_oss_hz"), "oss-cn-hangzhou.aliyuncs.com", false, func() {
						ds.OSSEndpoint.Set("oss-cn-hangzhou.aliyuncs.com")
						ds.OSSRegion.Set("cn-hangzhou")
						ds.OSSAuthStyle.Set("aliyun")
						ds.OSSPathStyle.Set(false)
					})
					GhostPillButton(app.T("sync.preset_oss_sg"), "oss-ap-southeast-1.aliyuncs.com", false, func() {
						ds.OSSEndpoint.Set("oss-ap-southeast-1.aliyuncs.com")
						ds.OSSRegion.Set("ap-southeast-1")
						ds.OSSAuthStyle.Set("aliyun")
						ds.OSSPathStyle.Set(false)
					})
					GhostPillButton("AWS S3 (Singapore)", "s3.ap-southeast-1.amazonaws.com", false, func() {
						ds.OSSEndpoint.Set("s3.ap-southeast-1.amazonaws.com")
						ds.OSSRegion.Set("ap-southeast-1")
						ds.OSSAuthStyle.Set("s3v4")
						ds.OSSPathStyle.Set(false)
					})
					GhostPillButton(app.T("sync.preset_minio"), "127.0.0.1:9000", false, func() {
						ds.OSSEndpoint.Set("http://127.0.0.1:9000")
						ds.OSSRegion.Set("us-east-1")
						ds.OSSAuthStyle.Set("s3v4")
						ds.OSSPathStyle.Set(true)
					})
				})

				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_endpoint")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.OSSEndpoint).OnChange(func() { _ = app.SaveVault() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_region")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.OSSRegion).OnChange(func() { _ = app.SaveVault() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_bucket")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.OSSBucket).OnChange(func() { _ = app.SaveVault() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_key")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.OSSObjectKey).OnChange(func() { _ = app.SaveVault() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_ak")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(ds.OSSAccessKey).OnChange(func() { _ = app.SaveVault() }).Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(app.T("sync.oss_sk")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						PasswordInputWithEye(app, ds.OSSSecretKey, PasswordInputOptions{
							Font:       "monospace",
							Height:     28,
							OnChange:   func() { _ = app.SaveVault() },
							OuterStyle: []s.Attr{s.Width(s.Fill)},
						})
					})
				})

				ui.Row().Style(s.Gap(12), s.Align(s.Center), s.Wrap(true)).Children(func() {
					ui.Text(app.T("sync.oss_auth_style")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.Select(ds.OSSAuthStyle, []string{"aliyun", "s3v4"}).OnChange(func() { _ = app.SaveVault() }).Style(s.Width(120), s.MinWidth(0))
					ui.Checkbox(ds.OSSPathStyle, app.T("sync.oss_path_style")).OnChange(func() { _ = app.SaveVault() })
				})

				ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
					ui.PrimaryButton(app.T("sync.btn_oss_backup")).OnClick(func() {
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
							defer cancel()
							_, _ = app.ExecuteDataSyncPush(ctx)
						}()
					})
					ui.Button(app.T("sync.btn_oss_restore")).OnClick(func() {
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
							defer cancel()
							_, _ = app.ExecuteDataSyncPull(ctx)
						}()
					})
				})
			})
		})

		// Sync Feedback Banner
		ui.Show(func() bool { return ds.StatusMsg.Get() != "" }, func() {
			ui.Dynamic(func() {
				ok := ds.StatusOK.Get()
				fg := s.Palette.Success
				if !ok {
					fg = s.Palette.Danger
				}
				ui.Text(ds.StatusMsg.Get()).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(fg))
			})
		})
	})
}

func renderSettingsGroupCard(title string, body func()) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(10, 12),
		s.Gap(8),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
		body()
	})
}

// ============================================================================
// 4. Anti-Memory-Dump Cryptographic Lock Screen Hardening (`pkg/memguard`)
// ============================================================================

type sealedTabSecret struct {
	TabID          string     `json:"tab_id"`
	RawURI         string     `json:"raw_uri"`
	Title          string     `json:"title"`
	LocalCmdDraft  string     `json:"local_cmd_draft,omitempty"`
	SendInput      string     `json:"send_input,omitempty"`
	TermScrollback string     `json:"term_scrollback,omitempty"`
	Frames         []FrameRow `json:"frames,omitempty"`
}

type sealedWorkspaceRAMSnapshot struct {
	MasterPassword  string                `json:"master_password,omitempty"`
	Bookmarks       []Bookmark            `json:"bookmarks"`
	BookmarkFolders []string              `json:"bookmark_folders,omitempty"`
	QuickCommands   []vault.QuickCommand  `json:"quick_commands"`
	SnippetFolders  []string              `json:"snippet_folders,omitempty"`
	SavedRelays     []vault.StoredRelayRule `json:"saved_relays,omitempty"`
	CommandHistory  []string              `json:"command_history,omitempty"`
	PacketHistory   []string              `json:"packet_history,omitempty"`
	SyncPeerToken   string                `json:"sync_peer_token,omitempty"`
	SyncPassphrase  string                `json:"sync_passphrase,omitempty"`
	SyncOSSSecret   string                `json:"sync_oss_secret,omitempty"`
	Tabs            []sealedTabSecret     `json:"tabs,omitempty"`
}

// EnrollLockEnclavePassword registers or updates the X25519 public-key sealing enclave
// so `SealWorkspaceMemoryOnLock` can encrypt all RAM secrets even on unattended idle auto-lock!
func (a *AppState) EnrollLockEnclavePassword(password string) error {
	if a == nil || password == "" {
		return nil
	}
	if a.MemEnclave == nil {
		a.MemEnclave = memguard.NewAsymmetricVaultEnclave()
	}
	if a.MemEnclave.IsSealed() {
		return memguard.ErrAlreadySealed
	}
	return a.MemEnclave.EnrollPassword(password)
}

// RotateLockEnclavePassword rotates the enclave password after verifying oldPassword when already enrolled.
func (a *AppState) RotateLockEnclavePassword(oldPassword, newPassword string) error {
	if a == nil || newPassword == "" {
		return nil
	}
	if a.MemEnclave == nil {
		a.MemEnclave = memguard.NewAsymmetricVaultEnclave()
	}
	return a.MemEnclave.RotatePassword(oldPassword, newPassword)
}

// SealWorkspaceMemoryOnLock encrypts all sensitive in-memory workspace structures (passwords, URIs,
// bookmarks, history, snippets, sync tokens, captured packet bytes, and terminal scrollback) into
// the X25519 + AES-256-GCM Zero-Key-In-RAM enclave, wipes all plaintext buffers in place, and triggers GC!
func (a *AppState) SealWorkspaceMemoryOnLock() error {
	if a == nil {
		return nil
	}
	if a.MemEnclave == nil {
		a.MemEnclave = memguard.NewAsymmetricVaultEnclave()
	}
	if a.MemEnclave.IsSealed() {
		return nil
	}
	// If MasterPassword was loaded prior to enrollment, enroll it now and immediately scrub MasterPassword!
	if !a.MemEnclave.HasKey() && a.MasterPassword != "" {
		_ = a.MemEnclave.EnrollPassword(a.MasterPassword)
	}
	if !a.MemEnclave.HasKey() {
		return memguard.ErrNoKeyConfigured
	}

	tabs := a.Tabs.Peek()
	tabSecrets := make([]sealedTabSecret, 0, len(tabs))
	for _, tb := range tabs {
		ts := sealedTabSecret{
			TabID:         tb.ID,
			RawURI:        tb.RawURI,
			Title:         tb.Title.Peek(),
			LocalCmdDraft: tb.LocalCmdDraft.Peek(),
			SendInput:     tb.SendInput.Peek(),
			Frames:        tb.Frames.Peek(),
		}
		if tb.Term != nil {
			ts.TermScrollback = tb.Term.Text()
		}
		tabSecrets = append(tabSecrets, ts)
	}

	snap := sealedWorkspaceRAMSnapshot{
		MasterPassword:  a.MasterPassword,
		Bookmarks:       a.Bookmarks.Peek(),
		BookmarkFolders: a.BookmarkFolders.Peek(),
		QuickCommands:   a.QuickCommands.Peek(),
		SnippetFolders:  a.SnippetFolders.Peek(),
		SavedRelays:     a.SavedRelays.Peek(),
		CommandHistory:  a.CommandHistory.Peek(),
		PacketHistory:   a.PacketHistory.Peek(),
		Tabs:            tabSecrets,
	}
	if a.DataSync != nil {
		snap.SyncPeerToken = a.DataSync.PeerToken.Peek()
		snap.SyncPassphrase = a.DataSync.Passphrase.Peek()
		snap.SyncOSSSecret = a.DataSync.OSSSecretKey.Peek()
	}

	if err := a.MemEnclave.SealJSON(&snap); err != nil {
		return err
	}

	// Scrub all mutable byte arrays & string slices in RAM!
	a.MasterPassword = ""
	bms := a.Bookmarks.Peek()
	for i := range bms {
		bms[i].URI = ""
		bms[i].Name = ""
		bms[i].Folder = ""
	}
	a.Bookmarks.Set(nil)
	a.BookmarkFolders.Set(nil)

	qcs := a.QuickCommands.Peek()
	for i := range qcs {
		qcs[i].Payload = ""
		qcs[i].Label = ""
	}
	a.QuickCommands.Set(nil)
	a.SnippetFolders.Set(nil)
	a.SavedRelays.Set(nil)

	ch := a.CommandHistory.Peek()
	memguard.WipeStringSlice(ch)
	a.CommandHistory.Set(nil)

	ph := a.PacketHistory.Peek()
	memguard.WipeStringSlice(ph)
	a.PacketHistory.Set(nil)

	if a.DataSync != nil {
		a.DataSync.PeerToken.Set("")
		a.DataSync.Passphrase.Set("")
		a.DataSync.OSSSecretKey.Set("")
	}
	if a.Settings != nil {
		a.Settings.CurrentMasterPw.Set("")
		a.Settings.NewMasterPw.Set("")
		a.Settings.BackupPassInput.Set("")
		a.Settings.PasteGuardText.Set("")
	}
	if a.DraftState != nil && a.DraftState.SerialPicker != nil {
		a.DraftState.SerialPicker.RemotePass.Set("")
	}
	if a.SudoUI != nil {
		a.SudoUI.PasswordInput.Set("")
	}
	if a.SSHKeyMgr != nil {
		a.SSHKeyMgr.NewPass.Set("")
	}
	if v, ok := appKeyringMap.Load(a); ok && v != nil {
		kr := v.(*KeyringStudioState)
		kr.MasterPwInput.Set("")
		kr.EditPassword.Set("")
		kr.EditTOTPSecret.Set("")
		kr.EditPrivateKeyPEM.Set("")
		kr.EditKeyPassphrase.Set("")
		kr.EditSecretKey.Set("")
		kr.KDBXPassword.Set("")
		kr.GenSSHPass.Set("")
		kr.GenOutput.Set("")
	}
	if v, ok := appUpdaterMap.Load(a); ok && v != nil {
		v.(*UpdaterUIState).SudoPassword.Set("")
	}
	a.clipGuard.mu.Lock()
	a.clipGuard.lastRemoteText = ""
	a.clipGuard.lastRemoteFilesSig = ""
	a.clipGuard.mu.Unlock()

	// Scrub open TabSession URIs, frame ring buffers, drafts, and VT terminal scrollback screens!
	for _, tb := range tabs {
		tb.RawURI = dataprotect.StripURISecrets(tb.RawURI)
		tb.LocalCmdDraft.Set("")
		tb.SendInput.Set("")
		tb.LastSelectedText.Set("")
		tb.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tb)

		frames := tb.Frames.Peek()
		for i := range frames {
			memguard.WipeBytes(frames[i].Raw)
			frames[i].HexPreview = ""
			frames[i].ASCIIText = ""
		}
		tb.Frames.Set(nil)

		if tb.OpsState != nil {
			tb.OpsState.WipeSudoSecrets()
		}
		if tb.DesktopView != nil {
			dv := tb.DesktopView
			dv.clipMu.Lock()
			dv.LastRemoteClip = ""
			dv.LastPushedLocalText = ""
			dv.IgnoredPreDropText = ""
			dv.LastPushedLocalFilesSig = ""
			dv.IgnoredPreDropFilesSig = ""
			dv.HasStagedRemoteFiles = false
			dv.clipMu.Unlock()
			dv.ClipText.Set("")
		}
		if tb.Term != nil {
			// ANSI CSI 2J (clear visible screen) + CSI 3J (purge scrollback buffer in pure-Go vtterm!) + CSI H
			tb.Term.Feed([]byte("\x1b[2J\x1b[3J\x1b[H[LOCKED — RAM ENCRYPTED]"))
		}
	}

	// Reclaim freed heap spans immediately so process memory dumps cannot recover stale strings!
	memguard.ForceHeapScrub()
	return nil
}

// UnsealWorkspaceMemoryOnUnlock authenticates candidatePw against the X25519 + AES-256-GCM enclave
// and restores all workspace structures & terminal scrollback losslessly!
func (a *AppState) UnsealWorkspaceMemoryOnUnlock(candidatePw string) (bool, error) {
	if a == nil || a.MemEnclave == nil || !a.MemEnclave.IsSealed() {
		return false, memguard.ErrNotSealed
	}
	var snap sealedWorkspaceRAMSnapshot
	if err := a.MemEnclave.VerifyAndUnsealJSON(candidatePw, &snap); err != nil {
		return false, err
	}

	a.MasterPassword = snap.MasterPassword
	a.Bookmarks.Set(snap.Bookmarks)
	a.BookmarkFolders.Set(snap.BookmarkFolders)
	a.QuickCommands.Set(snap.QuickCommands)
	a.SnippetFolders.Set(snap.SnippetFolders)
	a.SavedRelays.Set(snap.SavedRelays)
	a.CommandHistory.Set(snap.CommandHistory)
	a.PacketHistory.Set(snap.PacketHistory)

	if a.DataSync != nil {
		a.DataSync.PeerToken.Set(snap.SyncPeerToken)
		a.DataSync.Passphrase.Set(snap.SyncPassphrase)
		a.DataSync.OSSSecretKey.Set(snap.SyncOSSSecret)
	}

	byID := make(map[string]sealedTabSecret, len(snap.Tabs))
	for _, ts := range snap.Tabs {
		byID[ts.TabID] = ts
	}
	for _, tb := range a.Tabs.Peek() {
		if ts, ok := byID[tb.ID]; ok {
			tb.RawURI = ts.RawURI
			tb.Title.Set(ts.Title)
			tb.LocalCmdDraft.Set(ts.LocalCmdDraft)
			tb.SendInput.Set(ts.SendInput)
			if len(ts.Frames) > 0 {
				tb.Frames.Set(ts.Frames)
			}
			if tb.Term != nil && ts.TermScrollback != "" {
				restored := strings.ReplaceAll(ts.TermScrollback, "\n", "\r\n")
				tb.Term.Feed([]byte("\x1b[2J\x1b[3J\x1b[H" + restored))
			}
		}
	}
	return true, nil
}


// ListSavedOSSBookmarks returns all saved s3:// and s3s:// connection items from app.Bookmarks.
func (a *AppState) ListSavedOSSBookmarks() []Bookmark {
	if a == nil || a.Bookmarks == nil {
		return nil
	}
	var out []Bookmark
	for _, bm := range a.Bookmarks.Get() {
		sc := ExtractURIScheme(bm.URI)
		if sc == "s3" || sc == "s3s" {
			out = append(out, bm)
		}
	}
	return out
}

// ApplySavedOSSBookmarkToDataSync populates Data Sync OSS backup settings from a saved s3:// or s3s:// bookmark
// (including bound Keyring credentials when configured) and persists the updated sync settings.
func (a *AppState) ApplySavedOSSBookmarkToDataSync(bmID string) error {
	if a == nil || a.DataSync == nil {
		return fmt.Errorf("datasync not initialized")
	}
	id := strings.TrimSpace(bmID)
	if id == "" {
		return fmt.Errorf("empty bookmark id")
	}
	var target *Bookmark
	for _, bm := range a.Bookmarks.Peek() {
		sc := ExtractURIScheme(bm.URI)
		if (sc == "s3" || sc == "s3s") && bm.ID == id {
			cp := bm
			target = &cp
			break
		}
	}
	if target == nil {
		return fmt.Errorf("oss bookmark %q not found", id)
	}
	scheme, cfg, err := protocol.ParseURI(target.URI)
	if err != nil {
		return err
	}
	if krOverrides, lockedName, krErr := a.ResolveKeyringForURI(target.URI); krErr != nil {
		if lockedName != "" {
			return fmt.Errorf("keyring vault %q is locked: %w", lockedName, krErr)
		}
		return krErr
	} else {
		for k, v := range krOverrides {
			cfg[k] = v
		}
	}

	host := strings.TrimSpace(cfg.String("host"))
	port := cfg.Int("port")
	useTLS := strings.EqualFold(scheme, "s3s") || cfg.Bool("tls")
	endpoint := host
	if port > 0 && !((useTLS && port == 443) || (!useTLS && port == 80)) {
		endpoint = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if endpoint != "" && !strings.Contains(endpoint, "://") && !useTLS {
		endpoint = "http://" + endpoint
	}
	region := strings.TrimSpace(cfg.String("region"))
	bucket := strings.Trim(strings.TrimSpace(cfg.String("bucket")), "/")
	if bucket == "" {
		if rawP := strings.Trim(strings.TrimSpace(cfg.String("path")), "/"); rawP != "" {
			bucket = strings.SplitN(rawP, "/", 2)[0]
		}
	}
	ak := strings.TrimSpace(cfg.String("access_key_id"))
	if ak == "" {
		ak = strings.TrimSpace(cfg.String("user"))
	}
	sk := strings.TrimSpace(cfg.String("secret_access_key"))
	if sk == "" {
		sk = strings.TrimSpace(cfg.String("password"))
	}
	vendor := strings.ToLower(strings.TrimSpace(cfg.String("vendor")))
	authStyle := "s3v4"
	if vendor == "aliyun" || vendor == "oss" || strings.Contains(strings.ToLower(host), "aliyuncs.com") {
		authStyle = "aliyun"
	}

	ds := a.DataSync
	ds.SelectedOSSBookmark.Set(target.ID)
	if endpoint != "" {
		ds.OSSEndpoint.Set(endpoint)
	}
	if region != "" {
		ds.OSSRegion.Set(region)
	}
	if bucket != "" {
		ds.OSSBucket.Set(bucket)
	}
	if ak != "" {
		ds.OSSAccessKey.Set(ak)
	}
	if sk != "" {
		ds.OSSSecretKey.Set(sk)
	}
	ds.OSSAuthStyle.Set(authStyle)
	ds.OSSPathStyle.Set(cfg.Bool("path_style"))
	ds.StatusOK.Set(true)
	ds.StatusMsg.Set("[OK] " + a.TP("sync.oss_loaded_bm") + ": " + target.Name)
	_ = a.SaveVault()
	return nil
}

// SaveCurrentDataSyncOSSAsBookmark saves or updates an s3s:// or s3:// bookmark in app.Bookmarks from Data Sync OSS settings.
func (a *AppState) SaveCurrentDataSyncOSSAsBookmark() (Bookmark, error) {
	if a == nil || a.DataSync == nil {
		return Bookmark{}, fmt.Errorf("datasync not initialized")
	}
	ds := a.DataSync
	rawEP := strings.TrimSpace(ds.OSSEndpoint.Peek())
	if rawEP == "" {
		return Bookmark{}, fmt.Errorf("oss endpoint is empty")
	}
	if !strings.Contains(rawEP, "://") {
		rawEP = "https://" + rawEP
	}
	parsedURL, err := url.Parse(rawEP)
	if err != nil || parsedURL.Hostname() == "" {
		return Bookmark{}, fmt.Errorf("invalid oss endpoint %q", rawEP)
	}
	scheme := "s3s"
	useTLS := true
	if strings.EqualFold(parsedURL.Scheme, "http") {
		scheme = "s3"
		useTLS = false
	}
	vendor := "s3"
	if strings.EqualFold(ds.OSSAuthStyle.Peek(), "aliyun") || strings.Contains(strings.ToLower(parsedURL.Hostname()), "aliyuncs.com") {
		vendor = "oss"
	}
	var uInfo *url.Userinfo
	ak := strings.TrimSpace(ds.OSSAccessKey.Peek())
	sk := strings.TrimSpace(ds.OSSSecretKey.Peek())
	if ak != "" {
		if sk != "" {
			uInfo = url.UserPassword(ak, sk)
		} else {
			uInfo = url.User(ak)
		}
	}
	q := url.Values{}
	q.Set("vendor", vendor)
	if r := strings.TrimSpace(ds.OSSRegion.Peek()); r != "" {
		q.Set("region", r)
	}
	if b := strings.Trim(strings.TrimSpace(ds.OSSBucket.Peek()), "/"); b != "" {
		q.Set("bucket", b)
	}
	q.Set("tls", strconv.FormatBool(useTLS))
	q.Set("path_style", strconv.FormatBool(ds.OSSPathStyle.Peek()))
	outURL := url.URL{
		Scheme:   scheme,
		User:     uInfo,
		Host:     parsedURL.Host,
		Path:     "/",
		RawQuery: q.Encode(),
	}
	bucket := strings.Trim(strings.TrimSpace(ds.OSSBucket.Peek()), "/")
	name := parsedURL.Hostname()
	if bucket != "" {
		name = bucket + " (" + parsedURL.Hostname() + ")"
	}
	bmID := strings.TrimSpace(ds.SelectedOSSBookmark.Peek())
	if bmID == "" {
		bmID = fmt.Sprintf("bm-oss-%d", time.Now().UnixNano())
	}
	bm := Bookmark{
		ID:       bmID,
		Name:     name,
		Group:    "Object Storage",
		URI:      outURL.String(),
		BadgeHex: "#0ea5e9",
	}
	cur := append([]Bookmark{}, a.Bookmarks.Peek()...)
	updated := false
	for i := range cur {
		if cur[i].ID == bmID {
			cur[i] = bm
			updated = true
			break
		}
	}
	if !updated {
		cur = append(cur, bm)
	}
	a.Bookmarks.Set(cur)
	ds.SelectedOSSBookmark.Set(bm.ID)
	ds.StatusOK.Set(true)
	ds.StatusMsg.Set("[OK] " + a.TP("sync.oss_saved_bm") + ": " + bm.Name)
	_ = a.SaveVault()
	return bm, nil
}
