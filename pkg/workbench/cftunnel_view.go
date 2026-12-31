// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file cftunnel_view.go
 * @brief Workbench controller & zero-overflow UI card for streamlined non-account Cloudflare Penetration Tunnels
 *        (`pkg/cftunnel`) in `myterm v2.1.0`:
 *        1. Downloaded `cloudflared` binary lifecycle bar: 1-click Auto-Install, 1-click in-place Update (`UpdateCloudflaredBinaryAsync`),
 *           and safe 1-click Delete (`RemoveDownloadedCloudflaredBinary`) for managed binaries in `~/.myterm/bin`.
 *        2. Zero-Account Quick Tunnels (`quick`, Tab 1 Default: `https://<subdomain>.trycloudflare.com`).
 *        3. Lightweight Connector Token Tunnels (`token`: `TUNNEL_TOKEN` process env isolation without account login/OAuth).
 *        4. Client-Side Cloudflare Access Bridges (`access`: 100% Pure-Go WebSocket + optional CLI delegation).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/cftunnel"
	"myterm/pkg/vault"
)

// CFTunnelUIState holds reactive UI signals for the streamlined 3-tab non-account Cloudflare Tunnel workbench card.
type CFTunnelUIState struct {
	ActiveTab *ui.Signal[string] // "quick" (default #1), "token", "access"

	// Binary discovery, 1-click installer, updater & uninstaller state
	BinaryPath     *ui.Signal[string]
	BinaryFound    *ui.Signal[bool]
	BinaryVersion  *ui.Signal[string]
	BinaryManaged  *ui.Signal[bool]
	Installing     *ui.Signal[bool]
	Updating       *ui.Signal[bool]
	InstallPctText *ui.Signal[string]

	// Shared advanced edge transport controls (`--edge-ip-version`, `--post-quantum`)
	EdgeIPVersion *ui.Signal[string] // "auto", "4", "6"
	PostQuantum   *ui.Signal[bool]

	// Tab 1 (Default): Quick Tunnel (`*.trycloudflare.com`, zero account needed)
	QuickName        *ui.Signal[string]
	QuickOriginURL   *ui.Signal[string]
	QuickProtocol    *ui.Signal[string] // "auto", "quic", "http2"
	QuickNoTLSVerify *ui.Signal[bool]
	QuickHostHeader  *ui.Signal[string]
	QuickAllowedMail *ui.Signal[string]

	// Tab 2: Lightweight Connector Token (`TUNNEL_TOKEN`, zero account login/OAuth)
	TokenName     *ui.Signal[string]
	TunnelToken   *ui.Signal[string]
	TokenProtocol *ui.Signal[string]

	// Tab 3: Client-Side Cloudflare Access WebSocket Bridge (Pure-Go)
	AccessHostname    *ui.Signal[string]
	AccessScheme      *ui.Signal[string] // "ssh", "sftp", "rdp", "vnc", "mydesk", "tcp"
	AccessUser        *ui.Signal[string]
	AccessLocalBind   *ui.Signal[string]
	AccessTokenID     *ui.Signal[string]
	AccessTokenSecret *ui.Signal[string]
	AccessUseCLI      *ui.Signal[bool]

	// Live tunnel & access bridge snapshots
	Tunnels      *ui.Signal[[]cftunnel.TunnelSnapshot]
	AccessItems  *ui.Signal[[]cftunnel.AccessBridgeSnapshot]
	ErrorText    *ui.Signal[string]
	CustomDLURL  string // Optional test override for binary installer/updater URL
	CustomDLKind string
	CustomDLDir  string
	probedOnce   sync.Once
}

// NewCFTunnelUIState initializes reactive signals for the streamlined non-account Cloudflare Tunnel card,
// defaulting to zero-account Quick Tunnel (`"quick"`) as Tab 1.
func NewCFTunnelUIState() *CFTunnelUIState {
	return &CFTunnelUIState{
		ActiveTab:         ui.NewSignal("quick"),
		BinaryPath:        ui.NewSignal(""),
		BinaryFound:       ui.NewSignal(false),
		BinaryVersion:     ui.NewSignal(""),
		BinaryManaged:     ui.NewSignal(false),
		Installing:        ui.NewSignal(false),
		Updating:          ui.NewSignal(false),
		InstallPctText:    ui.NewSignal(""),
		EdgeIPVersion:     ui.NewSignal("auto"),
		PostQuantum:       ui.NewSignal(false),
		QuickName:         ui.NewSignal(""),
		QuickOriginURL:    ui.NewSignal("http://127.0.0.1:8799"),
		QuickProtocol:     ui.NewSignal("auto"),
		QuickNoTLSVerify:  ui.NewSignal(false),
		QuickHostHeader:   ui.NewSignal(""),
		QuickAllowedMail:  ui.NewSignal(""),
		TokenName:         ui.NewSignal(""),
		TunnelToken:       ui.NewSignal(""),
		TokenProtocol:     ui.NewSignal("auto"),
		AccessHostname:    ui.NewSignal(""),
		AccessScheme:      ui.NewSignal("ssh"),
		AccessUser:        ui.NewSignal("root"),
		AccessLocalBind:   ui.NewSignal("127.0.0.1:0"),
		AccessTokenID:     ui.NewSignal(""),
		AccessTokenSecret: ui.NewSignal(""),
		AccessUseCLI:      ui.NewSignal(false),
		Tunnels:           ui.NewSignalFunc([]cftunnel.TunnelSnapshot{}, nil),
		AccessItems:       ui.NewSignalFunc([]cftunnel.AccessBridgeSnapshot{}, nil),
		ErrorText:         ui.NewSignal(""),
	}
}

// ToStoredCloudflareConfig snapshots user-configured non-account Cloudflare Quick, Token, and Access settings for Vault persistence.
func (u *CFTunnelUIState) ToStoredCloudflareConfig() *vault.StoredCloudflareConfig {
	if u == nil {
		return nil
	}
	tab := strings.ToLower(strings.TrimSpace(u.ActiveTab.Peek()))
	if tab != "quick" && tab != "token" && tab != "access" {
		tab = "quick"
	}
	return &vault.StoredCloudflareConfig{
		ActiveTab:         tab,
		BinaryPath:        strings.TrimSpace(u.BinaryPath.Peek()),
		EdgeIPVersion:     strings.TrimSpace(u.EdgeIPVersion.Peek()),
		PostQuantum:       u.PostQuantum.Peek(),
		QuickOriginURL:    strings.TrimSpace(u.QuickOriginURL.Peek()),
		QuickProtocol:     strings.TrimSpace(u.QuickProtocol.Peek()),
		QuickNoTLSVerify:  u.QuickNoTLSVerify.Peek(),
		QuickHostHeader:   strings.TrimSpace(u.QuickHostHeader.Peek()),
		QuickAllowedMail:  strings.TrimSpace(u.QuickAllowedMail.Peek()),
		TokenName:         strings.TrimSpace(u.TokenName.Peek()),
		TunnelToken:       strings.TrimSpace(u.TunnelToken.Peek()),
		TokenProtocol:     strings.TrimSpace(u.TokenProtocol.Peek()),
		AccessHostname:    strings.TrimSpace(u.AccessHostname.Peek()),
		AccessScheme:      strings.TrimSpace(u.AccessScheme.Peek()),
		AccessUser:        strings.TrimSpace(u.AccessUser.Peek()),
		AccessLocalBind:   strings.TrimSpace(u.AccessLocalBind.Peek()),
		AccessTokenID:     strings.TrimSpace(u.AccessTokenID.Peek()),
		AccessTokenSecret: strings.TrimSpace(u.AccessTokenSecret.Peek()),
		AccessUseCLI:      u.AccessUseCLI.Peek(),
	}
}

// ApplyStoredCloudflareConfig restores persisted Cloudflare Quick, Token, and Access settings from Vault.
// Legacy `"account"` tab values from older Vault files are automatically normalized to `"quick"`.
func (u *CFTunnelUIState) ApplyStoredCloudflareConfig(cfg *vault.StoredCloudflareConfig) {
	if u == nil || cfg == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(cfg.ActiveTab)) {
	case "quick", "token", "access":
		u.ActiveTab.Set(strings.ToLower(strings.TrimSpace(cfg.ActiveTab)))
	default:
		u.ActiveTab.Set("quick")
	}
	if cfg.BinaryPath != "" {
		info := cftunnel.DetectBinaryInDir(cfg.BinaryPath, u.CustomDLDir)
		u.BinaryFound.Set(info.Found)
		u.BinaryManaged.Set(info.IsManaged || info.ManagedPath != "")
		if info.Found {
			u.BinaryPath.Set(info.Path)
			u.BinaryVersion.Set(info.Version)
		}
	}
	if cfg.EdgeIPVersion != "" {
		u.EdgeIPVersion.Set(cfg.EdgeIPVersion)
	}
	u.PostQuantum.Set(cfg.PostQuantum)
	if cfg.QuickOriginURL != "" {
		u.QuickOriginURL.Set(cfg.QuickOriginURL)
	}
	if cfg.QuickProtocol != "" {
		u.QuickProtocol.Set(cfg.QuickProtocol)
	}
	u.QuickNoTLSVerify.Set(cfg.QuickNoTLSVerify)
	u.QuickHostHeader.Set(cfg.QuickHostHeader)
	u.QuickAllowedMail.Set(cfg.QuickAllowedMail)
	if cfg.TokenName != "" {
		u.TokenName.Set(cfg.TokenName)
	}
	if cfg.TunnelToken != "" {
		u.TunnelToken.Set(cfg.TunnelToken)
	}
	if cfg.TokenProtocol != "" {
		u.TokenProtocol.Set(cfg.TokenProtocol)
	}
	if cfg.AccessHostname != "" {
		u.AccessHostname.Set(cfg.AccessHostname)
	}
	if cfg.AccessScheme != "" {
		u.AccessScheme.Set(cfg.AccessScheme)
	}
	if cfg.AccessUser != "" {
		u.AccessUser.Set(cfg.AccessUser)
	}
	if cfg.AccessLocalBind != "" {
		u.AccessLocalBind.Set(cfg.AccessLocalBind)
	}
	u.AccessTokenID.Set(cfg.AccessTokenID)
	u.AccessTokenSecret.Set(cfg.AccessTokenSecret)
	u.AccessUseCLI.Set(cfg.AccessUseCLI)
}

// EnsureCloudflaredBinaryProbed performs the initial `cloudflared` binary scan at most once on demand.
func (a *AppState) EnsureCloudflaredBinaryProbed() {
	if a == nil {
		return
	}
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	a.CFTunnelUI.probedOnce.Do(func() {
		a.RefreshCloudflaredBinaryStatus()
	})
}

// RefreshCloudflaredBinaryStatus probes the local machine and managed directory (`~/.myterm/bin`) for `cloudflared`.
func (a *AppState) RefreshCloudflaredBinaryStatus() cftunnel.BinaryInfo {
	if a == nil {
		return cftunnel.BinaryInfo{}
	}
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	u := a.CFTunnelUI
	custom := strings.TrimSpace(u.BinaryPath.Peek())
	info := cftunnel.DetectBinaryInDir(custom, u.CustomDLDir)
	u.BinaryFound.Set(info.Found)
	u.BinaryManaged.Set(info.IsManaged || info.ManagedPath != "")
	if info.Found {
		u.BinaryPath.Set(info.Path)
		u.BinaryVersion.Set(info.Version)
	} else {
		u.BinaryVersion.Set("")
	}
	return info
}

// InstallCloudflaredBinaryAsync downloads and installs the official `cloudflared` release into `~/.myterm/bin`.
func (a *AppState) InstallCloudflaredBinaryAsync() {
	a.downloadOrUpdateCloudflaredAsync(false)
}

// UpdateCloudflaredBinaryAsync stops any active CLI tunnels (releasing OS file locks) and updates the managed
// `cloudflared` executable in `~/.myterm/bin` to the latest official release.
func (a *AppState) UpdateCloudflaredBinaryAsync() {
	a.downloadOrUpdateCloudflaredAsync(true)
}

func (a *AppState) downloadOrUpdateCloudflaredAsync(isUpdate bool) {
	if a == nil {
		return
	}
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	u := a.CFTunnelUI
	if u.Installing.Peek() {
		return
	}
	if isUpdate && a.CFTunnelMgr != nil {
		for _, sn := range a.CFTunnelMgr.Snapshots() {
			a.CFTunnelMgr.StopTunnel(sn.ID)
		}
	}

	u.Installing.Set(true)
	u.Updating.Set(isUpdate)
	u.ErrorText.Set("")
	u.InstallPctText.Set("0%")
	if isUpdate {
		a.StatusBanner.Set(a.TP("cftunnel.updating_msg"))
	} else {
		a.StatusBanner.Set(a.TP("cftunnel.installing_msg"))
	}

	dlURL := u.CustomDLURL
	dlKind := u.CustomDLKind
	dlDir := u.CustomDLDir

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		progressFn := func(done, total int64) {
			var badge string
			if total > 0 {
				pct := int(min(int64(100), (done*100)/total))
				badge = fmt.Sprintf("%d%%", pct)
			} else {
				badge = formatCompactBytes(uint64(max(int64(0), done)))
			}
			a.PostUI(func() {
				u.InstallPctText.Set(badge)
			})
		}

		var installedPath string
		var err error
		if isUpdate {
			installedPath, err = cftunnel.UpdateBinary(ctx, "", "", dlURL, dlKind, dlDir, progressFn)
		} else {
			installedPath, err = cftunnel.InstallBinary(ctx, "", "", dlURL, dlKind, dlDir, progressFn)
		}
		var info cftunnel.BinaryInfo
		if err == nil {
			info = cftunnel.DetectBinaryInDir(installedPath, dlDir)
		}
		a.PostUI(func() {
			u.Installing.Set(false)
			u.Updating.Set(false)
			u.InstallPctText.Set("")
			if err != nil {
				u.ErrorText.Set(err.Error())
				a.StatusBanner.Set("cloudflared: " + err.Error())
				return
			}
			u.BinaryPath.Set(installedPath)
			u.BinaryFound.Set(info.Found)
			u.BinaryVersion.Set(info.Version)
			u.BinaryManaged.Set(true)
			if isUpdate {
				a.StatusBanner.Set(a.TP("cftunnel.updated_msg") + ": " + info.Version)
			} else {
				a.StatusBanner.Set(a.TP("cftunnel.installed_msg") + ": " + installedPath)
			}
			_ = a.SaveVault()
		})
	}()
}

// RemoveDownloadedCloudflaredBinary stops active CLI tunnels and removes the managed downloaded `cloudflared`
// binary inside `~/.myterm/bin` (or `CustomDLDir`), leaving system package-manager binaries untouched.
func (a *AppState) RemoveDownloadedCloudflaredBinary() error {
	if a == nil {
		return fmt.Errorf("nil app state")
	}
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	u := a.CFTunnelUI
	if u.Installing.Peek() {
		err := fmt.Errorf("%s", a.TP("cftunnel.delete_bin_busy"))
		u.ErrorText.Set(err.Error())
		return err
	}
	if a.CFTunnelMgr != nil {
		for _, sn := range a.CFTunnelMgr.Snapshots() {
			a.CFTunnelMgr.StopTunnel(sn.ID)
		}
	}

	removedPath, err := cftunnel.RemoveManagedBinary("", u.CustomDLDir)
	if err != nil {
		u.ErrorText.Set(err.Error())
		a.StatusBanner.Set("cloudflared: " + err.Error())
		return err
	}

	curPath := strings.TrimSpace(u.BinaryPath.Peek())
	if curPath == removedPath || cftunnel.IsManagedBinaryPath(curPath, u.CustomDLDir) {
		u.BinaryPath.Set("")
	}
	u.ErrorText.Set("")
	a.RefreshCloudflaredBinaryStatus()
	a.StatusBanner.Set(a.TP("cftunnel.deleted_bin_msg") + ": " + removedPath)
	_ = a.SaveVault()
	return nil
}

func (a *AppState) ensureCFTunnelManager() *cftunnel.Manager {
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	a.EnsureCloudflaredBinaryProbed()
	if a.CFTunnelMgr == nil {
		a.CFTunnelMgr = cftunnel.NewManager(func() {
			if a.CFTunnelMgr == nil || a.CFTunnelUI == nil {
				return
			}
			tSnaps := a.CFTunnelMgr.Snapshots()
			aSnaps := a.CFTunnelMgr.AccessSnapshots()
			a.PostUI(func() {
				a.CFTunnelUI.Tunnels.Set(tSnaps)
				a.CFTunnelUI.AccessItems.Set(aSnaps)
			})
		})
	}
	return a.CFTunnelMgr
}

// StartCloudflareQuickTunnel launches a zero-account `*.trycloudflare.com` penetration tunnel for `QuickOriginURL`.
func (a *AppState) StartCloudflareQuickTunnel() (string, error) {
	if a == nil {
		return "", fmt.Errorf("nil app state")
	}
	mgr := a.ensureCFTunnelManager()
	u := a.CFTunnelUI
	id, err := mgr.StartTunnel(cftunnel.TunnelConfig{
		Name:           strings.TrimSpace(u.QuickName.Peek()),
		Mode:           cftunnel.ModeQuick,
		BinaryPath:     strings.TrimSpace(u.BinaryPath.Peek()),
		OriginURL:      strings.TrimSpace(u.QuickOriginURL.Peek()),
		Protocol:       strings.TrimSpace(u.QuickProtocol.Peek()),
		EdgeIPVersion:  strings.TrimSpace(u.EdgeIPVersion.Peek()),
		PostQuantum:    u.PostQuantum.Peek(),
		NoTLSVerify:    u.QuickNoTLSVerify.Peek(),
		HTTPHostHeader: strings.TrimSpace(u.QuickHostHeader.Peek()),
		AllowedMail:    strings.TrimSpace(u.QuickAllowedMail.Peek()),
	})
	if err != nil {
		u.ErrorText.Set(err.Error())
		a.StatusBanner.Set("cloudflared: " + err.Error())
		return "", err
	}
	u.ErrorText.Set("")
	_ = a.SaveVault()
	a.StatusBanner.Set(a.TP("cftunnel.started_quick_msg"))
	return id, nil
}

// StartCloudflareTokenTunnel launches a lightweight connector token tunnel (`TUNNEL_TOKEN` env isolation).
func (a *AppState) StartCloudflareTokenTunnel() (string, error) {
	if a == nil {
		return "", fmt.Errorf("nil app state")
	}
	mgr := a.ensureCFTunnelManager()
	u := a.CFTunnelUI
	cleanTok := cftunnel.ExtractCleanTunnelToken(u.TunnelToken.Peek())
	id, err := mgr.StartTunnel(cftunnel.TunnelConfig{
		Name:          strings.TrimSpace(u.TokenName.Peek()),
		Mode:          cftunnel.ModeToken,
		BinaryPath:    strings.TrimSpace(u.BinaryPath.Peek()),
		TunnelToken:   cleanTok,
		Protocol:      strings.TrimSpace(u.TokenProtocol.Peek()),
		EdgeIPVersion: strings.TrimSpace(u.EdgeIPVersion.Peek()),
		PostQuantum:   u.PostQuantum.Peek(),
	})
	if err != nil {
		u.ErrorText.Set(err.Error())
		a.StatusBanner.Set("cloudflared: " + err.Error())
		return "", err
	}
	u.ErrorText.Set("")
	_ = a.SaveVault()
	a.StatusBanner.Set(a.TP("cftunnel.started_token_msg"))
	return id, nil
}

// ExposeLocalShareViaCloudflare normalizes a running local Web/File Share URL to `127.0.0.1:<port>`
// and immediately launches a Cloudflare Quick Tunnel (`*.trycloudflare.com`) to expose it publicly.
func (a *AppState) ExposeLocalShareViaCloudflare(label, rawShareURL string) (string, error) {
	if a == nil {
		return "", fmt.Errorf("nil app state")
	}
	mgr := a.ensureCFTunnelManager()
	u := a.CFTunnelUI

	localOrigin := normalizeLocalShareOrigin(rawShareURL)
	u.ActiveTab.Set("quick")
	u.QuickName.Set(label)
	u.QuickOriginURL.Set(localOrigin)
	a.SetToolkitSectionExpanded("cftunnel", true)
	if a.TunnelsPanelFilter != nil {
		a.TunnelsPanelFilter.Set("cftunnel")
	}
	a.RightDockOpen.Set(true)
	a.RevealPanel(PanelTunnels)

	id, err := mgr.StartTunnel(cftunnel.TunnelConfig{
		Name:          label,
		Mode:          cftunnel.ModeQuick,
		BinaryPath:    strings.TrimSpace(u.BinaryPath.Peek()),
		OriginURL:     localOrigin,
		Protocol:      strings.TrimSpace(u.QuickProtocol.Peek()),
		EdgeIPVersion: strings.TrimSpace(u.EdgeIPVersion.Peek()),
		PostQuantum:   u.PostQuantum.Peek(),
	})
	if err != nil {
		u.ErrorText.Set(err.Error())
		a.StatusBanner.Set("cloudflared: " + err.Error())
		return "", err
	}
	u.ErrorText.Set("")
	a.StatusBanner.Set(a.TP("cftunnel.started_quick_msg") + " -> " + localOrigin)
	return id, nil
}

func normalizeLocalShareOrigin(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "http://127.0.0.1:8799"
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return trimmed
	}
	_, port, sErr := net.SplitHostPort(parsed.Host)
	if sErr == nil && port != "" {
		parsed.Host = net.JoinHostPort("127.0.0.1", port)
	}
	return parsed.String()
}

// StartCloudflareAccessAndOpenSession starts a local Cloudflare Access TCP bridge (100% Pure-Go WebSocket by default)
// and optionally opens a connected `myterm` session tab (`ssh`, `sftp`, `rdp`, `vnc`, `mydesk`, or `tcp`).
func (a *AppState) StartCloudflareAccessAndOpenSession(openTab bool) (string, *TabSession, error) {
	if a == nil {
		return "", nil, fmt.Errorf("nil app state")
	}
	mgr := a.ensureCFTunnelManager()
	u := a.CFTunnelUI

	host := strings.TrimSpace(u.AccessHostname.Peek())
	scheme := strings.ToLower(strings.TrimSpace(u.AccessScheme.Peek()))
	if scheme == "" {
		scheme = "ssh"
	}
	listenAddr, id, err := mgr.StartAccessBridge(cftunnel.AccessBridgeConfig{
		Hostname:           host,
		LocalBind:          strings.TrimSpace(u.AccessLocalBind.Peek()),
		TargetScheme:       scheme,
		ServiceTokenID:     strings.TrimSpace(u.AccessTokenID.Peek()),
		ServiceTokenSecret: strings.TrimSpace(u.AccessTokenSecret.Peek()),
		UseCloudflaredCLI:  u.AccessUseCLI.Peek(),
		BinaryPath:         strings.TrimSpace(u.BinaryPath.Peek()),
	})
	if err != nil {
		u.ErrorText.Set(err.Error())
		a.StatusBanner.Set("Cloudflare Access: " + err.Error())
		return "", nil, err
	}
	u.ErrorText.Set("")
	_ = a.SaveVault()
	a.StatusBanner.Set("Cloudflare Access " + host + " -> " + listenAddr)

	if !openTab {
		return id, nil, nil
	}
	tab := a.OpenTabForCloudflareAccessBridge(cftunnel.AccessBridgeSnapshot{
		ID:           id,
		Hostname:     host,
		ListenAddr:   listenAddr,
		TargetScheme: scheme,
	}, strings.TrimSpace(u.AccessUser.Peek()))
	return id, tab, nil
}

// OpenTabForCloudflareAccessBridge opens a `myterm` workspace tab connected through an active local Cloudflare Access TCP bridge.
func (a *AppState) OpenTabForCloudflareAccessBridge(snap cftunnel.AccessBridgeSnapshot, username string) *TabSession {
	if a == nil || snap.ListenAddr == "" {
		return nil
	}
	scheme := strings.ToLower(strings.TrimSpace(snap.TargetScheme))
	if scheme == "" {
		scheme = "ssh"
	}
	built := &url.URL{
		Scheme: scheme,
		Host:   snap.ListenAddr,
	}
	if username != "" && (scheme == "ssh" || scheme == "sftp" || scheme == "rdp") {
		built.User = url.User(username)
	}
	caps := CapabilitiesForScheme(scheme)
	fam := FamilyForScheme(scheme)
	cleanHost := snap.Hostname
	if idx := strings.Index(cleanHost, "://"); idx >= 0 {
		cleanHost = cleanHost[idx+3:]
	}
	title := "CF · " + strings.TrimRight(cleanHost, "/")
	return a.OpenProtocolSessionAsync(title, built.String(), FamilyBadgeHex(fam), caps.DefaultView, nil, nil)
}

// OpenCloudflareTunnelLogsInMainView opens a `cloudflared` tunnel's structured logs inside the spacious Main-View `TabKindInspector` tab.
func (a *AppState) OpenCloudflareTunnelLogsInMainView(snap cftunnel.TunnelSnapshot) *TabSession {
	if a == nil {
		return nil
	}
	content := strings.Join(snap.RecentLogs, "\n")
	if strings.TrimSpace(content) == "" {
		content = "cloudflared tunnel starting (" + snap.Name + ")…"
	}
	tid := snap.ID
	return a.OpenOrUpdateOpsInspectorTab(
		a.ActiveTab(),
		"CF · "+snap.Name,
		"cloudflared · "+snap.Name,
		snap.PublicURL,
		"logs",
		content,
		false,
		func(_ int) {
			if a.CFTunnelMgr == nil {
				return
			}
			if latest, ok := a.CFTunnelMgr.SnapshotByID(tid); ok {
				a.OpenCloudflareTunnelLogsInMainView(latest)
			}
		},
	)
}

// StopAllCloudflareTunnels stops all active `cloudflared` origin tunnels and Cloudflare Access bridges.
func (a *AppState) StopAllCloudflareTunnels() {
	if a == nil || a.CFTunnelMgr == nil {
		return
	}
	a.CFTunnelMgr.StopAll()
}

// StartActiveCloudflareModeFromSwitch dispatches the Toolkit quick switch according to the active non-account tab.
func (a *AppState) StartActiveCloudflareModeFromSwitch() {
	if a == nil {
		return
	}
	if a.CFTunnelUI == nil {
		a.CFTunnelUI = NewCFTunnelUIState()
	}
	a.EnsureCloudflaredBinaryProbed()
	u := a.CFTunnelUI
	switch u.ActiveTab.Peek() {
	case "token":
		if strings.TrimSpace(u.TunnelToken.Peek()) == "" || !u.BinaryFound.Peek() {
			a.SetToolkitSectionExpanded("cftunnel", true)
			return
		}
		_, _ = a.StartCloudflareTokenTunnel()
	case "access":
		if strings.TrimSpace(u.AccessHostname.Peek()) == "" {
			a.SetToolkitSectionExpanded("cftunnel", true)
			return
		}
		_, _, _ = a.StartCloudflareAccessAndOpenSession(false)
	default:
		if !u.BinaryFound.Peek() {
			a.SetToolkitSectionExpanded("cftunnel", true)
			return
		}
		_, _ = a.StartCloudflareQuickTunnel()
	}
}

// RenderCloudflareTunnelCard renders the streamlined non-account Cloudflare Penetration Tunnel card inside `PanelTunnels`.
func RenderCloudflareTunnelCard(app *AppState) {
	if app.CFTunnelUI == nil {
		app.CFTunnelUI = NewCFTunnelUIState()
	}
	u := app.CFTunnelUI

	RenderToolkitCollapsibleSection(
		app,
		"cftunnel",
		IconGlobe,
		func() string { return app.T("cftunnel.title") },
		func() bool { return len(u.Tunnels.Get()) > 0 || len(u.AccessItems.Get()) > 0 },
		func() {
			isLive := len(u.Tunnels.Get()) > 0 || len(u.AccessItems.Get()) > 0
			lbl := app.T("cftunnel.start_quick_btn")
			if u.ActiveTab.Get() == "token" {
				lbl = app.T("cftunnel.start_token_btn")
			}
			if isLive {
				lbl = app.T("cftunnel.stop_btn")
			}
			RenderToolkitServiceSwitch(lbl, isLive, u.Installing.Get(), func(next bool) {
				if next {
					app.StartActiveCloudflareModeFromSwitch()
				} else {
					app.StopAllCloudflareTunnels()
				}
			})
		},
		nil,
		func() {
			app.EnsureCloudflaredBinaryProbed()
			// 1. Sub-header Row: Info Help + Edge Transport Controls (IPv4/IPv6 + Post-Quantum) + Binary Refresh
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Wrap(true), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				InfoHelpPopover(app, func() string { return app.T("cftunnel.desc") })
				ui.Select(u.EdgeIPVersion, []string{"auto", "4", "6"}).
					OnChange(func() { _ = app.SaveVault() }).
					Style(s.Width(66), s.MinWidth(0))
				ui.Checkbox(u.PostQuantum, app.TP("cftunnel.post_quantum")).
					OnChange(func() { _ = app.SaveVault() })
				GhostIconButton(IconRefresh, app.TP("cftunnel.detect_btn"), false, func() {
					app.RefreshCloudflaredBinaryStatus()
				})
			})

			// 2. Binary Detection, 1-Click Official Download, Update & Delete Lifecycle Banner
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				found := u.BinaryFound.Get()
				ver := u.BinaryVersion.Get()
				managed := u.BinaryManaged.Get()
				installing := u.Installing.Get()
				updating := u.Updating.Get()

				ui.Row().Style(
					s.Padding(5, 7),
					s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Justify(s.SpaceBetween),
					s.Align(s.Center),
					s.Gap(4),
					s.Wrap(true),
					s.Width(s.Fill),
					s.MinWidth(0),
				).Children(func() {
					if installing {
						ui.Text(func() string {
							key := "cftunnel.installing_short"
							if updating {
								key = "cftunnel.updating_short"
							}
							return app.T(key) + " " + u.InstallPctText.Get()
						}).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					} else if found {
						label := ver
						if label == "" {
							label = "cloudflared"
						}
						ui.Text("* " + label).
							Tooltip(u.BinaryPath.Peek()).
							Style(
								s.Font("monospace"),
								s.FontSize(10),
								s.TextColor(s.Palette.Success),
								s.SingleLine(true),
								s.Grow(1),
								s.MinWidth(0),
							)
						GhostPillButton(app.T("cftunnel.update_btn"), app.TP("cftunnel.update_tip"), false, func() {
							app.UpdateCloudflaredBinaryAsync()
						})
						if managed {
							GhostPillButton(app.T("cftunnel.delete_bin_btn"), app.TP("cftunnel.delete_bin_tip"), false, func() {
								_ = app.RemoveDownloadedCloudflaredBinary()
							})
						}
					} else {
						ui.Text(app.T("cftunnel.bin_missing")).Style(
							s.FontSize(10),
							s.TextColor(s.Palette.Warning),
							s.SingleLine(true),
							s.Grow(1),
							s.MinWidth(0),
						)
						GhostPillButton(app.T("cftunnel.install_btn"), app.TP("cftunnel.install_btn"), true, func() {
							app.InstallCloudflaredBinaryAsync()
						})
					}

					GhostIconButton(IconFolder, app.TP("cftunnel.pick_bin"), false, func() {
						app.OpenVisualFilePicker(PickerOpenFile, app.TP("cftunnel.pick_bin"), u.BinaryPath.Peek(), nil, func(chosen string) {
							u.BinaryPath.Set(chosen)
							app.RefreshCloudflaredBinaryStatus()
							_ = app.SaveVault()
						})
					})
				})
			})

			// 3. Streamlined 3-Tab Non-Account Strip: Quick Tunnel (#1 Default) | Zero-Trust Token | Client Access
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				cur := u.ActiveTab.Get()
				tabs := [][2]string{
					{"quick", app.T("cftunnel.tab_quick")},
					{"token", app.T("cftunnel.tab_token")},
					{"access", app.T("cftunnel.tab_access")},
				}
				ui.Row().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					for _, item := range tabs {
						k, lbl := item[0], item[1]
						active := cur == k
						bg := s.Palette.Surface
						fg := s.Palette.TextMuted
						bc := s.Palette.Border
						if active {
							bg = s.Palette.SurfaceHover
							fg = s.Palette.Accent
							bc = s.Palette.Accent
						}
						ui.ButtonBase().
							Label(lbl).
							OnClick(func() {
								u.ActiveTab.Set(k)
								_ = app.SaveVault()
							}).
							Style(
								s.Grow(1),
								s.Basis(0),
								s.MinWidth(0),
								s.Height(25),
								s.Padding(0, 3),
								s.Radius(4),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Background(bg),
								s.BorderWidth(1),
								s.BorderColor(bc),
								s.TextColor(fg),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Text(lbl).Style(s.FontSize(10), s.FontWeight(s.Semibold), s.SingleLine(true), s.MinWidth(0))
							})
					}
				})
			})

			// 4A. Quick Tunnel Form (`*.trycloudflare.com`, zero account needed — Tab 1 Default)
			ui.Show(func() bool { return u.ActiveTab.Get() == "quick" }, func() {
				ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("cftunnel.quick_http_note") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
					ui.TextInput(u.QuickOriginURL).
						Placeholder(app.TP("cftunnel.origin_ph")).
						OnSubmit(func() { _, _ = app.StartCloudflareQuickTunnel() }).
						Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0))

					ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						GhostPillButton(app.T("cftunnel.preset_fileshare"), app.TP("fileshare.title"), false, func() {
							if app.HTTPFileShareUI == nil || !app.HTTPFileShareUI.Running.Peek() {
								_ = app.StartHTTPFileShare()
							}
							if app.HTTPFileShareUI != nil && app.HTTPFileShareUI.ShareURL.Peek() != "" {
								u.QuickName.Set(app.TP("fileshare.title"))
								u.QuickOriginURL.Set(normalizeLocalShareOrigin(app.HTTPFileShareUI.ShareURL.Peek()))
							}
						})
						GhostPillButton(app.T("cftunnel.preset_webshare"), app.TP("webshare.title"), false, func() {
							if app.WebShareUI != nil && app.WebShareUI.ShareURL.Peek() != "" {
								u.QuickName.Set(app.TP("webshare.title"))
								u.QuickOriginURL.Set(normalizeLocalShareOrigin(app.WebShareUI.ShareURL.Peek()))
							}
						})
						GhostPillButton("MyDesk :21119", "tcp://127.0.0.1:21119", false, func() {
							u.QuickOriginURL.Set("tcp://127.0.0.1:21119")
						})
						GhostPillButton("Web :8080", "http://127.0.0.1:8080", false, func() {
							u.QuickOriginURL.Set("http://127.0.0.1:8080")
						})
						GhostPillButton("SSH :22", "tcp://127.0.0.1:22", false, func() {
							u.QuickOriginURL.Set("tcp://127.0.0.1:22")
						})
					})

					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Select(u.QuickProtocol, []string{"auto", "quic", "http2"}).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Grow(2), s.Basis(0), s.MinWidth(0))
						ui.TextInput(u.QuickAllowedMail).
							Placeholder(app.TP("cftunnel.mail_ph")).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(3), s.Basis(0), s.MinWidth(0))
					})

					ui.TextInput(u.QuickHostHeader).
						Placeholder(app.TP("cftunnel.host_hdr_ph")).
						OnChange(func() { _ = app.SaveVault() }).
						Style(s.Font("monospace"), s.FontSize(10), s.Width(s.Fill), s.MinWidth(0))

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Checkbox(u.QuickNoTLSVerify, app.TP("cftunnel.no_tls_verify")).
							OnChange(func() { _ = app.SaveVault() })
						GhostPillButton(app.T("cftunnel.start_quick_btn"), app.TP("cftunnel.start_quick_btn"), true, func() {
							_, _ = app.StartCloudflareQuickTunnel()
						})
					})
				})
			})

			// 4B. Lightweight Connector Token Form (`TUNNEL_TOKEN`, zero account login)
			ui.Show(func() bool { return u.ActiveTab.Get() == "token" }, func() {
				ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.TextInput(u.TokenName).
						Placeholder(app.TP("cftunnel.token_name_ph")).
						Style(s.FontSize(10.5), s.Width(s.Fill), s.MinWidth(0))
					PasswordInputWithEye(app, u.TunnelToken, PasswordInputOptions{
						Placeholder: app.TP("cftunnel.token_ph"),
						Font:        "monospace",
						FontSize:    10.5,
						Height:      28,
						OnSubmit:    func() { _, _ = app.StartCloudflareTokenTunnel() },
						OuterStyle:  []s.Attr{s.Width(s.Fill), s.MinWidth(0)},
					})
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Select(u.TokenProtocol, []string{"auto", "quic", "http2"}).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Width(96), s.MinWidth(0))
						GhostPillButton(app.T("cftunnel.start_token_btn"), app.TP("cftunnel.start_token_btn"), true, func() {
							_, _ = app.StartCloudflareTokenTunnel()
						})
					})
				})
			})

			// 4C. Client-Side Cloudflare Access Bridge Form (100% Pure-Go WebSocket)
			ui.Show(func() bool { return u.ActiveTab.Get() == "access" }, func() {
				ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.TextInput(u.AccessHostname).
						Placeholder(app.TP("cftunnel.access_host_ph")).
						OnSubmit(func() { _, _, _ = app.StartCloudflareAccessAndOpenSession(true) }).
						Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0))

					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Select(u.AccessScheme, []string{"ssh", "sftp", "rdp", "vnc", "mydesk", "tcp"}).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
						ui.TextInput(u.AccessUser).
							Placeholder(app.TP("cftunnel.access_user_ph")).
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(1), s.Basis(0), s.MinWidth(0))
					})

					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.TextInput(u.AccessTokenID).
							Placeholder("CF-Access-Client-Id (Optional)").
							OnChange(func() { _ = app.SaveVault() }).
							Style(s.Font("monospace"), s.FontSize(10), s.Grow(1), s.Basis(0), s.MinWidth(0))
						PasswordInputWithEye(app, u.AccessTokenSecret, PasswordInputOptions{
							Placeholder: "Client-Secret (Optional)",
							Font:        "monospace",
							FontSize:    10,
							Height:      28,
							OnChange:    func() { _ = app.SaveVault() },
							OuterStyle:  []s.Attr{s.Grow(1), s.Basis(0), s.MinWidth(0)},
						})
					})

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Checkbox(u.AccessUseCLI, app.TP("cftunnel.access_use_cli")).
							OnChange(func() { _ = app.SaveVault() })
						GhostPillButton(app.T("cftunnel.access_connect_btn"), app.TP("cftunnel.access_connect_btn"), true, func() {
							_, _, _ = app.StartCloudflareAccessAndOpenSession(true)
						})
					})
				})
			})

			// Error Feedback
			ui.Show(func() bool { return u.ErrorText.Get() != "" }, func() {
				ui.Text(u.ErrorText).
					Style(s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
			})

			// 5. Active Origin Penetration Tunnels List
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				list := u.Tunnels.Get()
				if len(list) == 0 {
					return
				}
				ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					for _, item := range list {
						snap := item
						borderCol := s.Palette.Border
						if snap.Status == "online" {
							borderCol = s.Palette.Success
						} else if snap.Status == "error" {
							borderCol = s.Palette.Danger
						}
						ui.Column().Style(
							s.Padding(6, 8),
							s.Radius(5),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(borderCol),
							s.Gap(4),
							s.Width(s.Fill),
							s.MinWidth(0),
						).Children(func() {
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
								hdr := strings.ToUpper(snap.Status) + " · " + snap.Name
								ui.Text(hdr).
									Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
								GhostPillButton(app.T("cftunnel.stop_btn"), app.TP("cftunnel.stop_btn"), false, func() {
									if app.CFTunnelMgr != nil {
										app.CFTunnelMgr.StopTunnel(snap.ID)
									}
								})
							})

							if snap.PublicURL != "" {
								ui.Text(snap.PublicURL).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Success), s.SingleLine(true), s.Width(s.Fill), s.MinWidth(0))
							} else if snap.OriginURL != "" {
								ui.Text(app.T("cftunnel.allocating_url") + " (" + snap.OriginURL + ")").
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Width(s.Fill), s.MinWidth(0))
							}

							coloStr := strings.Join(snap.EdgeLocations, ",")
							if coloStr == "" {
								coloStr = "-"
							}
							telemetry := fmt.Sprintf("HA: %d  |  Edge: %s  |  Req: %d  |  Streams: %d", snap.HAConnections, coloStr, snap.TotalRequests, snap.ActiveStreams)
							ui.Text(telemetry).
								Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true), s.Width(s.Fill))

							ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								if snap.PublicURL != "" {
									GhostPillButton(app.T("webshare.copy_link"), app.TP("webshare.copy_link"), true, func() {
										app.CopyTextToClipboard(snap.PublicURL)
										app.StatusBanner.Set(app.TP("webshare.copied") + ": " + snap.PublicURL)
									})
									GhostPillButton(app.T("cftunnel.open_browser"), snap.PublicURL, false, func() {
										app.OpenExternalURL(snap.PublicURL)
									})
								}
								GhostPillButton(app.T("ops.act_logs"), app.TP("ops.act_logs"), false, func() {
									app.OpenCloudflareTunnelLogsInMainView(snap)
								})
							})
						})
					}
				})
			})

			// 6. Active Client-Side Cloudflare Access Bridges List
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				bridges := u.AccessItems.Get()
				if len(bridges) == 0 {
					return
				}
				ui.Column().Style(s.Gap(5), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					for _, item := range bridges {
						ab := item
						ui.Column().Style(
							s.Padding(6, 8),
							s.Radius(5),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Accent),
							s.Gap(4),
							s.Width(s.Fill),
							s.MinWidth(0),
						).Children(func() {
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
								ui.Text(ab.Name + " (" + ab.Engine + ")").
									Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
								GhostPillButton(app.T("cftunnel.stop_btn"), app.TP("cftunnel.stop_btn"), false, func() {
									if app.CFTunnelMgr != nil {
										app.CFTunnelMgr.StopAccessBridge(ab.ID)
									}
								})
							})
							ui.Text(ab.ListenAddr + " -> " + ab.Hostname).
								Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Width(s.Fill))
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
								ui.Text(fmt.Sprintf("Conns: %d  |  RX: %s  |  TX: %s", ab.ActiveConns, formatCompactBytes(ab.BytesRX), formatCompactBytes(ab.BytesTX))).
									Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								GhostPillButton(app.T("cftunnel.open_tab_btn"), app.TP("cftunnel.open_tab_btn"), true, func() {
									app.OpenTabForCloudflareAccessBridge(ab, strings.TrimSpace(u.AccessUser.Peek()))
								})
							})
						})
					}
				})
			})
		},
	)
}
